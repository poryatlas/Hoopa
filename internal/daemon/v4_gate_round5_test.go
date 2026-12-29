package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
	"go.yaml.in/yaml/v3"
)

func TestV4GateRound5(t *testing.T) {
	t.Run("T114", testV4AutomaticRestoreGateFence)
	t.Run("T115", func(t *testing.T) {
		binary := v4GateMockCore(t)
		t.Run("automatic_recovery", func(t *testing.T) {
			testV4OccupiedUserspaceOutbound(t, binary, false, "")
		})
		t.Run("logout_then_apply", func(t *testing.T) {
			testV4OccupiedUserspaceOutbound(t, binary, false, "/v1/apply")
		})
		t.Run("logout_then_login", func(t *testing.T) {
			testV4OccupiedUserspaceOutbound(t, binary, false, "/v1/gate/login")
		})
	})
	t.Run("T117", testV4StaggeredHostExpiry)
	t.Run("T118", testV4ColdStartOpaqueCleanup)
	t.Run("T119", testV4ManagedLogRotation)
	t.Run("T120", testV4StoppedEphemeralLogout)
	t.Run("T121", testV4SameModeReenrollment)
}

func TestV4GatePinnedRestartRequiresCommittedOutbound(t *testing.T) {
	const firstExit, nextExit = "100.64.0.81", "100.64.0.82"
	cfg, stubs := round4Userspace(t, true)
	cfg.Userspace.Outbound.ExitNode = firstExit
	setExitStatus := func(exit string) {
		writeStubControl(t, stubs.controlFile, map[string]any{
			"exit_node_status": map[string]any{"ID": exit, "TailscaleIPs": []string{exit}, "Online": true},
		})
	}
	setExitStatus(firstExit)
	installV4HTTPOverSOCKSFixture(t, stubs)
	pinned := route.Route{Name: "tail", Type: route.Pinned, ListenPort: allocFreeLoopbackPort(t), Tailscale: []string{"default"}}
	f := newV4GateDaemonFixture(t, cfg, []route.Route{pinned}, nil)
	useV4GateMockMihomo(t, f)
	defer func() { requireV4GateHTTP(t, f, "/v1/core/stop", "{}", 200, "") }()

	restart := func() {
		f.stopDaemon(true)
		f = startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, f.now)
		us1Must(t, f.server.gate.StopScheduler(t.Context()))
	}
	assertPinned := func(want byte) {
		t.Helper()
		pub := (daemonGateAdapter{server: f.server}).PublishedRoutes()[pinned.Name]
		endpoint := f.server.gate.MihomoSOCKSEndpoint()
		if pub.Status != "available" || endpoint == nil || endpoint.Fingerprint != f.server.loadedSOCKSFingerprint() {
			t.Fatalf("missing published route or loaded bridge: route=%+v bridge=%+v", pub, endpoint)
		}
		// The mock core owns the route listener and reloads the compiled
		// payload. Exercise the same TLS-pinned SOCKS path it received.
		dialer := &net.Dialer{Timeout: time.Second}
		conn, err := tls.DialWithDialer(dialer, "tcp", endpoint.Listen, &tls.Config{
			InsecureSkipVerify: true, // Verify the pin from the core activation.
			VerifyConnection: func(state tls.ConnectionState) error {
				if store.SHA256Hex(state.PeerCertificates[0].Raw) != f.server.loadedSOCKSFingerprint() {
					return errors.New("bridge fingerprint mismatch")
				}
				return nil
			},
		})
		us1Must(t, err)
		defer conn.Close()
		us1Must(t, conn.SetDeadline(time.Now().Add(time.Second)))
		_, err = conn.Write([]byte{5, 1, 0})
		us1Must(t, err)
		var greeting [2]byte
		_, err = io.ReadFull(conn, greeting[:])
		us1Must(t, err)
		host := "fixture.invalid"
		request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
		_, err = conn.Write(append(request, 0, 80))
		us1Must(t, err)
		var reply [10]byte
		_, err = io.ReadFull(conn, reply[:])
		us1Must(t, err)
		if reply[1] != want {
			t.Fatalf("pinned SOCKS reply %x, want %d", reply, want)
		}
		if want == 0 {
			_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n")
			us1Must(t, err)
			body, err := io.ReadAll(conn)
			us1Must(t, err)
			if !bytes.HasPrefix(body, []byte("HTTP/1.1 200 OK\r\n")) {
				t.Fatalf("unexpected pinned HTTP response: %q", body)
			}
		}
	}
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	first, err := store.ReadRuntimeState(f.server.state, f.paths.ConfigDir)
	us1Must(t, err)
	if first.UserspaceOutbound == nil || first.UserspaceOutbound.ExitNode != firstExit ||
		first.UserspaceOutbound.SnapshotID != first.ActiveSnapshotID || !store.IsSHA256(first.UserspaceOutbound.PreferenceSignature) {
		t.Fatalf("missing committed outbound preferences: %+v", first.UserspaceOutbound)
	}
	assertPinned(0)
	restart()
	assertPinned(0)

	cfg.Userspace.Outbound.ExitNode = nextExit
	lock, err := f.paths.LockConfigContext(t.Context(), true)
	us1Must(t, err)
	us1Must(t, store.WriteTailscaleConfig(lock.Root(), cfg))
	us1Must(t, lock.Close())
	setExitStatus(nextExit)
	restart()
	blocked, err := store.ReadRuntimeState(f.server.state, f.paths.ConfigDir)
	us1Must(t, err)
	socket := tailscale.GateSocketPath(f.paths)
	if blocked.ActiveSnapshotID != first.ActiveSnapshotID || wroteUpFor(t, socket, nextExit) {
		t.Fatal("restart applied the desired exit without a new publication")
	}
	assertPinned(2)

	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	next, err := store.ReadRuntimeState(f.server.state, f.paths.ConfigDir)
	us1Must(t, err)
	if next.UserspaceOutbound == nil || next.UserspaceOutbound.ExitNode != nextExit ||
		next.UserspaceOutbound.PreferenceSignature == first.UserspaceOutbound.PreferenceSignature ||
		!wroteUpFor(t, socket, nextExit) {
		t.Fatalf("explicit apply did not verify the new exit: %+v", next.UserspaceOutbound)
	}
	assertPinned(0)
}

func TestV4GateApplyDetectsRouteDeletionBeforeWAL(t *testing.T) {
	cfg, stubs := round4Userspace(t, false)
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))

	listen := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	requireV4GateHTTP(t, f, "/v1/gate/open", fmt.Sprintf(`{"name":"existing","target":%q,"proto":"tcp","port":28603}`, listen), 200, "")
	cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: listen}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	candidate := contractRoute("deleted", allocFreeLoopbackPort(t))
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{candidate}})
	marker, release := filepath.Join(t.TempDir(), "reset-started"), filepath.Join(t.TempDir(), "release-reset")
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_marker": marker, "reset_release": release})
	defer func() { _ = os.WriteFile(release, nil, 0o600) }()
	var wroteWAL atomic.Bool
	f.server.opts.afterWAL = func(context.Context) { wroteWAL.Store(true) }
	applied := make(chan *httptest.ResponseRecorder, 1)
	go func() { applied <- f.do(http.MethodPost, "/v1/apply", "{}") }()
	waitForCondition(t, 2*time.Second, "pre-bind Gate cleanup", func() bool {
		_, err := os.Stat(marker)
		return err == nil
	})
	lock, err := f.paths.LockConfigContext(t.Context(), true)
	us1Must(t, err)
	us1WriteYAML(t, lock.Root(), store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion})
	us1Must(t, lock.Close())
	us1Must(t, os.WriteFile(release, nil, 0o600))

	rec := <-applied
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "generation_conflict") {
		t.Fatalf("stale apply returned %d: %s", rec.Code, rec.Body)
	}
	tx, err := store.ReadApplyTransaction(f.server.state)
	us1Must(t, err)
	published := f.server.publishedRuntime.Load()
	if wroteWAL.Load() || tx != nil || published.ActiveSnapshotID != "" || len(published.Routes) != 0 {
		t.Fatalf("stale route reached the WAL or publication: tx=%+v state=%+v", tx, published)
	}
}

func testV4AutomaticRestoreGateFence(t *testing.T) {
	for _, recovering := range []bool{false, true} {
		name := "failed activation"
		if recovering {
			name = "startup WAL recovery"
		}
		t.Run(name, func(t *testing.T) {
			f, stubs, socket := newV4OfflineHostGate(t)
			useV4GateMockMihomo(t, f)
			us1Must(t, f.server.gate.StopScheduler(t.Context()))
			r := contractRoute("previous", allocFreeLoopbackPort(t))
			us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
			requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
			requireV4GateHTTP(t, f, "/v1/core/stop", "{}", 200, "")
			cfg, err := store.LoadConfig(f.cfgRoot)
			us1Must(t, err)
			old := cfg.Core.ControllerListen
			cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
			us1Must(t, store.WriteConfig(f.cfgRoot, cfg))
			us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion})
			open := func(name, target string, port int) string {
				return fmt.Sprintf(`{"name":%q,"target":%q,"proto":"tcp","port":%d}`, name, target, port)
			}
			requireV4GateHTTP(t, f, "/v1/gate/open", open("former-controller", old, 28601), 200, "")
			if !recovering {
				block, err := net.Listen("tcp4", "127.0.0.1:0")
				us1Must(t, err)
				defer block.Close()
				busy := contractRoute("candidate", uint16(block.Addr().(*net.TCPAddr).Port))
				us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{busy}})
				writeStubControl(t, stubs.controlFile, map[string]any{"remove_error_ports": []string{"28601"}})
				launches := 0
				f.server.opts.beforeLaunch = func(context.Context) { launches++ }
				rec := f.do(http.MethodPost, "/v1/apply", "{}")
				if rec.Code < 500 || launches != 1 || countGateRemoval(t, socket, "28601") == 0 {
					t.Fatalf("failed activation did not fence the former controller: HTTP %d, launches %d, %s", rec.Code, launches, rec.Body)
				}
				ln, err := net.Listen("tcp", old)
				us1Must(t, err)
				ln.Close()
				if readFakeServeState(t, socket).TCP["28601"].TCPForward == "" {
					t.Fatal("fixture unexpectedly removed the conflicting host mapping")
				}
				return
			}

			oldRoute := fmt.Sprintf("127.0.0.1:%d", r.ListenPort)
			next := f.server.current
			next.Routes = map[string]store.ActiveRouteState{}
			us1Must(t, f.server.passiveUpdate(next))
			requireV4GateHTTP(t, f, "/v1/gate/open", open("former-route", oldRoute, 28602), 200, "")
			secret, err := store.ReadCoreSecret(f.server.state)
			us1Must(t, err)
			work := &activation{}
			plan, err := f.server.planApply(t.Context(), work, secret, store.SnapshotBundle{})
			us1Must(t, err)
			defer plan.binary.Close()
			tx, err := f.server.newApplyTx(plan.candidate.Manifest, plan.candidate.ProvenanceID, "restart", work, plan.identity)
			us1Must(t, err)
			// Persist the crash state of a restart after the old PID exited.
			tx.PriorCoreRunning = true
			retry, err := f.server.stageApply(t.Context(), &tx, &plan, secret)
			us1Must(t, err)
			if retry {
				t.Fatal("fixture changed while staging the recovery transaction")
			}
			us1Must(t, f.server.beginTransaction(&tx))
			writeStubControl(t, stubs.controlFile, map[string]any{"remove_delay_ports": map[string]float64{"28601": 0.45}})
			var launchedWithMapping atomic.Bool
			f.server.opts.beforeLaunch = func(context.Context) {
				serve := readFakeServeState(t, socket)
				launchedWithMapping.Store(len(serve.TCP) != 0)
			}
			result := make(chan error, 1)
			go func() {
				_, err := f.server.startup(t.Context())
				result <- err
			}()
			waitForCondition(t, time.Second, "WAL recovery removing the controller mapping", func() bool {
				return countGateRemoval(t, socket, "28601") != 0
			})
			requireV4GateHTTP(t, f, "/v1/gate/open", open("concurrent", oldRoute, 28603), 409, "gate_conflict")
			us1Must(t, <-result)
			live, err := core.ReadRuntime(f.server.state)
			us1Must(t, err)
			if launchedWithMapping.Load() || live == nil || live.ControllerListen != old || len(readFakeServeState(t, socket).TCP) != 0 {
				t.Fatal("WAL recovery did not remove and fence the previous snapshot endpoints before binding")
			}
		})
	}
}

func TestV4Tier2MihomoOccupiedUserspaceOutbound(t *testing.T) {
	testV4OccupiedUserspaceOutbound(t, resolveOfficialMihomoForTier2(t), true, "")
}

func TestV4Tier2MihomoLogoutSuppressesPendingApply(t *testing.T) {
	testV4OccupiedUserspaceOutbound(t, resolveOfficialMihomoForTier2(t), true, "/v1/apply")
}

func testV4OccupiedUserspaceOutbound(t *testing.T, binary string, realCore bool, recoveryEndpoint string) {
	t.Helper()
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer occupied.Close()
	var unrelatedConnections atomic.Int64
	unrelatedDone := make(chan struct{})
	go func() {
		defer close(unrelatedDone)
		for {
			conn, err := occupied.Accept()
			if err != nil {
				return
			}
			unrelatedConnections.Add(1)
			conn.Close()
		}
	}()
	cfg, stubs := round4Userspace(t, true)
	cfg.Userspace.AuthKeyFile = filepath.Join(t.TempDir(), "node.key")
	us1Must(t, os.WriteFile(cfg.Userspace.AuthKeyFile, []byte("opaque-reusable-fixture-value"), 0o600))
	cfg.Userspace.Outbound.Listen = occupied.Addr().String()
	cfg.Userspace.Outbound.ExitNode = "100.64.0.88"
	writeStubControl(t, stubs.controlFile, map[string]any{
		"initial_backend_state": "NeedsLogin",
		"exit_node_status": map[string]any{
			"ID": "fixture-exit", "TailscaleIPs": []string{"100.64.0.88"}, "Online": true,
		},
	})
	installV4HTTPOverSOCKSFixture(t, stubs)
	pinned := route.Route{Name: "tail", Type: route.Pinned, ListenPort: allocFreeLoopbackPort(t), Tailscale: []string{"default"}}
	direct := route.Route{Name: "unrelated", Type: route.RuleRouted, ListenPort: allocFreeLoopbackPort(t), RuleMode: "rules", DefaultTarget: "DIRECT"}
	f := newV4GateDaemonFixture(t, cfg, []route.Route{pinned, direct}, nil)
	configureV4GateCore(t, f, binary)
	f.server.telemetryBarrier = make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "unrelated works")
	}))
	defer origin.Close()
	proxyGet := func(port uint16, target string) (string, error) {
		proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
		transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		resp, err := client.Get(target)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("proxy HTTP status %d", resp.StatusCode)
		}
		return string(body), err
	}
	assertRoutes := func(want byte) {
		t.Helper()
		if realCore {
			body, err := proxyGet(pinned.ListenPort, "http://fixture.invalid/")
			if want == 0 && (err != nil || body != "OK") || want != 0 && err == nil {
				t.Fatalf("pinned route authorization: want code %d, got %q (%v)", want, body, err)
			}
			body, err = proxyGet(direct.ListenPort, origin.URL)
			if err != nil || body != "unrelated works" {
				t.Fatalf("unrelated route was interrupted: %q %v", body, err)
			}
			return
		}
		// Exercise the exact proxy node loaded by the mock, and verify its
		// independent listener still accepts connections.
		live, err := core.ReadRuntime(f.server.state)
		us1Must(t, err)
		payload, err := os.ReadFile(fmt.Sprintf("/proc/%d/fd/4", live.PID))
		us1Must(t, err)
		var config struct {
			Proxies []struct {
				Name, Type, Server, Fingerprint string
				TLS                             bool
				Port                            uint16
			}
		}
		us1Must(t, yaml.Unmarshal(payload, &config))
		index := slices.IndexFunc(config.Proxies, func(p struct {
			Name, Type, Server, Fingerprint string
			TLS                             bool
			Port                            uint16
		}) bool {
			return p.Name == "hoopa-ts-default"
		})
		if index < 0 {
			t.Fatal("mock core has no configured userspace proxy")
		}
		p := config.Proxies[index]
		if p.Type != "socks5" || !p.TLS || !store.IsSHA256(p.Fingerprint) {
			t.Fatal("mock core has no pinned SOCKS5 bridge")
		}
		address := fmt.Sprintf("%s:%d", p.Server, p.Port)
		if address == cfg.Userspace.Outbound.Listen {
			t.Fatal("mock core points at the configured public port")
		}
		conn, err := tls.Dial("tcp", address, &tls.Config{
			InsecureSkipVerify: true, // Verify the certificate pinned by the mock core config.
			VerifyConnection: func(state tls.ConnectionState) error {
				if store.SHA256Hex(state.PeerCertificates[0].Raw) != p.Fingerprint {
					return errors.New("bridge fingerprint mismatch")
				}
				return nil
			},
		})
		us1Must(t, err)
		defer conn.Close()
		us1Must(t, conn.SetDeadline(time.Now().Add(time.Second)))
		host := "fixture.invalid"
		_, err = conn.Write([]byte{5, 1, 0})
		us1Must(t, err)
		hello := make([]byte, 2)
		_, err = io.ReadFull(conn, hello)
		us1Must(t, err)
		req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
		_, err = conn.Write(append(req, 0, 80))
		us1Must(t, err)
		reply := make([]byte, 10)
		_, err = io.ReadFull(conn, reply)
		us1Must(t, err)
		if reply[1] != want {
			t.Fatalf("pinned SOCKS reply %x, want code %d", reply, want)
		}
		separate, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", direct.ListenPort), time.Second)
		us1Must(t, err)
		separate.Close()
	}

	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "gate_reconcile_error")
	report, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
	us1Must(t, err)
	if report.Node.OutboundActive || !slices.Contains(report.Advisories, "userspace_outbound_stopped") {
		t.Fatalf("unowned public port reported outbound ready: %+v", report)
	}
	assertRoutes(2)
	stateDir := tailscale.GateStateDir(f.paths)
	socket := tailscale.GateSocketPath(f.paths)
	countCalls := func(command string) int {
		count := 0
		for _, args := range readFakeCalls(t, socket) {
			if len(args) > 0 && args[0] == command {
				count++
			}
		}
		return count
	}
	var loggedOutPID, upCalls int
	if recoveryEndpoint != "" {
		process := round4GateState(t, f).Process
		upCalls = countCalls("up")
		if process == nil || !tailscale.IsVerifiedProcessAlive(process) || upCalls == 0 {
			t.Fatal("fixture did not enroll the original node")
		}
		loggedOutPID = process.PID
		identity := filepath.Join(stateDir, "tailscaled.state")
		us1Must(t, os.WriteFile(identity, []byte("previous fixture enrollment"), 0o600))
		before := countCalls("logout")
		requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
		if countCalls("logout") != before+1 || tailscale.IsVerifiedProcessAlive(process) {
			t.Fatal("logout did not call the provider and stop the old tailscaled")
		}
		if _, err := os.Stat(identity); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("logout did not remove the saved identity: %v", err)
		}
	}
	us1Must(t, occupied.Close())
	<-unrelatedDone
	if n := unrelatedConnections.Load(); n != 0 {
		t.Fatalf("unrelated listener received %d connections", n)
	}
	if recoveryEndpoint != "" {
		// Allow three scheduler intervals for any stale retry to run.
		time.Sleep(1500 * time.Millisecond)
		if pid := readFakeLaunchRecord(t, stateDir).PID; pid != loggedOutPID {
			t.Errorf("scheduler launched tailscaled PID %d after logout of PID %d", pid, loggedOutPID)
		}
		if count := countCalls("up") - upCalls; count != 0 {
			t.Errorf("scheduler called tailscale up %d times after logout", count)
		}
		if f.server.gate.StatusSummary(t.Context())["outbound_active"] != false {
			t.Error("outbound became active after logout")
		}
		assertRoutes(2)
		requireV4GateHTTP(t, f, recoveryEndpoint, "{}", 200, "")
	}
	waitForCondition(t, 5*time.Second, "verified outbound forwarding", func() bool {
		return f.server.gate.StatusSummary(t.Context())["outbound_active"] == true
	})
	assertRoutes(0)
	if recoveryEndpoint != "" {
		pid := readFakeLaunchRecord(t, stateDir).PID
		if pid == loggedOutPID || !pidAlive(pid) || countCalls("up") <= upCalls {
			t.Fatal("explicit recovery did not enroll a fresh tailscaled process")
		}
	}

	// A provider lifecycle stop closes the public guard while the core
	// remains running. A new owner of that port must still see no traffic.
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	reused, err := net.Listen("tcp4", cfg.Userspace.Outbound.Listen)
	us1Must(t, err)
	defer reused.Close()
	assertRoutes(2)
	us1Must(t, reused.(*net.TCPListener).SetDeadline(time.Now().Add(100*time.Millisecond)))
	if conn, err := reused.Accept(); err == nil {
		conn.Close()
		t.Fatal("a replacement listener received a connection after guard loss")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func installV4HTTPOverSOCKSFixture(t *testing.T, stubs fakeTailscaleStubs) {
	t.Helper()
	extendRound5Tailscaled(t, stubs, `def fixture_socks():
    while running:
        try:
            conn, _ = socks_srv.accept()
        except OSError:
            return
        with conn, conn.makefile("rb") as stream:
            conn.settimeout(2)
            try:
                if stream.read(3) != b"\x05\x01\x00":
                    continue
                conn.sendall(b"\x05\x00")
                header = stream.read(4)
                if len(header) != 4 or header[3] != 3:
                    continue
                stream.read(stream.read(1)[0] + 2)
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                while stream.readline() not in (b"", b"\r\n"):
                    pass
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            except OSError:
                pass

if socks_srv is not None:
    import threading
    threading.Thread(target=fixture_socks, daemon=True).start()

`)
}

func extendRound5Tailscaled(t *testing.T, stubs fakeTailscaleStubs, code string) {
	t.Helper()
	source, err := os.ReadFile(stubs.tailscaledPath)
	us1Must(t, err)
	const marker = "while running:\n    try:\n        conn, _ = srv.accept()"
	if !strings.Contains(string(source), marker) {
		t.Fatal("tailscaled fixture no longer has the expected listener")
	}
	us1Must(t, os.WriteFile(stubs.tailscaledPath, []byte(strings.Replace(string(source), marker, code+marker, 1)), 0o700))
}

func testV4StaggeredHostExpiry(t *testing.T) {
	f, stubs, socket := newV4OfflineHostGate(t)
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"slow","target":"127.0.0.1:3030","proto":"tcp","port":28605,"ttl":"1m"}`, 200, "")
	f.advanceClock(250 * time.Millisecond)
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"fast","target":"127.0.0.1:3031","proto":"tcp","port":28606,"ttl":"1m"}`, 200, "")
	st := round4GateState(t, f)
	if delta := st.Leases["fast"].ExpiresAt.Sub(st.Leases["slow"].ExpiresAt); delta != 250*time.Millisecond {
		t.Fatalf("test lease spacing = %v", delta)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"remove_delay_ports": map[string]float64{"28605": 1.45, "28606": 0.8}})
	start := time.Now()
	slowDue := start.Add(100 * time.Millisecond)
	fastDue := slowDue.Add(250 * time.Millisecond)
	f.server.gate.SetClock(func() time.Time { return st.Leases["slow"].ExpiresAt.Add(time.Since(slowDue)) })
	firstGone := map[string]time.Time{}
	for len(firstGone) < 2 && time.Now().Before(fastDue.Add(2*time.Second)) {
		state := readFakeServeState(t, socket)
		for _, port := range []string{"28605", "28606"} {
			if state.TCP[port].TCPForward == "" && firstGone[port].IsZero() {
				firstGone[port] = time.Now()
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	for port, due := range map[string]time.Time{"28605": slowDue, "28606": fastDue} {
		gone := firstGone[port]
		if gone.Before(due) || !gone.Before(due.Add(2*time.Second)) || countGateRemoval(t, socket, port) != 1 {
			t.Fatalf("host mapping %s removed %v after its deadline, attempts %d", port, gone.Sub(due), countGateRemoval(t, socket, port))
		}
	}
	waitForCondition(t, time.Second, "two expiry transitions", func() bool { return len(v4GateEvents(t, f, "gate_expired")) == 2 })
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	names := map[string]int{}
	for _, event := range v4GateEvents(t, f, "gate_expired") {
		names[event.ScopeName]++
	}
	if names["fast"] != 1 || names["slow"] != 1 || slices.ContainsFunc(readFakeCalls(t, socket), func(args []string) bool {
		return slices.Equal(args, []string{"serve", "reset"})
	}) {
		t.Fatalf("unexpected host expiry events or a global reset: %v", names)
	}
}

func testV4ColdStartOpaqueCleanup(t *testing.T) {
	cfg, stubs := round4Userspace(t, false)
	const opaque = "opaque-cold-boot-fixture-value"
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"overdue","target":"127.0.0.1:3030","proto":"tcp","port":28607,"ttl":"1m"}`, 200, "")
	st := round4GateState(t, f)
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "provider echoed " + opaque})
	us1Must(t, f.cfgRoot.WriteFileAtomic(store.ConfigFile, []byte("schema_version: ["), store.PrivateFileMode))
	journalPath := filepath.Join(f.paths.StateDir, pendingGateEventsFile)
	us1Must(t, os.Mkdir(journalPath, 0o700))
	boot := &Server{paths: f.paths, state: f.server.state}
	adapter := daemonGateAdapter{server: boot}
	boot.gate = tailscale.NewManager(f.paths, boot.state, nil, adapter)
	boot.gate.SetClock(func() time.Time { return st.Leases["overdue"].ExpiresAt.Add(time.Millisecond) })
	if len(boot.gate.CachedAuthKeySecrets()) != 0 {
		t.Fatal("cold fixture unexpectedly has cached secrets")
	}
	containsNoSecret := func(value string) {
		t.Helper()
		if strings.Contains(value, opaque) {
			t.Fatal("opaque provider output reached a diagnostic or durable file")
		}
	}
	var startupLog bytes.Buffer
	err := func() error {
		previous := log.Writer()
		log.SetOutput(&startupLog)
		defer log.SetOutput(previous)
		return boot.cleanupExpiredGatesOnBoot(t.Context())
	}()
	if err == nil || !strings.Contains(err.Error(), "serve_reset_failed") {
		t.Fatalf("cold-start reset failure did not retain its safe diagnostic: %v", err)
	}
	containsNoSecret(err.Error())
	containsNoSecret(startupLog.String())
	if !strings.Contains(startupLog.String(), "serve_reset_failed") {
		t.Fatal("startup did not record the safe cleanup classification")
	}
	state, err := boot.state.ReadFile(store.GateStateFile)
	us1Must(t, err)
	containsNoSecret(string(state))
	logs, err := boot.gate.Logs(t.Context(), 100)
	us1Must(t, err)
	containsNoSecret(strings.Join(logs, "\n"))
	st = round4GateState(t, f)
	if len(st.PendingEvents) != 1 || st.PendingEvents[0].EventType != "gate_cleanup_failed" {
		t.Fatalf("failed journal handoff lost its outbox: %+v", st.PendingEvents)
	}
	us1Must(t, os.Remove(journalPath))
	for _, event := range st.PendingEvents {
		us1Must(t, adapter.JournalGateEvent(t.Context(), event))
	}
	journal, err := os.ReadFile(journalPath)
	us1Must(t, err)
	containsNoSecret(string(journal))

	// SQLite and the webhook dispatcher are now available. The main config
	// remains invalid throughout the event transfer and replay.
	delivery := &Server{paths: f.paths, state: f.server.state, telemetry: f.server.telemetry, gate: boot.gate}
	payloads := startGateTestWebhook(t, delivery, f.cfgRoot, "overdue")
	us1Must(t, delivery.flushGateEvents(t.Context()))
	for _, event := range assertGatePayloads(t, delivery, payloads, "overdue:gate_cleanup_failed:opened") {
		containsNoSecret(event.Summary + fmt.Sprint(event.Context))
	}
	for _, event := range v4GateEvents(t, f, "gate_cleanup_failed") {
		containsNoSecret(event.Summary + string(event.Context))
	}
	writeStubControl(t, stubs.controlFile, map[string]any{})
}

func testV4ManagedLogRotation(t *testing.T) {
	cfg, stubs := round4Userspace(t, true)
	const oldKey, newKey = "opaque-old-log-fixture-value", "opaque-new-log-fixture-value"
	cfg.Userspace.AuthKeyFile = filepath.Join(t.TempDir(), "node.key")
	us1Must(t, os.WriteFile(cfg.Userspace.AuthKeyFile, []byte(oldKey), 0o600))
	logTrigger := filepath.Join(t.TempDir(), "emit")
	extendRound5Tailscaled(t, stubs, fmt.Sprintf(`def fixture_output():
    while not os.path.exists(%[1]q):
        time.sleep(0.02)
    with open(%[1]q) as f:
        lines = f.read().splitlines()
    print("child stdout: " + lines[0], flush=True)
    print("child stderr: " + lines[1], file=sys.stderr, flush=True)

import threading
threading.Thread(target=fixture_output, daemon=True).start()

`, logTrigger))
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	before := round4GateState(t, f)
	us1Must(t, os.WriteFile(cfg.Userspace.AuthKeyFile, []byte(newKey), 0o600))
	acceptRoutes := true
	cfg.Userspace.Outbound.AcceptRoutes = &acceptRoutes
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	after := round4GateState(t, f)
	if before.Process == nil || after.Process == nil || *before.Process != *after.Process ||
		before.PreferenceSignature == after.PreferenceSignature || !after.AppliedAcceptRoutes {
		t.Fatal("rotation did not apply new preferences to the original process")
	}
	us1Must(t, os.WriteFile(logTrigger, []byte(oldKey+"\n"+newKey+"\n"), 0o600))
	logfile := filepath.Join(f.paths.StateDir, "logs", "tailscale-gate.log")
	read := func() string {
		content, _ := os.ReadFile(logfile)
		return string(content)
	}
	waitForCondition(t, time.Second, "both managed child log records", func() bool {
		content := read()
		return strings.Contains(content, "child stdout: ") && strings.Contains(content, "child stderr: ")
	})
	lines, err := f.server.gate.Logs(t.Context(), 100)
	us1Must(t, err)
	for _, content := range []string{read(), strings.Join(lines, "\n")} {
		if strings.Contains(content, oldKey) || strings.Contains(content, newKey) ||
			!strings.Contains(content, "child stdout: <redacted>") || !strings.Contains(content, "child stderr: <redacted>") {
			t.Fatal("rotated or previous auth value was not redacted on disk and during retrieval")
		}
	}
}

func testV4StoppedEphemeralLogout(t *testing.T) {
	cfg, stubs := round4Userspace(t, false)
	cfg.Userspace.IdentityMode = "ephemeral"
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	dir := tailscale.GateStateDir(f.paths)
	us1Must(t, os.MkdirAll(dir, 0o700))
	path := filepath.Join(dir, "tailscaled.state")
	const saved = "unrelated persistent fixture identity"
	us1Must(t, os.WriteFile(path, []byte(saved), 0o600))
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"ephemeral","target":"127.0.0.1:3030","proto":"tcp","port":28608,"ttl":"1m"}`, 200, "")
	st := round4GateState(t, f)
	pid := st.Process.PID
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "fixture Serve reset failure"})
	f.advanceClock(time.Minute)
	waitForCondition(t, 2*time.Second, "ephemeral provider stopped after failed expiry reset", func() bool { return !pidAlive(pid) })
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	st = round4GateState(t, f)
	if st.Process != nil || !st.PendingServeReset {
		t.Fatal("fixture did not leave a verified stopped ephemeral owner with pending cleanup")
	}
	st.DeferredProcessCleanup = map[string]store.GateProcessCleanup{"persistent": {
		Scopes: map[string]time.Time{"saved": time.Now().UTC()}, IdentityRemovalPending: true,
	}}
	// Read the persisted evidence as a new manager would after a daemon restart.
	us1Must(t, store.WriteGateRuntimeState(f.server.state, st))
	adapter := daemonGateAdapter{server: f.server}
	f.server.gate = tailscale.NewManager(f.paths, f.server.state, nil, adapter)
	before := len(readFakeCalls(t, st.SocketPath))
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	after := round4GateState(t, f)
	calls := readFakeCalls(t, st.SocketPath)
	body, err := os.ReadFile(path)
	us1Must(t, err)
	if string(body) != saved || len(calls) != before || readFakeLaunchRecord(t, dir).PID != pid ||
		after.PendingServeReset || len(after.Leases) != 0 || !after.DeferredProcessCleanup["persistent"].IdentityRemovalPending {
		t.Fatalf("ephemeral logout touched the saved identity or failed to settle its own cleanup: %+v", after)
	}
	assertV4GateCleanupRecoveryCount(t, f, "ephemeral", 1)
	assertV4GateCleanupRecoveryCount(t, f, "saved", 0)
}

func testV4SameModeReenrollment(t *testing.T) {
	cfg, stubs := round4Userspace(t, false)
	cfg.Userspace.AuthKeyFile = filepath.Join(t.TempDir(), "node.key")
	us1Must(t, os.WriteFile(cfg.Userspace.AuthKeyFile, []byte("opaque-reenrollment-fixture-value"), 0o600))
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"original","target":"127.0.0.1:3030"}`, 200, "")
	st := round4GateState(t, f)
	path := filepath.Join(tailscale.GateStateDir(f.paths), "tailscaled.state")
	us1Must(t, os.WriteFile(path, []byte("original fixture enrollment"), 0o600))
	source, err := os.ReadFile(stubs.tailscalePath)
	us1Must(t, err)
	us1Must(t, os.WriteFile(stubs.tailscalePath, []byte(strings.Replace(string(source),
		`if cmd == "logout":`, fmt.Sprintf(`if cmd == "logout":
    if not os.path.isfile(%q):
        sys.exit(1)`, path), 1)), 0o700))
	us1Must(t, os.Remove(st.SocketPath))
	us1Must(t, os.Mkdir(st.SocketPath, 0o700))
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 500, "gate_cleanup_failed")
	pending := round4GateState(t, f)
	if !pending.LogoutIdentityRemovalPending || pending.ProcessCleanupScopes["original"].IsZero() {
		t.Fatal("fixture did not persist successful provider logout with incomplete socket cleanup")
	}
	assertV4GateCleanupRecoveryCount(t, f, "original", 0)
	us1Must(t, os.Remove(st.SocketPath))
	requireV4GateHTTP(t, f, "/v1/gate/login", `{"wait":false}`, 200, "")
	current := round4GateState(t, f)
	if current.LogoutIdentityRemovalPending || current.Process == nil || current.Process.PID == st.Process.PID {
		t.Fatal("same-mode login reused the previous enrollment or its cleanup proof")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old enrollment is still on disk: %v", err)
	}
	assertV4GateCleanupRecoveryCount(t, f, "original", 1)
	us1Must(t, os.WriteFile(path, []byte("new fixture enrollment"), 0o600))
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verified second logout did not remove the new enrollment: %v", err)
	}
	count := 0
	for _, args := range readFakeCalls(t, st.SocketPath) {
		if slices.Equal(args, []string{"logout"}) {
			count++
		}
	}
	if count != 2 || len(v4GateEvents(t, f, "gate_cleanup_failed")) != 2 {
		t.Fatalf("got %d provider logouts or unexpected incident events", count)
	}
	assertV4GateCleanupRecoveryCount(t, f, "original", 1)
}
