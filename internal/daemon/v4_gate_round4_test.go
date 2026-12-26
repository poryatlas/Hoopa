package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

func TestV4GateRound4(t *testing.T) {
	t.Run("T101", testV4GateRestaging)
	t.Run("T102", testV4GateCommittedPreferences)
	t.Run("T103", testV4GateRejectedPreferenceProof)
	t.Run("T104", testV4GateSnapshotBindFence)
	t.Run("T105", testV4GateMissingOwnership)
	t.Run("T106", testV4GateRejectedRouteOwnership)
	t.Run("T107", testV4GateOpaqueCleanupReplay)
	t.Run("T108", testV4GateConcurrentEphemeralLogout)
	t.Run("T109", testV4GateIndependentHostExpiry)
	t.Run("T110", testV4GateShutdownWithConfigLock)
	t.Run("T111", testV4GateLiveLeasesAcrossIdentities)
	t.Run("T112", testV4GateLogoutOwner)
	t.Run("T113", testV4GateOpenAndRearmReplay)
}

func round4Userspace(t *testing.T, outbound bool) (store.TailscaleConfig, fakeTailscaleStubs) {
	t.Helper()
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaleBinary: stubs.tailscalePath, TailscaledBinary: stubs.tailscaledPath,
	}}
	if outbound {
		cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))}
	}
	return cfg, stubs
}

func round4GateState(t *testing.T, f *v4GateDaemonFixture) store.GateRuntimeState {
	t.Helper()
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	us1Must(t, err)
	return st
}

func testV4GateRestaging(t *testing.T) {
	cfg, _ := round4Userspace(t, false)
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	target := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	requireV4GateHTTP(t, f, "/v1/gate/open", fmt.Sprintf(`{"name":"literal","target":%q,"proto":"tcp","port":28581}`, target), 200, "")
	before := round4GateState(t, f)
	cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: target}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	r := contractRoute("staged", allocFreeLoopbackPort(t))
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
	injected := false
	f.server.opts.beforeApplyLock = func(context.Context) {
		injected = true
		us1Must(t, f.cfgRoot.WriteFileAtomic("subscriptions/primary.yaml", []byte("schema_version: ["), store.PrivateFileMode))
	}
	rec := f.do(http.MethodPost, "/v1/apply", "{}")
	if !injected || rec.Code != 422 || !strings.Contains(rec.Body.String(), `"starts":0`) ||
		!strings.Contains(rec.Body.String(), `"reloads":0`) {
		t.Fatalf("restaging did not reject the new invalid subscription: %d %s", rec.Code, rec.Body)
	}
	after := round4GateState(t, f)
	if after.Leases["literal"] != before.Leases["literal"] || readFakeServeState(t, before.SocketPath).TCP["28581"].TCPForward == "" {
		t.Fatal("failed restaging revoked the accepted Gate")
	}
}

func wroteUpFor(t *testing.T, socket, exit string) bool {
	t.Helper()
	return slices.ContainsFunc(readFakeCalls(t, socket), func(args []string) bool {
		return len(args) != 0 && args[0] == "up" && slices.Contains(args, "--exit-node="+exit)
	})
}

func testV4GateCommittedPreferences(t *testing.T) {
	cfg, stubs := round4Userspace(t, true)
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	sock := tailscale.GateSocketPath(f.paths)
	cfg.Userspace.Outbound.ExitNode = "100.64.0.81"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	f.server.opts.afterWAL = func(context.Context) {
		unvalidated := cfg
		unvalidated.Userspace.Outbound.ExitNode = "100.64.0.82"
		us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, unvalidated))
	}
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	if !wroteUpFor(t, sock, "100.64.0.81") || wroteUpFor(t, sock, "100.64.0.82") ||
		round4GateState(t, f).AppliedExitNode != "100.64.0.81" {
		t.Fatal("apply used a preference edit made after WAL staging")
	}
	f.server.opts.afterWAL = nil
	writeStubControl(t, stubs.controlFile, map[string]any{"up_delay": 0.5})
	cfg.Userspace.Outbound.ExitNode = "100.64.0.83"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- f.do(http.MethodPost, "/v1/apply", "{}") }()
	waitForCondition(t, time.Second, "first apply in Up", func() bool { return wroteUpFor(t, sock, "100.64.0.83") })
	cfg.Userspace.Outbound.ExitNode = "100.64.0.84"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	if rec := <-first; rec.Code != 200 {
		t.Fatalf("overlapping apply: %d %s", rec.Code, rec.Body)
	}
	if got := round4GateState(t, f).AppliedExitNode; got != "100.64.0.84" {
		t.Fatalf("older reconciliation overwrote %q", got)
	}
	// Dispatch the older committed receipt last. Its preferences must never
	// reach the CLI after the newer receipt settles.
	oldCfg := cfg
	oldCfg.Userspace.Outbound.ExitNode = "100.64.0.87"
	older := f.server.gate.CommitApply(tailscale.ApplyInputs{Tailscale: oldCfg}, nil)
	newer := f.server.gate.CommitApply(tailscale.ApplyInputs{Tailscale: cfg}, nil)
	us1Must(t, f.server.gate.ReconcileAfterApply(t.Context(), newer))
	us1Must(t, f.server.gate.ReconcileAfterApply(t.Context(), older))
	if wroteUpFor(t, sock, "100.64.0.87") {
		t.Fatal("superseded reconciliation dispatched stale preferences")
	}
}

func testV4GateRejectedPreferenceProof(t *testing.T) {
	cfg, stubs := round4Userspace(t, true)
	cfg.Userspace.Outbound.ExitNode = "100.64.0.85"
	writeStubControl(t, stubs.controlFile, map[string]any{"exit_node_status": map[string]any{
		"ID": "before", "TailscaleIPs": []string{"100.64.0.85"}, "Online": true,
	}})
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	waitForCondition(t, 2*time.Second, "verified original SOCKS policy", func() bool {
		return f.server.gate.StatusSummary(t.Context())["outbound_active"] == true
	})
	path := filepath.Join(f.paths.StateDir, store.GateStateFile)
	us1Must(t, os.Chmod(path, 0o644))
	cfg.Userspace.Outbound.ExitNode = "100.64.0.86"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "gate_reconcile_error")
	checkDenied := func() {
		t.Helper()
		conn, err := net.DialTimeout("tcp", cfg.Userspace.Outbound.Listen, time.Second)
		us1Must(t, err)
		defer conn.Close()
		us1Must(t, conn.SetDeadline(time.Now().Add(time.Second)))
		_, err = conn.Write([]byte{5, 1, 0, 5, 1, 0, 1, 1, 1, 1, 1, 0, 80})
		us1Must(t, err)
		reply := make([]byte, 12)
		_, err = io.ReadFull(conn, reply)
		us1Must(t, err)
		if reply[3] != 2 {
			t.Fatalf("unverified CONNECT returned %x", reply)
		}
	}
	checkDenied()
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"denied","target":"127.0.0.1:3030"}`, 500, "gate_state_unavailable")
	f.do(http.MethodGet, "/v1/gate/status", "")
	select {
	case <-time.After(600 * time.Millisecond):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	checkDenied()
	writeStubControl(t, stubs.controlFile, map[string]any{"exit_node_status": map[string]any{
		"ID": "after", "TailscaleIPs": []string{"100.64.0.86"}, "Online": true,
	}})
	us1Must(t, os.Chmod(path, 0o600))
	waitForCondition(t, 3*time.Second, "verified committed exit after ownership repair", func() bool {
		return f.server.gate.StatusSummary(t.Context())["outbound_active"] == true &&
			wroteUpFor(t, tailscale.GateSocketPath(f.paths), "100.64.0.86")
	})
}

func testV4GateSnapshotBindFence(t *testing.T) {
	t.Run("restart controller", func(t *testing.T) {
		f, stubs, sock := newV4OfflineHostGate(t)
		useV4GateMockMihomo(t, f)
		us1Must(t, f.server.gate.StopScheduler(t.Context()))
		requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
		cfg, err := store.LoadConfig(f.cfgRoot)
		us1Must(t, err)
		target := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
		requireV4GateHTTP(t, f, "/v1/gate/open", fmt.Sprintf(`{"name":"controller","target":%q,"proto":"tcp","port":28582}`, target), 200, "")
		cfg.Core.ControllerListen = target
		us1Must(t, store.WriteConfig(f.cfgRoot, cfg))
		old, err := core.ReadRuntime(f.server.state)
		us1Must(t, err)
		writeStubControl(t, stubs.controlFile, map[string]any{"remove_error_ports": []string{"28582"}})
		requireV4GateHTTP(t, f, "/v1/core/restart", "{}", 500, "gate_cleanup_failed")
		current, err := core.ReadRuntime(f.server.state)
		us1Must(t, err)
		if current.PID != old.PID || readFakeServeState(t, sock).TCP["28582"].TCPForward == "" {
			t.Fatal("failed removal changed the active controller")
		}
		writeStubControl(t, stubs.controlFile, map[string]any{"remove_delay_ports": map[string]float64{"28582": 0.4}})
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() { result <- f.do(http.MethodPost, "/v1/core/restart", "{}") }()
		waitForCondition(t, time.Second, "retrying old mapping", func() bool {
			return countGateRemoval(t, sock, "28582") >= 2
		})
		requireV4GateHTTP(t, f, "/v1/gate/open", fmt.Sprintf(`{"name":"race","target":%q,"proto":"tcp","port":28583}`, target), 422, "gate_target_forbidden")
		if rec := <-result; rec.Code != 200 || readFakeServeState(t, sock).TCP["28582"].TCPForward != "" {
			t.Fatalf("controller restart did not revoke the Gate: %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("rollback fenced port", func(t *testing.T) {
		f, stubs, _ := newV4OfflineHostGate(t)
		useV4GateMockMihomo(t, f)
		us1Must(t, f.server.gate.StopScheduler(t.Context()))
		r := contractRoute("work", allocFreeLoopbackPort(t))
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
		requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
		requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"fenced","route":"work","port":28584}`, 200, "")
		writeStubControl(t, stubs.controlFile, map[string]any{"remove_error_ports": []string{"28584"}})
		requireV4GateHTTP(t, f, "/v1/core/stop", "{}", 200, "")
		requireV4GateHTTP(t, f, "/v1/rollback", "{}", 409, "gate_conflict")
		if runtime, err := core.ReadRuntime(f.server.state); err != nil || runtime != nil {
			t.Fatalf("rollback started a core on a fenced port: %+v %v", runtime, err)
		}
	})
	t.Run("rollback with concurrent open", func(t *testing.T) {
		f, stubs, sock := newV4OfflineHostGate(t)
		useV4GateMockMihomo(t, f)
		us1Must(t, f.server.gate.StopScheduler(t.Context()))
		requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
		// Seed a verified snapshot whose listener is absent from desired and
		// live publications, so a conflicting Open reaches the bind fence.
		r := contractRoute("restored", allocFreeLoopbackPort(t))
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
		secret, err := store.ReadCoreSecret(f.server.state)
		us1Must(t, err)
		lock, err := f.paths.LockConfigContext(t.Context(), false)
		us1Must(t, err)
		candidate, err := f.server.compile(lock, secret)
		us1Must(t, lock.Close())
		us1Must(t, err)
		us1Must(t, store.StageSnapshot(f.server.state, "1234567890abcdef", candidate.Manifest, candidate.YAML))
		provenance, err := store.StageProvenance(f.server.state, candidate.Provenance)
		us1Must(t, err)
		f.server.current.LKGSnapshotID = candidate.Manifest.SnapshotID
		f.server.current.LKGProvenanceID = provenance
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion})
		open := func(name string, port int) string {
			return fmt.Sprintf(`{"name":%q,"target":"127.0.0.1:%d","proto":"tcp","port":%d}`, name, r.ListenPort, port)
		}
		requireV4GateHTTP(t, f, "/v1/gate/open", open("before", 28595), 200, "")
		writeStubControl(t, stubs.controlFile, map[string]any{"remove_delay_ports": map[string]float64{"28595": 0.6}})
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() { result <- f.do(http.MethodPost, "/v1/rollback", "{}") }()
		waitForCondition(t, time.Second, "rollback revoking existing literal", func() bool {
			return countGateRemoval(t, sock, "28595") == 1
		})
		requireV4GateHTTP(t, f, "/v1/gate/open", open("concurrent", 28598), 409, "gate_conflict")
		if rec := <-result; rec.Code != 200 || len(readFakeServeState(t, sock).TCP) != 0 {
			t.Fatalf("rollback bound with an unresolved Gate: %d %s", rec.Code, rec.Body)
		}
	})
}

func testV4GateMissingOwnership(t *testing.T) {
	f, _, sock := newV4OfflineHostGate(t)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	port := allocFreeLoopbackPort(t)
	open := fmt.Sprintf(`{"name":"original","target":"127.0.0.1:%d","proto":"tcp","port":28585}`, port)
	requireV4GateHTTP(t, f, "/v1/gate/open", open, 200, "")
	file := filepath.Join(f.paths.StateDir, store.GateStateFile)
	saved, err := os.ReadFile(file)
	us1Must(t, err)
	us1Must(t, os.Remove(file))
	summary := f.server.gate.StatusSummary(t.Context())
	if summary["active_gate_leases"] != nil || !slices.Contains(summary["advisories"].([]string), "gate_state_unavailable") {
		t.Fatalf("unlink was reported as known ownership: %v", summary)
	}
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"second","target":"127.0.0.1:3030"}`, 500, "gate_state_unavailable")
	requireV4GateHTTP(t, f, "/v1/gate/extend", `{"name":"original","ttl":"1m"}`, 500, "gate_state_unavailable")
	requireV4GateHTTP(t, f, "/v1/gate/login", `{"wait":false}`, 500, "gate_state_unavailable")
	r := contractRoute("replacement", port)
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 409, "gate_conflict")
	us1Must(t, f.server.gate.Shutdown(t.Context()))
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) || readFakeServeState(t, sock).TCP["28585"].TCPForward != "" {
		t.Fatalf("verified cleanup did not preserve the missing record: %v", err)
	}
	us1Must(t, os.WriteFile(file, saved, 0o600))
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"second","target":"127.0.0.1:3030"}`, 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/close", `{"all":true}`, 200, "")
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clean final close retained the state file: %v", err)
	}
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"fresh","target":"127.0.0.1:3030"}`, 200, "")
}

func testV4GateRejectedRouteOwnership(t *testing.T) {
	for _, reason := range []string{"route_unavailable", "route_port_changed", "circuit_breaker"} {
		t.Run(reason, func(t *testing.T) {
			f, _, sock := newV4OfflineHostGate(t)
			us1Must(t, f.server.gate.StopScheduler(t.Context()))
			r := store.ActiveRouteState{Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18667, Status: "available"}
			f.server.publishedRuntime.Store(&store.RuntimeState{Routes: map[string]store.ActiveRouteState{"work": r}})
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"routed","route":"work","port":28586}`, 200, "")
			rejected := []byte("{invalid ownership")
			us1Must(t, f.server.state.WriteFileAtomic(store.GateStateFile, rejected, 0o600))
			cold := tailscale.NewManager(f.paths, f.server.state, nil, nil)
			if err := cold.RevokeRouteLeases(t.Context(), "work", reason); err == nil ||
				readFakeServeState(t, sock).TCP["28586"].TCPForward == "" {
				t.Fatal("cold manager acted without verified ownership")
			}
			switch reason {
			case "route_unavailable":
				f.server.publishedRuntime.Store(&store.RuntimeState{})
				us1Must(t, f.server.gate.RevokeUnavailableRoutes(t.Context(), nil))
			case "route_port_changed":
				r.ListenPort++
				f.server.publishedRuntime.Store(&store.RuntimeState{Routes: map[string]store.ActiveRouteState{"work": r}})
				f.server.gate.StartScheduler(t.Context())
				waitForCondition(t, 2*time.Second, "rejected-record revocation by scheduler", func() bool {
					return len(v4GateEvents(t, f, "gate_closed")) == 1
				})
			case "circuit_breaker":
				us1Must(t, f.server.gate.RevokeRouteLeases(t.Context(), "work", reason))
			}
			assertV4GateEvent(t, f, "gate_closed", "routed", reason)
			data, err := f.server.state.ReadFile(store.GateStateFile)
			us1Must(t, err)
			if string(data) != string(rejected) || readFakeServeState(t, sock).TCP["28586"].TCPForward != "" {
				t.Fatal("rejected file was modified or mapping survived verified revocation")
			}
		})
	}
}

func countGateRemoval(t *testing.T, socket, port string) int {
	t.Helper()
	return len(slices.DeleteFunc(readFakeCalls(t, socket), func(args []string) bool {
		return !slices.Contains(args, "--tcp="+port) || !slices.Contains(args, "off")
	}))
}

func testV4GateConcurrentEphemeralLogout(t *testing.T) {
	for _, expire := range []bool{false, true} {
		t.Run(fmt.Sprintf("expire=%t", expire), func(t *testing.T) {
			cfg, stubs := round4Userspace(t, false)
			cfg.Userspace.IdentityMode = "ephemeral"
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			sock := tailscale.GateSocketPath(f.paths)
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"last","target":"127.0.0.1:3030","proto":"tcp","port":28587,"ttl":"1m"}`, 200, "")
			writeStubControl(t, stubs.controlFile, map[string]any{"reset_delay": 0.8})
			loggedOut := make(chan *httptest.ResponseRecorder, 1)
			go func() { loggedOut <- f.do(http.MethodPost, "/v1/gate/logout", "{}") }()
			waitForCondition(t, time.Second, "logout resetting Serve", func() bool {
				return slices.ContainsFunc(readFakeCalls(t, sock), func(args []string) bool { return slices.Equal(args, []string{"serve", "reset"}) })
			})
			event := "gate_closed"
			if expire {
				f.advanceClock(time.Minute)
				event = "gate_expired"
			} else {
				requireV4GateHTTP(t, f, "/v1/gate/close", `{"name":"last"}`, 409, "gate_conflict")
			}
			waitForCondition(t, 2*time.Second, "ephemeral mapping unreachable", func() bool {
				return readFakeServeState(t, sock).TCP["28587"].TCPForward == ""
			})
			if rec := <-loggedOut; rec.Code != 200 {
				t.Fatalf("logout: %d %s", rec.Code, rec.Body)
			}
			if len(v4GateEvents(t, f, event)) != 1 || len(v4GateEvents(t, f, "gate_closed"))+len(v4GateEvents(t, f, "gate_expired")) != 1 {
				t.Fatal("overlapping teardown lost or duplicated a lease transition")
			}
		})
	}
}

func testV4GateIndependentHostExpiry(t *testing.T) {
	for _, sibling := range []bool{false, true} {
		t.Run(fmt.Sprintf("sibling=%t", sibling), func(t *testing.T) {
			f, stubs, sock := newV4OfflineHostGate(t)
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"expiry","target":"127.0.0.1:3030","proto":"tcp","port":28588,"ttl":"1m"}`, 200, "")
			writeStubControl(t, stubs.controlFile, map[string]any{"remove_delay_ports": map[string]float64{"28588": 0.48, "28589": 1.4}})
			closed := make(chan *httptest.ResponseRecorder, 1)
			if sibling {
				requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"manual","target":"127.0.0.1:3031","proto":"tcp","port":28589,"ttl":"5m"}`, 200, "")
				go func() { closed <- f.do(http.MethodPost, "/v1/gate/close", `{"name":"manual"}`) }()
				waitForCondition(t, time.Second, "manual removal in progress", func() bool { return countGateRemoval(t, sock, "28589") == 1 })
			}
			f.advanceClock(time.Minute)
			waitForCondition(t, 1200*time.Millisecond, "480ms expiry off completes on first attempt", func() bool {
				return readFakeServeState(t, sock).TCP["28588"].TCPForward == "" && len(v4GateEvents(t, f, "gate_expired")) == 1
			})
			if sibling {
				if rec := <-closed; rec.Code != 200 {
					t.Fatalf("manual close: %d %s", rec.Code, rec.Body)
				}
			}
			if countGateRemoval(t, sock, "28588") != 1 || slices.ContainsFunc(readFakeCalls(t, sock), func(args []string) bool {
				return slices.Equal(args, []string{"serve", "reset"})
			}) {
				t.Fatal("host expiry retried or used Serve reset")
			}
		})
	}
}

func testV4GateShutdownWithConfigLock(t *testing.T) {
	for _, tc := range []struct {
		mode string
		fail bool
	}{{"host", false}, {"userspace", false}, {"host", true}, {"userspace", true}} {
		t.Run(fmt.Sprintf("%s/fail=%t", tc.mode, tc.fail), func(t *testing.T) {
			cfg, stubs := round4Userspace(t, false)
			cfg.Mode = tc.mode
			if tc.mode == "host" {
				cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
				listener, err := net.Listen("unix", cfg.Gate.HostSocket)
				us1Must(t, err)
				defer listener.Close()
			}
			home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
			d := startGateDaemonProcess(t, home, listen, paths)
			d.api(t, http.MethodPost, "/v1/gate/open", `{"name":"locked","target":"127.0.0.1:3030","proto":"tcp","port":28590}`, 200)
			socket := cfg.Gate.HostSocket
			if tc.mode == "userspace" {
				socket = tailscale.GateSocketPath(paths)
			}
			want := 200
			if tc.fail {
				want = 500
				if tc.mode == "host" {
					writeStubControl(t, stubs.controlFile, map[string]any{"remove_error_ports": []string{"28590"}})
				} else {
					writeStubControl(t, stubs.controlFile, map[string]any{"down_error": "fixture provider failure"})
				}
			}
			lock, err := paths.LockConfigContext(t.Context(), true)
			us1Must(t, err)
			defer lock.Close()
			start := time.Now()
			body := d.api(t, http.MethodPost, "/v1/daemon/stop", "{}", want)
			d.wait(t, !tc.fail)
			if time.Since(start) > 4*time.Second || tc.fail && !strings.Contains(body, "gate_cleanup_failed") {
				t.Fatalf("contended shutdown exceeded teardown budget or lost the provider error: %s", body)
			}
			if tc.mode == "userspace" {
				if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("private socket survived shutdown: %v", err)
				}
			}
			if (!tc.fail || tc.mode == "userspace") && readFakeServeState(t, socket).TCP["28590"].TCPForward != "" {
				t.Fatal("verified mapping survived shutdown under config lock")
			}
		})
	}
}

func testV4GateLiveLeasesAcrossIdentities(t *testing.T) {
	cfg, _ := round4Userspace(t, true)
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	sock := tailscale.GateSocketPath(f.paths)
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"original","target":"127.0.0.1:3030","proto":"tcp","port":28591,"ttl":"1m"}`, 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"stays","target":"127.0.0.1:3031","proto":"tcp","port":28592,"ttl":"5m"}`, 200, "")
	cfg.Userspace.IdentityMode = "ephemeral"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	if st := round4GateState(t, f); st.IdentityMode != "ephemeral" || len(st.Leases) != 2 ||
		readFakeServeState(t, sock).TCP["28591"].TCPForward == "" {
		t.Fatalf("live leases did not survive ephemeral restart: %+v", st)
	}
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"sibling","target":"127.0.0.1:3032","proto":"tcp","port":28593,"ttl":"5m"}`, 200, "")
	f.advanceClock(time.Minute)
	waitForCondition(t, 2*time.Second, "original lease expires", func() bool {
		return readFakeServeState(t, sock).TCP["28591"].TCPForward == "" && len(v4GateEvents(t, f, "gate_expired")) == 1
	})
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"original","target":"127.0.0.1:3033","proto":"tcp","port":28594,"ttl":"5m"}`, 200, "")
	cfg.Userspace.IdentityMode = "persistent"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	if st := round4GateState(t, f); len(st.Leases) != 3 || st.Leases["original"].Port != 28594 ||
		readFakeServeState(t, sock).TCP["28591"].TCPForward != "" {
		t.Fatalf("returning to original identity resurrected a stale lease: %+v", st)
	}
	cfg.Userspace.IdentityMode = "ephemeral"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/close", `{"all":true}`, 200, "")
	cfg.Userspace.IdentityMode = "persistent"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	if st := round4GateState(t, f); len(st.Leases) != 0 || len(readFakeServeState(t, sock).TCP) != 0 {
		t.Fatal("identity restart resurrected closed mappings")
	}
}

func testV4GateLogoutOwner(t *testing.T) {
	cfg, _ := round4Userspace(t, false)
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"owner","target":"127.0.0.1:3030"}`, 200, "")
	st := round4GateState(t, f)
	identity := filepath.Join(tailscale.GateStateDir(f.paths), "tailscaled.state")
	us1Must(t, os.WriteFile(identity, []byte("persistent fixture identity"), 0o600))
	us1Must(t, os.Remove(st.SocketPath))
	us1Must(t, os.Mkdir(st.SocketPath, 0o700))
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 500, "gate_cleanup_failed")
	us1Must(t, os.Remove(st.SocketPath))
	cfg.Userspace.IdentityMode = "ephemeral"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/gate/login", `{"wait":false}`, 200, "")
	before := len(readFakeCalls(t, st.SocketPath))
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	current := round4GateState(t, f)
	if current.DeferredProcessCleanup["persistent"].Scopes["owner"].IsZero() ||
		!slices.ContainsFunc(readFakeCalls(t, st.SocketPath)[before:], func(args []string) bool { return slices.Equal(args, []string{"logout"}) }) {
		t.Fatalf("ephemeral logout missed its command or lost persistent evidence: %+v", current)
	}
	assertV4GateCleanupRecoveryCount(t, f, "owner", 0)
	cfg.Userspace.IdentityMode = "persistent"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	assertV4GateCleanupRecoveryCount(t, f, "owner", 1)
	if _, err := os.Stat(identity); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verified persistent cleanup retained saved identity: %v", err)
	}
}
