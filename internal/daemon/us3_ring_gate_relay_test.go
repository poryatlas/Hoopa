package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type labSleepMonitor struct {
	mu        sync.Mutex
	supported bool
	starts    int
	preSleep  func(context.Context) error
	wake      func()
}

func (m *labSleepMonitor) Supported() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.supported
}

func (m *labSleepMonitor) Start(ctx context.Context, onPreSleep func(context.Context) error, onWake func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.supported {
		return platform.ErrPreSleepUnproven
	}
	m.starts++
	m.preSleep = onPreSleep
	m.wake = onWake
	return nil
}

func (m *labSleepMonitor) triggerPreSleep(ctx context.Context) error {
	m.mu.Lock()
	fn := m.preSleep
	m.mu.Unlock()
	if fn == nil {
		return errors.New("preSleep callback not registered")
	}
	return fn(ctx)
}

func (m *labSleepMonitor) triggerWake() {
	m.mu.Lock()
	fn := m.wake
	m.mu.Unlock()
	if fn != nil {
		fn()
	}
}

type labGateTarget struct {
	addr    string
	port    uint16
	hits    atomic.Int64
	streams atomic.Int64
}

func startLabGateTarget(t *testing.T, label string) *labGateTarget {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	target := &labGateTarget{
		addr: ln.Addr().String(),
		port: uint16(ln.Addr().(*net.TCPAddr).Port),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /id", func(w http.ResponseWriter, r *http.Request) {
		target.hits.Add(1)
		_, _ = io.WriteString(w, label)
	})
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
		target.streams.Add(1)
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		tick := time.NewTicker(40 * time.Millisecond)
		defer tick.Stop()
		for i := 1; ; i++ {
			if _, err := fmt.Fprintln(w, i); err != nil {
				return
			}
			flusher.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
			}
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); ln.Close() })
	return target
}

func udpPortBindable(port uint16) bool {
	c4, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return false
	}
	defer c4.Close()
	c6, err := net.ListenUDP("udp6", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return false
	}
	defer c6.Close()
	return true
}

func distinctUDPPorts(t *testing.T, n int, avoid ...uint16) []uint16 {
	t.Helper()
	blocked := make(map[uint16]bool, len(avoid))
	for _, p := range avoid {
		if p != 0 {
			blocked[p] = true
		}
	}
	var held []io.Closer
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	ports := make([]uint16, 0, n)
	for len(ports) < n {
		c4, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
		us1Must(t, err)
		port := uint16(c4.LocalAddr().(*net.UDPAddr).Port)
		if port < 1024 || blocked[port] {
			_ = c4.Close()
			continue
		}
		c6, err := net.ListenUDP("udp6", &net.UDPAddr{Port: int(port)})
		if err != nil {
			_ = c4.Close()
			continue
		}
		blocked[port] = true
		held = append(held, c4, c6)
		ports = append(ports, port)
	}
	return ports
}

type us3GateDTO struct {
	Name              string `json:"name"`
	LeaseID           string `json:"lease_id"`
	LeaseRevision     uint64 `json:"lease_revision"`
	State             string `json:"state"`
	Target            string `json:"target"`
	Port              uint16 `json:"port"`
	ExpiresAt         string `json:"expires_at"`
	ActiveConnections uint64 `json:"active_connections"`
	Counts            struct {
		Accepted       uint64            `json:"accepted"`
		Allowed        uint64            `json:"allowed"`
		RejectedByCode map[string]uint64 `json:"rejected_by_code"`
		TargetFailures uint64            `json:"target_failures"`
		AppRXBytes     uint64            `json:"app_rx_bytes"`
		AppTXBytes     uint64            `json:"app_tx_bytes"`
	} `json:"counts"`
}

type us3RelayStatusDTO struct {
	Configured          bool    `json:"configured"`
	Effective           *bool   `json:"effective"`
	Authorized          *bool   `json:"authorized"`
	Bound               *bool   `json:"bound"`
	Active              *bool   `json:"active"`
	ReportedUDPPort     *uint16 `json:"reported_udp_port"`
	AllocatedCount      *uint64 `json:"allocated_count"`
	ActiveCount         *uint64 `json:"active_count"`
	PacketsTXDelta      *uint64 `json:"packets_tx_delta"`
	OverlayBytesTXDelta *uint64 `json:"overlay_bytes_tx_delta"`
	Observation         struct {
		Freshness  string `json:"freshness"`
		Confidence string `json:"confidence"`
		Coverage   string `json:"coverage"`
	} `json:"observation"`
	Revocation wire.RelayRevocation `json:"revocation"`
}

type us3RingStatusDTO struct {
	Phase      string            `json:"phase"`
	Mode       *string           `json:"mode"`
	StopReason *string           `json:"stop_reason"`
	Effective  wire.Capabilities `json:"effective"`
	Plugin     struct {
		State string `json:"state"`
	} `json:"plugin"`
	Relay us3RelayStatusDTO `json:"relay"`
}

func boolTrue(p *bool) bool  { return p != nil && *p }
func boolFalse(p *bool) bool { return p != nil && !*p }

func pumpMockStream(ctx context.Context, chunks chan string) {
	go func() {
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for i := 1; ; i++ {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			select {
			case <-ctx.Done():
				return
			case chunks <- fmt.Sprintf("%d\n", i):
			}
		}
	}()
}

func TestUS3RingGateRelay(t *testing.T) {
	l := newRingLabWithOptions(t, ringLabOptions{
		gatePeers:    "n-admin,n-phone,n-work",
		sleepMonitor: platform.PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "missing.sock")},
	})

	discovery, err := l.discovery()
	us1Must(t, err)
	controlPort := netip.MustParseAddrPort(discovery.Listen).Port()
	controllerPort := netip.MustParseAddrPort(l.cfg.Core.ControllerListen).Port()
	_, pub := l.publication()
	bridgePort := pub.bridge.Binding().Address.Port()

	echoTarget := startLabGateTarget(t, "GATE-ECHO")
	expTarget := startLabGateTarget(t, "GATE-EXPIRY")
	guardTarget := startLabGateTarget(t, "GATE-GUARD")

	tcpExtra := us1Ports(t, 4)
	gatePort, expGatePort, layer3Port, guardGatePort := tcpExtra[0], tcpExtra[1], tcpExtra[2], tcpExtra[3]

	udpPorts := distinctUDPPorts(t, 3,
		controlPort, controllerPort, bridgePort,
		l.daily, l.pinned, l.stream,
		echoTarget.port, expTarget.port, guardTarget.port,
		gatePort, expGatePort, layer3Port, guardGatePort,
	)
	nodeUDPPort, relayPort, dirtyRelayPort := udpPorts[0], udpPorts[1], udpPorts[2]

	baseRingExtra := fmt.Sprintf(`inbound:
  default_ttl: 10m
  max_ttl: 1h
  warn_before: 30s
  allow_peers: [n-admin, n-phone]
  presets:
    echo:
      target: %s
      port: %d
      ttl: 5m
      allow_peers: [n-work]
      allow_tags: [tag:ops]
relay:
  port: %d
  static_endpoints: ["198.51.100.10:%d"]
`, echoTarget.addr, gatePort, relayPort, relayPort)

	l.configWithNode("[n-db]", nodeUDPPort, baseRingExtra)
	// Confirm compiler validates the full US3 ring.yaml without reloading Mihomo.
	l.cliJSON(0, "apply", "--dry-run")

	baselinePID := l.record().ProcessIdentity
	baselineReloads := l.reloads.Load()
	baselinePub, err := store.ReadRuntimeState(l.state, l.paths.ConfigDir)
	us1Must(t, err)

	assertNoMihomoChange := func(label string, wantPID interface{}, wantGen uint64, wantSnap string, wantReloads int64) {
		t.Helper()
		curPub, err := store.ReadRuntimeState(l.state, l.paths.ConfigDir)
		us1Must(t, err)
		if curPub.Generation != wantGen || curPub.ActiveSnapshotID != wantSnap || l.record().ProcessIdentity != wantPID || l.reloads.Load() != wantReloads {
			t.Fatalf("%s mutated Mihomo: pid=%+v want=%+v gen=%d/%d snap=%s/%s reloads=%d/%d",
				label, l.record().ProcessIdentity, wantPID, curPub.Generation, wantGen, curPub.ActiveSnapshotID, wantSnap, l.reloads.Load(), wantReloads)
		}
	}
	if result := l.apply(0, 0); result.Action != "applied" {
		t.Fatalf("initial Ring configuration apply action = %q, want applied", result.Action)
	}
	assertNoMihomoChange("initial Ring configuration apply", baselinePID, baselinePub.Generation, baselinePub.ActiveSnapshotID, baselineReloads)

	// Start ONE continuous unrelated proxy stream across the entire test.
	pumpMockStream(t.Context(), l.proxy.chunks)
	unrelatedA, unrelatedAEnded := l.frames(l.stream, "stream.fixture.test")

	// Enroll single identity H in bidirectional (110) mode using default production SleepMonitor (nil/unsupported).
	upRaw, exit := l.command("ring", "up", "--mode", "bidirectional", "--for", "1h")
	var upReply us1RPC
	us1Must(t, json.Unmarshal(upRaw, &upReply))
	if exit == 6 && upReply.Error != nil && upReply.Error.Code == "needs_login" {
		l.cliJSON(0, "ring", "login", "--confirm-tailnet", "tn-example")
		v2MihomoEventually(t, "ring login confirmed", func() bool {
			_, code := l.command("ring", "status", "--require-ready")
			return code == 0
		})
	} else if exit != 0 {
		t.Fatalf("ring up bidirectional exit %d: %s", exit, upRaw)
	}
	l.cliJSON(0, "ring", "status", "--require-ready")
	h := l.identity()
	t.Logf("enrolled single managed identity H stable_id=%s alongside %d fixed lab peers", h.ID, len(l.Peers))
	l.audit()

	// Verify daily routes ring: auto before switching selector to ring.
	l.expect(l.daily, dbAlias, "PEER")
	l.expect(l.daily, selectedAlias, "PROXY")
	l.selectDaily("ring", "PEER")

	// =========================================================================
	// Subtest 1: SC-002 Simultaneous Four-Path Concurrency & Single Identity
	// =========================================================================
	var echoLease us3GateDTO
	t.Run("SC002_SimultaneousFourPathConcurrency", func(t *testing.T) {
		status, reply := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "echo",
			"allow_peers":              []string{"n-admin", "n-phone"},
		})
		if status != http.StatusCreated || !reply.OK {
			t.Fatalf("open preset echo status=%d err=%+v", status, reply.Error)
		}
		var opened struct {
			Lease us3GateDTO `json:"lease"`
		}
		us1Must(t, json.Unmarshal(reply.Data, &opened))
		echoLease = opened.Lease
		if echoLease.LeaseID == "" || echoLease.LeaseRevision != 1 || echoLease.Port != gatePort {
			t.Fatalf("unexpected echo lease: %+v", echoLease)
		}

		// Launch ALL FOUR Ring paths concurrently (+ 5th unrelated stream already running).
		p1Count, p1End := l.frames(l.daily, dbAlias)        // Path 1: ring: auto
		p2Count, p2End := l.frames(l.daily, selectedAlias)  // Path 2: selector ring
		p3Count, p3End := l.frames(l.pinned, dbName)        // Path 3: pinned target: ring
		p4Count, p4End := l.gateFrames("n-admin", gatePort) // Path 4: inbound TCP Gate

		v2MihomoEventually(t, "all 4 concurrent paths reach >=10 frames", func() bool {
			return p1Count.Load() >= 10 && p2Count.Load() >= 10 && p3Count.Load() >= 10 && p4Count.Load() >= 10
		})
		for name, ch := range map[string]<-chan time.Time{
			"ring-auto": p1End, "selector-ring": p2End, "pinned-ring": p3End, "inbound-gate": p4End, "unrelated": unrelatedAEnded,
		} {
			select {
			case <-ch:
				t.Fatalf("concurrent stream %s terminated unexpectedly", name)
			default:
			}
		}

		if got := l.identity(); got != h {
			t.Fatalf("managed identity drifted: got %+v want %+v", got, h)
		}
		assertNoMihomoChange("SC-002 four-path concurrency", baselinePID, baselinePub.Generation, baselinePub.ActiveSnapshotID, baselineReloads)
		t.Logf("SC-002 4-path concurrent frames: ring_auto=%d selector_ring=%d pinned_ring=%d inbound_gate=%d unrelated=%d dropped=0 identities=1",
			p1Count.Load(), p2Count.Load(), p3Count.Load(), p4Count.Load(), unrelatedA.Load())
	})

	// =========================================================================
	// Subtest 2: Gate Security, 3-Layer WhoIs, Prohibited Ports, CAS & Expiry
	// =========================================================================
	t.Run("GateSecurity_WhoIs_ProhibitedPorts_CAS_Expiry", func(t *testing.T) {
		// Open the 1m expiry Gate early so its real 60s TTL counts down while we run other checks.
		expStatus, expReply := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "exp-gate",
			"target":                   expTarget.addr,
			"port":                     expGatePort,
			"ttl":                      "1m",
			"allow_peers":              []string{"n-admin"},
		})
		if expStatus != http.StatusCreated || !expReply.OK {
			t.Fatalf("open exp-gate status=%d err=%+v", expStatus, expReply.Error)
		}
		var expOpened struct {
			Lease us3GateDTO `json:"lease"`
		}
		us1Must(t, json.Unmarshal(expReply.Data, &expOpened))
		expExpiry, err := time.Parse(time.RFC3339Nano, expOpened.Lease.ExpiresAt)
		us1Must(t, err)
		expCount, expEnded := l.gateFrames("n-admin", expGatePort)

		// --- 2a. 3-Layer WhoIs intersection (OR within layer, AND across layers) + Audit ---
		// echo has:
		//   Global:     allow_peers=[n-admin, n-phone]
		//   Preset:     allow_peers=[n-work], allow_tags=[tag:ops]  (n-admin has tag:ops)
		//   Invocation: allow_peers=[n-admin, n-phone]
		// Intersection = {n-admin} ONLY.
		hitsBefore := echoTarget.hits.Load()
		if code, body := l.gateFetch("n-admin", gatePort); code != http.StatusOK || body != "GATE-ECHO" {
			t.Fatalf("authorized peer n-admin failed: status=%d body=%q", code, body)
		}
		if echoTarget.hits.Load() != hitsBefore+1 {
			t.Fatalf("expected echo target hit increment")
		}
		hitsAfterAdmin := echoTarget.hits.Load()
		for _, deniedPeer := range []string{"n-phone", "n-work"} {
			if code, body := l.gateFetch(deniedPeer, gatePort); code == http.StatusOK {
				t.Fatalf("unauthorized peer %s reached Gate: body=%q", deniedPeer, body)
			}
		}
		if echoTarget.hits.Load() != hitsAfterAdmin {
			t.Fatalf("unauthorized peer reached local target server: hits %d -> %d", hitsAfterAdmin, echoTarget.hits.Load())
		}

		// Also prove layer-3-only narrowing: Global allows [n-admin, n-phone], Preset omitted, Invocation allows ONLY [n-admin].
		l3Status, l3Reply := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "layer3",
			"target":                   echoTarget.addr,
			"port":                     layer3Port,
			"ttl":                      "5m",
			"allow_peers":              []string{"n-admin"},
		})
		if l3Status != http.StatusCreated || !l3Reply.OK {
			t.Fatalf("open layer3 gate status=%d err=%+v", l3Status, l3Reply.Error)
		}
		if code, body := l.gateFetch("n-admin", layer3Port); code != http.StatusOK || body != "GATE-ECHO" {
			t.Fatalf("layer3 n-admin failed: status=%d body=%q", code, body)
		}
		if code, _ := l.gateFetch("n-phone", layer3Port); code == http.StatusOK {
			t.Fatalf("layer3 allowed n-phone despite invocation restriction")
		}
		var l3Opened struct {
			Lease us3GateDTO `json:"lease"`
		}
		us1Must(t, json.Unmarshal(l3Reply.Data, &l3Opened))
		closeStatus, closeReply := l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
			"request_id": testRingRequestID(),
			"lease_id":   l3Opened.Lease.LeaseID,
		})
		if closeStatus != http.StatusOK || !closeReply.OK {
			t.Fatalf("close layer3 status=%d err=%+v", closeStatus, closeReply.Error)
		}

		// Confirm GET /v2/ring/audit reflects verified state and peer_denied counts on echo.
		v2MihomoEventually(t, "audit reflects peer_denied >= 2 on echo", func() bool {
			auditStatus, auditReply := l.ringAPI(http.MethodGet, "audit", nil)
			if auditStatus != http.StatusOK || !auditReply.OK {
				return false
			}
			var report struct {
				Verified bool         `json:"verified"`
				Gates    []us3GateDTO `json:"gates"`
				Issues   []any        `json:"issues"`
			}
			if json.Unmarshal(auditReply.Data, &report) != nil || !report.Verified || len(report.Issues) != 0 {
				return false
			}
			for _, g := range report.Gates {
				if g.LeaseID == echoLease.LeaseID && g.Counts.Allowed >= 1 && g.Counts.RejectedByCode["peer_denied"] >= 2 {
					return true
				}
			}
			return false
		})

		// --- 2b. Prohibited-port exclusion ---
		prohibitedCases := []struct {
			name   string
			target string
			port   uint16
		}{
			{"hoopa-control", fmt.Sprintf("127.0.0.1:%d", controlPort), layer3Port},
			{"mihomo-daily", fmt.Sprintf("127.0.0.1:%d", l.daily), layer3Port},
			{"mihomo-pinned", fmt.Sprintf("127.0.0.1:%d", l.pinned), layer3Port},
			{"mihomo-controller", fmt.Sprintf("127.0.0.1:%d", controllerPort), layer3Port},
			{"ring-bridge", fmt.Sprintf("127.0.0.1:%d", bridgePort), layer3Port},
			{"node-udp-port", fmt.Sprintf("127.0.0.1:%d", nodeUDPPort), layer3Port},
			{"relay-udp-port", fmt.Sprintf("127.0.0.1:%d", relayPort), layer3Port},
			{"non-loopback", "192.0.2.1:8080", layer3Port},
			{"reserved-listen-port", echoTarget.addr, l.daily},
		}
		for _, tc := range prohibitedCases {
			st, rep := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
				"request_id":               testRingRequestID(),
				"expected_auth_generation": l.ringGen(),
				"name":                     "bad-" + tc.name,
				"target":                   tc.target,
				"port":                     tc.port,
				"ttl":                      "5m",
				"allow_peers":              []string{"n-admin"},
			})
			if st != http.StatusUnprocessableEntity || rep.Error == nil || rep.Error.Code != "reserved_port" {
				t.Fatalf("prohibited %s (%s -> :%d): got status=%d err=%+v, want 422 reserved_port",
					tc.name, tc.target, tc.port, st, rep.Error)
			}
		}

		// --- 2c. expected_lease_revision CAS on POST /v2/ring/inbound/extend ---
		casStreamCount, casStreamEnded := l.gateFrames("n-admin", gatePort)
		staleStatus, staleReply := l.ringAPI(http.MethodPost, "inbound/extend", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "echo",
			"lease_id":                 echoLease.LeaseID,
			"expected_lease_revision":  99,
			"ttl":                      "15m",
		})
		if staleStatus != http.StatusConflict || staleReply.Error == nil || staleReply.Error.Code != "lease_revision_mismatch" {
			t.Fatalf("stale extend rev=99: got status=%d err=%+v, want 409 lease_revision_mismatch", staleStatus, staleReply.Error)
		}

		extStatus, extReply := l.ringAPI(http.MethodPost, "inbound/extend", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "echo",
			"lease_id":                 echoLease.LeaseID,
			"expected_lease_revision":  echoLease.LeaseRevision,
			"ttl":                      "15m",
		})
		if extStatus != http.StatusOK || !extReply.OK {
			t.Fatalf("valid extend rev=%d failed: status=%d err=%+v", echoLease.LeaseRevision, extStatus, extReply.Error)
		}
		var extended struct {
			Lease us3GateDTO `json:"lease"`
		}
		us1Must(t, json.Unmarshal(extReply.Data, &extended))
		if extended.Lease.LeaseID != echoLease.LeaseID || extended.Lease.LeaseRevision != echoLease.LeaseRevision+1 {
			t.Fatalf("extend did not bump revision cleanly: old=%+v new=%+v", echoLease, extended.Lease)
		}

		// Repeating the now-stale revision 1 must return 409 lease_revision_mismatch.
		staleAgainStatus, staleAgainReply := l.ringAPI(http.MethodPost, "inbound/extend", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "echo",
			"lease_id":                 echoLease.LeaseID,
			"expected_lease_revision":  1,
			"ttl":                      "20m",
		})
		if staleAgainStatus != http.StatusConflict || staleAgainReply.Error == nil || staleAgainReply.Error.Code != "lease_revision_mismatch" {
			t.Fatalf("reused rev=1: got status=%d err=%+v, want 409 lease_revision_mismatch", staleAgainStatus, staleAgainReply.Error)
		}

		// Active stream across extend must stay unbroken.
		beforeExtFrames := casStreamCount.Load()
		v2MihomoEventually(t, "gate stream survives extend", func() bool { return casStreamCount.Load() > beforeExtFrames+2 })
		select {
		case <-casStreamEnded:
			t.Fatal("active gate stream broke during extend")
		default:
		}

		// --- 2d. Disjoint lease_id on same-port close + reopen ---
		oldLeaseID := echoLease.LeaseID
		closeStart := time.Now()
		cStatus, cReply := l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
			"request_id": testRingRequestID(),
			"lease_id":   oldLeaseID,
		})
		if cStatus != http.StatusOK || !cReply.OK {
			t.Fatalf("close echo status=%d err=%+v", cStatus, cReply.Error)
		}
		select {
		case closedAt := <-casStreamEnded:
			if d := closedAt.Sub(closeStart); d > 2*time.Second {
				t.Fatalf("close teardown took %v > 2s", d)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("active gate stream survived close")
		}
		if code, _ := l.gateFetch("n-admin", gatePort); code == http.StatusOK {
			t.Fatal("closed gate still accepted connection")
		}

		reopenStatus, reopenReply := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "echo",
			"allow_peers":              []string{"n-admin", "n-phone"},
		})
		if reopenStatus != http.StatusCreated || !reopenReply.OK {
			t.Fatalf("reopen echo on same port %d failed: status=%d err=%+v", gatePort, reopenStatus, reopenReply.Error)
		}
		var reopened struct {
			Lease us3GateDTO `json:"lease"`
		}
		us1Must(t, json.Unmarshal(reopenReply.Data, &reopened))
		if reopened.Lease.LeaseID == "" || reopened.Lease.LeaseID == oldLeaseID || reopened.Lease.LeaseRevision != 1 || reopened.Lease.Port != gatePort {
			t.Fatalf("reopen lease not disjoint: old=%s new=%+v", oldLeaseID, reopened.Lease)
		}
		// Closing the retired oldLeaseID must be a safe no-op that never closes the reopened lease!
		dupCloseStatus, dupCloseReply := l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
			"request_id": testRingRequestID(),
			"lease_id":   oldLeaseID,
		})
		if dupCloseStatus != http.StatusOK || !dupCloseReply.OK {
			t.Fatalf("idempotent close of retired lease failed: status=%d err=%+v", dupCloseStatus, dupCloseReply.Error)
		}
		if code, body := l.gateFetch("n-admin", gatePort); code != http.StatusOK || body != "GATE-ECHO" {
			t.Fatalf("reopened gate affected by closing old lease: status=%d body=%q", code, body)
		}
		// Close the reopened echo lease cleanly.
		rcStatus, rcReply := l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
			"request_id": testRingRequestID(),
			"lease_id":   reopened.Lease.LeaseID,
		})
		if rcStatus != http.StatusOK || !rcReply.OK {
			t.Fatalf("close reopened echo status=%d err=%+v", rcStatus, rcReply.Error)
		}

		// --- 2e. Autonomous <= 2 s Gate expiry teardown ---
		genBeforeExpiry := l.ringGen()
		select {
		case <-expEnded:
			t.Fatal("exp-gate stream ended before its 1m TTL deadline")
		default:
		}
		if remaining := time.Until(expExpiry); remaining > 0 {
			time.Sleep(remaining)
		}
		var expiryTeardown time.Duration
		select {
		case endAt := <-expEnded:
			expiryTeardown = endAt.Sub(expExpiry)
		case <-time.After(2 * time.Second):
			t.Fatalf("exp-gate active stream survived > 2s past expiry %s", expExpiry.UTC().Format(time.RFC3339Nano))
		}
		if expiryTeardown > 2*time.Second {
			t.Fatalf("autonomous gate expiry teardown %v > 2s", expiryTeardown)
		}
		expHitsBefore := expTarget.hits.Load()
		if code, _ := l.gateFetch("n-admin", expGatePort); code == http.StatusOK {
			t.Fatal("expired gate accepted new connection")
		}
		if expTarget.hits.Load() != expHitsBefore {
			t.Fatal("expired gate forwarded to local target")
		}
		v2MihomoEventually(t, "expired gate removed from inbound/list and expiry generation committed", func() bool {
			st, rep := l.ringAPI(http.MethodGet, "status", nil)
			if st != http.StatusOK || !rep.OK {
				return false
			}
			var snap struct {
				AuthGeneration uint64             `json:"auth_generation"`
				Phase          string             `json:"phase"`
				Effective      *wire.Capabilities `json:"effective"`
			}
			if json.Unmarshal(rep.Data, &snap) != nil {
				return false
			}
			if snap.AuthGeneration <= genBeforeExpiry || snap.Phase != "ready" || snap.Effective == nil || !snap.Effective.Inbound {
				return false
			}
			listSt, listRep := l.ringAPI(http.MethodGet, "inbound/list", nil)
			if listSt != http.StatusOK || !listRep.OK {
				return false
			}
			var list struct {
				Leases []us3GateDTO `json:"leases"`
			}
			if json.Unmarshal(listRep.Data, &list) != nil {
				return false
			}
			for _, lease := range list.Leases {
				if lease.LeaseID == expOpened.Lease.LeaseID {
					return false
				}
			}
			return true
		})
		assertNoMihomoChange("Gate security & autonomous expiry", baselinePID, baselinePub.Generation, baselinePub.ActiveSnapshotID, baselineReloads)
		t.Logf("Gate autonomous expiry teardown=%v frames_before_expiry=%d disjoint_reopen=%s->%s",
			expiryTeardown, expCount.Load(), oldLeaseID[:8], reopened.Lease.LeaseID[:8])

		// Live hoopa apply narrowing inbound.allow_peers while a Gate is open MUST close
		// and retire the affected Gate cleanly against the REAL hoopa-ring binary without
		// aborting the plugin or dropping outbound peer reach.
		mA := pub.manager.Load()
		pluginPIDBeforeApply := mA.Snapshot().PluginPID
		if pluginPIDBeforeApply <= 0 {
			t.Fatal("expected running real plugin before live inbound.allow_peers apply")
		}
		atSt, atRep := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "apply-tighten",
			"target":                   echoTarget.addr,
			"port":                     layer3Port,
			"ttl":                      "10m",
		})
		if atSt != http.StatusCreated || !atRep.OK {
			t.Fatalf("open apply-tighten gate failed: status=%d err=%+v", atSt, atRep.Error)
		}
		if code, body := l.gateFetch("n-phone", layer3Port); code != http.StatusOK || !strings.Contains(body, "GATE-ECHO") {
			t.Fatalf("n-phone pre-apply fetch failed: code=%d body=%q", code, body)
		}
		narrowExtra := strings.Replace(baseRingExtra, "allow_peers: [n-admin, n-phone]", "allow_peers: [n-admin]", 1)
		l.configWithNode("[n-db]", nodeUDPPort, narrowExtra)
		l.cliJSON(0, "apply")
		if gotPID := mA.Snapshot().PluginPID; gotPID != pluginPIDBeforeApply {
			t.Fatalf("live inbound.allow_peers apply aborted/restarted real plugin: pid %d -> %d", pluginPIDBeforeApply, gotPID)
		}
		if gotPhase := mA.Snapshot().Phase; gotPhase != "ready" {
			t.Fatalf("real plugin phase after inbound.allow_peers apply = %q, want ready", gotPhase)
		}
		if remaining := mA.ListGates(t.Context()); len(remaining) != 0 {
			t.Fatalf("expected affected gate closed on live GlobalSourceFilter apply, got %+v", remaining)
		}
		if code, _ := l.gateFetch("n-admin", layer3Port); code == http.StatusOK {
			t.Fatal("closed apply-tighten gate still accepted n-admin")
		}
		// Outbound peer reach remains unbroken and zero Mihomo reloads occurred.
		l.expect(l.pinned, dbName, "PEER")
		assertNoMihomoChange("live inbound.allow_peers apply", baselinePID, baselinePub.Generation, baselinePub.ActiveSnapshotID, baselineReloads)
		// Opening a new Gate under the narrowed GlobalSourceFilter succeeds and rejects n-phone.
		reSt, reRep := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "apply-tighten",
			"target":                   echoTarget.addr,
			"port":                     layer3Port,
			"ttl":                      "5m",
		})
		if reSt != http.StatusCreated || !reRep.OK {
			t.Fatalf("reopen apply-tighten gate under narrowed filter failed: status=%d err=%+v", reSt, reRep.Error)
		}
		if code, body := l.gateFetch("n-admin", layer3Port); code != http.StatusOK || !strings.Contains(body, "GATE-ECHO") {
			t.Fatalf("n-admin fetch on narrowed gate failed: code=%d body=%q", code, body)
		}
		if code, _ := l.gateFetch("n-phone", layer3Port); code == http.StatusOK {
			t.Fatal("n-phone bypassed narrowed inbound.allow_peers on reopened gate")
		}
		clSt, clRep := l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "apply-tighten",
		})
		if clSt != http.StatusOK || !clRep.OK {
			t.Fatalf("close narrowed gate failed: status=%d err=%+v", clSt, clRep.Error)
		}
		// Restore baseRingExtra for subsequent Relay subtests.
		l.configWithNode("[n-db]", nodeUDPPort, baseRingExtra)
		l.cliJSON(0, "apply")
		assertNoMihomoChange("restore baseRingExtra after inbound.allow_peers apply", baselinePID, baselinePub.Generation, baselinePub.ActiveSnapshotID, baselineReloads)
	})

	// =========================================================================
	// Subtest 3a: Fail-Closed Relay Refusal WITHOUT Supported SleepMonitor
	// =========================================================================
	t.Run("Relay_FailClosedWithoutSleepMonitor", func(t *testing.T) {
		// Open an active inbound Gate AND active outbound stream to prove refusal leaves existing traffic undisturbed.
		gSt, gRep := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"name":                     "guard-gate",
			"target":                   guardTarget.addr,
			"port":                     guardGatePort,
			"ttl":                      "10m",
			"allow_peers":              []string{"n-admin"},
		})
		if gSt != http.StatusCreated || !gRep.OK {
			t.Fatalf("open guard-gate status=%d err=%+v", gSt, gRep.Error)
		}
		var guardOpened struct {
			Lease us3GateDTO `json:"lease"`
		}
		us1Must(t, json.Unmarshal(gRep.Data, &guardOpened))

		outCount, outEnded := l.frames(l.pinned, dbName)
		inCount, inEnded := l.gateFrames("n-admin", guardGatePort)

		// 1. POST /v2/ring/relay/on must fail closed with HTTP 503 relay_suspend_guard_unavailable.
		rSt, rRep := l.ringAPI(http.MethodPost, "relay/on", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"for":                      "1h",
		})
		if rSt != http.StatusServiceUnavailable || rRep.Error == nil || rRep.Error.Code != "relay_suspend_guard_unavailable" {
			t.Fatalf("relay/on without SleepMonitor: got status=%d err=%+v, want 503 relay_suspend_guard_unavailable", rSt, rRep.Error)
		}

		// 2. Full vector (111) via PUT /v2/ring/mode must also fail closed with HTTP 503 relay_suspend_guard_unavailable.
		fullSt, fullRep := l.ringAPI(http.MethodPut, "mode", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"capabilities":             map[string]bool{"outbound": true, "inbound": true, "relay": true},
			"for":                      "1h",
		})
		if fullSt != http.StatusServiceUnavailable || fullRep.Error == nil || fullRep.Error.Code != "relay_suspend_guard_unavailable" {
			t.Fatalf("full (111) mode without SleepMonitor: got status=%d err=%+v, want 503 relay_suspend_guard_unavailable", fullSt, fullRep.Error)
		}

		// 3. relay-only (001) must also fail closed with HTTP 503 relay_suspend_guard_unavailable.
		roSt, roRep := l.ringAPI(http.MethodPut, "mode", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"mode":                     "relay-only",
			"for":                      "1h",
		})
		if roSt != http.StatusServiceUnavailable || roRep.Error == nil || roRep.Error.Code != "relay_suspend_guard_unavailable" {
			t.Fatalf("relay-only without SleepMonitor: got status=%d err=%+v, want 503 relay_suspend_guard_unavailable", roSt, roRep.Error)
		}

		if !udpPortBindable(relayPort) {
			t.Fatalf("relay UDP port %d was bound despite relay_suspend_guard_unavailable refusal", relayPort)
		}

		// Existing outbound AND inbound traffic must remain undisturbed!
		outBefore, inBefore := outCount.Load(), inCount.Load()
		v2MihomoEventually(t, "outbound & inbound undisturbed after relay refusal", func() bool {
			return outCount.Load() > outBefore+2 && inCount.Load() > inBefore+2
		})
		select {
		case <-outEnded:
			t.Fatal("outbound stream interrupted by failed relay/on")
		case <-inEnded:
			t.Fatal("inbound gate stream interrupted by failed relay/on")
		case <-unrelatedAEnded:
			t.Fatal("unrelated Mihomo stream interrupted")
		default:
		}

		// Cleanly close guard-gate and verify zero Mihomo reloads across all of Phase A.
		_, _ = l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
			"request_id": testRingRequestID(),
			"lease_id":   guardOpened.Lease.LeaseID,
		})
		assertNoMihomoChange("Phase A complete", baselinePID, baselinePub.Generation, baselinePub.ActiveSnapshotID, baselineReloads)
		t.Logf("Phase A complete: Mihomo pid=%d generation=%d reloads=0 unrelated_frames=%d",
			baselinePID.PID, baselinePub.Generation, unrelatedA.Load())
	})

	// Stop Ring before restarting daemon with controllable lab SleepMonitor.
	l.cliJSON(0, "ring", "down")

	// =========================================================================
	// Subtest 3b: Private Peer Relay, 8 Capability Vectors, Live 5s Idle
	// Accounting, 3-Way Revocation, Pre-Sleep Barrier & Dirty Store Cold-Start
	// =========================================================================
	monitor := &labSleepMonitor{supported: true}
	l.restartControlWith(monitor)
	l.setGrants(nil, true)

	_, pubB := l.publication()
	mB := pubB.manager.Load()
	pidB := l.record().ProcessIdentity
	if pidB != baselinePID {
		t.Fatalf("daemon restart changed Mihomo PID: got %+v want %+v", pidB, baselinePID)
	}
	reloadsB := l.reloads.Load()
	stateB, err := store.ReadRuntimeState(l.state, l.paths.ConfigDir)
	us1Must(t, err)

	unrelatedB, unrelatedBEnded := unrelatedA, unrelatedAEnded

	readStatus := func(t *testing.T) us3RingStatusDTO {
		t.Helper()
		st, rep := l.ringAPI(http.MethodGet, "status", nil)
		if st != http.StatusOK || !rep.OK {
			t.Fatalf("GET /v2/ring/status status=%d err=%+v", st, rep.Error)
		}
		var dto us3RingStatusDTO
		us1Must(t, json.Unmarshal(rep.Data, &dto))
		return dto
	}

	readRelayStatus := func(t *testing.T) us3RelayStatusDTO {
		t.Helper()
		st, rep := l.ringAPI(http.MethodGet, "relay/status", nil)
		if st != http.StatusOK || !rep.OK {
			t.Fatalf("GET /v2/ring/relay/status status=%d err=%+v", st, rep.Error)
		}
		var dto us3RelayStatusDTO
		us1Must(t, json.Unmarshal(rep.Data, &dto))
		return dto
	}

	t.Run("Relay_All8CapabilityVectors", func(t *testing.T) {
		type vecCase struct {
			label    string
			mode     string
			caps     wire.Capabilities
			wantMode string
		}
		cases := []vecCase{
			{label: "001", mode: "relay-only", caps: wire.Capabilities{Relay: true}, wantMode: "relay-only"},
			{label: "000", mode: "stopped", caps: wire.Capabilities{}, wantMode: "stopped"},
			{label: "100", mode: "outbound-only", caps: wire.Capabilities{Outbound: true}, wantMode: "outbound-only"},
			{label: "010", mode: "inbound-only", caps: wire.Capabilities{Inbound: true}, wantMode: "inbound-only"},
			{label: "110", mode: "bidirectional", caps: wire.Capabilities{Outbound: true, Inbound: true}, wantMode: "bidirectional"},
			{label: "101", caps: wire.Capabilities{Outbound: true, Relay: true}},
			{label: "011", caps: wire.Capabilities{Inbound: true, Relay: true}},
			{label: "111", caps: wire.Capabilities{Outbound: true, Inbound: true, Relay: true}},
		}

		for _, tc := range cases {
			body := map[string]any{"request_id": testRingRequestID()}
			if tc.caps != (wire.Capabilities{}) {
				body["expected_auth_generation"] = l.ringGen()
				body["for"] = "1h"
			}
			if tc.mode != "" {
				body["mode"] = tc.mode
			} else {
				body["capabilities"] = tc.caps
			}
			st, rep := l.ringAPI(http.MethodPut, "mode", body)
			if st != http.StatusOK || !rep.OK {
				t.Fatalf("vector %s transition failed: status=%d err=%+v", tc.label, st, rep.Error)
			}

			snap := readStatus(t)
			if snap.Effective != tc.caps {
				t.Fatalf("vector %s effective=%+v want=%+v", tc.label, snap.Effective, tc.caps)
			}
			if tc.wantMode == "" {
				if snap.Mode != nil {
					t.Fatalf("vector %s expected null mode, got %q", tc.label, *snap.Mode)
				}
			} else if snap.Mode == nil || *snap.Mode != tc.wantMode {
				t.Fatalf("vector %s mode=%v want=%q", tc.label, snap.Mode, tc.wantMode)
			}

			if tc.caps == (wire.Capabilities{}) {
				if snap.Phase != "stopped" || mB.Snapshot().PluginPID != 0 {
					t.Fatalf("vector 000 did not exit plugin: phase=%s pid=%d", snap.Phase, mB.Snapshot().PluginPID)
				}
				if !udpPortBindable(relayPort) {
					t.Fatalf("vector 000 left relay port %d bound", relayPort)
				}
				rs := readRelayStatus(t)
				if !boolTrue(rs.Revocation.SessionsZero) || !boolTrue(rs.Revocation.PrefsCleared) || !boolTrue(rs.Revocation.UDPReleased) {
					t.Fatalf("vector 000 missing 3-way revocation proof from 001: %+v", rs.Revocation)
				}
				assertNoMihomoChange("vector 000", pidB, stateB.Generation, stateB.ActiveSnapshotID, reloadsB)
				t.Logf("vector %s verified: effective=%+v plugin_pid=0 revocation={sessions_zero:%v prefs_cleared:%v udp_released:%v} mihomo_reloads=0",
					tc.label, snap.Effective, *rs.Revocation.SessionsZero, *rs.Revocation.PrefsCleared, *rs.Revocation.UDPReleased)
				continue
			}

			// Verify outbound switch behavior.
			if tc.caps.Outbound {
				l.expect(l.pinned, dbName, "PEER")
			} else {
				l.resetCanaries()
				l.expect(l.pinned, dbName, "")
				l.expect(l.daily, dbAlias, "")
				if l.directTCP.Load()+l.directHTTP.Load()+l.dnsUDP.Load()+l.dnsTCP.Load()+l.proxy.request.Load() != 0 {
					t.Fatalf("vector %s leaked denied outbound traffic", tc.label)
				}
			}

			// Verify inbound switch behavior.
			if tc.caps.Inbound {
				oSt, oRep := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
					"request_id":               testRingRequestID(),
					"expected_auth_generation": l.ringGen(),
					"name":                     "echo",
					"allow_peers":              []string{"n-admin"},
				})
				if oSt != http.StatusCreated || !oRep.OK {
					t.Fatalf("vector %s open echo failed: status=%d err=%+v", tc.label, oSt, oRep.Error)
				}
				if code, body := l.gateFetch("n-admin", gatePort); code != http.StatusOK || body != "GATE-ECHO" {
					t.Fatalf("vector %s gate fetch failed: status=%d body=%q", tc.label, code, body)
				}
				var opened struct {
					Lease us3GateDTO `json:"lease"`
				}
				us1Must(t, json.Unmarshal(oRep.Data, &opened))
				cSt, cRep := l.ringAPI(http.MethodPost, "inbound/close", map[string]any{
					"request_id": testRingRequestID(),
					"lease_id":   opened.Lease.LeaseID,
				})
				if cSt != http.StatusOK || !cRep.OK {
					t.Fatalf("vector %s close echo failed: status=%d err=%+v", tc.label, cSt, cRep.Error)
				}
			} else {
				oSt, oRep := l.ringAPI(http.MethodPost, "inbound/open", map[string]any{
					"request_id":               testRingRequestID(),
					"expected_auth_generation": l.ringGen(),
					"name":                     "echo",
					"allow_peers":              []string{"n-admin"},
				})
				if oSt != http.StatusForbidden || oRep.Error == nil || oRep.Error.Code != "capability_disabled" {
					t.Fatalf("vector %s unexpectedly permitted inbound open: status=%d err=%+v", tc.label, oSt, oRep.Error)
				}
			}

			// Verify Relay switch behavior.
			rs := readRelayStatus(t)
			if tc.caps.Relay {
				v2MihomoEventually(t, "vector "+tc.label+" reports relay UDP port", func() bool {
					rs = readRelayStatus(t)
					return boolTrue(rs.Effective) && boolTrue(rs.Bound) && rs.ReportedUDPPort != nil && *rs.ReportedUDPPort == relayPort
				})
				if udpPortBindable(relayPort) {
					t.Fatalf("vector %s relay port %d is not actually bound in OS", tc.label, relayPort)
				}
			} else {
				if boolTrue(rs.Effective) || boolTrue(rs.Bound) {
					t.Fatalf("vector %s relay still reported active/bound: %+v", tc.label, rs)
				}
				if !udpPortBindable(relayPort) {
					t.Fatalf("vector %s left relay port %d bound", tc.label, relayPort)
				}
			}

			assertNoMihomoChange("vector "+tc.label, pidB, stateB.Generation, stateB.ActiveSnapshotID, reloadsB)
			portLog := "none"
			if rs.ReportedUDPPort != nil {
				portLog = fmt.Sprint(*rs.ReportedUDPPort)
			}
			t.Logf("vector %s verified: effective=%+v relay_port=%s mihomo_reloads=0", tc.label, snap.Effective, portLog)
		}

		// Return to stopped cleanly after 111.
		l.cliJSON(0, "ring", "down")
		if !udpPortBindable(relayPort) {
			t.Fatalf("down after 111 left relay port %d bound", relayPort)
		}
	})

	t.Run("Relay_Live5sIdleAccounting_3WayRevocation_PreSleepBarrier", func(t *testing.T) {
		// Configure a recurring schedule window covering now.UTC() with idle_timeout: 1m
		// so Rank-5 window policy activates live 5 s Relay-aware idle accounting.
		nowUTC := time.Now().UTC()
		winStart := nowUTC.Add(-1 * time.Hour).Format("15:04")
		winEnd := nowUTC.Add(2 * time.Hour).Format("15:04")
		schedExtra := baseRingExtra + fmt.Sprintf(`schedule:
  timezone: UTC
  max_session: 4h
  idle_timeout: 1m
  windows:
    - id: lab-relay
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "%s"
      end: "%s"
      outbound: true
      inbound: false
      relay: true
`, winStart, winEnd)
		l.configWithNode("[n-db]", nodeUDPPort, schedExtra)
		l.apply(0, 0)
		assertNoMihomoChange("scheduled Ring configuration apply", pidB, stateB.Generation, stateB.ActiveSnapshotID, reloadsB)

		// Bare POST /v2/ring/up activates the Rank-5 scheduled window template (outbound+relay, idle_timeout=1m).
		uSt, uRep := l.ringAPI(http.MethodPost, "up", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
		})
		if uSt != http.StatusOK || !uRep.OK {
			t.Fatalf("scheduled window up failed: status=%d err=%+v", uSt, uRep.Error)
		}

		// Wait across the 5 s live Relay sample tick for a confirmed comparable baseline sample.
		sampleStart := time.Now()
		var sampled us3RelayStatusDTO
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			sampled = readRelayStatus(t)
			if boolTrue(sampled.Effective) && boolTrue(sampled.Bound) &&
				sampled.ReportedUDPPort != nil && *sampled.ReportedUDPPort == relayPort &&
				sampled.Observation.Freshness == "fresh" && sampled.Observation.Confidence == "high" &&
				sampled.Observation.Coverage == "complete" &&
				sampled.ActiveCount != nil && sampled.PacketsTXDelta != nil && sampled.OverlayBytesTXDelta != nil &&
				boolFalse(sampled.Active) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if sampled.ActiveCount == nil || sampled.Observation.Confidence != "high" || !boolTrue(sampled.Effective) || !boolTrue(sampled.Bound) {
			t.Fatalf("5 s live Relay idle sampling did not establish high-confidence baseline: %+v", sampled)
		}
		sampleElapsed := time.Since(sampleStart)
		// Confirm Relay stayed active (not falsely stopped) and audit is clean.
		snapNow := readStatus(t)
		if snapNow.Phase != "ready" || !snapNow.Effective.Relay || !snapNow.Effective.Outbound {
			t.Fatalf("live 5 s Relay sampling falsely stopped active Relay: %+v", snapNow)
		}
		auditSt, auditRep := l.ringAPI(http.MethodGet, "audit", nil)
		if auditSt != http.StatusOK || !auditRep.OK {
			t.Fatalf("audit during active Relay failed: status=%d err=%+v", auditSt, auditRep.Error)
		}
		var auditBody struct {
			Verified bool  `json:"verified"`
			Issues   []any `json:"issues"`
		}
		us1Must(t, json.Unmarshal(auditRep.Data, &auditBody))
		if !auditBody.Verified || len(auditBody.Issues) != 0 {
			t.Fatalf("audit reported issues during active Relay: %+v", auditBody)
		}
		t.Logf("live 5 s Relay idle sampling converged in %v: port=%d active_count=%d pkts_delta=%d bytes_delta=%d freshness=%s confidence=%s coverage=%s",
			sampleElapsed, *sampled.ReportedUDPPort, *sampled.ActiveCount, *sampled.PacketsTXDelta, *sampled.OverlayBytesTXDelta,
			sampled.Observation.Freshness, sampled.Observation.Confidence, sampled.Observation.Coverage)

		// --- 3-way Relay revocation on POST /v2/ring/relay/off ---
		offSt, offRep := l.ringAPI(http.MethodPost, "relay/off", map[string]any{
			"request_id": testRingRequestID(),
		})
		if offSt != http.StatusOK || !offRep.OK {
			t.Fatalf("relay/off failed: status=%d err=%+v", offSt, offRep.Error)
		}
		if !udpPortBindable(relayPort) {
			t.Fatalf("relay/off did not release OS UDP port %d", relayPort)
		}
		afterOff := readRelayStatus(t)
		if !boolFalse(afterOff.Effective) || !boolFalse(afterOff.Bound) || !boolFalse(afterOff.Active) ||
			afterOff.ReportedUDPPort != nil ||
			!boolTrue(afterOff.Revocation.SessionsZero) || !boolTrue(afterOff.Revocation.PrefsCleared) || !boolTrue(afterOff.Revocation.UDPReleased) {
			t.Fatalf("relay/off 3-way revocation proof incomplete: %+v", afterOff)
		}
		// Outbound must still be alive after disabling Relay alone.
		l.expect(l.pinned, dbName, "PEER")
		t.Logf("relay/off 3-way revocation: sessions_zero=%v prefs_cleared=%v udp_released=%v os_udp_rebindable=true",
			*afterOff.Revocation.SessionsZero, *afterOff.Revocation.PrefsCleared, *afterOff.Revocation.UDPReleased)

		// --- 3-way Relay revocation on simulated pre-sleep barrier (onPreSleep) ---
		onSt, onRep := l.ringAPI(http.MethodPost, "relay/on", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"for":                      "1h",
		})
		if onSt != http.StatusOK || !onRep.OK {
			t.Fatalf("relay/on before pre-sleep failed: status=%d err=%+v", onSt, onRep.Error)
		}
		if udpPortBindable(relayPort) {
			t.Fatalf("relay port %d not bound before pre-sleep test", relayPort)
		}

		preSleepStart := time.Now()
		if err := monitor.triggerPreSleep(t.Context()); err != nil {
			t.Fatalf("onPreSleep returned error: %v", err)
		}
		preSleepElapsed := time.Since(preSleepStart)
		// OS UDP port MUST ALREADY be released before onPreSleep returned!
		if !udpPortBindable(relayPort) {
			t.Fatalf("relay UDP port %d still bound after onPreSleep returned!", relayPort)
		}
		afterSleepRelay := readRelayStatus(t)
		if !boolFalse(afterSleepRelay.Effective) || !boolFalse(afterSleepRelay.Bound) || !boolFalse(afterSleepRelay.Active) ||
			!boolTrue(afterSleepRelay.Revocation.SessionsZero) || !boolTrue(afterSleepRelay.Revocation.PrefsCleared) || !boolTrue(afterSleepRelay.Revocation.UDPReleased) {
			t.Fatalf("pre-sleep 3-way revocation proof incomplete: %+v", afterSleepRelay)
		}
		afterSleepStatus := readStatus(t)
		if afterSleepStatus.Phase != "stopped" || afterSleepStatus.Effective != (wire.Capabilities{}) ||
			afterSleepStatus.StopReason == nil || *afterSleepStatus.StopReason != "pre_sleep" ||
			mB.Snapshot().PluginPID != 0 {
			t.Fatalf("post pre-sleep status unexpected: %+v pid=%d", afterSleepStatus, mB.Snapshot().PluginPID)
		}
		t.Logf("pre-sleep barrier completed in %v: sessions_zero=%v prefs_cleared=%v udp_released=%v os_udp_rebindable=true stop_reason=%s",
			preSleepElapsed, *afterSleepRelay.Revocation.SessionsZero, *afterSleepRelay.Revocation.PrefsCleared, *afterSleepRelay.Revocation.UDPReleased, *afterSleepStatus.StopReason)

		// Simulated wake must stay fail-closed (no auto-reopen).
		monitor.triggerWake()
		if mB.Snapshot().PluginPID != 0 {
			t.Fatal("wake restarted plugin unexpectedly")
		}
		l.resetCanaries()
		l.expect(l.pinned, dbName, "")
		if l.directTCP.Load()+l.directHTTP.Load()+l.dnsUDP.Load()+l.dnsTCP.Load()+l.proxy.request.Load() != 0 {
			t.Fatal("post-wake traffic escaped Ring")
		}

		// Restore base ring.yaml (without schedule) for dirty-store cold-start check.
		l.configWithNode("[n-db]", nodeUDPPort, baseRingExtra)
		l.apply(0, 0)
		assertNoMihomoChange("Relay idle + 3-way revocation + pre-sleep", pidB, stateB.Generation, stateB.ActiveSnapshotID, reloadsB)
	})

	t.Run("Relay_DirtyPreferenceFileRejectedColdStart", func(t *testing.T) {
		if mB.Snapshot().PluginPID != 0 {
			l.cliJSON(0, "ring", "down")
		}
		statePath := filepath.Join(l.paths.RingIdentityDir(), "tailscaled.state")
		cleanBytes, err := os.ReadFile(statePath)
		us1Must(t, err)
		t.Cleanup(func() {
			_ = os.WriteFile(statePath, cleanBytes, 0600)
		})

		var storeMap map[string][]byte
		us1Must(t, json.Unmarshal(cleanBytes, &storeMap))
		profileKey := ""
		for k := range storeMap {
			if strings.HasPrefix(k, "profile-") || k == "_daemon" {
				profileKey = k
				break
			}
		}
		if profileKey == "" {
			t.Fatalf("could not locate profile key in tailscaled.state (keys=%d)", len(storeMap))
		}
		var profileObj map[string]any
		us1Must(t, json.Unmarshal(storeMap[profileKey], &profileObj))
		profileObj["RelayServerPort"] = dirtyRelayPort
		dirtyProfile, err := json.Marshal(profileObj)
		us1Must(t, err)
		storeMap[profileKey] = dirtyProfile
		dirtyBytes, err := json.Marshal(storeMap)
		us1Must(t, err)
		us1Must(t, os.WriteFile(statePath, dirtyBytes, 0600))

		// Cold-start MUST reject dirty Relay preference file fail-closed before Server.Start()!
		dirtySt, dirtyRep := l.ringAPI(http.MethodPost, "up", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"mode":                     "outbound-only",
			"for":                      "1h",
		})
		if dirtySt != http.StatusServiceUnavailable || dirtyRep.Error == nil || dirtyRep.Error.Code != "relay_unavailable" {
			t.Fatalf("dirty tailscaled.state cold-start: got status=%d err=%+v, want 503 relay_unavailable", dirtySt, dirtyRep.Error)
		}
		if mB.Snapshot().PluginPID != 0 {
			t.Fatalf("dirty cold-start left plugin running: pid=%d", mB.Snapshot().PluginPID)
		}
		if !udpPortBindable(dirtyRelayPort) {
			t.Fatalf("dirty RelayServerPort %d was bound during rejected cold-start!", dirtyRelayPort)
		}
		l.expect(l.pinned, dbName, "")

		// Restore clean tailscaled.state and prove clean recovery with the exact same single H identity.
		us1Must(t, os.WriteFile(statePath, cleanBytes, 0600))
		recSt, recRep := l.ringAPI(http.MethodPost, "up", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": l.ringGen(),
			"mode":                     "outbound-only",
			"for":                      "1h",
		})
		if recSt != http.StatusOK || !recRep.OK {
			t.Fatalf("recovery after restoring clean state failed: status=%d err=%+v", recSt, recRep.Error)
		}
		l.expect(l.pinned, dbName, "PEER")
		if got := l.identity(); got != h {
			t.Fatalf("identity changed after dirty-state recovery: got %+v want %+v", got, h)
		}
		l.cliJSON(0, "ring", "down")
		t.Logf("dirty tailscaled.state (%s RelayServerPort=%d) rejected fail-closed with 503 relay_unavailable; clean recovery preserved single identity H",
			profileKey, dirtyRelayPort)
	})

	// Final Phase B integrity checks: unrelated Mihomo stream still alive, 0 reloads, 1 managed identity.
	beforeEnd := unrelatedB.Load()
	v2MihomoEventually(t, "Phase B unrelated stream still flowing", func() bool { return unrelatedB.Load() > beforeEnd })
	select {
	case <-unrelatedBEnded:
		t.Fatal("Phase B unrelated stream ended")
	default:
	}
	assertNoMihomoChange("Phase B complete", pidB, stateB.Generation, stateB.ActiveSnapshotID, reloadsB)
	if got := l.identity(); got != h {
		t.Fatalf("final identity mismatch: got %+v want %+v", got, h)
	}
	t.Logf("Phase B complete: Mihomo pid=%d generation=%d reloads=0 unrelated_frames=%d single_identity=%s",
		pidB.PID, stateB.Generation, unrelatedB.Load(), h.ID)
}
