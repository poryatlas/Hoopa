package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type apiTestPlugin struct {
	mu                 sync.Mutex
	instanceID         string
	done               chan struct{}
	once               sync.Once
	killed             atomic.Bool
	gen                uint64
	prepared           wire.PrepareRequest
	committed          wire.Policy
	effective          wire.Capabilities
	inboundListErr     error
	extraPluginGate    *wire.Gate
	dropRelayProof     string // "", "sessions", "prefs", "udp"
	relaySampleGens    []uint64
	relaySessionsCount uint64
	relayActiveCount   uint64
	relaySampleAt      time.Time
	keyExpiryAt        *uint64
	leaseSeen          map[string]wire.Lease
	leaseClosed        map[string]bool
	leaseMismatchErr   error
	prepareCalls       int
	prepareErr         error
	observePolicy      func(wire.Policy)
}

func newAPITestPlugin(instanceID string) *apiTestPlugin {
	return &apiTestPlugin{
		instanceID:  instanceID,
		done:        make(chan struct{}),
		leaseSeen:   make(map[string]wire.Lease),
		leaseClosed: make(map[string]bool),
	}
}

func (p *apiTestPlugin) Close() {
	p.once.Do(func() { close(p.done) })
}

func (p *apiTestPlugin) kill() {
	p.killed.Store(true)
	p.Close()
}

func (p *apiTestPlugin) Up(_ context.Context, g uint64, _ wire.UpRequest) (wire.UpResponse, error) {
	p.mu.Lock()
	p.gen = g
	p.mu.Unlock()
	return wire.UpResponse{BackendState: "running"}, nil
}

func (p *apiTestPlugin) Status(_ context.Context, g uint64, _ bool) (wire.StatusResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	match := true
	return wire.StatusResponse{
		SelfStableID:          "self",
		NodeKeyHash:           store.SHA256Hex([]byte("test-key")),
		TailnetID:             "tn-test",
		MagicDNSSuffix:        "lab.ts.net",
		BackendState:          "running",
		IdentityMatch:         &match,
		Effective:             p.effective,
		ObservationGeneration: g + 10,
		KeyExpiryAtUnixMS:     p.keyExpiryAt,
	}, nil
}

func (p *apiTestPlugin) Renew(_ context.Context, r wire.RenewRequest) (wire.RenewResponse, error) {
	return wire.RenewResponse{
		AcceptedHeartbeatSeq:    r.HeartbeatSeq,
		Challenge:               r.Challenge,
		EffectiveNotAfterUnixMS: r.NotAfterUnixMS,
	}, nil
}

func (p *apiTestPlugin) PolicyRevoke(_ context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	wasRelay := p.effective.Relay
	p.gen = r.AuthGeneration
	if r.Terminate {
		p.effective = wire.Capabilities{}
	} else {
		p.effective = wire.Capabilities{
			Outbound: p.effective.Outbound && r.Keep.Outbound,
			Inbound:  p.effective.Inbound && r.Keep.Inbound,
			Relay:    p.effective.Relay && r.Keep.Relay,
		}
	}
	var listenPorts []uint16
	if p.effective.Inbound {
		for _, l := range p.committed.Inbound.ActiveLeases {
			if !slices.Contains(r.RemoveLeaseIDs, l.LeaseID) {
				listenPorts = append(listenPorts, l.ListenPort)
			} else {
				p.leaseClosed[l.LeaseID] = true
				delete(p.leaseSeen, l.LeaseID)
			}
		}
	} else {
		for id := range p.leaseSeen {
			p.leaseClosed[id] = true
		}
		clear(p.leaseSeen)
	}
	for _, id := range r.RemoveLeaseIDs {
		p.leaseClosed[id] = true
		delete(p.leaseSeen, id)
	}
	var relayPort *uint16
	if p.effective.Relay && p.committed.Relay.UDPPort != nil {
		port := *p.committed.Relay.UDPPort
		relayPort = &port
	}
	var proof wire.RelayRevocation
	if wasRelay && !p.effective.Relay {
		proof = wire.RelayRevocation{
			SessionsZero: new(true),
			PrefsCleared: new(true),
			UDPReleased:  new(true),
		}
		switch p.dropRelayProof {
		case "sessions":
			proof.SessionsZero = nil
		case "prefs":
			proof.PrefsCleared = new(false)
		case "udp":
			proof.UDPReleased = nil
		}
	}
	return wire.RevokeResponse{
		Effective:       p.effective,
		PolicyHash:      r.PolicyHash,
		Bindings:        wire.Bindings{ListenPorts: listenPorts, RelayUDPPort: relayPort},
		RelayRevocation: proof,
		RevokedCounts:   wire.Counts{RelaySessions: p.relaySessionsCount},
	}, nil
}

func (p *apiTestPlugin) PolicyPrepare(_ context.Context, r wire.PrepareRequest) (wire.PrepareResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prepareCalls++
	if p.observePolicy != nil {
		p.observePolicy(r.Policy)
	}
	if p.prepareErr != nil {
		return wire.PrepareResponse{}, p.prepareErr
	}
	// Mirror plugin ipc/policy.go retired-lease & immutable-metadata invariants!
	for _, l := range r.Policy.Inbound.ActiveLeases {
		if p.leaseClosed[l.LeaseID] {
			p.leaseMismatchErr = errors.New("re-submitted retired lease ID")
			return wire.PrepareResponse{}, &wire.IPCError{Code: "lease_expired"}
		}
		if prev, ok := p.leaseSeen[l.LeaseID]; ok {
			sameMeta := l.GateName == prev.GateName && l.ListenPort == prev.ListenPort && l.Target == prev.Target
			for i := range l.SourceFilters {
				a, b := l.SourceFilters[i], prev.SourceFilters[i]
				if a.State != b.State || !slices.Equal(a.Peers, b.Peers) || !slices.Equal(a.Tags, b.Tags) {
					sameMeta = false
					break
				}
			}
			if l.LeaseRevision == prev.LeaseRevision {
				if !sameMeta || prev.TTLMS != l.TTLMS || l.NotAfterUnixMS > prev.NotAfterUnixMS {
					p.leaseMismatchErr = errors.New("unchanged lease mutated metadata or deadline across generation")
					return wire.PrepareResponse{}, &wire.IPCError{Code: "revision_mismatch"}
				}
			} else if l.LeaseRevision < prev.LeaseRevision || !sameMeta {
				p.leaseMismatchErr = errors.New("lease mutated immutable metadata across revision")
				return wire.PrepareResponse{}, &wire.IPCError{Code: "revision_mismatch"}
			}
		} else if l.LeaseRevision != 1 {
			p.leaseMismatchErr = errors.New("new lease started with revision != 1")
			return wire.PrepareResponse{}, &wire.IPCError{Code: "revision_mismatch"}
		}
	}
	p.prepared = r
	v := wire.Capabilities{Outbound: r.Policy.Outbound.Enabled, Inbound: r.Policy.Inbound.Enabled, Relay: r.Policy.Relay.Enabled}
	return wire.PrepareResponse{
		State:          "READY",
		InstanceID:     p.instanceID,
		AuthGeneration: r.AuthGeneration,
		PolicyHash:     r.PolicyHash,
		Prepared:       v,
		Deadline:       r.Policy.Deadline,
	}, nil
}

func (p *apiTestPlugin) PolicyCommit(_ context.Context, r wire.CommitRequest) (wire.CommitResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pol := p.prepared.Policy
	p.committed = pol
	if p.observePolicy != nil {
		p.observePolicy(pol)
	}
	p.effective = wire.Capabilities{Outbound: pol.Outbound.Enabled, Inbound: pol.Inbound.Enabled, Relay: pol.Relay.Enabled}
	clear(p.leaseSeen)
	var listenPorts []uint16
	if p.effective.Inbound {
		for _, l := range pol.Inbound.ActiveLeases {
			listenPorts = append(listenPorts, l.ListenPort)
			p.leaseSeen[l.LeaseID] = l
		}
	}
	var relayPort *uint16
	if p.effective.Relay && pol.Relay.UDPPort != nil {
		port := *pol.Relay.UDPPort
		relayPort = &port
	}
	return wire.CommitResponse{
		InstanceID:     p.instanceID,
		AuthGeneration: r.AuthGeneration,
		PolicyHash:     r.PolicyHash,
		Effective:      p.effective,
		Bindings:       wire.Bindings{ListenPorts: listenPorts, RelayUDPPort: relayPort},
		Deadline:       pol.Deadline,
		CapabilityDeadlines: wire.CapabilityDeadlines{
			Outbound: pol.Outbound.Deadline,
			Inbound:  pol.Inbound.Deadline,
			Relay:    pol.Relay.Deadline,
		},
	}, nil
}

func (p *apiTestPlugin) Shutdown(_ context.Context, _ uint64, _ wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	p.Close()
	return wire.ShutdownResponse{Closing: true}, nil
}

func (p *apiTestPlugin) InboundList(_ context.Context, g uint64, _ wire.Page) (wire.InboundListResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inboundListErr != nil {
		return wire.InboundListResponse{}, p.inboundListErr
	}
	if g != p.gen {
		return wire.InboundListResponse{}, &wire.IPCError{Code: "generation_mismatch"}
	}
	items := make([]wire.Gate, 0, len(p.committed.Inbound.ActiveLeases)+1)
	for _, l := range p.committed.Inbound.ActiveLeases {
		if !p.effective.Inbound || p.leaseClosed[l.LeaseID] {
			continue
		}
		items = append(items, wire.Gate{
			LeaseID:           l.LeaseID,
			LeaseRevision:     l.LeaseRevision,
			GateName:          l.GateName,
			State:             "open",
			ListenPort:        l.ListenPort,
			Target:            l.Target,
			ExpiresAtUnixMS:   l.NotAfterUnixMS,
			ActiveConnections: 2,
			Counts: wire.GateCounts{
				Accepted:       5,
				Allowed:        4,
				RejectedByCode: map[string]uint64{"peer_denied": 1},
				AppRXBytes:     128,
				AppTXBytes:     256,
			},
			Observation: wire.PrivateEvidence{Source: "local", Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		})
	}
	if p.extraPluginGate != nil {
		items = append(items, *p.extraPluginGate)
	}
	return wire.InboundListResponse{Items: items}, nil
}

func (p *apiTestPlugin) RelaySessions(_ context.Context, g uint64, _ wire.Page) (wire.RelaySessionsResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.relaySampleGens = append(p.relaySampleGens, g)
	if g != p.gen {
		return wire.RelaySessionsResponse{}, &wire.IPCError{Code: "generation_mismatch"}
	}
	var port *uint16
	if p.committed.Relay.UDPPort != nil {
		v := *p.committed.Relay.UDPPort
		port = &v
	}
	now := time.Now().UTC()
	if !p.relaySampleAt.IsZero() {
		now = p.relaySampleAt
	}
	active := p.relayActiveCount
	items := []wire.RelaySession{}
	if p.relaySessionsCount > 0 {
		packets := active
		bytes := active * 64
		zero := uint64(0)
		items = append(items, wire.RelaySession{
			SessionAlias:        "sess-1",
			Active:              new(active > 0),
			PacketsTXDelta:      &packets,
			OverlayBytesTXDelta: &bytes,
			DirectionalDeltas: &wire.DirectionalDeltas{
				ClientAToBPacketsTXDelta:      &packets,
				ClientAToBOverlayBytesTXDelta: &bytes,
				ClientBToAPacketsTXDelta:      &zero,
				ClientBToAOverlayBytesTXDelta: &zero,
			},
		})
	}
	return wire.RelaySessionsResponse{
		ObservationGeneration: g + 1,
		RelayState:            "enabled",
		ReportedUDPPort:       port,
		SessionCount:          uint64(len(items)),
		ActiveCount:           &active,
		SampleAtUnixMS:        new(uint64(now.UnixMilli())),
		Items:                 items,
		Coverage:              "complete",
	}, nil
}

type apiSleepMonitor struct {
	mu        sync.Mutex
	supported bool
	started   int
	preSleep  func(context.Context) error
	wake      func()
}

func (m *apiSleepMonitor) Supported() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.supported
}

func (m *apiSleepMonitor) Start(_ context.Context, onPreSleep func(context.Context) error, onWake func()) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.supported {
		return platform.ErrPreSleepUnproven
	}
	m.started++
	m.preSleep, m.wake = onPreSleep, onWake
	return nil
}

type ringAPIHarness struct {
	t        *testing.T
	s        *Server
	h        http.Handler
	listen   string
	token    string
	mu       sync.Mutex
	plugins  []*apiTestPlugin
	monitor  *apiSleepMonitor
	expiring []ring.RingInboundLease
	warned   chan struct{}
}

func newRingAPIHarness(t *testing.T, ringYAML string, monitor platform.SleepMonitor) *ringAPIHarness {
	t.Helper()
	s, _ := unitServer(t)
	s.opts.ringLab = true
	token, err := store.NewCoreSecret()
	us1Must(t, err)
	const listen = "127.0.0.1:17890"
	s.discovery = store.DaemonDiscovery{Listen: listen, Token: token}
	s.ringJournal = NewRingEventJournal(s)

	cfgRoot, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer cfgRoot.Close()
	if ringYAML != "" {
		us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(ringYAML), store.PrivateFileMode))
	}
	us1Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 21080, rule_mode: rules}]\n"), store.PrivateFileMode))

	st, err := store.InitializeRingState(s.state)
	us1Must(t, err)
	us1Must(t, st.BindTailnet(store.RingTailnetBinding{
		TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash: store.SHA256Hex([]byte("test-key")), StableID: "self", IdentityMode: "persistent",
	}))
	us1Must(t, st.Close())

	h := &ringAPIHarness{t: t, s: s, listen: listen, token: token, warned: make(chan struct{}, 1)}
	if mon, ok := monitor.(*apiSleepMonitor); ok {
		h.monitor = mon
	}
	mgr, err := ring.NewManager(s.paths, s.state, ring.Options{
		SleepMonitor:     monitor,
		PortReservations: s.ringPortReservations,
		OnGateExpiring: func(l ring.RingInboundLease) {
			s.onRingGateExpiring(l)
			h.mu.Lock()
			h.expiring = append(h.expiring, l)
			h.mu.Unlock()
			select {
			case h.warned <- struct{}{}:
			default:
			}
		},
		LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
			p := newAPITestPlugin(id)
			h.mu.Lock()
			h.plugins = append(h.plugins, p)
			h.mu.Unlock()
			return p, p.kill, p.done, nil
		},
	})
	us1Must(t, err)
	t.Cleanup(func() {
		_ = mgr.Shutdown(context.Background())
		s.finishRingEvents()
	})
	s.ring = mgr
	h.h = s.handler()
	return h
}

func (h *ringAPIHarness) latestPlugin() *apiTestPlugin {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.plugins) == 0 {
		return nil
	}
	return h.plugins[len(h.plugins)-1]
}

func (h *ringAPIHarness) call(method, path string, body any) (*httptest.ResponseRecorder, map[string]any, *store.ErrorInfo) {
	h.t.Helper()
	var reader *strings.Reader
	if body == nil {
		reader = strings.NewReader("")
	} else if s, ok := body.(string); ok {
		reader = strings.NewReader(s)
	} else {
		raw, err := json.Marshal(body)
		us1Must(h.t, err)
		reader = strings.NewReader(string(raw))
	}
	req := httptest.NewRequest(method, "/v2/ring/"+path, reader)
	req.Host = h.listen
	req.Header.Set("Authorization", "Bearer "+h.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req)
	var env struct {
		SchemaVersion string           `json:"schema_version"`
		OK            bool             `json:"ok"`
		Data          map[string]any   `json:"data"`
		Error         *store.ErrorInfo `json:"error"`
	}
	dec := json.NewDecoder(strings.NewReader(w.Body.String()))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil || env.SchemaVersion != "v2" {
		h.t.Fatalf("%s /v2/ring/%s invalid envelope (%d): %s", method, path, w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		h.t.Fatalf("missing no-store header on %s /v2/ring/%s", method, path)
	}
	return w, env.Data, env.Error
}

func (h *ringAPIHarness) gen() uint64 {
	return h.s.ring.Snapshot().AuthGeneration
}

func TestRingGateAPILifecycleAndCAS(t *testing.T) {
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
  udp_port: 41641
inbound:
  default_ttl: 30m
  max_ttl: 2h
  warn_before: 15m
  allow_peers: [n-admin, n-ops]
  presets:
    ssh:
      target: 127.0.0.1:2222
      port: 18022
      ttl: 20m
      allow_tags: [tag:ops]
relay:
  port: 43210
`
	h := newRingAPIHarness(t, ringYAML, nil)

	// Enable outbound for 1h, then inbound independently for 10m to test inbound_deadline shortening & warn_before firing!
	w, _, errInfo := h.call(http.MethodPut, "mode", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"mode": "outbound-only", "for": "1h",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("mode outbound-only failed: %d %+v", w.Code, errInfo)
	}
	w, _, errInfo = h.call(http.MethodPut, "capabilities", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"capability": "inbound", "enabled": true, "for": "10m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("inbound enable failed: %d %+v", w.Code, errInfo)
	}

	// Open preset "ssh" (20m preset TTL capped by 10m inbound_deadline -> shortened_by: "inbound_deadline", immediate warn_before!).
	openID := testRingRequestID()
	openReq := map[string]any{
		"request_id": openID, "expected_auth_generation": h.gen(),
		"name": "ssh",
	}
	w, data, errInfo := h.call(http.MethodPost, "inbound/open", openReq)
	if w.Code != http.StatusCreated || errInfo != nil {
		t.Fatalf("open preset failed: %d %+v %s", w.Code, errInfo, w.Body.String())
	}
	lease := data["lease"].(map[string]any)
	sshLeaseID := lease["lease_id"].(string)
	if lease["name"] != "ssh" || lease["shortened_by"] != "inbound_deadline" || lease["state"] != "open" ||
		lease["lease_revision"].(json.Number).String() != "1" || lease["port"].(json.Number).String() != "18022" {
		t.Fatalf("unexpected opened lease: %+v", lease)
	}
	// Verify source_summary is strictly redacted (no raw peer IDs or tag names in response body!).
	if strings.Contains(w.Body.String(), "n-admin") || strings.Contains(w.Body.String(), "tag:ops") {
		t.Fatalf("raw source identifiers leaked in open response: %s", w.Body.String())
	}
	// Projection installs deliver the immediately due warning asynchronously.
	select {
	case <-h.warned:
	case <-time.After(time.Second):
		t.Fatal("missing immediately due warn_before event")
	}
	h.mu.Lock()
	warnings := slices.Clone(h.expiring)
	h.mu.Unlock()
	if len(warnings) != 1 || warnings[0].LeaseID != sshLeaseID || warnings[0].LeaseRevision != 1 {
		t.Fatalf("expected one immediate warn_before event: %+v", warnings)
	}

	// Idempotent retry with same request_id returns cached HTTP 201 without opening a second lease or advancing generation.
	genAfterOpen := h.gen()
	wRetry, _, _ := h.call(http.MethodPost, "inbound/open", openReq)
	if wRetry.Code != http.StatusCreated || wRetry.Body.String() != w.Body.String() || h.gen() != genAfterOpen {
		t.Fatalf("idempotent open retry failed: %d gen %d->%d", wRetry.Code, genAfterOpen, h.gen())
	}
	// Same request_id with different body returns HTTP 409 request_id_conflict.
	conflictReq := maps.Clone(openReq)
	conflictReq["ttl"] = "5m"
	wConf, _, errConf := h.call(http.MethodPost, "inbound/open", conflictReq)
	if wConf.Code != http.StatusConflict || errConf == nil || errConf.Code != "request_id_conflict" {
		t.Fatalf("expected request_id_conflict, got %d %+v", wConf.Code, errConf)
	}

	// Preset override with target/port is rejected (422 validation_failed).
	w, _, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "ssh", "target": "127.0.0.1:2222", "port": 18022,
	})
	if w.Code != http.StatusUnprocessableEntity || errInfo == nil || errInfo.Code != "validation_failed" {
		t.Fatalf("expected preset override refusal, got %d %+v", w.Code, errInfo)
	}

	// Explicit empty allow_peers preserves empty_deny_all and rejects open.
	w, _, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "web", "target": "127.0.0.1:8080", "port": 18080, "allow_peers": []string{},
	})
	if w.Code != http.StatusUnprocessableEntity || errInfo == nil || errInfo.Code != "validation_failed" {
		t.Fatalf("expected empty_deny_all refusal, got %d %+v", w.Code, errInfo)
	}

	// Prohibited port exclusions across IPv4 and IPv6: Control API (17890), Mihomo controller (19090),
	// route listener (21080), node.udp_port (41641), relay.port (43210), and active Gate port (18022).
	for _, target := range []string{
		"127.0.0.1:17890", "[::1]:17890", "127.0.0.1:19090", "[::1]:21080",
		"127.0.0.1:41641", "[::1]:43210", "127.0.0.1:18022", "[::1]:18022",
	} {
		w, _, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
			"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
			"name": "badtarget", "target": target, "port": 18099,
		})
		if w.Code != http.StatusUnprocessableEntity || errInfo == nil || errInfo.Code != "reserved_port" {
			t.Fatalf("target %s expected 422 reserved_port, got %d %+v", target, w.Code, errInfo)
		}
	}

	// Open a second simultaneous Gate to verify multi-Gate coexistence preserves Gate 1's unchanged lease bytes!
	w, data, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "app", "target": "[::1]:8081", "port": 18081, "ttl": "5m",
	})
	if w.Code != http.StatusCreated || errInfo != nil {
		t.Fatalf("second simultaneous open failed: %d %+v", w.Code, errInfo)
	}
	appLease := data["lease"].(map[string]any)
	appLeaseID := appLease["lease_id"].(string)
	if h.latestPlugin().leaseMismatchErr != nil {
		t.Fatalf("multi-gate invariant failed: %v", h.latestPlugin().leaseMismatchErr)
	}

	// GET /v2/ring/inbound/list returns both leases sorted by name with live plugin counts merged.
	w, data, errInfo = h.call(http.MethodGet, "inbound/list", nil)
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("inbound/list failed: %d %+v", w.Code, errInfo)
	}
	leases := data["leases"].([]any)
	if len(leases) != 2 || leases[0].(map[string]any)["name"] != "app" || leases[1].(map[string]any)["name"] != "ssh" {
		t.Fatalf("unexpected inbound/list order: %+v", leases)
	}
	if leases[0].(map[string]any)["active_connections"].(json.Number).String() != "2" {
		t.Fatalf("missing merged live active_connections: %+v", leases[0])
	}

	// Extend "app" with wrong expected_lease_revision -> HTTP 409 lease_revision_mismatch.
	w, _, errInfo = h.call(http.MethodPost, "inbound/extend", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "app", "lease_id": appLeaseID, "expected_lease_revision": 99, "ttl": "8m",
	})
	if w.Code != http.StatusConflict || errInfo == nil || errInfo.Code != "lease_revision_mismatch" || errInfo.ExitCode != 6 {
		t.Fatalf("expected 409 lease_revision_mismatch, got %d %+v", w.Code, errInfo)
	}

	// Extend "app" with exact expected_lease_revision: 1 -> succeeds, revision becomes 2.
	w, data, errInfo = h.call(http.MethodPost, "inbound/extend", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "app", "lease_id": appLeaseID, "expected_lease_revision": 1, "ttl": "8m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("extend failed: %d %+v", w.Code, errInfo)
	}
	if data["lease"].(map[string]any)["lease_revision"].(json.Number).String() != "2" {
		t.Fatalf("expected revision 2, got %+v", data["lease"])
	}

	// Close "app" with wrong expected_lease_revision -> HTTP 409 lease_revision_mismatch.
	w, _, errInfo = h.call(http.MethodPost, "inbound/close", map[string]any{
		"request_id": testRingRequestID(), "name": "app", "lease_id": appLeaseID, "expected_lease_revision": 1,
	})
	if w.Code != http.StatusConflict || errInfo == nil || errInfo.Code != "lease_revision_mismatch" {
		t.Fatalf("close CAS mismatch expected 409, got %d %+v", w.Code, errInfo)
	}

	// Close "app" omitting expected_lease_revision and omitting expected_auth_generation -> succeeds!
	w, data, errInfo = h.call(http.MethodPost, "inbound/close", map[string]any{
		"request_id": testRingRequestID(), "name": "app", "lease_id": appLeaseID,
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("close failed: %d %+v", w.Code, errInfo)
	}
	if data["remaining_leases"].(json.Number).String() != "1" || len(data["closed"].([]any)) != 1 {
		t.Fatalf("unexpected close response: %+v", data)
	}

	// Reopen "app" on same name/port -> gets new disjoint lease_id; closing OLD appLeaseID must not affect new lease!
	w, data, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "app", "target": "[::1]:8081", "port": 18081, "ttl": "5m",
	})
	if w.Code != http.StatusCreated || errInfo != nil {
		t.Fatalf("reopen failed: %d %+v", w.Code, errInfo)
	}
	newAppID := data["lease"].(map[string]any)["lease_id"].(string)
	if newAppID == appLeaseID {
		t.Fatal("reopened lease reused old lease_id")
	}
	w, data, errInfo = h.call(http.MethodPost, "inbound/close", map[string]any{
		"request_id": testRingRequestID(), "name": "app", "lease_id": appLeaseID,
	})
	if w.Code != http.StatusOK || errInfo != nil || data["remaining_leases"].(json.Number).String() != "2" {
		t.Fatalf("stale close affected reopened lease: %d %+v %+v", w.Code, data, errInfo)
	}

	// Verify GET /v2/ring/status active_gates summary truncation at 16 leases (open 15 more -> 17 total).
	for i := range 15 {
		w, _, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
			"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
			"name": fmt.Sprintf("g-%02d", i), "target": "127.0.0.1:8090", "port": uint16(18100 + i), "ttl": "5m",
		})
		if w.Code != http.StatusCreated || errInfo != nil {
			t.Fatalf("open g-%02d failed: %d %+v", i, w.Code, errInfo)
		}
	}
	w, statusData, errInfo := h.call(http.MethodGet, "status", nil)
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("status failed: %d %+v", w.Code, errInfo)
	}
	if statusData["gate_count"].(json.Number).String() != "17" ||
		len(statusData["active_gates"].([]any)) != 16 ||
		statusData["active_gates_truncated"] != true {
		t.Fatalf("unexpected status active_gates summary: count=%v len=%d trunc=%v",
			statusData["gate_count"], len(statusData["active_gates"].([]any)), statusData["active_gates_truncated"])
	}

	// GET /v2/ring/audit returns verified: true when plugin matches daemon, and verified: false on drift.
	w, auditData, errInfo := h.call(http.MethodGet, "audit", nil)
	if w.Code != http.StatusOK || errInfo != nil || auditData["verified"] != true || len(auditData["issues"].([]any)) != 0 {
		t.Fatalf("expected clean audit, got %d %+v %+v", w.Code, auditData, errInfo)
	}
	h.latestPlugin().mu.Lock()
	h.latestPlugin().extraPluginGate = &wire.Gate{LeaseID: "rogue", GateName: "rogue", ListenPort: 19999}
	h.latestPlugin().mu.Unlock()
	w, auditData, errInfo = h.call(http.MethodGet, "audit", nil)
	if w.Code != http.StatusOK || errInfo != nil || auditData["verified"] != false || len(auditData["issues"].([]any)) == 0 {
		t.Fatalf("expected audit drift detection, got %d %+v %+v", w.Code, auditData, errInfo)
	}
	h.latestPlugin().mu.Lock()
	h.latestPlugin().extraPluginGate = nil
	h.latestPlugin().mu.Unlock()

	// Close --all revokes all 17 leases in one transaction.
	w, data, errInfo = h.call(http.MethodPost, "inbound/close", map[string]any{
		"request_id": testRingRequestID(), "all": true,
	})
	if w.Code != http.StatusOK || errInfo != nil ||
		len(data["closed"].([]any)) != 17 || data["remaining_leases"].(json.Number).String() != "0" {
		t.Fatalf("close all failed: %d %+v %+v", w.Code, data, errInfo)
	}
}

func TestRingRelayAPIAndPreSleep(t *testing.T) {
	// 1. Unsupported default PreSleepGuard refuses relay/on with HTTP 503 relay_suspend_guard_unavailable
	// while keeping an existing outbound session running untouched.
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
inbound:
  allow_peers: [n-admin]
relay:
  port: 43210
`
	hNoGuard := newRingAPIHarness(t, ringYAML, &apiSleepMonitor{supported: false})
	w, _, errInfo := hNoGuard.call(http.MethodPut, "mode", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": hNoGuard.gen(),
		"mode": "outbound-only", "for": "1h",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("outbound-only failed: %d %+v", w.Code, errInfo)
	}
	genBefore := hNoGuard.gen()
	w, _, errInfo = hNoGuard.call(http.MethodPost, "relay/on", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": genBefore, "for": "10m",
	})
	if w.Code != http.StatusServiceUnavailable || errInfo == nil || errInfo.Code != "relay_suspend_guard_unavailable" || errInfo.ExitCode != 6 {
		t.Fatalf("expected 503 relay_suspend_guard_unavailable, got %d %+v", w.Code, errInfo)
	}
	if snap := hNoGuard.s.ring.Snapshot(); !snap.Effective.Outbound || snap.Effective.Relay || snap.AuthGeneration != genBefore {
		t.Fatalf("failed relay/on disrupted live outbound session: %+v", snap)
	}

	// 2. Supported lab SleepMonitor allows relay/on, samples sessions, updates generation across Gate open,
	// confirms 3-way revocation on relay/off, and enforces force-reap on missing proof.
	mon := &apiSleepMonitor{supported: true}
	h := newRingAPIHarness(t, ringYAML, mon)

	w, _, errInfo = h.call(http.MethodPut, "mode", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"mode": "inbound-only", "for": "1h",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("inbound-only failed: %d %+v", w.Code, errInfo)
	}
	w, _, errInfo = h.call(http.MethodPost, "relay/on", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "15m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("relay/on failed: %d %+v", w.Code, errInfo)
	}
	mon.mu.Lock()
	started := mon.started
	mon.mu.Unlock()
	if started != 1 {
		t.Fatalf("expected SleepMonitor.Start once, got %d", started)
	}

	// Wait briefly for initial Relay session sample, then check GET /v2/ring/relay/status.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p := h.latestPlugin()
		p.mu.Lock()
		n := len(p.relaySampleGens)
		p.mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w, rStatus, errInfo := h.call(http.MethodGet, "relay/status", nil)
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("relay/status failed: %d %+v", w.Code, errInfo)
	}
	if rStatus["configured"] != true || rStatus["effective"] != true || rStatus["authorized"] != true ||
		rStatus["bound"] != true || rStatus["reported_udp_port"].(json.Number).String() != "43210" {
		t.Fatalf("unexpected relay/status: %+v", rStatus)
	}

	// Open a Gate while Relay is active -> advances auth_generation without breaking Relay.
	w, _, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "ssh", "target": "127.0.0.1:2222", "port": 18022,
	})
	if w.Code != http.StatusCreated || errInfo != nil {
		t.Fatalf("open gate while relay on failed: %d %+v", w.Code, errInfo)
	}

	// Disable Relay independently -> preserves Inbound + Gate, persists relay stop mask, records 3-way proof.
	w, changeData, errInfo := h.call(http.MethodPost, "relay/off", map[string]any{
		"request_id": testRingRequestID(),
	})
	if w.Code != http.StatusOK || errInfo != nil || changeData["revocation_confirmed"] != true {
		t.Fatalf("relay/off failed: %d %+v %+v", w.Code, changeData, errInfo)
	}
	if snap := h.s.ring.Snapshot(); !snap.Effective.Inbound || snap.Effective.Relay || !snap.PerCapabilityStops.Relay.Active || snap.ManualStop.Active {
		t.Fatalf("wrong state after independent relay/off: %+v", snap)
	}
	w, rStatus, errInfo = h.call(http.MethodGet, "relay/status", nil)
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("relay/status after off failed: %d %+v", w.Code, errInfo)
	}
	rev := rStatus["revocation"].(map[string]any)
	if rStatus["effective"] != false || rev["sessions_zero"] != true || rev["prefs_cleared"] != true || rev["udp_released"] != true {
		t.Fatalf("expected 3-way revocation receipt retained in relay/status: %+v", rStatus)
	}

	// Re-enable Relay and verify pre-sleep barrier revokes cleanly before suspend!
	w, _, errInfo = h.call(http.MethodPost, "relay/on", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "15m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("second relay/on failed: %d %+v", w.Code, errInfo)
	}
	mon.mu.Lock()
	preSleep := mon.preSleep
	wake := mon.wake
	mon.mu.Unlock()
	if err := preSleep(t.Context()); err != nil {
		t.Fatalf("pre-sleep revocation failed: %v", err)
	}
	if snap := h.s.ring.Snapshot(); snap.Effective != (wire.Capabilities{}) || snap.Phase != "stopped" {
		t.Fatalf("pre-sleep did not stop plugin cleanly: %+v", snap)
	}
	wake()

	// Re-enable Relay, inject missing udp_released proof, verify HTTP 500 revocation_unconfirmed + forced child reap!
	w, _, errInfo = h.call(http.MethodPost, "relay/on", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "15m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("third relay/on failed: %d %+v", w.Code, errInfo)
	}
	plugin := h.latestPlugin()
	plugin.mu.Lock()
	plugin.dropRelayProof = "udp"
	plugin.mu.Unlock()
	w, _, errInfo = h.call(http.MethodPost, "relay/off", map[string]any{
		"request_id": testRingRequestID(),
	})
	if w.Code != http.StatusInternalServerError || errInfo == nil || errInfo.Code != "revocation_unconfirmed" || errInfo.ExitCode != 1 {
		t.Fatalf("expected 500 revocation_unconfirmed on missing udp_released proof, got %d %+v", w.Code, errInfo)
	}
	if !plugin.killed.Load() {
		t.Fatal("missing Relay revocation proof did not force-reap plugin child")
	}
}

func TestRingReductionWithRelayIgnoresUncommittedPortConflict(t *testing.T) {
	h := newRingAPIHarness(t, `schema_version: v2
node: {hostname: h, tailnet_id: tn-test, magic_dns_suffix: lab.ts.net}
inbound: {allow_peers: [n-admin]}
relay: {port: 43210}
`, &apiSleepMonitor{supported: true})
	requireIngressAPIResponse(t, h, http.MethodPut, "mode", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "inbound-only", "for": "1h",
	}, http.StatusOK)
	requireIngressAPIResponse(t, h, http.MethodPost, "relay/on", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "15m",
	}, http.StatusOK)
	openGate := func(name string, port uint16) string {
		t.Helper()
		data := requireIngressAPIResponse(t, h, http.MethodPost, "inbound/open", map[string]any{
			"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
			"name": name, "port": port, "target": "127.0.0.1:2222",
		}, http.StatusCreated)
		return data["lease"].(map[string]any)["lease_id"].(string)
	}
	first, second := openGate("first", 18022), openGate("second", 18023)
	cfg, err := store.OpenRoot(h.s.paths.ConfigDir, false)
	us1Must(t, err)
	defer cfg.Close()
	us1Must(t, cfg.WriteFileAtomic(store.ConfigFile, []byte("schema_version: v1\ndaemon: {listen: '127.0.0.1:17890'}\ncore: {controller_listen: '127.0.0.1:43210'}\n"), store.PrivateFileMode))
	if got := h.s.ringPortReservations().MihomoControllerPort; got != 43210 {
		t.Fatalf("desired controller port = %d, want conflict with the active relay", got)
	}

	closed := requireIngressAPIResponse(t, h, http.MethodPost, "inbound/close", map[string]any{
		"request_id": testRingRequestID(), "lease_id": first,
	}, http.StatusOK)
	if !slices.Equal(closed["closed"].([]any), []any{first}) {
		t.Fatalf("wrong close receipt: %+v", closed)
	}
	afterClose := h.s.ring.Snapshot()
	if leases := afterClose.Inbound.ActiveLeases; len(leases) != 1 || leases[0].LeaseID != second || !afterClose.Effective.Relay {
		t.Fatalf("close did not preserve the unrelated lease and relay: %+v", afterClose)
	}
	requireIngressAPIResponse(t, h, http.MethodPut, "capabilities", map[string]any{
		"request_id": testRingRequestID(), "capability": "inbound", "enabled": false,
	}, http.StatusOK)
	afterDisable := h.s.ring.Snapshot()
	if afterDisable.Effective.Inbound || !afterDisable.Effective.Relay || len(afterDisable.Inbound.ActiveLeases) != 0 {
		t.Fatalf("disable did not revoke the remaining lease and retain relay: %+v", afterDisable)
	}
	raw, err := h.s.state.ReadFile("ring/per_capability_stops.json")
	us1Must(t, err)
	var record struct{ Value store.RingCapabilityStops }
	us1Must(t, json.Unmarshal(raw, &record))
	if !record.Value.Inbound.Active || record.Value.Relay.Active {
		t.Fatalf("wrong durable stop: %+v", record.Value)
	}
}

func TestRingMigrateCheckAPI(t *testing.T) {
	s, _ := unitServer(t)
	token, err := store.NewCoreSecret()
	us1Must(t, err)
	const listen = "127.0.0.1:17890"
	s.discovery = store.DaemonDiscovery{Listen: listen, Token: token}
	// Note: s.ring is intentionally nil (uninitialized pre-migration workspace)!
	handler := s.handler()

	call := func(body string, contentType string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v2/ring/migrate/check", strings.NewReader(body))
		req.Host = listen
		req.Header.Set("Authorization", "Bearer "+token)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	// 1. Missing or non-32-lowercase-hex request_id MUST be rejected with HTTP 400 invalid_request.
	for _, tc := range []struct {
		body, ct string
	}{
		{"", ""},
		{"", "application/json"},
		{"{}", "application/json"},
		{`{"request_id":"short"}`, "application/json"},
		{`{"request_id":"` + strings.Repeat("A", 32) + `"}`, "application/json"},
		{`{"request_id":"` + strings.Repeat("a", 64) + `"}`, "application/json"},
	} {
		w := call(tc.body, tc.ct)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_request"`) {
			t.Fatalf("missing/invalid request_id (%q, %q) expected 400 invalid_request, got %d %s", tc.body, tc.ct, w.Code, w.Body.String())
		}
	}

	// Valid 32-lowercase-hex request_id succeeds on clean workspace.
	{
		w := call(`{"request_id":"`+testRingRequestID()+`"}`, "application/json")
		var env struct {
			SchemaVersion string               `json:"schema_version"`
			OK            bool                 `json:"ok"`
			Data          ring.MigrationReport `json:"data"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &env) != nil || env.SchemaVersion != "v2" || !env.OK || !env.Data.Ready || env.Data.LegacyPresent == nil || *env.Data.LegacyPresent {
			t.Fatalf("clean migrate/check failed: %d %s", w.Code, w.Body.String())
		}
	}

	// 2. Request-ID idempotency and conflict on POST /v2/ring/migrate/check.
	id := testRingRequestID()
	w1 := call(`{"request_id":"`+id+`"}`, "application/json")
	w2 := call(`{"request_id":"`+id+`"}`, "application/json")
	if w1.Code != http.StatusOK || w1.Body.String() != w2.Body.String() {
		t.Fatalf("migrate/check replay diverged: %d vs %d", w1.Code, w2.Code)
	}
	w3 := call(`{"request_id":"`+id+`","magic_dns_suffix":"lab.ts.net"}`, "application/json")
	if w3.Code != http.StatusConflict || !strings.Contains(w3.Body.String(), `"request_id_conflict"`) {
		t.Fatalf("expected request_id_conflict, got %d %s", w3.Code, w3.Body.String())
	}

	// 3. Reject malformed inputs (unknown field, null field, invalid content type).
	for _, body := range []string{`{"unknown":true}`, `{"magic_dns_suffix":null}`, `{"coexistence_routes":123}`} {
		w := call(body, "application/json")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_request"`) {
			t.Fatalf("bad migrate/check body %s got %d %s", body, w.Code, w.Body.String())
		}
	}

	// 4. Legacy workspace with host-coexistence routes returns identical blockers and details.report as `hoopa ring migrate --dry-run`.
	cfgRoot, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer cfgRoot.Close()
	us1Must(t, cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte("schema_version: v1\nmode: host\ncoexistence:\n  direct_tailnet_cidrs: true\n"), store.PrivateFileMode))
	us1Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 21080, rule_mode: rules}]\n"), store.PrivateFileMode))

	parseErrReport := func(w *httptest.ResponseRecorder, wantCode string) ring.MigrationReport {
		t.Helper()
		var env struct {
			SchemaVersion string `json:"schema_version"`
			OK            bool   `json:"ok"`
			Error         *struct {
				Code     string `json:"code"`
				ExitCode int    `json:"exit_code"`
				Details  struct {
					Report ring.MigrationReport `json:"report"`
				} `json:"details"`
			} `json:"error"`
		}
		if w.Code != http.StatusUnprocessableEntity || json.Unmarshal(w.Body.Bytes(), &env) != nil ||
			env.SchemaVersion != "v2" || env.OK || env.Error == nil || env.Error.Code != wantCode || env.Error.ExitCode != 3 {
			t.Fatalf("expected 422 %s exit 3, got %d %s", wantCode, w.Code, w.Body.String())
		}
		return env.Error.Details.Report
	}

	// Missing coexistence choice -> coexistence_choice_required with full report.
	rep := parseErrReport(call(`{"request_id":"`+testRingRequestID()+`"}`, "application/json"), "coexistence_choice_required")
	if rep.Ready || rep.LegacyPresent == nil || !*rep.LegacyPresent {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Choosing auto without magic_dns_suffix -> ring_suffix_required!
	rep = parseErrReport(call(`{"request_id":"`+testRingRequestID()+`","coexistence_routes":{"daily":"auto"}}`, "application/json"), "ring_suffix_required")
	if !slices.ContainsFunc(rep.Blockers, func(b ring.MigrationBlocker) bool { return b.Code == "ring_suffix_required" }) {
		t.Fatalf("missing ring_suffix_required blocker: %+v", rep.Blockers)
	}

	// Choosing unknown route -> invalid_reference!
	_ = parseErrReport(call(`{"request_id":"`+testRingRequestID()+`","coexistence_routes":{"nonexistent":"auto"}}`, "application/json"), "invalid_reference")

	// Choosing auto WITH valid magic_dns_suffix clears conversion blockers (leaving only unverified host scope).
	rep = parseErrReport(call(`{"request_id":"`+testRingRequestID()+`","coexistence_routes":{"daily":"auto"},"magic_dns_suffix":"lab.ts.net"}`, "application/json"), "legacy_serve_unverified")
	if slices.ContainsFunc(rep.Blockers, func(b ring.MigrationBlocker) bool {
		return b.Code == "coexistence_choice_required" || b.Code == "ring_suffix_required"
	}) {
		t.Fatalf("unexpected conversion blocker with explicit choice and suffix: %+v", rep.Blockers)
	}
	if !slices.ContainsFunc(rep.Preview, func(p ring.PreviewItem) bool { return p.Field == "node.magic_dns_suffix" }) {
		t.Fatalf("missing magic_dns_suffix preview: %+v", rep.Preview)
	}
}

type apiVirtualClock struct{ origin time.Time }

func (c apiVirtualClock) Sample() (ring.ClockSample, error) {
	d := time.Since(c.origin)
	return ring.ClockSample{UTC: time.Now().UTC(), Monotonic: d, Boot: d}, nil
}

func TestRingManagerRelayLiveIdleFeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		us1Must(t, err)
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		us1Must(t, err)
		defer cfgRoot.Close()
		ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
relay:
  port: 43210
schedule:
  timezone: UTC
  idle_timeout: 1m
  windows:
    - id: always
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "00:00"
      end: "23:59"
      relay: true
`
		us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(ringYAML), store.PrivateFileMode))
		daemonLock, err := paths.LockDaemon()
		us1Must(t, err)
		defer daemonLock.Close()
		stateRoot := daemonLock.Root()
		st, err := store.InitializeRingState(stateRoot)
		us1Must(t, err)
		us1Must(t, st.BindTailnet(store.RingTailnetBinding{
			TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net",
			NodeKeyHash: store.SHA256Hex([]byte("test-key")), StableID: "self", IdentityMode: "persistent",
		}))
		us1Must(t, st.Close())
		cfg, _, err := store.LoadRingConfig(cfgRoot)
		us1Must(t, err)
		cfgLock, err := paths.LockConfig(true)
		us1Must(t, err)
		_, err = cfgLock.CommitRingConfig(daemonLock, store.NewRingCommit(cfg, "", ""), 0, "")
		cfgLock.Close()
		us1Must(t, err)

		mon := &apiSleepMonitor{supported: true}
		var plugin *apiTestPlugin
		mgr, err := ring.NewManager(paths, stateRoot, ring.Options{
			Clock:        apiVirtualClock{origin: time.Now()},
			SleepMonitor: mon,
			LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
				p := newAPITestPlugin(id)
				p.relaySessionsCount = 1
				p.relayActiveCount = 0
				plugin = p
				return p, p.kill, p.done, nil
			},
		})
		us1Must(t, err)
		defer mgr.Shutdown(context.Background())

		// Start via bare Up inside the active scheduled window (rank-5 with idle_timeout: 1m, Relay: true).
		us1Must(t, mgr.SetMode(t.Context(), ring.ModeRequest{ID: wire.NewID(), Expected: mgr.Snapshot().AuthGeneration, Up: true}))
		if snap := mgr.Snapshot(); !snap.Effective.Relay || snap.Phase != "ready" {
			t.Fatalf("expected active relay window, got %+v", snap)
		}

		// Advance 70s in virtual time: watchPolicy ticks 700 times (every 100ms) while
		// RelayCoordinator samples every 5s. Idle suppression must trigger after 60s of
		// continuous zero-delta Relay samples (1 baseline + 60s idle).
		time.Sleep(70 * time.Second)
		synctest.Wait()

		snap := mgr.Snapshot()
		if snap.Phase != "stopped" || snap.SuppressedWindowID == "" || snap.Effective != (wire.Capabilities{}) {
			t.Fatalf("expected live Relay idle auto-stop with suppression, got phase=%s suppressed=%q effective=%+v",
				snap.Phase, snap.SuppressedWindowID, snap.Effective)
		}
		plugin.mu.Lock()
		sampleCount := len(plugin.relaySampleGens)
		plugin.mu.Unlock()
		if sampleCount < 13 {
			t.Fatalf("expected >= 13 live 5s Relay samples before 1m idle stop, got %d", sampleCount)
		}
	})
}
