package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type ergonomicsClock struct {
	origin    time.Time
	utcOffset atomic.Int64
}

func (c *ergonomicsClock) Sample() (ring.ClockSample, error) {
	d := time.Since(c.origin)
	return ring.ClockSample{
		UTC:       time.Now().UTC().Add(time.Duration(c.utcOffset.Load())),
		Monotonic: d,
		Boot:      d,
	}, nil
}

type ergonomicsLoginPlugin struct {
	*apiTestPlugin
	loginMu  sync.Mutex
	state    string
	identity store.RingTailnetBinding
}

func (p *ergonomicsLoginPlugin) Up(ctx context.Context, g uint64, req wire.UpRequest) (wire.UpResponse, error) {
	_, err := p.apiTestPlugin.Up(ctx, g, req)
	p.loginMu.Lock()
	state := p.state
	p.loginMu.Unlock()
	return wire.UpResponse{OperationID: "up-op", BackendState: state}, err
}

func (p *ergonomicsLoginPlugin) Login(_ context.Context, g uint64, req wire.LoginRequest) (wire.LoginResponse, error) {
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	p.apiTestPlugin.mu.Lock()
	p.apiTestPlugin.gen = g
	p.apiTestPlugin.mu.Unlock()
	if req.ConfirmTailnet != "" {
		p.state = "running"
		return wire.LoginResponse{OperationID: "confirm-op", BackendState: p.state}, nil
	}
	if p.state == "needs_confirmation" {
		return wire.LoginResponse{OperationID: "login-op", BackendState: p.state}, nil
	}
	p.state = "auth_login"
	return wire.LoginResponse{
		OperationID:  "login-op",
		BackendState: p.state,
		AuthURL:      "https://login.example.test/auth",
	}, nil
}

func (p *ergonomicsLoginPlugin) Status(ctx context.Context, g uint64, summary bool) (wire.StatusResponse, error) {
	st, err := p.apiTestPlugin.Status(ctx, g, summary)
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	match := p.state == "running"
	st.BackendState = p.state
	st.IdentityMatch = &match
	st.LoginRequired = p.state == "needs_login"
	if match || p.state == "needs_confirmation" {
		st.TailnetID = p.identity.TailnetID
		st.MagicDNSSuffix = p.identity.MagicDNSSuffix
		st.SelfStableID = p.identity.StableID
		st.NodeKeyHash = p.identity.NodeKeyHash
	}
	return st, err
}

func TestRingAPIExplicitOverridesRequireFor(t *testing.T) {
	ringYAML := `schema_version: v2
mode: outbound-only
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-admin]
inbound:
  allow_peers: [n-admin]
relay:
  port: 43210
`
	h := newRingAPIHarness(t, ringYAML, &apiSleepMonitor{supported: true})
	commitRingAPIHarnessConfig(t, h)

	// All non-zero explicit overrides without "for" MUST return HTTP 400 invalid_request (exit 2)
	// with clear two-path guidance.
	missingForCases := []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{
			name: "up_mode_outbound", method: http.MethodPost, path: "up",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "outbound-only"},
		},
		{
			name: "up_capabilities_nonzero", method: http.MethodPost, path: "up",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "capabilities": wire.Capabilities{Outbound: true}},
		},
		{
			name: "mode_outbound", method: http.MethodPut, path: "mode",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "outbound-only"},
		},
		{
			name: "mode_capabilities_nonzero", method: http.MethodPut, path: "mode",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "capabilities": wire.Capabilities{Inbound: true}},
		},
		{
			name: "capabilities_outbound_enable", method: http.MethodPut, path: "capabilities",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "capability": "outbound", "enabled": true},
		},
		{
			name: "capabilities_inbound_enable", method: http.MethodPut, path: "capabilities",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "capability": "inbound", "enabled": true},
		},
		{
			name: "capabilities_relay_enable", method: http.MethodPut, path: "capabilities",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "capability": "relay", "enabled": true},
		},
		{
			name: "relay_on", method: http.MethodPost, path: "relay/on",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()},
		},
		{
			name: "up_mode_empty_for", method: http.MethodPost, path: "up",
			body: map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "outbound-only", "for": ""},
		},
	}
	for _, tc := range missingForCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			w, _, errInfo := h.call(tc.method, tc.path, tc.body)
			if w.Code != http.StatusBadRequest || errInfo == nil || errInfo.Code != "invalid_request" || errInfo.ExitCode != 2 {
				t.Fatalf("%s: got status=%d err=%+v, want 400 invalid_request exit 2", tc.name, w.Code, errInfo)
			}
			next, _ := errInfo.Details["next_step"].(string)
			if errInfo.Details["reason"] != "duration_required" || !strings.Contains(next, "--for") || !strings.Contains(next, "hoopa ring up") {
				t.Fatalf("%s: missing two-path guidance in details: %+v", tc.name, errInfo.Details)
			}
		})
	}
	if h.latestPlugin() != nil || h.gen() != 0 {
		t.Fatalf("rejected overrides mutated state: plugin=%v gen=%d", h.latestPlugin() != nil, h.gen())
	}

	// Stop / disable / all-zero operations MUST succeed WITHOUT "for", and still reject "for" when supplied.
	zeroAllowedCases := []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{
			name: "up_stopped", method: http.MethodPost, path: "up",
			body: map[string]any{"request_id": testRingRequestID(), "mode": "stopped"},
		},
		{
			name: "up_zero_caps", method: http.MethodPost, path: "up",
			body: map[string]any{"request_id": testRingRequestID(), "capabilities": wire.Capabilities{}},
		},
		{
			name: "mode_stopped", method: http.MethodPut, path: "mode",
			body: map[string]any{"request_id": testRingRequestID(), "mode": "stopped"},
		},
		{
			name: "mode_zero_caps", method: http.MethodPut, path: "mode",
			body: map[string]any{"request_id": testRingRequestID(), "capabilities": wire.Capabilities{}},
		},
		{
			name: "capabilities_disable", method: http.MethodPut, path: "capabilities",
			body: map[string]any{"request_id": testRingRequestID(), "capability": "outbound", "enabled": false},
		},
		{
			name: "relay_off", method: http.MethodPost, path: "relay/off",
			body: map[string]any{"request_id": testRingRequestID()},
		},
		{
			name: "down", method: http.MethodPost, path: "down",
			body: map[string]any{"request_id": testRingRequestID()},
		},
	}
	for _, tc := range zeroAllowedCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			w, _, errInfo := h.call(tc.method, tc.path, tc.body)
			if w.Code != http.StatusOK || errInfo != nil {
				t.Fatalf("%s: got status=%d err=%+v, want 200", tc.name, w.Code, errInfo)
			}
		})
	}

	// Supplying "for" on zero/disable operations MUST be rejected with 400 invalid_request.
	for _, tc := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "up", map[string]any{"request_id": testRingRequestID(), "mode": "stopped", "for": "1h"}},
		{http.MethodPut, "mode", map[string]any{"request_id": testRingRequestID(), "capabilities": wire.Capabilities{}, "for": "1h"}},
		{http.MethodPut, "capabilities", map[string]any{"request_id": testRingRequestID(), "capability": "outbound", "enabled": false, "for": "1h"}},
		{http.MethodPost, "down", map[string]any{"request_id": testRingRequestID(), "for": "1h"}},
		{http.MethodPost, "relay/off", map[string]any{"request_id": testRingRequestID(), "for": "1h"}},
	} {
		w, _, errInfo := h.call(tc.method, tc.path, tc.body)
		if w.Code != http.StatusBadRequest || errInfo == nil || errInfo.Code != "invalid_request" {
			t.Fatalf("%s %s with forbidden for: got %d %+v", tc.method, tc.path, w.Code, errInfo)
		}
	}

	// Bare POST /v2/ring/up (template) works with AND without "for", and explicit overrides work WITH "for".
	w, _, errInfo := h.call(http.MethodPost, "up", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("bare template up failed: %d %+v", w.Code, errInfo)
	}
	w, _, errInfo = h.call(http.MethodPost, "up", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "30m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("bounded template up failed: %d %+v", w.Code, errInfo)
	}
	w, _, errInfo = h.call(http.MethodPost, "relay/on", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "10m",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("relay/on with for failed: %d %+v", w.Code, errInfo)
	}
}

func TestRingAPITemplateEmptyAndOutsideWindow(t *testing.T) {
	t.Run("template_empty", func(t *testing.T) {
		// All 3 capability switches disabled (default false).
		emptyYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-admin]
`
		h := newRingAPIHarness(t, emptyYAML, nil)
		commitRingAPIHarnessConfig(t, h)

		// Bare POST /v2/ring/up and bounded bare POST /v2/ring/up both return 409 template_empty (exit 6).
		for _, body := range []map[string]any{
			{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()},
			{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "1h"},
		} {
			w, _, errInfo := h.call(http.MethodPost, "up", body)
			if w.Code != http.StatusConflict || errInfo == nil || errInfo.Code != "template_empty" || errInfo.ExitCode != 6 {
				t.Fatalf("empty template up (%+v): got status=%d err=%+v, want 409 template_empty exit 6", body, w.Code, errInfo)
			}
			next, _ := errInfo.Details["next_step"].(string)
			if !strings.Contains(next, "config/ring.yaml") || !strings.Contains(next, "hoopa apply") || !strings.Contains(next, "--for") {
				t.Fatalf("template_empty next_step missing guidance: %q", next)
			}
		}

		// Explicit bounded override still works on an empty template.
		w, _, errInfo := h.call(http.MethodPost, "up", map[string]any{
			"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "outbound-only", "for": "30m",
		})
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("explicit bounded override on empty template failed: %d %+v", w.Code, errInfo)
		}
	})

	t.Run("outside_window", func(t *testing.T) {
		// Pick a guaranteed future 1-hour window strictly outside the current UTC time.
		now := time.Now().UTC()
		future := now.Add(2 * time.Hour)
		dayNames := [...]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
		startHour := future.Hour()
		endHour := startHour + 1
		winDay := dayNames[future.Weekday()]
		if endHour >= 24 {
			// Avoid midnight wrap by placing the future window at 01:00-02:00 tomorrow UTC.
			tomorrow := now.Add(24 * time.Hour)
			winDay = dayNames[tomorrow.Weekday()]
			startHour = 1
			endHour = 2
		}
		schedYAML := fmt.Sprintf(`schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-admin]
schedule:
  timezone: UTC
  windows:
    - id: future-win
      days: [%s]
      start: "%02d:00"
      end: "%02d:00"
      mode: outbound-only
`, winDay, startHour, endHour)
		h := newRingAPIHarness(t, schedYAML, nil)
		commitRingAPIHarnessConfig(t, h)

		for _, body := range []map[string]any{
			{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()},
			{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "1h"},
		} {
			w, _, errInfo := h.call(http.MethodPost, "up", body)
			if w.Code != http.StatusForbidden || errInfo == nil || errInfo.Code != "outside_window" || errInfo.ExitCode != 6 {
				t.Fatalf("outside_window up (%+v): got status=%d err=%+v, want 403 outside_window exit 6", body, w.Code, errInfo)
			}
			nw, ok := errInfo.Details["next_window"].(map[string]any)
			if !ok || nw["id"] != "future-win" || nw["starts_at"] == "" || nw["ends_at"] == "" {
				t.Fatalf("outside_window missing next_window detail: %+v", errInfo.Details)
			}
			next, _ := errInfo.Details["next_step"].(string)
			if !strings.Contains(next, "window") || !strings.Contains(next, "--for") {
				t.Fatalf("outside_window next_step missing guidance: %q", next)
			}
		}

		// Explicit bounded override works even outside schedule windows.
		w, _, errInfo := h.call(http.MethodPost, "up", map[string]any{
			"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "outbound-only", "for": "30m",
		})
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("explicit override outside window failed: %d %+v", w.Code, errInfo)
		}
	})
}

func TestRingAPILoginAuthNOnlyAndStatusTransparency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := unitServer(t)
		s.opts.ringLab = true
		token, err := store.NewCoreSecret()
		us1Must(t, err)
		const listen = "127.0.0.1:17895"
		s.discovery = store.DaemonDiscovery{Listen: listen, Token: token}
		s.ringJournal = NewRingEventJournal(s)

		const ringYAML = `schema_version: v2
mode: outbound-only
node:
  hostname: h
outbound:
  allowed_peers: [n-admin]
schedule:
  max_session: 45m
`
		cfgRoot, err := store.OpenRoot(s.paths.ConfigDir, true)
		us1Must(t, err)
		us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(ringYAML), store.PrivateFileMode))
		us1Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 21080, rule_mode: rules}]\n"), store.PrivateFileMode))
		cfg, _, err := store.LoadRingConfig(cfgRoot)
		us1Must(t, err)
		us1Must(t, cfgRoot.Close())

		// Unbound initial state (no BindTailnet yet) to exercise real POST /v2/ring/login.
		st, err := store.InitializeRingState(s.state)
		us1Must(t, err)
		us1Must(t, st.Close())
		daemonLock, err := s.paths.LockDaemon()
		us1Must(t, err)
		cfgLock, err := s.paths.LockConfig(true)
		us1Must(t, err)
		_, err = cfgLock.CommitRingConfig(daemonLock, store.NewRingCommit(cfg, "", ""), 0, "")
		cfgLock.Close()
		daemonLock.Close()
		us1Must(t, err)

		clk := &ergonomicsClock{origin: time.Now()}
		identity := store.RingTailnetBinding{
			TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net",
			NodeKeyHash: store.SHA256Hex([]byte("test-key")), StableID: "self", IdentityMode: "persistent",
		}
		var mu sync.Mutex
		var loginPlugins []*ergonomicsLoginPlugin
		initialState := "needs_login"
		mgr, err := ring.NewManager(s.paths, s.state, ring.Options{
			Clock:            clk,
			PortReservations: s.ringPortReservations,
			LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
				mu.Lock()
				stName := initialState
				mu.Unlock()
				p := &ergonomicsLoginPlugin{
					apiTestPlugin: newAPITestPlugin(id),
					state:         stName,
					identity:      identity,
				}
				mu.Lock()
				loginPlugins = append(loginPlugins, p)
				mu.Unlock()
				return p, p.kill, p.done, nil
			},
		})
		us1Must(t, err)
		defer func() {
			_ = mgr.Shutdown(context.Background())
			s.finishRingEvents()
		}()
		s.ring = mgr
		h := &ringAPIHarness{t: t, s: s, h: s.handler(), listen: listen, token: token}

		// 1. POST /v2/ring/login (bare -> sign-in -> confirm) confirms binding AND leaves Ring stopped (AuthN-only!).
		w, loginStart, errInfo := h.call(http.MethodPost, "login", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": h.gen(),
		})
		if w.Code != http.StatusAccepted || errInfo != nil || loginStart["state"] != "pending" {
			t.Fatalf("POST /v2/ring/login start failed: %d data=%+v err=%+v", w.Code, loginStart, errInfo)
		}
		opID, _ := loginStart["operation_id"].(string)
		if opID == "" {
			t.Fatalf("missing operation_id in login response: %+v", loginStart)
		}

		// Simulate interactive browser sign-in completing on the plugin.
		mu.Lock()
		p0 := loginPlugins[len(loginPlugins)-1]
		mu.Unlock()
		p0.loginMu.Lock()
		p0.state = "needs_confirmation"
		p0.loginMu.Unlock()
		for range 50 {
			if mgr.Snapshot().Phase == "needs_confirmation" {
				break
			}
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
		}
		if mgr.Snapshot().Phase != "needs_confirmation" {
			t.Fatalf("expected phase needs_confirmation, got %s", mgr.Snapshot().Phase)
		}

		w, candData, errInfo := h.call(http.MethodPost, "login", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": h.gen(),
		})
		if w.Code != http.StatusAccepted || errInfo != nil || candData["state"] != "needs_confirmation" {
			t.Fatalf("POST /v2/ring/login candidate failed: %d data=%+v err=%+v", w.Code, candData, errInfo)
		}

		w, loginData, errInfo := h.call(http.MethodPost, "login", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": h.gen(),
			"confirm_tailnet":          "tn-test",
			"operation_id":             opID,
		})
		if w.Code != http.StatusOK || errInfo != nil || loginData["state"] != "confirmed" {
			t.Fatalf("POST /v2/ring/login confirm failed: %d data=%+v err=%+v", w.Code, loginData, errInfo)
		}

		// Switch future launches (after binding) to normal running state.
		mu.Lock()
		initialState = "running"
		mu.Unlock()

		w, stData, errInfo := h.call(http.MethodGet, "status", nil)
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("GET /v2/ring/status after login failed: %d %+v", w.Code, errInfo)
		}
		if stData["phase"] != "stopped" || stData["template_armed"] != false || stData["authorization_kind"] != "none" {
			t.Fatalf("login did not leave Ring stopped & unarmed: phase=%v template_armed=%v auth_kind=%v",
				stData["phase"], stData["template_armed"], stData["authorization_kind"])
		}
		eff := stData["effective"].(map[string]any)
		if eff["outbound"] != false || eff["inbound"] != false || eff["relay"] != false {
			t.Fatalf("login activated capabilities unexpectedly: %+v", eff)
		}

		// 2. Start a bounded manual override (1m), verify status transparency fields while active.
		w, _, errInfo = h.call(http.MethodPost, "up", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": h.gen(),
			"mode":                     "outbound-only",
			"for":                      "1m",
		})
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("manual bounded up failed: %d %+v", w.Code, errInfo)
		}
		w, stData, errInfo = h.call(http.MethodGet, "status", nil)
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("status while active failed: %d %+v", w.Code, errInfo)
		}
		if stData["phase"] != "ready" || stData["template_armed"] != false ||
			stData["authorization_kind"] != "manual_session" ||
			stData["hard_end"] == nil || stData["wire_end"] == nil ||
			stData["auto_renew"] != false || stData["ticket_rotation"] != false {
			t.Fatalf("active manual_session transparency mismatch: %+v", stData)
		}
		var limitedBy []string
		if rawLim, ok := stData["limited_by"].([]any); ok {
			for _, item := range rawLim {
				if s, ok := item.(string); ok {
					limitedBy = append(limitedBy, s)
				}
			}
		}
		if !slices.Contains(limitedBy, "requested_duration") {
			t.Fatalf("expected requested_duration in limited_by, got %v", limitedBy)
		}
		capDetails, ok := stData["capability_details"].(map[string]any)
		if !ok || capDetails["outbound"] == nil {
			t.Fatalf("missing capability_details.outbound: %+v", stData["capability_details"])
		}

		// 3. Advance virtual time past 1m expiry -> GET /v2/ring/status MUST preserve
		//    stop_reason: "session_expired" (NEVER overwritten by "manual_stop"!) alongside
		//    stop_protection: "manual_stop" and stop_trigger_reason: "session_expired".
		time.Sleep(65 * time.Second)
		synctest.Wait()

		w, stData, errInfo = h.call(http.MethodGet, "status", nil)
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("status after expiry failed: %d %+v", w.Code, errInfo)
		}
		if stData["phase"] != "stopped" ||
			stData["stop_reason"] != "session_expired" ||
			stData["stop_protection"] != "manual_stop" ||
			stData["stop_trigger_reason"] != "session_expired" {
			t.Fatalf("session_expired status overwritten or incomplete: phase=%v stop_reason=%v stop_protection=%v stop_trigger_reason=%v",
				stData["phase"], stData["stop_reason"], stData["stop_protection"], stData["stop_trigger_reason"])
		}

		// 4. Bare template activation -> exposes template_armed: true, template_continuous, auto_renew: true,
		//    ticket_rotation: true, rotate_at, wire_end, limited_by: ["wire_slice"], and no hard_end.
		w, _, errInfo = h.call(http.MethodPost, "up", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": h.gen(),
		})
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("bare template up failed: %d %+v", w.Code, errInfo)
		}
		w, stData, errInfo = h.call(http.MethodGet, "status", nil)
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("status during continuous template failed: %d %+v", w.Code, errInfo)
		}
		if stData["template_armed"] != true || stData["authorization_kind"] != "template_continuous" ||
			stData["auto_renew"] != true || stData["ticket_rotation"] != true ||
			stData["hard_end"] != nil || stData["wire_end"] == nil || stData["rotate_at"] == nil {
			t.Fatalf("continuous template transparency mismatch: %+v", stData)
		}

		// 5. Inject a clock backward jump -> GET /v2/ring/status exposes faulted clock_diagnostics.
		clk.utcOffset.Store(-int64(5 * time.Second))
		time.Sleep(2 * time.Second)
		synctest.Wait()

		w, stData, errInfo = h.call(http.MethodGet, "status", nil)
		if w.Code != http.StatusOK || errInfo != nil {
			t.Fatalf("status after clock fault failed: %d %+v", w.Code, errInfo)
		}
		cd, ok := stData["clock_diagnostics"].(map[string]any)
		if !ok {
			t.Fatalf("missing clock_diagnostics after clock fault: %+v", stData)
		}
		if cd["clock_fault_kind"] == "" || cd["clock_fault_kind"] == nil ||
			cd["recovery_state"] == "healthy" || cd["recovery_state"] == "" || cd["recovery_state"] == nil ||
			cd["recovery_blocker"] == "" || cd["recovery_blocker"] == nil {
			t.Fatalf("unexpected clock_diagnostics on clock fault: %+v", cd)
		}
		// Keep JSON assertion sanity check that everything round-trips cleanly.
		if raw, err := json.Marshal(stData); err != nil || !strings.Contains(string(raw), `"clock_diagnostics"`) {
			t.Fatalf("failed to marshal status: %v", err)
		}
	})
}

func TestRingAPI72hSessionVs12hGateCap(t *testing.T) {
	ringYAML := `schema_version: v2
mode: outbound-only
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-admin]
inbound:
  allow_peers: [n-admin]
schedule:
  max_session: 72h
`
	h := newRingAPIHarness(t, ringYAML, &apiSleepMonitor{supported: true})
	commitRingAPIHarnessConfig(t, h)
	start := time.Now().UTC()

	// 1. POST /v2/ring/up with --mode outbound-only --for 72h succeeds when schedule.max_session is 72h.
	w, _, errInfo := h.call(http.MethodPost, "up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.gen(),
		"mode":                     "outbound-only",
		"for":                      "72h",
	})
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("POST /v2/ring/up 72h failed: status=%d err=%+v", w.Code, errInfo)
	}

	w, stData, errInfo := h.call(http.MethodGet, "status", nil)
	if w.Code != http.StatusOK || errInfo != nil {
		t.Fatalf("GET /v2/ring/status failed: status=%d err=%+v", w.Code, errInfo)
	}
	if stData["authorization_kind"] != "manual_session" ||
		stData["auto_renew"] != false ||
		stData["ticket_rotation"] != true {
		t.Fatalf("unexpected 72h session status fields: %+v", stData)
	}
	hardEndStr, _ := stData["hard_end"].(string)
	wireEndStr, _ := stData["wire_end"].(string)
	hardEnd, err := time.Parse(time.RFC3339Nano, hardEndStr)
	if err != nil {
		t.Fatalf("invalid hard_end %q: %v", hardEndStr, err)
	}
	wireEnd, err := time.Parse(time.RFC3339Nano, wireEndStr)
	if err != nil {
		t.Fatalf("invalid wire_end %q: %v", wireEndStr, err)
	}
	if d := hardEnd.Sub(start); d < 71*time.Hour || d > 73*time.Hour {
		t.Fatalf("hard_end delta = %v, want ~72h", d)
	}
	if d := wireEnd.Sub(start); d < 11*time.Hour || d > 13*time.Hour {
		t.Fatalf("wire_end delta = %v, want ~12h", d)
	}

	// 2. Session duration > 72h (73h) MUST return 400 invalid_request.
	w, _, errInfo = h.call(http.MethodPost, "up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.gen(),
		"mode":                     "outbound-only",
		"for":                      "73h",
	})
	if w.Code != http.StatusBadRequest || errInfo == nil || errInfo.Code != "invalid_request" {
		t.Fatalf("POST /v2/ring/up 73h: got status=%d err=%+v, want 400 invalid_request", w.Code, errInfo)
	}

	// 3. Temporary Gate TTL > 12h (13h) MUST still return 400 invalid_request.
	w, _, errInfo = h.call(http.MethodPost, "inbound/open", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.gen(),
		"name":                     "g1",
		"protocol":                 "tcp",
		"port":                     8443,
		"target":                   "127.0.0.1:3000",
		"allow_peers":              []string{"n-admin"},
		"ttl":                      "13h",
	})
	if w.Code != http.StatusBadRequest || errInfo == nil || errInfo.Code != "invalid_request" {
		t.Fatalf("POST /v2/ring/inbound/open 13h: got status=%d err=%+v, want 400 invalid_request", w.Code, errInfo)
	}
}

func commitRingAPIHarnessConfig(t *testing.T, h *ringAPIHarness) {
	t.Helper()
	daemonLock, err := h.s.paths.LockDaemon()
	us1Must(t, err)
	defer daemonLock.Close()
	cfgLock, err := h.s.paths.LockConfig(true)
	us1Must(t, err)
	defer cfgLock.Close()
	cfg, _, err := store.LoadRingConfig(cfgLock.Root())
	us1Must(t, err)
	_, err = cfgLock.CommitRingConfig(daemonLock, store.NewRingCommit(cfg, "", ""), 0, "")
	us1Must(t, err)
}

func TestRegressionP1_2DaemonBareUpUncommittedReturns409Exit6(t *testing.T) {
	s, _ := unitServer(t)
	s.opts.ringLab = true
	token, err := store.NewCoreSecret()
	us1Must(t, err)
	const listen = "127.0.0.1:17892"
	s.discovery = store.DaemonDiscovery{Listen: listen, Token: token}
	s.ringJournal = NewRingEventJournal(s)

	cfgRoot, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn-test, magic_dns_suffix: lab.ts.net}\n"), store.PrivateFileMode))
	us1Must(t, cfgRoot.Close())

	// Initialize Ring state WITHOUT committing ring.yaml (commit.Revision == 0).
	st, err := store.InitializeRingState(s.state)
	us1Must(t, err)
	us1Must(t, st.BindTailnet(store.RingTailnetBinding{
		TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash: store.SHA256Hex([]byte("test-key")), StableID: "self", IdentityMode: "persistent",
	}))
	us1Must(t, st.Close())

	mgr, err := ring.NewManager(s.paths, s.state, ring.Options{
		PortReservations: s.ringPortReservations,
		LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
			p := newAPITestPlugin(id)
			return p, p.kill, p.done, nil
		},
	})
	us1Must(t, err)
	defer func() {
		_ = mgr.Shutdown(context.Background())
		s.finishRingEvents()
	}()
	s.ring = mgr
	h := &ringAPIHarness{t: t, s: s, h: s.handler(), listen: listen, token: token}

	for _, body := range []map[string]any{
		{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()},
		{"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "for": "1h"},
	} {
		w, _, errInfo := h.call(http.MethodPost, "up", body)
		if w.Code != http.StatusConflict || errInfo == nil || errInfo.Code != "config_uncommitted" || errInfo.ExitCode != 6 {
			t.Fatalf("uncommitted bare up (%+v): got status=%d err=%+v, want 409 config_uncommitted exit 6", body, w.Code, errInfo)
		}
	}
	if s.ring.Snapshot().Binding.TemplateArmed {
		t.Fatal("uncommitted bare up armed template")
	}
}
