package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// TestRingStatusOfflineEmptyCacheFixture verifies T056: an empty-cache offline
// status query (both OfflineRingStatus and GET /v2/ring/status when Ring is
// uninitialized/offline) never fabricates lockdown=false, effective=000, or
// active_gates=[], strictly emits required nulls, caps legacy_exposure <= 8,
// and performs zero filesystem writes.
func TestRingStatusOfflineEmptyCacheFixture(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}

	// 1. OfflineRingStatus against completely empty workspace.
	offline, err := OfflineRingStatus(context.Background(), paths)
	if err != nil {
		t.Fatalf("OfflineRingStatus: %v", err)
	}
	rawOffline, err := json.Marshal(offline)
	if err != nil {
		t.Fatal(err)
	}
	assertOfflineStatusJSONContract(t, "OfflineRingStatus", rawOffline)

	// Zero writes to empty home directory.
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("OfflineRingStatus wrote to empty workspace: %v", entries)
	}

	// 2. HTTP GET /v2/ring/status when daemon Server has s.ring == nil (offline/unverified).
	s, _ := unitServer(t)
	s.ring = nil
	token, err := store.NewCoreSecret()
	if err != nil {
		t.Fatal(err)
	}
	const listen = "127.0.0.1:17901"
	s.discovery = store.DaemonDiscovery{Listen: listen, Token: token}
	h := s.handler()

	req := httptest.NewRequest(http.MethodGet, "/v2/ring/status", nil)
	req.Host = listen
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v2/ring/status uninitialized HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		SchemaVersion string          `json:"schema_version"`
		OK            bool            `json:"ok"`
		Data          json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.SchemaVersion != "v2" || !env.OK {
		t.Fatalf("invalid envelope: %s", rec.Body.String())
	}
	assertOfflineStatusJSONContract(t, "GET /v2/ring/status (s.ring==nil)", env.Data)
}

func assertOfflineStatusJSONContract(t *testing.T, label string, raw []byte) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: invalid JSON: %v\n%s", label, err, raw)
	}

	// Strictly nullable fields MUST be present and JSON null when offline/empty-cache.
	mustBeNull := []string{
		"effective",
		"mode",
		"instance_id",
		"lockdown",
		"stop_reason",
		"expires_at",
		"remaining_sec",
		"current_window",
		"next_window",
		"suppressed_window_id",
		"control_connected",
		"home_derp",
		"key_expiry_at",
		"key_expiry_remaining_sec",
		"peer_path_summary",
		"gate_count",
		"active_gates",
		"active_gates_truncated",
	}
	for _, field := range mustBeNull {
		val, exists := doc[field]
		if !exists {
			t.Errorf("%s: missing key %q in JSON:\n%s", label, field, raw)
			continue
		}
		if val != nil {
			t.Errorf("%s: key %q = %#v, want null", label, field, val)
		}
	}

	if got := doc["phase"]; got != "unknown" {
		t.Errorf("%s: phase = %#v, want \"unknown\"", label, got)
	}
	if got := doc["degradation_warnings_truncated"]; got != false {
		t.Errorf("%s: degradation_warnings_truncated = %#v, want false", label, got)
	}
	if warnings, ok := doc["degradation_warnings"].([]any); !ok || len(warnings) != 0 {
		t.Errorf("%s: degradation_warnings = %#v, want []", label, doc["degradation_warnings"])
	}

	// Observation and control_observation must report freshness: "unknown".
	for _, obsKey := range []string{"observation", "control_observation"} {
		obs, ok := doc[obsKey].(map[string]any)
		if !ok {
			t.Errorf("%s: %s missing or not object", label, obsKey)
			continue
		}
		if obs["freshness"] != "unknown" || obs["confidence"] != "unknown" {
			t.Errorf("%s: %s = %+v, want freshness=unknown confidence=unknown", label, obsKey, obs)
		}
	}

	// Relay effective MUST be null offline.
	relay, ok := doc["relay"].(map[string]any)
	if !ok {
		t.Fatalf("%s: relay missing", label)
	}
	if v, exists := relay["effective"]; !exists || v != nil {
		t.Errorf("%s: relay.effective = %#v (exists=%v), want null", label, v, exists)
	}

	// Legacy exposure summary bounded and present.
	legacy, ok := doc["legacy_exposure"].(map[string]any)
	if !ok {
		t.Fatalf("%s: legacy_exposure missing", label)
	}
	if scopes, ok := legacy["scopes"].([]any); !ok || len(scopes) > 8 {
		t.Errorf("%s: legacy_exposure.scopes invalid or >8: %#v", label, legacy["scopes"])
	}
	if blockers, ok := legacy["blockers"].([]any); !ok || len(blockers) > 8 {
		t.Errorf("%s: legacy_exposure.blockers invalid or >8: %#v", label, legacy["blockers"])
	}
}

// TestRingStatusOnlineEnrichedFieldsAndBounds verifies T056 online status
// enrichment: independent control_connected (never inferred solely from
// backend_state=="Running"), home_derp, key_expiry_at/key_expiry_remaining_sec,
// peer_path_summary, degradation_warnings cap (<=16), active_gates cap (<=16),
// and legacy_exposure cap (<=8).
func TestRingStatusOnlineEnrichedFieldsAndBounds(t *testing.T) {
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db, n-admin]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
inbound:
  presets: {}
`
	h := newRingAPIHarness(t, ringYAML, &apiSleepMonitor{supported: true})
	// Wire ObserveHub status provider + bring Ring up in bidirectional mode.
	h.s.ring.ObserveHub().SetStatusProvider(func(now time.Time) ring.PublicStatus {
		return h.s.ringPublicStatus(context.Background(), now)
	})
	w, _, apiErr := h.call(http.MethodPost, "up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.gen(),
		"mode":                     "bidirectional",
		"for":                      "1h",
	})
	if w.Code != http.StatusOK || apiErr != nil {
		t.Fatalf("ring up failed (%d): %+v", w.Code, apiErr)
	}

	now := time.Now().UTC()
	nowMS := uint64(now.UnixMilli())
	exp := now.Add(36 * time.Hour)
	expMS := uint64(exp.UnixMilli())
	derp := uint16(7)

	// 1. Verify control_connected is NOT fabricated from backend_state=="Running":
	//    plugin status has BackendState="running" and ControlConnected=nil.
	w, data, apiErr := h.call(http.MethodGet, "status", nil)
	if w.Code != http.StatusOK || apiErr != nil {
		t.Fatalf("status failed (%d): %+v", w.Code, apiErr)
	}
	if v, ok := data["control_connected"]; !ok || v != nil {
		t.Fatalf("control_connected should be null when plugin only reported backend_state=running, got %#v", v)
	}

	// 2. Feed live observation with explicit control_connected=true, home_derp=7,
	//    key_expiry_at, 2 peers (direct + derp), and >16 warnings into ObserveHub.
	p := h.latestPlugin()
	p.mu.Lock()
	p.keyExpiryAt = &expMS
	p.mu.Unlock()

	ccTrue := true
	ctrlSeq := uint64(1)
	err := h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
		Type:             "event",
		Seq:              &ctrlSeq,
		InstanceID:       p.instanceID,
		AuthGeneration:   h.gen(),
		ObservedAtUnixMS: nowMS,
		Data: &wire.ControlUpdate{
			Kind:                  "control_update",
			ObservationGeneration: 100,
			BackendState:          "running",
			ControlConnected:      &ccTrue,
			ControlObservation:    wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
			HomeDERP:              &derp,
			KeyExpiryAtUnixMS:     &expMS,
		},
	})
	if err != nil {
		t.Fatalf("ApplyPrivateFrame control_update: %v", err)
	}

	// Seed 2 peers in ObserveHub so peer_path_summary is populated.
	online := true
	for i, spec := range []struct {
		id, alias, path string
	}{
		{"n-db", "db.corp.internal", "direct"},
		{"n-admin", "admin.corp.internal", "derp"},
	} {
		seq := uint64(i + 2)
		_ = h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
			Type:             "event",
			Seq:              &seq,
			InstanceID:       p.instanceID,
			AuthGeneration:   h.gen(),
			ObservedAtUnixMS: nowMS,
			Data: &wire.PeerDirectoryUpdate{
				Kind:             "peer_directory_update",
				Action:           "upsert",
				PeerStableID:     spec.id,
				DirectoryVersion: seq,
				Peer: &wire.PeerSnapshot{
					PeerStableID: spec.id,
					Alias:        spec.alias,
					Online:       &online,
					Path:         spec.path,
					HomeDERP:     &derp,
					Observation:  wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
				},
			},
		})
	}

	// Emit 20 distinct warnings into ObserveHub -> status MUST cap at 16 + truncated=true.
	for i := 0; i < 20; i++ {
		alias := fmt.Sprintf("peer-%02d.corp.internal", i)
		h.s.ring.ObserveHub().EmitWarning(ring.DegradationWarningDTO{
			Code:             "ring_path_degraded",
			Severity:         "warning",
			PeerAlias:        &alias,
			Confidence:       "high",
			PossibleCauses:   []ring.PossibleCauseDTO{{Code: "nat_traversal_blocked", Confidence: "medium"}},
			SuggestedCommand: "hoopa ring doctor",
		}, fmt.Sprintf("n-%02d", i), now.Add(time.Duration(i)*time.Second))
	}

	w, data, apiErr = h.call(http.MethodGet, "status", nil)
	if w.Code != http.StatusOK || apiErr != nil {
		t.Fatalf("enriched status failed (%d): %+v", w.Code, apiErr)
	}
	if data["control_connected"] != true {
		t.Fatalf("control_connected = %#v, want true", data["control_connected"])
	}
	if data["key_expiry_at"] == nil || data["key_expiry_remaining_sec"] == nil {
		t.Fatalf("missing key expiry fields: at=%v rem=%v", data["key_expiry_at"], data["key_expiry_remaining_sec"])
	}
	pps, ok := data["peer_path_summary"].(map[string]any)
	if !ok {
		t.Fatalf("peer_path_summary missing: %#v", data["peer_path_summary"])
	}
	if fmt.Sprint(pps["direct"]) != "1" || fmt.Sprint(pps["derp"]) != "1" {
		t.Fatalf("peer_path_summary = %+v, want direct=1 derp=1", pps)
	}
	warns, ok := data["degradation_warnings"].([]any)
	if !ok || len(warns) != 16 || data["degradation_warnings_truncated"] != true {
		t.Fatalf("warnings len=%d truncated=%v, want 16 / true", len(warns), data["degradation_warnings_truncated"])
	}
	if gates, ok := data["active_gates"].([]any); !ok || len(gates) != 0 || data["active_gates_truncated"] != false {
		t.Fatalf("online zero gates = %#v truncated=%v, want [] / false", data["active_gates"], data["active_gates_truncated"])
	}

	// Verify legacy_exposure truncation helper enforces <= 8 scopes & blockers.
	rawLegacy := ring.LegacyExposureSummary{
		LegacyPresent: new(true),
		Ready:         false,
		ScopeCount:    12,
		BlockerCount:  11,
		Scopes:        make([]ring.LegacyScope, 12),
		Blockers:      make([]ring.LegacyBlocker, 11),
	}
	for i := range rawLegacy.Scopes {
		rawLegacy.Scopes[i] = ring.LegacyScope{Alias: fmt.Sprintf("scope-%02d", i), Kind: "userspace", Status: "present"}
	}
	for i := range rawLegacy.Blockers {
		rawLegacy.Blockers[i] = ring.LegacyBlocker{Code: "legacy_serve_present", Message: "cleanup required"}
	}
	dto := convertLegacyExposureDTO(rawLegacy)
	if len(dto.Scopes) != 8 || len(dto.Blockers) != 8 || !dto.Truncated || dto.ScopeCount != 12 || dto.BlockerCount != 11 {
		t.Fatalf("convertLegacyExposureDTO did not bound to 8: %+v", dto)
	}
}
