package notify

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRingNotify(t *testing.T) {
	codes := []string{"ring_control_disconnected", "ring_peer_unreachable", "ring_path_degraded", "ring_path_flapping", "ring_latency_high", "ring_key_expiring", "ring_observation_gap", "ring_plugin_failed", "ring_relay_unavailable", "ring_gate_expiring"}
	cfg, err := ParseNotifyConfig([]byte(`schema_version: v1
channels: []
rules:
  - name: ring
    events: [` + strings.Join(codes, ", ") + `]
    min_severity: warning
    channels: [terminal-log]
`))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := openNotifyTestStore(t)
	now := time.Now().UTC()
	for index, code := range codes {
		scope := "ring"
		if index >= 1 && index <= 4 {
			scope = "ring_peer"
		}
		ev := MatchEventInput{EventType: code, Transition: TransitionOpened, ScopeKind: scope, Severity: SeverityWarning, ScopeName: "subject"}
		if len(MatchRules(cfg, ev)) != 1 {
			t.Fatalf("missing match for %s", code)
		}
		for _, filter := range []RuleConfig{{Routes: []string{"subject"}}, {Subscriptions: []string{"subject"}}, {Gates: []string{"subject"}}, {MinSeverity: SeverityCritical}, {Events: []string{"gate_expiring"}}} {
			filter.Channels = []string{TerminalLogName}
			if len(MatchRules(NotifyConfig{Rules: []RuleConfig{filter}}, ev)) != 0 {
				t.Fatalf("matched %s with %+v", code, filter)
			}
		}
		notifyTx(t, s, func(tx *sql.Tx) {
			in := observation(code, code, SeverityWarning, now)
			in.ScopeKind, in.ScopeName = scope, "ring-0123456789abcdef01234567"
			recordNotifyObservation(t, tx, in)
		})
		page, err := QueryEvents(t.Context(), s.WriterDB(), EventListOptions{ScopeKind: scope, Type: code})
		if err != nil || len(page.Events) != 1 || len(page.Incidents) != 1 || page.Events[0].EventType != code || page.Incidents[0].ScopeKind != scope {
			t.Fatalf("query %s: %+v, %v", code, page, err)
		}
	}
	// Seed an existing historical row without using any current Ring writer.
	_, err = s.WriterDB().Exec(`INSERT INTO events(event_id,source_key,transition,event_type,severity,scope_kind,scope_name,summary,context_json,diagnostic_command,doctor_command,created_at)
		VALUES('old_gate','old_gate','completed','gate_closed','info','gate','legacy','closed','{}','','','2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string]int{"ring": 6, "ring_peer": 4, "gate": 1} {
		page, err := QueryEvents(t.Context(), s.WriterDB(), EventListOptions{ScopeKind: scope})
		if err != nil || len(page.Events) != want {
			t.Fatalf("%s: %d events, %v", scope, len(page.Events), err)
		}
		for _, incident := range page.Incidents {
			if incident.ScopeKind != scope {
				t.Fatalf("unexpected incident: %+v", incident)
			}
		}
	}
}

func TestRingNotifyDeliveryRetryReplay(t *testing.T) {
	ctx := t.Context()
	s, _ := openNotifyTestStore(t)
	db := s.WriterDB()
	bodies := make(chan []byte, 3)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		bodies <- body
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer hook.Close()
	ch := fixtureChannel(t, hook.URL, "webhook")
	ch.MaxAttempts = 2
	ch.Preset = "custom"
	ch.CustomBodyTemplate = customFixtureTemplate
	target := freezeNotifyTarget(t, ch)
	cfg := PreparedNotifyConfig{
		Config:  NotifyConfig{Channels: []ChannelConfig{ch}, Rules: []RuleConfig{{Channels: []string{ch.Name}}}},
		targets: map[string]FrozenTarget{ch.InstanceID: target},
	}
	now := time.Now().UTC()
	const private = "tskey-private https://private.example/auth?token=secret 100.64.0.1:22 /home/private tag:admin raw-upstream"
	const alias = "ring-0123456789abcdef01234567"
	payload := map[string]any{
		"region": 7, "path": "derp", "previous_path": "direct", "rtt_ms": 0, "delta_ms": -4.5, "duration_ms": 2000, "coverage": "partial",
		"auth_url": private, "token": private, "action": private, "scope_alias": private, "code": private, "tags": []string{private},
		"raw": map[string]any{"key": private}, "error": private, "relay_id": private, "endpoint": private, "event_id": private,
	}
	var event RecordResult
	notifyTx(t, s, func(tx *sql.Tx) {
		in := observation("ring-latency", "ring_latency_high", SeverityWarning, now)
		in.ScopeKind, in.ScopeName = "ring_peer", alias
		in.Context, in.Summary, in.DiagnosticCommand, in.DoctorCommand, in.AffectedRoutes = payload, private, private, private, []string{private}
		event, _ = recordNotifyObservation(t, tx, in, target)
	})
	var stored string
	if err := db.QueryRow(`SELECT summary||context_json||diagnostic_command||doctor_command||affected_routes_json FROM events JOIN incidents USING(occurrence_id)`).Scan(&stored); err != nil || strings.Contains(stored, "private") {
		t.Fatalf("stored event: %q %v", stored, err)
	}
	dispatch := NewDispatcher(s, DispatcherOptions{})
	attempt := func(wantStatus string) {
		t.Helper()
		worked, err := dispatch.ClaimAndCompleteOne(ctx, ch.InstanceID, now)
		if err != nil || !worked {
			t.Fatalf("dispatch: %v %v", worked, err)
		}
		var status string
		if err := db.QueryRow("SELECT status FROM channel_deliveries").Scan(&status); err != nil || status != wantStatus {
			t.Fatalf("status: %s %v", status, err)
		}
		var body []byte
		select {
		case body = <-bodies:
		default:
			t.Fatal("webhook did not receive a body")
		}
		var fields map[string]any
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		keys := strings.Fields("schema event_id occurred_at transition severity scope_kind scope_alias code region previous_path path rtt_ms delta_ms duration_ms coverage action")
		for _, key := range keys {
			if _, ok := fields[key]; !ok {
				t.Fatalf("missing %s: %s", key, body)
			}
		}
		if len(fields) != len(keys) || fields["scope_alias"] != alias || fields["event_id"] != event.EventID || fields["code"] != "ring_latency_high" || fields["action"] != ringAction || fields["rtt_ms"] != float64(0) || strings.Contains(string(body), "private") {
			t.Fatalf("unsafe webhook: %s", body)
		}
	}
	attempt("pending")
	// Simulate untrusted retained context and an old frozen template. Neither
	// may bypass the whitelist on the next attempt or an explicit replay.
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE events SET summary=?,context_json=?,diagnostic_command=?", private, string(raw), private); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE incidents SET incident_key=?,affected_routes_json='[\"private\"]'", private); err != nil {
		t.Fatal(err)
	}
	page, err := QueryEvents(ctx, db, EventListOptions{ScopeKind: "ring_peer"})
	if err != nil {
		t.Fatal(err)
	}
	exposed, err := json.Marshal(page)
	if err != nil || strings.Contains(string(exposed), "private") {
		t.Fatalf("unsafe event query: %s %v", exposed, err)
	}
	now = now.Add(2 * time.Second)
	attempt("failed")
	for _, apply := range []bool{false, true} {
		result, err := ReplayOpen(ctx, db, cfg, apply, func() time.Time { return now })
		if err != nil || len(result.Deliveries) != 1 || result.Deliveries[0].EventID != event.EventID {
			t.Fatalf("replay: %+v %v", result, err)
		}
	}
	attempt("pending")
	for _, preset := range []string{"generic", "slack", "telegram", "feishu", "custom"} {
		target.Preset = preset
		target.CustomBodyTemplate = private
		target.TelegramChatID = private
		body, err := RenderPayload(target, RenderEvent{EventID: event.EventID, EventType: event.EventType, Severity: event.Severity, Transition: event.Transition,
			ScopeKind: event.ScopeKind, ScopeName: private, CreatedAt: event.CreatedAt, Context: json.RawMessage(`{"path":"100.64.0.1:22","coverage":"private","previous_path":"/home/private"}`)})
		if err != nil || strings.Contains(string(body), "private") || strings.Contains(string(body), "100.64") || strings.Contains(string(body), "\"path\"") {
			t.Fatalf("%s: %s %v", preset, body, err)
		}
	}
}
