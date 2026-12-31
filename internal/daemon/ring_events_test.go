package daemon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestRingEvents(t *testing.T) {
	ctx := t.Context()
	paths, err := store.ResolvePaths(t.TempDir())
	us1Must(t, err)
	state, err := store.OpenRoot(paths.StateDir, true)
	us1Must(t, err)
	defer state.Close()
	config, err := store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	defer config.Close()
	urlFile := filepath.Join(t.TempDir(), "url")
	us1Must(t, os.WriteFile(urlFile, []byte("https://hook.invalid/fixture"), 0600))
	enabled := true
	us1WriteYAML(t, config, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{Name: "ops", InstanceID: strings.Repeat("a", 32), Type: "webhook", Enabled: &enabled,
			URLFile: urlFile, Fetch: store.FetchConfig{Mode: "direct"}, TimeoutMS: 5000, MaxAttempts: 3, MaxPendingDeliveries: 32}},
		Rules: []notify.RuleConfig{{Name: "ring", Channels: []string{"ops"}, MinSeverity: "info"}},
	})
	us1Must(t, config.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\ndiagnostics:\n  alerts: true\n"), store.PrivateFileMode))
	telemetry, err := meter.Open(ctx, state)
	us1Must(t, err)
	defer telemetry.Close()
	s := &Server{state: state, paths: paths, telemetry: telemetry}
	j := NewRingEventJournal(s)
	db := telemetry.WriterDB()
	check := func(want int, query string) {
		t.Helper()
		var n int
		us1Must(t, db.QueryRow(query).Scan(&n))
		if n != want {
			t.Fatalf("%s: got %d, want %d", query, n, want)
		}
	}
	_, err = db.Exec(`CREATE TRIGGER fail_ring BEFORE INSERT ON channel_deliveries BEGIN SELECT RAISE(ABORT, 'private-upstream'); END`)
	us1Must(t, err)
	ev := RingEvent{
		Source: "https://private.example/auth?token=secret", InstanceID: "private-instance", ScopeID: "private-peer",
		Code: "ring_path_degraded", Severity: notify.SeverityWarning, Transition: notify.TransitionOpened,
		Sequence: 10, OccurredAt: time.Now().UTC(), Evidence: notify.RingEvidence{Path: "derp", PreviousPath: "100.64.0.1:443", Coverage: "/home/private"},
	}
	for range 2 {
		if err := j.Record(ctx, ev); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("unredacted or missing write failure: %v", err)
		}
	}
	check(0, "SELECT COUNT(*) FROM events")
	check(0, "SELECT COUNT(*) FROM incidents")
	check(0, "SELECT COUNT(*) FROM incident_observations")
	f, st, err := state.OpenFileVerifiedReadOnly(pendingRingEventsFile)
	us1Must(t, err)
	f.Close()
	if st.Mode&0777 != 0600 {
		t.Fatalf("spool mode %o", st.Mode)
	}
	spool, err := state.ReadFile(pendingRingEventsFile)
	us1Must(t, err)
	if strings.Count(string(spool), "ring_path_degraded") != 1 {
		t.Fatalf("duplicate pending transition: %s", spool)
	}
	assertPrivate := func(raw string) {
		t.Helper()
		for _, forbidden := range []string{"private", "secret", "100.64.0.1", "https:", "/home/", "token="} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("private field in Ring data: %s", raw)
			}
		}
	}
	assertPrivate(string(spool))
	_, err = db.Exec("DROP TRIGGER fail_ring")
	us1Must(t, err)
	j = NewRingEventJournal(s)
	us1Must(t, j.Replay(ctx))
	// Restore the exact spool as if the process died after COMMIT but before unlink.
	us1Must(t, state.WriteFileAtomic(pendingRingEventsFile, spool, 0600))
	us1Must(t, j.Replay(ctx))
	us1Must(t, j.Replay(ctx))
	if _, err := state.ReadFile(pendingRingEventsFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("spool retained: %v", err)
	}
	check(1, "SELECT commit_seq FROM snapshot_meta")
	check(1, "SELECT occurrence_count FROM incidents")
	check(1, "SELECT COUNT(*) FROM channel_deliveries")
	ev.Sequence++
	us1Must(t, j.Record(ctx, ev))
	check(2, "SELECT occurrence_count FROM incidents")
	ev.Sequence++
	ev.Transition = notify.TransitionRecovered
	us1Must(t, j.Record(ctx, ev))
	us1Must(t, j.Record(ctx, ev))
	check(1, "SELECT COUNT(*) FROM channel_deliveries WHERE predecessor_delivery_id IS NOT NULL")
	check(2, "SELECT COUNT(*) FROM events WHERE scope_kind='ring_peer'")
	ev.Transition = notify.TransitionOpened
	for _, code := range []string{"ring_control_disconnected", "ring_key_expiring", "ring_relay_unavailable", "ring_observation_gap", "ring_plugin_failed", "ring_gate_expiring"} {
		ev.Code = code
		ev.Sequence++
		us1Must(t, j.Record(ctx, ev))
	}
	ev.Sequence++
	us1Must(t, j.Record(ctx, ev))
	check(6, "SELECT COUNT(*) FROM events WHERE scope_kind='ring'")
	ev.LeaseRevision++
	us1Must(t, j.Record(ctx, ev))
	check(2, "SELECT COUNT(*) FROM events WHERE event_type='ring_gate_expiring' AND scope_kind='ring'")
	ev.Code = "gate_expiring"
	if err := j.Record(ctx, ev); err == nil {
		t.Fatal("legacy code accepted")
	}
	for _, table := range []string{"incidents", "events"} {
		check(0, "SELECT COUNT(*) FROM "+table+" WHERE scope_kind NOT IN ('ring','ring_peer')")
	}
	check(0, "SELECT COUNT(*) FROM outage_state")
	var persisted string
	us1Must(t, db.QueryRow(`SELECT group_concat(e.source_key||e.scope_name||e.summary||e.context_json||i.incident_key||i.last_source_key)
		FROM events e JOIN incidents i USING(occurrence_id)`).Scan(&persisted))
	assertPrivate(persisted)
}

func TestRingEventsDiagnosticsAlertsGateAndForceEscalate(t *testing.T) {
	ctx := t.Context()
	paths, err := store.ResolvePaths(t.TempDir())
	us1Must(t, err)
	state, err := store.OpenRoot(paths.StateDir, true)
	us1Must(t, err)
	defer state.Close()
	config, err := store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	defer config.Close()
	urlFile := filepath.Join(t.TempDir(), "url")
	us1Must(t, os.WriteFile(urlFile, []byte("https://hook.invalid/fixture"), 0600))
	enabled := true
	us1WriteYAML(t, config, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{Name: "ops", InstanceID: strings.Repeat("b", 32), Type: "webhook", Enabled: &enabled,
			URLFile: urlFile, Fetch: store.FetchConfig{Mode: "direct"}, TimeoutMS: 5000, MaxAttempts: 3, MaxPendingDeliveries: 32}},
		Rules: []notify.RuleConfig{{Name: "ring", Channels: []string{"ops"}, MinSeverity: "info"}},
	})
	telemetry, err := meter.Open(ctx, state)
	us1Must(t, err)
	defer telemetry.Close()
	s := &Server{state: state, paths: paths, telemetry: telemetry}
	j := NewRingEventJournal(s)
	db := telemetry.WriterDB()
	count := func(query string) int {
		t.Helper()
		var n int
		us1Must(t, db.QueryRow(query).Scan(&n))
		return n
	}

	// 1. Absent ring.yaml (default diagnostics.alerts: false): SQLite records events/incidents, 0 webhook deliveries!
	now := time.Now().UTC()
	us1Must(t, j.Record(ctx, RingEvent{
		Source: "ipn", InstanceID: "inst-1", ScopeID: "peer-a",
		Code: "ring_path_degraded", Severity: notify.SeverityWarning, Transition: notify.TransitionOpened,
		Sequence: 1, OccurredAt: now, Evidence: notify.RingEvidence{Path: "derp", PreviousPath: "direct", Coverage: "complete"},
	}))
	if got := count("SELECT COUNT(*) FROM events"); got != 1 {
		t.Fatalf("absent ring.yaml events = %d, want 1", got)
	}
	if got := count("SELECT COUNT(*) FROM channel_deliveries"); got != 0 {
		t.Fatalf("absent ring.yaml deliveries = %d, want 0", got)
	}

	// 2. Explicit diagnostics.alerts: false: SQLite records open + recovery, 0 webhook deliveries!
	us1Must(t, config.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\ndiagnostics:\n  alerts: false\n"), store.PrivateFileMode))
	us1Must(t, j.Record(ctx, RingEvent{
		Source: "ipn", InstanceID: "inst-1", ScopeID: "peer-a",
		Code: "ring_path_degraded", Severity: notify.SeverityWarning, Transition: notify.TransitionRecovered,
		Sequence: 2, OccurredAt: now.Add(time.Minute), Evidence: notify.RingEvidence{Path: "direct", PreviousPath: "derp", Coverage: "complete"},
	}))
	if got := count("SELECT COUNT(*) FROM events"); got != 2 {
		t.Fatalf("alerts=false events = %d, want 2", got)
	}
	if got := count("SELECT COUNT(*) FROM channel_deliveries"); got != 0 {
		t.Fatalf("alerts=false deliveries = %d, want 0", got)
	}

	// 3. Explicit diagnostics.alerts: true: enqueues redacted webhook deliveries AND supports same-severity ForceEscalate (1d critical -> expired critical)!
	us1Must(t, config.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\ndiagnostics:\n  alerts: true\n"), store.PrivateFileMode))
	us1Must(t, j.Record(ctx, RingEvent{
		Source: "ipn", InstanceID: "inst-1", ScopeID: "workspace",
		Code: "ring_key_expiring", Severity: notify.SeverityCritical, Transition: notify.TransitionOpened,
		Sequence: 10, OccurredAt: now.Add(2 * time.Minute), Evidence: notify.RingEvidence{Coverage: "complete"},
	}))
	if got := count("SELECT COUNT(*) FROM events WHERE event_type='ring_key_expiring'"); got != 1 {
		t.Fatalf("key_expiring opened events = %d, want 1", got)
	}
	if got := count("SELECT COUNT(*) FROM channel_deliveries"); got != 1 {
		t.Fatalf("alerts=true opened deliveries = %d, want 1", got)
	}
	// Escalate at same severity (critical -> critical) using ForceEscalate: true -> MUST NOT be dropped as Continued!
	us1Must(t, j.Record(ctx, RingEvent{
		Source: "ipn", InstanceID: "inst-1", ScopeID: "workspace",
		Code: "ring_key_expiring", Severity: notify.SeverityCritical, Transition: notify.TransitionOpened,
		ForceEscalate: true, Sequence: 11, OccurredAt: now.Add(3 * time.Minute), Evidence: notify.RingEvidence{Coverage: "complete"},
	}))
	if got := count("SELECT COUNT(*) FROM events WHERE event_type='ring_key_expiring' AND transition='escalated'"); got != 1 {
		t.Fatalf("ForceEscalate critical->critical escalated events = %d, want 1", got)
	}
	if got := count("SELECT COUNT(*) FROM channel_deliveries"); got != 2 {
		t.Fatalf("ForceEscalate critical->critical deliveries = %d, want 2", got)
	}
}
