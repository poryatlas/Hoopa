package notify

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestReplayOpenHealthDedupAndRepair(t *testing.T) {
	ctx := t.Context()
	s, _ := openNotifyTestStore(t)
	db := s.WriterDB()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	health := func(want string) {
		t.Helper()
		got := QueryHealth(ctx, paths, db, true)
		if got.State != want {
			t.Fatalf("health = %+v want %s", got, want)
		}
	}
	config := func(body string) {
		t.Helper()
		if err := root.WriteFileAtomic(NotifyConfigFile, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	health("unconfigured")
	config("channels: [")
	health("config_error")
	if h := OfflineHealth(ctx, paths); h.State != "config_error" {
		t.Fatalf("offline %+v", h)
	}
	config("schema_version: v1\nchannels: []\n")
	health("disabled")
	ch := fixtureChannel(t, "https://webhook.invalid/test", "webhook")
	valid := fmt.Sprintf(`schema_version: v1
channels:
 - name: ops
   instance_id: "%s"
   type: webhook
   enabled: true
   url_file: %q
rules:
 - name: test
   channels: [ops]
`, ch.InstanceID, ch.URLFile)
	// The same enabled channels must be usable for both live status and replay,
	// including those not currently referenced by a routing rule.
	config(strings.Replace(valid, "rules:", fmt.Sprintf(` - name: spare
   instance_id: "%s"
   type: webhook
   enabled: true
   url_file: %q
rules:`, strings.Repeat("2", 32), ch.URLFile+".missing"), 1))
	health("config_error")
	if h := QueryHealth(ctx, paths, db, false); h.State != "unknown" {
		t.Fatalf("offline health followed a channel reference: %+v", h)
	}
	config(valid)
	health("ready")
	cfg, err := LoadNotifyConfigResilient(root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var latest RecordResult
	notifyTx(t, s, func(tx *sql.Tx) {
		recordNotifyObservation(t, tx, observation("closed", "expired", SeverityCritical, now))
		if _, err := ResolveIncidentTx(ctx, tx, ResolveInput{IncidentKey: "closed", SourceKey: "resolve", ResolvedAt: now}); err != nil {
			t.Fatal(err)
		}
		recordNotifyObservation(t, tx, observation("one", "expiry_warning", SeverityWarning, now))
		latest, _ = recordNotifyObservation(t, tx, observation("one", "expiry_critical", SeverityCritical, now))
		recordNotifyObservation(t, tx, observation("audit", "large_connection", SeverityWarning, now))
		stale := observation("expired-gate", "gate_expiring", SeverityWarning, now)
		stale.Context = map[string]any{"expires_at": now.Add(-time.Minute)}
		recordNotifyObservation(t, tx, stale)
	})
	replay := func(apply bool, n int) {
		t.Helper()
		result, err := ReplayOpen(ctx, db, cfg, apply, func() time.Time { return now })
		if err != nil || len(result.Deliveries) != n || result.Applied != apply || n > 0 && result.Deliveries[0].EventID != latest.EventID {
			t.Fatalf("replay = %+v, %v", result, err)
		}
	}
	replay(false, 1)
	health("ready")
	replay(true, 1)
	health("pending")
	replay(true, 0)
	set := func(state string) {
		t.Helper()
		if _, err := db.Exec(`UPDATE channel_deliveries SET status=?,attempt_count=1`, state); err != nil {
			t.Fatal(err)
		}
	}
	set("pending")
	health("retrying")
	set("failed")
	health("failed")
	replay(true, 1)
	health("pending")
	for _, status := range []string{"confirmed", "unconfirmed", "in_flight"} {
		set(status)
		replay(true, 0)
	}
	set("failed")
	replay(false, 1)
	notifyTx(t, s, func(tx *sql.Tx) {
		if _, err := ResolveIncidentTx(ctx, tx, ResolveInput{IncidentKey: "one", SourceKey: "resolve1", ResolvedAt: now}); err != nil {
			t.Fatal(err)
		}
	})
	replay(true, 0)
}

func TestReplayOpenConcurrentQueueLimit(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	now := time.Now().UTC()
	ch := fixtureChannel(t, "https://webhook.invalid/test", "webhook")
	target := freezeNotifyTarget(t, ch)
	cfg := PreparedNotifyConfig{Config: NotifyConfig{
		Channels: []ChannelConfig{ch}, Rules: []RuleConfig{{Channels: []string{ch.Name}}, {Channels: []string{ch.Name}}},
	}, targets: map[string]FrozenTarget{ch.InstanceID: target}}
	notifyTx(t, s, func(tx *sql.Tx) {
		for n := range ch.MaxPendingDeliveries + 2 {
			recordNotifyObservation(t, tx, observation(fmt.Sprint(n), "expired", SeverityCritical, now))
		}
	})
	type outcome struct {
		result ReplayResult
		err    error
	}
	done := make(chan outcome, 2)
	for range 2 {
		go func() {
			result, err := ReplayOpen(t.Context(), s.WriterDB(), cfg, true, func() time.Time { return now })
			done <- outcome{result, err}
		}()
	}
	total := 0
	for range 2 {
		got := <-done
		if got.err != nil || got.result.Deferred != 2 {
			t.Fatalf("queue limit %+v", got)
		}
		total += len(got.result.Deliveries)
	}
	if total != ch.MaxPendingDeliveries {
		t.Fatalf("duplicate or lost deliveries: %d", total)
	}
}

func TestReplayOpenRechecksExpiryAfterWriterWait(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	db := s.WriterDB()
	ch := fixtureChannel(t, "https://webhook.invalid/test", "webhook")
	cfg := PreparedNotifyConfig{Config: NotifyConfig{
		Channels: []ChannelConfig{ch}, Rules: []RuleConfig{{Channels: []string{ch.Name}}},
	}, targets: map[string]FrozenTarget{ch.InstanceID: freezeNotifyTarget(t, ch)}}
	before := time.Date(2026, 4, 30, 23, 59, 59, 0, time.UTC)
	var active RecordResult
	notifyTx(t, s, func(tx *sql.Tx) {
		record := func(key, typ, kind, name string, ttl time.Duration) RecordResult {
			in := observation(key, typ, SeverityWarning, before)
			in.ScopeKind, in.ScopeName = kind, name
			in.Context = map[string]any{"expires_at": before.Add(ttl), "month": before.Format("2006-01")}
			result, _ := recordNotifyObservation(t, tx, in)
			return result
		}
		record("gate_expiring:lease", "gate_expiring", "gate", "lease", time.Second)
		record("gate_expiring:renewed:rearmed", "gate_expiring", "gate", "renewed", time.Hour)
		record("budget", "local_budget_warning", "route", "main", time.Hour)
		active = record("circuit_breaker:route:rearmed", "circuit_breaker", "route", "rearmed", time.Hour)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	waits := db.Stats().WaitCount
	var advanced atomic.Bool
	var result ReplayResult
	done := make(chan error, 1)
	go func() {
		var err error
		result, err = ReplayOpen(ctx, db, cfg, true, func() time.Time {
			if advanced.Load() {
				return before.Add(time.Second)
			}
			return before
		})
		done <- err
	}()
	for db.Stats().WaitCount == waits && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	advanced.Store(true)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(result.Deliveries) != 1 || result.Deliveries[0].EventID != active.EventID {
		t.Fatalf("expected only the active breaker on route rearmed, got %+v", result)
	}
}

func TestReplayAfterBreakerResetAndRestore(t *testing.T) {
	s, root := openNotifyTestStore(t)
	ctx := t.Context()
	paths, err := store.ResolvePaths(filepath.Dir(root.Path()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	trip := observation("circuit_breaker:route:main", "circuit_breaker", SeverityCritical, now.Add(-time.Minute))
	trip.ScopeKind, trip.ScopeName = "route", "main"
	trip.Context = map[string]any{"expires_at": now.Add(time.Hour)}
	var first RecordResult
	notifyTx(t, s, func(tx *sql.Tx) { first, _ = recordNotifyObservation(t, tx, trip) })
	if err := s.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteBreakers(root, store.BreakerState{
		Baselines: map[string]store.BreakerBaseline{"route:main": {ResetAt: now}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := root.RemoveFile(meter.TelemetryDBFile); err != nil {
		t.Fatal(err)
	}
	if _, err := meter.Maintenance(ctx, paths, "restore", "", true); err != nil {
		t.Fatal(err)
	}
	live, err := meter.Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	ch := fixtureChannel(t, "https://webhook.invalid/test", "webhook")
	cfg := PreparedNotifyConfig{Config: NotifyConfig{
		Channels: []ChannelConfig{ch}, Rules: []RuleConfig{{Channels: []string{ch.Name}}},
	}, targets: map[string]FrozenTarget{ch.InstanceID: freezeNotifyTarget(t, ch)}}
	if got, err := ReplayOpen(ctx, live.WriterDB(), cfg, true, time.Now); err != nil || len(got.Deliveries) != 0 {
		t.Fatalf("replayed a reset breaker: %+v %v", got, err)
	}
	trip.SourceKey, trip.ObservedAt = "next-trip", time.Now().UTC()
	var next RecordResult
	notifyTx(t, live, func(tx *sql.Tx) { next, _ = recordNotifyObservation(t, tx, trip) })
	if next.Continued || next.OccurrenceID == first.OccurrenceID || next.EventID == "" {
		t.Fatalf("lost new breaker after restore: %+v", next)
	}
	got, err := ReplayOpen(ctx, live.WriterDB(), cfg, false, time.Now)
	if err != nil || len(got.Deliveries) != 1 || got.Deliveries[0].EventID != next.EventID {
		t.Fatalf("expected only the new breaker: %+v %v", got, err)
	}
}
