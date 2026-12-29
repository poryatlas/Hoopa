package notify

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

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
	config(fmt.Sprintf(`schema_version: v1
channels:
 - name: ops
   instance_id: "%s"
   type: webhook
   enabled: true
   url_file: %q
rules:
 - name: test
   channels: [ops]
`, ch.InstanceID, ch.URLFile))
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
		result, err := ReplayOpen(ctx, db, cfg, apply, now)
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
			result, err := ReplayOpen(t.Context(), s.WriterDB(), cfg, true, now)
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
