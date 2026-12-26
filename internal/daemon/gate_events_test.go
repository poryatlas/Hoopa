package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

const (
	gateTestToken = "tskey-auth-fixture_tailscale_token"
	gateTestKey   = "opaque-fixture-auth-key"
)

func startGateTestWebhook(t *testing.T, srv *Server, root *store.Root, gates ...string) <-chan []byte {
	t.Helper()
	return startGateTestWebhookWithRules(t, srv, root, []notify.RuleConfig{{
		Name: "allowed-gates", Gates: gates, Channels: []string{"ops-hook"},
		Events: []string{"gate_opened", "gate_expiring", "gate_closed", "gate_cleanup_failed", "recovery"}, MinSeverity: "info",
	}})
}

func startGateTestWebhookWithRules(t *testing.T, srv *Server, root *store.Root, rules []notify.RuleConfig) <-chan []byte {
	t.Helper()
	payloads := make(chan []byte, 32)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payloads <- body
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(hook.Close)
	urlFile := filepath.Join(t.TempDir(), "webhook.url")
	us1Must(t, os.WriteFile(urlFile, []byte(hook.URL+"\n"), store.PrivateFileMode))
	enabled := true
	cfg := notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{
			Name: "ops-hook", InstanceID: "0123456789abcdef0123456789abcdef",
			Type: "webhook", Enabled: &enabled, URLFile: urlFile, AllowInsecureLoopback: true,
			Fetch: store.FetchConfig{Mode: "direct"}, TimeoutMS: 5000, MaxAttempts: 3, MaxPendingDeliveries: 32,
		}},
		Rules: rules,
	}
	us1WriteYAML(t, root, notify.NotifyConfigFile, cfg)
	srv.telemetryCtx, srv.telemetryCancel = context.WithCancel(t.Context())
	dispatcher := notify.NewDispatcher(srv.telemetry, notify.DispatcherOptions{PollInterval: 20 * time.Millisecond})
	us1Must(t, dispatcher.Start(srv.telemetryCtx))
	srv.notifyDispatcher = dispatcher
	t.Cleanup(func() {
		srv.telemetryCancel()
		dispatcher.Wait()
		srv.telemetryWG.Wait()
	})
	return payloads
}

func assertGatePayloads(t *testing.T, srv *Server, payloads <-chan []byte, want ...string) []notify.RenderEvent {
	t.Helper()
	var events []notify.RenderEvent
	var got []string
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	for range want {
		select {
		case body := <-payloads:
			assertGateEventRedacted(t, string(body))
			var event notify.RenderEvent
			us1Must(t, json.Unmarshal(body, &event))
			if event.ScopeKind != "gate" || event.EventID == "" {
				t.Fatalf("unexpected webhook envelope: %s", body)
			}
			events = append(events, event)
			got = append(got, event.ScopeName+":"+event.EventType+":"+event.Transition)
		case <-ctx.Done():
			t.Fatalf("Gate notifications = %v, want %v", got, want)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Gate notifications = %v, want %v", got, want)
	}
	waitForCondition(t, 3*time.Second, "exact Gate webhook delivery count and confirmation", func() bool {
		var total, confirmed int
		err := srv.telemetry.WriterDB().QueryRowContext(ctx, `
			SELECT COUNT(*), COALESCE(SUM(status = 'confirmed'), 0)
			FROM channel_deliveries WHERE channel_name = 'ops-hook'`).Scan(&total, &confirmed)
		return err == nil && total == len(want) && confirmed == len(want)
	})
	return events
}

func assertGateEventRedacted(t *testing.T, body string) {
	t.Helper()
	for _, secret := range []string{"tskey-auth-", gateTestKey, "nested-only-secret"} {
		if strings.Contains(body, secret) {
			t.Fatalf("Gate event payload leaked a fixture credential: %s", body)
		}
	}
}

func TestV4EventsGateLifecycle(t *testing.T) {
	ctx := t.Context()
	paths, err := store.ResolvePaths(t.TempDir())
	us1Must(t, err)
	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	t.Cleanup(func() { us1Must(t, cfgRoot.Close()) })
	stateRoot, err := store.OpenRoot(paths.StateDir, true)
	us1Must(t, err)
	t.Cleanup(func() { us1Must(t, stateRoot.Close()) })
	tel, err := meter.Open(ctx, stateRoot)
	us1Must(t, err)
	t.Cleanup(func() { us1Must(t, tel.Close()) })
	srv := &Server{paths: paths, state: stateRoot, telemetry: tel}
	adapter := daemonGateAdapter{server: srv}

	authKey := filepath.Join(t.TempDir(), "auth.key")
	us1Must(t, os.WriteFile(authKey, []byte(gateTestKey+"\n"), store.PrivateFileMode))
	cfg := store.DefaultTailscaleConfig()
	cfg.Userspace.AuthKeyFile = authKey
	us1Must(t, store.WriteTailscaleConfig(cfgRoot, cfg))
	payloads := startGateTestWebhook(t, srv, cfgRoot, "preview")
	db := tel.WriterDB()

	// A trigger fails notification enqueue after the event insert. The entire
	// transaction must roll back and the asynchronous worker must retry it.
	_, err = db.ExecContext(ctx, `CREATE TRIGGER reject_gate_enqueue BEFORE INSERT ON channel_deliveries
		BEGIN SELECT RAISE(ABORT, 'transient enqueue failure'); END;`)
	us1Must(t, err)
	t0 := time.Now().UTC().Add(-time.Minute)
	const loginURL = "https://login.tailscale.com/a/example"
	newEvent := func(kind, transition, severity, lease string, secs int) tailscale.GateEvent {
		return tailscale.GateEvent{
			EventType: kind, Transition: transition, Severity: severity, LeaseName: lease,
			OccurredAt: t0.Add(time.Duration(secs) * time.Second),
			Summary:    "debug: " + gateTestToken + " " + gateTestKey,
			Context: map[string]any{
				"auth_url": loginURL,
				"nested":   []any{map[string]string{"auth-key": "nested-only-secret", "log": gateTestKey + " " + gateTestToken}},
			},
		}
	}
	opened := newEvent("gate_opened", notify.TransitionCompleted, "info", "preview", 0)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	adapter.RecordGateEvent(canceled, opened)

	// A scrubbed pending event means at least one transaction reached enqueue
	// and failed, leaving neither the local event nor its delivery committed.
	waitForFailedGateWrite := func() {
		t.Helper()
		waitForCondition(t, 2*time.Second, "transaction failure retained for retry", func() bool {
			srv.gateEvents.mu.Lock()
			defer srv.gateEvents.mu.Unlock()
			pending := srv.gateEvents.pending
			return len(pending) == 1 && !strings.Contains(pending[0].Summary, gateTestKey)
		})
	}
	waitForFailedGateWrite()
	var count int
	us1Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&count))
	if count != 0 {
		t.Fatalf("event committed without its delivery: count=%d", count)
	}
	_, err = db.ExecContext(ctx, `DROP TRIGGER reject_gate_enqueue`)
	us1Must(t, err)
	// With no subsequent Gate writes, the retry tick alone recovers the event.
	waitForCondition(t, 4*time.Second, "automatic event retry", func() bool {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE event_type = 'gate_opened'`).Scan(&count) == nil && count == 1
	})
	us1Must(t, srv.flushGateEvents(ctx))

	// A deferred foreign key fails only when committing. Exercise that path
	// separately and ensure rule exclusion still applies on the retry.
	_, err = db.ExecContext(ctx, `CREATE TABLE gate_commit_fault (
		event_id TEXT REFERENCES events(event_id) DEFERRABLE INITIALLY DEFERRED
	);
	CREATE TRIGGER reject_gate_commit AFTER INSERT ON events WHEN NEW.scope_name = 'unmatched'
	BEGIN INSERT INTO gate_commit_fault VALUES ('missing'); END;`)
	us1Must(t, err)
	unmatched := newEvent("gate_opened", notify.TransitionCompleted, "info", "unmatched", 1)
	adapter.RecordGateEvent(ctx, unmatched)
	waitForFailedGateWrite()
	us1Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE scope_name = 'unmatched'`).Scan(&count))
	if count != 0 {
		t.Fatalf("event persisted after failed commit: count=%d", count)
	}
	_, err = db.ExecContext(ctx, `DROP TRIGGER reject_gate_commit`)
	us1Must(t, err)
	adapter.RecordGateEvent(ctx, opened)
	adapter.RecordGateEvent(ctx, unmatched)
	warn := func(secs int) {
		adapter.RecordGateEvent(ctx, newEvent("gate_expiring", notify.TransitionOpened, "warning", "preview", secs))
	}
	warn(2)
	warn(2)
	warn(3)
	extended := newEvent("gate_expiring", "", "info", "preview", 4)
	extended.RearmWarning = true
	adapter.RecordGateEvent(ctx, extended)
	adapter.RecordGateEvent(ctx, extended)
	warn(12)
	warn(13)
	// Replaying an extension after the new warning must leave it open.
	adapter.RecordGateEvent(ctx, extended)
	expired := newEvent("gate_closed", notify.TransitionCompleted, "info", "preview", 15)
	adapter.RecordGateEvent(ctx, expired)
	adapter.RecordGateEvent(ctx, expired)

	events := assertGatePayloads(t, srv, payloads,
		"preview:gate_opened:completed",
		"preview:gate_expiring:opened",
		"preview:gate_expiring:opened",
		"preview:gate_closed:completed",
		"preview:gate_expiring:recovered",
	)
	if events[1].EventID == events[2].EventID || !strings.Contains(string(events[0].Context), loginURL) {
		t.Fatalf("expected independent warning events and the clean login URL: %+v", events)
	}
	us1Must(t, srv.flushGateEvents(ctx))
	res, err := notify.QueryEvents(ctx, db, notify.EventListOptions{ScopeKind: "gate", Limit: 50})
	us1Must(t, err)
	if len(res.Events) != 6 {
		t.Fatalf("expected 6 distinct persisted Gate lifecycle events, got %+v", res.Events)
	}
	rows, err := db.QueryContext(ctx, `SELECT summary, context_json FROM events WHERE scope_kind = 'gate'`)
	us1Must(t, err)
	defer rows.Close()
	for rows.Next() {
		var summary, contextJSON string
		us1Must(t, rows.Scan(&summary, &contextJSON))
		assertGateEventRedacted(t, summary+" "+contextJSON)
	}
	us1Must(t, rows.Err())
}

func TestV4EventsGateRouteClosureAndCleanupWebhook(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
	}}
	published := map[string]store.ActiveRouteState{"work": {
		Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18651, Status: "available",
		ProxyURL: "http://127.0.0.1:18651",
	}}
	f := newV4GateDaemonFixture(t, cfg,
		[]route.Route{{Name: "work", Type: route.Pinned, ListenPort: 18651, Subscriptions: []string{"sub1"}}}, published)
	f.stopScheduler()
	f.advanceClock(time.Since(f.now) - 10*time.Minute)
	payloads := startGateTestWebhook(t, f.server, f.cfgRoot, "routed", "cleanup")
	do := func(method, endpoint, body string, status int) {
		t.Helper()
		rec := f.do(method, endpoint, body)
		if rec.Code != status {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, endpoint, rec.Code, status, rec.Body)
		}
	}
	do(http.MethodPost, "/v1/gate/open", `{"name":"routed","route":"work","port":28201}`, http.StatusOK)
	f.server.publishedRuntime.Store(&store.RuntimeState{})
	us1Must(t, f.server.gate.RevokeUnavailableRoutes(t.Context(), nil))
	f.advanceClock(time.Minute)

	do(http.MethodPost, "/v1/gate/open", `{"name":"cleanup","target":"http://127.0.0.1:3000"}`, http.StatusOK)
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "connection refused " + gateTestToken})
	defer writeStubControl(t, stubs.controlFile, map[string]any{})
	do(http.MethodPost, "/v1/gate/close", `{"all":true}`, http.StatusInternalServerError)
	f.advanceClock(time.Minute)
	do(http.MethodPost, "/v1/gate/close", `{"all":true}`, http.StatusInternalServerError)
	f.advanceClock(time.Minute)
	writeStubControl(t, stubs.controlFile, map[string]any{})
	do(http.MethodPost, "/v1/gate/close", `{"all":true}`, http.StatusOK)

	events := assertGatePayloads(t, f.server, payloads,
		"routed:gate_opened:completed",
		"routed:gate_closed:completed",
		"cleanup:gate_opened:completed",
		"cleanup:gate_cleanup_failed:opened",
		"cleanup:gate_closed:completed",
		"cleanup:gate_cleanup_failed:recovered",
	)
	var details struct{ Reason string }
	us1Must(t, json.Unmarshal(events[1].Context, &details))
	if details.Reason != "route_unavailable" {
		t.Fatalf("route revoked for %q", details.Reason)
	}
}

func TestV4GateCredentialsNeverReachLeaseStateOrEventKeys(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	keyFile := filepath.Join(t.TempDir(), "auth.key")
	us1Must(t, os.WriteFile(keyFile, []byte(gateTestKey+"\n"), 0o600))
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath, AuthKeyFile: keyFile,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	const fixturePassword = "private-pass"
	userInfoTarget := url.URL{Scheme: "http", Host: "127.0.0.1:3000", User: url.UserPassword("user", fixturePassword)}
	secretFields := []struct {
		secret, payload string
	}{
		{gateTestToken, fmt.Sprintf(`{"name":%q,"target":"127.0.0.1:3000"}`, gateTestToken)},
		{gateTestKey, fmt.Sprintf(`{"name":"valid","target":"127.0.0.1:3000","path":%q}`, "/"+gateTestKey)},
		{"ghp_synthetic", `{"name":"valid","target":"http://127.0.0.1:3000/ghp_synthetic"}`},
		{"synthetic-bearer", `{"name":"valid","path":"/Bearer synthetic-bearer","target":"127.0.0.1:3000"}`},
		{"private-query", `{"name":"valid","target":"http://127.0.0.1:3000/?opaque=private-query"}`},
		{fixturePassword, fmt.Sprintf(`{"name":"valid","target":%q}`, userInfoTarget.String())},
	}
	for _, tc := range secretFields {
		rec := f.do(http.MethodPost, "/v1/gate/open", tc.payload)
		if rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), tc.secret) {
			t.Fatalf("rejection did not protect credential field: %d %s", rec.Code, rec.Body)
		}
	}
	if _, exists, err := store.ReadGateRuntimeState(f.server.state); err != nil || exists {
		t.Fatalf("rejected fields created Gate state: %v (%v)", exists, err)
	}
	payloads := startGateTestWebhook(t, f.server, f.cfgRoot)
	adapter := daemonGateAdapter{server: f.server}
	var want []string
	for i, secret := range []string{gateTestToken, gateTestKey, "ghp_synthetic", "Bearer synthetic-bearer"} {
		ev := tailscale.GateEvent{
			EventType: "gate_opened", Transition: "completed", Severity: "info", OccurredAt: time.Now().Add(time.Duration(i) * time.Second),
			LeaseName: secret, SourceKey: "transition-" + secret, Summary: "fixture " + secret,
			Context: map[string]any{"scope_name": secret, "nested": map[string]string{secret: secret}},
		}
		adapter.RecordGateEvent(t.Context(), ev)
		adapter.RecordGateEvent(t.Context(), ev)
		want = append(want, store.RedactIdentifier(secret, gateTestKey)+":gate_opened:completed")
	}
	deliveries := assertGatePayloads(t, f.server, payloads, want...)
	for _, event := range deliveries {
		if strings.Contains(string(event.Context), "ghp_synthetic") || strings.Contains(string(event.Context), "synthetic-bearer") {
			t.Fatalf("webhook retained a synthetic credential: %+v", event)
		}
	}
	var raw string
	us1Must(t, f.server.telemetry.WriterDB().QueryRowContext(t.Context(), `
		SELECT group_concat(value, ' ') FROM (
			SELECT scope_name || source_key || summary || context_json AS value FROM events
			UNION ALL SELECT incident_key || last_source_key || scope_name FROM incidents
			UNION ALL SELECT incident_key || source_key FROM incident_observations
			UNION ALL SELECT frozen_target_json FROM channel_deliveries
		)
	`).Scan(&raw))
	for _, tc := range secretFields {
		if strings.Contains(raw, tc.secret) {
			t.Fatalf("SQLite retained credential data: %s", raw)
		}
	}
}

func TestV4GateEventJournalReplaysFailedWritesAndSaturationExactlyOnce(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}, Gate: store.GatePolicyConfig{ExpiringWarnBefore: "2m"}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.advanceClock(time.Since(f.now) - 10*time.Minute)
	f.server.telemetryCtx, f.server.telemetryCancel = context.WithCancel(t.Context())
	f.server.telemetryCancel()
	db := f.server.telemetry.WriterDB()
	_, err := db.Exec(`CREATE TRIGGER fail_gate_writes BEFORE INSERT ON events
		WHEN NEW.scope_kind = 'gate' BEGIN SELECT RAISE(ABORT, 'fixture journal failure'); END;`)
	us1Must(t, err)
	do := func(path, payload string) {
		t.Helper()
		if rec := f.do(http.MethodPost, "/v1/gate/"+path, payload); rec.Code != http.StatusOK {
			t.Fatalf("%s: %s", path, rec.Body)
		}
	}
	warned := func(want bool) bool {
		st, exists, err := store.ReadGateRuntimeState(f.server.state)
		return err == nil && exists && st.Leases["preview"].Name != "" && st.Leases["preview"].WarnedExpiring == want
	}
	do("open", `{"name":"preview","target":"127.0.0.1:3000","ttl":"3m"}`)
	f.advanceClock(time.Minute)
	waitForCondition(t, 2*time.Second, "first warning flag persisted", func() bool { return warned(true) })
	do("extend", `{"name":"preview","ttl":"3m"}`)
	if !warned(false) {
		t.Fatal("renewal did not rearm the persisted warning flag")
	}
	f.advanceClock(3 * time.Minute)
	waitForCondition(t, 2*time.Second, "renewed warning flag persisted", func() bool { return warned(true) })
	do("close", `{"name":"preview"}`)
	if err := f.server.flushGateEvents(t.Context()); err == nil {
		t.Fatal("SQLite write fault was not exercised")
	}
	adapter := daemonGateAdapter{server: f.server}
	const extraEvents = 260
	for i := range extraEvents {
		adapter.RecordGateEvent(t.Context(), tailscale.GateEvent{
			EventType: "gate_closed", Transition: "completed", Severity: "info", LeaseName: fmt.Sprintf("overflow-%d", i),
			OccurredAt: time.Now(), Summary: "fixture " + gateTestToken,
		})
	}
	pending, err := f.server.state.ReadFile(pendingGateEventsFile)
	us1Must(t, err)
	info, err := os.Stat(filepath.Join(f.paths.StateDir, pendingGateEventsFile))
	us1Must(t, err)
	if info.Mode().Perm() != 0o600 || strings.Contains(string(pending), gateTestToken) {
		t.Fatal("pending spool is not owner-only and scrubbed")
	}
	now := f.server.gate.StatusSummary(t.Context())
	if now["active_gate_leases"] != 0 {
		t.Fatalf("SQLite failure delayed teardown: %+v", now)
	}
	f.stopDaemon(true)

	restarted := startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, time.Now())
	db = restarted.server.telemetry.WriterDB()
	_, err = db.Exec(`DROP TRIGGER fail_gate_writes`)
	us1Must(t, err)
	payloads := startGateTestWebhook(t, restarted.server, f.cfgRoot, "preview")
	restarted.server.startGateEventReplay()
	assertGatePayloads(t, restarted.server, payloads, "preview:gate_opened:completed", "preview:gate_expiring:opened",
		"preview:gate_expiring:opened", "preview:gate_closed:completed", "preview:gate_expiring:recovered")
	us1Must(t, restarted.server.flushGateEvents(t.Context()))
	if _, err := os.Stat(filepath.Join(f.paths.StateDir, pendingGateEventsFile)); !os.IsNotExist(err) {
		t.Fatalf("committed events were left in the journal: %v", err)
	}
	// Simulate stopping after SQLite committed but before the journal was truncated.
	us1Must(t, restarted.server.state.WriteFileAtomic(pendingGateEventsFile, pending, 0o600))
	replay := &Server{paths: f.paths, state: restarted.server.state, telemetry: restarted.server.telemetry}
	us1Must(t, replay.flushGateEvents(t.Context()))
	var events, queued, extended int
	us1Must(t, db.QueryRow(`SELECT COUNT(*) FROM events WHERE scope_kind = 'gate'`).Scan(&events))
	us1Must(t, db.QueryRow(`SELECT COUNT(*) FROM channel_deliveries`).Scan(&queued))
	us1Must(t, db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = 'gate_extended'`).Scan(&extended))
	if events != extraEvents+5 || queued != 5 || extended != 0 {
		t.Fatalf("events=%d (want %d), deliveries=%d (want 5), public renewals=%d (want 0)", events, extraEvents+5, queued, extended)
	}
}

func TestV4GateTTLSchedulerDeliversExpiryAndOneWarningRecovery(t *testing.T) {
	f, _, sock := newV4OfflineHostGate(t)
	payloads := startGateTestWebhookWithRules(t, f.server, f.cfgRoot, []notify.RuleConfig{
		{Name: "expiry-only", Gates: []string{"deadline"}, Channels: []string{"ops-hook"}, Events: []string{"gate_expired"}, MinSeverity: "info"},
		{Name: "warning-only", Gates: []string{"deadline"}, Channels: []string{"ops-hook"}, Events: []string{"gate_expiring", "recovery"}, MinSeverity: "info"},
	})
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"deadline","target":"127.0.0.1:3030","proto":"tcp","port":28571,"ttl":"20m"}`, 200, "")
	f.advanceClock(10 * time.Minute)
	waitForCondition(t, 3*time.Second, "the warning reached the configured webhook", func() bool {
		return len(payloads) == 1
	})
	f.advanceClock(10 * time.Minute)
	assertGatePayloads(t, f.server, payloads, "deadline:gate_expiring:opened", "deadline:gate_expired:completed", "deadline:gate_expiring:recovered")
	assertV4GateEvent(t, f, "gate_expired", "deadline", "ttl_expired")
	if len(v4GateEvents(t, f, "gate_closed")) != 0 || readFakeServeState(t, sock).TCP["28571"].TCPForward != "" {
		t.Fatal("scheduler expiry emitted a manual closure or left Serve active")
	}
}

type unavailableGateJournal struct{}

func (unavailableGateJournal) RecordGateEvent(context.Context, tailscale.GateEvent) {}

func (unavailableGateJournal) JournalGateEvent(context.Context, tailscale.GateEvent) error {
	return fmt.Errorf("fixture interrupted before the daemon event journal")
}

func TestV4GateExpiryReplaysAfterFailedBootOrInterruptedHandoff(t *testing.T) {
	for _, interruption := range []string{"invalid main config", "before journal handoff"} {
		t.Run(interruption, func(t *testing.T) {
			f, _, sock := newV4OfflineHostGate(t)
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"boot-expiry","target":"127.0.0.1:3030","proto":"tcp","port":28572,"ttl":"1m"}`, 200, "")
			// The fixture clock starts in the past. A real daemon boot sees
			// the lease as overdue before it opens its telemetry database.
			us1Must(t, f.server.gate.StopScheduler(t.Context()))
			f.stopDaemon(false)
			cfg, err := store.LoadConfig(f.cfgRoot)
			us1Must(t, err)
			cfg.Daemon.Listen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
			us1Must(t, store.WriteConfig(f.cfgRoot, cfg))
			hooks := make(chan []byte, 4)
			webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				hooks <- body
				w.WriteHeader(http.StatusOK)
			}))
			defer webhook.Close()
			urlFile := filepath.Join(t.TempDir(), "webhook.url")
			us1Must(t, os.WriteFile(urlFile, []byte(webhook.URL+"\n"), store.PrivateFileMode))
			enabled := true
			us1WriteYAML(t, f.cfgRoot, notify.NotifyConfigFile, notify.NotifyConfig{
				SchemaVersion: store.SchemaVersion,
				Channels: []notify.ChannelConfig{{
					Name: "expiry", InstanceID: "0123456789abcdef0123456789abcdef", Type: "webhook", Enabled: &enabled,
					URLFile: urlFile, AllowInsecureLoopback: true, Fetch: store.FetchConfig{Mode: "direct"},
					TimeoutMS: 5000, MaxAttempts: 3, MaxPendingDeliveries: 16,
				}},
				Rules: []notify.RuleConfig{{Name: "expiry-only", Events: []string{"gate_expired"}, Channels: []string{"expiry"},
					Gates: []string{"boot-expiry"}, MinSeverity: "info"}},
			})
			state, err := store.OpenRoot(f.paths.StateDir, false)
			us1Must(t, err)
			defer state.Close()
			st, _, err := store.ReadGateRuntimeState(state)
			us1Must(t, err)
			lease := st.Leases["boot-expiry"]
			lease.ExpiresAt = time.Now().Add(-time.Minute).UTC()
			lease.OpenedAt = lease.ExpiresAt.Add(-time.Minute)
			st.Leases[lease.Name] = lease
			us1Must(t, store.WriteGateRuntimeState(state, st))
			if interruption == "invalid main config" {
				us1Must(t, f.cfgRoot.WriteFileAtomic(store.ConfigFile, []byte("schema_version: ["), store.PrivateFileMode))
				if err := Run(t.Context(), f.paths, Options{}); err == nil || !strings.Contains(err.Error(), "yaml:") {
					t.Fatalf("boot did not reject invalid YAML: %v", err)
				}
				file := filepath.Join(f.paths.StateDir, pendingGateEventsFile)
				journal, err := os.ReadFile(file)
				us1Must(t, err)
				mode, err := os.Stat(file)
				us1Must(t, err)
				if mode.Mode().Perm() != 0o600 || !strings.Contains(string(journal), "gate_expired") {
					t.Fatalf("boot did not persist a private expiry journal: %s", journal)
				}
				assertGateEventRedacted(t, string(journal))
				us1Must(t, store.WriteConfig(f.cfgRoot, cfg))
			} else {
				interrupted := tailscale.NewManager(f.paths, state, nil, unavailableGateJournal{})
				interrupted.SetClock(time.Now)
				us1Must(t, interrupted.ReconcileExpiredOnBoot(t.Context()))
				st, _, err := store.ReadGateRuntimeState(state)
				us1Must(t, err)
				if len(st.Leases) != 0 || len(st.PendingEvents) != 1 || st.PendingEvents[0].SourceKey == "" {
					t.Fatalf("pre-handoff interruption lost the stable expiry transition: %+v", st)
				}
			}
			if readFakeServeState(t, sock).TCP["28572"].TCPForward != "" {
				t.Fatal("expired Serve mapping survived boot cleanup")
			}

			active := startGateDaemonProcess(t, f.paths.Root, cfg.Daemon.Listen, f.paths)
			select {
			case body := <-hooks:
				var event notify.RenderEvent
				us1Must(t, json.Unmarshal(body, &event))
				if event.EventType != "gate_expired" || event.ScopeName != "boot-expiry" {
					t.Fatalf("unexpected replay delivery: %s", body)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("healthy boot did not deliver the replayed expiry")
			}
			active.api(t, http.MethodPost, "/v1/daemon/stop", `{}`, http.StatusOK)
			active.wait(t, true)
			telemetry, err := meter.Open(t.Context(), state)
			us1Must(t, err)
			defer telemetry.Close()
			var events, deliveries int
			us1Must(t, telemetry.WriterDB().QueryRowContext(t.Context(),
				`SELECT count(*) FROM events WHERE scope_name = 'boot-expiry' AND event_type = 'gate_expired'`).Scan(&events))
			us1Must(t, telemetry.WriterDB().QueryRowContext(t.Context(),
				`SELECT count(*) FROM channel_deliveries WHERE channel_name = 'expiry'`).Scan(&deliveries))
			if events != 1 || deliveries != 1 {
				t.Fatalf("replay recorded %d expiry events and %d deliveries", events, deliveries)
			}
		})
	}
}

func testV4GateOpaqueCleanupReplay(t *testing.T) {
	cfg, stubs := round4Userspace(t, false)
	const opaque = "opaque-fixture-auth-key"
	cfg.Userspace.AuthKeyFile = filepath.Join(t.TempDir(), "auth.key")
	us1Must(t, os.WriteFile(cfg.Userspace.AuthKeyFile, []byte(opaque), 0o600))
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	adapter := daemonGateAdapter{server: f.server}
	f.server.gate = tailscale.NewManager(f.paths, f.server.state, v4PublishedGateFixture{adapter}, unavailableGateJournal{})
	r := contractRoute("work", allocFreeLoopbackPort(t))
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"preview","route":"work","port":28596}`, 200, "")
	us1Must(t, os.Remove(cfg.Userspace.AuthKeyFile))
	cfg.Userspace.AuthKeyFile = ""
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion})
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "reset rejected with " + opaque})
	rec := f.do(http.MethodPost, "/v1/apply", "{}")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "gate_reconcile_error") {
		t.Fatalf("route revocation failure was not reported: %d %s", rec.Code, rec.Body)
	}
	assertGateEventRedacted(t, rec.Body.String())
	us1Must(t, f.cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte("userspace: ["), 0o600))
	err := f.server.gate.RevokeRouteLeases(t.Context(), "work", "route_unavailable")
	if err == nil || strings.Contains(err.Error(), opaque) {
		t.Fatal("configuration-independent teardown did not report a redacted failure")
	}
	stateData, err := f.server.state.ReadFile(store.GateStateFile)
	us1Must(t, err)
	assertGateEventRedacted(t, string(stateData))
	logs, err := f.server.gate.Logs(t.Context(), 100)
	us1Must(t, err)
	assertGateEventRedacted(t, strings.Join(logs, "\n"))

	// Transfer the state-side outbox after repair, but interrupt the SQLite
	// consumer so the daemon journal can be checked and replayed too.
	f.server.telemetryCtx, f.server.telemetryCancel = context.WithCancel(t.Context())
	f.server.telemetryCancel()
	for _, event := range round4GateState(t, f).PendingEvents {
		us1Must(t, adapter.JournalGateEvent(t.Context(), event))
	}
	journal, err := f.server.state.ReadFile(pendingGateEventsFile)
	us1Must(t, err)
	assertGateEventRedacted(t, string(journal))
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	writeStubControl(t, stubs.controlFile, map[string]any{})
	_, err = f.server.telemetry.WriterDB().Exec(`CREATE TRIGGER stop_replay BEFORE INSERT ON events
		WHEN NEW.scope_kind = 'gate' BEGIN SELECT RAISE(ABORT, 'fixture interrupted replay'); END;`)
	us1Must(t, err)
	f.stopDaemon(false)
	restarted := startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, time.Now())
	us1Must(t, restarted.server.gate.StopScheduler(t.Context()))
	payloads := startGateTestWebhook(t, restarted.server, f.cfgRoot, "preview")
	_, err = restarted.server.telemetry.WriterDB().Exec(`DROP TRIGGER stop_replay`)
	us1Must(t, err)
	us1Must(t, restarted.server.flushGateEvents(t.Context()))
	assertGatePayloads(t, restarted.server, payloads, "preview:gate_opened:completed", "preview:gate_cleanup_failed:opened",
		"preview:gate_closed:completed")
	for _, kind := range []string{"gate_opened", "gate_closed", "gate_cleanup_failed"} {
		events := v4GateEvents(t, restarted, kind)
		if len(events) == 0 {
			t.Fatalf("no replayed %s events", kind)
		}
		for _, event := range events {
			assertGateEventRedacted(t, event.Summary+string(event.Context))
		}
	}
}

func testV4GateOpenAndRearmReplay(t *testing.T) {
	f, stubs, _ := newV4OfflineHostGate(t)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	cfg, _, err := store.LoadTailscaleConfig(f.cfgRoot)
	us1Must(t, err)
	cfg.Gate.ExpiringWarnBefore = "1m"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	adapter := daemonGateAdapter{server: f.server}
	f.server.gate = tailscale.NewManager(f.paths, f.server.state, v4PublishedGateFixture{adapter}, unavailableGateJournal{})
	f.server.gate.SetClock(func() time.Time {
		f.clockMu.Lock()
		defer f.clockMu.Unlock()
		return f.now
	})
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"replay","target":"127.0.0.1:3030","proto":"tcp","port":28597,"ttl":"2m"}`, 200, "")
	st := round4GateState(t, f)
	if len(st.PendingEvents) != 1 || st.PendingEvents[0].EventType != "gate_opened" || st.PendingEvents[0].SourceKey == "" {
		t.Fatalf("interrupted open lost its durable event: %+v", st.PendingEvents)
	}
	f.advanceClock(time.Minute)
	f.server.gate.StartScheduler(t.Context())
	waitForCondition(t, 2*time.Second, "warning committed before renewal", func() bool {
		return round4GateState(t, f).Leases["replay"].WarnedExpiring
	})
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	requireV4GateHTTP(t, f, "/v1/gate/extend", `{"name":"replay","ttl":"2m"}`, 200, "")
	st = round4GateState(t, f)
	if len(st.PendingEvents) != 3 || st.PendingEvents[0].EventType != "gate_opened" ||
		st.PendingEvents[1].EventType != "gate_expiring" || !st.PendingEvents[2].RearmWarning ||
		st.PendingEvents[2].SourceKey == "" || st.Leases["replay"].WarnedExpiring {
		t.Fatalf("interrupted rearm lost the atomic state or ordering: %+v", st)
	}
	// Abort the first SQLite handoff after restart so the new dispatcher
	// can be configured before consuming the events journaled at startup.
	_, err = f.server.telemetry.WriterDB().Exec(`CREATE TRIGGER stop_replay BEFORE INSERT ON events
		WHEN NEW.scope_kind = 'gate' BEGIN SELECT RAISE(ABORT, 'fixture interrupted replay'); END;`)
	us1Must(t, err)
	f.stopDaemon(false)
	restarted := startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, f.now)
	us1Must(t, restarted.server.gate.StopScheduler(t.Context()))
	pending, err := restarted.server.state.ReadFile(pendingGateEventsFile)
	us1Must(t, err)
	for _, event := range st.PendingEvents {
		if !strings.Contains(string(pending), event.SourceKey) {
			t.Fatal("restart changed a durable transition key")
		}
	}
	payloads := startGateTestWebhook(t, restarted.server, f.cfgRoot, "replay")
	_, err = restarted.server.telemetry.WriterDB().Exec(`DROP TRIGGER stop_replay`)
	us1Must(t, err)
	us1Must(t, restarted.server.flushGateEvents(t.Context()))
	restarted.server.gate.StartScheduler(t.Context())
	restarted.advanceClock(2 * time.Minute)
	waitForCondition(t, 2*time.Second, "new warning after replayed rearm", func() bool {
		return len(v4GateEvents(t, restarted, "gate_expiring")) == 2 && len(payloads) == 3
	})
	writeStubControl(t, stubs.controlFile, map[string]any{})
	requireV4GateHTTP(t, restarted, "/v1/gate/close", `{"all":true}`, 200, "")
	assertGatePayloads(t, restarted.server, payloads, "replay:gate_opened:completed", "replay:gate_expiring:opened",
		"replay:gate_expiring:opened", "replay:gate_closed:completed", "replay:gate_expiring:recovered")
	// Replay the original journal again to cover a crash before truncation.
	us1Must(t, restarted.server.state.WriteFileAtomic(pendingGateEventsFile, pending, 0o600))
	replay := &Server{paths: f.paths, state: restarted.server.state, telemetry: restarted.server.telemetry}
	us1Must(t, replay.flushGateEvents(t.Context()))
	var extensions int
	us1Must(t, restarted.server.telemetry.WriterDB().QueryRowContext(t.Context(),
		`SELECT count(*) FROM events WHERE event_type = 'gate_extended'`).Scan(&extensions))
	if len(v4GateEvents(t, restarted, "gate_opened")) != 1 || extensions != 0 ||
		len(v4GateEvents(t, restarted, "gate_expiring")) != 3 {
		t.Fatal("replay duplicated a transition or exposed the internal rearm")
	}
}
