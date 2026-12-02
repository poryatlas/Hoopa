package meter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

type healthTestSink struct {
	SQLIncidentSink
	afterObserve func(context.Context, *sql.Tx, IncidentObservation) error
}

func (s healthTestSink) ObserveTx(ctx context.Context, tx *sql.Tx, in IncidentObservation) (string, bool, error) {
	id, emitted, err := s.SQLIncidentSink.ObserveTx(ctx, tx, in)
	if err == nil {
		err = s.afterObserve(ctx, tx, in)
	}
	return id, emitted, err
}

func failedHealthObservation(obs sub.ObservationEntry) sub.ObservationEntry {
	obs.Status, obs.Error = "refresh_failed", "fixture refresh failure"
	obs.FetchedAt, obs.Userinfo = nil, nil
	return obs
}

func assertHealthEvents(t *testing.T, db *sql.DB, want ...string) {
	t.Helper()
	rows, err := db.Query(`SELECT transition || ':' || event_type FROM events ORDER BY event_seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var event string
		if err := rows.Scan(&event); err != nil {
			t.Fatal(err)
		}
		got = append(got, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "ordered event transitions", got, want)
}

func stageHealthTestDeliveries(t *testing.T, db *sql.DB) {
	t.Helper()
	quotaExec(t, db, `
		CREATE TRIGGER enqueue_test_delivery AFTER INSERT ON events BEGIN
			INSERT INTO channel_deliveries (event_id, channel_instance_id, channel_name,
				channel_type, frozen_target_json, status, max_attempts)
			VALUES (NEW.event_id, 'fixture', 'fixture', 'fixture', '{}', 'pending', 1);
		END`)
}

func TestV2UnitMeterHealthJournalSequentialFailureAndRecovery(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()
	failed := failedHealthObservation(quotaObservation(1, meterMonday, 0))
	failed.HasValidCache, failed.LastValidAt, failed.LastValidSHA256, failed.NodeCount = false, nil, "", 0
	recovered := quotaObservation(2, meterMonday, 100)
	quotaStageJournal(t, paths, true, failed, recovered)

	sink := healthTestSink{afterObserve: func(ctx context.Context, tx *sql.Tx, in IncidentObservation) error {
		var lastStatus string
		if err := tx.QueryRowContext(ctx, `SELECT last_status FROM subscription_health_state WHERE registration_id = ?`,
			in.ScopeName).Scan(&lastStatus); err != nil {
			return err
		}
		meterEqual(t, "health at observation", lastStatus, "refresh_failed")
		return nil
	}}
	importer := NewJournalImporter(s)
	opts := ImportOptions{IncidentSink: sink}
	result, err := importer.ImportPendingJournalsWithOptions(ctx, paths, opts)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "imported attempts", result.Observations, 2)
	meterEqual(t, "installed baseline", result.Baselines, 1)
	db := s.WriterDB()
	assertHealthEvents(t, db, "opened:sub_refresh_failed", "recovered:sub_refresh_failed")

	key := "sub_refresh:" + quotaTestRegistration + ":attempt:"
	meterEqual(t, "event sources use attempt sequence even with identical timestamps", meterRows(t, db,
		`SELECT source_key FROM events`), fmt.Sprintf("[%q]\n[%q]", key+"1", key+"2:recovered"))
	meterEqual(t, "final health and baseline", quotaTestRow(t, db, `
		SELECT h.last_status, q.attempt_seq FROM subscription_health_state AS h
		JOIN quota_snapshots AS q ON q.registration_id = h.registration_id WHERE h.registration_id = ?
	`), `["ok",2]`)

	// Restage acknowledged entries to simulate replay following an uncompleted prune.
	quotaStageJournal(t, paths, false, failed, recovered)
	replayed, err := importer.ImportPendingJournalsWithOptions(ctx, paths, opts)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "replayed attempt count", replayed.Observations, 0)
	meterEqual(t, "replay does not change state", replayed.Changed, false)
	assertHealthEvents(t, db, "opened:sub_refresh_failed", "recovered:sub_refresh_failed")
}

func TestV2UnitMeterHealthJournalSinkFailureAndRetirement(t *testing.T) {
	s, paths := openTestMeterStore(t)
	db := s.WriterDB()
	ctx := context.Background()
	now := meterMonday
	baseline := quotaObservation(1, now, 850)
	failure := failedHealthObservation(quotaObservation(2, now.Add(time.Minute), 0))
	failure.LastValidAt = baseline.LastValidAt
	quotaStageJournal(t, paths, true, baseline, failure)
	injected := errors.New("refresh sink failed after recording the second attempt")
	sink := healthTestSink{afterObserve: func(_ context.Context, _ *sql.Tx, in IncidentObservation) error {
		if in.EventType == "sub_refresh_failed" {
			return injected
		}
		return nil
	}}
	importer := NewJournalImporter(s)
	before := quotaJournalDBState(t, db)
	if _, err := importer.ImportPendingJournalsWithOptions(ctx, paths, ImportOptions{IncidentSink: sink}); !errors.Is(err, injected) {
		t.Fatalf("journal error = %v, want %v", err, injected)
	}
	meterEqual(t, "journal state and baseline rolled back", quotaJournalDBState(t, db), before)
	assertHealthEvents(t, db)

	opts := ImportOptions{IncidentSink: SQLIncidentSink{}}
	if result, err := importer.ImportPendingJournalsWithOptions(ctx, paths, opts); err != nil || result.Observations != 2 {
		t.Fatalf("journal retry result=%+v err=%v", result, err)
	}
	assertHealthEvents(t, db, "opened:quota_warning", "opened:sub_refresh_failed")

	capture := quotaCapture(failure)
	capture.Entries = nil
	capture.CaptureSeq = s.journalCaptureSeq + 1
	shared := true
	capture.SharedMultiDevice = &shared
	apply := func() JournalImportSummary {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		result, err := CommitCapturedJournalWithOptionsTx(ctx, tx, []CapturedJournal{capture}, now.Add(time.Hour), opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := apply()
	meterEqual(t, "declaration-only update", result.Changed && result.Observations == 0, true)
	meterEqual(t, "declaration and failure state retained", quotaTestRow(t, db,
		`SELECT shared_multi_device, last_status FROM subscription_health_state WHERE registration_id = ?`), `[1,"refresh_failed"]`)
	assertHealthEvents(t, db, "opened:quota_warning", "opened:sub_refresh_failed")

	capture.Retired = true
	result = apply()
	meterEqual(t, "retirement-only update", result.Changed && result.Observations == 0, true)
	meterEqual(t, "retired incident liveness", meterRows(t, db, `SELECT COUNT(*) FROM incidents WHERE state = 'open'`), "[0]")
	assertHealthEvents(t, db, "opened:quota_warning", "opened:sub_refresh_failed", "superseded:quota_warning", "superseded:sub_refresh_failed")
	meterEqual(t, "retirement replay", apply().Changed, false)
}

func TestV2UnitMeterHealthTickQuotaThresholdsAtomic(t *testing.T) {
	ctx := context.Background()
	now := meterMonday
	f := newMeterFixture(t, now)
	db := f.store.WriterDB()
	quotaCommit(t, db, now, quotaCapture(quotaObservation(1, now, 750)))
	cfg := (store.Config{}).EffectiveHealth().Refresh
	conn := meterConn("local", now, 0, 0)
	conn.SubscriptionName, conn.RegistrationID = quotaTestSubscription, quotaTestRegistration
	f.tick(now.Add(time.Second), 0, 0, conn)

	var events []string
	for i, tc := range []struct {
		local uint64
		state string
		event string
	}{
		{50, "warning", "opened:quota_warning"},
		{200, "critical", "escalated:quota_critical"},
		{250, "exhausted", "escalated:quota_exhausted"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			injected := errors.New("incident sink failed after its write")
			conn.Upload = tc.local
			in := f.sample(now.Add(time.Duration(i+2)*time.Second), tc.local, 0, conn)
			in.HealthRefreshConfig = &cfg
			var failedSource string
			in.IncidentSink = healthTestSink{afterObserve: func(ctx context.Context, tx *sql.Tx, in IncidentObservation) error {
				var local uint64
				if err := tx.QueryRowContext(ctx, `SELECT local_proxied_upload FROM quota_accumulators WHERE registration_id = ?`,
					in.ScopeName).Scan(&local); err != nil {
					return err
				}
				meterEqual(t, "sink sees accumulator inside the tick transaction", local, tc.local)
				failedSource = in.SourceKey
				return injected
			}}
			before := f.state()
			beforeObservations := meterRows(t, db, `SELECT * FROM incident_observations`)
			beforeIncidents := meterRows(t, db, `SELECT * FROM incidents`)
			if err := f.rec.CommitTickTx(ctx, in); !errors.Is(err, injected) {
				t.Fatalf("CommitTickTx error = %v, want %v", err, injected)
			}
			meterEqual(t, "tick storage rolled back", f.state(), before)
			meterEqual(t, "incident rows rolled back", meterRows(t, db, `SELECT * FROM incidents`), beforeIncidents)
			meterEqual(t, "replay ledger rolled back", meterRows(t, db, `SELECT * FROM incident_observations`), beforeObservations)
			assertHealthEvents(t, db, events...)

			in.IncidentSink = healthTestSink{afterObserve: func(_ context.Context, _ *sql.Tx, in IncidentObservation) error {
				meterEqual(t, "retries use the same tick replay identity", in.SourceKey, failedSource)
				return nil
			}}
			if err := f.rec.CommitTickTx(ctx, in); err != nil {
				t.Fatal(err)
			}
			events = append(events, tc.event)
			assertHealthEvents(t, db, events...)
			quotaAssertLocal(t, db, int64(tc.local), 0, true)
			meterEqual(t, "persisted quota state", quotaTestRow(t, db, `
				SELECT last_evaluated_quota_state FROM quota_accumulators WHERE registration_id = ?
			`), fmt.Sprintf("[%q]", tc.state))
		})
	}
}

func TestV2UnitMeterHealthEvaluationUsesCommittedThresholds(t *testing.T) {
	for _, evaluator := range []string{"standalone", "journal", "tick"} {
		t.Run(evaluator, func(t *testing.T) {
			ctx := context.Background()
			now := meterMonday
			f := newMeterFixture(t, now)
			db := f.store.WriterDB()
			quotaCommit(t, db, now, quotaCapture(quotaObservation(1, now, 650)))

			// Simulate a caller capturing the old configuration before a
			// concurrent sync commits a stricter warning threshold.
			stale := (store.Config{}).EffectiveHealth().Refresh
			warningPct := 50
			cfg := store.Config{Health: &store.HealthConfig{Refresh: &store.HealthRefreshConfig{
				QuotaWarningPct: &warningPct,
			}}}
			if err := f.store.SyncMonitoringConfig(ctx, cfg, now); err != nil {
				t.Fatal(err)
			}
			if changed, err := EvaluateHealthThresholds(ctx, f.store, cfg.EffectiveHealth().Refresh, now, nil); err != nil || !changed {
				t.Fatalf("initial evaluation changed=%v, err=%v", changed, err)
			}
			assertHealthEvents(t, db, "opened:quota_warning")

			if evaluator == "tick" {
				conn := meterConn("local", now, 0, 0)
				conn.SubscriptionName, conn.RegistrationID = quotaTestSubscription, quotaTestRegistration
				f.tick(now.Add(time.Second), 0, 0, conn)
				conn.Upload = 10
				in := f.sample(now.Add(2*time.Second), conn.Upload, 0, conn)
				in.HealthRefreshConfig = &stale
				f.commit(in)
				quotaAssertLocal(t, db, 10, 0, true)
			} else {
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				at := now.Add(time.Second)
				if evaluator == "standalone" {
					if _, err := EvaluateHealthThresholdsTx(ctx, tx, stale, at, nil); err != nil {
						t.Fatal(err)
					}
				} else {
					capture := quotaCapture(quotaObservation(2, at, 660))
					if summary, err := CommitCapturedJournalWithOptionsTx(ctx, tx, []CapturedJournal{capture}, at,
						ImportOptions{HealthRefreshConfig: &stale}); err != nil || summary.Observations != 1 {
						t.Fatalf("journal observations=%d, err=%v", summary.Observations, err)
					}
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			}
			assertHealthEvents(t, db, "opened:quota_warning")
			meterEqual(t, "quota warning remains open", meterRows(t, db, `SELECT state FROM incidents`), `["open"]`)
		})
	}
}

func stageHealthPublication(t *testing.T, db *sql.DB, txID string, known bool, subscriptions, routes string) {
	t.Helper()
	quotaExec(t, db, `
		INSERT INTO publication_provenance(tx_id, generation, snapshot_id, provenance_id,
			published_at, provenance_known, subscriptions_json, routes_json)
		VALUES (?, 1, '', '', ?, ?, ?, ?)
	`, txID, FormatTimestamp(meterMonday), known, subscriptions, routes)
}

func TestV2UnitMeterHealthAffectedRoutesAndPeriodicExpiry(t *testing.T) {
	const subJSON = `[{"registration_id":"` + quotaTestRegistration + `","all_nodes":["one","two"]}]`
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	ctx := context.Background()
	now := meterMonday
	cfg := (store.Config{}).EffectiveHealth().Refresh
	stageHealthPublication(t, db, "old", true, subJSON, `[{"name":"old","eligible_candidates":["one"]}]`)
	stageHealthPublication(t, db, "current", true, subJSON, `[
		{"name":"z-route","eligible_candidates":["one","two"]},
		{"name":"unrelated","eligible_candidates":["other"]},
		{"name":"a-route","eligible_candidates":["two"]}
	]`)

	var routed []string
	wantRoutes := []string{"a-route", "z-route"}
	sink := healthTestSink{afterObserve: func(_ context.Context, _ *sql.Tx, in IncidentObservation) error {
		meterEqual(t, in.EventType+" affected routes", in.AffectedRoutes, wantRoutes)
		routed = append(routed, in.EventType)
		return nil
	}}
	opts := ImportOptions{HealthRefreshConfig: &cfg, IncidentSink: sink}
	baseline := quotaObservation(1, now, 850)
	expiry := now.Add(8 * 24 * time.Hour)
	baseline.Userinfo.Expire = &expiry
	failure := failedHealthObservation(quotaObservation(2, now.Add(time.Minute), 0))
	failure.LastValidAt = baseline.LastValidAt
	capture := quotaCapture(failure)
	capture.Entries = []sub.ObservationEntry{baseline, failure}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := CommitCapturedJournalWithOptionsTx(ctx, tx, []CapturedJournal{capture}, now.Add(time.Minute), opts); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if changed, err := EvaluateHealthThresholds(ctx, s, cfg, now.Add(24*time.Hour), sink); err != nil || !changed {
		t.Fatalf("periodic expiry evaluation changed=%v, err=%v", changed, err)
	}
	meterEqual(t, "observations with routes", routed, []string{"quota_warning", "sub_refresh_failed", "quota_warning", "expiry_warning"})
	meterEqual(t, "periodic evaluation does not duplicate refresh failure", meterRows(t, db,
		`SELECT occurrence_count FROM incidents WHERE event_type = 'sub_refresh_failed'`), "[1]")
	persistedRoutes := `["a-route","z-route"]`
	row := fmt.Sprintf("[%q]", persistedRoutes)
	meterEqual(t, "durable affected routes", meterRows(t, db, `SELECT affected_routes_json FROM incidents`), strings.Join([]string{row, row, row}, "\n"))

	stageHealthPublication(t, db, "unknown", false, "[]", "[]")
	wantRoutes = []string{}
	if changed, err := EvaluateHealthThresholds(ctx, s, cfg, expiry, sink); err != nil || !changed {
		t.Fatalf("expiry on unknown publication changed=%v, err=%v", changed, err)
	}
	assertHealthEvents(t, db, "opened:quota_warning", "opened:sub_refresh_failed", "opened:expiry_warning", "escalated:expired")
}

func TestV2UnitMeterHealthQueryKeepsProbeEvidenceAcrossRefreshFailure(t *testing.T) {
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	now := meterMonday
	db := s.WriterDB()
	quotaInstall(t, db, now)
	query := func(at time.Time) HealthSubscription {
		t.Helper()
		out, err := QueryHealth(ctx, db, HealthQueryOptions{Now: at, Subscription: quotaTestSubscription})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Subscriptions) != 1 {
			t.Fatalf("QueryHealth subscriptions = %+v", out.Subscriptions)
		}
		return out.Subscriptions[0]
	}
	unprobed := query(now)
	meterEqual(t, "unprobed node availability", unprobed.NodeAvailability,
		health.NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence"})

	inv := health.OutageInventory{
		Routes:        []health.OutageRoute{healthOutageRoute("route", "node")},
		Subscriptions: []health.OutageSubscription{healthOutageSubscription("node")},
	}
	req := healthOutageRequest(now.Add(time.Minute), inv, health.CandidateReachable, "node")
	commitHealthOutage(t, s, req)
	healthy := query(req.CompletedAt)
	meterEqual(t, "verified node availability", healthy.NodeAvailability.State, "healthy")

	failure := failedHealthObservation(quotaObservation(2, now.Add(2*time.Minute), 0))
	failure.LastValidAt = &now
	quotaCommit(t, db, failure.AttemptedAt, quotaCapture(failure))
	current := query(failure.AttemptedAt)
	meterEqual(t, "refresh signal changes independently", current.RefreshHealth.Status, "refresh_failed")
	meterEqual(t, "prior probe evidence survives the failed refresh", current.NodeAvailability, healthy.NodeAvailability)
}

// cancelWhenContext provides a deterministic cancellation checkpoint while the
// filesystem operation is in progress.
type cancelWhenContext struct {
	context.Context
	cancel context.CancelFunc
	when   func() bool
}

func (ctx cancelWhenContext) Err() error {
	if ctx.when() {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

func TestV2UnitMeterHealthJournalTraversalCancellation(t *testing.T) {
	t.Run("capture", func(t *testing.T) {
		s, paths := openTestMeterStore(t)
		quotaStageJournal(t, paths, true, quotaObservation(1, meterMonday, 100), quotaObservation(2, meterMonday, 200))
		cache, err := store.OpenRoot(paths.CacheDir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer cache.Close()
		// Reconciliation walks the committed chain from newest to oldest.
		// The older record would return a JSON error if capture reached it.
		if err := cache.WriteFileAtomic(quotaJournalFile(quotaTestRegistration, 1), []byte("{"), store.PrivateFileMode); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var mu sync.Mutex
		capturing, entryChecks := false, 0
		ctxByHead := cancelWhenContext{Context: ctx, cancel: cancel, when: func() bool {
			mu.Lock()
			defer mu.Unlock()
			var head sub.JournalHead
			if capturing && cache.ReadJSON(quotaJournalDir(quotaTestRegistration)+"/head.json", &head) == nil && head.HeadSeq == 2 {
				entryChecks++
			}
			return entryChecks == 2
		}}
		importer := NewJournalImporter(s)
		importer.phaseHook = func(phase string) {
			if phase == "sub_dirs_synced" {
				mu.Lock()
				capturing = true
				mu.Unlock()
			}
		}
		summary, err := importer.ImportPendingJournals(ctxByHead, paths)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "capture subscription journals") || summary.Changed {
			t.Fatalf("canceled capture: summary=%+v, err=%v", summary, err)
		}
		meterEqual(t, "nothing ingested", meterRows(t, s.WriterDB(), `SELECT * FROM quota_ingest_cursors`), "")
	})

	t.Run("prune", func(t *testing.T) {
		s, paths := openTestMeterStore(t)
		quotaStageJournal(t, paths, true, quotaObservation(1, meterMonday, 100), quotaObservation(2, meterMonday, 200))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ctxByFile := cancelWhenContext{Context: ctx, cancel: cancel, when: func() bool {
			_, err := os.Stat(filepath.Join(paths.CacheDir, quotaJournalFile(quotaTestRegistration, 1)))
			return errors.Is(err, fs.ErrNotExist)
		}}
		importer := NewJournalImporter(s)
		summary, err := importer.ImportPendingJournals(ctxByFile, paths)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "prune subscription journals") || !summary.Changed {
			t.Fatalf("canceled prune: summary=%+v, err=%v", summary, err)
		}
		cache, err := store.OpenRoot(paths.CacheDir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer cache.Close()
		quotaAssertJournalFile(t, cache, quotaTestRegistration, 1, false)
		quotaAssertJournalFile(t, cache, quotaTestRegistration, 2, true)
		result, err := importer.ImportPendingJournals(context.Background(), paths)
		if err != nil || result.Changed {
			t.Fatalf("prune retry: summary=%+v, err=%v", result, err)
		}
		quotaAssertJournalFile(t, cache, quotaTestRegistration, 2, false)
	})
}

func healthOutageRoute(name string, nodes ...string) health.OutageRoute {
	return health.OutageRoute{Status: "available", ProvenanceRoute: store.ProvenanceRoute{
		Name: name, Type: "pinned", EligibleCandidates: nodes,
	}}
}

func healthOutageSubscription(nodes ...string) health.OutageSubscription {
	return health.OutageSubscription{ProvenanceSubscription: store.ProvenanceSubscription{
		Name: quotaTestSubscription, RegistrationID: quotaTestRegistration, AllNodes: nodes,
	}}
}

func healthOutageRequest(at time.Time, inventory health.OutageInventory, outcome health.ProbeOutcome, nodes ...string) OutageCommitRequest {
	targets := []string{"https://one.invalid/", "https://two.invalid/"}
	probes := make(map[string]map[string]health.ProbeOutcome, len(nodes))
	for _, node := range nodes {
		probes[node] = map[string]health.ProbeOutcome{targets[0]: outcome, targets[1]: outcome}
	}
	return OutageCommitRequest{
		Inventory: inventory, Config: (store.Config{}).EffectiveHealth().Outage,
		TriggerKind: "scheduled", StartedAt: at, CompletedAt: at.Add(time.Second), EpochKey: "epoch",
		ExecutionStatus: "completed", DirectCheckOutcome: "ok", Outcome: "completed",
		QualifyingTargets: targets, Probes: probes,
	}
}

func commitHealthOutage(t *testing.T, s *Store, req OutageCommitRequest) OutageCommitResult {
	t.Helper()
	ctx := context.Background()
	result, err := CommitOutageRound(ctx, s, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := ReadOutageRoundByID(ctx, s.WriterDB(), result.Round.RoundID)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "returned round matches durable row", result.Round, persisted)
	return result
}

func seedHealthOutageStreak(t *testing.T, db *sql.DB, scope, state string, rounds int) {
	t.Helper()
	quotaExec(t, db, `
		INSERT INTO outage_state (scope_kind, scope_name, availability_state, reason, epoch_key,
			consecutive_fail_rounds, first_fail_round_at, last_fail_round_at)
		VALUES ('route', ?, ?, 'all_candidates_failed', 'epoch', ?, ?, ?)
	`, scope, state, rounds, FormatTimestamp(meterMonday), FormatTimestamp(meterMonday))
}

func TestV2UnitMeterOutageAlwaysFencesPublication(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("open", "node")}}
	for i := range 2 {
		commitHealthOutage(t, s, healthOutageRequest(meterMonday.Add(time.Duration(i)*time.Minute), inv, health.CandidateTargetFailed, "node"))
	}
	seedHealthOutageStreak(t, db, "partial", "degraded", 1)
	stageHealthPublication(t, db, "new", true, "[]", "[]")

	req := healthOutageRequest(meterMonday.Add(2*time.Minute), inv, health.CandidateReachable, "node")
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "insufficient_targets", "skipped_capacity"
	result := commitHealthOutage(t, s, req)
	meterEqual(t, "fenced execution", result.Round.ExecutionStatus, "epoch_changed")
	meterEqual(t, "actual direct outcome retained", result.Round.DirectCheckOutcome, "insufficient_targets")
	meterEqual(t, "fenced outcome", result.Round.Outcome, "epoch_changed")
	meterEqual(t, "partial streak reset", result.PartialStreaksReset, int64(1))
	meterEqual(t, "open outage and unrelated reset", meterRows(t, db,
		`SELECT scope_name, availability_state, consecutive_fail_rounds FROM outage_state`),
		"[\"open\",\"outage\",2]\n[\"partial\",\"unknown\",0]")
	assertHealthEvents(t, db, "opened:route_outage")

	skip, err := PersistOverlapSkip(context.Background(), s, req.StartedAt, req.CompletedAt, req.EpochKey, req.QualifyingTargets)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "incoming overlap is exempt from the publication fence", skip.Outcome, "skipped_capacity")
	meterEqual(t, "incoming overlap performed no direct check", skip.DirectCheckOutcome, "not_run")
}

func TestV2UnitMeterOutageRejectedProbeMatrixPersistsDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		edit         func(*OutageCommitRequest)
	}{
		{"missing_candidate", "interrupted", func(req *OutageCommitRequest) { delete(req.Probes, "two") }},
		{"empty_matrix", "interrupted", func(req *OutageCommitRequest) { req.Probes = nil }},
		{"controller_error", "interrupted", func(req *OutageCommitRequest) {
			req.Probes["two"][req.QualifyingTargets[1]] = health.ControllerError
		}},
		{"deadline", "interrupted", func(req *OutageCommitRequest) { req.CompletedAt = req.StartedAt.Add(time.Minute) }},
		{"capacity_precedence", "skipped_capacity", func(req *OutageCommitRequest) {
			req.Probes = nil
			req.ExecutionStatus, req.Outcome = "skipped_capacity", "skipped_capacity"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			seedHealthOutageStreak(t, db, "route", "degraded", 1)
			inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("route", "one", "two")}}
			req := healthOutageRequest(meterMonday.Add(time.Minute), inv, health.CandidateTargetFailed, "one", "two")
			tc.edit(&req)
			result := commitHealthOutage(t, s, req)
			meterEqual(t, "rejected execution status", result.Round.ExecutionStatus, tc.status)
			meterEqual(t, "direct check outcome", result.Round.DirectCheckOutcome, "ok")
			meterEqual(t, "rejected outcome", result.Round.Outcome, tc.status)
			meterEqual(t, "rejected round resets partial streak", result.PartialStreaksReset, int64(1))
			meterEqual(t, "round provides no probe evidence", meterRows(t, db,
				`SELECT availability_state, reason, consecutive_fail_rounds, last_probe_at FROM outage_state`),
				fmt.Sprintf("[\"unknown\",%q,0,null]", tc.status))
			assertHealthEvents(t, db)
		})
	}
}

func TestV2UnitMeterOutageResetAfterThresholdLowering(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("partial", "node")}}
	for i := range 2 {
		req := healthOutageRequest(meterMonday.Add(time.Duration(i)*time.Minute), inv, health.CandidateTargetFailed, "node")
		req.Config.MinConsecutiveRounds = 3
		if result := commitHealthOutage(t, s, req); !result.HasPartialStreak {
			t.Fatalf("round %d failed to record a partial streak", i)
		}
	}
	count, err := ResetPartialOutageStreaks(context.Background(), s, "startup_reset", "daemon_restart", 2, meterMonday.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "streak at new threshold cleared", count, int64(1))
	meterEqual(t, "streak and its timestamps reset", meterRows(t, db, `
		SELECT availability_state, reason, epoch_key, consecutive_fail_rounds, first_fail_round_at, last_fail_round_at FROM outage_state
	`), `["unknown","daemon_restart","",0,null,null]`)
	assertHealthEvents(t, db)
}

func TestV2UnitMeterOutageContinuationsAdvanceEachOpenOccurrence(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	inv := health.OutageInventory{
		Routes: []health.OutageRoute{
			healthOutageRoute("sub-route", "owned"), healthOutageRoute("route", "unowned"),
		},
		Subscriptions: []health.OutageSubscription{healthOutageSubscription("owned")},
	}
	var req OutageCommitRequest
	var result OutageCommitResult
	for i := range 3 {
		req = healthOutageRequest(meterMonday.Add(time.Duration(i)*time.Minute), inv, health.CandidateTargetFailed, "owned", "unowned")
		result = commitHealthOutage(t, s, req)
		meterEqual(t, "round events", result.EventsEmitted, []int{0, 2, 0}[i])
	}
	// Re-applying the verdict of a persisted round exercises the exact
	// continuation identities sent to the sink.
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if qualified, err := commitOutageVerdicts(ctx, tx, req, &result, SQLIncidentSink{}); !qualified || err != nil {
		t.Fatalf("replay qualified=%v, err=%v", qualified, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "replayed round has no new events", result.EventsEmitted, 0)
	stamp := FormatTimestamp(req.CompletedAt)
	meterEqual(t, "each scope continues once at the latest completion time", meterRows(t, db,
		`SELECT scope_kind, occurrence_count, last_seen_at FROM incidents WHERE state = 'open'`),
		fmt.Sprintf("[\"route\",2,%q]\n[\"subscription\",2,%q]", stamp, stamp))
	meterEqual(t, "one continuation ledger row per open scope", meterRows(t, db,
		`SELECT COUNT(*) FROM incident_observations WHERE source_key LIKE ?`, fmt.Sprintf("outage_round:%d:%%", result.Round.RoundID)), "[2]")
	assertHealthEvents(t, db, "opened:subscription_outage", "opened:route_outage")
}

func TestV2UnitMeterOutageSubscriptionSupersedesOpenRoute(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	inv := health.OutageInventory{
		Routes:        []health.OutageRoute{healthOutageRoute("route", "one")},
		Subscriptions: []health.OutageSubscription{healthOutageSubscription("one", "two")},
	}
	for i := range 2 {
		commitHealthOutage(t, s, healthOutageRequest(meterMonday.Add(time.Duration(i)*time.Minute), inv, health.CandidateTargetFailed, "one"))
	}
	assertHealthEvents(t, db, "opened:route_outage")
	inv.Routes = append(inv.Routes, healthOutageRoute("second-route", "two"))
	for i := 2; i < 4; i++ {
		req := healthOutageRequest(meterMonday.Add(time.Duration(i)*time.Minute), inv, health.CandidateTargetFailed, "one", "two")
		req.EpochKey = "full-coverage"
		commitHealthOutage(t, s, req)
	}
	assertHealthEvents(t, db, "opened:route_outage", "opened:subscription_outage", "superseded:route_outage")
	meterEqual(t, "route occurrence linked to the open subscription occurrence", meterRows(t, db, `
		SELECT r.state, s.state, s.scope_name, r.occurrence_count
		FROM incidents AS r JOIN incidents AS s ON s.occurrence_id = r.superseded_by_occurrence_id
		WHERE r.incident_key = 'route_outage:route'
	`), fmt.Sprintf("[\"superseded\",\"open\",%q,2]", quotaTestRegistration))
}

func TestV2UnitMeterHealthRefreshFailureCacheAge(t *testing.T) {
	prior, future := meterMonday.Add(-91*time.Second), meterMonday.Add(time.Second)
	for _, tc := range []struct {
		name     string
		hasCache bool
		validAt  *time.Time
		want     string
	}{
		{"never_fetched", false, nil, "[null]"},
		{"cached", true, &prior, "[91]"},
		{"clock_moved_back", true, &future, "[0]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			failed := failedHealthObservation(quotaObservation(1, meterMonday, 0))
			failed.HasValidCache, failed.LastValidAt = tc.hasCache, tc.validAt
			importHealthTestCapture(t, db, meterMonday.Add(time.Hour), quotaCapture(failed))
			meterEqual(t, "refresh failure cache age at the failed attempt", meterRows(t, db,
				`SELECT json_extract(context_json, '$.cache_age_seconds') FROM events WHERE event_type = 'sub_refresh_failed'`), tc.want)
			meterEqual(t, "cache age field is present even without cache", meterRows(t, db,
				`SELECT json_type(context_json, '$.cache_age_seconds') IS NOT NULL FROM events`), "[1]")
		})
	}
}

func importHealthTestCapture(t *testing.T, db *sql.DB, now time.Time, capture CapturedJournal) JournalImportSummary {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	result, err := CommitCapturedJournalWithOptionsTx(ctx, tx, []CapturedJournal{capture}, now, ImportOptions{IncidentSink: SQLIncidentSink{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestV2UnitMeterHealthThresholdContinuationsCountDistinctAttempts(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	now := meterMonday
	warningExpiry, criticalExpiry := now.Add(4*24*time.Hour), now.Add(24*time.Hour)
	warning := quotaObservation(1, now, 850)
	warning.Userinfo.Expire = &warningExpiry
	warningAgain := quotaObservation(2, now.Add(time.Minute), 860)
	warningAgain.Userinfo.Expire = &warningExpiry
	critical := quotaObservation(3, now.Add(2*time.Minute), 960)
	critical.Userinfo.Expire = &criticalExpiry
	criticalAgain := quotaObservation(4, now.Add(3*time.Minute), 970)
	criticalAgain.Userinfo.Expire = &criticalExpiry

	first := quotaCapture(warningAgain)
	first.Entries = []sub.ObservationEntry{warning, warningAgain}
	imported := importHealthTestCapture(t, db, warningAgain.AttemptedAt, first)
	meterEqual(t, "accepted warning attempts", imported.Observations, 2)
	assertHealthEvents(t, db, "opened:quota_warning", "opened:expiry_warning")
	const occurrences = `SELECT occurrence_count, last_seen_at FROM incidents ORDER BY incident_key`
	want := fmt.Sprintf("[%d,%q]", 2, FormatTimestamp(warningAgain.AttemptedAt))
	meterEqual(t, "warning continuations advance both open occurrences", meterRows(t, db, occurrences), want+"\n"+want)

	final := quotaCapture(criticalAgain)
	final.Entries = []sub.ObservationEntry{critical, criticalAgain}
	importHealthTestCapture(t, db, criticalAgain.AttemptedAt, final)
	assertHealthEvents(t, db, "opened:quota_warning", "opened:expiry_warning", "escalated:quota_critical", "escalated:expiry_critical")
	want = fmt.Sprintf("[%d,%q]", 4, FormatTimestamp(criticalAgain.AttemptedAt))
	meterEqual(t, "critical continuations advance both open occurrences", meterRows(t, db, occurrences), want+"\n"+want)
	replayed := importHealthTestCapture(t, db, criticalAgain.AttemptedAt.Add(time.Minute), final)
	meterEqual(t, "replaying an accepted head makes no change", replayed.Changed, false)
	meterEqual(t, "replay leaves occurrence counts and times unchanged", meterRows(t, db, occurrences), want+"\n"+want)
	assertHealthEvents(t, db, "opened:quota_warning", "opened:expiry_warning", "escalated:quota_critical", "escalated:expiry_critical")
}

func TestV2UnitMeterHealthThresholdDowngradesContinueOpenOccurrences(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	stageHealthTestDeliveries(t, db)
	now := meterMonday
	critical := quotaObservation(1, now, 960)
	criticalExpiry := now.Add(24 * time.Hour)
	critical.Userinfo.Expire = &criticalExpiry
	importHealthTestCapture(t, db, now, quotaCapture(critical))
	assertHealthEvents(t, db, "opened:quota_critical", "opened:expiry_critical")
	const openIDs = `SELECT occurrence_id FROM incidents WHERE state = 'open'`
	ids := meterRows(t, db, openIDs)

	later := now.Add(time.Minute)
	warning := quotaObservation(2, later, 960)
	warningExpiry := later.Add(4 * 24 * time.Hour)
	warning.Userinfo.Expire = &warningExpiry
	// A larger plan total lowers utilization without resetting the billing cycle.
	warning.Userinfo.Total = meterBytes(1100)
	captured := quotaCapture(warning)
	importHealthTestCapture(t, db, later, captured)
	const occurrences = `SELECT occurrence_count, last_seen_at FROM incidents WHERE state = 'open'`
	want := fmt.Sprintf(`[2,%q]`, FormatTimestamp(later))
	meterEqual(t, "both downgrades count as continuing observations", meterRows(t, db, occurrences), want+"\n"+want)
	meterEqual(t, "both occurrences remain open", meterRows(t, db, openIDs), ids)
	meterEqual(t, "current thresholds reflect the downgrade", meterRows(t, db, `
		SELECT last_evaluated_quota_state, last_evaluated_expiry_state FROM quota_accumulators`), `["warning","warning"]`)
	meterEqual(t, "expiry high-water mark includes the continuing observation", meterRows(t, db,
		`SELECT opened_expiry_at FROM quota_accumulators`), fmt.Sprintf("[%d]", warningExpiry.Unix()))
	assertHealthEvents(t, db, "opened:quota_critical", "opened:expiry_critical")
	meterEqual(t, "downgrades enqueue no deliveries", meterRows(t, db, "SELECT COUNT(*) FROM channel_deliveries"), "[2]")

	replayed := importHealthTestCapture(t, db, later.Add(time.Minute), captured)
	meterEqual(t, "replayed downgrade makes no change", replayed.Changed, false)
	meterEqual(t, "replay preserves counts and last seen times", meterRows(t, db, occurrences), want+"\n"+want)
	assertHealthEvents(t, db, "opened:quota_critical", "opened:expiry_critical")
	meterEqual(t, "replay enqueues no deliveries", meterRows(t, db, "SELECT COUNT(*) FROM channel_deliveries"), "[2]")
}

func TestV2UnitMeterHealthExpiryRecoveryRequiresProviderRenewal(t *testing.T) {
	for _, schema := range []string{"current", "upgraded", "repaired", "prior_snapshot_fallback"} {
		t.Run(schema, func(t *testing.T) {
			ctx := context.Background()
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			stageHealthTestDeliveries(t, db)
			now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
			expiry := now.Add(4 * 24 * time.Hour)
			first := quotaObservation(1, now, 100)
			first.Userinfo.Expire = &expiry
			importHealthTestCapture(t, db, now, quotaCapture(first))
			shortened := quotaObservation(2, now.Add(time.Minute), 100)
			shorterExpiry := expiry.Add(-24 * time.Hour)
			shortened.Userinfo.Expire = &shorterExpiry
			meterEqual(t, "shortened expiry is accepted", importHealthTestCapture(t, db, shortened.AttemptedAt, quotaCapture(shortened)).Baselines, 1)
			meterEqual(t, "shortened expiry preserves the renewal baseline", meterRows(t, db, `SELECT opened_expiry_at FROM quota_accumulators`),
				fmt.Sprintf("[%d]", expiry.Unix()))
			omitted := quotaObservation(3, now.Add(2*time.Minute), 100)
			meterEqual(t, "snapshot without expiry is accepted", importHealthTestCapture(t, db, omitted.AttemptedAt, quotaCapture(omitted)).Baselines, 1)
			meterEqual(t, "active provider snapshot omits expiry", quotaTestRow(t, db, `
				SELECT qs.provider_expire FROM quota_accumulators AS qa
				JOIN quota_snapshots AS qs ON qs.snapshot_row_id = qa.active_snapshot_row_id
				WHERE qa.registration_id = ?`), "[null]")
			meterEqual(t, "omitted expiry preserves the renewal baseline", meterRows(t, db, `SELECT opened_expiry_at FROM quota_accumulators`),
				fmt.Sprintf("[%d]", expiry.Unix()))
			switch schema {
			case "upgraded":
				quotaExec(t, db, `ALTER TABLE quota_accumulators DROP COLUMN opened_expiry_at`)
			case "repaired":
				quotaExec(t, db, `UPDATE quota_accumulators SET opened_expiry_at = ?`, shorterExpiry.Unix())
			case "prior_snapshot_fallback":
				s = reopenQuotaTestStore(t, s)
				db = s.WriterDB()
				quotaExec(t, db, `UPDATE quota_accumulators SET opened_expiry_at = NULL`)
			}
			if schema == "upgraded" || schema == "repaired" {
				const seq = `SELECT commit_seq FROM snapshot_meta WHERE id = 1`
				var before int64
				if err := db.QueryRow(seq).Scan(&before); err != nil {
					t.Fatal(err)
				}
				s = reopenQuotaTestStore(t, s)
				db = s.WriterDB()
				meterEqual(t, "expiry repair advances commit sequence", meterRows(t, db, seq), fmt.Sprintf("[%d]", before+1))
				s = reopenQuotaTestStore(t, s)
				db = s.WriterDB()
				meterEqual(t, "expiry repair is idempotent", meterRows(t, db, seq), fmt.Sprintf("[%d]", before+1))
			}
			const tracking = `SELECT last_evaluated_expiry_state, opened_expiry_at FROM quota_accumulators`
			const occurrence = `SELECT occurrence_id FROM incidents WHERE incident_key = 'expiry:' || ? AND state = 'open'`
			const deliveries = `SELECT e.transition FROM channel_deliveries AS d JOIN events AS e USING (event_id) ORDER BY e.event_seq`
			id := quotaTestRow(t, db, occurrence)
			if id == "" {
				t.Fatal("missing open expiry occurrence")
			}
			checkOpen := func() {
				t.Helper()
				assertHealthEvents(t, db, "opened:expiry_warning")
				meterEqual(t, "expiry opening is the only delivery", meterRows(t, db, deliveries), `["opened"]`)
				meterEqual(t, "same expiry occurrence remains open", quotaTestRow(t, db, occurrence), id)
				meterEqual(t, "expiry threshold and renewal baseline are preserved", meterRows(t, db, tracking),
					fmt.Sprintf(`["warning",%d]`, expiry.Unix()))
			}
			if schema != "prior_snapshot_fallback" {
				checkOpen()
			}

			back := now.Add(-30 * 24 * time.Hour)
			cfg := (store.Config{}).EffectiveHealth().Refresh
			if changed, err := EvaluateHealthThresholds(ctx, s, cfg, back, nil); err != nil || changed {
				t.Fatalf("backward clock step changed=%v, err=%v", changed, err)
			}
			if schema != "prior_snapshot_fallback" {
				checkOpen()
			}

			same := quotaObservation(4, back, 100)
			same.Userinfo.Expire = &expiry
			meterEqual(t, "same provider expiry is ingested", importHealthTestCapture(t, db, back, quotaCapture(same)).Baselines, 1)
			checkOpen()

			earlier := quotaObservation(5, back.Add(time.Minute), 100)
			earlier.Userinfo.Expire = &shorterExpiry
			importHealthTestCapture(t, db, earlier.AttemptedAt, quotaCapture(earlier))
			checkOpen()

			renewed := quotaObservation(6, back.Add(2*time.Minute), 100)
			renewedExpiry := now.Add(30 * 24 * time.Hour)
			renewed.Userinfo.Expire = &renewedExpiry
			capture := quotaCapture(renewed)
			importHealthTestCapture(t, db, renewed.AttemptedAt, capture)
			importHealthTestCapture(t, db, renewed.AttemptedAt, capture)
			assertHealthEvents(t, db, "opened:expiry_warning", "recovered:expiry_warning")
			meterEqual(t, "renewal enqueues exactly one recovery delivery", meterRows(t, db, deliveries),
				"[\"opened\"]\n[\"recovered\"]")
			meterEqual(t, "renewal closes the expiry incident", quotaTestRow(t, db, occurrence), "")
			meterEqual(t, "renewal clears the expiry marker", meterRows(t, db, tracking), `["ok",null]`)
		})
	}
}

func TestV2UnitMeterOutageBindsCandidateDigestsAcrossReconcileAndHealth(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()
	quotaInstall(t, s.WriterDB(), meterMonday)
	route := healthOutageRoute("primary", "node")
	route.CurrentCandidateDigest = "route-before"
	subscription := healthOutageSubscription("node")
	subscription.CurrentCandidateDigest = "sub-before"
	inv := health.OutageInventory{Routes: []health.OutageRoute{route}, Subscriptions: []health.OutageSubscription{subscription}}
	if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{{RouteName: route.Name, RouteType: route.Type, Status: route.Status}}, meterMonday); err != nil {
		t.Fatal(err)
	}
	round := healthOutageRequest(meterMonday, inv, health.CandidateReachable, "node")
	commitHealthOutage(t, s, round)

	assertStates := func(db *sql.DB, state string, digests [4]string) {
		t.Helper()
		got, err := QueryHealth(ctx, db, HealthQueryOptions{Now: round.CompletedAt})
		if err != nil {
			t.Fatal(err)
		}
		route, subscription := got.Routes[0].NodeAvailability, got.Subscriptions[0].NodeAvailability
		meterEqual(t, "route and subscription availability", [2]string{route.State, subscription.State}, [2]string{state, state})
		meterEqual(t, "probe timestamp is preserved", [2]*time.Time{route.LastProbeAt, subscription.LastProbeAt},
			[2]*time.Time{&round.CompletedAt, &round.CompletedAt})
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		routes, subs, err := LoadOutageStatesTx(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		r, sub := routes["primary"], subs[quotaTestRegistration]
		meterEqual(t, "probe and current membership are loaded from storage",
			[4]string{r.CandidateDigest, r.CurrentCandidateDigest, sub.CandidateDigest, sub.CurrentCandidateDigest}, digests)
	}
	assertStates(s.WriterDB(), "healthy", [4]string{"route-before", "route-before", "sub-before", "sub-before"})
	inv.Routes[0].EligibleCandidates, inv.Routes[0].CurrentCandidateDigest = []string{"replacement"}, "route-after"
	inv.Subscriptions[0].AllNodes, inv.Subscriptions[0].CurrentCandidateDigest = []string{"replacement"}, "sub-after"
	if err := ReconcileOutageInventoryStore(ctx, s, inv, round.CompletedAt.Add(time.Second), nil); err != nil {
		t.Fatal(err)
	}
	want := [4]string{"route-before", "route-after", "sub-before", "sub-after"}
	assertStates(s.WriterDB(), "unknown", want)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	assertStates(r.DB(), "unknown", want)
	wire, err := QueryHealth(ctx, r.DB(), HealthQueryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	if _, exists := object["last_outage_round"]; exists || wire.LastOutageRound == nil ||
		wire.Monitoring.LastOutageRoundAt == nil || wire.Monitoring.LastDirectConnectivity != "ok" {
		t.Fatalf("unexpected health outage metadata: %s", encoded)
	}
	for _, signal := range []health.NodeAvailabilitySignal{wire.Routes[0].NodeAvailability, wire.Subscriptions[0].NodeAvailability} {
		meterEqual(t, "replacement candidates need fresh evidence", signal.Reason, "no_probe_evidence")
	}
}

func TestV2UnitMeterHealthLatestObservationIncludesLocalQuota(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	cut := meterMonday.Add(8 * time.Hour)
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: cut},
		ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
	}}
	conn := meterConn("quota", cut, 0, 0)
	conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
	f.tick(cut, 0, 0, conn)
	quotaInstall(t, s.WriterDB(), cut)

	check := func(db *sql.DB, source string, now, latest time.Time, remaining int64) {
		t.Helper()
		got, err := QueryHealth(ctx, db, HealthQueryOptions{Subscription: quotaTestSubscription, Source: source, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		want := FormatWireTimestamp(latest)
		meterEqual(t, source+" latest health observation", got.LatestObservedAt, &want)
		meterEqual(t, source+" estimated remaining quota", got.Subscriptions[0].PlanQuota.EstimatedRemainingBytes, &remaining)
	}
	checkOffline := func(now, latest time.Time, remaining int64) {
		t.Helper()
		if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: now}); err != nil {
			t.Fatal(err)
		}
		r, _, err := OpenOfflineSnapshot(ctx, paths)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		check(r.DB(), "offline_snapshot", now, latest, remaining)
	}
	check(s.WriterDB(), "live_daemon", cut, cut, 900)
	checkOffline(cut, cut, 900)
	start := cut.Add(time.Second)
	f.tick(start, 0, 0, conn)
	transfer := start.Add(time.Second)
	conn.Upload = 7
	f.tick(transfer, 7, 0, conn)
	check(s.WriterDB(), "live_daemon", transfer, transfer, 893)
	checkOffline(transfer, transfer, 893)
	idle := transfer.Add(time.Second)
	f.tick(idle, 7, 0, conn)
	check(s.WriterDB(), "live_daemon", idle, transfer, 893)
	checkOffline(idle, transfer, 893)

	quotaExec(t, s.WriterDB(), "ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at")
	s.MarkDirty()
	checkOffline(idle, transfer, 893)
}

func TestV2UnitMeterHealthLegacyOfflineFreshness(t *testing.T) {
	testLegacyOfflineQuotaFreshness(t, func(t *testing.T, db *sql.DB, now time.Time) *string {
		result, err := QueryHealth(context.Background(), db, HealthQueryOptions{Now: now, Source: "offline_snapshot"})
		if err != nil {
			t.Fatal(err)
		}
		return result.LatestObservedAt
	})
}

func TestV2UnitMeterOutageRetirementFencesCapturedVerdicts(t *testing.T) {
	for _, authoritative := range []bool{false, true} {
		t.Run(fmt.Sprintf("caller=%t", authoritative), func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("route", "node")},
				Subscriptions: []health.OutageSubscription{healthOutageSubscription("node")}}
			req := healthOutageRequest(meterMonday, inv, health.CandidateTargetFailed, "node")
			req.Config.MinConsecutiveRounds = 1
			if authoritative {
				req.RetiredRegistrations = map[string]bool{quotaTestRegistration: true}
			} else {
				quotaCommit(t, db, meterMonday, CapturedJournal{
					RegistrationID: quotaTestRegistration, SubscriptionName: quotaTestSubscription, Retired: true,
				})
			}
			result := commitHealthOutage(t, s, req)
			meterEqual(t, "retirement fences settlement", result.Round.Outcome, "epoch_changed")
			meterEqual(t, "direct connectivity evidence survives the fence", result.Round.DirectCheckOutcome, "ok")
			meterEqual(t, "no events emitted", result.EventsEmitted, 0)
			meterEqual(t, "no verdicts, incidents, events or deliveries", meterRows(t, db, `
				SELECT (SELECT COUNT(*) FROM outage_state), (SELECT COUNT(*) FROM incidents),
					(SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM channel_deliveries)`), "[0,0,0,0]")
		})
	}
}

func TestV2UnitMeterOutageVerifyBeforeCommitDiscardsStaleVerdicts(t *testing.T) {
	for _, staleAt := range []int{1, 2} {
		t.Run(fmt.Sprintf("stale_on_check_%d", staleAt), func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			stageHealthTestDeliveries(t, db)
			inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("route", "node")}}
			req := healthOutageRequest(meterMonday, inv, health.CandidateTargetFailed, "node")
			req.Config.MinConsecutiveRounds = 1
			calls, deliveriesWritten := 0, 0
			sink := healthTestSink{afterObserve: func(ctx context.Context, tx *sql.Tx, _ IncidentObservation) error {
				return tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM channel_deliveries").Scan(&deliveriesWritten)
			}}
			req.VerifyBeforeCommit = func(context.Context) (bool, error) {
				calls++
				meterEqual(t, "only the second verification follows verdict writes", deliveriesWritten, calls-1)
				return calls == staleAt, nil
			}
			result, err := CommitOutageRound(context.Background(), s, req, sink)
			if err != nil {
				t.Fatal(err)
			}
			meterEqual(t, "verification stops once stale", calls, staleAt)
			meterEqual(t, "stale round emits zero events", result.EventsEmitted, 0)
			meterEqual(t, "only one diagnostic round commits", meterRows(t, db, `
				SELECT execution_status, outcome FROM outage_rounds`), `["epoch_changed","epoch_changed"]`)
			meterEqual(t, "result describes the diagnostic round", result.Round.Outcome, "epoch_changed")
			meterEqual(t, "stale verdicts, incidents, events and deliveries are discarded", meterRows(t, db, `
				SELECT (SELECT COUNT(*) FROM outage_state), (SELECT COUNT(*) FROM incidents),
					(SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM channel_deliveries)`), "[0,0,0,0]")
		})
	}
}

func TestV2UnitMeterOutageRechecksInterruptionAfterWriterWait(t *testing.T) {
	for _, mode := range []string{"interrupted", "completed", "refresh_only"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			seedHealthOutageStreak(t, db, "partial", "degraded", 1)
			stageHealthTestDeliveries(t, db)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			held, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Rollback()
			inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("route", "node")}}
			start := time.Now().UTC().Add(-time.Second)
			req := healthOutageRequest(start, inv, health.CandidateTargetFailed, "node")
			req.CompletedAt = start
			req.Config.MinConsecutiveRounds = 1
			probeCtx := ctx
			var deadline time.Time
			if mode == "interrupted" {
				deadline = time.Now().Add(50 * time.Millisecond)
				var stopProbe context.CancelFunc
				probeCtx, stopProbe = context.WithDeadline(ctx, deadline)
				defer stopProbe()
			}
			checks := 0
			req.RefreshCompletedAt = mode != "completed"
			if mode != "refresh_only" {
				req.CheckInterrupted = func() bool {
					checks++
					return probeCtx.Err() != nil
				}
			}
			type settlement struct {
				result OutageCommitResult
				err    error
			}
			settled := make(chan settlement, 1)
			waitingBefore := db.Stats().WaitCount
			go func() {
				got, err := CommitOutageRound(ctx, s, req, nil)
				settled <- settlement{got, err}
			}()
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for db.Stats().WaitCount == waitingBefore {
				select {
				case <-ticker.C:
				case <-ctx.Done():
					t.Fatal("settlement did not wait for the SQLite writer")
				}
			}
			if mode == "interrupted" {
				<-probeCtx.Done()
				meterEqual(t, "probe deadline expires while the writer is held", probeCtx.Err(), context.DeadlineExceeded)
			}
			releasedAt := time.Now().UTC()
			if err := held.Rollback(); err != nil {
				t.Fatal(err)
			}
			outcome := <-settled
			if outcome.err != nil {
				t.Fatal(outcome.err)
			}
			result := outcome.result
			want := "completed"
			if mode == "interrupted" {
				want = "interrupted"
			}
			meterEqual(t, "one settlement with original direct result", meterRows(t, db, `
				SELECT execution_status, direct_check_outcome, outcome FROM outage_rounds`), fmt.Sprintf(`[%q,"ok",%q]`, want, want))
			meterEqual(t, "interruption checks", checks, boolToInt(mode != "refresh_only"))
			if result.Round.CompletedAt == nil {
				t.Fatal("settled round has no completion timestamp")
			}
			completedAt, err := ParseTimestamp(*result.Round.CompletedAt)
			if err != nil || completedAt.Before(releasedAt) {
				t.Fatalf("completed_at = %v, %v, writer released at %v", completedAt, err, releasedAt)
			}
			meterEqual(t, "stored completion matches the returned completion", meterRows(t, db, `
				SELECT completed_at FROM outage_rounds WHERE round_id = ?`, result.Round.RoundID),
				fmt.Sprintf(`[%q]`, FormatTimestamp(completedAt)))
			if mode == "interrupted" {
				if completedAt.Before(deadline) {
					t.Fatalf("interrupted round completed at %v before deadline %v", completedAt, deadline)
				}
				meterEqual(t, "interrupted round resets a partial streak", result.PartialStreaksReset, int64(1))
				meterEqual(t, "interrupted round emits no alerts", result.EventsEmitted, 0)
				meterEqual(t, "interrupted round adds no verdicts", meterRows(t, db, `
					SELECT scope_name, availability_state, reason, consecutive_fail_rounds FROM outage_state`), `["partial","unknown","interrupted",0]`)
				assertHealthEvents(t, db)
				return
			}
			meterEqual(t, "completed round emits a verdict", result.EventsEmitted, 1)
		})
	}
}

func TestV2UnitMeterOutageCompletionFollowsInterruptionCheck(t *testing.T) {
	s, _ := openTestMeterStore(t)
	req := healthOutageRequest(time.Now().UTC().Add(-time.Second), health.OutageInventory{}, health.CandidateReachable)
	req.RefreshCompletedAt = true
	var deadline time.Time
	req.CheckInterrupted = func() bool {
		// Start the deadline after the writer has been acquired and the check has begun.
		deadline = time.Now().Add(time.Millisecond)
		time.Sleep(time.Until(deadline) + time.Nanosecond)
		return true
	}
	result := commitHealthOutage(t, s, req)
	meterEqual(t, "interruption persists a diagnostic round", result.Round.Outcome, "interrupted")
	if deadline.IsZero() || result.Round.CompletedAt == nil {
		t.Fatalf("missing interruption deadline or completion timestamp: %v, %v", deadline, result.Round.CompletedAt)
	}
	var stored string
	if err := s.WriterDB().QueryRow(`SELECT completed_at FROM outage_rounds WHERE round_id = ?`, result.Round.RoundID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []string{*result.Round.CompletedAt, stored} {
		completedAt, err := ParseTimestamp(stamp)
		if err != nil || completedAt.Before(deadline) {
			t.Errorf("completed_at = %q (%v), want at or after %v", stamp, err, deadline)
		}
	}
}

func TestV2UnitMeterOutageRefreshesPreclassifiedInterruptionCompletion(t *testing.T) {
	s, _ := openTestMeterStore(t)
	deadline := time.Now().UTC()
	req := healthOutageRequest(deadline.Add(-time.Minute), health.OutageInventory{}, health.CandidateReachable)
	req.CompletedAt = deadline.Add(-time.Second)
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "interrupted", "not_run", "interrupted"
	req.RefreshCompletedAt = true
	req.CheckInterrupted = func() bool {
		t.Fatal("a pre-classified interruption must not be rechecked")
		return false
	}
	result := commitHealthOutage(t, s, req)
	meterEqual(t, "round remains interrupted", result.Round.Outcome, "interrupted")
	if result.Round.CompletedAt == nil {
		t.Fatal("missing interruption completion timestamp")
	}
	completedAt, err := ParseTimestamp(*result.Round.CompletedAt)
	if err != nil || completedAt.Before(deadline) {
		t.Fatalf("completed_at = %q (%v), want at or after %v", *result.Round.CompletedAt, err, deadline)
	}
	// commitHealthOutage also checks that the durable row matches the result.
}

func TestV2UnitMeterOutageCommitFence(t *testing.T) {
	fenceErr := errors.New("fixture commit fence failure")
	for _, mode := range []string{"completed", "epoch_changed", "interrupted", "error"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			seedHealthOutageStreak(t, db, "partial", "degraded", 1)
			stageHealthTestDeliveries(t, db)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			inv := health.OutageInventory{Routes: []health.OutageRoute{healthOutageRoute("route", "node")}}
			req := healthOutageRequest(time.Now().UTC().Add(-time.Second), inv, health.CandidateTargetFailed, "node")
			req.Config.MinConsecutiveRounds = 1
			req.RefreshCompletedAt = mode == "epoch_changed" || mode == "interrupted"
			var abortedAt time.Time
			calls, deliveriesWritten := 0, 0
			sink := healthTestSink{afterObserve: func(ctx context.Context, tx *sql.Tx, _ IncidentObservation) error {
				return tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM channel_deliveries`).Scan(&deliveriesWritten)
			}}
			req.CommitFence = func(ctx context.Context, commit func() error) (string, error) {
				calls++
				meterEqual(t, "fence runs after provisional writes", deliveriesWritten, 1)
				switch mode {
				case "error":
					return "", fenceErr
				case "completed":
					if err := commit(); err != nil {
						return "", err
					}
					var persisted int
					err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM channel_deliveries`).Scan(&persisted)
					meterEqual(t, "commit is already durable inside the fence", persisted, 1)
					return "", err
				default:
					abortedAt = time.Now().UTC()
					return mode, nil
				}
			}
			result, err := CommitOutageRound(ctx, s, req, sink)
			meterEqual(t, "fence runs once", calls, 1)
			const roundTuple = `SELECT execution_status, direct_check_outcome, outcome FROM outage_rounds`
			const durableWrites = `SELECT (SELECT COUNT(*) FROM incidents),
				(SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM channel_deliveries),
				(SELECT COUNT(*) FROM route_inventory_snapshot)`
			if mode == "error" {
				if !errors.Is(err, fenceErr) {
					t.Fatalf("settlement error = %v, want %v", err, fenceErr)
				}
				meterEqual(t, "fence error leaves no round", meterRows(t, db, roundTuple), "")
				meterEqual(t, "fence error rolls back alerts and inventory", meterRows(t, db, durableWrites), "[0,0,0,0]")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			meterEqual(t, "fence result is the only stored round", meterRows(t, db, roundTuple), fmt.Sprintf(`[%q,"ok",%q]`, mode, mode))
			meterEqual(t, "returned outcome", result.Round.Outcome, mode)
			if mode == "completed" {
				meterEqual(t, "completed round commits alerts and inventory", meterRows(t, db, durableWrites), "[1,1,1,1]")
				meterEqual(t, "completed round returns one alert", result.EventsEmitted, 1)
				return
			}
			if result.Round.CompletedAt == nil {
				t.Fatal("aborted round has no completion timestamp")
			}
			completedAt, err := ParseTimestamp(*result.Round.CompletedAt)
			if err != nil || completedAt.Before(abortedAt) {
				t.Fatalf("completed_at = %v, %v, fence aborted at %v", completedAt, err, abortedAt)
			}
			meterEqual(t, "durable diagnostic records the refreshed completion time", meterRows(t, db, `
				SELECT completed_at FROM outage_rounds WHERE round_id = ?`, result.Round.RoundID),
				fmt.Sprintf(`[%q]`, FormatTimestamp(completedAt)))
			meterEqual(t, "diagnostic discards alerts and inventory", meterRows(t, db, durableWrites), "[0,0,0,0]")
			meterEqual(t, "diagnostic discards verdicts and resets prior streak", meterRows(t, db, `
				SELECT scope_name, availability_state, reason, consecutive_fail_rounds FROM outage_state`), fmt.Sprintf(`["partial","unknown",%q,0]`, mode))
			meterEqual(t, "diagnostic reports one reset", result.PartialStreaksReset, int64(1))
			meterEqual(t, "diagnostic reports zero events", result.EventsEmitted, 0)
		})
	}
}

func TestV2UnitMeterOutageOverlapSkipPreservesTrigger(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	quotaExec(t, db, `INSERT INTO outage_state (scope_kind, scope_name, availability_state, reason)
		VALUES ('route', 'ready', 'healthy', 'reachable'), ('route', 'missing', 'ineligible', 'listener_missing')`)
	for _, tc := range []struct{ trigger, want string }{{"followup", "followup"}, {"", "scheduled"}} {
		ctx := context.Background()
		round, err := PersistOverlapSkipWithTrigger(ctx, s, tc.trigger, meterMonday, meterMonday, "epoch", nil)
		if err != nil {
			t.Fatal(err)
		}
		persisted, err := ReadOutageRoundByID(ctx, s.WriterDB(), round.RoundID)
		if err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "overlap diagnostic persists the incoming trigger", persisted.TriggerKind, tc.want)
		meterEqual(t, "overlap persists capacity skip", persisted.Outcome, "skipped_capacity")
		meterEqual(t, "overlap uses stored eligibility when no inventory was captured", meterRows(t, db, `
			SELECT scope_name, availability_state, reason FROM outage_state ORDER BY scope_name`),
			"[\"missing\",\"ineligible\",\"listener_missing\"]\n[\"ready\",\"unknown\",\"skipped_capacity\"]")
	}
}

func TestV2UnitMeterOutageSkippedCapacityClearsHealthyAndPreservesOpenOutage(t *testing.T) {
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	route := healthOutageRoute("ready", "ready-node")
	outage := healthOutageRoute("open", "failed-node")
	ineligible := healthOutageRoute("external")
	ineligible.Type, ineligible.Status = "external", "external"
	inv := health.OutageInventory{Routes: []health.OutageRoute{route, outage, ineligible}}
	if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
		{RouteName: route.Name, RouteType: route.Type, Status: route.Status},
		{RouteName: outage.Name, RouteType: outage.Type, Status: outage.Status},
		{RouteName: ineligible.Name, RouteType: ineligible.Type, Status: ineligible.Status},
	}, meterMonday); err != nil {
		t.Fatal(err)
	}
	req := healthOutageRequest(meterMonday, inv, health.CandidateReachable, "ready-node", "failed-node")
	req.Config.MinConsecutiveRounds = 1
	for target := range req.Probes["failed-node"] {
		req.Probes["failed-node"][target] = health.CandidateTargetFailed
	}
	commitHealthOutage(t, s, req)
	const readyEvidence = `SELECT candidate_digest, current_candidate_digest, last_probe_at FROM outage_state WHERE scope_name = 'ready'`
	readyEvidenceBefore := meterRows(t, s.WriterDB(), readyEvidence)
	roundAt := req.CompletedAt
	skipAt := roundAt.Add(time.Minute)
	req.StartedAt, req.CompletedAt = skipAt, skipAt
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	result := commitHealthOutage(t, s, req)
	meterEqual(t, "skip preserves the existing candidate digests and probe time", meterRows(t, s.WriterDB(), readyEvidence), readyEvidenceBefore)
	meterEqual(t, "skip clears eligible zero-streak scope without incrementing streak reset count", result.PartialStreaksReset, int64(0))
	got, err := QueryHealth(ctx, s.WriterDB(), HealthQueryOptions{Now: skipAt})
	if err != nil {
		t.Fatal(err)
	}
	states := make(map[string]health.NodeAvailabilitySignal)
	for _, route := range got.Routes {
		states[route.Name] = route.NodeAvailability
	}
	meterEqual(t, "no probe from the skipped round", states["ready"], health.NodeAvailabilitySignal{
		State: "unknown", Reason: "skipped_capacity", LastProbeAt: &roundAt,
	})
	meterEqual(t, "existing outage remains", states["open"].State, "outage")
	meterEqual(t, "ineligible route remains ineligible", states["external"].State, "ineligible")
	assertHealthEvents(t, s.WriterDB(), "opened:route_outage")
}

func TestV2UnitMeterOutageCapacitySkipPreservesSubscriptionWithoutEligibleRoute(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()
	ready := healthOutageRoute("ready", "ready-node")
	missing := healthOutageRoute("missing", "missing-node")
	missing.Status, missing.Reason = "unavailable", "listener_missing"
	eligibleSub, ineligibleSub := healthOutageSubscription("ready-node"), healthOutageSubscription("missing-node")
	ineligibleSub.Name, ineligibleSub.RegistrationID = "missing-sub", "missing-registration"
	baseline := quotaObservation(1, meterMonday, 100)
	missingBaseline := baseline
	missingBaseline.SubscriptionName, missingBaseline.RegistrationID = ineligibleSub.Name, ineligibleSub.RegistrationID
	quotaCommit(t, s.WriterDB(), meterMonday, quotaCapture(baseline), quotaCapture(missingBaseline))
	inv := health.OutageInventory{
		Routes: []health.OutageRoute{ready, missing}, Subscriptions: []health.OutageSubscription{eligibleSub, ineligibleSub},
	}
	if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
		{RouteName: ready.Name, RouteType: ready.Type, Status: ready.Status},
		{RouteName: missing.Name, RouteType: missing.Type, Status: missing.Status, Reason: missing.Reason},
	}, meterMonday); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileOutageInventoryStore(ctx, s, inv, meterMonday, nil); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "inventory marks the subscription's missing listener ineligible", meterRows(t, s.WriterDB(), `
		SELECT availability_state, reason FROM outage_state WHERE scope_kind = 'subscription' AND scope_name = ?`, ineligibleSub.RegistrationID),
		`["ineligible","no_tested_candidates"]`)

	req := healthOutageRequest(meterMonday.Add(time.Minute), inv, health.CandidateReachable)
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	commitHealthOutage(t, s, req)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: req.CompletedAt}); err != nil {
		t.Fatal(err)
	}
	r, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || state != OfflineStateReady {
		t.Fatalf("open offline snapshot: state=%v err=%v", state, err)
	}
	defer r.Close()
	check := func(db *sql.DB, source string) {
		t.Helper()
		report, err := QueryHealth(ctx, db, HealthQueryOptions{Source: source, Now: req.CompletedAt})
		if err != nil {
			t.Fatal(err)
		}
		states := make(map[string]health.NodeAvailabilitySignal)
		for _, subscription := range report.Subscriptions {
			states[subscription.Name] = subscription.NodeAvailability
		}
		meterEqual(t, source+" subscription states", states, map[string]health.NodeAvailabilitySignal{
			eligibleSub.Name:   {State: "unknown", Reason: "skipped_capacity"},
			ineligibleSub.Name: {State: "ineligible", Reason: "no_tested_candidates"},
		})
	}
	check(s.WriterDB(), "live_daemon")
	check(r.DB(), "offline_snapshot")
}

func TestV2UnitMeterOutageCapacitySkipPersistsListenerLoss(t *testing.T) {
	for _, prior := range []string{"healthy", "open_subscription_outage"} {
		t.Run(prior, func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			db := s.WriterDB()
			missing, ready := healthOutageRoute("missing", "missing-node"), healthOutageRoute("ready", "ready-node")
			missingSub, readySub := healthOutageSubscription("missing-node"), healthOutageSubscription("ready-node")
			missingSub.Name, missingSub.RegistrationID = "missing-sub", "missing-registration"
			const missingRouteDigest, missingSubDigest = "initial-missing-route", "initial-missing-subscription"
			missing.CurrentCandidateDigest, missingSub.CurrentCandidateDigest = missingRouteDigest, missingSubDigest
			ready.CurrentCandidateDigest, readySub.CurrentCandidateDigest = "ready-route", "ready-subscription"
			baseline := quotaObservation(1, meterMonday, 100)
			missingBaseline := baseline
			missingBaseline.SubscriptionName, missingBaseline.RegistrationID = missingSub.Name, missingSub.RegistrationID
			quotaCommit(t, db, meterMonday, quotaCapture(baseline), quotaCapture(missingBaseline))
			inv := health.OutageInventory{
				Routes: []health.OutageRoute{missing, ready}, Subscriptions: []health.OutageSubscription{missingSub, readySub},
			}
			if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
				{RouteName: missing.Name, RouteType: missing.Type, Status: missing.Status},
				{RouteName: ready.Name, RouteType: ready.Type, Status: ready.Status},
			}, meterMonday); err != nil {
				t.Fatal(err)
			}
			req := healthOutageRequest(meterMonday, inv, health.CandidateReachable, "missing-node", "ready-node")
			req.Config.MinConsecutiveRounds = 1
			if prior == "open_subscription_outage" {
				for target := range req.Probes["missing-node"] {
					req.Probes["missing-node"][target] = health.CandidateTargetFailed
				}
			}
			commitHealthOutage(t, s, req)
			const incidentQuery = `SELECT * FROM incidents ORDER BY occurrence_id`
			if prior == "healthy" {
				meterEqual(t, "all scopes were healthy", meterRows(t, db, `SELECT COUNT(*) FROM outage_state WHERE availability_state = 'healthy'`), "[4]")
			} else {
				meterEqual(t, "subscription outage is open", meterRows(t, db, `SELECT event_type, state FROM incidents`), `["subscription_outage","open"]`)
			}
			incidentBefore := meterRows(t, db, incidentQuery)
			probeAt := req.CompletedAt
			missing.Status, missing.Reason = "unavailable", "listener_missing"
			missing.CurrentCandidateDigest = "fixture-route-membership"
			missingSub.CurrentCandidateDigest = "fixture-subscription-membership"
			inv.Routes[0], inv.Subscriptions[0] = missing, missingSub
			req = healthOutageRequest(meterMonday.Add(time.Minute), inv, health.CandidateReachable)
			req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
			commitHealthOutage(t, s, req)
			if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: req.CompletedAt}); err != nil {
				t.Fatal(err)
			}
			r, state, err := OpenOfflineSnapshot(ctx, paths)
			if err != nil || state != OfflineStateReady {
				t.Fatalf("open offline snapshot: state=%v err=%v", state, err)
			}
			defer r.Close()
			for _, target := range []struct {
				source string
				db     *sql.DB
			}{{"live_daemon", db}, {"offline_snapshot", r.DB()}} {
				for _, want := range []struct {
					kind, name, state, reason, digest, currentDigest string
				}{
					{"route", missing.Name, "ineligible", "listener_missing", missingRouteDigest, missing.CurrentCandidateDigest},
					{"subscription", missingSub.RegistrationID, "ineligible", "no_tested_candidates", missingSubDigest, missingSub.CurrentCandidateDigest},
					{"route", ready.Name, "unknown", "skipped_capacity", ready.CurrentCandidateDigest, ready.CurrentCandidateDigest},
					{"subscription", readySub.RegistrationID, "unknown", "skipped_capacity", readySub.CurrentCandidateDigest, readySub.CurrentCandidateDigest},
				} {
					got := meterRows(t, target.db, `
						SELECT availability_state, reason, last_probe_at, candidate_digest, current_candidate_digest,
							consecutive_fail_rounds, epoch_key, first_fail_round_at, last_fail_round_at
						FROM outage_state WHERE scope_kind = ? AND scope_name = ?`, want.kind, want.name)
					meterEqual(t, target.source+" stored "+want.kind+" "+want.name, got,
						fmt.Sprintf(`[%q,%q,%q,%q,%q,0,"",null,null]`, want.state, want.reason, FormatTimestamp(probeAt), want.digest, want.currentDigest))
				}
				meterEqual(t, target.source+" occurrences are unchanged", meterRows(t, target.db, incidentQuery), incidentBefore)
			}
			got, err := QueryHealth(ctx, r.DB(), HealthQueryOptions{Source: "offline_snapshot", Now: req.CompletedAt})
			if err != nil {
				t.Fatal(err)
			}
			routeStates, subStates := map[string]health.NodeAvailabilitySignal{}, map[string]health.NodeAvailabilitySignal{}
			for _, route := range got.Routes {
				routeStates[route.Name] = route.NodeAvailability
			}
			for _, subscription := range got.Subscriptions {
				subStates[subscription.Name] = subscription.NodeAvailability
			}
			unknown := health.NodeAvailabilitySignal{State: "unknown", Reason: "skipped_capacity", LastProbeAt: &probeAt}
			meterEqual(t, "offline route availability", routeStates, map[string]health.NodeAvailabilitySignal{
				missing.Name: {State: "ineligible", Reason: "listener_missing", LastProbeAt: &probeAt}, ready.Name: unknown,
			})
			meterEqual(t, "offline subscription availability", subStates, map[string]health.NodeAvailabilitySignal{
				missingSub.Name: {State: "ineligible", Reason: "no_tested_candidates", LastProbeAt: &probeAt}, readySub.Name: unknown,
			})
		})
	}
}

func TestV2UnitMeterOutageStaleCapacitySkipPreservesListenerLoss(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	db := s.WriterDB()
	quotaInstall(t, db, meterMonday)
	route, subscription := healthOutageRoute("route", "node"), healthOutageSubscription("node")
	route.Reason = "ok"
	capturedAt := meterMonday
	inv := health.OutageInventory{Routes: []health.OutageRoute{route}, Subscriptions: []health.OutageSubscription{subscription}}
	if err := ReconcileOutageInventoryStore(ctx, s, inv, capturedAt, nil); err != nil {
		t.Fatal(err)
	}
	missingAt := capturedAt.Add(time.Minute)
	route.Status, route.Reason = "unavailable", "listener_missing"
	if err := ReconcileOutageInventoryStore(ctx, s, health.OutageInventory{
		Routes: []health.OutageRoute{route}, Subscriptions: inv.Subscriptions,
	}, missingAt, nil); err != nil {
		t.Fatal(err)
	}
	// Settlement runs after the newer listener observation with the old capture.
	req := healthOutageRequest(missingAt.Add(time.Minute), inv, health.CandidateReachable)
	req.InventoryCapturedAt = capturedAt
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	meterEqual(t, "stale skip settles as a capacity skip", commitHealthOutage(t, s, req).Round.Outcome, "skipped_capacity")

	const inventory = `SELECT status, reason, updated_at FROM route_inventory_snapshot WHERE route_name = ?`
	const verdict = `SELECT availability_state, reason FROM outage_state WHERE scope_kind = ? AND scope_name = ?`
	meterEqual(t, "capacity skip preserves newer listener observation", meterRows(t, db, inventory, route.Name),
		fmt.Sprintf(`["unavailable","listener_missing",%q]`, FormatTimestamp(missingAt)))
	meterEqual(t, "route remains ineligible", meterRows(t, db, verdict, "route", route.Name), `["ineligible","listener_missing"]`)
	meterEqual(t, "lost route contributes no eligible subscription nodes", meterRows(t, db, verdict, "subscription", subscription.RegistrationID),
		`["ineligible","no_tested_candidates"]`)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: req.CompletedAt}); err != nil {
		t.Fatal(err)
	}
	r, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || state != OfflineStateReady {
		t.Fatalf("open capacity skip snapshot: state=%v err=%v", state, err)
	}
	defer r.Close()
	report, err := QueryHealth(ctx, r.DB(), HealthQueryOptions{Source: "offline_snapshot", Now: req.CompletedAt})
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "offline route preserves listener loss", report.Routes[0].NodeAvailability,
		health.NodeAvailabilitySignal{State: "ineligible", Reason: "listener_missing"})
	meterEqual(t, "offline subscription has no eligible nodes", report.Subscriptions[0].NodeAvailability,
		health.NodeAvailabilitySignal{State: "ineligible", Reason: "no_tested_candidates"})
}

func TestV2UnitMeterOutageCapacitySkipUsesPerRouteObservation(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	db := s.WriterDB()
	quotaInstall(t, db, meterMonday)
	route, other := healthOutageRoute("route", "node"), healthOutageRoute("other", "other-node")
	route.Status, route.Reason = "unavailable", "listener_missing"
	other.Status, other.Reason = route.Status, route.Reason
	subscription := healthOutageSubscription("node")
	inv := health.OutageInventory{
		Routes: []health.OutageRoute{route, other}, Subscriptions: []health.OutageSubscription{subscription},
	}
	if err := ReconcileOutageInventoryStore(ctx, s, inv, meterMonday, nil); err != nil {
		t.Fatal(err)
	}
	capturedAt := meterMonday.Add(time.Minute)
	liveAt := capturedAt.Add(time.Minute)
	recheckedAt := liveAt.Add(time.Minute)
	inv.Routes[0].Status, inv.Routes[0].Reason = "available", "ok"
	req := healthOutageRequest(capturedAt, inv, health.CandidateReachable)
	live := inv
	live.Routes = slices.Clone(inv.Routes)
	live.Routes[1].Status, live.Routes[1].Reason = "available", "ok"
	// The live read sees both listeners restored. Only the first is rechecked
	// and observed missing again after the live inventory write.
	if err := ReconcileOutageInventoryStore(ctx, s, live, liveAt, nil); err != nil {
		t.Fatal(err)
	}
	req.Inventory.Routes[0] = route
	req.InventoryCapturedAt = capturedAt
	req.RouteCapturedAt = map[string]time.Time{route.Name: recheckedAt, other.Name: {}}
	req.CompletedAt = recheckedAt.Add(time.Second)
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	commitHealthOutage(t, s, req)

	const inventory = `SELECT status, reason, updated_at FROM route_inventory_snapshot WHERE route_name = ?`
	const verdict = `SELECT availability_state, reason FROM outage_state WHERE scope_kind = 'route' AND scope_name = ?`
	meterEqual(t, "listener recheck wins over the intervening live observation", meterRows(t, db, inventory, route.Name),
		fmt.Sprintf(`["unavailable","listener_missing",%q]`, FormatTimestamp(recheckedAt)))
	meterEqual(t, "listener loss leaves the route ineligible in the verdict", meterRows(t, db, verdict, route.Name),
		`["ineligible","listener_missing"]`)
	meterEqual(t, "a zero route timestamp falls back to the earlier inventory capture", meterRows(t, db, inventory, other.Name),
		fmt.Sprintf(`["available","ok",%q]`, FormatTimestamp(liveAt)))
	meterEqual(t, "the newer live observation keeps the other route eligible", meterRows(t, db, verdict, other.Name),
		`["unknown","skipped_capacity"]`)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: req.CompletedAt}); err != nil {
		t.Fatal(err)
	}
	r, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || state != OfflineStateReady {
		t.Fatalf("open capacity skip snapshot: state=%v err=%v", state, err)
	}
	defer r.Close()
	report, err := QueryHealth(ctx, r.DB(), HealthQueryOptions{Route: route.Name, Source: "offline_snapshot", Now: req.CompletedAt})
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "offline view immediately exposes listener loss", report.Routes[0].NodeAvailability,
		health.NodeAvailabilitySignal{State: "ineligible", Reason: "listener_missing"})
}

func TestV2UnitMeterOutageStaleLiveReconcilePreservesCapacitySkipListenerLoss(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	route, subscription := healthOutageRoute("route", "node"), healthOutageSubscription("node")
	route.Reason = "ok"
	capturedAt := meterMonday
	live := health.OutageInventory{Routes: []health.OutageRoute{route}, Subscriptions: []health.OutageSubscription{subscription}}
	route.Status, route.Reason = "unavailable", "listener_missing"
	skipInventory := health.OutageInventory{Routes: []health.OutageRoute{route}, Subscriptions: live.Subscriptions}
	missingAt := capturedAt.Add(time.Minute)
	req := healthOutageRequest(missingAt, skipInventory, health.CandidateReachable)
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	commitHealthOutage(t, s, req)

	now := missingAt.Add(time.Minute)
	if err := ReconcileOutageInventoryStoreAt(ctx, s, live, capturedAt, now, nil); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "stale reconciliation preserves the capacity skip's inventory", meterRows(t, db, `
		SELECT status, reason, updated_at FROM route_inventory_snapshot WHERE route_name = ?`, route.Name),
		fmt.Sprintf(`["unavailable","listener_missing",%q]`, FormatTimestamp(missingAt)))
	const verdict = `SELECT availability_state, reason FROM outage_state WHERE scope_kind = ? AND scope_name = ?`
	meterEqual(t, "stale reconciliation preserves route ineligibility", meterRows(t, db, verdict, "route", route.Name),
		`["ineligible","listener_missing"]`)
	meterEqual(t, "stale reconciliation preserves subscription ineligibility", meterRows(t, db, verdict, "subscription", subscription.RegistrationID),
		`["ineligible","no_tested_candidates"]`)
	meterEqual(t, "reconciliation preserves the caller's captured inventory", live.Routes[0].Status, "available")
}

func TestV2UnitMeterOutageFirstCapacitySkipTracksInventory(t *testing.T) {
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	quotaInstall(t, s.WriterDB(), meterMonday)
	route, subscription := healthOutageRoute("route", "node"), healthOutageSubscription("node")
	route.CurrentCandidateDigest, subscription.CurrentCandidateDigest = "initial-route", "initial-subscription"
	inv := health.OutageInventory{Routes: []health.OutageRoute{route}, Subscriptions: []health.OutageSubscription{subscription}}
	if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
		{RouteName: route.Name, RouteType: route.Type, Status: route.Status},
	}, meterMonday); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "first round has no prior verdicts", meterRows(t, s.WriterDB(), `SELECT COUNT(*) FROM outage_state`), "[0]")
	req := healthOutageRequest(meterMonday, inv, health.CandidateReachable, "node")
	req.TriggerKind = "manual"
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	commitHealthOutage(t, s, req)
	meterEqual(t, "first skip records current membership without probe evidence", meterRows(t, s.WriterDB(), `
		SELECT scope_kind, candidate_digest, current_candidate_digest, last_probe_at FROM outage_state ORDER BY scope_kind`),
		"[\"route\",\"\",\"initial-route\",null]\n[\"subscription\",\"\",\"initial-subscription\",null]")

	checkReconciled := func(now time.Time, reason string) {
		t.Helper()
		if err := ReconcileOutageInventoryStore(ctx, s, inv, now, nil); err != nil {
			t.Fatal(err)
		}
		got, err := QueryHealth(ctx, s.WriterDB(), HealthQueryOptions{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		want := health.NodeAvailabilitySignal{State: "unknown", Reason: reason}
		meterEqual(t, "first route skip after reconciliation", got.Routes[0].NodeAvailability, want)
		meterEqual(t, "first subscription skip after reconciliation", got.Subscriptions[0].NodeAvailability, want)
	}
	checkReconciled(req.CompletedAt.Add(time.Second), "skipped_capacity")
	inv.Routes[0].EligibleCandidates, inv.Routes[0].CurrentCandidateDigest = []string{"replacement"}, "replacement-route"
	inv.Subscriptions[0].AllNodes, inv.Subscriptions[0].CurrentCandidateDigest = []string{"replacement"}, "replacement-subscription"
	checkReconciled(req.CompletedAt.Add(2*time.Second), "no_probe_evidence")
}

func TestV2UnitMeterOutageFirstCapacitySkipRestoresEligibility(t *testing.T) {
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	db := s.WriterDB()
	quotaInstall(t, db, meterMonday)
	route, subscription := healthOutageRoute("route", "node"), healthOutageSubscription("node")
	route.CurrentCandidateDigest, subscription.CurrentCandidateDigest = "route-membership", "subscription-membership"
	route.Status, route.Reason = "unavailable", "listener_missing"
	subscription.IneligibleReason = "unpublished"
	inv := health.OutageInventory{Routes: []health.OutageRoute{route}, Subscriptions: []health.OutageSubscription{subscription}}
	if err := ReconcileOutageInventoryStore(ctx, s, inv, meterMonday, nil); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "missing listener leaves the unprobed route ineligible", meterRows(t, db, `
		SELECT availability_state, reason, current_candidate_digest, last_probe_at FROM outage_state WHERE scope_kind = 'route'`),
		`["ineligible","listener_missing","route-membership",null]`)

	inv.Routes[0].Status, inv.Routes[0].Reason = "available", "ok"
	inv.Subscriptions[0].IneligibleReason = ""
	inv.Subscriptions[0].CurrentCandidateDigest = "restored-subscription-membership"
	skipAt := meterMonday.Add(time.Minute)
	if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
		{RouteName: route.Name, RouteType: route.Type, Status: "available"},
	}, skipAt); err != nil {
		t.Fatal(err)
	}
	req := healthOutageRequest(skipAt, inv, health.CandidateReachable, "node")
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	commitHealthOutage(t, s, req)
	meterEqual(t, "skip stores the captured subscription digest without a probe", meterRows(t, db, `
		SELECT current_candidate_digest, last_probe_at FROM outage_state WHERE scope_kind = 'subscription'`),
		`["restored-subscription-membership",null]`)
	now := req.CompletedAt.Add(time.Second)
	if err := ReconcileOutageInventoryStore(ctx, s, inv, now, nil); err != nil {
		t.Fatal(err)
	}
	report, err := QueryHealth(ctx, db, HealthQueryOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	want := health.NodeAvailabilitySignal{State: "unknown", Reason: "skipped_capacity"}
	meterEqual(t, "restored listener reports capacity skip without probe evidence", report.Routes[0].NodeAvailability, want)
	meterEqual(t, "restored subscription reports capacity skip without probe evidence", report.Subscriptions[0].NodeAvailability, want)
}

func TestV2UnitMeterOutageRoundPublishesRestoredListener(t *testing.T) {
	for _, outcome := range []string{"completed", "skipped_capacity"} {
		t.Run(outcome, func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			route := healthOutageRoute("route", "node")
			if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
				{RouteName: route.Name, RouteType: route.Type, Status: "unavailable", Reason: "listener_missing"},
			}, meterMonday); err != nil {
				t.Fatal(err)
			}
			route.Reason = "ok"
			inv := health.OutageInventory{Routes: []health.OutageRoute{route}}
			req := healthOutageRequest(meterMonday.Add(time.Minute), inv, health.CandidateReachable, "node")
			want := health.NodeAvailabilitySignal{State: "healthy", Reason: "ok", LastProbeAt: &req.CompletedAt}
			wantInventoryAt := req.CompletedAt
			if outcome == "skipped_capacity" {
				req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = outcome, "not_run", outcome
				want = health.NodeAvailabilitySignal{State: "unknown", Reason: "skipped_capacity"}
				wantInventoryAt = req.StartedAt
			}
			commitHealthOutage(t, s, req)
			if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: req.CompletedAt}); err != nil {
				t.Fatal(err)
			}
			r, state, err := OpenOfflineSnapshot(ctx, paths)
			if err != nil || state != OfflineStateReady {
				t.Fatalf("open settled outage snapshot: state=%v err=%v", state, err)
			}
			defer r.Close()
			meterEqual(t, "settled round persists its route inventory", meterRows(t, r.DB(), `
				SELECT route_type, status, reason, updated_at FROM route_inventory_snapshot WHERE route_name = ?`, route.Name),
				fmt.Sprintf(`["pinned","available","ok",%q]`, FormatTimestamp(wantInventoryAt)))
			report, err := QueryHealth(ctx, r.DB(), HealthQueryOptions{Route: route.Name, Now: req.CompletedAt})
			if err != nil {
				t.Fatal(err)
			}
			availability := report.Routes[0].NodeAvailability
			meterEqual(t, "offline route state", availability.State, want.State)
			meterEqual(t, "offline route reason", availability.Reason, want.Reason)
			meterEqual(t, "offline route probe time", availability.LastProbeAt, want.LastProbeAt)
		})
	}
}

func TestV2UnitMeterOutageOpenSubscriptionRegainsEligibility(t *testing.T) {
	for _, restore := range []string{"skipped_capacity", "reconcile"} {
		t.Run(restore, func(t *testing.T) {
			for _, coverage := range []struct {
				name                                            string
				partialProbe, partialRestore, upgradeIneligible bool
			}{
				{name: "full_probe_full_restore"},
				{name: "full_probe_partial_restore", partialRestore: true},
				{name: "partial_probe_partial_restore", partialProbe: true, partialRestore: true},
				{name: "partial_probe_full_restore", partialProbe: true},
				{name: "partial_probe_upgrade_while_ineligible_full_restore", partialProbe: true, upgradeIneligible: true},
			} {
				t.Run(coverage.name, func(t *testing.T) {
					testOutageOpenSubscriptionRestore(t, restore, coverage.partialProbe, coverage.partialRestore, coverage.upgradeIneligible)
				})
			}
		})
	}
}

func testOutageOpenSubscriptionRestore(t *testing.T, restore string, partialProbe, partialRestore, upgradeIneligible bool) {
	t.Helper()
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	db := s.WriterDB()
	quotaInstall(t, db, meterMonday)
	stageHealthTestDeliveries(t, db)
	subscription := healthOutageSubscription("n1")
	subscription.AllNodes = []string{"n1", "n2"}
	subscription.CurrentCandidateDigest = "stable-subscription-membership"
	inv := health.OutageInventory{
		Routes:        []health.OutageRoute{healthOutageRoute("route-1", "n1"), healthOutageRoute("route-2", "n2")},
		Subscriptions: []health.OutageSubscription{subscription},
	}
	req := healthOutageRequest(meterMonday, inv, health.CandidateTargetFailed, "n1", "n2")
	req.Config.MinConsecutiveRounds = 1
	commitHealthOutage(t, s, req)
	const open = `SELECT occurrence_id FROM incidents WHERE event_type = 'subscription_outage' AND state = 'open'`
	id := meterRows(t, db, open)
	if id == "" {
		t.Fatal("missing open subscription outage")
	}
	probedState, probedReason := "outage", "all_candidates_failed"
	if partialProbe {
		inv.Routes[1].Status, inv.Routes[1].Reason = "unavailable", "listener_missing"
		req = healthOutageRequest(req.CompletedAt.Add(time.Minute), inv, health.CandidateTargetFailed, "n1")
		commitHealthOutage(t, s, req)
		probedState, probedReason = "indeterminate", "partial_coverage"
	}
	probeAt := req.CompletedAt
	const probe = `SELECT last_probed_state, last_probed_reason, last_probe_at FROM outage_state WHERE scope_kind = 'subscription'`
	wantProbe := fmt.Sprintf(`[%q,%q,%q]`, probedState, probedReason, FormatTimestamp(probeAt))
	meterEqual(t, "completed probe stores availability evidence", meterRows(t, db, probe), wantProbe)
	if partialProbe && !partialRestore && !upgradeIneligible {
		quotaExec(t, db, `ALTER TABLE outage_state DROP COLUMN last_probed_state`)
		quotaExec(t, db, `ALTER TABLE outage_state DROP COLUMN last_probed_reason`)
		s = reopenQuotaTestStore(t, s)
		db = s.WriterDB()
		meterEqual(t, "upgrade backfills evidence of the partial probe", meterRows(t, db, probe), wantProbe)
	}

	for i := range inv.Routes {
		inv.Routes[i].Status, inv.Routes[i].Reason = "unavailable", "listener_missing"
	}
	if err := ReconcileOutageInventoryStore(ctx, s, inv, probeAt.Add(time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	const eligibility = `SELECT availability_state, reason, current_candidate_digest, last_probe_at
				FROM outage_state WHERE scope_kind = 'subscription'`
	meterEqual(t, "listener loss makes the open subscription ineligible", meterRows(t, db, eligibility),
		fmt.Sprintf(`["ineligible","no_tested_candidates",%q,%q]`, subscription.CurrentCandidateDigest, FormatTimestamp(probeAt)))
	meterEqual(t, "listener loss preserves the last probe evidence", meterRows(t, db, probe), wantProbe)
	if upgradeIneligible {
		quotaExec(t, db, `ALTER TABLE outage_state DROP COLUMN last_probed_state`)
		quotaExec(t, db, `ALTER TABLE outage_state DROP COLUMN last_probed_reason`)
		s = reopenQuotaTestStore(t, s)
		db = s.WriterDB()
		wantProbe = fmt.Sprintf(`["","",%q]`, FormatTimestamp(probeAt))
		meterEqual(t, "upgrade preserves probe time for ineligible rows with unknown coverage", meterRows(t, db, probe), wantProbe)
	}

	inv.Routes[0].Status, inv.Routes[0].Reason = "available", "ok"
	if !partialRestore {
		inv.Routes[1].Status, inv.Routes[1].Reason = "available", "ok"
	}
	now := probeAt.Add(2 * time.Minute)
	if restore == "skipped_capacity" {
		req.StartedAt, req.CompletedAt = now, now
		req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = restore, "not_run", restore
		meterEqual(t, "capacity skip emits no transitions", commitHealthOutage(t, s, req).EventsEmitted, 0)
	} else if err := ReconcileOutageInventoryStore(ctx, s, inv, now, nil); err != nil {
		t.Fatal(err)
	}
	wantState, wantReason := "outage", "all_candidates_failed"
	if partialProbe || partialRestore {
		wantState, wantReason = "indeterminate", "partial_coverage"
	}
	check := func(db *sql.DB, source string) {
		t.Helper()
		meterEqual(t, source+" restores the subscription verdict in SQLite", meterRows(t, db, eligibility),
			fmt.Sprintf(`[%q,%q,%q,%q]`, wantState, wantReason, subscription.CurrentCandidateDigest, FormatTimestamp(probeAt)))
		meterEqual(t, source+" preserves the probe verdict in SQLite", meterRows(t, db, probe), wantProbe)
		meterEqual(t, source+" preserves the open outage occurrence", meterRows(t, db, open), id)
		report, err := QueryHealth(ctx, db, HealthQueryOptions{Subscription: subscription.Name, Now: now, Source: source})
		if err != nil {
			t.Fatal(err)
		}
		availability := report.Subscriptions[0].NodeAvailability
		meterEqual(t, source+" subscription state", availability.State, wantState)
		meterEqual(t, source+" subscription reason", availability.Reason, wantReason)
		meterEqual(t, source+" preserves the subscription's original probe time", availability.LastProbeAt, &probeAt)
		assertHealthEvents(t, db, "opened:subscription_outage")
		meterEqual(t, source+" retains only the opening delivery", meterRows(t, db, `SELECT COUNT(*) FROM channel_deliveries`), "[1]")
	}
	check(db, "live_daemon")
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	r, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || state != OfflineStateReady {
		t.Fatalf("open restored outage snapshot: state=%v err=%v", state, err)
	}
	defer r.Close()
	check(r.DB(), "offline_snapshot")
	if err := ReconcileOutageInventoryStore(ctx, s, inv, now.Add(time.Second), nil); err != nil {
		t.Fatal(err)
	}
	check(db, "live_daemon")
}

func TestV2UnitMeterOutageSkippedCapacityClearsSubscriptionExplainedRoute(t *testing.T) {
	for _, streak := range []int{0, 1} {
		t.Run(fmt.Sprintf("streak_%d", streak), func(t *testing.T) {
			testOutageSkippedCapacityClearsSubscriptionExplainedRoute(t, streak)
		})
	}
}

func testOutageSkippedCapacityClearsSubscriptionExplainedRoute(t *testing.T, streak int) {
	t.Helper()
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	route := healthOutageRoute("route", "node")
	inv := health.OutageInventory{
		Routes: []health.OutageRoute{route}, Subscriptions: []health.OutageSubscription{healthOutageSubscription("node")},
	}
	if err := SyncRouteInventorySnapshot(ctx, s, []RouteInventoryEntry{
		{RouteName: route.Name, RouteType: route.Type, Status: route.Status},
	}, meterMonday); err != nil {
		t.Fatal(err)
	}
	req := healthOutageRequest(meterMonday, inv, health.CandidateTargetFailed, "node")
	req.Config.MinConsecutiveRounds = 1
	commitHealthOutage(t, s, req)
	roundAt := req.CompletedAt
	db := s.WriterDB()
	meterEqual(t, "route is down due to its subscription", meterRows(t, db, `
		SELECT availability_state, reason FROM outage_state WHERE scope_kind = 'route'`), `["outage","subscription_outage"]`)
	const openIncidents = `SELECT event_type, state, occurrence_id FROM incidents WHERE state = 'open'`
	open := meterRows(t, db, openIncidents)
	assertHealthEvents(t, db, "opened:subscription_outage")

	if streak > 0 {
		quotaExec(t, db, `UPDATE outage_state SET consecutive_fail_rounds = ? WHERE scope_kind = 'route'`, streak)
	}
	skipAt := roundAt.Add(time.Minute)
	req.StartedAt, req.CompletedAt = skipAt, skipAt
	req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome = "skipped_capacity", "not_run", "skipped_capacity"
	result := commitHealthOutage(t, s, req)
	meterEqual(t, "a route without its own open incident resets any partial streak", result.PartialStreaksReset, int64(streak))
	report, err := QueryHealth(ctx, db, HealthQueryOptions{Route: route.Name, Now: skipAt})
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "route reports a capacity skip while preserving its probe time", report.Routes[0].NodeAvailability,
		health.NodeAvailabilitySignal{State: "unknown", Reason: "skipped_capacity", LastProbeAt: &roundAt})
	meterEqual(t, "parent subscription occurrence stays open", meterRows(t, db, openIncidents), open)
	assertHealthEvents(t, db, "opened:subscription_outage")
}

func TestV2UnitMeterOutageRuleRoutedContextAndSummary(t *testing.T) {
	s, _ := openTestMeterStore(t)
	rule, pinned := healthOutageRoute("rule", "rule-node"), healthOutageRoute("pinned", "pinned-node")
	rule.Type = "rule-routed"
	inv := health.OutageInventory{Routes: []health.OutageRoute{rule, pinned}}
	req := healthOutageRequest(meterMonday, inv, health.CandidateTargetFailed, "rule-node", "pinned-node")
	req.Config.MinConsecutiveRounds = 1
	result := commitHealthOutage(t, s, req)
	meterEqual(t, "both route outages open", result.EventsEmitted, 2)
	for _, route := range inv.Routes {
		var summary, routeType string
		if err := s.WriterDB().QueryRow(`
			SELECT summary, json_extract(context_json, '$.route_type') FROM events WHERE scope_name = ?
		`, route.Name).Scan(&summary, &routeType); err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "durable route type", routeType, route.Type)
		meterEqual(t, "direct-traffic wording applies to rule-routed scopes",
			strings.Contains(summary, "proxied candidates failed") && strings.Contains(summary, "Direct traffic may still operate"),
			route.Type == "rule-routed")
	}
}
