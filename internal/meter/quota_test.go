package meter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"golang.org/x/sys/unix"
)

const (
	quotaTestRegistration = "0123456789abcdef0123456789abcdef"
	quotaTestSubscription = "test-quota"
)

func quotaObservation(seq uint64, fetched time.Time, upload int64) sub.ObservationEntry {
	return sub.ObservationEntry{
		SchemaVersion:  store.SchemaVersion,
		RegistrationID: quotaTestRegistration, SubscriptionName: quotaTestSubscription,
		AttemptSeq: seq, PrevCommittedSeq: seq - 1,
		AttemptedAt: fetched, FetchedAt: &fetched, Status: "ok",
		HasValidCache: true, LastValidAt: &fetched, NodeCount: int(seq),
		LastValidSHA256: strings.Repeat("a", 64), SourceType: "file",
		Userinfo: &sub.SubscriptionUserinfo{Upload: upload, Total: meterBytes(1000)},
	}
}

func quotaCapture(obs sub.ObservationEntry) CapturedJournal {
	return CapturedJournal{
		RegistrationID: obs.RegistrationID, SubscriptionName: obs.SubscriptionName,
		HeadSeq: obs.AttemptSeq, Entries: []sub.ObservationEntry{obs},
		SourceType: obs.SourceType, SharedMultiDevice: obs.SharedMultiDevice,
	}
}

func quotaCommit(t *testing.T, db *sql.DB, now time.Time, captures ...CapturedJournal) JournalImportSummary {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	result, err := CommitCapturedJournalTx(ctx, tx, captures, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return result
}

func quotaInstall(t *testing.T, db *sql.DB, cut time.Time) {
	t.Helper()
	result := quotaCommit(t, db, cut, quotaCapture(quotaObservation(1, cut, 100)))
	meterEqual(t, "install one provider baseline", result.Baselines, 1)
}

func quotaExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func quotaTestRow(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	return meterRows(t, db, query, quotaTestRegistration)
}

func quotaAssertLocal(t *testing.T, db *sql.DB, up, down int64, incomplete bool) {
	t.Helper()
	got := quotaTestRow(t, db, `
		SELECT local_proxied_upload, local_proxied_download, incomplete_coverage
		FROM quota_accumulators WHERE registration_id = ?`)
	meterEqual(t, "local upload, download and incomplete coverage", got,
		fmt.Sprintf("[%d,%d,%d]", up, down, boolToInt(incomplete)))
}

func quotaTestQuery(t *testing.T, db *sql.DB, now time.Time, source string) QuotaResponse {
	t.Helper()
	result, err := QueryQuota(context.Background(), db, QuotaQueryOptions{
		Subscription: quotaTestSubscription, Now: now, Source: source,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Subscriptions) != 1 {
		t.Fatalf("want one quota registration, got %+v", result.Subscriptions)
	}
	meterEqual(t, "query returns the expected registration", result.Subscriptions[0].RegistrationID, quotaTestRegistration)
	return result
}

func quotaInBothOrders(t *testing.T, run func(t *testing.T, baselineFirst bool)) {
	t.Helper()
	t.Run("tick_before_baseline", func(t *testing.T) { run(t, false) })
	t.Run("tick_after_baseline", func(t *testing.T) { run(t, true) })
}

func TestV2UnitMeterQuotaSamplingSkew(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	db := f.store.WriterDB()
	conn := meterConn("quota", start, 0, 0)
	conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
	f.tick(start, 0, 0, conn)
	quotaInstall(t, db, start)
	f.tick(start.Add(time.Second), 0, 0, conn)

	// The connection counter leads the global counter by one read. Once
	// they converge, only the fresh, provable delta belongs to the quota.
	conn.Download = 8192
	f.tick(start.Add(2*time.Second), 0, 0, conn)
	conn.Download = 32880
	f.tick(start.Add(3*time.Second), 0, conn.Download, conn)
	f.tick(start.Add(4*time.Second), 0, conn.Download, conn)
	quotaAssertLocal(t, db, 0, 24688, true)
	meterEqual(t, "quota and unattributed bytes conserve the global total", f.rows(`
		SELECT SUM(proxied_download), SUM(core_unattributed_download),
		       SUM(proxied_download + core_unattributed_download) FROM meter_ticks`), "[24688,8192,32880]")
}

func TestV2UnitMeterQuotaBaselineCutOrder(t *testing.T) {
	for _, tc := range []struct {
		name              string
		start, end        time.Duration
		otherRegistration bool
		coreUnattributed  bool
		wantUp, wantDown  int64
		incomplete        bool
	}{
		{name: "strictly_before", start: -2 * time.Second, end: -time.Second},
		{name: "equal_endpoints", incomplete: true},
		{name: "ends_at_cut", start: -time.Second, incomplete: true},
		{name: "starts_at_cut", end: time.Second, incomplete: true},
		{name: "straddles_cut", start: -time.Second, end: time.Second, incomplete: true},
		{name: "straddles_whole_second", start: -100 * time.Millisecond, end: 100 * time.Millisecond, incomplete: true},
		{name: "after_cut_in_same_second", start: 100 * time.Millisecond, end: 200 * time.Millisecond, wantUp: 7, wantDown: 11},
		{name: "other_registration_without_residual", start: time.Second, end: 2 * time.Second, otherRegistration: true},
		{name: "other_registration_with_residual_at_cut", start: -time.Second, otherRegistration: true, coreUnattributed: true, incomplete: true},
		{name: "other_registration_with_residual_after_cut", start: time.Second, end: 2 * time.Second, otherRegistration: true, coreUnattributed: true, incomplete: true},
		{name: "other_registration_with_residual_before_cut", start: -2 * time.Second, end: -time.Second, otherRegistration: true, coreUnattributed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			quotaInBothOrders(t, func(t *testing.T, baselineFirst bool) {
				cut := meterMonday
				initial := cut.Add(-3 * time.Second)
				start, end := cut.Add(tc.start), cut.Add(tc.end)
				f := newMeterFixture(t, initial)
				db := f.store.WriterDB()
				conn := meterConn("quota", initial, 0, 0)
				conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
				if tc.otherRegistration {
					conn.RegistrationID, conn.SubscriptionName = "other-registration", "other-sub"
				}
				f.tick(initial, 0, 0, conn)
				f.tick(start, 0, 0, conn)
				if baselineFirst {
					quotaInstall(t, db, cut)
					quotaAssertLocal(t, db, 0, 0, false)
				}

				conn.Upload, conn.Download = 7, 11
				coreUp, coreDown := conn.Upload, conn.Download
				if tc.coreUnattributed {
					coreUp, coreDown = coreUp+2, coreDown+3
				}
				f.tick(end, coreUp, coreDown, conn)
				meterEqual(t, "persisted interval and uniquely attributed bytes", f.rows(`
					SELECT started_at, observed_at, registration_id, proxied_upload, proxied_download
					FROM meter_ticks WHERE proxied_upload > 0`),
					fmt.Sprintf("[%q,%q,%q,7,11]", FormatTimestamp(start), FormatTimestamp(end), conn.RegistrationID))
				if tc.coreUnattributed {
					meterEqual(t, "residual is core-level traffic", f.rows(`
						SELECT registration_id, core_unattributed_upload, core_unattributed_download
						FROM meter_ticks WHERE core_unattributed_upload > 0`), `["",2,3]`)
				}
				if !baselineFirst {
					quotaInstall(t, db, cut)
				}
				quotaAssertLocal(t, db, tc.wantUp, tc.wantDown, tc.incomplete)
			})
		})
	}
}

func TestV2UnitMeterQuotaCrossMidnightOpenGap(t *testing.T) {
	quotaInBothOrders(t, func(t *testing.T, baselineFirst bool) {
		// Use the T014 frozen-downtime upload sequence. Holding download steady
		// after resumption isolates the open upload gap as Tuesday's only taint.
		mon := meterMonday
		cut := mon.AddDate(0, 0, 1).Add(time.Hour)
		rebound := mon.AddDate(0, 0, 2).Add(time.Hour)
		f := newMeterFixture(t, mon)
		db := f.store.WriterDB()
		f.tick(mon, 0, 0)
		last := mon.Add(10 * time.Hour)
		f.tick(last, 100, 0)
		f.rec = NewReconciler(f.store)
		resume := last.Add(time.Hour)
		f.tick(resume, 40, 50)
		regression := f.gap("counter_regressed")
		meterEqual(t, "Monday leaves the upload gap open", f.directionState("upload"),
			fmt.Sprintf("[40,100,0,%d]", regression.GapID))
		if baselineFirst {
			quotaInstall(t, db, cut)
			quotaAssertLocal(t, db, 0, 0, false)
		}

		f.tick(cut, 80, 50)
		meterEqual(t, "Tuesday extends the gap referenced by open_upload_gap_id through the exact cut", f.rows(`
			SELECT g.gap_id, g.start_at, g.end_at, g.reason
			FROM metering_segments AS s
			JOIN telemetry_gaps AS g ON g.gap_id = s.open_upload_gap_id`),
			fmt.Sprintf(`[%d,%q,%q,"counter_regressed"]`, regression.GapID, FormatTimestamp(resume), FormatTimestamp(cut)))
		meterEqual(t, "Tuesday has no residual bytes or sampling ambiguity", f.rows(`
			SELECT proxied_upload, proxied_download, core_unattributed_upload,
				core_unattributed_download, sampling_ambiguous
			FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(cut)), "[0,0,0,0,0]")
		if !baselineFirst {
			quotaInstall(t, db, cut)
		}
		quotaAssertLocal(t, db, 0, 0, true)

		f.tick(rebound, 110, 50)
		meterEqual(t, "Wednesday rebound closes the original upload gap", f.directionState("upload"), "[110,110,1,null]")
		meterEqual(t, "the same gap extends to Wednesday", f.gap("counter_regressed").EndAt, FormatTimestamp(rebound))
		quotaAssertLocal(t, db, 0, 0, true)
	})
}

func TestV2UnitMeterQuotaFirstObservation(t *testing.T) {
	quotaInBothOrders(t, func(t *testing.T, baselineFirst bool) {
		cut := meterMonday
		first := cut.Add(time.Second)
		f := newMeterFixture(t, first)
		db := f.store.WriterDB()
		conn := meterConn("quota", first, 0, 0)
		conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
		if baselineFirst {
			meterEqual(t, "metering has never started", f.rows("SELECT metering_started_at FROM snapshot_meta"), "[null]")
			quotaInstall(t, db, cut)
			quotaAssertLocal(t, db, 0, 0, true)
		}

		f.tick(first, 0, 0, conn)
		meterEqual(t, "first metering observation strictly postdates the cut",
			f.rows("SELECT metering_started_at FROM snapshot_meta"), fmt.Sprintf("[%q]", FormatTimestamp(first)))
		conn.Upload, conn.Download = 3, 5
		f.tick(first.Add(time.Second), 3, 5, conn)
		if !baselineFirst {
			quotaInstall(t, db, cut)
		}
		quotaAssertLocal(t, db, 3, 5, true)
	})
}

func TestV2UnitMeterQuotaLateBaselineAfterDetailPrune(t *testing.T) {
	quotaInBothOrders(t, func(t *testing.T, baselineFirst bool) {
		cut := meterMonday
		initial, floor := cut.Add(-time.Second), cut.Add(time.Second)
		f := newMeterFixture(t, initial)
		db := f.store.WriterDB()
		conn := meterConn("quota", initial, 0, 0)
		conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
		f.tick(initial, 0, 0, conn)
		f.tick(cut, 0, 0, conn)
		conn.Upload, conn.Download = 7, 11
		f.tick(cut.Add(500*time.Millisecond), 7, 11, conn)
		f.tick(floor, 7, 11, conn)
		cfg := f.input.MeteringCfg
		if err := PruneRetention(context.Background(), f.store, cfg, floor.AddDate(0, 0, cfg.RetentionHourlyDays), nil); err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "floor moved beyond the cut and removed the original attributed tick", f.rows(`
			SELECT metering_started_at, detail_coverage_floor,
				(SELECT COUNT(*) FROM meter_ticks WHERE proxied_upload > 0)
			FROM snapshot_meta`), fmt.Sprintf("[%q,%q,0]", FormatTimestamp(initial), FormatTimestamp(floor)))
		if baselineFirst {
			quotaInstall(t, db, cut)
			quotaAssertLocal(t, db, 0, 0, true)
		}

		conn.Upload, conn.Download = 9, 14
		f.tick(floor.Add(time.Second), 9, 14, conn)
		if !baselineFirst {
			quotaInstall(t, db, cut)
		}
		quotaAssertLocal(t, db, 2, 3, true)
	})
}

func TestV2UnitMeterQuotaUnknownProvenance(t *testing.T) {
	quotaInBothOrders(t, func(t *testing.T, baselineFirst bool) {
		cut := meterMonday
		f := newMeterFixture(t, cut)
		db := f.store.WriterDB()
		f.tick(cut, 0, 0)
		if baselineFirst {
			quotaInstall(t, db, cut)
			quotaAssertLocal(t, db, 0, 0, false)
		}

		after := cut.Add(time.Second)
		quotaExec(t, db, `
			INSERT INTO publication_provenance (tx_id, generation, snapshot_id, provenance_id,
				published_at, provenance_known, subscriptions_json, routes_json)
			VALUES ('legacy', 1, 'snapshot', '', ?, 0, '[]', '[]')`, FormatTimestamp(after))
		in := f.sample(after, 0, 0)
		in.ProvenanceKnown, in.PubSeqBefore, in.PubSeqAfter = false, 1, 1
		f.commit(in)
		meterEqual(t, "unknown provenance is persisted", f.rows("SELECT provenance_known FROM publication_provenance"), "[0]")
		meterEqual(t, "no traffic, ambiguity or gaps can account for the taint", f.rows(`
			SELECT SUM(core_unattributed_upload), SUM(core_unattributed_download), SUM(sampling_ambiguous),
				(SELECT COUNT(*) FROM telemetry_gaps) FROM meter_ticks`), "[0,0,0,0]")
		knownAt := after.Add(time.Second)
		quotaExec(t, db, `
			INSERT INTO publication_provenance (tx_id, generation, snapshot_id, provenance_id,
				published_at, provenance_known, subscriptions_json, routes_json)
			VALUES ('known', 2, 'new-snapshot', 'known-provenance', ?, 1, '[]', '[]')`, FormatTimestamp(knownAt))
		in = f.sample(knownAt, 0, 0)
		in.PubSeqBefore, in.PubSeqAfter = 2, 2
		f.commit(in)
		meterEqual(t, "provenance restored before a late baseline", f.rows(`
			SELECT provenance_known FROM publication_provenance ORDER BY publication_seq DESC LIMIT 1`), "[1]")
		meterEqual(t, "zero-byte unknown tick is retained", f.rows(`
			SELECT observed_at FROM meter_ticks WHERE provenance_unknown = 1`), fmt.Sprintf("[%q]", FormatTimestamp(after)))
		if !baselineFirst {
			quotaInstall(t, db, cut)
		}
		quotaAssertLocal(t, db, 0, 0, true)
		item := quotaTestQuery(t, db, knownAt, "live_daemon")
		want := FormatWireTimestamp(after)
		meterEqual(t, "quota last contributing observation", item.LatestObservedAt, &want)
		// A new baseline whose cut is past the unknown tick starts clean.
		quotaCommit(t, db, knownAt, quotaCapture(quotaObservation(2, knownAt, 100)))
		quotaAssertLocal(t, db, 0, 0, false)
	})
}

func TestV2UnitMeterQuotaBackwardClockStep(t *testing.T) {
	quotaInBothOrders(t, func(t *testing.T, baselineFirst bool) {
		cut := meterMonday
		before, after := cut.Add(-time.Second), cut.Add(time.Second)
		f := newMeterFixture(t, before)
		db := f.store.WriterDB()
		f.tick(before, 0, 0)
		f.tick(after, 0, 0)
		if baselineFirst {
			quotaInstall(t, db, cut)
			quotaAssertLocal(t, db, 0, 0, false)
		}

		f.tick(before, 0, 0)
		meterEqual(t, "backward clock step spans the cut despite an earlier observation time", f.rows(`
			SELECT reason, start_at, end_at FROM telemetry_gaps`),
			fmt.Sprintf(`["clock_step",%q,%q]`, FormatTimestamp(before), FormatTimestamp(after)))
		if !baselineFirst {
			quotaInstall(t, db, cut)
		}
		quotaAssertLocal(t, db, 0, 0, true)
	})
}

func TestV2UnitMeterQuotaBillingCycle(t *testing.T) {
	cut := meterMonday
	f := newMeterFixture(t, cut)
	db := f.store.WriterDB()
	f.tick(cut, 0, 0)
	expiry := cut.AddDate(0, 1, 0)
	earlierExpiry := expiry.Add(-24 * time.Hour)
	for i, tc := range []struct {
		name        string
		offset      time.Duration
		upload      int64
		expiry      time.Time
		attempt     int64
		cycle       int64
		activeUsage int64
		reset       int
	}{
		{"initial", 0, 100, expiry, 1, 1, 100, 0},
		{"counter_drop", time.Second, 10, expiry, 2, 2, 10, 1},
		{"counter_growth", 2 * time.Second, 120, expiry, 3, 2, 120, 0},
		{"backward_clock", -time.Second, 121, expiry, 4, 2, 121, 0},
		{"expiry_change", 3 * time.Second, 122, earlierExpiry, 5, 2, 122, 0},
		{"failed_refresh", 4 * time.Second, 1, earlierExpiry, 5, 2, 122, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := cut.Add(tc.offset)
			if tc.name == "backward_clock" {
				f.tick(cut.Add(2*time.Second), 0, 0)
				f.tick(at, 0, 0)
				meterEqual(t, "real wall-clock step recorded", f.rows("SELECT reason FROM telemetry_gaps"), `["clock_step"]`)
			}
			obs := quotaObservation(uint64(i+1), at, tc.upload)
			obs.Userinfo.Expire = &tc.expiry
			if tc.name == "failed_refresh" {
				obs.Status = "refresh_failed"
				obs.FetchedAt, obs.LastValidAt = nil, &cut
			}
			summary := quotaCommit(t, db, at, quotaCapture(obs))
			meterEqual(t, "failed refresh consumes the attempt but installs no baseline",
				[2]int{summary.Observations, summary.Baselines}, [2]int{1, boolToInt(tc.name != "failed_refresh")})
			meterEqual(t, "active provider baseline, cycle, reset and expiry", quotaTestRow(t, db, `
				SELECT q.attempt_seq, a.billing_cycle_id, q.billing_cycle_id, q.inferred_cycle_reset, q.provider_upload, q.provider_expire
				FROM quota_accumulators AS a JOIN quota_snapshots AS q ON q.snapshot_row_id = a.active_snapshot_row_id
				WHERE a.registration_id = ?`), fmt.Sprintf("[%d,%d,%d,%d,%d,%q]", tc.attempt, tc.cycle, tc.cycle,
				tc.reset, tc.activeUsage, FormatTimestamp(tc.expiry)))
		})
	}
	meterEqual(t, "failed refresh updates health and the cursor without replacing the baseline", quotaTestRow(t, db, `
		SELECT c.last_ingested_seq, h.last_status, (SELECT COUNT(*) FROM quota_snapshots)
		FROM quota_ingest_cursors AS c JOIN subscription_health_state AS h USING (registration_id)
		WHERE c.registration_id = ?`), `[6,"refresh_failed",5]`)
}

func TestV2UnitMeterQuotaEqualSumStaysInBillingCycle(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	first := quotaObservation(1, meterMonday, 80)
	first.Userinfo.Download = 20
	second := quotaObservation(2, meterMonday.Add(time.Second), 70)
	second.Userinfo.Download = 30
	quotaCommit(t, db, *second.FetchedAt, quotaCapture(first), quotaCapture(second))

	item := quotaTestQuery(t, db, *second.FetchedAt, "live_daemon").Subscriptions[0]
	meterEqual(t, "latest provider upload", item.ProviderUploadBytes, meterBytes(70))
	meterEqual(t, "latest provider download", item.ProviderDownloadBytes, meterBytes(30))
	meterEqual(t, "provider usage is unchanged", item.ProviderUsedBytes, meterBytes(100))
	meterEqual(t, "billing cycle is unchanged", item.BillingCycleID, int64(1))
	meterEqual(t, "no reset is inferred", item.InferredCycleReset, false)
}

func TestV2UnitMeterQuotaEstimateAboveMaxInt64(t *testing.T) {
	cut := meterMonday
	start, now := cut.Add(time.Second), cut.Add(2*time.Second)
	f := newMeterFixture(t, cut)
	db := f.store.WriterDB()
	obs := quotaObservation(1, cut, math.MaxInt64)
	obs.Userinfo.Total = meterBytes(math.MaxInt64)
	quotaCommit(t, db, cut, quotaCapture(obs))

	conn := meterConn("quota", start, 0, 0)
	conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
	f.tick(start, 0, 0, conn)
	conn.Upload++
	f.tick(now, 1, 0, conn)

	item := quotaTestQuery(t, db, now, "live_daemon").Subscriptions[0]
	wantUsed, wantPct := uint64(9223372036854775808), 100.0
	meterEqual(t, "the tick contributes one byte", item.RawLocalDeltaBytes, int64(1))
	meterEqual(t, "unsigned estimate retains the full byte count", item.EstimatedUsedBytes, &wantUsed)
	meterEqual(t, "displayed percentage uses the unsigned estimate", item.EstimatedUsedPct, &wantPct)
	meterEqual(t, "quota is exhausted", item.QuotaStatus, "exhausted")
	meterEqual(t, "remaining bytes are zero", item.EstimatedRemainingBytes, meterBytes(0))

	report, err := QueryHealth(context.Background(), db, HealthQueryOptions{
		Subscription: quotaTestSubscription, Now: now, Source: "live_daemon",
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := report.Subscriptions[0].PlanQuota
	meterEqual(t, "health agrees on quota status", string(plan.State), item.QuotaStatus)
	meterEqual(t, "health agrees on remaining bytes", plan.EstimatedRemainingBytes, item.EstimatedRemainingBytes)
}

func TestV2UnitMeterQuotaLifetimeWithoutBaseline(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	db := f.store.WriterDB()
	quotaCommit(t, db, start, CapturedJournal{
		RegistrationID: quotaTestRegistration, SubscriptionName: quotaTestSubscription, SourceType: "file",
	})
	conn := meterConn("quota", start, 0, 0)
	conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
	f.tick(start, 0, 0, conn)
	conn.Upload, conn.Download = 17, 19
	f.tick(start.Add(time.Second), 17, 19, conn)
	conn.Upload, conn.Download = 23, 31
	f.tick(start.Add(2*time.Second), 23, 31, conn)
	meterEqual(t, "no baseline has been installed", quotaTestRow(t, db, `
		SELECT active_snapshot_row_id FROM quota_accumulators WHERE registration_id = ?`), "[null]")
	item := quotaTestQuery(t, db, start.Add(2*time.Second), "live_daemon").Subscriptions[0]
	meterEqual(t, "raw local counters accumulate for the registration's lifetime",
		[3]int64{item.RawLocalUploadBytes, item.RawLocalDownloadBytes, item.RawLocalDeltaBytes}, [3]int64{23, 31, 54})
	meterEqual(t, "lifetime bytes do not fabricate provider quota or estimates", item, QuotaSubscription{
		Name: quotaTestSubscription, RegistrationID: quotaTestRegistration,
		QuotaStatus: "unknown", ExpiryStatus: "unknown", RawLocalUploadBytes: 23,
		RawLocalDownloadBytes: 31, RawLocalDeltaBytes: 54, LocalDeltaIsLowerBound: true, MultiplierUnmodeled: true,
	})
}

func TestV2UnitMeterQuotaSnapshotStaleParity(t *testing.T) {
	for _, tc := range []struct {
		name          string
		enabled       bool
		override      int
		wantInterval  int
		threshold     time.Duration
		refreshFailed bool
	}{
		{"default_interval", true, 0, 3600, 7200 * time.Second, false},
		{"short_interval_minimum", true, 600, 600, 7200 * time.Second, false},
		{"long_interval", true, 7200, 7200, 14400 * time.Second, false},
		{"disabled_refresh", false, 7200, 7200, 86400 * time.Second, false},
		{"failed_refresh", true, 7200, 7200, 14400 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			db := s.WriterDB()
			cut := meterMonday
			refresh := &store.HealthRefreshConfig{Enabled: &tc.enabled}
			if tc.override != 0 {
				refresh.IntervalSec = &tc.override
			}
			cfg := store.Config{Health: &store.HealthConfig{Refresh: refresh}}
			if err := s.SyncMonitoringConfig(ctx, cfg, cut); err != nil {
				t.Fatal(err)
			}
			quotaInstall(t, db, cut)
			published := cut.Add(time.Second)
			if tc.refreshFailed {
				failed := quotaObservation(2, published, 0)
				failed.Status, failed.FetchedAt, failed.Userinfo = "refresh_failed", nil, nil
				failed.LastValidAt = &cut
				quotaCommit(t, db, published, quotaCapture(failed))
			}
			if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: published}); err != nil {
				t.Fatal(err)
			}
			offline, state, err := OpenOfflineSnapshot(ctx, paths)
			if err != nil || state != OfflineStateReady || offline == nil {
				t.Fatalf("open offline snapshot: state %v, err %v", state, err)
			}
			defer offline.Close()
			meterEqual(t, "offline publication preserves refresh schedule and interval", meterRows(t, offline.DB(), `
				SELECT scheduled_refresh_enabled, refresh_interval_sec FROM monitoring_config_snapshot`),
				fmt.Sprintf("[%d,%d]", boolToInt(tc.enabled), tc.wantInterval))

			for _, check := range []struct {
				name  string
				age   time.Duration
				stale bool
			}{
				{"new", time.Second, tc.refreshFailed},
				{"at_threshold", tc.threshold, tc.refreshFailed},
				{"above_threshold", tc.threshold + time.Nanosecond, true},
			} {
				t.Run(check.name, func(t *testing.T) {
					now := cut.Add(check.age)
					live := quotaTestQuery(t, db, now, "live_daemon")
					image := quotaTestQuery(t, offline.DB(), now, "offline_snapshot")
					meterEqual(t, "same committed snapshot", image.CommitSeq, live.CommitSeq)
					meterEqual(t, "quota projection agrees across both sources", image.Subscriptions, live.Subscriptions)
					item := live.Subscriptions[0]
					meterEqual(t, "strict snapshot staleness threshold", item.SnapshotStale, check.stale)
					meterEqual(t, "baseline age in whole seconds", item.SnapshotAgeSeconds, meterBytes(int64(check.age/time.Second)))
				})
			}
		})
	}
}

func TestV2UnitMeterQuotaTimestampProjectionParity(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	fetched := meterMonday
	expires := fetched.Add(time.Minute)
	obs := quotaObservation(1, fetched, 100)
	obs.Userinfo.Expire = &expires
	quotaCommit(t, db, fetched, quotaCapture(obs))
	cfg := (store.Config{}).EffectiveHealth().Refresh
	for _, tc := range []struct {
		name          string
		now           time.Time
		age, expireIn int64
	}{
		{"fractional_past_expiry", expires.Add(3*time.Second + time.Nanosecond), 63, -3},
		{"backward_clock", fetched.Add(-time.Nanosecond), 0, 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := quotaTestQuery(t, db, tc.now, "live_daemon").Subscriptions[0]
			plan := health.ProjectPlanQuota(health.PlanQuotaInput{
				SnapshotFetchedAt: &fetched, ProviderExpireAt: &expires,
			}, tc.now, cfg)
			meterEqual(t, "snapshot age matches health", item.SnapshotAgeSeconds, plan.SnapshotAgeSeconds)
			meterEqual(t, "expiry countdown matches health", item.ExpireInSeconds, plan.ExpireInSeconds)
			meterEqual(t, "snapshot age is nonnegative and in whole seconds", item.SnapshotAgeSeconds, meterBytes(tc.age))
			meterEqual(t, "expiry countdown truncates toward zero", item.ExpireInSeconds, meterBytes(tc.expireIn))
		})
	}
}

func TestV2UnitMeterQuotaRejectsStaleCapturedHead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		retired bool
	}{
		{"active", false},
		{"retired", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			at := meterMonday
			initial := quotaCapture(quotaObservation(3, at, 30))
			initial.Entries = append([]sub.ObservationEntry{
				quotaObservation(1, at.Add(-2*time.Second), 10),
				quotaObservation(2, at.Add(-time.Second), 20),
			}, initial.Entries...)
			quotaCommit(t, db, at, initial)

			// Model two captured copies in separate transactions, before any pruning.
			stale := quotaCapture(quotaObservation(4, at.Add(time.Second), 40))
			stale.Entries[0].SharedMultiDevice = new(bool)
			stale.SharedMultiDevice = stale.Entries[0].SharedMultiDevice
			newest := quotaCapture(quotaObservation(5, at.Add(2*time.Second), 0))
			newest.Retired = tc.retired
			newest.Entries[0].Status = "refresh_failed"
			newest.Entries[0].UserinfoError = "missing"
			newest.Entries[0].LastError = "newest attempt failed"
			newest.Entries[0].LastValidAt = stale.Entries[0].FetchedAt
			newest.Entries[0].FetchedAt, newest.Entries[0].Userinfo = nil, nil
			newest.Entries = append(append([]sub.ObservationEntry(nil), stale.Entries...), newest.Entries...)
			committed := quotaCommit(t, db, at.Add(2*time.Second), newest)
			meterEqual(t, "both retained observations commit before applying stale capture",
				[2]int{committed.Observations, committed.Baselines}, [2]int{2, 1})
			meterEqual(t, "cursor and liveness describe committed head 5", quotaTestRow(t, db, `
				SELECT c.last_ingested_seq, c.retired, h.active, h.last_status, h.last_error
				FROM quota_ingest_cursors AS c JOIN subscription_health_state AS h USING (registration_id)
				WHERE c.registration_id = ?`),
				fmt.Sprintf(`[5,%d,%d,"refresh_failed","newest attempt failed"]`, boolToInt(tc.retired), boolToInt(!tc.retired)))

			before := quotaJournalDBState(t, db)
			applied := quotaCommit(t, db, at.Add(3*time.Second), stale)
			meterEqual(t, "stale head acknowledges only the existing monotonic cursor", applied, JournalImportSummary{
				cursors: map[string]journalCursor{quotaTestRegistration: {seq: 5, retired: tc.retired}},
			})
			meterEqual(t, "stale capture changes no cursor, health, quota, retirement or commit metadata", quotaJournalDBState(t, db), before)
		})
	}
}

func TestV2UnitMeterQuotaThresholdsAndExpiry(t *testing.T) {
	const total = int64(9_000_000_000_000_000_000)
	const warning = int64(7_200_000_000_000_000_000)
	const critical = int64(8_550_000_000_000_000_000)
	for _, tc := range []struct {
		name      string
		used      int64
		total     int64
		display   float64
		status    string
		countdown int64
	}{
		{"display_rounds_79_99999999999999_to_80", warning - 900, total, 80, "ok", 0},
		{"one_byte_below_warning", warning - 1, total, 80, "ok", 0},
		{"exactly_80", warning, total, 80, "warning", 0},
		{"one_byte_below_critical", critical - 1, total, 95, "warning", 0},
		{"exactly_95", critical, total, 95, "critical", 0},
		{"zero_total_and_past_expiry", 0, 0, 0, "exhausted", -3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			db := s.WriterDB()
			now := meterMonday
			expires := now.Add(time.Duration(tc.countdown) * time.Second)
			obs := quotaObservation(1, now.Add(-time.Minute), tc.used)
			obs.Userinfo.Total, obs.Userinfo.Expire = &tc.total, &expires
			quotaCommit(t, db, now, quotaCapture(obs))
			item := quotaTestQuery(t, db, now, "live_daemon").Subscriptions[0]
			meterEqual(t, "quota threshold evaluated on exact byte counts", item.QuotaStatus, tc.status)
			meterEqual(t, "expiry equality is expired", item.ExpiryStatus, "expired")
			meterEqual(t, "signed expiry countdown", item.ExpireInSeconds, meterBytes(tc.countdown))
			if tc.total > 0 {
				meterEqual(t, "displayed percentage rounds separately from quota status", item.EstimatedUsedPct, &tc.display)
				return
			}
			raw, err := json.Marshal(item)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]json.RawMessage
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			meterEqual(t, "percentage is explicitly null on the wire", string(wire["estimated_used_pct"]), "null")
			meterEqual(t, "remaining bytes are zero", item.EstimatedRemainingBytes, meterBytes(0))
		})
	}
}

func quotaJournalDBState(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	state := make(map[string]string)
	for _, table := range []string{
		"quota_ingest_cursors", "subscription_health_state", "quota_snapshots", "quota_accumulators", "snapshot_meta",
	} {
		state[table] = meterRows(t, db, "SELECT * FROM "+table)
	}
	return state
}

func quotaJournalDir(registration string) string {
	return "subscriptions/observations/" + registration
}

func quotaJournalFile(registration string, seq uint64) string {
	return fmt.Sprintf("%s/%d.json", quotaJournalDir(registration), seq)
}

func quotaStageJournal(t *testing.T, paths store.Paths, initialize bool, entries ...sub.ObservationEntry) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lock, err := paths.LockConfigContext(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	config := lock.Root()
	cache, err := store.OpenRoot(paths.CacheDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()

	latest := entries[len(entries)-1]
	registration, name := latest.RegistrationID, latest.SubscriptionName
	if initialize {
		dir, err := config.MkdirAll("subscriptions")
		if err != nil {
			t.Fatal(err)
		}
		dir.Close()
		dir, err = cache.MkdirAll(quotaJournalDir(registration))
		if err != nil {
			t.Fatal(err)
		}
		dir.Close()
		declaration := fmt.Sprintf("schema_version: %s\nname: %s\nsource_type: file\nsource_path: %q\nregistration_id: %s\n",
			store.SchemaVersion, name, filepath.Join(paths.ConfigDir, "fixture.yaml"), registration)
		if err := config.WriteFileAtomic("subscriptions/"+name+".yaml", []byte(declaration), store.PrivateFileMode); err != nil {
			t.Fatal(err)
		}
		if err := cache.WriteJSONAtomic(quotaJournalDir(registration)+"/head.json", sub.JournalHead{
			SchemaVersion: store.SchemaVersion, RegistrationID: registration, SubscriptionName: name,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, obs := range entries {
		if err := cache.WriteJSONAtomic(quotaJournalFile(registration, obs.AttemptSeq), obs); err != nil {
			t.Fatal(err)
		}
	}
	if err := cache.WriteJSONAtomic("subscriptions/"+name+".meta.json", sub.SubscriptionCacheMeta{
		Name: name, RegistrationID: registration, HeadSeq: &latest.AttemptSeq,
		HasValidCache: latest.HasValidCache, LastValidAt: latest.LastValidAt, LastValidSHA256: latest.LastValidSHA256,
		NodeCount: latest.NodeCount, LastAttemptAt: &latest.AttemptedAt, LastStatus: latest.Status, Userinfo: latest.Userinfo,
	}); err != nil {
		t.Fatal(err)
	}
}

func quotaAssertJournalFile(t *testing.T, cache *store.Root, registration string, seq uint64, present bool) {
	t.Helper()
	var obs sub.ObservationEntry
	err := cache.ReadJSON(quotaJournalFile(registration, seq), &obs)
	if present {
		if err != nil || obs.AttemptSeq != seq || obs.RegistrationID != registration {
			t.Fatalf("journal entry %d missing or invalid: %+v, %v", seq, obs, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("journal entry %d should be pruned, got %v", seq, err)
	}
}

func quotaAssertJournalHead(t *testing.T, cache *store.Root, want uint64) {
	t.Helper()
	var head sub.JournalHead
	if err := cache.ReadJSON(quotaJournalDir(quotaTestRegistration)+"/head.json", &head); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "reconciled journal head", head.HeadSeq, want)
}

func TestV2UnitMeterQuotaImporterPhaseOrder(t *testing.T) {
	s, paths := openTestMeterStore(t)
	at := meterMonday
	quotaStageJournal(t, paths, true, quotaObservation(1, at, 100))
	cache, err := store.OpenRoot(paths.CacheDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	lockProbe, err := os.Open(filepath.Join(paths.ConfigDir, ".config.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lockProbe.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	importer := NewJournalImporter(s)
	var phases []string
	importer.phaseHook = func(phase string) {
		t.Helper()
		phases = append(phases, phase)
		select {
		case s.journalImportSem <- struct{}{}:
			<-s.journalImportSem
			t.Fatalf("%s: import semaphore must cover every phase", phase)
		default:
		}

		switch phase {
		case "config_locked_capture", "sub_dirs_synced", "captured", "config_locked_prune", "pruned":
			// A separate shared claim is refused only by an exclusive flock.
			err := unix.Flock(int(lockProbe.Fd()), unix.LOCK_SH|unix.LOCK_NB)
			if err == nil {
				_ = unix.Flock(int(lockProbe.Fd()), unix.LOCK_UN)
			}
			if !errors.Is(err, unix.EWOULDBLOCK) {
				t.Fatalf("%s: shared flock probe got %v, want EWOULDBLOCK", phase, err)
			}
		default:
			if err := unix.Flock(int(lockProbe.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatalf("%s: exclusive flock probe: %v", phase, err)
			}
			if err := unix.Flock(int(lockProbe.Fd()), unix.LOCK_UN); err != nil {
				t.Fatal(err)
			}
		}

		// A separate SQLite reader sees the cursor only after writer commit.
		switch phase {
		case "sub_dirs_synced":
			quotaAssertJournalHead(t, cache, 0)
		case "captured":
			quotaAssertJournalHead(t, cache, 1)
		case "config_unlocked_capture":
			meterEqual(t, "SQLite remains untouched at capture unlock", meterRows(t, s.backupReaderDB,
				"SELECT last_ingested_seq FROM quota_ingest_cursors"), "")
			// A newer refresh commits while the importer is between config locks.
			quotaStageJournal(t, paths, false, quotaObservation(2, at.Add(time.Second), 200))
		case "sqlite_committed", "config_locked_prune":
			meterEqual(t, "writer commit is visible before the prune lock", meterRows(t, s.backupReaderDB,
				"SELECT last_ingested_seq FROM quota_ingest_cursors"), "[1]")
			quotaAssertJournalHead(t, cache, 1)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 1, true)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 2, true)
		case "pruned", "config_unlocked_prune":
			quotaAssertJournalHead(t, cache, 2)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 1, false)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 2, true)
		}
	}

	summary, err := importer.ImportPendingJournals(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "import semaphore, exclusive capture and parent sync, unlocked SQLite commit, exclusive revalidation and prune",
		phases, []string{
			"import_locked", "config_locked_capture", "sub_dirs_synced", "captured", "config_unlocked_capture",
			"sqlite_committed", "config_locked_prune", "pruned", "config_unlocked_prune",
		})
	meterEqual(t, "only the captured entry has been committed",
		[2]int{summary.Observations, summary.Baselines}, [2]int{1, 1})
	select {
	case s.journalImportSem <- struct{}{}:
		<-s.journalImportSem
	default:
		t.Fatal("import semaphore still held after final config unlock")
	}
}

func TestV2UnitMeterQuotaImporterWaitRespectsDeadline(t *testing.T) {
	s, paths := openTestMeterStore(t)
	quotaStageJournal(t, paths, true, quotaObservation(1, meterMonday, 100))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	importer := NewJournalImporter(s)
	captured, resume := make(chan struct{}), make(chan struct{})
	importer.phaseHook = func(phase string) {
		if phase != "config_unlocked_capture" {
			return
		}
		select {
		case <-captured:
			return
		default:
			close(captured)
		}
		select {
		case <-resume:
		case <-ctx.Done():
		}
	}
	firstDone := make(chan error, 1)
	go func() {
		_, err := importer.ImportPendingJournals(ctx, paths)
		firstDone <- err
	}()
	defer func() {
		close(resume)
		if err := <-firstDone; err != nil {
			t.Errorf("first import failed: %v", err)
		}
	}()
	select {
	case <-captured:
	case <-ctx.Done():
		t.Fatal("first import did not reach capture unlock")
	}

	waitCtx, cancelWait := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancelWait()
	summary, err := importer.ImportPendingJournals(waitCtx, paths)
	if err != context.DeadlineExceeded || ctx.Err() != nil {
		t.Fatalf("second import must exit with its own deadline while the first is paused, got %v", err)
	}
	meterEqual(t, "canceled wait has no import results", summary, JournalImportSummary{})
}

func TestV2UnitMeterQuotaJournalDeclarationChangeAtIngestedHead(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	db := s.WriterDB()
	at := meterMonday
	importer := NewJournalImporter(s)
	quotaStageJournal(t, paths, true, quotaObservation(1, at, 100))
	if _, err := importer.ImportPendingJournals(ctx, paths); err != nil {
		t.Fatal(err)
	}
	item := quotaTestQuery(t, db, at, "live_daemon").Subscriptions[0]
	meterEqual(t, "unset sharing defaults to a lower bound", item.LocalDeltaIsLowerBound, true)
	const refreshFields = `
		SELECT last_status, last_attempt_at, last_valid_at, last_valid_sha256, has_valid_cache, node_count,
			last_error, userinfo_error
		FROM subscription_health_state WHERE registration_id = ?`
	before := quotaTestRow(t, db, refreshFields)

	func() {
		lock, err := paths.LockConfigContext(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		name := "subscriptions/" + quotaTestSubscription + ".yaml"
		data, err := lock.Root().ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, "shared_multi_device: false\n"...)
		if err := lock.Root().WriteFileAtomic(name, data, store.PrivateFileMode); err != nil {
			t.Fatal(err)
		}
	}()

	summary, err := importer.ImportPendingJournals(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "declaration update advances the SQLite commit", summary.Changed, true)
	meterEqual(t, "declaration update retains cursor head 1", summary.cursors[quotaTestRegistration], journalCursor{seq: 1})
	meterEqual(t, "no observations or baselines are installed", [2]int{summary.Observations, summary.Baselines}, [2]int{})
	meterEqual(t, "refresh observation fields are preserved", quotaTestRow(t, db, refreshFields), before)
	item = quotaTestQuery(t, db, at, "live_daemon").Subscriptions[0]
	meterEqual(t, "sharing is now explicitly false", item.SharedMultiDevice, new(bool))
	meterEqual(t, "the estimate is no longer marked as a lower bound", item.LocalDeltaIsLowerBound, false)
}

func TestV2UnitMeterQuotaRetiredJournalPrunesStagedOrphan(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	at := meterMonday
	importer := NewJournalImporter(s)
	quotaStageJournal(t, paths, true, quotaObservation(1, at, 100))
	if _, err := importer.ImportPendingJournals(ctx, paths); err != nil {
		t.Fatal(err)
	}
	quotaStageJournal(t, paths, false, quotaObservation(2, at.Add(time.Second), 200))
	cache, err := store.OpenRoot(paths.CacheDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	if err := cache.WriteJSONAtomic(quotaJournalFile(quotaTestRegistration, 3),
		quotaObservation(3, at.Add(2*time.Second), 300)); err != nil {
		t.Fatal(err)
	}
	manager := sub.Manager{Fetcher: route.Fetcher{Paths: paths}}
	if err := manager.Remove(quotaTestSubscription); err != nil {
		t.Fatal(err)
	}
	dir := quotaJournalDir(quotaTestRegistration)
	var head sub.JournalHead
	if err := cache.ReadJSON(dir+"/head.json", &head); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "retirement preserves the committed head", journalCursor{seq: head.HeadSeq, retired: head.Retired},
		journalCursor{seq: 2, retired: true})
	quotaAssertJournalFile(t, cache, quotaTestRegistration, 3, true)

	summary, err := importer.ImportPendingJournals(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "only the committed observation is imported", [2]int{summary.Observations, summary.Baselines}, [2]int{1, 1})
	meterEqual(t, "SQLite records retirement at head 2", quotaTestRow(t, s.WriterDB(), `
		SELECT last_ingested_seq, retired, active
		FROM quota_ingest_cursors JOIN subscription_health_state USING (registration_id) WHERE registration_id = ?`), "[2,1,0]")
	if _, err := cache.ReadDirNames(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("retired journal directory should be absent, got %v", err)
	}
}

func TestV2UnitMeterQuotaJournalRollbackAndReplay(t *testing.T) {
	for _, tc := range []struct {
		table string
		when  string
	}{
		{"quota_snapshots", "NEW.attempt_seq = 3"},
		{"quota_accumulators", "(SELECT attempt_seq FROM quota_snapshots WHERE snapshot_row_id = NEW.active_snapshot_row_id) = 3"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			db := s.WriterDB()
			importer := NewJournalImporter(s)
			at := meterMonday
			// Journals are applied in registration order. The earlier
			// registration's cursor must already have advanced when we abort.
			const earlierRegistration = "00112233445566778899aabbccddeeff"
			earlier := quotaObservation(1, at, 10)
			earlier.RegistrationID, earlier.SubscriptionName = earlierRegistration, "earlier-quota"
			quotaStageJournal(t, paths, true, earlier)
			quotaStageJournal(t, paths, true, quotaObservation(1, at, 100))
			if _, err := importer.ImportPendingJournals(ctx, paths); err != nil {
				t.Fatal(err)
			}
			before := quotaJournalDBState(t, db)
			earlierNext := quotaObservation(2, at.Add(time.Second), 20)
			earlierNext.RegistrationID, earlierNext.SubscriptionName = earlierRegistration, "earlier-quota"
			quotaStageJournal(t, paths, false, earlierNext)
			quotaStageJournal(t, paths, false,
				quotaObservation(2, at.Add(time.Second), 200),
				quotaObservation(3, at.Add(2*time.Second), 300))
			cache, err := store.OpenRoot(paths.CacheDir, false)
			if err != nil {
				t.Fatal(err)
			}
			defer cache.Close()

			quotaExec(t, db, fmt.Sprintf(`CREATE TRIGGER test_quota_abort BEFORE INSERT ON %s
				WHEN %s BEGIN
					SELECT RAISE(ABORT, 'earlier cursor did not advance before injection')
					WHERE NOT EXISTS (
						SELECT 1 FROM quota_ingest_cursors WHERE registration_id = '%s' AND last_ingested_seq = 2
					);
					SELECT RAISE(ABORT, 'injected quota write failure');
				END`, tc.table, tc.when, earlierRegistration))
			if _, err := importer.ImportPendingJournals(ctx, paths); err == nil || !strings.Contains(err.Error(), "injected quota write failure") {
				t.Fatalf("want injected %s write failure, got %v", tc.table, err)
			}
			meterEqual(t, "failure rolls back cursor, baseline, accumulator, health and commit metadata", quotaJournalDBState(t, db), before)
			meterEqual(t, "already advanced last_ingested_seq rolls back", meterRows(t, db,
				"SELECT last_ingested_seq FROM quota_ingest_cursors WHERE registration_id = ?", earlierRegistration), "[1]")
			quotaAssertJournalHead(t, cache, 3)
			quotaAssertJournalFile(t, cache, earlierRegistration, 2, true)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 2, true)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 3, true)

			quotaExec(t, db, "DROP TRIGGER test_quota_abort")
			replayed, err := importer.ImportPendingJournals(ctx, paths)
			if err != nil {
				t.Fatal(err)
			}
			meterEqual(t, "all three retained attempts replay", [2]int{replayed.Observations, replayed.Baselines}, [2]int{3, 3})
			meterEqual(t, "replay advances the cursor and installs the last baseline", quotaTestRow(t, db, `
				SELECT c.last_ingested_seq, q.attempt_seq, q.provider_upload
				FROM quota_ingest_cursors AS c JOIN quota_accumulators AS a USING (registration_id)
				JOIN quota_snapshots AS q ON q.snapshot_row_id = a.active_snapshot_row_id
				WHERE c.registration_id = ?`), "[3,3,300]")
			quotaAssertJournalFile(t, cache, earlierRegistration, 2, false)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 2, false)
			quotaAssertJournalFile(t, cache, quotaTestRegistration, 3, false)
		})
	}
}

func TestV2UnitMeterQuotaLifetimeCoverageAndObservationSurvivePruning(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	start := meterMonday
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: start},
		ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
	}}
	db := s.WriterDB()
	quotaCommit(t, db, start, CapturedJournal{
		RegistrationID: quotaTestRegistration, SubscriptionName: quotaTestSubscription, SourceType: "file",
	})
	conn := meterConn("quota", start, 0, 0)
	conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
	f.tick(start, 0, 0, conn)
	conn.Upload, conn.Download = 7, 11
	transferAt := start.Add(time.Second)
	f.tick(transferAt, 7, 11, conn)
	transferReport := quotaTestQuery(t, db, transferAt, "live_daemon")
	transferStamp := FormatWireTimestamp(transferAt)
	meterEqual(t, "zero-head quota reports its local timestamp", transferReport.LatestObservedAt, &transferStamp)
	meterEqual(t, "attributable lifetime bytes alone have complete coverage", transferReport.Subscriptions[0].IncompleteCoverage, false)

	taintAt := transferAt.Add(time.Second)
	f.tick(taintAt, 41, 50, conn)
	f.tick(taintAt.Add(time.Second), 41, 50, conn)
	now := start.AddDate(0, 0, 10)
	if err := PruneRetention(ctx, s, (store.Config{}).EffectiveMetering(), now, nil); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "all source ticks have aged out", f.rows("SELECT COUNT(*) FROM meter_ticks"), "[0]")
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	live := quotaTestQuery(t, db, now, "live_daemon")
	offline := quotaTestQuery(t, r.DB(), now, "offline_snapshot")
	want := FormatWireTimestamp(taintAt)
	meterEqual(t, "latest contributing timestamp survives pruning", live.LatestObservedAt, &want)
	meterEqual(t, "offline timestamp agrees", offline.LatestObservedAt, live.LatestObservedAt)
	meterEqual(t, "offline lifetime quota agrees", offline.Subscriptions, live.Subscriptions)
	item := live.Subscriptions[0]
	meterEqual(t, "pre-baseline burst taints coverage without fabricating a snapshot",
		[2]bool{item.IncompleteCoverage, item.HasProviderSnapshot}, [2]bool{true, false})
	meterEqual(t, "raw attributable bytes retained", [3]int64{item.RawLocalUploadBytes, item.RawLocalDownloadBytes, item.RawLocalDeltaBytes}, [3]int64{7, 11, 18})
}

func TestV2UnitMeterQuotaEqualHeadRejectsOlderDeclaration(t *testing.T) {
	s, _ := openTestMeterStore(t)
	db := s.WriterDB()
	old := quotaCapture(quotaObservation(1, meterMonday, 100))
	old.CaptureSeq = 1
	old.DeclarationUpdatedAt = meterMonday
	old.SharedMultiDevice = new(bool)
	newer := old
	newer.CaptureSeq = 2
	newer.DeclarationUpdatedAt = meterMonday.Add(time.Second)
	shared := true
	newer.SharedMultiDevice = &shared
	quotaCommit(t, db, newer.DeclarationUpdatedAt, newer)
	stale := quotaCommit(t, db, newer.DeclarationUpdatedAt.Add(time.Minute), old)
	meterEqual(t, "reverse replay leaves the commit untouched", stale.Changed, false)
	equal := old
	equal.CaptureSeq = newer.CaptureSeq
	equal.DeclarationUpdatedAt = newer.DeclarationUpdatedAt.Add(time.Second)
	stale = quotaCommit(t, db, newer.DeclarationUpdatedAt.Add(time.Minute), equal)
	meterEqual(t, "equal revision is also fenced", stale.Changed, false)
	item := quotaTestQuery(t, db, newer.DeclarationUpdatedAt, "live_daemon").Subscriptions[0]
	meterEqual(t, "newer declaration is retained", item.SharedMultiDevice, &shared)

	advancing := quotaCapture(quotaObservation(2, meterMonday.Add(time.Minute), 200))
	advancing.CaptureSeq, advancing.SharedMultiDevice = old.CaptureSeq, old.SharedMultiDevice
	imported := quotaCommit(t, db, advancing.Entries[0].AttemptedAt, advancing)
	meterEqual(t, "newer observation still advances the head", imported.Observations, 1)
	meterEqual(t, "newer head cannot lower the declaration sequence", quotaTestRow(t, db, `
		SELECT declaration_capture_seq, shared_multi_device FROM subscription_health_state WHERE registration_id = ?`), "[2,1]")
	for _, seq := range []uint64{0, old.CaptureSeq, newer.CaptureSeq} {
		advancing.CaptureSeq = seq
		stale := quotaCommit(t, db, advancing.Entries[0].AttemptedAt, advancing)
		meterEqual(t, "unsequenced or stale equal-head capture is ignored", stale.Changed, false)
	}
}

func TestV2UnitMeterQuotaDeclarationCaptureIgnoresMtimeOrdering(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"equal_mtime", 0},
		{"older_mtime", -time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			at := meterMonday
			quotaStageJournal(t, paths, true, quotaObservation(1, at, 100))
			name := "subscriptions/" + quotaTestSubscription + ".yaml"
			path := filepath.Join(paths.ConfigDir, name)
			base, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			writeDeclaration := func(shared bool, modified time.Time) {
				t.Helper()
				lock, err := paths.LockConfigContext(ctx, true)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				data := fmt.Appendf(append([]byte(nil), base...), "shared_multi_device: %t\n", shared)
				if err := lock.Root().WriteFileAtomic(name, data, store.PrivateFileMode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, modified, modified); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil || !info.ModTime().Equal(modified) {
					t.Fatalf("declaration mtime differs from fixture time %s: %v, %v", modified, info, err)
				}
			}
			writeDeclaration(false, at)
			importer := NewJournalImporter(s)
			s.journalImportSem <- struct{}{}
			captured, err := importer.captureJournals(ctx, paths)
			<-s.journalImportSem
			if err != nil || len(captured) != 1 {
				t.Fatalf("capture initial declaration = %v, %v", captured, err)
			}
			quotaCommit(t, s.WriterDB(), at, captured...)
			item := quotaTestQuery(t, s.WriterDB(), at, "live_daemon").Subscriptions[0]
			meterEqual(t, "initial declaration disables sharing", item.LocalDeltaIsLowerBound, false)

			// A reopened Store and a new importer must seed from the committed capture.
			s = reopenQuotaTestStore(t, s)
			db := s.WriterDB()
			writeDeclaration(true, at.Add(tc.offset))
			summary, err := NewJournalImporter(s).ImportPendingJournals(ctx, paths)
			if err != nil {
				t.Fatal(err)
			}
			meterEqual(t, "equal-head capture installed no observations", summary.Observations, 0)
			var persisted uint64
			if err := db.QueryRow(`SELECT declaration_capture_seq FROM subscription_health_state`).Scan(&persisted); err != nil {
				t.Fatal(err)
			}
			if captured[0].CaptureSeq == 0 || persisted <= captured[0].CaptureSeq {
				t.Fatalf("capture sequence did not advance after reopen: %d -> %d", captured[0].CaptureSeq, persisted)
			}
			item = quotaTestQuery(t, db, at, "live_daemon").Subscriptions[0]
			meterEqual(t, "replacement declaration enables lower-bound projection", item.LocalDeltaIsLowerBound, true)
			stale := quotaCommit(t, db, at.Add(time.Minute), captured...)
			meterEqual(t, "stale capture does not modify SQLite", stale.Changed, false)
			item = quotaTestQuery(t, db, at, "live_daemon").Subscriptions[0]
			meterEqual(t, "replay preserves the lower-bound projection", item.LocalDeltaIsLowerBound, true)
		})
	}
}

func reopenQuotaTestStore(t *testing.T, s *Store) *Store {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(context.Background(), s.StateRoot())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upgraded.Close() })
	return upgraded
}

func TestV2UnitMeterQuotaUpgradePreservesUnprovenHistoricalTick(t *testing.T) {
	f := newMeterFixture(t, meterMonday)
	cut := meterMonday.Add(time.Minute)
	f.tick(meterMonday, 0, 0)
	f.tick(cut.Add(time.Second), 0, 0)
	before, err := ReadSnapshotMeta(context.Background(), f.store.WriterDB())
	if err != nil {
		t.Fatal(err)
	}
	quotaExec(t, f.store.WriterDB(), "ALTER TABLE meter_ticks DROP COLUMN provenance_unknown")
	s := reopenQuotaTestStore(t, f.store)
	db := s.WriterDB()
	after, err := ReadSnapshotMeta(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "legacy tick backfill alone advances commit sequence once", after.CommitSeq, before.CommitSeq+1)
	meterEqual(t, "both legacy ticks are marked provenance unknown even with no bytes", meterRows(t, db, `
		SELECT COUNT(*) FROM meter_ticks WHERE provenance_unknown = 1
			AND core_unattributed_upload = 0 AND core_unattributed_download = 0`), "[2]")
	stageHealthPublication(t, db, "known-after-upgrade", true, "[]", "[]")
	quotaInstall(t, db, cut)
	item := quotaTestQuery(t, db, cut, "live_daemon").Subscriptions[0]
	meterEqual(t, "late baseline cannot certify coverage of post-baseline legacy tick", item.IncompleteCoverage, true)
}

func TestV2UnitMeterQuotaUpgradeMarksExistingBaselineIncomplete(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	cut := meterMonday.Add(8 * time.Hour)
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: cut},
		ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
	}}
	f.tick(cut, 0, 0)
	quotaInstall(t, s.WriterDB(), cut)
	after := cut.Add(2 * time.Hour)
	f.tick(after, 0, 0)
	quotaAssertLocal(t, s.WriterDB(), 0, 0, false)
	meterEqual(t, "post-baseline tick carries no unattributed bytes", f.rows(`
		SELECT core_unattributed_upload, core_unattributed_download FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(after)), "[0,0]")
	quotaExec(t, s.WriterDB(), "ALTER TABLE meter_ticks DROP COLUMN provenance_unknown")
	quotaExec(t, s.WriterDB(), "ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at")
	s = reopenQuotaTestStore(t, s)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: after}); err != nil {
		t.Fatal(err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	report := quotaTestQuery(t, r.DB(), after, "offline_snapshot")
	meterEqual(t, "first published quota report marks newly unknown coverage incomplete", report.Subscriptions[0].IncompleteCoverage, true)
	want := FormatWireTimestamp(after)
	meterEqual(t, "timestamp backfill includes newly unknown ticks", report.LatestObservedAt, &want)
}

func TestV2UnitMeterQuotaUpgradeBackfillsStraddlingAttributedTick(t *testing.T) {
	for _, variant := range []string{"missing_column", "stale_timestamp"} {
		t.Run(variant, func(t *testing.T) {
			testQuotaUpgradeStraddlingAttributedTick(t, variant == "missing_column")
		})
	}
}

func testQuotaUpgradeStraddlingAttributedTick(t *testing.T, missingColumn bool) {
	t.Helper()
	cut := meterMonday.Add(8 * time.Hour)
	start, end := cut.Add(-time.Minute), cut.Add(2*time.Hour)
	s, paths := openTestMeterStore(t)
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: start},
		ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
	}}
	db := s.WriterDB()
	conn := meterConn("quota", start, 0, 0)
	conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
	f.tick(start, 0, 0, conn)
	quotaInstall(t, db, cut)
	conn.Upload = 7
	f.tick(end, 7, 0, conn)
	meterEqual(t, "retained straddling tick is fully attributed with known provenance", quotaTestRow(t, db, `
		SELECT started_at, observed_at, proxied_upload, core_unattributed_upload, sampling_ambiguous, provenance_unknown
		FROM meter_ticks WHERE registration_id = ? AND proxied_upload > 0`),
		fmt.Sprintf(`[%q,%q,7,0,0,0]`, FormatTimestamp(start), FormatTimestamp(end)))
	quotaAssertLocal(t, db, 0, 0, true)
	stale := FormatTimestamp(cut.Add(time.Hour))
	quotaExec(t, db, `UPDATE quota_accumulators SET incomplete_coverage = 0, last_local_observed_at = ?`, stale)
	if missingColumn {
		quotaExec(t, db, `ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at`)
	} else {
		meterEqual(t, "legacy projection has stale coverage and observation time", quotaTestRow(t, db, `
			SELECT incomplete_coverage, last_local_observed_at FROM quota_accumulators WHERE registration_id = ?`),
			fmt.Sprintf(`[0,%q]`, stale))
	}
	assertPreRepairOfflineQuotaAndHealth(t, s, paths, end)

	s = reopenQuotaTestStore(t, s)
	quotaAssertLocal(t, s.WriterDB(), 0, 0, true)
	report := quotaTestQuery(t, s.WriterDB(), end, "live_daemon")
	item := report.Subscriptions[0]
	meterEqual(t, "straddling bytes remain excluded", item.RawLocalDeltaBytes, int64(0))
	meterEqual(t, "straddling tick makes coverage incomplete", item.IncompleteCoverage, true)
	want := FormatWireTimestamp(end)
	meterEqual(t, "straddling tick advances quota observation time", report.LatestObservedAt, &want)
}

func TestV2UnitMeterQuotaReopenRepairsAlreadyUpgradedDatabase(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	cut := meterMonday.Add(8 * time.Hour)
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: cut},
		ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
	}}
	f.tick(cut, 0, 0)
	quotaInstall(t, s.WriterDB(), cut)
	after := cut.Add(2 * time.Hour)
	f.tick(after, 0, 0)
	quotaExec(t, s.WriterDB(), `UPDATE meter_ticks SET provenance_unknown = 1 WHERE observed_at = ?`, FormatTimestamp(after))
	meterEqual(t, "both repairable columns already exist with stale projection data", quotaTestRow(t, s.WriterDB(), `
		SELECT incomplete_coverage, last_local_observed_at FROM quota_accumulators WHERE registration_id = ?`), `[0,""]`)
	before := quotaTestQuery(t, s.WriterDB(), after, "live_daemon")
	const observations = `SELECT has_observations, latest_observed_at FROM snapshot_meta WHERE id = 1`
	metaBefore := meterRows(t, s.WriterDB(), observations)
	assertPreRepairOfflineQuotaAndHealth(t, s, paths, after)

	s = reopenQuotaTestStore(t, s)
	meterEqual(t, "repair marks the published snapshot dirty", s.IsDirty(), true)
	meterEqual(t, "repair preserves snapshot observation metadata", meterRows(t, s.WriterDB(), observations), metaBefore)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: after}); err != nil {
		t.Fatal(err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	report := quotaTestQuery(t, r.DB(), after, "offline_snapshot")
	meterEqual(t, "first published quota report has repaired coverage", report.Subscriptions[0].IncompleteCoverage, true)
	wantTime := FormatWireTimestamp(after)
	meterEqual(t, "first published quota report has repaired observation time", report.LatestObservedAt, &wantTime)
	wantSeq := *before.CommitSeq + 1
	meterEqual(t, "first published repair advances commit sequence once", report.CommitSeq, &wantSeq)

	s = reopenQuotaTestStore(t, s)
	meterEqual(t, "no-op reopen leaves the snapshot clean", s.IsDirty(), false)
	meterEqual(t, "no-op reopen preserves the commit sequence", quotaTestQuery(t, s.WriterDB(), after, "live_daemon").CommitSeq, &wantSeq)
	for _, repair := range []struct{ name, query string }{
		{"coverage", repairQuotaCoverage}, {"observation time", repairQuotaObservedAt},
	} {
		res, err := s.WriterDB().ExecContext(ctx, repair.query)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := res.RowsAffected()
		if err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "repeated "+repair.name+" repair updates zero rows", rows, int64(0))
	}
}

func assertPreRepairOfflineQuotaAndHealth(t *testing.T, s *Store, paths store.Paths, observed time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: observed}); err != nil {
		t.Fatal(err)
	}
	r, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || state != OfflineStateReady {
		t.Fatalf("open pre-repair snapshot: state=%v err=%v", state, err)
	}
	defer r.Close()
	want := FormatWireTimestamp(observed)
	quota := quotaTestQuery(t, r.DB(), observed, "offline_snapshot")
	meterEqual(t, "offline quota observation includes retained evidence", quota.LatestObservedAt, &want)
	meterEqual(t, "offline quota coverage is incomplete", quota.Subscriptions[0].IncompleteCoverage, true)
	meterEqual(t, "offline quota excludes uncertain bytes", quota.Subscriptions[0].RawLocalDeltaBytes, int64(0))
	health, err := QueryHealth(ctx, r.DB(), HealthQueryOptions{Now: observed, Subscription: quotaTestSubscription})
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "offline health observation includes retained quota evidence", health.LatestObservedAt, &want)
	meterEqual(t, "offline health coverage is incomplete", health.Subscriptions[0].PlanQuota.IncompleteCoverage, true)
	meterEqual(t, "offline health estimate includes only provider usage", health.Subscriptions[0].PlanQuota.EstimatedRemainingBytes, meterBytes(900))
}

func TestV2UnitMeterQuotaLifetimeWithoutUserinfoReplaysEarlierTicks(t *testing.T) {
	for _, before := range []bool{false, true} {
		t.Run(fmt.Sprintf("tick_before_import=%t", before), func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			start := meterMonday
			f := meterFixture{t, s, NewReconciler(s), TickInput{
				Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: start},
				ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
			}}
			obs := quotaObservation(1, start, 0)
			obs.Userinfo = nil
			quotaStageJournal(t, paths, true, obs)
			importJournal := func() {
				t.Helper()
				result, err := NewJournalImporter(s).ImportPendingJournals(ctx, paths)
				if err != nil {
					t.Fatal(err)
				}
				meterEqual(t, "no userinfo produces no baseline", [2]int{result.Observations, result.Baselines}, [2]int{1, 0})
			}
			if !before {
				importJournal()
			}
			conn := meterConn("quota", start, 0, 0)
			conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
			f.tick(start, 0, 0, conn)
			f.tick(start.Add(time.Second), 10, 0, conn) // Unattributed tick.
			conn.Upload = 7
			transferAt := start.Add(2 * time.Second)
			f.tick(transferAt, 17, 0, conn)
			if before {
				importJournal()
			}
			db := s.WriterDB()
			meterEqual(t, "either order produces the same pre-baseline accumulator", quotaTestRow(t, db, `
				SELECT active_snapshot_row_id, local_proxied_upload, local_proxied_download,
					incomplete_coverage, last_local_observed_at
				FROM quota_accumulators WHERE registration_id = ?`), fmt.Sprintf(`[null,7,0,1,%q]`, FormatTimestamp(transferAt)))
			item := quotaTestQuery(t, db, transferAt, "live_daemon").Subscriptions[0]
			meterEqual(t, "unattributed use makes coverage incomplete", item.IncompleteCoverage, true)
		})
	}
}

func TestV2UnitMeterQuotaUpgradeBackfillsContributingTimestamp(t *testing.T) {
	for _, retained := range []bool{false, true} {
		t.Run(fmt.Sprintf("retained_ticks=%t", retained), func(t *testing.T) {
			start := meterMonday
			f := newMeterFixture(t, start)
			obs := quotaObservation(1, start, 0)
			obs.Userinfo = nil
			quotaCommit(t, f.store.WriterDB(), start, quotaCapture(obs))
			conn := meterConn("quota", start, 0, 0)
			conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
			f.tick(start, 0, 0, conn)
			conn.Upload = 7
			transferAt := start.Add(time.Second)
			f.tick(transferAt, 7, 0, conn)
			f.tick(start.Add(2*time.Second), 7, 0, conn)
			quotaExec(t, f.store.WriterDB(), "ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at")
			want := FormatWireTimestamp(start)
			if retained {
				want = FormatWireTimestamp(transferAt)
			} else {
				quotaExec(t, f.store.WriterDB(), "DELETE FROM meter_ticks")
			}
			f.store = reopenQuotaTestStore(t, f.store)
			f.rec = NewReconciler(f.store)
			f.rec.adopted = true // Isolate an idle sample from the daemon-restart gap.
			before := quotaTestQuery(t, f.store.WriterDB(), transferAt, "live_daemon")
			meterEqual(t, "migration uses verifiable quota observations only", before.LatestObservedAt, &want)
			idleAt := start.Add(3 * time.Second)
			f.tick(idleAt, 7, 0, conn)
			after := quotaTestQuery(t, f.store.WriterDB(), idleAt, "live_daemon")
			meterEqual(t, "idle sample leaves quota observation time unchanged", after.LatestObservedAt, &want)
			meterEqual(t, "bytes survive migration and idle sample", after.Subscriptions[0].RawLocalUploadBytes, int64(7))
		})
	}
}

func TestV2UnitMeterQuotaUpgradeBackfillsCoverageTimestamp(t *testing.T) {
	cut := meterMonday.Add(8 * time.Hour)
	f := newMeterFixture(t, cut)
	f.tick(cut, 0, 0)
	quotaInstall(t, f.store.WriterDB(), cut)
	unattributedAt := cut.Add(2 * time.Hour)
	f.tick(unattributedAt, 7, 0)
	quotaAssertLocal(t, f.store.WriterDB(), 0, 0, true)
	quotaExec(t, f.store.WriterDB(), "ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at")
	f.store = reopenQuotaTestStore(t, f.store)
	f.rec = NewReconciler(f.store)
	f.rec.adopted = true // Isolate the idle sample from the daemon-restart gap.
	want := FormatWireTimestamp(unattributedAt)
	before := quotaTestQuery(t, f.store.WriterDB(), unattributedAt, "live_daemon")
	meterEqual(t, "upgrade backfills retained unattributed evidence", before.LatestObservedAt, &want)
	idleAt := unattributedAt.Add(time.Hour)
	f.tick(idleAt, 7, 0)
	after := quotaTestQuery(t, f.store.WriterDB(), idleAt, "live_daemon")
	meterEqual(t, "idle sample leaves the coverage timestamp unchanged", after.LatestObservedAt, &want)
}

func TestV2UnitMeterQuotaUpgradeBackfillsRetainedStopGap(t *testing.T) {
	ctx := context.Background()
	cut := meterMonday.Add(8 * time.Hour)
	stop := cut.Add(2 * time.Hour)
	f := newMeterFixture(t, cut)
	db := f.store.WriterDB()
	f.tick(cut, 0, 0)
	quotaInstall(t, db, cut)
	if err := f.rec.CloseActiveSegment(ctx, "core_stopped", stop); err != nil {
		t.Fatal(err)
	}
	want := FormatWireTimestamp(stop)
	before := quotaTestQuery(t, db, stop, "live_daemon")
	meterEqual(t, "live stop advances quota observation time", before.LatestObservedAt, &want)
	quotaExec(t, db, `DELETE FROM meter_ticks`)
	quotaExec(t, db, `UPDATE quota_accumulators SET incomplete_coverage = 0`)
	quotaExec(t, db, `ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at`)
	meterEqual(t, "legacy database retains only the stop gap", meterRows(t, db, `
		SELECT (SELECT COUNT(*) FROM meter_ticks), end_at, reason FROM telemetry_gaps`),
		fmt.Sprintf(`[0,%q,"core_replaced_tail"]`, FormatTimestamp(stop)))

	s := reopenQuotaTestStore(t, f.store)
	report := quotaTestQuery(t, s.WriterDB(), stop, "live_daemon")
	wantSeq := *before.CommitSeq + 1
	meterEqual(t, "retained gap restores observation time", report.LatestObservedAt, &want)
	meterEqual(t, "retained gap adds no local bytes", report.Subscriptions[0].RawLocalDeltaBytes, int64(0))
	meterEqual(t, "retained gap restores incomplete coverage", report.Subscriptions[0].IncompleteCoverage, true)
	meterEqual(t, "repair advances the commit sequence once", report.CommitSeq, &wantSeq)
	meterEqual(t, "repair needs a fresh offline snapshot", s.IsDirty(), true)

	s = reopenQuotaTestStore(t, s)
	meterEqual(t, "second reopen preserves the commit sequence", quotaTestQuery(t, s.WriterDB(), stop, "live_daemon").CommitSeq, &wantSeq)
	meterEqual(t, "second reopen leaves the store clean", s.IsDirty(), false)
}

func TestV2UnitMeterQuotaLegacyOfflineFreshness(t *testing.T) {
	testLegacyOfflineQuotaFreshness(t, func(t *testing.T, db *sql.DB, now time.Time) *string {
		result, err := QueryQuota(context.Background(), db, QuotaQueryOptions{Now: now, Source: "offline_snapshot"})
		if err != nil {
			t.Fatal(err)
		}
		return result.LatestObservedAt
	})
}

func testLegacyOfflineQuotaFreshness(t *testing.T, latest func(*testing.T, *sql.DB, time.Time) *string) {
	t.Helper()
	for _, evidence := range []string{"attributed_tick", "stop_gap", "unattributed_without_provenance_column", "unknown_provenance_tick", "retired"} {
		t.Run(evidence, func(t *testing.T) {
			ctx := context.Background()
			s, paths := openTestMeterStore(t)
			db := s.WriterDB()
			cut := meterMonday.Add(8 * time.Hour)
			observed, later := cut.Add(2*time.Hour), cut.Add(3*time.Hour)
			f := meterFixture{t, s, NewReconciler(s), TickInput{
				Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: cut},
				ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
			}}
			conn := meterConn("quota", cut, 0, 0)
			conn.RegistrationID, conn.SubscriptionName = quotaTestRegistration, quotaTestSubscription
			f.tick(cut, 0, 0, conn)
			quotaInstall(t, db, cut)
			switch evidence {
			case "stop_gap":
				if err := f.rec.CloseActiveSegment(ctx, "core_stopped", observed); err != nil {
					t.Fatal(err)
				}
			case "unattributed_without_provenance_column":
				f.tick(observed, 7, 0)
			case "unknown_provenance_tick":
				in := f.sample(observed, 0, 0)
				in.ProvenanceKnown = false
				f.commit(in)
			case "attributed_tick", "retired":
				conn.Upload = 7
				f.tick(observed, 7, 0, conn)
			}
			if evidence == "retired" {
				// Set the stored retirement flags while keeping the health metadata
				// at the baseline so it cannot mask the retained tick timestamp.
				quotaExec(t, db, "UPDATE subscription_health_state SET active = 0")
				quotaExec(t, db, "UPDATE quota_ingest_cursors SET retired = 1")
				f.tick(later, 14, 0)
				meterEqual(t, "unattributed bytes after retirement", f.rows(`
					SELECT SUM(core_unattributed_upload) FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(later)), "[7]")
			}
			// A later zero-byte sample with no recorded uncertainty must not count.
			quotaExec(t, db, `INSERT INTO meter_ticks (segment_id, started_at, observed_at, registration_id)
				SELECT segment_id, ?1, ?1, '' FROM metering_segments`, FormatTimestamp(later))
			if evidence == "unattributed_without_provenance_column" {
				quotaExec(t, db, "ALTER TABLE meter_ticks DROP COLUMN provenance_unknown")
			}
			quotaExec(t, db, "ALTER TABLE quota_accumulators DROP COLUMN last_local_observed_at")
			quotaExec(t, db, "ALTER TABLE quota_accumulators DROP COLUMN opened_expiry_at")
			if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: later}); err != nil {
				t.Fatal(err)
			}
			r, state, err := OpenOfflineSnapshot(ctx, paths)
			if err != nil || state != OfflineStateReady {
				t.Fatalf("open legacy offline snapshot: state=%v err=%v", state, err)
			}
			defer r.Close()
			want := FormatWireTimestamp(observed)
			meterEqual(t, "latest observation from retained evidence", latest(t, r.DB(), later), &want)
		})
	}
}

func TestV2UnitMeterQuotaReopenPreservesRetiredRegistrationAfterUnattributedTick(t *testing.T) {
	ctx := context.Background()
	cut := meterMonday.Add(8 * time.Hour)
	observed := cut.Add(3 * time.Hour)
	f := newMeterFixture(t, cut)
	db := f.store.WriterDB()
	f.tick(cut, 0, 0)
	baseline := quotaCapture(quotaObservation(1, cut, 100))
	meterEqual(t, "install a provider baseline", quotaCommit(t, db, cut, baseline).Baselines, 1)
	baseline.Entries, baseline.Retired = nil, true
	quotaCommit(t, db, cut.Add(time.Hour), baseline)
	meterEqual(t, "journal retirement persists both eligibility flags", quotaTestRow(t, db, `
		SELECT h.active, c.retired FROM subscription_health_state AS h
		JOIN quota_ingest_cursors AS c USING (registration_id) WHERE registration_id = ?`), `[0,1]`)
	f.tick(observed, 7, 0)
	meterEqual(t, "post-retirement tick has unattributed bytes", f.rows(`
		SELECT core_unattributed_upload FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(observed)), "[7]")
	const accumulator = `SELECT incomplete_coverage, last_local_observed_at FROM quota_accumulators WHERE registration_id = ?`
	before := quotaTestRow(t, db, accumulator)
	meterEqual(t, "live core-wide uncertainty leaves the retired accumulator untouched", before, `[0,""]`)
	query := func(db *sql.DB) QuotaResponse {
		t.Helper()
		report, err := QueryQuota(ctx, db, QuotaQueryOptions{Now: observed, Source: "live_daemon"})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	live := query(db)
	meterEqual(t, "retired registration is absent from the subscription list", len(live.Subscriptions), 0)
	want := FormatWireTimestamp(cut)
	meterEqual(t, "quota observation stays at the provider baseline", live.LatestObservedAt, &want)

	s := reopenQuotaTestStore(t, f.store)
	reopened := query(s.WriterDB())
	meterEqual(t, "reopen preserves retired coverage and timestamp", quotaTestRow(t, s.WriterDB(), accumulator), before)
	meterEqual(t, "reopen preserves quota observation time", reopened.LatestObservedAt, live.LatestObservedAt)
	meterEqual(t, "reopen preserves the commit sequence", reopened.CommitSeq, live.CommitSeq)
	meterEqual(t, "reopen leaves the store clean", s.IsDirty(), false)
}
