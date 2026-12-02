package meter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
)

var meterMonday = time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)

type meterFixture struct {
	t     *testing.T
	store *Store
	rec   *Reconciler
	input TickInput
}

func newMeterFixture(t *testing.T, coreStart time.Time) meterFixture {
	t.Helper()
	s, _ := openTestMeterStore(t)
	return meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test-boot", PID: 123, Starttime: 1, CoreStartedAt: coreStart},
		ProvenanceKnown: true,
		MeteringCfg:     (store.Config{}).EffectiveMetering(),
	}}
}

func (f meterFixture) sample(at time.Time, up, down uint64, conns ...ObservedConnection) TickInput {
	in := f.input
	in.ObservedAt, in.UploadTotal, in.DownloadTotal, in.Connections = at, up, down, conns
	return in
}

func (f meterFixture) commit(in TickInput) {
	f.t.Helper()
	if err := f.rec.IngestTick(context.Background(), in); err != nil {
		f.t.Fatalf("ingest %s (%d upload, %d download): %v", in.ObservedAt, in.UploadTotal, in.DownloadTotal, err)
	}
}

func (f meterFixture) tick(at time.Time, up, down uint64, conns ...ObservedConnection) {
	f.t.Helper()
	f.commit(f.sample(at, up, down, conns...))
}

func (f meterFixture) usage(opts UsageQueryOptions) UsageResponse {
	f.t.Helper()
	return meterUsage(f.t, f.store.WriterDB(), opts)
}

func meterUsage(t *testing.T, db *sql.DB, opts UsageQueryOptions) UsageResponse {
	t.Helper()
	got, err := QueryUsage(context.Background(), db, opts)
	if err != nil {
		t.Fatalf("query usage: %v", err)
	}
	return got
}

func meterEqual[T any](t *testing.T, description string, got, want T) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	gotJSON, _ := json.MarshalIndent(got, "", "  ")
	wantJSON, _ := json.MarshalIndent(want, "", "  ")
	t.Errorf("%s\ngot:  %s\nwant: %s", description, gotJSON, wantJSON)
}

// Canonical row serialization covers every selected value, including NULL,
// storage type (integer vs. text), and repeated rows.
func meterRows(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("query rows: %v", err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	values := make([]any, len(cols))
	dest := make([]any, len(cols))
	for i := range values {
		dest[i] = &values[i]
	}
	var result []string
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, string(encoded))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(result)
	return strings.Join(result, "\n")
}

func (f meterFixture) rows(query string, args ...any) string {
	f.t.Helper()
	return meterRows(f.t, f.store.WriterDB(), query, args...)
}

func (f meterFixture) state() map[string]string {
	f.t.Helper()
	result := make(map[string]string)
	for _, table := range []string{
		"metering_segments", "telemetry_gaps", "conn_checkpoints", "meter_ticks",
		"usage_daily", "usage_hourly", "quota_accumulators", "snapshot_meta", "sqlite_sequence",
	} {
		result[table] = f.rows("SELECT * FROM " + table)
	}
	return result
}

func meterConn(id string, at time.Time, up, down uint64) ObservedConnection {
	return ObservedConnection{
		ConnID: id, ConnStart: FormatTimestamp(at), Upload: up, Download: down,
		RouteName: "old-route", SubscriptionName: "old-sub", RegistrationID: "old-registration",
		ProcessName: "test-client", Domain: "test.invalid", NodeName: "old-node", TrafficClass: "proxied",
	}
}

func meterBytes(n int64) *int64 { return &n }

func TestV2UnitMeterReconcileMissingCountersLatch(t *testing.T) {
	tests := []struct{ name, wire string }{
		{"missing_upload_total", `{"downloadTotal":0,"connections":[]}`},
		{"null_download_total", `{"uploadTotal":0,"downloadTotal":null,"connections":[]}`},
		{"missing_connection_upload", `{"uploadTotal":0,"downloadTotal":0,"connections":[{"id":"c","start":"2026-12-07T00:00:00Z","download":0}]}`},
		{"null_connection_download", `{"uploadTotal":0,"downloadTotal":0,"connections":[{"id":"c","start":"2026-12-07T00:00:00Z","upload":0,"download":null}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := meterMonday
			f := newMeterFixture(t, start)
			conn := meterConn("c", start, 0, 0)
			f.tick(start, 0, 0, conn)
			before := f.state()

			if _, err := core.DecodeConnectionsSample([]byte(tt.wire)); !errors.Is(err, core.ErrInvalidConnectionsSample) {
				t.Fatalf("decode missing pointer counter: %v", err)
			}
			f.rec.MarkInvalidSample()
			meterEqual(t, "invalid sample leaves persistent state intact", f.state(), before)

			resume := start.Add(2 * time.Second)
			conn.Upload, conn.Download = 12, 34
			f.tick(resume, 12, 34, conn)
			meterEqual(t, "latched interruption endpoints and measured bytes", f.rows(`
				SELECT start_at, end_at, reason, continuous_upload, continuous_download,
				       start_upload_total, end_upload_total, gap_upload_bytes,
				       start_download_total, end_download_total, gap_download_bytes
				FROM telemetry_gaps`), fmt.Sprintf(`[%q,%q,"controller_unreachable",1,1,0,12,12,0,34,34]`,
				FormatTimestamp(start), FormatTimestamp(resume)))
			meterEqual(t, "resume does not attribute connection bytes to quota", f.rows("SELECT * FROM quota_accumulators"), "")

			conn.Upload++
			f.tick(resume.Add(time.Second), 13, 34, conn)
			meterEqual(t, "latch is consumed and checkpoint was rebaselined", f.rows(`
				SELECT registration_id, local_proxied_upload, local_proxied_download FROM quota_accumulators`),
				`["old-registration",1,0]`)
			meterEqual(t, "only one interruption", f.rows("SELECT COUNT(*) FROM telemetry_gaps"), "[1]")
		})
	}
}

func TestV2UnitMeterReconcileInvalidConnectionStart(t *testing.T) {
	f := newMeterFixture(t, meterMonday)
	conn := meterConn("c", meterMonday, 0, 0)
	conn.ConnStart = meterMonday.In(time.FixedZone("UTC+08", 8*60*60)).Format(time.RFC3339Nano)
	f.tick(meterMonday, 0, 0, conn)
	meterEqual(t, "offset timestamp is stored in canonical UTC", f.rows("SELECT conn_start FROM conn_checkpoints"),
		fmt.Sprintf("[%q]", FormatTimestamp(meterMonday)))

	before := f.state()
	bad := conn
	bad.ConnStart = "bad"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := f.rec.IngestTick(ctx, f.sample(meterMonday.Add(time.Second), 2, 3, bad))
	if err == nil || !strings.Contains(err.Error(), "invalid metering sample conn_start") {
		t.Fatalf("invalid conn_start should fail before opening a transaction, got %v", err)
	}
	meterEqual(t, "malformed sample leaves persisted state intact", f.state(), before)

	conn.ConnStart, conn.Upload, conn.Download = FormatTimestamp(meterMonday), 2, 3
	f.tick(meterMonday.Add(2*time.Second), 2, 3, conn)
	meterEqual(t, "malformed sample latches controller interruption", f.gap("controller_unreachable").GapUploadBytes, meterBytes(2))
	conn.ConnStart, conn.Upload = meterMonday.Format(time.RFC3339Nano), 3
	f.tick(meterMonday.Add(3*time.Second), 3, 3, conn)
	meterEqual(t, "equivalent timestamp spelling advances the same connection", f.rows(`
		SELECT registration_id, local_proxied_upload FROM quota_accumulators`), `["old-registration",1]`)
}

func TestV2UnitMeterReconcileInvalidSampleOverridesDowntime(t *testing.T) {
	f := newMeterFixture(t, meterMonday)
	f.tick(meterMonday, 0, 0)
	f.rec = NewReconciler(f.store)
	f.rec.MarkInvalidSample()
	in := f.sample(meterMonday.Add(time.Second), 3, 4)
	in.InterruptionReason = "daemon_downtime"
	f.commit(in)
	meterEqual(t, "latched controller interruption takes priority", f.rows(`
		SELECT reason, gap_upload_bytes, gap_download_bytes FROM telemetry_gaps`), `["controller_unreachable",3,4]`)
}

func TestV2UnitMeterReconcileClockStep(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	prev := start.Add(time.Minute)
	f.tick(start, 0, 0)
	f.tick(prev, 0, 0)
	// A valid quota baseline predates the tick affected by the wall clock step.
	db := f.store.WriterDB()
	if _, err := db.Exec(`INSERT INTO quota_snapshots
		(snapshot_row_id, registration_id, subscription_name, attempt_seq, fetched_at, billing_cycle_id, provider_upload, provider_download)
		VALUES (1, 'q', 'q', 1, ?, 1, 0, 0)`, FormatTimestamp(start)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO quota_accumulators (registration_id, active_snapshot_row_id) VALUES ('q', 1)"); err != nil {
		t.Fatal(err)
	}

	back := prev.Add(-time.Second)
	f.tick(back, 0, 0)
	meterEqual(t, "clock_step endpoints and unknown traffic", f.rows(`
		SELECT start_at, end_at, reason, continuous_upload, continuous_download, gap_upload_bytes, gap_download_bytes
		FROM telemetry_gaps`), fmt.Sprintf(`[%q,%q,"clock_step",0,0,null,null]`, FormatTimestamp(back), FormatTimestamp(prev)))
	meterEqual(t, "tick interval clamped", f.rows(`
		SELECT started_at, observed_at FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(back)),
		fmt.Sprintf("[%q,%q]", FormatTimestamp(back), FormatTimestamp(back)))
	meterEqual(t, "last verified observation remains monotonic", f.rows(`
		SELECT metering_last_observed_at FROM snapshot_meta`), fmt.Sprintf("[%q]", FormatTimestamp(prev)))
	meterEqual(t, "clock step taints quota coverage", f.rows(`
		SELECT incomplete_coverage FROM quota_accumulators WHERE registration_id = 'q'`), "[1]")
}

func TestV2UnitMeterReconcileBackwardClockDuringInterruption(t *testing.T) {
	jan1 := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	midnight := jan1.AddDate(0, 0, 1)
	last, recovery := midnight.Add(time.Minute), midnight.Add(-time.Minute)
	f := newMeterFixture(t, jan1)
	f.tick(jan1, 0, 0)
	f.tick(last, 100, 10)
	f.rec = NewReconciler(f.store)
	f.tick(recovery, 80, 30)

	gap := f.gap("daemon_downtime")
	meterEqual(t, "frozen gap spans both days", [2]string{gap.StartAt, gap.EndAt},
		[2]string{FormatTimestamp(recovery), FormatTimestamp(last)})
	meterEqual(t, "continuous direction keeps its measured gap bytes", gap.GapDownloadBytes, meterBytes(20))
	regression := f.gap("counter_regressed")
	meterEqual(t, "regression begins at the actual recovery instant", [2]string{regression.StartAt, regression.EndAt},
		[2]string{FormatTimestamp(recovery), FormatTimestamp(recovery)})
	meterEqual(t, "checkpoint records the actual recovery instant", f.rows("SELECT last_sample_at FROM metering_segments"),
		fmt.Sprintf("[%q]", FormatTimestamp(recovery)))
	for _, at := range []time.Time{recovery, last} {
		got := f.usage(UsageQueryOptions{Now: at})
		meterEqual(t, "neither day includes the cross-midnight gap bytes", got.Totals.GapIncludedBytes, int64(0))
		meterEqual(t, "both days disclose the gap", slices.ContainsFunc(got.OverlappingGaps, func(g UsageGap) bool {
			return g.GapID == gap.GapID
		}), true)
	}
}

func TestV2UnitMeterReconcileOverflowRollsBack(t *testing.T) {
	tooLarge := uint64(math.MaxInt64) + 1
	for _, tt := range []struct {
		name       string
		up, down   uint64
		connection bool
	}{
		{"core_counter_conversion", tooLarge, 0, false},
		{"connection_counter_conversion", 0, 0, true},
		{"combined_delta_checked_addition", math.MaxInt64, 1, false},
		{"persisted_daily_bucket_addition", 0, 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start := meterMonday
			f := newMeterFixture(t, start)
			f.tick(start, 0, 0)
			f.tick(start.Add(time.Second), 0, 0)
			in := f.sample(start.Add(time.Second/2), tt.up, tt.down)
			if tt.connection {
				in.Connections = []ObservedConnection{meterConn("c", start, 0, tooLarge)}
			}
			if tt.name == "persisted_daily_bucket_addition" {
				f.tick(start.Add(2*time.Second), math.MaxInt64, 0)
				in.ObservedAt = start.Add(3 * time.Second)
				in.UploadTotal = math.MaxInt64
			}
			before := f.state()
			if err := f.rec.CommitTickTx(context.Background(), in); !errors.Is(err, ErrCounterOverflow) {
				t.Fatalf("CommitTickTx error = %v, want ErrCounterOverflow", err)
			}
			meterEqual(t, "overflow leaves all persisted state intact", f.state(), before)
		})
	}
}

func TestV2UnitMeterReconcileSamplingSkew(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	a, b := meterConn("a", start, 0, 0), meterConn("b", start, 0, 0)
	f.tick(start, 0, 0, a, b)
	a.Upload, a.Download, b.Upload = 6, 2, 7
	skewedAt := start.Add(time.Second)
	f.tick(skewedAt, 10, 2, a, b)
	meterEqual(t, "all skewed upload goes to residual, download still attributed", f.rows(`
		SELECT registration_id, proxied_upload, proxied_download, core_unattributed_upload,
		       core_unattributed_download, sampling_ambiguous FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(skewedAt)),
		`["",0,0,10,0,1]
["old-registration",0,2,0,0,0]`)
	meterEqual(t, "checkpoints advance past unmatched connection bytes", f.rows(`
		SELECT conn_id, last_upload, last_download FROM conn_checkpoints`), `["a",6,2]
["b",7,0]`)

	next := skewedAt.Add(time.Second)
	a.Upload += 4
	f.tick(next, 20, 2, a, b)
	meterEqual(t, "next tick attributes only its fresh delta", f.rows(`
		SELECT registration_id, proxied_upload, core_unattributed_upload, sampling_ambiguous
		FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(next)), `["",0,6,0]
["old-registration",4,0,0]`)
	got := f.usage(UsageQueryOptions{Now: next})
	meterEqual(t, "skew propagated to usage", got.Window.SamplingAmbiguous, true)
	meterEqual(t, "skew preserves byte conservation", got.Totals, UsageTotals{
		UploadBytes: 20, DownloadBytes: 2, TotalBytes: 22, ProxiedBytes: 6, UnattributedBytes: 16,
	})
}

func TestV2UnitMeterReconcileReusedConnectionID(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	old := meterConn("reused", start, 100, 100)
	f.tick(start, 0, 0, old)
	reusedAt := start.Add(time.Second)
	fresh := meterConn(old.ConnID, reusedAt, 4, 9)
	fresh.RouteName, fresh.RegistrationID = "new-route", "new-registration"
	f.tick(reusedAt, 4, 9, fresh)
	meterEqual(t, "same ID with new start replaces the old checkpoint", f.rows(`
		SELECT conn_id, conn_start, last_upload, last_download, registration_id FROM conn_checkpoints`),
		fmt.Sprintf(`["reused",%q,4,9,"new-registration"]`, FormatTimestamp(reusedAt)))
	meterEqual(t, "first sighting has no negative or retroactive attribution", f.rows(`
		SELECT registration_id, proxied_upload, proxied_download, core_unattributed_upload, core_unattributed_download
		FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(reusedAt)), `["",0,0,4,9]`)

	fresh.Upload, fresh.Download = 7, 11
	f.tick(reusedAt.Add(time.Second), 7, 11, fresh)
	meterEqual(t, "new identity accumulates only post-baseline bytes", f.rows(`
		SELECT registration_id, local_proxied_upload, local_proxied_download FROM quota_accumulators`), `["new-registration",3,2]`)
}

func (f meterFixture) directionalTick(at time.Time, dir int, counter, opposite uint64, conns ...ObservedConnection) {
	f.t.Helper()
	totals := [2]uint64{counter, opposite}
	if dir == 1 {
		totals[0], totals[1] = totals[1], totals[0]
	}
	f.tick(at, totals[0], totals[1], conns...)
}

func (f meterFixture) directionState(direction string) string {
	f.t.Helper()
	return f.rows(fmt.Sprintf(`
		SELECT last_%[1]s_total, %[1]s_hwm, %[1]s_continuous, open_%[1]s_gap_id
		FROM metering_segments WHERE end_reason = ''`, direction))
}

func (f meterFixture) gap(reason string) UsageGap {
	f.t.Helper()
	var g UsageGap
	err := f.store.WriterDB().QueryRow(`
		SELECT gap_id, start_at, end_at, reason, continuous_upload, continuous_download,
		       start_upload_total, end_upload_total, gap_upload_bytes,
		       start_download_total, end_download_total, gap_download_bytes
		FROM telemetry_gaps WHERE reason = ?`, reason).Scan(
		&g.GapID, &g.StartAt, &g.EndAt, &g.Reason, &g.ContinuousUpload, &g.ContinuousDownload,
		&g.StartUploadTotal, &g.EndUploadTotal, &g.GapUploadBytes,
		&g.StartDownloadTotal, &g.EndDownloadTotal, &g.GapDownloadBytes)
	if err != nil {
		f.t.Fatalf("read %s gap: %v", reason, err)
	}
	return g
}

func TestV2UnitMeterReconcileNormalDirectionalCases(t *testing.T) {
	for dir, direction := range []string{"upload", "download"} {
		t.Run(direction, func(t *testing.T) {
			f := newMeterFixture(t, meterMonday)
			conn := meterConn("continuous", meterMonday, 0, 0)
			f.tick(meterMonday, 0, 0, conn)
			opposite := []string{"download", "upload"}[dir]
			var regressionID int64
			steps := []struct {
				name      string
				counter   uint64
				hwm, book int64
				fenced    bool
			}{
				{"case4_monotonic", 100, 100, 100, false},
				{"case1_regression", 40, 100, 0, true},
				{"case1_sub_fence_dip", 20, 100, 0, true},
				{"case2_below_fence", 80, 100, 0, true},
				{"case2_equal_fence", 100, 100, 0, true},
				{"case3_rebound", 110, 110, 10, false},
				{"case4_after_rebound", 120, 120, 10, false},
			}
			for i, step := range steps {
				t.Run(step.name, func(t *testing.T) {
					f := f
					f.t = t
					at := meterMonday.Add(time.Duration(i+1) * time.Second)
					other := uint64(5 * (i + 1))
					if dir == 0 {
						conn.Download = other
					} else {
						conn.Upload = other
					}
					f.directionalTick(at, dir, step.counter, other, conn)

					openID, continuous := "null", 1
					if i >= 1 {
						g := f.gap("counter_regressed")
						if i == 1 {
							regressionID = g.GapID
						}
						want := UsageGap{
							GapID: regressionID, StartAt: FormatTimestamp(meterMonday.Add(time.Second)),
							EndAt:              FormatTimestamp(meterMonday.Add(time.Duration(min(i+1, 6)) * time.Second)),
							Reason:             "counter_regressed",
							ContinuousDownload: true, GapDownloadBytes: meterBytes(0),
						}
						if dir == 1 {
							want.ContinuousUpload, want.ContinuousDownload = true, false
							want.GapUploadBytes, want.GapDownloadBytes = meterBytes(0), nil
						}
						meterEqual(t, "regression span reused during fence and closed at rebound", g, want)
					}
					if step.fenced {
						openID, continuous = fmt.Sprint(regressionID), 0
					}
					meterEqual(t, "direction counter, fence and gap ownership", f.directionState(direction),
						fmt.Sprintf("[%d,%d,%d,%s]", step.counter, step.hwm, continuous, openID))
					meterEqual(t, "opposite direction remains continuous", f.directionState(opposite),
						fmt.Sprintf("[%d,%d,1,null]", other, other))
					meterEqual(t, "directional delta and opposite attribution", f.rows(fmt.Sprintf(`
						SELECT registration_id, core_unattributed_%s, proxied_%s, sampling_ambiguous
						FROM meter_ticks WHERE observed_at = ?`, direction, opposite), FormatTimestamp(at)),
						fmt.Sprintf(`["",%d,0,0]
["old-registration",0,5,0]`, step.book))
				})
			}
			meterEqual(t, "only one dedicated regression row", f.rows("SELECT COUNT(*) FROM telemetry_gaps"), "[1]")
		})
	}
}

func TestV2UnitMeterReconcileDirectionalGapResume(t *testing.T) {
	tests := []struct {
		name              string
		startFenced       bool
		resume, last, hwm uint64
		stateContinuous   int
		gapContinuous     bool
		gapBytes          *int64
	}{
		{"A_continuous", false, 130, 100, 130, 1, true, meterBytes(30)},
		{"B_regressed_on_resume", false, 40, 100, 100, 0, false, nil},
		{"B_already_fenced", true, 60, 40, 100, 0, false, nil},
		{"C_equal_fence", true, 100, 40, 100, 0, false, nil},
		{"D_above_fence", true, 110, 40, 110, 1, false, meterBytes(10)},
	}
	for dir, direction := range []string{"upload", "download"} {
		for _, tt := range tests {
			t.Run(direction+"/"+tt.name, func(t *testing.T) {
				f := newMeterFixture(t, meterMonday)
				f.tick(meterMonday, 0, 0)
				lastAt := meterMonday.Add(time.Second)
				f.directionalTick(lastAt, dir, 100, 20)
				var previousGapID int64
				if tt.startFenced {
					lastAt = lastAt.Add(time.Second)
					f.directionalTick(lastAt, dir, 40, 20)
					previousGapID = f.gap("counter_regressed").GapID
				}
				f.rec = NewReconciler(f.store)
				resumeAt := lastAt.Add(time.Hour)
				conn := meterConn("rebaseline", lastAt, 5, 5)
				f.directionalTick(resumeAt, dir, tt.resume, 70, conn)

				frozen := f.gap("daemon_downtime")
				want := UsageGap{
					GapID: frozen.GapID, StartAt: FormatTimestamp(lastAt), EndAt: FormatTimestamp(resumeAt),
					Reason:           "daemon_downtime",
					ContinuousUpload: tt.gapContinuous, ContinuousDownload: true,
					StartUploadTotal: meterBytes(int64(tt.last)), EndUploadTotal: meterBytes(int64(tt.resume)),
					GapUploadBytes: tt.gapBytes, StartDownloadTotal: meterBytes(20), EndDownloadTotal: meterBytes(70),
					GapDownloadBytes: meterBytes(50),
				}
				if dir == 1 {
					want.ContinuousUpload, want.ContinuousDownload = want.ContinuousDownload, want.ContinuousUpload
					want.StartUploadTotal, want.StartDownloadTotal = want.StartDownloadTotal, want.StartUploadTotal
					want.EndUploadTotal, want.EndDownloadTotal = want.EndDownloadTotal, want.EndUploadTotal
					want.GapUploadBytes, want.GapDownloadBytes = want.GapDownloadBytes, want.GapUploadBytes
				}
				meterEqual(t, "frozen gap preserves independent directional decisions", frozen, want)
				openID := "null"
				if !tt.gapContinuous {
					regression := f.gap("counter_regressed")
					meterEqual(t, "dedicated regression span extends through resume", regression.EndAt, FormatTimestamp(resumeAt))
					if tt.startFenced {
						meterEqual(t, "already-open regression span is reused", regression.GapID, previousGapID)
					} else {
						meterEqual(t, "new regression span starts at resume", regression.StartAt, FormatTimestamp(resumeAt))
					}
					if tt.stateContinuous == 0 {
						openID = fmt.Sprint(regression.GapID)
					}
				}
				meterEqual(t, "post-resume direction state", f.directionState(direction),
					fmt.Sprintf("[%d,%d,%d,%s]", tt.resume, tt.hwm, tt.stateContinuous, openID))
				opposite := []string{"download", "upload"}[dir]
				meterEqual(t, "opposite direction remains continuous", f.directionState(opposite), "[70,70,1,null]")
				meterEqual(t, "resume adopts connection baseline", f.rows(`
					SELECT conn_id, last_upload, last_download FROM conn_checkpoints`), `["rebaseline",5,5]`)

				got := f.usage(UsageQueryOptions{Now: resumeAt})
				gapBytes, coverage := int64(50), "complete"
				if tt.gapBytes != nil {
					gapBytes += *tt.gapBytes
				}
				if !tt.gapContinuous {
					coverage = "incomplete"
				}
				meterEqual(t, "contained gap deltas counted once", got.Totals.GapIncludedBytes, gapBytes)
				meterEqual(t, "directional gap determines window coverage", got.Window.Coverage, coverage)
				meterEqual(t, "resume has no retroactive connection attribution", got.Totals.ProxiedBytes, int64(0))
				if tt.name == "D_above_fence" {
					disclosed := false
					for _, g := range got.OverlappingGaps {
						disclosed = disclosed || g.GapID == frozen.GapID
					}
					meterEqual(t, "Branch D downtime remains disclosed despite its known delta", disclosed, true)
				}
				if tt.name == "C_equal_fence" {
					nextAt := resumeAt.Add(time.Second)
					f.directionalTick(nextAt, dir, 110, 75)
					meterEqual(t, "equal-fence resume followed by exact ten-byte rebound", f.rows(fmt.Sprintf(`
						SELECT core_unattributed_%s, core_unattributed_%s FROM meter_ticks WHERE observed_at = ?`,
						direction, opposite), FormatTimestamp(nextAt)), "[10,5]")
					meterEqual(t, "rebound clears dedicated gap", f.directionState(direction), "[110,110,1,null]")
					meterEqual(t, "same frozen gap after rebound", f.gap("daemon_downtime"), frozen)
				}
			})
		}
	}
}

func TestV2UnitMeterReconcileFrozenDowntimeAcrossMidnight(t *testing.T) {
	mon := meterMonday
	tue, wed := mon.AddDate(0, 0, 1), mon.AddDate(0, 0, 2)
	f := newMeterFixture(t, mon)
	f.tick(mon, 0, 0)
	last := mon.Add(10 * time.Hour)
	f.tick(last, 100, 0)
	f.rec = NewReconciler(f.store)
	resume := last.Add(time.Hour)
	f.tick(resume, 40, 50)
	frozen := f.gap("daemon_downtime")
	regression := f.gap("counter_regressed")
	meterEqual(t, "Monday downtime gap is contained", [2]string{frozen.StartAt, frozen.EndAt},
		[2]string{FormatTimestamp(last), FormatTimestamp(resume)})
	meterEqual(t, "Monday measured download delta", frozen.GapDownloadBytes, meterBytes(50))
	meterEqual(t, "Monday download is continuous", frozen.ContinuousDownload, true)
	meterEqual(t, "upload references separate counter_regressed gap", f.directionState("upload"),
		fmt.Sprintf("[40,100,0,%d]", regression.GapID))
	meterEqual(t, "fenced upload has no measured downtime bytes", frozen.GapUploadBytes, (*int64)(nil))

	for i, up := range []uint64{80, 60, 80} {
		at := tue.Add(time.Duration(i+1) * time.Hour)
		down := uint64(60 + i*10)
		f.tick(at, up, down)
		regression.EndAt = FormatTimestamp(at)
		meterEqual(t, "Tuesday reuses and extends the same regression span", f.gap("counter_regressed"), regression)
		meterEqual(t, "Tuesday upload keeps original fence and dedicated row", f.directionState("upload"),
			fmt.Sprintf("[%d,100,0,%d]", up, regression.GapID))
		meterEqual(t, "Tuesday download stays continuous", f.directionState("download"), fmt.Sprintf("[%d,%d,1,null]", down, down))
		got := f.usage(UsageQueryOptions{Now: at})
		meterEqual(t, "Tuesday ongoing upload fence marks coverage incomplete", got.Window.Coverage, "incomplete")
		disclosed := regression
		disclosed.StartAt, disclosed.EndAt = FormatWireTimestamp(resume), FormatWireTimestamp(at)
		meterEqual(t, "Tuesday discloses the dedicated regression row", got.OverlappingGaps, []UsageGap{disclosed})
		meterEqual(t, "Tuesday-only download with no fenced upload", got.Totals, UsageTotals{
			DownloadBytes: int64(down - 50), TotalBytes: int64(down - 50), UnattributedBytes: int64(down - 50),
		})
	}

	rebound := wed.Add(time.Hour)
	f.tick(rebound, 110, 90)
	meterEqual(t, "frozen Monday downtime row survives unchanged", f.gap("daemon_downtime"), frozen)
	regression.EndAt = FormatTimestamp(rebound)
	meterEqual(t, "dedicated gap spans through Wednesday rebound", f.gap("counter_regressed"), regression)
	meterEqual(t, "Wednesday clears upload fence", f.directionState("upload"), "[110,110,1,null]")
	meterEqual(t, "Wednesday download stays continuous", f.directionState("download"), "[90,90,1,null]")
	got := f.usage(UsageQueryOptions{Now: rebound, Compare: true})
	meterEqual(t, "Wednesday books only bytes beyond the upload fence", got.Totals, UsageTotals{
		UploadBytes: 10, DownloadBytes: 10, TotalBytes: 20, UnattributedBytes: 20,
	})
	meterEqual(t, "Wednesday discloses the regression", got.Window.Coverage, "incomplete")
	if got.Comparison == nil {
		t.Fatal("missing Monday/Tuesday comparison")
	}
	meterEqual(t, "Monday retains its entire 50-byte measured download", got.Comparison.PreviousCompleted, UsageCompletedPeriod{
		StartAt: FormatWireTimestamp(mon), EndAt: FormatWireTimestamp(tue), UploadBytes: 100, DownloadBytes: 50,
		TotalBytes: 150, Coverage: "incomplete", HasGap: true,
	})
	meterEqual(t, "completed Tuesday remains incomplete for upload", got.Comparison.CurrentCompleted, UsageCompletedPeriod{
		StartAt: FormatWireTimestamp(tue), EndAt: FormatWireTimestamp(wed), DownloadBytes: 30,
		TotalBytes: 30, Coverage: "incomplete", HasGap: true,
	})
}

func TestV2UnitMeterReconcileCoreReplacementZeroBytes(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	conn := meterConn("old", start, 0, 0)
	f.tick(start, 0, 0, conn)
	last := start.Add(time.Minute)
	f.tick(last, 0, 0, conn)
	newStart := last.Add(time.Minute)
	f.input.Core.Starttime++
	f.input.Core.CoreStartedAt = newStart
	f.tick(newStart, 0, 0)
	meterEqual(t, "old segment has an unknown tail and new segment starts at sequence one", f.rows(`
		SELECT segment_id, checkpoint_seq, end_reason, unseen_tail_unknown FROM metering_segments`),
		`[1,2,"core_replaced",1]
[2,1,"",0]`)
	meterEqual(t, "old connection checkpoints deleted", f.rows("SELECT * FROM conn_checkpoints"), "")
	meterEqual(t, "unknown tail is the only gap", f.rows("SELECT COUNT(*) FROM telemetry_gaps"), "[1]")
	gap := f.gap("core_replaced_tail")
	meterEqual(t, "zero-byte replacement still records an unknown tail", gap, UsageGap{
		GapID: gap.GapID, StartAt: FormatTimestamp(last), EndAt: FormatTimestamp(newStart), Reason: "core_replaced_tail",
	})
	got := f.usage(UsageQueryOptions{Now: newStart})
	meterEqual(t, "only unknown tail with zero measured bytes", got.Totals, UsageTotals{UnseenTailUnknown: true})
	meterEqual(t, "unknown tail makes otherwise verified day incomplete", got.Window.Coverage, "incomplete")
	meterEqual(t, "window discloses unknown tail", got.OverlappingGaps, []UsageGap{{
		GapID: gap.GapID, StartAt: FormatWireTimestamp(last), EndAt: FormatWireTimestamp(newStart), Reason: "core_replaced_tail",
	}})
}

func TestV2UnitMeterReconcileCheckpointConflict(t *testing.T) {
	f := newMeterFixture(t, meterMonday)
	f.input.ExpectedSegmentID, f.input.ExpectedCheckpointSeq = meterBytes(0), meterBytes(0)
	f.tick(meterMonday, 0, 0)
	f.input.ExpectedSegmentID, f.input.ExpectedCheckpointSeq = meterBytes(1), meterBytes(1)
	f.tick(meterMonday.Add(2*time.Second), 10, 20)
	before := f.state()
	for _, tt := range []struct {
		name        string
		segmentID   int64
		seq         int64
		replacement bool
	}{
		{"stale_sample", 1, 1, false},
		{"stale_replacement", 1, 1, true},
		{"wrong_segment", 2, 2, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := f.sample(meterMonday.Add(time.Second), 1, 2)
			in.ExpectedSegmentID, in.ExpectedCheckpointSeq = &tt.segmentID, &tt.seq
			if tt.replacement {
				in.Core.Starttime++
			}
			if err := f.rec.IngestTick(context.Background(), in); !errors.Is(err, ErrCheckpointConflict) {
				t.Fatalf("stale checkpoint should conflict, got %v", err)
			}
			meterEqual(t, "checkpoint conflict leaves all persisted state intact", f.state(), before)
		})
	}
	f.input.ExpectedCheckpointSeq = meterBytes(2)
	f.tick(meterMonday.Add(3*time.Second), 11, 22)
	meterEqual(t, "fresh checkpoint advances after rejected samples", f.rows("SELECT segment_id, checkpoint_seq FROM metering_segments"), "[1,3]")
	meterEqual(t, "checkpoint rejection does not latch a gap", f.rows("SELECT * FROM telemetry_gaps"), "")
}

func (f meterFixture) insertPublication(seq int64) {
	f.t.Helper()
	if _, err := f.store.WriterDB().Exec(`
		INSERT INTO publication_provenance (publication_seq, tx_id, generation, snapshot_id, provenance_id,
			published_at, provenance_known, subscriptions_json, routes_json)
		VALUES (?, ?, ?, 'snapshot', 'provenance', ?, 1, '[]', '[]')`,
		seq, fmt.Sprintf("pub-%d", seq), seq, FormatTimestamp(meterMonday)); err != nil {
		f.t.Fatal(err)
	}
}

func TestV2UnitMeterReconcilePublicationGenerationCrossing(t *testing.T) {
	t.Run("sample_sequence_changed", func(t *testing.T) { testMeterPublicationCrossing(t, 5, 4) })
	t.Run("database_sequence_changed", func(t *testing.T) { testMeterPublicationCrossing(t, 4, 5) })
}

func testMeterPublicationCrossing(t *testing.T, seqAfter, dbSeq int64) {
	t.Helper()
	start := meterMonday
	f := newMeterFixture(t, start)
	f.input.PubSeqBefore, f.input.PubSeqAfter = 4, 4
	f.insertPublication(4)
	old := meterConn("old", start, 0, 0)
	f.tick(start, 0, 0, old)

	at := start.Add(time.Second)
	changed := old
	changed.Upload, changed.Download = 20, 7
	changed.RouteName, changed.RegistrationID, changed.SubscriptionName = "new-route", "new-registration", "new-sub"
	changed.NodeName, changed.ProcessName, changed.Domain, changed.TrafficClass = "new-node", "new-process", "new.invalid", "direct"
	fresh := changed
	fresh.ConnID, fresh.ConnStart, fresh.Upload, fresh.Download = "fresh", FormatTimestamp(at), 15, 3
	in := f.sample(at, 45, 12, fresh, changed)
	in.PubSeqAfter = seqAfter
	if dbSeq != 4 {
		f.insertPublication(dbSeq)
	}
	f.commit(in)

	meterEqual(t, "existing attribution stays pinned and new connection is unattributed", f.rows(`
		SELECT conn_id, route_name, subscription_name, registration_id, process_name, domain, node_name,
		       traffic_class, last_upload, last_download FROM conn_checkpoints`),
		`["fresh","","","","","","","unattributed",15,3]
["old","old-route","old-sub","old-registration","test-client","test.invalid","old-node","proxied",20,7]`)
	meterEqual(t, "new and residual bytes are core-unattributed with an ambiguity flag", f.rows(`
		SELECT registration_id, proxied_upload, proxied_download, core_unattributed_upload,
		       core_unattributed_download, sampling_ambiguous FROM meter_ticks WHERE observed_at = ?`, FormatTimestamp(at)),
		`["",0,0,25,5,1]
["old-registration",20,7,0,0,0]`)
	meterEqual(t, "quota credited only to the established registration", f.rows(`
		SELECT registration_id, local_proxied_upload, local_proxied_download FROM quota_accumulators`),
		`["old-registration",20,7]`)
	got := f.usage(UsageQueryOptions{Now: at})
	meterEqual(t, "publication crossing is ambiguous", got.Window.SamplingAmbiguous, true)
	meterEqual(t, "publication crossing conserves total usage", got.Totals, UsageTotals{
		UploadBytes: 45, DownloadBytes: 12, TotalBytes: 57, ProxiedBytes: 27, UnattributedBytes: 30,
	})

	if dbSeq != 5 {
		f.insertPublication(5)
	}
	f.input.PubSeqBefore, f.input.PubSeqAfter = 5, 5
	changed.Upload, changed.Download = 30, 9
	fresh.Upload, fresh.Download = 16, 4
	f.tick(at.Add(time.Second), 56, 15, fresh, changed)
	meterEqual(t, "a later sample keeps the original attribution of both live identities", f.rows(`
		SELECT conn_id, route_name, subscription_name, registration_id, traffic_class FROM conn_checkpoints`),
		`["fresh","","","","unattributed"]
["old","old-route","old-sub","old-registration","proxied"]`)
	meterEqual(t, "only the original registration receives the established connection's usage", f.rows(`
		SELECT registration_id, local_proxied_upload, local_proxied_download FROM quota_accumulators`),
		`["old-registration",30,9]`)

	f.rec = NewReconciler(f.store)
	changed.Upload, changed.Download = 5, 2
	f.tick(at.Add(2*time.Second), 57, 16, changed)
	meterEqual(t, "gap recovery drops expired identities and resets counters while keeping attribution", f.rows(`
		SELECT conn_id, registration_id, last_upload, last_download FROM conn_checkpoints`), `["old","old-registration",5,2]`)
}

func TestV2UnitMeterReconcilePublicationBoundarySurvivesRestart(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	f.insertPublication(1)
	f.input.PublicationSeq = 1
	f.tick(start, 0, 0)
	const publication = `SELECT last_committed_pub_seq FROM metering_segments WHERE end_reason = ''`
	meterEqual(t, "first publication is checkpointed", f.rows(publication), "[1]")

	f.insertPublication(2)
	closing := f.sample(start.Add(time.Second), 0, 0)
	closing.PrevPublicationSeq, closing.PublicationSeq, closing.DeferPubBoundary = 1, 2, true
	f.commit(closing)
	meterEqual(t, "closing frame leaves the publication boundary pending", f.rows(publication), "[1]")

	f.store = reopenQuotaTestStore(t, f.store)
	f.rec = NewReconciler(f.store)
	f.input.PublicationSeq = 2
	survivor := meterConn("survivor", start.Add(500*time.Millisecond), 5, 0)
	survivor.RegistrationID = "new-registration"
	f.tick(start.Add(2*time.Second), 5, 0, survivor)
	meterEqual(t, "first fresh frame settles the publication boundary", f.rows(publication), "[2]")
	meterEqual(t, "survivor keeps an unattributed checkpoint", f.rows(`
		SELECT conn_id, registration_id, traffic_class FROM conn_checkpoints`), `["survivor","","unattributed"]`)

	freshAt := start.Add(3 * time.Second)
	fresh := meterConn("fresh", freshAt, 20, 0)
	fresh.RegistrationID = "new-registration"
	survivor.Upload = 17
	f.tick(freshAt, 37, 0, survivor, fresh)
	meterEqual(t, "survivor bytes and the new connection's first sighting are unattributed", f.rows(`
		SELECT registration_id, proxied_upload, core_unattributed_upload FROM meter_ticks WHERE observed_at = ?`,
		FormatTimestamp(freshAt)), `["",0,32]`)

	fresh.Upload += 20
	f.tick(freshAt.Add(time.Second), 57, 0, survivor, fresh)
	meterEqual(t, "only the fresh connection's subsequent bytes reach the replacement registration", f.rows(`
		SELECT registration_id, local_proxied_upload FROM quota_accumulators WHERE local_proxied_upload > 0`),
		`["new-registration",20]`)
	meterEqual(t, "replacement publication remains checkpointed", f.rows(publication), "[2]")
}

func TestV2UnitMeterReconcileUpgradedSegmentFencesUnknownPublication(t *testing.T) {
	start := meterMonday
	f := newMeterFixture(t, start)
	f.insertPublication(1)
	f.input.PublicationSeq = 1
	f.tick(start, 0, 0, meterConn("initial", start, 0, 0))
	const checkpoints = `SELECT conn_id, registration_id, traffic_class FROM conn_checkpoints`
	meterEqual(t, "new segment attributes its first connection", f.rows(checkpoints), `["initial","old-registration","proxied"]`)

	quotaExec(t, f.store.WriterDB(), `ALTER TABLE metering_segments DROP COLUMN last_committed_pub_seq`)
	f.store = reopenQuotaTestStore(t, f.store)
	f.rec = NewReconciler(f.store)
	const publication = `SELECT last_committed_pub_seq FROM metering_segments WHERE end_reason = ''`
	meterEqual(t, "upgraded segment has no prior publication evidence", f.rows(publication), "[0]")

	f.insertPublication(2)
	f.input.PublicationSeq = 2
	survivor := meterConn("survivor", start.Add(time.Second), 5, 0)
	survivor.RegistrationID = "replacement"
	f.tick(start.Add(2*time.Second), 5, 0, survivor)
	meterEqual(t, "unseen survivor has no publication attribution", f.rows(checkpoints), `["survivor","","unattributed"]`)
	meterEqual(t, "first frame establishes the replacement publication", f.rows(publication), "[2]")

	freshAt := start.Add(3 * time.Second)
	fresh := meterConn("fresh", freshAt, 20, 0)
	fresh.RegistrationID = "replacement"
	survivor.Upload = 17
	f.tick(freshAt, 37, 0, survivor, fresh)
	meterEqual(t, "the survivor's growth and fresh connection's initial counters are unattributed",
		f.rows(`SELECT registration_id, proxied_upload, core_unattributed_upload FROM meter_ticks WHERE observed_at = ?`,
			FormatTimestamp(freshAt)), `["",0,32]`)
	meterEqual(t, "fresh connection is pinned to the replacement publication", f.rows(checkpoints),
		"[\"fresh\",\"replacement\",\"proxied\"]\n[\"survivor\",\"\",\"unattributed\"]")

	fresh.Upload += 20
	f.tick(freshAt.Add(time.Second), 57, 0, survivor, fresh)
	meterEqual(t, "only the fresh connection's subsequent bytes reach the replacement registration", f.rows(`
		SELECT registration_id, local_proxied_upload FROM quota_accumulators WHERE local_proxied_upload > 0`),
		`["replacement",20]`)
	meterEqual(t, "replacement publication remains checkpointed", f.rows(publication), "[2]")
}

func TestV2UnitMeterReconcileAtomicCrashReplay(t *testing.T) {
	stages := []string{
		"metering_segments", "telemetry_gaps", "conn_checkpoints", "meter_ticks",
		"usage_daily", "usage_hourly", "quota_accumulators", "snapshot_meta",
	}
	setup := func(t *testing.T) (meterFixture, TickInput) {
		f := newMeterFixture(t, meterMonday)
		conn := meterConn("established", meterMonday, 0, 0)
		f.tick(meterMonday, 0, 0, conn)
		conn.Upload, conn.Download = 10, 20
		f.tick(meterMonday.Add(2*time.Second), 10, 20, conn)
		conn.Upload += 5
		conn.Download += 6
		// A backward clock with otherwise monotonic counters writes a gap and
		// also updates connection attribution, buckets, and quota in this tick.
		in := f.sample(meterMonday.Add(time.Second), 15, 26, conn)
		return f, in
	}
	clean, in := setup(t)
	clean.commit(in)
	expected := clean.state()
	injected := errors.New("simulated crash before commit")
	for i, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			f, in := setup(t)
			before := f.state()
			var seen []string
			f.rec.txStageHook = func(current string) error {
				seen = append(seen, current)
				if current == stage {
					return injected
				}
				return nil
			}
			if err := f.rec.CommitTickTx(context.Background(), in); !errors.Is(err, injected) {
				t.Fatalf("CommitTickTx at %s: got %v, want %v", stage, err, injected)
			}
			meterEqual(t, "stages reached before abort", seen, stages[:i+1])
			meterEqual(t, "failed tick rolls back all table and sequence changes", f.state(), before)
			meterEqual(t, "failed tick keeps checkpoint_seq", f.rows("SELECT checkpoint_seq FROM metering_segments"), "[2]")

			f.rec.txStageHook = nil
			f.commit(in)
			meterEqual(t, "replayed tick is identical to uninterrupted commit", f.state(), expected)
			meterEqual(t, "successful replay advances checkpoint_seq once", f.rows("SELECT checkpoint_seq FROM metering_segments"), "[3]")
			meterEqual(t, "successful replay accounts for quota bytes precisely once", f.rows(`
				SELECT local_proxied_upload, local_proxied_download FROM quota_accumulators`), "[15,26]")
		})
	}
}

func TestV2UnitMeterQueryMidnightGapContainment(t *testing.T) {
	month := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	f := newMeterFixture(t, month)
	f.tick(month, 0, 0)
	midnight := meterMonday.AddDate(0, 0, 2)
	before, after := midnight.Add(-2*time.Minute), midnight.Add(3*time.Minute)
	f.tick(before, 100, 200)
	f.rec = NewReconciler(f.store)
	f.tick(after, 120, 250)
	now := after.Add(time.Minute)
	f.tick(now, 121, 252)

	for _, tt := range []struct {
		kind  string
		start time.Time
	}{{"week", meterMonday}, {"month", month}} {
		t.Run(tt.kind, func(t *testing.T) {
			got := meterUsage(t, f.store.WriterDB(), UsageQueryOptions{Window: tt.kind, Now: now})
			meterEqual(t, "containing calendar window", got.Window.StartAt, FormatWireTimestamp(tt.start))
			meterEqual(t, "continuous contained gap preserves coverage", got.Window.Coverage, "complete")
			meterEqual(t, "contained gap flag", got.Window.HasGap, true)
			meterEqual(t, "measured gap bytes included exactly once", got.Totals, UsageTotals{
				UploadBytes: 121, DownloadBytes: 252, TotalBytes: 373, UnattributedBytes: 373, GapIncludedBytes: 70,
			})
			meterEqual(t, "no partial or discontinuous gap disclosures", got.OverlappingGaps, []UsageGap{})
		})
	}
	g := f.gap("daemon_downtime")
	g.StartAt, g.EndAt = FormatWireTimestamp(before), FormatWireTimestamp(after)
	meterEqual(t, "disclosed gap endpoints and measured deltas", g, UsageGap{
		GapID: g.GapID, StartAt: FormatWireTimestamp(before), EndAt: FormatWireTimestamp(after),
		Reason: "daemon_downtime", ContinuousUpload: true, ContinuousDownload: true,
		StartUploadTotal: meterBytes(100), EndUploadTotal: meterBytes(120), GapUploadBytes: meterBytes(20),
		StartDownloadTotal: meterBytes(200), EndDownloadTotal: meterBytes(250), GapDownloadBytes: meterBytes(50),
	})
	for _, tt := range []struct {
		name     string
		viewDate time.Time
		up, down int64
	}{{"day_gap_started", before, 100, 200}, {"day_gap_ended", now, 1, 2}} {
		t.Run(tt.name, func(t *testing.T) {
			got := meterUsage(t, f.store.WriterDB(), UsageQueryOptions{Now: tt.viewDate})
			meterEqual(t, "partial overlap is incomplete", got.Window.Coverage, "incomplete")
			meterEqual(t, "partial gap flag", got.Window.HasGap, true)
			meterEqual(t, "daily bytes exclude the entire gap", got.Totals, UsageTotals{
				UploadBytes: tt.up, DownloadBytes: tt.down, TotalBytes: tt.up + tt.down, UnattributedBytes: tt.up + tt.down,
			})
			meterEqual(t, "both days disclose the same measured endpoints", got.OverlappingGaps, []UsageGap{g})
		})
	}
}

func TestV2UnitMeterQueryOverflowWithLiteralOther(t *testing.T) {
	f := newMeterFixture(t, meterMonday)
	f.input.MeteringCfg.MaxCardinalityPerDay = 1
	other := meterConn("other", meterMonday, 0, 0)
	other.RouteName, other.RegistrationID, other.TrafficClass = "other", "", "direct"
	big := other
	big.ConnID, big.RouteName = "big", "big"
	f.tick(meterMonday, 0, 0, other, big)
	other.Upload, other.Download = 4, 3
	f.tick(meterMonday.Add(time.Minute), 4, 3, other, big)
	meterEqual(t, "literal other was a retained pair before eviction", f.rows(`
		SELECT dim_key, traffic_class FROM usage_daily WHERE dimension = 'route'`), `["other","direct"]`)

	other.Upload, other.Download = 6, 4
	big.Upload, big.Download = 40, 30
	f.tick(meterMonday.Add(time.Hour), 46, 34, other, big)
	meterEqual(t, "literal other bytes are folded exactly once", f.rows(`
		SELECT dim_key, registration_id, traffic_class, upload_bytes, download_bytes FROM usage_daily WHERE dimension = 'route'`),
		`["big","","direct",40,30]
["other","","overflow",6,4]`)
	meterEqual(t, "both historical and incoming bytes are folded in their own hours", f.rows(`
		SELECT substr(bucket_hour, 12, 2), traffic_class, upload_bytes, download_bytes
		FROM usage_hourly WHERE dimension = 'route' AND dim_key = 'other'`),
		`["00","overflow",4,3]
["01","overflow",2,1]`)
}

func TestV2UnitMeterQueryLastSupportedDay(t *testing.T) {
	lastDay := time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)
	previousDay := lastDay.AddDate(0, 0, -1)
	f := newMeterFixture(t, previousDay)
	f.input.MeteringCfg.MaxCardinalityPerDay = 1
	small, big := meterConn("small", previousDay, 0, 0), meterConn("big", previousDay, 0, 0)
	small.RouteName, big.RouteName = "small", "big"
	f.tick(previousDay, 0, 0, small, big)
	small.Upload = 2
	f.tick(previousDay.Add(time.Hour), 2, 0, small, big)
	small.Upload = 5
	f.tick(lastDay.Add(time.Hour), 5, 0, small, big)
	big.Upload, big.Download = 20, 7
	f.tick(lastDay.Add(2*time.Hour), 25, 7, small, big)

	for _, bucket := range []struct{ table, column string }{{"usage_daily", "utc_day"}, {"usage_hourly", "bucket_hour"}} {
		query := fmt.Sprintf(`SELECT dim_key, traffic_class, upload_bytes, download_bytes FROM %s
			WHERE %s >= ? AND dimension = 'route'`, bucket.table, bucket.column)
		meterEqual(t, "last day eviction folds older buckets in "+bucket.table, f.rows(query, FormatUTCDay(lastDay)),
			`["big","proxied",20,7]
["other","overflow",3,0]`)
	}
	meterEqual(t, "eviction preserves the preceding day", f.rows(`
		SELECT dim_key, upload_bytes FROM usage_daily WHERE utc_day = ? AND dimension = 'route'`, FormatUTCDay(previousDay)),
		`["small",2]`)

	f.rec.MarkControllerUnreachable()
	now := lastDay.Add(3 * time.Hour)
	f.tick(now, 30, 9, small, big)
	for _, tt := range []struct {
		window string
		extra  int64
	}{{"day", 0}, {"week", 2}, {"month", 2}} {
		t.Run(tt.window, func(t *testing.T) {
			got := f.usage(UsageQueryOptions{Now: now, Window: tt.window, By: "route"})
			meterEqual(t, "last supported day includes all buckets and the contained gap", got.Totals, UsageTotals{
				UploadBytes: 28 + tt.extra, DownloadBytes: 9, TotalBytes: 37 + tt.extra,
				ProxiedBytes: 30 + tt.extra, UnattributedBytes: 7, GapIncludedBytes: 7,
			})
			want := []UsageItem{
				{Key: "big", TrafficClass: "proxied", UploadBytes: meterBytes(20), DownloadBytes: meterBytes(7), TotalBytes: meterBytes(27), TelemetryStatus: "measured"},
				{Key: "other", TrafficClass: "overflow", UploadBytes: meterBytes(3), DownloadBytes: meterBytes(0), TotalBytes: meterBytes(3), TelemetryStatus: "measured"},
			}
			if tt.extra != 0 {
				want = append(want, UsageItem{Key: "small", TrafficClass: "proxied", UploadBytes: meterBytes(tt.extra),
					DownloadBytes: meterBytes(0), TotalBytes: meterBytes(tt.extra), TelemetryStatus: "measured"})
			}
			meterEqual(t, "last supported day includes dimensional items", got.Items, want)
		})
	}
}

func TestV2UnitMeterQueryStreamingCardinality(t *testing.T) {
	const capacity = 3
	const routeDaily = `SELECT dim_key, registration_id, traffic_class, upload_bytes, download_bytes
		FROM usage_daily WHERE dimension = 'route'`
	const routeHourly = `SELECT substr(bucket_hour, 12, 2), dim_key, registration_id, traffic_class, upload_bytes, download_bytes
		FROM usage_hourly WHERE dimension = 'route'`
	type history struct{ initialDaily, initialHourly, finalDaily, finalHourly string }

	for _, tt := range []struct {
		name               string
		laterUp, laterDown uint64
	}{
		{"folded_delta_below_minimum", 22, 8},
		{"folded_delta_above_minimum", 38, 12},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(t *testing.T, reversed bool) history {
				f := newMeterFixture(t, meterMonday)
				f.input.MeteringCfg.MaxCardinalityPerDay = capacity
				attributed := func(id, route, registration, class string) ObservedConnection {
					c := meterConn(id, meterMonday, 0, 0)
					c.RouteName, c.RegistrationID, c.TrafficClass = route, registration, class
					c.SubscriptionName, c.NodeName = registration, id
					return c
				}
				conns := []ObservedConnection{
					attributed("low-p", "low", "r-low", "proxied"),
					attributed("low-d", "low", "r-low", "direct"),
					attributed("mixed-p", "mixed", "r-mixed", "proxied"),
					attributed("mixed-d", "mixed", "r-mixed", "direct"),
					attributed("tie-b", "tie", "r-b", "proxied"),
					attributed("big", "big", "r-big", "proxied"),
					attributed("tie-a", "tie", "r-a", "proxied"),
					// This registration sorts before r-a, so dim_key must win the first tie-break.
					attributed("tie-z", "zzz", "r-0", "proxied"),
				}
				tick := func(at time.Time) {
					var up, down uint64
					sample := slices.Clone(conns)
					for _, conn := range sample {
						up += conn.Upload
						down += conn.Download
					}
					if reversed {
						slices.Reverse(sample)
					}
					f.tick(at, up, down, sample...)
				}
				tick(meterMonday)
				for i, pair := range [][2]uint64{{16, 4}, {2, 3}, {25, 5}, {10, 20}, {35, 5}} {
					conns[i].Upload, conns[i].Download = pair[0], pair[1]
				}
				tick(meterMonday.Add(time.Minute))
				meterEqual(t, "low pair initially retains both traffic classes", f.rows(routeDaily+` AND dim_key = 'low'`), `["low","r-low","direct",2,3]
["low","r-low","proxied",16,4]`)

				for i, pair := range [][2]uint64{{60, 20}, {30, 10}, {10, 30}} {
					conns[i+5].Upload, conns[i+5].Download = pair[0], pair[1]
				}
				tick(meterMonday.Add(time.Hour))
				meterEqual(t, "daily ranking sums classes and breaks ties by key and registration", f.rows(routeDaily), `["big","r-big","proxied",60,20]
["mixed","r-mixed","direct",10,20]
["mixed","r-mixed","proxied",25,5]
["other","","overflow",63,42]
["tie","r-a","proxied",30,10]`)
				meterEqual(t, "all evicted class rows are folded back into their original hour", f.rows(routeHourly), `["00","mixed","r-mixed","direct",10,20]
["00","mixed","r-mixed","proxied",25,5]
["00","other","","overflow",53,12]
["01","big","r-big","proxied",60,20]
["01","other","","overflow",10,30]
["01","tie","r-a","proxied",30,10]`)
				h := history{initialDaily: f.rows("SELECT * FROM usage_daily"), initialHourly: f.rows("SELECT * FROM usage_hourly")}

				conns[0].Upload += tt.laterUp
				conns[0].Download += tt.laterDown
				now := meterMonday.Add(2 * time.Hour)
				tick(now)
				if tt.laterUp+tt.laterDown < 40 {
					meterEqual(t, "folded 25 historical bytes cannot promote 30 new bytes", f.rows(routeDaily), `["big","r-big","proxied",60,20]
["mixed","r-mixed","direct",10,20]
["mixed","r-mixed","proxied",25,5]
["other","","overflow",85,50]
["tie","r-a","proxied",30,10]`)
					meterEqual(t, "only new bytes enter this hour's overflow", f.rows(routeHourly), `["00","mixed","r-mixed","direct",10,20]
["00","mixed","r-mixed","proxied",25,5]
["00","other","","overflow",53,12]
["01","big","r-big","proxied",60,20]
["01","other","","overflow",10,30]
["01","tie","r-a","proxied",30,10]
["02","other","","overflow",22,8]`)
				} else {
					meterEqual(t, "re-entry uses only the 50 new bytes and drops the previous minimum", f.rows(routeDaily), `["big","r-big","proxied",60,20]
["low","r-low","proxied",38,12]
["mixed","r-mixed","direct",10,20]
["mixed","r-mixed","proxied",25,5]
["other","","overflow",93,52]`)
					meterEqual(t, "old low bytes stay folded and new low bytes have their own hour", f.rows(routeHourly), `["00","mixed","r-mixed","direct",10,20]
["00","mixed","r-mixed","proxied",25,5]
["00","other","","overflow",53,12]
["01","big","r-big","proxied",60,20]
["01","other","","overflow",40,40]
["02","low","r-low","proxied",38,12]`)
				}
				meterEqual(t, "exact retained route pair count", f.rows(`
					SELECT COUNT(*) FROM (
						SELECT dim_key, registration_id FROM usage_daily
						WHERE dimension = 'route' AND traffic_class != 'overflow' GROUP BY dim_key, registration_id
					)`), "[3]")
				meterEqual(t, "daily and hourly physical row bounds (one overflow plus up to three classes per pair)", f.rows(`
					SELECT dimension, COUNT(*) FROM usage_daily WHERE dimension != 'total'
					GROUP BY utc_day, dimension HAVING COUNT(*) > ?
					UNION ALL
					SELECT dimension, COUNT(*) FROM usage_hourly WHERE dimension != 'total'
					GROUP BY bucket_hour, dimension HAVING COUNT(*) > ?`, 3*capacity+1, 3*capacity+1), "")
				meterEqual(t, "raw quota retains lifetime bytes independently of folding", f.rows(`
					SELECT registration_id, local_proxied_upload, local_proxied_download FROM quota_accumulators`),
					fmt.Sprintf(`["r-0",10,30]
["r-a",30,10]
["r-b",35,5]
["r-big",60,20]
["r-low",%d,%d]
["r-mixed",25,5]`, 16+tt.laterUp, 4+tt.laterDown))
				ctx := context.Background()
				if err := SyncRouteInventorySnapshot(ctx, f.store, []RouteInventoryEntry{{
					RouteName: "external", RouteType: "external", Status: "ready",
				}}, now); err != nil {
					t.Fatal(err)
				}
				got := f.usage(UsageQueryOptions{Now: now, By: "route"})
				up, down := int64(188+tt.laterUp), int64(97+tt.laterDown)
				meterEqual(t, "daily totals conserve both directions and classes", got.Totals, UsageTotals{
					UploadBytes: up, DownloadBytes: down, TotalBytes: up + down, ProxiedBytes: up + down - 35, DirectBytes: 35,
				})
				meterEqual(t, "hourly totals conserve both directions across all hours", f.rows(`
					SELECT substr(bucket_hour, 12, 2), SUM(upload_bytes), SUM(download_bytes) FROM usage_hourly
					WHERE dimension = 'total' GROUP BY bucket_hour`), fmt.Sprintf(`["00",88,37]
["01",100,60]
["02",%d,%d]`, tt.laterUp, tt.laterDown))
				meterEqual(t, "overflow is disclosed on query", got.Window.OverflowTruncated, true)
				var external []UsageItem
				for _, item := range got.Items {
					if item.Key == "external" {
						external = append(external, item)
					}
				}
				meterEqual(t, "external route is projected with explicit unknown bytes", external, []UsageItem{{
					Key: "external", TrafficClass: "unknown", TelemetryStatus: "unknown", Reason: "external_route",
				}})
				meterEqual(t, "unknown traffic class never exists in storage", f.rows(`
					SELECT (SELECT COUNT(*) FROM usage_daily WHERE traffic_class = 'unknown'),
					       (SELECT COUNT(*) FROM usage_hourly WHERE traffic_class = 'unknown')`), "[0,0]")
				h.finalDaily, h.finalHourly = f.rows("SELECT * FROM usage_daily"), f.rows("SELECT * FROM usage_hourly")
				return h
			}
			var forward, reverse history
			t.Run("forward", func(t *testing.T) { forward = run(t, false) })
			t.Run("reverse", func(t *testing.T) { reverse = run(t, true) })
			meterEqual(t, "forward and reverse input produce byte-identical daily and hourly rows", reverse, forward)
		})
	}
}

func TestV2UnitMeterQueryRetentionPreservesQuotaGapEvidence(t *testing.T) {
	now := meterMonday
	baseline := now.AddDate(0, 0, -120)
	start := baseline.Add(-2 * time.Second)
	f := newMeterFixture(t, start)
	f.tick(start, 0, 0)
	for i := 1; i <= 3; i++ {
		f.rec.MarkControllerUnreachable()
		f.tick(start.Add(time.Duration(i)*time.Second), uint64(i), 0)
	}
	ctx := context.Background()
	if err := PruneRetention(ctx, f.store, f.input.MeteringCfg, now, &baseline); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "quota replay retains closed gaps ending at or after the unacknowledged baseline", f.rows(`
		SELECT end_at FROM telemetry_gaps`), fmt.Sprintf("[%q]\n[%q]", FormatTimestamp(baseline), FormatTimestamp(baseline.Add(time.Second))))
	if err := PruneRetention(ctx, f.store, f.input.MeteringCfg, now, nil); err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "ordinary daily cutoff applies after acknowledgement", f.rows("SELECT * FROM telemetry_gaps"), "")
}

func TestV2UnitMeterQueryRetentionAndMonthlyComparisons(t *testing.T) {
	for _, day := range []struct {
		name               string
		now, previousStart time.Time
		currentStart       time.Time
	}{
		{"march_31", time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC),
			time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)},
		{"january_1", time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
			time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	} {
		for _, tt := range []struct {
			name          string
			daily, hourly int
			override      bool
		}{{"default", 93, 7, false}, {"configured", 62, 2, true}} {
			t.Run(day.name+"/"+tt.name, func(t *testing.T) {
				var cfg store.Config
				if tt.override {
					cfg.Metering = &store.MeteringConfig{RetentionDailyDays: &tt.daily, RetentionHourlyDays: &tt.hourly}
				}
				effective := cfg.EffectiveMetering()
				meterEqual(t, "effective retention days", [2]int{effective.RetentionDailyDays, effective.RetentionHourlyDays},
					[2]int{tt.daily, tt.hourly})
				start := day.now.AddDate(0, 0, -120)
				f := newMeterFixture(t, start)
				f.input.MeteringCfg = effective
				f.tick(start, 0, 0)
				dailyFloor := day.now.Truncate(24*time.Hour).AddDate(0, 0, -tt.daily)
				hourlyFloor := day.now.AddDate(0, 0, -tt.hourly)
				monthStart := time.Date(day.now.Year(), day.now.Month(), 1, 0, 0, 0, 0, time.UTC)
				samples := []time.Time{
					dailyFloor.Add(-time.Second), dailyFloor, hourlyFloor.Add(-time.Second), hourlyFloor,
					day.currentStart.Add(-time.Hour), monthStart.Add(-time.Hour), day.now,
				}
				slices.SortFunc(samples, time.Time.Compare)
				for i, at := range samples {
					f.tick(at, uint64(i+1), 0)
				}

				ctx := context.Background()
				if err := PruneRetention(ctx, f.store, effective, day.now, nil); err != nil {
					t.Fatal(err)
				}
				daily, hourly := FormatUTCDay(dailyFloor), FormatHourBucket(hourlyFloor)
				meterEqual(t, "prune expired daily buckets and retain cutoff day", f.rows(`
					SELECT utc_day, upload_bytes FROM usage_daily
					WHERE dimension = 'total' AND utc_day <= ?`, daily), fmt.Sprintf("[%q,1]", daily))
				meterEqual(t, "prune expired hourly buckets and retain cutoff hour", f.rows(`
					SELECT bucket_hour, upload_bytes FROM usage_hourly
					WHERE dimension = 'total' AND bucket_hour <= ?`, hourly), fmt.Sprintf("[%q,1]", hourly))
				meterEqual(t, "retain tick detail exactly at the hourly cutoff", f.rows(`
					SELECT MIN(observed_at) FROM meter_ticks`), fmt.Sprintf("[%q]", FormatTimestamp(hourlyFloor)))
				meterEqual(t, "both retention coverage boundaries are persisted", f.rows(`
					SELECT retention_daily_floor, detail_coverage_floor FROM snapshot_meta`),
					fmt.Sprintf("[%q,%q]", daily, FormatTimestamp(hourlyFloor)))

				got := f.usage(UsageQueryOptions{Window: "month", Compare: true, Now: day.now})
				if got.Comparison == nil {
					t.Fatal("missing monthly comparison")
				}
				previousCoverage, previousBytes := "complete", int64(1)
				if day.name == "march_31" && tt.override {
					previousCoverage, previousBytes = "incomplete", 2
				}
				currentBytes := int64(1)
				if day.name == "january_1" {
					currentBytes = 3
				}
				meterEqual(t, "current completed month remains complete", got.Comparison.CurrentCompleted, UsageCompletedPeriod{
					StartAt: FormatWireTimestamp(day.currentStart), EndAt: FormatWireTimestamp(monthStart),
					UploadBytes: currentBytes, TotalBytes: currentBytes, Coverage: "complete",
				})
				meterEqual(t, "previous month reports retained bytes and retention truncation", got.Comparison.PreviousCompleted,
					UsageCompletedPeriod{
						StartAt: FormatWireTimestamp(day.previousStart), EndAt: FormatWireTimestamp(day.currentStart),
						UploadBytes: previousBytes, TotalBytes: previousBytes, Coverage: previousCoverage,
					})
				meterEqual(t, "month-to-month delta uses retained totals", got.Comparison.DeltaBytes, currentBytes-previousBytes)
			})
		}
	}
}

func TestV2UnitMeterQueryStaleOfflineImage(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	mon := meterMonday
	tue, wed := mon.AddDate(0, 0, 1), mon.AddDate(0, 0, 2)
	stop := mon.Add(14 * time.Hour)
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core: CoreIdentity{BootID: "boot", PID: 123, Starttime: 1, CoreStartedAt: mon}, ProvenanceKnown: true,
	}}
	f.tick(mon, 0, 0)
	f.tick(stop, 12, 34)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: stop, TruncateWAL: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reader, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || state != OfflineStateReady || reader == nil {
		t.Fatalf("open Monday offline image: state %v, err %v", state, err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	for _, now := range []time.Time{stop, stop.Add(time.Second)} {
		got := meterUsage(t, reader.DB(), UsageQueryOptions{Now: now, Source: "offline_snapshot"})
		coverage := "complete"
		if now.After(stop) {
			coverage = "incomplete"
		}
		meterEqual(t, "same-day offline verified boundary", got.Window.Coverage, coverage)
		meterEqual(t, "same-day measured bytes remain visible", got.Totals.TotalBytes, int64(46))
	}
	got := meterUsage(t, reader.DB(), UsageQueryOptions{Now: wed.Add(time.Hour), Source: "offline_snapshot", Compare: true})
	observedAt := FormatWireTimestamp(stop)
	meterEqual(t, "offline snapshot latest observation and publication", [2]*string{got.LatestObservedAt, got.PublishedAt},
		[2]*string{&observedAt, &observedAt})
	meterEqual(t, "offline reader retains metering observations", got.HasObservations, true)
	meterEqual(t, "Wednesday starts beyond verified coverage", got.Window, UsageWindow{
		Kind: "day", StartAt: FormatWireTimestamp(wed), EndAt: FormatWireTimestamp(wed.AddDate(0, 0, 1)),
		Timezone: "UTC", Coverage: "incomplete",
	})
	meterEqual(t, "Wednesday has no measured bytes", got.Totals, UsageTotals{})
	if got.Comparison == nil {
		t.Fatal("missing stale offline comparison")
	}
	meterEqual(t, "completed Tuesday is beyond the verified upper bound", got.Comparison.CurrentCompleted, UsageCompletedPeriod{
		StartAt: FormatWireTimestamp(tue), EndAt: FormatWireTimestamp(wed), Coverage: "incomplete",
	})
	meterEqual(t, "Monday ended after last observation despite measured data", got.Comparison.PreviousCompleted, UsageCompletedPeriod{
		StartAt: FormatWireTimestamp(mon), EndAt: FormatWireTimestamp(tue), Coverage: "incomplete",
		UploadBytes: 12, DownloadBytes: 34, TotalBytes: 46,
	})
}

func TestV2UnitMeterQueryPerViewObservations(t *testing.T) {
	opts := UsageQueryOptions{Now: meterMonday.Add(time.Hour), Compare: true}
	t.Run("fresh_home", func(t *testing.T) {
		got := meterUsage(t, nil, opts)
		meterEqual(t, "fresh home has no usage observations", got.HasObservations, false)
		meterEqual(t, "fresh home has no commit or observation timestamps", got.CommitSeq, (*uint64)(nil))
		meterEqual(t, "fresh home latest usage observation", got.LatestObservedAt, (*string)(nil))
		meterEqual(t, "fresh home window classification", got.Window.Coverage, "incomplete")
		meterEqual(t, "fresh home has no measured totals", got.Totals, UsageTotals{})
		meterEqual(t, "fresh home uses empty arrays", got.OverlappingGaps, []UsageGap{})
		meterEqual(t, "fresh home uses empty items", got.Items, []UsageItem{})
	})

	t.Run("health_only", func(t *testing.T) {
		f := newMeterFixture(t, meterMonday)
		ctx := context.Background()
		db := f.store.WriterDB()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `INSERT INTO subscription_health_state
			(registration_id, subscription_name, source_type, has_valid_cache, last_status, updated_at)
			VALUES ('health-reg', 'health-sub', 'online', 0, 'refresh_failed', ?)`, FormatTimestamp(opts.Now)); err != nil {
			t.Fatal(err)
		}
		seq, err := BumpCommitSeqTx(ctx, tx, &opts.Now, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "health-only database has global observations but no metering timestamps", f.rows(`
			SELECT has_observations, metering_started_at, metering_last_observed_at FROM snapshot_meta`), "[1,null,null]")
		got := f.usage(opts)
		wantSeq := uint64(seq)
		meterEqual(t, "health commit remains visible in usage metadata", got.CommitSeq, &wantSeq)
		meterEqual(t, "global observations do not fabricate usage observations", got.HasObservations, false)
		meterEqual(t, "global latest timestamp does not leak into usage view", got.LatestObservedAt, (*string)(nil))
		meterEqual(t, "health-only usage coverage", got.Window.Coverage, "incomplete")
		meterEqual(t, "health-only has no measured totals", got.Totals, UsageTotals{})
	})

	t.Run("partial_initial_day", func(t *testing.T) {
		at := opts.Now
		f := newMeterFixture(t, at)
		f.tick(at, 0, 0)
		next := at.Add(time.Second)
		f.tick(next, 2, 3)
		got := f.usage(UsageQueryOptions{Now: next})
		latest := FormatWireTimestamp(next)
		meterEqual(t, "partial day still has usage observations", got.HasObservations, true)
		meterEqual(t, "usage last observation", got.LatestObservedAt, &latest)
		meterEqual(t, "initial partial day is incomplete", got.Window.Coverage, "incomplete")
		meterEqual(t, "partial day retains measured bytes", got.Totals.TotalBytes, int64(5))
	})

	t.Run("disabled", func(t *testing.T) {
		f := newMeterFixture(t, meterMonday)
		f.tick(meterMonday, 0, 0)
		f.tick(opts.Now, 2, 3)
		meterEqual(t, "day would otherwise be complete", f.usage(opts).Window.Coverage, "complete")
		disabled := false
		cfg := store.Config{Metering: &store.MeteringConfig{Enabled: &disabled}}
		if err := f.store.SyncMonitoringConfig(context.Background(), cfg, opts.Now); err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "metering disabled flag persisted", f.rows("SELECT metering_enabled FROM monitoring_config_snapshot"), "[0]")
		got := f.usage(opts)
		meterEqual(t, "disabling metering preserves prior observations", got.HasObservations, true)
		meterEqual(t, "disabled view retains measured data", got.Totals.TotalBytes, int64(5))
		meterEqual(t, "disabled view cannot certify complete usage", got.Window.Coverage, "incomplete")
	})

	t.Run("before_retention_floor", func(t *testing.T) {
		f := newMeterFixture(t, meterMonday)
		f.tick(meterMonday, 0, 0)
		f.tick(opts.Now, 2, 3)
		recent := opts.Now.AddDate(0, 0, 100)
		f.tick(recent, 2, 3)
		meterEqual(t, "selected day was fully observed before pruning", f.usage(opts).Window.Coverage, "complete")
		if err := PruneRetention(context.Background(), f.store, f.input.MeteringCfg, recent, nil); err != nil {
			t.Fatal(err)
		}
		got := f.usage(opts)
		latest := FormatWireTimestamp(recent)
		meterEqual(t, "pre-retention period still reports view-level observations", got.HasObservations, true)
		meterEqual(t, "pre-retention period reports view-level latest timestamp", got.LatestObservedAt, &latest)
		meterEqual(t, "pre-retention coverage is incomplete", got.Window.Coverage, "incomplete")
		meterEqual(t, "pruned bytes are absent", got.Totals, UsageTotals{})
	})
}

func TestV2UnitMeterReconcileExplicitStopRecordsUnverifiedTail(t *testing.T) {
	for _, offset := range []time.Duration{time.Minute, -time.Second} {
		t.Run(offset.String(), func(t *testing.T) {
			ctx := context.Background()
			start := meterMonday
			last := start.Add(time.Minute)
			f := newMeterFixture(t, start)
			f.tick(start, 0, 0)
			f.tick(last, 0, 0)
			quotaInstall(t, f.store.WriterDB(), last)
			stop := last.Add(offset)
			if err := f.rec.CloseActiveSegment(ctx, "core_stopped", stop); err != nil {
				t.Fatal(err)
			}
			if err := f.rec.CloseActiveSegment(ctx, "core_stopped", stop); err != nil {
				t.Fatal(err)
			}
			end := last.Add(max(0, offset))
			meterEqual(t, "explicit stop marks the segment tail unknown", f.rows(`
				SELECT end_reason, unseen_tail_unknown, last_sample_at, ended_at FROM metering_segments`),
				fmt.Sprintf(`["core_stopped",1,%q,%q]`, FormatTimestamp(last), FormatTimestamp(stop)))
			wantGaps := fmt.Sprintf(`[%q,%q,"core_replaced_tail",0,0,null,null]`, FormatTimestamp(stop.Add(-max(0, offset))), FormatTimestamp(stop))
			gapCount := 1
			if offset < 0 {
				wantGaps += "\n" + fmt.Sprintf(`[%q,%q,"clock_step",0,0,null,null]`, FormatTimestamp(stop), FormatTimestamp(last))
				gapCount++
			}
			meterEqual(t, "idempotent stop records ordered gaps with no known bytes", f.rows(`
				SELECT start_at, end_at, reason, continuous_upload, continuous_download, gap_upload_bytes, gap_download_bytes
				FROM telemetry_gaps`), wantGaps)
			quotaAssertLocal(t, f.store.WriterDB(), 0, 0, true)
			meta, err := ReadSnapshotMeta(ctx, f.store.WriterDB())
			if err != nil {
				t.Fatal(err)
			}
			lastStamp := FormatTimestamp(last)
			meterEqual(t, "stop does not certify further samples", meta.MeteringLastObservedAt, &lastStamp)

			restart := end.Add(time.Minute)
			f.input.Core.Starttime++
			f.input.Core.CoreStartedAt = restart
			f.tick(restart, 0, 0)
			got := f.usage(UsageQueryOptions{Now: restart})
			meterEqual(t, "new core keeps the closed core's gaps", len(got.OverlappingGaps), gapCount)
			meterEqual(t, "usage coverage after restart", got.Window.Coverage, "incomplete")
		})
	}
}

func TestV2UnitMeterImportPendingStopReplay(t *testing.T) {
	ctx := context.Background()
	start := meterMonday
	last, stop := start.Add(12*time.Hour), start.Add(11*time.Hour+time.Nanosecond)
	f := newMeterFixture(t, start)
	f.tick(start, 0, 0)
	f.tick(last, 0, 0)
	if err := f.store.PublishReadOnlySnapshot(ctx, PublishOptions{Now: last}); err != nil {
		t.Fatal(err)
	}
	state, db := f.store.StateRoot(), f.store.WriterDB()
	core := f.input.Core
	event := store.PendingStopEvent{
		TxID: "0000000000000001", BootID: core.BootID, PID: core.PID, Starttime: core.Starttime,
		StoppedAt: stop.Format(time.RFC3339Nano),
	}
	writeHandoff := func() {
		t.Helper()
		if err := store.WritePendingStopEvent(state, event); err != nil {
			t.Fatal(err)
		}
	}
	assertReplay := func(want int) {
		t.Helper()
		got, err := ImportPendingStops(ctx, state, f.store)
		if err != nil {
			t.Fatal(err)
		}
		meterEqual(t, "newly closed segments", got, want)
		pending, err := store.ListPendingStopEvents(state)
		if err != nil || len(pending) != 0 {
			t.Fatalf("pending stop handoffs after replay = %v, %v", pending, err)
		}
	}
	writeHandoff()
	before := f.state()
	quotaExec(t, db, `CREATE TRIGGER reject_stop_gap BEFORE INSERT ON telemetry_gaps
		BEGIN SELECT RAISE(ABORT, 'stop gap fixture failure'); END`)
	if count, err := ImportPendingStops(ctx, state, f.store); count != 0 || err == nil {
		t.Fatalf("failed SQLite write returned %d, %v", count, err)
	}
	meterEqual(t, "failed stop leaves SQLite unchanged", f.state(), before)
	if pending, err := store.ListPendingStopEvents(state); err != nil || len(pending) != 1 {
		t.Fatalf("pending stop handoff after failed write = %v, %v", pending, err)
	}
	quotaExec(t, db, "DROP TRIGGER reject_stop_gap")

	assertReplay(1)
	meterEqual(t, "confirmed stop marks snapshot dirty", f.store.IsDirty(), true)
	meterEqual(t, "stop bumps commit sequence", f.rows("SELECT commit_seq FROM snapshot_meta"), "[3]")
	meterEqual(t, "confirmed stop closes matching segment", f.rows(`
		SELECT end_reason, unseen_tail_unknown, ended_at FROM metering_segments WHERE segment_id = 1`),
		fmt.Sprintf(`["core_stopped",1,%q]`, FormatTimestamp(stop)))
	assertGap := func() {
		t.Helper()
		stopStamp, lastStamp := FormatTimestamp(stop), FormatTimestamp(last)
		meterEqual(t, "replayed stop records the clock step and zero-length stop tail", f.rows(`
			SELECT segment_id, start_at, end_at, reason FROM telemetry_gaps`),
			fmt.Sprintf("[1,%q,%q,\"core_replaced_tail\"]\n[1,%q,%q,\"clock_step\"]", stopStamp, stopStamp, stopStamp, lastStamp))
	}
	assertGap()

	closed := f.state()
	writeHandoff() // Simulate a crash after SQLite commit and before unlink.
	assertReplay(0)
	meterEqual(t, "replay keeps ended_at and commit sequence", f.state(), closed)

	restart := stop.Add(2 * time.Hour)
	f.input.Core.Starttime++
	f.input.Core.CoreStartedAt = restart
	f.tick(restart, 0, 0)
	assertGap()
	replacement := f.state()
	writeHandoff()
	assertReplay(0)
	meterEqual(t, "old stop leaves replacement segment unchanged", f.state(), replacement)
	meterEqual(t, "replacement is still open", f.rows(`
		SELECT starttime, end_reason, ended_at FROM metering_segments WHERE segment_id = 2`), `[2,"",null]`)
}

func TestV2UnitMeterImportPendingStopBeforeFirstSample(t *testing.T) {
	ctx := context.Background()
	start := meterMonday
	f := newMeterFixture(t, start)
	state, db := f.store.StateRoot(), f.store.WriterDB()
	core := f.input.Core
	quotaExec(t, db, `INSERT INTO metering_segments (boot_id, pid, starttime, core_started_at,
		started_at, last_sample_at, checkpoint_seq, last_upload_total, last_download_total,
		upload_hwm, download_hwm, upload_continuous, download_continuous)
		VALUES (?, ?, ?, ?, ?, '', 0, 0, 0, 0, 0, 1, 1)`,
		core.BootID, core.PID, core.Starttime, FormatTimestamp(start), FormatTimestamp(start))
	stop := start.Add(-time.Second)
	if err := store.WritePendingStopEvent(state, store.PendingStopEvent{
		TxID: "0000000000000001", BootID: core.BootID, PID: core.PID, Starttime: core.Starttime,
		StoppedAt: stop.Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}
	if count, err := ImportPendingStops(ctx, state, f.store); count != 1 || err != nil {
		t.Fatalf("replay stop returned %d, %v", count, err)
	}
	stopStamp, startStamp := FormatTimestamp(stop), FormatTimestamp(start)
	meterEqual(t, "stop before the first sample preserves the confirmed stop and segment start", f.rows(`
		SELECT s.ended_at, g.start_at, g.end_at, g.reason
		FROM metering_segments AS s JOIN telemetry_gaps AS g USING (segment_id)`),
		fmt.Sprintf("[%q,%q,%q,\"core_replaced_tail\"]\n[%q,%q,%q,\"clock_step\"]", stopStamp, stopStamp, stopStamp, stopStamp, stopStamp, startStamp))
}

func TestV2UnitMeterReconcileLateDimensionsPreserveEarlierUnknownUsage(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	start := meterMonday
	f := meterFixture{t, s, NewReconciler(s), TickInput{
		Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: start},
		ProvenanceKnown: true, MeteringCfg: (store.Config{}).EffectiveMetering(),
	}}
	conn := meterConn("c", start, 0, 0)
	conn.ProcessName, conn.Domain, conn.NodeName = "unknown", "unknown", "unknown"
	f.tick(start, 0, 0, conn)
	conn.Upload, conn.Domain = 7, ""
	f.tick(start.Add(time.Second), 7, 0, conn)
	conn.Upload, conn.ProcessName, conn.Domain, conn.NodeName = 18, "resolved-process", "resolved.invalid", "resolved-node"
	conn.RouteName, conn.SubscriptionName, conn.RegistrationID, conn.TrafficClass = "other", "other", "other", "direct"
	now := start.Add(2 * time.Second)
	f.tick(now, 18, 0, conn)
	meterEqual(t, "new dimensions preserve existing bindings", f.rows(`
		SELECT route_name, subscription_name, registration_id, traffic_class, process_name, domain, node_name
		FROM conn_checkpoints`), `["old-route","old-sub","old-registration","proxied","resolved-process","resolved.invalid","resolved-node"]`)

	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for dimension, key := range map[string]string{"process": "resolved-process", "domain": "resolved.invalid", "node": "resolved-node"} {
		opts := UsageQueryOptions{By: dimension, Now: now}
		live, offline := f.usage(opts), meterUsage(t, r.DB(), opts)
		meterEqual(t, dimension+" live/offline rows", live.Items, offline.Items)
		meterEqual(t, dimension+" usage", live.Items, []UsageItem{
			{Key: key, TrafficClass: "proxied", TelemetryStatus: "measured", UploadBytes: meterBytes(11), DownloadBytes: meterBytes(0), TotalBytes: meterBytes(11)},
			{Key: "unknown", TrafficClass: "unknown", TelemetryStatus: "unknown", UploadBytes: meterBytes(7), DownloadBytes: meterBytes(0), TotalBytes: meterBytes(7)},
		})
	}
}
