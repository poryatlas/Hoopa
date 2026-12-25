package meter

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV2UnitMeterDBSchemaTablesIndexesAndChecks(t *testing.T) {
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	db := s.WriterDB()

	wantTables := []string{
		"snapshot_meta",
		"monitoring_config_snapshot",
		"route_inventory_snapshot",
		"pool_inventory_snapshot",
		"subscription_health_state",
		"metering_segments",
		"conn_checkpoints",
		"telemetry_gaps",
		"meter_ticks",
		"usage_hourly",
		"usage_daily",
		"usage_pool_hourly",
		"usage_pool_daily",
		"publication_provenance",
		"quota_ingest_cursors",
		"quota_snapshots",
		"quota_accumulators",
		"outage_state",
		"outage_rounds",
		"incidents",
		"incident_observations",
		"events",
		"channel_deliveries",
	}

	gotTables := map[string]bool{}
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		gotTables[name] = true
	}
	rows.Close()

	if len(gotTables) != len(wantTables) {
		t.Fatalf("expected exactly %d SQLite tables, got %d (%v)", len(wantTables), len(gotTables), gotTables)
	}
	for _, tbl := range wantTables {
		if !gotTables[tbl] {
			t.Fatalf("missing required table %q", tbl)
		}
	}

	// Verify partial unique indexes idx_incidents_open and idx_events_occ_transition exist.
	for _, idx := range []string{"idx_incidents_open", "idx_events_occ_transition"} {
		var found string
		if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name = ?`, idx).Scan(&found); err != nil {
			t.Fatalf("missing required index %q: %v", idx, err)
		}
	}

	// Verify 4-value traffic_class CHECK rejects 'unknown' on both usage_hourly and usage_daily.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO usage_hourly (bucket_hour, dimension, dim_key, traffic_class, registration_id, upload_bytes, download_bytes)
		VALUES ('2026-05-01T00:00:00.000000000Z', 'route', 'ext-r', 'unknown', '', 1, 2)
	`); err == nil {
		t.Fatal("usage_hourly must reject traffic_class='unknown'")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO usage_daily (utc_day, dimension, dim_key, traffic_class, registration_id, upload_bytes, download_bytes)
		VALUES ('2026-05-01', 'route', 'ext-r', 'unknown', '', 1, 2)
	`); err == nil {
		t.Fatal("usage_daily must reject traffic_class='unknown'")
	}
}

func TestV2UnitMeterDBFixedWidthTimestampOrderingAndRestartPersistence(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	stateRoot, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer stateRoot.Close()

	ctx := context.Background()
	s1, err := Open(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}

	// Whole-second boundary sort check in SQLite TEXT ordering.
	tWhole := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	tFrac := time.Date(2026, 5, 1, 0, 0, 0, 100000000, time.UTC)
	sWhole := FormatTimestamp(tWhole)
	sFrac := FormatTimestamp(tFrac)
	if len(sWhole) != 30 || len(sFrac) != 30 || !(sWhole < sFrac) {
		t.Fatalf("fixed-width UTC timestamp ordering broken: %q vs %q", sWhole, sFrac)
	}
	var sqlLess int
	if err := s1.WriterDB().QueryRowContext(ctx, `SELECT ? < ?`, sWhole, sFrac).Scan(&sqlLess); err != nil || sqlLess != 1 {
		t.Fatalf("SQLite TEXT comparison failed at whole-second boundary: %q < %q -> %d (err=%v)", sWhole, sFrac, sqlLess, err)
	}

	// Populate snapshot_meta fields, close, reopen, and assert every field is preserved.
	if _, err := s1.WriterDB().ExecContext(ctx, `
		UPDATE snapshot_meta
		SET commit_seq = 42,
		    has_observations = 1,
		    latest_observed_at = ?,
		    metering_started_at = ?,
		    metering_last_observed_at = ?,
		    detail_coverage_floor = ?,
		    retention_daily_floor = '2026-02-01'
		WHERE id = 1
	`, sFrac, sWhole, sFrac, sWhole); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(ctx, stateRoot)
	if err != nil {
		t.Fatalf("reopen populated telemetry.db: %v", err)
	}
	defer s2.Close()

	meta, err := ReadSnapshotMeta(ctx, s2.WriterDB())
	if err != nil {
		t.Fatal(err)
	}
	if meta.CommitSeq != 42 || !meta.HasObservations ||
		meta.LatestObservedAt == nil || *meta.LatestObservedAt != sFrac ||
		meta.MeteringStartedAt == nil || *meta.MeteringStartedAt != sWhole ||
		meta.MeteringLastObservedAt == nil || *meta.MeteringLastObservedAt != sFrac ||
		meta.DetailCoverageFloor == nil || *meta.DetailCoverageFloor != sWhole ||
		meta.RetentionDailyFloor == nil || *meta.RetentionDailyFloor != "2026-02-01" {
		t.Fatalf("populated restart clobbered snapshot_meta: %+v", meta)
	}

	// 128-bit quota threshold boundary check (exact integer vs float rounding).
	// used=7999999999999999, total=10000000000000000 -> 79.99999999999999% (< 80% warning!).
	if CompareQuotaThreshold(7999999999999999, 10000000000000000, 80) {
		t.Fatal("128-bit threshold falsely triggered 80% on 79.99999999999999%")
	}
	if !CompareQuotaThreshold(8000000000000000, 10000000000000000, 80) {
		t.Fatal("128-bit threshold missed exact 80%")
	}
	if _, err := AddInt64Checked(math.MaxInt64, 1); err == nil {
		t.Fatal("AddInt64Checked did not reject overflow")
	}
}

func TestV2UnitMeterDBMissingSnapshotMetaRejectsExistingHistory(t *testing.T) {
	f := newMeterFixture(t, meterMonday)
	f.tick(meterMonday, 0, 0)
	quotaExec(t, f.store.WriterDB(), `DELETE FROM snapshot_meta`)
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := Open(ctx, f.store.StateRoot())
	if s != nil || !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
		t.Fatalf("open existing DB without snapshot metadata = %v, %v", s, err)
	}
	db, err := sql.Open("sqlite", sqliteFileURI(f.store.dbPath, "mode=ro"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	meterEqual(t, "missing metadata was not initialized", meterRows(t, db, "SELECT COUNT(*) FROM snapshot_meta"), "[0]")
	meterEqual(t, "metering history is intact", meterRows(t, db, "SELECT COUNT(*) FROM meter_ticks"), "[1]")
}

func TestV2UnitMeterDBRetriesFirstInitialization(t *testing.T) {
	for _, tc := range []struct {
		name, ddl string
		corrupt   bool
	}{
		{name: "wal_header_only"},
		{name: "populated_without_metadata", ddl: "CREATE TABLE dummy (x INT)"},
		{name: "user_table_with_sqlite_like_name", ddl: "CREATE TABLE sqliteExtra (x INT)"},
		{name: "invalid_sqlite_header", corrupt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root, err := store.OpenRoot(paths.StateDir, true)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			path := filepath.Join(paths.StateDir, TelemetryDBFile)
			if tc.corrupt {
				if err := os.WriteFile(path, []byte("invalid SQLite header"), store.PrivateFileMode); err != nil {
					t.Fatal(err)
				}
			} else {
				db, err := sql.Open("sqlite", sqliteFileURI(path))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				quotaExec(t, db, "PRAGMA journal_mode = WAL")
				if tc.ddl != "" {
					quotaExec(t, db, tc.ddl)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			info, err := os.Stat(path)
			if err != nil || info.Size() == 0 {
				t.Fatalf("expected a nonempty database file before Open: %v, %v", info, err)
			}

			s, err := Open(ctx, root)
			if s != nil {
				defer s.Close()
			}
			if tc.ddl != "" || tc.corrupt {
				if s != nil || !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
					t.Fatalf("expected corrupt telemetry error, got store=%v, err=%v", s, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("retry initialization of WAL-only database: %v", err)
			}
			meta, err := ReadSnapshotMeta(ctx, s.WriterDB())
			if err != nil || meta.CommitSeq != 0 || meta.HasObservations {
				t.Fatalf("initial snapshot metadata = %+v, %v", meta, err)
			}
			if _, err := QueryHealth(ctx, s.WriterDB(), HealthQueryOptions{Now: meterMonday}); err != nil {
				t.Fatal(err)
			}
			meterEqual(t, "initial usage totals", meterUsage(t, s.WriterDB(), UsageQueryOptions{Now: meterMonday}).Totals, UsageTotals{})
		})
	}
}

func TestV2UnitMeterDBIntervalConstraintsAndUpgrade(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "new"
		if legacy {
			name = "existing"
		}
		t.Run(name, func(t *testing.T) {
			s, _ := openTestMeterStore(t)
			ctx := context.Background()
			if legacy {
				db := s.WriterDB()
				quotaExec(t, db, "DROP TABLE meter_ticks")
				quotaExec(t, db, "DROP TABLE telemetry_gaps")
				ddl := strings.ReplaceAll(schemaDDL, ",\n\tCHECK (start_at <= end_at)", "")
				ddl = strings.ReplaceAll(ddl, ",\n\tCHECK (started_at <= observed_at)", "")
				quotaExec(t, db, ddl)
				for _, trigger := range []string{"telemetry_gaps_interval_insert", "telemetry_gaps_interval_update", "meter_ticks_interval_insert", "meter_ticks_interval_update"} {
					quotaExec(t, db, "DROP TRIGGER "+trigger)
				}
				for _, column := range telemetryColumns {
					quotaExec(t, db, "ALTER TABLE "+column.table+" DROP COLUMN "+column.name)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := Open(ctx, s.StateRoot())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = reopened.Close() })
				s = reopened
			}
			f := meterFixture{t, s, NewReconciler(s), TickInput{
				Core:            CoreIdentity{BootID: "test", PID: 123, Starttime: 1, CoreStartedAt: meterMonday},
				ProvenanceKnown: true,
			}}
			f.tick(meterMonday, 0, 0)
			later, earlier := FormatTimestamp(meterMonday.Add(time.Second)), FormatTimestamp(meterMonday)
			db := s.WriterDB()
			for _, intervals := range []struct {
				insert, update string
			}{
				{`INSERT INTO telemetry_gaps (segment_id, start_at, end_at, reason, continuous_upload, continuous_download)
					VALUES (1, ?, ?, 'clock_step', 0, 0)`, `UPDATE telemetry_gaps SET start_at = ?, end_at = ?`},
				{`INSERT INTO meter_ticks (segment_id, started_at, observed_at, registration_id) VALUES (1, ?, ?, '')`,
					`UPDATE meter_ticks SET started_at = ?, observed_at = ?`},
			} {
				quotaExec(t, db, intervals.insert, earlier, earlier)
				quotaExec(t, db, intervals.update, later, later)
				for _, query := range []string{intervals.insert, intervals.update} {
					if _, err := db.Exec(query, later, earlier); err == nil {
						t.Fatalf("accepted reversed interval in %s", query)
					}
				}
			}
			for _, column := range telemetryColumns {
				var present int
				if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, column.table, column.name).Scan(&present); err != nil || present != 1 {
					t.Fatalf("column %s.%s after open = %d, %v", column.table, column.name, present, err)
				}
			}
		})
	}
}

func TestV2UnitMeterDBUpgradeRejectsStoredReversedIntervals(t *testing.T) {
	for _, tc := range []struct {
		table, check, insert string
	}{
		{"telemetry_gaps", "start_at <= end_at", `
			INSERT INTO telemetry_gaps (segment_id, start_at, end_at, reason, continuous_upload, continuous_download)
			VALUES (1, ?, ?, 'clock_step', 0, 0)`},
		{"meter_ticks", "started_at <= observed_at", `
			INSERT INTO meter_ticks (segment_id, started_at, observed_at, registration_id) VALUES (1, ?, ?, '')`},
	} {
		t.Run(tc.table, func(t *testing.T) {
			f := newMeterFixture(t, meterMonday)
			f.tick(meterMonday, 0, 0)
			db := f.store.WriterDB()
			quotaExec(t, db, "DROP TABLE "+tc.table)
			quotaExec(t, db, strings.Replace(schemaDDL, ",\n\tCHECK ("+tc.check+")", "", 1))
			quotaExec(t, db, "DROP TRIGGER "+tc.table+"_interval_insert")
			quotaExec(t, db, "DROP TRIGGER "+tc.table+"_interval_update")
			quotaExec(t, db, tc.insert, FormatTimestamp(meterMonday.Add(time.Minute)), FormatTimestamp(meterMonday))

			if err := f.store.Close(); err != nil {
				t.Fatal(err)
			}
			upgraded, err := Open(context.Background(), f.store.StateRoot())
			if upgraded != nil {
				upgraded.Close()
			}
			if upgraded != nil || !errors.Is(err, ErrTelemetrySnapshotCorrupt) ||
				!strings.Contains(err.Error(), "reversed interval in "+tc.table) {
				t.Fatalf("Open must reject existing reversed %s interval, got store=%v, err=%v", tc.table, upgraded, err)
			}
		})
	}
}
