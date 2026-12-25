package meter

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	TelemetryDBFile   = "telemetry.db"
	TelemetryRODBFile = "telemetry-ro.db"
)

// Store owns the daemon-exclusive live telemetry database (<state>/telemetry.db)
// with one serialized live writer (writerDB) and one dedicated read-only WAL
// backup source connection (backupReaderDB) serialized by roPublishSem so live
// writes can commit freely between Step(64) backup chunks.
type Store struct {
	stateRoot      *store.Root
	dbPath         string
	writerDB       *sql.DB
	backupReaderDB *sql.DB

	journalImportSem  chan struct{}
	journalCaptureSeq uint64 // guarded by journalImportSem

	roPublishSem chan struct{}
	dirtyMu      sync.Mutex
	roDirty      bool
	dirtyGen     uint64
	publishHooks *publishTestHooks
}

// Open opens or initializes <state>/telemetry.db (0600, WAL, synchronous=FULL,
// foreign_keys=ON, busy_timeout=5000, temp_store=MEMORY). It MUST ONLY be called
// by the daemon while holding .daemon.lock.
func Open(ctx context.Context, stateRoot *store.Root) (*Store, error) {
	if stateRoot == nil {
		return nil, errors.New("telemetry store requires a state root")
	}
	dbPath := filepath.Join(stateRoot.Path(), TelemetryDBFile)
	if err := ensurePrivateDBFile(stateRoot, TelemetryDBFile); err != nil {
		return nil, err
	}

	writerDSN := sqliteFileURI(dbPath,
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(FULL)",
		"_pragma=foreign_keys(ON)",
		"_pragma=busy_timeout(5000)",
		"_pragma=temp_store(MEMORY)",
	)
	writerDB, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open telemetry writer db: %w", err)
	}
	writerDB.SetMaxOpenConns(1)
	writerDB.SetMaxIdleConns(1)

	changed, err := initLiveDB(ctx, writerDB)
	if err != nil {
		_ = writerDB.Close()
		return nil, err
	}
	if migrated, err := ensurePoolScopeKinds(ctx, writerDB); err != nil {
		_ = writerDB.Close()
		return nil, err
	} else if migrated {
		changed = true
	}
	tightenWALSidecarModes(stateRoot)

	readerDSN := sqliteFileURI(dbPath,
		"mode=ro",
		"_pragma=query_only(ON)",
		"_pragma=busy_timeout(5000)",
		"_pragma=temp_store(MEMORY)",
	)
	backupReaderDB, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writerDB.Close()
		return nil, fmt.Errorf("open telemetry backup reader db: %w", err)
	}
	backupReaderDB.SetMaxOpenConns(1)
	backupReaderDB.SetMaxIdleConns(1)
	if err := backupReaderDB.PingContext(ctx); err != nil {
		_ = backupReaderDB.Close()
		_ = writerDB.Close()
		return nil, fmt.Errorf("ping telemetry backup reader db: %w", err)
	}

	s := &Store{
		stateRoot:        stateRoot,
		dbPath:           dbPath,
		writerDB:         writerDB,
		backupReaderDB:   backupReaderDB,
		journalImportSem: make(chan struct{}, 1),
		roPublishSem:     make(chan struct{}, 1),
	}
	if changed {
		s.MarkDirty()
	}
	return s, nil
}

func ensurePrivateDBFile(stateRoot *store.Root, name string) error {
	f, err := stateRoot.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err == nil {
		_ = f.Sync()
		_ = f.Close()
		return stateRoot.Sync()
	}
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	existing, err := stateRoot.OpenFile(name, os.O_RDWR)
	if err != nil {
		return err
	}
	return existing.Close()
}

func tightenWALSidecarModes(stateRoot *store.Root) {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := filepath.Join(stateRoot.Path(), TelemetryDBFile+suffix)
		_ = os.Chmod(path, store.PrivateFileMode)
	}
}

func sqliteFileURI(absPath string, params ...string) string {
	u := url.URL{Scheme: "file", Path: absPath}
	q := ""
	for i, p := range params {
		if i > 0 {
			q += "&"
		}
		q += p
	}
	u.RawQuery = q
	return u.String()
}

// initLiveDB returns whether startup initialized or repaired telemetry rows.
func initLiveDB(ctx context.Context, db *sql.DB) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		// The driver's connection pragmas can detect corruption before BEGIN.
		var sqliteErr *sqlite.Error
		if errors.As(err, &sqliteErr) {
			switch sqliteErr.Code() & 0xff {
			case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
				return false, fmt.Errorf("%w: open live telemetry schema: %w", ErrTelemetrySnapshotCorrupt, err)
			}
		}
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	// WAL setup can persist a SQLite header before the first schema commit.
	var tableCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*'
	`).Scan(&tableCount); err != nil {
		return false, fmt.Errorf("%w: read live telemetry schema: %w", ErrTelemetrySnapshotCorrupt, err)
	}
	if tableCount > 0 {
		var version int
		var commitSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT schema_version, commit_seq FROM snapshot_meta WHERE id = 1`).Scan(&version, &commitSeq); err != nil {
			return false, fmt.Errorf("%w: read live snapshot_meta: %w", ErrTelemetrySnapshotCorrupt, err)
		}
		if version != TelemetrySchemaVersion {
			return false, fmt.Errorf("unsupported telemetry schema_version %d (want %d)", version, TelemetrySchemaVersion)
		}
	}
	if _, err := tx.ExecContext(ctx, schemaDDL); err != nil {
		return false, fmt.Errorf("initialize telemetry schema: %w", err)
	}
	if tableCount == 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO snapshot_meta (id, schema_version, commit_seq, has_observations)
			VALUES (1, ?, 0, 0)
		`, TelemetrySchemaVersion); err != nil {
			return false, fmt.Errorf("initialize snapshot_meta: %w", err)
		}
		return true, tx.Commit()
	}
	if err := validateStoredIntervals(ctx, tx); err != nil {
		return false, err
	}

	var mutatedRows int64
	applyUpdate := func(query string) error {
		res, err := tx.ExecContext(ctx, query)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		mutatedRows += rows
		return err
	}
	for _, column := range telemetryColumns {
		exists, err := hasTelemetryColumn(ctx, tx, column.table, column.name)
		if err != nil {
			return false, err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE "+column.table+" ADD COLUMN "+column.name+" "+column.definition); err != nil {
				return false, fmt.Errorf("add %s.%s: %w", column.table, column.name, err)
			}
			if column.backfill != "" {
				if err := applyUpdate(column.backfill); err != nil {
					return false, fmt.Errorf("backfill %s.%s: %w", column.table, column.name, err)
				}
			}
		}
	}
	if err := applyUpdate(repairQuotaCoverage); err != nil {
		return false, fmt.Errorf("repair quota coverage: %w", err)
	}
	if err := applyUpdate(repairQuotaObservedAt); err != nil {
		return false, fmt.Errorf("repair quota observation time: %w", err)
	}
	if err := applyUpdate(repairOpenedExpiry); err != nil {
		return false, fmt.Errorf("repair opened expiry baseline: %w", err)
	}
	if mutatedRows > 0 {
		if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
			return false, fmt.Errorf("advance telemetry repair commit sequence: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return mutatedRows > 0, nil
}

// ensurePoolScopeKinds widens legacy outage_state/incidents/events CHECK
// constraints to allow scope_kind='pool' without losing any historical rows.
func ensurePoolScopeKinds(ctx context.Context, db *sql.DB) (migrated bool, retErr error) {
	needs := func(table string) (bool, error) {
		var ddl string
		err := db.QueryRowContext(ctx, `SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&ddl)
		if err != nil {
			return false, err
		}
		return ddl != "" && !strings.Contains(ddl, "'pool'"), nil
	}
	needOutage, err := needs("outage_state")
	if err != nil {
		return false, err
	}
	needIncidents, err := needs("incidents")
	if err != nil {
		return false, err
	}
	needEvents, err := needs("events")
	if err != nil {
		return false, err
	}
	if !needOutage && !needIncidents && !needEvents {
		return false, nil
	}
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return false, err
	}
	defer func() {
		if _, fkErr := db.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`); fkErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("re-enable foreign_keys: %w", fkErr))
		}
	}()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	if needOutage {
		for _, stmt := range []string{
			`CREATE TABLE outage_state_v2 (
				scope_kind TEXT NOT NULL CHECK (scope_kind IN ('route', 'subscription', 'pool')),
				scope_name TEXT NOT NULL,
				availability_state TEXT NOT NULL CHECK (availability_state IN ('healthy', 'degraded', 'outage', 'indeterminate', 'unknown', 'ineligible')),
				reason TEXT NOT NULL DEFAULT '',
				epoch_key TEXT NOT NULL DEFAULT '',
				candidate_digest TEXT NOT NULL DEFAULT '',
				current_candidate_digest TEXT NOT NULL DEFAULT '',
				consecutive_fail_rounds INTEGER NOT NULL DEFAULT 0,
				first_fail_round_at TEXT,
				last_fail_round_at TEXT,
				last_round_id INTEGER REFERENCES outage_rounds(round_id),
				last_probe_at TEXT,
				last_probed_state TEXT NOT NULL DEFAULT '',
				last_probed_reason TEXT NOT NULL DEFAULT '',
				PRIMARY KEY (scope_kind, scope_name)
			)`,
			`INSERT INTO outage_state_v2 SELECT scope_kind, scope_name, availability_state, reason, epoch_key, candidate_digest, current_candidate_digest, consecutive_fail_rounds, first_fail_round_at, last_fail_round_at, last_round_id, last_probe_at, last_probed_state, last_probed_reason FROM outage_state`,
			`DROP TABLE outage_state`,
			`ALTER TABLE outage_state_v2 RENAME TO outage_state`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return false, fmt.Errorf("migrate outage_state scope_kind: %w", err)
			}
		}
	}
	if needIncidents {
		for _, stmt := range []string{
			`CREATE TABLE incidents_v2 (
				occurrence_id TEXT PRIMARY KEY,
				incident_key TEXT NOT NULL,
				event_type TEXT NOT NULL,
				severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
				scope_kind TEXT NOT NULL CHECK (scope_kind IN ('route', 'subscription', 'pool', 'core')),
				scope_name TEXT NOT NULL,
				affected_routes_json TEXT NOT NULL,
				state TEXT NOT NULL CHECK (state IN ('open', 'resolved', 'superseded', 'completed')),
				superseded_by_occurrence_id TEXT,
				occurrence_count INTEGER NOT NULL DEFAULT 1,
				last_source_key TEXT NOT NULL,
				first_seen_at TEXT NOT NULL,
				last_seen_at TEXT NOT NULL,
				resolved_at TEXT
			)`,
			`INSERT INTO incidents_v2 SELECT occurrence_id, incident_key, event_type, severity, scope_kind, scope_name, affected_routes_json, state, superseded_by_occurrence_id, occurrence_count, last_source_key, first_seen_at, last_seen_at, resolved_at FROM incidents`,
			`DROP TABLE incidents`,
			`ALTER TABLE incidents_v2 RENAME TO incidents`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_open ON incidents(incident_key) WHERE state = 'open'`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return false, fmt.Errorf("migrate incidents scope_kind: %w", err)
			}
		}
	}
	if needEvents {
		var maxEventSeq int64
		var hasSeqTable int
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'`).Scan(&hasSeqTable)
		if hasSeqTable > 0 {
			_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'events'`).Scan(&maxEventSeq)
		}
		var maxTableSeq int64
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(event_seq), 0) FROM events`).Scan(&maxTableSeq)
		if maxTableSeq > maxEventSeq {
			maxEventSeq = maxTableSeq
		}
		for _, stmt := range []string{
			`CREATE TABLE events_v2 (
				event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
				event_id TEXT NOT NULL UNIQUE,
				source_key TEXT NOT NULL UNIQUE,
				occurrence_id TEXT REFERENCES incidents(occurrence_id),
				transition TEXT NOT NULL CHECK (transition IN ('opened', 'escalated', 'recovered', 'superseded', 'completed', 'test')),
				event_type TEXT NOT NULL,
				severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
				scope_kind TEXT NOT NULL CHECK (scope_kind IN ('route', 'subscription', 'pool', 'core')),
				scope_name TEXT NOT NULL,
				summary TEXT NOT NULL,
				context_json TEXT NOT NULL,
				diagnostic_command TEXT NOT NULL,
				doctor_command TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`,
			`INSERT INTO events_v2 SELECT event_seq, event_id, source_key, occurrence_id, transition, event_type, severity, scope_kind, scope_name, summary, context_json, diagnostic_command, doctor_command, created_at FROM events`,
			`DROP TABLE events`,
			`ALTER TABLE events_v2 RENAME TO events`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_events_occ_transition ON events(occurrence_id, transition) WHERE occurrence_id IS NOT NULL AND transition IN ('opened', 'recovered', 'superseded')`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return false, fmt.Errorf("migrate events scope_kind: %w", err)
			}
		}
		if maxEventSeq > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sqlite_sequence WHERE name = 'events'`); err != nil {
				return false, fmt.Errorf("reset events sqlite_sequence: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO sqlite_sequence (name, seq) VALUES ('events', ?)`, maxEventSeq); err != nil {
				return false, fmt.Errorf("restore events sqlite_sequence: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func validateStoredIntervals(ctx context.Context, tx *sql.Tx) error {
	for _, check := range []struct{ table, query string }{
		{"telemetry_gaps", `SELECT 1 FROM telemetry_gaps WHERE start_at > end_at LIMIT 1`},
		{"meter_ticks", `SELECT 1 FROM meter_ticks WHERE started_at > observed_at LIMIT 1`},
	} {
		var invalid int
		switch err := tx.QueryRowContext(ctx, check.query).Scan(&invalid); {
		case err == nil:
			return fmt.Errorf("%w: reversed interval in %s", ErrTelemetrySnapshotCorrupt, check.table)
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("validate intervals in %s: %w", check.table, err)
		}
	}
	return nil
}

// WriterDB returns the single serialized writer SQL handle for daemon-internal
// packages (meter/notify). Callers MUST NOT hold runtimeMu/.config.lock/probeBudgetMu.
func (s *Store) WriterDB() *sql.DB { return s.writerDB }

// StateRoot returns the pinned state directory root.
func (s *Store) StateRoot() *store.Root { return s.stateRoot }

// MarkDirty marks the offline published snapshot as needing refresh.
func (s *Store) MarkDirty() {
	s.dirtyMu.Lock()
	s.dirtyGen++
	s.roDirty = true
	s.dirtyMu.Unlock()
}

// IsDirty reports whether telemetry-ro.db lags behind telemetry.db.
func (s *Store) IsDirty() bool {
	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	return s.roDirty
}

func (s *Store) snapshotDirtyGen() uint64 {
	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	return s.dirtyGen
}

func (s *Store) clearDirtyIfUnchanged(gen uint64) {
	s.dirtyMu.Lock()
	if s.dirtyGen == gen {
		s.roDirty = false
	}
	s.dirtyMu.Unlock()
}

// BumpCommitSeqTx increments snapshot_meta.commit_seq and optionally advances
// has_observations & latest_observed_at inside an existing write transaction.
func BumpCommitSeqTx(ctx context.Context, tx *sql.Tx, observedAt *time.Time, markObserved bool) (int64, error) {
	if markObserved {
		var ts any
		if observedAt != nil {
			ts = FormatTimestamp(*observedAt)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE snapshot_meta
			SET commit_seq = commit_seq + 1,
			    has_observations = 1,
			    latest_observed_at = CASE
			        WHEN ? IS NULL THEN latest_observed_at
			        WHEN latest_observed_at IS NULL OR ? > latest_observed_at THEN ?
			        ELSE latest_observed_at
			    END
			WHERE id = 1
		`, ts, ts, ts); err != nil {
			return 0, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE snapshot_meta SET commit_seq = commit_seq + 1 WHERE id = 1`); err != nil {
			return 0, err
		}
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT commit_seq FROM snapshot_meta WHERE id = 1`).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

// SnapshotMeta mirrors the single-row snapshot_meta table (id = 1).
type SnapshotMeta struct {
	SchemaVersion          int
	CommitSeq              int64
	HasObservations        bool
	LatestObservedAt       *string
	PublishedAt            *string
	MeteringStartedAt      *string
	MeteringLastObservedAt *string
	DetailCoverageFloor    *string
	RetentionDailyFloor    *string
}

// ReadSnapshotMeta reads snapshot_meta (id = 1) from either a live writerDB or
// an offline verified-FD reader handle.
func ReadSnapshotMeta(ctx context.Context, db *sql.DB) (SnapshotMeta, error) {
	var meta SnapshotMeta
	var hasObs int
	var latestObs, publishedAt, meterStart, meterLast, detailFloor, dailyFloor sql.NullString
	err := db.QueryRowContext(ctx, `
		SELECT schema_version, commit_seq, has_observations,
		       latest_observed_at, published_at, metering_started_at,
		       metering_last_observed_at, detail_coverage_floor, retention_daily_floor
		FROM snapshot_meta WHERE id = 1
	`).Scan(&meta.SchemaVersion, &meta.CommitSeq, &hasObs,
		&latestObs, &publishedAt, &meterStart, &meterLast, &detailFloor, &dailyFloor)
	if err != nil {
		return SnapshotMeta{}, err
	}
	meta.HasObservations = hasObs != 0
	meta.LatestObservedAt = nullStringPtr(latestObs)
	meta.PublishedAt = nullStringPtr(publishedAt)
	meta.MeteringStartedAt = nullStringPtr(meterStart)
	meta.MeteringLastObservedAt = nullStringPtr(meterLast)
	meta.DetailCoverageFloor = nullStringPtr(detailFloor)
	meta.RetentionDailyFloor = nullStringPtr(dailyFloor)
	return meta, nil
}

func nullStringPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

// SyncMonitoringConfig persists effective v0.2 monitoring settings (including
// refresh_interval_sec for offline snapshot_stale parity) into monitoring_config_snapshot.
// When row id=1 already matches all 8 config fields, SyncMonitoringConfig returns
// nil without bumping commit_seq or marking telemetry-ro.db dirty.
func (s *Store) SyncMonitoringConfig(ctx context.Context, cfg store.Config, now time.Time) error {
	m := cfg.EffectiveMetering()
	h := cfg.EffectiveHealth()
	wantMeter := boolToInt(m.Enabled)
	wantSchedRefresh := boolToInt(h.Refresh.Enabled)
	wantRefreshInt := h.Refresh.IntervalSec
	wantOutage := boolToInt(h.Outage.Enabled)
	wantQW := h.Refresh.QuotaWarningPct
	wantQC := h.Refresh.QuotaCriticalPct
	wantEW := h.Refresh.ExpiryWarningDays
	wantEC := h.Refresh.ExpiryCriticalDays

	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var curMeter, curSchedRefresh, curRefreshInt, curOutage, curQW, curQC, curEW, curEC int
	err = tx.QueryRowContext(ctx, `
		SELECT metering_enabled, scheduled_refresh_enabled, refresh_interval_sec,
		       outage_detection_enabled, quota_warning_pct, quota_critical_pct,
		       expiry_warning_days, expiry_critical_days
		FROM monitoring_config_snapshot WHERE id = 1
	`).Scan(&curMeter, &curSchedRefresh, &curRefreshInt, &curOutage, &curQW, &curQC, &curEW, &curEC)
	if err == nil &&
		curMeter == wantMeter &&
		curSchedRefresh == wantSchedRefresh &&
		curRefreshInt == wantRefreshInt &&
		curOutage == wantOutage &&
		curQW == wantQW &&
		curQC == wantQC &&
		curEW == wantEW &&
		curEC == wantEC {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO monitoring_config_snapshot (
			id, metering_enabled, scheduled_refresh_enabled, refresh_interval_sec,
			outage_detection_enabled, quota_warning_pct, quota_critical_pct,
			expiry_warning_days, expiry_critical_days, last_outage_round_at,
			last_direct_connectivity, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'unknown', ?)
		ON CONFLICT(id) DO UPDATE SET
			metering_enabled = excluded.metering_enabled,
			scheduled_refresh_enabled = excluded.scheduled_refresh_enabled,
			refresh_interval_sec = excluded.refresh_interval_sec,
			outage_detection_enabled = excluded.outage_detection_enabled,
			quota_warning_pct = excluded.quota_warning_pct,
			quota_critical_pct = excluded.quota_critical_pct,
			expiry_warning_days = excluded.expiry_warning_days,
			expiry_critical_days = excluded.expiry_critical_days,
			updated_at = excluded.updated_at
	`, wantMeter, wantSchedRefresh, wantRefreshInt, wantOutage, wantQW, wantQC, wantEW, wantEC, FormatTimestamp(now))
	if err != nil {
		return err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkDirty()
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Close closes backupReaderDB and writerDB cleanly (running a bounded TRUNCATE
// WAL checkpoint on clean shutdown when writerDB is open).
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if s.roPublishSem != nil {
		// Wait for an active publish to finish using the database handles.
		s.roPublishSem <- struct{}{}
		defer func() { <-s.roPublishSem }()
	}
	var err error
	if s.backupReaderDB != nil {
		err = errors.Join(err, s.backupReaderDB.Close())
		s.backupReaderDB = nil
	}
	if s.writerDB != nil {
		_, _ = s.writerDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
		err = errors.Join(err, s.writerDB.Close())
		s.writerDB = nil
	}
	if s.stateRoot != nil {
		tightenWALSidecarModes(s.stateRoot)
	}
	return err
}
