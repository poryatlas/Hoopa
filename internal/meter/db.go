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
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	TelemetryDBFile      = "telemetry.db"
	TelemetryRODBFile    = "telemetry-ro.db"
	preUpgradeBackup     = "telemetry-pre-v2.db"
	pendingUpgradeBackup = preUpgradeBackup + ".pending"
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
	// A published image proves this home was initialized. Do not replace
	// the last recovery source with a fresh empty schema after a lost live DB.
	if err := checkLivePresence(stateRoot); err != nil {
		return nil, err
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

	changed, err := initLiveDB(ctx, writerDB, stateRoot)
	if err != nil {
		_ = writerDB.Close()
		return nil, err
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
	// The verified backup doubles as a durable marker across a crash between
	// the upgrade commit and publication. Retain the v1 image for downgrade.
	if f, _, err := stateRoot.OpenFileVerifiedReadOnly(pendingUpgradeBackup); err == nil {
		_ = f.Close()
		if err = s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err == nil {
			err = stateRoot.Rename(pendingUpgradeBackup, preUpgradeBackup)
		}
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("publish upgraded telemetry: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = s.Close()
		return nil, err
	}
	// Preserve the startup signal for the daemon's next publication.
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
func initLiveDB(ctx context.Context, db *sql.DB, root *store.Root) (bool, error) {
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
	if tableCount == 0 {
		// A WAL header can survive an interrupted initialization. A published
		// snapshot distinguishes this from a genuinely new workspace.
		if err := allowFreshLiveDB(root); err != nil {
			return false, err
		}
	} else {
		var version int
		if err := tx.QueryRowContext(ctx, `SELECT schema_version FROM snapshot_meta WHERE id = 1`).Scan(&version); err != nil {
			return false, fmt.Errorf("%w: read live schema version", ErrTelemetrySnapshotCorrupt)
		}
		if version == 1 {
			if err := tx.Rollback(); err != nil {
				return false, err
			}
			err := upgradeTelemetryV1(ctx, db, root)
			return err == nil, err
		}
		if version != TelemetrySchemaVersion {
			return false, fmt.Errorf("unsupported telemetry schema_version %d (want %d)", version, TelemetrySchemaVersion)
		}
		var commitSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT commit_seq FROM snapshot_meta WHERE id = 1`).Scan(&commitSeq); err != nil || commitSeq < 0 {
			return false, fmt.Errorf("%w: invalid live commit sequence", ErrTelemetrySnapshotCorrupt)
		}
	}
	changed, err := prepareTelemetrySchema(ctx, tx, tableCount == 0)
	if err != nil {
		return false, err
	}
	if changed && tableCount != 0 {
		if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
			return false, fmt.Errorf("advance telemetry repair commit sequence: %w", err)
		}
	}
	return changed, tx.Commit()
}

func prepareTelemetrySchema(ctx context.Context, tx *sql.Tx, fresh bool) (bool, error) {
	if _, err := tx.ExecContext(ctx, liveSchemaDDL); err != nil {
		return false, fmt.Errorf("initialize telemetry schema: %w", err)
	}
	if fresh {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO snapshot_meta (id, schema_version, commit_seq, has_observations)
			VALUES (1, ?, 0, 0)
		`, TelemetrySchemaVersion); err != nil {
			return false, fmt.Errorf("initialize snapshot_meta: %w", err)
		}
		return true, nil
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
	return mutatedRows > 0, nil
}

// upgradeTelemetryV1 runs under the daemon lock. Reserve the SQLite writer
// before reading the backup snapshot. PRAGMAs must be changed outside BEGIN
// and on the same connection that runs the transactional rebuild.
func upgradeTelemetryV1(ctx context.Context, db *sql.DB, root *store.Root) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer func() {
		_, restoreErr := conn.ExecContext(context.Background(), "PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON")
		err = errors.Join(err, restoreErr)
	}()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON"); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Upgrade the deferred transaction to a writer without touching any rows.
	if _, err := tx.ExecContext(ctx, "UPDATE snapshot_meta SET commit_seq=commit_seq WHERE 0"); err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, "SELECT commit_seq FROM snapshot_meta WHERE id=1 AND schema_version=1").Scan(&seq); err != nil || seq < 0 {
		return fmt.Errorf("%w: invalid pre-upgrade metadata", ErrTelemetrySnapshotCorrupt)
	}
	if err := backupTelemetryV1(ctx, root, seq); err != nil {
		return fmt.Errorf("back up telemetry schema 1: %w", err)
	}
	if _, err := prepareTelemetrySchema(ctx, tx, false); err != nil {
		return err
	}
	if err := ensureExtendedScopeKinds(ctx, tx); err != nil {
		return err
	}
	if err := checkTelemetryFKs(ctx, tx); err != nil {
		return err
	}
	var next int64
	if err := tx.QueryRowContext(ctx, `UPDATE snapshot_meta SET schema_version=2, commit_seq=commit_seq+1
		WHERE id=1 AND schema_version=1 AND commit_seq=? RETURNING commit_seq`, seq).Scan(&next); err != nil {
		return fmt.Errorf("advance telemetry schema: %w", err)
	}
	return tx.Commit()
}

func checkTelemetryFKs(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) error {
	var invalid bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pragma_foreign_key_check)").Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("%w: telemetry foreign key violation", ErrTelemetrySnapshotCorrupt)
	}
	return nil
}

// Use the online backup API so committed WAL pages are included. Verify a
// self-contained DELETE-mode image without stamping or modifying v1 metadata.
func backupTelemetryV1(ctx context.Context, root *store.Root, seq int64) error {
	tmp, err := randomTempSnapshotName()
	if err != nil {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return err
	}
	defer f.Close()
	reader, err := sql.Open("sqlite", sqliteFileURI(filepath.Join(root.Path(), TelemetryDBFile), "mode=ro"))
	if err != nil {
		return err
	}
	defer reader.Close()
	s := Store{stateRoot: root, backupReaderDB: reader}
	defer s.cleanupTempSnapshot(tmp)
	path := filepath.Join(root.Path(), tmp)
	if err := s.runSteppedBackup(ctx, path); err != nil {
		return err
	}
	image, err := sql.Open("sqlite", sqliteFileURI(path, "mode=rw"))
	if err != nil {
		return err
	}
	defer image.Close()
	var mode, check string
	if err := image.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&mode); err != nil {
		return err
	}
	if err := image.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&check); err != nil {
		return err
	}
	var valid bool
	if err := image.QueryRowContext(ctx, "SELECT schema_version=1 AND commit_seq=? FROM snapshot_meta WHERE id=1", seq).Scan(&valid); err != nil {
		return err
	}
	if !valid || mode != "delete" || check != "ok" {
		return fmt.Errorf("%w: invalid pre-upgrade backup", ErrTelemetrySnapshotCorrupt)
	}
	if err := checkTelemetryFKs(ctx, image); err != nil {
		return err
	}
	if err := image.Close(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return root.Rename(tmp, pendingUpgradeBackup)
}

// ensureExtendedScopeKinds widens the affected CHECK constraints independently.
// The original table definitions preserve column defaults, foreign keys and any
// other constraints. Rebuilding the tables also requires restoring their
// explicit indexes and triggers and the events AUTOINCREMENT high-water mark.
func ensureExtendedScopeKinds(ctx context.Context, tx *sql.Tx) error {
	type check struct {
		column string
		values []string
	}
	tables := []struct {
		name   string
		checks []check
	}{
		{"outage_state", []check{
			{"scope_kind", []string{"pool"}},
			{"availability_state", []string{"ineligible"}},
		}},
		{"incidents", []check{{"scope_kind", []string{"pool", "gate", "ring", "ring_peer"}}}},
		{"events", []check{{"scope_kind", []string{"pool", "gate", "ring", "ring_peer"}}}},
	}
	for _, table := range tables {
		var original string
		if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, table.name).Scan(&original); err != nil {
			return err
		}
		ddl := original
		for _, constraint := range table.checks {
			pattern := regexp.MustCompile(`(?i)CHECK\s*\(\s*` + constraint.column + `\s+IN\s*\(([^)]*)\)`)
			match := pattern.FindStringSubmatchIndex(ddl)
			if match == nil {
				return fmt.Errorf("cannot find %s.%s CHECK constraint", table.name, constraint.column)
			}
			var added string
			for _, value := range constraint.values {
				token := "'" + value + "'"
				if !strings.Contains(ddl[match[2]:match[3]], token) {
					added += ", " + token
				}
			}
			ddl = ddl[:match[3]] + added + ddl[match[3]:]
		}
		if ddl != original {
			if err := rebuildTelemetryTable(ctx, tx, table.name, ddl); err != nil {
				return fmt.Errorf("migrate %s CHECK constraints: %w", table.name, err)
			}
		}
	}
	return nil
}

func rebuildTelemetryTable(ctx context.Context, tx *sql.Tx, table, ddl string) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT sql FROM sqlite_master
		WHERE tbl_name = ? AND type IN ('index', 'trigger') AND sql IS NOT NULL
		ORDER BY type, name`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	var objects []string
	for rows.Next() {
		var stmt string
		if err := rows.Scan(&stmt); err != nil {
			return err
		}
		objects = append(objects, stmt)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	var sequence sql.NullInt64
	if table == "events" {
		if err := tx.QueryRowContext(ctx, `SELECT MAX(seq) FROM sqlite_sequence WHERE name = ?`, table).Scan(&sequence); err != nil {
			return err
		}
	}

	temp := table + "_migration"
	columns := ddl[strings.IndexByte(ddl, '('):]
	for _, stmt := range []string{
		"CREATE TABLE " + temp + columns,
		"INSERT INTO " + temp + " SELECT * FROM " + table,
		"DROP TABLE " + table,
		"ALTER TABLE " + temp + " RENAME TO " + table,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, stmt := range objects {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}

	if sequence.Valid {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sqlite_sequence(name, seq)
			SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = ?)`,
			table, sequence.Int64, table); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = ?`, sequence.Int64, table); err != nil {
			return err
		}
	}
	return nil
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
