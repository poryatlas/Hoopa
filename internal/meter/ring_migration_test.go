package meter

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

// schemaDDL is the v1 baseline shared with the older Gate and interval
// migration fixtures. Derive it from the current schema only in tests.
var schemaDDL = strings.ReplaceAll(liveSchemaDDL,
	"('route', 'subscription', 'pool', 'core', 'gate', 'ring', 'ring_peer')",
	"('route', 'subscription', 'pool', 'core', 'gate')")

func ringV1Fixture(t *testing.T, version int) (*store.Root, store.Paths, *sql.DB) {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	db, err := sql.Open("sqlite", sqliteFileURI(filepath.Join(root.Path(), TelemetryDBFile), "_pragma=journal_mode(WAL)", "_pragma=foreign_keys(ON)"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	quotaExec(t, db, schemaDDL)
	quotaExec(t, db, "INSERT INTO snapshot_meta(id,schema_version,commit_seq,has_observations) VALUES(1,?,17,1)", version)
	quotaExec(t, db, `
		INSERT INTO incidents(occurrence_id,incident_key,event_type,severity,scope_kind,scope_name,affected_routes_json,state,last_source_key,first_seen_at,last_seen_at)
		VALUES('old-occ','gate:old','gate_expiring','warning','gate','old','[]','open','old-src','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');
		INSERT INTO incident_observations VALUES('gate:old','old-src','old-occ','2026-01-01T00:00:00Z');
		INSERT INTO events VALUES(11,'old-id','old-src','old-occ','opened','gate_expiring','warning','gate','old','warning','{}','hoopa gate status','hoopa doctor','2026-01-01T00:00:00Z');
		INSERT INTO channel_deliveries(delivery_id,event_id,channel_instance_id,channel_name,channel_type,frozen_target_json,status,max_attempts)
		VALUES(13,'old-id','ch1','ops','webhook','{"preset":"custom"}','pending',3);
		UPDATE sqlite_sequence SET seq=81 WHERE name='events';
		UPDATE sqlite_sequence SET seq=82 WHERE name='channel_deliveries';
		CREATE INDEX old_scope ON incidents(scope_name);
		CREATE TABLE audit(event_id TEXT REFERENCES events(event_id));
		CREATE TRIGGER old_event AFTER INSERT ON events BEGIN INSERT INTO audit VALUES(NEW.event_id); END;
		CREATE VIEW gate_history AS SELECT * FROM events WHERE scope_kind='gate';`)
	return root, paths, db
}

func TestRingMigration(t *testing.T) {
	ctx := t.Context()
	root, paths, original := ringV1Fixture(t, 1)
	// Leave the original connection open: the backup must include the WAL.
	queries := []string{
		"SELECT * FROM gate_history", "SELECT * FROM incidents", "SELECT * FROM incident_observations",
		"SELECT * FROM channel_deliveries", "SELECT * FROM sqlite_sequence",
		"SELECT name,sql FROM sqlite_master WHERE type IN ('index','trigger','view') AND sql IS NOT NULL",
		"SELECT sql FROM sqlite_master WHERE name='outage_state'",
	}
	before := map[string]string{}
	for _, query := range queries {
		before[query] = meterRows(t, original, query)
	}
	s, err := Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := s.WriterDB()
	backup, err := sql.Open("sqlite", sqliteFileURI(filepath.Join(paths.StateDir, preUpgradeBackup), "mode=ro", "immutable=1"))
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	f, _, err := root.OpenFileVerifiedReadOnly(preUpgradeBackup)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	offline, status, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil || status != OfflineStateReady {
		t.Fatalf("mirror: %v %v", status, err)
	}
	defer offline.Close()
	for _, image := range []*sql.DB{backup, db, offline.DB()} {
		for query, want := range before {
			meterEqual(t, query, meterRows(t, image, query), want)
		}
		meterEqual(t, "foreign keys", meterRows(t, image, "PRAGMA foreign_key_check"), "")
		want := "[2,18]"
		if image == backup {
			want = "[1,17]"
		}
		meterEqual(t, "metadata", meterRows(t, image, "SELECT schema_version,commit_seq FROM snapshot_meta"), want)
	}
	meterEqual(t, "foreign_keys restored", meterRows(t, db, "PRAGMA foreign_keys"), "[1]")
	meterEqual(t, "legacy rename restored", meterRows(t, db, "PRAGMA legacy_alter_table"), "[0]")
	// Simulate the unmodified schema-1 writer's strict equality check.
	legacyOpen := func(db *sql.DB) error {
		var version int
		if err := db.QueryRow("SELECT schema_version FROM snapshot_meta WHERE id=1").Scan(&version); err != nil {
			return err
		}
		if version != 1 {
			return fmt.Errorf("unsupported telemetry schema_version %d (want 1)", version)
		}
		return nil
	}
	if err := legacyOpen(db); err == nil || err.Error() != "unsupported telemetry schema_version 2 (want 1)" {
		t.Fatalf("legacy writer: %v", err)
	}
	if err := legacyOpen(backup); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"ring", "ring_peer"} {
		if _, err := db.Exec("INSERT INTO outage_state(scope_kind,scope_name,availability_state) VALUES(?, 'x','healthy')", scope); err == nil {
			t.Fatal("accepted Ring outage")
		}
		quotaExec(t, db, `INSERT INTO incidents(occurrence_id,incident_key,event_type,severity,scope_kind,scope_name,affected_routes_json,state,last_source_key,first_seen_at,last_seen_at)
			SELECT ?,?,event_type,severity,?,scope_name,affected_routes_json,state,?,first_seen_at,last_seen_at FROM incidents WHERE occurrence_id='old-occ'`, scope, scope, scope, scope)
		quotaExec(t, db, `INSERT INTO events(event_id,source_key,occurrence_id,transition,event_type,severity,scope_kind,scope_name,summary,context_json,diagnostic_command,doctor_command,created_at)
			SELECT ?,?,?,transition,event_type,severity,?,scope_name,summary,context_json,diagnostic_command,doctor_command,created_at FROM gate_history`, scope, scope, scope, scope)
	}
	meterEqual(t, "trigger + high water", meterRows(t, db, "SELECT event_seq FROM events JOIN audit USING(event_id)"), "[82]\n[83]")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	meterEqual(t, "reopen", meterRows(t, reopened.WriterDB(), "SELECT schema_version,commit_seq FROM snapshot_meta"), "[2,18]")
}

func TestRingMigrationRollbackAndRetry(t *testing.T) {
	root, _, db := ringV1Fixture(t, 1)
	quotaExec(t, db, "CREATE TRIGGER fail_upgrade BEFORE UPDATE OF schema_version ON snapshot_meta BEGIN SELECT RAISE(ABORT,'fault'); END")
	if s, err := Open(t.Context(), root); err == nil {
		s.Close()
		t.Fatal("expected upgrade fault")
	}
	meterEqual(t, "rollback", meterRows(t, db, "SELECT schema_version,commit_seq FROM snapshot_meta"), "[1,17]")
	if strings.Contains(meterRows(t, db, "SELECT sql FROM sqlite_master WHERE name IN ('incidents','events')"), "ring_peer") {
		t.Fatal("partial table migration")
	}
	quotaExec(t, db, "DROP TRIGGER fail_upgrade")
	// Force a post-commit publication failure, then retry from schema 2.
	dir, err := root.CreateDir(TelemetryRODBFile)
	if err != nil {
		t.Fatal(err)
	}
	dir.Close()
	if s, err := Open(t.Context(), root); err == nil {
		s.Close()
		t.Fatal("expected mirror publication fault")
	}
	meterEqual(t, "commit before publication", meterRows(t, db, "SELECT schema_version,commit_seq FROM snapshot_meta"), "[2,18]")
	if err := root.RemoveDir(TelemetryRODBFile); err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.HasPublishedSnapshot() {
		t.Fatal("missing mirror after retry")
	}
	meterEqual(t, "retry", meterRows(t, db, "SELECT schema_version,commit_seq FROM snapshot_meta"), "[2,18]")
}

func TestRingMigrationUnsupported(t *testing.T) {
	for _, version := range []int{0, 3} {
		root, _, db := ringV1Fixture(t, version)
		s, err := Open(t.Context(), root)
		if s != nil || err == nil || err.Error() != fmt.Sprintf("unsupported telemetry schema_version %d (want 2)", version) {
			t.Fatalf("unexpected open result: %v", err)
		}
		meterEqual(t, "untouched", meterRows(t, db, "SELECT schema_version,commit_seq FROM snapshot_meta"), fmt.Sprintf("[%d,17]", version))
	}
}

func TestRingMigrationCounters(t *testing.T) {
	s, _ := openTestMeterStore(t)
	var c RingCounters
	sample := map[RingCounterKey]RingCounts{}
	for _, scope := range []string{"peer", "gate", "outbound", "relay"} {
		for _, direction := range []string{"tx", "rx"} {
			sample[RingCounterKey{scope, "scope", "lease", direction}] = RingCounts{100, 20, 1}
		}
	}
	check := func(instance string, seq uint64, want int) {
		t.Helper()
		deltas := c.Observe(instance, seq, sample)
		if len(deltas) != want {
			t.Fatalf("seq %d: %v", seq, deltas)
		}
		for _, delta := range deltas {
			meterEqual(t, "comparable delta", delta, RingCounts{10, 2, 1})
		}
	}
	check("one", 1, 0)
	for k := range sample {
		sample[k] = RingCounts{110, 22, 2}
	}
	check("one", 2, 8)
	for k := range sample {
		sample[k] = RingCounts{90, 23, 3}
	}
	check("one", 3, 0)
	for k := range sample {
		sample[k] = RingCounts{100, 25, 4}
	}
	check("one", 4, 8)
	check("one", 6, 0)
	check("two", 1, 0)
	c.Observe("two", 2, nil)
	check("two", 3, 0)
	for _, table := range []string{"usage_hourly", "usage_daily", "usage_pool_hourly", "usage_pool_daily", "quota_accumulators"} {
		meterEqual(t, table, meterRows(t, s.WriterDB(), "SELECT COUNT(*) FROM "+table), "[0]")
	}
}
