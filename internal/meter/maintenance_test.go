package meter

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestOfflineMaintenanceRestore(t *testing.T) {
	ctx := t.Context()
	s, paths := openTestMeterStore(t)
	root := s.StateRoot()
	stamp := FormatTimestamp(time.Now().Add(-time.Minute))
	quotaExec(t, s.WriterDB(), `INSERT INTO metering_segments(boot_id,pid,starttime,core_started_at,started_at,last_sample_at,checkpoint_seq,last_upload_total,last_download_total,upload_hwm,download_hwm,upload_continuous,download_continuous)
    VALUES('fixture',42,23,?1,?1,?1,1,10,20,10,20,1,1)`, stamp)
	quotaExec(t, s.WriterDB(), `INSERT INTO events(event_id,source_key,transition,event_type,severity,scope_kind,scope_name,summary,context_json,diagnostic_command,doctor_command,created_at)
    VALUES('e','s','test','example','info','core','c','','{}','','',?)`, stamp)
	quotaExec(t, s.WriterDB(), `INSERT INTO channel_deliveries(event_id,channel_instance_id,channel_name,channel_type,frozen_target_json,status,max_attempts)
    VALUES('e','i','n','webhook','{}','pending',3)`)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ledger := store.BreakerState{Breakers: map[string]store.ActiveBreaker{"route:main": {Target: "route:main", ScopeKind: "route", ScopeName: "main", ExpiresAt: time.Now().Add(time.Hour)}}}
	if err := store.WriteBreakers(root, ledger); err != nil {
		t.Fatal(err)
	}
	original, _ := root.ReadFile(store.BreakersFile)
	check, err := Maintenance(ctx, paths, "check", "", false)
	if err != nil || check.Live != "ok" || check.Snapshot != "ok" {
		t.Fatalf("initial %+v %v", check, err)
	}
	if _, err := Maintenance(ctx, paths, "restore", "", true); err == nil {
		t.Fatal("overwrote a healthy database")
	}
	backup, err := Maintenance(ctx, paths, "backup", "", true)
	if err != nil || !backupName.MatchString(backup.Backup) {
		t.Fatalf("backup %+v %v", backup, err)
	}
	bad := []byte("corrupt")
	for _, name := range []string{TelemetryDBFile, TelemetryRODBFile} {
		if err := root.WriteFileAtomic(name, bad, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Maintenance(ctx, paths, "restore", "", true); err == nil {
		t.Fatal("accepted corrupt source")
	}
	preview, err := Maintenance(ctx, paths, "restore", backup.Backup, false)
	if err != nil || preview.Applied || preview.GapStart == nil || preview.Live != "corrupt" {
		t.Fatalf("preview %+v %v", preview, err)
	}
	if got, _ := root.ReadFile(TelemetryDBFile); !bytes.Equal(got, bad) {
		t.Fatal("preview changed database")
	}
	if err := root.WriteFileAtomic(store.BreakersFile, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Maintenance(ctx, paths, "restore", backup.Backup, true); err == nil {
		t.Fatal("ignored corrupt breaker ledger")
	}
	if err := root.WriteFileAtomic(store.BreakersFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	restored, err := Maintenance(ctx, paths, "restore", backup.Backup, true)
	if err != nil || !restored.Applied {
		t.Fatalf("restore %+v %v", restored, err)
	}
	if got, _ := root.ReadFile(store.BreakersFile); !bytes.Equal(got, original) {
		t.Fatal("changed breaker ledger")
	}
	if got, _ := root.ReadFile(filepath.Join(restored.Backup, TelemetryDBFile)); !bytes.Equal(got, bad) {
		t.Fatal("no damaged image in backup")
	}
	next, err := Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	meterEqual(t, "stored gap", meterRows(t, next.WriterDB(), "SELECT reason FROM telemetry_gaps"), `["daemon_downtime"]`)
	meterEqual(t, "no replay", meterRows(t, next.WriterDB(), "SELECT status,ambiguity_flag FROM channel_deliveries"), `["unconfirmed",1]`)
}

func TestOfflineMaintenanceOwnershipAndSidecars(t *testing.T) {
	ctx := t.Context()
	s, paths := openTestMeterStore(t)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	lock, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"check", "backup", "restore"} {
		if _, err := Maintenance(ctx, paths, op, "", op != "check"); err == nil {
			t.Fatalf("%s while daemon lock held", op)
		}
	}
	lock.Close()
	if _, err := Maintenance(ctx, paths, "restore", "../state", true); err == nil {
		t.Fatal("accepted unsafe backup ID")
	}
	if err := os.WriteFile(filepath.Join(paths.StateDir, TelemetryDBFile+"-wal"), []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if check, err := Maintenance(ctx, paths, "check", "", false); err != nil || check.Live != "journal_pending" {
		t.Fatalf("journal %+v %v", check, err)
	}
	if _, err := Maintenance(ctx, paths, "restore", "", true); err == nil {
		t.Fatal("discarded pending WAL")
	}
	if err := os.Symlink(TelemetryRODBFile, filepath.Join(paths.StateDir, TelemetryDBFile+"-shm")); err != nil {
		t.Fatal(err)
	}
	if _, err := Maintenance(ctx, paths, "backup", "", true); err == nil {
		t.Fatal("followed unsafe sidecar")
	}
}

func TestMaintenanceRejectsUnaccountedBreaker(t *testing.T) {
	s, paths := openTestMeterStore(t)
	now := time.Now().UTC()
	seedMaintenanceBreaker(t, s.WriterDB(), now)
	if err := s.PublishReadOnlySnapshot(t.Context(), PublishOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	root := s.StateRoot()
	if err := root.RemoveFile(TelemetryDBFile); err != nil {
		t.Fatal(err)
	}
	if live, err := Open(t.Context(), root); err == nil {
		live.Close()
		t.Fatal("reinitialized missing live database over recovery source")
	}
	if _, err := Maintenance(t.Context(), paths, "restore", "", true); err == nil {
		t.Fatal("restored when evidence disagrees with missing breaker state")
	}
	if err := store.WriteBreakers(root, store.BreakerState{Baselines: map[string]store.BreakerBaseline{"route:main": {ResetAt: now}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Maintenance(t.Context(), paths, "restore", "", true); err != nil {
		t.Fatalf("rejected newer manual reset: %v", err)
	}
	active, err := store.ActiveBreakerSet(root, time.Now())
	if err != nil || len(active) != 0 {
		t.Fatalf("resurrected breaker %v %v", active, err)
	}
	live, err := Open(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	db := live.WriterDB()
	meterEqual(t, "retired reset incident", meterRows(t, db, "SELECT state,resolved_at FROM incidents"), `["resolved","`+FormatTimestamp(now)+`"]`)
	meterEqual(t, "no synthetic events", meterRows(t, db, "SELECT transition FROM events"), `["opened"]`)
	// The unique index on open incident keys must allow the next trip.
	quotaExec(t, db, `INSERT INTO incidents(occurrence_id,incident_key,event_type,severity,scope_kind,scope_name,affected_routes_json,state,last_source_key,first_seen_at,last_seen_at)
        SELECT 'next',incident_key,event_type,severity,scope_kind,scope_name,affected_routes_json,'open','next',?1,?1 FROM incidents`, FormatTimestamp(now))
}

func seedMaintenanceBreaker(t *testing.T, db *sql.DB, now time.Time) {
	t.Helper()
	stamp := FormatTimestamp(now.Add(-time.Minute))
	quotaExec(t, db, `INSERT INTO incidents(occurrence_id,incident_key,event_type,severity,scope_kind,scope_name,affected_routes_json,state,last_source_key,first_seen_at,last_seen_at)
        VALUES('o','circuit_breaker:route:main','circuit_breaker','critical','route','main','[]','open','fixture',?1,?1)`, stamp)
	quotaExec(t, db, `INSERT INTO events(event_id,source_key,occurrence_id,transition,event_type,severity,scope_kind,scope_name,summary,context_json,diagnostic_command,doctor_command,created_at)
        VALUES('evt','fixture','o','opened','circuit_breaker','critical','route','main','',json_object('expires_at',?1),'','',?2)`, FormatTimestamp(now.Add(time.Hour)), stamp)
}

func publishedWorkspace(t *testing.T) (*store.Root, store.Paths) {
	t.Helper()
	s, paths := openTestMeterStore(t)
	if err := s.PublishReadOnlySnapshot(t.Context(), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return s.StateRoot(), paths
}

func editMaintenanceImage(t *testing.T, root *store.Root, name string, edit func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteFileURI(filepath.Join(root.Path(), name), "mode=rw"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	edit(db)
}

func TestMaintenancePreservesRecoverySourceOnEmptyWAL(t *testing.T) {
	root, paths := publishedWorkspace(t)
	snapshot, err := root.ReadFile(TelemetryRODBFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFileAtomic(TelemetryDBFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	editMaintenanceImage(t, root, TelemetryDBFile, func(db *sql.DB) {
		quotaExec(t, db, "PRAGMA journal_mode=WAL")
	})
	if st, err := os.Stat(filepath.Join(paths.StateDir, TelemetryDBFile)); err != nil || st.Size() == 0 {
		t.Fatal("fixture must contain a non-empty WAL database")
	}
	if live, err := Open(t.Context(), root); err == nil {
		live.Close()
		t.Fatal("initialized empty WAL database with a published snapshot")
	}
	if got, err := root.ReadFile(TelemetryRODBFile); err != nil || !bytes.Equal(got, snapshot) {
		t.Fatal("changed saved snapshot")
	}
	if _, err := Maintenance(t.Context(), paths, "restore", "", true); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceProtectsFutureLiveSchema(t *testing.T) {
	root, paths := publishedWorkspace(t)
	editMaintenanceImage(t, root, TelemetryDBFile, func(db *sql.DB) {
		quotaExec(t, db, "UPDATE snapshot_meta SET schema_version=42")
		quotaExec(t, db, "ALTER TABLE snapshot_meta RENAME COLUMN retention_daily_floor TO new_floor")
	})
	for _, apply := range []bool{false, true} {
		report, err := Maintenance(t.Context(), paths, "restore", "", apply)
		if err == nil || report.Live != "unsupported" || report.Applied || report.Backup != "" {
			t.Fatalf("restore %+v %v", report, err)
		}
	}
}

func TestMaintenancePublicationTime(t *testing.T) {
	root, paths := publishedWorkspace(t)
	if err := root.RemoveFile(TelemetryDBFile); err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []any{nil, "invalid", FormatTimestamp(time.Now().Add(time.Hour))} {
		editMaintenanceImage(t, root, TelemetryRODBFile, func(db *sql.DB) {
			quotaExec(t, db, "UPDATE snapshot_meta SET published_at=?", stamp)
		})
		report, err := Maintenance(t.Context(), paths, "check", "", false)
		if err != nil || report.Snapshot != "corrupt" {
			t.Fatalf("check %+v %v", report, err)
		}
		report, err = Maintenance(t.Context(), paths, "restore", "", true)
		if err == nil || report.Snapshot != "corrupt" || report.Applied {
			t.Fatalf("restore %+v %v", report, err)
		}
	}
}

func TestMaintenanceMetadataErrorRedacted(t *testing.T) {
	root, paths := publishedWorkspace(t)
	for _, field := range []string{"commit_seq", "schema_version"} {
		editMaintenanceImage(t, root, TelemetryRODBFile, func(db *sql.DB) {
			quotaExec(t, db, "UPDATE snapshot_meta SET "+field+"='private-marker'")
		})
		_, _, err := OpenOfflineSnapshot(t.Context(), paths)
		if !errors.Is(err, ErrTelemetrySnapshotCorrupt) || strings.Contains(err.Error(), "private-marker") {
			t.Fatalf("unexpected metadata error %v", err)
		}
	}
}

func TestMaintenanceBackupChecksAllBreakerEvidence(t *testing.T) {
	for _, evidence := range []string{"local-snapshot", "backup-ledger", "backup-snapshot"} {
		t.Run(evidence, func(t *testing.T) {
			root, paths := publishedWorkspace(t)
			now := time.Now().UTC()
			putTrip := func() {
				editMaintenanceImage(t, root, TelemetryRODBFile, func(db *sql.DB) {
					seedMaintenanceBreaker(t, db, now)
				})
			}
			if evidence == "backup-ledger" {
				ledger := store.BreakerState{Breakers: map[string]store.ActiveBreaker{"route:main": {
					Target: "route:main", ScopeKind: "route", ScopeName: "main", TriggeredAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
				}}}
				if err := store.WriteBreakers(root, ledger); err != nil {
					t.Fatal(err)
				}
			}
			if evidence == "backup-snapshot" {
				putTrip()
			}
			backup, err := Maintenance(t.Context(), paths, "backup", "", true)
			if err != nil {
				t.Fatal(err)
			}
			if evidence == "local-snapshot" {
				putTrip()
			} else if err := root.RemoveFile(TelemetryRODBFile); err != nil {
				t.Fatal(err)
			}
			if err := store.WriteBreakers(root, store.BreakerState{}); err != nil {
				t.Fatal(err)
			}
			if err := root.RemoveFile(TelemetryDBFile); err != nil {
				t.Fatal(err)
			}
			for _, apply := range []bool{false, true} {
				report, err := Maintenance(t.Context(), paths, "restore", backup.Backup, apply)
				if err == nil || report.Breakers != "unknown" || report.Applied || report.Backup != "" {
					t.Fatalf("restore without ledger %+v %v", report, err)
				}
			}
			if err := store.WriteBreakers(root, store.BreakerState{Baselines: map[string]store.BreakerBaseline{"route:main": {ResetAt: now}}}); err != nil {
				t.Fatal(err)
			}
			if _, err := Maintenance(t.Context(), paths, "restore", backup.Backup, true); err != nil {
				t.Fatalf("rejected newer manual reset: %v", err)
			}
		})
	}
}

func TestMaintenanceBackupProtectsNewerDeliveryEvidence(t *testing.T) {
	root, paths := publishedWorkspace(t)
	editMaintenanceImage(t, root, TelemetryRODBFile, func(db *sql.DB) {
		seedMaintenanceBreaker(t, db, time.Now().UTC())
		quotaExec(t, db, "UPDATE incidents SET event_type='outage',incident_key='outage:main'")
		quotaExec(t, db, "UPDATE events SET event_type='outage'")
		quotaExec(t, db, `INSERT INTO channel_deliveries(event_id,channel_instance_id,channel_name,channel_type,frozen_target_json,status,max_attempts)
			VALUES('evt','original','n','webhook','{}','failed',3)`)
	})
	backup, err := Maintenance(t.Context(), paths, "backup", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.RemoveFile(TelemetryDBFile); err != nil {
		t.Fatal(err)
	}
	for _, update := range []string{
		"UPDATE channel_deliveries SET status='confirmed'",
		"UPDATE channel_deliveries SET status='unconfirmed'",
		"UPDATE channel_deliveries SET status='failed',ambiguity_flag=1",
		"UPDATE channel_deliveries SET status='in_flight',channel_instance_id='new',ambiguity_flag=0",
	} {
		editMaintenanceImage(t, root, TelemetryRODBFile, func(db *sql.DB) { quotaExec(t, db, update) })
		for _, apply := range []bool{false, true} {
			report, err := Maintenance(t.Context(), paths, "restore", backup.Backup, apply)
			if err == nil || report.Applied || report.Backup != "" || report.Breakers != "preserved" {
				t.Fatalf("lost newer delivery evidence %+v %v", report, err)
			}
		}
	}
}
