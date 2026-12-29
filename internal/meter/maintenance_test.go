package meter

import (
	"bytes"
	"os"
	"path/filepath"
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
	stamp := FormatTimestamp(now.Add(-time.Minute))
	quotaExec(t, s.WriterDB(), `INSERT INTO incidents(occurrence_id,incident_key,event_type,severity,scope_kind,scope_name,affected_routes_json,state,last_source_key,first_seen_at,last_seen_at)
        VALUES('o','circuit_breaker:route:main','circuit_breaker','critical','route','main','[]','open','fixture',?1,?1)`, stamp)
	quotaExec(t, s.WriterDB(), `INSERT INTO events(event_id,source_key,occurrence_id,transition,event_type,severity,scope_kind,scope_name,summary,context_json,diagnostic_command,doctor_command,created_at)
        VALUES('evt','fixture','o','opened','circuit_breaker','critical','route','main','',json_object('expires_at',?1),'','',?2)`, FormatTimestamp(now.Add(time.Hour)), stamp)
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
}
