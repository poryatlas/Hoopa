package meter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func openTestMeterStore(t *testing.T) (*Store, store.Paths) {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatalf("resolve paths: %v", err)
	}
	stateRoot, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatalf("open state root: %v", err)
	}
	t.Cleanup(func() { _ = stateRoot.Close() })
	s, err := Open(context.Background(), stateRoot)
	if err != nil {
		t.Fatalf("open meter store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, paths
}

func TestV2UnitMeterBackupStepAllowsConcurrentWriterCommit(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()

	// Populate > 128 SQLite pages (~600 KB) so Step(64) executes multiple chunks.
	payload := strings.Repeat("x", 4096)
	tx, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	for i := 0; i < 160; i++ {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO publication_provenance (
				tx_id, generation, snapshot_id, provenance_id, published_at,
				provenance_known, subscriptions_json, routes_json
			) VALUES (?, ?, 'snap1', 'prov1', ?, 1, ?, '[]')
		`, "seed-"+string(rune('A'+i/26))+string(rune('a'+i%26)), i+1, FormatTimestamp(time.Unix(1700000000+int64(i), 0).UTC()), payload); err != nil {
			_ = tx.Rollback()
			t.Fatalf("seed row %d: %v", i, err)
		}
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		_ = tx.Rollback()
		t.Fatalf("bump seed seq: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	step1Paused := make(chan struct{})
	resumeBackup := make(chan struct{})
	stepsObserved := 0

	s.publishHooks = &publishTestHooks{
		onAfterStep: func(step int) {
			stepsObserved = step
			if step == 1 {
				close(step1Paused)
				<-resumeBackup
			}
		},
	}

	publishDone := make(chan error, 1)
	go func() {
		publishDone <- s.PublishReadOnlySnapshot(ctx, PublishOptions{
			Now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		})
	}()

	select {
	case <-step1Paused:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for online backup to pause after Step(64) #1")
	}

	// Prove a live writerDB transaction commits cleanly BEFORE the backup resumes.
	liveWriteDone := make(chan error, 1)
	go func() {
		wtx, err := s.WriterDB().BeginTx(ctx, nil)
		if err != nil {
			liveWriteDone <- err
			return
		}
		if _, err := BumpCommitSeqTx(ctx, wtx, nil, false); err != nil {
			_ = wtx.Rollback()
			liveWriteDone <- err
			return
		}
		err = wtx.Commit()
		if err == nil {
			s.MarkDirty()
		}
		liveWriteDone <- err
	}()

	select {
	case err := <-liveWriteDone:
		if err != nil {
			close(resumeBackup)
			t.Fatalf("concurrent live write on writerDB failed while backup paused: %v", err)
		}
	case <-time.After(3 * time.Second):
		close(resumeBackup)
		t.Fatal("live write on writerDB blocked while backupReaderDB was paused between Step(64) chunks")
	}

	// Now unblock backup and verify completion.
	close(resumeBackup)
	if err := <-publishDone; err != nil {
		t.Fatalf("PublishReadOnlySnapshot failed: %v", err)
	}
	if stepsObserved < 2 {
		t.Fatalf("expected multi-step backup (>=2 chunks), got %d", stepsObserved)
	}

	// Verify published telemetry-ro.db is valid, 0600, DELETE-mode, with published_at stamped.
	reader, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatalf("open published offline snapshot: %v", err)
	}
	defer reader.Close()
	if state != OfflineStateReady {
		t.Fatalf("expected OfflineStateReady, got %v", state)
	}
	if reader.Meta().PublishedAt == nil || *reader.Meta().PublishedAt != "2026-05-01T12:00:00.000000000Z" {
		t.Fatalf("unexpected published_at: %+v", reader.Meta().PublishedAt)
	}
	meterEqual(t, "published image retains the pinned commit sequence", reader.Meta().CommitSeq, int64(1))
	live, err := ReadSnapshotMeta(ctx, s.WriterDB())
	if err != nil {
		t.Fatal(err)
	}
	meterEqual(t, "live writer advanced between backup steps", live.CommitSeq, int64(2))
	if !s.IsDirty() {
		t.Fatal("newer live commit still needs publishing")
	}
}

func TestV2UnitMeterBackupWaitHonorsDeadline(t *testing.T) {
	s, _ := openTestMeterStore(t)
	paused := make(chan struct{}, 1)
	resume := make(chan struct{})
	s.publishHooks = &publishTestHooks{
		beforeRenameErr: func() error {
			paused <- struct{}{}
			<-resume
			return nil
		},
	}
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- s.PublishReadOnlySnapshot(context.Background(), PublishOptions{})
	}()
	defer func() {
		close(resume)
		if err := <-firstDone; err != nil {
			t.Errorf("first publish: %v", err)
		}
	}()
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("first publish did not reach the pre-rename hook")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- s.PublishReadOnlySnapshot(ctx, PublishOptions{})
	}()
	select {
	case err := <-secondDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second publish: got %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Cleanup(func() { <-secondDone })
		t.Fatal("second publish waited for the first publish past its deadline")
	}
}

func TestV2UnitMeterBackupFailureBoundaries(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()

	// Publish initial commit_seq = 1.
	tx, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s.MarkDirty()
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatalf("initial publish: %v", err)
	}
	if s.IsDirty() {
		t.Fatal("expected clean dirty flag after successful publish")
	}

	// Bump to commit_seq = 2 and fail PRE-RENAME.
	tx, err = s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s.MarkDirty()

	s.publishHooks = &publishTestHooks{
		beforeRenameErr: func() error { return errors.New("injected ENOSPC before rename") },
	}
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 10, 5, 0, 0, time.UTC)}); err == nil {
		t.Fatal("expected pre-rename error")
	}
	if !s.IsDirty() {
		t.Fatal("expected roDirty = true after pre-rename failure")
	}
	// Verify no .telemetry-ro.*.tmp files remain and prior telemetry-ro.db still has commit_seq = 1.
	entries, err := os.ReadDir(paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".telemetry-ro.") {
			t.Fatalf("leftover temp snapshot %q after pre-rename failure", e.Name())
		}
	}
	r1, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatalf("prior snapshot damaged after pre-rename failure: %v", err)
	}
	if r1.Meta().CommitSeq != 1 {
		r1.Close()
		t.Fatalf("expected prior commit_seq=1 intact, got %d", r1.Meta().CommitSeq)
	}
	r1.Close()

	// Now fail POST-RENAME dir fsync: replacement commit_seq=2 MUST remain visible (NOT unlinked) and roDirty stays true.
	s.publishHooks = &publishTestHooks{
		postRenameSyncErr: func() error { return errors.New("injected EIO on stateDir fsync") },
	}
	err = s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 10, 10, 0, 0, time.UTC)})
	var postErr *PostRenameSyncError
	if !errors.As(err, &postErr) {
		t.Fatalf("expected PostRenameSyncError, got %v", err)
	}
	if !s.IsDirty() {
		t.Fatal("expected roDirty = true after post-rename dir sync failure")
	}
	if _, statErr := os.Stat(filepath.Join(paths.StateDir, TelemetryRODBFile)); statErr != nil {
		t.Fatalf("telemetry-ro.db was unlinked after post-rename sync failure: %v", statErr)
	}
	r2, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatalf("open visible replacement after post-rename sync failure: %v", err)
	}
	if r2.Meta().CommitSeq != 2 {
		r2.Close()
		t.Fatalf("expected visible replacement commit_seq=2, got %d", r2.Meta().CommitSeq)
	}
	r2.Close()

	// Retry cleanly succeeds and clears roDirty.
	s.publishHooks = nil
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{
		Now:         time.Date(2026, 5, 1, 10, 15, 0, 0, time.UTC),
		TruncateWAL: true,
	}); err != nil {
		t.Fatalf("retry publish failed: %v", err)
	}
	if s.IsDirty() {
		t.Fatal("expected roDirty = false after retry publish")
	}
}

func TestV2UnitMeterBackupRetriesStagingCreateFailureFromCleanStore(t *testing.T) {
	s, _ := openTestMeterStore(t)
	ctx := context.Background()
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	stateRoot := s.StateRoot()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	meterEqual(t, "reopened store starts clean", s.IsDirty(), false)

	// A pinned directory that has been unlinked rejects creation even as root.
	stagingDir := filepath.Join(t.TempDir(), "staging")
	unlinkedRoot, err := store.OpenRoot(stagingDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer unlinkedRoot.Close()
	if err := os.Remove(stagingDir); err != nil {
		t.Fatal(err)
	}
	s.stateRoot = unlinkedRoot
	err = s.PublishReadOnlySnapshot(ctx, PublishOptions{})
	s.stateRoot = stateRoot
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "create staging snapshot file") {
		t.Fatalf("expected staging create failure, got %v", err)
	}
	meterEqual(t, "failed staging creation marks the snapshot dirty", s.IsDirty(), true)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatalf("retry without telemetry writes: %v", err)
	}
	meterEqual(t, "successful retry clears the dirty flag", s.IsDirty(), false)
}

func TestV2UnitMeterHasPublishedSnapshotRequiresRegularFile(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()
	if s.HasPublishedSnapshot() {
		t.Fatal("found an unpublished snapshot")
	}
	image := filepath.Join(paths.StateDir, TelemetryRODBFile)
	if err := os.Symlink(TelemetryDBFile, image); err != nil {
		t.Fatal(err)
	}
	if s.HasPublishedSnapshot() {
		t.Fatal("accepted a symlink as a published image")
	}
	if err := os.Remove(image); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if !s.HasPublishedSnapshot() {
		t.Fatal("expected the newly published snapshot")
	}
}

func TestV2UnitMeterBackupRejectsCorruptStagingImage(t *testing.T) {
	ctx := context.Background()
	s, paths := openTestMeterStore(t)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	// Seed a bad CHECK value that SQLite's staging quick_check must detect.
	quotaExec(t, s.WriterDB(), `PRAGMA ignore_check_constraints = ON;
		UPDATE snapshot_meta SET has_observations = 2, commit_seq = 1;
		PRAGMA ignore_check_constraints = OFF`)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
		t.Fatalf("publish with invalid staged data = %v", err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	meterEqual(t, "corrupt staging image did not replace the last good snapshot", r.Meta().CommitSeq, int64(0))
}
