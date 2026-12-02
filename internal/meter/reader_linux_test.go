//go:build linux

package meter

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func dirListing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func TestV2UnitMeterReaderConcurrentRenamePinnedInode(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()

	// Commit and publish commit_seq = 1.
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
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 1, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatalf("publish #1: %v", err)
	}

	pausedAfterFstat := make(chan struct{})
	resumeReader := make(chan struct{})
	type openRes struct {
		reader *OfflineReader
		state  OfflineSnapshotState
		err    error
	}
	resCh := make(chan openRes, 1)
	go func() {
		r, st, err := openOfflineSnapshot(ctx, paths, &offlineOpenHooks{
			afterFstat: func() {
				close(pausedAfterFstat)
				<-resumeReader
			},
		})
		resCh <- openRes{reader: r, state: st, err: err}
	}()

	select {
	case <-pausedAfterFstat:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reader pause after Fstat")
	}

	// Atomically replace telemetry-ro.db with commit_seq = 2 via unix.Renameat while reader is paused.
	tx, err = s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		close(resumeReader)
		t.Fatal(err)
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		close(resumeReader)
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		close(resumeReader)
		t.Fatal(err)
	}
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 2, 0, 0, 0, time.UTC)}); err != nil {
		close(resumeReader)
		t.Fatalf("publish #2: %v", err)
	}

	// Snapshot directory entries & state dir mtime right before resuming reader so we
	// verify the reader performs ZERO filesystem writes.
	beforeEntries := dirListing(t, paths.StateDir)
	beforeInfo, err := os.Stat(paths.StateDir)
	if err != nil {
		close(resumeReader)
		t.Fatal(err)
	}

	close(resumeReader)
	res := <-resCh
	if res.err != nil {
		t.Fatalf("offline reader failed after concurrent rename: %v", res.err)
	}
	defer res.reader.Close()

	if res.state != OfflineStateReady {
		t.Fatalf("expected OfflineStateReady, got %v", res.state)
	}
	if res.reader.Meta().CommitSeq != 1 {
		t.Fatalf("TOCTOU violation: expected pinned inode commit_seq=1, got %d", res.reader.Meta().CommitSeq)
	}

	afterEntries := dirListing(t, paths.StateDir)
	afterInfo, err := os.Stat(paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeEntries) != len(afterEntries) {
		t.Fatalf("reader mutated state dir entries: before=%v after=%v", beforeEntries, afterEntries)
	}
	for i := range beforeEntries {
		if beforeEntries[i] != afterEntries[i] {
			t.Fatalf("reader mutated state dir entries: before=%v after=%v", beforeEntries, afterEntries)
		}
	}
	if !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatalf("reader changed state dir mtime: before=%v after=%v", beforeInfo.ModTime(), afterInfo.ModTime())
	}

	// A fresh reader opened after the rename sees commit_seq = 2.
	fresh, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatalf("fresh offline reader: %v", err)
	}
	defer fresh.Close()
	if fresh.Meta().CommitSeq != 2 {
		t.Fatalf("expected fresh reader commit_seq=2, got %d", fresh.Meta().CommitSeq)
	}
}

func TestV2UnitMeterReaderStatesAndReadOnlyDir(t *testing.T) {
	ctx := context.Background()

	// 1. Empty home: zero files/dirs created, returns OfflineStateEmpty with nil error.
	emptyHome := t.TempDir()
	emptyPaths, err := store.ResolvePaths(emptyHome)
	if err != nil {
		t.Fatal(err)
	}
	r, state, err := OpenOfflineSnapshot(ctx, emptyPaths)
	if err != nil {
		t.Fatalf("empty home unexpected error: %v", err)
	}
	if r != nil || state != OfflineStateEmpty {
		t.Fatalf("expected (nil, OfflineStateEmpty), got (%v, %v)", r, state)
	}
	if _, statErr := os.Stat(emptyPaths.StateDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("empty home offline read created state dir: %v", statErr)
	}

	// 2. Initialized home (telemetry.db exists) without telemetry-ro.db -> ErrTelemetrySnapshotUnavailable.
	s, paths := openTestMeterStore(t)
	_, _, err = OpenOfflineSnapshot(ctx, paths)
	if !errors.Is(err, ErrTelemetrySnapshotUnavailable) {
		t.Fatalf("expected ErrTelemetrySnapshotUnavailable, got %v", err)
	}

	// 3. Publish valid snapshot, then make state dir read-only 0500 and prove zero-write read succeeds.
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
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 3, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}

	// Simulate post-SIGKILL uncheckpointed live WAL writes on telemetry.db while telemetry-ro.db stays at commit_seq=1.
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

	if err := os.Chmod(paths.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(paths.StateDir, 0o700) })

	roReader, state, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatalf("read from 0500 state dir failed: %v", err)
	}
	if state != OfflineStateReady || roReader.Meta().CommitSeq != 1 {
		roReader.Close()
		t.Fatalf("expected commit_seq=1 from immutable published image, got state=%v seq=%d", state, roReader.Meta().CommitSeq)
	}
	roReader.Close()

	// Restore 0700 to test corrupt image detection.
	if err := os.Chmod(paths.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	roPath := filepath.Join(paths.StateDir, TelemetryRODBFile)

	// 4a. Garbage bytes -> ErrTelemetrySnapshotCorrupt.
	if err := os.WriteFile(roPath, []byte("not-a-sqlite-image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenOfflineSnapshot(ctx, paths); !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
		t.Fatalf("expected ErrTelemetrySnapshotCorrupt on garbage bytes, got %v", err)
	}

	// 4b. Uncheckpointed WAL-mode DB copied directly as telemetry-ro.db -> ErrTelemetrySnapshotCorrupt.
	liveBytes, err := os.ReadFile(filepath.Join(paths.StateDir, TelemetryDBFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roPath, liveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenOfflineSnapshot(ctx, paths); !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
		t.Fatalf("expected ErrTelemetrySnapshotCorrupt on WAL-header snapshot, got %v", err)
	}

	// 4c. Wrong permissions (0644) -> ErrTelemetrySnapshotCorrupt.
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{Now: time.Date(2026, 5, 1, 4, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenOfflineSnapshot(ctx, paths); !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
		t.Fatalf("expected ErrTelemetrySnapshotCorrupt on 0644 mode, got %v", err)
	}
}

func TestV2UnitMeterReaderLargeImageOnlyValidatesMetadataAndSchema(t *testing.T) {
	s, paths := openTestMeterStore(t)
	ctx := context.Background()
	const payloadSize = 8 << 20
	quotaExec(t, s.WriterDB(), `
		INSERT INTO publication_provenance (tx_id, generation, snapshot_id, provenance_id, published_at,
			provenance_known, subscriptions_json, routes_json)
		VALUES ('large', 1, 'snapshot', 'provenance', ?, 1, zeroblob(?), '[]')`, FormatTimestamp(meterMonday), payloadSize)
	if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(paths.StateDir, TelemetryRODBFile)
	info, err := os.Stat(image)
	if err != nil || info.Size() < payloadSize {
		t.Fatalf("large published image = %v, %v", info, err)
	}
	r, _, err := OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	var rootPage, pageSize int64
	if err := r.DB().QueryRow(`SELECT rootpage FROM sqlite_master WHERE name = 'publication_provenance'`).Scan(&rootPage); err != nil {
		t.Fatal(err)
	}
	if err := r.DB().QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	// Damage a history page after publication. The open path reads the
	// metadata and schema only, leaving history validation to SQLite queries.
	file, err := os.OpenFile(image, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteAt([]byte{0}, (rootPage-1)*pageSize)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	r, _, err = OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		t.Fatalf("offline open scanned unrelated history pages: %v", err)
	}
	defer r.Close()
	var length int
	if err := r.DB().QueryRow(`SELECT length(subscriptions_json) FROM publication_provenance WHERE tx_id = 'large'`).Scan(&length); err == nil {
		t.Fatal("history query accepted the damaged page")
	}
}

func TestV2UnitMeterReaderRejectsInvalidMetadataAndSchema(t *testing.T) {
	for _, tc := range []struct{ name, mutation string }{
		{"missing_metadata", "DELETE FROM snapshot_meta"},
		{"wrong_version", "UPDATE snapshot_meta SET schema_version = 2"},
		{"missing_required_table", "DROP TABLE usage_daily"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, paths := openTestMeterStore(t)
			ctx := context.Background()
			if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
				t.Fatal(err)
			}
			image := filepath.Join(paths.StateDir, TelemetryRODBFile)
			db, err := sql.Open("sqlite", sqliteFileURI(image, "mode=rw"))
			if err != nil {
				t.Fatal(err)
			}
			_, execErr := db.Exec(tc.mutation)
			if err := errors.Join(execErr, db.Close()); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenOfflineSnapshot(ctx, paths); !errors.Is(err, ErrTelemetrySnapshotCorrupt) {
				t.Fatalf("invalid SQLite image open = %v", err)
			}

			canceled, cancel := context.WithCancel(ctx)
			if _, _, err := openOfflineSnapshot(canceled, paths, &offlineOpenHooks{
				afterFstat: cancel,
			}); !errors.Is(err, context.Canceled) {
				t.Fatalf("context cancellation did not take precedence: %v", err)
			}
		})
	}
}
