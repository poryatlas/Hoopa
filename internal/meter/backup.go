package meter

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	backupStepPages = int32(64)
	backupBusyWait  = 10 * time.Millisecond
)

// PostRenameSyncError indicates that unix.Renameat succeeded (the new
// telemetry-ro.db inode is already visible to offline readers), but the
// trailing unix.Fsync(stateDirFD) failed so crash durability is unconfirmed.
// Callers MUST NOT unlink telemetry-ro.db and SHOULD keep roDirty = true.
type PostRenameSyncError struct {
	Err error
}

func (e *PostRenameSyncError) Error() string {
	return fmt.Sprintf("sync state directory after telemetry-ro.db rename: %v", e.Err)
}

func (e *PostRenameSyncError) Unwrap() error { return e.Err }

type publishTestHooks struct {
	onAfterStep       func(step int)
	beforeRenameErr   func() error
	postRenameSyncErr func() error
}

type sqliteBackuper interface {
	NewBackup(dstUri string) (*sqlite.Backup, error)
}

// PublishOptions tunes PublishReadOnlySnapshot behavior.
type PublishOptions struct {
	Now         time.Time
	TruncateWAL bool // true on clean daemon shutdown; false uses PASSIVE checkpoint
}

// HasPublishedSnapshot reports whether the state root contains a regular offline image.
func (s *Store) HasPublishedSnapshot() bool {
	if s == nil || s.stateRoot == nil {
		return false
	}
	var st unix.Stat_t
	err := unix.Fstatat(s.stateRoot.FD(), TelemetryRODBFile, &st, unix.AT_SYMLINK_NOFOLLOW)
	return err == nil && st.Mode&unix.S_IFMT == unix.S_IFREG
}

// PublishReadOnlySnapshot creates an immutable rollback-journal (DELETE-mode)
// copy of telemetry.db at <state>/telemetry-ro.db via stepped SQLite Online
// Backup from the dedicated read-only WAL connection backupReaderDB.
//
// Callers MUST NOT hold runtimeMu, .config.lock, probeBudgetMu, or an open
// writerDB transaction.
func (s *Store) PublishReadOnlySnapshot(ctx context.Context, opts PublishOptions) (retErr error) {
	if s == nil {
		return errors.New("telemetry store is closed")
	}
	acquired := false
	defer func() {
		if retErr != nil {
			s.MarkDirty()
		}
		if acquired {
			<-s.roPublishSem
		}
	}()
	if s.roPublishSem == nil {
		return errors.New("telemetry store is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}

	select {
	case s.roPublishSem <- struct{}{}:
		acquired = true
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.backupReaderDB == nil || s.writerDB == nil || s.stateRoot == nil {
		return errors.New("telemetry store is closed")
	}

	dirtyGen := s.snapshotDirtyGen()
	tmpName, err := randomTempSnapshotName()
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(s.stateRoot.Path(), tmpName)

	// Pre-create staging file with strict 0600 permissions inside the pinned state dir.
	preFile, err := s.stateRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return fmt.Errorf("create staging snapshot file: %w", err)
	}
	if err := preFile.Close(); err != nil {
		s.cleanupTempSnapshot(tmpName)
		return fmt.Errorf("close staging snapshot file: %w", err)
	}

	renamed := false
	defer func() {
		if !renamed {
			s.cleanupTempSnapshot(tmpName)
		}
	}()

	// Step 1: Stepped Online Backup from dedicated read-only WAL backupReaderDB.
	if err := s.runSteppedBackup(ctx, tmpPath); err != nil {
		return err
	}

	// Step 2: Convert staging copy to rollback-journal DELETE mode (rewriting WAL
	// header bytes 18/19 back to 1/1 so closing produces one self-contained file
	// with zero sidecars) and stamp snapshot_meta.published_at.
	if err := finalizeStagingSnapshot(ctx, tmpPath, opts.Now); err != nil {
		return err
	}

	// Ensure strict 0600 mode and remove any temporary SQLite sidecars if any lingered.
	if err := os.Chmod(tmpPath, store.PrivateFileMode); err != nil {
		return fmt.Errorf("chmod staging snapshot: %w", err)
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		_ = s.stateRoot.RemoveFile(tmpName + suffix)
	}

	// Step 3: Fsync the staging file before atomic Renameat.
	syncFile, err := s.stateRoot.OpenFile(tmpName, os.O_RDONLY)
	if err != nil {
		return fmt.Errorf("open staging snapshot for fsync: %w", err)
	}
	syncErr := syncFile.Sync()
	closeErr := syncFile.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync staging snapshot: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close staging snapshot after fsync: %w", closeErr)
	}

	if s.publishHooks != nil && s.publishHooks.beforeRenameErr != nil {
		if err := s.publishHooks.beforeRenameErr(); err != nil {
			return err
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	// Step 4: Atomically replace <state>/telemetry-ro.db.
	if err := unix.Renameat(s.stateRoot.FD(), tmpName, s.stateRoot.FD(), TelemetryRODBFile); err != nil {
		return fmt.Errorf("rename staging snapshot to %s: %w", TelemetryRODBFile, err)
	}
	renamed = true

	// Step 5: Fsync state directory. Failure here leaves the replacement inode
	// visible; we MUST NOT unlink telemetry-ro.db and MUST keep roDirty = true.
	var dirSyncErr error
	if s.publishHooks != nil && s.publishHooks.postRenameSyncErr != nil {
		dirSyncErr = s.publishHooks.postRenameSyncErr()
	} else {
		dirSyncErr = unix.Fsync(s.stateRoot.FD())
	}
	if dirSyncErr != nil {
		return &PostRenameSyncError{Err: dirSyncErr}
	}

	// Clear dirty flag ONLY if no live write bumped dirtyGen while we published.
	s.clearDirtyIfUnchanged(dirtyGen)

	// Step 6: Bounded WAL checkpoint on writerDB (PASSIVE steady-state, TRUNCATE on shutdown).
	mode := "PASSIVE"
	if opts.TruncateWAL {
		mode = "TRUNCATE"
	}
	_, _ = s.writerDB.ExecContext(ctx, "PRAGMA wal_checkpoint("+mode+");")
	tightenWALSidecarModes(s.stateRoot)
	return nil
}

func (s *Store) runSteppedBackup(ctx context.Context, dstPath string) error {
	rawConn, err := s.backupReaderDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire backup reader conn: %w", err)
	}
	defer func() { _ = rawConn.Close() }()

	if _, err := rawConn.ExecContext(ctx, `BEGIN DEFERRED`); err != nil {
		return fmt.Errorf("begin WAL backup snapshot: %w", err)
	}
	defer func() { _, _ = rawConn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`) }()
	// The first read pins the WAL snapshot until after Backup.Finish.
	var commitSeq int64
	if err := rawConn.QueryRowContext(ctx, `SELECT commit_seq FROM snapshot_meta WHERE id = 1`).Scan(&commitSeq); err != nil {
		return fmt.Errorf("pin WAL backup snapshot: %w", err)
	}

	dstURI := sqliteFileURI(dstPath, "_pragma=synchronous(OFF)", "_pragma=busy_timeout(5000)", "_pragma=temp_store(MEMORY)")

	return rawConn.Raw(func(driverConn any) error {
		backuper, ok := driverConn.(sqliteBackuper)
		if !ok {
			return fmt.Errorf("sqlite driver connection %T does not support online backup", driverConn)
		}
		backup, err := backuper.NewBackup(dstURI)
		if err != nil {
			return fmt.Errorf("start online backup: %w", err)
		}
		finished := false
		defer func() {
			if !finished {
				_ = backup.Finish()
			}
		}()

		stepCount := 0
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			more, err := backup.Step(backupStepPages)
			if err != nil {
				if isSQLiteTransientBusy(err) {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(backupBusyWait):
						continue
					}
				}
				return fmt.Errorf("online backup step %d: %w", stepCount, err)
			}
			stepCount++
			if !more {
				break
			}
			if s.publishHooks != nil && s.publishHooks.onAfterStep != nil {
				s.publishHooks.onAfterStep(stepCount)
			}
			// Yield so concurrent writerDB transactions commit cleanly between chunks.
			runtime.Gosched()
		}

		finished = true
		if err := backup.Finish(); err != nil {
			return fmt.Errorf("finish online backup: %w", err)
		}
		return nil
	})
}

func finalizeStagingSnapshot(ctx context.Context, tmpPath string, publishedAt time.Time) error {
	// Safe to use synchronous=OFF on the private unpublished staging temp file
	// because PublishReadOnlySnapshot explicitly fsyncs tmpPath and stateDirFD
	// around unix.Renameat before any reader can observe the file.
	dsn := sqliteFileURI(tmpPath,
		"_pragma=journal_mode(DELETE)",
		"_pragma=synchronous(OFF)",
		"_pragma=busy_timeout(5000)",
		"_pragma=temp_store(MEMORY)",
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open staging snapshot: %w", err)
	}
	db.SetMaxOpenConns(1)

	var journalMode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = DELETE;`).Scan(&journalMode); err != nil {
		_ = db.Close()
		return fmt.Errorf("switch staging snapshot to DELETE journal mode: %w", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_meta SET published_at = ? WHERE id = 1`, FormatTimestamp(publishedAt)); err != nil {
		_ = db.Close()
		return fmt.Errorf("stamp published_at on staging snapshot: %w", err)
	}
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check(1)`).Scan(&check); err != nil {
		_ = db.Close()
		return fmt.Errorf("check staging snapshot: %w", err)
	}
	if check != "ok" {
		_ = db.Close()
		return fmt.Errorf("check staging snapshot: %w: %s", ErrTelemetrySnapshotCorrupt, check)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("close staging snapshot: %w", err)
	}
	return nil
}

func (s *Store) cleanupTempSnapshot(tmpName string) {
	for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
		_ = s.stateRoot.RemoveFile(tmpName + suffix)
	}
}

func randomTempSnapshotName() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate staging snapshot name: %w", err)
	}
	return ".telemetry-ro." + hex.EncodeToString(raw[:]) + ".tmp", nil
}

func isSQLiteTransientBusy(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	code := se.Code() & 0xff
	return code == sqlite3.SQLITE_BUSY || code == sqlite3.SQLITE_LOCKED
}
