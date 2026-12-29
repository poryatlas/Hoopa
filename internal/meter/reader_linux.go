//go:build linux

package meter

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
	"modernc.org/sqlite/vfs"
)

var (
	errUnsupportedImage = errors.New("unsupported schema_version")
	// ErrTelemetrySnapshotUnavailable indicates telemetry.db exists in an
	// initialized home, but telemetry-ro.db has not been published yet.
	ErrTelemetrySnapshotUnavailable = errors.New("telemetry_snapshot_unavailable")
	// ErrTelemetrySnapshotCorrupt indicates telemetry-ro.db is unreadable,
	// fails security/format validation, or fails SQLite integrity verification.
	ErrTelemetrySnapshotCorrupt = errors.New("telemetry_snapshot_corrupt")
)

var sqliteHeaderMagic = []byte("SQLite format 3\x00")

// OfflineSnapshotState classifies the disk state for zero-write offline reads.
type OfflineSnapshotState int

const (
	OfflineStateReady OfflineSnapshotState = iota
	OfflineStateEmpty
)

// OfflineReader holds an immutable, zero-write SQLite handle backed directly
// by a verified, Fstat-checked file descriptor via a read-only pread(2) VFS.
// It NEVER passes filesystem paths or /proc/self/fd/<N> to SQLite's Unix VFS.
type OfflineReader struct {
	stateRoot *store.Root
	file      *os.File
	vfsFS     *vfs.FS
	db        *sql.DB
	meta      SnapshotMeta
}

// DB returns the read-only *sql.DB backed by the pinned verified descriptor.
func (r *OfflineReader) DB() *sql.DB { return r.db }

// Meta returns the verified snapshot_meta row read from the pinned image.
func (r *OfflineReader) Meta() SnapshotMeta { return r.meta }

// Close releases SQLite, unregisters the per-open read-only VFS, closes the
// verified file descriptor, and closes the pinned read-only state root in strict order.
func (r *OfflineReader) Close() error {
	if r == nil {
		return nil
	}
	var err error
	if r.db != nil {
		err = errors.Join(err, r.db.Close())
		r.db = nil
	}
	if r.vfsFS != nil {
		err = errors.Join(err, r.vfsFS.Close())
		r.vfsFS = nil
	}
	if r.file != nil {
		err = errors.Join(err, r.file.Close())
		r.file = nil
	}
	if r.stateRoot != nil {
		err = errors.Join(err, r.stateRoot.Close())
		r.stateRoot = nil
	}
	return err
}

// offlineOpenHooks is an unexported test seam for deterministic concurrent-rename testing.
type offlineOpenHooks struct {
	afterFstat func()
}

// OpenOfflineSnapshot opens <state>/telemetry-ro.db strictly read-only with
// zero filesystem writes (accepting 0700 or 0500 state directories).
//
// Return semantics:
//   - Uninitialized/empty home (no telemetry.db and no telemetry-ro.db):
//     returns (nil, OfflineStateEmpty, nil).
//   - Initialized home (telemetry.db present, telemetry-ro.db absent):
//     returns (nil, OfflineStateEmpty, ErrTelemetrySnapshotUnavailable).
//   - Corrupt/invalid telemetry-ro.db:
//     returns (nil, OfflineStateEmpty, ErrTelemetrySnapshotCorrupt).
//   - Workspace binding or directory-permission mismatch:
//     returns the store validation error (maps to CLI exit 3).
func OpenOfflineSnapshot(ctx context.Context, paths store.Paths) (*OfflineReader, OfflineSnapshotState, error) {
	return openOfflineSnapshot(ctx, paths, nil)
}

func openOfflineSnapshot(ctx context.Context, paths store.Paths, hooks *offlineOpenHooks) (*OfflineReader, OfflineSnapshotState, error) {
	if err := ctx.Err(); err != nil {
		return nil, OfflineStateEmpty, err
	}
	stateRoot, err := paths.PrecheckStateOwnerReadOnly()
	if err != nil {
		return nil, OfflineStateEmpty, err
	}
	if stateRoot == nil {
		return nil, OfflineStateEmpty, nil
	}
	keepStateRoot := false
	defer func() {
		if !keepStateRoot {
			_ = stateRoot.Close()
		}
	}()

	f, st, err := stateRoot.OpenFileVerifiedReadOnly(TelemetryRODBFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Distinguish uninitialized home from initialized home missing telemetry-ro.db.
			var liveSt unix.Stat_t
			liveErr := unix.Fstatat(stateRoot.FD(), TelemetryDBFile, &liveSt, unix.AT_SYMLINK_NOFOLLOW)
			if errors.Is(liveErr, unix.ENOENT) {
				return nil, OfflineStateEmpty, nil
			}
			return nil, OfflineStateEmpty, fmt.Errorf("%w: live telemetry database exists without published %s", ErrTelemetrySnapshotUnavailable, TelemetryRODBFile)
		}
		return nil, OfflineStateEmpty, fmt.Errorf("%w: %v", ErrTelemetrySnapshotCorrupt, err)
	}
	reader, status, err := openPinnedImage(ctx, f, st, false, hooks)
	if err == nil {
		reader.stateRoot = stateRoot
		keepStateRoot = true
	}
	return reader, status, err
}

// openPinnedImage takes ownership of f. Only offline maintenance under the
// daemon lock may inspect a checkpointed live DB with a WAL-format header.
func openPinnedImage(ctx context.Context, f *os.File, st unix.Stat_t, allowWAL bool, hooks *offlineOpenHooks) (*OfflineReader, OfflineSnapshotState, error) {
	keepFile := false
	defer func() {
		if !keepFile {
			_ = f.Close()
		}
	}()

	// Deterministic test pause point right after Fstat verification and BEFORE
	// registering the FD-backed VFS and querying SQLite.
	if hooks != nil && hooks.afterFstat != nil {
		hooks.afterFstat()
	}
	if err := ctx.Err(); err != nil {
		return nil, OfflineStateEmpty, err
	}

	// Quick header validation directly via pread(2) on the verified FD.
	if st.Size < 100 {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: snapshot image truncated (%d bytes)", ErrTelemetrySnapshotCorrupt, st.Size)
	}
	var hdr [100]byte
	if err := preadFull(int(f.Fd()), hdr[:], 0); err != nil {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: read header: %v", ErrTelemetrySnapshotCorrupt, err)
	}
	if !bytes.Equal(hdr[:len(sqliteHeaderMagic)], sqliteHeaderMagic) {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: invalid sqlite file header", ErrTelemetrySnapshotCorrupt)
	}
	// Reject uncheckpointed WAL-format snapshot files (bytes 18/19 == 2); published
	// offline images MUST be self-contained rollback-journal (DELETE) images.
	if !allowWAL && (hdr[18] == 2 || hdr[19] == 2) {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: offline snapshot is in WAL format instead of self-contained DELETE mode", ErrTelemetrySnapshotCorrupt)
	}

	roFS := &pinnedFDROFS{
		name: TelemetryRODBFile,
		fd:   int(f.Fd()),
		info: pinnedFileInfo{
			name:    TelemetryRODBFile,
			size:    st.Size,
			mode:    fs.FileMode(st.Mode & 0o777),
			modTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		},
	}

	vfsName, vfsFS, err := vfs.New(roFS)
	if err != nil {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: register read-only VFS: %v", ErrTelemetrySnapshotCorrupt, err)
	}
	keepVFS := false
	defer func() {
		if !keepVFS {
			_ = vfsFS.Close()
		}
	}()

	dsn := fmt.Sprintf("file:%s?vfs=%s&mode=ro&immutable=1&_pragma=query_only(ON)&_pragma=temp_store(MEMORY)", TelemetryRODBFile, vfsName)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, OfflineStateEmpty, ctxErr
		}
		return nil, OfflineStateEmpty, fmt.Errorf("%w: open sqlite over verified FD: %v", ErrTelemetrySnapshotCorrupt, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	keepDB := false
	defer func() {
		if !keepDB {
			_ = db.Close()
		}
	}()

	// A future schema can rename any other metadata column. Identify it
	// before interpreting the v1 layout so recovery never overwrites it.
	var version int
	err = db.QueryRowContext(ctx, "SELECT schema_version FROM snapshot_meta WHERE id=1").Scan(&version)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, OfflineStateEmpty, ctxErr
	}
	if err != nil {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: invalid schema version", ErrTelemetrySnapshotCorrupt)
	}
	if version != TelemetrySchemaVersion {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: %w %d", ErrTelemetrySnapshotCorrupt, errUnsupportedImage, version)
	}
	meta, err := ReadSnapshotMeta(ctx, db)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, OfflineStateEmpty, ctxErr
	}
	if err != nil || meta.CommitSeq < 0 {
		// SQL conversion errors include the original (potentially private) value.
		return nil, OfflineStateEmpty, fmt.Errorf("%w: invalid snapshot_meta", ErrTelemetrySnapshotCorrupt)
	}

	// Publication checks the entire image. Opening reads only the schema and metadata pages.
	var tableCount int
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN (
			'snapshot_meta', 'monitoring_config_snapshot', 'route_inventory_snapshot', 'subscription_health_state',
			'metering_segments', 'conn_checkpoints', 'telemetry_gaps', 'meter_ticks', 'usage_hourly', 'usage_daily',
			'publication_provenance', 'quota_ingest_cursors', 'quota_snapshots', 'quota_accumulators', 'outage_rounds',
			'outage_state', 'incidents', 'incident_observations', 'events', 'channel_deliveries'
		)
	`).Scan(&tableCount)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, OfflineStateEmpty, ctxErr
	}
	if err != nil {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: read sqlite schema: %v", ErrTelemetrySnapshotCorrupt, err)
	}
	if tableCount != 20 {
		return nil, OfflineStateEmpty, fmt.Errorf("%w: missing required tables", ErrTelemetrySnapshotCorrupt)
	}

	keepFile = true
	keepVFS = true
	keepDB = true
	return &OfflineReader{
		file:  f,
		vfsFS: vfsFS,
		db:    db,
		meta:  meta,
	}, OfflineStateReady, nil
}

func preadFull(fd int, buf []byte, off int64) error {
	total := 0
	for total < len(buf) {
		n, err := unix.Pread(fd, buf[total:], off+int64(total))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		total += n
	}
	return nil
}

// pinnedFDROFS exposes a single already-opened, Fstat-verified file descriptor
// as an immutable Go fs.FS backed strictly by unix.Pread (O(1) memory, zero
// pathname resolution, immune to concurrent unix.Renameat).
type pinnedFDROFS struct {
	name string
	fd   int
	info pinnedFileInfo
}

func (p *pinnedFDROFS) matches(name string) bool {
	cleaned := strings.TrimPrefix(name, "/")
	return cleaned == p.name
}

func (p *pinnedFDROFS) Open(name string) (fs.File, error) {
	if !p.matches(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &pinnedFDFile{
		fd:   p.fd,
		info: p.info,
	}, nil
}

func (p *pinnedFDROFS) Stat(name string) (fs.FileInfo, error) {
	if !p.matches(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return p.info, nil
}

type pinnedFDFile struct {
	fd     int
	info   pinnedFileInfo
	offset int64
}

func (f *pinnedFDFile) Stat() (fs.FileInfo, error) { return f.info, nil }

func (f *pinnedFDFile) Close() error { return nil }

func (f *pinnedFDFile) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = f.offset + offset
	case io.SeekEnd:
		next = f.info.size + offset
	default:
		return 0, fmt.Errorf("invalid seek whence %d", whence)
	}
	if next < 0 {
		return 0, fmt.Errorf("negative seek offset %d", next)
	}
	f.offset = next
	return next, nil
}

// Read performs full pread(2) reads from f.offset without touching kernel seek
// state. On EOF before len(p) bytes are filled, it returns (total, nil) as
// required by modernc.org/sqlite/vfs.vfsRead so SQLite receives SQLITE_IOERR_SHORT_READ
// with zeroed tail bytes instead of a hard SQLITE_IOERR_READ.
func (f *pinnedFDFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if f.offset >= f.info.size {
		return 0, nil
	}
	remaining := f.info.size - f.offset
	want := len(p)
	if int64(want) > remaining {
		want = int(remaining)
	}
	total := 0
	for total < want {
		n, err := unix.Pread(f.fd, p[total:want], f.offset)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			break
		}
		f.offset += int64(n)
		total += n
	}
	return total, nil
}

type pinnedFileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
}

func (fi pinnedFileInfo) Name() string       { return fi.name }
func (fi pinnedFileInfo) Size() int64        { return fi.size }
func (fi pinnedFileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi pinnedFileInfo) ModTime() time.Time { return fi.modTime }
func (fi pinnedFileInfo) IsDir() bool        { return false }
func (fi pinnedFileInfo) Sys() any           { return nil }
