package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	DefaultLogLines = 100
	MaxLogLines     = 5000
)

// ReadLogs returns the last lines across the rotated and active files.
func ReadLogs(state *store.Root, lines int) ([]string, error) {
	var files logFiles
	defer files.close()
	return recentLogs(context.Background(), state, lines, false, &files)
}

// FollowLogs emits a recent snapshot and follows both appends and rotation.
func FollowLogs(ctx context.Context, state *store.Root, lines int, emit func(string) error) error {
	follower, err := OpenLogFollower(ctx, state, lines)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	defer follower.Close()
	return follower.Follow(ctx, emit)
}

type LogFollower struct {
	state  *store.Root
	files  logFiles
	recent []string
}

// OpenLogFollower reads the initial snapshot so callers can report errors
// before starting a stream. The caller owns the returned follower.
func OpenLogFollower(ctx context.Context, state *store.Root, lines int) (*LogFollower, error) {
	f := &LogFollower{state: state}
	recent, err := recentLogs(ctx, state, lines, true, &f.files)
	if err != nil {
		f.Close()
		return nil, err
	}
	f.recent = recent
	return f, nil
}

func (f *LogFollower) Close() { f.files.close() }

func (f *LogFollower) Follow(ctx context.Context, emit func(string) error) error {
	recent := f.recent
	f.recent = nil
	var err error
	for _, line := range recent {
		if ctx.Err() != nil {
			return nil
		}
		if err = emit(line); err != nil {
			break
		}
	}
	for err == nil && waitInterval(ctx, 50*time.Millisecond) {
		err = f.files.poll(ctx, f.state, true, emit)
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func recentLogs(ctx context.Context, state *store.Root, lines int, follow bool, files *logFiles) ([]string, error) {
	if lines == 0 {
		lines = DefaultLogLines
	}
	if lines < 1 || lines > MaxLogLines {
		return []string{}, fmt.Errorf("%w: lines must be between 1 and %d", store.ErrValidation, MaxLogLines)
	}
	recent := make([]string, 0, lines)
	oldest := 0
	err := files.poll(ctx, state, follow, func(line string) error {
		if len(recent) < lines {
			recent = append(recent, line)
		} else {
			recent[oldest] = line
			oldest = (oldest + 1) % lines
		}
		return nil
	})
	if oldest != 0 {
		recent = append(recent[oldest:], recent[:oldest]...)
	}
	return recent, err
}

type logCursor struct {
	file         *os.File
	info         fs.FileInfo
	offset       int64
	head         []byte
	checkpoint   []byte
	inPrivateKey bool
}

// Files are ordered from oldest to newest. Keeping the active FD open
// allows a final read even if rotation has already unlinked its old inode.
type logFiles [2]*logCursor

func (files *logFiles) close() {
	for i, f := range files {
		if f != nil {
			f.file.Close()
			files[i] = nil
		}
	}
}

func (files *logFiles) open(ctx context.Context, state *store.Root) error {
	fd, err := state.OpenDirFD(logDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return logAccessError(err)
	}
	dir, err := store.RootFromDirFD(fd)
	if err != nil {
		return err
	}
	defer dir.Close()
	// Open the active log first. If rotation puts that same inode at .1
	// before the second open, read it once and retain its cursor.
	for i, name := range []string{logFile, logBackup} {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := dir.OpenFile(name, os.O_RDONLY)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return logAccessError(err)
		}
		info, err := f.Stat()
		if err == nil {
			err = checkLogFile(info)
		}
		if err != nil {
			f.Close()
			return err
		}
		if i == 1 && files[1] != nil && os.SameFile(info, files[1].info) {
			f.Close()
			continue
		}
		files[1-i] = &logCursor{file: f, info: info}
	}
	return nil
}

func logAccessError(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: %w", store.ErrValidation, err)
	}
	return err
}

func (files *logFiles) poll(ctx context.Context, state *store.Root, follow bool, emit func(string) error) error {
	var next logFiles
	if err := next.open(ctx, state); err != nil {
		next.close()
		return err
	}
	prior := *files
	old := prior
	for i, f := range next {
		if f == nil {
			continue
		}
		for j, previous := range old {
			if previous != nil && os.SameFile(f.info, previous.info) {
				f.file.Close()
				previous.info = f.info
				next[i] = previous
				old[j] = nil
				break
			}
		}
	}
	*files = next
	defer old.close()
	copiedPendingTruncate, err := next.resumeCopiedLog(prior)
	if err != nil {
		return err
	}
	if old[1] != nil {
		if err := old[1].read(ctx, false, emit); err != nil {
			return err
		}
	}
	if next[0] != nil {
		if err := next[0].read(ctx, follow && copiedPendingTruncate, emit); err != nil {
			return err
		}
		// If a copy-truncate poll ran before truncation, advance the active
		// cursor past bytes already emitted from its copy so they do not replay.
		if copiedPendingTruncate && next[1] != nil && next[0].offset > next[1].offset {
			synced, err := next[0].offsetMatches(next[1].file, next[1].info.Size())
			if err != nil {
				return err
			}
			if synced {
				next[1].adoptCursor(next[0])
			}
		}
	}
	if next[1] != nil {
		if err := next[1].read(ctx, follow, emit); err != nil {
			return err
		}
	}
	return nil
}

func (f *logCursor) adoptCursor(src *logCursor) {
	f.offset = src.offset
	f.head = bytes.Clone(src.head)
	f.checkpoint = bytes.Clone(src.checkpoint)
	f.inPrivateKey = src.inPrivateKey
}

func (files logFiles) resumeCopiedLog(prior logFiles) (bool, error) {
	backup, active := files[0], files[1]
	if active == nil || active != prior[1] || active.offset == 0 ||
		backup == nil || backup == prior[1] {
		return false, nil
	}
	backupFresh := backup != prior[0] || backup.offset == 0 || backup.info.Size() != backup.offset
	if !backupFresh {
		unchanged, err := backup.offsetMatches(backup.file, backup.info.Size())
		if err != nil {
			return false, err
		}
		backupFresh = !unchanged
	}
	if !backupFresh {
		return false, nil
	}
	// Copy-truncate keeps the active inode while creating or overwriting .1.
	// Resume the backup at the last emitted active line whenever it contains
	// the exact prefix already read from the active log.
	matches, err := active.offsetMatches(backup.file, backup.info.Size())
	if err != nil || !matches {
		return false, err
	}
	backup.adoptCursor(active)
	activeUnchanged, err := active.offsetMatches(active.file, active.info.Size())
	return activeUnchanged, err
}

func (f *logCursor) offsetMatches(file *os.File, size int64) (bool, error) {
	if size < f.offset {
		return false, nil
	}
	var found [64]byte
	if len(f.head) > 0 {
		n, err := file.ReadAt(found[:len(f.head)], 0)
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if !bytes.Equal(found[:n], f.head) {
			return false, nil
		}
	}
	if len(f.checkpoint) > 0 {
		n, err := file.ReadAt(found[:len(f.checkpoint)], f.offset-int64(len(f.checkpoint)))
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if !bytes.Equal(found[:n], f.checkpoint) {
			return false, nil
		}
	}
	return true, nil
}

func (f *logCursor) read(ctx context.Context, completeOnly bool, emit func(string) error) error {
	info, err := f.file.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if size > maxLogSize {
		return fmt.Errorf("%w: Mihomo log exceeds its size limit", store.ErrValidation)
	}
	unchanged, err := f.offsetMatches(f.file, size)
	if err != nil {
		return err
	}
	if !unchanged {
		f.reset()
	}
	if size == f.offset {
		return nil
	}
	startOffset := f.offset
	data, err := io.ReadAll(io.NewSectionReader(f.file, startOffset, size-startOffset))
	if err != nil {
		return err
	}
	if completeOnly {
		data = data[:bytes.LastIndexByte(data, '\n')+1]
	}
	reader := bufio.NewReaderSize(bytes.NewReader(data), 256<<10)
	for ctx.Err() == nil {
		line, err := redactedLogLine(reader, func() []string { return nil }, &f.inPrivateKey)
		if errors.Is(err, io.EOF) {
			if len(data) > 0 {
				if startOffset == int64(len(f.head)) && len(f.head) < 64 {
					need := 64 - len(f.head)
					f.head = append(f.head, data[:min(len(data), need)]...)
				}
				if len(data) >= 64 {
					f.checkpoint = append(f.checkpoint[:0], data[len(data)-64:]...)
				} else {
					combined := append(f.checkpoint, data...)
					f.checkpoint = append(f.checkpoint[:0], combined[max(0, len(combined)-64):]...)
				}
			}
			f.offset = startOffset + int64(len(data))
			return nil
		}
		if err != nil {
			return err
		}
		if err := emit(strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (f *logCursor) reset() {
	f.offset = 0
	f.head = f.head[:0]
	f.checkpoint = f.checkpoint[:0]
	f.inPrivateKey = false
}
