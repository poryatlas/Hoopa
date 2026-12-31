package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitLogReadersCloseDescriptors(t *testing.T) {
	dir := filepath.Join(canonicalTempDir(t), "state")
	state, err := store.OpenRoot(dir, true)
	geoTestMust(t, err)
	defer state.Close()
	logs, err := state.MkdirAll(logDir)
	geoTestMust(t, err)
	defer logs.Close()
	for _, name := range []string{logFile, logBackup} {
		geoTestMust(t, logs.WriteFileAtomic(name, []byte("line\n"), store.PrivateFileMode))
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	assertNoLogFDs := func() {
		t.Helper()
		for fd, target := range openFDPathsForTest(t) {
			if strings.HasPrefix(target, filepath.Join(dir, logDir)+"/") {
				t.Fatalf("log cursor leaked FD %s to %s", fd, target)
			}
		}
	}
	lines, err := ReadLogs(state, 2)
	geoTestMust(t, err)
	if len(lines) != 2 {
		t.Fatalf("read returned %q", lines)
	}
	assertNoLogFDs()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	geoTestMust(t, FollowLogs(ctx, state, 2, func(string) error {
		cancel()
		return nil
	}))
	assertNoLogFDs()
}

func TestUnitLogReaderRequiresPrivatePaths(t *testing.T) {
	for _, testCase := range []string{"directory_mode", "file_mode", "sticky_file", "setgid_file", "setuid_file", "sticky_backup", "hardlink"} {
		t.Run(testCase, func(t *testing.T) {
			path := filepath.Join(canonicalTempDir(t), "state")
			state, err := store.OpenRoot(path, true)
			geoTestMust(t, err)
			defer state.Close()
			logs, err := state.MkdirAll(logDir)
			geoTestMust(t, err)
			defer logs.Close()
			geoTestMust(t, logs.WriteFileAtomic(logFile, []byte("line\n"), store.PrivateFileMode))
			switch testCase {
			case "directory_mode":
				geoTestMust(t, os.Chmod(filepath.Join(path, logDir), 0o755))
			case "file_mode":
				geoTestMust(t, os.Chmod(filepath.Join(path, logDir, logFile), 0o644))
			case "sticky_file":
				geoTestMust(t, os.Chmod(filepath.Join(path, logDir, logFile), store.PrivateFileMode|os.ModeSticky))
			case "setgid_file":
				// Under Darwin /private/tmp, new files inherit group wheel (gid 0),
				// which silently drops S_ISGID on chmod unless owned by the caller's GID.
				p := filepath.Join(path, logDir, logFile)
				geoTestMust(t, os.Chown(p, -1, os.Getegid()))
				geoTestMust(t, os.Chmod(p, store.PrivateFileMode|os.ModeSetgid))
			case "setuid_file":
				geoTestMust(t, os.Chmod(filepath.Join(path, logDir, logFile), store.PrivateFileMode|os.ModeSetuid))
			case "sticky_backup":
				geoTestMust(t, logs.WriteFileAtomic(logBackup, []byte("backup\n"), store.PrivateFileMode))
				geoTestMust(t, os.Chmod(filepath.Join(path, logDir, logBackup), store.PrivateFileMode|os.ModeSticky))
			case "hardlink":
				geoTestMust(t, os.Link(filepath.Join(path, logDir, logFile), filepath.Join(path, logDir, logBackup)))
			}
			if lines, err := ReadLogs(state, 1); !errors.Is(err, store.ErrValidation) || len(lines) != 0 {
				t.Fatalf("unsafe logs returned %q, %v", lines, err)
			}
		})
	}
}

func TestUnitLogFollowerCopyTruncate(t *testing.T) {
	for _, active := range []string{"new\n", strings.Repeat("new active bytes ", 10) + "\n"} {
		state, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = state.Close() })
		logs, err := state.MkdirAll(logDir)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = logs.Close() })
		begin := "-----BEGIN " + "RSA " + "PRIVATE KEY-----"
		end := "-----END " + "RSA " + "PRIVATE KEY-----"
		initial := "already read\n" + begin + "\n"
		geoTestMust(t, logs.WriteFileAtomic(logBackup, []byte("old backup\n"), store.PrivateFileMode))
		geoTestMust(t, logs.WriteFileAtomic(logFile, []byte(initial), store.PrivateFileMode))
		follower, err := OpenLogFollower(context.Background(), state, 5)
		geoTestMust(t, err)
		t.Cleanup(follower.Close)
		if want := []string{"old backup", "already read", "<redacted>"}; !slices.Equal(follower.recent, want) {
			t.Fatalf("initial logs = %q, want %q", follower.recent, want)
		}
		copied := initial + "key body before copy\n" + end + "\nappended before copy\n"
		geoTestMust(t, logs.WriteFileAtomic(logBackup, []byte(copied), store.PrivateFileMode))
		file, err := logs.OpenFile(logFile, os.O_WRONLY|os.O_TRUNC)
		geoTestMust(t, err)
		_, err = file.WriteString(active)
		geoTestMust(t, errors.Join(err, file.Close()))
		var emitted []string
		for range 2 {
			geoTestMust(t, follower.files.poll(context.Background(), state, true, func(line string) error {
				emitted = append(emitted, line)
				return nil
			}))
		}
		want := []string{"<redacted>", "<redacted>", "appended before copy", strings.TrimSuffix(active, "\n")}
		if !slices.Equal(emitted, want) {
			t.Fatalf("copy-truncate emitted %q, want %q", emitted, want)
		}
	}

	t.Run("poll_between_copy_and_truncate", func(t *testing.T) {
		state, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = state.Close() })
		logs, err := state.MkdirAll(logDir)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = logs.Close() })
		geoTestMust(t, logs.WriteFileAtomic(logFile, []byte("seen\n"), store.PrivateFileMode))
		follower, err := OpenLogFollower(context.Background(), state, 5)
		geoTestMust(t, err)
		t.Cleanup(follower.Close)
		if !slices.Equal(follower.recent, []string{"seen"}) {
			t.Fatalf("initial = %q", follower.recent)
		}
		// Append "late", copy to .1, poll BEFORE truncating active, then truncate and write "next".
		f, err := logs.OpenFile(logFile, os.O_WRONLY|os.O_APPEND)
		geoTestMust(t, err)
		_, err = f.WriteString("late\n")
		geoTestMust(t, errors.Join(err, f.Close()))
		geoTestMust(t, logs.WriteFileAtomic(logBackup, []byte("seen\nlate\n"), store.PrivateFileMode))
		var emitted []string
		geoTestMust(t, follower.files.poll(context.Background(), state, true, func(line string) error {
			emitted = append(emitted, line)
			return nil
		}))
		f, err = logs.OpenFile(logFile, os.O_WRONLY|os.O_TRUNC)
		geoTestMust(t, err)
		_, err = f.WriteString("next\n")
		geoTestMust(t, errors.Join(err, f.Close()))
		geoTestMust(t, follower.files.poll(context.Background(), state, true, func(line string) error {
			emitted = append(emitted, line)
			return nil
		}))
		if want := []string{"late", "next"}; !slices.Equal(emitted, want) {
			t.Fatalf("poll-between-copy-and-truncate emitted %q, want %q", emitted, want)
		}
	})

	t.Run("overwrite_existing_backup_inode", func(t *testing.T) {
		state, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = state.Close() })
		logs, err := state.MkdirAll(logDir)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = logs.Close() })
		geoTestMust(t, logs.WriteFileAtomic(logBackup, []byte("old backup\n"), store.PrivateFileMode))
		geoTestMust(t, logs.WriteFileAtomic(logFile, []byte("seen\n"), store.PrivateFileMode))
		follower, err := OpenLogFollower(context.Background(), state, 5)
		geoTestMust(t, err)
		t.Cleanup(follower.Close)
		if !slices.Equal(follower.recent, []string{"old backup", "seen"}) {
			t.Fatalf("initial = %q", follower.recent)
		}
		// Overwrite the EXISTING .1 inode in-place (preserving inode) with the copy of active.
		b, err := logs.OpenFile(logBackup, os.O_WRONLY|os.O_TRUNC)
		geoTestMust(t, err)
		_, err = b.WriteString("seen\nlate\n")
		geoTestMust(t, errors.Join(err, b.Close()))
		f, err := logs.OpenFile(logFile, os.O_WRONLY|os.O_TRUNC)
		geoTestMust(t, err)
		_, err = f.WriteString("next\n")
		geoTestMust(t, errors.Join(err, f.Close()))
		var emitted []string
		geoTestMust(t, follower.files.poll(context.Background(), state, true, func(line string) error {
			emitted = append(emitted, line)
			return nil
		}))
		if want := []string{"late", "next"}; !slices.Equal(emitted, want) {
			t.Fatalf("overwrite-existing-backup emitted %q, want %q", emitted, want)
		}
	})

	t.Run("overwrite_existing_backup_same_banner", func(t *testing.T) {
		state, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = state.Close() })
		logs, err := state.MkdirAll(logDir)
		geoTestMust(t, err)
		t.Cleanup(func() { _ = logs.Close() })
		geoTestMust(t, logs.WriteFileAtomic(logBackup, []byte("banner\n"), store.PrivateFileMode))
		geoTestMust(t, logs.WriteFileAtomic(logFile, []byte("banner\nseen\n"), store.PrivateFileMode))
		follower, err := OpenLogFollower(context.Background(), state, 5)
		geoTestMust(t, err)
		t.Cleanup(follower.Close)
		if !slices.Equal(follower.recent, []string{"banner", "banner", "seen"}) {
			t.Fatalf("initial = %q", follower.recent)
		}
		// Overwrite the existing .1 inode in-place with a copy sharing the same opening banner.
		b, err := logs.OpenFile(logBackup, os.O_WRONLY|os.O_TRUNC)
		geoTestMust(t, err)
		_, err = b.WriteString("banner\nseen\nlate\n")
		geoTestMust(t, errors.Join(err, b.Close()))
		f, err := logs.OpenFile(logFile, os.O_WRONLY|os.O_TRUNC)
		geoTestMust(t, err)
		_, err = f.WriteString("next\n")
		geoTestMust(t, errors.Join(err, f.Close()))
		var emitted []string
		geoTestMust(t, follower.files.poll(context.Background(), state, true, func(line string) error {
			emitted = append(emitted, line)
			return nil
		}))
		if want := []string{"late", "next"}; !slices.Equal(emitted, want) {
			t.Fatalf("overwrite-existing-backup-same-banner emitted %q, want %q", emitted, want)
		}
	})
}

func TestUnitReadAndFollowMihomoLogs(t *testing.T) {
	state, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
	geoTestMust(t, err)
	defer state.Close()
	empty, err := ReadLogs(state, 0)
	geoTestMust(t, err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("absent logs: %#v", empty)
	}
	root, err := state.MkdirAll(logDir)
	geoTestMust(t, err)
	defer root.Close()
	credential := "http://fixture:" + "generated-pass" + "@origin.invalid"
	geoTestMust(t, root.WriteFileAtomic(logBackup, []byte("rotated out\nretained\n"), store.PrivateFileMode))
	geoTestMust(t, root.WriteFileAtomic(logFile, []byte("ready\n"+credential+"\n"), store.PrivateFileMode))
	recent, err := ReadLogs(state, 3)
	geoTestMust(t, err)
	if !slices.Equal(recent, []string{"retained", "ready", "http://origin.invalid"}) {
		t.Fatalf("unexpected recent lines: %q", recent)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	lines := make(chan string, 8)
	done := make(chan error, 1)
	go func() {
		done <- FollowLogs(ctx, state, 1, func(line string) error {
			lines <- line
			return nil
		})
	}()
	awaitLine := func(want string) {
		t.Helper()
		select {
		case line := <-lines:
			if line != want {
				t.Fatalf("stream line %q, want %q", line, want)
			}
		case err := <-done:
			t.Fatalf("log follow finished early: %v", err)
		case <-ctx.Done():
			t.Fatalf("stream never emitted %q", want)
		}
	}
	awaitLine("http://origin.invalid")
	writeToActive := func(flags int, line string) {
		t.Helper()
		file, err := root.OpenFile(logFile, flags)
		geoTestMust(t, err)
		_, err = file.WriteString(line)
		geoTestMust(t, errors.Join(err, file.Close()))
	}
	writeToActive(os.O_APPEND|os.O_WRONLY, "partial")
	writeToActive(os.O_APPEND|os.O_WRONLY, " line\n")
	awaitLine("partial line")
	writeToActive(os.O_APPEND|os.O_WRONLY, "last before rotation\n")
	geoTestMust(t, root.Rename(logFile, logBackup))
	writeToActive(os.O_CREATE|os.O_WRONLY, "first after rotation\n")
	awaitLine("last before rotation")
	awaitLine("first after rotation")
	replacement := strings.Repeat("truncated file ", 4)
	writeToActive(os.O_TRUNC|os.O_WRONLY, replacement+"\n")
	awaitLine(replacement)

	cancel()
	select {
	case err := <-done:
		geoTestMust(t, err)
	case <-time.After(time.Second):
		t.Fatal("log tailer did not stop after cancellation")
	}
}

func TestUnitReadMihomoLogsRejectsPathEscape(t *testing.T) {
	for _, name := range []string{logDir, logFile, logBackup} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(canonicalTempDir(t), "state")
			state, err := store.OpenRoot(home, true)
			geoTestMust(t, err)
			defer state.Close()
			outside := t.TempDir()
			link := filepath.Join(home, logDir)
			if name != logDir {
				geoTestMust(t, os.Mkdir(link, store.PrivateDirMode))
				link = filepath.Join(link, name)
				outside = filepath.Join(outside, name)
				geoTestMust(t, os.WriteFile(outside, []byte("unmanaged\n"), store.PrivateFileMode))
			}
			geoTestMust(t, os.Symlink(outside, link))
			lines, err := ReadLogs(state, 10)
			if !errors.Is(err, store.ErrValidation) || lines == nil || len(lines) != 0 {
				t.Fatalf("symlink outside log root accepted: %q %v", lines, err)
			}
		})
	}
}
