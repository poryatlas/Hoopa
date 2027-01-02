package store

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestV3DoctorLock(t *testing.T) {
	t.Run("private_ancestors", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "state")
		outer := filepath.Join(base, "snapshots")
		inner := filepath.Join(outer, "active")
		if err := os.MkdirAll(inner, PrivateDirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(inner, "manifest.json"), []byte("{}"), PrivateFileMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("snapshots", filepath.Join(base, "alias")); err != nil {
			t.Fatal(err)
		}
		root, err := OpenDiagnosticRoot(base)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		check := func(prefix string, allowed bool) {
			t.Helper()
			dir, dirErr := root.OpenDir(prefix + "/active")
			if dir != nil {
				dir.Close()
			}
			data, fileErr := root.ReadFile(prefix + "/active/manifest.json")
			if allowed {
				if dirErr != nil || fileErr != nil || string(data) != "{}" {
					t.Fatalf("private ancestors: dir=%v file=%v data=%q", dirErr, fileErr, data)
				}
			} else if !errors.Is(dirErr, ErrUnsafeDiagnosticInput) || !errors.Is(fileErr, ErrUnsafeDiagnosticInput) {
				t.Errorf("unsafe ancestors: dir=%v file=%v", dirErr, fileErr)
			}
		}
		check("alias", false)
		for _, path := range []string{outer, inner} {
			for _, mode := range []fs.FileMode{0755, ReadOnlyDirMode, PrivateDirMode} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				check("snapshots", mode != 0755)
				testMode(t, path, mode)
			}
		}
	})
	paths, err := ResolvePaths(filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	lock, err := paths.LockConfigReadOnly(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if lock.Root() != nil || lock.Exclusive() {
		t.Fatal("unexpected lock on empty home")
	}
	lock.Close()
	if _, err := os.Stat(paths.Root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty home created: %v", err)
	}

	cfg := testRoot(t, paths.ConfigDir)
	state := testRoot(t, paths.StateDir)
	if err := cfg.WriteJSONAtomic(stateOwnerFile, stateOwner{StateDir: paths.StateDir, Status: ownerCommitted}); err != nil {
		t.Fatal(err)
	}
	if err := state.WriteJSONAtomic(RuntimeStateFile, RuntimeState{ConfigDir: paths.ConfigDir, CoreHealth: "stopped"}); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{paths.ConfigDir, paths.StateDir} {
		if err := os.Chmod(dir, ReadOnlyDirMode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, PrivateDirMode) })
	}
	lock, err = paths.LockConfigReadOnly(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if lock.Exclusive() {
		t.Fatal("unexpected exclusive lock")
	}
	if _, err := lock.Root().OpenFile("write", os.O_CREATE|os.O_RDWR); !errors.Is(err, ErrValidation) {
		t.Fatalf("mutable diagnostic open: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.ConfigDir, configLockFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created lock: %v", err)
	}
	if ordinary, err := paths.LockConfig(false); err == nil {
		ordinary.Close()
		t.Fatal("ordinary lock accepted 0500")
	}
	for _, dir := range []string{paths.ConfigDir, paths.StateDir} {
		if err := os.Chmod(dir, PrivateDirMode); err != nil {
			t.Fatal(err)
		}
	}
	// A shared directory lock protects the interval before the first lock file exists.
	wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if writer, err := paths.LockConfigContext(wait, true); !errors.Is(err, context.DeadlineExceeded) {
		if writer != nil {
			writer.Close()
		}
		t.Fatalf("concurrent first writer: %v", err)
	}
	lock.Close()
	writer, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	wait, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if reader, err := paths.LockConfigReadOnly(wait); !errors.Is(err, context.DeadlineExceeded) {
		if reader != nil {
			reader.Close()
		}
		t.Fatalf("contended reader: %v", err)
	}
	writer.Close()
	reader, err := paths.LockConfigReadOnly(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Root().RemoveFile(configLockFile); !errors.Is(err, ErrValidation) {
		t.Fatalf("diagnostic root removed lock: %v", err)
	}
	reader.Close()

	for _, file := range []string{filepath.Join(paths.ConfigDir, configLockFile), filepath.Join(paths.ConfigDir, stateOwnerFile), filepath.Join(paths.StateDir, RuntimeStateFile)} {
		if err := os.Chmod(file, 0o644); err != nil {
			t.Fatal(err)
		}
		if reader, err := paths.LockConfigReadOnly(ctx); !errors.Is(err, ErrValidation) {
			if reader != nil {
				reader.Close()
			}
			t.Fatalf("accepted unsafe file %s: %v", file, err)
		}
		testMode(t, file, 0o644)
		if err := os.Chmod(file, PrivateFileMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.WriteJSONAtomic(RuntimeStateFile, RuntimeState{ConfigDir: filepath.Join(paths.Root, "another-config"), CoreHealth: "stopped"}); err != nil {
		t.Fatal(err)
	}
	if reader, err := paths.LockConfigReadOnly(ctx); !errors.Is(err, ErrValidation) {
		if reader != nil {
			reader.Close()
		}
		t.Fatalf("mismatched state binding: %v", err)
	}
}

func TestDaemonLockRechecksLinkCountAfterFlock(t *testing.T) {
	const migrationBarrier = ".ring-pair-migration"

	t.Run("hardlink_created_between_open_and_flock", func(t *testing.T) {
		paths, err := ResolvePaths(filepath.Join(t.TempDir(), "home"))
		if err != nil {
			t.Fatal(err)
		}
		hookCalled := false
		t.Cleanup(func() { beforeDaemonFlock = nil })
		beforeDaemonFlock = func(root *Root) {
			hookCalled = true
			var st unix.Stat_t
			if err := unix.Fstatat(root.FD(), daemonLockFile, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				t.Errorf("stat %s before link: %v", daemonLockFile, err)
				return
			}
			if st.Nlink != 1 {
				t.Errorf("initial Nlink = %d, want 1", st.Nlink)
				return
			}
			if err := unix.Linkat(root.FD(), daemonLockFile, root.FD(), migrationBarrier, 0); err != nil {
				t.Errorf("create migration barrier hardlink: %v", err)
			}
		}

		lock, err := paths.LockDaemon()
		if !hookCalled {
			t.Fatal("beforeDaemonFlock hook did not run")
		}
		if lock != nil {
			lock.Close()
			t.Fatal("LockDaemon succeeded despite migration barrier hardlink created before flock")
		}
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("LockDaemon error = %v, want %v", err, ErrValidation)
		}

		// Removing the hardlink barrier allows LockDaemon to succeed again.
		beforeDaemonFlock = nil
		if err := os.Remove(filepath.Join(paths.StateDir, migrationBarrier)); err != nil {
			t.Fatal(err)
		}
		lock, err = paths.LockDaemon()
		if err != nil {
			t.Fatalf("LockDaemon failed after removing migration barrier: %v", err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("lockfile_replaced_between_open_and_flock", func(t *testing.T) {
		paths, err := ResolvePaths(filepath.Join(t.TempDir(), "home"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { beforeDaemonFlock = nil })
		beforeDaemonFlock = func(root *Root) {
			if err := unix.Unlinkat(root.FD(), daemonLockFile, 0); err != nil {
				t.Errorf("unlink %s: %v", daemonLockFile, err)
				return
			}
			fd, err := unix.Openat(root.FD(), daemonLockFile, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, uint32(PrivateFileMode))
			if err != nil {
				t.Errorf("recreate %s: %v", daemonLockFile, err)
				return
			}
			_ = unix.Close(fd)
		}

		lock, err := paths.LockDaemon()
		if lock != nil {
			lock.Close()
			t.Fatal("LockDaemon succeeded despite inode replacement before flock")
		}
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("LockDaemon error = %v, want %v", err, ErrValidation)
		}
	})
}
