package daemon

import (
	"io/fs"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func assertDaemonProcessNotExited(t *testing.T, pid int) {
	t.Helper()
	if err := unix.Kill(pid, 0); err != nil {
		t.Fatalf("unverified process was terminated: %v", err)
	}
}

func dropProbeCapabilities() error {
	return nil
}

func assertRestrictedCoreCapabilities(*testing.T, map[string]string) {}

type homeTreeEntry struct {
	mode    fs.FileMode
	size    int64
	modTime time.Time
}

func snapshotHomeTree(t *testing.T, home string) map[string]homeTreeEntry {
	t.Helper()
	snap := make(map[string]homeTreeEntry)
	us1Must(t, filepath.WalkDir(home, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		snap[path] = homeTreeEntry{mode: info.Mode(), size: info.Size(), modTime: info.ModTime()}
		return nil
	}))
	return snap
}

func watchHomeNoMutations(t *testing.T, home string) func(string) {
	t.Helper()
	before := snapshotHomeTree(t, home)
	return func(label string) {
		t.Helper()
		after := snapshotHomeTree(t, home)
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: filesystem tree changed", label)
		}
	}
}

func exchangeTestPaths(a, b string) error {
	return unix.RenameatxNp(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_SWAP)
}

func enableTestChildSubreaper(*testing.T) func() {
	return func() {}
}
