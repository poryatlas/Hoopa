package daemon

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strconv"
	"testing"
	"unsafe"

	"github.com/poryatlas/hoopa/internal/platform"
	"golang.org/x/sys/unix"
)

func assertDaemonProcessNotExited(t *testing.T, pid int) {
	t.Helper()
	fd, err := platform.PidfdOpen(pid)
	us1Must(t, err)
	defer unix.Close(fd)
	exited, err := platform.PidfdExited(fd)
	us1Must(t, err)
	if exited {
		t.Fatal("unverified process was terminated")
	}
}

func dropProbeCapabilities() error {
	return platform.DropCapabilitiesAndLockNoNewPrivs()
}

func assertRestrictedCoreCapabilities(t *testing.T, values map[string]string) {
	t.Helper()
	for _, mask := range []string{"CapEff", "CapPrm"} {
		caps, err := strconv.ParseUint(values[mask], 16, 64)
		us1Must(t, err)
		if caps&(1<<unix.CAP_DAC_OVERRIDE) != 0 {
			t.Fatalf("CAP_DAC_OVERRIDE retained in %s", mask)
		}
	}
}

func watchHomeNoMutations(t *testing.T, home string) func(string) {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	us1Must(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	const writes = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	us1Must(t, filepath.WalkDir(home, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_, err = unix.InotifyAddWatch(fd, path, writes)
		}
		return err
	}))
	return func(label string) {
		t.Helper()
		var events [4096]byte
		n, err := unix.Read(fd, events[:])
		if !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("%s: read %d bytes, err=%v, events=%x", label, n, err, events[:max(n, 0)])
		}
	}
}

func exchangeTestPaths(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}

func enableTestChildSubreaper(t *testing.T) func() {
	t.Helper()
	var old int32
	us1Must(t, unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&old)), 0, 0, 0))
	us1Must(t, unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
	return func() {
		us1Must(t, unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, uintptr(old), 0, 0, 0))
	}
}
