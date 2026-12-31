package compiler

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func watchConfigReadOnce(t *testing.T, path string) func() {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	// Alternating open and close events let inotify distinguish repeat reads.
	if _, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN|unix.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		var events [8 * unix.SizeofInotifyEvent]byte
		n, err := unix.Read(fd, events[:])
		if err != nil || n != 2*unix.SizeofInotifyEvent {
			t.Fatalf("compile must open and close config.yaml exactly once, got %d event bytes: %v", n, err)
		}
	}
}

func assertSealedValidationConfig(t *testing.T, config *os.File) {
	t.Helper()
	const requiredSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	seals, err := unix.FcntlInt(config.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || seals&requiredSeals != requiredSeals {
		t.Fatalf("validation config must be anonymous and sealed (seals=%x): %v", seals, err)
	}
}

func validateExecProbe() error {
	for fd := range 5 {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			return fmt.Errorf("expected inherited FD %d: %v", fd, err)
		}
	}
	for _, fd := range []uintptr{5, 6} {
		flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
		if !errors.Is(err, unix.EBADF) && (err != nil || flags&unix.FD_CLOEXEC == 0) {
			return fmt.Errorf("unexpected inherited FD %d: %v", fd, err)
		}
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if !bytes.Contains(data, []byte("NoNewPrivs:\t1\n")) || !bytes.Contains(data, []byte("Umask:\t0077\n")) {
		return errors.New("launcher restrictions were lost across exec")
	}
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&h, &caps[0]); err != nil {
		return err
	}
	if (caps[0].Effective|caps[0].Permitted)&(1<<unix.CAP_DAC_OVERRIDE) != 0 {
		return errors.New("CAP_DAC_OVERRIDE remained after exec")
	}
	err = os.WriteFile("/proc/self/fd/3/probe-write", []byte("should not be created"), 0o600)
	if !errors.Is(err, unix.EACCES) {
		return fmt.Errorf("sealed validation home write returned %v, want EACCES", err)
	}
	return nil
}
