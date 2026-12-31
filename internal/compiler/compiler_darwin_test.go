package compiler

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func watchConfigReadOnce(*testing.T, string) func() {
	return func() {}
}

func assertSealedValidationConfig(t *testing.T, config *os.File) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(int(config.Fd()), &st); err != nil || st.Mode != unix.S_IFREG|0o400 || st.Nlink != 0 {
		t.Fatalf("validation config must be anonymous and read-only (mode=%#o nlink=%d): %v", st.Mode, st.Nlink, err)
	}
	flags, err := unix.FcntlInt(config.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatalf("validation config must be opened read-only (flags=%#x): %v", flags, err)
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
	return nil
}
