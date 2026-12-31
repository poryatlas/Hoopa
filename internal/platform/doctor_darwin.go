package platform

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// The trial owns an unreaped direct child, so its PID cannot be reused
// while registering the observation or terminating the process group.
func observeTrialExit(pid int) error {
	fd, err := exitQueue(pid)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var events [1]unix.Kevent_t
	for {
		n, err := unix.Kevent(fd, nil, events[:], nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		e := events[0]
		if n != 1 || e.Flags&unix.EV_ERROR != 0 || e.Filter != unix.EVFILT_PROC || e.Ident != uint64(pid) || e.Fflags&unix.NOTE_EXIT == 0 {
			return ErrProcessIdentity
		}
		return nil
	}
}

func trialSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

const TerminalRequest = unix.TIOCGETA

func DescriptorPath(fd int) string { return fmt.Sprintf("/dev/fd/%d", fd) }
