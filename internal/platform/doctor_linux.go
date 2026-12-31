package platform

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

func observeTrialExit(pid int) error {
	var status unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &status, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func ReserveTrialPort() (*TrialPort, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, err
	}
	addr := [4]byte{127, 0, 0, 1}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: addr}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	bound, err := unix.Getsockname(fd)
	a, ok := bound.(*unix.SockaddrInet4)
	if err != nil || !ok || a.Port == 0 || a.Addr != addr {
		unix.Close(fd)
		return nil, unix.EADDRNOTAVAIL
	}
	return &TrialPort{fd: fd, endpoint: netip.AddrPortFrom(netip.AddrFrom4(addr), uint16(a.Port))}, nil
}

func closeTrialSocket(int) {}

// FlushTerminalInput discards input queued before a confirmation prompt.
func FlushTerminalInput(fd int) error {
	return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}

const (
	TerminalRequest = unix.TCGETS
	PipeAtomicWrite = 4096
)

func DescriptorPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }

// OpenPrivateOutputFD opens a separate non-blocking file description for an
// inherited pipe or terminal so O_NONBLOCK never mutates the caller's flags.
func OpenPrivateOutputFD(fd int) (int, error) {
	return unix.Open(DescriptorPath(fd), unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
}
