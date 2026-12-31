package platform

import (
	"errors"
	"fmt"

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

func trialSocket() (int, error) {
	return unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
}

const TerminalRequest = unix.TCGETS

func DescriptorPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }
