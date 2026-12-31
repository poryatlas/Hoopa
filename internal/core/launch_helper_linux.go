package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/poryatlas/hoopa/internal/platform"
	"golang.org/x/sys/unix"
)

func nativeLaunchCheck() error { return nil }

const selfExecutable = "/proc/self/exe"
const (
	launchConfigFD = 4
	launchBinaryFD = 5
	launchHome     = "/proc/self/fd/3"
	launchConfig   = "/proc/self/fd/4"
)

func launchMihomo(live bool, safePaths string) error {
	if err := platform.DropCapabilitiesAndLockNoNewPrivs(); err != nil {
		return err
	}
	if err := prepareExecFDs(); err != nil {
		return fmt.Errorf("prepare launcher descriptors: %w", err)
	}
	argv := []string{"mihomo"}
	if live {
		goPipe := os.NewFile(6, "launcher gate")
		var signal [1]byte
		_, err := io.ReadFull(goPipe, signal[:])
		goPipe.Close()
		if err != nil || signal[0] != 1 {
			return errors.New("core launch gate closed")
		}
	} else {
		argv = append(argv, "-t")
	}
	argv = append(argv, "-d", launchHome, "-f", launchConfig)
	return platform.ExecveatFD(launchBinaryFD, argv, BuildMihomoChildEnvWithSafePaths(launchHome, safePaths))
}

func prepareExecFDs() error {
	if _, err := unix.FcntlInt(launchBinaryFD, unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return err
	}
	for fd := 0; fd <= launchConfigFD; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			return err
		}
	}
	err := unix.CloseRange(launchBinaryFD+1, ^uint(0), unix.CLOSE_RANGE_CLOEXEC)
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EPERM) {
		return err
	}
	// CLOSE_RANGE_CLOEXEC may be unavailable on Linux 5.10.
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, entry := range fds {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return err
		}
		if fd > launchBinaryFD {
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
				return err
			}
		}
	}
	return nil
}

func procPipeIdentity(pid, fd int) (platform.FileIdentity, error) {
	var st unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/fd/%d", pid, fd), &st); err != nil {
		return platform.FileIdentity{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return platform.FileIdentity{}, errors.New("process descriptor is not a pipe")
	}
	return platform.FileIdentity{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

// startDetached starts one reaper and returns a kernel-pinned handle to the
// child. Getting the pidfd during clone avoids reuse after a fast exit.
func startDetached(cmd *exec.Cmd) (*platform.ProcessHandle, <-chan struct{}, error) {
	fd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, PidFD: &fd}
	if err := cmd.Start(); err != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	if fd < 0 {
		_ = cmd.Process.Kill()
		<-done
		return nil, nil, errors.New("could not acquire detached child pidfd")
	}
	return platform.HandleFromPidfd(fd), done, nil
}
