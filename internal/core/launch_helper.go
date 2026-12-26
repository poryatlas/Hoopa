package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/platform"
	"golang.org/x/sys/unix"
)

const (
	launchConfigFD = 4
	launchBinaryFD = 5
	launchHome     = "/proc/self/fd/3"
	launchConfig   = "/proc/self/fd/4"
)

// RunLaunchHelper is called only by the hidden CLI entrypoint. The caller
// must exit on error because privilege changes apply to this locked thread.
func RunLaunchHelper(args []string) (err error) {
	runtime.LockOSThread()
	if len(args) < 1 || len(args) > 2 || (args[0] != "--validate" && args[0] != "--live") {
		return errors.New("expected _core-launch --validate|--live [--safe-paths=<abs-dir>]")
	}
	var safePaths string
	if len(args) == 2 {
		val, ok := strings.CutPrefix(args[1], "--safe-paths=")
		if !ok || val == "" || !filepath.IsAbs(val) || filepath.Clean(val) != val || strings.ContainsAny(val, "\x00:") {
			return errors.New("invalid --safe-paths argument for _core-launch")
		}
		safePaths = val
	}
	live := args[0] == "--live"
	if live {
		errPipe := os.NewFile(7, "launcher errors")
		defer func() {
			if err != nil {
				_, _ = fmt.Fprintln(errPipe, err)
			}
			_ = errPipe.Close()
		}()
	} else if _, fcntlErr := unix.FcntlInt(6, unix.F_GETFD, 0); fcntlErr == nil {
		errPipe := os.NewFile(6, "validator errors")
		defer func() {
			if err != nil {
				_, _ = fmt.Fprintln(errPipe, err)
			}
			_ = errPipe.Close()
		}()
	}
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
