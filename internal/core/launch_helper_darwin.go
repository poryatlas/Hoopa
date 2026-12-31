package core

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const (
	launchHome   = "/"
	launchConfig = "/dev/fd/4"
	helperHome   = "HOOPA_LAUNCH_HOME"
	helperBinary = "HOOPA_LAUNCH_BINARY"
)

func darwinMihomoArgs(home string, live bool) []string {
	args := []string{"-d", home, "-f", launchConfig}
	if !live {
		return append([]string{"-t"}, args...)
	}
	return args
}

// Darwin devfs can duplicate the configuration descriptor, but /dev/fd/3
// is not a traversable GeoData directory. Check both protected paths against
// inherited descriptors after the parent publishes the runtime record.
func launchMihomo(live bool, safePaths string) error {
	// Validation uses a direct, observed child.
	if !live {
		return ErrValidateExec
	}
	gate := os.NewFile(6, "launcher gate")
	var signal [1]byte
	_, err := io.ReadFull(gate, signal[:])
	gate.Close()
	if err != nil || signal[0] != 1 {
		return errors.New("core launch gate closed")
	}
	home := os.NewFile(3, os.Getenv(helperHome))
	cfg := os.NewFile(4, "Mihomo config")
	bin := os.NewFile(5, os.Getenv(helperBinary))
	defer home.Close()
	defer cfg.Close()
	defer bin.Close()
	if err := verifyDarwinConfig(cfg); err != nil {
		return err
	}
	if err := verifyDarwinHome(home); err != nil {
		return err
	}
	if _, err := verifyDarwinImage(bin); err != nil {
		return err
	}
	// Neither the pinned image nor the launch-error pipe may survive exec.
	for fd := uintptr(0); fd <= 7; fd++ {
		if fd == 6 {
			continue
		}
		flags := 0
		if fd > 4 {
			flags = unix.FD_CLOEXEC
		}
		if _, err := unix.FcntlInt(fd, unix.F_SETFD, flags); err != nil {
			return err
		}
	}
	unix.Umask(0077)
	return unix.Exec(bin.Name(), append([]string{"mihomo"}, darwinMihomoArgs(home.Name(), true)...), BuildMihomoChildEnvWithSafePaths(home.Name(), safePaths))
}
