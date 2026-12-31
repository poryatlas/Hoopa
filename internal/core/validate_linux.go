package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// AllowSelfMockCoreForTest is a no-op on Linux where test binaries can be
// launched directly via execveat without a Darwin release catalog pin.
func AllowSelfMockCoreForTest() {}

// OpenRunningMihomoBinary pins the verified executable of a running core for
// same-PID reload validation, including when its original path was replaced.
func OpenRunningMihomoBinary(expected platform.ProcessIdentity) (*os.File, error) {
	pidfd, err := platform.OpenProcessHandle(expected)
	if err != nil {
		return nil, err
	}
	defer pidfd.Close()
	file, identity, err := openMihomoFD("/proc/" + strconv.Itoa(expected.PID) + "/exe")
	if err != nil {
		return nil, err
	}
	exited, err := pidfd.Exited()
	if err != nil || exited || identity.Dev != expected.ExeDev || identity.Ino != expected.ExeIno {
		file.Close()
		if err != nil {
			return nil, err
		}
		return nil, platform.ErrProcessIdentity
	}
	return file, nil
}

func RunMihomoValidationWithSafePaths(ctx context.Context, valDirFD, valCfgFD, binFD *os.File, safePaths string) ([]byte, error) {
	errR, errW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer errR.Close()
	launchArgs := []string{"_core-launch", "--validate"}
	if safePaths != "" {
		launchArgs = append(launchArgs, "--safe-paths="+safePaths)
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", launchArgs...)
	cmd.Env = BuildMihomoChildEnv(launchHome)
	cmd.ExtraFiles = []*os.File{valDirFD, valCfgFD, binFD, errW}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		errW.Close()
		return nil, err
	}
	errW.Close()
	helperErr, _ := io.ReadAll(errR)
	waitErr := cmd.Wait()
	if trimmed := strings.TrimSpace(string(helperErr)); trimmed != "" {
		return out.Bytes(), fmt.Errorf("%w: %s", ErrValidateExec, trimmed)
	}
	return out.Bytes(), waitErr
}

// openAnonymousMihomoConfig supplies an immutable read-only config descriptor
// without writing any configuration to the filesystem.
func openAnonymousMihomoConfig(_ *store.Root, config []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("hoopa-mihomo-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "hoopa-mihomo-config")
	defer file.Close()
	if _, err := file.Write(config); err != nil {
		return nil, err
	}
	if err := file.Chmod(store.ReadOnlyFileMode); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, err
	}
	return os.Open("/proc/self/fd/" + strconv.Itoa(fd))
}
