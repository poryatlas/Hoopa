package core

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/poryatlas/hoopa/internal/platform"
)

var selfExecutable = func() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	// macOS temporary directories can be rooted under the /var alias.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	return resolved
}()

// Check the actual mapped vnode, then let OpenChildProcessHandle recheck
// start time, boot session, UID and vnode on both sides of kqueue registration.
func darwinChildHandle(child *os.Process, want platform.FileIdentity) (*platform.ProcessHandle, error) {
	boot, err := platform.BootID()
	if err != nil {
		return nil, err
	}
	start, err := platform.ProcessStarttime(child.Pid)
	if err != nil {
		return nil, err
	}
	dev, ino, err := platform.ProcessExeIdentity(child.Pid)
	if err != nil {
		return nil, err
	}
	if dev != want.Dev || ino != want.Ino {
		return nil, ErrIdentityUnverified
	}
	id := platform.NativeProcessIdentity(child.Pid, os.Geteuid(), boot, start, dev, ino)
	return platform.OpenChildProcessHandle(child, id)
}

// The shared launcher holds the live child behind FD 6 until publication.
// Pass only directory and image names to the helper. Its final environment
// is built afresh and never contains configuration or launch metadata.
func prepareDarwinLauncher(cmd *exec.Cmd) error {
	if len(cmd.ExtraFiles) != 5 {
		return ErrConfigFDUnproven
	}
	home, cfg, bin := cmd.ExtraFiles[0], cmd.ExtraFiles[1], cmd.ExtraFiles[2]
	if err := verifyDarwinConfig(cfg); err != nil {
		return err
	}
	if err := verifyDarwinHome(home); err != nil {
		return err
	}
	if _, err := verifyDarwinImage(bin); err != nil {
		return err
	}
	cmd.Env = append(cmd.Env, helperHome+"="+home.Name(), helperBinary+"="+bin.Name())
	return nil
}

func startDetached(cmd *exec.Cmd) (*platform.ProcessHandle, <-chan struct{}, error) {
	if selfExecutable == "" || cmd.Path != selfExecutable || len(cmd.Args) < 2 {
		return nil, nil, ErrIdentityUnverified
	}
	switch cmd.Args[1] {
	case "_core-launch":
		if err := prepareDarwinLauncher(cmd); err != nil {
			return nil, nil, err
		}
	case "_log-sink":
		if err := checkDarwinSink(cmd); err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, ErrIdentityUnverified
	}
	dev, ino, err := platform.ProcessExeIdentity(os.Getpid())
	if err != nil {
		return nil, nil, err
	}
	self, err := os.Open(selfExecutable)
	if err != nil {
		return nil, nil, err
	}
	defer self.Close()
	if err := verifyDarwinPath(self); err != nil {
		return nil, nil, err
	}
	stat, err := self.Stat()
	if err != nil {
		return nil, nil, err
	}
	st := stat.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != dev || st.Ino != ino {
		return nil, nil, ErrIdentityUnverified
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	h, err := darwinChildHandle(cmd.Process, platform.FileIdentity{Dev: dev, Ino: ino})
	if err != nil {
		// Still our unreaped child. Never signal by a separately looked-up PID.
		_ = cmd.Process.Kill()
		return nil, nil, errors.Join(err, cmd.Wait())
	}
	if cmd.Args[1] == "_core-launch" {
		// startCore owns the live child across exec, including failed launch.
		return h, nil, nil
	}
	done := make(chan struct{})
	go func() {
		// The parent closes the handle when the startup exchange ends.
		// Until then it may still need to signal an unresponsive sink.
		_ = h.Wait(context.Background())
		_ = cmd.Wait()
		close(done)
	}()
	return h, done, nil
}
