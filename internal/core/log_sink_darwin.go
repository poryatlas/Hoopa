package core

import (
	"os"
	"os/exec"

	"github.com/poryatlas/hoopa/internal/platform"
	"golang.org/x/sys/unix"
)

// startLogSink sends the redaction list only after startDetached has matched
// the helper to this executable and acquired a direct-child NOTE_EXIT handle.
// The shared RunLogSink owns rotation, redaction and the synced EOF marker.
func checkDarwinSink(cmd *exec.Cmd) error {
	stdin, ok := cmd.Stdin.(*os.File)
	if !ok || len(cmd.ExtraFiles) != 4 {
		return ErrIdentityUnverified
	}
	for _, pipe := range []struct {
		f    *os.File
		mode int
	}{
		{stdin, unix.O_RDONLY},             // log input
		{cmd.ExtraFiles[1], unix.O_WRONLY}, // readiness
		{cmd.ExtraFiles[2], unix.O_RDONLY}, // redactions
	} {
		var st unix.Stat_t
		if err := unix.Fstat(int(pipe.f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
			return ErrIdentityUnverified
		}
		flags, err := unix.FcntlInt(pipe.f.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != pipe.mode {
			return ErrIdentityUnverified
		}
	}
	return nil
}

// Only Linux supports adopting a sink for same-PID redaction updates. A
// Darwin kqueue proves exit, never the identity of a foreign pipe.
func procPipeIdentity(int, int) (platform.FileIdentity, error) {
	return platform.FileIdentity{}, unix.ENOTSUP
}
