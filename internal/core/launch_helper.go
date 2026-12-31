package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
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
	return launchMihomo(live, safePaths)
}
