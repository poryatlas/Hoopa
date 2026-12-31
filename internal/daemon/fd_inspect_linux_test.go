//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func openDaemonFDPaths(t *testing.T) []string {
	t.Helper()
	const fdDir = "/proc/self/fd"
	fds, err := os.ReadDir(fdDir)
	us1Must(t, err)
	paths := make([]string, 0, len(fds))
	for _, fd := range fds {
		if path, err := os.Readlink(filepath.Join(fdDir, fd.Name())); err == nil {
			paths = append(paths, path)
		}
	}
	return paths
}
