//go:build linux

package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func openFDPathsForTest(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	geoTestMust(t, err)
	paths := make(map[string]string, len(entries))
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		geoTestMust(t, err)
		paths[entry.Name()] = target
	}
	return paths
}
