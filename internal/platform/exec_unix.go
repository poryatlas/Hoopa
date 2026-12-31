//go:build linux || darwin

package platform

import (
	"errors"
	"os"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// Exec replaces Hoopa with argv, using the caller's original umask and
// leaving its file descriptors, working directory, and arguments intact.
// A missing target returns ENOENT. Other failures mean it could not execute.
func Exec(argv, env []string) error {
	command := argv[0]
	if strings.ContainsRune(command, '/') {
		return execAt(command, argv, env)
	}

	path, exists := os.LookupEnv("PATH")
	if !exists {
		return unix.ENOENT
	}
	var denied error
	for _, dir := range strings.Split(path, ":") {
		if dir == "" {
			dir = "."
		}
		err := execAt(dir+"/"+command, argv, env)
		switch {
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
			continue
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EISDIR):
			// A later PATH entry can still supply an executable.
			denied = err
		default:
			return err
		}
	}
	if denied != nil {
		return denied
	}
	return unix.ENOENT
}

func execAt(path string, argv, env []string) error {
	previous := unix.Umask(store.OrigUmask())
	err := unix.Exec(path, argv, env)
	unix.Umask(previous)

	if errors.Is(err, unix.ENOENT) {
		// execve also returns ENOENT for an existing script or binary whose
		// interpreter is missing. Report that case as not executable.
		if _, statErr := os.Stat(path); statErr == nil {
			return unix.ENOEXEC
		}
	}
	return err
}
