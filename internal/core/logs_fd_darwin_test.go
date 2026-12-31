//go:build darwin

package core

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openFDPathsForTest(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir("/dev/fd")
	geoTestMust(t, err)
	paths := make(map[string]string, len(entries))
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd < 0 {
			continue
		}
		var buf [4096]byte
		_, _, errno := syscall.Syscall(unix.SYS_FCNTL, uintptr(fd), uintptr(unix.F_GETPATH), uintptr(unsafe.Pointer(&buf[0])))
		if errno != 0 {
			switch errno {
			case unix.EBADF, unix.ENOTTY, unix.EINVAL, unix.ENOENT, unix.ENOTSUP, unix.EOPNOTSUPP:
				continue
			default:
				geoTestMust(t, errno)
			}
		}
		if n := bytes.IndexByte(buf[:], 0); n > 0 {
			paths[entry.Name()] = string(buf[:n])
		}
	}
	return paths
}
