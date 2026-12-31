//go:build darwin

package daemon

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openDaemonFDPaths(t *testing.T) []string {
	t.Helper()
	fds, err := os.ReadDir("/dev/fd")
	us1Must(t, err)
	paths := make([]string, 0, len(fds))
	for _, entry := range fds {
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
				us1Must(t, errno)
			}
		}
		if n := bytes.IndexByte(buf[:], 0); n > 0 {
			paths = append(paths, string(buf[:n]))
		}
	}
	return paths
}
