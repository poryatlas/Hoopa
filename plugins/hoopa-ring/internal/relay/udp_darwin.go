//go:build darwin

package relay

import (
	"encoding/binary"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// libproc's proc_pidinfo and proc_pidfdinfo use the __proc_info entry
// point. The LP64 XNU proc_info.h layouts are shared by arm64 and amd64.
func procInfo(call, flavor, fd uintptr, b []byte) (int, error) {
	n, _, errno := syscall.Syscall6(unix.SYS_PROC_INFO, call, uintptr(os.Getpid()), flavor, fd, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if errno != 0 {
		return 0, errno
	}
	if n > uintptr(len(b)) {
		return 0, unix.EOVERFLOW
	}
	return int(n), nil
}

func udpSockets(port uint16) (map[socketID]bool, error) {
	const (
		pidInfo             = 2
		pidFDInfo           = 3
		procPIDListFDs      = 1
		procPIDFDSocketInfo = 3
		procFDSocket        = 2
	)
	le := binary.LittleEndian
	for size := 1024; size <= 8<<20; size *= 2 {
		fds := make([]byte, size)
		n, err := procInfo(pidInfo, procPIDListFDs, 0, fds)
		if err != nil {
			return nil, err
		}
		if n == size {
			continue
		}
		if n == 0 || n%8 != 0 {
			return nil, ErrUnavailable
		}
		group := map[socketID]bool{}
		for i := 0; i < n; i += 8 {
			if le.Uint32(fds[i+4:]) != procFDSocket {
				continue
			}
			fd := uintptr(le.Uint32(fds[i:]))
			var b [792]byte // socket_fdinfo = proc_fileinfo + socket_info
			count, err := procInfo(pidFDInfo, procPIDFDSocketInfo, fd, b[:])
			if err != nil || count != len(b) {
				return nil, ErrUnavailable
			}
			family := le.Uint32(b[184:])
			if family != unix.AF_INET && family != unix.AF_INET6 || le.Uint32(b[180:]) != unix.IPPROTO_UDP {
				continue
			}
			if le.Uint32(b[176:]) != unix.SOCK_DGRAM || le.Uint32(b[256:]) != 1 {
				return nil, ErrUnavailable
			}
			in := b[264:] // soi_proto.pri_in
			if binary.BigEndian.Uint16(in[4:]) != port {
				continue
			}
			socket, generation := le.Uint64(b[160:]), le.Uint64(in[8:])
			if socket == 0 || generation == 0 || le.Uint32(b[4:])&1 != 0 {
				return nil, ErrUnavailable
			}
			group[socketID{key: strconv.FormatUint(socket, 16), generation: generation}] = true
		}
		return group, nil
	}
	return nil, unix.EOVERFLOW
}
