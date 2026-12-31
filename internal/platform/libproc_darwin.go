package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The LP64 libproc ABI is shared by Darwin arm64 and amd64. Use the same
// __proc_info entry point as proc_pidinfo and proc_pidfdinfo without cgo.
// Layouts and selectors: XNU bsd/sys/proc_info{,_private}.h.
const (
	pidInfo             = 2
	pidFDInfo           = 3
	procPIDListFDs      = 1
	procPIDTBSDInfo     = 3
	procPIDPathInfo     = 11
	procPIDFDSocketInfo = 3
	procFDSocket        = 2
	tcpListen           = 1
	tcpEstablished      = 4
)

func procInfo(call, pid, flavor, arg int, b []byte) (int, error) {
	if pid <= 0 || pid > 1<<31-1 || len(b) == 0 {
		return 0, unix.EINVAL
	}
	n, _, errno := syscall.Syscall6(unix.SYS_PROC_INFO, uintptr(call), uintptr(pid), uintptr(flavor), uintptr(arg), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if errno != 0 {
		return 0, errno
	}
	if n > uintptr(len(b)) {
		return 0, unix.EOVERFLOW
	}
	return int(n), nil
}

func fixedInfo(call, pid, flavor, arg int, b []byte) error {
	n, err := procInfo(call, pid, flavor, arg, b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return errors.New("short libproc record")
	}
	return nil
}

type bsdInfo struct {
	uid, ppid int
	start     uint64
}

func readBSDInfo(pid int) (bsdInfo, error) {
	var b [136]byte // proc_bsdinfo
	if err := fixedInfo(pidInfo, pid, procPIDTBSDInfo, 0, b[:]); err != nil {
		return bsdInfo{}, err
	}
	le := binary.LittleEndian
	if int(le.Uint32(b[12:])) != pid {
		return bsdInfo{}, ErrProcessIdentity
	}
	if le.Uint32(b[4:]) == 5 {
		return bsdInfo{}, unix.ESRCH
	} // SZOMB
	sec, usec := le.Uint64(b[120:]), le.Uint64(b[128:])
	if sec == 0 || usec >= 1e6 || sec > (^uint64(0)-usec)/1e6 {
		return bsdInfo{}, ErrProcessIdentity
	}
	return bsdInfo{uid: int(le.Uint32(b[20:])), ppid: int(le.Uint32(b[16:])), start: sec*1e6 + usec}, nil
}

// proc_pidpath uses the kernel's executable vnode and returns a terminated
// path (unlike fixed-size flavors, the kernel does not return a byte count).
func executablePath(pid int) (string, error) {
	var b [4096]byte
	if _, err := procInfo(pidInfo, pid, procPIDPathInfo, 0, b[:]); err != nil {
		return "", err
	}
	n := bytes.IndexByte(b[:], 0)
	if n <= 1 || b[0] != '/' {
		return "", ErrProcessIdentity
	}
	return string(b[:n]), nil
}

type socketRecord struct {
	fd, protocol, state int
	socket, generation  uint64
	local, remote       netip.AddrPort
	shared              bool
}

func socketInfo(pid, fd int) (socketRecord, error) {
	var b [792]byte // proc_fileinfo (24), socket_info (768)
	if err := fixedInfo(pidFDInfo, pid, procPIDFDSocketInfo, fd, b[:]); err != nil {
		return socketRecord{}, err
	}
	return decodeSocket(fd, b)
}

func decodeSocket(fd int, b [792]byte) (socketRecord, error) {
	le := binary.LittleEndian
	family := le.Uint32(b[184:])
	protocol := le.Uint32(b[180:])
	if family != unix.AF_INET && family != unix.AF_INET6 || protocol != unix.IPPROTO_TCP && protocol != unix.IPPROTO_UDP {
		return socketRecord{}, nil
	}
	kind, typ := le.Uint32(b[256:]), le.Uint32(b[176:])
	if protocol == unix.IPPROTO_TCP && (kind != 2 || typ != unix.SOCK_STREAM) || protocol == unix.IPPROTO_UDP && (kind != 1 || typ != unix.SOCK_DGRAM) {
		return socketRecord{}, ErrProcessIdentity
	}
	in := b[264:] // soi_proto.tcp_sockinfo.tcpsi_ini or soi_proto.in_sockinfo
	endpoint := func(addr, port int) netip.AddrPort {
		ip := netip.AddrFrom16([16]byte(in[addr:]))
		if family == unix.AF_INET {
			ip = netip.AddrFrom4([4]byte(in[addr+12:]))
		}
		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(in[port:]))
	}
	s := socketRecord{fd: fd, protocol: int(protocol), socket: le.Uint64(b[160:]), generation: le.Uint64(in[8:]),
		local: endpoint(48, 4), remote: endpoint(32, 0),
		// A shared fileglob or SO_REUSEPORT cannot prove unique ownership.
		shared: le.Uint32(b[4:])&1 != 0 || le.Uint16(b[188:])&unix.SO_REUSEPORT != 0}
	if protocol == unix.IPPROTO_TCP {
		s.state = int(le.Uint32(in[80:]))
	}
	return s, nil
}

func sockets(ctx context.Context, pid int) ([]socketRecord, error) {
	for size := 1024; size <= 8<<20; size *= 2 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := make([]byte, size)
		n, err := procInfo(pidInfo, pid, procPIDListFDs, 0, b)
		if err != nil {
			return nil, err
		}
		if n == len(b) {
			continue
		}
		if n%8 != 0 {
			return nil, ErrProcessIdentity
		}
		var result []socketRecord
		for i := 0; i < n; i += 8 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if binary.LittleEndian.Uint32(b[i+4:]) != procFDSocket {
				continue
			}
			fd := int(binary.LittleEndian.Uint32(b[i:]))
			s, err := socketInfo(pid, fd)
			if err != nil {
				return nil, err
			}
			if s.protocol != 0 {
				result = append(result, s)
			}
		}
		return result, nil
	}
	return nil, unix.EOVERFLOW
}

// A path can be replaced between lookups. Match its pinned inode to the
// first executable VM region's vnode, independent of the pathname.
func verifyMappedImage(pid int, st unix.Stat_t) error {
	const procPIDRegionPathInfo = 8
	var region [1272]byte // proc_regioninfo (96), vnode_info_path (1176)
	le := binary.LittleEndian
	var address uint64
	for range 128 {
		if err := fixedInfo(pidInfo, pid, procPIDRegionPathInfo, int(address), region[:]); err != nil {
			return err
		}
		if le.Uint32(region[:])&unix.PROT_EXEC != 0 {
			if le.Uint32(region[96:]) != uint32(st.Dev) || le.Uint64(region[104:]) != st.Ino {
				return ErrLiveProcessIdentityMismatch
			}
			return nil
		}
		next := le.Uint64(region[80:]) + le.Uint64(region[88:])
		if next <= address {
			return ErrLiveProcessIdentityMismatch
		}
		address = next
	}
	return ErrLiveProcessIdentityMismatch
}
