//go:build darwin

package gate

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinCallListPIDs  = 1
	darwinCallPIDInfo   = 2
	darwinCallPIDFDInfo = 3

	darwinProcAllPIDs         = 1
	darwinProcPIDListFDs      = 1
	darwinProcPIDFDSocketInfo = 3
	darwinProcFDSocket        = 2
	darwinSockInfoTCP         = 2
	darwinTCPStateListen      = 1
	darwinTCPStateEstablished = 4
	darwinTCPStateCloseWait   = 5
)

func darwinProcInfo(call, pidOrType, flavor, arg uintptr, b []byte) (int, error) {
	if len(b) == 0 {
		return 0, unix.EINVAL
	}
	n, _, errno := syscall.Syscall6(unix.SYS_PROC_INFO, call, pidOrType, flavor, arg, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if errno != 0 {
		return 0, errno
	}
	if n > uintptr(len(b)) {
		return 0, unix.EOVERFLOW
	}
	return int(n), nil
}

func darwinAllPIDs() ([]int, error) {
	le := binary.LittleEndian
	for size := 4096; size <= 8<<20; size *= 2 {
		buf := make([]byte, size)
		n, err := darwinProcInfo(darwinCallListPIDs, darwinProcAllPIDs, 0, 0, buf)
		if err != nil {
			return nil, err
		}
		if n == size {
			continue
		}
		if n <= 0 || n%4 != 0 {
			return nil, ErrTarget
		}
		pids := make([]int, 0, n/4)
		for i := 0; i < n; i += 4 {
			pid := int(int32(le.Uint32(buf[i:])))
			if pid > 0 {
				pids = append(pids, pid)
			}
		}
		return pids, nil
	}
	return nil, ErrTarget
}

func darwinPIDSockets(pid int, fn func(b []byte)) {
	le := binary.LittleEndian
	for size := 1024; size <= 4<<20; size *= 2 {
		fds := make([]byte, size)
		n, err := darwinProcInfo(darwinCallPIDInfo, uintptr(pid), darwinProcPIDListFDs, 0, fds)
		if err != nil {
			return
		}
		if n == size {
			continue
		}
		if n <= 0 || n%8 != 0 {
			return
		}
		for i := 0; i < n; i += 8 {
			if le.Uint32(fds[i+4:]) != darwinProcFDSocket {
				continue
			}
			fd := uintptr(le.Uint32(fds[i:]))
			var b [792]byte // socket_fdinfo = proc_fileinfo + socket_info
			count, err := darwinProcInfo(darwinCallPIDFDInfo, uintptr(pid), darwinProcPIDFDSocketInfo, fd, b[:])
			if err != nil || count != len(b) {
				continue
			}
			fn(b[:])
		}
		return
	}
}

func darwinAddr(raw []byte, v4 bool) (netip.Addr, bool) {
	if v4 {
		var ip [4]byte
		copy(ip[:], raw[12:16])
		return netip.AddrFrom4(ip), true
	}
	var ip [16]byte
	copy(ip[:], raw[:16])
	return netip.AddrFrom16(ip).Unmap(), true
}

// Read the listening process and TCP socket identity via XNU proc_info.
func loopbackOwnerSnapshot(ctx context.Context, target netip.AddrPort, conn net.Conn) (string, error) {
	if ctx.Err() != nil || !target.IsValid() || target.Port() == 0 {
		return "", ErrTarget
	}
	addr := target.Addr()
	if addr != netip.MustParseAddr("127.0.0.1") && addr != netip.MustParseAddr("::1") {
		return "", ErrTarget
	}

	var localAP netip.AddrPort
	if conn != nil {
		var err error
		localAP, err = netip.ParseAddrPort(conn.LocalAddr().String())
		if err != nil || !localAP.IsValid() || localAP.Port() == 0 || localAP.Addr().Unmap() != addr {
			return "", ErrTarget
		}
		remoteAP, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil || remoteAP.Addr().Unmap() != addr || remoteAP.Port() != target.Port() {
			return "", ErrTarget
		}
	}

	pids, err := darwinAllPIDs()
	if err != nil {
		return "", ErrTarget
	}
	le := binary.LittleEndian
	var exact, wildcard []darwinListener
	acceptedPIDs := map[int]bool{}

	for _, pid := range pids {
		if ctx.Err() != nil {
			return "", ErrTarget
		}
		var foundListen []darwinListener
		darwinPIDSockets(pid, func(b []byte) {
			family := le.Uint32(b[184:])
			if family != unix.AF_INET && family != unix.AF_INET6 {
				return
			}
			if le.Uint32(b[180:]) != unix.IPPROTO_TCP || le.Uint32(b[176:]) != unix.SOCK_STREAM || le.Uint32(b[256:]) != darwinSockInfoTCP {
				return
			}
			in := b[264:] // soi_proto.pri_tcp.tcpsi_ini (80 bytes) + tcpsi_state at offset 80
			lport := binary.BigEndian.Uint16(in[4:6])
			if lport != target.Port() {
				return
			}
			v4 := family == unix.AF_INET
			lip, ok := darwinAddr(in[48:64], v4)
			if !ok {
				return
			}
			tcpState := le.Uint32(in[80:84])
			switch tcpState {
			case darwinTCPStateListen:
				isExact := lip == addr
				isWild := lip.IsUnspecified() && (lip.Is4() == addr.Is4() || addr.Is4() && lip.Is6())
				if !isExact && !isWild {
					return
				}
				sock := le.Uint64(b[160:168])
				gen := le.Uint64(in[8:16])
				if sock == 0 || gen == 0 {
					return
				}
				foundListen = append(foundListen, darwinListener{
					pid:        pid,
					socketAddr: sock,
					generation: gen,
					exact:      isExact,
				})
			case darwinTCPStateEstablished, darwinTCPStateCloseWait:
				if conn == nil {
					return
				}
				fport := binary.BigEndian.Uint16(in[0:2])
				if fport != localAP.Port() {
					return
				}
				fip, ok := darwinAddr(in[32:48], v4)
				if ok && lip == addr && fip == localAP.Addr().Unmap() {
					acceptedPIDs[pid] = true
				}
			}
		})
		if len(foundListen) == 0 {
			continue
		}
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || int(kp.Proc.P_pid) != pid {
			return "", ErrTarget
		}
		for _, item := range foundListen {
			item.uid = kp.Eproc.Ucred.Uid
			item.startSec = kp.Proc.P_starttime.Sec
			item.startUsec = kp.Proc.P_starttime.Usec
			if item.exact {
				exact = append(exact, item)
			} else {
				wildcard = append(wildcard, item)
			}
		}
	}

	if conn != nil && len(acceptedPIDs) == 0 {
		owner, err := resolveDarwinOwner(exact, wildcard, false, nil)
		if err != nil {
			return "", ErrTarget
		}
		return owner, errAcceptPending
	}
	return resolveDarwinOwner(exact, wildcard, conn != nil, acceptedPIDs)
}

const processSeparator = ":listeners="

func targetProgram(owner string) (string, string, error) {
	pid, start, err := processID(owner, "v1:darwin:uid=")
	if err != nil {
		return "", "", err
	}
	const procPIDPathInfo = 11
	var buf [4096]byte
	// PROC_PIDPATHINFO writes a NUL-terminated path. Unlike the fixed
	// record flavors it can return zero after filling the buffer.
	if _, err := darwinProcInfo(darwinCallPIDInfo, uintptr(pid), procPIDPathInfo, 0, buf[:]); err != nil {
		return "", "", ErrTarget
	}
	n := bytes.IndexByte(buf[:], 0)
	if n <= 1 || buf[0] != '/' {
		return "", "", ErrTarget
	}
	path := string(buf[:n])
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp.Eproc.Ucred.Uid != uint32(os.Geteuid()) || int(kp.Proc.P_pid) != pid || fmt.Sprintf("%d.%d", kp.Proc.P_starttime.Sec, kp.Proc.P_starttime.Usec) != start {
		return "", "", ErrTarget
	}
	boot, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return "", "", ErrTarget
	}
	return path, fmt.Sprintf("%d.%d", boot.Sec, boot.Usec), nil
}
