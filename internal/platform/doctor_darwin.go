package platform

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The trial owns an unreaped direct child, so its PID cannot be reused
// while registering the observation or terminating the process group.
func observeTrialExit(pid int) error {
	fd, err := exitQueue(pid)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var events [1]unix.Kevent_t
	for {
		n, err := unix.Kevent(fd, nil, events[:], nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		e := events[0]
		if n != 1 || e.Flags&unix.EV_ERROR != 0 || e.Filter != unix.EVFILT_PROC || e.Ident != uint64(pid) || e.Fflags&unix.NOTE_EXIT == 0 {
			return ErrProcessIdentity
		}
		return nil
	}
}

// On Darwin XNU silently drops SYNs to a bind()-only TCPS_CLOSED socket
// instead of replying with RST/ECONNREFUSED. Bind an exclusive IPv4 TCP
// socket (no SO_REUSEADDR/SO_REUSEPORT) and connect it to a transient
// loopback peer so other binds fail with EADDRINUSE while third-party
// connects to the reserved local port get an immediate TCP RST/ECONNREFUSED.
func ReserveTrialPort() (*TrialPort, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	peerAddr := ln.Addr().(*net.TCPAddr)

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	addr := [4]byte{127, 0, 0, 1}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: addr}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	bound, err := unix.Getsockname(fd)
	a, ok := bound.(*unix.SockaddrInet4)
	if err != nil || !ok || a.Port == 0 || a.Addr != addr {
		unix.Close(fd)
		return nil, unix.EADDRNOTAVAIL
	}
	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, acceptErr := ln.Accept()
		ch <- accepted{conn: c, err: acceptErr}
	}()
	if err := unix.Connect(fd, &unix.SockaddrInet4{Addr: addr, Port: peerAddr.Port}); err != nil {
		unix.Close(fd)
		_ = ln.Close()
		if res := <-ch; res.conn != nil {
			_ = res.conn.Close()
		}
		return nil, err
	}
	res := <-ch
	if res.err != nil {
		closeTrialSocket(fd)
		unix.Close(fd)
		return nil, res.err
	}
	return &TrialPort{
		fd:       fd,
		peer:     res.conn,
		endpoint: netip.AddrPortFrom(netip.AddrFrom4(addr), uint16(a.Port)),
	}, nil
}

// Abort with RST on Close so the reserved port leaves zero TIME_WAIT residue.
func closeTrialSocket(fd int) {
	_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
}

// FlushTerminalInput discards input queued before a confirmation prompt.
func FlushTerminalInput(fd int) error {
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH)
}

const (
	TerminalRequest = unix.TIOCGETA
	PipeAtomicWrite = 512
)

func DescriptorPath(fd int) string { return fmt.Sprintf("/dev/fd/%d", fd) }

// OpenPrivateOutputFD opens an independent non-blocking descriptor for a
// terminal on Darwin via F_GETPATH. Opening /dev/fd/N on Darwin duplicates the
// existing open file description rather than creating a fresh O_NONBLOCK handle.
func OpenPrivateOutputFD(fd int) (int, error) {
	var orig unix.Stat_t
	if err := unix.Fstat(fd, &orig); err != nil {
		return -1, err
	}
	if orig.Mode&unix.S_IFMT != unix.S_IFCHR {
		return -1, unix.ENOTSUP
	}
	var buf [unix.PathMax]byte
	if _, _, errno := syscall.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		return -1, errno
	}
	n := bytes.IndexByte(buf[:], 0)
	if n <= 0 {
		return -1, unix.EINVAL
	}
	path := string(buf[:n])
	if !strings.HasPrefix(path, "/dev/") {
		return -1, unix.EINVAL
	}
	private, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return -1, err
	}
	var opened unix.Stat_t
	if err := unix.Fstat(private, &opened); err != nil || opened.Dev != orig.Dev || opened.Ino != orig.Ino || opened.Rdev != orig.Rdev {
		unix.Close(private)
		return -1, unix.ENODEV
	}
	return private, nil
}
