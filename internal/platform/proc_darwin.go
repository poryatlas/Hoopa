package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"golang.org/x/sys/unix"
)

const PathOpenFlag = unix.O_EVTONLY

func ChangeTime(st *syscall.Stat_t) syscall.Timespec { return st.Ctimespec }

func BootID() (string, error) {
	id, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return "", err
	}
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return "", errors.New("invalid Darwin boot session")
	}
	return id, nil
}

func ProcessStarttime(pid int) (uint64, error) {
	info, err := readBSDInfo(pid)
	return info.start, err
}

func ProcessExeIdentity(pid int) (dev, ino uint64, err error) {
	path, err := executablePath(pid)
	if err != nil {
		return 0, 0, err
	}
	fd, err := unix.Open(path, unix.O_EVTONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, 0, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Nlink == 0 {
		return 0, 0, ErrLiveProcessIdentityMismatch
	}
	if err := verifyMappedImage(pid, st); err != nil {
		return 0, 0, err
	}
	again, err := executablePath(pid)
	if err != nil {
		return 0, 0, err
	}
	if path != again {
		return 0, 0, ErrLiveProcessIdentityMismatch
	}
	return uint64(st.Dev), st.Ino, nil
}

func verifyIdentity(id ProcessIdentity, exe bool) error {
	if !id.native() || id.UID < 0 || id.StartTime == 0 || id.BootSession == "" {
		return ErrProcessIdentity
	}
	boot, err := BootID()
	if err != nil {
		return err
	}
	if boot != id.BootSession {
		return ErrProcessIdentity
	}
	info, err := readBSDInfo(id.PID)
	if err != nil {
		return err
	}
	if info.start != id.StartTime {
		return ErrProcessIdentity
	}
	if info.uid != id.UID {
		return ErrLiveProcessIdentityMismatch
	}
	if exe {
		dev, ino, err := ProcessExeIdentity(id.PID)
		if err != nil {
			return err
		}
		if ino == 0 || id.ExeDev != dev || id.ExeIno != ino {
			return ErrLiveProcessIdentityMismatch
		}
	}
	return nil
}

func exitQueue(pid int) (int, error) {
	if pid <= 0 {
		return -1, unix.EINVAL
	}
	fd, err := unix.Kqueue()
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	changes := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ENABLE | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}}
	if _, err = unix.Kevent(fd, changes, nil, nil); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func verifiedQueue(id ProcessIdentity, exe bool) (int, error) {
	if err := verifyIdentity(id, exe); err != nil {
		return -1, err
	}
	fd, err := exitQueue(id.PID)
	if err != nil {
		return -1, err
	}
	if err := verifyIdentity(id, exe); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if exited, err := PidfdExited(fd); err != nil || exited {
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		return -1, unix.ESRCH
	}
	return fd, nil
}

// Legacy descriptor consumers can observe the kqueue but never use it
// as a signaling capability. Polling leaves the one-shot event queued.
func OpenVerifiedPidfd(id ProcessIdentity) (int, error) { return verifiedQueue(id, true) }

func OpenProcessPidfd(id ProcessIdentity) (int, error) { return verifiedQueue(id, false) }

func PidfdExited(fd int) (bool, error) {
	if fd < 0 {
		return false, unix.EBADF
	}
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(p, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		if p[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return false, unix.EBADF
		}
		return p[0].Revents&unix.POLLIN != 0, nil
	}
}

func PollPidfd(ctx context.Context, fd int) error {
	return (&ProcessHandle{fd: fd, open: fd >= 0}).Wait(ctx)
}

func PidfdSendSignal(int, unix.Signal) error { return unix.ENOTSUP }

func (h *ProcessHandle) signal(sig unix.Signal) error {
	if h.child == nil {
		return unix.ENOTSUP
	}
	if err := verifyIdentity(h.id, true); err != nil {
		return err
	}
	info, err := readBSDInfo(h.id.PID)
	if err != nil {
		return err
	}
	if info.ppid != os.Getpid() || info.start != h.id.StartTime {
		return ErrProcessIdentity
	}
	if exited, err := PidfdExited(h.fd); err != nil {
		return err
	} else if exited {
		return unix.ESRCH
	}
	return h.child.Signal(sig)
}

// TaintAlive checks the Darwin boot session UUID and process start timestamp
// stored in selector-taint.json or probe-budget.json.
func TaintAlive(id route.CoreIdentity) (bool, error) {
	if !id.Valid() {
		return false, ErrProcessIdentity
	}
	boot, err := BootID()
	if err != nil {
		return false, err
	}
	if boot != id.BootSession {
		return false, nil
	}
	info, err := readBSDInfo(id.PID)
	if errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info.start == id.StartTime, nil
}

func peerCredentials(fd int) (int, int, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, err
	}
	if cred.Version != 0 || pid <= 0 {
		return 0, 0, ErrProcessIdentity
	}
	return pid, int(cred.Uid), nil
}

func TCPListenConflict(endpoint netip.AddrPort) (bool, error) {
	return TCPListenConflictContext(context.Background(), endpoint)
}

func bindListenConflict(family int, sa unix.Sockaddr, v6Only *int) (bool, error) {
	fd, err := unix.Socket(family, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	unix.CloseOnExec(fd)
	// SO_REUSEADDR (without SO_REUSEPORT) ignores TIME_WAIT residues left by a
	// just-stopped core while still failing with EADDRINUSE against an active
	// listener bound to the same address.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return false, err
	}
	if v6Only != nil {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, *v6Only); err != nil {
			return false, err
		}
	}
	err = unix.Bind(fd, sa)
	if errors.Is(err, unix.EADDRINUSE) {
		return true, nil
	}
	return false, err
}

func TCPListenConflictContext(ctx context.Context, endpoint netip.AddrPort) (bool, error) {
	if !loopbackEndpoint(endpoint) {
		return false, unix.EINVAL
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	port := int(endpoint.Port())
	if endpoint.Addr().Is4() {
		if busy, err := bindListenConflict(unix.AF_INET, &unix.SockaddrInet4{Port: port, Addr: endpoint.Addr().As4()}, nil); busy || err != nil {
			return busy, errors.Join(err, ctx.Err())
		}
		if busy, err := bindListenConflict(unix.AF_INET, &unix.SockaddrInet4{Port: port}, nil); busy || err != nil {
			return busy, errors.Join(err, ctx.Err())
		}
		v6Dual := 0
		if busy, err := bindListenConflict(unix.AF_INET6, &unix.SockaddrInet6{Port: port}, &v6Dual); busy || err != nil {
			return busy, errors.Join(err, ctx.Err())
		}
		return false, ctx.Err()
	}
	v6Only := 1
	if busy, err := bindListenConflict(unix.AF_INET6, &unix.SockaddrInet6{Port: port, Addr: endpoint.Addr().As16()}, &v6Only); busy || err != nil {
		return busy, errors.Join(err, ctx.Err())
	}
	if busy, err := bindListenConflict(unix.AF_INET6, &unix.SockaddrInet6{Port: port}, &v6Only); busy || err != nil {
		return busy, errors.Join(err, ctx.Err())
	}
	return false, ctx.Err()
}

func VerifyTCPListenerContext(ctx context.Context, id ProcessIdentity, endpoint netip.AddrPort) (bool, error) {
	if !loopbackEndpoint(endpoint) {
		return false, unix.EINVAL
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	h, err := OpenProcessHandle(id)
	if errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer h.Close()
	return h.ownsSocket(ctx, unix.IPPROTO_TCP, tcpListen, endpoint, netip.AddrPort{})
}

func VerifyUDPListener(ctx context.Context, id ProcessIdentity, endpoint netip.AddrPort) (bool, error) {
	if !endpoint.IsValid() || endpoint.Port() == 0 {
		return false, unix.EINVAL
	}
	h, err := OpenProcessHandle(id)
	if err != nil {
		return false, err
	}
	defer h.Close()
	return h.ownsSocket(ctx, unix.IPPROTO_UDP, 0, endpoint, netip.AddrPort{})
}

func (h *ProcessHandle) ownsSocket(ctx context.Context, protocol, state int, local, remote netip.AddrPort) (bool, error) {
	rows, err := sockets(ctx, h.id.PID)
	if err != nil {
		return false, err
	}
	var found *socketRecord
	for _, s := range rows {
		if s.protocol != protocol || s.state != state || s.local.Port() != local.Port() {
			continue
		}
		if !remote.IsValid() && (s.local.Addr().IsUnspecified() || local.Addr().IsUnspecified()) && s.local != local {
			return false, ErrProcessIdentity
		}
		if s.local != local || remote.IsValid() && s.remote != remote {
			continue
		}
		if protocol == unix.IPPROTO_UDP && (s.remote.Port() != 0 || !s.remote.Addr().IsUnspecified()) {
			return false, ErrProcessIdentity
		}
		if found != nil || s.shared || s.socket == 0 || s.generation == 0 {
			return false, ErrProcessIdentity
		}
		found = &s
	}
	if found != nil {
		again, err := socketInfo(h.id.PID, found.fd)
		if err != nil {
			return false, err
		}
		if again != *found {
			return false, ErrProcessIdentity
		}
	}
	if err := h.check(); err != nil {
		return false, err
	}
	return found != nil, ctx.Err()
}

func (h *ProcessHandle) check() error {
	if err := verifyIdentity(h.id, true); err != nil {
		return err
	}
	exited, err := h.Exited()
	if exited {
		return unix.ESRCH
	}
	return err
}

func VerifyTCPPeer(ctx context.Context, conn net.Conn, id ProcessIdentity) error {
	server, ok := tcpAddress(conn.RemoteAddr())
	client, localOK := tcpAddress(conn.LocalAddr())
	if !ok || !localOK || !loopbackEndpoint(server) || !loopbackEndpoint(client) {
		return ErrProcessIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	h, err := OpenProcessHandle(id)
	if err != nil {
		return err
	}
	defer h.Close()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		found, err := h.ownsSocket(ctx, unix.IPPROTO_TCP, tcpEstablished, server, client)
		if err != nil || found {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("verify accepted socket: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// Display-only attribution cannot assume visibility of every system process.
func ResolveLoopbackTCPProcess(context.Context, netip.AddrPort, netip.AddrPort) string {
	return "unknown"
}
