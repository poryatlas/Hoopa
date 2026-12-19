package platform

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	tcpEstablished = "01"
	tcpListen      = "0A"
	peerWindow     = 250 * time.Millisecond
)

var (
	ErrProcessIdentity = errors.New("process identity does not match")
	// ErrLiveProcessIdentityMismatch identifies a matching live PID and
	// start time with a different effective UID or executable.
	ErrLiveProcessIdentityMismatch = fmt.Errorf("live %w", ErrProcessIdentity)
)

func PidfdOpen(pid int) (int, error) {
	if pid <= 0 {
		return -1, unix.EINVAL
	}
	return unix.PidfdOpen(pid, 0)
}

func PidfdSendSignal(pidfd int, sig unix.Signal) error {
	return unix.PidfdSendSignal(pidfd, sig, nil, 0)
}

func PidfdExited(pidfd int) (bool, error) { return pollPidfd(pidfd, 0) }

// PollPidfd waits for the process to exit, or returns the context error.
func PollPidfd(ctx context.Context, pidfd int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		interval := 20 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			interval = min(interval, max(0, time.Until(deadline)))
		}
		exited, err := pollPidfd(pidfd, int((interval+time.Millisecond-1)/time.Millisecond))
		if err != nil || exited {
			return err
		}
	}
}

func pollPidfd(pidfd, timeoutMS int) (bool, error) {
	if pidfd < 0 {
		return false, unix.EBADF
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	_, err := unix.Poll(fds, timeoutMS)
	if errors.Is(err, unix.EINTR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	events := fds[0].Revents
	if events&(unix.POLLIN|unix.POLLHUP) != 0 {
		return true, nil
	}
	if events&(unix.POLLERR|unix.POLLNVAL) != 0 {
		return false, fmt.Errorf("pidfd poll returned events %#x", events)
	}
	return false, nil
}

func BootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if id == "" {
		return "", errors.New("empty kernel boot ID")
	}
	return id, nil
}

func procPath(pid int, name string) string {
	return "/proc/" + strconv.Itoa(pid) + "/" + name
}

func ProcessStarttime(pid int) (uint64, error) {
	data, err := os.ReadFile(procPath(pid, "stat"))
	if err != nil {
		return 0, err
	}
	return parseStarttime(string(data))
}

func parseStarttime(stat string) (uint64, error) {
	// The comm field can contain spaces and ')' characters.
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("missing process name in /proc stat")
	}
	fields := strings.Fields(stat[end+1:])
	const starttimeField = 22 - 3
	if len(fields) <= starttimeField {
		return 0, errors.New("missing process starttime in /proc stat")
	}
	return strconv.ParseUint(fields[starttimeField], 10, 64)
}

func ProcessExeIdentity(pid int) (dev, ino uint64, err error) {
	var st unix.Stat_t
	// Stat resolves the kernel's exe link even after unlink/replacement.
	if err := unix.Stat(procPath(pid, "exe"), &st); err != nil {
		return 0, 0, err
	}
	return uint64(st.Dev), st.Ino, nil
}

func processEUID(pid int) (int, error) {
	data, err := os.ReadFile(procPath(pid, "status"))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if uids, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(uids)
			if len(fields) == 4 {
				return strconv.Atoi(fields[1])
			}
			break
		}
	}
	return 0, errors.New("missing effective UID in /proc status")
}

type FileIdentity struct {
	Dev uint64
	Ino uint64
}

// ProcessIdentity is the identity subset of state/core.json.
type ProcessIdentity struct {
	route.CoreIdentity
	UID    int    `json:"uid"`
	ExeDev uint64 `json:"exe_dev"`
	ExeIno uint64 `json:"exe_ino"`
}

// OpenVerifiedPidfd returns a pidfd the caller can retain for signaling and
// waiting. Identity mismatch and process exit are reported separately.
func OpenVerifiedPidfd(id ProcessIdentity) (int, error) {
	if id.UID < 0 || id.ExeIno == 0 {
		return -1, ErrProcessIdentity
	}
	fd, err := openMatchingPidfd(id.CoreIdentity)
	if err != nil {
		return -1, err
	}
	if err := verifyExecutable(fd, id); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// OpenProcessPidfd verifies boot, start time and effective UID before exec
// identity is available. Callers must verify the executable before signaling.
func OpenProcessPidfd(id ProcessIdentity) (int, error) {
	fd, err := openMatchingPidfd(id.CoreIdentity)
	if err != nil {
		return -1, err
	}
	if err := verifyProcessUID(fd, id); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func openMatchingPidfd(id route.CoreIdentity) (int, error) {
	if id.BootID == "" || id.PID <= 0 || id.Starttime == 0 {
		return -1, ErrProcessIdentity
	}
	bootID, err := BootID()
	if err != nil {
		return -1, err
	}
	if bootID != id.BootID {
		return -1, ErrProcessIdentity
	}
	fd, err := PidfdOpen(id.PID)
	if err != nil {
		return -1, err
	}
	starttime, err := ProcessStarttime(id.PID)
	switch {
	case err != nil:
		err = processReadError(fd, err)
	case starttime != id.Starttime:
		err = ErrProcessIdentity
	default:
		err = requireRunning(fd)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func requireRunning(fd int) error {
	exited, err := PidfdExited(fd)
	if exited {
		return unix.ESRCH
	}
	return err
}

func processReadError(fd int, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		if exited, pollErr := PidfdExited(fd); pollErr == nil && exited {
			return unix.ESRCH
		}
	}
	return err
}

func verifyProcessUID(fd int, id ProcessIdentity) error {
	uid, err := processEUID(id.PID)
	if err != nil {
		return processReadError(fd, err)
	}
	if err := requireRunning(fd); err != nil {
		return err
	}
	if uid != id.UID {
		return ErrLiveProcessIdentityMismatch
	}
	return nil
}

func verifyExecutable(fd int, id ProcessIdentity) error {
	if err := verifyProcessUID(fd, id); err != nil {
		return err
	}
	dev, ino, err := ProcessExeIdentity(id.PID)
	if err != nil {
		return processReadError(fd, err)
	}
	if err := requireRunning(fd); err != nil {
		return err
	}
	if dev != id.ExeDev || ino != id.ExeIno {
		return ErrLiveProcessIdentityMismatch
	}
	return nil
}

// TaintAlive checks the boot and start time stored in selector-taint.json.
// route.DiskTaintReader first requires the same identity in core.json.
func TaintAlive(id route.CoreIdentity) (bool, error) {
	fd, err := openMatchingPidfd(id)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, ErrProcessIdentity) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	return true, nil
}

type LocalCoreLiveness struct {
	State *store.Root
	ctx   context.Context
}

var _ route.LocalCoreLiveness = LocalCoreLiveness{}

// WithContext scopes a copy to a single resolution without changing other
// users of this liveness reader or the route.LocalCoreLiveness interface.
func (l LocalCoreLiveness) WithContext(ctx context.Context) route.LocalCoreLiveness {
	l.ctx = ctx
	return l
}

// OwnsListener verifies the published PID, executable and exact TCP listener.
func (l LocalCoreLiveness) OwnsListener(host string, port uint16) (bool, error) {
	ctx := l.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	id := ProcessIdentity{UID: -1}
	if err := l.State.ReadJSON("core.json", &id); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	addr, err := store.ParseLoopbackAddr(host)
	if err != nil {
		return false, err
	}
	return VerifyTCPListenerContext(ctx, id, netip.AddrPortFrom(addr, port))
}

func VerifyTCPListener(id ProcessIdentity, endpoint netip.AddrPort) (bool, error) {
	return VerifyTCPListenerContext(context.Background(), id, endpoint)
}

func VerifyTCPListenerContext(ctx context.Context, id ProcessIdentity, endpoint netip.AddrPort) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !loopbackEndpoint(endpoint) {
		return false, errors.New("listener endpoint must be an exact loopback IP and port")
	}
	fd, err := OpenVerifiedPidfd(id)
	if errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	found, err := ownsTCPSocket(ctx, id.PID, endpoint, netip.AddrPort{}, tcpListen)
	if err != nil {
		return false, processReadError(fd, err)
	}
	if err := verifyExecutable(fd, id); err != nil {
		return false, err
	}
	return found, ctx.Err()
}

// TCPListenConflict reports exact or wildcard listeners at a managed
// endpoint, irrespective of ownership. A dual-stack wildcard can cover IPv4.
func TCPListenConflict(endpoint netip.AddrPort) (bool, error) {
	return TCPListenConflictContext(context.Background(), endpoint)
}

func TCPListenConflictContext(ctx context.Context, endpoint netip.AddrPort) (bool, error) {
	if !loopbackEndpoint(endpoint) {
		return false, errors.New("invalid managed TCP endpoint")
	}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if table == "/proc/net/tcp" && endpoint.Addr().Is6() {
			continue
		}
		match, err := tcpListenerInTable(ctx, table, endpoint)
		if errors.Is(err, fs.ErrNotExist) && table == "/proc/net/tcp6" && endpoint.Addr().Is4() {
			continue
		}
		if err != nil || match {
			return match, err
		}
	}
	return false, nil
}

func tcpListenerInTable(ctx context.Context, path string, endpoint netip.AddrPort) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Scan()
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return false, errors.New("malformed /proc TCP row")
		}
		if fields[3] != tcpListen {
			continue
		}
		local, err := parseTCPEndpoint(fields[1])
		if err != nil {
			return false, err
		}
		if local.Port() != endpoint.Port() {
			continue
		}
		if endpoint.Addr().Is4() && local.Addr() == netip.IPv6Unspecified() {
			// The table does not expose IPV6_V6ONLY. A temporary IPv4
			// bind without SO_REUSEPORT checks whether the port is covered.
			listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", endpoint.String())
			if errors.Is(err, unix.EADDRINUSE) {
				return true, nil
			}
			if err != nil {
				return false, err
			}
			return false, listener.Close()
		}
		if local.Addr() == endpoint.Addr() || local.Addr().IsUnspecified() {
			return true, nil
		}
	}
	return false, errors.Join(scanner.Err(), ctx.Err())
}

func loopbackEndpoint(endpoint netip.AddrPort) bool {
	if endpoint.Port() == 0 {
		return false
	}
	_, err := store.ParseLoopbackAddr(endpoint.Addr().String())
	return err == nil
}

// ResolveLoopbackTCPProcess returns the comm of the unique visible owner of
// the established client-side TCP socket, or "unknown".
func ResolveLoopbackTCPProcess(ctx context.Context, client, proxy netip.AddrPort) string {
	return resolveLoopbackTCPProcessFrom(ctx, "/proc", client, proxy)
}

func resolveLoopbackTCPProcessFrom(ctx context.Context, procRoot string, client, proxy netip.AddrPort) string {
	const unknown = "unknown"
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	proxy = netip.AddrPortFrom(proxy.Addr().Unmap(), proxy.Port())
	if !loopbackEndpoint(client) || !loopbackEndpoint(proxy) || client.Addr().Is4() != proxy.Addr().Is4() {
		return unknown
	}

	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	inodes := make(map[string]struct{})
	for _, table := range []string{"tcp", "tcp6"} {
		if table == "tcp" && client.Addr().Is6() {
			continue
		}
		err := matchingTCPInodes(ctx, filepath.Join(procRoot, "net", table), client, proxy, tcpEstablished, inodes)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return unknown
		}
		if len(inodes) > 1 {
			return unknown
		}
	}
	if len(inodes) == 0 {
		return unknown
	}

	owner := uniqueSocketOwner(ctx, procRoot, inodes)
	if owner == "" {
		return unknown
	}
	comm, err := os.ReadFile(filepath.Join(owner, "comm"))
	if err != nil {
		return unknown
	}
	// The original owner may have exited or closed the socket during the scan.
	if found, err := hasSocketFD(ctx, filepath.Join(owner, "fd"), inodes); err != nil || !found || ctx.Err() != nil {
		return unknown
	}
	name := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, strings.TrimRight(string(comm), "\r\n"))
	if strings.TrimSpace(name) == "" {
		return unknown
	}
	return name
}

func uniqueSocketOwner(ctx context.Context, procRoot string, inodes map[string]struct{}) string {
	const maxPIDs = 4096
	dir, err := os.Open(procRoot)
	if err != nil {
		return ""
	}
	defer dir.Close()

	var owner string
	scanned := 0
	for ctx.Err() == nil {
		entries, err := dir.ReadDir(128)
		for _, entry := range entries {
			if ctx.Err() != nil {
				return ""
			}
			pid, parseErr := strconv.ParseUint(entry.Name(), 10, 31)
			if parseErr != nil || pid == 0 || !entry.IsDir() {
				continue
			}
			if scanned == maxPIDs {
				return ""
			}
			scanned++
			pidPath := filepath.Join(procRoot, entry.Name())
			found, err := hasSocketFD(ctx, filepath.Join(pidPath, "fd"), inodes)
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) || errors.Is(err, unix.ESRCH) {
				continue
			}
			if err != nil || (found && owner != "") {
				return ""
			}
			if found {
				owner = pidPath
			}
		}
		if errors.Is(err, io.EOF) && ctx.Err() == nil {
			return owner
		}
		if err != nil {
			return ""
		}
	}
	return ""
}

// VerifyTCPPeer waits for the expected process to accept the server side of
// conn. It matches both endpoints and the accepted socket inode without
// writing any bytes to the connection.
func VerifyTCPPeer(ctx context.Context, conn net.Conn, id ProcessIdentity) error {
	server, ok := tcpAddress(conn.RemoteAddr())
	if !ok || !loopbackEndpoint(server) {
		return errors.New("unexpected controller connection endpoint")
	}
	client, ok := tcpAddress(conn.LocalAddr())
	if !ok || !loopbackEndpoint(client) {
		return errors.New("unexpected controller source endpoint")
	}
	ctx, cancel := context.WithTimeout(ctx, peerWindow)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := OpenVerifiedPidfd(id)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		found, err := ownsTCPSocket(ctx, id.PID, server, client, tcpEstablished)
		if err != nil {
			return processReadError(fd, err)
		}
		if found {
			if err := verifyExecutable(fd, id); err != nil {
				return err
			}
			return ctx.Err()
		}
		if err := requireRunning(fd); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("accepted TCP peer could not be verified: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func tcpAddress(addr net.Addr) (netip.AddrPort, bool) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	endpoint := tcp.AddrPort()
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port()), true
}

func ownsTCPSocket(ctx context.Context, pid int, local, remote netip.AddrPort, state string) (bool, error) {
	inodes := make(map[string]struct{})
	if local.Addr().Is4() {
		if err := matchingTCPInodes(ctx, procPath(pid, "net/tcp"), local, remote, state, inodes); err != nil {
			return false, err
		}
	}
	// IPv4-mapped sockets may also appear in tcp6. IPv6 can be disabled.
	if err := matchingTCPInodes(ctx, procPath(pid, "net/tcp6"), local, remote, state, inodes); err != nil &&
		!(local.Addr().Is4() && errors.Is(err, fs.ErrNotExist)) {
		return false, err
	}
	if len(inodes) == 0 {
		return false, nil
	}
	return hasSocketFD(ctx, procPath(pid, "fd"), inodes)
}

func hasSocketFD(ctx context.Context, path string, inodes map[string]struct{}) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	dir, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	for ctx.Err() == nil {
		fds, err := dir.Readdirnames(256)
		for _, fd := range fds {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			target, err := os.Readlink(path + "/" + fd)
			if errors.Is(err, fs.ErrNotExist) {
				continue // FDs may close while /proc is being inspected.
			}
			if err != nil {
				return false, err
			}
			if inode, ok := strings.CutPrefix(target, "socket:["); ok && strings.HasSuffix(inode, "]") {
				inode = strings.TrimSuffix(inode, "]")
				if _, match := inodes[inode]; match {
					return true, nil
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, err
		}
	}
	return false, ctx.Err()
}

func matchingTCPInodes(ctx context.Context, path string, local, remote netip.AddrPort, state string, inodes map[string]struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Scan() // header
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return errors.New("malformed /proc TCP row")
		}
		if fields[3] != state || fields[9] == "0" {
			continue
		}
		gotLocal, err := parseTCPEndpoint(fields[1])
		if err != nil {
			return err
		}
		if gotLocal != local {
			continue
		}
		gotRemote, err := parseTCPEndpoint(fields[2])
		if err != nil {
			return err
		}
		if (state == tcpListen && gotRemote.Addr().IsUnspecified() && gotRemote.Port() == 0) ||
			(state == tcpEstablished && gotRemote == remote) {
			inodes[fields[9]] = struct{}{}
		}
	}
	return errors.Join(scanner.Err(), ctx.Err())
}

func parseTCPEndpoint(text string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(text, ":")
	if !ok || (len(host) != 8 && len(host) != 32) || len(port) != 4 {
		return netip.AddrPort{}, errors.New("malformed /proc TCP endpoint")
	}
	var ip [16]byte
	n, err := hex.Decode(ip[:], []byte(host))
	if err != nil {
		return netip.AddrPort{}, err
	}
	for i := 0; i < n; i += 4 {
		// The kernel prints each __be32 as a native-endian integer.
		binary.NativeEndian.PutUint32(ip[i:i+4], binary.BigEndian.Uint32(ip[i:i+4]))
	}
	number, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr, _ := netip.AddrFromSlice(ip[:n])
	return netip.AddrPortFrom(addr.Unmap(), uint16(number)), nil
}
