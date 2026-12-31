package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

var (
	ErrProcessIdentity = errors.New("process identity does not match")
	// ErrLiveProcessIdentityMismatch identifies a matching live PID and
	// start time with a different effective UID or executable.
	ErrLiveProcessIdentityMismatch = fmt.Errorf("live %w", ErrProcessIdentity)
)

type FileIdentity struct {
	Dev uint64
	Ino uint64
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

func loopbackEndpoint(endpoint netip.AddrPort) bool {
	if endpoint.Port() == 0 {
		return false
	}
	_, err := store.ParseLoopbackAddr(endpoint.Addr().String())
	return err == nil
}

func tcpAddress(addr net.Addr) (netip.AddrPort, bool) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	endpoint := tcp.AddrPort()
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port()), true
}

// ProcessIdentity is the persistable subset of a process handle. StartTime
// is Unix microseconds on Darwin. Linux Starttime remains procfs clock ticks.
type ProcessIdentity struct {
	route.CoreIdentity
	Platform    string `json:"platform,omitempty"`
	BootSession string `json:"boot_session,omitempty"`
	StartTime   uint64 `json:"start_time,omitempty"`
	UID         int    `json:"uid"`
	ExeDev      uint64 `json:"exe_dev"`
	ExeIno      uint64 `json:"exe_ino"`
}

// NativeProcessIdentity encodes a kernel measurement for the current OS.
// Persisted data must be decoded with its original platform instead.
func NativeProcessIdentity(pid, uid int, boot string, start, dev, ino uint64) ProcessIdentity {
	id := ProcessIdentity{UID: uid, ExeDev: dev, ExeIno: ino}
	id.PID = pid
	if runtime.GOOS == "darwin" {
		id.Platform = "darwin"
		id.BootSession, id.StartTime = boot, start
	} else {
		id.BootID, id.Starttime = boot, start
	}
	return id
}

func (id *ProcessIdentity) UnmarshalJSON(data []byte) error {
	type wire ProcessIdentity
	v := wire{UID: -1}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	v.Platform = store.ProcessPlatform(v.Platform)
	*id = ProcessIdentity(v)
	return nil
}

func (id ProcessIdentity) native() bool {
	if store.ProcessPlatform(id.Platform) != runtime.GOOS {
		return false
	}
	if runtime.GOOS == "linux" {
		return id.BootSession == "" && id.StartTime == 0
	}
	return id.BootID == "" && id.Starttime == 0
}

// Valid checks the persisted format independently of live process ownership.
func (id ProcessIdentity) Valid() bool {
	if !id.native() || id.PID <= 0 || id.UID < 0 || id.ExeIno == 0 {
		return false
	}
	if runtime.GOOS == "linux" {
		return id.BootID != "" && id.Starttime != 0
	}
	return id.BootSession != "" && id.StartTime != 0
}

// ProcessHandle owns an exit descriptor. Wait observes exit without reaping.
// The direct child's exec.Cmd owner calls Wait once after cleanup. Never copy
// the handle or transfer its descriptor to a second owner.
type ProcessHandle struct {
	mu     sync.Mutex
	id     ProcessIdentity
	fd     int
	open   bool
	child  *os.Process
	exited bool
}

func OpenProcessHandle(id ProcessIdentity) (*ProcessHandle, error) {
	id.Platform = store.ProcessPlatform(id.Platform)
	if !id.Valid() {
		return nil, ErrProcessIdentity
	}
	fd, err := OpenVerifiedPidfd(id)
	if err != nil {
		return nil, err
	}
	return &ProcessHandle{id: id, fd: fd, open: true}, nil
}

// OpenChildProcessHandle requires a direct, unreaped child. Its owner must
// not reap it or release the process until all signaling has completed.
func OpenChildProcessHandle(child *os.Process, id ProcessIdentity) (*ProcessHandle, error) {
	if child == nil || child.Pid != id.PID {
		return nil, ErrProcessIdentity
	}
	h, err := OpenProcessHandle(id)
	if err != nil {
		return nil, err
	}
	h.child = child
	return h, nil
}

func (h *ProcessHandle) Identity() ProcessIdentity { return h.id }

// FD borrows the descriptor for legacy wait and signal callbacks. The caller
// must serialize the callback with Close.
func (h *ProcessHandle) FD() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.open {
		return -1
	}
	return h.fd
}

func (h *ProcessHandle) Signal(sig unix.Signal) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.open {
		return unix.EBADF
	}
	if h.exited {
		return unix.ESRCH
	}
	return h.signal(sig)
}

func (h *ProcessHandle) Exited() (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.open {
		return false, unix.EBADF
	}
	if h.exited {
		return true, nil
	}
	exited, err := PidfdExited(h.fd)
	if err == nil {
		h.exited = exited
	}
	return exited, err
}

func (h *ProcessHandle) Wait(ctx context.Context) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if exited, err := h.Exited(); exited || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (h *ProcessHandle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.open {
		return nil
	}
	err := unix.Close(h.fd)
	h.open = false
	h.fd = -1
	return err
}

// UnixPeerCredentials reads kernel credentials from a connected Unix socket.
func UnixPeerCredentials(conn *net.UnixConn) (pid, uid int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var inner error
	err = raw.Control(func(fd uintptr) { pid, uid, inner = peerCredentials(int(fd)) })
	return pid, uid, errors.Join(err, inner)
}

// OpenProcessObserver pins a launcher by boot, start and UID while waiting
// for exec. The expected image must be checked before it can be signaled.
func OpenProcessObserver(id ProcessIdentity) (*ProcessHandle, error) {
	id.Platform = store.ProcessPlatform(id.Platform)
	fd, err := OpenProcessPidfd(id)
	if err != nil {
		return nil, err
	}
	return &ProcessHandle{id: id, fd: fd, open: true}, nil
}

// TakeFD transfers descriptor ownership to a legacy caller.
func (h *ProcessHandle) TakeFD() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.open {
		return -1
	}
	fd := h.fd
	h.open = false
	h.fd = -1
	return fd
}
