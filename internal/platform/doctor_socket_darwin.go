package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type SocketPair struct{ Child, Core string }

type DoctorSockets struct {
	child, core *ProcessHandle
	listener    netip.AddrPort
}

// PinDoctorSockets pins the direct child and recorded core for this observation.
// The child may exec another program without changing its PID/start/UID identity.
func PinDoctorSockets(pid int, core ProcessIdentity, listener netip.AddrPort) (*DoctorSockets, error) {
	if !loopbackEndpoint(listener) || pid == core.PID || core.UID != os.Geteuid() {
		return nil, ErrProcessIdentity
	}
	info, err := readBSDInfo(pid)
	if err != nil {
		return nil, err
	}
	if info.ppid != os.Getpid() || info.uid != core.UID {
		return nil, ErrProcessIdentity
	}
	id := NativeProcessIdentity(pid, info.uid, core.BootSession, info.start, 0, 1)
	child, err := OpenProcessObserver(id)
	if err != nil {
		return nil, err
	}
	h, err := OpenProcessHandle(core)
	if err != nil {
		child.Close()
		return nil, err
	}
	return &DoctorSockets{child: child, core: h, listener: listener}, nil
}

func (p *DoctorSockets) Close() { p.child.Close(); p.core.Close() }

var errChildDisappeared = fmt.Errorf("lost diagnostic child: %w", ErrProcessIdentity)

func (p *DoctorSockets) checkChild() error {
	if exited, err := p.child.Exited(); err != nil {
		return err
	} else if exited {
		return errChildDisappeared
	}
	if err := verifyIdentity(p.child.id, false); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return errChildDisappeared
		}
		return err
	}
	return nil
}

func (p *DoctorSockets) childReadError(err error) error {
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EBADF) || errors.Is(err, unix.EPERM) {
		return errChildDisappeared
	}
	return err
}

func (p *DoctorSockets) Capture(ctx context.Context) (map[netip.AddrPort]SocketPair, error) {
	out, err := p.capture(ctx)
	if !errors.Is(err, errChildDisappeared) {
		return out, err
	}
	// Darwin can tear down the child's proc/FD state slightly before kqueue
	// reports NOTE_EXIT. Only a confirmed exit can explain missing child state.
	grace, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if p.child.Wait(grace) != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := p.core.check(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

func (p *DoctorSockets) capture(ctx context.Context) (map[netip.AddrPort]SocketPair, error) {
	if err := p.core.check(); err != nil {
		return nil, err
	}
	if err := p.checkChild(); err != nil {
		return nil, err
	}
	out := map[netip.AddrPort]SocketPair{}
	clients, err := p.connections(ctx, p.child, true)
	if err != nil {
		return nil, p.childReadError(err)
	}
	servers, err := p.connections(ctx, p.core, false)
	if err != nil {
		return nil, err
	}
	for src, c := range clients {
		s, ok := servers[src]
		if !ok {
			continue
		}
		gotChild, err := socketInfo(p.child.id.PID, c.fd)
		if err != nil {
			return nil, p.childReadError(err)
		}
		if gotChild != c {
			if exited, exErr := p.child.Exited(); exErr == nil && exited {
				return nil, errChildDisappeared
			}
			return nil, ErrProcessIdentity
		}
		gotCore, err := socketInfo(p.core.id.PID, s.fd)
		if err != nil {
			return nil, err
		}
		if gotCore != s {
			return nil, ErrProcessIdentity
		}
		out[src] = SocketPair{c.key(), s.key()}
	}
	if err := p.core.check(); err != nil {
		return nil, err
	}
	if err := p.checkChild(); err != nil {
		return nil, err
	}
	return out, ctx.Err()
}

func (s socketRecord) key() string { return fmt.Sprintf("%d/%x/%x", s.fd, s.socket, s.generation) }

func (p *DoctorSockets) connections(ctx context.Context, h *ProcessHandle, client bool) (map[netip.AddrPort]socketRecord, error) {
	rows, err := sockets(ctx, h.id.PID)
	if err != nil {
		return nil, err
	}
	out := map[netip.AddrPort]socketRecord{}
	for _, s := range rows {
		src, dst := s.local, s.remote
		if !client {
			src, dst = dst, src
		}
		if s.state != tcpEstablished || dst != p.listener || !loopbackEndpoint(src) {
			continue
		}
		if _, dup := out[src]; dup || s.shared || s.socket == 0 || s.generation == 0 {
			return nil, ErrProcessIdentity
		}
		out[src] = s
	}
	return out, nil
}
