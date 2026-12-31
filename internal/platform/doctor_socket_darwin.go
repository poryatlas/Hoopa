package platform

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
)

type SocketPair struct{ Child, Core string }

type DoctorSockets struct {
	child, core *ProcessHandle
	listener    netip.AddrPort
}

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
	dev, ino, err := ProcessExeIdentity(pid)
	if err != nil {
		return nil, err
	}
	id := ProcessIdentity{Platform: "darwin", BootSession: core.BootSession, StartTime: info.start, UID: info.uid, ExeDev: dev, ExeIno: ino}
	id.PID = pid
	child, err := OpenProcessHandle(id)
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

func (p *DoctorSockets) Capture(ctx context.Context) (map[netip.AddrPort]SocketPair, error) {
	if err := p.core.check(); err != nil {
		return nil, err
	}
	if exited, err := p.child.Exited(); err != nil {
		return nil, err
	} else if exited {
		return nil, io.EOF
	}
	if err := p.child.check(); err != nil {
		return nil, err
	}
	out := map[netip.AddrPort]SocketPair{}
	clients, err := p.connections(ctx, p.child, true)
	if err != nil {
		return nil, err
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
		for h, want := range map[*ProcessHandle]socketRecord{p.child: c, p.core: s} {
			got, err := socketInfo(h.id.PID, want.fd)
			if err != nil {
				return nil, err
			}
			if got != want {
				return nil, ErrProcessIdentity
			}
		}
		out[src] = SocketPair{c.key(), s.key()}
	}
	if err := p.core.check(); err != nil {
		return nil, err
	}
	if err := p.child.check(); err != nil {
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
