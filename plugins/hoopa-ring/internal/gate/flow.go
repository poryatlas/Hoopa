package gate

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type flow struct {
	ctx       context.Context
	cancel    context.CancelFunc
	src       net.Conn
	remote    netip.AddrPort
	peer      string
	upstreams map[*upstream]bool
	transport *http.Transport
	work      sync.WaitGroup
	done      chan struct{}
}

// drain owns resources removed under Manager.mu. No Close, transport
// callback, or wait for a blocked dial may run while holding that lock.
type drain struct {
	listeners []net.Listener
	flows     []*flow
	conns     []net.Conn
}

func (m *Manager) dropLocked(g *listener, f *flow, d *drain) {
	if !g.flows[f] {
		return
	}
	delete(g.flows, f)
	m.connections--
	if f.peer != "" {
		g.record.ActiveConnections--
	} else {
		m.pending--
	}
	d.flows = append(d.flows, f)
	d.conns = append(d.conns, f.src)
	for c := range f.upstreams {
		d.conns = append(d.conns, c)
	}
}

func (m *Manager) drain(d *drain) error {
	if len(d.listeners)+len(d.flows) == 0 {
		return nil
	}
	batch := *d
	*d = drain{}
	done := make(chan struct{})
	go func() {
		var closes sync.WaitGroup
		for _, f := range batch.flows {
			f.cancel()
		}
		for _, ln := range batch.listeners {
			closes.Go(func() { _ = ln.Close() })
		}
		for _, c := range batch.conns {
			closes.Go(func() { _ = c.Close() })
		}
		for _, f := range batch.flows {
			if f.transport != nil {
				f.transport.CloseIdleConnections()
			}
			<-f.done
			f.work.Wait()
		}
		closes.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(1500 * time.Millisecond):
		m.mu.Lock()
		m.untrusted = true
		forceExit := m.forceExit
		m.mu.Unlock()
		if forceExit != nil {
			m.exitOnce.Do(forceExit)
		}
		return ErrUnconfirmed
	}
}

func (m *Manager) currentLocked(g *listener, f *flow) bool {
	if !g.flows[f] || f.ctx.Err() != nil {
		return false
	}
	if m.expiredLocked(g) {
		f.cancel()
		return false
	}
	return true
}
func (m *Manager) current(g *listener, f *flow) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.currentLocked(g, f)
}

// startWork registers a handler or a Transport dial before it can race
// revocation. Once detached, no additional work can enter the wait group.
func (m *Manager) startWork(g *listener, f *flow) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.currentLocked(g, f) {
		return false
	}
	f.work.Add(1)
	return true
}

func (m *Manager) recheck(ctx context.Context, g *listener, f *flow, id string) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if !m.current(g, f) || id == "" || m.authorized(ctx, g, f) != id {
		return false
	}
	owner, err := m.checkOwner(ctx, g.target, nil, g.strict)
	return err == nil && owner == g.owner && m.current(g, f)
}

// Wrap the actual upstream socket rather than an HTTP body. This covers
// pooled connections and both directions after an HTTP 101 hijack.
type upstream struct {
	net.Conn
	m *Manager
	g *listener
	f *flow
}

func (u *upstream) Close() error {
	err := u.Conn.Close()
	u.m.mu.Lock()
	delete(u.f.upstreams, u)
	u.m.mu.Unlock()
	return err
}

func (u *upstream) Write(p []byte) (int, error) {
	if !u.m.current(u.g, u.f) {
		return 0, net.ErrClosed
	}
	n, err := u.Conn.Write(p)
	u.m.mu.Lock()
	u.g.record.Counts.AppRXBytes += uint64(n)
	u.m.mu.Unlock()
	return n, err
}

func (u *upstream) Read(p []byte) (int, error) {
	n, err := u.Conn.Read(p)
	u.m.mu.Lock()
	defer u.m.mu.Unlock()
	if !u.m.currentLocked(u.g, u.f) {
		return 0, net.ErrClosed
	}
	u.g.record.Counts.AppTXBytes += uint64(n)
	return n, err
}

// net/http may detach a dial from the request context. Link it to the
// admitted flow independently, and reject late returns before pooling.
func (m *Manager) dialTarget(parent context.Context, g *listener, f *flow) (*upstream, error) {
	if !m.startWork(g, f) {
		return nil, ErrLease
	}
	defer f.work.Done()
	ctx, cancel := context.WithTimeout(parent, time.Second)
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	defer cancel()
	owner, err := m.checkOwner(ctx, g.target, nil, g.strict)
	if err != nil || owner != g.owner {
		return nil, ErrTarget
	}
	if !m.current(g, f) || ctx.Err() != nil {
		return nil, ErrLease
	}
	conn, err := m.dial(ctx, "tcp", g.target.String())
	if err != nil {
		return nil, err
	}
	u := &upstream{conn, m, g, f}
	m.mu.Lock()
	if !m.currentLocked(g, f) || ctx.Err() != nil {
		m.mu.Unlock()
		conn.Close()
		return nil, ErrLease
	}
	f.upstreams[u] = true
	m.mu.Unlock()
	owner, err = m.checkOwner(ctx, g.target, conn, g.strict)
	if err != nil || owner != g.owner || ctx.Err() != nil || !m.current(g, f) {
		u.Close()
		return nil, ErrTarget
	}
	return u, nil
}

func (m *Manager) admit(g *listener, f *flow) (func(), string) {
	ctx, cancel := context.WithTimeout(f.ctx, time.Second)
	id := m.authorized(ctx, g, f)
	cancel()
	if id == "" {
		return nil, "peer_denied"
	}
	var run func()
	var tr *http.Transport
	if g.fqdn != "" {
		conn, err := m.handshake(g, f)
		if err != nil {
			return nil, "tls_denied"
		}
		if !m.recheck(f.ctx, g, f, id) {
			return nil, "target_denied"
		}
		tr = m.newTransport(g, f)
		run = func() { m.serveHTTP(g, f, conn) }
	} else {
		dst, err := m.dialTarget(f.ctx, g, f)
		if err == ErrTarget {
			return nil, "target_denied"
		}
		if err != nil {
			return nil, "target_unavailable"
		}
		run = func() { m.serveTCP(g, f, dst) }
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.currentLocked(g, f) || m.fenced {
		return nil, "lease_expired"
	}
	f.peer = id
	f.transport = tr
	m.pending--
	g.record.ActiveConnections++
	g.record.Counts.Allowed++
	return run, ""
}

func (m *Manager) serve(g *listener, f *flow) {
	var cleanup drain
	defer func() {
		close(f.done)
		m.mu.Lock()
		if g.flows[f] && m.expiredLocked(g) {
			m.endLocked(g, "expired")
			return
		}
		m.dropLocked(g, f, &cleanup)
		m.mu.Unlock()
		m.drain(&cleanup)
	}()
	run, code := m.admit(g, f)
	if code != "" {
		m.mu.Lock()
		if g.flows[f] {
			g.record.Counts.RejectedByCode[code]++
			if strings.HasPrefix(code, "target_") {
				g.record.Counts.TargetFailures++
			}
		}
		m.mu.Unlock()
		return
	}
	done := make(chan struct{})
	f.work.Go(func() { defer close(done); run() })
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(f.ctx, 600*time.Millisecond)
			id := m.authorized(ctx, g, f)
			cancel()
			if id != f.peer || !m.current(g, f) {
				return
			}
		}
	}
}

func (m *Manager) serveTCP(g *listener, f *flow, dst *upstream) {
	done := make(chan bool, 2)
	f.work.Go(func() { done <- m.copy(g, f, dst, f.src, dst.Conn) })
	f.work.Go(func() { done <- m.copy(g, f, f.src, dst, f.src) })
	if <-done {
		<-done
	}
}
func (m *Manager) copy(g *listener, f *flow, dst, src, raw net.Conn) bool {
	var buf [16 << 10]byte
	for {
		n, err := src.Read(buf[:])
		if n > 0 {
			if dst.SetWriteDeadline(time.Now().Add(time.Second)) != nil || !m.current(g, f) {
				return false
			}
			if sent, werr := dst.Write(buf[:n]); werr != nil || sent != n {
				return false
			}
		}
		if err != nil {
			cw, ok := raw.(interface{ CloseWrite() error })
			return err == io.EOF && ok && cw.CloseWrite() == nil
		}
	}
}
