package tailscale

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	socksPolicyInterval = 2 * time.Second
	socksPolicyTTL      = 4 * time.Second
	socksRefreshTimeout = 1500 * time.Millisecond
	socksHandshakeLimit = 10 * time.Second
	socksDenied         = 0x02
)

var (
	tailnetIPv4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetIPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

type socksPolicy struct {
	ActiveExitNodeID     string
	ActiveExitNodeOnline bool
	ActiveExitNodeIPs    []netip.Addr
	ActiveExitNodeHost   string
	ActiveExitNodeDNS    string
	configuredExitNode   string
	running              bool
	routes               []netip.Prefix
	addresses            map[netip.Addr]struct{}
	names                map[string][]netip.Addr
	refreshAt            time.Time
	expires              time.Time
}

func newSOCKSPolicy(st *RawStatus, exitNode string, acceptRoutes bool) *socksPolicy {
	now := time.Now()
	p := &socksPolicy{configuredExitNode: exitNode, refreshAt: now.Add(socksPolicyInterval), expires: now.Add(socksPolicyTTL)}
	if st == nil || st.BackendState != "Running" {
		return p
	}
	p.running = true
	p.resolveActiveExitNode(st)
	p.names = make(map[string][]netip.Addr, len(st.Peer)*2)
	p.addresses = make(map[netip.Addr]struct{}, len(st.Peer)+1)
	for _, raw := range st.TailscaleIPs {
		if ip, err := netip.ParseAddr(raw); err == nil && isTailnetIP(ip.Unmap()) {
			p.addresses[ip.Unmap()] = struct{}{}
		}
	}
	suffix := ""
	if st.CurrentTailnet != nil {
		suffix = strings.TrimPrefix(normalizeSOCKSName(st.CurrentTailnet.MagicDNSSuffix), ".")
	}
	addPeer := func(peer *RawPeer) {
		if peer == nil {
			return
		}
		dnsName := normalizeSOCKSName(peer.DNSName)
		hostName := normalizeSOCKSName(peer.HostName)
		for _, addr := range peer.TailscaleIPs {
			ip, err := netip.ParseAddr(addr)
			if err != nil || !isTailnetIP(ip.Unmap()) {
				continue
			}
			p.addresses[ip.Unmap()] = struct{}{}
			for _, name := range []string{dnsName, hostName} {
				if name != "" {
					p.names[name] = append(p.names[name], ip.Unmap())
				}
			}
			if suffix != "" && strings.HasSuffix(dnsName, "."+suffix) {
				short := strings.TrimSuffix(dnsName, "."+suffix)
				p.names[short] = append(p.names[short], ip.Unmap())
			}
		}
		if acceptRoutes {
			for _, raw := range peer.AllowedIPs {
				prefix, err := netip.ParsePrefix(raw)
				if err == nil && prefix.Bits() > 0 && !(prefix.Addr().Is4In6() && prefix.Bits() <= 96) {
					p.routes = append(p.routes, prefix)
				}
			}
		}
	}
	addPeer(st.Self)
	for _, peer := range st.Peer {
		addPeer(peer)
	}
	return p
}

func parseSOCKSIPs(raw []string) []netip.Addr {
	var ips []netip.Addr
	for _, value := range raw {
		if ip, err := netip.ParseAddr(value); err == nil {
			ips = append(ips, ip.Unmap())
			continue
		}
		// ExitNodeStatus reports single-address prefixes, while Peer reports IPs.
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.IsSingleIP() {
			ips = append(ips, prefix.Addr().Unmap())
		}
	}
	return ips
}

func (p *socksPolicy) resolveActiveExitNode(st *RawStatus) {
	exit := st.ExitNodeStatus
	if exit != nil {
		p.ActiveExitNodeID = exit.ID
		p.ActiveExitNodeOnline = exit.Online
		p.ActiveExitNodeIPs = parseSOCKSIPs(exit.TailscaleIPs)
	}
	var match *RawPeer
	for _, peer := range st.Peer {
		if peer == nil {
			continue
		}
		switch {
		case p.ActiveExitNodeID != "":
			if peer.ID != p.ActiveExitNodeID {
				continue
			}
		case len(p.ActiveExitNodeIPs) > 0:
			if !slices.ContainsFunc(parseSOCKSIPs(peer.TailscaleIPs), func(ip netip.Addr) bool {
				return slices.Contains(p.ActiveExitNodeIPs, ip)
			}) {
				continue
			}
		default:
			if !peer.ExitNode {
				continue
			}
		}
		if match != nil {
			// An ambiguous peer match cannot establish a hostname or DNS name.
			return
		}
		match = peer
	}
	if match == nil {
		return
	}
	if p.ActiveExitNodeID == "" {
		p.ActiveExitNodeID = match.ID
	}
	if exit == nil {
		p.ActiveExitNodeOnline = match.Online
	}
	p.ActiveExitNodeIPs = append(p.ActiveExitNodeIPs, parseSOCKSIPs(match.TailscaleIPs)...)
	p.ActiveExitNodeHost = normalizeSOCKSName(match.HostName)
	p.ActiveExitNodeDNS = normalizeSOCKSName(match.DNSName)
}

func (p *socksPolicy) exitNodeReady() bool {
	if !p.ActiveExitNodeOnline {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(p.configuredExitNode), "auto:any") {
		return p.ActiveExitNodeID != ""
	}
	if ip, err := netip.ParseAddr(p.configuredExitNode); err == nil {
		return slices.Contains(p.ActiveExitNodeIPs, ip.Unmap())
	}
	name := normalizeSOCKSName(p.configuredExitNode)
	return name != "" && (name == p.ActiveExitNodeHost || name == p.ActiveExitNodeDNS)
}

func normalizeSOCKSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func isTailnetIP(ip netip.Addr) bool {
	return tailnetIPv4.Contains(ip) || tailnetIPv6.Contains(ip)
}

func (p *socksPolicy) target(host string) (string, bool) {
	if p == nil || !p.running || !time.Now().Before(p.expires) {
		return "", false
	}
	if p.configuredExitNode != "" {
		return host, p.exitNodeReady()
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		// CIDR membership alone says nothing about this node's routes.
		// An unassigned Tailnet address could be dialed through the host.
		if _, assigned := p.addresses[ip]; assigned {
			return ip.String(), true
		}
		for _, route := range p.routes {
			if route.Contains(ip) {
				return ip.String(), true
			}
		}
		return "", false
	}
	// Pin known MagicDNS names to their Tailnet address. Forwarding an
	// unresolved suffix match would let tailscaled try the system resolver.
	var target netip.Addr
	for _, ip := range p.names[normalizeSOCKSName(host)] {
		if !target.IsValid() || ip.Compare(target) < 0 {
			target = ip
		}
	}
	if !target.IsValid() {
		return "", false
	}
	return target.String(), true
}

type socksGuard struct {
	listener    net.Listener
	upstream    string
	policy      atomic.Pointer[socksPolicy]
	refreshMu   sync.Mutex
	refreshing  *socksRefresh
	status      func(context.Context) (*RawStatus, error)
	verify      func(context.Context, net.Conn) error
	allowPolicy func(string) bool
	exitNode    string
	accept      bool
	paused      bool
	proxyPaused bool
	process     store.GateProcessIdentity
	applied     atomic.Pointer[string]
	generation  uint64
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	handshakes  sync.WaitGroup
}

type socksRefresh struct {
	done chan struct{}
}

func startSOCKSGuard(listen string, upstream string, status func(context.Context) (*RawStatus, error), verify func(context.Context, net.Conn) error, exitNode string, acceptRoutes bool, allowPolicy ...func(string) bool) (*socksGuard, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	g := newSOCKSGuard(ln)
	g.upstream, g.status, g.verify = upstream, status, verify
	g.exitNode, g.accept = exitNode, acceptRoutes
	if len(allowPolicy) != 0 {
		g.allowPolicy = allowPolicy[0]
	}
	go g.serve(g.handle)
	return g, nil
}

func newSOCKSGuard(listener net.Listener) *socksGuard {
	ctx, cancel := context.WithCancel(context.Background())
	return &socksGuard{
		listener: listener, paused: true, ctx: ctx, cancel: cancel,
		done: make(chan struct{}), conns: make(map[net.Conn]struct{}),
	}
}

type mihomoSOCKSBridge struct {
	guard    *socksGuard
	endpoint store.UserspaceSOCKSEndpoint
}

// Mihomo never dials the configured public SOCKS address. This separate
// listener dispatches in-process to the current guard only while Hoopa owns
// it. The TLS pin protects requests even if a surviving core outlives Hoopa
// and a different process binds the private port.
func newMihomoSOCKSBridge(listener net.Listener, current func() *socksGuard) (*mihomoSOCKSBridge, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		return nil, err
	}
	privateListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
	})
	bridge := newSOCKSGuard(privateListener)
	go bridge.serve(func(conn net.Conn) {
		guard := current()
		if !guard.ownsListener() {
			guard = bridge
		}
		guard.handle(conn)
	})
	return &mihomoSOCKSBridge{
		guard:    bridge,
		endpoint: store.UserspaceSOCKSEndpoint{Listen: listener.Addr().String(), Fingerprint: store.SHA256Hex(der)},
	}, nil
}

func (g *socksGuard) ownsListener() bool {
	return g != nil && g.ctx.Err() == nil
}

func (g *socksGuard) bindProcess(process store.GateProcessIdentity) {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	g.process = process
}

func (g *socksGuard) configure(exitNode string, acceptRoutes bool, paused bool) {
	g.configurePolicy(exitNode, acceptRoutes, paused, "")
}

func (g *socksGuard) configureApplied(process store.GateProcessIdentity, exitNode string, acceptRoutes bool, applied string) {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	if g.process == process && applied != "" {
		g.configurePolicyLocked(exitNode, acceptRoutes, false, applied)
	}
}

func (g *socksGuard) configurePolicy(exitNode string, acceptRoutes bool, paused bool, applied string) {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	g.configurePolicyLocked(exitNode, acceptRoutes, paused, applied)
}

func (g *socksGuard) configurePolicyLocked(exitNode string, acceptRoutes bool, paused bool, applied string) {
	if !paused && applied != "" && g.appliedSignature() == applied && g.exitNode == exitNode && g.accept == acceptRoutes && !g.paused {
		return
	}
	g.generation++
	g.policy.Store(nil)
	g.exitNode, g.accept, g.paused = exitNode, acceptRoutes, paused
	g.applied.Store(&applied)
	g.refreshing = nil
}

func (g *socksGuard) observeApplied(process store.GateProcessIdentity, applied string, status *RawStatus) {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	if !g.paused && !g.proxyPaused && g.appliedSignature() == applied && g.process == process && g.ctx.Err() == nil {
		g.policy.Store(newSOCKSPolicy(status, g.exitNode, g.accept))
	}
}

// forwardingSnapshot reads the current policy and its binding without refreshing it.
func (g *socksGuard) forwardingSnapshot(process store.GateProcessIdentity, applied string) bool {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	p := g.policy.Load()
	return g.policyAuthorized() && !g.paused && !g.proxyPaused && g.ctx.Err() == nil && g.process == process && g.appliedSignature() == applied &&
		p != nil && time.Now().Before(p.expires) && p.running &&
		(p.configuredExitNode == "" || p.exitNodeReady())
}

func (g *socksGuard) pauseUnverifiedProxy() {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	g.proxyPaused = true
	g.policy.Store(nil)
	g.refreshing = nil
	g.generation++
}

func (g *socksGuard) resumeVerifiedProxy() {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	g.proxyPaused = false
}

func (g *socksGuard) observationGeneration() uint64 {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	return g.generation
}

func (g *socksGuard) observeStatus(generation uint64, process store.GateProcessIdentity, applied string, status *RawStatus) bool {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	if g.generation != generation || g.paused || g.proxyPaused || g.appliedSignature() != applied || g.process != process || g.ctx.Err() != nil {
		return false
	}
	p := newSOCKSPolicy(status, g.exitNode, g.accept)
	g.generation++
	g.refreshing = nil
	g.policy.Store(p)
	return p.running && (p.configuredExitNode == "" || p.exitNodeReady())
}

func (g *socksGuard) refresh(ctx context.Context) {
	g.refreshMu.Lock()
	if policy := g.policy.Load(); !g.policyAuthorized() || g.paused || g.proxyPaused || (policy != nil && time.Now().Before(policy.refreshAt)) {
		g.refreshMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, socksRefreshTimeout)
	defer cancel()
	if flight := g.refreshing; flight != nil {
		g.refreshMu.Unlock()
		select {
		case <-flight.done:
		case <-ctx.Done():
		}
		return
	}
	flight := &socksRefresh{done: make(chan struct{})}
	g.refreshing = flight
	exitNode, accept := g.exitNode, g.accept
	// A new CONNECT must wait for this refresh. In-flight CONNECT requests
	// also re-check the policy before forwarding and returning success.
	g.policy.Store(nil)
	g.refreshMu.Unlock()

	st, err := g.status(ctx)
	if err != nil || ctx.Err() != nil {
		st = nil
	}
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()
	if g.refreshing == flight {
		g.generation++
		g.policy.Store(newSOCKSPolicy(st, exitNode, accept))
		g.refreshing = nil
	}
	close(flight.done)
}

func (g *socksGuard) serve(handle func(net.Conn)) {
	defer close(g.done)
	defer g.listener.Close()
	defer g.cancel()
	for {
		conn, err := g.listener.Accept()
		if err != nil {
			return
		}
		g.mu.Lock()
		g.conns[conn] = struct{}{}
		g.mu.Unlock()
		g.handshakes.Add(1)
		go func() {
			defer g.handshakes.Done()
			defer func() {
				_ = conn.Close()
				g.mu.Lock()
				delete(g.conns, conn)
				g.mu.Unlock()
			}()
			handle(conn)
		}()
	}
}

func (g *socksGuard) close() {
	g.cancel()
	_ = g.listener.Close()
	<-g.done
	g.mu.Lock()
	for conn := range g.conns {
		_ = conn.Close()
	}
	g.mu.Unlock()
	g.handshakes.Wait()
}

func socksReply(w io.Writer, code byte) {
	_, _ = w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func (g *socksGuard) policyAuthorized() bool {
	return g.ownsListener() && (g.allowPolicy == nil || g.allowPolicy(g.appliedSignature()))
}

func (g *socksGuard) appliedSignature() string {
	if applied := g.applied.Load(); applied != nil {
		return *applied
	}
	return ""
}

func (g *socksGuard) authorizedTarget(host string) (string, bool) {
	if !g.policyAuthorized() {
		return "", false
	}
	return g.policy.Load().target(host)
}

func (g *socksGuard) handle(client net.Conn) {
	deadline := time.Now().Add(socksHandshakeLimit)
	_ = client.SetDeadline(deadline)
	var hello [2]byte
	if _, err := io.ReadFull(client, hello[:]); err != nil || hello[0] != 5 || hello[1] == 0 {
		return
	}
	methods := make([]byte, int(hello[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{0}) {
		_, _ = client.Write([]byte{5, 0xff})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var header [4]byte
	if _, err := io.ReadFull(client, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	if header[1] != 1 {
		socksReply(client, 7)
		return
	}
	host, reply := readSOCKSHost(client, header[3])
	if reply != 0 {
		socksReply(client, reply)
		return
	}
	var port [2]byte
	if _, err := io.ReadFull(client, port[:]); err != nil || binary.BigEndian.Uint16(port[:]) == 0 {
		return
	}
	g.refresh(g.ctx)
	target, allowed := g.authorizedTarget(host)
	if !allowed {
		socksReply(client, socksDenied)
		return
	}
	upstream, err := (&net.Dialer{Deadline: deadline}).DialContext(g.ctx, "tcp", g.upstream)
	if err != nil {
		socksReply(client, 1)
		return
	}
	defer upstream.Close()
	if g.verify != nil && g.verify(g.ctx, upstream) != nil {
		socksReply(client, socksDenied)
		return
	}
	stop := context.AfterFunc(g.ctx, func() { _ = upstream.Close() })
	defer stop()
	_ = upstream.SetDeadline(deadline)

	if _, err := upstream.Write([]byte{5, 1, 0}); err != nil {
		socksReply(client, 1)
		return
	}
	if _, err := io.ReadFull(upstream, hello[:]); err != nil || hello != [2]byte{5, 0} {
		socksReply(client, 1)
		return
	}
	request := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(target); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			request = append(request, 1)
		} else {
			request = append(request, 4)
		}
		request = append(request, ip.AsSlice()...)
	} else {
		request = append(request, 3, byte(len(target)))
		request = append(request, target...)
	}
	if current, allowed := g.authorizedTarget(host); !allowed || target != current {
		socksReply(client, socksDenied)
		return
	}
	if _, err := upstream.Write(append(request, port[:]...)); err != nil {
		socksReply(client, 1)
		return
	}
	if _, err := io.ReadFull(upstream, header[:]); err != nil || header[0] != 5 {
		socksReply(client, 1)
		return
	}
	if _, reply := readSOCKSHost(upstream, header[3]); reply != 0 {
		socksReply(client, 1)
		return
	}
	if _, err := io.ReadFull(upstream, port[:]); err != nil {
		socksReply(client, 1)
		return
	}
	if current, allowed := g.authorizedTarget(host); !allowed || target != current {
		socksReply(client, socksDenied)
		return
	}
	socksReply(client, header[1])
	if header[1] != 0 {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, client)
		_ = upstream.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	<-done
}

func readSOCKSHost(r io.Reader, kind byte) (string, byte) {
	var size int
	switch kind {
	case 1:
		size = net.IPv4len
	case 4:
		size = net.IPv6len
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil || length[0] == 0 {
			return "", 8
		}
		size = int(length[0])
	default:
		return "", 8
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return "", 1
	}
	if kind != 3 {
		ip, _ := netip.AddrFromSlice(raw)
		return ip.Unmap().String(), 0
	}
	return string(raw), 0
}
