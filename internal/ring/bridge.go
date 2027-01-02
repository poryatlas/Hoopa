package ring

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type DialFunc func(ctx context.Context, host string, port uint16, routeRef string) (net.Conn, error)
type PeerVerify func(context.Context, net.Conn) error

// Arrival is called for every matching request, including retries. The L6
// owner may reject all arrivals during drain. Connected signals only after
// the authenticated tunnel upgrade AND successful SOCKS reply.
type Arrival func(context.Context, string, uint16) (BridgeCorrelation, error)
type BridgeCorrelation struct {
	RouteRef, DiagnosticRunID string
	Connected                 func()
}
type BridgeOptions struct {
	Listen     string
	PeerVerify PeerVerify
	Dial       DialFunc
	Arrival    Arrival
}
type BridgeBinding struct {
	Address                         netip.AddrPort
	Fingerprint, Username, Password string
}

type Bridge struct {
	listener net.Listener
	config   *tls.Config
	binding  BridgeBinding
	verify   PeerVerify
	arrival  Arrival
	mu       sync.Mutex
	closed   bool
	dial     DialFunc
	active   map[*bridgeStream]struct{}
}
type bridgeStream struct {
	local, remote net.Conn
	cancel        context.CancelFunc
}
type bridgeContext struct{}
type bridgeRequest struct {
	local           net.Conn
	diagnosticRunID string
}

func NewBridge(opts BridgeOptions) (*Bridge, error) {
	if opts.Listen == "" {
		opts.Listen = "127.0.0.1:0"
	}
	if opts.Listen != "127.0.0.1:0" && opts.Listen != "[::1]:0" {
		return nil, errors.New("Ring bridge requires numeric loopback and an ephemeral port")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256(der)
	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return nil, err
	}
	b := &Bridge{
		listener: ln,
		config: &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		},
		binding: BridgeBinding{ln.Addr().(*net.TCPAddr).AddrPort(), hex.EncodeToString(fp[:]), rand.Text(), rand.Text()},
		verify:  opts.PeerVerify, dial: opts.Dial, arrival: opts.Arrival, active: make(map[*bridgeStream]struct{}),
	}
	go b.accept()
	return b, nil
}

func (b *Bridge) Binding() BridgeBinding { return b.binding }
func (b *Bridge) SetArrival(a Arrival) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.arrival = a
	}
}
func (b *Bridge) SetDial(d DialFunc) {
	if d == nil {
		b.RevokeAll()
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.dial = d
	}
}

func (b *Bridge) accept() {
	for {
		c, err := b.listener.Accept()
		if err != nil {
			return
		}
		b.mu.Lock()
		if b.closed || len(b.active) >= 256 {
			b.mu.Unlock()
			c.Close()
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		s := &bridgeStream{local: c, cancel: cancel}
		b.active[s] = struct{}{}
		b.mu.Unlock()
		go b.serve(ctx, s)
	}
}

// RevokeAll fences pending dials as well as active streams. Keep the listener,
// certificate and credentials intact. A new grant can install a fresh dialer.
func (b *Bridge) RevokeAll() {
	b.mu.Lock()
	b.dial = nil
	active := b.active
	b.active = make(map[*bridgeStream]struct{})
	b.mu.Unlock()
	for s := range active {
		s.cancel()
		s.local.Close()
		if s.remote != nil {
			s.remote.Close()
		}
	}
}

func (b *Bridge) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mu.Unlock()
	err := b.listener.Close()
	b.RevokeAll()
	return err
}

func (b *Bridge) serve(ctx context.Context, s *bridgeStream) {
	defer func() {
		b.mu.Lock()
		delete(b.active, s)
		b.mu.Unlock()
		s.cancel()
		s.local.Close()
		if s.remote != nil {
			s.remote.Close()
		}
	}()
	c := tls.Server(s.local, b.config)
	deadline := time.Now().Add(5 * time.Second)
	if c.SetDeadline(deadline) != nil {
		return
	}
	auth, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	if b.verify != nil && b.verify(auth, s.local) != nil {
		return
	}
	if c.HandshakeContext(auth) != nil || !b.authenticate(c) {
		return
	}
	host, port, code := bridgeTarget(c)
	if code != 0 {
		bridgeReply(c, code)
		return
	}
	stop()
	b.mu.Lock()
	dial := b.dial
	arrival := b.arrival
	_, ok := b.active[s]
	b.mu.Unlock()
	if !ok || dial == nil {
		bridgeReply(c, 2)
		return
	}
	var ref BridgeCorrelation
	var err error
	if arrival != nil {
		ref, err = arrival(ctx, host, port)
		if err != nil {
			bridgeReply(c, 2)
			return
		}
	}
	ctx = context.WithValue(ctx, bridgeContext{}, bridgeRequest{s.local, ref.DiagnosticRunID})
	if c.SetDeadline(time.Now().Add(6*time.Second)) != nil {
		return
	}
	remote, err := dial(ctx, host, port, ref.RouteRef)
	if err != nil || remote == nil {
		if remote != nil {
			remote.Close()
		}
		bridgeReply(c, 2)
		return
	}
	b.mu.Lock()
	_, ok = b.active[s]
	if ok {
		s.remote = remote
	}
	b.mu.Unlock()
	if !ok {
		remote.Close()
		return
	}
	if !bridgeReply(c, 0) || c.SetDeadline(time.Time{}) != nil {
		return
	}
	if ref.Connected != nil {
		ref.Connected()
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, remote); done <- struct{}{} }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func readPart(r io.Reader, n int) []byte {
	if n == 0 {
		return nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil
	}
	return buf
}

func (b *Bridge) authenticate(c net.Conn) bool {
	h := readPart(c, 2)
	if h == nil || h[0] != 5 {
		return false
	}
	if func() bool {
		for _, b := range readPart(c, int(h[1])) {
			if b == 2 {
				return false
			}
		}
		return true
	}() {
		_, _ = c.Write([]byte{5, 255})
		return false
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return false
	}
	h = readPart(c, 2)
	if h == nil || h[0] != 1 || h[1] == 0 {
		return false
	}
	user := readPart(c, int(h[1]))
	n := readPart(c, 1)
	if n == nil {
		return false
	}
	pass := readPart(c, int(n[0]))
	valid := subtle.ConstantTimeCompare(user, []byte(b.binding.Username)) & subtle.ConstantTimeCompare(pass, []byte(b.binding.Password))
	_, err := c.Write([]byte{1, byte(1 - valid)})
	return valid == 1 && err == nil
}

func bridgeReply(c net.Conn, code byte) bool {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err == nil
}

func bridgeTarget(r io.Reader) (string, uint16, byte) {
	h := readPart(r, 4)
	if h == nil || h[0] != 5 || h[2] != 0 {
		return "", 0, 1
	}
	if h[1] != 1 {
		return "", 0, 7
	}
	var host string
	switch h[3] {
	case 1, 4:
		size := 4
		if h[3] == 4 {
			size = 16
		}
		ip, ok := netip.AddrFromSlice(readPart(r, size))
		if !ok {
			return "", 0, 8
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsLoopback() {
			return "", 0, 2
		}
		host = ip.String()
	case 3:
		n := readPart(r, 1)
		if n == nil {
			return "", 0, 8
		}
		var ok bool
		host, ok = store.NormalizeRingDomain(strings.TrimSuffix(string(readPart(r, int(n[0]))), "."))
		if !ok || host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return "", 0, 8
		}
	default:
		return "", 0, 8
	}
	p := readPart(r, 2)
	if p == nil || binary.BigEndian.Uint16(p) == 0 {
		return "", 0, 1
	}
	return host, binary.BigEndian.Uint16(p), 0
}

type tunnelTransport interface {
	OpenTunnel(context.Context, wire.TunnelOpenRequest) (net.Conn, error)
}

// DialBridge always uses the authenticated child data channel. The plugin
// resolves original names and checks peer ownership without host DNS.
func (m *Manager) DialBridge(ctx context.Context, host string, port uint16, routeRef string) (net.Conn, error) {
	req, ok := ctx.Value(bridgeContext{}).(bridgeRequest)
	if !ok || m == nil {
		return nil, ErrStopped
	}
	m.mu.Lock()
	peer := m.state.Outbound.Aliases[host]
	resolve := peer == ""
	if resolve {
		peer = host
	}
	child := m.child
	generation := m.state.AuthGeneration
	m.mu.Unlock()
	stream, pending, err := m.beginStream(ctx, peer, req.local, resolve)
	if err != nil {
		return nil, err
	}
	// A denied OPEN must still permit the bridge to write the SOCKS
	// failure reply. A concurrent revoke owns and closes both ends itself.
	attached := false
	defer func() {
		if attached {
			return
		}
		m.mu.Lock()
		delete(m.streams, stream)
		m.mu.Unlock()
		stream.cancel()
	}()
	m.mu.Lock()
	current := m.child == child && child != nil && stream.generation == generation
	m.mu.Unlock()
	if !current {
		return nil, ErrStopped
	}
	transport, ok := child.PluginTransport.(tunnelTransport)
	if !ok {
		return nil, ErrStopped
	}
	dial, cancel := context.WithTimeout(pending, 5*time.Second)
	defer cancel()
	remote, err := transport.OpenTunnel(dial, wire.TunnelOpenRequest{
		Generation: generation, Destination: wire.Destination{Host: host, Port: port},
		DialTimeoutMS: 5000, RouteRef: routeRef, DiagnosticRunID: req.diagnosticRunID,
	})
	if err != nil {
		return nil, err
	}
	if remote == nil {
		return nil, ErrStopped
	}
	if err := stream.Attach(remote); err != nil {
		return nil, err
	}
	attached = true
	return &bridgeTunnel{remote, stream}, nil
}

type bridgeTunnel struct {
	net.Conn
	stream *Stream
}

func (t *bridgeTunnel) Close() error { t.stream.Close(); return nil }
func (t *bridgeTunnel) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if !t.stream.Check() {
		return 0, ErrStopped
	}
	return n, err
}
func (t *bridgeTunnel) Write(p []byte) (int, error) {
	if !t.stream.Check() {
		return 0, ErrStopped
	}
	return t.Conn.Write(p)
}
