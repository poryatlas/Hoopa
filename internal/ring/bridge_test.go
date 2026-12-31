package ring

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func testBridge(t *testing.T, o BridgeOptions) *Bridge {
	t.Helper()
	b, err := NewBridge(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func bridgeClient(t *testing.T, b *Bridge) *tls.Conn {
	t.Helper()
	binding := b.Binding()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", binding.Address.String(), &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // DER pin verified below.
		VerifyConnection: func(state tls.ConnectionState) error {
			cert := state.PeerCertificates[0]
			fp := sha256.Sum256(cert.Raw)
			if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok || state.Version != tls.VersionTLS13 || hex.EncodeToString(fp[:]) != binding.Fingerprint {
				return errors.New("invalid bridge certificate")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}
func bridgeExchange(t *testing.T, c net.Conn, msg, want []byte) {
	t.Helper()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil || !bytes.Equal(buf, want) {
		t.Fatalf("unexpected bridge reply %x, want %x (%v)", buf, want, err)
	}
}
func authClient(t *testing.T, b *Bridge, bad bool) net.Conn {
	t.Helper()
	c := bridgeClient(t, b)
	bridgeExchange(t, c, []byte{5, 2, 0, 2}, []byte{5, 2})
	bind := b.Binding()
	want := byte(0)
	if bad {
		bind.Password += "x"
		want = 1
	}
	msg := append([]byte{1, byte(len(bind.Username))}, bind.Username...)
	msg = append(msg, byte(len(bind.Password)))
	bridgeExchange(t, c, append(msg, bind.Password...), []byte{1, want})
	return c
}
func domainConnect(name string) []byte {
	return append(append([]byte{5, 1, 0, 3, byte(len(name))}, name...), 0, 22)
}
func socksReply(code byte) []byte { return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0} }

func TestRingBridge(t *testing.T) {
	var verified, connected atomic.Int32
	b := testBridge(t, BridgeOptions{
		PeerVerify: func(context.Context, net.Conn) error { verified.Add(1); return nil },
		Arrival: func(_ context.Context, h string, p uint16) (BridgeCorrelation, error) {
			if h != "build" || p != 22 {
				return BridgeCorrelation{}, ErrStopped
			}
			return BridgeCorrelation{RouteRef: "daily", DiagnosticRunID: "run", Connected: func() { connected.Add(1) }}, nil
		},
	})
	binding := b.Binding()
	if !binding.Address.Addr().IsLoopback() || binding.Address.Port() == 0 || binding.Username == "" || binding.Password == "" {
		t.Fatal("missing bridge identity")
	}
	other := testBridge(t, BridgeOptions{}).Binding()
	if binding.Username == other.Username || binding.Password == other.Password || binding.Fingerprint == other.Fingerprint {
		t.Fatal("reused identity")
	}
	connect := domainConnect("Build.")
	bridgeExchange(t, authClient(t, b, false), connect, socksReply(2))
	echo := func(ctx context.Context, h string, p uint16, r string) (net.Conn, error) {
		if h != "build" || p != 22 || r != "daily" || ctx.Value(bridgeContext{}).(bridgeRequest).diagnosticRunID != "run" {
			return nil, errors.New("missing attribution")
		}
		a, z := net.Pipe()
		go func() { defer z.Close(); io.Copy(z, z) }()
		return a, nil
	}
	b.SetDial(echo)
	c := authClient(t, b, false)
	bridgeExchange(t, c, connect, socksReply(0))
	bridgeExchange(t, c, []byte("ok"), []byte("ok"))
	if verified.Load() != 2 || connected.Load() != 1 {
		t.Fatal("owner or connected milestone missing")
	}
	start := time.Now()
	b.RevokeAll()
	if _, err := c.Read(make([]byte, 1)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatal("revoke did not close stream")
	}
	bridgeExchange(t, authClient(t, b, false), connect, socksReply(2))
	b.SetDial(echo)
	bridgeExchange(t, authClient(t, b, false), connect, socksReply(0))
	if b.Binding() != binding {
		t.Fatal("bridge changed after re-enable")
	}
}

func TestRingBridgeReject(t *testing.T) {
	for _, listen := range []string{"localhost:0", "0.0.0.0:0", "127.0.0.1:443"} {
		if b, err := NewBridge(BridgeOptions{Listen: listen}); err == nil {
			b.Close()
			t.Fatal("unsafe listen address")
		}
	}
	var calls atomic.Int32
	b := testBridge(t, BridgeOptions{Dial: func(context.Context, string, uint16, string) (net.Conn, error) { calls.Add(1); return nil, ErrStopped }})
	plain, err := net.Dial("tcp", b.Binding().Address.String())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	plain.SetDeadline(time.Now().Add(time.Second))
	plain.Write([]byte{5, 1, 0, 0, 0})
	if n, _ := plain.Read(make([]byte, 1)); n != 0 {
		t.Fatal("accepted plaintext")
	}
	old, err := tls.Dial("tcp", b.Binding().Address.String(), &tls.Config{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true})
	if err == nil {
		old.Close()
		t.Fatal("accepted TLS 1.2")
	}
	denied := testBridge(t, BridgeOptions{PeerVerify: func(context.Context, net.Conn) error { return ErrStopped }})
	if c, err := tls.Dial("tcp", denied.Binding().Address.String(), &tls.Config{InsecureSkipVerify: true}); err == nil {
		c.Close()
		t.Fatal("unverified client admitted")
	}
	bridgeExchange(t, bridgeClient(t, b), []byte{5, 1, 0}, []byte{5, 255})
	authClient(t, b, true)
	for _, tc := range []struct {
		msg   []byte
		reply byte
	}{
		{[]byte{5, 2, 0, 1}, 7}, {[]byte{5, 3, 0, 1}, 7}, {[]byte{5, 1, 1, 1}, 1}, {[]byte{5, 1, 0, 9}, 8},
		{domainConnect("x/y"), 8}, {domainConnect("a..b"), 8}, {domainConnect("127.0.0.1"), 8}, {domainConnect("localhost"), 8},
		{[]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 1}, 2}, {[]byte{5, 1, 0, 1, 100, 64, 0, 1, 0, 0}, 1},
	} {
		bridgeExchange(t, authClient(t, b, false), tc.msg, socksReply(tc.reply))
	}
	if calls.Load() != 0 {
		t.Fatal("forwarded invalid request")
	}
}

func TestRingBridgePendingRevoke(t *testing.T) {
	pending := make(chan struct{})
	canceled := make(chan struct{})
	b := testBridge(t, BridgeOptions{Dial: func(ctx context.Context, _ string, _ uint16, _ string) (net.Conn, error) {
		close(pending)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}})
	c := authClient(t, b, false)
	if _, err := c.Write(domainConnect("build")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pending:
	case <-time.After(2 * time.Second):
		t.Fatal("no pending dial")
	}
	b.RevokeAll()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("dial still pending")
	}
}

type bridgeTestTransport struct {
	*testPlugin
	opened chan wire.TunnelOpenRequest
}

func (f *bridgeTestTransport) OpenTunnel(ctx context.Context, req wire.TunnelOpenRequest) (net.Conn, error) {
	select {
	case f.opened <- req:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if req.Destination.Port != 22 {
		return nil, ErrStopped
	}
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}

func TestRingBridgeManager(t *testing.T) {
	m, plugin, p := ringFixture(t)
	transport := &bridgeTestTransport{plugin, make(chan wire.TunnelOpenRequest, 2)}
	plugin.c.PluginTransport = transport
	p.Outbound.Aliases["build"] = "p2"
	b := testBridge(t, BridgeOptions{Dial: m.DialBridge, Arrival: func(context.Context, string, uint16) (BridgeCorrelation, error) {
		return BridgeCorrelation{RouteRef: "daily", DiagnosticRunID: "0123456789abcdef0123456789abcdef"}, nil
	}})
	binding := b.Binding()
	connect := domainConnect("build")
	bridgeExchange(t, authClient(t, b, false), connect, socksReply(2))
	startFixture(t, m, p)
	if err := m.Apply(t.Context(), "grant", 1, p); err != nil {
		t.Fatal(err)
	}
	denied := domainConnect("build")
	denied[len(denied)-1] = 23
	bridgeExchange(t, authClient(t, b, false), denied, socksReply(2))
	c := authClient(t, b, false)
	bridgeExchange(t, c, connect, socksReply(0))
	bridgeExchange(t, c, []byte("test"), []byte("test"))
	for _, port := range []uint16{23, 22} {
		select {
		case req := <-transport.opened:
			if req.Generation != 2 || req.Destination.Host != "build" || req.Destination.Port != port || req.RouteRef != "daily" || req.DiagnosticRunID != "0123456789abcdef0123456789abcdef" {
				t.Fatal("wrong tunnel request")
			}
		default:
			t.Fatal("no tunnel request")
		}
	}
	p.Outbound.AllowedPeers = []string{"p1"}
	if err := m.Apply(t.Context(), "narrow", 2, p); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("narrowing policy left unauthorized stream open")
	}
	bridgeExchange(t, authClient(t, b, false), connect, socksReply(2))
	if b.Binding() != binding {
		t.Fatal("manager transition replaced bridge")
	}
}
