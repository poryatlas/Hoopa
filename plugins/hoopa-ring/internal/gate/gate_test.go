package gate

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

var _ ListenerFactory = (*tsnet.Server)(nil)

func TestSourceFilters(t *testing.T) {
	omitted := SourceFilter{State: "omitted"}
	empty := SourceFilter{State: "empty_deny_all"}
	f := SourceFilter{State: "restricted", Peers: []string{"n-one"}, Tags: []string{"tag:work"}}
	other := SourceFilter{State: "restricted", Peers: []string{"n-two"}}
	for _, a := range []SourceFilter{omitted, empty, f, other} {
		for _, b := range []SourceFilter{omitted, empty, f, other} {
			for _, c := range []SourceFilter{omitted, empty, f, other} {
				layers := [3]SourceFilter{a, b, c}
				want := false
				for _, v := range layers {
					if v.State == "empty_deny_all" || len(v.Peers) > 0 && v.Peers[0] == "n-two" {
						want = false
						break
					}
					if v.State == "restricted" {
						want = true
					}
				}
				for _, id := range []string{"n-one", "n-three"} {
					var tags []string
					if id == "n-three" {
						tags = []string{"tag:work"}
					}
					if ok, code := EvaluateSourceFilters(layers, id, tags); ok != want || (code == "") != ok {
						t.Fatal(layers, id, code)
					}
				}
			}
		}
	}
}

type directory struct {
	remote string
	node   *tailcfg.Node
	status *ipnstate.Status
}

func (d *directory) WhoIs(_ context.Context, remote string) (*apitype.WhoIsResponse, error) {
	d.remote = remote
	return &apitype.WhoIsResponse{Node: d.node}, nil
}
func (d *directory) Status(context.Context) (*ipnstate.Status, error) { return d.status, nil }

func TestWhoIsVerifiedDevice(t *testing.T) {
	remote := netip.MustParseAddrPort("100.64.1.8:4545")
	tags := views.SliceOf([]string{"tag:ops"})
	p := &ipnstate.PeerStatus{ID: "n-work", InNetworkMap: true, TailscaleIPs: []netip.Addr{remote.Addr()}, DNSName: "work.lab.ts.net.", Tags: &tags}
	d := &directory{node: &tailcfg.Node{StableID: p.ID, Addresses: []netip.Prefix{netip.PrefixFrom(remote.Addr(), 32)}, Tags: []string{"tag:ops", "tag:removed"}},
		status: &ipnstate.Status{BackendState: "Running", Self: &ipnstate.PeerStatus{ID: "n-self", InNetworkMap: true}, CurrentTailnet: &ipnstate.TailnetStatus{StableID: "t-lab", MagicDNSSuffix: "lab.ts.net"}, Peer: map[key.NodePublic]*ipnstate.PeerStatus{{}: p}}}
	w := WhoIs{d, "t-lab", "lab.ts.net", func(_ context.Context, a netip.AddrPort, port uint16) bool { return a == remote && port == 1234 }}
	id, verified := w.Lookup(t.Context(), remote, 1234)
	if d.remote != remote.String() || id != "n-work" || len(verified) != 1 || verified[0] != "tag:ops" {
		t.Fatal(id, verified, d.remote)
	}
	deny := func(port uint16) {
		t.Helper()
		if id, _ := w.Lookup(t.Context(), remote, port); id != "" {
			t.Fatal("unverified device")
		}
	}
	deny(4321)
	p.ShareeNode = true
	deny(1234)
	p.ShareeNode = false
	d.node.Expired = true
	deny(1234)
	d.node.Expired = false
	d.status.CurrentTailnet.StableID = "t-other"
	deny(1234)
	d.status.CurrentTailnet.StableID = "t-lab"
	d.node.Addresses = nil
	deny(1234)
}

type loopFactory map[string]net.Listener

func (l loopFactory) Listen(network, addr string) (net.Listener, error) {
	if network != "tcp" || addr[0] != ':' {
		return nil, errors.New("unexpected binding")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	l[addr] = ln
	return ln, err
}

type harness struct {
	m               *Manager
	listeners       loopFactory
	backend         net.Listener
	denied, swapped atomic.Bool
}

func setup(t *testing.T) *harness {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{listeners: loopFactory{}, backend: ln}
	h.m = NewManager(h.listeners, func(context.Context, netip.AddrPort, uint16) (string, []string) {
		if h.denied.Load() {
			return "", nil
		}
		return "n-laptop", []string{"tag:ops"}
	}, func(_ context.Context, ap netip.AddrPort, c net.Conn) (string, error) {
		if ap.String() != ln.Addr().String() {
			return "", ErrTarget
		}
		if c != nil && h.swapped.Load() {
			return "replacement", nil
		}
		return "original", nil
	})
	t.Cleanup(func() { h.m.Revoke(^uint64(0)); ln.Close() })
	return h
}
func (h *harness) lease(id string, port uint16, ttl time.Duration) ipc.Lease {
	return ipc.Lease{Kind: "gate", Protocol: "tcp", ID: id, Name: id, Revision: 1, Listen: port, Target: h.backend.Addr().String(), TTL: uint64(ttl.Milliseconds()), End: uint64(time.Now().Add(ttl).UnixMilli()),
		Sources: []SourceFilter{{State: "restricted", Tags: []string{"tag:ops"}}, {State: "omitted"}, {State: "restricted", Peers: []string{"n-laptop"}}}}
}
func inbound(leases ...ipc.Lease) ipc.Inbound {
	return ipc.Inbound{Enabled: true, Denied: []uint16{}, Global: leases[0].Sources[0], Leases: leases}
}
func (h *harness) open(t *testing.T, gen uint64, leases ...ipc.Lease) {
	t.Helper()
	if err := h.m.Reconcile(t.Context(), gen, inbound(leases...)); err != nil {
		t.Fatal(err)
	}
}
func (h *harness) client(t *testing.T, l ipc.Lease) net.Conn {
	t.Helper()
	ln := h.listeners[":"+strconv.Itoa(int(l.Listen))]
	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func (h *harness) connect(t *testing.T, l ipc.Lease) (net.Conn, net.Conn) {
	t.Helper()
	c := h.client(t, l)
	h.backend.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	dst, err := h.backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dst.Close() })
	return c, dst
}
func send(t *testing.T, src, dst net.Conn) {
	t.Helper()
	dst.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := src.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	var b [5]byte
	if _, err := io.ReadFull(dst, b[:]); err != nil || string(b[:]) != "hello" {
		t.Fatal("payload", err)
	}
}
func closed(t *testing.T, c net.Conn, deadline time.Time) {
	t.Helper()
	c.SetReadDeadline(deadline)
	var b [1]byte
	n, err := c.Read(b[:])
	var ne net.Error
	if n != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("expected closure before deadline", n, err)
	}
}

func TestLoopbackOnlyAndReservedUnion(t *testing.T) {
	for _, target := range []string{"127.0.0.2:1234", "[::]:1", "[::1%local]:10", "[::ffff:127.0.0.1]:42", "localhost:80", "127.0.0.1:0", "127.0.0.1:17890", "[::1]:19090", "[::1]:4000", "127.0.0.1:0123"} {
		if _, err := ValidateTarget(target, []uint16{4000}); err == nil {
			t.Fatal(target)
		}
	}
	h := setup(t)
	l := h.lease("a", 12345, time.Minute)
	h.open(t, 1, l)
	a, b := h.connect(t, l)
	send(t, a, b)
	port := netip.MustParseAddrPort(l.Target).Port()
	if err := h.m.Reconcile(t.Context(), 2, inbound(l), port); err != ErrTarget {
		t.Fatal(err)
	}
	closed(t, a, time.Now().Add(time.Second))
	if len(h.m.List()) != 0 {
		t.Fatal("retained denied target")
	}
}
func TestListenerSubstitution(t *testing.T) {
	h := setup(t)
	l := h.lease("a", 12345, time.Minute)
	h.open(t, 1, l)
	h.swapped.Store(true)
	a, b := h.connect(t, l)
	a.Write([]byte("must never forward"))
	end := time.Now().Add(time.Second)
	closed(t, b, end)
	closed(t, a, end)
	counts := h.m.List()[0].Counts
	if counts.TargetFailures != 1 || counts.Allowed != 0 || counts.RejectedByCode["target_denied"] != 1 || counts.AppRXBytes != 0 {
		t.Fatal(counts)
	}
}
func TestExpiryAndACLWithdrawal(t *testing.T) {
	for _, why := range []string{"expiry", "acl", "tightened"} {
		t.Run(why, func(t *testing.T) {
			h := setup(t)
			ttl := time.Minute
			if why == "expiry" {
				ttl = 350 * time.Millisecond
			}
			l := h.lease("a", 12345, ttl)
			h.open(t, 1, l)
			a, b := h.connect(t, l)
			send(t, a, b)
			end := time.Now().Add(2 * time.Second)
			switch why {
			case "acl":
				h.denied.Store(true)
			case "tightened":
				l.Sources[2].Peers = []string{"n-other"}
				if err := h.m.Reconcile(t.Context(), 2, inbound(l)); err == nil {
					t.Fatal("in-place source replacement")
				}
			}
			closed(t, a, end)
			closed(t, b, end)
			if why == "expiry" && (len(h.m.List()) != 0 || h.m.Audit()[0].State != "expired") {
				t.Fatal("expiry")
			}
		})
	}
}
func TestSurvivingGateAndReopen(t *testing.T) {
	h := setup(t)
	a, b := h.lease("a", 12345, time.Minute), h.lease("b", 12346, 350*time.Millisecond)
	h.open(t, 1, a, b)
	ac, ad := h.connect(t, a)
	bc, bd := h.connect(t, b)
	send(t, ac, ad)
	send(t, bc, bd)
	b.Revision++
	b.TTL = 60000
	b.End = uint64(time.Now().Add(time.Minute).UnixMilli())
	h.open(t, 2, b)
	end := time.Now().Add(2 * time.Second)
	closed(t, ac, end)
	closed(t, ad, end)
	if err := h.m.Reconcile(t.Context(), 1, inbound(a, b)); err != ErrGeneration {
		t.Fatal(err)
	}
	if err := h.m.Reconcile(t.Context(), 3, inbound(a, b)); err != ErrLease {
		t.Fatal("revived stale lease", err)
	}
	a.ID = "c"
	h.open(t, 4, b, a)
	cc, cd := h.connect(t, a)
	send(t, cc, cd)
	if err := h.m.Revoke(5, "a"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond) // old revision timer must not affect the extended lease
	send(t, bd, bc)
	send(t, cd, cc)
	records := h.m.List()
	if len(records) != 2 || records[0].Revision != 2 || records[0].ActiveConnections != 1 || records[0].Counts.AppRXBytes != 5 || records[1].ID != "c" || h.m.Audit()[0].ID != "a" {
		t.Fatal(records)
	}
}
func TestCancelPendingWhoIs(t *testing.T) {
	h := setup(t)
	started := make(chan struct{})
	h.m.lookup = func(ctx context.Context, _ netip.AddrPort, _ uint16) (string, []string) {
		close(started)
		<-ctx.Done()
		return "n-laptop", []string{"tag:ops"}
	}
	l := h.lease("a", 12345, time.Minute)
	h.open(t, 1, l)
	c := h.client(t, l)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("WhoIs not called")
	}
	h.m.Revoke(2)
	closed(t, c, time.Now().Add(time.Second))
	h.backend.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
	if dst, err := h.backend.Accept(); err == nil {
		dst.Close()
		t.Fatal("late dial")
	}
}

type delayedFactory struct {
	ready  chan struct{}
	resume chan struct{}
	ln     net.Listener
}

func (d *delayedFactory) Listen(network, addr string) (net.Listener, error) {
	close(d.ready)
	<-d.resume
	return d.ln, nil
}

func TestRevokePreemptsInFlightBind(t *testing.T) {
	h := setup(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := &delayedFactory{make(chan struct{}), make(chan struct{}), ln}
	h.m.factory = d
	l := h.lease("a", 12345, time.Minute)
	done := make(chan error, 1)
	if err := h.m.Revoke(1); err != nil {
		t.Fatal(err)
	}
	go func() { done <- h.m.Reconcile(t.Context(), 1, inbound(l)) }()
	select {
	case <-d.ready:
	case <-time.After(time.Second):
		t.Fatal("commit did not reach bind")
	}
	if err := h.m.Revoke(1, "a"); err != nil {
		t.Fatal(err)
	}
	close(d.resume)
	if err := <-done; err != ErrGeneration || len(h.m.List()) != 0 {
		t.Fatal(err)
	}
	if err := ln.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("late listener still bound", err)
	}
}

func TestValidateShortenAndOnChange(t *testing.T) {
	h := setup(t)
	var states []string
	h.m.SetOnChange(func(r Record) { states = append(states, r.State) })
	l := h.lease("a", 12345, time.Minute)
	if err := h.m.Revoke(1); err != nil {
		t.Fatal(err)
	}
	// Validate must verify targets/sources without binding a Tailnet listener.
	if err := h.m.Validate(t.Context(), 1, inbound(l)); err != nil {
		t.Fatal(err)
	}
	if len(h.listeners) != 0 || len(h.m.List()) != 0 {
		t.Fatal("Validate bound listener prematurely")
	}
	h.open(t, 1, l)
	// Surviving lease at same revision with shortened End must succeed.
	short := l
	short.TTL = 20000
	short.End = uint64(time.Now().Add(20 * time.Second).UnixMilli())
	if _, _, err := h.m.RevokeInbound(2, true); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Validate(t.Context(), 2, inbound(short)); err != nil {
		t.Fatalf("shortened same-revision Validate failed: %v", err)
	}
	if err := h.m.Reconcile(t.Context(), 2, inbound(short)); err != nil {
		t.Fatalf("shortened same-revision Reconcile failed: %v", err)
	}
	// Extending End at the same revision must still fail with ErrLease.
	ext := short
	ext.End = l.End + 10000
	if _, _, err := h.m.RevokeInbound(3, true); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Validate(t.Context(), 3, inbound(ext)); err != ErrLease {
		t.Fatalf("same-revision extension got %v, want ErrLease", err)
	}
	closedGates, _, err := h.m.RevokeInbound(4, false)
	if err != nil || closedGates != 1 {
		t.Fatalf("RevokeInbound closedGates=%d err=%v", closedGates, err)
	}
	if len(states) < 3 || states[0] != "open" || states[len(states)-1] != "closed" {
		t.Fatalf("unexpected onChange states: %v", states)
	}
}

func TestResolveDarwinOwnerFailClosed(t *testing.T) {
	exact := []darwinListener{
		{pid: 101, uid: 501, startSec: 1700000000, startUsec: 123, socketAddr: 0xdeadbeef, generation: 0x42, exact: true},
	}
	wild := []darwinListener{
		{pid: 202, uid: 501, startSec: 1700000001, startUsec: 456, socketAddr: 0xcafebabe, generation: 0x99, exact: false},
	}

	// Pre-dial (verifyAccepted=false) succeeds and prefers exact over wildcard.
	id, err := resolveDarwinOwner(exact, wild, false, nil)
	if err != nil || id != "v1:darwin:uid=501:listeners=101@1700000000.123:deadbeef:42" {
		t.Fatalf("exact owner mismatch: id=%q err=%v", id, err)
	}

	// Wildcard is used when exact is empty.
	idWild, err := resolveDarwinOwner(nil, wild, false, nil)
	if err != nil || idWild != "v1:darwin:uid=501:listeners=202@1700000001.456:cafebabe:99" {
		t.Fatalf("wildcard owner mismatch: id=%q err=%v", idWild, err)
	}

	// Post-dial (verifyAccepted=true) MUST fail closed when acceptedPIDs is nil or empty.
	for _, accepted := range []map[int]bool{nil, {}} {
		if got, err := resolveDarwinOwner(exact, nil, true, accepted); err != ErrTarget || got != "" {
			t.Fatalf("empty acceptedPIDs=%v must fail closed with ErrTarget, got id=%q err=%v", accepted, got, err)
		}
	}

	// Post-dial succeeds when acceptedPIDs matches the verified listener PID set.
	if got, err := resolveDarwinOwner(exact, nil, true, map[int]bool{101: true}); err != nil || got != id {
		t.Fatalf("matching acceptedPIDs failed: id=%q err=%v", got, err)
	}

	// Post-dial fails closed when acceptedPIDs contains an unrelated or mixed PID.
	for _, accepted := range []map[int]bool{{999: true}, {101: true, 999: true}} {
		if got, err := resolveDarwinOwner(exact, nil, true, accepted); err != ErrTarget || got != "" {
			t.Fatalf("mismatched acceptedPIDs=%v must fail closed, got id=%q err=%v", accepted, got, err)
		}
	}

	// Mixed UIDs or no listeners fail closed.
	mixedUID := []darwinListener{
		exact[0],
		{pid: 102, uid: 502, startSec: 1700000000, startUsec: 124, socketAddr: 0x1, generation: 0x2, exact: true},
	}
	if _, err := resolveDarwinOwner(mixedUID, nil, false, nil); err != ErrTarget {
		t.Fatalf("mixed UIDs got %v, want ErrTarget", err)
	}
	if _, err := resolveDarwinOwner(nil, nil, false, nil); err != ErrTarget {
		t.Fatalf("no listeners got %v, want ErrTarget", err)
	}
}
