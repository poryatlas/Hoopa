package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

const suffix = "fixture.ts.net"
const runID = "0123456789abcdef0123456789abcdef"

func status() *ipnstate.Status {
	routes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.66.0.0/16")})
	return &ipnstate.Status{BackendState: "Running",
		CurrentTailnet: &ipnstate.TailnetStatus{StableID: "tailnet", MagicDNSSuffix: suffix},
		Self:           &ipnstate.PeerStatus{ID: "n-self", InNetworkMap: true, DNSName: "here." + suffix + ".", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			{}:                     {ID: "n-db", InNetworkMap: true, DNSName: "DB." + suffix + ".", AllowedIPs: &routes, TailscaleIPs: []netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::7"), netip.MustParseAddr("100.64.0.7")}},
			key.NewNode().Public(): {ID: "n-web", InNetworkMap: true, DNSName: "web." + suffix + ".", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.8")}},
		},
	}
}

func deadline(after time.Duration) ipc.Deadline {
	now := time.Now()
	return ipc.Deadline{TTL: uint64(after.Milliseconds()), Issued: uint64(now.UnixMilli()), End: uint64(now.Add(after).UnixMilli())}
}

func policy() ipc.Policy {
	return ipc.Policy{
		Deadline: deadline(time.Minute),
		Outbound: ipc.Outbound{Enabled: true, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{"db.corp.internal": "n-db"}},
		Inbound:  ipc.Inbound{Global: ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}, Leases: []ipc.Lease{}, Denied: []uint16{}},
		Relay:    ipc.Relay{Endpoints: []string{}},
	}
}

func TestDirectory(t *testing.T) {
	st := status()
	now := time.Now()
	d := snapshot(st, "tailnet", suffix, now)
	p := policy().Outbound
	for _, host := range []string{"100.64.0.7", "::ffff:100.64.0.7", "db", "DB.Fixture.TS.NET.", "DB.corp.INTERNAL."} {
		got, code := d.resolve(p, host, 443, now)
		if code != "" || got.id != "n-db" || got.addr.String() != "100.64.0.7:443" {
			t.Fatal(host, got, code)
		}
	}
	if got, code := d.resolve(p, "fd7a:115c:a1e0::7", 443, now); code != "" || got.addr.String() != "[fd7a:115c:a1e0::7]:443" {
		t.Fatal(got, code)
	}
	p.Aliases["other.another.ts.net"] = "n-db"
	p.Aliases["web"] = "n-db"
	p.Aliases["here"] = "n-db"
	for _, host := range []string{"localhost", "localhost.", "127.0.0.1", "::1", "::ffff:127.0.0.1", "192.168.1.1", "203.0.113.1", "100.66.0.7", "100.64.0.1", "here", "web", "db.another.ts.net", "other.another.ts.net", "unknown", "db..", "db:443", "fd7a:115c:a1e0::7%zone", "::ffff:100.64.0.7%zone"} {
		if _, code := d.resolve(p, host, 443, now); code != "peer_denied" {
			t.Errorf("%s: %q", host, code)
		}
	}
	if _, code := d.resolve(p, "db", 0, now); code != "peer_denied" {
		t.Fatal(code)
	}
	if _, code := d.resolve(p, "db", 443, now.Add(31*time.Second)); code != "peer_view_stale" {
		t.Fatal(code)
	}
	for _, tc := range []struct {
		mode    string
		ids     []string
		db, web bool
	}{
		{"all_visible", []string{}, true, true}, {"allowlist", []string{}, false, false}, {"allowlist", []string{"n-db"}, true, false},
		{"all_visible", []string{"n-db"}, false, false}, {"allowlist", nil, false, false},
	} {
		p := policy().Outbound
		p.Mode, p.Peers = tc.mode, tc.ids
		for host, want := range map[string]bool{"db": tc.db, "db.corp.internal": tc.db, "web": tc.web} {
			if _, code := d.resolve(p, host, 80, now); (code == "") != want {
				t.Fatal(tc, host, code)
			}
		}
	}
	if snapshot(st, "other", suffix, now) != nil || snapshot(st, "tailnet", "", now) != nil || snapshot(st, "tailnet", "other.ts.net", now) != nil {
		t.Fatal("accepted unbound network")
	}
	db := st.Peer[key.NodePublic{}]
	db.DNSName = "web." + suffix
	d = snapshot(st, "tailnet", suffix, now)
	if _, code := d.resolve(policy().Outbound, "web", 80, now); code != "peer_denied" {
		t.Fatal("ambiguous short name")
	}
	db.DNSName = "db.other.ts.net"
	if _, code := snapshot(st, "tailnet", suffix, now).resolve(p, "100.64.0.7", 443, now); code != "peer_denied" {
		t.Fatal("foreign peer")
	}
	db.TailscaleIPs = []netip.Addr{netip.MustParseAddr("::ffff:100.64.0.8")}
	if snapshot(st, "tailnet", suffix, now) != nil {
		t.Fatal("duplicate ownership")
	}
}

type dialFunc func(context.Context, netip.AddrPort) (net.Conn, error)

func (d dialFunc) DialPeerTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return d(ctx, dst)
}

func fixture(t *testing.T, p ipc.Policy, d peer.PeerTCPDialer) (*Handler, *ipnstate.Status) {
	t.Helper()
	st := status()
	if d == nil {
		d = peer.NewNetstackDialer(nil)
	}
	h := NewHandler(t.Context(), func(context.Context) (*ipnstate.Status, string, string, peer.PeerTCPDialer) {
		return st, "tailnet", suffix, d
	})
	if _, code := h.Revoke(1, ipc.Capabilities{}, nil, nil); code != "" {
		t.Fatal(code)
	}
	if code := h.Prepare(t.Context(), 1, p); code != "" {
		t.Fatal(code)
	}
	if _, code := h.Activate(t.Context(), 1, p); code != "" {
		t.Fatal(code)
	}
	return h, st
}

func open(host string) ipc.Open {
	o := ipc.Open{StreamID: ipc.NewID(), Generation: 1}
	o.Destination.Host = host
	o.Destination.Port = 443
	return o
}

func pipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func closed(t *testing.T, c net.Conn, start time.Time) {
	t.Helper()
	c.SetReadDeadline(start.Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF || time.Since(start) > 2*time.Second {
		t.Fatalf("late close or unexpected payload: %d %v", n, err)
	}
}

func register(t *testing.T, h *Handler, o ipc.Open) (*flow, net.Conn, net.Conn) {
	t.Helper()
	c, client := pipe(t)
	f, ctx, _, code := h.begin(t.Context(), c, o)
	if code != "" {
		t.Fatal(code)
	}
	r, remote := pipe(t)
	if code := h.finishDial(ctx, f, r, ""); code != "" {
		t.Fatal(code)
	}
	if !h.establish(f) {
		t.Fatal("upgrade")
	}
	return f, client, remote
}

func TestRegistryBoundsAndRevocation(t *testing.T) {
	h, _ := fixture(t, policy(), nil)
	o := open("db")
	var ends []net.Conn
	for range 240 {
		_, a, b := register(t, h, o)
		ends = append(ends, a, b)
	}
	var pending []context.Context
	for range 16 {
		c, client := pipe(t)
		_, ctx, _, code := h.begin(t.Context(), c, o)
		if code != "" {
			t.Fatal(code)
		}
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > 5*time.Second || time.Until(end) < 4*time.Second {
			t.Fatal("default dial deadline")
		}
		pending = append(pending, ctx)
		ends = append(ends, client)
	}
	c, _ := pipe(t)
	if _, _, _, code := h.begin(t.Context(), c, o); code != "budget_exhausted" {
		t.Fatal(code)
	}
	start := time.Now()
	if _, code := h.Revoke(2, ipc.Capabilities{}, nil, nil); code != "" {
		t.Fatal(code)
	}
	for _, ctx := range pending {
		if ctx.Err() == nil {
			t.Fatal("dial not cancelled")
		}
	}
	for _, end := range ends {
		closed(t, end, start)
	}
}

func TestIndependentCaps(t *testing.T) {
	for _, n := range []int{16, 256} {
		h, _ := fixture(t, policy(), nil)
		o := open("db")
		for range n {
			if n == 256 {
				register(t, h, o)
				continue
			}
			c, _ := pipe(t)
			if _, _, _, code := h.begin(t.Context(), c, o); code != "" {
				t.Fatal(code)
			}
		}
		c, _ := pipe(t)
		if _, _, _, code := h.begin(t.Context(), c, o); code != "budget_exhausted" {
			t.Fatalf("cap %d: %q", n, code)
		}
	}
}

func TestRebindAndWithdrawal(t *testing.T) {
	h, st := fixture(t, policy(), nil)
	f, client, remote := register(t, h, open("db"))
	_, web, other := register(t, h, open("web"))
	start := time.Now()
	if _, code := h.Revoke(2, ipc.Capabilities{Outbound: true}, []string{"n-web"}, nil); code != "" {
		t.Fatal(code)
	}
	closed(t, web, start)
	closed(t, other, start)
	if _, _, _, code := h.begin(t.Context(), nil, open("db")); code == "" {
		t.Fatal("admitted before commit")
	}
	p := policy()
	p.Outbound.Mode, p.Outbound.Peers = "allowlist", []string{"n-db"}
	if code := h.Prepare(t.Context(), 2, p); code != "" {
		t.Fatal(code)
	}
	if _, code := h.Activate(t.Context(), 2, p); code != "" {
		t.Fatal(code)
	}
	h.mu.Lock()
	survived := h.flows[f] && f.generation == 2
	h.mu.Unlock()
	if !survived {
		t.Fatal("unchanged binding lost")
	}
	delete(st.Peer, key.NodePublic{})
	start = time.Now()
	if code := h.refresh(t.Context()); code != "" {
		t.Fatal(code)
	}
	closed(t, client, start)
	closed(t, remote, start)
	// Removing one aliased peer must not block Prepare/Activate for the policy;
	// dialing the removed peer's alias still fails closed with peer_denied.
	if code := h.Prepare(t.Context(), 2, p); code != "" {
		t.Fatalf("Prepare blocked by missing aliased peer: %q", code)
	}
	if _, code := h.Activate(t.Context(), 2, p); code != "" {
		t.Fatalf("Activate blocked by missing aliased peer: %q", code)
	}
	dialMissing := open("db.corp.internal")
	dialMissing.Generation = 2
	if _, _, _, code := h.begin(t.Context(), nil, dialMissing); code != "peer_denied" {
		t.Fatalf("dial to missing aliased peer got %q, want peer_denied", code)
	}
}

func TestAliasAllowlistExclusionAndOfflinePeer(t *testing.T) {
	t.Run("excluded_alias_inbound_only_and_partial_outbound", func(t *testing.T) {
		// 1. Inbound-only policy (outbound disabled) with an alias targeting a peer absent from allowed_peers.
		inOnly := policy()
		inOnly.Outbound.Enabled = false
		inOnly.Outbound.Mode = "allowlist"
		inOnly.Outbound.Peers = []string{}
		inOnly.Outbound.Aliases = map[string]string{"db.corp.internal": "n-db"}
		if _, err := ipc.PolicyHash(&inOnly); err != nil {
			t.Fatalf("PolicyHash inbound-only: %v", err)
		}
		h, _ := fixture(t, inOnly, nil)
		if _, _, _, code := h.begin(t.Context(), nil, open("db.corp.internal")); code != "capability_disabled" {
			t.Fatalf("inbound-only dial got %q, want capability_disabled", code)
		}
		if _, code := snapshot(status(), "tailnet", suffix, time.Now()).resolve(inOnly.Outbound, "db.corp.internal", 443, time.Now()); code != "peer_denied" {
			t.Fatalf("directory.resolve for inbound-only excluded alias got %q, want peer_denied", code)
		}

		// 2. Outbound allowlist permitting only n-web while keeping alias db.corp.internal -> n-db.
		partial := policy()
		partial.Outbound.Enabled = true
		partial.Outbound.Mode = "allowlist"
		partial.Outbound.Peers = []string{"n-web"}
		partial.Outbound.Aliases = map[string]string{"db.corp.internal": "n-db"}
		if _, err := ipc.PolicyHash(&partial); err != nil {
			t.Fatalf("PolicyHash partial outbound: %v", err)
		}
		h2, _ := fixture(t, partial, nil)
		if _, _, _, code := h2.begin(t.Context(), nil, open("db.corp.internal")); code != "peer_denied" {
			t.Fatalf("excluded alias dial got %q, want peer_denied", code)
		}
		// Allowed peer n-web still dials cleanly.
		c, _ := pipe(t)
		f, _, _, code := h2.begin(t.Context(), c, open("web"))
		if code != "" || f.target.id != "n-web" {
			t.Fatalf("allowed peer web failed: f=%+v code=%q", f, code)
		}
		h2.abortDial(f)
	})

	t.Run("offline_or_removed_aliased_peer_does_not_block_other_peers", func(t *testing.T) {
		p := policy()
		p.Outbound.Mode = "allowlist"
		p.Outbound.Peers = []string{"n-db", "n-web"}
		p.Outbound.Aliases = map[string]string{"db.corp.internal": "n-db", "web.corp.internal": "n-web"}
		if _, err := ipc.PolicyHash(&p); err != nil {
			t.Fatal(err)
		}
		st := status()
		// Remove n-db from Tailnet directory before Prepare/Activate.
		delete(st.Peer, key.NodePublic{})
		h := NewHandler(t.Context(), func(context.Context) (*ipnstate.Status, string, string, peer.PeerTCPDialer) {
			return st, "tailnet", suffix, peer.NewNetstackDialer(nil)
		})
		if _, code := h.Revoke(1, ipc.Capabilities{}, nil, nil); code != "" {
			t.Fatal(code)
		}
		if code := h.Prepare(t.Context(), 1, p); code != "" {
			t.Fatalf("Prepare rejected due to removed aliased peer: %q", code)
		}
		if _, code := h.Activate(t.Context(), 1, p); code != "" {
			t.Fatalf("Activate rejected due to removed aliased peer: %q", code)
		}
		// Dialing the removed aliased peer fails closed with peer_denied.
		if _, _, _, code := h.begin(t.Context(), nil, open("db.corp.internal")); code != "peer_denied" {
			t.Fatalf("removed alias dial got %q, want peer_denied", code)
		}
		// Dialing another online allowed peer succeeds via both native name and alias.
		for _, host := range []string{"web", "web.corp.internal"} {
			c, _ := pipe(t)
			f, _, _, code := h.begin(t.Context(), c, open(host))
			if code != "" || f.target.id != "n-web" {
				t.Fatalf("dial %s failed: f=%+v code=%q", host, f, code)
			}
			h.abortDial(f)
		}
	})

	t.Run("ambiguous_directory_collisions_still_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			alias string
		}{
			{"native_peer_collision", "web"},
			{"self_name_collision", "here"},
			{"foreign_ts_net_spoof", "other.another.ts.net"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				st := status()
				h := NewHandler(t.Context(), func(context.Context) (*ipnstate.Status, string, string, peer.PeerTCPDialer) {
					return st, "tailnet", suffix, peer.NewNetstackDialer(nil)
				})
				if _, code := h.Revoke(1, ipc.Capabilities{}, nil, nil); code != "" {
					t.Fatal(code)
				}
				p := policy()
				p.Outbound.Aliases = map[string]string{tc.alias: "n-db"}
				if code := h.Prepare(t.Context(), 1, p); code != "peer_denied" {
					t.Fatalf("%s: Prepare got %q, want peer_denied", tc.name, code)
				}
			})
		}
	})
}

func TestLateDial(t *testing.T) {
	for _, cause := range []string{"generation", "directory"} {
		entered := make(chan context.Context, 1)
		unblock := make(chan struct{})
		r, remote := pipe(t)
		h, st := fixture(t, policy(), dialFunc(func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			entered <- ctx
			<-unblock
			return r, nil
		}))
		c, client := pipe(t)
		done := make(chan struct{})
		go func() { defer close(done); h.Tunnel(t.Context(), c, open("db")) }()
		ctx := <-entered
		start := time.Now()
		if cause == "generation" {
			h.Revoke(2, ipc.Capabilities{Outbound: true}, nil, nil)
		} else {
			st.Peer[key.NodePublic{}].TailscaleIPs = []netip.Addr{netip.MustParseAddr("100.64.0.9")}
			h.refresh(t.Context())
		}
		if ctx.Err() == nil {
			t.Fatal(cause, "still dialing")
		}
		closed(t, client, start)
		close(unblock)
		closed(t, remote, start)
		<-done
	}
}

func TestPostDialOwnershipAndFence(t *testing.T) {
	for _, tc := range []string{"new_owner", "gap", "revoke_before_101"} {
		t.Run(tc, func(t *testing.T) {
			h, st := fixture(t, policy(), nil)
			c, client := pipe(t)
			f, ctx, _, code := h.begin(t.Context(), c, open("100.64.0.7"))
			if code != "" {
				t.Fatal(code)
			}
			r, remote := pipe(t)
			if code := h.finishDial(ctx, f, r, ""); code != "" {
				t.Fatal(code)
			}
			start := time.Now()
			switch tc {
			case "new_owner":
				st.Peer[key.NodePublic{}].ID = "n-replacement"
				if code := h.refresh(ctx); code != "" {
					t.Fatal(code)
				}
			case "gap":
				st.CurrentTailnet = nil
				if code := h.refresh(ctx); code != "peer_view_stale" {
					t.Fatal(code)
				}
			case "revoke_before_101":
				if _, code := h.Revoke(2, ipc.Capabilities{Outbound: true}, nil, nil); code != "" {
					t.Fatal(code)
				}
			}
			if h.establish(f) {
				t.Fatal("stale success admitted")
			}
			closed(t, client, start)
			closed(t, remote, start)
		})
	}
}

func TestDiagnosticGrant(t *testing.T) {
	p := policy()
	h, _ := fixture(t, p, nil)
	o := open("db")
	o.Diagnostic = runID
	if _, _, _, code := h.begin(t.Context(), nil, o); code != "capability_disabled" {
		t.Fatal(code)
	}
	ordinary, _, _ := register(t, h, open("db"))
	end := deadline(time.Second)
	p.Diagnostics = ipc.DiagnosticGrant{Explicit: true, Deadline: &end}
	if _, code := h.Activate(t.Context(), 1, p); code != "" {
		t.Fatal(code)
	}
	if _, _, _, code := h.begin(t.Context(), nil, o); code != "budget_exhausted" {
		t.Fatal("unreserved", code)
	}
	if !h.ReserveDiagnostic(1, "n-db", runID, time.Now().Add(10*time.Second)) {
		t.Fatal("reservation")
	}
	wrong := o
	wrong.Destination.Host = "web"
	if _, _, _, code := h.begin(t.Context(), nil, wrong); code != "budget_exhausted" {
		t.Fatal("wrong peer", code)
	}
	_, a, b := register(t, h, o)
	_, c, d := register(t, h, o)
	pending, waiting := pipe(t)
	_, dialCtx, _, code := h.begin(t.Context(), pending, o)
	if code != "" {
		t.Fatal(code)
	}
	start := time.Now()
	h.RevokeDiagnostic(1, runID)
	if dialCtx.Err() == nil {
		t.Fatal("diagnostic dial survived revocation")
	}
	for _, conn := range []net.Conn{a, b, c, d, waiting} {
		closed(t, conn, start)
	}
	if _, _, _, code := h.begin(t.Context(), nil, o); code != "budget_exhausted" {
		t.Fatal("revoked", code)
	}
	h.mu.Lock()
	ok := h.flows[ordinary]
	h.mu.Unlock()
	if !ok {
		t.Fatal("ordinary stream interrupted")
	}
	h, _ = fixture(t, p, nil)
	if !h.ReserveDiagnostic(1, "n-db", runID, time.Now().Add(10*time.Second)) {
		t.Fatal("reservation")
	}
	_, a, b = register(t, h, o)
	start = time.Now()
	closed(t, a, start)
	closed(t, b, start)
	if _, _, _, code := h.begin(t.Context(), nil, o); code != "window_closed" {
		t.Fatal("schedule bypass", code)
	}
	register(t, h, open("web"))
}

// Drive the real HTTP parser and directional proofs in a child with synthetic
// identity and a local socket pair in place of a Tailnet TCP connection.
type testNode struct{ ipc.Backend }

func (testNode) Up(context.Context, ipc.Up) (ipc.Operation, string) {
	return ipc.Operation{ID: ipc.NewID(), State: "running"}, ""
}
func (testNode) Identity() ipc.Identity { return ipc.Identity{Match: true, State: "running"} }
func (testNode) Close() error           { return nil }

func echoPeer(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	if dst != netip.MustParseAddrPort("100.64.0.7:443") {
		return nil, peer.ErrPeerDenied
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	pair := [2]net.Conn{}
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "fixture")
		pair[i], err = net.FileConn(file)
		file.Close()
		if err != nil {
			return nil, err
		}
	}
	go func() {
		defer pair[1].Close()
		data, _ := io.ReadAll(io.LimitReader(pair[1], 1024))
		pair[1].Write(append([]byte("echo "), data...))
	}()
	return pair[0], nil
}

func tuple(values ...any) []byte {
	var out []byte
	for _, v := range values {
		var b []byte
		switch x := v.(type) {
		case []byte:
			b = x
		case string:
			b = []byte(x)
		case uint32:
			b = binary.BigEndian.AppendUint32(nil, x)
		case uint64:
			b = binary.BigEndian.AppendUint64(nil, x)
		default:
			panic("unexpected fixture type")
		}
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		out = append(out, b...)
	}
	return out
}
func encode(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func decode(s string) []byte { v, _ := base64.RawURLEncoding.DecodeString(s); return v }
func proof(secret []byte, values ...any) string {
	m := hmac.New(sha256.New, secret)
	m.Write(tuple(values...))
	return encode(m.Sum(nil))
}

func TestTunnelUpgrade(t *testing.T) {
	if dir := os.Getenv("HOOPA_OUTBOUND_TEST_CHILD"); dir != "" {
		h := NewHandler(t.Context(), func(context.Context) (*ipnstate.Status, string, string, peer.PeerTCPDialer) {
			return status(), "tailnet", suffix, dialFunc(echoPeer)
		})
		if err := ipc.Run(t.Context(), dir, "fixture", testNode{}, ipc.Hooks{Tunnel: h.Tunnel, Resources: h}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if runtime.GOOS != "linux" {
		t.Skip("fixture derives the Linux parent start token")
	}
	pid, uid := uint32(os.Getpid()), uint32(os.Geteuid())
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	ticks, err := strconv.ParseUint(strings.Fields(string(stat[bytes.LastIndex(stat, []byte(") "))+2:]))[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256(tuple("linux", strings.TrimSpace(string(boot)), pid, uid, ticks))
	instance := decode(ipc.NewID())
	secret := bytes.Repeat([]byte{23}, 32)
	dir := fmt.Sprintf("/tmp/hr-%x", instance)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	parent, death, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer death.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTunnelUpgrade$")
	cmd.ExtraFiles = []*os.File{r, parent}
	cmd.Env = append(os.Environ(), "HOOPA_OUTBOUND_TEST_CHILD="+dir, "GORACE=atexit_sleep_ms=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	r.Close()
	parent.Close()
	for _, field := range []any{uint32(ipc.Protocol), instance, secret, pid, uid, token} {
		if err := binary.Write(w, binary.BigEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	socket := func(name string) *net.UnixConn {
		t.Helper()
		for {
			c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, name), Net: "unix"})
			if err == nil {
				c.SetDeadline(time.Now().Add(3 * time.Second))
				t.Cleanup(func() { c.Close() })
				return c
			}
			if ctx.Err() != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	request := func(c net.Conn, path string, h http.Header, body []byte, want int) *http.Response {
		t.Helper()
		var msg bytes.Buffer
		fmt.Fprintf(&msg, "POST %s HTTP/1.1\r\nHost: hoopa-ring\r\nContent-Length: %d\r\n", path, len(body))
		h.Write(&msg)
		msg.WriteString("\r\n")
		msg.Write(body)
		if _, err := msg.WriteTo(c); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(path, err)
		}
		if res.StatusCode != want {
			raw, _ := io.ReadAll(res.Body)
			t.Fatalf("%s: %s %s", path, res.Status, raw)
		}
		return res
	}
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	control := socket("c")
	daemon := bytes.Repeat([]byte{3}, 32)
	hello := map[string]any{"phase": "challenge", "protocol": ipc.Protocol, "hoopa_version": "fixture", "instance_id": encode(instance), "daemon_nonce": encode(daemon)}
	res := request(control, "/v2/hello", nil, marshal(hello), 200)
	var challenge struct {
		Nonce string `json:"plugin_nonce"`
	}
	if err := json.NewDecoder(res.Body).Decode(&challenge); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	var caps []byte
	for _, cap := range ipc.CapabilitiesList {
		caps = append(caps, tuple(cap)...)
	}
	transcript := tuple(uint32(ipc.Protocol), "fixture", ipc.Upstream, instance, pid, uint32(cmd.Process.Pid), daemon, decode(challenge.Nonce), caps)
	delete(hello, "daemon_nonce")
	hello["phase"] = "finish"
	hello["nonce_proof"] = proof(secret, "hoopa-ring/2/hello", "finish", "daemon", transcript)
	request(control, "/v2/hello", nil, marshal(hello), 200).Body.Close()
	salt := sha256.Sum256(transcript)
	derive := func(use, dir string) []byte {
		k, err := hkdf.Key(sha256.New, secret, salt[:], string(tuple("hoopa-ring/2/session", use, dir, instance)), 32)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	controlKey := derive("control", "daemon-to-plugin")
	var seq uint64
	post := func(path, hash string, value any, status int) {
		t.Helper()
		seq++
		now := uint64(time.Now().UnixMilli())
		id, nonce := ipc.NewID(), ipc.NewID()
		b := marshal(value)
		sum := sha256.Sum256(b)
		h := http.Header{}
		for k, v := range map[string]string{"Instance-ID": encode(instance), "Seq": fmt.Sprint(seq), "Auth-Generation": "1", "Policy-Hash": hash, "Request-ID": id, "Nonce": nonce, "Issued-At": fmt.Sprint(now), "First-Issued-At": fmt.Sprint(now)} {
			h.Set("Ring-"+k, v)
		}
		h.Set("Ring-MAC", proof(controlKey, "hoopa-ring/2/control/request", "POST", path, instance, uint64(1), decode(id), seq, decode(hash), decode(nonce), now, now, sum[:]))
		request(control, path, h, b, status).Body.Close()
	}
	p := policy()
	hash, err := ipc.PolicyHash(&p)
	if err != nil {
		t.Fatal(err)
	}
	post("/v2/policy/revoke", hash, ipc.Revoke{Generation: 1, Hash: hash, Peers: []string{}, Leases: []string{}}, 200)
	post("/v2/up", "", ipc.Up{Deadline: p.Deadline}, 202)
	post("/v2/policy/prepare", hash, ipc.Prepare{Generation: 1, Hash: hash, Policy: p}, 200)
	post("/v2/policy/commit", hash, ipc.Commit{Generation: 1, Hash: hash, Permit: ipc.Permit{ID: ipc.NewID(), Instance: encode(instance), Generation: 1, Hash: hash, TTL: 3000, End: deadline(3 * time.Second).End}}, 200)
	openKey := derive("tunnel", "daemon-to-plugin")
	sign := func(o ipc.Open, seq uint64, nonce string) (http.Header, []byte) {
		body := marshal(o)
		sum := sha256.Sum256(body)
		h := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"hoopa-ring-tunnel/2"}}
		for k, v := range map[string]string{"Instance-ID": encode(instance), "Auth-Generation": "1", "Stream-ID": o.StreamID, "Tunnel-Seq": fmt.Sprint(seq), "Nonce": nonce} {
			h.Set("Ring-"+k, v)
		}
		h.Set("Ring-MAC", proof(openKey, "hoopa-ring/2/tunnel/open", "POST", "/v2/tunnel", instance, uint64(1), decode(o.StreamID), seq, decode(nonce), sum[:]))
		return h, body
	}
	const path = "/v2/tunnel"
	tagged := open("db")
	tagged.Diagnostic = runID
	h, b := sign(tagged, 1, ipc.NewID())
	request(socket("d"), path, h, b, 403).Body.Close()
	o := open("db.corp.internal")
	nonce := ipc.NewID()
	h, b = sign(o, 2, nonce)
	bad := h.Clone()
	bad.Set("Ring-MAC", encode(make([]byte, 32)))
	request(socket("d"), path, bad, b, 401).Body.Close()
	bad = h.Clone()
	bad.Set("Ring-Unbound", "unexpected")
	request(socket("d"), path, bad, b, 401).Body.Close()
	bad = h.Clone()
	bad.Set("Ring-Auth-Generation", "2")
	request(socket("d"), path, bad, b, 401).Body.Close()
	data := socket("d")
	res = request(data, path, h, b, 101)
	want := proof(derive("tunnel", "plugin-to-daemon"), "hoopa-ring/2/tunnel/accept", uint32(101), instance, uint64(1), decode(o.StreamID), uint64(2), decode(nonce), "100.64.0.7:443")
	for name, value := range map[string]string{"Connection": "Upgrade", "Upgrade": "hoopa-ring-tunnel/2", "Ring-Stream-ID": o.StreamID, "Ring-Auth-Generation": "1", "Ring-Tunnel-Seq": "2", "Ring-Target-Addr": "100.64.0.7:443", "Ring-Server-MAC": want} {
		if res.Header.Get(name) != value {
			t.Fatal(name, res.Header.Get(name))
		}
	}
	for _, replay := range []struct {
		o     ipc.Open
		seq   uint64
		nonce string
	}{{open("db"), 2, ipc.NewID()}, {o, 3, ipc.NewID()}, {open("db"), 3, nonce}} {
		h, b := sign(replay.o, replay.seq, replay.nonce)
		request(socket("d"), path, h, b, 401).Body.Close()
	}
	if _, err := io.WriteString(data, "payload"); err != nil {
		t.Fatal(err)
	}
	if err := data.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(data); err != nil || string(got) != "echo payload" {
		t.Fatal("half close", string(got), err)
	}
	death.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
