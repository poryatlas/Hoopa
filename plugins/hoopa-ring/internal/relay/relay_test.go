package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/udprelay/status"
	"tailscale.com/tailcfg"
)

func bind(t *testing.T, network, ip string, port uint16) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(ip), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func TestUDPGroupOwnershipReleaseAndReuse(t *testing.T) {
	for _, tc := range []struct{ network, ip string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}, {"udp4", "0.0.0.0"}, {"udp6", "::"}} {
		t.Run(tc.ip, func(t *testing.T) {
			a := bind(t, tc.network, tc.ip, 0)
			port := a.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			group, err := capture(port)
			if err != nil || len(group) != 1 || released(port, group) {
				t.Fatal("initial ownership", group, err)
			}
			a.Close()
			if !released(port, group) {
				t.Fatal("closed socket not released")
			}
			b := bind(t, tc.network, tc.ip, port)
			again, err := capture(port)
			if err != nil || maps.Equal(again, group) || released(port, group) {
				t.Fatal("reused port accepted", again, err)
			}
			b.Close()
		})
	}
	a := bind(t, "udp4", "0.0.0.0", 0)
	port := a.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	b := bind(t, "udp6", "::", port)
	group, err := capture(port)
	if err != nil || len(group) != 2 {
		t.Fatal("dual stack", group, err)
	}
	a.Close()
	if released(port, group) {
		t.Fatal("IPv6 still bound")
	}
	b.Close()
	if !released(port, group) {
		t.Fatal("dual stack release")
	}
}

type fakeClient struct {
	prefs    ipn.Prefs
	socket   *net.UDPConn
	edits    []*ipn.MaskedPrefs
	sessions []status.ServerSession
	fault    string
}

func (c *fakeClient) EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	c.edits = append(c.edits, mp)
	if !mp.RelayServerPortSet || !mp.RelayServerStaticEndpointsSet {
		return nil, errors.New("missing mask")
	}
	if mp.RelayServerPort != nil {
		var err error
		c.socket, err = net.ListenUDP("udp4", &net.UDPAddr{Port: int(*mp.RelayServerPort)})
		if err != nil {
			return nil, err
		}
	} else {
		if c.fault == "timeout" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if c.fault != "udp" {
			c.socket.Close()
		}
	}
	c.prefs = mp.Prefs
	return &c.prefs, nil
}
func (c *fakeClient) GetPrefs(context.Context) (*ipn.Prefs, error) {
	if len(c.edits) == 2 {
		switch c.fault {
		case "prefs":
			return &ipn.Prefs{RelayServerStaticEndpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1000")}}, nil
		case "unknown_prefs":
			return nil, errors.New("missing prefs")
		}
	}
	if len(c.edits) == 1 && c.fault == "enable_readback" {
		return &ipn.Prefs{}, nil
	}
	return &c.prefs, nil
}
func (c *fakeClient) DebugPeerRelaySessions(context.Context) (*status.ServerStatus, error) {
	if len(c.edits) == 2 {
		switch c.fault {
		case "sessions":
			return &status.ServerStatus{Sessions: []status.ServerSession{{VNI: 1}}}, nil
		case "listener":
			return &status.ServerStatus{UDPPort: new(uint16(1))}, nil
		case "unknown_sessions":
			return nil, errors.New("debug unavailable")
		}
	}
	return &status.ServerStatus{UDPPort: c.prefs.RelayServerPort, Sessions: c.sessions}, nil
}

type fixture struct {
	client *fakeClient
	m      *Manager
	cfg    Config
	grant  Grant
	guard  bool
	exits  atomic.Int32
}

func newFixture(t *testing.T) *fixture {
	c := bind(t, "udp4", "0.0.0.0", 0)
	port := c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	c.Close()
	f := &fixture{client: &fakeClient{}, guard: true, cfg: Config{Generation: 2, Port: port, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:41000")}},
		grant: Grant{Generation: 2, Expires: time.Now().Add(time.Minute), NodeCaps: tailcfg.NodeCapMap{}, PeerCaps: tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelay: nil}}}
	f.m = NewManager(f.client, func(context.Context) (Grant, error) { return f.grant, nil }, func() bool { return f.guard })
	f.m.forceExit = func() { f.exits.Add(1) }
	t.Cleanup(func() {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		if f.m.timer != nil {
			f.m.timer.Stop()
		}
		if f.client.socket != nil {
			f.client.socket.Close()
		}
	})
	return f
}
func (f *fixture) enable(t *testing.T) {
	t.Helper()
	if err := f.m.Enable(t.Context(), f.cfg); err != nil {
		t.Fatal(err)
	}
}
func TestAdmissionBeforeBinding(t *testing.T) {
	for _, reason := range []string{"guard", "grant", "disabled", "stale", "generation", "reserved", "zero", "privileged", "dirty_port", "dirty_endpoints", "invalid_endpoint"} {
		t.Run(reason, func(t *testing.T) {
			f := newFixture(t)
			want := ErrUnavailable
			switch reason {
			case "guard":
				f.guard = false
				want = ErrSuspendGuard
			case "grant":
				f.grant.PeerCaps = tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelayTarget: nil}
			case "disabled":
				f.grant.NodeCaps[tailcfg.NodeAttrDisableRelayServer] = nil
			case "stale":
				f.grant.Expires = time.Now().Add(-time.Second)
			case "generation":
				f.grant.Generation--
			case "reserved":
				f.cfg.Reserved = []uint16{f.cfg.Port}
			case "zero":
				f.cfg.Port = 0
			case "privileged":
				f.cfg.Port = 1023
			case "dirty_port":
				f.client.prefs.RelayServerPort = new(uint16(0))
			case "dirty_endpoints":
				f.client.prefs.RelayServerStaticEndpoints = f.cfg.Endpoints
			case "invalid_endpoint":
				f.cfg.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("[::1]:4000")}
			}
			if err := f.m.Enable(t.Context(), f.cfg); err != want || len(f.client.edits) != 0 || f.client.socket != nil {
				t.Fatal(err, f.client.edits)
			}
		})
	}
}
func TestMaskedPrefsAndRevocation(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	enabled := f.client.edits[0]
	if !enabled.RelayServerPortSet || !enabled.RelayServerStaticEndpointsSet || *enabled.RelayServerPort != f.cfg.Port || !slices.Equal(enabled.RelayServerStaticEndpoints, f.cfg.Endpoints) {
		t.Fatal("enable prefs")
	}
	receipt, err := f.m.Revoke(t.Context())
	if err != nil || !receipt.Confirmed() || f.exits.Load() != 0 {
		t.Fatal(receipt, err)
	}
	disabled := f.client.edits[1]
	if !disabled.RelayServerPortSet || !disabled.RelayServerStaticEndpointsSet || !clean(&disabled.Prefs) {
		t.Fatal("clear prefs")
	}
	if err := f.m.Enable(t.Context(), f.cfg); err != ErrGeneration {
		t.Fatal("reauthorized after wake", err)
	}
	f.grant.Generation++
	f.cfg.Generation++
	f.enable(t)
	f.guard = false
	if _, err := f.m.Sample(t.Context()); err != ErrSuspendGuard || !clean(&f.client.prefs) {
		t.Fatal("guard loss", err)
	}
}
func TestEnableReadbackMismatchRollsBack(t *testing.T) {
	f := newFixture(t)
	f.client.fault = "enable_readback"
	if err := f.m.Enable(t.Context(), f.cfg); err != ErrUnavailable || len(f.client.edits) != 2 || !clean(&f.client.prefs) || !available(f.cfg.Port) {
		t.Fatal(err)
	}
}
func TestUnconfirmedForcesExit(t *testing.T) {
	for _, fault := range []string{"sessions", "listener", "unknown_sessions", "prefs", "unknown_prefs", "udp", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			f := newFixture(t)
			f.enable(t)
			f.client.fault = fault
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			if fault == "timeout" {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
			}
			defer cancel()
			r, err := f.m.Revoke(ctx)
			if err != ErrUnconfirmed || r.Confirmed() || !f.m.failed.Load() {
				t.Fatal(fault, err, r)
			}
			if fault != "timeout" && f.exits.Load() != 1 {
				t.Fatal("exit not requested")
			}
			f.cfg.Generation++
			if err := f.m.Enable(t.Context(), f.cfg); err != ErrUnconfirmed {
				t.Fatal("terminal state lost", err)
			}
		})
	}
}

func TestSessionDeltasAndRedaction(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	a := status.ClientInfo{Endpoint: netip.MustParseAddrPort("192.0.2.1:1111"), PacketsTx: 10, BytesTx: 100, ShortDisco: "secret-disco"}
	b := status.ClientInfo{Endpoint: netip.MustParseAddrPort("[2001:db8::2]:2222"), PacketsTx: 20, BytesTx: 200}
	f.client.sessions = []status.ServerSession{{VNI: 123456, Client1: a, Client2: b}}
	sample := func() Observation {
		t.Helper()
		o, err := f.m.Sample(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(o)
		for _, s := range []string{"192.0.2.1", "2001:db8", "secret-disco", "VNI", "Endpoint"} {
			if bytes.Contains(data, []byte(s)) {
				t.Fatal("leaked identity")
			}
		}
		return o
	}
	first := sample()
	if first.ActiveCount != nil || first.Deltas != nil || first.AllocatedCount != 1 || first.BoundCount != 1 || first.Items[0].Active != nil || len(first.Items[0].Alias) != 32 {
		t.Fatal(first)
	}
	s := &f.client.sessions[0]
	s.Client1.PacketsTx += 3
	s.Client1.BytesTx += 50
	s.Client2.PacketsTx += 2
	s.Client2.BytesTx += 20
	next := sample()
	if next.ActiveCount == nil || *next.ActiveCount != 1 || *next.Deltas != (RelayDirectionDelta{3, 50, 2, 20}) || next.Items[0].Alias != first.Items[0].Alias || *next.Bytes != 70 || *next.Packets != 5 {
		t.Fatal(next)
	}
	if o := sample(); o.ActiveCount == nil || *o.ActiveCount != 0 {
		t.Fatal(o)
	}
	s.Client1.PacketsTx--
	if o := sample(); o.ActiveCount != nil || o.Deltas != nil || o.Items[0].Packets != nil {
		t.Fatal(o)
	}
	s.Client2.Endpoint = netip.AddrPort{}
	if o := sample(); o.ActiveCount != nil || o.BoundCount != 0 || o.Items[0].Alias == first.Items[0].Alias {
		t.Fatal(o)
	}
	f.client.sessions = make([]status.ServerSession, 257)
	for j := range f.client.sessions {
		f.client.sessions[j].VNI = uint32(j + 1)
	}
	if o := sample(); o.Coverage != "partial" || len(o.Items) != 256 || o.AllocatedCount != 257 || o.ActiveCount != nil {
		t.Fatal("coverage")
	}
}

// A namespace row for an independent process must never count as our
// socket, even when that process is another copy of the same executable.
func TestForeignUDPSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux namespace and fd join")
	}
	if os.Getenv("HOOPA_TEST_FOREIGN_SOCKET") == "1" {
		c := bind(t, "udp4", "127.0.0.1", 0)
		printlnPort := strconv.Itoa(c.LocalAddr().(*net.UDPAddr).Port) + "\n"
		if _, err := os.Stdout.WriteString(printlnPort); err != nil {
			t.Fatal(err)
		}
		var wait [1]byte
		os.Stdin.Read(wait[:])
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestForeignUDPSocket$")
	cmd.Env = append(os.Environ(), "HOOPA_TEST_FOREIGN_SOCKET=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		t.Fatal("child did not bind", scanner.Err())
	}
	port, err := strconv.ParseUint(scanner.Text(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := capture(uint16(port)); err == nil {
		t.Fatal("claimed another process's socket")
	}
	if available(uint16(port)) {
		t.Fatal("foreign socket reported released")
	}
}

func TestGrantExpiryClearsBothMasks(t *testing.T) {
	f := newFixture(t)
	f.grant.Expires = time.Now().Add(250 * time.Millisecond)
	f.enable(t)
	deadline := f.grant.Expires.Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.m.mu.Lock()
		off := f.m.port == 0 && f.m.last.Confirmed() && clean(&f.client.prefs)
		f.m.mu.Unlock()
		if off {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("grant expiration failed to revoke")
}
