package observe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func policy() ipc.Policy {
	now := uint64(time.Now().UnixMilli())
	d := ipc.Deadline{Issued: now, TTL: 3600000, End: now + 3600000}
	return ipc.Policy{Deadline: d, Outbound: ipc.Outbound{Enabled: true, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}}, Diagnostics: ipc.DiagnosticGrant{Explicit: true, Background: true, Passive: true, Deadline: &d}}
}

func fixture(t *testing.T) *Observer {
	t.Helper()
	o := New(ipc.NewID(), nil, nil)
	o.SetPolicy(1, policy())
	if !o.apply(nodeStatus(), ipn.Notify{Health: &health.State{}}, nil, "tail", "test.ts.net", time.Now()) {
		t.Fatal("fixture")
	}
	return o
}

func TestDiscoWarmupAndInducedChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := fixture(t)
		o.peers["p1"].Path = "derp"
		start := time.Now()
		count := 0
		o.ping = func(ctx context.Context, ip netip.Addr, method tailcfg.PingType) (*ipnstate.PingResult, error) {
			count++
			d, _ := ctx.Deadline()
			if method != tailcfg.PingDisco || ip.String() != "100.64.0.7" || time.Until(d) > 2*time.Second {
				t.Fatal(method, ip, d)
			}
			return &ipnstate.PingResult{Endpoint: "192.0.2.2:9", LatencySeconds: float64(count) / 1000}, nil
		}
		got, code := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","trigger":"explicit"}`))
		if code != "" {
			t.Fatal(code)
		}
		p := got.(PingResponse)
		if count != 5 || time.Since(start) != time.Second || p.StablePath == nil || *p.StablePath != "direct" || *p.P50MS != 4 || *p.JitterMS != 2 || !*p.ProbeInducedChange || p.Baseline.ObservationGeneration != 1 || p.ObservationGeneration != 2 {
			t.Fatalf("%+v", p)
		}
		for i, s := range p.Samples {
			want := uint64(2)
			if i == 0 {
				want = 1
			}
			if s.Warmup != (i < 2) || s.ObservationGeneration != want || s.ObservedAtUnixMS == 0 {
				t.Fatal(s)
			}
		}
		raw, _ := json.Marshal(p)
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 6 {
			t.Fatal(string(raw))
		}
	})
}

func TestF28MixedGenerationAndBusiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := fixture(t)
		count := 0
		o.ping = func(ctx context.Context, ip netip.Addr, method tailcfg.PingType) (*ipnstate.PingResult, error) {
			count++
			if count == 3 {
				o.ResetPath()
			}
			if count == 5 {
				return nil, context.DeadlineExceeded
			}
			return &ipnstate.PingResult{DERPRegionID: 2, LatencySeconds: .004}, nil
		}
		got, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"db","trigger":"explicit"}`))
		if c != "" {
			t.Fatal(c)
		}
		p := got.(PingResponse)
		if p.StablePath != nil || p.P50MS != nil || p.JitterMS != nil || p.Samples[2].ObservationGeneration == p.Samples[3].ObservationGeneration || p.Samples[4].Result != "timeout" {
			t.Fatal(p)
		}
		o = fixture(t)
		o.ping = func(ctx context.Context, ip netip.Addr, method tailcfg.PingType) (*ipnstate.PingResult, error) {
			st := nodeStatus().Peer[key.NodePublic{}]
			st.CurAddr = "192.0.2.1:9"
			o.ObserveBusiness(o.Generation(), st, time.Now(), false, nil)
			return &ipnstate.PingResult{DERPRegionID: 2, LatencySeconds: .05}, nil
		}
		got, c = o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","trigger":"explicit"}`))
		if c != "" || *got.(PingResponse).StablePath != "derp" || o.peers["p1"].Path != "direct" {
			t.Fatal(got, c)
		}
	})
}

func TestTSMPAndInputValidation(t *testing.T) {
	o := fixture(t)
	calls := 0
	o.ping = func(_ context.Context, _ netip.Addr, m tailcfg.PingType) (*ipnstate.PingResult, error) {
		if m != tailcfg.PingTSMP {
			t.Fatal(m)
		}
		calls++
		return &ipnstate.PingResult{LatencySeconds: .02}, nil
	}
	for _, bad := range []string{`"samples":0`, `"samples":11`, `"timeout_ms":2001`, `"method":"other"`, `"method":null`, `"Trigger":"explicit"`, `"trigger":"explicit"`, `"diagnostic_run_id":"ABC"`, `"diagnostic_run_id":""`} {
		if _, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","trigger":"explicit",`+bad+`}`)); c != "invalid_request" {
			t.Fatal(bad, c)
		}
	}
	got, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","method":"tsmp","samples":1,"trigger":"explicit"}`))
	if c != "" || got.(PingResponse).Samples[0].Result != "ok" || calls != 1 {
		t.Fatal(got, c)
	}
}

type dialFunc func(context.Context, netip.AddrPort) (net.Conn, error)

func (f dialFunc) DialPeerTCP(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	return f(ctx, a)
}

func TestTCPZeroPayloadAndOutcomes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&net.OpError{Op: "connect", Net: "tcp", Err: errors.New("connection was refused")}, "refused"},
		{&net.OpError{Op: "connect", Net: "tcp", Err: errors.New("operation timed out")}, "timeout"},
		{nil, "connected"}, {fmt.Errorf("wrapped: %w", syscall.ECONNREFUSED), "refused"}, {syscall.ENETUNREACH, "no_route"},
		{context.DeadlineExceeded, "timeout"}, {peer.ErrPeerDenied, "policy_denied"}, {peer.ErrNetstackUnavailable, "netstack_unavailable"},
	} {
		o := fixture(t)
		var receiver net.Conn
		o.dialer = dialFunc(func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			d, _ := ctx.Deadline()
			if a.String() != "100.64.0.7:443" || time.Until(d) > 3*time.Second || time.Until(d) < 2900*time.Millisecond {
				t.Fatal(a, d)
			}
			if tc.err != nil {
				return nil, tc.err
			}
			c, b := net.Pipe()
			receiver = b
			c.SetDeadline(time.Now().Add(time.Second))
			return c, nil
		})
		got, c := o.ProbeTCP(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","port":443,"trigger":"explicit"}`))
		if c != "" {
			t.Fatal(c)
		}
		r := got.(ProbeTCPResponse)
		if r.Outcome != tc.want || *r.TargetAddr != "100.64.0.7:443" || (r.Code == nil) != (tc.err == nil) || (r.RTTMS != nil) != (tc.err == nil) {
			t.Fatal(tc, r)
		}
		if receiver != nil {
			n, err := receiver.Read(make([]byte, 1))
			receiver.Close()
			if n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("payload", n, err)
			}
		}
	}
}

func TestNetcheckGenerationAndNAT(t *testing.T) {
	o := fixture(t)
	r := &netcheck.Report{Now: time.Now(), IPv4CanSend: true, IPv6CanSend: true, MappingVariesByDestIP: "true", RegionLatency: netcheck.RegionLatency{4: 50 * time.Millisecond}}
	calls := 0
	o.cached = func(context.Context) (*netcheck.Report, netcheck.RegionLatency) {
		return r, netcheck.RegionLatency{3: 40 * time.Millisecond}
	}
	o.standalone = func(ctx context.Context) (*netcheck.Report, error) {
		calls++
		d, _ := ctx.Deadline()
		if time.Until(d) > 8*time.Second || time.Until(d) < 7900*time.Millisecond {
			t.Fatal(d)
		}
		r := r.Clone()
		r.Now = time.Now()
		o.ResetPath()
		return r, nil
	}
	o.ResetPath()
	for _, req := range []string{`{"source":"standalone"}`, `{"trigger":"other"}`, `{"source":"standalone","trigger":"explicit","timeout_ms":10001}`} {
		if _, c := o.Netcheck(t.Context(), 1, nil, []byte(req)); c != "invalid_request" {
			t.Fatal(c)
		}
	}
	if calls != 0 {
		t.Fatal(calls)
	}
	got, c := o.Netcheck(t.Context(), 1, nil, []byte(`{"source":"standalone","trigger":"explicit"}`))
	if c != "" {
		t.Fatal(c)
	}
	result := got.(NetcheckResponse)
	if result.ObservationGeneration != 2 || result.DERPRegions[0].Metric != "probe" || calls != 1 {
		t.Fatal(result)
	}
	o.Revoke(2)
	got, c = o.Netcheck(t.Context(), 2, nil, []byte(`{}`))
	if c != "" {
		t.Fatal(c)
	}
	result = got.(NetcheckResponse)
	if result.ObservationGeneration != 1 || result.Source != "node" || result.Freshness != "fresh" || *result.NAT.UDP || !*result.NAT.UDPSendOK || *result.NAT.IPv4 || !*result.NAT.IPv6SendOK || !*result.NAT.MappingVariesByDestination || result.DERPRegions[0].Metric != "recent_min" || *result.DERPRegions[0].LatencyMS != 40 || calls != 1 {
		t.Fatal(result)
	}
}

const runID = "0123456789abcdef0123456789abcdef"

type reservations struct{ granted, revoked int }

func (r *reservations) ReserveDiagnostic(gen uint64, id, k string, end time.Time) bool {
	r.granted++
	return gen == 1 && id == "p1" && k == runID && time.Until(end) <= 30*time.Second
}
func (r *reservations) RevokeDiagnostic(uint64, string) { r.revoked++ }

func TestSharedRunL4L5L6(t *testing.T) {
	o := fixture(t)
	a := new(reservations)
	o.reservations = a
	o.ping = func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
		return &ipnstate.PingResult{}, nil
	}
	ping := []byte(`{"peer_ref":"p1","samples":1,"trigger":"explicit","diagnostic_run_id":"` + runID + `"}`)
	tcp := []byte(`{"peer_ref":"p1","port":80,"trigger":"explicit","diagnostic_run_id":"` + runID + `"}`)
	if _, c := o.Ping(t.Context(), 1, nil, ping); c != "" {
		t.Fatal(c)
	}
	if _, c := o.Ping(t.Context(), 1, nil, ping); c != "budget_exhausted" {
		t.Fatal(c)
	}
	calls := 0
	o.dialer = dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) { calls++; return nil, syscall.ECONNREFUSED })
	if _, c := o.ProbeTCP(t.Context(), 1, nil, tcp); c != "" {
		t.Fatal(c)
	}
	if b, c := o.ProbeTCP(t.Context(), 1, nil, tcp); c != "budget_exhausted" || b.(*BudgetError).RetryAfterMS == 0 || calls != 1 {
		t.Fatal(c, b)
	}
	// Concurrent and retried L6 tunnels during one active non-revoked run
	// must succeed without double-charging the per-peer budget, while CancelRun
	// immediately cancels every active L6 tunnel and blocks subsequent acquires.
	ctx1, finish1, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
	if c != "" {
		t.Fatal(c)
	}
	ctx2, finish2, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
	if c != "" {
		t.Fatal("concurrent L6 #2 rejected:", c)
	}
	ctx3, finish3, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
	if c != "" {
		t.Fatal("concurrent L6 #3 rejected:", c)
	}
	// Finishing one dial and retrying while the run is still active must also succeed.
	finish1()
	ctx4, finish4, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
	if c != "" {
		t.Fatal("retried L6 after finish rejected:", c)
	}
	if ctx1.Err() == nil || ctx2.Err() != nil || ctx3.Err() != nil || ctx4.Err() != nil {
		t.Fatal("unexpected L6 context states before CancelRun")
	}
	o.CancelRun(1, runID)
	if ctx2.Err() == nil || ctx3.Err() == nil || ctx4.Err() == nil {
		t.Fatal("CancelRun did not immediately cancel all active L6 tunnels")
	}
	finish2()
	finish3()
	finish4()
	if _, _, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID); c != "budget_exhausted" {
		t.Fatalf("L6 after CancelRun got %q, want budget_exhausted", c)
	}
	if a.granted != 1 || a.revoked != 1 {
		t.Fatal(a)
	}
}

func TestBudgetIndependenceAndConcurrency(t *testing.T) {
	o := fixture(t)
	for i := 2; i <= 10; i++ {
		o.peers[fmt.Sprint("p", i)] = &peerView{addr: netip.MustParseAddr(fmt.Sprintf("100.64.0.%d", i+10))}
	}
	acquire := func(id, trigger, want string) *operation {
		t.Helper()
		st := l4
		if id == "" {
			st = standalone
		}
		op, b, c := o.begin(t.Context(), 1, id, trigger, "", st)
		if c != want || c == "budget_exhausted" && b.RetryAfterMS == 0 {
			t.Fatal(id, trigger, c, b)
		}
		return op
	}
	bg := acquire("p1", "background", "")
	acquire("p2", "background", "budget_exhausted")
	ex := acquire("p2", "explicit", "")
	if len(o.running) != 2 {
		t.Fatal("reserved slot")
	}
	go func() { <-bg.ctx.Done(); bg.finish() }()
	second := acquire("p1", "explicit", "")
	if len(o.running) != 2 || bg.ctx.Err() == nil {
		t.Fatal("did not yield")
	}
	acquire("p3", "explicit", "budget_exhausted")
	second.finish()
	ex.finish()
	acquire("p1", "explicit", "budget_exhausted")
	acquire("p1", "background", "budget_exhausted")
	for i := 2; i <= 6; i++ {
		acquire(fmt.Sprint("p", i), "background", "").finish()
	}
	acquire("p7", "background", "budget_exhausted")
	acquire("p7", "explicit", "").finish()
	acquire("", "explicit", "").finish()
	acquire("", "explicit", "budget_exhausted")
	o = fixture(t)
	acquire("", "background", "").finish()
	acquire("", "background", "budget_exhausted")
	acquire("", "explicit", "").finish()
}

func TestAuthorizationAndImmediateCancellation(t *testing.T) {
	o := fixture(t)
	body := []byte(`{"peer_ref":"p1","port":80,"trigger":"explicit"}`)
	p := policy()
	p.Outbound.Mode = "allowlist"
	o.SetPolicy(1, p)
	if _, c := o.ProbeTCP(t.Context(), 1, nil, body); c != "peer_denied" {
		t.Fatal(c)
	}
	p.Outbound.Peers = []string{"p1"}
	p.Diagnostics.Background = false
	o.SetPolicy(1, p)
	if _, c := o.ProbeTCP(t.Context(), 2, nil, body); c != "generation_mismatch" {
		t.Fatal(c)
	}
	if _, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","trigger":"background"}`)); c != "capability_disabled" {
		t.Fatal(c)
	}
	p.Diagnostics.Deadline.End = 1
	o.SetPolicy(1, p)
	if _, c := o.ProbeTCP(t.Context(), 1, nil, body); c != "window_closed" {
		t.Fatal(c)
	}
	for _, revoke := range []bool{true, false} {
		o := fixture(t)
		started := make(chan struct{})
		o.dialer = dialFunc(func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		done := make(chan string, 1)
		go func() { _, c := o.ProbeTCP(t.Context(), 1, nil, body); done <- c }()
		<-started
		if revoke {
			o.Revoke(2)
		} else {
			p := policy()
			p.Diagnostics.Explicit = false
			o.SetPolicy(1, p)
		}
		select {
		case c := <-done:
			if c == "" {
				t.Fatal("admitted after cancellation")
			}
		case <-time.After(time.Second):
			t.Fatal("revocation delayed")
		}
	}
}

func TestQuotaWindowsAndCancelledRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := fixture(t)
		for _, tc := range []struct {
			trigger, peer string
			window        time.Duration
			stage         stage
		}{
			{"explicit", "p1", 30 * time.Second, l4}, {"background", "p1", 120 * time.Second, l4},
			{"explicit", "", time.Minute, standalone}, {"background", "", 5 * time.Minute, standalone},
		} {
			try := func(want string) {
				t.Helper()
				o.lastStatus = time.Now()
				op, b, c := o.begin(t.Context(), 1, tc.peer, tc.trigger, "", tc.stage)
				if c != want {
					t.Fatal(tc, want, c)
				}
				if op != nil {
					op.finish()
				} else if b.RetryAfterMS != 1 {
					t.Fatal(b)
				}
			}
			try("")
			time.Sleep(tc.window - time.Millisecond)
			try("budget_exhausted")
			time.Sleep(time.Millisecond)
			try("")
		}
		o = fixture(t)
		op, _, c := o.begin(t.Context(), 1, "p1", "explicit", runID, l4)
		if c != "" {
			t.Fatal(c)
		}
		op.finish()
		o.peers["p2"] = &peerView{addr: netip.MustParseAddr("100.64.0.8")}
		if _, _, c := o.begin(t.Context(), 1, "p2", "explicit", runID, l5); c != "budget_exhausted" {
			t.Fatal("run peer mismatch", c)
		}
		o.CancelRun(1, runID)
		if _, _, c := o.begin(t.Context(), 1, "p1", "explicit", runID, l5); c != "budget_exhausted" {
			t.Fatal("cancelled", c)
		}
		time.Sleep(31 * time.Second)
		o.lastStatus = time.Now()
		if _, _, c := o.begin(t.Context(), 1, "p1", "explicit", runID, l5); c != "budget_exhausted" {
			t.Fatal("expired", c)
		}
	})
}

func TestScheduleDeadlineStopsSamples(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := fixture(t)
		p := policy()
		p.Diagnostics.Deadline.End = uint64(time.Now().Add(400 * time.Millisecond).UnixMilli())
		o.SetPolicy(1, p)
		calls := 0
		o.ping = func(ctx context.Context, _ netip.Addr, _ tailcfg.PingType) (*ipnstate.PingResult, error) {
			calls++
			if calls == 2 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &ipnstate.PingResult{}, nil
		}
		start := time.Now()
		if _, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","trigger":"explicit"}`)); c == "" || calls != 2 || time.Since(start) != 400*time.Millisecond {
			t.Fatal(c, calls, time.Since(start))
		}
	})
}

func TestResolveAuthorizedTailscaleIPLiterals(t *testing.T) {
	dualStackStatus := func() *ipnstate.Status {
		return &ipnstate.Status{
			BackendState:   "Running",
			CurrentTailnet: &ipnstate.TailnetStatus{StableID: "tail", MagicDNSSuffix: "test.ts.net"},
			Self: &ipnstate.PeerStatus{
				ID:           "self",
				InNetworkMap: true,
				Online:       true,
				Relay:        "fra",
				DNSName:      "self.test.ts.net.",
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
				KeyExpiry:    ptr(time.Now().Add(time.Hour)),
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				{}: {
					ID:            "p1",
					NodeID:        1,
					InNetworkMap:  true,
					Active:        true,
					Relay:         "fra",
					DNSName:       "db.test.ts.net.",
					TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:115c:a1e0::7")},
					LastHandshake: time.Now(),
				},
				key.NewNode().Public(): {
					ID:            "p2",
					NodeID:        2,
					InNetworkMap:  true,
					Active:        true,
					Relay:         "fra",
					DNSName:       "web.test.ts.net.",
					TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.8"), netip.MustParseAddr("fd7a:115c:a1e0::8")},
					LastHandshake: time.Now(),
				},
			},
		}
	}

	newDualObserver := func(t *testing.T) *Observer {
		t.Helper()
		o := New(ipc.NewID(), nil, nil)
		p := policy()
		p.Outbound.Mode = "allowlist"
		p.Outbound.Peers = []string{"p1"}
		o.SetPolicy(1, p)
		if !o.apply(dualStackStatus(), ipn.Notify{Health: &health.State{}}, nil, "tail", "test.ts.net", time.Now()) {
			t.Fatal("apply dual-stack status")
		}
		return o
	}

	// Authorized IPv4, IPv4-mapped IPv6, and IPv6 literals resolve to p1 for both /v2/ping and /v2/probe/tcp.
	for _, tc := range []struct {
		ref      string
		wantPing string
		wantTCP  string
	}{
		{"100.64.0.7", "100.64.0.7", "100.64.0.7:443"},
		{"::ffff:100.64.0.7", "100.64.0.7", "100.64.0.7:443"},
		{"fd7a:115c:a1e0::7", "fd7a:115c:a1e0::7", "[fd7a:115c:a1e0::7]:443"},
	} {
		t.Run("authorized/"+tc.ref, func(t *testing.T) {
			o := newDualObserver(t)
			var pinged netip.Addr
			o.ping = func(_ context.Context, ip netip.Addr, _ tailcfg.PingType) (*ipnstate.PingResult, error) {
				pinged = ip
				return &ipnstate.PingResult{Endpoint: "192.0.2.2:9", LatencySeconds: 0.005}, nil
			}
			var dialed netip.AddrPort
			o.dialer = dialFunc(func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
				dialed = dst
				return nil, syscall.ECONNREFUSED
			})

			if _, code := o.Ping(t.Context(), 1, nil, []byte(fmt.Sprintf(`{"peer_ref":%q,"samples":1,"trigger":"explicit","diagnostic_run_id":%q}`, tc.ref, runID))); code != "" {
				t.Fatalf("Ping(%s) failed: %q", tc.ref, code)
			}
			if pinged.String() != tc.wantPing {
				t.Fatalf("Ping(%s) probed %q, want %q", tc.ref, pinged, tc.wantPing)
			}

			got, code := o.ProbeTCP(t.Context(), 1, nil, []byte(fmt.Sprintf(`{"peer_ref":%q,"port":443,"trigger":"explicit","diagnostic_run_id":%q}`, tc.ref, runID)))
			if code != "" {
				t.Fatalf("ProbeTCP(%s) failed: %q", tc.ref, code)
			}
			resp := got.(ProbeTCPResponse)
			if resp.Outcome != "refused" || dialed.String() != tc.wantTCP || resp.TargetAddr == nil || *resp.TargetAddr != tc.wantTCP {
				t.Fatalf("ProbeTCP(%s) got resp=%+v dialed=%q want=%q", tc.ref, resp, dialed, tc.wantTCP)
			}
		})
	}

	// Unauthorized allowlist peer, self IPs, unknown Tailscale IPs, LAN/public/loopback/service/zoned IPs fail closed with peer_denied.
	deniedRefs := []string{
		"100.64.0.8",          // allowlist-excluded peer IPv4
		"fd7a:115c:a1e0::8",   // allowlist-excluded peer IPv6
		"100.64.0.1",          // self IPv4
		"fd7a:115c:a1e0::1",   // self IPv6
		"100.64.99.99",        // unknown Tailscale IPv4
		"fd7a:115c:a1e0::99",  // unknown Tailscale IPv6
		"192.168.1.1",         // LAN IPv4
		"8.8.8.8",             // public IPv4
		"2001:db8::1",         // public IPv6
		"127.0.0.1",           // loopback IPv4
		"::1",                 // loopback IPv6
		"100.100.100.100",     // MagicDNS service IP
		"fd7a:115c:a1e0::7%1", // zoned IPv6
	}
	o := newDualObserver(t)
	o.ping = func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
		t.Fatal("ping must not execute for denied IP")
		return nil, nil
	}
	o.dialer = dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) {
		t.Fatal("dialer must not execute for denied IP")
		return nil, nil
	})
	for _, ref := range deniedRefs {
		if _, code := o.Ping(t.Context(), 1, nil, []byte(fmt.Sprintf(`{"peer_ref":%q,"samples":1,"trigger":"explicit"}`, ref))); code != "peer_denied" {
			t.Errorf("Ping(%q) got %q, want peer_denied", ref, code)
		}
		if _, code := o.ProbeTCP(t.Context(), 1, nil, []byte(fmt.Sprintf(`{"peer_ref":%q,"port":443,"trigger":"explicit"}`, ref))); code != "peer_denied" {
			t.Errorf("ProbeTCP(%q) got %q, want peer_denied", ref, code)
		}
	}

	// Ambiguous IP owned by two peer entries must fail closed with peer_denied.
	oAmb := newDualObserver(t)
	oAmb.peers["p2"].verifiedIPs = append(oAmb.peers["p2"].verifiedIPs, netip.MustParseAddr("100.64.0.7"))
	if _, code := oAmb.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"100.64.0.7","samples":1,"trigger":"explicit"}`)); code != "peer_denied" {
		t.Fatalf("ambiguous IP Ping got %q, want peer_denied", code)
	}
}

func TestL6RevocationExpiryAndSingleUseL5(t *testing.T) {
	// 1. Revocation and diagnostic revocation cancel every active concurrent L6 tunnel immediately.
	for _, mode := range []string{"revoke_gen", "revoke_diag"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := fixture(t)
				o.ping = func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
					return &ipnstate.PingResult{}, nil
				}
				if _, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","samples":1,"trigger":"explicit","diagnostic_run_id":"`+runID+`"}`)); c != "" {
					t.Fatal(c)
				}
				// Cancelling a single individual L6 dial's caller ctx (simulating a timed-out
				// dial attempt before retry) must NOT cancel sibling/retried L6 tunnels.
				dial1Ctx, cancelDial1 := context.WithCancel(t.Context())
				ctx1, finish1, _, c := o.AcquireTunnel(dial1Ctx, 1, "p1", runID)
				if c != "" {
					t.Fatal(c)
				}
				ctx2, finish2, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
				if c != "" {
					t.Fatal(c)
				}
				cancelDial1()
				finish1()
				if ctx1.Err() == nil || ctx2.Err() != nil {
					t.Fatal("individual L6 dial cancellation affected sibling L6 tunnel")
				}
				// Retry dial #3 after dial #1 cancelled must succeed.
				ctx3, finish3, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
				if c != "" {
					t.Fatal("retry L6 after dial1 cancel failed:", c)
				}
				if mode == "revoke_gen" {
					o.Revoke(2)
				} else {
					o.RevokeDiagnostics(1)
				}
				if ctx2.Err() == nil || ctx3.Err() == nil {
					t.Fatalf("%s did not immediately cancel all active L6 tunnels", mode)
				}
				finish2()
				finish3()
				if _, _, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID); c == "" {
					t.Fatalf("%s admitted L6 after revocation", mode)
				}
			})
		})
	}

	// 2. Schedule window closure and run expiry cancel active L6 tunnels and reject new ones.
	t.Run("window_and_run_expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := fixture(t)
			p := policy()
			p.Diagnostics.Deadline.End = uint64(time.Now().Add(5 * time.Second).UnixMilli())
			o.SetPolicy(1, p)
			o.ping = func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
				return &ipnstate.PingResult{}, nil
			}
			if _, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","samples":1,"trigger":"explicit","diagnostic_run_id":"`+runID+`"}`)); c != "" {
				t.Fatal(c)
			}
			ctxA, finishA, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
			if c != "" {
				t.Fatal(c)
			}
			ctxB, finishB, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
			if c != "" {
				t.Fatal(c)
			}
			time.Sleep(5 * time.Second)
			synctest.Wait()
			o.lastStatus = time.Now()
			if ctxA.Err() == nil || ctxB.Err() == nil {
				t.Fatal("schedule deadline expiry did not cancel active L6 tunnels")
			}
			finishA()
			finishB()
			if _, _, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID); c != "window_closed" {
				t.Fatalf("L6 outside schedule window got %q, want window_closed", c)
			}
		})
	})

	// 3. Per-run 30s reservation expiry cancels active L6 tunnels and rejects new ones with budget_exhausted.
	t.Run("run_expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := fixture(t)
			o.ping = func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
				return &ipnstate.PingResult{}, nil
			}
			if _, c := o.Ping(t.Context(), 1, nil, []byte(`{"peer_ref":"p1","samples":1,"trigger":"explicit","diagnostic_run_id":"`+runID+`"}`)); c != "" {
				t.Fatal(c)
			}
			ctxA, finishA, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
			if c != "" {
				t.Fatal(c)
			}
			ctxB, finishB, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID)
			if c != "" {
				t.Fatal(c)
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
			o.lastStatus = time.Now()
			if ctxA.Err() == nil || ctxB.Err() == nil {
				t.Fatal("run expiry did not cancel active L6 tunnels")
			}
			finishA()
			finishB()
			if _, _, _, c := o.AcquireTunnel(t.Context(), 1, "p1", runID); c != "budget_exhausted" {
				t.Fatalf("L6 after run expiry got %q, want budget_exhausted", c)
			}
		})
	})
}
