package observe

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsconst"
	"tailscale.com/types/key"
)

func TestSixPathsAndFreshness(t *testing.T) {
	now := time.Now()
	active := ipnstate.PeerStatus{InNetworkMap: true, Active: true, Relay: "fra"}
	for _, tc := range []struct {
		addr, relay       string
		business, overlap bool
		want              string
	}{
		{"", "", false, false, "unknown"}, {"", "", true, false, "unknown"}, {"", "", true, true, "derp_likely"},
		{"192.0.2.1:9", "", true, false, "direct"}, {"[2001:db8::1]:42", "", false, false, "direct"},
		{"invalid", "", false, false, "unknown"}, {"", "relay", false, false, "peer_relay"}, {"192.0.2.1:9", "relay", true, true, "unknown"},
	} {
		p := active
		p.CurAddr, p.PeerRelay = tc.addr, tc.relay
		if got := passivePath(&p, now, now, tc.business, tc.overlap); got != tc.want {
			t.Errorf("%+v got %s", tc, got)
		}
		if passivePath(&p, now.Add(-15*time.Second-time.Nanosecond), now, true, true) != "unknown" {
			t.Error("stale path")
		}
	}
	active.Active = false
	if passivePath(&active, now, now, false, false) != "idle" {
		t.Fatal("missing idle")
	}
	active.LastHandshake = now
	if passivePath(&active, now, now, false, false) != "unknown" {
		t.Fatal("handshake is not idle")
	}
	for _, tc := range []struct {
		r    ipnstate.PingResult
		want string
	}{
		{ipnstate.PingResult{DERPRegionID: 3}, "derp"}, {ipnstate.PingResult{Endpoint: "192.0.2.1:4"}, "direct"},
		{ipnstate.PingResult{PeerRelay: "relay"}, "peer_relay"}, {ipnstate.PingResult{DERPRegionID: 2, PeerRelay: "relay"}, "unknown"},
		{ipnstate.PingResult{DERPRegionID: 4, Err: "failed"}, "unknown"}, {ipnstate.PingResult{}, "unknown"},
	} {
		got, reg := disco(&tc.r)
		if got != tc.want || (got == "derp") != (reg != nil) {
			t.Errorf("%v: %s %v", tc, got, reg)
		}
	}
}

func nodeStatus() *ipnstate.Status {
	return &ipnstate.Status{BackendState: "Running", CurrentTailnet: &ipnstate.TailnetStatus{StableID: "tail", MagicDNSSuffix: "test.ts.net"},
		Self: &ipnstate.PeerStatus{ID: "self", InNetworkMap: true, Online: true, Relay: "fra", KeyExpiry: ptr(time.Now().Add(time.Hour))},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{{}: {ID: "p1", NodeID: 1, InNetworkMap: true, Active: true, Relay: "fra", DNSName: "db.test.ts.net.", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.7")}, LastHandshake: time.Now()}}}
}

func TestIPNHealthGenerationAndPassive(t *testing.T) {
	if BaseWatchMask != 0x4D082 || ActiveWatchMask != 0x4D083 {
		t.Fatal(BaseWatchMask, ActiveWatchMask)
	}
	o := New(ipc.NewID(), nil, nil)
	st := nodeStatus()
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{3: {RegionCode: "fra"}}}
	apply := func(n ipn.Notify) {
		t.Helper()
		if !o.apply(st, n, dm, "tail", "test.ts.net", time.Now()) {
			t.Fatal("apply")
		}
	}
	apply(ipn.Notify{})
	if o.ProjectStatus(ipc.Status{}).Connected != nil {
		t.Fatal("Running alone")
	}
	o.SetActive(true)
	if o.mask() != BaseWatchMask {
		t.Fatal("passive is disabled")
	}
	o.SetPolicy(1, policy())
	if o.mask() != ActiveWatchMask {
		t.Fatal("missing engine updates")
	}
	apply(ipn.Notify{Health: &health.State{}})
	s := o.ProjectStatus(ipc.Status{})
	if s.Connected == nil || !*s.Connected || s.HomeDERP == nil || *s.HomeDERP != 3 || s.KeyExpiry == nil || s.Control.Observed == nil || o.peers["p1"].LastHandshakeUnixMS == nil {
		t.Fatalf("%+v", s)
	}
	st.Self.Online = false
	apply(ipn.Notify{Health: &health.State{Warnings: map[health.WarnableCode]health.UnhealthyState{tsconst.HealthWarnableNotInMapPoll: {}}}})
	if c := o.ProjectStatus(ipc.Status{}).Connected; c == nil || *c {
		t.Fatal("missing control failure")
	}
	o.home(5)
	if *o.ProjectStatus(ipc.Status{}).HomeDERP != 5 {
		t.Fatal("home change")
	}
	gen := o.Generation()
	st.Peer[key.NodePublic{}].CurAddr = "192.0.2.1:9"
	apply(ipn.Notify{})
	dm = &tailcfg.DERPMap{}
	apply(ipn.Notify{})
	o.ResetPath()
	if o.Generation() != gen+3 {
		t.Fatal(o.Generation())
	}
	o.gap()
	if o.ready || o.ProjectStatus(ipc.Status{}).Connected != nil {
		t.Fatal("gap")
	}
	apply(ipn.Notify{Health: &health.State{}})
	delete(st.Peer, key.NodePublic{})
	apply(ipn.Notify{PeersRemoved: []tailcfg.NodeID{1}})
	if len(o.peers) != 0 {
		t.Fatal("peer retained")
	}
	if h, _ := o.History("p1"); len(h) == 0 {
		t.Fatal("history absent")
	}
	p := policy()
	p.Diagnostics.Passive = false
	o.SetPolicy(2, p)
	before, _ := o.History("p1")
	st = nodeStatus()
	apply(ipn.Notify{Health: &health.State{}})
	after, _ := o.History("p1")
	if len(before) != len(after) || o.peers["p1"].Path != "unknown" || o.status.Connected == nil {
		t.Fatal("passive disabled health or sampled path")
	}
}

func TestTimelineRetention(t *testing.T) {
	o := New(ipc.NewID(), nil, nil)
	o.passive = true
	now := time.Now()
	for i := range 130 {
		o.emitLocked(now, "one", map[string]int{"n": i})
	}
	if h, w := o.History("one"); len(h) != 128 || w != 2 {
		t.Fatal(len(h), w)
	}
	for i := range 128 {
		o.emitLocked(now, fmt.Sprint(i), struct{}{})
	}
	if h, _ := o.History("one"); len(h) != 0 || len(o.history) != 128 {
		t.Fatal("LRU")
	}
	o.trim(now.Add(24 * time.Hour))
	if len(o.history) != 0 {
		t.Fatal("expired entries")
	}
}

type wireFrame struct {
	Type      string                     `json:"type"`
	Seq       *uint64                    `json:"seq"`
	Watermark *uint64                    `json:"watermark_seq"`
	Instance  string                     `json:"instance_id"`
	Data      map[string]json.RawMessage `json:"data"`
	Chunk     *int                       `json:"chunk_index"`
}

func parseLine(t *testing.T, line []byte) wireFrame {
	t.Helper()
	var f wireFrame
	if len(line) == 0 || len(line) > 64<<10 || line[len(line)-1] != '\n' || json.Unmarshal(line, &f) != nil || f.Instance == "" || f.Chunk != nil || (f.Type == "event") != (f.Seq != nil) || (f.Watermark == nil) != (f.Seq != nil) {
		t.Fatalf("bad frame length %d: %.240s", len(line), line)
	}
	return f
}

func TestWatchSnapshotAndEvents(t *testing.T) {
	o := New(ipc.NewID(), nil, nil)
	o.SetStatus(ipc.Status{State: strings.Repeat("x", 100000), Counts: map[string]uint64{strings.Repeat("y", 100000): 4}})
	s, _ := o.snapshotLocked(nil, time.Now())
	lines := s.lines()
	if len(lines) != 2 || string(parseLine(t, lines[0]).Data["chunk_count"]) != "0" || parseLine(t, lines[1]).Type != "snapshot_end" {
		t.Fatal("zero peers")
	}
	for i := range 1000 {
		id := fmt.Sprint(i)
		o.peers[id] = &peerView{PeerSnapshot: PeerSnapshot{PeerStableID: id, Alias: strings.Repeat("&", 60), ObservationGeneration: 1, Path: "unknown", LastHandshakeUnixMS: ptr(uint64(100)), Observation: evidence("status", "high", time.Now())}}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream, code := o.Watch(ctx, 0, nil)
	if code != "" {
		t.Fatal(code)
	}
	// These arrive between subscription and the first snapshot write.
	o.home(4)
	o.Gate(GateUpdate{State: "expired"})
	o.Relay(RelayUpdate{RelayState: "running"})
	o.directoryLocked(time.Now(), "0", &o.peers["0"].PeerSnapshot)
	o.directoryLocked(time.Now(), "0", nil)
	o.pathLocked(o.peers["1"], time.Now(), "status", "direct", nil, nil, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan struct{})
	go func() { defer close(done); stream(a) }()
	b.SetReadDeadline(time.Now().Add(8 * time.Second))
	reader := bufio.NewReader(b)
	next := func() wireFrame {
		t.Helper()
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		return parseLine(t, line)
	}
	begin := next()
	if begin.Type != "snapshot_begin" || *begin.Watermark != 0 || string(begin.Data["peer_total"]) != "1000" {
		t.Fatal(begin.Type)
	}
	var status map[string]any
	if json.Unmarshal(begin.Data["status"], &status) != nil {
		t.Fatal("status")
	}
	for _, k := range []string{"observation_generation", "control_connected", "control_observation", "home_derp", "key_expiry_at_unix_ms"} {
		if _, ok := status[k]; !ok {
			t.Fatal(k)
		}
	}
	var count, total int
	if json.Unmarshal(begin.Data["chunk_count"], &count) != nil || count < 2 {
		t.Fatal(count)
	}
	for i := range count {
		f := next()
		var peers []PeerSnapshot
		if f.Type != "snapshot_peers" || *f.Watermark != 0 || string(f.Data["chunk_index"]) != fmt.Sprint(i) || json.Unmarshal(f.Data["peers"], &peers) != nil || len(peers) == 0 || peers[0].LastHandshakeUnixMS == nil || peers[0].ObservationGeneration != 1 {
			t.Fatal(f.Type, i)
		}
		total += len(peers)
	}
	if end := next(); end.Type != "snapshot_end" || *end.Watermark != 0 || total != 1000 {
		t.Fatal(total)
	}
	for i, kind := range []string{"control_update", "gate_update", "relay_update", "peer_directory_update", "peer_directory_update", "path_transition"} {
		f := next()
		if *f.Seq != uint64(i+1) || string(f.Data["kind"]) != fmt.Sprintf("%q", kind) {
			t.Fatal(kind, f)
		}
		switch i {
		case 1:
			if string(f.Data["state"]) != "\"expired\"" {
				t.Fatal("gate")
			}
		case 2:
			if string(f.Data["active_count"]) != "null" {
				t.Fatal("relay")
			}
		case 3:
			if string(f.Data["action"]) != "\"upsert\"" || string(f.Data["peer"]) == "null" {
				t.Fatal("upsert")
			}
		case 4:
			if string(f.Data["action"]) != "\"remove\"" || string(f.Data["peer"]) != "null" {
				t.Fatal("remove")
			}
		case 5:
			if string(f.Data["previous_path"]) != "\"unknown\"" || string(f.Data["last_handshake_unix_ms"]) != "100" {
				t.Fatal("transition")
			}
		}
	}
	cancel()
	<-done
}

func TestWatchGapResumeAndQueue(t *testing.T) {
	o := New(ipc.NewID(), nil, nil)
	for range eventLimit + 1 {
		o.Gate(GateUpdate{State: "closed"})
	}
	check := func(cursor string, instance string) [][]byte {
		s, c := o.snapshotLocked(url.Values{"after_seq": {cursor}, "watch_instance_id": {instance}}, time.Now())
		if c != "" {
			t.Fatal(c)
		}
		return s.lines()
	}
	gap := check("0", o.instance)
	if len(gap) != 3 || parseLine(t, gap[0]).Type != "gap" || parseLine(t, gap[1]).Type != "snapshot_begin" {
		t.Fatal("gap")
	}
	other := ipc.NewID()
	if f := parseLine(t, check("999999999", other)[0]); string(f.Data["previous_instance_id"]) != fmt.Sprintf("%q", other) || f.Data["missing_from"] != nil {
		t.Fatal("instance gap")
	}
	replay := check("1", o.instance)
	if len(replay) != 4096 || *parseLine(t, replay[0]).Seq != 2 || *parseLine(t, replay[4095]).Seq != 4097 {
		t.Fatal("replay")
	}
	if f := parseLine(t, check("4097", o.instance)[0]); f.Type != "heartbeat" || *f.Watermark != 4097 {
		t.Fatal(f)
	}
	for range 16 {
		if _, c := o.Watch(t.Context(), 0, nil); c != "" {
			t.Fatal(c)
		}
	}
	if _, c := o.Watch(t.Context(), 0, nil); c != "budget_exhausted" {
		t.Fatal(c)
	}
	for range 128 {
		o.Gate(GateUpdate{State: "open"})
	}
	if len(o.readers) != 16 {
		t.Fatal("premature overflow")
	}
	o.Gate(GateUpdate{State: "closed"})
	if len(o.readers) != 0 {
		t.Fatal("slow readers retained")
	}
}

func TestWatchSlowWriterCutoff(t *testing.T) {
	o := New(ipc.NewID(), nil, nil)
	stream, code := o.Watch(t.Context(), 0, nil)
	if code != "" {
		t.Fatal(code)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	start := time.Now()
	done := make(chan struct{})
	go func() { stream(a); close(done) }()
	select {
	case <-done:
		if d := time.Since(start); d < 1900*time.Millisecond || d > 3*time.Second {
			t.Fatal(d)
		}
	case <-time.After(3200 * time.Millisecond):
		t.Fatal("unbounded write")
	}
}

type localTransport func(*http.Request) (*http.Response, error)

func (f localTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Exercise local.Client's real watch decoder and exact option encoding without
// starting a node or connecting to the network.
func TestWatchIPNBusWithdrawal(t *testing.T) {
	o := fixture(t)
	op, _, c := o.begin(t.Context(), 1, "p1", "explicit", "", l4)
	if c != "" {
		t.Fatal(c)
	}
	defer op.finish()
	st := nodeStatus()
	initial, err := json.Marshal(ipn.Notify{InitialStatus: st, Health: &health.State{}})
	if err != nil {
		t.Fatal(err)
	}
	removed, err := json.Marshal(ipn.Notify{PeersRemoved: []tailcfg.NodeID{1}})
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	lc := &local.Client{OmitAuth: true, Transport: localTransport(func(r *http.Request) (*http.Response, error) {
		var data string
		switch r.URL.Path {
		case "/localapi/v0/watch-ipn-bus":
			seen = true
			if r.URL.Query().Get("mask") != fmt.Sprint(uint64(BaseWatchMask)) {
				t.Fatal(r.URL)
			}
			data = string(initial) + "\n" + string(removed) + "\n"
		case "/localapi/v0/status":
			if op.ctx.Err() == nil {
				t.Fatal("withdrawal waited for local IO")
			}
			st.Peer = map[key.NodePublic]*ipnstate.PeerStatus{}
			b, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			data = string(b)
		case "/localapi/v0/derpmap":
			data = "{}"
		default:
			t.Fatal(r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	if o.subscribe(t.Context(), lc, "tail", "test.ts.net", BaseWatchMask) || !seen || len(o.peers) != 0 || op.ctx.Err() == nil {
		t.Fatal("missing delta or EOF")
	}
}

func TestBusinessBaselineAndGenerationReset(t *testing.T) {
	o := fixture(t)
	v := o.peers["p1"]
	at := time.Now()
	for i := range 5 {
		o.pathLocked(v, at, "business", "direct", nil, ptr(float64(i+1)), nil)
	}
	o.pathLocked(v, at, "business", "peer_relay", nil, ptr(8.), nil)
	o.pathLocked(v, at, "business", "direct", nil, ptr(12.), nil)
	h, _ := o.History("p1")
	f := parseLine(t, h[len(h)-1])
	if string(f.Data["baseline_rtt_ms"]) != "3" || string(f.Data["delta_rtt_ms"]) != "9" || string(f.Data["previous_path"]) != "\"peer_relay\"" {
		t.Fatal(string(h[len(h)-1]))
	}
	if v.snapshot(at.Add(16*time.Second), o.generation).Path != "unknown" {
		t.Fatal("stale")
	}
	o.ResetPath()
	o.pathLocked(v, time.Now(), "business", "direct", nil, ptr(10.), nil)
	if v.BaselineRTTMS != nil {
		t.Fatal("cross-generation baseline")
	}
}
