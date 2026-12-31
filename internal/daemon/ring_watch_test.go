package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
	"os"
	"path/filepath"
)

// diagTestPlugin extends apiTestPlugin with Watch, Ping, ProbeTCP, and Netcheck
// hooks so public /v2/ring/{watch,peers,history,logs,ping,netcheck,diagnose}
// and diagnostic permission / background probe tests run deterministically on
// both Linux and Darwin.
type diagTestPlugin struct {
	*apiTestPlugin
	watchFrames             chan wire.WatchFrame
	watchStarted            chan struct{}
	watchStartOnce          sync.Once
	pingCalls               atomic.Int64
	probeTCPCalls           atomic.Int64
	standaloneNetcheckCalls atomic.Int64
	lastPingTrigger         atomic.Value
	pingDelay               time.Duration
	pingFunc                func(ctx context.Context, gen uint64, req wire.PingRequest) (wire.PingResponse, error)
	probeTCPFunc            func(ctx context.Context, gen uint64, req wire.ProbeTCPRequest) (wire.ProbeTCPResponse, error)
	netcheckFunc            func(ctx context.Context, gen uint64, req wire.NetcheckRequest) (wire.NetcheckResponse, error)
}

func newDiagTestPlugin(instanceID string) *diagTestPlugin {
	return &diagTestPlugin{
		apiTestPlugin: newAPITestPlugin(instanceID),
		watchFrames:   make(chan wire.WatchFrame, 64),
		watchStarted:  make(chan struct{}),
	}
}

func (p *diagTestPlugin) Watch(ctx context.Context, gen uint64, cursor *wire.WatchCursor) (*wire.WatchStream, error) {
	pr, pw := io.Pipe()
	p.watchStartOnce.Do(func() { close(p.watchStarted) })
	go func() {
		defer pw.Close()
		writeFrame := func(f wire.WatchFrame) bool {
			raw, err := json.Marshal(f)
			if err != nil {
				return false
			}
			_, err = pw.Write(append(raw, '\n'))
			return err == nil
		}
		if cursor == nil || cursor.InstanceID != p.instanceID {
			nowMS := uint64(time.Now().UTC().UnixMilli())
			wm := uint64(0)
			st, _ := p.Status(ctx, gen, false)
			if !writeFrame(wire.WatchFrame{
				Type:             "snapshot_begin",
				WatermarkSeq:     &wm,
				InstanceID:       p.instanceID,
				AuthGeneration:   gen,
				ObservedAtUnixMS: nowMS,
				Data:             &wire.SnapshotBegin{Status: st, PeerTotal: 0, ChunkCount: 0},
			}) {
				return
			}
			if !writeFrame(wire.WatchFrame{
				Type:             "snapshot_end",
				WatermarkSeq:     &wm,
				InstanceID:       p.instanceID,
				AuthGeneration:   gen,
				ObservedAtUnixMS: nowMS,
				Data:             &wire.SnapshotEnd{PeerTotal: 0},
			}) {
				return
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-p.done:
				return
			case frame, ok := <-p.watchFrames:
				if !ok {
					return
				}
				if !writeFrame(frame) {
					return
				}
			}
		}
	}()
	return wire.NewWatchStream(p.instanceID, pr), nil
}

func (p *diagTestPlugin) Ping(ctx context.Context, gen uint64, req wire.PingRequest) (wire.PingResponse, error) {
	p.pingCalls.Add(1)
	p.lastPingTrigger.Store(req.Trigger)
	if p.pingDelay > 0 {
		select {
		case <-time.After(p.pingDelay):
		case <-ctx.Done():
			return wire.PingResponse{}, ctx.Err()
		}
	}
	if p.pingFunc != nil {
		return p.pingFunc(ctx, gen, req)
	}
	nowMS := uint64(time.Now().UTC().UnixMilli())
	rtt := 1.8
	stable := "direct"
	induced := false
	samples := make([]wire.PingSample, 0, max(uint64(1), req.Samples))
	n := req.Samples
	if n == 0 {
		n = 5
	}
	for i := uint64(1); i <= n; i++ {
		samples = append(samples, wire.PingSample{
			Index:                 i,
			Warmup:                i == 1 && req.Method == "disco",
			Result:                "ok",
			Path:                  "direct",
			RTTMS:                 &rtt,
			ObservedAtUnixMS:      nowMS,
			ObservationGeneration: gen + 10,
		})
	}
	return wire.PingResponse{
		ProbeID:               "probe-1",
		ObservationGeneration: gen + 10,
		Samples:               samples,
		StablePath:            &stable,
		ProbeInducedChange:    &induced,
	}, nil
}

func (p *diagTestPlugin) ProbeTCP(ctx context.Context, gen uint64, req wire.ProbeTCPRequest) (wire.ProbeTCPResponse, error) {
	p.probeTCPCalls.Add(1)
	if p.probeTCPFunc != nil {
		return p.probeTCPFunc(ctx, gen, req)
	}
	addr := fmt.Sprintf("100.64.0.2:%d", req.Port)
	rtt := 2.4
	return wire.ProbeTCPResponse{
		Outcome:    "connected",
		TargetAddr: &addr,
		RTTMS:      &rtt,
	}, nil
}

func (p *diagTestPlugin) Netcheck(ctx context.Context, gen uint64, req wire.NetcheckRequest) (wire.NetcheckResponse, error) {
	if req.Source == "standalone" {
		p.standaloneNetcheckCalls.Add(1)
	}
	if p.netcheckFunc != nil {
		return p.netcheckFunc(ctx, gen, req)
	}
	nowMS := uint64(time.Now().UTC().UnixMilli())
	zero := uint64(0)
	tTrue := true
	lat := 12.5
	name := "lab"
	return wire.NetcheckResponse{
		Source:                req.Source,
		ObservationGeneration: gen + 10,
		ObservedAtUnixMS:      &nowMS,
		AgeMS:                 &zero,
		Freshness:             "fresh",
		NAT: wire.NAT{
			UDP:        &tTrue,
			UDPSendOK:  &tTrue,
			IPv4:       &tTrue,
			IPv4SendOK: &tTrue,
		},
		DERPRegions: []wire.DERPRegion{{
			ID:        1,
			Name:      &name,
			LatencyMS: &lat,
			Metric:    "recent_min",
			Observation: wire.PrivateEvidence{
				Source: req.Source, ObservedAtUnixMS: &nowMS, AgeMS: &zero,
				Freshness: "fresh", Confidence: "high", Coverage: "complete",
			},
		}},
	}, nil
}

type ringDiagHarness struct {
	t       *testing.T
	s       *Server
	srv     *httptest.Server
	listen  string
	token   string
	mu      sync.Mutex
	plugins []*diagTestPlugin
}

func newRingDiagHarness(t *testing.T, ringYAML string, bgInterval time.Duration) *ringDiagHarness {
	t.Helper()
	s, _ := unitServer(t)
	s.opts.ringLab = true
	token, err := store.NewCoreSecret()
	us1Must(t, err)
	s.ringJournal = NewRingEventJournal(s)
	s.ensureRingDiagnostics()

	cfgRoot, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer cfgRoot.Close()
	if ringYAML != "" {
		us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(ringYAML), store.PrivateFileMode))
	}
	us1Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 21080, rule_mode: rules}]\n"), store.PrivateFileMode))

	st, err := store.InitializeRingState(s.state)
	us1Must(t, err)
	us1Must(t, st.BindTailnet(store.RingTailnetBinding{
		TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash: store.SHA256Hex([]byte("test-key")), StableID: "self", IdentityMode: "persistent",
	}))
	us1Must(t, st.Close())

	h := &ringDiagHarness{t: t, s: s, token: token}
	mgr, err := ring.NewManager(s.paths, s.state, ring.Options{
		SleepMonitor:            &apiSleepMonitor{supported: true},
		PortReservations:        s.ringPortReservations,
		OnGateExpiring:          s.onRingGateExpiring,
		OnWatchEvent:            s.onRingWatchEvent,
		OnBackgroundProbeTick:   s.runRingBackgroundProbe,
		BackgroundProbeInterval: bgInterval,
		LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
			p := newDiagTestPlugin(id)
			h.mu.Lock()
			h.plugins = append(h.plugins, p)
			h.mu.Unlock()
			return p, p.kill, p.done, nil
		},
	})
	us1Must(t, err)
	s.ring = mgr
	s.ring.ObserveHub().SetStatusProvider(func(now time.Time) ring.PublicStatus {
		return s.ringPublicStatus(context.Background(), now)
	})
	h.srv = httptest.NewServer(s.handler())
	h.listen = h.srv.Listener.Addr().String()
	s.discovery = store.DaemonDiscovery{Listen: h.listen, Token: token}
	t.Cleanup(func() {
		if s.shutdown.streamCancel != nil {
			s.shutdown.streamCancel()
		}
		h.srv.CloseClientConnections()
		h.srv.Close()
		_ = mgr.Shutdown(context.Background())
		s.ringEventWG.Wait()
	})
	return h
}

func (h *ringDiagHarness) latestPlugin() *diagTestPlugin {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.plugins) == 0 {
		return nil
	}
	return h.plugins[len(h.plugins)-1]
}

func (h *ringDiagHarness) callJSON(method, path string, body any) (int, map[string]any, *store.ErrorInfo) {
	h.t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		us1Must(h.t, err)
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(h.t.Context(), method, "http://"+h.listen+path, r)
	us1Must(h.t, err)
	req.Header.Set("Authorization", "Bearer "+h.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	us1Must(h.t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	us1Must(h.t, err)
	var env struct {
		SchemaVersion string           `json:"schema_version"`
		OK            bool             `json:"ok"`
		Data          map[string]any   `json:"data"`
		Error         *store.ErrorInfo `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil {
		h.t.Fatalf("%s %s invalid JSON (%d): %s", method, path, resp.StatusCode, raw)
	}
	return resp.StatusCode, env.Data, env.Error
}

func (h *ringDiagHarness) openWatch(ctx context.Context, query string) (*http.Response, *bufio.Scanner) {
	h.t.Helper()
	urlStr := "http://" + h.listen + "/v2/ring/watch"
	if query != "" {
		urlStr += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	us1Must(h.t, err)
	req.Header.Set("Authorization", "Bearer "+h.token)
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	us1Must(h.t, err)
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 8192), 128<<10)
	return resp, sc
}

type rawWatchFrame struct {
	Raw  []byte
	Type string
	Seq  *uint64
	Cur  *string
	Data map[string]any
}

func readWatchFrame(t *testing.T, sc *bufio.Scanner, timeout time.Duration) rawWatchFrame {
	t.Helper()
	type res struct {
		ok   bool
		line []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		ok := sc.Scan()
		var cp []byte
		if ok {
			cp = append([]byte(nil), sc.Bytes()...)
		}
		ch <- res{ok: ok, line: cp, err: sc.Err()}
	}()
	select {
	case r := <-ch:
		if !r.ok {
			t.Fatalf("watch stream closed prematurely (err=%v)", r.err)
		}
		if len(r.line)+1 > ring.PublicWatchMaxLine {
			t.Fatalf("watch frame exceeded 64 KiB cap: %d bytes", len(r.line)+1)
		}
		var doc struct {
			Type   string         `json:"type"`
			Seq    *uint64        `json:"seq"`
			Cursor *string        `json:"cursor"`
			Data   map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.line, &doc); err != nil {
			t.Fatalf("invalid watch frame JSON: %v\n%s", err, r.line)
		}
		return rawWatchFrame{Raw: r.line, Type: doc.Type, Seq: doc.Seq, Cur: doc.Cursor, Data: doc.Data}
	case <-time.After(timeout):
		t.Fatalf("timed out waiting %s for watch frame", timeout)
		return rawWatchFrame{}
	}
}

// TestRingWatchPublicFramingAndResume covers T048 end-to-end over authenticated
// HTTP /v2/ring/watch:
//   - Zero-peer snapshot: snapshot_begin(peer_total:0,chunk_count:0) -> snapshot_end (zero snapshot_peers).
//   - Multi-frame snapshot with >64KiB total peers: snapshot_begin(cursor:null),
//     snapshot_peers(cursor:null, chunk_index 0..N-1, each <=64KiB), snapshot_end(non-null cursor).
//   - Mid-snapshot disconnect forces clean restart from fresh snapshot on reconnect.
//   - Resume from since=<cursor> replays missed event frames without snapshot.
//   - Stale cursor emits gap(cursor:null) + fresh multi-frame snapshot.
//   - Live incremental relay_update, gate_update, path_transition, and daemon-emitted
//     redacted gate_expiring stream live without reconnect.
//   - Serial control lock is NOT held across streaming /v1/watch (concurrent Status/Ping succeed).
//   - Validation & admission errors (400 invalid cursor/filter mismatch, 401 unauthorized, 429 >16 readers).
func TestRingWatchPublicFramingAndResume(t *testing.T) {
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db, n-admin]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
inbound:
  presets: {}
`
	h := newRingDiagHarness(t, ringYAML, 0)

	// 1. Unauthorized watch request MUST return 401 JSON envelope before NDJSON.
	unauthReq, _ := http.NewRequest(http.MethodGet, "http://"+h.listen+"/v2/ring/watch", nil)
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	us1Must(t, err)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized watch status %d, want 401", unauthResp.StatusCode)
	}

	// 2. Zero-peer workspace: snapshot_begin(peer_total:0, chunk_count:0) -> snapshot_end (ZERO snapshot_peers!).
	ctx0, cancel0 := context.WithCancel(t.Context())
	resp0, sc0 := h.openWatch(ctx0, "")
	if resp0.StatusCode != http.StatusOK || !strings.Contains(resp0.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("watch headers: status=%d ct=%q", resp0.StatusCode, resp0.Header.Get("Content-Type"))
	}
	fBegin := readWatchFrame(t, sc0, 3*time.Second)
	if fBegin.Type != "snapshot_begin" || fBegin.Cur != nil || fBegin.Seq != nil {
		t.Fatalf("zero-peer snapshot_begin = %+v", fBegin)
	}
	if fBegin.Data["peer_total"] != float64(0) || fBegin.Data["chunk_count"] != float64(0) {
		t.Fatalf("zero-peer counts = %+v", fBegin.Data)
	}
	fEnd := readWatchFrame(t, sc0, 3*time.Second)
	if fEnd.Type != "snapshot_end" || fEnd.Cur == nil || *fEnd.Cur == "" {
		t.Fatalf("zero-peer expected immediate snapshot_end with resumable cursor, got %+v", fEnd)
	}
	zeroCursor := *fEnd.Cur
	cancel0()
	resp0.Body.Close()

	// 3. Bring Ring up so private /v1/watch runs in background and test that
	//    serialControlClient does NOT hold the control lock while /v1/watch is open!
	code, _, apiErr := h.callJSON(http.MethodPost, "/v2/ring/up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.s.ring.Snapshot().AuthGeneration,
		"mode":                     "bidirectional",
		"for":                      "1h",
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("ring up failed (%d): %+v", code, apiErr)
	}
	p := h.latestPlugin()
	select {
	case <-p.watchStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("private /v1/watch loop did not start on plugin launch")
	}
	// Concurrent control RPC while private /v1/watch is open MUST succeed immediately.
	code, _, apiErr = h.callJSON(http.MethodGet, "/v2/ring/status", nil)
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("status blocked by open /v1/watch (%d): %+v", code, apiErr)
	}

	// 4. Populate enough peers (>250 peers -> multiple <=64KiB snapshot_peers chunks!).
	now := time.Now().UTC()
	nowMS := uint64(now.UnixMilli())
	online := true
	const peerTotal = 260
	// Wait briefly for the initial empty private snapshot_end to be applied so our
	// subsequent peer directory updates don't race with the initial private snapshot.
	deadlineSnap := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineSnap) {
		if _, ok, _ := h.s.ring.ObserveHub().CachedStatus(); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < peerTotal; i++ {
		seq := uint64(i + 1)
		id := fmt.Sprintf("n-peer-%04d", i)
		alias := fmt.Sprintf("service-node-%04d.corp.internal", i)
		_ = h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
			Type:             "event",
			Seq:              &seq,
			InstanceID:       p.instanceID,
			AuthGeneration:   h.s.ring.Snapshot().AuthGeneration,
			ObservedAtUnixMS: nowMS,
			Data: &wire.PeerDirectoryUpdate{
				Kind:             "peer_directory_update",
				Action:           "upsert",
				PeerStableID:     id,
				DirectoryVersion: seq,
				Peer: &wire.PeerSnapshot{
					PeerStableID: id,
					Alias:        alias,
					Online:       &online,
					Path:         "direct",
					Observation:  wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
				},
			},
		})
	}

	// 5. Mid-snapshot disconnect: open watch, read snapshot_begin + first chunk ONLY,
	//    abort connection, then reconnect and verify a complete fresh multi-frame snapshot.
	ctxMid, cancelMid := context.WithCancel(t.Context())
	respMid, scMid := h.openWatch(ctxMid, "")
	midBegin := readWatchFrame(t, scMid, 3*time.Second)
	chunkCount := int(midBegin.Data["chunk_count"].(float64))
	if midBegin.Type != "snapshot_begin" || int(midBegin.Data["peer_total"].(float64)) != peerTotal || chunkCount < 2 {
		t.Fatalf("expected multi-chunk snapshot (>=2 chunks), got total=%v chunks=%d", midBegin.Data["peer_total"], chunkCount)
	}
	midChunk0 := readWatchFrame(t, scMid, 3*time.Second)
	if midChunk0.Type != "snapshot_peers" || midChunk0.Cur != nil || int(midChunk0.Data["chunk_index"].(float64)) != 0 {
		t.Fatalf("unexpected chunk 0: %+v", midChunk0)
	}
	// Disconnect mid-snapshot BEFORE snapshot_end!
	cancelMid()
	respMid.Body.Close()

	// Reconnect cleanly: MUST receive full snapshot_begin -> chunks 0..N-1 -> snapshot_end!
	ctxLive, cancelLive := context.WithCancel(t.Context())
	defer cancelLive()
	respLive, scLive := h.openWatch(ctxLive, "")
	defer respLive.Body.Close()
	liveBegin := readWatchFrame(t, scLive, 3*time.Second)
	if liveBegin.Type != "snapshot_begin" || liveBegin.Cur != nil {
		t.Fatalf("reconnect snapshot_begin = %+v", liveBegin)
	}
	seenPeers := 0
	for i := 0; i < chunkCount; i++ {
		ch := readWatchFrame(t, scLive, 3*time.Second)
		if ch.Type != "snapshot_peers" || ch.Cur != nil || ch.Seq != nil {
			t.Fatalf("chunk %d invalid envelope: %+v", i, ch)
		}
		if int(ch.Data["chunk_index"].(float64)) != i {
			t.Fatalf("chunk_index = %v, want %d", ch.Data["chunk_index"], i)
		}
		items := ch.Data["peers"].([]any)
		seenPeers += len(items)
	}
	if seenPeers != peerTotal {
		t.Fatalf("reconstructed %d peers across chunks, want %d", seenPeers, peerTotal)
	}
	liveEnd := readWatchFrame(t, scLive, 3*time.Second)
	if liveEnd.Type != "snapshot_end" || liveEnd.Cur == nil || *liveEnd.Cur == "" {
		t.Fatalf("snapshot_end missing resumable cursor: %+v", liveEnd)
	}
	resumeCursor := *liveEnd.Cur

	// 6. Stream live incremental frames WITHOUT reconnect over the REAL private /v1/watch pipe:
	//    (a) path_transition
	//    (b) relay_update
	//    (c) gate_update (terminal closed)
	//    (d) daemon-emitted redacted gate_expiring warning
	gen := h.s.ring.Snapshot().AuthGeneration
	seqA := uint64(1)
	prevPath := "direct"
	derpReg := uint16(1)
	p.watchFrames <- wire.WatchFrame{
		Type:             "event",
		Seq:              &seqA,
		InstanceID:       p.instanceID,
		AuthGeneration:   gen,
		ObservedAtUnixMS: uint64(time.Now().UTC().UnixMilli()),
		Data: &wire.PathTransition{
			Kind:                  "path_transition",
			PeerStableID:          "n-peer-0000",
			ObservationGeneration: 100,
			PreviousPath:          &prevPath,
			Path:                  "derp",
			Region:                &derpReg,
			Observation:           wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		},
	}
	seqB := uint64(2)
	activeCnt := uint64(2)
	p.watchFrames <- wire.WatchFrame{
		Type:             "event",
		Seq:              &seqB,
		InstanceID:       p.instanceID,
		AuthGeneration:   gen,
		ObservedAtUnixMS: uint64(time.Now().UTC().UnixMilli()),
		Data: &wire.RelayUpdate{
			Kind:                  "relay_update",
			ObservationGeneration: 100,
			RelayState:            "enabled",
			GrantEvidence:         wire.PrivateEvidence{Source: "local", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
			AllocatedCount:        2,
			BoundCount:            2,
			ActiveCount:           &activeCnt,
			Observation:           wire.PrivateEvidence{Source: "local", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		},
	}
	seqC := uint64(3)
	p.watchFrames <- wire.WatchFrame{
		Type:             "event",
		Seq:              &seqC,
		InstanceID:       p.instanceID,
		AuthGeneration:   gen,
		ObservedAtUnixMS: uint64(time.Now().UTC().UnixMilli()),
		Data: &wire.GateUpdate{
			Kind:            "gate_update",
			LeaseID:         "lease-watch-1",
			GateName:        "web",
			LeaseRevision:   2,
			State:           "closed",
			Target:          "127.0.0.1:8080",
			ListenPort:      18080,
			ExpiresAtUnixMS: nowMS + 60000,
			Counts:          wire.GateCounts{RejectedByCode: map[string]uint64{}},
			Observation:     wire.PrivateEvidence{Source: "local", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		},
	}

	gotKinds := map[string]bool{}
	for len(gotKinds) < 3 {
		ev := readWatchFrame(t, scLive, 3*time.Second)
		if ev.Type != "event" || ev.Cur == nil || ev.Seq == nil {
			t.Fatalf("expected live event frame with seq+cursor, got %+v", ev)
		}
		kind, _ := ev.Data["kind"].(string)
		gotKinds[kind] = true
		if kind == "gate_update" {
			gs, _ := ev.Data["gate_snapshot"].(map[string]any)
			if gs == nil || gs["state"] != "closed" {
				t.Fatalf("gate_update missing terminal state=closed: %+v", ev.Data)
			}
		}
	}
	for _, wantKind := range []string{"path_transition", "relay_update", "gate_update"} {
		if !gotKinds[wantKind] {
			t.Fatalf("missing live event kind %q (got %v)", wantKind, gotKinds)
		}
	}

	// Emit daemon-owned gate_expiring (MUST redact raw source peer IDs!).
	h.s.ring.ObserveHub().EmitGateExpiring(ring.RingInboundLease{
		Lease: wire.Lease{
			LeaseID:       "lease-exp-1",
			GateName:      "ssh-admin",
			LeaseRevision: 1,
			Target:        "127.0.0.1:2222",
			ListenPort:    12222,
			SourceFilters: [3]wire.SourceFilter{{
				Peers: []string{"n-secret-source-peer"},
				Tags:  []string{"tag:secret-ops"},
			}},
		},
		State:              "open",
		OpenedAt:           now.Add(-5 * time.Minute),
		RequestedExpiresAt: now.Add(2 * time.Minute),
		ExpiresAt:          now.Add(2 * time.Minute),
	}, now)
	evExp := readWatchFrame(t, scLive, 3*time.Second)
	if evExp.Type != "event" || evExp.Data["kind"] != "gate_expiring" {
		t.Fatalf("expected gate_expiring live event, got %+v", evExp)
	}
	if strings.Contains(string(evExp.Raw), "n-secret-source-peer") || strings.Contains(string(evExp.Raw), "tag:secret-ops") {
		t.Fatalf("gate_expiring leaked raw source peers/tags: %s", evExp.Raw)
	}
	cancelLive()
	respLive.Body.Close()

	// 7. Resume from resumeCursor MUST replay missed events WITHOUT re-sending snapshot!
	ctxRes, cancelRes := context.WithCancel(t.Context())
	defer cancelRes()
	respRes, scRes := h.openWatch(ctxRes, "since="+resumeCursor)
	defer respRes.Body.Close()
	replayed := map[string]bool{}
	for len(replayed) < 4 {
		ev := readWatchFrame(t, scRes, 3*time.Second)
		if ev.Type != "event" {
			t.Fatalf("resumed stream emitted %q instead of replayed event: %+v", ev.Type, ev)
		}
		kind, _ := ev.Data["kind"].(string)
		replayed[kind] = true
	}
	for _, wantKind := range []string{"path_transition", "relay_update", "gate_update", "gate_expiring"} {
		if !replayed[wantKind] {
			t.Fatalf("resume missed %q (got %v)", wantKind, replayed)
		}
	}
	cancelRes()
	respRes.Body.Close()

	// 8. Stale cursor (wrong instance_id) MUST emit gap(cursor:null) + fresh multi-frame snapshot!
	staleCursor := ring.EncodeWatchCursor(ring.PublicWatchCursor{InstanceID: "old-watch-instance", Seq: 1})
	ctxGap, cancelGap := context.WithCancel(t.Context())
	defer cancelGap()
	respGap, scGap := h.openWatch(ctxGap, "since="+staleCursor)
	defer respGap.Body.Close()
	fGap := readWatchFrame(t, scGap, 3*time.Second)
	if fGap.Type != "gap" || fGap.Cur != nil || fGap.Seq != nil {
		t.Fatalf("stale cursor expected gap frame with cursor=null, got %+v", fGap)
	}
	fAfterGap := readWatchFrame(t, scGap, 3*time.Second)
	if fAfterGap.Type != "snapshot_begin" {
		t.Fatalf("expected snapshot_begin immediately after gap, got %+v", fAfterGap)
	}
	cancelGap()
	respGap.Body.Close()

	// 9. Invalid cursor and peer filter mismatch return 400 JSON error before NDJSON.
	code, _, apiErr = h.callJSON(http.MethodGet, "/v2/ring/watch?since=not-valid-base64!!!", nil)
	if code != http.StatusBadRequest || apiErr == nil || apiErr.Code != "invalid_request" {
		t.Fatalf("invalid cursor: status=%d err=%+v", code, apiErr)
	}
	code, _, apiErr = h.callJSON(http.MethodGet, "/v2/ring/watch?peer=db.corp.internal&since="+zeroCursor, nil)
	if code != http.StatusBadRequest || apiErr == nil || apiErr.Code != "invalid_request" {
		t.Fatalf("filter mismatch cursor: status=%d err=%+v", code, apiErr)
	}

	// 10. Reader cap (16 concurrent watch readers): 17th MUST return 429 budget_exhausted!
	var readers []*http.Response
	var cancels []context.CancelFunc
	defer func() {
		for _, c := range cancels {
			c()
		}
		for _, r := range readers {
			r.Body.Close()
		}
	}()
	for i := 0; i < ring.PublicWatchMaxReaders; i++ {
		c, cancel := context.WithCancel(t.Context())
		r, sc := h.openWatch(c, "since="+resumeCursor)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("reader %d rejected with HTTP %d", i, r.StatusCode)
		}
		_ = readWatchFrame(t, sc, 3*time.Second)
		readers = append(readers, r)
		cancels = append(cancels, cancel)
	}
	code, _, apiErr = h.callJSON(http.MethodGet, "/v2/ring/watch", nil)
	if code != http.StatusTooManyRequests || apiErr == nil || apiErr.Code != "budget_exhausted" {
		t.Fatalf("17th watch reader: status=%d err=%+v, want 429 budget_exhausted", code, apiErr)
	}
}

// TestRingDiagEndpointsAndPermissionMatrix tests:
//   - Diagnostic Permission Matrix denials across stopped, lockdown, closed schedule
//     window (with manual outbound!), inbound-only, relay-only, and inbound+relay:
//     ZERO active outbound probes reach the plugin!
//   - GET /v2/ring/{peers,history,logs}, POST /v2/ring/{ping,netcheck,diagnose}
//     (including netcheck timeout_ms rejected when !standalone, diagnose port/route validation).
//   - Background probe loop when diagnostics.active_probes: true fires trigger="background"
//     without starving explicit probes, and feeds IncidentTracker -> warnings/journal.
//   - GET /v2/events?scope_kind=... validation for ring, ring_peer, gate, route, core, all.
func TestRingDiagEndpointsAndPermissionMatrix(t *testing.T) {
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db, n-admin]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
inbound:
  presets: {}
relay:
  port: 41641
diagnostics:
  passive: true
  active_probes: true
`
	h := newRingDiagHarness(t, ringYAML, 40*time.Millisecond)

	// 1. Stopped state: passive doctor works, active ping/netcheck-standalone/diagnose denied (0 probes!).
	code, _, apiErr := h.callJSON(http.MethodPost, "/v2/ring/ping", map[string]any{
		"request_id": testRingRequestID(),
		"peer":       "db.corp.internal",
	})
	if code != http.StatusForbidden || apiErr == nil || apiErr.Code != "capability_disabled" {
		t.Fatalf("stopped ping = %d %+v, want 403 capability_disabled", code, apiErr)
	}
	code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/netcheck", map[string]any{
		"request_id": testRingRequestID(),
		"timeout_ms": 1000,
	})
	if code != http.StatusBadRequest || apiErr == nil || apiErr.Code != "invalid_request" {
		t.Fatalf("non-standalone netcheck with timeout_ms = %d %+v, want 400 invalid_request", code, apiErr)
	}
	code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/netcheck", map[string]any{
		"request_id": testRingRequestID(),
		"standalone": true,
	})
	if code != http.StatusForbidden || apiErr == nil || apiErr.Code != "capability_disabled" {
		t.Fatalf("stopped standalone netcheck = %d %+v, want 403 capability_disabled", code, apiErr)
	}

	// 2. Inbound-only, relay-only, inbound+relay: ZERO outbound active probes!
	for _, tc := range []struct {
		name string
		caps wire.Capabilities
	}{
		{"inbound-only", wire.Capabilities{Inbound: true}},
		{"relay-only", wire.Capabilities{Relay: true}},
		{"inbound+relay", wire.Capabilities{Inbound: true, Relay: true}},
	} {
		code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/up", map[string]any{
			"request_id":               testRingRequestID(),
			"expected_auth_generation": h.s.ring.Snapshot().AuthGeneration,
			"capabilities":             tc.caps,
			"for":                      "1h",
		})
		if code != http.StatusOK || apiErr != nil {
			t.Fatalf("up %s failed (%d): %+v", tc.name, code, apiErr)
		}
		p := h.latestPlugin()
		beforePing, beforeTCP, beforeNC := p.pingCalls.Load(), p.probeTCPCalls.Load(), p.standaloneNetcheckCalls.Load()
		code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/ping", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "db.corp.internal",
		})
		if code != http.StatusForbidden || apiErr == nil || apiErr.Code != "capability_disabled" {
			t.Fatalf("%s ping = %d %+v, want 403 capability_disabled", tc.name, code, apiErr)
		}
		code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/netcheck", map[string]any{
			"request_id": testRingRequestID(),
			"standalone": true,
		})
		if code != http.StatusForbidden || apiErr == nil || apiErr.Code != "capability_disabled" {
			t.Fatalf("%s standalone netcheck = %d %+v, want 403 capability_disabled", tc.name, code, apiErr)
		}
		code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "db.corp.internal",
			"port":       22,
		})
		if code != http.StatusForbidden || apiErr == nil || apiErr.Code != "capability_disabled" {
			t.Fatalf("%s active diagnose = %d %+v, want 403 capability_disabled", tc.name, code, apiErr)
		}
		// Give background ticker a brief window to prove it ALSO sends 0 active probes!
		time.Sleep(100 * time.Millisecond)
		if p.pingCalls.Load() != beforePing || p.probeTCPCalls.Load() != beforeTCP || p.standaloneNetcheckCalls.Load() != beforeNC {
			t.Fatalf("%s sent active probes when disallowed! ping=%d tcp=%d standalone_nc=%d",
				tc.name, p.pingCalls.Load()-beforePing, p.probeTCPCalls.Load()-beforeTCP, p.standaloneNetcheckCalls.Load()-beforeNC)
		}
	}

	// 3. Lockdown state: returns 423 lockdown, 0 active probes.
	code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/lockdown", map[string]any{"request_id": testRingRequestID()})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("lockdown failed (%d): %+v", code, apiErr)
	}
	code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/ping", map[string]any{
		"request_id": testRingRequestID(),
		"peer":       "db.corp.internal",
	})
	if code != http.StatusLocked || apiErr == nil || apiErr.Code != "lockdown" {
		t.Fatalf("lockdown ping = %d %+v, want 423 lockdown", code, apiErr)
	}
	code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/unlock", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.s.ring.Snapshot().AuthGeneration,
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("unlock failed (%d): %+v", code, apiErr)
	}

	// 4. Outbound enabled with active_probes: true -> explicit ping, netcheck, diagnose,
	//    peers, history, logs, and background probe ticker all work!
	code, _, apiErr = h.callJSON(http.MethodPost, "/v2/ring/up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.s.ring.Snapshot().AuthGeneration,
		"mode":                     "outbound-only",
		"for":                      "1h",
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("up outbound failed (%d): %+v", code, apiErr)
	}
	p := h.latestPlugin()
	nowMS := uint64(time.Now().UTC().UnixMilli())
	online := true
	seq := uint64(1)
	// Wait for the initial empty private watch snapshot to settle before adding n-db.
	deadlineSnap := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineSnap) {
		if _, ok, _ := h.s.ring.ObserveHub().CachedStatus(); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
		Type:             "event",
		Seq:              &seq,
		InstanceID:       p.instanceID,
		AuthGeneration:   h.s.ring.Snapshot().AuthGeneration,
		ObservedAtUnixMS: nowMS,
		Data: &wire.PeerDirectoryUpdate{
			Kind:             "peer_directory_update",
			Action:           "upsert",
			PeerStableID:     "n-db",
			DirectoryVersion: seq,
			Peer: &wire.PeerSnapshot{
				PeerStableID: "n-db",
				Alias:        "db.corp.internal",
				Online:       &online,
				Path:         "direct",
				Observation:  wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
			},
		},
	})

	// Wait for background probe ticker to fire at least once with trigger="background".
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if trig, _ := p.lastPingTrigger.Load().(string); trig == RingProbeTriggerBackground {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if trig, _ := p.lastPingTrigger.Load().(string); trig != RingProbeTriggerBackground {
		t.Fatalf("expected background probe ticker to run trigger=background, last=%q calls=%d", trig, p.pingCalls.Load())
	}

	// Explicit ping on n-admin succeeds IMMEDIATELY (not starved by background loop!).
	code, pingData, apiErr := h.callJSON(http.MethodPost, "/v2/ring/ping", map[string]any{
		"request_id": testRingRequestID(),
		"peer":       "admin.corp.internal",
		"method":     "disco",
		"samples":    3,
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("explicit ping failed (%d): %+v", code, apiErr)
	}
	if pingData["method"] != "disco" || pingData["stable_path"] != "direct" {
		t.Fatalf("unexpected ping response: %+v", pingData)
	}

	// Explicit standalone netcheck succeeds.
	code, ncData, apiErr := h.callJSON(http.MethodPost, "/v2/ring/netcheck", map[string]any{
		"request_id": testRingRequestID(),
		"standalone": true,
		"timeout_ms": 3000,
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("standalone netcheck failed (%d): %+v", code, apiErr)
	}
	if ncData["source"] != "standalone" {
		t.Fatalf("unexpected netcheck source: %+v", ncData)
	}

	// Active diagnose with peer + port runs L0-L5 sharing diagnostic_run_id!
	code, diagData, apiErr := h.callJSON(http.MethodPost, "/v2/ring/diagnose", map[string]any{
		"request_id": testRingRequestID(),
		"peer":       "db.corp.internal",
		"port":       22,
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("active diagnose failed (%d): %+v", code, apiErr)
	}
	if diagData["probe"] == nil || diagData["netcheck"] == nil {
		t.Fatalf("diagnose missing probe/netcheck: %+v", diagData)
	}

	// GET /v2/ring/peers, /history, /logs (sanitized).
	code, peersData, apiErr := h.callJSON(http.MethodGet, "/v2/ring/peers?limit=10", nil)
	if code != http.StatusOK || apiErr != nil || len(peersData["items"].([]any)) != 1 {
		t.Fatalf("GET /peers failed (%d): %+v err=%+v", code, peersData, apiErr)
	}
	code, histData, apiErr := h.callJSON(http.MethodGet, "/v2/ring/history?limit=10", nil)
	if code != http.StatusOK || apiErr != nil || histData["items"] == nil {
		t.Fatalf("GET /history failed (%d): %+v err=%+v", code, histData, apiErr)
	}
	h.s.ring.AppendLog("info", "token tskey-auth-SECRET1234567890 at /Users/alice/secret/ring.log")
	code, logsData, apiErr := h.callJSON(http.MethodGet, "/v2/ring/logs?lines=20", nil)
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("GET /logs failed (%d): %+v", code, apiErr)
	}
	rawLogs, _ := json.Marshal(logsData)
	if strings.Contains(string(rawLogs), "tskey-auth-SECRET") || strings.Contains(string(rawLogs), "/Users/alice") {
		t.Fatalf("GET /logs failed to sanitize secret/path: %s", rawLogs)
	}

	// 5. GET /v1/events?scope_kind=... validates Phase 6 scopes (ring, ring_peer, gate, route, core, all).
	for _, sk := range []string{"ring", "ring_peer", "gate", "route", "subscription", "pool", "core", "all"} {
		code, _, apiErr = h.callJSON(http.MethodGet, "/v1/events?scope_kind="+sk, nil)
		if code != http.StatusOK || apiErr != nil {
			t.Fatalf("GET /v1/events?scope_kind=%s failed (%d): %+v", sk, code, apiErr)
		}
	}
	code, _, apiErr = h.callJSON(http.MethodGet, "/v1/events?scope_kind=bogus", nil)
	if code != http.StatusBadRequest || apiErr == nil || apiErr.Code != "invalid_request" {
		t.Fatalf("invalid scope_kind = %d %+v, want 400 invalid_request", code, apiErr)
	}
}

func TestRingResolvePeerBudgetKeyIPv4IPv6(t *testing.T) {
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db, n-admin]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
`
	h := newRingDiagHarness(t, ringYAML, 0)
	ctx := t.Context()

	// Before peer IP cache populates, valid Tailscale IPv4 & IPv6 literals normalize cleanly
	// and never collapse distinct peers.
	k1, a1 := h.s.resolvePeerBudgetKey(ctx, "100.64.0.2")
	k2, a2 := h.s.resolvePeerBudgetKey(ctx, "100.64.0.3")
	if k1 != "100.64.0.2" || a1 != "100.64.0.2" || k2 != "100.64.0.3" || a2 != "100.64.0.3" || k1 == k2 {
		t.Fatalf("unexpected pre-cache IPv4 keys: (%q,%q) (%q,%q)", k1, a1, k2, a2)
	}
	kMapped, _ := h.s.resolvePeerBudgetKey(ctx, "::ffff:100.64.0.2")
	if kMapped != "100.64.0.2" {
		t.Fatalf("IPv4-mapped IPv6 did not canonicalize: %q", kMapped)
	}
	k6a, _ := h.s.resolvePeerBudgetKey(ctx, "FD7A:115C:A1E0::0002")
	k6b, _ := h.s.resolvePeerBudgetKey(ctx, "[fd7a:115c:a1e0::2]")
	if k6a != "fd7a:115c:a1e0::2" || k6a != k6b {
		t.Fatalf("IPv6 canonicalization mismatch: %q vs %q", k6a, k6b)
	}

	// After learning owning peer StableIDs (e.g. from Ping baseline or ProbeTCP TargetAddr),
	// IP literals resolve to the owning peer's StableID and alias!
	h.s.recordRingPeerIP("100.64.0.2", "n-db", "db.corp.internal")
	h.s.recordRingPeerIP("fd7a:115c:a1e0::2", "n-db", "db.corp.internal")
	h.s.recordRingPeerIP("100.64.0.3", "n-admin", "admin.corp.internal")

	k1, a1 = h.s.resolvePeerBudgetKey(ctx, "100.64.0.2")
	k6a, a6 := h.s.resolvePeerBudgetKey(ctx, "[FD7A:115C:A1E0::0002]")
	k2, a2 = h.s.resolvePeerBudgetKey(ctx, "100.64.0.3")
	if k1 != "n-db" || a1 != "db.corp.internal" || k6a != "n-db" || a6 != "db.corp.internal" {
		t.Fatalf("learned IPv4/IPv6 did not resolve to n-db: v4=(%q,%q) v6=(%q,%q)", k1, a1, k6a, a6)
	}
	if k2 != "n-admin" || a2 != "admin.corp.internal" {
		t.Fatalf("learned distinct peer IP resolved wrongly: (%q,%q)", k2, a2)
	}
}

func TestRingWatchProducersAndLiveRootCauseProjection(t *testing.T) {
	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db, n-admin]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
relay:
  port: 43210
diagnostics:
  passive: true
  alerts: true
`
	h := newRingDiagHarness(t, ringYAML, 0)
	ctx := t.Context()

	// Wire real telemetry DB + notify webhook config so onRingWatchEvent persists to SQLite.
	telemetry, err := meter.Open(ctx, h.s.state)
	us1Must(t, err)
	defer telemetry.Close()
	h.s.telemetry = telemetry

	cfgRoot, err := store.OpenRoot(h.s.paths.ConfigDir, true)
	us1Must(t, err)
	defer cfgRoot.Close()
	urlFile := filepath.Join(t.TempDir(), "hook-url")
	us1Must(t, os.WriteFile(urlFile, []byte("https://hook.invalid/ring-diag"), 0600))
	enabled := true
	us1WriteYAML(t, cfgRoot, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{Name: "ops", InstanceID: strings.Repeat("c", 32), Type: "webhook", Enabled: &enabled,
			URLFile: urlFile, Fetch: store.FetchConfig{Mode: "direct"}, TimeoutMS: 5000, MaxAttempts: 3, MaxPendingDeliveries: 32}},
		Rules: []notify.RuleConfig{{Name: "ring", Channels: []string{"ops"}, MinSeverity: "info"}},
	})

	// Bring Ring up (outbound+inbound+relay) so live watch + relay evidence are active.
	code, _, apiErr := h.callJSON(http.MethodPost, "/v2/ring/up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.s.ring.Snapshot().AuthGeneration,
		"capabilities":             wire.Capabilities{Outbound: true, Inbound: true, Relay: true},
		"for":                      "1h",
	})
	if code != http.StatusOK || apiErr != nil {
		t.Fatalf("ring up failed (%d): %+v", code, apiErr)
	}
	p := h.latestPlugin()
	gen := h.s.ring.Snapshot().AuthGeneration

	// Bypass cold-start warmup deterministically.
	baseAt := time.Now().UTC()
	h.s.ringDiagMu.Lock()
	h.s.ringIncidents = doctor.NewIncidentTracker(baseAt.Add(-2 * time.Minute))
	h.s.ringDiagMu.Unlock()

	// 1. Fresh ObserveHub KeyExpiryAtUnixMS drives 1d (critical) -> expired (critical) with ForceEscalate!
	exp12h := uint64(baseAt.Add(12 * time.Hour).UnixMilli())
	expPast := uint64(baseAt.Add(-time.Hour).UnixMilli())
	ccFalse := false
	nowMS := uint64(baseAt.UnixMilli())
	seq := uint64(10)
	us1Must(t, h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &seq, InstanceID: p.instanceID, AuthGeneration: gen, ObservedAtUnixMS: nowMS,
		Data: &wire.ControlUpdate{
			Kind: "control_update", ObservationGeneration: 20, BackendState: "running",
			ControlConnected: &ccFalse, KeyExpiryAtUnixMS: &exp12h,
			ControlObservation: wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		},
	}))
	h.s.onRingWatchEvent(ring.HistoryItemDTO{
		Seq: 10, InstanceID: p.instanceID, ObservedAt: baseAt.Format(time.RFC3339), Kind: "control_update",
	})

	// Advance fresh KeyExpiryAtUnixMS to expired while snap.IdentityAndDirectory.KeyExpiryAt remains untouched!
	seq = 11
	us1Must(t, h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &seq, InstanceID: p.instanceID, AuthGeneration: gen, ObservedAtUnixMS: nowMS + 1000,
		Data: &wire.ControlUpdate{
			Kind: "control_update", ObservationGeneration: 20, BackendState: "running",
			ControlConnected: &ccFalse, KeyExpiryAtUnixMS: &expPast,
			ControlObservation: wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		},
	}))
	h.s.onRingWatchEvent(ring.HistoryItemDTO{
		Seq: 11, InstanceID: p.instanceID, ObservedAt: baseAt.Add(time.Second).Format(time.RFC3339), Kind: "control_update",
	})

	// 2. Sustained high RTT via path_transition emits ring_latency_high!
	peerAlias := "db.corp.internal"
	for i := range 5 {
		rtt := 10.0
		h.s.onRingWatchEvent(ring.HistoryItemDTO{
			Seq: uint64(20 + i), InstanceID: p.instanceID, ObservedAt: baseAt.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			Kind: "path_transition", PeerAlias: &peerAlias, Path: "direct", RTTMS: &rtt,
		})
	}
	for i := range 4 {
		rtt := 120.0 + float64(i*5)
		h.s.onRingWatchEvent(ring.HistoryItemDTO{
			Seq: uint64(30 + i), InstanceID: p.instanceID, ObservedAt: baseAt.Add(time.Duration(10+i) * time.Second).Format(time.RFC3339),
			Kind: "path_transition", PeerAlias: &peerAlias, Path: "direct", RTTMS: &rtt,
		})
	}

	// 3. Path degradation direct -> derp populates ActivePathDegradations.
	reg1 := uint16(1)
	h.s.onRingWatchEvent(ring.HistoryItemDTO{
		Seq: 40, InstanceID: p.instanceID, ObservedAt: baseAt.Add(20 * time.Second).Format(time.RFC3339),
		Kind: "path_transition", PeerAlias: &peerAlias, Path: "derp", Region: &reg1,
	})
	h.s.onRingWatchEvent(ring.HistoryItemDTO{
		Seq: 41, InstanceID: p.instanceID, ObservedAt: baseAt.Add(55 * time.Second).Format(time.RFC3339),
		Kind: "path_transition", PeerAlias: &peerAlias, Path: "derp", Region: &reg1,
	})

	// 4. Relay unavailable via LocalCapability=false (disabled_by_tailnet) emits ring_relay_unavailable!
	localCapFalse := false
	zeroU64 := uint64(0)
	seq = 50
	us1Must(t, h.s.ring.ObserveHub().ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &seq, InstanceID: p.instanceID, AuthGeneration: gen, ObservedAtUnixMS: nowMS + 60000,
		Data: &wire.RelayUpdate{
			Kind: "relay_update", ObservationGeneration: 20, RelayState: "enabled",
			LocalCapability: &localCapFalse, ActiveCount: &zeroU64,
			GrantEvidence: wire.PrivateEvidence{Source: "local", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
			Observation:   wire.PrivateEvidence{Source: "local", ObservedAtUnixMS: &nowMS, Freshness: "fresh", Confidence: "high", Coverage: "complete"},
		},
	}))
	h.s.onRingWatchEvent(ring.HistoryItemDTO{
		Seq: 50, InstanceID: p.instanceID, ObservedAt: baseAt.Add(60 * time.Second).Format(time.RFC3339),
		Kind:          "relay_update",
		RelaySnapshot: &ring.RelayStatusDTO{Configured: true, ActiveCount: &zeroU64},
	})

	// 5. Verify populateLiveRootCauseEvidence populates all 7 live evidence fields
	//    (BEFORE ObserveGap intentionally clears pending streaks):
	//    PathDegradations, DERPRegionSamples, PeerRTTHigh, ACLReject, PolicyDenial,
	//    PluginIdentityMismatch, and Relay.Cause (disabled_by_tailnet & udp_unreachable).
	// Seed 3 DERP regions with 5 baseline samples + elevated sample on obsGen 20.
	for i := range 5 {
		ts := uint64(baseAt.Add(time.Duration(i) * time.Second).UnixMilli())
		lat1, lat2, lat3 := 20.0, 25.0, 30.0
		h.s.recordRingNetcheck(wire.NetcheckResponse{
			Source: "node", ObservationGeneration: 20, ObservedAtUnixMS: &ts, Freshness: "fresh",
			DERPRegions: []wire.DERPRegion{
				{ID: 1, LatencyMS: &lat1}, {ID: 2, LatencyMS: &lat2}, {ID: 3, LatencyMS: &lat3},
			},
		})
	}
	tsHigh := uint64(baseAt.Add(10 * time.Second).UnixMilli())
	h1, h2, h3 := 90.0, 100.0, 110.0
	h.s.recordRingNetcheck(wire.NetcheckResponse{
		Source: "node", ObservationGeneration: 20, ObservedAtUnixMS: &tsHigh, Freshness: "fresh",
		DERPRegions: []wire.DERPRegion{
			{ID: 1, LatencyMS: &h1}, {ID: 2, LatencyMS: &h2}, {ID: 3, LatencyMS: &h3},
		},
	})
	h.s.recordRingPolicyDenial(gen, "peer_denied", "db.corp.internal", 22)
	h.s.recordRingACLReject("db.corp.internal", 22, "tsmp")

	a := h.s.ring.Snapshot()
	a.Phase = "blocked" // triggers PluginIdentityMismatch
	st, _, _ := h.s.ring.ObserveHub().CachedStatus()
	rc := doctor.RootCauseInput{Now: baseAt.Add(70 * time.Second), AuthGeneration: gen}
	h.s.populateLiveRootCauseEvidence(ctx, baseAt.Add(70*time.Second), a, &st, &rc)

	if len(rc.PathDegradations) == 0 {
		t.Fatal("populateLiveRootCauseEvidence missed PathDegradations")
	}
	if len(rc.PeerRTTHigh) == 0 {
		t.Fatal("populateLiveRootCauseEvidence missed PeerRTTHigh")
	}
	if len(rc.DERPRegionSamples) < 3 {
		t.Fatalf("populateLiveRootCauseEvidence DERPRegionSamples = %d, want >= 3", len(rc.DERPRegionSamples))
	}
	if rc.ACLReject == nil || !rc.ACLReject.ExplicitMatch {
		t.Fatalf("populateLiveRootCauseEvidence missed ACLReject: %+v", rc.ACLReject)
	}
	if rc.PolicyDenial == nil || rc.PolicyDenial.Code != "peer_denied" {
		t.Fatalf("populateLiveRootCauseEvidence missed PolicyDenial: %+v", rc.PolicyDenial)
	}
	if !rc.PluginIdentityMismatch {
		t.Fatal("populateLiveRootCauseEvidence missed PluginIdentityMismatch")
	}
	if rc.Relay == nil || rc.Relay.Cause != "disabled_by_tailnet" {
		t.Fatalf("populateLiveRootCauseEvidence Relay.Cause = %+v, want disabled_by_tailnet", rc.Relay)
	}

	// Verify udp_unreachable relay cause inference from 2 fresh same-gen UDP-false netchecks!
	udpFalse := false
	udpCause := inferRelayUnavailableCause(ring.RingRelayStatus{Configured: true}, nil, true, 20, []wire.NetcheckResponse{
		{Source: "node", ObservationGeneration: 20, Freshness: "fresh", NAT: wire.NAT{UDP: &udpFalse}},
		{Source: "standalone", ObservationGeneration: 20, Freshness: "fresh", NAT: wire.NAT{UDP: &udpFalse}},
	})
	if udpCause != "udp_unreachable" {
		t.Fatalf("inferRelayUnavailableCause UDP-false = %q, want udp_unreachable", udpCause)
	}

	// 6. Gap with aborted reason emits ring_plugin_failed (and clears pending degradation streaks)!
	abortedCode := "aborted"
	h.s.onRingWatchEvent(ring.HistoryItemDTO{
		Seq: 60, InstanceID: p.instanceID, ObservedAt: baseAt.Add(65 * time.Second).Format(time.RFC3339),
		Kind: "gap", Code: &abortedCode,
	})

	// Wait for all async RingEventJournal goroutines to finish cleanly before verifying SQLite.
	h.s.ringEventWG.Wait()
	db := telemetry.WriterDB()
	assertEvent := func(query string, want int) {
		t.Helper()
		var got int
		us1Must(t, db.QueryRowContext(ctx, query).Scan(&got))
		if got < want {
			t.Fatalf("query %q = %d, want >= %d", query, got, want)
		}
	}
	assertEvent("SELECT COUNT(*) FROM events WHERE event_type='ring_key_expiring' AND transition='escalated'", 1)
	assertEvent("SELECT COUNT(*) FROM events WHERE event_type='ring_control_disconnected'", 1)
	assertEvent("SELECT COUNT(*) FROM events WHERE event_type='ring_latency_high'", 1)
	assertEvent("SELECT COUNT(*) FROM events WHERE event_type='ring_relay_unavailable'", 1)
	assertEvent("SELECT COUNT(*) FROM events WHERE event_type='ring_plugin_failed'", 1)
}
