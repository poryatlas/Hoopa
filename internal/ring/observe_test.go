package ring

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

func decodePublicFrame(t *testing.T, line string) (PublicWatchFrame, map[string]json.RawMessage) {
	t.Helper()
	if len(line) > PublicWatchMaxLine {
		t.Fatalf("public watch line %d bytes exceeds 64 KiB cap", len(line))
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		t.Fatalf("invalid json line: %v", err)
	}
	var f PublicWatchFrame
	if err := json.Unmarshal([]byte(line), &f); err != nil {
		t.Fatalf("unmarshal PublicWatchFrame: %v", err)
	}
	return f, raw
}

func TestObserveHubPrivateWatchAndPublicCursorStreaming(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	hub := NewObserveHub(ObserveHubOptions{Now: clock, HeartbeatInterval: 50 * time.Millisecond})
	inst := wire.NewID()
	obsMS := uint64(now.UnixMilli())
	ev := wire.PrivateEvidence{Source: "ipn", ObservedAtUnixMS: &obsMS, AgeMS: new(uint64(0)), Freshness: "fresh", Confidence: "high", Coverage: "complete"}

	// 1. Apply zero-peer private snapshot.
	wm0 := uint64(0)
	if err := hub.ApplyPrivateFrame(wire.WatchFrame{
		Type: "snapshot_begin", WatermarkSeq: &wm0, InstanceID: inst, AuthGeneration: 2, ObservedAtUnixMS: obsMS,
		Data: &wire.SnapshotBegin{
			Status: wire.StatusResponse{
				State: "ready", Desired: wire.Capabilities{Outbound: true}, Effective: wire.Capabilities{Outbound: true},
				BackendState: "Running", ObservationGeneration: 1, ControlConnected: new(true), ControlObservation: ev, Observation: ev,
			},
			PeerTotal: 0, ChunkCount: 0,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.ApplyPrivateFrame(wire.WatchFrame{
		Type: "snapshot_end", WatermarkSeq: &wm0, InstanceID: inst, AuthGeneration: 2, ObservedAtUnixMS: obsMS,
		Data: &wire.SnapshotEnd{PeerTotal: 0},
	}); err != nil {
		t.Fatal(err)
	}

	// Verify public zero-peer snapshot emits zero snapshot_peers chunks and cursor:null on snapshot_begin, resumable cursor on snapshot_end.
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- hub.WriteWatchNDJSON(ctx, WatchSubscribeOptions{}, pw)
		pw.Close()
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 0, PublicWatchMaxLine), PublicWatchMaxLine+1)

	if !sc.Scan() {
		t.Fatal("missing snapshot_begin")
	}
	fBegin, rawBegin := decodePublicFrame(t, sc.Text())
	if fBegin.Type != "snapshot_begin" || fBegin.Seq != nil || fBegin.Cursor != nil || string(rawBegin["cursor"]) != "null" {
		t.Fatalf("unexpected snapshot_begin: %+v cursor=%s", fBegin, rawBegin["cursor"])
	}
	if !sc.Scan() {
		t.Fatal("missing snapshot_end")
	}
	fEnd, _ := decodePublicFrame(t, sc.Text())
	if fEnd.Type != "snapshot_end" || fEnd.Seq != nil || fEnd.Cursor == nil || *fEnd.Cursor == "" {
		t.Fatalf("unexpected snapshot_end (zero peers must emit zero snapshot_peers): %+v", fEnd)
	}
	endCursor := *fEnd.Cursor

	// 2. Emit live incremental private events + daemon-owned gate_expiring WITHOUT reconnecting!
	advance(time.Second)
	ts := uint64(clock().UnixMilli())
	s1, s2, s3, s4 := uint64(1), uint64(2), uint64(3), uint64(4)
	if err := hub.ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &s1, InstanceID: inst, AuthGeneration: 2, ObservedAtUnixMS: ts,
		Data: &wire.PeerDirectoryUpdate{
			Kind: "peer_directory_update", Action: "upsert", PeerStableID: "n-alpha", DirectoryVersion: 1,
			Peer: &wire.PeerSnapshot{PeerStableID: "n-alpha", Alias: "alpha", ObservationGeneration: 1, Path: "direct", Observation: ev},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &s2, InstanceID: inst, AuthGeneration: 2, ObservedAtUnixMS: ts,
		Data: &wire.PathTransition{
			Kind: "path_transition", PeerStableID: "n-alpha", ObservationGeneration: 1,
			PreviousPath: new("direct"), Path: "derp", Region: new(uint16(1)), Observation: ev,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &s3, InstanceID: inst, AuthGeneration: 2, ObservedAtUnixMS: ts,
		Data: &wire.RelayUpdate{
			Kind: "relay_update", ObservationGeneration: 1, RelayState: "active", ReportedUDPPort: new(uint16(41000)),
			AllocatedCount: 1, BoundCount: 1, ActiveCount: new(uint64(1)), PacketsTXDelta: new(uint64(10)),
			Observation: ev, GrantEvidence: ev,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.ApplyPrivateFrame(wire.WatchFrame{
		Type: "event", Seq: &s4, InstanceID: inst, AuthGeneration: 2, ObservedAtUnixMS: ts,
		Data: &wire.GateUpdate{
			Kind: "gate_update", LeaseID: "lease-1", LeaseRevision: 1, GateName: "web", State: "closed",
			ListenPort: 22001, Target: "127.0.0.1:8080", ExpiresAtUnixMS: ts + 60000,
			Counts: wire.GateCounts{RejectedByCode: map[string]uint64{}}, Observation: ev,
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Sole producer of gate_expiring on public watch!
	hub.EmitGateExpiring(RingInboundLease{
		Lease: wire.Lease{
			LeaseID: "lease-2", LeaseRevision: 3, GateName: "ssh", ListenPort: 22002, Target: "127.0.0.1:2222",
			SourceFilters: [3]wire.SourceFilter{
				{State: "restricted", Peers: []string{"n-secret-peer-id"}, Tags: []string{"tag:ops"}},
				{State: "omitted"}, {State: "omitted"},
			},
		},
		OpenedAt: clock().Add(-time.Hour), RequestedExpiresAt: clock().Add(5 * time.Minute), ExpiresAt: clock().Add(5 * time.Minute), State: "open",
	}, clock())

	wantKinds := []string{"peer_directory_update", "path_transition", "relay_update", "gate_update", "gate_expiring"}
	var lastCursor string
	for i, wantKind := range wantKinds {
		if !sc.Scan() {
			t.Fatalf("missing event %d (%s)", i, wantKind)
		}
		line := sc.Text()
		if strings.Contains(line, "n-secret-peer-id") || strings.Contains(line, "tag:ops") {
			t.Fatalf("gate_expiring leaked raw source allowlist: %s", line)
		}
		f, _ := decodePublicFrame(t, line)
		if f.Type != "event" || f.Seq == nil || *f.Seq != uint64(i+1) || f.Cursor == nil || *f.Cursor == "" {
			t.Fatalf("event %d bad envelope: %+v", i, f)
		}
		dataBytes, _ := json.Marshal(f.Data)
		var item HistoryItemDTO
		if err := json.Unmarshal(dataBytes, &item); err != nil || item.Kind != wantKind {
			t.Fatalf("event %d kind=%q want %q (%v)", i, item.Kind, wantKind, err)
		}
		if wantKind == "gate_update" && (item.GateSnapshot == nil || item.GateSnapshot.State != "closed") {
			t.Fatalf("gate_update did not preserve terminal closed state: %+v", item.GateSnapshot)
		}
		if wantKind == "relay_update" && (item.RelaySnapshot == nil || item.RelaySnapshot.ActiveCount == nil || *item.RelaySnapshot.ActiveCount != 1) {
			t.Fatalf("relay_update missing relay_snapshot: %+v", item.RelaySnapshot)
		}
		if wantKind == "gate_expiring" && (item.GateSnapshot == nil || item.Warning == nil || item.Warning.Code != "ring_gate_expiring") {
			t.Fatalf("gate_expiring missing gate_snapshot or warning: %+v", item)
		}
		lastCursor = *f.Cursor
	}
	cancel()
	<-done

	// 3. Resume cleanly from endCursor (should replay all 5 events without snapshot!).
	pr2, pw2 := io.Pipe()
	ctx2, cancel2 := context.WithCancel(t.Context())
	done2 := make(chan error, 1)
	go func() {
		done2 <- hub.WriteWatchNDJSON(ctx2, WatchSubscribeOptions{AfterCursor: endCursor}, pw2)
		pw2.Close()
	}()
	sc2 := bufio.NewScanner(pr2)
	for i := range wantKinds {
		if !sc2.Scan() {
			t.Fatalf("resume missing event %d", i)
		}
		f, _ := decodePublicFrame(t, sc2.Text())
		if f.Type != "event" || f.Seq == nil || *f.Seq != uint64(i+1) {
			t.Fatalf("resume unexpected frame %d: %+v", i, f)
		}
	}
	cancel2()
	<-done2

	// 4. Instance-mismatch cursor emits gap followed by fresh snapshot_begin..snapshot_end.
	wrongInstCursor := EncodeWatchCursor(PublicWatchCursor{InstanceID: "wrong-instance", Seq: 99})
	pr3, pw3 := io.Pipe()
	ctx3, cancel3 := context.WithCancel(t.Context())
	done3 := make(chan error, 1)
	go func() {
		done3 <- hub.WriteWatchNDJSON(ctx3, WatchSubscribeOptions{AfterCursor: wrongInstCursor}, pw3)
		pw3.Close()
	}()
	sc3 := bufio.NewScanner(pr3)
	sc3.Buffer(make([]byte, 0, PublicWatchMaxLine), PublicWatchMaxLine+1)
	var types []string
	for len(types) < 4 && sc3.Scan() {
		f, _ := decodePublicFrame(t, sc3.Text())
		types = append(types, f.Type)
		if f.Type == "snapshot_end" {
			break
		}
	}
	cancel3()
	<-done3
	wantSeq := []string{"gap", "snapshot_begin", "snapshot_peers", "snapshot_end"}
	if strings.Join(types, ",") != strings.Join(wantSeq, ",") {
		t.Fatalf("instance mismatch recovery sequence = %v, want %v", types, wantSeq)
	}

	// 5. Filter mismatch cursor fails before stream admission; valid lastCursor resumes with heartbeat.
	if err := hub.WriteWatchNDJSON(t.Context(), WatchSubscribeOptions{Peer: "alpha", AfterCursor: lastCursor}, io.Discard); !errors.Is(err, ErrInvalidWatchCursor) {
		t.Fatalf("filter mismatch cursor got %v, want ErrInvalidWatchCursor", err)
	}

	// 6. Disconnect marks cached status stale without fabricating effective 000!
	hub.MarkPluginDisconnected("eof")
	_, hasStatus, stale := hub.CachedStatus()
	if !hasStatus || !stale {
		t.Fatalf("expected stale cached status after disconnect: has=%v stale=%v", hasStatus, stale)
	}
	if sum := hub.PeerPathSummary(clock()); sum != nil {
		t.Fatalf("offline/stale PeerPathSummary must be nil, got %+v", sum)
	}
	page, err := hub.History(HistoryQuery{Limit: 10})
	if err != nil || len(page.Items) != 5 || page.Items[0].Seq != 5 {
		t.Fatalf("history query mismatch: len=%d err=%v", len(page.Items), err)
	}
}

func TestWatchSnapshotBeginBounded64KiBTrimming(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{
		StatusProvider: func(now time.Time) PublicStatus {
			gates := make([]ActiveGateSummaryDTO, 400)
			for i := range gates {
				gates[i] = ActiveGateSummaryDTO{
					Name: fmt.Sprintf("gate-%03d-%s", i, strings.Repeat("x", 40)), LeaseID: fmt.Sprintf("lease-%03d", i),
					Port: uint16(20000 + i), ExpiresAt: now.Format(time.RFC3339), RemainingSec: 3600,
				}
			}
			warns := make([]DegradationWarningDTO, 400)
			for i := range warns {
				warns[i] = DegradationWarningDTO{
					Code: "direct_to_derp", Severity: "warning", Confidence: "high",
					PossibleCauses:   []PossibleCauseDTO{{Code: "udp_restricted", Confidence: "medium"}},
					SuggestedCommand: "hoopa ring netcheck " + strings.Repeat("y", 100),
				}
			}
			return PublicStatus{
				Phase: "ready", ActiveGates: gates, DegradationWarnings: warns,
				LegacyExposure: LegacyExposureSummaryDTO{Scopes: []LegacyScopeDTO{}, Blockers: []LegacyBlockerDTO{}},
			}
		},
	})
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- hub.WriteWatchNDJSON(ctx, WatchSubscribeOptions{}, pw)
		pw.Close()
	}()
	br := bufio.NewReaderSize(pr, PublicWatchMaxLine+1024)
	line, err := br.ReadBytes('\n')
	cancel()
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > PublicWatchMaxLine {
		t.Fatalf("snapshot_begin line %d bytes exceeds 64 KiB cap", len(line))
	}
	if !bytes.Contains(line, []byte(`"active_gates_truncated":true`)) || !bytes.Contains(line, []byte(`"degradation_warnings_truncated":true`)) {
		t.Fatalf("expected deterministic truncation flags in trimmed snapshot_begin")
	}
}

func TestL6CoordinatorWindowGuardMultiArrivalAndCancelledDraining(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	coord := NewL6Coordinator(clock)
	runID := "0123456789abcdef0123456789abcdef"

	// 1. Fails closed when remaining diagnostic window < dialTimeout + 1s.
	if _, err := coord.Register("Build.", 22, runID, "daily", 5*time.Second, 5500*time.Millisecond); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("expected ErrWindowClosed when remaining < dialTimeout+1s, got %v", err)
	}

	// 2. Register with sufficient window; EVERY matching arrival while active receives diagnosticRunID.
	handle, err := coord.Register("Build.", 22, runID, "daily", 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	corr1, err := coord.Arrival(t.Context(), "build", 22)
	if err != nil || corr1.DiagnosticRunID != runID || corr1.RouteRef != "daily" {
		t.Fatalf("first arrival failed: %+v %v", corr1, err)
	}
	// Second arrival (e.g. real L6 after ordinary-first) MUST ALSO get diagnosticRunID (never single-use consumed!).
	corr2, err := coord.Arrival(t.Context(), "BUILD.", 22)
	if err != nil || corr2.DiagnosticRunID != runID {
		t.Fatalf("second arrival did not receive diagnosticRunID: %+v %v", corr2, err)
	}
	if handle.BridgeArrivals() != 2 {
		t.Fatalf("bridge_arrivals = %d, want 2", handle.BridgeArrivals())
	}

	// 3. Cancel transitions to cancelled_draining for the ENTIRE drainBound = dialTimeout + 1s (6s),
	//    NEVER releasing early on the first rejected arrival!
	coord.Cancel(runID, "l6_cancelled_timeout")
	for i := range 4 {
		advance(time.Second)
		if _, err := coord.Arrival(t.Context(), "build", 22); !errors.Is(err, ErrL6CancelledDraining) {
			t.Fatalf("retry %d during drain was NOT rejected: %v", i+1, err)
		}
	}
	if handle.RejectedDuringDrain() != 4 || !handle.IsDraining() {
		t.Fatalf("draining state mismatch: rejected=%d draining=%v", handle.RejectedDuringDrain(), handle.IsDraining())
	}
	// Even calling Complete during drain MUST NOT release early!
	coord.Complete(runID)
	advance(time.Second) // t = +5s (< 6s drainBound)
	if _, err := coord.Arrival(t.Context(), "build", 22); !errors.Is(err, ErrL6CancelledDraining) {
		t.Fatalf("Complete released cancelled_draining early: %v", err)
	}
	// After full 6s drainBound elapses, ordinary arrivals pass cleanly without diagnosticRunID.
	advance(2 * time.Second)
	corrAfter, err := coord.Arrival(t.Context(), "build", 22)
	if err != nil || corrAfter.DiagnosticRunID != "" {
		t.Fatalf("after drain expired expected ordinary pass-through, got %+v %v", corrAfter, err)
	}
}

func TestL6AttributionTwoMilestonesBypassAndAmbiguity(t *testing.T) {
	localAddr := netip.MustParseAddrPort("127.0.0.1:44123")

	t.Run("attributed_ring_both_milestones", func(t *testing.T) {
		coord := NewL6Coordinator(nil)
		runID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		h, err := coord.Register("100.64.0.2", 22, runID, "daily", 200*time.Millisecond, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		corr, err := coord.Arrival(t.Context(), "100.64.0.2", 22)
		if err != nil {
			t.Fatal(err)
		}
		var polls atomic.Int32
		go func() {
			time.Sleep(15 * time.Millisecond)
			corr.Connected() // Milestone 1!
		}()
		res := coord.AwaitAttribution(t.Context(), h, L6AttributionOptions{
			LocalClientAddr:      localAddr,
			CoreIdentityVerified: true,
			PollInterval:         5 * time.Millisecond,
			Milestone2Window:     200 * time.Millisecond,
			FetchConnections: func(context.Context) ([]L6Connection, error) {
				if polls.Add(1) < 2 {
					return nil, nil // Simulate NewTCPTracker registration delay after Milestone 1.
				}
				return []L6Connection{{
					ID: "conn-1", Network: "tcp", SourceIP: "127.0.0.1", SourcePort: 44123,
					DestinationIP: "100.64.0.2", DestinationPort: 22, Chains: []string{"hoopa-ring-default"},
				}}, nil
			},
		})
		if res.Status != "attributed" || res.State != "ring" || res.Code != nil || res.BridgeArrivals != 1 {
			t.Fatalf("expected attributed/ring, got %+v", res)
		}
	})

	t.Run("ordinary_first_concurrent_arrival_fails_closed_ambiguous", func(t *testing.T) {
		coord := NewL6Coordinator(nil)
		runID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		h, err := coord.Register("100.64.0.2", 22, runID, "daily", 200*time.Millisecond, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// Ordinary-first + real L6 both arrive!
		c1, _ := coord.Arrival(t.Context(), "100.64.0.2", 22)
		c2, _ := coord.Arrival(t.Context(), "100.64.0.2", 22)
		c1.Connected()
		c2.Connected()
		res := coord.AwaitAttribution(t.Context(), h, L6AttributionOptions{
			LocalClientAddr:      localAddr,
			CoreIdentityVerified: true,
			PollInterval:         5 * time.Millisecond,
			Milestone2Window:     100 * time.Millisecond,
			FetchConnections: func(context.Context) ([]L6Connection, error) {
				return []L6Connection{{
					ID: "conn-2", Network: "tcp", SourceIP: "127.0.0.1", SourcePort: 44123,
					DestinationIP: "100.64.0.2", DestinationPort: 22, Chains: []string{"hoopa-ring-default"},
				}}, nil
			},
		})
		if res.Status != "unknown" || res.State != "client_path_unknown" || res.Code == nil || *res.Code != "l6_attribution_ambiguous" {
			t.Fatalf("expected l6_attribution_ambiguous for bridge_arrivals==2, got %+v", res)
		}
	})

	t.Run("missing_milestone1_detects_direct_bypass", func(t *testing.T) {
		coord := NewL6Coordinator(nil)
		runID := "cccccccccccccccccccccccccccccccc"
		h, err := coord.Register("100.64.0.2", 22, runID, "daily", 60*time.Millisecond, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		res := coord.AwaitAttribution(t.Context(), h, L6AttributionOptions{
			LocalClientAddr:      localAddr,
			CoreIdentityVerified: true,
			PollInterval:         5 * time.Millisecond,
			Milestone2Window:     100 * time.Millisecond,
			FetchConnections: func(context.Context) ([]L6Connection, error) {
				return []L6Connection{{
					ID: "conn-bypass", Network: "tcp", SourceIP: "127.0.0.1", SourcePort: 44123,
					DestinationIP: "100.64.0.2", DestinationPort: 22, Chains: []string{"DIRECT"},
				}}, nil
			},
		})
		if res.Status != "mismatch" || res.State != "bypass" || res.Code == nil || *res.Code != "route_bypass" {
			t.Fatalf("expected mismatch/bypass, got %+v", res)
		}
	})

	t.Run("cancelled_timeout_closes_socket_and_arms_drain", func(t *testing.T) {
		coord := NewL6Coordinator(nil)
		runID := "dddddddddddddddddddddddddddddddd"
		h, err := coord.Register("100.64.0.2", 22, runID, "daily", 40*time.Millisecond, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		var socketClosed atomic.Bool
		res := coord.AwaitAttribution(t.Context(), h, L6AttributionOptions{
			LocalClientAddr:      localAddr,
			CoreIdentityVerified: true,
			PollInterval:         5 * time.Millisecond,
			Milestone2Window:     30 * time.Millisecond,
			CloseClientSocket:    func() { socketClosed.Store(true) },
			FetchConnections:     func(context.Context) ([]L6Connection, error) { return nil, nil },
		})
		if res.Status != "unknown" || res.State != "client_path_unknown" || res.Code == nil || *res.Code != "l6_cancelled_timeout" || !socketClosed.Load() || !h.IsDraining() {
			t.Fatalf("expected l6_cancelled_timeout with closed socket and armed drain, got %+v closed=%v draining=%v", res, socketClosed.Load(), h.IsDraining())
		}
	})
}

func TestBridgeSetArrivalWithL6Coordinator(t *testing.T) {
	coord := NewL6Coordinator(nil)
	runID := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	var seenRunID atomic.Value
	b := testBridge(t, BridgeOptions{
		Dial: func(ctx context.Context, _ string, _ uint16, _ string) (net.Conn, error) {
			seenRunID.Store(ctx.Value(bridgeContext{}).(bridgeRequest).diagnosticRunID)
			a, z := net.Pipe()
			go func() { defer z.Close(); _, _ = io.Copy(z, z) }()
			return a, nil
		},
	})
	b.SetArrival(coord.Arrival)

	h, err := coord.Register("build", 22, runID, "daily", 500*time.Millisecond, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c := authClient(t, b, false)
	bridgeExchange(t, c, domainConnect("build"), socksReply(0))
	select {
	case <-h.Milestone1Ch():
	case <-time.After(time.Second):
		t.Fatal("Milestone 1 did not fire after bridge 101/SOCKS5 0x00")
	}
	if got, _ := seenRunID.Load().(string); got != runID {
		t.Fatalf("bridge did not pass diagnosticRunID=%q, got %q", runID, got)
	}

	// Cancel -> bridge MUST reject subsequent arrivals with SOCKS failure without dialing.
	coord.Cancel(runID, "l6_cancelled_timeout")
	seenRunID.Store("")
	bridgeExchange(t, authClient(t, b, false), domainConnect("build"), socksReply(2))
	if got, _ := seenRunID.Load().(string); got != "" {
		t.Fatalf("draining bridge dialed plugin with runID=%q", got)
	}
	if h.RejectedDuringDrain() != 1 {
		t.Fatalf("expected 1 rejected arrival during drain, got %d", h.RejectedDuringDrain())
	}
}
