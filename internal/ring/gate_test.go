package ring

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func gateOptions() GateOptions {
	cfg := store.DefaultRingConfig().Inbound
	cfg.AllowPeers = []string{"alice", "bob"}
	cfg.WarnBefore = 5 * time.Minute
	return GateOptions{
		Config: cfg, Generation: 7, Clock: virtualClock{time.Now()},
		Ports:   PortReservationInput{ControlAPIPort: 9111, MihomoControllerPort: 9112},
		Bounds:  GateBounds{InboundDeadline: time.Now().Add(3 * time.Hour), SessionDeadline: time.Now().Add(4 * time.Hour)},
		Publish: func(_ context.Context, _ uint64, _ []uint16, _ []wire.Lease) error { return nil },
	}
}

func newTestGates(t *testing.T, o GateOptions) *GateRegistry {
	t.Helper()
	r, err := NewGateRegistry(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testGateOpen(t *testing.T, r *GateRegistry, ttl time.Duration) RingInboundLease {
	t.Helper()
	l, err := r.Open(t.Context(), GateOpenRequest{Name: "ssh", Target: "127.0.0.1:22", ListenPort: 2222, TTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestGateSourceIntersection(t *testing.T) {
	o := gateOptions()
	o.Config.Presets["ssh"] = store.RingPreset{Target: "[::1]:22", Port: 2222, TTL: 10 * time.Minute,
		RingSources: store.RingSources{AllowPeers: []string{"alice", "chris"}, AllowTags: []string{"tag:ops"}}}
	r := newTestGates(t, o)
	defer r.Reset()
	req := GateOpenRequest{Name: "ssh", Invocation: store.RingSources{AllowTags: []string{"tag:local"}}}
	l, err := r.Open(t.Context(), req)
	if err != nil || l.PresetRef != "ssh" || l.ListenPort != 2222 || l.RequestedExpiresAt.Sub(l.OpenedAt) != 10*time.Minute {
		t.Fatal(l, err)
	}
	for _, tc := range []struct {
		peer  string
		tags  []string
		allow bool
	}{
		{"alice", []string{"tag:local"}, true}, {"alice", nil, false}, {"bob", []string{"tag:local"}, false},
		{"bob", []string{"tag:ops", "tag:local"}, true}, {"chris", []string{"tag:local"}, false}, {"", []string{"tag:local", "tag:ops"}, false},
	} {
		if got := GateSourceAllowed(l.SourceFilters, tc.peer, tc.tags); got != tc.allow {
			t.Errorf("%+v got %t", tc, got)
		}
	}
	l.SourceFilters[0].Peers[0] = "mallory"
	copy, err := r.Lookup(GateRef{Name: "ssh"})
	if err != nil || copy.SourceFilters[0].Peers[0] != "alice" {
		t.Fatal("mutable lease escaped", err)
	}
	if _, err = r.Close(t.Context(), GateRef{LeaseID: l.LeaseID}); err != nil {
		t.Fatal(err)
	}
	req.Target = "127.0.0.1:22"
	if _, err = r.Open(t.Context(), req); !errors.Is(err, ErrValidation) {
		t.Fatal("preset override", err)
	}
	req.Target = ""
	req.Invocation = store.RingSources{AllowPeers: []string{}}
	if _, err = r.Open(t.Context(), req); !errors.Is(err, ErrValidation) {
		t.Fatal("empty invocation", err)
	}
	if _, err = gateFilters(store.RingSources{}, store.RingSources{}, store.RingSources{}); !errors.Is(err, ErrValidation) {
		t.Fatal("all omitted", err)
	}
}

func TestGateReservedPortUnion(t *testing.T) {
	in := PortReservationInput{ControlAPIPort: 1, MihomoControllerPort: 2, RouteListenerPorts: []uint16{3, 4, 4, 0}, TLSBridgePort: 5,
		NodeUDPPort: 6, RelayPort: 7, GateListenPorts: []uint16{8, 9}, Reserved: []uint16{10, 1}}
	denied := ComputeDeniedTargets(in)
	if !slices.Equal(denied, []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}) {
		t.Fatal(denied)
	}
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		for _, port := range denied {
			if _, err := ValidateGateTarget(fmt.Sprintf("%s:%d", host, port), denied); !errors.Is(err, ErrReservedPort) {
				t.Fatal(host, port, err)
			}
		}
		if ap, err := ValidateGateTarget(host+":22", denied); err != nil || ap.Port() != 22 {
			t.Fatal(ap, err)
		}
	}
	for _, target := range []string{"127.0.0.2:22", "localhost:22", "[::ffff:127.0.0.1]:22", "[::1%lo]:22", "127.0.0.1:0", "127.0.0.1:022", "0.0.0.0:22", "[::]:22", "192.0.2.1:22"} {
		if _, err := ValidateGateTarget(target, denied); !errors.Is(err, ErrReservedPort) {
			t.Fatal(target, err)
		}
	}
	o := gateOptions()
	r := newTestGates(t, o)
	defer r.Reset()
	l := testGateOpen(t, r, time.Hour)
	for _, req := range []GateOpenRequest{
		{Name: "chain", Target: "[::1]:2222", ListenPort: 2223},
		{Name: "reverse", Target: "[::1]:23", ListenPort: 22},
		{Name: "self", Target: "127.0.0.1:23", ListenPort: 23},
	} {
		if _, err := r.Open(t.Context(), req); !errors.Is(err, ErrReservedPort) {
			t.Fatal(req, err)
		}
	}
	o.Ports.Reserved = []uint16{22}
	if err := r.Tighten(t.Context(), o.Bounds, o.Config.MaxTTL, o.Ports); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Lookup(GateRef{LeaseID: l.LeaseID}); err != ErrLeaseNotFound {
		t.Fatal(err)
	}
}

func TestGateTightenNoOpSkipsPublish(t *testing.T) {
	o := gateOptions()
	publishes := 0
	o.Publish = func(_ context.Context, _ uint64, _ []uint16, _ []wire.Lease) error {
		publishes++
		return nil
	}
	r := newTestGates(t, o)
	defer r.Reset()
	_ = testGateOpen(t, r, 10*time.Minute)
	if publishes != 1 {
		t.Fatalf("open publish count = %d, want 1", publishes)
	}
	// Calling Tighten with unchanged bounds, maxTTL, and reserved ports MUST be a no-op.
	if err := r.Tighten(t.Context(), o.Bounds, o.Config.MaxTTL, o.Ports); err != nil {
		t.Fatalf("no-op Tighten failed: %v", err)
	}
	if publishes != 1 {
		t.Fatalf("no-op Tighten triggered spurious publish: count = %d, want 1", publishes)
	}
}

func TestGateCASAndReopen(t *testing.T) {
	o := gateOptions()
	generation := o.Generation
	o.Publish = func(_ context.Context, g uint64, denied []uint16, leases []wire.Lease) error {
		if g != generation {
			return ErrGeneration
		}
		if len(leases) > 0 && !slices.Contains(denied, leases[0].ListenPort) {
			return ErrReservedPort
		}
		generation++
		return nil
	}
	r := newTestGates(t, o)
	defer r.Reset()
	first := testGateOpen(t, r, 10*time.Minute)
	if raw, err := hex.DecodeString(first.LeaseID); err != nil || len(raw) != 16 || first.LeaseRevision != 1 {
		t.Fatal(first)
	}
	for _, ref := range []GateRef{{Name: "ssh"}, {LeaseID: first.LeaseID}, {Name: "ssh", LeaseID: first.LeaseID}} {
		l, err := r.Lookup(ref)
		if err != nil || l.LeaseID != first.LeaseID || l.LeaseRevision != 1 {
			t.Fatal(l, err)
		}
		if _, err = r.Extend(t.Context(), ref, time.Hour); err != ErrLeaseRevisionMismatch {
			t.Fatal(err)
		}
	}
	ref := GateRef{Name: "ssh", LeaseID: first.LeaseID, ExpectedLeaseRevision: &first.LeaseRevision}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Go(func() { _, err := r.Extend(t.Context(), ref, 30*time.Minute); results <- err })
	}
	wg.Wait()
	close(results)
	var successes int
	for err := range results {
		if err == nil {
			successes++
		} else if err != ErrLeaseRevisionMismatch {
			t.Fatal(err)
		}
	}
	if successes != 1 || generation != 9 {
		t.Fatal(successes, generation)
	}
	if _, err := r.Close(t.Context(), ref); err != ErrLeaseRevisionMismatch {
		t.Fatal(err)
	}
	extended, err := r.Extend(t.Context(), GateRef{Name: "ssh", ExpectedLeaseRevision: new(uint64(2))}, time.Hour)
	if err != nil || extended.LeaseRevision != 3 || extended.LeaseGeneration != 10 {
		t.Fatal(extended, err)
	}
	ref.ExpectedLeaseRevision = nil
	closed, err := r.Close(t.Context(), ref)
	if err != nil || closed.State != "closed" {
		t.Fatal(closed, err)
	}
	second := testGateOpen(t, r, time.Hour)
	if second.LeaseID == first.LeaseID || second.LeaseRevision != 1 {
		t.Fatal(second)
	}
	if _, err = r.Close(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Lookup(ref); err != ErrLeaseNotFound {
		t.Fatal(err)
	}
	ref.ExpectedLeaseRevision = &first.LeaseRevision
	if _, err = r.Extend(t.Context(), ref, 2*time.Hour); err != ErrLeaseNotFound {
		t.Fatal(err)
	}
	got, err := r.Lookup(GateRef{Name: "ssh"})
	if err != nil || got.LeaseID != second.LeaseID || got.LeaseRevision != 1 {
		t.Fatal(got, err)
	}
}

func TestGateDeadlineCaps(t *testing.T) {
	for _, reason := range []string{"inbound_deadline", "session_deadline", "window_end", "identity_expiry", "max_ttl", ""} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := gateOptions()
				end := time.Now().Add(10 * time.Minute)
				o.Bounds.SessionDeadline = time.Now().Add(time.Hour)
				switch reason {
				case "inbound_deadline":
					o.Bounds.InboundDeadline = end
				case "session_deadline":
					o.Bounds.SessionDeadline = end
				case "window_end":
					o.Bounds.WindowEnd = end
				case "identity_expiry":
					o.Bounds.IdentityExpiry = end
				case "max_ttl":
					o.Config.MaxTTL = 10 * time.Minute
				default:
					end = time.Now().Add(30 * time.Minute)
				}
				r := newTestGates(t, o)
				defer r.Reset()
				l := testGateOpen(t, r, 30*time.Minute)
				if l.ShortenedBy != reason || !l.ExpiresAt.Equal(end) || l.TTLMS != uint64(end.Sub(time.Now()).Milliseconds()) ||
					l.RequestedExpiresAt.Sub(l.OpenedAt) != 30*time.Minute || l.NotAfterUnixMS != uint64(end.UnixMilli()) {
					t.Fatal(l)
				}
				if _, err := r.Close(t.Context(), GateRef{LeaseID: l.LeaseID}); err != nil {
					t.Fatal(err)
				}
				l = testGateOpen(t, r, 3*time.Minute)
				time.Sleep(time.Minute)
				updated, err := r.Extend(t.Context(), GateRef{LeaseID: l.LeaseID, ExpectedLeaseRevision: &l.LeaseRevision}, 30*time.Minute)
				if reason == "" {
					end = end.Add(time.Minute)
				}
				if err != nil || updated.ShortenedBy != reason || !updated.ExpiresAt.Equal(end) {
					t.Fatal(updated, err)
				}
			})
		})
	}
}

func TestGateWarningTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := gateOptions()
		var warnings, expired []RingInboundLease
		o.OnExpiring = func(l RingInboundLease) { warnings = append(warnings, l) }
		o.OnExpired = func(l RingInboundLease) { expired = append(expired, l) }
		r := newTestGates(t, o)
		defer r.Reset()
		advance := func(d time.Duration, count int) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if len(warnings) != count {
				t.Fatal(time.Now(), warnings)
			}
		}
		short := testGateOpen(t, r, 5*time.Minute)
		if len(warnings) != 1 || warnings[0].LeaseID != short.LeaseID {
			t.Fatal(warnings)
		}
		advance(5*time.Minute, 1)
		if len(expired) != 1 || expired[0].State != "expired" {
			t.Fatal(expired)
		}
		l := testGateOpen(t, r, 10*time.Minute)
		advance(4*time.Minute, 1)
		l, err := r.Extend(t.Context(), GateRef{Name: l.GateName, ExpectedLeaseRevision: &l.LeaseRevision}, 15*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		advance(time.Minute, 1)
		r.tick(l.LeaseID, 1)
		advance(9*time.Minute, 2)
		if warnings[1].LeaseRevision != 2 {
			t.Fatal(warnings)
		}
		o.Bounds.InboundDeadline = time.Now().Add(3 * time.Minute)
		if err = r.Tighten(t.Context(), o.Bounds, o.Config.MaxTTL, o.Ports); err != nil {
			t.Fatal(err)
		}
		if len(warnings) != 3 || warnings[2].LeaseRevision != 3 {
			t.Fatal(warnings)
		}
		advance(3*time.Minute, 3)
		if len(expired) != 2 {
			t.Fatal(expired)
		}
	})
}

func TestGateWarningCancelAndReplace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := gateOptions()
		var warnings []RingInboundLease
		o.OnExpiring = func(l RingInboundLease) { warnings = append(warnings, l) }
		r := newTestGates(t, o)
		defer r.Reset()
		l := testGateOpen(t, r, 10*time.Minute)
		if _, err := r.Close(t.Context(), GateRef{LeaseID: l.LeaseID}); err != nil {
			t.Fatal(err)
		}
		reopened := testGateOpen(t, r, 30*time.Minute)
		r.tick(l.LeaseID, l.LeaseRevision)
		o.Bounds.WindowEnd = time.Now().Add(15 * time.Minute)
		if err := r.Tighten(t.Context(), o.Bounds, o.Config.MaxTTL, o.Ports); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if len(warnings) != 1 || warnings[0].LeaseID != reopened.LeaseID || warnings[0].LeaseRevision != 2 {
			t.Fatal(warnings)
		}
		r.Reset()
		time.Sleep(time.Hour)
		synctest.Wait()
		if len(warnings) != 1 {
			t.Fatal(warnings)
		}
	})
}

func TestGatePolicySnapshot(t *testing.T) {
	o := gateOptions()
	r := newTestGates(t, o)
	defer r.Reset()
	for i := range 65 {
		_, err := r.Open(t.Context(), GateOpenRequest{Name: fmt.Sprintf("gate%d", i), Target: "[::1]:22", ListenPort: uint16(2000 + i)})
		if i < 64 && err != nil || i == 64 && err != ErrLeaseConflict {
			t.Fatal(i, err)
		}
	}
	leases, err := r.ActiveLeases()
	if err != nil || len(leases) != 64 || !slices.IsSortedFunc(leases, func(a, b wire.Lease) int { return strings.Compare(a.LeaseID, b.LeaseID) }) {
		t.Fatal(len(leases), err)
	}
}

// The shared fixture has no listeners. Supply the plugin's binding receipts
// so the real manager verifies the complete Gate transaction on each edit.
type gateTransport struct{ *testPlugin }

func (f gateTransport) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	ack, err := f.testPlugin.PolicyCommit(ctx, req)
	for _, l := range f.last.Policy.Inbound.ActiveLeases {
		ack.Bindings.ListenPorts = append(ack.Bindings.ListenPorts, l.ListenPort)
	}
	return ack, err
}

func (f gateTransport) PolicyRevoke(ctx context.Context, req wire.RevokeRequest) (wire.RevokeResponse, error) {
	ack, err := f.testPlugin.PolicyRevoke(ctx, req)
	for _, l := range f.last.Policy.Inbound.ActiveLeases {
		if req.Keep.Inbound && !slices.Contains(req.RemoveLeaseIDs, l.LeaseID) {
			ack.Bindings.ListenPorts = append(ack.Bindings.ListenPorts, l.ListenPort)
		}
	}
	return ack, err
}

func TestGateManagerPublication(t *testing.T) {
	m, f, p := ringFixture(t)
	f.c.PluginTransport = gateTransport{f}
	o := gateOptions()
	p.Inbound = wire.Inbound{Enabled: true, Deadline: &p.Deadline, GlobalSourceFilter: wire.SourceFilter{State: "restricted", Peers: o.Config.AllowPeers}}
	startFixture(t, m, p)
	if err := m.Apply(t.Context(), "initial", 1, p); err != nil {
		t.Fatal(err)
	}
	r := m.gates
	stale := newTestGates(t, o)
	if r == nil {
		t.Fatal("missing registry")
	}
	ctx := withGatePublishMeta(t.Context(), gatePublishMeta{registry: stale, noGenCAS: true})
	if err := m.PublishGates(ctx, 2, nil, nil); !errors.Is(err, ErrStopped) {
		t.Fatal("a detached registry published into the new instance", err)
	}
	l := testGateOpen(t, r, 10*time.Minute)
	state := m.Snapshot()
	if state.AuthGeneration != 3 || len(state.Inbound.ActiveLeases) != 1 || state.Inbound.ActiveLeases[0].LeaseID != l.LeaseID {
		t.Fatal(state)
	}
	l, err := r.Extend(t.Context(), GateRef{LeaseID: l.LeaseID, ExpectedLeaseRevision: &l.LeaseRevision}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	next := m.Snapshot()
	if next.AuthGeneration != 4 || next.PolicyHash == state.PolicyHash || !f.revoke.Keep.Inbound || next.Inbound.ActiveLeases[0].LeaseRevision != 2 {
		t.Fatal(next)
	}
	if _, err = r.Close(t.Context(), GateRef{LeaseID: l.LeaseID}); err != nil {
		t.Fatal(err)
	}
	final := m.Snapshot()
	if final.AuthGeneration != 5 || len(final.Inbound.ActiveLeases) != 0 || !slices.Equal(f.revoke.RemoveLeaseIDs, []string{l.LeaseID}) {
		t.Fatal(final)
	}
}

func TestGateAutonomousExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := gateOptions()
		o.OnExpiring = func(RingInboundLease) { t.Error("late warning") }
		var expired RingInboundLease
		o.OnExpired = func(l RingInboundLease) { expired = l }
		r := newTestGates(t, o)
		defer r.Reset()
		l := testGateOpen(t, r, time.Hour)
		update := wire.GateUpdate{LeaseID: l.LeaseID, LeaseRevision: l.LeaseRevision, GateName: l.GateName, ListenPort: l.ListenPort, Target: l.Target,
			State: "open", ActiveConnections: 1, Counts: wire.GateCounts{Accepted: 2, Allowed: 1, RejectedByCode: map[string]uint64{"denied": 1}}}
		if err := r.ObserveGate(l.LeaseGeneration, update); err != nil {
			t.Fatal(err)
		}
		update.Counts.RejectedByCode["denied"] = 10
		got, err := r.Lookup(GateRef{LeaseID: l.LeaseID})
		if err != nil || got.ActiveConnections != 1 || got.Statistics.RejectedByCode["denied"] != 1 {
			t.Fatal(got, err)
		}
		update.State = "expired"
		update.ActiveConnections = 0
		if err := r.ObserveGate(l.LeaseGeneration-1, update); err != ErrGeneration {
			t.Fatal(err)
		}
		if err := r.ObserveGate(l.LeaseGeneration, update); err != nil {
			t.Fatal(err)
		}
		if expired.State != "expired" || expired.LeaseID != l.LeaseID {
			t.Fatal(expired)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if leases, err := r.ActiveLeases(); err != nil || len(leases) != 0 {
			t.Fatal(leases, err)
		}
	})
}
