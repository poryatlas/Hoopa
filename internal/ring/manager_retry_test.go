package ring

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type retryTestPluginStateful struct {
	mu         sync.Mutex
	c          *child
	prepared   wire.Policy
	pending    wire.PrepareRequest
	listeners  []wire.Lease
	generation uint64
	effective  wire.Capabilities
	once       sync.Once
	killed     atomic.Bool
}

func (f *retryTestPluginStateful) Up(context.Context, uint64, wire.UpRequest) (wire.UpResponse, error) {
	return wire.UpResponse{BackendState: "running"}, nil
}

func (f *retryTestPluginStateful) PolicyRevoke(_ context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = wire.PrepareRequest{}
	f.effective = r.Keep
	f.generation = r.AuthGeneration
	f.listeners = slices.DeleteFunc(f.listeners, func(l wire.Lease) bool {
		return r.Terminate || !r.Keep.Inbound || slices.Contains(r.RemoveLeaseIDs, l.LeaseID)
	})
	ack := wire.RevokeResponse{Effective: r.Keep, PolicyHash: r.PolicyHash}
	for _, l := range f.listeners {
		ack.Bindings.ListenPorts = append(ack.Bindings.ListenPorts, l.ListenPort)
	}
	return ack, nil
}

func (f *retryTestPluginStateful) PolicyPrepare(_ context.Context, r wire.PrepareRequest) (wire.PrepareResponse, error) {
	f.mu.Lock()
	f.prepared = r.Policy
	f.pending = r
	f.mu.Unlock()
	return wire.PrepareResponse{
		InstanceID:     f.c.id,
		State:          "READY",
		AuthGeneration: r.AuthGeneration,
		Deadline:       r.Policy.Deadline,
		Prepared:       vector(r.Policy),
		PolicyHash:     r.PolicyHash,
	}, nil
}

func (f *retryTestPluginStateful) PolicyCommit(_ context.Context, r wire.CommitRequest) (wire.CommitResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.c.exited() || f.pending.AuthGeneration != r.AuthGeneration || f.pending.PolicyHash != r.PolicyHash {
		return wire.CommitResponse{}, errors.New("no matching prepared policy")
	}
	p := f.prepared
	f.pending = wire.PrepareRequest{}
	f.effective = vector(p)
	f.generation = r.AuthGeneration
	f.listeners = slices.Clone(p.Inbound.ActiveLeases)
	return wire.CommitResponse{
		InstanceID:          f.c.id,
		AuthGeneration:      r.AuthGeneration,
		PolicyHash:          r.PolicyHash,
		Effective:           vector(p),
		Deadline:            p.Deadline,
		CapabilityDeadlines: wire.CapabilityDeadlines{Outbound: p.Outbound.Deadline, Inbound: p.Inbound.Deadline, Relay: p.Relay.Deadline},
	}, nil
}

func (f *retryTestPluginStateful) InboundList(_ context.Context, generation uint64, _ wire.Page) (wire.InboundListResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.c.exited() {
		return wire.InboundListResponse{}, nil
	}
	if generation != 0 && generation != f.generation {
		return wire.InboundListResponse{}, ErrGeneration
	}
	var page wire.InboundListResponse
	for _, l := range f.listeners {
		page.Items = append(page.Items, wire.Gate{
			LeaseID: l.LeaseID, LeaseRevision: l.LeaseRevision, GateName: l.GateName, State: "open",
			Target: l.Target, ListenPort: l.ListenPort, ExpiresAtUnixMS: l.NotAfterUnixMS,
		})
	}
	return page, nil
}

func (f *retryTestPluginStateful) Status(context.Context, uint64, bool) (wire.StatusResponse, error) {
	f.mu.Lock()
	eff := f.effective
	f.mu.Unlock()
	match := true
	return wire.StatusResponse{
		BackendState:          "running",
		IdentityMatch:         &match,
		Effective:             eff,
		ObservationGeneration: 17,
		SelfStableID:          "self",
		NodeKeyHash:           store.SHA256Hex([]byte("test")),
		TailnetID:             "tn",
		MagicDNSSuffix:        "lab.ts.net",
	}, nil
}

func (f *retryTestPluginStateful) Renew(_ context.Context, r wire.RenewRequest) (wire.RenewResponse, error) {
	return wire.RenewResponse{AcceptedHeartbeatSeq: r.HeartbeatSeq, Challenge: r.Challenge, EffectiveNotAfterUnixMS: r.NotAfterUnixMS}, nil
}

func (f *retryTestPluginStateful) Shutdown(context.Context, uint64, wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	return wire.ShutdownResponse{Closing: true}, nil
}

func (f *retryTestPluginStateful) Close() { f.once.Do(func() { close(f.c.done) }) }

func (f *retryTestPluginStateful) crash() { f.Close() }

func newRetryFixture(t *testing.T, ringYAML string, backoffs []time.Duration) (*Manager, *retryTestPluginStateful) {
	t.Helper()
	p, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if ringYAML != "" {
		if err := os.WriteFile(p.RingConfigPath(), []byte(ringYAML), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := store.OpenRoot(p.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s, err := store.InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	err = s.BindTailnet(store.RingTailnetBinding{
		TailnetID:      "tn",
		MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash:    store.SHA256Hex([]byte("test")),
		StableID:       "self",
		IdentityMode:   "persistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	m, err := NewManager(p, root, Options{Clock: virtualClock{time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })

	if !slices.Equal(m.retryBackoffs, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Fatalf("default retryBackoffs = %v, want [1s 2s 4s]", m.retryBackoffs)
	}
	m.retryBackoffs = backoffs

	initial := &retryTestPluginStateful{}
	initial.c = &child{
		PluginTransport: initial,
		id:              wire.NewID(),
		done:            make(chan struct{}),
		kill:            func() { initial.killed.Store(true); initial.Close() },
	}
	return m, initial
}

func startPersistentRing(t *testing.T, m *Manager, first *retryTestPluginStateful) {
	t.Helper()
	raw, err := os.ReadFile(m.paths.RingConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	commitRingYAMLForTest(t, m.paths, string(raw), 0)
	var usedFirst atomic.Bool
	m.launch = func(context.Context) (*child, error) {
		if usedFirst.CompareAndSwap(false, true) {
			return first.c, nil
		}
		return nil, io.ErrUnexpectedEOF
	}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: 0, Up: true}); err != nil {
		t.Fatalf("initial persistent up failed: %v", err)
	}
	if snap := m.Snapshot(); snap.Phase != "ready" || !snap.Effective.Outbound {
		t.Fatalf("expected ready outbound state, got %+v", snap)
	}
}

func TestManagerBoundedRestartRetries(t *testing.T) {
	const ringYAML = "schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
	backoffs := []time.Duration{30 * time.Millisecond, 90 * time.Millisecond, 270 * time.Millisecond}
	m, initial := newRetryFixture(t, ringYAML, backoffs)
	startPersistentRing(t, m, initial)

	type attempt struct {
		at  time.Time
		gen uint64
	}
	attempts := make(chan attempt, 10)
	m.launch = func(context.Context) (*child, error) {
		attempts <- attempt{at: time.Now(), gen: m.Snapshot().AuthGeneration}
		return nil, io.ErrUnexpectedEOF
	}

	crashAt := time.Now()
	initial.crash()

	var got []attempt
	for i := range 3 {
		select {
		case a := <-attempts:
			got = append(got, a)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for retry attempt %d", i+1)
		}
	}
	// Verify strictly increasing auth_generation and no 4th attempt after 3 failures.
	for i := 1; i < len(got); i++ {
		if got[i].gen <= got[i-1].gen {
			t.Fatalf("auth_generation did not advance strictly: %+v", got)
		}
	}
	if got[0].at.Sub(crashAt) < 15*time.Millisecond {
		t.Fatalf("first retry fired too early: %v", got[0].at.Sub(crashAt))
	}
	if got[2].at.Sub(got[1].at) < got[1].at.Sub(got[0].at) {
		t.Fatalf("backoff did not increase: d1=%v d2=%v", got[1].at.Sub(got[0].at), got[2].at.Sub(got[1].at))
	}
	select {
	case extra := <-attempts:
		t.Fatalf("unexpected 4th retry attempt: %+v", extra)
	case <-time.After(250 * time.Millisecond):
	}
}

func TestManagerRetryRecoveryResetsCounter(t *testing.T) {
	const ringYAML = "schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
	backoffs := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond}
	m, initial := newRetryFixture(t, ringYAML, backoffs)
	startPersistentRing(t, m, initial)
	initialID := initial.c.id

	var launchCount atomic.Int32
	recovered := make(chan *retryTestPluginStateful, 2)
	secondWaveAttempts := make(chan struct{}, 10)

	m.launch = func(context.Context) (*child, error) {
		n := launchCount.Add(1)
		if n == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		if n == 2 {
			p := &retryTestPluginStateful{}
			p.c = &child{
				PluginTransport: p,
				id:              wire.NewID(),
				done:            make(chan struct{}),
				kill:            func() { p.killed.Store(true); p.Close() },
			}
			recovered <- p
			return p.c, nil
		}
		// Second crash wave: all 3 retries fail to prove retry counter reset to 0.
		secondWaveAttempts <- struct{}{}
		return nil, io.ErrUnexpectedEOF
	}

	initial.crash()

	var second *retryTestPluginStateful
	select {
	case second = <-recovered:
	case <-time.After(2 * time.Second):
		t.Fatal("attempt 2 did not launch recovery plugin")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := m.Snapshot()
		if snap.Phase == "ready" && snap.InstanceID == second.c.id {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := m.Snapshot()
	if snap.Phase != "ready" || snap.InstanceID != second.c.id || snap.InstanceID == initialID || !snap.Effective.Outbound {
		t.Fatalf("recovery did not publish fresh instance: %+v", snap)
	}

	// Trigger a second unexpected crash: full 3 retries must run again.
	second.crash()
	for i := range 3 {
		select {
		case <-secondWaveAttempts:
		case <-time.After(2 * time.Second):
			t.Fatalf("after recovery reset, missed retry %d of 3", i+1)
		}
	}
	select {
	case <-secondWaveAttempts:
		t.Fatal("unexpected 4th retry after recovery")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestManagerRetryCancelledOnDownAndLockdown(t *testing.T) {
	const ringYAML = "schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
	for _, action := range []string{"down", "lockdown"} {
		t.Run(action, func(t *testing.T) {
			backoffs := []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond}
			m, initial := newRetryFixture(t, ringYAML, backoffs)
			startPersistentRing(t, m, initial)

			var retryLaunched atomic.Int32
			m.launch = func(context.Context) (*child, error) {
				retryLaunched.Add(1)
				return nil, io.ErrUnexpectedEOF
			}

			initial.crash()
			// Wait until Manager.lost has processed the crash and scheduled retry #1.
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				m.mu.Lock()
				scheduled := m.retryTimer != nil
				m.mu.Unlock()
				if scheduled {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}

			if action == "down" {
				if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
					t.Fatalf("Down failed: %v", err)
				}
			} else {
				if _, err := m.Lockdown(t.Context(), wire.NewID()); err != nil {
					t.Fatalf("Lockdown failed: %v", err)
				}
			}

			time.Sleep(320 * time.Millisecond)
			if got := retryLaunched.Load(); got != 0 {
				t.Fatalf("%s did not cancel pending retry: got %d launches", action, got)
			}
		})
	}
}

func TestManagerRetryHaltedByMigrationBlocker(t *testing.T) {
	const ringYAML = "schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
	backoffs := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond}
	m, initial := newRetryFixture(t, ringYAML, backoffs)
	startPersistentRing(t, m, initial)

	var retryLaunched atomic.Int32
	m.launch = func(context.Context) (*child, error) {
		retryLaunched.Add(1)
		return nil, io.ErrUnexpectedEOF
	}
	// Introduce a legacy migration blocker before crash -> must NOT retry.
	if err := os.Mkdir(filepath.Join(m.paths.StateDir, "tailscale"), 0700); err != nil {
		t.Fatal(err)
	}
	initial.crash()
	time.Sleep(150 * time.Millisecond)
	if got := retryLaunched.Load(); got != 0 {
		t.Fatalf("retry launched despite migration blocker: %d", got)
	}
}
