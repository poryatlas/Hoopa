package ring

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type testPlugin struct {
	mu               sync.Mutex
	c                *child
	m                *Manager
	calls            []string
	up               wire.UpRequest
	last             wire.PrepareRequest
	permit           wire.CommitPermit
	revoke           wire.RevokeRequest
	block, lose      string
	entered, release chan struct{}
	once             sync.Once
	killed           atomic.Bool
	dropRenew        atomic.Bool
	launched         atomic.Int32
}

func (f *testPlugin) call(name string, g uint64) error {
	d, err := f.m.disk.Snapshot()
	if err != nil || d.AuthGeneration < g {
		return errors.New("generation not durable")
	}
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
	if f.block == name {
		close(f.entered)
		<-f.release
	}
	if f.lose == name {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func (f *testPlugin) Up(_ context.Context, g uint64, p wire.UpRequest) (wire.UpResponse, error) {
	f.up = p
	return wire.UpResponse{BackendState: "running"}, f.call("up", g)
}
func (f *testPlugin) PolicyRevoke(_ context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	f.mu.Lock()
	f.revoke = r
	f.mu.Unlock()
	return wire.RevokeResponse{Effective: r.Keep, PolicyHash: r.PolicyHash}, f.call("revoke", r.AuthGeneration)
}
func (f *testPlugin) PolicyPrepare(_ context.Context, r wire.PrepareRequest) (wire.PrepareResponse, error) {
	f.mu.Lock()
	f.last = r
	f.mu.Unlock()
	return wire.PrepareResponse{InstanceID: f.c.id, State: "READY", AuthGeneration: r.AuthGeneration, Deadline: r.Policy.Deadline, Prepared: vector(r.Policy), PolicyHash: r.PolicyHash}, f.call("prepare", r.AuthGeneration)
}
func (f *testPlugin) PolicyCommit(_ context.Context, r wire.CommitRequest) (wire.CommitResponse, error) {
	f.mu.Lock()
	f.permit = r.CommitPermit
	p := f.last.Policy
	f.mu.Unlock()
	if _, err := os.Stat(filepath.Join(f.m.paths.RingStateDir(), "commit_intent.json")); err != nil {
		return wire.CommitResponse{}, err
	}
	return wire.CommitResponse{InstanceID: f.c.id, AuthGeneration: r.AuthGeneration, PolicyHash: r.PolicyHash, Effective: vector(p), Deadline: p.Deadline, CapabilityDeadlines: wire.CapabilityDeadlines{Outbound: p.Outbound.Deadline, Inbound: p.Inbound.Deadline, Relay: p.Relay.Deadline}}, f.call("commit", r.AuthGeneration)
}
func (f *testPlugin) Status(_ context.Context, g uint64, _ bool) (wire.StatusResponse, error) {
	f.mu.Lock()
	p := f.last.Policy
	f.mu.Unlock()
	match := true
	return wire.StatusResponse{
		BackendState:          "running",
		IdentityMatch:         &match,
		Effective:             vector(p),
		ObservationGeneration: 17,
		SelfStableID:          "self",
		NodeKeyHash:           store.SHA256Hex([]byte("test")),
		TailnetID:             "tn",
		MagicDNSSuffix:        "lab.ts.net",
	}, f.call("status", g)
}
func (f *testPlugin) Renew(_ context.Context, r wire.RenewRequest) (wire.RenewResponse, error) {
	if f.dropRenew.Load() {
		return wire.RenewResponse{}, io.ErrUnexpectedEOF
	}
	return wire.RenewResponse{AcceptedHeartbeatSeq: r.HeartbeatSeq, Challenge: r.Challenge, EffectiveNotAfterUnixMS: r.NotAfterUnixMS}, nil
}
func (f *testPlugin) Shutdown(_ context.Context, g uint64, _ wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	return wire.ShutdownResponse{Closing: true}, f.call("shutdown", g)
}
func (f *testPlugin) Close() { f.once.Do(func() { close(f.c.done) }) }

func ringFixture(t *testing.T) (*Manager, *testPlugin, wire.Policy) {
	t.Helper()
	p, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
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
	err = s.BindTailnet(store.RingTailnetBinding{TailnetID: "tn", MagicDNSSuffix: "lab.ts.net", NodeKeyHash: store.SHA256Hex([]byte("test")), StableID: "self", IdentityMode: "persistent"})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	m, err := NewManager(p, root, Options{Clock: virtualClock{time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	f := &testPlugin{m: m, entered: make(chan struct{}), release: make(chan struct{})}
	f.c = &child{PluginTransport: f, id: wire.NewID(), done: make(chan struct{}), kill: func() { f.killed.Store(true) }}
	m.launch = func(context.Context) (*child, error) { f.launched.Add(1); return f.c, nil }
	d, _, err := m.clock.ContinuousRoot()
	if err != nil {
		t.Fatal(err)
	}
	policy := wire.Policy{Deadline: d, Outbound: wire.Outbound{Enabled: true, Deadline: &d, PolicyMode: "allowlist", AllowedPeers: []string{"p2", "p1"}, Aliases: map[string]string{}}, Inbound: wire.Inbound{GlobalSourceFilter: wire.SourceFilter{State: "omitted"}}}
	return m, f, policy
}

func startFixture(t *testing.T, m *Manager, p wire.Policy) {
	t.Helper()
	node := store.DefaultRingConfig().Node
	node.UDPPort = 5001
	if err := m.Start(t.Context(), 0, node, p.Deadline); err != nil {
		t.Fatal(err)
	}
}

func TestManagerInterlock(t *testing.T) {
	for _, tc := range []struct{ path, code string }{
		{"config/tailscale.yaml", "legacy_serve_present"}, {"state/tailscale", "legacy_serve_present"}, {"state/gate-pending", "legacy_cleanup_pending"}, {"state/gates", "legacy_serve_unverified"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			m, f, p := ringFixture(t)
			path := filepath.Join(m.paths.Root, tc.path)
			if err := os.MkdirAll(m.paths.ConfigDir, 0700); err != nil {
				t.Fatal(err)
			}
			var err error
			switch tc.path {
			case "state/gates":
				err = os.Symlink("missing", path)
			case "state/tailscale":
				err = os.Mkdir(path, 0700)
			default:
				err = os.WriteFile(path, []byte("{}"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(m.paths.RingStateDir(), "cleanup_receipt.json"), []byte(`{"verified":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			err = m.Start(t.Context(), 0, store.DefaultRingConfig().Node, p.Deadline)
			var blocker *InterlockError
			if !errors.As(err, &blocker) || blocker.Code != tc.code || f.launched.Load() != 0 {
				t.Fatalf("launch %d: %v", f.launched.Load(), err)
			}
			if _, err = m.Down(t.Context(), "down"); err != nil {
				t.Fatal(err)
			}
		})
	}
	m, f, p := ringFixture(t)
	startFixture(t, m, p)
	if err := os.Mkdir(filepath.Join(m.paths.StateDir, "tailscale"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(t.Context(), "grant", 1, p); err == nil || len(f.calls) != 1 {
		t.Fatal("missed interlock on 000 to enabled", err)
	}
}

type testEnd struct{ closed atomic.Bool }

func (e *testEnd) Close() error { e.closed.Store(true); return nil }

func TestManagerAuthorization(t *testing.T) {
	m, f, p := ringFixture(t)
	startFixture(t, m, p)
	if _, err := NewManager(m.paths, m.root, Options{}); err == nil {
		t.Fatal("second supervisor acquired home")
	}
	if f.up.ExpectedMagicDNSSuffix != "lab.ts.net" || f.up.ExpectedTailnet != "tn" || f.up.UDPPort != 5001 || f.up.IdentityDirRef != m.paths.RingIdentityDir() {
		t.Fatal("up did not bind identity")
	}
	if err := m.Apply(t.Context(), "grant", 1, p); err != nil {
		t.Fatal(err)
	}
	s := m.Snapshot()
	if s.Phase != "ready" || s.AuthGeneration != 2 || s.RequestID != "grant" || s.IdentityAndDirectory.DirectoryVersion != 17 || s.Effective != vector(p) || s.Mode != "outbound-only" || s.CommitPermit != nil ||
		!reflect.DeepEqual(f.calls, []string{"up", "revoke", "prepare", "commit", "status"}) || s.PolicyHash != f.revoke.PolicyHash || s.PolicyHash != f.permit.PolicyHash || f.permit.ID == "" {
		t.Fatalf("publication: %+v %v", s, f.calls)
	}
	m.mu.Lock()
	_, err := m.consumeLocked(f.permit)
	m.mu.Unlock()
	if err == nil {
		t.Fatal("permit reused")
	}
	s.Outbound.AllowedPeers[0] = "other"
	if m.Snapshot().Outbound.AllowedPeers[0] != "p1" {
		t.Fatal("mutable snapshot")
	}
	a, b, c, d := &testEnd{}, &testEnd{}, &testEnd{}, &testEnd{}
	survivor, _, err := m.BeginStream(t.Context(), "p1", a)
	if err != nil || survivor.Attach(b) != nil {
		t.Fatal("first stream", err)
	}
	removed, dial, err := m.BeginStream(t.Context(), "p2", c)
	if err != nil || removed.Attach(d) != nil {
		t.Fatal("second stream", err)
	}
	p.Outbound.AllowedPeers = []string{"p1"}
	if err := m.Apply(t.Context(), "narrow", 2, p); err != nil {
		t.Fatal(err)
	}
	if !survivor.Check() || survivor.generation != 3 || a.closed.Load() || b.closed.Load() || removed.Check() || dial.Err() == nil || !c.closed.Load() || !d.closed.Load() || !reflect.DeepEqual(f.revoke.RemovePeers, []string{"p2"}) {
		t.Fatal("incorrect survivor rebind")
	}
	if err := m.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if survivor.Check() || !a.closed.Load() || !b.closed.Load() {
		t.Fatal("shutdown leaked stream")
	}
}

func TestManagerPreemption(t *testing.T) {
	for _, phase := range []string{"prepare", "commit"} {
		t.Run(phase, func(t *testing.T) {
			m, f, p := ringFixture(t)
			f.block = phase
			startFixture(t, m, p)
			result := make(chan error, 1)
			go func() { result <- m.Apply(t.Context(), "older", 1, p) }()
			select {
			case <-f.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("no pending operation")
			}
			_, err := m.Down(t.Context(), "stop")
			close(f.release)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-result; !errors.Is(err, ErrGeneration) {
				t.Fatal(err)
			}
			s := m.Snapshot()
			if s.AuthGeneration != 3 || s.Phase != "stopped" || s.Effective != (wire.Capabilities{}) || !s.ManualStop.Active {
				t.Fatalf("late publication %+v", s)
			}
		})
	}
}

func TestManagerLostACK(t *testing.T) {
	for _, phase := range []string{"revoke", "prepare", "commit", "status"} {
		t.Run(phase, func(t *testing.T) {
			m, f, p := ringFixture(t)
			f.lose = phase
			startFixture(t, m, p)
			if err := m.Apply(t.Context(), "grant", 1, p); !errors.Is(err, ErrUnconfirmed) {
				t.Fatal(err)
			}
			if !f.killed.Load() || m.Snapshot().InstanceID != "" || m.Snapshot().Effective != (wire.Capabilities{}) {
				t.Fatal("uncertain child survived")
			}
			if _, err := m.Lockdown(t.Context(), "lock"); err != nil {
				t.Fatal(err)
			}
			if m.Snapshot().AuthGeneration != 3 {
				t.Fatal("failed generation reused")
			}
		})
	}
}

func TestManagerLockdownDurability(t *testing.T) {
	m, _, p := ringFixture(t)
	startFixture(t, m, p)
	if _, err := m.Lockdown(t.Context(), "lock"); err != nil {
		t.Fatal(err)
	}
	if err := m.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	opened, err := NewManager(m.paths, m.root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Shutdown(context.Background())
	if err := opened.Start(t.Context(), 2, store.DefaultRingConfig().Node, p.Deadline); !errors.Is(err, ErrLockdown) {
		t.Fatal(err)
	}
	if err := opened.Unlock("unlock", 1); !errors.Is(err, ErrGeneration) {
		t.Fatal(err)
	}
	if err := opened.Unlock("unlock", 2); err != nil {
		t.Fatal(err)
	}
	s := opened.Snapshot()
	if s.Lockdown.Active || !s.ManualStop.Active || s.Phase != "stopped" || s.AuthGeneration != 3 {
		t.Fatal("unlock removed stop")
	}
}

func TestManagerPreflight(t *testing.T) {
	m, f, p := ringFixture(t)
	startFixture(t, m, p)
	p.Outbound.AllowedPeers = []string{strings.Repeat("x", wire.MaxPrepareBytes)}
	if err := m.Apply(t.Context(), "oversize", 1, p); !errors.Is(err, ErrValidation) || len(f.calls) != 1 || m.Snapshot().AuthGeneration != 1 {
		t.Fatal("oversize reached transaction", err)
	}
}

type virtualClock struct{ origin time.Time }

func (v virtualClock) Sample() (ClockSample, error) {
	d := time.Since(v.origin)
	return ClockSample{UTC: time.Now().UTC(), Monotonic: d, Boot: d}, nil
}

func TestManagerHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f, p := ringFixture(t)

		startFixture(t, m, p)
		time.Sleep(RenewalCadence)
		synctest.Wait()
		if m.Snapshot().HeartbeatSeq != 1 {
			t.Fatal("heartbeat not acknowledged")
		}
		f.dropRenew.Store(true)
		time.Sleep(LivenessCutoff - time.Millisecond)
		synctest.Wait()
		if f.killed.Load() {
			t.Fatal("early watchdog")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if !f.killed.Load() || m.Snapshot().InstanceID != "" {
			t.Fatal("late watchdog")
		}
	})
}

type blockedEnd struct{ release chan struct{} }

func (e blockedEnd) Close() error { <-e.release; return nil }

func TestManagerRevocationBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f, p := ringFixture(t)

		startFixture(t, m, p)
		if err := m.Apply(t.Context(), "grant", 1, p); err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		defer close(release)
		s, dial, err := m.BeginStream(t.Context(), "p1", blockedEnd{release})
		if err != nil {
			t.Fatal(err)
		}
		end := &testEnd{}
		if err := s.Attach(end); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = m.Down(t.Context(), "revoke")
		if !errors.Is(err, ErrUnconfirmed) || time.Since(start) != 2*time.Second || !f.killed.Load() || dial.Err() == nil || !end.closed.Load() {
			t.Fatalf("escalation: %v after %s", err, time.Since(start))
		}
	})
}

func TestManagerNegativeRecords(t *testing.T) {
	m, _, p := ringFixture(t)
	startFixture(t, m, p)
	p.Inbound.Enabled = true
	if err := m.Apply(t.Context(), "both", 1, p); err != nil {
		t.Fatal(err)
	}
	p.Inbound.Enabled = false
	if err := m.Apply(t.Context(), "remove", 2, p); err != nil {
		t.Fatal(err)
	}
	p.Inbound.Enabled = true
	if err := m.Apply(t.Context(), "stale enable", 3, p); !errors.Is(err, ErrStopped) {
		t.Fatal(err)
	}
	if err := m.Suppress(t.Context(), "window-1", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := m.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	next, err := NewManager(m.paths, m.root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Shutdown(t.Context())
	s := next.Snapshot()
	if !s.PerCapabilityStops.Inbound.Active || s.PerCapabilityStops.Outbound.Active || s.SuppressedWindowID != "window-1" || s.Binding.TailnetID != "tn" {
		t.Fatal("lost safety state")
	}
	if err := next.Start(t.Context(), 4, store.DefaultRingConfig().Node, p.Deadline); !errors.Is(err, ErrStopped) {
		t.Fatal(err)
	}
}

func TestManagerLockdownWriteFailure(t *testing.T) {
	m, f, p := ringFixture(t)
	startFixture(t, m, p)
	if err := os.Remove(filepath.Join(m.paths.RingStateDir(), "lockdown.json")); err != nil {
		t.Fatal(err)
	}
	_, err := m.Lockdown(t.Context(), "lock")
	var durable *store.RingStateError
	if !errors.As(err, &durable) || durable.Code != "lockdown_not_durable" || !f.killed.Load() || !m.Snapshot().Lockdown.Active {
		t.Fatal("unsafe state", err)
	}
}

func TestManagerVerifiedBinary(t *testing.T) {
	body := []byte("synthetic catalog fixture")
	b := PluginBinary{Version: buildinfo.Version, Platform: runtime.GOOS + "/" + runtime.GOARCH, Path: filepath.Join(t.TempDir(), "hoopa-ring"), SHA256: store.SHA256Hex(body)}
	if err := os.WriteFile(b.Path, body, 0700); err != nil {
		t.Fatal(err)
	}
	fd, _, err := b.open()
	if err != nil {
		t.Fatal(err)
	}
	fd.Close()
	b.SHA256 = store.SHA256Hex(nil)
	if _, _, err = b.open(); !errors.Is(err, ErrUnverified) {
		t.Fatal("wrong digest", err)
	}
	b.SHA256 = store.SHA256Hex(body)
	if err = os.Rename(b.Path, b.Path+".origin"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(b.Path+".origin", b.Path); err != nil {
		t.Fatal(err)
	}
	if _, _, err = b.open(); !errors.Is(err, ErrUnverified) {
		t.Fatal("symlink", err)
	}
}

func TestPluginLaunchArgsAndRequiredCapabilities(t *testing.T) {
	wantCaps := []string{"bounded_heartbeat", "clock_policy_v2", "disco_ping", "https_gate", "ipn_watch", "netcheck", "netstack_only", "peer_relay", "peer_tcp", "services", "tcp_gate"}
	if !reflect.DeepEqual(requiredPluginCapabilities, wantCaps) {
		t.Fatalf("requiredPluginCapabilities = %v, want %v", requiredPluginCapabilities, wantCaps)
	}
	for _, tc := range []struct {
		name             string
		goos             string
		lab              bool
		labRelayGuard    bool
		daemonSleepGuard bool
		want             []string
	}{
		{"linux_prod_with_sleep_guard", "linux", false, false, true, []string{"--socket-dir", "/tmp/hr-x", "-daemon-sleep-guard"}},
		{"linux_prod_without_sleep_guard", "linux", false, false, false, []string{"--socket-dir", "/tmp/hr-x"}},
		{"darwin_prod_never_passes_sleep_guard", "darwin", false, false, true, []string{"--socket-dir", "/tmp/hr-x"}},
		{"linux_lab_with_lab_guard", "linux", true, true, false, []string{"--socket-dir", "/tmp/hr-x", "--lab-mode", "--lab-relay-guard"}},
		{"linux_lab_without_lab_guard", "linux", true, false, true, []string{"--socket-dir", "/tmp/hr-x", "--lab-mode"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pluginLaunchArgs(tc.goos, "/tmp/hr-x", tc.lab, tc.labRelayGuard, tc.daemonSleepGuard)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("pluginLaunchArgs = %v, want %v", got, tc.want)
			}
		})
	}
}
