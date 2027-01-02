package ring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// The three clocks and the kernel wake marker can move independently.
// synctest drives the real supervisor, monitor, timers and policy transaction.
// No host power events, time changes, logind inhibitor or live network.
type simulatedWakeClock struct {
	mu                 sync.Mutex
	start              time.Time
	offset             ClockSample
	marker             uint64
	readErr, markerErr error
}

func (c *simulatedWakeClock) Sample() (ClockSample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.offset
	d := time.Since(c.start)
	s.UTC = s.UTC.Add(d)
	s.Monotonic += d
	s.Boot += d
	return s, c.readErr
}

func (c *simulatedWakeClock) WakeSequence() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.marker, c.markerErr
}

func (c *simulatedWakeClock) suspend(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset.UTC = c.offset.UTC.Add(d)
	c.offset.Boot += d
	c.marker++
}

type wakePlugin struct {
	*retryTestPluginStateful
	clock            *simulatedWakeClock
	delay            atomic.Bool
	entered, release chan struct{}
}

func (p *wakePlugin) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	ack, err := p.retryTestPluginStateful.PolicyCommit(ctx, req)
	p.mu.Lock()
	for _, lease := range p.prepared.Inbound.ActiveLeases {
		ack.Bindings.ListenPorts = append(ack.Bindings.ListenPorts, lease.ListenPort)
	}
	p.mu.Unlock()
	if p.delay.Load() {
		close(p.entered)
		<-p.release // An already-authenticated reply can outlive cancellation.
	}
	return ack, err
}

func (p *wakePlugin) Status(ctx context.Context, gen uint64, summary bool) (wire.StatusResponse, error) {
	s, err := p.retryTestPluginStateful.Status(ctx, gen, summary)
	now, _ := p.clock.Sample()
	s.IdentityObservedAtUnixMS = uint64(now.UTC.UnixMilli())
	return s, err
}

func (*wakePlugin) Inspect(context.Context, uint64, wire.InspectRequest) (wire.InspectResponse, error) {
	return wire.InspectResponse{TargetProof: store.SHA256Hex([]byte("synthetic listener"))}, nil
}

func (*wakePlugin) Certificate(_ context.Context, _ uint64, req wire.CertificateRequest) (wire.CertificateResponse, error) {
	if req.Action == "cancel" {
		return wire.CertificateResponse{State: "cancelled"}, nil
	}
	return wire.CertificateResponse{}, errors.New("no certificate provider in TCP simulation")
}

type wakeFixture struct {
	*Manager
	source   *simulatedWakeClock
	first    *wakePlugin
	launches atomic.Int32
}

func newWakeFixture(t *testing.T, declaration string, limit time.Duration) *wakeFixture {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := "schema_version: v2\nmode: inbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n" + declaration
	if err := os.WriteFile(paths.RingConfigPath(), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	daemon, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Close() })
	root := daemon.Root()
	disk, err := store.InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	config, _, err := store.LoadRingConfig(lock.Root())
	if err == nil {
		_, err = lock.CommitRingConfig(daemon, store.NewRingCommit(config, "", ""), 0, "")
	}
	lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	f := &wakeFixture{source: &simulatedWakeClock{
		start: time.Now(), marker: 7,
		offset: ClockSample{UTC: time.Date(2000, 1, 3, 9, 30, 0, 0, time.UTC), Boot: time.Hour, Monotonic: time.Minute},
	}}
	f.Manager, err = NewManager(paths, root, Options{
		Clock:        f.source,
		SleepMonitor: platform.PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "absent")},
		LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
			p := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: f.source, entered: make(chan struct{}), release: make(chan struct{})}
			p.c = &child{id: id, done: make(chan struct{})}
			if f.launches.Add(1) == 1 {
				f.first = p
			} else if !f.first.c.exited() {
				t.Error("replacement launched before the old child exited")
			}
			return p, func() { p.killed.Store(true); p.Close() }, p.c.done, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Shutdown(context.Background()) })
	if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
		t.Fatal(err)
	}
	if limit != 0 {
		if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration, Up: true, For: limit}); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Wait()
	if s := f.Snapshot(); s.Phase != "ready" || s.Effective != (wire.Capabilities{Inbound: true}) || f.relayGuardSupported() {
		t.Fatal("fixture must start with verified inbound only and Relay unavailable", s.Phase, s.Effective)
	}
	return f
}

func (f *wakeFixture) checkWake(t *testing.T, duration time.Duration) {
	t.Helper()
	f.source.suspend(duration)
	// Trigger from a clock boundary, without a Relay or monitor callback.
	if !f.ClockUntrusted() {
		t.Fatal("old tracker admitted after suspend")
	}
	synctest.Wait()
}

func TestWakeInboundReevaluation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWakeFixture(t, "", 0)
		for i, pause := range []time.Duration{250 * time.Millisecond, ContinuousSlice + time.Hour} {
			before := f.Snapshot()
			f.mu.Lock()
			old := f.bounds["inbound"]
			live := f.child.live
			req, err := live.Next(before.AuthGeneration)
			f.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			f.checkWake(t, pause)
			s := f.Snapshot()
			if s.Phase != "ready" || s.InstanceID == "" || s.InstanceID == before.InstanceID ||
				s.AuthGeneration <= before.AuthGeneration || s.Effective != (wire.Capabilities{Inbound: true}) ||
				s.Deadline.IssuedAtUnixMS <= before.Deadline.IssuedAtUnixMS || !f.first.killed.Load() || f.ClockUntrusted() {
				t.Fatalf("failed to rebuild after %v: phase=%s reason=%s generation=%d", pause, s.Phase, s.StopReason, s.AuthGeneration)
			}
			if _, err := old.Remaining(); !errors.Is(err, ErrReconcileRequired) {
				t.Fatal("old deadline revived", err)
			}
			ack := wire.RenewResponse{AcceptedHeartbeatSeq: req.HeartbeatSeq, Challenge: req.Challenge, EffectiveNotAfterUnixMS: req.NotAfterUnixMS}
			if err := live.Accept(before.AuthGeneration, ack); err == nil {
				t.Fatal("late heartbeat revived old child")
			}
			f.handleWake() // a late duplicate notification must not revoke the new child
			synctest.Wait()
			if f.Snapshot().InstanceID != s.InstanceID || f.launches.Load() != int32(i+2) {
				t.Fatal("duplicate relaunch")
			}
		}
	})
}

func TestWakeKernelMarkerAndDormantWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWakeFixture(t, `schedule:
  timezone: UTC
  windows:
    - {id: first, days: [mon], start: "09:00", end: "10:00"}
    - {id: next, days: [mon], start: "11:00", end: "12:00"}
`, 0)
		// Below the clock-only detection threshold. The changed platform
		// marker must still interrupt the old authority.
		f.source.suspend(5 * time.Millisecond)
		time.Sleep(time.Second)
		synctest.Wait()
		if f.launches.Load() != 2 || f.Snapshot().Phase != "ready" {
			t.Fatal("kernel wake marker ignored")
		}
		f.checkWake(t, time.Hour)
		if s := f.Snapshot(); s.Effective.Inbound || s.InstanceID != "" || f.ClockUntrusted() {
			t.Fatal("outside schedule", s.Phase, s.StopReason)
		}
		// No child, no heartbeat, and the old monotonic timer has not elapsed.
		f.source.suspend(time.Hour)
		time.Sleep(time.Second)
		synctest.Wait()
		if s := f.Snapshot(); s.Phase != "ready" || !s.Effective.Inbound || f.launches.Load() != 3 {
			t.Fatal("missed fresh window", s.Phase, s.StopReason)
		}
	})
}

func TestWakeHonorsStopsAndManualLimit(t *testing.T) {
	for _, tc := range []string{"down", "suppressed", "manual_limit", "legacy_interlock"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var limit time.Duration
				if tc == "manual_limit" {
					limit = time.Hour
				}
				f := newWakeFixture(t, "", limit)
				now, _ := f.source.Sample()
				var err error
				switch tc {
				case "down":
					_, err = f.Down(t.Context(), wire.NewID())
				case "suppressed":
					err = f.Suppress(t.Context(), "idle", now.UTC.Add(3*time.Hour))
				case "legacy_interlock":
					err = os.WriteFile(filepath.Join(f.paths.ConfigDir, "tailscale.yaml"), []byte("{}"), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				f.checkWake(t, 2*time.Hour)
				s := f.Snapshot()
				if f.ClockUntrusted() || f.launches.Load() != 1 || s.Effective.Inbound || s.InstanceID != "" ||
					tc == "manual_limit" && (!s.ManualStop.Active || s.ManualStop.Reason != "session_expired") ||
					tc == "down" && !s.ManualStop.Active || tc == "suppressed" && s.SuppressedWindowID != "idle" {
					t.Fatalf("restriction lost: phase=%s reason=%s stop=%+v", s.Phase, s.StopReason, s.ManualStop)
				}
			})
		})
	}
}

func TestWakeClockDistrustIsTerminal(t *testing.T) {
	for _, tc := range []string{"rollback", "wall_jump", "monotonic_rollback", "boot_rollback", "read_failure", "missing_marker", "marker_regression", "no_platform_wake", "marker_only"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWakeFixture(t, "", 0)
				c := f.source
				c.suspend(time.Hour)
				c.mu.Lock()
				switch tc {
				case "rollback":
					c.offset.UTC = c.offset.UTC.Add(-time.Hour - time.Nanosecond)
				case "wall_jump":
					c.offset.UTC = c.offset.UTC.Add(ClockTolerance + time.Nanosecond)
				case "monotonic_rollback":
					c.offset.Monotonic--
				case "boot_rollback":
					c.offset.Boot -= time.Hour + time.Nanosecond
				case "read_failure":
					c.readErr = os.ErrInvalid
				case "missing_marker":
					c.markerErr = os.ErrNotExist
				case "marker_regression":
					c.marker -= 2
				case "no_platform_wake":
					c.marker--
				case "marker_only":
					c.offset.UTC = c.offset.UTC.Add(-time.Hour)
					c.offset.Boot -= time.Hour
				}
				c.mu.Unlock()
				f.handleWake()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				s := f.Snapshot()
				if s.Phase != "blocked" || s.StopReason != "clock_untrusted" || s.InstanceID != "" ||
					s.Effective.Inbound || !f.first.killed.Load() || !f.ClockUntrusted() {
					t.Fatal("untrusted clock was not quarantined", s.Phase, s.StopReason)
				}
				lines, _ := f.Logs(10)
				if !strings.Contains(strings.Join(lines, "\n"), "manual recovery") {
					t.Fatal("missing recovery guidance")
				}
				c.mu.Lock()
				c.readErr, c.markerErr = nil, nil
				c.mu.Unlock()
				c.suspend(time.Hour)
				f.handleWake()
				synctest.Wait()
				if !f.ClockUntrusted() || f.launches.Load() != 1 {
					t.Fatal("later wake cleared distrust")
				}
			})
		})
	}
}

func TestWakePreemptsPendingCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWakeFixture(t, "", 0)
		s := f.Snapshot()
		f.first.delay.Store(true)
		done := make(chan error, 1)
		go func() { done <- f.Apply(t.Context(), wire.NewID(), s.AuthGeneration, s.Policy) }()
		select {
		case <-f.first.entered:
		case err := <-done:
			t.Fatal("commit never started", err)
		}
		f.checkWake(t, time.Second)
		current := f.Snapshot()
		close(f.first.release)
		if err := <-done; err == nil {
			t.Fatal("old commit accepted")
		}
		synctest.Wait()
		if after := f.Snapshot(); after.InstanceID == s.InstanceID || after.InstanceID == "" || after.Phase != "ready" ||
			after.InstanceID != current.InstanceID || after.AuthGeneration != current.AuthGeneration || after.CommitPermit != nil {
			t.Fatal("late commit displaced the new generation", after.Phase, after.StopReason)
		}
	})
}

func TestWakeRequiresExitAndFreshEvidence(t *testing.T) {
	for _, tc := range []string{"marker_late", "rollback_during_reap", "reap_failure", "down_while_waiting", "shutdown_while_waiting"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWakeFixture(t, "", time.Hour)
				before := f.Snapshot()
				tracker := f.clock.current.Load()
				if tc == "reap_failure" {
					f.mu.Lock()
					f.child.reapErr = ErrUnconfirmed
					f.mu.Unlock()
				}
				// Simulate the scheduler resuming userspace ahead of the
				// kernel's successful-suspend counter update.
				c := f.source
				c.mu.Lock()
				c.offset.UTC = c.offset.UTC.Add(50 * time.Minute)
				c.offset.Boot += 50 * time.Minute
				c.mu.Unlock()
				if !f.ClockUntrusted() {
					t.Fatal("admitted before proof")
				}
				synctest.Wait()
				s := f.Snapshot()
				if !f.first.killed.Load() || s.Effective.Inbound || f.launches.Load() != 1 || f.clock.current.Load() != tracker {
					t.Fatal("did not isolate before waiting for the kernel")
				}
				switch tc {
				case "rollback_during_reap":
					c.mu.Lock()
					c.offset.UTC = c.offset.UTC.Add(-time.Nanosecond)
					c.mu.Unlock()
					if _, err := f.clock.check(false); err != ErrClockUntrusted {
						t.Fatal("rollback not latched", err)
					}
					c.mu.Lock()
					c.offset.UTC = c.offset.UTC.Add(time.Nanosecond)
					c.mu.Unlock()
				case "down_while_waiting":
					if _, err := f.Down(t.Context(), wire.NewID()); err != nil {
						t.Fatal(err)
					}
				case "shutdown_while_waiting":
					if err := f.Shutdown(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				c.mu.Lock()
				c.marker++
				c.mu.Unlock()
				time.Sleep(time.Second)
				synctest.Wait()
				s = f.Snapshot()
				switch tc {
				case "marker_late":
					if s.Phase != "ready" || f.launches.Load() != 2 || s.Inbound.Deadline == nil ||
						s.Inbound.Deadline.NotAfterUnixMS != before.Inbound.Deadline.NotAfterUnixMS {
						t.Fatal("valid wake failed to preserve manual cutoff", s.Phase, s.StopReason)
					}
					return
				case "reap_failure":
					if !s.Lockdown.Active || s.StopReason != ErrUnconfirmed.Error() {
						t.Fatal("uncertain exit escaped quarantine")
					}
				case "rollback_during_reap":
					if s.StopReason != ErrClockUntrusted.Error() {
						t.Fatal("clock correction undid distrust")
					}
				case "down_while_waiting":
					if !s.ManualStop.Active || f.ClockUntrusted() {
						t.Fatal("down not preserved")
					}
				}
				if s.Effective.Inbound || f.launches.Load() != 1 || tc != "down_while_waiting" && f.clock.current.Load() != tracker {
					t.Fatal("restarted against a failed reap, lost trust, or a stop")
				}
			})
		})
	}
}

func TestWakeServiceResumePolicy(t *testing.T) {
	for _, resume := range []string{"when-authorized", "manual"} {
		t.Run(resume, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWakeFixture(t, `inbound:
  services:
    web: {protocol: tcp, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: `+resume+"}\n", 0)
				f.SetServiceCoreReady(true)
				p, err := f.ServicePlan(t.Context(), "web")
				if err != nil || p.Reason != "" {
					t.Fatal("service plan", p.Reason, err)
				}
				op, err := f.ChangeService(t.Context(), "enable", "web", IngressApproval{
					RequestID: wire.NewID(), PlanDigest: p.PlanDigest, ExpiresAt: p.ExpiresAt, ConfirmLongLived: true,
					ExpectedAuthGeneration: p.ExpectedAuthGeneration, ExpectedServiceRevision: p.ExpectedServiceRevision,
				})
				if err != nil || op.State != "succeeded" {
					t.Fatal("enable", op.State, op.Reason, err)
				}
				before := f.Snapshot()
				if len(before.Inbound.ActiveLeases) != 1 {
					t.Fatal("service was not committed before sleep")
				}
				f.checkWake(t, 30*time.Second)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				after := f.Snapshot()
				if after.InstanceID == before.InstanceID || !after.Effective.Inbound || after.Phase != "ready" {
					t.Fatal("no new authorized session", after.Phase, after.StopReason)
				}
				if resume == "manual" {
					if len(after.Inbound.ActiveLeases) != 0 {
						t.Fatal("manual service silently resumed")
					}
					return
				}
				if len(after.Inbound.ActiveLeases) != 1 || after.Inbound.ActiveLeases[0].LeaseID == before.Inbound.ActiveLeases[0].LeaseID {
					t.Fatal("missing new grant for previously approved service")
				}
				if _, err := f.ChangeService(t.Context(), "pause", "web", IngressApproval{}); err != nil {
					t.Fatal("pause", err)
				}
				f.checkWake(t, 30*time.Second)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				list, err := f.ServiceList(t.Context(), "web")
				if err != nil || len(list) != 1 || !list[0].Paused || list[0].Reason != "service_paused" ||
					len(f.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("wake revived a paused service", list, err)
				}
			})
		})
	}
}

func TestWakeDropsTemporaryGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWakeFixture(t, "", 0)
		lease, err := f.OpenGate(t.Context(), wire.NewID(), f.Snapshot().AuthGeneration, GateOpenRequest{
			Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3773", TTL: time.Hour,
			Invocation: store.RingSources{AllowPeers: []string{"n-client"}},
		})
		if err != nil || lease.Kind != "gate" || len(f.Snapshot().Inbound.ActiveLeases) != 1 {
			t.Fatal("open temporary Gate", err)
		}
		f.mu.Lock()
		registry := f.gates
		f.mu.Unlock()
		f.source.suspend(500 * time.Millisecond)
		if _, err := registry.ActiveLeases(); err == nil {
			t.Fatal("the registry admitted old leases before the next supervisor tick")
		}
		synctest.Wait()
		if s := f.Snapshot(); s.Phase != "ready" || !s.Effective.Inbound || len(s.Inbound.ActiveLeases) != 0 {
			t.Fatal("wake restored a temporary Gate", s.Phase, s.StopReason)
		}
		if _, err := registry.Extend(t.Context(), GateRef{LeaseID: lease.LeaseID}, time.Hour); err == nil {
			t.Fatal("a retired registry can extend a lease on the replacement child")
		}
	})
}
