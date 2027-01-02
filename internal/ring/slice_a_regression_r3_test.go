package ring

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type fullRelayWakePlugin struct {
	*relayWakePlugin
}

func (p *fullRelayWakePlugin) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	ack, err := p.relayWakePlugin.PolicyCommit(ctx, req)
	if err == nil {
		p.mu.Lock()
		if p.prepared.Relay.Enabled {
			ack.Bindings.RelayUDPPort = p.prepared.Relay.UDPPort
		}
		p.mu.Unlock()
	}
	return ack, err
}

func (p *fullRelayWakePlugin) PolicyRevoke(ctx context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	ack, err := p.relayWakePlugin.PolicyRevoke(ctx, r)
	if err == nil && r.Keep.Relay {
		p.mu.Lock()
		ack.Bindings.RelayUDPPort = p.prepared.Relay.UDPPort
		p.mu.Unlock()
	}
	return ack, err
}

// R3-A1: Counterless Relay wake terminal state must durably persist pre_sleep
// protection before returning, even when lost -> abort cleared activeRelayOwner
// before reconcileWake so only latchedRelayBeforeReconcile remembered Relay.
func TestRegressionR3_A1_CounterlessRelayWakePersistsPreSleepAcrossDaemonRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const relayWinYAML = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
relay:
  enabled: true
  port: 4321
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "09:00"
      end: "10:00"
      outbound: true
      relay: true
    - id: win2
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "11:00"
      end: "12:00"
      outbound: true
      relay: true
`
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.RingConfigPath(), []byte(relayWinYAML), 0600); err != nil {
			t.Fatal(err)
		}
		daemon, err := paths.LockDaemon()
		if err != nil {
			t.Fatal(err)
		}
		defer daemon.Close()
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
		cfg, _, err := store.LoadRingConfig(lock.Root())
		if err == nil {
			_, err = lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), 0, "")
		}
		lock.Close()
		if err != nil {
			t.Fatal(err)
		}

		tWin1 := time.Date(2027, 1, 4, 9, 30, 0, 0, time.UTC)
		source := &simulatedWakeClock{
			start:     time.Now(),
			markerErr: os.ErrNotExist, // counterless host
			offset:    ClockSample{UTC: tWin1, Boot: time.Hour, Monotonic: time.Minute},
		}
		var launches atomic.Int32
		m, err := NewManager(paths, root, Options{
			Clock:        source,
			SleepMonitor: &relayMonitor{},
			LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
				wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
				wp.c = &child{id: id, done: make(chan struct{})}
				fp := &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}}
				wp.c.PluginTransport = fp
				launches.Add(1)
				return fp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatalf("arming Relay template failed: %v", err)
		}
		synctest.Wait()

		snap := m.Snapshot()
		if snap.Phase != "ready" || !snap.Effective.Relay || !snap.Binding.TemplateArmed {
			_ = m.Shutdown(context.Background())
			t.Fatalf("expected armed Relay template ready, got phase=%s eff=%+v armed=%v", snap.Phase, snap.Effective, snap.Binding.TemplateArmed)
		}

		// Forced sleep on counterless host where lost -> abort completes BEFORE reconcileWake runs.
		m.mu.Lock()
		c := m.child
		m.mu.Unlock()
		m.lost(c)

		// Verify runtime Relay fields are cleared and only latchedRelayBeforeReconcile remembers Relay.
		m.mu.Lock()
		latched := m.latchedRelayBeforeReconcile
		cleared := m.activeRelayOwner == nil && m.relay == nil && !m.state.Effective.Relay && m.active == nil
		m.mu.Unlock()
		if !cleared || !latched {
			_ = m.Shutdown(context.Background())
			t.Fatalf("expected cleared runtime + latchedRelayBeforeReconcile=true, got cleared=%v latched=%v", cleared, latched)
		}

		// Trigger counterless forced sleep so reconcileWake enters the counterless Relay terminal branch.
		source.suspendCounterless(500 * time.Millisecond)
		_, _ = m.clock.check(false)

		// Let wake monitor run reconcileWake into the counterless Relay terminal branch.
		time.Sleep(3 * time.Second)
		synctest.Wait()

		diag := m.ClockDiagnostics()
		if diag.RecoveryState != "terminal_restart_required" || diag.RecoveryBlocker != "relay_active" || diag.ClockFaultKind != "wake_unverified" {
			_ = m.Shutdown(context.Background())
			t.Fatalf("counterless Relay diagnostics = %+v, want terminal_restart_required / relay_active / wake_unverified", diag)
		}
		afterWake := m.Snapshot()
		if !afterWake.ManualStop.Active || afterWake.ManualStop.Reason != "pre_sleep" {
			_ = m.Shutdown(context.Background())
			t.Fatalf("counterless Relay wake did not durably persist pre_sleep ManualStop: %+v", afterWake.ManualStop)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}

		// Simulate daemon restart on the SAME state root (both in win1 and in next window win2).
		for _, tc := range []struct {
			name string
			at   time.Time
		}{
			{name: "restart_same_window", at: time.Date(2027, 1, 4, 9, 35, 0, 0, time.UTC)},
			{name: "restart_next_window", at: time.Date(2027, 1, 4, 11, 15, 0, 0, time.UTC)},
		} {
			restartClk := &simulatedWakeClock{
				start:     time.Now(),
				markerErr: os.ErrNotExist,
				offset:    ClockSample{UTC: tc.at, Boot: 2 * time.Hour, Monotonic: 2 * time.Hour},
			}
			var restartLaunches atomic.Int32
			restarted, err := NewManager(paths, root, Options{
				Clock:        restartClk,
				SleepMonitor: &relayMonitor{},
				LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
					restartLaunches.Add(1)
					wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: restartClk, entered: make(chan struct{}), release: make(chan struct{})}
					wp.c = &child{id: id, done: make(chan struct{})}
					fp := &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}}
					return fp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
				},
			})
			if err != nil {
				t.Fatalf("%s: NewManager failed: %v", tc.name, err)
			}
			restarted.baseline(restarted.Snapshot().AuthGeneration)
			synctest.Wait()

			rSnap := restarted.Snapshot()
			if restartLaunches.Load() != 0 || rSnap.Phase != "stopped" || rSnap.Effective != (wire.Capabilities{}) {
				_ = restarted.Shutdown(context.Background())
				t.Fatalf("%s: restarted daemon auto-started Relay: launches=%d phase=%s eff=%+v", tc.name, restartLaunches.Load(), rSnap.Phase, rSnap.Effective)
			}
			if !rSnap.ManualStop.Active || rSnap.ManualStop.Reason != "pre_sleep" {
				_ = restarted.Shutdown(context.Background())
				t.Fatalf("%s: restarted daemon lost pre_sleep ManualStop: %+v", tc.name, rSnap.ManualStop)
			}
			sched, err := NewScheduleEvaluator(paths.StateDir, cfg)
			if err != nil {
				_ = restarted.Shutdown(context.Background())
				t.Fatal(err)
			}
			dec := ResolveEffectivePolicy(PrecedenceInput{
				Now:      tc.at,
				State:    rSnap.RingAuthorizationState,
				Schedule: sched,
			})
			if dec.ShouldRunPlugin || !dec.ManualStop.Active || dec.ManualStop.Reason != "pre_sleep" {
				_ = restarted.Shutdown(context.Background())
				t.Fatalf("%s: window evaluation released pre_sleep: shouldRun=%v stop=%+v", tc.name, dec.ShouldRunPlugin, dec.ManualStop)
			}
			if err := restarted.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// R3-A2: Repeated `ring down` or `lockdown -> unlock` must NOT overwrite
// durable pre_sleep protection or clear relayPreSleepPending; Relay must stay
// blocked across restart and next schedule window until explicit manual `ring up`.
func TestRegressionR3_A2_RepeatedRingDownAndUnlockPreserveRelayPreSleepProtection(t *testing.T) {
	const winYAML = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
relay:
  enabled: true
  port: 4321
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "09:00"
      end: "10:00"
      outbound: true
      relay: true
    - id: win2
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "11:00"
      end: "12:00"
      outbound: true
      relay: true
`
	for _, subcase := range []string{"repeated_ring_down", "lockdown_then_unlock"} {
		t.Run(subcase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				paths, err := store.ResolvePaths(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(paths.RingConfigPath(), []byte(winYAML), 0600); err != nil {
					t.Fatal(err)
				}
				daemon, err := paths.LockDaemon()
				if err != nil {
					t.Fatal(err)
				}
				defer daemon.Close()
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
				cfg, _, err := store.LoadRingConfig(lock.Root())
				if err == nil {
					_, err = lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), 0, "")
				}
				lock.Close()
				if err != nil {
					t.Fatal(err)
				}

				tWin1 := time.Date(2027, 1, 4, 9, 30, 0, 0, time.UTC)
				source1 := &simulatedWakeClock{
					start:  time.Now(),
					marker: 1,
					offset: ClockSample{UTC: tWin1, Boot: time.Hour, Monotonic: time.Minute},
				}
				m, err := NewManager(paths, root, Options{
					Clock:        source1,
					SleepMonitor: &relayMonitor{},
					LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
						wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source1, entered: make(chan struct{}), release: make(chan struct{})}
						wp.c = &child{id: id, done: make(chan struct{})}
						fp := &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}}
						return fp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
					_ = m.Shutdown(context.Background())
					t.Fatal(err)
				}
				synctest.Wait()

				// Trigger normal pre-sleep revocation to establish ManualStop{Reason: "pre_sleep"}.
				m.mu.Lock()
				owner := m.activeRelayOwner
				binding := owner.Coordinator.Status().RelayBinding
				m.mu.Unlock()
				if _, err := m.revokeRelayFromCoordinator(t.Context(), owner, binding); err != nil {
					_ = m.Shutdown(context.Background())
					t.Fatalf("pre-sleep revocation failed: %v", err)
				}
				if snap := m.Snapshot(); !snap.ManualStop.Active || snap.ManualStop.Reason != "pre_sleep" {
					_ = m.Shutdown(context.Background())
					t.Fatalf("expected pre_sleep stop, got %+v", snap.ManualStop)
				}

				switch subcase {
				case "repeated_ring_down":
					if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
						_ = m.Shutdown(context.Background())
						t.Fatalf("repeated ring down failed: %v", err)
					}
				case "lockdown_then_unlock":
					if _, err := m.Lockdown(t.Context(), wire.NewID()); err != nil {
						_ = m.Shutdown(context.Background())
						t.Fatalf("lockdown failed: %v", err)
					}
					if err := m.Unlock(wire.NewID(), m.Snapshot().AuthGeneration); err != nil {
						_ = m.Shutdown(context.Background())
						t.Fatalf("unlock failed: %v", err)
					}
				}

				afterOp := m.Snapshot()
				m.mu.Lock()
				stillPending := m.relayPreSleepPending
				m.mu.Unlock()
				if !afterOp.ManualStop.Active || afterOp.ManualStop.Reason != "pre_sleep" || !stillPending {
					_ = m.Shutdown(context.Background())
					t.Fatalf("%s cleared pre_sleep protection: stop=%+v pending=%v", subcase, afterOp.ManualStop, stillPending)
				}
				if err := m.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}

				// Restart daemon in the NEXT schedule window (11:15 UTC).
				tWin2 := time.Date(2027, 1, 4, 11, 15, 0, 0, time.UTC)
				source2 := &simulatedWakeClock{
					start:  time.Now(),
					marker: 2,
					offset: ClockSample{UTC: tWin2, Boot: 3 * time.Hour, Monotonic: 3 * time.Hour},
				}
				var launches atomic.Int32
				restarted, err := NewManager(paths, root, Options{
					Clock:        source2,
					SleepMonitor: &relayMonitor{},
					LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
						launches.Add(1)
						wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source2, entered: make(chan struct{}), release: make(chan struct{})}
						wp.c = &child{id: id, done: make(chan struct{})}
						fp := &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}}
						return fp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer restarted.Shutdown(context.Background())

				restarted.baseline(restarted.Snapshot().AuthGeneration)
				synctest.Wait()

				rSnap := restarted.Snapshot()
				if launches.Load() != 0 || rSnap.Phase != "stopped" || rSnap.Effective != (wire.Capabilities{}) {
					t.Fatalf("%s: Relay auto-started at next window after restart: launches=%d phase=%s eff=%+v", subcase, launches.Load(), rSnap.Phase, rSnap.Effective)
				}
				if !rSnap.ManualStop.Active || rSnap.ManualStop.Reason != "pre_sleep" {
					t.Fatalf("%s: ManualStop after next-window baseline = %+v, want pre_sleep", subcase, rSnap.ManualStop)
				}

				// Explicit manual `ring up` DOES clear pre_sleep and authorize Relay.
				if err := restarted.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: rSnap.AuthGeneration, Up: true}); err != nil {
					t.Fatalf("%s: explicit ring up failed: %v", subcase, err)
				}
				synctest.Wait()
				upSnap := restarted.Snapshot()
				if upSnap.Phase != "ready" || !upSnap.Effective.Relay || upSnap.ManualStop.Active {
					t.Fatalf("%s: explicit ring up did not restore Relay cleanly: phase=%s eff=%+v stop=%+v", subcase, upSnap.Phase, upSnap.Effective, upSnap.ManualStop)
				}
			})
		})
	}
}

// R3-A3: Earlier KeyExpiryAt observed while configFence is held must immediately
// tighten control-plane admission (liveLocked) and re-tighten live wire policy
// when the fence releases (including after a failed config apply).
func TestRegressionR3_A3_KeyExpiryDuringFailedConfigApplyTightensAdmissionAndLivePolicy(t *testing.T) {
	t.Run("immediate_admission_tighten_while_fence_held", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newBoundedWakeFixture(t, "outbound: {allowed_peers: [peer-1]}\nschedule: {max_session: 24h}\n")
			startSample, err := f.source.Sample()
			if err != nil {
				t.Fatal(err)
			}
			t0 := startSample.UTC

			var keyExpiryMS atomic.Uint64
			keyExpiryMS.Store(uint64(t0.Add(24 * time.Hour).UnixMilli()))
			dp := &dynamicStatusPlugin{
				retryTestPluginStateful: &retryTestPluginStateful{},
				statusF: func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
					ms := keyExpiryMS.Load()
					base.KeyExpiryAtUnixMS = &ms
					return base, nil
				},
			}
			dp.c = &child{PluginTransport: dp, id: wire.NewID(), done: make(chan struct{}), kill: func() { dp.killed.Store(true); dp.Close() }}
			f.first = &wakePlugin{retryTestPluginStateful: dp.retryTestPluginStateful, clock: f.source}
			f.launch = func(context.Context) (*child, error) { return dp.c, nil }

			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: 2 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			gen := f.Snapshot().AuthGeneration

			// Hold configFence, then observe KeyExpiryAt expiring in 2s.
			release := f.BeginConfigApply()
			defer release()

			earlyExpiry := t0.Add(2 * time.Second).Truncate(time.Millisecond)
			keyExpiryMS.Store(uint64(earlyExpiry.UnixMilli()))
			f.refreshIdentity(t.Context(), dp.c, gen)

			// Immediately after refresh while fence is held: liveLocked is true before 2s,
			// and control-plane bounds already reflect earlyExpiry.
			f.mu.Lock()
			liveBefore := f.liveLocked()
			outBound := f.bounds["outbound"].utc
			keyBound := f.keyExpiryBound.utc
			f.mu.Unlock()
			if !liveBefore || !outBound.Equal(earlyExpiry) || !keyBound.Equal(earlyExpiry) {
				t.Fatalf("expected immediate bound clamp while fenced: liveBefore=%v outBound=%v keyBound=%v want=%v",
					liveBefore, outBound, keyBound, earlyExpiry)
			}

			// Advance simulated clock past 2s while configFence is STILL held.
			f.source.mu.Lock()
			f.source.offset.UTC = f.source.offset.UTC.Add(2*time.Second + 50*time.Millisecond)
			f.source.offset.Monotonic += 2*time.Second + 50*time.Millisecond
			f.source.offset.Boot += 2*time.Second + 50*time.Millisecond
			f.source.mu.Unlock()

			// Control-plane admission (liveLocked & BeginStream) must immediately deny!
			f.mu.Lock()
			liveAfter := f.liveLocked()
			f.mu.Unlock()
			if liveAfter {
				t.Fatal("liveLocked() stayed true after tightened KeyExpiryAt elapsed while configFence was held")
			}
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			if _, _, err := f.BeginStream(t.Context(), "peer-1", c1); !errors.Is(err, ErrStopped) {
				t.Fatalf("BeginStream succeeded after KeyExpiryAt elapsed while fenced: err=%v", err)
			}
		})
	})

	t.Run("failed_apply_fence_release_tightens_live_policy", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newBoundedWakeFixture(t, "outbound: {allowed_peers: [peer-1]}\nschedule: {max_session: 24h}\n")
			startSample, err := f.source.Sample()
			if err != nil {
				t.Fatal(err)
			}
			t0 := startSample.UTC

			var keyExpiryMS atomic.Uint64
			keyExpiryMS.Store(uint64(t0.Add(24 * time.Hour).UnixMilli()))
			dp := &dynamicStatusPlugin{
				retryTestPluginStateful: &retryTestPluginStateful{},
				statusF: func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
					ms := keyExpiryMS.Load()
					base.KeyExpiryAtUnixMS = &ms
					return base, nil
				},
			}
			dp.c = &child{PluginTransport: dp, id: wire.NewID(), done: make(chan struct{}), kill: func() { dp.killed.Store(true); dp.Close() }}
			f.first = &wakePlugin{retryTestPluginStateful: dp.retryTestPluginStateful, clock: f.source}
			f.launch = func(context.Context) (*child, error) { return dp.c, nil }

			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: 2 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			genBefore := f.Snapshot().AuthGeneration

			// Hold configFence and observe earlier KeyExpiryAt (10m < 2h policy).
			release := f.BeginConfigApply()
			earlyExpiry := t0.Add(10 * time.Minute).Truncate(time.Millisecond)
			keyExpiryMS.Store(uint64(earlyExpiry.UnixMilli()))
			f.refreshIdentity(t.Context(), dp.c, genBefore)

			// While fenced, wire policy has not yet changed, but bounds & limits are tightened.
			if dl := f.Snapshot().Policy.Deadline.NotAfterUnixMS; dl <= uint64(earlyExpiry.UnixMilli()) {
				t.Fatalf("expected wire policy still fenced before release, got dl=%d early=%d", dl, uint64(earlyExpiry.UnixMilli()))
			}

			// Release fence (simulating failed config apply without InstallCommittedConfig).
			release()
			synctest.Wait()

			// Live wire policy MUST be promptly tightened for the current generation!
			after := f.Snapshot()
			wantMS := uint64(earlyExpiry.UnixMilli())
			if after.Phase != "ready" || after.AuthGeneration != genBefore+1 ||
				after.Policy.Deadline.NotAfterUnixMS != wantMS ||
				after.Outbound.Deadline == nil || after.Outbound.Deadline.NotAfterUnixMS != wantMS ||
				!after.Authorization.HardEnd.Equal(earlyExpiry) {
				t.Fatalf("releasing failed configFence did not tighten live policy: phase=%s gen=%d->%d dl=%+v out=%+v auth=%+v want=%d",
					after.Phase, genBefore, after.AuthGeneration, after.Policy.Deadline, after.Outbound.Deadline, after.Authorization, wantMS)
			}
		})
	})
}

// R3-A4: Single-capability expiry (Outbound valid, Inbound expired before
// watchPolicy acts) must NOT swallow a concrete identity mismatch or RPC error
// in refreshIdentity; fail-closed abort/sealing must occur immediately.
func TestRegressionR3_A4_SingleCapExpiryDoesNotSwallowIdentityMismatchOrRPCError(t *testing.T) {
	setupBidirectionalWithExpiredInbound := func(t *testing.T) (*wakeFixture, *dynamicStatusPlugin, uint64) {
		t.Helper()
		f := newBoundedWakeFixture(t, "outbound: {allowed_peers: [peer-1]}\ninbound: {allow_peers: [peer-1]}\nschedule: {max_session: 24h}\n")
		dp := &dynamicStatusPlugin{retryTestPluginStateful: &retryTestPluginStateful{}}
		dp.c = &child{PluginTransport: dp, id: wire.NewID(), done: make(chan struct{}), kill: func() { dp.killed.Store(true); dp.Close() }}
		f.first = &wakePlugin{retryTestPluginStateful: dp.retryTestPluginStateful, clock: f.source}
		f.launch = func(context.Context) (*child, error) { return dp.c, nil }
		f.refreshRetryBackoffs = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}

		if err := f.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.SetCapabilityAt(t.Context(), wire.NewID(), f.Snapshot().AuthGeneration, "inbound", true, time.Minute); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		// Advance clock past Inbound's 1m deadline while Outbound still has ~59m left,
		// WITHOUT letting watchPolicy's 100ms ticker act first.
		f.source.mu.Lock()
		f.source.offset.UTC = f.source.offset.UTC.Add(time.Minute + time.Second)
		f.source.offset.Monotonic += time.Minute + time.Second
		f.source.offset.Boot += time.Minute + time.Second
		f.source.mu.Unlock()

		// Sanity check: Inbound is expired, Outbound is still valid, and both are still Effective.
		f.mu.Lock()
		now, err := f.clock.check(false)
		exp := f.expiredLocked(now)
		eff := f.state.Effective
		gen := f.state.AuthGeneration
		f.mu.Unlock()
		if err != nil || exp != (wire.Capabilities{Inbound: true}) || eff != (wire.Capabilities{Outbound: true, Inbound: true}) {
			t.Fatalf("setup invariant failed: err=%v exp=%+v eff=%+v", err, exp, eff)
		}
		return f, dp, gen
	}

	t.Run("concrete_identity_mismatch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, dp, gen := setupBidirectionalWithExpiredInbound(t)
			var calls atomic.Int32
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				calls.Add(1)
				tr := true
				base.IdentityMatch = &tr
				base.Effective = wire.Capabilities{Outbound: true}
				base.NodeKeyHash = store.SHA256Hex([]byte("spoofed-node-key"))
				return base, nil
			}
			dp.mu.Unlock()

			f.refreshIdentity(t.Context(), dp.c, gen)

			after := f.Snapshot()
			f.mu.Lock()
			live := f.liveLocked()
			f.mu.Unlock()
			if calls.Load() != 1 || !dp.killed.Load() || after.Phase != "blocked" || after.Effective != (wire.Capabilities{}) || live {
				t.Fatalf("identity mismatch swallowed by single-cap expiry: calls=%d killed=%v phase=%s eff=%+v live=%v",
					calls.Load(), dp.killed.Load(), after.Phase, after.Effective, live)
			}
		})
	})

	t.Run("identity_match_false", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, dp, gen := setupBidirectionalWithExpiredInbound(t)
			var calls atomic.Int32
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				calls.Add(1)
				fl := false
				base.IdentityMatch = &fl
				base.Effective = wire.Capabilities{Outbound: true}
				return base, nil
			}
			dp.mu.Unlock()

			f.refreshIdentity(t.Context(), dp.c, gen)

			after := f.Snapshot()
			if calls.Load() != 1 || !dp.killed.Load() || after.Phase != "blocked" || after.Effective != (wire.Capabilities{}) {
				t.Fatalf("IdentityMatch=false swallowed by single-cap expiry: calls=%d killed=%v phase=%s eff=%+v",
					calls.Load(), dp.killed.Load(), after.Phase, after.Effective)
			}
		})
	})

	t.Run("rpc_error_aborts_and_seals_immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, dp, gen := setupBidirectionalWithExpiredInbound(t)
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, _ wire.StatusResponse) (wire.StatusResponse, error) {
				return wire.StatusResponse{}, context.DeadlineExceeded
			}
			dp.mu.Unlock()

			f.refreshIdentity(t.Context(), dp.c, gen)

			after := f.Snapshot()
			f.mu.Lock()
			live := f.liveLocked()
			f.mu.Unlock()
			if !dp.killed.Load() || after.Phase != "blocked" || after.Effective != (wire.Capabilities{}) || after.IdentityAndDirectory.IdentityMatch || live {
				t.Fatalf("RPC error swallowed by single-cap expiry: killed=%v phase=%s eff=%+v match=%v live=%v",
					dp.killed.Load(), after.Phase, after.Effective, after.IdentityAndDirectory.IdentityMatch, live)
			}
		})
	})

	t.Run("valid_identity_single_cap_expiry_defers_to_watcher", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, dp, gen := setupBidirectionalWithExpiredInbound(t)
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				base.Effective = wire.Capabilities{Outbound: true}
				return base, nil
			}
			dp.mu.Unlock()

			f.refreshIdentity(t.Context(), dp.c, gen)

			after := f.Snapshot()
			if dp.killed.Load() || after.Phase != "ready" {
				t.Fatalf("valid single-cap expiry should defer to watcher, not abort: killed=%v phase=%s",
					dp.killed.Load(), after.Phase)
			}
		})
	})
}

// R3-A5: Delayed same-boot expiry recovery must record consumed_windows against
// the original expiry timestamp's window (09:00-10:00), blocking UTC rollback
// re-entry at 10:30 recovery AND avoiding falsely consuming 11:00-12:00 at 11:15 recovery.
func TestRegressionR3_A5_DelayedExpiryAttributesConsumedWindowToOriginalExpiry(t *testing.T) {
	const winYAML = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "09:00"
      end: "10:00"
      outbound: true
    - id: win2
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "11:00"
      end: "12:00"
      outbound: true
`
	tIssue := time.Date(2027, 1, 4, 9, 15, 0, 0, time.UTC)
	tExp := time.Date(2027, 1, 4, 9, 45, 0, 0, time.UTC)
	tRoll := time.Date(2027, 1, 4, 9, 30, 0, 0, time.UTC)
	t1030 := time.Date(2027, 1, 4, 10, 30, 0, 0, time.UTC)
	t1105 := time.Date(2027, 1, 4, 11, 5, 0, 0, time.UTC)
	t1115 := time.Date(2027, 1, 4, 11, 15, 0, 0, time.UTC)
	boot0 := time.Hour

	setupExpiredSessionOnSameBoot := func(t *testing.T) (store.Paths, *store.Root, store.RingConfiguration, *ScheduleEvaluator) {
		t.Helper()
		m, first := newRetryFixture(t, winYAML, nil)
		cfg, commit := commitRingYAMLForTest(t, m.paths, winYAML, 0)
		_ = m.Shutdown(t.Context())

		clk0 := &diagClock{sample: ClockSample{UTC: tIssue, Monotonic: boot0, Boot: boot0}}
		m, err := NewManager(m.paths, m.root, Options{Clock: clk0})
		if err != nil {
			t.Fatal(err)
		}
		m.bootID = func() (string, error) { return "boot-A", nil }
		if err := m.disk.ArmTemplate(m.Snapshot().Binding, store.RingArmedTemplateFromConfig(cfg), commit.Revision); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatal(err)
		}
		m.mu.Lock()
		if err := m.refreshLocked(); err != nil {
			m.mu.Unlock()
			_ = m.Shutdown(context.Background())
			t.Fatal(err)
		}
		m.mu.Unlock()
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		// Start a 30m bounded session at 09:15 (expires at 09:45 inside 09:00-10:00).
		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: 30 * time.Minute,
		}); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatal(err)
		}
		lim := readLimits(t, m)
		if !lim.Session.Deadline.Equal(tExp) || lim.Session.BootID != "boot-A" {
			_ = m.Shutdown(context.Background())
			t.Fatalf("unexpected persisted session limit: %+v want deadline=%v boot=boot-A", lim.Session, tExp)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		sched, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return m.paths, m.root, cfg, sched
	}

	t.Run("recovery_at_10_30_records_09_00_and_blocks_utc_rollback_after_win2", func(t *testing.T) {
		paths, root, _, sched := setupExpiredSessionOnSameBoot(t)
		win1 := sched.CurrentWindow(tExp)
		win2 := sched.CurrentWindow(t1105)
		if win1 == nil || win2 == nil {
			t.Fatalf("expected win1 and win2: %v %v", win1, win2)
		}

		// Restart on the same boot at 10:30 (between win1 and win2).
		clk1030 := &diagClock{sample: ClockSample{
			UTC:       t1030,
			Monotonic: boot0 + t1030.Sub(tIssue),
			Boot:      boot0 + t1030.Sub(tIssue),
		}}
		m2, err := NewManager(paths, root, Options{Clock: clk1030})
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Shutdown(context.Background())
		m2.bootID = func() (string, error) { return "boot-A", nil }
		var launches atomic.Int32
		m2.launch = func(context.Context) (*child, error) {
			launches.Add(1)
			return limitsPlugin().c, nil
		}
		m2.baseline(m2.Snapshot().AuthGeneration)

		if launches.Load() != 0 {
			t.Fatalf("baseline launched outside windows at 10:30: launches=%d", launches.Load())
		}
		lim := readLimits(t, m2)
		if _, ok := store.FindConsumedWindow(lim, win1.InstanceID); !ok {
			t.Fatalf("10:30 delayed recovery did not record 09:00-10:00 in consumed_windows: %+v", lim.ConsumedWindows)
		}
		if _, ok := store.FindConsumedWindow(lim, win2.InstanceID); ok {
			t.Fatalf("10:30 delayed recovery falsely consumed 11:00-12:00: %+v", lim.ConsumedWindows)
		}
		snap := m2.Snapshot()
		if !snap.ManualStop.Active || !snap.ManualStop.RecordedAt.Equal(tExp) {
			t.Fatalf("expected ManualStop anchored to origExpiry %v, got %+v", tExp, snap.ManualStop)
		}

		// Next window (11:05) releases ManualStop and allows win2.
		decWin2 := ResolveEffectivePolicy(PrecedenceInput{
			Now: t1105, State: snap.RingAuthorizationState, Limits: lim, Schedule: sched,
		})
		if !decWin2.ShouldRunPlugin || decWin2.ManualStop.Active || !decWin2.Effective.Outbound {
			t.Fatalf("expected win2 allowed at 11:05, got shouldRun=%v stop=%+v eff=%+v",
				decWin2.ShouldRunPlugin, decWin2.ManualStop, decWin2.Effective)
		}

		// After ManualStop released in win2, UTC rollback back into 09:00-10:00 MUST stay blocked!
		releasedState := snap.RingAuthorizationState
		releasedState.ManualStop = decWin2.ManualStop
		decRollback := ResolveEffectivePolicy(PrecedenceInput{
			Now: tRoll, State: releasedState, Limits: lim, Schedule: sched,
		})
		if decRollback.ShouldRunPlugin || decRollback.StopReason != "session_expired" {
			t.Fatalf("UTC rollback into 09:00-10:00 was not blocked by consumed_windows: shouldRun=%v reason=%q",
				decRollback.ShouldRunPlugin, decRollback.StopReason)
		}
	})

	t.Run("recovery_at_11_15_records_09_00_and_does_not_consume_11_00", func(t *testing.T) {
		paths, root, _, sched := setupExpiredSessionOnSameBoot(t)
		win1 := sched.CurrentWindow(tExp)
		win2 := sched.CurrentWindow(t1115)
		if win1 == nil || win2 == nil {
			t.Fatalf("expected win1 and win2: %v %v", win1, win2)
		}

		// Restart on the same boot directly inside win2 at 11:15.
		clk1115 := &diagClock{sample: ClockSample{
			UTC:       t1115,
			Monotonic: boot0 + t1115.Sub(tIssue),
			Boot:      boot0 + t1115.Sub(tIssue),
		}}
		m2, err := NewManager(paths, root, Options{Clock: clk1115})
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Shutdown(context.Background())
		m2.bootID = func() (string, error) { return "boot-A", nil }
		var launches atomic.Int32
		m2.launch = func(context.Context) (*child, error) {
			launches.Add(1)
			return limitsPlugin().c, nil
		}
		m2.baseline(m2.Snapshot().AuthGeneration)

		lim := readLimits(t, m2)
		if _, ok := store.FindConsumedWindow(lim, win1.InstanceID); !ok {
			t.Fatalf("11:15 delayed recovery did not record 09:00-10:00 in consumed_windows: %+v", lim.ConsumedWindows)
		}
		if _, ok := store.FindConsumedWindow(lim, win2.InstanceID); ok {
			t.Fatalf("11:15 delayed recovery falsely consumed 11:00-12:00: %+v", lim.ConsumedWindows)
		}
		if snap := m2.Snapshot(); launches.Load() != 1 || snap.Phase != "ready" || !snap.Effective.Outbound {
			t.Fatalf("11:15 recovery failed to start unconsumed win2: launches=%d phase=%s eff=%+v stop=%+v",
				launches.Load(), snap.Phase, snap.Effective, snap.ManualStop)
		}

		// And UTC rollback back into 09:00-10:00 is still blocked!
		decRollback := ResolveEffectivePolicy(PrecedenceInput{
			Now: tRoll, State: m2.Snapshot().RingAuthorizationState, Limits: lim, Schedule: sched,
		})
		if decRollback.ShouldRunPlugin || decRollback.StopReason != "session_expired" {
			t.Fatalf("UTC rollback into 09:00-10:00 was not blocked after 11:15 recovery: shouldRun=%v reason=%q",
				decRollback.ShouldRunPlugin, decRollback.StopReason)
		}
	})

	t.Run("per_capability_delayed_expiry_at_11_15_attributes_to_09_00", func(t *testing.T) {
		cfg, err := store.DecodeRingConfig([]byte(winYAML))
		if err != nil {
			t.Fatal(err)
		}
		sched, err := NewScheduleEvaluator(t.TempDir(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		win1 := sched.CurrentWindow(tExp)
		win2 := sched.CurrentWindow(t1115)
		origOut := sched.timeLimitAt(tIssue, tExp, ClockSample{UTC: tIssue, Monotonic: boot0, Boot: boot0}, "boot-A")
		prior := store.RingLimits{Revision: 1, Outbound: origOut}
		now1115 := ClockSample{UTC: t1115, Monotonic: boot0 + t1115.Sub(tIssue), Boot: boot0 + t1115.Sub(tIssue)}

		next, stops, err := tightenLimits(prior, store.RingStop{}, store.RingCapabilityStops{}, 24*time.Hour, now1115, "boot-A", sched)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := store.FindConsumedWindow(next, win1.InstanceID); !ok {
			t.Fatalf("per-cap delayed recovery did not consume 09:00-10:00: %+v", next.ConsumedWindows)
		}
		if _, ok := store.FindConsumedWindow(next, win2.InstanceID); ok {
			t.Fatalf("per-cap delayed recovery falsely consumed 11:00-12:00: %+v", next.ConsumedWindows)
		}
		if !stops["outbound"].RecordedAt.Equal(tExp) {
			t.Fatalf("per-cap stop RecordedAt = %v, want origExpiry %v", stops["outbound"].RecordedAt, tExp)
		}
	})
}
