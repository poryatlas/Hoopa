package ring

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func advanceManagerClockTo(t *testing.T, m *Manager, source *simulatedWakeClock, p PluginTransport, target time.Time) {
	t.Helper()
	synctest.Wait()
	now, err := source.Sample()
	if err != nil {
		t.Fatal(err)
	}
	left := target.UTC().Sub(now.UTC)
	if left <= 0 {
		t.Fatalf("clock did not advance: %v", left)
	}
	m.mu.Lock()
	for left > 0 {
		step := min(left, RenewalCadence)
		left -= step
		source.mu.Lock()
		source.offset.UTC = source.offset.UTC.Add(step)
		source.offset.Monotonic += step
		source.offset.Boot += step
		source.mu.Unlock()
		live, gen := m.child.live, m.state.AuthGeneration
		req, err := live.Next(gen)
		if err != nil {
			m.mu.Unlock()
			t.Fatal("issue", err)
		}
		ack, err := p.Renew(t.Context(), req)
		if err == nil {
			err = live.Accept(gen, ack)
		}
		if err != nil {
			m.mu.Unlock()
			t.Fatal("heartbeat", req.HeartbeatSeq, err)
		}
	}
	m.mu.Unlock()
	time.Sleep(150 * time.Millisecond)
	synctest.Wait()
}

// R4-A1: Widening a schedule window on a running template session must disarm
// durable template arming AND retain the original authorized deadline ceiling
// across InstallCommittedConfig and rotate so ticket rotation can NEVER extend
// past the original authorized end (11:00 -> 12:00).
func TestRegressionR4_A1_WideningScheduleWindowDoesNotRotateRunningTemplatePastOriginalEnd(t *testing.T) {
	t.Run("widening_window_caps_hard_end_and_blocks_rotation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const win10to11 = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  allow_peers: [peer-1]
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "10:00"
      end: "11:00"
      inbound: true
`
			const win10to12 = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  allow_peers: [peer-1]
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "10:00"
      end: "12:00"
      inbound: true
`
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(paths.RingConfigPath(), []byte(win10to11), 0600); err != nil {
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

			commitCfg := func(yamlText string) (store.RingConfiguration, ConfigCommitReceipt) {
				if err := os.WriteFile(paths.RingConfigPath(), []byte(yamlText), 0600); err != nil {
					t.Fatal(err)
				}
				lock, err := paths.LockConfig(true)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				cfg, _, err := store.LoadRingConfig(lock.Root())
				if err != nil {
					t.Fatal(err)
				}
				prior, err := store.LoadRingCommit(root)
				if err != nil {
					t.Fatal(err)
				}
				commit, err := lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), prior.Revision, "")
				if err != nil {
					t.Fatal(err)
				}
				return cfg, ConfigCommitReceipt{Revision: commit.Revision, Digest: commit.Digest}
			}
			_, _ = commitCfg(win10to11)

			t1000 := time.Date(2027, 1, 4, 10, 0, 0, 0, time.UTC)
			t1100 := time.Date(2027, 1, 4, 11, 0, 0, 0, time.UTC)
			source := &simulatedWakeClock{
				start:  time.Now(),
				marker: 1,
				offset: ClockSample{UTC: t1000, Boot: time.Hour, Monotonic: time.Minute},
			}
			var activeWP *wakePlugin
			m, err := NewManager(paths, root, Options{
				Clock: source,
				LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
					wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
					wp.c = &child{id: id, done: make(chan struct{})}
					wp.c.PluginTransport = wp
					activeWP = wp
					return wp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Shutdown(context.Background())

			// Arm & start 10:00-11:00 inbound-only schedule window via bare `ring up`.
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatalf("bare ring up failed: %v", err)
			}
			synctest.Wait()

			initial := m.Snapshot()
			if initial.Phase != "ready" || initial.Effective != (wire.Capabilities{Inbound: true}) || !initial.Binding.TemplateArmed {
				t.Fatalf("unexpected initial template state: phase=%s eff=%+v armed=%v", initial.Phase, initial.Effective, initial.Binding.TemplateArmed)
			}
			if !initial.Authorization.HardEnd.Equal(t1100) || initial.Authorization.TicketRotation || !initial.Authorization.RotateAt.IsZero() {
				t.Fatalf("unexpected initial auth: %+v", initial.Authorization)
			}

			// Widen schedule window to 10:00-12:00 and commit via full apply pipeline.
			widenedCfg, err := store.DecodeRingConfig([]byte(win10to12))
			if err != nil {
				t.Fatal(err)
			}
			release := m.BeginConfigApply()
			plan, err := m.PlanAppliedConfig(t.Context(), widenedCfg, nil)
			if err != nil {
				release()
				t.Fatal(err)
			}
			if err := m.TightenForApply(t.Context(), plan); err != nil {
				release()
				t.Fatal(err)
			}
			widenedCfg, receipt := commitCfg(win10to12)
			if err := m.InstallCommittedConfig(t.Context(), widenedCfg, nil, receipt); err != nil {
				release()
				t.Fatal(err)
			}
			release()
			synctest.Wait()

			after := m.Snapshot()
			if after.Binding.TemplateArmed {
				t.Fatalf("widening schedule window failed to disarm template: %+v", after.Binding)
			}
			if !after.Authorization.HardEnd.Equal(t1100) {
				t.Fatalf("HardEnd extended past original 11:00 deadline: got=%v want=%v", after.Authorization.HardEnd, t1100)
			}
			if after.Authorization.Inbound == nil || !after.Authorization.Inbound.HardEnd.Equal(t1100) {
				t.Fatalf("Inbound HardEnd extended past 11:00: %+v", after.Authorization.Inbound)
			}
			if after.Authorization.TicketRotation || !after.Authorization.RotateAt.IsZero() {
				t.Fatalf("widening window marked running template as rotatable: %+v", after.Authorization)
			}
			if after.Inbound.Deadline == nil || after.Inbound.Deadline.NotAfterUnixMS != uint64(t1100.UnixMilli()) {
				t.Fatalf("wire deadline changed from 11:00: %+v", after.Inbound.Deadline)
			}

			m.mu.Lock()
			activeCopy := *m.active
			activeRotateAt := m.active.decision.RotateAt
			genBeforeRotate := m.state.AuthGeneration
			m.mu.Unlock()
			if !activeRotateAt.IsZero() {
				t.Fatalf("m.active.decision.RotateAt became non-zero after widening: %v", activeRotateAt)
			}

			// Advance smoothly to 10:45 (heartbeats stay fresh) and explicitly invoke
			// rotate — neither watchPolicy nor rotate may extend past 11:00!
			t1045 := time.Date(2027, 1, 4, 10, 45, 0, 0, time.UTC)
			advanceManagerClockTo(t, m, source, activeWP, t1045)

			m.rotate(t.Context(), genBeforeRotate, activeCopy, t1045)
			synctest.Wait()

			afterRot := m.Snapshot()
			if afterRot.Inbound.Deadline == nil || afterRot.Inbound.Deadline.NotAfterUnixMS != uint64(t1100.UnixMilli()) {
				t.Fatalf("rotate at 10:45 extended Inbound deadline past 11:00: got=%+v wantMS=%d", afterRot.Inbound.Deadline, uint64(t1100.UnixMilli()))
			}
			if !afterRot.Authorization.HardEnd.Equal(t1100) || afterRot.Authorization.TicketRotation || !afterRot.Authorization.RotateAt.IsZero() {
				t.Fatalf("rotate at 10:45 mutated authorization metadata: %+v", afterRot.Authorization)
			}
		})
	})

	t.Run("narrowing_long_window_preserves_legitimate_rolling_rotation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const win23h = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  allow_peers: [peer-1]
schedule:
  timezone: UTC
  windows:
    - id: win_long
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "00:00"
      end: "23:00"
      inbound: true
`
			const win18h = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  allow_peers: [peer-1]
schedule:
  timezone: UTC
  windows:
    - id: win_long
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "00:00"
      end: "18:00"
      inbound: true
`
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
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

			commitCfg := func(yamlText string) (store.RingConfiguration, ConfigCommitReceipt) {
				if err := os.WriteFile(paths.RingConfigPath(), []byte(yamlText), 0600); err != nil {
					t.Fatal(err)
				}
				lock, err := paths.LockConfig(true)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				cfg, _, err := store.LoadRingConfig(lock.Root())
				if err != nil {
					t.Fatal(err)
				}
				prior, err := store.LoadRingCommit(root)
				if err != nil {
					t.Fatal(err)
				}
				commit, err := lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), prior.Revision, "")
				if err != nil {
					t.Fatal(err)
				}
				return cfg, ConfigCommitReceipt{Revision: commit.Revision, Digest: commit.Digest}
			}
			_, _ = commitCfg(win23h)

			t0000 := time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)
			t1800 := time.Date(2027, 1, 4, 18, 0, 0, 0, time.UTC)
			source := &simulatedWakeClock{
				start:  time.Now(),
				marker: 1,
				offset: ClockSample{UTC: t0000, Boot: time.Hour, Monotonic: time.Minute},
			}
			var activeWP *wakePlugin
			m, err := NewManager(paths, root, Options{
				Clock: source,
				LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
					wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
					wp.c = &child{id: id, done: make(chan struct{})}
					wp.c.PluginTransport = wp
					activeWP = wp
					return wp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Shutdown(context.Background())

			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()

			// Narrow 00:00-23:00 -> 00:00-18:00; HardEnd must tighten to 18:00 while keeping rotation at 11:45.
			narrowCfg, err := store.DecodeRingConfig([]byte(win18h))
			if err != nil {
				t.Fatal(err)
			}
			release := m.BeginConfigApply()
			plan, err := m.PlanAppliedConfig(t.Context(), narrowCfg, nil)
			if err != nil {
				release()
				t.Fatal(err)
			}
			if err := m.TightenForApply(t.Context(), plan); err != nil {
				release()
				t.Fatal(err)
			}
			narrowCfg, receipt := commitCfg(win18h)
			if err := m.InstallCommittedConfig(t.Context(), narrowCfg, nil, receipt); err != nil {
				release()
				t.Fatal(err)
			}
			release()
			synctest.Wait()

			afterNarrow := m.Snapshot()
			if !afterNarrow.Authorization.HardEnd.Equal(t1800) || !afterNarrow.Authorization.TicketRotation {
				t.Fatalf("narrowed 18h window lost rolling rotation or failed to tighten HardEnd: %+v", afterNarrow.Authorization)
			}

			// Re-widening back to 23:00 must stay capped at the tightened 18:00 ceiling!
			rewidenCfg, err := store.DecodeRingConfig([]byte(win23h))
			if err != nil {
				t.Fatal(err)
			}
			release2 := m.BeginConfigApply()
			plan2, err := m.PlanAppliedConfig(t.Context(), rewidenCfg, nil)
			if err != nil {
				release2()
				t.Fatal(err)
			}
			if err := m.TightenForApply(t.Context(), plan2); err != nil {
				release2()
				t.Fatal(err)
			}
			rewidenCfg, receipt2 := commitCfg(win23h)
			if err := m.InstallCommittedConfig(t.Context(), rewidenCfg, nil, receipt2); err != nil {
				release2()
				t.Fatal(err)
			}
			release2()
			synctest.Wait()

			afterRewiden := m.Snapshot()
			if !afterRewiden.Authorization.HardEnd.Equal(t1800) || !afterRewiden.Authorization.TicketRotation {
				t.Fatalf("re-widening relaxed tightened 18h ceiling: %+v", afterRewiden.Authorization)
			}

			// Advance smoothly to 11:45+2s -> watchPolicy rotates cleanly to 18:00 (not 23:00)!
			t1145 := time.Date(2027, 1, 4, 11, 45, 2, 0, time.UTC)
			advanceManagerClockTo(t, m, source, activeWP, t1145)

			rotated := m.Snapshot()
			if rotated.Inbound.Deadline == nil || rotated.Inbound.Deadline.NotAfterUnixMS != uint64(t1800.UnixMilli()) || rotated.Authorization.TicketRotation {
				t.Fatalf("rotation did not land on tightened 18:00 ceiling: dl=%+v auth=%+v", rotated.Inbound.Deadline, rotated.Authorization)
			}
		})
	})
}

type failingRelayRevokePlugin struct {
	*fullRelayWakePlugin
	mode  string
	armed atomic.Bool
}

func (p *failingRelayRevokePlugin) PolicyRevoke(ctx context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	if p.armed.Load() {
		switch p.mode {
		case "rpc_error":
			return wire.RevokeResponse{}, io.ErrUnexpectedEOF
		case "incomplete_proof":
			ack, err := p.fullRelayWakePlugin.PolicyRevoke(ctx, r)
			ack.RelayRevocation = wire.RelayRevocation{SessionsZero: new(true), PrefsCleared: new(true), UDPReleased: new(false)}
			return ack, err
		}
	}
	return p.fullRelayWakePlugin.PolicyRevoke(ctx, r)
}

func (p *failingRelayRevokePlugin) Shutdown(ctx context.Context, gen uint64, req wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	if p.armed.Load() && p.mode == "shutdown_error" {
		return wire.ShutdownResponse{}, io.ErrUnexpectedEOF
	}
	return p.fullRelayWakePlugin.Shutdown(ctx, gen, req)
}

// R4-A2: Relay pre-sleep revocation failure (RPC error, incomplete 3-way proof,
// Shutdown failure) or forced reap must STILL durably persist pre_sleep
// ManualStop before returning ErrUnconfirmed so a restarted daemon cannot
// auto-start Relay at startup or the next schedule window.
func TestRegressionR4_A2_PreSleepRevokeFailurePersistsRelayProtectionAcrossRestart(t *testing.T) {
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
	for _, failureMode := range []string{"rpc_error", "incomplete_proof", "shutdown_error"} {
		t.Run(failureMode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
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
					start:  time.Now(),
					marker: 1,
					offset: ClockSample{UTC: tWin1, Boot: time.Hour, Monotonic: time.Minute},
				}
				var activePlugin *failingRelayRevokePlugin
				m, err := NewManager(paths, root, Options{
					Clock:        source,
					SleepMonitor: &relayMonitor{},
					LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
						wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
						wp.c = &child{id: id, done: make(chan struct{})}
						fp := &failingRelayRevokePlugin{
							fullRelayWakePlugin: &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}},
							mode:                failureMode,
						}
						activePlugin = fp
						wp.c.PluginTransport = fp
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
				activePlugin.armed.Store(true)

				m.mu.Lock()
				owner := m.activeRelayOwner
				m.mu.Unlock()
				if owner == nil || owner.Coordinator == nil {
					_ = m.Shutdown(context.Background())
					t.Fatal("expected active Relay owner")
				}

				// Pre-sleep callback fails revocation / proof / shutdown -> must return ErrUnconfirmed
				// AND still durably persist ManualStop{Active: true, Reason: "pre_sleep"}.
				if err := owner.Coordinator.Revoke(t.Context()); !errors.Is(err, ErrUnconfirmed) {
					_ = m.Shutdown(context.Background())
					t.Fatalf("expected ErrUnconfirmed on %s, got %v", failureMode, err)
				}
				synctest.Wait()

				snap := m.Snapshot()
				if snap.Phase != "blocked" || !snap.Lockdown.Active {
					_ = m.Shutdown(context.Background())
					t.Fatalf("expected blocked lockdown state after unconfirmed pre-sleep, got phase=%s lockdown=%+v", snap.Phase, snap.Lockdown)
				}
				if !snap.ManualStop.Active || snap.ManualStop.Reason != "pre_sleep" {
					_ = m.Shutdown(context.Background())
					t.Fatalf("%s did not durably persist pre_sleep ManualStop: %+v", failureMode, snap.ManualStop)
				}
				_ = m.Shutdown(context.Background())

				// Restart fresh Manager on same state root (both at startup in win1 and in next window win2).
				for _, tc := range []struct {
					name string
					at   time.Time
				}{
					{name: "restart_same_window", at: time.Date(2027, 1, 4, 9, 35, 0, 0, time.UTC)},
					{name: "restart_next_window", at: time.Date(2027, 1, 4, 11, 15, 0, 0, time.UTC)},
				} {
					restartClk := &simulatedWakeClock{
						start:  time.Now(),
						marker: 2,
						offset: ClockSample{UTC: tc.at, Boot: 2 * time.Hour, Monotonic: 2 * time.Hour},
					}
					var launches atomic.Int32
					restarted, err := NewManager(paths, root, Options{
						Clock:        restartClk,
						SleepMonitor: &relayMonitor{},
						LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
							launches.Add(1)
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
					if launches.Load() != 0 || rSnap.Phase != "stopped" || rSnap.Effective != (wire.Capabilities{}) {
						_ = restarted.Shutdown(context.Background())
						t.Fatalf("%s: restarted daemon auto-started Relay after %s: launches=%d phase=%s eff=%+v",
							tc.name, failureMode, launches.Load(), rSnap.Phase, rSnap.Effective)
					}
					if !rSnap.ManualStop.Active || rSnap.ManualStop.Reason != "pre_sleep" {
						_ = restarted.Shutdown(context.Background())
						t.Fatalf("%s: restarted daemon missing pre_sleep ManualStop: %+v", tc.name, rSnap.ManualStop)
					}
					_ = restarted.Shutdown(context.Background())
				}
			})
		})
	}
}

// R4-A3: After pre-sleep revocation on an armed periodic Relay template,
// enabling Outbound transfers pre_sleep to PerCapabilityStops.Relay; a
// subsequent `relay off` MUST NOT downgrade PerCapabilityStops.Relay from
// "pre_sleep" to "disabled", keeping Relay blocked across restart and next
// schedule window until explicit manual Relay authorization.
func TestRegressionR4_A3_RelayOffPreservesPreSleepPerCapabilityProtection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const relayWinYAML = `schema_version: v2
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
outbound:
  allowed_peers: [peer-1]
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
			start:  time.Now(),
			marker: 1,
			offset: ClockSample{UTC: tWin1, Boot: time.Hour, Monotonic: time.Minute},
		}
		m, err := NewManager(paths, root, Options{
			Clock:        source,
			SleepMonitor: &relayMonitor{},
			LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
				wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
				wp.c = &child{id: id, done: make(chan struct{})}
				fp := &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}}
				wp.c.PluginTransport = fp
				return fp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// 1. Arm & start periodic Relay template, then complete pre-sleep revocation.
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatal(err)
		}
		synctest.Wait()
		m.mu.Lock()
		owner := m.activeRelayOwner
		binding := owner.Coordinator.Status().RelayBinding
		m.mu.Unlock()
		if _, err := m.revokeRelayFromCoordinator(t.Context(), owner, binding); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatalf("pre-sleep revoke failed: %v", err)
		}
		if snap := m.Snapshot(); !snap.ManualStop.Active || snap.ManualStop.Reason != "pre_sleep" {
			_ = m.Shutdown(context.Background())
			t.Fatalf("expected pre_sleep ManualStop, got %+v", snap.ManualStop)
		}

		// 2. Run `outbound enable --for 1m` -> transfers pre_sleep to PerCapabilityStops.Relay.
		if err := m.SetCapabilityAt(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, "outbound", true, time.Minute); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatalf("outbound enable failed: %v", err)
		}
		synctest.Wait()
		afterOut := m.Snapshot()
		if afterOut.Effective != (wire.Capabilities{Outbound: true}) ||
			!afterOut.PerCapabilityStops.Relay.Active || afterOut.PerCapabilityStops.Relay.Reason != "pre_sleep" {
			_ = m.Shutdown(context.Background())
			t.Fatalf("expected pre_sleep transferred to Relay stop: eff=%+v stops=%+v", afterOut.Effective, afterOut.PerCapabilityStops)
		}

		// 3. Run `relay off` (disabling already-disabled Relay) -> MUST preserve Reason == "pre_sleep"!
		if _, err := m.DisableRelay(t.Context(), wire.NewID()); err != nil {
			_ = m.Shutdown(context.Background())
			t.Fatalf("relay off failed: %v", err)
		}
		synctest.Wait()
		afterOff := m.Snapshot()
		if !afterOff.PerCapabilityStops.Relay.Active || afterOff.PerCapabilityStops.Relay.Reason != "pre_sleep" {
			_ = m.Shutdown(context.Background())
			t.Fatalf("relay off downgraded Relay stop: %+v", afterOff.PerCapabilityStops.Relay)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}

		// 4. Restart daemon & advance to next schedule window (win2: 11:15 UTC).
		tWin2 := time.Date(2027, 1, 4, 11, 15, 0, 0, time.UTC)
		source2 := &simulatedWakeClock{
			start:  time.Now(),
			marker: 2,
			offset: ClockSample{UTC: tWin2, Boot: 3 * time.Hour, Monotonic: 3 * time.Hour},
		}
		restarted, err := NewManager(paths, root, Options{
			Clock:        source2,
			SleepMonitor: &relayMonitor{},
			LabPlugin: func(_ context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
				wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source2, entered: make(chan struct{}), release: make(chan struct{})}
				wp.c = &child{id: id, done: make(chan struct{})}
				fp := &fullRelayWakePlugin{relayWakePlugin: &relayWakePlugin{wakePlugin: wp}}
				wp.c.PluginTransport = fp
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
		if rSnap.Effective.Relay {
			t.Fatalf("Relay auto-started at next window after relay off: eff=%+v stops=%+v", rSnap.Effective, rSnap.PerCapabilityStops)
		}
		if !rSnap.PerCapabilityStops.Relay.Active || rSnap.PerCapabilityStops.Relay.Reason != "pre_sleep" {
			t.Fatalf("PerCapabilityStops.Relay lost pre_sleep across restart/window: %+v", rSnap.PerCapabilityStops.Relay)
		}

		// 5. Explicit manual Relay authorization DOES clear pre_sleep and enable Relay.
		if err := restarted.EnableRelay(t.Context(), wire.NewID(), rSnap.AuthGeneration, 10*time.Minute); err != nil {
			t.Fatalf("explicit manual Relay authorization failed: %v", err)
		}
		synctest.Wait()
		upSnap := restarted.Snapshot()
		if !upSnap.Effective.Relay || upSnap.PerCapabilityStops.Relay.Active {
			t.Fatalf("explicit manual Relay authorization did not clear pre_sleep cleanly: eff=%+v stop=%+v",
				upSnap.Effective, upSnap.PerCapabilityStops.Relay)
		}
	})
}

// R4-A5: When a secondary capability (Inbound) has expired before watchPolicy
// acts, refreshIdentity taking the statusEffectiveMatchesExpiry deferral path
// must STILL monotonically persist any observed earlier KeyExpiryAt to
// limits.json, m.bounds, and m.keyExpiryBound so a subsequent refresh returning
// a later KeyExpiryAt can never lose the stricter cap.
func TestRegressionR4_A5_SecondaryCapExpiryStillPersistsEarlierKeyExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBoundedWakeFixture(t, "outbound: {allowed_peers: [peer-1]}\ninbound: {allow_peers: [peer-1]}\nschedule: {max_session: 24h}\n")
		f.bootID = func() (string, error) { return "boot-A", nil }
		startSample, err := f.source.Sample()
		if err != nil {
			t.Fatal(err)
		}
		t0 := startSample.UTC

		var keyExpiryMS atomic.Uint64
		keyExpiryMS.Store(uint64(t0.Add(24 * time.Hour).UnixMilli()))
		var statusEffOverride atomic.Bool
		dp := &dynamicStatusPlugin{
			retryTestPluginStateful: &retryTestPluginStateful{},
			statusF: func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				ms := keyExpiryMS.Load()
				base.KeyExpiryAtUnixMS = &ms
				if statusEffOverride.Load() {
					base.Effective = wire.Capabilities{Outbound: true}
				}
				return base, nil
			},
		}
		dp.c = &child{PluginTransport: dp, id: wire.NewID(), done: make(chan struct{}), kill: func() { dp.killed.Store(true); dp.Close() }}
		f.first = &wakePlugin{retryTestPluginStateful: dp.retryTestPluginStateful, clock: f.source}
		f.launch = func(context.Context) (*child, error) { return dp.c, nil }

		// Authorize Outbound for 1h and Inbound for 1m.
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

		// Advance smoothly to 59s (keeping heartbeats fresh), then step 2s past
		// Inbound's 1m expiry BEFORE watchPolicy's 100ms ticker acts.
		advanceWakeClockTo(t, f, t0.Add(59*time.Second))
		f.source.mu.Lock()
		f.source.offset.UTC = f.source.offset.UTC.Add(2 * time.Second)
		f.source.offset.Monotonic += 2 * time.Second
		f.source.offset.Boot += 2 * time.Second
		f.source.mu.Unlock()
		afterSample, err := f.source.Sample()
		if err != nil {
			t.Fatal(err)
		}
		tAfterInbound := afterSample.UTC

		f.mu.Lock()
		now, err := f.clock.check(false)
		exp := f.expiredLocked(now)
		eff := f.state.Effective
		gen := f.state.AuthGeneration
		f.mu.Unlock()
		if err != nil || exp != (wire.Capabilities{Inbound: true}) || eff != (wire.Capabilities{Outbound: true, Inbound: true}) {
			t.Fatalf("setup invariant failed: err=%v exp=%+v eff=%+v", err, exp, eff)
		}

		// 1st refreshIdentity while Inbound is expired: returns matching surviving
		// Effective={Outbound:true} with shortened KeyExpiryAt = now + 5m.
		earlyExpiry := tAfterInbound.Add(5 * time.Minute).Truncate(time.Millisecond)
		keyExpiryMS.Store(uint64(earlyExpiry.UnixMilli()))
		statusEffOverride.Store(true)
		f.refreshIdentity(t.Context(), dp.c, gen)

		if dp.killed.Load() || f.Snapshot().Phase != "ready" {
			t.Fatalf("expected valid deferral to watcher, got killed=%v phase=%s", dp.killed.Load(), f.Snapshot().Phase)
		}
		lim1 := readLimits(t, f.Manager)
		if !lim1.Session.Deadline.Equal(earlyExpiry) {
			t.Fatalf("limits.json was not monotonically tightened on secondary-cap expiry path: got=%v want=%v",
				lim1.Session.Deadline, earlyExpiry)
		}
		f.mu.Lock()
		keyBound1 := f.keyExpiryBound.utc
		outBound1 := f.bounds["outbound"].utc
		live1 := f.liveLocked()
		f.mu.Unlock()
		if !live1 || !keyBound1.Equal(earlyExpiry) || !outBound1.Equal(earlyExpiry) {
			t.Fatalf("control-plane bounds not tightened to +5m: live=%v keyBound=%v outBound=%v want=%v",
				live1, keyBound1, outBound1, earlyExpiry)
		}

		// 2nd refreshIdentity returns a LATER KeyExpiryAt (+24h), and watcher drops
		// expired Inbound -> limits.json, keyExpiryBound, and Outbound MUST stay capped at +5m!
		keyExpiryMS.Store(uint64(t0.Add(24 * time.Hour).UnixMilli()))
		statusEffOverride.Store(false)
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()

		// Trigger another refreshIdentity with the later +24h KeyExpiryAt on the reduced generation.
		f.refreshIdentity(t.Context(), dp.c, f.Snapshot().AuthGeneration)

		lim2 := readLimits(t, f.Manager)
		if !lim2.Session.Deadline.Equal(earlyExpiry) {
			t.Fatalf("subsequent later KeyExpiryAt relaxed limits.json: got=%v want=%v", lim2.Session.Deadline, earlyExpiry)
		}
		after := f.Snapshot()
		if after.Phase != "ready" || after.Effective != (wire.Capabilities{Outbound: true}) {
			t.Fatalf("expected Outbound surviving after Inbound reduction: phase=%s eff=%+v", after.Phase, after.Effective)
		}
		if after.Outbound.Deadline == nil || after.Outbound.Deadline.NotAfterUnixMS != uint64(earlyExpiry.UnixMilli()) {
			t.Fatalf("surviving Outbound wire deadline not capped at +5m: dl=%+v wantMS=%d",
				after.Outbound.Deadline, uint64(earlyExpiry.UnixMilli()))
		}
		f.mu.Lock()
		keyBound2 := f.keyExpiryBound.utc
		outBound2 := f.bounds["outbound"].utc
		f.mu.Unlock()
		if !keyBound2.Equal(earlyExpiry) || !outBound2.Equal(earlyExpiry) {
			t.Fatalf("subsequent refresh relaxed bounds: keyBound=%v outBound=%v want=%v", keyBound2, outBound2, earlyExpiry)
		}

		// Advance smoothly to 1s before earlyExpiry (heartbeats keep c.live fresh):
		// admission must still be live, then 2s later past earlyExpiry it must deny!
		advanceWakeClockTo(t, f, earlyExpiry.Add(-time.Second))
		f.mu.Lock()
		liveJustBefore := f.liveLocked()
		f.mu.Unlock()
		if !liveJustBefore {
			t.Fatal("expected liveLocked() true 1s before earlyExpiry")
		}
		f.source.mu.Lock()
		f.source.offset.UTC = f.source.offset.UTC.Add(2 * time.Second)
		f.source.offset.Monotonic += 2 * time.Second
		f.source.offset.Boot += 2 * time.Second
		f.source.mu.Unlock()

		f.mu.Lock()
		liveAfter := f.liveLocked()
		f.mu.Unlock()
		if liveAfter {
			t.Fatal("liveLocked() stayed true after tightened +5m KeyExpiryAt elapsed")
		}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		if _, _, err := f.BeginStream(t.Context(), "peer-1", c1); !errors.Is(err, ErrStopped) {
			t.Fatalf("BeginStream succeeded after tightened +5m KeyExpiryAt elapsed: err=%v", err)
		}
	})
}
