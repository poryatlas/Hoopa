package ring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func newCounterlessWakeFixture(t *testing.T, declaration string, armTemplate bool, labPlugin func(ctx context.Context, id string, source *simulatedWakeClock, launches *atomic.Int32, first **wakePlugin) (PluginTransport, func(), chan struct{}, error)) *wakeFixture {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := "schema_version: v2\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n" + declaration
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
		start:     time.Now(),
		markerErr: os.ErrNotExist, // counter unavailable from startup
		offset:    ClockSample{UTC: time.Date(2000, 1, 3, 9, 30, 0, 0, time.UTC), Boot: time.Hour, Monotonic: time.Minute},
	}}
	f.Manager, err = NewManager(paths, root, Options{
		Clock:        f.source,
		SleepMonitor: platform.PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "absent")},
		LabPlugin: func(ctx context.Context, id string) (PluginTransport, func(), chan struct{}, error) {
			if labPlugin != nil {
				return labPlugin(ctx, id, f.source, &f.launches, &f.first)
			}
			p := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: f.source, entered: make(chan struct{}), release: make(chan struct{})}
			p.c = &child{id: id, done: make(chan struct{})}
			if f.launches.Add(1) == 1 {
				f.first = p
			} else if f.first != nil && !f.first.c.exited() {
				t.Error("replacement launched before the old child exited")
			}
			return p, func() { p.killed.Store(true); p.Close() }, p.c.done, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Shutdown(context.Background()) })
	if armTemplate {
		if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	}
	return f
}

func (c *simulatedWakeClock) suspendCounterless(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset.UTC = c.offset.UTC.Add(d)
	c.offset.Boot += d
}

func TestDaemonClockPolicy250msBoundariesAndDeadlineCrossing(t *testing.T) {
	base := ClockSample{
		UTC:       time.UnixMilli(1700000000000).UTC(),
		Monotonic: 10 * time.Second,
		Boot:      10 * time.Second,
	}

	// 1. Sub-250ms sleep gaps (9ms, 10ms, 249ms) remain trusted without fusing tracker.
	for _, gap := range []time.Duration{9 * time.Millisecond, 10 * time.Millisecond, 249 * time.Millisecond} {
		t.Run("trusted_gap_"+gap.String(), func(t *testing.T) {
			clk := &diagClock{sample: base, wakeSeq: 1, hasWake: true}
			mc := newManagerClock(clk)
			if _, err := mc.check(false); err != nil {
				t.Fatalf("initial check failed: %v", err)
			}
			clk.sample.UTC = clk.sample.UTC.Add(gap)
			clk.sample.Boot += gap
			if _, err := mc.check(false); err != nil {
				t.Fatalf("gap %v unexpectedly rejected: %v", gap, err)
			}
			d := mc.ClockDiagnostics()
			if d.RecoveryState != "healthy" || d.ClockFaultKind != "" || d.RecoveryBlocker != "" {
				t.Fatalf("gap %v diagnostics=%+v, want healthy", gap, d)
			}
			if d.BootMinusMonoMS == nil || *d.BootMinusMonoMS != gap.Milliseconds() {
				t.Fatalf("gap %v boot_minus_mono_ms=%v, want %d", gap, d.BootMinusMonoMS, gap.Milliseconds())
			}
		})
	}

	// 2. >=250ms sleep gaps (250ms, 500ms) quarantine with ErrReconcileRequired & sleep_gap.
	for _, gap := range []time.Duration{250 * time.Millisecond, 500 * time.Millisecond} {
		t.Run("suspend_gap_"+gap.String(), func(t *testing.T) {
			clk := &diagClock{sample: base, wakeSeq: 1, hasWake: true}
			mc := newManagerClock(clk)
			if _, err := mc.check(false); err != nil {
				t.Fatalf("initial check failed: %v", err)
			}
			clk.sample.UTC = clk.sample.UTC.Add(gap)
			clk.sample.Boot += gap
			if _, err := mc.check(false); !errors.Is(err, ErrReconcileRequired) {
				t.Fatalf("gap %v got err=%v, want ErrReconcileRequired", gap, err)
			}
			d := mc.ClockDiagnostics()
			if d.ClockFaultKind != "sleep_gap" || d.RecoveryState != "reconciling" {
				t.Fatalf("gap %v diagnostics=%+v, want sleep_gap/reconciling", gap, d)
			}
			if d.BootMinusMonoMS == nil || *d.BootMinusMonoMS != gap.Milliseconds() {
				t.Fatalf("gap %v boot_minus_mono_ms=%v, want %d", gap, d.BootMinusMonoMS, gap.Milliseconds())
			}
		})
	}

	// 3. <250ms pause (150ms) crossing a 50ms remaining deadline expires immediately.
	t.Run("sub_250ms_pause_crosses_50ms_deadline", func(t *testing.T) {
		clk := &diagClock{sample: base, hasWake: false}
		mc := newManagerClock(clk)
		ms := uint64(base.UTC.UnixMilli())
		deadline, err := mc.Bind(wire.Deadline{IssuedAtUnixMS: ms, TTLMS: 50, NotAfterUnixMS: ms + 50})
		if err != nil {
			t.Fatalf("bind 50ms deadline: %v", err)
		}
		if rem, err := deadline.Remaining(); err != nil || rem != 50*time.Millisecond {
			t.Fatalf("initial remaining=%v err=%v, want 50ms", rem, err)
		}
		// 150ms suspend: UTC and Boot advance 150ms, Monotonic advances 0.
		clk.sample.UTC = clk.sample.UTC.Add(150 * time.Millisecond)
		clk.sample.Boot += 150 * time.Millisecond
		// Tracker itself remains trusted (<250ms), while deadline MUST expire immediately!
		if _, err := mc.check(false); err != nil {
			t.Fatalf("150ms pause unexpectedly fused tracker: %v", err)
		}
		if _, err := deadline.Remaining(); !errors.Is(err, ErrDeadlineExpired) {
			t.Fatalf("50ms deadline after 150ms pause: got err=%v, want ErrDeadlineExpired", err)
		}
	})

	// 4. Negative sleep_gap boundaries: -9ms trusted, -10ms terminal ErrClockUntrusted.
	t.Run("negative_sleep_gap_boundaries", func(t *testing.T) {
		clk := &diagClock{sample: base, wakeSeq: 1, hasWake: true}
		mc := newManagerClock(clk)
		if _, err := mc.check(false); err != nil {
			t.Fatal(err)
		}
		clk.sample.Monotonic += 9 * time.Millisecond
		if _, err := mc.check(false); err != nil {
			t.Fatalf("-9ms sleep_gap unexpectedly rejected: %v", err)
		}

		// Crossing -10ms total (and direct -10ms) must be terminal negative_sleep_gap, never sleep!
		clk2 := &diagClock{sample: base, wakeSeq: 1, hasWake: true}
		mc2 := newManagerClock(clk2)
		if _, err := mc2.check(false); err != nil {
			t.Fatal(err)
		}
		clk2.sample.Monotonic += wire.NegativeSleepGapThreshold
		if _, err := mc2.check(false); !errors.Is(err, ErrClockUntrusted) {
			t.Fatalf("-10ms sleep_gap got err=%v, want ErrClockUntrusted", err)
		}
		d := mc2.ClockDiagnostics()
		if d.ClockFaultKind != "negative_sleep_gap" || d.RecoveryState != "terminal_restart_required" || d.RecoveryBlocker != "tracker_terminal" {
			t.Fatalf("-10ms diagnostics=%+v, want negative_sleep_gap/terminal_restart_required/tracker_terminal", d)
		}
		if d.BootMinusMonoMS == nil || *d.BootMinusMonoMS != -10 {
			t.Fatalf("-10ms boot_minus_mono_ms=%v, want -10", d.BootMinusMonoMS)
		}
		// Never revivable in-place even if monotonic catches back up.
		clk2.sample.Boot += wire.NegativeSleepGapThreshold
		if _, err := mc2.check(false); !errors.Is(err, ErrClockUntrusted) {
			t.Fatalf("terminal negative_sleep_gap revived: %v", err)
		}
	})

	// 5. Terminal clock faults: utc_backward, utc_skew (>2s standalone & during suspend), mono_backward, boot_backward, sample_error.
	for _, tc := range []struct {
		name        string
		mutate      func(*diagClock)
		wantFault   string
		wantBlocker string
	}{
		{
			name:        "utc_backward",
			mutate:      func(c *diagClock) { c.sample.UTC = c.sample.UTC.Add(-time.Millisecond) },
			wantFault:   "utc_backward",
			wantBlocker: "tracker_terminal",
		},
		{
			name:        "utc_skew_positive",
			mutate:      func(c *diagClock) { c.sample.UTC = c.sample.UTC.Add(wire.ClockTolerance + time.Nanosecond) },
			wantFault:   "utc_skew",
			wantBlocker: "tracker_terminal",
		},
		{
			name: "utc_skew_during_suspend",
			mutate: func(c *diagClock) {
				c.sample.Boot += 500 * time.Millisecond
				c.sample.UTC = c.sample.UTC.Add(500*time.Millisecond + wire.ClockTolerance + time.Millisecond)
			},
			wantFault:   "utc_skew",
			wantBlocker: "tracker_terminal",
		},
		{
			name:        "mono_backward",
			mutate:      func(c *diagClock) { c.sample.Monotonic -= time.Nanosecond },
			wantFault:   "mono_backward",
			wantBlocker: "tracker_terminal",
		},
		{
			name:        "boot_backward",
			mutate:      func(c *diagClock) { c.sample.Boot -= time.Nanosecond },
			wantFault:   "boot_backward",
			wantBlocker: "tracker_terminal",
		},
		{
			name:        "sample_error",
			mutate:      func(c *diagClock) { c.err = errors.New("read failed") },
			wantFault:   "sample_error",
			wantBlocker: "clock_sample_failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := &diagClock{sample: base, wakeSeq: 3, hasWake: true}
			mc := newManagerClock(clk)
			if _, err := mc.check(false); err != nil {
				t.Fatal(err)
			}
			tc.mutate(clk)
			if _, err := mc.check(false); !errors.Is(err, ErrClockUntrusted) {
				t.Fatalf("%s got err=%v, want ErrClockUntrusted", tc.name, err)
			}
			d := mc.ClockDiagnostics()
			if d.ClockFaultKind != tc.wantFault || d.RecoveryState != "terminal_restart_required" || d.RecoveryBlocker != tc.wantBlocker {
				t.Fatalf("%s diagnostics=%+v, want fault=%s state=terminal_restart_required blocker=%s",
					tc.name, d, tc.wantFault, tc.wantBlocker)
			}
		})
	}
}

func TestCounterlessNonRelayWakeAutoRecovery(t *testing.T) {
	t.Run("armed_template_recovers_after_3_stability_samples", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
			before := f.Snapshot()
			if before.Phase != "ready" || !before.Effective.Inbound || !before.Binding.TemplateArmed {
				t.Fatalf("fixture did not start armed: %+v", before)
			}
			if d := f.ClockDiagnostics(); d.KernelWakeKnown || d.RecoveryState != "healthy" {
				t.Fatalf("expected counterless healthy start, got %+v", d)
			}

			// Trigger >=250ms suspend without kernel wake counter.
			f.source.suspendCounterless(500 * time.Millisecond)
			if !f.ClockUntrusted() {
				t.Fatal("old tracker admitted after 500ms suspend")
			}
			synctest.Wait()

			// Old child must already be exited, while tracker is still reconciling during 3x500ms stability window.
			if !f.first.killed.Load() || f.launches.Load() != 1 {
				t.Fatalf("expected old child exited before stability completes: killed=%v launches=%d", f.first.killed.Load(), f.launches.Load())
			}
			if d := f.ClockDiagnostics(); d.RecoveryState != "reconciling" {
				t.Fatalf("expected reconciling during stability samples, got %+v", d)
			}

			// Advance past 2 stability intervals (3 consecutive samples at 0ms, 500ms, 1000ms).
			time.Sleep(1100 * time.Millisecond)
			synctest.Wait()

			after := f.Snapshot()
			if after.Phase != "ready" || !after.Effective.Inbound || after.InstanceID == "" ||
				after.InstanceID == before.InstanceID || after.AuthGeneration <= before.AuthGeneration ||
				f.launches.Load() != 2 || f.ClockUntrusted() {
				t.Fatalf("counterless auto-recovery failed: phase=%s reason=%s gen=%d->%d launches=%d",
					after.Phase, after.StopReason, before.AuthGeneration, after.AuthGeneration, f.launches.Load())
			}
			if d := f.ClockDiagnostics(); d.RecoveryState != "healthy" || d.ClockFaultKind != "" || d.RecoveryBlocker != "" {
				t.Fatalf("post-recovery diagnostics=%+v, want healthy", d)
			}
		})
	})

	t.Run("stability_sampling_rollback_disqualifies_wake", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
			f.source.suspendCounterless(500 * time.Millisecond)
			if !f.ClockUntrusted() {
				t.Fatal("old tracker admitted after suspend")
			}
			synctest.Wait()

			// Inject UTC rollback exceeding the 500ms stability interval so sample 2 observes wall < 0.
			f.source.mu.Lock()
			f.source.offset.UTC = f.source.offset.UTC.Add(-600 * time.Millisecond)
			f.source.mu.Unlock()

			time.Sleep(2 * time.Second)
			synctest.Wait()

			s := f.Snapshot()
			if s.Phase != "blocked" || s.StopReason != ErrClockUntrusted.Error() || s.InstanceID != "" ||
				f.launches.Load() != 1 || !f.ClockUntrusted() {
				t.Fatalf("rollback during stability sampling was not terminal: phase=%s reason=%s launches=%d", s.Phase, s.StopReason, f.launches.Load())
			}
			if d := f.ClockDiagnostics(); d.RecoveryState != "terminal_restart_required" || d.ClockFaultKind != "utc_backward" {
				t.Fatalf("diagnostics=%+v, want utc_backward/terminal_restart_required", d)
			}
		})
	})

	t.Run("transient_restart_bounded_backoff_1s_2s_4s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var failRemaining atomic.Int32
			var attemptTimes []time.Time

			f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, func(_ context.Context, id string, source *simulatedWakeClock, launches *atomic.Int32, first **wakePlugin) (PluginTransport, func(), chan struct{}, error) {
				n := launches.Add(1)
				if n > 1 {
					mu.Lock()
					attemptTimes = append(attemptTimes, time.Now())
					mu.Unlock()
					if failRemaining.Add(-1) >= 0 {
						return nil, nil, nil, errors.New("transient plugin start error")
					}
				}
				p := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
				p.c = &child{id: id, done: make(chan struct{})}
				if n == 1 {
					*first = p
				}
				return p, func() { p.killed.Store(true); p.Close() }, p.c.done, nil
			})

			// Fail initial wake attempt + 2 retries (succeed on 3rd retry after 1s + 2s + 4s).
			failRemaining.Store(3)
			f.source.suspendCounterless(500 * time.Millisecond)
			if !f.ClockUntrusted() {
				t.Fatal("old tracker admitted after suspend")
			}
			// Complete stability sampling (1s) -> attempt 0 fails immediately.
			time.Sleep(1000 * time.Millisecond)
			synctest.Wait()

			if s := f.Snapshot(); s.Phase != "stopped" || s.Effective != (wire.Capabilities{}) || s.InstanceID != "" {
				t.Fatalf("not fail-closed between retry 0 and 1: phase=%s eff=%+v", s.Phase, s.Effective)
			}
			if f.launches.Load() != 2 {
				t.Fatalf("expected initial post-wake attempt (launches=2), got %d", f.launches.Load())
			}

			// After 1s backoff -> retry 1 fails, still fail-closed.
			time.Sleep(time.Second)
			synctest.Wait()
			if s := f.Snapshot(); s.Phase != "stopped" || s.Effective != (wire.Capabilities{}) || f.launches.Load() != 3 {
				t.Fatalf("retry 1 state unexpected: phase=%s launches=%d", s.Phase, f.launches.Load())
			}

			// After 2s backoff -> retry 2 fails, still fail-closed.
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if s := f.Snapshot(); s.Phase != "stopped" || s.Effective != (wire.Capabilities{}) || f.launches.Load() != 4 {
				t.Fatalf("retry 2 state unexpected: phase=%s launches=%d", s.Phase, f.launches.Load())
			}

			// After 4s backoff -> retry 3 succeeds!
			time.Sleep(4 * time.Second)
			synctest.Wait()
			if s := f.Snapshot(); s.Phase != "ready" || !s.Effective.Inbound || f.launches.Load() != 5 {
				t.Fatalf("retry 3 did not recover: phase=%s reason=%s launches=%d", s.Phase, s.StopReason, f.launches.Load())
			}

			mu.Lock()
			times := append([]time.Time(nil), attemptTimes...)
			mu.Unlock()
			if len(times) != 4 {
				t.Fatalf("expected 4 post-wake launch attempts, got %d", len(times))
			}
			if d1, d2, d3 := times[1].Sub(times[0]), times[2].Sub(times[1]), times[3].Sub(times[2]); d1 != time.Second || d2 != 2*time.Second || d3 != 4*time.Second {
				t.Fatalf("unexpected retry backoffs: %v, %v, %v (want 1s, 2s, 4s)", d1, d2, d3)
			}

			// Verify bounded exhaustion: 4 consecutive failures stop retrying and set manual_reauth_required.
			failRemaining.Store(10)
			f.source.suspendCounterless(500 * time.Millisecond)
			if !f.ClockUntrusted() {
				t.Fatal("old tracker admitted after second suspend")
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
			if f.launches.Load() != 9 { // 5 previous + 1 initial + 3 retries = 9
				t.Fatalf("retries were not bounded to 1+3 attempts: launches=%d, want 9", f.launches.Load())
			}
			s := f.Snapshot()
			if s.Phase != "stopped" || s.Effective != (wire.Capabilities{}) || f.ClockUntrusted() {
				t.Fatalf("exhausted retries state unexpected: phase=%s clockUntrusted=%v", s.Phase, f.ClockUntrusted())
			}
			if d := f.ClockDiagnostics(); d.RecoveryState != "manual_reauth_required" {
				t.Fatalf("exhausted retries diagnostics=%+v, want manual_reauth_required", d)
			}
		})
	})

	t.Run("temporary_manual_session_and_temporary_gate_never_auto_recreate", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Part A: Temporary manual override (TemplateArmed == false) never auto-recreates.
			f := newCounterlessWakeFixture(t, "mode: stopped\n", false, nil)
			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
				Mode: "inbound-only", For: time.Hour,
			}); err != nil {
				t.Fatalf("manual override failed: %v", err)
			}
			synctest.Wait()
			if s := f.Snapshot(); s.Phase != "ready" || !s.Effective.Inbound || s.Binding.TemplateArmed {
				t.Fatalf("manual session precondition failed: phase=%s armed=%v", s.Phase, s.Binding.TemplateArmed)
			}

			f.source.suspendCounterless(500 * time.Millisecond)
			if !f.ClockUntrusted() {
				t.Fatal("old tracker admitted after suspend")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()

			s := f.Snapshot()
			if s.Phase != "stopped" || s.Effective != (wire.Capabilities{}) || s.InstanceID != "" ||
				f.launches.Load() != 1 || f.ClockUntrusted() {
				t.Fatalf("temporary manual session auto-recreated or left clock broken: phase=%s launches=%d untrusted=%v",
					s.Phase, f.launches.Load(), f.ClockUntrusted())
			}
			if d := f.ClockDiagnostics(); d.RecoveryState != "manual_reauth_required" {
				t.Fatalf("manual session post-wake diagnostics=%+v, want manual_reauth_required", d)
			}

			// User can explicitly re-authorize without restarting daemon!
			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: s.AuthGeneration,
				Mode: "inbound-only", For: time.Hour,
			}); err != nil {
				t.Fatalf("explicit re-auth after counterless wake failed: %v", err)
			}
			synctest.Wait()
			if after := f.Snapshot(); after.Phase != "ready" || !after.Effective.Inbound {
				t.Fatalf("explicit re-auth did not reach ready: %+v", after)
			}
			if d := f.ClockDiagnostics(); d.RecoveryState != "healthy" {
				t.Fatalf("after explicit re-auth diagnostics=%+v, want healthy", d)
			}

			// Part B: Armed template resumes cleanly, but temporary Gate NEVER auto-recreates.
			f2 := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
			lease, err := f2.OpenGate(t.Context(), wire.NewID(), f2.Snapshot().AuthGeneration, GateOpenRequest{
				Name: "temp-gate", ListenPort: 7443, Target: "127.0.0.1:3773", TTL: time.Hour,
				Invocation: store.RingSources{AllowPeers: []string{"n-client"}},
			})
			if err != nil || lease.Kind != "gate" || len(f2.Snapshot().Inbound.ActiveLeases) != 1 {
				t.Fatalf("open temporary gate: lease=%+v err=%v", lease, err)
			}
			f2.source.suspendCounterless(500 * time.Millisecond)
			if !f2.ClockUntrusted() {
				t.Fatal("old tracker admitted after suspend")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()

			s2 := f2.Snapshot()
			if s2.Phase != "ready" || !s2.Effective.Inbound || len(s2.Inbound.ActiveLeases) != 0 || f2.launches.Load() != 2 {
				t.Fatalf("temporary gate was recreated or armed template did not recover: phase=%s leases=%d launches=%d",
					s2.Phase, len(s2.Inbound.ActiveLeases), f2.launches.Load())
			}
		})
	})
}

func TestCounterlessWakeBlocksUnconfirmedOldChildAndCounterRegression(t *testing.T) {
	t.Run("unconfirmed_old_child_exit_blocks_tracker_replacement", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
			oldTracker := f.clock.current.Load()
			f.mu.Lock()
			f.child.reapErr = ErrUnconfirmed
			f.mu.Unlock()

			f.source.suspendCounterless(500 * time.Millisecond)
			if !f.ClockUntrusted() {
				t.Fatal("old tracker admitted after suspend")
			}
			time.Sleep(3 * time.Second)
			synctest.Wait()

			s := f.Snapshot()
			if !s.Lockdown.Active || s.StopReason != ErrUnconfirmed.Error() || s.Effective != (wire.Capabilities{}) ||
				f.launches.Load() != 1 || f.clock.current.Load() != oldTracker {
				t.Fatalf("unconfirmed old child did not block tracker replacement: lockdown=%v reason=%s launches=%d sameTracker=%v",
					s.Lockdown.Active, s.StopReason, f.launches.Load(), f.clock.current.Load() == oldTracker)
			}
		})
	})

	for _, tc := range []string{"counter_vanishes", "counter_regresses"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWakeFixture(t, "", 0) // starts with known kernel wake counter (marker=7)
				oldTracker := f.clock.current.Load()

				f.source.mu.Lock()
				f.source.offset.UTC = f.source.offset.UTC.Add(500 * time.Millisecond)
				f.source.offset.Boot += 500 * time.Millisecond
				if tc == "counter_vanishes" {
					f.source.markerErr = os.ErrNotExist
				} else {
					f.source.marker = 5 // regressed below 7
				}
				f.source.mu.Unlock()

				if !f.ClockUntrusted() {
					t.Fatal("old tracker admitted after suspend")
				}
				time.Sleep(3 * time.Second)
				synctest.Wait()

				s := f.Snapshot()
				if s.Phase != "blocked" || s.StopReason != ErrClockUntrusted.Error() || s.Effective != (wire.Capabilities{}) ||
					f.launches.Load() != 1 || f.clock.current.Load() != oldTracker || !f.ClockUntrusted() {
					t.Fatalf("%s fell back to counterless or did not block: phase=%s reason=%s launches=%d",
						tc, s.Phase, s.StopReason, f.launches.Load())
				}
				d := f.ClockDiagnostics()
				if d.ClockFaultKind != "wake_counter_contradiction" ||
					d.RecoveryBlocker != "wake_counter_contradiction" ||
					d.RecoveryState != "terminal_restart_required" {
					t.Fatalf("%s diagnostics=%+v, want wake_counter_contradiction/terminal_restart_required", tc, d)
				}
			})
		})
	}
}

func TestRelayWakeRejectsCounterlessAutoRecovery(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pending     bool
		mixed       bool
		rollback    bool
		wantState   string
		wantBlocker string
	}{
		{
			name:        "active_relay_counterless",
			wantState:   "terminal_restart_required",
			wantBlocker: "relay_active",
		},
		{
			name:        "mixed_inbound_and_relay_counterless",
			mixed:       true,
			wantState:   "terminal_restart_required",
			wantBlocker: "relay_active",
		},
		{
			name:        "pending_relay_counterless",
			pending:     true,
			wantState:   "terminal_restart_required",
			wantBlocker: "relay_active",
		},
		{
			name:        "active_relay_clock_distrust",
			rollback:    true,
			wantState:   "terminal_restart_required",
			wantBlocker: "relay_active",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
				oldTracker := f.clock.current.Load()

				// Attach a Relay owner whose pre-sleep Revoke succeeds cleanly.
				f.mu.Lock()
				b := RelayBinding{InstanceID: f.child.id, AuthGeneration: f.state.AuthGeneration, ServiceGeneration: 1, UDPPort: 4321}
				owner := &relayOwner{Child: f.child, InstanceID: b.InstanceID, ServiceGeneration: b.ServiceGeneration, authGeneration: b.AuthGeneration}
				ro := relayOptions()
				ro.Binding = b
				ro.armRevocation = owner.arm
				ro.Seal = func() { f.sealForRelay(owner, b) }
				ro.Revoke = func(context.Context, RelayBinding) (wire.RevokeResponse, error) {
					return wire.RevokeResponse{RelayRevocation: relayProof()}, nil
				}
				ro.forceReapByDeadline = func(RelayBinding, time.Time) {}
				owner.Coordinator = NewRelayCoordinator(ro)
				if tc.pending {
					f.pendingRelayOwner = owner
				} else {
					f.activeRelayOwner = owner
					f.relay = owner.Coordinator
					f.state.Effective.Relay = true
					if tc.mixed {
						f.state.Effective.Inbound = true
					}
				}
				f.mu.Unlock()

				if tc.rollback {
					f.source.mu.Lock()
					f.source.offset.UTC = f.source.offset.UTC.Add(-time.Second)
					f.source.mu.Unlock()
				} else {
					f.source.suspendCounterless(500 * time.Millisecond)
				}
				if !f.ClockUntrusted() {
					t.Fatal("old tracker admitted after wake/fault")
				}
				time.Sleep(3 * time.Second)
				synctest.Wait()

				s := f.Snapshot()
				if s.Phase != "blocked" || s.Effective != (wire.Capabilities{}) || s.InstanceID != "" ||
					f.launches.Load() != 1 || f.clock.current.Load() != oldTracker || !f.ClockUntrusted() {
					t.Fatalf("%s allowed counterless auto-recovery: phase=%s eff=%+v launches=%d",
						tc.name, s.Phase, s.Effective, f.launches.Load())
				}
				d := f.ClockDiagnostics()
				if d.RecoveryBlocker != tc.wantBlocker || d.RecoveryState != tc.wantState {
					t.Fatalf("%s diagnostics=%+v, want state=%s blocker=%s", tc.name, d, tc.wantState, tc.wantBlocker)
				}
			})
		})
	}
}

func TestWakeLateACKIgnoredAfterQuarantine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
		before := f.Snapshot()

		// Capture pre-wake deadline, outstanding heartbeat challenge, and block PolicyCommit in-flight.
		f.mu.Lock()
		oldBound := f.bounds["inbound"]
		oldLive := f.child.live
		hbReq, err := oldLive.Next(before.AuthGeneration)
		f.mu.Unlock()
		if err != nil {
			t.Fatalf("heartbeat Next: %v", err)
		}

		f.first.delay.Store(true)
		applyDone := make(chan error, 1)
		go func() {
			applyDone <- f.Apply(t.Context(), wire.NewID(), before.AuthGeneration, before.Policy)
		}()
		select {
		case <-f.first.entered:
		case err := <-applyDone:
			t.Fatalf("delayed PolicyCommit never entered: %v", err)
		}

		// Trigger counterless >=250ms wake and complete 3-sample stability auto-recovery.
		f.source.suspendCounterless(500 * time.Millisecond)
		if !f.ClockUntrusted() {
			t.Fatal("old tracker admitted after suspend")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()

		replacement := f.Snapshot()
		if replacement.Phase != "ready" || replacement.InstanceID == "" ||
			replacement.InstanceID == before.InstanceID || replacement.AuthGeneration <= before.AuthGeneration {
			t.Fatalf("replacement instance did not come up cleanly: %+v", replacement)
		}

		// Now deliver BOTH late ACKs from the fenced pre-wake child!
		close(f.first.release)
		if err := <-applyDone; err == nil {
			t.Fatal("late pre-wake PolicyCommit ACK was accepted")
		}
		lateHeartbeat := wire.RenewResponse{
			AcceptedHeartbeatSeq:    hbReq.HeartbeatSeq,
			Challenge:               hbReq.Challenge,
			EffectiveNotAfterUnixMS: hbReq.NotAfterUnixMS,
		}
		if err := oldLive.Accept(before.AuthGeneration, lateHeartbeat); err == nil {
			t.Fatal("late pre-wake Renew ACK revived old child liveness")
		}
		if _, err := oldBound.Remaining(); !errors.Is(err, ErrReconcileRequired) {
			t.Fatalf("old pre-wake deadline revived: err=%v, want ErrReconcileRequired", err)
		}

		synctest.Wait()
		after := f.Snapshot()
		if after.Phase != "ready" || after.InstanceID != replacement.InstanceID ||
			after.AuthGeneration != replacement.AuthGeneration || !after.Effective.Inbound ||
			after.CommitPermit != nil || f.launches.Load() != 2 {
			t.Fatalf("late ACKs corrupted replacement instance: after=%+v replacement=%+v launches=%d",
				after, replacement, f.launches.Load())
		}
	})
}
