package ring

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// Unlike UTC skew, a change in the difference between boot and monotonic
// elapsed time is visible even on a short suspend. SystemClock bounds the
// sampling uncertainty to 1 ms. The kernel marker also catches smaller gaps.
const (
	wakeThreshold                = wire.WakeThreshold
	wakeStabilitySamples         = 3
	defaultWakeStabilityInterval = 500 * time.Millisecond
)

func sleepGap(base, now ClockSample) time.Duration {
	return (now.Boot - base.Boot) - (now.Monotonic - base.Monotonic)
}

func consistentWake(base, now ClockSample) bool {
	wall := now.UTC.Sub(base.UTC)
	mono, boot := now.Monotonic-base.Monotonic, now.Boot-base.Boot
	return wall >= 0 && mono >= 0 && boot >= 0 && (wall-boot).Abs() <= ClockTolerance &&
		boot-mono >= -time.Millisecond && (boot-mono <= time.Millisecond || wall > mono)
}

// A rollback or read failure at any boundary during cleanup permanently
// disqualifies this wake, even if the clock looks normal again after reap.
func (t *ClockTracker) checkQuarantineLocked() {
	now, err := t.clock.Sample()
	now.UTC = now.UTC.UTC()
	if err == nil && now.UTC.UnixMilli() > 0 && now.Monotonic >= 0 && now.Boot >= 0 {
		t.recordSampleMetricsLocked(now)
	}
	if err != nil || now.UTC.UnixMilli() <= 0 || now.Monotonic < 0 || now.Boot < 0 ||
		!trusted(t.interrupted, now) || sleepGap(t.interrupted, now).Abs() > time.Millisecond ||
		!consistentWake(t.last, now) || !consistentWake(t.first, now) {
		t.blocked = ErrClockUntrusted
		t.faultKind = "quarantine_failed"
		if err != nil || now.UTC.UnixMilli() <= 0 {
			t.recoveryBlocker = "clock_sample_failed"
		}
		return
	}
	t.interrupted = now
}

// managerClock remains stable for callers outside Manager.mu. Each deadline,
// including the outstanding heartbeat, stays bound to its original tracker.
// A successful reconciliation publishes a new tracker, never unblocks one.
type managerClock struct {
	source           Clock
	current          atomic.Pointer[ClockTracker]
	counterEverKnown atomic.Bool
	alarm            chan struct{}
	cancel           context.CancelFunc
	workers          sync.WaitGroup
}

func newManagerClock(source Clock) *managerClock {
	if source == nil {
		source = SystemClock{}
	}
	c := &managerClock{source: source, alarm: make(chan struct{}, 1)}
	c.current.Store(c.newTracker())
	_ = c.marker()
	return c
}

func (c *managerClock) newTracker() *ClockTracker {
	t := NewClockTracker(c.source, func(error) { c.notify() })
	t.watchWake = true
	return t
}

func (c *managerClock) markCounterContradiction(t *ClockTracker) {
	t.mu.Lock()
	t.faultKind = "wake_counter_contradiction"
	t.recoveryBlocker = "wake_counter_contradiction"
	t.recoveryState = "terminal_restart_required"
	t.blocked = ErrClockUntrusted
	t.mu.Unlock()
	c.notify()
}

// Called under Manager.mu after confirmed exit. Recheck under the same
// lock as the admission samples before handing out any fresh deadlines.
func (c *managerClock) resume(t *ClockTracker, after wakeMarker) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if after.known && t.blocked == ErrReconcileRequired {
		t.checkQuarantineLocked()
		if t.blocked == ErrReconcileRequired {
			next := c.newTracker()
			next.first, next.last = t.interrupted, t.interrupted
			next.recordSampleMetricsLocked(t.interrupted)
			t.watchWake = false
			c.current.Store(next)
			return true
		}
	}
	if t.blocked == ErrReconcileRequired && !after.known {
		t.faultKind = "wake_unverified"
		if !c.marker().known {
			t.recoveryBlocker = "kernel_wake_counter_unavailable"
		} else {
			t.recoveryBlocker = "tracker_terminal"
		}
	}
	t.blocked = ErrClockUntrusted
	return false
}

// resumeCounterless atomically replaces the quarantined tracker on a host
// whose kernel wake counter was never available, anchored at the post-stability
// sample. Callers must have already confirmed old child exit, verified non-Relay
// status, and completed 3 consecutive stability samples.
func (c *managerClock) resumeCounterless(t *ClockTracker, stableSample ClockSample) bool {
	if c.counterEverKnown.Load() || c.marker().known {
		c.markCounterContradiction(t)
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.blocked != ErrReconcileRequired {
		t.blocked = ErrClockUntrusted
		return false
	}
	if stableSample.UTC.UnixMilli() <= 0 || stableSample.Monotonic < 0 || stableSample.Boot < 0 ||
		!trusted(t.interrupted, stableSample) || sleepGap(t.interrupted, stableSample).Abs() > time.Millisecond ||
		!consistentWake(t.last, stableSample) || !consistentWake(t.first, stableSample) {
		t.blocked = ErrClockUntrusted
		t.faultKind = "quarantine_failed"
		return false
	}
	t.checkQuarantineLocked()
	if t.blocked != ErrReconcileRequired {
		return false
	}
	anchor := t.interrupted
	next := c.newTracker()
	next.first, next.last = anchor, anchor
	next.recordSampleMetricsLocked(anchor)
	t.watchWake = false
	c.current.Store(next)
	return true
}

// ClockDiagnostics returns a passive snapshot of three-clock deltas, kernel
// wake counter state, fault classification, and recovery status.
func (c *managerClock) ClockDiagnostics() ClockDiagnosticsDTO {
	var dto ClockDiagnosticsDTO
	if c == nil {
		return dto
	}
	marker := c.marker()
	dto.KernelWakeKnown = marker.known
	if marker.known {
		v := marker.value
		dto.KernelWakeCounter = &v
	}
	t := c.current.Load()
	if t == nil {
		return dto
	}
	t.mu.Lock()
	if t.hasSample {
		bmm := t.bootMinusMonoMS
		umb := t.utcMinusBootMS
		dto.BootMinusMonoMS = &bmm
		dto.UTCMinusBootMS = &umb
	}
	if t.hasDelta {
		ud := t.utcDeltaMS
		dto.UTCDeltaMS = &ud
	}
	dto.ClockFaultKind = t.faultKind
	blocked := t.blocked
	stateOverride := t.recoveryState
	blocker := t.recoveryBlocker
	t.mu.Unlock()

	switch blocked {
	case nil:
		dto.RecoveryState = "healthy"
	case ErrReconcileRequired:
		dto.RecoveryState = "reconciling"
		if blocker != "" {
			dto.RecoveryBlocker = blocker
		} else if !marker.known {
			dto.RecoveryBlocker = "kernel_wake_counter_unavailable"
		}
	default:
		if stateOverride != "" {
			dto.RecoveryState = stateOverride
		} else {
			dto.RecoveryState = "terminal_restart_required"
		}
		if blocker != "" {
			dto.RecoveryBlocker = blocker
		} else if dto.ClockFaultKind == "sample_error" {
			dto.RecoveryBlocker = "clock_sample_failed"
		} else if dto.ClockFaultKind == "wake_counter_contradiction" {
			dto.RecoveryBlocker = "wake_counter_contradiction"
		} else if !marker.known && (dto.ClockFaultKind == "sleep_gap" || dto.ClockFaultKind == "wake_unverified" || dto.ClockFaultKind == "wake_event") {
			dto.RecoveryBlocker = "kernel_wake_counter_unavailable"
		} else {
			dto.RecoveryBlocker = "tracker_terminal"
		}
	}
	return dto
}

// A boundary may detect the problem while holding either manager lock.
// Fence the tracker immediately and leave cancellation and reaping to the
// monitor. Coalesce notifications, never block the detecting goroutine.
func (c *managerClock) notify() {
	select {
	case c.alarm <- struct{}{}:
	default:
	}
}

func (c *managerClock) check(wake bool) (ClockSample, error) {
	return c.current.Load().check(wake)
}

// Ingress bookkeeping stays in the manager's clock domain if sampling fails.
func (c *managerClock) ingressUTC() time.Time {
	if c == nil {
		return time.Time{}
	}
	t := c.current.Load()
	if t == nil {
		return time.Time{}
	}
	if s, err := t.check(false); err == nil {
		return s.UTC
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last.UTC
}

// Emergency negative records must still be durable before the first trusted sample.
func (c *managerClock) stopUTC() time.Time {
	if now := c.ingressUTC(); !now.IsZero() {
		return now
	}
	return time.Now().UTC()
}

func (c *managerClock) Bind(d wire.Deadline) (EffectiveDeadline, error) {
	return c.current.Load().Bind(d)
}

func (c *managerClock) issue(d time.Duration) (wire.Deadline, EffectiveDeadline, error) {
	return c.current.Load().issue(d)
}

func (c *managerClock) ContinuousRoot() (wire.Deadline, EffectiveDeadline, error) {
	return c.current.Load().ContinuousRoot()
}

func (c *managerClock) StartLiveness() (*Liveness, error) {
	return c.current.Load().StartLiveness()
}

type wakeMarker struct {
	value uint64
	known bool
}

// Only a clock with independent platform evidence can authorize counter-verified
// recovery. In particular, simulations never accidentally consult the host's kernel.
func (c *managerClock) marker() wakeMarker {
	source, ok := c.source.(interface{ WakeSequence() (uint64, error) })
	if !ok {
		return wakeMarker{}
	}
	n, err := source.WakeSequence()
	if err == nil {
		c.counterEverKnown.Store(true)
		return wakeMarker{value: n, known: true}
	}
	return wakeMarker{}
}

// Polling a kernel record works independently of Relay. It cannot guarantee
// interception of the first packet after resume. The plugin must enforce
// its own clock checks on admission and writes. Non-Relay sessions on hosts
// without a kernel wake counter may recover only via 3-sample clock stability
// after confirmed old-child exit; Relay always requires a trusted counter.
func (m *Manager) startWakeMonitor() {
	c := m.clock
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	marker := c.marker()
	_ = c.current.Load().Check()
	c.workers.Go(func() {
		// The kernel records the last wake even if there was no child or
		// Relay subscription and the next schedule timer slept through it.
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.alarm:
			case <-tick.C:
			}
			t := c.current.Load()
			// An admission or timer already fenced the tracker. Never
			// postpone quarantine for a platform read in that case.
			if t.Check() == nil {
				everKnown := c.counterEverKnown.Load()
				next := c.marker()
				if !next.known {
					if marker.known || everKnown {
						c.markCounterContradiction(t)
					} else {
						continue
					}
				} else if !marker.known {
					if everKnown {
						c.markCounterContradiction(t)
					} else {
						marker = next
						continue
					}
				} else if next.value == marker.value {
					marker = next
					continue
				} else if next.value < marker.value {
					c.markCounterContradiction(t)
				} else {
					t.Wake()
				}
			}
			var ok bool
			marker, ok = m.reconcileWake(ctx, t, marker)
			if !ok {
				return
			}
		}
	})
}

func (m *Manager) stopWakeMonitor() { m.clock.cancel() }
func (m *Manager) waitWakeMonitor() { m.clock.workers.Wait() }

type wakeConfirmResult struct {
	after        wakeMarker
	contradicted bool // previously known counter vanished or regressed
	stale        bool // previously known counter failed to advance
	counterless  bool // counter was never known from startup and remains absent
}

// Linux may resume user tasks just before publishing its successful suspend
// count. Wait briefly only AFTER quarantine. A missing, stale or regressing
// kernel marker can never explain the gap when a counter was ever known.
func (c *managerClock) confirmWakeChecked(ctx context.Context, before wakeMarker) wakeConfirmResult {
	if !before.known && !c.counterEverKnown.Load() {
		if cur := c.marker(); cur.known {
			// Counter appeared unexpectedly with no prior baseline; do not fall
			// back to counterless recovery.
			return wakeConfirmResult{stale: true}
		}
		return wakeConfirmResult{counterless: true}
	}
	for attempt := 0; attempt <= 10; attempt++ {
		next := c.marker()
		if !next.known {
			return wakeConfirmResult{contradicted: true}
		}
		if before.known && next.value < before.value {
			return wakeConfirmResult{contradicted: true}
		}
		if before.known && next.value > before.value {
			return wakeConfirmResult{after: next}
		}
		if !before.known {
			return wakeConfirmResult{contradicted: true}
		}
		if attempt == 10 {
			break
		}
		select {
		case <-ctx.Done():
			return wakeConfirmResult{stale: true}
		case <-time.After(100 * time.Millisecond):
		}
	}
	return wakeConfirmResult{stale: true}
}

func (m *Manager) sampleWakeStability(ctx context.Context, t *ClockTracker, interval time.Duration) (ClockSample, bool) {
	if interval <= 0 {
		interval = defaultWakeStabilityInterval
	}
	t.mu.Lock()
	if t.blocked != ErrReconcileRequired {
		t.mu.Unlock()
		return ClockSample{}, false
	}
	prev := t.interrupted
	t.mu.Unlock()

	for i := range wakeStabilitySamples {
		if i > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ClockSample{}, false
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return ClockSample{}, false
		}
		if m.clock.counterEverKnown.Load() || m.clock.marker().known {
			m.clock.markCounterContradiction(t)
			return ClockSample{}, false
		}
		t.mu.Lock()
		if t.blocked != ErrReconcileRequired {
			t.mu.Unlock()
			return ClockSample{}, false
		}
		cur, err := t.clock.Sample()
		cur.UTC = cur.UTC.UTC()
		if err == nil && cur.UTC.UnixMilli() > 0 && cur.Monotonic >= 0 && cur.Boot >= 0 {
			t.recordSampleMetricsLocked(cur)
		}
		if err != nil || cur.UTC.UnixMilli() <= 0 || cur.Monotonic < 0 || cur.Boot < 0 {
			t.blocked = ErrClockUntrusted
			t.faultKind = "sample_error"
			t.recoveryBlocker = "clock_sample_failed"
			t.mu.Unlock()
			return ClockSample{}, false
		}
		if !trusted(prev, cur) || sleepGap(prev, cur).Abs() > time.Millisecond ||
			!consistentWake(t.first, cur) || !consistentWake(t.last, cur) {
			t.blocked = ErrClockUntrusted
			cStep := classifySamplePair(prev, cur)
			switch cStep {
			case wire.ClockElapsedMonoBackward, wire.ClockElapsedBootBackward,
				wire.ClockElapsedUTCBackward, wire.ClockElapsedNegativeSleepGap, wire.ClockElapsedUTCSkew:
				t.faultKind = string(cStep)
			default:
				if cFirst := classifySamplePair(t.first, cur); cFirst == wire.ClockElapsedMonoBackward ||
					cFirst == wire.ClockElapsedBootBackward || cFirst == wire.ClockElapsedUTCBackward ||
					cFirst == wire.ClockElapsedNegativeSleepGap || cFirst == wire.ClockElapsedUTCSkew {
					t.faultKind = string(cFirst)
				} else {
					t.faultKind = "quarantine_failed"
				}
			}
			t.mu.Unlock()
			return ClockSample{}, false
		}
		t.interrupted = cur
		prev = cur
		t.mu.Unlock()
	}
	return prev, true
}

func (m *Manager) reconcileWake(ctx context.Context, t *ClockTracker, before wakeMarker) (wakeMarker, bool) {
	// Step 1: This tracker is terminal. Preempt in-flight Up/Prepare/Commit even
	// if another goroutine owns serial, and retire old retries and window timers.
	m.mu.Lock()
	if m.closed {
		needPreSleep := ctx.Err() == nil && (m.relayPreSleepPending || m.latchedRelayBeforeReconcile) &&
			!(m.state.ManualStop.Active && m.state.ManualStop.Reason == "pre_sleep")
		m.mu.Unlock()
		if needPreSleep {
			_ = m.persistRelayPreSleep()
		}
		return wakeMarker{}, false
	}
	m.stopping++
	m.cancelRetryLocked(true)
	if m.pending != nil {
		m.pending()
	}
	if m.windowTimer != nil {
		m.windowTimer.Stop()
		m.windowTimer = nil
	}
	owner := m.activeRelayOwner
	if owner == nil {
		owner = m.pendingRelayOwner
	}
	wasRelay := owner != nil || m.state.Effective.Relay || m.state.Desired.Relay || m.relay != nil ||
		(m.active != nil && m.active.decision.Effective.Relay) || m.relayPreSleepPending ||
		m.latchedRelayBeforeReconcile ||
		(m.state.ManualStop.Active && m.state.ManualStop.Reason == "pre_sleep")
	stabilityInterval := m.wakeStabilityInterval
	m.mu.Unlock()

	// Case A: A running or still-binding Relay must settle its own sleep receipt
	// before wake can release the process owner or launch a replacement.
	if owner != nil {
		if err := owner.Coordinator.Revoke(ctx); err != nil {
			t.mu.Lock()
			if t.blocked == nil || t.blocked == ErrReconcileRequired {
				t.recoveryState = "manual_reauth_required"
				t.recoveryBlocker = "relay_active"
				t.blocked = ErrClockUntrusted
			} else {
				t.recoveryBlocker = "relay_active"
			}
			t.mu.Unlock()
			m.mu.Lock()
			m.stopping--
			m.mu.Unlock()
			_ = m.persistRelayPreSleep()
			return wakeMarker{}, false
		}
	}

	// Step 2: Allocate a fresh generation and confirm old plugin child exit.
	m.serial.Lock()
	m.mu.Lock()
	c := m.child
	var err error
	if !m.closed && (c != nil || m.state.Binding.StableID != "") {
		err = m.allocateLocked()
	}
	gen := m.state.AuthGeneration
	closed := m.closed
	m.mu.Unlock()
	if !closed && c != nil {
		if reapErr := m.abort(c); reapErr != nil {
			err = ErrUnconfirmed
		}
	}
	m.mu.Lock()
	m.stopping--
	closed = m.closed
	if !closed {
		m.state.Phase, m.state.Mode = "blocked", "stopped"
		m.state.StopReason = ErrReconcileRequired.Error()
	}
	if err != nil {
		m.state.StopReason = err.Error()
	}
	m.mu.Unlock()
	m.serial.Unlock()
	if closed || err != nil {
		if err != nil {
			t.mu.Lock()
			if wasRelay {
				t.recoveryBlocker = "relay_active"
			} else if t.recoveryBlocker == "" {
				t.recoveryBlocker = err.Error()
			}
			t.mu.Unlock()
		}
		if wasRelay && (err != nil || ctx.Err() == nil) {
			_ = m.persistRelayPreSleep()
		}
		return wakeMarker{}, false
	}

	t.mu.Lock()
	cause := t.blocked
	t.mu.Unlock()
	if cause != ErrReconcileRequired {
		if wasRelay {
			t.mu.Lock()
			if t.recoveryBlocker == "" {
				t.recoveryBlocker = "relay_active"
			}
			t.mu.Unlock()
			m.serial.Lock()
			m.mu.Lock()
			persistErr := m.persistRelayPreSleepLocked()
			if persistErr == nil && !m.closed {
				m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			}
			m.mu.Unlock()
			m.serial.Unlock()
		} else {
			m.mu.Lock()
			if !m.closed {
				m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			}
			m.mu.Unlock()
		}
		m.logs.Append("warn", "clock_untrusted: verify system time and restart daemon for manual recovery")
		return wakeMarker{}, false
	}

	confirm := m.clock.confirmWakeChecked(ctx, before)

	// Case B contradiction: previously known kernel wake counter vanished or regressed.
	if confirm.contradicted {
		m.clock.markCounterContradiction(t)
		if wasRelay {
			m.serial.Lock()
			m.mu.Lock()
			persistErr := m.persistRelayPreSleepLocked()
			if persistErr == nil && !m.closed {
				m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			}
			m.mu.Unlock()
			m.serial.Unlock()
		} else {
			m.mu.Lock()
			if !m.closed {
				m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			}
			m.mu.Unlock()
		}
		m.logs.Append("warn", "clock_untrusted: wake counter contradiction; restart daemon for manual recovery")
		return wakeMarker{}, false
	}

	// Case A: Relay NEVER allows counterless (or unverified) automatic recovery.
	if wasRelay && !confirm.after.known {
		t.mu.Lock()
		t.faultKind = "wake_unverified"
		t.recoveryBlocker = "relay_active"
		t.recoveryState = "terminal_restart_required"
		t.blocked = ErrClockUntrusted
		t.mu.Unlock()
		m.serial.Lock()
		m.mu.Lock()
		persistErr := m.persistRelayPreSleepLocked()
		if persistErr == nil && !m.closed {
			m.state.Phase, m.state.Mode = "blocked", "stopped"
			if confirm.counterless {
				m.state.StopReason = ErrReconcileRequired.Error()
			} else {
				m.state.StopReason = ErrClockUntrusted.Error()
			}
		}
		m.mu.Unlock()
		m.serial.Unlock()
		m.logs.Append("warn", "wake_reconciliation_required: relay active without trusted kernel wake counter; daemon restart and manual reauthorization required")
		return wakeMarker{}, false
	}

	// Case C: Counterless finite auto-recovery for strictly non-Relay sessions.
	if confirm.counterless && !wasRelay {
		stableSample, ok := m.sampleWakeStability(ctx, t, stabilityInterval)
		if !ok {
			m.mu.Lock()
			if !m.closed {
				m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			}
			m.mu.Unlock()
			m.logs.Append("warn", "clock_untrusted: stability sampling failed after wake; restart daemon for manual recovery")
			return wakeMarker{}, false
		}
		m.serial.Lock()
		m.mu.Lock()
		if m.closed || ctx.Err() != nil {
			m.mu.Unlock()
			m.serial.Unlock()
			return wakeMarker{}, false
		}
		if err := m.verifyWakeServiceJournalLocked(); err != nil {
			t.mu.Lock()
			t.blocked = ErrClockUntrusted
			t.recoveryBlocker = "service_state_unverified"
			t.recoveryState = "terminal_restart_required"
			t.mu.Unlock()
			m.state.Phase, m.state.Mode, m.state.StopReason = "blocked", "stopped", ErrLockdown.Error()
			m.mu.Unlock()
			m.serial.Unlock()
			m.logs.Append("warn", "lockdown: durable service journal unverified during wake recovery")
			return wakeMarker{}, false
		}
		if !m.clock.resumeCounterless(t, stableSample) {
			m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			m.mu.Unlock()
			m.serial.Unlock()
			m.logs.Append("warn", "clock_untrusted: verify system time and restart daemon for manual recovery")
			return wakeMarker{}, false
		}
		if m.stopping == 0 && m.state.AuthGeneration == gen && m.child == nil {
			m.state.Phase, m.state.StopReason = "stopped", "wake_reconciliation"
			if m.state.Binding.StableID != "" && !m.state.Lockdown.Active {
				m.startWakeBaselineLocked(ctx, gen, true)
			}
		}
		m.mu.Unlock()
		m.serial.Unlock()
		return wakeMarker{}, true
	}

	// Case B: Verified kernel wake counter path (or stale counter rejection).
	m.serial.Lock()
	m.mu.Lock()
	if m.closed || ctx.Err() != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return wakeMarker{}, false
	}
	if err := m.verifyWakeServiceJournalLocked(); err != nil {
		t.mu.Lock()
		t.blocked = ErrClockUntrusted
		t.recoveryBlocker = "service_state_unverified"
		t.recoveryState = "terminal_restart_required"
		t.mu.Unlock()
		if wasRelay {
			_ = m.persistRelayPreSleepLocked()
		}
		m.state.Phase, m.state.Mode, m.state.StopReason = "blocked", "stopped", ErrLockdown.Error()
		m.mu.Unlock()
		m.serial.Unlock()
		m.logs.Append("warn", "lockdown: durable service journal unverified during wake recovery")
		return wakeMarker{}, false
	}
	if !m.clock.resume(t, confirm.after) {
		if wasRelay {
			if m.persistRelayPreSleepLocked() == nil {
				m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
			}
		} else {
			m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
		}
		m.mu.Unlock()
		m.serial.Unlock()
		m.logs.Append("warn", "clock_untrusted: verify system time and restart daemon for manual recovery")
		return wakeMarker{}, false
	}
	if m.stopping == 0 && m.state.AuthGeneration == gen && m.child == nil {
		if wasRelay {
			if m.persistRelayPreSleepLocked() != nil {
				m.mu.Unlock()
				m.serial.Unlock()
				return wakeMarker{}, false
			}
			m.state.Phase, m.state.StopReason = "stopped", "pre_sleep"
		} else {
			m.state.Phase, m.state.StopReason = "stopped", "wake_reconciliation"
			if m.state.Binding.StableID != "" && !m.state.Lockdown.Active {
				m.startWakeBaselineLocked(ctx, gen, false)
			}
		}
	}
	m.mu.Unlock()
	m.serial.Unlock()
	return confirm.after, true
}

func (m *Manager) persistRelayPreSleep() error {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.persistRelayPreSleepLocked()
}

func (m *Manager) persistRelayPreSleepLocked() error {
	m.relayPreSleepPending = true
	m.wakeManualReauthRequired = true
	if m.state.ManualStop.Active && m.state.ManualStop.Reason == "pre_sleep" {
		return nil
	}
	at := m.clock.stopUTC()
	if m.state.ManualStop.Active && m.state.ManualStop.RecordedAt.After(at) {
		at = m.state.ManualStop.RecordedAt
	}
	stop := store.RingStop{
		Active:     true,
		Reason:     "pre_sleep",
		RecordedAt: at,
		NextStart:  m.state.ManualStop.NextStart,
	}
	wasClosed := m.closed
	wasLockdown := m.state.Lockdown.Active
	if err := m.disk.SetManualStop(stop); err != nil {
		m.state.Lockdown.Active = true
		m.closed = true
		if !wasClosed {
			m.state.Phase, m.state.Mode, m.state.StopReason = "blocked", "stopped", ErrLockdown.Error()
		}
		return ErrLockdown
	}
	if err := m.refreshLocked(); err != nil {
		m.state.Lockdown.Active = true
		m.closed = true
		if !wasClosed {
			m.state.Phase, m.state.Mode, m.state.StopReason = "blocked", "stopped", ErrLockdown.Error()
		}
		return ErrLockdown
	}
	if wasLockdown {
		m.state.Lockdown.Active = true
	}
	return nil
}

func (m *Manager) verifyWakeServiceJournalLocked() error {
	if m.ingress.fault {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	diskServices, err := store.LoadRingServices(m.root)
	if err != nil {
		m.ingress.fault = true
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	if diskServices.Pending != "" {
		m.ingress.installServicesLocked(diskServices)
		m.ingress.fault = true
		stop := store.RingStop{Active: true, RecordedAt: diskServices.StoppedAt, Reason: diskServices.Pending}
		switch diskServices.Pending {
		case "manual":
			if m.state.ManualStop.Active && m.state.ManualStop.Reason == "pre_sleep" {
				stop.Reason = "pre_sleep"
				if m.state.ManualStop.RecordedAt.After(stop.RecordedAt) {
					stop.RecordedAt = m.state.ManualStop.RecordedAt
				}
				stop.NextStart = m.state.ManualStop.NextStart
			}
			_ = m.disk.SetManualStop(stop)
		case "logout":
			_ = m.disk.SetManualStop(stop)
		case "lockdown":
			_ = m.disk.SetLockdown("lockdown", diskServices.StoppedAt)
		case "inbound":
			stop = limitStop(m.state.PerCapabilityStops.Inbound, store.RingTimeLimit{Deadline: stop.RecordedAt}, stop.Reason)
			_ = m.disk.SetCapabilityStop("inbound", stop)
		}
		_ = m.refreshLocked()
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	m.ingress.installServicesLocked(diskServices)
	return nil
}

func (m *Manager) startWakeBaselineLocked(parentCtx context.Context, gen uint64, counterless bool) {
	if m.wakeRetryCancel != nil {
		m.wakeRetryCancel()
	}
	wakeCtx, cancel := context.WithCancel(parentCtx)
	m.wakeRetrySeq++
	seq := m.wakeRetrySeq
	m.wakeRetryCancel = cancel
	backoffs := cloneDurations(m.wakeRetryBackoffs)
	if len(backoffs) == 0 {
		backoffs = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	}
	m.clock.workers.Go(func() {
		defer func() {
			cancel()
			m.mu.Lock()
			if m.wakeRetrySeq == seq {
				m.wakeRetryCancel = nil
			}
			m.mu.Unlock()
		}()
		m.wakeBaseline(wakeCtx, seq, gen, counterless, backoffs)
	})
}

func (m *Manager) wakeBaseline(ctx context.Context, seq uint64, initialGen uint64, counterless bool, backoffs []time.Duration) {
	gen := initialGen
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		err, nextGen, retryable := m.runWakeBaselineAttempt(ctx, seq, gen, counterless)
		if err == nil || !retryable {
			return
		}
		if attempt >= len(backoffs) {
			m.mu.Lock()
			if !m.closed && m.wakeRetrySeq == seq && m.child == nil && m.state.Phase != "ready" {
				m.state.Phase, m.state.Mode = "stopped", "stopped"
				m.state.Effective = wire.Capabilities{}
				m.state.StopReason = err.Error()
				m.wakeManualReauthRequired = true
			}
			m.mu.Unlock()
			return
		}
		// Stay fail-closed between bounded retry attempts.
		m.mu.Lock()
		if m.closed || m.stopping > 0 || m.child != nil || m.wakeRetrySeq != seq ||
			m.state.Lockdown.Active || m.state.ManualStop.Active {
			m.mu.Unlock()
			return
		}
		m.cancelRetryLocked(false)
		m.state.Phase, m.state.Mode = "stopped", "stopped"
		m.state.Effective = wire.Capabilities{}
		m.state.StopReason = err.Error()
		gen = nextGen
		m.mu.Unlock()

		timer := time.NewTimer(backoffs[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		m.mu.Lock()
		if m.closed || m.stopping > 0 || m.child != nil || m.wakeRetrySeq != seq ||
			m.state.Lockdown.Active || m.state.ManualStop.Active || m.state.AuthGeneration != gen {
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
	}
}

func (m *Manager) runWakeBaselineAttempt(parentCtx context.Context, seq uint64, g uint64, counterless bool) (error, uint64, bool) {
	ctx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
	defer cancel()
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return err, g, parentCtx.Err() == nil && !isNonRetryableWakeError(err)
	}
	defer lock.Close()
	cfg, commit, err := m.loadCommittedGrantConfigWithCommit(lock.Root())
	if err != nil {
		if errors.Is(err, ErrConfigUncommitted) {
			m.mu.Lock()
			if !m.closed && m.wakeRetrySeq == seq && !m.state.ManualStop.Active && !m.state.Lockdown.Active {
				m.wakeManualReauthRequired = true
			}
			m.mu.Unlock()
		}
		return err, g, false
	}
	s, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return err, g, false
	}
	now, err := m.clock.check(false)
	if err != nil {
		return err, g, false
	}
	m.serial.Lock()
	m.mu.Lock()
	if m.closed || m.wakeRetrySeq != seq || m.state.AuthGeneration != g ||
		m.state.Binding.StableID == "" || m.stopping > 0 || m.configFence != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return nil, g, false
	}
	m.scheduleLocked(s, now.UTC)
	if m.child != nil || m.refreshLocked() != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return nil, g, false
	}
	if err := m.verifyWakeServiceJournalLocked(); err != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return err, g, false
	}
	if err := m.reconcileArmedTemplateLocked(cfg, commit); err != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return err, g, false
	}
	if m.relayPreSleepPending || m.latchedRelayBeforeReconcile {
		m.wakeManualReauthRequired = true
		m.mu.Unlock()
		m.serial.Unlock()
		return nil, g, false
	}
	// Temporary manual sessions/overrides never arm the template and therefore
	// never auto-recreate after wake; leave Ring cleanly stopped with healthy
	// tracker and manual_reauth_required.
	if !m.state.Binding.ArmedTemplateAllows(cfg) {
		_, _ = m.recoverLimitsLocked(s, now)
		if !m.state.ManualStop.Active && !m.state.Lockdown.Active {
			m.wakeManualReauthRequired = true
		}
		m.mu.Unlock()
		m.serial.Unlock()
		return nil, g, false
	}
	plan, err := m.baselinePolicyLocked(cfg, s, now)
	if err != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return err, g, false
	}
	if !plan.decision.ShouldRunPlugin {
		if !m.state.ManualStop.Active && !m.state.Lockdown.Active &&
			m.state.SuppressedWindowID == "" && (len(s.week) == 0 || plan.decision.CurrentWindow != nil) {
			m.wakeManualReauthRequired = true
		}
		m.mu.Unlock()
		m.serial.Unlock()
		return nil, g, false
	}
	// Defense-in-depth: never auto-start Relay via counterless wake recovery.
	if counterless && plan.decision.Effective.Relay {
		m.wakeManualReauthRequired = true
		m.mu.Unlock()
		m.serial.Unlock()
		return nil, g, false
	}
	m.mu.Unlock()
	m.serial.Unlock()

	err = m.up(ctx, wire.NewID(), g, cfg, plan.policy(), policyChange{policy: plan})
	if err == nil {
		return nil, g, false
	}
	if errors.Is(err, ErrNeedsLogin) {
		m.mu.Lock()
		c := m.child
		if !m.closed && m.wakeRetrySeq == seq {
			m.wakeManualReauthRequired = true
		}
		m.mu.Unlock()
		if c != nil {
			m.abandon(c, g+1)
		}
		return err, g, false
	}
	if parentCtx.Err() != nil || isNonRetryableWakeError(err) {
		return err, g, false
	}
	m.mu.Lock()
	nextGen := m.state.AuthGeneration
	canRetry := !m.closed && m.stopping == 0 && m.child == nil && m.wakeRetrySeq == seq &&
		!m.state.Lockdown.Active && !m.state.ManualStop.Active
	m.mu.Unlock()
	return err, nextGen, canRetry
}

func isNonRetryableWakeError(err error) bool {
	return isNonRetryableRestartError(err) ||
		errors.Is(err, ErrReconcileRequired) ||
		errors.Is(err, ErrUnconfirmed) ||
		errors.Is(err, ErrConfigUncommitted) ||
		errors.Is(err, ErrStopped) ||
		errors.Is(err, ErrOutsideWindow) ||
		errors.Is(err, ErrTemplateEmpty)
}
