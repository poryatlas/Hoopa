package ring

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

// Unlike UTC skew, a change in the difference between boot and monotonic
// elapsed time is visible even on a short suspend. SystemClock bounds the
// sampling uncertainty to 1 ms. The kernel marker also catches smaller gaps.
const wakeThreshold = 10 * time.Millisecond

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
	if err != nil || !trusted(t.interrupted, now) || sleepGap(t.interrupted, now).Abs() > time.Millisecond ||
		!consistentWake(t.last, now) || !consistentWake(t.first, now) {
		t.blocked = ErrClockUntrusted
		return
	}
	t.interrupted = now
}

// managerClock remains stable for callers outside Manager.mu. Each deadline,
// including the outstanding heartbeat, stays bound to its original tracker.
// A successful reconciliation publishes a new tracker, never unblocks one.
type managerClock struct {
	source  Clock
	current atomic.Pointer[ClockTracker]
	alarm   chan struct{}
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

func newManagerClock(source Clock) *managerClock {
	if source == nil {
		source = SystemClock{}
	}
	c := &managerClock{source: source, alarm: make(chan struct{}, 1)}
	c.current.Store(c.newTracker())
	return c
}

func (c *managerClock) newTracker() *ClockTracker {
	t := NewClockTracker(c.source, func(error) { c.notify() })
	t.watchWake = true
	return t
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
			t.watchWake = false
			c.current.Store(next)
			return true
		}
	}
	t.blocked = ErrClockUntrusted
	return false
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

// Only a clock with independent platform evidence can authorize recovery.
// In particular, simulations never accidentally consult the host's kernel.
func (c *managerClock) marker() wakeMarker {
	source, ok := c.source.(interface{ WakeSequence() (uint64, error) })
	if !ok {
		return wakeMarker{}
	}
	n, err := source.WakeSequence()
	return wakeMarker{n, err == nil}
}

// Polling a kernel record works independently of Relay. It cannot guarantee
// interception of the first packet after resume. The plugin must enforce
// its own clock checks on admission and writes. Unsupported hosts require
// manual recovery on a suspected wake. Native suspend tests remain separate.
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
				next := c.marker()
				if !next.known {
					continue
				}
				if !marker.known || next.value == marker.value {
					marker = next
					continue
				}
				t.Wake()
				if next.value < marker.value {
					marker = wakeMarker{}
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

// Linux may resume user tasks just before publishing its successful suspend
// count. Wait briefly only AFTER quarantine. A missing, stale or regressing
// kernel marker can never explain the gap. A later alarm cannot lift distrust.
func (c *managerClock) confirmWake(ctx context.Context, before wakeMarker) wakeMarker {
	if !before.known {
		return wakeMarker{}
	}
	for attempt := 0; attempt <= 10; attempt++ {
		next := c.marker()
		if !next.known || next.value < before.value {
			break
		}
		if next.value > before.value {
			return next
		}
		if attempt == 10 {
			break
		}
		select {
		case <-ctx.Done():
			return wakeMarker{}
		case <-time.After(100 * time.Millisecond):
		}
	}
	return wakeMarker{}
}

func (m *Manager) reconcileWake(ctx context.Context, t *ClockTracker, before wakeMarker) (wakeMarker, bool) {
	// This tracker is terminal. Preempt in-flight Up/Prepare/Commit even if
	// another goroutine owns serial, and retire old retries and window timers.
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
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
	m.mu.Unlock()

	// A running or still-binding Relay must settle its own sleep receipt
	// before wake can release the process owner or launch a replacement.
	if owner != nil {
		if err := owner.Coordinator.Revoke(ctx); err != nil {
			m.mu.Lock()
			m.stopping--
			m.mu.Unlock()
			return wakeMarker{}, false
		}
	}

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
		return wakeMarker{}, false
	}

	t.mu.Lock()
	cause := t.blocked
	t.mu.Unlock()
	var after wakeMarker
	if cause == ErrReconcileRequired {
		after = m.clock.confirmWake(ctx, before)
	}
	m.mu.Lock()
	if m.closed || ctx.Err() != nil {
		m.mu.Unlock()
		return wakeMarker{}, false
	}
	if !m.clock.resume(t, after) {
		m.state.Phase, m.state.StopReason = "blocked", ErrClockUntrusted.Error()
		m.mu.Unlock()
		m.logs.Append("warn", "clock_untrusted: verify system time and restart daemon for manual recovery")
		return wakeMarker{}, false
	}
	if m.stopping == 0 && m.state.AuthGeneration == gen && m.child == nil {
		m.state.Phase, m.state.StopReason = "stopped", "wake_reconciliation"
		if m.state.Binding.StableID != "" && !m.state.Lockdown.Active {
			m.clock.workers.Go(func() { m.baseline(gen) })
		}
	}
	m.mu.Unlock()
	return after, true
}
