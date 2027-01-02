package ring

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

type stopProof struct {
	Owner          *serviceStop
	Original       *child
	InstanceID     string
	Deadline       time.Time
	Durable        bool
	LeaseRevoked   bool
	PrepareRevoked bool
	Reaped         bool
	Cause          error
}

// LeaseRevoked includes the publication fence: either the targeted transaction
// can no longer commit on this instance, or its published leases were removed.
func (p stopProof) revoked() bool {
	return p.Original == nil ||
		p.InstanceID == p.Original.id &&
			(p.LeaseRevoked && p.PrepareRevoked || p.Reaped && p.Original.reaped())
}

func (c *child) reaped() bool { return c.exited() && c.reapErr == nil }

const (
	watchdogArmed uint32 = iota
	watchdogConfirmed
	watchdogFired
)

type stopWatchdogKey struct{}
type stopDeadlineKey struct{}
type stopTimeKey struct{}

type stopWatchdog struct {
	proof    stopProof
	state    atomic.Uint32
	admitted atomic.Bool
	revoked  atomic.Bool
	armed    bool
	timer    *time.Timer
}

func newStopWatchdog(c *child, deadline time.Time, afterFunc func(time.Duration, func()) *time.Timer) *stopWatchdog {
	return newScopedStopWatchdog(c, deadline, afterFunc, nil)
}

func newScopedStopWatchdog(c *child, deadline time.Time, afterFunc func(time.Duration, func()) *time.Timer, needed func(*stopWatchdog) bool) *stopWatchdog {
	w := stopWatchdogFor(c, deadline)
	if c != nil {
		w.armed = true
		if afterFunc == nil {
			afterFunc = time.AfterFunc
		}
		w.timer = afterFunc(time.Until(deadline), func() {
			if w.state.CompareAndSwap(watchdogArmed, watchdogFired) && !c.exited() && (needed == nil || needed(w)) {
				c.kill()
			}
		})
	}
	return w
}

// A durable stop with no current process resources still carries the
// request's original identity and deadline.
func stopWatchdogFor(c *child, end time.Time) *stopWatchdog {
	w := &stopWatchdog{proof: stopProof{Original: c, Deadline: end}}
	if c != nil {
		w.proof.InstanceID = c.id
	}
	return w
}

func lockForStop(ctx context.Context, mu *sync.Mutex) bool {
	if mu.TryLock() {
		return true
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
			if mu.TryLock() {
				return true
			}
		}
	}
}

func (m *Manager) armStop() *stopWatchdog {
	return newStopWatchdog(m.stopChild.Load(), time.Now().Add(HardExitWatchdog), m.stopAfterFunc)
}

func (w *stopWatchdog) confirm() {
	if w != nil && w.state.CompareAndSwap(watchdogArmed, watchdogConfirmed) && w.timer != nil {
		w.timer.Stop()
	}
}

func (w *stopWatchdog) confirmRevocation(c *child) {
	if w != nil && w.proof.Original == c {
		w.revoked.Store(true)
		w.confirm()
	}
}

func (m *Manager) setChildLocked(c *child) {
	if m.child != c {
		m.retireLoginLocked()
	}
	m.child = c
	m.stopChild.Store(c)
}

func (m *Manager) blockUnconfirmedStopLocked() {
	m.closed = true
	m.state.Lockdown.Active = true
	m.state.Phase = "blocked"
	m.state.Desired = wire.Capabilities{}
	m.cancelRetryLocked(true)
}

// The journal can only be cleared by its current owner, with both durable
// negative state and a receipt for the targeted run.
func (m *Manager) completeStopLocked(p stopProof) error {
	i := &m.ingress
	if !p.Durable || !p.revoked() {
		return errors.Join(p.Cause, ErrUnconfirmed)
	}
	if p.Owner == nil {
		return p.Cause
	}
	if p.Owner != i.pendingStop {
		return errors.Join(p.Cause, ErrUnconfirmed)
	}
	s := i.disk
	s.Pending, s.StoppedAt = "", time.Time{}
	if err := m.saveServicesLocked(s); err != nil {
		return errors.Join(p.Cause, err)
	}
	i.pendingStop = nil
	return p.Cause
}
