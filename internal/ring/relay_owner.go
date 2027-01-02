package ring

import (
	"context"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type relayOwner struct {
	Child             *child
	InstanceID        string
	ServiceGeneration uint64
	Coordinator       *RelayCoordinator
	commitSent        bool // protected by Manager.mu

	mu             sync.Mutex
	watch          *stopWatchdog
	idleWatch      *stopWatchdog
	authGeneration uint64
	retired        bool
}

func (o *relayOwner) arm(end time.Time) *stopWatchdog {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.retired {
		return nil
	}
	if o.watch == nil {
		o.watch = newStopWatchdog(o.Child, end, nil)
	}
	return o.watch
}

func (o *relayOwner) armIdle(generation uint64, end time.Time) *stopWatchdog {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.retired || o.authGeneration != generation {
		return nil
	}
	o.idleWatch.confirm()
	o.idleWatch = newStopWatchdog(o.Child, end, nil)
	return o.idleWatch
}

func (o *relayOwner) setAuthGeneration(generation uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.authGeneration != generation {
		o.idleWatch.confirm()
		o.idleWatch = nil
		o.authGeneration = generation
	}
}

func (o *relayOwner) retire() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.retired = true
	o.watch.confirm()
	o.idleWatch.confirm()
	o.mu.Unlock()
}

func (m *Manager) ownsRelayLocked(o *relayOwner, b RelayBinding) bool {
	if o == nil || m.child != o.Child || o.Child.id != b.InstanceID ||
		o.InstanceID != b.InstanceID || o.ServiceGeneration != b.ServiceGeneration {
		return false
	}
	return m.activeRelayOwner == o && m.relay == o.Coordinator ||
		m.pendingRelayOwner == o && m.pendingRelayOwner.Coordinator == o.Coordinator
}

func (m *Manager) clearRelayOwnersLocked() {
	m.activeRelayOwner.retire()
	m.pendingRelayOwner.retire()
	m.activeRelayOwner, m.pendingRelayOwner = nil, nil
}

type relayIdleStop struct {
	owner   *relayOwner
	binding RelayBinding
}

type relayIdleStopKey struct{}

func (m *Manager) ownsRelayIdleLocked(ctx context.Context) bool {
	idle, ok := ctx.Value(relayIdleStopKey{}).(relayIdleStop)
	return !ok || m.activeRelayOwner == idle.owner && m.ownsRelayLocked(idle.owner, idle.binding) &&
		m.state.AuthGeneration == idle.binding.AuthGeneration
}

func (m *Manager) handleRelayIdle(owner *relayOwner, binding RelayBinding, suppression store.RingSuppression) {
	go func() {
		ctx := context.WithValue(context.Background(), relayIdleStopKey{}, relayIdleStop{owner: owner, binding: binding})
		m.mu.Lock()
		if !m.ownsRelayIdleLocked(ctx) || m.closed || m.stopping > 0 || m.active == nil || m.state.Phase != "ready" ||
			m.active.decision.CurrentWindow == nil ||
			m.active.decision.CurrentWindow.InstanceID != suppression.SuppressedWindowID ||
			m.active.decision.IdleTimeout <= 0 {
			m.mu.Unlock()
			return
		}
		w := *m.active.decision.CurrentWindow
		m.mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, _ = m.stopAttempt(ctx, wire.NewID(), "idle", func() error {
			if err := m.disk.SetSuppression(suppression.SuppressedWindowID, suppression.SuppressionEnd); err != nil {
				return err
			}
			return m.recordConsumedWindowLocked(&w, "idle_suppressed")
		}, "", &binding.AuthGeneration)
	}()
}

func (m *Manager) sealForRelay(o *relayOwner, b RelayBinding) {
	m.mu.Lock()
	if m.ownsRelayLocked(o, b) {
		if m.pending != nil {
			m.pending()
		}
		m.idle.Observe(time.Time{}, EffectiveDecision{}, ActivitySnapshot{})
	}
	m.mu.Unlock()
}

// Retain the process after an unconfirmed suspend. A subsequent wake or
// automatic retry must not establish a replacement on the strength of a kill.
func (m *Manager) blockRelayExitLocked() {
	m.closed = true
	m.state.Lockdown.Active = true
	m.state.Phase, m.state.Mode, m.state.StopReason = "blocked", "stopped", ErrUnconfirmed.Error()
	m.cancelRetryLocked(true)
}

func (m *Manager) forceReapRelay(o *relayOwner, b RelayBinding, end time.Time) {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	if !m.ownsRelayLocked(o, b) {
		m.mu.Unlock()
		return
	}
	m.relayPreSleepPending = true
	_ = m.persistRelayPreSleepLocked()
	m.blockRelayExitLocked()
	m.fenceLocked(wire.RevokeRequest{})
	m.state.Phase = "blocked"
	oldGates := m.gates
	m.gates = nil
	m.publishGateProjectionLocked(nil, 0)
	m.mu.Unlock()
	if oldGates != nil {
		go oldGates.Reset()
	}
	_ = o.Child.reapUntil(true, end)
}
