package ring

import (
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// Time limits are persisted at the same precision as the plugin's deadline.
// In particular, a per-capability enable may end at the current window or
// the enclosing session even when the requested duration was much longer.
func (s *ScheduleEvaluator) timeLimit(d wire.Deadline) store.RingTimeLimit {
	l := store.RingTimeLimit{
		IssuedAt: time.UnixMilli(int64(d.IssuedAtUnixMS)).UTC(),
		Deadline: time.UnixMilli(int64(d.NotAfterUnixMS)).UTC(),
	}
	if w := s.NextWindow(l.Deadline); w != nil {
		l.NextStart = w.StartsAt
	}
	return l
}

func capabilityLimit(l *store.RingLimits, name string) *store.RingTimeLimit {
	switch name {
	case "outbound":
		return &l.Outbound
	case "inbound":
		return &l.Inbound
	default:
		return &l.Relay
	}
}

func allowWithinSession(session *store.RingSessionLimit, name string) {
	if session.Deadline.IsZero() {
		return
	}
	switch name {
	case "outbound":
		session.Outbound = true
	case "inbound":
		session.Inbound = true
	case "relay":
		session.Relay = true
	}
}

// Keep the strictest deadline and the latest required release boundary
// through an interrupted replacement, even if the replacement adds bits.
func intersectLimit(a, b store.RingTimeLimit) store.RingTimeLimit {
	if a.Deadline.IsZero() {
		return b
	}
	if b.Deadline.IsZero() {
		return a
	}
	if b.Deadline.Before(a.Deadline) {
		a, b = b, a
	}
	if b.NextStart.After(a.NextStart) {
		a.NextStart = b.NextStart
	}
	return a
}

func intersectLimits(a, b store.RingLimits) store.RingLimits {
	switch {
	case a.Session.Deadline.IsZero():
		a.Session = b.Session
	case !b.Session.Deadline.IsZero():
		a.Session.RingTimeLimit = intersectLimit(a.Session.RingTimeLimit, b.Session.RingTimeLimit)
		a.Session.Outbound = a.Session.Outbound && b.Session.Outbound
		a.Session.Inbound = a.Session.Inbound && b.Session.Inbound
		a.Session.Relay = a.Session.Relay && b.Session.Relay
	}
	a.Outbound = intersectLimit(a.Outbound, b.Outbound)
	a.Inbound = intersectLimit(a.Inbound, b.Inbound)
	a.Relay = intersectLimit(a.Relay, b.Relay)
	return a
}

// A replacement can only tighten until authenticated commit and readback.
// The proposed relaxation stays in memory and is never replayed on startup.
type limitChange struct {
	current, proposed store.RingLimits
}

// Also check the actual wire policy. Rotations, lease publications and
// low-level Apply calls cannot silently extend a previously bounded grant.
func (m *Manager) checkLimitsLocked(change policyChange, p wire.Policy) error {
	var l store.RingLimits
	if c := change.limits; c != nil {
		l = c.proposed
	} else {
		var err error
		l, err = m.disk.Limits()
		if err != nil {
			m.state.Lockdown.Active = true
			return ErrLockdown
		}
	}
	session := l.Session
	if !session.Deadline.IsZero() && (p.Outbound.Enabled && !session.Outbound ||
		p.Inbound.Enabled && !session.Inbound || p.Relay.Enabled && !session.Relay ||
		p.Deadline.NotAfterUnixMS > uint64(session.Deadline.UnixMilli())) {
		return ErrStopped
	}
	exceeds := func(enabled bool, d *wire.Deadline, limit store.RingTimeLimit) bool {
		if d == nil {
			d = &p.Deadline
		}
		return enabled && !limit.Deadline.IsZero() && d.NotAfterUnixMS > uint64(limit.Deadline.UnixMilli())
	}
	if exceeds(p.Outbound.Enabled, p.Outbound.Deadline, l.Outbound) ||
		exceeds(p.Inbound.Enabled, p.Inbound.Deadline, l.Inbound) ||
		exceeds(p.Relay.Enabled, p.Relay.Deadline, l.Relay) {
		return ErrStopped
	}
	return nil
}

func (m *Manager) stageLimitsLocked(change policyChange) error {
	if change.limits == nil {
		return nil
	}
	c := change.limits
	staged, err := m.disk.SaveLimits(c.current, intersectLimits(c.current, c.proposed))
	if err != nil {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	c.current = staged
	return nil
}

func (m *Manager) publishLimitsLocked(change policyChange) error {
	if change.limits == nil {
		return nil
	}
	c := change.limits
	limits, err := m.disk.SaveLimits(c.current, c.proposed)
	if err != nil {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	change.policy.input.Limits = limits
	return nil
}

// Fold a missed deadline into the existing negative evidence without
// backdating a later stop or advancing the earliest eligible window.
func limitStop(old store.RingStop, l store.RingTimeLimit, reason string) store.RingStop {
	if !old.Active || l.Deadline.After(old.RecordedAt) {
		old = store.RingStop{Active: true, RecordedAt: l.Deadline, Reason: reason, NextStart: old.NextStart}
	}
	if l.NextStart.After(old.NextStart) {
		old.NextStart = l.NextStart
	}
	return old
}

// Tightening preserves original issuance, scope, and the latest stop boundary.
func tightenLimits(prior store.RingLimits, manualStop store.RingStop, capStops store.RingCapabilityStops, maxSession time.Duration, now time.Time) (store.RingLimits, map[string]store.RingStop, error) {
	for _, l := range [...]store.RingTimeLimit{prior.Session.RingTimeLimit, prior.Outbound, prior.Inbound, prior.Relay} {
		if l.IssuedAt.After(now) {
			return store.RingLimits{}, nil, ErrClockUntrusted
		}
	}
	next := prior
	stops := make(map[string]store.RingStop)
	expired := func(name string, l *store.RingTimeLimit, old store.RingStop, reason string) bool {
		if l.Deadline.IsZero() {
			return false
		}
		l.Deadline = earlierEnd(l.Deadline, l.IssuedAt.Add(maxSession))
		if l.Deadline.After(now) {
			return false
		}
		if stop := limitStop(old, *l, reason); stop != old {
			stops[name] = stop
		}
		*l = store.RingTimeLimit{}
		return true
	}
	if expired("", &next.Session.RingTimeLimit, manualStop, "session_expired") {
		next.Session = store.RingSessionLimit{}
	}
	prev := capStops
	expired("outbound", &next.Outbound, prev.Outbound, "capability_expired")
	expired("inbound", &next.Inbound, prev.Inbound, "capability_expired")
	expired("relay", &next.Relay, prev.Relay, "capability_expired")
	return next, stops, nil
}

// Convert expired ceilings to ordinary stops before retiring them. Repeating
// the conversion after a crash between either sync is idempotent.
func (m *Manager) recoverLimitsLocked(s *ScheduleEvaluator, now time.Time) (store.RingLimits, error) {
	prior, err := m.disk.Limits()
	if err != nil {
		m.state.Lockdown.Active = true
		return store.RingLimits{}, ErrLockdown
	}
	next, stops, err := tightenLimits(prior, m.state.ManualStop, m.state.PerCapabilityStops, s.maxSession, now)
	if err != nil {
		m.state.StopReason = err.Error()
		return store.RingLimits{}, err
	}
	return m.persistLimitsLocked(prior, next, stops)
}

func (m *Manager) persistLimitsLocked(prior, next store.RingLimits, stops map[string]store.RingStop) (store.RingLimits, error) {
	if len(stops) > 0 {
		if err := m.persistStopsLocked(stops); err != nil {
			return store.RingLimits{}, err
		}
	}
	if next == prior {
		return prior, nil
	}
	next, err := m.disk.SaveLimits(prior, next)
	if err != nil {
		m.state.Lockdown.Active = true
		return store.RingLimits{}, ErrLockdown
	}
	return next, nil
}

// On startup and every retry, resolve independently from the current
// configuration. Never reconstitute a ManualGrant from the limits file.
func (m *Manager) baselinePolicyLocked(cfg store.RingConfiguration, s *ScheduleEvaluator, now time.Time) (*lifecyclePolicy, error) {
	limits, err := m.recoverLimitsLocked(s, now)
	if err != nil {
		return nil, err
	}
	in := PrecedenceInput{Now: now, State: m.state.RingAuthorizationState, Schedule: s,
		Limits: limits, RelaySuspendGuardUnavailable: !m.relayGuardSupported()}
	d := ResolveEffectivePolicy(in)
	stops := map[string]store.RingStop{}
	if d.ManualStop != in.State.ManualStop {
		stops[""] = d.ManualStop
	}
	prev, next := in.State.PerCapabilityStops, d.PerCapabilityStops
	if prev.Outbound != next.Outbound {
		stops["outbound"] = next.Outbound
	}
	if prev.Inbound != next.Inbound {
		stops["inbound"] = next.Inbound
	}
	if prev.Relay != next.Relay {
		stops["relay"] = next.Relay
	}
	if d.RingSuppression != in.State.RingSuppression {
		err = m.disk.SetSuppression(d.SuppressedWindowID, d.SuppressionEnd)
	}
	if err == nil && (len(stops) != 0 || d.RingSuppression != in.State.RingSuppression) {
		err = m.persistStopsLocked(stops)
	}
	if err != nil {
		return nil, err
	}
	in.State = m.state.RingAuthorizationState
	return &lifecyclePolicy{config: cfg, input: in, decision: d}, nil
}

// Snapshot explicit changes against the same durable restrictions as
// automatic starts. A failed read or expiry write fences a running child.
func (m *Manager) manualBaseline(g uint64, s *ScheduleEvaluator, now time.Time) (RingAuthorizationState, *lifecyclePolicy, store.RingLimits, error) {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	err := m.checkLocked(g, wire.Capabilities{}, true)
	var limits store.RingLimits
	if err == nil {
		m.cancelRetryLocked(true)
		limits, err = m.recoverLimitsLocked(s, now)
	}
	var active *lifecyclePolicy
	if m.active != nil {
		p := *m.active
		active = &p
	}
	old, c := m.state.clone(), m.child
	m.mu.Unlock()
	if (err == ErrLockdown || err == ErrClockUntrusted) && c != nil {
		_ = m.abort(c)
	}
	return old, active, limits, err
}
