package ring

import (
	"math"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// Time limits are persisted at millisecond precision matching wire deadlines,
// carrying the true hard_end (which may exceed ContinuousSlice up to 72h) and
// an optional suspend-aware CLOCK_BOOTTIME anchor scoped to BootID.
func (s *ScheduleEvaluator) timeLimitAt(issued, hardEnd time.Time, sample ClockSample, bootID string) store.RingTimeLimit {
	issuedUTC := time.UnixMilli(issued.UTC().UnixMilli()).UTC()
	deadlineUTC := time.UnixMilli(hardEnd.UTC().UnixMilli()).UTC()
	l := store.RingTimeLimit{
		IssuedAt: issuedUTC,
		Deadline: deadlineUTC,
	}
	if w := s.NextWindow(l.Deadline); w != nil {
		l.NextStart = w.StartsAt
	}
	if bootID != "" && len(bootID) <= 128 && sample.Boot > 0 {
		delta := deadlineUTC.Sub(sample.UTC).Nanoseconds()
		if delta > 0 && int64(sample.Boot) <= math.MaxInt64-delta {
			bootDeadline := int64(sample.Boot) + delta
			if bootDeadline > 0 {
				l.BootID = bootID
				l.BootDeadlineNS = bootDeadline
			}
		}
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
	if a.BootID != "" && a.BootID == b.BootID && b.BootDeadlineNS > 0 &&
		(a.BootDeadlineNS == 0 || b.BootDeadlineNS < a.BootDeadlineNS) {
		a.BootDeadlineNS = b.BootDeadlineNS
	}
	return a
}

func intersectLimits(a, b store.RingLimits) store.RingLimits {
	a = a.Clone()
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
	for _, w := range b.ConsumedWindows {
		store.RecordConsumedWindow(&a, w)
	}
	return a
}

// A replacement can only tighten until authenticated commit and readback.
// The proposed relaxation stays in memory and is never replayed on startup.
type limitChange struct {
	current, proposed store.RingLimits
}

// Also check the actual wire policy. Rotations, lease publications and
// low-level Apply calls cannot silently extend a previously bounded grant.
func (m *Manager) checkLimitsLocked(change policyChange, p wire.Policy) (store.RingLimits, error) {
	var l store.RingLimits
	if c := change.limits; c != nil {
		l = c.proposed
	} else {
		var err error
		l, err = m.disk.Limits()
		if err != nil {
			m.state.Lockdown.Active = true
			return store.RingLimits{}, ErrLockdown
		}
	}
	session := l.Session
	if !session.Deadline.IsZero() && (p.Outbound.Enabled && !session.Outbound ||
		p.Inbound.Enabled && !session.Inbound || p.Relay.Enabled && !session.Relay ||
		p.Deadline.NotAfterUnixMS > uint64(session.Deadline.UnixMilli())) {
		return store.RingLimits{}, ErrStopped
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
		return store.RingLimits{}, ErrStopped
	}
	return l, nil
}

// clampBoundsToLimits independently enforces durable same-boot CLOCK_BOOTTIME
// anchors across ticket rotations and policy updates so cumulative UTC lag
// within ClockTolerance can never relax an enabled capability's original boot
// deadline. Disabled capabilities are skipped so an already-expired slot in
// limits.json cannot poison surviving capabilities during partial reduction.
func clampBoundsToLimits(bounds map[string]EffectiveDeadline, p wire.Policy, l store.RingLimits, bootID string) {
	if bootID == "" {
		return
	}
	clampOne := func(name string, lim store.RingTimeLimit) {
		if lim.BootID != bootID || lim.BootDeadlineNS <= 0 {
			return
		}
		d, ok := bounds[name]
		if !ok {
			return
		}
		durableBoot := time.Duration(lim.BootDeadlineNS)
		if durableBoot < d.boot {
			d.boot = durableBoot
			bounds[name] = d
		}
	}
	clampOne("session", l.Session.RingTimeLimit)
	if p.Outbound.Enabled {
		clampOne("outbound", l.Session.RingTimeLimit)
		clampOne("outbound", l.Outbound)
		if p.Diagnostics.Explicit {
			clampOne("diagnostics", l.Session.RingTimeLimit)
			clampOne("diagnostics", l.Outbound)
		}
	}
	if p.Inbound.Enabled {
		clampOne("inbound", l.Session.RingTimeLimit)
		clampOne("inbound", l.Inbound)
	}
	if p.Relay.Enabled {
		clampOne("relay", l.Session.RingTimeLimit)
		clampOne("relay", l.Relay)
	}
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
	keepPreSleep := (old.Active && old.Reason == "pre_sleep") || reason == "pre_sleep"
	if !old.Active || l.Deadline.After(old.RecordedAt) {
		r := reason
		if keepPreSleep {
			r = "pre_sleep"
		}
		old = store.RingStop{Active: true, RecordedAt: l.Deadline, Reason: r, NextStart: old.NextStart}
	} else if keepPreSleep {
		old.Reason = "pre_sleep"
	}
	if l.NextStart.After(old.NextStart) {
		old.NextStart = l.NextStart
	}
	return old
}

// Tightening preserves original issuance, scope, and the latest stop boundary.
// Same-boot BOOTTIME expiry catches UTC rollback before Deadline; cross-boot
// clears stale boot anchors while keeping IssuedAt > now.UTC fail-closed.
func tightenLimits(prior store.RingLimits, manualStop store.RingStop, capStops store.RingCapabilityStops, maxSession time.Duration, now ClockSample, currentBootID string, s *ScheduleEvaluator) (store.RingLimits, map[string]store.RingStop, error) {
	nowUTC := now.UTC.UTC()
	for _, l := range [...]store.RingTimeLimit{prior.Session.RingTimeLimit, prior.Outbound, prior.Inbound, prior.Relay} {
		if l.IssuedAt.After(nowUTC) {
			return store.RingLimits{}, nil, ErrClockUntrusted
		}
	}
	next := prior.Clone()
	stops := make(map[string]store.RingStop)
	expired := func(name string, l *store.RingTimeLimit, old store.RingStop, reason string) (bool, store.RingStop, time.Time) {
		if l.Deadline.IsZero() {
			return false, store.RingStop{}, time.Time{}
		}
		if l.BootID != "" && currentBootID != "" && l.BootID != currentBootID {
			// Cross-boot: never compare CLOCK_BOOTTIME across different boots.
			l.BootID = ""
			l.BootDeadlineNS = 0
		}
		oldDeadline := l.Deadline
		l.Deadline = earlierEnd(l.Deadline, l.IssuedAt.Add(maxSession))
		if l.BootID != "" && l.BootDeadlineNS > 0 && l.Deadline.Before(oldDeadline) {
			shrink := oldDeadline.Sub(l.Deadline).Nanoseconds()
			if shrink >= l.BootDeadlineNS {
				l.BootDeadlineNS = 1
			} else {
				l.BootDeadlineNS -= shrink
			}
		}
		origExpiry := l.Deadline
		sameBoot := l.BootID != "" && currentBootID != "" && l.BootID == currentBootID &&
			l.BootDeadlineNS > 0 && now.Boot > 0
		bootExpired := false
		if sameBoot {
			bootRemaining := time.Duration(l.BootDeadlineNS - int64(now.Boot))
			if bootRemaining <= 0 {
				bootExpired = true
			} else if bootEnd := nowUTC.Add(bootRemaining); bootEnd.Add(2 * time.Millisecond).Before(l.Deadline) {
				l.Deadline = earlierEnd(l.Deadline, bootEnd.Truncate(time.Millisecond))
				origExpiry = l.Deadline
			}
		}
		utcExpired := !l.Deadline.After(nowUTC) || !l.Deadline.After(l.IssuedAt)
		if !bootExpired && !utcExpired {
			return false, store.RingStop{}, time.Time{}
		}
		// Keep the original expiry timestamp distinct from recovery observation
		// time so delayed same-boot recovery attributes consumed_windows to the
		// expired window without falsely consuming a later window. Only anchor
		// to nowUTC when a sub-millisecond clamp brought Deadline <= IssuedAt.
		stopLimit := *l
		if !stopLimit.Deadline.After(stopLimit.IssuedAt) && nowUTC.After(stopLimit.Deadline) {
			stopLimit.Deadline = nowUTC
		}
		if origExpiry.IsZero() {
			origExpiry = stopLimit.Deadline
		}
		stop := limitStop(old, stopLimit, reason)
		if stop != old {
			stops[name] = stop
		}
		*l = store.RingTimeLimit{}
		return true, stop, origExpiry
	}
	sessExp, _, sessOrigExpiry := expired("", &next.Session.RingTimeLimit, manualStop, "session_expired")
	if sessExp {
		next.Session = store.RingSessionLimit{}
	}
	prev := capStops
	outExp, _, outOrigExpiry := expired("outbound", &next.Outbound, prev.Outbound, "capability_expired")
	inExp, _, inOrigExpiry := expired("inbound", &next.Inbound, prev.Inbound, "capability_expired")
	relExp, _, relOrigExpiry := expired("relay", &next.Relay, prev.Relay, "capability_expired")

	if s != nil {
		if sessExp {
			if w := s.CurrentWindow(sessOrigExpiry); w != nil {
				store.RecordConsumedWindow(&next, store.RingConsumedWindow{
					WindowID: w.ID, InstanceID: w.InstanceID,
					StartsAt: w.StartsAt, EndsAt: w.EndsAt, Reason: "session_expired",
				})
			}
		}
		if outExp || inExp || relExp {
			effStops := prev
			if stop, ok := stops["outbound"]; ok {
				effStops.Outbound = stop
			}
			if stop, ok := stops["inbound"]; ok {
				effStops.Inbound = stop
			}
			if stop, ok := stops["relay"]; ok {
				effStops.Relay = stop
			}
			stopActiveAt := func(st store.RingStop, at time.Time) bool {
				return s.resolveStop(st, at, time.Time{}, "").Active
			}
			for _, expAt := range []time.Time{outOrigExpiry, inOrigExpiry, relOrigExpiry} {
				if expAt.IsZero() {
					continue
				}
				w := s.CurrentWindow(expAt)
				if w != nil &&
					(!w.Capabilities.Outbound || stopActiveAt(effStops.Outbound, w.StartsAt)) &&
					(!w.Capabilities.Inbound || stopActiveAt(effStops.Inbound, w.StartsAt)) &&
					(!w.Capabilities.Relay || stopActiveAt(effStops.Relay, w.StartsAt)) {
					store.RecordConsumedWindow(&next, store.RingConsumedWindow{
						WindowID: w.ID, InstanceID: w.InstanceID,
						StartsAt: w.StartsAt, EndsAt: w.EndsAt, Reason: "capability_expired",
					})
				}
			}
		}
	}
	return next, stops, nil
}

// Convert expired ceilings to ordinary stops before retiring them. Repeating
// the conversion after a crash between either sync is idempotent.
func (m *Manager) recoverLimitsLocked(s *ScheduleEvaluator, now ClockSample) (store.RingLimits, error) {
	maxSession := store.RingMaxSessionCap
	if s != nil && s.maxSession > 0 {
		maxSession = s.maxSession
	}
	return m.recoverLimitsWithMaxSessionLocked(maxSession, s, now)
}

func (m *Manager) recoverLimitsWithMaxSessionLocked(maxSession time.Duration, s *ScheduleEvaluator, now ClockSample) (store.RingLimits, error) {
	prior, err := m.disk.Limits()
	if err != nil {
		m.state.Lockdown.Active = true
		return store.RingLimits{}, ErrLockdown
	}
	next, stops, err := tightenLimits(prior, m.state.ManualStop, m.state.PerCapabilityStops, maxSession, now, m.currentBootID(), s)
	if err != nil {
		m.state.StopReason = err.Error()
		return store.RingLimits{}, err
	}
	return m.persistLimitsLocked(prior, next, stops)
}

// tightenDiskLimitsForKeyExpiryLocked monotonically tightens active durable
// limits in limits.json to keyExpiry (both UTC Deadline and same-boot
// BootDeadlineNS) so subsequent refreshes with a later KeyExpiryAt can never
// relax hard_end.
func (m *Manager) tightenDiskLimitsForKeyExpiryLocked(keyExpiry time.Time, now ClockSample, s *ScheduleEvaluator) (store.RingLimits, error) {
	prior, err := m.disk.Limits()
	if err != nil {
		m.state.Lockdown.Active = true
		return store.RingLimits{}, ErrLockdown
	}
	if keyExpiry.IsZero() {
		return prior, nil
	}
	bootID := m.currentBootID()
	next := prior.Clone()
	if !clampTimeLimitToKeyExpiryAt(&next.Session.RingTimeLimit, keyExpiry, s, now, bootID) ||
		!clampTimeLimitToKeyExpiryAt(&next.Outbound, keyExpiry, s, now, bootID) ||
		!clampTimeLimitToKeyExpiryAt(&next.Inbound, keyExpiry, s, now, bootID) ||
		!clampTimeLimitToKeyExpiryAt(&next.Relay, keyExpiry, s, now, bootID) {
		return store.RingLimits{}, ErrIdentity
	}
	if next.Equal(prior) {
		return prior, nil
	}
	updated, err := m.disk.TightenLimits(prior, next)
	if err != nil {
		m.state.Lockdown.Active = true
		return store.RingLimits{}, ErrLockdown
	}
	return updated, nil
}

func (m *Manager) persistLimitsLocked(prior, next store.RingLimits, stops map[string]store.RingStop) (store.RingLimits, error) {
	if len(stops) > 0 {
		if err := m.persistStopsLocked(stops); err != nil {
			return store.RingLimits{}, err
		}
	}
	if next.Equal(prior) {
		return prior, nil
	}
	next, err := m.disk.SaveLimits(prior, next)
	if err != nil {
		m.state.Lockdown.Active = true
		return store.RingLimits{}, ErrLockdown
	}
	return next, nil
}

func (m *Manager) recordConsumedWindowLocked(w *WindowInstance, reason string) error {
	if w == nil {
		return nil
	}
	prior, err := m.disk.Limits()
	if err != nil {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	next := prior.Clone()
	store.RecordConsumedWindow(&next, store.RingConsumedWindow{
		WindowID:   w.ID,
		InstanceID: w.InstanceID,
		StartsAt:   w.StartsAt.UTC(),
		EndsAt:     w.EndsAt.UTC(),
		Reason:     reason,
	})
	if next.Equal(prior) {
		return nil
	}
	updated, err := m.disk.SaveLimits(prior, next)
	if err != nil {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	if m.active != nil {
		nextActive := *m.active
		nextActive.input.Limits = updated
		m.active = &nextActive
	}
	return nil
}

// On startup and every retry, resolve independently from the current
// configuration. Never reconstitute a ManualGrant from the limits file.
func (m *Manager) baselinePolicyLocked(cfg store.RingConfiguration, s *ScheduleEvaluator, now ClockSample) (*lifecyclePolicy, error) {
	limits, err := m.recoverLimitsLocked(s, now)
	if err != nil {
		return nil, err
	}
	in := PrecedenceInput{Now: now.UTC, State: m.state.RingAuthorizationState, Schedule: s,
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
	captureTemplateCeilings(d, &in)
	return &lifecyclePolicy{config: cfg, input: in, decision: d}, nil
}

// Snapshot explicit changes against the same durable restrictions as
// automatic starts. A failed read or expiry write fences a running child.
func (m *Manager) manualBaseline(g uint64, s *ScheduleEvaluator, now ClockSample) (RingAuthorizationState, *lifecyclePolicy, store.RingLimits, error) {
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
