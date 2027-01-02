package ring

import (
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// ManualGrant is volatile. Retain the original issuance and bounded deadline
// across evaluations. A zero deadline requests the default at issuance.
type ManualGrant struct {
	IssuedAt, Deadline time.Time
}

type ManualSession struct {
	ManualGrant
	Capabilities wire.Capabilities
}

// PrecedenceInput is a frozen snapshot. Only a successful explicit operation
// can remove negative records before their normal release boundary. Session
// replaces the vector, and the individual grants are subsequent enables.
type PrecedenceInput struct {
	Now                      time.Time
	State                    store.RingAuthorizationState
	Limits                   store.RingLimits // durable ceilings, never grants
	Schedule                 *ScheduleEvaluator
	Session                  *ManualSession
	Outbound, Inbound, Relay *ManualGrant
	Disable                  wire.Capabilities // one-shot independent stops at Now
	IdentityExpiry           time.Time
	// Supply the published slice end on reevaluation to avoid sliding TTLs.
	SliceEnd time.Time

	ClockUntrusted               bool
	InterlockBlocked             bool
	IdentityUnverified           bool
	RelaySuspendGuardUnavailable bool
}

// EffectiveDecision is a proposed policy, never a grant by itself. Persist
// changes to negative records before publication. Each slice rotation needs
// a new generation and the normal Revoke/Prepare/Commit/Publish transaction.
type EffectiveDecision struct {
	Effective           wire.Capabilities
	Mode                *string
	ShouldRunPlugin     bool
	StopReason          string
	Deadline            wire.Deadline
	CapabilityDeadlines wire.CapabilityDeadlines
	DiagnosticGrant     wire.DiagnosticGrant
	SliceEnd, RotateAt  time.Time
	CurrentWindow       *WindowInstance
	IdleTimeout         time.Duration // nonzero only for an eligible rank-five window
	ManualStop          store.RingStop
	PerCapabilityStops  store.RingCapabilityStops
	store.RingSuppression
}

func (g ManualGrant) end(now time.Time, limit time.Duration) (time.Time, bool) {
	if g.IssuedAt.IsZero() || g.IssuedAt.After(now) {
		return time.Time{}, false
	}
	end := g.Deadline
	if end.IsZero() {
		end = g.IssuedAt.Add(min(2*time.Hour, limit))
	}
	if end.Sub(g.IssuedAt) < time.Minute {
		return time.Time{}, false
	}
	return earlierEnd(end, g.IssuedAt.Add(limit)), true
}

func earlierEnd(end, bound time.Time) time.Time {
	if !bound.IsZero() && bound.Before(end) {
		return bound
	}
	return end
}

// A boundary must be strictly after the stop, including an expiry observed
// late on wake. Never use an edited schedule to shorten a recorded hold.
func (s *ScheduleEvaluator) resolveStop(stop store.RingStop, now, expiry time.Time, reason string) store.RingStop {
	if !expiry.IsZero() && !expiry.After(now) && (!stop.Active || expiry.After(stop.RecordedAt)) {
		stop = store.RingStop{Active: true, RecordedAt: expiry.UTC(), Reason: reason, NextStart: stop.NextStart}
	}
	if !stop.Active || len(s.week) == 0 || stop.RecordedAt.IsZero() {
		return stop
	}
	after := stop.RecordedAt
	if stop.NextStart.After(after) {
		// If the old start disappeared, wait for a real boundary at or
		// after it. Never release in the middle of an edited window.
		after = stop.NextStart.Add(-time.Nanosecond)
	}
	next := s.NextWindow(after)
	if next != nil {
		stop.NextStart = next.StartsAt
		if !now.Before(stop.NextStart) {
			return store.RingStop{}
		}
	}
	return stop
}

func policyDeadline(now, end time.Time) *wire.Deadline {
	ms, until := now.UnixMilli(), end.UnixMilli()
	if until <= ms {
		return nil
	}
	return &wire.Deadline{IssuedAtUnixMS: uint64(ms), NotAfterUnixMS: uint64(until), TTLMS: uint64(until - ms)}
}

// ResolveEffectivePolicy evaluates policy without reading clocks, modifying
// the store, or starting the plugin. Trusted time and identity are inputs.
func ResolveEffectivePolicy(in PrecedenceInput) EffectiveDecision {
	s, now := in.Schedule, in.Now.UTC()
	stopped := "stopped"
	d := EffectiveDecision{
		Mode: &stopped, ManualStop: in.State.ManualStop,
		PerCapabilityStops: in.State.PerCapabilityStops, RingSuppression: in.State.RingSuppression,
	}
	if s != nil {
		d.DiagnosticGrant.Passive = s.diagnostics.Passive
	}
	deny := func(reason string) EffectiveDecision {
		d.StopReason = reason
		return d
	}
	switch {
	case in.State.Lockdown.Active:
		return deny("lockdown")
	case !in.State.Initialized || s == nil || s.loc == nil:
		return deny("authorization_unavailable")
	case in.ClockUntrusted || now.UnixMilli() <= 0:
		return deny("clock_untrusted")
	}

	d.CurrentWindow = s.CurrentWindow(now)
	d.RingSuppression = s.CarryOverSuppression(d.RingSuppression, now)

	// Process expiries even if another negative record currently denies
	// access. Otherwise lifting it could resurrect an expired grant.
	var sessionEnd time.Time
	var ok bool
	if in.Session != nil {
		sessionEnd, ok = in.Session.end(now, s.maxSession)
		if !ok || in.Session.Capabilities == (wire.Capabilities{}) {
			return deny("invalid_session")
		}
		sessionEnd = earlierEnd(sessionEnd, in.IdentityExpiry)
	}
	session := in.Limits.Session
	if !session.Deadline.IsZero() && !session.Deadline.After(now) {
		d.ManualStop = limitStop(d.ManualStop, session.RingTimeLimit, "session_expired")
	}
	d.ManualStop = s.resolveStop(d.ManualStop, now, sessionEnd, "session_expired")
	stops := &d.PerCapabilityStops
	grants := [3]*ManualGrant{in.Outbound, in.Inbound, in.Relay}
	limits := [3]store.RingTimeLimit{in.Limits.Outbound, in.Limits.Inbound, in.Limits.Relay}
	disable := [3]bool{in.Disable.Outbound, in.Disable.Inbound, in.Disable.Relay}
	masks := [3]*store.RingStop{&stops.Outbound, &stops.Inbound, &stops.Relay}
	var ends [3]time.Time
	for i, g := range grants {
		if l := limits[i]; !l.Deadline.IsZero() && !l.Deadline.After(now) {
			*masks[i] = limitStop(*masks[i], l, "capability_expired")
		}
		if disable[i] {
			*masks[i] = s.resolveStop(*masks[i], now, now, "disabled")
			continue
		}
		if g != nil {
			ends[i], ok = g.end(now, s.maxSession)
			if !ok {
				return deny("invalid_session")
			}
			ends[i] = earlierEnd(earlierEnd(ends[i], in.IdentityExpiry), sessionEnd)
		}
		*masks[i] = s.resolveStop(*masks[i], now, ends[i], "capability_expired")
	}
	switch {
	case d.ManualStop.Active:
		if d.ManualStop.Reason == "session_expired" {
			return deny("session_expired")
		}
		return deny("manual_stop")
	case !d.SuppressionEnd.IsZero():
		return deny("idle_suppressed")
	case in.InterlockBlocked:
		return deny("interlock_blocked")
	case in.IdentityUnverified || !in.IdentityExpiry.IsZero() && !now.Before(in.IdentityExpiry):
		return deny("identity_unverified")
	}

	// Choose the base for untouched bits. Never carry an old window's
	// authority across a boundary, even if the vectors happen to match.
	var base wire.Capabilities
	var baseEnd time.Time
	manual := sessionEnd.After(now)
	switch {
	case manual:
		base, baseEnd = in.Session.Capabilities, sessionEnd
	case d.CurrentWindow != nil:
		base, baseEnd = d.CurrentWindow.Capabilities, d.CurrentWindow.EndsAt
	case len(s.week) == 0:
		base = s.root
	}
	// The manager also limits a long scheduled window's wire TTL to 12h.
	sliceEnd := now.Add(ContinuousSlice)
	if !in.SliceEnd.IsZero() && now.Before(in.SliceEnd.Add(-RotateEarly)) {
		sliceEnd = earlierEnd(sliceEnd, in.SliceEnd.UTC())
	}
	rolling := !manual && (baseEnd.IsZero() || baseEnd.After(sliceEnd))
	if rolling {
		baseEnd = sliceEnd
	}
	baseEnd = earlierEnd(baseEnd, in.IdentityExpiry)

	bits := [3]bool{base.Outbound, base.Inbound, base.Relay}
	ceiling := [3]bool{session.Outbound, session.Inbound, session.Relay}
	var deadlines [3]*wire.Deadline
	var outer wire.Deadline
	var usedSlice, masked, relayBlocked bool
	for i, enabled := range bits {
		override := ends[i].After(now)
		if !enabled && !override {
			continue
		}
		if masks[i].Active || session.Deadline.After(now) && !ceiling[i] {
			masked = true
			continue
		}
		if i == 2 && in.RelaySuspendGuardUnavailable {
			relayBlocked = true
			continue
		}
		end := baseEnd
		if override {
			end, manual = ends[i], true
		}
		// A restart has no volatile override. Intersect only the rights
		// independently selected above, including the current window end.
		if session.Deadline.After(now) {
			end = earlierEnd(end, session.Deadline)
		}
		if limits[i].Deadline.After(now) {
			end = earlierEnd(end, limits[i].Deadline)
		}
		if !override && rolling && end.Equal(sliceEnd) && !end.Equal(session.Deadline) && !end.Equal(limits[i].Deadline) {
			usedSlice = true
		}
		deadlines[i] = policyDeadline(now, end)
		if deadline := deadlines[i]; deadline != nil && deadline.NotAfterUnixMS > outer.NotAfterUnixMS {
			// The last surviving bit bounds the plugin. Each earlier expiry
			// remains independently enforceable inside this outer limit.
			outer = *deadline
		}
	}
	if outer.TTLMS == 0 {
		switch {
		case masked:
			return deny("capability_stopped")
		case relayBlocked:
			return deny("relay_suspend_guard_unavailable")
		case len(s.week) != 0 && d.CurrentWindow == nil:
			return deny("outside_window")
		default:
			return deny("stopped")
		}
	}
	d.Deadline = outer
	d.CapabilityDeadlines = wire.CapabilityDeadlines{Outbound: deadlines[0], Inbound: deadlines[1], Relay: deadlines[2]}
	d.Effective = wire.Capabilities{Outbound: deadlines[0] != nil, Inbound: deadlines[1] != nil, Relay: deadlines[2] != nil}
	d.Mode = nil
	if m := mode(d.Effective); m != "" {
		d.Mode = &m
	}
	d.ShouldRunPlugin = true
	if usedSlice {
		d.SliceEnd, d.RotateAt = sliceEnd, sliceEnd.Add(-RotateEarly)
	}
	if !manual && d.CurrentWindow != nil {
		d.IdleTimeout = s.idleTimeout
	}
	if d.Effective.Outbound && (len(s.week) == 0 || d.CurrentWindow != nil) {
		end := time.UnixMilli(int64(deadlines[0].NotAfterUnixMS))
		if d.CurrentWindow != nil {
			end = earlierEnd(end, d.CurrentWindow.EndsAt)
		}
		d.DiagnosticGrant.Deadline = policyDeadline(now, end)
		d.DiagnosticGrant.Explicit = d.DiagnosticGrant.Deadline != nil
		d.DiagnosticGrant.Background = d.DiagnosticGrant.Explicit && s.diagnostics.ActiveProbes
	}
	return d
}
