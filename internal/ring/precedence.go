package ring

import (
	"sort"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// ManualGrant is volatile. Retain the original issuance and explicit bounded
// deadline across evaluations. Zero deadlines are rejected.
type ManualGrant struct {
	IssuedAt, Deadline time.Time
}

type ManualSession struct {
	ManualGrant
	Capabilities    wire.Capabilities
	TemplateBounded bool // true for `ring up --for <dur>` bounded template instances
}

// CapabilityAuthorization captures transparent authorization semantics for one
// active capability.
type CapabilityAuthorization struct {
	AuthorizationKind string
	HardEnd           time.Time
	WireEnd           time.Time
	RotateAt          time.Time
	AutoRenew         bool
	TicketRotation    bool
	LimitedBy         []string
}

func (c *CapabilityAuthorization) clone() *CapabilityAuthorization {
	if c == nil {
		return nil
	}
	cp := *c
	cp.LimitedBy = cloneStrings(c.LimitedBy)
	return &cp
}

func (c *CapabilityAuthorization) toPublic() *PublicCapabilityDetail {
	if c == nil {
		return nil
	}
	return &PublicCapabilityDetail{
		AuthorizationKind: c.AuthorizationKind,
		HardEnd:           formatOptionalRFC3339(c.HardEnd),
		WireEnd:           formatOptionalRFC3339(c.WireEnd),
		RotateAt:          formatOptionalRFC3339(c.RotateAt),
		AutoRenew:         c.AutoRenew,
		TicketRotation:    c.TicketRotation,
		LimitedBy:         cloneStrings(c.LimitedBy),
	}
}

// AuthorizationMetadata captures session-level and per-capability transparency
// metadata computed during policy evaluation.
type AuthorizationMetadata struct {
	AuthorizationKind string
	SessionDeadline   time.Time
	HardEnd           time.Time
	WireEnd           time.Time
	RotateAt          time.Time
	AutoRenew         bool
	TicketRotation    bool
	LimitedBy         []string
	Outbound          *CapabilityAuthorization
	Inbound           *CapabilityAuthorization
	Relay             *CapabilityAuthorization
}

func (a AuthorizationMetadata) clone() AuthorizationMetadata {
	a.LimitedBy = cloneStrings(a.LimitedBy)
	a.Outbound = a.Outbound.clone()
	a.Inbound = a.Inbound.clone()
	a.Relay = a.Relay.clone()
	return a
}

// ToPublicDetails converts per-capability authorization metadata to the public DTO.
func (a AuthorizationMetadata) ToPublicDetails() *PublicCapabilityDetails {
	if a.Outbound == nil && a.Inbound == nil && a.Relay == nil {
		return nil
	}
	return &PublicCapabilityDetails{
		Outbound: a.Outbound.toPublic(),
		Inbound:  a.Inbound.toPublic(),
		Relay:    a.Relay.toPublic(),
	}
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
	// TemplateCeilings retains the original authorized deadline for each
	// running template-authorized capability (outbound, inbound, relay) across
	// config installs and ticket rotations so widening or removing schedule
	// windows can never extend HardEnd past original authorization.
	TemplateCeilings [3]time.Time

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
	SessionHardEnd      time.Time
	HardDeadlines       [3]time.Time
	DiagnosticGrant     wire.DiagnosticGrant
	Authorization       AuthorizationMetadata
	SliceEnd, RotateAt  time.Time
	CurrentWindow       *WindowInstance
	IdleTimeout         time.Duration // nonzero only for an eligible rank-five window
	ManualStop          store.RingStop
	PerCapabilityStops  store.RingCapabilityStops
	store.RingSuppression
}

func (g ManualGrant) end(now time.Time, limit time.Duration) (time.Time, bool) {
	if g.IssuedAt.IsZero() || g.IssuedAt.After(now) || g.Deadline.IsZero() {
		return time.Time{}, false
	}
	end := g.Deadline
	if end.Sub(g.IssuedAt) < time.Minute {
		return time.Time{}, false
	}
	return earlierEnd(end, g.IssuedAt.Add(limit)), true
}

func earlierEnd(end, bound time.Time) time.Time {
	if !bound.IsZero() && (end.IsZero() || bound.Before(end)) {
		return bound
	}
	return end
}

func captureTemplateCeilings(d EffectiveDecision, in *PrecedenceInput) {
	caps := [3]*CapabilityAuthorization{d.Authorization.Outbound, d.Authorization.Inbound, d.Authorization.Relay}
	for i, ca := range caps {
		if ca == nil || ca.HardEnd.IsZero() {
			continue
		}
		if ca.AuthorizationKind == "template_window" ||
			(ca.AuthorizationKind == "template_continuous" && !in.TemplateCeilings[i].IsZero()) {
			in.TemplateCeilings[i] = earlierEnd(in.TemplateCeilings[i], ca.HardEnd.UTC())
		}
	}
}

func dedupeSortedStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	sort.Strings(items)
	return compactStrings(items)
}

func msAt(t time.Time) int64 {
	return t.UTC().UnixMilli()
}

// A boundary must be strictly after the stop, including an expiry observed
// late on wake. Never use an edited schedule to shorten a recorded hold.
// A pre_sleep stop is never auto-released by schedule window rollover; it
// requires explicit manual authorization (`ring up`).
func (s *ScheduleEvaluator) resolveStop(stop store.RingStop, now, expiry time.Time, reason string) store.RingStop {
	keepPreSleep := stop.Active && stop.Reason == "pre_sleep"
	if !expiry.IsZero() && !expiry.After(now) && (!stop.Active || expiry.After(stop.RecordedAt)) {
		r := reason
		if keepPreSleep {
			r = "pre_sleep"
		}
		stop = store.RingStop{Active: true, RecordedAt: expiry.UTC(), Reason: r, NextStart: stop.NextStart}
	}
	if !stop.Active || stop.Reason == "pre_sleep" || len(s.week) == 0 || stop.RecordedAt.IsZero() {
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
		Authorization: AuthorizationMetadata{AuthorizationKind: "none"},
	}
	if s != nil {
		d.DiagnosticGrant.Passive = s.diagnostics.Passive
	}
	deny := func(reason string) EffectiveDecision {
		d.StopReason = reason
		d.Authorization = AuthorizationMetadata{AuthorizationKind: "none"}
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
		if in.Session.TemplateBounded && d.CurrentWindow != nil {
			sessionEnd = earlierEnd(sessionEnd, d.CurrentWindow.EndsAt)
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

	var consumedWindow *store.RingConsumedWindow
	if d.CurrentWindow != nil {
		if cw, ok := store.FindConsumedWindow(in.Limits, d.CurrentWindow.InstanceID); ok {
			consumedWindow = &cw
		}
	}

	// Choose the base for untouched bits. Never carry an old window's
	// authority across a boundary, even if the vectors happen to match.
	var base wire.Capabilities
	manual := sessionEnd.After(now)
	hasOverride := ends[0].After(now) || ends[1].After(now) || ends[2].After(now)
	if !manual && consumedWindow != nil && !hasOverride {
		return deny(consumedWindow.Reason)
	}
	switch {
	case manual:
		base = in.Session.Capabilities
		sessHard := sessionEnd.UTC()
		if session.Deadline.After(now) {
			sessHard = earlierEnd(sessHard, session.Deadline.UTC())
		}
		d.SessionHardEnd = sessHard
	case consumedWindow != nil:
		// Explicit manual capability override(s) exist while the enclosing
		// window occurrence is consumed; never re-enter the window's template.
	case d.CurrentWindow != nil:
		base = d.CurrentWindow.Capabilities
	case len(s.week) == 0:
		base = s.root
	}
	// Every capability's wire deadline is bounded to ContinuousSlice (12h),
	// decoupled from its true hard_end (which may be up to 72h or unbounded).
	sliceEnd := now.Add(ContinuousSlice)
	if !in.SliceEnd.IsZero() && now.Before(in.SliceEnd.Add(-RotateEarly)) {
		sliceEnd = earlierEnd(sliceEnd, in.SliceEnd.UTC())
	}

	bits := [3]bool{base.Outbound, base.Inbound, base.Relay}
	ceiling := [3]bool{session.Outbound, session.Inbound, session.Relay}
	var deadlines [3]*wire.Deadline
	var capDetails [3]*CapabilityAuthorization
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
		if override {
			manual = true
		}

		// Compute true hard_end and authorization metadata first, then clamp
		// wire_end = min(sliceEnd, hard_end) uniformly for all capability types.
		var capKind string
		var hardEnd time.Time
		var capLimited []string
		var autoRenew bool
		switch {
		case override:
			capKind = "manual_capability"
			autoRenew = false
			g := grants[i]
			reqEnd := g.Deadline.UTC()
			maxSessEnd := g.IssuedAt.Add(s.maxSession).UTC()
			hardEnd = reqEnd
			hardEnd = earlierEnd(hardEnd, maxSessEnd)
			hardEnd = earlierEnd(hardEnd, in.IdentityExpiry)
			hardEnd = earlierEnd(hardEnd, sessionEnd)
			if session.Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, session.Deadline)
			}
			if limits[i].Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, limits[i].Deadline)
			}
			hardMS := msAt(hardEnd)
			if msAt(reqEnd) <= hardMS {
				capLimited = append(capLimited, "requested_duration")
			}
			if msAt(maxSessEnd) <= hardMS {
				capLimited = append(capLimited, "max_session")
			}
			if !in.IdentityExpiry.IsZero() && msAt(in.IdentityExpiry) <= hardMS {
				capLimited = append(capLimited, "identity_expiry")
			}
			if (session.Deadline.After(now) && msAt(session.Deadline) <= hardMS) ||
				(limits[i].Deadline.After(now) && msAt(limits[i].Deadline) <= hardMS) {
				capLimited = append(capLimited, "durable_limit")
			}
		case in.Session != nil && sessionEnd.After(now):
			if in.Session.TemplateBounded {
				capKind = "template_bounded"
			} else {
				capKind = "manual_session"
			}
			autoRenew = false
			reqEnd := in.Session.Deadline.UTC()
			maxSessEnd := in.Session.IssuedAt.Add(s.maxSession).UTC()
			hardEnd = reqEnd
			hardEnd = earlierEnd(hardEnd, maxSessEnd)
			if in.Session.TemplateBounded && d.CurrentWindow != nil {
				hardEnd = earlierEnd(hardEnd, d.CurrentWindow.EndsAt)
			}
			hardEnd = earlierEnd(hardEnd, in.IdentityExpiry)
			if session.Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, session.Deadline)
			}
			if limits[i].Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, limits[i].Deadline)
			}
			hardMS := msAt(hardEnd)
			if msAt(reqEnd) <= hardMS {
				capLimited = append(capLimited, "requested_duration")
			}
			if msAt(maxSessEnd) <= hardMS {
				capLimited = append(capLimited, "max_session")
			}
			if in.Session.TemplateBounded && d.CurrentWindow != nil && msAt(d.CurrentWindow.EndsAt) <= hardMS {
				capLimited = append(capLimited, "window_end")
			}
			if !in.IdentityExpiry.IsZero() && msAt(in.IdentityExpiry) <= hardMS {
				capLimited = append(capLimited, "identity_expiry")
			}
			if (session.Deadline.After(now) && msAt(session.Deadline) <= hardMS) ||
				(limits[i].Deadline.After(now) && msAt(limits[i].Deadline) <= hardMS) {
				capLimited = append(capLimited, "durable_limit")
			}
		case d.CurrentWindow != nil:
			capKind = "template_window"
			hardEnd = d.CurrentWindow.EndsAt.UTC()
			hardEnd = earlierEnd(hardEnd, in.IdentityExpiry)
			templateCapped := false
			if !in.TemplateCeilings[i].IsZero() {
				hardEnd = earlierEnd(hardEnd, in.TemplateCeilings[i].UTC())
				templateCapped = true
			}
			durableBound := false
			if session.Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, session.Deadline)
				durableBound = true
			}
			if limits[i].Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, limits[i].Deadline)
				durableBound = true
			}
			autoRenew = !durableBound
			hardMS := msAt(hardEnd)
			if msAt(d.CurrentWindow.EndsAt) <= hardMS || (templateCapped && msAt(in.TemplateCeilings[i]) <= hardMS) {
				capLimited = append(capLimited, "window_end")
			}
			if !in.IdentityExpiry.IsZero() && msAt(in.IdentityExpiry) <= hardMS {
				capLimited = append(capLimited, "identity_expiry")
			}
			if (session.Deadline.After(now) && msAt(session.Deadline) <= hardMS) ||
				(limits[i].Deadline.After(now) && msAt(limits[i].Deadline) <= hardMS) {
				capLimited = append(capLimited, "durable_limit")
			}
		default:
			capKind = "template_continuous"
			hardEnd = in.IdentityExpiry.UTC()
			templateCapped := false
			if !in.TemplateCeilings[i].IsZero() {
				hardEnd = earlierEnd(hardEnd, in.TemplateCeilings[i].UTC())
				templateCapped = true
			}
			durableBound := false
			if session.Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, session.Deadline)
				durableBound = true
			}
			if limits[i].Deadline.After(now) {
				hardEnd = earlierEnd(hardEnd, limits[i].Deadline)
				durableBound = true
			}
			autoRenew = !durableBound && !templateCapped
			if !hardEnd.IsZero() {
				hardMS := msAt(hardEnd)
				if templateCapped && msAt(in.TemplateCeilings[i]) <= hardMS {
					capLimited = append(capLimited, "window_end")
				}
				if !in.IdentityExpiry.IsZero() && msAt(in.IdentityExpiry) <= hardMS {
					capLimited = append(capLimited, "identity_expiry")
				}
				if (session.Deadline.After(now) && msAt(session.Deadline) <= hardMS) ||
					(limits[i].Deadline.After(now) && msAt(limits[i].Deadline) <= hardMS) {
					capLimited = append(capLimited, "durable_limit")
				}
			}
		}

		var wireTarget time.Time
		var capUsedSlice bool
		if hardEnd.IsZero() || msAt(hardEnd) > msAt(sliceEnd) {
			wireTarget = sliceEnd
			capUsedSlice = true
			usedSlice = true
		} else {
			wireTarget = hardEnd
		}
		deadlines[i] = policyDeadline(now, wireTarget)
		if deadline := deadlines[i]; deadline != nil {
			if deadline.NotAfterUnixMS > outer.NotAfterUnixMS {
				// The last surviving bit bounds the plugin. Each earlier expiry
				// remains independently enforceable inside this outer limit.
				outer = *deadline
			}
			d.HardDeadlines[i] = hardEnd
			wireEnd := time.UnixMilli(int64(deadline.NotAfterUnixMS)).UTC()
			var capRotateAt time.Time
			if capUsedSlice {
				capRotateAt = sliceEnd.Add(-RotateEarly)
				capLimited = append(capLimited, "wire_slice")
			}
			capDetails[i] = &CapabilityAuthorization{
				AuthorizationKind: capKind,
				HardEnd:           hardEnd,
				WireEnd:           wireEnd,
				RotateAt:          capRotateAt,
				AutoRenew:         autoRenew,
				TicketRotation:    capUsedSlice,
				LimitedBy:         dedupeSortedStrings(capLimited),
			}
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
	if !manual && d.CurrentWindow != nil && consumedWindow == nil {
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

	// Synthesize top-level AuthorizationMetadata from per-capability details.
	auth := AuthorizationMetadata{
		WireEnd:        time.UnixMilli(int64(outer.NotAfterUnixMS)).UTC(),
		RotateAt:       d.RotateAt,
		TicketRotation: usedSlice,
		Outbound:       capDetails[0],
		Inbound:        capDetails[1],
		Relay:          capDetails[2],
	}
	if !d.SessionHardEnd.IsZero() {
		auth.SessionDeadline = d.SessionHardEnd
	} else if session.Deadline.After(now) {
		auth.SessionDeadline = session.Deadline.UTC()
	}
	switch {
	case in.Session != nil && sessionEnd.After(now):
		if in.Session.TemplateBounded {
			auth.AuthorizationKind = "template_bounded"
		} else {
			auth.AuthorizationKind = "manual_session"
		}
	default:
		allManualCap := true
		for _, c := range capDetails {
			if c != nil && c.AuthorizationKind != "manual_capability" {
				allManualCap = false
				break
			}
		}
		switch {
		case allManualCap:
			auth.AuthorizationKind = "manual_capability"
		case d.CurrentWindow != nil:
			auth.AuthorizationKind = "template_window"
		case len(s.week) == 0:
			auth.AuthorizationKind = "template_continuous"
		default:
			auth.AuthorizationKind = "manual_capability"
		}
	}
	hasUnbounded := false
	var limitedAll []string
	for _, c := range capDetails {
		if c == nil {
			continue
		}
		if c.AutoRenew {
			auth.AutoRenew = true
		}
		if c.TicketRotation {
			auth.TicketRotation = true
		}
		if c.HardEnd.IsZero() {
			hasUnbounded = true
		} else if !hasUnbounded && c.HardEnd.After(auth.HardEnd) {
			auth.HardEnd = c.HardEnd
		}
		limitedAll = append(limitedAll, c.LimitedBy...)
	}
	if hasUnbounded {
		auth.HardEnd = time.Time{}
	}
	auth.LimitedBy = dedupeSortedStrings(limitedAll)
	d.Authorization = auth
	return d
}
