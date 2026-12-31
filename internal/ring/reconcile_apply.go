package ring

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// NeedsApplyReconcile reports whether the running Ring manager's stored config
// or schedule view differs from the newly compiled ring.yaml configuration.
func (m *Manager) NeedsApplyReconcile(cfg store.RingConfiguration) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if m.active != nil && !reflect.DeepEqual(m.active.config, cfg) {
		return true
	}
	if m.schedule == nil && len(cfg.Schedule.Windows) > 0 {
		return true
	}
	return false
}

// RevokeConflictingGates revokes and confirms closure of any live inbound Gate
// whose listen port or target port collides with reservedPorts BEFORE Mihomo
// binds newly declared route listeners. Revoked leases are permanently retired
// so a subsequent failed Mihomo publication never reopens them.
func (m *Manager) RevokeConflictingGates(ctx context.Context, reservedPorts []uint16) error {
	if m == nil || len(reservedPorts) == 0 {
		return nil
	}
	m.mu.Lock()
	if m.closed || m.state.Phase != "ready" || !m.state.Effective.Inbound || m.gates == nil {
		m.mu.Unlock()
		return nil
	}
	g := m.gates
	gen := m.state.AuthGeneration
	bounds := m.gateBoundsLocked()
	cfg := store.DefaultRingConfig()
	if m.active != nil {
		cfg = m.active.config
	}
	m.mu.Unlock()

	ports := m.portReservationInput(cfg)
	ports.GateListenPorts = nil
	ports.Reserved = append(ports.Reserved, reservedPorts...)
	denied := ComputeDeniedTargets(ports)

	before := g.List()
	conflict := false
	for _, l := range before {
		if slices.Contains(denied, l.ListenPort) {
			conflict = true
			break
		}
		if _, err := ValidateGateTarget(l.Target, denied); err != nil {
			conflict = true
			break
		}
	}
	if !conflict {
		return nil
	}

	g.mu.Lock()
	maxTTL := g.opts.Config.MaxTTL
	g.mu.Unlock()
	if maxTTL < time.Minute {
		maxTTL = cfg.Inbound.MaxTTL
	}
	g.Sync(gen, bounds, nil)
	if err := g.Tighten(withGatePublishMeta(ctx, gatePublishMeta{noGenCAS: true}), bounds, maxTTL, ports); err != nil {
		return err
	}
	m.retireRemovedGates(g, before)
	return nil
}

func (m *Manager) retireRemovedGates(g *GateRegistry, before []RingInboundLease) {
	after := g.List()
	alive := make(map[string]bool, len(after))
	for _, l := range after {
		alive[l.LeaseID] = true
	}
	var removed []string
	for _, l := range before {
		if !alive[l.LeaseID] {
			removed = append(removed, l.LeaseID)
		}
	}
	if len(removed) == 0 {
		return
	}
	g.mu.Lock()
	for _, id := range removed {
		g.retired[id] = true
	}
	g.mu.Unlock()
	m.mu.Lock()
	for _, id := range removed {
		m.retiredLeases[id] = true
	}
	m.mu.Unlock()
}

// ReconcileAppliedConfig reconciles live Ring policy, schedules, and Gates
// against an applied ring.yaml configuration without restarting Mihomo,
// never clearing durable stopping protection and never extending deadlines.
func (m *Manager) ReconcileAppliedConfig(ctx context.Context, cfg store.RingConfiguration, newlyReservedPorts []uint16) error {
	if m == nil {
		return nil
	}
	schedule, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return err
	}
	now, err := m.clock.check(false)
	if err != nil {
		return err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.scheduleLocked(schedule, now.UTC)
	if m.child == nil || m.state.Phase != "ready" {
		m.mu.Unlock()
		return nil
	}
	old := m.state.clone()
	c := m.child
	var activeCopy *lifecyclePolicy
	oldCfg := store.DefaultRingConfig()
	if m.active != nil {
		cp := *m.active
		activeCopy = &cp
		oldCfg = m.active.config
	}
	g := m.gates
	oldBounds := m.gateBoundsLocked()
	m.mu.Unlock()

	// Node identity or UDP port changes cannot be hot-reloaded on a running
	// plugin; revoke and stop cleanly while preserving stopping protections.
	if c != nil && (cfg.Node.Hostname != c.node.Hostname || cfg.Node.UDPPort != c.node.UDPPort ||
		(cfg.Node.TailnetID != "" && cfg.Node.TailnetID != c.node.TailnetID) ||
		(cfg.Node.MagicDNSSuffix != "" && cfg.Node.MagicDNSSuffix != c.node.MagicDNSSuffix)) {
		_, err := m.stopAttempt(ctx, wire.NewID(), "config_apply", nil, "", &old.AuthGeneration)
		return err
	}

	// Build updated schedule/config input without clearing durable stops or
	// extending any existing deadline.
	nextPlan := lifecyclePolicy{config: cfg}
	if activeCopy != nil {
		nextPlan.input = activeCopy.input
		nextPlan.decision = activeCopy.decision
		if activeCopy.input.Session != nil {
			sc := *activeCopy.input.Session
			nextPlan.input.Session = &sc
		}
		if activeCopy.input.Outbound != nil {
			gc := *activeCopy.input.Outbound
			nextPlan.input.Outbound = &gc
		}
		if activeCopy.input.Inbound != nil {
			gc := *activeCopy.input.Inbound
			nextPlan.input.Inbound = &gc
		}
		if activeCopy.input.Relay != nil {
			gc := *activeCopy.input.Relay
			nextPlan.input.Relay = &gc
		}
	}
	nextPlan.input.Now = now.UTC
	nextPlan.input.Schedule = schedule
	nextPlan.input.State = old.RingAuthorizationState
	nextPlan.input.IdentityExpiry = old.IdentityAndDirectory.KeyExpiryAt

	oldSchedule, _ := NewScheduleEvaluator(m.paths.StateDir, oldCfg)
	var oldCurWin *WindowInstance
	if oldSchedule != nil {
		oldCurWin = oldSchedule.CurrentWindow(now.UTC)
	}
	newCurWin := schedule.CurrentWindow(now.UTC)

	// Narrow manual session / per-capability overrides if schedule.max_session shrank.
	if cfg.Schedule.MaxSession < oldCfg.Schedule.MaxSession {
		if nextPlan.input.Session != nil {
			nextPlan.input.Session.Deadline = earlierEnd(nextPlan.input.Session.Deadline, nextPlan.input.Session.IssuedAt.Add(cfg.Schedule.MaxSession))
			if !nextPlan.input.Session.Deadline.After(now.UTC) {
				nextPlan.input.Session = nil
			}
		}
		for _, gPtr := range []**ManualGrant{&nextPlan.input.Outbound, &nextPlan.input.Inbound, &nextPlan.input.Relay} {
			if *gPtr != nil {
				(*gPtr).Deadline = earlierEnd((*gPtr).Deadline, (*gPtr).IssuedAt.Add(cfg.Schedule.MaxSession))
				if !(*gPtr).Deadline.After(now.UTC) {
					*gPtr = nil
				}
			}
		}
	}

	// Determine narrowed effective capability vector (never widens capabilities).
	nextEffective := old.Effective
	if cfg.Mode == "stopped" && oldCfg.Mode != "stopped" {
		nextEffective = wire.Capabilities{}
		nextPlan.input.Session = nil
		nextPlan.input.Outbound, nextPlan.input.Inbound, nextPlan.input.Relay = nil, nil, nil
	} else {
		if oldCfg.Outbound.Enabled && !cfg.Outbound.Enabled {
			nextEffective.Outbound = false
			nextPlan.input.Outbound = nil
			if nextPlan.input.Session != nil {
				nextPlan.input.Session.Capabilities.Outbound = false
			}
		}
		if oldCfg.Inbound.Enabled && !cfg.Inbound.Enabled {
			nextEffective.Inbound = false
			nextPlan.input.Inbound = nil
			if nextPlan.input.Session != nil {
				nextPlan.input.Session.Capabilities.Inbound = false
			}
		}
		if oldCfg.Relay.Enabled && !cfg.Relay.Enabled {
			nextEffective.Relay = false
			nextPlan.input.Relay = nil
			if nextPlan.input.Session != nil {
				nextPlan.input.Session.Capabilities.Relay = false
			}
		}
		// If running on schedule/root baseline (no manual session override),
		// re-evaluate baseline capabilities against the updated schedule windows.
		if nextPlan.input.Session == nil {
			eval := ResolveEffectivePolicy(nextPlan.input)
			if nextPlan.input.Outbound == nil {
				nextEffective.Outbound = nextEffective.Outbound && eval.Effective.Outbound
			}
			if nextPlan.input.Inbound == nil {
				nextEffective.Inbound = nextEffective.Inbound && eval.Effective.Inbound
			}
			if nextPlan.input.Relay == nil {
				nextEffective.Relay = nextEffective.Relay && eval.Effective.Relay
			}
			nextPlan.decision.CurrentWindow = eval.CurrentWindow
			nextPlan.decision.IdleTimeout = eval.IdleTimeout
		} else {
			// When a window previously covered now and schedule tightened it
			// away or dropped a bit, cancel conflicting window-bound grants.
			if oldCurWin != nil && newCurWin != nil {
				if oldCurWin.Capabilities.Outbound && !newCurWin.Capabilities.Outbound && !nextPlan.input.Session.Capabilities.Outbound && nextPlan.input.Outbound == nil {
					nextEffective.Outbound = false
				}
				if oldCurWin.Capabilities.Inbound && !newCurWin.Capabilities.Inbound && !nextPlan.input.Session.Capabilities.Inbound && nextPlan.input.Inbound == nil {
					nextEffective.Inbound = false
				}
				if oldCurWin.Capabilities.Relay && !newCurWin.Capabilities.Relay && !nextPlan.input.Session.Capabilities.Relay && nextPlan.input.Relay == nil {
					nextEffective.Relay = false
				}
			}
			nextPlan.decision.CurrentWindow = newCurWin
		}
	}

	if nextEffective.Relay && cfg.Relay.Port == 0 {
		nextEffective.Relay = false
		nextPlan.input.Relay = nil
	}

	// If all capabilities are now revoked, stop cleanly without clearing stops.
	if nextEffective == (wire.Capabilities{}) {
		_, err := m.stopAttempt(ctx, wire.NewID(), "config_apply", nil, "", &old.AuthGeneration)
		return err
	}

	// Compute tightened Gate bounds (strictly <= prior bounds, never extended).
	nextBounds := oldBounds
	if nextPlan.input.Session != nil {
		nextBounds.SessionDeadline = earlierEnd(nextBounds.SessionDeadline, nextPlan.input.Session.Deadline)
		nextBounds.InboundDeadline = earlierEnd(nextBounds.InboundDeadline, nextPlan.input.Session.Deadline)
	}
	if nextPlan.input.Inbound != nil {
		nextBounds.InboundDeadline = earlierEnd(nextBounds.InboundDeadline, nextPlan.input.Inbound.Deadline)
	}
	if newCurWin != nil && nextPlan.input.Session == nil {
		nextBounds.WindowEnd = earlierEnd(nextBounds.WindowEnd, newCurWin.EndsAt)
		nextBounds.InboundDeadline = earlierEnd(nextBounds.InboundDeadline, newCurWin.EndsAt)
	}

	// Step 1: Tighten live Gates via GateRegistry.Tighten before publishing
	// narrowed policy when inbound remains enabled and GlobalSourceFilter is unchanged.
	// When GlobalSourceFilter changes, Step 2 closes and permanently retires all
	// affected open Gates in one clean 4-phase transaction so retired lease IDs
	// are never re-submitted to the plugin's /v1/policy/prepare handler.
	ports := m.portReservationInput(cfg)
	ports.GateListenPorts = nil
	ports.Reserved = append(ports.Reserved, newlyReservedPorts...)
	newGlobalFilter := wire.SourceFilter{
		State: cfg.Inbound.State(),
		Peers: append([]string{}, cfg.Inbound.AllowPeers...),
		Tags:  append([]string{}, cfg.Inbound.AllowTags...),
	}
	globalFilterChanged := !sourceFilterEqual(old.Policy.Inbound.GlobalSourceFilter, newGlobalFilter)
	if nextEffective.Inbound && g != nil && !globalFilterChanged {
		before := g.List()
		g.mu.Lock()
		curMaxTTL := g.opts.Config.MaxTTL
		g.mu.Unlock()
		tightMaxTTL := cfg.Inbound.MaxTTL
		if curMaxTTL >= time.Minute && tightMaxTTL > curMaxTTL {
			tightMaxTTL = curMaxTTL
		}
		if len(before) > 0 {
			g.Sync(old.AuthGeneration, nextBounds, nil)
			if err := g.Tighten(withGatePublishMeta(ctx, gatePublishMeta{noGenCAS: true}), nextBounds, tightMaxTTL, ports); err != nil {
				return err
			}
			m.retireRemovedGates(g, before)
		}
	}

	// Step 2: Re-snapshot after any Gate tightening, build narrowed wire.Policy,
	// and publish via 4-phase transaction only if effective policy changed.
	m.mu.Lock()
	if m.closed || m.child == nil || m.state.Phase != "ready" {
		m.mu.Unlock()
		return nil
	}
	cur := m.state.clone()
	g = m.gates
	m.mu.Unlock()

	p := cur.Policy
	capDeadline := func(existing *wire.Deadline, bound time.Time) *wire.Deadline {
		if existing == nil {
			return nil
		}
		cp := *existing
		if !bound.IsZero() {
			if ms := uint64(bound.UTC().UnixMilli()); ms < cp.NotAfterUnixMS {
				if ms <= cp.IssuedAtUnixMS {
					return nil
				}
				cp.NotAfterUnixMS = ms
				cp.TTLMS = ms - cp.IssuedAtUnixMS
			}
		}
		if cp.NotAfterUnixMS <= uint64(now.UTC.UnixMilli()) {
			return nil
		}
		return &cp
	}

	// Compute narrowed upper time limit for each surviving capability.
	var sessionLimit time.Time
	if nextPlan.input.Session != nil {
		sessionLimit = nextPlan.input.Session.Deadline
	} else if newCurWin != nil {
		sessionLimit = newCurWin.EndsAt
	}

	if nextEffective.Outbound {
		outLimit := sessionLimit
		if nextPlan.input.Outbound != nil {
			outLimit = earlierEnd(outLimit, nextPlan.input.Outbound.Deadline)
		}
		p.Outbound.Deadline = capDeadline(p.Outbound.Deadline, outLimit)
		if p.Outbound.Deadline == nil {
			nextEffective.Outbound = false
		}
	}
	if !nextEffective.Outbound {
		p.Outbound.Enabled = false
		p.Outbound.Deadline = nil
	} else {
		p.Outbound.Enabled = true
		p.Outbound.PolicyMode = cfg.Outbound.PolicyMode
		p.Outbound.AllowedPeers = slices.Clone(cfg.Outbound.AllowedPeers)
		if cfg.Outbound.PolicyMode == "allowlist" && len(cfg.Outbound.AllowedPeers) == 0 {
			p.Outbound.Aliases = map[string]string{}
		} else {
			p.Outbound.Aliases = maps.Clone(cfg.Outbound.Aliases)
		}
	}

	var updatedGateEntries map[string]gateEntry
	var removedGateIDs []string
	if nextEffective.Inbound {
		inLimit := sessionLimit
		if nextPlan.input.Inbound != nil {
			inLimit = earlierEnd(inLimit, nextPlan.input.Inbound.Deadline)
		}
		p.Inbound.Deadline = capDeadline(p.Inbound.Deadline, inLimit)
		if p.Inbound.Deadline == nil {
			nextEffective.Inbound = false
		}
	}
	if !nextEffective.Inbound {
		p.Inbound.Enabled = false
		p.Inbound.Deadline = nil
		p.Inbound.ActiveLeases = nil
	} else {
		p.Inbound.Enabled = true
		p.Inbound.GlobalSourceFilter = newGlobalFilter
		if g != nil {
			updatedGateEntries, removedGateIDs, p.Inbound.ActiveLeases = reconcileGateSourceFilters(g, newGlobalFilter, now)
		}
		portsWithGates := ports
		portsWithGates.GateListenPorts = nil
		for _, l := range p.Inbound.ActiveLeases {
			portsWithGates.GateListenPorts = append(portsWithGates.GateListenPorts, l.ListenPort)
		}
		p.Inbound.DeniedTargets = ComputeDeniedTargets(portsWithGates)
	}

	if nextEffective.Relay {
		relayLimit := sessionLimit
		if nextPlan.input.Relay != nil {
			relayLimit = earlierEnd(relayLimit, nextPlan.input.Relay.Deadline)
		}
		p.Relay.Deadline = capDeadline(p.Relay.Deadline, relayLimit)
		if p.Relay.Deadline == nil || cfg.Relay.Port == 0 || slices.Contains(m.relayReservedPorts(cfg, p.Inbound.ActiveLeases), cfg.Relay.Port) {
			nextEffective.Relay = false
		}
	}
	if !nextEffective.Relay {
		p.Relay.Enabled = false
		p.Relay.Deadline = nil
		p.Relay.UDPPort = nil
		p.Relay.StaticEndpoints = nil
	} else {
		p.Relay.Enabled = true
		port := cfg.Relay.Port
		p.Relay.UDPPort = &port
		p.Relay.StaticEndpoints = slices.Clone(cfg.Relay.StaticEndpoints)
	}

	// Reconcile diagnostics grant without ever extending existing deadlines.
	p.Diagnostics.Passive = cfg.Diagnostics.Passive
	if !p.Outbound.Enabled || (len(schedule.week) > 0 && newCurWin == nil) {
		p.Diagnostics.Explicit = false
		p.Diagnostics.Background = false
		p.Diagnostics.Deadline = nil
	} else if p.Diagnostics.Explicit && p.Diagnostics.Deadline != nil {
		var diagBound time.Time
		if p.Outbound.Deadline != nil {
			diagBound = time.UnixMilli(int64(p.Outbound.Deadline.NotAfterUnixMS)).UTC()
		}
		if newCurWin != nil {
			diagBound = earlierEnd(diagBound, newCurWin.EndsAt)
		}
		p.Diagnostics.Deadline = capDeadline(p.Diagnostics.Deadline, diagBound)
		if p.Diagnostics.Deadline == nil {
			p.Diagnostics.Explicit = false
			p.Diagnostics.Background = false
		} else {
			p.Diagnostics.Background = cfg.Diagnostics.ActiveProbes
		}
	} else {
		p.Diagnostics.Background = false
	}

	if vector(p) == (wire.Capabilities{}) {
		_, err := m.stopAttempt(ctx, wire.NewID(), "config_apply", nil, "", &cur.AuthGeneration)
		return err
	}

	// Clamp outer deadline to surviving capabilities without ever extending cur.Policy.Deadline.
	nextPlan.update(&p)
	if p.Deadline.NotAfterUnixMS > cur.Policy.Deadline.NotAfterUnixMS && cur.Policy.Deadline.NotAfterUnixMS > 0 {
		p.Deadline = cur.Policy.Deadline
		nextPlan.decision.Deadline = p.Deadline
	}

	newHash, errNew := wire.ComputePolicyHash(p)
	curHash, errCur := wire.ComputePolicyHash(cur.Policy)
	if (errNew == nil && errCur == nil && newHash == curHash) || reflect.DeepEqual(p, cur.Policy) {
		m.mu.Lock()
		if m.active != nil {
			m.active.config = cfg
			m.active.input.Schedule = schedule
		}
		g = m.gates
		m.mu.Unlock()
		if g != nil {
			syncGateRegistryConfig(g, cfg.Inbound, nextBounds, ports)
		}
		return nil
	}

	if err := m.apply(ctx, wire.NewID(), cur.AuthGeneration, p, policyChange{policy: &nextPlan, reduction: true}); err != nil {
		return err
	}

	m.mu.Lock()
	g = m.gates
	for _, id := range removedGateIDs {
		m.retiredLeases[id] = true
	}
	m.mu.Unlock()
	if g != nil {
		applyCommittedGateReconcile(g, cfg.Inbound, nextBounds, ports, updatedGateEntries, removedGateIDs)
	}
	return nil
}

func reconcileGateSourceFilters(g *GateRegistry, newGlobal wire.SourceFilter, now ClockSample) (map[string]gateEntry, []string, []wire.Lease) {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := make(map[string]gateEntry, len(g.live))
	var removed []string
	leases := make([]wire.Lease, 0, len(g.live))
	for id, e := range g.live {
		if e.end.remainingAt(now) <= 0 {
			removed = append(removed, id)
			continue
		}
		if !sourceFilterEqual(e.SourceFilters[0], newGlobal) {
			// Active leases bind their 3-layer SourceFilters immutably at open
			// time, and revoked LeaseIDs are permanently retired by the plugin.
			// Close and retire affected Gates instead of mutating in place.
			removed = append(removed, id)
			continue
		}
		next[id] = e
		leases = append(leases, e.clone().Lease)
	}
	slices.SortFunc(leases, func(a, b wire.Lease) int {
		if a.LeaseID < b.LeaseID {
			return -1
		}
		if a.LeaseID > b.LeaseID {
			return 1
		}
		return 0
	})
	return next, removed, leases
}

func syncGateRegistryConfig(g *GateRegistry, inCfg store.RingInboundConfig, bounds GateBounds, ports PortReservationInput) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.opts.Config = cloneInboundConfig(inCfg)
	if !bounds.InboundDeadline.IsZero() && (!bounds.SessionDeadline.IsZero() || !bounds.WindowEnd.IsZero()) {
		g.opts.Bounds = bounds
	}
	if ports.ControlAPIPort != 0 && ports.MihomoControllerPort != 0 {
		g.reserved = ComputeDeniedTargets(ports)
	}
}

func applyCommittedGateReconcile(g *GateRegistry, inCfg store.RingInboundConfig, bounds GateBounds, ports PortReservationInput, next map[string]gateEntry, removed []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.opts.Config = cloneInboundConfig(inCfg)
	if !bounds.InboundDeadline.IsZero() && (!bounds.SessionDeadline.IsZero() || !bounds.WindowEnd.IsZero()) {
		g.opts.Bounds = bounds
	}
	if ports.ControlAPIPort != 0 && ports.MihomoControllerPort != 0 {
		g.reserved = ComputeDeniedTargets(ports)
	}
	for _, id := range removed {
		if old, ok := g.live[id]; ok {
			if old.timer != nil {
				old.timer.Stop()
			}
			delete(g.live, id)
		}
		g.retired[id] = true
	}
	for id, updated := range next {
		if existing, ok := g.live[id]; ok {
			existing.SourceFilters = updated.SourceFilters
			existing.LeaseRevision = updated.LeaseRevision
			g.live[id] = existing
		}
	}
}

func cloneInboundConfig(c store.RingInboundConfig) store.RingInboundConfig {
	out := c
	out.RingSources = cloneSources(c.RingSources)
	out.Presets = make(map[string]store.RingPreset, len(c.Presets))
	for name, p := range c.Presets {
		p.RingSources = cloneSources(p.RingSources)
		out.Presets[name] = p
	}
	return out
}
