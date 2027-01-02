package ring

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"sync"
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
	watch := m.armStop()
	defer func() {
		if !watch.admitted.Load() {
			watch.confirm()
		}
	}()
	ctx = context.WithValue(ctx, stopWatchdogKey{}, watch)
	m.mu.Lock()
	g := m.gates
	ready := !m.closed && m.state.Phase == "ready" && m.state.Effective.Inbound
	uncertain := (g != nil || len(m.state.Inbound.ActiveLeases) > 0) &&
		(m.pending != nil || m.stopping != 0 || m.state.Phase == "starting" || m.state.Phase == "revoking")
	m.mu.Unlock()
	if uncertain {
		return ErrGeneration
	}
	if !ready || g == nil {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.catchUpLocked()
	if g.opts.Generation == 0 {
		return ErrGeneration
	}
	ports := g.opts.Ports.clone()
	ports.Reserved = append(ports.Reserved, reservedPorts...)
	denied := ComputeDeniedTargets(ports)
	next := cloneGateEntries(g.live)
	for id, l := range next {
		if _, err := ValidateGateTarget(l.Target, denied); err != nil || containsUint16(denied, l.ListenPort) {
			delete(next, id)
		}
	}
	if len(next) == len(g.live) && equalUint16s(denied, g.reserved) {
		return nil
	}
	_, err := g.publish(withGatePublishMeta(ctx, gatePublishMeta{noGenCAS: true}), next, denied,
		&gateProjectionChange{bounds: g.opts.Bounds, ports: ports})
	return err
}

type configApplyFence struct {
	holders         int
	tightenedDigest string
	priorRevision   uint64
	tightenedEpoch  uint64
}

// BeginConfigApply prevents grant publication while a candidate is being
// tightened and committed. The returned function releases this caller's
// fence on failure. InstallCommittedConfig releases it on success.
func (m *Manager) BeginConfigApply() func() {
	if m == nil {
		return func() {}
	}
	m.mu.Lock()
	f := m.configFence
	if f == nil {
		f = &configApplyFence{}
		m.configFence = f
	}
	f.holders++
	m.configEpoch++
	m.mu.Unlock()
	return sync.OnceFunc(func() {
		m.mu.Lock()
		var tightenChild *child
		var tightenGen uint64
		var tightenAt time.Time
		if m.configFence == f {
			f.holders--
			if f.holders == 0 {
				m.configFence = nil
				m.configEpoch++
				tightenChild, tightenGen, tightenAt = m.takeDeferredKeyExpiryTightenLocked()
			}
		}
		m.mu.Unlock()
		if tightenChild != nil {
			m.startDeferredKeyExpiryTighten(tightenChild, tightenGen, tightenAt)
		}
	})
}

// AppliedConfigPlan is a candidate's reduction against one published Ring
// projection. It carries no authority to install the candidate.
type AppliedConfigPlan struct {
	owner         *Manager
	base          gateConfigBase
	epoch         uint64
	config        store.RingConfiguration
	digest        string
	reserved      []uint16
	revoke        map[string]approvalVersion
	stop          bool
	policy        wire.Policy
	lifecycle     *lifecyclePolicy
	gates         *gateProjectionChange
	hash, oldHash string
	projection    *gateProjection
	priorLimits   store.RingLimits
	nextLimits    store.RingLimits
	stops         map[string]store.RingStop
}

// ConfigCommitReceipt identifies the durable configuration publication.
// TxID is empty for a standalone Ring commit.
type ConfigCommitReceipt struct {
	TxID     string
	Revision uint64
	Digest   string
}

// PlanAppliedConfig computes a monotone reduction and the approval versions
// to withdraw. Callers can hold their existing configuration lock.
func (m *Manager) PlanAppliedConfig(ctx context.Context, cfg store.RingConfiguration, newlyReservedPorts []uint16) (*AppliedConfigPlan, error) {
	return m.planAppliedConfig(ctx, cfg, newlyReservedPorts, false)
}

func (m *Manager) planAppliedConfig(ctx context.Context, cfg store.RingConfiguration, newlyReservedPorts []uint16, readOnly bool) (*AppliedConfigPlan, error) {
	if m == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg = cloneRingConfig(cfg)
	schedule, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	now, err := m.clock.check(false)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if m.closed {
		m.mu.Unlock()
		return nil, ErrStopped
	}
	if m.pending != nil || m.stopping != 0 || m.state.Phase == "starting" || m.state.Phase == "revoking" {
		m.mu.Unlock()
		return nil, ErrGeneration
	}
	old := m.state.clone()
	diagnosticBound, hasDiagnosticBound := m.bounds["diagnostics"]
	c := m.child
	commit, err := store.LoadRingCommit(m.root)
	if err != nil {
		m.mu.Unlock()
		return nil, ErrServicePersistence
	}
	if !readOnly {
		if err := m.reconcileArmedTemplateLocked(cfg, commit); err != nil {
			m.mu.Unlock()
			return nil, err
		}
		old = m.state.clone()
	}
	plan := &AppliedConfigPlan{
		owner: m, epoch: m.configEpoch, config: cfg, digest: store.RingConfigDigest(cfg),
		reserved: cloneUint16s(newlyReservedPorts), revoke: make(map[string]approvalVersion),
		base: gateConfigBase{
			child: c, instance: old.InstanceID, generation: old.AuthGeneration, sequence: m.gateSequence(),
			effective: old.Effective, phase: old.Phase, commitRevision: commit.Revision, commitDigest: commit.Digest,
			configEpoch: m.configEpoch,
		},
	}
	for _, name := range store.RingServiceRevocations(m.ingress.disk.Approvals, cfg) {
		plan.revoke[name] = versionOf(m.ingress.disk.Approvals[name])
	}
	var active *lifecyclePolicy
	oldCfg, oldSchedule := store.DefaultRingConfig(), m.schedule
	if m.committedConfig != nil {
		oldCfg = *m.committedConfig
	}
	if m.active != nil {
		active = new(*m.active)
		oldCfg, oldSchedule = active.config, active.input.Schedule
	}
	g, projection := m.gates, m.gateProjection.Load()
	plan.projection = projection
	coreReady := m.ingress.core.permitsIngress()
	oldBounds := m.gateBoundsLocked()
	if projection != nil && projection.Registry == g && g != nil {
		oldBounds = projection.Bounds
	}
	relayPorts := m.gatePortsModeLocked(cfg, false)
	ports := relayPorts.clone()
	m.addGateRelayPortsLocked(&ports, cfg)
	readLimits := m.disk.Limits
	if readOnly {
		readLimits = m.disk.PeekLimits
	}
	prior, err := readLimits()
	m.mu.Unlock()
	if err != nil {
		return nil, ErrLockdown
	}
	nextPlan, nextStops, err := configTightening(active, old, cfg, schedule, prior, now, m.currentBootID())
	if err != nil {
		return nil, err
	}
	plan.priorLimits = prior
	plan.nextLimits = nextPlan.input.Limits
	plan.stops = nextStops

	if c == nil {
		return plan, nil
	}
	if old.Phase != "ready" {
		return nil, ErrGeneration
	}
	plan.oldHash, err = wire.PolicyDigest(old.Policy)
	if err != nil || old.PolicyHash == "" {
		return nil, ErrGeneration
	}
	// watchPolicy clears expired diagnostics locally. The plugin enforces its
	// own deadline and retains the digest of the last published policy.
	diagnosticsCleared := !old.Diagnostics.Explicit && !old.Diagnostics.Background && old.Diagnostics.Deadline == nil
	if plan.oldHash != old.PolicyHash &&
		!(diagnosticsCleared && hasDiagnosticBound && diagnosticBound.remainingAt(now) <= 0) {
		return nil, ErrGeneration
	}

	// Node identity or UDP port changes cannot be hot-reloaded on a running
	// plugin; revoke and stop cleanly while preserving stopping protections.
	if c != nil && (cfg.Node.Hostname != c.node.Hostname || cfg.Node.UDPPort != c.node.UDPPort ||
		(cfg.Node.TailnetID != "" && cfg.Node.TailnetID != c.node.TailnetID) ||
		(cfg.Node.MagicDNSSuffix != "" && cfg.Node.MagicDNSSuffix != c.node.MagicDNSSuffix)) {
		plan.stop = true
		return plan, nil
	}

	nextEffective := nextPlan.decision.Effective
	if cfg.Mode == "stopped" && oldCfg.Mode != "stopped" {
		nextEffective = wire.Capabilities{}
	}
	nextEffective.Outbound = old.Effective.Outbound && nextEffective.Outbound && (!oldCfg.Outbound.Enabled || cfg.Outbound.Enabled)
	nextEffective.Inbound = old.Effective.Inbound && nextEffective.Inbound && (!oldCfg.Inbound.Enabled || cfg.Inbound.Enabled)
	nextEffective.Relay = old.Effective.Relay && nextEffective.Relay && (!oldCfg.Relay.Enabled || cfg.Relay.Enabled)
	newCurWin := nextPlan.decision.CurrentWindow

	if nextEffective.Relay && (old.Relay.UDPPort == nil || *old.Relay.UDPPort != cfg.Relay.Port ||
		!equalStrings(old.Relay.StaticEndpoints, cfg.Relay.StaticEndpoints)) {
		nextEffective.Relay = false
		nextPlan.input.Relay = nil
	}

	// If all capabilities are now revoked, stop cleanly without clearing stops.
	if nextEffective == (wire.Capabilities{}) {
		plan.stop = true
		return plan, nil
	}

	nextBounds := oldBounds
	nextBounds.SessionDeadline = minConfigEnd(nextBounds.SessionDeadline, nextPlan.input.Limits.Session.Deadline)
	nextBounds.IdentityExpiry = minConfigEnd(nextBounds.IdentityExpiry, nextPlan.input.IdentityExpiry)
	if newCurWin != nil && nextPlan.input.Session == nil && nextPlan.input.Inbound == nil {
		nextBounds.WindowEnd = minConfigEnd(nextBounds.WindowEnd, newCurWin.EndsAt)
	}

	ports.Reserved = append(ports.Reserved, plan.reserved...)
	if projection != nil && projection.Registry == g && g != nil {
		ports.Reserved = append(ports.Reserved, ComputeDeniedTargets(projection.Ports)...)
	} else {
		ports.Reserved = append(ports.Reserved, old.Inbound.DeniedTargets...)
	}
	newGlobalFilter := wire.SourceFilter{
		State: cfg.Inbound.State(),
		Peers: append([]string{}, cfg.Inbound.AllowPeers...),
		Tags:  append([]string{}, cfg.Inbound.AllowTags...),
	}
	p := old.Policy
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

	// ResolveEffectivePolicy supplies the candidate bound for each allowed
	// bit. Retain the original wire issuance and every earlier wire cutoff.
	capBound := func(d *wire.Deadline) time.Time {
		if d == nil {
			return time.Time{}
		}
		return time.UnixMilli(int64(d.NotAfterUnixMS)).UTC()
	}
	capWire := func(d *wire.Deadline, end time.Time) *wire.Deadline {
		if d == nil {
			d = &old.Policy.Deadline
		}
		return capDeadline(d, end)
	}
	capabilityBound := func(d *wire.Deadline, override *ManualGrant) time.Time {
		end := capBound(d)
		if active != nil && active.decision.CurrentWindow != nil && newCurWin != nil &&
			nextPlan.input.Session == nil && override != nil {
			end = minConfigEnd(end, newCurWin.EndsAt)
		}
		return end
	}
	deadlines := nextPlan.decision.CapabilityDeadlines
	if nextEffective.Outbound {
		p.Outbound.Deadline = capWire(p.Outbound.Deadline, capabilityBound(deadlines.Outbound, nextPlan.input.Outbound))
		nextEffective.Outbound = p.Outbound.Deadline != nil
	}
	if !nextEffective.Outbound {
		p.Outbound.Enabled = false
		p.Outbound.Deadline = nil
	}
	tightenOutbound(&p.Outbound, cfg.Outbound.PolicyMode, cfg.Outbound.AllowedPeers, cfg.Outbound.Aliases)

	var updatedGateEntries map[string]gateEntry
	if nextEffective.Inbound {
		p.Inbound.Deadline = capWire(p.Inbound.Deadline, capabilityBound(deadlines.Inbound, nextPlan.input.Inbound))
		nextEffective.Inbound = p.Inbound.Deadline != nil
	}
	if !nextEffective.Inbound {
		p.Inbound.Enabled = false
		p.Inbound.Deadline = nil
		p.Inbound.ActiveLeases = nil
	} else {
		p.Inbound.Enabled = true
		tightenedGlobal := tightenSourceFilter(old.Policy.Inbound.GlobalSourceFilter, newGlobalFilter)
		p.Inbound.GlobalSourceFilter = tightenedGlobal
		nextBounds.InboundDeadline = minConfigEnd(nextBounds.InboundDeadline, capBound(p.Inbound.Deadline))
		if g != nil {
			if projection == nil || projection.Registry != g || projection.AuthGeneration != plan.base.generation {
				return nil, ErrGeneration
			}
			updatedGateEntries = reconcileGateEntries(projectedGateEntries(projection), cfg.Inbound, tightenedGlobal, newGlobalFilter, nextBounds, ports, now)
			for id, e := range updatedGateEntries {
				if !coreReady && protectedListener(e.Lease) || e.Kind == "service" && plan.revoke[e.GateName] != (approvalVersion{}) {
					delete(updatedGateEntries, id)
				}
			}
			p.Inbound.DeniedTargets, p.Inbound.ActiveLeases, err = gateSnapshot(updatedGateEntries, ComputeDeniedTargets(ports), now)
			if err != nil {
				return nil, err
			}
		} else if len(p.Inbound.ActiveLeases) > 0 {
			return nil, ErrGeneration
		} else {
			p.Inbound.DeniedTargets = ComputeDeniedTargets(ports)
		}
	}

	if nextEffective.Relay {
		p.Relay.Deadline = capWire(p.Relay.Deadline, capabilityBound(deadlines.Relay, nextPlan.input.Relay))
		if p.Relay.Deadline == nil || cfg.Relay.Port == 0 || containsUint16(relayDeniedTargets(relayPorts, p.Inbound.ActiveLeases), cfg.Relay.Port) {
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
	}

	// Reconcile diagnostics grant without ever extending existing deadlines.
	p.Diagnostics.Passive = p.Diagnostics.Passive && cfg.Diagnostics.Passive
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
			p.Diagnostics.Background = p.Diagnostics.Background && cfg.Diagnostics.ActiveProbes
		}
	} else {
		p.Diagnostics.Background = false
	}

	if vector(p) == (wire.Capabilities{}) {
		plan.stop = true
		return plan, nil
	}

	// Clamp outer deadline to surviving capabilities without ever extending old.Policy.Deadline.
	nextPlan.update(&p)
	if p.Deadline.NotAfterUnixMS > old.Policy.Deadline.NotAfterUnixMS && old.Policy.Deadline.NotAfterUnixMS > 0 {
		p.Deadline = old.Policy.Deadline
		nextPlan.decision.Deadline = p.Deadline
	}

	// The wire policy can be narrowed before the receipt is durable. Keep
	// expiry accounting and installed configuration on the committed limits.
	nextPlan.config = oldCfg
	nextPlan.input.Schedule = oldSchedule
	nextPlan.input.Limits = prior
	nextPlan.input.State = old.RingAuthorizationState
	if active != nil {
		nextPlan.decision.CurrentWindow = active.decision.CurrentWindow
		nextPlan.decision.IdleTimeout = active.decision.IdleTimeout
	}
	plan.lifecycle = &nextPlan
	if g != nil {
		plan.gates = &gateProjectionChange{bounds: nextBounds, ports: ports, seeds: gateSeeds(updatedGateEntries)}
	}
	plan.policy = p
	plan.hash, err = wire.PolicyDigest(p)
	if err != nil {
		return nil, ErrValidation
	}
	if plan.gates != nil && plan.hash == plan.oldHash && projection != nil &&
		projection.Bounds == nextBounds && equalUint16s(projection.Reserved, ComputeDeniedTargets(ports)) {
		plan.gates = nil
	}
	return plan, nil
}

func minConfigEnd(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	return earlierEnd(a, b)
}

// Compute candidate authority and negative records without changing the
// manager's installed configuration, authorization, or durable limits.
func configTightening(active *lifecyclePolicy, old RingAuthorizationState, cfg store.RingConfiguration, schedule *ScheduleEvaluator, prior store.RingLimits, now ClockSample, currentBootID string) (lifecyclePolicy, map[string]store.RingStop, error) {
	nowUTC := now.UTC.UTC()
	plan := lifecyclePolicy{config: cfg}
	if active != nil {
		plan.input = active.input
		plan.input.SliceEnd = active.decision.SliceEnd
		captureTemplateCeilings(active.decision, &plan.input)
	}
	in := &plan.input
	in.Now, in.Schedule, in.State, in.IdentityExpiry = nowUTC, schedule, old.RingAuthorizationState, old.IdentityAndDirectory.KeyExpiryAt
	limits, stops, err := tightenLimits(prior, in.State.ManualStop, in.State.PerCapabilityStops, schedule.maxSession, now, currentBootID, schedule)
	if err != nil {
		return lifecyclePolicy{}, nil, err
	}
	in.Limits = limits
	if stop, ok := stops[""]; ok {
		in.State.ManualStop = stop
	}
	for name, target := range map[string]*store.RingStop{
		"outbound": &in.State.PerCapabilityStops.Outbound,
		"inbound":  &in.State.PerCapabilityStops.Inbound,
		"relay":    &in.State.PerCapabilityStops.Relay,
	} {
		if stop, ok := stops[name]; ok {
			*target = stop
		}
	}
	// Evaluate expiry with the original grants still present. Clearing an
	// expired manual session first could fall through to a root template.
	plan.decision = ResolveEffectivePolicy(*in)
	narrow := func(g *ManualGrant) *ManualGrant {
		if g == nil {
			return nil
		}
		end, ok := g.end(nowUTC, schedule.maxSession)
		if !ok || !end.After(nowUTC) {
			return nil
		}
		return &ManualGrant{IssuedAt: g.IssuedAt, Deadline: end}
	}
	if in.Session != nil {
		if grant := narrow(&in.Session.ManualGrant); grant != nil {
			in.Session = &ManualSession{
				ManualGrant:     *grant,
				Capabilities:    in.Session.Capabilities,
				TemplateBounded: in.Session.TemplateBounded,
			}
		} else {
			in.Session = nil
		}
	}
	in.Outbound, in.Inbound, in.Relay = narrow(in.Outbound), narrow(in.Inbound), narrow(in.Relay)
	return plan, stops, nil
}

func tightenOutbound(out *wire.Outbound, mode string, peers []string, aliases map[string]string) {
	if out.PolicyMode == "all_visible" && mode == "allowlist" {
		out.PolicyMode = "allowlist"
		out.AllowedPeers = append([]string{}, peers...)
	} else if out.PolicyMode == "allowlist" && mode == "allowlist" {
		kept := out.AllowedPeers[:0]
		for _, id := range out.AllowedPeers {
			if containsString(peers, id) {
				kept = append(kept, id)
			}
		}
		out.AllowedPeers = kept
	}
	for alias, id := range out.Aliases {
		if aliases[alias] != id || !allows(*out, id) {
			delete(out.Aliases, alias)
		}
	}
}

func tightenSourceFilter(cur, next wire.SourceFilter) wire.SourceFilter {
	denyAll := wire.SourceFilter{State: "empty_deny_all"}
	switch {
	case cur.State == "empty_deny_all" || next.State == "empty_deny_all":
		return denyAll
	case cur.State == "omitted" && next.State == "omitted":
		return wire.SourceFilter{State: "omitted"}
	case cur.State == "omitted" && next.State == "restricted":
		return wire.SourceFilter{State: "restricted", Peers: cloneStrings(next.Peers), Tags: cloneStrings(next.Tags)}
	case cur.State == "restricted" && next.State == "omitted":
		return wire.SourceFilter{State: "restricted", Peers: cloneStrings(cur.Peers), Tags: cloneStrings(cur.Tags)}
	case cur.State == "restricted" && next.State == "restricted":
		var peers []string
		for _, peer := range cur.Peers {
			if containsString(next.Peers, peer) {
				peers = append(peers, peer)
			}
		}
		var tags []string
		for _, tag := range cur.Tags {
			if containsString(next.Tags, tag) {
				tags = append(tags, tag)
			}
		}
		if len(peers)+len(tags) > 0 {
			return wire.SourceFilter{State: "restricted", Peers: peers, Tags: tags}
		}
	}
	return denyAll
}

func cloneRingConfig(cfg store.RingConfiguration) store.RingConfiguration {
	cfg.Outbound.AllowedPeers = cloneStrings(cfg.Outbound.AllowedPeers)
	cfg.Outbound.Aliases = cloneStringMap(cfg.Outbound.Aliases)
	cfg.Inbound = cloneInboundConfig(cfg.Inbound)
	cfg.Relay.StaticEndpoints = cloneStrings(cfg.Relay.StaticEndpoints)
	if cfg.Schedule.Windows != nil {
		ws := make([]store.RingWindow, len(cfg.Schedule.Windows))
		copy(ws, cfg.Schedule.Windows)
		cfg.Schedule.Windows = ws
	}
	for idx := range cfg.Schedule.Windows {
		cfg.Schedule.Windows[idx].Days = cloneStrings(cfg.Schedule.Windows[idx].Days)
	}
	return cfg
}

func projectedGateEntries(p *gateProjection) map[string]gateEntry {
	entries := make(map[string]gateEntry, len(p.Leases))
	for _, l := range p.Leases {
		seed := p.Metadata[l.LeaseID]
		entries[l.LeaseID] = gateEntry{RingInboundLease: RingInboundLease{
			Lease: l, OpenedAt: seed.OpenedAt, RequestedExpiresAt: seed.RequestedExpiresAt,
			ExpiresAt: seed.EffectiveDeadline.utc, PresetRef: seed.PresetRef, ShortenedBy: seed.ShortenedBy,
		}, end: seed.EffectiveDeadline}
	}
	return entries
}

func (m *Manager) checkConfigPlanLocked(plan *AppliedConfigPlan) error {
	if m.configFence == nil || m.configEpoch != plan.epoch || m.stopping != 0 {
		return ErrGeneration
	}
	return m.checkGateConfigBaseLocked(&plan.base)
}

// The caller may close the state directory as soon as Shutdown returns.
// Serialize standalone reads with the manager's transition to closed.
func (m *Manager) loadRingCommit() (store.RingCommit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return store.RingCommit{}, ErrStopped
	}
	return store.LoadRingCommit(m.root)
}

func ringCommitEqual(a, b store.RingCommit) bool {
	return a.Version == b.Version &&
		a.Revision == b.Revision &&
		a.Digest == b.Digest &&
		a.BaseDigest == b.BaseDigest &&
		a.CoreInputsDigest == b.CoreInputsDigest &&
		a.BindingDigest == b.BindingDigest &&
		func() bool {
			if len(a.Services) != len(b.Services) {
				return false
			}
			for k, v := range a.Services {
				v2, ok := b.Services[k]
				if !ok || v != v2 {
					return false
				}
			}
			return true
		}()
}

// Configuration-driven grants require a committed declaration. Revision
// zero retains the legacy bootstrap path before the first Ring publication.
func (m *Manager) loadGrantConfigWithCommit(root *store.Root) (store.RingConfiguration, store.RingCommit, error) {
	cfg, _, err := store.LoadRingConfig(root)
	if err != nil {
		return cfg, store.RingCommit{}, err
	}
	commit, err := m.loadRingCommit()
	if err != nil {
		return cfg, store.RingCommit{}, ErrServicePersistence
	}
	if commit.Revision != 0 && commit.Digest != store.RingConfigDigest(cfg) {
		return cfg, store.RingCommit{}, ErrConfigUncommitted
	}
	return cfg, commit, nil
}

func (m *Manager) loadGrantConfig(root *store.Root) (store.RingConfiguration, error) {
	cfg, _, err := m.loadGrantConfigWithCommit(root)
	return cfg, err
}

func (m *Manager) loadCommittedGrantConfigWithCommit(root *store.Root) (store.RingConfiguration, store.RingCommit, error) {
	cfg, commit, err := m.loadGrantConfigWithCommit(root)
	if err != nil {
		return cfg, store.RingCommit{}, err
	}
	if commit.Revision == 0 || commit.Digest != store.RingConfigDigest(cfg) {
		return cfg, store.RingCommit{}, ErrConfigUncommitted
	}
	return cfg, commit, nil
}

func (m *Manager) loadCommittedGrantConfig(root *store.Root) (store.RingConfiguration, error) {
	cfg, _, err := m.loadCommittedGrantConfigWithCommit(root)
	return cfg, err
}

func (m *Manager) disarmTemplateLocked() error {
	if err := m.disk.DisarmTemplate(); err != nil {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	return m.refreshLocked()
}

func (m *Manager) reconcileArmedTemplateLocked(cfg store.RingConfiguration, commit store.RingCommit) error {
	if !m.state.Binding.TemplateArmed {
		return nil
	}
	armedRev := m.state.Binding.ArmedCommitRevision
	if commit.Revision == 0 {
		if armedRev > 0 {
			return m.disarmTemplateLocked()
		}
		return nil
	}
	if commit.Revision < armedRev {
		return m.disarmTemplateLocked()
	}
	cfgMatchesCommit := commit.Digest == store.RingConfigDigest(cfg)
	if commit.Revision > armedRev {
		// Fail-closed: if we cannot prove an unbroken reconciliation through
		// commit.Revision (current config doesn't match commit.Digest or a
		// commit jumped past an unreconciled intermediate revision), disarm.
		if !cfgMatchesCommit || (armedRev > 0 && commit.Revision > armedRev+1) {
			return m.disarmTemplateLocked()
		}
		if err := m.disk.ReconcileArmedTemplate(cfg, commit.Revision); err != nil {
			m.state.Lockdown.Active = true
			return ErrLockdown
		}
		return m.refreshLocked()
	}
	if !cfgMatchesCommit {
		return nil
	}
	if err := m.disk.ReconcileArmedTemplate(cfg, commit.Revision); err != nil {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	return m.refreshLocked()
}

// ReconcileCommittedArmedTemplate shrinks or disarms durable template arming
// whenever config_commit.json already matches cfg. Safe to invoke after an
// interrupted CommitRingConfig -> InstallCommittedConfig handoff.
func (m *Manager) ReconcileCommittedArmedTemplate(cfg store.RingConfiguration) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrStopped
	}
	commit, err := store.LoadRingCommit(m.root)
	if err != nil {
		return ErrServicePersistence
	}
	return m.reconcileArmedTemplateLocked(cfg, commit)
}

// TightenForApply withdraws approvals and publishes only a reduction of the
// current live policy. The fence remains in force for the caller's commit.
func (m *Manager) TightenForApply(ctx context.Context, plan *AppliedConfigPlan) error {
	if m == nil {
		return nil
	}
	if plan == nil || plan.owner != m {
		return ErrValidation
	}
	var watch *stopWatchdog
	revoke := plan.revoke
	revokeMatch := func(name string, a store.RingApproval) bool {
		return revoke[name] == versionOf(a)
	}
	switch {
	case plan.stop || plan.base.child != nil && plan.hash != plan.oldHash:
		watch = m.armStop()
	case len(revoke) != 0:
		watch = m.armIngressStopMatch(revokeMatch, false)
	}
	if watch != nil {
		defer func() {
			if watch != nil && !watch.admitted.Load() {
				watch.confirm()
			}
		}()
	}
	m.mu.Lock()
	afterDecision := m.afterConfigDecision
	m.mu.Unlock()
	if afterDecision != nil {
		afterDecision()
	}
	m.mu.Lock()
	err := m.checkConfigPlanLocked(plan)
	observation := m.ingressObservationLocked(plan.digest, store.RingCommit{
		Revision: plan.base.commitRevision, Digest: plan.base.commitDigest,
	})
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if len(plan.revoke) != 0 {
		prior := plan
		observed := context.WithValue(ctx, ingressObservationKey{}, observation)
		withdrawWatch := watch
		watch = nil
		if _, err := m.withdrawIngress(observed, revokeMatch, true, false, nil, withdrawWatch); err != nil {
			return err
		}
		plan, err = m.PlanAppliedConfig(ctx, prior.config, prior.reserved)
		if err != nil {
			return err
		}
		if plan.epoch != prior.epoch || plan.base.commitRevision != prior.base.commitRevision ||
			plan.base.commitDigest != prior.base.commitDigest || len(plan.revoke) != 0 {
			return ErrGeneration
		}
		if plan.base.child != nil && (plan.stop || plan.hash != plan.oldHash) {
			if plan.base.child != withdrawWatch.proof.Original || !time.Now().Before(withdrawWatch.proof.Deadline) {
				return ErrGeneration
			}
			watch = newStopWatchdog(plan.base.child, withdrawWatch.proof.Deadline, m.stopAfterFunc)
		}
	}
	if watch != nil {
		ctx = context.WithValue(ctx, stopWatchdogKey{}, watch)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, watch.proof.Deadline)
		defer cancel()
	}
	switch {
	case plan.stop:
		_, err = m.stopAttemptChecked(ctx, wire.NewID(), "config_apply", nil, "", &plan.base.generation, &plan.base)
	case plan.base.child != nil && plan.hash != plan.oldHash:
		err = m.apply(ctx, wire.NewID(), plan.base.generation, plan.policy, policyChange{
			policy: plan.lifecycle, reduction: true, gates: plan.gates, configBase: &plan.base,
		})
	default:
		m.serial.Lock()
		m.mu.Lock()
		err = m.checkConfigPlanLocked(plan)
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && plan.base.child != nil {
			m.active = plan.lifecycle
			if plan.gates != nil {
				m.publishGateProjectionLocked(plan.gates, plan.base.commitRevision)
			}
		}
		m.mu.Unlock()
		m.serial.Unlock()
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.configFence == nil || m.configEpoch != plan.epoch ||
		m.pending != nil || m.stopping != 0 || m.state.Phase == "starting" || m.state.Phase == "revoking" {
		return ErrGeneration
	}
	if err := m.checkGateConfigCommitLocked(&plan.base); err != nil {
		return err
	}
	m.configFence.tightenedDigest = plan.digest
	m.configFence.priorRevision = plan.base.commitRevision
	m.configFence.tightenedEpoch = plan.epoch
	return nil
}

// InstallCommittedConfig publishes configuration and schedule metadata after
// checking the durable Ring commit and, when supplied, the promoted W2 tx.
func (m *Manager) InstallCommittedConfig(ctx context.Context, cfg store.RingConfiguration, reserved []uint16, receipt ConfigCommitReceipt) error {
	if m == nil {
		return nil
	}
	cfg = cloneRingConfig(cfg)
	if receipt.Revision == 0 || receipt.Digest != store.RingConfigDigest(cfg) {
		return ErrGeneration
	}
	schedule, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return err
	}
	var tightenChild *child
	var tightenGen uint64
	var tightenAt time.Time
	defer func() {
		if tightenChild != nil {
			m.startDeferredKeyExpiryTighten(tightenChild, tightenGen, tightenAt)
		}
	}()
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrStopped
	}
	commit, err := store.LoadRingCommit(m.root)
	if err != nil {
		return ErrServicePersistence
	}
	if commit.Revision != receipt.Revision || commit.Digest != receipt.Digest {
		return ErrGeneration
	}
	// Monotone arming reconciliation MUST run as soon as the durable commit is
	// observed, even if settlement context expires or the manager is busy.
	if err := m.reconcileArmedTemplateLocked(cfg, commit); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if receipt.TxID != "" {
		rt, err := store.ReadRuntimeState(m.root, m.paths.ConfigDir)
		if err != nil || rt.CommittedTxID != receipt.TxID || rt.CoreHealth != "healthy" {
			return ErrGeneration
		}
	}
	f := m.configFence
	tightened := f != nil && f.tightenedEpoch == m.configEpoch && f.tightenedDigest == receipt.Digest &&
		(receipt.Revision == f.priorRevision+1 || receipt.Revision == f.priorRevision)
	if m.pending != nil || m.stopping != 0 || m.state.Phase == "starting" || m.state.Phase == "revoking" {
		return ErrGeneration
	}
	if m.child != nil && !tightened && m.configReceipt != receipt &&
		(m.active == nil || store.RingConfigDigest(m.active.config) != receipt.Digest) {
		return ErrGeneration
	}

	now, err := m.clock.check(false)
	if err != nil {
		return err
	}
	prior, err := m.disk.Limits()
	if err != nil {
		return ErrLockdown
	}
	candidate, stops, err := configTightening(m.active, m.state, cfg, schedule, prior, now, m.currentBootID())
	if err != nil {
		return err
	}
	// Durably persist tightened ceilings and any immediate expiry stops BEFORE
	// dropping an active grant or aborting the child so a crash or stop can
	// never fall back to the template.
	limits, err := m.persistLimitsLocked(prior, candidate.input.Limits, stops)
	if err != nil {
		return err
	}
	if c := m.child; c != nil {
		d := candidate.decision
		wouldOutlive := func(enabled bool, bound *wire.Deadline, current *wire.Deadline) bool {
			if current == nil {
				current = &m.state.Deadline
			}
			return enabled && (bound == nil || current.NotAfterUnixMS > bound.NotAfterUnixMS ||
				current.NotAfterUnixMS <= uint64(now.UTC.UnixMilli()))
		}
		if m.expiredLocked(now) != (wire.Capabilities{}) ||
			wouldOutlive(m.state.Effective.Outbound, d.CapabilityDeadlines.Outbound, m.state.Outbound.Deadline) ||
			wouldOutlive(m.state.Effective.Inbound, d.CapabilityDeadlines.Inbound, m.state.Inbound.Deadline) ||
			wouldOutlive(m.state.Effective.Relay, d.CapabilityDeadlines.Relay, m.state.Relay.Deadline) {
			m.mu.Unlock()
			err := m.abort(c)
			m.mu.Lock()
			if err != nil {
				return errors.Join(ErrUnconfirmed, err)
			}
		}
	}
	if err := m.reconcileArmedTemplateLocked(cfg, commit); err != nil {
		return err
	}
	if m.configReceipt == receipt && limits.Equal(prior) {
		if tightened {
			tightenChild, tightenGen, tightenAt = m.completeConfigFenceLocked()
		}
		return nil
	}
	m.configReceipt, m.committedConfig = receipt, &cfg
	if m.active != nil {
		prev := m.active.decision
		candidate.input.Limits = limits
		candidate.input.State = m.state.RingAuthorizationState
		candidate.input.SliceEnd = prev.SliceEnd
		captureTemplateCeilings(prev, &candidate.input)
		evalIn := candidate.input
		if !m.state.Effective.Outbound {
			evalIn.State.PerCapabilityStops.Outbound = store.RingStop{Active: true}
		}
		if !m.state.Effective.Inbound {
			evalIn.State.PerCapabilityStops.Inbound = store.RingStop{Active: true}
		}
		if !m.state.Effective.Relay {
			evalIn.State.PerCapabilityStops.Relay = store.RingStop{Active: true}
		}
		candidate.decision = ResolveEffectivePolicy(evalIn)
		captureTemplateCeilings(candidate.decision, &candidate.input)
		livePolicy := m.state.Policy
		syncPublishedWireRotation(&candidate.decision, prev, livePolicy)
		candidate.update(&livePolicy)
		// Preserve live wire authority (including CapabilityDeadlines pointers)
		// while refreshing schedule metadata and tightened hard_end/Authorization.
		candidate.decision.Effective = prev.Effective
		candidate.decision.ShouldRunPlugin = prev.ShouldRunPlugin
		candidate.decision.Deadline = prev.Deadline
		candidate.decision.CapabilityDeadlines = prev.CapabilityDeadlines
		if candidate.decision.Authorization.TicketRotation {
			if !prev.SliceEnd.IsZero() {
				candidate.decision.SliceEnd = prev.SliceEnd
			}
			if !prev.RotateAt.IsZero() && (candidate.decision.RotateAt.IsZero() || candidate.decision.RotateAt.After(prev.RotateAt)) {
				candidate.decision.RotateAt = prev.RotateAt
			}
			if !prev.Authorization.RotateAt.IsZero() && (candidate.decision.Authorization.RotateAt.IsZero() || candidate.decision.Authorization.RotateAt.After(prev.Authorization.RotateAt)) {
				candidate.decision.Authorization.RotateAt = prev.Authorization.RotateAt
			}
			if candidate.decision.Authorization.RotateAt.IsZero() {
				candidate.decision.Authorization.RotateAt = candidate.decision.RotateAt
			}
		} else {
			candidate.decision.SliceEnd = time.Time{}
			candidate.decision.RotateAt = time.Time{}
			candidate.decision.Authorization.RotateAt = time.Time{}
		}
		m.active = &candidate
		m.state.Authorization = candidate.decision.Authorization.clone()
	}
	m.scheduleLocked(schedule, now.UTC)
	ports := m.gatePortsLocked(cfg)
	ports.Reserved = append(ports.Reserved, reserved...)
	m.configEpoch++
	if tightened {
		tightenChild, tightenGen, tightenAt = m.completeConfigFenceLocked()
	}
	projection := m.publishGateProjectionLocked(&gateProjectionChange{ports: ports}, receipt.Revision)
	if g := projection.Registry; g != nil {
		// Gate publication can itself be waiting for the caller's config
		// lock. The atomic projection is visible immediately to readers.
		go g.installCommitted(projection)
	}
	return nil
}

func (m *Manager) completeConfigFenceLocked() (*child, uint64, time.Time) {
	if m.configFence != nil && m.configFence.holders == 1 {
		m.configFence = nil
		m.configEpoch++
		return m.takeDeferredKeyExpiryTightenLocked()
	}
	return nil, 0, time.Time{}
}

// ReconcileAppliedConfig is the compatibility entry point. It can install
// the supplied configuration only if its durable receipt already exists.
func (m *Manager) ReconcileAppliedConfig(ctx context.Context, cfg store.RingConfiguration, reserved []uint16) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	busy := m.pending != nil || m.state.Phase == "starting" || m.state.Phase == "revoking"
	m.mu.Unlock()
	if busy {
		return ErrGeneration
	}
	release := m.BeginConfigApply()
	defer release()
	plan, err := m.PlanAppliedConfig(ctx, cfg, reserved)
	if err != nil {
		return err
	}
	if err := m.TightenForApply(ctx, plan); err != nil {
		return err
	}
	if plan.base.commitRevision != 0 && plan.base.commitDigest == plan.digest {
		return m.InstallCommittedConfig(ctx, cfg, reserved, ConfigCommitReceipt{
			Revision: plan.base.commitRevision, Digest: plan.digest,
		})
	}
	return nil
}

func presetStillMatches(l RingInboundLease, cfg store.RingInboundConfig) bool {
	if l.Kind != "service" && conflictsDeclaration(cfg, l.GateName, l.ListenPort, l.Target) {
		return false
	}
	if l.PresetRef == "" {
		_, declared := cfg.Presets[l.GateName]
		return !declared || l.Kind == "service"
	}
	p, ok := cfg.Presets[l.PresetRef]
	return ok && p.Target == l.Target && p.Port == l.ListenPort &&
		sourceFilterEqual(l.SourceFilters[1], wire.SourceFilter{State: p.State(), Peers: p.AllowPeers, Tags: p.AllowTags})
}

func (g *GateRegistry) reconcileGatesLocked(cfg store.RingInboundConfig, global wire.SourceFilter, bounds GateBounds, ports PortReservationInput, now ClockSample) map[string]gateEntry {
	return reconcileGateEntries(g.live, cfg, global, global, bounds, ports, now)
}

func reconcileGateEntries(entries map[string]gateEntry, cfg store.RingInboundConfig, tightenedGlobal, newGlobal wire.SourceFilter, bounds GateBounds, ports PortReservationInput, now ClockSample) map[string]gateEntry {
	next := make(map[string]gateEntry, len(entries))
	denied := ComputeDeniedTargets(ports)
	for id, e := range entries {
		_, err := ValidateGateTarget(e.Target, denied)
		if err != nil || containsUint16(denied, e.ListenPort) || e.end.remainingAt(now) < time.Millisecond ||
			!sourceFilterEqual(e.SourceFilters[0], tightenedGlobal) || !sourceFilterEqual(e.SourceFilters[0], newGlobal) ||
			!presetStillMatches(e.RingInboundLease, cfg) {
			continue
		}
		shorter := e
		if err := shorter.bound(e.end.tracker, now, cfg.MaxTTL, bounds); err != nil {
			continue
		}
		if shorter.ExpiresAt.Before(e.ExpiresAt) {
			shorter.LeaseRevision++
			if shorter.Kind == "service" {
				shorter.GrantSeq++
			}
			shorter.end.mono = min(shorter.end.mono, e.end.mono)
			shorter.end.boot = min(shorter.end.boot, e.end.boot)
			e = shorter
		}
		next[id] = e
	}
	return next
}

func cloneInboundConfig(c store.RingInboundConfig) store.RingInboundConfig {
	out := c
	out.RingSources = cloneSources(c.RingSources)
	if c.Presets != nil {
		p := make(map[string]store.RingPreset, len(c.Presets))
		for k, v := range c.Presets {
			p[k] = v
		}
		out.Presets = p
	}
	for name, p := range c.Presets {
		p.RingSources = cloneSources(p.RingSources)
		out.Presets[name] = p
	}
	if c.Services != nil {
		s := make(map[string]store.RingService, len(c.Services))
		for k, v := range c.Services {
			s[k] = v
		}
		out.Services = s
	}
	for name, service := range c.Services {
		service.RingSources = cloneSources(service.RingSources)
		out.Services[name] = service
	}
	return out
}

// ConfigInventory includes daemon, bridge and dynamic plugin ports. Active
// entries need name-aware validation, so they are returned separately.
func (m *Manager) ConfigInventory() ([]uint16, []wire.Lease, error) {
	var in PortReservationInput
	if m.portReservations != nil {
		in = m.portReservations()
		in.Reserved = cloneUint16s(in.Reserved)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// The startup baseline may be logging in before the core is restored.
	// It has no active ingress inventory yet. An in-flight replacement of
	// existing listeners, on the other hand, has no stable snapshot.
	if m.closed || len(m.state.Inbound.ActiveLeases) != 0 && (m.pending != nil || m.stopping != 0 || m.state.Phase == "revoking") {
		return nil, nil, ErrGeneration
	}
	if m.child != nil && m.child.node.UDPPort != 0 {
		in.Reserved = append(in.Reserved, m.child.node.UDPPort)
	}
	if p := m.state.Relay.UDPPort; p != nil {
		in.Reserved = append(in.Reserved, *p)
	}
	return ComputeDeniedTargets(in), m.state.clone().Inbound.ActiveLeases, nil
}

// ConfigGateImpact previews an edit against the last committed Gate set.
func (m *Manager) ConfigGateImpact(cfg store.RingConfiguration, reserved ...uint16) (revoke, shorten []string, err error) {
	m.mu.Lock()
	g, disk := m.gates, m.disk
	running := m.child != nil || m.active != nil
	m.mu.Unlock()
	if !running && (g == nil || g.owner == nil) {
		if disk != nil {
			if _, err := disk.PeekLimits(); err != nil {
				return nil, nil, ErrLockdown
			}
		}
		if g == nil {
			return nil, nil, nil
		}
	}
	if running || g.owner != nil {
		plan, err := m.planAppliedConfig(context.Background(), cfg, reserved, true)
		if err != nil {
			return nil, nil, err
		}
		if plan.projection == nil {
			return nil, nil, nil
		}
		next := make(map[string]wire.Lease)
		for _, lease := range plan.policy.Inbound.ActiveLeases {
			next[lease.LeaseID] = lease
		}
		for _, prior := range plan.projection.Leases {
			if prior.Kind == "service" {
				continue
			}
			lease, ok := next[prior.LeaseID]
			if !ok {
				revoke = append(revoke, prior.GateName)
			} else if lease.NotAfterUnixMS < prior.NotAfterUnixMS {
				shorten = append(shorten, prior.GateName)
			}
		}
		sort.Strings(revoke)
		sort.Strings(shorten)
		return compactStrings(revoke), compactStrings(shorten), nil
	}
	global := wire.SourceFilter{State: cfg.Inbound.State(), Peers: cfg.Inbound.AllowPeers, Tags: cfg.Inbound.AllowTags}
	ports := m.portReservationInput(cfg)
	ports.GateListenPorts = nil
	ports.Reserved = append(ports.Reserved, reserved...)
	denied := ComputeDeniedTargets(ports)
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, entry := range g.live {
		if entry.Kind == "service" {
			continue
		}
		_, err := ValidateGateTarget(entry.Target, denied)
		if err != nil || containsUint16(denied, entry.ListenPort) ||
			!sourceFilterEqual(entry.SourceFilters[0], global) || !presetStillMatches(entry.RingInboundLease, cfg.Inbound) {
			revoke = append(revoke, entry.GateName)
		} else if entry.OpenedAt.Add(cfg.Inbound.MaxTTL).Before(entry.ExpiresAt) {
			shorten = append(shorten, entry.GateName)
		}
	}
	sort.Strings(revoke)
	sort.Strings(shorten)
	return compactStrings(revoke), compactStrings(shorten), nil
}
