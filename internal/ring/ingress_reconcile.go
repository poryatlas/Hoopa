package ring

import (
	"context"
	"reflect"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func continuesIngress(old, l wire.Lease) bool {
	if old.LeaseID != l.LeaseID || old.Kind != l.Kind || old.Protocol != l.Protocol || old.ServiceID != l.ServiceID || old.ServiceRevision != l.ServiceRevision || old.FQDN != l.FQDN || old.TargetProof != l.TargetProof || old.GateName != l.GateName || old.Target != l.Target || old.ListenPort != l.ListenPort || !sourceFiltersEqual(old.SourceFilters, l.SourceFilters) {
		return false
	}
	if l.LeaseRevision == old.LeaseRevision {
		return l.NotAfterUnixMS <= old.NotAfterUnixMS
	}
	return l.LeaseRevision > old.LeaseRevision && (l.Kind == "gate" || l.GrantSeq == old.GrantSeq+1)
}

func (m *Manager) serviceApprovalValidLocked(l wire.Lease) bool {
	a := m.ingress.disk.Approvals[l.GateName]
	return !a.Paused && a.ID != "" && a.ID == l.ServiceID && a.Revision == l.ServiceRevision &&
		a.TargetProof == l.TargetProof && a.IdentityDigest == serviceIdentityDigest(m.state.Binding) && a.FQDN == l.FQDN
}

// A withdrawn approval cannot be smuggled back in a concurrent Gate snapshot.
func (m *Manager) validateIngressLocked(leases []wire.Lease, reduction bool) error {
	i := &m.ingress
	if i.revoking && !reduction {
		return ErrStopped
	}
	for _, l := range leases {
		if !protectedListener(l) {
			continue
		}
		if !i.core.permitsIngress() || !reduction && (i.fault || i.revoking || i.disk.Pending != "") {
			return ErrStopped
		}
		if l.Kind == "service" && !m.serviceApprovalValidLocked(l) {
			return ErrApprovalRequired
		}
		continued := false
		for _, old := range m.state.Inbound.ActiveLeases {
			if continuesIngress(old, l) {
				continued = true
				break
			}
		}
		if continued {
			continue
		}
		w := i.operations[i.active[l.GateName]]
		if reduction || w == nil || w.revoked || w.result.LeaseID != l.LeaseID || w.plan.instance != m.state.InstanceID || w.plan.TargetProof != l.TargetProof || w.plan.FQDN != l.FQDN || w.plan.Protocol != l.Protocol || w.plan.Target != l.Target || w.plan.Port != l.ListenPort || !sourceFiltersEqual(w.plan.Sources, l.SourceFilters) {
			return ErrApprovalRequired
		}
	}
	return nil
}

func (m *Manager) recheckIngressLocked(leases []wire.Lease, reduction bool, version uint64) error {
	if m.ingress.core.Version != version && hasProtectedListener(leases) {
		return ErrGeneration
	}
	return m.validateIngressLocked(leases, reduction)
}

func (m *Manager) validateIngressConfig(root *store.Root, p wire.Policy) error {
	if !hasProtectedListener(p.Inbound.ActiveLeases) {
		return nil
	}
	cfg, ok, err := store.LoadRingConfig(root)
	if err != nil || !ok {
		return ErrPlanExpired
	}
	commit, err := m.loadRingCommit()
	if err != nil || commit.Revision == 0 || commit.Digest != store.RingConfigDigest(cfg) {
		return ErrPlanExpired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ingress.revoking {
		return ErrStopped
	}
	s, err := store.LoadRingServices(m.root)
	if err != nil || !reflect.DeepEqual(s, m.ingress.disk) {
		m.ingress.fault = true
		return ErrServicePersistence
	}
	for _, l := range p.Inbound.ActiveLeases {
		if l.Kind == "service" && !store.RingServiceApprovalMatches(s.Approvals[l.GateName], cfg, l.GateName) {
			return ErrPlanExpired
		}
		if w := m.ingress.operations[m.ingress.active[l.GateName]]; w != nil && w.result.LeaseID == l.LeaseID && (w.plan.configDigest != commit.Digest || w.plan.CommittedRevision != commit.Revision) {
			return ErrPlanExpired
		}
	}
	return nil
}

// Runs only for an already authorized child. Pending operations and missing
// targets do not count as active leases for the schedule's idle trigger.
func (m *Manager) watchIngress(ctx context.Context, c *child) {
	defer m.ingress.workers.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case <-tick.C:
		}
		m.mu.Lock()
		i := &m.ingress
		needed := !m.closed && m.child == c && m.state.Phase == "ready" && m.state.Effective.Inbound && !m.identityUncertain && m.state.IdentityAndDirectory.IdentityMatch && (len(i.disk.Approvals) > 0 || len(i.active) > 0 || hasProtectedListener(m.state.Inbound.ActiveLeases))
		m.mu.Unlock()
		if needed {
			m.syncIngress(ctx, c)
		}
	}
}

func protectedListener(l wire.Lease) bool { return l.Kind == "service" || l.Protocol == "https" }

func hasProtectedListener(leases []wire.Lease) bool {
	for _, l := range leases {
		if protectedListener(l) {
			return true
		}
	}
	return false
}

// The plugin may independently retire a listener after target exit or
// certificate expiry. A failed or partial page is not negative evidence.
// Associate the observation with an exact run and revision, never a name.
func missingListeners(ctx context.Context, c *child, generation uint64, leases []wire.Lease) (map[string]uint64, error) {
	if !hasProtectedListener(leases) {
		return nil, nil
	}
	rpc, ok := c.PluginTransport.(inboundListTransport)
	if !ok {
		return nil, ErrUnconfirmed
	}
	qctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rawPage, err := boundedAny(qctx, func() (any, error) {
		return rpc.InboundList(qctx, generation, wire.Page{Limit: 256})
	})
	page, _ := rawPage.(wire.InboundListResponse)
	if err != nil || page.NextCursor != nil || len(page.Items) > 256 {
		return nil, ErrUnconfirmed
	}
	byID := make(map[string]wire.Gate, len(page.Items))
	duplicate := make(map[string]bool)
	for _, item := range page.Items {
		_, duplicateID := byID[item.LeaseID]
		duplicate[item.LeaseID] = duplicateID
		byID[item.LeaseID] = item
	}
	missing := make(map[string]uint64)
	for _, l := range leases {
		item, found := byID[l.LeaseID]
		if protectedListener(l) && (!found || duplicate[l.LeaseID] || item.State != "open" ||
			item.LeaseRevision != l.LeaseRevision || item.ListenPort != l.ListenPort ||
			item.GateName != l.GateName || item.Target != l.Target || item.ExpiresAtUnixMS != l.NotAfterUnixMS) {
			missing[l.LeaseID] = l.LeaseRevision
		}
	}
	return missing, nil
}

// An observation carries the declaration version and the exact manager
// projection from which its approval and lease identities were read.
type ingressObservation struct {
	child            *child
	instance         string
	generation       uint64
	sequence         uint64
	digest           string
	commit           uint64
	commitDigest     string
	commitUnreadable bool
	coreVersion      uint64
	configEpoch      uint64
	phase            string
}

type ingressObservationKey struct{}

func (m *Manager) ingressObservationLocked(digest string, commit store.RingCommit) ingressObservation {
	return ingressObservation{
		child: m.child, instance: m.state.InstanceID, generation: m.state.AuthGeneration,
		sequence: m.gateSequence(), digest: digest, commit: commit.Revision, commitDigest: commit.Digest,
		coreVersion: m.ingress.core.Version, configEpoch: m.configEpoch, phase: m.state.Phase,
	}
}

func (m *Manager) observationCurrentLocked(o ingressObservation) bool {
	return !m.closed && m.child == o.child && (m.child == nil || !m.child.exited()) &&
		m.state.InstanceID == o.instance && m.state.AuthGeneration == o.generation &&
		m.gateSequence() == o.sequence && m.state.Phase == o.phase &&
		m.ingress.core.Version == o.coreVersion && m.configEpoch == o.configEpoch
}

func (m *Manager) checkIngressObservationLocked(ctx context.Context) error {
	if o, ok := ctx.Value(ingressObservationKey{}).(ingressObservation); ok {
		if !m.observationCurrentLocked(o) {
			return ErrGeneration
		}
		loadCommit := m.ingress.loadCommit
		if loadCommit == nil {
			loadCommit = store.LoadRingCommit
		}
		commit, err := loadCommit(m.root)
		if !o.matchesCommit(commit, err) {
			return ErrGeneration
		}
	}
	return nil
}

func (o ingressObservation) matchesCommit(commit store.RingCommit, err error) bool {
	return commit.Revision == o.commit && commit.Digest == o.commitDigest && (err != nil) == o.commitUnreadable
}

// Called after asynchronous I/O. The lock stays held until the observed
// mutation has been admitted so a publication cannot race this recheck.
func (m *Manager) lockIngressObservation(ctx context.Context, o ingressObservation) (*store.ConfigLock, error) {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return nil, err
	}
	cfg, _, cfgErr := store.LoadRingConfig(lock.Root())
	commit, commitErr := m.loadRingCommit()
	digest := ""
	if cfgErr == nil {
		digest = store.RingConfigDigest(cfg)
	}
	if digest != o.digest || !o.matchesCommit(commit, commitErr) {
		lock.Close()
		return nil, ErrGeneration
	}
	m.mu.Lock()
	current := m.observationCurrentLocked(o)
	m.mu.Unlock()
	if !current {
		lock.Close()
		return nil, ErrGeneration
	}
	return lock, nil
}

func (m *Manager) syncIngress(ctx context.Context, c *child) {
	m.syncIngressPass(ctx, c, false)
}

func (m *Manager) syncIngressPass(ctx context.Context, c *child, retried bool) {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return
	}
	cfg, present, err := store.LoadRingConfig(lock.Root())
	commit, cerr := m.loadRingCommit()
	digest := ""
	if err == nil {
		digest = store.RingConfigDigest(cfg)
	}
	m.mu.Lock()
	i := &m.ingress
	if i.revoking || m.child != c || m.closed || m.state.Phase != "ready" ||
		!m.state.Effective.Inbound || m.identityUncertain || !m.state.IdentityAndDirectory.IdentityMatch || i.disk.Pending != "" {
		m.mu.Unlock()
		lock.Close()
		return
	}
	s, serr := store.LoadRingServices(m.root)
	if serr != nil || !reflect.DeepEqual(s, i.disk) {
		i.fault = true
	}
	o := m.ingressObservationLocked(digest, commit)
	o.commitUnreadable = cerr != nil
	approvals := cloneApprovals(i.disk.Approvals)
	blocked := i.fault || !i.core.permitsIngress()
	fenced := m.configFence != nil
	current, g := m.state.clone(), m.gates
	afterConfig := m.afterIngressObservation
	m.mu.Unlock()
	lock.Close()
	if g == nil {
		return
	}
	ctx = context.WithValue(ctx, ingressObservationKey{}, o)
	revokeApprovals := func(match func(string, store.RingApproval) bool) error {
		fresh, err := m.lockIngressObservation(ctx, o)
		if err != nil {
			return err
		}
		defer fresh.Close()
		return m.stopServices(ctx, func(name string, a store.RingApproval) bool {
			return versionOf(a) == versionOf(approvals[name]) && match(name, a)
		}, true, false)
	}
	if !retried && afterConfig != nil {
		afterConfig()
	}
	if err != nil || !present || blocked || cerr != nil || commit.Revision == 0 || digest != commit.Digest {
		if err == nil && !blocked && present && cerr == nil && commit.Revision != 0 {
			baseUnchanged := store.NewRingCommit(cfg, "", "").BaseDigest == commit.BaseDigest
			if hasEditedApprovals(cfg, approvals) {
				revokeErr := revokeApprovals(func(name string, a store.RingApproval) bool {
					return !store.RingServiceApprovalMatches(a, cfg, name)
				})
				if !retried && revokeErr == nil {
					m.mu.Lock()
					hasActive := len(m.ingress.active) > 0
					m.mu.Unlock()
					if !baseUnchanged || hasActive {
						m.syncIngressPass(ctx, c, true)
					}
				}
				return
			}
			// A declaration-only edit leaves unrelated grants in place,
			// but still cancels stale or conflicting in-flight preparations.
			if baseUnchanged {
				m.cancelStaleIngressWorks(ctx, cfg, current, o)
				return
			}
		}
		m.withdrawUnverified(ctx, g, current, o)
		return
	}
	if m.cancelStaleIngressWorks(ctx, cfg, current, o) {
		return
	}
	if missing, _ := missingListeners(ctx, c, current.AuthGeneration, current.Inbound.ActiveLeases); len(missing) != 0 {
		if fresh, err := m.lockIngressObservation(ctx, o); err == nil {
			_ = g.withdraw(ctx, nil, missing)
			fresh.Close()
		}
		return
	}
	for name, app := range approvals {
		if app.ID == "" {
			continue
		}
		if !store.RingServiceApprovalMatches(app, cfg, name) || app.IdentityDigest != serviceIdentityDigest(current.Binding) {
			revokeApprovals(func(k string, _ store.RingApproval) bool { return k == name })
			return
		}
		if app.Paused || fenced {
			continue
		}
		m.mu.Lock()
		now := m.clock.ingressUTC()
		waiting := now.IsZero() || !m.observationCurrentLocked(o) || m.configFence != nil ||
			versionOf(app) != versionOf(i.disk.Approvals[name]) || i.active[name] != "" || now.Before(i.retry[name])
		m.mu.Unlock()
		if waiting {
			continue
		}
		live := false
		for _, l := range current.Inbound.ActiveLeases {
			if l.ServiceID == app.ID && l.ServiceRevision == app.Revision {
				live = true
				break
			}
		}
		if live || app.Resume != "when-authorized" {
			continue
		}
		p, err := m.ServicePlan(ctx, name)
		if err == nil && p.Reason == "" && p.matches(app) && p.ExpectedServiceRevision == app.Revision &&
			p.configDigest == o.digest && p.CommittedRevision == o.commit {
			_, _ = m.startIngress(ctx, p, nil, "auto")
			return
		}
		fresh, err := m.lockIngressObservation(ctx, o)
		if err != nil {
			return
		}
		m.mu.Lock()
		if m.observationCurrentLocked(o) && m.configFence == nil && i.active[name] == "" {
			reason := p.Reason
			if reason == "" {
				reason = "target_reconfirm_required"
			}
			i.setFeedbackLocked(name, app, reason, m.clock.ingressUTC().Add(ingressRetryDelay))
		}
		m.mu.Unlock()
		fresh.Close()
	}
}

func hasEditedApprovals(cfg store.RingConfiguration, approvals map[string]store.RingApproval) bool {
	for name, a := range approvals {
		if a.ID != "" && !store.RingServiceApprovalMatches(a, cfg, name) {
			return true
		}
	}
	return false
}

func (m *Manager) withdrawUnverified(ctx context.Context, g *GateRegistry, current RingAuthorizationState, o ingressObservation) {
	remove := map[string]uint64{}
	for _, l := range current.Inbound.ActiveLeases {
		if protectedListener(l) {
			remove[l.LeaseID] = l.LeaseRevision
		}
	}
	m.mu.Lock()
	hasActive := len(m.ingress.active) > 0
	m.mu.Unlock()
	if len(remove) == 0 && !hasActive {
		return
	}
	fresh, err := m.lockIngressObservation(ctx, o)
	if err != nil {
		return
	}
	end := time.Now().Add(HardExitWatchdog)
	m.mu.Lock()
	if !m.observationCurrentLocked(o) {
		m.mu.Unlock()
		fresh.Close()
		return
	}
	var works []*ingressWork
	for _, id := range m.ingress.active {
		if w := m.ingress.operations[id]; w != nil {
			works = append(works, w)
		}
	}
	var watch *stopWatchdog
	if len(works) > 0 {
		watch = newStopWatchdog(o.child, end, m.stopAfterFunc)
		for _, w := range works {
			w.freezeLocked()
			w.cancelPrepareLocked(end)
		}
	}
	m.mu.Unlock()
	if len(remove) > 0 {
		_ = g.withdraw(ctx, nil, remove)
	}
	fresh.Close()
	m.finishCancelledWorks(ctx, o.child, works, watch, end)
}

func (m *Manager) cancelStaleIngressWorks(ctx context.Context, cfg store.RingConfiguration, current RingAuthorizationState, o ingressObservation) bool {
	identity := serviceIdentityDigest(current.Binding)
	stale := func(w *ingressWork) bool {
		if w == nil {
			return false
		}
		if w.plan.CommittedRevision != o.commit || w.plan.configDigest != o.digest || w.plan.IdentityDigest != identity {
			return true
		}
		if w.gate != nil {
			preset := cfg.Inbound.Presets[w.plan.Name]
			sources, err := gateFilters(cfg.Inbound.RingSources, preset.RingSources, w.gate.Invocation)
			return err != nil || !sourceFiltersEqual(sources, w.plan.Sources) || conflictsDeclaration(cfg.Inbound, w.plan.Name, w.plan.Port, w.plan.Target)
		}
		return false
	}
	m.mu.Lock()
	hasStale := false
	for _, id := range m.ingress.active {
		if stale(m.ingress.operations[id]) {
			hasStale = true
			break
		}
	}
	m.mu.Unlock()
	if !hasStale {
		return false
	}
	fresh, err := m.lockIngressObservation(ctx, o)
	if err != nil {
		return false
	}
	end := time.Now().Add(HardExitWatchdog)
	m.mu.Lock()
	if !m.observationCurrentLocked(o) {
		m.mu.Unlock()
		fresh.Close()
		return false
	}
	var works []*ingressWork
	for _, id := range m.ingress.active {
		if w := m.ingress.operations[id]; stale(w) {
			works = append(works, w)
		}
	}
	var watch *stopWatchdog
	if len(works) > 0 {
		watch = newStopWatchdog(o.child, end, m.stopAfterFunc)
		for _, w := range works {
			w.freezeLocked()
			w.cancelPrepareLocked(end)
		}
	}
	m.mu.Unlock()
	fresh.Close()
	if len(works) == 0 {
		return false
	}
	m.finishCancelledWorks(ctx, o.child, works, watch, end)
	return true
}

func (m *Manager) finishCancelledWorks(ctx context.Context, original *child, works []*ingressWork, watch *stopWatchdog, end time.Time) {
	if len(works) == 0 {
		return
	}
	cancelCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
	defer cancel()
	revoked := true
	for _, w := range works {
		if !w.prepareRevoked(cancelCtx) {
			revoked = false
		}
	}
	if revoked || original == nil || original.reaped() {
		watch.confirm()
		return
	}
	m.serial.Lock()
	m.mu.Lock()
	sameChild := m.child == original && !m.closed
	m.mu.Unlock()
	if original.reaped() {
		watch.confirm()
	} else if sameChild {
		if err := m.abortUntil(original, end); err == nil {
			watch.confirm()
		}
	}
	m.serial.Unlock()
}

func serviceGrantRotateAt(end uint64, inbound *wire.Deadline, maxTTL time.Duration) time.Time {
	if end == 0 || inbound == nil || end >= inbound.NotAfterUnixMS {
		return time.Time{}
	}
	return time.UnixMilli(int64(end)).UTC().Add(-grantLead(maxTTL))
}

func nextServiceRotateAt(end uint64, inbound *wire.Deadline, maxTTL time.Duration, active *lifecyclePolicy) time.Time {
	at := serviceGrantRotateAt(end, inbound, maxTTL)
	if active == nil {
		return at
	}
	if at.IsZero() {
		return active.decision.RotateAt
	}
	return earlierEnd(at, active.decision.RotateAt)
}

func serviceDue(s RingAuthorizationState, plan *lifecyclePolicy, now time.Time) bool {
	if !s.Effective.Inbound || plan == nil || s.Inbound.Deadline == nil {
		return false
	}
	for _, l := range s.Inbound.ActiveLeases {
		if l.Kind != "service" {
			continue
		}
		at := serviceGrantRotateAt(l.NotAfterUnixMS, s.Inbound.Deadline, plan.config.Inbound.MaxTTL)
		if !at.IsZero() && !at.After(now) {
			return true
		}
	}
	return false
}

// Roll the root and independently shorter service grants in one transaction.
// Registry -> serial -> mu is the same order used by temporary Gate changes.
// The old timers remain armed until the replacement has been acknowledged.
func (m *Manager) rollIngress(ctx context.Context, gen uint64, plan lifecyclePolicy, p wire.Policy, root bool) error {
	return m.rollIngressWith(ctx, gen, plan, p, root, false)
}

func (m *Manager) rollIngressWith(ctx context.Context, gen uint64, plan lifecyclePolicy, p wire.Policy, root, reduction bool) error {
	m.mu.Lock()
	g, base := m.gates, m.gateProjection.Load()
	if m.active != nil && !reflect.DeepEqual(m.active.config, plan.config) {
		m.mu.Unlock()
		return ErrGeneration
	}
	m.mu.Unlock()
	if g == nil || !p.Inbound.Enabled || p.Inbound.Deadline == nil {
		return m.apply(ctx, wire.NewID(), gen, p, policyChange{policy: &plan, reduction: reduction, gateBase: base})
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.catchUpLocked()
	if g.opts.Generation != gen || base == nil || base.Sequence != g.seq {
		return ErrGeneration
	}
	now, err := g.clock.check(false)
	if err != nil {
		return err
	}
	b := g.opts.Bounds
	b.InboundDeadline = time.UnixMilli(int64(p.Inbound.Deadline.NotAfterUnixMS)).UTC()
	if !plan.input.IdentityExpiry.IsZero() {
		b.IdentityExpiry = minConfigEnd(b.IdentityExpiry, plan.input.IdentityExpiry)
	}
	if plan.input.Session != nil && !plan.decision.SessionHardEnd.IsZero() {
		b.SessionDeadline = minConfigEnd(b.SessionDeadline, plan.decision.SessionHardEnd)
	} else if plan.input.Session == nil && plan.decision.CurrentWindow == nil {
		b.SessionDeadline = b.InboundDeadline
	}
	limit := min(ContinuousSlice, plan.config.Inbound.MaxTTL)
	next := cloneGateEntries(g.live)
	changed := false
	for id, e := range next {
		if e.Kind != "service" {
			// Temporary Gates are NEVER extended during session slice rotation.
			// Drop expired Gates and clamp monotonically if InboundDeadline tightened.
			if e.end.remainingAt(now) < time.Millisecond {
				delete(next, id)
				changed = true
				continue
			}
			if e.NotAfterUnixMS > p.Inbound.Deadline.NotAfterUnixMS {
				shorter := e
				if err := shorter.bound(e.end.tracker, now, limit, b); err != nil {
					delete(next, id)
					changed = true
					continue
				}
				if shorter.ExpiresAt.Before(e.ExpiresAt) {
					shorter.LeaseRevision++
					shorter.end.mono = min(shorter.end.mono, e.end.mono)
					shorter.end.boot = min(shorter.end.boot, e.end.boot)
					next[id] = shorter
					changed = true
				}
			}
			continue
		}
		if reduction {
			if e.end.remainingAt(now) < time.Millisecond {
				delete(next, id)
				changed = true
				continue
			}
			if e.NotAfterUnixMS > p.Inbound.Deadline.NotAfterUnixMS {
				shorter := e
				if err := shorter.bound(e.end.tracker, now, limit, b); err != nil {
					delete(next, id)
					changed = true
					continue
				}
				if shorter.ExpiresAt.Before(e.ExpiresAt) {
					shorter.LeaseRevision++
					shorter.GrantSeq++
					shorter.end.mono = min(shorter.end.mono, e.end.mono)
					shorter.end.boot = min(shorter.end.boot, e.end.boot)
					next[id] = shorter
					changed = true
				}
			}
			continue
		}
		if !root && e.end.remainingAt(now) > grantLead(limit) {
			continue
		}
		if e.end.remainingAt(now) <= 0 {
			return ErrLeaseExpired
		}
		prev := e.ExpiresAt
		e.OpenedAt = now.UTC
		e.RequestedExpiresAt = now.UTC.Add(limit)
		if err = e.bound(g.clock, now, limit, b); err != nil {
			return err
		}
		if !e.ExpiresAt.After(prev) {
			continue
		}
		e.LeaseRevision++
		e.GrantSeq++
		next[id] = e
		changed = true
	}
	if !root && !changed {
		return nil
	}
	p.Inbound.DeniedTargets, p.Inbound.ActiveLeases, err = gateSnapshot(next, g.reserved, now)
	if err != nil {
		return err
	}
	if err = m.apply(ctx, wire.NewID(), gen, p, policyChange{
		policy: &plan, reduction: reduction, fromGate: true, gateBase: base,
		gates: &gateProjectionChange{bounds: b, ports: g.opts.Ports, seeds: gateSeeds(next)},
	}); err != nil {
		return err
	}
	g.catchUpLocked()
	return nil
}
