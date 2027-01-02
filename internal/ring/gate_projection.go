package ring

import (
	"sort"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const defaultLeaseHistoryLimit = 65536

// The manager publishes a complete snapshot under mu. A registry can consume
// it under its own lock without taking either manager lock.
type gateProjection struct {
	Registry       *GateRegistry
	Child          *child
	Confirmed      bool
	InstanceID     string
	AuthGeneration uint64
	Sequence       uint64
	PolicyHash     string
	ConfigRevision uint64
	ConfigDigest   string
	Config         store.RingInboundConfig
	Bounds         GateBounds
	Ports          PortReservationInput
	Reserved       []uint16
	Leases         []wire.Lease
	Metadata       map[string]gateSeed
}

type gateSeed struct {
	OpenedAt, RequestedExpiresAt time.Time
	PresetRef, ShortenedBy       string
	EffectiveDeadline            EffectiveDeadline
}

func gateSeeds(entries map[string]gateEntry) map[string]gateSeed {
	seeds := make(map[string]gateSeed, len(entries))
	for id, e := range entries {
		seeds[id] = gateSeed{e.OpenedAt, e.RequestedExpiresAt, e.PresetRef, e.ShortenedBy, e.end}
	}
	return seeds
}

type gateProjectionChange struct {
	bounds         GateBounds
	ports          PortReservationInput
	seeds          map[string]gateSeed
	maxTTL         time.Duration
	inboundRevoked bool
}

func (in PortReservationInput) clone() PortReservationInput {
	in.RouteListenerPorts = cloneUint16s(in.RouteListenerPorts)
	in.GateListenPorts = cloneUint16s(in.GateListenPorts)
	in.Reserved = cloneUint16s(in.Reserved)
	return in
}

func copyGateLeases(leases []wire.Lease) []wire.Lease {
	out := cloneLeases(leases)
	for i := range out {
		for j, f := range out[i].SourceFilters {
			out[i].SourceFilters[j].Peers = cloneStrings(f.Peers)
			out[i].SourceFilters[j].Tags = cloneStrings(f.Tags)
		}
	}
	return out
}

func leaseHistoryLimit(limit int) int {
	if limit > 0 {
		return limit
	}
	return defaultLeaseHistoryLimit
}

// The instance history includes active IDs, retired IDs, and IDs reserved
// before Prepare. A revision of an active lease keeps its existing slot.
func (m *Manager) checkLeaseHistoryLocked(leases []wire.Lease) error {
	count := len(m.retiredLeases)
	for _, l := range leases {
		switch retired, known := m.retiredLeases[l.LeaseID]; {
		case retired:
			return ErrLeaseConflict
		case !known:
			count++
			if count > leaseHistoryLimit(m.leaseHistoryLimit) {
				return ErrBudgetExhausted
			}
		}
	}
	return nil
}

func (m *Manager) reserveLeaseHistoryLocked(leases []wire.Lease) {
	if m.retiredLeases == nil {
		m.retiredLeases = make(map[string]bool)
	}
	for _, l := range leases {
		if _, known := m.retiredLeases[l.LeaseID]; !known {
			// A superseded Prepare could have reached the plugin. Mark the
			// reservation spent until this exact grant is confirmed.
			m.retiredLeases[l.LeaseID] = true
		}
	}
}

func (m *Manager) publishGateProjectionLocked(change *gateProjectionChange, configRevision uint64) *gateProjection {
	prior := m.gateProjection.Load()
	p := &gateProjection{InstanceID: m.state.InstanceID, Sequence: 1, Registry: m.gates, Child: m.child, PolicyHash: m.state.PolicyHash}
	p.Confirmed = m.state.Phase == "ready" || change != nil && change.inboundRevoked
	if prior != nil {
		p.Sequence = prior.Sequence + 1
	}
	p.ConfigRevision, p.ConfigDigest = m.configReceipt.Revision, m.configReceipt.Digest
	if p.Registry != nil && m.state.Effective.Inbound {
		p.AuthGeneration = m.state.AuthGeneration
		cfg := store.DefaultRingConfig()
		if m.active != nil {
			cfg = m.active.config
		}
		p.Config = cloneInboundConfig(m.currentInboundConfigLocked(m.state.Policy))
		if p.ConfigDigest == "" {
			p.ConfigDigest = store.RingConfigDigest(cfg)
			p.ConfigRevision = configRevision
			if prior != nil && prior.ConfigRevision != 0 && prior.ConfigDigest == p.ConfigDigest {
				p.ConfigRevision = prior.ConfigRevision
			}
		}
		p.Bounds = m.gateBoundsLocked()
		if change != nil {
			if change.maxTTL != 0 {
				p.Config.MaxTTL = change.maxTTL
			}
			if !change.bounds.InboundDeadline.IsZero() {
				p.Bounds = change.bounds
			}
			p.Ports = change.ports
		} else {
			p.Ports = m.gatePortsLocked(cfg)
			if prior != nil && prior.InstanceID == p.InstanceID {
				// Candidate ports can be fenced before the core publishes
				// its inventory. Keep them across policy-only changes.
				p.Ports.Reserved = append(p.Ports.Reserved, prior.Ports.Reserved...)
			}
		}
		p.Ports = p.Ports.clone()
		p.Ports.GateListenPorts = nil
		sort.Slice(p.Ports.Reserved, func(i, j int) bool { return p.Ports.Reserved[i] < p.Ports.Reserved[j] })
		if len(p.Ports.Reserved) > 1 {
			n := 1
			for _, port := range p.Ports.Reserved[1:] {
				if port != p.Ports.Reserved[n-1] {
					p.Ports.Reserved[n] = port
					n++
				}
			}
			p.Ports.Reserved = p.Ports.Reserved[:n]
		}
		p.Reserved = ComputeDeniedTargets(p.Ports)
		p.Leases = copyGateLeases(m.state.Inbound.ActiveLeases)
		p.Metadata = make(map[string]gateSeed, len(p.Leases))
		for _, l := range p.Leases {
			m.retiredLeases[l.LeaseID] = false
			if change != nil {
				if seed, ok := change.seeds[l.LeaseID]; ok {
					p.Metadata[l.LeaseID] = seed
					continue
				}
			}
			if prior != nil && prior.InstanceID == p.InstanceID {
				if seed, ok := prior.Metadata[l.LeaseID]; ok {
					p.Metadata[l.LeaseID] = seed
				}
			}
		}
		if len(p.Metadata) != len(p.Leases) {
			m.seedUntrackedLeasesLocked(p)
		}
	}
	if prior != nil && prior.InstanceID == p.InstanceID {
		// Metadata is also the active-ID index in a valid projection.
		for _, l := range prior.Leases {
			if _, kept := p.Metadata[l.LeaseID]; !kept {
				m.retiredLeases[l.LeaseID] = true
				if p.Confirmed {
					if m.retiredGateNames == nil {
						m.retiredGateNames = make(map[string]string)
					}
					m.retiredGateNames[l.LeaseID] = l.GateName
				}
			}
		}
	}
	m.gateProjection.Store(p)
	return p
}

func (m *Manager) confirmGateInstanceExitLocked() {
	clear(m.retiredLeases)
	clear(m.retiredGateNames)
	m.ingress.pendingIngress.Store(nil)
	m.publishGateProjectionLocked(nil, 0)
}

func (r *GateRegistry) catchUpLocked() {
	if r.owner != nil {
		r.installCommittedLocked(r.owner.gateProjection.Load())
	}
}

func (r *GateRegistry) installCommitted(p *gateProjection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.owner != nil {
		p = r.owner.gateProjection.Load()
	}
	r.installCommittedLocked(p)
}

func (r *GateRegistry) installCommittedLocked(p *gateProjection) {
	if p == nil || p.Sequence <= r.seq {
		return
	}
	r.seq = p.Sequence
	if p.Registry != r || p.AuthGeneration == 0 {
		for _, e := range r.live {
			e.timer.Stop()
		}
		clear(r.live)
		clear(r.expired)
		clear(r.retired)
		r.opts.Generation = 0
		return
	}

	old := r.live
	r.live = make(map[string]gateEntry, len(p.Leases))
	r.opts.Generation, r.opts.Config, r.opts.Bounds, r.opts.Ports = p.AuthGeneration, p.Config, p.Bounds, p.Ports
	r.reserved = p.Reserved
	for _, e := range old {
		e.timer.Stop()
	}
	confirmed := make(map[string]uint64, len(p.Leases))
	in := p.Ports
	for _, l := range p.Leases {
		confirmed[l.LeaseID] = l.LeaseRevision
		in.GateListenPorts = append(in.GateListenPorts, l.ListenPort)
	}
	denied := ComputeDeniedTargets(in)
	for id := range old {
		if confirmed[id] == 0 {
			r.retired[id] = true
		}
	}
	for id, rev := range r.expired {
		if confirmed[id] != rev {
			delete(r.expired, id)
			if confirmed[id] == 0 {
				r.retired[id] = true
			}
		}
	}
	now, clockErr := r.clock.check(false)
	for _, l := range p.Leases {
		id := l.LeaseID
		if r.expired[id] == l.LeaseRevision {
			r.queueWithdrawal(id, l.LeaseRevision)
			continue
		}
		delete(r.retired, id)
		e, present := old[id]
		seed := p.Metadata[id]
		e.Lease = l
		e.PresetRef, e.ShortenedBy = seed.PresetRef, seed.ShortenedBy
		e.OpenedAt, e.RequestedExpiresAt = seed.OpenedAt, seed.RequestedExpiresAt
		e.end = seed.EffectiveDeadline
		wireEnd := time.UnixMilli(int64(l.NotAfterUnixMS)).UTC()
		if e.end.tracker == nil || wireEnd.Before(e.end.utc) {
			left := wireEnd.Sub(now.UTC)
			cap := EffectiveDeadline{r.clock, wireEnd, now.Monotonic + left, now.Boot + left}
			if e.end.tracker != nil {
				cap.boot, cap.mono = min(cap.boot, e.end.boot), min(cap.mono, e.end.mono)
			}
			e.end = cap
		}
		if present && old[id].LeaseRevision == l.LeaseRevision {
			prior := old[id].end
			e.end.utc = earlierEnd(e.end.utc, prior.utc)
			e.end.mono, e.end.boot = min(e.end.mono, prior.mono), min(e.end.boot, prior.boot)
		} else {
			e.warned = false
		}
		e.ExpiresAt, e.State = e.end.utc, "open"
		e.LeaseGeneration, e.DeniedTargets = p.AuthGeneration, denied
		// Deliver immediate warnings via tick so no callback runs under mu.
		left := time.Duration(0)
		if clockErr == nil {
			left = e.end.remainingAt(now)
			if e.Kind != "service" && !e.warned && r.opts.OnExpiring != nil {
				left -= r.opts.Config.WarnBefore
			}
		}
		e.timer = time.AfterFunc(max(left, 0), func() { r.tick(id, l.LeaseRevision) })
		r.live[id] = e
	}
}

// Fallback for a policy without registry-originated metadata. Use its
// absolute cutoff, and freeze a local bound when first publishing it.
func (m *Manager) seedUntrackedLeasesLocked(p *gateProjection) {
	now, err := m.clock.check(false)
	for _, l := range p.Leases {
		if _, known := p.Metadata[l.LeaseID]; known {
			continue
		}
		if err != nil {
			p.Metadata[l.LeaseID] = gateSeed{}
			continue
		}
		at := time.UnixMilli(int64(l.NotAfterUnixMS)).UTC()
		left := at.Sub(now.UTC)
		if l.TTLMS < uint64(ContinuousSlice.Milliseconds()) {
			left = min(left, time.Duration(l.TTLMS)*time.Millisecond)
		}
		end := EffectiveDeadline{m.clock.current.Load(), now.UTC.Add(left), now.Monotonic + left, now.Boot + left}
		p.Metadata[l.LeaseID] = gateSeed{OpenedAt: now.UTC, RequestedExpiresAt: at, EffectiveDeadline: end}
	}
}

// A decision made outside manager locks is valid for this exact snapshot.
type gateConfigBase struct {
	child          *child
	instance       string
	generation     uint64
	sequence       uint64
	effective      wire.Capabilities
	phase          string
	commitRevision uint64
	commitDigest   string
	configEpoch    uint64
}

func (m *Manager) gateSequence() uint64 {
	if p := m.gateProjection.Load(); p != nil {
		return p.Sequence
	}
	return 0
}

func (m *Manager) checkGateConfigCommitLocked(base *gateConfigBase) error {
	commit, err := store.LoadRingCommit(m.root)
	if err != nil {
		return ErrServicePersistence
	}
	if commit.Revision != base.commitRevision || commit.Digest != base.commitDigest || m.configEpoch != base.configEpoch {
		return ErrGeneration
	}
	return nil
}

func (m *Manager) checkGateConfigBaseLocked(base *gateConfigBase) error {
	if m.closed || m.child != base.child || m.child != nil && m.child.exited() || m.state.InstanceID != base.instance ||
		m.state.AuthGeneration != base.generation || m.state.Effective != base.effective ||
		m.state.Phase != base.phase || m.pending != nil || m.gateSequence() != base.sequence {
		return ErrGeneration
	}
	return m.checkGateConfigCommitLocked(base)
}

func (m *Manager) newGateRegistryLocked() *GateRegistry {
	cfg := store.DefaultRingConfig()
	if m.active != nil {
		cfg = m.active.config
	}
	g, err := NewGateRegistry(GateOptions{
		Config:       m.currentInboundConfigLocked(m.state.Policy),
		Bounds:       m.gateBoundsLocked(),
		Ports:        m.gatePortsLocked(cfg),
		Generation:   m.state.AuthGeneration,
		Clock:        m.clock.current.Load(),
		Publish:      m.PublishGates,
		onClockError: m.abortGateRegistry,
		OnExpiring:   m.handleGateExpiring,
		OnExpired:    m.handleGateExpired,
	})
	if err != nil {
		return nil
	}
	g.owner = m
	return g
}
