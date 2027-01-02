package ring

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

var (
	ErrLeaseRevisionMismatch = errors.New("lease_revision_mismatch")
	ErrLeaseNotFound         = errors.New("lease_not_found")
	ErrLeaseConflict         = errors.New("lease_conflict")
	ErrBudgetExhausted       = errors.New("budget_exhausted")
	ErrLeaseExpired          = errors.New("lease_expired")
	gateName                 = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	gateTag                  = regexp.MustCompile(`^tag:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// RingInboundLease is private daemon state. Never expose the raw filters in
// watch events. Only the plugin owns the actual listener and connection ends.
type RingInboundLease struct {
	wire.Lease
	PresetRef                               string
	DeniedTargets                           []uint16
	OpenedAt, RequestedExpiresAt, ExpiresAt time.Time
	ShortenedBy                             string
	LeaseGeneration                         uint64
	State                                   string
	ActiveConnections                       uint64
	Statistics                              wire.GateCounts
}

func (l RingInboundLease) clone() RingInboundLease {
	for i, f := range l.SourceFilters {
		l.SourceFilters[i].Peers = cloneStrings(f.Peers)
		l.SourceFilters[i].Tags = cloneStrings(f.Tags)
	}
	l.DeniedTargets = cloneUint16s(l.DeniedTargets)
	l.Statistics.RejectedByCode = cloneUint64Map(l.Statistics.RejectedByCode)
	return l
}

type GateBounds struct {
	InboundDeadline, SessionDeadline, WindowEnd, IdentityExpiry time.Time
}

type GateOpenRequest struct {
	Name, Target string
	Protocol     string
	permit       *ingressWork
	ListenPort   uint16
	TTL          time.Duration
	Invocation   store.RingSources
}

// An explicit ID always pins the lookup, even if the same name has reopened.
type GateRef struct {
	Name, LeaseID         string
	ExpectedLeaseRevision *uint64
}

type GateOptions struct {
	Config            store.RingInboundConfig
	Bounds            GateBounds
	Ports             PortReservationInput
	Generation        uint64
	LeaseHistoryLimit int
	Clock             Clock
	// Publish must complete the four-phase transaction for generation+1.
	Publish      func(ctx context.Context, generation uint64, denied []uint16, leases []wire.Lease) error
	OnExpiring   func(RingInboundLease)
	OnExpired    func(RingInboundLease)
	onClockError func(*GateRegistry)
}

type gateEntry struct {
	RingInboundLease
	end    EffectiveDeadline
	timer  *time.Timer
	warned bool
}

// GateRegistry serializes lease CAS and publication. A registry is scoped to
// one live inbound authorization and is discarded on parent loss.
type GateRegistry struct {
	mu       sync.Mutex
	opts     GateOptions
	clock    *ClockTracker
	reserved []uint16
	live     map[string]gateEntry
	retired  map[string]bool
	expired  map[string]uint64
	seq      uint64
	owner    *Manager
}

func NewGateRegistry(o GateOptions) (*GateRegistry, error) {
	c := o.Config
	if o.Publish == nil || o.Generation == 0 || c.MaxTTL < time.Minute || c.MaxTTL > ContinuousSlice ||
		c.WarnBefore < 0 || c.WarnBefore >= c.MaxTTL || o.Bounds.InboundDeadline.IsZero() ||
		o.Bounds.SessionDeadline.IsZero() && o.Bounds.WindowEnd.IsZero() ||
		o.Ports.ControlAPIPort == 0 || o.Ports.MihomoControllerPort == 0 {
		return nil, ErrValidation
	}
	o.Config = cloneInboundConfig(c)
	o.Ports = o.Ports.clone()
	return &GateRegistry{
		opts: o, clock: NewClockTracker(o.Clock, nil), reserved: ComputeDeniedTargets(o.Ports),
		live: make(map[string]gateEntry), retired: make(map[string]bool), expired: make(map[string]uint64),
	}, nil
}

func cloneSources(s store.RingSources) store.RingSources {
	return store.RingSources{AllowPeers: cloneStrings(s.AllowPeers), AllowTags: cloneStrings(s.AllowTags)}
}

func gateFilters(global, preset, invocation store.RingSources) ([3]wire.SourceFilter, error) {
	var filters [3]wire.SourceFilter
	restricted := false
	for i, s := range []store.RingSources{global, preset, invocation} {
		f := wire.SourceFilter{State: s.State(), Peers: append([]string{}, s.AllowPeers...), Tags: append([]string{}, s.AllowTags...)}
		if f.State == "empty_deny_all" || len(f.Peers) > 256 || len(f.Tags) > 256 {
			return filters, ErrValidation
		}
		for _, peer := range f.Peers {
			if len(peer) > 128 || strings.ContainsAny(peer, `*?[]/\,`) || strings.IndexFunc(peer, func(c rune) bool { return c < '!' || c > '~' }) >= 0 {
				return filters, ErrValidation
			}
		}
		for _, tag := range f.Tags {
			if !gateTag.MatchString(tag) {
				return filters, ErrValidation
			}
		}
		for _, list := range [][]string{f.Peers, f.Tags} {
			sort.Strings(list)
			if len(list) > 0 && (list[0] == "" || len(compactStrings(list)) != len(list)) {
				return filters, ErrValidation
			}
		}
		restricted = restricted || f.State == "restricted"
		filters[i] = f
	}
	if !restricted {
		return filters, ErrValidation
	}
	return filters, nil
}

// GateSourceAllowed requires a verified device ID even for a tag-only rule.
// The caller supplies only tags verified for that same device and Tailnet.
func GateSourceAllowed(filters [3]wire.SourceFilter, peer string, tags []string) bool {
	if peer == "" {
		return false
	}
	matched := false
	for _, f := range filters {
		if f.State == "omitted" && len(f.Peers)+len(f.Tags) == 0 {
			continue
		}
		tagMatched := false
		for _, t := range tags {
			if containsString(f.Tags, t) {
				tagMatched = true
				break
			}
		}
		if f.State != "restricted" || !(containsString(f.Peers, peer) || tagMatched) {
			return false
		}
		matched = true
	}
	return matched
}

func (e *gateEntry) bound(clock *ClockTracker, now ClockSample, maxTTL time.Duration, b GateBounds) error {
	end, why := e.RequestedExpiresAt, ""
	for _, limit := range []struct {
		at  time.Time
		why string
	}{
		{e.OpenedAt.Add(maxTTL), "max_ttl"}, {b.SessionDeadline, "session_deadline"},
		{b.WindowEnd, "window_end"}, {b.InboundDeadline, "inbound_deadline"}, {b.IdentityExpiry, "identity_expiry"},
	} {
		if !limit.at.IsZero() && limit.at.Before(end) {
			end, why = limit.at, limit.why
		}
	}
	d := policyDeadline(now.UTC, end)
	if d == nil {
		return ErrLeaseExpired
	}
	var err error
	e.end, err = clock.bind(now, *d)
	if err != nil {
		return err
	}
	e.ExpiresAt, e.ShortenedBy = e.end.utc, why
	e.NotAfterUnixMS, e.TTLMS = d.NotAfterUnixMS, d.TTLMS
	return nil
}

func (r *GateRegistry) find(ref GateRef) (gateEntry, error) {
	for _, e := range r.live {
		if ref.LeaseID != "" && e.LeaseID != ref.LeaseID || ref.Name != "" && e.GateName != ref.Name {
			continue
		}
		if ref.LeaseID == "" && ref.Name == "" {
			break
		}
		if ref.ExpectedLeaseRevision != nil && *ref.ExpectedLeaseRevision != e.LeaseRevision {
			return gateEntry{}, ErrLeaseRevisionMismatch
		}
		return e, nil
	}
	return gateEntry{}, ErrLeaseNotFound
}

func (r *GateRegistry) Lookup(ref GateRef) (RingInboundLease, error) {
	r.mu.Lock()
	r.catchUpLocked()
	defer r.mu.Unlock()
	e, err := r.find(ref)
	if err != nil {
		return RingInboundLease{}, err
	}
	if _, err = e.end.Remaining(); err != nil {
		return RingInboundLease{}, ErrLeaseExpired
	}
	return e.clone(), nil
}

// gateSnapshot rechecks the whole proposed set, including existing targets that
// might now refer to the new listener. Unchanged grants keep their cutoffs.
func gateSnapshot(entries map[string]gateEntry, reserved []uint16, now ClockSample) ([]uint16, []wire.Lease, error) {
	in := PortReservationInput{Reserved: reserved}
	for _, e := range entries {
		in.GateListenPorts = append(in.GateListenPorts, e.ListenPort)
	}
	denied := ComputeDeniedTargets(in)
	leases := make([]wire.Lease, 0, len(entries))
	for _, e := range entries {
		if _, err := ValidateGateTarget(e.Target, denied); err != nil {
			return nil, nil, err
		}
		left := e.end.remainingAt(now)
		if left < time.Millisecond {
			return nil, nil, ErrLeaseExpired
		}
		l := e.clone().Lease
		leases = append(leases, l)
	}
	sort.Slice(leases, func(i, j int) bool { return leases[i].LeaseID < leases[j].LeaseID })
	return denied, leases, nil
}

func (r *GateRegistry) ActiveLeases() ([]wire.Lease, error) {
	r.mu.Lock()
	r.catchUpLocked()
	defer r.mu.Unlock()
	now, err := r.clock.check(false)
	if err != nil {
		return nil, err
	}
	_, leases, err := gateSnapshot(r.live, r.reserved, now)
	return leases, err
}

// publish holds the registry lock until the manager confirms publication.
// The caller delivers immediate warnings only after releasing that lock.
func (r *GateRegistry) publish(ctx context.Context, next map[string]gateEntry, reserved []uint16, settings *gateProjectionChange) ([]RingInboundLease, error) {
	if r.opts.Generation == 0 || r.opts.Generation == ^uint64(0) {
		return nil, ErrGeneration
	}
	meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
	var denied []uint16
	var leases []wire.Lease
	if r.owner == nil || !meta.noGenCAS || settings != nil {
		now, err := r.clock.check(false)
		if err != nil {
			return nil, err
		}
		denied, leases, err = gateSnapshot(next, reserved, now)
		if err != nil {
			return nil, err
		}
	}
	meta.registry, meta.baseSeq = r, r.seq
	var committed *gateProjection
	if r.owner != nil {
		meta.committed = &committed
		if !meta.noGenCAS && settings == nil {
			settings = &gateProjectionChange{bounds: r.opts.Bounds, ports: r.opts.Ports, maxTTL: r.opts.Config.MaxTTL}
		}
		if settings != nil {
			settings.seeds = gateSeeds(next)
			meta.settings = settings
		}
	}
	if meta.noGenCAS && meta.closeBase == nil {
		if meta.remove == nil {
			meta.remove = make(map[string]uint64)
		}
		for id, rev := range r.expired {
			meta.remove[id] = rev
		}
		for id := range r.live {
			if _, retained := next[id]; !retained {
				if _, pinned := meta.remove[id]; !pinned {
					meta.remove[id] = 0
				}
			}
		}
	}
	if err := r.opts.Publish(withGatePublishMeta(ctx, meta), r.opts.Generation, cloneUint16s(denied), leases); err != nil {
		return nil, err
	}
	if r.owner != nil {
		r.catchUpLocked()
		if committed == nil {
			if r.opts.Generation == 0 {
				return nil, ErrStopped
			}
			return nil, ErrGeneration
		}
		if _, err := r.clock.check(false); err != nil {
			if r.opts.onClockError != nil {
				r.opts.onClockError(r)
			}
			return nil, err
		}
		return nil, nil
	}

	// A standalone registry uses its own publisher's acknowledgement.
	now, err := r.clock.check(false)
	if err != nil {
		if r.opts.onClockError != nil {
			r.opts.onClockError(r)
		}
		return nil, err
	}
	r.opts.Generation++
	for _, old := range r.live {
		old.timer.Stop()
		if _, kept := next[old.LeaseID]; !kept {
			r.retired[old.LeaseID] = true
		}
	}
	r.live, r.reserved = next, reserved
	clear(r.expired)
	var warnings []RingInboundLease
	for _, e := range next {
		e.LeaseGeneration = r.opts.Generation
		e.DeniedTargets = denied
		if warning := r.arm(e, now); warning != nil {
			warnings = append(warnings, *warning)
		}
	}
	return warnings, nil
}

func (r *GateRegistry) queueWithdrawal(id string, revision uint64) {
	if r.owner != nil {
		go r.owner.withdrawExpiredGate(r, id, revision)
	}
}

// arm runs under mu. A timer that was already running when stopped must
// still pass the ID/revision check and the current deadline check.
func (r *GateRegistry) arm(e gateEntry, now ClockSample) *RingInboundLease {
	left := e.end.remainingAt(now)
	var warning *RingInboundLease
	if lead := r.opts.Config.WarnBefore; e.Kind != "service" && lead > 0 && !e.warned && left > 0 && r.opts.OnExpiring != nil {
		if left <= lead {
			e.warned = true
			warning = new(e.clone())
		} else {
			left -= lead
		}
	}
	id, rev := e.LeaseID, e.LeaseRevision
	e.timer = time.AfterFunc(max(left, 0), func() { r.tick(id, rev) })
	r.live[id] = e
	return warning
}

func (r *GateRegistry) tick(id string, rev uint64) {
	r.mu.Lock()
	r.catchUpLocked()
	e, ok := r.live[id]
	if !ok || e.LeaseRevision != rev {
		r.mu.Unlock()
		return
	}
	e.timer.Stop()
	now, err := r.clock.check(false)
	if err != nil || e.end.remainingAt(now) <= 0 {
		delete(r.live, id)
		r.retired[id] = true
		r.expired[id] = rev
		r.queueWithdrawal(id, rev)
		e.State = "expired"
		r.mu.Unlock()
		if r.opts.OnExpired != nil {
			r.opts.OnExpired(e.clone())
		}
		return
	}
	warning := r.arm(e, now)
	r.mu.Unlock()
	if warning != nil {
		r.opts.OnExpiring(*warning)
	}
}

func (r *GateRegistry) finish(warnings *[]RingInboundLease) {
	r.mu.Unlock()
	for _, l := range *warnings {
		r.opts.OnExpiring(l)
	}
}

func (r *GateRegistry) Open(ctx context.Context, req GateOpenRequest) (RingInboundLease, error) {
	var zero RingInboundLease
	var warnings []RingInboundLease
	r.mu.Lock()
	r.catchUpLocked()
	defer r.finish(&warnings)
	if !r.matchesExpectedGeneration(ctx) {
		return zero, ErrGeneration
	}
	if !gateName.MatchString(req.Name) {
		return zero, ErrValidation
	}
	if len(r.live) >= 64 {
		return zero, ErrLeaseConflict
	}
	if r.owner == nil && len(r.live)+len(r.retired) >= leaseHistoryLimit(r.opts.LeaseHistoryLimit) {
		return zero, ErrBudgetExhausted
	}
	c := r.opts.Config
	e := gateEntry{}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}
	if req.Protocol != "tcp" && req.Protocol != "https" || req.Protocol == "https" && req.permit == nil {
		return zero, ErrApprovalRequired
	}
	if p, ok := c.Presets[req.Name]; ok {
		if req.ListenPort != 0 || req.Target != "" {
			return zero, ErrValidation
		}
		e.PresetRef = req.Name
		req.ListenPort, req.Target = p.Port, p.Target
		if req.TTL == 0 {
			req.TTL = p.TTL
		}
	}
	if req.TTL == 0 {
		req.TTL = c.DefaultTTL
	}
	if req.TTL < time.Minute || req.TTL%time.Second != 0 || req.ListenPort == 0 || req.Target == "" {
		return zero, ErrValidation
	}
	if (req.permit == nil || req.permit.gate != nil) && conflictsDeclaration(c, req.Name, req.ListenPort, req.Target) {
		return zero, ErrLeaseConflict
	}
	reserved := r.reserved
	var settings *gateProjectionChange
	if m := r.owner; m != nil {
		m.mu.Lock()
		cfg := store.DefaultRingConfig()
		if m.active != nil {
			cfg = m.active.config
		}
		ports := m.gatePortsLocked(cfg)
		m.mu.Unlock()
		ports.Reserved = append(ports.Reserved, r.reserved...)
		reserved = ComputeDeniedTargets(ports)
		settings = &gateProjectionChange{bounds: r.opts.Bounds, ports: ports, maxTTL: c.MaxTTL}
	}
	if containsUint16(reserved, req.ListenPort) {
		return zero, ErrReservedPort
	}
	for _, old := range r.live {
		if req.Name == old.GateName || req.ListenPort == old.ListenPort {
			return zero, ErrLeaseConflict
		}
	}
	local := c.Presets[req.Name].RingSources
	if w := req.permit; w != nil && w.gate == nil && w.plan.Sources[1].State != "omitted" {
		local = store.RingSources{AllowPeers: w.plan.Sources[1].Peers, AllowTags: w.plan.Sources[1].Tags}
	}
	filters, err := gateFilters(c.RingSources, local, req.Invocation)
	if err != nil {
		return zero, err
	}
	now, err := r.clock.check(false)
	if err != nil {
		return zero, err
	}
	var id [16]byte
	rand.Read(id[:])
	e.Lease = wire.Lease{Kind: "gate", Protocol: req.Protocol, LeaseID: hex.EncodeToString(id[:]), LeaseRevision: 1, GateName: req.Name, ListenPort: req.ListenPort, Target: req.Target, SourceFilters: filters}
	e.State = "open"
	e.OpenedAt = now.UTC
	if w := req.permit; w != nil {
		p := w.plan
		if p.Name != req.Name || req.Protocol != p.Protocol || p.Port != req.ListenPort || req.Target != p.Target || p.ExpectedAuthGeneration != r.opts.Generation || ctx.Err() != nil {
			return zero, ErrPlanExpired
		}
		e.LeaseID, e.FQDN, e.TargetProof = w.leaseID, p.FQDN, p.TargetProof
		if w.gate == nil {
			e.Kind, e.ServiceID, e.ServiceRevision, e.GrantSeq = "service", w.approval.ID, w.approval.Revision, 1
			e.SourceFilters = p.Sources
		} else {
			if !sourceFiltersEqual(filters, p.Sources) {
				return zero, ErrPlanExpired
			}
			e.OpenedAt = w.start
		}
	}
	e.RequestedExpiresAt = e.OpenedAt.Add(req.TTL)
	e.Statistics.RejectedByCode = map[string]uint64{}
	if err = e.bound(r.clock, now, c.MaxTTL, r.opts.Bounds); err != nil {
		return zero, err
	}
	next := cloneGateEntries(r.live)
	next[e.LeaseID] = e
	warnings, err = r.publish(ctx, next, reserved, settings)
	if err != nil {
		return zero, err
	}
	if installed, ok := r.live[e.LeaseID]; ok {
		return installed.clone(), nil
	}
	return zero, ErrGeneration
}

func (r *GateRegistry) Extend(ctx context.Context, ref GateRef, ttl time.Duration) (RingInboundLease, error) {
	var zero RingInboundLease
	var warnings []RingInboundLease
	r.mu.Lock()
	r.catchUpLocked()
	defer r.finish(&warnings)
	if !r.matchesExpectedGeneration(ctx) {
		return zero, ErrGeneration
	}
	if ref.ExpectedLeaseRevision == nil {
		return zero, ErrLeaseRevisionMismatch
	}
	e, err := r.find(ref)
	if err != nil {
		if errors.Is(err, ErrLeaseNotFound) && ref.LeaseID != "" && r.expired[ref.LeaseID] != 0 {
			return zero, ErrLeaseExpired
		}
		return zero, err
	}
	if e.Kind == "service" {
		return zero, ErrValidation
	}
	if ttl < time.Minute || ttl%time.Second != 0 {
		return zero, ErrValidation
	}
	now, err := r.clock.check(false)
	if err != nil {
		return zero, err
	}
	if e.end.remainingAt(now) <= 0 {
		return zero, ErrLeaseExpired
	}
	old := e.ExpiresAt
	e.RequestedExpiresAt = now.UTC.Add(ttl)
	if err = e.bound(r.clock, now, r.opts.Config.MaxTTL, r.opts.Bounds); err != nil {
		return zero, err
	}
	if !e.ExpiresAt.After(old) {
		return zero, ErrValidation
	}
	e.LeaseRevision++
	e.warned = false
	next := cloneGateEntries(r.live)
	next[e.LeaseID] = e
	warnings, err = r.publish(ctx, next, r.reserved, nil)
	if err != nil {
		return zero, err
	}
	if installed, ok := r.live[e.LeaseID]; ok {
		return installed.clone(), nil
	}
	return zero, ErrGeneration
}

func (r *GateRegistry) Close(ctx context.Context, ref GateRef) (RingInboundLease, error) {
	var warnings []RingInboundLease
	meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
	r.mu.Lock()
	defer r.finish(&warnings)
	if meta.closeBase != nil && ctx.Err() != nil {
		return RingInboundLease{}, ctx.Err()
	}
	r.catchUpLocked()
	e, err := r.find(ref)
	if err == ErrLeaseNotFound && ref.LeaseID != "" {
		id := ref.LeaseID
		if rev := r.expired[id]; rev != 0 && r.owner != nil {
			if ref.ExpectedLeaseRevision != nil && *ref.ExpectedLeaseRevision != rev {
				return RingInboundLease{}, ErrLeaseRevisionMismatch
			}
			meta.noGenCAS = true
			if meta.closeBase != nil {
				meta.remove = map[string]uint64{id: 0}
				if ref.ExpectedLeaseRevision != nil {
					meta.remove[id] = rev
				}
			}
			warnings, err = r.publish(withGatePublishMeta(ctx, meta), r.live, r.reserved, nil)
			if err != nil {
				return RingInboundLease{}, err
			}
			if _, kept := r.live[id]; kept {
				return RingInboundLease{}, ErrLeaseRevisionMismatch
			}
			return RingInboundLease{Lease: wire.Lease{LeaseID: id}, State: "closed"}, nil
		}
		if r.retired[id] && (ref.ExpectedLeaseRevision == nil || r.owner == nil) {
			return RingInboundLease{Lease: wire.Lease{LeaseID: id}, State: "closed"}, nil
		}
	}
	if err != nil {
		return RingInboundLease{}, err
	}
	if e.Kind == "service" {
		return RingInboundLease{}, ErrValidation
	}
	next := cloneGateEntries(r.live)
	delete(next, e.LeaseID)
	if r.owner != nil {
		meta.noGenCAS = true
	}
	if meta.closeBase != nil {
		meta.remove = map[string]uint64{e.LeaseID: 0}
	}
	if ref.ExpectedLeaseRevision != nil {
		meta.remove = map[string]uint64{e.LeaseID: *ref.ExpectedLeaseRevision}
	}
	ctx = withGatePublishMeta(ctx, meta)
	warnings, err = r.publish(ctx, next, r.reserved, nil)
	if err != nil {
		return RingInboundLease{}, err
	}
	if _, kept := r.live[e.LeaseID]; kept {
		return RingInboundLease{}, ErrLeaseRevisionMismatch
	}
	e.State = "closed"
	return e.clone(), nil
}

// CloseAll revokes every currently live Gate lease in one transaction.
func (r *GateRegistry) CloseAll(ctx context.Context) ([]RingInboundLease, error) {
	var warnings []RingInboundLease
	r.mu.Lock()
	r.catchUpLocked()
	defer r.finish(&warnings)
	if len(r.live) == 0 && (r.owner == nil || len(r.expired) == 0) {
		return []RingInboundLease{}, nil
	}
	closing := make([]RingInboundLease, 0, len(r.live))
	for _, e := range r.live {
		c := e.clone()
		c.State = "closed"
		closing = append(closing, c)
	}
	next := make(map[string]gateEntry)
	if r.owner != nil {
		meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
		meta.noGenCAS = true
		ctx = withGatePublishMeta(ctx, meta)
	}
	var err error
	warnings, err = r.publish(ctx, next, r.reserved, nil)
	if err != nil {
		return nil, err
	}
	sort.Slice(closing, func(i, j int) bool { return closing[i].GateName < closing[j].GateName })
	return closing, nil
}

// List returns cloned live leases sorted by GateName.
func (r *GateRegistry) List() []RingInboundLease {
	r.mu.Lock()
	r.catchUpLocked()
	defer r.mu.Unlock()
	now, err := r.clock.check(false)
	out := make([]RingInboundLease, 0, len(r.live))
	for _, e := range r.live {
		if err == nil && e.end.remainingAt(now) <= 0 {
			continue
		}
		out = append(out, e.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GateName < out[j].GateName })
	return out
}

// Tighten applies a new ceiling and reservation snapshot before binding any
// candidate listeners. Removed leases never return when a reservation clears.
func (r *GateRegistry) Tighten(ctx context.Context, b GateBounds, maxTTL time.Duration, ports PortReservationInput) error {
	var warnings []RingInboundLease
	r.mu.Lock()
	r.catchUpLocked()
	defer r.finish(&warnings)
	if maxTTL < time.Minute || maxTTL > r.opts.Config.MaxTTL || b.InboundDeadline.IsZero() ||
		b.SessionDeadline.IsZero() && b.WindowEnd.IsZero() || ports.ControlAPIPort == 0 || ports.MihomoControllerPort == 0 {
		return ErrValidation
	}
	now, err := r.clock.check(false)
	if err != nil {
		return err
	}
	reserved := ComputeDeniedTargets(ports)
	changed := !equalUint16s(reserved, r.reserved)
	next := cloneGateEntries(r.live)
	for id, e := range next {
		if _, err := ValidateGateTarget(e.Target, reserved); err != nil || containsUint16(reserved, e.ListenPort) || e.end.remainingAt(now) <= 0 {
			delete(next, id)
			changed = true
			continue
		}
		if err := e.bound(r.clock, now, maxTTL, b); err != nil {
			delete(next, id)
			changed = true
		} else if e.ExpiresAt.Before(r.live[id].ExpiresAt) {
			e.LeaseRevision++
			if e.Kind == "service" {
				e.GrantSeq++
			}
			e.warned = false
			next[id] = e
			changed = true
		}
	}
	if !changed && r.owner == nil {
		r.opts.Bounds = b
		r.opts.Config.MaxTTL = maxTTL
		return nil
	}
	warnings, err = r.publish(ctx, next, reserved, &gateProjectionChange{bounds: b, ports: ports, maxTTL: maxTTL})
	if err == nil && r.owner == nil {
		r.opts.Bounds = b
		r.opts.Config.MaxTTL = maxTTL
	}
	return err
}

// ObserveGate accepts an authenticated snapshot only for the current binding.
// The plugin can independently expire a listener before the local timer runs.
func (r *GateRegistry) ObserveGate(generation uint64, update wire.GateUpdate) error {
	r.mu.Lock()
	r.catchUpLocked()
	e, ok := r.live[update.LeaseID]
	if !ok || e.LeaseGeneration != generation || e.LeaseRevision != update.LeaseRevision ||
		e.ListenPort != update.ListenPort || e.Target != update.Target || e.GateName != update.GateName {
		r.mu.Unlock()
		return ErrGeneration
	}
	e.ActiveConnections, e.Statistics = update.ActiveConnections, update.Counts
	e.Statistics.RejectedByCode = cloneUint64Map(update.Counts.RejectedByCode)
	switch update.State {
	case "open":
		r.live[update.LeaseID] = e
	case "expired", "closed":
		e.timer.Stop()
		e.State = update.State
		delete(r.live, update.LeaseID)
		r.retired[update.LeaseID] = true
		if update.State == "expired" || r.owner != nil {
			r.expired[update.LeaseID] = e.LeaseRevision
			r.queueWithdrawal(update.LeaseID, e.LeaseRevision)
		}
	default:
		r.mu.Unlock()
		return ErrValidation
	}
	r.mu.Unlock()
	if e.State == "expired" && r.opts.OnExpired != nil {
		r.opts.OnExpired(e.clone())
	}
	return nil
}

// Reset cancels local work on a detached registry. Its old generation can no
// longer be used to publish leases.
func (r *GateRegistry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.live {
		e.timer.Stop()
	}
	clear(r.live)
	clear(r.expired)
	clear(r.retired)
	r.opts.Generation = 0
}

var errGatePublishBusy = errors.New("gate publication in progress")

type gatePublishMeta struct {
	closeBase *gateProjection
	registry  *GateRegistry
	remove    map[string]uint64 // zero removes the ID regardless of revision
	requestID string
	expected  uint64
	noGenCAS  bool
	baseSeq   uint64
	settings  *gateProjectionChange
	committed **gateProjection
}
type gatePublishMetaKey struct{}

func withGatePublishMeta(ctx context.Context, meta gatePublishMeta) context.Context {
	return context.WithValue(ctx, gatePublishMetaKey{}, meta)
}

// Both the caller's CAS and the registry's publication use the same lock.
func (r *GateRegistry) matchesExpectedGeneration(ctx context.Context) bool {
	meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
	return meta.expected == 0 || meta.expected == r.opts.Generation
}

// Called from a registry whose clock failed after a successful commit.
func (m *Manager) abortGateRegistry(g *GateRegistry) {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	c := m.child
	current := m.gates == g
	m.mu.Unlock()
	if current && c != nil {
		_ = m.abort(c)
	}
}

// PublishGates is the GateOptions.Publish adapter for a running manager.
// Preserve the current schedule and all unrelated policy and deadline fields.
func (m *Manager) PublishGates(ctx context.Context, generation uint64, denied []uint16, leases []wire.Lease) error {
	meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
	replayClose := meta.closeBase != nil && meta.noGenCAS && meta.settings == nil && len(meta.remove) == 1
	for _, rev := range meta.remove {
		replayClose = replayClose && rev == 0
	}
	watch, _ := ctx.Value(stopWatchdogKey{}).(*stopWatchdog)
	outerDeadline, _ := ctx.Value(stopDeadlineKey{}).(time.Time)
	if meta.noGenCAS && watch == nil && outerDeadline.IsZero() {
		watch := m.armStop()
		ctx = context.WithValue(ctx, stopWatchdogKey{}, watch)
		defer func() {
			if !watch.admitted.Load() {
				watch.confirm()
			}
		}()
	}
	reqID := meta.requestID
	if reqID == "" {
		reqID = wire.NewID()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		base := m.gateProjection.Load()
		if meta.closeBase != nil && (watch == nil || m.child != watch.proof.Original) {
			m.mu.Unlock()
			return ErrStopped
		}
		if meta.closeBase != nil && !replayClose && base != nil &&
			(base.ConfigRevision != meta.closeBase.ConfigRevision || base.ConfigDigest != meta.closeBase.ConfigDigest) {
			m.mu.Unlock()
			return ErrGeneration
		}
		busy := meta.noGenCAS && meta.closeBase != nil && !m.closed && m.stopping == 0 &&
			m.pending != nil && (m.state.Phase == "starting" || m.state.Phase == "revoking")
		if busy {
			m.mu.Unlock()
			return errGatePublishBusy
		}
		if meta.registry == nil || m.gates != meta.registry || base == nil || base.Registry != meta.registry || base.AuthGeneration == 0 {
			m.mu.Unlock()
			return ErrStopped
		}
		state, plan := m.state.clone(), m.active
		ready := state.Phase == "ready" && state.Effective.Inbound && state.AuthGeneration == base.AuthGeneration
		m.mu.Unlock()
		if !ready {
			return ErrGeneration
		}
		p := state.Policy
		settings := meta.settings
		stale := base.Sequence != meta.baseSeq || state.AuthGeneration != generation
		if stale && !meta.noGenCAS {
			return ErrGeneration
		}
		if meta.noGenCAS && (stale || settings == nil) {
			// Only removal intent crosses a projection boundary. In
			// particular an expiry of revision N cannot remove N+1.
			if stale && settings != nil {
				return ErrGeneration
			}
			keptLeases := p.Inbound.ActiveLeases[:0]
			for _, l := range p.Inbound.ActiveLeases {
				rev, remove := meta.remove[l.LeaseID]
				if !(remove && (rev == 0 || rev == l.LeaseRevision)) {
					keptLeases = append(keptLeases, l)
				}
			}
			clear(p.Inbound.ActiveLeases[len(keptLeases):])
			p.Inbound.ActiveLeases = keptLeases
			if len(p.Inbound.ActiveLeases) == len(base.Leases) {
				if meta.committed != nil {
					*meta.committed = base
				}
				return nil
			}
			in := base.Ports
			for _, l := range p.Inbound.ActiveLeases {
				in.GateListenPorts = append(in.GateListenPorts, l.ListenPort)
			}
			p.Inbound.DeniedTargets = ComputeDeniedTargets(in)
			settings = &gateProjectionChange{bounds: base.Bounds, ports: base.Ports, maxTTL: base.Config.MaxTTL}
		} else {
			p.Inbound.ActiveLeases = leases
			p.Inbound.DeniedTargets = denied
			if !meta.noGenCAS && len(leases) > 0 {
				p.Inbound.GlobalSourceFilter = leases[0].SourceFilters[0]
			}
		}
		if settings != nil && settings.maxTTL != 0 && plan != nil && settings.maxTTL != plan.config.Inbound.MaxTTL {
			plan = new(*plan)
			plan.config.Inbound.MaxTTL = settings.maxTTL
		}
		err := m.apply(ctx, reqID, state.AuthGeneration, p, policyChange{
			policy: plan, reduction: meta.noGenCAS, fromGate: true, gates: settings, gateBase: base, gateResult: meta.committed,
		})
		if meta.closeBase != nil && errors.Is(err, ErrGeneration) {
			m.mu.Lock()
			current := m.gateProjection.Load()
			sameRun := m.child == watch.proof.Original
			detached := current == nil || current.Registry != meta.registry
			busy := sameRun && !m.closed && m.stopping == 0 && m.pending != nil &&
				(m.state.Phase == "starting" || m.state.Phase == "revoking")
			advanced := sameRun && current != nil && current != base && current.Confirmed &&
				(replayClose || current.ConfigRevision == base.ConfigRevision && current.ConfigDigest == base.ConfigDigest)
			m.mu.Unlock()
			switch {
			case busy || advanced:
				return errGatePublishBusy
			case !sameRun || detached:
				return ErrStopped
			}
		}
		if meta.noGenCAS && meta.closeBase == nil && errors.Is(err, ErrGeneration) && m.gateProjection.Load() != base {
			continue
		}
		return err
	}
}
