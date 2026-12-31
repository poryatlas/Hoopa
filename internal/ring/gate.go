package ring

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"regexp"
	"slices"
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
		l.SourceFilters[i].Peers = slices.Clone(f.Peers)
		l.SourceFilters[i].Tags = slices.Clone(f.Tags)
	}
	l.DeniedTargets = slices.Clone(l.DeniedTargets)
	l.Statistics.RejectedByCode = maps.Clone(l.Statistics.RejectedByCode)
	return l
}

type GateBounds struct {
	InboundDeadline, SessionDeadline, WindowEnd, IdentityExpiry time.Time
}

type GateOpenRequest struct {
	Name, Target string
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
	Config     store.RingInboundConfig
	Bounds     GateBounds
	Ports      PortReservationInput
	Generation uint64
	Clock      Clock
	// Publish must complete the four-phase transaction for generation+1.
	Publish    func(ctx context.Context, generation uint64, denied []uint16, leases []wire.Lease) error
	OnExpiring func(RingInboundLease)
	OnExpired  func(RingInboundLease)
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
	expired  map[string]bool
}

func NewGateRegistry(o GateOptions) (*GateRegistry, error) {
	c := o.Config
	if o.Publish == nil || o.Generation == 0 || c.MaxTTL < time.Minute || c.MaxTTL > ContinuousSlice ||
		c.WarnBefore < 0 || c.WarnBefore >= c.MaxTTL || o.Bounds.InboundDeadline.IsZero() ||
		o.Bounds.SessionDeadline.IsZero() && o.Bounds.WindowEnd.IsZero() ||
		o.Ports.ControlAPIPort == 0 || o.Ports.MihomoControllerPort == 0 {
		return nil, ErrValidation
	}
	o.Config.Presets = maps.Clone(c.Presets)
	o.Config.RingSources = cloneSources(c.RingSources)
	for name, p := range o.Config.Presets {
		p.RingSources = cloneSources(p.RingSources)
		o.Config.Presets[name] = p
	}
	return &GateRegistry{
		opts: o, clock: NewClockTracker(o.Clock, nil), reserved: ComputeDeniedTargets(o.Ports),
		live: make(map[string]gateEntry), retired: make(map[string]bool), expired: make(map[string]bool),
	}, nil
}

func cloneSources(s store.RingSources) store.RingSources {
	return store.RingSources{AllowPeers: slices.Clone(s.AllowPeers), AllowTags: slices.Clone(s.AllowTags)}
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
			slices.Sort(list)
			if len(list) > 0 && (list[0] == "" || len(slices.Compact(list)) != len(list)) {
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
		if f.State != "restricted" || !(slices.Contains(f.Peers, peer) || slices.ContainsFunc(tags, func(t string) bool { return slices.Contains(f.Tags, t) })) {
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
// might now refer to the new listener. Relative TTLs are rebased for IPC.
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
	slices.SortFunc(leases, func(a, b wire.Lease) int { return strings.Compare(a.LeaseID, b.LeaseID) })
	return denied, leases, nil
}

func (r *GateRegistry) ActiveLeases() ([]wire.Lease, error) {
	r.mu.Lock()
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
func (r *GateRegistry) publish(ctx context.Context, next map[string]gateEntry, reserved []uint16) ([]RingInboundLease, error) {
	if r.opts.Generation == 0 || r.opts.Generation == ^uint64(0) {
		return nil, ErrGeneration
	}
	now, err := r.clock.check(false)
	if err != nil {
		return nil, err
	}
	denied, leases, err := gateSnapshot(next, reserved, now)
	if err != nil {
		return nil, err
	}
	if err = r.opts.Publish(ctx, r.opts.Generation, slices.Clone(denied), leases); err != nil {
		if errors.Is(err, ErrUnconfirmed) || errors.Is(err, ErrStopped) || errors.Is(err, ErrLockdown) {
			r.resetLocked()
		}
		return nil, err
	}
	r.opts.Generation++
	for _, old := range r.live {
		old.timer.Stop()
	}
	r.live, r.reserved = next, reserved
	now, err = r.clock.check(false)
	if err != nil {
		clear(r.live)
		return nil, err
	}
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

// arm runs under mu. A timer that was already running when stopped must
// still pass the ID/revision check and the current deadline check.
func (r *GateRegistry) arm(e gateEntry, now ClockSample) *RingInboundLease {
	left := e.end.remainingAt(now)
	var warning *RingInboundLease
	if lead := r.opts.Config.WarnBefore; lead > 0 && !e.warned && left > 0 && r.opts.OnExpiring != nil {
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
		r.expired[id] = true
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
	defer r.finish(&warnings)
	if !gateName.MatchString(req.Name) {
		return zero, ErrValidation
	}
	if len(r.live) >= 64 {
		return zero, ErrLeaseConflict
	}
	c := r.opts.Config
	e := gateEntry{}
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
	if slices.Contains(r.reserved, req.ListenPort) {
		return zero, ErrReservedPort
	}
	for _, old := range r.live {
		if req.Name == old.GateName || req.ListenPort == old.ListenPort {
			return zero, ErrLeaseConflict
		}
	}
	filters, err := gateFilters(c.RingSources, c.Presets[req.Name].RingSources, req.Invocation)
	if err != nil {
		return zero, err
	}
	now, err := r.clock.check(false)
	if err != nil {
		return zero, err
	}
	var id [16]byte
	rand.Read(id[:])
	e.Lease = wire.Lease{LeaseID: hex.EncodeToString(id[:]), LeaseRevision: 1, GateName: req.Name, ListenPort: req.ListenPort, Target: req.Target, SourceFilters: filters}
	e.State = "open"
	e.OpenedAt = now.UTC
	e.RequestedExpiresAt = now.UTC.Add(req.TTL)
	e.Statistics.RejectedByCode = map[string]uint64{}
	if err = e.bound(r.clock, now, c.MaxTTL, r.opts.Bounds); err != nil {
		return zero, err
	}
	next := maps.Clone(r.live)
	next[e.LeaseID] = e
	warnings, err = r.publish(ctx, next, r.reserved)
	if err != nil {
		return zero, err
	}
	return r.live[e.LeaseID].clone(), nil
}

func (r *GateRegistry) Extend(ctx context.Context, ref GateRef, ttl time.Duration) (RingInboundLease, error) {
	var zero RingInboundLease
	var warnings []RingInboundLease
	r.mu.Lock()
	defer r.finish(&warnings)
	if ref.ExpectedLeaseRevision == nil {
		return zero, ErrLeaseRevisionMismatch
	}
	e, err := r.find(ref)
	if err != nil {
		if errors.Is(err, ErrLeaseNotFound) && ref.LeaseID != "" && r.expired[ref.LeaseID] {
			return zero, ErrLeaseExpired
		}
		return zero, err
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
	next := maps.Clone(r.live)
	next[e.LeaseID] = e
	warnings, err = r.publish(ctx, next, r.reserved)
	if err != nil {
		return zero, err
	}
	return r.live[e.LeaseID].clone(), nil
}

func (r *GateRegistry) Close(ctx context.Context, ref GateRef) (RingInboundLease, error) {
	var warnings []RingInboundLease
	r.mu.Lock()
	defer r.finish(&warnings)
	e, err := r.find(ref)
	if err == ErrLeaseNotFound && ref.LeaseID != "" {
		if _, live := r.live[ref.LeaseID]; !live && (r.retired[ref.LeaseID] || r.expired[ref.LeaseID]) {
			return RingInboundLease{Lease: wire.Lease{LeaseID: ref.LeaseID}, State: "closed"}, nil
		}
	}
	if err != nil {
		return RingInboundLease{}, err
	}
	next := maps.Clone(r.live)
	delete(next, e.LeaseID)
	warnings, err = r.publish(ctx, next, r.reserved)
	if err != nil {
		return RingInboundLease{}, err
	}
	r.retired[e.LeaseID] = true
	e.State = "closed"
	return e.clone(), nil
}

// CloseAll revokes every currently live Gate lease in one transaction.
func (r *GateRegistry) CloseAll(ctx context.Context) ([]RingInboundLease, error) {
	var warnings []RingInboundLease
	r.mu.Lock()
	defer r.finish(&warnings)
	if len(r.live) == 0 {
		return []RingInboundLease{}, nil
	}
	closing := make([]RingInboundLease, 0, len(r.live))
	for _, e := range r.live {
		c := e.clone()
		c.State = "closed"
		closing = append(closing, c)
	}
	next := make(map[string]gateEntry)
	var err error
	warnings, err = r.publish(ctx, next, r.reserved)
	if err != nil {
		return nil, err
	}
	for _, c := range closing {
		r.retired[c.LeaseID] = true
	}
	slices.SortFunc(closing, func(a, b RingInboundLease) int { return strings.Compare(a.GateName, b.GateName) })
	return closing, nil
}

// List returns cloned live leases sorted by GateName without mutating timers.
func (r *GateRegistry) List() []RingInboundLease {
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.clock.check(false)
	out := make([]RingInboundLease, 0, len(r.live))
	for _, e := range r.live {
		if err == nil && e.end.remainingAt(now) <= 0 {
			continue
		}
		out = append(out, e.clone())
	}
	slices.SortFunc(out, func(a, b RingInboundLease) int { return strings.Compare(a.GateName, b.GateName) })
	return out
}

// Sync aligns the registry with an already-committed generation and updated
// bounds or reserved ports after a non-Gate policy transaction.
func (r *GateRegistry) Sync(generation uint64, bounds GateBounds, reserved []uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.opts.Generation == 0 {
		return
	}
	if generation > r.opts.Generation {
		r.opts.Generation = generation
	}
	if !bounds.InboundDeadline.IsZero() && (!bounds.SessionDeadline.IsZero() || !bounds.WindowEnd.IsZero()) {
		r.opts.Bounds = bounds
	}
	if len(reserved) > 0 {
		r.reserved = slices.Clone(reserved)
	}
}

// Tighten applies a new ceiling and reservation snapshot before binding any
// candidate listeners. Removed leases never return when a reservation clears.
func (r *GateRegistry) Tighten(ctx context.Context, b GateBounds, maxTTL time.Duration, ports PortReservationInput) error {
	var warnings []RingInboundLease
	r.mu.Lock()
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
	changed := !slices.Equal(reserved, r.reserved)
	next := maps.Clone(r.live)
	for id, e := range next {
		if _, err := ValidateGateTarget(e.Target, reserved); err != nil || slices.Contains(reserved, e.ListenPort) || e.end.remainingAt(now) <= 0 {
			delete(next, id)
			changed = true
			continue
		}
		if err := e.bound(r.clock, now, maxTTL, b); err != nil {
			delete(next, id)
			changed = true
		} else if e.ExpiresAt.Before(r.live[id].ExpiresAt) {
			e.LeaseRevision++
			e.warned = false
			next[id] = e
			changed = true
		}
	}
	if !changed {
		r.opts.Bounds = b
		r.opts.Config.MaxTTL = maxTTL
		return nil
	}
	warnings, err = r.publish(ctx, next, reserved)
	if err == nil {
		r.opts.Bounds = b
		r.opts.Config.MaxTTL = maxTTL
	}
	return err
}

// ObserveGate accepts an authenticated snapshot only for the current binding.
// The plugin can independently expire a listener before the local timer runs.
func (r *GateRegistry) ObserveGate(generation uint64, update wire.GateUpdate) error {
	r.mu.Lock()
	e, ok := r.live[update.LeaseID]
	if !ok || e.LeaseGeneration != generation || e.LeaseRevision != update.LeaseRevision ||
		e.ListenPort != update.ListenPort || e.Target != update.Target || e.GateName != update.GateName {
		r.mu.Unlock()
		return ErrGeneration
	}
	e.ActiveConnections, e.Statistics = update.ActiveConnections, update.Counts
	e.Statistics.RejectedByCode = maps.Clone(update.Counts.RejectedByCode)
	switch update.State {
	case "open":
		r.live[update.LeaseID] = e
	case "expired", "closed":
		e.timer.Stop()
		e.State = update.State
		delete(r.live, update.LeaseID)
		r.retired[update.LeaseID] = true
		if update.State == "expired" {
			r.expired[update.LeaseID] = true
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

// Reset cancels local work after instance loss. The old generation can no
// longer be used to publish leases on a replacement child.
func (r *GateRegistry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetLocked()
}

func (r *GateRegistry) resetLocked() {
	for _, e := range r.live {
		e.timer.Stop()
	}
	clear(r.live)
	r.opts.Generation = 0
}

type gatePublishMeta struct {
	requestID string
	noGenCAS  bool
}
type gatePublishMetaKey struct{}

func withGatePublishMeta(ctx context.Context, meta gatePublishMeta) context.Context {
	return context.WithValue(ctx, gatePublishMetaKey{}, meta)
}

// PublishGates is the GateOptions.Publish adapter for a running manager.
// Preserve the current schedule and all unrelated policy and deadline fields.
func (m *Manager) PublishGates(ctx context.Context, generation uint64, denied []uint16, leases []wire.Lease) error {
	meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
	reqID := meta.requestID
	if reqID == "" {
		reqID = wire.NewID()
	}
	for {
		m.mu.Lock()
		state, plan := m.state.clone(), m.active
		m.mu.Unlock()
		gen := generation
		if meta.noGenCAS {
			gen = state.AuthGeneration
		} else if state.AuthGeneration != generation {
			return ErrGeneration
		}
		if state.Phase != "ready" || !state.Effective.Inbound {
			return ErrStopped
		}
		p := state.Policy
		p.Inbound.ActiveLeases = leases
		p.Inbound.DeniedTargets = denied
		err := m.apply(ctx, reqID, gen, p, policyChange{policy: plan, reduction: meta.noGenCAS, fromGate: true})
		if meta.noGenCAS && errors.Is(err, ErrGeneration) {
			continue
		}
		return err
	}
}
