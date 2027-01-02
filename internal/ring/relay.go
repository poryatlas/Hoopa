package ring

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

var (
	ErrRelaySuspendGuardUnavailable = errors.New("relay_suspend_guard_unavailable")
	ErrRelayUnavailable             = errors.New("relay_unavailable")
)

// RelayBinding identifies one committed service and its original socket.
// ServiceGeneration changes on every rebind, including reuse of a port.
type RelayBinding struct {
	InstanceID                        string
	AuthGeneration, ServiceGeneration uint64
	UDPPort                           uint16
}

type RelaySessionReader interface {
	RelaySessions(context.Context, uint64, wire.Page) (wire.RelaySessionsResponse, error)
}

var _ RelaySessionReader = (*wire.Client)(nil)

type RelayOptions struct {
	Binding  RelayBinding
	Reserved []uint16
	// GrantVerified represents the local Relay Grant for this generation.
	GrantVerified, GrantFresh, NodeAttrDisableRelayServer bool
	Monitor                                               platform.SleepMonitor

	// Bind completes the authenticated policy transaction. Seal closes
	// local admission synchronously before any potentially blocking IPC.
	Bind      func(context.Context, RelayBinding) error
	Seal      func()
	Revoke    func(context.Context, RelayBinding) (wire.RevokeResponse, error)
	ForceReap func(RelayBinding)
	OnWake    func()

	armRevocation       func(time.Time) *stopWatchdog
	forceReapByDeadline func(RelayBinding, time.Time)
	onIdleSample        func(RelayBinding, store.RingSuppression)

	Sessions RelaySessionReader
	Idle     *IdleTracker
	// Activity must cover all non-Relay business since the prior sample.
	Activity func() (EffectiveDecision, ActivitySnapshot)
	OnIdle   func(store.RingSuppression)
}

type RingRelayStatus struct {
	RelayBinding
	Configured                                       bool
	Authorized, Effective, Bound, Active             *bool
	RelayState                                       string
	ReportedUDPPort                                  *uint16
	ObservationGeneration                            uint64
	SampleAt, ObservedAt                             time.Time
	AllocatedCount                                   uint64
	BoundCount                                       *uint64 // only watch evidence includes both endpoints
	ActiveCount, PacketsTXDelta, OverlayBytesTXDelta *uint64
	DirectionalDeltas                                *wire.DirectionalDeltas
	BaselinePresent, Gap                             bool
	Freshness, Coverage                              string
	Revocation                                       wire.RelayRevocation
}

// A coordinator is single-use. Neither an old wake event nor a late sample
// can open a service. A new authorization needs a new coordinator.
type RelayCoordinator struct {
	opts                    RelayOptions
	mu                      sync.Mutex
	started, active, sealed bool
	bound                   bool
	cancel                  context.CancelFunc
	binding                 chan struct{}
	done                    chan struct{}
	revokeErr               error
	status                  RingRelayStatus

	sampling sync.Mutex
	baseline relaySampleBaseline
}

func NewRelayCoordinator(opts RelayOptions) *RelayCoordinator {
	opts.Reserved = cloneUint16s(opts.Reserved)
	status := RingRelayStatus{RelayBinding: opts.Binding, Configured: opts.Binding.UDPPort != 0, Freshness: "unknown", Coverage: "unknown"}
	return &RelayCoordinator{opts: opts, done: make(chan struct{}), status: status}
}

// Enable installs the inhibitor before Bind. ctx owns the service lifetime,
// including the monitor and the sampler, and must outlive the enable RPC.
func (r *RelayCoordinator) Enable(ctx context.Context) error {
	o := r.opts
	b := o.Binding
	switch {
	case b.UDPPort < 1024:
		return wire.ErrInvalidRequest
	case containsUint16(o.Reserved, b.UDPPort):
		return ErrReservedPort
	case b.InstanceID == "" || b.AuthGeneration == 0 || b.ServiceGeneration == 0:
		return ErrGeneration
	case o.Monitor == nil || !o.Monitor.Supported() || o.Seal == nil || o.Revoke == nil || o.ForceReap == nil && o.forceReapByDeadline == nil:
		return ErrRelaySuspendGuardUnavailable
	case !o.GrantVerified || !o.GrantFresh || o.NodeAttrDisableRelayServer:
		return ErrRelayUnavailable
	case o.Bind == nil || o.Idle != nil && (o.Activity == nil || o.Sessions == nil || o.OnIdle == nil && o.onIdleSample == nil):
		return ErrValidation
	}
	r.mu.Lock()
	if r.started || r.sealed {
		r.mu.Unlock()
		return ErrGeneration
	}
	r.started = true
	r.mu.Unlock()
	if err := o.Monitor.Start(ctx, r.Revoke, r.wake); err != nil || !o.Monitor.Supported() || ctx.Err() != nil {
		return ErrRelaySuspendGuardUnavailable
	}

	r.mu.Lock()
	if r.sealed {
		r.mu.Unlock()
		return ErrStopped
	}
	run, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.binding = make(chan struct{})
	r.mu.Unlock()
	err := o.Bind(run, b)
	r.mu.Lock()
	close(r.binding)
	r.active = err == nil && !r.sealed && run.Err() == nil && o.Monitor.Supported()
	active := r.active
	if active {
		r.bound = true
		r.status.Authorized, r.status.Effective, r.status.Bound = new(true), new(true), new(true)
	}
	r.mu.Unlock()
	if !active {
		if e := r.Revoke(context.Background()); e != nil {
			return e
		}
		if err != nil {
			return err
		}
		return ErrRelaySuspendGuardUnavailable
	}
	go r.run(run)
	return nil
}

func (r *RelayCoordinator) run(ctx context.Context) {
	ticker := time.NewTicker(RelaySampleInterval)
	defer ticker.Stop()
	for {
		if r.opts.Sessions != nil {
			_, _ = r.SampleOnce(ctx)
		}
		select {
		case <-ctx.Done():
			_ = r.Revoke(context.Background())
			return
		case <-ticker.C:
			if !r.opts.Monitor.Supported() {
				_ = r.Revoke(context.Background())
				return
			}
		}
	}
}

func (r *RelayCoordinator) wake() {
	// Fence even an unexpected wake without a preceding suspend notification.
	_ = r.Revoke(context.Background())
	if r.opts.OnWake != nil {
		r.opts.OnWake()
	}
}

// SetAuthGeneration updates the generation used for read-only session
// sampling after an unrelated non-Relay policy change keeps Relay active.
func (r *RelayCoordinator) SetAuthGeneration(gen uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.sealed && gen > r.status.AuthGeneration {
		r.status.AuthGeneration = gen
	}
}

// Sealed reports whether revocation or pre-sleep sealing has already begun.
func (r *RelayCoordinator) Sealed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sealed
}

// Finish seals a coordinator after the manager already executed the
// generation's PolicyRevoke (or aborted before Commit) so no duplicate
// revocation RPC is issued when the sampler goroutine stops.
func (r *RelayCoordinator) Finish(proof wire.RelayRevocation, err error) {
	r.mu.Lock()
	if r.sealed {
		r.mu.Unlock()
		return
	}
	r.sealed, r.active = true, false
	r.status = RingRelayStatus{
		RelayBinding: r.status.RelayBinding, Configured: r.status.Configured,
		Authorized: new(false), Coverage: "unknown", Freshness: "unknown",
		Revocation: cloneProof(proof),
	}
	if err == nil {
		r.status.Effective, r.status.Bound, r.status.Active = new(false), new(false), new(false)
	}
	r.revokeErr = err
	if r.cancel != nil {
		r.cancel()
	}
	close(r.done)
	r.mu.Unlock()
}
func (r *RelayCoordinator) Revocation() wire.RelayRevocation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return cloneProof(r.status.Revocation)
}

func relayCopy[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}

func cloneProof(p wire.RelayRevocation) wire.RelayRevocation {
	return wire.RelayRevocation{SessionsZero: relayCopy(p.SessionsZero), PrefsCleared: relayCopy(p.PrefsCleared), UDPReleased: relayCopy(p.UDPReleased)}
}

func (s RingRelayStatus) clone() RingRelayStatus {
	s.Authorized, s.Effective, s.Bound, s.Active = relayCopy(s.Authorized), relayCopy(s.Effective), relayCopy(s.Bound), relayCopy(s.Active)
	s.ReportedUDPPort, s.BoundCount, s.ActiveCount = relayCopy(s.ReportedUDPPort), relayCopy(s.BoundCount), relayCopy(s.ActiveCount)
	s.PacketsTXDelta, s.OverlayBytesTXDelta = relayCopy(s.PacketsTXDelta), relayCopy(s.OverlayBytesTXDelta)
	if d := s.DirectionalDeltas; d != nil {
		s.DirectionalDeltas = &wire.DirectionalDeltas{
			ClientAToBPacketsTXDelta: relayCopy(d.ClientAToBPacketsTXDelta), ClientAToBOverlayBytesTXDelta: relayCopy(d.ClientAToBOverlayBytesTXDelta),
			ClientBToAPacketsTXDelta: relayCopy(d.ClientBToAPacketsTXDelta), ClientBToAOverlayBytesTXDelta: relayCopy(d.ClientBToAOverlayBytesTXDelta),
		}
	}
	s.Revocation = cloneProof(s.Revocation)
	return s
}

// Status never takes a second sample or moves the idle baseline.
func (r *RelayCoordinator) Status() RingRelayStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status.clone()
	if !s.SampleAt.IsZero() && time.Since(s.SampleAt) > 15*time.Second {
		s.Freshness, s.Gap = "stale", true
	}
	return s
}

// Revoke is also the blocking pre-sleep callback. Concurrent callers can
// acknowledge suspend only after the original revocation has succeeded.
func (r *RelayCoordinator) Revoke(ctx context.Context) error {
	end := time.Now().Add(HardExitWatchdog)
	if limit, ok := ctx.Deadline(); ok {
		end = earlierEnd(end, limit)
	}
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	r.mu.Lock()
	if r.sealed {
		r.mu.Unlock()
		select {
		case <-r.done:
			return r.revokeErr
		case <-ctx.Done():
			return ErrUnconfirmed
		}
	}
	r.sealed, r.active = true, false
	r.status = RingRelayStatus{RelayBinding: r.status.RelayBinding, Configured: r.status.Configured, Authorized: new(false), Coverage: "unknown", Freshness: "unknown"}
	binding, b, o := r.binding, r.status.RelayBinding, r.opts
	if r.cancel != nil {
		r.cancel()
	}
	r.mu.Unlock()
	if o.armRevocation != nil {
		if watch := o.armRevocation(end); watch != nil {
			ctx = context.WithValue(ctx, stopWatchdogKey{}, watch)
		}
	}
	if o.Seal != nil {
		o.Seal()
	}
	if o.Idle != nil && o.armRevocation == nil {
		o.Idle.Observe(time.Time{}, EffectiveDecision{}, ActivitySnapshot{})
	}
	var proof wire.RelayRevocation
	var result error
	if binding != nil || o.armRevocation != nil {
		rawAck, err := boundedAny(ctx, func() (any, error) {
			if binding != nil {
				select {
				case <-binding:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return o.Revoke(ctx, b)
		})
		ack, _ := rawAck.(wire.RevokeResponse)
		proof = cloneProof(ack.RelayRevocation)
		// A manager-backed coordinator also handles sleep before the
		// first Commit. In that case the manager can prove that no Relay
		// grant was issued and still must confirm Shutdown and reap.
		if err != nil || ctx.Err() != nil || ack.Effective.Relay || ack.Bindings.RelayUDPPort != nil ||
			o.armRevocation == nil && !relayProofComplete(proof) {
			result = ErrUnconfirmed
			if o.forceReapByDeadline != nil {
				o.forceReapByDeadline(b, end)
			} else {
				o.ForceReap(b)
			}
		}
	}
	r.mu.Lock()
	r.status.Revocation, r.revokeErr = proof, result
	if result == nil {
		r.status.Effective, r.status.Bound, r.status.Active = new(false), new(false), new(false)
	}
	close(r.done)
	r.mu.Unlock()
	return result
}

// SampleOnce reads the authenticated, already differenced plugin report.
// There are no cumulative counters on this IPC. A null per-session delta
// signals a new session or counter reset and must never become idle zero.
func (r *RelayCoordinator) SampleOnce(ctx context.Context) (RingRelayStatus, error) {
	r.sampling.Lock()
	defer r.sampling.Unlock()
	r.mu.Lock()
	o, active, binding, baseline := r.opts, r.active, r.status.RelayBinding, r.baseline
	r.mu.Unlock()
	if !active || o.Sessions == nil {
		return RingRelayStatus{}, ErrStopped
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rawResp, err := boundedAny(ctx, func() (any, error) {
		return o.Sessions.RelaySessions(ctx, binding.AuthGeneration, wire.Page{Limit: 256})
	})
	resp, _ := rawResp.(wire.RelaySessionsResponse)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		resp = wire.RelaySessionsResponse{}
	}
	now := time.Now().UTC()
	s := baseline.observe(binding, resp, now)
	var d EffectiveDecision
	var a ActivitySnapshot
	if o.Idle != nil {
		d, a = o.Activity()
	}
	r.mu.Lock()
	if !r.active {
		r.mu.Unlock()
		return RingRelayStatus{}, ErrStopped
	}
	if r.status.RelayBinding != binding {
		r.mu.Unlock()
		return RingRelayStatus{}, ErrGeneration
	}
	r.baseline = baseline
	s.Configured, s.Authorized, s.Effective = true, new(true), new(true)
	if !s.Gap && s.ReportedUDPPort != nil && *s.ReportedUDPPort == s.UDPPort && r.bound {
		s.Bound = new(true)
	}
	if s.BaselinePresent {
		s.Active = new(*s.ActiveCount > 0)
	}
	// A debug port alone cannot prove OS socket ownership.
	r.status = s.clone()
	var idle bool
	var stop store.RingSuppression
	if o.Idle != nil {
		a.Relay = RelayActivitySample{
			InstanceID: s.InstanceID, ServiceGeneration: s.ServiceGeneration, SampledAt: s.SampleAt,
			BaselinePresent: s.BaselinePresent, Complete: s.Coverage == "complete" && s.Freshness == "fresh", Gap: s.Gap,
		}
		if s.BaselinePresent {
			a.Relay.ActiveSessions = *s.ActiveCount
			a.Relay.Packets = *s.PacketsTXDelta
			a.Relay.Bytes = *s.OverlayBytesTXDelta
		}
		a.Complete = a.Complete && d.Effective.Relay
		stop, idle = o.Idle.Observe(now, d, a)
	}
	r.mu.Unlock()
	if idle {
		if o.onIdleSample != nil {
			o.onIdleSample(binding, stop)
		} else {
			o.OnIdle(stop)
		}
	}
	return s, err
}

type relaySampleBaseline struct {
	lastSample, lastObservation time.Time
	observationGeneration       uint64
}

func (r *relaySampleBaseline) observe(binding RelayBinding, resp wire.RelaySessionsResponse, now time.Time) RingRelayStatus {
	s := RingRelayStatus{RelayBinding: binding, RelayState: resp.RelayState, ObservationGeneration: resp.ObservationGeneration,
		AllocatedCount: resp.SessionCount, ReportedUDPPort: resp.ReportedUDPPort, ObservedAt: now, Freshness: "unknown", Coverage: resp.Coverage}
	if s.Coverage == "" {
		s.Coverage = "unknown"
	}
	if resp.NextCursor != nil || resp.SessionCount > 256 || uint64(len(resp.Items)) != resp.SessionCount {
		s.Coverage = "partial"
	}
	if ms := resp.SampleAtUnixMS; ms != nil && *ms > 0 && *ms <= uint64(now.UnixMilli()) {
		s.SampleAt = time.UnixMilli(int64(*ms)).UTC()
		s.Freshness = "fresh"
		if now.Sub(s.SampleAt) > 15*time.Second {
			s.Freshness = "stale"
		}
	}
	prev := r.lastSample
	r.lastSample = time.Time{}
	if s.Freshness != "fresh" || s.Coverage != "complete" || s.ReportedUDPPort == nil || *s.ReportedUDPPort != s.UDPPort {
		s.Gap = true
		return s
	}
	s.Gap = !prev.IsZero() && (!s.SampleAt.After(prev) || s.SampleAt.Sub(prev) >= 2*RelaySampleInterval ||
		now.Sub(r.lastObservation) >= 2*RelaySampleInterval || s.ObservationGeneration < r.observationGeneration)
	r.lastSample, r.lastObservation, r.observationGeneration = s.SampleAt, now, s.ObservationGeneration
	if prev.IsZero() || s.Gap || resp.ActiveCount == nil {
		return s
	}
	if !s.aggregate(resp) {
		s.Gap = true
	}
	return s
}

func (s *RingRelayStatus) aggregate(resp wire.RelaySessionsResponse) bool {
	var active, packets, bytes uint64
	var directions [4]uint64
	haveDirections := true
	seen := make(map[string]bool, len(resp.Items))
	for _, item := range resp.Items {
		if item.SessionAlias == "" || seen[item.SessionAlias] || item.Active == nil || item.PacketsTXDelta == nil || item.OverlayBytesTXDelta == nil {
			return false
		}
		seen[item.SessionAlias] = true
		p, b := *item.PacketsTXDelta, *item.OverlayBytesTXDelta
		if *item.Active != (p != 0 || b != 0) || p > math.MaxUint64-packets || b > math.MaxUint64-bytes {
			return false
		}
		if *item.Active {
			active++
		}
		packets += p
		bytes += b
		d := item.DirectionalDeltas
		if d == nil {
			haveDirections = false
			continue
		}
		for i, v := range []*uint64{d.ClientAToBPacketsTXDelta, d.ClientAToBOverlayBytesTXDelta, d.ClientBToAPacketsTXDelta, d.ClientBToAOverlayBytesTXDelta} {
			if v == nil || *v > math.MaxUint64-directions[i] {
				return false
			}
			directions[i] += *v
		}
	}
	if active != *resp.ActiveCount {
		return false
	}
	if haveDirections {
		if directions[0] > packets || packets-directions[0] != directions[2] || directions[1] > bytes || bytes-directions[1] != directions[3] {
			return false
		}
		s.DirectionalDeltas = &wire.DirectionalDeltas{ClientAToBPacketsTXDelta: &directions[0], ClientAToBOverlayBytesTXDelta: &directions[1], ClientBToAPacketsTXDelta: &directions[2], ClientBToAOverlayBytesTXDelta: &directions[3]}
	}
	s.BaselinePresent = true
	s.ActiveCount, s.PacketsTXDelta, s.OverlayBytesTXDelta = &active, &packets, &bytes
	return true
}
