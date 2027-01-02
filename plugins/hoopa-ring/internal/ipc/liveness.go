package ipc

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrAdmissionFenced = errors.New("plugin_not_ready")
	ErrClockUntrusted  = errors.New("clock_untrusted")
	ErrDeadlineExpired = errors.New("request_expired")
	ErrWindowClosed    = errors.New("window_closed")
	ErrLeaseNotAllowed = errors.New("capability_disabled")
	ErrLeaseExpired    = errors.New("lease_expired")
	ErrTargetDenied    = errors.New("target_denied")
)

// NodeBinding identifies the exact Tailnet node identity (tailnet, stable
// node ID, and node key hash) bound to a service or HTTPS lease.
type NodeBinding struct {
	TailnetID    string
	SelfStableID string
	NodeKeyHash  string
}

// LeaseAdmission holds the immutable 3-clock cutoff and node-binding
// constraints for a single committed lease in AdmissionState.
type LeaseAdmission struct {
	Cutoff
	Kind                string
	Protocol            string
	FQDN                string
	RequiresTargetProof bool
	NodeBinding         NodeBinding
}

func leaseAdmissionFromDeadline(l leaseDeadline) LeaseAdmission {
	return LeaseAdmission{
		Cutoff:              l.end.public(),
		Kind:                l.lease.Kind,
		Protocol:            l.lease.Protocol,
		FQDN:                l.lease.FQDN,
		RequiresTargetProof: l.lease.TargetProof != "",
		NodeBinding: NodeBinding{
			TailnetID:    l.node.tailnet,
			SelfStableID: l.node.node,
			NodeKeyHash:  l.node.key,
		},
	}
}

type keyExpiryBound struct {
	utc    uint64
	cutoff Cutoff
}

// AdmissionState is an immutable, lock-free authorization snapshot published by
// Server whenever policy, liveness renewal, transition deadline, identity,
// clock anchor, or fence state changes.
type AdmissionState struct {
	Fenced             bool
	Started            bool
	EffectiveActive    bool
	EffectiveInbound   bool
	Committed          bool
	InstanceID         string
	Generation         uint64
	PolicyDeadline     Cutoff
	InboundDeadline    Cutoff
	AllowedLeases      map[string]LeaseAdmission
	LiveDeadline       Cutoff
	TransitionDeadline Cutoff
	IdentityValid      bool
	KeyExpiryUnixMS    uint64
	KeyExpiryDeadline  Cutoff
	First              ClockReading
	Last               ClockReading

	// Immutable snapshot of the activating grant while phase == "ACTIVATING".
	// Kept separate from AllowedLeases so Gates never admit traffic pre-commit,
	// while certificate.Activate can inherit IPC's original 3-clock lease bounds.
	activating        bool
	activatingGen     uint64
	activatingPolicy  Cutoff
	activatingInbound Cutoff
	activatingLeases  map[string]LeaseAdmission
}

type Server struct {
	mu                sync.Mutex // serializes authentication, admission, deadlines and fences
	ctx               context.Context
	stop              context.CancelFunc
	backend           Backend
	hooks             Hooks
	spawn             time.Time
	sample            func() sample
	clock             clock
	boot              *bootstrap
	version, instance string
	challengeConn     uint64
	challengeEnd      time.Time
	transcript        []byte
	confirmed         bool
	authState
	live, transition cutoff
	nodePort         uint16
	heartbeatSeq     uint64
	policyState
	starting, started, loggingIn, logout, closing bool
	liveTimer                                     *time.Timer

	admission atomic.Pointer[AdmissionState]
	keyExpiry atomic.Pointer[keyExpiryBound]
	fenced    atomic.Bool
	fenceCh   chan struct{}
	clockFn   atomic.Pointer[func() sample]
}

func newServer(ctx context.Context, version string, b *bootstrap, node Backend, h Hooks) *Server {
	ctx, cancel := context.WithCancel(ctx)
	inst := encode(b.Instance[:])
	if b.Instance != [16]byte{} && h.OnBootstrap != nil {
		h.OnBootstrap(inst)
	}
	s := &Server{ctx: ctx, backend: node, hooks: h, spawn: time.Now(), sample: readClocks,
		boot: b, instance: inst, version: version,
		fenceCh:     make(chan struct{}, 1),
		authState:   authState{nonces: map[string]time.Time{}, writes: map[string]*receipt{}, streams: map[string]bool{}},
		policyState: policyState{spent: map[string]bool{}, closed: map[string]bool{}, leases: map[string]leaseDeadline{}, leaseIDLimit: DefaultLeaseIDLimit}}
	s.stop = func() {
		s.fenceAtomic()
		cancel()
	}
	context.AfterFunc(ctx, s.fenceAtomic)
	s.publishAdmissionLocked(sample{})
	if h.OnServer != nil {
		h.OnServer(s)
	}
	return s
}

func (s *Server) fenceAtomic() {
	s.fenced.Store(true)
	for {
		cur := s.admission.Load()
		if cur != nil && cur.Fenced {
			return
		}
		var next AdmissionState
		if cur != nil {
			next = *cur
		}
		next.Fenced = true
		if s.admission.CompareAndSwap(cur, &next) {
			return
		}
	}
}

// notifyFence irreversibly fences this instance without acquiring s.mu.
func (s *Server) notifyFence() {
	s.fenceAtomic()
	select {
	case s.fenceCh <- struct{}{}:
	default:
	}
	if s.stop != nil {
		s.stop()
	}
}

// FenceClockFault irreversibly fences this server instance without acquiring
// s.mu when a data-plane component locally detects a clock failure, backward
// jump, or untrusted elapsed sample.
func (s *Server) FenceClockFault(_ error) {
	if s == nil {
		return
	}
	s.notifyFence()
}

// SetClock overrides the suspend-aware clock sampler used by the server and
// lock-free admission checks. Passing nil restores the default sampler.
func (s *Server) SetClock(fn func() (ClockReading, error)) {
	if s == nil {
		return
	}
	if fn == nil {
		s.clockFn.Store(nil)
		return
	}
	wrapped := func() sample {
		r, err := fn()
		if err != nil {
			return sample{}
		}
		return sample{Time: r.Time, boot: r.Boot}
	}
	s.clockFn.Store(&wrapped)
}

func (s *Server) readSample() sample {
	if fn := s.clockFn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	if s.sample != nil {
		return s.sample()
	}
	return readClocks()
}

func (s *Server) liveBackendIdentity() (Identity, bool) {
	if s.backend == nil {
		return Identity{}, false
	}
	if snap, ok := s.backend.(interface{ IdentitySnapshot() Identity }); ok {
		return snap.IdentitySnapshot(), true
	}
	return s.backend.Identity(), true
}

func earlierCutoff(a, b Cutoff) Cutoff {
	if !a.Active() {
		return b
	}
	if !b.Active() {
		return a
	}
	if b.Mono.Before(a.Mono) {
		a.Mono = b.Mono
	}
	if b.Boot < a.Boot {
		a.Boot = b.Boot
	}
	if b.UTC < a.UTC {
		a.UTC = b.UTC
	}
	return a
}

// observeKeyExpiry atomically binds a 3-clock cutoff for the earliest observed
// KeyExpiry so a subsequent sub-250ms masked suspend cannot extend it.
func (s *Server) observeKeyExpiry(utc uint64, now ClockReading) Cutoff {
	for {
		cur := s.keyExpiry.Load()
		if utc == 0 {
			if cur != nil {
				return cur.cutoff
			}
			return Cutoff{}
		}
		if cur != nil && cur.utc <= utc {
			return cur.cutoff
		}
		if now.Time.IsZero() || now.Time.UnixMilli() <= 0 || now.Boot < 0 {
			if cur != nil {
				return cur.cutoff
			}
			return Cutoff{}
		}
		clamped := min(utc, uint64(math.MaxInt64))
		ms := uint64(now.Time.UnixMilli())
		var cut Cutoff
		if ms >= clamped {
			cut = Cutoff{Boot: now.Boot, Mono: now.Time, UTC: clamped}
		} else {
			left := time.UnixMilli(int64(clamped)).Sub(now.Time)
			if left <= 0 {
				cut = Cutoff{Boot: now.Boot, Mono: now.Time, UTC: clamped}
			} else if now.Boot > math.MaxInt64-left {
				cut = Cutoff{Boot: math.MaxInt64, Mono: now.Time.Add(left), UTC: clamped}
			} else {
				cut = Cutoff{Boot: now.Boot + left, Mono: now.Time.Add(left), UTC: clamped}
			}
		}
		if cur != nil {
			cut = earlierCutoff(cut, cur.cutoff)
		}
		next := &keyExpiryBound{utc: clamped, cutoff: cut}
		if s.keyExpiry.CompareAndSwap(cur, next) {
			return cut
		}
	}
}

// publishAdmissionLocked builds and publishes an immutable AdmissionState.
// Caller must hold s.mu (except during construction in newServer).
func (s *Server) publishAdmissionLocked(now sample) {
	fenced := s.fenced.Load() || s.closing || s.logout || s.ctx.Err() != nil || !s.confirmed
	identityValid := !fenced
	var keyExpiry uint64
	var keyExpiryDeadline Cutoff
	if id, ok := s.liveBackendIdentity(); ok {
		if id.KeyExpiry != nil {
			keyExpiry = *id.KeyExpiry
		}
		keyExpiryDeadline = s.observeKeyExpiry(keyExpiry, now.reading())
		if s.started && !s.logout {
			if id.State == "identity_mismatch" || id.State == "failed" || id.State == "auth_logout" ||
				(!id.Match && s.effective != (Capabilities{})) ||
				(keyExpiry != 0 && !now.Time.IsZero() && uint64(now.UnixMilli()) >= keyExpiry) ||
				(keyExpiryDeadline.Active() && !now.Time.IsZero() && keyExpiryDeadline.Expired(now.reading())) {
				identityValid = false
			}
		} else if id.State == "identity_mismatch" || id.State == "failed" || id.State == "auth_logout" {
			identityValid = false
		}
	}
	var policyDeadline, inboundDeadline Cutoff
	if s.active != nil {
		policyDeadline = s.active.outer.public()
		inboundDeadline = s.active.limits[1].public()
	}
	var transitionDeadline Cutoff
	if !s.transition.mono.IsZero() {
		transitionDeadline = s.transition.public()
	}
	var allowedLeases map[string]LeaseAdmission
	if s.effective.Inbound && len(s.leases) > 0 {
		allowedLeases = make(map[string]LeaseAdmission, len(s.leases))
		for id, l := range s.leases {
			allowedLeases[id] = leaseAdmissionFromDeadline(l)
		}
	}
	var activating bool
	var activatingGen uint64
	var activatingPolicy, activatingInbound Cutoff
	var activatingLeases map[string]LeaseAdmission
	if s.phase == "ACTIVATING" && s.ready != nil {
		activating = true
		activatingGen = s.gen
		activatingPolicy = s.ready.outer.public()
		activatingInbound = s.ready.limits[1].public()
		if s.ready.policy.Inbound.Enabled && len(s.ready.leases) > 0 {
			activatingLeases = make(map[string]LeaseAdmission, len(s.ready.leases))
			for id, l := range s.ready.leases {
				activatingLeases[id] = leaseAdmissionFromDeadline(l)
			}
		}
	}
	st := &AdmissionState{
		Fenced:             fenced,
		Started:            s.started && !s.logout,
		EffectiveActive:    s.effective != (Capabilities{}),
		EffectiveInbound:   s.effective.Inbound,
		Committed:          s.phase == "COMMITTED",
		InstanceID:         s.instance,
		Generation:         s.gen,
		PolicyDeadline:     policyDeadline,
		InboundDeadline:    inboundDeadline,
		AllowedLeases:      allowedLeases,
		LiveDeadline:       s.live.public(),
		TransitionDeadline: transitionDeadline,
		IdentityValid:      identityValid,
		KeyExpiryUnixMS:    keyExpiry,
		KeyExpiryDeadline:  keyExpiryDeadline,
		First:              s.clock.origin.reading(),
		Last:               s.clock.last.reading(),
		activating:         activating,
		activatingGen:      activatingGen,
		activatingPolicy:   activatingPolicy,
		activatingInbound:  activatingInbound,
		activatingLeases:   activatingLeases,
	}
	s.admission.Store(st)
	if s.fenced.Load() && !st.Fenced {
		s.fenceAtomic()
	}
}

// AdmissionSnapshot returns the latest lock-free AdmissionState snapshot.
func (s *Server) AdmissionSnapshot() AdmissionState {
	if s == nil {
		return AdmissionState{Fenced: true}
	}
	st := s.admission.Load()
	if st == nil {
		return AdmissionState{Fenced: true}
	}
	out := *st
	if out.AllowedLeases != nil {
		out.AllowedLeases = maps.Clone(out.AllowedLeases)
	}
	out.activatingLeases = nil
	if s.fenced.Load() {
		out.Fenced = true
	}
	return out
}

// CheckAdmissionSample performs a pure lock-free read-only authorization check
// against the latest atomic AdmissionState and live backend identity without
// acquiring s.mu, returning the effective ClockReading adopted by the check
// (including any single fresh resample taken when now lagged or overlapped).
func (s *Server) CheckAdmissionSample(now ClockReading) (ClockReading, error) {
	return s.checkAdmission(now, "", false)
}

// CheckInboundAdmissionSample performs a pure lock-free read-only authorization
// check for inbound preparation (without requiring a committed lease ID in
// AllowedLeases). It enforces PolicyDeadline, EffectiveInbound,
// InboundDeadline, heartbeat/transition/key-expiry bounds, and live identity,
// returning the effective 3-clock inbound Cutoff and effective ClockReading.
func (s *Server) CheckInboundAdmissionSample(now ClockReading) (Cutoff, ClockReading, error) {
	state, eff, _, _, err := s.checkAdmissionBase(now, true)
	if err != nil {
		return Cutoff{}, ClockReading{}, err
	}
	if state.PolicyDeadline.Active() && state.PolicyDeadline.Expired(eff) {
		s.notifyFence()
		return Cutoff{}, ClockReading{}, ErrWindowClosed
	}
	if !state.EffectiveInbound {
		return Cutoff{}, ClockReading{}, ErrLeaseNotAllowed
	}
	if state.InboundDeadline.Active() && state.InboundDeadline.Expired(eff) {
		return Cutoff{}, ClockReading{}, ErrWindowClosed
	}
	cut := earlierCutoff(state.PolicyDeadline, state.InboundDeadline)
	if cut.Active() && cut.Expired(eff) {
		return Cutoff{}, ClockReading{}, ErrWindowClosed
	}
	return cut, eff, nil
}

// CheckAdmissionAt performs a pure lock-free read-only authorization check
// against the latest atomic AdmissionState and live backend identity without
// ever acquiring s.mu.
func (s *Server) CheckAdmissionAt(now ClockReading) error {
	_, err := s.checkAdmission(now, "", false)
	return err
}

// CheckAdmissionForLeaseSample performs a pure lock-free read-only authorization
// check for a specific committed lease ID against the latest atomic
// AdmissionState, its per-lease 3-clock cutoffs, and live backend identity
// (including node-key binding for leases requiring TargetProof) without
// acquiring s.mu, returning the effective ClockReading adopted by the check.
func (s *Server) CheckAdmissionForLeaseSample(leaseID string, now ClockReading) (ClockReading, error) {
	return s.checkAdmission(now, leaseID, true)
}

// CheckAdmissionForLease performs a pure lock-free read-only authorization
// check for a specific Gate lease ID against the latest atomic AdmissionState,
// its per-lease 3-clock cutoffs, and live backend identity without acquiring s.mu.
func (s *Server) CheckAdmissionForLease(leaseID string, now ClockReading) error {
	_, err := s.checkAdmission(now, leaseID, true)
	return err
}

// IsActivatingLease reports (lock-free) whether leaseID is part of the
// currently activating grant at generation gen.
func (s *Server) IsActivatingLease(gen uint64, leaseID string) bool {
	if s == nil || s.fenced.Load() {
		return false
	}
	state := s.admission.Load()
	if state == nil || state.Fenced || !state.activating || state.activatingGen != gen {
		return false
	}
	_, ok := state.activatingLeases[leaseID]
	return ok
}

// CheckActivatingLeaseSample verifies a lease being activated at generation gen
// (or already committed at gen) against IPC's original immutable 3-clock bounds
// and live backend identity, returning the effective 3-clock lease Cutoff and
// effective ClockReading.
func (s *Server) CheckActivatingLeaseSample(gen uint64, leaseID string, now ClockReading) (Cutoff, ClockReading, error) {
	state, eff, liveID, hasLiveID, err := s.checkAdmissionBase(now, true)
	if err != nil {
		return Cutoff{}, ClockReading{}, err
	}
	if state.Committed && state.Generation == gen {
		if state.PolicyDeadline.Active() && state.PolicyDeadline.Expired(eff) {
			s.notifyFence()
			return Cutoff{}, ClockReading{}, ErrWindowClosed
		}
		if !state.EffectiveInbound {
			return Cutoff{}, ClockReading{}, ErrLeaseNotAllowed
		}
		if state.InboundDeadline.Active() && state.InboundDeadline.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrWindowClosed
		}
		leaseAdm, ok := state.AllowedLeases[leaseID]
		if !ok {
			return Cutoff{}, ClockReading{}, ErrLeaseNotAllowed
		}
		if leaseAdm.Active() && leaseAdm.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrLeaseExpired
		}
		if err := verifyLeaseIdentity(leaseAdm, liveID, hasLiveID, eff); err != nil {
			return Cutoff{}, ClockReading{}, err
		}
		cut := earlierCutoff(state.PolicyDeadline, earlierCutoff(state.InboundDeadline, leaseAdm.Cutoff))
		if !cut.Active() || cut.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrLeaseExpired
		}
		return cut, eff, nil
	}
	if state.activating && state.activatingGen == gen {
		if state.activatingPolicy.Active() && state.activatingPolicy.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrWindowClosed
		}
		if state.activatingInbound.Active() && state.activatingInbound.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrWindowClosed
		}
		leaseAdm, ok := state.activatingLeases[leaseID]
		if !ok {
			return Cutoff{}, ClockReading{}, ErrLeaseNotAllowed
		}
		if leaseAdm.Active() && leaseAdm.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrLeaseExpired
		}
		if err := verifyLeaseIdentity(leaseAdm, liveID, hasLiveID, eff); err != nil {
			return Cutoff{}, ClockReading{}, err
		}
		cut := earlierCutoff(state.activatingPolicy, earlierCutoff(state.activatingInbound, leaseAdm.Cutoff))
		if !cut.Active() || cut.Expired(eff) {
			return Cutoff{}, ClockReading{}, ErrLeaseExpired
		}
		return cut, eff, nil
	}
	return Cutoff{}, ClockReading{}, ErrLeaseNotAllowed
}

func verifyLeaseIdentity(leaseAdm LeaseAdmission, liveID Identity, hasLiveID bool, now ClockReading) error {
	if !leaseAdm.RequiresTargetProof && leaseAdm.Kind != "service" && leaseAdm.Protocol != "https" {
		return nil
	}
	if !hasLiveID {
		return ErrTargetDenied
	}
	sNow := sample{Time: now.Time, boot: now.Boot}
	if !liveID.observed(sNow) {
		return ErrTargetDenied
	}
	if leaseAdm.RequiresTargetProof && liveID.binding() != (nodeBinding{
		tailnet: leaseAdm.NodeBinding.TailnetID,
		node:    leaseAdm.NodeBinding.SelfStableID,
		key:     leaseAdm.NodeBinding.NodeKeyHash,
	}) {
		return ErrTargetDenied
	}
	if leaseAdm.Protocol == "https" && !liveID.eligible(leaseAdm.FQDN) {
		return ErrTargetDenied
	}
	return nil
}

func (s *Server) checkAdmissionBase(now ClockReading, checkLease bool) (*AdmissionState, ClockReading, Identity, bool, error) {
	if s == nil || s.fenced.Load() {
		return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
	}
	state := s.admission.Load()
	if state == nil || state.Fenced {
		return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
	}
	if now.Time.IsZero() || now.Time.UnixMilli() <= 0 || now.Boot < 0 {
		s.notifyFence()
		return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
	}
	delayed := false
	if !state.Last.Time.IsZero() && !now.TrustedSince(state.Last) {
		if (state.Last.TrustedSince(now) || now.concurrentOverlap(state.Last)) &&
			(state.First.Time.IsZero() || now.TrustedSince(state.First) || state.First.TrustedSince(now) || now.concurrentOverlap(state.First)) {
			delayed = true
		} else {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
		}
	} else if !state.First.Time.IsZero() && !now.TrustedSince(state.First) {
		if state.First.TrustedSince(now) || now.concurrentOverlap(state.First) {
			delayed = true
		} else {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
		}
	}
	if delayed {
		fresh := s.readSample().reading()
		if fresh.Time.IsZero() || fresh.Time.UnixMilli() <= 0 || fresh.Boot < 0 {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
		}
		if !state.First.Time.IsZero() && !fresh.TrustedSince(state.First) {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
		}
		if !state.Last.Time.IsZero() && !fresh.TrustedSince(state.Last) {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
		}
		latest := s.admission.Load()
		if latest == nil || latest.Fenced || s.fenced.Load() {
			return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
		}
		eff := fresh
		if latest != state {
			if !latest.First.Time.IsZero() && !fresh.TrustedSince(latest.First) {
				s.notifyFence()
				return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
			}
			if !latest.Last.Time.IsZero() && !fresh.TrustedSince(latest.Last) {
				if latest.Last.TrustedSince(fresh) {
					if (!latest.First.Time.IsZero() && !latest.Last.TrustedSince(latest.First)) ||
						(!state.First.Time.IsZero() && !latest.Last.TrustedSince(state.First)) ||
						(!state.Last.Time.IsZero() && !latest.Last.TrustedSince(state.Last)) {
						s.notifyFence()
						return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
					}
					eff = latest.Last
				} else if !fresh.concurrentOverlap(latest.Last) {
					s.notifyFence()
					return nil, ClockReading{}, Identity{}, false, ErrClockUntrusted
				}
			}
			state = latest
		}
		now = eff
	}
	if !state.IdentityValid {
		s.notifyFence()
		return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
	}
	var liveKeyExpiry uint64
	liveID, hasLiveID := s.liveBackendIdentity()
	if hasLiveID {
		if liveID.State == "identity_mismatch" || liveID.State == "failed" || liveID.State == "auth_logout" {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
		}
		if state.Started && !liveID.Match && (state.EffectiveActive || state.EffectiveInbound || state.Committed || state.activating || checkLease) {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
		}
		if liveID.KeyExpiry != nil {
			liveKeyExpiry = *liveID.KeyExpiry
		}
	}
	effectiveKeyExpiry := state.KeyExpiryUnixMS
	if liveKeyExpiry != 0 && (effectiveKeyExpiry == 0 || liveKeyExpiry < effectiveKeyExpiry) {
		effectiveKeyExpiry = liveKeyExpiry
	}
	keyCut := state.KeyExpiryDeadline
	if effectiveKeyExpiry != 0 {
		if uint64(now.Time.UnixMilli()) >= effectiveKeyExpiry {
			s.notifyFence()
			return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
		}
		obsCut := s.observeKeyExpiry(effectiveKeyExpiry, now)
		keyCut = earlierCutoff(keyCut, obsCut)
	} else if obsCut := s.observeKeyExpiry(0, now); obsCut.Active() {
		keyCut = earlierCutoff(keyCut, obsCut)
	}
	if keyCut.Active() && keyCut.Expired(now) {
		s.notifyFence()
		return nil, ClockReading{}, Identity{}, false, ErrAdmissionFenced
	}
	if !state.LiveDeadline.Active() || state.LiveDeadline.Expired(now) {
		s.notifyFence()
		return nil, ClockReading{}, Identity{}, false, ErrDeadlineExpired
	}
	if state.TransitionDeadline.Active() && state.TransitionDeadline.Expired(now) {
		s.notifyFence()
		return nil, ClockReading{}, Identity{}, false, ErrDeadlineExpired
	}
	return state, now, liveID, hasLiveID, nil
}

func (s *Server) checkAdmission(now ClockReading, leaseID string, checkLease bool) (ClockReading, error) {
	state, eff, liveID, hasLiveID, err := s.checkAdmissionBase(now, checkLease)
	if err != nil {
		return ClockReading{}, err
	}
	if state.PolicyDeadline.Active() && state.PolicyDeadline.Expired(eff) {
		s.notifyFence()
		return ClockReading{}, ErrWindowClosed
	}
	if checkLease {
		if !state.EffectiveInbound {
			return ClockReading{}, ErrLeaseNotAllowed
		}
		if state.InboundDeadline.Active() && state.InboundDeadline.Expired(eff) {
			return ClockReading{}, ErrWindowClosed
		}
		leaseAdm, ok := state.AllowedLeases[leaseID]
		if !ok {
			return ClockReading{}, ErrLeaseNotAllowed
		}
		if leaseAdm.Active() && leaseAdm.Expired(eff) {
			return ClockReading{}, ErrLeaseExpired
		}
		if err := verifyLeaseIdentity(leaseAdm, liveID, hasLiveID, eff); err != nil {
			return ClockReading{}, err
		}
	}
	return eff, nil
}

// CheckAdmission samples the current suspend-aware clocks and runs the
// lock-free admission check without acquiring s.mu.
func (s *Server) CheckAdmission() error {
	if s == nil {
		return ErrAdmissionFenced
	}
	return s.CheckAdmissionAt(s.readSample().reading())
}

// check is called under mu before every admission and when asynchronous
// work returns. Cancellation is irreversible even if the clock recovers.
func (s *Server) check() (sample, string) {
	now := s.readSample()
	defer func() { s.publishAdmissionLocked(now) }()
	if s.ctx.Err() != nil || s.closing || s.fenced.Load() {
		return now, "plugin_not_ready"
	}
	if !s.clock.trust(now) {
		s.stop()
		return now, "clock_untrusted"
	}
	if !s.confirmed {
		if !now.Before(s.spawn.Add(5*time.Second)) || s.transcript != nil && !now.Before(s.challengeEnd) {
			s.stop()
			return now, "request_expired"
		}
		return now, ""
	}
	if s.live.expired(now) || !s.transition.mono.IsZero() && s.transition.expired(now) {
		s.stop()
		return now, "request_expired"
	}
	if s.started && !s.logout {
		id := s.backend.Identity()
		var keyExpiry uint64
		if id.KeyExpiry != nil {
			keyExpiry = *id.KeyExpiry
		}
		keyCut := s.observeKeyExpiry(keyExpiry, now.reading())
		if id.State == "identity_mismatch" || id.State == "failed" || id.State == "auth_logout" ||
			(keyExpiry != 0 && keyExpiry <= uint64(now.UnixMilli())) ||
			(keyCut.Active() && keyCut.Expired(now.reading())) ||
			!id.Match && s.effective != (Capabilities{}) {
			s.stop()
			return now, "plugin_not_ready"
		}
	}
	if !s.expire(now) {
		s.stop()
		return now, "window_closed"
	}
	return now, ""
}

func (s *Server) sweepReceipts(now time.Time) {
	for nonce, end := range s.nonces {
		if !now.Before(end) {
			delete(s.nonces, nonce)
		}
	}
	for id, r := range s.writes {
		if !now.Before(r.end) {
			delete(s.writes, id)
		}
	}
}

func (s *Server) monitor() {
	t := time.NewTicker(25 * time.Millisecond)
	defer t.Stop()
	var sweep time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.fenceCh:
			s.stop()
			return
		case <-s.hooks.Wake:
			s.Wake()
			return
		case <-t.C:
			s.mu.Lock()
			now, _ := s.check()
			if !now.Before(sweep) {
				s.sweepReceipts(now.Time)
				sweep = now.Add(time.Second)
			}
			s.mu.Unlock()
		}
	}
}

// A platform wake callback must fence the instance before reconciliation.
// The daemon starts a fresh instance after it revalidates durable policy.
func (s *Server) Wake() { s.stop() }

// This timer does not contend for mu with control work. A heartbeat that
// races the expiry callback cannot revive the instance.
func (s *Server) arm(end cutoff, now sample) bool {
	if s.ctx.Err() != nil || s.closing || s.fenced.Load() {
		s.stop()
		s.publishAdmissionLocked(now)
		return false
	}
	if s.liveTimer != nil && !s.liveTimer.Stop() {
		s.stop()
		s.publishAdmissionLocked(now)
		return false
	}
	s.live = end
	s.liveTimer = time.AfterFunc(end.mono.Sub(now.Time), s.stop)
	s.publishAdmissionLocked(now)
	return true
}

func (s *Server) renew(a attempt, v Renew, _ sample) (any, string) {
	fresh := s.readSample()
	if s.ctx.Err() != nil || s.closing || s.fenced.Load() {
		s.stop()
		s.publishAdmissionLocked(fresh)
		return nil, "plugin_not_ready"
	}
	if !s.clock.trust(fresh) {
		s.stop()
		s.publishAdmissionLocked(fresh)
		return nil, "clock_untrusted"
	}
	if s.live.expired(fresh) || (!s.transition.mono.IsZero() && s.transition.expired(fresh)) {
		s.stop()
		s.publishAdmissionLocked(fresh)
		return nil, "request_expired"
	}
	if v.Generation != a.gen || v.Generation != s.gen {
		return nil, "generation_mismatch"
	}
	// The sequence is scoped to the instance. Policy rotation never resets it.
	challenge := binaryField(v.Challenge, 24)
	if v.Seq <= s.heartbeatSeq || challenge == nil || binary.BigEndian.Uint64(challenge) != v.Seq {
		return nil, "request_expired"
	}
	end, ok := (Deadline{v.TTL, v.End, a.first}).bound(fresh, lifetime)
	if !ok {
		return nil, "request_expired"
	}
	s.heartbeatSeq = v.Seq
	if !s.arm(end, fresh) {
		return nil, "request_expired"
	}
	return object{"accepted_heartbeat_seq": v.Seq, "challenge": v.Challenge, "effective_not_after_unix_ms": end.utc}, ""
}
func applyStatusOverlay(st Status, ov StatusOverlay) Status {
	if st.BackendState != "needs_confirmation" && st.BackendState != "auth_login" {
		if ov.BackendState != "" && ov.BackendState != "unknown" {
			st.BackendState = ov.BackendState
		}
		if ov.KeyExpiry != nil || ov.KeyExpiryKnown {
			st.KeyExpiry = ov.KeyExpiry
		}
	}
	st.ObservationGeneration = ov.ObservationGeneration
	st.Connected = ov.Connected
	if ov.Control != nil {
		st.Control = *ov.Control
	}
	st.HomeDERP = ov.HomeDERP
	st.EventSeq = ov.EventSeq
	if ov.Observation != nil {
		st.Observation = *ov.Observation
	}
	if ov.Counts != nil {
		st.Counts = normalizeCounts(ov.Counts)
	}
	return st
}

func (s *Server) status(now sample) Status {
	id := s.backend.Identity()
	unknown := Evidence{Source: "unknown", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	var match *bool
	if id.Match || id.State == "identity_mismatch" || id.State == "needs_confirmation" {
		match = &id.Match
	}
	state := id.State
	if s.effective != (Capabilities{}) {
		state = "running"
	}
	st := Status{DNSName: id.DNSName, CertDomains: id.CertDomains, IdentityObservedAtUnixMS: id.IdentityObservedAtUnixMS,
		SelfStableID: id.SelfStableID, NodeKeyHash: id.NodeKeyHash, TailnetID: id.TailnetID, MagicDNSSuffix: id.MagicDNSSuffix,
		State: state, Desired: s.desired, Effective: s.effective, BackendState: id.State, Match: match,
		Control: unknown, Observation: unknown, KeyExpiry: id.KeyExpiry, Remaining: s.live.remaining(now), LoginRequired: id.State == "needs_login", Counts: counts()}
	if s.hooks.Status != nil {
		st = applyStatusOverlay(st, s.hooks.Status(now.Time))
	}
	return st
}
