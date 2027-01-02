package ipc

import (
	"context"
	"encoding/binary"
	"sync"
	"time"
)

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
}

func newServer(ctx context.Context, version string, b *bootstrap, node Backend, h Hooks) *Server {
	ctx, cancel := context.WithCancel(ctx)
	inst := encode(b.Instance[:])
	if b.Instance != [16]byte{} && h.OnBootstrap != nil {
		h.OnBootstrap(inst)
	}
	return &Server{ctx: ctx, stop: cancel, backend: node, hooks: h, spawn: time.Now(), sample: readClocks,
		boot: b, instance: inst, version: version,
		authState:   authState{nonces: map[string]time.Time{}, writes: map[string]*receipt{}, streams: map[string]bool{}},
		policyState: policyState{spent: map[string]bool{}, closed: map[string]bool{}, leases: map[string]leaseDeadline{}, leaseIDLimit: DefaultLeaseIDLimit}}
}

// check is called under mu before every admission and when asynchronous
// work returns. Cancellation is irreversible even if the clock recovers.
func (s *Server) check() (sample, string) {
	now := s.sample()
	if s.ctx.Err() != nil || s.closing {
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
		if id.State == "identity_mismatch" || id.State == "failed" || id.KeyExpiry != nil && *id.KeyExpiry <= uint64(now.UnixMilli()) || !id.Match && s.effective != (Capabilities{}) {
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
	if s.liveTimer != nil && !s.liveTimer.Stop() {
		s.stop()
		return false
	}
	s.live = end
	s.liveTimer = time.AfterFunc(end.mono.Sub(now.Time), s.stop)
	return true
}

func (s *Server) renew(a attempt, v Renew, now sample) (any, string) {
	if v.Generation != a.gen || v.Generation != s.gen {
		return nil, "generation_mismatch"
	}
	// The sequence is scoped to the instance. Policy rotation never resets it.
	challenge := binaryField(v.Challenge, 24)
	if v.Seq <= s.heartbeatSeq || challenge == nil || binary.BigEndian.Uint64(challenge) != v.Seq {
		return nil, "request_expired"
	}
	end, ok := (Deadline{v.TTL, v.End, a.first}).bound(now, lifetime)
	if !ok {
		return nil, "request_expired"
	}
	s.heartbeatSeq = v.Seq
	if !s.arm(end, now) {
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
