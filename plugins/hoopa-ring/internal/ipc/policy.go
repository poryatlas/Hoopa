package ipc

import (
	"context"
	"net/netip"
)

// DefaultLeaseIDLimit bounds active, reserved, and closed lease IDs per instance.
const DefaultLeaseIDLimit = 65536

type leaseDeadline struct {
	lease      Lease
	node       nodeBinding
	end, limit cutoff
}
type grant struct {
	policy Policy
	outer  cutoff
	limits [4]cutoff
	leases map[string]leaseDeadline
}
type policyState struct {
	gen                uint64
	phase, hash        string
	effective, desired Capabilities
	ready, active      *grant
	leases             map[string]leaseDeadline
	closed, spent      map[string]bool
	leaseIDLimit       int
	leaseIDsSealed     bool
	cancel             context.CancelFunc
}

func (p Policy) vector() Capabilities {
	return Capabilities{p.Outbound.Enabled, p.Inbound.Enabled, p.Relay.Enabled}
}
func counts() map[string]uint64 {
	return map[string]uint64{"outbound_flows": 0, "gates": 0, "gate_flows": 0, "relay_sessions": 0}
}
func normalizeCounts(in map[string]uint64) map[string]uint64 {
	out := counts()
	for k := range out {
		out[k] = in[k]
	}
	return out
}
func bindings() object { return object{"listen_ports": []uint16{}, "relay_udp_port": nil} }

func (s *Server) advanceGeneration(gen uint64) {
	if gen > s.gen {
		s.gen = gen
		clear(s.spent)
	}
}

func (s *Server) closeLease(id string) {
	if _, live := s.leases[id]; live {
		delete(s.leases, id)
	} else if !s.closed[id] && len(s.closed)+len(s.leases) >= s.leaseIDLimit {
		// An explicit revoke can name an unseen ID. If its tombstone
		// cannot fit, permanently deny new lease IDs in this instance.
		s.leaseIDsSealed = true
		return
	}
	s.closed[id] = true
}

func (s *Server) leaseCapacity(g *grant) string {
	used := len(s.closed) + len(s.leases)
	for id := range g.leases {
		if _, live := s.leases[id]; !live {
			used++
			if s.leaseIDsSealed || used > s.leaseIDLimit {
				return "budget_exhausted"
			}
		}
	}
	return ""
}

func (s *Server) narrow(keep Capabilities, peers, ids []string) (RevokeOutcome, string) {
	old := s.effective
	s.effective = Capabilities{old.Outbound && keep.Outbound, old.Inbound && keep.Inbound, old.Relay && keep.Relay}
	if !s.effective.Inbound {
		for id := range s.leases {
			s.closeLease(id)
		}
	}
	for _, id := range ids {
		s.closeLease(id)
	}
	// Publish the narrowed authorization snapshot atomically BEFORE invoking
	// potentially blocking resource cleanup so affected Gates stop immediately.
	s.publishAdmissionLocked(s.clock.last)
	out := RevokeOutcome{Bindings: bindings(), RevokedCounts: counts(), RelayRevocation: &RelayRevocation{}}
	if r := s.hooks.Resources; r != nil {
		raw, code := r.Revoke(s.gen, s.effective, peers, ids)
		structured := false
		switch v := raw.(type) {
		case RevokeOutcome:
			out, structured = v, true
		case *RevokeOutcome:
			if v != nil {
				out, structured = *v, true
			}
		default:
			if raw != nil {
				out.Bindings = raw
			}
		}
		if out.Bindings == nil {
			out.Bindings = bindings()
		}
		out.RevokedCounts = normalizeCounts(out.RevokedCounts)
		if out.RelayRevocation == nil {
			out.RelayRevocation = &RelayRevocation{}
		}
		if code != "" {
			return out, code
		}
		if structured && old.Relay && !s.effective.Relay && !out.RelayRevocation.Confirmed() {
			return out, "revocation_unconfirmed"
		}
		return out, ""
	}
	return out, ""
}
func (s *Server) revoke(a attempt, v Revoke) (any, string) {
	return s.revokeLocked(a, v, false)
}
func (s *Server) revokeLocked(a attempt, v Revoke, deferStop bool) (any, string) {
	if v.Generation != a.gen || a.gen <= s.gen || s.logout {
		return nil, "generation_mismatch"
	}
	if a.hash != v.Hash {
		return nil, "policy_hash_mismatch"
	}
	if !normalizeIDs(&v.Peers, false) || !normalizeIDs(&v.Leases, false) {
		return nil, "invalid_request"
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.phase == "ACTIVATING" {
		// Activate may already have opened these listeners. Retire its
		// reserved IDs before an explicit revoke can use any remaining slots.
		for id := range s.ready.leases {
			if _, live := s.leases[id]; !live && !s.closed[id] {
				s.closeLease(id)
				v.Leases = append(v.Leases, id)
			}
		}
	}
	s.advanceGeneration(a.gen)
	s.hash, s.phase, s.ready = a.hash, "REVOKED", nil
	if v.Terminate {
		s.phase = "TERMINAL"
		v.Keep = Capabilities{}
	}
	outcome, code := s.narrow(v.Keep, v.Peers, v.Leases)
	if code != "" {
		s.closing = true
		if !deferStop {
			s.stop()
		}
		s.publishAdmissionLocked(s.clock.last)
		return nil, "revocation_unconfirmed"
	}
	s.desired = s.effective
	if s.effective == (Capabilities{}) {
		s.active = nil
	}
	s.publishAdmissionLocked(s.clock.last)
	return object{
		"effective":        s.effective,
		"policy_hash":      s.hash,
		"bindings":         outcome.Bindings,
		"revoked_counts":   outcome.RevokedCounts,
		"relay_revocation": outcome.RelayRevocation,
	}, ""
}

func (s *Server) validate(p Policy, now sample, issued uint64) (*grant, string) {
	id := s.backend.Identity()
	if s.logout || !s.started || !id.Match {
		return nil, "needs_login"
	}
	if p.Relay.Port != nil && *p.Relay.Port == s.nodePort {
		return nil, "port_conflict"
	}
	outer, ok := p.Deadline.bound(now, maxGrant)
	if !ok {
		return nil, "window_closed"
	}
	if s.active != nil && s.active.outer.utc == outer.utc {
		outer = outer.earlier(s.active.outer)
	}
	if id.KeyExpiry != nil {
		if outer.utc > *id.KeyExpiry {
			return nil, "window_closed"
		}
		if keyCut := s.observeKeyExpiry(*id.KeyExpiry, now.reading()); keyCut.Active() && keyCut.Expired(now.reading()) {
			return nil, "window_closed"
		}
	}
	g := &grant{policy: p, outer: outer, leases: map[string]leaseDeadline{}}
	for j, d := range []*Deadline{p.Outbound.Deadline, p.Inbound.Deadline, p.Relay.Deadline, p.Diagnostics.Deadline} {
		g.limits[j] = outer
		if d != nil {
			c, ok := d.bound(now, maxGrant)
			if !ok || d.End > p.Deadline.End || c.utc > outer.utc {
				return nil, "window_closed"
			}
			g.limits[j] = c.earlier(outer)
		}
		// Preserve the original boot and monotonic cutoffs when the
		// daemon rebinds an unchanged right across generations.
		if s.active != nil && s.active.limits[j].utc == g.limits[j].utc {
			g.limits[j] = g.limits[j].earlier(s.active.limits[j])
		}
	}
	for _, l := range p.Inbound.Leases {
		target, err := netip.ParseAddrPort(l.Target)
		if err != nil || target.Port() == s.nodePort || p.Relay.Port != nil && target.Port() == *p.Relay.Port {
			return nil, "target_denied"
		}
		if !id.permits(l, now) {
			return nil, "target_denied"
		}
		if s.closed[l.ID] {
			return nil, "lease_expired"
		}
		c, ok := (Deadline{l.TTL, l.End, issued}).bound(now, maxGrant)
		if !ok || l.End > g.limits[1].utc {
			return nil, "lease_expired"
		}
		limit := after(now, maxGrant)
		if prev, ok := s.leases[l.ID]; ok {
			if prev.end.expired(now) {
				return nil, "lease_expired"
			}
			if !l.Continues(prev.lease) || l.TargetProof != "" && prev.node != id.binding() {
				return nil, "revision_mismatch"
			}
			if l.Kind == "gate" || l.GrantSeq == prev.lease.GrantSeq {
				limit = prev.limit
				if l.End > limit.utc {
					return nil, "lease_expired"
				}
			}
			if l.Revision == prev.lease.Revision {
				c = c.earlier(prev.end)
			}
		} else if l.Revision != 1 {
			return nil, "revision_mismatch"
		}
		g.leases[l.ID] = leaseDeadline{lease: l, node: id.binding(), end: c.earlier(g.limits[1]).earlier(limit), limit: limit}
	}
	for id := range s.leases {
		if _, ok := g.leases[id]; !ok {
			return nil, "revision_mismatch"
		}
	}
	if p.Relay.Enabled && (s.hooks.Resources == nil || s.hooks.RelayGuard == nil || !s.hooks.RelayGuard()) {
		return nil, "relay_suspend_guard_unavailable"
	}
	if len(g.leases) > 0 && s.hooks.Resources == nil {
		return nil, "target_denied"
	}
	if code := s.leaseCapacity(g); code != "" {
		return nil, code
	}
	return g, ""
}
func (s *Server) fence(a attempt, g uint64, hash, phase string) string {
	if a.gen != g || g != s.gen || s.phase != phase || s.logout {
		return "generation_mismatch"
	}
	if a.hash != hash || hash != s.hash {
		return "policy_hash_mismatch"
	}
	return ""
}
func (s *Server) prepare(ctx context.Context, a attempt, v Prepare, now sample) (any, string) {
	if code := s.fence(a, v.Generation, v.Hash, "REVOKED"); code != "" {
		return nil, code
	}
	digest, err := PolicyHash(&v.Policy)
	if err != nil {
		return nil, err.Error()
	}
	if digest != v.Hash {
		return nil, "policy_hash_mismatch"
	}
	g, code := s.validate(v.Policy, now, a.first)
	if code != "" {
		return nil, code
	}
	if r := s.hooks.Resources; r != nil {
		ctx, s.cancel = context.WithCancel(ctx)
		s.phase = "PREPARING"
		s.mu.Unlock()
		code = r.Prepare(ctx, a.gen, v.Policy)
		s.mu.Lock()
		if a.gen != s.gen || s.phase != "PREPARING" {
			return nil, "generation_mismatch"
		}
		s.phase = "REVOKED"
		if code != "" {
			return nil, code
		}
		if ctx.Err() != nil {
			return nil, "operation_timeout"
		}
		if now, code = s.check(); code != "" {
			return nil, code
		}
		if code = s.current(g, now); code != "" {
			return nil, code
		}
	}
	s.ready, s.phase, s.desired = g, "READY", v.Policy.vector()
	return object{"state": "READY", "instance_id": s.instance, "auth_generation": s.gen, "policy_hash": s.hash, "prepared": s.desired, "deadline": v.Policy.Deadline}, ""
}
func (s *Server) current(g *grant, now sample) string {
	if g.policy.Relay.Enabled && (s.hooks.RelayGuard == nil || !s.hooks.RelayGuard()) {
		return "relay_suspend_guard_unavailable"
	}
	node := s.backend.Identity()
	if !node.Match {
		return "needs_login"
	}
	for _, c := range g.limits {
		if c.expired(now) {
			return "window_closed"
		}
	}
	for id, l := range g.leases {
		if !node.permits(l.lease, now) || l.lease.TargetProof != "" && l.node != node.binding() {
			return "target_denied"
		}
		if s.closed[id] || l.end.expired(now) {
			return "lease_expired"
		}
	}
	return s.leaseCapacity(g)
}
func (s *Server) commit(ctx context.Context, a attempt, v Commit, now sample) (any, string) {
	p := v.Permit
	if s.spent[p.ID] {
		return nil, "commit_permit_invalid"
	}
	if code := s.fence(a, v.Generation, v.Hash, "READY"); code != "" {
		return nil, code
	}
	expiry, ok := (Deadline{p.TTL, p.End, a.first}).bound(now, maxGrant)
	if !ok || binaryField(p.ID, 16) == nil || p.Instance != s.instance || p.Generation != s.gen || p.Hash != s.hash {
		return nil, "commit_permit_invalid"
	}
	g := s.ready
	if code := s.current(g, now); code != "" {
		return nil, code
	}
	// The ACTIVATING grant reserves its new IDs until commit or a higher
	// fence. While unlocked, expiry only moves live IDs to closed.
	s.spent[p.ID] = true
	s.phase = "ACTIVATING"
	s.publishAdmissionLocked(now)
	var evidence any = bindings()
	if r := s.hooks.Resources; r != nil {
		ctx, s.cancel = context.WithCancel(ctx)
		s.mu.Unlock()
		var code string
		evidence, code = r.Activate(ctx, a.gen, g.policy)
		s.mu.Lock()
		if a.gen != s.gen || s.phase != "ACTIVATING" {
			s.stop()
			return nil, "revocation_unconfirmed"
		}
		now, check := s.check()
		if code != "" || check != "" || s.current(g, now) != "" || ctx.Err() != nil || expiry.expired(now) {
			s.stop()
			return nil, "revocation_unconfirmed"
		}
	}
	s.active, s.ready, s.leases, s.phase = g, nil, g.leases, "COMMITTED"
	s.effective = g.policy.vector()
	s.transition = cutoff{}
	s.publishAdmissionLocked(now)
	policy := g.policy
	return object{"instance_id": s.instance, "auth_generation": s.gen, "policy_hash": s.hash, "effective": s.effective, "bindings": evidence, "deadline": policy.Deadline,
		"capability_deadlines": object{"outbound": policy.Outbound.Deadline, "inbound": policy.Inbound.Deadline, "relay": policy.Relay.Deadline}}, ""
}

func (s *Server) expire(now sample) bool {
	g := s.active
	if g == nil {
		return true
	}
	// The monitor and all forwarding checks run under the same admission
	// lock. Revoke resources even at the outer cutoff, before signalling
	// shutdown. Keep the same generation for surviving established flows.
	k := s.effective
	if g.outer.expired(now) {
		k = Capabilities{}
	}
	if g.limits[0].expired(now) {
		k.Outbound = false
	}
	if g.limits[1].expired(now) {
		k.Inbound = false
	}
	if g.limits[2].expired(now) {
		k.Relay = false
	}
	diagExpired := (g.policy.Diagnostics.Explicit || g.policy.Diagnostics.Background) && (!k.Outbound || g.limits[3].expired(now))
	if diagExpired {
		g.policy.Diagnostics.Explicit = false
		g.policy.Diagnostics.Background = false
	}
	var ids []string
	node := s.backend.Identity()
	for id, l := range s.leases {
		if l.end.expired(now) || !node.permits(l.lease, now) || l.lease.TargetProof != "" && l.node != node.binding() {
			ids = append(ids, id)
		}
	}
	if diagExpired && s.hooks.OnDiagnosticsExpired != nil {
		s.hooks.OnDiagnosticsExpired(s.gen)
	}
	if k != s.effective || len(ids) > 0 {
		if _, code := s.narrow(k, nil, ids); code != "" {
			s.publishAdmissionLocked(now)
			return false
		}
		if s.phase == "COMMITTED" {
			s.desired = s.effective
		}
		s.publishAdmissionLocked(now)
	}
	return k != (Capabilities{})
}
