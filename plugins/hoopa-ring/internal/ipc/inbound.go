package ipc

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

var proofPattern = regexp.MustCompile("^[a-f0-9]{64}$")

func canonicalFQDN(name string) bool {
	return name != "" && dnsName(name) == name && strings.Count(name, ".") == 3 && strings.HasSuffix(name, ".ts.net")
}

// Never carry a service or TLS authorization across a node replacement.
type nodeBinding struct{ tailnet, node, key string }

func (id Identity) binding() nodeBinding {
	return nodeBinding{id.TailnetID, id.SelfStableID, id.NodeKeyHash}
}

func (id Identity) observed(now sample) bool {
	ms := uint64(now.UnixMilli())
	return id.Match && id.State == "running" && ValidStableID(id.TailnetID) && ValidStableID(id.SelfStableID) &&
		proofPattern.MatchString(id.NodeKeyHash) && id.IdentityObservedAtUnixMS != 0 &&
		id.IdentityObservedAtUnixMS <= ms+2000 && ms <= id.IdentityObservedAtUnixMS+5000
}

func (id Identity) permits(l Lease, now sample) bool {
	if l.Kind != "service" && l.Protocol != "https" {
		return true
	}
	return id.observed(now) && (l.Protocol != "https" || id.eligible(l.FQDN))
}

func (id Identity) eligible(name string) bool {
	suffix := dnsName(id.MagicDNSSuffix)
	return id.Match && canonicalFQDN(name) && strings.Count(suffix, ".") == 2 && strings.HasSuffix(name, "."+suffix) &&
		dnsName(id.DNSName) == name && slices.ContainsFunc(id.CertDomains, func(v string) bool { return dnsName(v) == name })
}

// ValidMetadata verifies the explicit v2 type discriminator and immutable
// proof bindings. No port number can imply TLS or a rolling grant.
func (l Lease) ValidMetadata() bool {
	switch l.Kind {
	case "gate":
		if l.ServiceID != "" || l.ServiceRevision != 0 || l.GrantSeq != 0 {
			return false
		}
	case "service":
		if !ValidStableID(l.ServiceID) || l.ServiceRevision == 0 || l.GrantSeq == 0 || l.GrantSeq != l.Revision {
			return false
		}
	default:
		return false
	}
	if l.Kind == "service" || l.Protocol == "https" {
		if !proofPattern.MatchString(l.TargetProof) {
			return false
		}
	} else if l.TargetProof != "" {
		return false
	}
	return l.Protocol == "tcp" && l.FQDN == "" || l.Protocol == "https" && canonicalFQDN(l.FQDN)
}

// Continues checks the logical grant. Callers must separately verify that
// the previous grant is still live and that all new time bounds are valid.
func (l Lease) Continues(prev Lease) bool {
	if !l.ValidMetadata() || !prev.ValidMetadata() || l.ID != prev.ID || l.Kind != prev.Kind || l.Protocol != prev.Protocol ||
		l.ServiceID != prev.ServiceID || l.ServiceRevision != prev.ServiceRevision || l.FQDN != prev.FQDN ||
		l.TargetProof != prev.TargetProof || l.Name != prev.Name || l.Listen != prev.Listen || l.Target != prev.Target || !reflect.DeepEqual(l.Sources, prev.Sources) {
		return false
	}
	if l.Revision == prev.Revision {
		return l.End <= prev.End
	}
	return l.Revision > prev.Revision && (l.Kind == "gate" || l.GrantSeq == prev.GrantSeq+1)
}

func localTarget(target string) (uint16, bool) {
	a, err := netip.ParseAddrPort(target)
	return a.Port(), err == nil && a.String() == target && a.Port() != 0 && (a.Addr().String() == "127.0.0.1" || a.Addr().String() == "::1")
}

// inboundControl runs only on an authenticated request under s.mu. The hook
// may enqueue work but cannot create an active lease. Activation still needs
// the normal policy transaction with a matching proof and a fresh generation.
func (s *Server) inboundControl(ctx context.Context, gen uint64, path string, q url.Values, raw []byte, now sample) (any, string) {
	var prepare *CertificateRequest
	var approved nodeBinding
	var prepBound cutoff
	switch path {
	case "/v2/inbound/inspect":
		var req InspectRequest
		if !decode(raw, &req) {
			return nil, "invalid_request"
		}
		if _, ok := localTarget(req.Target); !ok {
			return nil, "target_denied"
		}
	case "/v2/inbound/certificate":
		var req CertificateRequest
		if !decode(raw, &req) {
			return nil, "invalid_request"
		}
		switch req.Action {
		case "status":
			if !ValidStableID(req.OperationID) && !canonicalFQDN(req.FQDN) {
				return nil, "invalid_request"
			}
		case "cancel":
			if !ValidStableID(req.OperationID) {
				return nil, "invalid_request"
			}
		case "prepare":
			if !ValidStableID(req.OperationID) || !ValidStableID(req.LeaseID) || !proofPattern.MatchString(req.TargetProof) || !canonicalFQDN(req.FQDN) {
				return nil, "invalid_request"
			}
			if !s.started || s.logout || s.phase != "COMMITTED" || !s.effective.Inbound || s.active == nil {
				return nil, "capability_disabled"
			}
			if s.closed[req.LeaseID] {
				return nil, "lease_expired"
			}
			port, ok := localTarget(req.Target)
			p := s.active.policy
			if !ok || port == s.nodePort || p.Relay.Port != nil && port == *p.Relay.Port || slices.Contains(p.Inbound.Denied, port) ||
				slices.ContainsFunc(p.Inbound.Leases, func(l Lease) bool { return l.Listen == port }) {
				return nil, "target_denied"
			}
			id := s.backend.Identity()
			if !id.observed(now) || !id.eligible(req.FQDN) {
				return nil, "needs_login"
			}
			bound := s.active.limits[1].earlier(s.active.outer)
			remaining := bound.remaining(now)
			ms := uint64(now.UnixMilli())
			if req.NotAfterUnixMS <= ms || req.NotAfterUnixMS > ms+uint64((5*time.Minute).Milliseconds()) || req.NotAfterUnixMS > bound.utc || req.NotAfterUnixMS > ms+remaining+1 || id.KeyExpiry != nil && req.NotAfterUnixMS > *id.KeyExpiry {
				return nil, "lease_expired"
			}
			left := time.UnixMilli(int64(req.NotAfterUnixMS)).Sub(now.Time)
			if left <= 0 {
				return nil, "lease_expired"
			}
			prepBound = cutoff{now.boot + left, now.Add(left), req.NotAfterUnixMS}.earlier(bound)
			if prepBound.expired(now) {
				return nil, "lease_expired"
			}
			prepare = &req
			approved = id.binding()
		default:
			return nil, "invalid_request"
		}
	default:
		return nil, "invalid_request"
	}
	f := s.hooks.Control[path]
	if f == nil {
		return nil, "capability_disabled"
	}
	if prepare != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(int64(prepare.NotAfterUnixMS)))
		defer cancel()
	}
	s.mu.Unlock()
	result, code := f(ctx, gen, q, raw)
	s.mu.Lock()
	rejectCode := ""
	if gen != s.gen {
		rejectCode = "generation_mismatch"
	} else if at, check := s.check(); check != "" {
		rejectCode = check
	} else if prepare != nil {
		id := s.backend.Identity()
		if !s.effective.Inbound || id.binding() != approved || !id.observed(at) || !id.eligible(prepare.FQDN) {
			rejectCode = "capability_disabled"
		} else if prepBound.expired(at) {
			rejectCode = "request_expired"
		}
	}
	if rejectCode != "" {
		if prepare != nil && code == "" {
			cancelGen := s.gen
			if cancelRaw, err := json.Marshal(CertificateRequest{Action: "cancel", OperationID: prepare.OperationID}); err == nil {
				cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), ordinaryTimeout)
				s.mu.Unlock()
				_, _ = f(cancelCtx, cancelGen, nil, cancelRaw)
				cancel()
				s.mu.Lock()
			}
		}
		return nil, rejectCode
	}
	return result, code
}
