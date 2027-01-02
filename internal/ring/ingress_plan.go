package ring

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

var (
	ErrApprovalRequired   = errors.New("approval_required")
	ErrPlanExpired        = errors.New("plan_expired")
	ErrConfigUncommitted  = errors.New("config_uncommitted")
	ErrServicePersistence = errors.New("service_stop_not_durable")
	hostLabel             = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

type IngressApproval struct {
	RequestID               string    `json:"request_id"`
	PlanDigest              string    `json:"plan_digest"`
	ExpiresAt               time.Time `json:"expires_at"`
	ExpectedAuthGeneration  uint64    `json:"expected_auth_generation"`
	ExpectedServiceRevision uint64    `json:"expected_service_revision"`
	ConfirmLongLived        bool      `json:"confirm_long_lived"`
	ConfirmedFQDN           string    `json:"confirmed_fqdn"`
}

type IngressPlan struct {
	Kind                    string               `json:"kind"`
	Name                    string               `json:"name"`
	Protocol                string               `json:"protocol"`
	Port                    uint16               `json:"port"`
	Target                  string               `json:"target"`
	TargetProof             string               `json:"target_proof,omitempty"`
	TargetScope             string               `json:"target_scope"`
	Sources                 [3]wire.SourceFilter `json:"source_filters"`
	Resume                  string               `json:"resume,omitempty"`
	TTL                     string               `json:"ttl"`
	FQDN                    string               `json:"fqdn,omitempty"`
	PublicDisclosure        bool                 `json:"public_certificate_transparency"`
	ExpectedAuthGeneration  uint64               `json:"expected_auth_generation"`
	ExpectedServiceRevision uint64               `json:"expected_service_revision"`
	CommittedRevision       uint64               `json:"committed_revision"`
	Committed               bool                 `json:"committed"`
	Approved                bool                 `json:"approved"`
	Paused                  bool                 `json:"paused"`
	StopProtected           bool                 `json:"stop_protected"`
	Capabilities            wire.Capabilities    `json:"capabilities"`
	Authorization           string               `json:"authorization"`
	Deadline                time.Time            `json:"authorization_deadline,omitzero"`
	RotateAt                time.Time            `json:"rotate_at,omitzero"`
	ObservedAt              time.Time            `json:"observed_at,omitzero"`
	IdentityDigest          string               `json:"identity_digest,omitempty"`
	PolicyDigest            string               `json:"policy_digest,omitempty"`
	ExpiresAt               time.Time            `json:"expires_at,omitzero"`
	PlanDigest              string               `json:"plan_digest,omitempty"`
	Reason                  string               `json:"reason,omitempty"`
	policyDigestV1          string
	instance                string
	configDigest            string
	observation             ingressObservation
	ttl                     time.Duration
	rpc                     ingressTransport
}

type ingressTransport interface {
	Inspect(context.Context, uint64, wire.InspectRequest) (wire.InspectResponse, error)
	Certificate(context.Context, uint64, wire.CertificateRequest) (wire.CertificateResponse, error)
}

func (s *serialControlClient) Inspect(ctx context.Context, g uint64, req wire.InspectRequest) (wire.InspectResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.InspectResponse{}, err
	}
	defer s.release()
	return s.Client.Inspect(ctx, g, req)
}
func (s *serialControlClient) Certificate(ctx context.Context, g uint64, req wire.CertificateRequest) (wire.CertificateResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.CertificateResponse{}, err
	}
	defer s.release()
	return s.Client.Certificate(ctx, g, req)
}

func ingressID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func ingressDigest(v any) string {
	raw, _ := json.Marshal(v)
	return store.SHA256Hex(raw)
}

func serviceIdentityDigest(b store.RingTailnetBinding) string {
	return ingressDigest(b.Identity())
}

func eligibleDomain(s *wire.StatusResponse, suffix string) string {
	norm := func(d string) string { return strings.ToLower(strings.TrimSuffix(d, ".")) }
	name := norm(s.DNSName)
	label, ok := strings.CutSuffix(name, "."+suffix)
	certMatched := false
	for _, d := range s.CertDomains {
		if norm(d) == name {
			certMatched = true
			break
		}
	}
	if !ok || !hostLabel.MatchString(label) || !certMatched {
		return ""
	}
	return name
}

func (m *Manager) ServicePlan(ctx context.Context, name string) (IngressPlan, error) {
	return m.ingressPlan(ctx, name, nil, time.Time{})
}

func (m *Manager) GatePlan(ctx context.Context, req GateOpenRequest) (IngressPlan, error) {
	return m.ingressPlan(ctx, req.Name, &req, time.Time{})
}

func (m *Manager) ingressPlan(ctx context.Context, name string, gate *GateOpenRequest, expires time.Time) (IngressPlan, error) {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return IngressPlan{}, err
	}
	defer lock.Close()
	cfg, ok, err := store.LoadRingConfig(lock.Root())
	if err != nil || !gateName.MatchString(name) {
		return IngressPlan{}, ErrValidation
	}
	commit, err := m.loadRingCommit()
	if err != nil {
		return IngressPlan{}, ErrServicePersistence
	}
	p := IngressPlan{Name: name, Kind: "service", TargetScope: "current_listener", CommittedRevision: commit.Revision, configDigest: store.RingConfigDigest(cfg)}
	if gate != nil {
		p.Kind, p.Protocol = "gate", gate.Protocol
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.Protocol != "tcp" && p.Protocol != "https" {
			return p, ErrValidation
		}
	}
	fail := func(reason string) (IngressPlan, error) { p.Reason = reason; return p, nil }
	if !ok {
		if commit.Revision == 0 {
			return IngressPlan{}, ErrValidation
		}
		m.mu.Lock()
		p.ExpectedAuthGeneration = m.state.AuthGeneration
		if gate == nil {
			p.ExpectedServiceRevision = m.ingress.disk.Approvals[name].Revision
		}
		m.mu.Unlock()
		return fail("config_uncommitted")
	}
	p.Committed = commit.Revision > 0 && commit.Digest == p.configDigest
	in := cfg.Inbound
	var missingService, presetConflict bool
	if gate == nil {
		d, ok := in.Services[name]
		if !ok && p.Committed {
			return p, ErrLeaseNotFound
		}
		missingService = !ok
		p.Protocol, p.Port, p.Target, p.Resume, p.ttl = d.Protocol, d.Port, d.Target, d.Resume, in.MaxTTL
		p.Sources, err = gateFilters(in.RingSources, d.RingSources, store.RingSources{})
		p.PolicyDigest = store.RingServiceDigest(cfg, name)
		p.policyDigestV1 = store.RingServiceDigestV1(cfg, name)
	} else {
		p.Port, p.Target, p.ttl = gate.ListenPort, gate.Target, gate.TTL
		preset, exists := in.Presets[name]
		if exists {
			presetConflict = p.Port != 0 || p.Target != ""
			if !presetConflict {
				p.Port, p.Target = preset.Port, preset.Target
				if p.ttl == 0 {
					p.ttl = preset.TTL
				}
			}
		}
		if p.ttl == 0 {
			p.ttl = in.DefaultTTL
		}
		p.Sources, err = gateFilters(in.RingSources, preset.RingSources, gate.Invocation)
	}
	p.PublicDisclosure = p.Protocol == "https"
	if !missingService {
		if p.Protocol != "tcp" && p.Protocol != "https" {
			return p, ErrValidation
		}
		invalidShape := presetConflict || p.Port == 0 || p.ttl < time.Minute || p.ttl%time.Second != 0 || gate != nil && p.Target == ""
		if !p.Committed && (invalidShape || err != nil) {
			m.mu.Lock()
			p.ExpectedAuthGeneration = m.state.AuthGeneration
			if gate == nil {
				p.ExpectedServiceRevision = m.ingress.disk.Approvals[name].Revision
			}
			m.mu.Unlock()
			return fail("config_uncommitted")
		}
		if err != nil || invalidShape {
			return p, ErrValidation
		}
	}
	if gate != nil && p.Committed && conflictsDeclaration(in, name, p.Port, p.Target) {
		return p, ErrLeaseConflict
	}
	if !missingService {
		p.TTL = p.ttl.String()
	}
	m.mu.Lock()
	state, active, c := m.state.clone(), m.active, m.child
	identityUncertain := m.identityUncertain
	p.observation = m.ingressObservationLocked(p.configDigest, commit)
	app := m.ingress.disk.Approvals[name]
	blocked, ready := m.ingress.fault || m.ingress.revoking || m.ingress.disk.Pending != "", m.ingress.core.permitsIngress()
	p.StopProtected = m.closed || m.stopping > 0 || m.configFence != nil || state.Lockdown.Active || state.ManualStop.Active || state.PerCapabilityStops.Inbound.Active
	global := m.currentInboundConfigLocked(state.Policy).RingSources
	p.ExpectedAuthGeneration, p.instance, p.Capabilities = state.AuthGeneration, state.InstanceID, state.Effective
	if gate == nil {
		p.ExpectedServiceRevision, p.Paused, p.Approved = app.Revision, app.Paused, app.ID != ""
	}
	p.Authorization = "stopped"
	if state.Effective.Inbound {
		p.Deadline = m.bounds["inbound"].utc
		p.Authorization = "bounded"
		var now time.Time
		if active != nil {
			now = active.input.Now
		}
		if sample, err := m.clock.check(false); err == nil {
			now = sample.UTC
		}
		if active != nil {
			switch {
			case active.input.Session != nil || active.input.Inbound != nil || active.input.Limits.Session.Deadline.After(now) || active.input.Limits.Inbound.Deadline.After(now):
				p.Authorization = "manual"
			case active.decision.CurrentWindow != nil:
				p.Authorization = "window"
			default:
				p.Authorization = "continuous"
			}
			p.RotateAt = active.decision.RotateAt
		}
		if gate == nil && !missingService {
			var end uint64
			if !now.IsZero() {
				end = uint64(now.Add(min(p.ttl, in.MaxTTL)).UnixMilli())
			}
			for _, lease := range state.Inbound.ActiveLeases {
				if lease.Kind == "service" && lease.GateName == name {
					end = lease.NotAfterUnixMS
					break
				}
			}
			p.RotateAt = nextServiceRotateAt(end, state.Inbound.Deadline, in.MaxTTL, active)
		}
	}
	if c != nil {
		p.rpc, _ = c.PluginTransport.(ingressTransport)
	}
	m.mu.Unlock()
	if !p.Committed {
		if gate != nil {
			if _, err := ValidateGateTarget(p.Target, []uint16{}); err != nil {
				return fail("port_conflict")
			}
		}
		return fail("config_uncommitted")
	}
	ports := m.portReservationInput(cfg)
	ports.GateListenPorts = nil
	if containsUint16(ComputeDeniedTargets(ports), p.Port) {
		return fail("port_conflict")
	}
	ports.GateListenPorts = []uint16{p.Port}
	for _, l := range state.Inbound.ActiveLeases {
		if gate == nil && l.Kind == "service" && l.GateName == name {
			continue
		}
		if l.ListenPort == p.Port || l.GateName == name {
			return fail("port_conflict")
		}
		if ap, _ := netip.ParseAddrPort(l.Target); ap.Port() == p.Port {
			return fail("port_conflict")
		}
		ports.GateListenPorts = append(ports.GateListenPorts, l.ListenPort)
	}
	if len(ports.GateListenPorts) > 64 {
		return fail("port_conflict")
	}
	if _, err := ValidateGateTarget(p.Target, ComputeDeniedTargets(ports)); err != nil {
		return fail("port_conflict")
	}
	if blocked {
		return fail("persistence_unconfirmed")
	}
	if !ready {
		return fail("core_unverified")
	}
	if p.StopProtected || state.Phase != "ready" || !state.Effective.Inbound || p.rpc == nil || !state.Binding.Valid() ||
		!sourceFilterEqual(p.Sources[0], wire.SourceFilter{State: global.State(), Peers: global.AllowPeers, Tags: global.AllowTags}) {
		return fail("authorization_denied")
	}
	if identityUncertain || !state.IdentityAndDirectory.IdentityMatch {
		return fail("identity_unverified")
	}
	boundedCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	a, obs := m.Status(boundedCtx)
	if obs == nil || a.AuthGeneration != state.AuthGeneration || a.InstanceID != p.instance || obs.IdentityObservedAtUnixMS == 0 {
		return fail("identity_unverified")
	}
	p.IdentityDigest = serviceIdentityDigest(state.Binding)
	p.ObservedAt = time.UnixMilli(int64(obs.IdentityObservedAtUnixMS)).UTC()
	if obs.KeyExpiryAtUnixMS != nil && *obs.KeyExpiryAtUnixMS != 0 {
		p.Deadline = earlierEnd(p.Deadline, time.UnixMilli(int64(*obs.KeyExpiryAtUnixMS)).UTC())
	}
	if p.PublicDisclosure {
		p.FQDN = eligibleDomain(obs, state.Binding.MagicDNSSuffix)
		if p.FQDN == "" {
			return fail("domain_unavailable")
		}
	}
	inspect, err := p.rpc.Inspect(boundedCtx, p.ExpectedAuthGeneration, wire.InspectRequest{Target: p.Target})
	if err != nil || !store.IsSHA256(inspect.TargetProof) {
		return fail("waiting_target")
	}
	p.TargetProof = inspect.TargetProof
	m.mu.Lock()
	current := m.observationCurrentLocked(p.observation) && versionOf(app) == versionOf(m.ingress.disk.Approvals[name])
	m.mu.Unlock()
	if !current {
		return fail("authorization_denied")
	}
	sample, err := m.clock.check(false)
	if err != nil {
		return fail("clock_untrusted")
	}
	now := sample.UTC
	if p.ObservedAt.After(now.Add(ClockTolerance)) || now.Sub(p.ObservedAt) > 5*time.Second {
		return fail("identity_unverified")
	}
	maxEnd := earlierEnd(earlierEnd(now.Add(5*time.Minute), p.Deadline), p.ObservedAt.Add(5*time.Minute))
	if expires.IsZero() {
		expires = maxEnd.Truncate(time.Millisecond)
	}
	if expires.After(maxEnd) || !expires.After(now) {
		return fail("plan_expired")
	}
	p.ExpiresAt = expires.UTC()
	// Bind the plan to this daemon and this instance. Observation timestamps
	// can advance between reads, but each read must independently be fresh.
	unsigned := p
	unsigned.ObservedAt = time.Time{}
	if p.Kind == "service" {
		// Before publication, the estimated rotation advances with each read.
		unsigned.RotateAt = time.Time{}
	}
	mac := hmac.New(sha256.New, m.ingress.key[:])
	_ = json.NewEncoder(mac).Encode([]any{unsigned, p.instance, p.configDigest,
		p.observation.sequence, p.observation.coreVersion, p.observation.configEpoch, app.ID})
	p.PlanDigest = hex.EncodeToString(mac.Sum(nil))
	return p, nil
}

func (p IngressPlan) consent(a IngressApproval, first bool) error {
	if a.RequestID == "" || a.ExpiresAt.IsZero() || p.ExpectedAuthGeneration != a.ExpectedAuthGeneration || p.ExpectedServiceRevision != a.ExpectedServiceRevision {
		return ErrPlanExpired
	}
	if p.Reason == "config_uncommitted" {
		return ErrConfigUncommitted
	}
	if p.Reason != "" || p.PlanDigest == "" || !hmac.Equal([]byte(a.PlanDigest), []byte(p.PlanDigest)) {
		return ErrPlanExpired
	}
	if first && p.Kind == "service" && !a.ConfirmLongLived || first && p.Protocol == "https" && a.ConfirmedFQDN != p.FQDN {
		return ErrApprovalRequired
	}
	return nil
}

func conflictsDeclaration(in store.RingInboundConfig, name string, port uint16, target string) bool {
	addr, _ := netip.ParseAddrPort(target)
	for key, d := range in.Services {
		dst, _ := netip.ParseAddrPort(d.Target)
		if key == name || d.Port == port || addr.Port() == d.Port || dst.Port() == port {
			return true
		}
	}
	return false
}
