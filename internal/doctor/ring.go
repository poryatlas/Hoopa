package doctor

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

// ============================================================================
// Strongly Typed Ring Diagnostic Public DTOs (Control API v6 / data-model §6)
// ============================================================================

type RingEvidence struct {
	Source     string  `json:"source"`
	ObservedAt *string `json:"observed_at"`
	AgeMS      *uint64 `json:"age_ms"`
	Freshness  string  `json:"freshness"`
	Confidence string  `json:"confidence"`
	Coverage   string  `json:"coverage"`
}

type PortMappingEvidence struct {
	UPnP *bool `json:"upnp"`
	PMP  *bool `json:"pmp"`
	PCP  *bool `json:"pcp"`
}

type NATDTO struct {
	UDP                        *bool                `json:"udp"`
	UDPSendOK                  *bool                `json:"udp_send_ok"`
	IPv4                       *bool                `json:"ipv4"`
	IPv4SendOK                 *bool                `json:"ipv4_send_ok"`
	IPv6                       *bool                `json:"ipv6"`
	IPv6SendOK                 *bool                `json:"ipv6_send_ok"`
	MappingVariesByDestination *bool                `json:"mapping_varies_by_destination"`
	PortMapping                *PortMappingEvidence `json:"port_mapping"`
}

type DERPRegionDTO struct {
	ID          uint16       `json:"id"`
	Name        *string      `json:"name"`
	LatencyMS   *float64     `json:"latency_ms"`
	Metric      string       `json:"metric"`
	Observation RingEvidence `json:"observation"`
}

type NetcheckDTO struct {
	Source      string          `json:"source"`
	Observation RingEvidence    `json:"observation"`
	NAT         NATDTO          `json:"nat"`
	DERPRegions []DERPRegionDTO `json:"derp_regions"`
}

type RingPeerDTO struct {
	ID            string       `json:"id"`
	Alias         string       `json:"alias"`
	Online        *bool        `json:"online"`
	LastSeen      *string      `json:"last_seen"`
	HomeDERP      *uint16      `json:"home_derp"`
	Path          string       `json:"path"`
	RTTMS         *float64     `json:"rtt_ms"`
	BaselineRTTMS *float64     `json:"baseline_rtt_ms"`
	Observation   RingEvidence `json:"observation"`
}

type ProbeSampleDTO struct {
	Index      uint64   `json:"index"`
	Warmup     bool     `json:"warmup"`
	Result     string   `json:"result"`
	Path       string   `json:"path"`
	RTTMS      *float64 `json:"rtt_ms"`
	Region     *uint16  `json:"region"`
	Code       *string  `json:"code"`
	ObservedAt string   `json:"observed_at"`
}

type ProbeDTO struct {
	PeerAlias          string           `json:"peer_alias"`
	Method             string           `json:"method"`
	Samples            []ProbeSampleDTO `json:"samples"`
	Attempted          uint64           `json:"attempted"`
	Baseline           *RingPeerDTO     `json:"baseline"`
	StablePath         *string          `json:"stable_path"`
	ProbeInducedChange *bool            `json:"probe_induced_change"`
	P50MS              *float64         `json:"p50_ms"`
	JitterMS           *float64         `json:"jitter_ms"`
	Observation        RingEvidence     `json:"observation"`
}

type ObservedFacts struct {
	PreviousPath          *string  `json:"previous_path"`
	CurrentPath           *string  `json:"current_path"`
	Region                *uint16  `json:"region"`
	BaselineRTTMS         *float64 `json:"baseline_rtt_ms"`
	CurrentRTTMS          *float64 `json:"current_rtt_ms"`
	DeltaRTTMS            *float64 `json:"delta_rtt_ms"`
	DurationSec           *uint64  `json:"duration_sec"`
	KeyExpiryAt           *string  `json:"key_expiry_at"`
	KeyExpiryRemainingSec *int64   `json:"key_expiry_remaining_sec"`
	NAT                   *NATDTO  `json:"nat"`
	RelayActiveCount      *uint64  `json:"relay_active_count"`
	PeerAlias             *string  `json:"peer_alias"`
	Port                  *uint16  `json:"port"`
	Route                 *string  `json:"route"`
	ApplicationVerified   *bool    `json:"application_verified"`
}

type SignalVerdict struct {
	Status      string       `json:"status"` // "pass" | "fail" | "skipped" | "unknown"
	Code        *string      `json:"code"`
	Observation RingEvidence `json:"observation"`
}

type ClientPathVerdict struct {
	Status               string       `json:"status"` // "attributed" | "unknown" | "mismatch"
	State                string       `json:"state"`  // "ring" | "client_path_unknown" | "bypass"
	Code                 *string      `json:"code"`
	RouteRef             *string      `json:"route_ref"`
	CoreIdentityVerified *bool        `json:"core_identity_verified"`
	BridgeHit            *bool        `json:"bridge_hit"`
	TunnelStreamID       *string      `json:"tunnel_stream_id"`
	Observation          RingEvidence `json:"observation"`
}

type RouteDiagnosticEvidence struct {
	Route                string            `json:"route"`
	Ingress              SignalVerdict     `json:"ingress"`
	ClientPath           ClientPathVerdict `json:"client_path"`
	InvalidPortSelfCheck SignalVerdict     `json:"invalid_port_self_check"`
	TransportVerified    *bool             `json:"transport_verified"`
	ApplicationVerified  *bool             `json:"application_verified"`
	ApplicationOutcome   string            `json:"application_outcome"` // "verified" | "inconclusive_no_app_probe" | "failed" | "skipped"
}

type DiagnosticLayer struct {
	Level       string         `json:"level"`  // "L0".."L6" | "relay"
	Status      string         `json:"status"` // "executed" | "skipped" | "denied"
	Outcome     string         `json:"outcome"`
	Code        *string        `json:"code"`
	Observed    *ObservedFacts `json:"observed"`
	Observation RingEvidence   `json:"observation"`
}

type PossibleCause struct {
	Code        string  `json:"code"`
	Confidence  string  `json:"confidence"`
	EvidenceRef *string `json:"evidence_ref"`
}

type DiagnosticFinding struct {
	Code              string          `json:"code"`
	Severity          string          `json:"severity"`
	Confidence        string          `json:"confidence"`
	ScopeKind         string          `json:"scope_kind"` // "ring" | "ring_peer"
	ObservedAt        *string         `json:"observed_at"`
	Observed          *ObservedFacts  `json:"observed"`
	PossibleCauses    []PossibleCause `json:"possible_causes"`
	EvidenceRefs      []string        `json:"evidence_refs"`
	RecommendedAction string          `json:"recommended_action"`
}

type DegradationWarning struct {
	Code             string          `json:"code"`
	Severity         string          `json:"severity"`
	PeerAlias        *string         `json:"peer_alias"`
	PreviousPath     *string         `json:"previous_path"`
	CurrentPath      *string         `json:"current_path"`
	Region           *uint16         `json:"region"`
	BaselineRTTMS    *float64        `json:"baseline_rtt_ms"`
	CurrentRTTMS     *float64        `json:"current_rtt_ms"`
	DeltaRTTMS       *float64        `json:"delta_rtt_ms"`
	DurationSec      *uint64         `json:"duration_sec"`
	Confidence       string          `json:"confidence"`
	ObservedNAT      *NATDTO         `json:"observed_nat"`
	PossibleCauses   []PossibleCause `json:"possible_causes"`
	SuggestedCommand string          `json:"suggested_command"`
}

type RingDiagnosticReport struct {
	Layers        []DiagnosticLayer        `json:"layers"`
	Netcheck      *NetcheckDTO             `json:"netcheck"`
	Probe         *ProbeDTO                `json:"probe"`
	RouteEvidence *RouteDiagnosticEvidence `json:"route_evidence"`
	Findings      []DiagnosticFinding      `json:"findings"`
	Observation   RingEvidence             `json:"observation"`
}

// ============================================================================
// Diagnostic Permission Matrix (Control API v6 / data-model §6.4)
// ============================================================================

type DiagnosticPermissionInput struct {
	Effective           wire.Capabilities
	Lockdown            bool
	HasScheduleWindows  bool
	InScheduleWindow    bool
	ClockUntrusted      bool
	AuthUnavailable     bool
	IdentityUnverified  bool
	Revoking            bool
	AuthTransition      bool
	PluginReady         bool
	DiagnosticsPassive  bool
	ActiveProbesEnabled bool
}

type DiagnosticPermissions struct {
	Passive           bool
	PassivePropagated bool
	ExplicitActive    bool
	BackgroundActive  bool
	DenyCode          string
	CanReadPeerPaths  bool
	CanReadGateStats  bool
	CanReadRelayStats bool
}

// EvaluateDiagnosticPermissions applies the exact top-down security guard
// precedence from contracts/control-api-v6.md#diagnostic-permission-matrix.
// A manual override outside configured schedule windows enables business
// traffic only and NEVER enables active diagnostics.
func EvaluateDiagnosticPermissions(in DiagnosticPermissionInput) DiagnosticPermissions {
	p := DiagnosticPermissions{
		Passive:           true,
		PassivePropagated: in.DiagnosticsPassive,
	}
	switch {
	case in.Lockdown:
		p.DenyCode = "lockdown"
		return p
	case in.HasScheduleWindows && !in.InScheduleWindow:
		p.DenyCode = "window_closed"
		return p
	case in.ClockUntrusted:
		p.DenyCode = "clock_untrusted"
		return p
	case in.IdentityUnverified:
		p.DenyCode = "identity_mismatch"
		return p
	case in.AuthUnavailable || in.Revoking || in.AuthTransition || !in.PluginReady:
		p.DenyCode = "plugin_not_ready"
		return p
	}

	p.CanReadPeerPaths = in.Effective.Outbound
	p.CanReadGateStats = in.Effective.Inbound
	p.CanReadRelayStats = in.Effective.Relay

	if !in.Effective.Outbound {
		p.DenyCode = "capability_disabled"
		return p
	}
	p.ExplicitActive = true
	p.BackgroundActive = in.ActiveProbesEnabled
	return p
}

// ============================================================================
// Wire-to-Public Projection Helpers
// ============================================================================

func ProjectWireEvidence(in wire.PrivateEvidence, now time.Time) RingEvidence {
	out := RingEvidence{
		Source:     in.Source,
		Freshness:  in.Freshness,
		Confidence: in.Confidence,
		Coverage:   in.Coverage,
	}
	if out.Source == "" {
		out.Source = "cache"
	}
	if out.Freshness == "" {
		out.Freshness = "unknown"
	}
	if out.Confidence == "" {
		out.Confidence = "unknown"
	}
	if out.Coverage == "" {
		out.Coverage = "unknown"
	}
	if in.ObservedAtUnixMS != nil && *in.ObservedAtUnixMS > 0 {
		obs := time.UnixMilli(int64(*in.ObservedAtUnixMS)).UTC()
		out.ObservedAt = Ptr(obs.Format(time.RFC3339))
		if !now.Before(obs) {
			age := uint64(now.Sub(obs) / time.Millisecond)
			out.AgeMS = &age
		} else if in.AgeMS != nil {
			out.AgeMS = Ptr(*in.AgeMS)
		}
	} else if in.AgeMS != nil {
		out.AgeMS = Ptr(*in.AgeMS)
	}
	return out
}

func ProjectWireNAT(in wire.NAT) NATDTO {
	var pm *PortMappingEvidence
	if in.PortMapping != nil {
		pm = &PortMappingEvidence{
			UPnP: cloneBool(in.PortMapping.UPnP),
			PMP:  cloneBool(in.PortMapping.PMP),
			PCP:  cloneBool(in.PortMapping.PCP),
		}
	}
	return NATDTO{
		UDP:                        cloneBool(in.UDP),
		UDPSendOK:                  cloneBool(in.UDPSendOK),
		IPv4:                       cloneBool(in.IPv4),
		IPv4SendOK:                 cloneBool(in.IPv4SendOK),
		IPv6:                       cloneBool(in.IPv6),
		IPv6SendOK:                 cloneBool(in.IPv6SendOK),
		MappingVariesByDestination: cloneBool(in.MappingVariesByDestination),
		PortMapping:                pm,
	}
}

func ProjectWireNetcheck(in wire.NetcheckResponse, now time.Time) NetcheckDTO {
	obs := RingEvidence{
		Source:     in.Source,
		Freshness:  in.Freshness,
		Confidence: "high",
		Coverage:   "complete",
	}
	if in.Freshness == "" || in.Freshness == "unknown" {
		obs.Freshness = "unknown"
		obs.Confidence = "unknown"
		obs.Coverage = "unknown"
	}
	if in.ObservedAtUnixMS != nil && *in.ObservedAtUnixMS > 0 {
		at := time.UnixMilli(int64(*in.ObservedAtUnixMS)).UTC()
		obs.ObservedAt = Ptr(at.Format(time.RFC3339))
		if !now.Before(at) {
			age := uint64(now.Sub(at) / time.Millisecond)
			obs.AgeMS = &age
		} else if in.AgeMS != nil {
			obs.AgeMS = Ptr(*in.AgeMS)
		}
	} else if in.AgeMS != nil {
		obs.AgeMS = Ptr(*in.AgeMS)
	}
	regions := make([]DERPRegionDTO, 0, len(in.DERPRegions))
	for _, r := range in.DERPRegions {
		regions = append(regions, DERPRegionDTO{
			ID:          r.ID,
			Name:        cloneString(r.Name),
			LatencyMS:   cloneFloat64(r.LatencyMS),
			Metric:      r.Metric,
			Observation: ProjectWireEvidence(r.Observation, now),
		})
	}
	return NetcheckDTO{
		Source:      in.Source,
		Observation: obs,
		NAT:         ProjectWireNAT(in.NAT),
		DERPRegions: regions,
	}
}

func ProjectWirePeer(p wire.PeerSnapshot, now time.Time) RingPeerDTO {
	var lastSeen *string
	if p.LastSeenUnixMS != nil && *p.LastSeenUnixMS > 0 {
		lastSeen = Ptr(time.UnixMilli(int64(*p.LastSeenUnixMS)).UTC().Format(time.RFC3339))
	}
	return RingPeerDTO{
		ID:            p.PeerStableID,
		Alias:         p.Alias,
		Online:        cloneBool(p.Online),
		LastSeen:      lastSeen,
		HomeDERP:      cloneUint16(p.HomeDERP),
		Path:          p.Path,
		RTTMS:         cloneFloat64(p.RTTMS),
		BaselineRTTMS: cloneFloat64(p.BaselineRTTMS),
		Observation:   ProjectWireEvidence(p.Observation, now),
	}
}

// ProjectWirePing projects a private /v1/ping response into a public ProbeDTO,
// computing stable_path, p50_ms, and jitter_ms strictly from same-generation
// post-warmup successful samples.
func ProjectWirePing(peerAlias, method string, in wire.PingResponse, now time.Time) ProbeDTO {
	samples := make([]ProbeSampleDTO, 0, len(in.Samples))
	byPath := make(map[string][]float64)
	for _, s := range in.Samples {
		at := time.UnixMilli(int64(s.ObservedAtUnixMS)).UTC().Format(time.RFC3339)
		samples = append(samples, ProbeSampleDTO{
			Index:      s.Index,
			Warmup:     s.Warmup,
			Result:     s.Result,
			Path:       s.Path,
			RTTMS:      cloneFloat64(s.RTTMS),
			Region:     cloneUint16(s.Region),
			Code:       cloneString(s.Code),
			ObservedAt: at,
		})
		if !s.Warmup && s.Result == "ok" && s.Path != "" && s.Path != "unknown" && s.RTTMS != nil &&
			in.ObservationGeneration > 0 && s.ObservationGeneration == in.ObservationGeneration {
			byPath[s.Path] = append(byPath[s.Path], *s.RTTMS)
		}
	}
	var stable *string
	var p50, jitter *float64
	var best []float64
	var winner string
	for path, vals := range byPath {
		if len(vals) > len(best) {
			winner, best = path, vals
		} else if len(vals) == len(best) {
			winner = ""
		}
	}
	if winner != "" && len(best) >= 2 {
		stable = Ptr(winner)
		med := medianFloat64(best)
		minVal, maxVal := best[0], best[0]
		for _, v := range best[1:] {
			if v < minVal {
				minVal = v
			}
			if v > maxVal {
				maxVal = v
			}
		}
		jit := maxVal - minVal
		p50 = &med
		jitter = &jit
	}
	var base *RingPeerDTO
	if in.Baseline != nil {
		b := ProjectWirePeer(*in.Baseline, now)
		base = &b
		if peerAlias == "" {
			peerAlias = b.Alias
		}
	}
	return ProbeDTO{
		PeerAlias:          peerAlias,
		Method:             method,
		Samples:            samples,
		Attempted:          uint64(len(samples)),
		Baseline:           base,
		StablePath:         stable,
		ProbeInducedChange: cloneBool(in.ProbeInducedChange),
		P50MS:              p50,
		JitterMS:           jitter,
		Observation: RingEvidence{
			Source:     method,
			ObservedAt: Ptr(now.UTC().Format(time.RFC3339)),
			AgeMS:      Ptr(uint64(0)),
			Freshness:  "fresh",
			Confidence: "high",
			Coverage:   "complete",
		},
	}
}

// ============================================================================
// 15 Deterministic Root-Cause Rules (data-model §6.5)
// ============================================================================

type PolicyDenialEvidence struct {
	AuthGeneration uint64
	Code           string
	PeerAlias      string
	Port           uint16
}

type ACLRejectEvidence struct {
	ExplicitMatch bool
	PeerAlias     string
	Port          uint16
	Source        string // "debug_rejects" | "tsmp"
}

type GateFailureEvidence struct {
	LeaseID           string
	GateName          string
	State             string // must be "open"
	ListenPort        uint16
	AuthorizedSource  bool
	TargetFailures    uint64
	CorrelatedFailure bool
}

type RelayEvidence struct {
	Requested   bool
	Cause       string // "bind_failed" | "disabled_by_tailnet" | "grant_denied" | "udp_unreachable"
	ActiveCount *uint64
}

type PathTransitionEvidence struct {
	PeerAlias             string
	ObservationGeneration uint64
	PreviousPath          string
	CurrentPath           string
	ConfirmedSamples      int
	ActiveTraffic         bool
	Region                *uint16
	BaselineRTTMS         *float64
	CurrentRTTMS          *float64
	DurationSec           *uint64
}

type DERPRegionSlowSample struct {
	RegionID              uint16
	ObservationGeneration uint64
	BaselineSamples       int
	BaselineMS            float64
	CurrentMS             float64
	ObservedAt            time.Time
}

type PeerRTTHighEvidence struct {
	PeerAlias             string
	Path                  string
	ObservationGeneration uint64
	BaselineRTTs          []float64 // latest up to 20 successes on same path & gen, min 5
	RecentMedians         []float64 // 3 consecutive sampling medians over >=3 recent samples each
	RecentSampleCounts    []int     // sample counts for each recent median (>=3 each)
	ComparablePeersStable int       // number of unaffected comparable peers
}

type PeerOfflineEvidence struct {
	PeerAlias      string
	Online         *bool
	LastSeenUnixMS *uint64
	ProbeFailed    bool
	Path           string
}

type HandshakeStaleEvidence struct {
	PeerAlias           string
	Visible             bool
	Path                string
	BusinessActive      bool
	LastHandshakeUnixMS *uint64
}

// RootCauseInput bundles time-aligned, generation-tagged evidence evaluated by
// all 15 deterministic root-cause rules.
type RootCauseInput struct {
	Now                   time.Time
	AuthGeneration        uint64
	ObservationGeneration uint64
	HandshakeStaleWindow  time.Duration // defaults to 5m

	// Rule 14: plugin_identity_mismatch
	PluginIdentityMismatch bool
	PluginIdentityReason   string // checksum_mismatch | version_mismatch | ipc_identity_mismatch | generation_mismatch | tailnet_mismatch

	// Rule 12: hoopa_policy_denied
	PolicyDenial *PolicyDenialEvidence

	// Rule 11: tailnet_acl_reject
	ACLReject *ACLRejectEvidence

	// Rule 10: peer_service_refused
	PeerAlias     string
	PeerReachable bool
	TargetPort    uint16
	ProbeTCP      *wire.ProbeTCPResponse

	// Rule 13: gate_target_unreachable
	GateFailures []GateFailureEvidence

	// Rule 15: relay_unavailable
	Relay *RelayEvidence

	// Rule 9: control_disconnected
	BackendState       string
	ControlConnected   *bool
	ControlObservation wire.PrivateEvidence

	// Rule 4: peer_control_offline
	PeerOffline *PeerOfflineEvidence

	// Rule 5: handshake_stale
	HandshakeStale []HandshakeStaleEvidence

	// Rule 1: direct_to_derp
	PathDegradations []PathTransitionEvidence

	// Rules 2 & 3: udp_restricted & destination_dependent_nat
	NetcheckReports         []wire.NetcheckResponse
	ConfirmedDERPGeneration uint64

	// Rule 6: derp_regions_slow
	DERPRegionSamples []DERPRegionSlowSample

	// Rule 7: peer_rtt_high
	PeerRTTHigh []PeerRTTHighEvidence

	// Rule 8: node_key_expiring (always independent!)
	KeyExpiryAt *time.Time

	// L6 Route evidence (route_bypass)
	RouteEvidence *RouteDiagnosticEvidence
}

func findingPriority(code string) int {
	switch code {
	case "plugin_identity_mismatch":
		return 1
	case "hoopa_policy_denied":
		return 2
	case "tailnet_acl_reject":
		return 3
	case "peer_service_refused", "gate_target_unreachable", "relay_unavailable", "route_bypass":
		return 4
	case "control_disconnected", "peer_control_offline", "handshake_stale":
		return 5
	case "direct_to_derp", "udp_restricted", "destination_dependent_nat", "derp_regions_slow", "peer_rtt_high":
		return 6
	case "node_key_expiring":
		return 7 // Always independent; sorted after primary cause unless prioritized by severity.
	default:
		return 99
	}
}

// EvaluateRootCauses evaluates all 15 deterministic root-cause rules (plus L6
// route_bypass) enforcing strict same-observation_generation invariants and
// single-failure priority ordering while keeping node_key_expiring independent.
func EvaluateRootCauses(in RootCauseInput) []DiagnosticFinding {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.Format(time.RFC3339)
	hsWindow := in.HandshakeStaleWindow
	if hsWindow <= 0 {
		hsWindow = 5 * time.Minute
	}

	var findings []DiagnosticFinding

	// Rule 14: plugin_identity_mismatch (Priority 1)
	if in.PluginIdentityMismatch {
		reason := in.PluginIdentityReason
		if reason == "" {
			reason = "identity_check_failed"
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "plugin_identity_mismatch",
			Severity:          "critical",
			Confidence:        "high",
			ScopeKind:         "ring",
			ObservedAt:        &nowStr,
			Observed:          &ObservedFacts{},
			PossibleCauses:    []PossibleCause{{Code: reason, Confidence: "high", EvidenceRef: Ptr("L0:plugin_identity")}},
			EvidenceRefs:      []string{"L0:plugin_identity"},
			RecommendedAction: "hoopa deps check hoopa-ring --strict",
		})
	}

	// Rule 12: hoopa_policy_denied (Priority 2; requires current auth_generation)
	if in.PolicyDenial != nil && in.PolicyDenial.Code != "" &&
		in.PolicyDenial.AuthGeneration > 0 && in.PolicyDenial.AuthGeneration == in.AuthGeneration {
		scope := "ring"
		obs := &ObservedFacts{}
		if in.PolicyDenial.PeerAlias != "" {
			scope = "ring_peer"
			obs.PeerAlias = Ptr(sanitizeAlias(in.PolicyDenial.PeerAlias))
		}
		if in.PolicyDenial.Port > 0 {
			obs.Port = Ptr(in.PolicyDenial.Port)
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "hoopa_policy_denied",
			Severity:          "warning",
			Confidence:        "high",
			ScopeKind:         scope,
			ObservedAt:        &nowStr,
			Observed:          obs,
			PossibleCauses:    []PossibleCause{{Code: in.PolicyDenial.Code, Confidence: "high", EvidenceRef: Ptr("L0:policy")}},
			EvidenceRefs:      []string{"L0:policy"},
			RecommendedAction: "hoopa ring status",
		})
	}

	// Rule 11: tailnet_acl_reject (Priority 3; explicit matching reject only, never timeout alone)
	if in.ACLReject != nil && in.ACLReject.ExplicitMatch {
		obs := &ObservedFacts{}
		if in.ACLReject.PeerAlias != "" {
			obs.PeerAlias = Ptr(sanitizeAlias(in.ACLReject.PeerAlias))
		}
		if in.ACLReject.Port > 0 {
			obs.Port = Ptr(in.ACLReject.Port)
		}
		ref := "L4:tsmp_reject"
		if in.ACLReject.Source == "debug_rejects" {
			ref = "L4:debug_rejects"
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "tailnet_acl_reject",
			Severity:          "critical",
			Confidence:        "high",
			ScopeKind:         "ring_peer",
			ObservedAt:        &nowStr,
			Observed:          obs,
			PossibleCauses:    []PossibleCause{{Code: "tailnet_acl_or_grants_denied", Confidence: "high", EvidenceRef: &ref}},
			EvidenceRefs:      []string{ref},
			RecommendedAction: "hoopa ring doctor",
		})
	}

	// Rule 10: peer_service_refused (Priority 4; reachable peer + explicit TCP refused only)
	if in.ProbeTCP != nil && in.ProbeTCP.Outcome == "refused" && in.PeerReachable {
		obs := &ObservedFacts{}
		if in.PeerAlias != "" {
			obs.PeerAlias = Ptr(sanitizeAlias(in.PeerAlias))
		}
		if in.TargetPort > 0 {
			obs.Port = Ptr(in.TargetPort)
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "peer_service_refused",
			Severity:          "warning",
			Confidence:        "high",
			ScopeKind:         "ring_peer",
			ObservedAt:        &nowStr,
			Observed:          obs,
			PossibleCauses:    []PossibleCause{{Code: "remote_service_not_listening", Confidence: "high", EvidenceRef: Ptr("L5:probe_tcp")}},
			EvidenceRefs:      []string{"L5:probe_tcp"},
			RecommendedAction: "hoopa ring doctor",
		})
	}

	// Rule 13: gate_target_unreachable (Priority 4; confirmed live Gate + authorized source + target dial failure)
	for _, gf := range in.GateFailures {
		if gf.State == "open" && gf.AuthorizedSource && (gf.CorrelatedFailure || gf.TargetFailures > 0) {
			port := gf.ListenPort
			findings = append(findings, DiagnosticFinding{
				Code:              "gate_target_unreachable",
				Severity:          "warning",
				Confidence:        "high",
				ScopeKind:         "ring",
				ObservedAt:        &nowStr,
				Observed:          &ObservedFacts{Port: &port},
				PossibleCauses:    []PossibleCause{{Code: "local_gate_target_dial_failed", Confidence: "high", EvidenceRef: Ptr("gate:target_dial")}},
				EvidenceRefs:      []string{"gate:target_dial"},
				RecommendedAction: "hoopa ring audit",
			})
			break
		}
	}

	// Rule 15: relay_unavailable (Priority 4; requested + explicit positive cause only)
	if in.Relay != nil && in.Relay.Requested {
		switch in.Relay.Cause {
		case "bind_failed", "disabled_by_tailnet", "grant_denied", "udp_unreachable":
			findings = append(findings, DiagnosticFinding{
				Code:              "relay_unavailable",
				Severity:          "warning",
				Confidence:        "high",
				ScopeKind:         "ring",
				ObservedAt:        &nowStr,
				Observed:          &ObservedFacts{RelayActiveCount: cloneUint64(in.Relay.ActiveCount)},
				PossibleCauses:    []PossibleCause{{Code: in.Relay.Cause, Confidence: "high", EvidenceRef: Ptr("relay:status")}},
				EvidenceRefs:      []string{"relay:status"},
				RecommendedAction: "hoopa ring relay status",
			})
		}
	}

	// L6 Route Bypass (Priority 4)
	if in.RouteEvidence != nil && in.RouteEvidence.ClientPath.State == "bypass" {
		obs := &ObservedFacts{Route: Ptr(in.RouteEvidence.Route)}
		if in.PeerAlias != "" {
			obs.PeerAlias = Ptr(sanitizeAlias(in.PeerAlias))
		}
		if in.TargetPort > 0 {
			obs.Port = Ptr(in.TargetPort)
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "route_bypass",
			Severity:          "critical",
			Confidence:        "high",
			ScopeKind:         "ring",
			ObservedAt:        &nowStr,
			Observed:          obs,
			PossibleCauses:    []PossibleCause{{Code: "proxy_route_bypass", Confidence: "high", EvidenceRef: Ptr("L6:client_path")}},
			EvidenceRefs:      []string{"L6:client_path"},
			RecommendedAction: "hoopa doctor",
		})
	}

	// Rule 9: control_disconnected (Priority 5; Running + Self.Online==false + control health)
	controlDisconnected := in.BackendState == "Running" && in.ControlConnected != nil && !*in.ControlConnected &&
		in.ControlObservation.Confidence != "unknown" && in.ControlObservation.Freshness != "unknown"
	if controlDisconnected {
		findings = append(findings, DiagnosticFinding{
			Code:              "control_disconnected",
			Severity:          "critical",
			Confidence:        "high",
			ScopeKind:         "ring",
			ObservedAt:        &nowStr,
			Observed:          &ObservedFacts{},
			PossibleCauses:    []PossibleCause{{Code: "control_plane_unreachable", Confidence: "high", EvidenceRef: Ptr("L1:control")}},
			EvidenceRefs:      []string{"L1:control"},
			RecommendedAction: "hoopa ring doctor",
		})
	}

	// Rule 4: peer_control_offline (Priority 5; excluded when local control fault is proven)
	if !controlDisconnected && in.PeerOffline != nil &&
		in.PeerOffline.Online != nil && !*in.PeerOffline.Online &&
		in.PeerOffline.LastSeenUnixMS != nil && *in.PeerOffline.LastSeenUnixMS > 0 &&
		in.PeerOffline.ProbeFailed {
		obs := &ObservedFacts{PeerAlias: Ptr(sanitizeAlias(in.PeerOffline.PeerAlias))}
		if in.PeerOffline.Path != "" {
			obs.CurrentPath = Ptr(in.PeerOffline.Path)
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "peer_control_offline",
			Severity:          "warning",
			Confidence:        "high",
			ScopeKind:         "ring_peer",
			ObservedAt:        &nowStr,
			Observed:          obs,
			PossibleCauses:    []PossibleCause{{Code: "remote_control_offline", Confidence: "high", EvidenceRef: Ptr("L4:peer_status")}},
			EvidenceRefs:      []string{"L4:peer_status"},
			RecommendedAction: "hoopa ring peers",
		})
	}

	// Rule 5: handshake_stale (Priority 5; informational idle evidence only)
	for _, hs := range in.HandshakeStale {
		if !hs.Visible || hs.BusinessActive || hs.Path != "idle" || hs.LastHandshakeUnixMS == nil || *hs.LastHandshakeUnixMS == 0 {
			continue
		}
		lastHS := time.UnixMilli(int64(*hs.LastHandshakeUnixMS)).UTC()
		if !now.After(lastHS) || now.Sub(lastHS) <= hsWindow {
			continue
		}
		ageSec := uint64(now.Sub(lastHS) / time.Second)
		alias := sanitizeAlias(hs.PeerAlias)
		findings = append(findings, DiagnosticFinding{
			Code:              "handshake_stale",
			Severity:          "info",
			Confidence:        "high",
			ScopeKind:         "ring_peer",
			ObservedAt:        &nowStr,
			Observed:          &ObservedFacts{PeerAlias: &alias, CurrentPath: Ptr("idle"), DurationSec: &ageSec},
			PossibleCauses:    []PossibleCause{{Code: "idle_wireguard_session", Confidence: "high", EvidenceRef: Ptr("L4:handshake")}},
			EvidenceRefs:      []string{"L4:handshake"},
			RecommendedAction: fmt.Sprintf("hoopa ring ping %s", alias),
		})
	}

	// Rule 1: direct_to_derp (Priority 6; same observation_generation, confirmed DERP >= 2)
	for _, pd := range in.PathDegradations {
		if pd.ObservationGeneration == 0 {
			continue
		}
		if in.ObservationGeneration > 0 && pd.ObservationGeneration != in.ObservationGeneration {
			continue
		}
		if pd.PreviousPath != "direct" || pd.CurrentPath != "derp" || !pd.ActiveTraffic || pd.ConfirmedSamples < 2 {
			continue
		}
		alias := sanitizeAlias(pd.PeerAlias)
		obs := &ObservedFacts{
			PeerAlias:     &alias,
			PreviousPath:  Ptr("direct"),
			CurrentPath:   Ptr("derp"),
			Region:        cloneUint16(pd.Region),
			BaselineRTTMS: cloneFloat64(pd.BaselineRTTMS),
			CurrentRTTMS:  cloneFloat64(pd.CurrentRTTMS),
			DurationSec:   cloneUint64(pd.DurationSec),
		}
		if pd.BaselineRTTMS != nil && pd.CurrentRTTMS != nil {
			delta := *pd.CurrentRTTMS - *pd.BaselineRTTMS
			obs.DeltaRTTMS = &delta
		}
		findings = append(findings, DiagnosticFinding{
			Code:              "direct_to_derp",
			Severity:          "warning",
			Confidence:        "high",
			ScopeKind:         "ring_peer",
			ObservedAt:        &nowStr,
			Observed:          obs,
			PossibleCauses:    []PossibleCause{{Code: "direct_traversal_lost", Confidence: "medium", EvidenceRef: Ptr("L4:path_transition")}},
			EvidenceRefs:      []string{"L4:path_transition"},
			RecommendedAction: "hoopa ring netcheck",
		})
	}

	// Rules 2 & 3: udp_restricted & destination_dependent_nat (same observation_generation only!)
	udpFailByGen := make(map[uint64][]wire.NetcheckResponse)
	derpOKByGen := make(map[uint64]bool)
	destDepByGen := make(map[uint64][]wire.NetcheckResponse)
	if in.ConfirmedDERPGeneration > 0 {
		derpOKByGen[in.ConfirmedDERPGeneration] = true
	}
	for _, rep := range in.NetcheckReports {
		if rep.ObservationGeneration == 0 || rep.Freshness != "fresh" {
			continue
		}
		if in.ObservationGeneration > 0 && rep.ObservationGeneration != in.ObservationGeneration {
			continue
		}
		for _, reg := range rep.DERPRegions {
			if reg.LatencyMS != nil && *reg.LatencyMS >= 0 {
				derpOKByGen[rep.ObservationGeneration] = true
				break
			}
		}
		if rep.NAT.UDP != nil && !*rep.NAT.UDP {
			udpFailByGen[rep.ObservationGeneration] = append(udpFailByGen[rep.ObservationGeneration], rep)
		}
		if rep.NAT.MappingVariesByDestination != nil && *rep.NAT.MappingVariesByDestination {
			destDepByGen[rep.ObservationGeneration] = append(destDepByGen[rep.ObservationGeneration], rep)
		}
	}
	for _, gen := range sortedKeys(udpFailByGen) {
		reps := udpFailByGen[gen]
		if len(reps) >= 2 && derpOKByGen[gen] {
			nat := ProjectWireNAT(reps[len(reps)-1].NAT)
			findings = append(findings, DiagnosticFinding{
				Code:              "udp_restricted",
				Severity:          "warning",
				Confidence:        "medium",
				ScopeKind:         "ring",
				ObservedAt:        &nowStr,
				Observed:          &ObservedFacts{NAT: &nat},
				PossibleCauses:    []PossibleCause{{Code: "access_network_udp_blocked", Confidence: "medium", EvidenceRef: Ptr("L3:netcheck")}},
				EvidenceRefs:      []string{"L3:netcheck"},
				RecommendedAction: "hoopa ring netcheck --standalone",
			})
			break
		}
	}
	for _, gen := range sortedKeys(destDepByGen) {
		reps := destDepByGen[gen]
		if len(reps) >= 2 {
			nat := ProjectWireNAT(reps[len(reps)-1].NAT)
			findings = append(findings, DiagnosticFinding{
				Code:              "destination_dependent_nat",
				Severity:          "warning",
				Confidence:        "high",
				ScopeKind:         "ring",
				ObservedAt:        &nowStr,
				Observed:          &ObservedFacts{NAT: &nat},
				PossibleCauses:    []PossibleCause{{Code: "symmetric_nat_traversal_impact", Confidence: "low", EvidenceRef: Ptr("L3:netcheck")}},
				EvidenceRefs:      []string{"L3:netcheck"},
				RecommendedAction: "hoopa ring netcheck --standalone",
			})
			break
		}
	}

	// Rule 6: derp_regions_slow (Priority 6; >=3 regions in SAME observation_generation
	// with >=5 baseline samples each rising >=2x AND >=+50ms within same 5m window!)
	if f, ok := evaluateDERPRegionsSlow(in.DERPRegionSamples, in.ObservationGeneration, now, nowStr); ok {
		findings = append(findings, f)
	}

	// Rule 7: peer_rtt_high (Priority 6; same path & observation_generation,
	// >=5 baseline samples, 3 consecutive recent medians over >=3 samples each >=2x and >=+50ms)
	for _, pr := range in.PeerRTTHigh {
		if pr.ObservationGeneration == 0 || pr.Path == "" || pr.Path == "unknown" || pr.Path == "idle" {
			continue
		}
		if in.ObservationGeneration > 0 && pr.ObservationGeneration != in.ObservationGeneration {
			continue
		}
		if len(pr.BaselineRTTs) < 5 || len(pr.RecentMedians) < 3 {
			continue
		}
		baseWindow := pr.BaselineRTTs
		if len(baseWindow) > 20 {
			baseWindow = baseWindow[len(baseWindow)-20:]
		}
		baseline := medianFloat64(baseWindow)
		if baseline <= 0 {
			continue
		}
		last3 := pr.RecentMedians[len(pr.RecentMedians)-3:]
		sustained := true
		for i, med := range last3 {
			if len(pr.RecentSampleCounts) > 0 {
				idx := len(pr.RecentSampleCounts) - 3 + i
				if idx < 0 || pr.RecentSampleCounts[idx] < 3 {
					sustained = false
					break
				}
			}
			if med < 2*baseline || med-baseline < 50.0 {
				sustained = false
				break
			}
		}
		if !sustained {
			continue
		}
		latest := last3[len(last3)-1]
		delta := latest - baseline
		alias := sanitizeAlias(pr.PeerAlias)
		conf := "medium"
		cause := PossibleCause{Code: "measured_rtt_increase_unattributed", Confidence: "low", EvidenceRef: Ptr("L4:rtt")}
		if pr.ComparablePeersStable > 0 {
			conf = "high"
			cause = PossibleCause{Code: "peer_specific_link_degradation", Confidence: "high", EvidenceRef: Ptr("L4:rtt")}
		}
		findings = append(findings, DiagnosticFinding{
			Code:       "peer_rtt_high",
			Severity:   "warning",
			Confidence: conf,
			ScopeKind:  "ring_peer",
			ObservedAt: &nowStr,
			Observed: &ObservedFacts{
				PeerAlias:     &alias,
				CurrentPath:   Ptr(pr.Path),
				BaselineRTTMS: &baseline,
				CurrentRTTMS:  &latest,
				DeltaRTTMS:    &delta,
			},
			PossibleCauses:    []PossibleCause{cause},
			EvidenceRefs:      []string{"L4:rtt"},
			RecommendedAction: fmt.Sprintf("hoopa ring ping %s", alias),
		})
	}

	// Rule 8: node_key_expiring (INDEPENDENT — always evaluated from real Self.KeyExpiry!)
	if in.KeyExpiryAt != nil && !in.KeyExpiryAt.IsZero() {
		exp := in.KeyExpiryAt.UTC()
		rem := exp.Sub(now)
		remSec := int64(rem / time.Second)
		expStr := exp.Format(time.RFC3339)
		var sev, causeCode string
		switch {
		case rem <= 0:
			sev, causeCode = "critical", "node_key_expired"
		case rem <= 24*time.Hour:
			sev, causeCode = "critical", "key_expiry_within_1d"
		case rem <= 72*time.Hour:
			sev, causeCode = "warning", "key_expiry_within_3d"
		case rem <= 7*24*time.Hour:
			sev, causeCode = "info", "key_expiry_within_7d"
		}
		if sev != "" {
			findings = append(findings, DiagnosticFinding{
				Code:       "node_key_expiring",
				Severity:   sev,
				Confidence: "high",
				ScopeKind:  "ring",
				ObservedAt: &nowStr,
				Observed: &ObservedFacts{
					KeyExpiryAt:           &expStr,
					KeyExpiryRemainingSec: &remSec,
				},
				PossibleCauses:    []PossibleCause{{Code: causeCode, Confidence: "high", EvidenceRef: Ptr("L1:key_expiry")}},
				EvidenceRefs:      []string{"L1:key_expiry"},
				RecommendedAction: "hoopa ring login",
			})
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if pa, pb := findingPriority(a.Code), findingPriority(b.Code); pa != pb {
			return pa < pb
		}
		return a.Code < b.Code
	})
	return findings
}

func evaluateDERPRegionsSlow(samples []DERPRegionSlowSample, currentGen uint64, now time.Time, nowStr string) (DiagnosticFinding, bool) {
	byGen := make(map[uint64][]DERPRegionSlowSample)
	for _, s := range samples {
		if s.RegionID == 0 || s.ObservationGeneration == 0 || s.BaselineSamples < 5 || s.BaselineMS <= 0 {
			continue
		}
		if currentGen > 0 && s.ObservationGeneration != currentGen {
			continue
		}
		if s.ObservedAt.IsZero() || s.ObservedAt.After(now.Add(2*time.Second)) || now.Sub(s.ObservedAt) > 5*time.Minute {
			continue
		}
		if s.CurrentMS < 2*s.BaselineMS || s.CurrentMS-s.BaselineMS < 50.0 {
			continue
		}
		byGen[s.ObservationGeneration] = append(byGen[s.ObservationGeneration], s)
	}
	for _, gen := range sortedKeys(byGen) {
		list := byGen[gen]
		sort.Slice(list, func(i, j int) bool {
			a, b := list[i], list[j]
			if !a.ObservedAt.Equal(b.ObservedAt) {
				return a.ObservedAt.Before(b.ObservedAt)
			}
			return a.RegionID < b.RegionID
		})
		// Sliding 5-minute window across distinct regions in this generation.
		for start := 0; start < len(list); start++ {
			seen := make(map[uint16]DERPRegionSlowSample)
			windowEnd := list[start].ObservedAt.Add(5 * time.Minute)
			for j := start; j < len(list) && !list[j].ObservedAt.After(windowEnd); j++ {
				seen[list[j].RegionID] = list[j]
			}
			if len(seen) >= 3 {
				// Pick representative highest-delta region for ObservedFacts.
				var worst DERPRegionSlowSample
				var worstDelta float64
				for _, r := range seen {
					d := r.CurrentMS - r.BaselineMS
					if worst.RegionID == 0 || d > worstDelta || (d == worstDelta && r.RegionID < worst.RegionID) {
						worst = r
						worstDelta = d
					}
				}
				return DiagnosticFinding{
					Code:       "derp_regions_slow",
					Severity:   "warning",
					Confidence: "high",
					ScopeKind:  "ring",
					ObservedAt: &nowStr,
					Observed: &ObservedFacts{
						Region:        Ptr(worst.RegionID),
						BaselineRTTMS: Ptr(worst.BaselineMS),
						CurrentRTTMS:  Ptr(worst.CurrentMS),
						DeltaRTTMS:    Ptr(worstDelta),
					},
					PossibleCauses:    []PossibleCause{{Code: "local_or_upstream_transit_degradation", Confidence: "medium", EvidenceRef: Ptr("L2:derp_regions")}},
					EvidenceRefs:      []string{"L2:derp_regions"},
					RecommendedAction: "hoopa ring netcheck",
				}, true
			}
		}
	}
	return DiagnosticFinding{}, false
}

// ProjectDegradationWarnings projects diagnostic findings into bounded Status
// DegradationWarnings (capped at limit, defaulting to 16 highest-severity).
func ProjectDegradationWarnings(findings []DiagnosticFinding, limit int) ([]DegradationWarning, bool) {
	if limit <= 0 {
		limit = 16
	}
	var ordered []DiagnosticFinding
	if findings != nil {
		ordered = make([]DiagnosticFinding, len(findings))
		copy(ordered, findings)
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra > rb
		}
		return findingPriority(a.Code) < findingPriority(b.Code)
	})
	truncated := len(ordered) > limit
	if truncated {
		ordered = ordered[:limit]
	}
	out := make([]DegradationWarning, 0, len(ordered))
	for _, f := range ordered {
		w := DegradationWarning{
			Code:       f.Code,
			Severity:   f.Severity,
			Confidence: f.Confidence,
			PossibleCauses: func() []PossibleCause {
				if f.PossibleCauses == nil {
					return nil
				}
				pc := make([]PossibleCause, len(f.PossibleCauses))
				copy(pc, f.PossibleCauses)
				return pc
			}(),
			SuggestedCommand: f.RecommendedAction,
		}
		if w.PossibleCauses == nil {
			w.PossibleCauses = []PossibleCause{}
		}
		if f.Observed != nil {
			w.PeerAlias = cloneString(f.Observed.PeerAlias)
			w.PreviousPath = cloneString(f.Observed.PreviousPath)
			w.CurrentPath = cloneString(f.Observed.CurrentPath)
			w.Region = cloneUint16(f.Observed.Region)
			w.BaselineRTTMS = cloneFloat64(f.Observed.BaselineRTTMS)
			w.CurrentRTTMS = cloneFloat64(f.Observed.CurrentRTTMS)
			w.DeltaRTTMS = cloneFloat64(f.Observed.DeltaRTTMS)
			w.DurationSec = cloneUint64(f.Observed.DurationSec)
			if f.Observed.NAT != nil {
				n := *f.Observed.NAT
				w.ObservedNAT = &n
			}
		}
		out = append(out, w)
	}
	return out, truncated
}

// ============================================================================
// Layered L0-L6 + Relay Diagnostic Report Builder
// ============================================================================

type RingDiagnosticInput struct {
	Now           time.Time
	Permissions   DiagnosticPermissionInput
	Status        *wire.StatusResponse
	Netcheck      *wire.NetcheckResponse
	PeerAlias     string
	PingMethod    string
	Ping          *wire.PingResponse
	TargetPort    uint16
	ProbeTCP      *wire.ProbeTCPResponse
	RouteName     string
	RouteEvidence *RouteDiagnosticEvidence
	Relay         *RelayEvidence
	RootCauses    RootCauseInput
}

// BuildRingDiagnosticReport constructs a strongly typed L0-L6 + Relay
// RingDiagnosticReport honoring the diagnostic permission matrix.
func BuildRingDiagnosticReport(in RingDiagnosticInput) RingDiagnosticReport {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	perms := EvaluateDiagnosticPermissions(in.Permissions)
	localEv := RingEvidence{
		Source:     "local",
		ObservedAt: Ptr(now.Format(time.RFC3339)),
		AgeMS:      Ptr(uint64(0)),
		Freshness:  "fresh",
		Confidence: "high",
		Coverage:   "complete",
	}

	layers := make([]DiagnosticLayer, 0, 8)

	// L0: Plugin / IPC / Process / Schedule
	l0 := DiagnosticLayer{Level: "L0", Status: "executed", Outcome: "pass", Observation: localEv}
	if in.RootCauses.PluginIdentityMismatch {
		l0.Outcome = "fail"
		l0.Code = Ptr("plugin_identity_mismatch")
	} else if !in.Permissions.PluginReady {
		l0.Outcome = "warn"
		if perms.DenyCode != "" {
			l0.Code = Ptr(perms.DenyCode)
		} else {
			l0.Code = Ptr("plugin_not_ready")
		}
	}
	layers = append(layers, l0)

	// L1: Control & Identity
	l1 := DiagnosticLayer{Level: "L1", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.Status != nil {
		l1.Status = "executed"
		l1.Observation = ProjectWireEvidence(in.Status.ControlObservation, now)
		obs := &ObservedFacts{}
		if in.Status.KeyExpiryAtUnixMS != nil {
			exp := time.UnixMilli(int64(*in.Status.KeyExpiryAtUnixMS)).UTC()
			obs.KeyExpiryAt = Ptr(exp.Format(time.RFC3339))
			rem := int64(exp.Sub(now) / time.Second)
			obs.KeyExpiryRemainingSec = &rem
		}
		l1.Observed = obs
		switch {
		case in.Status.ControlConnected == nil:
			l1.Outcome = "unknown"
			l1.Code = Ptr("control_unknown")
		case !*in.Status.ControlConnected:
			l1.Outcome = "fail"
			l1.Code = Ptr("control_disconnected")
		default:
			l1.Outcome = "pass"
		}
	}
	layers = append(layers, l1)

	// L2: DERP
	l2 := DiagnosticLayer{Level: "L2", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.Status != nil || in.Netcheck != nil {
		l2.Status = "executed"
		obs := &ObservedFacts{}
		if in.Status != nil {
			obs.Region = cloneUint16(in.Status.HomeDERP)
		}
		l2.Observed = obs
		l2.Outcome = "pass"
	}
	layers = append(layers, l2)

	// L3: Underlay Netcheck (cached node or explicit standalone)
	var netcheckDTO *NetcheckDTO
	l3 := DiagnosticLayer{Level: "L3", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.Netcheck != nil {
		dto := ProjectWireNetcheck(*in.Netcheck, now)
		netcheckDTO = &dto
		l3.Status = "executed"
		l3.Observation = dto.Observation
		natCopy := dto.NAT
		l3.Observed = &ObservedFacts{NAT: &natCopy}
		if dto.Observation.Freshness == "fresh" {
			l3.Outcome = "pass"
		} else {
			l3.Outcome = "unknown"
		}
	}
	layers = append(layers, l3)

	// L4: Peer Disco/TSMP Ping (active — gated by perms.ExplicitActive)
	var probeDTO *ProbeDTO
	l4 := DiagnosticLayer{Level: "L4", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.PeerAlias != "" {
		if !perms.ExplicitActive {
			l4.Status = "denied"
			l4.Outcome = "fail"
			l4.Code = Ptr(perms.DenyCode)
		} else if in.Ping != nil {
			method := in.PingMethod
			if method == "" {
				method = "disco"
			}
			dto := ProjectWirePing(in.PeerAlias, method, *in.Ping, now)
			probeDTO = &dto
			l4.Status = "executed"
			l4.Observation = dto.Observation
			obs := &ObservedFacts{
				PeerAlias:    Ptr(sanitizeAlias(in.PeerAlias)),
				CurrentPath:  cloneString(dto.StablePath),
				CurrentRTTMS: cloneFloat64(dto.P50MS),
			}
			if dto.Baseline != nil {
				obs.PreviousPath = Ptr(dto.Baseline.Path)
			}
			l4.Observed = obs
			if dto.StablePath != nil {
				l4.Outcome = "pass"
			} else {
				l4.Outcome = "unknown"
			}
		}
	}
	layers = append(layers, l4)

	// L5: Target TCP Probe (active — gated by perms.ExplicitActive)
	l5 := DiagnosticLayer{Level: "L5", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.TargetPort > 0 && in.PeerAlias != "" {
		if !perms.ExplicitActive {
			l5.Status = "denied"
			l5.Outcome = "fail"
			l5.Code = Ptr(perms.DenyCode)
		} else if in.ProbeTCP != nil {
			l5.Status = "executed"
			l5.Observed = &ObservedFacts{
				PeerAlias:    Ptr(sanitizeAlias(in.PeerAlias)),
				Port:         Ptr(in.TargetPort),
				CurrentRTTMS: cloneFloat64(in.ProbeTCP.RTTMS),
			}
			if in.ProbeTCP.Outcome == "connected" {
				l5.Outcome = "pass"
			} else {
				l5.Outcome = "fail"
				l5.Code = Ptr(in.ProbeTCP.Outcome)
			}
		}
	}
	layers = append(layers, l5)

	// L6: Full Route Diagnostic Evidence (active — gated by perms.ExplicitActive)
	var routeEv *RouteDiagnosticEvidence
	l6 := DiagnosticLayer{Level: "L6", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.RouteName != "" {
		if !perms.ExplicitActive {
			l6.Status = "denied"
			l6.Outcome = "fail"
			l6.Code = Ptr(perms.DenyCode)
		} else if in.RouteEvidence != nil {
			cp := *in.RouteEvidence
			if cp.ApplicationOutcome == "" {
				if cp.ApplicationVerified != nil && *cp.ApplicationVerified {
					cp.ApplicationOutcome = "verified"
				} else if cp.TransportVerified != nil && *cp.TransportVerified {
					cp.ApplicationOutcome = "inconclusive_no_app_probe"
				} else {
					cp.ApplicationOutcome = "skipped"
				}
			}
			routeEv = &cp
			l6.Status = "executed"
			l6.Observed = &ObservedFacts{
				Route:               Ptr(cp.Route),
				PeerAlias:           Ptr(sanitizeAlias(in.PeerAlias)),
				Port:                Ptr(in.TargetPort),
				ApplicationVerified: cloneBool(cp.ApplicationVerified),
			}
			switch {
			case cp.ClientPath.State == "bypass" || cp.Ingress.Status == "fail" || cp.InvalidPortSelfCheck.Status == "fail":
				l6.Outcome = "fail"
				if cp.ClientPath.Code != nil {
					l6.Code = cloneString(cp.ClientPath.Code)
				} else {
					l6.Code = Ptr("route_bypass")
				}
			case cp.ClientPath.State == "client_path_unknown":
				l6.Outcome = "unknown"
				l6.Code = cloneString(cp.ClientPath.Code)
			case cp.ClientPath.State == "ring" && cp.TransportVerified != nil && *cp.TransportVerified:
				l6.Outcome = "pass"
				l6.Code = Ptr("l6_transport_verified")
			default:
				l6.Outcome = "unknown"
			}
		}
	}
	layers = append(layers, l6)

	// Relay layer
	relayLayer := DiagnosticLayer{Level: "relay", Status: "skipped", Outcome: "unknown", Observation: localEv}
	if in.Relay != nil && in.Relay.Requested {
		relayLayer.Status = "executed"
		relayLayer.Observed = &ObservedFacts{RelayActiveCount: cloneUint64(in.Relay.ActiveCount)}
		if in.Relay.Cause != "" {
			relayLayer.Outcome = "fail"
			relayLayer.Code = Ptr(in.Relay.Cause)
		} else {
			relayLayer.Outcome = "pass"
		}
	}
	layers = append(layers, relayLayer)

	rc := in.RootCauses
	if rc.Now.IsZero() {
		rc.Now = now
	}
	if rc.RouteEvidence == nil && routeEv != nil {
		rc.RouteEvidence = routeEv
	}
	if rc.Relay == nil && in.Relay != nil {
		rc.Relay = in.Relay
	}
	if rc.ProbeTCP == nil && perms.ExplicitActive && in.ProbeTCP != nil {
		rc.ProbeTCP = in.ProbeTCP
	}
	findings := EvaluateRootCauses(rc)

	return RingDiagnosticReport{
		Layers:        layers,
		Netcheck:      netcheckDTO,
		Probe:         probeDTO,
		RouteEvidence: routeEv,
		Findings:      findings,
		Observation:   localEv,
	}
}

// ============================================================================
// Debounced Alerting / Flapping / Recovery State Machine (data-model §6.5)
// ============================================================================

const (
	IncidentWarmupDuration = 30 * time.Second
	IncidentDegradeDwell   = 30 * time.Second
	IncidentFlapWindow     = 5 * time.Minute
	IncidentFlapThreshold  = 3 // > 3 stable switches within 5 min => flapping
	IncidentCoalesceWindow = 15 * time.Minute
	IncidentMinRecovery    = 2
	IncidentMinUnreachable = 3
)

// IncidentEvent is emitted by IncidentTracker when a debounced incident opens,
// escalates, or recovers.
type IncidentEvent struct {
	EventType  string
	ScopeKind  string
	ScopeName  string
	Transition string // "opened" | "escalated" | "recovered"
	Severity   string
	Code       string
	SourceKey  string
	ObservedAt time.Time
	Warning    *DegradationWarning
}

type incidentKey struct {
	scopeKind string
	scopeName string
	code      string
}

type trackedIncident struct {
	open           bool
	severity       string
	lastOpenedAt   time.Time
	recoveryStreak int
	keyTier        int // 0=none, 1=7d, 2=3d, 3=1d, 4=expired
}

type peerPathState struct {
	generation        uint64
	stablePath        string
	switchTimes       []time.Time
	degradeFirstAt    time.Time
	degradeSamples    int
	degradeRegion     *uint16
	rttBaseline       map[string][]float64
	rttRecent         map[string][]float64
	rttRecentMedians  map[string][]float64
	rttRecentCounts   map[string][]int
	rttHighStreak     int
	rttHighPath       string
	unreachableCount  int
	lastDirectRTTMS   *float64
	lastDegradedRTTMS *float64
}

// IncidentTracker enforces cold-start warm-up suppression, network-transition
// 30s observation hold, 30s + >=2-sample degradation dwell, flapping detection
// (>3 stable switches in 5m), 15m incident coalescing, key-expiry threshold
// escalation, and >=2-sample single-emit recovery.
type IncidentTracker struct {
	startedAt        time.Time
	networkChangedAt time.Time
	generation       uint64
	incidents        map[incidentKey]*trackedIncident
	peers            map[string]*peerPathState
	dedup            map[string]struct{}
}

func NewIncidentTracker(startedAt time.Time) *IncidentTracker {
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	return &IncidentTracker{
		startedAt: startedAt.UTC(),
		incidents: make(map[incidentKey]*trackedIncident),
		peers:     make(map[string]*peerPathState),
		dedup:     make(map[string]struct{}),
	}
}

func (t *IncidentTracker) inWarmup(at time.Time) bool {
	if at.Sub(t.startedAt) < IncidentWarmupDuration {
		return true
	}
	if !t.networkChangedAt.IsZero() && at.Sub(t.networkChangedAt) < IncidentWarmupDuration {
		return true
	}
	return false
}

// NotifyNetworkChange begins a 30s network-transition observation period and
// resets per-generation pending degradation streaks.
func (t *IncidentTracker) NotifyNetworkChange(at time.Time, newGeneration uint64) {
	t.networkChangedAt = at.UTC()
	t.generation = newGeneration
	for _, ps := range t.peers {
		ps.generation = newGeneration
		ps.degradeFirstAt = time.Time{}
		ps.degradeSamples = 0
		ps.rttHighStreak = 0
		ps.rttHighPath = ""
		ps.unreachableCount = 0
		ps.rttBaseline = nil
		ps.rttRecent = nil
		ps.rttRecentMedians = nil
		ps.rttRecentCounts = nil
	}
}

// ObserveGap records an independent ring_observation_gap event and clears
// pending failure streaks so observation gaps never trigger false outages.
func (t *IncidentTracker) ObserveGap(at time.Time, instanceID string, seq uint64, reason string) *IncidentEvent {
	for _, ps := range t.peers {
		ps.degradeFirstAt = time.Time{}
		ps.degradeSamples = 0
		ps.rttHighStreak = 0
		ps.rttHighPath = ""
		ps.rttRecent = nil
		ps.rttRecentMedians = nil
		ps.rttRecentCounts = nil
		ps.unreachableCount = 0
	}
	sk := fmt.Sprintf("ipn:%s:%d:%s", instanceID, seq, reason)
	if _, dup := t.dedup[sk]; dup {
		return nil
	}
	t.dedup[sk] = struct{}{}
	return &IncidentEvent{
		EventType:  "ring_observation_gap",
		ScopeKind:  "ring",
		ScopeName:  "workspace",
		Transition: "opened",
		Severity:   "warning",
		Code:       reason,
		SourceKey:  sk,
		ObservedAt: at.UTC(),
	}
}

func (t *IncidentTracker) peerState(peer string, gen uint64) *peerPathState {
	ps := t.peers[peer]
	if ps == nil {
		ps = &peerPathState{generation: gen}
		t.peers[peer] = ps
	}
	if gen > 0 && ps.generation != gen {
		ps.generation = gen
		ps.degradeFirstAt = time.Time{}
		ps.degradeSamples = 0
		ps.rttHighStreak = 0
		ps.rttHighPath = ""
		ps.unreachableCount = 0
		ps.rttBaseline = nil
		ps.rttRecent = nil
		ps.rttRecentMedians = nil
		ps.rttRecentCounts = nil
	}
	return ps
}

func (t *IncidentTracker) openOrCoalesce(key incidentKey, eventType, severity, sourceKey string, at time.Time, warn *DegradationWarning) *IncidentEvent {
	if _, dup := t.dedup[sourceKey]; dup {
		return nil
	}
	inc := t.incidents[key]
	if inc == nil {
		inc = &trackedIncident{}
		t.incidents[key] = inc
	}
	inc.recoveryStreak = 0
	if inc.open {
		if severityRank(severity) > severityRank(inc.severity) {
			inc.severity = severity
			t.dedup[sourceKey] = struct{}{}
			return &IncidentEvent{
				EventType: eventType, ScopeKind: key.scopeKind, ScopeName: key.scopeName,
				Transition: "escalated", Severity: severity, Code: key.code,
				SourceKey: sourceKey, ObservedAt: at.UTC(), Warning: warn,
			}
		}
		// Coalesce repeated opens within 15 minutes (or while already open).
		return nil
	}
	if !inc.lastOpenedAt.IsZero() && at.Sub(inc.lastOpenedAt) < IncidentCoalesceWindow {
		return nil
	}
	inc.open = true
	inc.severity = severity
	inc.lastOpenedAt = at.UTC()
	t.dedup[sourceKey] = struct{}{}
	return &IncidentEvent{
		EventType: eventType, ScopeKind: key.scopeKind, ScopeName: key.scopeName,
		Transition: "opened", Severity: severity, Code: key.code,
		SourceKey: sourceKey, ObservedAt: at.UTC(), Warning: warn,
	}
}

func (t *IncidentTracker) observeRecovery(key incidentKey, eventType, sourceKey string, at time.Time) *IncidentEvent {
	inc := t.incidents[key]
	if inc == nil || !inc.open {
		return nil
	}
	inc.recoveryStreak++
	if inc.recoveryStreak < IncidentMinRecovery {
		return nil
	}
	if _, dup := t.dedup[sourceKey]; dup {
		return nil
	}
	inc.open = false
	inc.recoveryStreak = 0
	t.dedup[sourceKey] = struct{}{}
	return &IncidentEvent{
		EventType: eventType, ScopeKind: key.scopeKind, ScopeName: key.scopeName,
		Transition: "recovered", Severity: "info", Code: key.code,
		SourceKey: sourceKey, ObservedAt: at.UTC(),
	}
}

// ObservePath processes one fresh peer path observation for direct-to-DERP
// dwell, flapping (>3 stable switches in 5m), and 2-sample recovery.
func (t *IncidentTracker) ObservePath(peerAlias string, gen uint64, path string, region *uint16, at time.Time, instanceID string, seq uint64) []IncidentEvent {
	at = at.UTC()
	alias := sanitizeAlias(peerAlias)
	ps := t.peerState(alias, gen)
	var out []IncidentEvent

	// Ignore non-concrete paths for stable switch tracking.
	isStable := path == "direct" || path == "peer_relay" || path == "derp"
	prevStable := ps.stablePath
	if isStable {
		ps.stablePath = path
	}

	if t.inWarmup(at) {
		return nil
	}

	if isStable && prevStable != "" && prevStable != path {
		ps.switchTimes = append(ps.switchTimes, at)
		kept := ps.switchTimes[:0]
		for _, ts := range ps.switchTimes {
			if at.Sub(ts) <= IncidentFlapWindow {
				kept = append(kept, ts)
			}
		}
		ps.switchTimes = kept
	}

	flapKey := incidentKey{"ring_peer", alias, "ring_path_flapping"}
	degradeKey := incidentKey{"ring_peer", alias, "direct_to_derp"}

	// Flapping: > 3 stable switches within 5 min.
	if len(ps.switchTimes) > IncidentFlapThreshold {
		if ev := t.openOrCoalesce(flapKey, "ring_path_flapping", "warning",
			fmt.Sprintf("path:%s:%d:flap", instanceID, seq), at,
			&DegradationWarning{Code: "ring_path_flapping", Severity: "warning", PeerAlias: &alias, CurrentPath: &path, Confidence: "high", PossibleCauses: []PossibleCause{}, SuggestedCommand: "hoopa ring watch"},
		); ev != nil {
			out = append(out, *ev)
		}
		// While flapping, suppress redundant individual path-degraded churn.
		return out
	}

	if path == "derp" {
		if ps.degradeFirstAt.IsZero() {
			if prevStable == "direct" {
				ps.degradeFirstAt = at
				ps.degradeSamples = 1
				ps.degradeRegion = cloneUint16(region)
			}
		} else {
			ps.degradeSamples++
			if region != nil {
				ps.degradeRegion = cloneUint16(region)
			}
		}
		if !ps.degradeFirstAt.IsZero() && ps.degradeSamples >= 2 && at.Sub(ps.degradeFirstAt) >= IncidentDegradeDwell {
			dur := uint64(at.Sub(ps.degradeFirstAt) / time.Second)
			if ev := t.openOrCoalesce(degradeKey, "ring_path_degraded", "warning",
				fmt.Sprintf("path:%s:%d:degrade", instanceID, seq), at,
				&DegradationWarning{
					Code: "direct_to_derp", Severity: "warning", PeerAlias: &alias,
					PreviousPath: Ptr("direct"), CurrentPath: Ptr("derp"), Region: cloneUint16(ps.degradeRegion),
					DurationSec: &dur, Confidence: "high", PossibleCauses: []PossibleCause{}, SuggestedCommand: "hoopa ring netcheck",
				},
			); ev != nil {
				out = append(out, *ev)
			}
		}
	} else if path == "direct" {
		ps.degradeFirstAt = time.Time{}
		ps.degradeSamples = 0
		ps.degradeRegion = nil
		if ev := t.observeRecovery(degradeKey, "ring_path_degraded", fmt.Sprintf("path:%s:%d:recover_degrade", instanceID, seq), at); ev != nil {
			out = append(out, *ev)
		}
		// Flapping recovers once 2 consecutive stable direct samples occur outside flap burst.
		kept := ps.switchTimes[:0]
		for _, ts := range ps.switchTimes {
			if at.Sub(ts) <= IncidentFlapWindow {
				kept = append(kept, ts)
			}
		}
		ps.switchTimes = kept
		if len(ps.switchTimes) <= IncidentFlapThreshold {
			if ev := t.observeRecovery(flapKey, "ring_path_flapping", fmt.Sprintf("path:%s:%d:recover_flap", instanceID, seq), at); ev != nil {
				out = append(out, *ev)
			}
		}
	}
	return out
}

// ObservePeerReachability tracks consecutive valid peer unreachability failures
// (requires 3 failures with localFault == false, and 2 successes to recover).
func (t *IncidentTracker) ObservePeerReachability(peerAlias string, gen uint64, reachable, localFault bool, at time.Time, instanceID string, seq uint64) *IncidentEvent {
	at = at.UTC()
	alias := sanitizeAlias(peerAlias)
	ps := t.peerState(alias, gen)
	key := incidentKey{"ring_peer", alias, "peer_unreachable"}

	if t.inWarmup(at) || localFault {
		if localFault {
			ps.unreachableCount = 0
		}
		return nil
	}
	if !reachable {
		ps.unreachableCount++
		if ps.unreachableCount >= IncidentMinUnreachable {
			return t.openOrCoalesce(key, "ring_peer_unreachable", "warning",
				fmt.Sprintf("reach:%s:%d:fail", instanceID, seq), at,
				&DegradationWarning{Code: "peer_control_offline", Severity: "warning", PeerAlias: &alias, Confidence: "high", PossibleCauses: []PossibleCause{}, SuggestedCommand: "hoopa ring peers"},
			)
		}
		return nil
	}
	ps.unreachableCount = 0
	return t.observeRecovery(key, "ring_peer_unreachable", fmt.Sprintf("reach:%s:%d:recover", instanceID, seq), at)
}

// ObserveKeyExpiry escalates ring_key_expiring ONLY at real threshold crossings
// (7d -> 3d -> 1d -> expired) and recovers once key expiry moves past 7d.
func (t *IncidentTracker) ObserveKeyExpiry(expiry *time.Time, at time.Time, instanceID string, seq uint64) *IncidentEvent {
	at = at.UTC()
	key := incidentKey{"ring", "workspace", "node_key_expiring"}
	if expiry == nil || expiry.IsZero() {
		if inc := t.incidents[key]; inc != nil && inc.open {
			inc.keyTier = 0
			return t.observeRecovery(key, "ring_key_expiring", fmt.Sprintf("key:%s:%d:recover", instanceID, seq), at)
		}
		return nil
	}
	rem := expiry.UTC().Sub(at)
	tier, sev := 0, ""
	switch {
	case rem <= 0:
		tier, sev = 4, "critical"
	case rem <= 24*time.Hour:
		tier, sev = 3, "critical"
	case rem <= 72*time.Hour:
		tier, sev = 2, "warning"
	case rem <= 7*24*time.Hour:
		tier, sev = 1, "info"
	}
	inc := t.incidents[key]
	if tier == 0 {
		if inc != nil && inc.open {
			inc.keyTier = 0
			return t.observeRecovery(key, "ring_key_expiring", fmt.Sprintf("key:%s:%d:recover", instanceID, seq), at)
		}
		return nil
	}
	if inc == nil {
		inc = &trackedIncident{}
		t.incidents[key] = inc
	}
	if inc.open && tier <= inc.keyTier {
		return nil
	}
	sk := fmt.Sprintf("key:%s:%d:tier%d", instanceID, seq, tier)
	if _, dup := t.dedup[sk]; dup {
		return nil
	}
	t.dedup[sk] = struct{}{}
	transition := "opened"
	if inc.open {
		transition = "escalated"
	}
	inc.open = true
	inc.keyTier = tier
	inc.severity = sev
	inc.lastOpenedAt = at
	inc.recoveryStreak = 0
	return &IncidentEvent{
		EventType: "ring_key_expiring", ScopeKind: "ring", ScopeName: "workspace",
		Transition: transition, Severity: sev, Code: "node_key_expiring",
		SourceKey: sk, ObservedAt: at,
	}
}

// ObserveLatency tracks per-peer per-path RTT baselines (>=5 samples from the
// latest 20 successes in the same observation generation) and emits
// ring_latency_high after 3 successive recent 3-sample medians at >=2x
// baseline and >=+50ms, recovering once after 2 fresh normal evaluations.
func (t *IncidentTracker) ObserveLatency(peerAlias string, gen uint64, path string, rttMS float64, at time.Time, instanceID string, seq uint64) *IncidentEvent {
	if path == "" || path == "unknown" || path == "idle" || rttMS <= 0 {
		return nil
	}
	at = at.UTC()
	alias := sanitizeAlias(peerAlias)
	ps := t.peerState(alias, gen)
	if ps.rttBaseline == nil {
		ps.rttBaseline = make(map[string][]float64)
	}
	if ps.rttRecent == nil {
		ps.rttRecent = make(map[string][]float64)
	}
	if ps.rttRecentMedians == nil {
		ps.rttRecentMedians = make(map[string][]float64)
	}
	if ps.rttRecentCounts == nil {
		ps.rttRecentCounts = make(map[string][]int)
	}
	if path == "direct" {
		ps.lastDirectRTTMS = Ptr(rttMS)
	} else if path == "derp" {
		ps.lastDegradedRTTMS = Ptr(rttMS)
	}

	recent := append(ps.rttRecent[path], rttMS)
	if len(recent) > 3 {
		recent = recent[len(recent)-3:]
	}
	ps.rttRecent[path] = recent

	base := ps.rttBaseline[path]
	if len(base) < 5 {
		base = append(base, rttMS)
		ps.rttBaseline[path] = base
		return nil
	}
	baseline := medianFloat64(base)
	if baseline <= 0 {
		return nil
	}

	if t.inWarmup(at) {
		if rttMS < 2*baseline || rttMS-baseline < 50.0 {
			base = append(base, rttMS)
			if len(base) > 20 {
				base = base[len(base)-20:]
			}
			ps.rttBaseline[path] = base
		}
		ps.rttHighStreak = 0
		return nil
	}

	key := incidentKey{"ring_peer", alias, "peer_rtt_high"}
	if len(recent) < 3 {
		if rttMS < 2*baseline || rttMS-baseline < 50.0 {
			base = append(base, rttMS)
			if len(base) > 20 {
				base = base[len(base)-20:]
			}
			ps.rttBaseline[path] = base
		}
		return nil
	}

	recentMed := medianFloat64(recent)
	meds := append(ps.rttRecentMedians[path], recentMed)
	cnts := append(ps.rttRecentCounts[path], len(recent))
	if len(meds) > 6 {
		meds = meds[len(meds)-6:]
		cnts = cnts[len(cnts)-6:]
	}
	ps.rttRecentMedians[path] = meds
	ps.rttRecentCounts[path] = cnts

	if recentMed >= 2*baseline && recentMed-baseline >= 50.0 {
		ps.rttHighStreak++
		ps.rttHighPath = path
		if ps.rttHighStreak >= 3 {
			delta := recentMed - baseline
			return t.openOrCoalesce(key, "ring_latency_high", "warning",
				fmt.Sprintf("rtt:%s:%d:high", instanceID, seq), at,
				&DegradationWarning{
					Code:             "peer_rtt_high",
					Severity:         "warning",
					PeerAlias:        &alias,
					CurrentPath:      Ptr(path),
					BaselineRTTMS:    &baseline,
					CurrentRTTMS:     &recentMed,
					DeltaRTTMS:       &delta,
					Confidence:       "medium",
					PossibleCauses:   []PossibleCause{{Code: "measured_rtt_increase_unattributed", Confidence: "low", EvidenceRef: Ptr("L4:rtt")}},
					SuggestedCommand: fmt.Sprintf("hoopa ring ping %s", alias),
				},
			)
		}
		return nil
	}

	ps.rttHighStreak = 0
	if ps.rttHighPath == path {
		ps.rttHighPath = ""
	}
	if rttMS < 2*baseline || rttMS-baseline < 50.0 {
		base = append(base, rttMS)
		if len(base) > 20 {
			base = base[len(base)-20:]
		}
		ps.rttBaseline[path] = base
	}
	return t.observeRecovery(key, "ring_latency_high", fmt.Sprintf("rtt:%s:%d:recover", instanceID, seq), at)
}

// ObserveControlState emits ring_control_disconnected when backend is running
// and control_connected is explicitly false, recovering after 2 connected samples.
func (t *IncidentTracker) ObserveControlState(connected *bool, backendRunning bool, at time.Time, instanceID string, seq uint64) *IncidentEvent {
	if connected == nil {
		return nil
	}
	at = at.UTC()
	key := incidentKey{"ring", "workspace", "control_disconnected"}
	if !*connected {
		if !backendRunning || t.inWarmup(at) {
			return nil
		}
		return t.openOrCoalesce(key, "ring_control_disconnected", "critical",
			fmt.Sprintf("ctrl:%s:%d:down", instanceID, seq), at,
			&DegradationWarning{
				Code:             "control_disconnected",
				Severity:         "critical",
				Confidence:       "high",
				PossibleCauses:   []PossibleCause{{Code: "control_plane_unreachable", Confidence: "high", EvidenceRef: Ptr("L1:control")}},
				SuggestedCommand: "hoopa ring doctor",
			},
		)
	}
	return t.observeRecovery(key, "ring_control_disconnected", fmt.Sprintf("ctrl:%s:%d:up", instanceID, seq), at)
}

func isValidRelayUnavailableCause(cause string) bool {
	switch cause {
	case "bind_failed", "disabled_by_tailnet", "grant_denied", "udp_unreachable":
		return true
	default:
		return false
	}
}

// ObserveRelayState emits ring_relay_unavailable on positive explicit Relay
// failure causes and recovers after 2 consecutive healthy observations.
func (t *IncidentTracker) ObserveRelayState(requested bool, cause string, activeCount *uint64, at time.Time, instanceID string, seq uint64) *IncidentEvent {
	at = at.UTC()
	key := incidentKey{"ring", "workspace", "relay_unavailable"}
	if requested && isValidRelayUnavailableCause(cause) {
		if t.inWarmup(at) {
			return nil
		}
		return t.openOrCoalesce(key, "ring_relay_unavailable", "warning",
			fmt.Sprintf("relay:%s:%d:%s", instanceID, seq, cause), at,
			&DegradationWarning{
				Code:             "relay_unavailable",
				Severity:         "warning",
				Confidence:       "high",
				PossibleCauses:   []PossibleCause{{Code: cause, Confidence: "high", EvidenceRef: Ptr("relay:status")}},
				SuggestedCommand: "hoopa ring relay status",
			},
		)
	}
	if !requested || cause == "" {
		return t.observeRecovery(key, "ring_relay_unavailable", fmt.Sprintf("relay:%s:%d:recover", instanceID, seq), at)
	}
	return nil
}

// ObservePluginFailure emits ring_plugin_failed immediately on confirmed plugin
// crash or identity/verification failure, recovering after 2 healthy observations.
func (t *IncidentTracker) ObservePluginFailure(failed bool, reason string, at time.Time, instanceID string, seq uint64) *IncidentEvent {
	at = at.UTC()
	key := incidentKey{"ring", "workspace", "plugin_failed"}
	if failed {
		if reason == "" {
			reason = "plugin_failed"
		}
		return t.openOrCoalesce(key, "ring_plugin_failed", "critical",
			fmt.Sprintf("plugin:%s:%d:%s", instanceID, seq, reason), at,
			&DegradationWarning{
				Code:             "plugin_identity_mismatch",
				Severity:         "critical",
				Confidence:       "high",
				PossibleCauses:   []PossibleCause{{Code: reason, Confidence: "high", EvidenceRef: Ptr("L0:plugin_identity")}},
				SuggestedCommand: "hoopa ring status",
			},
		)
	}
	return t.observeRecovery(key, "ring_plugin_failed", fmt.Sprintf("plugin:%s:%d:recover", instanceID, seq), at)
}

// ActivePathDegradations exports live direct-to-DERP transition evidence for
// RootCauseInput evaluation in diagnose/status projections.
func (t *IncidentTracker) ActivePathDegradations(now time.Time) []PathTransitionEvidence {
	now = now.UTC()
	var out []PathTransitionEvidence
	for alias, ps := range t.peers {
		if ps.stablePath != "derp" || ps.degradeFirstAt.IsZero() || ps.degradeSamples < 2 {
			continue
		}
		var dur *uint64
		if !now.Before(ps.degradeFirstAt) {
			d := uint64(now.Sub(ps.degradeFirstAt) / time.Second)
			dur = &d
		}
		out = append(out, PathTransitionEvidence{
			PeerAlias:             alias,
			ObservationGeneration: ps.generation,
			PreviousPath:          "direct",
			CurrentPath:           "derp",
			ConfirmedSamples:      ps.degradeSamples,
			ActiveTraffic:         true,
			Region:                cloneUint16(ps.degradeRegion),
			BaselineRTTMS:         cloneFloat64(ps.lastDirectRTTMS),
			CurrentRTTMS:          cloneFloat64(ps.lastDegradedRTTMS),
			DurationSec:           dur,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerAlias < out[j].PeerAlias })
	return out
}

// PeerRTTHighEvidence exports live per-peer RTT evidence (including stable
// comparable peer counts) for RootCauseInput evaluation.
func (t *IncidentTracker) PeerRTTHighEvidence(gen uint64) []PeerRTTHighEvidence {
	var out []PeerRTTHighEvidence
	for alias, ps := range t.peers {
		if gen > 0 && ps.generation != gen {
			continue
		}
		if ps.rttHighPath == "" || len(ps.rttBaseline[ps.rttHighPath]) < 5 || len(ps.rttRecentMedians[ps.rttHighPath]) < 3 {
			continue
		}
		stableComparable := 0
		for otherAlias, other := range t.peers {
			if otherAlias == alias || other.generation != ps.generation {
				continue
			}
			if other.rttHighStreak == 0 && len(other.rttBaseline[ps.rttHighPath]) >= 5 {
				stableComparable++
			}
		}
		out = append(out, PeerRTTHighEvidence{
			PeerAlias:             alias,
			Path:                  ps.rttHighPath,
			ObservationGeneration: ps.generation,
			BaselineRTTs: func() []float64 {
				src := ps.rttBaseline[ps.rttHighPath]
				if src == nil {
					return nil
				}
				dst := make([]float64, len(src))
				copy(dst, src)
				return dst
			}(),
			RecentMedians: func() []float64 {
				src := ps.rttRecentMedians[ps.rttHighPath]
				if src == nil {
					return nil
				}
				dst := make([]float64, len(src))
				copy(dst, src)
				return dst
			}(),
			RecentSampleCounts: func() []int {
				src := ps.rttRecentCounts[ps.rttHighPath]
				if src == nil {
					return nil
				}
				dst := make([]int, len(src))
				copy(dst, src)
				return dst
			}(),
			ComparablePeersStable: stableComparable,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerAlias < out[j].PeerAlias })
	return out
}

// ============================================================================
// Internal Helpers
// ============================================================================

func medianFloat64(values []float64) float64 {
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	return (s[(len(s)-1)/2] + s[len(s)/2]) / 2
}

func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func sanitizeAlias(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return "peer"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
		if b.Len() >= 63 {
			break
		}
	}
	if b.Len() == 0 {
		return "peer"
	}
	return b.String()
}

func sortedKeys[V any](m map[uint64]V) []uint64 {
	keys := make([]uint64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func cloneBool(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneString(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneUint16(p *uint16) *uint16 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneUint64(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneFloat64(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
