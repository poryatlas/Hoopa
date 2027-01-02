// Package wire implements the daemon side of the private Ring IPC protocol.
// Binary values in JSON and HTTP headers are unpadded base64url strings.
package wire

import (
	"encoding/json"
	"net/http"
)

const (
	Protocol         = 2
	MaxHeaderBytes   = 8 << 10
	MaxRequestBytes  = 64 << 10
	MaxWatchLine     = 64 << 10
	MaxPrepareBytes  = 256 << 10
	MaxResponseBytes = 256 << 10

	// CapabilityClockPolicyV2 negotiates the 008-C 250ms 3-branch clock policy
	// and unified lock-free deadline enforcement across daemon and plugin.
	CapabilityClockPolicyV2 = "clock_policy_v2"
)

// BootstrapRecord is FD 3's entire binary payload, in network order.
// Socket paths are non-secret launch arguments, never part of this record.
type BootstrapRecord struct {
	Protocol         uint32
	InstanceID       [16]byte
	Key              [32]byte
	ParentPID        uint32
	ParentUID        uint32
	ParentStartToken [32]byte
}

type HelloChallengeRequest struct {
	Phase        string `json:"phase"`
	Protocol     uint32 `json:"protocol"`
	HoopaVersion string `json:"hoopa_version"`
	InstanceID   string `json:"instance_id"`
	DaemonNonce  string `json:"daemon_nonce"`
}

type HelloChallengeResponse struct {
	Protocol         uint32   `json:"protocol"`
	HoopaVersion     string   `json:"hoopa_version"`
	TailscaleVersion string   `json:"tailscale_version"`
	InstanceID       string   `json:"instance_id"`
	Capabilities     []string `json:"capabilities"`
	PluginNonce      string   `json:"plugin_nonce"`
	NonceProof       string   `json:"nonce_proof"`
}

type HelloFinishRequest struct {
	Phase        string `json:"phase"`
	Protocol     uint32 `json:"protocol"`
	HoopaVersion string `json:"hoopa_version"`
	InstanceID   string `json:"instance_id"`
	NonceProof   string `json:"nonce_proof"`
}

type HelloFinishResponse struct {
	NonceProof string `json:"nonce_proof"`
}

type Envelope struct {
	Protocol       uint32          `json:"protocol"`
	RequestID      string          `json:"request_id"`
	InstanceID     string          `json:"instance_id"`
	AuthGeneration uint64          `json:"auth_generation"`
	OK             bool            `json:"ok"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          *IPCError       `json:"error,omitempty"`
}

type IPCError struct {
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
	Message   string `json:"message"`
}

type Deadline struct {
	TTLMS          uint64 `json:"ttl_ms"`
	NotAfterUnixMS uint64 `json:"not_after_unix_ms"`
	IssuedAtUnixMS uint64 `json:"issued_at_unix_ms"`
}

type Capabilities struct {
	Outbound bool `json:"outbound"`
	Inbound  bool `json:"inbound"`
	Relay    bool `json:"relay"`
}

type Policy struct {
	Deadline    Deadline        `json:"deadline"`
	Outbound    Outbound        `json:"outbound"`
	Inbound     Inbound         `json:"inbound"`
	Relay       Relay           `json:"relay"`
	Diagnostics DiagnosticGrant `json:"diagnostics"`
}

type Outbound struct {
	Enabled      bool              `json:"enabled"`
	Deadline     *Deadline         `json:"deadline"`
	PolicyMode   string            `json:"policy_mode"`
	AllowedPeers []string          `json:"allowed_peers"`
	Aliases      map[string]string `json:"aliases"`
}

type Inbound struct {
	Enabled            bool         `json:"enabled"`
	Deadline           *Deadline    `json:"deadline"`
	GlobalSourceFilter SourceFilter `json:"global_source_filter"`
	DeniedTargets      []uint16     `json:"denied_targets"`
	ActiveLeases       []Lease      `json:"active_leases"`
}

type SourceFilter struct {
	State string   `json:"state"`
	Peers []string `json:"peers"`
	Tags  []string `json:"tags"`
}

type Lease struct {
	Kind            string          `json:"kind"`
	Protocol        string          `json:"protocol"`
	ServiceID       string          `json:"service_id,omitempty"`
	ServiceRevision uint64          `json:"service_revision,omitzero"`
	GrantSeq        uint64          `json:"grant_seq,omitzero"`
	FQDN            string          `json:"fqdn,omitempty"`
	TargetProof     string          `json:"target_proof,omitempty"`
	LeaseID         string          `json:"lease_id"`
	LeaseRevision   uint64          `json:"lease_revision"`
	GateName        string          `json:"gate_name"`
	ListenPort      uint16          `json:"listen_port"`
	Target          string          `json:"target"`
	SourceFilters   [3]SourceFilter `json:"source_filters"`
	TTLMS           uint64          `json:"ttl_ms"`
	NotAfterUnixMS  uint64          `json:"not_after_unix_ms"`
}

type Relay struct {
	Enabled         bool      `json:"enabled"`
	Deadline        *Deadline `json:"deadline"`
	UDPPort         *uint16   `json:"udp_port"`
	StaticEndpoints []string  `json:"static_endpoints"`
}

type DiagnosticGrant struct {
	Passive    bool      `json:"passive"`
	Explicit   bool      `json:"explicit"`
	Background bool      `json:"background"`
	Deadline   *Deadline `json:"deadline"`
}

type CommitPermit struct {
	ID             string `json:"id"`
	InstanceID     string `json:"instance_id"`
	AuthGeneration uint64 `json:"auth_generation"`
	PolicyHash     string `json:"policy_hash"`
	TTLMS          uint64 `json:"ttl_ms"`
	NotAfterUnixMS uint64 `json:"not_after_unix_ms"`
}

type PrivateEvidence struct {
	Source           string  `json:"source"`
	ObservedAtUnixMS *uint64 `json:"observed_at_unix_ms"`
	AgeMS            *uint64 `json:"age_ms"`
	Freshness        string  `json:"freshness"`
	Confidence       string  `json:"confidence"`
	Coverage         string  `json:"coverage"`
}

type Counts struct {
	OutboundFlows uint64 `json:"outbound_flows"`
	Gates         uint64 `json:"gates"`
	GateFlows     uint64 `json:"gate_flows"`
	RelaySessions uint64 `json:"relay_sessions"`
}

type InspectRequest struct {
	Target string `json:"target"`
}

type InspectResponse struct {
	TargetProof string `json:"target_proof"`
}

type CertificateRequest struct {
	OperationID     string `json:"operation_id,omitempty"`
	FQDN            string `json:"fqdn,omitempty"`
	LeaseID         string `json:"lease_id,omitempty"`
	ServiceRevision uint64 `json:"service_revision,omitzero"`
	Target          string `json:"target,omitempty"`
	TargetProof     string `json:"target_proof,omitempty"`
	NotAfterUnixMS  uint64 `json:"not_after_unix_ms,omitzero"`
	Action          string `json:"action"`
}

type CertificateResponse struct {
	State           string `json:"state"`
	ExpiresAtUnixMS uint64 `json:"expires_at_unix_ms"`
	RetryAtUnixMS   uint64 `json:"retry_at_unix_ms"`
}

type StatusResponse struct {
	DNSName                  string          `json:"dns_name,omitempty"`
	CertDomains              []string        `json:"cert_domains,omitempty"`
	IdentityObservedAtUnixMS uint64          `json:"identity_observed_at_unix_ms,omitzero"`
	SelfStableID             string          `json:"self_stable_id,omitempty"`
	NodeKeyHash              string          `json:"node_key_hash,omitempty"`
	TailnetID                string          `json:"tailnet_id,omitempty"`
	MagicDNSSuffix           string          `json:"magic_dns_suffix,omitempty"`
	State                    string          `json:"state"`
	Desired                  Capabilities    `json:"desired"`
	Effective                Capabilities    `json:"effective"`
	BackendState             string          `json:"backend_state"`
	IdentityMatch            *bool           `json:"identity_match"`
	ObservationGeneration    uint64          `json:"observation_generation"`
	ControlConnected         *bool           `json:"control_connected"`
	ControlObservation       PrivateEvidence `json:"control_observation"`
	HomeDERP                 *uint16         `json:"home_derp"`
	KeyExpiryAtUnixMS        *uint64         `json:"key_expiry_at_unix_ms"`
	LeaseRemainingMS         uint64          `json:"lease_remaining_ms"`
	LoginRequired            bool            `json:"login_required"`
	EventSeq                 uint64          `json:"event_seq"`
	Observation              PrivateEvidence `json:"observation"`
	ActiveCounts             Counts          `json:"active_counts"`
}

type PeerSnapshot struct {
	PeerStableID          string          `json:"peer_stable_id"`
	Alias                 string          `json:"alias"`
	ObservationGeneration uint64          `json:"observation_generation"`
	Online                *bool           `json:"online"`
	LastSeenUnixMS        *uint64         `json:"last_seen_unix_ms"`
	LastHandshakeUnixMS   *uint64         `json:"last_handshake_unix_ms"`
	HomeDERP              *uint16         `json:"home_derp"`
	Path                  string          `json:"path"`
	RTTMS                 *float64        `json:"rtt_ms"`
	BaselineRTTMS         *float64        `json:"baseline_rtt_ms"`
	Observation           PrivateEvidence `json:"observation"`
}

type WatchFrame watchFrame[WatchData]

type watchFrame[T any] struct {
	Type             string  `json:"type"`
	Seq              *uint64 `json:"seq,omitempty"`
	WatermarkSeq     *uint64 `json:"watermark_seq,omitempty"`
	InstanceID       string  `json:"instance_id"`
	AuthGeneration   uint64  `json:"auth_generation"`
	ObservedAtUnixMS uint64  `json:"observed_at_unix_ms"`
	Data             T       `json:"data"`
}

type SnapshotBegin struct {
	Status     StatusResponse `json:"status"`
	PeerTotal  uint64         `json:"peer_total"`
	ChunkCount uint64         `json:"chunk_count"`
}

type SnapshotPeers struct {
	ChunkIndex uint64         `json:"chunk_index"`
	Peers      []PeerSnapshot `json:"peers"`
}

type SnapshotEnd struct {
	PeerTotal uint64 `json:"peer_total"`
}

type Gap struct {
	MissingFrom        *uint64 `json:"missing_from,omitempty"`
	MissingTo          *uint64 `json:"missing_to,omitempty"`
	HeadSeq            uint64  `json:"head_seq"`
	Reason             string  `json:"reason"`
	PreviousInstanceID string  `json:"previous_instance_id,omitempty"`
}

type Heartbeat struct {
}

type PathTransition struct {
	Kind                  string          `json:"kind"`
	PeerStableID          string          `json:"peer_stable_id"`
	ObservationGeneration uint64          `json:"observation_generation"`
	PreviousPath          *string         `json:"previous_path"`
	Path                  string          `json:"path"`
	Region                *uint16         `json:"region"`
	RTTMS                 *float64        `json:"rtt_ms"`
	BaselineRTTMS         *float64        `json:"baseline_rtt_ms"`
	DeltaRTTMS            *float64        `json:"delta_rtt_ms"`
	LastHandshakeUnixMS   *uint64         `json:"last_handshake_unix_ms"`
	ProbeInducedChange    *bool           `json:"probe_induced_change"`
	Observation           PrivateEvidence `json:"observation"`
}

type ControlUpdate struct {
	Kind                  string          `json:"kind"`
	ObservationGeneration uint64          `json:"observation_generation"`
	BackendState          string          `json:"backend_state"`
	ControlConnected      *bool           `json:"control_connected"`
	ControlObservation    PrivateEvidence `json:"control_observation"`
	HomeDERP              *uint16         `json:"home_derp"`
	KeyExpiryAtUnixMS     *uint64         `json:"key_expiry_at_unix_ms"`
}

type RelayUpdate struct {
	Kind                  string             `json:"kind"`
	ObservationGeneration uint64             `json:"observation_generation"`
	RelayState            string             `json:"relay_state"`
	ReportedUDPPort       *uint16            `json:"reported_udp_port"`
	LocalCapability       *bool              `json:"local_capability"`
	GrantEvidence         PrivateEvidence    `json:"grant_evidence"`
	AllocatedCount        uint64             `json:"allocated_count"`
	BoundCount            uint64             `json:"bound_count"`
	ActiveCount           *uint64            `json:"active_count"`
	PacketsTXDelta        *uint64            `json:"packets_tx_delta"`
	OverlayBytesTXDelta   *uint64            `json:"overlay_bytes_tx_delta"`
	DirectionalDeltas     *DirectionalDeltas `json:"directional_deltas"`
	Observation           PrivateEvidence    `json:"observation"`
}

type DirectionalDeltas struct {
	ClientAToBPacketsTXDelta      *uint64 `json:"client_a_to_b_packets_tx_delta"`
	ClientAToBOverlayBytesTXDelta *uint64 `json:"client_a_to_b_overlay_bytes_tx_delta"`
	ClientBToAPacketsTXDelta      *uint64 `json:"client_b_to_a_packets_tx_delta"`
	ClientBToAOverlayBytesTXDelta *uint64 `json:"client_b_to_a_overlay_bytes_tx_delta"`
}

type GateUpdate struct {
	Kind              string          `json:"kind"`
	LeaseID           string          `json:"lease_id"`
	LeaseRevision     uint64          `json:"lease_revision"`
	GateName          string          `json:"gate_name"`
	State             string          `json:"state"`
	ListenPort        uint16          `json:"listen_port"`
	Target            string          `json:"target"`
	ExpiresAtUnixMS   uint64          `json:"expires_at_unix_ms"`
	ActiveConnections uint64          `json:"active_connections"`
	Counts            GateCounts      `json:"counts"`
	Observation       PrivateEvidence `json:"observation"`
}

type GateCounts struct {
	Accepted       uint64            `json:"accepted"`
	Allowed        uint64            `json:"allowed"`
	RejectedByCode map[string]uint64 `json:"rejected_by_code"`
	TargetFailures uint64            `json:"target_failures"`
	AppRXBytes     uint64            `json:"app_rx_bytes"`
	AppTXBytes     uint64            `json:"app_tx_bytes"`
}

type PeerDirectoryUpdate struct {
	Kind             string        `json:"kind"`
	Action           string        `json:"action"`
	PeerStableID     string        `json:"peer_stable_id"`
	DirectoryVersion uint64        `json:"directory_version"`
	Peer             *PeerSnapshot `json:"peer"`
}

type UpRequest struct {
	IdentityRef            string   `json:"identity_ref"`
	IdentityDirRef         string   `json:"identity_dir_ref"`
	Hostname               string   `json:"hostname"`
	UDPPort                uint16   `json:"udp_port"`
	ExpectedTailnet        string   `json:"expected_tailnet"`
	ExpectedMagicDNSSuffix string   `json:"expected_magic_dns_suffix"`
	Deadline               Deadline `json:"deadline"`
	TestControlURL         string   `json:"test_control_url,omitempty"`
	TestControlCAPEM       string   `json:"test_control_ca_pem,omitempty"`
}

type UpResponse struct {
	OperationID  string `json:"operation_id"`
	BackendState string `json:"backend_state"`
}

type LoginRequest struct {
	IdentityRef    string   `json:"identity_ref"`
	AuthKey        string   `json:"auth_key,omitempty"`
	ConfirmTailnet string   `json:"confirm_tailnet,omitempty"`
	Deadline       Deadline `json:"deadline"`
}

type LoginResponse struct {
	OperationID  string `json:"operation_id"`
	BackendState string `json:"backend_state"`
	AuthURL      string `json:"auth_url,omitempty"`
}

type RevokeRequest struct {
	AuthGeneration uint64       `json:"auth_generation"`
	PolicyHash     string       `json:"policy_hash"`
	Keep           Capabilities `json:"keep"`
	RemovePeers    []string     `json:"remove_peers"`
	RemoveLeaseIDs []string     `json:"remove_lease_ids"`
	Terminate      bool         `json:"terminate"`
}

type RevokeResponse struct {
	Effective       Capabilities    `json:"effective"`
	Bindings        Bindings        `json:"bindings"`
	RevokedCounts   Counts          `json:"revoked_counts"`
	RelayRevocation RelayRevocation `json:"relay_revocation"`
	PolicyHash      string          `json:"policy_hash"`
}

type Bindings struct {
	ListenPorts  []uint16 `json:"listen_ports"`
	RelayUDPPort *uint16  `json:"relay_udp_port"`
}

type RelayRevocation struct {
	SessionsZero *bool `json:"sessions_zero"`
	PrefsCleared *bool `json:"prefs_cleared"`
	UDPReleased  *bool `json:"udp_released"`
}

type PrepareRequest struct {
	AuthGeneration uint64 `json:"auth_generation"`
	PolicyHash     string `json:"policy_hash"`
	Policy         Policy `json:"policy"`
}

type PrepareResponse struct {
	State          string       `json:"state"`
	InstanceID     string       `json:"instance_id"`
	AuthGeneration uint64       `json:"auth_generation"`
	PolicyHash     string       `json:"policy_hash"`
	Prepared       Capabilities `json:"prepared"`
	Deadline       Deadline     `json:"deadline"`
}

type CommitRequest struct {
	AuthGeneration uint64       `json:"auth_generation"`
	PolicyHash     string       `json:"policy_hash"`
	CommitPermit   CommitPermit `json:"commit_permit"`
}

type CommitResponse struct {
	InstanceID          string              `json:"instance_id"`
	AuthGeneration      uint64              `json:"auth_generation"`
	PolicyHash          string              `json:"policy_hash"`
	Effective           Capabilities        `json:"effective"`
	Bindings            Bindings            `json:"bindings"`
	Deadline            Deadline            `json:"deadline"`
	CapabilityDeadlines CapabilityDeadlines `json:"capability_deadlines"`
}

type CapabilityDeadlines struct {
	Outbound *Deadline `json:"outbound"`
	Inbound  *Deadline `json:"inbound"`
	Relay    *Deadline `json:"relay"`
}

type RenewRequest struct {
	AuthGeneration uint64 `json:"auth_generation"`
	HeartbeatSeq   uint64 `json:"heartbeat_seq"`
	Challenge      string `json:"challenge"`
	TTLMS          uint64 `json:"ttl_ms"`
	NotAfterUnixMS uint64 `json:"not_after_unix_ms"`
}

type RenewResponse struct {
	AcceptedHeartbeatSeq    uint64 `json:"accepted_heartbeat_seq"`
	Challenge               string `json:"challenge"`
	EffectiveNotAfterUnixMS uint64 `json:"effective_not_after_unix_ms"`
}

type PingRequest struct {
	PeerRef         string `json:"peer_ref"`
	Method          string `json:"method"`
	Samples         uint64 `json:"samples"`
	TimeoutMS       uint64 `json:"timeout_ms"`
	Trigger         string `json:"trigger"`
	DiagnosticRunID string `json:"diagnostic_run_id,omitempty"`
}

type PingResponse struct {
	ProbeID               string        `json:"probe_id"`
	ObservationGeneration uint64        `json:"observation_generation"`
	Samples               []PingSample  `json:"samples"`
	Baseline              *PeerSnapshot `json:"baseline"`
	StablePath            *string       `json:"stable_path"`
	ProbeInducedChange    *bool         `json:"probe_induced_change"`
}

type PingSample struct {
	Index                 uint64   `json:"index"`
	Warmup                bool     `json:"warmup"`
	Result                string   `json:"result"`
	Path                  string   `json:"path"`
	RTTMS                 *float64 `json:"rtt_ms"`
	Region                *uint16  `json:"region"`
	Code                  *string  `json:"code"`
	ObservedAtUnixMS      uint64   `json:"observed_at_unix_ms"`
	ObservationGeneration uint64   `json:"observation_generation"`
}

type ProbeTCPRequest struct {
	PeerRef         string `json:"peer_ref"`
	Port            uint16 `json:"port"`
	TimeoutMS       uint64 `json:"timeout_ms"`
	Trigger         string `json:"trigger"`
	DiagnosticRunID string `json:"diagnostic_run_id,omitempty"`
}

type ProbeTCPResponse struct {
	Outcome    string   `json:"outcome"`
	TargetAddr *string  `json:"target_addr"`
	RTTMS      *float64 `json:"rtt_ms"`
	Code       *string  `json:"code"`
}

type NetcheckRequest struct {
	Source    string `json:"source,omitempty"`
	Trigger   string `json:"trigger,omitempty"`
	TimeoutMS uint64 `json:"timeout_ms,omitzero"`
}

type NetcheckResponse struct {
	Source                string       `json:"source"`
	ObservationGeneration uint64       `json:"observation_generation"`
	ObservedAtUnixMS      *uint64      `json:"observed_at_unix_ms"`
	AgeMS                 *uint64      `json:"age_ms"`
	Freshness             string       `json:"freshness"`
	DERPRegions           []DERPRegion `json:"derp_regions"`
	NAT                   NAT          `json:"nat"`
}

type DERPRegion struct {
	ID          uint16          `json:"id"`
	Name        *string         `json:"name"`
	LatencyMS   *float64        `json:"latency_ms"`
	Metric      string          `json:"metric"`
	Observation PrivateEvidence `json:"observation"`
}

type NAT struct {
	UDP                        *bool        `json:"udp"`
	UDPSendOK                  *bool        `json:"udp_send_ok"`
	IPv4                       *bool        `json:"ipv4"`
	IPv4SendOK                 *bool        `json:"ipv4_send_ok"`
	IPv6                       *bool        `json:"ipv6"`
	IPv6SendOK                 *bool        `json:"ipv6_send_ok"`
	MappingVariesByDestination *bool        `json:"mapping_varies_by_destination"`
	PortMapping                *PortMapping `json:"port_mapping"`
}

type PortMapping struct {
	UPnP *bool `json:"upnp"`
	PMP  *bool `json:"pmp"`
	PCP  *bool `json:"pcp"`
}

type RelaySessionsResponse struct {
	ObservationGeneration uint64         `json:"observation_generation"`
	RelayState            string         `json:"relay_state"`
	ReportedUDPPort       *uint16        `json:"reported_udp_port"`
	SessionCount          uint64         `json:"session_count"`
	ActiveCount           *uint64        `json:"active_count"`
	SampleAtUnixMS        *uint64        `json:"sample_at_unix_ms"`
	Items                 []RelaySession `json:"items"`
	NextCursor            *string        `json:"next_cursor"`
	Coverage              string         `json:"coverage"`
}

type RelaySession struct {
	SessionAlias        string             `json:"session_alias"`
	Active              *bool              `json:"active"`
	PacketsTXDelta      *uint64            `json:"packets_tx_delta"`
	OverlayBytesTXDelta *uint64            `json:"overlay_bytes_tx_delta"`
	DirectionalDeltas   *DirectionalDeltas `json:"directional_deltas"`
}

type InboundListResponse struct {
	Items      []Gate  `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

type Gate struct {
	LeaseID           string          `json:"lease_id"`
	LeaseRevision     uint64          `json:"lease_revision"`
	GateName          string          `json:"gate_name"`
	State             string          `json:"state"`
	ListenPort        uint16          `json:"listen_port"`
	Target            string          `json:"target"`
	ExpiresAtUnixMS   uint64          `json:"expires_at_unix_ms"`
	ActiveConnections uint64          `json:"active_connections"`
	Counts            GateCounts      `json:"counts"`
	Observation       PrivateEvidence `json:"observation"`
}

type TunnelOpenRequest struct {
	StreamID        string      `json:"stream_id"`
	Generation      uint64      `json:"generation"`
	Destination     Destination `json:"destination"`
	DialTimeoutMS   uint64      `json:"dial_timeout_ms"`
	RouteRef        string      `json:"route_ref,omitempty"`
	DiagnosticRunID string      `json:"diagnostic_run_id,omitempty"`
}

type Destination struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

type LogoutRequest struct {
	IdentityRef string   `json:"identity_ref"`
	Deadline    Deadline `json:"deadline"`
}

type LogoutResponse struct {
	OperationID string `json:"operation_id"`
	LogoutState string `json:"logout_state"`
}

type ShutdownRequest struct {
	ReasonCode string `json:"reason_code"`
}

type ShutdownResponse struct {
	Closing       bool   `json:"closing"`
	RevokedCounts Counts `json:"revoked_counts"`
}

// WatchData is selected by type and, for events, data.kind.
type WatchData interface{ watchData() }

func (SnapshotBegin) watchData()       {}
func (SnapshotPeers) watchData()       {}
func (SnapshotEnd) watchData()         {}
func (Gap) watchData()                 {}
func (Heartbeat) watchData()           {}
func (PathTransition) watchData()      {}
func (ControlUpdate) watchData()       {}
func (RelayUpdate) watchData()         {}
func (GateUpdate) watchData()          {}
func (PeerDirectoryUpdate) watchData() {}

// Error deliberately omits untrusted message text.
func (e *IPCError) Error() string { return e.Code }

func (e *IPCError) HTTPStatus() int {
	switch e.Code {
	case "invalid_request":
		return http.StatusBadRequest
	case "authentication_failed":
		return http.StatusUnauthorized
	case "capability_disabled", "lockdown", "window_closed", "peer_denied", "target_denied":
		return http.StatusForbidden
	case "lease_not_found", "peer_not_found":
		return http.StatusNotFound
	case "instance_mismatch", "generation_mismatch", "policy_hash_mismatch", "commit_permit_invalid", "request_id_conflict", "revision_mismatch", "identity_in_use", "port_conflict", "needs_login":
		return http.StatusConflict
	case "lease_expired", "request_expired":
		return http.StatusGone
	case "protocol_unsupported":
		return http.StatusUpgradeRequired
	case "budget_exhausted":
		return http.StatusTooManyRequests
	case "plugin_not_ready", "netstack_unavailable", "peer_view_stale", "relay_unavailable", "relay_suspend_guard_unavailable", "revocation_unconfirmed":
		return http.StatusServiceUnavailable
	case "operation_timeout":
		return http.StatusGatewayTimeout
	}
	return 0
}
