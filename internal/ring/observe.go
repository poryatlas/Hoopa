package ring

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	PublicWatchEventLimit = 4096
	PublicWatchQueueDepth = 128
	PublicWatchMaxReaders = 16
	PublicWatchMaxLine    = 64 << 10
	PublicWatchWriteLimit = 2 * time.Second
	MaxPeerHistoryEntries = 128
	MaxPeerHistoryPeers   = 128
	HistoryRetention      = 24 * time.Hour

	defaultWatchHeartbeat = 30 * time.Second
	defaultPathFreshness  = 15 * time.Second
	defaultL6PollInterval = 10 * time.Millisecond
	defaultL6Milestone2   = 500 * time.Millisecond
)

var (
	ErrInvalidWatchCursor    = errors.New("invalid_request")
	ErrWatchSubscribersLimit = errors.New("budget_exhausted")
	ErrWindowClosed          = errors.New("window_closed")
	ErrL6CancelledDraining   = errors.New("l6_cancelled_timeout")
	ErrL6AlreadyActive       = errors.New("budget_exhausted")

	l6RunIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// PublicEvidence matches the sanitized Control API v6 Evidence schema.
type PublicEvidence struct {
	Source     string  `json:"source"`
	ObservedAt *string `json:"observed_at"`
	AgeMS      *uint64 `json:"age_ms"`
	Freshness  string  `json:"freshness"`
	Confidence string  `json:"confidence"`
	Coverage   string  `json:"coverage"`
}

// PeerDTO matches the public Control API v6 Peer schema.
type PeerDTO struct {
	ID            string         `json:"id"`
	Alias         string         `json:"alias"`
	Online        *bool          `json:"online"`
	LastSeen      *string        `json:"last_seen"`
	HomeDERP      *uint16        `json:"home_derp"`
	Path          string         `json:"path"`
	RTTMS         *float64       `json:"rtt_ms"`
	BaselineRTTMS *float64       `json:"baseline_rtt_ms"`
	Observation   PublicEvidence `json:"observation"`
}

// PeerPathSummary aggregates peer path counts for Status.
type PeerPathSummary struct {
	Direct     uint64 `json:"direct"`
	PeerRelay  uint64 `json:"peer_relay"`
	DERP       uint64 `json:"derp"`
	DERPLikely uint64 `json:"derp_likely"`
	Idle       uint64 `json:"idle"`
	Unknown    uint64 `json:"unknown"`
}

// PortMappingDTO matches Control API v6 PortMappingEvidence.
type PortMappingDTO struct {
	UPnP *bool `json:"upnp"`
	PMP  *bool `json:"pmp"`
	PCP  *bool `json:"pcp"`
}

// NATDTO matches Control API v6 NAT.
type NATDTO struct {
	UDP                        *bool           `json:"udp"`
	UDPSendOK                  *bool           `json:"udp_send_ok"`
	IPv4                       *bool           `json:"ipv4"`
	IPv4SendOK                 *bool           `json:"ipv4_send_ok"`
	IPv6                       *bool           `json:"ipv6"`
	IPv6SendOK                 *bool           `json:"ipv6_send_ok"`
	MappingVariesByDestination *bool           `json:"mapping_varies_by_destination"`
	PortMapping                *PortMappingDTO `json:"port_mapping"`
}

// PossibleCauseDTO matches Control API v6 PossibleCause.
type PossibleCauseDTO struct {
	Code        string  `json:"code"`
	Confidence  string  `json:"confidence"`
	EvidenceRef *string `json:"evidence_ref"`
}

// DegradationWarningDTO matches Control API v6 DegradationWarning.
type DegradationWarningDTO struct {
	Code             string             `json:"code"`
	Severity         string             `json:"severity"`
	PeerAlias        *string            `json:"peer_alias"`
	PreviousPath     *string            `json:"previous_path"`
	CurrentPath      *string            `json:"current_path"`
	Region           *uint16            `json:"region"`
	BaselineRTTMS    *float64           `json:"baseline_rtt_ms"`
	CurrentRTTMS     *float64           `json:"current_rtt_ms"`
	DeltaRTTMS       *float64           `json:"delta_rtt_ms"`
	DurationSec      *uint64            `json:"duration_sec"`
	Confidence       string             `json:"confidence"`
	ObservedNAT      *NATDTO            `json:"observed_nat"`
	PossibleCauses   []PossibleCauseDTO `json:"possible_causes"`
	SuggestedCommand string             `json:"suggested_command"`
}

// RelayDirectionDeltaDTO matches Control API v6 RelayDirectionDelta.
type RelayDirectionDeltaDTO struct {
	ClientAToBPacketsTXDelta      *uint64 `json:"client_a_to_b_packets_tx_delta"`
	ClientAToBOverlayBytesTXDelta *uint64 `json:"client_a_to_b_overlay_bytes_tx_delta"`
	ClientBToAPacketsTXDelta      *uint64 `json:"client_b_to_a_packets_tx_delta"`
	ClientBToAOverlayBytesTXDelta *uint64 `json:"client_b_to_a_overlay_bytes_tx_delta"`
}

// RelayRevocationDTO matches Control API v6 RelayRevocation.
type RelayRevocationDTO struct {
	SessionsZero *bool `json:"sessions_zero"`
	PrefsCleared *bool `json:"prefs_cleared"`
	UDPReleased  *bool `json:"udp_released"`
}

// RelayStatusDTO matches Control API v6 RelayStatus.
type RelayStatusDTO struct {
	Configured          bool                    `json:"configured"`
	Effective           *bool                   `json:"effective"`
	Authorized          *bool                   `json:"authorized"`
	Bound               *bool                   `json:"bound"`
	Active              *bool                   `json:"active"`
	ReportedUDPPort     *uint16                 `json:"reported_udp_port"`
	LocalCapability     *bool                   `json:"local_capability"`
	GrantEvidence       PublicEvidence          `json:"grant_evidence"`
	ExternalUDPEvidence PublicEvidence          `json:"external_udp_evidence"`
	AllocatedCount      *uint64                 `json:"allocated_count"`
	BoundCount          *uint64                 `json:"bound_count"`
	ActiveCount         *uint64                 `json:"active_count"`
	PacketsTXDelta      *uint64                 `json:"packets_tx_delta"`
	OverlayBytesTXDelta *uint64                 `json:"overlay_bytes_tx_delta"`
	DirectionalDeltas   *RelayDirectionDeltaDTO `json:"directional_deltas"`
	Observation         PublicEvidence          `json:"observation"`
	Revocation          RelayRevocationDTO      `json:"revocation"`
}

// SourceLayerSummaryDTO matches Control API v6 SourceLayerSummary.
type SourceLayerSummaryDTO struct {
	Layer string `json:"layer"`
	State string `json:"state"`
	Peers uint64 `json:"peers"`
	Tags  uint64 `json:"tags"`
}

// GateCountsDTO matches Control API v6 GateCounts.
type GateCountsDTO struct {
	Accepted       uint64            `json:"accepted"`
	Allowed        uint64            `json:"allowed"`
	RejectedByCode map[string]uint64 `json:"rejected_by_code"`
	TargetFailures uint64            `json:"target_failures"`
	AppRXBytes     uint64            `json:"app_rx_bytes"`
	AppTXBytes     uint64            `json:"app_tx_bytes"`
}

// GateDTO matches Control API v6 Gate.
type GateDTO struct {
	Name               string                  `json:"name"`
	LeaseID            string                  `json:"lease_id"`
	LeaseRevision      uint64                  `json:"lease_revision"`
	State              string                  `json:"state"`
	Target             string                  `json:"target"`
	Port               uint16                  `json:"port"`
	OpenedAt           string                  `json:"opened_at"`
	RequestedExpiresAt string                  `json:"requested_expires_at"`
	ExpiresAt          string                  `json:"expires_at"`
	RemainingSec       uint64                  `json:"remaining_sec"`
	ShortenedBy        *string                 `json:"shortened_by"`
	SourceSummary      []SourceLayerSummaryDTO `json:"source_summary"`
	ActiveConnections  uint64                  `json:"active_connections"`
	Counts             GateCountsDTO           `json:"counts"`
	Observation        PublicEvidence          `json:"observation"`
}

// ActiveGateSummaryDTO matches Control API v6 ActiveGateSummary.
type ActiveGateSummaryDTO struct {
	Name              string `json:"name"`
	LeaseID           string `json:"lease_id"`
	Port              uint16 `json:"port"`
	ExpiresAt         string `json:"expires_at"`
	RemainingSec      uint64 `json:"remaining_sec"`
	ActiveConnections uint64 `json:"active_connections"`
}

// LegacyScopeDTO matches Control API v6 LegacyScope.
type LegacyScopeDTO struct {
	Alias  string `json:"alias"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

// LegacyBlockerDTO matches Control API v6 Blocker.
type LegacyBlockerDTO struct {
	Code       string  `json:"code"`
	ScopeAlias *string `json:"scope_alias"`
	Message    string  `json:"message"`
	Field      string  `json:"field,omitempty"`
}

// LegacyExposureSummaryDTO matches Control API v6 LegacyExposureSummary.
type LegacyExposureSummaryDTO struct {
	LegacyPresent *bool              `json:"legacy_present"`
	Ready         bool               `json:"ready"`
	VerifiedAt    *string            `json:"verified_at"`
	ScopeCount    uint64             `json:"scope_count"`
	BlockerCount  uint64             `json:"blocker_count"`
	Scopes        []LegacyScopeDTO   `json:"scopes"`
	Blockers      []LegacyBlockerDTO `json:"blockers"`
	Truncated     bool               `json:"truncated"`
}

// PublicPluginStatus matches Status.plugin.
type PublicPluginStatus struct {
	State            string         `json:"state"`
	Version          *string        `json:"version"`
	IdentityMatch    *bool          `json:"identity_match"`
	BackendState     *string        `json:"backend_state"`
	LoginOperationID *string        `json:"login_operation_id"`
	Observation      PublicEvidence `json:"observation"`
}

// PublicBridgeStatus matches Status.bridge.
type PublicBridgeStatus struct {
	State    string `json:"state"`
	Verified *bool  `json:"verified"`
}

// PublicWindow matches Control API v6 Window.
type PublicWindow struct {
	ID           string            `json:"id"`
	InstanceID   string            `json:"instance_id"`
	StartsAt     string            `json:"starts_at"`
	EndsAt       string            `json:"ends_at"`
	Capabilities wire.Capabilities `json:"capabilities"`
}

// PublicCapabilityDeadlines matches Status.capability_deadlines.
type PublicCapabilityDeadlines struct {
	Outbound *string `json:"outbound"`
	Inbound  *string `json:"inbound"`
	Relay    *string `json:"relay"`
}

// PublicCapabilityDetail describes per-capability authorization semantics.
type PublicCapabilityDetail struct {
	AuthorizationKind string   `json:"authorization_kind"`
	HardEnd           *string  `json:"hard_end,omitempty"`
	WireEnd           *string  `json:"wire_end,omitempty"`
	RotateAt          *string  `json:"rotate_at,omitempty"`
	AutoRenew         bool     `json:"auto_renew"`
	TicketRotation    bool     `json:"ticket_rotation"`
	LimitedBy         []string `json:"limited_by,omitempty"`
}

// PublicCapabilityDetails exposes per-capability authorization transparency.
type PublicCapabilityDetails struct {
	Outbound *PublicCapabilityDetail `json:"outbound,omitempty"`
	Inbound  *PublicCapabilityDetail `json:"inbound,omitempty"`
	Relay    *PublicCapabilityDetail `json:"relay,omitempty"`
}

// ClockDiagnosticsDTO exposes three-clock telemetry and wake/fault recovery state.
type ClockDiagnosticsDTO struct {
	BootMinusMonoMS   *int64  `json:"boot_minus_mono_ms,omitempty"`
	UTCMinusBootMS    *int64  `json:"utc_minus_boot_ms,omitempty"`
	UTCDeltaMS        *int64  `json:"utc_delta_ms,omitempty"`
	KernelWakeCounter *uint64 `json:"kernel_wake_counter,omitempty"`
	KernelWakeKnown   bool    `json:"kernel_wake_known"`
	ClockFaultKind    string  `json:"clock_fault_kind,omitempty"`
	RecoveryState     string  `json:"recovery_state,omitempty"`
	RecoveryBlocker   string  `json:"recovery_blocker,omitempty"`
}

// PublicStatus matches the Control API v6 Status DTO.
type PublicStatus struct {
	Desired                      wire.Capabilities         `json:"desired"`
	ConfigUncommitted            bool                      `json:"config_uncommitted,omitempty"`
	Effective                    *wire.Capabilities        `json:"effective"`
	Mode                         *string                   `json:"mode"`
	Phase                        string                    `json:"phase"`
	AuthGeneration               uint64                    `json:"auth_generation"`
	InstanceID                   *string                   `json:"instance_id"`
	Plugin                       PublicPluginStatus        `json:"plugin"`
	Bridge                       PublicBridgeStatus        `json:"bridge"`
	Lockdown                     *bool                     `json:"lockdown"`
	StopReason                   *string                   `json:"stop_reason"`
	ExpiresAt                    *string                   `json:"expires_at"`
	RemainingSec                 *uint64                   `json:"remaining_sec"`
	CapabilityDeadlines          PublicCapabilityDeadlines `json:"capability_deadlines"`
	CurrentWindow                *PublicWindow             `json:"current_window"`
	NextWindow                   *PublicWindow             `json:"next_window"`
	SuppressedWindowID           *string                   `json:"suppressed_window_id"`
	TemplateArmed                *bool                     `json:"template_armed,omitempty"`
	StopProtection               *string                   `json:"stop_protection,omitempty"`
	StopTriggerReason            *string                   `json:"stop_trigger_reason,omitempty"`
	AuthorizationKind            *string                   `json:"authorization_kind,omitempty"`
	SessionDeadline              *string                   `json:"session_deadline,omitempty"`
	HardEnd                      *string                   `json:"hard_end,omitempty"`
	WireEnd                      *string                   `json:"wire_end,omitempty"`
	RotateAt                     *string                   `json:"rotate_at,omitempty"`
	AutoRenew                    *bool                     `json:"auto_renew,omitempty"`
	TicketRotation               *bool                     `json:"ticket_rotation,omitempty"`
	LimitedBy                    []string                  `json:"limited_by,omitempty"`
	CapabilityDetails            *PublicCapabilityDetails  `json:"capability_details,omitempty"`
	ClockDiagnostics             *ClockDiagnosticsDTO      `json:"clock_diagnostics,omitempty"`
	ControlConnected             *bool                     `json:"control_connected"`
	ControlObservation           PublicEvidence            `json:"control_observation"`
	HomeDERP                     *uint16                   `json:"home_derp"`
	KeyExpiryAt                  *string                   `json:"key_expiry_at"`
	KeyExpiryRemainingSec        *int64                    `json:"key_expiry_remaining_sec"`
	PeerPathSummary              *PeerPathSummary          `json:"peer_path_summary"`
	DegradationWarnings          []DegradationWarningDTO   `json:"degradation_warnings"`
	DegradationWarningsTruncated bool                      `json:"degradation_warnings_truncated"`
	GateCount                    *uint64                   `json:"gate_count"`
	ActiveGates                  []ActiveGateSummaryDTO    `json:"active_gates"`
	ActiveGatesTruncated         *bool                     `json:"active_gates_truncated"`
	Relay                        RelayStatusDTO            `json:"relay"`
	LegacyExposure               LegacyExposureSummaryDTO  `json:"legacy_exposure"`
	Observation                  PublicEvidence            `json:"observation"`
}

func formatOptionalRFC3339(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// StopProtectionAndTrigger separates durable stop protection layers from the
// underlying trigger reason for operator status displays.
func StopProtectionAndTrigger(a RingAuthorizationState, now time.Time) (protection, trigger string) {
	switch {
	case a.Lockdown.Active:
		protection = "lockdown"
	case a.ManualStop.Active:
		protection = "manual_stop"
	case !a.SuppressionEnd.IsZero() && a.SuppressionEnd.After(now.UTC()):
		protection = "idle_suppression"
	}
	if a.Phase == "ready" {
		return protection, ""
	}
	switch {
	case a.Lockdown.Active:
		if a.Lockdown.Reason != "" {
			trigger = a.Lockdown.Reason
		} else {
			trigger = "lockdown"
		}
	case a.ManualStop.Active:
		switch a.ManualStop.Reason {
		case "", "manual":
			trigger = "manual_stop"
		default:
			trigger = a.ManualStop.Reason
		}
	case !a.SuppressionEnd.IsZero() && a.SuppressionEnd.After(now.UTC()):
		trigger = "idle_suppressed"
	case a.StopReason != "":
		trigger = a.StopReason
	}
	return protection, trigger
}

// PopulatePublicStatusTransparency projects durable template_armed state,
// authorization transparency metadata, stop protection/trigger separation, and
// clock diagnostics onto a PublicStatus DTO.
func PopulatePublicStatusTransparency(st *PublicStatus, a RingAuthorizationState, now time.Time, clockDiag *ClockDiagnosticsDTO) {
	if st == nil {
		return
	}
	if a.Phase != "unknown" {
		armed := a.Binding.TemplateArmed
		st.TemplateArmed = &armed
	}
	protection, trigger := StopProtectionAndTrigger(a, now)
	if protection != "" {
		st.StopProtection = &protection
	}
	if trigger != "" {
		st.StopTriggerReason = &trigger
	}
	auth := a.Authorization
	kind := auth.AuthorizationKind
	if kind == "" {
		if a.Effective == (wire.Capabilities{}) {
			kind = "none"
		}
	}
	if kind != "" {
		st.AuthorizationKind = &kind
	}
	if a.Effective != (wire.Capabilities{}) {
		st.SessionDeadline = formatOptionalRFC3339(auth.SessionDeadline)
		st.HardEnd = formatOptionalRFC3339(auth.HardEnd)
		st.WireEnd = formatOptionalRFC3339(auth.WireEnd)
		st.RotateAt = formatOptionalRFC3339(auth.RotateAt)
		autoRenew := auth.AutoRenew
		ticketRotation := auth.TicketRotation
		st.AutoRenew = &autoRenew
		st.TicketRotation = &ticketRotation
		if len(auth.LimitedBy) > 0 {
			st.LimitedBy = cloneStrings(auth.LimitedBy)
		}
		st.CapabilityDetails = auth.ToPublicDetails()
	}
	if clockDiag != nil {
		cp := *clockDiag
		if clockDiag.BootMinusMonoMS != nil {
			v := *clockDiag.BootMinusMonoMS
			cp.BootMinusMonoMS = &v
		}
		if clockDiag.UTCMinusBootMS != nil {
			v := *clockDiag.UTCMinusBootMS
			cp.UTCMinusBootMS = &v
		}
		if clockDiag.UTCDeltaMS != nil {
			v := *clockDiag.UTCDeltaMS
			cp.UTCDeltaMS = &v
		}
		if clockDiag.KernelWakeCounter != nil {
			v := *clockDiag.KernelWakeCounter
			cp.KernelWakeCounter = &v
		}
		st.ClockDiagnostics = &cp
	}
}

// HistoryItemDTO matches Control API v6 HistoryItem.
type HistoryItemDTO struct {
	Seq           uint64                 `json:"seq"`
	InstanceID    string                 `json:"instance_id"`
	ObservedAt    string                 `json:"observed_at"`
	Kind          string                 `json:"kind"`
	PeerAlias     *string                `json:"peer_alias"`
	Code          *string                `json:"code"`
	PreviousPath  *string                `json:"previous_path"`
	Path          string                 `json:"path"`
	Region        *uint16                `json:"region"`
	RTTMS         *float64               `json:"rtt_ms"`
	DeltaRTTMS    *float64               `json:"delta_rtt_ms"`
	DurationSec   *uint64                `json:"duration_sec"`
	Warning       *DegradationWarningDTO `json:"warning"`
	RelaySnapshot *RelayStatusDTO        `json:"relay_snapshot"`
	GateSnapshot  *GateDTO               `json:"gate_snapshot"`
	Observation   PublicEvidence         `json:"observation"`
}

// PublicWatchSource identifies the producer of a public watch frame.
type PublicWatchSource struct {
	Kind             string  `json:"kind"`
	PluginInstanceID *string `json:"plugin_instance_id"`
}

// PublicWatchFrame matches the exact Control API v6 NDJSON outer frame.
type PublicWatchFrame struct {
	Type           string            `json:"type"`
	Seq            *uint64           `json:"seq"`
	WatermarkSeq   *uint64           `json:"watermark_seq"`
	InstanceID     string            `json:"instance_id"`
	AuthGeneration uint64            `json:"auth_generation"`
	ObservedAt     string            `json:"observed_at"`
	Cursor         *string           `json:"cursor"`
	Source         PublicWatchSource `json:"source"`
	Data           any               `json:"data"`
}

type PublicSnapshotBeginData struct {
	Status     PublicStatus `json:"status"`
	PeerTotal  uint64       `json:"peer_total"`
	ChunkCount uint64       `json:"chunk_count"`
}

type PublicSnapshotPeersData struct {
	ChunkIndex uint64    `json:"chunk_index"`
	Peers      []PeerDTO `json:"peers"`
}

type PublicSnapshotEndData struct {
	PeerTotal uint64 `json:"peer_total"`
}

type PublicGapData struct {
	Reason             string  `json:"reason"`
	HeadSeq            uint64  `json:"head_seq"`
	MissingFrom        *uint64 `json:"missing_from"`
	MissingTo          *uint64 `json:"missing_to"`
	PreviousInstanceID *string `json:"previous_instance_id"`
}

// PublicWatchCursor is encoded into opaque base64url cursors bound to stream
// instance, sequence and peer filter.
type PublicWatchCursor struct {
	Version    int    `json:"v"`
	InstanceID string `json:"i"`
	Seq        uint64 `json:"s"`
	Peer       string `json:"p,omitempty"`
}

func EncodeWatchCursor(c PublicWatchCursor) string {
	c.Version = 1
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func DecodeWatchCursor(raw string) (PublicWatchCursor, error) {
	if raw == "" || len(raw) > 512 {
		return PublicWatchCursor{}, ErrInvalidWatchCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return PublicWatchCursor{}, ErrInvalidWatchCursor
	}
	var c PublicWatchCursor
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.Version != 1 || c.InstanceID == "" {
		return PublicWatchCursor{}, ErrInvalidWatchCursor
	}
	if dec.Decode(new(any)) != io.EOF {
		return PublicWatchCursor{}, ErrInvalidWatchCursor
	}
	return c, nil
}

// WatchClient is satisfied by *wire.Client for RunWatchLoop.
type WatchClient interface {
	Watch(ctx context.Context, gen uint64, cursor *wire.WatchCursor) (*wire.WatchStream, error)
}

var _ WatchClient = (*wire.Client)(nil)

// ObserveHubOptions configures ObserveHub.
type ObserveHubOptions struct {
	Now               func() time.Time
	StatusProvider    func(now time.Time) PublicStatus
	OnEvent           func(HistoryItemDTO)
	HeartbeatInterval time.Duration
	WriteTimeout      time.Duration
}

type hubEvent struct {
	seq          uint64
	at           time.Time
	authGen      uint64
	peerID       string
	peerAlias    string
	source       PublicWatchSource
	item         HistoryItemDTO
	privateFrame bool
}

type hubReader struct {
	peerFilter string
	queue      chan hubEvent
	done       chan struct{}
}

type privateSnapshotStage struct {
	instanceID string
	authGen    uint64
	watermark  uint64
	status     wire.StatusResponse
	peerTotal  uint64
	chunkCount uint64
	nextChunk  uint64
	peers      []wire.PeerSnapshot
}

// ObserveHub maintains the daemon's live observation cache from private
// /v2/watch streams, serves bounded history queries, and streams resumable
// multi-frame public /v2/ring/watch NDJSON.
type ObserveHub struct {
	mu                sync.Mutex
	watchInstanceID   string
	now               func() time.Time
	statusProvider    func(now time.Time) PublicStatus
	onEvent           func(HistoryItemDTO)
	heartbeatInterval time.Duration
	writeTimeout      time.Duration

	// Live private plugin observation state.
	pluginOnline     bool
	cacheStale       bool
	staleReason      string
	pluginInstanceID string
	pluginSeq        uint64
	authGeneration   uint64
	hasStatus        bool
	status           wire.StatusResponse
	peers            map[string]wire.PeerSnapshot
	latestRelay      *wire.RelayUpdate
	gates            map[string]wire.GateUpdate
	stage            *privateSnapshotStage

	// Public daemon-owned watch sequence, bounded buffers and history.
	head        uint64
	floor       uint64
	ring        [PublicWatchEventLimit]hubEvent
	ringCount   uint64
	history     []hubEvent
	peerHistory map[string][]hubEvent
	readers     map[*hubReader]struct{}
	warnings    []DegradationWarningDTO
}

func randomWatchID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func NewObserveHub(opts ObserveHubOptions) *ObserveHub {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = defaultWatchHeartbeat
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = PublicWatchWriteLimit
	}
	return &ObserveHub{
		watchInstanceID:   randomWatchID(),
		now:               opts.Now,
		statusProvider:    opts.StatusProvider,
		onEvent:           opts.OnEvent,
		heartbeatInterval: opts.HeartbeatInterval,
		writeTimeout:      opts.WriteTimeout,
		cacheStale:        true,
		peers:             make(map[string]wire.PeerSnapshot),
		gates:             make(map[string]wire.GateUpdate),
		peerHistory:       make(map[string][]hubEvent),
		readers:           make(map[*hubReader]struct{}),
	}
}

func (h *ObserveHub) SetStatusProvider(fn func(now time.Time) PublicStatus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.statusProvider = fn
}

func (h *ObserveHub) SetOnEvent(fn func(HistoryItemDTO)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onEvent = fn
}

func (h *ObserveHub) ActiveWarnings() []DegradationWarningDTO {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.warnings == nil {
		return nil
	}
	out := make([]DegradationWarningDTO, len(h.warnings))
	copy(out, h.warnings)
	return out
}

func (h *ObserveHub) notifyEvent(fn func(HistoryItemDTO), item HistoryItemDTO) {
	if fn != nil {
		fn(item)
	}
}

func (h *ObserveHub) WatchInstanceID() string {
	return h.watchInstanceID
}

func (h *ObserveHub) HeadSeq() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.head
}

func (h *ObserveHub) CachedStatus() (status wire.StatusResponse, ok bool, stale bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.status, h.hasStatus, h.cacheStale || !h.pluginOnline
}

func (h *ObserveHub) CachedPeers() []wire.PeerSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]wire.PeerSnapshot, 0, len(h.peers))
	for _, p := range h.peers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PeerStableID < out[j].PeerStableID
	})
	return out
}

func (h *ObserveHub) PublicPeers(now time.Time) []PeerDTO {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.publicPeersLocked(now, "")
}

func (h *ObserveHub) PeerPathSummary(now time.Time) *PeerPathSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.pluginOnline || h.cacheStale || !h.hasStatus {
		return nil
	}
	return h.peerPathSummaryLocked(now)
}

func (h *ObserveHub) LatestRelay() (*wire.RelayUpdate, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.latestRelay == nil {
		return nil, false
	}
	cp := *h.latestRelay
	if cp.DirectionalDeltas != nil {
		dd := *cp.DirectionalDeltas
		cp.DirectionalDeltas = &dd
	}
	return &cp, true
}

func (h *ObserveHub) Gates() []wire.GateUpdate {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]wire.GateUpdate, 0, len(h.gates))
	for _, g := range h.gates {
		cp := g
		cp.Counts.RejectedByCode = cloneUint64Map(g.Counts.RejectedByCode)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GateName != out[j].GateName {
			return out[i].GateName < out[j].GateName
		}
		return out[i].LeaseID < out[j].LeaseID
	})
	return out
}

func (h *ObserveHub) LiveGates() []wire.GateUpdate {
	all := h.Gates()
	out := make([]wire.GateUpdate, 0, len(all))
	for _, g := range all {
		if g.State == "open" {
			out = append(out, g)
		}
	}
	return out
}

func (h *ObserveHub) MarkPluginDisconnected(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pluginOnline = false
	h.cacheStale = true
	h.staleReason = reason
	h.stage = nil
	if h.hasStatus {
		h.status.Observation.Freshness = "stale"
		h.status.ControlObservation.Freshness = "stale"
	}
	for id, p := range h.peers {
		p.Observation.Freshness = "stale"
		h.peers[id] = p
	}
	if h.latestRelay != nil {
		h.latestRelay.Observation.Freshness = "stale"
	}
	for id, g := range h.gates {
		g.Observation.Freshness = "stale"
		h.gates[id] = g
	}
}

func (h *ObserveHub) ApplyPrivateFrame(f wire.WatchFrame) error {
	var emitted *HistoryItemDTO
	var onEvent func(HistoryItemDTO)
	err := func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		onEvent = h.onEvent
		now := h.now().UTC()
		at := time.UnixMilli(int64(f.ObservedAtUnixMS)).UTC()
		if f.ObservedAtUnixMS == 0 {
			at = now
		}
		switch d := f.Data.(type) {
		case *wire.SnapshotBegin:
			if f.WatermarkSeq == nil {
				return errors.New("snapshot_begin missing watermark_seq")
			}
			h.stage = &privateSnapshotStage{
				instanceID: f.InstanceID,
				authGen:    f.AuthGeneration,
				watermark:  *f.WatermarkSeq,
				status:     d.Status,
				peerTotal:  d.PeerTotal,
				chunkCount: d.ChunkCount,
				peers:      make([]wire.PeerSnapshot, 0, d.PeerTotal),
			}
			return nil
		case *wire.SnapshotPeers:
			if h.stage == nil || f.WatermarkSeq == nil || *f.WatermarkSeq != h.stage.watermark || d.ChunkIndex != h.stage.nextChunk {
				h.stage = nil
				return errors.New("snapshot_peers sequence mismatch")
			}
			h.stage.peers = append(h.stage.peers, d.Peers...)
			h.stage.nextChunk++
			return nil
		case *wire.SnapshotEnd:
			if h.stage == nil || f.WatermarkSeq == nil || *f.WatermarkSeq != h.stage.watermark ||
				h.stage.nextChunk != h.stage.chunkCount || uint64(len(h.stage.peers)) != h.stage.peerTotal || d.PeerTotal != h.stage.peerTotal {
				h.stage = nil
				return errors.New("snapshot_end completeness mismatch")
			}
			h.pluginInstanceID = h.stage.instanceID
			h.authGeneration = h.stage.authGen
			h.pluginSeq = h.stage.watermark
			h.status = h.stage.status
			h.hasStatus = true
			h.pluginOnline = true
			h.cacheStale = false
			h.staleReason = ""
			h.peers = make(map[string]wire.PeerSnapshot, len(h.stage.peers))
			for _, p := range h.stage.peers {
				h.peers[p.PeerStableID] = p
			}
			h.stage = nil
			return nil
		case *wire.Heartbeat:
			h.pluginOnline = true
			h.cacheStale = false
			if f.AuthGeneration > 0 {
				h.authGeneration = f.AuthGeneration
			}
			return nil
		case *wire.Gap:
			h.stage = nil
			h.pluginInstanceID = f.InstanceID
			h.authGeneration = f.AuthGeneration
			h.pluginSeq = d.HeadSeq
			h.cacheStale = true
			h.staleReason = d.Reason
			src := h.pluginSourceLocked()
			code := d.Reason
			if code == "" {
				code = "upstream_gap"
			}
			item := HistoryItemDTO{
				ObservedAt:  at.Format(time.RFC3339),
				Kind:        "gap",
				Code:        &code,
				Path:        "unknown",
				Observation: PublicEvidence{Source: "ipn", ObservedAt: ptrString(at.Format(time.RFC3339)), AgeMS: ptrUint64(0), Freshness: "stale", Confidence: "unknown", Coverage: "partial"},
			}
			it := h.appendEventLocked(at, f.AuthGeneration, "", "", src, item)
			emitted = &it
			return nil
		case *wire.PathTransition:
			h.updateMetaLocked(f)
			alias := d.PeerStableID
			if p, ok := h.peers[d.PeerStableID]; ok {
				if p.Alias != "" {
					alias = p.Alias
				}
				p.Path = d.Path
				p.ObservationGeneration = d.ObservationGeneration
				p.RTTMS = d.RTTMS
				p.BaselineRTTMS = d.BaselineRTTMS
				p.LastHandshakeUnixMS = d.LastHandshakeUnixMS
				p.Observation = d.Observation
				h.peers[d.PeerStableID] = p
			}
			item := HistoryItemDTO{
				ObservedAt:   at.Format(time.RFC3339),
				Kind:         "path_transition",
				PeerAlias:    ptrString(alias),
				PreviousPath: cloneStringPtr(d.PreviousPath),
				Path:         d.Path,
				Region:       cloneUint16Ptr(d.Region),
				RTTMS:        cloneFloat64Ptr(d.RTTMS),
				DeltaRTTMS:   cloneFloat64Ptr(d.DeltaRTTMS),
				Observation:  convertPrivateEvidence(d.Observation, now, false),
			}
			it := h.appendEventLocked(at, f.AuthGeneration, d.PeerStableID, alias, h.pluginSourceLocked(), item)
			emitted = &it
			return nil
		case *wire.ControlUpdate:
			h.updateMetaLocked(f)
			h.hasStatus = true
			h.status.ObservationGeneration = d.ObservationGeneration
			h.status.BackendState = d.BackendState
			h.status.ControlConnected = cloneBoolPtr(d.ControlConnected)
			h.status.ControlObservation = d.ControlObservation
			h.status.HomeDERP = cloneUint16Ptr(d.HomeDERP)
			h.status.KeyExpiryAtUnixMS = cloneUint64Ptr(d.KeyExpiryAtUnixMS)
			var code *string
			if d.ControlConnected != nil && !*d.ControlConnected {
				code = ptrString("control_disconnected")
			}
			item := HistoryItemDTO{
				ObservedAt:  at.Format(time.RFC3339),
				Kind:        "control_update",
				Code:        code,
				Path:        "unknown",
				Region:      cloneUint16Ptr(d.HomeDERP),
				Observation: convertPrivateEvidence(d.ControlObservation, now, false),
			}
			it := h.appendEventLocked(at, f.AuthGeneration, "", "", h.pluginSourceLocked(), item)
			emitted = &it
			return nil
		case *wire.RelayUpdate:
			h.updateMetaLocked(f)
			cp := *d
			if d.DirectionalDeltas != nil {
				dd := *d.DirectionalDeltas
				cp.DirectionalDeltas = &dd
			}
			h.latestRelay = &cp
			snap := convertRelayUpdate(cp, now, false)
			item := HistoryItemDTO{
				ObservedAt:    at.Format(time.RFC3339),
				Kind:          "relay_update",
				Path:          "unknown",
				RelaySnapshot: &snap,
				Observation:   convertPrivateEvidence(d.Observation, now, false),
			}
			it := h.appendEventLocked(at, f.AuthGeneration, "", "", h.pluginSourceLocked(), item)
			emitted = &it
			return nil
		case *wire.GateUpdate:
			h.updateMetaLocked(f)
			cp := *d
			cp.Counts.RejectedByCode = cloneUint64Map(d.Counts.RejectedByCode)
			if cp.Counts.RejectedByCode == nil {
				cp.Counts.RejectedByCode = map[string]uint64{}
			}
			h.gates[d.LeaseID] = cp
			snap := convertGateUpdate(cp, now, false)
			item := HistoryItemDTO{
				ObservedAt:   at.Format(time.RFC3339),
				Kind:         "gate_update",
				Path:         "unknown",
				GateSnapshot: &snap,
				Observation:  convertPrivateEvidence(d.Observation, now, false),
			}
			it := h.appendEventLocked(at, f.AuthGeneration, "", "", h.pluginSourceLocked(), item)
			emitted = &it
			return nil
		case *wire.PeerDirectoryUpdate:
			h.updateMetaLocked(f)
			alias := d.PeerStableID
			if d.Action == "upsert" && d.Peer != nil {
				h.peers[d.PeerStableID] = *d.Peer
				if d.Peer.Alias != "" {
					alias = d.Peer.Alias
				}
			} else if d.Action == "remove" {
				if existing, ok := h.peers[d.PeerStableID]; ok && existing.Alias != "" {
					alias = existing.Alias
				}
				delete(h.peers, d.PeerStableID)
			}
			code := d.Action
			obs := PublicEvidence{Source: "ipn", ObservedAt: ptrString(at.Format(time.RFC3339)), AgeMS: ptrUint64(0), Freshness: "fresh", Confidence: "high", Coverage: "complete"}
			if d.Peer != nil {
				obs = convertPrivateEvidence(d.Peer.Observation, now, false)
			}
			item := HistoryItemDTO{
				ObservedAt:  at.Format(time.RFC3339),
				Kind:        "peer_directory_update",
				PeerAlias:   ptrString(alias),
				Code:        &code,
				Path:        "unknown",
				Observation: obs,
			}
			it := h.appendEventLocked(at, f.AuthGeneration, d.PeerStableID, alias, h.pluginSourceLocked(), item)
			emitted = &it
			return nil
		default:
			return errors.New("unsupported watch frame data")
		}
	}()
	if err == nil && emitted != nil {
		h.notifyEvent(onEvent, *emitted)
	}
	return err
}

func (h *ObserveHub) updateMetaLocked(f wire.WatchFrame) {
	h.pluginInstanceID = f.InstanceID
	h.authGeneration = f.AuthGeneration
	if f.Seq != nil {
		h.pluginSeq = *f.Seq
	}
	h.pluginOnline = true
	h.cacheStale = false
}

// RunWatchLoop consumes private /v2/watch frames until ctx is cancelled,
// marking cached state stale whenever the plugin stream disconnects.
func (h *ObserveHub) RunWatchLoop(ctx context.Context, client WatchClient, authGen func() uint64) {
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		h.mu.Lock()
		var cursor *wire.WatchCursor
		if h.pluginInstanceID != "" && h.hasStatus {
			cursor = &wire.WatchCursor{InstanceID: h.pluginInstanceID, AfterSeq: h.pluginSeq}
		}
		h.mu.Unlock()
		var gen uint64
		if authGen != nil {
			gen = authGen()
		}
		stream, err := client.Watch(ctx, gen, cursor)
		if err != nil {
			h.MarkPluginDisconnected("watch_dial_failed")
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 2*time.Second)
			continue
		}
		backoff = 100 * time.Millisecond
		for {
			f, err := stream.Next()
			if err != nil {
				_ = stream.Close()
				h.MarkPluginDisconnected("watch_disconnected")
				break
			}
			if err := h.ApplyPrivateFrame(f); err != nil {
				_ = stream.Close()
				h.MarkPluginDisconnected("watch_frame_invalid")
				break
			}
		}
	}
}

// EmitGateExpiring is the sole producer of public gate_expiring watch events.
// It emits a redacted event carrying both GateSnapshot and Warning without
// leaking raw source peer IDs or tags.
func (h *ObserveHub) EmitGateExpiring(lease RingInboundLease, now time.Time) HistoryItemDTO {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.IsZero() {
		now = h.now()
	}
	now = now.UTC()
	gateDTO := redactGateLease(lease, now)
	rem := gateDTO.RemainingSec
	warn := DegradationWarningDTO{
		Code:             "ring_gate_expiring",
		Severity:         "warning",
		DurationSec:      &rem,
		Confidence:       "high",
		PossibleCauses:   []PossibleCauseDTO{{Code: "gate_lease_near_expiry", Confidence: "high"}},
		SuggestedCommand: "hoopa ring list",
	}
	code := "ring_gate_expiring"
	item := HistoryItemDTO{
		ObservedAt:   now.Format(time.RFC3339),
		Kind:         "gate_expiring",
		Code:         &code,
		Path:         "unknown",
		DurationSec:  &rem,
		Warning:      &warn,
		GateSnapshot: &gateDTO,
		Observation: PublicEvidence{
			Source:     "local",
			ObservedAt: ptrString(now.Format(time.RFC3339)),
			AgeMS:      ptrUint64(0),
			Freshness:  "fresh",
			Confidence: "high",
			Coverage:   "complete",
		},
	}
	src := PublicWatchSource{Kind: "daemon"}
	if h.pluginInstanceID != "" {
		src.PluginInstanceID = ptrString(h.pluginInstanceID)
	}
	return h.appendEventLocked(now, h.authGeneration, "", "", src, item)
}

// EmitWarning records a redacted warning HistoryItem and publishes it to live watchers.
func (h *ObserveHub) EmitWarning(w DegradationWarningDTO, peerStableID string, now time.Time) HistoryItemDTO {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.IsZero() {
		now = h.now()
	}
	now = now.UTC()
	if w.PossibleCauses == nil {
		w.PossibleCauses = []PossibleCauseDTO{}
	}
	h.warnings = append(h.warnings, w)
	if len(h.warnings) > 64 {
		h.warnings = h.warnings[len(h.warnings)-64:]
	}
	path := "unknown"
	if w.CurrentPath != nil && *w.CurrentPath != "" {
		path = *w.CurrentPath
	}
	alias := ""
	if w.PeerAlias != nil {
		alias = *w.PeerAlias
	}
	wCopy := w
	item := HistoryItemDTO{
		ObservedAt:   now.Format(time.RFC3339),
		Kind:         "warning",
		PeerAlias:    cloneStringPtr(w.PeerAlias),
		Code:         ptrString(w.Code),
		PreviousPath: cloneStringPtr(w.PreviousPath),
		Path:         path,
		Region:       cloneUint16Ptr(w.Region),
		RTTMS:        cloneFloat64Ptr(w.CurrentRTTMS),
		DeltaRTTMS:   cloneFloat64Ptr(w.DeltaRTTMS),
		DurationSec:  cloneUint64Ptr(w.DurationSec),
		Warning:      &wCopy,
		Observation: PublicEvidence{
			Source:     "local",
			ObservedAt: ptrString(now.Format(time.RFC3339)),
			AgeMS:      ptrUint64(0),
			Freshness:  "fresh",
			Confidence: w.Confidence,
			Coverage:   "complete",
		},
	}
	src := PublicWatchSource{Kind: "daemon"}
	if h.pluginInstanceID != "" {
		src.PluginInstanceID = ptrString(h.pluginInstanceID)
	}
	return h.appendEventLocked(now, h.authGeneration, peerStableID, alias, src, item)
}

func (h *ObserveHub) pluginSourceLocked() PublicWatchSource {
	src := PublicWatchSource{Kind: "plugin"}
	if h.pluginInstanceID != "" {
		src.PluginInstanceID = ptrString(h.pluginInstanceID)
	}
	return src
}

func (h *ObserveHub) appendEventLocked(at time.Time, authGen uint64, peerID, peerAlias string, src PublicWatchSource, item HistoryItemDTO) HistoryItemDTO {
	h.trimHistoryLocked(at)
	h.head++
	item.Seq = h.head
	item.InstanceID = h.watchInstanceID
	if item.Path == "" {
		item.Path = "unknown"
	}
	ev := hubEvent{
		seq:       h.head,
		at:        at,
		authGen:   authGen,
		peerID:    peerID,
		peerAlias: peerAlias,
		source:    src,
		item:      item,
	}
	h.ring[h.head%PublicWatchEventLimit] = ev
	h.ringCount++
	if h.head > PublicWatchEventLimit && h.head-PublicWatchEventLimit > h.floor {
		h.floor = h.head - PublicWatchEventLimit
	}
	h.history = append(h.history, ev)
	if len(h.history) > PublicWatchEventLimit {
		h.history = h.history[len(h.history)-PublicWatchEventLimit:]
	}
	if peerID != "" {
		h.recordPeerHistoryLocked(peerID, ev)
	}
	for r := range h.readers {
		if r.peerFilter != "" && ev.peerID != r.peerFilter && ev.peerAlias != r.peerFilter {
			continue
		}
		select {
		case r.queue <- ev:
		default:
			delete(h.readers, r)
			close(r.done)
		}
	}
	return item
}

func (h *ObserveHub) trimHistoryLocked(now time.Time) {
	cutoff := now.Add(-HistoryRetention)
	for len(h.history) > 0 && h.history[0].at.Before(cutoff) {
		h.history = h.history[1:]
	}
	for id, list := range h.peerHistory {
		for len(list) > 0 && list[0].at.Before(cutoff) {
			list = list[1:]
		}
		if len(list) == 0 {
			delete(h.peerHistory, id)
		} else {
			h.peerHistory[id] = list
		}
	}
}

func (h *ObserveHub) recordPeerHistoryLocked(peerID string, ev hubEvent) {
	list := h.peerHistory[peerID]
	if len(list) == 0 && len(h.peerHistory) >= MaxPeerHistoryPeers {
		var victim string
		oldest := ev.seq
		for k, v := range h.peerHistory {
			if len(v) > 0 && v[len(v)-1].seq < oldest {
				oldest = v[len(v)-1].seq
				victim = k
			}
		}
		if victim != "" {
			delete(h.peerHistory, victim)
		}
	}
	if len(list) >= MaxPeerHistoryEntries {
		list = list[1:]
	}
	h.peerHistory[peerID] = append(list, ev)
}

// HistoryQuery filters GET /v2/ring/history.
type HistoryQuery struct {
	Peer   string
	Since  *time.Time
	Limit  int
	Cursor string
}

// HistoryPage matches the Control API v6 GET /history response data.
type HistoryPage struct {
	Items      []HistoryItemDTO `json:"items"`
	NextCursor *string          `json:"next_cursor"`
	From       *string          `json:"from"`
	To         *string          `json:"to"`
	Coverage   string           `json:"coverage"`
	Gapped     bool             `json:"gapped"`
}

func (h *ObserveHub) History(q HistoryQuery) (HistoryPage, error) {
	if q.Limit == 0 {
		q.Limit = 100
	}
	if q.Limit < 1 || q.Limit > 1000 {
		return HistoryPage{}, ErrInvalidWatchCursor
	}
	var maxSeq uint64
	if q.Cursor != "" {
		c, err := DecodeWatchCursor(q.Cursor)
		if err != nil || c.InstanceID != h.watchInstanceID || c.Peer != q.Peer {
			return HistoryPage{}, ErrInvalidWatchCursor
		}
		maxSeq = c.Seq
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.trimHistoryLocked(h.now().UTC())

	filtered := make([]hubEvent, 0, len(h.history))
	gapped := h.floor > 0
	for i := len(h.history) - 1; i >= 0; i-- {
		ev := h.history[i]
		if ev.item.Kind == "gap" {
			gapped = true
		}
		if maxSeq > 0 && ev.seq >= maxSeq {
			continue
		}
		if q.Peer != "" && ev.peerID != q.Peer && ev.peerAlias != q.Peer {
			continue
		}
		if q.Since != nil && ev.at.Before(*q.Since) {
			continue
		}
		filtered = append(filtered, ev)
	}
	// Sort newest first; newest sequence breaks same-time ties.
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		if !a.at.Equal(b.at) {
			return a.at.After(b.at)
		}
		return a.seq > b.seq
	})
	var nextCursor *string
	if len(filtered) > q.Limit {
		lastSeq := filtered[q.Limit-1].seq
		cur := EncodeWatchCursor(PublicWatchCursor{InstanceID: h.watchInstanceID, Seq: lastSeq, Peer: q.Peer})
		nextCursor = &cur
		filtered = filtered[:q.Limit]
	}
	items := make([]HistoryItemDTO, 0, len(filtered))
	for _, ev := range filtered {
		items = append(items, ev.item)
	}
	page := HistoryPage{
		Items:      items,
		NextCursor: nextCursor,
		Coverage:   "complete",
		Gapped:     gapped,
	}
	if gapped {
		page.Coverage = "partial"
	}
	if len(filtered) > 0 {
		newest := filtered[0].at.UTC().Format(time.RFC3339)
		oldest := filtered[len(filtered)-1].at.UTC().Format(time.RFC3339)
		page.From = &oldest
		page.To = &newest
	}
	return page, nil
}

// WatchSubscribeOptions configures a public /v2/ring/watch subscription.
type WatchSubscribeOptions struct {
	Peer        string
	AfterCursor string
}

type watchStartPlan struct {
	watermark uint64
	authGen   uint64
	at        time.Time
	source    PublicWatchSource
	status    PublicStatus
	peers     []PeerDTO
	gap       *PublicGapData
	replay    []hubEvent
	resume    bool
}

// WatchSubscription represents an admitted public /v2/ring/watch stream.
// Call Close when finished streaming.
type WatchSubscription struct {
	hub          *ObserveHub
	opts         WatchSubscribeOptions
	plan         watchStartPlan
	initialLines [][]byte
	reader       *hubReader
	once         sync.Once
}

// AdmitWatch validates the cursor, enforces the 16-reader ceiling, atomically
// snapshots the initial sequence and registers the subscriber BEFORE any HTTP
// 200 NDJSON bytes are written.
func (h *ObserveHub) AdmitWatch(opts WatchSubscribeOptions) (*WatchSubscription, error) {
	var parsedCursor *PublicWatchCursor
	if opts.AfterCursor != "" {
		c, err := DecodeWatchCursor(opts.AfterCursor)
		if err != nil || c.Peer != opts.Peer {
			return nil, ErrInvalidWatchCursor
		}
		parsedCursor = &c
	}

	h.mu.Lock()
	if len(h.readers) >= PublicWatchMaxReaders {
		h.mu.Unlock()
		return nil, ErrWatchSubscribersLimit
	}
	if parsedCursor != nil && parsedCursor.InstanceID == h.watchInstanceID && parsedCursor.Seq > h.head {
		h.mu.Unlock()
		return nil, ErrInvalidWatchCursor
	}
	now := h.now().UTC()
	plan := h.buildWatchPlanLocked(opts, parsedCursor, now)
	provider := h.statusProvider
	r := &hubReader{
		peerFilter: opts.Peer,
		queue:      make(chan hubEvent, PublicWatchQueueDepth),
		done:       make(chan struct{}),
	}
	h.readers[r] = struct{}{}
	h.mu.Unlock()

	if !plan.resume && provider != nil {
		plan.status = provider(now)
	}
	initialLines, err := h.encodeInitialWatchLines(plan, opts.Peer)
	if err != nil {
		h.mu.Lock()
		if _, ok := h.readers[r]; ok {
			delete(h.readers, r)
			close(r.done)
		}
		h.mu.Unlock()
		return nil, err
	}
	return &WatchSubscription{
		hub:          h,
		opts:         opts,
		plan:         plan,
		initialLines: initialLines,
		reader:       r,
	}, nil
}

func (s *WatchSubscription) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.hub.mu.Lock()
		if _, ok := s.hub.readers[s.reader]; ok {
			delete(s.hub.readers, s.reader)
			close(s.reader.done)
		}
		s.hub.mu.Unlock()
	})
}

func (s *WatchSubscription) Stream(ctx context.Context, w io.Writer) error {
	defer s.Close()
	h := s.hub
	r := s.reader
	for _, line := range s.initialLines {
		if !writeWatchLine(ctx, r.done, w, line, h.writeTimeout) {
			return ctx.Err()
		}
	}

	head := s.plan.watermark
	tick := time.NewTicker(h.heartbeatInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.done:
			return nil
		case ev := <-r.queue:
			line, err := h.encodeEventLine(ev, s.opts.Peer)
			if err != nil {
				continue
			}
			if !writeWatchLine(ctx, r.done, w, line, h.writeTimeout) {
				return ctx.Err()
			}
			head = ev.seq
		case <-tick.C:
			h.mu.Lock()
			authGen := h.authGeneration
			src := h.daemonOrPluginSourceLocked()
			at := h.now().UTC()
			h.mu.Unlock()
			wm := head
			frame := PublicWatchFrame{
				Type:           "heartbeat",
				Seq:            nil,
				WatermarkSeq:   &wm,
				InstanceID:     h.watchInstanceID,
				AuthGeneration: authGen,
				ObservedAt:     at.Format(time.RFC3339),
				Cursor:         nil,
				Source:         src,
				Data:           struct{}{},
			}
			line, err := marshalWatchLine(frame)
			if err != nil {
				continue
			}
			if !writeWatchLine(ctx, r.done, w, line, h.writeTimeout) {
				return ctx.Err()
			}
		}
	}
}

// WriteWatchNDJSON streams bounded <= 64 KiB public /v2/ring/watch NDJSON
// frames with daemon-owned resumable cursors until ctx cancels or w fails.
func (h *ObserveHub) WriteWatchNDJSON(ctx context.Context, opts WatchSubscribeOptions, w io.Writer) error {
	sub, err := h.AdmitWatch(opts)
	if err != nil {
		return err
	}
	return sub.Stream(ctx, w)
}

func (h *ObserveHub) buildWatchPlanLocked(opts WatchSubscribeOptions, cursor *PublicWatchCursor, now time.Time) watchStartPlan {
	plan := watchStartPlan{
		watermark: h.head,
		authGen:   h.authGeneration,
		at:        now,
		source:    h.daemonOrPluginSourceLocked(),
	}
	if cursor != nil {
		if cursor.InstanceID != h.watchInstanceID {
			prev := cursor.InstanceID
			plan.gap = &PublicGapData{
				Reason:             "instance_mismatch",
				HeadSeq:            h.head,
				PreviousInstanceID: &prev,
			}
		} else if cursor.Seq >= h.floor && h.head-cursor.Seq <= PublicWatchEventLimit {
			plan.resume = true
			for seq := cursor.Seq + 1; seq <= h.head; seq++ {
				ev := h.ring[seq%PublicWatchEventLimit]
				if ev.seq != seq {
					continue
				}
				if opts.Peer != "" && ev.peerID != opts.Peer && ev.peerAlias != opts.Peer {
					continue
				}
				plan.replay = append(plan.replay, ev)
			}
			return plan
		} else {
			from := cursor.Seq + 1
			to := h.head
			plan.gap = &PublicGapData{
				Reason:      "buffer_overflow",
				HeadSeq:     h.head,
				MissingFrom: &from,
				MissingTo:   &to,
			}
		}
	}
	plan.status = h.defaultStatusLocked(now)
	plan.peers = h.publicPeersLocked(now, opts.Peer)
	return plan
}

func (h *ObserveHub) daemonOrPluginSourceLocked() PublicWatchSource {
	src := PublicWatchSource{Kind: "daemon"}
	if h.pluginInstanceID != "" {
		src.PluginInstanceID = ptrString(h.pluginInstanceID)
	}
	return src
}

func (h *ObserveHub) encodeInitialWatchLines(plan watchStartPlan, peerFilter string) ([][]byte, error) {
	var lines [][]byte
	wm := plan.watermark
	atStr := plan.at.Format(time.RFC3339)

	if plan.resume {
		for _, ev := range plan.replay {
			line, err := h.encodeEventLine(ev, peerFilter)
			if err != nil {
				continue
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			hb, err := marshalWatchLine(PublicWatchFrame{
				Type:           "heartbeat",
				Seq:            nil,
				WatermarkSeq:   &wm,
				InstanceID:     h.watchInstanceID,
				AuthGeneration: plan.authGen,
				ObservedAt:     atStr,
				Cursor:         nil,
				Source:         plan.source,
				Data:           struct{}{},
			})
			if err != nil {
				return nil, err
			}
			lines = append(lines, hb)
		}
		return lines, nil
	}

	if plan.gap != nil {
		gapLine, err := marshalWatchLine(PublicWatchFrame{
			Type:           "gap",
			Seq:            nil,
			WatermarkSeq:   &wm,
			InstanceID:     h.watchInstanceID,
			AuthGeneration: plan.authGen,
			ObservedAt:     atStr,
			Cursor:         nil,
			Source:         plan.source,
			Data:           *plan.gap,
		})
		if err != nil {
			return nil, err
		}
		lines = append(lines, gapLine)
	}

	// Chunk peers so every snapshot_peers line is strictly <= 64 KiB.
	// When peer_total == 0, emit zero snapshot_peers chunks.
	var peerChunks [][]byte
	rem := plan.peers
	for len(rem) > 0 {
		n := min(len(rem), 256)
		for {
			frame := PublicWatchFrame{
				Type:           "snapshot_peers",
				Seq:            nil,
				WatermarkSeq:   &wm,
				InstanceID:     h.watchInstanceID,
				AuthGeneration: plan.authGen,
				ObservedAt:     atStr,
				Cursor:         nil,
				Source:         plan.source,
				Data: PublicSnapshotPeersData{
					ChunkIndex: uint64(len(peerChunks)),
					Peers:      rem[:n],
				},
			}
			line, err := marshalWatchLine(frame)
			if err == nil {
				peerChunks = append(peerChunks, line)
				rem = rem[n:]
				break
			}
			if n == 1 {
				return nil, errors.New("single peer snapshot exceeds 64 KiB watch cap")
			}
			n /= 2
		}
	}

	beginLine, err := encodeBoundedSnapshotBegin(
		h.watchInstanceID, plan.authGen, wm, atStr, plan.source,
		plan.status, uint64(len(plan.peers)), uint64(len(peerChunks)),
	)
	if err != nil {
		return nil, err
	}
	lines = append(lines, beginLine)
	lines = append(lines, peerChunks...)

	endCursor := EncodeWatchCursor(PublicWatchCursor{
		InstanceID: h.watchInstanceID,
		Seq:        wm,
		Peer:       peerFilter,
	})
	endLine, err := marshalWatchLine(PublicWatchFrame{
		Type:           "snapshot_end",
		Seq:            nil,
		WatermarkSeq:   &wm,
		InstanceID:     h.watchInstanceID,
		AuthGeneration: plan.authGen,
		ObservedAt:     atStr,
		Cursor:         &endCursor,
		Source:         plan.source,
		Data:           PublicSnapshotEndData{PeerTotal: uint64(len(plan.peers))},
	})
	if err != nil {
		return nil, err
	}
	lines = append(lines, endLine)
	return lines, nil
}

// encodeBoundedSnapshotBegin deterministically trims active_gates, then
// degradation_warnings, then legacy_exposure detail items with *_truncated
// flags set to true so snapshot_begin never exceeds 64 KiB.
func encodeBoundedSnapshotBegin(instanceID string, authGen, wm uint64, atStr string, src PublicWatchSource, st PublicStatus, peerTotal, chunkCount uint64) ([]byte, error) {
	cloneStatus := func(in PublicStatus) PublicStatus {
		if in.ActiveGates != nil {
			ag := make([]ActiveGateSummaryDTO, len(in.ActiveGates))
			copy(ag, in.ActiveGates)
			in.ActiveGates = ag
		}
		if in.DegradationWarnings != nil {
			dw := make([]DegradationWarningDTO, len(in.DegradationWarnings))
			copy(dw, in.DegradationWarnings)
			in.DegradationWarnings = dw
		}
		if in.LegacyExposure.Scopes != nil {
			sc := make([]LegacyScopeDTO, len(in.LegacyExposure.Scopes))
			copy(sc, in.LegacyExposure.Scopes)
			in.LegacyExposure.Scopes = sc
		}
		if in.LegacyExposure.Blockers != nil {
			bl := make([]LegacyBlockerDTO, len(in.LegacyExposure.Blockers))
			copy(bl, in.LegacyExposure.Blockers)
			in.LegacyExposure.Blockers = bl
		}
		return in
	}
	st = cloneStatus(st)
	if st.DegradationWarnings == nil {
		st.DegradationWarnings = []DegradationWarningDTO{}
	}
	if st.LegacyExposure.Scopes == nil {
		st.LegacyExposure.Scopes = []LegacyScopeDTO{}
	}
	if st.LegacyExposure.Blockers == nil {
		st.LegacyExposure.Blockers = []LegacyBlockerDTO{}
	}
	tryMarshal := func() ([]byte, error) {
		return marshalWatchLine(PublicWatchFrame{
			Type:           "snapshot_begin",
			Seq:            nil,
			WatermarkSeq:   &wm,
			InstanceID:     instanceID,
			AuthGeneration: authGen,
			ObservedAt:     atStr,
			Cursor:         nil,
			Source:         src,
			Data: PublicSnapshotBeginData{
				Status:     st,
				PeerTotal:  peerTotal,
				ChunkCount: chunkCount,
			},
		})
	}
	if line, err := tryMarshal(); err == nil {
		return line, nil
	}
	// 1. Trim active_gates first.
	for len(st.ActiveGates) > 0 {
		st.ActiveGates = st.ActiveGates[:len(st.ActiveGates)/2]
		st.ActiveGatesTruncated = ptrBool(true)
		if line, err := tryMarshal(); err == nil {
			return line, nil
		}
		if len(st.ActiveGates) == 1 {
			st.ActiveGates = []ActiveGateSummaryDTO{}
			if line, err := tryMarshal(); err == nil {
				return line, nil
			}
			break
		}
	}
	// 2. Trim degradation_warnings next.
	for len(st.DegradationWarnings) > 0 {
		st.DegradationWarnings = st.DegradationWarnings[:len(st.DegradationWarnings)/2]
		st.DegradationWarningsTruncated = true
		if line, err := tryMarshal(); err == nil {
			return line, nil
		}
		if len(st.DegradationWarnings) == 1 {
			st.DegradationWarnings = []DegradationWarningDTO{}
			if line, err := tryMarshal(); err == nil {
				return line, nil
			}
			break
		}
	}
	// 3. Trim legacy_exposure detail items last.
	for len(st.LegacyExposure.Blockers) > 0 || len(st.LegacyExposure.Scopes) > 0 {
		st.LegacyExposure.Truncated = true
		if len(st.LegacyExposure.Blockers) > 0 {
			st.LegacyExposure.Blockers = st.LegacyExposure.Blockers[:len(st.LegacyExposure.Blockers)/2]
		} else {
			st.LegacyExposure.Scopes = st.LegacyExposure.Scopes[:len(st.LegacyExposure.Scopes)/2]
		}
		if line, err := tryMarshal(); err == nil {
			return line, nil
		}
		if len(st.LegacyExposure.Blockers) == 1 {
			st.LegacyExposure.Blockers = []LegacyBlockerDTO{}
		} else if len(st.LegacyExposure.Blockers) == 0 && len(st.LegacyExposure.Scopes) == 1 {
			st.LegacyExposure.Scopes = []LegacyScopeDTO{}
		}
	}
	return tryMarshal()
}

func (h *ObserveHub) encodeEventLine(ev hubEvent, peerFilter string) ([]byte, error) {
	seq := ev.seq
	cur := EncodeWatchCursor(PublicWatchCursor{
		InstanceID: h.watchInstanceID,
		Seq:        ev.seq,
		Peer:       peerFilter,
	})
	return marshalWatchLine(PublicWatchFrame{
		Type:           "event",
		Seq:            &seq,
		WatermarkSeq:   nil,
		InstanceID:     h.watchInstanceID,
		AuthGeneration: ev.authGen,
		ObservedAt:     ev.at.UTC().Format(time.RFC3339),
		Cursor:         &cur,
		Source:         ev.source,
		Data:           ev.item,
	})
}

func marshalWatchLine(frame PublicWatchFrame) ([]byte, error) {
	b, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	if len(b)+1 > PublicWatchMaxLine {
		return nil, errors.New("watch frame exceeds 64 KiB cap")
	}
	return append(b, '\n'), nil
}

func writeWatchLine(ctx context.Context, done <-chan struct{}, w io.Writer, line []byte, limit time.Duration) bool {
	if len(line) == 0 || len(line) > PublicWatchMaxLine {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-done:
		return false
	default:
	}
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if d.SetWriteDeadline(time.Now().Add(limit)) != nil {
			return false
		}
		n, err := w.Write(line)
		if err == nil && n == len(line) {
			if fl, ok := w.(interface{ Flush() }); ok {
				fl.Flush()
			}
			return true
		}
		return false
	}
	res := make(chan bool, 1)
	go func() {
		n, err := w.Write(line)
		if err == nil && n == len(line) {
			if fl, ok := w.(interface{ Flush() }); ok {
				fl.Flush()
			}
			res <- true
			return
		}
		res <- false
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case ok := <-res:
		return ok
	case <-ctx.Done():
	case <-done:
	case <-timer.C:
	}
	if c, ok := w.(io.Closer); ok {
		_ = c.Close()
	}
	return false
}

func (h *ObserveHub) publicPeersLocked(now time.Time, filter string) []PeerDTO {
	stale := !h.pluginOnline || h.cacheStale
	out := make([]PeerDTO, 0, len(h.peers))
	for _, p := range h.peers {
		if filter != "" && p.PeerStableID != filter && p.Alias != filter {
			continue
		}
		out = append(out, convertPeerSnapshot(p, now, stale))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alias != out[j].Alias {
			return out[i].Alias < out[j].Alias
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (h *ObserveHub) peerPathSummaryLocked(now time.Time) *PeerPathSummary {
	sum := &PeerPathSummary{}
	for _, p := range h.peers {
		dto := convertPeerSnapshot(p, now, false)
		switch dto.Path {
		case "direct":
			sum.Direct++
		case "peer_relay":
			sum.PeerRelay++
		case "derp":
			sum.DERP++
		case "derp_likely":
			sum.DERPLikely++
		case "idle":
			sum.Idle++
		default:
			sum.Unknown++
		}
	}
	return sum
}

func (h *ObserveHub) defaultStatusLocked(now time.Time) PublicStatus {
	unknownEv := PublicEvidence{Source: "cache", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	st := PublicStatus{
		Phase:               "unknown",
		AuthGeneration:      h.authGeneration,
		Plugin:              PublicPluginStatus{State: "unknown", Observation: unknownEv},
		Bridge:              PublicBridgeStatus{State: "unknown"},
		ControlObservation:  unknownEv,
		DegradationWarnings: []DegradationWarningDTO{},
		Relay: RelayStatusDTO{
			GrantEvidence:       unknownEv,
			ExternalUDPEvidence: unknownEv,
			Observation:         unknownEv,
		},
		LegacyExposure: LegacyExposureSummaryDTO{
			Scopes:   []LegacyScopeDTO{},
			Blockers: []LegacyBlockerDTO{},
		},
		Observation: unknownEv,
	}
	if h.pluginInstanceID != "" {
		st.InstanceID = ptrString(h.pluginInstanceID)
	}
	if !h.hasStatus {
		return st
	}
	stale := !h.pluginOnline || h.cacheStale
	st.Desired = h.status.Desired
	st.Observation = convertPrivateEvidence(h.status.Observation, now, stale)
	st.ControlObservation = convertPrivateEvidence(h.status.ControlObservation, now, stale)
	if h.latestRelay != nil {
		st.Relay = convertRelayUpdate(*h.latestRelay, now, stale)
	}
	if stale {
		// Offline/unverified status MUST keep effective, lockdown, control_connected,
		// key_expiry, peer_path_summary, gate_count, active_gates, active_gates_truncated nil.
		st.Phase = "unknown"
		st.Plugin.State = "unverified"
		st.Plugin.Observation = st.Observation
		return st
	}
	eff := h.status.Effective
	st.Effective = &eff
	st.Phase = h.status.State
	if st.Phase == "" {
		st.Phase = "ready"
	}
	st.Lockdown = ptrBool(false)
	st.Plugin = PublicPluginStatus{
		State:         "running",
		IdentityMatch: cloneBoolPtr(h.status.IdentityMatch),
		BackendState:  ptrString(h.status.BackendState),
		Observation:   st.Observation,
	}
	st.ControlConnected = cloneBoolPtr(h.status.ControlConnected)
	st.HomeDERP = cloneUint16Ptr(h.status.HomeDERP)
	if h.status.KeyExpiryAtUnixMS != nil {
		exp := time.UnixMilli(int64(*h.status.KeyExpiryAtUnixMS)).UTC()
		st.KeyExpiryAt = ptrString(exp.Format(time.RFC3339))
		remSec := int64(exp.Sub(now) / time.Second)
		st.KeyExpiryRemainingSec = &remSec
	}
	st.PeerPathSummary = h.peerPathSummaryLocked(now)

	// Cap active_gates to 16 online, empty [] for zero live gates.
	live := make([]wire.GateUpdate, 0, len(h.gates))
	for _, g := range h.gates {
		if g.State == "open" {
			live = append(live, g)
		}
	}
	sort.Slice(live, func(i, j int) bool {
		if live[i].GateName != live[j].GateName {
			return live[i].GateName < live[j].GateName
		}
		return live[i].LeaseID < live[j].LeaseID
	})
	gc := uint64(len(live))
	st.GateCount = &gc
	trunc := len(live) > 16
	st.ActiveGatesTruncated = &trunc
	limit := min(len(live), 16)
	st.ActiveGates = make([]ActiveGateSummaryDTO, 0, limit)
	for _, g := range live[:limit] {
		exp := time.UnixMilli(int64(g.ExpiresAtUnixMS)).UTC()
		var remSec uint64
		if exp.After(now) {
			remSec = uint64(exp.Sub(now) / time.Second)
		}
		st.ActiveGates = append(st.ActiveGates, ActiveGateSummaryDTO{
			Name:              g.GateName,
			LeaseID:           g.LeaseID,
			Port:              g.ListenPort,
			ExpiresAt:         exp.Format(time.RFC3339),
			RemainingSec:      remSec,
			ActiveConnections: g.ActiveConnections,
		})
	}
	if len(h.warnings) > 0 {
		wCap := min(len(h.warnings), 16)
		if h.warnings != nil {
			src := h.warnings[len(h.warnings)-wCap:]
			dw := make([]DegradationWarningDTO, len(src))
			copy(dw, src)
			st.DegradationWarnings = dw
		}
		st.DegradationWarningsTruncated = len(h.warnings) > 16
	}
	return st
}

func convertPrivateEvidence(in wire.PrivateEvidence, now time.Time, forceStale bool) PublicEvidence {
	out := PublicEvidence{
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
		out.ObservedAt = ptrString(obs.Format(time.RFC3339))
		if !now.Before(obs) {
			age := uint64(now.Sub(obs) / time.Millisecond)
			out.AgeMS = &age
		} else if in.AgeMS != nil {
			out.AgeMS = cloneUint64Ptr(in.AgeMS)
		}
	} else if in.AgeMS != nil {
		out.AgeMS = cloneUint64Ptr(in.AgeMS)
	}
	if forceStale && out.Freshness == "fresh" {
		out.Freshness = "stale"
	}
	return out
}

func convertPeerSnapshot(p wire.PeerSnapshot, now time.Time, forceStale bool) PeerDTO {
	obs := convertPrivateEvidence(p.Observation, now, forceStale)
	path := p.Path
	if path == "" {
		path = "unknown"
	}
	var lastSeen *string
	if p.LastSeenUnixMS != nil && *p.LastSeenUnixMS > 0 {
		lastSeen = ptrString(time.UnixMilli(int64(*p.LastSeenUnixMS)).UTC().Format(time.RFC3339))
	}
	return PeerDTO{
		ID:            p.PeerStableID,
		Alias:         p.Alias,
		Online:        cloneBoolPtr(p.Online),
		LastSeen:      lastSeen,
		HomeDERP:      cloneUint16Ptr(p.HomeDERP),
		Path:          path,
		RTTMS:         cloneFloat64Ptr(p.RTTMS),
		BaselineRTTMS: cloneFloat64Ptr(p.BaselineRTTMS),
		Observation:   obs,
	}
}

func convertRelayUpdate(u wire.RelayUpdate, now time.Time, forceStale bool) RelayStatusDTO {
	unknownEv := PublicEvidence{Source: "cache", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	var dd *RelayDirectionDeltaDTO
	if u.DirectionalDeltas != nil {
		dd = &RelayDirectionDeltaDTO{
			ClientAToBPacketsTXDelta:      cloneUint64Ptr(u.DirectionalDeltas.ClientAToBPacketsTXDelta),
			ClientAToBOverlayBytesTXDelta: cloneUint64Ptr(u.DirectionalDeltas.ClientAToBOverlayBytesTXDelta),
			ClientBToAPacketsTXDelta:      cloneUint64Ptr(u.DirectionalDeltas.ClientBToAPacketsTXDelta),
			ClientBToAOverlayBytesTXDelta: cloneUint64Ptr(u.DirectionalDeltas.ClientBToAOverlayBytesTXDelta),
		}
	}
	var bound *bool
	if u.ReportedUDPPort != nil && *u.ReportedUDPPort > 0 {
		bound = ptrBool(true)
	}
	var active *bool
	if u.ActiveCount != nil {
		active = ptrBool(*u.ActiveCount > 0)
	}
	alloc := u.AllocatedCount
	bc := u.BoundCount
	return RelayStatusDTO{
		Configured:          u.RelayState != "" && u.RelayState != "disabled",
		Effective:           ptrBool(u.RelayState == "active" || u.RelayState == "ready" || u.RelayState == "enabled"),
		Bound:               bound,
		Active:              active,
		ReportedUDPPort:     cloneUint16Ptr(u.ReportedUDPPort),
		LocalCapability:     cloneBoolPtr(u.LocalCapability),
		GrantEvidence:       convertPrivateEvidence(u.GrantEvidence, now, forceStale),
		ExternalUDPEvidence: unknownEv,
		AllocatedCount:      &alloc,
		BoundCount:          &bc,
		ActiveCount:         cloneUint64Ptr(u.ActiveCount),
		PacketsTXDelta:      cloneUint64Ptr(u.PacketsTXDelta),
		OverlayBytesTXDelta: cloneUint64Ptr(u.OverlayBytesTXDelta),
		DirectionalDeltas:   dd,
		Observation:         convertPrivateEvidence(u.Observation, now, forceStale),
	}
}

func convertGateUpdate(g wire.GateUpdate, now time.Time, forceStale bool) GateDTO {
	exp := time.UnixMilli(int64(g.ExpiresAtUnixMS)).UTC()
	var remSec uint64
	if g.State == "open" && exp.After(now) {
		remSec = uint64(exp.Sub(now) / time.Second)
	}
	rej := cloneUint64Map(g.Counts.RejectedByCode)
	if rej == nil {
		rej = map[string]uint64{}
	}
	return GateDTO{
		Name:               g.GateName,
		LeaseID:            g.LeaseID,
		LeaseRevision:      g.LeaseRevision,
		State:              g.State,
		Target:             g.Target,
		Port:               g.ListenPort,
		OpenedAt:           "",
		RequestedExpiresAt: exp.Format(time.RFC3339),
		ExpiresAt:          exp.Format(time.RFC3339),
		RemainingSec:       remSec,
		SourceSummary:      []SourceLayerSummaryDTO{},
		ActiveConnections:  g.ActiveConnections,
		Counts: GateCountsDTO{
			Accepted:       g.Counts.Accepted,
			Allowed:        g.Counts.Allowed,
			RejectedByCode: rej,
			TargetFailures: g.Counts.TargetFailures,
			AppRXBytes:     g.Counts.AppRXBytes,
			AppTXBytes:     g.Counts.AppTXBytes,
		},
		Observation: convertPrivateEvidence(g.Observation, now, forceStale),
	}
}

func redactGateLease(l RingInboundLease, now time.Time) GateDTO {
	layers := []string{"global", "preset", "invocation"}
	summary := make([]SourceLayerSummaryDTO, 3)
	for i, name := range layers {
		f := l.SourceFilters[i]
		summary[i] = SourceLayerSummaryDTO{
			Layer: name,
			State: f.State,
			Peers: uint64(len(f.Peers)),
			Tags:  uint64(len(f.Tags)),
		}
	}
	var remSec uint64
	if l.ExpiresAt.After(now) {
		remSec = uint64(l.ExpiresAt.Sub(now) / time.Second)
	}
	var shortened *string
	if l.ShortenedBy != "" {
		shortened = ptrString(l.ShortenedBy)
	}
	rej := cloneUint64Map(l.Statistics.RejectedByCode)
	if rej == nil {
		rej = map[string]uint64{}
	}
	state := l.State
	if state == "" {
		state = "open"
	}
	return GateDTO{
		Name:               l.GateName,
		LeaseID:            l.LeaseID,
		LeaseRevision:      l.LeaseRevision,
		State:              state,
		Target:             l.Target,
		Port:               l.ListenPort,
		OpenedAt:           l.OpenedAt.UTC().Format(time.RFC3339),
		RequestedExpiresAt: l.RequestedExpiresAt.UTC().Format(time.RFC3339),
		ExpiresAt:          l.ExpiresAt.UTC().Format(time.RFC3339),
		RemainingSec:       remSec,
		ShortenedBy:        shortened,
		SourceSummary:      summary,
		ActiveConnections:  l.ActiveConnections,
		Counts: GateCountsDTO{
			Accepted:       l.Statistics.Accepted,
			Allowed:        l.Statistics.Allowed,
			RejectedByCode: rej,
			TargetFailures: l.Statistics.TargetFailures,
			AppRXBytes:     l.Statistics.AppRXBytes,
			AppTXBytes:     l.Statistics.AppTXBytes,
		},
		Observation: PublicEvidence{
			Source:     "local",
			ObservedAt: ptrString(now.UTC().Format(time.RFC3339)),
			AgeMS:      ptrUint64(0),
			Freshness:  "fresh",
			Confidence: "high",
			Coverage:   "complete",
		},
	}
}

// ============================================================================
// L6 Pending Correlation & cancelled_draining Coordinator
// ============================================================================

type l6Key struct {
	host string
	port uint16
}

type l6State uint8

const (
	l6Active l6State = iota + 1
	l6CancelledDraining
)

type l6Entry struct {
	key                 l6Key
	diagnosticRunID     string
	routeRef            string
	state               l6State
	dialTimeout         time.Duration
	drainBound          time.Duration
	diagWindowEnd       time.Time
	drainUntil          time.Time
	cancelReason        string
	bridgeArrivals      uint64
	rejectedDuringDrain uint64
	milestone1Count     uint64
	milestone1At        time.Time
	milestone1Ch        chan struct{}
	milestone1Once      sync.Once
	cancelledCh         chan struct{}
	cancelledOnce       sync.Once
}

// L6Handle represents one registered pendingL6 correlation entry.
type L6Handle struct {
	coord           *L6Coordinator
	entry           *l6Entry
	DiagnosticRunID string
	RouteRef        string
	Host            string
	Port            uint16
	DialTimeout     time.Duration
	DrainBound      time.Duration
}

func (h *L6Handle) Milestone1Ch() <-chan struct{} { return h.entry.milestone1Ch }
func (h *L6Handle) CancelledCh() <-chan struct{}  { return h.entry.cancelledCh }

func (h *L6Handle) BridgeArrivals() uint64 {
	h.coord.mu.Lock()
	defer h.coord.mu.Unlock()
	return h.entry.bridgeArrivals
}

func (h *L6Handle) RejectedDuringDrain() uint64 {
	h.coord.mu.Lock()
	defer h.coord.mu.Unlock()
	return h.entry.rejectedDuringDrain
}

func (h *L6Handle) Milestone1Fired() bool {
	h.coord.mu.Lock()
	defer h.coord.mu.Unlock()
	return h.entry.milestone1Count > 0
}

func (h *L6Handle) IsDraining() bool {
	h.coord.mu.Lock()
	defer h.coord.mu.Unlock()
	return h.entry.state == l6CancelledDraining && h.coord.now().Before(h.entry.drainUntil)
}

// L6Coordinator implements Bridge.Arrival for L6 full-route diagnostics,
// enforcing multi-arrival diagnostic_run_id tagging while active and full
// drain_bound_ms rejection during cancelled_draining.
type L6RunStats struct {
	DiagnosticRunID     string
	Host                string
	Port                uint16
	Active              bool
	Draining            bool
	BridgeArrivals      uint64
	RejectedDuringDrain uint64
	Milestone1Fired     bool
	CancelReason        string
}

type L6Coordinator struct {
	mu          sync.Mutex
	now         func() time.Time
	byKey       map[l6Key]*l6Entry
	byRunID     map[string]*l6Entry
	revoked     map[string]bool
	recent      map[string]L6RunStats
	recentOrder []string
}

func NewL6Coordinator(now func() time.Time) *L6Coordinator {
	if now == nil {
		now = time.Now
	}
	return &L6Coordinator{
		now:     now,
		byKey:   make(map[l6Key]*l6Entry),
		byRunID: make(map[string]*l6Entry),
		revoked: make(map[string]bool),
		recent:  make(map[string]L6RunStats),
	}
}

func (c *L6Coordinator) snapshotEntryLocked(entry *l6Entry, now time.Time) L6RunStats {
	draining := entry.state == l6CancelledDraining && now.Before(entry.drainUntil)
	return L6RunStats{
		DiagnosticRunID:     entry.diagnosticRunID,
		Host:                entry.key.host,
		Port:                entry.key.port,
		Active:              entry.state == l6Active,
		Draining:            draining,
		BridgeArrivals:      entry.bridgeArrivals,
		RejectedDuringDrain: entry.rejectedDuringDrain,
		Milestone1Fired:     entry.milestone1Count > 0,
		CancelReason:        entry.cancelReason,
	}
}

func (c *L6Coordinator) archiveEntryLocked(entry *l6Entry, now time.Time) {
	st := c.snapshotEntryLocked(entry, now)
	st.Active = false
	st.Draining = false
	if _, exists := c.recent[entry.diagnosticRunID]; !exists {
		c.recentOrder = append(c.recentOrder, entry.diagnosticRunID)
		if len(c.recentOrder) > 64 {
			evict := c.recentOrder[0]
			c.recentOrder = c.recentOrder[1:]
			delete(c.recent, evict)
		}
	}
	c.recent[entry.diagnosticRunID] = st
}

// InspectRun returns current or recently archived statistics for diagnosticRunID.
func (c *L6Coordinator) InspectRun(diagnosticRunID string) (L6RunStats, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.gcLocked(now)
	if entry := c.byRunID[diagnosticRunID]; entry != nil {
		return c.snapshotEntryLocked(entry, now), true
	}
	st, ok := c.recent[diagnosticRunID]
	return st, ok
}

// InspectTarget returns live/draining statistics for (host, port) if tracked.
func (c *L6Coordinator) InspectTarget(host string, port uint16) (L6RunStats, bool) {
	normHost, ok := normalizeL6Host(host)
	if !ok || port == 0 {
		return L6RunStats{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.gcLocked(now)
	entry := c.byKey[l6Key{host: normHost, port: port}]
	if entry == nil {
		return L6RunStats{}, false
	}
	return c.snapshotEntryLocked(entry, now), true
}

func normalizeL6Host(host string) (string, bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", false
		}
		return ip.Unmap().String(), true
	}
	norm, ok := store.NormalizeRingDomain(strings.TrimSuffix(host, "."))
	return norm, ok
}

// Register creates a pendingL6 correlation entry for canonical (host, port).
// It fails closed with ErrWindowClosed whenever remainingDiagWindow < dialTimeout + 1s.
func (c *L6Coordinator) Register(host string, port uint16, diagnosticRunID, routeRef string, dialTimeout, remainingDiagWindow time.Duration) (*L6Handle, error) {
	normHost, ok := normalizeL6Host(host)
	if !ok || port == 0 || !l6RunIDPattern.MatchString(diagnosticRunID) || dialTimeout <= 0 {
		return nil, wire.ErrInvalidRequest
	}
	drainBound := dialTimeout + time.Second
	if remainingDiagWindow < drainBound {
		return nil, ErrWindowClosed
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.gcLocked(now)

	if c.revoked[diagnosticRunID] || c.byRunID[diagnosticRunID] != nil {
		return nil, ErrL6AlreadyActive
	}
	key := l6Key{host: normHost, port: port}
	if existing := c.byKey[key]; existing != nil {
		return nil, ErrL6AlreadyActive
	}

	entry := &l6Entry{
		key:             key,
		diagnosticRunID: diagnosticRunID,
		routeRef:        routeRef,
		state:           l6Active,
		dialTimeout:     dialTimeout,
		drainBound:      drainBound,
		diagWindowEnd:   now.Add(remainingDiagWindow),
		milestone1Ch:    make(chan struct{}),
		cancelledCh:     make(chan struct{}),
	}
	c.byKey[key] = entry
	c.byRunID[diagnosticRunID] = entry
	return &L6Handle{
		coord:           c,
		entry:           entry,
		DiagnosticRunID: diagnosticRunID,
		RouteRef:        routeRef,
		Host:            normHost,
		Port:            port,
		DialTimeout:     dialTimeout,
		DrainBound:      drainBound,
	}, nil
}

// Arrival implements Bridge.Arrival. While active, EVERY matching arrival
// receives diagnosticRunID (never single-use consumed). While in
// cancelled_draining, EVERY matching arrival is rejected for the entire
// drain_bound_ms interval so zero untagged diagnostic dials reach POST /v2/tunnel.
func (c *L6Coordinator) Arrival(_ context.Context, host string, port uint16) (BridgeCorrelation, error) {
	normHost, ok := normalizeL6Host(host)
	if !ok || port == 0 {
		return BridgeCorrelation{}, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.gcLocked(now)

	key := l6Key{host: normHost, port: port}
	entry := c.byKey[key]
	if entry == nil {
		return BridgeCorrelation{}, nil
	}
	if entry.state == l6CancelledDraining {
		entry.rejectedDuringDrain++
		if entry.cancelReason == "window_closed" {
			return BridgeCorrelation{}, ErrWindowClosed
		}
		return BridgeCorrelation{}, ErrL6CancelledDraining
	}
	if !now.Before(entry.diagWindowEnd) {
		c.transitionDrainLocked(entry, "window_closed", now)
		entry.rejectedDuringDrain++
		return BridgeCorrelation{}, ErrWindowClosed
	}

	entry.bridgeArrivals++
	runID := entry.diagnosticRunID
	routeRef := entry.routeRef
	return BridgeCorrelation{
		RouteRef:        routeRef,
		DiagnosticRunID: runID,
		Connected: func() {
			c.mu.Lock()
			entry.milestone1Count++
			if entry.milestone1At.IsZero() {
				entry.milestone1At = c.now()
			}
			c.mu.Unlock()
			entry.milestone1Once.Do(func() { close(entry.milestone1Ch) })
		},
	}, nil
}

// Cancel marks diagnosticRunID revoked and keeps the entry in
// cancelled_draining for the entire drainBound = dialTimeout + 1s interval.
func (c *L6Coordinator) Cancel(diagnosticRunID, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.revoked[diagnosticRunID] = true
	entry := c.byRunID[diagnosticRunID]
	if entry == nil {
		return
	}
	if entry.state != l6CancelledDraining {
		if reason == "" {
			reason = "l6_cancelled_timeout"
		}
		c.transitionDrainLocked(entry, reason, now)
	}
}

// CancelAll transitions every currently active L6 entry into
// cancelled_draining for its full drainBound = dialTimeout + 1s interval.
func (c *L6Coordinator) CancelAll(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if reason == "" {
		reason = "l6_cancelled_timeout"
	}
	for _, entry := range c.byKey {
		if entry.state != l6CancelledDraining {
			c.transitionDrainLocked(entry, reason, now)
		}
	}
}

// Complete removes an active L6 entry on normal completion. It NEVER releases a
// cancelled_draining entry early.
func (c *L6Coordinator) Complete(diagnosticRunID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.byRunID[diagnosticRunID]
	if entry == nil || entry.state == l6CancelledDraining {
		return
	}
	c.archiveEntryLocked(entry, c.now())
	delete(c.byKey, entry.key)
	delete(c.byRunID, diagnosticRunID)
}

func (c *L6Coordinator) transitionDrainLocked(entry *l6Entry, reason string, now time.Time) {
	entry.state = l6CancelledDraining
	entry.cancelReason = reason
	entry.drainUntil = now.Add(entry.drainBound)
	c.revoked[entry.diagnosticRunID] = true
	entry.cancelledOnce.Do(func() { close(entry.cancelledCh) })
}

func (c *L6Coordinator) gcLocked(now time.Time) {
	for key, entry := range c.byKey {
		if entry.state == l6CancelledDraining && !now.Before(entry.drainUntil) {
			c.archiveEntryLocked(entry, now)
			delete(c.byKey, key)
			delete(c.byRunID, entry.diagnosticRunID)
		}
	}
}

// L6Connection is a decoupled projection of a Mihomo GET /connections item.
type L6Connection struct {
	ID              string
	Network         string
	SourceIP        string
	SourcePort      uint16
	DestinationIP   string
	DestinationPort uint16
	Host            string
	InboundPort     uint16
	Chains          []string
	Rule            string
}

// L6AttributionOptions drives two-milestone L6 verification while the daemon
// holds the zero-payload L6 client socket open after HTTP 200.
type L6AttributionOptions struct {
	LocalClientAddr       netip.AddrPort
	ExpectedRingOutbounds []string
	CoreIdentityVerified  bool
	FetchConnections      func(context.Context) ([]L6Connection, error)
	CloseConnection       func(context.Context, string) error
	CloseClientSocket     func()
	PollInterval          time.Duration
	Milestone2Window      time.Duration
}

// L6ClientPathResult captures the verified client_path attribution verdict.
type L6ClientPathResult struct {
	Status               string // "attributed" | "unknown" | "mismatch"
	State                string // "ring" | "client_path_unknown" | "bypass"
	Code                 *string
	RouteRef             *string
	CoreIdentityVerified *bool
	BridgeHit            *bool
	BridgeArrivals       uint64
	MatchedConnectionID  string
	MatchedChains        []string
}

// AwaitAttribution executes the two-milestone L6 synchronization and
// mismatch-only bypass detection protocol:
//   - Milestone 1: waits for bridge 101 + SOCKS5 0x00 completion (bounded by
//     handle.DialTimeout) concurrently with a mismatch-only GET /connections
//     observer; if Milestone 1 never fires, performs a final <= 500 ms
//     GET /connections check while still holding the zero-payload L6 socket
//     open to catch DIRECT / alternate-proxy bypasses.
//   - Milestone 2: once Milestone 1 fires, polls GET /connections for <= 500 ms
//     at 10 ms intervals until NewTCPTracker registers LocalClientAddr.
//
// Only Milestone 1 (bridge_arrivals == 1) AND Milestone 2 (unique
// LocalClientAddr routed via hoopa-ring, verified core identity, zero competing
// active connections to the same target) produces Status="attributed", State="ring".
func (c *L6Coordinator) AwaitAttribution(ctx context.Context, handle *L6Handle, opts L6AttributionOptions) L6ClientPathResult {
	if handle == nil {
		return L6ClientPathResult{Status: "unknown", State: "client_path_unknown", Code: ptrString("l6_attribution_ambiguous")}
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultL6PollInterval
	}
	m2Window := opts.Milestone2Window
	if m2Window <= 0 {
		m2Window = defaultL6Milestone2
	}
	ringOutbounds := opts.ExpectedRingOutbounds
	if len(ringOutbounds) == 0 {
		ringOutbounds = []string{"hoopa-ring-default", "hoopa-ring"}
	}
	routeRef := handle.RouteRef
	var routeRefPtr *string
	if routeRef != "" {
		routeRefPtr = &routeRef
	}
	coreVerified := opts.CoreIdentityVerified

	closeAndCancel := func(reason string) {
		c.Cancel(handle.DiagnosticRunID, reason)
		if opts.CloseClientSocket != nil {
			opts.CloseClientSocket()
		}
		if opts.FetchConnections != nil && opts.CloseConnection != nil && opts.LocalClientAddr.IsValid() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if conns, err := opts.FetchConnections(cleanCtx); err == nil {
				for _, conn := range conns {
					if matchesLocalClient(conn, opts.LocalClientAddr) && conn.ID != "" {
						_ = opts.CloseConnection(cleanCtx, conn.ID)
					}
				}
			}
		}
	}

	windowReason := func() string {
		c.mu.Lock()
		expired := !c.now().Before(handle.entry.diagWindowEnd)
		r := handle.entry.cancelReason
		c.mu.Unlock()
		if r != "" {
			return r
		}
		if expired {
			return "window_closed"
		}
		return "l6_cancelled_timeout"
	}

	// Phase 1: Wait for Milestone 1 concurrently with mismatch-only GET /connections observer.
	dialTimer := time.NewTimer(handle.DialTimeout)
	defer dialTimer.Stop()
	pollTick := time.NewTicker(pollInterval)
	defer pollTick.Stop()

	milestone1 := false
	for !milestone1 {
		select {
		case <-handle.Milestone1Ch():
			milestone1 = true
		case <-handle.CancelledCh():
			reason := windowReason()
			closeAndCancel(reason)
			arrivals := handle.BridgeArrivals()
			return L6ClientPathResult{
				Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
				RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
				BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
			}
		case <-ctx.Done():
			reason := windowReason()
			closeAndCancel(reason)
			arrivals := handle.BridgeArrivals()
			return L6ClientPathResult{
				Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
				RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
				BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
			}
		case <-pollTick.C:
			if opts.FetchConnections == nil || !opts.LocalClientAddr.IsValid() {
				continue
			}
			conns, err := opts.FetchConnections(ctx)
			if err != nil {
				continue
			}
			if bypassConn, ok := findBypassConnection(conns, opts.LocalClientAddr, ringOutbounds); ok {
				c.Cancel(handle.DiagnosticRunID, "route_bypass")
				arrivals := handle.BridgeArrivals()
				return L6ClientPathResult{
					Status: "mismatch", State: "bypass", Code: ptrString("route_bypass"),
					RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
					BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
					MatchedConnectionID: bypassConn.ID, MatchedChains: cloneStrings(bypassConn.Chains),
				}
			}
		case <-dialTimer.C:
			// Milestone 1 did not fire within dialTimeout.
			// BEFORE closing the zero-payload L6 socket, run a final bounded <= 500 ms
			// mismatch-only GET /connections check while still holding the socket open.
			if opts.FetchConnections != nil && opts.LocalClientAddr.IsValid() {
				finalDeadline := time.Now().Add(m2Window)
				for {
					conns, err := opts.FetchConnections(ctx)
					if err == nil {
						if bypassConn, ok := findBypassConnection(conns, opts.LocalClientAddr, ringOutbounds); ok {
							c.Cancel(handle.DiagnosticRunID, "route_bypass")
							arrivals := handle.BridgeArrivals()
							return L6ClientPathResult{
								Status: "mismatch", State: "bypass", Code: ptrString("route_bypass"),
								RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
								BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
								MatchedConnectionID: bypassConn.ID, MatchedChains: cloneStrings(bypassConn.Chains),
							}
						}
					}
					// If Milestone 1 arrived just in time, transition to Milestone 2.
					select {
					case <-handle.Milestone1Ch():
						milestone1 = true
					default:
					}
					if milestone1 || !time.Now().Before(finalDeadline) || ctx.Err() != nil {
						break
					}
					select {
					case <-handle.Milestone1Ch():
						milestone1 = true
					case <-ctx.Done():
					case <-time.After(pollInterval):
					}
					if milestone1 {
						break
					}
				}
			}
			if !milestone1 {
				reason := windowReason()
				closeAndCancel(reason)
				arrivals := handle.BridgeArrivals()
				return L6ClientPathResult{
					Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
					RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
					BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
				}
			}
		}
	}

	// Phase 2: Milestone 1 fired! Run bounded <= 500 ms Milestone 2 poll at 10 ms intervals.
	if opts.FetchConnections == nil || !opts.LocalClientAddr.IsValid() {
		arrivals := handle.BridgeArrivals()
		c.Complete(handle.DiagnosticRunID)
		return L6ClientPathResult{
			Status: "unknown", State: "client_path_unknown", Code: ptrString("l6_attribution_ambiguous"),
			RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
			BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
		}
	}

	m2Deadline := time.Now().Add(m2Window)
	for {
		select {
		case <-handle.CancelledCh():
			reason := windowReason()
			closeAndCancel(reason)
			arrivals := handle.BridgeArrivals()
			return L6ClientPathResult{
				Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
				RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
				BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
			}
		case <-ctx.Done():
			reason := windowReason()
			closeAndCancel(reason)
			arrivals := handle.BridgeArrivals()
			return L6ClientPathResult{
				Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
				RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
				BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
			}
		default:
		}

		conns, err := opts.FetchConnections(ctx)
		if err == nil {
			var clientMatches []L6Connection
			var targetMatches int
			for _, conn := range conns {
				if matchesTarget(conn, handle.Host, handle.Port) {
					targetMatches++
				}
				if matchesLocalClient(conn, opts.LocalClientAddr) {
					clientMatches = append(clientMatches, conn)
				}
			}
			if len(clientMatches) > 0 {
				arrivals := handle.BridgeArrivals()
				// Check for bypass first.
				for _, m := range clientMatches {
					if !chainsUseRing(m.Chains, ringOutbounds) {
						c.Complete(handle.DiagnosticRunID)
						return L6ClientPathResult{
							Status: "mismatch", State: "bypass", Code: ptrString("route_bypass"),
							RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
							BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
							MatchedConnectionID: m.ID, MatchedChains: cloneStrings(m.Chains),
						}
					}
				}
				// Strictly require: Milestone 1 + bridge_arrivals == 1 + unique client match +
				// zero competing connections to (host, port) + verified core identity!
				if arrivals == 1 && len(clientMatches) == 1 && targetMatches <= 1 && coreVerified {
					c.Complete(handle.DiagnosticRunID)
					return L6ClientPathResult{
						Status: "attributed", State: "ring", Code: nil,
						RouteRef: routeRefPtr, CoreIdentityVerified: ptrBool(true),
						BridgeHit: ptrBool(true), BridgeArrivals: 1,
						MatchedConnectionID: clientMatches[0].ID,
						MatchedChains:       cloneStrings(clientMatches[0].Chains),
					}
				}
				c.Complete(handle.DiagnosticRunID)
				return L6ClientPathResult{
					Status: "unknown", State: "client_path_unknown", Code: ptrString("l6_attribution_ambiguous"),
					RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
					BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
				}
			}
		}

		if !time.Now().Before(m2Deadline) {
			break
		}
		select {
		case <-handle.CancelledCh():
			reason := windowReason()
			closeAndCancel(reason)
			arrivals := handle.BridgeArrivals()
			return L6ClientPathResult{
				Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
				RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
				BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
			}
		case <-ctx.Done():
			reason := windowReason()
			closeAndCancel(reason)
			arrivals := handle.BridgeArrivals()
			return L6ClientPathResult{
				Status: "unknown", State: "client_path_unknown", Code: ptrString(reason),
				RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
				BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
			}
		case <-time.After(pollInterval):
		}
	}

	arrivals := handle.BridgeArrivals()
	c.Complete(handle.DiagnosticRunID)
	return L6ClientPathResult{
		Status: "unknown", State: "client_path_unknown", Code: ptrString("l6_attribution_ambiguous"),
		RouteRef: routeRefPtr, CoreIdentityVerified: &coreVerified,
		BridgeHit: ptrBool(arrivals > 0), BridgeArrivals: arrivals,
	}
}

func matchesLocalClient(conn L6Connection, addr netip.AddrPort) bool {
	if !addr.IsValid() || conn.SourcePort != addr.Port() {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(conn.SourceIP))
	if err != nil {
		return false
	}
	return ip.Unmap() == addr.Addr().Unmap()
}

func matchesTarget(conn L6Connection, normHost string, port uint16) bool {
	if conn.DestinationPort != port {
		return false
	}
	if conn.Host != "" {
		if h, ok := normalizeL6Host(conn.Host); ok && h == normHost {
			return true
		}
	}
	if conn.DestinationIP != "" {
		if h, ok := normalizeL6Host(conn.DestinationIP); ok && h == normHost {
			return true
		}
	}
	return false
}

func chainsUseRing(chains, expected []string) bool {
	for _, hop := range chains {
		if containsString(expected, hop) {
			return true
		}
	}
	return false
}

func findBypassConnection(conns []L6Connection, localAddr netip.AddrPort, ringOutbounds []string) (L6Connection, bool) {
	for _, conn := range conns {
		if matchesLocalClient(conn, localAddr) && len(conn.Chains) > 0 && !chainsUseRing(conn.Chains, ringOutbounds) {
			return conn, true
		}
	}
	return L6Connection{}, false
}

func ptrString(s string) *string { return &s }
func ptrBool(b bool) *bool       { return &b }
func ptrUint64(v uint64) *uint64 { return &v }
func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func cloneUint16Ptr(p *uint16) *uint16 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func cloneUint64Ptr(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func cloneFloat64Ptr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
