// Package ipc implements the private daemon-to-plugin Protocol 2 boundary.
package ipc

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"time"
)

const (
	Protocol     = 2
	Upstream     = "v1.106.8"
	prepareLimit = 256 << 10
)

var CapabilitiesList = []string{"bounded_heartbeat", "clock_policy_v2", "disco_ping", "https_gate", "ipn_watch", "netcheck", "netstack_only", "peer_relay", "peer_tcp", "services", "tcp_gate"}

type Deadline struct {
	TTL    uint64 `json:"ttl_ms"`
	End    uint64 `json:"not_after_unix_ms"`
	Issued uint64 `json:"issued_at_unix_ms"`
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
	Enabled  bool              `json:"enabled"`
	Deadline *Deadline         `json:"deadline"`
	Mode     string            `json:"policy_mode"`
	Peers    []string          `json:"allowed_peers"`
	Aliases  map[string]string `json:"aliases"`
}
type Inbound struct {
	Enabled  bool         `json:"enabled"`
	Deadline *Deadline    `json:"deadline"`
	Global   SourceFilter `json:"global_source_filter"`
	Denied   []uint16     `json:"denied_targets"`
	Leases   []Lease      `json:"active_leases"`
}
type SourceFilter struct {
	State string   `json:"state"`
	Peers []string `json:"peers"`
	Tags  []string `json:"tags"`
}
type Lease struct {
	Kind            string         `json:"kind"`
	Protocol        string         `json:"protocol"`
	ServiceID       string         `json:"service_id,omitempty"`
	ServiceRevision uint64         `json:"service_revision,omitzero"`
	GrantSeq        uint64         `json:"grant_seq,omitzero"`
	FQDN            string         `json:"fqdn,omitempty"`
	TargetProof     string         `json:"target_proof,omitempty"`
	ID              string         `json:"lease_id"`
	Revision        uint64         `json:"lease_revision"`
	Name            string         `json:"gate_name"`
	Listen          uint16         `json:"listen_port"`
	Target          string         `json:"target"`
	Sources         []SourceFilter `json:"source_filters"`
	TTL             uint64         `json:"ttl_ms"`
	End             uint64         `json:"not_after_unix_ms"`
}
type Relay struct {
	Enabled   bool      `json:"enabled"`
	Deadline  *Deadline `json:"deadline"`
	Port      *uint16   `json:"udp_port"`
	Endpoints []string  `json:"static_endpoints"`
}
type DiagnosticGrant struct {
	Passive    bool      `json:"passive"`
	Explicit   bool      `json:"explicit"`
	Background bool      `json:"background"`
	Deadline   *Deadline `json:"deadline"`
}

type Revoke struct {
	Generation uint64       `json:"auth_generation"`
	Hash       string       `json:"policy_hash"`
	Keep       Capabilities `json:"keep"`
	Peers      []string     `json:"remove_peers"`
	Leases     []string     `json:"remove_lease_ids"`
	Terminate  bool         `json:"terminate"`
}
type Prepare struct {
	Generation uint64 `json:"auth_generation"`
	Hash       string `json:"policy_hash"`
	Policy     Policy `json:"policy"`
}
type Commit struct {
	Generation uint64 `json:"auth_generation"`
	Hash       string `json:"policy_hash"`
	Permit     Permit `json:"commit_permit"`
}
type Permit struct {
	ID         string `json:"id"`
	Instance   string `json:"instance_id"`
	Generation uint64 `json:"auth_generation"`
	Hash       string `json:"policy_hash"`
	TTL        uint64 `json:"ttl_ms"`
	End        uint64 `json:"not_after_unix_ms"`
}
type Renew struct {
	Generation uint64 `json:"auth_generation"`
	Seq        uint64 `json:"heartbeat_seq"`
	Challenge  string `json:"challenge"`
	TTL        uint64 `json:"ttl_ms"`
	End        uint64 `json:"not_after_unix_ms"`
}
type Up struct {
	Identity   string   `json:"identity_ref"`
	Dir        string   `json:"identity_dir_ref"`
	Hostname   string   `json:"hostname"`
	Port       uint16   `json:"udp_port"`
	Tailnet    string   `json:"expected_tailnet"`
	Suffix     string   `json:"expected_magic_dns_suffix"`
	Deadline   Deadline `json:"deadline"`
	ControlURL string   `json:"test_control_url,omitempty"`
	ControlCA  string   `json:"test_control_ca_pem,omitempty"`
}
type Login struct {
	Identity string   `json:"identity_ref"`
	AuthKey  string   `json:"auth_key,omitempty"`
	Confirm  string   `json:"confirm_tailnet,omitempty"`
	Deadline Deadline `json:"deadline"`
}
type Logout struct {
	Identity string   `json:"identity_ref"`
	Deadline Deadline `json:"deadline"`
}
type Operation struct {
	ID      string `json:"operation_id"`
	State   string `json:"backend_state"`
	AuthURL string `json:"auth_url,omitempty"`
}
type Identity struct {
	DNSName                                              string
	CertDomains                                          []string
	IdentityObservedAtUnixMS                             uint64
	SelfStableID, NodeKeyHash, TailnetID, MagicDNSSuffix string
	State                                                string
	Match                                                bool
	KeyExpiry                                            *uint64
}
type Backend interface {
	Up(context.Context, Up) (Operation, string)
	Login(context.Context, Login) (Operation, string)
	Logout(context.Context, Logout) (string, string)
	Identity() Identity
	Close() error
}

type Evidence struct {
	Source     string  `json:"source"`
	Observed   *uint64 `json:"observed_at_unix_ms"`
	Age        *uint64 `json:"age_ms"`
	Freshness  string  `json:"freshness"`
	Confidence string  `json:"confidence"`
	Coverage   string  `json:"coverage"`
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

type Status struct {
	DNSName                  string            `json:"dns_name,omitempty"`
	CertDomains              []string          `json:"cert_domains,omitempty"`
	IdentityObservedAtUnixMS uint64            `json:"identity_observed_at_unix_ms,omitzero"`
	SelfStableID             string            `json:"self_stable_id,omitempty"`
	NodeKeyHash              string            `json:"node_key_hash,omitempty"`
	TailnetID                string            `json:"tailnet_id,omitempty"`
	MagicDNSSuffix           string            `json:"magic_dns_suffix,omitempty"`
	State                    string            `json:"state"`
	Desired                  Capabilities      `json:"desired"`
	Effective                Capabilities      `json:"effective"`
	BackendState             string            `json:"backend_state"`
	Match                    *bool             `json:"identity_match"`
	ObservationGeneration    uint64            `json:"observation_generation"`
	Connected                *bool             `json:"control_connected"`
	Control                  Evidence          `json:"control_observation"`
	HomeDERP                 *uint16           `json:"home_derp"`
	KeyExpiry                *uint64           `json:"key_expiry_at_unix_ms"`
	Remaining                uint64            `json:"lease_remaining_ms"`
	LoginRequired            bool              `json:"login_required"`
	EventSeq                 uint64            `json:"event_seq"`
	Observation              Evidence          `json:"observation"`
	Counts                   map[string]uint64 `json:"active_counts"`
}
type envelope struct {
	Protocol   uint32   `json:"protocol"`
	ID         string   `json:"request_id"`
	Instance   string   `json:"instance_id"`
	Generation uint64   `json:"auth_generation"`
	OK         bool     `json:"ok"`
	Result     any      `json:"result,omitempty"`
	Error      *failure `json:"error,omitempty"`
}
type failure struct {
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
	Message   string `json:"message"`
}
type object = map[string]any

// RelayRevocation carries the three independent proofs required to confirm
// Relay teardown when Relay was active.
type RelayRevocation struct {
	SessionsZero *bool `json:"sessions_zero"`
	PrefsCleared *bool `json:"prefs_cleared"`
	UDPReleased  *bool `json:"udp_released"`
}

func (r RelayRevocation) Confirmed() bool {
	return r.SessionsZero != nil && *r.SessionsZero &&
		r.PrefsCleared != nil && *r.PrefsCleared &&
		r.UDPReleased != nil && *r.UDPReleased
}

// RevokeOutcome may be returned by Resources.Revoke to supply live bindings,
// revoked resource counts, and 3-way Relay teardown evidence. Returning a plain
// bindings value remains supported for legacy callers and unit tests.
type RevokeOutcome struct {
	Bindings        any
	RevokedCounts   map[string]uint64
	RelayRevocation *RelayRevocation
}

// StatusOverlay projects live observation metadata and active resource counts
// onto GET /v2/status responses.
type StatusOverlay struct {
	BackendState          string
	ObservationGeneration uint64
	Connected             *bool
	Control               *Evidence
	HomeDERP              *uint16
	KeyExpiry             *uint64
	KeyExpiryKnown        bool
	EventSeq              uint64
	Observation           *Evidence
	Counts                map[string]uint64
}

// Hooks receive authenticated requests only. Watch returns the stream writer
// before any response bytes so the server can authenticate the initial header.
type Hooks struct {
	// Wake is supplied by the platform observer. A notification or loss of
	// the observer requires a fresh instance before further use.
	Wake                 <-chan struct{}
	RelayGuard           func() bool
	Status               func(time.Time) StatusOverlay
	OnServer             func(*Server)
	OnBootstrap          func(instanceID string)
	OnUp                 func()
	OnDiagnosticsExpired func(gen uint64)
	SyncStatus           func(Status)
	Control              map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string)
	Watch                func(context.Context, uint64, url.Values) (func(io.Writer), string)
	Tunnel               func(context.Context, net.Conn, Open)
	Resources            Resources
}

// Resources serializes non-blocking revocation with admission. Prepare and
// Activate may block and are fenced again on return.
type Resources interface {
	Prepare(context.Context, uint64, Policy) string
	Activate(context.Context, uint64, Policy) (any, string)
	Revoke(uint64, Capabilities, []string, []string) (any, string)
}
