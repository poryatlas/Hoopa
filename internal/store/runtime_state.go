package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"sort"
	"strconv"
	"time"
)

const (
	RuntimeStateFile = "state.json"
	ApplyTxFile      = "apply-tx.json"
)

// SnapshotHistoryEntry is a reference to a previously verified runtime. Never
// retain desired config, credentials or Gate leases in the history index.
type SnapshotHistoryEntry struct {
	SnapshotID        string                      `json:"snapshot_id"`
	ProvenanceID      string                      `json:"provenance_id,omitempty"`
	VerifiedAt        time.Time                   `json:"verified_at"`
	UserspaceOutbound *CommittedUserspaceOutbound `json:"userspace_outbound,omitempty"`
}

const MaxHistory = 10

type RuntimeState struct {
	History            []SnapshotHistoryEntry      `json:"history,omitempty"`
	ConfigDir          string                      `json:"config_dir"`
	Generation         uint64                      `json:"generation"`
	CommittedTxID      string                      `json:"committed_tx_id"`
	ActiveSnapshotID   string                      `json:"active_snapshot_id"`
	LKGSnapshotID      string                      `json:"lkg_snapshot_id"`
	ActiveProvenanceID string                      `json:"active_provenance_id,omitempty"`
	LKGProvenanceID    string                      `json:"lkg_provenance_id,omitempty"`
	VerifiedAt         *time.Time                  `json:"verified_at"`
	LKGVerifiedAt      *time.Time                  `json:"lkg_verified_at"`
	CoreHealth         string                      `json:"core_health"`
	Routes             map[string]ActiveRouteState `json:"routes"`
	UserspaceOutbound  *CommittedUserspaceOutbound `json:"userspace_outbound,omitempty"`
}

// CommittedUserspaceOutbound is written with the runtime publication. The
// digests bind the guarded outbound to that snapshot without persisting keys.
type CommittedUserspaceOutbound struct {
	SnapshotID          string `json:"snapshot_id"`
	ConfigSHA256        string `json:"config_sha256"`
	PreferenceSignature string `json:"preference_signature"`
	ExitNode            string `json:"exit_node"`
	AcceptRoutes        bool   `json:"accept_routes"`
}

type ActiveRouteState struct {
	Type       string   `json:"type"`
	ListenHost string   `json:"listen_host"`
	ListenPort uint16   `json:"listen_port"`
	ProxyURL   string   `json:"proxy_url"`
	NoProxy    []string `json:"no_proxy"`
	Status     string   `json:"status"`
	Reason     string   `json:"reason,omitempty"`
}

// UserspaceSOCKSEndpoint identifies the daemon's private, TLS-pinned bridge.
// It belongs to a live listener and is never written into a snapshot.
type UserspaceSOCKSEndpoint struct {
	Listen      string
	Fingerprint string
}

func (s RuntimeSnapshot) UserspaceSOCKSProxyName() string {
	for _, outbound := range s.TailscaleOutbounds {
		if outbound.Kind == "userspace-socks5" {
			return outbound.ProxyName
		}
	}
	return ""
}

type RuntimeSnapshot struct {
	SchemaVersion       string                      `json:"schema_version"`
	CompilerVersion     string                      `json:"compiler_version"`
	SnapshotID          string                      `json:"snapshot_id,omitempty"`
	MihomoConfigSHA256  string                      `json:"mihomo_config_sha256"`
	RuntimeInputSHA256  string                      `json:"runtime_input_sha256"`
	ControllerListen    string                      `json:"controller_listen"`
	SubscriptionDigests map[string]string           `json:"subscription_digests"`
	GeoDataDigests      map[string]string           `json:"geodata_digests"`
	RuleSetDigests      map[string]string           `json:"ruleset_digests,omitempty"`
	Routes              []SnapshotRoute             `json:"routes"`
	Pools               []SnapshotPool              `json:"pools,omitempty"`
	TailscaleOutbounds  []SnapshotTailscaleOutbound `json:"tailscale_outbounds,omitempty"`
}

// SnapshotTailscaleOutbound records one compiled local Tailscale outbound
// inside manifest.json without disclosing credentials.
type SnapshotTailscaleOutbound struct {
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	ProxyName           string `json:"proxy_name"`
	StateDir            string `json:"state_dir,omitempty"`
	PublicProbeEligible bool   `json:"public_probe_eligible"`
	ConfigSHA256        string `json:"config_sha256"`
	AuthKeyFile         string `json:"auth_key_file,omitempty"`
	AuthKeySHA256       string `json:"auth_key_sha256,omitempty"`
}

type SnapshotRoute struct {
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	ListenHost     string   `json:"listen_host"`
	ListenPort     uint16   `json:"listen_port"`
	ProxyURL       string   `json:"proxy_url"`
	NoProxy        []string `json:"no_proxy"`
	GroupName      string   `json:"group_name"`
	AutoGroupName  string   `json:"auto_group_name,omitempty"`
	TierGroupNames []string `json:"tier_group_names,omitempty"`
	Strategy       string   `json:"strategy,omitempty"`
	ListenerName   string   `json:"listener_name"`
	SubruleName    string   `json:"subrule_name,omitempty"`
	RuleMode       string   `json:"rule_mode,omitempty"`
	DefaultTarget  string   `json:"default_target,omitempty"`
	EmptyPolicy    string   `json:"empty_policy"`
	EmptyRejected  bool     `json:"empty_rejected"`
	BreakerTripped bool     `json:"breaker_tripped,omitempty"`
	Candidates     []string `json:"candidates"`
}

// SnapshotPool records one compiled portless outbound pool inside manifest.json.
type SnapshotPool struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	GroupName      string   `json:"group_name"`
	AutoGroupName  string   `json:"auto_group_name,omitempty"`
	Strategy       string   `json:"strategy,omitempty"`
	EmptyPolicy    string   `json:"empty_policy"`
	EmptyRejected  bool     `json:"empty_rejected"`
	BreakerTripped bool     `json:"breaker_tripped,omitempty"`
	Members        []string `json:"members"`
	Candidates     []string `json:"candidates"`
	ChildPools     []string `json:"child_pools,omitempty"`
}

type ApplyTransaction struct {
	TxID                    string           `json:"tx_id"`
	Operation               string           `json:"operation"`
	ExecMode                string           `json:"exec_mode"`
	PreviousLKGID           string           `json:"previous_lkg_id"`
	PreviousLKGProvenanceID string           `json:"previous_lkg_provenance_id,omitempty"`
	PriorCoreRunning        bool             `json:"prior_core_running"`
	RetainedRestore         bool             `json:"retained_restore,omitempty"`
	CandidateSnapshotID     string           `json:"candidate_snapshot_id"`
	CandidateProvenanceID   string           `json:"candidate_provenance_id,omitempty"`
	CandidateConfigPath     string           `json:"candidate_config_path"`
	MihomoHomeDir           string           `json:"mihomo_home_dir"`
	BootID                  string           `json:"boot_id"`
	ExpectedExeDev          uint64           `json:"expected_exe_dev"`
	ExpectedExeIno          uint64           `json:"expected_exe_ino"`
	AffectedRoutes          []string         `json:"affected_routes"`
	CandidateRouteNames     []string         `json:"candidate_route_names"`
	CandidateEndpoints      []Endpoint       `json:"candidate_endpoints"`
	PriorEndpoints          []Endpoint       `json:"prior_endpoints"`
	State                   string           `json:"state"`
	BlockingReason          string           `json:"blocking_reason"`
	PendingLastRecord       *ApplyLastRecord `json:"pending_last_record"`
	StartedAt               time.Time        `json:"started_at"`
}

type Endpoint struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Role     string `json:"role"`
}

type ApplyLastRecord struct {
	TxID               string           `json:"tx_id"`
	Operation          string           `json:"operation"`
	CompletedAt        time.Time        `json:"completed_at"`
	RecoveredOnStartup bool             `json:"recovered_on_startup"`
	Outcome            string           `json:"outcome"`
	Starts             int              `json:"starts"`
	Reloads            int              `json:"reloads"`
	Generation         uint64           `json:"generation"`
	SnapshotID         string           `json:"snapshot_id"`
	PreviousSnapshotID string           `json:"previous_snapshot_id"`
	ClosedListeners    []ClosedListener `json:"closed_listeners"`
	FallbackNotices    []FallbackNotice `json:"fallback_notices"`
	Error              *ErrorInfo       `json:"error"`
}

type ClosedListener struct {
	Route    string `json:"route"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
}

type FallbackNotice struct {
	Route         string `json:"route"`
	DesiredNode   string `json:"desired_node"`
	EffectiveNode string `json:"effective_node"`
	Reason        string `json:"reason"`
}

// ErrorInfo is the error shape shared by CLI envelopes and apply receipts.
type ErrorInfo struct {
	Code     string         `json:"code"`
	Message  string         `json:"message"`
	ExitCode int            `json:"exit_code"`
	Details  map[string]any `json:"details"`
}

func (e *ErrorInfo) Error() string { return Redact(e.Message) }

func (e ErrorInfo) MarshalJSON() ([]byte, error) {
	type wire ErrorInfo
	e.Details = nonNilMap(e.Details)
	return CanonicalJSON(wire(e))
}

// CanonicalJSON preserves struct field order, uses encoding/json's sorted map
// keys, and omits HTML escaping and the encoder's final newline.
func CanonicalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func nonNilSlice[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func nonNilMap[T any](items map[string]T) map[string]T {
	if items == nil {
		return map[string]T{}
	}
	return items
}

func (s RuntimeState) MarshalJSON() ([]byte, error) {
	type wire RuntimeState
	s.Routes = nonNilMap(s.Routes)
	return CanonicalJSON(wire(s))
}

func (r ActiveRouteState) MarshalJSON() ([]byte, error) {
	type wire ActiveRouteState
	r.NoProxy = nonNilSlice(r.NoProxy)
	return CanonicalJSON(wire(r))
}

func (s RuntimeSnapshot) MarshalJSON() ([]byte, error) {
	type wire RuntimeSnapshot
	s.SubscriptionDigests = nonNilMap(s.SubscriptionDigests)
	s.GeoDataDigests = nonNilMap(s.GeoDataDigests)
	s.Routes = nonNilSlice(s.Routes)
	return CanonicalJSON(wire(s))
}

func (r SnapshotRoute) MarshalJSON() ([]byte, error) {
	type wire SnapshotRoute
	r.NoProxy = nonNilSlice(r.NoProxy)
	r.Candidates = nonNilSlice(r.Candidates)
	return CanonicalJSON(wire(r))
}

func (p SnapshotPool) MarshalJSON() ([]byte, error) {
	type wire SnapshotPool
	p.Members = nonNilSlice(p.Members)
	p.Candidates = nonNilSlice(p.Candidates)
	return CanonicalJSON(wire(p))
}

func (t ApplyTransaction) MarshalJSON() ([]byte, error) {
	type wire ApplyTransaction
	t.AffectedRoutes = nonNilSlice(t.AffectedRoutes)
	t.CandidateRouteNames = nonNilSlice(t.CandidateRouteNames)
	t.CandidateEndpoints = nonNilSlice(t.CandidateEndpoints)
	t.PriorEndpoints = nonNilSlice(t.PriorEndpoints)
	return CanonicalJSON(wire(t))
}

func (r ApplyLastRecord) MarshalJSON() ([]byte, error) {
	type wire ApplyLastRecord
	cl := make([]ClosedListener, len(r.ClosedListeners))
	copy(cl, r.ClosedListeners)
	r.ClosedListeners = cl
	fn := make([]FallbackNotice, len(r.FallbackNotices))
	copy(fn, r.FallbackNotices)
	r.FallbackNotices = fn
	sort.SliceStable(r.ClosedListeners, func(i, j int) bool {
		return r.ClosedListeners[i].Route < r.ClosedListeners[j].Route
	})
	sort.SliceStable(r.FallbackNotices, func(i, j int) bool {
		return r.FallbackNotices[i].Route < r.FallbackNotices[j].Route
	})
	if r.Error != nil {
		info := *r.Error
		info.Message = Redact(info.Message)
		r.Error = &info
	}
	return CanonicalJSON(wire(r))
}

// ReadJSON reads a single JSON object from a confined regular file.
func (r *Root) ReadJSON(name string, target any) error {
	_, err := r.readJSON(name, target)
	return err
}

func (r *Root) readJSON(name string, target any) ([]byte, error) {
	data, err := r.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return data, decodeJSONObject(name, data, target)
}

func decodeJSONObject(name string, data []byte, target any) error {
	trimmed := bytes.TrimSpace(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if len(trimmed) == 0 || trimmed[0] != '{' || decoder.Decode(target) != nil {
		return invalidf("%s must contain a valid JSON object", name)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return invalidf("%s must contain a valid JSON object", name)
	}
	return nil
}

func readRuntimeState(root *Root) (RuntimeState, []byte, error) {
	state := RuntimeState{CoreHealth: "stopped", Routes: map[string]ActiveRouteState{}}
	wire := struct {
		*RuntimeState
		ConfigDir  json.RawMessage `json:"config_dir"`
		CoreHealth json.RawMessage `json:"core_health"`
	}{RuntimeState: &state}
	data, err := root.readJSON(RuntimeStateFile, &wire)
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil, nil
	}
	if err != nil {
		return RuntimeState{}, nil, err
	}
	if raw := wire.ConfigDir; raw != nil && (raw[0] != '"' || json.Unmarshal(raw, &state.ConfigDir) != nil) {
		return RuntimeState{}, nil, invalidf("state.json config_dir must be a string")
	}
	if raw := wire.CoreHealth; raw != nil {
		if raw[0] != '"' || json.Unmarshal(raw, &state.CoreHealth) != nil {
			return RuntimeState{}, nil, invalidf("state.json core_health must be a string")
		}
	} else if state.ActiveSnapshotID != "" || state.LKGSnapshotID != "" || len(state.Routes) != 0 {
		return RuntimeState{}, nil, invalidf("state.json must contain core_health for published state")
	}
	if err := state.validatePublished(); err != nil {
		return RuntimeState{}, nil, err
	}
	return state, data, nil
}

func (s RuntimeState) validatePublished() error {
	if len(s.History) > MaxHistory {
		return invalidf("state.json history exceeds its retention limit")
	}
	seen := map[string]bool{s.LKGSnapshotID: true}
	for _, item := range s.History {
		if seen[item.SnapshotID] || !isLowerHex(item.SnapshotID, 16) || item.VerifiedAt.IsZero() ||
			(item.ProvenanceID != "" && !IsSHA256(item.ProvenanceID)) ||
			(item.UserspaceOutbound != nil && item.UserspaceOutbound.SnapshotID != item.SnapshotID) {
			return invalidf("state.json contains an invalid history reference")
		}
		seen[item.SnapshotID] = true
	}
	switch s.CoreHealth {
	case "stopped", "healthy", "degraded", "isolated":
	default:
		return invalidf("invalid core_health in state.json")
	}
	if s.VerifiedAt != nil && s.ActiveSnapshotID == "" {
		return invalidf("state.json verified_at requires active_snapshot_id")
	}
	if s.LKGVerifiedAt != nil && s.LKGSnapshotID == "" {
		return invalidf("state.json lkg_verified_at requires lkg_snapshot_id")
	}
	if s.ActiveProvenanceID != "" && !IsSHA256(s.ActiveProvenanceID) {
		return invalidf("state.json active_provenance_id must be a valid sha256 digest")
	}
	if s.LKGProvenanceID != "" && !IsSHA256(s.LKGProvenanceID) {
		return invalidf("state.json lkg_provenance_id must be a valid sha256 digest")
	}
	if s.Routes == nil {
		return invalidf("state.json routes must be an object")
	}
	for name, route := range s.Routes {
		if err := ValidateRouteName(name); err != nil {
			return err
		}
		if route.Type != "rule-routed" && route.Type != "pinned" {
			return invalidf("invalid type for published route %q", name)
		}
		if route.Status != "available" && route.Status != "unavailable" {
			return invalidf("invalid status for published route %q", name)
		}
		wantURL := "http://" + net.JoinHostPort(route.ListenHost, strconv.Itoa(int(route.ListenPort)))
		if _, err := ParseLoopbackAddr(route.ListenHost); err != nil || route.ListenPort == 0 || route.ProxyURL != wantURL {
			return invalidf("invalid endpoint for published route %q", name)
		}
	}
	return nil
}

func (s RuntimeState) ValidateConfigDir(configDir string) error {
	if s.ConfigDir != "" && s.ConfigDir != configDir {
		return invalidf("state directory belongs to a different config directory")
	}
	return nil
}

func ReadRuntimeState(root *Root, configDir string) (RuntimeState, error) {
	state, _, err := readRuntimeState(root)
	if err != nil {
		return RuntimeState{}, err
	}
	if err := state.ValidateConfigDir(configDir); err != nil {
		return RuntimeState{}, err
	}
	return state, nil
}

func ReadApplyTransaction(root *Root) (*ApplyTransaction, error) {
	var tx ApplyTransaction
	wire := struct {
		*ApplyTransaction
		AffectedRoutes      []*string `json:"affected_routes"`
		CandidateRouteNames []*string `json:"candidate_route_names"`
	}{ApplyTransaction: &tx}
	if err := root.ReadJSON(ApplyTxFile, &wire); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if tx.TxID == "" || wire.AffectedRoutes == nil || wire.CandidateRouteNames == nil {
		return nil, invalidf("%s lacks transaction identity or route visibility fields", ApplyTxFile)
	}
	var err error
	if tx.AffectedRoutes, err = validateTxRouteNames("affected_routes", wire.AffectedRoutes); err != nil {
		return nil, err
	}
	if tx.CandidateRouteNames, err = validateTxRouteNames("candidate_route_names", wire.CandidateRouteNames); err != nil {
		return nil, err
	}
	return &tx, nil
}

func validateTxRouteNames(field string, items []*string) ([]string, error) {
	names := make([]string, len(items))
	for i, item := range items {
		if item == nil || ValidateRouteName(*item) != nil {
			return nil, invalidf("%s contains an invalid %s entry", ApplyTxFile, field)
		}
		names[i] = *item
	}
	return names, nil
}

func (r *Root) WriteJSONAtomic(name string, value any) error {
	data, err := CanonicalJSON(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return r.WriteFileAtomic(name, data, PrivateFileMode)
}

// ProcessPlatform interprets records predating the discriminator as Linux,
// regardless of the host reading them. Unknown platforms remain unknown.
func ProcessPlatform(name string) string {
	if name == "" {
		return "linux"
	}
	return name
}
