package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const GateStateFile = "gate-state.json"

// GateProcessIdentity mirrors platform.ProcessIdentity without creating a
// package import cycle between internal/store and internal/platform.
type GateProcessIdentity struct {
	BootID    string `json:"boot_id"`
	PID       int    `json:"pid"`
	Starttime uint64 `json:"starttime"`
	UID       int    `json:"uid"`
	ExeDev    uint64 `json:"exe_dev"`
	ExeIno    uint64 `json:"exe_ino"`
}

// GateRuntimeState is persisted atomically in state/gate-state.json (mode 0600)
// by the daemon under gateMu for crash recovery and offline inspection.
type GateRuntimeState struct {
	SchemaVersion                string                        `json:"schema_version"`
	Mode                         string                        `json:"mode"`
	SocketPath                   string                        `json:"socket_path"`
	TailscaledBinary             string                        `json:"tailscaled_binary,omitempty"`
	TailscaleBinary              string                        `json:"tailscale_binary,omitempty"`
	LaunchSignature              string                        `json:"launch_signature,omitempty"`
	MappingsPending              bool                          `json:"mappings_pending,omitempty"`
	FailClosedServeReset         bool                          `json:"fail_closed_serve_reset,omitempty"`
	ProcessCleanupFailed         bool                          `json:"process_cleanup_failed,omitempty"`
	PendingServeReset            bool                          `json:"pending_serve_reset,omitempty"`
	PendingCleanupLeases         []string                      `json:"pending_cleanup_leases,omitempty"`
	DeferredServeResets          map[string]GateServeReset     `json:"deferred_serve_resets,omitempty"`
	DeferredProcessCleanup       map[string]GateProcessCleanup `json:"deferred_process_cleanup,omitempty"`
	ProcessCleanupScopes         map[string]time.Time          `json:"process_cleanup_scopes,omitempty"`
	ExplicitLogoutPending        bool                          `json:"explicit_logout_pending,omitempty"`
	LogoutIdentityRemovalPending bool                          `json:"logout_identity_removal_pending,omitempty"`
	PendingEvents                []GateTransition              `json:"pending_events,omitempty"`
	PreferenceSignature          string                        `json:"preference_signature,omitempty"`
	AppliedPreferencePID         int                           `json:"applied_preference_pid,omitempty"`
	AppliedExitNode              string                        `json:"applied_exit_node,omitempty"`
	AppliedAcceptRoutes          bool                          `json:"applied_accept_routes,omitempty"`
	InternalSOCKSListen          string                        `json:"internal_socks_listen,omitempty"`
	Process                      *GateProcessIdentity          `json:"process,omitempty"`
	IdentityMode                 string                        `json:"identity_mode,omitempty"`
	OutboundActive               bool                          `json:"outbound_active"`
	OutboundListen               string                        `json:"outbound_listen,omitempty"`
	ControlProxyRoute            string                        `json:"control_proxy_route,omitempty"`
	Leases                       map[string]GateLease          `json:"leases"`
}

// GateLease represents a single active time-bounded inbound exposure mapping.
type GateLease struct {
	Name                  string    `json:"name"`
	TargetKind            string    `json:"target_kind"`
	Target                string    `json:"target"`
	RouteName             string    `json:"route_name,omitempty"`
	Proto                 string    `json:"proto"`
	Port                  uint16    `json:"port"`
	Path                  string    `json:"path,omitempty"`
	OpenedAt              time.Time `json:"opened_at"`
	ExpiresAt             time.Time `json:"expires_at"`
	WarnedExpiring        bool      `json:"warned_expiring"`
	PendingOpen           bool      `json:"pending_open,omitempty"`
	CleanupFailed         bool      `json:"cleanup_failed,omitempty"`
	PendingCloseReason    string    `json:"pending_close_reason,omitempty"`
	PendingCloseEventType string    `json:"pending_close_event_type,omitempty"`
}

// GateServeReset holds the cleanup intent for an identity that is offline.
type GateServeReset struct {
	// LegacyLeases may describe stale mappings in records from earlier daemons.
	// They are evidence only and must never become active leases again.
	LegacyLeases map[string]GateLease `json:"leases,omitempty"`
	Names        []string             `json:"names,omitempty"`
	FailClosed   bool                 `json:"fail_closed,omitempty"`
}

// GateProcessCleanup holds the interrupted cleanup of an offline identity.
type GateProcessCleanup struct {
	Scopes                 map[string]time.Time `json:"scopes,omitempty"`
	ExplicitLogoutPending  bool                 `json:"explicit_logout_pending,omitempty"`
	IdentityRemovalPending bool                 `json:"identity_removal_pending,omitempty"`
}

// GateTransition is the state-side outbox entry. State changes that suppress
// replay and their corresponding events are written in the same atomic file.
type GateTransition struct {
	EventType       string
	SourceKey       string
	RearmWarning    bool
	CleanupIdentity string `json:",omitempty"`
	Severity        string
	Transition      string
	LeaseName       string
	Reason          string
	Summary         string
	Context         map[string]any
	OccurredAt      time.Time
}

func (s GateRuntimeState) MarshalJSON() ([]byte, error) {
	type wire GateRuntimeState
	s.Leases = nonNilMap(s.Leases)
	return CanonicalJSON(wire(s))
}

func (p GateProcessIdentity) Validate() error {
	if p.BootID == "" || p.PID <= 0 || p.Starttime == 0 || p.ExeIno == 0 {
		return invalidf("invalid gate process identity")
	}
	if p.UID != os.Geteuid() {
		return invalidf("gate process UID must match the current effective UID")
	}
	return nil
}

func (l GateLease) Validate() error {
	for _, field := range []string{l.Name, l.Target, l.Path, l.RouteName} {
		if CredentialBearing(field) {
			return invalidf("gate lease fields must not contain credentials")
		}
	}
	if err := ValidateGatePresetName(l.Name); err != nil {
		return err
	}
	switch l.TargetKind {
	case "loopback":
		if l.RouteName != "" {
			return invalidf("gate lease %q loopback target cannot set route_name", l.Name)
		}
	case "route":
		if err := ValidateRouteName(l.RouteName); err != nil {
			return invalidf("gate lease %q route target requires valid route_name", l.Name)
		}
	default:
		return invalidf("gate lease %q target_kind must be loopback or route", l.Name)
	}
	switch l.Proto {
	case "https", "http":
		if l.TargetKind == "route" {
			return invalidf("gate lease %q route target must use proto tcp", l.Name)
		}
		if l.Path == "" {
			return invalidf("gate lease %q requires a clean /... path for proto %s", l.Name, l.Proto)
		}
		if clean, err := ValidateGatePath(l.Path); err != nil || clean != l.Path {
			return invalidf("gate lease %q has invalid path %q", l.Name, l.Path)
		}
	case "tcp":
		if l.Path != "" {
			return invalidf("gate lease %q path must be empty for proto tcp", l.Name)
		}
	default:
		return invalidf("gate lease %q proto must be https, http, or tcp", l.Name)
	}
	if l.Port == 0 {
		return invalidf("gate lease %q port must be 1..65535", l.Name)
	}
	if _, _, err := ValidateGateLoopbackTarget(l.Target, l.Proto); err != nil {
		return fmt.Errorf("gate lease %q target: %w", l.Name, err)
	}
	if l.OpenedAt.IsZero() || l.ExpiresAt.IsZero() || !l.ExpiresAt.After(l.OpenedAt) {
		return invalidf("gate lease %q expires_at must be strictly after opened_at", l.Name)
	}
	if l.PendingCloseEventType != "" && l.PendingCloseEventType != "gate_closed" && l.PendingCloseEventType != "gate_expired" {
		return invalidf("invalid pending close event for gate %q", l.Name)
	}
	if CredentialBearing(l.PendingCloseReason) {
		return invalidf("invalid pending close reason for gate %q", l.Name)
	}
	return nil
}

func (s GateRuntimeState) Validate() error {
	if s.SchemaVersion != SchemaVersion {
		return invalidf("gate-state.json schema_version must be v1")
	}
	switch s.Mode {
	case "host":
		if s.Process != nil {
			return invalidf("gate-state.json process must be nil in host mode")
		}
		if s.IdentityMode != "" {
			return invalidf("gate-state.json identity_mode must be empty in host mode")
		}
		if s.OutboundActive || s.OutboundListen != "" || s.ControlProxyRoute != "" || s.InternalSOCKSListen != "" {
			return invalidf("gate-state.json userspace outbound/control_proxy fields are invalid in host mode")
		}
	case "userspace":
		if s.Process != nil {
			if err := s.Process.Validate(); err != nil {
				return err
			}
		}
		switch s.IdentityMode {
		case "persistent", "ephemeral":
		default:
			return invalidf("gate-state.json identity_mode must be persistent or ephemeral in userspace mode")
		}
		if s.InternalSOCKSListen != "" {
			ap, err := ParseLoopbackAddrPort(s.InternalSOCKSListen)
			if err != nil || ap.Addr().String() != "127.0.0.1" || !s.OutboundActive || s.InternalSOCKSListen == s.OutboundListen {
				return invalidf("gate-state.json internal_socks_listen must be a separate 127.0.0.1 outbound listener")
			}
		}
		if s.OutboundActive {
			if _, err := ParseLoopbackAddrPort(s.OutboundListen); err != nil {
				return invalidf("gate-state.json outbound_listen must be a valid loopback AddrPort when outbound_active is true")
			}
		} else if s.OutboundListen != "" {
			return invalidf("gate-state.json outbound_listen must be empty when outbound_active is false")
		}
		if s.ControlProxyRoute != "" {
			if err := ValidateRouteName(s.ControlProxyRoute); err != nil {
				return invalidf("gate-state.json control_proxy_route must be a valid route name")
			}
		}
	default:
		return invalidf("gate-state.json mode must be host or userspace")
	}
	if !filepath.IsAbs(s.SocketPath) || filepath.Clean(s.SocketPath) != s.SocketPath || strings.ContainsRune(s.SocketPath, 0) {
		return invalidf("gate-state.json socket_path must be a clean absolute path")
	}
	if (len(s.PendingCleanupLeases) > 0 || s.FailClosedServeReset) && !s.PendingServeReset {
		return invalidf("gate-state.json pending_cleanup_leases requires pending_serve_reset")
	}
	if err := validateCleanupNames(s.PendingCleanupLeases); err != nil {
		return err
	}
	if (s.ExplicitLogoutPending || s.LogoutIdentityRemovalPending) && s.IdentityMode != "persistent" {
		return invalidf("gate-state.json saved identity cleanup requires the persistent owner")
	}
	for identity, pending := range s.DeferredServeResets {
		if identity != "persistent" && identity != "ephemeral" || identity == s.IdentityMode {
			return invalidf("gate-state.json deferred Serve reset must name an offline userspace identity")
		}
		if err := validateCleanupNames(pending.Names); err != nil {
			return err
		}
		for name, lease := range pending.LegacyLeases {
			if name != lease.Name {
				return invalidf("gate-state.json deferred Serve reset has a mismatched lease name")
			}
			if err := lease.Validate(); err != nil {
				return err
			}
		}
	}
	for identity, pending := range s.DeferredProcessCleanup {
		if (identity != "persistent" && identity != "ephemeral") || identity == s.IdentityMode ||
			(identity != "persistent" && pending.IdentityRemovalPending) {
			return invalidf("gate-state.json deferred process cleanup must name its offline userspace identity")
		}
		if err := validateProcessCleanupScopes(pending.Scopes); err != nil {
			return err
		}
	}
	if err := validateProcessCleanupScopes(s.ProcessCleanupScopes); err != nil {
		return err
	}
	portProto := make(map[uint16]string, len(s.Leases))
	portPaths := make(map[string]string, len(s.Leases))
	for key, lease := range s.Leases {
		if key != lease.Name {
			return invalidf("gate-state.json lease key %q does not match lease.name %q", key, lease.Name)
		}
		if err := lease.Validate(); err != nil {
			return err
		}
		if prev, exists := portProto[lease.Port]; exists && prev != lease.Proto {
			return invalidf("gate-state.json port %d mixes incompatible protocols %q and %q", lease.Port, prev, lease.Proto)
		}
		portProto[lease.Port] = lease.Proto
		ppKey := fmt.Sprintf("%d:%s", lease.Port, lease.Path)
		if prevName, exists := portPaths[ppKey]; exists {
			return invalidf("gate-state.json leases %q and %q conflict on port %d path %q", prevName, lease.Name, lease.Port, lease.Path)
		}
		portPaths[ppKey] = lease.Name
	}
	return nil
}

func validateProcessCleanupScopes(scopes map[string]time.Time) error {
	for name, opened := range scopes {
		if err := ValidateGatePresetName(name); err != nil {
			return err
		}
		if opened.IsZero() {
			return invalidf("gate-state.json process cleanup scope requires an opening time")
		}
	}
	return nil
}

func validateCleanupNames(names []string) error {
	for i, name := range names {
		if err := ValidateGatePresetName(name); err != nil {
			return fmt.Errorf("gate-state.json pending_cleanup_leases: %w", err)
		}
		if i > 0 && names[i-1] >= name {
			return invalidf("gate-state.json pending_cleanup_leases must be sorted and unique")
		}
	}
	return nil
}

func ReadGateRuntimeState(stateRoot *Root) (GateRuntimeState, bool, error) {
	if stateRoot == nil {
		return GateRuntimeState{SchemaVersion: SchemaVersion, Leases: map[string]GateLease{}}, false, nil
	}
	data, err := readPrivateTailscaleFile(stateRoot, GateStateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return GateRuntimeState{SchemaVersion: SchemaVersion, Leases: map[string]GateLease{}}, false, nil
	}
	if err != nil {
		return GateRuntimeState{}, true, err
	}
	var st GateRuntimeState
	if err := decodeJSONObject(GateStateFile, data, &st); err != nil {
		return GateRuntimeState{}, true, err
	}
	if st.Leases == nil {
		st.Leases = map[string]GateLease{}
	}
	// Earlier records could carry persistent logout flags across an identity
	// switch. Those flags have always referred to the saved persistent node.
	if st.IdentityMode != "persistent" && (st.ExplicitLogoutPending || st.LogoutIdentityRemovalPending) {
		if st.DeferredProcessCleanup == nil {
			st.DeferredProcessCleanup = make(map[string]GateProcessCleanup)
		}
		st.DeferredProcessCleanup["persistent"] = GateProcessCleanup{
			Scopes: st.ProcessCleanupScopes, ExplicitLogoutPending: st.ExplicitLogoutPending,
			IdentityRemovalPending: st.LogoutIdentityRemovalPending,
		}
		st.ProcessCleanupScopes = nil
		st.ProcessCleanupFailed, st.ExplicitLogoutPending, st.LogoutIdentityRemovalPending = false, false, false
	}
	if err := st.Validate(); err != nil {
		return GateRuntimeState{}, true, err
	}
	return st, true, nil
}

func WriteGateRuntimeState(stateRoot *Root, st GateRuntimeState) error {
	if st.SchemaVersion == "" {
		st.SchemaVersion = SchemaVersion
	}
	if st.Leases == nil {
		st.Leases = map[string]GateLease{}
	}
	if err := st.Validate(); err != nil {
		return err
	}
	return stateRoot.WriteJSONAtomic(GateStateFile, st)
}

func RemoveGateRuntimeState(stateRoot *Root) error {
	if stateRoot == nil {
		return nil
	}
	err := stateRoot.RemoveFile(GateStateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
