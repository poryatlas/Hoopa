package store

import (
	"net/http"
	"runtime"
	"time"
)

// DaemonDiscovery is the single state-scoped discovery and authentication file.
type DaemonDiscovery struct {
	SchemaVersion string    `json:"schema_version"`
	APIVersion    string    `json:"api_version"`
	StateDir      string    `json:"state_dir"`
	ConfigDir     string    `json:"config_dir"`
	Platform      string    `json:"platform,omitempty"`
	BootSession   string    `json:"boot_session,omitempty"`
	StartTime     uint64    `json:"start_time,omitempty"`
	BootID        string    `json:"boot_id,omitempty"`
	UID           int       `json:"uid"`
	PID           int       `json:"pid"`
	Starttime     uint64    `json:"starttime,omitempty"`
	ExeDev        uint64    `json:"exe_dev"`
	ExeIno        uint64    `json:"exe_ino"`
	Listen        string    `json:"listen"`
	Token         string    `json:"token"`
	StartedAt     time.Time `json:"started_at"`
}

const DaemonDiscoveryFile = "daemon.json"

func ReadDaemonDiscovery(root *Root) (DaemonDiscovery, error) {
	var discovery DaemonDiscovery
	discovery.UID = -1
	data, err := readPrivateFile(root, DaemonDiscoveryFile)
	if err != nil {
		return discovery, err
	}
	err = decodeJSONObject(DaemonDiscoveryFile, data, &discovery)
	return discovery, err
}

func (d DaemonDiscovery) Validate() error {
	native := ProcessPlatform(d.Platform)
	validStart := native == "linux" && d.Starttime != 0 && d.BootID != "" && d.StartTime == 0 && d.BootSession == ""
	if native == "darwin" {
		validStart = d.StartTime != 0 && d.BootSession != "" && d.Starttime == 0 && d.BootID == ""
	}
	if native != runtime.GOOS || !validStart || d.SchemaVersion != SchemaVersion || d.APIVersion != "v1" || d.UID < 0 ||
		d.PID <= 0 || d.ExeIno == 0 || !isLowerHex(d.Token, 64) {
		return invalidf("invalid daemon discovery identity")
	}
	_, err := ParseLoopbackAddrPort(d.Listen)
	return err
}

// StartToken returns the OS-native start timestamp (StartTime on Darwin,
// Starttime on Linux) for status and shutdown response summaries.
func (d DaemonDiscovery) StartToken() uint64 {
	if d.StartTime != 0 {
		return d.StartTime
	}
	return d.Starttime
}

func ControlError(code, message string, details map[string]any) *ErrorInfo {
	_, exit := ControlErrorStatus(code)
	return &ErrorInfo{Code: code, Message: Redact(message), ExitCode: exit, Details: details}
}

// ControlErrorStatus maps public error codes to HTTP and CLI status codes.
func ControlErrorStatus(code string) (httpStatus, exitCode int) {
	switch code {
	case "invalid_request":
		return http.StatusBadRequest, 2
	case "unauthorized", "peer_identity_mismatch":
		return http.StatusUnauthorized, 5
	case "not_found":
		return http.StatusNotFound, 3
	case "route_not_found":
		return http.StatusNotFound, 6
	case "route_unavailable":
		return http.StatusConflict, 6
	case "generation_conflict", "core_already_running":
		return http.StatusConflict, 1
	case "no_lkg_snapshot":
		return http.StatusConflict, 3
	case "recovery_required":
		return http.StatusConflict, 8
	case "validation_failed", "config_dir_mismatch":
		return http.StatusUnprocessableEntity, 3
	case "too_many_requests":
		return http.StatusTooManyRequests, 1
	case "apply_rolled_back":
		return http.StatusInternalServerError, 7
	case "apply_failed_unrecovered", "isolation_unverified":
		return http.StatusInternalServerError, 8
	case "notify_delivery_failed":
		return http.StatusBadGateway, 1
	case "daemon_stopping", "daemon_offline":
		return http.StatusServiceUnavailable, 4
	case "core_stopped":
		return http.StatusServiceUnavailable, 1
	case "request_canceled", "interrupted":
		return 499, 130
	case "request_timeout":
		return http.StatusGatewayTimeout, 1
	case "telemetry_snapshot_unavailable", "telemetry_snapshot_corrupt":
		return http.StatusInternalServerError, 1
	case "tailscale_disabled":
		return http.StatusConflict, 3
	case "tailscale_binary_missing", "gate_target_forbidden":
		return http.StatusUnprocessableEntity, 3
	case "tailscale_operator_required", "tailscale_userspace_permission_denied":
		return http.StatusForbidden, 5
	case "tailscale_auth_required", "gate_conflict":
		return http.StatusConflict, 6
	case "gate_not_found":
		return http.StatusNotFound, 3
	case "gate_cleanup_failed":
		return http.StatusInternalServerError, 1
	default:
		return http.StatusInternalServerError, 1
	}
}
