package cli

import (
	"context"
	"errors"
	"os"
	"syscall"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	ExitOK               = 0
	ExitRuntime          = 1
	ExitUsage            = 2
	ExitValidation       = 3
	ExitDaemonOffline    = 4
	ExitUnauthorized     = 5
	ExitRouteUnavailable = 6
	ExitRolledBack       = 7
	ExitUnrecovered      = 8
	ExitNotExecutable    = 126
	ExitNotFound         = 127
	ExitInterrupted      = 130
)

// SignalError records the OS signal that interrupted a command.
type SignalError struct {
	Signal os.Signal
}

func (e *SignalError) Error() string { return "command interrupted" }

func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	return describeError(err).ExitCode
}

func describeError(err error) store.ErrorInfo {
	var known *store.ErrorInfo
	if errors.As(err, &known) {
		return *known
	}
	var unavailable *route.UnavailableError
	if errors.As(err, &unavailable) {
		return store.ErrorInfo{
			Code: unavailable.Code, Message: unavailable.Error(), ExitCode: ExitRouteUnavailable,
			Details: map[string]any{"route": unavailable.Route, "reason": unavailable.Reason},
		}
	}
	info := store.ErrorInfo{Message: store.Redact(err.Error()), Details: map[string]any{}}
	var interrupted *SignalError
	var ringConfig *store.RingConfigError
	switch {
	case errors.As(err, &interrupted):
		info.Code, info.ExitCode = "interrupted", ExitInterrupted
		reason := "SIGINT"
		if interrupted.Signal == syscall.SIGTERM {
			reason = "SIGTERM"
		}
		info.Details["reason"] = reason
	case errors.Is(err, ErrPeerIdentityMismatch):
		info.Code, info.ExitCode = "peer_identity_mismatch", ExitUnauthorized
	case errors.Is(err, ErrUnauthorized):
		info.Code, info.ExitCode = "unauthorized", ExitUnauthorized
	case errors.Is(err, ErrDaemonLiveRefused):
		info.Code, info.ExitCode = "daemon_live_refused", ExitRuntime
	case errors.Is(err, ErrCorruptDiscovery):
		info.Code, info.ExitCode = "corrupt_discovery", ExitRuntime
	case errors.Is(err, ErrDaemonAbsentOrDead):
		info.Code, info.ExitCode = "daemon_offline", ExitDaemonOffline
	case errors.Is(err, meter.ErrTelemetrySnapshotUnavailable):
		info.Code, info.ExitCode = "telemetry_snapshot_unavailable", ExitRuntime
	case errors.Is(err, meter.ErrTelemetrySnapshotCorrupt):
		info.Code, info.ExitCode = "telemetry_snapshot_corrupt", ExitRuntime
	case errors.As(err, &ringConfig):
		info.Code, info.ExitCode = ringConfig.Code, ExitValidation
	case errors.Is(err, store.ErrValidation):
		info.Code, info.ExitCode = "validation_failed", ExitValidation
	case errors.Is(err, context.Canceled):
		info.Code, info.ExitCode = "request_canceled", ExitInterrupted
	default:
		info.Code, info.ExitCode = "internal_error", ExitRuntime
	}
	return info
}
