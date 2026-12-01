package cli

import (
	"context"
	"errors"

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
	info := store.ErrorInfo{Message: err.Error(), Details: map[string]any{}}
	switch {
	case errors.Is(err, store.ErrValidation):
		info.Code, info.ExitCode = "validation_failed", ExitValidation
	case errors.Is(err, context.Canceled):
		info.Code, info.ExitCode = "request_canceled", ExitInterrupted
	default:
		info.Code, info.ExitCode = "internal_error", ExitRuntime
	}
	return info
}
