//go:build linux || darwin

package platform

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// BoottimeNow returns elapsed time including suspend; a clock failure
// cannot silently fall back to a clock that stops during sleep.
func BoottimeNow() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(suspendClock, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}

var ErrPreSleepUnproven = errors.New("pre-sleep completion is unproven")

type SleepMonitor interface {
	Supported() bool
	Start(ctx context.Context, onPreSleep func(context.Context) error, onWake func()) error
}

// PreSleepGuard enforces native pre-sleep revocation before suspend where
// proven (Linux systemd-logind D-Bus delay inhibitor) and fails closed where
// unproven (macOS or Linux without an accessible logind inhibitor).
// SocketPath overrides the default system D-Bus socket path for isolated tests.
type PreSleepGuard struct {
	SocketPath string
}
