package platform

import (
	"context"

	"golang.org/x/sys/unix"
)

// CLOCK_MONOTONIC_RAW includes time spent asleep on Darwin.
const suspendClock = unix.CLOCK_MONOTONIC_RAW

// Supported fails closed on Darwin until native macOS IOKit verification.
func (PreSleepGuard) Supported() bool { return false }

// Start fails closed on Darwin until native macOS IOKit verification.
func (PreSleepGuard) Start(ctx context.Context, _ func(context.Context) error, _ func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrPreSleepUnproven
}
