package platform

import (
	"context"

	"golang.org/x/sys/unix"
)

// CLOCK_MONOTONIC_RAW includes time spent asleep on Darwin.
const suspendClock = unix.CLOCK_MONOTONIC_RAW

// WakeSequence observes the last wake recorded by IOPMrootDomain in Mach
// absolute time. Use it only as an opaque, increasing marker. It is independent
// of wall-clock corrections and supplies no pre-sleep guarantee for Relay.
func WakeSequence() (uint64, error) {
	return unix.SysctlUint64("kern.wake_abs_time")
}

// Supported fails closed on Darwin until native macOS IOKit verification.
func (PreSleepGuard) Supported() bool { return false }

// Start fails closed on Darwin until native macOS IOKit verification.
func (PreSleepGuard) Start(ctx context.Context, _ func(context.Context) error, _ func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrPreSleepUnproven
}
