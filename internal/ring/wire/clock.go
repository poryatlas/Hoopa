package wire

import "time"

const (
	// WakeThreshold is the suspend-aware boot-minus-monotonic gap at or above
	// which the session must immediately isolate for forced wake reconciliation.
	WakeThreshold = 250 * time.Millisecond
	// NegativeSleepGapThreshold is the magnitude of a negative boot-minus-monotonic
	// delta (boot - mono <= -10ms) treated as a time-source contradiction rather
	// than normal sleep.
	NegativeSleepGapThreshold = 10 * time.Millisecond
	// ClockTolerance is the maximum tolerated absolute UTC-minus-boot skew.
	ClockTolerance = 2 * time.Second
)

// ClockElapsedClass identifies the exact 3-branch outcome for an elapsed
// (wall, mono, boot) triple: trusted, suspend isolation, or clock fault.
type ClockElapsedClass string

const (
	ClockElapsedTrusted          ClockElapsedClass = "trusted"
	ClockElapsedSuspend          ClockElapsedClass = "sleep_gap"
	ClockElapsedMonoBackward     ClockElapsedClass = "mono_backward"
	ClockElapsedBootBackward     ClockElapsedClass = "boot_backward"
	ClockElapsedUTCBackward      ClockElapsedClass = "utc_backward"
	ClockElapsedNegativeSleepGap ClockElapsedClass = "negative_sleep_gap"
	ClockElapsedUTCSkew          ClockElapsedClass = "utc_skew"
)

func (c ClockElapsedClass) Trusted() bool   { return c == ClockElapsedTrusted }
func (c ClockElapsedClass) Suspended() bool { return c == ClockElapsedSuspend }

// ClassifyClockElapsed applies the 008-C 250ms 3-branch clock policy:
//   - sleep_gap = boot - mono
//   - utc_skew  = wall - boot
//
// Untrusted if any of:
//  1. mono < 0 || boot < 0
//  2. wall < 0
//  3. sleep_gap <= -NegativeSleepGapThreshold (-10ms contradiction)
//  4. sleep_gap >= WakeThreshold (250ms forced suspend isolation)
//  5. abs(utc_skew) > ClockTolerance (2s wall-clock skew tolerance)
func ClassifyClockElapsed(wall, mono, boot time.Duration) ClockElapsedClass {
	if mono < 0 {
		return ClockElapsedMonoBackward
	}
	if boot < 0 {
		return ClockElapsedBootBackward
	}
	if wall < 0 {
		return ClockElapsedUTCBackward
	}
	sleepGap := boot - mono
	if sleepGap <= -NegativeSleepGapThreshold {
		return ClockElapsedNegativeSleepGap
	}
	if sleepGap >= WakeThreshold {
		return ClockElapsedSuspend
	}
	utcSkew := wall - boot
	if utcSkew.Abs() > ClockTolerance {
		return ClockElapsedUTCSkew
	}
	return ClockElapsedTrusted
}

// TrustedClockElapsed reports whether an elapsed (wall, mono, boot) sample
// satisfies the 008-C 250ms 3-branch clock policy.
func TrustedClockElapsed(wall, mono, boot time.Duration) bool {
	return ClassifyClockElapsed(wall, mono, boot) == ClockElapsedTrusted
}
