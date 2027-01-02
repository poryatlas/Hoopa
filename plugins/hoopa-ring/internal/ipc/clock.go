package ipc

import (
	"math"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// WakeThreshold is the suspend-aware boot-minus-monotonic gap at or above
	// which the instance must immediately isolate for forced wake reconciliation.
	WakeThreshold = 250 * time.Millisecond
	// NegativeSleepGapThreshold is the magnitude of a negative boot-minus-monotonic
	// delta (boot - mono <= -10ms) treated as a time-source contradiction rather
	// than normal sleep.
	NegativeSleepGapThreshold = 10 * time.Millisecond
	// ClockTolerance is the maximum tolerated absolute UTC-minus-boot skew.
	ClockTolerance = 2 * time.Second

	maxGrant          = 12 * time.Hour
	maxSkew           = ClockTolerance
	clockSampleWindow = time.Millisecond
	heartbeat         = 5 * time.Second
	lifetime          = 2*heartbeat + 3*time.Second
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

// ClockReading captures a single synchronized sample of wall (UTC),
// process monotonic, and suspend-aware boot clocks.
type ClockReading struct {
	Time time.Time
	Boot time.Duration
}

// Cutoff binds an expiration across all three time domains (boot, monotonic, UTC).
type Cutoff struct {
	Boot time.Duration
	Mono time.Time
	UTC  uint64
}

func (c Cutoff) Active() bool {
	return !c.Mono.IsZero() || c.UTC != 0
}

func (c Cutoff) Expired(now ClockReading) bool {
	if !c.Active() {
		return false
	}
	if now.Time.IsZero() || now.Time.UnixMilli() <= 0 || now.Boot < 0 {
		return true
	}
	return now.Boot >= c.Boot || !now.Time.Before(c.Mono) || uint64(now.Time.UnixMilli()) >= c.UTC
}

// time.Time.Sub uses the process monotonic clock. Strip it explicitly to
// compare against UTC, and independently sample a clock that counts sleep.
type sample struct {
	time.Time
	boot time.Duration
}

func (s sample) reading() ClockReading {
	return ClockReading{Time: s.Time, Boot: s.boot}
}

// Bracket time.Now so preemption cannot masquerade as a short sleep.
var readClocks = func() sample {
	for range 3 {
		var before, after unix.Timespec
		if unix.ClockGettime(continuousClock, &before) != nil {
			return sample{}
		}
		now := time.Now()
		if unix.ClockGettime(continuousClock, &after) != nil || after.Nano() < before.Nano() {
			return sample{}
		}
		if after.Nano()-before.Nano() <= int64(clockSampleWindow) {
			return sample{now, time.Duration(after.Nano())}
		}
	}
	return sample{}
}

// ContinuousNow samples the same wall, monotonic and suspend-aware clocks
// that constrain IPC deadlines, including on the data forwarding path.
func ContinuousNow() (time.Time, time.Duration, error) {
	now := readClocks()
	if now.Time.IsZero() {
		return time.Time{}, 0, unix.EIO
	}
	return now.Time, now.boot, nil
}

// ContinuousReading samples wall, monotonic, and suspend-aware boot clocks
// as a ClockReading.
func ContinuousReading() (ClockReading, error) {
	now, boot, err := ContinuousNow()
	if err != nil {
		return ClockReading{}, err
	}
	return ClockReading{Time: now, Boot: boot}, nil
}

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

// Suspended reports whether boot-minus-monotonic elapsed time reached the
// forced suspend isolation threshold (250ms), even if a concurrent UTC
// correction conceals sleep. Backward monotonic or boot clocks are clock
// faults, not suspend. Keep the wall parameter for existing callers.
func Suspended(_ time.Duration, mono, boot time.Duration) bool {
	return mono >= 0 && boot >= 0 && boot-mono >= WakeThreshold
}

// TrustedElapsed is shared by IPC and the forwarding path. The independent
// UTC skew tolerance never relaxes the 250ms suspend detection threshold or
// the -10ms negative sleep-gap contradiction guard.
func TrustedElapsed(wall, mono, boot time.Duration) bool {
	return ClassifyClockElapsed(wall, mono, boot) == ClockElapsedTrusted
}

// TrustedSince checks whether r is a valid, trusted successor of base across
// all three time domains.
func (r ClockReading) TrustedSince(base ClockReading) bool {
	if r.Time.IsZero() || r.Time.UnixMilli() <= 0 || r.Boot < 0 {
		return false
	}
	if base.Time.IsZero() {
		return true
	}
	if r.Time.UnixNano() < base.Time.UnixNano() || r.Boot < base.Boot || r.Time.Before(base.Time) {
		return false
	}
	wall := r.Time.Round(0).Sub(base.Time.Round(0))
	mono := r.Time.Sub(base.Time)
	boot := r.Boot - base.Boot
	return TrustedElapsed(wall, mono, boot)
}

// concurrentOverlap reports whether r and ref are cross-ordered solely within
// the bounded readClocks bracketing window (clockSampleWindow). Two healthy
// goroutines sampling clocks concurrently can interleave time.Now() and the
// continuous boot read so one has slightly earlier wall/mono and slightly
// later boot within clockSampleWindow; genuine clock faults fail this check.
func (r ClockReading) concurrentOverlap(ref ClockReading) bool {
	if r.Time.IsZero() || r.Time.UnixMilli() <= 0 || r.Boot < 0 ||
		ref.Time.IsZero() || ref.Time.UnixMilli() <= 0 || ref.Boot < 0 {
		return false
	}
	wall := r.Time.Round(0).Sub(ref.Time.Round(0))
	mono := r.Time.Sub(ref.Time)
	boot := r.Boot - ref.Boot
	if mono <= 0 && wall <= 0 && boot >= 0 &&
		-mono <= clockSampleWindow && -wall <= clockSampleWindow && boot <= clockSampleWindow &&
		boot-mono <= clockSampleWindow {
		return true
	}
	if mono >= 0 && wall >= 0 && boot <= 0 &&
		mono <= clockSampleWindow && wall <= clockSampleWindow && -boot <= clockSampleWindow &&
		mono-boot <= clockSampleWindow {
		return true
	}
	return false
}

type clock struct{ last, origin sample }

func (c *clock) trust(v sample) bool {
	if v.Time.IsZero() || v.UnixMilli() <= 0 || v.boot < 0 {
		return false
	}
	if c.origin.Time.IsZero() {
		c.origin = v
		c.last = v
		return true
	}
	if v.Time.UnixNano() < c.last.Time.UnixNano() || v.boot < c.last.boot || v.Time.Before(c.last.Time) {
		return false
	}
	for _, base := range []sample{c.last, c.origin} {
		wall := v.Time.Round(0).Sub(base.Time.Round(0))
		mono := v.Time.Sub(base.Time)
		boot := v.boot - base.boot
		if !TrustedElapsed(wall, mono, boot) {
			return false
		}
	}
	c.last = v
	return true
}

type cutoff struct {
	boot time.Duration
	mono time.Time
	utc  uint64
}

func (d cutoff) public() Cutoff {
	return Cutoff{Boot: d.boot, Mono: d.mono, UTC: d.utc}
}
func after(now sample, d time.Duration) cutoff {
	return cutoff{now.boot + d, now.Add(d), uint64(now.Add(d).UnixMilli())}
}
func (d cutoff) expired(now sample) bool {
	return now.boot >= d.boot || !now.Before(d.mono) || uint64(now.UnixMilli()) >= d.utc
}
func (d cutoff) remaining(now sample) uint64 {
	if d.expired(now) {
		return 0
	}
	return min(uint64((d.boot - now.boot).Milliseconds()), uint64(d.mono.Sub(now.Time).Milliseconds()), d.utc-uint64(now.UnixMilli()))
}
func (d cutoff) earlier(other cutoff) cutoff {
	if other.mono.Before(d.mono) {
		d.mono = other.mono
	}
	d.boot = min(d.boot, other.boot)
	d.utc = min(d.utc, other.utc)
	return d
}
func (d Deadline) bound(now sample, limit time.Duration) (cutoff, bool) {
	ms := uint64(now.UnixMilli())
	if d.Issued == 0 || d.Issued > ms+2000 || d.TTL == 0 || d.TTL > uint64(limit.Milliseconds()) || d.End > math.MaxInt64 || d.End <= d.Issued || d.End <= ms {
		return cutoff{}, false
	}
	end := min(d.End, d.Issued+d.TTL, ms+d.TTL)
	if end <= ms {
		return cutoff{}, false
	}
	// Do not give back the fractional millisecond elapsed since issuance.
	left := time.UnixMilli(int64(end)).Sub(now.Time)
	if left <= 0 || now.boot > math.MaxInt64-left {
		return cutoff{}, false
	}
	return cutoff{now.boot + left, now.Add(left), end}, true
}
