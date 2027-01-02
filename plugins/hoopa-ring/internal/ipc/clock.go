package ipc

import (
	"math"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxGrant  = 12 * time.Hour
	maxSkew   = 2 * time.Second
	heartbeat = 5 * time.Second
	lifetime  = 2*heartbeat + 3*time.Second
)

// time.Time.Sub uses the process monotonic clock. Strip it explicitly to
// compare against UTC, and independently sample a clock that counts sleep.
type sample struct {
	time.Time
	boot time.Duration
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
		if after.Nano()-before.Nano() <= int64(time.Millisecond) {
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

// Suspended fences a change in boot versus monotonic elapsed time, even
// when a concurrent UTC correction conceals sleep. A gap in either direction
// invalidates the sample. Keep the wall parameter for existing callers.
func Suspended(_ time.Duration, mono, boot time.Duration) bool {
	return (boot - mono).Abs() >= 10*time.Millisecond
}

// TrustedElapsed is shared by IPC and the forwarding path. The independent
// UTC skew tolerance never relaxes the tighter suspend detection threshold.
func TrustedElapsed(wall, mono, boot time.Duration) bool {
	return wall >= 0 && mono >= 0 && boot >= 0 && !Suspended(wall, mono, boot) &&
		(wall-mono).Abs() <= maxSkew && (wall-boot).Abs() <= maxSkew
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
