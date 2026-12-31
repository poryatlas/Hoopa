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

func readClocks() sample {
	var ts unix.Timespec
	if unix.ClockGettime(continuousClock, &ts) != nil {
		return sample{}
	}
	return sample{time.Now(), time.Duration(ts.Nano())}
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
		if (mono-wall).Abs() > maxSkew || (boot-wall).Abs() > maxSkew || (boot-mono).Abs() > maxSkew {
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
