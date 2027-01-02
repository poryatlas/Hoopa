package ring

import (
	"errors"
	"math"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
)

const (
	ClockTolerance   = wire.ClockTolerance
	RenewalCadence   = 5 * time.Second
	LivenessCutoff   = 13 * time.Second
	HardExitWatchdog = 2 * time.Second
	MaxExitDelay     = LivenessCutoff + HardExitWatchdog
	ContinuousSlice  = 12 * time.Hour
	RotateEarly      = 15 * time.Minute
)

var (
	ErrClockUntrusted    = errors.New("clock_untrusted")
	ErrDeadlineExpired   = errors.New("request_expired")
	ErrReconcileRequired = errors.New("wake_reconciliation_required")
)

// ClockSample keeps the three time domains explicit. Monotonic and boot
// readings are process-local and must never appear on the wire.
type ClockSample struct {
	UTC             time.Time
	Monotonic, Boot time.Duration
}

type Clock interface{ Sample() (ClockSample, error) }

type SystemClock struct{}

var origin = time.Now()

func (SystemClock) Sample() (ClockSample, error) {
	// Retry a torn sample, including suspend between the two clock reads.
	// A descheduled reader must not manufacture a short sleep on its next read.
	for range 3 {
		before, err := platform.BoottimeNow()
		if err != nil {
			return ClockSample{}, err
		}
		now := time.Now()
		boot, err := platform.BoottimeNow()
		if err != nil || boot < before {
			return ClockSample{}, ErrClockUntrusted
		}
		if boot-before <= time.Millisecond {
			return ClockSample{now.UTC(), now.Sub(origin), boot}, nil
		}
	}
	return ClockSample{}, ErrClockUntrusted
}

func (SystemClock) WakeSequence() (uint64, error) { return platform.WakeSequence() }

// ClockTracker is terminal on distrust or wake. Construct a new tracker
// only after reconciliation and generation replacement. Revoke is invoked
// once, outside the mutex, after local checks have been fenced.
type ClockTracker struct {
	mu              sync.Mutex
	clock           Clock
	first, last     ClockSample
	watchWake       bool
	interrupted     ClockSample
	blocked         error
	revoke          func(error)
	hasSample       bool
	hasDelta        bool
	bootMinusMonoMS int64
	utcMinusBootMS  int64
	utcDeltaMS      int64
	faultKind       string
	recoveryState   string
	recoveryBlocker string
}

func NewClockTracker(clock Clock, revoke func(error)) *ClockTracker {
	if clock == nil {
		clock = SystemClock{}
	}
	return &ClockTracker{clock: clock, revoke: revoke}
}

func classifySamplePair(base, now ClockSample) wire.ClockElapsedClass {
	wall := now.UTC.Sub(base.UTC)
	mono, boot := now.Monotonic-base.Monotonic, now.Boot-base.Boot
	return wire.ClassifyClockElapsed(wall, mono, boot)
}

func trusted(base, now ClockSample) bool {
	wall := now.UTC.Sub(base.UTC)
	mono, boot := now.Monotonic-base.Monotonic, now.Boot-base.Boot
	return wire.TrustedClockElapsed(wall, mono, boot)
}

func (t *ClockTracker) recordSampleMetricsLocked(now ClockSample) {
	base := t.first
	if base.UTC.IsZero() {
		base = now
	}
	t.hasSample = true
	t.bootMinusMonoMS = ((now.Boot - base.Boot) - (now.Monotonic - base.Monotonic)).Milliseconds()
	t.utcMinusBootMS = (now.UTC.Sub(base.UTC) - (now.Boot - base.Boot)).Milliseconds()
	if !t.last.UTC.IsZero() {
		t.hasDelta = true
		t.utcDeltaMS = now.UTC.Sub(t.last.UTC).Milliseconds()
	}
}

func classifyClockFault(first, last, now ClockSample, sampleErr error, watchWake, wake bool) string {
	if sampleErr != nil || now.UTC.UnixMilli() <= 0 || (last.UTC.IsZero() && (now.Monotonic < 0 || now.Boot < 0)) {
		return "sample_error"
	}
	if !last.UTC.IsZero() {
		cLast := classifySamplePair(last, now)
		cFirst := classifySamplePair(first, now)
		for _, fault := range []wire.ClockElapsedClass{
			wire.ClockElapsedMonoBackward,
			wire.ClockElapsedBootBackward,
			wire.ClockElapsedUTCBackward,
			wire.ClockElapsedNegativeSleepGap,
		} {
			if cLast == fault || cFirst == fault {
				return string(fault)
			}
		}
		wallBootLast := (now.UTC.Sub(last.UTC) - (now.Boot - last.Boot)).Abs()
		wallBootFirst := (now.UTC.Sub(first.UTC) - (now.Boot - first.Boot)).Abs()
		if cLast == wire.ClockElapsedUTCSkew || cFirst == wire.ClockElapsedUTCSkew ||
			wallBootLast > ClockTolerance || wallBootFirst > ClockTolerance {
			return string(wire.ClockElapsedUTCSkew)
		}
		suspended := cLast.Suspended() || cFirst.Suspended()
		if watchWake && (wake || suspended) {
			if sleepGap(first, now) > time.Millisecond && consistentWake(last, now) && consistentWake(first, now) {
				if suspended {
					return string(wire.ClockElapsedSuspend)
				}
				return "wake_event"
			}
			if wake && sleepGap(first, now).Abs() <= time.Millisecond {
				return "wake_unverified"
			}
			return string(wire.ClockElapsedSuspend)
		}
		if suspended {
			return string(wire.ClockElapsedSuspend)
		}
		if wake {
			return "wake_unverified"
		}
	}
	if wake {
		return "wake_unverified"
	}
	return string(wire.ClockElapsedUTCSkew)
}

func (t *ClockTracker) check(wake bool) (ClockSample, error) {
	t.mu.Lock()
	if t.blocked != nil {
		if t.watchWake && t.blocked == ErrReconcileRequired {
			t.checkQuarantineLocked()
		}
		err := t.blocked
		t.mu.Unlock()
		return ClockSample{}, err
	}
	var now ClockSample
	var err error
	if wake && !t.watchWake {
		err = ErrReconcileRequired
		t.faultKind = "wake_event"
	} else {
		var sampleErr error
		now, sampleErr = t.clock.Sample()
		now.UTC = now.UTC.UTC()
		if sampleErr == nil && now.UTC.UnixMilli() > 0 && now.Monotonic >= 0 && now.Boot >= 0 {
			t.recordSampleMetricsLocked(now)
		}
		switch {
		case sampleErr != nil || now.UTC.UnixMilli() <= 0 || (t.last.UTC.IsZero() && (now.Monotonic < 0 || now.Boot < 0)):
			err = ErrClockUntrusted
			t.faultKind = "sample_error"
			t.recoveryBlocker = "clock_sample_failed"
		case !t.last.UTC.IsZero():
			cLast := classifySamplePair(t.last, now)
			cFirst := classifySamplePair(t.first, now)
			wallBootLast := (now.UTC.Sub(t.last.UTC) - (now.Boot - t.last.Boot)).Abs()
			wallBootFirst := (now.UTC.Sub(t.first.UTC) - (now.Boot - t.first.Boot)).Abs()
			hardFault := cLast == wire.ClockElapsedMonoBackward || cFirst == wire.ClockElapsedMonoBackward ||
				cLast == wire.ClockElapsedBootBackward || cFirst == wire.ClockElapsedBootBackward ||
				cLast == wire.ClockElapsedUTCBackward || cFirst == wire.ClockElapsedUTCBackward ||
				cLast == wire.ClockElapsedNegativeSleepGap || cFirst == wire.ClockElapsedNegativeSleepGap ||
				cLast == wire.ClockElapsedUTCSkew || cFirst == wire.ClockElapsedUTCSkew ||
				wallBootLast > ClockTolerance || wallBootFirst > ClockTolerance
			suspended := cLast.Suspended() || cFirst.Suspended()
			switch {
			case hardFault:
				err = ErrClockUntrusted
				t.faultKind = classifyClockFault(t.first, t.last, now, nil, t.watchWake, wake)
			case t.watchWake && (wake || suspended):
				if sleepGap(t.first, now) > time.Millisecond && consistentWake(t.last, now) && consistentWake(t.first, now) {
					t.interrupted = now
					if suspended {
						t.faultKind = string(wire.ClockElapsedSuspend)
					} else {
						t.faultKind = "wake_event"
					}
					err = ErrReconcileRequired
				} else {
					err = ErrClockUntrusted
					t.faultKind = classifyClockFault(t.first, t.last, now, nil, t.watchWake, wake)
				}
			case wake || !trusted(t.last, now) || !trusted(t.first, now):
				err = ErrClockUntrusted
				t.faultKind = classifyClockFault(t.first, t.last, now, nil, t.watchWake, wake)
			}
		case wake:
			err = ErrClockUntrusted
			t.faultKind = "wake_unverified"
		}
	}
	if err != nil {
		t.blocked = err
		t.mu.Unlock()
		if t.revoke != nil {
			t.revoke(err)
		}
		return ClockSample{}, err
	}
	if t.first.UTC.IsZero() {
		t.first = now
	}
	t.last = now
	t.mu.Unlock()
	return now, nil
}

func (t *ClockTracker) Wake()        { t.check(true) }
func (t *ClockTracker) Check() error { _, err := t.check(false); return err }

// Sample lets a Gate registry inherit the manager's original clock fence.
// A stale timer cannot follow a replacement child onto its fresh tracker.
func (t *ClockTracker) Sample() (ClockSample, error) { return t.check(false) }

// EffectiveDeadline captures UTC, monotonic and suspend-aware ends. Always
// retain the original bound; recomputing it after a correction could extend it.
type EffectiveDeadline struct {
	tracker    *ClockTracker
	utc        time.Time
	mono, boot time.Duration
}

func (t *ClockTracker) Bind(d wire.Deadline) (EffectiveDeadline, error) {
	now, err := t.check(false)
	if err != nil {
		return EffectiveDeadline{}, err
	}
	return t.bind(now, d)
}

func (t *ClockTracker) bind(now ClockSample, d wire.Deadline) (EffectiveDeadline, error) {
	ms := uint64(now.UTC.UnixMilli())
	if d.IssuedAtUnixMS == 0 || d.IssuedAtUnixMS > ms+uint64(ClockTolerance.Milliseconds()) ||
		d.TTLMS == 0 || d.TTLMS > math.MaxInt64/uint64(time.Millisecond) ||
		d.NotAfterUnixMS > math.MaxInt64 || d.NotAfterUnixMS <= d.IssuedAtUnixMS ||
		d.TTLMS > math.MaxInt64-max(ms, d.IssuedAtUnixMS) {
		return EffectiveDeadline{}, ErrDeadlineExpired
	}
	// Relative lifetime starts at issuance, never later than receipt even
	// for a sender within the permitted positive clock skew.
	end := min(d.NotAfterUnixMS, min(ms, d.IssuedAtUnixMS)+d.TTLMS)
	utc := time.UnixMilli(int64(end)).UTC()
	left := utc.Sub(now.UTC)
	if left <= 0 || left > math.MaxInt64-max(now.Monotonic, now.Boot) {
		return EffectiveDeadline{}, ErrDeadlineExpired
	}
	return EffectiveDeadline{t, utc, now.Monotonic + left, now.Boot + left}, nil
}

func (d EffectiveDeadline) remainingAt(now ClockSample) time.Duration {
	return min(d.utc.Sub(now.UTC), d.mono-now.Monotonic, d.boot-now.Boot)
}

// Remaining rechecks all three clocks on each admission and forwarding
// boundary. A zero value never authorizes admission.
func (d EffectiveDeadline) Remaining() (time.Duration, error) {
	if d.tracker == nil {
		return 0, ErrDeadlineExpired
	}
	now, err := d.tracker.check(false)
	if err != nil {
		return 0, err
	}
	left := d.remainingAt(now)
	if left <= 0 {
		return 0, ErrDeadlineExpired
	}
	return left, nil
}

// ContinuousRoot issues a bounded slice. Rotation requires a new generation
// and the complete policy transaction, never an in-place deadline extension.
func (t *ClockTracker) ContinuousRoot() (wire.Deadline, EffectiveDeadline, error) {
	return t.issue(ContinuousSlice)
}

func (t *ClockTracker) issue(duration time.Duration) (wire.Deadline, EffectiveDeadline, error) {
	now, err := t.check(false)
	if err != nil {
		return wire.Deadline{}, EffectiveDeadline{}, err
	}
	ms := uint64(now.UTC.UnixMilli())
	ttl := uint64(duration.Milliseconds())
	d := wire.Deadline{IssuedAtUnixMS: ms, TTLMS: ttl, NotAfterUnixMS: ms + ttl}
	bound, err := t.bind(now, d)
	return d, bound, err
}

func (d EffectiveDeadline) RotateIn() (time.Duration, error) {
	left, err := d.Remaining()
	return max(time.Duration(0), left-RotateEarly), err
}

// Heartbeat returns the challenge and its original cutoff. Callers may
// replace a still-live health lease only after the matching authenticated
// ACK. A delayed reply can shorten this cutoff but cannot move it later.
func (t *ClockTracker) Heartbeat(generation, seq uint64) (wire.RenewRequest, EffectiveDeadline, error) {
	if seq == 0 {
		return wire.RenewRequest{}, EffectiveDeadline{}, ErrDeadlineExpired
	}
	d, bound, err := t.issue(LivenessCutoff)
	if err != nil {
		return wire.RenewRequest{}, EffectiveDeadline{}, err
	}
	return wire.RenewRequest{AuthGeneration: generation, HeartbeatSeq: seq, Challenge: wire.NewChallenge(seq), TTLMS: d.TTLMS, NotAfterUnixMS: d.NotAfterUnixMS}, bound, nil
}

// Liveness is owned by the supervisor's serialized renewal loop. Its first
// deadline starts at hello. Issuing another challenge invalidates an earlier
// outstanding reply but never extends the current lifetime.
type Liveness struct {
	current, pending EffectiveDeadline
	request          wire.RenewRequest
	seq              uint64
}

func (t *ClockTracker) StartLiveness() (*Liveness, error) {
	_, d, err := t.issue(LivenessCutoff)
	if err != nil {
		return nil, err
	}
	return &Liveness{current: d}, nil
}

func (l *Liveness) Remaining() (time.Duration, error) { return l.current.Remaining() }

func (l *Liveness) Next(generation uint64) (wire.RenewRequest, error) {
	if _, err := l.Remaining(); err != nil {
		return wire.RenewRequest{}, err
	}
	req, d, err := l.current.tracker.Heartbeat(generation, l.seq+1)
	if err != nil {
		return wire.RenewRequest{}, err
	}
	l.request, l.pending, l.seq = req, d, req.HeartbeatSeq
	return req, nil
}

// Accept applies only the current outstanding authenticated result. The
// effective cutoff is anchored to issuance, never to the receipt time.
func (l *Liveness) Accept(generation uint64, ack wire.RenewResponse) error {
	req := l.request
	if req.HeartbeatSeq == 0 || generation != req.AuthGeneration || ack.AcceptedHeartbeatSeq != req.HeartbeatSeq ||
		ack.Challenge != req.Challenge || ack.EffectiveNotAfterUnixMS > req.NotAfterUnixMS {
		return ErrDeadlineExpired
	}
	now, err := l.current.tracker.check(false)
	if err != nil {
		return err
	}
	if ack.EffectiveNotAfterUnixMS <= req.NotAfterUnixMS-req.TTLMS {
		return ErrDeadlineExpired
	}
	shrink := time.Duration(req.NotAfterUnixMS-ack.EffectiveNotAfterUnixMS) * time.Millisecond
	d := l.pending
	d.utc = d.utc.Add(-shrink)
	d.mono -= shrink
	d.boot -= shrink
	if l.current.remainingAt(now) <= 0 || d.remainingAt(now) <= 0 {
		return ErrDeadlineExpired
	}
	l.current, l.pending, l.request = d, EffectiveDeadline{}, wire.RenewRequest{}
	return nil
}

// ArmExitWatchdog starts before synchronous cleanup. Stop the returned
// timer only on verified child exit. A late check consumes the watchdog
// budget rather than adding two seconds to an already missed cutoff.
func (l *Liveness) ArmExitWatchdog(forceExit func()) *time.Timer {
	delay := HardExitWatchdog
	d := l.current
	if now, err := d.tracker.check(false); err == nil {
		left := d.remainingAt(now)
		delay += min(left, 0)
	}
	return time.AfterFunc(max(delay, 0), forceExit)
}
