package ring

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

type fakeClock struct {
	ClockSample
	err error
}

func (f *fakeClock) Sample() (ClockSample, error) { return f.ClockSample, f.err }
func (f *fakeClock) advance(d time.Duration)      { f.UTC = f.UTC.Add(d); f.Monotonic += d; f.Boot += d }
func fixedClock() *fakeClock {
	return &fakeClock{ClockSample: ClockSample{UTC: time.UnixMilli(1700000000000)}}
}

func TestClockTrust(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fakeClock)
	}{
		{"backward", func(f *fakeClock) { f.UTC = f.UTC.Add(-time.Nanosecond) }},
		{"wall_jump", func(f *fakeClock) { f.UTC = f.UTC.Add(2*time.Second + time.Nanosecond) }},
		{"boot_jump", func(f *fakeClock) { f.Boot += 3 * time.Second }},
		{"suspend", func(f *fakeClock) { f.Boot += 3 * time.Second; f.UTC = f.UTC.Add(3 * time.Second) }},
		{"read_failure", func(f *fakeClock) { f.err = errors.New("clock") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixedClock()
			revoked := 0
			tr := NewClockTracker(f, func(err error) {
				revoked++
				if err != ErrClockUntrusted {
					t.Fatal(err)
				}
			})
			if err := tr.Check(); err != nil {
				t.Fatal(err)
			}
			tc.change(f)
			if tr.Check() != ErrClockUntrusted || tr.Check() != ErrClockUntrusted || revoked != 1 {
				t.Fatal("clock failure did not latch")
			}
		})
	}
	f := fixedClock()
	tr := NewClockTracker(f, nil)
	if tr.Check() != nil {
		t.Fatal("initial check")
	}
	f.UTC = f.UTC.Add(ClockTolerance)
	if tr.Check() != nil {
		t.Fatal("2s skew must be tolerated")
	}
	f.UTC = f.UTC.Add(time.Nanosecond)
	if tr.Check() != ErrClockUntrusted {
		t.Fatal("cumulative divergence")
	}
	if err := NewClockTracker(nil, nil).Check(); err != nil {
		t.Fatal(err)
	}
}

func TestDeadlineBounds(t *testing.T) {
	f := fixedClock()
	tr := NewClockTracker(f, nil)
	ms := uint64(f.UTC.UnixMilli())
	for _, tc := range []struct {
		issued, ttl, end uint64
		want             time.Duration
	}{
		{ms - 4000, 5000, ms + 5000, time.Second},
		{ms, 5000, ms + 1000, time.Second},
		{ms + 2000, 1000, ms + 5000, time.Second},
		{ms + 2001, 1000, ms + 5000, 0},
		{ms - 5000, 5000, ms + 5000, 0},
		{ms, 0, ms + 5000, 0},
		{ms, math.MaxUint64, ms + 5000, 0},
		{ms, 1000, math.MaxUint64, 0},
		{ms, 1000, ms, 0},
	} {
		d, err := tr.Bind(wire.Deadline{IssuedAtUnixMS: tc.issued, TTLMS: tc.ttl, NotAfterUnixMS: tc.end})
		if tc.want == 0 {
			if err != ErrDeadlineExpired {
				t.Fatalf("accepted %+v", tc)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if left, err := d.Remaining(); err != nil || left != tc.want {
			t.Fatalf("%+v got %v, %v", tc, left, err)
		}
	}
	d, err := tr.Bind(wire.Deadline{IssuedAtUnixMS: ms, TTLMS: 3000, NotAfterUnixMS: ms + 5000})
	if err != nil {
		t.Fatal(err)
	}
	f.advance(3 * time.Second)
	f.UTC = f.UTC.Add(-time.Second)
	if _, err := d.Remaining(); err != ErrDeadlineExpired {
		t.Fatal("small correction extended grant")
	}
}

func TestLivenessAndRotation(t *testing.T) {
	if RenewalCadence != 5*time.Second || LivenessCutoff != 13*time.Second || HardExitWatchdog != 2*time.Second || MaxExitDelay != 15*time.Second {
		t.Fatal("watchdog budget")
	}
	f := fixedClock()
	tr := NewClockTracker(f, nil)
	d, slice, err := tr.ContinuousRoot()
	if err != nil || d.TTLMS != 43200000 {
		t.Fatal(d, err)
	}
	if left, err := slice.RotateIn(); err != nil || left != 11*time.Hour+45*time.Minute {
		t.Fatal(left, err)
	}
	first, health, err := tr.Heartbeat(4, 1)
	if err != nil || first.TTLMS != 13000 {
		t.Fatal(first, err)
	}
	f.advance(2 * RenewalCadence)
	second, _, err := tr.Heartbeat(4, 2)
	if err != nil || first.Challenge == second.Challenge {
		t.Fatal("reused challenge")
	}
	if left, err := health.Remaining(); err != nil || left != 3*time.Second {
		t.Fatal(left, err)
	}
	f.advance(3 * time.Second)
	if _, err := health.Remaining(); err != ErrDeadlineExpired {
		t.Fatal("stale receipt")
	}
	f.advance(ContinuousSlice - RotateEarly - LivenessCutoff)
	if left, err := slice.RotateIn(); err != nil || left != 0 {
		t.Fatal(left, err)
	}
	tr.Wake()
	if _, err := slice.Remaining(); err != ErrReconcileRequired {
		t.Fatal("wake did not fence generation")
	}
}

func TestLivenessReceipts(t *testing.T) {
	f := fixedClock()
	tr := NewClockTracker(f, nil)
	l, err := tr.StartLiveness()
	if err != nil {
		t.Fatal(err)
	}
	f.advance(RenewalCadence)
	req, err := l.Next(3)
	if err != nil {
		t.Fatal(err)
	}
	ack := wire.RenewResponse{AcceptedHeartbeatSeq: req.HeartbeatSeq, Challenge: req.Challenge, EffectiveNotAfterUnixMS: req.NotAfterUnixMS - 500}
	if l.Accept(4, ack) == nil {
		t.Fatal("generation mismatch")
	}
	bad := ack
	bad.Challenge = "other"
	if l.Accept(3, bad) == nil {
		t.Fatal("challenge mismatch")
	}
	f.advance(2 * time.Second)
	if err := l.Accept(3, ack); err != nil {
		t.Fatal(err)
	}
	if left, err := l.Remaining(); left != 10500*time.Millisecond || err != nil {
		t.Fatal(left, err)
	}
	if l.Accept(3, ack) == nil {
		t.Fatal("replayed receipt")
	}
	f.advance(10 * time.Second)
	req, err = l.Next(3)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if l.Accept(3, wire.RenewResponse{AcceptedHeartbeatSeq: req.HeartbeatSeq, Challenge: req.Challenge, EffectiveNotAfterUnixMS: req.NotAfterUnixMS}) == nil {
		t.Fatal("revived expired instance")
	}
	f.advance(HardExitWatchdog)
	exit := make(chan struct{})
	timer := l.ArmExitWatchdog(func() { close(exit) })
	defer timer.Stop()
	select {
	case <-exit:
	case <-time.After(time.Second):
		t.Fatal("spent watchdog budget restarted")
	}
}
