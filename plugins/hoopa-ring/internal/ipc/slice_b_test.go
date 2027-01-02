package ipc

import (
	"context"
	"testing"
	"time"
)

// SliceBHarness exposes controlled, monitor-free Server setup for external
// integration tests in package ipc_test without adding production API surface.
type SliceBHarness struct {
	s *Server
}

func NewSliceBHarness(t *testing.T, node Backend, resources Resources, start time.Time) *SliceBHarness {
	t.Helper()
	return NewSliceBHarnessAt(t, node, resources, ClockReading{Time: start, Boot: 10 * time.Second})
}

func NewSliceBHarnessAt(t *testing.T, node Backend, resources Resources, start ClockReading) *SliceBHarness {
	t.Helper()
	b := &bootstrap{Protocol: Protocol, PID: 300}
	for i := range b.Key {
		b.Key[i] = byte(i + 1)
	}
	copy(b.Instance[:], b.Key[:])
	s := newServer(t.Context(), "v0.6", b, node, Hooks{Resources: resources})
	s.spawn = start.Time
	now := sample{Time: start.Time, boot: start.Boot}
	s.sample = func() sample { return now }
	s.confirmed = true
	s.started = true
	s.live = after(now, lifetime)
	s.clock.trust(now)
	s.publishAdmissionLocked(now)
	t.Cleanup(func() {
		s.mu.Lock()
		if s.liveTimer != nil {
			s.liveTimer.Stop()
		}
		s.mu.Unlock()
		s.stop()
	})
	return &SliceBHarness{s: s}
}

func (h *SliceBHarness) Server() *Server          { return h.s }
func (h *SliceBHarness) Context() context.Context { return h.s.ctx }
func (h *SliceBHarness) Instance() string         { return h.s.instance }

func (h *SliceBHarness) SetClock(fn func() (ClockReading, error)) {
	h.s.SetClock(fn)
}

func (h *SliceBHarness) Check() string {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	_, code := h.s.check()
	return code
}

func (h *SliceBHarness) Revoke(gen uint64, hash string, keep Capabilities, leases []string) string {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	if leases == nil {
		leases = []string{}
	}
	_, code := h.s.revoke(attempt{gen: gen, hash: hash}, Revoke{
		Generation: gen,
		Hash:       hash,
		Keep:       keep,
		Peers:      []string{},
		Leases:     leases,
	})
	return code
}

func (h *SliceBHarness) Prepare(ctx context.Context, gen uint64, hash string, p Policy) string {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	now := h.s.readSample()
	_, code := h.s.prepare(ctx, attempt{gen: gen, hash: hash, first: uint64(now.UnixMilli())}, Prepare{
		Generation: gen,
		Hash:       hash,
		Policy:     p,
	}, now)
	return code
}

func (h *SliceBHarness) Commit(ctx context.Context, gen uint64, hash string, permitTTLMS uint64) string {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	now := h.s.readSample()
	ms := uint64(now.UnixMilli())
	_, code := h.s.commit(ctx, attempt{gen: gen, hash: hash, first: ms}, Commit{
		Generation: gen,
		Hash:       hash,
		Permit: Permit{
			ID:         NewID(),
			Instance:   h.s.instance,
			Generation: gen,
			Hash:       hash,
			TTL:        permitTTLMS,
			End:        ms + permitTTLMS,
		},
	}, now)
	return code
}

// SetAcceleratedClock sets the shared synthetic clock read by ipc.ContinuousNow
// and ipc.ContinuousReading in tests. Always reset to nil in t.Cleanup.
func SetAcceleratedClock(t *testing.T, r *ClockReading) {
	t.Helper()
	if r == nil {
		acceleratedClock.Store(nil)
		return
	}
	s := sample{Time: r.Time, boot: r.Boot}
	acceleratedClock.Store(&s)
}

// Regression test for B-P1-5: Server.renew must take a fresh 3-clock sample
// under s.mu before stopping the old timer or arming a new deadline, and must
// irreversibly fence if the old heartbeat already expired on boot, mono, or UTC
// (or if the clock became untrusted) between check() and renew().
func TestRenewRejectsAlreadyExpiredHeartbeatOnFreshClock(t *testing.T) {
	cases := []struct {
		name     string
		setupCut func(start sample) cutoff
		advance  func(start sample) sample
		wantCode string
	}{
		{
			name:     "boot_expired_during_sub_250ms_pause",
			setupCut: func(start sample) cutoff { return after(start, 150*time.Millisecond) },
			advance: func(start sample) sample {
				// 190ms masked pause (<250ms so clock stays trusted), crossing the 150ms boot cutoff
				// while mono and UTC only moved 10ms and Go's monotonic timer has NOT fired!
				return sample{Time: start.Add(10 * time.Millisecond), boot: start.boot + 200*time.Millisecond}
			},
			wantCode: "request_expired",
		},
		{
			name: "mono_only_expired_before_renew",
			setupCut: func(start sample) cutoff {
				c := after(start, 500*time.Millisecond)
				c.mono = start.Add(150 * time.Millisecond)
				return c
			},
			advance: func(start sample) sample {
				return sample{Time: start.Add(160 * time.Millisecond), boot: start.boot + 160*time.Millisecond}
			},
			wantCode: "request_expired",
		},
		{
			name: "utc_only_expired_before_renew",
			setupCut: func(start sample) cutoff {
				c := after(start, 500*time.Millisecond)
				c.utc = uint64(start.Add(150 * time.Millisecond).UnixMilli())
				return c
			},
			advance: func(start sample) sample {
				return sample{Time: start.Add(160 * time.Millisecond), boot: start.boot + 160*time.Millisecond}
			},
			wantCode: "request_expired",
		},
		{
			name:     "untrusted_250ms_suspend_before_renew",
			setupCut: func(start sample) cutoff { return after(start, lifetime) },
			advance: func(start sample) sample {
				return sample{Time: start.Add(10 * time.Millisecond), boot: start.boot + 10*time.Millisecond + WakeThreshold}
			},
			wantCode: "clock_untrusted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := fixture(t)
			start := sample{Time: time.Now(), boot: 10 * time.Second}
			current := start
			s.sample = func() sample { return current }
			s.confirmed = true
			s.started = true
			s.clock.trust(start)
			// Arm an active heartbeat with a real Go monotonic timer (so timer.Stop()
			// would return true if renew forgot to check fresh 3-clock expiry!).
			if !s.arm(tc.setupCut(start), start) {
				t.Fatal("initial arm failed")
			}
			t.Cleanup(func() {
				s.mu.Lock()
				if s.liveTimer != nil {
					s.liveTimer.Stop()
				}
				s.mu.Unlock()
			})

			// Simulate request-entry s.check() succeeding right before the pause.
			staleNow, code := s.check()
			if code != "" {
				t.Fatalf("initial check failed: %q", code)
			}
			oldLive := s.live
			oldTimer := s.liveTimer

			// Now advance the real clock across the 50ms heartbeat cutoff BEFORE renew runs.
			current = tc.advance(start)

			ms := uint64(staleNow.UnixMilli())
			v := Renew{
				Generation: s.gen,
				Seq:        1,
				Challenge:  heartbeatChallenge(1),
				TTL:        13000,
				End:        ms + 13000,
			}
			_, code = s.renew(attempt{gen: s.gen, first: ms}, v, staleNow)
			if code != tc.wantCode {
				t.Fatalf("renew got code=%q, want %q", code, tc.wantCode)
			}
			if s.live != oldLive || s.liveTimer != oldTimer {
				t.Fatal("renew replaced already-expired heartbeat or timer")
			}
			if s.ctx.Err() == nil || !s.AdmissionSnapshot().Fenced {
				t.Fatal("expired renew did not irreversibly fence server")
			}
			if s.heartbeatSeq != 0 {
				t.Fatalf("heartbeatSeq advanced on failed renew: %d", s.heartbeatSeq)
			}
		})
	}
}

// Regression test for B-P2-8: valid delayed clock samples (e.g. a forwarding
// goroutine descheduled for 75ms on healthy live clocks) must NOT spuriously
// fence the instance; CheckAdmissionAt/CheckAdmissionForLease must retry ONCE
// with a fresh sample and only fence if the fresh sample itself is backward,
// untrusted, or expired.
func TestDelayedValidClockSampleDoesNotSpuriouslyFence(t *testing.T) {
	setup := func(t *testing.T, leaseDur time.Duration) (*Server, sample, *sample) {
		t.Helper()
		s, _ := fixture(t)
		t0 := sample{Time: time.Now(), boot: 10 * time.Second}
		cur := t0
		s.sample = func() sample { return cur }
		s.confirmed = true
		s.started = true
		s.phase = "COMMITTED"
		s.effective = Capabilities{Inbound: true}
		s.live = after(t0, lifetime)
		s.active = &grant{
			outer:  after(t0, time.Hour),
			limits: [4]cutoff{after(t0, time.Hour), after(t0, time.Hour), after(t0, time.Hour), after(t0, time.Hour)},
		}
		s.leases["lease-1"] = leaseDeadline{end: after(t0, leaseDur)}
		if _, code := s.check(); code != "" {
			t.Fatalf("t0 check failed: %q", code)
		}
		// Advance server state.Last by 75ms (e.g. 3 monitor ticks) while clocks remain healthy.
		cur = sample{Time: t0.Add(75 * time.Millisecond), boot: t0.boot + 75*time.Millisecond}
		if _, code := s.check(); code != "" {
			t.Fatalf("t0+75ms check failed: %q", code)
		}
		return s, t0, &cur
	}

	t.Run("descheduled_75ms_healthy_clock_allowed", func(t *testing.T) {
		s, t0, cur := setup(t, time.Hour)
		// Current live clock is at t0+80ms; goroutine passes its 75ms-old sample t0.
		*cur = sample{Time: t0.Add(80 * time.Millisecond), boot: t0.boot + 80*time.Millisecond}
		if err := s.CheckAdmissionAt(t0.reading()); err != nil {
			t.Fatalf("valid delayed sample spuriously failed CheckAdmissionAt: %v", err)
		}
		if err := s.CheckAdmissionForLease("lease-1", t0.reading()); err != nil {
			t.Fatalf("valid delayed sample spuriously failed CheckAdmissionForLease: %v", err)
		}
		if s.ctx.Err() != nil || s.AdmissionSnapshot().Fenced {
			t.Fatal("valid delayed sample spuriously fenced server")
		}
	})

	t.Run("descheduled_75ms_lease_expired_at_fresh_sample_rejected", func(t *testing.T) {
		s, t0, cur := setup(t, 85*time.Millisecond)
		// Advance live clock to t0+90ms (past 85ms lease cutoff), while goroutine
		// passes its delayed sample t0 (before lease expiry). Fresh sample must
		// catch the lease expiry without fencing the healthy server!
		*cur = sample{Time: t0.Add(90 * time.Millisecond), boot: t0.boot + 90*time.Millisecond}
		if err := s.CheckAdmissionForLease("lease-1", t0.reading()); err != ErrLeaseExpired {
			t.Fatalf("got %v, want ErrLeaseExpired", err)
		}
		if s.ctx.Err() != nil || s.AdmissionSnapshot().Fenced {
			t.Fatal("per-lease expiry should not fence the whole server")
		}
	})

	t.Run("real_backward_clock_on_fresh_sample_fences", func(t *testing.T) {
		s, t0, cur := setup(t, time.Hour)
		// System clock actually jumped backward to t0 (< state.Last at t0+75ms).
		*cur = t0
		if err := s.CheckAdmissionAt(t0.reading()); err != ErrClockUntrusted {
			t.Fatalf("real backward jump got %v, want ErrClockUntrusted", err)
		}
		if s.ctx.Err() == nil || !s.AdmissionSnapshot().Fenced {
			t.Fatal("real backward jump did not fence server")
		}
	})

	t.Run("real_250ms_suspend_on_fresh_sample_fences", func(t *testing.T) {
		s, t0, cur := setup(t, time.Hour)
		// Fresh sample exhibits a 250ms masked suspend relative to state.Last.
		*cur = sample{Time: t0.Add(80 * time.Millisecond), boot: t0.boot + 80*time.Millisecond + WakeThreshold}
		if err := s.CheckAdmissionAt(t0.reading()); err != ErrClockUntrusted {
			t.Fatalf("250ms suspend on fresh retry got %v, want ErrClockUntrusted", err)
		}
		if s.ctx.Err() == nil || !s.AdmissionSnapshot().Fenced {
			t.Fatal("250ms suspend on fresh retry did not fence server")
		}
	})
}

// Regression test for B-04 (P2): concurrent interleaved healthy clock samples
// within the 1ms readClocks bracketing window must trigger ONE fresh resample
// and NOT spuriously fence the server, while genuine clock faults (outside the
// overlap window, pure UTC backward, suspend, negative sleep gap, or faulty
// production resample) MUST still fail closed and fence immediately.
func TestRegressionR2_B04_InterleavedConcurrentClockSamplesDoNotFence(t *testing.T) {
	setup := func(t *testing.T, refTimeOffset, refBootOffset time.Duration) (*Server, sample, *sample, *int) {
		t.Helper()
		s, _ := fixture(t)
		t0 := sample{Time: time.Now(), boot: 10 * time.Second}
		cur := t0
		resamples := 0
		s.sample = func() sample {
			resamples++
			return cur
		}
		s.confirmed = true
		s.started = true
		s.phase = "COMMITTED"
		s.effective = Capabilities{Inbound: true}
		s.live = after(t0, lifetime)
		s.active = &grant{
			outer:  after(t0, time.Hour),
			limits: [4]cutoff{after(t0, time.Hour), after(t0, time.Hour), after(t0, time.Hour), after(t0, time.Hour)},
		}
		s.leases["lease-1"] = leaseDeadline{end: after(t0, time.Hour)}
		if _, code := s.check(); code != "" {
			t.Fatalf("t0 check failed: %q", code)
		}
		// Advance server reference state.Last to the requested offset.
		cur = sample{Time: t0.Add(refTimeOffset), boot: t0.boot + refBootOffset}
		if _, code := s.check(); code != "" {
			t.Fatalf("ref check failed: %q", code)
		}
		resamples = 0
		return s, t0, &cur, &resamples
	}

	t.Run("healthy_interleaved_gate_earlier_time_later_boot_no_fence", func(t *testing.T) {
		// IPC published ref at (10.1ms, 10.1ms). Gate sampled time.Now() at 10.0ms
		// and boot at 10.2ms (0.2ms bracketing window <= 1ms).
		s, t0, cur, resamples := setup(t, 10100*time.Microsecond, 10100*time.Microsecond)
		fresh := sample{Time: t0.Add(10300 * time.Microsecond), boot: t0.boot + 10300*time.Microsecond}
		*cur = fresh

		interleaved := ClockReading{
			Time: t0.Add(10000 * time.Microsecond),
			Boot: t0.boot + 10200*time.Microsecond,
		}
		eff, err := s.CheckAdmissionSample(interleaved)
		if err != nil {
			t.Fatalf("healthy interleaved sample spuriously failed: %v", err)
		}
		if eff != fresh.reading() {
			t.Fatalf("effective sample = %+v, want fresh %+v", eff, fresh.reading())
		}
		if *resamples != 1 {
			t.Fatalf("expected exactly 1 resample, got %d", *resamples)
		}
		if s.ctx.Err() != nil || s.AdmissionSnapshot().Fenced {
			t.Fatal("healthy interleaved sample spuriously fenced server")
		}
	})

	t.Run("healthy_interleaved_gate_later_time_earlier_boot_no_fence", func(t *testing.T) {
		// Mirror overlap: IPC ref sampled time at 10.0ms and boot at 10.2ms;
		// Gate sampled both at 10.1ms.
		s, t0, cur, resamples := setup(t, 10000*time.Microsecond, 10200*time.Microsecond)
		fresh := sample{Time: t0.Add(10300 * time.Microsecond), boot: t0.boot + 10300*time.Microsecond}
		*cur = fresh

		interleaved := ClockReading{
			Time: t0.Add(10100 * time.Microsecond),
			Boot: t0.boot + 10100*time.Microsecond,
		}
		eff, err := s.CheckAdmissionSample(interleaved)
		if err != nil {
			t.Fatalf("mirrored healthy interleaved sample spuriously failed: %v", err)
		}
		if eff != fresh.reading() {
			t.Fatalf("effective sample = %+v, want fresh %+v", eff, fresh.reading())
		}
		if *resamples != 1 {
			t.Fatalf("expected exactly 1 resample, got %d", *resamples)
		}
		if s.ctx.Err() != nil || s.AdmissionSnapshot().Fenced {
			t.Fatal("mirrored healthy interleaved sample spuriously fenced server")
		}
	})

	faultCases := []struct {
		name          string
		makeInput     func(t0 sample) ClockReading
		makeFresh     func(t0 sample) sample
		wantResamples int
	}{
		{
			name: "genuine_backward_mono_beyond_window",
			makeInput: func(t0 sample) ClockReading {
				return ClockReading{Time: t0.Add(8 * time.Millisecond), Boot: t0.boot + 10200*time.Microsecond}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(11 * time.Millisecond), boot: t0.boot + 11*time.Millisecond}
			},
			wantResamples: 0,
		},
		{
			name: "genuine_backward_boot_beyond_window",
			makeInput: func(t0 sample) ClockReading {
				return ClockReading{Time: t0.Add(10200 * time.Microsecond), Boot: t0.boot + 8*time.Millisecond}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(11 * time.Millisecond), boot: t0.boot + 11*time.Millisecond}
			},
			wantResamples: 0,
		},
		{
			name: "genuine_cross_order_gap_exceeds_1ms_window",
			makeInput: func(t0 sample) ClockReading {
				// mono=-0.7ms, boot=+0.6ms -> boot-mono = 1.3ms > 1ms bracketing window
				return ClockReading{Time: t0.Add(9400 * time.Microsecond), Boot: t0.boot + 10700*time.Microsecond}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(11 * time.Millisecond), boot: t0.boot + 11*time.Millisecond}
			},
			wantResamples: 0,
		},
		{
			name: "genuine_250ms_suspend",
			makeInput: func(t0 sample) ClockReading {
				return ClockReading{Time: t0.Add(10200 * time.Microsecond), Boot: t0.boot + 10200*time.Microsecond + WakeThreshold}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(11 * time.Millisecond), boot: t0.boot + 11*time.Millisecond}
			},
			wantResamples: 0,
		},
		{
			name: "genuine_negative_sleep_gap",
			makeInput: func(t0 sample) ClockReading {
				return ClockReading{Time: t0.Add(25 * time.Millisecond), Boot: t0.boot + 11*time.Millisecond}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(11 * time.Millisecond), boot: t0.boot + 11*time.Millisecond}
			},
			wantResamples: 0,
		},
		{
			name: "interleaved_then_faulty_backward_production_resample",
			makeInput: func(t0 sample) ClockReading {
				return ClockReading{Time: t0.Add(10000 * time.Microsecond), Boot: t0.boot + 10200*time.Microsecond}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(5 * time.Millisecond), boot: t0.boot + 5*time.Millisecond}
			},
			wantResamples: 1,
		},
		{
			name: "interleaved_then_faulty_suspend_production_resample",
			makeInput: func(t0 sample) ClockReading {
				return ClockReading{Time: t0.Add(10000 * time.Microsecond), Boot: t0.boot + 10200*time.Microsecond}
			},
			makeFresh: func(t0 sample) sample {
				return sample{Time: t0.Add(10300 * time.Microsecond), boot: t0.boot + 10300*time.Microsecond + WakeThreshold}
			},
			wantResamples: 1,
		},
	}

	for _, tc := range faultCases {
		t.Run(tc.name, func(t *testing.T) {
			s, t0, cur, resamples := setup(t, 10100*time.Microsecond, 10100*time.Microsecond)
			*cur = tc.makeFresh(t0)
			if err := s.CheckAdmissionAt(tc.makeInput(t0)); err != ErrClockUntrusted {
				t.Fatalf("got %v, want ErrClockUntrusted", err)
			}
			if *resamples != tc.wantResamples {
				t.Fatalf("resamples = %d, want %d", *resamples, tc.wantResamples)
			}
			if s.ctx.Err() == nil || !s.AdmissionSnapshot().Fenced {
				t.Fatalf("%s did not irreversibly fence server", tc.name)
			}
		})
	}
}
