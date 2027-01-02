package ring

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func policyInput(t *testing.T, now time.Time, cfg store.RingConfiguration) PrecedenceInput {
	t.Helper()
	s, err := NewScheduleEvaluator("home", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return PrecedenceInput{Now: now, State: store.RingAuthorizationState{Initialized: true}, Schedule: s}
}

func checkVector(t *testing.T, d EffectiveDecision, want wire.Capabilities, reason string) {
	t.Helper()
	running := want != (wire.Capabilities{})
	if d.Effective != want || d.ShouldRunPlugin != running || d.StopReason != reason || (d.Deadline.TTLMS > 0) != running {
		t.Fatalf("want %+v reason %q, got %+v", want, reason, d)
	}
	c := d.CapabilityDeadlines
	if want.Outbound != (c.Outbound != nil) || want.Inbound != (c.Inbound != nil) || want.Relay != (c.Relay != nil) {
		t.Fatalf("deadlines disagree with vector: %+v", c)
	}
	if !running && (d.DiagnosticGrant.Explicit || d.DiagnosticGrant.Background || d.DiagnosticGrant.Deadline != nil || !d.RotateAt.IsZero() || d.IdleTimeout != 0) {
		t.Fatalf("stopped with live grant: %+v", d)
	}
}

func TestRingPrecedence(t *testing.T) {
	now := time.Date(2026, 3, 9, 10, 0, 0, 0, time.UTC) // Monday
	all := wire.Capabilities{Outbound: true, Inbound: true, Relay: true}
	both := wire.Capabilities{Outbound: true, Inbound: true}
	out := wire.Capabilities{Outbound: true}
	off := wire.Capabilities{}
	cfg := store.DefaultRingConfig()
	cfg.Outbound.Enabled, cfg.Inbound.Enabled, cfg.Relay.Enabled = true, true, true
	cfg.Diagnostics.ActiveProbes = true
	windowed := cfg
	windowed.Schedule.IdleTimeout = time.Minute
	windowed.Schedule.Windows = []store.RingWindow{{ID: "work", Days: []string{"mon", "tue"}, Start: "09:00", End: "11:00", Inbound: true}}
	grant := func(duration time.Duration) *ManualGrant {
		return &ManualGrant{IssuedAt: now, Deadline: now.Add(duration)}
	}
	stop := store.RingStop{Active: true, RecordedAt: now, Reason: "manual_stop"}

	t.Run("vectors", func(t *testing.T) {
		for bits, name := range []string{"stopped", "relay-only", "inbound-only", "", "outbound-only", "", "bidirectional", ""} {
			v := wire.Capabilities{Outbound: bits&4 != 0, Inbound: bits&2 != 0, Relay: bits&1 != 0}
			c := cfg
			c.Outbound.Enabled, c.Inbound.Enabled, c.Relay.Enabled = v.Outbound, v.Inbound, v.Relay
			in := policyInput(t, now, c)
			d := ResolveEffectivePolicy(in)
			reason := ""
			if bits == 0 {
				reason = "stopped"
			}
			checkVector(t, d, v, reason)
			if (name == "") != (d.Mode == nil) || d.Mode != nil && *d.Mode != name {
				t.Fatalf("%03b mode = %v, want %q", bits, d.Mode, name)
			}
			g := d.DiagnosticGrant
			if !g.Passive || g.Explicit != v.Outbound || g.Background != v.Outbound || (g.Deadline != nil) != v.Outbound {
				t.Fatalf("%03b diagnostics = %+v", bits, g)
			}
		}
	})

	t.Run("adjacent_ranks", func(t *testing.T) {
		in := policyInput(t, now, windowed)
		d := ResolveEffectivePolicy(in)
		checkVector(t, d, wire.Capabilities{Inbound: true}, "")
		w := d.CurrentWindow
		in.Session = &ManualSession{ManualGrant: *grant(2 * time.Hour), Capabilities: out}
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, out, "")
		if d.IdleTimeout != 0 || d.Deadline.TTLMS != 7200000 || d.DiagnosticGrant.Deadline.NotAfterUnixMS != uint64(w.EndsAt.UnixMilli()) {
			t.Fatalf("manual override or diagnostic boundary: %+v", d)
		}
		in.State.RingSuppression = store.RingSuppression{SuppressedWindowID: w.InstanceID, SuppressionEnd: w.EndsAt}
		checkVector(t, ResolveEffectivePolicy(in), off, "idle_suppressed")
		in.State.ManualStop = stop
		checkVector(t, ResolveEffectivePolicy(in), off, "manual_stop")
		in.State.Lockdown = stop
		checkVector(t, ResolveEffectivePolicy(in), off, "lockdown")
		in.Now = now.Add(24 * time.Hour)
		checkVector(t, ResolveEffectivePolicy(in), off, "lockdown")
	})

	t.Run("unlock_stays_stopped", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		root, err := store.OpenRoot(paths.StateDir, true)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		state, err := store.InitializeRingState(root)
		if err != nil {
			t.Fatal(err)
		}
		defer state.Close()
		if err := state.SetLockdown("test", now); err != nil {
			t.Fatal(err)
		}
		if err := state.Unlock(now); err != nil {
			t.Fatal(err)
		}
		in := policyInput(t, now, cfg)
		in.State, err = state.Snapshot()
		if err != nil || in.State.Lockdown.Active || !in.State.ManualStop.Active {
			t.Fatalf("unlock: %+v %v", in.State, err)
		}
		checkVector(t, ResolveEffectivePolicy(in), off, "manual_stop")
	})

	t.Run("independent_deadlines_and_masks", func(t *testing.T) {
		in := policyInput(t, now, cfg)
		in.Outbound, in.Inbound, in.Relay = grant(time.Hour), grant(2*time.Hour), grant(3*time.Hour)
		d := ResolveEffectivePolicy(in)
		checkVector(t, d, all, "")
		c := d.CapabilityDeadlines
		if c.Outbound.TTLMS != 3600000 || c.Inbound.TTLMS != 7200000 || c.Relay.TTLMS != 10800000 || d.Deadline != *c.Relay || !d.RotateAt.IsZero() {
			t.Fatalf("incorrect independent deadlines: %+v", d)
		}
		for i, v := range []wire.Capabilities{{Inbound: true, Relay: true}, {Relay: true}, {}} {
			in.Now = now.Add(time.Duration(i+1) * time.Hour)
			d = ResolveEffectivePolicy(in)
			reason := ""
			if i == 2 {
				reason = "capability_stopped"
			}
			checkVector(t, d, v, reason)
			m := d.PerCapabilityStops
			if !m.Outbound.Active || m.Inbound.Active != (i >= 1) || m.Relay.Active != (i == 2) || d.ManualStop.Active {
				t.Fatalf("expiry %d: %+v", i, m)
			}
			if v.Relay && d.CapabilityDeadlines.Relay.NotAfterUnixMS != c.Relay.NotAfterUnixMS {
				t.Fatal("survivor extended")
			}
			in.State.PerCapabilityStops = m
		}
		// Restart has only durable records. Even a fresh root slice cannot
		// override the masks.
		in.Relay, in.Outbound, in.Inbound = nil, nil, nil
		in.Now = now.Add(24 * time.Hour)
		checkVector(t, ResolveEffectivePolicy(in), off, "capability_stopped")
		in.State.PerCapabilityStops = store.RingCapabilityStops{}
		in.Disable.Relay = true
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, both, "")
		if !d.PerCapabilityStops.Relay.Active || d.PerCapabilityStops.Relay.Reason != "disabled" {
			t.Fatal("disable did not create Relay stop")
		}
		in.State.PerCapabilityStops = d.PerCapabilityStops
		in.Disable.Relay = false
		in.Relay = &ManualGrant{IssuedAt: in.Now, Deadline: in.Now.Add(2 * time.Hour)}
		checkVector(t, ResolveEffectivePolicy(in), both, "")
		// Zero deadline on ManualGrant must be rejected (no implicit 2h fallback).
		in.Relay = &ManualGrant{IssuedAt: in.Now}
		checkVector(t, ResolveEffectivePolicy(in), off, "invalid_session")
	})

	t.Run("edited_window_does_not_release_midway", func(t *testing.T) {
		in := policyInput(t, now, windowed)
		in.State.ManualStop = stop
		d := ResolveEffectivePolicy(in)
		checkVector(t, d, off, "manual_stop")
		in.State.ManualStop = d.ManualStop
		in.Now = d.ManualStop.NextStart
		edited := windowed
		edited.Schedule.Windows = []store.RingWindow{{ID: "earlier", Days: []string{"tue"}, Start: "08:00", End: "10:00", Outbound: true}}
		in.Schedule = policyInput(t, now, edited).Schedule
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, off, "manual_stop")
		if !d.ManualStop.NextStart.After(in.Now) {
			t.Fatal("released at removed boundary")
		}
	})

	t.Run("window_ties_and_release", func(t *testing.T) {
		in := policyInput(t, now.Add(23*time.Hour), windowed)
		ends := ManualGrant{IssuedAt: in.Now.Add(-time.Hour), Deadline: in.Now}
		in.Inbound = &ends
		d := ResolveEffectivePolicy(in)
		checkVector(t, d, off, "capability_stopped")
		if !d.PerCapabilityStops.Inbound.NextStart.Equal(in.Now.Add(6 * 24 * time.Hour)) {
			t.Fatal("expiry lost tie")
		}
		in.Inbound = nil
		in.Session = &ManualSession{ManualGrant: ends, Capabilities: all}
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, off, "session_expired")
		if !d.ManualStop.Active {
			t.Fatal("missing durable session stop")
		}
		in.State.ManualStop = d.ManualStop
		in.Session = nil
		in.Now = in.Now.Add(6 * 24 * time.Hour)
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, wire.Capabilities{Inbound: true}, "")
		if d.ManualStop.Active {
			t.Fatal("stop survived next eligible start")
		}
	})

	t.Run("bounded_overrides_and_outside_diagnostics", func(t *testing.T) {
		c := windowed
		c.Schedule.MaxSession = 90 * time.Minute
		in := policyInput(t, now, c)
		in.Outbound = grant(4 * time.Hour)
		d := ResolveEffectivePolicy(in)
		checkVector(t, d, both, "")
		if d.CapabilityDeadlines.Inbound.TTLMS != 3600000 || d.CapabilityDeadlines.Outbound.TTLMS != 5400000 ||
			d.DiagnosticGrant.Deadline.TTLMS != 3600000 || d.IdleTimeout != 0 {
			t.Fatalf("caps: %+v", d)
		}
		in.Now = now.Add(time.Hour)
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, out, "")
		if d.Deadline.TTLMS != 1800000 || d.DiagnosticGrant != (wire.DiagnosticGrant{Passive: true}) {
			t.Fatalf("outside: %+v", d)
		}
		in.IdentityExpiry = in.Now.Add(time.Minute)
		if d = ResolveEffectivePolicy(in); d.Deadline.TTLMS != 60000 {
			t.Fatalf("identity cap: %+v", d)
		}
		in.Outbound = nil
		checkVector(t, ResolveEffectivePolicy(in), off, "outside_window")
		in.Session = &ManualSession{ManualGrant: ManualGrant{IssuedAt: now, Deadline: now.Add(2 * time.Hour)}, Capabilities: out}
		d = ResolveEffectivePolicy(in)
		checkVector(t, d, out, "")
		if d.DiagnosticGrant != (wire.DiagnosticGrant{Passive: true}) {
			t.Fatal("outside session enabled probes")
		}
	})

	t.Run("rotation", func(t *testing.T) {
		in := policyInput(t, now, cfg)
		d := ResolveEffectivePolicy(in)
		if d.Deadline.TTLMS != 43200000 || d.SliceEnd != now.Add(12*time.Hour) || d.RotateAt != d.SliceEnd.Add(-15*time.Minute) {
			t.Fatalf("first slice: %+v", d)
		}
		in.SliceEnd = d.SliceEnd
		in.Now = d.RotateAt.Add(-time.Second)
		if before := ResolveEffectivePolicy(in); before.SliceEnd != d.SliceEnd || before.Deadline.NotAfterUnixMS != d.Deadline.NotAfterUnixMS {
			t.Fatal("slice slid before rotation")
		}
		in.Now = d.RotateAt
		next := ResolveEffectivePolicy(in)
		checkVector(t, next, all, "")
		if next.SliceEnd != in.Now.Add(12*time.Hour) || next.RotateAt != next.SliceEnd.Add(-15*time.Minute) {
			t.Fatalf("rotation: %+v", next)
		}
	})

	t.Run("safety_guards", func(t *testing.T) {
		in := policyInput(t, now, cfg)
		in.ClockUntrusted = true
		checkVector(t, ResolveEffectivePolicy(in), off, "clock_untrusted")
		in.ClockUntrusted, in.InterlockBlocked = false, true
		checkVector(t, ResolveEffectivePolicy(in), off, "interlock_blocked")
		in.InterlockBlocked, in.IdentityUnverified = false, true
		checkVector(t, ResolveEffectivePolicy(in), off, "identity_unverified")
		in.IdentityUnverified, in.RelaySuspendGuardUnavailable = false, true
		checkVector(t, ResolveEffectivePolicy(in), both, "")
		in.Session = &ManualSession{ManualGrant: *grant(time.Hour), Capabilities: wire.Capabilities{Relay: true}}
		checkVector(t, ResolveEffectivePolicy(in), off, "relay_suspend_guard_unavailable")
		in.State.Initialized = false
		checkVector(t, ResolveEffectivePolicy(in), off, "authorization_unavailable")
	})

	t.Run("immutable_parallel_resolution", func(t *testing.T) {
		c := windowed
		c.Diagnostics = store.RingDiagnosticsConfig{}
		in := policyInput(t, now, c)
		in.Outbound = &ManualGrant{IssuedAt: now, Deadline: now.Add(2 * time.Hour)}
		want := ResolveEffectivePolicy(in)
		if want.DiagnosticGrant.Passive || !want.DiagnosticGrant.Explicit || want.DiagnosticGrant.Background || want.Deadline.TTLMS != 7200000 {
			t.Fatalf("default or diagnostic grant: %+v", want)
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 20 {
					if !reflect.DeepEqual(ResolveEffectivePolicy(in), want) {
						t.Error("resolution changed")
						return
					}
				}
			})
		}
		wg.Wait()
	})
}
