package ring

import (
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestRingSchedule(t *testing.T) {
	utc := func(date string) time.Time {
		t.Helper()
		at, err := time.Parse("2006-01-02 15:04", date)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	config := func(zone, day, start, end string) store.RingConfiguration {
		c := store.DefaultRingConfig()
		c.Schedule.Timezone = zone
		c.Schedule.IdleTimeout = time.Minute
		c.Schedule.Windows = []store.RingWindow{{ID: "shift", Days: []string{day}, Start: start, End: end, Outbound: true}}
		return c
	}
	now := utc("2026-03-09 10:00")

	t.Run("overnight_week_boundary_and_identity", func(t *testing.T) {
		c := config("UTC", "sun", "23:00", "01:00")
		c.Schedule.Windows[0].Days = []string{"sun", "wed"}
		s := policyInput(t, now, c).Schedule
		start := utc("2026-03-08 23:00")
		end := utc("2026-03-09 01:00")
		w := s.CurrentWindow(start)
		if w == nil || w.StartsAt != start || w.EndsAt != end || w.ID != "shift" ||
			s.CurrentWindow(start.Add(-time.Nanosecond)) != nil || s.CurrentWindow(end) != nil {
			t.Fatalf("bounds: %+v", w)
		}
		if id := s.CurrentWindow(end.Add(-time.Nanosecond)).InstanceID; id == "" || id != w.InstanceID {
			t.Fatal("split occurrence changed identity")
		}
		next := s.NextWindow(start)
		if next.StartsAt != utc("2026-03-11 23:00") || next.EndsAt != utc("2026-03-12 01:00") ||
			s.CurrentWindow(utc("2026-03-12 00:15")).InstanceID != next.InstanceID || next.InstanceID == w.InstanceID {
			t.Fatalf("next: %+v", next)
		}
		if s.CurrentWindow(start.Add(7*dayLength)).InstanceID == w.InstanceID {
			t.Fatal("recurring occurrence reused ID")
		}
		other, err := NewScheduleEvaluator("other", c)
		if err != nil || other.CurrentWindow(start).InstanceID == w.InstanceID {
			t.Fatalf("scope not bound: %v", err)
		}
		c.Schedule.Timezone = "Etc/UTC"
		if policyInput(t, now, c).Schedule.CurrentWindow(start).InstanceID == w.InstanceID {
			t.Fatal("timezone not bound")
		}
	})

	t.Run("overlap_rejection_and_adjacency", func(t *testing.T) {
		c := config("UTC", "sun", "23:00", "01:00")
		c.Schedule.Windows = append(c.Schedule.Windows, store.RingWindow{ID: "monday", Days: []string{"mon"}, Start: "00:59", End: "02:00", Inbound: true})
		if _, err := NewScheduleEvaluator("home", c); err == nil {
			t.Fatal("week-boundary overlap accepted")
		}
		c.Schedule.Windows[1].Start = "01:00"
		s := policyInput(t, now, c).Schedule
		if w := s.CurrentWindow(utc("2026-03-09 01:00")); w == nil || w.ID != "monday" {
			t.Fatalf("adjacent window: %+v", w)
		}
		for _, zone := range []string{"Local", "EST", "Missing/Zone"} {
			c.Schedule.Timezone = zone
			if _, err := NewScheduleEvaluator("home", c); err == nil {
				t.Fatalf("accepted zone %q", zone)
			}
		}
	})

	t.Run("spring_forward", func(t *testing.T) {
		at := utc("2026-03-08 07:00")
		for _, pair := range [][2]string{{"02:15", "03:30"}, {"01:00", "02:30"}} {
			s := policyInput(t, at, config("America/New_York", "sun", pair[0], pair[1])).Schedule
			ws, skipped := s.Week(at)
			if len(ws) != 0 || len(skipped) != 1 || skipped[0] != "shift" || s.CurrentWindow(at) != nil {
				t.Fatalf("normalized missing boundary %v", pair)
			}
			next := s.NextWindow(at.Add(-2 * time.Hour))
			if next == nil || next.StartsAt.Day() != 15 || next.StartsAt.Month() != time.March {
				t.Fatalf("skipped entire recurrence: %+v", next)
			}
		}
		s := policyInput(t, at, config("America/New_York", "sun", "01:30", "03:30")).Schedule
		if w := s.CurrentWindow(at); w == nil || w.StartsAt != utc("2026-03-08 06:30") || w.EndsAt != utc("2026-03-08 07:30") {
			t.Fatalf("straddling interval: %+v", w)
		}
	})

	t.Run("fall_back", func(t *testing.T) {
		at := utc("2026-11-01 05:30")
		for _, tc := range []struct{ start, end, first, last string }{
			{"01:15", "02:15", "06:15", "07:15"},
			{"00:30", "01:30", "04:30", "05:30"},
			{"01:10", "01:50", "", ""},
		} {
			s := policyInput(t, at, config("America/New_York", "sun", tc.start, tc.end)).Schedule
			if w := s.CurrentWindow(at); w != nil {
				t.Fatalf("fold widened access: %+v", w)
			}
			ws, skipped := s.Week(at)
			if tc.first == "" {
				if len(ws) != 0 || len(skipped) != 1 {
					t.Fatal("nonpositive interval survived fold")
				}
				continue
			}
			if len(ws) != 1 || ws[0].StartsAt != utc("2026-11-01 "+tc.first) || ws[0].EndsAt != utc("2026-11-01 "+tc.last) {
				t.Fatalf("%s-%s: %+v", tc.start, tc.end, ws)
			}
		}
	})

	t.Run("suppression_across_edits_and_wake", func(t *testing.T) {
		initial := policyInput(t, now, config("UTC", "mon", "09:00", "11:00"))
		w := initial.Schedule.CurrentWindow(now)
		old := store.RingSuppression{SuppressedWindowID: w.InstanceID, SuppressionEnd: w.EndsAt}
		short := policyInput(t, now, config("UTC", "mon", "08:00", "10:30"))
		if got := short.Schedule.CarryOverSuppression(old, now); got.SuppressionEnd != old.SuppressionEnd {
			t.Fatalf("shortened cutoff: %+v", got)
		}
		// Local 06:30-09:00 now corresponds to 10:30-13:00 UTC.
		replacement := policyInput(t, now, config("America/New_York", "mon", "06:30", "09:00"))
		replacement.State.RingSuppression = old
		replacement.Now = utc("2026-03-09 12:00")
		d := ResolveEffectivePolicy(replacement)
		checkVector(t, d, wire.Capabilities{}, "idle_suppressed")
		if d.SuppressionEnd != utc("2026-03-09 13:00") || d.SuppressedWindowID != d.CurrentWindow.InstanceID {
			t.Fatalf("replacement: %+v", d)
		}
		replacement.State.RingSuppression = d.RingSuppression
		replacement.Now = replacement.Now.Add(7 * dayLength)
		d = ResolveEffectivePolicy(replacement)
		checkVector(t, d, wire.Capabilities{Outbound: true}, "")
		if d.RingSuppression != (store.RingSuppression{}) {
			t.Fatal("next occurrence suppressed")
		}
		adjacent := policyInput(t, w.EndsAt, config("UTC", "mon", "11:00", "12:00"))
		adjacent.State.RingSuppression = old
		checkVector(t, ResolveEffectivePolicy(adjacent), wire.Capabilities{Outbound: true}, "")
	})

	c := config("UTC", "mon", "09:00", "11:00")
	c.Schedule.Windows[0].Inbound = true
	c.Schedule.Windows[0].Relay = true
	c.Diagnostics.Passive = false
	in := policyInput(t, now, c)
	d := ResolveEffectivePolicy(in)
	sample := func(at time.Time) ActivitySnapshot {
		return ActivitySnapshot{Complete: true, Relay: RelayActivitySample{InstanceID: "node", ServiceGeneration: 1,
			SampledAt: at, BaselinePresent: true, Complete: true}}
	}

	t.Run("continuous_idle_only", func(t *testing.T) {
		var tracker IdleTracker
		for i := 0; i <= 36; i++ {
			at := now.Add(time.Duration(i) * 5 * time.Second)
			a := sample(at)
			switch i {
			case 5:
				a.Relay.Bytes = 1
			case 11:
				a.Relay.Packets = 1
			case 17:
				a.GateLeases = 1
			case 23:
				a.OutboundFlows = 1
			}
			record, ok := tracker.Observe(at, d, a)
			if ok != (i == 36) {
				t.Fatalf("sample %d: %+v, %v", i, record, ok)
			}
			if ok {
				if record.SuppressedWindowID != d.CurrentWindow.InstanceID || record.SuppressionEnd != d.CurrentWindow.EndsAt {
					t.Fatalf("suppression record: %+v", record)
				}
				restart := in
				restart.State.RingSuppression = record
				restart.Now = at.Add(time.Minute)
				checkVector(t, ResolveEffectivePolicy(restart), wire.Capabilities{}, "idle_suppressed")
			}
		}
	})

	t.Run("activity_and_incomplete_proof_reset", func(t *testing.T) {
		for name, change := range map[string]func(*ActivitySnapshot){
			"dial":        func(a *ActivitySnapshot) { a.OutboundDials = 1 },
			"flow":        func(a *ActivitySnapshot) { a.OutboundFlows = 1 },
			"pending":     func(a *ActivitySnapshot) { a.PendingGates = 1 },
			"lease":       func(a *ActivitySnapshot) { a.GateLeases = 1 },
			"connection":  func(a *ActivitySnapshot) { a.GateConnections = 1 },
			"session":     func(a *ActivitySnapshot) { a.Relay.ActiveSessions = 1 },
			"packets":     func(a *ActivitySnapshot) { a.Relay.Packets = 1 },
			"bytes":       func(a *ActivitySnapshot) { a.Relay.Bytes = 1 },
			"missing":     func(a *ActivitySnapshot) { a.Relay = RelayActivitySample{} },
			"partial":     func(a *ActivitySnapshot) { a.Relay.Complete = false },
			"events_lost": func(a *ActivitySnapshot) { a.Complete = false },
			"baseline":    func(a *ActivitySnapshot) { a.Relay.BaselinePresent = false },
			"stale":       func(a *ActivitySnapshot) { a.Relay.SampledAt = a.Relay.SampledAt.Add(-16 * time.Second) },
			"gap":         func(a *ActivitySnapshot) { a.Relay.Gap = true },
			"generation":  func(a *ActivitySnapshot) { a.Relay.ServiceGeneration++ },
			"instance":    func(a *ActivitySnapshot) { a.Relay.InstanceID = "replacement" },
			"missed_tick": nil,
		} {
			var tracker IdleTracker
			for i := 0; i <= 18; i++ {
				at := now.Add(time.Duration(i) * 5 * time.Second)
				a := sample(at)
				if i == 10 {
					if change == nil {
						continue
					}
					change(&a)
				}
				if _, ok := tracker.Observe(at, d, a); ok {
					t.Fatalf("%s failed to reset at %d", name, i)
				}
			}
		}
	})

	t.Run("scheduled_baseline_only", func(t *testing.T) {
		noRelay := config("UTC", "mon", "09:00", "11:00")
		base := ResolveEffectivePolicy(policyInput(t, now, noRelay))
		var tracker IdleTracker
		a := ActivitySnapshot{Complete: true}
		if _, ok := tracker.Observe(now, base, a); ok {
			t.Fatal("immediate idle")
		}
		if _, ok := tracker.Observe(now.Add(time.Minute), base, a); !ok {
			t.Fatal("required samples for disabled Relay")
		}
		manual := policyInput(t, now, noRelay)
		manual.Inbound = &ManualGrant{IssuedAt: now}
		for _, decision := range []EffectiveDecision{{}, ResolveEffectivePolicy(manual), ResolveEffectivePolicy(policyInput(t, now, store.DefaultRingConfig()))} {
			for _, at := range []time.Time{now, now.Add(2 * time.Minute)} {
				if _, ok := tracker.Observe(at, decision, a); ok {
					t.Fatal("suppressed outside scheduled baseline")
				}
			}
		}
		if _, ok := tracker.Observe(base.CurrentWindow.EndsAt, base, a); ok {
			t.Fatal("suppressed at exclusive end")
		}
	})

	t.Run("concurrent_feeds", func(t *testing.T) {
		var tracker IdleTracker
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 20 {
					if _, ok := tracker.Observe(now, d, sample(now)); ok {
						t.Error("duplicate samples advanced idle")
					}
				}
			})
		}
		wg.Wait()
	})
}
