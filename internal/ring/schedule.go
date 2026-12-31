package ring

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type WindowInstance struct {
	ID, InstanceID   string
	StartsAt, EndsAt time.Time
	Capabilities     wire.Capabilities
}

// WindowInstanceID binds an occurrence to its home and civil-time rules.
// The offset alone cannot distinguish two zones with different future rules.
func WindowInstanceID(scope, id, zone, localDate string, start, end time.Time) string {
	key := fmt.Sprintf("%q/%q/%q/%s/%d/%d", scope, id, zone, localDate, start.UnixMilli(), end.UnixMilli())
	return store.SHA256Hex([]byte(key))
}

type weeklyWindow struct {
	id         string
	start, end time.Duration // from Monday midnight, end may be in the next week
	bits       wire.Capabilities
}

// ScheduleEvaluator is an immutable snapshot of a normalized Ring configuration.
type ScheduleEvaluator struct {
	scope                   string
	loc                     *time.Location
	root                    wire.Capabilities
	diagnostics             store.RingDiagnosticsConfig
	maxSession, idleTimeout time.Duration
	week                    []weeklyWindow
}

const dayLength = 24 * time.Hour

func NewScheduleEvaluator(scope string, cfg store.RingConfiguration) (*ScheduleEvaluator, error) {
	c := cfg.Schedule
	loc, err := time.LoadLocation(c.Timezone)
	if err != nil || (c.Timezone != "UTC" && !strings.Contains(c.Timezone, "/")) ||
		scope == "" || c.MaxSession < time.Minute || c.MaxSession > ContinuousSlice ||
		c.IdleTimeout != 0 && (c.IdleTimeout < time.Minute || c.IdleTimeout > dayLength) || len(c.Windows) > 64 {
		return nil, ErrValidation
	}
	s := &ScheduleEvaluator{
		scope: scope, loc: loc, maxSession: c.MaxSession, idleTimeout: c.IdleTimeout, diagnostics: cfg.Diagnostics,
		root: wire.Capabilities{Outbound: cfg.Outbound.Enabled, Inbound: cfg.Inbound.Enabled, Relay: cfg.Relay.Enabled},
	}
	days := []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	ids := make(map[string]bool)
	for _, w := range c.Windows {
		start, e1 := time.Parse("15:04", w.Start)
		end, e2 := time.Parse("15:04", w.End)
		bits := wire.Capabilities{Outbound: w.Outbound, Inbound: w.Inbound, Relay: w.Relay}
		if e1 != nil || e2 != nil || len(w.Start) != 5 || len(w.End) != 5 || start.Equal(end) ||
			w.ID == "" || ids[w.ID] || len(w.Days) == 0 || len(w.Days) > 7 || bits == (wire.Capabilities{}) {
			return nil, ErrValidation
		}
		ids[w.ID] = true
		duration := end.Sub(start)
		if duration < 0 {
			duration += dayLength
		}
		for _, name := range w.Days {
			day := slices.Index(days, name)
			if day < 0 {
				return nil, ErrValidation
			}
			at := time.Duration(day)*dayLength + time.Duration(start.Hour()*60+start.Minute())*time.Minute
			s.week = append(s.week, weeklyWindow{w.ID, at, at + duration, bits})
		}
	}
	slices.SortFunc(s.week, func(a, b weeklyWindow) int { return cmp.Compare(a.start, b.start) })
	// Compare Sunday night with the first interval of the following week.
	for i, w := range s.week {
		next := s.week[(i+1)%len(s.week)].start
		if i+1 == len(s.week) {
			next += 7 * dayLength
		}
		if w.end > next {
			return nil, ErrValidation
		}
	}
	return s, nil
}

// wall is a civil label encoded in UTC for calendar arithmetic. Inspect each
// zone interval that could contain it, including non-hour offset transitions.
// time.Date in the target location would silently normalize missing times.
func (s *ScheduleEvaluator) boundary(wall time.Time, start bool) time.Time {
	var chosen time.Time
	for probe := wall.Add(-dayLength); !probe.After(wall.Add(dayLength)); {
		local := probe.In(s.loc)
		_, offset := local.Zone()
		lo, hi := local.ZoneBounds()
		candidate := wall.Add(-time.Duration(offset) * time.Second)
		if (lo.IsZero() || !candidate.Before(lo)) && (hi.IsZero() || candidate.Before(hi)) &&
			(chosen.IsZero() || start && candidate.After(chosen) || !start && candidate.Before(chosen)) {
			chosen = candidate
		}
		if hi.IsZero() || !hi.After(probe) {
			break
		}
		probe = hi
	}
	return chosen
}

// A gap at either boundary invalidates the occurrence. In a fold the latest
// start and earliest end can only narrow adjacent intervals.
func (s *ScheduleEvaluator) occurrence(monday time.Time, w weeklyWindow) *WindowInstance {
	date := monday.Add(w.start)
	start := s.boundary(date, true)
	end := s.boundary(monday.Add(w.end), false)
	if start.IsZero() || end.IsZero() || !start.Before(end) {
		return nil
	}
	id := WindowInstanceID(s.scope, w.id, s.loc.String(), date.Format(time.DateOnly), start, end)
	return &WindowInstance{w.id, id, start, end, w.bits}
}

func (s *ScheduleEvaluator) monday(now time.Time) time.Time {
	local := now.In(s.loc)
	y, m, d := local.Date()
	return time.Date(y, m, d-(int(local.Weekday())+6)%7, 0, 0, 0, 0, time.UTC)
}

// Week returns the occurrences starting in the local week containing now
// and the IDs skipped due to DST for the caller's audit.
func (s *ScheduleEvaluator) Week(now time.Time) (windows []WindowInstance, skipped []string) {
	monday := s.monday(now)
	for _, w := range s.week {
		if instance := s.occurrence(monday, w); instance != nil {
			windows = append(windows, *instance)
		} else {
			skipped = append(skipped, w.id)
		}
	}
	return windows, skipped
}

func (s *ScheduleEvaluator) CurrentWindow(now time.Time) *WindowInstance {
	monday := s.monday(now)
	local := now.In(s.loc)
	minute := time.Duration((int(local.Weekday())+6)%7)*dayLength + time.Duration(local.Hour()*60+local.Minute())*time.Minute
	// Only one local interval can match. Check UTC as well, since a fold
	// can put a matching wall label outside the narrowed occurrence.
	for _, w := range s.week {
		week := monday
		if w.end > 7*dayLength && minute < w.end-7*dayLength {
			week = monday.Add(-7 * dayLength)
		} else if minute < w.start || minute >= w.end {
			continue
		}
		if instance := s.occurrence(week, w); instance != nil && !now.Before(instance.StartsAt) && now.Before(instance.EndsAt) {
			return instance
		}
	}
	return nil
}

// NextWindow finds a strictly later start, looking past a skipped DST week.
func (s *ScheduleEvaluator) NextWindow(now time.Time) *WindowInstance {
	monday := s.monday(now)
	for i := 0; i < 3; i++ {
		week := monday.Add(time.Duration(i) * 7 * dayLength)
		for _, w := range s.week {
			if instance := s.occurrence(week, w); instance != nil && instance.StartsAt.After(now) {
				return instance
			}
		}
	}
	return nil
}

// CarryOverSuppression keeps the old cutoff even if the replacement is
// shorter. Only a replacement straddling that cutoff can extend it. Check
// there even after sleep, before discarding an apparently expired record.
func (s *ScheduleEvaluator) CarryOverSuppression(old store.RingSuppression, now time.Time) store.RingSuppression {
	if old.SuppressedWindowID == "" {
		return old
	}
	if w := s.CurrentWindow(old.SuppressionEnd.Add(-time.Nanosecond)); w != nil && w.EndsAt.After(old.SuppressionEnd) {
		old = store.RingSuppression{SuppressedWindowID: w.InstanceID, SuppressionEnd: w.EndsAt}
	}
	if !now.Before(old.SuppressionEnd) {
		return store.RingSuppression{}
	}
	return old
}

const RelaySampleInterval = 5 * time.Second

// RelayActivitySample contains deltas across comparable samples, never
// lifetime counters. Complete requires coverage of the entire population.
// The producer sets Gap for any missed tick, regardless of delivery jitter.
type RelayActivitySample struct {
	InstanceID                     string
	ServiceGeneration              uint64
	SampledAt                      time.Time
	BaselinePresent, Complete, Gap bool
	ActiveSessions, Packets, Bytes uint64
}

// ActivitySnapshot covers all business events since the preceding observation.
// Complete must be false on lost events. Watchers and probes are excluded.
type ActivitySnapshot struct {
	Complete                                  bool
	OutboundDials, OutboundFlows              uint64
	PendingGates, GateLeases, GateConnections uint64
	Relay                                     RelayActivitySample
}

type IdleTracker struct {
	mu    sync.Mutex
	proof idleProof
}

type idleProof struct {
	window, instance    string
	service             uint64
	since, last, sample time.Time
}

// Observe returns the negative record to sync before stopping. Feed every
// business transition and every five-second Relay sample, even with passive
// diagnostics off. A zero decision resets proof and can never start Ring.
func (t *IdleTracker) Observe(now time.Time, d EffectiveDecision, a ActivitySnapshot) (store.RingSuppression, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	prev := t.proof
	t.proof = idleProof{}
	w := d.CurrentWindow
	if !d.ShouldRunPlugin || d.IdleTimeout <= 0 || w == nil || now.Before(w.StartsAt) || !now.Before(w.EndsAt) ||
		uint64(now.UnixMilli()) >= d.Deadline.NotAfterUnixMS ||
		!a.Complete || a.OutboundDials != 0 || a.OutboundFlows != 0 || a.PendingGates != 0 || a.GateLeases != 0 || a.GateConnections != 0 {
		return store.RingSuppression{}, false
	}
	p := idleProof{window: w.InstanceID, since: now, last: now}
	through := now
	if d.Effective.Relay {
		r := a.Relay
		if r.InstanceID == "" || r.ServiceGeneration == 0 || !r.BaselinePresent || !r.Complete || r.Gap ||
			r.SampledAt.Before(w.StartsAt) || r.SampledAt.After(now) || now.Sub(r.SampledAt) > 15*time.Second ||
			r.ActiveSessions != 0 || r.Bytes != 0 || r.Packets != 0 {
			return store.RingSuppression{}, false
		}
		p.instance, p.service, p.sample = r.InstanceID, r.ServiceGeneration, r.SampledAt
		through = r.SampledAt
	}
	// Also reject an entire missing interval even without an explicit gap.
	if p.window == prev.window && p.instance == prev.instance && p.service == prev.service &&
		!now.Before(prev.last) && !p.sample.Before(prev.sample) && p.sample.Sub(prev.sample) < 2*RelaySampleInterval {
		p.since = prev.since
	}
	t.proof = p
	if through.Sub(p.since) < d.IdleTimeout {
		return store.RingSuppression{}, false
	}
	return store.RingSuppression{SuppressedWindowID: w.InstanceID, SuppressionEnd: w.EndsAt}, true
}
