package store

import (
	"errors"
	"io/fs"
	"math"
	"sort"
	"time"
)

const (
	ringLimitsFile         = "limits.json"
	ringLimitsMarker       = "limits.initialized"
	RingConsumedWindowsMax = 32
)

// RingTimeLimit is a negative constraint. It carries neither a policy nor
// proof of authorization. A zero value means there is no such constraint.
type RingTimeLimit struct {
	IssuedAt       time.Time `json:"issued_at"`
	Deadline       time.Time `json:"deadline"`
	NextStart      time.Time `json:"next_start"`
	BootID         string    `json:"boot_id,omitempty"`
	BootDeadlineNS int64     `json:"boot_deadline_ns,omitempty"`
}

type RingSessionLimit struct {
	RingTimeLimit
	Outbound bool `json:"outbound"`
	Inbound  bool `json:"inbound"`
	Relay    bool `json:"relay"`
}

// RingConsumedWindow remembers a scheduled window occurrence that ended early
// due to an explicit stop, expiry, or idle suppression so a UTC rollback
// cannot re-enter the same occurrence.
type RingConsumedWindow struct {
	WindowID   string    `json:"window_id"`
	InstanceID string    `json:"instance_id"`
	StartsAt   time.Time `json:"starts_at"`
	EndsAt     time.Time `json:"ends_at"`
	Reason     string    `json:"reason"`
}

// RingLimits is separate from the legacy authorization snapshot. Each
// named slot limits only that capability. A session also caps the vector.
type RingLimits struct {
	Revision        uint64               `json:"revision"`
	Session         RingSessionLimit     `json:"session"`
	Outbound        RingTimeLimit        `json:"outbound"`
	Inbound         RingTimeLimit        `json:"inbound"`
	Relay           RingTimeLimit        `json:"relay"`
	ConsumedWindows []RingConsumedWindow `json:"consumed_windows,omitempty"`
}

func (l RingLimits) Equal(other RingLimits) bool {
	if l.Revision != other.Revision ||
		l.Session != other.Session ||
		l.Outbound != other.Outbound ||
		l.Inbound != other.Inbound ||
		l.Relay != other.Relay ||
		len(l.ConsumedWindows) != len(other.ConsumedWindows) {
		return false
	}
	for i := range l.ConsumedWindows {
		if l.ConsumedWindows[i] != other.ConsumedWindows[i] {
			return false
		}
	}
	return true
}

func (l RingLimits) Clone() RingLimits {
	if len(l.ConsumedWindows) == 0 {
		l.ConsumedWindows = nil
	} else {
		cw := make([]RingConsumedWindow, len(l.ConsumedWindows))
		copy(cw, l.ConsumedWindows)
		l.ConsumedWindows = cw
	}
	return l
}

func validConsumedWindowReason(reason string) bool {
	switch reason {
	case "manual_stop", "session_expired", "capability_expired", "idle_suppressed", "disabled":
		return true
	default:
		return false
	}
}

// RecordConsumedWindow records or updates a consumed window occurrence in
// deterministic order, deduplicating by InstanceID and trimming the oldest
// entries beyond RingConsumedWindowsMax.
func RecordConsumedWindow(l *RingLimits, w RingConsumedWindow) {
	if l == nil || !ringStableID(w.WindowID) || !ringStableID(w.InstanceID) ||
		w.StartsAt.UnixMilli() <= 0 || !w.EndsAt.After(w.StartsAt) || !validConsumedWindowReason(w.Reason) {
		return
	}
	w.StartsAt = w.StartsAt.UTC()
	w.EndsAt = w.EndsAt.UTC()
	out := make([]RingConsumedWindow, 0, len(l.ConsumedWindows)+1)
	for _, cur := range l.ConsumedWindows {
		if cur.InstanceID == w.InstanceID {
			continue
		}
		out = append(out, cur)
	}
	out = append(out, w)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.StartsAt.Equal(b.StartsAt) {
			return a.StartsAt.Before(b.StartsAt)
		}
		if !a.EndsAt.Equal(b.EndsAt) {
			return a.EndsAt.Before(b.EndsAt)
		}
		return a.InstanceID < b.InstanceID
	})
	if len(out) > RingConsumedWindowsMax {
		out = out[len(out)-RingConsumedWindowsMax:]
	}
	l.ConsumedWindows = out
}

// ClearConsumedWindow removes the matching consumed window occurrence, if any.
func ClearConsumedWindow(l *RingLimits, instanceID string) {
	if l == nil || instanceID == "" || len(l.ConsumedWindows) == 0 {
		return
	}
	out := make([]RingConsumedWindow, 0, len(l.ConsumedWindows))
	for _, w := range l.ConsumedWindows {
		if w.InstanceID != instanceID {
			out = append(out, w)
		}
	}
	if len(out) == 0 {
		l.ConsumedWindows = nil
	} else {
		l.ConsumedWindows = out
	}
}

// FindConsumedWindow looks up a consumed window record by occurrence ID.
func FindConsumedWindow(l RingLimits, instanceID string) (RingConsumedWindow, bool) {
	if instanceID == "" {
		return RingConsumedWindow{}, false
	}
	for _, w := range l.ConsumedWindows {
		if w.InstanceID == instanceID {
			return w, true
		}
	}
	return RingConsumedWindow{}, false
}

func (l RingLimits) valid() bool {
	if l.Session.Deadline.IsZero() && l.Session != (RingSessionLimit{}) {
		return false
	}
	for _, b := range [...]RingTimeLimit{l.Session.RingTimeLimit, l.Outbound, l.Inbound, l.Relay} {
		if b == (RingTimeLimit{}) {
			continue
		}
		if b.IssuedAt.UnixMilli() <= 0 || !b.Deadline.After(b.IssuedAt) || b.Deadline.Sub(b.IssuedAt) > RingMaxSessionCap ||
			!b.NextStart.IsZero() && !b.NextStart.After(b.Deadline) {
			return false
		}
		if (b.BootID == "") != (b.BootDeadlineNS == 0) || b.BootDeadlineNS < 0 || len(b.BootID) > 128 {
			return false
		}
	}
	if len(l.ConsumedWindows) > RingConsumedWindowsMax {
		return false
	}
	seen := make(map[string]bool, len(l.ConsumedWindows))
	for _, w := range l.ConsumedWindows {
		if !ringStableID(w.WindowID) || !ringStableID(w.InstanceID) || seen[w.InstanceID] ||
			w.StartsAt.UnixMilli() <= 0 || !w.EndsAt.After(w.StartsAt) || !validConsumedWindowReason(w.Reason) {
			return false
		}
		seen[w.InstanceID] = true
	}
	return true
}

// An old home has neither file. Once the first limit has been recorded,
// deletion must not look like an unrestricted legacy home. A crash between
// the two initial syncs leaves an incomplete pair and blocks activation.
func (s *RingStateStore) readLimits() (RingLimits, error) {
	var limits RingLimits
	var initialized bool
	err := s.readRecord(ringRecord{ringLimitsFile, &limits})
	markerErr := s.readRecord(ringRecord{ringLimitsMarker, &initialized})
	if errors.Is(err, fs.ErrNotExist) && errors.Is(markerErr, fs.ErrNotExist) {
		return RingLimits{}, nil
	}
	if err != nil || markerErr != nil || !initialized || limits.Revision == 0 || !limits.valid() {
		return RingLimits{}, errors.Join(ErrRingStateUnsafe, err, markerErr)
	}
	return limits, nil
}

func (s *RingStateStore) Limits() (RingLimits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return RingLimits{}, err
	}
	limits, err := s.readLimits()
	if err != nil {
		return RingLimits{}, s.block(err)
	}
	return limits, nil
}

// PeekLimits validates the same state as Limits without latching new errors.
func (s *RingStateStore) PeekLimits() (RingLimits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return RingLimits{}, fs.ErrClosed
	}
	if s.failure != nil {
		return RingLimits{}, s.failure
	}
	state, err := s.read()
	if err != nil {
		return RingLimits{}, errors.Join(ErrRingStateUnsafe, err)
	}
	if !state.equal(s.last) {
		return RingLimits{}, ErrRingStateUnsafe
	}
	return s.readLimits()
}

// SaveLimits compares the entire prior record under the lifetime directory
// lock. Retain an empty record and its revision after an explicit release.
func (s *RingStateStore) SaveLimits(prior, next RingLimits) (RingLimits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return RingLimits{}, err
	}
	current, err := s.readLimits()
	if err != nil {
		return RingLimits{}, s.block(err)
	}
	if !current.Equal(prior) || !next.valid() {
		return RingLimits{}, ErrRingStateUnsafe
	}
	next = next.Clone()
	next.Revision = current.Revision
	if next.Equal(current) {
		return current, nil
	}
	if current.Revision == math.MaxUint64 {
		return RingLimits{}, s.block(ErrRingStateUnsafe)
	}
	next.Revision++
	if err := s.write(ringRecord{ringLimitsFile, &next}); err != nil {
		return RingLimits{}, s.block(err)
	}
	if current.Revision == 0 {
		if err := s.write(ringRecord{ringLimitsMarker, true}); err != nil {
			return RingLimits{}, s.block(err)
		}
	}
	return next, nil
}

func monotoneTightenedTimeLimit(prior, next RingTimeLimit) bool {
	if prior.Deadline.IsZero() {
		return true
	}
	if next.Deadline.IsZero() {
		return false
	}
	if next.Deadline.After(prior.Deadline) {
		return false
	}
	if prior.BootID != "" && prior.BootDeadlineNS > 0 && next.BootID == prior.BootID {
		if next.BootDeadlineNS <= 0 || next.BootDeadlineNS > prior.BootDeadlineNS {
			return false
		}
	}
	return true
}

// TightenLimits monotonically tightens durable deadlines and same-boot anchors
// in limits.json relative to prior, rejecting any relaxation of active limits
// or widening of session capability masks.
func (s *RingStateStore) TightenLimits(prior, next RingLimits) (RingLimits, error) {
	if !monotoneTightenedTimeLimit(prior.Session.RingTimeLimit, next.Session.RingTimeLimit) ||
		!monotoneTightenedTimeLimit(prior.Outbound, next.Outbound) ||
		!monotoneTightenedTimeLimit(prior.Inbound, next.Inbound) ||
		!monotoneTightenedTimeLimit(prior.Relay, next.Relay) {
		return RingLimits{}, ErrRingStateUnsafe
	}
	if !prior.Session.Deadline.IsZero() && !next.Session.Deadline.IsZero() {
		if (next.Session.Outbound && !prior.Session.Outbound) ||
			(next.Session.Inbound && !prior.Session.Inbound) ||
			(next.Session.Relay && !prior.Session.Relay) {
			return RingLimits{}, ErrRingStateUnsafe
		}
	}
	return s.SaveLimits(prior, next)
}
