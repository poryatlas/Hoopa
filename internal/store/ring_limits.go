package store

import (
	"errors"
	"io/fs"
	"math"
	"time"
)

const (
	ringLimitsFile   = "limits.json"
	ringLimitsMarker = "limits.initialized"
)

// RingTimeLimit is a negative constraint. It carries neither a policy nor
// proof of authorization. A zero value means there is no such constraint.
type RingTimeLimit struct {
	IssuedAt  time.Time `json:"issued_at"`
	Deadline  time.Time `json:"deadline"`
	NextStart time.Time `json:"next_start"`
}

type RingSessionLimit struct {
	RingTimeLimit
	Outbound bool `json:"outbound"`
	Inbound  bool `json:"inbound"`
	Relay    bool `json:"relay"`
}

// RingLimits is separate from the legacy authorization snapshot. Each
// named slot limits only that capability. A session also caps the vector.
type RingLimits struct {
	Revision uint64           `json:"revision"`
	Session  RingSessionLimit `json:"session"`
	Outbound RingTimeLimit    `json:"outbound"`
	Inbound  RingTimeLimit    `json:"inbound"`
	Relay    RingTimeLimit    `json:"relay"`
}

func (l RingLimits) valid() bool {
	if l.Session.Deadline.IsZero() && l.Session != (RingSessionLimit{}) {
		return false
	}
	for _, b := range [...]RingTimeLimit{l.Session.RingTimeLimit, l.Outbound, l.Inbound, l.Relay} {
		if b == (RingTimeLimit{}) {
			continue
		}
		if b.IssuedAt.UnixMilli() <= 0 || !b.Deadline.After(b.IssuedAt) || b.Deadline.Sub(b.IssuedAt) > 12*time.Hour ||
			!b.NextStart.IsZero() && !b.NextStart.After(b.Deadline) {
			return false
		}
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
	if state != s.last {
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
	if current != prior || !next.valid() {
		return RingLimits{}, ErrRingStateUnsafe
	}
	next.Revision = current.Revision
	if next == current {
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
