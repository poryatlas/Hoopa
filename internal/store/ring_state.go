package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	ringMarker      = "initialized"
	ringGeneration  = "auth_generation.json"
	ringLockdown    = "lockdown.json"
	ringManualStop  = "manual_stop.json"
	ringStops       = "per_capability_stops.json"
	ringSuppression = "suppression.json"
	ringBinding     = "binding.json"
	ringRecordLimit = 16 << 10
)

var ErrRingStateUnsafe = errors.New("Ring authorization state unavailable or corrupt")

type RingStateError struct {
	Code string
	Err  error
}

func (e *RingStateError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *RingStateError) Unwrap() error { return e.Err }

// RingAuthorizationState contains only durable safety records. Neither this
// snapshot nor enrollment evidence constitutes a grant after a restart.
type RingAuthorizationState struct {
	Initialized        bool
	AuthGeneration     uint64
	Lockdown           RingStop
	ManualStop         RingStop
	PerCapabilityStops RingCapabilityStops
	RingSuppression
	Binding RingTailnetBinding
}

type RingStop struct {
	Active     bool      `json:"active"`
	RecordedAt time.Time `json:"recorded_at"`
	Reason     string    `json:"reason"`
	WindowID   string    `json:"window_id"`
	NextStart  time.Time `json:"next_start"`
}

type RingCapabilityStops struct {
	Outbound RingStop `json:"outbound"`
	Inbound  RingStop `json:"inbound"`
	Relay    RingStop `json:"relay"`
}

type RingSuppression struct {
	SuppressedWindowID string    `json:"suppressed_window_id"`
	SuppressionEnd     time.Time `json:"suppression_end"`
}

type RingTailnetBinding struct {
	TailnetID      string `json:"tailnet_id"`
	MagicDNSSuffix string `json:"magic_dns_suffix"`
	NodeKeyHash    string `json:"node_key_hash"`
	StableID       string `json:"stable_id"`
	IdentityMode   string `json:"identity_mode"`
}

// Valid reports whether an observed identity is complete enough to bind.
func (b RingTailnetBinding) Valid() bool {
	suffix, ok := NormalizeMagicDNSSuffix(b.MagicDNSSuffix)
	return ok && suffix == b.MagicDNSSuffix &&
		ringStableID(b.TailnetID) && ringStableID(b.StableID) && IsSHA256(b.NodeKeyHash) && ringIdentityMode(b.IdentityMode)
}

func (s RingStop) valid() bool {
	return (!s.Active || !s.RecordedAt.IsZero()) && len(s.Reason) <= 256 && utf8.ValidString(s.Reason) &&
		(s.WindowID == "" || ringStableID(s.WindowID))
}

func (s RingAuthorizationState) valid() bool {
	stops := s.PerCapabilityStops
	return s.Initialized && s.Lockdown.valid() && s.ManualStop.valid() && stops.Outbound.valid() && stops.Inbound.valid() && stops.Relay.valid() &&
		((s.SuppressedWindowID == "" && s.SuppressionEnd.IsZero()) || (ringStableID(s.SuppressedWindowID) && !s.SuppressionEnd.IsZero())) &&
		(s.Binding == (RingTailnetBinding{}) || s.Binding.Valid())
}

// RingStateStore serializes read-modify-write operations under a lifetime
// directory lock. The plugin's node identity lock is separate.
type RingStateStore struct {
	mu      sync.Mutex
	root    *Root
	last    RingAuthorizationState
	failure error
}

// InitializeRingState is exclusively for a confirmed new home. It refuses
// even an empty existing ring directory. Publish the marker last so a crash
// during initialization cannot be mistaken for a usable generation zero.
func InitializeRingState(state *Root) (*RingStateStore, error) {
	dir, err := state.CreateDir("ring")
	if err != nil {
		return nil, err
	}
	return attachRingState(dir, true)
}

// OpenRingState never creates or repairs records. Missing state, including a
// missing directory, must block authorization until explicitly reconciled.
func OpenRingState(state *Root) (*RingStateStore, error) {
	dir, err := state.OpenDir("ring")
	if err != nil {
		return nil, errors.Join(ErrRingStateUnsafe, err)
	}
	return attachRingState(dir, false)
}

func attachRingState(dir *Root, fresh bool) (*RingStateStore, error) {
	store := &RingStateStore{root: dir}
	if err := store.attach(fresh); err != nil {
		dir.Close()
		return nil, errors.Join(ErrRingStateUnsafe, err)
	}
	return store, nil
}

func (s *RingStateStore) attach(fresh bool) error {
	if err := s.root.verifyDirMode(PrivateDirMode); err != nil {
		return err
	}
	if err := flock(s.root.FD(), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if fresh {
		node, err := s.root.CreateDir("node")
		if err != nil {
			return err
		}
		if err := node.Close(); err != nil {
			return err
		}
		initial := RingAuthorizationState{Initialized: true}
		for _, r := range initial.records() {
			if err := s.write(r); err != nil {
				return err
			}
		}
	} else {
		node, err := s.root.OpenDir("node")
		if err != nil {
			return err
		}
		if err := errors.Join(node.verifyDirMode(PrivateDirMode), node.Close()); err != nil {
			return err
		}
	}
	snapshot, err := s.read()
	if err != nil {
		return err
	}
	s.last = snapshot
	return nil
}

func (s *RingStateStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return nil
	}
	err := s.root.Close()
	s.root = nil
	return err
}

type ringRecord struct {
	name  string
	value any
}

func (a *RingAuthorizationState) records() []ringRecord {
	return []ringRecord{
		{ringGeneration, &a.AuthGeneration},
		{ringLockdown, &a.Lockdown},
		{ringManualStop, &a.ManualStop},
		{ringStops, &a.PerCapabilityStops},
		{ringSuppression, &a.RingSuppression},
		{ringBinding, &a.Binding},
		{ringMarker, &a.Initialized},
	}
}

// Bind each checksum to the record name to detect swapped files and damage
// that still parses (for example, a single changed generation digit).
func (r ringRecord) encode() ([]byte, error) {
	raw, err := json.Marshal(r.value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Value    json.RawMessage `json:"value"`
		Checksum string          `json:"sha256"`
	}{raw, SHA256Hex(append([]byte(r.name+"\n"), raw...))})
}

func (s *RingStateStore) write(r ringRecord) error {
	data, err := r.encode()
	if err != nil {
		return err
	}
	if len(data) > ringRecordLimit {
		return ErrRingStateUnsafe
	}
	return s.root.WriteFileAtomic(r.name, data, PrivateFileMode)
}

func (s *RingStateStore) readRecord(r ringRecord) error {
	f, err := s.root.openPinnedFile(r.name, PrivateFileMode)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, ringRecordLimit+1))
	if err != nil {
		return err
	}
	// Only accept the canonical encoding. This rejects missing, unknown,
	// duplicate, null and trailing fields as well as checksum mismatches.
	dst := struct {
		Value any `json:"value"`
	}{r.value}
	if len(data) > ringRecordLimit || json.Unmarshal(data, &dst) != nil {
		return ErrRingStateUnsafe
	}
	expected, err := r.encode()
	if err != nil || !bytes.Equal(data, expected) {
		return ErrRingStateUnsafe
	}
	return nil
}

func (s *RingStateStore) read() (RingAuthorizationState, error) {
	var state RingAuthorizationState
	if err := s.root.verifyDirMode(PrivateDirMode); err != nil {
		return state, err
	}
	for _, r := range state.records() {
		if err := s.readRecord(r); err != nil {
			return state, fmt.Errorf("%s: %w", r.name, err)
		}
	}
	if !state.valid() {
		return state, ErrRingStateUnsafe
	}
	return state, nil
}

// An unconfirmed rename, damaged record, or unexpected change must fence
// subsequent allocations on this handle, even if a later read would succeed.
func (s *RingStateStore) block(err error) error {
	s.failure = errors.Join(ErrRingStateUnsafe, err)
	return s.failure
}

func (s *RingStateStore) check() error {
	if s.root == nil {
		return fs.ErrClosed
	}
	if s.failure != nil {
		return s.failure
	}
	state, err := s.read()
	if err != nil {
		return s.block(err)
	}
	if state != s.last {
		return s.block(errors.New("unexpected Ring state change"))
	}
	return nil
}

func (s *RingStateStore) Snapshot() (RingAuthorizationState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return RingAuthorizationState{Lockdown: RingStop{Active: true}}, err
	}
	return s.last, nil
}

// Call with mu held and the current state checked. Update the in-memory
// comparison point only after file and directory sync both succeed.
func (s *RingStateStore) persist(next RingAuthorizationState, name string) error {
	if !next.valid() {
		return invalidf("invalid Ring state record %s", name)
	}
	for _, r := range next.records() {
		if r.name == name {
			if err := s.write(r); err != nil {
				return s.block(err)
			}
			s.last = next
			return nil
		}
	}
	return ErrRingStateUnsafe
}

// NextAuthGeneration must succeed before attempting a grant or revocation.
// A failed operation never rolls its issued generation back.
func (s *RingStateStore) NextAuthGeneration() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return 0, err
	}
	next := s.last
	if next.AuthGeneration == math.MaxUint64 {
		return 0, s.block(errors.New("Ring authorization generation exhausted"))
	}
	next.AuthGeneration++
	if err := s.persist(next, ringGeneration); err != nil {
		return 0, err
	}
	return next.AuthGeneration, nil
}

func (s *RingStateStore) SetLockdown(reason string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.check()
	if err == nil {
		next := s.last
		next.Lockdown = RingStop{Active: true, RecordedAt: at.UTC(), Reason: reason}
		err = s.persist(next, ringLockdown)
	}
	if err != nil {
		if s.failure == nil {
			s.block(err)
		}
		return &RingStateError{"lockdown_not_durable", err}
	}
	return nil
}

// Unlock never starts Ring. A crash between these writes leaves both
// protections active. Repeated unlock preserves the existing stop.
func (s *RingStateStore) Unlock(at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	next := s.last
	if !next.Lockdown.Active {
		return nil
	}
	next.ManualStop = RingStop{Active: true, RecordedAt: at.UTC(), Reason: "unlock"}
	if err := s.persist(next, ringManualStop); err != nil {
		return err
	}
	next.Lockdown = RingStop{RecordedAt: at.UTC(), Reason: "unlock"}
	return s.persist(next, ringLockdown)
}

func (s *RingStateStore) SetManualStop(stop RingStop) error {
	return s.setStop("", stop)
}

func (s *RingStateStore) SetCapabilityStop(capability string, stop RingStop) error {
	if capability == "" {
		return invalidf("missing Ring capability")
	}
	return s.setStop(capability, stop)
}

func (s *RingStateStore) setStop(capability string, stop RingStop) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	next := s.last
	stop.RecordedAt, stop.NextStart = stop.RecordedAt.UTC(), stop.NextStart.UTC()
	switch capability {
	case "":
		next.ManualStop = stop
		return s.persist(next, ringManualStop)
	case "outbound":
		next.PerCapabilityStops.Outbound = stop
	case "inbound":
		next.PerCapabilityStops.Inbound = stop
	case "relay":
		next.PerCapabilityStops.Relay = stop
	default:
		return invalidf("invalid Ring capability")
	}
	return s.persist(next, ringStops)
}

func (s *RingStateStore) SetSuppression(windowID string, end time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	next := s.last
	next.RingSuppression = RingSuppression{windowID, end.UTC()}
	return s.persist(next, ringSuppression)
}

// BindTailnet records confirmed enrollment. A different binding requires
// explicit logout and removal of the prior binding first.
func (s *RingStateStore) BindTailnet(binding RingTailnetBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !binding.Valid() {
		return invalidf("invalid Ring Tailnet binding")
	}
	next := s.last
	if next.Binding != (RingTailnetBinding{}) && next.Binding != binding {
		return invalidf("Ring Tailnet binding conflicts with confirmed identity")
	}
	next.Binding = binding
	return s.persist(next, ringBinding)
}

// ClearTailnetAfterLogout requires the caller to have verified logout and
// stopped the node. Never remove a newer enrollment using a stale request.
func (s *RingStateStore) ClearTailnetAfterLogout(expected RingTailnetBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if expected != s.last.Binding {
		return invalidf("Ring Tailnet binding changed")
	}
	next := s.last
	next.Binding = RingTailnetBinding{}
	return s.persist(next, ringBinding)
}
