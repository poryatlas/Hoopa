package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"sort"
	"strings"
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

type RingArmedWindow struct {
	Days     []string `json:"days"`
	Start    string   `json:"start"`
	End      string   `json:"end"`
	Outbound bool     `json:"outbound,omitempty"`
	Inbound  bool     `json:"inbound,omitempty"`
	Relay    bool     `json:"relay,omitempty"`
}

// RingArmedTemplate is the compact durable capability scope ceiling armed by
// an explicit continuous or windowed `ring up`. Automatic startup and next-
// window activation are permitted only while the committed configuration stays
// within this ceiling.
type RingArmedTemplate struct {
	Timezone string            `json:"timezone"`
	Outbound bool              `json:"outbound,omitempty"`
	Inbound  bool              `json:"inbound,omitempty"`
	Relay    bool              `json:"relay,omitempty"`
	Windows  []RingArmedWindow `json:"windows,omitempty"`
}

type RingTailnetBinding struct {
	TailnetID           string             `json:"tailnet_id"`
	MagicDNSSuffix      string             `json:"magic_dns_suffix"`
	NodeKeyHash         string             `json:"node_key_hash"`
	StableID            string             `json:"stable_id"`
	IdentityMode        string             `json:"identity_mode"`
	TemplateArmed       bool               `json:"template_armed,omitempty"`
	ArmedTemplate       *RingArmedTemplate `json:"armed_template,omitempty"`
	ArmedCommitRevision uint64             `json:"armed_commit_revision,omitempty"`
}

const (
	ringCapOutbound uint8 = 1 << iota
	ringCapInbound
	ringCapRelay

	ringDayMinutes  = 24 * 60
	ringWeekMinutes = 7 * ringDayMinutes
)

var ringWeekdays = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

func ringCapMask(outbound, inbound, relay bool) uint8 {
	var m uint8
	if outbound {
		m |= ringCapOutbound
	}
	if inbound {
		m |= ringCapInbound
	}
	if relay {
		m |= ringCapRelay
	}
	return m
}

func ringNormalizeTimezone(tz string) string {
	if tz == "" {
		return "UTC"
	}
	return tz
}

func ringValidTimezone(tz string) bool {
	if tz != "UTC" && !strings.Contains(tz, "/") {
		return false
	}
	_, err := time.LoadLocation(tz)
	return err == nil
}

func ringParseWindowMinutes(startStr, endStr string) (first, last int, ok bool) {
	if len(startStr) != 5 || len(endStr) != 5 {
		return 0, 0, false
	}
	start, e1 := time.Parse("15:04", startStr)
	end, e2 := time.Parse("15:04", endStr)
	if e1 != nil || e2 != nil || start.Equal(end) {
		return 0, 0, false
	}
	first = start.Hour()*60 + start.Minute()
	last = end.Hour()*60 + end.Minute()
	if last < first {
		last += ringDayMinutes
	}
	return first, last, true
}

func ringArmedWeekMask(windows []RingArmedWindow) ([ringWeekMinutes]uint8, bool) {
	var mask [ringWeekMinutes]uint8
	var occupied [ringWeekMinutes]bool
	if len(windows) > 64 {
		return mask, false
	}
	for _, w := range windows {
		bits := ringCapMask(w.Outbound, w.Inbound, w.Relay)
		if bits == 0 || len(w.Days) == 0 || len(w.Days) > 7 {
			return mask, false
		}
		first, last, ok := ringParseWindowMinutes(w.Start, w.End)
		if !ok {
			return mask, false
		}
		var seen [7]bool
		for _, d := range w.Days {
			day := indexString(ringWeekdays, d)
			if day < 0 || seen[day] {
				return mask, false
			}
			seen[day] = true
			for m := first; m < last; m++ {
				idx := (day*ringDayMinutes + m) % ringWeekMinutes
				if occupied[idx] {
					return mask, false
				}
				occupied[idx] = true
				mask[idx] = bits
			}
		}
	}
	return mask, true
}

func ringConfigWeekMask(windows []RingWindow) ([ringWeekMinutes]uint8, bool) {
	var mask [ringWeekMinutes]uint8
	var occupied [ringWeekMinutes]bool
	if len(windows) > 64 {
		return mask, false
	}
	for _, w := range windows {
		bits := ringCapMask(w.Outbound, w.Inbound, w.Relay)
		if bits == 0 || len(w.Days) == 0 || len(w.Days) > 7 {
			return mask, false
		}
		first, last, ok := ringParseWindowMinutes(w.Start, w.End)
		if !ok {
			return mask, false
		}
		var seen [7]bool
		for _, d := range w.Days {
			day := indexString(ringWeekdays, d)
			if day < 0 || seen[day] {
				return mask, false
			}
			seen[day] = true
			for m := first; m < last; m++ {
				idx := (day*ringDayMinutes + m) % ringWeekMinutes
				if occupied[idx] {
					return mask, false
				}
				occupied[idx] = true
				mask[idx] = bits
			}
		}
	}
	return mask, true
}

func ringConfigHasTemplateCapability(cfg RingConfiguration) bool {
	if len(cfg.Schedule.Windows) == 0 {
		return cfg.Outbound.Enabled || cfg.Inbound.Enabled || cfg.Relay.Enabled
	}
	for _, w := range cfg.Schedule.Windows {
		if w.Outbound || w.Inbound || w.Relay {
			return true
		}
	}
	return false
}

// RingArmedTemplateFromConfig extracts the compact durable capability scope
// from a normalized RingConfiguration.
func RingArmedTemplateFromConfig(cfg RingConfiguration) RingArmedTemplate {
	tz := ringNormalizeTimezone(cfg.Schedule.Timezone)
	if len(cfg.Schedule.Windows) == 0 {
		return RingArmedTemplate{
			Timezone: tz,
			Outbound: cfg.Outbound.Enabled,
			Inbound:  cfg.Inbound.Enabled,
			Relay:    cfg.Relay.Enabled,
		}
	}
	windows := make([]RingArmedWindow, 0, len(cfg.Schedule.Windows))
	for _, w := range cfg.Schedule.Windows {
		days := cloneStrings(w.Days)
		sort.Slice(days, func(i, j int) bool {
			return indexString(ringWeekdays, days[i]) < indexString(ringWeekdays, days[j])
		})
		windows = append(windows, RingArmedWindow{
			Days:     days,
			Start:    w.Start,
			End:      w.End,
			Outbound: w.Outbound,
			Inbound:  w.Inbound,
			Relay:    w.Relay,
		})
	}
	sort.Slice(windows, func(i, j int) bool {
		di, dj := -1, -1
		if len(windows[i].Days) > 0 {
			di = indexString(ringWeekdays, windows[i].Days[0])
		}
		if len(windows[j].Days) > 0 {
			dj = indexString(ringWeekdays, windows[j].Days[0])
		}
		if di != dj {
			return di < dj
		}
		if windows[i].Start != windows[j].Start {
			return windows[i].Start < windows[j].Start
		}
		if windows[i].End != windows[j].End {
			return windows[i].End < windows[j].End
		}
		return ringCapMask(windows[i].Outbound, windows[i].Inbound, windows[i].Relay) <
			ringCapMask(windows[j].Outbound, windows[j].Inbound, windows[j].Relay)
	})
	return RingArmedTemplate{
		Timezone: tz,
		Windows:  windows,
	}
}

func (a RingArmedTemplate) clone() RingArmedTemplate {
	cp := a
	if len(a.Windows) > 0 {
		cp.Windows = make([]RingArmedWindow, len(a.Windows))
		for i, w := range a.Windows {
			w.Days = cloneStrings(w.Days)
			cp.Windows[i] = w
		}
	} else {
		cp.Windows = nil
	}
	return cp
}

func (a RingArmedTemplate) equal(b RingArmedTemplate) bool {
	if a.Timezone != b.Timezone || a.Outbound != b.Outbound || a.Inbound != b.Inbound || a.Relay != b.Relay || len(a.Windows) != len(b.Windows) {
		return false
	}
	for i := range a.Windows {
		wa, wb := a.Windows[i], b.Windows[i]
		if wa.Start != wb.Start || wa.End != wb.End || wa.Outbound != wb.Outbound || wa.Inbound != wb.Inbound || wa.Relay != wb.Relay || !equalStrings(wa.Days, wb.Days) {
			return false
		}
	}
	return true
}

func (a RingArmedTemplate) valid() bool {
	if !ringValidTimezone(a.Timezone) || len(a.Windows) > 64 {
		return false
	}
	if len(a.Windows) == 0 {
		return ringCapMask(a.Outbound, a.Inbound, a.Relay) != 0
	}
	if a.Outbound || a.Inbound || a.Relay {
		return false
	}
	_, ok := ringArmedWeekMask(a.Windows)
	return ok
}

// AllowsConfig reports whether every capability-minute permitted by cfg is a
// subset of the armed template ceiling.
func (a RingArmedTemplate) AllowsConfig(cfg RingConfiguration) bool {
	if !a.valid() {
		return false
	}
	cfgRoot := ringCapMask(cfg.Outbound.Enabled, cfg.Inbound.Enabled, cfg.Relay.Enabled)
	if len(a.Windows) == 0 {
		armedBits := ringCapMask(a.Outbound, a.Inbound, a.Relay)
		if len(cfg.Schedule.Windows) == 0 {
			return (cfgRoot &^ armedBits) == 0
		}
		if _, ok := ringConfigWeekMask(cfg.Schedule.Windows); !ok {
			return false
		}
		for _, w := range cfg.Schedule.Windows {
			wBits := ringCapMask(w.Outbound, w.Inbound, w.Relay)
			if (wBits &^ armedBits) != 0 {
				return false
			}
		}
		return true
	}
	armedMask, ok := ringArmedWeekMask(a.Windows)
	if !ok {
		return false
	}
	if len(cfg.Schedule.Windows) == 0 {
		if cfgRoot == 0 {
			return true
		}
		for m := 0; m < ringWeekMinutes; m++ {
			if (cfgRoot &^ armedMask[m]) != 0 {
				return false
			}
		}
		return true
	}
	if ringNormalizeTimezone(cfg.Schedule.Timezone) != a.Timezone {
		return false
	}
	newMask, ok := ringConfigWeekMask(cfg.Schedule.Windows)
	if !ok {
		return false
	}
	for m := 0; m < ringWeekMinutes; m++ {
		if (newMask[m] &^ armedMask[m]) != 0 {
			return false
		}
	}
	return true
}

// Identity returns b with template arming fields cleared for identity comparison.
func (b RingTailnetBinding) Identity() RingTailnetBinding {
	b.TemplateArmed = false
	b.ArmedTemplate = nil
	b.ArmedCommitRevision = 0
	return b
}

// SameIdentity reports whether b and other refer to the same confirmed Tailnet node identity.
func (b RingTailnetBinding) SameIdentity(other RingTailnetBinding) bool {
	return b.Identity() == other.Identity()
}

// ArmedTemplateAllows reports whether this binding is armed and its ceiling permits cfg.
func (b RingTailnetBinding) ArmedTemplateAllows(cfg RingConfiguration) bool {
	return b.TemplateArmed && b.ArmedTemplate != nil && b.ArmedTemplate.AllowsConfig(cfg)
}

// Clone returns a deep copy of b safe from caller mutation.
func (b RingTailnetBinding) Clone() RingTailnetBinding {
	if b.ArmedTemplate != nil {
		cp := b.ArmedTemplate.clone()
		b.ArmedTemplate = &cp
	}
	return b
}

// Equal reports whether b and other have the same Tailnet identity and template arming state.
func (b RingTailnetBinding) Equal(other RingTailnetBinding) bool {
	if !b.SameIdentity(other) || b.TemplateArmed != other.TemplateArmed || b.ArmedCommitRevision != other.ArmedCommitRevision {
		return false
	}
	if b.ArmedTemplate == nil || other.ArmedTemplate == nil {
		return b.ArmedTemplate == other.ArmedTemplate
	}
	return b.ArmedTemplate.equal(*other.ArmedTemplate)
}

// Valid reports whether an observed identity is complete enough to bind.
func (b RingTailnetBinding) Valid() bool {
	suffix, ok := NormalizeMagicDNSSuffix(b.MagicDNSSuffix)
	if !(ok && suffix == b.MagicDNSSuffix &&
		ringStableID(b.TailnetID) && ringStableID(b.StableID) && IsSHA256(b.NodeKeyHash) && ringIdentityMode(b.IdentityMode)) {
		return false
	}
	if b.TemplateArmed {
		return b.ArmedTemplate != nil && b.ArmedTemplate.valid()
	}
	return b.ArmedTemplate == nil && b.ArmedCommitRevision == 0
}

func (a RingAuthorizationState) equal(b RingAuthorizationState) bool {
	return a.Initialized == b.Initialized &&
		a.AuthGeneration == b.AuthGeneration &&
		a.Lockdown == b.Lockdown &&
		a.ManualStop == b.ManualStop &&
		a.PerCapabilityStops == b.PerCapabilityStops &&
		a.RingSuppression == b.RingSuppression &&
		a.Binding.Equal(b.Binding)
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
	if !state.equal(s.last) {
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
	reason := "unlock"
	recordedAt := at.UTC()
	var nextStart time.Time
	if next.ManualStop.Active && next.ManualStop.Reason == "pre_sleep" {
		reason = "pre_sleep"
		if next.ManualStop.RecordedAt.After(recordedAt) {
			recordedAt = next.ManualStop.RecordedAt
		}
		nextStart = next.ManualStop.NextStart
	}
	next.ManualStop = RingStop{Active: true, RecordedAt: recordedAt, Reason: reason, NextStart: nextStart}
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
// explicit logout and removal of the prior binding first. A new binding
// always starts disarmed (TemplateArmed=false); idempotent re-binds of the
// same identity preserve existing arming state.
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
	if next.Binding.Identity() != (RingTailnetBinding{}) {
		if !next.Binding.SameIdentity(binding) {
			return invalidf("Ring Tailnet binding conflicts with confirmed identity")
		}
		return nil
	}
	next.Binding = binding.Identity()
	return s.persist(next, ringBinding)
}

// BindTailnetDisarmed records confirmed enrollment or idempotent same-identity
// re-authentication while atomically clearing any prior template arming state
// in the same persisted write to binding.json. Used on standalone pure AuthN
// `ring login` completion paths.
func (s *RingStateStore) BindTailnetDisarmed(binding RingTailnetBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !binding.Valid() {
		return invalidf("invalid Ring Tailnet binding")
	}
	next := s.last
	if next.Binding.Identity() != (RingTailnetBinding{}) {
		if !next.Binding.SameIdentity(binding) {
			return invalidf("Ring Tailnet binding conflicts with confirmed identity")
		}
		if !next.Binding.TemplateArmed && next.Binding.ArmedTemplate == nil && next.Binding.ArmedCommitRevision == 0 {
			return nil
		}
	}
	next.Binding = binding.Identity()
	return s.persist(next, ringBinding)
}

// RefreshTailnetKey updates NodeKeyHash for an already-bound workspace during
// same-identity re-authentication without altering TailnetID, StableID,
// MagicDNSSuffix, IdentityMode, or template arming state.
func (s *RingStateStore) RefreshTailnetKey(expected, updated RingTailnetBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !expected.Valid() || !updated.Valid() {
		return invalidf("invalid Ring Tailnet binding")
	}
	if !s.last.Binding.SameIdentity(expected) {
		return invalidf("Ring Tailnet binding mismatch")
	}
	if updated.TailnetID != expected.TailnetID ||
		updated.StableID != expected.StableID ||
		updated.MagicDNSSuffix != expected.MagicDNSSuffix ||
		updated.IdentityMode != expected.IdentityMode {
		return invalidf("Ring Tailnet binding conflicts with confirmed identity")
	}
	if s.last.Binding.NodeKeyHash == updated.NodeKeyHash {
		return nil
	}
	next := s.last
	next.Binding = s.last.Binding.Clone()
	next.Binding.NodeKeyHash = updated.NodeKeyHash
	return s.persist(next, ringBinding)
}

// RefreshTailnetKeyDisarmed updates NodeKeyHash for an already-bound workspace
// during pure AuthN re-authentication while atomically clearing any prior
// template arming state in the same persisted write to binding.json.
func (s *RingStateStore) RefreshTailnetKeyDisarmed(expected, updated RingTailnetBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !expected.Valid() || !updated.Valid() {
		return invalidf("invalid Ring Tailnet binding")
	}
	if !s.last.Binding.SameIdentity(expected) {
		return invalidf("Ring Tailnet binding mismatch")
	}
	if updated.TailnetID != expected.TailnetID ||
		updated.StableID != expected.StableID ||
		updated.MagicDNSSuffix != expected.MagicDNSSuffix ||
		updated.IdentityMode != expected.IdentityMode {
		return invalidf("Ring Tailnet binding conflicts with confirmed identity")
	}
	if s.last.Binding.NodeKeyHash == updated.NodeKeyHash &&
		!s.last.Binding.TemplateArmed && s.last.Binding.ArmedTemplate == nil && s.last.Binding.ArmedCommitRevision == 0 {
		return nil
	}
	next := s.last
	next.Binding = updated.Identity()
	return s.persist(next, ringBinding)
}

// ArmTemplate durably arms automatic baseline evaluation within scope for
// the confirmed Tailnet binding, optionally recording the committed revision
// at which the template was armed.
func (s *RingStateStore) ArmTemplate(expected RingTailnetBinding, scope RingArmedTemplate, commitRevision ...uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !s.last.Binding.Valid() || !s.last.Binding.SameIdentity(expected) {
		return invalidf("Ring Tailnet binding mismatch")
	}
	if !scope.valid() {
		return invalidf("invalid Ring armed template")
	}
	var rev uint64
	if len(commitRevision) > 0 {
		rev = commitRevision[0]
	}
	cp := scope.clone()
	next := s.last
	next.Binding.TemplateArmed = true
	next.Binding.ArmedTemplate = &cp
	next.Binding.ArmedCommitRevision = rev
	return s.persist(next, ringBinding)
}

// ReconcileArmedTemplate enforces monotone tightening of the armed template
// ceiling when a new Ring configuration is committed. Tightening shrinks the
// durable ceiling (so A -> B -> A requires re-arming) and advances
// ArmedCommitRevision in the same write; expansion or clearing template
// capabilities disarms automatic startup.
func (s *RingStateStore) ReconcileArmedTemplate(cfg RingConfiguration, commitRevision ...uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !s.last.Binding.TemplateArmed {
		return nil
	}
	next := s.last
	if s.last.Binding.ArmedTemplateAllows(cfg) && ringConfigHasTemplateCapability(cfg) {
		shrunk := RingArmedTemplateFromConfig(cfg)
		if shrunk.valid() {
			nextRev := s.last.Binding.ArmedCommitRevision
			if len(commitRevision) > 0 && commitRevision[0] > 0 {
				nextRev = commitRevision[0]
			}
			if s.last.Binding.ArmedTemplate != nil && s.last.Binding.ArmedTemplate.equal(shrunk) &&
				s.last.Binding.ArmedCommitRevision == nextRev {
				return nil
			}
			cp := shrunk.clone()
			next.Binding.TemplateArmed = true
			next.Binding.ArmedTemplate = &cp
			next.Binding.ArmedCommitRevision = nextRev
			return s.persist(next, ringBinding)
		}
	}
	next.Binding.TemplateArmed = false
	next.Binding.ArmedTemplate = nil
	next.Binding.ArmedCommitRevision = 0
	return s.persist(next, ringBinding)
}

// DisarmTemplate clears durable template arming without removing the Tailnet binding.
func (s *RingStateStore) DisarmTemplate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !s.last.Binding.TemplateArmed && s.last.Binding.ArmedTemplate == nil && s.last.Binding.ArmedCommitRevision == 0 {
		return nil
	}
	next := s.last
	next.Binding.TemplateArmed = false
	next.Binding.ArmedTemplate = nil
	next.Binding.ArmedCommitRevision = 0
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
	if !expected.SameIdentity(s.last.Binding) {
		return invalidf("Ring Tailnet binding changed")
	}
	next := s.last
	next.Binding = RingTailnetBinding{}
	return s.persist(next, ringBinding)
}
