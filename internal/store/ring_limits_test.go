package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testRingLimits() RingLimits {
	at := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	l := RingTimeLimit{IssuedAt: at, Deadline: at.Add(time.Hour), NextStart: at.Add(24 * time.Hour)}
	return RingLimits{Session: RingSessionLimit{RingTimeLimit: l, Inbound: true}, Outbound: l}
}

func TestRingLimitsPersistence(t *testing.T) {
	p, root, s := newRingState(t)
	blank, err := s.Limits()
	if err != nil || !blank.Equal(RingLimits{}) {
		t.Fatalf("legacy state: %+v %v", blank, err)
	}
	path := filepath.Join(p.RingStateDir(), ringLimitsFile)
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read initialized the legacy home: %v", err)
	}
	next, err := s.SaveLimits(blank, testRingLimits())
	if err != nil || next.Revision != 1 {
		t.Fatal(next, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	s = reopenRing(t, root, s)
	if got, err := s.Limits(); err != nil || !got.Equal(next) {
		t.Fatal(got, err)
	}
	if _, err := s.SaveLimits(blank, blank); !errors.Is(err, ErrRingStateUnsafe) {
		t.Fatalf("stale release accepted: %v", err)
	}
	if got, err := s.SaveLimits(next, blank); err != nil || !got.Equal(RingLimits{Revision: 2}) {
		t.Fatal(got, err)
	}
	s = reopenRing(t, root, s)
	if got, err := s.Limits(); err != nil || !got.Equal(RingLimits{Revision: 2}) {
		t.Fatalf("released record: %+v %v", got, err)
	}
}

func TestRingLimitsUnsafe(t *testing.T) {
	for _, damage := range []string{"missing", "partial", "corrupt", "mode", "hardlink", "symlink", "exhausted"} {
		t.Run(damage, func(t *testing.T) {
			p, root, s := newRingState(t)
			next, err := s.SaveLimits(RingLimits{}, testRingLimits())
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p.RingStateDir(), ringLimitsFile)
			switch damage {
			case "missing":
				err = os.Remove(path)
			case "partial":
				err = s.root.RemoveFile(ringLimitsMarker)
			case "corrupt":
				err = os.WriteFile(path, []byte("{}"), 0600)
			case "mode":
				err = os.Chmod(path, 0644)
			case "hardlink":
				err = os.Link(path, path+".other")
			case "symlink":
				if err = os.Remove(path); err == nil {
					err = os.Symlink("missing.json", path)
				}
			case "exhausted":
				next.Revision = math.MaxUint64
				err = s.write(ringRecord{ringLimitsFile, next})
			}
			if err != nil {
				t.Fatal(err)
			}
			s = reopenRing(t, root, s)
			if damage == "exhausted" {
				_, err = s.SaveLimits(next, RingLimits{})
			} else {
				_, err = s.Limits()
			}
			if !errors.Is(err, ErrRingStateUnsafe) {
				t.Fatalf("accepted %s record: %v", damage, err)
			}
			if _, err = s.NextAuthGeneration(); !errors.Is(err, ErrRingStateUnsafe) {
				t.Fatalf("unsafe handle still usable: %v", err)
			}
		})
	}
}

func TestRingLimitsInvalidBounds(t *testing.T) {
	_, _, s := newRingState(t)
	for _, mutate := range []func(*RingLimits){
		func(l *RingLimits) { l.Session.RingTimeLimit = RingTimeLimit{} },
		func(l *RingLimits) { l.Session.IssuedAt = time.Time{} },
		func(l *RingLimits) { l.Outbound.Deadline = l.Outbound.IssuedAt },
		func(l *RingLimits) { l.Outbound.Deadline = l.Outbound.IssuedAt.Add(RingMaxSessionCap + time.Second) },
		func(l *RingLimits) { l.Outbound.NextStart = l.Outbound.Deadline },
	} {
		bad := testRingLimits()
		mutate(&bad)
		if _, err := s.SaveLimits(RingLimits{}, bad); !errors.Is(err, ErrRingStateUnsafe) {
			t.Fatalf("accepted invalid limits: %+v %v", bad, err)
		}
	}
}

func TestRingSchemaAndLimitsMaxSession72hAndGateCap12h(t *testing.T) {
	if RingMaxSessionCap != 72*time.Hour || RingDefaultMaxSession != 12*time.Hour || RingGateMaxTTL != 12*time.Hour {
		t.Fatalf("unexpected exported caps: max=%v default=%v gate=%v", RingMaxSessionCap, RingDefaultMaxSession, RingGateMaxTTL)
	}
	for _, validDur := range []struct {
		raw  string
		want time.Duration
	}{
		{"1m", time.Minute},
		{"12h", 12 * time.Hour},
		{"72h", 72 * time.Hour},
	} {
		cfg := mustRingConfig(t, "schedule: {max_session: "+validDur.raw+"}\n")
		if cfg.Schedule.MaxSession != validDur.want {
			t.Fatalf("max_session %s = %v, want %v", validDur.raw, cfg.Schedule.MaxSession, validDur.want)
		}
	}
	for _, invalid := range []string{
		"schedule: {max_session: 59s}",
		"schedule: {max_session: 72h1s}",
		"schedule: {max_session: 73h}",
		"inbound: {max_ttl: 12h1s}",
		"inbound: {max_ttl: 13h}",
		"inbound: {default_ttl: 12h1s}",
		`inbound: {presets: {p: {target: "127.0.0.1:22", port: 2222, ttl: 12h1s}}}`,
	} {
		expectRingError(t, ringHeader+invalid, "invalid_ring_config")
	}
	cfgGate := mustRingConfig(t, "inbound: {max_ttl: 12h, default_ttl: 12h}\nschedule: {max_session: 72h}\n")
	if cfgGate.Inbound.MaxTTL != 12*time.Hour || cfgGate.Schedule.MaxSession != 72*time.Hour {
		t.Fatalf("unexpected mixed caps: %+v", cfgGate)
	}

	// RingLimits validates up to 72h and preserves canonical compatibility
	// without BootID / ConsumedWindows, as well as persisting them cleanly.
	p, root, s := newRingState(t)
	at := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	base72h := RingLimits{
		Session: RingSessionLimit{
			RingTimeLimit: RingTimeLimit{IssuedAt: at, Deadline: at.Add(72 * time.Hour)},
			Outbound:      true,
		},
	}
	saved, err := s.SaveLimits(RingLimits{}, base72h)
	if err != nil || saved.Revision != 1 {
		t.Fatalf("save 72h limits: %+v %v", saved, err)
	}
	raw, err := os.ReadFile(filepath.Join(p.RingStateDir(), ringLimitsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, omitted := range []string{`"boot_id"`, `"boot_deadline_ns"`, `"consumed_windows"`} {
		if bytes.Contains(raw, []byte(omitted)) {
			t.Fatalf("legacy-compatible limits.json should omit %s: %s", omitted, string(raw))
		}
	}

	// Add BootID + BootDeadlineNS + ConsumedWindows and verify round-trip.
	withHardening := saved.Clone()
	withHardening.Session.BootID = "boot-uuid-1"
	withHardening.Session.BootDeadlineNS = int64((100 * time.Second) + 72*time.Hour)
	for i := range 35 {
		RecordConsumedWindow(&withHardening, RingConsumedWindow{
			WindowID:   "work",
			InstanceID: fmt.Sprintf("inst-%02d", i),
			StartsAt:   at.Add(time.Duration(i) * time.Hour),
			EndsAt:     at.Add(time.Duration(i+1) * time.Hour),
			Reason:     "manual_stop",
		})
	}
	if len(withHardening.ConsumedWindows) != RingConsumedWindowsMax {
		t.Fatalf("consumed windows trimmed len = %d, want %d", len(withHardening.ConsumedWindows), RingConsumedWindowsMax)
	}
	// Duplicate InstanceID dedupes without growing length.
	RecordConsumedWindow(&withHardening, RingConsumedWindow{
		WindowID:   "work",
		InstanceID: "inst-34",
		StartsAt:   at.Add(34 * time.Hour),
		EndsAt:     at.Add(35 * time.Hour),
		Reason:     "session_expired",
	})
	if len(withHardening.ConsumedWindows) != RingConsumedWindowsMax {
		t.Fatalf("dedupe grew len = %d", len(withHardening.ConsumedWindows))
	}
	if cw, ok := FindConsumedWindow(withHardening, "inst-34"); !ok || cw.Reason != "session_expired" {
		t.Fatalf("dedupe did not update entry: %+v %v", cw, ok)
	}
	saved2, err := s.SaveLimits(saved, withHardening)
	if err != nil || saved2.Revision != 2 {
		t.Fatalf("save hardened limits: %+v %v", saved2, err)
	}
	s = reopenRing(t, root, s)
	got, err := s.Limits()
	if err != nil || !got.Equal(saved2) {
		t.Fatalf("reopened hardened limits mismatch: got=%+v want=%+v err=%v", got, saved2, err)
	}

	// Reject invalid BootID/BootDeadlineNS pairings and invalid ConsumedWindows.
	for _, mutate := range []func(*RingLimits){
		func(l *RingLimits) { l.Session.Deadline = l.Session.IssuedAt.Add(72*time.Hour + time.Second) },
		func(l *RingLimits) { l.Session.BootID = "boot-only"; l.Session.BootDeadlineNS = 0 },
		func(l *RingLimits) { l.Session.BootID = ""; l.Session.BootDeadlineNS = 12345 },
		func(l *RingLimits) { l.Session.BootID = "neg"; l.Session.BootDeadlineNS = -1 },
		func(l *RingLimits) { l.Session.BootID = strings.Repeat("a", 129); l.Session.BootDeadlineNS = 100 },
		func(l *RingLimits) {
			l.ConsumedWindows = append(l.ConsumedWindows, RingConsumedWindow{
				WindowID: "extra", InstanceID: "overflow", StartsAt: at, EndsAt: at.Add(time.Hour), Reason: "manual_stop",
			})
		},
		func(l *RingLimits) {
			l.ConsumedWindows = []RingConsumedWindow{{
				WindowID: "w", InstanceID: "dup", StartsAt: at, EndsAt: at.Add(time.Hour), Reason: "invalid_reason",
			}}
		},
		func(l *RingLimits) {
			l.ConsumedWindows = []RingConsumedWindow{{
				WindowID: "w", InstanceID: "bad-range", StartsAt: at, EndsAt: at, Reason: "manual_stop",
			}}
		},
		func(l *RingLimits) {
			l.ConsumedWindows = []RingConsumedWindow{
				{WindowID: "w", InstanceID: "dup", StartsAt: at, EndsAt: at.Add(time.Hour), Reason: "manual_stop"},
				{WindowID: "w", InstanceID: "dup", StartsAt: at, EndsAt: at.Add(time.Hour), Reason: "manual_stop"},
			}
		},
	} {
		bad := saved2.Clone()
		mutate(&bad)
		if _, err := s.SaveLimits(saved2, bad); !errors.Is(err, ErrRingStateUnsafe) {
			t.Fatalf("accepted invalid hardened limits: %+v err=%v", bad, err)
		}
	}
}
