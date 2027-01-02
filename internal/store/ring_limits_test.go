package store

import (
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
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
	if err != nil || blank != (RingLimits{}) {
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
	if got, err := s.Limits(); err != nil || got != next {
		t.Fatal(got, err)
	}
	if _, err := s.SaveLimits(blank, blank); !errors.Is(err, ErrRingStateUnsafe) {
		t.Fatalf("stale release accepted: %v", err)
	}
	if got, err := s.SaveLimits(next, blank); err != nil || got != (RingLimits{Revision: 2}) {
		t.Fatal(got, err)
	}
	s = reopenRing(t, root, s)
	if got, err := s.Limits(); err != nil || got != (RingLimits{Revision: 2}) {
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
		func(l *RingLimits) { l.Outbound.Deadline = l.Outbound.IssuedAt.Add(13 * time.Hour) },
		func(l *RingLimits) { l.Outbound.NextStart = l.Outbound.Deadline },
	} {
		bad := testRingLimits()
		mutate(&bad)
		if _, err := s.SaveLimits(RingLimits{}, bad); !errors.Is(err, ErrRingStateUnsafe) {
			t.Fatalf("accepted invalid limits: %+v %v", bad, err)
		}
	}
}
