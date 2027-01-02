package store

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

func newRingState(t *testing.T) (Paths, *Root, *RingStateStore) {
	t.Helper()
	p, err := ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(p.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if _, err := OpenRingState(root); !errors.Is(err, ErrRingStateUnsafe) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("uninitialized: %v", err)
	}
	s, err := InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return p, root, s
}

func reopenRing(t *testing.T, root *Root, s *RingStateStore) *RingStateStore {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := OpenRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opened.Close() })
	return opened
}

func TestRingStatePathsAndModes(t *testing.T) {
	p, root, s := newRingState(t)
	if p.RingConfigPath() != filepath.Join(p.ConfigDir, "ring.yaml") || p.RingStateDir() != filepath.Join(p.StateDir, "ring") ||
		p.RingIdentityDir() != filepath.Join(p.RingStateDir(), "node") || filepath.Dir(p.RingLockPath()) != p.RingIdentityDir() {
		t.Fatal("wrong Ring paths")
	}
	if runtime.GOOS == "darwin" && systemTmpDir != "/private/tmp" {
		t.Fatalf("tmp: %s", systemTmpDir)
	}
	if _, err := InitializeRingState(root); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("reinitialized: %v", err)
	}
	if _, err := OpenRingState(root); err == nil {
		t.Fatal("second writer acquired lock")
	}
	initial, err := s.Snapshot()
	if err != nil || initial != (RingAuthorizationState{Initialized: true}) {
		t.Fatalf("initial: %+v %v", initial, err)
	}
	if _, err := s.NextAuthGeneration(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{p.RingStateDir(), p.RingIdentityDir()} {
		info, err := os.Stat(name)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("directory: %v %v", info, err)
		}
	}
	for _, r := range initial.records() {
		info, err := os.Stat(filepath.Join(p.RingStateDir(), r.name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("%s: %v %v", r.name, info, err)
		}
	}
}

func TestRingStatePersistence(t *testing.T) {
	_, root, s := newRingState(t)
	at := time.Date(2026, 1, 5, 12, 0, 0, 123000000, time.FixedZone("test", 7200))
	binding := RingTailnetBinding{TailnetID: "tn-x", MagicDNSSuffix: "lab.ts.net", StableID: "n-x", NodeKeyHash: SHA256Hex([]byte("synthetic")), IdentityMode: "persistent"}
	for _, badSuffix := range []string{"ts.net", "a.b.ts.net", "sub.lab.ts.net", "lab.ts.net.", "lab.ts.net..", "lab.example.com", "localhost"} {
		bad := binding
		bad.MagicDNSSuffix = badSuffix
		if err := s.BindTailnet(bad); err == nil {
			t.Fatalf("accepted invalid MagicDNSSuffix %q in BindTailnet", badSuffix)
		}
	}
	if err := s.BindTailnet(binding); err != nil {
		t.Fatal(err)
	}
	other := binding
	other.TailnetID = "tn-y"
	if err := s.BindTailnet(other); err == nil {
		t.Fatal("replaced confirmed binding")
	}
	if err := s.ClearTailnetAfterLogout(other); err == nil {
		t.Fatal("stale logout")
	}
	stop := RingStop{Active: true, Reason: "manual", RecordedAt: at, WindowID: "w1", NextStart: at.Add(time.Hour)}
	if err := s.SetManualStop(stop); err != nil {
		t.Fatal(err)
	}
	for _, bit := range []string{"outbound", "inbound", "relay"} {
		if err := s.SetCapabilityStop(bit, stop); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetCapabilityStop("inbound", RingStop{}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCapabilityStop("wrong", stop); !errors.Is(err, ErrValidation) {
		t.Fatalf("unknown bit: %v", err)
	}
	if err := s.SetSuppression("window-1", at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSuppression("", at); !errors.Is(err, ErrValidation) {
		t.Fatalf("unpaired end: %v", err)
	}
	if err := s.SetLockdown("operator", at); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	got, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	stop.RecordedAt, stop.NextStart = at.UTC(), at.UTC().Add(time.Hour)
	if got.Lockdown != (RingStop{Active: true, RecordedAt: at.UTC(), Reason: "operator"}) || got.ManualStop != stop ||
		got.PerCapabilityStops != (RingCapabilityStops{Outbound: stop, Relay: stop}) || got.SuppressedWindowID != "window-1" || got.SuppressionEnd != stop.NextStart ||
		got.Binding != binding || got.AuthGeneration != 0 {
		t.Fatalf("restart: %+v", got)
	}
	if err := s.SetManualStop(RingStop{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(at); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	after, err := s.Snapshot()
	if err != nil || after.Lockdown.Active || !after.ManualStop.Active || after.ManualStop.RecordedAt != at.UTC() || after.PerCapabilityStops != got.PerCapabilityStops || after.RingSuppression != got.RingSuppression {
		t.Fatalf("unlock: %+v %v", after, err)
	}
	if err := s.ClearTailnetAfterLogout(binding); err != nil {
		t.Fatal(err)
	}
	if err := s.BindTailnet(other); err != nil {
		t.Fatal(err)
	}
}

func TestRingStateGeneration(t *testing.T) {
	_, root, s := newRingState(t)
	old, err := s.root.openPinnedFile(ringGeneration, PrivateFileMode)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	var wg sync.WaitGroup
	ids := make([]uint64, 24)
	for i := range ids {
		wg.Go(func() {
			id, err := s.NextAuthGeneration()
			if err != nil {
				t.Error(err)
			}
			ids[i] = id
		})
	}
	wg.Wait()
	slices.Sort(ids)
	for i, id := range ids {
		if id != uint64(i+1) {
			t.Fatalf("allocation: %v", ids)
		}
	}
	data, err := io.ReadAll(old)
	if err != nil || !bytes.Contains(data, []byte(`"value":0,`)) {
		t.Fatalf("prior inode changed: %s %v", data, err)
	}
	for i := 1; i <= 3; i++ {
		s = reopenRing(t, root, s)
		if id, err := s.NextAuthGeneration(); err != nil || id != uint64(len(ids)+i) {
			t.Fatalf("restart: %d %v", id, err)
		}
	}
}

func TestRingStateCorruption(t *testing.T) {
	var empty RingAuthorizationState
	for _, r := range empty.records() {
		for _, op := range []string{"missing", "damaged"} {
			t.Run(r.name+"/"+op, func(t *testing.T) {
				_, root, s := newRingState(t)
				var err error
				if op == "missing" {
					err = s.root.RemoveFile(r.name)
				} else {
					err = s.root.WriteFileAtomic(r.name, []byte("{}"), PrivateFileMode)
				}
				if err != nil {
					t.Fatal(err)
				}
				if id, err := s.NextAuthGeneration(); id != 0 || !errors.Is(err, ErrRingStateUnsafe) {
					t.Fatalf("generation: %d %v", id, err)
				}
				if snap, err := s.Snapshot(); !errors.Is(err, ErrRingStateUnsafe) || !snap.Lockdown.Active {
					t.Fatalf("snapshot: %+v %v", snap, err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := OpenRingState(root); !errors.Is(err, ErrRingStateUnsafe) {
					t.Fatalf("reopen: %v", err)
				}
				if _, err := InitializeRingState(root); !errors.Is(err, fs.ErrExist) {
					t.Fatalf("reinit: %v", err)
				}
			})
		}
	}
}

func TestRingStateInvalidFiles(t *testing.T) {
	for _, op := range []string{"directory", "permissions", "symlink", "hardlink", "digit", "swap", "trailing"} {
		t.Run(op, func(t *testing.T) {
			p, root, s := newRingState(t)
			file := filepath.Join(p.RingStateDir(), ringGeneration)
			other := filepath.Join(p.RingStateDir(), ringManualStop)
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			switch op {
			case "directory":
				err = os.Chmod(p.RingStateDir(), 0755)
			case "permissions":
				err = os.Chmod(file, 0644)
			case "symlink":
				if err = os.Remove(file); err == nil {
					err = os.Symlink(other, file)
				}
			case "hardlink":
				err = os.Link(file, file+".link")
			case "digit":
				err = os.WriteFile(file, bytes.Replace(raw, []byte(`"value":0`), []byte(`"value":9`), 1), 0600)
			case "swap":
				err = os.Rename(other, filepath.Join(p.RingStateDir(), ringLockdown))
			case "trailing":
				err = os.WriteFile(file, append(raw, []byte("{}")...), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenRingState(root); !errors.Is(err, ErrRingStateUnsafe) {
				t.Fatalf("reopen: %v", err)
			}
		})
	}
}

func TestRingStateOverflow(t *testing.T) {
	_, root, s := newRingState(t)
	if err := s.write(ringRecord{ringGeneration, uint64(math.MaxUint64 - 1)}); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	if id, err := s.NextAuthGeneration(); err != nil || id != math.MaxUint64 {
		t.Fatalf("last: %d %v", id, err)
	}
	for range 2 {
		s = reopenRing(t, root, s)
		if id, err := s.NextAuthGeneration(); id != 0 || !errors.Is(err, ErrRingStateUnsafe) {
			t.Fatalf("overflow: %d %v", id, err)
		}
	}
}

func TestRingStateDirectorySyncFailure(t *testing.T) {
	injected := errors.New("injected fsync failure")
	at := time.Unix(123, 0)
	for _, op := range []string{"generation", "lockdown", "unlock", "suppression"} {
		t.Run(op, func(t *testing.T) {
			_, root, s := newRingState(t)
			if op == "unlock" {
				if err := s.SetLockdown("operator", at); err != nil {
					t.Fatal(err)
				}
			}
			s.root.syncDir = func(int) error { return injected }
			var err error
			switch op {
			case "generation":
				var id uint64
				id, err = s.NextAuthGeneration()
				if id != 0 {
					t.Fatal("issued an unconfirmed generation")
				}
			case "lockdown":
				err = s.SetLockdown("operator", at)
				var detail *RingStateError
				if !errors.As(err, &detail) || detail.Code != "lockdown_not_durable" {
					t.Fatalf("lockdown: %v", err)
				}
			case "unlock":
				err = s.Unlock(at)
			case "suppression":
				err = s.SetSuppression("window", at)
			}
			var syncErr *ErrDirSyncUnconfirmed
			if !errors.Is(err, injected) || !errors.As(err, &syncErr) {
				t.Fatalf("durability: %v", err)
			}
			if id, err := s.NextAuthGeneration(); id != 0 || !errors.Is(err, ErrRingStateUnsafe) {
				t.Fatalf("unfenced: %d %v", id, err)
			}
			s = reopenRing(t, root, s)
			snap, err := s.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if op == "unlock" && (!snap.Lockdown.Active || !snap.ManualStop.Active) {
				t.Fatalf("unlock ordering: %+v", snap)
			}
			if op == "generation" {
				if id, err := s.NextAuthGeneration(); id != 2 || err != nil {
					t.Fatalf("reused failed generation: %d %v", id, err)
				}
			}
		})
	}
}

func TestRingBindingTemplateArmedPersistenceAndCompatibility(t *testing.T) {
	_, root, s := newRingState(t)
	binding := RingTailnetBinding{
		TailnetID:      "tn-compat",
		MagicDNSSuffix: "compat.ts.net",
		StableID:       "n-compat",
		NodeKeyHash:    SHA256Hex([]byte("compat-node")),
		IdentityMode:   "persistent",
	}

	// 1. Old canonical binding.json without template_armed / armed_template opens cleanly.
	legacyRaw := []byte(`{"tailnet_id":"tn-compat","magic_dns_suffix":"compat.ts.net","node_key_hash":"` + binding.NodeKeyHash + `","stable_id":"n-compat","identity_mode":"persistent"}`)
	legacyChecksum := SHA256Hex(append([]byte(ringBinding+"\n"), legacyRaw...))
	legacyFile := []byte(`{"value":` + string(legacyRaw) + `,"sha256":"` + legacyChecksum + `"}`)
	if err := s.root.WriteFileAtomic(ringBinding, legacyFile, PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("reopen legacy binding.json: %v", err)
	}
	if !snap.Binding.SameIdentity(binding) || snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil {
		t.Fatalf("legacy binding mismatch: %+v", snap.Binding)
	}

	// 2. Validation invariants on TemplateArmed / ArmedTemplate pairing.
	invalidArmed := binding
	invalidArmed.TemplateArmed = true
	if invalidArmed.Valid() {
		t.Fatal("accepted TemplateArmed=true with nil ArmedTemplate")
	}
	invalidUnarmed := binding
	invalidUnarmed.ArmedTemplate = &RingArmedTemplate{Timezone: "UTC", Outbound: true}
	if invalidUnarmed.Valid() {
		t.Fatal("accepted TemplateArmed=false with non-nil ArmedTemplate")
	}

	// 3. New binding always starts disarmed even if caller supplies armed fields.
	if err := s.ClearTailnetAfterLogout(binding); err != nil {
		t.Fatal(err)
	}
	preArmed := binding
	preArmed.TemplateArmed = true
	preArmed.ArmedTemplate = &RingArmedTemplate{Timezone: "UTC", Outbound: true}
	if err := s.BindTailnet(preArmed); err != nil {
		t.Fatal(err)
	}
	snap, err = s.Snapshot()
	if err != nil || snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil {
		t.Fatalf("new binding must default disarmed: %+v %v", snap.Binding, err)
	}

	// 4. ArmTemplate persists across reopen, and idempotent BindTailnet preserves armed state.
	cfgBidirectional := DefaultRingConfig()
	cfgBidirectional.Outbound.Enabled = true
	cfgBidirectional.Inbound.Enabled = true
	scopeA := RingArmedTemplateFromConfig(cfgBidirectional)
	if err := s.ArmTemplate(binding, scopeA); err != nil {
		t.Fatal(err)
	}
	if err := s.BindTailnet(binding); err != nil {
		t.Fatalf("idempotent re-bind failed: %v", err)
	}
	s = reopenRing(t, root, s)
	snap, err = s.Snapshot()
	if err != nil || !snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate == nil || !snap.Binding.ArmedTemplateAllows(cfgBidirectional) {
		t.Fatalf("armed template lost across reopen: %+v %v", snap.Binding, err)
	}

	// 5. AllowsConfig subset semantics (continuous -> windowed any timezone, windowed timezone & 10080-min mask).
	cfgOutbound := DefaultRingConfig()
	cfgOutbound.Outbound.Enabled = true
	cfgOutboundWindowNY := DefaultRingConfig()
	cfgOutboundWindowNY.Schedule.Timezone = "America/New_York"
	cfgOutboundWindowNY.Schedule.Windows = []RingWindow{{ID: "ny", Days: []string{"mon", "tue"}, Start: "09:00", End: "17:00", Outbound: true}}
	cfgRelay := DefaultRingConfig()
	cfgRelay.Relay.Enabled = true
	if !snap.Binding.ArmedTemplateAllows(cfgOutbound) {
		t.Fatal("bidirectional continuous ceiling should allow outbound-only")
	}
	if !snap.Binding.ArmedTemplateAllows(cfgOutboundWindowNY) {
		t.Fatal("bidirectional continuous ceiling should allow windowed outbound in any timezone")
	}
	if snap.Binding.ArmedTemplateAllows(cfgRelay) {
		t.Fatal("bidirectional continuous ceiling must reject relay")
	}

	// 6. Monotone tightening via ReconcileArmedTemplate: A -> B shrinks; B -> A disarms!
	if err := s.ReconcileArmedTemplate(cfgOutbound); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	snap, err = s.Snapshot()
	if err != nil || !snap.Binding.TemplateArmed || !snap.Binding.ArmedTemplateAllows(cfgOutbound) || snap.Binding.ArmedTemplateAllows(cfgBidirectional) {
		t.Fatalf("tightening did not shrink ceiling: %+v %v", snap.Binding, err)
	}
	// Re-expansion A -> B -> A must disarm!
	if err := s.ReconcileArmedTemplate(cfgBidirectional); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	snap, err = s.Snapshot()
	if err != nil || snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil {
		t.Fatalf("A->B->A re-expansion did not disarm: %+v %v", snap.Binding, err)
	}

	// 7. Windowed ceiling checks: timezone change, narrower window, full 10,080-minute coverage.
	cfgWinA := DefaultRingConfig()
	cfgWinA.Schedule.Timezone = "UTC"
	cfgWinA.Schedule.Windows = []RingWindow{{ID: "w1", Days: []string{"mon", "tue"}, Start: "09:00", End: "17:00", Outbound: true}}
	cfgWinB := DefaultRingConfig()
	cfgWinB.Schedule.Timezone = "UTC"
	cfgWinB.Schedule.Windows = []RingWindow{{ID: "w1", Days: []string{"mon"}, Start: "10:00", End: "12:00", Outbound: true}}
	cfgWinTZ := DefaultRingConfig()
	cfgWinTZ.Schedule.Timezone = "America/New_York"
	cfgWinTZ.Schedule.Windows = []RingWindow{{ID: "w1", Days: []string{"mon"}, Start: "10:00", End: "12:00", Outbound: true}}
	if err := s.ArmTemplate(binding, RingArmedTemplateFromConfig(cfgWinA)); err != nil {
		t.Fatal(err)
	}
	snap, _ = s.Snapshot()
	if !snap.Binding.ArmedTemplateAllows(cfgWinB) {
		t.Fatal("windowed ceiling rejected narrower window")
	}
	if snap.Binding.ArmedTemplateAllows(cfgWinTZ) {
		t.Fatal("windowed ceiling allowed timezone change")
	}
	if snap.Binding.ArmedTemplateAllows(cfgOutbound) {
		t.Fatal("partial windowed ceiling allowed continuous root")
	}
	// Monotone windowed tightening A -> B -> A.
	if err := s.ReconcileArmedTemplate(cfgWinB); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileArmedTemplate(cfgWinA); err != nil {
		t.Fatal(err)
	}
	if snap, _ = s.Snapshot(); snap.Binding.TemplateArmed {
		t.Fatal("windowed A->B->A re-expansion did not disarm")
	}
	// Full 7x24 windowed ceiling covering all 10,080 minutes allows matching continuous root.
	fullWeek := RingArmedTemplate{
		Timezone: "UTC",
		Windows: []RingArmedWindow{
			{Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, Start: "00:00", End: "12:00", Outbound: true},
			{Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, Start: "12:00", End: "00:00", Outbound: true},
		},
	}
	if !fullWeek.AllowsConfig(cfgOutbound) {
		t.Fatal("10080-minute full coverage windowed ceiling should allow matching continuous root")
	}
	if fullWeek.AllowsConfig(cfgBidirectional) {
		t.Fatal("10080-minute outbound-only ceiling must reject inbound")
	}

	// 8. ReconcileArmedTemplate to empty template disarms, DisarmTemplate works, ClearTailnetAfterLogout clears armed state.
	if err := s.ArmTemplate(binding, scopeA); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileArmedTemplate(DefaultRingConfig()); err != nil {
		t.Fatal(err)
	}
	if snap, _ = s.Snapshot(); snap.Binding.TemplateArmed {
		t.Fatal("reconciling to empty template did not disarm")
	}
	if err := s.ArmTemplate(binding, scopeA); err != nil {
		t.Fatal(err)
	}
	if err := s.DisarmTemplate(); err != nil {
		t.Fatal(err)
	}
	if snap, _ = s.Snapshot(); snap.Binding.TemplateArmed || !snap.Binding.SameIdentity(binding) {
		t.Fatalf("DisarmTemplate unexpected state: %+v", snap.Binding)
	}
	if err := s.ArmTemplate(binding, scopeA); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearTailnetAfterLogout(binding.Identity()); err != nil {
		t.Fatalf("ClearTailnetAfterLogout with identity failed: %v", err)
	}
	s = reopenRing(t, root, s)
	if snap, err = s.Snapshot(); err != nil || snap.Binding != (RingTailnetBinding{}) {
		t.Fatalf("ClearTailnetAfterLogout left armed binding: %+v %v", snap.Binding, err)
	}
}

func TestRingStateUnlockPreservesPreSleepReason(t *testing.T) {
	_, root, s := newRingState(t)

	preAt := time.Date(2027, 1, 4, 9, 30, 0, 0, time.UTC)
	if err := s.SetManualStop(RingStop{Active: true, RecordedAt: preAt, Reason: "pre_sleep"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLockdown("lockdown", preAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	unlockAt := preAt.Add(2 * time.Minute)
	if err := s.Unlock(unlockAt); err != nil {
		t.Fatal(err)
	}
	s = reopenRing(t, root, s)
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Lockdown.Active {
		t.Fatalf("Lockdown still active after Unlock: %+v", snap.Lockdown)
	}
	if !snap.ManualStop.Active || snap.ManualStop.Reason != "pre_sleep" {
		t.Fatalf("Unlock overwrote pre_sleep ManualStop: %+v", snap.ManualStop)
	}
}
