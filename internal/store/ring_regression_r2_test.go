package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRegressionR2_A_P1_1_DisarmedBindAndRefresh(t *testing.T) {
	root, err := OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s, err := InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	orig := RingTailnetBinding{
		TailnetID:      "tn-r2",
		MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash:    SHA256Hex([]byte("key-v1")),
		StableID:       "node-1",
		IdentityMode:   "persistent",
	}
	cfgA, err := DecodeRingConfig([]byte("schema_version: v2\nmode: bidirectional\n"))
	if err != nil {
		t.Fatal(err)
	}
	scopeA := RingArmedTemplateFromConfig(cfgA)

	if err := s.BindTailnet(orig); err != nil {
		t.Fatal(err)
	}
	if err := s.ArmTemplate(orig, scopeA, 1); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot()
	if err != nil || !snap.Binding.TemplateArmed || snap.Binding.ArmedCommitRevision != 1 {
		t.Fatalf("expected armed binding at rev 1, got %+v err=%v", snap.Binding, err)
	}

	// Same-identity BindTailnetDisarmed atomically clears TemplateArmed, ArmedTemplate, and ArmedCommitRevision.
	if err := s.BindTailnetDisarmed(orig); err != nil {
		t.Fatalf("BindTailnetDisarmed same identity failed: %v", err)
	}
	snap, err = s.Snapshot()
	if err != nil || snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil || snap.Binding.ArmedCommitRevision != 0 {
		t.Fatalf("BindTailnetDisarmed did not clear armed state: %+v err=%v", snap.Binding, err)
	}
	if !snap.Binding.SameIdentity(orig) {
		t.Fatalf("BindTailnetDisarmed altered identity: got=%+v want=%+v", snap.Binding, orig)
	}

	// Re-arm and verify RefreshTailnetKeyDisarmed atomically rotates NodeKeyHash AND clears armed state.
	if err := s.ArmTemplate(orig, scopeA, 2); err != nil {
		t.Fatal(err)
	}
	rotated := orig
	rotated.NodeKeyHash = SHA256Hex([]byte("key-v2"))
	if err := s.RefreshTailnetKeyDisarmed(orig, rotated); err != nil {
		t.Fatalf("RefreshTailnetKeyDisarmed failed: %v", err)
	}
	snap, err = s.Snapshot()
	if err != nil || snap.Binding.NodeKeyHash != rotated.NodeKeyHash ||
		snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil || snap.Binding.ArmedCommitRevision != 0 {
		t.Fatalf("RefreshTailnetKeyDisarmed unexpected binding: %+v err=%v", snap.Binding, err)
	}

	// Reopen from disk to confirm durability.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	snap2, err := reopened.Snapshot()
	if err != nil || !snap2.Binding.Equal(snap.Binding) || snap2.Binding.TemplateArmed || snap2.Binding.ArmedCommitRevision != 0 {
		t.Fatalf("reopened binding mismatch: %+v err=%v", snap2.Binding, err)
	}
}

func TestRegressionR2_A_P1_2_ArmedCommitRevisionStoreContract(t *testing.T) {
	root, err := OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s, err := InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := RingTailnetBinding{
		TailnetID:      "tn-r2",
		MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash:    SHA256Hex([]byte("key-rev")),
		StableID:       "node-rev",
		IdentityMode:   "persistent",
	}
	rawBefore, err := CanonicalJSON(base.Identity())
	if err != nil {
		t.Fatal(err)
	}
	digestBefore := SHA256Hex(rawBefore)

	if err := s.BindTailnet(base); err != nil {
		t.Fatal(err)
	}
	cfgA, _ := DecodeRingConfig([]byte("schema_version: v2\nmode: bidirectional\n"))
	cfgB, _ := DecodeRingConfig([]byte("schema_version: v2\nmode: outbound-only\n"))

	if err := s.ArmTemplate(base, RingArmedTemplateFromConfig(cfgA), 1); err != nil {
		t.Fatal(err)
	}
	snap1, err := s.Snapshot()
	if err != nil || snap1.Binding.ArmedCommitRevision != 1 || !snap1.Binding.TemplateArmed {
		t.Fatalf("expected rev 1 armed: %+v err=%v", snap1.Binding, err)
	}

	// Identity() must strip ArmedCommitRevision so ringBindingDigest never changes.
	rawArmed, err := CanonicalJSON(snap1.Binding.Identity())
	if err != nil {
		t.Fatal(err)
	}
	if SHA256Hex(rawArmed) != digestBefore {
		t.Fatalf("ArmedCommitRevision changed identity digest: %s != %s", SHA256Hex(rawArmed), digestBefore)
	}

	// Equal() distinguishes ArmedCommitRevision, and Valid() rejects non-zero rev when disarmed.
	otherRev := snap1.Binding.Clone()
	otherRev.ArmedCommitRevision = 2
	if snap1.Binding.Equal(otherRev) {
		t.Fatal("Equal() ignored ArmedCommitRevision difference")
	}
	badDisarmed := base
	badDisarmed.ArmedCommitRevision = 1
	if badDisarmed.Valid() {
		t.Fatal("Valid() accepted ArmedCommitRevision != 0 while TemplateArmed=false")
	}

	// ReconcileArmedTemplate(cfgB, 2) shrinks ceiling and advances ArmedCommitRevision to 2 atomically.
	if err := s.ReconcileArmedTemplate(cfgB, 2); err != nil {
		t.Fatal(err)
	}
	snap2, err := s.Snapshot()
	if err != nil || !snap2.Binding.TemplateArmed || snap2.Binding.ArmedCommitRevision != 2 ||
		!snap2.Binding.ArmedTemplateAllows(cfgB) || snap2.Binding.ArmedTemplateAllows(cfgA) {
		t.Fatalf("ReconcileArmedTemplate shrink failed: %+v err=%v", snap2.Binding, err)
	}

	// ReconcileArmedTemplate(cfgA, 3) expands past ceiling B -> disarms and clears ArmedCommitRevision to 0.
	if err := s.ReconcileArmedTemplate(cfgA, 3); err != nil {
		t.Fatal(err)
	}
	snap3, err := s.Snapshot()
	if err != nil || snap3.Binding.TemplateArmed || snap3.Binding.ArmedTemplate != nil || snap3.Binding.ArmedCommitRevision != 0 {
		t.Fatalf("ReconcileArmedTemplate expansion did not disarm cleanly: %+v err=%v", snap3.Binding, err)
	}
}

func TestRegressionR2_A_P1_5_TightenLimitsMonotone(t *testing.T) {
	root, err := OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s, err := InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	boot0 := int64(100 * time.Second)
	initial := RingLimits{
		Session: RingSessionLimit{
			RingTimeLimit: RingTimeLimit{
				IssuedAt:       t0,
				Deadline:       t0.Add(48 * time.Hour),
				BootID:         "boot-A",
				BootDeadlineNS: boot0 + int64(48*time.Hour),
			},
			Outbound: true,
		},
	}
	saved, err := s.SaveLimits(RingLimits{}, initial)
	if err != nil {
		t.Fatal(err)
	}

	// Monotone tightening to 20h succeeds.
	tight := saved.Clone()
	tight.Session.Deadline = t0.Add(20 * time.Hour)
	tight.Session.BootDeadlineNS = boot0 + int64(20*time.Hour)
	tightened, err := s.TightenLimits(saved, tight)
	if err != nil {
		t.Fatalf("TightenLimits monotone tighten failed: %v", err)
	}

	// Relaxing UTC deadline back to 48h must be rejected.
	relaxUTC := tightened.Clone()
	relaxUTC.Session.Deadline = t0.Add(48 * time.Hour)
	if _, err := s.TightenLimits(tightened, relaxUTC); err == nil {
		t.Fatal("TightenLimits accepted relaxed UTC deadline")
	}

	// Relaxing same-boot BootDeadlineNS must be rejected.
	relaxBoot := tightened.Clone()
	relaxBoot.Session.BootDeadlineNS = boot0 + int64(25*time.Hour)
	if _, err := s.TightenLimits(tightened, relaxBoot); err == nil {
		t.Fatal("TightenLimits accepted relaxed BootDeadlineNS")
	}

	// Widening session capability mask must be rejected.
	widenCap := tightened.Clone()
	widenCap.Session.Inbound = true
	if _, err := s.TightenLimits(tightened, widenCap); err == nil {
		t.Fatal("TightenLimits accepted widened session capability mask")
	}
}

func TestRegressionR2_A_P2_10_RingServiceRevocationsVersioned(t *testing.T) {
	legacyYAML := `schema_version: v2
mode: inbound-only
schedule:
  max_session: 12h
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone], resume: when-authorized}
    api: {protocol: https, port: 8443, target: "127.0.0.1:3774", allow_peers: [phone], resume: when-authorized}
`
	raisedYAML := `schema_version: v2
mode: inbound-only
schedule:
  max_session: 24h
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone], resume: when-authorized}
    api: {protocol: https, port: 8443, target: "127.0.0.1:3774", allow_peers: [phone], resume: when-authorized}
`
	legacyCfg, err := DecodeRingConfig([]byte(legacyYAML))
	if err != nil {
		t.Fatal(err)
	}
	raisedCfg, err := DecodeRingConfig([]byte(raisedYAML))
	if err != nil {
		t.Fatal(err)
	}
	approvals := map[string]RingApproval{
		"web": {
			Revision:       1,
			ID:             "0123456789abcdef0123456789abcdef",
			DigestVersion:  0, // legacy v1 approval includes max_session
			PolicyDigest:   RingServiceDigestV1(legacyCfg, "web"),
			IdentityDigest: SHA256Hex([]byte("id")),
			TargetProof:    SHA256Hex([]byte("proof-web")),
			Resume:         "when-authorized",
		},
		"api": {
			Revision:       2,
			ID:             "fedcba9876543210fedcba9876543210",
			DigestVersion:  2, // v2 approval excludes max_session
			PolicyDigest:   RingServiceDigestV2(legacyCfg, "api"),
			IdentityDigest: SHA256Hex([]byte("id")),
			TargetProof:    SHA256Hex([]byte("proof-api")),
			Resume:         "when-authorized",
		},
	}

	got := RingServiceRevocations(approvals, raisedCfg)
	if len(got) != 1 || got[0] != "web" {
		t.Fatalf("RingServiceRevocations = %v, want [web]", got)
	}
}
