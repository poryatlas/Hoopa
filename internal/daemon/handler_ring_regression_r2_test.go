package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

// A-P2-10: Config preview `requires_revocation` (both live GET /v2/ring/config/plan
// and OfflineRingConfigSummary) must reuse versioned service approval matching so
// legacy v1 approvals are flagged when schedule.max_session changes even after
// config_commit.json already stores v2 service digests.
func TestRegressionR2_A_P2_10_ConfigPreviewRequiresRevocationForLegacyV1Approval(t *testing.T) {
	const legacyYAML = `schema_version: v2
mode: inbound-only
schedule:
  max_session: 12h
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone], resume: when-authorized}
    api: {protocol: https, port: 8443, target: "127.0.0.1:3774", allow_peers: [phone], resume: when-authorized}
`
	const raisedYAML = `schema_version: v2
mode: inbound-only
schedule:
  max_session: 24h
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone], resume: when-authorized}
    api: {protocol: https, port: 8443, target: "127.0.0.1:3774", allow_peers: [phone], resume: when-authorized}
`
	s, cfgRoot, _ := inboundOnlyServer(t)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(legacyYAML), store.PrivateFileMode))

	// Commit legacyYAML so config_commit.json stores v2 service digests.
	planResp := s.ringConfigPlan(t.Context())
	plan0 := configPlanReply(t, planResp)
	applyResp := s.ringConfigApply(t.Context(), plan0.Desired, *plan0.Revision)
	if applyResp.status != http.StatusOK {
		t.Fatalf("initial ring config apply failed: %d %s", applyResp.status, applyResp.body)
	}

	legacyCfg, err := store.DecodeRingConfig([]byte(legacyYAML))
	us1Must(t, err)
	raisedCfg, err := store.DecodeRingConfig([]byte(raisedYAML))
	us1Must(t, err)

	// Persist a legacy v1 approval for "web" (DigestVersion=0) and a v2 approval for "api" (DigestVersion=2).
	svcState := store.RingServiceState{
		Version:  1,
		Revision: 2,
		Approvals: map[string]store.RingApproval{
			"web": {
				Revision:       1,
				ID:             "0123456789abcdef0123456789abcdef",
				DigestVersion:  0,
				PolicyDigest:   store.RingServiceDigestV1(legacyCfg, "web"),
				IdentityDigest: store.SHA256Hex([]byte("id")),
				TargetProof:    store.SHA256Hex([]byte("proof-web")),
				Resume:         "when-authorized",
			},
			"api": {
				Revision:       2,
				ID:             "fedcba9876543210fedcba9876543210",
				DigestVersion:  2,
				PolicyDigest:   store.RingServiceDigestV2(legacyCfg, "api"),
				IdentityDigest: store.SHA256Hex([]byte("id")),
				TargetProof:    store.SHA256Hex([]byte("proof-api")),
				Resume:         "when-authorized",
			},
		},
	}
	us1Must(t, store.SaveRingServices(s.state, svcState))

	// Edit ring.yaml ONLY to raise schedule.max_session from 12h -> 24h.
	// v2 service digests in config_commit.json are identical for both services!
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(raisedYAML), store.PrivateFileMode))

	// Live preview via ringConfigPlan MUST report requires_revocation: ["web"] (and NOT "api").
	livePlan := configPlanReply(t, s.ringConfigPlan(t.Context()))
	if len(livePlan.Revoked) != 1 || livePlan.Revoked[0] != "web" {
		t.Fatalf("live config plan requires_revocation = %v, want [web]", livePlan.Revoked)
	}

	// Offline preview via OfflineRingConfigSummary MUST also report requires_revocation: ["web"].
	offline, err := OfflineRingConfigSummary(s.paths, raisedCfg, true)
	us1Must(t, err)
	raw, err := json.Marshal(offline["requires_revocation"])
	us1Must(t, err)
	var offlineRevoked []string
	us1Must(t, json.Unmarshal(raw, &offlineRevoked))
	if len(offlineRevoked) != 1 || offlineRevoked[0] != "web" {
		t.Fatalf("offline config summary requires_revocation = %v, want [web]", offlineRevoked)
	}
}

// A-P1-2 (daemon path): Interrupted CommitRingConfig -> InstallCommittedConfig
// across A -> B -> A must disarm TemplateArmed on daemon restart and never allow
// the stale ceiling A to survive.
func TestRegressionR2_A_P1_2_DaemonInterruptedCommitDisarmsArmedTemplate(t *testing.T) {
	const yamlA = "schema_version: v2\nmode: inbound-only\n"
	const yamlB = `schema_version: v2
mode: inbound-only
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon]
      start: "09:00"
      end: "10:00"
      inbound: true
`
	s, cfgRoot, _ := inboundOnlyServer(t)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(yamlA), store.PrivateFileMode))
	plan0 := configPlanReply(t, s.ringConfigPlan(t.Context()))
	apply0 := s.ringConfigApply(t.Context(), plan0.Desired, *plan0.Revision)
	if apply0.status != http.StatusOK {
		t.Fatalf("commit A failed: %d %s", apply0.status, apply0.body)
	}

	// Bind and arm template A at committed rev 1.
	us1Must(t, s.ring.Shutdown(context.Background()))
	disk, err := store.OpenRingState(s.state)
	us1Must(t, err)
	binding := store.RingTailnetBinding{
		TailnetID:      "tn-r2",
		MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash:    store.SHA256Hex([]byte("key-daemon")),
		StableID:       "self",
		IdentityMode:   "persistent",
	}
	cfgA, err := store.DecodeRingConfig([]byte(yamlA))
	us1Must(t, err)
	us1Must(t, disk.BindTailnet(binding))
	us1Must(t, disk.ArmTemplate(binding, store.RingArmedTemplateFromConfig(cfgA), 1))
	us1Must(t, disk.Close())

	// Commit B directly to config_commit.json (rev 2) simulating crash before InstallCommittedConfig.
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(yamlB), store.PrivateFileMode))
	cfgB, err := store.DecodeRingConfig([]byte(yamlB))
	us1Must(t, err)
	cfgLock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	_, err = cfgLock.CommitRingConfig(s.daemonLock, store.NewRingCommit(cfgB, "", ""), 1, "")
	cfgLock.Close()
	us1Must(t, err)

	// User reverts ring.yaml back to A before daemon restart.
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(yamlA), store.PrivateFileMode))

	// Restart Ring manager: must fail-closed disarm TemplateArmed immediately.
	restarted, err := ring.NewManager(s.paths, s.state, ring.Options{PortReservations: s.ringPortReservations})
	us1Must(t, err)
	s.ring = restarted
	snap := restarted.Snapshot()
	if snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil || snap.Binding.ArmedCommitRevision != 0 {
		t.Fatalf("daemon restart failed to disarm after interrupted A->B->A: %+v", snap.Binding)
	}
}
