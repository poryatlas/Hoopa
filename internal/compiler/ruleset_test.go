package compiler

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func TestUnitCompilerRuleSetsPhaseAAndMRS(t *testing.T) {
	f := newCompilerFixture(t)
	mgr := policy.Manager{Fetcher: route.Fetcher{Paths: f.paths}}

	// Prepare Phase A classical YAML ruleset and Phase B binary .mrs ruleset.
	rsDir := t.TempDir()
	aiPath := filepath.Join(rsDir, "ai.yaml")
	if err := os.WriteFile(aiPath, []byte("payload:\n  - DOMAIN-SUFFIX,openai.com,DIRECT\n  - DOMAIN,claude.ai,REJECT\n  - PROCESS-NAME,ignored\n"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	mrsBytes := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, []byte("mock-binary-mrs-payload")...)
	mrsPath := filepath.Join(rsDir, "ads.mrs")
	if err := os.WriteFile(mrsPath, mrsBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}

	f.write(f.cfg, "pools.yaml", []byte(`schema_version: v1
pools:
  - name: hk-auto
    subscriptions: [sub-a]
    filter:
      include: ["HK"]
    strategy: url-test
`))
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: main
    type: rule-routed
    listen_host: 127.0.0.1
    listen_port: 27890
    rule_mode: rules
    default_target: DIRECT
`))
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist: []
blacklist: []
gfwlist:
  enabled: false
  source_url: ""
  source_file: ""
  fetch:
    mode: direct
`))

	// Phase A only first: verify ZERO rule-providers and ZERO RuleSetDigests (hot-reload compatible!).
	if _, err := mgr.AddRuleSet(context.Background(), policy.RuleSetConfig{
		Name: "ai", Behavior: "classical", Format: "yaml", SourceFile: aiPath,
	}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AddOrderedRule(policy.PolicyRule{Type: "ruleset", Value: "ai", Target: "hk-auto"}, 0); err != nil {
		t.Fatal(err)
	}
	candA := f.mustCompile()
	if len(candA.Manifest.RuleSetDigests) != 0 || strings.Contains(string(candA.YAML), "rule-providers:") {
		t.Fatalf("Phase A text/yaml ruleset must inline without rule-providers; digests=%v", candA.Manifest.RuleSetDigests)
	}
	var docA struct {
		SubRules map[string][]string `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal(candA.YAML, &docA); err != nil {
		t.Fatal(err)
	}
	wantA := []string{
		"DOMAIN,claude.ai,hoopa-pool::hk-auto",
		"DOMAIN-SUFFIX,openai.com,hoopa-pool::hk-auto",
		"MATCH,DIRECT",
	}
	if !slices.Equal(docA.SubRules["hoopa-subrule::main"], wantA) {
		t.Fatalf("Phase A inlined sub-rules mismatch:\n got: %v\nwant: %v", docA.SubRules["hoopa-subrule::main"], wantA)
	}

	// Offline policy test matches Phase A inlined ruleset accurately!
	resA, err := EvaluatePolicy(f.paths, "main", "api.openai.com")
	if err != nil {
		t.Fatal(err)
	}
	if resA.Source != "ruleset:ai" || resA.Target != "hoopa-pool::hk-auto" || len(resA.UninspectedRuleSets) != 0 {
		t.Fatalf("unexpected Phase A policy test result: %+v", resA)
	}

	// Now add Phase B binary .mrs ruleset BEFORE ai rule.
	if _, err := mgr.AddRuleSet(context.Background(), policy.RuleSetConfig{
		Name: "ads-mrs", Behavior: "domain", Format: "mrs", SourceFile: mrsPath,
	}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AddOrderedRule(policy.PolicyRule{Type: "ruleset", Value: "ads-mrs", Target: "REJECT"}, 1); err != nil {
		t.Fatal(err)
	}
	candB := f.mustCompile()
	mrsDigest := store.SHA256Hex(mrsBytes)
	if candB.Manifest.RuleSetDigests["ads-mrs"] != mrsDigest {
		t.Fatalf("expected RuleSetDigests[ads-mrs]=%s, got %v", mrsDigest, candB.Manifest.RuleSetDigests)
	}
	if !slices.Equal(candB.RuleSetBlobs[mrsDigest], mrsBytes) {
		t.Fatalf("expected RuleSetBlobs to carry verified .mrs bytes")
	}
	var docB struct {
		RuleProviders map[string]ruleProvider `yaml:"rule-providers"`
		SubRules      map[string][]string     `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal(candB.YAML, &docB); err != nil {
		t.Fatal(err)
	}
	rp := docB.RuleProviders["hoopa-rs::ads-mrs"]
	if rp.Type != "file" || rp.URL != "" || rp.Interval != 0 || rp.Format != "mrs" || rp.Behavior != "domain" || rp.Path != "./rulesets/"+mrsDigest+".mrs" {
		t.Fatalf("unexpected local file rule-provider: %+v", rp)
	}
	if docB.SubRules["hoopa-subrule::main"][0] != "RULE-SET,hoopa-rs::ads-mrs,REJECT" {
		t.Fatalf("expected RULE-SET entry first, got %v", docB.SubRules["hoopa-subrule::main"])
	}

	// Pin blob + stage snapshot + read snapshot round-trip + Validate with stub exec.
	state := openTestRoot(t, f.paths.StateDir)
	scratch := openTestRoot(t, f.paths.TmpDir)
	if err := store.PinRuleSetBlob(state, mrsDigest, mrsBytes); err != nil {
		t.Fatalf("PinRuleSetBlob failed: %v", err)
	}
	if err := store.StageSnapshot(state, "00000000000000aa", candB.Manifest, candB.YAML); err != nil {
		t.Fatalf("StageSnapshot with .mrs failed: %v", err)
	}
	loaded, err := store.ReadSnapshot(state, candB.Manifest.SnapshotID)
	if err != nil {
		t.Fatalf("ReadSnapshot with .mrs failed: %v", err)
	}
	if !slices.Equal(loaded.RuleSetBlobs[mrsDigest], mrsBytes) {
		t.Fatalf("ReadSnapshot did not restore .mrs blob")
	}
	exe, err := os.Open("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	if err := Validate(context.Background(), scratch, exe, loaded, func(_ context.Context, homeFD, _ *os.File, _ *os.File) ([]byte, error) {
		data, err := store.ReadPinnedRuleSet(homeFD, mrsDigest)
		if err != nil || !slices.Equal(data, mrsBytes) {
			t.Fatalf("staged validation mihomo-home missing pinned .mrs blob: err=%v", err)
		}
		return nil, nil
	}); err != nil {
		t.Fatalf("Validate with .mrs failed: %v", err)
	}

	// Security redline: remote HTTP rule-provider MUST be rejected by checkTopologyWithRuleSets.
	tampered := strings.Replace(string(candB.YAML), "type: file", "type: http\n        url: https://evil.example/ads.mrs", 1)
	if _, err := checkTopologyWithRuleSets([]byte(tampered), candB.Manifest.Routes, candB.Manifest.Pools, candB.Manifest.RuleSetDigests); err == nil {
		t.Fatalf("remote HTTP rule-provider MUST be rejected")
	}

	// Phase B ipcidr .mrs MUST emit ,no-resolve to avoid host DNS leaks.
	ipMRSPath := filepath.Join(rsDir, "cn-ip.mrs")
	if err := os.WriteFile(ipMRSPath, append([]byte{0x28, 0xb5, 0x2f, 0xfd}, []byte("mock-ipcidr-mrs")...), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AddRuleSet(context.Background(), policy.RuleSetConfig{
		Name: "cn-ip", Behavior: "ipcidr", Format: "mrs", SourceFile: ipMRSPath,
	}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AddOrderedRule(policy.PolicyRule{Type: "ruleset", Value: "cn-ip", Target: "DIRECT"}, 2); err != nil {
		t.Fatal(err)
	}
	candIP := f.mustCompile()
	var docIP struct {
		SubRules map[string][]string `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal(candIP.YAML, &docIP); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(docIP.SubRules["hoopa-subrule::main"], "RULE-SET,hoopa-rs::cn-ip,DIRECT,no-resolve") {
		t.Fatalf("expected ipcidr .mrs RULE-SET to emit ,no-resolve, got %v", docIP.SubRules["hoopa-subrule::main"])
	}

	// Offline policy test honestly reports uninspected binary .mrs rulesets!
	resB, err := EvaluatePolicy(f.paths, "main", "api.openai.com")
	if err != nil {
		t.Fatal(err)
	}
	if resB.Source != "ruleset:ai" || !slices.Equal(resB.UninspectedRuleSets, []string{"ads-mrs", "cn-ip"}) || !strings.Contains(resB.Note, "ads-mrs") {
		t.Fatalf("expected honest uninspected .mrs disclosure, got %+v", resB)
	}

	// Behavior mismatch without refresh must fail closed during compile.
	if _, err := mgr.UpdateRuleSet(context.Background(), "cn-ip", policy.RuleSetUpdateOptions{Behavior: "domain"}, false); err != nil {
		t.Fatal(err)
	}
	lock, err := f.paths.LockConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	cache, err := store.OpenRootReadOnly(f.paths.CacheDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	if _, err := Compile(lock, cache, Options{Secret: DryRunSecret}); err == nil {
		t.Fatalf("expected Compile to fail closed when cached ruleset behavior does not match config")
	}
}
