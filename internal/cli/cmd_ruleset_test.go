package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitOpsRuleSetCLI(t *testing.T) {
	home := t.TempDir()
	f := us3NewCLI(t, home)

	subPath := filepath.Join(home, "sub-a.yaml")
	subRaw, err := os.ReadFile("../../testdata/fixtures/v1/sub-a.yaml")
	opsMust(t, err)
	opsMust(t, os.WriteFile(subPath, subRaw, store.PrivateFileMode))
	f.call(0, "sub", "add", "sub-a", "--file", subPath)
	f.call(0, "pool", "add", "hk-auto", "--sub", "sub-a", "--include", "HK")
	f.call(0, "route", "add", "main", "--type", "rule-routed", "--port", "27890", "--rule-mode", "rules", "--default-target", "DIRECT")

	rsFile := filepath.Join(home, "ai.yaml")
	opsMust(t, os.WriteFile(rsFile, []byte("payload:\n  - DOMAIN-SUFFIX,openai.com,DIRECT\n  - PROCESS-NAME,ignored\n"), store.PrivateFileMode))
	mrsFile := filepath.Join(home, "ads.mrs")
	opsMust(t, os.WriteFile(mrsFile, append([]byte{0x28, 0xb5, 0x2f, 0xfd}, []byte("mock-mrs")...), store.PrivateFileMode))

	addOut, _ := f.call(0, "policy", "ruleset", "add", "ai", "--behavior", "classical", "--format", "yaml", "--file", rsFile)
	if !strings.Contains(addOut, "Added ruleset ai") {
		t.Fatalf("unexpected ruleset add output: %s", addOut)
	}
	f.call(0, "policy", "ruleset", "add", "ads-mrs", "--behavior", "domain", "--format", "mrs", "--file", mrsFile)

	listOut, _ := f.call(0, "policy", "ruleset", "list")
	for _, want := range []string{"ai", "classical", "yaml", "ads-mrs", "mrs"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("ruleset list missing %q:\n%s", want, listOut)
		}
	}
	showOut, _ := f.call(0, "policy", "ruleset", "show", "ai")
	if !strings.Contains(showOut, "Rules: 1 (skipped: 1)") {
		t.Fatalf("ruleset show missing counts:\n%s", showOut)
	}

	// Bind both rulesets to ordered rules and verify policy test.
	f.call(0, "policy", "rule", "add", "--type", "ruleset", "--target", "REJECT", "ads-mrs")
	f.call(0, "policy", "rule", "add", "--type", "ruleset", "--target", "hk-auto", "ai")
	testOut, _ := f.call(0, "policy", "test", "api.openai.com", "--route", "main")
	if !strings.Contains(testOut, "hk-auto") || !strings.Contains(testOut, "ads-mrs") {
		t.Fatalf("expected policy test to resolve hk-auto and disclose uninspected ads-mrs:\n%s", testOut)
	}

	// Refresh --all works.
	refOut, _ := f.call(0, "policy", "ruleset", "refresh", "--all")
	if !strings.Contains(refOut, "ai: status=ok") || !strings.Contains(refOut, "ads-mrs: status=ok") {
		t.Fatalf("unexpected ruleset refresh --all output:\n%s", refOut)
	}

	// Removal guard blocks removing referenced ruleset.
	f.call(ExitValidation, "policy", "ruleset", "remove", "ai")
	f.call(0, "policy", "rule", "remove", "2")
	f.call(0, "policy", "rule", "remove", "1")
	f.call(0, "policy", "ruleset", "remove", "ai")
	f.call(0, "policy", "ruleset", "remove", "ads-mrs")

	// Offline breaker list renders active tripped breaker cleanly.
	breakerState := store.BreakerState{
		Breakers: map[string]store.ActiveBreaker{
			"pool:hk-auto": {
				Target: "pool:hk-auto", ScopeKind: "pool", ScopeName: "hk-auto", Reason: "burst_upload",
				WindowBytes: 50 << 20, TopDomains: []store.BreakerEvidence{{Key: "leak.example", TotalBytes: 40 << 20}},
			},
		},
	}
	opsMust(t, store.WriteBreakers(f.stateRoot(), breakerState))
	bOut, _ := f.call(0, "breaker", "list", "--offline")
	if !strings.Contains(bOut, "pool:hk-auto") || !strings.Contains(bOut, "burst_upload") || !strings.Contains(bOut, "leak.example") {
		t.Fatalf("unexpected breaker list --offline output:\n%s", bOut)
	}
}
