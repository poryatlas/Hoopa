package policy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitPolicyRuleSetPhaseAAndMRS(t *testing.T) {
	// Domain text & YAML parsing.
	domText := []byte("# comment\n+.openai.com\n.anthropic.com\napi.github.com\n*.wildcard.invalid\nnot a domain\n")
	rules, skipped, err := ParseRuleSetTextOrYAML("domain", "text", domText)
	if err != nil {
		t.Fatalf("ParseRuleSetTextOrYAML domain text failed: %v", err)
	}
	if skipped != 2 || len(rules) != 3 {
		t.Fatalf("expected 3 rules, 2 skipped; got rules=%v skipped=%d", rules, skipped)
	}
	wantDom := []Rule{
		{Type: "domain", Value: "api.github.com"},
		{Type: "domain_suffix", Value: "anthropic.com"},
		{Type: "domain_suffix", Value: "openai.com"},
	}
	if !slices.Equal(rules, wantDom) {
		t.Fatalf("domain rules mismatch:\n got: %+v\nwant: %+v", rules, wantDom)
	}

	// IPCIDR YAML parsing.
	ipYAML := []byte("payload:\n  - 1.1.1.0/24\n  - 2606:4700::/32\n  - bad-cidr\n")
	ipRules, ipSkipped, err := ParseRuleSetTextOrYAML("ipcidr", "yaml", ipYAML)
	if err != nil || ipSkipped != 1 || len(ipRules) != 2 {
		t.Fatalf("unexpected ipcidr parse: rules=%+v skipped=%d err=%v", ipRules, ipSkipped, err)
	}

	// Classical YAML: strips third-party targets, skips unsupported types, fails closed on 0 valid rules.
	classicalYAML := []byte(`payload:
  - DOMAIN-SUFFIX,ads.example,DIRECT
  - DOMAIN-KEYWORD,telemetry,PROXY
  - IP-CIDR,10.0.0.0/8,PROXY,no-resolve
  - GEOSITE,category-ads-all
  - PROCESS-NAME,curl
  - USER-AGENT,*Bot*
  - URL-REGEX,^https://foo
  - MATCH,DIRECT
`)
	cRules, cSkipped, err := ParseRuleSetTextOrYAML("classical", "yaml", classicalYAML)
	if err != nil {
		t.Fatalf("classical parse failed: %v", err)
	}
	if cSkipped != 4 || len(cRules) != 4 {
		t.Fatalf("expected 4 classical rules and 4 skipped, got rules=%+v skipped=%d", cRules, cSkipped)
	}

	// Fail closed on 0 valid rules.
	if _, _, err := ParseRuleSetTextOrYAML("classical", "text", []byte("PROCESS-NAME,curl\nUSER-AGENT,x\n")); err == nil {
		t.Fatalf("expected 0-valid-rules classical ruleset to fail closed")
	}

	// Binary .mrs validation: Zstd magic required; HTML/text rejected.
	validMRS := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, []byte("mock-mrs-body")...)
	if err := ValidateMRSBlob(validMRS); err != nil {
		t.Fatalf("valid Zstd .mrs failed validation: %v", err)
	}
	if err := ValidateMRSBlob([]byte("<html>502 Bad Gateway</html>")); err == nil {
		t.Fatalf("HTML page must be rejected as .mrs")
	}

	// Manager lifecycle: add, refresh, failure preserves valid cache, reference guard on remove.
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := Manager{Fetcher: route.Fetcher{Paths: paths}}
	srcFile := filepath.Join(t.TempDir(), "ads.yaml")
	if err := os.WriteFile(srcFile, classicalYAML, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	view, err := mgr.AddRuleSet(context.Background(), RuleSetConfig{
		Name: "ads", Behavior: "classical", Format: "yaml", SourceFile: srcFile,
	}, true)
	if err != nil {
		t.Fatalf("AddRuleSet failed: %v", err)
	}
	if !view.Cache.HasValidCache || view.Cache.RuleCount != 4 || view.Cache.SkippedRules != 4 {
		t.Fatalf("unexpected ruleset cache view: %+v", view.Cache)
	}
	origSHA := view.Cache.LastValidSHA256

	// Overwrite source file with invalid content -> refresh fails AND preserves prior valid cache!
	if err := os.WriteFile(srcFile, []byte("payload:\n  - PROCESS-NAME,only-unsupported\n"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RefreshRuleSet(context.Background(), "ads", store.FetchConfig{}); err == nil {
		t.Fatalf("expected invalid ruleset refresh to fail")
	}
	afterFail, err := mgr.GetRuleSet("ads")
	if err != nil {
		t.Fatal(err)
	}
	if !afterFail.Cache.HasValidCache || afterFail.Cache.LastValidSHA256 != origSHA || afterFail.Cache.LastStatus != "refresh_failed" {
		t.Fatalf("expected prior valid cache preserved after failed refresh, got %+v", afterFail.Cache)
	}

	// Reference guard: add ordered rule using ruleset -> RemoveRuleSet must fail.
	if _, err := mgr.AddOrderedRule(PolicyRule{Type: "ruleset", Value: "ads", Target: "REJECT"}, 0); err != nil {
		t.Fatalf("AddOrderedRule ruleset failed: %v", err)
	}
	if err := mgr.RemoveRuleSet("ads"); err == nil || !strings.Contains(err.Error(), "referenced") {
		t.Fatalf("expected RemoveRuleSet reference guard error, got %v", err)
	}
	if _, _, err := mgr.RemoveOrderedRule(1); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RemoveRuleSet("ads"); err != nil {
		t.Fatalf("RemoveRuleSet after clearing rule failed: %v", err)
	}
}
