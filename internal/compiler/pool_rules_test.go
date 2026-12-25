package compiler

import (
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func TestUnitCompilerPoolsMultiTargetAndTiers(t *testing.T) {
	f := newCompilerFixture(t)

	// Configure a 3-level Pool DAG + a pure-dispatcher rule-routed entry + a tiered pinned route.
	f.write(f.cfg, "pools.yaml", []byte(`schema_version: v1
pools:
  - name: hk-auto
    subscriptions: [sub-a]
    filter:
      include: ["HK"]
    strategy: url-test
  - name: jp-auto
    subscriptions: [sub-a, sub-b]
    filter:
      include: ["JP"]
    strategy: url-test
  - name: us-ha
    pools: [hk-auto, jp-auto]
    strategy: fallback
  - name: proxy-all
    pools: [us-ha, jp-auto]
    strategy: select
`))
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: main
    type: rule-routed
    listen_host: 127.0.0.1
    listen_port: 27890
    rule_mode: rules
    default_target: proxy-all
  - name: ssh-pin
    type: pinned
    listen_host: 127.0.0.1
    listen_port: 27891
    tiers:
      - subscriptions: [sub-a]
        filter:
          include: ["HK|US"]
      - subscriptions: [sub-b]
`))
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist:
  - type: domain_suffix
    value: internal.local
reject:
  - type: domain_suffix
    value: ads.example
blacklist: []
rules:
  - type: whitelist
    target: DIRECT
  - type: reject
    target: REJECT
  - type: domain_suffix
    value: openai.com
    target: us-ha
  - type: domain_suffix
    value: nicovideo.jp
    target: jp-auto
gfwlist:
  enabled: false
  source_url: ""
  source_file: ""
  fetch:
    mode: direct
`))

	cand := f.mustCompile()

	var doc struct {
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
		SubRules map[string][]string `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal(cand.YAML, &doc); err != nil {
		t.Fatalf("unmarshal compiled YAML: %v", err)
	}
	groups := make(map[string]struct {
		typ     string
		proxies []string
	}, len(doc.ProxyGroups))
	for _, g := range doc.ProxyGroups {
		groups[g.Name] = struct {
			typ     string
			proxies []string
		}{typ: g.Type, proxies: g.Proxies}
	}

	// Pure dispatcher must NOT generate hoopa-route::main.
	if _, exists := groups["hoopa-route::main"]; exists {
		t.Fatalf("pure dispatcher route main should not emit hoopa-route::main")
	}

	// Leaf pool hk-auto: hoopa-pool-auto::hk-auto (url-test) + hoopa-pool::hk-auto (select).
	if g := groups["hoopa-pool-auto::hk-auto"]; g.typ != "url-test" || len(g.proxies) == 0 {
		t.Fatalf("unexpected hoopa-pool-auto::hk-auto: %+v", g)
	}
	if g := groups["hoopa-pool::hk-auto"]; g.typ != "select" || g.proxies[0] != "hoopa-pool-auto::hk-auto" {
		t.Fatalf("unexpected hoopa-pool::hk-auto: %+v", g)
	}
	// Composite fallback pool us-ha: hoopa-pool-auto::us-ha (fallback over child pools) + hoopa-pool::us-ha (select).
	if g := groups["hoopa-pool-auto::us-ha"]; g.typ != "fallback" ||
		!slices.Equal(g.proxies, []string{"hoopa-pool::hk-auto", "hoopa-pool::jp-auto"}) {
		t.Fatalf("unexpected hoopa-pool-auto::us-ha: %+v", g)
	}
	if g := groups["hoopa-pool::us-ha"]; g.typ != "select" ||
		!slices.Equal(g.proxies, []string{"hoopa-pool-auto::us-ha", "hoopa-pool::hk-auto", "hoopa-pool::jp-auto"}) {
		t.Fatalf("unexpected hoopa-pool::us-ha: %+v", g)
	}
	// Composite select pool proxy-all: no auto group, direct select over child pools.
	if _, hasAuto := groups["hoopa-pool-auto::proxy-all"]; hasAuto {
		t.Fatalf("select composite pool proxy-all must not have auto group")
	}
	if g := groups["hoopa-pool::proxy-all"]; g.typ != "select" ||
		!slices.Equal(g.proxies, []string{"hoopa-pool::us-ha", "hoopa-pool::jp-auto"}) {
		t.Fatalf("unexpected hoopa-pool::proxy-all: %+v", g)
	}

	// Tiered pinned route ssh-pin: hoopa-tier::ssh-pin::1/2 (url-test) -> hoopa-auto::ssh-pin (fallback) -> hoopa-route::ssh-pin (select).
	if g := groups["hoopa-tier::ssh-pin::1"]; g.typ != "url-test" || len(g.proxies) == 0 {
		t.Fatalf("unexpected hoopa-tier::ssh-pin::1: %+v", g)
	}
	if g := groups["hoopa-tier::ssh-pin::2"]; g.typ != "url-test" || len(g.proxies) == 0 {
		t.Fatalf("unexpected hoopa-tier::ssh-pin::2: %+v", g)
	}
	if g := groups["hoopa-auto::ssh-pin"]; g.typ != "fallback" ||
		!slices.Equal(g.proxies, []string{"hoopa-tier::ssh-pin::1", "hoopa-tier::ssh-pin::2"}) {
		t.Fatalf("unexpected hoopa-auto::ssh-pin: %+v", g)
	}
	if g := groups["hoopa-route::ssh-pin"]; g.typ != "select" || g.proxies[0] != "hoopa-auto::ssh-pin" {
		t.Fatalf("unexpected hoopa-route::ssh-pin: %+v", g)
	}

	// Sub-rules for main must target DIRECT, REJECT, hoopa-pool::us-ha, hoopa-pool::jp-auto, and MATCH -> hoopa-pool::proxy-all.
	wantSubRules := []string{
		"DOMAIN-SUFFIX,internal.local,DIRECT",
		"DOMAIN-SUFFIX,ads.example,REJECT",
		"DOMAIN-SUFFIX,openai.com,hoopa-pool::us-ha",
		"DOMAIN-SUFFIX,nicovideo.jp,hoopa-pool::jp-auto",
		"MATCH,hoopa-pool::proxy-all",
	}
	if !slices.Equal(doc.SubRules["hoopa-subrule::main"], wantSubRules) {
		t.Fatalf("sub-rules mismatch:\n got: %v\nwant: %v", doc.SubRules["hoopa-subrule::main"], wantSubRules)
	}

	// Manifest and provenance record pools and tiered route metadata.
	if len(cand.Manifest.Pools) != 4 || len(cand.Provenance.Pools) != 4 {
		t.Fatalf("expected 4 manifest & provenance pools, got %d / %d", len(cand.Manifest.Pools), len(cand.Provenance.Pools))
	}
	var sshManifest store.SnapshotRoute
	for _, r := range cand.Manifest.Routes {
		if r.Name == "ssh-pin" {
			sshManifest = r
		}
	}
	if !slices.Equal(sshManifest.TierGroupNames, []string{"hoopa-tier::ssh-pin::1", "hoopa-tier::ssh-pin::2"}) {
		t.Fatalf("unexpected ssh-pin TierGroupNames: %v", sshManifest.TierGroupNames)
	}

	// Offline policy test simulation on rule_mode: rules.
	for _, tc := range []struct {
		input      string
		wantSource string
		wantTarget string
	}{
		{"api.internal.local", "rules:whitelist", "DIRECT"},
		{"tracker.ads.example", "rules:reject", "REJECT"},
		{"api.openai.com", "rules", "hoopa-pool::us-ha"},
		{"www.nicovideo.jp", "rules", "hoopa-pool::jp-auto"},
		{"unmatched.org", "match", "hoopa-pool::proxy-all"},
	} {
		res, err := EvaluatePolicy(f.paths, "main", tc.input)
		if err != nil {
			t.Fatalf("EvaluatePolicy(%q): %v", tc.input, err)
		}
		if res.Source != tc.wantSource || res.Target != tc.wantTarget {
			t.Fatalf("EvaluatePolicy(%q) = (%s, %s), want (%s, %s)", tc.input, res.Source, res.Target, tc.wantSource, tc.wantTarget)
		}
	}

	// Decision 3A: targeting a pinned route in routing.yaml rules MUST fail compilation.
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist: []
blacklist: []
rules:
  - type: domain_suffix
    value: secret.example
    target: ssh-pin
gfwlist:
  enabled: false
  source_url: ""
  source_file: ""
  fetch:
    mode: direct
`))
	if _, err := f.compile(Options{}); err == nil || !strings.Contains(err.Error(), "cannot target route") {
		t.Fatalf("expected Decision 3A error targeting pinned route ssh-pin, got %v", err)
	}

	// Decision 3A: default_target pointing to a pinned route MUST also fail compilation.
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist: []
blacklist: []
rules: []
gfwlist:
  enabled: false
  source_url: ""
  source_file: ""
  fetch:
    mode: direct
`))
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: main
    type: rule-routed
    listen_host: 127.0.0.1
    listen_port: 27890
    rule_mode: rules
    default_target: ssh-pin
  - name: ssh-pin
    type: pinned
    listen_host: 127.0.0.1
    listen_port: 27891
    subscriptions: [sub-a]
`))
	if _, err := f.compile(Options{}); err == nil || !strings.Contains(err.Error(), "cannot target route") {
		t.Fatalf("expected Decision 3A error for default_target ssh-pin, got %v", err)
	}
}
