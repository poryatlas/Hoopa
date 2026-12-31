package compiler

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const compilerRingConfig = "schema_version: v2\nnode: {magic_dns_suffix: dev.ts.net}\n"
const compilerRingRoute = "schema_version: v1\nroutes:\n  - name: daily\n    type: rule-routed\n    listen_port: 10808\n    ring: auto\n    ring_domains: [\"*.Office.Internal.\", DB.corp., build]\n"

func TestRingCompilerBaseline(t *testing.T) {
	// Digests produced by the pre-Ring v1 compiler for the unchanged fixture.
	c := newCompilerFixture(t).mustCompile()
	if store.SHA256Hex(c.YAML) != "6d6aa29171378e8aa2d5da9b5ea00c2740a28ee9b1b920fbcdd96b2a79dfcb46" || c.Manifest.SnapshotID != "2735b1c897c26977" || c.DesiredInputsSHA256 != "4bb43ac1adeecfe446cc972e1b2f575fd7350fa9c26b5e568889cd90e51ea45a" || c.ProvenanceID != "7e9a28fa0dc1f8b14913ab18890b4fc08ada5bd572937cdff76bf6403ee361e7" {
		t.Fatal("v1 fixture changed without Ring")
	}
}

func TestRingCompiler(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "ring.yaml", []byte(compilerRingConfig))
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist: [{type: domain_suffix, value: ts.net}]
blacklist: [{type: domain, value: build}]
reject: [{type: domain, value: ordinary.example}]
rules:
 - {type: domain, value: build, target: DIRECT}
 - {type: domain, value: app.office.internal, target: ring}
 - {type: domain_suffix, value: office.internal, target: ring}
 - {type: domain, value: private.example, target: ring}
`))
	prefix := []string{
		"IP-CIDR,100.64.0.0/10,hoopa-ring-default,no-resolve",
		"IP-CIDR6,fd7a:115c:a1e0::/48,hoopa-ring-default,no-resolve",
		"DOMAIN-SUFFIX,ts.net,hoopa-ring-default",
		"DOMAIN,build,hoopa-ring-default",
		"DOMAIN,db.corp,hoopa-ring-default",
		"DOMAIN-SUFFIX,office.internal,hoopa-ring-default",
	}
	for _, mode := range []string{"custom", "hybrid", "subscription", "rules", "pure", "fallback", "empty"} {
		t.Run(mode, func(t *testing.T) {
			spec := compilerRingRoute
			if mode != "pure" {
				spec += "    subscriptions: [sub-a]\n"
			}
			switch mode {
			case "pure", "rules":
				spec += "    rule_mode: rules\n    default_target: ring\n"
			case "fallback":
				spec += "    strategy: fallback\n"
			case "empty":
				spec += "    empty_policy: reject\n    filter: {include: [nothing-matches]}\n"
			default:
				spec += "    rule_mode: " + mode + "\n"
			}
			f.write(f.cfg, "routes.yaml", []byte(spec))
			c := f.mustCompile()
			topo, err := checkTopology(c.YAML, c.Manifest.Routes)
			if err != nil {
				t.Fatal(err)
			}
			sub := topo.SubRules["hoopa-subrule::daily"]
			if len(sub) <= len(prefix) || !slices.Equal(sub[:len(prefix)], prefix) {
				t.Fatalf("wrong rule order %v", sub)
			}
			if mode == "pure" || mode == "rules" {
				if sub[len(sub)-1] != "MATCH,hoopa-ring-default" || !slices.Contains(sub, "DOMAIN,private.example,hoopa-ring-default") {
					t.Fatalf("explicit targets %v", sub)
				}
				if slices.Contains(sub[len(prefix):], "DOMAIN,app.office.internal,hoopa-ring-default") || slices.Contains(sub[len(prefix):], "DOMAIN-SUFFIX,office.internal,hoopa-ring-default") {
					t.Fatalf("redundant ring-rule not deduplicated: %v", sub)
				}
			}
			if mode == "pure" || mode == "empty" {
				if len(topo.Groups) != 0 || len(c.Manifest.Routes[0].Candidates) > 0 {
					t.Fatal("Ring filled an ineligible group")
				}
			} else {
				for _, g := range topo.Groups {
					if g.Type == "select" {
						if slices.Index(g.Proxies, store.RingProxy) != len(g.Proxies)-1 {
							t.Fatalf("missing or duplicate Ring: %v", g)
						}
					} else if slices.Contains(g.Proxies, store.RingProxy) {
						t.Fatal("Ring reached automatic selection")
					}
				}
			}
			for _, input := range []string{"Build.", "DB.CORP.", "office.internal", "app.office.internal", "APP.OFFICE.INTERNAL.", "100.100.1.2", "::ffff:100.65.0.1", "fd7a:115c:a1e0::1", "Host.Other.TS.Net."} {
				result, err := EvaluatePolicy(f.paths, "daily", input)
				if err != nil || result.Source != "ring-auto" || result.Target != store.RingProxy {
					t.Fatalf("simulate %s: %+v %v", input, result, err)
				}
			}
			tripped, err := f.compile(Options{ActiveBreakers: map[string]struct{}{"route:daily": {}}})
			if err != nil || bytes.Contains(tripped.YAML, []byte(",hoopa-ring-default")) {
				t.Fatalf("breaker failed %v", err)
			}
		})
	}
}

func TestRingCompilerExplicitAndPinned(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
 - {name: dispatch, type: rule-routed, rule_mode: rules, listen_port: 10808, ring: off, default_target: ring}
 - {name: private, type: pinned, listen_port: 10809, target: ring}
`))
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
rules:
 - {type: domain, value: first.ts.net, target: DIRECT}
 - {type: domain_suffix, value: ts.net, target: ring}
`))
	_, err := f.compile(Options{})
	expectValidation(t, err, "ring.yaml")
	f.write(f.cfg, "ring.yaml", []byte("schema_version: v2\n"))
	c := f.mustCompile()
	if !bytes.Equal(c.YAML, f.mustCompile().YAML) {
		t.Fatal("snapshot not deterministic")
	}
	topo, err := checkTopology(c.YAML, c.Manifest.Routes)
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Proxies) != 1 || topo.Proxies[0].Name != store.RingProxy || topo.Proxies[0].Type != "reject" || len(topo.Groups) != 0 || len(topo.SubRules) != 1 || topo.Listeners[1].Proxy != store.RingProxy || topo.Listeners[1].Rule != "" || topo.Listeners[1].UDP {
		t.Fatalf("unexpected snapshot %+v", topo)
	}
	for name, want := range map[string]string{"first.ts.net": "DIRECT", "other.ts.net": store.RingProxy, "other.example": store.RingProxy} {
		result, err := EvaluatePolicy(f.paths, "dispatch", name)
		if err != nil || result.Target != want || want == store.RingProxy && result.Source != "ring-rule" {
			t.Errorf("explicit match %+v %v", result, err)
		}
	}
	b, err := ring.NewBridge(ring.BridgeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	binding := b.Binding()
	original := bytes.Clone(c.YAML)
	payload, err := BindRingProxy(c.YAML, &binding)
	if err != nil {
		t.Fatal(err)
	}
	var live struct{ Proxies []map[string]any }
	if err := yaml.Unmarshal(payload, &live); err != nil {
		t.Fatal(err)
	}
	proxy := live.Proxies[0]
	if proxy["type"] != "socks5" || proxy["server"] != "127.0.0.1" || proxy["port"] != int(binding.Address.Port()) || proxy["tls"] != true || proxy["username"] != binding.Username || proxy["password"] != binding.Password || proxy["fingerprint"] != binding.Fingerprint {
		t.Fatal("incomplete runtime proxy")
	}
	offline, err := BindRingProxy(c.YAML, nil)
	if err != nil || !bytes.Equal(offline, original) || bytes.Contains(original, []byte(binding.Password)) {
		t.Fatal("mutated reject snapshot")
	}
	if _, err := BindRingProxy(payload, &binding); err == nil {
		t.Fatal("rebound non-placeholder")
	}
}

func TestRingCompilerPreflight(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routes.yaml", []byte(compilerRingRoute+"    rule_mode: rules\n"))
	f.write(f.cfg, "ring.yaml", []byte("schema_version: v2\n"))
	_, err := f.compile(Options{})
	expectValidation(t, err, "ring_suffix_required")
	state := openTestRoot(t, f.paths.StateDir)
	disk, err := store.InitializeRingState(state)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := disk.BindTailnet(store.RingTailnetBinding{TailnetID: "tn", StableID: "node", IdentityMode: "persistent", NodeKeyHash: strings.Repeat("a", 64), MagicDNSSuffix: "frozen.ts.net"}); err != nil {
		t.Fatal(err)
	}
	c := f.mustCompile()
	if c.Ring.Node.MagicDNSSuffix != "frozen.ts.net" || !bytes.Contains(c.YAML, []byte("frozen.ts.net")) {
		t.Fatal("did not freeze verified suffix")
	}
	for _, bypass := range []string{"*", ".ts.net", "*.TS.NET", "FOO.ts.net.:80", "100.64.0.0/10", "100.65.1.3:443", "100.0.0.0/8", "::ffff:100.64.0.1", "[fd7a:115c:a1e0::1]:80", "fd7a:115c:a1e0::/48", "corp", "db.corp.", "a,build", "office.internal", ".office.internal", "*.office.internal", "app.office.internal", "internal"} {
		f.write(f.cfg, "routes.yaml", []byte(compilerRingRoute+"    rule_mode: rules\n    no_proxy: ['"+bypass+"']\n"))
		_, err := f.compile(Options{})
		expectValidation(t, err, "NO_PROXY")
	}
	for _, conflictRule := range []string{
		"{type: domain, value: app.office.internal, target: REJECT}",
		"{type: domain, value: office.internal, target: REJECT}",
		"{type: domain_suffix, value: office.internal, target: REJECT}",
		"{type: domain_suffix, value: sub.office.internal, target: REJECT}",
		"{type: domain_suffix, value: internal, target: REJECT}",
	} {
		f.write(f.cfg, "routes.yaml", []byte(compilerRingRoute+"    rule_mode: rules\n"))
		f.write(f.cfg, "routing.yaml", []byte("schema_version: v1\nrules:\n  - "+conflictRule+"\n"))
		_, err := f.compile(Options{})
		expectValidation(t, err, "REJECT")
	}
	f.write(f.cfg, "routing.yaml", []byte("schema_version: v1\nrules:\n  - {type: domain, value: other.internal, target: REJECT}\n"))
	f.mustCompile()
	f.write(f.cfg, "routing.yaml", []byte("schema_version: v1\n"))
	f.write(f.cfg, "routes.yaml", []byte(compilerRingRoute+"    rule_mode: rules\n"))
	var oversized strings.Builder
	oversized.WriteString(compilerRingConfig + "inbound:\n  allow_peers:\n")
	for i := range 256 {
		fmt.Fprintf(&oversized, "    - peer%03d%s\n", i, strings.Repeat("x", 100))
	}
	oversized.WriteString("  presets:\n")
	for i := range 12 {
		fmt.Fprintf(&oversized, "    p%d: {port: %d, target: '127.0.0.1:9000'}\n", i, 3000+i)
	}
	f.write(f.cfg, "ring.yaml", []byte(oversized.String()))
	_, err = f.compile(Options{})
	if !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), "validation_failed") {
		t.Fatalf("oversized aggregate accepted: %v", err)
	}
	f.write(f.cfg, "ring.yaml", []byte(compilerRingConfig))
	f.write(f.cfg, "pools.yaml", []byte("schema_version: v1\npools: [{name: ring, subscriptions: [sub-a]}]\n"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "reserved")
}
