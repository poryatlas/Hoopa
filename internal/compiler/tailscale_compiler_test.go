package compiler

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func setupTailscaleCompilerWorkspace(t *testing.T) (store.Paths, *store.Root) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	f := compilerFixture{t: t, paths: paths, cfg: openTestRoot(t, paths.ConfigDir), cache: openTestRoot(t, paths.CacheDir)}
	if err := store.WriteConfig(f.cfg, store.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	f.cacheSubscription("sub1", []byte("proxies:\n  - {name: us-1, type: socks5, server: 198.51.100.1, port: 1080}\n"))

	routesFile := route.File{
		SchemaVersion: store.SchemaVersion,
		Routes: []route.Route{
			{
				Name:          "split",
				Type:          route.RuleRouted,
				ListenPort:    18101,
				Subscriptions: []string{"sub1"},
			},
			{
				Name:          "strict-pin",
				Type:          route.Pinned,
				ListenPort:    18102,
				Subscriptions: []string{"sub1"},
			},
		},
	}
	rBytes, err := yaml.Marshal(routesFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.cfg.WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	return paths, f.cache
}

func TestV4CompilerZeroRegressionWhenAbsent(t *testing.T) {
	paths, cache := setupTailscaleCompilerWorkspace(t)
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	cand, err := Compile(lock, cache, Options{Secret: DryRunSecret})
	if err != nil {
		t.Fatalf("Compile without tailscale.yaml: %v", err)
	}
	if len(cand.Manifest.TailscaleOutbounds) != 0 {
		t.Fatalf("expected zero tailscale outbounds when absent, got %+v", cand.Manifest.TailscaleOutbounds)
	}
	if strings.Contains(string(cand.YAML), "100.64.0.0/10") || strings.Contains(string(cand.YAML), "hoopa-ts-") {
		t.Fatalf("unexpected tailscale content when absent:\n%s", cand.YAML)
	}
	compileWith := func(config store.TailscaleConfig) Candidate {
		t.Helper()
		if err := store.WriteTailscaleConfig(lock.Root(), config); err != nil {
			t.Fatal(err)
		}
		next, err := Compile(lock, cache, Options{Secret: DryRunSecret})
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	canonical := func(value any) []byte {
		t.Helper()
		data, err := store.CanonicalJSON(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	disabled := compileWith(store.TailscaleConfig{Mode: "disabled"})
	if !bytes.Equal(disabled.YAML, cand.YAML) || !bytes.Equal(canonical(disabled.Manifest), canonical(cand.Manifest)) ||
		!bytes.Equal(canonical(disabled.Provenance), canonical(cand.Provenance)) || disabled.ProvenanceID != cand.ProvenanceID ||
		disabled.DesiredInputsSHA256 != cand.DesiredInputsSHA256 {
		t.Fatal("an explicitly disabled Tailscale config changed the compiled artifacts or desired inputs digest")
	}

	// These modes can affect Gate while leaving the Mihomo snapshot unchanged.
	off := false
	coexistenceOff := store.CoexistenceConfig{DirectTailnetCIDRs: &off, DirectTSNetSuffix: &off}
	for _, mode := range []string{"host", "userspace"} {
		t.Run(mode, func(t *testing.T) {
			effective := compileWith(store.TailscaleConfig{Mode: mode, Coexistence: coexistenceOff})
			if effective.Manifest.SnapshotID != cand.Manifest.SnapshotID || effective.DesiredInputsSHA256 == cand.DesiredInputsSHA256 {
				t.Fatal("effective Tailscale settings must affect the desired inputs digest even when the Mihomo snapshot is unchanged")
			}
		})
	}
}

func TestV4CompilerHostCoexistenceAndRuleModePrecedence(t *testing.T) {
	paths, cache := setupTailscaleCompilerWorkspace(t)

	// Enable mode: host (coexistence defaults true) + add rule_mode: rules route with explicit ts.net override.
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	tsCfg := store.TailscaleConfig{SchemaVersion: store.SchemaVersion, Mode: "host"}
	if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
		t.Fatal(err)
	}
	pools := route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "overseas", Subscriptions: []string{"sub1"}},
		},
	}
	pBytes, _ := yaml.Marshal(pools)
	if err := lock.Root().WriteFileAtomic(store.PoolsFile, pBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	routing := policy.RoutingPolicy{
		SchemaVersion: store.SchemaVersion,
		GFWList:       policy.GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
		Rules: []policy.PolicyRule{
			{Type: "domain", Value: "override.ts.net", Target: "overseas"},
		},
	}
	polBytes, _ := yaml.Marshal(routing)
	if err := lock.Root().WriteFileAtomic("routing.yaml", polBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	routesFile, err := route.LoadRoutes(lock)
	if err != nil {
		t.Fatal(err)
	}
	routesFile.Routes = append(routesFile.Routes, route.Route{
		Name:          "smart",
		Type:          route.RuleRouted,
		ListenPort:    18103,
		RuleMode:      "rules",
		DefaultTarget: "overseas",
	})
	rBytes, _ := yaml.Marshal(routesFile)
	if err := lock.Root().WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	// Compile and check YAML topology.
	readLock, err := paths.LockConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	cand, err := Compile(readLock, cache, Options{Secret: DryRunSecret})
	readLock.Close()
	if err != nil {
		t.Fatalf("Compile host coexistence: %v", err)
	}
	var doc struct {
		SubRules map[string][]string `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal(cand.YAML, &doc); err != nil {
		t.Fatal(err)
	}
	// Custom mode: coexistence DIRECT rules prepended at top.
	splitRules := doc.SubRules["hoopa-subrule::split"]
	if len(splitRules) < 3 || splitRules[0] != "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve" ||
		splitRules[1] != "IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve" ||
		splitRules[2] != "DOMAIN-SUFFIX,ts.net,DIRECT" {
		t.Fatalf("expected coexistence prepended in custom mode, got %v", splitRules)
	}
	// rule_mode: rules: explicit user rule wins FIRST, then coexistence DIRECT, then MATCH.
	smartRules := doc.SubRules["hoopa-subrule::smart"]
	wantSmart := []string{
		"DOMAIN,override.ts.net,hoopa-pool::overseas",
		"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
		"IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,ts.net,DIRECT",
		"MATCH,hoopa-pool::overseas",
	}
	if strings.Join(smartRules, "|") != strings.Join(wantSmart, "|") {
		t.Fatalf("rule_mode: rules coexistence order mismatch:\n got: %v\nwant: %v", smartRules, wantSmart)
	}

	// EvaluatePolicy (hoopa policy test) checks:
	// 1) custom route -> Tailnet IP & *.ts.net hit tailscale-coexistence DIRECT.
	for _, target := range []string{"100.64.0.10", "fd7a:115c:a1e0::1", "devbox.ts.net"} {
		res, err := EvaluatePolicy(paths, "split", target)
		if err != nil {
			t.Fatalf("EvaluatePolicy(split, %s): %v", target, err)
		}
		if res.Source != "tailscale-coexistence" || res.Target != "DIRECT" || res.Action != "direct" {
			t.Fatalf("expected tailscale-coexistence DIRECT for %s on split, got %+v", target, res)
		}
	}
	// 2) pinned route -> stays Fail-Closed pinned (never bypassed to DIRECT).
	pinRes, err := EvaluatePolicy(paths, "strict-pin", "100.64.0.10")
	if err != nil {
		t.Fatal(err)
	}
	if pinRes.Source != "pinned" || pinRes.Action != "proxy" {
		t.Fatalf("expected pinned Fail-Closed for 100.64.0.10, got %+v", pinRes)
	}
	// 3) rule_mode: rules -> explicit user rule for override.ts.net wins; other *.ts.net hits coexistence DIRECT.
	overrideRes, err := EvaluatePolicy(paths, "smart", "override.ts.net")
	if err != nil {
		t.Fatal(err)
	}
	if overrideRes.Target != "hoopa-pool::overseas" || overrideRes.Source != "rules" {
		t.Fatalf("expected explicit user rule to beat coexistence, got %+v", overrideRes)
	}
	otherTS, err := EvaluatePolicy(paths, "smart", "other.ts.net")
	if err != nil {
		t.Fatal(err)
	}
	if otherTS.Source != "tailscale-coexistence" || otherTS.Target != "DIRECT" {
		t.Fatalf("expected unmatched ts.net to hit coexistence DIRECT before default_target, got %+v", otherTS)
	}
}

func TestV4CompilerUserspaceOutboundPoolsPinnedAndPortCollision(t *testing.T) {
	paths, cache := setupTailscaleCompilerWorkspace(t)
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	tsCfg := store.TailscaleConfig{
		SchemaVersion: store.SchemaVersion,
		Mode:          "userspace",
		Userspace: store.UserspaceNodeConfig{
			Outbound: store.UserspaceOutboundConfig{
				Enabled: true,
				Listen:  "127.0.0.1:18155",
			},
		},
	}
	if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
		t.Fatal(err)
	}
	pools := route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "tailnet", Tailscale: []string{"default"}},
		},
	}
	pBytes, _ := yaml.Marshal(pools)
	if err := lock.Root().WriteFileAtomic(store.PoolsFile, pBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	routesFile, _ := route.LoadRoutes(lock)
	routesFile.Routes = append(routesFile.Routes, route.Route{
		Name:       "ts-pin",
		Type:       route.Pinned,
		ListenPort: 18104,
		Tailscale:  []string{"default"},
	})
	rBytes, _ := yaml.Marshal(routesFile)
	if err := lock.Root().WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	readLock, err := paths.LockConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	cand, err := Compile(readLock, cache, Options{Secret: DryRunSecret})
	readLock.Close()
	if err != nil {
		t.Fatalf("Compile userspace outbound: %v", err)
	}
	if len(cand.Manifest.TailscaleOutbounds) != 1 {
		t.Fatalf("expected 1 tailscale outbound in manifest, got %+v", cand.Manifest.TailscaleOutbounds)
	}
	ob := cand.Manifest.TailscaleOutbounds[0]
	if ob.Name != "default" || ob.Kind != "userspace-socks5" || ob.ProxyName != "hoopa-ts-default" || ob.PublicProbeEligible {
		t.Fatalf("unexpected manifest tailscale outbound: %+v", ob)
	}
	if !strings.Contains(string(cand.YAML), "name: hoopa-ts-default\n      type: reject") || strings.Contains(string(cand.YAML), "port: 18155") {
		t.Fatalf("expected the userspace proxy to reject without a live bridge:\n%s", cand.YAML)
	}

	// Verify non-exit-node Tailscale outage exemption marks pool/route ineligible.
	out := health.ReconcileOutageInventoryWithPools(health.OutageInventory{
		Routes: []health.OutageRoute{
			{
				ProvenanceRoute:  store.ProvenanceRoute{Name: "ts-pin", Type: "pinned"},
				Status:           "available",
				Reason:           "ok",
				IneligibleReason: "private_tailscale_outbound",
			},
		},
		Pools: []health.OutagePool{
			{
				ProvenancePool:   store.ProvenancePool{Name: "tailnet", Kind: "leaf"},
				Status:           "available",
				Reason:           "ok",
				IneligibleReason: "private_tailscale_outbound",
			},
		},
	}, nil, nil, nil)
	if out.Routes["ts-pin"].State != "ineligible" || out.Routes["ts-pin"].Reason != "private_tailscale_outbound" {
		t.Fatalf("expected ts-pin ineligible private_tailscale_outbound, got %+v", out.Routes["ts-pin"])
	}
	if out.Pools["tailnet"].State != "ineligible" || out.Pools["tailnet"].Reason != "private_tailscale_outbound" {
		t.Fatalf("expected tailnet pool ineligible private_tailscale_outbound, got %+v", out.Pools["tailnet"])
	}

	// Verify port collision with userspace.outbound.listen is rejected.
	lock2, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	tsCfg.Userspace.Outbound.Listen = "127.0.0.1:18104" // collides with ts-pin
	_ = store.WriteTailscaleConfig(lock2.Root(), tsCfg)
	_, err = Compile(lock2, cache, Options{Secret: DryRunSecret})
	lock2.Close()
	if err == nil || !strings.Contains(err.Error(), "18104") {
		t.Fatalf("expected port collision error on 18104, got %v", err)
	}
	_ = os.RemoveAll(paths.Root)
}

func TestV4CompilerTailscalePresetCrossReferences(t *testing.T) {
	paths, cache := setupTailscaleCompilerWorkspace(t)
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	host := store.DefaultConfig()
	const override = "127.0.0.1:19021"
	for _, tc := range []struct {
		name   string
		preset store.GatePreset
		want   string
	}{
		{"missing route", store.GatePreset{Route: "missing"}, "undeclared route"},
		{"desired daemon", store.GatePreset{Target: host.Daemon.Listen}, "daemon.listen"},
		{"live daemon override", store.GatePreset{Target: override}, "daemon.listen"},
		{"controller", store.GatePreset{Target: host.Core.ControllerListen}, "core.controller_listen"},
		{"existing route", store.GatePreset{Route: "strict-pin"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := store.TailscaleConfig{Mode: "host", Gate: store.GatePolicyConfig{
				Presets: map[string]store.GatePreset{"example": tc.preset},
			}}
			if err := store.WriteTailscaleConfig(lock.Root(), cfg); err != nil {
				t.Fatal(err)
			}
			_, err := Compile(lock, cache, Options{Secret: DryRunSecret, DaemonListen: override})
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("Compile error = %v, want %q", err, tc.want)
			}
		})
	}
}
