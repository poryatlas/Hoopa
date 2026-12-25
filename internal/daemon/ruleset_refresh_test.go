package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestContractRegressionRuleSetRefreshAndHotCompat(t *testing.T) {
	f := newContractLifecycle(t)
	ports := us1Ports(t, 1)

	rsFile := filepath.Join(t.TempDir(), "custom.txt")
	us1Must(t, os.WriteFile(rsFile, []byte("+.alpha.example\n"), store.PrivateFileMode))

	us1WriteYAML(t, f.config, store.PoolsFile, route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "hk-auto", Subscriptions: []string{"primary"}, Strategy: "select"},
		},
	})
	f.writeRoutes(route.Route{
		Name: "main", Type: route.RuleRouted, ListenHost: "127.0.0.1", ListenPort: ports[0],
		RuleMode: "rules", DefaultTarget: "DIRECT",
	})

	mgr := policy.Manager{Fetcher: f.server.explicitFetcher()}
	enabled, autoApply := true, false
	_, err := mgr.AddRuleSet(context.Background(), policy.RuleSetConfig{
		Name: "custom", Behavior: "domain", Format: "text", SourceFile: rsFile,
		Refresh: &policy.GFWListRefreshConfig{Enabled: &enabled, AutoApply: &autoApply},
	}, true)
	us1Must(t, err)
	_, err = mgr.AddOrderedRule(policy.PolicyRule{Type: "ruleset", Value: "custom", Target: "hk-auto"}, 0)
	us1Must(t, err)

	// No change on second refresh.
	out, err := f.server.runScheduledRuleSetRefresh(context.Background(), "custom")
	us1Must(t, err)
	if out.Changed || out.Applied {
		t.Fatalf("expected unchanged refresh, got %+v", out)
	}

	// Update source file -> Changed=true, Applied=false (auto_apply=false).
	us1Must(t, os.WriteFile(rsFile, []byte("+.alpha.example\n+.beta.example\n"), store.PrivateFileMode))
	out, err = f.server.runScheduledRuleSetRefresh(context.Background(), "custom")
	us1Must(t, err)
	if !out.Changed || out.Applied {
		t.Fatalf("expected Changed=true Applied=false, got %+v", out)
	}

	// Verify hotCompatible: Phase A (empty RuleSetDigests) stays hot-compatible;
	// changing .mrs RuleSetDigests forces restart (hotCompatible=false).
	work := &activation{
		runtime: &core.CoreRuntimeState{
			ControllerListen:     "127.0.0.1:19090",
			LoadedGeoDataDigests: map[string]string{},
			LoadedRuleSetDigests: nil,
		},
	}
	hot, err := f.server.hotCompatible(work, store.RuntimeSnapshot{
		ControllerListen: "127.0.0.1:19090",
		GeoDataDigests:   map[string]string{},
	})
	us1Must(t, err)
	if !hot {
		t.Fatalf("expected Phase A ruleset (no .mrs digests) to stay hot-compatible")
	}
	hotMRS, err := f.server.hotCompatible(work, store.RuntimeSnapshot{
		ControllerListen: "127.0.0.1:19090",
		GeoDataDigests:   map[string]string{},
		RuleSetDigests:   map[string]string{"ads": store.SHA256Hex([]byte("v1"))},
	})
	us1Must(t, err)
	if hotMRS {
		t.Fatalf("expected adding/changing .mrs RuleSetDigests to require Mihomo restart (hotCompatible=false)")
	}
}
