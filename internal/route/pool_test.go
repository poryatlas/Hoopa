package route

import (
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitRoutePoolDAGAndPinnedTiers(t *testing.T) {
	// Valid 3-level pool DAG: leaf -> mid -> top.
	leafUS := Pool{Name: "us-auto", Subscriptions: []string{"sub-a"}, Strategy: "url-test"}
	leafJP := Pool{Name: "jp-auto", Subscriptions: []string{"sub-b"}, Strategy: "url-test"}
	midHA := Pool{Name: "us-ha", Pools: []string{"us-auto", "jp-auto"}, Strategy: "fallback"}
	topMaster := Pool{Name: "proxy-all", Pools: []string{"us-ha", "jp-auto"}, Strategy: "select"}

	routes := []Route{
		{
			Name:          "main",
			Type:          RuleRouted,
			ListenHost:    "127.0.0.1",
			ListenPort:    17890,
			RuleMode:      "rules",
			DefaultTarget: "proxy-all",
		},
		{
			Name:       "ssh-pin",
			Type:       Pinned,
			ListenHost: "127.0.0.1",
			ListenPort: 17891,
			Tiers: []store.RouteTier{
				{Subscriptions: []string{"sub-a"}, Filter: store.RouteFilter{Include: []string{"US"}}},
				{Subscriptions: []string{"sub-b"}},
			},
		},
	}
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			t.Fatalf("route %q Validate failed: %v", r.Name, err)
		}
	}
	if !routes[0].IsPureDispatcher() {
		t.Fatalf("expected main route to be pure dispatcher")
	}
	if !routes[1].HasTiers() || !slices.Equal(routes[1].AllSubscriptions(), []string{"sub-a", "sub-b"}) {
		t.Fatalf("unexpected tiered route subscriptions: %v", routes[1].AllSubscriptions())
	}

	knownSubs := map[string]struct{}{"sub-a": {}, "sub-b": {}}
	pools := []Pool{topMaster, midHA, leafUS, leafJP}
	if err := ValidatePools(pools, routes, knownSubs); err != nil {
		t.Fatalf("ValidatePools valid 3-level DAG failed: %v", err)
	}
	ordered, err := TopologicalPools(pools)
	if err != nil {
		t.Fatalf("TopologicalPools failed: %v", err)
	}
	pos := make(map[string]int, len(ordered))
	for i, p := range ordered {
		pos[p.Name] = i
	}
	if pos["us-auto"] >= pos["us-ha"] || pos["jp-auto"] >= pos["us-ha"] || pos["us-ha"] >= pos["proxy-all"] {
		t.Fatalf("expected topological order leaf < mid < top, got %v", pos)
	}

	// Reject 4-level nesting (> MaxPoolDepth).
	tooDeep := append(append([]Pool{}, pools...), Pool{Name: "level4", Pools: []string{"proxy-all"}, Strategy: "select"})
	if err := ValidatePools(tooDeep, routes, knownSubs); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected max depth rejection, got %v", err)
	}

	// Reject cycle.
	cycle := []Pool{
		{Name: "a", Pools: []string{"b"}, Strategy: "select"},
		{Name: "b", Pools: []string{"a"}, Strategy: "select"},
	}
	if err := ValidatePools(cycle, nil, knownSubs); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle rejection, got %v", err)
	}

	// Reject route/pool name collision.
	collision := []Pool{{Name: "main", Subscriptions: []string{"sub-a"}}}
	if err := ValidatePools(collision, routes, knownSubs); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected route/pool name collision rejection, got %v", err)
	}

	// Reject reserved pool names and mixed leaf+composite pool.
	for _, bad := range []Pool{
		{Name: "DIRECT", Subscriptions: []string{"sub-a"}},
		{Name: "proxy", Subscriptions: []string{"sub-a"}},
		{Name: "mixed", Subscriptions: []string{"sub-a"}, Pools: []string{"us-auto"}},
		{Name: "empty"},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected pool %+v to fail validation", bad)
		}
	}

	// Reject pinned route with both top-level subscriptions and tiers, or rule-routed with tiers.
	badRoutes := []Route{
		{
			Name: "both", Type: Pinned, ListenHost: "127.0.0.1", ListenPort: 17892,
			Subscriptions: []string{"sub-a"}, Tiers: []store.RouteTier{{Subscriptions: []string{"sub-b"}}},
		},
		{
			Name: "rr-tiers", Type: RuleRouted, ListenHost: "127.0.0.1", ListenPort: 17893,
			Tiers: []store.RouteTier{{Subscriptions: []string{"sub-a"}}},
		},
		{
			Name: "custom-no-subs", Type: RuleRouted, ListenHost: "127.0.0.1", ListenPort: 17894,
			RuleMode: "custom",
		},
	}
	for _, r := range badRoutes {
		if err := r.Validate(); err == nil {
			t.Fatalf("expected route %q to fail validation", r.Name)
		}
	}
}
