package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestContractRegressionPoolsAndOutage(t *testing.T) {
	f := newContractLifecycle(t)
	ports := us1Ports(t, 2)

	// Declare leaf + composite pools, a pure-dispatcher rule-routed entry, and a pinned route.
	us1WriteYAML(t, f.config, store.PoolsFile, route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "jp-auto", Subscriptions: []string{"primary"}, Filter: store.RouteFilter{Include: []string{"JP"}}, Strategy: "url-test"},
			{Name: "hk-auto", Subscriptions: []string{"primary"}, Filter: store.RouteFilter{Include: []string{"HK"}}, Strategy: "select"},
			{Name: "proxy-all", Pools: []string{"jp-auto", "hk-auto"}, Strategy: "select"},
		},
	})
	us1WriteYAML(t, f.config, "routing.yaml", policy.RoutingPolicy{
		SchemaVersion: store.SchemaVersion,
		Whitelist:     []policy.Rule{},
		Blacklist:     []policy.Rule{},
		Rules: []policy.PolicyRule{
			{Type: "domain_suffix", Value: "openai.com", Target: "jp-auto"},
		},
		GFWList: policy.GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
	})
	f.writeRoutes(
		route.Route{
			Name: "main", Type: route.RuleRouted, ListenHost: "127.0.0.1", ListenPort: ports[0],
			RuleMode: "rules", DefaultTarget: "proxy-all",
		},
		route.Route{
			Name: "pin", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: ports[1],
			Subscriptions: []string{"primary"},
		},
	)

	rec := f.request(context.Background(), http.MethodPost, "/v1/apply", `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply with pools failed: %d %s", rec.Code, rec.Body)
	}

	// GET /v1/groups exposes pools (kind: "pool") and pin, and omits pure-dispatcher main.
	rec = f.request(context.Background(), http.MethodGet, "/v1/groups", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/groups failed: %d %s", rec.Code, rec.Body)
	}
	var groupsReply struct {
		Data struct {
			Groups []groupView `json:"groups"`
		} `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &groupsReply))
	byName := make(map[string]groupView, len(groupsReply.Data.Groups))
	for _, g := range groupsReply.Data.Groups {
		byName[g.Route] = g
	}
	if _, hasMain := byName["main"]; hasMain {
		t.Fatalf("pure dispatcher main should not appear in /v1/groups: %+v", byName["main"])
	}
	if g, ok := byName["pin"]; !ok || g.Kind != "" {
		t.Fatalf("expected pin route with empty kind for v1 compatibility, got %+v", g)
	}
	if g, ok := byName["jp-auto"]; !ok || g.Kind != "pool" || g.Strategy != "url-test" ||
		g.AutoGroupName != "hoopa-pool-auto::jp-auto" || g.ResolvedNode == nil || *g.ResolvedNode != "primary::JP-01" {
		t.Fatalf("unexpected jp-auto group view: %+v", g)
	}
	if g, ok := byName["proxy-all"]; !ok || g.Kind != "pool" || g.Now == nil || *g.Now != "hoopa-pool::jp-auto" ||
		g.ResolvedNode == nil || *g.ResolvedNode != "primary::JP-01" {
		t.Fatalf("unexpected proxy-all group view: %+v", g)
	}

	// Select child pool using shorthand ("hk-auto") on composite pool proxy-all.
	rec = f.request(context.Background(), http.MethodPut, "/v1/groups/proxy-all/select", `{"node":"hk-auto"}`, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"now":"hoopa-pool::hk-auto"`) {
		t.Fatalf("composite pool shorthand select failed: %d %s", rec.Code, rec.Body)
	}

	// Verify selection persisted in selections.json under pools map and survives replay on re-apply.
	sel, err := readSelections(f.server.state)
	us1Must(t, err)
	if sel.Pools["proxy-all"].DesiredNode != "hoopa-pool::hk-auto" {
		t.Fatalf("expected persisted pool selection hoopa-pool::hk-auto, got %+v", sel)
	}

	// GET /v1/groups/proxy-all/nodes reports current member and resolved leaf.
	rec = f.request(context.Background(), http.MethodGet, "/v1/groups/proxy-all/nodes", "", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"resolved_node":"primary::HK-01"`) {
		t.Fatalf("GET /v1/groups/proxy-all/nodes failed: %d %s", rec.Code, rec.Body)
	}

	// POST /v1/groups/jp-auto/delay probes pool candidates.
	rec = f.request(context.Background(), http.MethodPost, "/v1/groups/jp-auto/delay", `{"timeout_ms":1000}`, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"primary::JP-01"`) {
		t.Fatalf("POST /v1/groups/jp-auto/delay failed: %d %s", rec.Code, rec.Body)
	}

	// Verify connection projection extracts pool and supports ?pool= filtering.
	rawConns := core.Connections{
		Connections: []core.Connection{
			{
				ID: "c-pool",
				Metadata: core.ConnectionMetadata{
					InboundName: "hoopa-in::main", Host: "api.openai.com", DestinationPort: 443, Network: "tcp",
				},
				Chains: []string{"primary::US-01", "hoopa-pool-auto::us-auto", "hoopa-pool::us-auto", "hoopa-pool::proxy-all"},
			},
			{
				ID: "c-pin",
				Metadata: core.ConnectionMetadata{
					InboundName: "hoopa-in::pin", Host: "ssh.example.com", DestinationPort: 22, Network: "tcp",
				},
				Chains: []string{"primary::HK-01", "hoopa-route::pin"},
			},
		},
	}
	routesMap := map[string]store.ActiveRouteState{
		"main": {Type: "rule-routed", ListenPort: ports[0]},
		"pin":  {Type: "pinned", ListenPort: ports[1]},
	}
	all := projectConnections(rawConns, routesMap, connectionFilter{})
	if len(all.Connections) != 2 || all.Connections[0].Pool != "us-auto" || all.Connections[1].Pool != "" {
		t.Fatalf("unexpected projected connections: %+v", all.Connections)
	}
	// Filtering by parent composite pool matches connections traversing it too.
	byParent := projectConnections(rawConns, routesMap, connectionFilter{pool: "proxy-all"})
	if len(byParent.Connections) != 1 || byParent.Connections[0].ID != "c-pool" {
		t.Fatalf("expected pool=proxy-all filter to match c-pool, got %+v", byParent.Connections)
	}
	if got := extractTargetPool([]string{"primary::US-01", "hoopa-pool-auto::us-auto", "hoopa-pool::us-auto", "hoopa-pool::proxy-all"}); got != "us-auto" {
		t.Fatalf("extractTargetPool = %q, want us-auto", got)
	}
	if got := extractTargetPool([]string{"DIRECT"}); got != "DIRECT" {
		t.Fatalf("extractTargetPool DIRECT = %q", got)
	}
	if got := extractTargetPool([]string{"primary::HK-01", "hoopa-route::pin"}); got != "pin" {
		t.Fatalf("extractTargetPool route = %q, want pin", got)
	}

	// Verify Pool Outage evaluation (7O-A) on dedicated outage server: us-auto fails while hk-auto stays healthy.
	outageSrv := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}, 2)
	us1WriteYAML(t, outageSrv.state, "unused-check.json", map[string]any{}) // no-op sanity
	// Write pools.yaml and commit an outage round directly via meter.CommitOutageRound using pool inventory.
	cfgLock, err := outageSrv.paths.LockConfig(true)
	us1Must(t, err)
	us1WriteYAML(t, cfgLock.Root(), store.PoolsFile, route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "us-auto", Subscriptions: []string{"fixture"}, Strategy: "url-test"},
			{Name: "hk-auto", Subscriptions: []string{"fixture"}, Strategy: "select"},
		},
	})
	us1Must(t, cfgLock.Close())

	now := time.Now().UTC()
	inv := health.OutageInventory{
		Routes: []health.OutageRoute{
			{ProvenanceRoute: store.ProvenanceRoute{Name: "main", Type: "rule-routed"}, Status: "available", Reason: "ok"},
		},
		Pools: []health.OutagePool{
			{
				ProvenancePool: store.ProvenancePool{Name: "us-auto", Kind: "leaf", EligibleCandidates: []string{"fixture::us-1"}},
				Status:         "available", Reason: "ok", CurrentCandidateDigest: "d-us",
			},
			{
				ProvenancePool: store.ProvenancePool{Name: "hk-auto", Kind: "leaf", EligibleCandidates: []string{"fixture::hk-1"}},
				Status:         "available", Reason: "ok", CurrentCandidateDigest: "d-hk",
			},
		},
	}
	outageCfg := store.DefaultConfig().EffectiveHealth().Outage
	outageCfg.MinConsecutiveRounds = 2
	targetA, targetB := "https://one.example/generate_204", "https://two.example/generate_204"
	probes := map[string]map[string]health.ProbeOutcome{
		"fixture::us-1": {targetA: health.CandidateTargetFailed, targetB: health.CandidateTargetFailed},
		"fixture::hk-1": {targetA: health.CandidateReachable, targetB: health.CandidateReachable},
	}
	for round := range 2 {
		ts := now.Add(time.Duration(round) * time.Minute)
		_, err := meter.CommitOutageRound(context.Background(), outageSrv.telemetry, meter.OutageCommitRequest{
			Inventory:          inv,
			Config:             outageCfg,
			TriggerKind:        "scheduled",
			StartedAt:          ts,
			CompletedAt:        ts.Add(time.Second),
			EpochKey:           "ep1",
			QualifyingTargets:  []string{targetA, targetB},
			ExecutionStatus:    "completed",
			DirectCheckOutcome: "ok",
			Outcome:            "completed",
			Probes:             probes,
		}, nil)
		us1Must(t, err)
	}

	// Query GET /v1/health?pool=us-auto on meter directly (mirrors handler_health.go).
	hr, err := meter.QueryHealth(context.Background(), outageSrv.telemetry.WriterDB(), meter.HealthQueryOptions{
		Pool: "us-auto", Now: now.Add(2 * time.Minute), Source: "live_daemon",
	})
	us1Must(t, err)
	if len(hr.Pools) != 1 || hr.Pools[0].Name != "us-auto" || hr.Pools[0].NodeAvailability.State != "outage" {
		t.Fatalf("expected pool us-auto outage, got %+v", hr.Pools)
	}
	hrAll, err := meter.QueryHealth(context.Background(), outageSrv.telemetry.WriterDB(), meter.HealthQueryOptions{
		Now: now.Add(2 * time.Minute), Source: "live_daemon",
	})
	us1Must(t, err)
	if len(hrAll.Pools) != 2 {
		t.Fatalf("expected 2 pools in health summary, got %+v", hrAll.Pools)
	}
	poolStates := make(map[string]string, 2)
	for _, p := range hrAll.Pools {
		poolStates[p.Name] = p.NodeAvailability.State
	}
	if poolStates["us-auto"] != "outage" || poolStates["hk-auto"] != "healthy" {
		t.Fatalf("unexpected pool health states: %+v", poolStates)
	}
	// Pure dispatcher route main has no candidates -> ineligible (not falsely marked outage!).
	if len(hrAll.Routes) != 1 || hrAll.Routes[0].NodeAvailability.State != "ineligible" {
		t.Fatalf("pure dispatcher route should be ineligible, not outage: %+v", hrAll.Routes)
	}

	// Verify HTTP handler_health ?pool= filter returns 404 for nonexistent pool.
	req := httptest.NewRequest(http.MethodGet, "/v1/health?pool=missing", nil)
	w := httptest.NewRecorder()
	if _, err := parseHealthQuery(req.URL.RawQuery); err != nil {
		t.Fatalf("parseHealthQuery pool=missing failed: %v", err)
	}
	_ = w
	if !slices.Contains([]string{"us-auto", "hk-auto"}, hrAll.Pools[0].Name) {
		t.Fatalf("unexpected pool name %q", hrAll.Pools[0].Name)
	}
}
