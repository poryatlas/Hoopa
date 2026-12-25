package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func TestContractRegressionGuardrailsAndBreaker(t *testing.T) {
	f := newContractLifecycle(t)
	ports := us1Ports(t, 2)

	// Configure pools + multi-target rule-routed entry + pinned route.
	us1WriteYAML(t, f.config, store.PoolsFile, route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "jp-auto", Subscriptions: []string{"primary"}, Filter: store.RouteFilter{Include: []string{"JP"}}, Strategy: "select"},
			{Name: "hk-auto", Subscriptions: []string{"primary"}, Filter: store.RouteFilter{Include: []string{"HK"}}, Strategy: "select"},
			{Name: "proxy-all", Pools: []string{"jp-auto", "hk-auto"}, Strategy: "select"},
		},
	})
	us1WriteYAML(t, f.config, "routing.yaml", policy.RoutingPolicy{
		SchemaVersion: store.SchemaVersion,
		Whitelist:     []policy.Rule{{Type: "domain_suffix", Value: "cn.example"}},
		Blacklist:     []policy.Rule{},
		Rules: []policy.PolicyRule{
			{Type: "whitelist", Target: "DIRECT"},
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

	// 1. Verify compiler Fail-Closed breaker behavior:
	//    - Tripping pool:jp-auto rejects jp-auto rules while keeping DIRECT and hk-auto intact!
	//    - Tripping route:pin forces pinned listener proxy to REJECT (NEVER DIRECT)!
	lock, err := f.paths.LockConfig(false)
	us1Must(t, err)
	cache, err := optionalRoot(f.paths.CacheDir)
	us1Must(t, err)
	if cache != nil {
		defer cache.Close()
	}
	cand, err := compiler.Compile(lock, cache, compiler.Options{
		DaemonListen:   f.server.effectiveListen(),
		Secret:         compiler.DryRunSecret,
		ActiveBreakers: map[string]struct{}{"pool:jp-auto": {}, "route:pin": {}},
	})
	lock.Close()
	us1Must(t, err)

	var doc struct {
		Listeners []struct {
			Name  string `yaml:"name"`
			Proxy string `yaml:"proxy"`
		} `yaml:"listeners"`
		SubRules map[string][]string `yaml:"sub-rules"`
	}
	us1Must(t, yaml.Unmarshal(cand.YAML, &doc))
	for _, l := range doc.Listeners {
		if l.Name == "hoopa-in::pin" && l.Proxy != "REJECT" {
			t.Fatalf("tripped pinned route MUST compile to REJECT, got %+v", l)
		}
	}
	mainRules := doc.SubRules["hoopa-subrule::main"]
	if len(mainRules) < 3 ||
		mainRules[0] != "DOMAIN-SUFFIX,cn.example,DIRECT" ||
		mainRules[1] != "DOMAIN-SUFFIX,openai.com,REJECT" ||
		mainRules[2] != "MATCH,hoopa-pool::proxy-all" {
		t.Fatalf("expected DIRECT preserved, jp-auto REJECTed, proxy-all kept via hk-auto; got %v", mainRules)
	}

	// 2. Open telemetry store and exercise bidirectional upload burst + large connection audit + local monthly budget + breaker trip/list/reset/expiry.
	db, err := meter.Open(context.Background(), f.server.state)
	us1Must(t, err)
	f.server.telemetry = db
	f.server.telemetryBarrier = make(chan struct{}, 1)
	t.Cleanup(func() { _ = db.Close() })

	now := time.Now().UTC().Truncate(time.Second)
	rec := meter.NewReconciler(db)
	base := meter.TickInput{
		Core:       meter.CoreIdentity{BootID: "b1", PID: 1, Starttime: 1, CoreStartedAt: now.Add(-time.Minute)},
		ObservedAt: now.Add(-10 * time.Second), ProvenanceKnown: true,
		MeteringCfg: store.DefaultConfig().EffectiveMetering(),
	}
	us1Must(t, rec.IngestTick(context.Background(), base))

	cBurst := meter.ObservedConnection{
		ConnID: "c-up", ConnStart: meter.FormatTimestamp(now.Add(-5 * time.Second)),
		RouteName: "main", PoolName: "jp-auto", SubscriptionName: "primary", RegistrationID: "reg-1",
		Domain: "telemetry.leak.example", ProcessName: "leaky-agent", NodeName: "primary::JP-01",
		TrafficClass: "proxied",
	}
	t1 := base
	t1.ObservedAt = now.Add(-5 * time.Second)
	t1.Connections = []meter.ObservedConnection{cBurst}
	us1Must(t, rec.IngestTick(context.Background(), t1))

	// High upload (50 MiB) + small download (1 MiB) triggers upload burst AND large_connection (>30 MiB).
	cBurst.Upload = 50 << 20
	cBurst.Download = 1 << 20
	t2 := base
	t2.ObservedAt = now
	t2.UploadTotal, t2.DownloadTotal = cBurst.Upload, cBurst.Download
	t2.Connections = []meter.ObservedConnection{cBurst}
	us1Must(t, rec.IngestTick(context.Background(), t2))

	enabled := true
	burstUp := int64(20 << 20)
	largeConn := int64(30 << 20)
	ttl := 600
	cfg := store.DefaultConfig()
	cfg.Metering = &store.MeteringConfig{
		Guardrails: &store.GuardrailsConfig{
			Enabled:              &enabled,
			Action:               "reject",
			BurstUploadBytes:     &burstUp,
			LargeConnectionBytes: &largeConn,
			BreakerTTLSec:        &ttl,
			BreakerScope:         "pool",
			LocalMonthlyBudgets: map[string]store.LocalBudgetConfig{
				"sub:primary": {LimitBytes: 60 << 20}, // 51 MiB / 60 MiB = 85% -> local_budget_warning
			},
		},
	}
	us1Must(t, cfg.Validate())
	us1Must(t, store.WriteConfig(f.config, cfg))

	// Run guardrail evaluation directly for this tick.
	f.server.evaluateGuardrailsAfterTick(context.Background(), cfg, t2)

	// Verify events recorded in SQLite: large_connection, traffic_burst, local_budget_warning, circuit_breaker.
	for _, evType := range []string{"large_connection", "traffic_burst", "local_budget_warning", "circuit_breaker"} {
		var count int
		us1Must(t, db.WriterDB().QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = ?`, evType).Scan(&count))
		if count < 1 {
			t.Fatalf("expected at least 1 %q event, got %d", evType, count)
		}
	}

	// GET /v1/breakers lists pool:jp-auto with top domain/process evidence snapshot!
	httpRec := f.request(context.Background(), http.MethodGet, "/v1/breakers", "", true)
	if httpRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/breakers failed: %d %s", httpRec.Code, httpRec.Body)
	}
	var listReply struct {
		Data struct {
			GuardrailsEnabled bool                  `json:"guardrails_enabled"`
			Action            string                `json:"action"`
			Breakers          []store.ActiveBreaker `json:"breakers"`
		} `json:"data"`
	}
	us1Must(t, json.Unmarshal(httpRec.Body.Bytes(), &listReply))
	if !listReply.Data.GuardrailsEnabled || listReply.Data.Action != "reject" ||
		len(listReply.Data.Breakers) != 1 || listReply.Data.Breakers[0].Target != "pool:jp-auto" ||
		len(listReply.Data.Breakers[0].TopDomains) == 0 || listReply.Data.Breakers[0].TopDomains[0].Key != "telemetry.leak.example" {
		t.Fatalf("unexpected GET /v1/breakers payload: %+v", listReply.Data)
	}

	// POST /v1/breakers/jp-auto/reset (shorthand) clears the breaker and resolves its incident.
	resetRec := f.request(context.Background(), http.MethodPost, "/v1/breakers/jp-auto/reset", `{}`, true)
	if resetRec.Code != http.StatusOK || !strings.Contains(resetRec.Body.String(), `"reset":"pool:jp-auto"`) {
		t.Fatalf("POST /v1/breakers/jp-auto/reset failed: %d %s", resetRec.Code, resetRec.Body)
	}
	stAfter, err := store.ReadBreakers(f.server.state)
	us1Must(t, err)
	if len(stAfter.Breakers) != 0 {
		t.Fatalf("expected breakers cleared after reset, got %+v", stAfter.Breakers)
	}

	// Verify TTL auto-expiry cleans up expired breakers.
	us1Must(t, store.WriteBreakers(f.server.state, store.BreakerState{
		Breakers: map[string]store.ActiveBreaker{
			"route:pin": {Target: "route:pin", ScopeKind: "route", ScopeName: "pin", Reason: "burst_total", TriggeredAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Second)},
		},
	}))
	f.server.expireBreakersIfNeeded(context.Background(), now)
	stExpired, err := store.ReadBreakers(f.server.state)
	us1Must(t, err)
	if len(stExpired.Breakers) != 0 {
		t.Fatalf("expected expired breaker removed, got %+v", stExpired.Breakers)
	}
}

func TestContractRegressionLiveCoreBreakerAndAdopt(t *testing.T) {
	f := newContractLifecycle(t)
	ports := us1Ports(t, 2)

	us1WriteYAML(t, f.config, store.PoolsFile, route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools: []route.Pool{
			{Name: "jp-auto", Subscriptions: []string{"primary"}, Filter: store.RouteFilter{Include: []string{"JP"}}, Strategy: "select"},
			{Name: "hk-auto", Subscriptions: []string{"primary"}, Filter: store.RouteFilter{Include: []string{"HK"}}, Strategy: "select"},
			{Name: "proxy-all", Pools: []string{"jp-auto", "hk-auto"}, Strategy: "select"},
		},
	})
	us1WriteYAML(t, f.config, "routing.yaml", policy.RoutingPolicy{
		SchemaVersion: store.SchemaVersion,
		Whitelist:     []policy.Rule{{Type: "domain_suffix", Value: "cn.example"}},
		Blacklist:     []policy.Rule{},
		Rules: []policy.PolicyRule{
			{Type: "whitelist", Target: "DIRECT"},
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

	// Start LIVE core via /v1/apply.
	rec := f.request(context.Background(), http.MethodPost, "/v1/apply", `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial live apply failed: %d %s", rec.Code, rec.Body)
	}
	initialSnap := f.server.current.ActiveSnapshotID

	db, err := meter.Open(context.Background(), f.server.state)
	us1Must(t, err)
	f.server.telemetry = db
	f.server.telemetryBarrier = make(chan struct{}, 1)
	t.Cleanup(func() { _ = db.Close() })

	// 1. Trip pool:jp-auto against the LIVE core — must activate cleanly WITHOUT rolling back to LKG!
	now := time.Now().UTC().Truncate(time.Second)
	ev := store.BreakerEvidence{Key: "jp-auto", UploadBytes: 50 << 20, TotalBytes: 51 << 20}
	if err := f.server.tripCircuitBreaker(context.Background(), "pool", "jp-auto", "burst_upload", now, 600, ev, nil, nil); err != nil {
		t.Fatalf("live tripCircuitBreaker(pool:jp-auto) failed: %v", err)
	}
	if f.server.current.ActiveSnapshotID == initialSnap || f.server.current.CoreHealth != "healthy" {
		t.Fatalf("live pool breaker rolled back or degraded: snap=%s initial=%s health=%s", f.server.current.ActiveSnapshotID, initialSnap, f.server.current.CoreHealth)
	}

	// 2. Trip route:pin against the LIVE core — must also activate cleanly WITHOUT rolling back!
	snapAfterPool := f.server.current.ActiveSnapshotID
	if err := f.server.tripCircuitBreaker(context.Background(), "route", "pin", "burst_total", now, 600, ev, nil, nil); err != nil {
		t.Fatalf("live tripCircuitBreaker(route:pin) failed: %v", err)
	}
	if f.server.current.ActiveSnapshotID == snapAfterPool || f.server.current.CoreHealth != "healthy" {
		t.Fatalf("live route breaker rolled back or degraded: snap=%s prev=%s health=%s", f.server.current.ActiveSnapshotID, snapAfterPool, f.server.current.CoreHealth)
	}

	// 3. GET /v1/groups reports breaker_tripped=true & selection_synced=true for both jp-auto and pin;
	//    PUT /select and POST /delay return 409 breaker_tripped.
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
	for _, tripped := range []string{"jp-auto", "pin"} {
		g, ok := byName[tripped]
		if !ok || !g.BreakerTripped || !g.SelectionSynced {
			t.Fatalf("expected %s breaker_tripped=true selection_synced=true, got %+v", tripped, g)
		}
	}
	for _, path := range []string{"/v1/groups/jp-auto/select", "/v1/groups/pin/select"} {
		rec = f.request(context.Background(), http.MethodPut, path, `{"node":"primary::JP-01"}`, true)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"breaker_tripped"`) {
			t.Fatalf("expected breaker_tripped on %s, got %d %s", path, rec.Code, rec.Body)
		}
	}
	for _, path := range []string{"/v1/groups/jp-auto/delay", "/v1/groups/pin/delay"} {
		rec = f.request(context.Background(), http.MethodPost, path, `{}`, true)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"breaker_tripped"`) {
			t.Fatalf("expected breaker_tripped on %s, got %d %s", path, rec.Code, rec.Body)
		}
	}

	// 4. Daemon restart adoption (startup -> adoptCore -> adoptRoutes) with pure-dispatcher main + tripped pin + tripped jp-auto must stay healthy!
	_, err = f.server.startup(context.Background())
	us1Must(t, err)
	if f.server.current.CoreHealth != "healthy" {
		t.Fatalf("reconcileOnStart degraded core with pure-dispatcher/tripped routes: health=%s routes=%+v", f.server.current.CoreHealth, f.server.current.Routes)
	}
	if f.server.current.Routes["main"].Status != "available" || f.server.current.Routes["pin"].Status != "available" {
		t.Fatalf("expected main and pin available after adopt, got %+v", f.server.current.Routes)
	}

	// 5. Ingest historical burst bytes into SQLite, reset jp-auto, and verify re-evaluating
	//    the same historical bytes does NOT immediately re-trip jp-auto!
	recMeter := meter.NewReconciler(db)
	base := meter.TickInput{
		Core:       meter.CoreIdentity{BootID: "b1", PID: 1, Starttime: 1, CoreStartedAt: now.Add(-time.Minute)},
		ObservedAt: now.Add(-10 * time.Second), ProvenanceKnown: true,
		MeteringCfg: store.DefaultConfig().EffectiveMetering(),
	}
	us1Must(t, recMeter.IngestTick(context.Background(), base))
	cBurst := meter.ObservedConnection{
		ConnID: "c-live", ConnStart: meter.FormatTimestamp(now.Add(-5 * time.Second)),
		RouteName: "main", PoolName: "jp-auto", SubscriptionName: "primary", RegistrationID: "reg-1",
		Domain: "leak.example", ProcessName: "agent", NodeName: "primary::JP-01", TrafficClass: "proxied",
	}
	t1 := base
	t1.ObservedAt = now.Add(-5 * time.Second)
	t1.Connections = []meter.ObservedConnection{cBurst}
	us1Must(t, recMeter.IngestTick(context.Background(), t1))
	cBurst.Upload = 50 << 20
	t2 := base
	t2.ObservedAt = now
	t2.UploadTotal = cBurst.Upload
	t2.Connections = []meter.ObservedConnection{cBurst}
	us1Must(t, recMeter.IngestTick(context.Background(), t2))

	enabled := true
	burstUp := int64(20 << 20)
	ttl := 600
	cfg, err := store.LoadConfig(f.config)
	us1Must(t, err)
	cfg.Metering = &store.MeteringConfig{
		Guardrails: &store.GuardrailsConfig{
			Enabled: &enabled, Action: "reject", BurstUploadBytes: &burstUp, BreakerTTLSec: &ttl, BreakerScope: "pool",
		},
	}
	us1Must(t, store.WriteConfig(f.config, cfg))

	rec = f.request(context.Background(), http.MethodPost, "/v1/breakers/jp-auto/reset", `{}`, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"applied":true`) {
		t.Fatalf("live breaker reset failed: %d %s", rec.Code, rec.Body)
	}
	// Reset throttle timestamp and re-evaluate immediately; baseline must prevent re-trip!
	f.server.guardrailMu.Lock()
	f.server.lastGuardrailEval = time.Time{}
	f.server.guardrailMu.Unlock()
	t3 := t2
	t3.ObservedAt = now.Add(6 * time.Second)
	f.server.evaluateGuardrailsAfterTick(context.Background(), cfg, t3)
	stAfter, err := store.ReadBreakers(f.server.state)
	us1Must(t, err)
	if _, retripped := stAfter.Breakers["pool:jp-auto"]; retripped {
		t.Fatalf("pool:jp-auto immediately re-tripped on historical bytes after reset: %+v", stAfter)
	}
}
