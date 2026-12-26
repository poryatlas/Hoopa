package tailscale

import (
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

func TestV4TailscaleEnvIsolationAndControlProxy(t *testing.T) {
	t.Run("strips poisoned ambient proxy variables in direct mode", func(t *testing.T) {
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
		t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9998")
		t.Setenv("NO_PROXY", "example.com")
		t.Setenv("http_proxy", "http://127.0.0.1:9999")
		t.Setenv("https_proxy", "http://127.0.0.1:9999")
		t.Setenv("all_proxy", "socks5://127.0.0.1:9998")
		t.Setenv("no_proxy", "example.com")
		t.Setenv("UNRELATED_SECRET", "top-secret-value")

		env := BuildTailscaleChildEnv("/tmp/hoopa-home", "")
		envMap := make(map[string]string, len(env))
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			envMap[k] = v
		}
		if envMap["HOME"] != "/tmp/hoopa-home" {
			t.Fatalf("HOME = %q, want /tmp/hoopa-home", envMap["HOME"])
		}
		for _, banned := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy", "UNRELATED_SECRET"} {
			if _, ok := envMap[banned]; ok {
				t.Fatalf("expected %s to be stripped from child env, got %q", banned, envMap[banned])
			}
		}
	})

	t.Run("injects only explicit loopback HTTP proxy when control_proxy route configured", func(t *testing.T) {
		t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9998")
		t.Setenv("HTTP_PROXY", "http://evil:1234")

		env := BuildTailscaleChildEnv("/tmp/hoopa-home", "http://127.0.0.1:17891")
		envMap := make(map[string]string, len(env))
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			envMap[k] = v
		}
		if envMap["HTTP_PROXY"] != "http://127.0.0.1:17891" || envMap["HTTPS_PROXY"] != "http://127.0.0.1:17891" {
			t.Fatalf("expected explicit proxy injection, got HTTP_PROXY=%q HTTPS_PROXY=%q", envMap["HTTP_PROXY"], envMap["HTTPS_PROXY"])
		}
		if envMap["http_proxy"] != "http://127.0.0.1:17891" || envMap["https_proxy"] != "http://127.0.0.1:17891" {
			t.Fatalf("expected lowercase proxy injection, got http_proxy=%q https_proxy=%q", envMap["http_proxy"], envMap["https_proxy"])
		}
		if envMap["NO_PROXY"] != "127.0.0.1,::1,localhost" {
			t.Fatalf("NO_PROXY = %q, want loopback allowlist", envMap["NO_PROXY"])
		}
		if _, ok := envMap["ALL_PROXY"]; ok {
			t.Fatalf("ALL_PROXY must never be inherited or injected")
		}
	})

	t.Run("anti-loop rejects Tailscale-only route as control_proxy", func(t *testing.T) {
		routes := []route.Route{
			{Name: "stable", Type: route.Pinned, ListenPort: 17890, Subscriptions: []string{"sub1"}},
			{Name: "ts-pinned", Type: route.Pinned, ListenPort: 17891, Tailscale: []string{"default"}},
			{Name: "ts-rules", Type: route.RuleRouted, ListenPort: 17892, RuleMode: "rules", DefaultTarget: "ts-pool"},
		}
		pools := []route.Pool{
			{Name: "ts-pool", Strategy: "select", Tailscale: []string{"default"}},
		}

		// Valid non-Tailscale route passes.
		cfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Userspace: store.UserspaceNodeConfig{
				Network: store.UserspaceNetworkConfig{
					ControlProxy: store.ControlProxyConfig{Mode: "route", Route: "stable"},
				},
			},
		}
		if err := ValidateControlProxyRoute(cfg, routes, pools, store.DefaultConfig(), policy.RoutingPolicy{}, nil); err != nil {
			t.Fatalf("expected stable route to pass anti-loop, got: %v", err)
		}

		// Tailscale-only pinned route rejected.
		cfg.Userspace.Network.ControlProxy.Route = "ts-pinned"
		if err := ValidateControlProxyRoute(cfg, routes, pools, store.DefaultConfig(), policy.RoutingPolicy{}, nil); err == nil {
			t.Fatal("expected ts-pinned control_proxy route to fail anti-loop")
		}

		// Tailscale-only rule_routed dispatcher rejected.
		cfg.Userspace.Network.ControlProxy.Route = "ts-rules"
		if err := ValidateControlProxyRoute(cfg, routes, pools, store.DefaultConfig(), policy.RoutingPolicy{}, nil); err == nil {
			t.Fatal("expected ts-rules control_proxy route to fail anti-loop")
		}

		// Missing route rejected.
		cfg.Userspace.Network.ControlProxy.Route = "does-not-exist"
		if err := ValidateControlProxyRoute(cfg, routes, pools, store.DefaultConfig(), policy.RoutingPolicy{}, nil); err == nil {
			t.Fatal("expected missing control_proxy route to fail validation")
		}
	})
}

func TestV4ControlProxyEffectiveCandidatesAndLiveEndpoint(t *testing.T) {
	cfg := store.TailscaleConfig{Mode: "userspace"}
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "proxy"}
	host := store.DefaultConfig()
	proxy := route.Route{Name: "proxy", Type: route.Pinned, ListenPort: 18007,
		Subscriptions: []string{"sub1"}, Tailscale: []string{"default"}}
	cached := map[string]sub.Subscription{"sub1": {Nodes: []sub.Node{{Name: "sub1::regular"}}}}
	pools := []route.Pool{
		{Name: "leaf", Subscriptions: proxy.Subscriptions, Tailscale: proxy.Tailscale},
		{Name: "composite", Pools: []string{"leaf"}},
	}
	check := func(routeID route.Route, routing policy.RoutingPolicy, wantError bool) {
		t.Helper()
		err := ValidateControlProxyRoute(cfg, []route.Route{routeID}, pools, host, routing, cached)
		if (err != nil) != wantError {
			t.Fatalf("validation = %v, want error %v", err, wantError)
		}
	}
	check(proxy, policy.RoutingPolicy{}, false)
	proxy.Filter = route.Filter{Include: []string{"hoopa-ts-.*"}}
	check(proxy, policy.RoutingPolicy{}, true)
	proxy.Type, proxy.RuleMode, proxy.DefaultTarget = route.RuleRouted, "rules", "REJECT"
	proxy.Subscriptions, proxy.Tailscale = nil, nil
	proxy.Filter = route.Filter{}
	routing := policy.RoutingPolicy{Rules: []policy.PolicyRule{{Type: "DOMAIN", Value: "example.test", Target: "composite"}}}
	check(proxy, routing, false)
	pools[0].Filter = route.Filter{Include: []string{"hoopa-ts-.*"}}
	check(proxy, routing, true)
	proxy = route.Route{Name: "proxy", Type: route.External, ProxyURL: "http://192.0.2.10:8080"}
	check(proxy, routing, true)
	proxy.ProxyURL = "http://localhost:8080"
	check(proxy, routing, false)
	for _, endpoint := range []string{"http://127.0.0.1:5000", "http://localhost:5000", "http://[::1]:5000",
		"http://0.0.0.0:5000", "http://192.0.2.42:5000", "http://example.test:5000", "socks5://127.0.0.1:5000"} {
		active := map[string]store.ActiveRouteState{"proxy": {ProxyURL: endpoint, Status: "available"}}
		want := validLoopbackHTTPProxy(endpoint)
		url, state, err := ResolveControlProxyURL(cfg, active, nil)
		if want && (url != endpoint || state != "available" || err != nil) ||
			!want && (url != "" || state != "degraded" || err == nil) {
			t.Fatalf("resolve %q = %q, %q, %v", endpoint, url, state, err)
		}
	}
	for _, active := range []map[string]store.ActiveRouteState{nil, {"proxy": {ProxyURL: "http://127.0.0.1:5000", Status: "available"}}} {
		url, state, err := ResolveControlProxyURL(cfg, active, map[string]struct{}{"route:proxy": {}})
		if url != "" || state != "degraded" || err != nil {
			t.Fatalf("unavailable/tripped lookup = %q, %q, %v", url, state, err)
		}
	}
}
