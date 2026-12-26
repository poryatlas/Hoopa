package tailscale

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

// BuildTailscaleChildEnv builds a strict allowlisted child environment for
// managed tailscaled and tailscale subprocesses, stripping all ambient proxy
// variables (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY and lowercase forms).
// When controlProxyURL is non-empty (only for userspace.network.control_proxy
// mode: route), it injects ONLY that validated loopback HTTP proxy URL plus
// loopback NO_PROXY.
func BuildTailscaleChildEnv(homeDir string, controlProxyURL string) []string {
	env := []string{"HOME=" + homeDir}
	for _, key := range []string{"PATH", "TZ", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	if controlProxyURL != "" {
		env = append(env,
			"HTTP_PROXY="+controlProxyURL,
			"HTTPS_PROXY="+controlProxyURL,
			"http_proxy="+controlProxyURL,
			"https_proxy="+controlProxyURL,
			"NO_PROXY=127.0.0.1,::1,localhost",
			"no_proxy=127.0.0.1,::1,localhost",
		)
	}
	return env
}

// LoadControlProxyInputs reads the same cached proxy names and ordered routing
// policy used by compilation. The caller holds the desired configuration lock.
func LoadControlProxyInputs(config *store.Root, cacheDir string, routes []route.Route, pools []route.Pool) (policy.RoutingPolicy, map[string]sub.Subscription, error) {
	routing, err := policy.LoadRoutingPolicy(config)
	if err != nil {
		return routing, nil, err
	}
	subscriptions := make(map[string]sub.Subscription)
	cache, err := store.OpenRootReadOnly(cacheDir)
	if errors.Is(err, fs.ErrNotExist) {
		return routing, subscriptions, nil
	}
	if err != nil {
		return routing, nil, err
	}
	defer cache.Close()
	names := make(map[string]struct{})
	for _, r := range routes {
		for _, name := range r.AllSubscriptions() {
			names[name] = struct{}{}
		}
	}
	for _, pool := range pools {
		for _, name := range pool.Subscriptions {
			names[name] = struct{}{}
		}
	}
	for name := range names {
		subscriptions[name], err = sub.LoadCached(cache, name)
		if err != nil {
			return routing, nil, err
		}
	}
	return routing, subscriptions, nil
}

// ValidateControlProxyRoute checks the desired endpoint and its effective
// candidate graph using the same route and tier filters as compilation.
func ValidateControlProxyRoute(cfg store.TailscaleConfig, routes []route.Route, pools []route.Pool, hostCfg store.Config, routing policy.RoutingPolicy, subscriptions map[string]sub.Subscription) error {
	name := controlProxyRoute(cfg)
	if name == "" {
		return nil
	}
	i := slices.IndexFunc(routes, func(r route.Route) bool { return r.Name == name })
	if i < 0 {
		return fmt.Errorf("%w: userspace.network.control_proxy.route %q does not exist", store.ErrValidation, name)
	}
	r := routes[i]
	if err := r.Validate(); err != nil {
		return err
	}
	endpoint := r.ProxyURL
	if r.Type != route.External {
		endpoint = route.ListenProxyURL(r.EffectiveListenHost(hostCfg), r.ListenPort)
	}
	if !validLoopbackHTTPProxy(endpoint) {
		return fmt.Errorf("%w: control_proxy route %q must resolve to a loopback HTTP proxy URL", store.ErrValidation, name)
	}
	if r.Type == route.External {
		port := controlProxyPort(endpoint)
		for _, listener := range routes {
			if listener.Type != route.External && listener.ListenPort == port {
				if err := validateManagedControlProxyRoute(name, listener, pools, routing, subscriptions); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return validateManagedControlProxyRoute(name, r, pools, routing, subscriptions)
}

func validateManagedControlProxyRoute(name string, r route.Route, pools []route.Pool, routing policy.RoutingPolicy, subscriptions map[string]sub.Subscription) error {
	candidates := func(names, aliases []string, filter route.Filter) proxyCandidates {
		var ordered []string
		for _, subscription := range names {
			for _, node := range subscriptions[subscription].Nodes {
				ordered = append(ordered, node.Name)
			}
		}
		for _, alias := range aliases {
			ordered = append(ordered, "hoopa-ts-"+alias)
		}
		var kinds proxyCandidates
		for _, candidate := range (route.Route{Filter: filter}).FilterCandidates(ordered) {
			if strings.HasPrefix(candidate, "hoopa-ts-") {
				kinds |= tailscaleCandidate
			} else {
				kinds |= independentCandidate
			}
		}
		return kinds
	}

	var members proxyCandidates
	if r.HasTiers() {
		for _, tier := range r.Tiers {
			members |= candidates(tier.Subscriptions, nil, tier.Filter)
		}
	} else {
		members = candidates(r.Subscriptions, r.Tailscale, r.Filter)
	}
	if r.Type == route.RuleRouted && r.EffectiveRuleMode() == "rules" {
		byName := make(map[string]route.Pool, len(pools))
		for _, pool := range pools {
			byName[pool.Name] = pool
		}
		memo := make(map[string]proxyCandidates, len(pools))
		visiting := make(map[string]bool, len(pools))
		var poolMembers func(string) (proxyCandidates, error)
		poolMembers = func(name string) (proxyCandidates, error) {
			if kinds, ok := memo[name]; ok {
				return kinds, nil
			}
			if visiting[name] {
				return 0, fmt.Errorf("%w: control_proxy route %q uses a pool cycle at %q", store.ErrValidation, r.Name, name)
			}
			pool, ok := byName[name]
			if !ok {
				return 0, fmt.Errorf("%w: control_proxy route %q references unknown pool %q", store.ErrValidation, r.Name, name)
			}
			if err := pool.Validate(); err != nil {
				return 0, err
			}
			visiting[name] = true
			kinds := candidates(pool.Subscriptions, pool.Tailscale, pool.Filter)
			for _, child := range pool.Pools {
				childKinds, err := poolMembers(child)
				if err != nil {
					return 0, err
				}
				kinds |= childKinds
			}
			delete(visiting, name)
			memo[name] = kinds
			return kinds, nil
		}
		targetMembers := func(target string) (proxyCandidates, error) {
			switch target {
			case "DIRECT":
				return independentCandidate, nil
			case "PROXY":
				return members, nil
			case "REJECT":
				return 0, nil
			default:
				return poolMembers(target)
			}
		}
		kinds, err := targetMembers(r.EffectiveDefaultTarget())
		if err != nil {
			return err
		}
		for _, rule := range routing.Rules {
			targetKinds, err := targetMembers(rule.Target)
			if err != nil {
				return err
			}
			kinds |= targetKinds
		}
		members = kinds
	}
	if members == tailscaleCandidate {
		return fmt.Errorf("%w: userspace.network.control_proxy.route %q is backed exclusively by tailscale (routing loop)", store.ErrValidation, name)
	}
	return nil
}

type proxyCandidates uint8

const (
	tailscaleCandidate proxyCandidates = 1 << iota
	independentCandidate
)

func validLoopbackHTTPProxy(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.Unmap().IsLoopback() && ip.Zone() == ""
}

func controlProxyPort(raw string) uint16 {
	if !validLoopbackHTTPProxy(raw) {
		return 0
	}
	u, _ := url.Parse(raw)
	return listenerPort(u.Host)
}

// ExternalControlProxyPort returns the endpoint used by an external control
// proxy route, which is omitted from the Mihomo listener manifest.
func ExternalControlProxyPort(cfg store.TailscaleConfig, routes []route.Route) uint16 {
	_, listen := (configSnapshot{tsCfg: cfg, routes: routes}).externalControlProxy()
	return listenerPort(listen)
}

// ValidateExternalControlProxyPublication checks an external declaration
// against the last published configuration and owned Gate mappings.
func ValidateExternalControlProxyPublication(cfg store.TailscaleConfig, routes []route.Route, published store.RuntimeState, gates store.GateRuntimeState, bundle store.SnapshotBundle) error {
	snap := configSnapshot{tsCfg: cfg, routes: routes}
	external, listen := snap.externalControlProxy()
	if listen == "" {
		return nil
	}
	port := listenerPort(listen)
	for _, lease := range gates.Leases {
		if leaseTargetPort(lease) == port {
			return store.ControlError("gate_conflict", "the external Tailscale control proxy endpoint is exposed through Gate", nil)
		}
	}
	for name, active := range published.Routes {
		if active.Type != string(route.External) && active.ListenPort == port &&
			!PublishedControlProxyEligible(name, active, bundle) {
			return fmt.Errorf("%w: external control_proxy route %q aliases an ineligible published route %q", store.ErrValidation, external.Name, name)
		}
	}
	return nil
}

// PublishedControlProxyEligible checks the candidates actually installed in
// Mihomo. Desired declarations can differ from this verified snapshot.
func PublishedControlProxyEligible(name string, active store.ActiveRouteState, bundle store.SnapshotBundle) bool {
	for _, r := range bundle.Manifest.Routes {
		if r.Name != name {
			continue
		}
		if r.ListenPort != active.ListenPort || r.ProxyURL != active.ProxyURL || r.BreakerTripped {
			return false
		}
		independent := func(candidates []string) bool {
			return slices.ContainsFunc(candidates, func(candidate string) bool {
				return !strings.HasPrefix(candidate, "hoopa-ts-")
			})
		}
		if r.RuleMode != "rules" {
			return independent(r.Candidates) || (len(r.Candidates) == 0 && r.EmptyPolicy == "direct")
		}
		var compiled struct {
			SubRules map[string][]string `yaml:"sub-rules"`
		}
		if yaml.Unmarshal(bundle.YAML, &compiled) != nil {
			return false
		}
		for _, rule := range compiled.SubRules[r.SubruleName] {
			trimmed := strings.TrimSuffix(rule, ",no-resolve")
			target := trimmed[strings.LastIndexByte(trimmed, ',')+1:]
			switch target {
			case "DIRECT":
				// The built-in Tailnet bypasses only match Tailnet destinations.
				if !isTailnetBypassRule(trimmed) {
					return true
				}
			case r.GroupName, r.AutoGroupName:
				if target != "" && independent(r.Candidates) {
					return true
				}
			default:
				for _, pool := range bundle.Manifest.Pools {
					if target == pool.GroupName && !pool.BreakerTripped && independent(pool.Candidates) {
						return true
					}
				}
			}
		}
	}
	return false
}

func isTailnetBypassRule(rule string) bool {
	switch rule {
	case "IP-CIDR,100.64.0.0/10,DIRECT", "IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT", "DOMAIN-SUFFIX,ts.net,DIRECT":
		return true
	}
	return false
}

// ResolveControlProxyURL returns a usable published loopback HTTP proxy, or a
// degraded status with an empty URL if the configured endpoint cannot be used.
func ResolveControlProxyURL(cfg store.TailscaleConfig, published map[string]store.ActiveRouteState, breakers map[string]struct{}) (string, string, error) {
	name := controlProxyRoute(cfg)
	if name == "" {
		return "", "direct", nil
	}
	active, ok := published[name]
	_, tripped := breakers["route:"+name]
	if !ok || active.Status != "available" || tripped {
		return "", "degraded", nil
	}
	if !validLoopbackHTTPProxy(active.ProxyURL) {
		return "", "degraded", fmt.Errorf("%w: published control_proxy route %q must resolve to a loopback HTTP proxy URL", store.ErrValidation, name)
	}
	return active.ProxyURL, "available", nil
}
