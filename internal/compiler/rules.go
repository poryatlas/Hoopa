package compiler

import (
	"errors"
	"io/fs"
	"net/netip"
	"sort"
	"strings"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// CompiledRule represents one ordered Mihomo routing rule with provenance for
// both YAML emission and offline policy simulation.
type CompiledRule struct {
	Source    string
	MatchType string
	Value     string
	Target    string
	NoResolve bool
}

func (r CompiledRule) MihomoRule() string {
	if r.MatchType == "MATCH" {
		return "MATCH," + r.Target
	}
	rule := r.MatchType + "," + r.Value + "," + r.Target
	if r.NoResolve {
		rule += ",no-resolve"
	}
	return rule
}

func compiledFromPolicyRule(source string, entry policy.Rule, target string) CompiledRule {
	matchType := strings.ReplaceAll(strings.ToUpper(entry.Type), "_", "-")
	noResolve := entry.Type == "ip_cidr" || entry.Type == "ip_cidr6" || entry.Type == "geoip"
	return CompiledRule{
		Source:    source,
		MatchType: matchType,
		Value:     entry.Value,
		Target:    target,
		NoResolve: noResolve,
	}
}

func compiledFromSubRule(entry sub.SubRule, target string) CompiledRule {
	resolved := target
	switch entry.Action {
	case "direct":
		resolved = "DIRECT"
	case "reject":
		resolved = "REJECT"
	}
	return CompiledRule{
		Source:    "subscription",
		MatchType: entry.MatchType,
		Value:     entry.Value,
		Target:    resolved,
		NoResolve: entry.NoResolve,
	}
}

// compileSplitRules produces the ordered, deduplicated rule stack for a
// rule-routed listener. In custom and hybrid modes, local priority is
// whitelist -> reject -> blacklist -> gfwlist/subscription -> MATCH.
func compileSplitRules(mode string, p policy.RoutingPolicy, gfw policy.GFWListRules, subRules []sub.SubRule, target string) []CompiledRule {
	rules := make([]CompiledRule, 0, len(p.Whitelist)+len(p.Reject)+len(p.Blacklist)+len(gfw.DirectDomains)+len(gfw.ProxyDomains)+len(subRules)+1)
	terminal := CompiledRule{Source: "match", MatchType: "MATCH", Target: "DIRECT"}
	switch mode {
	case "", "custom":
		for _, entry := range p.Whitelist {
			rules = append(rules, compiledFromPolicyRule("whitelist", entry, "DIRECT"))
		}
		for _, entry := range p.Reject {
			rules = append(rules, compiledFromPolicyRule("reject", entry, "REJECT"))
		}
		for _, entry := range p.Blacklist {
			rules = append(rules, compiledFromPolicyRule("blacklist", entry, target))
		}
		for _, domain := range gfw.DirectDomains {
			rules = append(rules, CompiledRule{Source: "gfwlist-direct", MatchType: "DOMAIN-SUFFIX", Value: domain, Target: "DIRECT"})
		}
		for _, domain := range gfw.ProxyDomains {
			rules = append(rules, CompiledRule{Source: "gfwlist-proxy", MatchType: "DOMAIN-SUFFIX", Value: domain, Target: target})
		}
	case "hybrid":
		for _, entry := range p.Whitelist {
			rules = append(rules, compiledFromPolicyRule("whitelist", entry, "DIRECT"))
		}
		for _, entry := range p.Reject {
			rules = append(rules, compiledFromPolicyRule("reject", entry, "REJECT"))
		}
		for _, entry := range p.Blacklist {
			rules = append(rules, compiledFromPolicyRule("blacklist", entry, target))
		}
		for _, entry := range subRules {
			if entry.MatchType == "MATCH" {
				terminal = compiledFromSubRule(entry, target)
				break
			}
			rules = append(rules, compiledFromSubRule(entry, target))
		}
	case "subscription":
		for _, entry := range subRules {
			if entry.MatchType == "MATCH" {
				terminal = compiledFromSubRule(entry, target)
				break
			}
			rules = append(rules, compiledFromSubRule(entry, target))
		}
	}
	seen := make(map[string]struct{}, len(rules))
	unique := rules[:0]
	for _, entry := range rules {
		rendered := entry.MihomoRule()
		if _, exists := seen[rendered]; !exists {
			unique = append(unique, entry)
			seen[rendered] = struct{}{}
		}
	}
	return append(unique, terminal)
}

func resolveRuleTarget(raw, routeTarget string, poolTargets map[string]string, routeNames map[string]struct{}) (string, error) {
	switch raw {
	case store.RingTarget:
		return store.RingProxy, nil
	case "DIRECT", "REJECT":
		return raw, nil
	case "PROXY":
		if routeTarget == "" {
			return "", invalidf("rule target PROXY requires route subscriptions")
		}
		return routeTarget, nil
	default:
		if group, ok := poolTargets[raw]; ok {
			return group, nil
		}
		if _, isRoute := routeNames[raw]; isRoute {
			return "", invalidf("routing rules cannot target route %q; declare an internal pool instead", raw)
		}
		return "", invalidf("routing rule references undeclared pool %q", raw)
	}
}

// RuleSetCompiledInput supplies preloaded Phase A inlined rules and Phase B
// local .mrs providers to rule_mode: rules compilation and offline policy test.
type RuleSetCompiledInput struct {
	Inlined map[string][]policy.Rule
	MRS     map[string]policy.RuleSetConfig
}

// compileOrderedRules builds the Mihomo sub-rule sequence for rule_mode: rules
// using routing.yaml's global ordered rules: list and the route's default_target.
func compileOrderedRules(p policy.RoutingPolicy, gfw policy.GFWListRules, rsInput RuleSetCompiledInput, routeTarget, defaultTarget string, poolTargets map[string]string, routeNames map[string]struct{}) ([]CompiledRule, error) {
	resolvedDefault, err := resolveRuleTarget(defaultTarget, routeTarget, poolTargets, routeNames)
	if err != nil {
		return nil, err
	}
	rules := make([]CompiledRule, 0, len(p.Rules)+1)
	for _, entry := range p.Rules {
		resolvedTarget, err := resolveRuleTarget(entry.Target, routeTarget, poolTargets, routeNames)
		if err != nil {
			return nil, err
		}
		switch entry.Type {
		case "whitelist":
			for _, w := range p.Whitelist {
				rules = append(rules, compiledFromPolicyRule("rules:whitelist", w, resolvedTarget))
			}
		case "reject":
			for _, r := range p.Reject {
				rules = append(rules, compiledFromPolicyRule("rules:reject", r, resolvedTarget))
			}
		case "blacklist":
			for _, b := range p.Blacklist {
				rules = append(rules, compiledFromPolicyRule("rules:blacklist", b, resolvedTarget))
			}
		case "gfwlist":
			for _, domain := range gfw.DirectDomains {
				rules = append(rules, CompiledRule{Source: "rules:gfwlist-direct", MatchType: "DOMAIN-SUFFIX", Value: domain, Target: "DIRECT"})
			}
			for _, domain := range gfw.ProxyDomains {
				rules = append(rules, CompiledRule{Source: "rules:gfwlist-proxy", MatchType: "DOMAIN-SUFFIX", Value: domain, Target: resolvedTarget})
			}
		case "ruleset":
			if cfgRS, isMRS := rsInput.MRS[entry.Value]; isMRS {
				rules = append(rules, CompiledRule{
					Source:    "ruleset-mrs:" + entry.Value,
					MatchType: "RULE-SET",
					Value:     "hoopa-rs::" + entry.Value,
					Target:    resolvedTarget,
					NoResolve: cfgRS.Behavior == "ipcidr",
				})
				continue
			}
			inlined, ok := rsInput.Inlined[entry.Value]
			if !ok {
				return nil, invalidf("routing rule references unloaded ruleset %q", entry.Value)
			}
			for _, r := range inlined {
				rules = append(rules, compiledFromPolicyRule("ruleset:"+entry.Value, r, resolvedTarget))
			}
		default:
			rules = append(rules, compiledFromPolicyRule("rules", policy.Rule{Type: entry.Type, Value: entry.Value}, resolvedTarget))
		}
	}
	seen := make(map[string]struct{}, len(rules))
	unique := rules[:0]
	for _, entry := range rules {
		rendered := entry.MihomoRule()
		if _, exists := seen[rendered]; !exists {
			unique = append(unique, entry)
			seen[rendered] = struct{}{}
		}
	}
	return append(unique, CompiledRule{Source: "match", MatchType: "MATCH", Target: resolvedDefault}), nil
}

// ringRules is shared by snapshot rendering and the offline policy simulator.
// Only local rules can resolve to the reserved proxy. An auto guard is fixed
// even when the ordinary selector is empty or has a manual selection.
func ringRules(r route.Route, ordinary []CompiledRule, tripped bool) ([]CompiledRule, error) {
	var prefix []CompiledRule
	var normalizedDomains []string
	if r.Ring == "auto" {
		target := store.RingProxy
		if tripped {
			target = "REJECT"
		}
		prefix = []CompiledRule{
			{"ring-auto", "IP-CIDR", "100.64.0.0/10", target, true},
			{"ring-auto", "IP-CIDR6", "fd7a:115c:a1e0::/48", target, true},
			{"ring-auto", "DOMAIN-SUFFIX", "ts.net", target, false},
		}
		var exact, suffixes []string
		seen := make(map[string]struct{}, len(r.RingDomains))
		for _, raw := range r.RingDomains {
			domain, ok := store.NormalizeRingDomain(raw)
			if !ok {
				domain = strings.ToLower(strings.TrimSuffix(raw, "."))
			}
			if _, dup := seen[domain]; dup {
				continue
			}
			seen[domain] = struct{}{}
			normalizedDomains = append(normalizedDomains, domain)
			if suffix, isWild := strings.CutPrefix(domain, "*."); isWild {
				suffixes = append(suffixes, suffix)
			} else {
				exact = append(exact, domain)
			}
		}
		sort.Strings(exact)
		sort.Strings(suffixes)
		for _, domain := range exact {
			prefix = append(prefix, CompiledRule{"ring-auto", "DOMAIN", domain, target, false})
		}
		for _, suffix := range suffixes {
			prefix = append(prefix, CompiledRule{"ring-auto", "DOMAIN-SUFFIX", suffix, target, false})
		}
	}
	for _, entry := range ordinary {
		if entry.Target == store.RingProxy {
			entry.Source = "ring-rule"
			if tripped {
				entry.Target = "REJECT"
			}
		}
		if r.Ring == "auto" {
			if entry.Source == "tailscale-coexistence" {
				continue
			}
			if entry.Target == "REJECT" && (entry.Source == "reject" || strings.HasPrefix(entry.Source, "rules")) && overlapsRing(entry, normalizedDomains) {
				return nil, invalidf("route %q Ring prefix conflicts with an explicit REJECT", r.Name)
			}
			if entry.Source == "ring-rule" && coveredByRingPrefix(entry, normalizedDomains) {
				continue
			}
		}
		prefix = append(prefix, entry)
	}
	return prefix, nil
}

func overlapsRing(rule CompiledRule, domains []string) bool {
	switch rule.MatchType {
	case "DOMAIN", "DOMAIN-SUFFIX":
		val := strings.ToLower(strings.TrimSuffix(rule.Value, "."))
		if val == "ts.net" || strings.HasSuffix(val, ".ts.net") {
			return true
		}
		if rule.MatchType == "DOMAIN-SUFFIX" && val == "net" {
			return true
		}
		for _, d := range domains {
			if suffix, isWild := strings.CutPrefix(d, "*."); isWild {
				if val == suffix || strings.HasSuffix(val, "."+suffix) {
					return true
				}
				if rule.MatchType == "DOMAIN-SUFFIX" && strings.HasSuffix(suffix, "."+val) {
					return true
				}
			} else if d == val || (rule.MatchType == "DOMAIN-SUFFIX" && strings.HasSuffix(d, "."+val)) {
				return true
			}
		}
	case "IP-CIDR", "IP-CIDR6":
		p, err := netip.ParsePrefix(rule.Value)
		return err == nil && (p.Overlaps(netip.MustParsePrefix("100.64.0.0/10")) || p.Overlaps(netip.MustParsePrefix("fd7a:115c:a1e0::/48")))
	}
	return false
}

func coveredByRingPrefix(rule CompiledRule, domains []string) bool {
	switch rule.MatchType {
	case "DOMAIN", "DOMAIN-SUFFIX":
		val := strings.ToLower(strings.TrimSuffix(rule.Value, "."))
		if val == "ts.net" || strings.HasSuffix(val, ".ts.net") {
			return true
		}
		for _, d := range domains {
			if suffix, isWild := strings.CutPrefix(d, "*."); isWild {
				if val == suffix || strings.HasSuffix(val, "."+suffix) {
					return true
				}
			} else if rule.MatchType == "DOMAIN" && d == val {
				return true
			}
		}
	case "IP-CIDR", "IP-CIDR6":
		p, err := netip.ParsePrefix(rule.Value)
		if err != nil {
			return false
		}
		for _, protected := range []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")} {
			if p.Addr().Is4() == protected.Addr().Is4() && protected.Contains(p.Addr()) && p.Bits() >= protected.Bits() {
				return true
			}
		}
	}
	return false
}

func renderCompiledRules(compiled []CompiledRule) []string {
	rendered := make([]string, len(compiled))
	for i, rule := range compiled {
		rendered[i] = rule.MihomoRule()
	}
	return rendered
}

func splitRules(mode string, p policy.RoutingPolicy, gfw policy.GFWListRules, subRules []sub.SubRule, target string) []string {
	return renderCompiledRules(compileSplitRules(mode, p, gfw, subRules, target))
}

// PolicyTestResult describes the deterministic offline rule evaluation outcome
// for a single domain or IP address on a declared route.
type PolicyTestResult struct {
	Input               string   `json:"input"`
	InputKind           string   `json:"input_kind"`
	Route               string   `json:"route"`
	RouteType           string   `json:"route_type"`
	RuleMode            string   `json:"rule_mode,omitempty"`
	Matched             bool     `json:"matched"`
	Source              string   `json:"source"`
	MatchType           string   `json:"match_type,omitempty"`
	RuleValue           string   `json:"rule_value,omitempty"`
	Rule                string   `json:"rule"`
	Target              string   `json:"target"`
	Action              string   `json:"action"`
	RuleIndex           int      `json:"rule_index,omitempty"`
	UninspectedRuleSets []string `json:"uninspected_rulesets,omitempty"`
	Note                string   `json:"note,omitempty"`
}

// EvaluatePolicy simulates routing policy matching completely offline without
// modifying state or making external network requests.
func EvaluatePolicy(paths store.Paths, routeName, rawInput string) (PolicyTestResult, error) {
	inputKind, normalizedInput, addr, err := parsePolicyTestInput(rawInput)
	if err != nil {
		return PolicyTestResult{}, err
	}
	lock, err := paths.LockConfig(false)
	if err != nil {
		return PolicyTestResult{}, err
	}
	defer lock.Close()
	cfg, err := lock.LoadConfig()
	if err != nil {
		return PolicyTestResult{}, err
	}
	routesFile, err := route.LoadRoutes(lock)
	if err != nil {
		return PolicyTestResult{}, err
	}
	selected, err := selectRouteForPolicyTest(routesFile.Routes, cfg.DefaultRoute, routeName)
	if err != nil {
		return PolicyTestResult{}, err
	}
	if err := selected.Validate(); err != nil {
		return PolicyTestResult{}, err
	}
	base := PolicyTestResult{
		Input:     normalizedInput,
		InputKind: inputKind,
		Route:     selected.Name,
		RouteType: string(selected.Type),
	}
	switch selected.Type {
	case route.External:
		base.Matched = true
		base.Source = "external"
		base.Rule = "EXTERNAL"
		base.Target = selected.ProxyURL
		base.Action = "external"
		return base, nil
	case route.Pinned:
		base.Matched = true
		base.Source = "pinned"
		base.Rule = "PINNED"
		base.Target = "hoopa-route::" + selected.Name
		if selected.IsRingPinned() {
			if _, err := loadRingIntent(lock, cfg, []route.Route{selected}, policy.RoutingPolicy{}, Options{StateDir: paths.StateDir}); err != nil {
				return PolicyTestResult{}, err
			}
			base.Target = store.RingProxy
		}
		base.Action = "proxy"
		return base, nil
	}

	cache, err := openReadOnlyRole(paths.CacheDir)
	if err != nil {
		return PolicyTestResult{}, err
	}
	if cache != nil {
		defer cache.Close()
	}
	routing, err := policy.LoadRoutingPolicy(lock.Root())
	if err != nil {
		return PolicyTestResult{}, err
	}
	if _, err := loadRingIntent(lock, cfg, routesFile.Routes, routing, Options{StateDir: paths.StateDir}); err != nil {
		return PolicyTestResult{}, err
	}
	gfwlist, err := policy.LoadGFWList(cache, routing.GFWList.Enabled)
	if err != nil {
		return PolicyTestResult{}, err
	}
	ruleMode := selected.EffectiveRuleMode()
	base.RuleMode = ruleMode
	var compiled []CompiledRule
	if ruleMode == "rules" {
		poolsFile, err := route.LoadPools(lock)
		if err != nil {
			return PolicyTestResult{}, err
		}
		poolTargets := make(map[string]string, len(poolsFile.Pools))
		for _, p := range poolsFile.Pools {
			poolTargets[p.Name] = "hoopa-pool::" + p.Name
		}
		routeNames := make(map[string]struct{}, len(routesFile.Routes))
		for _, r := range routesFile.Routes {
			routeNames[r.Name] = struct{}{}
		}
		routeTarget := ""
		if !selected.IsPureDispatcher() {
			routeTarget = "hoopa-route::" + selected.Name
		}
		rsInput, _, _, err := loadReferencedRuleSets(cache, routing)
		if err != nil {
			return PolicyTestResult{}, err
		}
		compiled, err = compileOrderedRules(routing, gfwlist, rsInput, routeTarget, selected.EffectiveDefaultTarget(), poolTargets, routeNames)
		if err != nil {
			return PolicyTestResult{}, err
		}
	} else {
		var subRules []sub.SubRule
		if src := selected.EffectiveRuleSource(); src != "" {
			if _, err := sub.LoadSource(lock.Root(), src); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return PolicyTestResult{}, invalidf("route %q references undeclared subscription %q", selected.Name, src)
				}
				return PolicyTestResult{}, err
			}
			cached, err := sub.LoadCached(cache, src)
			if err != nil {
				return PolicyTestResult{}, err
			}
			subRules = cached.Rules
		}
		target := "hoopa-route::" + selected.Name
		compiled = compileSplitRules(ruleMode, routing, gfwlist, subRules, target)
	}

	compiled, err = ringRules(selected, compiled, false)
	if err != nil {
		return PolicyTestResult{}, err
	}
	var geoSiteData, geoIPData []byte
	var geoSiteLoaded, geoIPLoaded bool
	uninspectedSeen := make(map[string]struct{})
	for idx, rule := range compiled {
		if rule.MatchType == "RULE-SET" {
			rsName := strings.TrimPrefix(rule.Value, "hoopa-rs::")
			if _, seen := uninspectedSeen[rsName]; !seen {
				uninspectedSeen[rsName] = struct{}{}
				base.UninspectedRuleSets = append(base.UninspectedRuleSets, rsName)
			}
			continue
		}
		matched, err := matchCompiledRule(rule, inputKind, normalizedInput, addr, func() ([]byte, error) {
			if !geoSiteLoaded {
				var readErr error
				geoSiteData, _, readErr = core.ReadGeoData(cache, cfg.Core.GeoDataDir, core.GeoSiteFile)
				if readErr != nil {
					return nil, invalidf("required %s is unreadable: %v", core.GeoSiteFile, store.Redact(readErr.Error()))
				}
				geoSiteLoaded = true
			}
			return geoSiteData, nil
		}, func() ([]byte, error) {
			if !geoIPLoaded {
				var readErr error
				geoIPData, _, readErr = core.ReadGeoData(cache, cfg.Core.GeoDataDir, core.GeoIPFile)
				if readErr != nil {
					return nil, invalidf("required %s is unreadable: %v", core.GeoIPFile, store.Redact(readErr.Error()))
				}
				geoIPLoaded = true
			}
			return geoIPData, nil
		})
		if err != nil {
			return PolicyTestResult{}, err
		}
		if matched {
			base.Matched = true
			base.Source = rule.Source
			base.MatchType = rule.MatchType
			base.RuleValue = rule.Value
			base.Rule = rule.MihomoRule()
			base.Target = rule.Target
			base.Action = actionForTarget(rule.Target)
			base.RuleIndex = idx + 1
			if len(base.UninspectedRuleSets) > 0 {
				base.Note = "binary .mrs ruleset(s) evaluated earlier could not be inspected offline: " + strings.Join(base.UninspectedRuleSets, ", ")
			}
			return base, nil
		}
	}
	return base, nil
}

func parsePolicyTestInput(raw string) (kind, normalized string, addr netip.Addr, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/,") {
		return "", "", netip.Addr{}, invalidf("policy test target must be a valid domain or IP address")
	}
	if parsed, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
		parsed = parsed.Unmap()
		return "ip", parsed.String(), parsed, nil
	}
	domain := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	if !policy.ValidDomain(domain) {
		return "", "", netip.Addr{}, invalidf("policy test target must be a valid domain or IP address")
	}
	return "domain", domain, netip.Addr{}, nil
}

func findRouteByName(routes []route.Route, name string) int {
	for i, r := range routes {
		if r.Name == name {
			return i
		}
	}
	return -1
}

func selectRouteForPolicyTest(routes []route.Route, defaultRoute, requested string) (route.Route, error) {
	if requested != "" {
		idx := findRouteByName(routes, requested)
		if idx < 0 {
			return route.Route{}, &route.UnavailableError{Route: requested, Code: "route_not_found"}
		}
		return routes[idx], nil
	}
	if defaultRoute != "" {
		if idx := findRouteByName(routes, defaultRoute); idx >= 0 {
			return routes[idx], nil
		}
	}
	var ruleRouted []route.Route
	for _, r := range routes {
		if r.Type == route.RuleRouted {
			ruleRouted = append(ruleRouted, r)
		}
	}
	if len(ruleRouted) == 1 {
		return ruleRouted[0], nil
	}
	if len(routes) == 0 {
		return route.Route{}, invalidf("no routes declared; add a route or specify --route")
	}
	return route.Route{}, invalidf("specify --route <name> or set a default route")
}

func matchCompiledRule(rule CompiledRule, inputKind, domain string, addr netip.Addr, loadGeoSite, loadGeoIP func() ([]byte, error)) (bool, error) {
	switch rule.MatchType {
	case "MATCH":
		return true, nil
	case "DOMAIN":
		return inputKind == "domain" && domain == rule.Value, nil
	case "DOMAIN-SUFFIX":
		return inputKind == "domain" && (domain == rule.Value || strings.HasSuffix(domain, "."+rule.Value)), nil
	case "DOMAIN-KEYWORD":
		return inputKind == "domain" && strings.Contains(domain, rule.Value), nil
	case "GEOSITE":
		if inputKind != "domain" {
			return false, nil
		}
		data, err := loadGeoSite()
		if err != nil {
			return false, err
		}
		return core.MatchGeoSite(data, rule.Value, domain)
	case "IP-CIDR", "IP-CIDR6":
		if inputKind != "ip" {
			return false, nil
		}
		prefix, err := netip.ParsePrefix(rule.Value)
		if err != nil {
			return false, nil
		}
		return prefix.Addr().Is4() == addr.Is4() && prefix.Contains(addr), nil
	case "GEOIP":
		if inputKind != "ip" {
			return false, nil
		}
		data, err := loadGeoIP()
		if err != nil {
			return false, err
		}
		return core.MatchGeoIP(data, rule.Value, addr)
	default:
		return false, nil
	}
}

func actionForTarget(target string) string {
	switch target {
	case "DIRECT":
		return "direct"
	case "REJECT":
		return "reject"
	default:
		return "proxy"
	}
}
