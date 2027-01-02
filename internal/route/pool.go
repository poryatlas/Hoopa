package route

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

const MaxPoolDepth = 3

type Pool store.PoolDeclaration

type PoolsFile struct {
	SchemaVersion string `yaml:"schema_version"`
	Pools         []Pool `yaml:"pools"`
}

func LoadPools(lock *store.ConfigLock) (PoolsFile, error) {
	data, err := lock.ReadPools()
	if errors.Is(err, fs.ErrNotExist) {
		return PoolsFile{SchemaVersion: store.SchemaVersion, Pools: []Pool{}}, nil
	}
	if err != nil {
		return PoolsFile{}, err
	}
	var file PoolsFile
	if err := store.DecodeYAML(data, &file); err != nil {
		return PoolsFile{}, err
	}
	if file.SchemaVersion != store.SchemaVersion || file.Pools == nil {
		return PoolsFile{}, fmt.Errorf("%w: pools.yaml must contain a v1 pool list", store.ErrValidation)
	}
	names := make(map[string]struct{}, len(file.Pools))
	for _, declared := range file.Pools {
		if _, exists := names[declared.Name]; exists {
			return PoolsFile{}, invalidf("duplicate pool name %q", declared.Name)
		}
		names[declared.Name] = struct{}{}
	}
	return file, nil
}

func (p Pool) IsComposite() bool { return len(p.Pools) > 0 }

func (p Pool) Kind() string {
	if p.IsComposite() {
		return "composite"
	}
	return "leaf"
}

func (p Pool) EffectiveEmptyPolicy() string {
	if p.EmptyPolicy == "" {
		return "block"
	}
	return p.EmptyPolicy
}

func (p Pool) EffectiveStrategy() string {
	if p.Strategy == "" {
		return "select"
	}
	return p.Strategy
}

func (p Pool) EffectiveStrategyOptions(cfg store.Config) EffectiveStrategyOptions {
	return effectiveStrategyOptions(p.StrategyOptions, cfg)
}

func isReservedTargetName(name string) bool {
	switch strings.ToUpper(name) {
	case "DIRECT", "REJECT", "PROXY", "PASS", "COMPATIBLE":
		return true
	default:
		return false
	}
}

func (p Pool) Validate() error {
	if err := store.ValidateRouteName(p.Name); err != nil {
		return err
	}
	if isReservedTargetName(p.Name) {
		return invalidf("pool name %q is reserved", p.Name)
	}
	switch p.EffectiveEmptyPolicy() {
	case "block", "reject":
	default:
		return invalidf("pool %q empty_policy must be block or reject", p.Name)
	}
	hasLeafSources := len(p.Subscriptions) > 0 || len(p.Tailscale) > 0
	hasPools := len(p.Pools) > 0
	if hasLeafSources == hasPools {
		return invalidf("pool %q must declare either subscriptions/tailscale or pools (not both and not neither)", p.Name)
	}
	if hasPools {
		if len(p.Filter.Include) != 0 || len(p.Filter.Exclude) != 0 || len(p.Filter.Nodes) != 0 {
			return invalidf("composite pool %q cannot configure filter", p.Name)
		}
		seen := make(map[string]struct{}, len(p.Pools))
		for _, child := range p.Pools {
			if err := store.ValidateRouteName(child); err != nil || isReservedTargetName(child) {
				return invalidf("pool %q has invalid child pool name %q", p.Name, child)
			}
			if child == p.Name {
				return invalidf("pool %q cannot reference itself", p.Name)
			}
			if _, dup := seen[child]; dup {
				return invalidf("pool %q lists duplicate child pool %q", p.Name, child)
			}
			seen[child] = struct{}{}
		}
	} else {
		for _, sub := range p.Subscriptions {
			if !subscriptionName.MatchString(sub) || strings.HasPrefix(sub, "hoopa-") {
				return invalidf("pool %q has an invalid subscription name", p.Name)
			}
		}
		if err := validateTailscaleRefs(fmt.Sprintf("pool %q", p.Name), p.Tailscale); err != nil {
			return err
		}
		if err := validateFilterWithTailscale(fmt.Sprintf("pool %q", p.Name), p.Filter, p.Subscriptions, p.Tailscale); err != nil {
			return err
		}
	}
	return validateStrategy(fmt.Sprintf("pool %q", p.Name), p.EffectiveStrategy(), p.StrategyOptions)
}

func (p Pool) FilterCandidates(available []string) []string {
	return filterOrderedCandidates(p.Filter, available)
}

// ValidatePools verifies every pool declaration, global name uniqueness against
// routes, subscription existence, and bounded acyclic DAG composition (<= MaxPoolDepth).
func ValidatePools(pools []Pool, routes []Route, subscriptions map[string]struct{}) error {
	return ValidatePoolsWithTailscale(pools, routes, subscriptions, nil)
}

// ValidatePoolsWithTailscale verifies pool declarations including declared
// active Tailscale outbounds from config/tailscale.yaml.
func ValidatePoolsWithTailscale(pools []Pool, routes []Route, subscriptions map[string]struct{}, tailscaleOutbounds map[string]store.DeclaredTailscaleOutbound) error {
	routeNames := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		routeNames[r.Name] = struct{}{}
	}
	byName := make(map[string]Pool, len(pools))
	for _, p := range pools {
		if err := p.Validate(); err != nil {
			return err
		}
		if _, dup := byName[p.Name]; dup {
			return invalidf("duplicate pool name %q", p.Name)
		}
		if _, collides := routeNames[p.Name]; collides {
			return invalidf("pool %q collides with route %q", p.Name, p.Name)
		}
		byName[p.Name] = p
		for _, sub := range p.Subscriptions {
			if _, ok := subscriptions[sub]; !ok {
				return invalidf("pool %q references undeclared subscription %q", p.Name, sub)
			}
		}
		for _, ts := range p.Tailscale {
			if _, ok := tailscaleOutbounds[ts]; !ok {
				return invalidf("pool %q references undeclared or inactive tailscale outbound %q", p.Name, ts)
			}
		}
	}
	// Check child references, acyclicity, and max nesting depth.
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(pools))
	depth := make(map[string]int, len(pools))
	var visit func(name string) (int, error)
	visit = func(name string) (int, error) {
		switch state[name] {
		case visiting:
			return 0, invalidf("pool dependency cycle involving %q", name)
		case visited:
			return depth[name], nil
		}
		state[name] = visiting
		p := byName[name]
		maxChildDepth := 0
		for _, child := range p.Pools {
			if _, ok := byName[child]; !ok {
				if _, isRoute := routeNames[child]; isRoute {
					return 0, invalidf("pool %q cannot reference route %q; composite pools may only reference other pools", name, child)
				}
				return 0, invalidf("pool %q references undeclared child pool %q", name, child)
			}
			d, err := visit(child)
			if err != nil {
				return 0, err
			}
			if d > maxChildDepth {
				maxChildDepth = d
			}
		}
		d := 1 + maxChildDepth
		if d > MaxPoolDepth {
			return 0, invalidf("pool %q exceeds maximum nesting depth %d (got %d)", name, MaxPoolDepth, d)
		}
		state[name] = visited
		depth[name] = d
		return d, nil
	}
	for _, p := range pools {
		if _, err := visit(p.Name); err != nil {
			return err
		}
	}
	return nil
}

// TopologicalPools returns pools ordered leaves-first (dependencies before dependents),
// with deterministic alphabetical order among peers.
func TopologicalPools(pools []Pool) ([]Pool, error) {
	var sorted []Pool
	if pools != nil {
		sorted = make([]Pool, len(pools))
		copy(sorted, pools)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	byName := make(map[string]Pool, len(sorted))
	for _, p := range sorted {
		byName[p.Name] = p
	}
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(sorted))
	ordered := make([]Pool, 0, len(sorted))
	var dfs func(name string) error
	dfs = func(name string) error {
		switch state[name] {
		case visiting:
			return invalidf("pool dependency cycle involving %q", name)
		case visited:
			return nil
		}
		state[name] = visiting
		p, ok := byName[name]
		if !ok {
			return invalidf("undeclared pool %q", name)
		}
		for _, child := range p.Pools {
			if err := dfs(child); err != nil {
				return err
			}
		}
		state[name] = visited
		ordered = append(ordered, p)
		return nil
	}
	for _, p := range sorted {
		if err := dfs(p.Name); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}

func validateTailscaleRefs(owner string, refs []string) error {
	seen := make(map[string]struct{}, len(refs))
	for _, alias := range refs {
		if alias != "default" {
			if err := store.ValidateTailscaleOutboundName(alias); err != nil {
				return invalidf("%s has an invalid tailscale outbound name %q", owner, alias)
			}
		}
		if _, dup := seen[alias]; dup {
			return invalidf("%s lists duplicate tailscale outbound %q", owner, alias)
		}
		seen[alias] = struct{}{}
	}
	return nil
}

func validateFilter(owner string, filter Filter, subscriptions []string) error {
	return validateFilterWithTailscale(owner, filter, subscriptions, nil)
}

func validateFilterWithTailscale(owner string, filter Filter, subscriptions, tailscale []string) error {
	for _, patterns := range [][]string{filter.Include, filter.Exclude} {
		for _, pattern := range patterns {
			if _, err := regexp.Compile(pattern); err != nil {
				return invalidf("%s has an invalid filter regexp", owner)
			}
		}
	}
	for _, node := range filter.Nodes {
		if alias, isTS := strings.CutPrefix(node, "hoopa-ts-"); isTS && alias != "" {
			if !containsString(tailscale, alias) {
				return invalidf("%s filter.nodes references undeclared tailscale outbound %q", owner, node)
			}
			continue
		}
		sub, raw, ok := strings.Cut(node, "::")
		if !ok || strings.TrimSpace(raw) == "" || !containsString(subscriptions, sub) {
			return invalidf("%s filter.nodes requires <subscription>::<node> in a declared subscription", owner)
		}
	}
	return nil
}

func validateStrategy(owner, strategy string, opts *StrategyOptions) error {
	switch strategy {
	case "select":
		if opts != nil {
			return invalidf("%s strategy_options is not allowed when strategy is select", owner)
		}
		return nil
	case "url-test", "fallback":
		if opts != nil {
			if opts.URL != "" {
				if err := store.ValidateProbeURL(opts.URL); err != nil {
					return invalidf("%s strategy_options.url must be an HTTP or HTTPS URL without userinfo", owner)
				}
			}
			if opts.Interval != nil && (*opts.Interval < 15 || *opts.Interval > 86400) {
				return invalidf("%s strategy_options.interval must be between 15 and 86400", owner)
			}
			if opts.Tolerance != nil {
				if strategy != "url-test" {
					return invalidf("%s strategy_options.tolerance is only valid for url-test strategy", owner)
				}
				if *opts.Tolerance < 0 || *opts.Tolerance > 5000 {
					return invalidf("%s strategy_options.tolerance must be between 0 and 5000", owner)
				}
			}
			if opts.Timeout != nil && (*opts.Timeout < 500 || *opts.Timeout > 30000) {
				return invalidf("%s strategy_options.timeout must be between 500 and 30000", owner)
			}
		}
		return nil
	default:
		return invalidf("%s strategy must be select, url-test, or fallback", owner)
	}
}

func effectiveStrategyOptions(opts *StrategyOptions, cfg store.Config) EffectiveStrategyOptions {
	eff := EffectiveStrategyOptions{
		URL:       cfg.Probe.URL,
		Interval:  300,
		Tolerance: 50,
		Timeout:   cfg.Probe.TimeoutMS,
		Lazy:      true,
	}
	if opts == nil {
		return eff
	}
	if opts.URL != "" {
		eff.URL = opts.URL
	}
	if opts.Interval != nil {
		eff.Interval = *opts.Interval
	}
	if opts.Tolerance != nil {
		eff.Tolerance = *opts.Tolerance
	}
	if opts.Timeout != nil {
		eff.Timeout = *opts.Timeout
	}
	if opts.Lazy != nil {
		eff.Lazy = *opts.Lazy
	}
	return eff
}

func filterOrderedCandidates(filter Filter, available []string) []string {
	remaining := make(map[string]bool, len(available))
	for _, name := range available {
		remaining[name] = true
	}
	ordered := available
	if len(filter.Nodes) > 0 {
		ordered = filter.Nodes
	}
	include := compileRegexps(filter.Include)
	exclude := compileRegexps(filter.Exclude)
	candidates := []string{}
	for _, name := range ordered {
		if remaining[name] && (len(include) == 0 || matchesOne(include, name)) && !matchesOne(exclude, name) {
			candidates = append(candidates, name)
			delete(remaining, name)
		}
	}
	return candidates
}
