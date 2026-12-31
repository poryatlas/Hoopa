package compiler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

const (
	DryRunSecret    = "hoopa-dryrun-ephemeral-secret"
	maxRenderedYAML = 32 << 20
)

type Options struct {
	RingLeases     []wire.Lease
	DaemonListen   string
	StateDir       string
	PriorRoutes    map[string]store.ActiveRouteState
	Secret         string
	ActiveBreakers map[string]struct{}
}

type Candidate struct {
	Ring           *store.RingConfiguration
	RingReferenced bool
	store.SnapshotBundle
	Config              store.Config
	DesiredInputsSHA256 string
	Provenance          store.PublicationProvenance
	ProvenanceID        string
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrValidation, fmt.Sprintf(format, args...))
}

// Compile reads one desired-state view under the caller's config lock. It
// composes and checks the complete bundle in memory, without mutating state.
func Compile(lock *store.ConfigLock, cache *store.Root, opts Options) (Candidate, error) {
	if opts.Secret == "" {
		return Candidate{}, invalidf("compilation requires a controller secret")
	}
	configRoot := lock.Root()
	cfg, configBytes, err := lock.LoadConfigBytes(opts.DaemonListen)
	if err != nil {
		return Candidate{}, err
	}
	controller, _ := store.ParseLoopbackAddrPort(cfg.Core.ControllerListen)
	cfg.Core.ControllerListen = controller.String()
	routes, err := route.LoadRoutes(lock)
	if err != nil {
		return Candidate{}, err
	}
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return Candidate{}, err
	}
	subscriptions, subSources, err := loadSubscriptions(configRoot, cache, routes.Routes, poolsFile.Pools)
	if err != nil {
		return Candidate{}, err
	}
	declared := make(map[string]struct{}, len(subscriptions))
	for name := range subscriptions {
		declared[name] = struct{}{}
	}
	if err := route.ValidateRoutes(routes.Routes, cfg, opts.DaemonListen, declared); err != nil {
		return Candidate{}, err
	}
	if err := route.ValidatePools(poolsFile.Pools, routes.Routes, declared); err != nil {
		return Candidate{}, err
	}
	if err := validatePortHandoffs(routes.Routes, opts.PriorRoutes); err != nil {
		return Candidate{}, err
	}
	routing, err := policy.LoadRoutingPolicy(configRoot)
	if err != nil {
		return Candidate{}, err
	}
	intent, err := loadRingIntent(lock, cfg, routes.Routes, routing, opts)
	if err != nil {
		return Candidate{}, err
	}
	gfwlist, err := policy.LoadGFWList(cache, routing.GFWList.Enabled)
	if err != nil {
		return Candidate{}, err
	}
	override, err := policy.LoadOverride(configRoot)
	if err != nil {
		return Candidate{}, err
	}

	manifest := store.RuntimeSnapshot{
		SchemaVersion: store.SchemaVersion, CompilerVersion: store.CompilerVersionV1,
		ControllerListen: cfg.Core.ControllerListen, SubscriptionDigests: make(map[string]string),
		GeoDataDigests: make(map[string]string), Routes: []store.SnapshotRoute{},
	}
	proxies := []*yaml.Node{}
	for _, name := range slices.Sorted(maps.Keys(subscriptions)) {
		source := subscriptions[name]
		if source.SHA256 != "" {
			manifest.SubscriptionDigests[name] = source.SHA256
		}
		for _, node := range source.Nodes {
			proxies = append(proxies, node.Config)
		}
	}
	if intent.referenced {
		proxies = append(proxies, &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
			yamlStr("name"), yamlStr(store.RingProxy), yamlStr("type"), yamlStr("reject"),
		}})
	}

	slices.SortFunc(routes.Routes, func(a, b route.Route) int {
		return strings.Compare(a.Name, b.Name)
	})
	routeNames := make(map[string]struct{}, len(routes.Routes))
	for _, r := range routes.Routes {
		routeNames[r.Name] = struct{}{}
	}

	var compiled topology
	compiled.Rules = []string{"MATCH,DIRECT"}
	compiled.Listeners = []listener{}
	compiled.Groups = []selector{}

	// Compile declared pools in topological order (leaves before composites).
	poolTargets := make(map[string]string, len(poolsFile.Pools))
	poolSnapshots := make(map[string]store.SnapshotPool, len(poolsFile.Pools))
	if len(poolsFile.Pools) > 0 {
		topoPools, err := route.TopologicalPools(poolsFile.Pools)
		if err != nil {
			return Candidate{}, err
		}
		for _, p := range topoPools {
			_, tripped := opts.ActiveBreakers["pool:"+p.Name]
			sp, poolGroups, target, err := compilePool(p, cfg, subscriptions, poolSnapshots, tripped)
			if err != nil {
				return Candidate{}, err
			}
			poolSnapshots[p.Name] = sp
			poolTargets[p.Name] = target
			compiled.Groups = append(compiled.Groups, poolGroups...)
		}
		manifest.Pools = make([]store.SnapshotPool, 0, len(poolSnapshots))
		for _, name := range slices.Sorted(maps.Keys(poolSnapshots)) {
			manifest.Pools = append(manifest.Pools, poolSnapshots[name])
		}
	}

	hasRulesMode := false
	for _, r := range routes.Routes {
		if r.Type == route.RuleRouted && r.EffectiveRuleMode() == "rules" {
			hasRulesMode = true
			break
		}
	}
	var (
		rsInput       RuleSetCompiledInput
		rulesetBlobs  map[string][]byte
		ruleProviders []yamlField
		usedRuleSets  []string
	)
	if hasRulesMode {
		var rsDigests map[string]string
		rsInput, rsDigests, rulesetBlobs, err = loadReferencedRuleSets(cache, routing)
		if err != nil {
			return Candidate{}, err
		}
		if len(rsDigests) > 0 {
			manifest.RuleSetDigests = rsDigests
			ruleProviders = make([]yamlField, 0, len(rsDigests))
			for _, name := range slices.Sorted(maps.Keys(rsDigests)) {
				cfgRS := rsInput.MRS[name]
				digest := rsDigests[name]
				ruleProviders = append(ruleProviders, yamlField{
					key: "hoopa-rs::" + name,
					value: ruleProvider{
						Type:     "file",
						Behavior: cfgRS.Behavior,
						Format:   "mrs",
						Path:     "./rulesets/" + digest + ".mrs",
					},
				})
			}
		}
		for _, name := range slices.Sorted(maps.Keys(rsInput.Inlined)) {
			usedRuleSets = append(usedRuleSets, name)
		}
		for _, name := range slices.Sorted(maps.Keys(rsInput.MRS)) {
			usedRuleSets = append(usedRuleSets, name)
		}
	}

	var subrules []yamlField
	for _, r := range routes.Routes {
		if r.Type == route.External {
			continue
		}
		host := r.EffectiveListenHost(cfg)
		sr := store.SnapshotRoute{
			Name: r.Name, Type: string(r.Type), ListenHost: host, ListenPort: r.ListenPort,
			ProxyURL:     route.ListenProxyURL(host, r.ListenPort),
			NoProxy:      route.MergeNoProxy(cfg.Env.DefaultNoProxy, r.NoProxy),
			ListenerName: "hoopa-in::" + r.Name,
			EmptyPolicy:  r.EffectiveEmptyPolicy(),
			Candidates:   []string{},
		}
		if intent.referenced {
			if err := envfmt.ValidateRingNoProxy(sr.NoProxy, intent.domains, r.IsRingPinned()); err != nil {
				return Candidate{}, err
			}
		}
		inbound := listener{Name: sr.ListenerName, Type: "mixed", Listen: host, Port: r.ListenPort, UDP: false}
		_, routeTripped := opts.ActiveBreakers["route:"+r.Name]

		switch {
		case r.IsRingPinned():
			inbound.Proxy = store.RingProxy
			sr.BreakerTripped = routeTripped
			if routeTripped {
				inbound.Proxy = "REJECT"
			}
		case r.IsPureDispatcher():
			sr.BreakerTripped = routeTripped
		case routeTripped:
			sr.GroupName = "hoopa-route::" + r.Name
			sr.BreakerTripped = true
			if r.Type == route.Pinned {
				inbound.Proxy = "REJECT"
			}

		case r.Type == route.Pinned && r.HasTiers():
			sr.GroupName = "hoopa-route::" + r.Name
			tierGroups, tierNames, allCandidates, err := compilePinnedTiers(r, cfg, subscriptions)
			if err != nil {
				return Candidate{}, err
			}
			empty := len(tierNames) == 0
			if empty && r.EffectiveEmptyPolicy() == "block" {
				return Candidate{}, invalidf("route %q has no eligible proxy candidates across tiers", r.Name)
			}
			sr.EmptyRejected = empty
			sr.Candidates = allCandidates
			target := sr.GroupName
			if empty {
				target = "REJECT"
			} else {
				sr.Strategy = "fallback"
				sr.AutoGroupName = "hoopa-auto::" + r.Name
				sr.TierGroupNames = tierNames
				eff := r.EffectiveStrategyOptions(cfg)
				lazy := eff.Lazy
				autoGroup := selector{
					Name:     sr.AutoGroupName,
					Type:     "fallback",
					Proxies:  tierNames,
					URL:      eff.URL,
					Interval: eff.Interval,
					Timeout:  eff.Timeout,
					Lazy:     &lazy,
				}
				outerProxies := make([]string, 0, len(allCandidates)+1)
				outerProxies = append(outerProxies, sr.AutoGroupName)
				outerProxies = append(outerProxies, allCandidates...)
				compiled.Groups = append(compiled.Groups, tierGroups...)
				compiled.Groups = append(compiled.Groups, autoGroup, selector{Name: target, Type: "select", Proxies: outerProxies})
			}
			inbound.Proxy = target

		default:
			candidates, err := filterCandidates(r, subscriptions)
			if err != nil {
				return Candidate{}, err
			}
			empty := len(candidates) == 0
			if empty && r.EffectiveEmptyPolicy() == "block" {
				return Candidate{}, invalidf("route %q has no eligible proxy candidates", r.Name)
			}
			strategy := r.EffectiveStrategy()
			sr.GroupName = "hoopa-route::" + r.Name
			sr.EmptyRejected = empty
			sr.Candidates = candidates
			if strategy != "select" {
				sr.Strategy = strategy
			}
			target := sr.GroupName
			if empty {
				target = "REJECT"
			} else if strategy == "select" {
				compiled.Groups = append(compiled.Groups, selector{Name: target, Type: "select", Proxies: candidates})
			} else {
				sr.AutoGroupName = "hoopa-auto::" + r.Name
				eff := r.EffectiveStrategyOptions(cfg)
				lazy := eff.Lazy
				autoGroup := selector{
					Name:     sr.AutoGroupName,
					Type:     strategy,
					Proxies:  candidates,
					URL:      eff.URL,
					Interval: eff.Interval,
					Timeout:  eff.Timeout,
					Lazy:     &lazy,
				}
				if strategy == "url-test" {
					tol := eff.Tolerance
					autoGroup.Tolerance = &tol
				}
				outerProxies := make([]string, 0, len(candidates)+1)
				outerProxies = append(outerProxies, sr.AutoGroupName)
				outerProxies = append(outerProxies, candidates...)
				compiled.Groups = append(compiled.Groups, autoGroup, selector{Name: target, Type: "select", Proxies: outerProxies})
			}
			if r.RingSelectorEligible(len(candidates), routeTripped) {
				// The final group is always the manual selector. Its automatic
				// child retains only ordinary candidates.
				outer := &compiled.Groups[len(compiled.Groups)-1]
				outer.Proxies = append(slices.Clone(outer.Proxies), store.RingProxy)
				sr.Candidates = append(slices.Clone(candidates), store.RingTarget)
			}
			if r.Type == route.Pinned {
				inbound.Proxy = target
			}
		}
		if r.Type == route.RuleRouted {
			sr.SubruleName = "hoopa-subrule::" + r.Name
			inbound.Rule = sr.SubruleName
			mode := r.EffectiveRuleMode()
			if mode != "custom" {
				sr.RuleMode = mode
			}
			target := sr.GroupName
			if target != "" && (sr.EmptyRejected || routeTripped) {
				target = "REJECT"
			}
			var ordinary []CompiledRule
			if mode == "rules" {
				sr.DefaultTarget = r.DefaultTarget
				effectivePools := poolTargets
				if routeTripped {
					effectivePools = make(map[string]string, len(poolTargets))
					for name := range poolTargets {
						effectivePools[name] = "REJECT"
					}
				}
				ordinary, err = compileOrderedRules(routing, gfwlist, rsInput, target, r.EffectiveDefaultTarget(), effectivePools, routeNames)
				if err != nil {
					return Candidate{}, err
				}
			} else {
				var subRules []sub.SubRule
				if src := r.EffectiveRuleSource(); src != "" {
					subRules = subscriptions[src].Rules
				}
				ordinary = compileSplitRules(mode, routing, gfwlist, subRules, target)
			}
			guarded, err := ringRules(r, ordinary, routeTripped)
			if err != nil {
				return Candidate{}, err
			}
			subrules = append(subrules, yamlField{sr.SubruleName, renderCompiledRules(guarded)})
		}
		compiled.Listeners = append(compiled.Listeners, inbound)
		manifest.Routes = append(manifest.Routes, sr)
	}
	config, err := renderConfigWithProviders(cfg, opts.Secret, override, proxies, compiled, subrules, ruleProviders)
	if err != nil {
		return Candidate{}, err
	}
	if intent.referenced {
		// Keep the frozen suffix in the digest-covered snapshot, independently
		// of the unconditional ts.net steering rule and live authorization.
		config = append([]byte(ringSnapshotPrefix+intent.config.Node.MagicDNSSuffix+"\n"), config...)
		if len(config) > maxRenderedYAML {
			return Candidate{}, invalidf("rendered Mihomo YAML exceeds %d bytes", maxRenderedYAML)
		}
	}
	parsed, err := checkTopologyWithRuleSets(config, manifest.Routes, manifest.Pools, manifest.RuleSetDigests)
	if err != nil {
		return Candidate{}, err
	}
	needs := scanGeoData(parsed)
	geodata, err := needs.load(cache, cfg.Core.GeoDataDir)
	if err != nil {
		return Candidate{}, err
	}
	for name, data := range geodata {
		manifest.GeoDataDigests[name] = store.SHA256Hex(data)
	}
	if err := manifest.SetDigests(store.SHA256Hex(config)); err != nil {
		return Candidate{}, err
	}
	inputDigest, err := desiredInputsDigest(lock, configBytes, cache, subscriptions, routing.GFWList.Enabled, usedRuleSets, opts.ActiveBreakers, manifest)
	if err != nil {
		return Candidate{}, err
	}
	if intent.config != nil {
		raw, err := store.CanonicalJSON(intent.config)
		if err != nil {
			return Candidate{}, err
		}
		inputDigest = store.SHA256Hex([]byte(inputDigest + "\nring.yaml\n" + store.SHA256Hex(raw)))
	}
	prov, provID, err := buildProvenance(manifest, subscriptions, subSources)
	if err != nil {
		return Candidate{}, err
	}
	return Candidate{
		Ring: intent.config, RingReferenced: intent.referenced,
		SnapshotBundle: store.SnapshotBundle{Manifest: manifest, YAML: config, GeoData: geodata, RuleSetBlobs: rulesetBlobs},
		Config:         cfg, DesiredInputsSHA256: inputDigest,
		Provenance: prov, ProvenanceID: provID,
	}, nil
}

func buildProvenance(manifest store.RuntimeSnapshot, subscriptions map[string]sub.Subscription, subSources map[string]sub.SubscriptionSource) (store.PublicationProvenance, string, error) {
	subs := make([]store.ProvenanceSubscription, 0, len(subscriptions))
	for _, name := range slices.Sorted(maps.Keys(subscriptions)) {
		cached := subscriptions[name]
		decl := subSources[name]
		nodes := make([]string, 0, len(cached.Nodes))
		for _, n := range cached.Nodes {
			nodes = append(nodes, n.Name)
		}
		subs = append(subs, store.ProvenanceSubscription{
			Name:           name,
			RegistrationID: decl.RegistrationID,
			PayloadSHA256:  cached.SHA256,
			AllNodes:       nodes,
		})
	}
	routes := make([]store.ProvenanceRoute, 0, len(manifest.Routes))
	for _, r := range manifest.Routes {
		routes = append(routes, store.ProvenanceRoute{
			Name:               r.Name,
			Type:               r.Type,
			EmptyRejected:      r.EmptyRejected,
			EligibleCandidates: slices.Clone(r.Candidates),
		})
	}
	prov := store.PublicationProvenance{
		SchemaVersion: store.SchemaVersion,
		SnapshotID:    manifest.SnapshotID,
		Subscriptions: subs,
		Routes:        routes,
	}
	if len(manifest.Pools) > 0 {
		pools := make([]store.ProvenancePool, 0, len(manifest.Pools))
		for _, p := range manifest.Pools {
			pools = append(pools, store.ProvenancePool{
				Name:               p.Name,
				Kind:               p.Kind,
				EmptyRejected:      p.EmptyRejected,
				EligibleCandidates: slices.Clone(p.Candidates),
			})
		}
		prov.Pools = pools
	}
	norm, _, id, err := prov.Canonical()
	if err != nil {
		return store.PublicationProvenance{}, "", err
	}
	return norm, id, nil
}

func desiredInputsDigest(lock *store.ConfigLock, configBytes []byte, cache *store.Root, subscriptions map[string]sub.Subscription, gfwEnabled bool, usedRuleSets []string, activeBreakers map[string]struct{}, manifest store.RuntimeSnapshot) (string, error) {
	routeBytes, err := lock.ReadRoutes()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	inputs := map[string]string{"routes": store.SHA256Hex(routeBytes), "snapshot": manifest.SnapshotID}
	if configBytes != nil {
		inputs["config/"+store.ConfigFile] = store.SHA256Hex(configBytes)
	}
	record := func(root *store.Root, role, name string) error {
		data, err := root.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		inputs[role+"/"+name] = store.SHA256Hex(data)
		return nil
	}
	for _, name := range []string{"routing.yaml", "override.yaml", store.PoolsFile, store.RingConfigFile} {
		if err := record(lock.Root(), "config", name); err != nil {
			return "", err
		}
	}
	for name := range subscriptions {
		if err := record(lock.Root(), "config", "subscriptions/"+name+".yaml"); err != nil {
			return "", err
		}
		if err := record(cache, "cache", "subscriptions/"+name+".meta.json"); err != nil {
			return "", err
		}
	}
	if gfwEnabled {
		if err := record(cache, "cache", "gfwlist/meta.json"); err != nil {
			return "", err
		}
	}
	for _, name := range usedRuleSets {
		if err := record(cache, "cache", "rulesets/"+name+".meta.json"); err != nil {
			return "", err
		}
	}
	if len(activeBreakers) > 0 {
		inputs["breakers"] = strings.Join(slices.Sorted(maps.Keys(activeBreakers)), ",")
	}
	data, err := store.CanonicalJSON(inputs)
	if err != nil {
		return "", err
	}
	return store.SHA256Hex(data), nil
}

func loadSubscriptions(config, cache *store.Root, routes []route.Route, pools []route.Pool) (map[string]sub.Subscription, map[string]sub.SubscriptionSource, error) {
	for _, reserved := range []string{store.RingTarget, store.RingProxy} {
		f, err := config.OpenFile("subscriptions/"+reserved+".yaml", os.O_RDONLY)
		if err == nil {
			f.Close()
			return nil, nil, invalidf("subscription name %q is reserved", reserved)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
	}
	all := make(map[string]sub.Subscription)
	sources := make(map[string]sub.SubscriptionSource)
	loadOne := func(owner, name string) error {
		if _, loaded := all[name]; loaded {
			return nil
		}
		decl, err := sub.LoadSource(config, name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return invalidf("%s references undeclared subscription %q", owner, name)
			}
			return err
		}
		cached, err := sub.LoadCached(cache, name)
		if err != nil {
			return err
		}
		all[name] = cached
		sources[name] = decl
		return nil
	}
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			return nil, nil, err
		}
		for _, name := range r.AllSubscriptions() {
			if err := loadOne(fmt.Sprintf("route %q", r.Name), name); err != nil {
				return nil, nil, err
			}
		}
	}
	for _, p := range pools {
		if route.ReservedRingName(p.Name) || slices.ContainsFunc(p.Pools, route.ReservedRingName) {
			return nil, nil, invalidf("reserved Ring name in pool %q", p.Name)
		}
		if err := p.Validate(); err != nil {
			return nil, nil, err
		}
		for _, name := range p.Subscriptions {
			if err := loadOne(fmt.Sprintf("pool %q", p.Name), name); err != nil {
				return nil, nil, err
			}
		}
	}
	return all, sources, nil
}

func compilePool(p route.Pool, cfg store.Config, subscriptions map[string]sub.Subscription, compiledPools map[string]store.SnapshotPool, tripped bool) (store.SnapshotPool, []selector, string, error) {
	strategy := p.EffectiveStrategy()
	sp := store.SnapshotPool{
		Name:           p.Name,
		Kind:           p.Kind(),
		GroupName:      "hoopa-pool::" + p.Name,
		EmptyPolicy:    p.EffectiveEmptyPolicy(),
		BreakerTripped: tripped,
		Members:        []string{},
		Candidates:     []string{},
	}
	if strategy != "select" {
		sp.Strategy = strategy
	}
	if p.IsComposite() {
		sp.ChildPools = slices.Clone(p.Pools)
	}
	if tripped {
		return sp, nil, "REJECT", nil
	}
	anyChildTripped := false
	if p.IsComposite() {
		seenLeaf := make(map[string]struct{})
		for _, childName := range p.Pools {
			child, ok := compiledPools[childName]
			if !ok {
				return store.SnapshotPool{}, nil, "", invalidf("pool %q references uncompiled child pool %q", p.Name, childName)
			}
			if child.BreakerTripped {
				anyChildTripped = true
				continue
			}
			if child.EmptyRejected {
				continue
			}
			sp.Members = append(sp.Members, child.GroupName)
			for _, leaf := range child.Candidates {
				if _, seen := seenLeaf[leaf]; !seen {
					seenLeaf[leaf] = struct{}{}
					sp.Candidates = append(sp.Candidates, leaf)
				}
			}
		}
	} else {
		candidates, err := filterSubscriptionCandidates(fmt.Sprintf("pool %q", p.Name), p.Subscriptions, p.Filter, subscriptions)
		if err != nil {
			return store.SnapshotPool{}, nil, "", err
		}
		sp.Members = slices.Clone(candidates)
		sp.Candidates = candidates
	}
	empty := len(sp.Members) == 0
	if empty && anyChildTripped {
		sp.BreakerTripped = true
		return sp, nil, "REJECT", nil
	}
	if empty && p.EffectiveEmptyPolicy() == "block" {
		return store.SnapshotPool{}, nil, "", invalidf("pool %q has no eligible candidates", p.Name)
	}
	sp.EmptyRejected = empty
	if empty {
		return sp, nil, "REJECT", nil
	}
	if strategy == "select" {
		return sp, []selector{{Name: sp.GroupName, Type: "select", Proxies: sp.Members}}, sp.GroupName, nil
	}
	sp.AutoGroupName = "hoopa-pool-auto::" + p.Name
	eff := p.EffectiveStrategyOptions(cfg)
	lazy := eff.Lazy
	autoGroup := selector{
		Name:     sp.AutoGroupName,
		Type:     strategy,
		Proxies:  sp.Members,
		URL:      eff.URL,
		Interval: eff.Interval,
		Timeout:  eff.Timeout,
		Lazy:     &lazy,
	}
	if strategy == "url-test" {
		tol := eff.Tolerance
		autoGroup.Tolerance = &tol
	}
	outerProxies := make([]string, 0, len(sp.Members)+1)
	outerProxies = append(outerProxies, sp.AutoGroupName)
	outerProxies = append(outerProxies, sp.Members...)
	return sp, []selector{autoGroup, {Name: sp.GroupName, Type: "select", Proxies: outerProxies}}, sp.GroupName, nil
}

func compilePinnedTiers(r route.Route, cfg store.Config, subscriptions map[string]sub.Subscription) ([]selector, []string, []string, error) {
	var groups []selector
	var tierNames []string
	var allCandidates []string
	seenLeaf := make(map[string]struct{})
	for i, tier := range r.Tiers {
		owner := fmt.Sprintf("route %q tier %d", r.Name, i+1)
		candidates, err := filterSubscriptionCandidates(owner, tier.Subscriptions, tier.Filter, subscriptions)
		if err != nil {
			return nil, nil, nil, err
		}
		if len(candidates) == 0 {
			continue
		}
		tierName := fmt.Sprintf("hoopa-tier::%s::%d", r.Name, i+1)
		tierNames = append(tierNames, tierName)
		tierStrategy := route.EffectiveTierStrategy(tier)
		g := selector{Name: tierName, Type: tierStrategy, Proxies: candidates}
		if tierStrategy == "url-test" || tierStrategy == "fallback" {
			eff := route.EffectiveTierStrategyOptions(tier, cfg)
			lazy := eff.Lazy
			g.URL = eff.URL
			g.Interval = eff.Interval
			g.Timeout = eff.Timeout
			g.Lazy = &lazy
			if tierStrategy == "url-test" {
				tol := eff.Tolerance
				g.Tolerance = &tol
			}
		}
		groups = append(groups, g)
		for _, c := range candidates {
			if _, ok := seenLeaf[c]; !ok {
				seenLeaf[c] = struct{}{}
				allCandidates = append(allCandidates, c)
			}
		}
	}
	return groups, tierNames, allCandidates, nil
}

func filterSubscriptionCandidates(owner string, subs []string, filter route.Filter, all map[string]sub.Subscription) ([]string, error) {
	nodes := make(map[string]sub.Node)
	ordered := []string{}
	for _, name := range subs {
		for _, node := range all[name].Nodes {
			if _, seen := nodes[node.Name]; !seen {
				ordered = append(ordered, node.Name)
				nodes[node.Name] = node
			}
		}
	}
	candidates := (route.Route{Filter: filter}).FilterCandidates(ordered)
	eligible := make(map[string]sub.Node, len(candidates))
	for _, name := range candidates {
		if node, ok := nodes[name]; ok {
			eligible[name] = node
		}
	}
	if err := checkDialerClosure(owner, candidates, eligible); err != nil {
		return nil, err
	}
	return candidates, nil
}

func validatePortHandoffs(routes []route.Route, prior map[string]store.ActiveRouteState) error {
	priorPorts := make(map[uint16]string, len(prior))
	for name, active := range prior {
		priorPorts[active.ListenPort] = name
	}
	for _, r := range routes {
		if active, exists := prior[r.Name]; exists && active.Type != string(r.Type) {
			return invalidf("route %q must be released before changing its published type", r.Name)
		}
		if owner, occupied := priorPorts[r.ListenPort]; occupied && owner != r.Name && r.Type != route.External {
			return invalidf("route %q cannot take published port %d until route %q releases it", r.Name, r.ListenPort, owner)
		}
	}
	return nil
}

func filterCandidates(r route.Route, all map[string]sub.Subscription) ([]string, error) {
	return filterSubscriptionCandidates(r.Name, r.Subscriptions, r.Filter, all)
}

func checkDialerClosure(routeName string, candidates []string, eligible map[string]sub.Node) error {
	// For each unvisited root, the only outgoing edge is its dialer. A node
	// marked visiting during this walk is part of a cycle.
	const (
		visiting = 1
		verified = 2
	)
	status := make(map[string]int, len(candidates))
	for _, name := range candidates {
		var path []string
		for at := name; at != "" && status[at] != verified; {
			node, exists := eligible[at]
			if !exists {
				return invalidf("route %q has a dialer-proxy dependency excluded from its candidates", routeName)
			}
			if status[at] == visiting {
				return invalidf("route %q has a dialer-proxy cycle", routeName)
			}
			status[at] = visiting
			path = append(path, at)
			at = node.DialerProxy
		}
		for _, at := range path {
			status[at] = verified
		}
	}
	return nil
}

type yamlField struct {
	key   string
	value any
}

func yamlMapping(fields []yamlField) (*yaml.Node, error) {
	mapping := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, field := range fields {
		key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.key}
		value, err := yamlValueNode(field.key, field.value)
		if err != nil {
			return nil, err
		}
		mapping.Content = append(mapping.Content, key, value)
	}
	return mapping, nil
}

func yamlValueNode(fieldKey string, raw any) (*yaml.Node, error) {
	switch typed := raw.(type) {
	case *yaml.Node:
		return typed, nil
	case []*yaml.Node:
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: typed}, nil
	case []string:
		return yamlStringSeq(typed), nil
	case []selector:
		items := make([]*yaml.Node, 0, len(typed))
		for _, group := range typed {
			content := []*yaml.Node{
				yamlStr("name"), yamlStr(group.Name),
				yamlStr("type"), yamlStr(group.Type),
				yamlStr("proxies"), yamlStringSeq(group.Proxies),
			}
			if group.URL != "" {
				content = append(content, yamlStr("url"), yamlStr(group.URL))
			}
			if group.Interval != 0 {
				content = append(content, yamlStr("interval"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(group.Interval)})
			}
			if group.Tolerance != nil {
				content = append(content, yamlStr("tolerance"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(*group.Tolerance)})
			}
			if group.Timeout != 0 {
				content = append(content, yamlStr("timeout"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(group.Timeout)})
			}
			if group.Lazy != nil {
				content = append(content, yamlStr("lazy"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(*group.Lazy)})
			}
			items = append(items, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: content})
		}
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}, nil
	case []listener:
		items := make([]*yaml.Node, 0, len(typed))
		for _, l := range typed {
			content := []*yaml.Node{
				yamlStr("name"), yamlStr(l.Name),
				yamlStr("type"), yamlStr(l.Type),
				yamlStr("listen"), yamlStr(l.Listen),
				yamlStr("port"), {Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatUint(uint64(l.Port), 10)},
				yamlStr("udp"), {Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(l.UDP)},
			}
			if l.Proxy != "" {
				content = append(content, yamlStr("proxy"), yamlStr(l.Proxy))
			}
			if l.Rule != "" {
				content = append(content, yamlStr("rule"), yamlStr(l.Rule))
			}
			items = append(items, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: content})
		}
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}, nil
	default:
		var value yaml.Node
		if err := value.Encode(raw); err != nil {
			return nil, fmt.Errorf("encode Mihomo field %s", fieldKey)
		}
		return &value, nil
	}
}

func yamlStr(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func yamlStringSeq(values []string) *yaml.Node {
	items := make([]*yaml.Node, len(values))
	for i, value := range values {
		items[i] = yamlStr(value)
	}
	return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}
}

func loadReferencedRuleSets(cache *store.Root, routing policy.RoutingPolicy) (RuleSetCompiledInput, map[string]string, map[string][]byte, error) {
	out := RuleSetCompiledInput{
		Inlined: make(map[string][]policy.Rule),
		MRS:     make(map[string]policy.RuleSetConfig),
	}
	byName := make(map[string]policy.RuleSetConfig, len(routing.RuleSets))
	for _, rs := range routing.RuleSets {
		byName[rs.Name] = rs
	}
	var mrsDigests map[string]string
	var mrsBlobs map[string][]byte
	for _, entry := range routing.Rules {
		if entry.Type != "ruleset" {
			continue
		}
		name := entry.Value
		if _, loaded := out.Inlined[name]; loaded {
			continue
		}
		if _, loaded := out.MRS[name]; loaded {
			continue
		}
		cfgRS, ok := byName[name]
		if !ok {
			return out, nil, nil, invalidf("routing rule references undeclared ruleset %q", name)
		}
		if cfgRS.Format == "mrs" {
			meta, data, err := policy.LoadCachedRuleSetBlob(cache, name)
			if err != nil {
				return out, nil, nil, err
			}
			if meta.Behavior != cfgRS.Behavior || meta.Format != cfgRS.Format {
				return out, nil, nil, invalidf("cached ruleset %q (%s/%s) does not match configured (%s/%s); run hoopa policy ruleset refresh %s", name, meta.Behavior, meta.Format, cfgRS.Behavior, cfgRS.Format, name)
			}
			out.MRS[name] = cfgRS
			if mrsDigests == nil {
				mrsDigests = make(map[string]string)
				mrsBlobs = make(map[string][]byte)
			}
			mrsDigests[name] = meta.LastValidSHA256
			mrsBlobs[meta.LastValidSHA256] = data
		} else {
			meta, rules, err := policy.LoadCachedRuleSet(cache, name)
			if err != nil {
				return out, nil, nil, err
			}
			if meta.Behavior != cfgRS.Behavior || meta.Format != cfgRS.Format {
				return out, nil, nil, invalidf("cached ruleset %q (%s/%s) does not match configured (%s/%s); run hoopa policy ruleset refresh %s", name, meta.Behavior, meta.Format, cfgRS.Behavior, cfgRS.Format, name)
			}
			out.Inlined[name] = rules
		}
	}
	return out, mrsDigests, mrsBlobs, nil
}

func renderConfig(cfg store.Config, secret string, override policy.Override, proxies []*yaml.Node, topo topology, subrules []yamlField) ([]byte, error) {
	return renderConfigWithProviders(cfg, secret, override, proxies, topo, subrules, nil)
}

func renderConfigWithProviders(cfg store.Config, secret string, override policy.Override, proxies []*yaml.Node, topo topology, subrules, ruleProviders []yamlField) ([]byte, error) {
	logLevel := cfg.Core.LogLevel
	if value, ok := override["log-level"]; ok {
		logLevel = value.(string)
	}
	fields := []yamlField{
		{"mixed-port", 0},
		{"allow-lan", false},
		{"mode", "rule"},
		{"log-level", logLevel},
		{"external-controller", cfg.Core.ControllerListen},
		{"secret", secret},
		{"profile", map[string]bool{"store-selected": false, "store-fake-ip": false}},
	}
	for _, key := range slices.Sorted(maps.Keys(override)) {
		if key != "log-level" {
			fields = append(fields, yamlField{key, override[key]})
		}
	}
	subruleMapping, err := yamlMapping(subrules)
	if err != nil {
		return nil, err
	}
	fields = append(fields,
		yamlField{"proxies", proxies},
		yamlField{"proxy-groups", topo.Groups},
	)
	if len(ruleProviders) > 0 {
		rpMapping, err := yamlMapping(ruleProviders)
		if err != nil {
			return nil, err
		}
		fields = append(fields, yamlField{"rule-providers", rpMapping})
	}
	fields = append(fields,
		yamlField{"sub-rules", subruleMapping},
		yamlField{"listeners", topo.Listeners},
		yamlField{"rules", &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: topo.Rules[0]},
		}}},
	)
	mapping, err := yamlMapping(fields)
	if err != nil {
		return nil, err
	}
	var out renderedYAML
	encoder := yaml.NewEncoder(&out)
	err = encoder.Encode(mapping)
	if err == nil {
		err = encoder.Close()
	}
	if err != nil {
		if out.limitErr != nil {
			return nil, out.limitErr
		}
		return nil, err
	}
	return out.Bytes(), nil
}

type renderedYAML struct {
	bytes.Buffer
	limitErr error
}

func (out *renderedYAML) Write(data []byte) (int, error) {
	if len(data) > maxRenderedYAML-out.Len() {
		out.limitErr = invalidf("rendered Mihomo YAML exceeds %d bytes", maxRenderedYAML)
		return 0, out.limitErr
	}
	return out.Buffer.Write(data)
}

type listener struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"`
	Listen string `yaml:"listen"`
	Port   uint16 `yaml:"port"`
	UDP    bool   `yaml:"udp"`
	Proxy  string `yaml:"proxy,omitempty"`
	Rule   string `yaml:"rule,omitempty"`
}

type selector struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Proxies   []string `yaml:"proxies"`
	URL       string   `yaml:"url,omitempty"`
	Interval  int      `yaml:"interval,omitempty"`
	Tolerance *int     `yaml:"tolerance,omitempty"`
	Timeout   int      `yaml:"timeout,omitempty"`
	Lazy      *bool    `yaml:"lazy,omitempty"`
}

type ruleProvider struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	Path     string `yaml:"path"`
	URL      string `yaml:"url,omitempty"`
	Interval int    `yaml:"interval,omitempty"`
}

type topology struct {
	DNS     any `yaml:"dns"`
	Proxies []struct {
		Name string `yaml:"name"`
		Type string `yaml:"type"`
	} `yaml:"proxies"`
	Groups        []selector              `yaml:"proxy-groups"`
	RuleProviders map[string]ruleProvider `yaml:"rule-providers"`
	SubRules      map[string][]string     `yaml:"sub-rules"`
	Listeners     []listener              `yaml:"listeners"`
	Rules         []string                `yaml:"rules"`
}

// ValidateTopology checks semantic references that Mihomo -t can silently
// accept. Use it before validating any derived or retained bundle.
func ValidateTopology(config []byte, routes []store.SnapshotRoute) error {
	_, err := checkTopologyWithRuleSets(config, routes, nil, nil)
	return err
}

// ValidateTopologyWithPools checks routes and internal outbound pools together.
func ValidateTopologyWithPools(config []byte, routes []store.SnapshotRoute, pools []store.SnapshotPool) error {
	_, err := checkTopologyWithRuleSets(config, routes, pools, nil)
	return err
}

func checkTopology(config []byte, routes []store.SnapshotRoute) (topology, error) {
	return checkTopologyWithRuleSets(config, routes, nil, nil)
}

func checkTopologyWithPools(config []byte, routes []store.SnapshotRoute, pools []store.SnapshotPool) (topology, error) {
	return checkTopologyWithRuleSets(config, routes, pools, nil)
}

func checkTopologyWithRuleSets(config []byte, routes []store.SnapshotRoute, pools []store.SnapshotPool, rulesetDigests map[string]string) (topology, error) {
	var t topology
	doc, err := store.ParseYAML(config)
	if err != nil {
		return t, err
	}
	if doc.Content[0].Kind != yaml.MappingNode || doc.Decode(&t) != nil {
		return t, invalidf("invalid compiled Mihomo topology")
	}
	if !slices.Equal(t.Rules, []string{"MATCH,DIRECT"}) {
		return t, invalidf("compiled Mihomo topology requires MATCH,DIRECT global rules")
	}
	if len(t.Listeners) != len(routes) {
		return t, invalidf("compiled listener count does not match managed routes")
	}
	proxies := make(map[string]struct{}, len(t.Proxies))
	for _, p := range t.Proxies {
		if _, exists := proxies[p.Name]; exists || p.Name == "" {
			return t, invalidf("compiled topology has a missing or duplicate proxy name")
		}
		if p.Name == store.RingTarget || p.Name == store.RingProxy && p.Type != "reject" {
			return t, invalidf("invalid persisted Ring proxy")
		}
		if p.Type == "tailscale" {
			return t, invalidf("legacy tailscale proxy %q is retired and requires migration", p.Name)
		}
		proxies[p.Name] = struct{}{}
	}
	if t.DNS != nil {
		return t, invalidf("compiled dns block is not supported")
	}
	groups := make(map[string]selector, len(t.Groups))
	for _, group := range t.Groups {
		if _, exists := groups[group.Name]; exists {
			return t, invalidf("compiled topology has a duplicate selector")
		}
		groups[group.Name] = group
	}
	listeners := make(map[string]listener, len(t.Listeners))
	for _, l := range t.Listeners {
		if _, exists := listeners[l.Name]; exists {
			return t, invalidf("compiled topology has a duplicate listener")
		}
		listeners[l.Name] = l
	}

	// Enforce local-only pinned .mrs rule-providers (never remote HTTP providers).
	allowedRuleProviders := make(map[string]string, len(t.RuleProviders))
	if len(t.RuleProviders) != len(rulesetDigests) {
		return t, invalidf("compiled rule-providers count does not match pinned ruleset digests")
	}
	for rpName, rp := range t.RuleProviders {
		rsName, ok := strings.CutPrefix(rpName, "hoopa-rs::")
		if !ok || rsName == "" {
			return t, invalidf("unexpected rule-provider name %q", rpName)
		}
		wantDigest, exists := rulesetDigests[rsName]
		if !exists || !store.IsSHA256(wantDigest) {
			return t, invalidf("rule-provider %q is not pinned in manifest", rpName)
		}
		if rp.Type != "file" || rp.URL != "" || rp.Interval != 0 || rp.Format != "mrs" ||
			(rp.Behavior != "domain" && rp.Behavior != "ipcidr") ||
			rp.Path != "./rulesets/"+wantDigest+".mrs" {
			return t, invalidf("rule-provider %q violates local-only pinned .mrs policy", rpName)
		}
		allowedRuleProviders[rpName] = rp.Behavior
	}

	// Validate compiled pools first and collect valid pool target names.
	poolGroupNames := make(map[string]struct{}, len(pools))
	for _, p := range pools {
		if !p.EmptyRejected && !p.BreakerTripped {
			poolGroupNames["hoopa-pool::"+p.Name] = struct{}{}
		}
	}
	for _, p := range pools {
		groupName := "hoopa-pool::" + p.Name
		autoName := "hoopa-pool-auto::" + p.Name
		if p.GroupName != groupName {
			return t, invalidf("invalid pool group name for pool %q", p.Name)
		}
		group, exists := groups[groupName]
		switch p.Strategy {
		case "", "select", "url-test", "fallback":
		default:
			return t, invalidf("compiled topology has an invalid strategy for pool %q", p.Name)
		}
		validateMember := func(member string) bool {
			if route.ReservedRingName(member) {
				return false
			}
			if p.Kind == "composite" {
				_, ok := poolGroupNames[member]
				return ok && member != groupName
			}
			_, ok := proxies[member]
			return ok
		}
		if p.EmptyRejected || p.BreakerTripped {
			_, autoExists := groups[autoName]
			if exists || autoExists || p.AutoGroupName != "" || len(p.Members) != 0 || (p.EmptyRejected && p.EmptyPolicy != "reject") {
				return t, invalidf("invalid empty-rejected or breaker-tripped selector for pool %q", p.Name)
			}
			continue
		}
		if p.Strategy == "url-test" || p.Strategy == "fallback" || p.AutoGroupName != "" {
			if (p.Strategy != "url-test" && p.Strategy != "fallback") || p.AutoGroupName != autoName {
				return t, invalidf("missing or invalid auto group declaration for pool %q", p.Name)
			}
			autoGroup, autoExists := groups[autoName]
			if !autoExists || !validAutoSelector(autoGroup, p.Strategy, p.Members) {
				return t, invalidf("missing or invalid compiled auto group for pool %q", p.Name)
			}
			for _, member := range autoGroup.Proxies {
				if !validateMember(member) {
					return t, invalidf("compiled auto group for pool %q has an invalid member", p.Name)
				}
			}
			delete(groups, autoName)
			expectedOuter := append([]string{autoName}, p.Members...)
			if !exists || group.Type != "select" || !slices.Equal(group.Proxies, expectedOuter) ||
				group.URL != "" || group.Interval != 0 || group.Tolerance != nil || group.Timeout != 0 || group.Lazy != nil {
				return t, invalidf("missing or invalid compiled selector for pool %q", p.Name)
			}
			delete(groups, groupName)
		} else {
			if !exists || group.Type != "select" || len(group.Proxies) == 0 || !slices.Equal(group.Proxies, p.Members) ||
				group.URL != "" || group.Interval != 0 || group.Tolerance != nil || group.Timeout != 0 || group.Lazy != nil {
				return t, invalidf("missing or invalid compiled selector for pool %q", p.Name)
			}
			for _, member := range group.Proxies {
				if !validateMember(member) {
					return t, invalidf("compiled selector for pool %q has an invalid member", p.Name)
				}
			}
			delete(groups, groupName)
		}
	}

	ruleRouteCount := 0
	for _, r := range routes {
		listenerName := "hoopa-in::" + r.Name
		l, found := listeners[listenerName]
		if !found || r.ListenerName != listenerName ||
			l.Type != "mixed" || l.UDP || l.Listen != r.ListenHost || l.Port != r.ListenPort {
			return t, invalidf("invalid compiled listener for route %q", r.Name)
		}
		delete(listeners, listenerName)

		pureDispatcher := route.Type(r.Type) == route.RuleRouted && r.RuleMode == "rules" && r.GroupName == ""
		groupName := "hoopa-route::" + r.Name
		autoName := "hoopa-auto::" + r.Name
		target := groupName
		_, hasRing := proxies[store.RingProxy]
		ordinary := r.Candidates
		manual := r.Candidates
		if index := slices.Index(r.Candidates, store.RingTarget); index >= 0 {
			if !hasRing || r.Type != string(route.RuleRouted) || index == 0 || index != len(r.Candidates)-1 {
				return t, invalidf("invalid Ring selector membership")
			}
			ordinary = r.Candidates[:index]
			manual = append(slices.Clone(ordinary), store.RingProxy)
		}
		if slices.Contains(r.Candidates, store.RingProxy) {
			return t, invalidf("invalid Ring candidate name")
		}
		if r.Type == string(route.Pinned) && r.GroupName == "" && hasRing {
			if r.AutoGroupName != "" || len(r.Candidates) != 0 || len(r.TierGroupNames) != 0 || r.Strategy != "" || r.EmptyRejected || r.DefaultTarget != "" {
				return t, invalidf("invalid pinned Ring metadata")
			}
			target = store.RingProxy
			if r.BreakerTripped {
				target = "REJECT"
			}
		} else if pureDispatcher {
			if _, exists := groups[groupName]; exists {
				return t, invalidf("pure-dispatcher route %q should not emit a selector", r.Name)
			}
			if _, exists := groups[autoName]; exists || r.AutoGroupName != "" || r.EmptyRejected || len(r.Candidates) != 0 {
				return t, invalidf("invalid pure-dispatcher metadata for route %q", r.Name)
			}
			target = ""
		} else {
			if r.GroupName != groupName {
				return t, invalidf("invalid compiled group name for route %q", r.Name)
			}
			group, exists := groups[groupName]
			switch r.Strategy {
			case "", "select", "url-test", "fallback":
			default:
				return t, invalidf("compiled topology has an invalid strategy for route %q", r.Name)
			}
			if r.EmptyRejected || r.BreakerTripped {
				_, autoExists := groups[autoName]
				if exists || autoExists || r.AutoGroupName != "" || len(r.TierGroupNames) != 0 || len(r.Candidates) != 0 || (r.EmptyRejected && r.EmptyPolicy != "reject") {
					return t, invalidf("invalid empty-rejected or breaker-tripped selector for route %q", r.Name)
				}
				target = "REJECT"
			} else if len(r.TierGroupNames) > 0 {
				if route.Type(r.Type) != route.Pinned || r.Strategy != "fallback" || r.AutoGroupName != autoName {
					return t, invalidf("invalid tiered pinned route declaration for route %q", r.Name)
				}
				tierProxySet := make(map[string]struct{})
				tierPrefix := "hoopa-tier::" + r.Name + "::"
				for _, tierName := range r.TierGroupNames {
					if !strings.HasPrefix(tierName, tierPrefix) {
						return t, invalidf("unexpected tier group name %q for route %q", tierName, r.Name)
					}
					tierGroup, ok := groups[tierName]
					if !ok || len(tierGroup.Proxies) == 0 {
						return t, invalidf("missing compiled tier group %q for route %q", tierName, r.Name)
					}
					switch tierGroup.Type {
					case "select":
						if tierGroup.URL != "" || tierGroup.Interval != 0 || tierGroup.Tolerance != nil || tierGroup.Timeout != 0 || tierGroup.Lazy != nil {
							return t, invalidf("invalid select tier options for %q", tierName)
						}
					case "url-test", "fallback":
						if !validAutoSelector(tierGroup, tierGroup.Type, tierGroup.Proxies) {
							return t, invalidf("invalid compiled tier group %q for route %q", tierName, r.Name)
						}
					default:
						return t, invalidf("invalid tier strategy for %q", tierName)
					}
					for _, name := range tierGroup.Proxies {
						if _, ok := proxies[name]; !ok {
							return t, invalidf("compiled tier group %q has a missing proxy", tierName)
						}
						tierProxySet[name] = struct{}{}
					}
					delete(groups, tierName)
				}
				if len(r.Candidates) == 0 {
					return t, invalidf("tiered route %q has no candidates", r.Name)
				}
				for _, candName := range r.Candidates {
					if _, ok := proxies[candName]; !ok {
						return t, invalidf("tiered route %q has a missing candidate proxy", r.Name)
					}
					if _, ok := tierProxySet[candName]; !ok {
						return t, invalidf("tiered route %q candidate %q is not present in any tier", r.Name, candName)
					}
				}
				autoGroup, autoExists := groups[autoName]
				if !autoExists || !validAutoSelector(autoGroup, "fallback", r.TierGroupNames) {
					return t, invalidf("missing or invalid compiled tier fallback group for route %q", r.Name)
				}
				delete(groups, autoName)
				expectedOuter := append([]string{autoName}, r.Candidates...)
				if !exists || group.Type != "select" || !slices.Equal(group.Proxies, expectedOuter) ||
					group.URL != "" || group.Interval != 0 || group.Tolerance != nil || group.Timeout != 0 || group.Lazy != nil {
					return t, invalidf("missing or invalid compiled selector for tiered route %q", r.Name)
				}
				delete(groups, groupName)
			} else if r.Strategy == "url-test" || r.Strategy == "fallback" || r.AutoGroupName != "" {
				if (r.Strategy != "url-test" && r.Strategy != "fallback") || r.AutoGroupName != autoName {
					return t, invalidf("missing or invalid auto group declaration for route %q", r.Name)
				}
				autoGroup, autoExists := groups[autoName]
				if !autoExists || !validAutoSelector(autoGroup, r.Strategy, ordinary) {
					return t, invalidf("missing or invalid compiled auto group for route %q", r.Name)
				}
				for _, name := range autoGroup.Proxies {
					if _, ok := proxies[name]; !ok {
						return t, invalidf("compiled auto group for route %q has a missing proxy", r.Name)
					}
				}
				delete(groups, autoName)
				expectedOuter := make([]string, 0, len(r.Candidates)+1)
				expectedOuter = append(expectedOuter, autoName)
				expectedOuter = append(expectedOuter, manual...)
				if !exists || group.Type != "select" || !slices.Equal(group.Proxies, expectedOuter) ||
					group.URL != "" || group.Interval != 0 || group.Tolerance != nil || group.Timeout != 0 || group.Lazy != nil {
					return t, invalidf("missing or invalid compiled selector for route %q", r.Name)
				}
				delete(groups, groupName)
			} else {
				if !exists || group.Type != "select" || len(group.Proxies) == 0 || !slices.Equal(group.Proxies, manual) ||
					group.URL != "" || group.Interval != 0 || group.Tolerance != nil || group.Timeout != 0 || group.Lazy != nil {
					return t, invalidf("missing or invalid compiled selector for route %q", r.Name)
				}
				for _, name := range group.Proxies {
					if _, ok := proxies[name]; !ok {
						return t, invalidf("compiled selector for route %q has a missing proxy", r.Name)
					}
				}
				delete(groups, groupName)
			}
		}

		switch route.Type(r.Type) {
		case route.Pinned:
			if l.Proxy != target || l.Rule != "" || r.SubruleName != "" || r.RuleMode != "" {
				return t, invalidf("invalid pinned listener proxy target for route %q", r.Name)
			}
		case route.RuleRouted:
			switch r.RuleMode {
			case "", "custom", "hybrid", "subscription", "rules":
			default:
				return t, invalidf("compiled topology has an invalid rule_mode for route %q", r.Name)
			}
			ruleRouteCount++
			subruleName := "hoopa-subrule::" + r.Name
			allowed := poolGroupNames
			if r.RuleMode != "rules" || r.BreakerTripped {
				allowed = nil
			}
			if hasRing && !r.BreakerTripped {
				effective := map[string]struct{}{store.RingProxy: {}}
				maps.Copy(effective, allowed)
				allowed = effective
			}
			if l.Proxy != "" || l.Rule != subruleName || r.SubruleName != subruleName ||
				!validSubRulesWithRuleSets(t.SubRules[subruleName], target, allowed, allowedRuleProviders) {
				return t, invalidf("dangling or invalid compiled sub-rule for route %q", r.Name)
			}
		default:
			return t, invalidf("compiled topology has an invalid route type")
		}
	}
	if len(groups) != 0 {
		return t, invalidf("compiled topology has an undeclared selector")
	}
	if len(t.SubRules) != ruleRouteCount {
		return t, invalidf("compiled topology has an undeclared sub-rule")
	}
	return t, nil
}

func validAutoSelector(g selector, strategy string, wantProxies []string) bool {
	return g.Type == strategy && len(g.Proxies) > 0 &&
		slices.Equal(g.Proxies, wantProxies) &&
		store.ValidateProbeURL(g.URL) == nil &&
		g.Interval >= 15 && g.Interval <= 86400 &&
		g.Timeout >= 500 && g.Timeout <= 30000 &&
		g.Lazy != nil &&
		(strategy != "url-test" || (g.Tolerance != nil && *g.Tolerance >= 0 && *g.Tolerance <= 5000)) &&
		(strategy != "fallback" || g.Tolerance == nil)
}

func validSubRules(rules []string, target string) bool {
	return validSubRulesWithRuleSets(rules, target, nil, nil)
}

func validSubRulesWithPools(rules []string, target string, poolTargets map[string]struct{}) bool {
	return validSubRulesWithRuleSets(rules, target, poolTargets, nil)
}

func validSubRulesWithRuleSets(rules []string, target string, poolTargets map[string]struct{}, ruleProviders map[string]string) bool {
	if len(rules) == 0 {
		return false
	}
	validTarget := func(t string) bool {
		if t == "DIRECT" || t == "REJECT" {
			return true
		}
		if target != "" && t == target {
			return true
		}
		_, ok := poolTargets[t]
		return ok
	}
	last := rules[len(rules)-1]
	lastTarget, isMatch := strings.CutPrefix(last, "MATCH,")
	if !isMatch || !validTarget(lastTarget) {
		return false
	}
	for _, rule := range rules[:len(rules)-1] {
		fields := strings.Split(rule, ",")
		var requireNoResolve bool
		switch fields[0] {
		case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "GEOSITE":
		case "RULE-SET":
			if len(fields) < 3 || !validTarget(fields[2]) {
				return false
			}
			behavior, ok := ruleProviders[fields[1]]
			if !ok {
				return false
			}
			if behavior == "ipcidr" {
				if len(fields) != 4 || fields[3] != "no-resolve" {
					return false
				}
			} else if len(fields) != 3 {
				return false
			}
			continue
		case "IP-CIDR", "IP-CIDR6", "GEOIP":
			requireNoResolve = true
		default:
			return false
		}
		size := 3
		if requireNoResolve {
			size = 4
		}
		if len(fields) != size || fields[1] == "" ||
			!validTarget(fields[2]) ||
			(requireNoResolve && fields[3] != "no-resolve") {
			return false
		}
	}
	return true
}

// Validate runs the semantic and GeoData prechecks before dispatching the
// FD-pinned binary. Both freshly compiled and verified LKG bundles use it.
func Validate(ctx context.Context, scratch *store.Root, binFD *os.File, bundle store.SnapshotBundle, run core.ValidateExecFunc) error {
	return ValidatePublication(ctx, scratch, binFD, bundle, run, nil)
}

// ValidatePublication verifies the persistent digest before binding the live
// bridge. Validation receives the same transient proxy used for publication.
func ValidatePublication(ctx context.Context, scratch *store.Root, binFD *os.File, bundle store.SnapshotBundle, run core.ValidateExecFunc, binding *ring.BridgeBinding) error {
	topo, err := checkTopologyWithRuleSets(bundle.YAML, bundle.Manifest.Routes, bundle.Manifest.Pools, bundle.Manifest.RuleSetDigests)
	if err != nil {
		return err
	}
	if store.SHA256Hex(bundle.YAML) != bundle.Manifest.MihomoConfigSHA256 {
		return invalidf("staged Mihomo config digest differs from the manifest")
	}
	needs := scanGeoData(topo)
	if len(needs) != len(bundle.GeoData) || len(needs) != len(bundle.Manifest.GeoDataDigests) {
		return invalidf("staged GeoData does not match the compiled rules")
	}
	for name, categories := range needs {
		data, ok := bundle.GeoData[name]
		if !ok || store.SHA256Hex(data) != bundle.Manifest.GeoDataDigests[name] {
			return invalidf("staged %s digest differs from the manifest", name)
		}
		if err := core.ValidateGeoData(name, data, categories); err != nil {
			return err
		}
	}
	expectedRuleSetDigests := make(map[string]struct{}, len(bundle.Manifest.RuleSetDigests))
	for name, digest := range bundle.Manifest.RuleSetDigests {
		expectedRuleSetDigests[digest] = struct{}{}
		data, ok := bundle.RuleSetBlobs[digest]
		if !ok || store.SHA256Hex(data) != digest {
			return invalidf("staged .mrs ruleset %q digest differs from the manifest", name)
		}
		if err := policy.ValidateMRSBlob(data); err != nil {
			return err
		}
	}
	if len(expectedRuleSetDigests) != len(bundle.RuleSetBlobs) {
		return invalidf("staged .mrs ruleset blobs do not match manifest")
	}
	payload, err := BindRingProxy(bundle.YAML, binding)
	if err != nil {
		return err
	}
	return core.ValidateConfigFDWithRuleSets(ctx, scratch, binFD, payload, bundle.GeoData, bundle.RuleSetBlobs, run)
}

type ringIntent struct {
	config     *store.RingConfiguration
	referenced bool
	domains    []string
}

// loadRingIntent runs under the caller's desired-input lock. It never contacts
// the plugin, takes the writer lock on Ring state or grants a capability.
func loadRingIntent(lock *store.ConfigLock, cfg store.Config, routes []route.Route, routing policy.RoutingPolicy, opts Options) (ringIntent, error) {
	var intent ringIntent
	c, present, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		return intent, err
	}
	auto := false
	var denied []uint16
	for _, listen := range []string{cfg.Daemon.Listen, cfg.Core.ControllerListen, opts.DaemonListen} {
		if ap, err := store.ParseLoopbackAddrPort(listen); err == nil {
			denied = append(denied, ap.Port())
		}
	}
	for _, r := range routes {
		if r.Type != route.External {
			denied = append(denied, r.ListenPort)
		}
		if r.Ring == "auto" {
			auto = true
			intent.domains = append(intent.domains, r.RingDomains...)
		}
		intent.referenced = intent.referenced || r.IsRingPinned() || r.DefaultTarget == store.RingTarget
	}
	intent.referenced = intent.referenced || auto || slices.ContainsFunc(routing.Rules, func(r policy.PolicyRule) bool { return r.Target == store.RingTarget })
	if !present {
		if intent.referenced {
			return intent, invalidf("Ring references require config/ring.yaml")
		}
		return intent, nil
	}
	if err := c.ValidateRingTargets(denied...); err != nil {
		return intent, err
	}
	if auto && c.Node.MagicDNSSuffix == "" {
		dir := opts.StateDir
		if dir == "" {
			dir = filepath.Join(filepath.Dir(lock.Root().Path()), "state")
		}
		if state, err := store.OpenRootReadOnly(dir); err == nil {
			binding, err := store.FrozenRingBinding(state)
			state.Close()
			if err == nil && binding.IdentityMode == c.Node.IdentityMode && (c.Node.TailnetID == "" || binding.TailnetID == c.Node.TailnetID) {
				c.Node.MagicDNSSuffix = binding.MagicDNSSuffix
			}
		}
		if c.Node.MagicDNSSuffix == "" {
			return intent, &store.RingConfigError{Code: "ring_suffix_required", Field: "node.magic_dns_suffix", Hint: "configure a specific MagicDNS suffix or verify enrollment before enabling ring: auto"}
		}
	}
	if err := preflightRing(c, denied, opts.RingLeases); err != nil {
		return intent, err
	}
	intent.config = &c
	return intent, nil
}

func ringFilter(s store.RingSources) wire.SourceFilter {
	return wire.SourceFilter{State: s.State(), Peers: s.AllowPeers, Tags: s.AllowTags}
}

// Exercise the wire encoder with the full envelope and maximum-width
// generation. Include the per-lease source layers, which can dominate size
// even when every individual peer set fits its own schema limit.
func preflightRing(c store.RingConfiguration, denied []uint16, active []wire.Lease) error {
	global := ringFilter(c.Inbound.RingSources)
	p := wire.Policy{
		Deadline:    wire.Deadline{TTLMS: 43200000, IssuedAtUnixMS: 9999999999999, NotAfterUnixMS: 9999999999999},
		Outbound:    wire.Outbound{Enabled: c.Outbound.Enabled, AllowedPeers: c.Outbound.AllowedPeers, Aliases: c.Outbound.Aliases, PolicyMode: c.Outbound.PolicyMode},
		Inbound:     wire.Inbound{Enabled: c.Inbound.Enabled, GlobalSourceFilter: global, DeniedTargets: denied},
		Relay:       wire.Relay{Enabled: c.Relay.Enabled, StaticEndpoints: c.Relay.StaticEndpoints},
		Diagnostics: wire.DiagnosticGrant{Passive: c.Diagnostics.Passive, Background: c.Diagnostics.ActiveProbes},
	}
	if c.Relay.Port != 0 {
		p.Relay.UDPPort = &c.Relay.Port
	}
	for _, l := range active {
		l.SourceFilters[0] = global
		p.Inbound.ActiveLeases = append(p.Inbound.ActiveLeases, l)
	}
	if _, err := ring.Preflight(^uint64(0), p); err != nil {
		return invalidf("validation_failed: Ring policy prepare exceeds 256 KiB or is invalid")
	}
	// Also check the offline case with all declared presets opened together.
	if len(c.Inbound.Presets) == 0 {
		return nil
	}
	p.Inbound.ActiveLeases = nil
	for name, preset := range c.Inbound.Presets {
		p.Inbound.ActiveLeases = append(p.Inbound.ActiveLeases, wire.Lease{
			LeaseID: name, LeaseRevision: 1, GateName: name, ListenPort: preset.Port, Target: preset.Target,
			TTLMS: uint64(preset.TTL.Milliseconds()), NotAfterUnixMS: p.Deadline.NotAfterUnixMS,
			SourceFilters: [3]wire.SourceFilter{global, ringFilter(preset.RingSources), {State: "omitted"}},
		})
	}
	if _, err := ring.Preflight(^uint64(0), p); err != nil {
		return invalidf("validation_failed: Ring policy prepare exceeds 256 KiB or is invalid")
	}
	return nil
}

const ringSnapshotPrefix = "# ring magic_dns_suffix: "

// HasRingProxy identifies the compiler-owned marker without confusing a
// namespaced subscription node or an ordinary rule value with the bridge.
func HasRingProxy(config []byte) bool { return bytes.HasPrefix(config, []byte(ringSnapshotPrefix)) }

// BindRingProxy accepts only the exact compiler-owned reject placeholder.
// Never mutate the snapshot slice, including on validation failures.
func BindRingProxy(config []byte, binding *ring.BridgeBinding) ([]byte, error) {
	if !HasRingProxy(config) && !bytes.Contains(config, []byte(store.RingProxy)) {
		return config, nil
	}
	doc, err := store.ParseYAML(config)
	if err != nil {
		return nil, err
	}
	var placeholder *yaml.Node
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, invalidf("invalid Ring snapshot")
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value != "proxies" {
			continue
		}
		for _, node := range root.Content[i+1].Content {
			var p struct {
				Name string
				Type string
			}
			if node.Decode(&p) != nil {
				return nil, invalidf("invalid proxy mapping")
			}
			if p.Name != store.RingProxy {
				continue
			}
			if placeholder != nil || node.Kind != yaml.MappingNode || node.Anchor != "" || len(node.Content) != 4 || p.Type != "reject" {
				return nil, invalidf("invalid Ring reject placeholder")
			}
			placeholder = node
		}
	}
	if placeholder == nil && HasRingProxy(config) {
		return nil, invalidf("missing Ring reject placeholder")
	}
	if placeholder == nil || binding == nil {
		return config, nil
	}
	addr := binding.Address
	if !addr.IsValid() || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 || !store.IsSHA256(binding.Fingerprint) || binding.Username == "" || binding.Password == "" {
		return nil, invalidf("invalid Ring bridge identity")
	}
	if err := placeholder.Encode(map[string]any{
		"name": store.RingProxy, "type": "socks5", "tls": true, "server": addr.Addr().String(), "port": addr.Port(), "fingerprint": binding.Fingerprint, "username": binding.Username, "password": binding.Password,
	}); err != nil {
		return nil, err
	}
	return yaml.Marshal(doc)
}
