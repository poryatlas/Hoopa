package daemon

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

type routeView struct {
	Readiness       *store.RouteReadiness `json:"readiness,omitempty"`
	Name            string                `json:"name"`
	Type            string                `json:"type"`
	Description     string                `json:"description"`
	Status          string                `json:"status"`
	Reason          string                `json:"reason"`
	ProxyURL        string                `json:"proxy_url"`
	NoProxy         []string              `json:"no_proxy"`
	ListenHost      string                `json:"listen_host"`
	ListenPort      uint16                `json:"listen_port"`
	EmptyPolicy     string                `json:"empty_policy"`
	EmptyRejected   bool                  `json:"empty_rejected"`
	BreakerTripped  bool                  `json:"breaker_tripped,omitempty"`
	GroupName       string                `json:"group_name"`
	AutoGroupName   string                `json:"auto_group_name,omitempty"`
	Strategy        string                `json:"strategy,omitempty"`
	RuleMode        string                `json:"rule_mode,omitempty"`
	DesiredNode     string                `json:"desired_node"`
	EffectiveNode   string                `json:"effective_node"`
	LiveNode        *string               `json:"live_node"`
	ResolvedNode    *string               `json:"resolved_node,omitempty"`
	ResolvedChain   []string              `json:"resolved_chain,omitempty"`
	ResolvedDelayMS *int                  `json:"resolved_delay_ms,omitempty"`
	SelectionSynced bool                  `json:"selection_synced"`
	FallbackActive  bool                  `json:"fallback_active"`
}

type groupView struct {
	Route           string   `json:"route"`
	Kind            string   `json:"kind,omitempty"`
	GroupName       string   `json:"group_name"`
	AutoGroupName   string   `json:"auto_group_name,omitempty"`
	Strategy        string   `json:"strategy,omitempty"`
	Generation      uint64   `json:"generation"`
	SnapshotID      string   `json:"snapshot_id"`
	Type            string   `json:"type"`
	Now             *string  `json:"now"`
	ResolvedNode    *string  `json:"resolved_node,omitempty"`
	ResolvedChain   []string `json:"resolved_chain,omitempty"`
	ResolvedDelayMS *int     `json:"resolved_delay_ms,omitempty"`
	DesiredNode     string   `json:"desired_node"`
	EffectiveNode   string   `json:"effective_node"`
	SelectionSynced bool     `json:"selection_synced"`
	FallbackActive  bool     `json:"fallback_active"`
	EmptyRejected   bool     `json:"empty_rejected"`
	BreakerTripped  bool     `json:"breaker_tripped,omitempty"`
	All             []string `json:"all"`
}

type nodeView struct {
	Index        int    `json:"index"`
	Name         string `json:"name"`
	Subscription string `json:"subscription"`
	RawName      string `json:"raw_name"`
	Type         string `json:"type"`
	Selected     bool   `json:"selected"`
	LastDelayMS  *int   `json:"last_delay_ms"`
}

type routeViews struct {
	coreEpoch, selectionEpoch uint64
	state                     store.RuntimeState
	tx                        *store.ApplyTransaction
	runtime                   *core.CoreRuntimeState
	bundle                    store.SnapshotBundle
	snapshotCorrupt           bool
	routes                    []routeView
	groups                    []groupView
	active                    map[string]store.SnapshotRoute
	activePools               map[string]store.SnapshotPool
}

func (s *Server) views(ctx context.Context, cfg store.Config, declared []route.Route, onlyRoute string) (routeViews, bool, error) {
	var found routeViews
	for range 3 {
		epoch := s.coreMutationEpoch.Load()
		selectionEpoch := s.selectionEpoch.Load()
		idle := epoch%2 == 0 && selectionEpoch%2 == 0 && !s.unreconciledCoreDrift.Load() && s.w2DirSyncPendingTxID.Load() == nil
		view, err := readRouteViews(s.state, s.paths.ConfigDir, cfg, declared)
		if err != nil {
			return routeViews{}, false, err
		}
		view.runtime, err = core.ReadRuntime(s.state)
		if err != nil {
			return routeViews{}, false, err
		}
		found = view
		if idle && view.runtime != nil && view.tx == nil {
			s.readLiveSelections(ctx, &found, onlyRoute)
		}
		if idle && !s.unreconciledCoreDrift.Load() && s.coreMutationEpoch.Load() == epoch &&
			s.selectionEpoch.Load() == selectionEpoch {
			found.coreEpoch, found.selectionEpoch = epoch, selectionEpoch
			return found, true, nil
		}
	}
	found.clearLive()
	return found, false, nil
}

func readRouteViews(stateRoot *store.Root, configDir string, cfg store.Config, declared []route.Route) (routeViews, error) {
	var view routeViews
	var err error
	view.tx, err = store.ReadApplyTransaction(stateRoot)
	if err != nil {
		return view, err
	}
	view.state, err = store.ReadRuntimeState(stateRoot, configDir)
	if err != nil {
		return view, err
	}
	selections, err := readSelections(stateRoot)
	if err != nil {
		return view, err
	}
	view.active = map[string]store.SnapshotRoute{}
	view.activePools = map[string]store.SnapshotPool{}
	if view.state.ActiveSnapshotID != "" {
		// Published endpoints remain visible for diagnostics when their
		// snapshot has failed integrity checking.
		view.bundle, err = store.ReadSnapshot(stateRoot, view.state.ActiveSnapshotID)
		view.snapshotCorrupt = err != nil
		for _, r := range view.bundle.Manifest.Routes {
			view.active[r.Name] = r
		}
		for _, p := range view.bundle.Manifest.Pools {
			view.activePools[p.Name] = p
		}
	}

	entries := make(map[string]routeView, len(declared)+len(view.state.Routes))
	for _, r := range declared {
		if err := r.Validate(); err != nil {
			return view, err
		}
		entry := routeView{
			Name: r.Name, Type: string(r.Type), Description: r.Description, Status: "unpublished",
			NoProxy: route.MergeNoProxy(cfg.Env.DefaultNoProxy, r.NoProxy),
		}
		if r.Type == route.External {
			entry.Status, entry.ProxyURL = "available", r.ProxyURL
			if view.tx != nil && slices.Contains(view.tx.CandidateRouteNames, r.Name) {
				entry.Status, entry.ProxyURL, entry.Reason = "unavailable", "", "apply_in_progress"
			}
		} else {
			entry.ListenHost, entry.ListenPort = r.EffectiveListenHost(cfg), r.ListenPort
			entry.EmptyPolicy = r.EffectiveEmptyPolicy()
			if s := r.EffectiveStrategy(); s != "select" {
				entry.Strategy = s
			}
			if r.Type == route.RuleRouted {
				if rm := r.EffectiveRuleMode(); rm != "custom" {
					entry.RuleMode = rm
				}
			}
		}
		entries[r.Name] = entry
	}
	for name, r := range view.state.Routes {
		entry := entries[name]
		entry.Name, entry.Type = name, r.Type
		entry.Status, entry.Reason = r.Status, r.Reason
		if view.snapshotCorrupt && (view.tx == nil || view.tx.State != "isolation_unverified") {
			entry.Status, entry.Reason = "unavailable", "snapshot_corrupt"
		}
		entry.ProxyURL, entry.NoProxy = r.ProxyURL, append([]string{}, r.NoProxy...)
		entry.ListenHost, entry.ListenPort = r.ListenHost, r.ListenPort
		if committed, ok := view.active[name]; ok {
			expected := selections.expected(committed)
			entry.EmptyPolicy, entry.EmptyRejected, entry.BreakerTripped, entry.GroupName = committed.EmptyPolicy, committed.EmptyRejected, committed.BreakerTripped, committed.GroupName
			entry.AutoGroupName, entry.Strategy, entry.RuleMode = committed.AutoGroupName, committed.Strategy, committed.RuleMode
			entry.DesiredNode, entry.EffectiveNode, entry.FallbackActive = expected.DesiredNode, expected.EffectiveNode, expected.FallbackActive
			if committed.EmptyRejected || committed.BreakerTripped {
				empty := ""
				entry.LiveNode, entry.SelectionSynced = &empty, true
			}
		}
		entries[name] = entry
	}

	view.routes = make([]routeView, 0, len(entries))
	view.groups = make([]groupView, 0, len(view.active)+len(view.activePools))
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		entry := entries[name]
		view.routes = append(view.routes, entry)
		if r, active := view.active[name]; active && r.GroupName != "" {
			view.groups = append(view.groups, groupView{
				Route: name, GroupName: r.GroupName, AutoGroupName: r.AutoGroupName, Strategy: r.Strategy,
				Generation: view.state.Generation, SnapshotID: view.state.ActiveSnapshotID, Type: r.Type,
				Now: entry.LiveNode, DesiredNode: entry.DesiredNode, EffectiveNode: entry.EffectiveNode,
				SelectionSynced: entry.SelectionSynced, FallbackActive: entry.FallbackActive,
				EmptyRejected: entry.EmptyRejected, BreakerTripped: entry.BreakerTripped, All: append([]string{}, r.Candidates...),
			})
		}
	}
	if len(view.activePools) > 0 {
		poolNames := make([]string, 0, len(view.activePools))
		for name := range view.activePools {
			poolNames = append(poolNames, name)
		}
		slices.Sort(poolNames)
		for _, name := range poolNames {
			p := view.activePools[name]
			expected := selections.expectedPool(p)
			var now *string
			synced := false
			if p.EmptyRejected || p.BreakerTripped {
				empty := ""
				now, synced = &empty, true
			}
			view.groups = append(view.groups, groupView{
				Route: name, Kind: "pool", GroupName: p.GroupName, AutoGroupName: p.AutoGroupName, Strategy: p.Strategy,
				Generation: view.state.Generation, SnapshotID: view.state.ActiveSnapshotID, Type: p.Kind,
				Now: now, DesiredNode: expected.DesiredNode, EffectiveNode: expected.EffectiveNode,
				SelectionSynced: synced, FallbackActive: expected.FallbackActive,
				EmptyRejected: p.EmptyRejected, BreakerTripped: p.BreakerTripped, All: append([]string{}, p.Members...),
			})
		}
	}
	return view, nil
}

func (view *routeViews) clearLive() {
	for i := range view.groups {
		if !view.groups[i].EmptyRejected && !view.groups[i].BreakerTripped {
			view.groups[i].Now, view.groups[i].SelectionSynced = nil, false
			view.groups[i].ResolvedNode, view.groups[i].ResolvedChain, view.groups[i].ResolvedDelayMS = nil, nil, nil
		}
	}
	for i := range view.routes {
		if !view.routes[i].EmptyRejected && !view.routes[i].BreakerTripped {
			view.routes[i].LiveNode, view.routes[i].SelectionSynced = nil, false
			view.routes[i].ResolvedNode, view.routes[i].ResolvedChain, view.routes[i].ResolvedDelayMS = nil, nil, nil
		}
	}
}

const maxGroupResolutionDepth = 2*route.MaxPoolDepth + 2

func isNestedManagedGroup(name string) bool {
	return strings.HasPrefix(name, "hoopa-auto::") ||
		strings.HasPrefix(name, "hoopa-pool::") ||
		strings.HasPrefix(name, "hoopa-pool-auto::") ||
		strings.HasPrefix(name, "hoopa-tier::")
}

func (s *Server) resolveLiveGroupChain(ctx context.Context, client *core.Client, initial string) (*string, []string) {
	if !isNestedManagedGroup(initial) {
		return nil, nil
	}
	chain := []string{initial}
	visited := map[string]bool{initial: true}
	current := initial
	for range maxGroupResolutionDepth {
		if !isNestedManagedGroup(current) {
			break
		}
		reply, err := s.readGroup(ctx, client, current)
		if err != nil || reply.Now == "" || visited[reply.Now] {
			break
		}
		visited[reply.Now] = true
		chain = append(chain, reply.Now)
		current = reply.Now
	}
	if len(chain) <= 1 || isNestedManagedGroup(current) {
		return nil, nil
	}
	leaf := current
	return &leaf, chain
}

func (s *Server) readLiveSelections(ctx context.Context, view *routeViews, onlyRoute string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	taints, err := s.taintedGroups(view.runtime)
	if err != nil || view.state.CoreHealth == "isolated" || view.state.CoreHealth == "stopped" {
		return
	}
	client, err := s.controller(view.runtime)
	if err != nil {
		return
	}
	defer client.CloseIdleConnections()
	for i := range view.groups {
		group := &view.groups[i]
		if group.EmptyRejected || group.BreakerTripped || (onlyRoute != "" && group.Route != onlyRoute) {
			continue
		}
		reply, err := s.readGroup(ctx, client, group.GroupName)
		if err != nil {
			continue
		}
		now := reply.Now
		group.Now = &now
		group.SelectionSynced = !slices.Contains(taints, group.GroupName) && now == group.EffectiveNode
		resolvedNode, resolvedChain := s.resolveLiveGroupChain(ctx, client, now)
		if resolvedNode != nil {
			group.ResolvedNode = resolvedNode
			group.ResolvedChain = resolvedChain
			group.ResolvedDelayMS = s.cachedNodeDelay(view.runtime.CoreIdentity, group.SnapshotID, group.Generation, *resolvedNode)
		}
		if group.Kind != "pool" {
			if index, found := slices.BinarySearchFunc(view.routes, group.Route, func(r routeView, name string) int {
				return strings.Compare(r.Name, name)
			}); found {
				view.routes[index].LiveNode, view.routes[index].SelectionSynced = group.Now, group.SelectionSynced
				view.routes[index].ResolvedNode = group.ResolvedNode
				view.routes[index].ResolvedChain = group.ResolvedChain
				view.routes[index].ResolvedDelayMS = group.ResolvedDelayMS
			}
		}
	}
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	inputs, err := loadStatusInputs(r.Context(), s.paths, s.effectiveListen(), false)
	if err != nil {
		writeError(w, err)
		return
	}
	view, consistent, err := s.views(r.Context(), inputs.config, inputs.routes, "")
	if err != nil {
		writeError(w, err)
		return
	}
	var ts map[string]any
	if s.gate != nil {
		ts = s.gate.StatusSummary(r.Context())
	}
	s.routeReadiness(r.Context(), view, consistent, ts)
	writeSuccess(w, map[string]any{"generation": view.state.Generation, "routes": view.routes})
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	view, consistent, err := s.views(r.Context(), store.DefaultConfig(), nil, "")
	if err != nil {
		writeError(w, err)
		return
	}
	if !consistent {
		writeError(w, routeUnavailable("", "apply_in_progress"))
		return
	}
	if view.snapshotCorrupt {
		writeError(w, routeUnavailable("", "snapshot_corrupt"))
		return
	}
	writeSuccess(w, map[string]any{"generation": view.state.Generation, "groups": view.groups})
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("route")
	query := r.URL.Query()
	var filter *regexp.Regexp
	if expr := query.Get("regex"); expr != "" {
		var err error
		filter, err = regexp.Compile(expr)
		if err != nil {
			writeError(w, store.ControlError("invalid_request", "Invalid node filter", nil))
			return
		}
	}
	inputs, err := loadStatusInputs(r.Context(), s.paths, s.effectiveListen(), false)
	if err != nil {
		writeError(w, err)
		return
	}
	view, consistent, err := s.views(r.Context(), inputs.config, inputs.routes, name)
	if err != nil {
		writeError(w, err)
		return
	}
	if !consistent {
		writeError(w, routeUnavailable(name, "apply_in_progress"))
		return
	}
	if view.snapshotCorrupt {
		writeError(w, routeUnavailable(name, "snapshot_corrupt"))
		return
	}
	index := slices.IndexFunc(view.groups, func(group groupView) bool { return group.Route == name })
	if index < 0 {
		if slices.ContainsFunc(view.routes, func(r routeView) bool { return r.Name == name }) ||
			slices.ContainsFunc(inputs.pools, func(p route.Pool) bool { return p.Name == name }) {
			writeError(w, routeUnavailable(name, "unpublished"))
		} else {
			writeError(w, store.ControlError("route_not_found", "Route does not exist", map[string]any{"route": name}))
		}
		return
	}
	group := view.groups[index]
	var config struct {
		Proxies []struct {
			Name string `yaml:"name"`
			Type string `yaml:"type"`
		} `yaml:"proxies"`
	}
	_ = yaml.Unmarshal(view.bundle.YAML, &config)
	types := make(map[string]string, len(config.Proxies))
	for _, proxy := range config.Proxies {
		types[proxy.Name] = proxy.Type
	}
	if userspace := view.bundle.Manifest.UserspaceSOCKSProxyName(); userspace != "" {
		// The durable reject placeholder still represents a SOCKS5 node.
		types[userspace] = "socks5"
	}
	keyword := strings.ToLower(query.Get("q"))
	nodes := make([]nodeView, 0, len(group.All))
	for i, candidate := range group.All {
		if !strings.Contains(strings.ToLower(candidate), keyword) || (filter != nil && !filter.MatchString(candidate)) {
			continue
		}
		subscription, raw, _ := strings.Cut(candidate, "::")
		nodeType := types[candidate]
		if isTailscaleNode(candidate) {
			subscription, raw = "", candidate
		} else if childPool, isPool := strings.CutPrefix(candidate, "hoopa-pool::"); isPool {
			subscription, raw, nodeType = "pool", childPool, "pool"
		}
		nodes = append(nodes, nodeView{
			Index: i + 1, Name: candidate, Subscription: subscription, RawName: raw,
			Type: nodeType, Selected: group.Now != nil && *group.Now == candidate,
		})
	}
	if view.runtime != nil {
		s.fillNodeDelays(view.runtime.CoreIdentity, group.SnapshotID, group.Generation, nodes)
	}
	payload := map[string]any{
		"route": name, "group_name": group.GroupName, "generation": group.Generation, "snapshot_id": group.SnapshotID,
		"now": group.Now, "desired_node": group.DesiredNode, "effective_node": group.EffectiveNode,
		"selection_synced": group.SelectionSynced, "fallback_active": group.FallbackActive,
		"empty_rejected": group.EmptyRejected, "candidates": group.All, "nodes": nodes,
	}
	if group.Kind != "" {
		payload["kind"] = group.Kind
	}
	if group.Strategy != "" {
		payload["strategy"] = group.Strategy
	}
	if group.AutoGroupName != "" {
		payload["auto_group_name"] = group.AutoGroupName
	}
	if group.ResolvedNode != nil {
		payload["resolved_node"] = *group.ResolvedNode
	}
	if len(group.ResolvedChain) != 0 {
		payload["resolved_chain"] = group.ResolvedChain
	}
	if group.ResolvedDelayMS != nil {
		payload["resolved_delay_ms"] = *group.ResolvedDelayMS
	}
	writeSuccess(w, payload)
}

type selectRequest struct {
	Node       string  `json:"node"`
	Generation *uint64 `json:"generation"`
	SnapshotID *string `json:"snapshot_id"`
}

func (s *Server) handleSelect(w http.ResponseWriter, r *http.Request) {
	var request selectRequest
	if err := readRequest(r, &request); err != nil {
		writeError(w, err)
		return
	}
	if request.Node == "" {
		writeError(w, store.ControlError("invalid_request", "Select requires a node", nil))
		return
	}
	s.mutation(w, r, func(ctx context.Context) (any, error) {
		return s.selectRoute(ctx, r.PathValue("route"), request)
	})
}

func (s *Server) selectRoute(ctx context.Context, name string, request selectRequest) (any, error) {
	active, published := s.current.Routes[name]
	var bundle store.SnapshotBundle
	var bundleErr error
	if s.current.ActiveSnapshotID != "" {
		bundle, bundleErr = s.managedBundle(s.current.ActiveSnapshotID)
	}
	isPool := false
	var targetPool store.SnapshotPool
	var targetRoute store.SnapshotRoute
	if !published {
		if s.current.ActiveSnapshotID != "" && bundleErr == nil {
			if pIdx := slices.IndexFunc(bundle.Manifest.Pools, func(p store.SnapshotPool) bool { return p.Name == name }); pIdx >= 0 {
				isPool = true
				targetPool = bundle.Manifest.Pools[pIdx]
			}
		}
		if !isPool {
			inputs, err := loadStatusInputs(ctx, s.paths, s.effectiveListen(), false)
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(inputs.routes, func(r route.Route) bool { return r.Name == name }) ||
				slices.ContainsFunc(inputs.pools, func(p route.Pool) bool { return p.Name == name }) {
				return nil, routeUnavailable(name, "unpublished")
			}
			return nil, store.ControlError("route_not_found", "Route does not exist", map[string]any{"route": name})
		}
	} else {
		if bundleErr != nil {
			return nil, routeUnavailable(name, "snapshot_corrupt")
		}
		index := slices.IndexFunc(bundle.Manifest.Routes, func(r store.SnapshotRoute) bool { return r.Name == name })
		if index < 0 {
			return nil, routeUnavailable(name, "unpublished")
		}
		targetRoute = bundle.Manifest.Routes[index]
		if targetRoute.GroupName == "" {
			return nil, store.ControlError("invalid_request", "Route has no direct selector; select an outbound pool instead", map[string]any{"route": name})
		}
		if targetRoute.BreakerTripped {
			return nil, routeUnavailable(name, "breaker_tripped")
		}
		if targetRoute.EmptyRejected {
			return nil, routeUnavailable(name, "empty_rejected")
		}
	}
	if isPool && targetPool.BreakerTripped {
		return nil, routeUnavailable(name, "breaker_tripped")
	}
	if isPool && targetPool.EmptyRejected {
		return nil, routeUnavailable(name, "empty_rejected")
	}
	groupName := targetRoute.GroupName
	if isPool {
		groupName = targetPool.GroupName
	}
	work, err := s.inspectCore(ctx)
	if err != nil || work.runtime == nil {
		return nil, routeUnavailable(name, "core_stopped")
	}
	taints, err := s.taintedGroups(work.runtime)
	if err != nil {
		return nil, err
	}
	if slices.Contains(taints, groupName) {
		return nil, routeUnavailable(name, "selector_write_unconfirmed")
	}
	if !isPool && active.Status != "available" {
		return nil, routeUnavailable(name, active.Reason)
	}
	if isPool && s.current.CoreHealth != "healthy" {
		return nil, routeUnavailable(name, s.current.CoreHealth)
	}
	if s.coreMutationEpoch.Load()%2 != 0 || s.unreconciledCoreDrift.Load() {
		return nil, routeUnavailable(name, "apply_in_progress")
	}
	if (request.SnapshotID != nil && *request.SnapshotID != s.current.ActiveSnapshotID) ||
		(request.Generation != nil && *request.Generation != s.current.Generation) {
		return nil, store.ControlError("generation_conflict", "The requested snapshot or generation is stale", nil)
	}
	targetNode := request.Node
	if isPool {
		switch {
		case targetPool.AutoGroupName != "" && (request.Node == "auto" || request.Node == targetPool.AutoGroupName):
			targetNode = targetPool.AutoGroupName
		case targetPool.Kind == "composite" && slices.Contains(targetPool.ChildPools, request.Node):
			targetNode = "hoopa-pool::" + request.Node
		case slices.Contains(targetPool.Members, request.Node):
			targetNode = request.Node
		default:
			return nil, store.ControlError("invalid_request", "Node is not a candidate for this pool", nil)
		}
	} else {
		if targetRoute.AutoGroupName != "" && (request.Node == "auto" || request.Node == targetRoute.AutoGroupName) {
			targetNode = targetRoute.AutoGroupName
		} else if !slices.Contains(targetRoute.Candidates, request.Node) {
			return nil, store.ControlError("invalid_request", "Node is not a candidate for this route", nil)
		}
	}
	selections, err := readSelections(s.state)
	if err != nil {
		return nil, err
	}
	client, err := s.controller(work.runtime)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	previous, _ := s.readGroup(ctx, client, groupName)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.selectionEpoch.Add(1)
	defer s.selectionEpoch.Add(1)
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	expected := selections.expected(targetRoute).EffectiveNode
	if isPool {
		expected = selections.expectedPool(targetPool).EffectiveNode
	}
	if err := s.putSelectorGroup(settlement, work.runtime, client, name, groupName, targetNode); err != nil {
		var info *store.ErrorInfo
		if errors.As(err, &info) {
			if info.Code == "internal_error" && !s.pendingStateDirSync {
				groups, guardErr := s.taintedGroups(work.runtime)
				if guardErr == nil && !slices.Contains(groups, groupName) {
					live, verifyErr := s.readGroup(settlement, client, groupName)
					info.Details["selection_synced"] = verifyErr == nil && live.Now == expected
				}
			}
			return nil, info
		}
		live, verifyErr := s.readGroup(settlement, client, groupName)
		return nil, selectFailure("Selector update failed", false, verifyErr == nil && live.Now == expected, false)
	}
	live, err := s.readGroup(settlement, client, groupName)
	if err != nil || live.Now != targetNode {
		return nil, selectFailure("Selector read-back failed", false, err == nil && live.Now == expected, false)
	}
	sel := RouteSelection{
		DesiredNode: targetNode, EffectiveNode: targetNode, UpdatedAt: time.Now().UTC(),
	}
	if isPool {
		if selections.Pools == nil {
			selections.Pools = make(map[string]RouteSelection)
		}
		selections.Pools[name] = sel
	} else {
		selections.Routes[name] = sel
	}
	if err := s.writeStateJSON(selectionsFile, selections); err != nil {
		s.noteUnsynced(err)
		replaced := dirSyncUnconfirmed(err)
		return nil, selectFailure("Could not persist the selection", replaced, replaced || live.Now == expected, replaced)
	}
	resp := map[string]any{
		"route": name, "group_name": groupName, "generation": s.current.Generation,
		"snapshot_id": s.current.ActiveSnapshotID, "previous_node": previous.Now,
		"now": live.Now, "selection_synced": true, "reloads": 0,
	}
	if isPool {
		resp["kind"] = "pool"
	}
	return resp, nil
}

func selectFailure(message string, replaced, synced, unconfirmed bool) error {
	details := map[string]any{"disk_replaced": replaced, "selection_synced": synced}
	if unconfirmed {
		details["durability_unconfirmed"] = true
	}
	return store.ControlError("internal_error", message, details)
}
