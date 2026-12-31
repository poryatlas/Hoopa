package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	selectionsFile = "selections.json"
	taintFile      = route.SelectorTaintFile
	selectorWait   = 2 * time.Second
)

type ManualSelections struct {
	SchemaVersion string                    `json:"schema_version"`
	Routes        map[string]RouteSelection `json:"routes"`
	Pools         map[string]RouteSelection `json:"pools,omitempty"`
}

type RouteSelection struct {
	DesiredNode    string    `json:"desired_node"`
	EffectiveNode  string    `json:"effective_node"`
	FallbackActive bool      `json:"fallback_active"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type selectionResult struct {
	Route           string `json:"route"`
	GroupName       string `json:"group_name"`
	DesiredNode     string `json:"desired_node"`
	EffectiveNode   string `json:"effective_node"`
	LiveNode        string `json:"live_node"`
	SelectionSynced bool   `json:"selection_synced"`
	FallbackActive  bool   `json:"fallback_active"`
}

func readSelections(state *store.Root) (ManualSelections, error) {
	var selections ManualSelections
	err := state.ReadJSON(selectionsFile, &selections)
	if errors.Is(err, fs.ErrNotExist) {
		return ManualSelections{SchemaVersion: store.SchemaVersion, Routes: map[string]RouteSelection{}}, nil
	}
	if err != nil {
		return ManualSelections{}, err
	}
	if selections.SchemaVersion != store.SchemaVersion || selections.Routes == nil {
		return ManualSelections{}, errors.New("invalid manual selections record")
	}
	return selections, nil
}

// ExpectedSelection derives the active selection from the committed candidate
// order and optional route auto group. The persisted effective value is a cache
// of this calculation.
func ExpectedSelection(desiredNode string, r store.SnapshotRoute) (string, bool) {
	if r.GroupName == "" || r.EmptyRejected || r.BreakerTripped || len(r.Candidates) == 0 {
		return "", false
	}
	defaultChoice := r.Candidates[0]
	if r.AutoGroupName != "" {
		defaultChoice = r.AutoGroupName
	}
	if desiredNode == "" {
		return defaultChoice, false
	}
	if r.AutoGroupName != "" && desiredNode == r.AutoGroupName {
		return r.AutoGroupName, false
	}
	if slices.Contains(r.Candidates, desiredNode) {
		return desiredNode, false
	}
	return defaultChoice, true
}

// ExpectedPoolSelection derives the active selection for a published pool.
func ExpectedPoolSelection(desiredNode string, p store.SnapshotPool) (string, bool) {
	if p.GroupName == "" || p.EmptyRejected || p.BreakerTripped || len(p.Members) == 0 {
		return "", false
	}
	defaultChoice := p.Members[0]
	if p.AutoGroupName != "" {
		defaultChoice = p.AutoGroupName
	}
	if desiredNode == "" {
		return defaultChoice, false
	}
	if p.AutoGroupName != "" && desiredNode == p.AutoGroupName {
		return p.AutoGroupName, false
	}
	if slices.Contains(p.Members, desiredNode) {
		return desiredNode, false
	}
	return defaultChoice, true
}

func (m ManualSelections) expected(r store.SnapshotRoute) RouteSelection {
	s := m.Routes[r.Name]
	s.DesiredNode = sanitizeSelectionNode(s.DesiredNode)
	s.EffectiveNode, s.FallbackActive = ExpectedSelection(s.DesiredNode, r)
	return s
}

func (m ManualSelections) expectedPool(p store.SnapshotPool) RouteSelection {
	s := m.Pools[p.Name]
	s.DesiredNode = sanitizeSelectionNode(s.DesiredNode)
	s.EffectiveNode, s.FallbackActive = ExpectedPoolSelection(s.DesiredNode, p)
	return s
}

func sanitizeSelectionNode(node string) string {
	if node == "" {
		return ""
	}
	subName, raw, hasSep := strings.Cut(node, "::")
	if !hasSep {
		return store.RedactPrivateURLs(node)
	}
	safe := store.RedactPrivateURLs(raw)
	if safe == raw {
		return node
	}
	return subName + "::" + safe + "~" + store.SHA256Hex([]byte(raw))[:8]
}

func (s *Server) reconcileSelections(selections ManualSelections, routes []store.SnapshotRoute, pools ...[]store.SnapshotPool) error {
	changed := false
	for _, r := range routes {
		if r.GroupName == "" {
			continue
		}
		before, persisted := selections.Routes[r.Name]
		if !persisted {
			continue
		}
		after := selections.expected(r)
		if before != after {
			after.UpdatedAt = time.Now().UTC()
			selections.Routes[r.Name] = after
			changed = true
		}
	}
	if len(pools) > 0 && len(selections.Pools) > 0 {
		for _, p := range pools[0] {
			before, persisted := selections.Pools[p.Name]
			if !persisted {
				continue
			}
			after := selections.expectedPool(p)
			if before != after {
				after.UpdatedAt = time.Now().UTC()
				selections.Pools[p.Name] = after
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	return s.writeStateJSON(selectionsFile, selections)
}

func selectionSummary(selections ManualSelections, routes []store.SnapshotRoute, pools ...[]store.SnapshotPool) ([]selectionResult, []store.FallbackNotice) {
	results := make([]selectionResult, 0, len(routes))
	notices := make([]store.FallbackNotice, 0)
	for _, r := range routes {
		if r.GroupName == "" {
			continue
		}
		expected := selections.expected(r)
		results = append(results, selectionResult{
			Route: r.Name, GroupName: r.GroupName, DesiredNode: expected.DesiredNode,
			EffectiveNode: expected.EffectiveNode, LiveNode: expected.EffectiveNode,
			SelectionSynced: true, FallbackActive: expected.FallbackActive,
		})
		if expected.FallbackActive {
			notices = append(notices, store.FallbackNotice{
				Route: r.Name, DesiredNode: expected.DesiredNode, EffectiveNode: expected.EffectiveNode,
				Reason: "desired_node_missing",
			})
		}
	}
	if len(pools) > 0 {
		for _, p := range pools[0] {
			expected := selections.expectedPool(p)
			results = append(results, selectionResult{
				Route: p.Name, GroupName: p.GroupName, DesiredNode: expected.DesiredNode,
				EffectiveNode: expected.EffectiveNode, LiveNode: expected.EffectiveNode,
				SelectionSynced: true, FallbackActive: expected.FallbackActive,
			})
			if expected.FallbackActive {
				notices = append(notices, store.FallbackNotice{
					Route: p.Name, DesiredNode: expected.DesiredNode, EffectiveNode: expected.EffectiveNode,
					Reason: "desired_node_missing",
				})
			}
		}
	}
	slices.SortFunc(results, func(a, b selectionResult) int { return strings.Compare(a.Route, b.Route) })
	slices.SortFunc(notices, func(a, b store.FallbackNotice) int { return strings.Compare(a.Route, b.Route) })
	return results, notices
}

func (s *Server) taintedGroups(runtime *core.CoreRuntimeState) ([]string, error) {
	taint, err := route.ReadSelectorTaint(s.state)
	if err != nil || taint == nil || runtime == nil || taint.CoreIdentity != runtime.CoreIdentity {
		return nil, err
	}
	alive, err := platform.TaintAlive(taint.CoreIdentity)
	if !alive || err != nil {
		return nil, err
	}
	return taint.TaintedGroups, nil
}

func routeUnavailable(name, reason string) *store.ErrorInfo {
	return store.ControlError("route_unavailable", fmt.Sprintf("Route %q is unavailable", name), map[string]any{
		"route": name, "reason": reason,
	})
}

// putSelector uses PID-bound WAL for every selector PUT, including replay.
func (s *Server) putSelector(ctx context.Context, runtime *core.CoreRuntimeState, client *core.Client, r store.SnapshotRoute, node string) error {
	return s.putSelectorGroup(ctx, runtime, client, r.Name, r.GroupName, node)
}

func (s *Server) putSelectorGroup(ctx context.Context, runtime *core.CoreRuntimeState, client *core.Client, name, groupName, node string) error {
	groups, err := s.taintedGroups(runtime)
	if err != nil {
		return err
	}
	if slices.Contains(groups, groupName) {
		return routeUnavailable(name, "selector_write_unconfirmed")
	}
	taint := route.SelectorTaint{
		CoreIdentity:  runtime.CoreIdentity,
		TaintedGroups: sortedUnion(groups, []string{groupName}),
	}
	if err := s.writeStateJSON(taintFile, taint); err != nil {
		s.noteUnsynced(err)
		return store.ControlError("internal_error", "Could not persist selector write guard", map[string]any{
			"disk_replaced": false, "selection_synced": false,
		})
	}
	rpc, cancel := context.WithTimeout(ctx, selectorWait)
	defer cancel()
	if node == store.RingTarget && strings.HasPrefix(groupName, "hoopa-route::") {
		node = store.RingProxy
	}
	var result core.MutationResult
	var putErr error
	if s.opts.putSelector != nil {
		result, putErr = s.opts.putSelector(rpc, client, groupName, node)
	} else {
		result, putErr = client.PutGroup(rpc, groupName, node)
	}
	if putErr != nil && result.WroteAnyByte && !result.ResponseReceived {
		info := routeUnavailable(name, "selector_write_unconfirmed")
		info.Details["disk_replaced"] = false
		info.Details["selection_synced"] = false
		return info
	}
	if len(groups) == 0 {
		err = s.stateFileIO(taintFile, stateRemove, func() error { return removeFile(s.state, taintFile) })
	} else {
		taint.TaintedGroups = groups
		err = s.writeStateJSON(taintFile, taint)
	}
	if err != nil {
		s.noteUnsynced(err)
		details := map[string]any{"disk_replaced": false, "selection_synced": false}
		if dirSyncUnconfirmed(err) {
			details["reason"] = "selector_taint_cleanup_durability_unconfirmed"
			details["durability_unconfirmed"] = true
		}
		return store.ControlError("internal_error", "Could not clear selector write guard", details)
	}
	return putErr
}

func (s *Server) readGroup(ctx context.Context, client *core.Client, group string) (core.Group, error) {
	rpc, cancel := context.WithTimeout(ctx, selectorWait)
	defer cancel()
	var reply core.Group
	var err error
	if s.opts.getSelector != nil {
		reply, err = s.opts.getSelector(rpc, client, group)
	} else {
		reply, err = client.GetGroup(rpc, group)
	}
	if strings.HasPrefix(group, "hoopa-route::") && reply.Now == store.RingProxy {
		reply.Now = store.RingTarget
	}
	return reply, err
}

func (s *Server) replaySelections(ctx context.Context, work *activation, routes []store.SnapshotRoute, names []string, selections ManualSelections, pools ...[]store.SnapshotPool) error {
	if work.runtime == nil {
		return errors.New("managed core disappeared during selector replay")
	}
	if len(names) == 0 {
		return nil
	}
	client, err := s.controller(work.runtime)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	for _, r := range routes {
		if r.GroupName == "" || r.EmptyRejected || r.BreakerTripped || !slices.Contains(names, r.Name) {
			continue
		}
		expected := selections.expected(r).EffectiveNode
		group, err := s.readGroup(ctx, client, r.GroupName)
		if err == nil && group.Now == expected {
			continue
		}
		if err := s.putSelector(ctx, work.runtime, client, r, expected); err != nil {
			return err
		}
		group, err = s.readGroup(ctx, client, r.GroupName)
		if err != nil || group.Now != expected {
			return fmt.Errorf("selector %q did not read back the expected node", r.GroupName)
		}
	}
	if len(pools) > 0 {
		for _, p := range pools[0] {
			if p.GroupName == "" || p.EmptyRejected || p.BreakerTripped || !slices.Contains(names, p.Name) {
				continue
			}
			expected := selections.expectedPool(p).EffectiveNode
			group, err := s.readGroup(ctx, client, p.GroupName)
			if err == nil && group.Now == expected {
				continue
			}
			if err := s.putSelectorGroup(ctx, work.runtime, client, p.Name, p.GroupName, expected); err != nil {
				return err
			}
			group, err = s.readGroup(ctx, client, p.GroupName)
			if err != nil || group.Now != expected {
				return fmt.Errorf("selector %q did not read back the expected node", p.GroupName)
			}
		}
	}
	return nil
}

func replayableNames(routes []store.SnapshotRoute, pools ...[]store.SnapshotPool) []string {
	names := make([]string, 0, len(routes))
	for _, r := range routes {
		if r.GroupName != "" && !r.EmptyRejected && !r.BreakerTripped {
			names = append(names, r.Name)
		}
	}
	if len(pools) > 0 {
		for _, p := range pools[0] {
			if p.GroupName != "" && !p.EmptyRejected && !p.BreakerTripped {
				names = append(names, p.Name)
			}
		}
	}
	return names
}

func (s *Server) divergedSelections(ctx context.Context, client *core.Client, routes []store.SnapshotRoute, selections ManualSelections, pools ...[]store.SnapshotPool) (names []string, uncertain bool) {
	for _, r := range routes {
		if r.GroupName == "" || r.EmptyRejected || r.BreakerTripped {
			continue
		}
		group, err := s.readGroup(ctx, client, r.GroupName)
		switch {
		case err != nil:
			return replayableNames(routes, pools...), true
		case group.Now != selections.expected(r).EffectiveNode:
			names = append(names, r.Name)
		}
	}
	if len(pools) > 0 {
		for _, p := range pools[0] {
			if p.GroupName == "" || p.EmptyRejected || p.BreakerTripped {
				continue
			}
			group, err := s.readGroup(ctx, client, p.GroupName)
			switch {
			case err != nil:
				return replayableNames(routes, pools...), true
			case group.Now != selections.expectedPool(p).EffectiveNode:
				names = append(names, p.Name)
			}
		}
	}
	return names, false
}
