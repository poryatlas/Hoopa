package daemon

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/readiness"
	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) routeReadiness(ctx context.Context, view routeViews, consistent bool, ts map[string]any) map[string]store.RouteReadiness {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	e := readiness.Evidence{Source: "live", Pair: "unknown", Listeners: map[string]bool{}}
	e.Provider, _ = ts["provider_state"].(string)
	e.Active, _ = ts["outbound_active"].(bool)
	if len(view.bundle.Manifest.TailscaleOutbounds) > 0 {
		if lock, err := s.paths.LockConfigReadOnly(ctx); err == nil {
			cfg, _, err := store.LoadTailscaleConfig(lock.Root())
			lock.Close()
			if err == nil {
				e.Pair = "missing"
				if deps.UserspaceAvailable(s.paths, cfg) {
					e.Pair = "present"
				}
			}
		}
	}
	if consistent && view.runtime != nil && view.tx == nil && !view.snapshotCorrupt && view.state.CoreHealth == "healthy" {
		for _, r := range view.routes {
			if r.Status != "available" || r.Type == "external" {
				continue
			}
			addr, err := netip.ParseAddr(r.ListenHost)
			if err != nil {
				continue
			}
			owned, err := platform.VerifyTCPListenerContext(ctx, view.runtime.ProcessIdentity, netip.AddrPortFrom(addr, r.ListenPort))
			e.Listeners[r.Name] = err == nil && owned
		}
		e.Selected = verifiedSelections(view.groups)
		if e.Active && view.bundle.Manifest.UserspaceSOCKSProxyName() != "" {
			// A healthy public guard does not prove that the loaded core
			// uses the current private bridge. The epoch check below also
			// covers changes to the loaded fingerprint during activation.
			e.Active = s.gate != nil && !s.needsSOCKSBinding(view.bundle.Manifest)
		}
	}
	// The controller, provider and listener checks run outside runtimeMu.
	// Discard the combined observations if a publication or selection raced them.
	if !consistent || view.coreEpoch != s.coreMutationEpoch.Load() || view.selectionEpoch != s.selectionEpoch.Load() ||
		view.coreEpoch%2 != 0 || view.selectionEpoch%2 != 0 || s.unreconciledCoreDrift.Load() || s.w2DirSyncPendingTxID.Load() != nil {
		e = readiness.Evidence{Source: "stale"}
	}
	return attachReadiness(view, e)
}

// A successful controller GET cannot clear a pending selector write.
// For a composite pool every selected child must independently confirm
// the same next hop seen while resolving the parent's chain.
func verifiedSelections(groups []groupView) map[string]string {
	confirmed := make(map[string]string, len(groups))
	for _, g := range groups {
		if g.SelectionSynced && g.Now != nil {
			confirmed[g.GroupName] = *g.Now
		}
	}
	selected := make(map[string]string, len(groups))
outer:
	for _, g := range groups {
		now, ok := confirmed[g.GroupName]
		if !ok {
			continue
		}
		if g.ResolvedNode == nil {
			if !isNestedManagedGroup(now) {
				selected[g.GroupName] = now
			}
			continue
		}
		for i, name := range g.ResolvedChain {
			// Only child pool selectors have independent write guards.
			if strings.HasPrefix(name, "hoopa-pool::") && (i+1 >= len(g.ResolvedChain) || confirmed[name] != g.ResolvedChain[i+1]) {
				continue outer
			}
		}
		selected[g.GroupName] = *g.ResolvedNode
	}
	return selected
}

func attachReadiness(view routeViews, e readiness.Evidence) map[string]store.RouteReadiness {
	result := readiness.Evaluate(view.bundle, e)
	for i := range view.routes {
		r := &view.routes[i]
		v, ok := result[r.Name]
		if !ok {
			v = readiness.Unknown("not_published")
			if r.Type == "external" {
				v.Reason = "external_unprobed"
				v.Dependency = "not_required"
			}
		}
		if r.Status == "unavailable" {
			v.State, v.Reason, v.Outbound = "blocked", "route_unavailable", "inactive"
		}
		if e.Source == "offline" || e.Source == "stale" {
			v = readiness.Unknown(e.Source)
		}
		result[r.Name] = v
		r.Readiness = &v
	}
	return result
}

func (s *Server) publicationReadiness(ctx context.Context, result applyResult) map[string]store.RouteReadiness {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// The publication epoch is still open. Guard this read by the committed
	// generation on both sides instead of mixing it with another apply.
	epoch, selection := s.coreMutationEpoch.Load(), s.selectionEpoch.Load()
	view, err := readRouteViews(s.state, s.paths.ConfigDir, store.DefaultConfig(), nil)
	if err != nil || view.state.Generation != result.Generation || view.state.ActiveSnapshotID != result.SnapshotID {
		return nil
	}
	view.coreEpoch, view.selectionEpoch = epoch, selection
	view.runtime, err = core.ReadRuntime(s.state)
	if err != nil {
		return nil
	}
	if view.runtime != nil && view.tx == nil {
		s.readLiveSelections(ctx, &view, "")
	}
	var ts map[string]any
	if s.gate != nil {
		ts = s.gate.StatusSummary(ctx)
	}
	rows := s.routeReadiness(ctx, view, true, ts)
	after, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir)
	if err != nil || after.Generation != result.Generation || after.ActiveSnapshotID != result.SnapshotID {
		return nil
	}
	return rows
}
