package daemon

import (
	"context"
	"net/netip"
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
	e := readiness.Evidence{Source: "live", Pair: "unknown", Listeners: map[string]bool{}, Selected: map[string]string{}}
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
		for _, g := range view.groups {
			if g.ResolvedNode != nil {
				e.Selected[g.GroupName] = *g.ResolvedNode
			} else if g.Now != nil {
				e.Selected[g.GroupName] = *g.Now
			}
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
