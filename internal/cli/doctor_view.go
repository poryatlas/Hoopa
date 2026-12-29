package cli

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// doctorGuard contains local inputs only. Never serialize it or retain an
// open lock during a control request, TCP check or child process.
type doctorGuard struct {
	runtime  store.RuntimeState
	declared []route.Route
	profile  *envfmt.Profile

	core                    *platform.ProcessIdentity
	tx                      *store.ApplyTransaction
	taint                   *route.SelectorTaint
	invalidTx, invalidTaint bool
}

func (a App) doctorView(ctx context.Context, paths store.Paths, name, target string, inventory *doctor.Inventory) (doctorGuard, error) {
	var g doctorGuard
	lock, cfg, file, err := loadDoctorRouteView(ctx, paths)
	if err != nil {
		return g, err
	}
	defer lock.Close()
	if target != "" {
		if resolved, ok := envfmt.ResolveProfile(target, cfg.Env.Profiles); ok {
			g.profile = &resolved
		}
	}
	state, err := store.OpenDiagnosticRoot(paths.StateDir)
	if err != nil {
		return g, err
	}
	if state != nil {
		defer state.Close()
	}
	disk := route.DiskRuntime{State: state, ConfigDir: paths.ConfigDir}
	g.runtime, err = disk.ReadRuntimeState()
	if err != nil {
		return g, err
	}
	g.tx, err = disk.ReadInFlightTx()
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return g, err
	}
	g.invalidTx = err != nil
	g.taint, err = route.ReadSelectorTaint(state)
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return g, err
	}
	g.invalidTaint = err != nil
	record, err := core.ReadRuntime(state)
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return g, err
	}
	if record != nil {
		g.core = &record.ProcessIdentity
	}

	for _, r := range file.Routes {
		if name == "" || r.Name == name {
			declared := route.Route{Name: r.Name, Type: r.Type}
			if r.Type == route.External {
				declared.ProxyURL = r.ProxyURL
				declared.NoProxy = route.MergeNoProxy(cfg.Env.DefaultNoProxy, r.NoProxy)
			}
			g.declared = append(g.declared, declared)
		}
	}
	if inventory == nil {
		return g, ctx.Err()
	}

	cache, err := store.OpenDiagnosticRoot(paths.CacheDir)
	if err != nil {
		return g, err
	}
	if cache != nil {
		defer cache.Close()
	}
	*inventory, err = doctor.Collect(ctx, cfg, file.Routes, a.routeResolver(ctx, disk), lock.Root(), state, cache, g.runtime, name, time.Now().UTC())
	return g, err
}

// Compare effective inputs. An unrelated pending apply or a desired edit to
// a managed port has no effect on a named route until it is published.
func (g doctorGuard) matches(after doctorGuard, name string) bool {
	if !reflect.DeepEqual(g.declared, after.declared) || !reflect.DeepEqual(g.profile, after.profile) || g.invalidTx != after.invalidTx {
		return false
	}
	if name == "" {
		return reflect.DeepEqual(g, after)
	}
	external := len(g.declared) == 1 && g.declared[0].Type == route.External
	pending := func(tx *store.ApplyTransaction) string {
		if tx != nil && ((external && slices.Contains(tx.CandidateRouteNames, name)) || (!external && slices.Contains(tx.AffectedRoutes, name))) {
			return tx.TxID
		}
		return ""
	}
	if pending(g.tx) != pending(after.tx) || !reflect.DeepEqual(g.runtime.Routes[name], after.runtime.Routes[name]) {
		return false
	}
	if external {
		return true
	}
	taint := func(t *route.SelectorTaint) route.CoreIdentity {
		if t != nil && slices.Contains(t.TaintedGroups, "hoopa-route::"+name) {
			return t.CoreIdentity
		}
		return route.CoreIdentity{}
	}
	return g.runtime.Generation == after.runtime.Generation &&
		g.runtime.ActiveSnapshotID == after.runtime.ActiveSnapshotID &&
		g.runtime.ActiveProvenanceID == after.runtime.ActiveProvenanceID &&
		g.runtime.CoreHealth == after.runtime.CoreHealth &&
		reflect.DeepEqual(g.core, after.core) && g.invalidTaint == after.invalidTaint && taint(g.taint) == taint(after.taint)
}

func (a App) doctorGuardCheck(paths store.Paths, name, target string, before doctorGuard) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		after, err := a.doctorView(ctx, paths, name, target, nil)
		if err != nil {
			return false, err
		}
		return before.matches(after, name), nil
	}
}

func verifyListeners(ctx context.Context, bindings map[string]doctor.Binding) bool {
	for _, b := range bindings {
		if b.Resolved.Type == route.External {
			continue
		}
		m := b.Manifest
		addr, err := netip.ParseAddr(m.ListenHost)
		if err != nil {
			return false
		}
		if ok, err := platform.VerifyTCPListenerContext(ctx, b.Core, netip.AddrPortFrom(addr, m.ListenPort)); err != nil || !ok {
			return false
		}
	}
	return true
}

// A mixed generation cannot establish a route, membership, listener or exit.
// Unbound health observations remain independent in an overview.
func doctorDrift(r *doctor.Report, offline bool) {
	if len(r.Routes) == 0 {
		r.Advisories = append(r.Advisories, "publication_changed")
	}
	if r.Scope == "route" {
		r.Subscriptions = nil
	}
	for i := range r.Routes {
		row := &r.Routes[i]
		row.Snapshot, row.Port, row.Readiness = nil, nil, nil
		row.NodeAvailability = doctor.NodeSignal{Status: "unknown"}
		row.Availability = doctor.Result("unknown", "publication_changed", "Retry after publication settles.")
		row.Ingress = doctor.Result("skipped", "publication_changed", "")
		if offline {
			row.Ingress = doctor.Result("skipped", "offline", "")
		}
	}
}
