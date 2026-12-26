package doctor

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// Inventory holds private execution evidence separately from printable rows.
// A binding exists only for a route that passed eligibility.
type Inventory struct {
	Rows          []RouteReport
	Bindings      map[string]Binding
	Registrations map[string]string
}
type Binding struct {
	Resolved       route.ResolvedRoute
	Core           platform.ProcessIdentity
	Manifest       store.SnapshotRoute
	localOutbounds map[string]store.SnapshotTailscaleOutbound
}

// Collect runs under the caller's shared configuration lock. It performs no
// network I/O. CheckIngress must run only after releasing the lock.
func Collect(ctx context.Context, cfg store.Config, routes []route.Route, resolver route.Resolver, config, state, cache *store.Root, runtime store.RuntimeState, name string, now time.Time) (Inventory, error) {
	inv := Inventory{Bindings: map[string]Binding{}, Registrations: map[string]string{}}
	declarations := make(map[string]route.Route, len(routes))
	for _, d := range routes {
		if _, dup := declarations[d.Name]; dup || store.ValidateRouteName(d.Name) != nil {
			return Inventory{}, store.ErrValidation
		}
		declarations[d.Name] = d
	}
	names := []string{name}
	if name == "" {
		for n := range runtime.Routes {
			if _, ok := declarations[n]; !ok {
				declarations[n] = route.Route{}
			}
		}
		names = slices.Sorted(maps.Keys(declarations))
	}
	var manifest store.RuntimeSnapshot
	var published map[string]store.SnapshotRoute
	var localOutbounds map[string]store.SnapshotTailscaleOutbound
	var record *core.CoreRuntimeState
	needsSnapshot := slices.ContainsFunc(names, func(n string) bool {
		a, active := runtime.Routes[n]
		d := declarations[n]
		return active && (d.Name == "" || string(d.Type) == a.Type)
	})
	if needsSnapshot && state != nil && runtime.ActiveSnapshotID != "" {
		if err := ctx.Err(); err != nil {
			return Inventory{}, err
		}
		bundle, err := store.ReadSnapshot(state, runtime.ActiveSnapshotID)
		if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
			return Inventory{}, err
		}
		if err == nil {
			manifest = bundle.Manifest
			localOutbounds = publishedTailscaleOutbounds(manifest)
			published = map[string]store.SnapshotRoute{}
			for _, m := range bundle.Manifest.Routes {
				if _, dup := published[m.Name]; dup {
					published = nil
					break
				}
				published[m.Name] = m
			}
			record, err = core.ReadRuntime(state)
			if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
				return Inventory{}, err
			}
		}
	}
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return Inventory{}, err
		}
		d := declarations[n]
		a, active := runtime.Routes[n]
		kind := string(d.Type)
		if d.Name == "" {
			kind = a.Type
		}
		r := NewRoute(n, kind)
		r.typeConflict = active && kind != a.Type
		m, verified := published[n]
		verified = verified && active && kind == a.Type && m.Type == a.Type && m.ListenHost == a.ListenHost && m.ListenPort == a.ListenPort && m.ProxyURL == a.ProxyURL && slices.Equal(m.NoProxy, a.NoProxy)
		if verified {
			r.Port = Ptr(m.ListenPort)
			r.Snapshot = &Snapshot{ID: runtime.ActiveSnapshotID, Generation: runtime.Generation, VerifiedAt: runtime.VerifiedAt, Membership: Result("unknown", "missing_provenance", "Review the active publication."), Subscriptions: []Subscription{}}
		}
		resolved, err := resolver.Resolve(d, cfg)
		switch {
		case d.Name == "" && active:
			r.Availability = unavailable("undeclared")
		case d.Name == "":
			r.Availability = unavailable("route_not_found")
		case err != nil:
			r.Availability = unavailable(resolutionReason(err))
		case d.Type == route.External && active:
			r.Availability = unavailable("route_type_conflict")
		case resolved.ValidateEnvironment() != nil:
			r.Availability = Result("fail", "invalid_environment", "Remove NUL bytes from the effective no_proxy list.")
		case d.Type == route.External:
			endpoint, _ := url.Parse(resolved.ProxyURL) // validated by Resolve
			port, _ := strconv.ParseUint(endpoint.Port(), 10, 16)
			r.Port = Ptr(uint16(port))
			r.Availability = Result("pass", "declared", "")
			inv.Bindings[n] = Binding{Resolved: resolved}
		case !verified || resolved.ProxyURL != m.ProxyURL || !slices.Equal(resolved.NoProxyList, m.NoProxy):
			r.Availability = unavailable("snapshot_corrupt")
		case m.EmptyRejected:
			r.Availability = unavailable("empty_rejected")
		case runtime.CoreHealth == "stopped":
			r.Availability = unavailable("core_stopped")
		case record == nil:
			r.Availability = unavailable("identity_unverified")
		default:
			r.Availability = Result("pass", "available", "")
			inv.Bindings[n] = Binding{Resolved: resolved, Core: record.ProcessIdentity, Manifest: m, localOutbounds: localOutbounds}
		}
		inv.Rows = append(inv.Rows, r)
	}
	if published != nil {
		publishedNodes := make(map[string][]string)
		if err := inv.projectPublication(ctx, manifest, runtime.ActiveProvenanceID, config, state, cache, now, publishedNodes, localOutbounds); err != nil {
			return Inventory{}, err
		}
		var desiredOutbounds map[string]store.DeclaredTailscaleOutbound
		if slices.ContainsFunc(inv.Rows, func(row RouteReport) bool {
			return row.Snapshot != nil && len(declarations[row.Name].Tailscale) > 0
		}) {
			if tsCfg, _, err := store.LoadTailscaleConfig(config); err == nil {
				desiredOutbounds = tsCfg.DeclaredOutbounds()
			}
		}
		changedOutbounds := make(map[string]bool)
		if desiredOutbounds != nil {
			for name, active := range localOutbounds {
				changedOutbounds[name] = pendingOutboundDefinition(active, desiredOutbounds[active.Name])
			}
		}
		for i := range inv.Rows {
			if err := ctx.Err(); err != nil {
				return Inventory{}, err
			}
			row := &inv.Rows[i]
			d := declarations[row.Name]
			if row.Snapshot == nil || d.Name == "" {
				continue
			}
			active := published[row.Name]
			if pendingBinding(cfg, d, active, row.Snapshot, publishedNodes, localOutbounds, desiredOutbounds) ||
				slices.ContainsFunc(active.Candidates, func(node string) bool { return changedOutbounds[node] }) {
				hint := "The route has unapplied changes. Review the declaration before running hoopa apply."
				if prior := row.Availability.Hint; prior != nil {
					hint = *prior + " " + hint
				}
				row.Availability.Hint = &hint
			}
		}
	}
	return inv, ctx.Err()
}

func pendingBinding(cfg store.Config, desired route.Route, active store.SnapshotRoute, snapshot *Snapshot, publishedNodes map[string][]string, localOutbounds map[string]store.SnapshotTailscaleOutbound, desiredOutbounds map[string]store.DeclaredTailscaleOutbound) bool {
	host, _ := store.ParseLoopbackAddr(desired.EffectiveListenHost(cfg))
	bound, _ := store.ParseLoopbackAddr(active.ListenHost)
	if host != bound || desired.ListenPort != active.ListenPort || desired.EffectiveEmptyPolicy() != active.EmptyPolicy ||
		!slices.Equal(route.MergeNoProxy(cfg.Env.DefaultNoProxy, desired.NoProxy), active.NoProxy) {
		return true
	}
	// Without reliable source lists we can still prove that an active
	// candidate was excluded or explicitly reordered, but not a widening.
	complete := snapshot.Membership.Status == "pass"
	for _, member := range snapshot.Subscriptions {
		if !slices.Contains(desired.Subscriptions, member.Name) {
			return true
		}
		if _, ok := publishedNodes[member.Name]; !ok {
			complete = false
		}
	}
	for _, node := range active.Candidates {
		if outbound, local := localOutbounds[node]; local && !slices.Contains(desired.Tailscale, outbound.Name) {
			return true
		}
	}
	available := active.Candidates
	if complete {
		available = nil
		for _, name := range desired.Subscriptions {
			available = append(available, publishedNodes[name]...)
		}
	} else {
		// Even without provenance, a validated namespace excluded by the
		// declaration cannot be emitted by the compiler. This proves only
		// a difference, never membership, registration or freshness.
		for _, node := range active.Candidates {
			name, _, _ := strings.Cut(node, "::")
			if route.ValidateNamespacedNode(node) == nil && !slices.Contains(desired.Subscriptions, name) {
				return true
			}
		}
		if len(desired.Tailscale) > 0 {
			available = slices.Clone(available)
		}
	}
	for _, alias := range desired.Tailscale {
		name := "hoopa-ts-" + alias
		if outbound, ok := desiredOutbounds[alias]; ok {
			name = outbound.ProxyName
		} else if _, published := localOutbounds[name]; desiredOutbounds != nil || !published {
			continue
		}
		if !slices.Contains(available, name) {
			available = append(available, name)
		}
	}
	return !slices.Equal(desired.FilterCandidates(available), active.Candidates)
}

func unavailable(reason string) Check {
	return Result("fail", reason, "Check route declarations and hoopa status.")
}

// Runtime reasons can originate from disk. Never forward free-form text.
func resolutionReason(err error) string {
	var unavailable *route.UnavailableError
	if errors.As(err, &unavailable) {
		switch unavailable.Reason {
		case "apply_in_progress", "selector_write_unconfirmed", "unpublished", "route_type_conflict",
			"invalid_published_endpoint", "core_stopped", "listener_missing", "snapshot_corrupt", "empty_rejected",
			"isolation_unverified", "unverified_tx_port_conflict", "rollback_failed_isolated",
			"selection_replay_failed", "controller_unresponsive", "unavailable":
			return unavailable.Reason
		}
	}
	return "identity_unverified"
}

// CheckIngress only dials literal loopback listeners. The resolver's URL
// remains private, and the TCP connection is closed without writing any data.
func (inv Inventory) CheckIngress(ctx context.Context, offline bool) {
	inv.checkIngress(ctx, offline, (&net.Dialer{}).DialContext)
}

type ingressDial func(context.Context, string, string) (net.Conn, error)

func (inv Inventory) checkIngress(ctx context.Context, offline bool, dial ingressDial) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i := range inv.Rows {
		r := &inv.Rows[i]
		switch {
		case offline:
			r.Ingress = Result("skipped", "offline", "")
			continue
		case r.Availability.Status == "fail":
			r.Ingress = Result("skipped", "route_unavailable", "")
			continue
		case r.Availability.Status != "pass":
			r.Ingress = Result("skipped", "preflight_inconclusive", "")
			continue
		}
		endpoint, err := url.Parse(inv.Bindings[r.Name].Resolved.ProxyURL)
		if err != nil || endpoint.Host == "" {
			r.Ingress = Result("unknown", "connect_error", "Check the proxy endpoint.")
			continue
		}
		addr, err := netip.ParseAddr(endpoint.Hostname())
		if err != nil || !addr.IsLoopback() || addr.Zone() != "" {
			r.Ingress = Result("skipped", "remote_not_requested", "")
			continue
		}
		r.Ingress = Result("unknown", "timeout", "Retry with a longer timeout.")
		if ctx.Err() != nil {
			continue
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				if ctx.Err() != nil {
					return
				}
				attempt, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
				defer cancel()
				conn, err := dial(attempt, "tcp", endpoint.Host)
				var ne net.Error
				switch {
				case err == nil:
					conn.Close()
					r.Ingress = Result("pass", "reachable", "")
				case attempt.Err() != nil || errors.As(err, &ne) && ne.Timeout(): // retain timeout
				case errors.Is(err, syscall.ECONNREFUSED):
					r.Ingress = Result("fail", "connection_refused", "Check the proxy listener.")
				default:
					r.Ingress = Result("unknown", "connect_error", "Check the proxy endpoint.")
				}
			}()
		case <-ctx.Done():
		}
	}
	wg.Wait()
}
