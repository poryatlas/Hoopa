// Package readiness projects the compiled graph onto local observations. It
// never probes a destination or changes which candidate the core selects.
package readiness

import (
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

type Evidence struct {
	Source    string // live, planned, offline, stale
	Pair      string // present, missing, unknown
	Provider  string
	Active    bool
	Listeners map[string]bool
	Selected  map[string]string // resolved leaf by group name
}

func Unknown(reason string) store.RouteReadiness {
	return store.RouteReadiness{State: "unknown", Reason: reason, Listener: "unknown", Dependency: "unknown", Authentication: "unknown", Outbound: "unknown"}
}

// Inspect only the compiled sub-rules. Desired pools may already differ from
// those published, and a portless pool alone never creates a route.
func Evaluate(bundle store.SnapshotBundle, e Evidence) map[string]store.RouteReadiness {
	m := bundle.Manifest
	var policy struct {
		Rules map[string][]string `yaml:"sub-rules"`
	}
	needsRules := false
	for _, r := range m.Routes {
		needsRules = needsRules || r.SubruleName != ""
	}
	if needsRules {
		if err := yaml.Unmarshal(bundle.YAML, &policy); err != nil {
			policy.Rules = nil
		}
	}
	kinds := map[string]string{}
	for _, ts := range m.TailscaleOutbounds {
		kinds[ts.ProxyName] = ts.Kind
	}
	pools := map[string]store.SnapshotPool{}
	for _, p := range m.Pools {
		pools[p.GroupName] = p
	}
	out := make(map[string]store.RouteReadiness, len(m.Routes))
	for _, r := range m.Routes {
		groups := map[string][]string{}
		// Custom mode omits RuleMode but still dispatches via sub-rules.
		if r.SubruleName != "" || r.Type == "rule-routed" {
			for _, rule := range policy.Rules[r.SubruleName] {
				rule = strings.TrimSuffix(rule, ",no-resolve")
				target := rule[strings.LastIndexByte(rule, ',')+1:]
				if p, ok := pools[target]; ok && !p.EmptyRejected && !p.BreakerTripped {
					groups[target] = p.Candidates
				}
				if target == r.GroupName && target != "" {
					groups[target] = r.Candidates
				}
			}
		} else if r.GroupName != "" {
			groups[r.GroupName] = r.Candidates
		}
		out[r.Name] = evaluateRoute(r, groups, kinds, e)
	}
	return out
}

func evaluateRoute(r store.SnapshotRoute, groups map[string][]string, kinds map[string]string, e Evidence) store.RouteReadiness {
	if e.Source != "live" && e.Source != "planned" {
		if e.Source == "offline" {
			return Unknown("offline")
		}
		return Unknown("stale")
	}
	v := Unknown("no_proxy_target")
	v.Dependency, v.Authentication = "not_required", "not_required"
	leaves := map[string]bool{}
	usesPair, native, selectionUnknown, selectedBlocked := false, false, false, false
	for group, nodes := range groups {
		leaf := e.Selected[group]
		found := false
		for _, name := range nodes {
			ok := true
			switch kinds[name] {
			case "":
			case "userspace-socks5":
				usesPair = true
				ok = e.Source == "live" && e.Active && e.Provider == "running" && e.Pair == "present"
			default:
				native = true
				ok = false // No independent login proof for a native core proxy.
			}
			leaves[name] = ok
			if leaf == name {
				found = true
				selectedBlocked = selectedBlocked || !ok
			}
		}
		selectionUnknown = selectionUnknown || !found
	}
	v.Candidates = len(leaves)
	for _, eligible := range leaves {
		if eligible {
			v.Eligible++
		}
	}
	if native {
		v.Authentication = "unknown"
	}
	if usesPair {
		v.Dependency, v.Authentication = e.Pair, "unknown"
		if e.Source == "live" {
			switch e.Provider {
			case "running":
				v.Authentication = "authenticated"
			case "needs_login":
				v.Authentication = "needs_login"
			}
		}
	}
	switch e.Source {
	case "planned":
		v.Listener, v.Reason = "planned", "not_published"
	case "live":
		v.Listener = "unverified"
		if e.Listeners[r.Name] {
			v.Listener = "verified"
		}
	}
	switch {
	case r.BreakerTripped:
		v.State, v.Reason, v.Outbound = "blocked", "breaker_tripped", "inactive"
	case r.EmptyRejected:
		v.State, v.Reason, v.Outbound = "blocked", "empty_rejected", "inactive"
	case e.Source == "live" && v.Listener != "verified":
		v.State, v.Reason = "blocked", "listener_unverified"
	case len(leaves) == 0:
		if e.Source == "live" {
			v.Reason = "no_proxy_target"
		}
	case usesPair && v.Eligible == 0 && !native && e.Pair == "missing":
		v.State, v.Reason, v.Outbound = "blocked", "tailscale_binary_missing", "inactive"
	case e.Source == "planned":
		if usesPair && e.Pair == "missing" {
			v.Reason = "partial_dependencies"
		}
	case v.Eligible == 0 && native:
		v.Reason = "native_auth_unknown"
	case v.Eligible == 0 && usesPair:
		v.State, v.Reason, v.Outbound = "blocked", "outbound_inactive", "inactive"
		if v.Authentication == "needs_login" {
			v.Reason = "needs_login"
		}
		if e.Pair == "unknown" || e.Provider == "unavailable" || e.Provider == "" {
			v.State, v.Reason, v.Outbound = "unknown", "provider_unverified", "unknown"
		}
	case selectedBlocked:
		v.State, v.Reason, v.Outbound = "partial", "selected_member_unverified", "inactive"
	case selectionUnknown:
		v.Reason = "selection_unverified"
	case v.Eligible < v.Candidates:
		v.State, v.Reason, v.Outbound = "partial", "some_members_unverified", "locally_ready"
	default:
		v.State, v.Reason, v.Outbound = "ready", "local_prerequisites", "locally_ready"
	}
	return v
}
