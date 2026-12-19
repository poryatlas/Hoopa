package envfmt

import (
	"strings"

	"github.com/poryatlas/hoopa/internal/route"
)

func ValidProfile(target string) bool {
	switch target {
	case "generic", "cursor", "t3-acp", "pi", "codex", "claude":
		return true
	default:
		return false
	}
}

// ReuseAdvisory is advice only. It does not assert that a session was reused.
func ReuseAdvisory(target string) string {
	if target == "generic" || !ValidProfile(target) {
		return ""
	}
	return "A resident service may reuse its previous proxy settings. Start a fresh session and use hoopa doctor --self-check with a trusted adapter."
}

var proxyVariables = [...]string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "no_proxy",
}

type assignment struct{ name, value string }

func profileAssignments(resolved route.ResolvedRoute, target string) []assignment {
	assignments := make([]assignment, 0, len(proxyVariables)+5)
	for _, name := range proxyVariables {
		value := resolved.ProxyURL
		if name == "NO_PROXY" || name == "no_proxy" {
			value = resolved.NoProxy
		}
		assignments = append(assignments, assignment{name, value})
	}
	switch target {
	case "cursor":
		assignments = append(assignments,
			assignment{"NODE_USE_ENV_PROXY", "1"},
			assignment{"GLOBAL_AGENT_HTTP_PROXY", resolved.ProxyURL},
			assignment{"GLOBAL_AGENT_HTTPS_PROXY", resolved.ProxyURL},
			assignment{"GLOBAL_AGENT_NO_PROXY", resolved.NoProxy})
	case "pi":
		assignments = append(assignments, assignment{"PI_PROXY_CURSOR", resolved.ProxyURL})
	}
	return assignments
}

// ProfileEnvironment replaces every occurrence of a profile-owned variable.
// Preserve the order and values of all unrelated entries, including duplicates.
func ProfileEnvironment(parent []string, resolved route.ResolvedRoute, target string) []string {
	items := append(profileAssignments(resolved, target), assignment{"HOOPA_ROUTE", resolved.Route})
	owned := make(map[string]bool, len(items))
	for _, item := range items {
		owned[item.name] = true
	}
	child := make([]string, 0, len(parent)+len(items))
	for _, entry := range parent {
		name, _, _ := strings.Cut(entry, "=")
		if !owned[name] {
			child = append(child, entry)
		}
	}
	for _, item := range items {
		child = append(child, item.name+"="+item.value)
	}
	return child
}

func ChildEnvironment(parent []string, resolved route.ResolvedRoute) []string {
	return ProfileEnvironment(parent, resolved, "generic")
}
