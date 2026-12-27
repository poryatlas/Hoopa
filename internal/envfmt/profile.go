package envfmt

import (
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// ResidentReuseAdvisory is advice only. It does not assert that a session was reused.
const ResidentReuseAdvisory = "A resident service may reuse its previous proxy settings. Start a fresh session and use hoopa doctor --self-check with a trusted adapter."

type Profile struct {
	Name            string
	Extends         string
	ResidentWarning bool
	ExtraEnv        map[string]string
}

func BuiltinProfile(name string) (Profile, bool) {
	switch name {
	case "generic":
		return Profile{Name: "generic", Extends: "generic"}, true
	case "node":
		return Profile{Name: "node", Extends: "node"}, true
	default:
		return Profile{}, false
	}
}

func IsStaticOnlyTarget(target string) bool {
	switch target {
	case "bash", "zsh", "fish", "pwsh", "docker", "dotenv", "ide", "exec":
		return true
	default:
		return false
	}
}

func ResolveProfile(name string, custom map[string]store.EnvProfile) (Profile, bool) {
	if p, ok := BuiltinProfile(name); ok {
		return p, true
	}
	if def, ok := custom[name]; ok {
		base := def.Extends
		if base == "" {
			base = "generic"
		}
		extra := make(map[string]string, len(def.ExtraEnv))
		for k, v := range def.ExtraEnv {
			extra[k] = v
		}
		return Profile{
			Name:            name,
			Extends:         base,
			ResidentWarning: def.ResidentWarning,
			ExtraEnv:        extra,
		}, true
	}
	return Profile{}, false
}

// ReuseAdvisory is advice only. It does not assert that a session was reused.
func ReuseAdvisory(profile Profile) string {
	if !profile.ResidentWarning {
		return ""
	}
	return ResidentReuseAdvisory
}

var proxyVariables = [...]string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "no_proxy",
}

type assignment struct{ name, value string }

func profileAssignments(resolved route.ResolvedRoute, profile Profile) []assignment {
	assignments := make([]assignment, 0, len(proxyVariables)+4+len(profile.ExtraEnv))
	for _, name := range proxyVariables {
		value := resolved.ProxyURL
		if name == "NO_PROXY" || name == "no_proxy" {
			value = resolved.NoProxy
		}
		assignments = append(assignments, assignment{name, value})
	}
	if profile.Extends == "node" {
		assignments = append(assignments,
			assignment{"NODE_USE_ENV_PROXY", "1"},
			assignment{"GLOBAL_AGENT_HTTP_PROXY", resolved.ProxyURL},
			assignment{"GLOBAL_AGENT_HTTPS_PROXY", resolved.ProxyURL},
			assignment{"GLOBAL_AGENT_NO_PROXY", resolved.NoProxy})
	}
	if len(profile.ExtraEnv) > 0 {
		keys := make([]string, 0, len(profile.ExtraEnv))
		for k := range profile.ExtraEnv {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		replacer := strings.NewReplacer(
			"{{proxy_url}}", resolved.ProxyURL,
			"{{no_proxy}}", resolved.NoProxy,
			"{{route}}", resolved.Route,
		)
		for _, k := range keys {
			assignments = append(assignments, assignment{k, replacer.Replace(profile.ExtraEnv[k])})
		}
	}
	return assignments
}

// ProfileEnvironment replaces every occurrence of a profile-owned variable.
// Preserve the order and values of all unrelated entries, including duplicates.
func ProfileEnvironment(parent []string, resolved route.ResolvedRoute, profile Profile) []string {
	items := append(profileAssignments(resolved, profile), assignment{"HOOPA_ROUTE", resolved.Route})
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
	return ProfileEnvironment(parent, resolved, Profile{Name: "generic", Extends: "generic"})
}

// SessionSafe excludes shell control variables and our own bookkeeping. The
// normal profile validation also applies. Run and show do not modify a shell.
func (p Profile) SessionSafe() bool {
	for key := range p.ExtraEnv {
		name := strings.ToUpper(key)
		for _, prefix := range []string{"__HOOPA_", "BASH", "ZSH", "FISH_", "LD_", "LC_"} {
			if strings.HasPrefix(name, prefix) {
				return false
			}
		}
		switch name {
		case "_", "ENV", "IFS", "CDPATH", "FPATH", "PATH", "HOME", "PWD", "OLDPWD",
			"SHELL", "SHELLOPTS", "GLOBIGNORE", "PROMPT_COMMAND", "PROMPT", "RPROMPT",
			"PS0", "PS1", "PS2", "PS3", "PS4", "RPS1", "RPS2", "PSMODULEPATH",
			"PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT2", "SPROMPT", "NULLCMD", "READNULLCMD",
			"STATUS_GENERATION", "CMD_DURATION", "HOSTNAME", "UMASK", "TERM", "TERMINFO",
			"RANDOM", "SECONDS", "LINENO", "OPTIND", "LANG", "LANGUAGE", "SHLVL",
			"ARGV", "STATUS", "PIPESTATUS", "VERSION", "HISTORY", "HISTFILE", "HISTCONTROL",
			"ZDOTDIR", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME", "XDG_STATE_HOME":
			return false
		}
	}
	return true
}
