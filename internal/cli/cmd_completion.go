package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

const completionUsage = "hoopa completion <bash|zsh|fish>"

// Pass words through stdin so they never become options to the helper or
// appear in a second process's argv. No shell evaluates candidate text.
var completionScripts = map[string]string{
	"bash": `_hoopa_complete() {
    local item
    COMPREPLY=()
    while IFS= read -r item; do
        COMPREPLY+=("$item")
    done < <(builtin printf '%s\0' "${COMP_WORDS[@]:0:COMP_CWORD+1}" | @HOOPA@ completion --stdin 2>/dev/null)
}
complete -F _hoopa_complete hoopa hoopa-env
`,
	"zsh": `_hoopa_complete() {
    emulate -L zsh
    local -a replies
    replies=("${(@f)$(builtin printf '%s\0' "${(@)words[1,CURRENT]}" | @HOOPA@ completion --stdin 2>/dev/null)}")
    [[ -n $replies[1] ]] && compadd -- "${replies[@]}"
}
compdef _hoopa_complete hoopa hoopa-env
`,
	"fish": `function __hoopa_complete
    set -l current (commandline -ct)
    builtin printf '%s\0' (commandline -opc) "$current" | @HOOPA@ completion --stdin 2>/dev/null
end
complete -c hoopa -f -a '(__hoopa_complete)'
complete -c hoopa-env -f -a '(__hoopa_complete)'
`,
}

func completionCommand(inv Invocation, args []string) error {
	if len(args) != 1 {
		return commandUsage("a shell is required", completionUsage)
	}
	if args[0] == "--stdin" && !inv.JSON && inv.Stdin != nil {
		const limit = 64 << 10
		raw, err := io.ReadAll(io.LimitReader(inv.Stdin, limit+1))
		if err != nil || len(raw) > limit || len(raw) == 0 || raw[len(raw)-1] != 0 {
			return nil
		}
		words := strings.Split(string(raw[:len(raw)-1]), "\x00")
		for _, match := range completionMatches(inv.Paths, words) {
			if _, err := fmt.Fprintln(inv.Stdout, match); err != nil {
				return err
			}
		}
		return nil
	}
	script, ok := completionScripts[args[0]]
	if !ok {
		return commandUsage("unsupported shell", completionUsage)
	}
	pinned, err := pinnedInvocation(inv.Paths)
	if err != nil {
		return err
	}
	return writeEnvText(inv, "script", strings.ReplaceAll(script, "@HOOPA@", pinned.ShellCommand(args[0])))
}

var completionVerbs = map[string]string{
	"completion":            "bash zsh fish",
	"config":                "init show set",
	"deps":                  "check list install update use rollback prune",
	"telemetry":             "check backup restore",
	"rollback":              "list diff previous",
	"route":                 "add update remove list show default",
	"route default":         "set clear show",
	"pool":                  "add update remove list show",
	"sub":                   "add list show update validate remove",
	"tailscale":             "show mode coexistence userspace outbound login logout status logs",
	"tailscale mode":        "set",
	"tailscale mode set":    "disabled host userspace",
	"tailscale coexistence": "set",
	"tailscale userspace":   "set",
	"tailscale outbound":    "add update remove list show",
	"gate":                  "open list status audit reap extend close login logout logs",
	"policy":                "whitelist blacklist reject rule ruleset gfwlist override test",
	"policy whitelist":      "add remove list",
	"policy blacklist":      "add remove list",
	"policy reject":         "add remove list",
	"policy rule":           "add remove move list",
	"policy ruleset":        "add update remove list show refresh",
	"policy gfwlist":        "enable disable status update refresh",
	"policy override":       "show validate set clear",
	"env":                   "init resolve show on switch off status",
	"env init":              "bash zsh fish pwsh",
	"daemon":                "run status stop",
	"service":               "render install enable disable start stop restart status uninstall",
	"service render":        "systemd",
	"conns":                 "list close close-all",
	"core":                  "start stop restart status logs geodata",
	"core geodata":          "check download refresh",
	"usage":                 "summary by-route by-pool by-sub by-process by-domain by-node",
	"quota":                 "list show",
	"health":                "status check",
	"events":                "list show",
	"notify":                "channels test replay",
	"breaker":               "list reset",
}

func completionMatches(paths store.Paths, words []string) []string {
	if len(words) < 2 {
		return nil
	}
	current := words[len(words)-1]
	args := words[1 : len(words)-1]
	if slices.Contains(args, "--") {
		return nil // Never complete a child command.
	}
	// Bash splits '=' at a word break, including in --home=dir.
	args = slices.DeleteFunc(args, func(s string) bool { return s == "=" })
	flags, args, err := parseGlobals(args)
	if err != nil {
		return nil
	}
	if flags.home != "" {
		paths, err = store.ResolvePaths(flags.home)
		if err != nil {
			return nil
		}
	}
	if filepath.Base(words[0]) == "hoopa-env" {
		if len(args) == 0 {
			return matchingWords([]string{"on", "switch", "off", "status"}, current)
		}
		args = append([]string{"env"}, args...)
	}
	if len(args) > 0 && args[0] == "help" {
		args = args[1:]
	}
	prefix := ""
	if flag, value, ok := strings.Cut(current, "="); ok && strings.HasPrefix(flag, "--") {
		switch flag {
		case "--target", "--sub", "--route", "--pool", "--rule-source", "--tier", "--default-target":
			args = append(args, flag)
			current, prefix = value, flag+"="
		default:
			return nil
		}
	}
	matches := matchingWords(completionCandidates(paths, args, prefix == "" && strings.HasPrefix(current, "-")), current)
	for i := range matches {
		matches[i] = prefix + matches[i]
	}
	return matches
}

func matchingWords(candidates []string, current string) []string {
	matches := slices.DeleteFunc(candidates, func(s string) bool { return !strings.HasPrefix(s, current) })
	slices.Sort(matches)
	return slices.Compact(matches)
}

func completionCandidates(paths store.Paths, args []string, wantFlags bool) []string {
	if wantFlags {
		return completionFlags(args)
	}
	if len(args) == 0 {
		return builtinCommands()
	}
	command := strings.Join(args, " ")
	switch command {
	case "deps install", "deps use", "deps update", "deps rollback", "deps prune":
		return []string{"mihomo", "tailscale"}
	case "pick", "nodes", "best", "select", "delay":
		return completionNames(paths, "group")
	case "run", "route update", "route show", "route remove", "route default set", "env resolve", "env show", "env on", "env switch":
		return completionNames(paths, "route")
	case "pool show", "pool update", "pool remove":
		return completionNames(paths, "pool")
	case "sub show", "sub remove", "sub update", "sub validate", "quota show":
		return completionNames(paths, "sub")
	}
	switch args[len(args)-1] {
	case "--route":
		return completionNames(paths, "route")
	case "--pool":
		return completionNames(paths, "pool")
	case "--sub", "--rule-source", "--tier":
		return completionNames(paths, "sub")
	case "--default-target":
		return append([]string{"DIRECT", "REJECT", "PROXY"}, completionNames(paths, "pool")...)
	case "--target":
		switch args[0] {
		case "run", "doctor", "env":
			names := append([]string{"generic", "node"}, completionNames(paths, "profile")...)
			if args[0] == "env" && args[1] == "show" && !slices.Contains(args, "--launch") {
				names = append(names, "bash", "zsh", "fish", "pwsh", "docker", "dotenv", "ide", "exec")
			}
			return names
		case "policy":
			return append([]string{"DIRECT", "REJECT", "PROXY"}, completionNames(paths, "pool")...)
		}
	}
	return strings.Fields(completionVerbs[command])
}

// Keep flags aligned with the CLI's built-in help. Route and pool edits
// summarize their longer flag sets as [flags] in the synopsis.
var completionFlagPattern = regexp.MustCompile(`--[a-z][a-z-]*`)

func completionFlags(args []string) []string {
	flags := []string{"--home", "--json", "--help", "--version"}
	flags = append(flags, completionFlagPattern.FindAllString(helpSynopsis(args)+commandDetails(args), -1)...)
	if len(args) >= 2 && (args[0] == "route" || args[0] == "pool") && (args[1] == "add" || args[1] == "update") {
		flags = append(flags, "--sub", "--tailscale", "--strategy", "--include", "--exclude", "--node", "--desc", "--empty-policy")
		if args[0] == "route" {
			flags = append(flags, "--type", "--port", "--url", "--bind", "--no-proxy", "--rule-mode", "--rule-source", "--tier", "--default-target")
		} else {
			flags = append(flags, "--pool")
		}
	}
	return flags
}

// Use the journal-aware, read-only view with a short flock deadline. Invalid
// inputs suppress dynamic suggestions. Never print diagnostics, load the
// subscription cache, follow source paths, resolve routes, or contact a daemon.
func completionNames(paths store.Paths, kind string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	lock, err := paths.LockConfigReadOnly(ctx)
	if err != nil {
		return nil
	}
	defer lock.Close()
	var names []string
	switch kind {
	case "route", "group":
		file, err := route.LoadRoutes(lock)
		if err == nil {
			for _, r := range file.Routes {
				if r.Validate() == nil {
					names = append(names, r.Name)
				}
			}
		}
		if kind == "route" {
			break
		}
		fallthrough
	case "pool":
		file, err := route.LoadPools(lock)
		if err == nil {
			for _, p := range file.Pools {
				if p.Validate() == nil {
					names = append(names, p.Name)
				}
			}
		}
	case "profile":
		cfg, err := lock.LoadConfig()
		if err == nil {
			for name := range cfg.Env.Profiles {
				names = append(names, name)
			}
		}
	case "sub":
		files, err := lock.Root().ReadDirNames("subscriptions")
		if err == nil {
			for _, file := range files {
				name, ok := strings.CutSuffix(file, ".yaml")
				if ok && sub.ValidateName(name) == nil {
					if _, err := sub.LoadSource(lock.Root(), name); err == nil {
						names = append(names, name)
					}
				}
			}
		}
	}
	return slices.DeleteFunc(names, func(name string) bool { return store.CredentialBearing(name) })
}
