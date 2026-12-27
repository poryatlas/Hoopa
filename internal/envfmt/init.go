package envfmt

import (
	_ "embed"
	"strings"
)

// Invocation pins the binary and, in redirected mode, Hoopa's home.
type Invocation struct {
	Executable string
	Home       string
}

func (inv Invocation) homeArgs() []string {
	if inv.Home == "" {
		return nil
	}
	return []string{"--home", inv.Home}
}

// ShellCommand quotes the pinned executable and optional home for a supported shell.
func (inv Invocation) ShellCommand(shell string) string {
	command := shellQuote(shell, inv.Executable)
	if inv.Home != "" {
		command += " --home " + shellQuote(shell, inv.Home)
	}
	return command
}

func shellQuote(shell, value string) string {
	switch shell {
	case "fish":
		value = strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(value)
	case "pwsh":
		value = strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛").Replace(value)
	default:
		value = strings.ReplaceAll(value, "'", "'\\''")
	}
	return "'" + value + "'"
}

func SetupCommand(shell string, inv Invocation) string {
	command := inv.ShellCommand(shell) + " env init " + shell
	switch shell {
	case "fish":
		return command + " | source"
	case "pwsh":
		return "Invoke-Expression ((& " + command + ") -join [Environment]::NewLine)"
	default:
		return "eval \"$(" + command + ")\""
	}
}

//go:embed init_sh.sh
var shInit string

//go:embed init_fish.fish
var fishInit string

//go:embed init_pwsh.ps1
var pwshInit string

func Init(shell string, inv Invocation) (string, bool) {
	var script string
	names := strings.Join(proxyVariables[:], " ")
	replacements := []string{"@HOOPA@", inv.ShellCommand(shell), "@HOME@", shellQuote(shell, inv.Home)}
	switch shell {
	case "bash":
		script = shInit
		replacements = append(replacements,
			"@SETUP@", "",
			"@LOCAL_OPTIONS@", "local -; set +a",
			"@OWNER@", "$BASHPID",
			"@DECLARE_BASELINE@", "declare -gA",
			"@PRESENT@", "${!__hoopa_name+x}",
			"@VALUE@", "${!__hoopa_name}",
			"@UNEXPORT@", "export -n",
			"@DECLARE@", "declare -p",
			"@CHECK_CALLER@", bashCaller,
			"@SHADOWED@", bashShadowed,
		)
	case "zsh":
		script = shInit
		replacements = append(replacements,
			"@SETUP@", "zmodload -F zsh/system p:sysparams 2>/dev/null || true\n",
			"@LOCAL_OPTIONS@", "setopt localoptions noallexport",
			"@OWNER@", "${sysparams[pid]:-$$}:${ZSH_SUBSHELL:-0}",
			"@DECLARE_BASELINE@", "typeset -gA",
			"@PRESENT@", "${(P)__hoopa_name+x}",
			"@VALUE@", "${(P)__hoopa_name}",
			"@UNEXPORT@", "typeset -g +x",
			"@DECLARE@", "typeset -p",
			"@CHECK_CALLER@", zshCaller,
			"@SHADOWED@", `[[ ${(tP)__hoopa_name-} == *-local* ]]`,
		)
	case "fish":
		script = fishInit
	case "pwsh":
		script = pwshInit
		var quoted []string
		for _, name := range proxyVariables {
			quoted = append(quoted, shellQuote(shell, name))
		}
		names = strings.Join(quoted, ", ")
	default:
		return "", false
	}
	return strings.NewReplacer(append(replacements, "@PROXY_VARS@", names)...).Replace(script), true
}

const bashCaller = `if [[ ${FUNCNAME[1]-} == hoopa ]]; then __hoopa_caller=2; fi
            while [[ ${FUNCNAME[__hoopa_caller]-} == source ]]; do
                __hoopa_caller=$((__hoopa_caller + 1))
            done
            if [[ -n ${FUNCNAME[__hoopa_caller]-} ]] &&
               { [[ ${FUNCNAME[__hoopa_caller]} != main || ${BASH_SOURCE[__hoopa_caller]-} != "$0" ]] ||
                 (( __hoopa_caller + 1 < ${#FUNCNAME[@]} )); }; then
                __hoopa_nested=1
            fi`

const zshCaller = `if [[ ${funcstack[2]-} == hoopa ]]; then __hoopa_caller=3; else __hoopa_caller=2; fi
            while [[ ${funcsourcetrace[__hoopa_caller]-} == *:0 ]]; do
                __hoopa_caller=$((__hoopa_caller + 1))
            done
            if [[ -n ${funcstack[__hoopa_caller]-} ]]; then __hoopa_nested=1; fi`

const bashShadowed = `! (
                    __hoopa_probe=__hoopa_scope_probe__
                    [[ ${!__hoopa_name-} != "$__hoopa_probe" ]] || __hoopa_probe+=_
                    declare -g "$__hoopa_name=$__hoopa_probe" 2>/dev/null &&
                        [[ ${!__hoopa_name-} == "$__hoopa_probe" ]]
                )`
