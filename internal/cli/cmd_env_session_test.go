package cli

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const sessionLiteral = "test=雪 \"quoted\" '\\path' $(echo unexpected >&2) "

func sessionFixture(t *testing.T) *us3CLI {
	t.Helper()
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.addFixtureRoute(t)
	f.call(ExitOK, "route", "add", "b", "--type", "external", "--url", "http://127.0.0.1:28081")
	f.declareSubscriptions("fixture")
	f.call(ExitOK, "route", "add", "pinned", "--type", "pinned", "--port", "28082", "--sub", "fixture")
	lock, err := f.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	cfg := store.DefaultConfig()
	cfg.DefaultRoute = "a"
	cfg.Env.Profiles = map[string]store.EnvProfile{
		"custom": {Extends: "node", ExtraEnv: map[string]string{
			"APP_ROUTE": "{{route}}", "APP_LITERAL": sessionLiteral, "APP_PROXY": "{{proxy_url}}", "APP_BYPASS": "{{no_proxy}}",
		}},
		"extra": {ExtraEnv: map[string]string{
			"APP_EMPTY": "", "names": "new", "entry": "new", "result": "new", "key": "new",
		}},
		"unsafe":    {ExtraEnv: map[string]string{"PROMPT_COMMAND": "do-not-print"}},
		"collision": {ExtraEnv: map[string]string{"__hoopa_active": "do-not-print"}},
	}
	if err := store.WriteConfig(lock.Root(), cfg); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSessionResolve(t *testing.T) {
	f := sessionFixture(t)
	prefix := []string{"env", "resolve", "--json", "--session", "--"}
	for _, args := range [][]string{
		{"--target"}, {"--target="}, {"a", "--target", "bad"}, {"--target", "fish"},
		{"--target", "unsafe"}, {"--target", "collision"}, {"--home", "other"},
		{"--target", "node", "--target", "generic"}, {"a", "b"},
	} {
		out, stderr := f.call(ExitUsage, slices.Concat(prefix, args)...)
		if strings.Contains(out+stderr, "do-not-print") || strings.Contains(out+stderr, "APP_LITERAL") {
			t.Fatal("invalid profile request disclosed values")
		}
	}
	f.call(ExitRouteUnavailable, append(prefix, "pinned", "--target", "custom")...)
	wire, _ := f.call(ExitOK, "env", "resolve", "--json")
	if wire != us3Read(t, "../../testdata/fixtures/v1/golden/env-resolve.json") {
		t.Fatal("session data changed plain env resolve")
	}
	out, _ := f.call(ExitOK, append(prefix, "--target=custom")...)
	data := us3JSON[struct {
		route.ResolvedRoute
		Environment []string
	}](t, out)
	if !slices.Contains(data.Environment, "APP_LITERAL="+sessionLiteral) || !slices.Contains(data.Environment, "APP_BYPASS="+data.NoProxy) || !slices.Contains(data.Environment, "HOOPA_ROUTE=a") {
		t.Fatal("session variables did not round-trip")
	}
	config := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	bad := strings.ReplaceAll(us3Read(t, config), "{{route}}", "{{do-not-print}}")
	us3Write(t, config, bad, 0o600)
	out, stderr := f.call(ExitValidation, append(prefix, "--target=custom")...)
	if strings.Contains(out+stderr, "do-not-print") {
		t.Fatal("configuration failure disclosed a profile value")
	}
}

func TestSessionProfiles(t *testing.T) {
	binary := us3BuildHoopa(t)
	for _, tc := range []struct {
		shell  string
		args   []string
		script string
	}{
		{"bash", []string{"--noprofile", "--norc", "-eu"}, sessionSh},
		{"zsh", []string{"-f", "-eu"}, sessionSh},
		{"fish", nil, sessionFish},
		{"pwsh", []string{"-NoProfile", "-NonInteractive", "-File"}, sessionPwsh},
	} {
		exe, err := exec.LookPath(tc.shell)
		if err != nil && (tc.shell == "pwsh" || tc.shell == "fish") {
			t.Logf("%s absent from PATH", tc.shell)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Run(tc.shell, func(t *testing.T) {
			f := sessionFixture(t)
			cwd := t.TempDir()
			setup, _ := envfmt.Init(tc.shell, envfmt.Invocation{Executable: binary, Home: f.home})
			// Inject a one-shot failure after several writes, including restores
			// of variables dropped by the new profile. The next switch and off
			// also check that a failed update did not replace the baseline.
			switch tc.shell {
			case "bash", "zsh":
				setup = strings.Replace(setup, "__hoopa_assign() {", `__hoopa_assign() {
    if [[ ${fail_write-} == 1 && $1 == APP_ROUTE && $HOOPA_ROUTE == a ]]; then
        unset fail_write
        return 1
    fi`, 1)
			case "fish":
				setup = strings.Replace(setup, "function __hoopa_assign", `function __hoopa_assign
    if test "$fail_write" = 1; and test "$argv[1]" = APP_ROUTE; and test "$HOOPA_ROUTE" = a
        set -eg fail_write
        return 1
    end`, 1)
			case "pwsh":
				setup = strings.Replace(setup, "foreach ($name in $assignments.Keys) {", `foreach ($name in $assignments.Keys) {
                    if ($script:failWrite -gt 0 -and (--$script:failWrite) -eq 0) { throw 'injected' }`, 1)
			}
			file := filepath.Join(cwd, "profiles.ps1")
			us3Write(t, file, setup+"\n"+tc.script, 0o600)
			cmd := us3Process(t, cwd, exe, append(tc.args, file)...)
			cmd.Env = append(cmd.Env, "LC_ALL=C.UTF-8", "EXPECTED="+sessionLiteral, "NODE_USE_ENV_PROXY=before", "APP_ROUTE=original")
			out, stderr := us3RunProcess(t, cmd, 0)
			if out != "" || stderr != "" {
				t.Fatalf("unexpected output: %q %q", out, stderr)
			}
		})
	}
}

const sessionSh = `
APP_LITERAL=
hoopa-env on --target node
[[ $HOOPA_ROUTE == a && $NODE_USE_ENV_PROXY == 1 && $GLOBAL_AGENT_NO_PROXY == "$NO_PROXY" ]]
hoopa env switch b --target custom
[[ $APP_ROUTE == b && $APP_LITERAL == "$EXPECTED" && $APP_PROXY == "$HTTP_PROXY" && $APP_BYPASS == "$NO_PROXY" ]]
if hoopa-env switch --target unsafe 2>/dev/null; then exit 12; else [[ $? == 2 ]]; fi
if hoopa env switch pinned --target generic 2>/dev/null; then exit 13; else [[ $? == 6 ]]; fi
[[ $HOOPA_ROUTE == b && $APP_ROUTE == b && $APP_LITERAL == "$EXPECTED" ]]
(
    hoopa-env on b --target custom
    readonly APP_ROUTE
    if hoopa-env switch a 2>/dev/null; then exit 14; fi
    [[ $HOOPA_ROUTE == b && $APP_ROUTE == b && $NODE_USE_ENV_PROXY == 1 ]]
)
fail_write=1
if hoopa-env switch a; then exit 15; else [[ $? == 1 ]]; fi
[[ ! ${fail_write+x} && $HOOPA_ROUTE == b && $APP_ROUTE == b && $NODE_USE_ENV_PROXY == 1 && $APP_LITERAL == "$EXPECTED" && $APP_PROXY == "$HTTP_PROXY" ]]
hoopa-env switch --target=generic
[[ $HOOPA_ROUTE == a && $NODE_USE_ENV_PROXY == before && $APP_ROUTE == original && ! ${GLOBAL_AGENT_HTTP_PROXY+x} ]]
[[ $APP_LITERAL == '' && ! ${APP_PROXY+x} ]]
/bin/sh -c 'test -z "${APP_LITERAL+x}"'
hoopa-env switch --target extra
[[ $APP_EMPTY == '' && $entry == new && $key == new ]]
hoopa-env on --target custom
[[ ! ${APP_EMPTY+x} && ! ${entry+x} ]]
[[ $APP_ROUTE == a && $APP_BYPASS == "$NO_PROXY" ]]
hoopa-env off
[[ $NODE_USE_ENV_PROXY == before && ! ${GLOBAL_AGENT_HTTPS_PROXY+x} && $APP_ROUTE == original && $APP_LITERAL == '' && ! ${APP_PROXY+x} ]]
/bin/sh -c 'test -z "${APP_LITERAL+x}"'
`

const sessionFish = `
set -gu APP_LITERAL ''
hoopa-env on --target node; or exit 11
test "$HOOPA_ROUTE" = a; and test "$NODE_USE_ENV_PROXY" = 1; and test "$GLOBAL_AGENT_NO_PROXY" = "$NO_PROXY"; or exit 12
hoopa env switch b --target custom; or exit 13
test "$APP_ROUTE" = b; and test "$APP_LITERAL" = "$EXPECTED"; and test "$APP_PROXY" = "$HTTP_PROXY"; or exit 14
hoopa-env switch --target unsafe 2>/dev/null
test $status -eq 2; or exit 15
hoopa env switch pinned --target generic 2>/dev/null
test $status -eq 6; and test "$HOOPA_ROUTE" = b; and test "$APP_ROUTE" = b; or exit 16
set -g fail_write 1
hoopa-env switch a
test $status -eq 1; and not set -q fail_write; or exit 24
test "$HOOPA_ROUTE" = b; and test "$NODE_USE_ENV_PROXY" = 1; and test "$APP_LITERAL" = "$EXPECTED"; and test "$APP_PROXY" = "$HTTP_PROXY"; or exit 25
hoopa-env switch --target=generic; or exit 17
test "$HOOPA_ROUTE" = a; and test "$NODE_USE_ENV_PROXY" = before; and test "$APP_ROUTE" = original; or exit 18
set -qgu APP_LITERAL; and test "$APP_LITERAL" = ''; and not set -q GLOBAL_AGENT_HTTP_PROXY; or exit 19
set -gu entry 'old one' 'old two'
set -gx result old
hoopa-env switch --target extra; or exit 26
set -qxg APP_EMPTY; and test "$APP_EMPTY" = ''; and test "$key" = new; and test "$names" = new; and test "$result" = new; and test "$entry" = new; or exit 27
hoopa-env on --target custom; and test "$APP_BYPASS" = "$NO_PROXY"; or exit 20
set -qgu entry; and test "$entry[1]" = 'old one'; and test "$entry[2]" = 'old two'; and test "$result" = old; and not set -q APP_EMPTY; or exit 28
hoopa-env off; or exit 21
set -qgu APP_LITERAL; and test "$APP_LITERAL" = ''; and test "$APP_ROUTE" = original; or exit 22
test "$NODE_USE_ENV_PROXY" = before; and not set -q APP_PROXY; or exit 23
`

const sessionPwsh = `
$ErrorActionPreference='Stop'
if ($PSVersionTable.PSVersion -ge [version]'7.5') { $env:APP_LITERAL = '' } else { $env:APP_LITERAL = 'old' }
$before=$env:APP_LITERAL
hoopa-env on --target node
if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'a' -or $env:NODE_USE_ENV_PROXY -cne '1' -or $env:GLOBAL_AGENT_NO_PROXY -cne $env:NO_PROXY) { throw 'node activation' }
hoopa env switch b --target custom
if ($LASTEXITCODE -ne 0 -or $env:APP_ROUTE -cne 'b' -or $env:APP_LITERAL -cne $env:EXPECTED -or $env:APP_PROXY -cne $env:HTTP_PROXY) { throw 'custom activation' }
hoopa-env switch --target unsafe 2>$null
if ($? -or $LASTEXITCODE -ne 2) { throw 'unsafe profile' }
hoopa env switch pinned --target generic 2>$null
if ($? -or $LASTEXITCODE -ne 6 -or $env:HOOPA_ROUTE -cne 'b' -or $env:APP_ROUTE -cne 'b') { throw 'bad switch' }
$script:failWrite=6
hoopa-env switch a 2>$null
if ($? -or $LASTEXITCODE -ne 1 -or $script:failWrite -ne 0 -or $env:HOOPA_ROUTE -cne 'b' -or $env:NODE_USE_ENV_PROXY -cne '1' -or $env:APP_LITERAL -cne $env:EXPECTED -or $env:APP_PROXY -cne $env:HTTP_PROXY) { throw 'partial write' }
hoopa-env switch --target=generic
if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'a' -or $env:NODE_USE_ENV_PROXY -cne 'before' -or $env:APP_ROUTE -cne 'original' -or $env:APP_LITERAL -cne $before -or (Test-Path Env:GLOBAL_AGENT_HTTP_PROXY)) { throw 'generic switch' }
if ($PSVersionTable.PSVersion -ge [version]'7.5') {
    hoopa-env switch --target extra
    if ($LASTEXITCODE -ne 0 -or $env:APP_EMPTY -cne '' -or $env:entry -cne 'new') { throw 'empty assignment' }
}
hoopa-env on --target custom
if (Test-Path Env:APP_EMPTY) { throw 'empty leaked' }
if ($LASTEXITCODE -ne 0 -or $env:APP_BYPASS -cne $env:NO_PROXY) { throw 'repeat activation' }
hoopa-env off
if ($LASTEXITCODE -ne 0 -or $env:NODE_USE_ENV_PROXY -cne 'before' -or $env:APP_ROUTE -cne 'original' -or $env:APP_LITERAL -cne $before -or (Test-Path Env:APP_PROXY)) { throw 'off' }
`
