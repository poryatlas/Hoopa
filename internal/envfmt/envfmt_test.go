package envfmt

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func envResolveFixture(t *testing.T) route.ResolvedRoute {
	t.Helper()
	wire, err := os.ReadFile("../../testdata/fixtures/v1/golden/env-resolve.json")
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		SchemaVersion string              `json:"schema_version"`
		OK            bool                `json:"ok"`
		Data          route.ResolvedRoute `json:"data"`
	}
	if err := json.Unmarshal(wire, &payload); err != nil || payload.SchemaVersion != "v1" || !payload.OK {
		t.Fatalf("invalid resolve fixture: %s, %v", wire, err)
	}
	return payload.Data
}

func TestUS3EnvAndRunInitGoldens(t *testing.T) {
	pin := Invocation{Executable: "/checkout/hoopa's bin", Home: "/checkout/work space"}
	for _, tc := range []struct {
		shell string
		setup string
		parts []string
	}{
		{
			"bash", `eval "$('/checkout/hoopa'\''s bin' --home '/checkout/work space' env init bash)"`,
			[]string{"$BASHPID", "declare -p", "export -n", `${!__hoopa_name+x}`, "__hoopa_scope_probe__"},
		},
		{
			"zsh", `eval "$('/checkout/hoopa'\''s bin' --home '/checkout/work space' env init zsh)"`,
			[]string{"zmodload -F zsh/system p:sysparams 2>/dev/null || true", `${sysparams[pid]:-$$}:${ZSH_SUBSHELL:-0}`, "typeset -p", `${(P)__hoopa_name+x}`, `${(tP)__hoopa_name-}`},
		},
		{
			"fish", `'/checkout/hoopa\'s bin' --home '/checkout/work space' env init fish | source`,
			[]string{"%self", "set -qg ", "set -qx", "set -eg ", "string split0"},
		},
		{
			"pwsh", `Invoke-Expression ((& '/checkout/hoopa''s bin' --home '/checkout/work space' env init pwsh) -join [Environment]::NewLine)`,
			[]string{"$PID", "Test-Path -LiteralPath", "[System.StringComparer]::Ordinal",
				"[CmdletBinding()]", "$PSCmdlet.WriteError", "ConvertFrom-Json",
				`$PSVersionTable.PSVersion -lt [version]'7.5' -and $value -ceq ''`,
				`$PSVersionTable.PSVersion -lt [version]'7.5' -and $data['no_proxy'] -ceq ''`},
		},
	} {
		t.Run(tc.shell, func(t *testing.T) {
			if got := SetupCommand(tc.shell, pin); got != tc.setup {
				t.Fatalf("setup command = %q, want %q", got, tc.setup)
			}
			script, ok := Init(tc.shell, pin)
			if !ok {
				t.Fatalf("missing %s integration", tc.shell)
			}
			for _, part := range append(tc.parts, "hoopa-env", "env resolve", "--json", "--home '/checkout/work space'",
				"__hoopa_active", "__hoopa_owner_shell", "proxy_url", "no_proxy", "parent baseline") {
				if !strings.Contains(script, part) {
					t.Errorf("%s integration missing %q", tc.shell, part)
				}
			}
			for _, part := range []string{"@HOOPA@", "@HOME@", "@PROXY_VARS@", "@CHECK_CALLER@", "@SHADOWED@", "jq ", "python3 "} {
				if strings.Contains(script, part) {
					t.Errorf("%s integration contains %q", tc.shell, part)
				}
			}
			if tc.shell == "pwsh" {
				env, wrapper, ok := strings.Cut(script, "function global:hoopa {")
				mutation := strings.Index(env, "Set-Item -LiteralPath")
				guard := strings.LastIndex(env, "$PSVersionTable.PSVersion -lt")
				if !ok || guard < 0 || mutation < guard || strings.Index(env, "$script:__hoopa_baseline =") < mutation {
					t.Fatal("the empty-string compatibility guard must precede the first mutation")
				}
				lines := strings.Split(env, "\n")
				for i, line := range lines {
					if strings.Contains(line, "$PSCmdlet.WriteError(") &&
						(i == 0 || !strings.HasPrefix(strings.TrimSpace(lines[i-1]), "$global:LASTEXITCODE = ")) {
						t.Errorf("set LASTEXITCODE before WriteError: %q", line)
					}
				}
				for _, part := range []string{"[Parameter(ValueFromRemainingArguments)]", "-ErrorAction SilentlyContinue -ErrorVariable hoopaFailure",
					"$PSCmdlet.WriteError($hoopaFailure[0])", "& ", "@rawArgs"} {
					if !strings.Contains(wrapper, part) {
						t.Errorf("PowerShell wrapper is missing %q", part)
					}
				}
				if strings.Count(wrapper, "$global:LASTEXITCODE =") != 1 ||
					!strings.Contains(wrapper, "$global:LASTEXITCODE = 2") {
					t.Error("only an argument binding error should set the wrapper exit code")
				}
			}
			xdg, _ := Init(tc.shell, Invocation{Executable: pin.Executable})
			if strings.Contains(xdg, shellQuote(tc.shell, pin.Executable)+" --home") ||
				strings.Contains(SetupCommand(tc.shell, Invocation{Executable: pin.Executable}), "--home") {
				t.Fatal("default XDG mode includes a redirected home")
			}
		})
	}
	if _, ok := Init("sh", pin); ok {
		t.Fatal("unsupported shell returned a script")
	}
}

func TestUS3PowerShellQuoteDelimiters(t *testing.T) {
	pin := Invocation{Executable: "/tmp/O’Brien/hoopa", Home: "/tmp/'‘’‚‛"}
	const invocation = "'/tmp/O’’Brien/hoopa' --home '/tmp/''‘‘’’‚‚‛‛'"
	wantSetup := "Invoke-Expression ((& " + invocation + " env init pwsh) -join [Environment]::NewLine)"
	if got := SetupCommand("pwsh", pin); got != wantSetup {
		t.Fatalf("PowerShell setup = %q, want %q", got, wantSetup)
	}
	if script, ok := Init("pwsh", pin); !ok || !strings.Contains(script, "& "+invocation+" env resolve") {
		t.Fatalf("PowerShell init did not escape the pinned command: %q", script)
	}
	resolved := envResolveFixture(t)
	resolved.NoProxy = "a‘b’c‚d‛e'f"
	snippet, err := Show("pwsh", resolved, nil, pin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		if !strings.Contains(snippet, "$env:"+name+" = 'a‘‘b’’c‚‚d‛‛e''f'\n") {
			t.Errorf("PowerShell show lost single-quote delimiters: %q", snippet)
		}
	}
}

func TestUS3EnvAndRunShowSnippets(t *testing.T) {
	resolved := envResolveFixture(t)
	pin := Invocation{Executable: "/absolute/hoopa's bin", Home: "/absolute/work space"}
	custom := map[string]store.EnvProfile{
		"custom-app": {
			ExtraEnv: map[string]string{"CUSTOM_PROXY": "{{proxy_url}}"},
		},
	}
	outputs := make(map[string]string)
	for _, target := range []string{"bash", "zsh", "fish", "pwsh", "generic", "node", "custom-app", "docker", "dotenv", "ide", "exec"} {
		value := resolved
		switch target {
		case "generic", "node", "custom-app", "dotenv", "ide":
			value.NoProxy = `localhost,.example.test,tag x#y,O'Brien,\path`
		}
		snippet, err := Show(target, value, nil, pin, custom)
		if err != nil {
			t.Fatalf("show %s: %v", target, err)
		}
		outputs[target] = snippet
		if target == "exec" {
			continue
		}
		if !strings.Contains(snippet, "http://[::1]:28080") {
			t.Errorf("%s lost the IPv6 endpoint: %q", target, snippet)
		}
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"} {
			if !strings.Contains(snippet, name) {
				t.Errorf("%s missing %s", target, name)
			}
		}
	}
	checks := map[string][]string{
		"bash":       {`export HTTP_PROXY='http://[::1]:28080'`, `'\''$(printf injected >&2)'\''`},
		"zsh":        {`export HTTP_PROXY='http://[::1]:28080'`, `'\''$(printf injected >&2)'\''`},
		"fish":       {`set -gx HTTP_PROXY 'http://[::1]:28080'`, `\'$(printf injected >&2)\'`, `\\path`},
		"pwsh":       {`$env:HTTP_PROXY = 'http://[::1]:28080'`, `''$(printf injected >&2)''`},
		"node":       {"NODE_USE_ENV_PROXY=1\n", "GLOBAL_AGENT_HTTP_PROXY=", "GLOBAL_AGENT_HTTPS_PROXY=", "GLOBAL_AGENT_NO_PROXY="},
		"custom-app": {"CUSTOM_PROXY=http://[::1]:28080\n"},
		"dotenv":     {`NO_PROXY="localhost,.example.test,tag x#y,O'Brien,\path"`},
		"docker":     {"docker run --network=host ", "--docker-host <host>", "--add-host=host.docker.internal:host-gateway"},
	}
	for target, parts := range checks {
		for _, part := range parts {
			if !strings.Contains(outputs[target], part) {
				t.Errorf("%s missing %q in %q", target, part, outputs[target])
			}
		}
	}
	if outputs["generic"] != outputs["dotenv"] || outputs["ide"] != outputs["dotenv"] || strings.Contains(outputs["dotenv"], "export ") {
		t.Error("show aliases or dotenv output differ from the contract")
	}

	for _, home := range []string{pin.Home, ""} {
		pin.Home = home
		snippet, err := Show("exec", resolved, nil, pin, nil)
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Command string
			Args    []string
		}
		want := []string{"run", "a", "--", "<command>"}
		if home != "" {
			want = append([]string{"--home", home}, want...)
		}
		if err := json.Unmarshal([]byte(snippet), &config); err != nil || config.Command != pin.Executable || !slices.Equal(config.Args, want) {
			t.Errorf("exec snippet = %s, error = %v", snippet, err)
		}
	}

	for _, endpoint := range []string{"http://localhost:28080", "http://LOCALHOST.:28080"} {
		resolved.ProxyURL = endpoint
		snippet, err := Show("docker", resolved, nil, pin, nil)
		if err != nil || !strings.Contains(snippet, "docker run --network=host") ||
			!strings.Contains(snippet, "# On Linux, loopback listeners require --network=host.") ||
			!strings.Contains(snippet, endpoint) {
			t.Errorf("loopback hostname Docker snippet = %q, error = %v", snippet, err)
		}
	}
	resolved.ProxyURL = "https://proxy.example.test:0443"
	bridge, err := Show("docker", resolved, nil, pin, nil)
	if err != nil || !strings.Contains(bridge, "docker run ") || !strings.Contains(bridge, "https://proxy.example.test:0443") ||
		strings.Contains(bridge, "--network=host") || strings.Contains(bridge, "--add-host") {
		t.Errorf("non-loopback docker snippet = %q, error = %v", bridge, err)
	}
	resolved.ProxyURL = "socks5h://[::1]:1080"
	host := "host.docker.internal"
	replaced, err := Show("docker", resolved, &host, pin, nil)
	if err != nil || !strings.Contains(replaced, "socks5h://host.docker.internal:1080") ||
		!strings.Contains(replaced, "--add-host=host.docker.internal:host-gateway") || strings.Contains(replaced, "--network=host") {
		t.Errorf("explicit docker host snippet = %q, error = %v", replaced, err)
	}
	host = "[2001:db8::2]"
	replaced, err = Show("docker", resolved, &host, pin, nil)
	if err != nil || !strings.Contains(replaced, "socks5h://[2001:db8::2]:1080") {
		t.Errorf("explicit IPv6 docker host snippet = %q, error = %v", replaced, err)
	}
	host = "proxy.example.test:99"
	if _, err := Show("docker", resolved, &host, pin, nil); err == nil {
		t.Error("accepted an explicit Docker host with a port")
	}
}

func TestUS3DotenvRoundTrip(t *testing.T) {
	resolved := envResolveFixture(t)
	custom := map[string]store.EnvProfile{
		"custom-app": {ExtraEnv: map[string]string{"CUSTOM_NO_PROXY": "{{no_proxy}}"}},
	}
	type sample struct {
		Snippet string
		NoProxy string
	}
	var samples []sample
	for _, target := range []string{"dotenv", "ide", "generic", "node", "custom-app"} {
		for _, tc := range []struct{ value, encoded string }{
			{"", ""},
			{"localhost,::1", "localhost,::1"},
			{" \ttag#fragment ", `" 	tag#fragment "`},
			{`O'Brien,\path\to`, `"O'Brien,\path\to"`},
			{`"tag",\path#end`, `'"tag",\path#end'`},
			{`literal\n,\r`, `'literal\n,\r'`},
			{"`tag", "\"`tag\""},
		} {
			resolved.NoProxy = tc.value
			snippet, err := Show(target, resolved, nil, Invocation{}, custom)
			if err != nil || !strings.Contains(snippet, "\nNO_PROXY="+tc.encoded+"\n") {
				t.Fatalf("%s encoded %q as %q, err = %v", target, tc.value, snippet, err)
			}
			samples = append(samples, sample{snippet, tc.value})
		}
		for _, invalid := range []string{"nul\x00value", "cr\rvalue", "lf\nvalue", `both'"`, `'literal\n`} {
			resolved.NoProxy = invalid
			if snippet, err := Show(target, resolved, nil, Invocation{}, custom); !errors.Is(err, store.ErrValidation) || snippet != "" {
				t.Fatalf("%s accepted unrepresentable %q: %q, %v", target, invalid, snippet, err)
			}
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Log("Node.js is absent from PATH")
		return
	}
	wire, err := json.Marshal(samples)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, "-e", `
const { parseEnv } = require('node:util');
if (!parseEnv) process.exit(2);
const samples = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
for (const { Snippet, NoProxy } of samples) {
    const parsed = parseEnv(Snippet);
    if (parsed.NO_PROXY !== NoProxy || parsed.no_proxy !== NoProxy ||
        ('GLOBAL_AGENT_NO_PROXY' in parsed && parsed.GLOBAL_AGENT_NO_PROXY !== NoProxy)) {
        throw new Error('dotenv round trip changed ' + JSON.stringify(NoProxy));
    }
}
`)
	cmd.Stdin = strings.NewReader(string(wire))
	if out, err := cmd.CombinedOutput(); err != nil {
		var status *exec.ExitError
		if errors.As(err, &status) && status.ExitCode() == 2 && len(out) == 0 {
			t.Log("Node.js is present without util.parseEnv")
			return
		}
		t.Fatalf("Node.js util.parseEnv: %v\n%s", err, out)
	}
}

func TestValidateRingNoProxyWildcardSuffix(t *testing.T) {
	domains := []string{"build", "db.corp.internal", "*.office.internal"}
	for _, bypass := range []string{
		"office.internal",
		".office.internal",
		"*.office.internal",
		"OFFICE.INTERNAL.:443",
		"app.office.internal",
		".sub.office.internal",
		"internal",
		".internal",
		"db.corp.internal",
		"corp.internal",
		"build",
		"ts.net",
		"*.ts.net",
		"node.lab.ts.net",
		"100.64.0.1",
		"fd7a:115c:a1e0::1",
	} {
		if err := ValidateRingNoProxy([]string{bypass}, domains, false); !errors.Is(err, store.ErrValidation) {
			t.Errorf("ValidateRingNoProxy(%q) = %v, want validation error", bypass, err)
		}
	}
	for _, safe := range []string{
		"localhost,127.0.0.1,::1",
		"other.internal",
		"notoffice.internal",
		"example.com",
		"192.168.1.0/24",
	} {
		if err := ValidateRingNoProxy([]string{safe}, domains, false); err != nil {
			t.Errorf("ValidateRingNoProxy(%q) rejected safe entry: %v", safe, err)
		}
	}
	if err := ValidateRingNoProxy([]string{"localhost,127.0.0.1,[::1]"}, domains, true); err != nil {
		t.Errorf("pinned loopback rejected: %v", err)
	}
	if err := ValidateRingNoProxy([]string{"other.internal"}, domains, true); !errors.Is(err, store.ErrValidation) {
		t.Errorf("pinned non-loopback accepted: %v", err)
	}
}
