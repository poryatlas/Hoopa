package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletionOffline(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	query := func(want string, words ...string) {
		t.Helper()
		f.app.Stdin = strings.NewReader(strings.Join(words, "\x00") + "\x00")
		out, diag := f.call(ExitOK, "completion", "--stdin")
		if strings.TrimSuffix(out, "\n") != want || diag != "" {
			t.Errorf("completion %q = %q, %q; want %q", words, out, diag, want)
		}
	}
	f.call(ExitUsage, "completion")
	f.call(ExitUsage, "completion", "pwsh")
	f.call(ExitUsage, "completion", "fish", "bash")
	query("completion", "hoopa", "comp")
	query("clear\nset\nshow", "hoopa", "--json", "route", "default", "")
	query("init\nset\nshow", "hoopa", "config", "")
	query("generic\nnode", "hoopa", "run", "us", "--target", "")
	query("", "hoopa", "nodes", "")
	query("", "hoopa", "sub", "show", "")
	if _, err := os.Stat(f.home); !os.IsNotExist(err) {
		t.Fatalf("cold completion created home: %v", err)
	}

	f.declareSubscriptions("source", "tskey-synthetic")
	v3WriteCustomProfiles(t, f.paths.ConfigDir)
	us3Write(t, filepath.Join(f.paths.ConfigDir, "routes.yaml"), `schema_version: v1
routes:
  - {name: office, type: external, proxy_url: 'http://proxy.invalid:1234', description: private-description}
  - {name: 'ghp_synthetic', type: external, proxy_url: 'http://proxy.invalid:1234'}
  - {name: '$(echo unsafe)', type: external, proxy_url: 'http://proxy.invalid:1234'}
`, 0o600)
	us3Write(t, filepath.Join(f.paths.ConfigDir, "pools.yaml"), "schema_version: v1\npools: [{name: team, subscriptions: [source]}]\n", 0o600)
	query("office\nteam", "hoopa", "pick", "")
	query("team", "hoopa", "health", "--pool", "")
	query("--target", "hoopa", "run", "office", "--tar")
	for _, shell := range []string{"bash", "zsh", "fish"} {
		script, _ := f.call(ExitOK, "completion", shell)
		result, _ := f.call(ExitOK, "--json", "completion", shell)
		if script != us3JSON[map[string]string](t, result)["script"] || strings.ContainsAny(script, "\x00") ||
			strings.Contains(script, "office") || strings.Contains(script, "proxy.invalid") || strings.Contains(script, "custom-node") {
			t.Errorf("unexpected %s script %q", shell, script)
		}
	}
	query("office", "hoopa", "route", "default", "set", "")
	query("office", "hoopa", "doctor", "--route", "of")
	query("office", "hoopa-env", "switch", "")
	query("source", "hoopa", "route", "add", "abc", "--sub", "")
	query("source", "hoopa", "quota", "show", "")
	query("custom-env\ncustom-node\ngeneric\nnode", "hoopa-env", "on", "--target", "")
	query("--target=custom-node", "hoopa", "doctor", "--target=custom-n")
	query("docker\ndotenv", "hoopa", "env", "show", "office", "--target", "do")
	query("", "hoopa", "env", "show", "office", "--launch", "--target", "do")
	query("", "hoopa", "run", "office", "--", "child", "--target", "")
	query("", "hoopa", "gate", "open", "foo", "--target", "")
	query("", "hoopa", "--home", filepath.Join(t.TempDir(), "other"), "pick", "")
	query("office\nteam", "hoopa", "--home", "=", f.home, "nodes", "")
	for _, path := range []string{".config.lock", ".sub-retire.lock", "../cache", "../state", "../runtime"} {
		if _, err := os.Stat(filepath.Join(f.paths.ConfigDir, path)); !os.IsNotExist(err) {
			t.Fatalf("completion created %s: %v", path, err)
		}
	}

	// A busy writer must not hang an interactive shell. Static suggestions
	// are independent of the unavailable dynamic view.
	lock, err := f.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	query("", "hoopa", "pick", "")
	query("generic\nnode", "hoopa", "doctor", "--target", "")
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.paths.ConfigDir, "routes.yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	query("", "hoopa", "route", "show", "")
	us3Write(t, filepath.Join(f.paths.ConfigDir, "config.yaml"), "malformed: [never-print-this\n", 0o600)
	query("generic\nnode", "hoopa", "doctor", "--target", "")
}

func TestCompletionNative(t *testing.T) {
	binary := us3BuildHoopa(t)
	dir := t.TempDir()
	f := us3NewCLI(t, filepath.Join(dir, "user's $(touch unsafe) home"))
	f.declareSubscriptions("source")
	v3WriteCustomProfiles(t, f.paths.ConfigDir)
	f.call(ExitOK, "route", "add", "office", "--type", "external", "--url", "http://proxy.invalid:1234")

	for shell, scenario := range map[string]string{
		"bash": `source ./completion
complete -p hoopa hoopa-env >/dev/null
query() {
    COMP_WORDS=("$@")
    COMP_CWORD=$(( $# - 1 ))
    _hoopa_complete
    printf '%s\n' "${COMPREPLY[@]}"
}
query hoopa route show of
query hoopa sub show ""
query hoopa-env on --target custom-n
`,
		"zsh": `autoload -Uz compinit
compinit -i -D
source ./completion
[[ ${_comps[hoopa]} == _hoopa_complete && ${_comps[hoopa-env]} == _hoopa_complete ]] || exit 1
compadd() { shift; printf '%s\n' "$@"; }
query() {
    words=("$@")
    CURRENT=$#
    _hoopa_complete
}
query hoopa route show of
query hoopa sub show ""
query hoopa-env on --target custom-n
`,
		"fish": `source ./completion
complete -C 'hoopa route show of'
complete -C 'hoopa sub show '
complete -C 'hoopa-env on --target custom-n'
`,
	} {
		exe, err := exec.LookPath(shell)
		if err != nil {
			if shell != "fish" {
				t.Fatal(err)
			}
			t.Logf("%s unavailable for native completion test", shell)
			continue
		}
		t.Run(shell, func(t *testing.T) {
			script, _ := us3RunProcess(t, us3Process(t, dir, binary, "--home", f.home, "completion", shell), 0)
			us3Write(t, filepath.Join(dir, "completion"), script, 0o600)
			flags := map[string][]string{"bash": {"--noprofile", "--norc"}, "zsh": {"-f"}, "fish": {"--no-config"}}
			out, stderr := us3RunProcess(t, us3Process(t, dir, exe, append(flags[shell], "-c", scenario)...), 0)
			if out != "office\nsource\ncustom-node\n" || stderr != "" {
				t.Fatalf("matches = %q, diagnostics = %q", out, stderr)
			}
			if _, err := os.Stat(filepath.Join(dir, "unsafe")); !os.IsNotExist(err) {
				t.Fatal("home was evaluated as code")
			}
		})
	}
}
