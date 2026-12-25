package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func v3LaunchProfiles() []string {
	return []string{"generic", "node", "custom-env", "custom-node"}
}

func v3WriteCustomProfiles(t *testing.T, configDir string) {
	t.Helper()
	root, err := store.OpenRoot(configDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cfg, err := store.LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Env.Profiles = map[string]store.EnvProfile{
		"custom-env": {
			ResidentWarning: true,
			ExtraEnv: map[string]string{
				"CUSTOM_PROXY": "{{proxy_url}}",
			},
		},
		"custom-node": {
			Extends:         "node",
			ResidentWarning: true,
			ExtraEnv: map[string]string{
				"CUSTOM_PROXY": "{{proxy_url}}",
			},
		},
	}
	if err := store.WriteConfig(root, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestV3AgentLaunch(t *testing.T) {
	if profile := os.Getenv("HOOPA_V3_TEST_ACP"); profile != "" {
		v3AgentChild(t, profile)
		return
	}
	binary := us3BuildHoopa(t)
	t.Run("errors", func(t *testing.T) { v3AgentErrors(t, binary) })
	for _, profile := range v3LaunchProfiles() {
		t.Run("duplex_"+profile, func(t *testing.T) { v3AgentDuplex(t, binary, profile, false) })
	}
	t.Run("cancel", func(t *testing.T) { v3AgentDuplex(t, binary, "custom-node", true) })
	for _, mode := range []string{"flag", "env", "xdg"} {
		t.Run(mode, func(t *testing.T) { v3AgentReplay(t, binary, mode) })
	}
}

func v3AgentReplay(t *testing.T, binary, mode string) {
	cwd := t.TempDir()
	replay := t.TempDir()
	home := filepath.Join(cwd, "user home")
	configDir := filepath.Join(home, "config")
	if mode == "xdg" {
		if err := os.Mkdir(filepath.Join(cwd, "xdg-runtime"), 0700); err != nil {
			t.Fatal(err)
		}
		configDir = filepath.Join(cwd, "xdg-config", "hoopa", "config")
	}
	var prefix []string
	if mode == "flag" {
		prefix = []string{"--home", "./user home"}
	}
	invoke := func(args ...string) *exec.Cmd {
		cmd := us3Process(t, cwd, binary, append(slices.Clone(prefix), args...)...)
		switch mode {
		case "env":
			cmd.Env = append(cmd.Env, "HOOPA_HOME=./user home")
		case "flag":
			cmd.Env = append(cmd.Env, "HOOPA_HOME="+filepath.Join(cwd, "ignored"))
		}
		return cmd
	}
	proxy := func(label string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.RequestURI != "http://mock-upstream.invalid/egress" {
				t.Errorf("unexpected proxy request %q", r.RequestURI)
			}
			io.WriteString(w, label)
		}))
		t.Cleanup(s.Close)
		return s
	}
	first, second := proxy("first"), proxy("second")
	us3RunProcess(t, invoke("route", "add", "work", "--type", "external", "--url", first.URL), 0)
	v3WriteCustomProfiles(t, configDir)
	child, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type launch struct {
		Command string
		Args    []string
	}
	profiles := v3LaunchProfiles()
	saved := map[string]launch{}
	for _, target := range profiles {
		out, stderr := us3RunProcess(t, invoke("env", "show", "work", "--target", target, "--launch", "--json"), 0)
		snippet := us3JSON[struct{ Snippet string }](t, out).Snippet
		var def launch
		want := []string{"run", "work", "--target", target, "--", "<command>"}
		if mode != "xdg" {
			want = append([]string{"--home", home}, want...)
		}
		if stderr != "" || json.Unmarshal([]byte(snippet), &def) != nil || def.Command != binary || !slices.Equal(def.Args, want) {
			t.Fatalf("invalid launch %s %q %q", target, snippet, stderr)
		}
		if mode == "flag" {
			plain, stderr := us3RunProcess(t, invoke("env", "show", "work", "--target", target, "--launch"), 0)
			if plain != snippet || stderr != "" {
				t.Fatalf("different raw launch %q, want %q (stderr %q)", plain, snippet, stderr)
			}
		}
		saved[target] = def
	}
	replayCmd := func(target string) *exec.Cmd {
		def := saved[target]
		args := append(slices.Clone(def.Args[:len(def.Args)-1]), child, "-test.run=^TestUS3EnvAndRunChild$")
		cmd := us3Process(t, cwd, def.Command, args...)
		cmd.Dir = replay
		cmd.Env = append(cmd.Env, "HOOPA_TEST_CHILD=request", "GORACE=atexit_sleep_ms=0", "HTTP_PROXY=http://127.0.0.1:1", "NO_PROXY=*")
		if mode != "xdg" {
			cmd.Env = append(cmd.Env, "HOOPA_HOME="+filepath.Join(replay, "competing"))
		}
		return cmd
	}
	for _, label := range []string{"first", "second"} {
		if label == "second" {
			us3RunProcess(t, invoke("route", "update", "work", "--url", second.URL), 0)
		}
		for _, target := range profiles {
			got, stderr := us3RunProcess(t, replayCmd(target), 0)
			if got != label {
				t.Fatalf("profile %s proxy %q, want %q", target, got, label)
			}
			v3AgentAdvisory(t, target, stderr)
		}
	}
	// A saved command must fail closed once the declaration disappears.
	us3RunProcess(t, invoke("route", "remove", "work"), 0)
	for _, target := range profiles {
		if out, _ := us3RunProcess(t, replayCmd(target), 6); out != "" {
			t.Fatalf("removed route emitted %q", out)
		}
	}
}

func v3AgentAdvisory(t *testing.T, target, stderr string) {
	t.Helper()
	if target == "generic" || target == "node" {
		if stderr != "" {
			t.Fatalf("%s stderr %q", target, stderr)
		}
	} else if strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, "doctor --self-check") || !strings.Contains(stderr, "fresh") {
		t.Fatalf("missing or repeated %s advisory %q", target, stderr)
	}
}

// The helper requires two request/response turns before exit. It must not
// depend on EOF to flush a turn or send any test framework bytes on stdout.
func v3AgentChild(t *testing.T, profile string) {
	i := slices.Index(os.Args, "--")
	if i < 0 || !slices.Equal(os.Args[i+1:], v3AgentLiteral()) {
		t.Fatalf("altered child argv %q", os.Args)
	}
	if os.Getenv("APP_KEY") != "unowned" || os.Getenv("HOOPA_ROUTE") != "work" {
		t.Fatal("missing child settings")
	}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(key) != v3AgentURL {
			t.Fatalf("wrong value for %s", key)
		}
	}
	global, custom, node, bypass := "unowned", "unowned", "unowned", "unowned"
	switch profile {
	case "node":
		global, node, bypass = v3AgentURL, "1", os.Getenv("NO_PROXY")
	case "custom-env":
		custom = v3AgentURL
	case "custom-node":
		global, node, bypass, custom = v3AgentURL, "1", os.Getenv("NO_PROXY"), v3AgentURL
	}
	if os.Getenv("GLOBAL_AGENT_HTTP_PROXY") != global || os.Getenv("GLOBAL_AGENT_HTTPS_PROXY") != global || os.Getenv("NODE_USE_ENV_PROXY") != node || os.Getenv("GLOBAL_AGENT_NO_PROXY") != bypass || os.Getenv("CUSTOM_PROXY") != custom || os.Getenv("NO_PROXY") != os.Getenv("no_proxy") {
		t.Fatal("wrong profile variables")
	}
	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, os.Interrupt)
	fmt.Fprintln(os.Stderr, "child diagnostics")
	input := bufio.NewReader(os.Stdin)
	for id := 1; id <= 2; id++ {
		line, err := input.ReadString('\n')
		if err != nil || line != v3AgentFrame(id) {
			t.Fatalf("frame %q, %v", line, err)
		}
		fmt.Fprintf(os.Stdout, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":%d}\n", id, os.Getpid())
	}
	if os.Getenv("HOOPA_TEST_CANCEL") == "yes" {
		<-signalCh
		os.Exit(42)
	}
	os.Exit(37)
}

const v3AgentURL = "http://127.0.0.1:28119"

func v3AgentLiteral() []string {
	return []string{"", "two words", "$HOME; ' * | &&", "--home", "elsewhere", "--json", "--help", "--target", "custom-env", "--"}
}
func v3AgentFrame(id int) string {
	return fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"fixture\"}\n", id)
}

func v3AgentDuplex(t *testing.T, binary, profile string, cancel bool) {
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "home"))
	f.call(0, "route", "add", "work", "--type", "external", "--url", v3AgentURL)
	v3WriteCustomProfiles(t, f.paths.ConfigDir)
	child, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--home", f.home, "--json", "run", "work", "--target", profile, "--", child, "-test.run=^TestV3AgentLaunch$", "--"}
	cmd := us3Process(t, cwd, binary, append(args, v3AgentLiteral()...)...)
	cmd.Env = append(cmd.Env, "GORACE=atexit_sleep_ms=0", "HOOPA_V3_TEST_ACP="+profile, "APP_KEY=unowned", "GLOBAL_AGENT_HTTP_PROXY=unowned", "GLOBAL_AGENT_HTTPS_PROXY=unowned", "NODE_USE_ENV_PROXY=unowned", "GLOBAL_AGENT_NO_PROXY=unowned", "CUSTOM_PROXY=unowned")
	if cancel {
		cmd.Env = append(cmd.Env, "HOOPA_TEST_CANCEL=yes")
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	out := bufio.NewReader(stdout)
	for id := 1; id <= 2; id++ {
		if _, err := io.WriteString(stdin, v3AgentFrame(id)); err != nil {
			t.Fatal(err)
		}
		line, err := out.ReadString('\n')
		want := fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":%d}\n", id, cmd.Process.Pid)
		if err != nil || line != want {
			t.Fatalf("response %q, want %q, err %v", line, want, err)
		}
	}
	code := 37
	if cancel {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		code = 42
	}
	stdin.Close()
	tail, err := io.ReadAll(out)
	if err != nil || len(tail) != 0 {
		t.Fatalf("unexpected stdout %q, %v", tail, err)
	}
	if err := cmd.Wait(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code {
		t.Fatalf("want exit %d, got %v %q", code, err, &stderr)
	}
	diagnostic, ok := strings.CutSuffix(stderr.String(), "child diagnostics\n")
	if !ok {
		t.Fatalf("child stderr %q", &stderr)
	}
	v3AgentAdvisory(t, profile, diagnostic)
}

func v3AgentErrors(t *testing.T, binary string) {
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "home"))
	f.call(0, "route", "add", "work", "--type", "external", "--url", v3AgentURL)
	v3WriteCustomProfiles(t, f.paths.ConfigDir)
	denied := filepath.Join(cwd, "not executable")
	us3Write(t, denied, "fixture", 0600)
	for _, tc := range []struct {
		exit int
		args []string
	}{
		{2, []string{"run", "work", "--target", "docker", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "exec", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "cursor", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "pi", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "t3-acp", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "codex", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "claude", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "node", "--target", "generic", "--", "/bin/true"}},
		{2, []string{"run", "work", "--target", "node", "--"}},
		{2, []string{"env", "show", "work", "--launch", "--target", "docker"}},
		{2, []string{"env", "show", "work", "--launch", "--target", "exec"}},
		{2, []string{"env", "show", "work", "--launch", "--target", "cursor"}},
		{2, []string{"env", "show", "work", "--launch"}},
		{6, []string{"env", "show", "missing", "--target", "node", "--launch"}},
		{6, []string{"run", "missing", "--target", "custom-env", "--", "/bin/true"}},
		{126, []string{"run", "work", "--target", "node", "--", denied}},
		{127, []string{"run", "work", "--target", "custom-node", "--", filepath.Join(cwd, "missing")}},
		{3, []string{"run", "work", "--target", "node", "--", "/bin/true"}},
		{3, []string{"env", "show", "work", "--target", "node", "--launch"}},
	} {
		mode := os.FileMode(0o700)
		if tc.exit == 3 {
			mode = 0o755
		}
		if err := os.Chmod(f.paths.ConfigDir, mode); err != nil {
			t.Fatal(err)
		}
		cmd := us3Process(t, cwd, binary, append([]string{"--home", f.home, "--json"}, tc.args...)...)
		out, _ := us3RunProcess(t, cmd, tc.exit)
		var wire struct {
			OK    bool
			Error struct {
				Exit int `json:"exit_code"`
			}
		}
		if json.Unmarshal([]byte(out), &wire) != nil || wire.OK || wire.Error.Exit != tc.exit {
			t.Fatalf("args %v: want exit %d in one error envelope: %s", tc.args, tc.exit, out)
		}
	}
}
