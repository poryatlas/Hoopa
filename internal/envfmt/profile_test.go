package envfmt

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV3AgentAssignments(t *testing.T) {
	resolved := envResolveFixture(t)
	resolved.NoProxy = "localhost,::1"
	base := []string{
		"HTTP_PROXY=http://[::1]:28080", "HTTPS_PROXY=http://[::1]:28080", "ALL_PROXY=http://[::1]:28080", "NO_PROXY=localhost,::1",
		"http_proxy=http://[::1]:28080", "https_proxy=http://[::1]:28080", "all_proxy=http://[::1]:28080", "no_proxy=localhost,::1",
	}
	cursor := []string{"NODE_USE_ENV_PROXY=1", "GLOBAL_AGENT_HTTP_PROXY=http://[::1]:28080", "GLOBAL_AGENT_HTTPS_PROXY=http://[::1]:28080", "GLOBAL_AGENT_NO_PROXY=localhost,::1"}
	pi := []string{"PI_PROXY_CURSOR=http://[::1]:28080"}
	parent := []string{"ADAPTER_KEY=untouched=value", "PATH=/bin", "Http_proxy=unowned", "HOOPA_ROUTE=stale", "HOOPA_ROUTE=stale2"}
	for _, pair := range slices.Concat(base, cursor, pi) {
		name, _, _ := strings.Cut(pair, "=")
		parent = append(parent, name+"=old", name+"=older")
	}
	original := slices.Clone(parent)
	for _, target := range []string{"generic", "cursor", "t3-acp", "pi", "codex", "claude"} {
		t.Run(target, func(t *testing.T) {
			if !ValidProfile(target) || !ValidTarget(target) {
				t.Fatalf("unrecognized profile %s", target)
			}
			advisory := ReuseAdvisory(target)
			if target == "generic" && advisory != "" || target != "generic" && (!strings.Contains(advisory, "fresh session") || !strings.Contains(advisory, "doctor --self-check") || !strings.Contains(advisory, "trusted adapter") || strings.ContainsAny(advisory, "\r\n")) {
				t.Errorf("advisory = %q", advisory)
			}
			expected := slices.Clone(base)
			switch target {
			case "cursor":
				expected = append(expected, cursor...)
			case "pi":
				expected = append(expected, pi...)
			}
			if target != "t3-acp" {
				s, err := Show(target, resolved, nil, Invocation{})
				if err != nil || s != strings.Join(expected, "\n")+"\n" {
					t.Errorf("static snippet %q, err %v", s, err)
				}
			}
			owned := append(expected, "HOOPA_ROUTE=a")
			child := ProfileEnvironment(parent, resolved, target)
			var unowned []string
			for _, kv := range parent {
				name, _, _ := strings.Cut(kv, "=")
				if !slices.ContainsFunc(owned, func(s string) bool { return strings.HasPrefix(s, name+"=") }) {
					unowned = append(unowned, kv)
				}
			}
			if want := append(unowned, owned...); !slices.Equal(child, want) {
				t.Errorf("child %q, want %q", child, want)
			}
			if !slices.Equal(parent, original) {
				t.Fatal("modified parent environment")
			}
			if target == "generic" && !slices.Equal(ChildEnvironment(parent, resolved), child) {
				t.Fatal("generic launch differs from existing run")
			}
			for _, home := range []string{"", "/workspace/a user's home"} {
				inv := Invocation{Executable: "/workspace/hoopa's binary", Home: home}
				snippet, err := LaunchSnippet(target, resolved.Route, inv)
				if err != nil {
					t.Fatal(err)
				}
				var launcher struct {
					Command string
					Args    []string
				}
				want := []string{"run", "a", "--target", target, "--", "<agent-cmd>"}
				if home != "" {
					want = append([]string{"--home", home}, want...)
				}
				if json.Unmarshal([]byte(snippet), &launcher) != nil || launcher.Command != inv.Executable || !slices.Equal(launcher.Args, want) || strings.Contains(snippet, "28080") {
					t.Fatalf("unexpected launch snippet %q", snippet)
				}
			}
		})
	}
	t.Run("launch_path_encoding", func(t *testing.T) {
		for _, export := range []func(Invocation) (string, error){
			func(inv Invocation) (string, error) { return LaunchSnippet("cursor", resolved.Route, inv) },
			func(inv Invocation) (string, error) { return Show("t3-acp", resolved, nil, inv) },
		} {
			valid := Invocation{Executable: "/工具/hoopa", Home: "/工作区/用户-\uFFFD"}
			snippet, err := export(valid)
			var got struct {
				Command string
				Args    []string
			}
			if err != nil || json.Unmarshal([]byte(snippet), &got) != nil || got.Command != valid.Executable ||
				len(got.Args) < 2 || got.Args[0] != "--home" || got.Args[1] != valid.Home {
				t.Fatalf("Unicode launch paths failed to round trip: %q, %v", snippet, err)
			}
			for _, invalid := range []Invocation{
				{Executable: "/private/\xff", Home: valid.Home},
				{Executable: valid.Executable, Home: "/private/\xc3"},
			} {
				snippet, err := export(invalid)
				if snippet != "" || !errors.Is(err, store.ErrValidation) || strings.Contains(err.Error(), "/private/") {
					t.Errorf("expected a path-free validation error and no snippet, got %q, %v", snippet, err)
				}
			}
		}
	})
	for _, invalid := range []string{"", "node", "ide", "docker", "bash", "Cursor", "unknown"} {
		if ValidProfile(invalid) {
			t.Errorf("unexpected profile %q", invalid)
		}
		if _, err := LaunchSnippet(invalid, resolved.Route, Invocation{}); err == nil {
			t.Errorf("exported invalid profile %q", invalid)
		}
	}
}
