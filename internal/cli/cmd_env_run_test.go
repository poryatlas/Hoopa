package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type us3CLI struct {
	t              *testing.T
	home           string
	paths          store.Paths
	stdout, stderr bytes.Buffer
	app            App
}

func us3NewCLI(t *testing.T, home string) *us3CLI {
	t.Helper()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	if paths.Root != "" {
		home = paths.Root
	}
	f := &us3CLI{t: t, home: home, paths: paths}
	f.app = App{Stdout: &f.stdout, Stderr: &f.stderr}
	return f
}

func (f *us3CLI) call(want int, args ...string) (string, string) {
	f.t.Helper()
	f.stdout.Reset()
	f.stderr.Reset()
	if code := f.app.Run(append([]string{"--home", f.home}, args...)); code != want {
		f.t.Fatalf("hoopa %q exited %d, want %d\nstdout: %s\nstderr: %s", args, code, want, &f.stdout, &f.stderr)
	}
	return f.stdout.String(), f.stderr.String()
}

func (f *us3CLI) declareSubscriptions(names ...string) {
	f.t.Helper()
	base := filepath.Join(f.paths.ConfigDir, "subscriptions")
	if err := os.MkdirAll(base, 0o700); err != nil {
		f.t.Fatal(err)
	}
	for _, name := range names {
		us3Write(f.t, filepath.Join(base, name+".yaml"),
			"schema_version: v1\nname: "+name+"\nsource_type: file\nsource_path: /fixture/input.yaml\nfetch: {mode: direct}\n", 0o600)
	}
}

func (f *us3CLI) stateRoot() *store.Root {
	f.t.Helper()
	root, err := store.OpenRoot(f.paths.StateDir, true)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { root.Close() })
	return root
}

func us3JSON[T any](t *testing.T, output string) T {
	t.Helper()
	var payload struct {
		SchemaVersion string `json:"schema_version"`
		OK            bool   `json:"ok"`
		Data          T      `json:"data"`
	}
	if err := json.Unmarshal([]byte(output), &payload); err != nil || payload.SchemaVersion != "v1" || !payload.OK {
		t.Fatalf("invalid success envelope: %s, %v", output, err)
	}
	return payload.Data
}

func us3Read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func us3Write(t *testing.T, name, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func us3WriteJSON(t *testing.T, root *store.Root, file string, value any) {
	t.Helper()
	if err := root.WriteJSONAtomic(file, value); err != nil {
		t.Fatal(err)
	}
}

func (f *us3CLI) addFixtureRoute(t *testing.T) route.ResolvedRoute {
	t.Helper()
	wire := us3Read(t, "../../testdata/fixtures/v1/golden/env-resolve.json")
	resolved := us3JSON[route.ResolvedRoute](t, wire)
	args := []string{"route", "add", resolved.Route, "--type", "external", "--url", resolved.ProxyURL}
	for _, item := range resolved.NoProxyList[len(store.DefaultConfig().Env.DefaultNoProxy):] {
		args = append(args, "--no-proxy", item)
	}
	f.call(ExitOK, args...)
	got, stderr := f.call(ExitOK, "env", "resolve", resolved.Route, "--json")
	if got != wire || stderr != "" {
		t.Fatalf("env resolve wire = %s\nwant: %s\nstderr: %s", got, wire, stderr)
	}
	return resolved
}

func TestUS3EnvAndRunRouteCRUD(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(ExitOK, "route", "default")
	f.call(ExitOK, "route", "list", "--json")
	if _, err := os.Stat(f.paths.ConfigDir); !os.IsNotExist(err) {
		t.Fatalf("cold read created a config directory: %v", err)
	}
	f.call(ExitUsage, "route", "add", "needs-type")
	f.call(ExitValidation, "route", "add", "invalid", "--type", "external", "--url", "http://proxy.invalid:80/path")
	f.call(ExitValidation, "route", "add", "invalid", "--type", "external", "--url", "http://proxy.invalid:80?key=value")
	secret := "synthetic-proxy-pass"
	scheme := "http://"
	_, stderr := f.call(ExitValidation, "route", "add", "invalid", "--type", "external",
		"--url", scheme+"test-user:"+secret+"@proxy.invalid:80")
	if strings.Contains(stderr, secret) {
		t.Fatalf("invalid URL leaked userinfo: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(f.paths.ConfigDir, store.ConfigFile)); !os.IsNotExist(err) {
		t.Fatalf("invalid add materialized config.yaml: %v", err)
	}

	f.addFixtureRoute(t)
	config := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	routes := filepath.Join(f.paths.ConfigDir, store.RoutesFile)
	for _, path := range []string{config, routes} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s permissions = %v, error = %v", path, info, err)
		}
	}
	f.call(ExitValidation, "route", "add", "a", "--type", "pinned", "--port", "10809", "--sub", "sub-a")
	f.call(ExitValidation, "route", "add", "pinned", "--type", "pinned", "--port", "10809", "--sub", "sub-a")
	f.declareSubscriptions("sub-a", "sub-b")
	f.call(ExitValidation, "route", "add", "pinned", "--type", "pinned", "--port", "19090", "--sub", "sub-a")
	f.call(ExitValidation, "route", "add", "pinned", "--type", "pinned", "--port", "10809", "--bind", "127.0.0.2", "--sub", "sub-a")
	f.call(ExitValidation, "route", "add", "pinned", "--type", "pinned", "--port", "10809", "--sub", "sub-a", "--node", "sub-b::US")
	f.call(ExitOK, "route", "add", "pinned", "--type", "pinned", "--port", "10809", "--bind", "::1",
		"--sub", "sub-a", "--sub", "sub-b", "--include", "US", "--include", "JP", "--exclude", "expired",
		"--node", "sub-b::JP", "--empty-policy", "reject", "--no-proxy", "site-a.test", "--desc", "Pinned fixture")
	f.call(ExitValidation, "route", "add", "clash", "--type", "rule-routed", "--port", "10809", "--sub", "sub-a")
	f.call(ExitOK, "route", "add", "split", "--type", "rule-routed", "--port", "10819", "--sub", "sub-a")

	before := us3Read(t, routes)
	f.call(ExitUsage, "route", "update", "pinned", "--type", "rule-routed")
	f.call(ExitUsage, "route", "update", "pinned", "--name", "other")
	f.call(ExitUsage, "route", "update", "pinned", "--clear-include", "--include", "JP")
	if us3Read(t, routes) != before {
		t.Fatal("rejected updates changed routes.yaml")
	}
	f.call(ExitOK, "route", "update", "pinned", "--type", "pinned", "--sub", "sub-b",
		"--include", "CA", "--node", "sub-b::CA", "--no-proxy", "site-b.test", "--no-proxy", "site-c.test")
	out, _ := f.call(ExitOK, "route", "show", "pinned", "--json")
	shown := us3JSON[struct {
		Route  route.Route
		Status string
	}](t, out)
	if shown.Status != "unpublished" || shown.Route.ListenHost != "::1" || shown.Route.EmptyPolicy != "reject" ||
		!slices.Equal(shown.Route.Subscriptions, []string{"sub-b"}) || !slices.Equal(shown.Route.Filter.Include, []string{"CA"}) ||
		!slices.Equal(shown.Route.Filter.Exclude, []string{"expired"}) || !slices.Equal(shown.Route.Filter.Nodes, []string{"sub-b::CA"}) ||
		!slices.Equal(shown.Route.NoProxy, []string{"site-b.test", "site-c.test"}) {
		t.Fatalf("updated route show: %s", out)
	}
	f.call(ExitOK, "route", "update", "pinned", "--clear-include", "--clear-exclude", "--clear-nodes", "--clear-no-proxy")
	out, _ = f.call(ExitOK, "route", "show", "pinned", "--json")
	cleared := us3JSON[map[string]json.RawMessage](t, out)["route"]
	for _, field := range []string{`"include"`, `"exclude"`, `"nodes"`, `"no_proxy"`} {
		if strings.Contains(string(cleared), field) {
			t.Errorf("clear did not remove %s: %s", field, cleared)
		}
	}

	root := f.stateRoot()
	state := store.RuntimeState{ConfigDir: f.paths.ConfigDir, Generation: 1, CoreHealth: "healthy", Routes: map[string]store.ActiveRouteState{
		"pinned": {Type: "pinned", Status: "available", ListenHost: "::1", ListenPort: 28089, ProxyURL: "http://[::1]:28089"},
		"split":  {Type: "rule-routed", Status: "unavailable", ListenHost: "127.0.0.1", ListenPort: 28090, ProxyURL: "http://127.0.0.1:28090", Reason: "listener_missing"},
	}}
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	out, _ = f.call(ExitOK, "route", "list", "--json")
	list := us3JSON[struct{ Routes []routeListing }](t, out)
	if len(list.Routes) != 3 || list.Routes[0].Status != "available" || list.Routes[1].Status != "available" ||
		list.Routes[1].ProxyURL != "http://[::1]:28089" || list.Routes[2].Status != "unavailable" || list.Routes[2].Reason != "listener_missing" {
		t.Fatalf("route list after publication: %s", out)
	}
	us3WriteJSON(t, root, "selections.json", map[string]any{"schema_version": "v1", "routes": map[string]persistedSelection{
		"pinned": {DesiredNode: "sub-b::CA", EffectiveNode: "sub-b::JP", FallbackActive: true, UpdatedAt: "2026-12-01T00:00:00Z"},
	}})
	out, _ = f.call(ExitOK, "route", "show", "pinned", "--json")
	if !strings.Contains(out, `"proxy_url":"http://[::1]:28089"`) || !strings.Contains(out, `"effective_node":"sub-b::JP"`) ||
		!strings.Contains(out, `"fallback_active":true`) || !strings.Contains(out, `"listen_port":10809`) {
		t.Fatalf("route show did not distinguish declared port, published endpoint and selection: %s", out)
	}

	f.call(ExitRouteUnavailable, "route", "default", "set", "missing")
	f.call(ExitOK, "route", "default", "set", "a")
	out, _ = f.call(ExitOK, "route", "default")
	if out != "a\n" {
		t.Fatalf("default = %s", out)
	}
	f.call(ExitOK, "route", "default", "clear")
	f.call(ExitOK, "route", "default", "set", "a")
	out, _ = f.call(ExitOK, "route", "remove", "a")
	if !strings.Contains(out, `cleared default route "a"`) {
		t.Fatalf("missing default-clear notice: %s", out)
	}
	f.call(ExitRouteUnavailable, "route", "show", "a")
	if _, err := os.Stat(filepath.Join(f.paths.ConfigDir, ".config-tx.json")); !os.IsNotExist(err) {
		t.Fatalf("config transaction was left behind: %v", err)
	}
	f.call(ExitOK, "route", "remove", "pinned")
	f.call(ExitRouteUnavailable, "route", "show", "pinned")
	if _, exists := state.Routes["pinned"]; !exists || !strings.Contains(us3Read(t, filepath.Join(f.paths.StateDir, store.RuntimeStateFile)), `"pinned":`) {
		t.Fatal("declared route removal touched its published listener")
	}
}

func TestUS3EnvAndRunOverlayAndReservation(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(ExitOK, "route", "add", "removed", "--type", "external", "--url", "http://proxy.invalid:80")
	f.call(ExitOK, "route", "add", "kept", "--type", "external", "--url", "https://proxy.invalid:443")
	config := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	f.call(ExitOK, "route", "default", "set", "removed") // Materializes config.yaml if only routes.yaml exists.
	intent := filepath.Join(f.paths.ConfigDir, ".config-tx.json")
	us3Write(t, intent, `{"op":"remove_route_clear_default","route":"removed"}`, 0o600)
	originalConfig, originalRoutes := us3Read(t, config), us3Read(t, filepath.Join(f.paths.ConfigDir, store.RoutesFile))

	out, _ := f.call(ExitOK, "route", "list", "--json")
	if strings.Contains(out, "removed") || !strings.Contains(out, "kept") {
		t.Fatalf("route list ignored the overlay: %s", out)
	}
	out, _ = f.call(ExitOK, "route", "default", "show", "--json")
	if us3JSON[map[string]string](t, out)["default_route"] != "" {
		t.Fatalf("default show ignored the overlay: %s", out)
	}
	f.call(ExitRouteUnavailable, "route", "show", "removed")
	f.call(ExitRouteUnavailable, "env", "resolve", "removed")
	_, stderr := f.call(ExitRouteUnavailable, "env", "resolve")
	if !strings.Contains(stderr, "Available routes: kept") {
		t.Fatalf("missing available routes: %s", stderr)
	}
	if us3Read(t, config) != originalConfig || us3Read(t, filepath.Join(f.paths.ConfigDir, store.RoutesFile)) != originalRoutes {
		t.Fatal("read-only overlay changed config files")
	}
	if _, err := os.Stat(intent); err != nil {
		t.Fatalf("read-only overlay removed intent: %v", err)
	}

	f.call(ExitOK, "route", "update", "kept", "--desc", "updates replay")
	if _, err := os.Stat(intent); !os.IsNotExist(err) {
		t.Fatalf("exclusive update did not replay intent: %v", err)
	}
	root := f.stateRoot()
	tx := store.ApplyTransaction{TxID: "handoff", CandidateRouteNames: []string{"reserved"}}
	us3WriteJSON(t, root, store.ApplyTxFile, tx)
	us3WriteJSON(t, root, store.RuntimeStateFile, store.RuntimeState{ConfigDir: f.paths.ConfigDir, CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{"reserved": {
			Type: "pinned", Status: "available", ListenHost: "::1", ListenPort: 20000, ProxyURL: "http://[::1]:20000",
		}},
	})
	args := []string{"route", "add", "reserved", "--type", "external", "--url", "http://proxy.invalid:10080"}
	_, stderr = f.call(ExitValidation, args...)
	if !strings.Contains(stderr, "in-flight") {
		t.Fatalf("committed state took precedence over the in-flight reservation: %s", stderr)
	}
	if err := root.RemoveFile(store.ApplyTxFile); err != nil {
		t.Fatal(err)
	}
	_, stderr = f.call(ExitValidation, args...)
	if !strings.Contains(stderr, "published") {
		t.Fatalf("name reservation lost after WAL removal: %s", stderr)
	}
}

func TestUS3RouteListRedactsMultipleURLs(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	secret := "synthetic-" + "route-description"
	second := "https://" + "fixture:" + secret + "@two.invalid:8443/path"
	const endpoint = "https://two.invalid:8443/path"
	cases := []struct{ name, description, want string }{
		{"fields", "primary=https://one.invalid/path,backup=" + second, "primary=https://one.invalid/path,backup=" + endpoint},
		{"indexed", "endpoints[0]=https://one.invalid/path,endpoints[1]=" + second, "endpoints[0]=https://one.invalid/path,endpoints[1]=" + endpoint},
		{"query", "https://one.invalid/p?q=1," + second, "https://one.invalid/p"},
		{"quoted", "['https://one.invalid/p?q=1','" + second + "']", "['https://one.invalid/p','" + endpoint + "']"},
	}
	for _, tc := range cases {
		f.call(ExitOK, "route", "add", tc.name, "--type", "external", "--url", "http://proxy.invalid:80", "--desc", tc.description)
	}
	plain, _ := f.call(ExitOK, "route", "list")
	wire, _ := f.call(ExitOK, "route", "list", "--json")
	list := us3JSON[struct{ Routes []routeListing }](t, wire)
	if strings.Contains(plain, secret) || strings.Contains(wire, secret) || len(list.Routes) != len(cases) {
		t.Fatal("route list leaked credentials or lost a route")
	}
	for i, tc := range cases {
		if !strings.Contains(plain, tc.name+"\texternal\tavailable\thttp://proxy.invalid:80\t"+tc.want+"\n") ||
			list.Routes[i].Name != tc.name || list.Routes[i].Description != tc.want {
			t.Fatalf("unexpected %s description in route list: %s\n%s", tc.name, plain, wire)
		}
	}
}

func TestUS3RouteRejectsReaddingPublishedName(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.declareSubscriptions("feed")
	f.call(ExitOK, "route", "add", "foo", "--type", "pinned", "--port", "28101", "--sub", "feed")
	root := f.stateRoot()
	state := store.RuntimeState{ConfigDir: f.paths.ConfigDir, CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{"foo": {
			Type: "pinned", Status: "available", ListenHost: "127.0.0.1", ListenPort: 28101, ProxyURL: "http://127.0.0.1:28101",
		}},
	}
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	published := us3Read(t, filepath.Join(f.paths.StateDir, store.RuntimeStateFile))
	f.call(ExitOK, "route", "update", "foo", "--port", "28102")
	f.call(ExitOK, "route", "remove", "foo")
	_, stderr := f.call(ExitValidation, "route", "add", "foo", "--type", "pinned", "--port", "28102", "--sub", "feed")
	if !strings.Contains(stderr, "reserved by a published pinned route") {
		t.Fatalf("missing published reservation error: %s", stderr)
	}
	f.call(ExitRouteUnavailable, "env", "resolve", "foo")
	if got := us3Read(t, filepath.Join(f.paths.StateDir, store.RuntimeStateFile)); got != published {
		t.Fatal("route removal touched the published state")
	}
	state.Routes = nil
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	f.call(ExitOK, "route", "add", "foo", "--type", "pinned", "--port", "28102", "--sub", "feed")
}

func TestUS3RouteViewsHonorExternalReservations(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(ExitOK, "route", "add", "contested", "--type", "external", "--url", "http://proxy.invalid:80")
	root := f.stateRoot()
	us3WriteJSON(t, root, store.RuntimeStateFile, store.RuntimeState{ConfigDir: f.paths.ConfigDir, CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{"contested": {
			Type: "pinned", Status: "available", ListenHost: "::1", ListenPort: 28101, ProxyURL: "http://[::1]:28101",
		}},
	})
	for _, reason := range []string{"apply_in_progress", "route_type_conflict"} {
		if reason == "apply_in_progress" {
			us3WriteJSON(t, root, store.ApplyTxFile, store.ApplyTransaction{TxID: "handoff", CandidateRouteNames: []string{"contested"}})
		} else if err := root.RemoveFile(store.ApplyTxFile); err != nil {
			t.Fatal(err)
		}
		plain, _ := f.call(ExitOK, "route", "list")
		wire, _ := f.call(ExitOK, "route", "list", "--json")
		listed := us3JSON[struct{ Routes []routeListing }](t, wire).Routes
		wire, _ = f.call(ExitOK, "route", "show", "contested", "--json")
		shown := us3JSON[routeListing](t, wire)
		if len(listed) != 1 || listed[0].Status != "unavailable" || listed[0].Reason != reason || listed[0].ProxyURL != "" ||
			shown.Status != "unavailable" || shown.Reason != reason || shown.ProxyURL != "" ||
			!strings.Contains(plain, "contested\texternal\tunavailable\t\t") {
			t.Fatalf("route views differ from %s: %s\n%+v\n%+v", reason, plain, listed, shown)
		}
	}
}

func TestUS3RouteValidatesSubscriptionDeclaration(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.declareSubscriptions("feed")
	file := filepath.Join(f.paths.ConfigDir, "subscriptions", "feed.yaml")
	valid := us3Read(t, file)
	for _, tc := range []struct{ name, data string }{
		{"empty", ""},
		{"malformed", "fetch: ["},
		{"unknown field", valid + "unknown: value\n"},
		{"unknown fetch field", strings.Replace(valid, "{mode: direct}", "{typo: direct}", 1)},
		{"schema", strings.Replace(valid, "v1", "v2", 1)},
		{"name", strings.Replace(valid, "name: feed", "name: other", 1)},
		{"source type", strings.Replace(valid, "source_type: file", "source_type: inline", 1)},
		{"source path", strings.Replace(valid, "/fixture/input.yaml", "''", 1)},
		{"relative source path", strings.Replace(valid, "/fixture/input.yaml", "relative/input.yaml", 1)},
		{"fetch mode", strings.Replace(valid, "mode: direct", "mode: automatic", 1)},
		{"missing fetch route", strings.Replace(valid, "mode: direct", "mode: route", 1)},
		{"invalid fetch route", strings.Replace(valid, "mode: direct", "mode: route, route: ../wrong", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			us3Write(t, file, tc.data, 0o600)
			_, stderr := f.call(ExitValidation, "route", "add", "managed", "--type", "pinned", "--port", "28101", "--sub", "feed")
			if !strings.Contains(stderr, `subscription "feed"`) {
				t.Fatalf("missing invalid subscription context: %s", stderr)
			}
		})
	}
	us3Write(t, file, strings.Replace(valid, "mode: direct", "mode: route, route: other", 1), 0o600)
	f.call(ExitOK, "route", "add", "managed", "--type", "pinned", "--port", "28101", "--sub", "feed")
	us3Write(t, file, "", 0o600)
	f.call(ExitValidation, "route", "update", "managed", "--desc", "still requires a valid declaration")
}

func TestUS3RouteUsesVerifiedDaemonListen(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.declareSubscriptions("feed")
	rt, err := store.OpenRoot(f.paths.RuntimeDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	bootID, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	starttime, err := platform.ProcessStarttime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := platform.ProcessExeIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	const listen = "127.0.0.1:28101"
	discovery := map[string]any{
		"schema_version": "v1", "api_version": "v1", "config_dir": f.paths.ConfigDir, "state_dir": f.paths.StateDir,
		"pid": os.Getpid(), "listen": listen,
		"uid": os.Geteuid(), "exe_dev": dev, "exe_ino": ino, "token": strings.Repeat("a", 64),
	}
	bootField, startField := "boot_id", "starttime"
	if runtime.GOOS == "darwin" {
		discovery["platform"] = "darwin"
		bootField, startField = "boot_session", "start_time"
	}
	discovery[bootField] = bootID
	discovery[startField] = starttime
	us3WriteJSON(t, rt, store.DaemonDiscoveryFile, discovery)
	if got, err := EffectiveDaemonListen(f.paths); err != nil || got != listen {
		t.Fatalf("live process identity did not verify discovery: %q, %v", got, err)
	}
	_, stderr := f.call(ExitValidation, "route", "add", "managed", "--type", "pinned", "--port", "28101", "--sub", "feed")
	if !strings.Contains(stderr, `shares listen port 28101 with "daemon"`) {
		t.Fatalf("daemon override did not reserve its port: %s", stderr)
	}
	f.call(ExitOK, "route", "add", "configured", "--type", "pinned", "--port", "17890", "--sub", "feed")
	f.call(ExitOK, "route", "remove", "configured")
	discovery["config_dir"] = filepath.Join(f.home, "other-config")
	us3WriteJSON(t, rt, store.DaemonDiscoveryFile, discovery)
	f.call(ExitValidation, "route", "add", "managed", "--type", "pinned", "--port", "28101", "--sub", "feed")
	discovery["config_dir"] = f.paths.ConfigDir
	for _, tc := range []struct {
		field string
		value any
	}{
		{bootField, "previous-boot"},
		{startField, starttime + 1},
		{"pid", 2147483647},
	} {
		original := discovery[tc.field]
		discovery[tc.field] = tc.value
		us3WriteJSON(t, rt, store.DaemonDiscoveryFile, discovery)
		if got, err := EffectiveDaemonListen(f.paths); err != nil || got != "" {
			t.Errorf("stale daemon %s did not fall back: %q, %v", tc.field, got, err)
		}
		discovery[tc.field] = original
	}
	f.call(ExitOK, "route", "add", "managed", "--type", "pinned", "--port", "28101", "--sub", "feed")
	f.call(ExitValidation, "route", "add", "configured", "--type", "pinned", "--port", "17890", "--sub", "feed")
}

func TestUS3RouteShowValidatesSelectionEntries(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(ExitOK, "route", "add", "a", "--type", "external", "--url", "http://proxy.invalid:80")
	root := f.stateRoot()
	const valid = `{"desired_node":"","effective_node":"","fallback_active":false,"updated_at":"2026-12-01T00:00:00Z"}`
	write := func(name, entry string) {
		us3WriteJSON(t, root, "selections.json", map[string]any{
			"schema_version": "v1", "routes": map[string]json.RawMessage{name: json.RawMessage(entry)},
		})
	}
	for _, tc := range []struct{ name, entry string }{
		{"null entry", "null"},
		{"missing desired_node", strings.Replace(valid, `"desired_node":"",`, "", 1)},
		{"missing effective_node", strings.Replace(valid, `"effective_node":"",`, "", 1)},
		{"missing fallback_active", strings.Replace(valid, `"fallback_active":false,`, "", 1)},
		{"null fallback_active", strings.Replace(valid, "false", "null", 1)},
		{"empty timestamp", strings.Replace(valid, "2026-12-01T00:00:00Z", "", 1)},
		{"invalid timestamp", strings.Replace(valid, "2026-12-01T00:00:00Z", "2026-12-01", 1)},
		{"unnamespaced desired_node", strings.Replace(valid, `"desired_node":""`, `"desired_node":"DIRECT"`, 1)},
		{"unnamespaced effective_node", strings.Replace(valid, `"effective_node":""`, `"effective_node":"HK-01"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write("a", tc.entry)
			f.call(ExitValidation, "route", "show", "a")
		})
	}
	write("other", "null")
	f.call(ExitValidation, "route", "show", "a", "--json")
	write("a", valid)
	out, _ := f.call(ExitOK, "route", "show", "a", "--json")
	shown := us3JSON[struct{ Selection *persistedSelection }](t, out)
	if shown.Selection == nil || *shown.Selection != (persistedSelection{UpdatedAt: "2026-12-01T00:00:00Z"}) {
		t.Fatalf("valid selection with empty nodes was lost: %s", out)
	}
}

type us3WriterFunc func([]byte) (int, error)

func (f us3WriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestUS3RouteReleasesConfigLockBeforeOutput(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	writes := 0
	f.app.Stdout = us3WriterFunc(func(p []byte) (int, error) {
		lock, err := os.Open(filepath.Join(f.paths.ConfigDir, ".config.lock"))
		if err != nil {
			return 0, err
		}
		defer lock.Close()
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return 0, fmt.Errorf("stdout written while config is locked: %w", err)
		}
		writes++
		return len(p), nil
	})
	for _, jsonMode := range []bool{false, true} {
		for _, args := range [][]string{
			{"add", "a", "--type", "external", "--url", "http://proxy.invalid:80"},
			{"list"}, {"show", "a"}, {"update", "a", "--desc", "changed"},
			{"default", "set", "a"}, {"default", "show"}, {"remove", "a"}, {"default", "clear"},
		} {
			argv := append([]string{"route"}, args...)
			if jsonMode {
				argv = append(argv, "--json")
			}
			before := writes
			f.call(ExitOK, argv...)
			if writes == before {
				t.Fatalf("route %v produced no output", args)
			}
		}
	}
}

func TestUS3EnvAndRunRouteRemoveWaitsForSharedSubRetireLock(t *testing.T) {
	for _, scenario := range []string{"non_default", "default"} {
		t.Run(scenario, func(t *testing.T) {
			f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
			f.call(ExitOK, "route", "add", "edge", "--type", "external", "--url", "http://proxy.invalid:80")
			if scenario == "default" {
				f.call(ExitOK, "route", "default", "set", "edge")
			}
			routes := filepath.Join(f.paths.ConfigDir, store.RoutesFile)
			before := us3Read(t, routes)
			retireLock, err := f.paths.LockSubRetireContext(t.Context(), false)
			if err != nil {
				t.Fatal(err)
			}
			defer retireLock.Close()

			started := make(chan struct{})
			done := make(chan int, 1)
			go func() {
				close(started)
				done <- f.app.Run([]string{"--home", f.home, "route", "remove", "edge"})
			}()
			<-started
			select {
			case code := <-done:
				t.Fatalf("route remove exited %d while the shared retirement lock was held", code)
			case <-time.After(100 * time.Millisecond):
			}
			if us3Read(t, routes) != before {
				t.Error("route remove changed routes.yaml while the shared retirement lock was held")
			}
			if err := retireLock.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case code := <-done:
				if code != ExitOK {
					t.Fatalf("route remove exited %d after lock release: %s", code, &f.stderr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("route remove did not finish after the shared retirement lock was released")
			}
			f.call(ExitRouteUnavailable, "route", "show", "edge")
		})
	}
}

type us3Liveness func(string, uint16) (bool, error)

func (f us3Liveness) OwnsListener(host string, port uint16) (bool, error) { return f(host, port) }

func TestUnitCLIManagedRunRechecksLiveTaint(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.declareSubscriptions("sub-a")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	dryRunMust(t, err)
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	f.call(ExitOK, "route", "add", "managed", "--type", "pinned", "--port", strconv.Itoa(int(addr.Port())), "--sub", "sub-a")
	root := f.stateRoot()
	bootID, err := platform.BootID()
	dryRunMust(t, err)
	pid := os.Getpid()
	start, err := platform.ProcessStarttime(pid)
	dryRunMust(t, err)
	dev, ino, err := platform.ProcessExeIdentity(pid)
	dryRunMust(t, err)
	id := route.NativeCoreIdentity(pid, bootID, start)
	us3WriteJSON(t, root, "core.json", platform.NativeProcessIdentity(pid, os.Geteuid(), bootID, start, dev, ino))
	state := store.RuntimeState{ConfigDir: f.paths.ConfigDir, Generation: 7, CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{
			"managed": {Type: "pinned", Status: "available", ListenHost: addr.Addr().String(), ListenPort: addr.Port(), ProxyURL: "http://" + addr.String()},
		}}
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	var listenerChecks, taintChecks, execCalls int
	f.app.LocalCoreLiveness = us3Liveness(func(host string, port uint16) (bool, error) {
		listenerChecks++
		taint, err := route.ReadSelectorTaint(root)
		if err != nil || taint != nil {
			t.Fatalf("first taint check did not see a clean route: %+v, %v", taint, err)
		}
		owned, err := (platform.LocalCoreLiveness{State: root}).OwnsListener(host, port)
		if err != nil || !owned {
			t.Fatalf("fixture PID did not own the route listener: %t, %v", owned, err)
		}
		us3WriteJSON(t, root, route.SelectorTaintFile, route.SelectorTaint{CoreIdentity: id, TaintedGroups: []string{"hoopa-route::managed"}})
		return true, nil
	})
	f.app.TaintAlive = func(got route.CoreIdentity) (bool, error) {
		taintChecks++
		if got != id {
			t.Fatalf("CLI sampled the wrong PID identity: %+v", got)
		}
		return platform.TaintAlive(got)
	}
	f.app.Exec = func([]string, []string) error { execCalls++; return nil }
	out, _ := f.call(ExitRouteUnavailable, "--json", "run", "managed", "--", "/bin/true")
	var reply envelope
	dryRunMust(t, json.Unmarshal([]byte(out), &reply))
	after, err := store.ReadRuntimeState(root, f.paths.ConfigDir)
	dryRunMust(t, err)
	if reply.Error == nil || reply.Error.Details["reason"] != "selector_write_unconfirmed" ||
		listenerChecks != 1 || taintChecks != 1 || execCalls != 0 || after.Generation != state.Generation {
		t.Fatalf("stable-generation taint race returned %s with %d listener checks, %d taint checks and %d child execs at generation %d",
			out, listenerChecks, taintChecks, execCalls, after.Generation)
	}
}

func TestUS3EnvAndRunManagedGuards(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.declareSubscriptions("sub-a")
	f.call(ExitOK, "route", "add", "managed", "--type", "pinned", "--port", "10809", "--sub", "sub-a",
		"--no-proxy", "desired.test")
	f.call(ExitOK, "route", "add", "external", "--type", "external", "--url", "http://127.0.0.1:1080")
	f.call(ExitOK, "route", "default", "set", "managed")
	var calls int
	var argv, environment []string
	f.app.Exec = func(args, env []string) error {
		calls++
		argv, environment = args, env
		return nil
	}
	for _, args := range [][]string{{"run", "managed"}, {"run", "managed", "true"}, {"run", "managed", "--"}, {"run", "--", "/bin/true"}} {
		f.call(ExitUsage, args...)
	}
	blocked := func(reason string) {
		t.Helper()
		out, _ := f.call(ExitRouteUnavailable, "run", "managed", "--", "/bin/true", "--json")
		if out != "" || calls != 0 {
			t.Fatalf("unavailable route invoked child %d times or polluted stdout: %q", calls, out)
		}
		out, _ = f.call(ExitRouteUnavailable, "env", "resolve", "--json")
		var failure envelope
		if err := json.Unmarshal([]byte(out), &failure); err != nil || failure.OK || failure.Error == nil ||
			failure.Error.Details["reason"] != reason || !strings.Contains(out, `"available_routes":["external"]`) {
			t.Fatalf("resolve failure = %s, want %q", out, reason)
		}
	}
	blocked("unpublished")
	root := f.stateRoot()
	active := store.ActiveRouteState{Type: "pinned", Status: "unavailable", ListenHost: "::1", ListenPort: 28089,
		ProxyURL: "http://[::1]:28089", NoProxy: []string{"published.test"}, Reason: "listener_missing"}
	state := store.RuntimeState{ConfigDir: f.paths.ConfigDir, Generation: 3, CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{"managed": active}}
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	blocked("listener_missing")
	active.Status, active.Reason = "available", ""
	state.Routes["managed"] = active
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	blocked("identity_unverified")
	f.app.LocalCoreLiveness = us3Liveness(func(string, uint16) (bool, error) { return false, nil })
	blocked("listener_missing")

	f.app.LocalCoreLiveness = us3Liveness(func(host string, port uint16) (bool, error) {
		if host != "::1" || port != 28089 {
			t.Fatalf("checked liveness on wrong endpoint %s:%d", host, port)
		}
		return true, nil
	})
	us3WriteJSON(t, root, store.ApplyTxFile, store.ApplyTransaction{TxID: "apply", AffectedRoutes: []string{"managed"}})
	blocked("apply_in_progress")
	if err := root.RemoveFile(store.ApplyTxFile); err != nil {
		t.Fatal(err)
	}

	core := route.NativeCoreIdentity(33, "test-boot", 51)
	us3WriteJSON(t, root, "core.json", core)
	us3WriteJSON(t, root, "selector-taint.json", route.SelectorTaint{CoreIdentity: core, TaintedGroups: []string{"hoopa-route::managed"}})
	f.app.TaintAlive = func(id route.CoreIdentity) (bool, error) {
		if id != core {
			t.Fatalf("taint liveness checked wrong identity: %+v", id)
		}
		return true, nil
	}
	blocked("selector_write_unconfirmed")
	f.app.TaintAlive = func(route.CoreIdentity) (bool, error) { return false, nil }
	out, _ := f.call(ExitOK, "env", "resolve", "--json")
	resolved := us3JSON[route.ResolvedRoute](t, out)
	if resolved.Route != "managed" || resolved.ProxyURL != active.ProxyURL || !slices.Equal(resolved.NoProxyList, active.NoProxy) {
		t.Fatalf("resolved unpublished desired fields: %s", out)
	}
	t.Setenv("HOOPA_ROUTE", "external")
	t.Setenv("HOOPA_TEST_UNRELATED", "preserved")
	out, stderr := f.call(ExitOK, "run", "managed", "--json", "--", "/bin/true", "", "two words", "--json")
	if calls != 1 || out != "" || stderr != "" || !slices.Equal(argv, []string{"/bin/true", "", "two words", "--json"}) ||
		!slices.Contains(environment, "HOOPA_ROUTE=managed") || !slices.Contains(environment, "NO_PROXY=published.test") ||
		!slices.Contains(environment, "HOOPA_TEST_UNRELATED=preserved") || os.Getenv("HOOPA_ROUTE") != "external" {
		t.Fatalf("run hook: calls=%d, argv=%q, out=%q, err=%q", calls, argv, out, stderr)
	}

	active.NoProxy = nil
	state.Routes["managed"] = active
	us3WriteJSON(t, root, store.RuntimeStateFile, state)
	out, _ = f.call(ExitOK, "env", "resolve", "--json")
	resolved = us3JSON[route.ResolvedRoute](t, out)
	if resolved.NoProxy != "" || resolved.NoProxyList == nil || len(resolved.NoProxyList) != 0 {
		t.Fatalf("empty no_proxy fields: %s", out)
	}

	reads := 0
	f.app.LocalCoreLiveness = us3Liveness(func(string, uint16) (bool, error) {
		reads++
		state.Generation++
		us3WriteJSON(t, root, store.RuntimeStateFile, state)
		return true, nil
	})
	f.call(ExitRouteUnavailable, "env", "resolve")
	if reads != 3 {
		t.Fatalf("generation drift used %d liveness checks, want 3", reads)
	}
}

func us3BuildHoopa(t *testing.T) string {
	t.Helper()
	dir := canonicalTempDir(t)
	binary := filepath.Join(dir, "hoopa user's ‘’‚‛ bin")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=vendor", "-o", binary, "./cmd/hoopa")
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOMODCACHE="+filepath.Join(dir, "mod"), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build hoopa: %v\n%s", err, out)
	}
	return binary
}

func us3Process(t *testing.T, dir, command string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "XDG_CONFIG_HOME=" + filepath.Join(dir, "xdg-config"),
		"XDG_STATE_HOME=" + filepath.Join(dir, "xdg-state"), "XDG_CACHE_HOME=" + filepath.Join(dir, "xdg-cache"),
		"XDG_RUNTIME_DIR=" + filepath.Join(dir, "xdg-runtime"), "DOTNET_CLI_HOME=" + dir,
		"POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off",
	}
	return cmd
}

func us3RunProcess(t *testing.T, cmd *exec.Cmd, want int) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want {
		t.Fatalf("%q exited %v, want %d\nstdout: %s\nstderr: %s", cmd.Args, err, want, &stdout, &stderr)
	}
	return stdout.String(), stderr.String()
}

func TestUS3EnvAndRunNative(t *testing.T) {
	binary := us3BuildHoopa(t)
	t.Run("RawHelp", func(t *testing.T) { us3RawHelp(t, binary) })
	for _, shell := range []string{"bash", "zsh", "fish", "pwsh"} {
		var executable string
		switch shell {
		case "bash", "zsh":
			if found, err := exec.LookPath(shell); err == nil {
				executable, err = filepath.Abs(found)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				executable = "/bin/" + shell
			}
		default:
			found, err := exec.LookPath(shell)
			if err != nil {
				t.Logf("%s is absent from PATH; checked its generated script in TestUS3EnvAndRunInitGoldens", shell)
				continue
			}
			executable, err = filepath.Abs(found)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, mode := range []string{"FlagHome", "EnvHome"} {
			t.Run(shell+"/"+mode, func(t *testing.T) { us3NativeShell(t, binary, shell, executable, mode) })
		}
		if shell == "bash" || shell == "zsh" {
			t.Run(shell+"/Preflight", func(t *testing.T) { us3ProxyPreflight(t, binary, shell, executable) })
		} else if shell == "pwsh" {
			t.Run("pwsh/EmptyNoProxy", func(t *testing.T) { us3PwshEmptyNoProxy(t, binary, executable) })
		}
	}
	t.Run("Passthrough", func(t *testing.T) { us3RunPassthrough(t, binary) })
	t.Run("LocalProxy", func(t *testing.T) { us3RunProxy(t, binary) })
	t.Run("Signal", func(t *testing.T) { us3RunSignal(t, binary) })
}

func us3RawHelp(t *testing.T, binary string) {
	cwd := canonicalTempDir(t)
	home := "home with an apostrophe's"
	for _, mode := range []string{"xdg", "flag", "env"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"env", "on"}
			if mode == "flag" {
				args = append(args, "--home", home)
			}
			cmd := us3Process(t, cwd, binary, args...)
			pin := envfmt.Invocation{Executable: binary}
			if mode != "xdg" {
				pin.Home = filepath.Join(cwd, home)
			}
			if mode == "env" {
				cmd.Env = append(cmd.Env, "HOOPA_HOME="+home)
			}
			out, stderr := us3RunProcess(t, cmd, ExitUsage)
			if out != "" || strings.Contains(stderr, "--home") != (mode != "xdg") {
				t.Fatalf("raw env help = %q, %q", out, stderr)
			}
			for _, shell := range []string{"bash", "zsh", "fish", "pwsh"} {
				line := shell + ": " + envfmt.SetupCommand(shell, pin) + "\n"
				if !strings.Contains(stderr, line) {
					t.Errorf("raw env help missing %q in %q", line, stderr)
				}
			}
		})
	}
}

func us3NativeShell(t *testing.T, binary, shell, executable, mode string) {
	cwd := canonicalTempDir(t)
	home := "home with quote's"
	f := us3NewCLI(t, filepath.Join(cwd, home))
	a := f.addFixtureRoute(t)
	const bProxy = "https://127.0.0.1:28082"
	f.call(ExitOK, "route", "add", "b", "--type", "external", "--url", bProxy, "--desc", "Switch fixture")
	other := filepath.Join(cwd, "after cd")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}

	pin := envfmt.Invocation{Executable: binary}
	ambientHome := home
	if mode == "FlagHome" {
		pin.Home, ambientHome = home, "wrong home"
	}
	setup := envfmt.SetupCommand(shell, pin)
	childSetup := envfmt.SetupCommand(shell, envfmt.Invocation{Executable: binary, Home: f.home})
	scenario, child := us3ShellScripts(shell, setup, childSetup)
	scenarioFile := filepath.Join(cwd, "scenario")
	childFile := filepath.Join(cwd, "child")
	if shell == "pwsh" {
		scenarioFile += ".ps1"
		childFile += ".ps1"
	}
	us3Write(t, scenarioFile, scenario, 0o600)
	us3Write(t, childFile, child, 0o600)

	args := map[string][]string{
		"bash": {"--noprofile", "--norc", "-u"},
		"zsh":  {"-f", "-u"},
		"fish": {}, // Isolated XDG config with universal variables enabled.
		"pwsh": {"-NoProfile", "-NonInteractive", "-File"},
	}[shell]
	cmd := us3Process(t, cwd, executable, append(args, scenarioFile)...)
	cmd.Env = append(cmd.Env, "HOOPA_HOME="+ambientHome, "HOOPA_TEST_DIR="+cwd, "HOOPA_TEST_AFTER="+other,
		"HOOPA_TEST_PINNED_HOME="+f.home,
		"HOOPA_TEST_SHELL="+executable, "HOOPA_TEST_CHILD_SCRIPT="+childFile,
		"HOOPA_TEST_A_PROXY="+a.ProxyURL, "HOOPA_TEST_A_NO_PROXY="+a.NoProxy, "HOOPA_TEST_B_PROXY="+bProxy)
	if shell == "bash" || shell == "zsh" {
		cmd.Env = append(cmd.Env, "LC_ALL=C")
	} else if shell == "fish" {
		// Fish 3.x imports Unicode environment values as raw bytes without
		// a locale, then switches to UTF-8 before decoding command output.
		cmd.Env = append(cmd.Env, "LC_ALL=C.UTF-8")
	} else if shell == "pwsh" {
		cmd.Env = append(cmd.Env, "HTTPS_PROXY=") // Inherited empty value reaches PowerShell < 7.5.
	}
	out, stderr := us3RunProcess(t, cmd, 0)
	if out != "" || (shell != "pwsh" && stderr != "") {
		t.Fatalf("%s script polluted stdio: stdout %q stderr %q", shell, out, stderr)
	}
	for _, file := range []string{"no-default", "failed-switch"} {
		if text := us3Read(t, filepath.Join(cwd, file)); !strings.Contains(text, "Available routes: a, b") {
			t.Errorf("%s missing available routes: %s", file, text)
		}
	}
	for _, tc := range []struct {
		file, state, name, proxy, noProxy string
	}{
		{"inactive", "inactive", "", "", ""},
		{"active-a", "active", "a", a.ProxyURL, a.NoProxy},
		{"inherited-exec", "inherited", "a", "", ""},
		{"active-b", "active", "b", bProxy, strings.Join(store.DefaultConfig().Env.DefaultNoProxy, ",")},
		{"after-off", "inactive", "", "", ""},
	} {
		us3AssertStatus(t, cwd, tc.file, tc.state, tc.name, tc.proxy, tc.noProxy)
	}
	if shell == "bash" || shell == "zsh" {
		us3AssertStatus(t, cwd, "inherited-fork", "inherited", "a", "", "")
	}
	active := us3Read(t, filepath.Join(cwd, "active-plain"))
	if !strings.Contains(active, "state: active") || !strings.Contains(active, "route: a") || !strings.Contains(active, "proxy_url: "+a.ProxyURL) {
		t.Errorf("wrong text status: %s", active)
	}
	var acp struct {
		Command string
		Args    []string
	}
	if snippet := us3Read(t, filepath.Join(cwd, "acp.json")); json.Unmarshal([]byte(snippet), &acp) != nil ||
		acp.Command != binary || !slices.Equal(acp.Args, []string{"--home", f.home, "run", "a", "--", "<command>"}) {
		t.Errorf("unpinned exec snippet: %s", snippet)
	}
	t.Logf("native %s passed (%s)", shell, mode)
}

func us3ProxyPreflight(t *testing.T, binary, shell, executable string) {
	t.Helper()
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "home"))
	f.addFixtureRoute(t)
	f.call(ExitOK, "route", "add", "b", "--type", "external", "--url", "https://127.0.0.1:28082")
	setup := envfmt.SetupCommand(shell, envfmt.Invocation{Executable: binary, Home: f.home})
	args, inspect := []string{"--noprofile", "--norc", "-u"}, "declare -p"
	if shell == "zsh" {
		args, inspect = []string{"-f", "-u"}, "typeset -p"
	}
	script := filepath.Join(cwd, "preflight")
	us3Write(t, script, strings.NewReplacer("@INIT@", setup, "@INSPECT@", inspect).Replace(us3SHPreflight), 0o600)
	out, stderr := us3RunProcess(t, us3Process(t, cwd, executable, append(args, script)...), 0)
	if out != "" || stderr != "" {
		t.Fatalf("%s preflight polluted stdio: stdout %q stderr %q", shell, out, stderr)
	}
	for _, op := range []string{"on", "switch"} {
		for _, reason := range []string{"readonly", "function-local"} {
			diagnostic := us3Read(t, filepath.Join(cwd, op+"-"+reason))
			if !strings.Contains(diagnostic, reason) || !strings.Contains(diagnostic, "HTTP_PROXY") {
				t.Errorf("%s %s diagnostic = %q", op, reason, diagnostic)
			}
		}
	}
	if diagnostic := us3Read(t, filepath.Join(cwd, "readonly-route")); !strings.Contains(diagnostic, "readonly variable HOOPA_ROUTE") {
		t.Errorf("readonly HOOPA_ROUTE diagnostic = %q", diagnostic)
	}
}

func us3PwshEmptyNoProxy(t *testing.T, binary, executable string) {
	t.Helper()
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "O’Brien's home"))
	const noProxy = "a‘b’c‚d‛e'f"
	f.call(ExitOK, "route", "add", "normal", "--type", "external", "--url", "http://localhost:28080", "--no-proxy", noProxy)
	f.call(ExitOK, "route", "add", "empty", "--type", "external", "--url", "http://localhost:28082")
	lock, err := f.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	cfg := store.DefaultConfig()
	cfg.Env.DefaultNoProxy = []string{}
	if err := store.WriteConfig(lock.Root(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	snippet, _ := f.call(ExitOK, "env", "show", "normal", "--target", "pwsh")
	showPath := filepath.Join(cwd, "show.ps1")
	us3Write(t, showPath, snippet, 0o600)
	pin := envfmt.Invocation{Executable: binary, Home: f.home}
	setup := envfmt.SetupCommand("pwsh", pin)
	script := filepath.Join(cwd, "preflight.ps1")
	us3Write(t, script, setup+"\n"+us3PwshPreflight, 0o600)
	cmd := us3Process(t, cwd, executable, "-NoProfile", "-NonInteractive", "-File", script)
	cmd.Env = append(cmd.Env, "HOOPA_TEST_SHOW="+showPath, "HOOPA_TEST_NO_PROXY="+noProxy)
	out, stderr := us3RunProcess(t, cmd, 0)
	if out != "" || stderr != "" {
		t.Fatalf("PowerShell preflight polluted stdio: stdout %q stderr %q", out, stderr)
	}
}

const us3PwshPreflight = `$ErrorActionPreference = 'Stop'
function ProxySnapshot {
    $values = foreach ($name in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
        'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'HOOPA_ROUTE') {
        if (Test-Path -LiteralPath "Env:$name") {
            "$name=" + (Get-Item -LiteralPath "Env:$name").Value
        }
    }
    ConvertTo-Json -InputObject @($values) -Compress
}
$env:HTTPS_PROXY = 'parent baseline'
$before = ProxySnapshot
$legacy = $PSVersionTable.PSVersion -lt [version]'7.5'
if ($legacy) {
    hoopa env on empty 2>$null
    if ($? -or $LASTEXITCODE -ne 1 -or (ProxySnapshot) -cne $before -or $script:__hoopa_active) {
        throw 'Activation with an empty no_proxy changed the environment'
    }
}

hoopa env on normal
if ($LASTEXITCODE -ne 0 -or $env:NO_PROXY -cne $env:HOOPA_TEST_NO_PROXY) { throw 'Activation failed' }
$beforeSwitch = ProxySnapshot
$baseline = $script:__hoopa_baseline
if ($legacy) {
    hoopa env switch empty 2>$null
    if ($? -or $LASTEXITCODE -ne 1 -or (ProxySnapshot) -cne $beforeSwitch -or
        -not [object]::ReferenceEquals($baseline, $script:__hoopa_baseline)) {
        throw 'Switching to an empty no_proxy changed the environment'
    }
} else {
    hoopa env switch empty
    if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'empty' -or $env:NO_PROXY -cne '' -or $env:no_proxy -cne '') {
        throw 'PowerShell 7.5 did not preserve empty no_proxy values'
    }
}
hoopa env off
if ((ProxySnapshot) -cne $before) { throw 'Failed to restore baseline' }

. $env:HOOPA_TEST_SHOW
if ($env:NO_PROXY -cne $env:HOOPA_TEST_NO_PROXY -or $env:no_proxy -cne $env:HOOPA_TEST_NO_PROXY) {
    throw 'PowerShell show snippet changed the typographic quotes'
}
`

func us3AssertStatus(t *testing.T, cwd, file, state, name, proxy, noProxy string) {
	t.Helper()
	text := us3Read(t, filepath.Join(cwd, file))
	data := us3JSON[map[string]string](t, text)
	if data["state"] != state || data["route"] != name || data["proxy_url"] != proxy || data["no_proxy"] != noProxy {
		t.Errorf("%s status = %s, want state %q, route %q, proxy %q, no_proxy %q", file, text, state, name, proxy, noProxy)
	}
	if state == "inactive" && len(data) != 1 || state == "inherited" && !strings.Contains(data["note"], "off will not touch the parent baseline") {
		t.Errorf("%s status fields = %s", file, text)
	}
}

func us3ShellScripts(shell, setup, childSetup string) (string, string) {
	if shell == "fish" {
		return setup + "\n" + us3FishScenario, childSetup + "\n" + us3FishChild
	}
	if shell == "pwsh" {
		return setup + "\n" + us3PwshScenario, childSetup + "\n" + us3PwshChild
	}
	childArgs := "--noprofile --norc -u"
	inspect := "declare -p"
	if shell == "zsh" {
		childArgs, inspect = "-f -u", "typeset -p"
	}
	script := strings.NewReplacer("@INIT@", setup, "@CHILD_ARGS@", childArgs, "@INSPECT@", inspect)
	return script.Replace(us3SHScenario), "set -eu\n" + childSetup + "\n" + us3SHChild
}

const us3SHScenario = `set -eu
@INIT@
unset HOOPA_ROUTE HTTP_PROXY http_proxy
export HTTPS_PROXY=
ALL_PROXY=$'unexported upper\n\n'
export NO_PROXY=$'exported upper\n\n'
https_proxy=
export all_proxy='exported lower'
no_proxy=$'unexported lower\n\n'
declare_baseline() {
    for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
        @INSPECT@ "$name" 2>/dev/null || printf 'unset %s\n' "$name"
    done
}
check_active() {
    [[ $HOOPA_ROUTE == "$1" &&
       $HTTP_PROXY == "$2" && $HTTPS_PROXY == "$2" && $ALL_PROXY == "$2" &&
       $http_proxy == "$2" && $https_proxy == "$2" && $all_proxy == "$2" &&
       $NO_PROXY == "$3" && $no_proxy == "$3" ]]
}
before=$(declare_baseline)
cd "$HOOPA_TEST_AFTER"
export PATH="$HOOPA_TEST_AFTER" HOOPA_HOME="wrong after cd"

hoopa env show a --target exec > "$HOOPA_TEST_DIR/acp.json"
hoopa env status --help >/dev/null
hoopa env on --help >/dev/null
hoopa env off --help >/dev/null
hoopa --json env status > "$HOOPA_TEST_DIR/inactive"
if hoopa env on 2>"$HOOPA_TEST_DIR/no-default"; then exit 88; else [[ $? == 6 ]]; fi
[[ $(declare_baseline) == "$before" && ! ${HOOPA_ROUTE+x} ]]
hoopa route default set a >/dev/null
hoopa env on
check_active a "$HOOPA_TEST_A_PROXY" "$HOOPA_TEST_A_NO_PROXY"
hoopa-env on a
hoopa env status > "$HOOPA_TEST_DIR/active-plain"
hoopa --home "$HOOPA_TEST_PINNED_HOME" --json env status > "$HOOPA_TEST_DIR/active-a"
(
    hoopa env status --json > "$HOOPA_TEST_DIR/inherited-fork"
    hoopa env off
    check_active a "$HOOPA_TEST_A_PROXY" "$HOOPA_TEST_A_NO_PROXY"
    hoopa env switch b
    check_active b "$HOOPA_TEST_B_PROXY" 'localhost,127.0.0.1,::1'
    hoopa env off
    [[ ! ${HOOPA_ROUTE+x} && $HTTP_PROXY == "$HOOPA_TEST_A_PROXY" && $NO_PROXY == "$HOOPA_TEST_A_NO_PROXY" ]]
)
(exec "$HOOPA_TEST_SHELL" @CHILD_ARGS@ "$HOOPA_TEST_CHILD_SCRIPT")
check_active a "$HOOPA_TEST_A_PROXY" "$HOOPA_TEST_A_NO_PROXY"

hoopa run b -- /bin/sh -eu -c '
    test "$HOOPA_ROUTE" = b
    test "$HTTP_PROXY" = "$HOOPA_TEST_B_PROXY"
    test "$HTTPS_PROXY" = "$HTTP_PROXY"
    test "$ALL_PROXY" = "$HTTP_PROXY"
    test "$http_proxy" = "$HTTP_PROXY"
    test "$https_proxy" = "$HTTP_PROXY"
    test "$all_proxy" = "$HTTP_PROXY"
    test "$NO_PROXY" = localhost,127.0.0.1,::1
    test "$no_proxy" = "$NO_PROXY"
    test -z "${__hoopa_active+x}${__hoopa_owner_shell+x}${__hoopa_saved+x}"
'
check_active a "$HOOPA_TEST_A_PROXY" "$HOOPA_TEST_A_NO_PROXY"
hoopa env switch b
if hoopa env switch absent 2>"$HOOPA_TEST_DIR/failed-switch"; then exit 89; else [[ $? == 6 ]]; fi
check_active b "$HOOPA_TEST_B_PROXY" 'localhost,127.0.0.1,::1'
hoopa env status --json > "$HOOPA_TEST_DIR/active-b"
hoopa route remove b >/dev/null
if hoopa --home "$HOOPA_TEST_AFTER" env off 2>/dev/null; then exit 90; else [[ $? == 2 ]]; fi
check_active b "$HOOPA_TEST_B_PROXY" 'localhost,127.0.0.1,::1'
hoopa --home="$HOOPA_TEST_PINNED_HOME" env off
[[ $(declare_baseline) == "$before" && ! ${HOOPA_ROUTE+x} ]]
[[ ! ${__hoopa_active+x} && ! ${__hoopa_owner_shell+x} && ! ${__hoopa_scopes+x} && ! ${__hoopa_saved+x} ]]
hoopa env status --json > "$HOOPA_TEST_DIR/after-off"
`

const us3SHPreflight = `set -eu
@INIT@
export HTTP_PROXY=baseline HTTPS_PROXY=upper http_proxy=lower
NO_PROXY='unexported baseline'

proxy_state() {
    local name
    for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy \
        HOOPA_ROUTE __hoopa_active __hoopa_owner_shell __hoopa_saved __hoopa_scopes; do
        @INSPECT@ "$name" 2>/dev/null || printf 'unset %s\n' "$name"
    done
}
call_env() {
    hoopa-env "$@"
}
test_local_proxy() {
    local HTTP_PROXY=__hoopa_scope_probe__
    local snapshot
    snapshot=$(proxy_state)
    if [[ $operation == off ]]; then
        if call_env off 2>"off-function-local"; then exit 91; else [[ $? == 1 ]]; fi
    else
        if call_env "$operation" b 2>"$operation-function-local"; then exit 91; else [[ $? == 1 ]]; fi
    fi
    [[ $(proxy_state) == "$snapshot" ]]
}
for operation in on switch off; do
    (
        if [[ $operation == switch || $operation == off ]]; then hoopa env on a; fi
        readonly HTTP_PROXY
        before=$(proxy_state)
        if [[ $operation == off ]]; then
            if hoopa env off 2>"off-readonly"; then exit 92; else [[ $? == 1 ]]; fi
        else
            if hoopa env "$operation" b 2>"$operation-readonly"; then exit 92; else [[ $? == 1 ]]; fi
        fi
        [[ $(proxy_state) == "$before" ]]
    )
    (
        if [[ $operation == switch || $operation == off ]]; then hoopa env on a; fi
        before=$(proxy_state)
        test_local_proxy
        [[ $(proxy_state) == "$before" ]]
    )
done
readonly HOOPA_ROUTE=baseline
before=$(proxy_state)
if hoopa env on a 2>readonly-route; then exit 93; else [[ $? == 1 ]]; fi
[[ $(proxy_state) == "$before" ]]
`

const us3SHChild = `hoopa env status --json > "$HOOPA_TEST_DIR/inherited-exec"
hoopa env off
[[ $HOOPA_ROUTE == a && $HTTP_PROXY == "$HOOPA_TEST_A_PROXY" && $NO_PROXY == "$HOOPA_TEST_A_NO_PROXY" ]]
hoopa env on b
[[ $HOOPA_ROUTE == b && $HTTP_PROXY == "$HOOPA_TEST_B_PROXY" ]]
hoopa env off
[[ ! ${HOOPA_ROUTE+x} && $HTTP_PROXY == "$HOOPA_TEST_A_PROXY" && $NO_PROXY == "$HOOPA_TEST_A_NO_PROXY" ]]
`

func us3RunPassthrough(t *testing.T, binary string) {
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "home"))
	f.addFixtureRoute(t)
	cmd := us3Process(t, cwd, "/bin/sh", "-c", `umask 0022; exec "$@"`, "caller",
		binary, "--home", f.home, "--json", "run", "a", "--", "/bin/sh", "-eu", "-c", `
			printf 'arg=<%s>\n' "$@"
			IFS= read -r line
			printf 'stdin=<%s>\n' "$line"
			printf '%s\n' child-stderr >&2
			umask
			exit 42
		`, "child", "", "arg with spaces", "--json", "--home", "child home")
	cmd.Stdin = strings.NewReader("stdin from caller\n")
	out, stderr := us3RunProcess(t, cmd, 42)
	if out != "arg=<>\narg=<arg with spaces>\narg=<--json>\narg=<--home>\narg=<child home>\nstdin=<stdin from caller>\n0022\n" ||
		stderr != "child-stderr\n" {
		t.Fatalf("child stdio changed: stdout %q stderr %q", out, stderr)
	}
	for _, code := range []int{0, 126, 127} {
		cmd := us3Process(t, cwd, binary, "--home", f.home, "run", "a", "--", "/bin/sh", "-c", "exit "+strconv.Itoa(code))
		out, stderr := us3RunProcess(t, cmd, code)
		if out != "" || stderr != "" {
			t.Errorf("child exit %d polluted stdio: %q %q", code, out, stderr)
		}
	}

	us3Write(t, filepath.Join(cwd, "denied"), "#!/bin/sh\nexit 42\n", 0o600)
	us3Write(t, filepath.Join(cwd, "not-a-format"), "no executable format\n", 0o700)
	us3Write(t, filepath.Join(cwd, "missing-interpreter"), "#!"+filepath.Join(cwd, "missing")+"\n", 0o700)
	if err := os.Mkdir(filepath.Join(cwd, "directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command string
		code    int
	}{
		{"denied", 126}, {"./denied", 126}, {"directory", 126}, {"./directory", 126},
		{"not-a-format", 126}, {"missing-interpreter", 126}, {"not-on-path", 127}, {"./not-on-path", 127},
	} {
		cmd := us3Process(t, cwd, binary, "--home", f.home, "run", "a", "--", tc.command)
		cmd.Env = append(cmd.Env, "PATH="+cwd)
		out, stderr := us3RunProcess(t, cmd, tc.code)
		if out != "" || stderr == "" {
			t.Errorf("exec error for %q: %q %q", tc.command, out, stderr)
		}
	}
	second := filepath.Join(cwd, "second-path")
	if err := os.Mkdir(second, 0o700); err != nil {
		t.Fatal(err)
	}
	us3Write(t, filepath.Join(second, "denied"), "#!/bin/sh\nexit 42\n", 0o700)
	cmd = us3Process(t, cwd, binary, "--home", f.home, "run", "a", "--", "denied")
	cmd.Env = append(cmd.Env, "PATH="+cwd+":"+second)
	us3RunProcess(t, cmd, 42)

	marker := filepath.Join(cwd, "child-spawned")
	cmd = us3Process(t, cwd, binary, "--home", f.home, "run", "absent", "--", "/bin/sh", "-c", `printf spawned > "$1"`, "child", marker)
	us3RunProcess(t, cmd, ExitRouteUnavailable)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unavailable route spawned a child: %v", err)
	}
}

func us3RunProxy(t *testing.T, binary string) {
	type request struct{ method, url, host string }
	requests := make(chan request, 1)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback for the offline proxy fixture: %v", err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requests <- request{r.Method, r.URL.String(), r.Host}:
		default:
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("offline mock proxy\n"))
	})
	proxy := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	proxy.Start()
	t.Cleanup(proxy.Close)
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "home"))
	f.call(ExitOK, "route", "add", "mock", "--type", "external", "--url", proxy.URL)

	child, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := us3Process(t, cwd, binary, "--home", f.home, "run", "mock", "--", child, "-test.run=^TestUS3EnvAndRunChild$")
	cmd.Env = append(cmd.Env, "HOOPA_TEST_CHILD=request", "GORACE=atexit_sleep_ms=0")
	out, stderr := us3RunProcess(t, cmd, 0)
	if out != "offline mock proxy\n" || stderr != "" {
		t.Fatalf("proxy child output = %q %q", out, stderr)
	}
	select {
	case got := <-requests:
		if got != (request{"GET", "http://mock-upstream.invalid/egress", "mock-upstream.invalid"}) {
			t.Fatalf("wrong proxy request: %+v", got)
		}
	default:
		t.Fatal("child did not send a request through the loopback proxy")
	}
}

func us3RunSignal(t *testing.T, binary string) {
	cwd := t.TempDir()
	f := us3NewCLI(t, filepath.Join(cwd, "home"))
	f.addFixtureRoute(t)
	child, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := us3Process(t, cwd, binary, "--home", f.home, "run", "a", "--", child, "-test.run=^TestUS3EnvAndRunChild$")
	cmd.Env = append(cmd.Env, "HOOPA_TEST_CHILD=signal", "GORACE=atexit_sleep_ms=0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	var pid int
	if _, err := fmt.Fscanln(stdout, &pid); err != nil || pid != cmd.Process.Pid {
		t.Fatalf("run did not preserve PID %d: child PID=%d error=%v", cmd.Process.Pid, pid, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 42 || string(data) != "child received SIGTERM\n" || stderr.Len() != 0 {
		t.Fatalf("SIGTERM did not reach the child: wait=%v stdout=%q stderr=%q", err, data, &stderr)
	}
}

func TestUS3EnvAndRunChild(t *testing.T) {
	switch os.Getenv("HOOPA_TEST_CHILD") {
	case "request":
		dialer := &net.Dialer{}
		transport := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(address)
				if err != nil || !net.ParseIP(host).IsLoopback() {
					return nil, fmt.Errorf("proxy fixture only dials loopback")
				}
				return dialer.DialContext(ctx, network, address)
			},
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
		resp, err := client.Get("http://mock-upstream.invalid/egress")
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(os.Stdout, resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("proxy response: %d, %v", resp.StatusCode, err)
		}
		os.Exit(0)
	case "signal":
		received := make(chan os.Signal, 1)
		signal.Notify(received, syscall.SIGTERM)
		fmt.Fprintln(os.Stdout, os.Getpid())
		<-received
		fmt.Fprintln(os.Stdout, "child received SIGTERM")
		os.Exit(42)
	}
}

const us3FishScenario = `set -Ux HTTP_PROXY ''
set -gx HTTPS_PROXY ''
set -gu ALL_PROXY (printf 'unexported upper\n\n\0' | string split0)
set -gx NO_PROXY (printf 'exported upper\n\n\0' | string split0)
set -gu https_proxy ''
set -gx all_proxy 'exported lower'
set -gu no_proxy (printf 'unexported lower\n\n\0' | string split0)
set -l names HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
set -S $names > "$HOOPA_TEST_DIR/before"
cd "$HOOPA_TEST_AFTER"; or exit 81
set -gx PATH "$HOOPA_TEST_AFTER"
set -gx HOOPA_HOME 'wrong after cd'

hoopa env show a --target exec > "$HOOPA_TEST_DIR/acp.json"; or exit 82
hoopa --json env status > "$HOOPA_TEST_DIR/inactive"; or exit 83
hoopa env on 2> "$HOOPA_TEST_DIR/no-default"
test $status -eq 6; or exit 84
hoopa route default set a >/dev/null; or exit 85
hoopa env on; or exit 86
test "$HOOPA_ROUTE" = a; and test "$HTTP_PROXY" = "$HOOPA_TEST_A_PROXY"; and test "$NO_PROXY" = "$HOOPA_TEST_A_NO_PROXY"; or exit 87
hoopa-env on a; or exit 88
hoopa env status > "$HOOPA_TEST_DIR/active-plain"
hoopa --home "$HOOPA_TEST_PINNED_HOME" --json env status > "$HOOPA_TEST_DIR/active-a"
"$HOOPA_TEST_SHELL" "$HOOPA_TEST_CHILD_SCRIPT"; or exit 89
hoopa env switch b; or exit 90
hoopa env switch absent 2> "$HOOPA_TEST_DIR/failed-switch"
test $status -eq 6; or exit 91
hoopa env status --json > "$HOOPA_TEST_DIR/active-b"
hoopa route remove b >/dev/null; or exit 92
hoopa env off; or exit 93
hoopa env status --json > "$HOOPA_TEST_DIR/after-off"
set -S $names > "$HOOPA_TEST_DIR/after"
test (string collect < "$HOOPA_TEST_DIR/before") = (string collect < "$HOOPA_TEST_DIR/after"); or exit 94
if set -qg HTTP_PROXY; or set -q HOOPA_ROUTE; or set -q __hoopa_active; or set -q __hoopa_owner_shell
    exit 95
end
set -qUx HTTP_PROXY; and test "$HTTP_PROXY" = ''; or exit 96
`

const us3FishChild = `hoopa env status --json > "$HOOPA_TEST_DIR/inherited-exec"
hoopa env off; or exit 80
test "$HOOPA_ROUTE" = a; and test "$HTTP_PROXY" = "$HOOPA_TEST_A_PROXY"; and test "$NO_PROXY" = "$HOOPA_TEST_A_NO_PROXY"; or exit 81
hoopa env on b; or exit 82
test "$HOOPA_ROUTE" = b; and test "$HTTP_PROXY" = "$HOOPA_TEST_B_PROXY"; or exit 83
hoopa env off; or exit 84
if set -q HOOPA_ROUTE; or test "$HTTP_PROXY" != "$HOOPA_TEST_A_PROXY"; or test "$NO_PROXY" != "$HOOPA_TEST_A_NO_PROXY"
    exit 85
end
`

const us3PwshScenario = `$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion -lt [version]'7.5') {
    foreach ($operation in 'on', 'switch') {
        hoopa-env $operation a 2> "$env:HOOPA_TEST_DIR/legacy-empty-$operation"
        if ($LASTEXITCODE -ne 1 -or (Test-Path Env:HOOPA_ROUTE) -or (Test-Path Env:HTTP_PROXY) -or
            -not (Test-Path Env:HTTPS_PROXY) -or (Get-Item Env:HTTPS_PROXY).Value -cne '') {
            throw "PowerShell earlier than 7.5 did not preserve its empty baseline for $operation"
        }
    }
    Remove-Item Env:HTTPS_PROXY
} else {
    $env:HTTPS_PROXY = ''
    $env:https_proxy = ''
}
$nl = [string][char]10
$env:ALL_PROXY = 'exported upper' + $nl + $nl
$env:NO_PROXY = 'upper baseline' + $nl
$env:all_proxy = 'exported lower'
$env:no_proxy = 'lower baseline' + $nl + $nl
$names = @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')
$before = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
foreach ($name in $names) {
    if (Test-Path -LiteralPath "Env:$name") { $before[$name] = (Get-Item -LiteralPath "Env:$name").Value }
}
Set-Location -LiteralPath $env:HOOPA_TEST_AFTER
$env:PATH = $env:HOOPA_TEST_AFTER
$env:HOOPA_HOME = 'wrong after cd'
hoopa env show a --target exec > "$env:HOOPA_TEST_DIR/acp.json"
if ($LASTEXITCODE -ne 0) { throw 'ACP snippet failed' }
hoopa --json env status > "$env:HOOPA_TEST_DIR/inactive"
hoopa env on 2> "$env:HOOPA_TEST_DIR/no-default"
if ($LASTEXITCODE -ne 6) { throw 'Accepted an unset default' }
hoopa route default set a > $null
if ($LASTEXITCODE -ne 0) { throw 'Default set failed' }
hoopa env on
if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'a' -or $env:HTTP_PROXY -cne $env:HOOPA_TEST_A_PROXY -or
    $env:NO_PROXY -cne $env:HOOPA_TEST_A_NO_PROXY) { throw 'Activation failed' }
hoopa-env on a
if ($LASTEXITCODE -ne 0) { throw 'Repeat activation failed' }
hoopa env status > "$env:HOOPA_TEST_DIR/active-plain"
hoopa --home $env:HOOPA_TEST_PINNED_HOME --json env status > "$env:HOOPA_TEST_DIR/active-a"
& $env:HOOPA_TEST_SHELL -NoProfile -NonInteractive -File $env:HOOPA_TEST_CHILD_SCRIPT
if ($LASTEXITCODE -ne 0) { throw 'Child shell failed' }
# The first -- ends PowerShell parameter binding. The second is Hoopa's separator.
hoopa -- run b -- /bin/sh -c 'test "$HOOPA_ROUTE" = b && test "$#" = 3 && test "$1" = "--json" && test "$2" = "a b" && test "$3" = "-v"' sh --json 'a b' -v
if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'a') { throw 'Run changed argv or the parent route' }
hoopa run b '--' /bin/sh -c 'exit 17'
if ($LASTEXITCODE -ne 17) { throw 'Run lost the child exit code' }
hoopa run b '--' /bin/true -v 2>$null
if ($? -or $LASTEXITCODE -ne 2) { throw 'Run silently dropped an option bound by PowerShell' }
hoopa env switch b
if ($LASTEXITCODE -ne 0) { throw 'Switch failed' }
$continued = $false
hoopa env switch absent 2> "$env:HOOPA_TEST_DIR/failed-switch" && ($continued = $true)
if ($? -or $LASTEXITCODE -ne 6 -or $continued) { throw 'Bad switch did not propagate failure and exit code 6' }
hoopa-env switch absent 2> $null
if ($? -or $LASTEXITCODE -ne 6) { throw 'Direct bad switch did not propagate failure and exit code 6' }
hoopa env status --json > "$env:HOOPA_TEST_DIR/active-b"
hoopa route remove b > $null
if ($LASTEXITCODE -ne 0) { throw 'Route removal failed' }
hoopa env off
if ($LASTEXITCODE -ne 0 -or (Test-Path Env:HOOPA_ROUTE)) { throw 'Deactivation failed' }
foreach ($name in $names) {
    $present = Test-Path -LiteralPath "Env:$name"
    if ($present -ne $before.ContainsKey($name) -or ($present -and (Get-Item -LiteralPath "Env:$name").Value -cne $before[$name])) {
        throw "Baseline not restored for $name"
    }
}
hoopa env status --json > "$env:HOOPA_TEST_DIR/after-off"
`

const us3PwshChild = `$ErrorActionPreference = 'Stop'
hoopa env status --json > "$env:HOOPA_TEST_DIR/inherited-exec"
hoopa env off
if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'a' -or $env:HTTP_PROXY -cne $env:HOOPA_TEST_A_PROXY -or
    $env:NO_PROXY -cne $env:HOOPA_TEST_A_NO_PROXY) { throw 'Inherited off changed the environment' }
hoopa env on b
if ($LASTEXITCODE -ne 0 -or $env:HOOPA_ROUTE -cne 'b' -or $env:HTTP_PROXY -cne $env:HOOPA_TEST_B_PROXY) {
    throw 'Child activation failed'
}
hoopa env off
if ($LASTEXITCODE -ne 0 -or (Test-Path Env:HOOPA_ROUTE) -or $env:HTTP_PROXY -cne $env:HOOPA_TEST_A_PROXY -or
    $env:NO_PROXY -cne $env:HOOPA_TEST_A_NO_PROXY) { throw 'Child baseline was not restored' }
`

func TestV3DoctorRouteReader(t *testing.T) {
	t.Run("invalid_environment", func(t *testing.T) {
		f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
		f.declareSubscriptions("sub")
		f.call(0, "route", "add", "managed", "--type", "pinned", "--port", "10809", "--sub", "sub")
		f.call(0, "route", "add", "external", "--type", "external", "--url", "http://proxy.invalid:8080", "--no-proxy", "bad\x00value")
		f.app.LocalCoreLiveness = us3Liveness(func(string, uint16) (bool, error) { return true, nil })
		active := store.ActiveRouteState{Type: "pinned", Status: "available", ListenHost: "127.0.0.1", ListenPort: 10809, ProxyURL: "http://127.0.0.1:10809", NoProxy: []string{"bad\x00value"}}
		us3WriteJSON(t, f.stateRoot(), store.RuntimeStateFile, store.RuntimeState{ConfigDir: f.paths.ConfigDir, CoreHealth: "healthy", Routes: map[string]store.ActiveRouteState{"managed": active}})
		f.app.Exec = func([]string, []string) error { t.Fatal("invalid environment reached exec"); return nil }
		for _, name := range []string{"managed", "external"} {
			f.call(ExitValidation, "env", "resolve", name)
			f.call(ExitValidation, "env", "show", name, "--target", "node", "--launch")
			f.call(ExitValidation, "run", name, "--", "/bin/true")
		}
		out, _ := f.call(ExitRouteUnavailable, "doctor", "--route", "external", "--self-check", "--", "/missing-adapter")
		if !strings.Contains(out, "fail/invalid_environment") || !strings.Contains(out, "skipped/route_unavailable") {
			t.Fatal(out)
		}
	})
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(ExitOK, "route", "add", "kept", "--type", "external", "--url", "http://proxy.invalid:8080")
	f.call(ExitOK, "route", "add", "removed", "--type", "external", "--url", "http://proxy.invalid:8081")
	f.call(ExitOK, "route", "default", "set", "removed")
	routes := filepath.Join(f.paths.ConfigDir, store.RoutesFile)
	before := us3Read(t, routes)
	intent := filepath.Join(f.paths.ConfigDir, ".config-tx.json")
	us3Write(t, intent, `{"op":"remove_route_clear_default","route":"removed"}`, 0o600)
	if err := os.Chmod(f.paths.ConfigDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(f.paths.ConfigDir, 0o700) })
	lock, cfg, file, err := loadDoctorRouteView(t.Context(), f.paths)
	if err != nil {
		t.Fatal(err)
	}
	if lock.Exclusive() || cfg.DefaultRoute != "" || len(file.Routes) != 1 || file.Routes[0].Name != "kept" {
		t.Fatalf("unexpected pending-intent view: default %q, routes %v", cfg.DefaultRoute, file.Routes)
	}
	lock.Close()
	if err := os.Chmod(f.paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if us3Read(t, routes) != before || us3Read(t, intent) == "" {
		t.Fatal("read-only view replayed intent")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if lock, _, _, err := loadDoctorRouteView(ctx, f.paths); !errors.Is(err, context.Canceled) || lock != nil {
		t.Fatalf("cancelled read: lock %v, err %v", lock, err)
	}
	f.app.OpenCoreLiveness = func(state *store.Root) route.LocalCoreLiveness { return platform.LocalCoreLiveness{State: state} }
	resolver := f.app.routeResolver(ctx, route.DiskRuntime{ConfigDir: f.paths.ConfigDir})
	if _, err := resolver.Core.OwnsListener("127.0.0.1", 8080); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled liveness: %v", err)
	}
	if err := os.Chmod(routes, 0o644); err != nil {
		t.Fatal(err)
	}
	if lock, _, _, err := loadDoctorRouteView(t.Context(), f.paths); !errors.Is(err, store.ErrValidation) || lock != nil {
		t.Fatalf("read unsafe routes: %v", err)
	}
	if err := os.Remove(routes); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(intent, routes); err != nil {
		t.Fatal(err)
	}
	if lock, _, _, err := loadDoctorRouteView(t.Context(), f.paths); !errors.Is(err, store.ErrValidation) || lock != nil {
		t.Fatalf("followed symlink: %v", err)
	}
}
