package sub_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/cli"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

type subEnvelope struct {
	SchemaVersion string           `json:"schema_version"`
	OK            bool             `json:"ok"`
	Data          json.RawMessage  `json:"data"`
	Error         *store.ErrorInfo `json:"error"`
}

type subCLI struct {
	t    *testing.T
	home string
	app  cli.App
}

func (c subCLI) run(want int, args ...string) (subEnvelope, string) {
	c.t.Helper()
	var out, stderr bytes.Buffer
	c.app.Stdout, c.app.Stderr = &out, &stderr
	code := c.app.Run(append([]string{"--json", "--home", c.home}, args...))
	return checkSubEnvelope(c.t, want, code, args, out.String(), stderr.String()), out.String()
}

func checkSubEnvelope(t *testing.T, want, code int, args []string, stdout, stderr string) subEnvelope {
	t.Helper()
	if code != want || stderr != "" {
		t.Fatalf("%v exit %d, want %d\nstdout %s\nstderr %s", args, code, want, stdout, stderr)
	}
	result := readSubJSON[subEnvelope](t, []byte(stdout))
	if result.SchemaVersion != "v1" || result.OK != (want == 0) ||
		(want != 0 && (result.Error == nil || result.Error.ExitCode != want)) {
		t.Fatalf("invalid response %s", stdout)
	}
	return result
}

func readSubJSON[T any](t *testing.T, data []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode JSON %s: %v", data, err)
	}
	return result
}

func unpackSub[T any](t *testing.T, result subEnvelope) T {
	t.Helper()
	return readSubJSON[struct {
		Subscription T `json:"subscription"`
	}](t, result.Data).Subscription
}

func mustSub(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func subPaths(t *testing.T, home string) store.Paths {
	t.Helper()
	paths, err := store.ResolvePaths(home)
	mustSub(t, err)
	return paths
}

func subBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	mustSub(t, err)
	return data
}

func subFixture(t *testing.T, name string) []byte {
	t.Helper()
	return subBytes(t, filepath.Join("..", "..", "testdata", "fixtures", "v1", name))
}

func subInput(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	mustSub(t, os.WriteFile(path, data, 0o600))
	return path
}

func subRoot(t *testing.T, dir string, create bool) *store.Root {
	t.Helper()
	root, err := store.OpenRoot(dir, create)
	mustSub(t, err)
	t.Cleanup(func() { mustSub(t, root.Close()) })
	return root
}

func subCacheFile(paths store.Paths, name, digest string) string {
	return filepath.Join(paths.CacheDir, "subscriptions", name+"."+digest+".raw.yaml")
}

func subFileMode(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	mustSub(t, err)
	if info.Mode() != 0o600 {
		t.Fatalf("%s mode is %o, want 0600", path, info.Mode())
	}
}

func TestUnitSubLifecycle(t *testing.T) {
	c := subCLI{t: t, home: t.TempDir()}
	dir := t.TempDir()
	paths := subPaths(t, c.home)
	local := subInput(t, dir, "local.yaml", subFixture(t, "sub-a.yaml"))
	backup := subInput(t, dir, "backup.yaml", subFixture(t, "sub-b.yaml"))
	t.Chdir(dir)
	c.run(0, "sub", "add", "alpha.backup", "--file", "backup.yaml")
	c.run(0, "sub", "add", "alpha", "--file", "local.yaml")
	t.Chdir(c.home)
	result, _ := c.run(0, "sub", "list")
	list := readSubJSON[struct {
		Subscriptions []sub.Summary `json:"subscriptions"`
	}](t, result.Data).Subscriptions
	if len(list) != 2 || list[0].Name != "alpha" || list[1].Name != "alpha.backup" {
		t.Fatalf("list order: %+v", list)
	}
	for _, item := range []struct {
		name, path string
	}{{"alpha", local}, {"alpha.backup", backup}} {
		result, _ := c.run(0, "sub", "show", item.name)
		view := unpackSub[sub.Details](t, result)
		if view.SourcePath != item.path || view.SourceType != "file" || view.Fetch.Mode != "direct" ||
			!view.HasValidCache || view.NodeCount != 3 || view.Nodes[0] != item.name+"::HK-01" {
			t.Fatalf("unexpected subscription view %+v", view)
		}
		c.run(0, "sub", "validate", item.name)
		subFileMode(t, filepath.Join(paths.ConfigDir, "subscriptions", item.name+".yaml"))
		subFileMode(t, filepath.Join(paths.CacheDir, "subscriptions", item.name+".meta.json"))
		subFileMode(t, subCacheFile(paths, item.name, view.LastValidSHA256))
	}
	configPath := filepath.Join(paths.ConfigDir, store.ConfigFile)
	subFileMode(t, configPath)
	config := subBytes(t, configPath)
	c.run(3, "sub", "add", "alpha", "--file", backup)
	// The source is no longer in the current directory and validation needs
	// only the cached payload, even when the original file is absent.
	mustSub(t, os.Remove(local))
	c.run(0, "sub", "validate", "alpha")
	mustSub(t, os.WriteFile(local, subBytes(t, backup), 0o600))
	c.run(0, "sub", "update", "alpha")
	if _, err := os.Stat(subCacheFile(paths, "alpha", list[0].LastValidSHA256)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("obsolete alpha payload remains: %v", err)
	}
	subFileMode(t, subCacheFile(paths, "alpha.backup", list[1].LastValidSHA256))
	if !bytes.Equal(config, subBytes(t, configPath)) {
		t.Fatal("subscription update rewrote config.yaml")
	}
	c.run(0, "route", "add", "pinned", "--type", "pinned", "--port", "32100", "--sub", "alpha")
	_, failure := c.run(3, "sub", "remove", "alpha")
	if !strings.Contains(failure, `referenced by route`) {
		t.Fatalf("remove failure %s", failure)
	}
	c.run(0, "route", "default", "set", "pinned")
	root := subRoot(t, paths.ConfigDir, false)
	mustSub(t, root.WriteJSONAtomic(".config-tx.json", map[string]string{"op": "remove_route_clear_default", "route": "pinned"}))
	c.run(0, "sub", "remove", "alpha")
	c.run(3, "sub", "show", "alpha")
	for _, path := range []string{
		filepath.Join(paths.ConfigDir, "subscriptions", "alpha.yaml"),
		filepath.Join(paths.CacheDir, "subscriptions", "alpha.meta.json"),
		subCacheFile(paths, "alpha", list[1].LastValidSHA256),
	} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("removed subscription left %s: %v", path, err)
		}
	}
	c.run(0, "sub", "show", "alpha.backup")
}

func TestUnitSubRejectedImportsAndCanonicalization(t *testing.T) {
	home := t.TempDir()
	dir := t.TempDir()
	for _, test := range []struct{ name, file string }{
		{"hoopa-reserved", "sub-a.yaml"}, {"direct", "sub-direct-bypass.yaml"},
		{"unicode", "sub-non-ascii-key.yaml"}, {"duplicate", "sub-dup-key-norm.yaml"},
		{"ssh", "sub-ssh-file-path.yaml"}, {"empty", "sub-empty.yaml"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := subCLI{t: t, home: home}
			path := subInput(t, dir, test.file, subFixture(t, test.file))
			_, response := c.run(3, "sub", "add", test.name, "--file", path)
			if test.name != "hoopa-reserved" && !strings.Contains(response, "no cached subscription is available") {
				t.Fatalf("missing initial import diagnostic: %s", response)
			}
			paths := subPaths(t, c.home)
			for _, path := range []string{paths.ConfigDir, paths.CacheDir} {
				if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("invalid import wrote %s: %v", path, err)
				}
			}
		})
	}
	c := subCLI{t: t, home: home}
	for _, test := range []struct {
		name, file, canonical string
	}{
		{"wg", "sub-wireguard-inline.yaml", "private-key:"},
		{"mixed", "sub-mixed-case.yaml", "dialer-proxy: mixed::Relay"},
	} {
		path := subInput(t, dir, test.file, subFixture(t, test.file))
		c.run(0, "sub", "add", test.name, "--file", path)
		c.run(0, "sub", "validate", test.name)
		paths := subPaths(t, c.home)
		lock, err := paths.LockConfig(false)
		mustSub(t, err)
		cache := subRoot(t, paths.CacheDir, false)
		parsed, err := sub.LoadCached(cache, test.name)
		mustSub(t, lock.Close())
		mustSub(t, err)
		canonical, err := yaml.Marshal(parsed.Nodes[0].Config)
		mustSub(t, err)
		if !strings.Contains(string(canonical), test.canonical) ||
			(test.name == "mixed" && !strings.Contains(string(canonical), "skip-cert-verify: true\n")) {
			t.Fatalf("unexpected canonical proxy %s", canonical)
		}
	}
}

func TestUnitSubRedactedNamesAndDialerReferences(t *testing.T) {
	first := "https://fixture.invalid/private-first?key=first-secret"
	second := "https://fixture.invalid/private-second?key=second-secret"
	firstSafe := "<redacted>~" + store.SHA256Hex([]byte(first))[:8]
	secondSafe := "<redacted>~" + store.SHA256Hex([]byte(second))[:8]
	proxies := []map[string]any{
		{"name": first, "type": "http", "server": "127.0.0.1", "port": 8123, "dialer-proxy": second},
		{"name": second, "type": "http", "server": "127.0.0.1", "port": 8124},
		{"name": firstSafe, "type": "http", "server": "127.0.0.1", "port": 8125, "dialer-proxy": first},
	}
	want := []string{"fixture::" + firstSafe + "-2", "fixture::" + secondSafe, "fixture::" + firstSafe}
	dialers := []string{want[1], "", want[0]}
	parse := func() sub.Subscription {
		t.Helper()
		raw, err := yaml.Marshal(map[string]any{"proxies": proxies})
		mustSub(t, err)
		parsed, err := sub.Parse("fixture", raw)
		mustSub(t, err)
		if parsed.SHA256 != store.SHA256Hex(raw) {
			t.Fatal("redacting node labels changed the source digest")
		}
		return parsed
	}
	for range 2 {
		for i, node := range parse().Nodes {
			if node.Name != want[i] || node.DialerProxy != dialers[i] {
				t.Fatalf("name or dialer changed after redaction: %q, %q", node.Name, node.DialerProxy)
			}
			data, err := yaml.Marshal(node.Config)
			mustSub(t, err)
			checkHiddenSub(t, string(data), "fixture.invalid", "first-secret", "second-secret")
			var rendered struct {
				Name   string `yaml:"name"`
				Dialer string `yaml:"dialer-proxy"`
			}
			mustSub(t, yaml.Unmarshal(data, &rendered))
			if rendered.Name != want[i] || rendered.Dialer != dialers[i] {
				t.Fatalf("stored proxy name differs from the parsed node: %+v", rendered)
			}
		}
		slices.Reverse(proxies)
		slices.Reverse(want)
		slices.Reverse(dialers)
	}
	proxies = append(proxies, proxies[0])
	raw, err := yaml.Marshal(map[string]any{"proxies": proxies})
	mustSub(t, err)
	if _, err := sub.Parse("fixture", raw); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("duplicate raw node name was accepted: %v", err)
	}
}

func checkHiddenSub(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Fatal("subscription output exposed a fixture secret")
		}
	}
}

func TestUnitSubRefreshFailureAndPartialUpdate(t *testing.T) {
	c := subCLI{t: t, home: t.TempDir()}
	paths := subPaths(t, c.home)
	const user, pass, pathToken, queryToken = "fixture-user", "fixture-password", "opaque-path-value", "opaque-query-value"
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	var body atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotUser, gotPass, ok := r.BasicAuth(); !ok || gotUser != user || gotPass != pass {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		if code := status.Load(); code != http.StatusOK {
			w.WriteHeader(int(code))
			return
		}
		_, _ = w.Write(body.Load().([]byte))
	}))
	t.Cleanup(server.Close)
	endpoint, err := url.Parse(server.URL + "/" + pathToken + "?opaque=" + queryToken)
	mustSub(t, err)
	rawURL := endpoint.String()
	endpoint.User = url.UserPassword(user, pass)
	urlFile := subInput(t, t.TempDir(), "source.url", []byte(endpoint.String()+"\n"))
	secrets := []string{endpoint.String(), rawURL, pathToken, queryToken, pass, user}
	mustSub(t, os.Chmod(urlFile, 0o640))
	_, response := c.run(3, "sub", "add", "remote", "--url-file", urlFile)
	checkHiddenSub(t, response, secrets...)
	if !strings.Contains(response, "mode 0600") {
		t.Fatalf("missing mode requirement: %s", response)
	}
	mustSub(t, os.Chmod(urlFile, 0o600))
	result, response := c.run(1, "sub", "add", "remote", "--url-file", urlFile)
	checkHiddenSub(t, response, secrets...)
	if !strings.Contains(result.Error.Message, "no cached subscription is available") {
		t.Fatalf("missing initial failure notice: %s", response)
	}
	metaPath := filepath.Join(paths.CacheDir, "subscriptions", "remote.meta.json")
	subFileMode(t, metaPath)
	readMeta := func() sub.SubscriptionCacheMeta {
		t.Helper()
		data := subBytes(t, metaPath)
		checkHiddenSub(t, string(data), secrets...)
		return readSubJSON[sub.SubscriptionCacheMeta](t, data)
	}
	first := readMeta()
	if first.HasValidCache || first.LastValidAt != nil || first.LastValidSHA256 != "" ||
		first.LastStatus != "refresh_failed" || first.LastAttemptAt == nil || first.LastError == "" || first.NodeCount != 0 {
		t.Fatalf("inconsistent initial meta %+v", first)
	}
	_, response = c.run(0, "sub", "show", "remote")
	checkHiddenSub(t, response, secrets...)
	c.run(3, "sub", "validate", "remote")
	c.run(1, "sub", "update", "remote")
	body.Store([]byte(fmt.Sprintf("proxies: [{name: %q, type: http, server: 127.0.0.1, port: 8123}]\n", rawURL)))
	status.Store(http.StatusOK)
	c.run(0, "sub", "update", "remote")
	_, response = c.run(0, "sub", "show", "remote")
	checkHiddenSub(t, response, secrets...)
	if !strings.Contains(response, "remote::<redacted>") {
		t.Fatalf("expected URL node label to be redacted: %s", response)
	}
	configLock, err := paths.LockConfig(true)
	mustSub(t, err)
	defer configLock.Close()
	cache := subRoot(t, paths.CacheDir, false)
	valid := readMeta()
	aged := time.Now().UTC().Add(-2 * time.Minute)
	valid.LastValidAt = &aged
	mustSub(t, cache.WriteJSONAtomic("subscriptions/remote.meta.json", valid))
	mustSub(t, configLock.Close())
	validPayload := subCacheFile(paths, "remote", valid.LastValidSHA256)
	payload := subBytes(t, validPayload)
	status.Store(http.StatusServiceUnavailable)
	result, response = c.run(1, "sub", "update", "remote")
	checkHiddenSub(t, response, secrets...)
	if !strings.Contains(result.Error.Message, "cached snapshot age") {
		t.Fatalf("missing cache age: %s", response)
	}
	last := readMeta()
	if !last.HasValidCache || !last.LastValidAt.Equal(aged) || last.LastValidSHA256 != valid.LastValidSHA256 ||
		last.NodeCount != valid.NodeCount || last.LastStatus != "refresh_failed" || !last.LastAttemptAt.After(*valid.LastAttemptAt) ||
		!bytes.Equal(payload, subBytes(t, validPayload)) {
		t.Fatalf("refresh changed prior cache: %+v", last)
	}
	// A parse failure also preserves the prior payload. The other source must
	// still commit when updating them together.
	body.Store(subFixture(t, "sub-direct-bypass.yaml"))
	status.Store(http.StatusOK)
	local := subInput(t, t.TempDir(), "local.yaml", subFixture(t, "sub-a.yaml"))
	c.run(0, "sub", "add", "alpha", "--file", local)
	replacement := subFixture(t, "sub-b.yaml")
	mustSub(t, os.WriteFile(local, replacement, 0o600))
	c.run(0, "policy", "whitelist", "add", "--type", "domain", "direct.example")
	c.run(0, "policy", "blacklist", "add", "--type", "geosite", "cn")
	override := subInput(t, t.TempDir(), "tuning.yaml", []byte("ipv6: false\n"))
	c.run(0, "policy", "override", "set", "--file", override)
	gfw := subInput(t, t.TempDir(), "gfwlist.txt", []byte("proxied.example\n"))
	c.run(0, "policy", "gfwlist", "update", "--file", gfw)
	c.run(0, "policy", "gfwlist", "enable")
	routingPath := filepath.Join(paths.ConfigDir, "routing.yaml")
	overridePath := filepath.Join(paths.ConfigDir, "override.yaml")
	gfwMetaPath := filepath.Join(paths.CacheDir, "gfwlist", "meta.json")
	routing, tuning := subBytes(t, routingPath), subBytes(t, overridePath)
	gfwMeta := subBytes(t, gfwMetaPath)
	result, response = c.run(1, "sub", "update", "--all")
	checkHiddenSub(t, response, secrets...)
	data, err := json.Marshal(result.Error.Details["subscriptions"])
	mustSub(t, err)
	entries := readSubJSON[[]struct {
		sub.Summary
		OK    bool             `json:"ok"`
		Error *store.ErrorInfo `json:"error"`
	}](t, data)
	if len(entries) != 2 || entries[0].Name != "alpha" || !entries[0].OK || entries[0].LastValidSHA256 != store.SHA256Hex(replacement) ||
		entries[1].Name != "remote" || entries[1].OK || entries[1].Error.ExitCode != 3 ||
		entries[1].CacheAgeSeconds == nil || *entries[1].CacheAgeSeconds < 120 {
		t.Fatalf("unexpected partial refresh: %s", response)
	}
	if !bytes.Equal(routing, subBytes(t, routingPath)) || !bytes.Equal(tuning, subBytes(t, overridePath)) ||
		!bytes.Equal(gfwMeta, subBytes(t, gfwMetaPath)) ||
		!bytes.Equal(payload, subBytes(t, validPayload)) {
		t.Fatal("subscription refresh changed routing policy or the last valid payload")
	}
	_, response = c.run(0, "sub", "list")
	checkHiddenSub(t, response, secrets...)
}

type subLiveness bool

func (live subLiveness) OwnsListener(string, uint16) (bool, error) { return bool(live), nil }

func TestUnitSubExplicitFetchPaths(t *testing.T) {
	var directHits, proxyHits, ambientHits atomic.Int64
	directRaw, proxyRaw := subFixture(t, "sub-a.yaml"), subFixture(t, "sub-b.yaml")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_, _ = w.Write(directRaw)
	}))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if !r.URL.IsAbs() || !strings.HasPrefix(origin.URL, "http://"+r.URL.Host) {
			http.Error(w, "expected a proxy request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(proxyRaw)
	}))
	ambient := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ambientHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(origin.Close)
	t.Cleanup(proxy.Close)
	t.Cleanup(ambient.Close)
	for _, env := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(env, ambient.URL)
	}
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")
	c := subCLI{t: t, home: t.TempDir()}
	urlFile := subInput(t, t.TempDir(), "source.url", []byte(origin.URL+"/subscription\n"))
	c.run(0, "route", "add", "explicit", "--type", "external", "--url", proxy.URL)
	check := func(want []byte, args ...string) {
		t.Helper()
		result, _ := c.run(0, args...)
		if got := unpackSub[sub.Summary](t, result).LastValidSHA256; got != store.SHA256Hex(want) {
			t.Fatalf("fetch selected wrong path, digest %q", got)
		}
	}
	check(proxyRaw, "sub", "add", "remote", "--url-file", urlFile, "--route", "explicit")
	check(directRaw, "sub", "update", "remote", "--direct")
	check(proxyRaw, "sub", "update", "remote")
	assertUnavailable := func(name, reason string) {
		t.Helper()
		direct, proxied := directHits.Load(), proxyHits.Load()
		result, _ := c.run(6, "sub", "update", "remote", "--route", name)
		if result.Error.Details["reason"] != reason || directHits.Load() != direct || proxyHits.Load() != proxied || ambientHits.Load() != 0 {
			t.Fatalf("expected unavailable route (%s) and no fallback, got error %+v", reason, result.Error)
		}
	}
	assertUnavailable("missing", "")
	port := subPorts(t, 1)[0]
	c.run(0, "route", "add", "broken", "--type", "external", "--url", route.ListenProxyURL("127.0.0.1", port))
	assertUnavailable("broken", "proxy_unreachable")
	c.run(0, "route", "add", "managed", "--type", "pinned", "--sub", "remote", "--port", strconv.Itoa(int(port)))
	assertUnavailable("managed", "unpublished")
	paths := subPaths(t, c.home)
	state := subRoot(t, paths.StateDir, true)
	published := store.ActiveRouteState{
		Type: "pinned", Status: "available", ListenHost: "127.0.0.1", ListenPort: port,
		ProxyURL: route.ListenProxyURL("127.0.0.1", port),
	}
	runtime := store.RuntimeState{
		ConfigDir: paths.ConfigDir, Generation: 1, CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{"managed": published},
	}
	mustSub(t, state.WriteJSONAtomic(store.RuntimeStateFile, runtime))
	c.app.LocalCoreLiveness = subLiveness(false)
	assertUnavailable("managed", "listener_missing")
	c.app.LocalCoreLiveness = subLiveness(true)
	mustSub(t, state.WriteJSONAtomic(store.ApplyTxFile, store.ApplyTransaction{TxID: "fixture", AffectedRoutes: []string{"managed"}}))
	assertUnavailable("managed", "apply_in_progress")
	mustSub(t, state.RemoveFile(store.ApplyTxFile))
	identity := route.CoreIdentity{BootID: "fixture", PID: 42, Starttime: 82}
	mustSub(t, state.WriteJSONAtomic("core.json", identity))
	mustSub(t, state.WriteJSONAtomic(route.SelectorTaintFile, route.SelectorTaint{
		CoreIdentity: identity, TaintedGroups: []string{"hoopa-route::managed"},
	}))
	c.app.TaintAlive = func(route.CoreIdentity) (bool, error) { return true, nil }
	assertUnavailable("managed", "selector_write_unconfirmed")
}

func TestUnitSubUsageAndConfinedSources(t *testing.T) {
	c := subCLI{t: t, home: t.TempDir()}
	dir := t.TempDir()
	local := subInput(t, dir, "local.yaml", subFixture(t, "sub-a.yaml"))
	for _, args := range [][]string{
		{"sub"}, {"sub", "add", "fixture"}, {"sub", "add", "fixture", "--file", local, "--url-file", local},
		{"sub", "add", "fixture", "--file", local, "--direct", "--route", "named"},
		{"sub", "update"}, {"sub", "update", "fixture", "--all"}, {"sub", "update", "--all", "--route="},
		{"sub", "update", "--all", "--direct", "--route", "named"}, {"sub", "list", "--unknown"},
	} {
		c.run(2, args...)
	}
	_, response := c.run(0, "sub", "update", "--help")
	if !strings.Contains(response, "hoopa sub update") || !strings.Contains(response, "--route") {
		t.Fatalf("unexpected nested help %s", response)
	}
	inside := filepath.Join(c.home, "input.yaml")
	mustSub(t, os.Symlink(local, inside))
	c.run(3, "sub", "add", "escaped", "--file", inside)
	inputDir := filepath.Join(c.home, "source-dir")
	mustSub(t, os.Symlink(dir, inputDir))
	c.run(3, "sub", "add", "nested", "--file", filepath.Join(inputDir, "local.yaml"))
	alias := filepath.Join(dir, "aliased-home")
	mustSub(t, os.Symlink(c.home, alias))
	aliasCLI := subCLI{t: t, home: alias}
	aliasCLI.run(3, "sub", "add", "aliased-leaf", "--file", filepath.Join(alias, "input.yaml"))
	aliasCLI.run(3, "sub", "add", "aliased-nested", "--file", filepath.Join(alias, "source-dir", "local.yaml"))
	subInput(t, c.home, "confined.yaml", subBytes(t, local))
	aliasCLI.run(0, "sub", "add", "aliased-regular", "--file", filepath.Join(alias, "confined.yaml"))
	fifo := filepath.Join(dir, "fifo")
	mustSub(t, unix.Mkfifo(fifo, 0o600))
	c.run(3, "sub", "add", "pipe", "--file", fifo)
	badURL := subInput(t, dir, "malformed.url", []byte("https://secret.invalid/opaque-first\nhttps://secret.invalid/opaque-second\n"))
	_, response = c.run(3, "sub", "add", "bad-url", "--url-file", badURL)
	checkHiddenSub(t, response, "secret.invalid", "opaque-first", "opaque-second")
}

func TestUnitSubCacheIsolationAndReaderLock(t *testing.T) {
	t.Setenv("HOOPA_HOME", "")
	xdg := t.TempDir()
	t.Setenv("HOME", xdg)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(xdg, "cache"))
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	workspace := func(name string) (store.Paths, sub.Manager) {
		t.Helper()
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(xdg, name, "config"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(xdg, name, "state"))
		paths := subPaths(t, "")
		return paths, sub.Manager{Fetcher: route.Fetcher{Paths: paths}}
	}
	pathsA, a := workspace("a")
	pathsB, b := workspace("b")
	if pathsA.CacheDir == pathsB.CacheDir || filepath.Dir(pathsA.CacheDir) != filepath.Dir(pathsB.CacheDir) {
		t.Fatalf("shared XDG cache was incorrectly scoped: %s, %s", pathsA.CacheDir, pathsB.CacheDir)
	}
	old, next := subFixture(t, "sub-a.yaml"), subFixture(t, "sub-b.yaml")
	fetched := make(chan struct{}, 1)
	var refresh atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !refresh.Load() {
			_, _ = w.Write(old)
			return
		}
		_, _ = w.Write(next)
		fetched <- struct{}{}
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	remote := subInput(t, dir, "a.url", []byte(server.URL))
	local := subInput(t, dir, "b.yaml", next)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	aOld, err := a.Add(ctx, "shared", "url_file", remote, store.FetchConfig{})
	mustSub(t, err)
	bOld, err := b.Add(ctx, "shared", "file", local, store.FetchConfig{})
	mustSub(t, err)
	reader, err := pathsA.LockConfigContext(ctx, false)
	mustSub(t, err)
	defer reader.Close()
	cache := subRoot(t, pathsA.CacheDir, false)
	refresh.Store(true)
	aDone := make(chan error, 1)
	go func() {
		_, err := a.Update(ctx, "shared", store.FetchConfig{})
		aDone <- err
	}()
	select {
	case <-fetched:
	case <-ctx.Done():
		t.Fatal("refresh did not fetch during a shared lock")
	}
	mustSub(t, os.WriteFile(local, old, 0o600))
	bNew, err := b.Update(ctx, "shared", store.FetchConfig{})
	mustSub(t, err)
	if bNew.LastValidSHA256 != store.SHA256Hex(old) || bNew.LastValidSHA256 == bOld.LastValidSHA256 {
		t.Fatalf("other config did not advance independently: %+v", bNew)
	}
	stillOld, err := sub.LoadCached(cache, "shared")
	mustSub(t, err)
	if stillOld.SHA256 != aOld.LastValidSHA256 {
		t.Fatalf("shared-lock reader saw digest %q, want %q", stillOld.SHA256, aOld.LastValidSHA256)
	}
	select {
	case err := <-aDone:
		t.Fatalf("writer completed while a shared lock held: %v", err)
	default:
	}
	mustSub(t, reader.Close())
	select {
	case err := <-aDone:
		mustSub(t, err)
	case <-ctx.Done():
		t.Fatal("refresh did not commit after the reader released its lock")
	}
	aNew, err := a.Show("shared")
	mustSub(t, err)
	if aNew.LastValidSHA256 != store.SHA256Hex(next) {
		t.Fatalf("refresh did not advance the pointer: %+v", aNew)
	}
	if _, err := os.Stat(subCacheFile(pathsA, "shared", aOld.LastValidSHA256)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("old payload was not collected: %v", err)
	}
	subFileMode(t, subCacheFile(pathsB, "shared", bNew.LastValidSHA256))
}

func TestUnitSubRefreshCannotOverwriteReregisteredSource(t *testing.T) {
	paths := subPaths(t, t.TempDir())
	m := sub.Manager{Fetcher: route.Fetcher{Paths: paths}}
	one, two := subFixture(t, "sub-a.yaml"), subFixture(t, "sub-b.yaml")
	entered := make(chan struct{})
	release := make(chan struct{})
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		switch requests.Add(1) {
		case 1:
			raw = one
		case 2:
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			raw = one
		default:
			raw = two
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	input := subInput(t, t.TempDir(), "source.url", []byte(server.URL))
	_, err := m.Add(ctx, "fixture", "url_file", input, store.FetchConfig{})
	mustSub(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := m.Update(ctx, "fixture", store.FetchConfig{})
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("refresh never reached the server")
	}
	reregistered := make(chan error, 1)
	go func() {
		if err := m.Remove("fixture"); err != nil {
			reregistered <- err
			return
		}
		_, err := m.Add(ctx, "fixture", "url_file", input, store.FetchConfig{})
		reregistered <- err
	}()
	select {
	case err := <-reregistered:
		mustSub(t, err)
	case <-ctx.Done():
		t.Fatal("refresh held the config lock during network I/O")
	}
	close(release)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "changed during refresh") {
			t.Fatalf("stale refresh failed to detect replacement: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("old refresh did not complete")
	}
	result, err := m.Show("fixture")
	mustSub(t, err)
	if result.LastValidSHA256 != store.SHA256Hex(two) {
		t.Fatalf("stale refresh overwrote re-registered source: %+v", result)
	}
}

type subLockWriter struct {
	paths store.Paths
	wrote bool
}

func (w *subLockWriter) Write(data []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	lock, err := w.paths.LockConfigContext(ctx, true)
	if err != nil {
		return 0, err
	}
	if err := lock.Close(); err != nil {
		return 0, err
	}
	w.wrote = true
	return len(data), nil
}

func TestUnitSubAndPolicyReleaseConfigLockBeforeOutput(t *testing.T) {
	root := t.TempDir()
	c := subCLI{t: t, home: root}
	raw := subInput(t, t.TempDir(), "input.yaml", subFixture(t, "sub-a.yaml"))
	paths := subPaths(t, root)
	for _, args := range [][]string{
		{"sub", "add", "fixture", "--file", raw}, {"sub", "show", "fixture"}, {"sub", "list"},
		{"sub", "validate", "fixture"}, {"sub", "update", "--all"},
		{"policy", "blacklist", "add", "--type", "domain", "blocked.example"}, {"policy", "blacklist", "list"},
		{"policy", "gfwlist", "status"}, {"policy", "override", "show"}, {"sub", "remove", "fixture"},
	} {
		out := &subLockWriter{paths: paths}
		var stderr bytes.Buffer
		app := cli.App{Stdout: out, Stderr: &stderr}
		if code := app.Run(append([]string{"--json", "--home", c.home}, args...)); code != 0 || !out.wrote {
			t.Fatalf("%v held lock while writing: exit %d %s", args, code, stderr.String())
		}
	}
}

func subPorts(t *testing.T, count int) []uint16 {
	t.Helper()
	ports := make([]uint16, count)
	for i := range ports {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		mustSub(t, err)
		defer listener.Close()
		ports[i] = uint16(listener.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

func TestUS4SubRefreshActiveStream(t *testing.T) {
	const mihomo = "/bin/mihomo"
	version, err := exec.CommandContext(t.Context(), mihomo, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("official Mihomo is required: %v\n%s", err, version)
	}
	t.Logf("mihomo -v\n%s", version)
	hoopa := filepath.Join(t.TempDir(), "hoopa")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=vendor", "-o", hoopa, "./cmd/hoopa")
	build.Dir = "../.."
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOMODCACHE="+t.TempDir())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Hoopa fixture: %v\n%s", err, output)
	}

	home := t.TempDir()
	paths := subPaths(t, home)
	run := func(args ...string) subEnvelope {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, hoopa, append([]string{"--home", home, "--json"}, args...)...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("hoopa %v: %v\nstdout %s\nstderr %s", args, err, out, &stderr)
		}
		return checkSubEnvelope(t, 0, 0, args, string(out), stderr.String())
	}
	var streamStarts atomic.Int64
	chunks := make(chan string, 2)
	proxyA := newUS4Proxy(t, "route-a-proxy", nil, nil)
	proxyB := newUS4Proxy(t, "route-b-proxy", chunks, &streamStarts)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "direct-origin")
	}))
	t.Cleanup(origin.Close)
	_, originPort, err := net.SplitHostPort(strings.TrimPrefix(origin.URL, "http://"))
	mustSub(t, err)
	target := "http://localhost:" + originPort
	input := t.TempDir()
	proxySource := func(name string, proxy *httptest.Server) []byte {
		t.Helper()
		host, port, err := net.SplitHostPort(strings.TrimPrefix(proxy.URL, "http://"))
		mustSub(t, err)
		return []byte(fmt.Sprintf("proxies: [{name: %s, type: http, server: %s, port: %s}]\n", name, host, port))
	}
	sourceA := subInput(t, input, "a.yaml", proxySource("original", proxyA))
	sourceB := subInput(t, input, "b.yaml", proxySource("stream", proxyB))
	run("sub", "add", "a", "--file", sourceA)
	run("sub", "add", "b", "--file", sourceB)
	ports := subPorts(t, 4)
	config := subRoot(t, paths.ConfigDir, false)
	cfg := store.DefaultConfig()
	cfg.Core.Binary = mihomo
	cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", ports[0])
	cfg.Daemon.Listen = fmt.Sprintf("127.0.0.1:%d", ports[1])
	mustSub(t, store.WriteConfig(config, cfg))
	run("route", "add", "route-a", "--type", "rule-routed", "--sub", "a", "--port", strconv.Itoa(int(ports[2])))
	run("route", "add", "route-b", "--type", "pinned", "--sub", "b", "--port", strconv.Itoa(int(ports[3])))
	startUS4Daemon(t, paths, hoopa)
	state := subRoot(t, paths.StateDir, false)

	type publication struct {
		Starts  int `json:"starts"`
		Reloads int `json:"reloads"`
	}
	initial := readSubJSON[publication](t, run("apply").Data)
	if initial.Starts != 1 || initial.Reloads != 0 {
		t.Fatalf("unexpected first apply %+v", initial)
	}
	stateBefore, err := state.ReadFile(store.RuntimeStateFile)
	mustSub(t, err)
	applyBefore, err := state.ReadFile(store.ApplyLastFile)
	mustSub(t, err)
	runtimeBefore, err := core.ReadRuntime(state)
	mustSub(t, err)
	if runtimeBefore == nil {
		t.Fatal("apply did not publish a core runtime")
	}
	clientA := us4Client(t, ports[2])
	clientB := us4Client(t, ports[3])
	assertUS4Response(t, clientA, target+"/match", "direct-origin")
	chunks <- "before refresh\n"
	stream, err := clientB.Get(target + "/stream")
	mustSub(t, err)
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK {
		t.Fatalf("Route B stream returned %s", stream.Status)
	}
	reader := bufio.NewReader(stream.Body)
	readChunk := func(want string) {
		t.Helper()
		got, err := reader.ReadString('\n')
		if err != nil || got != want {
			t.Fatalf("Route B stream read %q, want %q: %v", got, want, err)
		}
	}
	readChunk("before refresh\n")
	refreshed := proxySource("refreshed", proxyA)
	mustSub(t, os.WriteFile(sourceA, refreshed, 0o600))
	updated := unpackSub[sub.Summary](t, run("sub", "update", "a"))
	if updated.LastValidSHA256 != store.SHA256Hex(refreshed) {
		t.Fatalf("sub update did not publish the refreshed source: %+v", updated)
	}
	dry := readSubJSON[publication](t, run("apply", "--dry-run").Data)
	if dry.Starts != 0 || dry.Reloads != 0 {
		t.Fatalf("dry-run changed live core: %+v", dry)
	}
	chunks <- "after dry-run\n"
	readChunk("after dry-run\n")
	if streamStarts.Load() != 1 {
		t.Fatalf("Route B reconnected %d times", streamStarts.Load()-1)
	}
	for name, before := range map[string][]byte{store.RuntimeStateFile: stateBefore, store.ApplyLastFile: applyBefore} {
		after, err := state.ReadFile(name)
		mustSub(t, err)
		if !bytes.Equal(before, after) {
			t.Fatalf("refresh or dry-run changed live %s", name)
		}
	}
	runtimeAfter, err := core.ReadRuntime(state)
	mustSub(t, err)
	if runtimeAfter == nil || runtimeAfter.CoreIdentity != runtimeBefore.CoreIdentity {
		t.Fatal("refresh or dry-run changed the core process")
	}
	t.Log("Route B maintained one stream through Route A refresh and dry-run (0 disconnects, 0 reconnects, 0 reloads)")
	stream.Body.Close()

	geoDigest := writeUS4GeoSite(t, paths)
	run("policy", "blacklist", "add", "--type", "geosite", "us4")
	geosite := readSubJSON[publication](t, run("apply").Data)
	if geosite.Starts != 1 || geosite.Reloads != 0 {
		t.Fatalf("GeoSite apply did not stage new GeoData with a controlled restart: %+v", geosite)
	}
	geoRuntime, err := core.ReadRuntime(state)
	mustSub(t, err)
	if geoRuntime == nil || geoRuntime.LoadedGeoDataDigests["geosite.dat"] != geoDigest {
		t.Fatal("GeoSite digest missing from verified core runtime")
	}
	assertUS4Response(t, clientA, target+"/match", "route-a-proxy")
	t.Log("GeoSite rule sent a formerly direct request through Route A's HTTP upstream")
	run("daemon", "stop")
}

func startUS4Daemon(t *testing.T, paths store.Paths, hoopa string) {
	t.Helper()
	cmd := exec.Command(hoopa, "--home", paths.Root, "daemon", "run")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	mustSub(t, cmd.Start())
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-done:
			case <-time.After(8 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		if waitErr != nil {
			t.Errorf("daemon exit: %v\n%s", waitErr, &stderr)
		}
		stopUS4Core(t, paths)
	})
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			t.Fatalf("daemon stopped before publishing discovery: %v\n%s", waitErr, &stderr)
		case <-deadline.C:
			t.Fatal("daemon failed to publish discovery")
		case <-tick.C:
			if _, err := os.Stat(filepath.Join(paths.RuntimeDir, store.DaemonDiscoveryFile)); err == nil {
				return
			}
		}
	}
}

func stopUS4Core(t *testing.T, paths store.Paths) {
	t.Helper()
	state, err := store.OpenRoot(paths.StateDir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	mustSub(t, err)
	defer state.Close()
	if home, err := state.OpenDir(core.HomeDir); err == nil {
		defer home.Close()
		defer func() { mustSub(t, home.SetDirMode(store.PrivateDirMode)) }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	record, err := core.ReadRuntime(state)
	mustSub(t, err)
	if record == nil {
		return
	}
	fd, err := core.OpenManagedPidfd(ctx, *record)
	if err == nil {
		err = core.StopVerified(ctx, fd)
		_ = unix.Close(fd)
	}
	if err != nil && !core.IsStaleProcess(err) {
		t.Errorf("stop managed core in cleanup: %v", err)
	}
	_, err = core.WaitLogSinkDrained(ctx, state)
	mustSub(t, err)
}

func writeUS4GeoSite(t *testing.T, paths store.Paths) string {
	t.Helper()
	// Synthetic GeoSiteList containing the required CN sentinel and a full
	// domain rule for localhost. All traffic stays on loopback even if a rule fails.
	field := func(tag byte, data []byte) []byte {
		return append(binary.AppendUvarint([]byte{tag}, uint64(len(data))), data...)
	}
	entry := func(category, host string) []byte {
		domain := append([]byte{8, 3}, field(0x12, []byte(host))...)
		return field(0x0a, append(field(0x0a, []byte(category)), field(0x12, domain)...))
	}
	data := append(entry("CN", "sentinel.invalid"), entry("US4", "localhost")...)
	cache := subRoot(t, paths.CacheDir, false)
	geo, err := cache.MkdirAll("geodata")
	mustSub(t, err)
	defer geo.Close()
	mustSub(t, geo.WriteFileAtomic("geosite.dat", data, store.PrivateFileMode))
	return store.SHA256Hex(data)
}

func us4Client(t *testing.T, port uint16) *http.Client {
	t.Helper()
	proxy, err := url.Parse(route.ListenProxyURL("127.0.0.1", port))
	mustSub(t, err)
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 45 * time.Second}
}

func assertUS4Response(t *testing.T, client *http.Client, target, want string) {
	t.Helper()
	resp, err := client.Get(target)
	mustSub(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	mustSub(t, err)
	if got := strings.TrimSpace(string(data)); resp.StatusCode != http.StatusOK || got != want {
		t.Fatalf("request returned %s %q, want %q", resp.Status, got, want)
	}
}

func newUS4Proxy(t *testing.T, label string, chunks <-chan string, streams *atomic.Int64) *httptest.Server {
	t.Helper()
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
		fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw.Flush() != nil {
			return
		}
		inner, err := http.ReadRequest(rw.Reader)
		if err != nil {
			return
		}
		defer inner.Body.Close()
		if inner.URL.Path != "/stream" || chunks == nil {
			fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n", len(label)+1, label)
			_ = rw.Flush()
			return
		}
		streams.Add(1)
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		for {
			select {
			case chunk := <-chunks:
				fmt.Fprintf(rw, "%x\r\n%s\r\n", len(chunk), chunk)
				if rw.Flush() != nil {
					return
				}
			case <-done:
				return
			}
		}
	}))
	t.Cleanup(func() {
		close(done)
		server.Close()
	})
	return server
}

func TestUnitSubPseudoNodesAndInlineRules(t *testing.T) {
	payload := []byte(`proxies:
  - {name: DIRECT, type: direct}
  - {name: DropIt, type: Reject_Drop}
  - {name: PassIt, type: PASS}
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080}
  - {name: US-01, type: socks5, server: 127.0.0.1, port: 1080}
rules:
  - DOMAIN,Example.COM.,DIRECT
  - DOMAIN-SUFFIX,.Google.com.,ProxyGroup
  - DOMAIN-KEYWORD,openai,🚀 Proxy
  - GEOSITE,CN,DIRECT
  - IP-CIDR,192.168.1.5/24,DIRECT
  - IP-CIDR6,2001:db8::1/32,REJECT-DROP,no-resolve
  - GEOIP,cn,DIRECT
  - GEOIP,US,ProxyGroup,no-resolve
  - RULE-SET,ads,REJECT
  - PROCESS-NAME,curl,DIRECT
  - SCRIPT,custom,PROXY
  - DOMAIN,skip-pass.example,PASS
  - IP-CIDR,10.0.0.0/8,DIRECT,src
  - DOMAIN,127.0.0.1,DIRECT
  - MATCH,🚀 Proxy
`)
	parsed, err := sub.Parse("airport", payload)
	mustSub(t, err)
	if len(parsed.Nodes) != 2 || parsed.SkippedNodes != 3 {
		t.Fatalf("nodes=%d skipped=%d, want 2 and 3", len(parsed.Nodes), parsed.SkippedNodes)
	}
	wantRules := []sub.SubRule{
		{MatchType: "DOMAIN", Value: "example.com", Action: "direct"},
		{MatchType: "DOMAIN-SUFFIX", Value: "google.com", Action: "proxy"},
		{MatchType: "DOMAIN-KEYWORD", Value: "openai", Action: "proxy"},
		{MatchType: "GEOSITE", Value: "cn", Action: "direct"},
		{MatchType: "IP-CIDR", Value: "192.168.1.0/24", Action: "direct", NoResolve: true},
		{MatchType: "IP-CIDR6", Value: "2001:db8::/32", Action: "reject", NoResolve: true},
		{MatchType: "GEOIP", Value: "CN", Action: "direct", NoResolve: true},
		{MatchType: "GEOIP", Value: "US", Action: "proxy", NoResolve: true},
		{MatchType: "MATCH", Action: "proxy"},
	}
	if !slices.Equal(parsed.Rules, wantRules) || parsed.SkippedRules != 6 {
		t.Fatalf("rules=%+v skipped=%d, want %+v and 6", parsed.Rules, parsed.SkippedRules, wantRules)
	}

	// Verify dialer-proxy referencing a skipped pseudo-node is rejected.
	if _, err := sub.Parse("airport", []byte(`proxies:
  - {name: DIRECT, type: direct}
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080, dialer-proxy: DIRECT}
`)); !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), "must reference a proxy in the same subscription") {
		t.Fatalf("dialer-proxy referencing pseudo-node error = %v", err)
	}
	// Verify unknown proxy type still fails with remote-proxy type error.
	if _, err := sub.Parse("airport", []byte(`proxies:
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080}
  - {name: Bad, type: dns}
`)); !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), "remote-proxy type") {
		t.Fatalf("unknown proxy type error = %v", err)
	}
	// Verify reserved proxy name on a real remote proxy still fails.
	if _, err := sub.Parse("airport", []byte(`proxies:
  - {name: DIRECT, type: http, server: 127.0.0.1, port: 8080}
`)); !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), "reserved proxy name") {
		t.Fatalf("reserved proxy name on real node error = %v", err)
	}

	// Verify metadata persistence and CLI JSON/plain output for add, list, show, update.
	c := subCLI{t: t, home: t.TempDir()}
	dir := t.TempDir()
	path := subInput(t, dir, "airport.yaml", payload)

	runPlain := func(want int, args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		app := cli.App{Stdout: &out, Stderr: &stderr}
		if code := app.Run(append([]string{"--home", c.home}, args...)); code != want || stderr.Len() != 0 {
			t.Fatalf("%v exit %d, want %d\nstdout %s\nstderr %s", args, code, want, &out, &stderr)
		}
		return out.String()
	}

	addOut := runPlain(0, "sub", "add", "airport", "--file", path)
	if !strings.Contains(addOut, "2 nodes, 9 rules, 3 pseudo-nodes skipped") ||
		!strings.Contains(addOut, "Warning: skipped 3 built-in non-remote pseudo-node(s)") {
		t.Fatalf("unexpected sub add plain output:\n%s", addOut)
	}
	listOut := runPlain(0, "sub", "list")
	if !strings.Contains(listOut, "2 nodes, 9 rules, 3 pseudo-nodes skipped") {
		t.Fatalf("unexpected sub list plain output:\n%s", listOut)
	}
	showOut := runPlain(0, "sub", "show", "airport")
	if !strings.Contains(showOut, "Warning: skipped 3 built-in non-remote pseudo-node(s)") ||
		!strings.Contains(showOut, "Inline rules 9 available (6 skipped)") {
		t.Fatalf("unexpected sub show plain output:\n%s", showOut)
	}
	updateOut := runPlain(0, "sub", "update", "airport")
	if !strings.Contains(updateOut, "Warning: skipped 3 built-in non-remote pseudo-node(s)") {
		t.Fatalf("unexpected sub update plain output:\n%s", updateOut)
	}

	res, _ := c.run(0, "sub", "show", "airport")
	view := unpackSub[sub.Details](t, res)
	if view.NodeCount != 2 || view.SkippedNodes != 3 || view.RuleCount != 9 || view.SkippedRules != 6 {
		t.Fatalf("unexpected sub show JSON metadata: %+v", view)
	}
}

func TestV4TailscaleSubReject(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "tailscale-type",
			yaml: "proxies:\n  - {name: ts-evil, type: tailscale, auth-key: tskey-auth-123}\n",
		},
		{
			name: "state-dir-key",
			yaml: "proxies:\n  - {name: s5-evil, type: socks5, server: 198.51.100.1, port: 1080, state-dir: /tmp/evil}\n",
		},
		{
			name: "cache-dir-key",
			yaml: "proxies:\n  - {name: s5-evil2, type: socks5, server: 198.51.100.1, port: 1080, cache-dir: /tmp/evil}\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sub.Parse("untrusted", []byte(tc.yaml)); err == nil {
				t.Fatalf("expected sub.Parse to reject %s", tc.name)
			}
		})
	}
}
