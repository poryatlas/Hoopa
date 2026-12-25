package policy_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/cli"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/store"
)

type policyCLI struct {
	t    *testing.T
	home string
}

func (c policyCLI) run(want int, args ...string) (json.RawMessage, string) {
	c.t.Helper()
	var stdout, stderr bytes.Buffer
	app := cli.App{Stdout: &stdout, Stderr: &stderr}
	code := app.Run(append(append([]string{"--home", c.home}, args...), "--json"))
	if code != want || stderr.Len() != 0 {
		c.t.Fatalf("%v exit %d, want %d\nstdout %s\nstderr %s", args, code, want, &stdout, &stderr)
	}
	result := policyData[struct {
		SchemaVersion string           `json:"schema_version"`
		OK            bool             `json:"ok"`
		Data          json.RawMessage  `json:"data"`
		Error         *store.ErrorInfo `json:"error"`
	}](c.t, stdout.Bytes())
	if result.SchemaVersion != "v1" || result.OK != (code == 0) ||
		(code != 0 && (result.Error == nil || result.Error.ExitCode != code)) {
		c.t.Fatalf("invalid policy envelope %s", &stdout)
	}
	return result.Data, stdout.String()
}

func policyData[T any](t *testing.T, data []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode JSON %s: %v", data, err)
	}
	return result
}

func policyInput(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	policyMust(t, os.WriteFile(path, data, 0o600))
	return path
}

func policyRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	policyMust(t, err)
	return data
}

func policyMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestUnitPolicyMutationsRequireGlobalConfig(t *testing.T) {
	override := policyInput(t, "override.yaml", []byte("log-level: warning\n"))
	gfwlist := policyInput(t, "gfwlist.txt", []byte("blocked.example\n"))
	for _, args := range [][]string{
		{"whitelist", "add", "--type", "domain", "example.org"},
		{"gfwlist", "enable"},
		{"gfwlist", "update", "--file", gfwlist},
		{"override", "set", "--file", override},
		{"override", "clear"},
	} {
		t.Run(strings.Join(args[:2], "_"), func(t *testing.T) {
			c := policyCLI{t: t, home: t.TempDir()}
			paths, err := store.ResolvePaths(c.home)
			policyMust(t, err)
			command := append([]string{"policy"}, args...)
			c.run(0, command...)
			config := filepath.Join(paths.ConfigDir, store.ConfigFile)
			if data := policyRead(t, config); !bytes.Contains(data, []byte("schema_version: v1\n")) {
				t.Fatalf("fresh policy mutation wrote invalid defaults: %s", data)
			}
			root, err := store.OpenRoot(paths.ConfigDir, false)
			policyMust(t, err)
			defer root.Close()
			_, err = store.LoadConfig(root)
			policyMust(t, err)

			invalid := []byte("{}\n")
			policyMust(t, root.WriteFileAtomic(store.ConfigFile, invalid, store.PrivateFileMode))
			c.run(3, command...)
			if data := policyRead(t, config); !bytes.Equal(data, invalid) {
				t.Fatalf("invalid global config was replaced: %s", data)
			}
		})
	}
}

func TestUnitPolicyRulesAndOverride(t *testing.T) {
	c := policyCLI{t: t, home: t.TempDir()}
	for _, list := range []string{"whitelist", "blacklist"} {
		c.run(0, "policy", list, "add", "--type", "domain_suffix", ".Example.ORG.")
		c.run(0, "policy", list, "add", "--type", "geoip", "cn")
		c.run(0, "policy", list, "add", "--type", "geoip", "CN")
		c.run(0, "policy", list, "add", "--type", "geosite", "Test-Category")
		c.run(0, "policy", list, "add", "--type", "ip_cidr6", "2001:db8::ae/64")
		for _, bad := range []struct{ typ, value string }{
			{"domain_suffix", "*.example.org"}, {"domain", "127.0.0.1"},
			{"domain_keyword", "foo,PROXY"}, {"ip_cidr", "::1/128"},
			{"geoip", "CN,no-resolve"}, {"geosite", "category,REJECT"}, {"unsupported", "CN"},
		} {
			c.run(3, "policy", list, "add", "--type", bad.typ, bad.value)
		}
		want := []policy.Rule{
			{Type: "domain_suffix", Value: "example.org"}, {Type: "geoip", Value: "CN"},
			{Type: "geosite", Value: "test-category"}, {Type: "ip_cidr6", Value: "2001:db8::/64"},
		}
		check := func(expected []policy.Rule) {
			t.Helper()
			data, _ := c.run(0, "policy", list, "list")
			got := policyData[struct {
				Rules []policy.Rule `json:"rules"`
			}](t, data).Rules
			if !slices.Equal(got, expected) {
				t.Fatalf("%s rules %+v, want %+v", list, got, expected)
			}
		}
		check(want)
		c.run(0, "policy", list, "remove", "--type", "geoip", "CN")
		c.run(0, "policy", list, "remove", "--type", "geoip", "CN")
		check(slices.Delete(want, 1, 2))
	}
	paths, err := store.ResolvePaths(c.home)
	policyMust(t, err)
	override := []byte("# comments are preserved\nlog-level: warning\nipv6: false\nkeep-alive-interval: 30\n")
	good := policyInput(t, "good.yaml", override)
	bad := policyInput(t, "bad.yaml", []byte("log-level: warning\ndns: {enable: true}\n"))
	managed := filepath.Join(paths.ConfigDir, "override.yaml")
	c.run(0, "policy", "override", "validate", "--file", good)
	if _, err := os.Stat(managed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("override validate changed desired state: %v", err)
	}
	c.run(0, "policy", "override", "set", "--file", good)
	c.run(0, "policy", "override", "validate")
	_, shown := c.run(0, "policy", "override", "show")
	if !strings.Contains(shown, `"log-level":"warning"`) || !strings.Contains(shown, `"keep-alive-interval":30`) {
		t.Fatalf("unexpected override view %s", shown)
	}
	for _, op := range []string{"validate", "set"} {
		_, errText := c.run(3, "policy", "override", op, "--file", bad)
		if !strings.Contains(errText, "dns") {
			t.Fatalf("forbidden field missing from validation error %s", errText)
		}
	}
	unknown := policyInput(t, "unknown.yaml", []byte("unrecognized-tuning: true\n"))
	_, errText := c.run(3, "policy", "override", "set", "--file", unknown)
	if !strings.Contains(errText, "unrecognized-tuning") || !bytes.Equal(override, policyRead(t, managed)) {
		t.Fatalf("invalid set changed original override: %s", errText)
	}
	info, err := os.Stat(managed)
	policyMust(t, err)
	if info.Mode() != 0o600 {
		t.Fatalf("override mode %o, want 0600", info.Mode())
	}
	c.run(0, "policy", "override", "clear")
	c.run(0, "policy", "override", "clear")
	_, shown = c.run(0, "policy", "override", "show")
	if !strings.Contains(shown, `"override":null`) {
		t.Fatalf("expected absent override: %s", shown)
	}
}

func TestUnitPolicyGFWListCache(t *testing.T) {
	c := policyCLI{t: t, home: t.TempDir()}
	paths, err := store.ResolvePaths(c.home)
	policyMust(t, err)
	status := func(args ...string) policy.GFWListStatus {
		t.Helper()
		result, _ := c.run(0, append([]string{"policy", "gfwlist"}, args...)...)
		return policyData[policy.GFWListStatus](t, result)
	}
	if got := status("status"); got.Enabled || got.HasValidCache {
		t.Fatalf("unexpected default GFWList status %+v", got)
	}
	c.run(0, "policy", "gfwlist", "enable")
	if got := status("status"); !got.Enabled || got.HasValidCache {
		t.Fatalf("unexpected enabled GFWList status %+v", got)
	}
	if _, err := policy.LoadGFWList(nil, true); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("compiler accepted enabled GFWList without its cache: %v", err)
	}
	fixture := policyRead(t, filepath.Join("..", "..", "testdata", "fixtures", "v1", "gfwlist-sample.txt"))
	fixture = append(fixture, '\n')
	plain := policyInput(t, "gfwlist.txt", fixture)
	encoded := base64.StdEncoding.EncodeToString(fixture)
	b64 := policyInput(t, "encoded.txt", []byte(encoded[:32]+"\r\n"+encoded[32:]+"\n"))
	previous := status("update", "--file", plain)
	if !previous.Enabled || !previous.HasValidCache || previous.DomainCount != 3 || previous.DirectDomainCount != 1 || previous.SkippedLines != 7 || previous.FetchedAt == nil {
		t.Fatalf("unexpected plain GFWList update %+v", previous)
	}
	dir := filepath.Join(paths.CacheDir, "gfwlist")
	previousFile := filepath.Join(dir, "domains."+previous.SHA256+".txt")
	meta := filepath.Join(dir, "meta.json")
	payload := policyRead(t, previousFile)
	if want := "!allowed.blocked.example\nblocked.example\nprefix.example.org\nsub.example.org\n"; string(payload) != want || store.SHA256Hex(payload) != previous.SHA256 {
		t.Fatalf("GFWList emitted %q, want %q", payload, want)
	}
	for _, name := range []string{meta, previousFile} {
		info, err := os.Stat(name)
		policyMust(t, err)
		if info.Mode() != 0o600 {
			t.Fatalf("%s mode %o, want 0600", name, info.Mode())
		}
	}
	if got := status("update", "--file", b64); got.SHA256 != previous.SHA256 || got.SkippedLines != previous.SkippedLines {
		t.Fatalf("base64 input diverged: %+v", got)
	}
	before := policyRead(t, meta)
	empty := policyInput(t, "empty.txt", []byte("@@||allowed.invalid\n/regex/\n*.invalid\n::1\n"))
	c.run(3, "policy", "gfwlist", "update", "--file", empty)
	if !bytes.Equal(before, policyRead(t, meta)) || !bytes.Equal(payload, policyRead(t, previousFile)) {
		t.Fatal("empty update changed valid GFWList cache")
	}
	c.run(0, "policy", "gfwlist", "disable")
	if got := status("status"); got.Enabled || got.SHA256 != previous.SHA256 {
		t.Fatalf("disable did not preserve cache: %+v", got)
	}
	next := policyInput(t, "next.txt", []byte("replace.example\n"))
	// A flagless update uses the source configured in routing.yaml.
	config, err := paths.LockConfig(true)
	policyMust(t, err)
	defer config.Close()
	policyMust(t, config.Root().WriteFileAtomic("routing.yaml",
		[]byte("schema_version: v1\ngfwlist:\n  enabled: true\n  source_file: "+next+"\n"), store.PrivateFileMode))
	policyMust(t, config.Close())
	updated := status("update")
	if !updated.Enabled || updated.DomainCount != 1 || updated.SHA256 != store.SHA256Hex([]byte("replace.example\n")) {
		t.Fatalf("flagless update did not use configured source: %+v", updated)
	}
	if _, err := os.Stat(previousFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("old GFWList digest remains: %v", err)
	}
	reader, err := paths.LockConfig(false)
	policyMust(t, err)
	defer reader.Close()
	cache, err := store.OpenRoot(paths.CacheDir, false)
	policyMust(t, err)
	defer cache.Close()
	rules, err := policy.LoadGFWList(cache, true)
	policyMust(t, err)
	if !slices.Equal(rules.ProxyDomains, []string{"replace.example"}) || len(rules.DirectDomains) != 0 {
		t.Fatalf("compiler-loaded domains %+v", rules)
	}
}

func TestUnitPolicyGFWListDirectExceptionsAndRefreshConfig(t *testing.T) {
	c := policyCLI{t: t, home: t.TempDir()}
	paths, err := store.ResolvePaths(c.home)
	policyMust(t, err)

	// Conservative @@ direct exception parsing: pure domain forms are accepted,
	// while path-scoped, query/fragment, port, userinfo, wildcard, regex, and IP forms are skipped.
	input := policyInput(t, "exceptions.txt", []byte(strings.Join([]string{
		"[AutoProxy 0.2.9]",
		"||google.com",
		"||example.com",
		"@@||dl.google.com",
		"@@||dl.google.com/",
		"@@|https://update.google.com/",
		"@@|http://plain.google.com",
		"@@bare.example.com",
		"@@.dotted.example.com/",
		// Must be skipped conservatively:
		"@@||example.com/only-this-path",
		"@@|https://example.com/only-this-path",
		"@@||example.com:8443",
		"@@|https://example.com:8443/",
		"@@||example.com?q=1",
		"@@||example.com#frag",
		"@@|https://user@example.com/",
		"@@||*.wildcard.example.com",
		"@@/regex/",
		"@@||192.0.2.1",
	}, "\n")+"\n"))
	data, _ := c.run(0, "policy", "gfwlist", "update", "--file", input)
	got := policyData[policy.GFWListStatus](t, data)
	if !got.HasValidCache || got.DomainCount != 2 || got.DirectDomainCount != 5 || got.SkippedLines != 11 {
		t.Fatalf("unexpected conservative @@ status: %+v", got)
	}
	cache, err := store.OpenRoot(paths.CacheDir, false)
	policyMust(t, err)
	defer cache.Close()
	loaded, err := policy.LoadGFWList(cache, true)
	policyMust(t, err)
	wantProxy := []string{"example.com", "google.com"}
	wantDirect := []string{"bare.example.com", "dl.google.com", "dotted.example.com", "plain.google.com", "update.google.com"}
	if !slices.Equal(loaded.ProxyDomains, wantProxy) || !slices.Equal(loaded.DirectDomains, wantDirect) {
		t.Fatalf("loaded GFWList rules = %+v, want proxy=%v direct=%v", loaded, wantProxy, wantDirect)
	}

	// Legacy v0.1/v0.2 cache without '!' prefix lines remains readable without migration.
	legacyData := []byte("legacy.example\nsecond.example\n")
	legacyDigest := store.SHA256Hex(legacyData)
	legacyCache, err := store.OpenRoot(paths.CacheDir, true)
	policyMust(t, err)
	defer legacyCache.Close()
	policyMust(t, legacyCache.WriteFileAtomic("gfwlist/domains."+legacyDigest+".txt", legacyData, store.PrivateFileMode))
	policyMust(t, legacyCache.WriteJSONAtomic("gfwlist/meta.json", map[string]any{"sha256": legacyDigest, "skipped_lines": 1}))
	legacyRules, err := policy.LoadGFWList(legacyCache, true)
	policyMust(t, err)
	if !slices.Equal(legacyRules.ProxyDomains, []string{"legacy.example", "second.example"}) || len(legacyRules.DirectDomains) != 0 {
		t.Fatalf("legacy cache rules = %+v", legacyRules)
	}

	// URL file permissions (0600 required) and scheduled refresh CLI/YAML validation.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||remote.example\n@@||direct.remote.example\n"))
	}))
	defer server.Close()
	badPermURLFile := filepath.Join(t.TempDir(), "bad.url")
	policyMust(t, os.WriteFile(badPermURLFile, []byte(server.URL+"/secret-path\n"), 0o644))
	_, permErr := c.run(3, "policy", "gfwlist", "update", "--url-file", badPermURLFile, "--direct")
	if !strings.Contains(permErr, "0600") || strings.Contains(permErr, "secret-path") {
		t.Fatalf("unexpected url_file permission failure: %s", permErr)
	}
	goodURLFile := filepath.Join(t.TempDir(), "gfwlist.url")
	policyMust(t, os.WriteFile(goodURLFile, []byte(server.URL+"/gfwlist.txt\n"), 0o600))
	data, _ = c.run(0, "policy", "gfwlist", "update", "--url-file", goodURLFile, "--direct")
	urlStatus := policyData[policy.GFWListStatus](t, data)
	if urlStatus.DomainCount != 1 || urlStatus.DirectDomainCount != 1 {
		t.Fatalf("unexpected url-file update status: %+v", urlStatus)
	}

	// Refresh subcommand defaults, configuration, and validation.
	data, _ = c.run(0, "policy", "gfwlist", "refresh")
	defRefresh := policyData[policy.GFWListRefreshView](t, data)
	if defRefresh.Enabled || defRefresh.IntervalSec != 86400 || defRefresh.AutoApply {
		t.Fatalf("unexpected default refresh view: %+v", defRefresh)
	}
	data, _ = c.run(0, "policy", "gfwlist", "refresh", "--enable", "--interval", "600", "--auto-apply", "true", "--url-file", goodURLFile, "--direct")
	cfgRefresh := policyData[policy.GFWListRefreshView](t, data)
	if !cfgRefresh.Enabled || cfgRefresh.IntervalSec != 600 || !cfgRefresh.AutoApply || cfgRefresh.SourceType != "url_file" || cfgRefresh.SourcePath != goodURLFile {
		t.Fatalf("unexpected configured refresh view: %+v", cfgRefresh)
	}
	c.run(2, "policy", "gfwlist", "refresh", "--enable", "--disable")
	c.run(2, "policy", "gfwlist", "refresh", "--url-file", goodURLFile, "--url", server.URL)
	c.run(3, "policy", "gfwlist", "refresh", "--interval", "299")
	c.run(3, "policy", "gfwlist", "refresh", "--interval", "604801")
	data, _ = c.run(0, "policy", "gfwlist", "refresh", "--disable", "--auto-apply", "false")
	disRefresh := policyData[policy.GFWListRefreshView](t, data)
	if disRefresh.Enabled || disRefresh.AutoApply || disRefresh.IntervalSec != 600 {
		t.Fatalf("unexpected disabled refresh view: %+v", disRefresh)
	}

	// YAML validation bounds for gfwlist.refresh.interval_sec and multiple sources.
	for _, rawYAML := range []string{
		"schema_version: v1\ngfwlist:\n  refresh:\n    interval_sec: 100\n",
		"schema_version: v1\ngfwlist:\n  refresh:\n    interval_sec: 700000\n",
		"schema_version: v1\ngfwlist:\n  url_file: relative/path\n",
		"schema_version: v1\ngfwlist:\n  source_url: https://example.invalid/a\n  url_file: /tmp/gfw.url\n",
	} {
		if _, err := policy.ParseRoutingPolicy([]byte(rawYAML)); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("expected validation error for %q, got %v", rawYAML, err)
		}
	}
}

func TestUnitPolicyGFWListExplicitFetchAndUsage(t *testing.T) {
	const privatePath, secret, redirectSecret = "/private-source", "fixture-opaque-query", "secret-in-location"
	var direct, routed, ambient atomic.Int64
	var malformed atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		direct.Add(1)
		if malformed.Load() {
			w.Header().Set("Location", "http://%ZZ.invalid/"+redirectSecret)
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("direct.example\n"))
	}))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routed.Add(1)
		if !r.URL.IsAbs() || r.URL.Path != privatePath {
			http.Error(w, "invalid proxy request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("routed.example\n"))
	}))
	ambientProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ambient.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(origin.Close)
	t.Cleanup(proxy.Close)
	t.Cleanup(ambientProxy.Close)
	for _, env := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(env, ambientProxy.URL)
	}
	t.Setenv("NO_PROXY", "*")
	c := policyCLI{t: t, home: t.TempDir()}
	endpoint := origin.URL + privatePath + "?opaque=" + secret
	for _, args := range [][]string{
		{"policy"}, {"policy", "blacklist"}, {"policy", "whitelist", "add", "missing-type.example"},
		{"policy", "gfwlist", "update", "--file", "example.txt", "--url", endpoint},
		{"policy", "gfwlist", "update", "--direct", "--route", "external"},
		{"policy", "override", "set"}, {"policy", "override", "validate", "--file="},
	} {
		c.run(2, args...)
	}
	_, usage := c.run(0, "policy", "gfwlist", "update", "--help")
	if !strings.Contains(usage, "hoopa policy gfwlist update") || !strings.Contains(usage, "--route") {
		t.Fatalf("unexpected nested help %s", usage)
	}
	c.run(0, "route", "add", "external", "--type", "external", "--url", proxy.URL)
	data, _ := c.run(0, "policy", "gfwlist", "update", "--url", endpoint, "--direct")
	if got := policyData[policy.GFWListStatus](t, data).SHA256; got != store.SHA256Hex([]byte("direct.example\n")) {
		t.Fatalf("direct GFWList used the wrong path, digest %q", got)
	}
	data, _ = c.run(0, "policy", "gfwlist", "update", "--url", endpoint, "--route", "external")
	if got := policyData[policy.GFWListStatus](t, data).SHA256; got != store.SHA256Hex([]byte("routed.example\n")) {
		t.Fatalf("routed GFWList used the wrong path, digest %q", got)
	}
	c.run(6, "policy", "gfwlist", "update", "--url", endpoint, "--route", "missing")
	if direct.Load() != 1 || routed.Load() != 1 || ambient.Load() != 0 {
		t.Fatalf("unexpected fetch hits direct=%d routed=%d ambient=%d", direct.Load(), routed.Load(), ambient.Load())
	}
	paths, err := store.ResolvePaths(c.home)
	policyMust(t, err)
	meta := filepath.Join(paths.CacheDir, "gfwlist", "meta.json")
	before := policyRead(t, meta)
	malformed.Store(true)
	_, failure := c.run(1, "policy", "gfwlist", "update", "--url", endpoint, "--direct")
	for _, part := range []string{privatePath, secret, redirectSecret, endpoint} {
		if strings.Contains(failure, part) || bytes.Contains(before, []byte(part)) {
			t.Fatal("GFWList fetch exposed a private URL")
		}
	}
	if !bytes.Equal(before, policyRead(t, meta)) {
		t.Fatal("failed fetch replaced the last valid GFWList pointer")
	}
}

func TestUnitPolicyRejectAndOfflineTest(t *testing.T) {
	c := policyCLI{t: t, home: t.TempDir()}
	subFile := policyInput(t, "sub.yaml", []byte(`proxies:
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080}
rules:
  - DOMAIN-SUFFIX,sub-direct.example,DIRECT
  - DOMAIN-SUFFIX,sub-proxy.example,Proxy
  - MATCH,Proxy
`))
	c.run(0, "sub", "add", "primary", "--file", subFile)
	c.run(0, "route", "add", "split", "--type", "rule-routed", "--port", "28401", "--sub", "primary")
	c.run(0, "route", "add", "hybrid", "--type", "rule-routed", "--port", "28402", "--sub", "primary", "--rule-mode", "hybrid")
	c.run(0, "route", "add", "strict", "--type", "pinned", "--port", "28403", "--sub", "primary")
	c.run(0, "route", "add", "corp", "--type", "external", "--url", "http://127.0.0.1:28409")
	c.run(0, "route", "default", "set", "split")

	// Reject list CRUD & normalization.
	c.run(0, "policy", "reject", "add", "--type", "domain_suffix", ".Ads.Example.")
	c.run(0, "policy", "reject", "add", "--type", "domain_suffix", "ads.example")
	c.run(0, "policy", "reject", "add", "--type", "ip_cidr", "198.51.100.7/24")
	data, _ := c.run(0, "policy", "reject", "list")
	var listed struct {
		List  string        `json:"list"`
		Rules []policy.Rule `json:"rules"`
	}
	listed = policyData[struct {
		List  string        `json:"list"`
		Rules []policy.Rule `json:"rules"`
	}](t, data)
	wantReject := []policy.Rule{
		{Type: "domain_suffix", Value: "ads.example"},
		{Type: "ip_cidr", Value: "198.51.100.0/24"},
	}
	if listed.List != "reject" || !slices.Equal(listed.Rules, wantReject) {
		t.Fatalf("unexpected reject list: %+v", listed)
	}

	// Whitelist beats reject, reject beats blacklist, blacklist beats GFWList/MATCH.
	c.run(0, "policy", "whitelist", "add", "--type", "domain", "allow.ads.example")
	c.run(0, "policy", "blacklist", "add", "--type", "domain_suffix", "ads.example")
	c.run(0, "policy", "blacklist", "add", "--type", "domain_suffix", "blocked.example")

	gfwFile := policyInput(t, "gfw.txt", []byte("||gfw.example\n@@||dl.gfw.example\n"))
	c.run(0, "policy", "gfwlist", "update", "--file", gfwFile)
	c.run(0, "policy", "gfwlist", "enable")

	type testView struct {
		Input     string `json:"input"`
		InputKind string `json:"input_kind"`
		Route     string `json:"route"`
		RouteType string `json:"route_type"`
		RuleMode  string `json:"rule_mode"`
		Matched   bool   `json:"matched"`
		Source    string `json:"source"`
		Rule      string `json:"rule"`
		Target    string `json:"target"`
		Action    string `json:"action"`
	}
	check := func(args []string, wantSource, wantTarget, wantAction string) {
		t.Helper()
		raw, _ := c.run(0, append([]string{"policy", "test"}, args...)...)
		got := policyData[testView](t, raw)
		if !got.Matched || got.Source != wantSource || got.Target != wantTarget || got.Action != wantAction {
			t.Fatalf("policy test %v = %+v, want source=%q target=%q action=%q", args, got, wantSource, wantTarget, wantAction)
		}
	}

	// Uses default route ("split") when --route is omitted; also supports flag before/after target.
	check([]string{"allow.ads.example"}, "whitelist", "DIRECT", "direct")
	check([]string{"tracker.ads.example"}, "reject", "REJECT", "reject")
	check([]string{"198.51.100.42"}, "reject", "REJECT", "reject")
	check([]string{"api.blocked.example"}, "blacklist", "hoopa-route::split", "proxy")
	check([]string{"dl.gfw.example"}, "gfwlist-direct", "DIRECT", "direct")
	check([]string{"news.gfw.example"}, "gfwlist-proxy", "hoopa-route::split", "proxy")
	check([]string{"unmatched.example"}, "match", "DIRECT", "direct")
	check([]string{"--route", "hybrid", "sub-direct.example"}, "subscription", "DIRECT", "direct")
	check([]string{"sub-proxy.example", "--route", "hybrid"}, "subscription", "hoopa-route::hybrid", "proxy")
	check([]string{"unmatched.example", "--route", "hybrid"}, "subscription", "hoopa-route::hybrid", "proxy")
	check([]string{"tracker.ads.example", "--route", "strict"}, "pinned", "hoopa-route::strict", "proxy")
	check([]string{"example.org", "--route", "corp"}, "external", "http://127.0.0.1:28409", "external")

	// Reject removal works cleanly.
	c.run(0, "policy", "reject", "remove", "--type", "domain_suffix", "ads.example")
	check([]string{"tracker.ads.example"}, "blacklist", "hoopa-route::split", "proxy")

	// Invalid inputs fail cleanly with exit 3 or 2.
	c.run(2, "policy", "test")
	c.run(3, "policy", "test", "not a host")
	c.run(6, "policy", "test", "example.org", "--route", "missing")
}
