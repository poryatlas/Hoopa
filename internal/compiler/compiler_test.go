package compiler

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

type compilerFixture struct {
	t     *testing.T
	paths store.Paths
	cfg   *store.Root
	cache *store.Root
}

func fixtureBytes(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "v1", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newCompilerFixture(t *testing.T) compilerFixture {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := compilerFixture{t: t, paths: paths, cfg: openTestRoot(t, paths.ConfigDir), cache: openTestRoot(t, paths.CacheDir)}
	for _, file := range []string{"config.yaml", "routes.yaml", "routing.yaml"} {
		f.write(f.cfg, file, fixtureBytes(t, file))
	}
	for _, name := range []string{"sub-a", "sub-b"} {
		f.cacheSubscription(name, fixtureBytes(t, name+".yaml"))
	}
	return f
}

func openTestRoot(t *testing.T, path string) *store.Root {
	t.Helper()
	r, err := store.OpenRoot(path, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func (f compilerFixture) write(root *store.Root, name string, data []byte) {
	f.t.Helper()
	if p := filepath.Dir(name); p != "." {
		dir, err := root.MkdirAll(p)
		if err != nil {
			f.t.Fatal(err)
		}
		dir.Close()
	}
	if err := root.WriteFileAtomic(name, data, store.PrivateFileMode); err != nil {
		f.t.Fatal(err)
	}
}

func (f compilerFixture) cacheSubscription(name string, data []byte) {
	f.t.Helper()
	prefix := "subscriptions/" + name
	f.write(f.cfg, prefix+".yaml", []byte("schema_version: v1\nname: "+name+"\nsource_type: file\nsource_path: /fixture/source.yaml\n"))
	parsed, err := sub.Parse(name, data)
	if err != nil {
		f.t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	json, err := store.CanonicalJSON(sub.SubscriptionCacheMeta{
		Name: name, HasValidCache: true, NodeCount: len(parsed.Nodes), LastValidSHA256: parsed.SHA256,
		LastValidAt: &now, LastAttemptAt: &now, LastStatus: "ok",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(f.cache, prefix+"."+parsed.SHA256+".raw.yaml", data)
	f.write(f.cache, prefix+".meta.json", json)
}

func (f compilerFixture) compile(opts Options) (Candidate, error) {
	f.t.Helper()
	lock, err := f.paths.LockConfig(false)
	if err != nil {
		f.t.Fatal(err)
	}
	defer lock.Close()
	if opts.Secret == "" {
		opts.Secret = DryRunSecret
	}
	return Compile(lock, f.cache, opts)
}

func (f compilerFixture) mustCompile() Candidate {
	f.t.Helper()
	c, err := f.compile(Options{})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f compilerFixture) assertNoState() {
	f.t.Helper()
	if _, err := os.Stat(f.paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
		f.t.Fatalf("pre-check touched state: %v", err)
	}
}

func expectValidation(t *testing.T, err error, fragment string) {
	t.Helper()
	if !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("want exit 3 validation failure containing %q, got %v", fragment, err)
	}
}

func yamlKeys(t *testing.T, data []byte) []string {
	t.Helper()
	doc, err := store.ParseYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	root := doc.Content[0]
	for i := 0; i < len(root.Content); i += 2 {
		keys = append(keys, root.Content[i].Value)
	}
	return keys
}

func TestUnitCompilerDeterminism(t *testing.T) {
	f := newCompilerFixture(t)
	a, b := f.mustCompile(), f.mustCompile()
	if !bytes.Equal(a.YAML, b.YAML) || a.Manifest.SnapshotID != b.Manifest.SnapshotID {
		t.Fatal("compiling identical inputs changed config or identity")
	}
	if got := yamlKeys(t, a.YAML); !slices.Equal(got, []string{
		"mixed-port", "allow-lan", "mode", "log-level", "external-controller", "secret", "profile",
		"proxies", "proxy-groups", "sub-rules", "listeners", "rules",
	}) {
		t.Fatalf("top-level key order is %v", got)
	}
	if a.Manifest.MihomoConfigSHA256 != store.SHA256Hex(a.YAML) ||
		!bytes.Contains(a.YAML, []byte(`rules: ["MATCH,DIRECT"]`)) ||
		bytes.Contains(a.YAML, []byte(f.paths.Root)) || bytes.Contains(a.YAML, []byte("geox-url")) {
		t.Fatal("compiled bytes do not match the config hash or output contract")
	}
	topo, err := checkTopology(a.YAML, a.Manifest.Routes)
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Listeners) != 2 || len(topo.Proxies) != 6 ||
		topo.Proxies[0].Name != "sub-a::HK-01" || topo.Proxies[3].Name != "sub-b::HK-01" ||
		topo.Listeners[0].UDP || topo.Listeners[1].UDP || topo.Listeners[1].Listen != "::1" {
		t.Fatalf("unexpected compiled topology: %+v", topo)
	}
	if !slices.Equal(a.Manifest.Routes[0].Candidates, []string{"sub-a::HK-01", "sub-a::HK-02", "sub-a::JP-01"}) ||
		!slices.Equal(a.Manifest.Routes[1].Candidates, []string{"sub-b::US-01", "sub-b::US-02"}) ||
		a.Manifest.Routes[1].ProxyURL != "http://[::1]:10809" {
		t.Fatalf("wrong route candidate order or proxy URL: %+v", a.Manifest.Routes)
	}
	f.cacheSubscription("sub-a", append([]byte("# comment only\n"), fixtureBytes(t, "sub-a.yaml")...))
	comment := f.mustCompile()
	if !bytes.Equal(a.YAML, comment.YAML) || a.Manifest.RuntimeInputSHA256 != comment.Manifest.RuntimeInputSHA256 ||
		a.Manifest.SnapshotID == comment.Manifest.SnapshotID {
		t.Fatal("subscription comment should alter snapshot identity only")
	}
	routes := bytes.Replace(fixtureBytes(t, "routes.yaml"), []byte("listen_port: 10809"), []byte("listen_port: 10809\n    no_proxy: [internal.example, localhost]"), 1)
	f.write(f.cfg, "routes.yaml", routes)
	metadata := f.mustCompile()
	if !bytes.Equal(comment.YAML, metadata.YAML) || comment.Manifest.RuntimeInputSHA256 != metadata.Manifest.RuntimeInputSHA256 ||
		comment.Manifest.SnapshotID == metadata.Manifest.SnapshotID ||
		!slices.Equal(metadata.Manifest.Routes[1].NoProxy, []string{"localhost", "127.0.0.1", "::1", "internal.example"}) {
		t.Fatal("NO_PROXY metadata should change only the manifest")
	}
	f.assertNoState()
}

func TestUnitCompilerCanonicalVector(t *testing.T) {
	s := store.RuntimeSnapshot{
		SchemaVersion: "v1", CompilerVersion: "hoopa-compiler/v1", ControllerListen: "127.0.0.1:19090",
		SubscriptionDigests: map[string]string{"sub-primary": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
		GeoDataDigests:      map[string]string{},
		Routes: []store.SnapshotRoute{
			{
				Name: "overseas", Type: "rule-routed", ListenHost: "127.0.0.1", ListenPort: 10808, ProxyURL: "http://127.0.0.1:10808",
				NoProxy: []string{"localhost", "127.0.0.1", "::1"}, GroupName: "hoopa-route::overseas", ListenerName: "hoopa-in::overseas",
				SubruleName: "hoopa-subrule::overseas", EmptyPolicy: "block", Candidates: []string{"sub-primary::HK-01", "sub-primary::JP-01"},
			},
			{
				Name: "overseas-us", Type: "pinned", ListenHost: "::1", ListenPort: 10809, ProxyURL: "http://[::1]:10809",
				NoProxy: []string{"localhost", "127.0.0.1", "::1"}, GroupName: "hoopa-route::overseas-us", ListenerName: "hoopa-in::overseas-us",
				EmptyPolicy: "block", Candidates: []string{"sub-primary::US-01"},
			},
		},
	}
	if err := s.SetDigests("2917f7a6db181ec39b344aac232963f7bb443d37e78a7b08f7b7c43e43a42e52"); err != nil {
		t.Fatal(err)
	}
	if s.RuntimeInputSHA256 != "0209fb4d341730cd8e98c4c1eb87000474209fa403cee871623516a6cd4a9d96" ||
		s.SnapshotID != "baf4e553bf6a0031" {
		t.Fatalf("canonical vector produced %s → %s", s.RuntimeInputSHA256, s.SnapshotID)
	}
}

func TestUnitCompilerConfigReadOnce(t *testing.T) {
	f := newCompilerFixture(t)
	before := f.mustCompile()
	data := append(fixtureBytes(t, store.ConfigFile), []byte("\n# freshness-only change\n")...)
	f.write(f.cfg, store.ConfigFile, data)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// Alternating open and close events let inotify distinguish repeat reads.
	if _, err := unix.InotifyAddWatch(fd, filepath.Join(f.paths.ConfigDir, store.ConfigFile), unix.IN_OPEN|unix.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	after := f.mustCompile()
	if before.Manifest.SnapshotID != after.Manifest.SnapshotID || before.DesiredInputsSHA256 == after.DesiredInputsSHA256 {
		t.Fatal("an edit to raw config bytes must change the desired-inputs digest without changing the rendered snapshot")
	}
	var events [8 * unix.SizeofInotifyEvent]byte
	n, err := unix.Read(fd, events[:])
	if err != nil || n != 2*unix.SizeofInotifyEvent {
		t.Fatalf("compile must open and close config.yaml exactly once, got %d event bytes: %v", n, err)
	}
}

func TestUnitCompilerYAMLAliasExpansionLimits(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, scalar, wantError string
		layers                          int
	}{
		{"billion_laughs", "", "x", "YAML expansion limits", 6},
		{"padded_billion_laughs", strings.Repeat("# padding\n", 32<<10), "x", "YAML expansion limits", 6},
		{"large_scalar", "", strings.Repeat("x", 64<<10), "YAML expansion byte limit", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCompilerFixture(t)
			var input strings.Builder
			input.WriteString(tc.prefix)
			fmt.Fprintf(&input, "base: &a0 %s\n", tc.scalar)
			for i := range tc.layers {
				alias := fmt.Sprintf("*a%d", i)
				fmt.Fprintf(&input, "layer%d: &a%d [%s%s]\n", i, i+1, strings.Repeat(alias+", ", 7), alias)
			}
			fmt.Fprintf(&input, "proxies: [{name: fixture, type: http, server: 127.0.0.1, port: 1234, nested: *a%d}]\n", tc.layers)
			raw := []byte(input.String())
			digest := store.SHA256Hex(raw)
			f.write(f.cache, "subscriptions/sub-a."+digest+".raw.yaml", raw)
			var meta sub.SubscriptionCacheMeta
			if err := f.cache.ReadJSON("subscriptions/sub-a.meta.json", &meta); err != nil {
				t.Fatal(err)
			}
			meta.LastValidSHA256 = digest
			if err := f.cache.WriteJSONAtomic("subscriptions/sub-a.meta.json", meta); err != nil {
				t.Fatal(err)
			}
			_, err := f.compile(Options{})
			expectValidation(t, err, tc.wantError)
			f.assertNoState()
		})
	}
}

func TestUnitCompilerRenderedYAMLSizeLimit(t *testing.T) {
	const scalarBytes = 1 << 20
	scalar := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: strings.Repeat("x", scalarBytes)}
	proxies := make([]*yaml.Node, maxRenderedYAML/scalarBytes+1)
	for i := range proxies {
		proxies[i] = scalar
	}
	_, err := renderConfig(store.DefaultConfig(), DryRunSecret, nil, proxies, topology{Rules: []string{"MATCH,DIRECT"}}, nil)
	expectValidation(t, err, "rendered Mihomo YAML exceeds")
}

func TestUnitCompilerSubscriptionSanitization(t *testing.T) {
	for _, file := range []string{"sub-empty.yaml", "sub-direct-bypass.yaml", "sub-dup-key-norm.yaml", "sub-non-ascii-key.yaml", "sub-ssh-file-path.yaml"} {
		t.Run(file, func(t *testing.T) {
			_, err := sub.Parse("sub-primary", fixtureBytes(t, file))
			expectValidation(t, err, "")
		})
	}
	for _, tc := range []struct{ name, body string }{
		{"Kelvin alias", "type: ssh, private-Key: /fixture/key"},
		{"nested confusable", "type: http, ws_opts: {ſkip-cert-verify: true}"},
		{"nested duplicate", "type: http, ws_opts: {Max_Early_Data: 1, max-early-data: 2}"},
		{"duplicate headers", "type: http, headers: {X-Test: one, x-test: two}"},
		{"header map nesting", "type: http, headers: {X-Test: {Private_Key_Path: /fixture/key}}"},
		{"ECH config", "type: http, ech_opts: {config_path: /fixture/config}"},
		{"TLS key", "type: trojan, tls-opts: {client_key: /fixture/key}"},
		{"TLS cert", "type: trojan, tls-opts: {tls-cert: /fixture/cert}"},
		{"CA file", "type: hysteria, CA: /fixture/cert"},
		{"CA string path", "type: hysteria2, ca_str: /fixture/cert"},
		{"invalid inline WireGuard", "type: wireguard, private-key: /fixture/key"},
		{"missing dialer", "type: http, dialer-proxy: DIRECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sub.Parse("sub-primary", []byte("proxies: [{name: node, "+tc.body+"}]"))
			expectValidation(t, err, "")
		})
	}
	for _, pseudo := range []string{"DIRECT", "reject", "Reject_Drop", "reject-drop", "pass", "compatible"} {
		_, err := sub.Parse("sub-primary", []byte("proxies: [{name: valid, type: "+pseudo+"}]"))
		expectValidation(t, err, "subscription must contain at least one remote proxy")
	}
	for _, forbidden := range []string{"dns", "unknown", "tailscale"} {
		_, err := sub.Parse("sub-primary", []byte("proxies: [{name: valid, type: "+forbidden+"}]"))
		expectValidation(t, err, "remote-proxy type")
	}
	mixed, err := sub.Parse("sub-primary", []byte(`proxies:
  - {name: DIRECT, type: direct}
  - {name: REJECT, type: REJECT-DROP}
  - {name: PASS, type: pass}
  - {name: COMPATIBLE, type: compatible}
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080}
`))
	if err != nil || len(mixed.Nodes) != 1 || mixed.SkippedNodes != 4 || mixed.Nodes[0].Name != "sub-primary::HK-01" {
		t.Fatalf("mixed pseudo and remote proxies failed: %+v, %v", mixed, err)
	}
	_, err = sub.Parse("sub-primary", []byte(`proxies:
  - {name: LocalDirect, type: direct}
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080, dialer-proxy: LocalDirect}
`))
	expectValidation(t, err, "must reference a proxy in the same subscription")
	for _, raw := range []string{
		"proxies: [{name: '', type: http}]",
		"proxies: [{name: cOmPaTiBlE, type: http}]",
		"proxies: [{name: duplicate, type: http}, {name: duplicate, type: http}]",
		"proxies: [{name: a, type: http, type: ssh}]",
		"proxies: [{name: a, type: http, <<: {type: direct}}]",
		"proxies: [{name: a, type: http}]\n---\nproxies: []",
	} {
		_, err := sub.Parse("sub-primary", []byte(raw))
		expectValidation(t, err, "")
	}
	_, err = sub.Parse("hoopa-route", fixtureBytes(t, "sub-a.yaml"))
	expectValidation(t, err, "reserved hoopa-")
	source, err := sub.ParseSource(fixtureBytes(t, "sub-source-primary.yaml"))
	if err != nil || !filepath.IsAbs(source.SourcePath) {
		t.Fatalf("absolute subscription source: %+v, %v", source, err)
	}
	_, err = sub.ParseSource(bytes.ReplaceAll(fixtureBytes(t, "sub-source-primary.yaml"), []byte("/fixture/"), nil))
	expectValidation(t, err, "absolute")
	if path, err := sub.ResolveSourcePath("relative.yaml"); err != nil || !filepath.IsAbs(path) {
		t.Fatalf("resolve relative registration path: %q, %v", path, err)
	}
	wg, err := sub.Parse("sub-primary", fixtureBytes(t, "sub-wireguard-inline.yaml"))
	if err != nil || len(wg.Nodes) != 1 {
		t.Fatalf("WireGuard inline keys rejected: %v", err)
	}
	// Use a synthetic PEM block and construct the delimiters in memory.
	inline := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH " + "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	data, err := yaml.Marshal(map[string]any{"proxies": []map[string]any{
		{"name": "日本", "type": "SSH", "private_key": string(inline)},
		{"name": "headers", "type": "HTTP", "ws_opts": map[string]any{
			"early_data_header_name": "X_Test", "headers": map[string]string{"X_Test": "Keep_Case", "X-Test": "Keep_Hyphen"},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := sub.Parse("sub-primary", data)
	if err != nil {
		t.Fatal(err)
	}
	if ss.Nodes[0].Name != "sub-primary::日本" {
		t.Fatalf("proxy name changed: %q", ss.Nodes[0].Name)
	}
	headerConfig, err := yaml.Marshal(ss.Nodes[1].Config)
	if err != nil || !bytes.Contains(headerConfig, []byte("early-data-header-name: X_Test")) ||
		!bytes.Contains(headerConfig, []byte("X_Test: Keep_Case")) || !bytes.Contains(headerConfig, []byte("X-Test: Keep_Hyphen")) {
		t.Fatalf("proxy header canonicalization changed literal headers or values: %s (%v)", headerConfig, err)
	}
}

func TestUnitCompilerSubscriptionCacheIntegrity(t *testing.T) {
	f := newCompilerFixture(t)
	raw := fixtureBytes(t, "sub-a.yaml")
	digest := store.SHA256Hex(raw)
	meta, err := f.cache.ReadFile("subscriptions/sub-a.meta.json")
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.cache, "subscriptions/sub-a.meta.json", bytes.Replace(meta, []byte(`"last_status":"ok"`), []byte(`"last_status":"refresh_failed"`), 1))
	if got := f.mustCompile().Manifest.SubscriptionDigests["sub-a"]; got != digest {
		t.Fatalf("failed refresh discarded valid cache: %s", got)
	}
	f.write(f.cache, "subscriptions/sub-a."+digest+".raw.yaml", append(raw, '\n'))
	_, err = f.compile(Options{})
	expectValidation(t, err, "digest mismatch")
}

const emptyRoutes = `schema_version: v1
routes:
  - {name: split, type: rule-routed, listen_port: 28081, subscriptions: [sub-a], filter: {nodes: [sub-a::gone]}, empty_policy: reject}
  - {name: pinned, type: pinned, listen_port: 28082, subscriptions: [sub-b], filter: {include: ['^missing$']}, empty_policy: reject}
`

func TestUnitCompilerFilteringAndEmptyRoutes(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: ordered
    type: pinned
    listen_port: 28080
    subscriptions: [sub-b, sub-a]
    filter:
      nodes: [sub-b::US-02, sub-b::gone, sub-a::HK-01, sub-b::US-01, sub-b::US-02, sub-b::HK-01]
      include: ['US-|HK-']
      exclude: ['^sub-a::']
`))
	got := f.mustCompile().Manifest.Routes[0].Candidates
	if !slices.Equal(got, []string{"sub-b::US-02", "sub-b::US-01", "sub-b::HK-01"}) {
		t.Fatalf("filtered candidates %v", got)
	}
	f.write(f.cfg, "routes.yaml", []byte(emptyRoutes))
	c := f.mustCompile()
	topo, err := checkTopology(c.YAML, c.Manifest.Routes)
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Groups) != 0 || topo.Listeners[0].Proxy != "REJECT" ||
		!slices.Contains(topo.SubRules["hoopa-subrule::split"], "DOMAIN-SUFFIX,blocked.example,REJECT") {
		t.Fatalf("empty reject did not fail closed: %+v", topo)
	}
	for _, r := range c.Manifest.Routes {
		if !r.EmptyRejected || r.Candidates == nil || len(r.Candidates) != 0 || r.GroupName != "hoopa-route::"+r.Name {
			t.Fatalf("wrong synthesized empty route: %+v", r)
		}
	}
	f.write(f.cfg, "routes.yaml", []byte(strings.Replace(emptyRoutes, "empty_policy: reject", "empty_policy: block", 1)))
	_, err = f.compile(Options{})
	expectValidation(t, err, "no eligible")
	f.assertNoState()
}

func TestUnitCompilerDialerClosure(t *testing.T) {
	f := newCompilerFixture(t)
	f.cacheSubscription("sub-a", fixtureBytes(t, "sub-mixed-case.yaml"))
	c := f.mustCompile()
	if !bytes.Contains(c.YAML, []byte("dialer-proxy: sub-a::Relay")) ||
		!bytes.Contains(c.YAML, []byte("skip-cert-verify: true")) ||
		bytes.Contains(c.YAML, []byte("dialer_proxy")) || bytes.Contains(c.YAML, []byte("type: HTTP")) {
		t.Fatal("mixed-case outbound fields or dialer were not canonicalized")
	}
	routes := fixtureBytes(t, "routes.yaml")
	f.write(f.cfg, "routes.yaml", bytes.Replace(routes, []byte("(?i)expired|traffic"), []byte("Relay$"), 1))
	_, err := f.compile(Options{})
	expectValidation(t, err, "dialer-proxy dependency excluded")
	f.write(f.cfg, "routes.yaml", routes)
	f.cacheSubscription("sub-a", []byte(`proxies:
  - {name: A, type: http, dialer_proxy: B}
  - {name: B, type: http, dialer-proxy: A}
`))
	_, err = f.compile(Options{})
	expectValidation(t, err, "dialer-proxy cycle")
}

func TestUnitCompilerSemanticPrecheck(t *testing.T) {
	f := newCompilerFixture(t)
	for _, tc := range []struct{ from, to, want string }{
		{"rule: hoopa-subrule::overseas", "rule: hoopa-subrule::missing", "sub-rule"},
		{"hoopa-subrule::overseas:", "hoopa-subrule::missing:", "sub-rule"},
		{"name: hoopa-route::overseas-us", "name: hoopa-route::missing", "selector"},
		{"proxy: hoopa-route::overseas-us", "proxy: DIRECT", "pinned listener proxy"},
		{"DOMAIN-SUFFIX,blocked.example,hoopa-route::overseas", "DOMAIN-SUFFIX,blocked.example,missing", "sub-rule"},
	} {
		c := f.mustCompile()
		c.YAML = bytes.Replace(c.YAML, []byte(tc.from), []byte(tc.to), 1)
		expectValidation(t, Validate(context.Background(), nil, nil, c.SnapshotBundle,
			func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
				t.Fatal("semantic failure dispatched validation")
				return nil, nil
			}), tc.want)
	}
	f.assertNoState()
}

func TestUnitCompilerPortsAndOverride(t *testing.T) {
	f := newCompilerFixture(t)
	_, err := f.compile(Options{DaemonListen: "127.0.0.1:10809"})
	expectValidation(t, err, "shares listen port")
	_, err = f.compile(Options{DaemonListen: "[::1]:19090"})
	expectValidation(t, err, "share port")
	_, err = f.compile(Options{PriorRoutes: map[string]store.ActiveRouteState{
		"previous": {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 10809, Status: "available"},
	}})
	expectValidation(t, err, "until route")
	f.write(f.cfg, "override.yaml", []byte("unified-delay: true\nlog-level: debug\nipv6: false\nkeep-alive-interval: 7\nfind-process-mode: off\n"))
	c := f.mustCompile()
	keys := yamlKeys(t, c.YAML)
	if !slices.Equal(keys[7:11], []string{"find-process-mode", "ipv6", "keep-alive-interval", "unified-delay"}) ||
		bytes.Count(c.YAML, []byte("log-level:")) != 1 || !bytes.Contains(c.YAML, []byte("log-level: debug")) {
		t.Fatalf("wrong override ordering or precedence: %v", keys)
	}
	for _, key := range strings.Fields(`
dns tun listeners proxies proxy-groups proxy-providers rule-providers rules sub-rules
external-controller external-controller-tls external-controller-unix external-controller-pipe external-ui external-ui-url
secret authentication mode profile geodata-mode geo-auto-update geo-update-interval geox-url
port mixed-port socks-port redir-port tproxy-port bind-address allow-lan tcp_concurrent unknown
`) {
		f.write(f.cfg, "override.yaml", []byte(key+": null\n"))
		_, err = f.compile(Options{})
		expectValidation(t, err, key)
	}
	for _, item := range []string{
		"keep-alive-interval: 0", "keep-alive-interval: 3601", "keep-alive-interval: 1.0",
		"ipv6: 'true'", "log-level: off", "global-client-fingerprint: ''", "tcp-concurrent: {enabled: true}",
	} {
		f.write(f.cfg, "override.yaml", []byte(item+"\n"))
		_, err = f.compile(Options{})
		expectValidation(t, err, strings.Split(item, ":")[0])
	}
}

const geoPolicy = `schema_version: v1
whitelist:
  - {type: domain, value: priority.example}
  - {type: ip_cidr, value: 10.0.0.0/8}
  - {type: ip_cidr6, value: '2001:db8::/32'}
  - {type: geoip, value: cn}
blacklist:
  - {type: domain, value: priority.example}
  - {type: domain_suffix, value: blocked.example}
  - {type: domain_suffix, value: blocked.example}
  - {type: domain_keyword, value: Keyword}
  - {type: geosite, value: Test-Category}
gfwlist: {enabled: true}
`

func (f compilerFixture) gfwlist(data []byte) {
	f.t.Helper()
	digest := store.SHA256Hex(data)
	f.write(f.cache, "gfwlist/domains."+digest+".txt", data)
	f.write(f.cache, "gfwlist/meta.json", []byte(fmt.Sprintf(`{"sha256":%q}`, digest)))
}

func protoBytes(number byte, data []byte) []byte {
	field := binary.AppendUvarint(nil, uint64(number)<<3|2)
	field = binary.AppendUvarint(field, uint64(len(data)))
	return append(field, data...)
}

func syntheticGeoSite(categories ...string) []byte {
	var data []byte
	for _, category := range categories {
		domain := append([]byte{8, 2}, protoBytes(2, []byte("fixture.example"))...)
		entry := append(protoBytes(1, []byte(category)), protoBytes(2, domain)...)
		data = append(data, protoBytes(1, entry)...)
	}
	return data
}

// One search node and a short data record. Tree edge 17 points just past
// the sixteen-byte separator, and edge 1 terminates without a record.
func syntheticMMDB(recordSize byte) []byte {
	str := func(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }
	meta := []byte{0xe7}
	for _, field := range []struct {
		k string
		v []byte
	}{
		{"node_count", []byte{0xc1, 1}},
		{"record_size", []byte{0xa1, recordSize}},
		{"ip_version", []byte{0xa1, 4}},
		{"database_type", str("GeoIP2-Country")},
		{"binary_format_major_version", []byte{0xa1, 2}},
		{"binary_format_minor_version", []byte{0xa0}},
		{"build_epoch", []byte{0x00, 2}},
	} {
		meta = append(meta, str(field.k)...)
		meta = append(meta, field.v...)
	}
	tree := make([]byte, int(recordSize)/4)
	tree[2] = 17
	if recordSize == 32 {
		tree[2], tree[3] = 0, 17
	}
	tree[len(tree)-1] = 1
	data := append(tree, make([]byte, 16)...)
	data = append(data, str("CN")...)
	data = append(data, "\xab\xcd\xefMaxMind.com"...)
	return append(data, meta...)
}

func TestUnitCompilerPolicyAndGeoData(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routing.yaml", []byte(geoPolicy))
	_, err := f.compile(Options{})
	expectValidation(t, err, "cached domain list")
	f.gfwlist([]byte(" \n"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "must be non-empty")
	domains := []byte("!dl.google.com\nz.example\nblocked.example\na.example\na.example\n")
	f.gfwlist(domains)
	f.write(f.cache, "gfwlist/domains."+store.SHA256Hex(domains)+".txt", []byte("changed.example\n"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "digest mismatch")
	f.gfwlist(domains)
	_, err = f.compile(Options{})
	expectValidation(t, err, "required geoip.metadb")
	fallback := t.TempDir()
	f.write(f.cfg, "config.yaml", bytes.Replace(fixtureBytes(t, "config.yaml"), []byte(`geodata_dir: ""`), []byte(fmt.Sprintf("geodata_dir: %q", fallback)), 1))
	mmdb := syntheticMMDB(24)
	if err := os.WriteFile(filepath.Join(fallback, core.GeoIPFile), mmdb, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fallback, core.GeoSiteFile), syntheticGeoSite("CN", "Test-Category"), 0o644); err != nil {
		t.Fatal(err)
	}
	fallbackResult := f.mustCompile()
	f.write(f.cache, "geodata/"+core.GeoSiteFile, syntheticGeoSite("CN"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "test-category")
	f.write(f.cache, "geodata/"+core.GeoSiteFile, syntheticGeoSite("Test-Category"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "cn")
	f.write(f.cache, "geodata/"+core.GeoSiteFile, append(syntheticGeoSite("CN", "Test-Category"), 0x0a, 0x03, 0x89))
	_, err = f.compile(Options{})
	expectValidation(t, err, "malformed GeoSite protobuf")
	preferred := syntheticGeoSite("CN", "Test-Category", "extra")
	f.write(f.cache, "geodata/"+core.GeoSiteFile, preferred)
	c := f.mustCompile()
	if c.Manifest.GeoDataDigests[core.GeoIPFile] != store.SHA256Hex(mmdb) ||
		c.Manifest.GeoDataDigests[core.GeoSiteFile] != store.SHA256Hex(preferred) ||
		!bytes.Equal(c.YAML, fallbackResult.YAML) || c.Manifest.RuntimeInputSHA256 == fallbackResult.Manifest.RuntimeInputSHA256 {
		t.Fatal("GeoData resolution or identity is incorrect")
	}
	topo, err := checkTopology(c.YAML, c.Manifest.Routes)
	if err != nil {
		t.Fatal(err)
	}
	target := ",hoopa-route::overseas"
	want := []string{
		"DOMAIN,priority.example,DIRECT", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR6,2001:db8::/32,DIRECT,no-resolve", "GEOIP,CN,DIRECT,no-resolve",
		"DOMAIN,priority.example" + target, "DOMAIN-SUFFIX,blocked.example" + target,
		"DOMAIN-KEYWORD,keyword" + target, "GEOSITE,test-category" + target,
		"DOMAIN-SUFFIX,dl.google.com,DIRECT",
		"DOMAIN-SUFFIX,a.example" + target, "DOMAIN-SUFFIX,z.example" + target, "MATCH,DIRECT",
	}
	if !slices.Equal(topo.SubRules["hoopa-subrule::overseas"], want) {
		t.Fatalf("incorrect split rules: %v", topo.SubRules)
	}
	f.write(f.cache, "geodata/"+core.GeoIPFile, []byte("bad"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "metadata marker")
	f.assertNoState()
}

func TestUnitCompilerMMDBStructure(t *testing.T) {
	for _, size := range []byte{24, 28, 32} {
		if err := core.ValidateGeoData(core.GeoIPFile, syntheticMMDB(size), nil); err != nil {
			t.Errorf("rejected %d-bit MMDB: %v", size, err)
		}
	}
	for _, tc := range []struct {
		name string
		at   int
		put  byte
	}{
		{"cycle", 2, 0},
		{"separator pointer", 2, 2},
		{"out of bounds", 2, 255},
		{"nonzero separator", 6, 1},
		{"corrupt data record", 22, 0xff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := syntheticMMDB(24)
			data[tc.at] = tc.put
			expectValidation(t, core.ValidateGeoData(core.GeoIPFile, data, nil), "invalid geoip.metadb")
		})
	}
}

func TestUnitCompilerValidationSandboxAndEnvironment(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routing.yaml", []byte("schema_version: v1\nblacklist: [{type: geosite, value: cn}]\n"))
	geo := syntheticGeoSite("CN")
	f.write(f.cache, "geodata/"+core.GeoSiteFile, geo)
	c := f.mustCompile()
	scratch := openTestRoot(t, f.paths.TmpDir)
	bin, err := os.Open("/proc/self/exe") // placeholder FD for the in-process runner
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()
	called := 0
	run := func(_ context.Context, dirFD, configFD, binFD *os.File) ([]byte, error) {
		called++
		if binFD != bin {
			t.Fatal("validation did not receive the caller's binary FD")
		}
		stat, err := dirFD.Stat()
		if err != nil || stat.Mode().Perm() != store.ReadOnlyDirMode {
			t.Fatalf("unsealed validation directory: %v, %v", stat, err)
		}
		cfg, err := io.ReadAll(configFD)
		if err != nil || !bytes.HasPrefix(cfg, c.YAML) {
			t.Fatalf("validation config is not a copy of the candidate: %v", err)
		}
		var decoded struct {
			URLs map[string]string `yaml:"geox-url"`
		}
		if err := yaml.Unmarshal(cfg, &decoded); err != nil || len(decoded.URLs) != 4 {
			t.Fatalf("invalid disabled geox-url mapping: %v, %v", decoded.URLs, err)
		}
		for _, key := range []string{"geoip", "mmdb", "geosite", "asn"} {
			if decoded.URLs[key] != "http://127.0.0.1:0/disabled" {
				t.Fatalf("GeoData URL %q was not disabled", key)
			}
		}
		data, err := store.ReadPinnedGeoData(dirFD, core.GeoSiteFile)
		if err != nil || !bytes.Equal(data, geo) {
			t.Fatalf("incorrect staged GeoData: %v", err)
		}
		return []byte("checked offline"), nil
	}
	if err := Validate(context.Background(), scratch, bin, c.SnapshotBundle, run); err != nil || called != 1 {
		t.Fatalf("validating offline in process: %v (calls %d)", err, called)
	}
	expectValidation(t, Validate(context.Background(), scratch, bin, c.SnapshotBundle,
		func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
			return []byte("remove AND download"), nil
		}), "attempted to replace")
	// Simulate changed GeoData while the validator holds the pinned directory.
	expectValidation(t, Validate(context.Background(), scratch, bin, c.SnapshotBundle,
		func(_ context.Context, dirFD, _, _ *os.File) ([]byte, error) {
			fd := int(dirFD.Fd())
			if err := unix.Fchmod(fd, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := unix.Unlinkat(fd, core.GeoSiteFile, 0); err != nil {
				t.Fatal(err)
			}
			return nil, nil
		}), "staged GeoData changed")
	if entries, err := os.ReadDir(f.paths.TmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("validation left scratch entries: %v (%v)", entries, err)
	}
	f.assertNoState()

	allowed := []string{"PATH", "TZ", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"}
	for _, key := range allowed {
		t.Setenv(key, "kept")
	}
	for _, key := range []string{"HOME", "CLASH_CONFIG_STRING", "CLASH_TEST", "MIHOMO_HOME", "MIHOMO_TEST", "SAFE_PATHS",
		"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "LD_PRELOAD", "LC_CTYPE"} {
		t.Setenv(key, "dropped")
	}
	want := []string{"HOME=/proc/self/fd/3"}
	for _, key := range allowed {
		want = append(want, key+"=kept")
	}
	if env := core.BuildMihomoChildEnv("/proc/self/fd/3"); !slices.Equal(env, want) {
		t.Fatalf("unexpected Mihomo environment: %v", env)
	}
}

// Tier 2 builds the actual CLI entrypoint and uses the local official binary.
// None of these runners or subprocesses are reached by TestUnitCompiler*.
func TestMihomoCompilerValidate(t *testing.T) {
	const mihomo = "/bin/mihomo"
	version := exec.Command(mihomo, "-v")
	version.Env = core.BuildMihomoChildEnv(t.TempDir())
	out, err := version.CombinedOutput()
	if err != nil {
		t.Fatalf("get local Mihomo version: %v", err)
	}
	t.Logf("mihomo -v\n%s", bytes.TrimSpace(out))
	hoopa := filepath.Join(t.TempDir(), "hoopa")
	build := exec.Command("go", "build", "-mod=vendor", "-o", hoopa, "./cmd/hoopa")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOMODCACHE="+t.TempDir())
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Hoopa launcher: %v\n%s", err, out)
	}
	binFD, identity, err := core.OpenMihomoBinary(mihomo)
	if err != nil {
		t.Fatal(err)
	}
	defer binFD.Close()
	if identity.Ino == 0 {
		t.Fatal("Mihomo executable identity is missing")
	}

	t.Run("wireguard_empty_rejected_geodata_and_clean_env", func(t *testing.T) {
		f := newCompilerFixture(t)
		f.cacheSubscription("sub-a", fixtureBytes(t, "sub-wireguard-inline.yaml"))
		routes := strings.Replace(emptyRoutes, "filter: {nodes: [sub-a::gone]}, ", "", 1)
		f.write(f.cfg, "routes.yaml", []byte(routes))
		f.write(f.cfg, "routing.yaml", []byte("schema_version: v1\nwhitelist: [{type: geoip, value: cn}]\nblacklist: [{type: geosite, value: test-category}]\n"))
		f.write(f.cache, "geodata/"+core.GeoSiteFile, syntheticGeoSite("CN", "Test-Category"))
		f.write(f.cache, "geodata/"+core.GeoIPFile, syntheticMMDB(24))
		c := f.mustCompile()
		t.Setenv("CLASH_CONFIG_STRING", "invalid: [")
		t.Setenv("MIHOMO_HOME", t.TempDir())
		t.Setenv("SAFE_PATHS", t.TempDir())
		var output []byte
		run := func(ctx context.Context, dir, config, bin *os.File) ([]byte, error) {
			var err error
			output, err = runPinnedTestHelper(ctx, hoopa, dir, config, bin)
			return output, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := Validate(ctx, openTestRoot(t, f.paths.TmpDir), binFD, c.SnapshotBundle, run); err != nil {
			t.Fatalf("real Mihomo validation: %v\n%s", err, output)
		}
		if !bytes.Contains(output, []byte("test is successful")) || bytes.Contains(output, []byte("remove and download")) {
			t.Fatalf("unexpected Mihomo validation output: %s", output)
		}
		f.assertNoState()
	})

	t.Run("pinned_binary_and_post_open_path_swaps", func(t *testing.T) {
		f := newCompilerFixture(t)
		f.write(f.cfg, "routing.yaml", []byte("schema_version: v1\nblacklist: [{type: geosite, value: cn}]\n"))
		f.write(f.cache, "geodata/"+core.GeoSiteFile, syntheticGeoSite("CN"))
		c := f.mustCompile()
		path := filepath.Join(t.TempDir(), "mihomo")
		copyExecutable(t, mihomo, path)
		pinned, expected, err := core.OpenMihomoBinary(path)
		if err != nil {
			t.Fatal(err)
		}
		defer pinned.Close()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 99\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		var replaced unix.Stat_t
		if err := unix.Stat(path, &replaced); err != nil || (replaced.Ino == expected.Ino && uint64(replaced.Dev) == expected.Dev) {
			t.Fatalf("did not replace the pinned executable inode: %v", err)
		}
		decoy := t.TempDir()
		var output []byte
		run := func(ctx context.Context, dir, config, bin *os.File) ([]byte, error) {
			var actual unix.Stat_t
			if err := unix.Fstat(int(bin.Fd()), &actual); err != nil ||
				actual.Ino != expected.Ino || uint64(actual.Dev) != expected.Dev {
				t.Fatalf("binary FD identity changed: %v", err)
			}
			defer swapTestPath(t, dir.Name(), decoy)()
			const requiredSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
			seals, err := unix.FcntlInt(config.Fd(), unix.F_GET_SEALS, 0)
			if err != nil || seals&requiredSeals != requiredSeals {
				t.Fatalf("validation config must be anonymous and sealed (seals=%x): %v", seals, err)
			}
			output, err = runPinnedTestHelper(ctx, hoopa, dir, config, bin)
			return output, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := Validate(ctx, openTestRoot(t, f.paths.TmpDir), pinned, c.SnapshotBundle, run); err != nil ||
			!bytes.Contains(output, []byte("test is successful")) {
			t.Fatalf("validation with a sealed config after binary and -d swaps: %v\n%s", err, output)
		}
		f.assertNoState()
	})

	t.Run("exec_thread_privileges_and_inherited_fds", func(t *testing.T) {
		probe, _, err := core.OpenMihomoBinary("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
		dir, config := pinTestValidationFiles(t, []byte("rules: []\n"), nil)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := runPinnedTestHelper(ctx, hoopa, dir, config, probe, config)
		if err != nil || !bytes.Contains(out, []byte("NoNewPrivs=1 CapEff.DAC_OVERRIDE=0 CapPrm.DAC_OVERRIDE=0 write=EACCES")) {
			t.Fatalf("launcher privilege/FD probe: %v\n%s", err, out)
		}
		t.Logf("%s", bytes.TrimSpace(out))
	})

	t.Run("corrupt_geodata_cannot_download", func(t *testing.T) {
		var spyHTTPHits atomic.Int32
		spy, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("bind loopback GeoData spy: %v", err)
		}
		server := &httptest.Server{Listener: spy, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			spyHTTPHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		})}}
		server.Start()
		defer server.Close()
		t.Setenv("CLASH_CONFIG_STRING", "")
		for _, tc := range []struct {
			file, rule string
		}{{core.GeoSiteFile, "GEOSITE,cn,DIRECT"}, {core.GeoIPFile, "GEOIP,CN,DIRECT,no-resolve"}} {
			config := fmt.Sprintf("log-level: debug\nrules: [%q]\ngeox-url: {geoip: %q, mmdb: %q, geosite: %q, asn: %q}\n",
				tc.rule, server.URL, server.URL, server.URL, server.URL)
			corrupt := []byte{0x0a, 0xff, 0x80}
			dir, cfgFD := pinTestValidationFiles(t, []byte(config), map[string][]byte{tc.file: corrupt})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			out, err := runPinnedTestHelper(ctx, hoopa, dir, cfgFD, binFD)
			cancel()
			var failed *exec.ExitError
			if !errors.As(err, &failed) || failed.ExitCode() != 1 ||
				!bytes.Contains(bytes.ToLower(out), []byte("permission denied")) {
				t.Fatalf("expected real Mihomo read-only failure for corrupt %s: %v\n%s", tc.file, err, out)
			}
			data, err := store.ReadPinnedGeoData(dir, tc.file)
			if err != nil || !bytes.Equal(data, corrupt) || spyHTTPHits.Load() != 0 {
				t.Fatalf("corrupt %s was changed or fetched: spyHTTPHits=%d, read error=%v", tc.file, spyHTTPHits.Load(), err)
			}
		}
		t.Logf("spyHTTPHits=%d for corrupt GeoSite and MMDB", spyHTTPHits.Load())
	})
}

func runPinnedTestHelper(ctx context.Context, hoopa string, files ...*os.File) ([]byte, error) {
	cmd := exec.CommandContext(ctx, hoopa, "_core-launch", "--validate")
	cmd.Env = os.Environ() // exercise the helper's own environment boundary
	cmd.ExtraFiles = files
	return cmd.CombinedOutput()
}

func copyExecutable(t *testing.T, source, target string) {
	t.Helper()
	in, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Close()); err != nil {
		t.Fatal(err)
	}
}

func swapTestPath(t *testing.T, path, decoy string) func() {
	t.Helper()
	moved := path + ".moved"
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, path); err != nil {
		_ = os.Rename(moved, path)
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
		if err := os.Rename(moved, path); err != nil {
			t.Error(err)
		}
	}
}

func pinTestValidationFiles(t *testing.T, config []byte, geodata map[string][]byte) (*os.File, *os.File) {
	t.Helper()
	root := openTestRoot(t, filepath.Join(t.TempDir(), "scratch"))
	home, err := root.CreateDir("mihomo-home")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = home.SetDirMode(store.PrivateDirMode)
		home.Close()
	})
	for name, data := range geodata {
		if err := home.WriteFileAtomic(name, data, store.ReadOnlyFileMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := home.SetDirMode(store.ReadOnlyDirMode); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFileAtomic("mihomo.yaml", config, store.ReadOnlyFileMode); err != nil {
		t.Fatal(err)
	}
	dir, err := root.OpenPinnedSubdirFD("mihomo-home")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	cfg, err := root.OpenPinnedFileFD("mihomo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cfg.Close() })
	return dir, cfg
}

// The Tier 2 launcher execs this test binary as its pinned executable to
// inspect privileges and attempt a real write on the exact exec path.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "_core-launch" {
		if err := core.RunLaunchHelper(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if slices.Equal(os.Args, []string{"mihomo", "-t", "-d", "/proc/self/fd/3", "-f", "/proc/self/fd/4"}) {
		if err := validateExecProbe(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stdout, "NoNewPrivs=1 CapEff.DAC_OVERRIDE=0 CapPrm.DAC_OVERRIDE=0 write=EACCES")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func validateExecProbe() error {
	for fd := range 5 {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			return fmt.Errorf("expected inherited FD %d: %v", fd, err)
		}
	}
	for _, fd := range []uintptr{5, 6} {
		flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
		if !errors.Is(err, unix.EBADF) && (err != nil || flags&unix.FD_CLOEXEC == 0) {
			return fmt.Errorf("unexpected inherited FD %d: %v", fd, err)
		}
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if !bytes.Contains(data, []byte("NoNewPrivs:\t1\n")) || !bytes.Contains(data, []byte("Umask:\t0077\n")) {
		return errors.New("launcher restrictions were lost across exec")
	}
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&h, &caps[0]); err != nil {
		return err
	}
	if (caps[0].Effective|caps[0].Permitted)&(1<<unix.CAP_DAC_OVERRIDE) != 0 {
		return errors.New("CAP_DAC_OVERRIDE remained after exec")
	}
	err = os.WriteFile("/proc/self/fd/3/probe-write", []byte("should not be created"), 0o600)
	if !errors.Is(err, unix.EACCES) {
		return fmt.Errorf("sealed validation home write returned %v, want EACCES", err)
	}
	return nil
}

func TestUnitCompilerValidateExecErrorDistinctFromConfigRejection(t *testing.T) {
	dir := t.TempDir()
	badBin := filepath.Join(dir, "not-an-elf")
	if err := os.WriteFile(badBin, []byte("not an executable format\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	binFD, _, err := core.OpenMihomoBinary(badBin)
	if err != nil {
		t.Fatal(err)
	}
	defer binFD.Close()
	scratch, err := store.OpenRoot(filepath.Join(dir, "tmp"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch.Close()
	err = core.ValidateConfigFD(context.Background(), scratch, binFD, []byte("mixed-port: 0\n"), nil, nil)
	if !errors.Is(err, core.ErrValidateExec) || errors.Is(err, store.ErrValidation) {
		t.Fatalf("wrong-format executable error=%v, want ErrValidateExec without ErrValidation", err)
	}
}

func TestUnitCompilerFailoverStrategiesAndDiff(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: auto-ut
    type: pinned
    listen_port: 28101
    subscriptions: [sub-a]
    strategy: url-test
    strategy_options:
      url: https://probe.invalid/generate_204
      interval: 120
      tolerance: 0
      timeout: 3000
      lazy: false
  - name: auto-fb
    type: rule-routed
    listen_port: 28102
    subscriptions: [sub-b]
    strategy: fallback
  - name: empty-auto
    type: pinned
    listen_port: 28103
    subscriptions: [sub-a]
    filter:
      include: ['^never$']
    empty_policy: reject
    strategy: url-test
`))
	first := f.mustCompile()
	topo, err := checkTopology(first.YAML, first.Manifest.Routes)
	if err != nil {
		t.Fatalf("checkTopology failed: %v", err)
	}
	byName := make(map[string]store.SnapshotRoute, len(first.Manifest.Routes))
	for _, r := range first.Manifest.Routes {
		byName[r.Name] = r
	}
	ut := byName["auto-ut"]
	if ut.Strategy != "url-test" || ut.AutoGroupName != "hoopa-auto::auto-ut" ||
		slices.Contains(ut.Candidates, ut.AutoGroupName) || len(ut.Candidates) != 3 {
		t.Fatalf("unexpected url-test snapshot route: %+v", ut)
	}
	fb := byName["auto-fb"]
	if fb.Strategy != "fallback" || fb.AutoGroupName != "hoopa-auto::auto-fb" ||
		slices.Contains(fb.Candidates, fb.AutoGroupName) || len(fb.Candidates) != 3 {
		t.Fatalf("unexpected fallback snapshot route: %+v", fb)
	}
	emptyAuto := byName["empty-auto"]
	if !emptyAuto.EmptyRejected || emptyAuto.AutoGroupName != "" || emptyAuto.Strategy != "url-test" {
		t.Fatalf("unexpected empty-auto snapshot route: %+v", emptyAuto)
	}
	groups := selectorByName(topo.Groups)
	utAuto := groups["hoopa-auto::auto-ut"]
	if utAuto.Type != "url-test" || utAuto.URL != "https://probe.invalid/generate_204" ||
		utAuto.Interval != 120 || utAuto.Tolerance == nil || *utAuto.Tolerance != 0 ||
		utAuto.Timeout != 3000 || utAuto.Lazy == nil || *utAuto.Lazy {
		t.Fatalf("unexpected url-test auto group: %+v", utAuto)
	}
	utOuter := groups["hoopa-route::auto-ut"]
	if utOuter.Type != "select" || utOuter.Proxies[0] != "hoopa-auto::auto-ut" || !slices.Equal(utOuter.Proxies[1:], ut.Candidates) {
		t.Fatalf("unexpected url-test outer selector: %+v", utOuter)
	}
	fbAuto := groups["hoopa-auto::auto-fb"]
	if fbAuto.Type != "fallback" || fbAuto.Tolerance != nil || fbAuto.Interval != 300 ||
		fbAuto.Lazy == nil || !*fbAuto.Lazy {
		t.Fatalf("unexpected fallback auto group: %+v", fbAuto)
	}

	// Tampering with tolerance on fallback or dropping outer auto ref must fail checkTopology.
	tampered := bytes.Replace(first.YAML, []byte("name: hoopa-auto::auto-ut\n"), []byte("name: hoopa-auto::wrong\n"), 1)
	if _, err := checkTopology(tampered, first.Manifest.Routes); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("tampered auto group name passed checkTopology: %v", err)
	}

	// Modifying strategy_options (interval) is surfaced in compareSnapshots.
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: auto-ut
    type: pinned
    listen_port: 28101
    subscriptions: [sub-a]
    strategy: url-test
    strategy_options:
      url: https://probe.invalid/generate_204
      interval: 180
      tolerance: 0
      timeout: 3000
      lazy: false
  - name: auto-fb
    type: rule-routed
    listen_port: 28102
    subscriptions: [sub-b]
    strategy: select
  - name: empty-auto
    type: pinned
    listen_port: 28103
    subscriptions: [sub-a]
    filter:
      include: ['^never$']
    empty_policy: reject
    strategy: url-test
`))
	second := f.mustCompile()
	diff, err := compareSnapshots(first.SnapshotBundle, second.SnapshotBundle)
	if err != nil {
		t.Fatalf("compareSnapshots: %v", err)
	}
	changed := make(map[string][]string, len(diff.Changed))
	for _, ch := range diff.Changed {
		changed[ch.Name] = ch.Fields
	}
	if !slices.Equal(changed["auto-ut"], []string{"strategy_options"}) {
		t.Fatalf("auto-ut diff = %v, want [strategy_options]", changed["auto-ut"])
	}
	if !slices.Equal(changed["auto-fb"], []string{"auto_group_name", "strategy"}) {
		t.Fatalf("auto-fb diff = %v, want [auto_group_name strategy]", changed["auto-fb"])
	}
}

func TestUnitCompilerRuleModesAndSubRuleGeoData(t *testing.T) {
	f := newCompilerFixture(t)
	// Subscription with inline rules including DIRECT, REJECT, proxy target, GEOSITE, GEOIP, and MATCH.
	f.cacheSubscription("sub-a", []byte(`proxies:
  - {name: HK-01, type: http, server: 127.0.0.1, port: 8080}
rules:
  - DOMAIN,direct.sub.example,DIRECT
  - DOMAIN-SUFFIX,ads.example,REJECT-DROP
  - DOMAIN-SUFFIX,stream.example,🚀 Proxy
  - GEOSITE,subcat,🚀 Proxy
  - GEOIP,CN,DIRECT
  - MATCH,🚀 Proxy
  - DOMAIN,after-match-ignored.example,DIRECT
`))
	// Subscription without MATCH rule (falls back to MATCH,DIRECT).
	f.cacheSubscription("sub-b", []byte(`proxies:
  - {name: US-01, type: http, server: 127.0.0.1, port: 8081}
rules:
  - DOMAIN-KEYWORD,cloud,ProxyGroup
`))
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist:
  - {type: domain, value: local-allow.example}
blacklist:
  - {type: domain_suffix, value: local-block.example}
gfwlist:
  enabled: false
`))
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: r-hybrid
    type: rule-routed
    listen_port: 28301
    subscriptions: [sub-a, sub-b]
    rule_mode: hybrid
    rule_source: sub-a
  - name: r-sub
    type: rule-routed
    listen_port: 28302
    subscriptions: [sub-a]
    rule_mode: subscription
  - name: r-fallback
    type: rule-routed
    listen_port: 28303
    subscriptions: [sub-b]
    rule_mode: subscription
  - name: r-empty-sub
    type: rule-routed
    listen_port: 28304
    subscriptions: [sub-a]
    filter:
      include: ['^never$']
    empty_policy: reject
    rule_mode: subscription
`))

	// Missing GeoData required by subscription inline rules must fail compilation.
	_, err := f.compile(Options{})
	expectValidation(t, err, "required geoip.metadb")
	f.write(f.cache, "geodata/"+core.GeoIPFile, syntheticMMDB(24))
	_, err = f.compile(Options{})
	expectValidation(t, err, "required geosite.dat")
	f.write(f.cache, "geodata/"+core.GeoSiteFile, syntheticGeoSite("CN", "other"))
	_, err = f.compile(Options{})
	expectValidation(t, err, "subcat")

	// Provide matching GeoSite category and compile.
	f.write(f.cache, "geodata/"+core.GeoSiteFile, syntheticGeoSite("CN", "subcat"))
	c := f.mustCompile()
	topo, err := checkTopology(c.YAML, c.Manifest.Routes)
	if err != nil {
		t.Fatalf("checkTopology failed: %v", err)
	}

	wantHybrid := []string{
		"DOMAIN,local-allow.example,DIRECT",
		"DOMAIN-SUFFIX,local-block.example,hoopa-route::r-hybrid",
		"DOMAIN,direct.sub.example,DIRECT",
		"DOMAIN-SUFFIX,ads.example,REJECT",
		"DOMAIN-SUFFIX,stream.example,hoopa-route::r-hybrid",
		"GEOSITE,subcat,hoopa-route::r-hybrid",
		"GEOIP,CN,DIRECT,no-resolve",
		"MATCH,hoopa-route::r-hybrid",
	}
	if !slices.Equal(topo.SubRules["hoopa-subrule::r-hybrid"], wantHybrid) {
		t.Fatalf("hybrid rules = %v\nwant %v", topo.SubRules["hoopa-subrule::r-hybrid"], wantHybrid)
	}
	wantSub := []string{
		"DOMAIN,direct.sub.example,DIRECT",
		"DOMAIN-SUFFIX,ads.example,REJECT",
		"DOMAIN-SUFFIX,stream.example,hoopa-route::r-sub",
		"GEOSITE,subcat,hoopa-route::r-sub",
		"GEOIP,CN,DIRECT,no-resolve",
		"MATCH,hoopa-route::r-sub",
	}
	if !slices.Equal(topo.SubRules["hoopa-subrule::r-sub"], wantSub) {
		t.Fatalf("subscription rules = %v\nwant %v", topo.SubRules["hoopa-subrule::r-sub"], wantSub)
	}
	wantFallback := []string{
		"DOMAIN-KEYWORD,cloud,hoopa-route::r-fallback",
		"MATCH,DIRECT",
	}
	if !slices.Equal(topo.SubRules["hoopa-subrule::r-fallback"], wantFallback) {
		t.Fatalf("fallback MATCH rules = %v\nwant %v", topo.SubRules["hoopa-subrule::r-fallback"], wantFallback)
	}
	wantEmptySub := []string{
		"DOMAIN,direct.sub.example,DIRECT",
		"DOMAIN-SUFFIX,ads.example,REJECT",
		"DOMAIN-SUFFIX,stream.example,REJECT",
		"GEOSITE,subcat,REJECT",
		"GEOIP,CN,DIRECT,no-resolve",
		"MATCH,REJECT",
	}
	if !slices.Equal(topo.SubRules["hoopa-subrule::r-empty-sub"], wantEmptySub) {
		t.Fatalf("empty-rejected subscription rules = %v\nwant %v", topo.SubRules["hoopa-subrule::r-empty-sub"], wantEmptySub)
	}

	// Verify compareSnapshots reports rule_mode and policy_rules changes.
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: r-hybrid
    type: rule-routed
    listen_port: 28301
    subscriptions: [sub-a, sub-b]
    rule_mode: custom
  - name: r-sub
    type: rule-routed
    listen_port: 28302
    subscriptions: [sub-a]
    rule_mode: subscription
  - name: r-fallback
    type: rule-routed
    listen_port: 28303
    subscriptions: [sub-b]
    rule_mode: subscription
  - name: r-empty-sub
    type: rule-routed
    listen_port: 28304
    subscriptions: [sub-a]
    filter:
      include: ['^never$']
    empty_policy: reject
    rule_mode: subscription
`))
	second := f.mustCompile()
	diff, err := compareSnapshots(c.SnapshotBundle, second.SnapshotBundle)
	if err != nil {
		t.Fatalf("compareSnapshots: %v", err)
	}
	if len(diff.Changed) != 1 || diff.Changed[0].Name != "r-hybrid" ||
		!slices.Equal(diff.Changed[0].Fields, []string{"policy_rules", "rule_mode"}) {
		t.Fatalf("unexpected rule_mode diff: %+v", diff.Changed)
	}

	// validSubRules rejects unknown terminal targets.
	if validSubRules([]string{"MATCH,other-group"}, "hoopa-route::r-sub") {
		t.Fatal("validSubRules accepted an arbitrary MATCH target")
	}
}

func TestUnitCompilerRejectRulePriorityAndGeoSiteScan(t *testing.T) {
	f := newCompilerFixture(t)
	f.write(f.cfg, "routes.yaml", []byte(`schema_version: v1
routes:
  - name: split
    type: rule-routed
    listen_port: 28311
    subscriptions: [sub-a]
`))
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist:
  - {type: domain, value: allow.ads.example}
reject:
  - {type: domain_suffix, value: ads.example}
  - {type: ip_cidr, value: 198.51.100.0/24}
blacklist:
  - {type: domain_suffix, value: ads.example}
gfwlist:
  enabled: false
  fetch: {mode: direct}
`))
	c := f.mustCompile()
	topo, err := checkTopology(c.YAML, c.Manifest.Routes)
	if err != nil {
		t.Fatalf("checkTopology failed: %v", err)
	}
	want := []string{
		"DOMAIN,allow.ads.example,DIRECT",
		"DOMAIN-SUFFIX,ads.example,REJECT",
		"IP-CIDR,198.51.100.0/24,REJECT,no-resolve",
		"DOMAIN-SUFFIX,ads.example,hoopa-route::split",
		"MATCH,DIRECT",
	}
	if !slices.Equal(topo.SubRules["hoopa-subrule::split"], want) {
		t.Fatalf("compiled sub-rules = %v, want %v", topo.SubRules["hoopa-subrule::split"], want)
	}

	// GEOSITE inside reject triggers GeoData validation and fails closed when missing.
	f.write(f.cfg, "routing.yaml", []byte(`schema_version: v1
whitelist: []
reject:
  - {type: geosite, value: category-ads-all}
blacklist: []
gfwlist:
  enabled: false
  fetch: {mode: direct}
`))
	if _, err := f.compile(Options{Secret: DryRunSecret}); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("expected ErrValidation when geosite.dat missing for reject rule, got %v", err)
	}
}
