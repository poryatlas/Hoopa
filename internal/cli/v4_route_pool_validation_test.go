package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4RoutePoolProspectiveTailscaleValidation(t *testing.T) {
	home := t.TempDir()
	ts := store.TailscaleConfig{Mode: "userspace"}
	ts.Userspace.Outbound.Enabled = true
	ts.Gate.Presets = map[string]store.GatePreset{"demo": {Route: "web"}}
	paths := writeCLITailscaleConfig(t, home, ts)
	root, err := store.OpenRoot(paths.ConfigDir, false)
	opsMust(t, err)
	defer root.Close()
	fixture := filepath.Join(home, "fixture.yaml")
	opsMust(t, os.WriteFile(fixture, []byte("proxies: [{name: regular, type: socks5, server: 192.0.2.10, port: 1080}]\n"), 0o600))
	check := func(wantCode int, wantMessage string, args ...string) {
		t.Helper()
		code, out, stderr := runGateApp(home, args...)
		if code != wantCode || !strings.Contains(stderr, wantMessage) {
			t.Fatalf("%v returned %d, want %d and %q\n%s%s", args, code, wantCode, wantMessage, out, stderr)
		}
	}
	ok := func(args ...string) {
		t.Helper()
		check(ExitOK, "", args...)
	}
	ok("sub", "add", "fixture", "--file", fixture)
	opsMust(t, root.WriteFileAtomic(store.RoutesFile, []byte(`schema_version: v1
routes:
- {name: web, type: external, proxy_url: 'http://127.0.0.1:18711'}
- {name: login, type: external, proxy_url: 'http://127.0.0.1:18712'}
- {name: mixed, type: pinned, listen_port: 18713, subscriptions: [fixture], tailscale: [default]}
- {name: graph, type: rule-routed, listen_port: 18714, rule_mode: rules, default_target: composite}
`), 0o600))
	opsMust(t, root.WriteFileAtomic(store.PoolsFile, []byte(`schema_version: v1
pools:
- {name: composite, pools: [leaf]}
- {name: leaf, subscriptions: [fixture], tailscale: [default]}
- {name: tail-only, tailscale: [default]}
`), 0o600))
	control := func(name string) {
		t.Helper()
		ok("tailscale", "userspace", "set", "--control-proxy-route", name)
	}
	readConfig := func(t *testing.T) map[string][]byte {
		t.Helper()
		files := make(map[string][]byte)
		for _, name := range []string{store.ConfigFile, store.RoutesFile, store.PoolsFile, store.TailscaleFile} {
			data, err := os.ReadFile(filepath.Join(paths.ConfigDir, name))
			opsMust(t, err)
			files[name] = data
		}
		return files
	}
	for _, tc := range []struct {
		name, control, defaultRoute, message string
		args                                 []string
	}{
		{"preset route removal", "login", "web", "gate.presets.demo.route references undeclared route", []string{"route", "remove", "web"}},
		{"control route removal", "login", "login", "control_proxy.route", []string{"route", "remove", "login"}},
		{"nonloopback control route", "login", "login", "loopback HTTP", []string{"route", "update", "login", "--url", "http://192.0.2.21:18712"}},
		{"control route filter", "mixed", "mixed", "routing loop", []string{"route", "update", "mixed", "--include", "^hoopa-ts-"}},
		{"control route target", "graph", "graph", "routing loop", []string{"route", "update", "graph", "--default-target", "tail-only"}},
		{"nested pool filter", "graph", "graph", "routing loop", []string{"pool", "update", "leaf", "--exclude", "^fixture::"}},
		{"nested pool members", "graph", "graph", "routing loop", []string{"pool", "update", "composite", "--pool", "tail-only"}},
		{"referenced pool removal", "graph", "graph", "referenced by composite pool", []string{"pool", "remove", "leaf"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control(tc.control)
			ok("route", "default", "set", tc.defaultRoute)
			before := readConfig(t)
			check(ExitValidation, tc.message, tc.args...)
			for name, after := range readConfig(t) {
				if !bytes.Equal(before[name], after) {
					t.Errorf("rejected edit changed %s", name)
				}
			}
		})
	}
	control("graph")
	ok("route", "add", "unrelated", "--type", "external", "--url", "http://127.0.0.1:18715")
	ok("route", "update", "unrelated", "--desc", "new description")
	ok("route", "remove", "unrelated")
	ok("pool", "add", "unrelated", "--sub", "fixture")
	ok("pool", "update", "unrelated", "--tailscale", "default")
	ok("pool", "remove", "unrelated")
}
