package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4ApplyDryRunStoppedTailscaleRestartOutput(t *testing.T) {
	f := newDryRunFixture(t, "/bin/true")
	f.app.validateDryRun = dryRunStub
	keyPath := filepath.Join(t.TempDir(), "corp.key")
	writeKey := func(key string) { dryRunMust(t, os.WriteFile(keyPath, []byte(key+"\n"), 0o600)) }
	writeKey("fixture-key")
	base := store.ExtraMihomoOutbound{Name: "corp", AuthKeyFile: keyPath}
	writeConfig := func(outbounds ...store.ExtraMihomoOutbound) {
		dryRunMust(t, store.WriteTailscaleConfig(f.config, store.TailscaleConfig{ExtraMihomoOutbounds: outbounds}))
	}
	preview := func(t *testing.T, restart bool) {
		t.Helper()
		const notice = "Mihomo restart required by native Tailscale outbound changes."
		human, _ := f.call(ExitOK, "apply", "--dry-run")
		if strings.Contains(human, notice) != restart {
			t.Fatalf("human dry run (want restart=%v): %s", restart, human)
		}
		raw, _ := f.call(ExitOK, "--json", "apply", "--dry-run")
		data := us3JSON[map[string]json.RawMessage](t, raw)
		mode, present := data["planned_exec_mode"]
		if present != restart || restart && string(mode) != `"restart"` {
			t.Fatalf("JSON dry run (want restart=%v): %s", restart, raw)
		}
	}
	writeConfig(base)
	t.Run("no publication", func(t *testing.T) { preview(t, false) })
	lock, err := f.paths.LockConfig(false)
	dryRunMust(t, err)
	prior, err := compiler.Compile(lock, f.cache, compiler.Options{Secret: compiler.DryRunSecret, StateDir: f.paths.StateDir})
	dryRunMust(t, lock.Close())
	dryRunMust(t, err)
	state := f.stateRoot()
	dryRunMust(t, store.StageSnapshot(state, "0000000000000001", prior.Manifest, prior.YAML))
	now := time.Now().UTC()
	dryRunMust(t, state.WriteJSONAtomic(store.RuntimeStateFile, store.RuntimeState{
		ConfigDir: f.paths.ConfigDir, CoreHealth: "stopped", ActiveSnapshotID: prior.Manifest.SnapshotID,
		VerifiedAt: &now, Routes: map[string]store.ActiveRouteState{},
	}))
	changed := base
	changed.MagicDNS = true
	for _, tc := range []struct {
		name     string
		outbound []store.ExtraMihomoOutbound
		rotate   bool
		restart  bool
	}{
		{name: "addition", outbound: []store.ExtraMihomoOutbound{base, {Name: "spare"}}, restart: true},
		{name: "removal", restart: true},
		{name: "MagicDNS change", outbound: []store.ExtraMihomoOutbound{changed}, restart: true},
		{name: "auth key rotation", outbound: []store.ExtraMihomoOutbound{base}, rotate: true, restart: true},
		{name: "unchanged", outbound: []store.ExtraMihomoOutbound{base}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeKey("fixture-key")
			if tc.rotate {
				writeKey("rotated-fixture-key")
			}
			writeConfig(tc.outbound...)
			preview(t, tc.restart)
		})
	}
	t.Run("last known good without active publication", func(t *testing.T) {
		dryRunMust(t, state.WriteJSONAtomic(store.RuntimeStateFile, store.RuntimeState{
			ConfigDir: f.paths.ConfigDir, CoreHealth: "stopped", LKGSnapshotID: prior.Manifest.SnapshotID,
			LKGVerifiedAt: &now, Routes: map[string]store.ActiveRouteState{},
		}))
		writeConfig(base)
		preview(t, false)
		writeConfig()
		preview(t, true)
	})
}

func TestV4TailscaleOutboundCLIAndReferentialIntegrity(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		app := App{Stdout: &stdout, Stderr: &stderr}
		code := app.Run(append([]string{"--home", home}, args...))
		return code, stdout.String(), stderr.String()
	}

	// Default show -> disabled, configured=false.
	code, out, errOut := run("--json", "tailscale", "show")
	if code != ExitOK {
		t.Fatalf("tailscale show failed (%d): %s %s", code, out, errOut)
	}
	var env struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data["mode"] != "disabled" || env.Data["configured"] != false {
		t.Fatalf("unexpected default show JSON: %s", out)
	}

	// Enable userspace mode + outbound.
	if code, out, errOut = run("tailscale", "mode", "set", "userspace"); code != ExitOK {
		t.Fatalf("mode set userspace failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut = run("tailscale", "userspace", "set", "--outbound", "true", "--outbound-listen", "127.0.0.1:18255"); code != ExitOK {
		t.Fatalf("userspace set outbound failed (%d): %s %s", code, out, errOut)
	}

	// Create leaf pool and pinned route referencing tailscale "default".
	if code, out, errOut = run("pool", "add", "tailnet", "--tailscale", "default"); code != ExitOK {
		t.Fatalf("pool add --tailscale failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut = run("route", "add", "ts-direct", "--type", "pinned", "--port", "18201", "--tailscale", "default"); code != ExitOK {
		t.Fatalf("route add --tailscale failed (%d): %s %s", code, out, errOut)
	}

	// Port collision with userspace.outbound.listen must be rejected.
	if code, _, errOut = run("route", "add", "bad-port", "--type", "pinned", "--port", "18255", "--tailscale", "default"); code != ExitValidation {
		t.Fatalf("expected validation error for colliding port 18255, got code=%d stderr=%q", code, errOut)
	}

	// Disabling userspace.outbound or switching mode while referenced must fail referential integrity.
	if code, _, errOut = run("tailscale", "userspace", "set", "--outbound", "false"); code != ExitValidation || !strings.Contains(errOut, "referenced") {
		t.Fatalf("expected referential integrity failure on disable outbound, got code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut = run("tailscale", "mode", "set", "host"); code != ExitValidation || !strings.Contains(errOut, "referenced") {
		t.Fatalf("expected referential integrity failure on mode switch, got code=%d stderr=%q", code, errOut)
	}

	// Anti-loop: setting control_proxy to a Tailscale-only pinned route must fail.
	if code, _, errOut = run("tailscale", "userspace", "set", "--control-proxy-route", "ts-direct"); code != ExitValidation || !strings.Contains(errOut, "loop") {
		t.Fatalf("expected anti-loop validation failure, got code=%d stderr=%q", code, errOut)
	}

	// Remove references -> disabling outbound now succeeds.
	if code, out, errOut = run("pool", "remove", "tailnet"); code != ExitOK {
		t.Fatalf("pool remove failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut = run("route", "remove", "ts-direct"); code != ExitOK {
		t.Fatalf("route remove failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut = run("tailscale", "userspace", "set", "--outbound", "false"); code != ExitOK {
		t.Fatalf("expected disable outbound to succeed after unreferencing (%d): %s %s", code, out, errOut)
	}
}

func TestV4TailscaleCLIControlProxyGraph(t *testing.T) {
	home := t.TempDir()
	cfg := store.TailscaleConfig{Mode: "userspace"}
	cfg.Userspace.Outbound.Enabled = true
	paths := writeCLITailscaleConfig(t, home, cfg)
	subFile := filepath.Join(home, "fixture.yaml")
	opsMust(t, os.WriteFile(subFile, []byte("proxies:\n- {name: regular, type: socks5, server: 192.0.2.10, port: 1080}\n"), 0600))
	if code, out, stderr := runGateApp(home, "sub", "add", "test-sub", "--file", subFile); code != ExitOK {
		t.Fatalf("fixture subscription (%d): %s %s", code, out, stderr)
	}
	root, err := store.OpenRoot(paths.ConfigDir, false)
	opsMust(t, err)
	defer root.Close()
	opsMust(t, root.WriteFileAtomic(store.RoutesFile, []byte(`schema_version: v1
routes:
- {name: mixed, type: pinned, listen_port: 18700, subscriptions: [test-sub], tailscale: [default]}
- name: filtered
  type: pinned
  listen_port: 18701
  subscriptions: [test-sub]
  tailscale: [default]
  filter: {include: ['hoopa-ts-.*']}
- {name: graph, type: rule-routed, rule_mode: rules, default_target: REJECT, listen_port: 18702}
- {name: remote, type: external, proxy_url: 'http://192.0.2.4:8080'}
`), 0600))
	opsMust(t, root.WriteFileAtomic("routing.yaml", []byte(`schema_version: v1
rules:
- {type: DOMAIN, value: example.test, target: composite}
`), 0600))
	pools := `schema_version: v1
pools:
- {name: composite, pools: [leaf]}
- name: leaf
  subscriptions: [test-sub]
  tailscale: [default]
`
	opsMust(t, root.WriteFileAtomic(store.PoolsFile, []byte(pools), 0600))
	check := func(routeName string, exit int, message string) {
		t.Helper()
		code, out, stderr := runGateApp(home, "tailscale", "userspace", "set", "--control-proxy-route", routeName)
		if code != exit || !strings.Contains(stderr, message) {
			t.Fatalf("control_proxy route %q (%d, want %d): %s %s", routeName, code, exit, out, stderr)
		}
	}
	check("filtered", ExitValidation, "routing loop")
	check("mixed", ExitOK, "")
	check("graph", ExitOK, "")
	opsMust(t, root.WriteFileAtomic(store.PoolsFile, []byte(pools+"  filter: {include: ['hoopa-ts-.*']}\n"), 0600))
	check("graph", ExitValidation, "routing loop")
	check("remote", ExitValidation, "loopback HTTP")
}

func TestV4TailscaleCLIPresetCrossReferences(t *testing.T) {
	host := store.DefaultConfig()
	for _, tc := range []struct {
		name   string
		preset store.GatePreset
		want   string
	}{
		{"missing route", store.GatePreset{Route: "missing"}, "undeclared route"},
		{"daemon port", store.GatePreset{Target: host.Daemon.Listen}, "daemon.listen"},
		{"controller port", store.GatePreset{Target: host.Core.ControllerListen}, "core.controller_listen"},
		{"outbound port", store.GatePreset{Target: "127.0.0.1:18739"}, "userspace.outbound.listen"},
		{"valid", store.GatePreset{Target: "127.0.0.1:18888"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			cfg := store.TailscaleConfig{Mode: "userspace", Gate: store.GatePolicyConfig{
				Presets: map[string]store.GatePreset{"demo": tc.preset},
			}}
			paths := writeCLITailscaleConfig(t, home, cfg)
			code, out, stderr := runGateApp(home, "tailscale", "userspace", "set",
				"--outbound", "true", "--outbound-listen", "127.0.0.1:18739")
			if tc.want == "" && code != ExitOK || tc.want != "" && (code != ExitValidation || !strings.Contains(stderr, tc.want)) {
				t.Fatalf("edit (%d): %s %s", code, out, stderr)
			}
			if tc.want != "" {
				root, err := store.OpenRootReadOnly(paths.ConfigDir)
				opsMust(t, err)
				defer root.Close()
				onDisk, _, err := store.LoadTailscaleConfig(root)
				opsMust(t, err)
				if onDisk.Userspace.Outbound.Enabled {
					t.Fatal("invalid edit was saved")
				}
			}
		})
	}
}

func TestV4TailscaleCLIAuthFileStatusAndBinaryFlags(t *testing.T) {
	home := t.TempDir()
	const secret = "opaque-cli-key-fixture"
	key := filepath.Join(home, "auth.key")
	opsMust(t, os.WriteFile(key, []byte(secret+"\n"), 0600))
	paths := writeCLITailscaleConfig(t, home, store.TailscaleConfig{Mode: "userspace"})
	bin := filepath.Join(home, "custom-tailscale")
	code, out, stderr := runGateApp(home, "tailscale", "userspace", "set", "--auth-key-file", key,
		"--tailscaled-binary", "packaged-tailscaled", "--tailscale-binary", bin)
	if code != ExitOK {
		t.Fatalf("configure binaries and auth key file (%d): %s %s", code, out, stderr)
	}
	root, err := store.OpenRootReadOnly(paths.ConfigDir)
	opsMust(t, err)
	defer root.Close()
	cfg, _, err := store.LoadTailscaleConfig(root)
	opsMust(t, err)
	if cfg.Userspace.TailscaledBinary != "packaged-tailscaled" || cfg.Userspace.TailscaleBinary != bin {
		t.Fatalf("binary flags did not set schema fields: %+v", cfg.Userspace)
	}

	for _, jsonFlag := range [][]string{nil, {"--json"}} {
		args := append(jsonFlag, "tailscale", "show")
		code, out, stderr := runGateApp(home, args...)
		if code != ExitOK || !strings.Contains(out, "configured_ok") || strings.Contains(out+stderr, secret) {
			t.Fatalf("auth key status (%d): %s %s", code, out, stderr)
		}
	}
	code, out, stderr = runGateApp(home, "--json", "tailscale", "outbound", "show", secret)
	if code != ExitValidation || strings.Contains(out+stderr, secret) || !strings.Contains(out, "<redacted>") {
		t.Fatalf("Tailscale config error leaked loaded key (%d): %s %s", code, out, stderr)
	}
}

func TestV4TailscaleCLIExternalControlProxyAliases(t *testing.T) {
	home := t.TempDir()
	cfg := store.TailscaleConfig{Mode: "userspace"}
	cfg.Userspace.Outbound.Enabled = true
	paths := writeCLITailscaleConfig(t, home, cfg)
	root, err := store.OpenRoot(paths.ConfigDir, false)
	opsMust(t, err)
	defer root.Close()
	writeRoutes := func(managed bool) {
		t.Helper()
		input := `schema_version: v1
routes:
- {name: alias, type: external, proxy_url: 'http://[::1]:18705'}
- {name: independent, type: external, proxy_url: 'http://localhost:18706'}
`
		if managed {
			input += "- {name: managed, type: pinned, listen_port: 18705, tailscale: [default]}\n"
		}
		opsMust(t, root.WriteFileAtomic(store.RoutesFile, []byte(input), store.PrivateFileMode))
	}
	check := func(name string, want int, message string) {
		t.Helper()
		code, out, stderr := runGateApp(home, "tailscale", "userspace", "set", "--control-proxy-route", name)
		if code != want || !strings.Contains(stderr, message) {
			t.Fatalf("control_proxy route %q (%d, want %d): %s %s", name, code, want, out, stderr)
		}
	}
	writeRoutes(true)
	check("alias", ExitValidation, "routing loop")
	check("independent", ExitOK, "")

	// Publish the managed route and then remove its declaration, leaving its
	// original listener live until apply. Alias selection still checks it.
	state, err := store.OpenRoot(paths.StateDir, true)
	opsMust(t, err)
	defer state.Close()
	lock, err := paths.LockConfig(false)
	opsMust(t, err)
	candidate, err := compiler.Compile(lock, nil, compiler.Options{Secret: compiler.DryRunSecret, StateDir: paths.StateDir})
	opsMust(t, lock.Close())
	opsMust(t, err)
	opsMust(t, store.StageSnapshot(state, "0000000000000001", candidate.Manifest, candidate.YAML))
	opsMust(t, state.WriteJSONAtomic(store.RuntimeStateFile, store.RuntimeState{
		ConfigDir: paths.ConfigDir, CoreHealth: "healthy", ActiveSnapshotID: candidate.Manifest.SnapshotID,
		Routes: map[string]store.ActiveRouteState{"managed": {
			Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18705, ProxyURL: "http://127.0.0.1:18705", Status: "available",
		}},
	}))
	writeRoutes(false)
	check("alias", ExitValidation, "aliases an ineligible published route")
	check("independent", ExitOK, "")
	now := time.Now()
	opsMust(t, store.WriteGateRuntimeState(state, store.GateRuntimeState{
		SchemaVersion: store.SchemaVersion, Mode: "host", SocketPath: filepath.Join(paths.StateDir, "fixture.sock"),
		Leases: map[string]store.GateLease{"published": {
			Name: "published", TargetKind: "route", RouteName: "managed", Target: "127.0.0.1:18705",
			Proto: "tcp", Port: 28567, OpenedAt: now, ExpiresAt: now.Add(time.Hour),
		}},
	}))
	check("alias", ExitRouteUnavailable, "exposed through Gate")
}
