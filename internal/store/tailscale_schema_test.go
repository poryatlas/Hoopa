package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV4TailscaleStoreManagedFilesRequireOwnerOnlyMode(t *testing.T) {
	root, err := OpenRoot(filepath.Join(canonicalTempDir(t), "managed"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, _, exists, err := LoadTailscaleConfigBytes(root); exists || err != nil {
		t.Fatalf("missing Tailscale config: exists=%v err=%v", exists, err)
	}
	if _, exists, err := ReadGateRuntimeState(root); exists || err != nil {
		t.Fatalf("missing Gate state: exists=%v err=%v", exists, err)
	}
	if err := WriteTailscaleConfig(root, DefaultTailscaleConfig()); err != nil {
		t.Fatal(err)
	}
	state := GateRuntimeState{
		Mode: "userspace", IdentityMode: "persistent", SocketPath: "/tmp/gate.sock",
		Process: &GateProcessIdentity{PID: 100, BootID: "boot", Starttime: 1, UID: os.Geteuid(), ExeIno: 1},
	}
	if err := WriteGateRuntimeState(root, state); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{TailscaleFile, GateStateFile} {
		if err := os.Chmod(filepath.Join(root.Path(), name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, exists, err := LoadTailscaleConfigBytes(root); !exists || !errors.Is(err, ErrValidation) {
		t.Fatalf("loose config file: exists=%v err=%v", exists, err)
	}
	if _, exists, err := ReadGateRuntimeState(root); !exists || !errors.Is(err, ErrValidation) {
		t.Fatalf("loose state file: exists=%v err=%v", exists, err)
	}

	configPath := filepath.Join(root.Path(), TailscaleFile)
	if err := os.Rename(configPath, configPath+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configPath+".real", PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(configPath+".real", configPath); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := LoadTailscaleConfig(root); !exists || !errors.Is(err, ErrValidation) {
		t.Fatalf("symlink config file: exists=%v err=%v", exists, err)
	}

	state.SchemaVersion = SchemaVersion
	state.Process.UID = os.Geteuid() + 1
	// Write raw state to exercise verification on the read path.
	if err := root.WriteJSONAtomic(GateStateFile, state); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := ReadGateRuntimeState(root); !exists || !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "UID") {
		t.Fatalf("mismatched persisted process UID: exists=%v err=%v", exists, err)
	}
}

func TestV4TailscaleStorePresetCrossReferences(t *testing.T) {
	cfg := DefaultTailscaleConfig()
	cfg.Mode = "userspace"
	cfg.Userspace.Outbound = UserspaceOutboundConfig{Enabled: true, ExitNode: "auto:any"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("userspace auto:any: %v", err)
	}
	cfg.ExtraMihomoOutbounds = []ExtraMihomoOutbound{{Name: "native", ExitNode: "auto:any"}}
	if err := cfg.Validate(); !errors.Is(err, ErrValidation) {
		t.Fatalf("native auto:any validation: %v", err)
	}
	for _, exit := range []string{"100.64.0.5", "exit.example.ts.net"} {
		cfg.ExtraMihomoOutbounds[0].ExitNode = exit
		if err := cfg.Validate(); err != nil {
			t.Fatalf("native exit node %q: %v", exit, err)
		}
	}

	cfg.Gate.Presets = map[string]GatePreset{"preview": {Route: "work"}}
	routes := map[string]struct{}{"work": {}}
	const daemon, controller = "127.0.0.1:11800", "[::1]:11801"
	if err := ValidateTailscaleConfigCrossRefs(cfg, routes, daemon, controller); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTailscaleConfigCrossRefs(cfg, nil, daemon, controller); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTailscaleConfigCrossRefs(cfg, map[string]struct{}{}, daemon, controller); !errors.Is(err, ErrValidation) {
		t.Fatalf("undeclared route validation: %v", err)
	}
	for _, target := range []string{"[::1]:11800", "http://127.0.0.1:11801/health", "https+insecure://127.0.0.1:10855/"} {
		cfg.Gate.Presets["preview"] = GatePreset{Target: target}
		if err := ValidateTailscaleConfigCrossRefs(cfg, routes, daemon, controller); !errors.Is(err, ErrValidation) {
			t.Fatalf("reserved target %q validation: %v", target, err)
		}
	}
	cfg.Gate.Presets["preview"] = GatePreset{Target: "http://127.0.0.1:8080/health"}
	if err := ValidateTailscaleConfigCrossRefs(cfg, routes, daemon, controller); err != nil {
		t.Fatal(err)
	}
}

func TestV4TailscaleStoreRedactValue(t *testing.T) {
	const loginURL = "https://login.tailscale.com/a/123456"
	const extra = "opaque-loaded-key"
	tokenFields := map[string]string{
		"auth_key": "my-auth-key", "auth-key": "other-auth-key", "Authorization": "private-header",
		"token": "private-token", "secret": "private-secret", "password": "private-password",
	}
	input := map[string]any{
		"nested": []any{
			tokenFields,
			map[string]any{"items": []string{"plain", "using tskey-auth-test_suffix or " + extra}, "auth_url": loginURL},
			json.RawMessage(`{"value":42,"secret":"raw-message-secret"}`),
		},
	}
	clean := RedactValue(input, extra).(map[string]any)
	nested := clean["nested"].([]any)
	for key, value := range nested[0].(map[string]any) {
		if value != redacted {
			t.Fatalf("field %q remained visible", key)
		}
	}
	payload := nested[1].(map[string]any)
	items := payload["items"].([]any)
	if payload["auth_url"] != loginURL || items[0] != "plain" || items[1] != "using <redacted> or <redacted>" {
		t.Fatalf("unexpected redaction result: %#v", payload)
	}
	if raw := nested[2].(map[string]any); raw["value"] != json.Number("42") || raw["secret"] != redacted {
		t.Fatalf("embedded JSON: %#v", raw)
	}
	if tokenFields["auth_key"] != "my-auth-key" {
		t.Fatal("redaction modified the input")
	}
}

func TestV4TailscaleStoreConfigValidation(t *testing.T) {
	dir := canonicalTempDir(t)
	root, err := OpenRoot(filepath.Join(dir, "config"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Absent file returns disabled zero-effect defaults.
	cfg, exists, err := LoadTailscaleConfig(root)
	if err != nil || exists {
		t.Fatalf("absent load: exists=%v err=%v", exists, err)
	}
	if !cfg.IsZeroEffect() || cfg.EffectiveMode() != "disabled" {
		t.Fatalf("expected zero-effect disabled default, got %+v", cfg)
	}

	// Host mode defaults coexistence flags to true.
	hostCfg := TailscaleConfig{SchemaVersion: SchemaVersion, Mode: "host"}
	if err := WriteTailscaleConfig(root, hostCfg); err != nil {
		t.Fatalf("write host config: %v", err)
	}
	loaded, exists, err := LoadTailscaleConfig(root)
	if err != nil || !exists {
		t.Fatalf("load host config: exists=%v err=%v", exists, err)
	}
	coex := loaded.EffectiveCoexistence()
	if !coex.DirectTailnetCIDRs || !coex.DirectTSNetSuffix {
		t.Fatalf("expected host mode coexistence defaults true, got %+v", coex)
	}

	// Reject inline plaintext auth_key / auth-key (strict unknown-field decode).
	for _, badYAML := range []string{
		"schema_version: v1\nmode: userspace\nuserspace:\n  auth_key: tskey-auth-secret123\n",
		"schema_version: v1\nmode: userspace\nuserspace:\n  auth-key: tskey-auth-secret123\n",
		"schema_version: v1\nmode: invalid\n",
		"schema_version: v1\nmode: userspace\nuserspace:\n  control_url: http://headscale.example.com\n",
		"schema_version: v1\nmode: userspace\nuserspace:\n  outbound:\n    enabled: true\n    listen: 0.0.0.0:10855\n",
		"schema_version: v1\nmode: userspace\nuserspace:\n  outbound:\n    exit_node_allow_lan_access: true\n",
		"schema_version: v1\nmode: userspace\nuserspace:\n  network:\n    control_proxy:\n      mode: route\n",
		"schema_version: v1\nmode: userspace\ngate:\n  default_ttl: 24h\n  max_ttl: 12h\n",
		"schema_version: v1\nmode: userspace\ngate:\n  presets:\n    bad:\n      target: /etc/passwd\n",
		"schema_version: v1\nmode: userspace\ngate:\n  presets:\n    bad:\n      target: unix:/var/run/docker.sock\n",
		"schema_version: v1\nmode: userspace\ngate:\n  presets:\n    bad:\n      target: http://192.168.1.5:3000\n",
		"schema_version: v1\nmode: userspace\ngate:\n  presets:\n    bad:\n      route: us-east\n      proto: https\n",
		"schema_version: v1\nmode: disabled\nextra_mihomo_outbounds:\n  - name: default\n",
		"schema_version: v1\nmode: disabled\nextra_mihomo_outbounds:\n  - name: hoopa-bad\n",
		"schema_version: v1\nmode: disabled\nextra_mihomo_outbounds:\n  - name: a\n    magic_dns: true\n  - name: b\n    magic_dns: true\n",
		"schema_version: v1\nmode: disabled\nextra_mihomo_outbounds:\n  - name: a\n    magic_dns: true\n    dns_domains: [corp.ts.net]\n  - name: b\n    magic_dns: true\n    dns_domains: [ts.net]\n",
	} {
		if _, err := DecodeTailscaleConfig([]byte(badYAML)); err == nil {
			t.Fatalf("expected DecodeTailscaleConfig to reject:\n%s", badYAML)
		}
	}

	// Valid full userspace + extra_mihomo_outbounds config with disjoint DNS domains.
	validYAML := `
schema_version: v1
mode: userspace
userspace:
  hostname: hoopa-dev
  control_url: https://hs.example.com
  identity_mode: ephemeral
  outbound:
    enabled: true
    listen: 127.0.0.1:10855
    exit_node: 100.64.0.9
    exit_node_allow_lan_access: true
  network:
    udp_port: 41641
    control_proxy:
      mode: route
      route: overseas
gate:
  default_ttl: 2h
  max_ttl: 12h
  expiring_warn_before: 15m
  presets:
    dev-web:
      target: http://127.0.0.1:3000
      proto: https
      port: 8443
      path: /app
      ttl: 1h
    proxy-us:
      route: overseas
      port: 18080
extra_mihomo_outbounds:
  - name: home-exit
    exit_node: 100.64.0.5
    magic_dns: true
    dns_domains: [home.ts.net]
  - name: lab
    magic_dns: true
    dns_domains: [lab.ts.net]
`
	parsed, err := DecodeTailscaleConfig([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected valid tailscale.yaml, got error: %v", err)
	}
	declared := parsed.DeclaredOutbounds()
	if len(declared) != 3 {
		t.Fatalf("expected 3 declared outbounds, got %d", len(declared))
	}
	if !declared["default"].PublicProbeEligible || declared["default"].ProxyName != "hoopa-ts-default" {
		t.Fatalf("unexpected default outbound: %+v", declared["default"])
	}
	if !declared["home-exit"].PublicProbeEligible || declared["lab"].PublicProbeEligible {
		t.Fatalf("unexpected probe eligibility: home-exit=%v lab=%v", declared["home-exit"].PublicProbeEligible, declared["lab"].PublicProbeEligible)
	}
}

func TestV4TailscaleStoreAuthKeyFileHygiene(t *testing.T) {
	dir := canonicalTempDir(t)
	good := filepath.Join(dir, "auth.key")
	if err := os.WriteFile(good, []byte("tskey-auth-k1234567890-abcdef0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret, err := ReadTailscaleAuthKeyFile(good)
	if err != nil || secret != "tskey-auth-k1234567890-abcdef0123456789" {
		t.Fatalf("expected valid 0600 auth_key_file, got secret=%q err=%v", secret, err)
	}

	// Reject world/group readable file.
	wide := filepath.Join(dir, "wide.key")
	if err := os.WriteFile(wide, []byte("tskey-auth-k1234567890-abcdef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(wide, 0o644)
	if _, err := ReadTailscaleAuthKeyFile(wide); err == nil {
		t.Fatal("expected 0644 auth_key_file to be rejected")
	}

	// Reject symlink.
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTailscaleAuthKeyFile(link); err == nil {
		t.Fatal("expected symlink auth_key_file to be rejected")
	}

	// Reject relative path.
	if _, err := ReadTailscaleAuthKeyFile("relative.key"); err == nil {
		t.Fatal("expected relative auth_key_file to be rejected")
	}

	// Reject empty file.
	empty := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(empty, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTailscaleAuthKeyFile(empty); err == nil {
		t.Fatal("expected empty auth_key_file to be rejected")
	}
}

func TestV4TailscaleStoreRedaction(t *testing.T) {
	samples := []string{
		"auth-key: my-super-secret-value",
		"auth_key=another-secret",
		"failed using tskey-auth-k1234567890CNTRL-0123456789abcdef in request",
		"client key tskey-client-k99999-xyz leaked",
		"api key tskey-api-k88888-uvw leaked",
	}
	for _, sample := range samples {
		red := Redact(sample)
		for _, leaked := range []string{"my-super-secret-value", "another-secret", "tskey-auth-", "tskey-client-", "tskey-api-"} {
			if strings.Contains(red, leaked) {
				t.Fatalf("Redact(%q) = %q still leaks %q", sample, red, leaked)
			}
		}
	}
	if !SensitiveField("auth-key") || !SensitiveField("auth_key") {
		t.Fatal("expected auth-key and auth_key to be SensitiveField")
	}
}

func TestV4TailscaleStoreGateStateRoundTrip(t *testing.T) {
	dir := canonicalTempDir(t)
	stateRoot, err := OpenRoot(filepath.Join(dir, "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer stateRoot.Close()

	now := time.Now().UTC().Truncate(time.Second)
	st := GateRuntimeState{
		SchemaVersion: SchemaVersion,
		Mode:          "userspace",
		SocketPath:    filepath.Join(dir, "runtime", "tailscale-gate.sock"),
		Process: &GateProcessIdentity{
			BootID: "boot-1", PID: 12345, Starttime: 99, UID: os.Geteuid(), ExeDev: 1, ExeIno: 2,
		},
		IdentityMode:      "persistent",
		OutboundActive:    true,
		OutboundListen:    "127.0.0.1:10855",
		ControlProxyRoute: "overseas",
		Leases: map[string]GateLease{
			"dev-web": {
				Name:       "dev-web",
				TargetKind: "loopback",
				Target:     "http://127.0.0.1:3000",
				Proto:      "https",
				Port:       8443,
				Path:       "/",
				OpenedAt:   now,
				ExpiresAt:  now.Add(2 * time.Hour),
			},
			"proxy-us": {
				Name:       "proxy-us",
				TargetKind: "route",
				Target:     "127.0.0.1:10801",
				RouteName:  "overseas",
				Proto:      "tcp",
				Port:       18080,
				OpenedAt:   now,
				ExpiresAt:  now.Add(time.Hour),
			},
		},
	}
	if err := WriteGateRuntimeState(stateRoot, st); err != nil {
		t.Fatalf("WriteGateRuntimeState: %v", err)
	}
	loaded, exists, err := ReadGateRuntimeState(stateRoot)
	if err != nil || !exists {
		t.Fatalf("ReadGateRuntimeState: exists=%v err=%v", exists, err)
	}
	if len(loaded.Leases) != 2 || loaded.Leases["dev-web"].Port != 8443 || loaded.Leases["proxy-us"].RouteName != "overseas" {
		t.Fatalf("unexpected loaded gate state: %+v", loaded)
	}

	// Reject conflicting protocol on the same port.
	bad := st
	bad.Leases = map[string]GateLease{
		"a": st.Leases["dev-web"],
		"b": {
			Name: "b", TargetKind: "loopback", Target: "http://127.0.0.1:3001",
			Proto: "http", Port: 8443, Path: "/api", OpenedAt: now, ExpiresAt: now.Add(time.Hour),
		},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected mixed https/http on same port to be rejected")
	}

	// Reject process identity in host mode.
	hostBad := GateRuntimeState{
		SchemaVersion: SchemaVersion,
		Mode:          "host",
		SocketPath:    "/var/run/tailscale/tailscaled.sock",
		Process:       st.Process,
		Leases:        map[string]GateLease{},
	}
	if err := hostBad.Validate(); err == nil {
		t.Fatal("expected non-nil Process in host mode to be rejected")
	}
}
