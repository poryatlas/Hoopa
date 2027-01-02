package store

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const ringHeader = "schema_version: v2\n"

func mustRingConfig(t *testing.T, body string) RingConfiguration {
	t.Helper()
	cfg, err := DecodeRingConfig([]byte(ringHeader + body))
	if err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return cfg
}

func expectRingError(t *testing.T, data, code string) {
	t.Helper()
	_, err := DecodeRingConfig([]byte(data))
	var detail *RingConfigError
	if !errors.As(err, &detail) || detail.Code != code || !errors.Is(err, ErrValidation) || detail.Field == "" || detail.Hint == "" || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("want sanitized %s, got %v for %.100q", code, err, data)
	}
}

func TestRingSchemaDefaultsAndLoad(t *testing.T) {
	paths, err := ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if c, ok, err := LoadRingConfig(root); err != nil || ok || c.Outbound.Enabled {
		t.Fatalf("absent: %+v %v %v", c, ok, err)
	}
	data := ringHeader + "#" + strings.Repeat("x", RingConfigMaxBytes-len(ringHeader)-1)
	if err := root.WriteFileAtomic(RingConfigFile, []byte(data), PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	c, ok, err := LoadRingConfig(root)
	if err != nil || !ok {
		t.Fatalf("load: %v %v", ok, err)
	}
	if c.SchemaVersion != "v2" || c.Mode != "" || c.Node != (RingNodeConfig{Hostname: "hoopa-ring", IdentityMode: "persistent"}) ||
		c.Outbound.Enabled || c.Inbound.Enabled || c.Relay.Enabled || c.Inbound.DefaultTTL != 2*time.Hour ||
		c.Inbound.MaxTTL != 12*time.Hour || c.Inbound.WarnBefore != 15*time.Minute || c.Inbound.State() != "omitted" ||
		c.Schedule.Timezone != "UTC" || c.Schedule.MaxSession != 12*time.Hour || c.Schedule.IdleTimeout != 0 ||
		c.Diagnostics != (RingDiagnosticsConfig{Passive: true, Alerts: false}) {
		t.Fatalf("defaults: %+v", c)
	}
	if err := root.WriteFileAtomic(RingConfigFile, []byte(data+"x"), PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadRingConfig(root); err == nil {
		t.Fatal("oversize accepted")
	}
	if err := os.Chmod(paths.RingConfigPath(), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadRingConfig(root); !errors.Is(err, ErrValidation) {
		t.Fatalf("unsafe mode: %v", err)
	}
}

func TestRingSchemaComplete(t *testing.T) {
	c := mustRingConfig(t, `
node: {hostname: edge-2, identity_mode: persistent, tailnet_id: tn-1, magic_dns_suffix: Lab.TS.net., udp_port: 41641}
outbound:
  enabled: true
  allowed_peers: [n-2, n-1]
  aliases: {DB.: n-1, Api.Example.: n-2}
inbound:
  enabled: true
  default_ttl: 30m
  max_ttl: 1h
  warn_before: 0s
  allow_peers: [p2, p1]
  allow_tags: [tag:ops, tag:admin]
  presets:
    db: {target: "[::1]:5432", port: 5555, ttl: 1m, allow_peers: [p1], allow_tags: []}
    ssh: {target: "127.0.0.1:22", port: 2222}
relay:
  enabled: true
  port: 65535
  static_endpoints: ["[2001:0db8::1]:123", "192.0.2.9:123"]
schedule:
  timezone: Asia/Shanghai
  max_session: 12h
  idle_timeout: 5m
  windows:
    - {id: overnight, days: [sun, fri], start: "23:00", end: "01:00"}
    - {id: adjacent, days: [mon], start: "01:00", end: "02:00", mode: bidirectional}
    - {id: explicit, days: [tue], start: "01:00", end: "02:00", outbound: false, inbound: true, relay: true}
diagnostics: {passive: false, active_probes: true, alerts: true}
`)
	if c.Node != (RingNodeConfig{"edge-2", "persistent", "tn-1", "lab.ts.net", 41641}) || !c.Outbound.Enabled || !c.Inbound.Enabled || !c.Relay.Enabled ||
		c.Outbound.Aliases["db"] != "n-1" || c.Outbound.Aliases["api.example"] != "n-2" || !slices.Equal(c.Outbound.AllowedPeers, []string{"n-1", "n-2"}) ||
		c.Inbound.State() != "restricted" || c.Inbound.AllowPeers[0] != "p1" || c.Inbound.AllowTags[0] != "tag:admin" ||
		c.Inbound.Presets["db"].TTL != time.Minute || c.Inbound.Presets["ssh"].TTL != 30*time.Minute || c.Inbound.WarnBefore != 0 ||
		c.Relay.Port != 65535 || !slices.Equal(c.Relay.StaticEndpoints, []string{"192.0.2.9:123", "[2001:db8::1]:123"}) ||
		c.Schedule.MaxSession != 12*time.Hour || c.Schedule.IdleTimeout != 5*time.Minute || c.Diagnostics != (RingDiagnosticsConfig{ActiveProbes: true, Alerts: true}) {
		t.Fatalf("canonical: %+v", c)
	}
	w := c.Schedule.Windows
	if len(w) != 3 || !w[0].Relay || w[0].Days[0] != "fri" || w[1].Relay || !w[1].Outbound || !w[1].Inbound || w[2].Outbound || !w[2].Inbound || !w[2].Relay {
		t.Fatalf("windows: %+v", w)
	}
	var detail *RingConfigError
	if err := c.ValidateRingTargets(5432); !errors.As(err, &detail) || detail.Code != "reserved_port" {
		t.Fatalf("live reservations: %v", err)
	}
}

func TestRingSchemaPolicyPresence(t *testing.T) {
	for _, tc := range []struct {
		input, mode string
		want        []string
	}{
		{"", "all_visible", []string{}}, {"allowed_peers: null", "all_visible", []string{}},
		{"allowed_peers: []", "allowlist", []string{}}, {"allowed_peers: [n-db]", "allowlist", []string{"n-db"}},
	} {
		o := mustRingConfig(t, "outbound: {"+tc.input+"}").Outbound
		if o.PolicyMode != tc.mode || o.AllowedPeers == nil || !slices.Equal(o.AllowedPeers, tc.want) {
			t.Errorf("%s: %+v", tc.input, o)
		}
	}
	for fields, state := range map[string]string{"": "omitted", "allow_peers: []": "empty_deny_all", "allow_tags: []": "empty_deny_all", "allow_peers: [n-db]": "restricted", "allow_peers: [], allow_tags: [tag:ops]": "restricted"} {
		in := mustRingConfig(t, "inbound: {"+fields+"}").Inbound
		p := mustRingConfig(t, `inbound: {presets: {db: {target: "127.0.0.1:22", port: 2222, `+fields+"}}}").Inbound.Presets["db"]
		if in.State() != state || p.State() != state || (p.AllowPeers != nil) != strings.Contains(fields, "allow_peers") || (p.AllowTags != nil) != strings.Contains(fields, "allow_tags") {
			t.Errorf("%s: %+v %+v", fields, in, p)
		}
	}
}

func TestRingSchemaModes(t *testing.T) {
	for mode, bits := range map[string]int{"stopped": 0, "outbound-only": 4, "inbound-only": 2, "relay-only": 1, "bidirectional": 6} {
		c := mustRingConfig(t, "mode: "+mode+"\nrelay: {port: 41000}")
		if c.Outbound.Enabled != (bits&4 != 0) || c.Inbound.Enabled != (bits&2 != 0) || c.Relay.Enabled != (bits&1 != 0) {
			t.Fatalf("%s: %+v", mode, c)
		}
		for _, bit := range []string{"outbound", "inbound", "relay"} {
			expectRingError(t, ringHeader+"mode: "+mode+"\n"+bit+": {enabled: false}", "capability_conflict")
			expectRingError(t, ringHeader+`schedule: {windows: [{id: w, days: [mon], start: "09:00", end: "10:00", mode: `+mode+", "+bit+": false}]}", "capability_conflict")
		}
	}
	// Mixed vectors (101, 011, 111) use explicit booleans.
	c := mustRingConfig(t, "outbound: {enabled: true}\ninbound: {enabled: true}\nrelay: {enabled: true, port: 41000}")
	if !c.Outbound.Enabled || !c.Inbound.Enabled || !c.Relay.Enabled {
		t.Fatalf("111 explicit: %+v", c)
	}
	for _, badMode := range []string{"outbound+relay", "inbound+relay", "all"} {
		expectRingError(t, ringHeader+"mode: "+badMode+"\nrelay: {port: 41000}", "invalid_ring_config")
	}
}

func TestRingSchemaStrict(t *testing.T) {
	for _, data := range []string{"{}", "mode: stopped", "schema_version: 1", "schema_version: 2", "schema_version: v1", "schema_version: null", "schema_version: '2'"} {
		expectRingError(t, data, "unsupported_schema")
	}
	for _, body := range []string{
		"unknown: sensitive", "node: {sensitive: x}", "inbound: {presets: {a: {sensitive: true}}}", "mode: stopped\nmode: bidirectional",
		"---\n{}", "node: &node {}", "node: !sensitive {}", "node: {<<: {}}", "node: null", "mode: 1", "mode: up", "node: {tailnet_id: true}",
		"node: {hostname: BAD}", "node: {identity_mode: ephemeral}", "node: {identity_mode: temp}", "node: {tailnet_id: 'a b'}", "node: {udp_port: 1023}", "node: {udp_port: 65536}", "node: {udp_port: 012}",
		"node: {udp_port: -1}", "node: {udp_port: 1.1}", "node: {magic_dns_suffix: ts.net}", "node: {magic_dns_suffix: '*.ts.net'}",
		"node: {magic_dns_suffix: a.b.ts.net}", "node: {magic_dns_suffix: 'a.b.ts.net.'}", "node: {magic_dns_suffix: sub.lab.ts.net}", "node: {magic_dns_suffix: '.ts.net'}", "node: {magic_dns_suffix: lab.example.com}",
		"outbound: {enabled: yes}", "diagnostics: {active_probes: True}", "outbound: {allowed_peers: [1]}", "outbound: {allowed_peers: ['a/b']}",
		"outbound: {allowed_peers: [n-1, n-1]}",
		"outbound: {aliases: {DB: x, db.: y}}", "outbound: {aliases: {localhost: x}}", "outbound: {aliases: {'LOCALHOST.': x}}", "outbound: {aliases: {'*.test': x}}", "outbound: {aliases: {'https://x': y}}", "outbound: {aliases: {127.0.0.1: x}}",
		"inbound: {warn_before: 12h}", "inbound: {default_ttl: 13h}", "inbound: {max_ttl: 13h}", "inbound: {allow_peers: null}",
		"inbound: {allow_tags: [ops]}", "inbound: {allow_tags: [tag:Bad]}", "inbound: {allow_peers: [x, x]}",
		"relay: {enabled: true}", "relay: {port: 0}", "relay: {port: 1023}", "relay: {static_endpoints: ['example.org:41000']}", "relay: {static_endpoints: ['localhost:2']}", "relay: {static_endpoints: ['127.0.0.1:1']}",
		"relay: {static_endpoints: ['0.0.0.0:1']}", "relay: {static_endpoints: ['[::ffff:192.0.2.1]:1']}", "relay: {static_endpoints: ['x:0']}",
		"relay: {static_endpoints: ['192.0.2.9:123', '192.0.2.9:123']}", "relay: {static_endpoints: ['[2001:0db8::1]:123', '[2001:db8::1]:123']}",
		"schedule: {timezone: Local}", "schedule: {timezone: Bad/Place}", "schedule: {max_session: 13h}", "schedule: {idle_timeout: -1m}",
		"schedule: {idle_timeout: 1.1s}", "schedule: {max_session: 1e50}", "node: {hostname: \xff}",
	} {
		expectRingError(t, ringHeader+body, "invalid_ring_config")
	}
	for _, p := range []string{`target: "localhost:22", port: 1`, `target: "0.0.0.0:22", port: 1`, `target: "127.0.0.2:22", port: 1`, `target: "[::ffff:127.0.0.1]:22", port: 1`, `target: "127.0.0.1:0", port: 1`, `target: "127.0.0.1:22", port: 1, ttl: 13h`, `target: "127.0.0.1:22", port: 1, ttl: 0s`, `target: "127.0.0.1:22"`, `port: 1`} {
		expectRingError(t, ringHeader+"inbound: {presets: {a: {"+p+"}}}", "invalid_ring_config")
	}
	for _, body := range []string{"node: {udp_port: 41005}\nrelay: {port: 41005}", `inbound: {presets: {a: {target: "[::1]:17890", port: 1}}}`, `relay: {port: 41042}
inbound: {presets: {a: {target: "127.0.0.1:41042", port: 1}}}`} {
		expectRingError(t, ringHeader+body, "reserved_port")
	}
}

func TestRingSchemaWindows(t *testing.T) {
	base := ringHeader + "mode: outbound-only\nschedule:\n  windows:\n"
	window := `    - {id: w, days: [sun], start: "23:00", end: "01:00"}`
	for _, other := range []string{
		`id: w, days: [wed], start: "02:00", end: "03:00"`,
		`id: b, days: [mon], start: "00:59", end: "02:00"`,
		`id: b, days: [sun], start: "22:00", end: "23:01"`,
		`id: b, days: [wed], start: "02:00", end: "02:00"`,
		`id: b, days: [wed], start: 02:00, end: "03:00"`,
		`id: b, days: [wed], start: "24:00", end: "03:00"`,
		`id: b, days: [wed, wed], start: "02:00", end: "03:00"`,
		`id: b, days: [bad], start: "02:00", end: "03:00"`,
		`id: b, days: [wed], start: "02:00", end: "03:00", mode: stopped`,
		`id: b, days: [wed], start: "02:00", end: "03:00", relay: true`,
	} {
		expectRingError(t, base+window+"\n    - {"+other+"}", "invalid_ring_config")
	}
}

func TestRingSchemaLimits(t *testing.T) {
	var aliases, presets, windows strings.Builder
	for i := 0; i < 257; i++ {
		fmt.Fprintf(&aliases, "    a%d: n%d\n", i, i)
		if i < 65 {
			fmt.Fprintf(&presets, "    a%d: {target: '127.0.0.1:22', port: %d}\n", i, i+100)
			fmt.Fprintf(&windows, "    - {id: w%d, days: [mon], start: \"%02d:%02d\", end: \"%02d:%02d\", outbound: true}\n", i, i/60, i%60, (i+1)/60, (i+1)%60)
		}
	}
	for _, body := range []string{"outbound:\n  aliases:\n" + aliases.String(), "inbound:\n  presets:\n" + presets.String(), "schedule:\n  windows:\n" + windows.String()} {
		expectRingError(t, ringHeader+body, "invalid_ring_config")
		mustRingConfig(t, body[:strings.LastIndex(strings.TrimSuffix(body, "\n"), "\n")])
	}
}

func TestNormalizeRingDomain(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"build", "build"},
		{"Build.", "build"},
		{"DB.Corp.Internal", "db.corp.internal"},
		{"DB.Corp.Internal.", "db.corp.internal"},
		{"lab.ts.net", "lab.ts.net"},
		{"*.office.internal", "*.office.internal"},
		{"*.Office.Internal.", "*.office.internal"},
		{"*.corp.company.com", "*.corp.company.com"},
		{"*.sub.co.uk", "*.sub.co.uk"},
	} {
		got, ok := NormalizeRingDomain(tc.in)
		if !ok || got != tc.want {
			t.Errorf("NormalizeRingDomain(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}
	for _, bad := range []string{
		"", ".", "*", "*.", "*..", "*.*.a.b", "a.*.b", "*a.b.c", "a*.b.c",
		"ts.net", "ts.net.", "TS.NET.", "*.ts.net", "*.TS.NET.", "*.lab.ts.net",
		"*.com", "*.org", "*.net", "*.io", "*.gov", "*.edu", "*.mil", "*.internal", "*.local",
		"*.co.uk", "*.co.uk.", "*.com.cn", "*.org.uk", "*.gov.uk", "*.ac.uk", "*.co.jp", "*.com.au", "*.in-addr.arpa", "*.github.io",
		"name..", "*.office.internal..", "a..b", "a b", "a:123", "1.2.3.4", "*.1.2.3.4", "::1", "a/b", "x,y", "-name", "foo-",
		"localhost", "LOCALHOST", "localhost.", "LOCALHOST.",
	} {
		if got, ok := NormalizeRingDomain(bad); ok {
			t.Errorf("NormalizeRingDomain(%q) = (%q, true), want rejected", bad, got)
		}
	}
}

func TestRingSchemaServices(t *testing.T) {
	const service = `protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone]`
	const body = "mode: inbound-only\ninbound:\n  services:\n    web: {" + service + "}\n"
	c := mustRingConfig(t, body)
	s := c.Inbound.Services["web"]
	if s.Protocol != "https" || s.Port != 443 || s.Resume != "manual" || s.State() != "restricted" || len(c.Inbound.Presets) != 0 {
		t.Fatalf("unexpected service: %+v", s)
	}
	tcp := mustRingConfig(t, strings.Replace(body, service, `protocol: tcp, port: 443, target: "[::1]:3773", allow_tags: [tag:ops], resume: when-authorized`, 1))
	if tcp.Inbound.Services["web"].Protocol != "tcp" || tcp.Inbound.Services["web"].Resume != "when-authorized" {
		t.Fatal("port changed the explicit protocol or resume policy")
	}
	if RingConfigDigest(c) == RingConfigDigest(tcp) {
		t.Fatal("service change did not alter desired digest")
	}
	for _, invalid := range []string{
		"protocol: http", "protocol: HTTPS", "protocol: true", "protocol: ''", "protocol: null",
		"port: 0", "port: 0443", "port: '443'", "port: 8443.0", "port: 65536",
		"target: localhost:3773", "target: '127.0.0.2:3773'", "target: 'http://127.0.0.1:3773'",
		"allow_peers: []", "allow_peers: null", "allow_peers: ['*']", "allow_peers: [phone, phone]",
		"allow_tags: [ops]", "allow_tags: []", "allow_peers: [12]",
	} {
		field, _, _ := strings.Cut(invalid, ":")
		start := strings.Index(service, "allow_peers:")
		if i := strings.Index(service, field+":"); i >= 0 {
			start = i
		}
		old, _, _ := strings.Cut(service[start:], ", ")
		expectRingError(t, ringHeader+strings.Replace(body, old, invalid, 1), "invalid_ring_config")
	}
	for _, extra := range []string{"resume: automatic", "resume: null", "resume: ''", "ttl: 0", "ttl: 1m", "path: /", "sensitive: value"} {
		expectRingError(t, ringHeader+strings.Replace(body, service, service+", "+extra, 1), "invalid_ring_config")
	}
	for _, drop := range []string{"protocol: https, ", "port: 443, ", `target: "127.0.0.1:3773", `, ", allow_peers: [phone]"} {
		expectRingError(t, ringHeader+strings.Replace(body, drop, "", 1), "invalid_ring_config")
	}
	expectRingError(t, ringHeader+strings.Replace(body, "web:", "Bad:", 1), "invalid_ring_config")
	expectRingError(t, ringHeader+body+"  presets: {web: {port: 8080, target: '127.0.0.1:22'}}", "invalid_ring_config")
	for _, tail := range []string{
		"    other: {" + service + "}",
		"  presets: {gate: {port: 443, target: '127.0.0.1:22'}}",
		"  presets: {gate: {port: 22, target: '127.0.0.1:443'}}",
		"  presets: {gate: {port: 3773, target: '127.0.0.1:22'}}",
		"relay: {port: 3773}", "node: {udp_port: 3773}",
	} {
		expectRingError(t, ringHeader+body+tail, "reserved_port")
	}
	for _, port := range []uint16{443, 3773} {
		if err := c.ValidateRingTargets(port); err == nil {
			t.Fatalf("reserved port %d accepted", port)
		}
	}
	// Omitting a source layer and explicitly denying everyone are distinct.
	deny := mustRingConfig(t, strings.Replace(body, "inbound:\n", "inbound:\n  allow_peers: []\n", 1))
	if RingConfigDigest(deny) == RingConfigDigest(c) || deny.Inbound.State() != "empty_deny_all" {
		t.Fatal("lost inherited deny-all layer")
	}
}
