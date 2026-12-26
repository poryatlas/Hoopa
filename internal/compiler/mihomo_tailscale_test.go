package compiler

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func TestV4MihomoOutboundCompileAndDNS(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatalf("resolve paths: %v", err)
	}
	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatalf("open config root: %v", err)
	}
	defer cfgRoot.Close()

	keyFile := filepath.Join(t.TempDir(), "corp.key")
	secretVal := "tskey-auth-k1CorpSecretForMihomoTest99"
	if err := os.WriteFile(keyFile, []byte(secretVal+"\n"), 0o600); err != nil {
		t.Fatalf("write auth key: %v", err)
	}

	acceptRoutes := false
	tsCfg := store.TailscaleConfig{
		SchemaVersion: store.SchemaVersion,
		Mode:          "disabled",
		ExtraMihomoOutbounds: []store.ExtraMihomoOutbound{
			{
				Name:             "corp",
				Hostname:         "devbox-corp",
				ControlURL:       "https://headscale.example.org",
				AuthKeyFile:      keyFile,
				Ephemeral:        true,
				ExitNode:         "100.64.0.9",
				ExitNodeAllowLAN: true,
				MagicDNS:         true,
				DNSDomains:       []string{"corp.ts.net"},
			},
			{
				Name:         "lab",
				Hostname:     "devbox-lab",
				AcceptRoutes: &acceptRoutes,
				// AuthKeyFile intentionally omitted (pre-enrolled persistent state-dir)
				MagicDNS: false,
			},
		},
	}
	if err := store.WriteTailscaleConfig(cfgRoot, tsCfg); err != nil {
		t.Fatalf("write tailscale.yaml: %v", err)
	}

	routesFile := route.File{
		SchemaVersion: store.SchemaVersion,
		Routes: []route.Route{
			{
				Name:       "corp-route",
				Type:       route.Pinned,
				ListenPort: 18910,
				Tailscale:  []string{"corp", "lab"},
			},
		},
	}
	rBytes, err := yaml.Marshal(routesFile)
	if err != nil {
		t.Fatalf("marshal routes: %v", err)
	}
	if err := cfgRoot.WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	lock, err := paths.LockConfig(false)
	if err != nil {
		t.Fatalf("lock config: %v", err)
	}
	defer lock.Close()

	cand, err := Compile(lock, nil, Options{
		DaemonListen: "127.0.0.1:17070",
		StateDir:     paths.StateDir,
		Secret:       "test-secret",
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Verify manifest TailscaleOutbounds.
	if len(cand.Manifest.TailscaleOutbounds) != 2 {
		t.Fatalf("TailscaleOutbounds len = %d, want 2: %+v", len(cand.Manifest.TailscaleOutbounds), cand.Manifest.TailscaleOutbounds)
	}
	corpOb := cand.Manifest.TailscaleOutbounds[0]
	labOb := cand.Manifest.TailscaleOutbounds[1]
	wantCorpDir := filepath.Join(paths.StateDir, "tailscale", "egress", "corp")
	if corpOb.Name != "corp" || corpOb.Kind != "mihomo-native" || corpOb.ProxyName != "hoopa-ts-corp" ||
		corpOb.StateDir != wantCorpDir || !corpOb.PublicProbeEligible || !store.IsSHA256(corpOb.ConfigSHA256) ||
		corpOb.AuthKeyFile != keyFile || corpOb.AuthKeySHA256 != store.SHA256Hex([]byte(secretVal)) {
		t.Fatalf("unexpected corp outbound manifest: %+v", corpOb)
	}
	if labOb.Name != "lab" || labOb.Kind != "mihomo-native" || labOb.PublicProbeEligible {
		t.Fatalf("unexpected lab outbound manifest: %+v", labOb)
	}

	// Verify compiled YAML contains type: tailscale proxies and portless redir-host dns.
	var rendered struct {
		DNS *struct {
			Enable           bool                `yaml:"enable"`
			Listen           string              `yaml:"listen"`
			EnhancedMode     string              `yaml:"enhanced-mode"`
			Nameserver       []string            `yaml:"nameserver"`
			NameserverPolicy map[string][]string `yaml:"nameserver-policy"`
		} `yaml:"dns"`
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(cand.YAML, &rendered); err != nil {
		t.Fatalf("unmarshal compiled yaml: %v", err)
	}
	if rendered.DNS == nil || !rendered.DNS.Enable || rendered.DNS.Listen != "" || rendered.DNS.EnhancedMode != "redir-host" {
		t.Fatalf("unexpected rendered dns block: %+v", rendered.DNS)
	}
	if got := rendered.DNS.NameserverPolicy["+.corp.ts.net"]; len(got) != 1 || got[0] != "ts://hoopa-ts-corp" {
		t.Fatalf("nameserver-policy[+.corp.ts.net] = %v, want [ts://hoopa-ts-corp]", got)
	}
	if len(rendered.Proxies) != 2 {
		t.Fatalf("proxies len = %d, want 2", len(rendered.Proxies))
	}
	if rendered.Proxies[0]["type"] != "tailscale" || rendered.Proxies[0]["state-dir"] != wantCorpDir {
		t.Fatalf("unexpected corp proxy node: %+v", rendered.Proxies[0])
	}
	if rendered.Proxies[0]["accept-routes"] != true || rendered.Proxies[1]["accept-routes"] != false {
		t.Fatalf("accept-routes must be explicit boolean for both proxies: %v", rendered.Proxies)
	}
	if bytes.Contains(cand.YAML, []byte(secretVal)) || bytes.Contains(cand.YAML, []byte("auth-key:")) {
		t.Fatal("compiled YAML contains the native outbound credential")
	}
	state := openTestRoot(t, paths.StateDir)
	if err := store.StageSnapshot(state, "1111111111111111", cand.Manifest, cand.YAML); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mihomo.yaml", "manifest.json", "sha256sums"} {
		data, err := state.ReadFile(filepath.Join("snapshots", cand.Manifest.SnapshotID, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(secretVal)) || bytes.Contains(data, []byte("auth-key:")) {
			t.Fatalf("staged %s contains the native outbound credential", name)
		}
	}

	// Key rotation changes the credential fingerprint and snapshot identity.
	oldDigests := core.MihomoNativeTailscaleDigests(cand.Manifest.TailscaleOutbounds)
	if err := os.WriteFile(keyFile, []byte("tskey-auth-k2RotatedSecretValue00\n"), 0o600); err != nil {
		t.Fatalf("rotate key file: %v", err)
	}
	cand2, err := Compile(lock, nil, Options{
		DaemonListen: "127.0.0.1:17070",
		StateDir:     paths.StateDir,
		Secret:       "test-secret",
	})
	if err != nil {
		t.Fatalf("Compile after rotation: %v", err)
	}
	newDigests := core.MihomoNativeTailscaleDigests(cand2.Manifest.TailscaleOutbounds)
	if oldDigests["corp"] == newDigests["corp"] {
		t.Fatal("expected rotating auth_key_file to change the restart fingerprint")
	}
	if !bytes.Equal(cand.YAML, cand2.YAML) || corpOb.ConfigSHA256 != cand2.Manifest.TailscaleOutbounds[0].ConfigSHA256 ||
		cand.Manifest.SnapshotID == cand2.Manifest.SnapshotID || cand.DesiredInputsSHA256 == cand2.DesiredInputsSHA256 {
		t.Fatal("rotation must change snapshot and desired-input identities while preserving the compiled proxy definition")
	}
	for _, change := range []string{"dns_domains", "magic_dns"} {
		t.Run(change+"_changes_restart_digest", func(t *testing.T) {
			cfg := tsCfg
			cfg.ExtraMihomoOutbounds = append([]store.ExtraMihomoOutbound(nil), tsCfg.ExtraMihomoOutbounds...)
			if change == "dns_domains" {
				cfg.ExtraMihomoOutbounds[0].DNSDomains = []string{"new.corp.ts.net"}
			} else {
				cfg.ExtraMihomoOutbounds[0].MagicDNS = false
			}
			if err := store.WriteTailscaleConfig(cfgRoot, cfg); err != nil {
				t.Fatal(err)
			}
			next, err := Compile(lock, nil, Options{DaemonListen: "127.0.0.1:17070", StateDir: paths.StateDir, Secret: "test-secret"})
			if err != nil {
				t.Fatal(err)
			}
			got := core.MihomoNativeTailscaleDigests(next.Manifest.TailscaleOutbounds)
			if got["corp"] == newDigests["corp"] || got["lab"] != newDigests["lab"] {
				t.Fatalf("changing only %s should change the corp digest: before %v, after %v", change, newDigests, got)
			}
		})
	}

	// Topology checker rejects dns with listen port or fake-ip mode.
	badPortYAML := strings.Replace(string(cand.YAML), "enhanced-mode: redir-host", "listen: 127.0.0.1:1053\n  enhanced-mode: redir-host", 1)
	if err := ValidateTopology([]byte(badPortYAML), cand.Manifest.Routes); err == nil {
		t.Fatal("expected ValidateTopology to reject dns.listen")
	}
	badFakeIPYAML := strings.Replace(string(cand.YAML), "enhanced-mode: redir-host", "enhanced-mode: fake-ip", 1)
	if err := ValidateTopology([]byte(badFakeIPYAML), cand.Manifest.Routes); err == nil {
		t.Fatal("expected ValidateTopology to reject dns.enhanced-mode: fake-ip")
	}
}
