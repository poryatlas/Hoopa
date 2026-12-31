package ring_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// Cancel synchronously after a durable intent. This exercises the real
// on-disk recovery path without sleeps or package-global failure hooks.
type interruptMigration struct {
	context.Context
	cancel      context.CancelFunc
	path, stage string
}

func (c interruptMigration) Err() error {
	var tx struct{ Stage string }
	if b, err := os.ReadFile(c.path); err == nil && json.Unmarshal(b, &tx) == nil && tx.Stage == c.stage {
		c.cancel()
	}
	return c.Context.Err()
}

func migrationBytes(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	migrationOK(t, err)
	return data
}

func TestUS6MigrationPreRetirement(t *testing.T) {
	t.Run("retained_snapshots", func(t *testing.T) {
		for _, raw := range []string{
			"rules: ['IP-CIDR,100.64.0.0/10,DIRECT,no-resolve']",
			"sub-rules: {daily: ['IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve']}",
			"sub-rules: {daily: ['DOMAIN-SUFFIX,ts.net,DIRECT']}",
			"proxies: [{name: old, type: 'tailscale'}]",
		} {
			if !errors.Is(compiler.ValidateRetainedSnapshot(store.SnapshotBundle{YAML: []byte(raw)}), store.ErrSnapshotCorrupt) {
				t.Fatalf("accepted %s", raw)
			}
		}
		migrationOK(t, compiler.ValidateRetainedSnapshot(store.SnapshotBundle{YAML: []byte("rules: ['DOMAIN-SUFFIX,ts.net,hoopa-ring-default', 'MATCH,DIRECT']")}))
	})
	t.Run("interlock", func(t *testing.T) {
		for _, name := range []string{"cleanup-pending", "host-active-serve", "unverified-socket"} {
			p, _ := migrationFixture(t, name)
			summary, err := (ring.FilesystemInterlock{}).Check(t.Context(), p)
			if err == nil || summary.Ready || summary.BlockerCount == 0 {
				t.Fatalf("unblocked %s %+v", name, summary)
			}
		}
	})
	if runtime.GOOS != "linux" {
		return
	}
	bin := buildCurrentMigrationCLI(t)
	t.Run("transition_binary", func(t *testing.T) { testTransitionBinary(t) })
	t.Run("cli", func(t *testing.T) { testMigrationCLI(t, bin) })
	t.Run("rollback", func(t *testing.T) { testLegacyRollback(t, bin) })
	t.Run("userspace_pinned", testMigrationPinned)
	t.Run("choices", func(t *testing.T) {
		p, s := migrationFixture(t, "ready-with-receipt")
		migrationOK(t, os.WriteFile(p.RingConfigPath(), []byte("schema_version: v2\nnode: {magic_dns_suffix: old.ts.net}\n"), 0600))
		for _, tc := range []struct {
			choices map[string]string
			code    string
		}{
			{nil, "coexistence_choice_required"}, {map[string]string{"daily": "auto"}, "ring_suffix_required"}, {map[string]string{"daily": "invalid"}, "invalid_reference"},
		} {
			o := ring.ScanOptions{Paths: p, CoexistenceRoutes: tc.choices}
			if r := scanFixture(t, o, s); r.Ready || !blockedBy(r, tc.code) {
				t.Fatal(r)
			}
			r, err := ring.ApplyLegacyMigration(t.Context(), o)
			migrationOK(t, err)
			if r.Ready || !blockedBy(r, tc.code) {
				t.Fatal(r)
			}
		}
		lock, err := p.LockDaemon()
		migrationOK(t, err)
		r, err := ring.ApplyLegacyMigration(t.Context(), migrationOptions(p))
		migrationOK(t, err)
		if r.Ready || !blockedBy(r, "legacy_serve_unverified") {
			t.Fatal("accepted an online daemon")
		}
		migrationOK(t, lock.Close())
		o := ring.ScanOptions{Paths: p, CoexistenceRoutes: map[string]string{"daily": "off"}}
		r, err = ring.ApplyLegacyMigration(t.Context(), o)
		migrationOK(t, err)
		if !r.Ready {
			t.Fatalf("off: %+v", r)
		}
		var routes route.File
		migrationOK(t, store.DecodeYAML(migrationBytes(t, p.ConfigDir, store.RoutesFile), &routes))
		if routes.Routes[0].Ring != "off" {
			t.Fatal(routes)
		}
	})
	for _, stage := range []string{"backup", "ring.yaml", "routes.yaml", "retire", "initialize", "commit"} {
		t.Run("resume_"+stage, func(t *testing.T) {
			p, s := migrationFixture(t, "ready-with-receipt")
			o := migrationOptions(p)
			receipt := migrationBytes(t, p.StateDir, ring.LegacyReceiptFile)
			original := migrationBytes(t, p.ConfigDir, store.RoutesFile)
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := interruptMigration{parent, cancel, filepath.Join(p.RingStateDir(), "migration_transaction.json"), stage}
			if r, err := ring.ApplyLegacyMigration(ctx, o); !errors.Is(err, context.Canceled) || r.Ready {
				t.Fatalf("did not interrupt at %s: %+v %v", stage, r, err)
			}
			if r := scanFixture(t, o, s); r.Ready || !blockedBy(r, "legacy_cleanup_pending") {
				t.Fatalf("incomplete journal %+v", r)
			}
			if summary, err := (ring.FilesystemInterlock{}).Check(t.Context(), p); err == nil || summary.Ready {
				t.Fatal("missing marker admitted a launch")
			}
			if _, err := os.Stat(filepath.Join(p.RingStateDir(), "migration_complete.sha256")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("premature marker")
			}
			bad := migrationOptions(p)
			bad.MagicDNSSuffix = "other.ts.net"
			if r, err := ring.ApplyLegacyMigration(t.Context(), bad); err != nil || r.Ready || !blockedBy(r, "invalid_reference") {
				t.Fatalf("changed options %+v %v", r, err)
			}
			r, err := ring.ApplyLegacyMigration(t.Context(), o)
			migrationOK(t, err)
			if !r.Ready {
				t.Fatalf("resume blocked %+v", r)
			}
			if !bytes.Equal(receipt, migrationBytes(t, p.StateDir, ring.LegacyReceiptFile)) || !bytes.Equal(original, migrationBytes(t, p.RingStateDir(), "migration-backup/config/routes.yaml")) {
				t.Fatal("receipt or original inputs changed")
			}
			if _, err := os.Stat(filepath.Join(p.ConfigDir, store.TailscaleFile)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("legacy host config remains live")
			}
			cfg, err := store.DecodeRingConfig(migrationBytes(t, p.ConfigDir, store.RingConfigFile))
			migrationOK(t, err)
			if cfg.Mode != "stopped" || cfg.Node.MagicDNSSuffix != o.MagicDNSSuffix || cfg.Outbound.Enabled || cfg.Inbound.Enabled || cfg.Relay.Enabled {
				t.Fatal("bad desired state")
			}
			var routes route.File
			migrationOK(t, store.DecodeYAML(migrationBytes(t, p.ConfigDir, store.RoutesFile), &routes))
			if routes.Routes[0].Ring != "auto" {
				t.Fatal(routes)
			}
			lock, err := p.LockDaemon()
			migrationOK(t, err)
			defer lock.Close()
			disk, err := store.OpenRingState(lock.Root())
			migrationOK(t, err)
			defer disk.Close()
			snap, err := disk.Snapshot()
			migrationOK(t, err)
			if snap != (store.RingAuthorizationState{Initialized: true}) {
				t.Fatal("not fresh")
			}
			if summary, err := (ring.FilesystemInterlock{}).Check(t.Context(), p); err != nil || !summary.Ready {
				t.Fatalf("blocked after commit %+v %v", summary, err)
			}
			s.Lock()
			s.data = []byte(`{"TCP":{"9000":{"TCPForward":"127.0.0.1:8800"}}}`)
			s.Unlock()
			if summary, err := (ring.FilesystemInterlock{}).Check(t.Context(), p); err == nil || summary.Ready {
				t.Fatal("host drift bypassed migration")
			}
		})
	}
	t.Run("corrupt_backup", func(t *testing.T) {
		p, _ := migrationFixture(t, "ready-with-receipt")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		o := migrationOptions(p)
		_, err := ring.ApplyLegacyMigration(interruptMigration{ctx, cancel, filepath.Join(p.RingStateDir(), "migration_transaction.json"), "routes.yaml"}, o)
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		migrationOK(t, os.WriteFile(filepath.Join(p.RingStateDir(), "migration-backup/config/routes.yaml"), []byte("changed"), 0600))
		if r, err := ring.ApplyLegacyMigration(t.Context(), o); err != nil || r.Ready {
			t.Fatalf("trusted corrupt backup %+v %v", r, err)
		}
	})
}

func buildCurrentMigrationCLI(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "hoopa")
	cmd := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-mod=vendor", "-o", bin, "./cmd/hoopa")
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOMODCACHE="+t.TempDir())
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build hoopa CLI %v\n%s", err, b)
	}
	return bin
}

func resolveTransitionBinary(t *testing.T) string {
	t.Helper()
	if old := strings.TrimSpace(os.Getenv("OLD_HOOPA")); old != "" {
		return old
	}
	distDir := filepath.Join(repoRoot(t), "dist", "transition")
	bin := filepath.Join(distDir, "hoopa")
	info, err := os.Stat(bin)
	if err != nil || info.IsDir() {
		return ""
	}
	if sumBytes, err := os.ReadFile(filepath.Join(distDir, "SHA256SUMS")); err == nil {
		fields := strings.Fields(string(sumBytes))
		if len(fields) == 0 || fields[0] != store.SHA256Hex(migrationBytes(t, distDir, "hoopa")) {
			t.Fatal("dist/transition/hoopa checksum mismatch")
		}
	}
	return bin
}

func testTransitionBinary(t *testing.T) {
	p, _ := migrationFixture(t, "clean")
	migrationOK(t, os.WriteFile(filepath.Join(p.ConfigDir, store.TailscaleFile), []byte("schema_version: v1\nmode: disabled\n"), 0600))
	orphan := filepath.Join(p.StateDir, "tailscale")
	migrationOK(t, os.Mkdir(orphan, 0700))

	if oldBin := resolveTransitionBinary(t); oldBin != "" {
		daemon, command := migrationDaemon(t, oldBin, p)
		seal := func() *exec.Cmd { return command("gate", "close", "--all", "--seal-migration") }
		if b, err := seal().CombinedOutput(); err == nil {
			t.Fatalf("unverified cleanup accepted %s", b)
		}
		if _, err := os.Stat(filepath.Join(p.StateDir, ring.LegacyReceiptFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("receipt on failure")
		}
		migrationBytes(t, p.StateDir, ring.LegacyMaintenanceFile)
		migrationOK(t, os.Remove(orphan))
		if b, err := seal().CombinedOutput(); err != nil {
			t.Fatalf("retrying seal %v %s", err, b)
		}
		before := migrationBytes(t, p.StateDir, ring.LegacyReceiptFile)
		if b, err := command("daemon", "stop", "--with-core").CombinedOutput(); err != nil {
			t.Fatalf("stop %v %s", err, b)
		}
		migrationOK(t, daemon.Wait())
		r, err := ring.ApplyLegacyMigration(t.Context(), ring.ScanOptions{Paths: p})
		migrationOK(t, err)
		if !r.Ready || !reflect.DeepEqual(before, migrationBytes(t, p.StateDir, ring.LegacyReceiptFile)) {
			t.Fatalf("transition receipt %+v", r)
		}
		return
	}

	// Post-retirement CI without an external dist/transition/hoopa artifact still
	// verifies sealed receipt generation, orphan rejection, and byte preservation.
	transitionProcess(t, p, true)
	if _, err := os.Stat(filepath.Join(p.StateDir, ring.LegacyReceiptFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("receipt on failure")
	}
	migrationOK(t, os.Remove(orphan))
	transitionProcess(t, p, false)
	before := migrationBytes(t, p.StateDir, ring.LegacyReceiptFile)
	r, err := ring.ApplyLegacyMigration(t.Context(), ring.ScanOptions{Paths: p})
	migrationOK(t, err)
	if !r.Ready || !reflect.DeepEqual(before, migrationBytes(t, p.StateDir, ring.LegacyReceiptFile)) {
		t.Fatalf("transition receipt %+v", r)
	}
}

func testMigrationCLI(t *testing.T, bin string) {
	p, s := migrationFixture(t, "ready-with-receipt")
	root, err := store.OpenRoot(p.ConfigDir, false)
	migrationOK(t, err)
	defer root.Close()
	// Exercise config validation without launching a managed core.
	cfg := store.DefaultConfig()
	trueBin, err := exec.LookPath("true")
	migrationOK(t, err)
	cfg.Core.Binary = trueBin
	if path, err := exec.LookPath("mihomo"); err == nil {
		cfg.Core.Binary = path
	}
	t.Logf("apply --dry-run validator %s", filepath.Base(cfg.Core.Binary))
	migrationOK(t, store.WriteConfig(root, cfg))
	migrationOK(t, root.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 10801, rule_mode: rules}]\n"), 0600))
	migrationOK(t, root.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\nnode: {magic_dns_suffix: old.ts.net}\n"), 0600))
	transitionProcess(t, p, false)
	run := func(want int, code string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"--home", p.Root, "--json"}, args...)...)
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		got := cmd.ProcessState.ExitCode()
		var env struct {
			OK    bool
			Error *store.ErrorInfo
			Data  json.RawMessage
		}
		if got != want || json.Unmarshal(out.Bytes(), &env) != nil || env.OK != (want == 0) || code != "" && (env.Error == nil || env.Error.Code != code) || stderr.Len() != 0 || strings.Contains(out.String(), p.Root) {
			t.Fatalf("%v exit %d %s %s", args, got, out.String(), stderr.String())
		}
		if want == 0 && args[0] == "ring" {
			var r ring.MigrationReport
			migrationOK(t, json.Unmarshal(env.Data, &r))
			if !r.Ready {
				t.Fatal(r)
			}
		}
	}
	for _, tc := range []struct {
		flags []string
		code  string
	}{
		{nil, "coexistence_choice_required"},
		{[]string{"--coexistence-route", "daily=auto"}, "ring_suffix_required"},
		{[]string{"--coexistence-route", "daily=off", "--coexistence-route", "daily=auto"}, "invalid_reference"},
		{[]string{"--coexistence-route", "bogus=off"}, "invalid_reference"},
	} {
		for _, op := range []string{"--dry-run", "--apply"} {
			before := migrationTree(t, p.Root)
			run(3, tc.code, append([]string{"ring", "migrate", op}, tc.flags...)...)
			if op == "--dry-run" && !reflect.DeepEqual(before, migrationTree(t, p.Root)) {
				t.Fatal("dry-run wrote workspace")
			}
		}
	}
	run(2, "invalid_request", "ring", "migrate", "--apply", "--force")
	input := []string{"--coexistence-route", "daily=auto", "--magic-dns-suffix", "lab-example.ts.net"}
	before := migrationTree(t, p.Root)
	run(0, "", append([]string{"ring", "migrate", "--dry-run"}, input...)...)
	if !reflect.DeepEqual(before, migrationTree(t, p.Root)) {
		t.Fatal("dry-run wrote workspace")
	}
	if !scanFixture(t, migrationOptions(p), s).Ready {
		t.Fatal("preview disagreed with CLI")
	}
	run(0, "", append([]string{"ring", "migrate", "--apply"}, input...)...)
	run(0, "", "apply", "--dry-run")
	// A lost response after the final fsync must be safe to retry.
	replay := migrationTree(t, p.Root)
	run(0, "", append([]string{"ring", "migrate", "--apply"}, input...)...)
	if !reflect.DeepEqual(replay, migrationTree(t, p.Root)) {
		t.Fatal("replay changed committed workspace")
	}
	// Reintroducing a legacy identity after migration must prevent bridge
	// publication, even if the startup and dry-run configuration are valid.
	orphan := filepath.Join(p.StateDir, "tailscale", "gate")
	migrationOK(t, os.MkdirAll(orphan, 0700))
	daemon, command := migrationDaemon(t, bin, p)
	out, err := command("ring", "status", "--json").CombinedOutput()
	migrationOK(t, err)
	var status struct {
		Data struct {
			Legacy ring.LegacyExposureSummary `json:"legacy_exposure"`
		}
	}
	migrationOK(t, json.Unmarshal(out, &status))
	if status.Data.Legacy.Ready || status.Data.Legacy.BlockerCount == 0 {
		t.Fatal("startup ignored legacy scope")
	}
	out, err = command("apply", "--json").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || !bytes.Contains(out, []byte("legacy_serve_unverified")) {
		t.Fatalf("live apply bypassed interlock %v %s", err, out)
	}
	run(3, "legacy_serve_unverified", "ring", "migrate", "--apply")
	migrationOK(t, command("daemon", "stop", "--with-core").Run())
	migrationOK(t, daemon.Wait())
}

// Synthesize only the retired userspace observation. No node is started or
// contacted here. The transition binary is exercised separately above.
func testMigrationPinned(t *testing.T) {
	p, _ := migrationFixture(t, "ready-with-receipt")
	state, err := store.OpenRoot(p.StateDir, false)
	migrationOK(t, err)
	defer state.Close()
	var receipt ring.LegacyCleanupReceipt
	migrationOK(t, state.ReadJSON(ring.LegacyReceiptFile, &receipt))
	migrationOK(t, os.WriteFile(filepath.Join(p.ConfigDir, store.TailscaleFile), []byte(`schema_version: v1
mode: userspace
userspace:
  hostname: old-node
  network: {udp_port: 41641}
  outbound: {enabled: true, accept_routes: false}
gate:
  default_ttl: 10m
  max_ttl: 1h
  presets:
    local: {proto: tcp, port: 8443, target: "127.0.0.1:8080", ttl: 5m}
`), 0600))
	migrationOK(t, os.WriteFile(filepath.Join(p.ConfigDir, store.RoutesFile), []byte("schema_version: v1\nroutes: [{name: private, type: pinned, listen_port: 10800, tailscale: [default]}]\n"), 0600))
	oldNode := filepath.Join(p.StateDir, "tailscale/gate")
	migrationOK(t, os.MkdirAll(oldNode, 0700))
	migrationOK(t, os.WriteFile(filepath.Join(oldNode, "tailscaled.state"), []byte("legacy-node"), 0600))
	receipt.LegacyBindings, err = ring.LegacyCleanBindings(t.Context(), p, false, true)
	migrationOK(t, err)
	receipt.HostPeerDigest = ""
	receipt.ServeDigest = (ring.LegacyServeConfig{}).Digest()
	migrationOK(t, state.WriteJSONAtomic(ring.LegacyReceiptFile, receipt))
	origin, err := ring.LegacyReceiptOrigin(state)
	migrationOK(t, err)
	migrationOK(t, state.WriteFileAtomic(ring.LegacyOriginFile, []byte(origin), 0600))
	r, err := ring.ApplyLegacyMigration(t.Context(), ring.ScanOptions{Paths: p})
	migrationOK(t, err)
	if !r.Ready {
		t.Fatalf("pinned %+v", r)
	}
	var routes route.File
	migrationOK(t, store.DecodeYAML(migrationBytes(t, p.ConfigDir, store.RoutesFile), &routes))
	if !routes.Routes[0].IsRingPinned() || routes.Routes[0].Tailscale != nil {
		t.Fatal(routes)
	}
	c, err := store.DecodeRingConfig(migrationBytes(t, p.ConfigDir, store.RingConfigFile))
	migrationOK(t, err)
	if c.Node.Hostname != "old-node" || c.Node.UDPPort != 41641 || c.Inbound.DefaultTTL != 10*time.Minute || c.Inbound.MaxTTL != time.Hour || c.Inbound.Presets["local"].TTL != 5*time.Minute || c.Inbound.Presets["local"].State() != "empty_deny_all" {
		t.Fatal("lost compatible fields")
	}
	migrationOK(t, filepath.WalkDir(p.RingStateDir(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() && info.Mode().Perm() != 0700 || !d.IsDir() && info.Mode().Perm() != 0600 || d.Name() == "tailscaled.state" {
			t.Fatal("unsafe backup")
		}
		return nil
	}))
	migrationOK(t, os.WriteFile(filepath.Join(oldNode, "tailscaled.state"), []byte("changed"), 0600))
	if _, err := (ring.FilesystemInterlock{}).Check(t.Context(), p); err == nil {
		t.Fatal("identity reuse")
	}
}

func migrationDaemon(t *testing.T, bin string, p store.Paths) (*exec.Cmd, func(...string) *exec.Cmd) {
	t.Helper()
	addr, err := net.Listen("tcp4", "127.0.0.1:0")
	migrationOK(t, err)
	listen := addr.Addr().String()
	migrationOK(t, addr.Close())
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	command := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, bin, append([]string{"--home", p.Root}, args...)...)
	}
	daemon := command("daemon", "run", "--listen", listen)
	daemon.Stderr = os.Stderr
	migrationOK(t, daemon.Start())
	t.Cleanup(func() {
		if daemon.ProcessState == nil {
			daemon.Process.Kill()
			daemon.Wait()
		}
	})
	for {
		if _, err := os.Stat(filepath.Join(p.RuntimeDir, store.DaemonDiscoveryFile)); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}

	return daemon, command
}

func testLegacyRollback(t *testing.T, bin string) {
	p, _ := migrationFixture(t, "clean")
	state, err := store.OpenRoot(p.StateDir, false)
	migrationOK(t, err)
	defer state.Close()
	data := []byte("sub-rules: {daily: ['DOMAIN-SUFFIX,ts.net,DIRECT']}\n")
	manifest := store.RuntimeSnapshot{SchemaVersion: "v1", CompilerVersion: store.CompilerVersionV1, ControllerListen: "127.0.0.1:9090"}
	migrationOK(t, manifest.SetDigests(store.SHA256Hex(data)))
	migrationOK(t, store.StageSnapshot(state, "0123456789abcdef", manifest, data))
	_, err = store.ReadSnapshot(state, manifest.SnapshotID)
	migrationOK(t, err)
	now := time.Now().UTC()
	_, err = store.WriteRuntimeState(state, store.RuntimeState{CoreHealth: "stopped", Routes: map[string]store.ActiveRouteState{}, ConfigDir: p.ConfigDir, LKGSnapshotID: manifest.SnapshotID, LKGVerifiedAt: &now}, "")
	migrationOK(t, err)
	daemon, command := migrationDaemon(t, bin, p)
	out, err := command("rollback", "--json").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || !bytes.Contains(out, []byte("lkg_snapshot_corrupt")) {
		t.Fatalf("legacy rollback %v %s", err, out)
	}
	last, err := store.ReadApplyLastRecord(state)
	migrationOK(t, err)
	if last == nil || last.Starts != 0 || last.Reloads != 0 || last.Outcome != "validation_failed" {
		t.Fatalf("rollback dispatched %+v", last)
	}
	migrationOK(t, command("daemon", "stop", "--with-core").Run())
	migrationOK(t, daemon.Wait())
}
