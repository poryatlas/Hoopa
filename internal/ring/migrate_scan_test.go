package ring_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

func migrationOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type serveFixture struct {
	sync.Mutex
	data   []byte
	writes int
	reject bool
}

func (s *serveFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	if r.URL.Path != "/localapi/v0/serve-config" {
		w.WriteHeader(404)
		return
	}
	tag := store.SHA256Hex(s.data)
	switch r.Method {
	case "GET":
		w.Header().Set("ETag", tag)
		w.Write(s.data)
	case "POST":
		if r.Header.Get("If-Match") != tag || s.reject {
			w.WriteHeader(412)
			return
		}
		s.data, _ = io.ReadAll(r.Body)
		s.writes++
	default:
		w.WriteHeader(405)
	}
}

func fixtureIdentity(t *testing.T) store.GateProcessIdentity {
	pid := os.Getpid()
	boot, err := platform.BootID()
	migrationOK(t, err)
	start, err := platform.ProcessStarttime(pid)
	migrationOK(t, err)
	dev, ino, err := platform.ProcessExeIdentity(pid)
	migrationOK(t, err)
	return store.GateProcessIdentity{PID: pid, UID: os.Geteuid(), BootID: boot, Starttime: start, ExeDev: dev, ExeIno: ino}
}

// Process, socket, home and inode bindings cannot be checked into a portable
// fixture. Materialize them in a private home and use the real transition
// writer in a short-lived process, with a synthetic local API in the parent.
func migrationFixture(t *testing.T, name string) (store.Paths, *serveFixture) {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		// Keep Unix socket paths (e.g. runtime/host.sock and runtime/tailscale-gate.sock)
		// well below Darwin's 104-byte sun_path limit even when TMPDIR is long.
		tmp := os.TempDir()
		if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
			tmp = resolved
		}
		if len(tmp) > 40 {
			base = "/private/tmp"
		}
	}
	dir, err := os.MkdirTemp(base, "hoopa-mig-")
	migrationOK(t, err)
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	if runtime.GOOS == "darwin" && len(dir) > 60 {
		_ = os.RemoveAll(dir)
		dir, err = os.MkdirTemp("/private/tmp", "hoopa-mig-")
		migrationOK(t, err)
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p, err := store.ResolvePaths(dir)
	migrationOK(t, err)
	for _, d := range []string{p.ConfigDir, p.StateDir, p.RuntimeDir} {
		migrationOK(t, os.MkdirAll(d, 0700))
	}
	host := filepath.Join(p.RuntimeDir, "host.sock")
	user := filepath.Join(p.RuntimeDir, "tailscale-gate.sock")
	root := filepath.Join(repoRoot(t), "testdata", "migration", name)
	migrationOK(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dir, rel), 0700)
		}
		if !strings.Contains(rel, "/") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b = []byte(strings.NewReplacer("@HOST_SOCKET@", host, "@USER_SOCKET@", user).Replace(string(b)))
		if name == "userspace-orphan-serve" && d.Name() == store.GateStateFile {
			var st store.GateRuntimeState
			migrationOK(t, json.Unmarshal(b, &st))
			id := fixtureIdentity(t)
			st.Process = &id
			b, err = json.Marshal(st)
			if err != nil {
				return err
			}
		}
		return os.WriteFile(filepath.Join(dir, rel), b, 0600)
	}))
	s := new(serveFixture)
	if b, err := os.ReadFile(filepath.Join(root, "serve.json")); err == nil {
		s.data = b
		if name == "userspace-orphan-serve" {
			host = user
		}
		listener, err := net.Listen("unix", host)
		migrationOK(t, err)
		server := &http.Server{Handler: s}
		go server.Serve(listener)
		t.Cleanup(func() { server.Close() })
	}
	if b, err := os.ReadFile(filepath.Join(root, "transition.json")); err == nil {
		var steps struct {
			Seal  bool `json:"seal_migration"`
			Exit  bool `json:"daemon_exit"`
			Drift bool `json:"post_receipt_write"`
		}
		migrationOK(t, json.Unmarshal(b, &steps))
		if !steps.Seal || !steps.Exit {
			t.Fatal("incomplete transition fixture")
		}
		transitionProcess(t, p, false)
		if steps.Drift {
			name := filepath.Join(p.ConfigDir, store.TailscaleFile)
			data, err := os.ReadFile(name)
			migrationOK(t, err)
			migrationOK(t, os.WriteFile(name, append(data, []byte("# drift\n")...), 0600))
		}
	}
	return p, s
}

func transitionProcess(t *testing.T, p store.Paths, blocked bool) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMigrateScanTransitionProcess$")
	cmd.Env = append(os.Environ(), "HOOPA_MIGRATION_TEST_HOME="+p.Root, fmt.Sprintf("HOOPA_MIGRATION_TEST_BLOCKED=%t", blocked), "GORACE=atexit_sleep_ms=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("transition helper: %v\n%s", err, b)
	}
}

func TestMigrateScanTransitionProcess(t *testing.T) {
	dir := os.Getenv("HOOPA_MIGRATION_TEST_HOME")
	if dir == "" {
		return
	}
	p, err := store.ResolvePaths(dir)
	migrationOK(t, err)
	lock, err := p.LockDaemon()
	migrationOK(t, err)
	defer lock.Close()
	runtimeDir, err := p.OpenRuntime(false)
	migrationOK(t, err)
	defer runtimeDir.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	migrationOK(t, err)
	defer ln.Close()
	id := fixtureIdentity(t)
	token, err := store.NewCoreSecret()
	migrationOK(t, err)
	nativeID := platform.NativeProcessIdentity(id.PID, id.UID, id.BootID, id.Starttime, id.ExeDev, id.ExeIno)
	discovery := store.DaemonDiscovery{
		SchemaVersion: "v1", APIVersion: "v1", StateDir: p.StateDir, ConfigDir: p.ConfigDir,
		Platform: nativeID.Platform, BootSession: nativeID.BootSession, StartTime: nativeID.StartTime,
		BootID: nativeID.BootID, PID: nativeID.PID, UID: nativeID.UID, Starttime: nativeID.Starttime,
		ExeDev: nativeID.ExeDev, ExeIno: nativeID.ExeIno,
		Listen: ln.Addr().String(), Token: token, StartedAt: time.Now().UTC(),
	}
	migrationOK(t, runtimeDir.WriteJSONAtomic(store.DaemonDiscoveryFile, discovery))
	defer runtimeDir.RemoveFile(store.DaemonDiscoveryFile)

	cfgRoot, err := store.OpenRoot(p.ConfigDir, false)
	migrationOK(t, err)
	defer cfgRoot.Close()
	tsCfg, _, err := store.LoadTailscaleConfig(cfgRoot)
	migrationOK(t, err)

	isHost := tsCfg.EffectiveMode() == "host"
	isUserspace := tsCfg.EffectiveMode() == "userspace"
	serveDigest := (ring.LegacyServeConfig{}).Digest()
	hostPeerDigest := ""
	if isHost && tsCfg.Gate.HostSocket != "" {
		obs, err := ring.ReadLegacyServe(t.Context(), tsCfg.Gate.HostSocket, nil)
		migrationOK(t, err)
		serveDigest = obs.Config.Digest()
		hostPeerDigest = obs.PeerDigest
	}
	bindings, err := ring.LegacyCleanBindings(t.Context(), p, isHost, isUserspace)
	blocked := os.Getenv("HOOPA_MIGRATION_TEST_BLOCKED") == "true"
	if blocked {
		if err == nil {
			t.Fatal("expected blocked transition bindings")
		}
		if _, statErr := os.Stat(filepath.Join(p.StateDir, ring.LegacyReceiptFile)); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatal("receipt on blocked cleanup")
		}
		return
	}
	migrationOK(t, err)
	coreProc, err := ring.LegacyCore(lock.Root())
	migrationOK(t, err)
	ringDir, err := lock.Root().MkdirAll("ring")
	migrationOK(t, err)
	ringDir.Close()

	nativeID.Platform = store.ProcessPlatform(nativeID.Platform)
	daemonProc := ring.LegacyProcess{
		Identity: nativeID,
		Listen:   ln.Addr().String(),
	}
	receipt := ring.LegacyCleanupReceipt{
		SchemaVersion:    "v1",
		LegacyBindings:   bindings,
		Daemon:           daemonProc,
		Core:             coreProc,
		DaemonDigest:     daemonProc.Digest(),
		Sealed:           true,
		ServeDigest:      serveDigest,
		HostPeerDigest:   hostPeerDigest,
		VerifiedAtUnixMS: time.Now().UnixMilli(),
	}
	canonical, err := store.CanonicalJSON(receipt)
	migrationOK(t, err)
	migrationOK(t, lock.Root().WriteFileAtomic(ring.LegacyReceiptFile, canonical, 0600))
	origin, err := ring.LegacyReceiptOrigin(lock.Root())
	migrationOK(t, err)
	migrationOK(t, lock.Root().WriteFileAtomic(ring.LegacyOriginFile, []byte(origin), 0600))

	info, err := os.Stat(filepath.Join(p.StateDir, ring.LegacyReceiptFile))
	migrationOK(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal("receipt permissions")
	}
	// Even after removing discovery, a live recorded daemon cannot be mistaken
	// for shutdown.
	migrationOK(t, runtimeDir.RemoveFile(store.DaemonDiscoveryFile))
	o := migrationOptions(p)
	o.WorkspaceLock = lock
	report, err := ring.ScanLegacyWorkspace(t.Context(), o)
	migrationOK(t, err)
	if report.Ready || !blockedBy(report, "legacy_serve_unverified") {
		t.Fatal("live daemon accepted")
	}
}

func migrationOptions(p store.Paths) ring.ScanOptions {
	return ring.ScanOptions{Paths: p, CoexistenceRoutes: map[string]string{"daily": "auto"}, MagicDNSSuffix: "lab-example.ts.net"}
}
func blockedBy(r ring.MigrationReport, code string) bool {
	return slices.ContainsFunc(r.Blockers, func(b ring.MigrationBlocker) bool { return b.Code == code })
}

func migrationTree(t *testing.T, root string) map[string]string {
	out := map[string]string{}
	migrationOK(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[path] = fmt.Sprint(info.Mode(), info.ModTime())
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			out[path] += store.SHA256Hex(b)
		}
		return nil
	}))
	return out
}

func scanFixture(t *testing.T, o ring.ScanOptions, s *serveFixture) ring.MigrationReport {
	t.Helper()
	before := migrationTree(t, o.Paths.Root)
	s.Lock()
	writes := s.writes
	s.Unlock()
	r, err := ring.ScanLegacyWorkspace(t.Context(), o)
	migrationOK(t, err)
	if !reflect.DeepEqual(before, migrationTree(t, o.Paths.Root)) {
		t.Fatal("scanner mutated the workspace")
	}
	s.Lock()
	defer s.Unlock()
	if s.writes != writes {
		t.Fatal("scanner changed Serve")
	}
	b, err := json.Marshal(r)
	migrationOK(t, err)
	for _, forbidden := range []string{o.Paths.Root, "lab-example", "127.0.0.1", "lab-exit", "/team", "@HOST_SOCKET@", "TCPForward", "secret-marker"} {
		if strings.Contains(string(b), forbidden) {
			t.Fatal("private value in migration report")
		}
	}
	if r.Ready != (len(r.Blockers) == 0) || r.LegacyExposure().Ready != r.Ready {
		t.Fatalf("inconsistent report %s", b)
	}
	return r
}

func TestMigrateScanFixtures(t *testing.T) {
	for _, tc := range []struct{ name, code string }{
		{"clean", ""}, {"host-active-serve", "legacy_serve_present"}, {"userspace-orphan-serve", "legacy_serve_present"},
		{"cleanup-pending", "legacy_cleanup_pending"}, {"unverified-socket", "legacy_serve_unverified"},
		{"receipt-drift", "legacy_serve_unverified"}, {"incompatible-inputs", "incompatible_legacy_option"},
		{"legacy-direct-snapshot", "legacy_serve_unverified"}, {"ready-with-receipt", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS != "linux" && (tc.name == "ready-with-receipt" || tc.name == "receipt-drift" || tc.name == "userspace-orphan-serve") {
				t.Skip("Linux transition process")
			}
			p, s := migrationFixture(t, tc.name)
			o := ring.ScanOptions{Paths: p}
			if tc.name == "ready-with-receipt" || tc.name == "receipt-drift" {
				o = migrationOptions(p)
			}
			r := scanFixture(t, o, s)
			if r.LegacyPresent == nil || *r.LegacyPresent != (tc.name != "clean") || r.VerifiedAt == nil || r.Ready != (tc.code == "") || tc.code != "" && !blockedBy(r, tc.code) {
				t.Fatalf("unexpected report %+v", r)
			}
			switch tc.name {
			case "host-active-serve":
				if !slices.ContainsFunc(r.Scopes, func(scope ring.LegacyScope) bool { return scope.Status == "externally_managed" }) {
					t.Fatal("missing shared mapping")
				}
			case "cleanup-pending":
				if len(r.Scopes) != 2 {
					t.Fatalf("deferred: %+v", r)
				}
			case "incompatible-inputs":
				for _, field := range []string{"userspace.outbound.listen", "userspace.outbound.exit_node", "userspace.outbound.accept_routes", "userspace.network.control_proxy", "extra_mihomo_outbounds[0]", "gate.presets[0].route", "gate.presets[1].proto", "pools[0].tailscale"} {
					if !slices.ContainsFunc(r.Blockers, func(b ring.MigrationBlocker) bool { return b.Field == field }) {
						t.Errorf("missing %s", field)
					}
				}
			case "legacy-direct-snapshot":
				if len(r.Preview) == 0 {
					t.Fatal("missing snapshot warning")
				}
			}
		})
	}
}

func TestMigrateScanChoicesAndReceipt(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux transition process")
	}
	p, s := migrationFixture(t, "ready-with-receipt")
	migrationOK(t, os.WriteFile(p.RingConfigPath(), []byte("schema_version: v2\nnode:\n  magic_dns_suffix: old.ts.net\n"), 0600))
	for _, tc := range []struct{ route, choice, suffix, code string }{
		{"", "", "", "coexistence_choice_required"}, {"daily", "auto", "", "ring_suffix_required"}, {"daily", "auto", "ts.net", "ring_suffix_required"},
		{"daily", "off", "", ""}, {"daily", "auto", "lab-example.ts.net", ""}, {"daily", "other", "", "invalid_reference"}, {"unknown", "off", "", "invalid_reference"},
	} {
		o := ring.ScanOptions{Paths: p, MagicDNSSuffix: tc.suffix}
		if tc.route != "" {
			o.CoexistenceRoutes = map[string]string{tc.route: tc.choice}
		}
		r := scanFixture(t, o, s)
		if r.Ready != (tc.code == "") || tc.code != "" && !blockedBy(r, tc.code) {
			t.Fatalf("%+v: %+v", tc, r)
		}
	}
	o := migrationOptions(p)
	expectBlocked := func() {
		t.Helper()
		if r := scanFixture(t, o, s); r.Ready || !blockedBy(r, "legacy_serve_unverified") {
			t.Fatalf("accepted drift %+v", r)
		}
	}
	receipt := filepath.Join(p.StateDir, ring.LegacyReceiptFile)
	b, err := os.ReadFile(receipt)
	migrationOK(t, err)
	if strings.Contains(string(b), "shutdown") {
		t.Fatal("receipt predicted shutdown")
	}
	stale := filepath.Join(p.RuntimeDir, "control.sock")
	migrationOK(t, os.WriteFile(stale, nil, 0600))
	expectBlocked()
	migrationOK(t, os.Remove(stale))
	s.Lock()
	s.data = []byte(`{"Foreground":{"session":{"AllowFunnel":{"lab:443":true}}}}`)
	s.Unlock()
	expectBlocked()
	s.Lock()
	s.data = []byte("{}")
	s.Unlock()
	if !scanFixture(t, o, s).Ready {
		t.Fatal("restored host should still match receipt")
	}
	migrationOK(t, os.MkdirAll(filepath.Join(p.StateDir, "tailscale", "gate"), 0700))
	expectBlocked()
	migrationOK(t, os.Remove(filepath.Join(p.StateDir, "tailscale", "gate")))
	migrationOK(t, os.Remove(filepath.Join(p.StateDir, "tailscale")))
	if !scanFixture(t, o, s).Ready {
		t.Fatal("restored inventory should still match receipt")
	}
	migrationOK(t, os.Chmod(receipt, 0644))
	expectBlocked()
	migrationOK(t, os.Chmod(receipt, 0600))
	migrationOK(t, os.WriteFile(receipt, append(b, ' '), 0600))
	expectBlocked()
	migrationOK(t, os.WriteFile(receipt, b, 0600))
	expectBlocked() // replacing identical bytes cannot restore the original publication

}

func TestMigrateScanConditionalCleanup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux transition process")
	}
	p, s := migrationFixture(t, "host-active-serve")
	if r := scanFixture(t, ring.ScanOptions{Paths: p}, s); r.Ready || !blockedBy(r, "legacy_serve_present") {
		t.Fatalf("expected active host serve blocker, got %+v", r)
	}
	transitionProcess(t, p, true)
	// Simulate completed pre-retirement conditional cleanup removing only the
	// Hoopa-owned port (8443) and gate-state.json while preserving unrelated
	// shared host Serve rules.
	s.Lock()
	var before ring.LegacyServeConfig
	migrationOK(t, json.Unmarshal(s.data, &before))
	delete(before.TCP, "8443")
	cleaned, err := json.Marshal(before)
	migrationOK(t, err)
	s.data = cleaned
	s.Unlock()
	migrationOK(t, os.Remove(filepath.Join(p.StateDir, store.GateStateFile)))
	transitionProcess(t, p, false)
	r := scanFixture(t, ring.ScanOptions{Paths: p}, s)
	if !r.Ready || len(r.Scopes) != 1 || r.Scopes[0].Status != "externally_managed" {
		t.Fatalf("shared host cleanup: %+v", r)
	}
	s.Lock()
	defer s.Unlock()
	var after ring.LegacyServeConfig
	migrationOK(t, json.Unmarshal(s.data, &after))
	if s.writes != 0 || after.HasPort(8443) || !after.HasPort(9443) || !after.HasPort(2222) || len(after.AllowFunnel) != 1 || len(after.Web) != 1 {
		t.Fatal("unrelated host rules changed")
	}
}

func TestMigrateScanInvalidInput(t *testing.T) {
	p, s := migrationFixture(t, "clean")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ring.ScanLegacyWorkspace(ctx, ring.ScanOptions{Paths: p}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	migrationOK(t, os.WriteFile(filepath.Join(p.StateDir, store.GateStateFile), []byte("secret-marker"), 0600))
	if r := scanFixture(t, ring.ScanOptions{Paths: p}, s); r.Ready || !blockedBy(r, "legacy_serve_unverified") {
		t.Fatal("accepted malformed ownership")
	}
}

func TestMigrateScanLiveCoreAndSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux transition process")
	}
	p, s := migrationFixture(t, "ready-with-receipt")
	o := migrationOptions(p)
	data, err := os.ReadFile(filepath.Join(p.StateDir, ring.LegacyReceiptFile))
	migrationOK(t, err)
	var receipt ring.LegacyCleanupReceipt
	migrationOK(t, json.Unmarshal(data, &receipt))
	listener, err := net.Listen("tcp4", receipt.Daemon.Listen)
	migrationOK(t, err)
	defer listener.Close()
	if r := scanFixture(t, o, s); r.Ready || !blockedBy(r, "legacy_serve_unverified") {
		t.Fatal("reused daemon listener accepted")
	}
	migrationOK(t, listener.Close())
	if !scanFixture(t, o, s).Ready {
		t.Fatal("released listener still blocked")
	}
	core, err := net.Listen("tcp4", "127.0.0.1:0")
	migrationOK(t, err)
	defer core.Close()
	record := struct {
		store.GateProcessIdentity
		Controller string `json:"controller_listen"`
	}{fixtureIdentity(t), core.Addr().String()}
	data, err = json.Marshal(record)
	migrationOK(t, err)
	coreFile := filepath.Join(p.StateDir, "core.json")
	migrationOK(t, os.WriteFile(coreFile, data, 0600))
	transitionProcess(t, p, false)
	migrationOK(t, os.Remove(coreFile))
	migrationOK(t, core.Close())
	if r := scanFixture(t, o, s); r.Ready || !blockedBy(r, "legacy_serve_unverified") {
		t.Fatal("live core accepted after record and listener disappeared")
	}
}

func TestMigrateScanOrphanAndConflict(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux transition process")
	}
	p, s := migrationFixture(t, "userspace-orphan-serve")
	if r := scanFixture(t, ring.ScanOptions{Paths: p}, s); r.Ready || !blockedBy(r, "legacy_serve_present") {
		t.Fatalf("expected orphan blocker: %+v", r)
	}
	transitionProcess(t, p, true)
	s.Lock()
	if s.writes != 0 {
		t.Error("orphan removed without ownership")
	}
	s.Unlock()
	p, s = migrationFixture(t, "host-active-serve")
	s.Lock()
	s.data = []byte(`{"TCP":{"8443":{"TCPForward":"127.0.0.1:8081"}}}`)
	s.Unlock()
	if r := scanFixture(t, ring.ScanOptions{Paths: p}, s); r.Ready || !blockedBy(r, "legacy_serve_present") {
		t.Fatalf("expected conflict blocker: %+v", r)
	}
	transitionProcess(t, p, true)
	s.Lock()
	defer s.Unlock()
	if s.writes != 0 {
		t.Fatal("changed target removed without ownership")
	}
}

func TestMigrateScanConversionPreview(t *testing.T) {
	p, s := migrationFixture(t, "clean")
	config := `schema_version: v1
mode: userspace
userspace:
  hostname: private-lab
  network:
    udp_port: 41641
  outbound:
    enabled: true
    accept_routes: false
gate:
  presets:
    local:
      proto: tcp
      port: 8443
      target: 127.0.0.1:8080
`
	routes := `schema_version: v1
routes:
  - name: private
    type: pinned
    listen_port: 10800
    tailscale: [default]
`
	migrationOK(t, os.WriteFile(filepath.Join(p.ConfigDir, store.TailscaleFile), []byte(config), 0600))
	file := filepath.Join(p.ConfigDir, store.RoutesFile)
	migrationOK(t, os.WriteFile(file, []byte(routes), 0600))
	o := ring.ScanOptions{Paths: p}
	r := scanFixture(t, o, s)
	if r.Ready || !blockedBy(r, "legacy_serve_unverified") || blockedBy(r, "incompatible_legacy_option") {
		t.Fatalf("unverified preview %+v", r)
	}
	for _, field := range []string{"routes[0].target", "gate.presets[0]", "node.hostname", "node.udp_port"} {
		if !slices.ContainsFunc(r.Preview, func(i ring.PreviewItem) bool { return i.Field == field && i.Action != "manual" }) {
			t.Errorf("missing %s", field)
		}
	}
	migrationOK(t, os.WriteFile(file, []byte(routes+"    subscriptions: [lab]\n"), 0600))
	if !blockedBy(scanFixture(t, o, s), "incompatible_legacy_option") {
		t.Fatal("accepted mixed pinned route")
	}
	for _, badSuffix := range []string{"ts.net", "a.b.ts.net", "sub.lab.ts.net", "lab.ts.net..", "lab.example.com"} {
		badOpts := o
		badOpts.MagicDNSSuffix = badSuffix
		if r := scanFixture(t, badOpts, s); !blockedBy(r, "ring_suffix_required") {
			t.Fatalf("accepted invalid MagicDNSSuffix %q without ring_suffix_required: %+v", badSuffix, r.Blockers)
		}
	}
}

// Recompute the file publication check for each case to exercise semantic
// validation independently of the normal drift and permission checks.
func TestMigrateScanReceiptFields(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux transition process")
	}
	p, s := migrationFixture(t, "ready-with-receipt")
	state, err := store.OpenRoot(p.StateDir, false)
	migrationOK(t, err)
	defer state.Close()
	var original ring.LegacyCleanupReceipt
	migrationOK(t, state.ReadJSON(ring.LegacyReceiptFile, &original))
	for _, tc := range []struct {
		name   string
		change func(*ring.LegacyCleanupReceipt)
	}{
		{"home", func(r *ring.LegacyCleanupReceipt) { r.HomeDigest = store.SHA256Hex(nil) }},
		{"identity", func(r *ring.LegacyCleanupReceipt) { r.IdentityDigest = store.SHA256Hex(nil) }},
		{"ownership", func(r *ring.LegacyCleanupReceipt) { r.OwnershipDigest = store.SHA256Hex(nil) }},
		{"daemon", func(r *ring.LegacyCleanupReceipt) { r.Daemon.Identity.Starttime++ }},
		{"unsealed", func(r *ring.LegacyCleanupReceipt) { r.Sealed = false }},
		{"future", func(r *ring.LegacyCleanupReceipt) { r.VerifiedAtUnixMS = time.Now().Add(time.Hour).UnixMilli() }},
		{"serve", func(r *ring.LegacyCleanupReceipt) { r.ServeDigest = store.SHA256Hex(nil) }},
		{"host-reuse", func(r *ring.LegacyCleanupReceipt) { r.HostPeerDigest = store.SHA256Hex(nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := original
			tc.change(&r)
			migrationOK(t, state.WriteJSONAtomic(ring.LegacyReceiptFile, r))
			digest, err := ring.LegacyReceiptOrigin(state)
			migrationOK(t, err)
			migrationOK(t, state.WriteFileAtomic(ring.LegacyOriginFile, []byte(digest), 0600))
			report := scanFixture(t, migrationOptions(p), s)
			if report.Ready || !blockedBy(report, "legacy_serve_unverified") {
				t.Fatal("accepted changed receipt")
			}
		})
	}
}
