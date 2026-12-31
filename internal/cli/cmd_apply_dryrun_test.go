package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"golang.org/x/sys/unix"
)

const dryRunMihomo = "/bin/mihomo"

type dryRunFixture struct {
	*us3CLI
	config, cache *store.Root
	cfg           store.Config
}

func newDryRunFixture(t *testing.T, binary string) *dryRunFixture {
	t.Helper()
	f := &dryRunFixture{us3CLI: us3NewCLI(t, t.TempDir()), cfg: store.DefaultConfig()}
	var err error
	f.config, err = store.OpenRoot(f.paths.ConfigDir, true)
	dryRunMust(t, err)
	f.cache, err = store.OpenRoot(f.paths.CacheDir, true)
	dryRunMust(t, err)
	t.Cleanup(func() { _ = errors.Join(f.config.Close(), f.cache.Close()) })
	f.cfg.Core.Binary = binary
	dryRunMust(t, store.WriteConfig(f.config, f.cfg))
	f.declareSubscriptions("fixture")
	cacheSubs, err := f.cache.MkdirAll("subscriptions")
	dryRunMust(t, err)
	defer cacheSubs.Close()
	raw := []byte("proxies: [{name: node, type: http, server: 127.0.0.1, port: 10000}]\n")
	digest := store.SHA256Hex(raw)
	dryRunMust(t, cacheSubs.WriteFileAtomic("fixture."+digest+".raw.yaml", raw, store.PrivateFileMode))
	now := time.Now().UTC()
	dryRunMust(t, cacheSubs.WriteJSONAtomic("fixture.meta.json", sub.SubscriptionCacheMeta{
		Name: "fixture", HasValidCache: true, LastValidAt: &now, LastValidSHA256: digest, NodeCount: 1,
		LastAttemptAt: &now, LastStatus: "ok",
	}))
	return f
}

func dryRunMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *dryRunFixture) write(file, value string) {
	f.t.Helper()
	dryRunMust(f.t, f.config.WriteFileAtomic(file, []byte(value), store.PrivateFileMode))
}

func dryRunStub(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
	return nil, nil
}

func TestUnitApplyDryRunPathValidation(t *testing.T) {
	t.Run("config_leaf", func(t *testing.T) {
		f := newDryRunFixture(t, testTrueBinary(t))
		target := filepath.Join(t.TempDir(), "outside.yaml")
		us3Write(t, target, "routes: []\n", 0o600)
		dryRunMust(t, os.Symlink(target, filepath.Join(f.paths.ConfigDir, store.RoutesFile)))
		f.call(ExitValidation, "apply", "--dry-run")
		if _, err := os.Stat(f.paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("dry-run created state: %v", err)
		}
	})
	t.Run("redirected_scratch_symlink", func(t *testing.T) {
		f := newDryRunFixture(t, testTrueBinary(t))
		outside := t.TempDir()
		dryRunMust(t, os.Symlink(outside, f.paths.TmpDir))
		f.call(ExitValidation, "apply", "--dry-run")
		files, err := os.ReadDir(outside)
		dryRunMust(t, err)
		if len(files) != 0 {
			t.Fatalf("dry-run wrote outside its home: %v", files)
		}
	})
	t.Run("XDG_overlap", func(t *testing.T) {
		f := us3NewCLI(t, t.TempDir())
		base := t.TempDir()
		t.Setenv("HOOPA_HOME", "")
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(base, "state"))
		stateParent := filepath.Join(base, "state", "hoopa")
		config := filepath.Join(base, "config", "hoopa", "config")
		dryRunMust(t, os.MkdirAll(config, 0o700))
		dryRunMust(t, os.MkdirAll(stateParent, 0o700))
		dryRunMust(t, os.Symlink(config, filepath.Join(stateParent, "state")))
		if exit := f.app.Run([]string{"apply", "--dry-run"}); exit != ExitValidation {
			t.Fatalf("overlapping XDG roles: exit %d, stderr %s", exit, &f.stderr)
		}
	})
	t.Run("unsafe_TMPDIR", func(t *testing.T) {
		f := newDryRunFixture(t, testTrueBinary(t))
		t.Setenv("TMPDIR", filepath.Join(f.paths.StateDir, "unsafe"))
		unsafe := f.paths
		unsafe.TmpDir = os.Getenv("TMPDIR")
		if _, err := compiler.DryRun(context.Background(), unsafe, "", dryRunStub); ExitCode(err) != ExitValidation {
			t.Fatalf("scratch under state accepted: %v", err)
		}
		// Redirected mode uses its own disjoint scratch regardless of TMPDIR.
		f.app.validateDryRun = dryRunStub
		f.call(ExitOK, "apply", "--dry-run")
		if _, err := os.Stat(f.paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("dry-run created state with TMPDIR inside it: %v", err)
		}
	})
}

func TestUnitApplyRejectsUnsafeDaemonDiscovery(t *testing.T) {
	for _, method := range []string{"discovery_symlink", "runtime_symlink", "discovery_permissions"} {
		t.Run(method, func(t *testing.T) {
			f := newDryRunFixture(t, testTrueBinary(t))
			f.app.validateDryRun = func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
				t.Error("unsafe discovery reached validation")
				return nil, nil
			}
			outside := t.TempDir()
			target := filepath.Join(outside, store.DaemonDiscoveryFile)
			us3Write(t, target, "{}", 0o600)
			if method == "runtime_symlink" {
				dryRunMust(t, os.Symlink(outside, f.paths.RuntimeDir))
			} else {
				dryRunMust(t, os.Mkdir(f.paths.RuntimeDir, 0o700))
				path := filepath.Join(f.paths.RuntimeDir, store.DaemonDiscoveryFile)
				if method == "discovery_symlink" {
					dryRunMust(t, os.Symlink(target, path))
				} else {
					us3Write(t, path, "{}", 0o644)
					dryRunMust(t, os.Chmod(path, 0o644))
				}
			}
			for _, args := range [][]string{
				{"apply", "--dry-run"}, {"apply"}, {"rollback"}, {"status"},
				{"route", "add", "managed", "--type", "pinned", "--port", "20001", "--sub", "fixture"},
			} {
				f.call(ExitValidation, args...)
			}
			if _, err := os.Stat(f.paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unsafe discovery created state: %v", err)
			}
		})
	}
}

func TestUnitApplyDryRunDiffAndSharedLock(t *testing.T) {
	f := newDryRunFixture(t, testTrueBinary(t))
	f.write("routes.yaml", `schema_version: v1
routes:
  - {name: z-edit, type: rule-routed, listen_port: 20001, subscriptions: [fixture]}
  - {name: a-edit, type: pinned, listen_port: 20002, subscriptions: [fixture]}
  - {name: z-remove, type: pinned, listen_port: 20003, subscriptions: [fixture]}
  - {name: a-remove, type: pinned, listen_port: 20004, subscriptions: [fixture]}
  - {name: stay, type: pinned, listen_port: 20005, subscriptions: [fixture]}
`)
	state := f.stateRoot()
	secret := strings.Repeat("a", 64)
	_, err := store.EnsureCoreSecret(state, secret)
	dryRunMust(t, err)
	lock, err := f.paths.LockConfig(true)
	dryRunMust(t, err)
	prior, err := compiler.Compile(lock, f.cache, compiler.Options{Secret: secret})
	dryRunMust(t, err)
	dryRunMust(t, lock.Close())
	dryRunMust(t, store.StageSnapshot(state, "0000000000000001", prior.Manifest, prior.YAML))
	active := store.RuntimeState{ConfigDir: f.paths.ConfigDir, ActiveSnapshotID: prior.Manifest.SnapshotID, CoreHealth: "stopped", Routes: map[string]store.ActiveRouteState{}}
	for _, route := range prior.Manifest.Routes {
		active.Routes[route.Name] = store.ActiveRouteState{
			Type: route.Type, ListenHost: route.ListenHost, ListenPort: route.ListenPort, ProxyURL: route.ProxyURL, Status: "unavailable",
		}
	}
	dryRunMust(t, state.WriteJSONAtomic(store.RuntimeStateFile, active))
	f.cfg.Core.LogLevel = "debug"
	dryRunMust(t, store.WriteConfig(f.config, f.cfg))
	f.write("routing.yaml", "schema_version: v1\nblacklist: [{type: domain, value: fixture.invalid}]\n")
	f.write("override.yaml", "ipv6: true\n")
	f.write("routes.yaml", `schema_version: v1
routes:
  - {name: z-new, type: pinned, listen_port: 20007, subscriptions: [fixture]}
  - {name: z-edit, type: rule-routed, listen_port: 20001, subscriptions: [fixture]}
  - {name: a-edit, type: pinned, listen_port: 20002, subscriptions: [fixture], no_proxy: [new.invalid]}
  - {name: stay, type: pinned, listen_port: 20005, subscriptions: [fixture]}
  - {name: a-new, type: pinned, listen_port: 20006, subscriptions: [fixture]}
  - {name: a-remove, type: pinned, listen_port: 20004, subscriptions: [fixture]}
`)
	f.write(".config-tx.json", `{"op":"remove_route_clear_default","route":"a-remove"}`)
	before := dryRunTree(t, f.paths.StateDir)
	configBefore := dryRunTree(t, f.paths.ConfigDir)
	cacheBefore := dryRunTree(t, f.paths.CacheDir)
	validated := false
	f.app.validateDryRun = func(_ context.Context, dirFD, _, _ *os.File) ([]byte, error) {
		validated = true
		if !strings.HasPrefix(dirFD.Name(), f.paths.TmpDir+"/") {
			t.Errorf("validation FD outside scratch: %s", dirFD.Name())
		}
		file, err := f.config.OpenFile(".config.lock", os.O_RDONLY)
		dryRunMust(t, err)
		defer file.Close()
		fd := int(file.Fd())
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Errorf("exclusive GC could enter during validation: %v", err)
		}
		dryRunMust(t, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB))
		return nil, nil
	}
	out, _ := f.call(ExitOK, "apply", "--dry-run", "--json")
	if !validated {
		t.Fatal("dry-run did not run its validator")
	}
	result := us3JSON[compiler.DryRunResult](t, out)
	diff, err := json.Marshal(result.RouteDiff)
	dryRunMust(t, err)
	want := `{"added":["a-new","z-new"],"removed":["a-remove","z-remove"],"changed":[{"name":"a-edit","fields":["no_proxy"]},{"name":"z-edit","fields":["policy_rules"]}],"unchanged":["stay"],"global_changes":["log_level","override"]}`
	if string(diff) != want || result.EphemeralSecret {
		t.Fatalf("unexpected diff or secret mode: %s", out)
	}
	var names []string
	for _, listener := range result.PlannedListeners {
		names = append(names, listener.Route)
		if listener.Protocol != "tcp" || listener.Host != "127.0.0.1" || listener.Port == 0 || listener.ProxyURL == "" {
			t.Fatalf("invalid listener: %+v", listener)
		}
	}
	if !reflect.DeepEqual(names, []string{"a-edit", "a-new", "stay", "z-edit", "z-new"}) {
		t.Fatalf("planned listeners: %v", names)
	}
	plain, _ := f.call(ExitOK, "apply", "--dry-run")
	for _, want := range []string{"Listen a-new at http://127.0.0.1:20006 (tcp)", "Changed a-edit (no_proxy)", "Changed z-edit (policy_rules)", "Global changes log_level, override"} {
		if !strings.Contains(plain, want) {
			t.Errorf("plain dry-run omitted %q: %s", want, plain)
		}
	}
	dryRunUnchanged(t, f.paths.StateDir, before)
	dryRunUnchanged(t, f.paths.ConfigDir, configBefore)
	dryRunUnchanged(t, f.paths.CacheDir, cacheBefore)

	dryRunMust(t, state.RemoveFile("snapshots/"+active.ActiveSnapshotID+"/sha256sums"))
	before = dryRunTree(t, f.paths.StateDir)
	f.call(ExitValidation, "apply", "--dry-run")
	dryRunUnchanged(t, f.paths.StateDir, before)
}

func TestUnitApplyDryRunHTTPAndOfflineApply(t *testing.T) {
	f := newDryRunFixture(t, testTrueBinary(t))
	f.call(ExitDaemonOffline, "apply", "--json")
	f.call(ExitDaemonOffline, "rollback", "--json")
	if _, err := os.Stat(f.paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("offline commands wrote state: %v", err)
	}
	disk := f.startDaemon(dryRunStub)
	before := dryRunTree(t, f.paths.StateDir)
	for _, body := range []string{"", "null", "[]", "{", `{"unknown":true}`, `{"dry_run":null}`, `{"dry_run":"true"}`, `{"DRY_RUN":true}`, `{"dry_run":true,"dry_run":false}`, "{}{}", "{}" + strings.Repeat(" ", 1<<20)} {
		dryRunHTTP(t, disk, http.MethodPost, "/v1/apply", body, http.StatusBadRequest)
	}
	for _, body := range []string{"", "null", `{"dry_run":true}`, "{}" + strings.Repeat(" ", 1<<20)} {
		dryRunHTTP(t, disk, http.MethodPost, "/v1/rollback", body, http.StatusBadRequest)
	}
	data := dryRunHTTP(t, disk, http.MethodGet, "/v1/apply/last", "", http.StatusOK)
	if string(data) != `{"has_record":false,"record":null}` {
		t.Fatalf("initial receipt: %s", data)
	}
	data = dryRunHTTP(t, disk, http.MethodPost, "/v1/apply", `{"dry_run":true}`, http.StatusOK)
	if !strings.Contains(string(data), `"planned_listeners":[],"route_diff":{"added":[],"removed":[],"changed":[],"unchanged":[],"global_changes":[]}`) {
		t.Fatalf("empty projections must be arrays: %s", data)
	}
	dryRunUnchanged(t, f.paths.StateDir, before)
}

func TestTier2ApplyDryRunMihomoColdGeoData(t *testing.T) {
	version, err := exec.Command(dryRunMihomo, "-v").CombinedOutput()
	dryRunMust(t, err)
	t.Logf("mihomo -v\n%s", version)
	hoopa := us3BuildHoopa(t)
	f := newDryRunFixture(t, dryRunMihomo)
	f.write("routes.yaml", "schema_version: v1\nroutes: [{name: geo, type: rule-routed, listen_port: 20001, subscriptions: [fixture]}]\n")
	f.write("routing.yaml", "schema_version: v1\nblacklist: [{type: geosite, value: cn}]\n")
	geo, err := f.cache.MkdirAll("geodata")
	dryRunMust(t, err)
	defer geo.Close()
	field := func(tag byte, data []byte) []byte {
		return append(binary.AppendUvarint([]byte{tag}, uint64(len(data))), data...)
	}
	domain := append([]byte{8, 2}, field(0x12, []byte("fixture.invalid"))...)
	entry := append(field(0x0a, []byte("CN")), field(0x12, domain)...)
	dryRunMust(t, geo.WriteFileAtomic("geosite.dat", field(0x0a, entry), store.PrivateFileMode))
	cacheBefore := dryRunTree(t, f.paths.CacheDir)
	runCLI := func() string {
		cmd := us3Process(t, f.home, hoopa, "--home", f.home, "apply", "--dry-run", "--json")
		cmd.Env = append(cmd.Env, "CLASH_CONFIG_STRING=invalid fixture [")
		out, _ := us3RunProcess(t, cmd, ExitOK)
		return out
	}
	cold := runCLI()
	if next := runCLI(); next != cold {
		t.Fatalf("cold digest changed: %s vs %s", cold, next)
	}
	coldData := us3JSON[compiler.DryRunResult](t, cold)
	if coldData.Action != "dry_run" || coldData.Starts != 0 || coldData.Reloads != 0 || !coldData.EphemeralSecret ||
		!store.IsSHA256(coldData.MihomoConfigSHA256) || !store.IsSHA256(coldData.RuntimeInputSHA256) || len(coldData.PlannedListeners) != 1 {
		t.Fatalf("cold result: %s", cold)
	}
	if _, err := os.Stat(f.paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cold CLI dry-run created state: %v", err)
	}
	// Cold CLI dry-run must never mutate cache/ (including legacy v0.1 files).
	dryRunUnchanged(t, f.paths.CacheDir, cacheBefore)
	disk := f.startDaemon(func(ctx context.Context, dir, cfg, mihomo *os.File) ([]byte, error) {
		cmd := exec.CommandContext(ctx, hoopa, "_core-launch", "--validate")
		cmd.Env = core.BuildMihomoChildEnv("/proc/self/fd/3")
		cmd.ExtraFiles = []*os.File{dir, cfg, mihomo}
		return cmd.CombinedOutput()
	})
	before := dryRunTree(t, f.paths.StateDir)
	cacheAfterDaemon := dryRunTree(t, f.paths.CacheDir)
	got := dryRunHTTP(t, disk, http.MethodPost, "/v1/apply", `{"dry_run":true}`, http.StatusOK)
	var httpData compiler.DryRunResult
	dryRunMust(t, json.Unmarshal(got, &httpData))
	if !reflect.DeepEqual(httpData, coldData) {
		t.Fatalf("HTTP and CLI cold digests differ: %s vs %s", got, cold)
	}
	if got := runCLI(); got != cold {
		t.Fatalf("online CLI dry-run differs: %s vs %s", got, cold)
	}
	dryRunUnchanged(t, f.paths.StateDir, before)
	dryRunUnchanged(t, f.paths.CacheDir, cacheAfterDaemon)
}

func TestTier2ApplyDryRunMihomoWarm(t *testing.T) {
	hoopa := us3BuildHoopa(t)
	bin := filepath.Join(t.TempDir(), "mihomo")
	data, err := os.ReadFile(dryRunMihomo)
	dryRunMust(t, err)
	dryRunMust(t, os.WriteFile(bin, data, 0o700))
	f := newDryRunFixture(t, bin)
	controller, err := net.Listen("tcp4", "127.0.0.1:0")
	dryRunMust(t, err)
	f.cfg.Core.ControllerListen = controller.Addr().String()
	f.cfg.Core.LogLevel = "error"
	f.setDaemonListen()
	dryRunMust(t, controller.Close())
	disk := f.startExternalDaemon(hoopa)
	f.call(ExitOK, "apply")
	state := f.stateRoot()
	live, err := core.ReadRuntime(state)
	dryRunMust(t, err)
	if live == nil || live.LoadedGeoDataDigests == nil {
		t.Fatalf("fixture has no verified loaded GeoData: %+v", live)
	}
	cliDryRun := func(exit int) string {
		out, stderr := us3RunProcess(t, us3Process(t, f.home, hoopa, "--home", f.home, "apply", "--dry-run", "--json"), exit)
		if out == "" {
			return stderr
		}
		return out
	}
	const dryRun = `{"dry_run":true}`
	t.Run("controller_change", func(t *testing.T) {
		available, err := net.Listen("tcp4", "127.0.0.1:0")
		dryRunMust(t, err)
		defer available.Close()
		cfg := f.cfg
		cfg.Core.ControllerListen = available.Addr().String()
		dryRunMust(t, store.WriteConfig(f.config, cfg))
		before := dryRunTree(t, f.paths.StateDir)
		for _, result := range []string{
			cliDryRun(ExitValidation),
			string(dryRunHTTP(t, disk, http.MethodPost, "/v1/apply", dryRun, http.StatusUnprocessableEntity)),
		} {
			if !strings.Contains(result, `"code":"validation_failed"`) || !strings.Contains(result, "cannot change core.controller_listen") {
				t.Fatalf("unexpected controller-change error: %s", result)
			}
		}
		dryRunUnchanged(t, f.paths.StateDir, before)
	})
	t.Run("replaced_binary", func(t *testing.T) {
		f.cfg.Core.LogLevel = "warning"
		dryRunMust(t, store.WriteConfig(f.config, f.cfg))
		dryRunMust(t, os.Symlink("/bin/false", bin+".next"))
		dryRunMust(t, os.Rename(bin+".next", bin))
		before := dryRunTree(t, f.paths.StateDir)
		cliResult := us3JSON[compiler.DryRunResult](t, cliDryRun(ExitOK))
		var httpResult compiler.DryRunResult
		dryRunMust(t, json.Unmarshal(dryRunHTTP(t, disk, http.MethodPost, "/v1/apply", dryRun, http.StatusOK), &httpResult))
		if !reflect.DeepEqual(cliResult, httpResult) || cliResult.Starts != 0 || cliResult.Reloads != 0 {
			t.Fatalf("dry-run did not use the same FD and manifest: CLI %+v, HTTP %+v", cliResult, httpResult)
		}
		dryRunUnchanged(t, f.paths.StateDir, before)
		out, _ := f.call(ExitOK, "apply", "--json")
		result := us3JSON[struct {
			SnapshotID string `json:"snapshot_id"`
			Starts     int    `json:"starts"`
			Reloads    int    `json:"reloads"`
		}](t, out)
		current, err := core.ReadRuntime(state)
		dryRunMust(t, err)
		if result.SnapshotID != cliResult.CandidateSnapshotID || result.Starts != 0 || result.Reloads != 1 || current == nil || current.PID != live.PID {
			t.Fatalf("live apply chose a different activation: %+v, core %+v", result, current)
		}
		dryRunMust(t, state.WriteJSONAtomic(route.SelectorTaintFile, route.SelectorTaint{
			CoreIdentity: live.CoreIdentity, TaintedGroups: []string{"hoopa-route::fixture"},
		}))
		before = dryRunTree(t, f.paths.StateDir)
		cliDryRun(ExitValidation)
		dryRunHTTP(t, disk, http.MethodPost, "/v1/apply", dryRun, http.StatusUnprocessableEntity)
		dryRunUnchanged(t, f.paths.StateDir, before)
	})
}

func (f *dryRunFixture) startDaemon(validate core.ValidateExecFunc) store.DaemonDiscovery {
	f.t.Helper()
	f.setDaemonListen()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.paths, daemon.Options{ValidateExec: validate}) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				f.t.Error(err)
			}
		case <-time.After(8 * time.Second):
			f.t.Error("daemon did not stop")
		}
	})
	return f.waitDiscovery()
}

func (f *dryRunFixture) setDaemonListen() {
	f.t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	dryRunMust(f.t, err)
	f.cfg.Daemon.Listen = listener.Addr().String()
	dryRunMust(f.t, listener.Close())
	dryRunMust(f.t, store.WriteConfig(f.config, f.cfg))
}

func (f *dryRunFixture) startExternalDaemon(hoopa string) store.DaemonDiscovery {
	f.t.Helper()
	state := f.stateRoot()
	cmd := exec.Command(hoopa, "--home", f.home, "daemon", "run")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	dryRunMust(f.t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	f.t.Cleanup(func() {
		_ = cmd.Process.Signal(unix.SIGTERM)
		select {
		case err := <-done:
			if err != nil {
				f.t.Errorf("daemon stopped with %v: %s", err, &stderr)
			}
		case <-time.After(8 * time.Second):
			_ = cmd.Process.Kill()
			f.t.Error("daemon did not stop")
			<-done
		}
		record, err := core.ReadRuntime(state)
		dryRunMust(f.t, err)
		if record != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			fd, err := core.OpenManagedPidfd(ctx, *record)
			if !core.IsStaleProcess(err) {
				dryRunMust(f.t, err)
				defer unix.Close(fd)
				dryRunMust(f.t, core.StopVerified(ctx, fd))
			}
			_, err = core.WaitLogSinkDrained(ctx, state)
			dryRunMust(f.t, err)
		}
	})
	return f.waitDiscovery()
}

func (f *dryRunFixture) waitDiscovery() store.DaemonDiscovery {
	f.t.Helper()
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		runtime, err := f.paths.OpenRuntime(false)
		if err == nil {
			disk, err := store.ReadDaemonDiscovery(runtime)
			_ = runtime.Close()
			if err == nil {
				return disk
			}
		}
		select {
		case <-deadline.C:
			f.t.Fatal("daemon did not publish discovery")
		case <-tick.C:
		}
	}
}

func dryRunHTTP(t *testing.T, disk store.DaemonDiscovery, method, path, body string, status int) json.RawMessage {
	t.Helper()
	var input io.Reader
	if body != "" {
		input = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, "http://"+disk.Listen+path, input)
	dryRunMust(t, err)
	request.Header.Set("Authorization", "Bearer "+disk.Token)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 8 * time.Second}
	response, err := client.Do(request)
	dryRunMust(t, err)
	defer response.Body.Close()
	out, err := io.ReadAll(response.Body)
	dryRunMust(t, err)
	if response.StatusCode != status {
		t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, response.StatusCode, status, out)
	}
	if status == http.StatusOK {
		return us3JSON[json.RawMessage](t, string(out))
	}
	return out
}

type dryRunEntry struct {
	Mode os.FileMode
	Time time.Time
	Hash string
}

func dryRunTree(t *testing.T, root string) map[string]dryRunEntry {
	t.Helper()
	entries := make(map[string]dryRunEntry)
	isStateDir := filepath.Base(root) == "state"
	dryRunMust(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// The running daemon can update or recreate its SQLite sidecars.
		if isStateDir && (path == filepath.Join(root, "telemetry.db-wal") || path == filepath.Join(root, "telemetry.db-shm")) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		item := dryRunEntry{Mode: info.Mode(), Time: info.ModTime()}
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			item.Hash = store.SHA256Hex(data)
		}
		entries[path] = item
		return nil
	}))
	if isStateDir && entries[filepath.Join(root, "telemetry.db")].Mode.IsRegular() {
		// Sidecar creation or removal can also touch the parent directory.
		item := entries[root]
		item.Time = time.Time{}
		entries[root] = item
	}
	return entries
}

func dryRunUnchanged(t *testing.T, root string, before map[string]dryRunEntry) {
	t.Helper()
	if after := dryRunTree(t, root); !reflect.DeepEqual(before, after) {
		t.Fatalf("dry-run modified %s\nbefore: %v\nafter: %v", root, before, after)
	}
}
