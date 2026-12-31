package daemon

import (
	"bytes"
	"context"
	"encoding/json"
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
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	us6Start   = "/v1/core/start"
	us6Stop    = "/v1/core/stop"
	us6Restart = "/v1/core/restart"
	us6Status  = "/v1/core/status"
	us6Logs    = "/v1/core/logs"
	us6Marker  = "logs/.log-sink-state.json"
)

func TestUnitControlAPISecurity(t *testing.T) {
	s, _ := unitServer(t)
	token, err := store.NewCoreSecret()
	us1Must(t, err)
	s.discovery = store.DaemonDiscovery{Token: token, Listen: store.DefaultConfig().Daemon.Listen}
	handler := s.handler()
	// Use the full catalog, including the two distinct DELETE forms.
	for _, endpoint := range []string{
		"GET /v1/status", "POST /v1/daemon/stop", "POST /v1/apply", "GET /v1/apply/last", "POST /v1/rollback",
		"GET /v1/routes", "GET /v1/groups", "GET /v1/groups/managed/nodes", "PUT /v1/groups/managed/select",
		"POST /v1/groups/managed/delay", "GET /v1/connections", "DELETE /v1/connections/one", "DELETE /v1/connections",
		"GET " + us6Status, "POST " + us6Start, "POST " + us6Stop, "POST " + us6Restart, "GET " + us6Logs,
	} {
		t.Run(endpoint, func(t *testing.T) {
			method, path, _ := strings.Cut(endpoint, " ")
			for _, credentials := range [][]string{{}, {"Bearer " + strings.Repeat("0", 64)}, {"Bearer " + token, "Bearer " + token}} {
				req := httptest.NewRequest(method, path, nil)
				for _, auth := range credentials {
					req.Header.Add("Authorization", auth)
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				us6AssertAPIError(t, w, http.StatusUnauthorized, "unauthorized", 5)
			}
			oversized := strings.NewReader("{}" + strings.Repeat(" ", 1<<20))
			req := httptest.NewRequest(method, path, io.NopCloser(oversized))
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			us6AssertAPIError(t, w, http.StatusBadRequest, "invalid_request", 2)
		})
	}
	for _, path := range []string{us6Start, us6Stop, us6Restart} {
		for _, body := range []string{`{"unknown":false}`, "[{}]", "{} {}", ""} {
			w := us5InProcessRequest(s, context.Background(), http.MethodPost, path, body)
			us6AssertAPIError(t, w, http.StatusBadRequest, "invalid_request", 2)
		}
	}
	for _, query := range []string{"?lines=0", "?lines=5001", "?lines=abc", "?lines=1&lines=2", "?lines=%zz",
		"?follow=1", "?follow=TRUE", "?follow=false&follow=true", "?unknown=1"} {
		w := us5InProcessRequest(s, context.Background(), http.MethodGet, us6Logs+query, "")
		us6AssertAPIError(t, w, http.StatusBadRequest, "invalid_request", 2)
	}

	for _, listen := range []string{"127.0.0.2:12345", "0.0.0.0:12345", "[::]:12345", "localhost:12345", "127.0.0.1:0", "192.0.2.1:12345"} {
		t.Run(listen, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			us1Must(t, err)
			if err := Run(context.Background(), paths, Options{Listen: listen}); !errors.Is(err, store.ErrValidation) {
				t.Fatalf("invalid bind %q returned %v", listen, err)
			}
			if _, err := os.Stat(paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("invalid bind created state: %v", err)
			}
		})
	}
}

func us6AssertAPIError(t *testing.T, w *httptest.ResponseRecorder, status int, code string, exit int) {
	t.Helper()
	var reply struct {
		SchemaVersion string           `json:"schema_version"`
		OK            bool             `json:"ok"`
		Error         *store.ErrorInfo `json:"error"`
	}
	us1Must(t, json.Unmarshal(w.Body.Bytes(), &reply))
	if w.Code != status || w.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
		reply.SchemaVersion != "v1" || reply.OK || reply.Error == nil || reply.Error.Code != code || reply.Error.ExitCode != exit {
		t.Fatalf("HTTP %d %s, want HTTP %d %s exit %d", w.Code, w.Body, status, code, exit)
	}
}

func TestUnitHomeRedirectionAndPermissions(t *testing.T) {
	base := canonicalTempDir(t)
	envHome := filepath.Join(base, "environment")
	xdgHome := filepath.Join(base, "xdg")
	t.Setenv("HOOPA_HOME", envHome)
	for _, key := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(key, filepath.Join(xdgHome, key))
	}
	explicit := filepath.Join(base, "explicit")
	paths, err := store.ResolvePaths(explicit)
	us1Must(t, err)
	envPaths, err := store.ResolvePaths("")
	us1Must(t, err)
	if paths.Root != explicit || envPaths.Root != envHome {
		t.Fatalf("wrong home precedence: %+v %+v", paths, envPaths)
	}
	const validateYAML = "mixed-port: 0\n"
	cfg := store.DefaultConfig()
	cfg.Core.Binary = "/nonexistent/mihomo"
	cfg.Core.ControllerListen, cfg.Daemon.Listen = us1Addr(us1Ports(t, 2))
	lock, err := paths.LockConfig(true)
	us1Must(t, err)
	us1Must(t, store.WriteConfig(lock.Root(), cfg))
	us1Must(t, lock.Close())
	f := &us1Fixture{
		t: t, paths: paths, client: &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second},
	}
	f.startWithOptions(Options{ValidateExec: func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
		return nil, errors.New("security fixture unexpectedly reached Mihomo validation")
	}})
	defer f.stopControl()
	d, err := f.discovery()
	us1Must(t, err)
	if d.ConfigDir != paths.ConfigDir || d.StateDir != paths.StateDir {
		t.Fatalf("wrong discovery binding: %+v", d)
	}
	f.api(http.MethodGet, us6Status, nil, http.StatusOK)
	for _, name := range []string{envHome, xdgHome} {
		if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("redirected operation touched %s: %v", name, err)
		}
	}
	scratch, err := store.OpenRoot(paths.TmpDir, true)
	us1Must(t, err)
	defer scratch.Close()
	bin, _, err := core.OpenMihomoBinary(testTrueBinary(t))
	us1Must(t, err)
	defer bin.Close()
	geo := []byte{0x0a, 0x04, 0x0a, 0x02, 'c', 'n'}
	us1Must(t, core.ValidateConfigFD(context.Background(), scratch, bin, []byte(validateYAML),
		map[string][]byte{core.GeoSiteFile: geo}, func(_ context.Context, dir, config, _ *os.File) ([]byte, error) {
			info, err := dir.Stat()
			if err != nil || info.Mode().Perm() != 0o500 {
				return nil, fmt.Errorf("validation home info %v: %v", info, err)
			}
			opened, err := config.Stat()
			if err != nil || opened.Mode().Perm() != store.ReadOnlyFileMode {
				return nil, fmt.Errorf("validation config info %v: %v", opened, err)
			}
			data, err := store.ReadPinnedGeoData(dir, core.GeoSiteFile)
			if err != nil || !bytes.Equal(data, geo) {
				return nil, fmt.Errorf("read sealed validation GeoData: %v", err)
			}
			return nil, nil
		}))
	us6AuditModes(t, explicit)
}

func us6AuditModes(t *testing.T, home string) {
	t.Helper()
	err := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		want := store.PrivateFileMode
		switch {
		case filepath.Base(path) == core.HomeDir:
			want = store.ReadOnlyDirMode
		case filepath.Base(filepath.Dir(path)) == core.HomeDir:
			want = store.ReadOnlyFileMode
		case d.IsDir():
			want = store.PrivateDirMode
		}
		if mode&0o077 != 0 || mode&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != want || !(d.IsDir() || mode.IsRegular()) {
			return fmt.Errorf("%s has mode %v, want %04o", path, mode, want)
		}
		return nil
	})
	us1Must(t, err)
}

func TestUS6CoreLifecycleAndReAdoption(t *testing.T) {
	cli := us1BuildCLI(t)
	for _, testCase := range []struct {
		name string
		run  func(*testing.T, string)
	}{
		{"lifecycle_and_immutable_lkg", us6Lifecycle},
		{"live_lkg_start_recovery", us6LiveLKGRecovery},
		{"cold_start_freshness", us6Freshness},
		{"controller_migration_and_rollback", us6ControllerMigration},
		{"retained_snapshot_port_conflicts", us6RetainedPortConflicts},
		{"blocking_restart_receipts", us6BlockingRestartReceipts},
		{"blocking_wal_replacement", us6WALReplacement},
		{"stop_receipts_after_w2_failure", us6PreW2StopReceipts},
		{"stop_drain_and_identity", us6StopDrainAndIdentity},
		{"sink_readiness_and_parent_death", us6SinkReadinessAndParentDeath},
		{"managed_log_rotation_and_containment", us6ManagedLogRotation},
		{"merged_step5bc", us6MergedAdoption},
		{"step5c_replay_and_escalation", us6ReplayAndEscalation},
		{"daemon_streams_and_probe_budget", us6DaemonShutdownAndProbeBudget},
		{"readoption_identity_and_workspace", us6IdentityAndWorkspaces},
	} {
		t.Run(testCase.name, func(t *testing.T) { testCase.run(t, cli) })
	}
}

func us6Decode[T any](t *testing.T, reply us1RPC) T {
	t.Helper()
	var value T
	us1Must(t, json.Unmarshal(reply.Data, &value))
	return value
}

func us6StartCore(f *us2Fixture, starts, reloads int) coreStartResult {
	f.t.Helper()
	reply := f.cliJSON(0, "core", "start")
	result := us6Decode[coreStartResult](f.t, reply)
	if result.Action != "started" || result.Starts != starts || result.Reloads != reloads ||
		result.Core.State != "healthy" || result.Core.PID == nil || result.Core.Starttime == nil || result.Core.Version == nil ||
		result.Core.ControllerListen == nil || result.SnapshotID == "" || result.PreviousSnapshot != nil ||
		result.FallbackNotices == nil || result.VerifiedListeners == nil {
		f.t.Fatalf("invalid core start response: %s", reply.Data)
	}
	return result
}

func us6StopCore(f *us2Fixture, action string) coreStopResult {
	f.t.Helper()
	reply := f.cliJSON(0, "core", "stop")
	result := us6Decode[coreStopResult](f.t, reply)
	if result.Action != action || (result.StoppedPID != nil) != (action == "stopped") || result.ClosedListeners == nil {
		f.t.Fatalf("invalid core stop result: %s", reply.Data)
	}
	return result
}

func us6Lifecycle(t *testing.T, cli string) {
	home := filepath.Join(t.TempDir(), "home")
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	f := us2Open(t, home, paths, cli)
	for _, command := range []string{"status", "start", "stop", "restart", "logs"} {
		f.cliJSON(4, "core", command)
		f.cliJSON(0, "core", command, "--help")
	}
	f.cliJSON(0, "core", "geodata", "download", "--help")
	f.cliJSON(2, "core", "geodata", "download", "--direct", "--route", "a")
	f.cliJSON(2, "core", "logs", "--lines", "5001")
	f.cfg.Core.LogLevel = "info"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	digest := f.geoData("retained.invalid")
	pinnedPath := filepath.Join(f.paths.StateDir, core.HomeDir)
	savedPath := pinnedPath + ".pinned"
	outside := t.TempDir()
	var swap atomic.Bool
	var swapped atomic.Bool
	swap.Store(true)
	f.startWithOptions(Options{PeerVerify: func(ctx context.Context, conn net.Conn, id platform.ProcessIdentity) error {
		if swap.Swap(false) {
			// Mihomo is already using the inherited home FD when the
			// first controller connection is peer-verified.
			if err := os.Rename(pinnedPath, savedPath); err != nil {
				return err
			}
			swapped.Store(true)
			if err := os.Symlink(outside, pinnedPath); err != nil {
				return err
			}
		}
		return platform.VerifyTCPPeer(ctx, conn, id)
	}})
	restore := sync.OnceFunc(func() {
		if swapped.Load() {
			us1Must(t, os.Remove(pinnedPath))
			us1Must(t, os.Rename(savedPath, pinnedPath))
		}
	})
	defer restore()
	stateBefore := f.read(store.RuntimeStateFile)
	f.apiError(http.MethodPost, us6Restart, struct{}{}, 409, "no_lkg_snapshot", 3)
	if !bytes.Equal(stateBefore, f.read(store.RuntimeStateFile)) {
		t.Fatal("cold restart changed state.json")
	}
	f.receipt("core_restart", "validation_failed", 0, 0)
	first := us6StartCore(f, 1, 0)
	if !swapped.Load() {
		t.Fatal("live GeoData test did not swap the home path")
	}
	procHome := fmt.Sprintf("/proc/%d/fd/3/%s", *first.Core.PID, core.GeoSiteFile)
	data, err := os.ReadFile(procHome)
	us1Must(t, err)
	external, err := os.ReadDir(outside)
	us1Must(t, err)
	if store.SHA256Hex(data) != digest || len(external) != 0 {
		t.Fatal("the live pinned home followed the replacement symlink")
	}
	restore()
	f.restrictedGeoData(digest)
	us6AssertCoreFDs(t, f.record())
	us6AuditModes(t, f.home)

	status := us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
	if status.State != "healthy" || *status.PID != *first.Core.PID || !status.ControllerVerifiedByPID ||
		status.ExePath == nil || status.Version == nil || status.ActiveSnapshotID == nil || *status.ActiveSnapshotID != first.SnapshotID ||
		len(status.Listeners) != 2 || status.Listeners[0].Route != "a" || status.Listeners[1].Route != "b" {
		t.Fatalf("invalid running core status: %+v", status)
	}
	last := f.read(store.ApplyLastFile)
	noop := us6Decode[coreStartResult](t, f.cliJSON(0, "core", "start"))
	if noop.Action != "noop" || noop.Starts != 0 || noop.Reloads != 0 || len(noop.FallbackNotices) != 0 || !bytes.Equal(last, f.read(store.ApplyLastFile)) {
		t.Fatalf("healthy core start was not idempotent: %+v", noop)
	}
	logs := us6Decode[struct{ Lines []string }](t, f.cliJSON(0, "core", "logs", "--lines", "3"))
	if len(logs.Lines) == 0 || len(logs.Lines) > 3 {
		t.Fatalf("unexpected log tail: %q", logs.Lines)
	}
	old := f.record()
	stopped := us6StopCore(f, "stopped")
	if *stopped.StoppedPID != old.PID || !stopped.LogSinkDrained || len(stopped.ClosedListeners) != 2 ||
		stopped.LKGSnapshotID == nil || *stopped.LKGSnapshotID != first.SnapshotID {
		t.Fatalf("incorrect stop settlement: %+v", stopped)
	}
	f.assertCoreExited(old)
	us6StopCore(f, "noop")
	f.absent(core.RuntimeFile)
	f.absent(probeWindowFile)
	f.absent(taintFile)
	status = us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
	if status.State != "stopped" || status.PID != nil || status.Starttime != nil || status.ExePath != nil || status.ControllerListen != nil ||
		status.Version != nil || status.ControllerVerifiedByPID || status.Listeners == nil || len(status.Listeners) != 0 {
		t.Fatalf("invalid stopped core status: %+v", status)
	}

	us1Must(t, os.RemoveAll(f.paths.CacheDir))
	us1Must(t, f.input.WriteFileAtomic(store.RoutesFile, []byte("invalid: ["), store.PrivateFileMode))
	us1Must(t, f.input.WriteFileAtomic(store.ConfigFile, []byte("{}"), store.PrivateFileMode))
	restored := us6StartCore(f, 1, 0)
	if restored.SnapshotID != first.SnapshotID || *restored.Core.PID == old.PID {
		t.Fatalf("core start did not restore the retained LKG: %+v", restored)
	}
	f.receipt("core_start", "applied", 1, 0)
	f.restrictedGeoData(digest)
	if _, err := os.Stat(f.paths.CacheDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LKG start recreated the cache: %v", err)
	}
	us6StopCore(f, "stopped")
	stateBefore = f.read(store.RuntimeStateFile)
	us1Must(t, f.state.WriteFileAtomic("snapshots/"+first.SnapshotID+"/sha256sums", []byte("corrupt"), store.PrivateFileMode))
	f.apiError(http.MethodPost, us6Start, struct{}{}, 422, "validation_failed", 3)
	f.receipt("core_start", "validation_failed", 0, 0)
	f.absent(core.RuntimeFile)
	if !bytes.Equal(stateBefore, f.read(store.RuntimeStateFile)) {
		t.Fatal("corrupt LKG attempt changed runtime state")
	}
	us6AuditProcesses(t, f.home)
}

func us6AssertCoreFDs(t *testing.T, record *core.CoreRuntimeState) {
	t.Helper()
	// The binary and handshake FDs are closed across _core-launch's
	// execveat. The inherited -d and -f pins remain available to Mihomo.
	base := fmt.Sprintf("/proc/%d/fd", record.PID)
	config, err := os.Readlink(filepath.Join(base, "4"))
	us1Must(t, err)
	if !strings.HasSuffix(config, "/mihomo.yaml") {
		t.Fatalf("config FD was not retained: %s", config)
	}
	files, err := os.ReadDir(base)
	us1Must(t, err)
	for _, f := range files {
		link, err := os.Readlink(filepath.Join(base, f.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		us1Must(t, err)
		if link == record.ExePath || strings.HasSuffix(link, "/hoopa") ||
			strings.HasSuffix(link, "/.daemon.lock") || strings.HasSuffix(link, "/.config.lock") ||
			strings.HasSuffix(link, "/.log-sink.lock") {
			t.Fatalf("launcher leaked executable or lock FD %s", f.Name())
		}
		if f.Name() != "0" && f.Name() != "1" && f.Name() != "2" && strings.HasPrefix(link, "pipe:") {
			t.Fatalf("launcher leaked handshake pipe at FD %s", f.Name())
		}
	}
}

func us6LiveLKGRecovery(t *testing.T, cli string) {
	f := us2New(t, cli)
	var launches atomic.Int32
	var inject atomic.Bool
	f.startWithOptions(Options{
		beforeLaunch: func(context.Context) { launches.Add(1) },
		getSelector: func(ctx context.Context, c *core.Client, group string) (core.Group, error) {
			if inject.Load() && launches.Load() == 2 {
				return core.Group{}, io.ErrUnexpectedEOF
			}
			return c.GetGroup(ctx, group)
		},
	})
	first := us6StartCore(f, 1, 0)
	us6StopCore(f, "stopped")
	inject.Store(true)
	recovered := us6StartCore(f, 2, 1)
	r := f.receipt("core_start", "applied", 2, 1)
	if r.Error != nil || recovered.SnapshotID != first.SnapshotID || f.stateData().CoreHealth != "healthy" || launches.Load() != 3 {
		t.Fatalf("retained LKG recovered incorrectly: %+v %+v", recovered, r)
	}
	us6StopCore(f, "stopped")
}

func us6Freshness(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.geoData("first.invalid")
	newSite := []byte{0x0a, 0x04, 0x0a, 0x02, 'C', 'N'}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newSite)
	}))
	defer site.Close()
	f.cfg.Core.GeoDataSources.GeoSiteURL = site.URL
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	var attempts atomic.Int32
	var choices = [][]string{
		{"route", "add", "external", "--type", "external", "--url", "http://127.0.0.1:9"},
		{"policy", "whitelist", "add", "--type", "domain", "freshness.invalid"},
		{"core", "geodata", "download", "--direct"},
	}
	f.startWithOptions(Options{beforeApplyLock: func(context.Context) {
		i := int(attempts.Add(1)) - 1
		if i < len(choices) {
			if output, code := f.command(choices[i]...); code != 0 {
				t.Errorf("desired config writer failed: %s", output)
			}
		}
	}})
	before := us2StateTree(t, f.paths.StateDir)
	info := f.apiError(http.MethodPost, us6Start, struct{}{}, 409, "generation_conflict", 1)
	if info.Details["attempts"] != float64(3) || attempts.Load() != 3 || !reflect.DeepEqual(before, us2StateTree(t, f.paths.StateDir)) {
		t.Fatalf("cold start did not recheck all desired inputs: %+v", info)
	}
}

func us6ControllerMigration(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.start()
	first := us6StartCore(f, 1, 0)
	old := f.record()
	oldBundle, err := store.ReadSnapshot(f.state, first.SnapshotID)
	us1Must(t, err)
	f.cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", us1Ports(t, 1)[0])
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	us1Must(t, f.input.WriteFileAtomic(store.RoutesFile, []byte("routes: [invalid"), store.PrivateFileMode))
	us1Must(t, f.input.WriteFileAtomic("routing.yaml", []byte("routes: [invalid"), store.PrivateFileMode))
	restarted := us6Decode[coreStartResult](t, f.cliJSON(0, "core", "restart"))
	if restarted.Action != "restarted" || restarted.Starts != 1 || restarted.Reloads != 0 ||
		restarted.PreviousSnapshot == nil || *restarted.PreviousSnapshot != first.SnapshotID ||
		restarted.SnapshotID == first.SnapshotID || restarted.Core.PID == nil || *restarted.Core.PID == old.PID ||
		restarted.Core.ControllerListen == nil || *restarted.Core.ControllerListen != f.cfg.Core.ControllerListen {
		t.Fatalf("incorrect migration result: %+v", restarted)
	}
	f.assertCoreExited(old)
	oldAddr, err := store.ParseLoopbackAddrPort(old.ControllerListen)
	us1Must(t, err)
	busy, err := platform.TCPListenConflict(oldAddr)
	us1Must(t, err)
	if busy {
		t.Fatal("old controller address still holds a listener")
	}
	bundle, err := store.ReadSnapshot(f.state, restarted.SnapshotID)
	us1Must(t, err)
	var before, after map[string]any
	us1Must(t, yaml.Unmarshal(oldBundle.YAML, &before))
	us1Must(t, yaml.Unmarshal(bundle.YAML, &after))
	before["external-controller"] = f.cfg.Core.ControllerListen
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(oldBundle.Manifest.Routes, bundle.Manifest.Routes) {
		t.Fatal("controller migration published an unrelated desired change")
	}
	f.receipt("core_restart", "applied", 1, 0)
	migratedPID := f.record()
	foreign := f.occupy()
	f.cfg.Core.ControllerListen = foreign.Addr().String()
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.apiError(http.MethodPost, us6Restart, struct{}{}, 500, "apply_rolled_back", 7)
	f.assertForeign(foreign)
	f.assertCoreExited(migratedPID)
	if runtime := f.record(); runtime.ControllerListen != bundle.Manifest.ControllerListen {
		t.Fatalf("rollback did not restore the prior controller: %+v", runtime)
	}
	if state := f.stateData(); state.ActiveSnapshotID != restarted.SnapshotID || state.CoreHealth != "healthy" {
		t.Fatalf("rollback did not restore the migrated LKG: %+v", state)
	}
	us6StopCore(f, "stopped")
}

func us6HoldSinkLock(t *testing.T, state *store.Root) func() {
	t.Helper()
	logs, err := state.MkdirAll("logs")
	us1Must(t, err)
	lock, err := logs.OpenFile(".log-sink.lock", os.O_CREATE|os.O_RDWR)
	us1Must(t, errors.Join(err, logs.Close()))
	us1Must(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	release := sync.OnceFunc(func() { us1Must(t, lock.Close()) })
	t.Cleanup(release)
	return release
}

func us6RetainedPortConflicts(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.start()
	us6StartCore(f, 1, 0)
	migratedPort := us1Ports(t, 1)[0]
	us6StopCore(f, "stopped")
	f.stopControl()
	var metrics us2Metrics
	var validations atomic.Int32
	var blockDrain atomic.Bool
	opts := metrics.options()
	opts.Listen = fmt.Sprintf("[::1]:%d", f.a.ListenPort)
	opts.ValidateExec = func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
		validations.Add(1)
		return nil, errors.New("conflicting retained snapshot reached Mihomo validation")
	}
	opts.waitLogDrain = func(ctx context.Context, state *store.Root) (bool, error) {
		if blockDrain.Load() {
			return false, core.ErrLogSinkDrainTimeout
		}
		return core.WaitLogSinkDrained(ctx, state)
	}
	f.startWithOptions(opts)
	assertPortConflict := func(path string) {
		t.Helper()
		info := f.apiError(http.MethodPost, path, struct{}{}, 422, "validation_failed", 3)
		if !strings.Contains(info.Message, fmt.Sprintf("shares listen port %d", f.a.ListenPort)) ||
			info.Details["starts"] != float64(0) || info.Details["reloads"] != float64(0) ||
			validations.Load() != 0 || metrics.starts.Load() != 0 || metrics.reloads.Load() != 0 {
			t.Fatalf("retained port conflict reached activation: %+v", info)
		}
	}
	for _, path := range []string{us6Start, us6Restart, "/v1/rollback"} {
		assertPortConflict(path)
		f.absent(store.ApplyTxFile)
	}
	if metrics.walWrites.Load() != 0 {
		t.Fatal("retained port conflict wrote a WAL")
	}
	f.cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", migratedPort)
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	assertPortConflict(us6Restart)
	f.absent(store.ApplyTxFile)
	blockDrain.Store(true)
	f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "isolation_unverified", 8)
	blockDrain.Store(false)
	beforeReceipt := f.read(store.ApplyLastFile)
	beforeWAL := f.read(store.ApplyTxFile)
	beforeState := f.read(store.RuntimeStateFile)
	for _, path := range []string{us6Restart, "/v1/rollback"} {
		assertPortConflict(path)
		if !bytes.Equal(beforeReceipt, f.read(store.ApplyLastFile)) || !bytes.Equal(beforeWAL, f.read(store.ApplyTxFile)) ||
			!bytes.Equal(beforeState, f.read(store.RuntimeStateFile)) {
			t.Fatalf("%s rewrote a finalized blocking receipt or its reservations", path)
		}
	}
	f.receipt("core_stop", "isolation_unverified", 0, 0)
	us6StopCore(f, "noop")
	f.absent(store.ApplyTxFile)
}

func us6BlockingRestartReceipts(t *testing.T, cli string) {
	for _, mode := range []string{"cold", "finalized", "unfinalized"} {
		t.Run(mode, func(t *testing.T) {
			f := us2New(t, cli)
			var metrics us2Metrics
			opts := metrics.options()
			opts.SettlementTimeout = time.Second
			f.startWithOptions(opts)
			status, code, exit := 409, "no_lkg_snapshot", 3
			if mode != "cold" {
				us6StartCore(f, 1, 0)
				us6StopCore(f, "stopped")
				f.cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", f.a.ListenPort)
				us1Must(t, store.WriteConfig(f.input, f.cfg))
				status, code = 422, "validation_failed"
			}
			release := us6HoldSinkLock(t, f.state)
			if mode == "unfinalized" {
				metrics.fault.Store(&us2Fault{file: store.ApplyLastFile, op: stateWrite})
				f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "internal_error", 1)
				metrics.fault.Store(nil)
			} else {
				f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "isolation_unverified", 8)
			}
			f.absent(core.RuntimeFile)
			release()
			tx := f.wal()
			if tx.Operation != "core_stop" || tx.BlockingReason != "isolation_unverified" || tx.PendingLastRecord == nil {
				t.Fatalf("incorrect retained stop WAL: %+v", tx)
			}
			beforeState, beforeWAL, beforeLast := f.read(store.RuntimeStateFile), f.read(store.ApplyTxFile), f.read(store.ApplyLastFile)
			receipt, err := store.CanonicalJSON(*tx.PendingLastRecord)
			us1Must(t, err)
			writes := metrics.receiptWrites.Load()
			wantWrites := writes
			if mode == "unfinalized" {
				wantWrites++
			}
			if bytes.Equal(beforeLast, receipt) == (mode == "unfinalized") {
				t.Fatalf("wrong starting receipt state for %s", mode)
			}
			info := f.apiError(http.MethodPost, us6Restart, struct{}{}, status, code, exit)
			if info.Details["starts"] != float64(0) || info.Details["reloads"] != float64(0) {
				t.Fatalf("invalid pre-WAL counts: %+v", info)
			}
			// Read disk before GET /apply/last can repair anything.
			if got := f.read(store.ApplyLastFile); !bytes.Equal(got, receipt) || metrics.receiptWrites.Load() != wantWrites ||
				!bytes.Equal(beforeState, f.read(store.RuntimeStateFile)) || !bytes.Equal(beforeWAL, f.read(store.ApplyTxFile)) {
				t.Fatal("core restart replaced the blocking receipt or failed to finish pending finalization")
			}
			f.receipt("core_stop", "isolation_unverified", 0, 0)
			f.apiError(http.MethodPost, us6Start, struct{}{}, 409, "recovery_required", 8)
			us6StopCore(f, "noop")
			f.absent(store.ApplyTxFile)
		})
	}
}

func us6WALReplacement(t *testing.T, cli string) {
	for _, testCase := range []string{"stop_pause", "stop_unsynced", "stop_crash", "restart_crash"} {
		t.Run(testCase, func(t *testing.T) {
			f := us2New(t, cli)
			var metrics us2Metrics
			opts := metrics.options()
			entered, resume, pause := us2Paused()
			defer resume()
			var pauseStop atomic.Bool
			opts.afterWAL = func(ctx context.Context) {
				if pauseStop.Swap(false) {
					pause(ctx)
				}
			}
			f.startWithOptions(opts)
			first := us6StartCore(f, 1, 0)
			foreign := f.occupy()
			blocked := f.blockRecovery(first.SnapshotID, foreign)
			port := blocked.CandidateEndpoints[0]
			assertReservations := func(wal *store.ApplyTransaction, op string) {
				t.Helper()
				if wal.TxID == blocked.TxID || wal.Operation != op || wal.PriorCoreRunning ||
					!slices.Contains(wal.CandidateRouteNames, "reserved") || !slices.Contains(wal.AffectedRoutes, "reserved") ||
					!slices.Contains(wal.PriorEndpoints, port) || slices.Contains(wal.CandidateEndpoints, port) {
					t.Fatalf("replacement WAL lost its candidate-only reservation: %+v", wal)
				}
				f.cliJSON(3, "route", "add", "reserved", "--type", "external", "--url", "http://127.0.0.1:9")
			}
			switch testCase {
			case "stop_pause":
				pauseStop.Store(true)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := us6Async(f, ctx, http.MethodPost, us6Stop, struct{}{})
				us2Await(t, entered)
				assertReservations(f.wal(), "core_stop")
				cancel()
				response := us2AwaitResponse(t, done)
				if !errors.Is(response.err, context.Canceled) {
					t.Fatalf("stop request did not observe the disconnect: %+v", response)
				}
				us1Must(t, foreign.Close())
				resume()
				f.receipt("core_stop", "applied", 0, 0)
			case "stop_unsynced":
				unlinks := metrics.unlinks.Load()
				before := f.read(store.ApplyLastFile)
				fault := &us2Fault{file: store.ApplyTxFile, op: stateWrite, after: true}
				metrics.fault.Store(fault)
				info := f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "internal_error", 1)
				wal := f.wal()
				assertReservations(wal, "core_stop")
				if !fault.injected.Load() || info.Details["reason"] != "tx_commit_durability_unconfirmed" ||
					metrics.unlinks.Load() != unlinks || !bytes.Equal(before, f.read(store.ApplyLastFile)) {
					t.Fatalf("unconfirmed replacement WAL was treated as durable: %+v", info)
				}
				syncFault := &us2Fault{file: ".", op: stateSync}
				metrics.fault.Store(syncFault)
				f.apiError(http.MethodGet, us2Last, nil, 500, "internal_error", 1)
				if !syncFault.injected.Load() || f.wal().TxID != wal.TxID || metrics.unlinks.Load() != unlinks {
					t.Fatal("pendingStateDirSync did not gate uncommitted stop recovery")
				}
				metrics.fault.Store(nil)
				us1Must(t, foreign.Close())
				f.receipt("core_stop", "applied", 0, 0)
			case "stop_crash", "restart_crash":
				path, operation, fault := us6Restart, "core_restart", "restart-wal"
				if testCase == "stop_crash" {
					path, operation, fault = us6Stop, "core_stop", "stop-wal"
				}
				f.stopControl()
				dead := us6StartControlProcess(t, f, fault)
				response := us2AwaitResponse(t, us6Async(f, context.Background(), http.MethodPost, path, struct{}{}))
				if response.err == nil {
					t.Fatalf("request unexpectedly survived the daemon exit: %+v", response)
				}
				dead.awaitExit(t, us6CrashExit)
				wal := f.wal()
				assertReservations(wal, operation)
				us6StartAfterCrash(t, f)
				r := f.receipt(operation, "isolation_unverified", 0, 0)
				blocking := f.wal()
				if blocking.TxID != wal.TxID || blocking.BlockingReason != "unverified_tx_port_conflict" || !r.RecoveredOnStartup {
					t.Fatalf("%s recovery ignored a prior-only listener reservation: %+v", operation, blocking)
				}
				f.assertForeign(foreign)
				f.cliJSON(3, "route", "add", "reserved", "--type", "external", "--url", "http://127.0.0.1:9")
				us6StopCore(f, "noop")
				f.assertForeign(foreign)
			}
			f.absent(store.ApplyTxFile)
			f.cliJSON(0, "route", "add", "reserved", "--type", "external", "--url", "http://127.0.0.1:9")
		})
	}
}

func us6PreW2StopReceipts(t *testing.T, cli string) {
	for _, boot := range []string{"same_boot", "previous_boot"} {
		t.Run(boot, func(t *testing.T) {
			f := us2New(t, cli)
			var metrics us2Metrics
			f.startWithOptions(metrics.options())
			us6StartCore(f, 1, 0)
			old := f.record()
			fault := &us2Fault{file: store.RuntimeStateFile, op: stateWrite}
			metrics.fault.Store(fault)
			f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "internal_error", 1)
			f.assertCoreExited(old)
			wal := f.wal()
			want := []store.ClosedListener{
				{Route: f.a.Name, Protocol: "tcp", Host: f.a.ListenHost, Port: f.a.ListenPort},
				{Route: f.b.Name, Protocol: "tcp", Host: f.b.ListenHost, Port: f.b.ListenPort},
			}
			if !fault.injected.Load() || wal.State != "committing" || f.stateData().CommittedTxID == wal.TxID ||
				wal.PendingLastRecord == nil || !slices.Equal(wal.PendingLastRecord.ClosedListeners, want) {
				t.Fatalf("stop did not persist verified closures before the failed W2: %+v", wal)
			}
			f.stopControl()
			if boot == "previous_boot" {
				foreign, err := net.Listen("tcp", "127.0.0.1:0")
				us1Must(t, err)
				t.Cleanup(func() { _ = foreign.Close() })
				wal.BootID = "previous-boot-fixture"
				wal.PriorEndpoints = append(wal.PriorEndpoints, store.Endpoint{
					Protocol: "tcp", Host: "127.0.0.1", Port: uint16(foreign.Addr().(*net.TCPAddr).Port), Role: "route:reserved",
				})
				us1Must(t, store.WriteApplyTransaction(f.state, *wal))
			}
			f.start()
			record := f.receipt("core_stop", "applied", 0, 0)
			if record.TxID != wal.TxID || !record.RecoveredOnStartup || !slices.Equal(record.ClosedListeners, want) {
				t.Fatalf("recovered stop lost verified closures: %+v", record)
			}
			f.absent(store.ApplyTxFile)
			f.absent(core.RuntimeFile)
		})
	}
}

func us6Async(f *us2Fixture, ctx context.Context, method, path string, body any) <-chan us2Response {
	done := make(chan us2Response, 1)
	go func() {
		resp, err := f.request(ctx, method, path, body)
		if err != nil {
			done <- us2Response{err: err}
			return
		}
		defer resp.Body.Close()
		var reply us1RPC
		err = json.NewDecoder(resp.Body).Decode(&reply)
		done <- us2Response{status: resp.StatusCode, reply: reply, err: err}
	}()
	return done
}

func us6StopDrainAndIdentity(t *testing.T, cli string) {
	t.Run("marker_states_and_eio", func(t *testing.T) {
		f := us2New(t, cli)
		var eio atomic.Bool
		f.startWithOptions(Options{waitLogDrain: func(ctx context.Context, state *store.Root) (bool, error) {
			if eio.Load() {
				return false, fmt.Errorf("%w: %w", core.ErrLogSinkStateRead, unix.EIO)
			}
			return core.WaitLogSinkDrained(ctx, state)
		}})
		if !us6StopCore(f, "noop").LogSinkDrained {
			t.Fatal("no sink reported an interrupted flush")
		}
		dir, err := f.state.MkdirAll("logs")
		us1Must(t, err)
		dir.Close()
		for _, tc := range []struct {
			state   string
			drained bool
		}{{"drained", true}, {"running", false}, {"short_id", false}, {"{", false}} {
			marker := []byte(tc.state)
			switch tc.state {
			case "short_id":
				marker = []byte(`{"sink_run_id":"a","status":"drained"}`)
			case "drained", "running":
				marker = []byte(fmt.Sprintf(`{"sink_run_id":"1234567890abcdef","status":%q}`, tc.state))
			}
			us1Must(t, f.state.WriteFileAtomic(us6Marker, marker, store.PrivateFileMode))
			for range 2 {
				if result := us6StopCore(f, "noop"); result.LogSinkDrained != tc.drained {
					t.Fatalf("marker %q: %+v", tc.state, result)
				}
			}
			if tc.state == "running" {
				if got := string(f.read(us6Marker)); !strings.Contains(got, `"status":"aborted"`) || !strings.Contains(got, "1234567890abcdef") {
					t.Fatalf("running marker did not retain its ID as aborted: %q", got)
				}
			} else if !bytes.Equal(marker, f.read(us6Marker)) {
				t.Fatal("drain read rewrote the marker")
			}
		}
		before := f.read(us6Marker)
		eio.Store(true)
		info := f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "internal_error", 1)
		if info.Details["reason"] != "log_sink_state_read_failed" || !bytes.Equal(before, f.read(us6Marker)) {
			t.Fatalf("read EIO was not surfaced or changed the marker: %+v", info)
		}
		f.absent(core.RuntimeFile)
		if tx := f.wal(); tx.Operation != "core_stop" || tx.BlockingReason != "isolation_unverified" {
			t.Fatalf("stopped-core read EIO lost the blocking WAL: %+v", tx)
		}
		eio.Store(false)
		us6StopCore(f, "noop")
		f.absent(store.ApplyTxFile)
	})

	t.Run("restart_marker_eio", func(t *testing.T) {
		f := us2New(t, cli)
		var eio atomic.Bool
		f.startWithOptions(Options{waitLogDrain: func(ctx context.Context, state *store.Root) (bool, error) {
			if eio.Load() {
				return false, fmt.Errorf("%w: %w", core.ErrLogSinkStateRead, unix.EIO)
			}
			return core.WaitLogSinkDrained(ctx, state)
		}})
		us6StartCore(f, 1, 0)
		old := f.record()
		eio.Store(true)
		info := f.apiError(http.MethodPost, us6Restart, struct{}{}, 500, "internal_error", 1)
		if info.Details["reason"] != "log_sink_state_read_failed" {
			t.Fatalf("restart misclassified read EIO: %+v", info)
		}
		f.assertCoreExited(old)
		if tx := f.wal(); tx.Operation != "core_restart" || tx.BlockingReason != "isolation_unverified" || !tx.PriorCoreRunning {
			t.Fatalf("restart released its reservations after read EIO: %+v", tx)
		}
		receipt := f.receipt("core_restart", "isolation_unverified", 0, 0)
		if receipt.Error == nil || receipt.Error.Details["failure_reason"] != "log_sink_state_read_failed" {
			t.Fatalf("restart did not persist its drain failure: %+v", receipt)
		}
		eio.Store(false)
		us6StopCore(f, "noop")
		f.absent(store.ApplyTxFile)
	})

	t.Run("live_stalled_sink", func(t *testing.T) {
		f := us2New(t, cli)
		f.startWithOptions(Options{SettlementTimeout: 2 * time.Second})
		us6StartCore(f, 1, 0)
		old := f.record()
		before := f.read(core.RuntimeFile)
		var sink struct{ platform.ProcessIdentity }
		us1Must(t, f.state.ReadJSON(us6Marker, &sink))
		fd, err := platform.OpenVerifiedPidfd(sink.ProcessIdentity)
		us1Must(t, err)
		defer unix.Close(fd)
		us1Must(t, platform.PidfdSendSignal(fd, unix.SIGSTOP))
		defer platform.PidfdSendSignal(fd, unix.SIGCONT)
		f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "isolation_unverified", 8)
		f.assertCoreExited(old)
		if tx := f.wal(); tx.BlockingReason != "isolation_unverified" || !tx.PriorCoreRunning || !bytes.Equal(before, f.read(core.RuntimeFile)) {
			t.Fatalf("stop lost unresolved drain identity: %+v", tx)
		}
		us1Must(t, platform.PidfdSendSignal(fd, unix.SIGCONT))
		if !us6StopCore(f, "noop").LogSinkDrained {
			t.Fatal("released sink did not drain")
		}
		f.absent(core.RuntimeFile)
		f.absent(store.ApplyTxFile)
		us6AuditProcesses(t, f.home)
	})

	t.Run("unverified_live_helper", func(t *testing.T) {
		f := us2New(t, cli)
		f.start()
		first := us6StartCore(f, 1, 0)
		record := f.record()
		f.stopPID()
		helper := exec.Command("/bin/sleep", "30")
		us1Must(t, helper.Start())
		stopHelper := sync.OnceFunc(func() { _ = helper.Process.Kill(); _ = helper.Wait() })
		defer stopHelper()
		record.PID = helper.Process.Pid
		var err error
		record.Starttime, err = platform.ProcessStarttime(record.PID)
		us1Must(t, err)
		us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, record))
		before := f.read(core.RuntimeFile)
		tx := f.pending("restart", first.SnapshotID, true)
		us1Must(t, store.WriteApplyTransaction(f.state, tx))
		f.apiError(http.MethodPost, us6Stop, struct{}{}, 500, "isolation_unverified", 8)
		if f.wal().BlockingReason != "identity_unverified" || !bytes.Equal(before, f.read(core.RuntimeFile)) {
			t.Fatal("sampling point 1 did not retain the unresolved helper")
		}
		wal, last := f.read(store.ApplyTxFile), f.read(store.ApplyLastFile)
		for _, path := range []string{us6Stop, us6Restart} {
			f.apiError(http.MethodPost, path, struct{}{}, 500, "isolation_unverified", 8)
			if !bytes.Equal(wal, f.read(store.ApplyTxFile)) || !bytes.Equal(last, f.read(store.ApplyLastFile)) ||
				!bytes.Equal(before, f.read(core.RuntimeFile)) {
				t.Fatalf("sampling point 2 for %s changed protected state", path)
			}
			fd, err := platform.OpenProcessPidfd(record.ProcessIdentity)
			us1Must(t, err)
			us1Must(t, unix.Close(fd))
		}
		stopHelper()
		us6StopCore(f, "noop")
		f.absent(core.RuntimeFile)
		f.absent(store.ApplyTxFile)
	})
}

const us6CrashExit = 86

func us6RunControlHelper(args []string) int {
	if len(args) != 2 {
		return 2
	}
	store.InitProcessUmask()
	paths, err := store.ResolvePaths(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	opts := Options{}
	switch args[1] {
	case "normal":
	case "stop-wal", "restart-wal":
		opts.afterWAL = func(context.Context) { os.Exit(us6CrashExit) }
	case "selector-replay":
		opts.putSelector = func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
			if group == "hoopa-route::b" {
				os.Exit(us6CrashExit)
			}
			return c.PutGroup(ctx, group, node)
		}
	default:
		return 2
	}
	if err := Run(context.Background(), paths, opts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func us6StartControlProcess(t *testing.T, f *us2Fixture, fault string) *us5DaemonProcess {
	t.Helper()
	exe, err := os.Executable()
	us1Must(t, err)
	p := &us5DaemonProcess{
		cmd: exec.Command(exe, "_us6-control", f.home, fault), done: make(chan struct{}),
	}
	var stderr bytes.Buffer
	p.cmd.Stderr = &stderr
	us1Must(t, p.cmd.Start())
	go func() { p.err = p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		us2Await(t, p.done)
		if t.Failed() && stderr.Len() != 0 {
			t.Logf("control helper: %s", &stderr)
		}
	})
	if fault != "selector-replay" {
		us5Await(t, func() bool {
			select {
			case <-p.done:
				t.Fatalf("control helper exited before discovery: %v %s", p.err, &stderr)
			default:
			}
			d, err := f.discovery()
			return err == nil && d.PID == p.cmd.Process.Pid
		}, "control helper did not publish discovery")
	}
	return p
}

func (p *us5DaemonProcess) awaitExit(t *testing.T, want int) {
	t.Helper()
	us2Await(t, p.done)
	if code := p.cmd.ProcessState.ExitCode(); code != want {
		t.Fatalf("control helper exit %d, want %d: %v", code, want, p.err)
	}
}

func us6Children(pid int) ([]int, error) {
	path := fmt.Sprintf("/proc/%d/task", pid)
	tasks, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var children []int
	for _, task := range tasks {
		list, err := os.ReadFile(filepath.Join(path, task.Name(), "children"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, child := range strings.Fields(string(list)) {
			var pid int
			if _, err := fmt.Sscan(child, &pid); err != nil {
				return nil, err
			}
			children = append(children, pid)
		}
	}
	return children, nil
}

func us6AuditProcesses(t *testing.T, home string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		children, err := us6Children(os.Getpid())
		us1Must(t, err)
		entries, err := os.ReadDir("/proc")
		us1Must(t, err)
		var remaining []string
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err != nil {
				continue
			}
			proc := filepath.Join("/proc", entry.Name())
			direct := slices.Contains(children, pid)
			if !direct {
				// Launchers, Mihomo and log sinks all pin a directory on FD 3.
				// Check that pin to find fixture processes reparented on exit.
				pin, err := os.Readlink(filepath.Join(proc, "fd", "3"))
				if err != nil || !strings.HasPrefix(pin, home+"/") {
					continue
				}
			}
			args, err := os.ReadFile(filepath.Join(proc, "cmdline"))
			if err != nil {
				continue
			}
			if len(args) == 0 && direct {
				remaining = append(remaining, fmt.Sprintf("%d unreaped child", pid))
				continue
			}
			argv := strings.SplitN(string(args), "\x00", 3)
			if filepath.Base(argv[0]) == "mihomo" || len(argv) > 1 && (argv[1] == "_log-sink" || argv[1] == "_core-launch") {
				remaining = append(remaining, fmt.Sprintf("%d %q", pid, argv))
			}
		}
		if len(remaining) == 0 {
			us1NoZombieChildren(t)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lingering Mihomo processes, Hoopa helpers or zombies: %v", remaining)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func us6SinkReadinessAndParentDeath(t *testing.T, cli string) {
	t.Run("bounded_readiness_holds_runtime_lock", func(t *testing.T) {
		f := us2New(t, cli)
		entered := make(chan struct{})
		launching := sync.OnceFunc(func() { close(entered) })
		f.startWithOptions(Options{
			SettlementTimeout: time.Second, beforeLaunch: func(context.Context) { launching() },
		})
		release := us6HoldSinkLock(t, f.state)
		defer release()
		start := us6Async(f, context.Background(), http.MethodPost, us6Start, struct{}{})
		us2Await(t, entered)
		status := us6Async(f, context.Background(), http.MethodGet, us6Status, nil)
		select {
		case reply := <-status:
			t.Fatalf("status acquired runtimeMu before readiness settled: %+v", reply)
		case <-time.After(150 * time.Millisecond):
		}
		f.absent(core.RuntimeFile)
		reply := us2AwaitResponse(t, start)
		if reply.err != nil || reply.status != 500 || reply.reply.Error == nil || reply.reply.Error.Code != "isolation_unverified" {
			t.Fatalf("readiness timeout was not settled fail-closed: %+v", reply)
		}
		f.receipt("core_start", "isolation_unverified", 0, 0)
		reply = us2AwaitResponse(t, status)
		if reply.err != nil || reply.status != 200 {
			t.Fatalf("status failed after settlement: %+v", reply)
		}
		release()
		us6StopCore(f, "noop")
		us6AuditProcesses(t, f.home)
	})

	t.Run("parent_dies_while_sink_holds_no_lock", func(t *testing.T) {
		f := us2New(t, cli)
		// Reap the detached child from this test harness after its worker
		// daemon is killed. This also verifies that the sink actually exits.
		defer enableTestChildSubreaper(t)()
		release := us6HoldSinkLock(t, f.state)
		defer release()
		p := us6StartControlProcess(t, f, "normal")
		request := us6Async(f, context.Background(), http.MethodPost, us6Start, struct{}{})
		sinkPID := 0
		us5Await(t, func() bool {
			children, err := us6Children(p.cmd.Process.Pid)
			if err != nil {
				return false
			}
			for _, pid := range children {
				cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
				if err == nil && bytes.Contains(cmdline, []byte("\x00_log-sink\x00")) {
					sinkPID = pid
					return true
				}
			}
			return false
		}, "waiting log sink was not spawned")
		var sinkStatus unix.WaitStatus
		defer func() {
			if sinkPID != 0 {
				_ = unix.Kill(sinkPID, unix.SIGKILL)
				_, _ = unix.Wait4(sinkPID, &sinkStatus, 0, nil)
			}
		}()
		us1Must(t, p.cmd.Process.Kill())
		p.awaitExit(t, -1)
		us5Await(t, func() bool {
			pid, err := unix.Wait4(sinkPID, &sinkStatus, unix.WNOHANG, nil)
			return err == nil && pid == sinkPID
		}, "orphaned sink did not observe parent death and exit")
		sinkPID = 0
		if !sinkStatus.Exited() || sinkStatus.ExitStatus() != 0 {
			t.Fatalf("log sink failed graceful parent-death detection: %v", sinkStatus)
		}
		if reply := us2AwaitResponse(t, request); reply.err == nil {
			t.Fatalf("request survived the parent death: %+v", reply)
		}
		f.absent(core.RuntimeFile)
		f.absent(us6Marker)
		release()
		us6StartAfterCrash(t, f)
		r := f.receipt("core_start", "failed_unrecovered", 0, 0)
		if !r.RecoveredOnStartup {
			t.Fatal("successor did not recover the unstarted WAL")
		}
		us6AuditProcesses(t, f.home)
	})
}

func us6CoreClient(t *testing.T, f *us2Fixture) *core.Client {
	t.Helper()
	secret, err := store.ReadCoreSecret(f.state)
	us1Must(t, err)
	client, err := f.record().NewClient(secret, nil)
	us1Must(t, err)
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func us6OfflineBlocked(t *testing.T, f *us2Fixture, name, reason string) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "child-started")
	for _, args := range [][]string{
		{"env", "resolve", name},
		{"run", name, "--", "/bin/sh", "-c", `touch "$1"`, "sh", marker},
	} {
		reply := f.cliJSON(6, args...)
		if reply.Error == nil || (reason != "" && reply.Error.Details["reason"] != reason) {
			t.Fatalf("offline %q returned %+v, want %s", args, reply.Error, reason)
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("blocked run started a child: %v", err)
	}
}

type us6CoreLivenessFunc func(string, uint16) (bool, error)

func (fn us6CoreLivenessFunc) OwnsListener(host string, port uint16) (bool, error) {
	return fn(host, port)
}

func us6MergedAdoption(t *testing.T, cli string) {
	f := us2New(t, cli)
	ports := us1Ports(t, 4)
	c := us1Route("c", route.Pinned, "127.0.0.1", ports[0], us2First, us2Second)
	d := us1Route("d", route.Pinned, "127.0.0.1", ports[1], us2First, us2Second)
	e := us1Route("e", route.Pinned, "127.0.0.1", ports[2], "fixture::missing")
	e.EmptyPolicy = "reject"
	missing := us1Route("missing", route.Pinned, "127.0.0.1", ports[3], us2First)
	f.routes(f.a, f.b, c, d, e, missing)
	f.start()
	first := us6StartCore(f, 1, 0)
	proc := f.record()
	client := us6CoreClient(t, f)
	before := f.stateData()
	last := f.read(store.ApplyLastFile)
	f.stopControl()

	// A stable generation does not authorize a child if the live PID's
	// taint appears between the offline resolver's two guard checks.
	taint := route.SelectorTaint{CoreIdentity: proc.CoreIdentity, TaintedGroups: []string{"hoopa-route::a", "hoopa-route::b"}}
	disk := route.DiskRuntime{State: f.state, ConfigDir: f.paths.ConfigDir}
	resolver := route.Resolver{
		State: disk, Tx: disk, Taint: route.DiskTaintReader{State: f.state, Alive: platform.TaintAlive},
		Core: us6CoreLivenessFunc(func(host string, port uint16) (bool, error) {
			if err := f.state.WriteJSONAtomic(taintFile, taint); err != nil {
				return false, err
			}
			return (platform.LocalCoreLiveness{State: f.state}).OwnsListener(host, port)
		}),
	}
	_, err := resolver.Resolve(f.b, f.cfg)
	var routeErr *route.UnavailableError
	if !errors.As(err, &routeErr) || routeErr.Reason != "selector_write_unconfirmed" {
		t.Fatalf("stable-generation taint race returned %v", err)
	}
	if f.stateData().Generation != before.Generation {
		t.Fatal("selector taint changed runtime generation")
	}
	// Keep B alive and tainted, and make A both missing and tainted.
	bundle, err := store.ReadSnapshot(f.state, first.SnapshotID)
	us1Must(t, err)
	var payload map[string]any
	us1Must(t, yaml.Unmarshal(bundle.YAML, &payload))
	listeners := append([]any(nil), payload["listeners"].([]any)...)
	payload["listeners"] = slices.DeleteFunc(listeners, func(listener any) bool {
		name := listener.(map[string]any)["name"]
		return name == "hoopa-in::a" || name == "hoopa-in::missing"
	})
	yml, err := yaml.Marshal(payload)
	us1Must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.Reload(ctx, yml)
	us1Must(t, err)
	_, err = client.PutGroup(ctx, "hoopa-route::b", us2Second)
	us1Must(t, err)
	f.assertAbsentEndpoint(f.a)
	f.listeners(proc.PID, f.b, c, d, e)
	taintBytes := f.read(taintFile)
	us6OfflineBlocked(t, f, "b", "selector_write_unconfirmed")

	entered, resume, pause := us2Paused()
	defer resume()
	var metrics us2Metrics
	opts := metrics.options()
	var once atomic.Bool
	opts.getSelector = func(ctx context.Context, client *core.Client, group string) (core.Group, error) {
		if group == "hoopa-route::c" && !once.Swap(true) {
			pause(ctx)
			return core.Group{}, io.ErrUnexpectedEOF
		}
		return client.GetGroup(ctx, group)
	}
	f.runWithOptions(opts)
	us2Await(t, entered)
	if during := f.stateData(); !reflect.DeepEqual(before, during) {
		t.Fatalf("listener verification prematurely published state: %+v", during)
	}
	us6OfflineBlocked(t, f, "b", "selector_write_unconfirmed")
	resume()
	f.waitForDaemon(f.done)
	state := f.stateData()
	if state.Generation != before.Generation+1 || state.CommittedTxID != before.CommittedTxID || state.CoreHealth != "degraded" ||
		state.Routes["a"].Reason != "listener_missing" || state.Routes["missing"].Reason != "listener_missing" ||
		state.Routes["b"].Reason != "selection_replay_failed" ||
		state.Routes["c"].Reason != "selection_replay_failed" || state.Routes["d"].Status != "available" ||
		state.Routes["e"].Status != "available" || !bytes.Equal(last, f.read(store.ApplyLastFile)) ||
		!bytes.Equal(taintBytes, f.read(taintFile)) || metrics.selectorPuts.Load() != 0 || metrics.walWrites.Load() != 0 {
		t.Fatalf("incorrect merged passive publication: %+v", state)
	}
	group, err := client.GetGroup(context.Background(), "hoopa-route::b")
	us1Must(t, err)
	if group.Now != us2Second {
		t.Fatal("re-adoption changed the tainted group's selection")
	}
	f.apiError(http.MethodPost, us6Start, struct{}{}, 409, "core_already_running", 1)
	if !bytes.Equal(last, f.read(store.ApplyLastFile)) {
		t.Fatal("conflicting core start rewrote the receipt")
	}
	f.cliJSON(0, "core", "restart")
	f.absent(taintFile)
	us6StopCore(f, "stopped")
}

func us6ReplayAndEscalation(t *testing.T, cli string) {
	for _, scenario := range []string{"two_route_crash", "second_replay_failure", "widened_wal_sync_failure"} {
		t.Run(scenario, func(t *testing.T) {
			f := us2New(t, cli)
			third := us1Route("c", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0], us2First, us2Second)
			f.routes(f.a, f.b, third)
			f.start()
			first := us6StartCore(f, 1, 0)
			coreBefore := f.record()
			client := us6CoreClient(t, f)
			f.stopControl()
			for _, group := range []string{"hoopa-route::a", "hoopa-route::b"} {
				_, err := client.PutGroup(context.Background(), group, us2Second)
				us1Must(t, err)
			}
			syncedGroup, err := client.GetGroup(context.Background(), "hoopa-route::c")
			us1Must(t, err)
			if syncedGroup.Now != us2First {
				t.Fatalf("third route was initially out of sync: %+v", syncedGroup)
			}
			if scenario == "two_route_crash" {
				p := us6StartControlProcess(t, f, "selector-replay")
				p.awaitExit(t, us6CrashExit)
				wal := f.wal()
				if wal.ExecMode != "metadata_only" || !slices.Equal(wal.AffectedRoutes, []string{"a", "b"}) {
					t.Fatalf("partial replay left an incomplete route guard: %+v", wal)
				}
				group, err := client.GetGroup(context.Background(), "hoopa-route::a")
				us1Must(t, err)
				if group.Now != us2First {
					t.Fatal("daemon exited before the first selector replay")
				}
				for _, name := range wal.AffectedRoutes {
					us6OfflineBlocked(t, f, name, "apply_in_progress")
				}
				f.start()
			} else {
				var metrics us2Metrics
				opts := metrics.options()
				put := opts.putSelector
				var tried atomic.Bool
				var signals, signalsBeforeSync atomic.Int32
				opts.putSelector = func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
					if group == "hoopa-route::b" && !tried.Swap(true) {
						metrics.selectorPuts.Add(1)
						return core.MutationResult{WroteAnyByte: true, ResponseReceived: true, StatusCode: 500}, errors.New("fixture replay rejected")
					}
					return put(ctx, c, group, node)
				}
				if scenario == "widened_wal_sync_failure" {
					var firstWAL *store.ApplyTransaction
					var stateSynced atomic.Bool
					stateIO := opts.stateIO
					opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
						if err := stateIO(name, op, perform); err != nil {
							return err
						}
						if name == "." && op == stateSync {
							stateSynced.Store(true)
						}
						if name == store.ApplyTxFile && op == stateWrite && metrics.walWrites.Load() == 1 {
							var err error
							firstWAL, err = store.ReadApplyTransaction(f.state)
							return err
						}
						return nil
					}
					opts.signalCore = func(fd int, sig unix.Signal) error {
						signals.Add(1)
						if !stateSynced.Load() {
							signalsBeforeSync.Add(1)
						}
						return platform.PidfdSendSignal(fd, sig)
					}
					fault := &us2Fault{file: store.ApplyTxFile, op: stateWrite, skip: 1, after: true}
					metrics.fault.Store(fault)
					us6FailedStartup(t, f, opts)
					wal := f.wal()
					if firstWAL == nil || firstWAL.ExecMode != "metadata_only" || !slices.Equal(firstWAL.AffectedRoutes, []string{"a", "b"}) ||
						!fault.injected.Load() || wal.ExecMode != "restart" || !slices.Equal(wal.AffectedRoutes, []string{"a", "b", "c"}) ||
						metrics.reloads.Load() != 0 || metrics.starts.Load() != 0 || metrics.selectorPuts.Load() != 2 || signals.Load() != 0 {
						t.Fatalf("failed WAL escalation authorized a global mutation: %+v", wal)
					}
					f.listeners(coreBefore.PID, f.a, f.b, third)
					fault = &us2Fault{file: ".", op: stateSync}
					metrics.fault.Store(fault)
					us6FailedStartup(t, f, opts)
					if !fault.injected.Load() || stateSynced.Load() || f.wal().TxID != wal.TxID || metrics.starts.Load() != 0 || signals.Load() != 0 {
						t.Fatal("same-boot restart did not enforce state directory fsync")
					}
					f.listeners(coreBefore.PID, f.a, f.b, third)
					metrics.fault.Store(nil)
				}
				f.startWithOptions(opts)
				if !tried.Load() || metrics.starts.Load() != 1 || metrics.reloads.Load() != 0 {
					t.Fatal("startup selector failure did not use controlled LKG recovery")
				}
				if scenario == "widened_wal_sync_failure" && (signals.Load() == 0 || signalsBeforeSync.Load() != 0) {
					t.Fatalf("successor sent %d termination signals, %d before the mandatory state directory fsync", signals.Load(), signalsBeforeSync.Load())
				}
			}
			r := f.receipt("apply", "rolled_back", 1, 0)
			if r.SnapshotID != first.SnapshotID || !r.RecoveredOnStartup || r.Error.Code != "apply_rolled_back" ||
				f.record().PID == coreBefore.PID || f.stateData().CoreHealth != "healthy" {
				t.Fatalf("Step 5c did not recover: %+v", r)
			}
			f.assertCoreExited(coreBefore)
			f.absent(store.ApplyTxFile)
			us6StopCore(f, "stopped")
		})
	}
}

func us6FailedStartup(t *testing.T, f *us2Fixture, opts Options) {
	t.Helper()
	f.runWithOptions(opts)
	select {
	case err := <-f.done:
		f.done = nil
		if err == nil {
			t.Fatal("startup succeeded after injected I/O failure")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("daemon did not exit after startup failure")
	}
}

func us6StartAfterCrash(t *testing.T, f *us2Fixture) {
	t.Helper()
	f.runWithOptions(Options{})
	us5Await(t, func() bool {
		select {
		case err := <-f.done:
			f.done = nil
			t.Fatalf("successor exited before publishing discovery: %v", err)
		default:
		}
		d, err := f.discovery()
		return err == nil && d.PID == os.Getpid()
	}, "successor did not replace stale daemon discovery")
}

func us6AwaitProbeSealAtUnlock(t *testing.T, paths store.Paths, want probeWindow) <-chan error {
	t.Helper()
	state, err := store.OpenRoot(paths.StateDir, false)
	us1Must(t, err)
	lock, err := state.OpenFile(".daemon.lock", os.O_RDONLY)
	if err != nil {
		state.Close()
		t.Fatal(err)
	}
	fd := int(lock.Fd())
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		lock.Close()
		state.Close()
		t.Fatalf("daemon did not hold .daemon.lock before shutdown: %v", err)
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(ready)
		var err error
		for {
			err = unix.Flock(fd, unix.LOCK_EX)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err == nil {
			var got probeWindow
			err = state.ReadJSON(probeWindowFile, &got)
			if err == nil && got != want {
				err = fmt.Errorf("daemon released its lock before sealing probe-window.json, got %+v, want %+v", got, want)
			}
		}
		done <- errors.Join(err, lock.Close(), state.Close())
	}()
	us2Await(t, ready)
	return done
}

func us6DaemonShutdownAndProbeBudget(t *testing.T, cli string) {
	t.Run("same_address_and_live_streams", func(t *testing.T) {
		f := us2New(t, cli)
		upstream := us1MockProxy(t, "retained")
		f.subscription("", map[string]*us1Upstream{"first": upstream, "second": upstream})
		f.cfg.Core.LogLevel = "info"
		us1Must(t, store.WriteConfig(f.input, f.cfg))
		f.start()
		us6StartCore(f, 1, 0)
		old := f.record()
		f.stopControl()
		sealed := probeWindow{CoreIdentity: old.CoreIdentity, OrphanedSlots: 3}
		us1Must(t, f.state.WriteJSONAtomic(probeWindowFile, sealed))
		first := us6StartControlProcess(t, f, "normal")
		firstDiscovery, err := f.discovery()
		us1Must(t, err)
		response, reader := us1Stream(t, us1RouteURL(f.a), "http://fixture.invalid/stream", upstream)
		defer response.Body.Close()

		us6InterruptLogCLI(t, f)
		logs, err := f.request(context.Background(), http.MethodGet, us6Logs+"?lines=1&follow=true", nil)
		us1Must(t, err)
		defer logs.Body.Close()
		if logs.StatusCode != 200 || logs.Header.Get("Content-Type") != "application/x-ndjson" {
			t.Fatalf("invalid follow headers: HTTP %d %v", logs.StatusCode, logs.Header)
		}
		logReader := json.NewDecoder(logs.Body)
		var line struct {
			SchemaVersion string `json:"schema_version"`
			Type          string `json:"type"`
			Line          string `json:"line"`
		}
		us1Must(t, logReader.Decode(&line))
		if line.SchemaVersion != "v1" || line.Type != "log" || line.Line == "" {
			t.Fatalf("invalid log event: %+v", line)
		}
		// Force sealing to publish a visible change from the daemon's
		// in-memory probe window before another lock holder can see it.
		stale := probeWindow{CoreIdentity: old.CoreIdentity, InFlightSlots: 1}
		us1Must(t, f.state.WriteJSONAtomic(probeWindowFile, stale))
		sealedAtUnlock := us6AwaitProbeSealAtUnlock(t, f.paths, sealed)
		f.api(http.MethodPost, "/v1/daemon/stop", struct{}{}, http.StatusOK)
		select {
		case err := <-sealedAtUnlock:
			us1Must(t, err)
		case <-time.After(8 * time.Second):
			t.Fatal("daemon did not release .daemon.lock after shutdown")
		}
		first.awaitExit(t, 0)
		if err := logReader.Decode(&line); !errors.Is(err, io.EOF) {
			t.Fatalf("log follow did not terminate cleanly on daemon stop: %v", err)
		}
		upstream.chunks <- "without daemon\n"
		us1Line(t, reader, "without daemon\n")
		f.cliJSON(4, "core", "status")
		second := us6StartControlProcess(t, f, "normal")
		secondDiscovery, err := f.discovery()
		us1Must(t, err)
		if secondDiscovery.Listen != firstDiscovery.Listen {
			t.Fatalf("successor listened on %s, want %s", secondDiscovery.Listen, firstDiscovery.Listen)
		}
		status := us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
		if status.PID == nil || *status.PID != old.PID || status.State != "healthy" || !status.ControllerVerifiedByPID {
			t.Fatalf("successor did not re-adopt the same PID: %+v", status)
		}
		upstream.chunks <- "after adoption\n"
		us1Line(t, reader, "after adoption\n")
		secondPID := platform.ProcessIdentity{
			Platform: secondDiscovery.Platform,
			CoreIdentity: route.CoreIdentity{
				BootSession: secondDiscovery.BootSession, StartTime: secondDiscovery.StartTime,
				BootID: secondDiscovery.BootID, PID: secondDiscovery.PID, Starttime: secondDiscovery.Starttime,
			},
			UID: secondDiscovery.UID, ExeDev: secondDiscovery.ExeDev, ExeIno: secondDiscovery.ExeIno,
		}
		secondFD, err := platform.OpenVerifiedPidfd(secondPID)
		us1Must(t, err)
		defer unix.Close(secondFD)
		f.cliJSON(0, "daemon", "stop")
		exited, err := platform.PidfdExited(secondFD)
		us1Must(t, err)
		if !exited {
			t.Fatal("hoopa daemon stop returned before the daemon process exited")
		}
		// Start the successor immediately on the same address before reaping `second`
		// so the handoff depends strictly on `hoopa daemon stop`'s own exit wait.
		third := us6StartControlProcess(t, f, "normal")
		second.awaitExit(t, 0)
		thirdDiscovery, err := f.discovery()
		us1Must(t, err)
		if thirdDiscovery.Listen != secondDiscovery.Listen {
			t.Fatalf("third daemon listened on %s, want %s", thirdDiscovery.Listen, secondDiscovery.Listen)
		}
		status = us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
		if status.PID == nil || *status.PID != old.PID || status.State != "healthy" || !status.ControllerVerifiedByPID {
			t.Fatalf("third daemon did not re-adopt the same PID: %+v", status)
		}
		upstream.chunks <- "after immediate cli handoff\n"
		us1Line(t, reader, "after immediate cli handoff\n")
		response.Body.Close()
		if upstream.streams.Load() != 1 {
			t.Fatalf("daemon lifecycle split an established data stream into %d streams", upstream.streams.Load())
		}
		us6StopCore(f, "stopped")
		thirdPID := platform.ProcessIdentity{
			Platform: thirdDiscovery.Platform,
			CoreIdentity: route.CoreIdentity{
				BootSession: thirdDiscovery.BootSession, StartTime: thirdDiscovery.StartTime,
				BootID: thirdDiscovery.BootID, PID: thirdDiscovery.PID, Starttime: thirdDiscovery.Starttime,
			},
			UID: thirdDiscovery.UID, ExeDev: thirdDiscovery.ExeDev, ExeIno: thirdDiscovery.ExeIno,
		}
		thirdFD, err := platform.OpenVerifiedPidfd(thirdPID)
		us1Must(t, err)
		defer unix.Close(thirdFD)
		f.cliJSON(0, "daemon", "stop")
		exited, err = platform.PidfdExited(thirdFD)
		us1Must(t, err)
		if !exited {
			t.Fatal("second hoopa daemon stop returned before the daemon process exited")
		}
		third.awaitExit(t, 0)
	})

	t.Run("parked_delay_restart_and_shutdown_admission", func(t *testing.T) {
		f := us5New(t, cli)
		f.start()
		f.apply(1, 0)
		f.stopControl()
		first := f.record()
		parked := make(chan struct{})
		waiting := sync.OnceFunc(func() { close(parked) })
		s := us5InProcessServer(t, f, Options{beforeProbeWait: waiting})
		s.shutdown.streamCtx, s.shutdown.streamCancel = context.WithCancel(context.Background())
		s.probeBudgetMu.Lock()
		s.saveProbeWindowLocked(probeWindow{CoreIdentity: first.CoreIdentity, InFlightSlots: 1, OrphanedSlots: 63})
		s.probeBudgetMu.Unlock()
		delayed := make(chan *httptest.ResponseRecorder, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		go func() { delayed <- us5InProcessRequest(s, ctx, http.MethodPost, us5DelayPath, "{}") }()
		us2Await(t, parked)
		canRestart := make(chan *httptest.ResponseRecorder, 1)
		go func() { canRestart <- us5InProcessRequest(s, ctx, http.MethodPost, us6Restart, "{}") }()
		select {
		case w := <-canRestart:
			if w.Code != 200 {
				t.Fatalf("restart stalled behind the parked delay: HTTP %d %s", w.Code, w.Body)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("restart could not acquire runtimeMu during a parked delay")
		}
		select {
		case w := <-delayed:
			if w.Code != 409 {
				t.Fatalf("parked request ignored core replacement: HTTP %d %s", w.Code, w.Body)
			}
		case <-ctx.Done():
			t.Fatal("parked delay did not observe the new core")
		}
		if _, err := f.state.ReadFile(probeWindowFile); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("core restart did not reset the prior PID's probe budget: %v", err)
		}
		current := f.record()
		if current.CoreIdentity == first.CoreIdentity {
			t.Fatal("core restart did not start a new PID")
		}
		s.probeBudgetMu.Lock()
		s.saveProbeWindowLocked(probeWindow{CoreIdentity: current.CoreIdentity, OrphanedSlots: 64})
		s.probeBudgetMu.Unlock()
		w := us5InProcessRequest(s, ctx, http.MethodPost, "/v1/daemon/stop", "{}")
		if w.Code != 200 {
			t.Fatalf("daemon stop: %s", w.Body)
		}
		// A pending finalization on a draining daemon must not admit a
		// reconciliation or overwrite the durable receipt.
		id := "0123456789abcdef"
		s.receiptSyncPendingTxID.Store(&id)
		for _, request := range []struct{ method, path, body string }{
			{http.MethodGet, us6Logs + "?follow=true", ""},
			{http.MethodPost, us5DelayPath, "{}"},
			{http.MethodGet, us2Last, ""},
		} {
			us6AssertAPIError(t, us5InProcessRequest(s, ctx, request.method, request.path, request.body), 503, "daemon_stopping", 4)
		}
	})

	t.Run("sigkill_chain_and_core_restart_resets_orphans", func(t *testing.T) {
		f := us2New(t, cli)
		f.start()
		us6StartCore(f, 1, 0)
		old := f.record()
		f.stopControl()
		a := us6StartControlProcess(t, f, "normal")
		us1Must(t, f.state.WriteJSONAtomic(probeWindowFile, probeWindow{CoreIdentity: old.CoreIdentity, InFlightSlots: 64}))
		us1Must(t, a.cmd.Process.Kill())
		a.awaitExit(t, -1)
		for _, daemon := range []string{"B", "C"} {
			next := us6StartControlProcess(t, f, "normal")
			var window probeWindow
			us1Must(t, f.state.ReadJSON(probeWindowFile, &window))
			if window.CoreIdentity != old.CoreIdentity || window.OrphanedSlots != 64 || window.InFlightSlots != 0 {
				t.Fatalf("daemon %s lost prior PID budget: %+v", daemon, window)
			}
			info := f.apiError(http.MethodPost, us5DelayPath, struct{}{}, 429, "too_many_requests", 1)
			if info.Details["orphaned_probe_slots"] != float64(64) {
				t.Fatalf("daemon %s reported the wrong saturation: %+v", daemon, info)
			}
			if daemon == "C" {
				f.cliJSON(0, "core", "restart")
				f.absent(probeWindowFile)
				f.assertCoreExited(old)
				us6StopCore(f, "stopped")
			}
			f.cliJSON(0, "daemon", "stop")
			next.awaitExit(t, 0)
		}
	})
}

func us6InterruptLogCLI(t *testing.T, f *us2Fixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.cli, "--home", f.home, "--json", "core", "logs", "--follow", "--lines", "1")
	out, err := cmd.StdoutPipe()
	us1Must(t, err)
	us1Must(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	reader := json.NewDecoder(out)
	var event map[string]any
	us1Must(t, reader.Decode(&event))
	if event["schema_version"] != "v1" || event["type"] != "log" {
		t.Fatalf("invalid CLI NDJSON event: %+v", event)
	}
	start := time.Now()
	us1Must(t, cmd.Process.Signal(os.Interrupt))
	if err := reader.Decode(&event); !errors.Is(err, io.EOF) {
		t.Fatalf("CLI emitted a partial or extra record after SIGINT: %v", err)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 130 || time.Since(start) >= time.Second {
		t.Fatalf("log follow did not return 130 promptly: %v", err)
	}
}

func us6IdentityAndWorkspaces(t *testing.T, cli string) {
	t.Run("pidfd_deleted_recycled_and_peer_verified", func(t *testing.T) {
		f := us2New(t, cli)
		binary := filepath.Join(t.TempDir(), "mihomo")
		us2CopyExec(t, us1Mihomo, binary)
		f.cfg.Core.Binary = binary
		us1Must(t, store.WriteConfig(f.input, f.cfg))
		f.start()
		first := us6StartCore(f, 1, 0)
		old := f.record()
		f.stopControl()

		var requests atomic.Int32
		foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			io.WriteString(w, `{"version":"foreign"}`)
		}))
		defer foreign.Close()
		identity := *old
		identity.ControllerListen = foreign.Listener.Addr().String()
		us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, identity))
		f.start()
		status := us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
		if status.State != "degraded" || status.ControllerVerifiedByPID || status.Version != nil || requests.Load() != 0 {
			t.Fatalf("successor sent controller credentials to an unverified peer: %+v, %d requests", status, requests.Load())
		}
		f.listeners(old.PID, f.a, f.b)
		f.stopControl()

		us1Must(t, os.Remove(binary))
		us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, old))
		f.start()
		status = us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
		if status.State != "healthy" || !status.ControllerVerifiedByPID || *status.PID != old.PID {
			t.Fatalf("successor refused to adopt the deleted executable inode: %+v", status)
		}
		link, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", old.PID))
		us1Must(t, err)
		if !strings.HasSuffix(link, " (deleted)") {
			t.Fatalf("expected deleted executable, got %s", link)
		}
		f.stopControl()

		sumPath := "snapshots/" + first.SnapshotID + "/sha256sums"
		sha := f.read(sumPath)
		us1Must(t, f.state.WriteFileAtomic(sumPath, []byte("corrupt"), store.PrivateFileMode))
		f.start()
		if got := f.stateData(); got.CoreHealth != "degraded" || got.Routes["a"].Reason != "snapshot_corrupt" {
			t.Fatalf("successor trusted a corrupt live snapshot: %+v", got)
		}
		f.listeners(old.PID, f.a, f.b)
		f.stopControl()
		us1Must(t, f.state.WriteFileAtomic(sumPath, sha, store.PrivateFileMode))

		// A record with the same numeric PID and a different birth time is
		// stale. The live bystander must remain completely undisturbed.
		identity = *old
		identity.Starttime++
		us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, identity))
		t.Cleanup(func() {
			if fd, err := platform.OpenVerifiedPidfd(old.ProcessIdentity); err == nil {
				stopCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				_ = core.StopVerified(stopCtx, fd)
				unix.Close(fd)
				_, _ = core.WaitLogSinkDrained(stopCtx, f.state)
			}
		})
		f.start()
		f.absent(core.RuntimeFile)
		status = us6Decode[coreStatusResult](t, f.cliJSON(0, "core", "status"))
		if status.State != "stopped" || status.PID != nil {
			t.Fatalf("successor adopted stale PID identity: %+v", status)
		}
		fd, err := platform.OpenVerifiedPidfd(old.ProcessIdentity)
		us1Must(t, err)
		unix.Close(fd)
		us6OfflineBlocked(t, f, "a", "core_stopped")
		f.stopControl()
		us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, old))
		f.start()
		f.stopControl()
		f.stopPID()
		if f.stateData().Routes["a"].Status != "available" {
			t.Fatal("dead-core resolver fixture lost its last available publication")
		}
		us6OfflineBlocked(t, f, "a", "listener_missing")
	})

	t.Run("xdg_binding_and_pending_owner", func(t *testing.T) {
		base := t.TempDir()
		t.Setenv("HOOPA_HOME", "")
		t.Setenv("XDG_RUNTIME_DIR", filepath.Join(base, "runtime"))
		t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "cache"))
		workspace := func(config, state string) store.Paths {
			t.Helper()
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, config))
			t.Setenv("XDG_STATE_HOME", filepath.Join(base, state))
			paths, err := store.ResolvePaths("")
			us1Must(t, err)
			return paths
		}
		a := us2Open(t, base, workspace("ca", "sa"), cli)
		a.start()
		a.api(http.MethodPost, us6Start, struct{}{}, 200)
		b := us2Open(t, base, workspace("cb", "sb"), cli)
		b.start()
		b.api(http.MethodPost, us6Start, struct{}{}, 200)
		ad, err := a.discovery()
		us1Must(t, err)
		bd, err := b.discovery()
		us1Must(t, err)
		if a.paths.RuntimeDir == b.paths.RuntimeDir || a.paths.CacheDir == b.paths.CacheDir || ad.Token == bd.Token ||
			a.record().PID == b.record().PID || a.stateData().ConfigDir == b.stateData().ConfigDir {
			t.Fatal("workspaces shared a state, discovery, or cache identity")
		}
		paths := workspace("ca", "sb")
		cmd := exec.Command(cli, "--json", "core", "status")
		out, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 3 {
			t.Fatalf("CLI crossed mismatched workspace discovery: %s %v", out, err)
		}
		before := b.read(store.RuntimeStateFile)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := Run(ctx, paths, Options{}); !errors.Is(err, store.ErrValidation) || !bytes.Equal(before, b.read(store.RuntimeStateFile)) {
			t.Fatalf("daemon touched foreign workspace state: %v", err)
		}

		paths = workspace("cc", "sc")
		c := us2Open(t, base, paths, cli)
		us1Must(t, c.input.WriteJSONAtomic(".state-owner.json", map[string]string{
			"status":    "pending",
			"state_dir": filepath.Join(base, "missing-workspace", "hoopa", "state"),
		}))
		c.start()
		var owner struct {
			Status   string `json:"status"`
			StateDir string `json:"state_dir"`
		}
		us1Must(t, c.input.ReadJSON(".state-owner.json", &owner))
		if owner.Status != "committed" || owner.StateDir != paths.StateDir || c.stateData().ConfigDir != paths.ConfigDir {
			t.Fatalf("unilateral pending owner did not complete the binding: %+v", owner)
		}
		for _, f := range []*us2Fixture{a, b} {
			f.api(http.MethodPost, us6Stop, struct{}{}, 200)
			f.absent(core.RuntimeFile)
		}
	})
}

func us6ManagedLogRotation(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.cfg.Core.LogLevel = "info"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.start()
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "sentinel")
	us1Must(t, os.WriteFile(sentinel, []byte("untouched"), store.PrivateFileMode))
	logPath := filepath.Join(f.paths.StateDir, "logs")
	us1Must(t, os.Symlink(outside, logPath))
	f.cliJSON(3, "core", "start")
	f.absent(core.RuntimeFile)
	us1Must(t, os.Remove(logPath))
	logs, err := f.state.MkdirAll("logs")
	us1Must(t, err)
	defer logs.Close()
	for _, name := range []string{"mihomo.log", "mihomo.log.1"} {
		target := filepath.Join(logPath, name)
		us1Must(t, os.Symlink(sentinel, target))
		f.cliJSON(3, "core", "start")
		f.absent(core.RuntimeFile)
		us1Must(t, os.Remove(target))
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "untouched" {
		t.Fatalf("log preflight disturbed the external file: %v", err)
	}
	const capacity = 10 << 20
	us1Must(t, logs.WriteFileAtomic("mihomo.log", bytes.Repeat([]byte("x"), capacity), store.PrivateFileMode))
	us6StartCore(f, 1, 0)
	backup, err := logs.OpenFile("mihomo.log.1", os.O_RDONLY)
	us1Must(t, err)
	info, err := backup.Stat()
	us1Must(t, errors.Join(err, backup.Close()))
	if info.Size() != capacity || info.Mode().Perm() != store.PrivateFileMode {
		t.Fatalf("unexpected rotated log size or mode: %v", info)
	}
	genSecret := "fixture-runtime-credential"
	credential := "http://fixture:" + genSecret + "@localhost"
	keyStart := "-----BEGIN " + "PRIVATE KEY-----"
	keyEnd := "-----END " + "PRIVATE KEY-----"
	pipe, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/1", f.record().PID), os.O_WRONLY, 0)
	us1Must(t, err)
	_, err = fmt.Fprintf(pipe, "proxy %s\n%s\n%s\n%s\nrotation marker\n", credential, keyStart, genSecret, keyEnd)
	us1Must(t, errors.Join(err, pipe.Close()))
	us6StopCore(f, "stopped")
	data := f.read("logs/mihomo.log")
	if bytes.Contains(data, []byte(genSecret)) || bytes.Contains(data, []byte(keyStart)) ||
		!bytes.Contains(data, []byte("proxy http://localhost")) || !bytes.Contains(data, []byte("rotation marker")) {
		t.Fatal("log sink did not preserve redacted fixture lines")
	}
	recent := us6Decode[struct{ Lines []string }](t, f.cliJSON(0, "core", "logs", "--lines", "40"))
	if !slices.Contains(recent.Lines, "rotation marker") {
		t.Fatal("log reader lost the cleanly drained line after rotation")
	}
	us6AuditProcesses(t, f.home)
}
