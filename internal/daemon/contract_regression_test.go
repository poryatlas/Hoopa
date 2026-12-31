package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	apiGoldenDir   = "../../testdata/fixtures/v1/golden"
	contractFirst  = "primary::HK-01"
	contractSecond = "primary::HK-02"
	contractGroup  = "hoopa-route::main"
	contractAt     = "2025-01-02T03:04:05Z"
)

type contractAPI struct {
	t          *testing.T
	paths      store.Paths
	config     *store.Root
	cfg        store.Config
	server     *Server
	ports      map[uint16]uint16
	snapshot   string
	provenance string
	main       route.Route
}

func newContractAPI(t *testing.T) *contractAPI {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	us1Must(t, err)
	config, err := store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	t.Cleanup(func() { us1Must(t, config.Close()) })
	f := &contractAPI{t: t, paths: paths, config: config, cfg: store.DefaultConfig(), ports: map[uint16]uint16{}}
	f.cfg.Core.Binary = testTrueBinary(t)
	f.cfg.Probe.URL = "http://probe.invalid/generate_204"
	f.main = contractRoute("main", 10808)
	return f
}

func contractRoute(name string, port uint16) route.Route {
	return route.Route{
		Name: name, Type: route.Pinned, ListenPort: port, Subscriptions: []string{"primary"},
		Filter: route.Filter{Nodes: []string{contractFirst, contractSecond}},
	}
}

func (f *contractAPI) start() {
	f.t.Helper()
	us1Must(f.t, store.WriteConfig(f.config, f.cfg))
	lock, err := f.paths.LockDaemon()
	us1Must(f.t, err)
	f.t.Cleanup(func() { us1Must(f.t, lock.Close()) })
	s := &Server{
		paths: f.paths, daemonLock: lock, state: lock.Root(),
		opts: Options{
			SettlementTimeout: 12 * time.Second,
			ValidateExec:      func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) { return nil, nil },
		},
	}
	s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
	s.shutdown.requested = make(chan struct{})
	s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(f.t.Context())
	s.shutdown.streamCtx, s.shutdown.streamCancel = context.WithCancel(f.t.Context())
	s.shutdown.probeDispatchCtx, s.shutdown.probeDispatchCancel = context.WithCancel(f.t.Context())
	s.probeRPCContext = f.t.Context()
	f.t.Cleanup(s.shutdown.drain)
	listen, err := s.startup(f.t.Context())
	us1Must(f.t, err)
	s.discovery, err = makeDiscovery(f.paths, listen)
	us1Must(f.t, err)
	f.server = s
}

func (f *contractAPI) addSubscription() {
	f.t.Helper()
	source := filepath.Join(f.paths.ConfigDir, "fixture-source.yaml")
	raw, err := os.ReadFile("../../testdata/fixtures/v1/sub-a.yaml")
	us1Must(f.t, err)
	us1Must(f.t, os.WriteFile(source, raw, store.PrivateFileMode))
	manager := sub.Manager{Fetcher: route.Fetcher{Paths: f.paths}}
	_, err = manager.Add(f.t.Context(), "primary", "file", source, store.FetchConfig{Mode: "direct"})
	us1Must(f.t, err)
}

func (f *contractAPI) writeRoutes(routes ...route.Route) {
	f.t.Helper()
	us1WriteYAML(f.t, f.config, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
}

func (f *contractAPI) compile(secret string) compiler.Candidate {
	f.t.Helper()
	lock, err := f.paths.LockConfig(false)
	us1Must(f.t, err)
	defer lock.Close()
	got, err := f.server.compile(lock, secret)
	us1Must(f.t, err)
	return got
}

func (f *contractAPI) seedSecret() string {
	f.t.Helper()
	secret, err := store.EnsureCoreSecret(f.server.state, strings.Repeat("a", 64))
	us1Must(f.t, err)
	return secret
}

func (f *contractAPI) stageCurrent(secret string) {
	f.t.Helper()
	candidate := f.compile(secret)
	if candidate.ProvenanceID != "" {
		_, err := store.StageProvenance(f.server.state, candidate.Provenance)
		us1Must(f.t, err)
	}
	us1Must(f.t, store.StageSnapshot(f.server.state, "1111111111111111", candidate.Manifest, candidate.YAML))
	us1Must(f.t, f.server.passiveUpdate(healthyState(f.server.current, candidate.Manifest, candidate.ProvenanceID)))
}

func (f *contractAPI) request(ctx context.Context, method, path, body string, auth bool) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	if auth {
		req.Header.Set("Authorization", "Bearer "+f.server.discovery.Token)
	}
	rec := httptest.NewRecorder()
	f.server.handler().ServeHTTP(rec, req)
	return rec
}

func (f *contractAPI) check(name string, status int, method, path, body string) {
	f.t.Helper()
	f.checkResponse(name, status, f.request(f.t.Context(), method, path, body, true))
}

func (f *contractAPI) checkResponse(name string, status int, rec *httptest.ResponseRecorder) {
	f.t.Helper()
	if rec.Code != status || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		f.t.Fatalf("%s HTTP %d (%s), want HTTP %d (JSON)\n%s", name, rec.Code, rec.Header().Get("Content-Type"), status, rec.Body)
	}
	body := f.normalize("", readContractJSON(f.t, rec.Body.Bytes()))
	if obj, ok := body.(map[string]any); ok {
		projectDarwinControlResponse(f.t, name, obj)
	}
	checkAPIGolden(f.t, "control/"+name, map[string]any{
		"status": json.Number(strconv.Itoa(rec.Code)), "body": body,
	})
}

// projectDarwinControlResponse strictly verifies Darwin's controlled-restart
// counts (same-PID Mihomo reload is intentionally unavailable on Darwin) before
// projecting onto the shared v0.1 Linux golden shape.
func projectDarwinControlResponse(t *testing.T, name string, body map[string]any) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	assertAndProject := func(m map[string]any, wantStarts, wantReloads, projStarts, projReloads int) {
		t.Helper()
		if got, _ := m["starts"].(json.Number); got != json.Number(strconv.Itoa(wantStarts)) {
			t.Fatalf("%s darwin starts = %v, want %d", name, m["starts"], wantStarts)
		}
		if got, _ := m["reloads"].(json.Number); got != json.Number(strconv.Itoa(wantReloads)) {
			t.Fatalf("%s darwin reloads = %v, want %d", name, m["reloads"], wantReloads)
		}
		m["starts"] = json.Number(strconv.Itoa(projStarts))
		m["reloads"] = json.Number(strconv.Itoa(projReloads))
	}
	switch name {
	case "apply-new-route-error":
		errObj, _ := body["error"].(map[string]any)
		details, _ := errObj["details"].(map[string]any)
		assertAndProject(details, 2, 0, 0, 2)
	case "receipt-new-route":
		data, _ := body["data"].(map[string]any)
		rec, _ := data["record"].(map[string]any)
		assertAndProject(rec, 2, 0, 0, 2)
		errObj, _ := rec["error"].(map[string]any)
		details, _ := errObj["details"].(map[string]any)
		assertAndProject(details, 2, 0, 0, 2)
	case "apply-port-migration-error":
		errObj, _ := body["error"].(map[string]any)
		details, _ := errObj["details"].(map[string]any)
		assertAndProject(details, 2, 0, 1, 2)
	case "receipt-port-migration":
		data, _ := body["data"].(map[string]any)
		rec, _ := data["record"].(map[string]any)
		assertAndProject(rec, 2, 0, 1, 2)
		errObj, _ := rec["error"].(map[string]any)
		details, _ := errObj["details"].(map[string]any)
		assertAndProject(details, 2, 0, 1, 2)
	case "core-start-recovered":
		data, _ := body["data"].(map[string]any)
		assertAndProject(data, 2, 0, 2, 1)
	case "receipt-core-start-recovered":
		data, _ := body["data"].(map[string]any)
		rec, _ := data["record"].(map[string]any)
		assertAndProject(rec, 2, 0, 2, 1)
	}
}

func (f *contractAPI) checkDisk(name string, root *store.Root, file string) {
	f.t.Helper()
	raw, err := root.ReadFile(file)
	us1Must(f.t, err)
	obj := readContractJSON(f.t, raw)
	// Validate additive v0.2 internal provenance fields on apply-tx.json and
	// state.json before comparing all legacy fields against unchanged v0.1 goldens.
	switch name {
	case "apply-tx":
		if got, _ := obj["candidate_provenance_id"].(string); !store.IsSHA256(got) || (f.provenance != "" && got != f.provenance) {
			f.t.Fatalf("apply-tx.json candidate_provenance_id = %q, want valid SHA-256 %q", got, f.provenance)
		}
		if prev, ok := obj["previous_lkg_provenance_id"]; ok {
			if s, _ := prev.(string); s != "" && !store.IsSHA256(s) {
				f.t.Fatalf("apply-tx.json previous_lkg_provenance_id = %q, want SHA-256", s)
			}
		}
		delete(obj, "candidate_provenance_id")
		delete(obj, "previous_lkg_provenance_id")
	case "runtime-state":
		for _, field := range []string{"active_provenance_id", "lkg_provenance_id"} {
			if got, _ := obj[field].(string); !store.IsSHA256(got) || (f.provenance != "" && got != f.provenance) {
				f.t.Fatalf("state.json %s = %q, want valid SHA-256 %q", field, got, f.provenance)
			}
			delete(obj, field)
		}
	case "core-known-empty", "log-sink-running", "log-sink-drained":
		projectDarwinIdentity(f.t, obj, f.server.discovery.BootSession)
	case "selector-taint", "probe-window":
		projectDarwinCoreIdentity(f.t, obj, f.server.discovery.BootSession)
	}
	checkAPIGolden(f.t, "schemas/"+name, f.normalize("", obj))
}

// projectDarwinIdentity validates Darwin-native process identity fields
// (platform, boot_session, start_time) and projects them onto the v0.1 Linux
// golden shape so both OSes enforce exact schema compliance against shared goldens.
func projectDarwinIdentity(t *testing.T, obj map[string]any, expectedBootSession string) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	if got, _ := obj["platform"].(string); got != "darwin" {
		t.Fatalf("darwin identity platform = %q, want %q", got, "darwin")
	}
	delete(obj, "platform")
	projectDarwinCoreIdentity(t, obj, expectedBootSession)
}

func projectDarwinCoreIdentity(t *testing.T, obj map[string]any, expectedBootSession string) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	bootSession, _ := obj["boot_session"].(string)
	if len(bootSession) != 36 || bootSession[8] != '-' || bootSession[13] != '-' || bootSession[18] != '-' || bootSession[23] != '-' {
		t.Fatalf("darwin identity boot_session = %q, want UUID", bootSession)
	}
	if expectedBootSession != "" && bootSession != expectedBootSession {
		t.Fatalf("darwin identity boot_session = %q, want %q", bootSession, expectedBootSession)
	}
	startNum, ok := obj["start_time"].(json.Number)
	if !ok {
		t.Fatalf("darwin identity start_time = %T (%v), want positive json.Number", obj["start_time"], obj["start_time"])
	}
	startVal, err := strconv.ParseUint(startNum.String(), 10, 64)
	if err != nil || startVal == 0 {
		t.Fatalf("darwin identity start_time = %q, want positive uint64", startNum.String())
	}
	if _, hasBootID := obj["boot_id"]; hasBootID {
		t.Fatalf("darwin identity must omit boot_id, got %v", obj["boot_id"])
	}
	if _, hasStarttime := obj["starttime"]; hasStarttime {
		t.Fatalf("darwin identity must omit starttime, got %v", obj["starttime"])
	}
	delete(obj, "boot_session")
	delete(obj, "start_time")
	obj["boot_id"] = "00000000-0000-0000-0000-000000000001"
	obj["starttime"] = json.Number("1000")
}

func readContractJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	if !json.Valid(raw) {
		t.Fatalf("invalid single JSON value: %q", raw)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	us1Must(t, dec.Decode(&obj))
	if obj == nil {
		t.Fatal("expected a JSON object")
	}
	return obj
}

func checkAPIGolden(t *testing.T, name string, got any) {
	t.Helper()
	path := filepath.Join(apiGoldenDir, name+".json")
	raw, err := os.ReadFile(path)
	us1Must(t, err)
	if want := readContractJSON(t, raw); !reflect.DeepEqual(got, want) {
		actual, err := json.MarshalIndent(got, "", "  ")
		us1Must(t, err)
		t.Fatalf("%s mismatch\ngot:\n%s\nwant:\n%s", name, actual, raw)
	}
}

// Only values tied to this test home, process, or clock are replaced. The
// generation, dispatch counts, error details, and collection shapes stay exact.
func (f *contractAPI) normalize(key string, value any) any {
	f.t.Helper()
	switch v := value.(type) {
	case map[string]any:
		for k, item := range v {
			v[k] = f.normalize(k, item)
		}
	case []any:
		for i, item := range v {
			v[i] = f.normalize(key, item)
		}
	case string:
		switch key {
		case "completed_at", "started_at", "updated_at", "verified_at", "lkg_verified_at", "last_attempt_at", "last_valid_at":
			_, err := time.Parse(time.RFC3339Nano, v)
			us1Must(f.t, err)
			return contractAt
		case "tx_id", "committed_tx_id", "sink_run_id":
			if v != "" {
				raw, err := hex.DecodeString(v)
				us1Must(f.t, err)
				if len(raw) != 8 || v != strings.ToLower(v) {
					f.t.Fatalf("%s is not a 16-digit lowercase hexadecimal ID: %q", key, v)
				}
				return "2222222222222222"
			}
		case "boot_id":
			if v == f.server.discovery.BootID || (runtime.GOOS == "darwin" && v != "" && v == f.server.discovery.BootSession) {
				return "00000000-0000-0000-0000-000000000001"
			}
		case "token":
			if v == f.server.discovery.Token {
				return "<fixture-token>"
			}
		case "exe_path":
			if v == f.cfg.Core.Binary {
				return "/fixture/daemon.test"
			}
		}
		if f.snapshot != "" {
			v = strings.ReplaceAll(v, f.snapshot, "1111111111111111")
		}
		v = strings.ReplaceAll(v, filepath.Dir(f.paths.ConfigDir)+"/", "/fixture/home/")
		for from, to := range f.ports {
			v = strings.ReplaceAll(v, "127.0.0.1:"+strconv.Itoa(int(from)), "127.0.0.1:"+strconv.Itoa(int(to)))
		}
		return v
	case json.Number:
		switch key {
		case "pid", "stopped_pid", "starttime", "exe_dev", "exe_ino", "expected_exe_dev", "expected_exe_ino", "uid", "uptime_sec", "cache_age_seconds":
			n, err := strconv.ParseUint(v.String(), 10, 64)
			us1Must(f.t, err)
			switch key {
			case "uid":
				if n == uint64(os.Geteuid()) {
					return json.Number("1000")
				}
			case "uptime_sec", "cache_age_seconds":
				return json.Number("0")
			default:
				if n > 0 {
					return json.Number("1000")
				}
			}
		case "port", "listen_port":
			n, err := strconv.ParseUint(v.String(), 10, 16)
			us1Must(f.t, err)
			if port, ok := f.ports[uint16(n)]; ok {
				return json.Number(strconv.Itoa(int(port)))
			}
		}
	}
	return value
}

func (f *contractAPI) useMockCore() {
	f.t.Helper()
	binary, err := os.Executable()
	us1Must(f.t, err)
	if resolved, err := filepath.EvalSymlinks(binary); err == nil {
		binary = resolved
	}
	f.cfg.Core.Binary = binary
	ports := us1Ports(f.t, 2)
	f.cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", ports[0])
	f.main.ListenPort = ports[1]
	f.ports[ports[0]], f.ports[ports[1]] = 19090, 10808
	f.t.Cleanup(func() {
		// A failed assertion can leave the fake child running. Clean it up
		// even when a daemon restart has released the fixture's state lock.
		state, err := store.OpenRoot(f.paths.StateDir, false)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		us1Must(f.t, err)
		defer state.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		f.terminateMock(ctx, state)
		if err := os.Chmod(filepath.Join(f.paths.StateDir, core.HomeDir), store.PrivateDirMode); !errors.Is(err, fs.ErrNotExist) {
			us1Must(f.t, err)
		}
	})
}

func (f *contractAPI) terminateMock(ctx context.Context, state *store.Root) {
	f.t.Helper()
	rt, err := core.ReadRuntime(state)
	us1Must(f.t, err)
	if rt != nil && rt.ExePath == f.cfg.Core.Binary {
		h, err := core.OpenManagedProcess(ctx, *rt)
		if !core.IsStaleProcess(err) {
			us1Must(f.t, err)
			defer h.Close()
			if runtime.GOOS == "darwin" {
				// On Darwin an adopted non-direct-child handle returns ENOTSUP from
				// h.Signal; signal the verified PID and observe exit via kqueue.
				if err := unix.Kill(rt.PID, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
					us1Must(f.t, err)
				}
				grace, cancel := context.WithTimeout(ctx, 2*time.Second)
				waitErr := h.Wait(grace)
				cancel()
				if ctx.Err() == nil && errors.Is(waitErr, context.DeadlineExceeded) {
					if err := unix.Kill(rt.PID, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
						us1Must(f.t, err)
					}
					forced, cancel := context.WithTimeout(ctx, 2*time.Second)
					waitErr = h.Wait(forced)
					cancel()
				}
				us1Must(f.t, waitErr)
			} else {
				us1Must(f.t, core.StopManaged(ctx, h, nil))
			}
		}
	}
	_, err = core.WaitLogSinkDrained(ctx, state)
	us1Must(f.t, err)
}

func (f *contractAPI) prepareLive(routes ...route.Route) {
	f.t.Helper()
	f.writeRoutes(routes...)
	cand := f.compile(f.seedSecret())
	f.snapshot = cand.Manifest.SnapshotID
	f.provenance = cand.ProvenanceID
}

func (f *contractAPI) applyInitial() {
	f.t.Helper()
	f.prepareLive(f.main)
	rec := f.request(f.t.Context(), http.MethodPost, "/v1/apply", "{}", true)
	if rec.Code != 200 || f.server.current.ActiveSnapshotID != f.snapshot || f.server.current.CoreHealth != "healthy" {
		f.t.Fatalf("initial apply returned HTTP %d: %s; state: %+v", rec.Code, rec.Body, f.server.current)
	}
}

func TestContractRegressionControlAPILifecycle(t *testing.T) {
	f := newContractAPI(t)
	f.useMockCore()
	f.start()
	s := f.server
	f.addSubscription()
	f.prepareLive(f.main)
	us1Must(t, s.writeStateJSON(selectionsFile, ManualSelections{
		SchemaVersion: store.SchemaVersion,
		Routes:        map[string]RouteSelection{"main": {DesiredNode: "primary::missing"}},
	}))

	s.opts.afterWAL = func(context.Context) {
		f.checkDisk("apply-tx", s.state, store.ApplyTxFile)
	}
	f.check("apply", 200, http.MethodPost, "/v1/apply", `{"dry_run":false}`)
	s.opts.afterWAL = nil
	f.check("receipt-applied", 200, http.MethodGet, "/v1/apply/last", "")
	f.checkDisk("runtime-state", s.state, store.RuntimeStateFile)
	f.checkDisk("core-known-empty", s.state, core.RuntimeFile)
	f.checkDisk("selections", s.state, selectionsFile)

	f.checkDisk("state-owner", f.config, ".state-owner.json")

	// Verify production daemon.Run writes runtime/daemon.json matching the golden schema.
	f.checkProductionDiscovery()

	logs, err := s.state.OpenDir("logs")
	us1Must(t, err)
	defer logs.Close()
	f.checkDisk("log-sink-running", logs, ".log-sink-state.json")
	us1Must(t, logs.WriteFileAtomic("mihomo.log", []byte("fixture core ready\n"), store.PrivateFileMode))
	f.check("core-logs", 200, http.MethodGet, "/v1/core/logs?lines=1", "")
	f.checkRawLogFollowEvent("core-logs-follow-event")
	f.check("core-status", 200, http.MethodGet, "/v1/core/status", "")
	f.addOtherSubscriptionStatuses()
	f.check("status", 200, http.MethodGet, "/v1/status", "")
	f.check("routes", 200, http.MethodGet, "/v1/routes", "")
	f.check("groups", 200, http.MethodGet, "/v1/groups", "")
	f.check("nodes", 200, http.MethodGet, "/v1/groups/main/nodes", "")
	f.check("select", 200, http.MethodPut, "/v1/groups/main/select", `{"node":"primary::HK-02","generation":2}`)
	f.check("core-stop-drained", 200, http.MethodPost, "/v1/core/stop", "{}")
	f.check("receipt-core-stop", 200, http.MethodGet, "/v1/apply/last", "")
	f.checkDisk("log-sink-drained", logs, ".log-sink-state.json")
	f.check("core-start", 200, http.MethodPost, "/v1/core/start", "{}")
	f.check("core-restart", 200, http.MethodPost, "/v1/core/restart", "{}")
	f.check("rollback", 200, http.MethodPost, "/v1/rollback", "{}")
	us1Must(t, s.passiveUpdate(unavailableState(s.current, "degraded", "listener_missing")))
	f.check("core-already-running", 409, http.MethodPost, "/v1/core/start", "{}")
	f.check("daemon-stop", 200, http.MethodPost, "/v1/daemon/stop", "{}")
	select {
	case <-s.shutdown.requested:
	default:
		t.Fatal("daemon stop did not request shutdown")
	}
}

func (f *contractAPI) checkProductionDiscovery() {
	f.t.Helper()
	home := f.t.TempDir()
	paths, err := store.ResolvePaths(home)
	us1Must(f.t, err)
	port := us1Ports(f.t, 1)[0]
	listen := fmt.Sprintf("127.0.0.1:%d", port)
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, paths, Options{Listen: listen})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			us1Must(f.t, err)
		case <-time.After(5 * time.Second):
			f.t.Fatal("production daemon did not shut down")
		}
	}()
	var raw []byte
	var disk store.DaemonDiscovery
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		runtimeDir, err := paths.OpenRuntime(false)
		if err == nil {
			raw, err = runtimeDir.ReadFile(store.DaemonDiscoveryFile)
			runtimeDir.Close()
			if err == nil {
				us1Must(f.t, json.Unmarshal(raw, &disk))
				break
			}
		}
		select {
		case err := <-done:
			f.t.Fatalf("production daemon exited early: %v", err)
		case <-time.After(15 * time.Millisecond):
		}
	}
	if len(raw) == 0 {
		f.t.Fatal("production daemon did not publish runtime/daemon.json")
	}
	if len(disk.Token) != 64 || disk.Token != strings.ToLower(disk.Token) {
		f.t.Fatalf("unexpected daemon discovery token format: len=%d", len(disk.Token))
	}
	if _, err := hex.DecodeString(disk.Token); err != nil {
		f.t.Fatalf("daemon discovery token is not hex: %v", err)
	}
	norm := &contractAPI{
		t: f.t, paths: paths,
		server: &Server{discovery: disk},
		ports:  map[uint16]uint16{port: 17890},
	}
	obj := readContractJSON(f.t, raw)
	projectDarwinIdentity(f.t, obj, disk.BootSession)
	checkAPIGolden(f.t, "schemas/daemon-discovery", norm.normalize("", obj))
}

func (f *contractAPI) checkRawLogFollowEvent(name string) {
	f.t.Helper()
	ts := httptest.NewServer(f.server.handler())
	defer ts.Close()
	ctx, cancel := context.WithCancel(f.t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/core/logs?lines=1&follow=true", nil)
	us1Must(f.t, err)
	req.Header.Set("Authorization", "Bearer "+f.server.discovery.Token)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	us1Must(f.t, err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/x-ndjson" {
		f.t.Fatalf("log follow returned HTTP %d (%s)", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	line, err := bufio.NewReader(resp.Body).ReadBytes('\n')
	us1Must(f.t, err)
	cancel()
	checkAPIGolden(f.t, "control/"+name, readContractJSON(f.t, bytes.TrimSpace(line)))
}

func (f *contractAPI) addOtherSubscriptionStatuses() {
	f.t.Helper()
	declared, err := f.config.OpenDir("subscriptions")
	us1Must(f.t, err)
	defer declared.Close()
	for _, name := range []string{"failed", "never"} {
		us1WriteYAML(f.t, declared, name+".yaml", sub.SubscriptionSource{
			SchemaVersion: store.SchemaVersion, Name: name, SourceType: "file",
			SourcePath: "/fixture/source.yaml", Fetch: store.FetchConfig{Mode: "direct"},
		})
	}
	cache, err := store.OpenRoot(f.paths.CacheDir, false)
	us1Must(f.t, err)
	defer cache.Close()
	at, err := time.Parse(time.RFC3339, contractAt)
	us1Must(f.t, err)
	us1Must(f.t, cache.WriteJSONAtomic("subscriptions/failed.meta.json", sub.SubscriptionCacheMeta{
		Name: "failed", LastAttemptAt: &at, LastStatus: "refresh_failed",
		LastError: "fetch https://source.invalid/feed?token=" + "fixture-token-should-disappear",
	}))
}

func TestContractRegressionControlAPIEmpty(t *testing.T) {
	f := newContractAPI(t)
	f.useMockCore()
	f.start()
	f.check("apply-last-empty", 200, http.MethodGet, "/v1/apply/last", "")
	f.check("status-empty", 200, http.MethodGet, "/v1/status", "")
	f.check("core-status-empty", 200, http.MethodGet, "/v1/core/status", "")
	f.checkResponse("unauthorized", 401, f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", false))
	f.check("rollback-no-lkg", 409, http.MethodPost, "/v1/rollback", "{}")
	f.check("restart-no-lkg", 409, http.MethodPost, "/v1/core/restart", "{}")
	f.check("core-stop-empty", 200, http.MethodPost, "/v1/core/stop", "{}")
	logs, err := f.server.state.MkdirAll("logs")
	us1Must(t, err)
	defer logs.Close()
	us1Must(t, logs.WriteFileAtomic(".log-sink-state.json",
		[]byte(`{"sink_run_id":"1111111111111111","status":"aborted"}`), store.PrivateFileMode))
	f.check("core-stop-not-drained", 200, http.MethodPost, "/v1/core/stop", "{}")
	us1Must(t, logs.RemoveFile(".log-sink-state.json"))

	f.snapshot = f.compile(f.seedSecret()).Manifest.SnapshotID
	f.check("apply-empty", 200, http.MethodPost, "/v1/apply", "{}")
}

type contractControllerConfig struct {
	Listen    string `yaml:"external-controller"`
	Secret    string `yaml:"secret"`
	Listeners []struct {
		Name string `yaml:"name"`
		Host string `yaml:"listen"`
		Port string `yaml:"port"`
	} `yaml:"listeners"`
	Groups []struct {
		Name  string   `yaml:"name"`
		Nodes []string `yaml:"proxies"`
	} `yaml:"proxy-groups"`
}

type contractController struct {
	mu              sync.Mutex
	listeners       map[string]net.Listener
	failedMigration map[string]bool
	groups          map[string]core.Group
}

// The test executable implements only the controller and listener behavior
// needed by the lifecycle cases. Real launch, PID, WAL and log code runs
// around it, using the binary FD and YAML produced by Hoopa.
func runContractController(configPath string) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var cfg contractControllerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", cfg.Listen)
	if err != nil {
		return err
	}
	mock := &contractController{listeners: map[string]net.Listener{}, failedMigration: map[string]bool{}}
	mock.load(cfg)
	return http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cfg.Secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mock.serve(w, r)
	}))
}

func (m *contractController) load(cfg contractControllerConfig) {
	wanted := make(map[string]string, len(cfg.Listeners))
	for _, item := range cfg.Listeners {
		wanted[item.Name] = net.JoinHostPort(item.Host, item.Port)
	}
	for name, l := range m.listeners {
		if _, ok := wanted[name]; !ok {
			_ = l.Close()
			delete(m.listeners, name)
		}
	}
	for name, address := range wanted {
		previous := m.listeners[name]
		if previous != nil {
			if previous.Addr().String() == address {
				continue
			}
			_ = previous.Close()
			delete(m.listeners, name)
		}
		if m.failedMigration[name] {
			continue
		}
		if listener, err := net.Listen("tcp4", address); err == nil {
			m.listeners[name] = listener
		} else if previous != nil {
			// Model the failed replacement leaving the existing route
			// unbound on this PID, even when rollback reload returns 204.
			m.failedMigration[name] = true
		}
	}
	m.groups = make(map[string]core.Group, len(cfg.Groups))
	for _, group := range cfg.Groups {
		if len(group.Nodes) > 0 {
			m.groups[group.Name] = core.Group{Now: group.Nodes[0], All: group.Nodes}
		}
	}
}

func (m *contractController) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "GET /version":
		_, _ = io.WriteString(w, `{"version":"fixture-v1"}`)
	case "PUT /configs":
		var request struct{ Payload string }
		var cfg contractControllerConfig
		if json.NewDecoder(r.Body).Decode(&request) != nil || yaml.Unmarshal([]byte(request.Payload), &cfg) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.load(cfg)
		w.WriteHeader(http.StatusNoContent)
	default:
		name, ok := strings.CutPrefix(r.URL.Path, "/proxies/")
		group, found := m.groups[name]
		if !ok || !found {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(group)
		case http.MethodPut:
			var selection struct{ Name string }
			if json.NewDecoder(r.Body).Decode(&selection) != nil || !slices.Contains(group.All, selection.Name) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			group.Now = selection.Name
			m.groups[name] = group
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func TestContractRegressionControlAPIDryRun(t *testing.T) {
	f := newContractAPI(t)
	f.start()
	f.addSubscription()
	stayed, removed, added := contractRoute("stayed", 10810), contractRoute("removed", 10811), contractRoute("added", 10812)
	f.writeRoutes(f.main, stayed, removed)
	f.check("dry-run-cold", 200, http.MethodPost, "/v1/apply", `{"dry_run":true}`)

	f.stageCurrent(f.seedSecret())
	f.main.NoProxy = []string{".local.test"}
	f.writeRoutes(f.main, stayed, added)
	f.cfg.Core.LogLevel = "debug"
	us1Must(t, store.WriteConfig(f.config, f.cfg))
	f.check("dry-run-diff", 200, http.MethodPost, "/v1/apply", `{"dry_run":true}`)
	f.check("apply-last-empty", 200, http.MethodGet, "/v1/apply/last", "")
}

func TestContractRegressionControlAPITransactionErrors(t *testing.T) {
	t.Run("generation-conflict", func(t *testing.T) {
		f := newContractAPI(t)
		f.start()
		original, err := f.config.ReadFile(store.ConfigFile)
		us1Must(t, err)
		attempts := 0
		f.server.opts.ValidateExec = func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
			attempts++
			return nil, f.config.WriteFileAtomic(store.ConfigFile,
				fmt.Appendf(bytes.Clone(original), "# edit %d\n", attempts), store.PrivateFileMode)
		}
		f.check("generation-conflict", 409, http.MethodPost, "/v1/apply", "{}")
		if attempts != 3 {
			t.Fatalf("validation attempts = %d, want 3", attempts)
		}
		f.check("apply-last-empty", 200, http.MethodGet, "/v1/apply/last", "")
	})

	t.Run("validation-failed", func(t *testing.T) {
		f := newContractAPI(t)
		f.start()
		f.addSubscription()
		f.main.Filter = route.Filter{Include: []string{"^no-match$"}}
		f.writeRoutes(f.main)
		f.check("validation-failed", 422, http.MethodPost, "/v1/apply", "{}")
	})

	for _, stopped := range []bool{false, true} {
		name := "healthy"
		if stopped {
			name = "stopped"
		}
		t.Run("corrupt-lkg-"+name, func(t *testing.T) {
			f := newContractLifecycle(t)
			f.applyInitial()
			s := f.server
			if stopped {
				f.check("core-stop-drained", 200, http.MethodPost, "/v1/core/stop", "{}")
			}
			file := filepath.Join("snapshots", f.snapshot, "mihomo.yaml")
			us1Must(t, s.state.WriteFileAtomic(file, []byte("changed after verification\n"), store.PrivateFileMode))
			before, err := s.state.ReadFile(store.RuntimeStateFile)
			us1Must(t, err)
			coreBefore, coreErr := s.state.ReadFile(core.RuntimeFile)
			s.opts.afterWAL = func(context.Context) { t.Fatal("corrupt LKG rollback wrote a WAL before rejecting") }
			f.check("rollback-corrupt-lkg", 422, http.MethodPost, "/v1/rollback", "{}")
			f.check("receipt-rollback-corrupt-lkg-"+name, 200, http.MethodGet, "/v1/apply/last", "")
			after, err := s.state.ReadFile(store.RuntimeStateFile)
			us1Must(t, err)
			coreAfter, afterErr := s.state.ReadFile(core.RuntimeFile)
			if !bytes.Equal(before, after) || !bytes.Equal(coreBefore, coreAfter) || errors.Is(coreErr, fs.ErrNotExist) != errors.Is(afterErr, fs.ErrNotExist) {
				t.Fatal("corrupt LKG changed the core or the published state")
			}
		})
	}

	for _, tc := range []struct {
		name  string
		file  string
		op    stateFileOperation
		after bool
	}{
		{"tx-commit-durability-unconfirmed", store.RuntimeStateFile, stateWrite, true},
		{"tx-finalization-failed", store.ApplyLastFile, stateWrite, false},
		{"tx-cleanup-durability-unconfirmed", store.ApplyTxFile, stateRemove, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newContractLifecycle(t)
			f.prepareLive(f.main)
			injected := false
			f.server.opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
				if name != tc.file || op != tc.op || injected {
					return perform()
				}
				injected = true
				if tc.after {
					if err := perform(); err != nil {
						return err
					}
					return &store.ErrDirSyncUnconfirmed{Dir: f.paths.StateDir, Err: unix.EIO}
				}
				return unix.EIO
			}
			f.check(tc.name, 500, http.MethodPost, "/v1/apply", "{}")
			if !injected {
				t.Fatal("transaction did not reach the expected write")
			}
		})
	}

	t.Run("uncommitted-tx-reconcile-failed", func(t *testing.T) {
		f := newContractLifecycle(t)
		bootID, err := platform.BootID()
		us1Must(t, err)
		tx := store.ApplyTransaction{
			TxID: "3333333333333333", Operation: "apply", ExecMode: "start",
			BootID: bootID, State: "applying", StartedAt: time.Now().UTC(),
		}
		us1Must(t, store.WriteApplyTransaction(f.server.state, tx))
		injected := false
		f.server.opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
			if name == "." && op == stateSync && !injected {
				injected = true
				return unix.EIO
			}
			return perform()
		}
		f.check("uncommitted-tx-reconcile-failed", 500, http.MethodPost, "/v1/apply", "{}")
		if !injected {
			t.Fatal("reconciliation did not attempt mandatory state dir sync")
		}
	})

	t.Run("selector-taint-cleanup-durability-unconfirmed", func(t *testing.T) {
		f := newContractOps(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPut:
				w.WriteHeader(http.StatusNoContent)
			case http.MethodGet:
				_, _ = io.WriteString(w, `{"name":"hoopa-route::main","type":"Selector","now":"primary::HK-02","all":["primary::HK-01","primary::HK-02"]}`)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		})
		injected := false
		f.server.opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
			if name == taintFile && op == stateRemove && !injected {
				injected = true
				if err := perform(); err != nil {
					return err
				}
				return &store.ErrDirSyncUnconfirmed{Dir: f.paths.StateDir, Err: unix.EIO}
			}
			return perform()
		}
		f.check("selector-taint-cleanup-durability-unconfirmed", 500, http.MethodPut, "/v1/groups/main/select", `{"node":"primary::HK-02"}`)
		if !injected {
			t.Fatal("select did not attempt taint file removal")
		}
	})

	t.Run("log-sink-state-read-failed", func(t *testing.T) {
		f := newContractAPI(t)
		f.start()
		f.server.opts.waitLogDrain = func(context.Context, *store.Root) (bool, error) {
			return false, fmt.Errorf("%w: %w", core.ErrLogSinkStateRead, unix.EIO)
		}
		f.check("log-sink-state-read-failed", 500, http.MethodPost, "/v1/core/stop", "{}")
	})

	t.Run("apply-failed-unrecovered", func(t *testing.T) {
		f := newContractLifecycle(t)
		f.prepareLive(f.main)
		f.failSelectorReads(2)
		f.check("apply-failed-unrecovered", 500, http.MethodPost, "/v1/apply", "{}")
	})
}

func newContractLifecycle(t *testing.T) *contractAPI {
	t.Helper()
	f := newContractAPI(t)
	f.useMockCore()
	f.start()
	f.addSubscription()
	return f
}

func (f *contractAPI) failSelectorReads(remaining int) {
	f.server.opts.getSelector = func(ctx context.Context, client *core.Client, group string) (core.Group, error) {
		if remaining > 0 {
			remaining--
			return core.Group{}, errors.New("fixture selector unavailable")
		}
		return client.GetGroup(ctx, group)
	}
}

func TestContractRegressionControlAPIReceipts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		migrate bool
	}{{"new-route", false}, {"port-migration", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newContractLifecycle(t)
			f.applyInitial()
			prior, err := core.ReadRuntime(f.server.state)
			us1Must(t, err)
			foreign, err := net.Listen("tcp4", "127.0.0.1:0")
			us1Must(t, err)
			defer foreign.Close()
			port := uint16(foreign.Addr().(*net.TCPAddr).Port)
			if tc.migrate {
				moved := f.main
				moved.ListenPort = port
				f.writeRoutes(moved)
			} else {
				f.writeRoutes(f.main, contractRoute("candidate", port))
			}
			f.check("apply-"+tc.name+"-error", 500, http.MethodPost, "/v1/apply", "{}")
			f.check("receipt-"+tc.name, 200, http.MethodGet, "/v1/apply/last", "")
			next, err := core.ReadRuntime(f.server.state)
			us1Must(t, err)
			expectNewPID := tc.migrate || runtime.GOOS == "darwin"
			if next == nil || (next.PID != prior.PID) != expectNewPID {
				t.Fatalf("unexpected PID after rollback: old %d, new %+v", prior.PID, next)
			}
		})
	}

	t.Run("restart-rollback", func(t *testing.T) {
		f := newContractLifecycle(t)
		f.applyInitial()
		port := us1Ports(t, 1)[0]
		f.cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", port)
		us1Must(t, store.WriteConfig(f.config, f.cfg))
		f.failSelectorReads(2)
		f.check("core-restart-rollback-error", 500, http.MethodPost, "/v1/core/restart", "{}")
		f.check("receipt-restart-rollback", 200, http.MethodGet, "/v1/apply/last", "")
	})

	t.Run("core-start-recovery", func(t *testing.T) {
		f := newContractLifecycle(t)
		f.applyInitial()
		f.check("core-stop-drained", 200, http.MethodPost, "/v1/core/stop", "{}")
		// Initial verification and (on Linux) hot rollback each read the selector
		// twice (before PUT and at read-back). A fresh PID then verifies it.
		if runtime.GOOS == "darwin" {
			f.failSelectorReads(2)
		} else {
			f.failSelectorReads(4)
		}
		f.check("core-start-recovered", 200, http.MethodPost, "/v1/core/start", "{}")
		f.check("receipt-core-start-recovered", 200, http.MethodGet, "/v1/apply/last", "")
	})

	t.Run("startup-recovery", func(t *testing.T) {
		f := newContractLifecycle(t)
		f.applyInitial()
		s := f.server
		f.cfg.Core.LogLevel = "debug"
		us1Must(t, store.WriteConfig(f.config, f.cfg))
		crash := errors.New("fixture crash after pending WAL")
		s.opts.afterWAL = func(context.Context) { panic(crash) }
		func() {
			defer func() {
				if recovered := recover(); recovered != crash {
					t.Fatalf("apply did not stop at WAL publication: %v", recovered)
				}
			}()
			f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", true)
		}()
		f.terminateMock(t.Context(), s.state)
		us1Must(t, s.daemonLock.Close())
		f.start()
		f.check("receipt-startup-recovery", 200, http.MethodGet, "/v1/apply/last", "")
	})
}

func newContractOps(t *testing.T, handler http.HandlerFunc) *contractAPI {
	t.Helper()
	f := newContractAPI(t)
	controller := httptest.NewServer(handler)
	t.Cleanup(controller.Close)
	f.cfg.Core.ControllerListen = controller.Listener.Addr().String()
	f.start()
	f.addSubscription()
	f.writeRoutes(f.main)
	f.stageCurrent(f.seedSecret())
	s := f.server
	f.snapshot = s.current.ActiveSnapshotID
	id := s.discovery
	rt := core.CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			Platform: id.Platform,
			CoreIdentity: route.CoreIdentity{
				BootSession: id.BootSession, StartTime: id.StartTime,
				BootID: id.BootID, PID: id.PID, Starttime: id.Starttime,
			},
			UID: id.UID, ExeDev: id.ExeDev, ExeIno: id.ExeIno,
		},
		ControllerListen: f.cfg.Core.ControllerListen, LoadedGeoDataDigests: map[string]string{}, StartedAt: id.StartedAt,
	}
	us1Must(t, s.state.WriteJSONAtomic(core.RuntimeFile, rt))
	s.probeBudgetMu.Lock()
	s.setProbeCoreLocked(rt.CoreIdentity)
	s.probeBudgetMu.Unlock()
	t.Cleanup(func() { us1Must(t, s.sealProbeBudget()) })
	return f
}

func TestContractRegressionControlAPISelectErrors(t *testing.T) {
	for _, name := range []string{"generation", "before-rename", "after-rename", "unconfirmed"} {
		t.Run(name, func(t *testing.T) {
			mock := &contractController{groups: map[string]core.Group{
				contractGroup: {Now: contractFirst, All: []string{contractFirst, contractSecond}},
			}}
			f := newContractOps(t, mock.serve)
			const selectPath = "/v1/groups/main/select"
			const selectSecond = `{"node":"primary::HK-02"}`
			switch name {
			case "generation":
				f.check("select-generation-conflict", 409, http.MethodPut, selectPath, `{"node":"primary::HK-02","generation":0}`)
			case "unconfirmed":
				f.server.opts.putSelector = func(context.Context, *core.Client, string, string) (core.MutationResult, error) {
					return core.MutationResult{WroteAnyByte: true}, io.ErrUnexpectedEOF
				}
				f.check("select-write-unconfirmed", 409, http.MethodPut, selectPath, selectSecond)
				f.checkDisk("selector-taint", f.server.state, taintFile)
				f.check("select-tainted-route", 409, http.MethodPut, selectPath, selectSecond)
			default:
				f.server.opts.stateIO = func(file string, op stateFileOperation, perform func() error) error {
					if file != selectionsFile || op != stateWrite {
						return perform()
					}
					if name == "after-rename" {
						if err := perform(); err != nil {
							return err
						}
						return &store.ErrDirSyncUnconfirmed{Dir: f.paths.StateDir, Err: unix.EIO}
					}
					return unix.EIO
				}
				f.check("select-"+name, 500, http.MethodPut, selectPath, selectSecond)
			}
		})
	}
}

func TestContractRegressionControlAPIDelay(t *testing.T) {
	const path = "/v1/groups/main/delay"
	const oneNode = `{"nodes":["primary::HK-01"],"timeout_ms":500}`
	const bothNodes = `{"nodes":[],"timeout_ms":500,"concurrency":2}`
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus int
		wantProbes int
	}{
		{"reachable", oneNode, 200, 1},
		{"one-node-timeout", oneNode, 200, 1},
		{"partial-timeout", bothNodes, 200, 2},
		{"all-timeout", bothNodes, 200, 2},
		{"client-canceled", oneNode, 499, 1},
		{"server-deadline", oneNode, 504, 1},
		{"orphaned", bothNodes, 429, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probes := make(chan string, 4)
			release := make(chan struct{})
			defer close(release)
			f := newContractOps(t, func(w http.ResponseWriter, r *http.Request) {
				node, _ := strings.CutPrefix(r.URL.Path, "/proxies/")
				node, _ = strings.CutSuffix(node, "/delay")
				if r.Method != http.MethodGet || (node != contractFirst && node != contractSecond) ||
					r.URL.Query().Get("url") != "http://probe.invalid/generate_204" || r.URL.Query().Get("timeout") != "500" {
					t.Errorf("unexpected probe %s %s", r.Method, r.URL)
					http.Error(w, "unexpected probe", 400)
					return
				}
				probes <- node
				switch {
				case tc.name == "client-canceled" || tc.name == "server-deadline":
					select {
					case <-release:
					case <-r.Context().Done():
					}
				case tc.name == "one-node-timeout" || tc.name == "all-timeout" || node == contractSecond:
					w.WriteHeader(http.StatusGatewayTimeout)
				default:
					_, _ = io.WriteString(w, `{"delay":7}`)
				}
			})
			if tc.name == "server-deadline" {
				f.server.opts.DelayRequestDeadline = 750 * time.Millisecond
			}
			if tc.name == "orphaned" {
				s := f.server
				window := probeWindow{CoreIdentity: s.currentBudgetCoreID, OrphanedSlots: 64}
				us1Must(t, s.state.WriteJSONAtomic(probeWindowFile, window))
				rt, err := core.ReadRuntime(s.state)
				us1Must(t, err)
				us1Must(t, s.foldPIDGuards(rt))
				f.checkDisk("probe-window", s.state, probeWindowFile)
			}
			name := "delay-" + tc.name
			probed := 0
			if tc.name == "client-canceled" {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- f.request(ctx, http.MethodPost, path, tc.body, true) }()
				select {
				case <-probes:
					probed++
				case <-time.After(5 * time.Second):
					t.Fatal("controller did not receive probe before cancel")
				}
				cancel()
				select {
				case rec := <-done:
					f.checkResponse(name, tc.wantStatus, rec)
				case <-time.After(5 * time.Second):
					t.Fatal("delay did not return after cancel")
				}
			} else {
				f.check(name, tc.wantStatus, http.MethodPost, path, tc.body)
			}
			if got := probed + len(probes); got != tc.wantProbes {
				t.Fatalf("upstream probes = %d, want %d", got, tc.wantProbes)
			}
		})
	}
}

func TestContractRegressionControlAPIConnections(t *testing.T) {
	const path = "/v1/connections"
	var mu sync.Mutex
	active := []json.RawMessage{
		json.RawMessage(`{"id":"string-port","metadata":{"inboundPort":"10808","sourceIP":"127.0.0.1","sourcePort":"41001","host":"one.test","destinationPort":"443","network":"tcp"},"upload":12,"download":24,"start":"2025-01-02T03:04:05Z","chains":["primary::HK-01"],"rule":"Match"}`),
		json.RawMessage(`{"id":"numeric-port","metadata":{"inboundPort":10808,"sourceIP":"::1","sourcePort":41002,"destinationIP":"192.0.2.1","destinationPort":80,"network":"tcp"},"upload":2,"download":4,"start":"2025-01-02T03:04:06Z","chains":[],"rule":"Match"}`),
	}
	f := newContractOps(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"downloadTotal": 28, "uploadTotal": 14, "connections": active})
		case "DELETE /connections/string-port":
			active = active[1:]
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /connections":
			active = active[:0]
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected controller request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	f.check("connections", 200, http.MethodGet, path+"?route=main", "")
	f.check("connection-close", 200, http.MethodDelete, path+"/string-port", "")
	f.check("connections-close", 200, http.MethodDelete, path, "")
	f.check("connections-empty", 200, http.MethodGet, path, "")
}
