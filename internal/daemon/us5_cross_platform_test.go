package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

// TestUS5CrossPlatform verifies cross-platform controlled Mihomo restart,
// verified LKG rollback on static topology changes, zero-restart Ring
// transitions, and direct-child process adoption/termination parity on both
// Linux and Darwin.
func TestUS5CrossPlatform(t *testing.T) {
	t.Run("child_handle_stop_and_adoption_parity", testUS5ChildHandleAndAdoptionParity)
	t.Run("controlled_restart_lkg_rollback_and_zero_restart_ring", testUS5ControlledRestartAndRollback)
}

func us5Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func us5FreePorts(t *testing.T, n int) []uint16 {
	t.Helper()
	ports := make([]uint16, n)
	for i := range ports {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		us5Must(t, err)
		ports[i] = uint16(l.Addr().(*net.TCPAddr).Port)
		_ = l.Close()
	}
	return ports
}

func us5ResolveMihomo() string {
	candidates := []string{}
	if env := strings.TrimSpace(os.Getenv("HOOPA_MIHOMO_BIN")); env != "" {
		candidates = append(candidates, env)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin", "mihomo"))
	}
	candidates = append(candidates, "/bin/mihomo")
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate
		}
	}
	if found, err := exec.LookPath("mihomo"); err == nil {
		return found
	}
	return ""
}

func us5GeoSiteBytes(domain string) []byte {
	field := func(tag byte, data []byte) []byte {
		return append(binary.AppendUvarint([]byte{tag}, uint64(len(data))), data...)
	}
	item := append([]byte{8, 2}, field(0x12, []byte(domain))...)
	entry := append(field(0x0a, []byte("CN")), field(0x12, item)...)
	return field(0x0a, entry)
}

type us5StreamProxy struct {
	server *httptest.Server
	chunks chan string
}

func us5NewStreamProxy(t *testing.T, label string) *us5StreamProxy {
	t.Helper()
	p := &us5StreamProxy{chunks: make(chan string, 16)}
	done := make(chan struct{})
	var wg sync.WaitGroup
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			fmt.Fprintln(w, label)
			return
		}
		wg.Add(1)
		defer wg.Done()
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw.Flush() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		inner, err := http.ReadRequest(rw.Reader)
		if err != nil {
			return
		}
		defer inner.Body.Close()
		_ = conn.SetDeadline(time.Time{})
		if inner.URL.Path != "/stream" {
			fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n", len(label)+1, label)
			_ = rw.Flush()
			return
		}
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		for {
			select {
			case chunk := <-p.chunks:
				fmt.Fprintf(rw, "%x\r\n%s\r\n", len(chunk), chunk)
				if rw.Flush() != nil {
					return
				}
			case <-done:
				return
			}
		}
	}))
	t.Cleanup(func() {
		close(done)
		p.server.Close()
		wg.Wait()
	})
	return p
}

func us5DaemonCall(t *testing.T, client *http.Client, d store.DaemonDiscovery, method, path string, body any, wantStatus int) struct {
	OK    bool             `json:"ok"`
	Data  json.RawMessage  `json:"data"`
	Error *store.ErrorInfo `json:"error"`
} {
	t.Helper()
	var input io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		us5Must(t, err)
		input = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, "http://"+d.Listen+path, input)
	us5Must(t, err)
	req.Header.Set("Authorization", "Bearer "+d.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	us5Must(t, err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	us5Must(t, err)
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s returned HTTP %d, want %d: %s", method, path, resp.StatusCode, wantStatus, out)
	}
	var reply struct {
		OK    bool             `json:"ok"`
		Data  json.RawMessage  `json:"data"`
		Error *store.ErrorInfo `json:"error"`
	}
	us5Must(t, json.Unmarshal(out, &reply))
	return reply
}

func us5ConnectRingEcho(t *testing.T, port uint16, targetHost string, wantSuccess bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	us5Must(t, err)
	defer c.Close()
	us5Must(t, c.SetDeadline(time.Now().Add(4*time.Second)))
	_, err = fmt.Fprintf(c, "CONNECT %s:22 HTTP/1.1\r\nHost: %s:22\r\n\r\n", targetHost, targetHost)
	us5Must(t, err)
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if !wantSuccess {
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				_, _ = io.WriteString(c, "ping")
				var buf [4]byte
				if _, readErr := io.ReadFull(reader, buf[:]); readErr == nil && string(buf[:]) == "ping" {
					t.Fatalf("expected Ring bridge denial on port %d -> %s, but echo succeeded", port, targetHost)
				}
			}
		}
		return
	}
	if err != nil {
		t.Fatalf("CONNECT via port %d -> %s failed: %v", port, targetHost, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT via port %d -> %s returned HTTP %d, want 200", port, targetHost, resp.StatusCode)
	}
	_, err = io.WriteString(c, "ring")
	us5Must(t, err)
	var buf [4]byte
	_, err = io.ReadFull(reader, buf[:])
	us5Must(t, err)
	if string(buf[:]) != "ring" {
		t.Fatalf("ring bridge echo mismatch: got %q, want %q", string(buf[:]), "ring")
	}
}

func us5Eventually(t *testing.T, label string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", label)
}

func testUS5ControlledRestartAndRollback(t *testing.T) {
	mihomo := us5ResolveMihomo()
	if mihomo == "" {
		t.Skip("official Mihomo binary unavailable (set HOOPA_MIHOMO_BIN)")
	}
	versionOut, err := exec.Command(mihomo, "-v").CombinedOutput()
	us5Must(t, err)
	t.Logf("platform=%s/%s mihomo=%s", runtime.GOOS, runtime.GOARCH, strings.TrimSpace(strings.Split(string(versionOut), "\n")[0]))

	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	us5Must(t, err)
	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	us5Must(t, err)
	t.Cleanup(func() { _ = cfgRoot.Close() })
	cacheRoot, err := store.OpenRoot(paths.CacheDir, true)
	us5Must(t, err)
	t.Cleanup(func() { _ = cacheRoot.Close() })
	stateRoot, err := store.OpenRoot(paths.StateDir, true)
	us5Must(t, err)
	t.Cleanup(func() { _ = stateRoot.Close() })

	ringStore, err := store.InitializeRingState(stateRoot)
	us5Must(t, err)
	us5Must(t, ringStore.Close())

	ports := us5FreePorts(t, 6)
	cfg := store.DefaultConfig()
	cfg.Core.Binary = mihomo
	cfg.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", ports[0])
	cfg.Daemon.Listen = fmt.Sprintf("127.0.0.1:%d", ports[1])
	us5Must(t, store.WriteConfig(cfgRoot, cfg))

	dailyPort, privatePort, streamPort, extraPort := ports[2], ports[3], ports[4], ports[5]
	upstreamFirst := us5NewStreamProxy(t, "first-upstream")
	upstreamSecond := us5NewStreamProxy(t, "second-upstream")

	// Stage subscription source & verified cache for offline compilation.
	subCfgDir, err := cfgRoot.MkdirAll("subscriptions")
	us5Must(t, err)
	_ = subCfgDir.Close()
	subCacheDir, err := cacheRoot.MkdirAll("subscriptions")
	us5Must(t, err)
	_ = subCacheDir.Close()
	subSrcYAML, err := yaml.Marshal(sub.SubscriptionSource{
		SchemaVersion: "v1", Name: "fixture", SourceType: "file",
		SourcePath: filepath.Join(home, "fixture-source.yaml"), Fetch: store.FetchConfig{Mode: "direct"},
	})
	us5Must(t, err)
	us5Must(t, cfgRoot.WriteFileAtomic("subscriptions/fixture.yaml", subSrcYAML, store.PrivateFileMode))

	firstAddr := upstreamFirst.server.Listener.Addr().(*net.TCPAddr)
	secondAddr := upstreamSecond.server.Listener.Addr().(*net.TCPAddr)
	rawProxies, err := yaml.Marshal(map[string]any{
		"proxies": []map[string]any{
			{"name": "first", "type": "http", "server": firstAddr.IP.String(), "port": firstAddr.Port},
			{"name": "second", "type": "http", "server": secondAddr.IP.String(), "port": secondAddr.Port},
		},
	})
	us5Must(t, err)
	rawDigest := store.SHA256Hex(rawProxies)
	us5Must(t, cacheRoot.WriteFileAtomic("subscriptions/fixture."+rawDigest+".raw.yaml", rawProxies, store.PrivateFileMode))
	now := time.Now().UTC()
	us5Must(t, cacheRoot.WriteJSONAtomic("subscriptions/fixture.meta.json", sub.SubscriptionCacheMeta{
		Name: "fixture", HasValidCache: true, LastValidAt: &now, LastValidSHA256: rawDigest,
		NodeCount: 2, LastAttemptAt: &now, LastStatus: "ok",
	}))

	// Configure Ring v2 and GeoData-backed routing so static GeoData digest
	// changes deterministically trigger a controlled Mihomo restart on both
	// Linux and Darwin.
	us5Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\nnode:\n  magic_dns_suffix: lab.ts.net\n"), store.PrivateFileMode))
	us5Must(t, cfgRoot.WriteFileAtomic("routing.yaml", []byte("schema_version: v1\nblacklist:\n  - {type: geosite, value: cn}\n"), store.PrivateFileMode))
	geoDir, err := cacheRoot.MkdirAll("geodata")
	us5Must(t, err)
	t.Cleanup(func() { _ = geoDir.Close() })
	writeGeoSite := func(domain string) {
		t.Helper()
		us5Must(t, geoDir.WriteFileAtomic("geosite.dat", us5GeoSiteBytes(domain), store.PrivateFileMode))
	}
	writeGeoSite("v1.geo.invalid")

	writeRoutes := func(routes ...route.Route) {
		t.Helper()
		raw, err := yaml.Marshal(route.File{SchemaVersion: "v1", Routes: routes})
		us5Must(t, err)
		us5Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, raw, store.PrivateFileMode))
	}
	dailyRoute := route.Route{
		Name: "daily", Type: route.RuleRouted, ListenHost: "127.0.0.1", ListenPort: dailyPort,
		Subscriptions: []string{"fixture"}, Filter: route.Filter{Nodes: []string{"fixture::first", "fixture::second"}},
		Ring: "auto", RingDomains: []string{"db.corp.internal"},
	}
	privateRoute := route.Route{
		Name: "private", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: privatePort, Target: "ring",
	}
	streamRoute := route.Route{
		Name: "stream", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: streamPort,
		Subscriptions: []string{"fixture"}, Filter: route.Filter{Nodes: []string{"fixture::first"}},
	}
	extraRoute := route.Route{
		Name: "extra", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: extraPort,
		Subscriptions: []string{"fixture"}, Filter: route.Filter{Nodes: []string{"fixture::second"}},
	}
	writeRoutes(dailyRoute, privateRoute, streamRoute)

	var startCount, reloadCount atomic.Int64
	daemonCtx, stopDaemon := context.WithCancel(context.Background())
	daemonDone := make(chan error, 1)
	go func() {
		daemonDone <- Run(daemonCtx, paths, Options{
			beforeLaunch: func(context.Context) { startCount.Add(1) },
			reload: func(ctx context.Context, client *core.Client, payload []byte) (core.MutationResult, error) {
				reloadCount.Add(1)
				return client.Reload(ctx, payload)
			},
		})
	}()
	t.Cleanup(func() {
		stopDaemon()
		if daemonDone != nil {
			select {
			case runErr := <-daemonDone:
				if runErr != nil {
					t.Errorf("daemon exit: %v", runErr)
				}
			case <-time.After(15 * time.Second):
				t.Error("daemon did not shut down in cleanup")
			}
		}
		// Ensure any leftover managed Mihomo is stopped and mihomo-home is removable.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if rec, err := core.ReadRuntime(stateRoot); err == nil && rec != nil {
			if h, err := core.OpenManagedProcess(cleanupCtx, *rec); err == nil {
				_ = core.StopManaged(cleanupCtx, h, nil)
				_ = h.Close()
			}
			_, _ = core.WaitLogSinkDrained(cleanupCtx, stateRoot)
		}
		if homeDir, err := stateRoot.OpenDir(core.HomeDir); err == nil {
			_ = homeDir.SetDirMode(store.PrivateDirMode)
			_ = homeDir.Close()
		}
	})

	var discovery store.DaemonDiscovery
	us5Eventually(t, "daemon discovery", func() bool {
		select {
		case runErr := <-daemonDone:
			t.Fatalf("daemon exited before discovery: %v", runErr)
		default:
		}
		rtRoot, err := paths.OpenRuntime(false)
		if err != nil {
			return false
		}
		defer rtRoot.Close()
		d, err := store.ReadDaemonDiscovery(rtRoot)
		if err != nil {
			return false
		}
		discovery = d
		return true
	})

	httpClient := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 20 * time.Second}
	readRuntime := func() *core.CoreRuntimeState {
		t.Helper()
		rec, err := core.ReadRuntime(stateRoot)
		us5Must(t, err)
		if rec == nil {
			t.Fatal("expected live core.json runtime record")
		}
		return rec
	}
	readState := func() store.RuntimeState {
		t.Helper()
		st, err := store.ReadRuntimeState(stateRoot, paths.ConfigDir)
		us5Must(t, err)
		return st
	}
	verifyHealthyCore := func(rec *core.CoreRuntimeState, expectedPorts ...uint16) {
		t.Helper()
		h, err := core.OpenManagedProcess(t.Context(), *rec)
		us5Must(t, err)
		us5Must(t, h.Close())
		secret, err := store.ReadCoreSecret(stateRoot)
		us5Must(t, err)
		ver, err := core.WaitController(t.Context(), *rec, secret, nil)
		us5Must(t, err)
		if strings.TrimSpace(ver) == "" {
			t.Fatal("controller /version returned empty version")
		}
		for _, port := range expectedPorts {
			owned, err := ownsListener(t.Context(), rec, store.Endpoint{Protocol: "tcp", Host: "127.0.0.1", Port: port})
			us5Must(t, err)
			if !owned {
				t.Fatalf("core PID %d does not own listener 127.0.0.1:%d", rec.PID, port)
			}
		}
	}

	// 1. Initial verified apply with Ring bridge binding.
	firstReply := us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v1/apply", map[string]bool{"dry_run": false}, http.StatusOK)
	var firstApply applyResult
	us5Must(t, json.Unmarshal(firstReply.Data, &firstApply))
	if firstApply.Starts != 1 || firstApply.Reloads != 1 || firstApply.Action != "applied" {
		t.Fatalf("initial apply unexpected result: %+v", firstApply)
	}
	rec1 := readRuntime()
	verifyHealthyCore(rec1, dailyPort, privatePort, streamPort)

	// Confirm persisted snapshot retains reject placeholder and zero bridge secrets.
	snap1, err := store.ReadSnapshot(stateRoot, firstApply.SnapshotID)
	us5Must(t, err)
	if !bytes.Contains(snap1.YAML, []byte("type: reject")) || bytes.Contains(snap1.YAML, []byte("password:")) {
		t.Fatal("persisted snapshot leaked bridge binding or dropped reject placeholder")
	}

	// Find the live Ring publication bridge for this daemon.
	var pub *ringPublication
	ringPublications.Range(func(k, v any) bool {
		if k.(*Server).paths.StateDir == paths.StateDir {
			pub = v.(*ringPublication)
			return false
		}
		return true
	})
	if pub == nil {
		t.Fatal("missing live ringPublication after initial Ring apply")
	}
	bridgeBinding := pub.bridge.Binding()

	var bridgeAllowed atomic.Bool
	bridgeAllowed.Store(true)
	echoDial := func(_ context.Context, host string, port uint16, _ string) (net.Conn, error) {
		if !bridgeAllowed.Load() {
			return nil, errors.New("policy denied")
		}
		if host != "build.lab.ts.net" || port != 22 {
			return nil, fmt.Errorf("unexpected target %s:%d", host, port)
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}
	pub.bridge.SetDial(echoDial)
	us5ConnectRingEcho(t, dailyPort, "build.lab.ts.net", true)
	us5ConnectRingEcho(t, privatePort, "build.lab.ts.net", true)

	// Idempotent apply must perform 0 starts and 0 reloads.
	noopReply := us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v1/apply", map[string]bool{"dry_run": false}, http.StatusOK)
	var noopApply applyResult
	us5Must(t, json.Unmarshal(noopReply.Data, &noopApply))
	if noopApply.Action != "noop" || noopApply.Starts != 0 || noopApply.Reloads != 0 || readRuntime().PID != rec1.PID {
		t.Fatalf("idempotent apply disturbed core: %+v", noopApply)
	}

	// 2. Static topology change (new GeoData digest + added listener) triggers
	// a controlled Mihomo restart and updates managed process identity cleanly.
	writeGeoSite("v2.geo.invalid")
	writeRoutes(dailyRoute, privateRoute, streamRoute, extraRoute)
	restartReply := us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v1/apply", map[string]bool{"dry_run": false}, http.StatusOK)
	var restartApply applyResult
	us5Must(t, json.Unmarshal(restartReply.Data, &restartApply))
	if restartApply.Action != "applied" || restartApply.Starts != 1 {
		t.Fatalf("static topology change did not perform controlled restart: %+v", restartApply)
	}
	rec2 := readRuntime()
	if rec2.PID == rec1.PID || rec2.ProcessIdentity == rec1.ProcessIdentity {
		t.Fatalf("controlled restart kept stale process identity: old=%+v new=%+v", rec1.ProcessIdentity, rec2.ProcessIdentity)
	}
	if h, err := core.OpenManagedProcess(t.Context(), *rec1); !core.IsStaleProcess(err) {
		if h != nil {
			_ = h.Close()
		}
		t.Fatalf("previous core PID %d still alive after controlled restart: %v", rec1.PID, err)
	}
	verifyHealthyCore(rec2, dailyPort, privatePort, streamPort, extraPort)
	if pub.bridge.Binding() != bridgeBinding {
		t.Fatal("controlled restart rotated stable TLS bridge identity")
	}
	us5ConnectRingEcho(t, dailyPort, "build.lab.ts.net", true)
	us5ConnectRingEcho(t, privatePort, "build.lab.ts.net", true)

	lkgSnapshotID := restartApply.SnapshotID

	// 3. Failed static topology candidate triggers automatic verified LKG
	// rollback: failed candidate is terminated/reaped, listener release is
	// confirmed, LKG is restarted and verified healthy via /version and listeners.
	foreign, err := net.Listen("tcp4", "127.0.0.1:0")
	us5Must(t, err)
	defer foreign.Close()
	occupiedPort := uint16(foreign.Addr().(*net.TCPAddr).Port)
	conflictRoute := route.Route{
		Name: "conflict", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: occupiedPort,
		Subscriptions: []string{"fixture"}, Filter: route.Filter{Nodes: []string{"fixture::first"}},
	}
	writeGeoSite("v3.geo.invalid")
	writeRoutes(dailyRoute, privateRoute, streamRoute, extraRoute, conflictRoute)

	startsBeforeRollback := startCount.Load()
	rbReply := us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v1/apply", map[string]bool{"dry_run": false}, http.StatusInternalServerError)
	if rbReply.Error == nil || rbReply.Error.Code != "apply_rolled_back" || rbReply.Error.ExitCode != 7 {
		t.Fatalf("expected apply_rolled_back (exit 7), got %+v", rbReply.Error)
	}
	if startCount.Load() < startsBeforeRollback+2 {
		t.Fatalf("expected candidate start + LKG restart (>=2 starts), got delta %d", startCount.Load()-startsBeforeRollback)
	}

	lastReply := us5DaemonCall(t, httpClient, discovery, http.MethodGet, "/v1/apply/last", nil, http.StatusOK)
	var lastBody struct {
		HasRecord bool                  `json:"has_record"`
		Record    store.ApplyLastRecord `json:"record"`
	}
	us5Must(t, json.Unmarshal(lastReply.Data, &lastBody))
	if !lastBody.HasRecord || lastBody.Record.Outcome != "rolled_back" || lastBody.Record.SnapshotID != lkgSnapshotID {
		t.Fatalf("unexpected rollback receipt: %+v", lastBody)
	}
	stAfterRB := readState()
	if stAfterRB.ActiveSnapshotID != lkgSnapshotID || stAfterRB.LKGSnapshotID != lkgSnapshotID || stAfterRB.CoreHealth != "healthy" {
		t.Fatalf("LKG state not restored cleanly: %+v", stAfterRB)
	}
	rec3 := readRuntime()
	if rec3.PID == rec2.PID {
		t.Fatalf("LKG rollback unexpectedly kept pre-candidate PID %d", rec2.PID)
	}
	if h, err := core.OpenManagedProcess(t.Context(), *rec2); !core.IsStaleProcess(err) {
		if h != nil {
			_ = h.Close()
		}
		t.Fatalf("pre-rollback core PID %d still alive: %v", rec2.PID, err)
	}
	verifyHealthyCore(rec3, dailyPort, privatePort, streamPort, extraPort)
	if owned, err := ownsListener(t.Context(), rec3, store.Endpoint{Protocol: "tcp", Host: "127.0.0.1", Port: occupiedPort}); err != nil || owned {
		t.Fatalf("LKG core unexpectedly owns conflicted port %d (owned=%v err=%v)", occupiedPort, owned, err)
	}
	if busy, err := platform.TCPListenConflictContext(t.Context(), foreign.Addr().(*net.TCPAddr).AddrPort()); err != nil || !busy {
		t.Fatalf("foreign listener was disturbed during rollback (busy=%v err=%v)", busy, err)
	}
	coreStatusReply := us5DaemonCall(t, httpClient, discovery, http.MethodGet, "/v1/core/status", nil, http.StatusOK)
	var coreStatus coreStatusResult
	us5Must(t, json.Unmarshal(coreStatusReply.Data, &coreStatus))
	if coreStatus.State != "healthy" || !coreStatus.ControllerVerifiedByPID || coreStatus.ActiveSnapshotID == nil || *coreStatus.ActiveSnapshotID != lkgSnapshotID || len(coreStatus.Listeners) != 4 {
		t.Fatalf("unexpected core status after LKG rollback: %+v", coreStatus)
	}
	us5ConnectRingEcho(t, dailyPort, "build.lab.ts.net", true)
	us5ConnectRingEcho(t, privatePort, "build.lab.ts.net", true)

	// Restore config files to match LKG.
	writeGeoSite("v2.geo.invalid")
	writeRoutes(dailyRoute, privateRoute, streamRoute, extraRoute)

	// 4. Ring capability & policy transitions execute with 0 Mihomo restarts
	// AND 0 Mihomo reloads while preserving PID, generation, and unrelated streams.
	streamCtx, cancelStream := context.WithCancel(t.Context())
	defer cancelStream()
	go func() {
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for i := 1; ; i++ {
			select {
			case <-streamCtx.Done():
				return
			case <-tick.C:
			}
			select {
			case <-streamCtx.Done():
				return
			case upstreamFirst.chunks <- fmt.Sprintf("%d\n", i):
			}
		}
	}()
	streamProxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", streamPort))
	us5Must(t, err)
	streamClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(streamProxyURL), DisableKeepAlives: true}}
	streamReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet, "http://stream.fixture.invalid/stream", nil)
	us5Must(t, err)
	streamResp, err := streamClient.Do(streamReq)
	us5Must(t, err)
	defer streamResp.Body.Close()
	var frameCount atomic.Int64
	streamEnded := make(chan struct{})
	go func() {
		defer close(streamEnded)
		scanner := bufio.NewScanner(streamResp.Body)
		for scanner.Scan() {
			var n int64
			if _, scanErr := fmt.Sscan(scanner.Text(), &n); scanErr != nil || n != frameCount.Add(1) {
				t.Errorf("unrelated stream frame discontinuity: got %q after %d", scanner.Text(), frameCount.Load()-1)
				return
			}
		}
	}()
	us5Eventually(t, "unrelated stream frames", func() bool { return frameCount.Load() >= 2 })

	basePID := rec3.PID
	baseIdentity := rec3.ProcessIdentity
	baseState := readState()
	baseStarts := startCount.Load()
	baseReloads := reloadCount.Load()

	// Exercise authenticated /v2/ring/* transitions + bridge policy toggle/revoke.
	us5DaemonCall(t, httpClient, discovery, http.MethodGet, "/v2/ring/status", nil, http.StatusOK)
	lockdownReply := us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v2/ring/lockdown", map[string]any{
		"request_id": "11111111111111111111111111111111",
	}, http.StatusOK)
	var ringStateAfterLockdown struct {
		Status struct {
			AuthGeneration uint64 `json:"auth_generation"`
			Lockdown       bool   `json:"lockdown"`
		} `json:"status"`
	}
	us5Must(t, json.Unmarshal(lockdownReply.Data, &ringStateAfterLockdown))
	if !ringStateAfterLockdown.Status.Lockdown {
		t.Fatalf("expected lockdown active after POST /v2/ring/lockdown: %s", lockdownReply.Data)
	}
	bridgeAllowed.Store(false)
	pub.bridge.RevokeAll()
	us5ConnectRingEcho(t, dailyPort, "build.lab.ts.net", false)
	us5ConnectRingEcho(t, privatePort, "build.lab.ts.net", false)

	us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v2/ring/unlock", map[string]any{
		"request_id":               "22222222222222222222222222222222",
		"expected_auth_generation": ringStateAfterLockdown.Status.AuthGeneration,
	}, http.StatusOK)
	us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v2/ring/down", map[string]any{
		"request_id": "33333333333333333333333333333333",
	}, http.StatusOK)
	us5DaemonCall(t, httpClient, discovery, http.MethodPut, "/v2/ring/capabilities", map[string]any{
		"request_id": "44444444444444444444444444444444",
		"capability": "outbound",
		"enabled":    false,
	}, http.StatusOK)
	us5DaemonCall(t, httpClient, discovery, http.MethodPut, "/v2/ring/mode", map[string]any{
		"request_id":               "55555555555555555555555555555555",
		"expected_auth_generation": 0,
		"capabilities":             map[string]bool{"outbound": false, "inbound": false, "relay": false},
	}, http.StatusOK)

	bridgeAllowed.Store(true)
	pub.bridge.SetDial(echoDial)
	us5ConnectRingEcho(t, dailyPort, "build.lab.ts.net", true)
	us5ConnectRingEcho(t, privatePort, "build.lab.ts.net", true)

	afterState := readState()
	afterRec := readRuntime()
	if startCount.Load() != baseStarts {
		t.Fatalf("Ring transitions triggered %d Mihomo restarts, want 0", startCount.Load()-baseStarts)
	}
	if reloadCount.Load() != baseReloads {
		t.Fatalf("Ring transitions triggered %d Mihomo reloads, want 0", reloadCount.Load()-baseReloads)
	}
	if afterRec.PID != basePID || afterRec.ProcessIdentity != baseIdentity {
		t.Fatalf("Ring transitions altered Mihomo identity: before=%+v after=%+v", baseIdentity, afterRec.ProcessIdentity)
	}
	if afterState.Generation != baseState.Generation || afterState.ActiveSnapshotID != baseState.ActiveSnapshotID {
		t.Fatalf("Ring transitions altered publication generation: before=%d/%s after=%d/%s",
			baseState.Generation, baseState.ActiveSnapshotID, afterState.Generation, afterState.ActiveSnapshotID)
	}
	if pub.bridge.Binding() != bridgeBinding {
		t.Fatal("Ring transitions altered TLS bridge identity")
	}

	framesBeforeCheck := frameCount.Load()
	us5Eventually(t, "unrelated stream continues after Ring transitions", func() bool { return frameCount.Load() > framesBeforeCheck+1 })
	select {
	case <-streamEnded:
		t.Fatal("unrelated stream terminated during Ring transitions")
	default:
	}
	cancelStream()
	_ = streamResp.Body.Close()

	// 5. Clean stop with --with-core terminates Mihomo and clears core.json.
	us5DaemonCall(t, httpClient, discovery, http.MethodPost, "/v1/daemon/stop", map[string]bool{"with_core": true}, http.StatusOK)
	select {
	case runErr := <-daemonDone:
		daemonDone = nil
		us5Must(t, runErr)
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not exit after /v1/daemon/stop")
	}
	if h, err := core.OpenManagedProcess(t.Context(), *afterRec); !core.IsStaleProcess(err) {
		if h != nil {
			_ = h.Close()
		}
		t.Fatalf("core PID %d survived daemon stop --with-core: %v", afterRec.PID, err)
	}
	if _, err := stateRoot.ReadFile(core.RuntimeFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected core.json removed after --with-core stop, got %v", err)
	}
}

func us5SpawnWaitChild(t *testing.T, script string) (*exec.Cmd, platform.ProcessIdentity, *platform.ProcessHandle, <-chan error) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	stdin, err := cmd.StdinPipe()
	us5Must(t, err)
	t.Cleanup(func() { _ = stdin.Close() })
	stdout, err := cmd.StdoutPipe()
	us5Must(t, err)
	us5Must(t, cmd.Start())

	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(line)
	}()
	select {
	case line := <-ready:
		if line != "ready" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("unexpected child readiness marker %q", line)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("child subprocess did not signal readiness")
	}

	boot, err := platform.BootID()
	us5Must(t, err)
	start, err := platform.ProcessStarttime(cmd.Process.Pid)
	us5Must(t, err)
	dev, ino, err := platform.ProcessExeIdentity(cmd.Process.Pid)
	us5Must(t, err)
	id := platform.NativeProcessIdentity(cmd.Process.Pid, os.Geteuid(), boot, start, dev, ino)
	handle, err := platform.OpenChildProcessHandle(cmd.Process, id)
	us5Must(t, err)

	// Mirror core.reapCoreChild: close handle immediately upon exit, then reap
	// with cmd.Wait() and deliver exact exit status once on exitCh.
	exitCh := make(chan error, 1)
	go func() {
		_ = handle.Wait(context.Background())
		_ = handle.Close()
		exitCh <- cmd.Wait()
		close(exitCh)
	}()
	return cmd, id, handle, exitCh
}

func testUS5ChildHandleAndAdoptionParity(t *testing.T) {
	t.Run("open_managed_process_rejects_invalid_and_foreign_platform_immediately", func(t *testing.T) {
		foreignPlatform := "darwin"
		if runtime.GOOS == "darwin" {
			foreignPlatform = "linux"
		}
		for _, tc := range []struct {
			name string
			id   platform.ProcessIdentity
		}{
			{"zero_identity", platform.ProcessIdentity{}},
			{"foreign_platform", platform.ProcessIdentity{Platform: foreignPlatform, UID: os.Geteuid(), ExeIno: 1}},
			{"missing_exe_ino", platform.NativeProcessIdentity(os.Getpid(), os.Geteuid(), "boot", 1, 1, 0)},
		} {
			start := time.Now()
			h, err := core.OpenManagedProcess(t.Context(), core.CoreRuntimeState{ProcessIdentity: tc.id})
			elapsed := time.Since(start)
			if h != nil {
				_ = h.Close()
			}
			if !core.IsStaleProcess(err) {
				t.Fatalf("%s: got err=%v, want stale/identity error", tc.name, err)
			}
			if elapsed > 200*time.Millisecond {
				t.Fatalf("%s: took %v, expected immediate rejection", tc.name, elapsed)
			}
		}

		boot, err := platform.BootID()
		us5Must(t, err)
		start, err := platform.ProcessStarttime(os.Getpid())
		us5Must(t, err)
		dev, ino, err := platform.ProcessExeIdentity(os.Getpid())
		us5Must(t, err)
		selfID := platform.NativeProcessIdentity(os.Getpid(), os.Geteuid(), boot, start, dev, ino)
		h, err := core.OpenManagedProcess(t.Context(), core.CoreRuntimeState{ProcessIdentity: selfID})
		us5Must(t, err)
		us5Must(t, h.Close())
	})

	t.Run("stop_and_drain_reaps_tracked_direct_child_and_clears_ring_owner", func(t *testing.T) {
		stateRoot, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
		us5Must(t, err)
		defer stateRoot.Close()

		s := &Server{state: stateRoot}
		s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(context.Background())
		defer s.shutdown.preflightCancel()
		s.shutdown.stopDone = make(chan struct{})
		defer close(s.shutdown.stopDone)

		_, id, handle, exitCh := us5SpawnWaitChild(t, `echo ready; while read _; do :; done`)
		tracked := s.trackCoreChild(id, handle, exitCh)

		if got := s.loadCoreChild(id); got != tracked {
			t.Fatal("loadCoreChild did not find tracked direct child")
		}
		wrongID := id
		wrongID.PID++
		if got := s.loadCoreChild(wrongID); got != nil {
			t.Fatal("loadCoreChild matched wrong PID")
		}

		// Record a synthetic Ring publication owner to verify stopAndDrain clears it.
		pub := new(ringPublication)
		ringPublications.Store(s, pub)
		defer ringPublications.Delete(s)
		rt := &core.CoreRuntimeState{ProcessIdentity: id}
		s.recordRingOwner(rt, true)
		if !s.ringPublished(rt) {
			t.Fatal("expected ringPublished=true before stopAndDrain")
		}

		work := &activation{runtime: rt, controllerConfirmed: true}
		us5Must(t, s.stopAndDrain(t.Context(), work))

		if work.runtime != nil || work.controllerConfirmed {
			t.Fatalf("stopAndDrain left stale runtime state: %+v", work)
		}
		if s.ringPublished(rt) {
			t.Fatal("stopAndDrain did not clear Ring bridge owner")
		}
		select {
		case <-tracked.exited:
		default:
			t.Fatal("tracked child exit channel not closed after stopAndDrain")
		}
		if s.loadCoreChild(id) != nil {
			t.Fatal("tracked child entry leaked after stopAndDrain")
		}
		if h, err := core.OpenManagedProcess(t.Context(), *rt); !core.IsStaleProcess(err) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatalf("stopped child still visible as live process: %v", err)
		}
	})

	t.Run("stop_managed_child_escalates_sigkill_and_handles_reaper_ebadf_race", func(t *testing.T) {
		// 1. Pre-closed exited channel succeeds immediately without touching handle.
		alreadyClosed := make(chan struct{})
		close(alreadyClosed)
		us5Must(t, core.StopManagedChild(t.Context(), nil, alreadyClosed, nil))

		// 2. Closed handle racing with reaper closing exited channel must not fail
		// with EBADF.
		boot, err := platform.BootID()
		us5Must(t, err)
		start, err := platform.ProcessStarttime(os.Getpid())
		us5Must(t, err)
		dev, ino, err := platform.ProcessExeIdentity(os.Getpid())
		us5Must(t, err)
		selfID := platform.NativeProcessIdentity(os.Getpid(), os.Geteuid(), boot, start, dev, ino)
		closedHandle, err := platform.OpenProcessHandle(selfID)
		us5Must(t, err)
		us5Must(t, closedHandle.Close())
		racedExited := make(chan struct{})
		time.AfterFunc(25*time.Millisecond, func() { close(racedExited) })
		us5Must(t, core.StopManagedChild(t.Context(), closedHandle, racedExited, nil))

		// 3. Normal direct child with concurrent reaper handle closure.
		_, idFast, handleFast, exitFast := us5SpawnWaitChild(t, `echo ready; while read _; do :; done`)
		exitedFast := make(chan struct{})
		go func() {
			<-exitFast
			close(exitedFast)
		}()
		us5Must(t, core.StopManagedChild(t.Context(), handleFast, exitedFast, nil))
		if h, err := core.OpenManagedProcess(t.Context(), core.CoreRuntimeState{ProcessIdentity: idFast}); !core.IsStaleProcess(err) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatalf("child still alive after StopManagedChild: %v", err)
		}

		// 4. Process ignoring SIGTERM must be terminated via SIGKILL escalation.
		_, idStubborn, handleStubborn, exitStubborn := us5SpawnWaitChild(t, `trap "" TERM; echo ready; while read _; do :; done`)
		exitedStubborn := make(chan struct{})
		go func() {
			<-exitStubborn
			close(exitedStubborn)
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		us5Must(t, core.StopManagedChild(ctx, handleStubborn, exitedStubborn, nil))
		if h, err := core.OpenManagedProcess(t.Context(), core.CoreRuntimeState{ProcessIdentity: idStubborn}); !core.IsStaleProcess(err) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatalf("SIGTERM-ignoring child survived SIGKILL escalation: %v", err)
		}
	})
}
