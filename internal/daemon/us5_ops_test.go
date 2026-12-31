package daemon

import (
	"bufio"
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
	"slices"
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
	"golang.org/x/sys/unix"
)

const (
	us5DelayPath = "/v1/groups/a/delay"
	us5ProbeURL  = "http://127.0.0.1:1/generate_204?token=fixture-probe-query"
	us5Fast      = "fixture::a-fast"
	us5Slow      = "fixture::b-slow"
	us5OtherSlow = "fixture::c-slow"
)

func TestUS5DailyOperationsAndCancelableDelay(t *testing.T) {
	binary := us1BuildCLI(t)
	for _, scenario := range []struct {
		name string
		run  func(*testing.T, string)
	}{
		{"live_views_guards_and_taint", us5ViewsAndGuards},
		{"delay_validation_and_per_node_timeouts", us5Latency},
		{"deadline_and_ctrl_c", us5DeadlineAndInterrupt},
		{"deadline_includes_config_lock", us5DeadlineIncludesConfigLock},
		{"probe_guards_before_first_write", us5ProbeGuardsBeforeFirstWrite},
		{"dirty_probe_barrier_after_failed_publish", us5DirtyWaves},
		{"parked_waiters_and_shrinking_budget", us5Waiters},
		{"single_attempt_and_pid_replacement", us5Transport},
		{"crash_folding_and_live_pid_retention", us5CrashFolding},
		{"connections_pick_and_watch", us5ConnectionsAndTerminal},
		{"default_route_operations", us5DefaultRouteOperations},
		{"subscription_cache_status_and_removal", us5SubscriptionStatusAndRemoval},
		{"private_node_names_and_last_delay", us5PrivateNodeNamesAndLastDelay},
	} {
		t.Run(scenario.name, func(t *testing.T) { scenario.run(t, binary) })
	}
}

type us5Fixture struct {
	*us1Fixture
	a, b, empty route.Route
	fast, slow  *us5Upstream
}

func us5New(t *testing.T, binary string) *us5Fixture {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	f := &us5Fixture{us1Fixture: us1OpenFixture(t, home, paths, binary)}
	f.fast, f.slow = us5Proxy(t, 6*time.Millisecond, false), us5Proxy(t, 0, true)
	ports := us1Ports(t, 5)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	f.cfg.Probe.URL, f.cfg.Probe.TimeoutMS = us5ProbeURL, 500
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.a = us1Route("a", route.Pinned, "127.0.0.1", ports[2])
	f.b = us1Route("b", route.Pinned, "127.0.0.1", ports[3], us5Fast)
	f.empty = us1Route("empty", route.Pinned, "127.0.0.1", ports[4])
	f.empty.EmptyPolicy = "reject"
	f.empty.Filter.Include = []string{"^no-match$"}
	f.writeRoutes()
	f.cacheProxies("", []map[string]any{
		f.fast.node("a-fast"), f.slow.node("b-slow"), f.slow.node("c-slow"),
	})
	return f
}

func (f *us5Fixture) writeRoutes() { f.routes(f.a, f.b, f.empty) }

type us5Upstream struct {
	server *httptest.Server
	hits   atomic.Int32
	active atomic.Int32
	stall  atomic.Bool
}

func us5Proxy(t *testing.T, latency time.Duration, stall bool) *us5Upstream {
	t.Helper()
	up := &us5Upstream{}
	up.stall.Store(stall)
	var mu sync.Mutex
	sockets := map[net.Conn]bool{}
	closed := false
	up.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		mu.Lock()
		if closed {
			mu.Unlock()
			return
		}
		sockets[conn] = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(sockets, conn)
			mu.Unlock()
		}()
		_ = conn.SetDeadline(time.Now().Add(40 * time.Second))
		fmt.Fprint(stream, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if stream.Flush() != nil {
			return
		}
		inner, err := http.ReadRequest(stream.Reader)
		if err != nil {
			return
		}
		defer inner.Body.Close()
		up.hits.Add(1)
		up.active.Add(1)
		defer up.active.Add(-1)
		if inner.URL.Path == "/stream" {
			fmt.Fprint(stream, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nready\r\n")
			_ = stream.Flush()
		} else if !up.stall.Load() {
			time.Sleep(latency)
			fmt.Fprint(stream, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			_ = stream.Flush()
			return
		}
		_, _ = io.Copy(io.Discard, stream)
	}))
	t.Cleanup(func() {
		mu.Lock()
		closed = true
		for conn := range sockets {
			_ = conn.Close()
		}
		mu.Unlock()
		up.server.Close()
	})
	return up
}

func (up *us5Upstream) node(name string) map[string]any {
	addr := up.server.Listener.Addr().(*net.TCPAddr)
	return map[string]any{"name": name, "type": "http", "server": addr.IP.String(), "port": addr.Port}
}

func (f *us5Fixture) largeGroup(count int, upstream *us5Upstream) []string {
	f.t.Helper()
	proxies := make([]map[string]any, 0, count+1)
	nodes := make([]string, 0, count)
	for i := range count {
		name := fmt.Sprintf("probe-%04d", i)
		proxies = append(proxies, upstream.node(name))
		nodes = append(nodes, "fixture::"+name)
	}
	proxies = append(proxies, f.fast.node("a-fast"))
	f.a.Filter.Nodes = nodes
	f.writeRoutes()
	f.cacheProxies("", proxies)
	return nodes
}

func us5Decode[T any](t *testing.T, reply us1RPC) T {
	t.Helper()
	var data T
	us1Must(t, json.Unmarshal(reply.Data, &data))
	return data
}

func us5Error(t *testing.T, reply us1RPC, code string) *store.ErrorInfo {
	t.Helper()
	if reply.Error == nil || reply.Error.Code != code {
		t.Fatalf("expected %s, got %+v", code, reply)
	}
	return reply.Error
}

func us5RecorderReply(t *testing.T, w *httptest.ResponseRecorder, status int) us1RPC {
	t.Helper()
	if w.Code != status {
		t.Fatalf("request returned HTTP %d, want %d: %s", w.Code, status, w.Body)
	}
	var reply us1RPC
	us1Must(t, json.Unmarshal(w.Body.Bytes(), &reply))
	return reply
}

func us5Await(t *testing.T, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal(message)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *us5Fixture) async(ctx context.Context, method, path string, body any) <-chan us2Response {
	result := make(chan us2Response, 1)
	go func() {
		resp, err := f.request(ctx, method, path, body)
		if err != nil {
			result <- us2Response{err: err}
			return
		}
		defer resp.Body.Close()
		var reply us1RPC
		err = json.NewDecoder(resp.Body).Decode(&reply)
		result <- us2Response{status: resp.StatusCode, reply: reply, err: err}
	}()
	return result
}

func us5Receive(t *testing.T, done <-chan us2Response, status int) us1RPC {
	t.Helper()
	select {
	case got := <-done:
		us1Must(t, got.err)
		if got.status != status {
			t.Fatalf("HTTP %d, want %d: %+v", got.status, status, got.reply)
		}
		return got.reply
	case <-time.After(8 * time.Second):
		t.Fatal("no HTTP response")
		return us1RPC{}
	}
}

func (f *us5Fixture) window() probeWindow {
	f.t.Helper()
	var window probeWindow
	us1Must(f.t, f.state.ReadJSON(probeWindowFile, &window))
	return window
}

func (f *us5Fixture) slots(inFlight, orphaned int) bool {
	var window probeWindow
	return f.state.ReadJSON(probeWindowFile, &window) == nil && window.InFlightSlots == inFlight && window.OrphanedSlots == orphaned
}

func (f *us5Fixture) delay(body map[string]any, status int) us1RPC {
	f.t.Helper()
	return f.api(http.MethodPost, us5DelayPath, body, status)
}

func us5ViewsAndGuards(t *testing.T, binary string) {
	f := us5New(t, binary)
	var ambiguous atomic.Bool
	f.startWithOptions(Options{
		afterWAL: func(ctx context.Context) {
			select {
			case pause := <-f.pause:
				close(pause.entered)
				select {
				case <-pause.resume:
				case <-ctx.Done():
				}
			default:
			}
		},
		putSelector: func(ctx context.Context, client *core.Client, group, node string) (core.MutationResult, error) {
			result, err := client.PutGroup(ctx, group, node)
			if ambiguous.Load() && err == nil {
				return core.MutationResult{WroteAnyByte: result.WroteAnyByte}, io.ErrUnexpectedEOF
			}
			return result, err
		},
	})
	us5Error(t, f.delay(map[string]any{}, 409), "route_unavailable")
	us5Error(t, f.api(http.MethodPost, "/v1/groups/missing/delay", map[string]any{}, 404), "route_not_found")
	us5Error(t, f.api(http.MethodGet, "/v1/connections", nil, 503), "core_stopped")
	first := f.apply(1, 0)
	view := us5Decode[struct {
		Groups []groupView `json:"groups"`
	}](t, f.api(http.MethodGet, "/v1/groups", nil, 200))
	if len(view.Groups) != 3 || view.Groups[0].Now == nil || *view.Groups[0].Now != us5Fast || !view.Groups[0].SelectionSynced ||
		!view.Groups[2].EmptyRejected || view.Groups[2].All == nil || len(view.Groups[2].All) != 0 || *view.Groups[2].Now != "" {
		t.Fatalf("unexpected groups: %+v", view.Groups)
	}
	type nodesResponse struct {
		Nodes         []nodeView `json:"nodes"`
		EmptyRejected bool       `json:"empty_rejected"`
	}
	empty := us5Decode[nodesResponse](t, f.api(http.MethodGet, "/v1/groups/empty/nodes", nil, 200))
	if !empty.EmptyRejected || empty.Nodes == nil || len(empty.Nodes) != 0 {
		t.Fatalf("unexpected empty route view: %+v", empty)
	}
	us5Error(t, f.api(http.MethodPost, "/v1/groups/empty/delay", map[string]any{}, 409), "route_unavailable")
	filtered := us5Decode[nodesResponse](t, f.cliJSON(0, "nodes", "a", "--q", "SLOW", "--regex", "c-slow$"))
	if len(filtered.Nodes) != 1 || filtered.Nodes[0].Index != 3 || filtered.Nodes[0].Name != us5OtherSlow {
		t.Fatalf("filtered nodes lost original indices: %+v", filtered)
	}

	f.a.NoProxy = []string{"variant.invalid"}
	f.writeRoutes()
	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	f.pause <- us1Pause{entered: entered, resume: release}
	next := f.async(context.Background(), http.MethodPost, "/v1/apply", map[string]any{})
	us2Await(t, entered)
	for _, path := range []string{"/v1/groups", "/v1/groups/a/nodes"} {
		us5Error(t, f.api(http.MethodGet, path, nil, 409), "route_unavailable")
	}
	resume()
	second := us5Decode[applyResult](t, us5Receive(t, next, 200))
	f.a.NoProxy = nil
	f.writeRoutes()
	third := f.apply(0, 0)
	if first.SnapshotID == second.SnapshotID || third.SnapshotID != first.SnapshotID || third.Generation <= first.Generation {
		t.Fatalf("fixture did not publish A, B, A: %+v %+v %+v", first, second, third)
	}
	f.delay(map[string]any{"nodes": []string{us5Fast}}, 200)
	f.delay(map[string]any{"nodes": []string{us5Fast}, "snapshot_id": first.SnapshotID}, 200)
	stale := map[string]any{"nodes": []string{us5Fast}, "generation": first.Generation, "snapshot_id": first.SnapshotID}
	us5Error(t, f.delay(stale, 409), "generation_conflict")
	us5Error(t, f.api(http.MethodPut, "/v1/groups/a/select", map[string]any{"node": us5Slow, "generation": first.Generation}, 409), "generation_conflict")
	f.api(http.MethodPut, "/v1/groups/a/select", map[string]any{"node": us5Slow, "snapshot_id": first.SnapshotID}, 200)
	f.api(http.MethodPut, "/v1/groups/a/select", map[string]any{"node": us5Fast}, 200)
	before, err := f.state.ReadFile(store.ApplyLastFile)
	us1Must(t, err)
	ambiguous.Store(true)
	tainted := f.api(http.MethodPut, "/v1/groups/a/select", map[string]any{"node": us5Slow}, 409)
	info := us5Error(t, tainted, "route_unavailable")
	if info.Details["disk_replaced"] != false || info.Details["selection_synced"] != false || info.Details["reason"] != "selector_write_unconfirmed" {
		t.Fatalf("ambiguous select lost error transparency: %+v", info)
	}
	taint, err := route.ReadSelectorTaint(f.state)
	us1Must(t, err)
	if taint == nil || taint.CoreIdentity != f.record().CoreIdentity || !slices.Equal(taint.TaintedGroups, []string{"hoopa-route::a"}) {
		t.Fatalf("unexpected selector taint: %+v", taint)
	}
	if out := f.cliJSON(0, "groups"); !bytes.Contains(out.Data, []byte(`"selection_synced":false`)) {
		t.Fatalf("groups reported the tainted route as synchronized: %s", out.Data)
	}
	us5Error(t, f.delay(map[string]any{}, 409), "route_unavailable")
	after, err := f.state.ReadFile(store.ApplyLastFile)
	us1Must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("select overwrote the apply receipt")
	}
}

func us5Latency(t *testing.T, binary string) {
	f := us5New(t, binary)
	f.start()
	f.apply(1, 0)
	fast := us5Decode[delayResult](t, f.delay(map[string]any{"nodes": []string{us5Fast, us5Fast}, "concurrency": 32}, 200))
	if len(fast.Results) != 1 || !fast.Results[0].Reachable || fast.Results[0].DelayMS == nil || fast.Results[0].Error != "" ||
		fast.URL != "http://127.0.0.1:1/generate_204" || fast.Canceled || fast.TimeoutMS != 500 {
		t.Fatalf("unexpected reachable result: %+v", fast)
	}
	if ms := *fast.Results[0].DelayMS; ms < 5 || ms > 10 {
		t.Fatalf("6 ms local probe measured %d ms", ms)
	}
	for _, nodes := range [][]string{{us5Slow}, {us5Slow, us5Fast}, {us5OtherSlow, us5Slow}, {}} {
		result := us5Decode[delayResult](t, f.delay(map[string]any{"nodes": nodes, "timeout_ms": 500}, 200))
		if len(nodes) == 0 {
			nodes = []string{us5Fast, us5Slow, us5OtherSlow}
		}
		if len(result.Results) != len(nodes) || result.Canceled {
			t.Fatalf("invalid delay results: %+v", result)
		}
		for i, node := range nodes {
			row := result.Results[i]
			if row.Node != node || row.Reachable != (node == us5Fast) ||
				(node != us5Fast && (row.DelayMS != nil || row.Error != "timeout")) {
				t.Fatalf("invalid delay result for %s: %+v", node, row)
			}
		}
	}
	f.cliJSON(0, "delay", "a", "2", "--timeout", "500")
	password := "fixture-userinfo-secret"
	for _, input := range []map[string]any{
		{"timeout_ms": 499}, {"timeout_ms": 30001}, {"timeout_ms": 0}, {"concurrency": 0}, {"concurrency": 33},
		{"nodes": []string{"not-a-candidate"}}, {"bad_field": 1}, {"url": "http://fixture:" + password + "@127.0.0.1:1/"},
		{"url": strings.Repeat("x", 1<<20)},
	} {
		info := us5Error(t, f.delay(input, 400), "invalid_request")
		if strings.Contains(info.Message, password) || strings.Contains(info.Message, "fixture-probe-query") {
			t.Fatal("a probe error exposed the URL secret")
		}
	}
	f.largeGroup(1025, f.fast)
	f.apply(0, 1)
	hits := f.fast.hits.Load()
	us5Error(t, f.delay(map[string]any{}, 400), "invalid_request")
	if f.fast.hits.Load() != hits || !f.slots(0, 0) {
		t.Fatal("post-expansion rejection reserved or dispatched a probe")
	}
}

type us5ProbeGate struct {
	writes  chan struct{}
	release chan struct{}
	open    func()
	drop    bool
}

func us5NewProbeGate(t *testing.T, drop bool) *us5ProbeGate {
	g := &us5ProbeGate{writes: make(chan struct{}, maxProbeSlots), release: make(chan struct{}), drop: drop}
	g.open = sync.OnceFunc(func() { close(g.release) })
	t.Cleanup(g.open)
	return g
}

type us5ProbeConn struct {
	net.Conn
	gate   *us5ProbeGate
	wrote  chan struct{}
	closed chan struct{}
	first  sync.Once
	close  sync.Once
}

func (g *us5ProbeGate) wrap(conn net.Conn) net.Conn {
	return &us5ProbeConn{Conn: conn, gate: g, wrote: make(chan struct{}), closed: make(chan struct{})}
}

func (c *us5ProbeConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	if n > 0 {
		c.first.Do(func() {
			close(c.wrote)
			c.gate.writes <- struct{}{}
		})
	}
	return n, err
}

func (c *us5ProbeConn) Read(data []byte) (int, error) {
	select {
	case <-c.wrote:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	select {
	case <-c.gate.release:
		if c.gate.drop {
			return 0, io.EOF
		}
		return c.Conn.Read(data)
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *us5ProbeConn) Close() error {
	c.close.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func us5DeadlineAndInterrupt(t *testing.T, binary string) {
	f := us5New(t, binary)
	var target atomic.Pointer[us5ProbeGate]
	var dials, gateAt atomic.Int32
	f.startWithOptions(Options{DelayRequestDeadline: 950 * time.Millisecond, ConnWrapHook: func(conn net.Conn) net.Conn {
		attempt := dials.Add(1)
		if g := target.Load(); g != nil && (gateAt.Load() == 0 || gateAt.Load() == attempt) {
			return g.wrap(conn)
		}
		return conn
	}})
	f.apply(1, 0)

	// Follow the same probe at the controller, upstream, and durable window.
	gate := us5NewProbeGate(t, false)
	target.Store(gate)
	stalled := f.async(context.Background(), http.MethodPost, us5DelayPath, map[string]any{"nodes": []string{us5Slow}})
	us2Await(t, gate.writes)
	wroteAt := time.Now()
	us5Await(t, func() bool { return f.slow.active.Load() == 1 }, "probe did not open an upstream socket")
	if window := f.window(); window.InFlightSlots != 1 || window.CoreIdentity != f.record().CoreIdentity {
		t.Fatalf("probe was not reserved before dispatch: %+v", window)
	}
	mode, err := os.Stat(filepath.Join(f.paths.StateDir, probeWindowFile))
	us1Must(t, err)
	if mode.Mode().Perm() != 0o600 {
		t.Fatalf("probe window mode %04o", mode.Mode().Perm())
	}
	us5Error(t, us5Receive(t, stalled, 504), "request_timeout")
	time.Sleep(time.Until(wroteAt.Add(1505 * time.Millisecond)))
	if !f.slots(1, 0) {
		t.Fatal("the client deadline or per-node timer released an unacknowledged controller probe")
	}
	gate.open()
	us5Await(t, func() bool { return f.slots(0, 0) }, "late HTTP response did not release its slot")
	start := dials.Load()
	gate = us5NewProbeGate(t, false)
	gateAt.Store(start + 2)
	target.Store(gate)
	serial := map[string]any{"nodes": []string{us5Slow, us5OtherSlow, us5Fast}, "concurrency": 1, "timeout_ms": 500}
	us5Error(t, f.delay(serial, 504), "request_timeout")
	us2Await(t, gate.writes)
	if dials.Load()-start != 2 || !f.slots(1, 0) {
		t.Fatalf("serial deadline dispatched %d waves; window %+v", dials.Load()-start, f.window())
	}
	gate.open()
	us5Await(t, func() bool { return f.slots(0, 0) }, "serial request did not settle in-flight probe")
	if dials.Load()-start != 2 {
		t.Fatal("a third serial wave was sent after the handler expired")
	}

	gate = us5NewProbeGate(t, false)
	gateAt.Store(0)
	target.Store(gate)
	cmd := exec.Command(binary, "--home", f.home, "delay", "a", "2", "--json")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	us1Must(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	us2Await(t, gate.writes)
	us1Must(t, cmd.Process.Signal(os.Interrupt))
	select {
	case err := <-done:
		var exited *exec.ExitError
		if !errors.As(err, &exited) || exited.ExitCode() != 130 || !strings.Contains(out.String(), "request_canceled") {
			t.Fatalf("Ctrl-C did not exit 130: %v %s", err, &out)
		}
	case <-time.After(time.Second):
		t.Fatal("Ctrl-C took one second or longer")
	}
	if !f.slots(1, 0) {
		t.Fatal("Ctrl-C released a probe with no controller response")
	}
	gate.open()
	us5Await(t, func() bool { return f.slots(0, 0) }, "probe was not freed after its response")
	f.cliJSON(0, "groups")
}

func us5DeadlineIncludesConfigLock(t *testing.T, binary string) {
	f := us5New(t, binary)
	f.startWithOptions(Options{DelayRequestDeadline: 200 * time.Millisecond})
	f.apply(1, 0)
	lock, err := f.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	held := time.NewTimer(600 * time.Millisecond)
	defer held.Stop()
	done := f.async(context.Background(), http.MethodPost, us5DelayPath, map[string]any{"nodes": []string{us5Fast}})
	select {
	case response := <-done:
		us1Must(t, response.err)
		if response.status != http.StatusGatewayTimeout {
			t.Fatalf("delay returned HTTP %d while the config lock was held: %+v", response.status, response.reply)
		}
		us5Error(t, response.reply, "request_timeout")
	case <-held.C:
		t.Fatal("delay did not expire while the config lock was held")
	}
	<-held.C
	us1Must(t, lock.Close())
	_, err = f.state.ReadFile(probeWindowFile)
	if f.fast.hits.Load() != 0 || !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("expired delay reserved slots or sent upstream traffic")
	}
}

func us5ProbeGuardsBeforeFirstWrite(t *testing.T, binary string) {
	f := us5New(t, binary)
	f.start()
	f.apply(1, 0)
	f.stopControl()
	wire := us5NewProbeGate(t, false)
	wire.open()
	var pauseVerification atomic.Pointer[func()]
	s := us5InProcessServer(t, f, Options{
		PeerVerify: func(ctx context.Context, conn net.Conn, id platform.ProcessIdentity) error {
			if err := platform.VerifyTCPPeer(ctx, conn, id); err != nil {
				return err
			}
			if pause := pauseVerification.Swap(nil); pause != nil {
				(*pause)()
			}
			return nil
		},
		ConnWrapHook: wire.wrap,
	})
	for _, scenario := range []struct {
		code   string
		status int
		abort  func(context.CancelFunc)
	}{
		{"request_canceled", 499, func(cancel context.CancelFunc) { cancel() }},
		{"route_unavailable", 409, func(context.CancelFunc) {
			s.runtimeMu.Lock()
			defer s.runtimeMu.Unlock()
			s.markDrift()
			s.publishMemory(s.current)
		}},
		{"daemon_stopping", 503, func(context.CancelFunc) { s.shutdown.drain() }},
	} {
		t.Run(scenario.code, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			pause := func() { close(entered); <-release }
			pauseVerification.Store(&pause)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				done <- us5InProcessRequest(s, ctx, http.MethodPost, us5DelayPath, `{"nodes":["fixture::a-fast"]}`)
			}()
			us2Await(t, entered)
			if !f.slots(1, 0) {
				t.Fatalf("expected an in-flight reservation before first write: %+v", f.window())
			}
			scenario.abort(cancel)
			select {
			case response := <-done:
				us5Error(t, us5RecorderReply(t, response, scenario.status), scenario.code)
			case <-time.After(time.Second):
				t.Fatal("guard did not finish the handler during peer verification")
			}
			resume()
			us5Await(t, func() bool { return f.slots(0, 0) }, "an unwritten probe did not release its slot")
			if len(wire.writes) != 0 || f.fast.hits.Load() != 0 {
				t.Fatal("probe sent bytes to Mihomo or upstream after its handler returned")
			}
		})
	}
}

func us5DirtyWaves(t *testing.T, binary string) {
	f := us5New(t, binary)
	metrics := &us2Metrics{}
	opts := metrics.options()
	gate := us5NewProbeGate(t, false)
	var dials atomic.Int32
	opts.ConnWrapHook = func(conn net.Conn) net.Conn {
		dials.Add(1)
		return gate.wrap(conn)
	}
	f.startWithOptions(opts)
	publication := f.apply(1, 0)
	input := map[string]any{
		"nodes": []string{us5Fast, us5Slow}, "concurrency": 1,
		"generation": publication.Generation, "snapshot_id": publication.SnapshotID,
	}
	probe := f.async(context.Background(), http.MethodPost, us5DelayPath, input)
	us2Await(t, gate.writes)
	f.a.NoProxy = []string{"w2.invalid"}
	f.writeRoutes()
	fault := &us2Fault{file: store.RuntimeStateFile, op: stateWrite}
	metrics.fault.Store(fault)
	us5Error(t, f.api(http.MethodPost, "/v1/apply", map[string]any{}, 500), "internal_error")
	if !fault.injected.Load() {
		t.Fatal("the W2 write did not fail")
	}
	us5Error(t, us5Receive(t, probe, 409), "route_unavailable")
	us5Error(t, f.delay(map[string]any{"generation": 0}, 409), "route_unavailable")
	gate.open()
	us5Await(t, func() bool { return f.slots(0, 0) }, "first wave was not settled")
	if dials.Load() != 1 {
		t.Fatalf("dirty transition dispatched %d probes, want only the original wave", dials.Load())
	}
	f.api(http.MethodGet, "/v1/apply/last", nil, 200)
	f.delay(map[string]any{"nodes": []string{us5Fast}}, 200)
}

// Use the real core with an in-process handler so cancellation results and
// exact condition-variable interleavings are observable to the test.
func us5InProcessServer(t *testing.T, f *us5Fixture, opts Options) *Server {
	t.Helper()
	lock, err := f.paths.LockDaemon()
	us1Must(t, err)
	opts.SettlementTimeout = 8 * time.Second
	s := &Server{state: lock.Root(), daemonLock: lock, paths: f.paths, opts: opts}
	s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
	s.shutdown.requested = make(chan struct{})
	s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(context.Background())
	s.shutdown.probeDispatchCtx, s.shutdown.probeDispatchCancel = context.WithCancel(context.Background())
	s.shutdown.streamCancel = func() {}
	var stopRPCs context.CancelFunc
	s.probeRPCContext, stopRPCs = context.WithCancel(context.Background())
	t.Cleanup(func() {
		s.shutdown.drain()
		if err := s.sealProbeBudget(); err != nil {
			t.Error(err)
		}
		stopRPCs()
		if err := lock.Close(); err != nil {
			t.Error(err)
		}
	})
	listen, err := s.startup(context.Background())
	us1Must(t, err)
	s.discovery, err = makeDiscovery(f.paths, listen)
	us1Must(t, err)
	return s
}

func us5InProcessRequest(s *Server, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	var input io.Reader
	if body != "" {
		input = strings.NewReader(body)
	}
	request := httptest.NewRequestWithContext(ctx, method, path, input)
	request.Header.Set("Authorization", "Bearer "+s.discovery.Token)
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, request)
	return w
}

type us5TrackedContext struct {
	context.Context
	callbacks atomic.Int32
}

func (*us5TrackedContext) Value(any) any { return nil }

func (c *us5TrackedContext) AfterFunc(f func()) func() bool {
	c.callbacks.Add(1)
	free := sync.OnceFunc(func() { c.callbacks.Add(-1) })
	stop := context.AfterFunc(c.Context, func() {
		defer free()
		f()
	})
	return func() bool {
		if stopped := stop(); stopped {
			free()
			return true
		}
		return false
	}
}

type us5WaitRelock struct {
	sync.Locker
	pause atomic.Pointer[func()]
}

func (l *us5WaitRelock) Lock() {
	if pause := l.pause.Swap(nil); pause != nil {
		(*pause)()
	}
	l.Locker.Lock()
}

func us5Waiters(t *testing.T, binary string) {
	f := us5New(t, binary)
	f.start()
	f.apply(1, 0)
	f.stopControl()
	first := make(chan struct{})
	resumeFirst := sync.OnceFunc(func() { close(first) })
	defer resumeFirst()
	parked := make(chan struct{}, 128)
	var firstWait sync.Once
	applyLock := make(chan struct{})
	applyEntered := sync.OnceFunc(func() { close(applyLock) })
	var dials atomic.Int32
	metrics := &us2Metrics{}
	opts := metrics.options()
	opts.beforeProbeWait = func() {
		select {
		case parked <- struct{}{}:
		default:
		}
		firstWait.Do(func() { <-first })
	}
	opts.beforeApplyLock = func(context.Context) { applyEntered() }
	opts.ConnWrapHook = func(conn net.Conn) net.Conn { dials.Add(1); return conn }
	s := us5InProcessServer(t, f, opts)
	relock := &us5WaitRelock{Locker: &s.probeBudgetMu}
	s.probeBudgetCond = sync.NewCond(relock)
	drain := &us5TrackedContext{Context: s.shutdown.probeDispatchCtx}
	s.shutdown.probeDispatchCtx = drain
	s.probeBudgetMu.Lock()
	s.saveProbeWindowLocked(probeWindow{CoreIdentity: s.currentBudgetCoreID, InFlightSlots: maxProbeSlots})
	s.probeBudgetMu.Unlock()

	// Cancel after the wait predicate is checked and before Cond.Wait unlocks.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- us5InProcessRequest(s, ctx, http.MethodPost, us5DelayPath, `{}`) }()
	us2Await(t, parked)
	cancel()
	resumeFirst()
	select {
	case response := <-done:
		if response.Code != 499 || !strings.Contains(response.Body.String(), "request_canceled") {
			t.Fatalf("lost cancellation at the wait boundary: %d %s", response.Code, response.Body)
		}
	case <-time.After(time.Second):
		t.Fatal("pre-wait cancellation did not wake the handler")
	}
	// Use HTTP admission for this cap. The callback stress below tests the
	// leaf wait lifecycle directly with more waiters than HTTP can admit.
	admitted, stopAdmitted := context.WithCancel(context.Background())
	defer stopAdmitted()
	admissions := make(chan *httptest.ResponseRecorder, maxDelayRequests)
	for range maxDelayRequests {
		go func() { admissions <- us5InProcessRequest(s, admitted, http.MethodPost, us5DelayPath, `{}`) }()
	}
	for range maxDelayRequests {
		us2Await(t, parked)
	}
	over := us5InProcessRequest(s, context.Background(), http.MethodPost, us5DelayPath, `{}`)
	if over.Code != 429 || !strings.Contains(over.Body.String(), "too_many_requests") {
		t.Fatalf("seventeenth request returned %d %s", over.Code, over.Body)
	}
	stopAdmitted()
	for range maxDelayRequests {
		select {
		case response := <-admissions:
			if response.Code != 499 {
				t.Fatalf("queued request returned %d %s", response.Code, response.Body)
			}
		case <-time.After(time.Second):
			t.Fatal("canceling admitted requests did not release them")
		}
	}

	plans := make([]delayPlan, 2)
	for i := range plans {
		plans[i] = delayPlan{
			name: "a", snapshotID: s.budgetSnapshotID, generation: s.budgetGen, epoch: s.budgetEpoch,
			dirtySeq: s.budgetDirtySeq, coreID: s.currentBudgetCoreID,
			request: delayRequest{Nodes: []string{us5Fast, us5Slow}},
		}
		us1Must(t, s.prepareDelay(context.Background(), &plans[i], s.current.Routes["a"], true))
	}
	guarded := &plans[0]
	guarded.request.Generation, guarded.request.SnapshotID = &guarded.generation, &guarded.snapshotID
	req, stopReq := context.WithCancel(context.Background())
	defer stopReq()
	tracked := &us5TrackedContext{Context: req}
	settled := make(chan error, maxProbeSlots)
	for range maxProbeSlots {
		go func() {
			_, err := s.runDelay(tracked, guarded)
			settled <- err
		}()
	}
	for range maxProbeSlots {
		us2Await(t, parked)
	}
	us5Await(t, func() bool {
		return tracked.callbacks.Load() == maxProbeSlots && drain.callbacks.Load() == maxProbeSlots
	}, "the parked waiters did not register one callback per context")
	stopReq()
	for range maxProbeSlots {
		select {
		case err := <-settled:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("parked waiter returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("a canceled waiter failed to wake")
		}
	}
	us5Await(t, func() bool { return tracked.callbacks.Load() == 0 && drain.callbacks.Load() == 0 }, "waiter leaked an AfterFunc callback")
	for len(parked) > 0 {
		<-parked
	}

	go func() {
		_, err := s.runDelay(context.Background(), guarded)
		settled <- err
	}()
	us2Await(t, parked)
	f.a.NoProxy = []string{"parked.invalid"}
	f.writeRoutes()
	go func() { done <- us5InProcessRequest(s, context.Background(), http.MethodPost, "/v1/apply", `{}`) }()
	select {
	case <-applyLock:
	case <-time.After(2 * time.Second):
		t.Fatal("apply could not acquire runtimeMu while delay was parked")
	}
	select {
	case response := <-done:
		if response.Code != 200 {
			t.Fatalf("apply while delay is parked returned %d %s", response.Code, response.Body)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("parked probe held up apply publication")
	}
	if err := <-settled; controlError(err).Code != "generation_conflict" {
		t.Fatalf("guarded waiter did not detect apply: %v", err)
	}

	plan := &plans[1]
	s.probeBudgetMu.Lock()
	plan.generation, plan.epoch, plan.snapshotID = s.budgetGen, s.budgetEpoch, s.budgetSnapshotID
	s.probeBudgetMu.Unlock()
	plan.request.Generation = &plan.generation
	woke, ready := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(ready) })
	defer resume()
	pause := func() { close(woke); <-ready }
	relock.pause.Store(&pause)
	go func() {
		_, err := s.runDelay(context.Background(), plan)
		settled <- err
	}()
	us2Await(t, parked)
	f.a.NoProxy = []string{"failed-publish.invalid"}
	f.writeRoutes()
	fault := &us2Fault{file: store.RuntimeStateFile, op: stateWrite}
	metrics.fault.Store(fault)
	failed := us5InProcessRequest(s, context.Background(), http.MethodPost, "/v1/apply", `{}`)
	if failed.Code != 500 || !fault.injected.Load() {
		t.Fatalf("W2 failure returned %d %s", failed.Code, failed.Body)
	}
	us2Await(t, woke)
	// The waiter has been woken but is paused before reacquiring the leaf.
	// Reconciliation now publishes clean state while its dirty sequence persists.
	recovered := us5InProcessRequest(s, context.Background(), http.MethodGet, "/v1/apply/last", "")
	if recovered.Code != 200 {
		t.Fatalf("could not reconcile the failed publication: %d %s", recovered.Code, recovered.Body)
	}
	s.probeBudgetMu.Lock()
	clean := !s.budgetDirty && s.budgetDirtySeq > plan.dirtySeq && s.budgetGen > plan.generation
	s.probeBudgetMu.Unlock()
	if !clean {
		t.Fatal("reconciliation did not publish clean state with a newer dirty sequence and generation")
	}
	resume()
	if err := <-settled; controlError(err).Code != "route_unavailable" {
		t.Fatalf("dirty sequence lost precedence over generation: %v", err)
	}
	if dials.Load() != 0 || drain.callbacks.Load() != 0 {
		t.Fatalf("parked guarded waits used %d dials and leaked %d callbacks", dials.Load(), drain.callbacks.Load())
	}

	go func() {
		done <- us5InProcessRequest(s, context.Background(), http.MethodPost, us5DelayPath, `{"nodes":["fixture::a-fast","fixture::b-slow"],"concurrency":2}`)
	}()
	us2Await(t, parked)
	s.probeBudgetMu.Lock()
	s.saveProbeWindowLocked(probeWindow{CoreIdentity: s.currentBudgetCoreID, OrphanedSlots: maxProbeSlots - 1})
	s.probeBudgetCond.Broadcast()
	s.probeBudgetMu.Unlock()
	select {
	case response := <-done:
		if response.Code != 200 || dials.Load() != 2 || !f.slots(0, 63) {
			t.Fatalf("waiter did not make progress with one available slot: %d %s, %d dials", response.Code, response.Body, dials.Load())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("waiter deadlocked after capacity shrank below its desired concurrency")
	}

	s.probeBudgetMu.Lock()
	s.saveProbeWindowLocked(probeWindow{CoreIdentity: s.currentBudgetCoreID, InFlightSlots: 1, OrphanedSlots: 63})
	s.probeBudgetMu.Unlock()
	go func() { done <- us5InProcessRequest(s, context.Background(), http.MethodPost, us5DelayPath, `{}`) }()
	us2Await(t, parked)
	if response := us5InProcessRequest(s, context.Background(), http.MethodPost, "/v1/daemon/stop", `{}`); response.Code != 200 {
		t.Fatalf("daemon stop returned %d %s", response.Code, response.Body)
	}
	select {
	case response := <-done:
		if response.Code != 503 || !strings.Contains(response.Body.String(), "daemon_stopping") || !f.slots(1, 63) {
			t.Fatalf("shutdown did not cancel queued dispatch: %d %s, %+v", response.Code, response.Body, f.window())
		}
	case <-time.After(time.Second):
		t.Fatal("daemon shutdown did not wake a parked delay")
	}
	response := us5InProcessRequest(s, context.Background(), http.MethodPost, us5DelayPath, `{}`)
	us5Await(t, func() bool { return drain.callbacks.Load() == 0 }, "drain callback did not settle")
	if response.Code != 503 || dials.Load() != 2 {
		t.Fatalf("shutdown admitted new work, used %d dials, and has %d callbacks", dials.Load(), drain.callbacks.Load())
	}
}

func us5KillCore(t *testing.T, record *core.CoreRuntimeState) {
	t.Helper()
	fd, err := platform.OpenVerifiedPidfd(record.ProcessIdentity)
	us1Must(t, err)
	defer unix.Close(fd)
	us1Must(t, platform.PidfdSendSignal(fd, unix.SIGKILL))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	us1Must(t, platform.PollPidfd(ctx, fd))
}

func us5HeldProbe(t *testing.T, s *Server, gate *us5ProbeGate) <-chan struct{} {
	t.Helper()
	s.probeBudgetMu.Lock()
	plan := delayPlan{
		name: "a", snapshotID: s.budgetSnapshotID, generation: s.budgetGen,
		epoch: s.budgetEpoch, dirtySeq: s.budgetDirtySeq,
		coreID: s.currentBudgetCoreID, request: delayRequest{Nodes: []string{us5Fast}},
	}
	active := s.budgetRoutes[plan.name]
	s.probeBudgetMu.Unlock()
	us1Must(t, s.prepareDelay(context.Background(), &plan, active, true))
	s.probeBudgetMu.Lock()
	window := probeWindow{CoreIdentity: plan.coreID}
	if s.probeWindow != nil {
		window = *s.probeWindow
	}
	window.InFlightSlots++
	s.saveProbeWindowLocked(window)
	s.probeBudgetMu.Unlock()
	progress := &delayProgress{pending: 1, results: make([]delayNodeResult, 1)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.dispatchProbe(context.Background(), &plan, progress, 0, 1)
	}()
	us2Await(t, gate.writes)
	return done
}

func us5Transport(t *testing.T, binary string) {
	t.Run("ambiguous_eof_and_late_callback", func(t *testing.T) {
		f := us5New(t, binary)
		var target atomic.Pointer[us5ProbeGate]
		var dials atomic.Int32
		opts := Options{ConnWrapHook: func(conn net.Conn) net.Conn {
			dials.Add(1)
			return target.Load().wrap(conn)
		}}
		f.startWithOptions(opts)
		f.apply(1, 0)
		old := f.record()
		drop := us5NewProbeGate(t, true)
		target.Store(drop)
		input := map[string]any{"nodes": []string{us5Fast}}
		request := f.async(context.Background(), http.MethodPost, us5DelayPath, input)
		us2Await(t, drop.writes)
		us5Await(t, func() bool { return f.fast.hits.Load() != 0 }, "the probe was not sent before EOF")
		drop.open()
		result := us5Decode[delayResult](t, us5Receive(t, request, 200))
		if len(result.Results) != 1 || result.Results[0].Reachable || result.Results[0].Error == "" ||
			dials.Load() != 1 || !f.slots(0, 1) {
			t.Fatalf("mid-flight EOF retried or released its slot: %+v, dials %d, %+v", result, dials.Load(), f.window())
		}
		f.stopControl()
		s := us5InProcessServer(t, f, opts)

		oldGate := us5NewProbeGate(t, false)
		target.Store(oldGate)
		oldDone := us5HeldProbe(t, s, oldGate)
		us5KillCore(t, old)
		if response := us5InProcessRequest(s, context.Background(), http.MethodPost, "/v1/apply", `{}`); response.Code != 200 {
			t.Fatalf("apply did not replace the exited core: %d %s", response.Code, response.Body)
		}
		current := f.record()
		if old.CoreIdentity == current.CoreIdentity {
			t.Fatal("apply did not replace the exited core")
		}
		newGate := us5NewProbeGate(t, false)
		target.Store(newGate)
		newDone := us5HeldProbe(t, s, newGate)
		oldGate.open()
		us2Await(t, oldDone)
		if window := f.window(); window.CoreIdentity != current.CoreIdentity || window.InFlightSlots != 1 || window.OrphanedSlots != 0 {
			t.Fatalf("late old-PID completion corrupted the new budget: %+v", window)
		}
		s.shutdown.drain()
		us1Must(t, s.sealProbeBudget())
		newGate.open()
		us2Await(t, newDone)
		if !f.slots(1, 0) {
			t.Fatal("a callback after sealing changed the durable probe window")
		}
	})

	t.Run("pid_replaced_before_dial", func(t *testing.T) {
		f := us5New(t, binary)
		var onReserve atomic.Pointer[func() error]
		var wrapped atomic.Int32
		f.startWithOptions(Options{
			stateIO: func(name string, op stateFileOperation, perform func() error) error {
				if err := perform(); err != nil {
					return err
				}
				if name == probeWindowFile && op == stateWrite {
					if kill := onReserve.Swap(nil); kill != nil {
						return (*kill)()
					}
				}
				return nil
			},
			ConnWrapHook: func(conn net.Conn) net.Conn { wrapped.Add(1); return conn },
		})
		f.apply(1, 0)
		record := f.record()
		fd, err := platform.OpenVerifiedPidfd(record.ProcessIdentity)
		us1Must(t, err)
		defer unix.Close(fd)
		listeners := make(chan *net.TCPListener, 1)
		replace := func() error {
			if err := platform.PidfdSendSignal(fd, unix.SIGKILL); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := platform.PollPidfd(ctx, fd); err != nil {
				return err
			}
			addr, err := net.ResolveTCPAddr("tcp4", record.ControllerListen)
			if err != nil {
				return err
			}
			foreign, err := net.ListenTCP("tcp4", addr)
			if err == nil {
				listeners <- foreign
			}
			return err
		}
		onReserve.Store(&replace)
		defer func() {
			select {
			case listener := <-listeners:
				_ = listener.Close()
			default:
			}
		}()
		us5Error(t, f.delay(map[string]any{"nodes": []string{us5Fast}}, 503), "core_stopped")
		select {
		case listener := <-listeners:
			defer listener.Close()
			us1Must(t, listener.SetDeadline(time.Now().Add(50*time.Millisecond)))
			conn, err := listener.Accept()
			if err == nil {
				conn.Close()
				t.Fatal("the probe dialed the replacement controller")
			}
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatalf("unexpected accept error: %v", err)
			}
		default:
			t.Fatal("no foreign listener was installed before dispatch")
		}
		if wrapped.Load() != 0 {
			t.Fatal("replacement controller reached the post-verify hook")
		}
		if _, err := f.state.ReadFile(probeWindowFile); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("dead core retained its probe window: %v", err)
		}
	})
}

type us5DaemonProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func (f *us5Fixture) startControlProcess() *us5DaemonProcess {
	f.t.Helper()
	p := &us5DaemonProcess{cmd: exec.Command(f.cli, "--home", f.home, "daemon", "run"), done: make(chan struct{})}
	var stderr bytes.Buffer
	p.cmd.Stderr = &stderr
	us1Must(f.t, p.cmd.Start())
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	f.t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		us2Await(f.t, p.done)
		if f.t.Failed() && stderr.Len() != 0 {
			f.t.Logf("daemon subprocess stderr:\n%s", &stderr)
		}
	})
	us5Await(f.t, func() bool {
		select {
		case <-p.done:
			f.t.Fatalf("daemon exited before discovery: %v %s", p.err, &stderr)
		default:
		}
		d, err := f.discovery()
		return err == nil && d.PID == p.cmd.Process.Pid
	}, "daemon did not publish its own discovery")
	return p
}

func us5CrashFolding(t *testing.T, binary string) {
	f := us5New(t, binary)
	nodes := f.largeGroup(maxProbeSlots, f.slow)
	a := f.startControlProcess()
	f.apply(1, 0)
	old := f.record()
	var requests []<-chan us2Response
	for i := 0; i < len(nodes); i += maxDelayWorkers {
		input := map[string]any{"nodes": nodes[i : i+maxDelayWorkers], "concurrency": maxDelayWorkers, "timeout_ms": 30000}
		requests = append(requests, f.async(context.Background(), http.MethodPost, us5DelayPath, input))
	}
	us5Await(t, func() bool { return f.slots(maxProbeSlots, 0) && f.slow.active.Load() > 0 }, "daemon A did not dispatch a full probe window")
	us1Must(t, a.cmd.Process.Kill())
	us2Await(t, a.done)
	if !f.slots(maxProbeSlots, 0) {
		t.Fatal("SIGKILL did not leave the in-flight window durable")
	}
	for _, request := range requests {
		select {
		case <-request:
		case <-time.After(time.Second):
			t.Fatal("request to the killed daemon stayed open")
		}
	}

	for _, generation := range []string{"B", "C"} {
		next := f.startControlProcess()
		if window := f.window(); window.InFlightSlots != 0 || window.OrphanedSlots != 64 || window.CoreIdentity != old.CoreIdentity {
			t.Fatalf("daemon %s did not retain 64 slots for PID %d: %+v", generation, old.PID, window)
		}
		info := us5Error(t, f.delay(map[string]any{}, 429), "too_many_requests")
		if info.Details["orphaned_probe_slots"] != float64(64) || info.Details["hint"] != "run hoopa core restart to reset probe capacity" {
			t.Fatalf("daemon %s returned incorrect saturation details: %+v", generation, info)
		}
		f.cliJSON(0, "daemon", "stop")
		us2Await(t, next.done)
		us1Must(t, next.err)
	}

	fd, err := platform.OpenVerifiedPidfd(old.ProcessIdentity)
	us1Must(t, err)
	defer unix.Close(fd)
	defer platform.PidfdSendSignal(fd, unix.SIGCONT)
	us1Must(t, platform.PidfdSendSignal(fd, unix.SIGSTOP))
	us5Await(t, func() bool {
		status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", old.PID))
		return bytes.Contains(status, []byte("State:\tT"))
	}, "Mihomo did not stop before testing a pending termination")
	us1Must(t, platform.PidfdSendSignal(fd, unix.SIGTERM))
	server := us5InProcessServer(t, f, Options{})
	if !f.slots(0, 64) || f.window().CoreIdentity != old.CoreIdentity {
		t.Fatal("Step 1b discarded the budget while the signaled PID was alive")
	}
	exited, err := platform.PidfdExited(fd)
	us1Must(t, err)
	if exited {
		t.Fatal("test did not keep the old process alive after SIGTERM")
	}
	us1Must(t, platform.PidfdSendSignal(fd, unix.SIGCONT))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	us1Must(t, platform.PollPidfd(ctx, fd))
	us1Must(t, server.foldPIDGuards(old))
	if _, err := f.state.ReadFile(probeWindowFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("confirmed PID exit did not remove the recorded window: %v", err)
	}
	response := us5InProcessRequest(server, context.Background(), http.MethodPost, "/v1/apply", `{}`)
	if response.Code != 200 || f.record().CoreIdentity == old.CoreIdentity {
		t.Fatalf("apply did not replace the exited PID: %d %s", response.Code, response.Body)
	}
	response = us5InProcessRequest(server, context.Background(), http.MethodPost, "/v1/groups/b/delay", `{}`)
	if response.Code != 200 || !f.slots(0, 0) || f.window().CoreIdentity != f.record().CoreIdentity {
		t.Fatalf("new PID did not have a fresh budget: %d %s", response.Code, response.Body)
	}
	replacement := f.record()
	stale := probeWindow{CoreIdentity: replacement.CoreIdentity, OrphanedSlots: 64}
	stale.Starttime++
	us1Must(t, f.state.WriteJSONAtomic(probeWindowFile, stale))
	us1Must(t, server.foldPIDGuards(replacement))
	if _, err := f.state.ReadFile(probeWindowFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Step 1b retained a window from a different PID start time: %v", err)
	}
}

func us5DefaultRouteOperations(t *testing.T, binary string) {
	f := us5New(t, binary)
	f.cliJSON(0, "route", "default", "set", "a")
	f.start()
	f.apply(1, 0)

	// A session in another terminal must not redirect a default operation.
	t.Setenv("HOOPA_ROUTE", "b")
	f.cliJSON(0, "select", "2")
	view := us5Decode[struct {
		Nodes []nodeView `json:"nodes"`
	}](t, f.cliJSON(0, "nodes", "--q", "b-slow"))
	if len(view.Nodes) != 1 || !view.Nodes[0].Selected || view.Nodes[0].Index != 2 {
		t.Fatalf("default selection: %+v", view)
	}
	delay := us5Decode[delayResult](t, f.cliJSON(0, "delay", "--node", "1"))
	if delay.Route != "a" || len(delay.Results) != 1 || delay.Results[0].Node != us5Fast || !delay.Results[0].Reachable {
		t.Fatalf("default probe: %+v", delay)
	}
	best := us5Decode[struct {
		BestNode string `json:"best_node"`
		Applied  bool   `json:"applied"`
	}](t, f.cliJSON(0, "best", "--q", "fast", "--dry-run"))
	if best.BestNode != us5Fast || best.Applied {
		t.Fatalf("default dry run: %+v", best)
	}
	cmd := exec.CommandContext(t.Context(), binary, "--home", f.home, "pick", "--q", "fast", "--json")
	cmd.Stdin = strings.NewReader("1\n")
	out, err := cmd.Output()
	us1Must(t, err)
	if !json.Valid(out) || !bytes.Contains(out, []byte(`"now":"fixture::a-fast"`)) {
		t.Fatalf("default pick: %s", out)
	}
	f.cliJSON(0, "route", "default", "set", "empty")
	us5Error(t, f.cliJSON(6, "best"), "route_unavailable")
	f.cliJSON(0, "route", "default", "clear")
	us5Error(t, f.cliJSON(6, "select", "1"), "default_route_unset")
	f.cliJSON(0, "nodes", "a")
}

func us5ConnectionsAndTerminal(t *testing.T, binary string) {
	f := us5New(t, binary)
	f.start()
	f.apply(1, 0)
	cmd := exec.Command(binary, "--home", f.home, "pick", "a", "--q", "fast", "--regex", "a-fast$", "--delay", "--json")
	cmd.Stdin = strings.NewReader("1\n")
	var out, prompt bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &prompt
	us1Must(t, cmd.Run())
	if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"now":"fixture::a-fast"`) ||
		!strings.Contains(prompt.String(), "Select an index") || strings.Contains(out.String()+prompt.String(), "\x1b[") {
		t.Fatalf("pick interrupted terminal rendering or lost the selection: %q %q", &out, &prompt)
	}
	for _, item := range []struct {
		route route.Route
		host  string
	}{
		{f.a, "matching-a.test"}, {f.a, "matching-b.test"}, {f.b, "matching-c.test"}, {f.b, "spare.test"},
	} {
		resp, err := us1Through(us1RouteURL(item.route)).Get("http://" + item.host + "/stream")
		us1Must(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		chunk := make([]byte, 5)
		_, err = io.ReadFull(resp.Body, chunk)
		us1Must(t, err)
		if string(chunk) != "ready" {
			t.Fatalf("live fixture stream returned %q", chunk)
		}
	}
	before := us5Decode[connectionSnapshot](t, f.cliJSON(0, "conns", "list"))
	if len(before.Connections) != 4 {
		t.Fatalf("expected four real connections: %+v", before)
	}
	var spare string
	for _, connection := range before.Connections {
		want := "b"
		if strings.Contains(connection.Destination, "matching-a.test") || strings.Contains(connection.Destination, "matching-b.test") {
			want = "a"
		}
		if connection.Route != want || connection.ID == "" || connection.Chains == nil || connection.Source == "" || connection.Start == "" {
			t.Fatalf("real connection did not map to %s: %+v", want, connection)
		}
		if strings.Contains(connection.Destination, "spare.test") {
			spare = connection.ID
		}
	}
	filtered := us5Decode[connectionSnapshot](t, f.cliJSON(0, "conns", "list", "--route", "a", "--host", "MATCHING"))
	if len(filtered.Connections) != 2 || spare == "" {
		t.Fatalf("unexpected filter result: %+v", filtered)
	}
	us5Watch(t, f, 2)
	counts := us5Decode[closeConnectionsResult](t, f.cliJSON(0, "conns", "close-all", "--route", "a", "--host", "matching"))
	if counts.MatchedCount != 2 || counts.RequestedCount != 2 || counts.RemainingMatchedCount != 0 || counts.FailedIDs == nil || len(counts.FailedIDs) != 0 {
		t.Fatalf("unexpected filtered close counts: %+v", counts)
	}
	after := us5Decode[connectionSnapshot](t, f.api(http.MethodGet, "/v1/connections", nil, 200))
	if len(after.Connections) != 2 || !slices.ContainsFunc(after.Connections, func(c connectionView) bool { return c.ID == spare }) {
		t.Fatalf("filtered close affected unmatched connections: %+v", after)
	}
	for range 2 {
		closed := us5Decode[struct {
			ID        string `json:"id"`
			Requested bool   `json:"requested"`
		}](t, f.cliJSON(0, "conns", "close", spare))
		if closed.ID != spare || !closed.Requested {
			t.Fatalf("single close was not idempotent: %+v", closed)
		}
	}
	counts = us5Decode[closeConnectionsResult](t, f.cliJSON(0, "conns", "close-all"))
	if counts.MatchedCount != 1 || counts.RequestedCount != 1 || counts.RemainingMatchedCount != 0 || len(counts.FailedIDs) != 0 {
		t.Fatalf("unexpected unfiltered close counts: %+v", counts)
	}
	t.Run("controller_inbound_port_encodings", us5ConnectionWireFormats)
}

func us5SubscriptionStatusAndRemoval(t *testing.T, binary string) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	f := us1OpenFixture(t, home, paths, binary)
	f.start()
	const name = "review-sub"
	input := []byte("proxies: [{name: sample, type: http, server: 127.0.0.1, port: 8123}]\n")
	source := filepath.Join(home, "review-source.yaml")
	us1Must(t, os.WriteFile(source, input, 0o600))
	f.cliJSON(0, "sub", "add", name, "--file", source)
	payload := "subscriptions/" + name + "." + store.SHA256Hex(input) + ".raw.yaml"
	meta := "subscriptions/" + name + ".meta.json"
	listed := func() sub.Summary {
		t.Helper()
		reply := f.cliJSON(0, "sub", "list")
		entries := us5Decode[struct {
			Subscriptions []sub.Summary `json:"subscriptions"`
		}](t, reply).Subscriptions
		for _, summary := range entries {
			if summary.Name == name {
				return summary
			}
		}
		t.Fatal("sub list omitted the declared subscription")
		return sub.Summary{}
	}
	status := func() *sub.Summary {
		t.Helper()
		reply := f.api(http.MethodGet, "/v1/status", nil, 200)
		entries := us5Decode[struct {
			Subscriptions []sub.Summary `json:"subscriptions_summary"`
		}](t, reply).Subscriptions
		for _, summary := range entries {
			if summary.Name == name {
				return &summary
			}
		}
		return nil
	}
	assertInvalid := func(summary *sub.Summary, reason string) {
		t.Helper()
		if summary == nil || summary.HasValidCache || summary.LastValidAt != nil || summary.NodeCount != 0 ||
			summary.CacheAgeSeconds != nil || !strings.Contains(summary.LastError, reason) {
			t.Fatalf("expected an invalid cache summary with %q: %+v", reason, summary)
		}
	}
	if summary := status(); summary == nil || !summary.HasValidCache || summary.CacheAgeSeconds == nil {
		t.Fatalf("status missed the intact payload: %+v", summary)
	}
	us1Must(t, os.Remove(source))
	for _, scenario := range []struct {
		reason string
		damage func() error
	}{
		{"private regular file", func() error {
			return os.Chmod(filepath.Join(paths.CacheDir, payload), 0o644)
		}},
		{"digest mismatch", func() error {
			return f.cache.WriteFileAtomic(payload, []byte("invalid cached content"), store.PrivateFileMode)
		}},
		{"is missing", func() error { return f.cache.RemoveFile(payload) }},
	} {
		t.Run(scenario.reason, func(t *testing.T) {
			us1Must(t, f.cache.WriteFileAtomic(payload, input, store.PrivateFileMode))
			us1Must(t, scenario.damage())
			summary := listed()
			assertInvalid(&summary, scenario.reason)
			assertInvalid(status(), scenario.reason)
			refresh := f.cliJSON(1, "sub", "update", name)
			if refresh.Error == nil {
				t.Fatal("failed refresh omitted the error")
			}
			data, err := json.Marshal(refresh.Error.Details["subscription"])
			us1Must(t, err)
			var fallback sub.Summary
			us1Must(t, json.Unmarshal(data, &fallback))
			assertInvalid(&fallback, scenario.reason)
			if fallback.LastStatus != "refresh_failed" {
				t.Fatalf("failed refresh lost its status: %+v", fallback)
			}
		})
	}

	us1Must(t, f.cache.WriteFileAtomic(payload, input, store.PrivateFileMode))
	us1Must(t, f.input.RemoveFile("subscriptions/"+name+".yaml"))
	if status() == nil {
		t.Fatal("interrupted removal fixture did not leave a cache summary")
	}
	f.cliJSON(0, "sub", "remove", name)
	for _, file := range []string{payload, meta} {
		if _, err := f.cache.ReadFile(file); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("retry left %s: %v", file, err)
		}
	}
	if summary := status(); summary != nil {
		t.Fatalf("status still found the removed subscription: %+v", summary)
	}
	us1Must(t, f.cache.WriteFileAtomic(payload, input, store.PrivateFileMode))
	f.cliJSON(0, "sub", "remove", name)
	if _, err := f.cache.ReadFile(payload); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("retry left an unreferenced payload: %v", err)
	}
	f.cliJSON(3, "sub", "remove", name)
}

func us5PrivateNodeNamesAndLastDelay(t *testing.T, binary string) {
	f := us5New(t, binary)
	privateLabel := "https://" + "node-user" + ":" + "node-credential" + "@supplier.invalid/private-path?key=node-query"
	safeRaw := "<redacted>~" + store.SHA256Hex([]byte(privateLabel))[:8]
	safeLabel := "fixture::" + safeRaw
	f.cacheProxies("", []map[string]any{f.fast.node("a-fast"), f.fast.node(privateLabel)})
	f.start()
	publication := f.apply(1, 0)
	checkPrivate := func(data []byte) {
		t.Helper()
		for _, value := range []string{"node-user", "node-credential", "supplier.invalid", "private-path", "node-query"} {
			if bytes.Contains(data, []byte(value)) {
				t.Fatal("derived data exposed part of a private URL node label")
			}
		}
	}
	row := func() nodeView {
		t.Helper()
		reply := f.api(http.MethodGet, "/v1/groups/a/nodes", nil, 200)
		checkPrivate(reply.Data)
		nodes := us5Decode[struct {
			Nodes []nodeView `json:"nodes"`
		}](t, reply).Nodes
		for _, node := range nodes {
			if node.Name == safeLabel && node.RawName == safeRaw && node.Index == 2 {
				return node
			}
		}
		t.Fatalf("could not find the normalized node: %+v", nodes)
		return nodeView{}
	}
	if node := row(); node.LastDelayMS != nil {
		t.Fatalf("an unprobed node has a delay: %+v", node)
	}
	for _, selection := range []string{"2", safeLabel} {
		reply := f.cliJSON(0, "select", "a", selection)
		checkPrivate(reply.Data)
		if got := us5Decode[struct{ Now string }](t, reply).Now; got != safeLabel {
			t.Fatalf("select %q chose %q", selection, got)
		}
	}
	if node := row(); !node.Selected {
		t.Fatalf("Mihomo did not select the normalized node: %+v", node)
	}
	for _, path := range []string{"/v1/groups", "/v1/routes"} {
		data := f.api(http.MethodGet, path, nil, 200).Data
		checkPrivate(data)
		if !bytes.Contains(data, []byte(safeLabel)) {
			t.Fatalf("%s did not report the normalized label: %s", path, data)
		}
	}
	bundle, err := store.ReadSnapshot(f.state, publication.SnapshotID)
	us1Must(t, err)
	manifest, err := store.CanonicalJSON(bundle.Manifest)
	us1Must(t, err)
	selections, err := f.state.ReadFile(selectionsFile)
	us1Must(t, err)
	for _, data := range [][]byte{manifest, bundle.YAML, selections} {
		checkPrivate(data)
	}

	probe := func() delayNodeResult {
		t.Helper()
		reply := f.delay(map[string]any{"nodes": []string{safeLabel}}, 200)
		checkPrivate(reply.Data)
		results := us5Decode[delayResult](t, reply).Results
		if len(results) != 1 || results[0].Node != safeLabel {
			t.Fatalf("probe used the wrong label: %+v", results)
		}
		return results[0]
	}
	assertMeasured := func() {
		t.Helper()
		result := probe()
		node := row()
		if !result.Reachable || result.DelayMS == nil || node.LastDelayMS == nil || *node.LastDelayMS != *result.DelayMS {
			t.Fatalf("node view lost the measured delay: %+v, %+v", node, result)
		}
	}
	assertMeasured()
	f.fast.stall.Store(true)
	if failed := probe(); failed.Reachable || failed.Error != "timeout" || row().LastDelayMS != nil {
		t.Fatalf("failed probe left a stale delay: %+v", failed)
	}
	f.fast.stall.Store(false)
	assertMeasured()
	originalCore := f.record().CoreIdentity
	f.a.NoProxy = []string{"metadata-change.invalid"}
	f.writeRoutes()
	next := f.apply(0, 0)
	if next.SnapshotID == publication.SnapshotID || f.record().CoreIdentity != originalCore || row().LastDelayMS != nil {
		t.Fatal("snapshot replacement on the same core did not clear the measurement")
	}
	assertMeasured()
	us5KillCore(t, f.record())
	replacement := f.apply(1, 0)
	if replacement.SnapshotID != next.SnapshotID || f.record().CoreIdentity == originalCore || row().LastDelayMS != nil {
		t.Fatal("core replacement did not clear the measurement")
	}
}

func us5Watch(t *testing.T, f *us5Fixture, matching int) {
	t.Helper()
	cmd := exec.Command(f.cli, "--home", f.home, "watch", "--route", "a", "--interval=15ms", "--json")
	reader, err := cmd.StdoutPipe()
	us1Must(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	us1Must(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill() }()
	lines := make(chan string, 2)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		scanner := bufio.NewScanner(reader)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			default:
			}
		}
	}()
	defer func() {
		_ = cmd.Process.Kill()
		us2Await(t, readDone)
		_ = cmd.Wait()
	}()
	for range 2 {
		select {
		case line := <-lines:
			var snapshot struct {
				Schema string `json:"schema_version"`
				Routes []struct {
					Name string  `json:"name"`
					Live *string `json:"live_node"`
				} `json:"routes"`
				Connections []connectionView `json:"connections"`
			}
			us1Must(t, json.Unmarshal([]byte(line), &snapshot))
			if snapshot.Schema != "v1" || len(snapshot.Routes) != 1 || snapshot.Routes[0].Name != "a" ||
				snapshot.Routes[0].Live == nil || *snapshot.Routes[0].Live != us5Fast || len(snapshot.Connections) != matching {
				t.Fatalf("unexpected live watch snapshot: %s", line)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("watch did not emit a live snapshot")
		}
	}
	us1Must(t, cmd.Process.Signal(os.Interrupt))
	select {
	case <-readDone:
	case <-time.After(time.Second):
		t.Fatal("watch did not exit after SIGINT")
	}
	var exited *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exited) || exited.ExitCode() != 130 || strings.Contains(stderr.String(), "\x1b[") {
		t.Fatalf("watch did not restore terminal control: %v %q", err, &stderr)
	}
}

func us5ConnectionServer(t *testing.T, handler http.HandlerFunc) *Server {
	t.Helper()
	s, _ := unitServer(t)
	controller := httptest.NewServer(handler)
	t.Cleanup(controller.Close)
	var err error
	s.discovery, err = makeDiscovery(s.paths, controller.Listener.Addr().String())
	us1Must(t, err)
	d := s.discovery
	_, err = store.EnsureCoreSecret(s.state, strings.Repeat("d", 64))
	us1Must(t, err)
	us1Must(t, s.state.WriteJSONAtomic(core.RuntimeFile, core.CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			Platform: d.Platform,
			CoreIdentity: route.CoreIdentity{
				BootSession: d.BootSession, StartTime: d.StartTime,
				BootID: d.BootID, PID: d.PID, Starttime: d.Starttime,
			},
			UID: d.UID, ExeDev: d.ExeDev, ExeIno: d.ExeIno,
		},
		ControllerListen: d.Listen,
	}))
	s.opts.SettlementTimeout = 5 * time.Second
	s.shutdown.requested = make(chan struct{})
	s.shutdown.streamCancel = func() {}
	s.shutdown.probeDispatchCancel = func() {}
	return s
}

func TestUnitDaemonConnectionDeletesRespectRecoveryAndChunkedBodies(t *testing.T) {
	var calls atomic.Int32
	s := us5ConnectionServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"connections":[]}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	paths := []string{"/v1/connections/fixture-id", "/v1/connections"}
	s.pendingStateDirSync = true
	s.opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
		if name == "." && op == stateSync {
			return unix.EIO
		}
		return perform()
	}
	for _, path := range paths {
		w := us5InProcessRequest(s, context.Background(), http.MethodDelete, path, "")
		info := us5Error(t, us5RecorderReply(t, w, 500), "internal_error")
		if info.Details["reason"] != "tx_finalization_failed" {
			t.Fatalf("DELETE %s bypassed pending directory sync: %+v", path, info)
		}
	}
	s.opts.stateIO = nil
	const txID = "1111111111111111"
	s.current.CommittedTxID = txID
	us1Must(t, store.WriteApplyTransaction(s.state, store.ApplyTransaction{
		TxID: txID, Operation: "apply", State: "isolation_unverified", BlockingReason: "identity_unverified",
		PendingLastRecord: &store.ApplyLastRecord{TxID: txID, Operation: "apply", Outcome: "failed_unrecovered"},
	}))
	for _, path := range paths {
		w := us5InProcessRequest(s, context.Background(), http.MethodDelete, path, "")
		us5Error(t, us5RecorderReply(t, w, 409), "recovery_required")
	}
	receipt, err := store.ReadApplyLastRecord(s.state)
	us1Must(t, err)
	if s.pendingStateDirSync || receipt == nil || receipt.TxID != txID || calls.Load() != 0 {
		t.Fatal("connection handlers did not settle the WAL before any controller request")
	}
	us1Must(t, s.removeTx())
	for _, path := range paths {
		for _, body := range []string{" ", ""} {
			request := httptest.NewRequest(http.MethodDelete, path, strings.NewReader(body))
			request.ContentLength = -1
			request.TransferEncoding = []string{"chunked"}
			request.Header.Set("Authorization", "Bearer "+s.discovery.Token)
			w := httptest.NewRecorder()
			before := calls.Load()
			s.handler().ServeHTTP(w, request)
			if body == "" {
				us5RecorderReply(t, w, 200)
				if calls.Load() <= before {
					t.Fatalf("empty chunked DELETE %s never reached the controller", path)
				}
			} else {
				us5Error(t, us5RecorderReply(t, w, 400), "invalid_request")
				if calls.Load() != before {
					t.Fatalf("nonempty chunked DELETE %s reached the controller", path)
				}
			}
		}
	}
}

func TestUnitDaemonConnectionsStalledResponseDeadline(t *testing.T) {
	headers := make(chan struct{}, 3)
	var writes atomic.Int32
	s := us5ConnectionServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/connections" {
			writes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		headers <- struct{}{}
		<-r.Context().Done()
	})
	s.opts.SettlementTimeout = 200 * time.Millisecond
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		w := us5InProcessRequest(s, context.Background(), method, "/v1/connections", "")
		us5Error(t, us5RecorderReply(t, w, 504), "request_timeout")
		us2Await(t, headers)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- us5InProcessRequest(s, ctx, http.MethodGet, "/v1/connections", "") }()
	us2Await(t, headers)
	cancel()
	select {
	case w := <-done:
		us5Error(t, us5RecorderReply(t, w, 499), "request_canceled")
	case <-time.After(time.Second):
		t.Fatal("canceled connection snapshot did not return")
	}
	if writes.Load() != 0 {
		t.Fatal("bulk close sent a DELETE after an incomplete snapshot")
	}
}

func us5ConnectionWireFormats(t *testing.T) {
	rows := map[string]string{
		"name-wins":   `{"id":"name-wins","metadata":{"inboundName":"hoopa-in::a","inboundPort":"10809","host":"match.test","destinationPort":"443","sourceIP":"::1","sourcePort":30000},"chains":["node"],"download":7}`,
		"port-string": `{"id":"port-string","metadata":{"inboundPort":"10808","host":"match.test","destinationPort":80}}`,
		"port-number": `{"id":"port-number","metadata":{"inboundPort":10809,"host":"match.test"}}`,
		"unmatched":   `{"id":"unmatched","metadata":{"inboundName":"hoopa-in::unknown","inboundPort":"invalid","host":"match.test"}}`,
	}
	blocked := make(chan struct{})
	release := make(chan struct{})
	finishClose := sync.OnceFunc(func() { close(release) })
	defer finishClose()
	var mu sync.Mutex
	var failures atomic.Bool
	failures.Store(true)
	s := us5ConnectionServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			var data []string
			for id, row := range rows {
				data = append(data, row)
				if id == "name-wins" && r.URL.RawQuery == "" && !failures.Load() {
					data = append(data, row)
				}
			}
			fmt.Fprintf(w, `{"downloadTotal":21,"uploadTotal":12,"connections":[%s]}`, strings.Join(data, ","))
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			close(blocked)
			<-release
			clear(rows)
			rows["new"] = `{"id":"new","metadata":{"inboundPort":99}}`
			w.WriteHeader(204)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			id := strings.TrimPrefix(r.URL.Path, "/connections/")
			if id == "unmatched" || id == "port-number" {
				t.Errorf("filtered close requested unrelated ID %s", id)
			}
			if failures.Load() {
				w.WriteHeader(500)
				return
			}
			delete(rows, id)
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected controller operation %s %s", r.Method, r.URL)
			w.WriteHeader(404)
		}
	})
	for name, port := range map[string]uint16{"a": 10808, "b": 10809} {
		s.current.Routes[name] = store.ActiveRouteState{
			Type: "pinned", Status: "available", ListenHost: "127.0.0.1", ListenPort: port,
			ProxyURL: route.ListenProxyURL("127.0.0.1", port),
		}
	}
	us1Must(t, s.state.WriteJSONAtomic(store.RuntimeStateFile, s.current))
	s.publishMemory(s.current)
	request := func(method, path string) *httptest.ResponseRecorder {
		return us5InProcessRequest(s, context.Background(), method, path, "")
	}
	decode := func(w *httptest.ResponseRecorder) us1RPC {
		t.Helper()
		if w.Code != 200 {
			t.Fatalf("connection operation returned %d %s", w.Code, w.Body)
		}
		var reply us1RPC
		us1Must(t, json.Unmarshal(w.Body.Bytes(), &reply))
		return reply
	}
	view := us5Decode[connectionSnapshot](t, decode(request(http.MethodGet, "/v1/connections")))
	want := map[string]string{"name-wins": "a", "port-string": "a", "port-number": "b", "unmatched": ""}
	if len(view.Connections) != 4 || view.DownloadTotal != 21 || view.UploadTotal != 12 {
		t.Fatalf("unexpected decoded connection snapshot: %+v", view)
	}
	for _, entry := range view.Connections {
		if entry.Route != want[entry.ID] || entry.Chains == nil ||
			(entry.ID == "name-wins" && (entry.Source != "[::1]:30000" || entry.Destination != "match.test:443" || entry.Download != 7)) {
			t.Fatalf("incorrect connection attribution or projection: %+v", entry)
		}
	}
	if invalid := request(http.MethodDelete, "/v1/connections?route="); invalid.Code != 400 {
		t.Fatalf("empty filter widened close-all: %d %s", invalid.Code, invalid.Body)
	}
	counts := us5Decode[closeConnectionsResult](t, decode(request(http.MethodDelete, "/v1/connections?route=a&host=match")))
	if counts.MatchedCount != 2 || counts.RequestedCount != 0 || counts.RemainingMatchedCount != 2 ||
		!slices.Equal(counts.FailedIDs, []string{"name-wins", "port-string"}) {
		t.Fatalf("incorrect partial failure accounting: %+v", counts)
	}
	failures.Store(false)
	counts = us5Decode[closeConnectionsResult](t, decode(request(http.MethodDelete, "/v1/connections?route=a&host=match")))
	if counts.MatchedCount != 2 || counts.RequestedCount != 2 || counts.RemainingMatchedCount != 0 || counts.FailedIDs == nil {
		t.Fatalf("duplicate IDs inflated close counters: %+v", counts)
	}
	view = us5Decode[connectionSnapshot](t, decode(request(http.MethodGet, "/v1/connections")))
	if len(view.Connections) != 2 || !slices.ContainsFunc(view.Connections, func(c connectionView) bool { return c.ID == "unmatched" }) {
		t.Fatalf("filtered close removed the unmatched connection: %+v", view)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(http.MethodDelete, "/v1/connections") }()
	us2Await(t, blocked)
	s.shutdown.drain()
	settled := make(chan struct{})
	go func() { s.shutdown.mutatingWG.Wait(); close(settled) }()
	select {
	case <-settled:
		t.Fatal("close-all was not tracked as an accepted mutation")
	case <-time.After(20 * time.Millisecond):
	}
	finishClose()
	us2Await(t, settled)
	counts = us5Decode[closeConnectionsResult](t, decode(<-done))
	if counts.MatchedCount != 2 || counts.RequestedCount != 2 || counts.RemainingMatchedCount != 0 || counts.FailedIDs == nil {
		t.Fatalf("bulk close did not intersect the pre-close IDs with the later snapshot: %+v", counts)
	}
}
