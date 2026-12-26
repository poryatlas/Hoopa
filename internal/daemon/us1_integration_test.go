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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const us1Mihomo = "/bin/mihomo"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "_core-launch":
			fmt.Fprintln(os.Stderr, core.RunLaunchHelper(os.Args[2:]))
			os.Exit(3)
		case "_log-sink":
			store.InitProcessUmask()
			if err := core.RunLogSink(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		case "_us6-control":
			os.Exit(us6RunControlHelper(os.Args[2:]))
		case "_gate-daemon-fixture":
			if err := runGateDaemonTestProcess(os.Args[2], os.Args[3]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		case "-t":
			if len(os.Args) == 6 && os.Args[2] == "-d" && os.Args[3] == "/proc/self/fd/3" && os.Args[4] == "-f" && os.Args[5] == "/proc/self/fd/4" {
				if _, err := os.ReadFile(os.Args[5]); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				os.Exit(0)
			}
		case "-d":
			if len(os.Args) == 5 && os.Args[2] == "/proc/self/fd/3" && os.Args[3] == "-f" && os.Args[4] == "/proc/self/fd/4" {
				fmt.Fprintln(os.Stderr, runContractController(os.Args[4]))
				os.Exit(1)
			}
		case "_us1-probe-readonly":
			runtime.LockOSThread()
			if err := platform.DropCapabilitiesAndLockNoNewPrivs(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			f, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err == nil {
				f.Close()
				os.Remove(os.Args[2])
			}
			if !errors.Is(err, fs.ErrPermission) {
				fmt.Fprintln(os.Stderr, "Mihomo home accepted a write or returned an unexpected error", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

type us1Pause struct {
	entered chan struct{}
	resume  chan struct{}
}

type us1Fixture struct {
	t     *testing.T
	home  string
	paths store.Paths
	cli   string
	cfg   store.Config
	state *store.Root
	cache *store.Root
	input *store.Root
	pause chan us1Pause

	client *http.Client
	cancel context.CancelFunc
	done   chan error
}

func us1NewFixture(t *testing.T) *us1Fixture {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	return us1OpenFixture(t, home, paths, us1BuildCLI(t))
}

func us1BuildCLI(t *testing.T) string {
	t.Helper()
	version, err := exec.Command(us1Mihomo, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("official /bin/mihomo is required: %v\n%s", err, version)
	}
	t.Logf("mihomo -v\n%s", version)
	binary := filepath.Join(t.TempDir(), "hoopa")
	build := exec.Command("go", "build", "-mod=vendor", "-o", binary, "./cmd/hoopa")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOMODCACHE="+t.TempDir())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI fixture: %v\n%s", err, output)
	}
	return binary
}

func us1OpenFixture(t *testing.T, home string, paths store.Paths, binary string) *us1Fixture {
	t.Helper()
	t.Setenv("CLASH_CONFIG_STRING", "invalid [fixture\n")
	var err error
	f := &us1Fixture{
		t: t, home: home, paths: paths, cli: binary, cfg: store.DefaultConfig(),
		pause:  make(chan us1Pause, 1),
		client: &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 15 * time.Second},
	}
	f.input, err = store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	f.cache, err = store.OpenRoot(paths.CacheDir, true)
	us1Must(t, err)
	f.state, err = store.OpenRoot(paths.StateDir, true)
	us1Must(t, err)
	f.cfg.Core.Binary = us1Mihomo
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(us1Ports(t, 2))
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	subDir, err := f.input.MkdirAll("subscriptions")
	us1Must(t, err)
	subDir.Close()
	subDir, err = f.cache.MkdirAll("subscriptions")
	us1Must(t, err)
	subDir.Close()
	us1WriteYAML(t, f.input, "subscriptions/fixture.yaml", sub.SubscriptionSource{
		SchemaVersion: "v1", Name: "fixture", SourceType: "file",
		SourcePath: filepath.Join(home, "fixture-source.yaml"), Fetch: store.FetchConfig{Mode: "direct"},
	})
	t.Cleanup(func() {
		if f.cancel != nil {
			f.cancel()
		}
		if f.done != nil {
			select {
			case err := <-f.done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(15 * time.Second):
				t.Error("test daemon did not shut down")
			}
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		record, err := core.ReadRuntime(f.state)
		if err == nil && record != nil {
			fd, err := core.OpenManagedPidfd(cleanup, *record)
			if err == nil {
				err = core.StopVerified(cleanup, fd)
				unix.Close(fd)
			}
			if err != nil && !core.IsStaleProcess(err) {
				t.Errorf("stop managed PID during cleanup: %v", err)
			}
			_, err = core.WaitLogSinkDrained(cleanup, f.state)
			if err != nil {
				t.Error(err)
			}
		}
		if home, err := f.state.OpenDir(core.HomeDir); err == nil {
			if err := home.SetDirMode(store.PrivateDirMode); err != nil {
				t.Error(err)
			}
			_ = home.Close()
		}
		_ = f.state.Close()
		_ = f.input.Close()
		_ = f.cache.Close()
	})
	return f
}

func (f *us1Fixture) start() {
	f.t.Helper()
	f.startWithOptions(Options{afterWAL: func(ctx context.Context) {
		select {
		case pause := <-f.pause:
			close(pause.entered)
			select {
			case <-pause.resume:
			case <-ctx.Done():
			}
		default:
		}
	}})
}

func (f *us1Fixture) startWithOptions(opts Options) {
	f.t.Helper()
	f.runWithOptions(opts)
	f.waitForDaemon(f.done)
}

func (f *us1Fixture) runWithOptions(opts Options) {
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	done := make(chan error, 1)
	f.done = done
	go func() { done <- Run(ctx, f.paths, opts) }()
}

func (f *us1Fixture) waitForDaemon(done <-chan error) {
	f.t.Helper()
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		select {
		case err := <-done:
			f.done = nil
			f.t.Fatalf("daemon exited before discovery: %v", err)
		default:
		}
		if _, err := f.discovery(); err == nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	f.t.Fatal("daemon discovery was not published")
}

func (f *us1Fixture) stopControl() {
	f.t.Helper()
	f.api(http.MethodPost, "/v1/daemon/stop", struct{}{}, http.StatusOK)
	select {
	case err := <-f.done:
		f.done = nil
		us1Must(f.t, err)
	case <-time.After(10 * time.Second):
		f.t.Fatal("daemon did not finish stopping")
	}
}

func us1Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func us1WriteYAML(t *testing.T, root *store.Root, path string, value any) {
	t.Helper()
	data, err := yaml.Marshal(value)
	us1Must(t, err)
	us1Must(t, root.WriteFileAtomic(path, data, store.PrivateFileMode))
}

func us1Addr(ports []uint16) (controller, daemon string) {
	return fmt.Sprintf("127.0.0.1:%d", ports[0]), fmt.Sprintf("127.0.0.1:%d", ports[1])
}

func us1Ports(t *testing.T, n int) []uint16 {
	t.Helper()
	ports := make([]uint16, n)
	for i := range ports {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		us1Must(t, err)
		defer l.Close()
		ports[i] = uint16(l.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

type us1RPC struct {
	Data  json.RawMessage  `json:"data"`
	Error *store.ErrorInfo `json:"error"`
}

func (f *us1Fixture) discovery() (store.DaemonDiscovery, error) {
	root, err := f.paths.OpenRuntime(false)
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	defer root.Close()
	return store.ReadDaemonDiscovery(root)
}

func (f *us1Fixture) request(ctx context.Context, method, path string, body any) (*http.Response, error) {
	d, err := f.discovery()
	if err != nil {
		return nil, err
	}
	var input io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		input = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+d.Listen+path, input)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	return f.client.Do(req)
}

func (f *us1Fixture) api(method, path string, body any, code int) us1RPC {
	f.t.Helper()
	resp, err := f.request(context.Background(), method, path, body)
	us1Must(f.t, err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	us1Must(f.t, err)
	if resp.StatusCode != code {
		f.t.Fatalf("%s %s returned HTTP %d, want %d: %s", method, path, resp.StatusCode, code, out)
	}
	var reply us1RPC
	us1Must(f.t, json.Unmarshal(out, &reply))
	return reply
}

func (f *us1Fixture) command(args ...string) ([]byte, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.cli, append([]string{"--home", f.home, "--json"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if cmd.ProcessState == nil || (err != nil && cmd.ProcessState.ExitCode() < 0) {
		f.t.Errorf("CLI command failed: %q: %v %s", args, err, &stderr)
		return stdout.Bytes(), -1
	}
	return stdout.Bytes(), cmd.ProcessState.ExitCode()
}

func (f *us1Fixture) cliJSON(exit int, args ...string) us1RPC {
	f.t.Helper()
	out, got := f.command(args...)
	if got != exit {
		f.t.Fatalf("CLI %q exit %d, want %d: %s", args, got, exit, out)
	}
	var reply us1RPC
	us1Must(f.t, json.Unmarshal(out, &reply))
	return reply
}

func (f *us1Fixture) apply(starts, reloads int) applyResult {
	f.t.Helper()
	reply := f.cliJSON(0, "apply")
	var record applyResult
	us1Must(f.t, json.Unmarshal(reply.Data, &record))
	if record.Starts != starts || record.Reloads != reloads {
		f.t.Fatalf("apply counts %d starts/%d reloads, want %d/%d: %s", record.Starts, record.Reloads, starts, reloads, reply.Data)
	}
	return record
}

func (f *us1Fixture) record() *core.CoreRuntimeState {
	f.t.Helper()
	r, err := core.ReadRuntime(f.state)
	us1Must(f.t, err)
	if r == nil {
		f.t.Fatal("managed process record missing")
	}
	return r
}

func (f *us1Fixture) subscription(comment string, upstreams map[string]*us1Upstream) {
	f.t.Helper()
	var proxies []map[string]any
	names := make([]string, 0, len(upstreams))
	for name := range upstreams {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		addr := upstreams[name].server.Listener.Addr().(*net.TCPAddr)
		proxies = append(proxies, map[string]any{"name": name, "type": "http", "server": addr.IP.String(), "port": addr.Port})
	}
	f.cacheProxies(comment, proxies)
}

func (f *us1Fixture) cacheProxies(comment string, proxies []map[string]any) {
	f.t.Helper()
	raw, err := yaml.Marshal(map[string]any{"proxies": proxies})
	us1Must(f.t, err)
	if comment != "" {
		raw = append([]byte("# "+comment+"\n"), raw...)
	}
	digest := store.SHA256Hex(raw)
	us1Must(f.t, f.cache.WriteFileAtomic("subscriptions/fixture."+digest+".raw.yaml", raw, store.PrivateFileMode))
	now := time.Now().UTC()
	us1Must(f.t, f.cache.WriteJSONAtomic("subscriptions/fixture.meta.json", sub.SubscriptionCacheMeta{
		Name: "fixture", HasValidCache: true, LastValidAt: &now, LastValidSHA256: digest,
		NodeCount: len(proxies), LastAttemptAt: &now, LastStatus: "ok",
	}))
}

func us1Route(name string, typ route.Type, bind string, port uint16, nodes ...string) route.Route {
	return route.Route{
		Name: name, Type: typ, ListenHost: bind, ListenPort: port,
		Subscriptions: []string{"fixture"}, Filter: route.Filter{Nodes: nodes},
	}
}

func (f *us1Fixture) routes(routes ...route.Route) {
	f.t.Helper()
	us1WriteYAML(f.t, f.input, store.RoutesFile, route.File{SchemaVersion: "v1", Routes: routes})
}

func (f *us1Fixture) policy() {
	f.t.Helper()
	us1WriteYAML(f.t, f.input, "routing.yaml", policy.RoutingPolicy{
		SchemaVersion: "v1",
		GFWList:       policy.GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
		Whitelist:     []policy.Rule{{Type: "ip_cidr", Value: "127.0.0.1/32"}},
		Blacklist:     []policy.Rule{{Type: "ip_cidr", Value: "127.0.0.1/32"}, {Type: "domain", Value: "upstream.invalid"}},
	})
}

type us1Upstream struct {
	server  *httptest.Server
	request atomic.Int64
	streams atomic.Int64
	chunks  chan string
}

func us1MockProxy(t *testing.T, label string) *us1Upstream {
	t.Helper()
	u := &us1Upstream{chunks: make(chan string, 8)}
	done := make(chan struct{})
	var active sync.WaitGroup
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			u.request.Add(1)
			fmt.Fprintln(w, label)
			return
		}
		active.Add(1)
		defer active.Done()
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(stream, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if stream.Flush() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		inner, err := http.ReadRequest(stream.Reader)
		if err != nil {
			return
		}
		defer inner.Body.Close()
		u.request.Add(1)
		_ = conn.SetDeadline(time.Time{})
		if inner.URL.Path != "/stream" {
			fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n", len(label)+1, label)
			stream.Flush()
			return
		}
		u.streams.Add(1)
		fmt.Fprint(stream, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		for {
			select {
			case chunk := <-u.chunks:
				fmt.Fprintf(stream, "%x\r\n%s\r\n", len(chunk), chunk)
				if stream.Flush() != nil {
					return
				}
			case <-done:
				return
			}
		}
	}))
	t.Cleanup(func() {
		close(done)
		u.server.Close()
		active.Wait()
	})
	return u
}

func us1Origin(t *testing.T, host, label string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	us1Must(t, err)
	var count atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		fmt.Fprintln(w, label)
	}))
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return server, &count
}

func us1RouteURL(r route.Route) string { return route.ListenProxyURL(r.ListenHost, r.ListenPort) }

func us1Through(proxy string) *http.Client {
	target, _ := url.Parse(proxy)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(target), DisableKeepAlives: true}, Timeout: 8 * time.Second}
}

func us1Get(t *testing.T, proxy, target, want string) {
	t.Helper()
	response, err := us1Through(proxy).Get(target)
	us1Must(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	us1Must(t, err)
	if response.StatusCode != 200 || strings.TrimSpace(string(body)) != want {
		t.Fatalf("proxy %s to %s returned HTTP %d %q, want %q", proxy, target, response.StatusCode, body, want)
	}
}

func us1Stream(t *testing.T, proxy, target string, upstream *us1Upstream) (*http.Response, *bufio.Reader) {
	t.Helper()
	upstream.chunks <- "first\n"
	client := us1Through(proxy)
	client.Timeout = 45 * time.Second
	response, err := client.Get(target)
	us1Must(t, err)
	t.Cleanup(func() { response.Body.Close() })
	if response.StatusCode != http.StatusOK {
		t.Fatalf("stream returned HTTP %d", response.StatusCode)
	}
	reader := bufio.NewReader(response.Body)
	us1Line(t, reader, "first\n")
	return response, reader
}

func us1Line(t *testing.T, reader *bufio.Reader, want string) {
	t.Helper()
	got, err := reader.ReadString('\n')
	if err != nil || got != want {
		t.Fatalf("stream chunk %q, want %q: %v", got, want, err)
	}
}

func (f *us1Fixture) assertInboundNames(expected ...string) {
	f.t.Helper()
	record := f.record()
	secret, err := store.ReadCoreSecret(f.state)
	us1Must(f.t, err)
	req, err := http.NewRequest(http.MethodGet, "http://"+record.ControllerListen+"/connections", nil)
	us1Must(f.t, err)
	req.Header.Set("Authorization", "Bearer "+secret)
	response, err := f.client.Do(req)
	us1Must(f.t, err)
	defer response.Body.Close()
	var connections struct {
		Connections []struct {
			Metadata struct {
				InboundName string `json:"inboundName"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	us1Must(f.t, json.NewDecoder(response.Body).Decode(&connections))
	var names []string
	for _, connection := range connections.Connections {
		names = append(names, connection.Metadata.InboundName)
	}
	for _, name := range expected {
		if !slices.Contains(names, "hoopa-in::"+name) {
			f.t.Fatalf("connection tracking lacks inbound %q: %v", name, names)
		}
	}
}

func (f *us1Fixture) assertRestrictedCore() {
	f.t.Helper()
	record := f.record()
	proc := fmt.Sprintf("/proc/%d", record.PID)
	status, err := os.ReadFile(filepath.Join(proc, "status"))
	us1Must(f.t, err)
	values := map[string]string{}
	for _, line := range strings.Split(string(status), "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok {
			values[key] = strings.TrimSpace(value)
		}
	}
	if values["NoNewPrivs"] != "1" {
		f.t.Fatalf("NoNewPrivs: %q", values["NoNewPrivs"])
	}
	for _, mask := range []string{"CapEff", "CapPrm"} {
		caps, err := strconv.ParseUint(values[mask], 16, 64)
		us1Must(f.t, err)
		if caps&(1<<unix.CAP_DAC_OVERRIDE) != 0 {
			f.t.Fatalf("CAP_DAC_OVERRIDE retained in %s", mask)
		}
	}
	env, err := os.ReadFile(filepath.Join(proc, "environ"))
	us1Must(f.t, err)
	if bytes.Contains(env, []byte("CLASH_CONFIG_STRING=")) {
		f.t.Fatal("ambient CLASH config reached Mihomo")
	}
	pinnedHome := filepath.Join(proc, "fd", "3")
	info, err := os.Stat(pinnedHome)
	us1Must(f.t, err)
	if info.Mode().Perm() != 0o500 {
		f.t.Fatalf("Mihomo home has mode %04o", info.Mode().Perm())
	}
	probe := exec.Command("/proc/self/exe", "_us1-probe-readonly", filepath.Join(pinnedHome, "cache.db"))
	if output, err := probe.CombinedOutput(); err != nil {
		f.t.Fatalf("sealed home write probe: %v %s", err, output)
	}
	f.assertNoCacheDB()
}

func (f *us1Fixture) assertNoCacheDB() {
	f.t.Helper()
	names, err := f.state.ReadDirNames(core.HomeDir)
	us1Must(f.t, err)
	for _, name := range names {
		if !store.IsGeoDataFile(name) {
			f.t.Errorf("unexpected Mihomo home entry %q", name)
		}
	}
}

func us1NoZombieChildren(t *testing.T) {
	t.Helper()
	tasks, err := os.ReadDir("/proc/self/task")
	us1Must(t, err)
	for _, task := range tasks {
		children, err := os.ReadFile(filepath.Join("/proc/self/task", task.Name(), "children"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		us1Must(t, err)
		for _, pid := range strings.Fields(string(children)) {
			stat, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			us1Must(t, err)
			state := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
			if len(state) != 0 && state[0] == "Z" {
				t.Fatalf("direct child %s is a zombie", pid)
			}
		}
	}
}

func TestUS1MultiRouteIsolationAndFailClosed(t *testing.T) {
	f := us1NewFixture(t)
	firstUpstream, secondUpstream := us1MockProxy(t, "first-upstream"), us1MockProxy(t, "second-upstream")
	upstreams := map[string]*us1Upstream{"first": firstUpstream, "second": secondUpstream}
	v4, direct4 := us1Origin(t, "127.0.0.1", "direct-v4")
	v6, direct6 := us1Origin(t, "::1", "direct-v6")
	ports := us1Ports(t, 4)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	us1Must(t, store.WriteConfig(f.input, f.cfg))

	ruleRoute := us1Route("routing", route.RuleRouted, "127.0.0.1", ports[2], "fixture::first", "fixture::second")
	pinned := us1Route("pinned", route.Pinned, "::1", ports[3], "fixture::second")
	external := route.Route{Name: "sidecar", Type: route.External, ProxyURL: firstUpstream.server.URL}
	f.routes(ruleRoute, pinned, external)
	f.subscription("", upstreams)
	f.policy()
	f.start()

	f.cliJSON(0, "daemon", "status")
	first := f.apply(1, 0)
	firstPID := f.record()
	if len(first.VerifiedListeners) != 2 || !first.VerifiedListeners[0].VerifiedByPID || !first.VerifiedListeners[1].VerifiedByPID {
		t.Fatalf("first apply returned unverified listeners: %+v", first.VerifiedListeners)
	}
	f.assertRestrictedCore()
	selectionPath := "/v1/groups/" + ruleRoute.Name + "/select"
	stale := f.api(http.MethodPut, selectionPath, map[string]any{"node": "fixture::first", "generation": first.Generation + 1}, http.StatusConflict)
	if stale.Error == nil || stale.Error.Code != "generation_conflict" {
		t.Fatalf("generation-only guard returned %+v", stale)
	}
	f.api(http.MethodPut, selectionPath, map[string]any{"node": "fixture::first", "generation": first.Generation}, http.StatusOK)
	f.api(http.MethodPut, selectionPath, map[string]any{"node": "fixture::first", "snapshot_id": first.SnapshotID}, http.StatusOK)

	// Keep one connection on each inbound open while exercising both.
	aStream, _ := us1Stream(t, us1RouteURL(ruleRoute), "http://upstream.invalid/stream", firstUpstream)
	bStream, _ := us1Stream(t, us1RouteURL(pinned), v4.URL+"/stream", secondUpstream)
	f.assertInboundNames(ruleRoute.Name, pinned.Name)
	us1Get(t, us1RouteURL(ruleRoute), v4.URL+"/whitelist", "direct-v4")
	us1Get(t, us1RouteURL(ruleRoute), v6.URL+"/default", "direct-v6")
	us1Get(t, us1RouteURL(ruleRoute), "http://upstream.invalid/blacklist", "first-upstream")
	us1Get(t, us1RouteURL(pinned), v4.URL+"/pinned", "second-upstream")
	us1Get(t, external.ProxyURL, "http://external.invalid/sidecar", "first-upstream")
	if direct4.Load() != 1 || direct6.Load() != 1 || firstUpstream.request.Load() != 3 || secondUpstream.request.Load() != 2 {
		t.Fatalf("unexpected direct/proxy counts v4=%d v6=%d upstream-a=%d upstream-b=%d",
			direct4.Load(), direct6.Load(), firstUpstream.request.Load(), secondUpstream.request.Load())
	}
	f.cliJSON(0, "env", "resolve", pinned.Name)
	f.cliJSON(0, "env", "resolve", external.Name)
	aStream.Body.Close()
	bStream.Body.Close()

	noop := f.apply(0, 0)
	if noop.Action != "noop" || noop.Generation != first.Generation {
		t.Fatalf("idempotent apply changed publication: %+v", noop)
	}
	f.cfg.Core.LogLevel = "info"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	reload := f.apply(0, 1)
	if f.record().PID != firstPID.PID {
		t.Fatal("YAML-only reload changed PID")
	}

	pinned.NoProxy = []string{"internal.invalid"}
	f.routes(ruleRoute, pinned, external)
	metadata := f.apply(0, 0)
	if metadata.SnapshotID == reload.SnapshotID {
		t.Fatal("no_proxy metadata did not create a new snapshot")
	}
	f.subscription("comment-only input change", upstreams)
	comment := f.apply(0, 0)
	if comment.SnapshotID == metadata.SnapshotID || f.record().PID != firstPID.PID {
		t.Fatal("subscription comment did not commit metadata on the same PID")
	}

	t.Run("offline_seqlock_and_detached_commit", func(t *testing.T) {
		f.assertPausedApply(t, ruleRoute, pinned, external)
	})
	t.Run("failed_reload_restores_LKG", func(t *testing.T) {
		held, err := net.Listen("tcp4", "127.0.0.1:0")
		us1Must(t, err)
		defer held.Close()
		before, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
		us1Must(t, err)
		hoisted := us1Route("occupied", route.Pinned, "127.0.0.1", uint16(held.Addr().(*net.TCPAddr).Port), "fixture::first")
		f.routes(ruleRoute, pinned, external, hoisted)
		reply := f.cliJSON(7, "apply")
		if reply.Error == nil || reply.Error.Code != "apply_rolled_back" {
			t.Fatalf("expected verified automatic rollback: %+v", reply)
		}
		after, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
		us1Must(t, err)
		receipt, err := store.ReadApplyLastRecord(f.state)
		us1Must(t, err)
		if before.ActiveSnapshotID != after.ActiveSnapshotID || receipt.Outcome != "rolled_back" ||
			receipt.Reloads != 2 || receipt.Starts != 0 || after.CoreHealth != "healthy" {
			t.Fatalf("LKG rollback state=%+v receipt=%+v", after, receipt)
		}
		f.routes(ruleRoute, pinned, external)
	})

	empty := pinned
	empty.Filter = route.Filter{Include: []string{"^no-match$"}}
	f.routes(ruleRoute, empty, external)
	blocked := f.cliJSON(3, "apply")
	if blocked.Error == nil || blocked.Error.Code != "validation_failed" {
		t.Fatalf("empty block did not fail validation: %+v", blocked)
	}
	receipt, err := store.ReadApplyLastRecord(f.state)
	us1Must(t, err)
	if receipt.Starts != 0 || receipt.Reloads != 0 || f.record().PID != firstPID.PID {
		t.Fatalf("empty block mutated the core: %+v", receipt)
	}
	us1Get(t, us1RouteURL(pinned), v4.URL+"/retained", "second-upstream")

	empty.EmptyPolicy = "reject"
	f.routes(ruleRoute, empty, external)
	reject := f.apply(0, 1)
	bundle, err := store.ReadSnapshot(f.state, reject.SnapshotID)
	us1Must(t, err)
	var compiled struct {
		Groups []struct {
			Name string `yaml:"name"`
		} `yaml:"proxy-groups"`
	}
	us1Must(t, yaml.Unmarshal(bundle.YAML, &compiled))
	if slices.ContainsFunc(compiled.Groups, func(group struct {
		Name string `yaml:"name"`
	}) bool {
		return group.Name == "hoopa-route::pinned"
	}) {
		t.Fatal("empty-rejected selector was emitted in Mihomo YAML")
	}
	var routes struct{ Routes []routeView }
	us1Must(t, json.Unmarshal(f.api("GET", "/v1/routes", nil, 200).Data, &routes))
	i := slices.IndexFunc(routes.Routes, func(r routeView) bool { return r.Name == pinned.Name })
	if i < 0 || !routes.Routes[i].EmptyRejected || !routes.Routes[i].SelectionSynced ||
		routes.Routes[i].LiveNode == nil || *routes.Routes[i].LiveNode != "" {
		t.Fatalf("empty-rejected route view: %+v", routes.Routes)
	}
	var groups struct{ Groups []groupView }
	us1Must(t, json.Unmarshal(f.api("GET", "/v1/groups", nil, 200).Data, &groups))
	i = slices.IndexFunc(groups.Groups, func(group groupView) bool { return group.Route == pinned.Name })
	if i < 0 || !groups.Groups[i].EmptyRejected || groups.Groups[i].All == nil || len(groups.Groups[i].All) != 0 {
		t.Fatalf("empty-rejected group view: %+v", groups.Groups)
	}
	var nodes struct {
		EmptyRejected bool `json:"empty_rejected"`
		Nodes         []nodeView
		Candidates    []string
	}
	us1Must(t, json.Unmarshal(f.api("GET", "/v1/groups/pinned/nodes", nil, 200).Data, &nodes))
	if !nodes.EmptyRejected || nodes.Nodes == nil || nodes.Candidates == nil || len(nodes.Nodes)+len(nodes.Candidates) != 0 {
		t.Fatalf("empty-rejected node view: %+v", nodes)
	}
	f.cliJSON(6, "select", pinned.Name, "1")
	us1RejectConnect(t, empty, v4.Listener.Addr().String(), direct4)

	t.Run("unknown_loaded_geodata_restarts", func(t *testing.T) {
		var legacy map[string]json.RawMessage
		us1Must(t, f.state.ReadJSON(core.RuntimeFile, &legacy))
		delete(legacy, "loaded_geodata_digests")
		us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, legacy))
		f.apply(1, 0)
		if now := f.record(); now.PID == firstPID.PID || now.LoadedGeoDataDigests == nil {
			t.Fatalf("legacy process was not replaced by one with known GeoData: %+v", now)
		}
	})
	f.assertNoCacheDB()
	us1NoZombieChildren(t)
}

func (f *us1Fixture) assertPausedApply(t *testing.T, ruleRoute, pinned, external route.Route) {
	t.Helper()
	pause := us1Pause{entered: make(chan struct{}), resume: make(chan struct{})}
	var resume sync.Once
	defer resume.Do(func() { close(pause.resume) })
	f.pause <- pause
	f.cfg.Core.LogLevel = "warning"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	pinned.NoProxy = append(pinned.NoProxy, "after-commit.invalid")
	f.routes(ruleRoute, pinned, external)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requestDone := make(chan error, 1)
	go func() {
		response, err := f.request(ctx, http.MethodPost, "/v1/apply", struct{}{})
		if response != nil {
			response.Body.Close()
		}
		requestDone <- err
	}()
	select {
	case <-pause.entered:
	case err := <-requestDone:
		t.Fatalf("apply returned before writing WAL: %v", err)
	case <-time.After(8 * time.Second):
		t.Fatal("apply did not reach durable W1")
	}
	tx, err := store.ReadApplyTransaction(f.state)
	us1Must(t, err)
	if tx == nil || tx.ExecMode != "reload" || !slices.Equal(tx.AffectedRoutes, []string{"pinned", "routing"}) {
		t.Fatalf("global reload did not reserve both managed routes: %+v", tx)
	}
	sentinel := filepath.Join(t.TempDir(), "spawned")
	for _, args := range [][]string{
		{"env", "resolve", ruleRoute.Name},
		{"run", pinned.Name, "--", "/bin/sh", "-c", `printf spawned > "$1"`, "fixture", sentinel},
	} {
		reply := f.cliJSON(6, args...)
		if reply.Error == nil || reply.Error.Details["reason"] != "apply_in_progress" {
			t.Fatalf("offline command escaped the apply seqlock: %v %+v", args, reply)
		}
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("run executed while its route was reserved: %v", err)
	}
	f.cliJSON(0, "env", "resolve", external.Name)
	f.api("GET", "/v1/groups", nil, 409)
	f.api("GET", "/v1/groups/"+pinned.Name+"/nodes", nil, 409)
	var view struct{ Routes []routeView }
	us1Must(t, json.Unmarshal(f.api("GET", "/v1/routes", nil, 200).Data, &view))
	for _, r := range view.Routes {
		if r.GroupName != "" && (r.LiveNode != nil || r.SelectionSynced) {
			t.Fatalf("diagnostic view mixed live and committed data during apply: %+v", r)
		}
	}
	cancel()
	select {
	case err := <-requestDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("apply request did not observe the disconnect: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("apply request did not cancel")
	}

	concurrent := make(chan error, 1)
	go func() {
		for i := range 10 {
			var out []byte
			var exit int
			if i%2 == 0 {
				out, exit = f.command("env", "resolve", pinned.Name)
			} else {
				out, exit = f.command("run", pinned.Name, "--", "/bin/sh", "-c", `printf '%s\n' "$NO_PROXY"`)
				if exit == 0 {
					want := route.MergeNoProxy(f.cfg.Env.DefaultNoProxy, pinned.NoProxy)
					if strings.TrimSpace(string(out)) != strings.Join(want, ",") {
						concurrent <- fmt.Errorf("concurrent run inherited mixed state: %s", out)
						return
					}
					continue
				}
			}
			var result us1RPC
			if json.Unmarshal(out, &result) != nil {
				concurrent <- fmt.Errorf("malformed concurrent env reply: %s", out)
				return
			}
			switch exit {
			case 0:
				var resolved route.ResolvedRoute
				if err := json.Unmarshal(result.Data, &resolved); err != nil ||
					resolved.ProxyURL != us1RouteURL(pinned) || !slices.Contains(resolved.NoProxyList, "internal.invalid") ||
					!slices.Contains(resolved.NoProxyList, "after-commit.invalid") {
					concurrent <- fmt.Errorf("concurrent env returned mixed state: %s", out)
					return
				}
			case 6:
				if result.Error == nil || result.Error.Details["reason"] != "apply_in_progress" {
					concurrent <- fmt.Errorf("unexpected concurrent guard: %s", out)
					return
				}
			default:
				concurrent <- fmt.Errorf("unexpected concurrent env exit %d: %s", exit, out)
				return
			}
		}
		concurrent <- nil
	}()
	resume.Do(func() { close(pause.resume) })
	us1Must(t, <-concurrent)
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		record, err := store.ReadApplyLastRecord(f.state)
		us1Must(t, err)
		wal, err := store.ReadApplyTransaction(f.state)
		us1Must(t, err)
		if wal == nil && record != nil && record.TxID == tx.TxID {
			if record.Outcome != "applied" || record.Starts != 0 || record.Reloads != 1 {
				t.Fatalf("disconnected apply did not settle: %+v", record)
			}
			f.cliJSON(0, "env", "resolve", pinned.Name)
			if _, exit := f.command("run", pinned.Name, "--", "/bin/true"); exit != 0 {
				t.Fatalf("run after verification returned %d", exit)
			}
			live := platform.LocalCoreLiveness{State: f.state}
			owned, err := live.OwnsListener(pinned.ListenHost, pinned.ListenPort)
			us1Must(t, err)
			if !owned {
				t.Fatal("published listener is absent from the verified process")
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("disconnect left an unresolved WAL")
}

func us1RejectConnect(t *testing.T, r route.Route, target string, direct *atomic.Int64) {
	t.Helper()
	before := direct.Load()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(r.ListenHost, strconv.Itoa(int(r.ListenPort))), 2*time.Second)
	us1Must(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err == nil {
		defer response.Body.Close()
		if response.StatusCode == http.StatusOK {
			// A mixed listener can acknowledge CONNECT before the outbound
			// is chosen. Its rejected tunnel must carry no HTTP response.
			fmt.Fprintf(conn, "GET /must-not-escape HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
			if _, err := reader.ReadByte(); err == nil {
				t.Fatal("empty-rejected tunnel forwarded data")
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("empty-rejected tunnel stayed open instead of rejecting")
			}
		}
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("empty-rejected CONNECT did not terminate")
	}
	if direct.Load() != before {
		t.Fatal("empty-rejected pinned route reached the direct target")
	}
}

func TestUS1StreamUninterruptedOnRouteASwitch(t *testing.T) {
	f := us1NewFixture(t)
	first, second, sibling := us1MockProxy(t, "node-a"), us1MockProxy(t, "node-b"), us1MockProxy(t, "persistent-stream")
	upstreams := map[string]*us1Upstream{"first": first, "second": second, "sibling": sibling}
	ports := us1Ports(t, 5)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	ruleA := us1Route("rule-a", route.RuleRouted, "127.0.0.1", ports[2], "fixture::first", "fixture::second")
	pinnedA := us1Route("pinned-a", route.Pinned, "127.0.0.1", ports[3], "fixture::first", "fixture::second")
	routeB := us1Route("persistent", route.Pinned, "::1", ports[4], "fixture::sibling")
	f.routes(ruleA, pinnedA, routeB)
	f.subscription("", upstreams)
	f.policy()
	f.start()
	f.apply(1, 0)
	pid := f.record().PID
	last, err := f.state.ReadFile(store.ApplyLastFile)
	us1Must(t, err)

	stream, reader := us1Stream(t, us1RouteURL(routeB), "http://stream.invalid/stream", sibling)
	defer stream.Body.Close()
	for _, a := range []route.Route{ruleA, pinnedA} {
		t.Run(string(a.Type), func(t *testing.T) {
			us1Get(t, us1RouteURL(a), "http://upstream.invalid/before", "node-a")
			var result struct {
				Now             string
				Reloads         int
				SelectionSynced bool `json:"selection_synced"`
			}
			us1Must(t, json.Unmarshal(f.cliJSON(0, "select", a.Name, "2").Data, &result))
			if result.Reloads != 0 || !result.SelectionSynced || result.Now != "fixture::second" {
				t.Fatalf("unexpected selection result: %+v", result)
			}
			us1Get(t, us1RouteURL(a), "http://upstream.invalid/after", "node-b")
			chunk := a.Name + "\n"
			sibling.chunks <- chunk
			us1Line(t, reader, chunk)
			if sibling.streams.Load() != 1 {
				t.Fatalf("sibling stream reconnected %d times", sibling.streams.Load()-1)
			}
		})
	}
	f.assertInboundNames(routeB.Name)
	after, err := f.state.ReadFile(store.ApplyLastFile)
	us1Must(t, err)
	tx, err := store.ReadApplyTransaction(f.state)
	us1Must(t, err)
	if !bytes.Equal(last, after) || tx != nil || f.record().PID != pid {
		t.Fatal("a selector switch performed a whole-core publication")
	}

	// The production CLI daemon adopts the same data plane without starting
	// any children of its own. CLI stop waits for that exact daemon to exit.
	f.stopControl()
	f.cliJSON(4, "apply")
	f.cliJSON(0, "status", "--offline")
	sibling.chunks <- "control stopped\n"
	us1Line(t, reader, "control stopped\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := exec.CommandContext(ctx, f.cli, "--home", f.home, "daemon", "run", "--listen", f.cfg.Daemon.Listen)
	var stderr bytes.Buffer
	run.Stderr = &stderr
	us1Must(t, run.Start())
	done := make(chan error, 1)
	go func() { done <- run.Wait() }()
	f.waitForDaemon(done)
	f.cliJSON(0, "daemon", "status")
	f.cliJSON(0, "daemon", "stop")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("production daemon exited: %v %s", err, &stderr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stop returned before the CLI daemon exited")
	}
	if f.record().PID != pid {
		t.Fatal("daemon stop/re-adoption changed the managed core PID")
	}
	sibling.chunks <- "control re-adopted\n"
	us1Line(t, reader, "control re-adopted\n")
	if sibling.streams.Load() != 1 {
		t.Fatal("re-adoption caused a sibling reconnect")
	}
	f.assertNoCacheDB()
	us1NoZombieChildren(t)
}
