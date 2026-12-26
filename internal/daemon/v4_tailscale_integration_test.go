package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
	"go.yaml.in/yaml/v3"
)

type fakeTailscaleStubs struct {
	tailscaledPath string
	tailscalePath  string
	controlFile    string
}

func buildFakeTailscaleStubs(t *testing.T) fakeTailscaleStubs {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 required for stub tailscale integration tests: %v", err)
	}
	dir := t.TempDir()
	controlFile := filepath.Join(dir, "control.json")

	tailscaledScript := fmt.Sprintf(`#!%s
import json, os, signal, socket, sys, time

control_path = %q
sock_path = ""
state_dir = ""
socks_addr = ""
for arg in sys.argv[1:]:
    if arg.startswith("--socket="):
        sock_path = arg.split("=", 1)[1]
    elif arg.startswith("--statedir="):
        state_dir = arg.split("=", 1)[1]
    elif arg.startswith("--socks5-server="):
        socks_addr = arg.split("=", 1)[1]

if state_dir:
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, "daemon-launch.json"), "w") as f:
        json.dump({"pid": os.getpid(), "argv": sys.argv[1:], "env": dict(os.environ)}, f)

try:
    with open(control_path, "r") as f:
        control = json.load(f)
except FileNotFoundError:
    control = {}
if control.get("socket_delay"):
    time.sleep(control["socket_delay"])

if sock_path and os.path.exists(sock_path):
    try:
        os.unlink(sock_path)
    except OSError:
        pass

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(16)
srv.settimeout(0.1)

socks_srv = None
if socks_addr:
    host, port = socks_addr.rsplit(":", 1)
    host = host.strip("[]")
    socks_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socks_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    socks_srv.bind((host, int(port)))
    socks_srv.listen(8)

running = True
def handle_sig(signum, frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

while running:
    try:
        conn, _ = srv.accept()
        conn.close()
    except socket.timeout:
        pass
    except OSError:
        break

try:
    srv.close()
except OSError:
    pass
if socks_srv is not None:
    try:
        socks_srv.close()
    except OSError:
        pass
if sock_path and os.path.exists(sock_path):
    try:
        os.unlink(sock_path)
    except OSError:
        pass
if state_dir:
    with open(os.path.join(state_dir, "daemon-exit.json"), "w") as f:
        json.dump({"pid": os.getpid(), "clean": True}, f)
`, py, controlFile)

	tailscaleScript := fmt.Sprintf(`#!%s
import json, os, sys, time

control_path = %q
args = sys.argv[1:]
sock_path = ""
rest = []
for a in args:
    if a.startswith("--socket="):
        sock_path = a.split("=", 1)[1]
    else:
        rest.append(a)

state_file = sock_path + ".fake-state.json"
calls_file = sock_path + ".fake-calls.jsonl"

def load_json(p, default):
    try:
        with open(p, "r") as f:
            return json.load(f)
    except Exception:
        return default

def save_json(p, obj):
    tmp = p + ".tmp." + str(os.getpid())
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, p)

os.makedirs(os.path.dirname(calls_file) or ".", exist_ok=True)
with open(calls_file, "a") as f:
    f.write(json.dumps({"args": rest, "env": dict(os.environ)}) + "\n")

ctrl = load_json(control_path, {})
st = load_json(state_file, None)
if st is None:
    st = {
        "backend_state": ctrl.get("initial_backend_state", "Running"),
        "auth_url": ctrl.get("auth_url", "https://login.tailscale.com/a/fake-auth-001"),
        "dns_name": ctrl.get("dns_name", "devbox.tail123.ts.net."),
        "ips": ctrl.get("ips", ["100.64.0.42"]),
        "serve": ctrl.get("preexisting_serve", {"TCP": {}, "Web": {}}),
    }
    save_json(state_file, st)

if "override_backend_state" in ctrl and ctrl["override_backend_state"]:
    st["backend_state"] = ctrl["override_backend_state"]
    save_json(state_file, st)

if not rest:
    sys.exit(1)

cmd = rest[0]
if cmd == "status":
    if ctrl.get("status_delay"):
        time.sleep(ctrl["status_delay"])
    out = {
        "Version": "1.104.7-stub",
        "BackendState": st["backend_state"],
        "AuthURL": st["auth_url"] if st["backend_state"] == "NeedsLogin" else "",
        "TailscaleIPs": st["ips"] if st["backend_state"] == "Running" else [],
        "Self": {
            "HostName": ctrl.get("status_hostname", "devbox"),
            "DNSName": st["dns_name"],
            "TailscaleIPs": st["ips"],
            "Online": st["backend_state"] == "Running",
        },
        "MagicDNSSuffix": "tail123.ts.net",
        "CurrentTailnet": {"MagicDNSSuffix": "tail123.ts.net"},
        "ExitNodeStatus": ctrl.get("exit_node_status"),
        "Peer": ctrl.get("peers", {
            "peer1": {
                "HostName": "laptop",
                "DNSName": "laptop.tail123.ts.net.",
                "CurAddr": "198.51.100.20:41641",
                "Relay": "hkg",
                "Online": True,
                "Active": True,
            }
        }),
    }
    print(json.dumps(out))
    sys.exit(0)

if cmd == "netcheck":
    if ctrl.get("netcheck_delay"):
        time.sleep(ctrl["netcheck_delay"])
    if ctrl.get("fail_netcheck"):
        sys.stderr.write("netcheck fixture timed out\n")
        sys.exit(1)
    print(json.dumps({
        "UDP": True, "IPv4": True, "IPv6": False,
        "MappingVariesByDestIP": False, "CaptivePortal": False,
        "PreferredDERP": 20, "RegionLatency": {"20": 0.025}
    }))
    sys.exit(0)

if cmd == "up":
    if ctrl.get("up_delay"):
        time.sleep(ctrl["up_delay"])
    if ctrl.get("up_error"):
        if ctrl.get("up_stdout"):
            sys.stdout.write(ctrl["up_stdout"] + "\n")
        sys.stderr.write(ctrl["up_error"] + "\n")
        sys.exit(1)
    if ctrl.get("fail_up"):
        sys.stderr.write("cannot apply preferences\n")
        sys.exit(1)
    if ctrl.get("operator_denied"):
        sys.stderr.write("Access denied: must be root or set --operator\n")
        sys.exit(1)
    has_auth_file = any(a.startswith("--auth-key=file:") for a in rest[1:])
    if has_auth_file:
        st["backend_state"] = "Running"
        save_json(state_file, st)
        sys.exit(0)
    if st["backend_state"] == "Stopped" and not ctrl.get("override_backend_state"):
        st["backend_state"] = "Running"
        save_json(state_file, st)
    if st["backend_state"] != "Running":
        st["backend_state"] = "NeedsLogin"
        save_json(state_file, st)
        sys.stderr.write("To authenticate, visit: " + st["auth_url"] + "\n")
        sys.exit(1)
    sys.exit(0)

if cmd == "down":
    if ctrl.get("down_error"):
        sys.stderr.write(ctrl["down_error"] + "\n")
        sys.exit(1)
    st["backend_state"] = "Stopped"
    save_json(state_file, st)
    sys.exit(0)

if cmd == "logout":
    if ctrl.get("logout_error"):
        sys.stderr.write(ctrl["logout_error"] + "\n")
        sys.exit(1)
    st["backend_state"] = "NeedsLogin"
    save_json(state_file, st)
    sys.exit(0)

if cmd == "serve":
    if len(rest) >= 2 and rest[1] == "status":
        print(json.dumps(ctrl.get("replace_serve", st["serve"])))
        sys.exit(0)
    if ctrl.get("operator_denied"):
        sys.stderr.write("Access denied: serve config denied; must be root or set --operator\n")
        sys.exit(1)
    if len(rest) >= 2 and rest[1] == "reset":
        if ctrl.get("reset_marker"):
            with open(ctrl["reset_marker"], "w"):
                pass
            while not os.path.exists(ctrl["reset_release"]):
                time.sleep(0.01)
        if ctrl.get("reset_delay"):
            time.sleep(ctrl["reset_delay"])
        if ctrl.get("reset_error"):
            sys.stderr.write(ctrl["reset_error"] + "\n")
            sys.exit(1)
        if ctrl.get("reset_fails_if_unauthenticated") and st["backend_state"] != "Running":
            sys.stderr.write("not logged in\n")
            sys.exit(1)
        st["serve"] = {"TCP": {}, "Web": {}}
        save_json(state_file, st)
        sys.exit(0)
    is_off = rest[-1] == "off"
    proto = ""
    port = ""
    path = "/"
    target = ""
    for a in rest[1:]:
        if a.startswith("--https="):
            proto, port = "https", a.split("=", 1)[1]
        elif a.startswith("--http="):
            proto, port = "http", a.split("=", 1)[1]
        elif a.startswith("--tcp="):
            proto, port = "tcp", a.split("=", 1)[1]
        elif a.startswith("--set-path="):
            path = a.split("=", 1)[1]
        elif not a.startswith("-") and a != "off":
            target = a
    if proto == "https" and ctrl.get("https_disabled") and not is_off:
        sys.stderr.write("HTTPS is not enabled on your tailnet\n")
        sys.exit(1)
    if not is_off and ctrl.get("hold_serve_add"):
        while os.path.exists(ctrl["hold_serve_add"]):
            time.sleep(0.01)
    if is_off:
        time.sleep(ctrl.get("remove_delay_ports", {}).get(port, ctrl.get("remove_delay", 0)))
    if is_off and (ctrl.get("remove_error") or port in ctrl.get("remove_error_ports", [])):
        sys.stderr.write(ctrl.get("remove_error", "mapping removal failed") + "\n")
        sys.exit(1)
    import fcntl
    lock = open(state_file + ".lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX)
    st = load_json(state_file, st)
    host_port = st["dns_name"].rstrip(".") + ":" + port
    tcp_map = st["serve"].setdefault("TCP", {})
    web_map = st["serve"].setdefault("Web", {})
    if is_off:
        if proto == "tcp":
            tcp_map.pop(port, None)
        else:
            if host_port in web_map:
                if not any(a.startswith("--set-path=") for a in rest):
                    web_map[host_port]["Handlers"] = {}
                web_map[host_port].get("Handlers", {}).pop(path, None)
                if not web_map[host_port].get("Handlers"):
                    web_map.pop(host_port, None)
                    tcp_map.pop(port, None)
        save_json(state_file, st)
        sys.exit(0)
    else:
        if ctrl.get("serve_add_capture"):
            intent = load_json(ctrl["gate_state_path"], {})
            save_json(ctrl["serve_add_capture"], intent)
        if ctrl.get("fail_serve_add"):
            sys.stderr.write("cannot restore mapping\n")
            sys.exit(1)
        if proto == "tcp":
            tcp_map[port] = {"TCPForward": target}
        elif proto == "https":
            tcp_map[port] = {"HTTPS": True}
            web_map.setdefault(host_port, {"Handlers": {}})["Handlers"][path] = {"Proxy": target}
        elif proto == "http":
            tcp_map[port] = {"HTTP": True}
            web_map.setdefault(host_port, {"Handlers": {}})["Handlers"][path] = {"Proxy": target}
        save_json(state_file, st)
        lock.close()
        if ctrl.get("serve_add_marker"):
            with open(ctrl["serve_add_marker"], "w"):
                pass
            while not os.path.exists(ctrl["serve_add_release"]):
                time.sleep(0.02)
        sys.exit(0)

sys.stderr.write("unknown command: " + " ".join(rest) + "\n")
sys.exit(1)
`, py, controlFile)

	tailscaledPath := filepath.Join(dir, "tailscaled")
	tailscalePath := filepath.Join(dir, "tailscale")
	if err := os.WriteFile(tailscaledPath, []byte(tailscaledScript), 0o700); err != nil {
		t.Fatalf("write fake tailscaled: %v", err)
	}
	if err := os.WriteFile(tailscalePath, []byte(tailscaleScript), 0o700); err != nil {
		t.Fatalf("write fake tailscale: %v", err)
	}
	return fakeTailscaleStubs{
		tailscaledPath: tailscaledPath,
		tailscalePath:  tailscalePath,
		controlFile:    controlFile,
	}
}

func writeStubControl(t *testing.T, path string, data map[string]any) {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal stub control: %v", err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write stub control: %v", err)
	}
}

type fakeLaunchRecord struct {
	PID  int               `json:"pid"`
	Argv []string          `json:"argv"`
	Env  map[string]string `json:"env"`
}

func readFakeLaunchRecord(t *testing.T, stateDir string) fakeLaunchRecord {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, "daemon-launch.json"))
	if err != nil {
		t.Fatalf("read daemon-launch.json: %v", err)
	}
	var rec fakeLaunchRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("unmarshal daemon-launch.json: %v", err)
	}
	return rec
}

func readFakeCalls(t *testing.T, sockPath string) [][]string {
	t.Helper()
	b, err := os.ReadFile(sockPath + ".fake-calls.jsonl")
	if err != nil {
		return nil
	}
	var out [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Args []string `json:"args"`
		}
		if json.Unmarshal([]byte(line), &entry) == nil {
			out = append(out, entry.Args)
		}
	}
	return out
}

func readFakeServeState(t *testing.T, sockPath string) tailscale.RawServeConfig {
	t.Helper()
	b, err := os.ReadFile(sockPath + ".fake-state.json")
	if err != nil {
		t.Fatalf("read fake-state.json: %v", err)
	}
	var st struct {
		Serve tailscale.RawServeConfig `json:"serve"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("unmarshal fake-state.json: %v", err)
	}
	return st.Serve
}

func allocFreeLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

type v4GateDaemonFixture struct {
	t             *testing.T
	paths         store.Paths
	cfgRoot       *store.Root
	server        *Server
	clockMu       sync.Mutex
	now           time.Time
	published     map[string]store.ActiveRouteState
	stopScheduler context.CancelFunc
	stopDaemon    func(graceful bool)
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hts-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newV4GateDaemonFixture(t *testing.T, tsCfg store.TailscaleConfig, routes []route.Route, published map[string]store.ActiveRouteState) *v4GateDaemonFixture {
	t.Helper()
	home := filepath.Join(shortTempDir(t), "h")
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatalf("resolve paths: %v", err)
	}
	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatalf("open config root: %v", err)
	}
	t.Cleanup(func() { _ = cfgRoot.Close() })

	cfg := store.DefaultConfig()
	cfg.Core.Binary = "/bin/true"
	if err := store.WriteConfig(cfgRoot, cfg); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	if err := store.WriteTailscaleConfig(cfgRoot, tsCfg); err != nil {
		t.Fatalf("write tailscale.yaml: %v", err)
	}
	rBytes, err := yaml.Marshal(route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
	if err != nil {
		t.Fatalf("marshal routes: %v", err)
	}
	if err := cfgRoot.WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}
	return startV4GateDaemonFixture(t, paths, cfgRoot, published, time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
}

// Fixture publications without a compiled snapshot model only the route
// contract. Real snapshots still use daemonGateAdapter's ownership checks.
type v4PublishedGateFixture struct{ daemonGateAdapter }

func (f v4PublishedGateFixture) PublishedRoutes() map[string]store.ActiveRouteState {
	if snap := f.server.publishedRuntime.Load(); snap != nil && snap.ActiveSnapshotID == "" {
		return snap.Routes
	}
	return f.daemonGateAdapter.PublishedRoutes()
}

func (f v4PublishedGateFixture) GateControlProxyEligible(name string, active store.ActiveRouteState) bool {
	if snap := f.server.publishedRuntime.Load(); snap != nil && snap.ActiveSnapshotID == "" {
		return active.Status == "available"
	}
	return f.daemonGateAdapter.GateControlProxyEligible(name, active)
}

func startV4GateDaemonFixture(t *testing.T, paths store.Paths, cfgRoot *store.Root, published map[string]store.ActiveRouteState, now time.Time) *v4GateDaemonFixture {
	t.Helper()
	lock, err := paths.LockDaemon()
	if err != nil {
		t.Fatalf("lock daemon: %v", err)
	}
	closeLock := sync.OnceFunc(func() { _ = lock.Close() })
	t.Cleanup(closeLock)

	tel, err := meter.Open(context.Background(), lock.Root())
	if err != nil {
		t.Fatalf("meter.Open: %v", err)
	}
	closeTelemetry := sync.OnceFunc(func() { _ = tel.Close() })
	t.Cleanup(closeTelemetry)

	s := &Server{
		paths:      paths,
		daemonLock: lock,
		state:      lock.Root(),
		telemetry:  tel,
		opts: Options{
			SettlementTimeout: 5 * time.Second,
			ValidateExec:      func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) { return nil, nil },
		},
	}
	s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
	s.shutdown.requested = make(chan struct{})
	s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(context.Background())
	s.shutdown.streamCtx, s.shutdown.streamCancel = context.WithCancel(context.Background())
	s.shutdown.probeDispatchCtx, s.shutdown.probeDispatchCancel = context.WithCancel(context.Background())
	s.probeRPCContext = context.Background()

	f := &v4GateDaemonFixture{
		t:       t,
		paths:   paths,
		cfgRoot: cfgRoot,
		server:  s,
		now:     now,
	}

	adapter := daemonGateAdapter{server: s}
	s.gate = tailscale.NewManager(paths, s.state, v4PublishedGateFixture{adapter}, adapter)
	s.gate.SetClock(func() time.Time {
		f.clockMu.Lock()
		defer f.clockMu.Unlock()
		return f.now
	})
	t.Cleanup(s.gate.CloseMihomoSOCKS)
	listen, err := s.startup(context.Background())
	us1Must(t, err)
	s.discovery, err = makeDiscovery(paths, listen)
	us1Must(t, err)
	if s.current.ActiveSnapshotID == "" {
		pubCopy := make(map[string]store.ActiveRouteState, len(published))
		for k, v := range published {
			pubCopy[k] = v
		}
		f.published = pubCopy
		s.current.Routes = pubCopy
		s.publishedRuntime.Store(&store.RuntimeState{Routes: pubCopy})
	}
	s.gate.StartupReconcile(context.Background())
	schedulerCtx, stopScheduler := context.WithCancel(context.Background())
	f.stopScheduler = stopScheduler
	s.gate.StartScheduler(schedulerCtx)

	var stopOnce sync.Once
	f.stopDaemon = func(graceful bool) {
		stopOnce.Do(func() {
			defer s.gate.CloseMihomoSOCKS()
			stopScheduler()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if graceful {
				s.gate.Shutdown(ctx)
			} else {
				_ = s.gate.StopScheduler(ctx)
			}
			s.shutdown.drain()
			closeTelemetry()
			closeLock()
		})
	}
	t.Cleanup(func() { f.stopDaemon(true) })
	return f
}

func (f *v4GateDaemonFixture) advanceClock(d time.Duration) {
	f.clockMu.Lock()
	f.now = f.now.Add(d)
	f.clockMu.Unlock()
}

func (f *v4GateDaemonFixture) do(method, path, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.server.discovery.Token)
	rec := httptest.NewRecorder()
	f.server.handler().ServeHTTP(rec, req)
	return rec
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestV4GateIntegrationUserspaceGateOnly(t *testing.T) {
	// Poison ambient proxy env to verify strict stripping.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9998")
	t.Setenv("NO_PROXY", "example.com")

	stubs := buildFakeTailscaleStubs(t)
	writeStubControl(t, stubs.controlFile, map[string]any{
		"initial_backend_state": "NeedsLogin",
		"auth_url":              "https://login.tailscale.com/a/fake-gate-only",
	})

	routes := []route.Route{
		{Name: "work", Type: route.Pinned, ListenPort: 18501, Subscriptions: []string{"sub1"}},
	}
	published := map[string]store.ActiveRouteState{
		"work": {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18501, ProxyURL: "http://127.0.0.1:18501", Status: "available"},
	}

	// 1. NeedsLogin fail-fast on open (zero lease, zero orphan tailscaled) + login cancel cleanup.
	t.Run("NeedsLogin fail-fast and login cancel cleanup", func(t *testing.T) {
		tsCfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath,
				TailscaleBinary:  stubs.tailscalePath,
				Hostname:         "hoopa-ephem",
				IdentityMode:     "ephemeral",
				Network:          store.UserspaceNetworkConfig{UDPPort: 41645},
			},
			Gate: store.GatePolicyConfig{DefaultTTL: "1h", MaxTTL: "12h", ExpiringWarnBefore: "15m"},
		}
		f := newV4GateDaemonFixture(t, tsCfg, routes, published)

		rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"tailscale_auth_required"`) {
			t.Fatalf("expected 409 tailscale_auth_required on NeedsLogin open, got %d: %s", rec.Code, rec.Body.String())
		}
		launchRec := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
		waitForCondition(t, 3*time.Second, "orphan tailscaled stopped after NeedsLogin open", func() bool {
			return !pidAlive(launchRec.PID)
		})

		// Verify poisoned env stripped and --state=mem: + --port=41645 passed.
		for _, banned := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} {
			if _, exists := launchRec.Env[banned]; exists {
				t.Fatalf("poisoned env %s leaked into tailscaled child!", banned)
			}
		}
		if !slices.Contains(launchRec.Argv, "--state=mem:") || !slices.Contains(launchRec.Argv, "--port=41645") {
			t.Fatalf("expected --state=mem: and --port=41645 in argv: %v", launchRec.Argv)
		}

		// Login (wait=true) with client-cancelled context must clean up unauthenticated Gate-only tailscaled.
		loginCtx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
		defer cancel()
		_, _ = f.server.gate.Login(loginCtx, true, 10*time.Second)
		launchRec2 := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
		waitForCondition(t, 3*time.Second, "unauthenticated tailscaled stopped after login cancel", func() bool {
			return !pidAlive(launchRec2.PID)
		})
	})

	// 2. Authenticated multi-port + --route + extend + gate_expiring + TTL expiry (<=2s) + ephemeral logout.
	t.Run("authenticated multi-port route extend expiring expiry and shutdown", func(t *testing.T) {
		writeStubControl(t, stubs.controlFile, map[string]any{
			"initial_backend_state": "NeedsLogin",
		})
		keyFile := filepath.Join(t.TempDir(), "ephem.key")
		if err := os.WriteFile(keyFile, []byte("tskey-auth-k1EphemTestKey00001\n"), 0o600); err != nil {
			t.Fatalf("write auth key: %v", err)
		}
		tsCfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath,
				TailscaleBinary:  stubs.tailscalePath,
				Hostname:         "hoopa-ephem",
				IdentityMode:     "ephemeral",
				AuthKeyFile:      keyFile,
				Network:          store.UserspaceNetworkConfig{UDPPort: 41646},
			},
			Gate: store.GatePolicyConfig{DefaultTTL: "1h", MaxTTL: "12h", ExpiringWarnBefore: "15m"},
		}
		f := newV4GateDaemonFixture(t, tsCfg, routes, published)

		// Open multi-port HTTPS (:443 and :8443 /api) + --route with custom TCP port 28080.
		for _, body := range []string{
			`{"name":"web1","target":"http://127.0.0.1:3000","proto":"https","port":443,"ttl":"1h"}`,
			`{"name":"web2","target":"http://127.0.0.1:3001","proto":"https","port":8443,"path":"/api","ttl":"1h"}`,
			`{"name":"proxy1","route":"work","port":28080,"ttl":"1h"}`,
		} {
			rec := f.do(http.MethodPost, "/v1/gate/open", body)
			if rec.Code != http.StatusOK {
				t.Fatalf("gate open %s failed (%d): %s", body, rec.Code, rec.Body.String())
			}
		}

		// Extend web1 TTL.
		extRec := f.do(http.MethodPost, "/v1/gate/extend", `{"name":"web1","ttl":"2h"}`)
		if extRec.Code != http.StatusOK {
			t.Fatalf("gate extend failed (%d): %s", extRec.Code, extRec.Body.String())
		}

		// Verify status --netcheck returns connectivity + 3 leases.
		stRec := f.do(http.MethodGet, "/v1/gate/status?netcheck=true&timeout_ms=5000", "")
		if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"preferred_derp":20`) || !strings.Contains(stRec.Body.String(), `"proxy1"`) {
			t.Fatalf("unexpected gate status (%d): %s", stRec.Code, stRec.Body.String())
		}

		launchRec := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
		if !pidAlive(launchRec.PID) {
			t.Fatalf("expected tailscaled PID %d to be alive", launchRec.PID)
		}

		// Advance clock into warn window (50m -> 10m left for web2/proxy1 < 15m warn_before).
		f.advanceClock(50 * time.Minute)
		waitForCondition(t, 2*time.Second, "gate_expiring event recorded", func() bool {
			ev, err := notify.QueryEvents(context.Background(), f.server.telemetry.WriterDB(), notify.EventListOptions{
				ScopeKind: "gate", Type: "gate_expiring", Limit: 20, Source: "live_daemon", DaemonState: "running",
			})
			return err == nil && len(ev.Events) >= 2
		})

		// Advance clock past all expirations, including the two-hour extension -> verify teardown within 2s + ephemeral logout + process stopped.
		f.advanceClock(3 * time.Hour)
		waitForCondition(t, 2*time.Second, "all leases expired and ephemeral tailscaled stopped", func() bool {
			return !pidAlive(launchRec.PID)
		})
		calls := readFakeCalls(t, tailscale.GateSocketPath(f.paths))
		sawReset, sawLogout := false, false
		for _, c := range calls {
			if len(c) >= 2 && c[0] == "serve" && c[1] == "reset" {
				sawReset = true
			}
			if len(c) >= 1 && c[0] == "logout" {
				sawLogout = true
			}
		}
		if !sawReset || !sawLogout {
			t.Fatalf("expected serve reset + logout on ephemeral expiry, calls=%v", calls)
		}

		waitForCondition(t, 2*time.Second, "3 gate_expired events recorded in SQLite", func() bool {
			evRes, err := notify.QueryEvents(context.Background(), f.server.telemetry.WriterDB(), notify.EventListOptions{
				ScopeKind: "gate", Type: "gate_expired", Limit: 20, Source: "live_daemon", DaemonState: "running",
			})
			return err == nil && len(evRes.Events) >= 3
		})
	})
}

func TestV4GateIntegrationUserspaceSharedOutbound(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	writeStubControl(t, stubs.controlFile, map[string]any{
		"initial_backend_state": "NeedsLogin",
	})
	keyFile := filepath.Join(t.TempDir(), "shared.key")
	if err := os.WriteFile(keyFile, []byte("tskey-auth-k1SharedKey00001\n"), 0o600); err != nil {
		t.Fatalf("write auth key: %v", err)
	}
	outboundPort := allocFreeLoopbackPort(t)
	outboundListen := fmt.Sprintf("127.0.0.1:%d", outboundPort)

	tsCfg := store.TailscaleConfig{
		SchemaVersion: store.SchemaVersion,
		Mode:          "userspace",
		Userspace: store.UserspaceNodeConfig{
			TailscaledBinary: stubs.tailscaledPath,
			TailscaleBinary:  stubs.tailscalePath,
			Hostname:         "hoopa-shared",
			IdentityMode:     "persistent",
			AuthKeyFile:      keyFile,
			Outbound: store.UserspaceOutboundConfig{
				Enabled: true,
				Listen:  outboundListen,
			},
			Network: store.UserspaceNetworkConfig{UDPPort: 41647},
		},
		Gate: store.GatePolicyConfig{DefaultTTL: "1h", MaxTTL: "12h"},
	}

	routes := []route.Route{
		{Name: "work", Type: route.Pinned, ListenPort: 18601, Subscriptions: []string{"sub1"}},
		{Name: "stable", Type: route.Pinned, ListenPort: 18602, Subscriptions: []string{"sub1"}},
	}
	published := map[string]store.ActiveRouteState{
		"work":   {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18601, ProxyURL: "http://127.0.0.1:18601", Status: "available"},
		"stable": {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18602, ProxyURL: "http://127.0.0.1:18602", Status: "available"},
	}
	f := newV4GateDaemonFixture(t, tsCfg, routes, published)

	// Shared userspace tailscaled MUST start on daemon startup with --socks5-server.
	launch1 := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
	private := slices.IndexFunc(launch1.Argv, func(arg string) bool { return strings.HasPrefix(arg, "--socks5-server=127.0.0.1:") })
	if !pidAlive(launch1.PID) || private < 0 || launch1.Argv[private] == "--socks5-server="+outboundListen {
		t.Fatalf("expected live shared tailscaled with private SOCKS listener, got pid=%d argv=%v", launch1.PID, launch1.Argv)
	}

	// Open a Gate exposing --route work on custom TCP port 28100.
	rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"r-work","route":"work","port":28100}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("open --route work failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Q1: Switching mode away from userspace while lease is active MUST fail with gate_conflict (409).
	hostSwitchCfg := tsCfg
	hostSwitchCfg.Mode = "host"
	if err := f.server.gate.ValidateApplyModeChange(hostSwitchCfg); err == nil {
		t.Fatal("expected ValidateApplyModeChange to reject switching mode with active leases")
	} else {
		var info *store.ErrorInfo
		if !errors.As(err, &info) || info.Code != "gate_conflict" {
			t.Fatalf("expected gate_conflict error, got %v", err)
		}
	}

	// Q1: Updating udp_port + control_proxy.mode=route restarts tailscaled with exact HTTPS_PROXY and reapplies active Gate!
	tsCfg.Userspace.Network.UDPPort = 41648
	tsCfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "stable"}
	if err := store.WriteTailscaleConfig(f.cfgRoot, tsCfg); err != nil {
		t.Fatalf("update tailscale.yaml: %v", err)
	}
	f.server.gate.ReconcileDesired(context.Background(), published)
	launch2 := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
	if launch2.PID == launch1.PID || !pidAlive(launch2.PID) {
		t.Fatalf("expected tailscaled restart on flag/control_proxy change (old=%d new=%d)", launch1.PID, launch2.PID)
	}
	if !slices.Contains(launch2.Argv, "--port=41648") || launch2.Env["HTTPS_PROXY"] != "http://127.0.0.1:18602" {
		t.Fatalf("expected --port=41648 and HTTPS_PROXY=http://127.0.0.1:18602, got argv=%v env=%v", launch2.Argv, launch2.Env["HTTPS_PROXY"])
	}
	// Anti-loop: exposing control_proxy route "stable" on the same Gate must be forbidden.
	loopRec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"r-loop","route":"stable"}`)
	if loopRec.Code != http.StatusUnprocessableEntity || !strings.Contains(loopRec.Body.String(), `"gate_target_forbidden"`) {
		t.Fatalf("expected 422 gate_target_forbidden on control_proxy loop, got %d: %s", loopRec.Code, loopRec.Body.String())
	}

	// Q2: Changing exposed route's listen port revokes the active Gate lease automatically.
	updatedPublished := map[string]store.ActiveRouteState{
		"work":   {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18699, ProxyURL: "http://127.0.0.1:18699", Status: "available"},
		"stable": published["stable"],
	}
	f.server.current.Routes = updatedPublished
	f.server.publishedRuntime.Store(&store.RuntimeState{Routes: updatedPublished})
	f.server.gate.ReconcileDesired(context.Background(), updatedPublished)

	stAfterPort := f.do(http.MethodGet, "/v1/gate/status", "")
	if strings.Contains(stAfterPort.Body.String(), `"r-work"`) {
		t.Fatalf("expected r-work revoked after listen port change: %s", stAfterPort.Body.String())
	}

	// Q2: Tripping Fail-Closed circuit breaker revokes exposed --route lease automatically.
	rec2 := f.do(http.MethodPost, "/v1/gate/open", `{"name":"r-work-2","route":"work","port":28101}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("re-open --route work failed (%d): %s", rec2.Code, rec2.Body.String())
	}
	f.server.gate.RevokeRouteLeases(context.Background(), "work", "circuit_breaker")
	stAfterBreaker := f.do(http.MethodGet, "/v1/gate/status", "")
	if strings.Contains(stAfterBreaker.Body.String(), `"r-work-2"`) {
		t.Fatalf("expected r-work-2 revoked on circuit_breaker: %s", stAfterBreaker.Body.String())
	}

	// Closing a loopback Gate preserves shared outbound tailscaled while daemon stays running.
	rec3 := f.do(http.MethodPost, "/v1/gate/open", `{"name":"ui","target":"http://127.0.0.1:5173","port":8443}`)
	if rec3.Code != http.StatusOK {
		t.Fatalf("open ui failed (%d): %s", rec3.Code, rec3.Body.String())
	}
	closeRec := f.do(http.MethodPost, "/v1/gate/close", `{"name":"ui"}`)
	if closeRec.Code != http.StatusOK {
		t.Fatalf("close ui failed (%d): %s", closeRec.Code, closeRec.Body.String())
	}
	if !pidAlive(launch2.PID) {
		t.Fatalf("shared outbound tailscaled PID %d must stay alive when Gate closes while daemon runs", launch2.PID)
	}

	// Stopping Hoopa daemon stops ALL Hoopa-managed userspace tailscaled processes completely!
	f.server.gate.Shutdown(context.Background())
	waitForCondition(t, 3*time.Second, "shared userspace tailscaled stopped on daemon shutdown", func() bool {
		return !pidAlive(launch2.PID)
	})
}

func TestV4GateIntegrationHostModeAndCrashRecovery(t *testing.T) {
	t.Run("host mode preserves pre-existing :443, enforces operator permission, never stops host tailscaled", func(t *testing.T) {
		stubs := buildFakeTailscaleStubs(t)
		hostDir := shortTempDir(t)
		hostSock := filepath.Join(hostDir, "host.sock")

		// Start a simulated system-level host tailscaled process.
		hostCmd := exec.Command(stubs.tailscaledPath, "--socket="+hostSock, "--statedir="+hostDir)
		if err := hostCmd.Start(); err != nil {
			t.Fatalf("start fake host tailscaled: %v", err)
		}
		t.Cleanup(func() {
			_ = hostCmd.Process.Kill()
			_, _ = hostCmd.Process.Wait()
		})
		waitForCondition(t, 3*time.Second, "host socket ready", func() bool {
			return tailscale.CheckHostSocketPresent(hostSock)
		})

		// Seed host serve state with pre-existing :443 / and operator_denied=true first.
		writeStubControl(t, stubs.controlFile, map[string]any{
			"initial_backend_state": "Running",
			"operator_denied":       true,
			"preexisting_serve": map[string]any{
				"TCP": map[string]any{"443": map[string]any{"HTTPS": true}},
				"Web": map[string]any{
					"devbox.tail123.ts.net:443": map[string]any{
						"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:9000"}},
					},
				},
			},
		})

		tsCfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "host",
			Userspace: store.UserspaceNodeConfig{
				TailscaleBinary: stubs.tailscalePath,
			},
			Gate: store.GatePolicyConfig{
				HostSocket: hostSock,
				DefaultTTL: "1h",
				MaxTTL:     "12h",
			},
		}
		f := newV4GateDaemonFixture(t, tsCfg, nil, nil)

		// Missing --operator fails with 403 tailscale_operator_required.
		deniedRec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"h1","target":"http://127.0.0.1:3000","port":8443}`)
		if deniedRec.Code != http.StatusForbidden || !strings.Contains(deniedRec.Body.String(), `"tailscale_operator_required"`) {
			t.Fatalf("expected 403 tailscale_operator_required, got %d: %s", deniedRec.Code, deniedRec.Body.String())
		}

		// Grant --operator permission.
		writeStubControl(t, stubs.controlFile, map[string]any{
			"initial_backend_state": "Running",
			"operator_denied":       false,
		})

		// Attempting to overwrite host's pre-existing :443 / fails with 409 gate_conflict.
		conflictRec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"clash","target":"http://127.0.0.1:3000","port":443}`)
		if conflictRec.Code != http.StatusConflict || !strings.Contains(conflictRec.Body.String(), `"gate_conflict"`) {
			t.Fatalf("expected 409 gate_conflict on host :443, got %d: %s", conflictRec.Code, conflictRec.Body.String())
		}

		// Opening :8443 succeeds.
		okRec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"h1","target":"http://127.0.0.1:3000","port":8443}`)
		if okRec.Code != http.StatusOK {
			t.Fatalf("host open :8443 failed (%d): %s", okRec.Code, okRec.Body.String())
		}

		for _, body := range []string{
			`{"name":"sibling","target":"http://127.0.0.1:3001","port":8443,"path":"/other"}`,
			`{"name":"replaced","target":"http://127.0.0.1:3002","port":8444}`,
		} {
			if rec := f.do(http.MethodPost, "/v1/gate/open", body); rec.Code != http.StatusOK {
				t.Fatalf("open host fixture: %s", rec.Body)
			}
		}
		statePath := hostSock + ".fake-state.json"
		raw, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var rawState map[string]any
		if err := json.Unmarshal(raw, &rawState); err != nil {
			t.Fatal(err)
		}
		web := rawState["serve"].(map[string]any)["Web"].(map[string]any)
		web["devbox.tail123.ts.net:8444"].(map[string]any)["Handlers"].(map[string]any)["/"] =
			map[string]any{"Proxy": "http://127.0.0.1:9001"}
		web["devbox.tail123.ts.net:8443"].(map[string]any)["Handlers"].(map[string]any)["/app/"] =
			map[string]any{"Proxy": "http://127.0.0.1:9002"}
		handlers := web["devbox.tail123.ts.net:8443"].(map[string]any)["Handlers"].(map[string]any)
		handlers["/other/"] = handlers["/other"]
		delete(handlers, "/other")
		updated, err := json.Marshal(rawState)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, updated, 0o600); err != nil {
			t.Fatal(err)
		}
		if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"clash-app","target":"http://127.0.0.1:3010","port":8443,"path":"/app"}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "gate_conflict") {
			t.Fatalf("host /app/ must conflict with /app: %s", rec.Body)
		}
		if rec := f.do(http.MethodPost, "/v1/gate/close", `{"name":"h1"}`); rec.Code != http.StatusOK {
			t.Fatalf("close root handler: %s", rec.Body)
		}
		remaining := readFakeServeState(t, hostSock).Web["devbox.tail123.ts.net:8443"].Handlers
		if len(remaining) != 2 || remaining["/other/"].Proxy != "http://127.0.0.1:3001" || remaining["/app/"].Proxy != "http://127.0.0.1:9002" {
			t.Fatalf("closing / clobbered its sibling: %+v", remaining)
		}
		if err := f.server.gate.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
		serveAfter := readFakeServeState(t, hostSock)
		if !serveAfter.TCP["443"].HTTPS {
			t.Fatalf("host pre-existing :443 was clobbered: %+v", serveAfter)
		}
		if handlers := serveAfter.Web["devbox.tail123.ts.net:8443"].Handlers; len(handlers) != 1 || handlers["/app/"].Proxy != "http://127.0.0.1:9002" {
			t.Fatalf("shutdown failed to preserve only the host-owned /app/ on :8443: %+v", serveAfter)
		}
		if got := serveAfter.Web["devbox.tail123.ts.net:8444"].Handlers["/"].Proxy; got != "http://127.0.0.1:9001" {
			t.Fatalf("externally replaced handler clobbered: %+v", serveAfter)
		}

		for _, c := range readFakeCalls(t, hostSock) {
			if len(c) >= 2 && c[0] == "serve" && c[1] == "reset" {
				t.Fatalf("mode: host must NEVER invoke `serve reset`! calls=%v", c)
			}
		}
		if !pidAlive(hostCmd.Process.Pid) {
			t.Fatalf("mode: host must NEVER stop system host tailscaled PID %d", hostCmd.Process.Pid)
		}
	})

	t.Run("SIGKILL crash and restart pidfd reconciliation without PID-reuse misfire", func(t *testing.T) {
		stubs := buildFakeTailscaleStubs(t)
		writeStubControl(t, stubs.controlFile, map[string]any{"initial_backend_state": "Running"})

		home := filepath.Join(shortTempDir(t), "h")
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatalf("open config root: %v", err)
		}
		defer cfgRoot.Close()
		stateRoot, err := store.OpenRoot(paths.StateDir, true)
		if err != nil {
			t.Fatalf("open state root: %v", err)
		}
		defer stateRoot.Close()
		_ = store.WriteConfig(cfgRoot, store.DefaultConfig())
		tsCfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath,
				TailscaleBinary:  stubs.tailscalePath,
				IdentityMode:     "persistent",
			},
		}
		_ = store.WriteTailscaleConfig(cfgRoot, tsCfg)

		// 1. PID-reuse safety: plant gate-state.json pointing at current test PID with mismatched ExeIno.
		bootID, _ := platform.BootID()
		selfStart, _ := platform.ProcessStarttime(os.Getpid())
		fakeRecycled := store.GateRuntimeState{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			SocketPath:    tailscale.GateSocketPath(paths),
			IdentityMode:  "persistent",
			Process: &store.GateProcessIdentity{
				BootID:    bootID,
				PID:       os.Getpid(),
				Starttime: selfStart,
				UID:       os.Geteuid(),
				ExeDev:    999999,
				ExeIno:    1, // mismatched inode -> MUST NOT signal os.Getpid()!
			},
			Leases: map[string]store.GateLease{},
		}
		if err := store.WriteGateRuntimeState(stateRoot, fakeRecycled); err != nil {
			t.Fatalf("write fake recycled state: %v", err)
		}
		mgr1 := tailscale.NewManager(paths, stateRoot, nil, nil)
		mgr1.StartupReconcile(context.Background())
		// If we are still alive here, OpenVerifiedPidfd prevented signaling the recycled PID!

		// 2. Real orphan tailscaled + expired lease cleaned up on restart.
		orphanProc, err := tailscale.StartUserspaceTailscaled(context.Background(), paths, stateRoot, tsCfg, "", nil)
		if err != nil {
			t.Fatalf("start orphan tailscaled: %v", err)
		}
		// Write persisted gate-state.json with valid identity and an expired lease (simulating daemon SIGKILL).
		past := time.Now().UTC().Add(-10 * time.Minute)
		orphanState := store.GateRuntimeState{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			SocketPath:    tailscale.GateSocketPath(paths),
			IdentityMode:  "persistent",
			Process: &store.GateProcessIdentity{
				BootID:    bootID,
				PID:       orphanProc.Identity().PID,
				Starttime: orphanProc.Identity().Starttime,
				UID:       orphanProc.Identity().UID,
				ExeDev:    orphanProc.Identity().ExeDev,
				ExeIno:    orphanProc.Identity().ExeIno,
			},
			Leases: map[string]store.GateLease{
				"stale": {
					Name: "stale", TargetKind: "loopback", Target: "http://127.0.0.1:3000",
					Proto: "https", Port: 443, Path: "/",
					OpenedAt: past.Add(-time.Hour), ExpiresAt: past,
				},
			},
		}
		if err := store.WriteGateRuntimeState(stateRoot, orphanState); err != nil {
			t.Fatalf("write orphan state: %v", err)
		}

		var expiredEvents atomic.Int32
		mgr2 := tailscale.NewManager(paths, stateRoot, nil, testGateEventSinkFunc(func(_ context.Context, ev tailscale.GateEvent) {
			if ev.EventType == "gate_expired" {
				expiredEvents.Add(1)
			}
		}))
		mgr2.StartupReconcile(context.Background())
		waitForCondition(t, 3*time.Second, "orphan tailscaled stopped by startup reconciliation", func() bool {
			return !pidAlive(orphanProc.Identity().PID)
		})
		if expiredEvents.Load() != 1 {
			t.Fatalf("expected 1 gate_expired event during startup reconciliation, got %d", expiredEvents.Load())
		}
	})
}

type testGateEventSinkFunc func(ctx context.Context, ev tailscale.GateEvent)

func (fn testGateEventSinkFunc) RecordGateEvent(ctx context.Context, ev tailscale.GateEvent) {
	fn(ctx, ev)
}

func resolveOfficialMihomoForTier2(t *testing.T) string {
	t.Helper()
	if envBin := strings.TrimSpace(os.Getenv("HOOPA_MIHOMO_BIN")); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}
	}
	if _, err := os.Stat(us1Mihomo); err == nil {
		return us1Mihomo
	}
	if p, err := exec.LookPath("mihomo"); err == nil {
		return p
	}
	t.Fatalf("official mihomo binary not found (checked HOOPA_MIHOMO_BIN, %s, and PATH)", us1Mihomo)
	return ""
}

func TestV4Tier2MihomoTailscaleValidation(t *testing.T) {
	mihomoBin := resolveOfficialMihomoForTier2(t)

	t.Run("userspace_socks5_and_coexistence_direct_rules", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatalf("open config root: %v", err)
		}
		defer cfgRoot.Close()

		cfg := store.DefaultConfig()
		cfg.Core.Binary = mihomoBin
		if err := store.WriteConfig(cfgRoot, cfg); err != nil {
			t.Fatalf("write config: %v", err)
		}
		enabled := true
		tsCfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Coexistence: store.CoexistenceConfig{
				DirectTailnetCIDRs: &enabled,
				DirectTSNetSuffix:  &enabled,
			},
			Userspace: store.UserspaceNodeConfig{
				Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: "127.0.0.1:10855"},
			},
		}
		if err := store.WriteTailscaleConfig(cfgRoot, tsCfg); err != nil {
			t.Fatalf("write tailscale.yaml: %v", err)
		}
		rBytes, err := yaml.Marshal(route.File{
			SchemaVersion: store.SchemaVersion,
			Routes: []route.Route{
				{Name: "ts-route", Type: route.Pinned, ListenPort: 18920, Tailscale: []string{"default"}},
				{Name: "tailnet-direct", Type: route.RuleRouted, ListenPort: 18922, RuleMode: "rules", DefaultTarget: "REJECT"},
			},
		})
		us1Must(t, err)
		if err := cfgRoot.WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
			t.Fatalf("write routes: %v", err)
		}

		validate := func(ctx context.Context, dir, config, bin *os.File) ([]byte, error) {
			// Read the staged config through a separate descriptor so validation starts at offset zero.
			data, err := os.ReadFile(fmt.Sprintf("/proc/self/fd/%d", config.Fd()))
			us1Must(t, err)
			type listener struct {
				Name  string `yaml:"name"`
				Rule  string `yaml:"rule"`
				Proxy string `yaml:"proxy"`
			}
			var staged struct {
				Proxies []struct {
					Name string `yaml:"name"`
					Type string `yaml:"type"`
				} `yaml:"proxies"`
				Groups []struct {
					Name    string   `yaml:"name"`
					Proxies []string `yaml:"proxies"`
				} `yaml:"proxy-groups"`
				Listeners []listener          `yaml:"listeners"`
				SubRules  map[string][]string `yaml:"sub-rules"`
			}
			us1Must(t, yaml.Unmarshal(data, &staged))
			const subrule = "hoopa-subrule::tailnet-direct"
			const pinnedGroup = "hoopa-route::ts-route"
			const outbound = "hoopa-ts-default"
			want := []string{
				"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
				"IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve",
				"DOMAIN-SUFFIX,ts.net,DIRECT",
				"MATCH,REJECT",
			}
			if !slices.Equal(staged.SubRules[subrule], want) {
				t.Fatalf("rule-routed DIRECT rules = %v, want %v", staged.SubRules[subrule], want)
			}
			if !slices.Contains(staged.Listeners, listener{Name: "hoopa-in::tailnet-direct", Rule: subrule}) {
				t.Fatalf("missing rule-routed listener bound to %s: %+v", subrule, staged.Listeners)
			}
			if !slices.Contains(staged.Listeners, listener{Name: "hoopa-in::ts-route", Proxy: pinnedGroup}) {
				t.Fatalf("pinned listener must use only %s: %+v", pinnedGroup, staged.Listeners)
			}
			var pinnedProxies []string
			for _, group := range staged.Groups {
				if group.Name == pinnedGroup {
					pinnedProxies = group.Proxies
				}
			}
			if !slices.Equal(pinnedProxies, []string{outbound}) {
				t.Fatalf("pinned group must use only %s: %v", outbound, pinnedProxies)
			}
			for _, proxy := range staged.Proxies {
				if proxy.Name == outbound && proxy.Type == "reject" {
					return core.RunMihomoValidation(ctx, dir, config, bin)
				}
			}
			t.Fatalf("offline config did not reject userspace outbound %s", outbound)
			return nil, nil
		}
		res, err := compiler.DryRun(t.Context(), paths, "127.0.0.1:17070", validate)
		if err != nil {
			t.Fatalf("DryRun with real mihomo -t failed: %v", err)
		}
		if res.Action != "dry_run" || len(res.PlannedListeners) != 2 {
			t.Fatalf("unexpected dry-run result: %+v", res)
		}
	})

	t.Run("native_outbounds_safe_paths_and_dns", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatalf("open config root: %v", err)
		}
		defer cfgRoot.Close()

		cfg := store.DefaultConfig()
		cfg.Core.Binary = mihomoBin
		if err := store.WriteConfig(cfgRoot, cfg); err != nil {
			t.Fatalf("write config: %v", err)
		}
		keyFile := filepath.Join(t.TempDir(), "corp.key")
		if err := os.WriteFile(keyFile, []byte("tskey-auth-k1Tier2MihomoTest0001\n"), 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		acceptRoutes := false
		tsCfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "disabled",
			ExtraMihomoOutbounds: []store.ExtraMihomoOutbound{
				{
					Name:        "corp",
					Hostname:    "hoopa-tier2-corp",
					AuthKeyFile: keyFile,
					MagicDNS:    true,
					DNSDomains:  []string{"corp.ts.net"},
				},
				{
					Name:         "lab",
					Hostname:     "hoopa-tier2-lab",
					AcceptRoutes: &acceptRoutes,
				},
			},
		}
		if err := store.WriteTailscaleConfig(cfgRoot, tsCfg); err != nil {
			t.Fatalf("write tailscale.yaml: %v", err)
		}
		rBytes, _ := yaml.Marshal(route.File{
			SchemaVersion: store.SchemaVersion,
			Routes: []route.Route{
				{Name: "corp", Type: route.Pinned, ListenPort: 18921, Tailscale: []string{"corp", "lab"}},
			},
		})
		if err := cfgRoot.WriteFileAtomic(store.RoutesFile, rBytes, store.PrivateFileMode); err != nil {
			t.Fatalf("write routes: %v", err)
		}

		res, err := compiler.DryRun(context.Background(), paths, "127.0.0.1:17070", nil)
		if err != nil {
			t.Fatalf("DryRun extra_mihomo_outbounds with real mihomo -t failed: %v", err)
		}
		if res.Action != "dry_run" || len(res.PlannedListeners) != 1 {
			t.Fatalf("unexpected dry-run result: %+v", res)
		}
		// Persistent StateDir/tailscale/egress MUST NOT be touched during dry-run!
		persistentCorpDir := filepath.Join(paths.StateDir, "tailscale", "egress", "corp")
		if _, err := os.Stat(persistentCorpDir); !os.IsNotExist(err) {
			t.Fatalf("dry-run must not create persistent state-dir %s (stat err=%v)", persistentCorpDir, err)
		}
	})
}

func TestV4GateIntegrationPolicyAndPreferences(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	ctrl := map[string]any{"initial_backend_state": "NeedsLogin", "reset_fails_if_unauthenticated": true}
	writeStubControl(t, stubs.controlFile, ctrl)
	listen := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: listen},
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	dial := func(host string) byte {
		t.Helper()
		conn, err := net.DialTimeout("tcp", listen, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte{5, 1, 0})
		var hello [2]byte
		if _, err := io.ReadFull(conn, hello[:]); err != nil || hello != [2]byte{5, 0} {
			t.Fatalf("SOCKS greeting %x: %v", hello, err)
		}
		req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
		_, _ = conn.Write(append(req, 0, 80))
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatal(err)
		}
		return reply[1]
	}
	for _, target := range []string{"example.com", "100.64.0.5"} {
		if code := dial(target); code != 2 {
			t.Fatalf("NeedsLogin target %s reply=%d", target, code)
		}
	}
	ctrl["override_backend_state"] = "Running"
	writeStubControl(t, stubs.controlFile, ctrl)
	if got := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); got.Code != http.StatusOK {
		t.Fatalf("login: %s", got.Body)
	}
	if code := dial("example.com"); code != 2 {
		t.Fatalf("public target without exit node reply=%d", code)
	}

	cfg.Userspace.Hostname = "updated-host"
	cfg.Userspace.Outbound.ExitNode = "100.64.0.55"
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	if err := f.server.gate.ReconcileDesired(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	cfg.Userspace.Outbound.ExitNode = ""
	acceptRoutes := false
	cfg.Userspace.Outbound.AcceptRoutes = &acceptRoutes
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	if err := f.server.gate.ReconcileDesired(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	calls := readFakeCalls(t, tailscale.GateSocketPath(f.paths))
	if !slices.ContainsFunc(calls, func(args []string) bool {
		return args[0] == "up" && slices.Contains(args, "--hostname=updated-host") &&
			slices.Contains(args, "--exit-node=") && slices.Contains(args, "--accept-routes=false")
	}) || !slices.ContainsFunc(calls, func(args []string) bool {
		return args[0] == "up" && slices.Contains(args, "--exit-node=100.64.0.55")
	}) {
		t.Fatalf("missing preference reconciliation calls: %v", calls)
	}
	if current := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID; current != pid {
		t.Fatalf("preference update restarted %d as %d", pid, current)
	}
	st, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || st.LaunchSignature == "" || st.PreferenceSignature == "" ||
		st.TailscaleBinary != stubs.tailscalePath || st.InternalSOCKSListen == "" || st.InternalSOCKSListen == listen {
		t.Fatalf("missing runtime metadata: %+v (%v)", st, err)
	}

	cfg.Userspace.Hostname = "rejected-host"
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	ctrl["fail_up"] = true
	ctrl["override_backend_state"] = "NeedsLogin"
	writeStubControl(t, stubs.controlFile, ctrl)
	if err := f.server.gate.ReconcileDesired(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "tailscale up failed") {
		t.Fatalf("Up failure was lost: %v", err)
	}
	if code := dial("100.64.0.5"); code != 2 {
		t.Fatalf("guard after failed Up: reply=%d", code)
	}
	failedState, _, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || failedState.PreferenceSignature != "" {
		t.Fatalf("NeedsLogin masked a failed Up or retained a proof of preferences: %+v (%v)", failedState, err)
	}

	ctrl["override_backend_state"] = "NeedsLogin"
	writeStubControl(t, stubs.controlFile, ctrl)
	if err := f.server.gate.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	newCalls := readFakeCalls(t, tailscale.GateSocketPath(f.paths))
	if pidAlive(pid) || slices.ContainsFunc(newCalls, func(args []string) bool {
		return len(args) >= 2 && args[0] == "serve" && args[1] == "reset"
	}) {
		t.Fatalf("unauthenticated shutdown must remove the process without resetting Serve: %v", newCalls)
	}
	if conn, err := net.DialTimeout("tcp", listen, time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("shutdown left the guard listening")
	}

	delete(ctrl, "fail_up")
	writeStubControl(t, stubs.controlFile, ctrl)
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK {
		t.Fatalf("restart shared outbound: %s", rec.Body)
	}
	pid = readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	cfg.Mode = "disabled"
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`)
	if !strings.Contains(rec.Body.String(), "tailscale_disabled") || pidAlive(pid) {
		t.Fatalf("switch to disabled left an old userspace process: %s", rec.Body)
	}
	if conn, err := net.DialTimeout("tcp", listen, time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("provider switch left the guard listening")
	}

}

func TestV4GateIntegrationCorruptConfigAndProviderSwitch(t *testing.T) {
	for _, operation := range []string{"close", "expire", "startup", "shutdown"} {
		t.Run(operation, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
				t.Fatalf("open: %s", rec.Body)
			}
			pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
			if operation == "close" {
				other := cfg
				other.Mode = "host"
				if err := store.WriteTailscaleConfig(f.cfgRoot, other); err != nil {
					t.Fatal(err)
				}
				for _, req := range []struct{ path, body string }{
					{"open", `{"name":"other","target":"http://127.0.0.1:3001"}`},
					{"login", `{"wait":false}`}, {"logout", `{}`},
					{"extend", `{"name":"web","ttl":"1h"}`},
				} {
					rec := f.do(http.MethodPost, "/v1/gate/"+req.path, req.body)
					if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "gate_conflict") {
						t.Fatalf("%s after mode switch: %d %s", req.path, rec.Code, rec.Body)
					}
				}
			}
			if err := f.cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte("mode: [\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			switch operation {
			case "close":
				if rec := f.do(http.MethodPost, "/v1/gate/close", `{"name":"web"}`); rec.Code != http.StatusOK {
					t.Fatalf("close with corrupt YAML: %s", rec.Body)
				}
			case "expire":
				f.advanceClock(48 * time.Hour)
			case "startup":
				mgr := tailscale.NewManager(f.paths, f.server.state, nil, nil)
				mgr.SetClock(func() time.Time { return f.now.Add(48 * time.Hour) })
				if err := mgr.StartupReconcile(context.Background()); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				if err := f.server.gate.Shutdown(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			waitForCondition(t, 3*time.Second, "corrupt YAML teardown", func() bool {
				_, exists, err := store.ReadGateRuntimeState(f.server.state)
				return err == nil && !exists && !pidAlive(pid)
			})
		})
	}
}

func TestV4GateIntegrationRouteRecheck(t *testing.T) {
	for _, change := range []string{"route", "breaker"} {
		t.Run(change, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			release := filepath.Join(t.TempDir(), "release")
			ready := filepath.Join(t.TempDir(), "serve-added")
			writeStubControl(t, stubs.controlFile, map[string]any{"serve_add_marker": ready, "serve_add_release": release})
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
			}}
			published := map[string]store.ActiveRouteState{"work": {
				ListenHost: "127.0.0.1", ListenPort: 18601, Status: "available",
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, published)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				done <- f.do(http.MethodPost, "/v1/gate/open", `{"name":"proxy","route":"work","port":28080}`)
			}()
			defer func() { _ = os.WriteFile(release, nil, 0o600) }()
			waitForCondition(t, 3*time.Second, "Serve mapping present before Open commits", func() bool {
				_, err := os.Stat(ready)
				return err == nil
			})
			want := "route_unavailable"
			if change == "route" {
				f.server.publishedRuntime.Store(&store.RuntimeState{Routes: map[string]store.ActiveRouteState{"work": {
					ListenHost: "127.0.0.1", ListenPort: 18602, Status: "available",
				}}})
			} else {
				now := time.Now().UTC()
				err := store.WriteBreakers(f.server.state, store.BreakerState{SchemaVersion: store.SchemaVersion,
					Breakers: map[string]store.ActiveBreaker{"route:work": {
						Target: "route:work", ScopeKind: "route", ScopeName: "work", Reason: "test",
						TriggeredAt: now, ExpiresAt: now.Add(time.Hour),
					}},
				})
				if err != nil {
					t.Fatal(err)
				}
				want = "gate_target_forbidden"
			}
			if err := os.WriteFile(release, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case rec := <-done:
				if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), want) {
					t.Fatalf("Open after %s: %d %s", change, rec.Code, rec.Body)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Open did not finish after release")
			}
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || len(st.Leases) != 0 || len(readFakeServeState(t, tailscale.GateSocketPath(f.paths)).TCP) != 0 {
				t.Fatalf("Open rollback left state: %+v, %v", st, err)
			}
		})
	}
}

func TestV4GateIntegrationLoginCancelAndNetcheck(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	ctrl := map[string]any{"initial_backend_state": "NeedsLogin", "reset_fails_if_unauthenticated": true}
	writeStubControl(t, stubs.controlFile, ctrl)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	login := func() string {
		t.Helper()
		rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`)
		var env struct {
			Data tailscale.LoginResult `json:"data"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &env) != nil || env.Data.AuthURL == nil || env.Data.LoginAttemptID == "" {
			t.Fatalf("no-wait login: %s", rec.Body)
		}
		return env.Data.LoginAttemptID
	}
	staleID, currentID := login(), login()
	if staleID == currentID {
		t.Fatal("distinct login attempts must have distinct IDs")
	}
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	for _, id := range []string{"", staleID} {
		result := f.do(http.MethodPost, "/v1/gate/login", fmt.Sprintf(`{"cancel":true,"login_attempt_id":%q}`, id))
		if result.Code != http.StatusOK || !pidAlive(pid) {
			t.Fatalf("missing or stale attempt ID canceled the current login: %s pid=%d", result.Body, pid)
		}
	}
	result := f.do(http.MethodPost, "/v1/gate/login", fmt.Sprintf(`{"cancel":true,"login_attempt_id":%q}`, currentID))
	if result.Code != http.StatusOK {
		t.Fatalf("cancel failed: %s pid=%d", result.Body, pid)
	}
	waitForCondition(t, time.Second, "cancelled tailscaled process reaped", func() bool { return !pidAlive(pid) })

	ctrl["override_backend_state"] = "Running"
	ctrl["fail_netcheck"] = true
	ctrl["peers"] = map[string]any{
		"1": map[string]any{"HostName": "idle", "Online": true, "Relay": "derp"},
		"2": map[string]any{"HostName": "direct", "Active": true, "CurAddr": "203.0.113.1:41641"},
		"3": map[string]any{"HostName": "relay", "Active": true, "Relay": "derp", "PeerRelay": "relay-endpoint"},
		"4": map[string]any{"HostName": "derp", "Active": true, "Relay": "derp"},
	}
	writeStubControl(t, stubs.controlFile, ctrl)
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":true}`); rec.Code != http.StatusOK {
		t.Fatalf("waited API login: %s", rec.Body)
	}
	status := f.do(http.MethodGet, "/v1/gate/status?netcheck=true", "")
	var ans struct {
		Data tailscale.DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	c := ans.Data.Connectivity
	if c == nil || !strings.Contains(c.NetcheckError, "tailscale netcheck failed") || strings.Contains(c.NetcheckError, "netcheck fixture timed out") ||
		c.UDP != nil || c.IPv4 != nil || c.IPv6 != nil || c.SymmetricNAT != nil || c.CaptivePortal != nil {
		t.Fatalf("failed netcheck falsely returned measurements: %s", status.Body)
	}
	want := []string{"derp", "direct", "idle", "peer-relay"}
	for i, peer := range c.ActivePeers {
		if i >= len(want) || peer.Mode != want[i] {
			t.Fatalf("wrong peer classification: %s", status.Body)
		}
	}
	if len(c.ActivePeers) != len(want) || c.ActivePeers[3].PeerRelay != "relay-endpoint" {
		t.Fatalf("missing peers or peer relay address: %s", status.Body)
	}
}

func TestV4GateIntegrationInsecureAuthKey(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	writeStubControl(t, stubs.controlFile, map[string]any{"initial_backend_state": "NeedsLogin"})
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte("fixture-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath, AuthKeyFile: key,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	result := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`)
	if !strings.Contains(result.Body.String(), "validation_failed") {
		t.Fatalf("insecure key accepted: %s", result.Body)
	}
	if _, err := os.Stat(filepath.Join(tailscale.GateStateDir(f.paths), "daemon-launch.json")); !os.IsNotExist(err) {
		t.Fatalf("insecure login launched tailscaled: %v", err)
	}
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"test","target":"127.0.0.1:3000"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("open with insecure key: %d %s", rec.Code, rec.Body)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(t.TempDir(), "valid")
	us1Must(t, os.WriteFile(replacement, []byte("fixture-key"), 0600))
	us1Must(t, os.Symlink(replacement, key))
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("login with symlinked key: %d %s", rec.Code, rec.Body)
	}
	cfg.Userspace.Outbound.Enabled = true
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	if err := f.server.gate.ReconcileDesired(t.Context(), nil); err == nil {
		t.Fatal("bring-up accepted an insecure key")
	}
	if _, err := os.Stat(filepath.Join(tailscale.GateStateDir(f.paths), "daemon-launch.json")); !os.IsNotExist(err) {
		t.Fatalf("insecure key reached tailscaled launch: %v", err)
	}
	if rec := f.do(http.MethodGet, "/v1/routes", ""); rec.Code != http.StatusOK {
		t.Fatalf("unrelated routes unavailable: %d %s", rec.Code, rec.Body)
	}
}

func TestV4GateIntegrationBreakerRevokesAfterConnectionContextEnds(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, map[string]store.ActiveRouteState{"work": {
		ListenHost: "127.0.0.1", ListenPort: 18601, Status: "available",
	}})
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"proxy","route":"work","port":28080}`); rec.Code != http.StatusOK {
		t.Fatalf("Open: %s", rec.Body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := atomic.Int32{}
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			t.Errorf("unexpected controller call: %s", r.URL.Path)
		}
		requests.Add(1)
		cancel()
		_, _ = io.WriteString(w, `{"downloadTotal":0,"uploadTotal":0,"connections":[]}`)
	}))
	defer ctrl.Close()
	secret, err := store.NewCoreSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureCoreSecret(f.server.state, secret); err != nil {
		t.Fatal(err)
	}
	d := f.server.discovery
	if err := f.server.state.WriteJSONAtomic(core.RuntimeFile, core.CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: d.BootID, PID: d.PID, Starttime: d.Starttime},
			UID:          d.UID, ExeDev: d.ExeDev, ExeIno: d.ExeIno,
		},
		ControllerListen: ctrl.Listener.Addr().String(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.server.tripCircuitBreaker(ctx, "route", "work", "fixture", time.Now().UTC(), 60,
		store.BreakerEvidence{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	if requests.Load() == 0 || ctx.Err() == nil || err != nil || len(st.Leases) != 0 {
		t.Fatalf("fresh teardown context did not revoke lease: requests=%d ctx=%v leases=%+v err=%v", requests.Load(), ctx.Err(), st.Leases, err)
	}
}

func TestV4GateIntegrationMappingRestoreFailure(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
		t.Fatalf("Open: %s", rec.Body)
	}
	cfg.Userspace.Network.UDPPort = 41671
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"fail_serve_add": true})
	if err := f.server.gate.ReconcileDesired(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "tailscale serve failed") {
		t.Fatalf("ServeAdd failure was lost: %v", err)
	}
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !st.MappingsPending || len(st.Leases) != 1 {
		t.Fatalf("retry state lost: %+v %v", st, err)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{})
	if err := f.server.gate.ReconcileDesired(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	st, _, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || st.MappingsPending || !readFakeServeState(t, tailscale.GateSocketPath(f.paths)).TCP["443"].HTTPS {
		t.Fatalf("retry did not restore saved lease: %+v %v", st, err)
	}
}

func TestV4GateIntegrationServeResetTransportFailure(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
		t.Fatalf("open: %s", rec.Body)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "failed to connect to local tailscaled: connection refused"})
	rec := f.do(http.MethodPost, "/v1/gate/close", `{"all":true}`)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "gate_cleanup_failed") ||
		!strings.Contains(rec.Body.String(), `"remaining_leases":1`) {
		t.Fatalf("failed reset returned %d: %s", rec.Code, rec.Body)
	}
	st, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.Leases["web"].CleanupFailed || !tailscale.IsVerifiedProcessAlive(st.Process) {
		t.Fatalf("failed cleanup lost its live lease: %+v (%v)", st, err)
	}
	if !readFakeServeState(t, st.SocketPath).TCP["443"].HTTPS {
		t.Fatal("stub Serve mapping should remain until successful cleanup")
	}
	events, err := notify.QueryEvents(context.Background(), f.server.telemetry.WriterDB(), notify.EventListOptions{
		ScopeKind: "gate", Type: "gate_cleanup_failed", Limit: 20, Source: "live_daemon", DaemonState: "running",
	})
	if err != nil || len(events.Events) != 1 || events.Events[0].ScopeName != "web" {
		t.Fatalf("missing cleanup failure event: %+v (%v)", events, err)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{})
	if rec := f.do(http.MethodPost, "/v1/gate/close", `{"all":true}`); rec.Code != http.StatusOK {
		t.Fatalf("retry close: %d %s", rec.Code, rec.Body)
	}
}

func TestV4GateIntegrationApplyRevocationIsolation(t *testing.T) {
	for _, corruptConfig := range []bool{false, true} {
		t.Run(fmt.Sprintf("corrupt_config=%t", corruptConfig), func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
			}}
			const routePort = 18651
			routes := []route.Route{{Name: "work", Type: route.Pinned, ListenPort: routePort, Subscriptions: []string{"sub1"}}}
			published := map[string]store.ActiveRouteState{
				"work": {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: routePort, Status: "available"},
			}
			f := newV4GateDaemonFixture(t, cfg, routes, published)
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"published","route":"work","port":28201}`); rec.Code != http.StatusOK {
				t.Fatalf("open: %s", rec.Body)
			}
			if corruptConfig {
				if err := f.cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte("userspace: ["), store.PrivateFileMode); err != nil {
					t.Fatal(err)
				}
			}
			writeStubControl(t, stubs.controlFile, map[string]any{"reset_delay": 1.0})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan jsonResponse, 1)
			go func() {
				done <- f.server.runtimeResponse(ctx, func(context.Context) (any, error) {
					// Model a successful WAL settlement after the client disconnects.
					f.server.publishMemory(store.RuntimeState{Routes: map[string]store.ActiveRouteState{}})
					cancel()
					publication := f.server.gate.CommitApply(tailscale.ApplyInputs{
						Host: store.DefaultConfig(), Tailscale: cfg, Routes: routes,
					}, nil)
					return applyResult{Action: "applied", gatePublication: publication}, nil
				}, nil)
			}()
			sock := tailscale.GateSocketPath(f.paths)
			waitForCondition(t, 5*time.Second, "post-commit Serve reset", func() bool {
				return slices.ContainsFunc(readFakeCalls(t, sock), func(args []string) bool {
					return slices.Equal(args, []string{"serve", "reset"})
				})
			})
			if !f.server.runtimeMu.TryLock() {
				t.Error("post-commit Gate reset held runtimeMu")
			} else {
				f.server.runtimeMu.Unlock()
			}
			var res jsonResponse
			select {
			case res = <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("post-commit reconciliation did not return")
			}
			if res.status != http.StatusOK || strings.Contains(string(res.body), "gate_reconcile_error") {
				t.Fatalf("settled apply result %d: %s", res.status, res.body)
			}
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || len(st.Leases) != 0 || len(readFakeServeState(t, sock).TCP) != 0 {
				t.Fatalf("revocation failed after committed apply: %+v (%v)", st, err)
			}
		})
	}
}

func TestV4GateIntegrationExtendRejectsCorruptConfig(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}, Gate: store.GatePolicyConfig{DefaultTTL: "5m", MaxTTL: "10m"}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
		t.Fatalf("open: %s", rec.Body)
	}
	before, _, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte("userspace: ["), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	rec := f.do(http.MethodPost, "/v1/gate/extend", `{"name":"web","ttl":"1h"}`)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "validation_failed") {
		t.Fatalf("extend under corrupt config returned %d: %s", rec.Code, rec.Body)
	}
	after, _, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !after.Leases["web"].ExpiresAt.Equal(before.Leases["web"].ExpiresAt) {
		t.Fatalf("lease expiry changed: %v -> %v (%v)", before.Leases["web"].ExpiresAt, after.Leases["web"].ExpiresAt, err)
	}
}

func TestV4GateIntegrationExpiredBootWithCorruptMainConfig(t *testing.T) {
	for _, tc := range []struct {
		name    string
		expired bool
	}{{"expired_lease", true}, {"orphan_without_leases", false}} {
		t.Run(tc.name, func(t *testing.T) { testV4GateBootWithCorruptConfig(t, tc.expired) })
	}
}

func testV4GateBootWithCorruptConfig(t *testing.T, expired bool) {
	t.Helper()
	stubs := buildFakeTailscaleStubs(t)
	paths, err := store.ResolvePaths(filepath.Join(shortTempDir(t), "h"))
	if err != nil {
		t.Fatal(err)
	}
	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cfgRoot.Close()
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	if err := store.WriteTailscaleConfig(cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfgRoot.WriteFileAtomic(store.ConfigFile, []byte("schema_version: ["), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	state, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	proc, err := tailscale.StartUserspaceTailscaled(ctx, paths, state, cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := proc.Identity()
	sock := tailscale.GateSocketPath(paths)
	t.Cleanup(func() { _ = tailscale.StopVerifiedProcess(context.Background(), &id, sock) })
	leases := map[string]store.GateLease{}
	if expired {
		now := time.Now()
		lease := store.GateLease{Name: "expired", TargetKind: "loopback", Target: "http://127.0.0.1:3000",
			Proto: "https", Port: 443, Path: "/", OpenedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)}
		runner := tailscale.Runner{Binary: stubs.tailscalePath, SocketPath: sock, HomeDir: tailscale.GateStateDir(paths)}
		if err := runner.ServeAdd(ctx, lease); err != nil {
			t.Fatal(err)
		}
		leases[lease.Name] = lease
	}
	if err := store.WriteGateRuntimeState(state, store.GateRuntimeState{
		SchemaVersion: store.SchemaVersion, Mode: "userspace", SocketPath: sock,
		TailscaleBinary: stubs.tailscalePath, Process: &id, IdentityMode: "persistent",
		Leases: leases,
	}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, paths, Options{}); err == nil || !strings.Contains(err.Error(), "yaml:") {
		t.Fatalf("Run should return the config YAML error: %v", err)
	}
	if _, exists, err := store.ReadGateRuntimeState(state); err != nil || exists || tailscale.IsVerifiedProcessAlive(&id) {
		t.Fatalf("boot left Gate state or tailscaled alive: exists=%t pid=%d err=%v", exists, id.PID, err)
	}
	waitForCondition(t, time.Second, "stub tailscaled reaped", func() bool { return !pidAlive(id.PID) })
	if len(readFakeServeState(t, sock).TCP) != 0 {
		t.Fatal("boot left expired Serve mappings")
	}
}

func TestV4GateIntegrationPersistentReopen(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath, IdentityMode: "persistent",
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	const open = `{"name":"web","target":"http://127.0.0.1:3000"}`
	for _, req := range []struct{ path, body string }{
		{"/open", open}, {"/close", `{"name":"web"}`}, {"/open", open},
	} {
		if rec := f.do(http.MethodPost, "/v1/gate"+req.path, req.body); rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", req.path, rec.Code, rec.Body)
		}
	}
	calls := readFakeCalls(t, tailscale.GateSocketPath(f.paths))
	down := slices.IndexFunc(calls, func(args []string) bool { return args[0] == "down" })
	if down == -1 || !slices.ContainsFunc(calls[down+1:], func(args []string) bool { return args[0] == "up" }) {
		t.Fatalf("reopen did not bring a Stopped node back up: %v", calls)
	}
}

func TestV4GateIntegrationPendingMappingsRecoverAfterNoWaitLogin(t *testing.T) {
	for _, statusPoll := range []bool{false, true} {
		t.Run(fmt.Sprintf("status_poll=%t", statusPoll), func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
				t.Fatalf("open: %s", rec.Body)
			}
			cfg.Userspace.Network.UDPPort = 41671
			if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
				t.Fatal(err)
			}
			writeStubControl(t, stubs.controlFile, map[string]any{"override_backend_state": "NeedsLogin"})
			if err := f.server.gate.ReconcileDesired(context.Background(), nil); err != nil {
				t.Fatalf("pending interactive login should not fail apply: %v", err)
			}
			sock := tailscale.GateSocketPath(f.paths)
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || !st.MappingsPending || st.PreferenceSignature != "" || len(st.Leases) != 1 ||
				len(readFakeServeState(t, sock).TCP) != 0 {
				t.Fatalf("unverified login should preserve pending leases with no Serve mapping: %+v (%v)", st, err)
			}
			if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "login_attempt_id") {
				t.Fatalf("interactive login: %s", rec.Body)
			}
			writeStubControl(t, stubs.controlFile, map[string]any{"override_backend_state": "Running"})
			waitForCondition(t, 4*time.Second, "automatic restoration of persisted mapping", func() bool {
				if statusPoll {
					rec := f.do(http.MethodGet, "/v1/gate/status", "")
					if rec.Code != http.StatusOK {
						t.Fatalf("poll status: %s", rec.Body)
					}
				}
				current, _, err := store.ReadGateRuntimeState(f.server.state)
				return err == nil && !current.MappingsPending && current.PreferenceSignature != "" &&
					readFakeServeState(t, sock).TCP["443"].HTTPS
			})
		})
	}
}

func TestV4GateIntegrationApplyPlanReadsModeWithoutGateLock(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	hold := filepath.Join(t.TempDir(), "hold-serve-add")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"hold_serve_add": hold})
	opened := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		opened <- f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`)
	}()
	defer func() {
		_ = os.Remove(hold)
		if rec := <-opened; rec.Code != http.StatusOK {
			t.Errorf("concurrent open: %s", rec.Body)
		}
	}()
	waitForCondition(t, 4*time.Second, "concurrent Serve add has a reserved Gate mode", func() bool {
		return slices.ContainsFunc(readFakeCalls(t, tailscale.GateSocketPath(f.paths)), func(args []string) bool {
			return len(args) >= 2 && args[0] == "serve" && args[1] == "--bg"
		})
	})
	cfg.Mode = "host"
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	planned := make(chan error, 1)
	go func() {
		f.server.runtimeMu.Lock()
		defer f.server.runtimeMu.Unlock()
		_, err := f.server.planApply(context.Background(), &activation{}, "unused", store.SnapshotBundle{})
		planned <- err
	}()
	select {
	case err := <-planned:
		var info *store.ErrorInfo
		if !errors.As(err, &info) || info.Code != "gate_conflict" {
			t.Fatalf("planning ignored the reserved Gate mode: %v", err)
		}
	case <-time.After(time.Second):
		_ = os.Remove(hold)
		<-planned
		t.Fatal("apply planning waited for gateMu while holding runtimeMu")
	}
}

func runGateDaemonTestProcess(home, listen string) error {
	paths, err := store.ResolvePaths(home)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	return Run(ctx, paths, Options{Listen: listen})
}

type runningGateDaemon struct {
	cmd       *exec.Cmd
	done      chan struct{}
	log       string
	err       error
	discovery store.DaemonDiscovery
}

func startGateDaemonProcess(t *testing.T, home, listen string, paths store.Paths) *runningGateDaemon {
	t.Helper()
	child := &runningGateDaemon{done: make(chan struct{}), log: filepath.Join(t.TempDir(), "daemon.log")}
	logFile, err := os.Create(child.log)
	us1Must(t, err)
	child.cmd = exec.Command(os.Args[0], "_gate-daemon-fixture", home, listen)
	child.cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0")
	child.cmd.Stdout, child.cmd.Stderr = logFile, logFile
	us1Must(t, child.cmd.Start())
	us1Must(t, logFile.Close())
	go func() {
		child.err = child.cmd.Wait()
		close(child.done)
	}()
	t.Cleanup(func() {
		_ = child.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-child.done:
		case <-time.After(5 * time.Second):
			_ = child.cmd.Process.Kill()
			<-child.done
		}
	})
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-child.done:
			log, _ := os.ReadFile(child.log)
			t.Fatalf("daemon exited before discovery: %v\n%s", child.err, log)
		default:
		}
		if root, err := paths.OpenRuntime(false); err == nil {
			discovery, err := store.ReadDaemonDiscovery(root)
			root.Close()
			if err == nil && discovery.PID == child.cmd.Process.Pid {
				child.discovery = discovery
				return child
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("daemon never published discovery")
	return nil
}

func (d *runningGateDaemon) request(ctx context.Context, method, endpoint, body string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://"+d.discovery.Listen+endpoint, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+d.discovery.Token)
	rsp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer rsp.Body.Close()
	data, err := io.ReadAll(rsp.Body)
	return rsp.StatusCode, string(data), err
}

func (d *runningGateDaemon) api(t *testing.T, method, endpoint, body string, want int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	code, response, err := d.request(ctx, method, endpoint, body)
	if err != nil || code != want {
		t.Fatalf("%s %s = %d %s, %v (want %d)", method, endpoint, code, response, err, want)
	}
	return response
}

func (d *runningGateDaemon) wait(t *testing.T, wantSuccess bool) {
	t.Helper()
	select {
	case <-d.done:
		if (d.err == nil) != wantSuccess {
			log, _ := os.ReadFile(d.log)
			t.Fatalf("daemon exit = %v, success wanted %v\n%s", d.err, wantSuccess, log)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not exit")
	}
}

func gateDaemonProcessWorkspace(t *testing.T, cfg store.TailscaleConfig) (string, string, store.Paths) {
	t.Helper()
	home := filepath.Join(shortTempDir(t), "h")
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	root, err := store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	defer root.Close()
	host := store.DefaultConfig()
	host.Core.Binary = "/bin/true"
	host.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	host.Daemon.Listen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	us1Must(t, store.WriteConfig(root, host))
	us1Must(t, store.WriteTailscaleConfig(root, cfg))
	return home, host.Daemon.Listen, paths
}

func TestV4GateProcessDaemonStopAndSIGTERM(t *testing.T) {
	for _, tc := range []struct {
		name, mode   string
		signal, fail bool
	}{
		{name: "host stop", mode: "host"},
		{name: "userspace stop", mode: "userspace"},
		{name: "userspace SIGTERM", mode: "userspace", signal: true},
		{name: "cleanup error", mode: "host", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: tc.mode, Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			if tc.mode == "host" {
				cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
				host, err := net.Listen("unix", cfg.Gate.HostSocket)
				us1Must(t, err)
				defer host.Close()
			}
			home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
			d := startGateDaemonProcess(t, home, listen, paths)
			d.api(t, http.MethodPost, "/v1/gate/open", `{"name":"preview","target":"127.0.0.1:3000","proto":"tcp","port":28411}`, http.StatusOK)
			socket := cfg.Gate.HostSocket
			var pid int
			if tc.mode == "userspace" {
				socket = tailscale.GateSocketPath(paths)
				pid = readFakeLaunchRecord(t, tailscale.GateStateDir(paths)).PID
			}
			ctrl := map[string]any{"reset_delay": 0.65, "remove_delay": 0.65}
			if tc.fail {
				ctrl["remove_error"] = "failed to remove user mapping"
			}
			writeStubControl(t, stubs.controlFile, ctrl)
			before := len(readFakeCalls(t, socket))
			stopResult := make(chan error, 1)
			if tc.signal {
				us1Must(t, d.cmd.Process.Signal(syscall.SIGTERM))
			} else {
				go func() {
					code, body, err := d.request(t.Context(), http.MethodPost, "/v1/daemon/stop", `{}`)
					if err == nil && (tc.fail && (code != http.StatusInternalServerError || !strings.Contains(body, "gate_cleanup_failed")) ||
						!tc.fail && (code != http.StatusOK || !strings.Contains(body, `"stopping":true`))) {
						err = fmt.Errorf("stop response %d %s", code, body)
					}
					stopResult <- err
				}()
			}
			waitForCondition(t, 2*time.Second, "shutdown running Serve teardown", func() bool {
				for _, call := range readFakeCalls(t, socket)[before:] {
					if len(call) >= 2 && call[0] == "serve" && (call[1] == "reset" || call[len(call)-1] == "off") {
						return true
					}
				}
				return false
			})
			conn, err := net.DialTimeout("tcp", d.discovery.Listen, 200*time.Millisecond)
			us1Must(t, err)
			conn.Close()
			if readFakeServeState(t, socket).TCP["28411"].TCPForward == "" {
				t.Fatal("teardown fixture did not remain active during the delay")
			}
			if !tc.signal {
				select {
				case err := <-stopResult:
					t.Fatalf("stop answered before Serve teardown: %v", err)
				default:
				}
				select {
				case err := <-stopResult:
					us1Must(t, err)
				case <-time.After(4 * time.Second):
					t.Fatal("stop never answered")
				}
			}
			if tc.signal {
				d.wait(t, true)
			}
			if active := readFakeServeState(t, socket).TCP["28411"].TCPForward != ""; active != tc.fail {
				t.Fatalf("Serve active after shutdown = %v (cleanup failure %v)", active, tc.fail)
			}
			d.wait(t, !tc.fail)
			if pid != 0 && pidAlive(pid) {
				t.Fatalf("userspace node %d survived shutdown", pid)
			}
		})
	}
}

func TestV4GateProcessStartupResponsiveAndCancellable(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	cfg.Userspace.Outbound.Enabled = true
	cfg.Userspace.Outbound.Listen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	writeStubControl(t, stubs.controlFile, map[string]any{"socket_delay": 6})
	home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
	d := startGateDaemonProcess(t, home, listen, paths)
	waitForCondition(t, 2*time.Second, "userspace launch still waiting for its socket", func() bool {
		_, err := os.Stat(filepath.Join(tailscale.GateStateDir(paths), "daemon-launch.json"))
		return err == nil
	})
	launch := readFakeLaunchRecord(t, tailscale.GateStateDir(paths))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, endpoint := range []string{"/v1/status", "/v1/routes"} {
		code, body, err := d.request(ctx, http.MethodGet, endpoint, "")
		if err != nil || code != http.StatusOK {
			t.Fatalf("%s blocked during startup: %d %s %v", endpoint, code, body, err)
		}
	}
	code, body, err := d.request(ctx, http.MethodPost, "/v1/apply", `{"dry_run":true}`)
	if err != nil || code != http.StatusOK {
		t.Fatalf("apply planning blocked during startup: %d %s %v", code, body, err)
	}
	d.api(t, http.MethodPost, "/v1/daemon/stop", `{}`, http.StatusOK)
	d.wait(t, true)
	if pidAlive(launch.PID) {
		t.Fatalf("canceled startup left tailscaled %d alive", launch.PID)
	}
}

func TestV4GateProcessSIGKILLRestartAndIndependentDeadlines(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
	d := startGateDaemonProcess(t, home, listen, paths)
	const names = "abcde"
	for i, name := range names {
		body := fmt.Sprintf(`{"name":"lease-%c","target":"127.0.0.1:3000","proto":"tcp","port":%d}`, name, 28501+i)
		d.api(t, http.MethodPost, "/v1/gate/open", body, http.StatusOK)
	}
	socket := tailscale.GateSocketPath(paths)
	us1Must(t, d.cmd.Process.Kill())
	d.wait(t, false)

	root, err := store.OpenRoot(paths.StateDir, false)
	us1Must(t, err)
	defer root.Close()
	st, _, err := store.ReadGateRuntimeState(root)
	us1Must(t, err)
	owned := st.Process
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = tailscale.StopVerifiedProcess(ctx, owned, socket)
	})
	now := time.Now().UTC()
	deadlines := []time.Time{now.Add(-time.Second), now.Add(2 * time.Second), now.Add(3 * time.Second), now.Add(time.Minute), now.Add(time.Minute)}
	for i, name := range names {
		n := fmt.Sprintf("lease-%c", name)
		lease := st.Leases[n]
		lease.OpenedAt, lease.ExpiresAt = now.Add(-2*time.Second), deadlines[i]
		st.Leases[n] = lease
	}
	us1Must(t, store.WriteGateRuntimeState(root, st))
	d = startGateDaemonProcess(t, home, listen, paths)
	if tcp := readFakeServeState(t, socket).TCP; tcp["28501"].TCPForward != "" || tcp["28502"].TCPForward == "" {
		t.Fatalf("restart did not remove only the overdue mapping: %+v", tcp)
	}
	ctrl := map[string]any{"status_delay": 0.2, "netcheck_delay": 5}
	writeStubControl(t, stubs.controlFile, ctrl)
	probe := make(chan string, 1)
	go func() {
		_, body, _ := d.request(t.Context(), http.MethodGet, "/v1/gate/status?netcheck=true&timeout_ms=6000", "")
		probe <- body
	}()
	for i := 1; i <= 2; i++ {
		port := fmt.Sprint(28501 + i)
		waitForCondition(t, time.Until(deadlines[i].Add(2*time.Second)), "independent Serve expiry on "+port, func() bool {
			tcp := readFakeServeState(t, socket).TCP
			return tcp[port].TCPForward == "" && tcp["28504"].TCPForward != "" && tcp["28505"].TCPForward != ""
		})
	}
	select {
	case report := <-probe:
		t.Fatalf("netcheck was no longer competing at second deadline: %s", report)
	default:
	}
	d.api(t, http.MethodPost, "/v1/daemon/stop", `{}`, http.StatusOK)
	d.wait(t, true)
}

func TestV4GateProcessRestartRejectsRecycledPID(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
	other := exec.Command("/bin/sleep", "30")
	us1Must(t, other.Start())
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	root, err := store.OpenRoot(paths.StateDir, true)
	us1Must(t, err)
	defer root.Close()
	boot, err := platform.BootID()
	us1Must(t, err)
	ticks, err := platform.ProcessStarttime(other.Process.Pid)
	us1Must(t, err)
	us1Must(t, store.WriteGateRuntimeState(root, store.GateRuntimeState{
		SchemaVersion: store.SchemaVersion, Mode: "userspace", SocketPath: tailscale.GateSocketPath(paths),
		IdentityMode: "persistent", Leases: map[string]store.GateLease{},
		Process: &store.GateProcessIdentity{PID: other.Process.Pid, UID: os.Geteuid(), BootID: boot,
			Starttime: ticks, ExeIno: 1},
	}))
	d := startGateDaemonProcess(t, home, listen, paths)
	if !pidAlive(other.Process.Pid) {
		t.Fatal("boot reconciliation signaled a recycled PID")
	}
	if _, exists, err := store.ReadGateRuntimeState(root); err != nil || exists {
		t.Fatalf("stale process remained recorded: exists=%v err=%v", exists, err)
	}
	d.api(t, http.MethodPost, "/v1/daemon/stop", `{}`, http.StatusOK)
	d.wait(t, true)
	if !pidAlive(other.Process.Pid) {
		t.Fatal("shutdown signaled a recycled PID")
	}
}

func TestV4GateProcessRejectedOwnershipRecoversAfterRepair(t *testing.T) {
	checkV4GateOwnershipRepair(t, v4GateMockCore(t))
}

func TestV4Tier2MihomoGateOwnershipRepair(t *testing.T) {
	checkV4GateOwnershipRepair(t, resolveOfficialMihomoForTier2(t))
}

func checkV4GateOwnershipRepair(t *testing.T, coreBinary string) {
	t.Helper()
	for _, fault := range []string{"loose", "corrupt", "wrong_socket"} {
		t.Run(fault, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
			config, err := store.OpenRoot(paths.ConfigDir, false)
			us1Must(t, err)
			defer config.Close()
			host, err := store.LoadConfig(config)
			us1Must(t, err)
			host.Core.Binary = coreBinary
			us1Must(t, store.WriteConfig(config, host))
			d := startGateDaemonProcess(t, home, listen, paths)
			d.api(t, http.MethodPost, "/v1/gate/open", `{"name":"original","target":"127.0.0.1:3000"}`, http.StatusOK)
			tailscaled := readFakeLaunchRecord(t, tailscale.GateStateDir(paths)).PID
			t.Cleanup(func() { _ = syscall.Kill(tailscaled, syscall.SIGKILL) })
			us1Must(t, d.cmd.Process.Kill())
			d.wait(t, false)
			file := filepath.Join(paths.StateDir, store.GateStateFile)
			original, err := os.ReadFile(file)
			us1Must(t, err)
			bad := original
			switch fault {
			case "loose":
				us1Must(t, os.Chmod(file, 0o644))
			case "corrupt":
				bad = []byte(`{"leases":`)
			case "wrong_socket":
				var st store.GateRuntimeState
				us1Must(t, json.Unmarshal(original, &st))
				st.SocketPath = filepath.Join(paths.RuntimeDir, "foreign.sock")
				bad, err = json.Marshal(st)
				us1Must(t, err)
			}
			us1Must(t, os.WriteFile(file, bad, 0o600))
			d = startGateDaemonProcess(t, home, listen, paths)
			for _, endpoint := range []string{"/v1/status", "/v1/gate/status"} {
				body := d.api(t, http.MethodGet, endpoint, "", http.StatusOK)
				if !strings.Contains(body, "gate_state_unavailable") || !strings.Contains(body, `"active_gate_leases":null`) {
					t.Fatalf("%s reported unknown ownership as empty: %s", endpoint, body)
				}
			}
			d.api(t, http.MethodGet, "/v1/routes", "", http.StatusOK)
			d.api(t, http.MethodPost, "/v1/apply", `{}`, http.StatusOK)
			for endpoint, payload := range map[string]string{
				"open":  `{"name":"replacement","target":"127.0.0.1:3001"}`,
				"login": `{"wait":false}`, "extend": `{"all":true,"ttl":"2m"}`, "close": `{"all":true}`,
			} {
				body := d.api(t, http.MethodPost, "/v1/gate/"+endpoint, payload, http.StatusInternalServerError)
				if !strings.Contains(body, "gate_state_unavailable") {
					t.Fatalf("%s did not identify rejected ownership: %s", endpoint, body)
				}
			}
			got, err := os.ReadFile(file)
			us1Must(t, err)
			if string(got) != string(bad) {
				t.Fatal("operation replaced rejected Gate ownership")
			}
			us1Must(t, os.WriteFile(file, original, 0o600))
			us1Must(t, os.Chmod(file, 0o600))
			body := d.api(t, http.MethodPost, "/v1/gate/close", `{"all":true}`, http.StatusOK)
			if !strings.Contains(body, `"closed":["original"]`) {
				t.Fatalf("repair lost ownership: %s", body)
			}
			d.api(t, http.MethodPost, "/v1/daemon/stop", `{"with_core":true}`, http.StatusOK)
			d.wait(t, true)
		})
	}
}

func TestV4GateProcessRevalidatesReservedTargetsBeforeBinding(t *testing.T) {
	for _, mode := range []string{"host", "userspace"} {
		for _, reserved := range []string{"controller", "daemon", "socks"} {
			t.Run(mode+"/"+reserved, func(t *testing.T) {
				stubs := buildFakeTailscaleStubs(t)
				cfg := store.TailscaleConfig{Mode: mode, Userspace: store.UserspaceNodeConfig{
					TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				}}
				if mode == "host" {
					cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
					ln, err := net.Listen("unix", cfg.Gate.HostSocket)
					us1Must(t, err)
					t.Cleanup(func() { _ = ln.Close() })
				}
				home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
				collision := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
				other := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
				d := startGateDaemonProcess(t, home, listen, paths)
				d.api(t, http.MethodPost, "/v1/gate/open", fmt.Sprintf(`{"name":"collision","target":%q,"proto":"tcp","port":28451}`, collision), http.StatusOK)
				d.api(t, http.MethodPost, "/v1/gate/open", fmt.Sprintf(`{"name":"survivor","target":%q,"proto":"tcp","port":28452}`, other), http.StatusOK)
				sock := cfg.Gate.HostSocket
				if mode == "userspace" {
					sock = tailscale.GateSocketPath(paths)
					pid := readFakeLaunchRecord(t, tailscale.GateStateDir(paths)).PID
					t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
				}
				us1Must(t, d.cmd.Process.Kill())
				d.wait(t, false)
				root, err := store.OpenRoot(paths.ConfigDir, false)
				us1Must(t, err)
				defer root.Close()
				host, err := store.LoadConfig(root)
				us1Must(t, err)
				switch reserved {
				case "controller":
					host.Core.ControllerListen = collision
				case "daemon":
					listen = collision
				case "socks":
					cfg.Mode = "userspace"
					cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: collision}
				}
				us1Must(t, store.WriteConfig(root, host))
				us1Must(t, store.WriteTailscaleConfig(root, cfg))
				d = startGateDaemonProcess(t, home, listen, paths)
				waitForCondition(t, 4*time.Second, "only the unrelated Serve mapping survives", func() bool {
					state := readFakeServeState(t, sock)
					return state.TCP["28451"].TCPForward == "" && strings.TrimPrefix(state.TCP["28452"].TCPForward, "tcp://") == other
				})
				body := d.api(t, http.MethodGet, "/v1/gate/status", "", http.StatusOK)
				if strings.Contains(body, `"name":"collision"`) || !strings.Contains(body, `"name":"survivor"`) {
					t.Fatalf("reserved conflict affected unrelated ownership: %s", body)
				}
				d.api(t, http.MethodPost, "/v1/daemon/stop", `{}`, http.StatusOK)
				d.wait(t, true)
			})
		}
	}
}

func TestV4GateControlProxyRequiresPublishedMixedCandidates(t *testing.T) {
	checkV4GateMixedControlProxy(t, v4GateMockCore(t))
}

func TestV4Tier2MihomoGateMixedControlProxy(t *testing.T) {
	checkV4GateMixedControlProxy(t, resolveOfficialMihomoForTier2(t))
}

func v4GateMockCore(t *testing.T) string {
	t.Helper()
	binary, err := os.Executable()
	us1Must(t, err)
	return binary
}

func configureV4GateCore(t *testing.T, f *v4GateDaemonFixture, binary string) {
	t.Helper()
	host, err := store.LoadConfig(f.cfgRoot)
	us1Must(t, err)
	host.Core.Binary = binary
	host.Core.ControllerListen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	us1Must(t, store.WriteConfig(f.cfgRoot, host))
	f.server.opts.ValidateExec = nil
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = f.server.gate.Shutdown(ctx)
		f.server.runtimeMu.Lock()
		defer f.server.runtimeMu.Unlock()
		_, _ = f.server.stopManagedCore(ctx)
	})
}

func checkV4GateMixedControlProxy(t *testing.T, coreBinary string) {
	t.Helper()
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
	}}
	listenPort := allocFreeLoopbackPort(t)
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	configureV4GateCore(t, f, coreBinary)
	api := contractAPI{t: t, paths: f.paths, config: f.cfgRoot, server: f.server}
	api.addSubscription()
	api.writeRoutes(route.Route{Name: "dispatch", Type: route.RuleRouted, RuleMode: "rules", DefaultTarget: "egress", ListenPort: listenPort})
	writePools := func(subscriptions []string) {
		t.Helper()
		us1WriteYAML(t, f.cfgRoot, store.PoolsFile, route.PoolsFile{
			SchemaVersion: store.SchemaVersion,
			Pools:         []route.Pool{{Name: "egress", Tailscale: []string{"default"}, Subscriptions: subscriptions}},
		})
	}
	apply := func() {
		t.Helper()
		if rec := f.do(http.MethodPost, "/v1/apply", `{}`); rec.Code != http.StatusOK {
			t.Fatalf("apply: %d %s", rec.Code, rec.Body)
		}
	}
	writePools(nil)
	apply()
	before := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "dispatch"}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	writePools([]string{"primary"})
	rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`)
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "route_unavailable") {
		t.Fatalf("unapplied mixed pool edit allowed a control proxy loop: %s", rec.Body)
	}
	if launch := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)); launch.PID != before.PID || launch.Env["HTTPS_PROXY"] != "" {
		t.Fatalf("published Tailscale-only route was injected: %+v", launch)
	}
	report, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
	us1Must(t, err)
	if report.ControlProxy.RouteStatus != "degraded" {
		t.Fatalf("Tailscale-only publication reported a healthy proxy: %+v", report.ControlProxy)
	}
	apply()
	after := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
	if want := fmt.Sprintf("http://127.0.0.1:%d", listenPort); after.PID == before.PID || after.Env["HTTPS_PROXY"] != want {
		t.Fatalf("published mixed pool was not injected as control proxy: %+v, want %s", after, want)
	}
	report, err = f.server.gate.Status(t.Context(), false, time.Second, nil)
	us1Must(t, err)
	if report.ControlProxy.RouteStatus != "available" {
		t.Fatalf("verified mixed pool did not recover: %+v", report.ControlProxy)
	}
	us1Must(t, f.server.state.WriteFileAtomic(store.BreakersFile, []byte(`{"breakers":`), 0o600))
	report, err = f.server.gate.Status(t.Context(), false, time.Second, nil)
	us1Must(t, err)
	if report.ControlProxy.RouteStatus != "degraded" || report.Node.OutboundActive || !slices.Contains(report.Advisories, "control_proxy_degraded") {
		t.Fatalf("unreadable breaker state left the control proxy active: %+v", report)
	}
	us1Must(t, f.server.state.RemoveFile(store.BreakersFile))
	runtime, err := core.ReadRuntime(f.server.state)
	us1Must(t, err)
	if runtime == nil {
		t.Fatal("managed core process record missing after apply")
	}
	us1Must(t, syscall.Kill(runtime.PID, syscall.SIGKILL))
	waitForCondition(t, time.Second, "managed core exits", func() bool { return !pidAlive(runtime.PID) })
	foreign, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
	us1Must(t, err)
	defer foreign.Close()
	report, err = f.server.gate.Status(t.Context(), false, time.Second, nil)
	us1Must(t, err)
	if report.ControlProxy.RouteStatus != "degraded" || report.Node.OutboundActive || !slices.Contains(report.Advisories, "control_proxy_degraded") {
		t.Fatalf("unrelated listener passed control proxy ownership checks: %+v", report)
	}
}

func TestV4GateRevokesLiveRoutesOnCoreOrBreakerLoss(t *testing.T) {
	checkV4GateLiveRouteRevocation(t, v4GateMockCore(t))
}

func TestV4GateVerifiesFiftyPublishedListeners(t *testing.T) {
	f, _, socket := newV4OfflineHostGate(t)
	configureV4GateCore(t, f, v4GateMockCore(t))
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	api := contractAPI{t: t, paths: f.paths, config: f.cfgRoot, server: f.server}
	api.addSubscription()
	var routes []route.Route
	var reservations []net.Listener
	for i := range 50 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		us1Must(t, err)
		defer listener.Close()
		reservations = append(reservations, listener)
		port := listener.Addr().(*net.TCPAddr).AddrPort().Port()
		routes = append(routes, contractRoute(fmt.Sprintf("work-%02d", i), port))
	}
	// Close the reservations together so no two fixture routes reuse a port.
	for _, listener := range reservations {
		us1Must(t, listener.Close())
	}
	api.writeRoutes(routes...)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	const name, port = "work-49", "28649"
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"exposed","route":"work-49","proto":"tcp","port":28649}`, 200, "")
	adapter := daemonGateAdapter{server: f.server}
	start := time.Now()
	published := adapter.PublishedRoutes()
	if elapsed := time.Since(start); len(published) != 50 || elapsed >= 500*time.Millisecond {
		t.Fatalf("verified %d routes in %s", len(published), elapsed)
	}
	for _, r := range routes {
		if active := published[r.Name]; active.Status != "available" {
			t.Errorf("healthy route %q was marked unavailable: %+v", r.Name, active)
		}
	}
	us1Must(t, f.server.gate.RevokeUnavailableRoutes(t.Context(), published))
	if readFakeServeState(t, socket).TCP[port].TCPForward == "" || len(v4GateEvents(t, f, "gate_closed")) != 0 {
		t.Fatal("verification revoked a healthy Gate")
	}

	// Drop one listener on the verified PID and replace it with a foreign
	// one while keeping the core and all other route listeners alive.
	live, err := core.ReadRuntime(f.server.state)
	us1Must(t, err)
	bundle, err := store.ReadSnapshot(f.server.state, f.server.current.ActiveSnapshotID)
	us1Must(t, err)
	index := slices.IndexFunc(bundle.Manifest.Routes, func(r store.SnapshotRoute) bool { return r.Name == name })
	if index < 0 {
		t.Fatalf("missing route %q in compiled manifest", name)
	}
	var config contractControllerConfig
	us1Must(t, yaml.Unmarshal(bundle.YAML, &config))
	for i, listener := range config.Listeners {
		if listener.Name == bundle.Manifest.Routes[index].ListenerName {
			config.Listeners = slices.Delete(config.Listeners, i, i+1)
			break
		}
	}
	payload, err := yaml.Marshal(config)
	us1Must(t, err)
	client, err := f.server.controller(live)
	us1Must(t, err)
	defer client.CloseIdleConnections()
	_, err = client.Reload(t.Context(), payload)
	us1Must(t, err)
	foreign, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", published[name].ListenPort))
	us1Must(t, err)
	defer foreign.Close()
	verified := adapter.PublishedRoutes()
	if verified[name].Status != "unavailable" || verified["work-00"].Status != "available" {
		t.Fatalf("foreign reuse verification: exposed=%+v unaffected=%+v", verified[name], verified["work-00"])
	}
	us1Must(t, f.server.gate.RevokeUnavailableRoutes(t.Context(), verified))
	if readFakeServeState(t, socket).TCP[port].TCPForward != "" {
		t.Fatal("verification retained a Gate on a foreign listener")
	}
	assertV4GateEvent(t, f, "gate_closed", "exposed", "route_unavailable")
}

func TestV4Tier2MihomoGateLiveRouteRevocation(t *testing.T) {
	checkV4GateLiveRouteRevocation(t, resolveOfficialMihomoForTier2(t))
}

func checkV4GateLiveRouteRevocation(t *testing.T, coreBinary string) {
	t.Helper()
	for _, failure := range []string{"core_exit", "breaker_read"} {
		t.Run(failure, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			configureV4GateCore(t, f, coreBinary)
			port := allocFreeLoopbackPort(t)
			api := contractAPI{t: t, paths: f.paths, config: f.cfgRoot, server: f.server}
			api.addSubscription()
			api.writeRoutes(route.Route{Name: "work", Type: route.Pinned, ListenPort: port, Subscriptions: []string{"primary"}})
			if rec := f.do(http.MethodPost, "/v1/apply", `{}`); rec.Code != http.StatusOK {
				t.Fatalf("apply: %s", rec.Body)
			}
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"published","route":"work","port":28201}`); rec.Code != http.StatusOK {
				t.Fatalf("initial route open: %s", rec.Body)
			}
			reason := "circuit_breaker"
			if failure == "core_exit" {
				reason = "route_unavailable"
				runtime, err := core.ReadRuntime(f.server.state)
				us1Must(t, err)
				us1Must(t, syscall.Kill(runtime.PID, syscall.SIGKILL))
				waitForCondition(t, time.Second, "core exits", func() bool { return !pidAlive(runtime.PID) })
				foreign, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				us1Must(t, err)
				defer foreign.Close()
			} else {
				us1Must(t, f.server.state.WriteFileAtomic(store.BreakersFile, []byte(`{"breakers":`), 0o600))
			}
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"rejected","route":"work","port":28202}`); rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "route_unavailable") {
				t.Fatalf("new route exposure accepted: %d %s", rec.Code, rec.Body)
			}
			waitForCondition(t, 2*time.Second, "existing lease revoked by scheduler", func() bool {
				return readFakeServeState(t, tailscale.GateSocketPath(f.paths)).TCP["28201"].TCPForward == "" &&
					len(v4GateEvents(t, f, "gate_closed")) > 0
			})
			assertV4GateEvent(t, f, "gate_closed", "published", reason)
		})
	}
}

func TestV4GateProcessDaemonStopReportsUserspaceCleanupFailures(t *testing.T) {
	for _, fault := range []string{"down_error", "logout_error", "socket_unlink"} {
		t.Run(fault, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			if fault == "logout_error" {
				cfg.Userspace.IdentityMode = "ephemeral"
			}
			home, listen, paths := gateDaemonProcessWorkspace(t, cfg)
			d := startGateDaemonProcess(t, home, listen, paths)
			d.api(t, http.MethodPost, "/v1/gate/open", `{"name":"owned","target":"127.0.0.1:3000"}`, http.StatusOK)
			state, err := store.OpenRoot(paths.StateDir, false)
			us1Must(t, err)
			defer state.Close()
			st, _, err := store.ReadGateRuntimeState(state)
			us1Must(t, err)
			if fault == "socket_unlink" {
				us1Must(t, os.Remove(st.SocketPath))
				us1Must(t, os.Mkdir(st.SocketPath, 0o700))
				defer os.Remove(st.SocketPath)
			} else {
				writeStubControl(t, stubs.controlFile, map[string]any{fault: "fixture cleanup failure"})
			}
			body := d.api(t, http.MethodPost, "/v1/daemon/stop", `{}`, http.StatusInternalServerError)
			if !strings.Contains(body, "gate_cleanup_failed") || tailscale.IsVerifiedProcessAlive(st.Process) {
				t.Fatalf("daemon stop did not report cleanup failure and terminate the child: %s", body)
			}
			d.wait(t, false)
			db, err := meter.Open(t.Context(), state)
			us1Must(t, err)
			defer db.Close()
			var failures int
			us1Must(t, db.WriterDB().QueryRowContext(t.Context(), `
				SELECT COUNT(*) FROM events WHERE event_type = 'gate_cleanup_failed' AND scope_name = 'owned'
			`).Scan(&failures))
			if failures != 1 {
				t.Fatalf("cleanup failures recorded = %d, want 1", failures)
			}
		})
	}
}
