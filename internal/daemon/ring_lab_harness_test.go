package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type labNode struct {
	ID   string `json:"stable_id"`
	Name string `json:"hostname"`
	Key  string `json:"node_key"`
	IP   string `json:"ipv4"`
}
type ringLabOptions struct {
	gatePeers       string
	sleepMonitor    platform.SleepMonitor
	nodeUDPPort     uint16
	extraRingConfig string
	onServer        func(*Server)
}

type ringLab struct {
	*us1Fixture
	Control                               string    `json:"control_url"`
	CA                                    string    `json:"ca_pem"`
	Admin                                 string    `json:"admin_url"`
	Peers                                 []labNode `json:"peers"`
	daily, pinned, stream                 uint16
	reloads, puts, reads                  atomic.Int64
	directTCP, directHTTP, dnsUDP, dnsTCP atomic.Int64
	proxy                                 *us1Upstream
	isolation, dnsAddr                    string
	pluginBin                             string
	baseOpts                              Options
}

func labRingModCache() string {
	if cache := os.Getenv("RING_GOMODCACHE"); cache != "" {
		return cache
	}
	if cache := os.Getenv("HOOPA_RING_GOMODCACHE"); cache != "" {
		return cache
	}
	if strings.Contains(runtime.GOROOT(), "golang.org/toolchain@") {
		return filepath.Dir(filepath.Dir(runtime.GOROOT()))
	}
	return ""
}

func labBuild(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	target := filepath.Join(dir, name)
	root := filepath.Join("..", "..")
	args := []string{"build", "-o", target}
	cache := labRingModCache()
	if name == "hoopa" {
		args = append(args, "-mod=vendor")
	} else {
		env := "HOOPA_RING_LAB_CONTROL_BIN"
		if name == binselect.RingTool {
			env = "HOOPA_RING_BIN"
			args = append(args, "-tags="+binselect.RingBuildTags)
		}
		if path := os.Getenv(env); path != "" {
			src, err := os.Open(path)
			us1Must(t, err)
			defer src.Close()
			dst, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
			us1Must(t, err)
			_, err = io.Copy(dst, src)
			us1Must(t, errors.Join(err, dst.Close()))
			return target
		}
		root = filepath.Join(root, "plugins", "hoopa-ring")
		args = append(args, "-mod=readonly")
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), append(args, "./cmd/"+name)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if cache != "" {
		cmd.Env = append(cmd.Env, "GOMODCACHE="+cache)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, out)
	}
	return target
}

func newRingLab(t *testing.T) *ringLab {
	t.Helper()
	return newRingLabWithOptions(t, ringLabOptions{})
}

func resolveOfficialMihomoForTier2(t *testing.T) string {
	t.Helper()
	if envBin := strings.TrimSpace(os.Getenv("HOOPA_MIHOMO_BIN")); envBin != "" {
		return envBin
	}
	if _, err := os.Stat(us1Mihomo); err == nil {
		return us1Mihomo
	}
	if found, err := exec.LookPath("mihomo"); err == nil {
		return found
	}
	t.Fatalf("official mihomo binary not found (checked HOOPA_MIHOMO_BIN, %s, and PATH)", us1Mihomo)
	return ""
}

func newRingLabWithOptions(t *testing.T, labOpts ringLabOptions) *ringLab {
	t.Helper()
	if testing.Short() {
		t.Skip("multi-process Ring lab")
	}
	if labRingModCache() == "" && os.Getenv("HOOPA_RING_BIN") == "" {
		t.Skip("Ring lab requires offline plugin cache or binaries")
	}
	if os.Getenv("HOOPA_MIHOMO_BIN") == "" {
		if _, err := os.Stat(us1Mihomo); err != nil {
			if _, err := exec.LookPath("mihomo"); err != nil {
				t.Skip("official Mihomo unavailable")
			}
		}
	}
	mihomo := resolveOfficialMihomoForTier2(t)
	version, err := exec.Command(mihomo, "-v").Output()
	us1Must(t, err)
	if !strings.Contains(string(version), "v1.19.36 ") {
		t.Fatalf("unexpected Mihomo version %q", version)
	}
	lab := &ringLab{isolation: "loopback-control+socket-audit"}
	interfaces, err := net.Interfaces()
	us1Must(t, err)
	if runtime.GOOS == "linux" && len(interfaces) == 1 && interfaces[0].Name == "lo" && interfaces[0].Flags&net.FlagUp != 0 {
		lab.isolation = "netns-lo-only"
	}
	t.Logf("isolation=%s, %s", lab.isolation, bytes.Split(version, []byte("\n"))[0])
	bin := labBuild(t, binselect.RingTool)
	lab.pluginBin = bin
	gatePeers := labOpts.gatePeers
	if gatePeers == "" {
		gatePeers = "n-admin,n-phone,n-work"
	}
	control := exec.Command(labBuild(t, "hoopa-ring-lab-control"), "--gate-peers="+gatePeers)
	in, err := control.StdinPipe()
	us1Must(t, err)
	out, err := control.StdoutPipe()
	us1Must(t, err)
	control.Stderr = os.Stderr
	us1Must(t, control.Start())
	t.Cleanup(func() {
		in.Close()
		timer := time.AfterFunc(6*time.Second, func() { control.Process.Kill() })
		defer timer.Stop()
		if err := control.Wait(); err != nil {
			t.Errorf("lab control exit: %v", err)
		}
	})
	us1Must(t, json.NewDecoder(out).Decode(lab))
	for _, raw := range []string{lab.Control, lab.Admin} {
		u, err := url.Parse(raw)
		us1Must(t, err)
		if u.Hostname() != "127.0.0.1" || u.User != nil {
			t.Fatal("lab escaped loopback")
		}
	}
	wantPeers := 1 + len(strings.Split(gatePeers, ","))
	if len(lab.Peers) != wantPeers {
		t.Fatalf("missing fixed lab peers: got %d want %d", len(lab.Peers), wantPeers)
	}
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	f := us1OpenFixture(t, home, paths, labBuild(t, "hoopa"))
	lab.us1Fixture = f
	f.cfg.Core.Binary = mihomo
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	state, err := store.InitializeRingState(f.state)
	us1Must(t, err)
	us1Must(t, state.Close())
	if _, err := ring.NewManager(paths, f.state, ring.Options{LabControlURL: "https://192.0.2.1:443", LabControlCAPEM: lab.CA}); !errors.Is(err, wire.ErrInvalidRequest) {
		t.Fatalf("non-loopback control: %v", err)
	}
	lab.startCanaries()
	p := us1Ports(t, 3)
	lab.daily, lab.pinned, lab.stream = p[0], p[1], p[2]
	file := filepath.Join(home, "primary.yaml")
	proxyPort := lab.proxy.server.Listener.Addr().(*net.TCPAddr).Port
	us1Must(t, os.WriteFile(file, fmt.Appendf(nil, "proxies:\n  - {name: fixture, type: http, server: 127.0.0.1, port: %d}\n", proxyPort), 0600))
	f.cliJSON(0, "sub", "add", "primary", "--file", file)
	f.cliJSON(0, "route", "add", "daily", "--type", "rule-routed", "--port", fmt.Sprint(lab.daily), "--sub", "primary")
	f.cliJSON(0, "route", "add", "stream", "--type", "pinned", "--port", fmt.Sprint(lab.stream), "--sub", "primary")
	f.cliJSON(0, "policy", "blacklist", "add", "--type", "domain_suffix", "fixture.test")
	lab.configWithNode("[n-db]", labOpts.nodeUDPPort, labOpts.extraRingConfig)
	f.cliJSON(0, "route", "set", "daily", "--ring", "auto", "--ring-domain", "db.corp.internal")
	f.cliJSON(0, "route", "add", "private-net", "--type", "pinned", "--port", fmt.Sprint(lab.pinned), "--target", "ring")
	lab.baseOpts = Options{
		ringLab: true, RingPluginBinary: bin, RingSkipCatalogPin: true,
		RingLabControlURL: lab.Control, RingLabControlCAPEM: lab.CA,
		RingSleepMonitor: labOpts.sleepMonitor,
		onRingServer:     labOpts.onServer,
		reload: func(ctx context.Context, c *core.Client, b []byte) (core.MutationResult, error) {
			lab.reloads.Add(1)
			return c.Reload(ctx, b)
		},
		putSelector: func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
			lab.puts.Add(1)
			return c.PutGroup(ctx, group, node)
		},
		getSelector: func(ctx context.Context, c *core.Client, group string) (core.Group, error) {
			lab.reads.Add(1)
			return c.GetGroup(ctx, group)
		},
	}
	f.startWithOptions(lab.baseOpts)
	f.apply(1, 1)
	f.apply(0, 0)
	return lab
}

func (l *ringLab) config(peers, extra string) {
	l.t.Helper()
	l.configWithNode(peers, 0, extra)
}

func (l *ringLab) configWithNode(peers string, nodeUDPPort uint16, extra string) {
	l.t.Helper()
	lock, err := l.paths.LockConfig(true)
	us1Must(l.t, err)
	defer lock.Close()
	nodeSpec := "hostname: h, tailnet_id: tn-example, magic_dns_suffix: lab-example.ts.net"
	if nodeUDPPort != 0 {
		nodeSpec += fmt.Sprintf(", udp_port: %d", nodeUDPPort)
	}
	raw := "schema_version: v2\nnode: {" + nodeSpec + "}\noutbound:\n  allowed_peers: " + peers + "\n  aliases:\n    db.corp.internal: n-db\n    pick.fixture.test: n-db\n" + extra
	us1Must(l.t, lock.Root().WriteFileAtomic(store.RingConfigFile, []byte(raw), 0600))
}

// commitRingFixture publishes a test declaration for scenarios that exercise
// Ring grants independently of the daemon's apply reconciliation.
func (l *ringLab) commitRingFixture(daemonLock *store.DaemonLock) {
	l.t.Helper()
	lock, err := l.paths.LockConfig(true)
	us1Must(l.t, err)
	defer lock.Close()
	cfg, _, err := store.LoadRingConfig(lock.Root())
	us1Must(l.t, err)
	prior, err := store.LoadRingCommit(l.state)
	us1Must(l.t, err)
	_, err = lock.CommitRingConfig(daemonLock, store.NewRingCommit(cfg, prior.CoreInputsDigest, prior.BindingDigest), prior.Revision, "")
	us1Must(l.t, err)
}

func (l *ringLab) restartControlWith(sleepMonitor platform.SleepMonitor) {
	l.t.Helper()
	l.stopControl()
	opts := l.baseOpts
	opts.RingSleepMonitor = sleepMonitor
	l.baseOpts = opts
	l.startWithOptions(opts)
	l.cliJSON(0, "apply")
}

func (l *ringLab) setGrants(gatePeers []string, relay bool) {
	l.t.Helper()
	payload, err := json.Marshal(struct {
		GatePeers []string `json:"gate_peers"`
		Relay     bool     `json:"relay"`
	}{GatePeers: gatePeers, Relay: relay})
	us1Must(l.t, err)
	res, err := l.client.Post(l.Admin+"/admin/set-grants", "application/json", bytes.NewReader(payload))
	us1Must(l.t, err)
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(res.Body)
		l.t.Fatalf("set-grants status %d: %s", res.StatusCode, body)
	}
}

func (l *ringLab) dialGate(peer string, port uint16, path string) (*http.Response, error) {
	payload, err := json.Marshal(struct {
		Peer string `json:"peer"`
		Port uint16 `json:"port"`
		Path string `json:"path"`
	}{Peer: peer, Port: port, Path: path})
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: 6 * time.Second}
	req, err := http.NewRequestWithContext(l.t.Context(), http.MethodPost, l.Admin+"/admin/dial-gate", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return tr.RoundTrip(req)
}

func (l *ringLab) gateFetch(peer string, port uint16) (int, string) {
	l.t.Helper()
	res, err := l.dialGate(peer, port, "/id")
	if err != nil {
		return 0, ""
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256))
	return res.StatusCode, strings.TrimSpace(string(body))
}

func (l *ringLab) gateFrames(peer string, port uint16) (*atomic.Int64, <-chan time.Time) {
	l.t.Helper()
	res, err := l.dialGate(peer, port, "/stream")
	us1Must(l.t, err)
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 256))
		res.Body.Close()
		l.t.Fatalf("gate stream %s:%d status %d: %s", peer, port, res.StatusCode, body)
	}
	l.t.Cleanup(func() { res.Body.Close() })
	var count atomic.Int64
	ended := make(chan time.Time, 1)
	go func() {
		defer res.Body.Close()
		scan := bufio.NewScanner(res.Body)
		for scan.Scan() {
			n, err := strconv.ParseInt(scan.Text(), 10, 64)
			if err != nil || n != count.Add(1) {
				l.t.Errorf("gate noncontiguous frame %d after %d", n, count.Load()-1)
				break
			}
		}
		ended <- time.Now()
	}()
	v2MihomoEventually(l.t, "gate stream frames", func() bool { return count.Load() >= 2 })
	return &count, ended
}

type ringAPIReply struct {
	SchemaVersion string           `json:"schema_version"`
	OK            bool             `json:"ok"`
	Data          json.RawMessage  `json:"data"`
	Error         *store.ErrorInfo `json:"error"`
}

func (l *ringLab) ringAPI(method, path string, body any) (int, ringAPIReply) {
	l.t.Helper()
	discovery, err := l.discovery()
	us1Must(l.t, err)
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		us1Must(l.t, err)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(l.t.Context(), method, "http://"+discovery.Listen+"/v2/ring/"+path, reader)
	us1Must(l.t, err)
	req.Header.Set("Authorization", "Bearer "+discovery.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := l.client.Do(req)
	us1Must(l.t, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	us1Must(l.t, err)
	var reply ringAPIReply
	us1Must(l.t, json.Unmarshal(raw, &reply))
	return res.StatusCode, reply
}

func (l *ringLab) ringGen() uint64 {
	l.t.Helper()
	status, reply := l.ringAPI(http.MethodGet, "status", nil)
	if status != http.StatusOK || !reply.OK {
		l.t.Fatalf("ring status %d: %+v", status, reply.Error)
	}
	var snap struct {
		AuthGeneration uint64 `json:"auth_generation"`
	}
	us1Must(l.t, json.Unmarshal(reply.Data, &snap))
	return snap.AuthGeneration
}

// labUDPPorts allocates n distinct ports >= 1024 simultaneously free on udp4 and udp6.
func labUDPPorts(t *testing.T, n int) []uint16 {
	t.Helper()
	var held []io.Closer
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	ports := make([]uint16, 0, n)
	seen := map[uint16]bool{}
	for len(ports) < n {
		c4, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
		us1Must(t, err)
		port := uint16(c4.LocalAddr().(*net.UDPAddr).Port)
		if port < 1024 || seen[port] {
			_ = c4.Close()
			continue
		}
		c6, err := net.ListenUDP("udp6", &net.UDPAddr{Port: int(port)})
		if err != nil {
			_ = c4.Close()
			continue
		}
		seen[port] = true
		held = append(held, c4, c6)
		ports = append(ports, port)
	}
	return ports
}

func (l *ringLab) identity() labNode {
	l.t.Helper()
	res, err := l.client.Get(l.Admin + "/admin/nodes")
	us1Must(l.t, err)
	defer res.Body.Close()
	var inv struct {
		Count   int
		Managed []labNode
	}
	us1Must(l.t, json.NewDecoder(res.Body).Decode(&inv))
	if inv.Count != len(l.Peers)+1 || len(inv.Managed) != 1 || inv.Managed[0].Name != "h" {
		l.t.Fatalf("managed identities=%d, total=%d", len(inv.Managed), inv.Count)
	}
	h := inv.Managed[0]
	b, err := store.FrozenRingBinding(l.state)
	us1Must(l.t, err)
	if h.ID == "" || h.Key == "" || h.ID != b.StableID || store.SHA256Hex([]byte(h.Key)) != b.NodeKeyHash {
		l.t.Fatal("binding does not match H")
	}
	return h
}

func (l *ringLab) startCanaries() {
	t := l.t
	l.proxy = us1MockProxy(t, "PROXY")
	ln, err := net.Listen("tcp4", "127.0.0.1:8080")
	us1Must(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { l.directHTTP.Add(1); io.WriteString(w, "DIRECT") }),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				l.directTCP.Add(1)
			}
		}}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); ln.Close() })
	dns, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil && l.isolation != "netns-lo-only" {
		dns, err = net.ListenPacket("udp4", "127.0.0.1:0")
	}
	us1Must(t, err)
	tcp, err := net.Listen("tcp4", dns.LocalAddr().String())
	us1Must(t, err)
	t.Cleanup(func() { dns.Close(); tcp.Close() })
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			l.dnsTCP.Add(1)
			c.Close()
		}
	}()
	go func() {
		var packet [4096]byte
		for {
			n, src, err := dns.ReadFrom(packet[:])
			if err != nil {
				return
			}
			l.dnsUDP.Add(1)
			if n >= 12 {
				packet[2], packet[3] = 0x81, 0x83
				dns.WriteTo(packet[:n], src)
			}
		}
	}()
	l.t.Logf("DNS canary=%s", dns.LocalAddr())
	l.dnsAddr = dns.LocalAddr().String()
}

func (l *ringLab) resetCanaries() {
	l.t.Helper()
	res, err := l.client.Get("http://127.0.0.1:8080/id")
	us1Must(l.t, err)
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	us1Must(l.t, err)
	if res.StatusCode != http.StatusOK || string(body) != "DIRECT" {
		l.t.Fatal("direct positive control failed")
	}
	for _, network := range []string{"udp", "tcp"} {
		c, err := net.DialTimeout(network, l.dnsAddr, time.Second)
		us1Must(l.t, err)
		c.SetDeadline(time.Now().Add(time.Second))
		if network == "udp" {
			_, err = c.Write(make([]byte, 12))
			us1Must(l.t, err)
		}
		_, _ = c.Read(make([]byte, 32))
		c.Close()
	}
	if body := l.fetch(l.stream, "positive.fixture.test"); body != "PROXY" {
		l.t.Fatalf("alternate positive=%q", body)
	}
	for _, counter := range []*atomic.Int64{&l.directTCP, &l.directHTTP, &l.dnsUDP, &l.dnsTCP, &l.proxy.request} {
		if n := counter.Swap(0); n < 1 {
			l.t.Fatal("missing canary positive")
		}
	}
}

func (l *ringLab) requestThrough(port uint16, host, path string) (*http.Response, error) {
	proxy := &url.URL{Scheme: "socks5h", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true, ResponseHeaderTimeout: 6 * time.Second}
	req, err := http.NewRequestWithContext(l.t.Context(), "GET", "http://"+net.JoinHostPort(host, "8080")+path, nil)
	if err != nil {
		return nil, err
	}
	return tr.RoundTrip(req)
}
func (l *ringLab) fetch(port uint16, host string) string {
	res, err := l.requestThrough(port, host, "/id")
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64))
	if err != nil || res.StatusCode != 200 {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func (l *ringLab) frames(port uint16, host string) (*atomic.Int64, <-chan time.Time) {
	l.t.Helper()
	res, err := l.requestThrough(port, host, "/stream")
	us1Must(l.t, err)
	l.t.Cleanup(func() { res.Body.Close() })
	var count atomic.Int64
	ended := make(chan time.Time, 1)
	go func() {
		defer res.Body.Close()
		scan := bufio.NewScanner(res.Body)
		for scan.Scan() {
			n, err := strconv.ParseInt(scan.Text(), 10, 64)
			if err != nil || n != count.Add(1) {
				l.t.Errorf("noncontiguous frame %d after %d", n, count.Load()-1)
				break
			}
		}
		ended <- time.Now()
	}()
	v2MihomoEventually(l.t, "stream frames", func() bool { return count.Load() >= 2 })
	return &count, ended
}

func (l *ringLab) audit() {
	if l.isolation == "netns-lo-only" {
		return
	}
	// Darwin lsof obtains process socket records through libproc. Inspect
	// connected endpoints only. Wildcard receive sockets do not imply egress.
	pid := 0
	ringPublications.Range(func(key, value any) bool {
		if key.(*Server).paths.StateDir == l.paths.StateDir {
			pid = value.(*ringPublication).manager.Load().Snapshot().PluginPID
			return false
		}
		return true
	})
	if pid <= 0 {
		l.t.Fatal("no authenticated plugin to audit")
	}
	rows, err := exec.Command("lsof", "-nP", "-a", "-i", "-p", fmt.Sprintf("%d,%d", pid, l.record().PID), "-Fn").Output()
	us1Must(l.t, err)
	seen := 0
	for line := range strings.SplitSeq(string(rows), "\n") {
		_, remote, ok := strings.Cut(line, "->")
		if !ok {
			continue
		}
		a, err := netip.ParseAddrPort(remote)
		if err != nil || !a.Addr().Unmap().IsLoopback() {
			l.t.Fatal("non-loopback socket in lab")
		}
		seen++
	}
	if seen == 0 {
		l.t.Fatal("empty lab socket audit")
	}
}
