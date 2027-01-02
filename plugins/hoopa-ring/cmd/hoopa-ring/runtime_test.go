package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/gate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/relay"
	"tailscale.com/client/local"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/udprelay/status"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

const (
	testTailnet = "tn-synth"
	testSuffix  = "synth.ts.net"
	testRunID   = "0123456789abcdef0123456789abcdef"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type synthDialFunc func(context.Context, netip.AddrPort) (net.Conn, error)

func (f synthDialFunc) DialPeerTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return f(ctx, dst)
}

type synthLoopFactory struct {
	mu        sync.Mutex
	listeners map[string]net.Listener
}

func (f *synthLoopFactory) Listen(network, address string) (net.Listener, error) {
	if network != "tcp" || !strings.HasPrefix(address, ":") {
		return nil, errors.New("bad listen address")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	if f.listeners == nil {
		f.listeners = map[string]net.Listener{}
	}
	f.listeners[address] = ln
	f.mu.Unlock()
	return ln, nil
}

type synthRelayClient struct {
	mu       sync.Mutex
	prefs    ipn.Prefs
	socket   *net.UDPConn
	sessions []status.ServerSession
	fault    string
}

func (c *synthRelayClient) EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !mp.RelayServerPortSet || !mp.RelayServerStaticEndpointsSet {
		return nil, errors.New("missing relay masks")
	}
	if mp.RelayServerPort != nil {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(*mp.RelayServerPort)})
		if err != nil {
			return nil, err
		}
		c.socket = sock
	} else {
		if c.fault != "udp" && c.socket != nil {
			_ = c.socket.Close()
			c.socket = nil
		}
		if c.fault != "sessions" {
			c.sessions = nil
		}
	}
	c.prefs = mp.Prefs
	out := c.prefs
	return &out, nil
}

func (c *synthRelayClient) GetPrefs(context.Context) (*ipn.Prefs, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.prefs
	return &out, nil
}

func (c *synthRelayClient) DebugPeerRelaySessions(context.Context) (*status.ServerStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &status.ServerStatus{UDPPort: c.prefs.RelayServerPort, Sessions: append([]status.ServerSession(nil), c.sessions...)}, nil
}

type synthBackend struct {
	mu      sync.Mutex
	started bool
	id      ipc.Identity
}

func (b *synthBackend) Up(context.Context, ipc.Up) (ipc.Operation, string) {
	b.mu.Lock()
	b.started = true
	b.id = ipc.Identity{
		SelfStableID:   "n-self",
		DNSName:        testFQDN,
		CertDomains:    []string{testFQDN},
		NodeKeyHash:    strings.Repeat("a", 64),
		TailnetID:      testTailnet,
		MagicDNSSuffix: testSuffix,
		State:          "running",
		Match:          true,
	}
	b.mu.Unlock()
	return ipc.Operation{ID: ipc.NewID(), State: "running"}, ""
}
func (b *synthBackend) Login(context.Context, ipc.Login) (ipc.Operation, string) {
	return ipc.Operation{ID: ipc.NewID(), State: "running"}, ""
}
func (b *synthBackend) Logout(context.Context, ipc.Logout) (string, string) { return "confirmed", "" }
func (b *synthBackend) Identity() ipc.Identity {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.started {
		return ipc.Identity{State: "stopped"}
	}
	id := b.id
	id.IdentityObservedAtUnixMS = uint64(time.Now().UnixMilli())
	return id
}
func (b *synthBackend) Close() error { return nil }

func synthStatus(keyExp time.Time) *ipnstate.Status {
	return &ipnstate.Status{
		BackendState:   "Running",
		CurrentTailnet: &ipnstate.TailnetStatus{StableID: testTailnet, MagicDNSSuffix: testSuffix},
		Self: &ipnstate.PeerStatus{
			ID:           "n-self",
			InNetworkMap: true,
			Online:       true,
			Relay:        "fra",
			DNSName:      "self." + testSuffix + ".",
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
			KeyExpiry:    &keyExp,
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			{}: {
				ID:            "n-db",
				NodeID:        1,
				InNetworkMap:  true,
				Online:        true,
				Active:        true,
				Relay:         "fra",
				DNSName:       "db." + testSuffix + ".",
				TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.7")},
				LastHandshake: time.Now(),
			},
		},
	}
}

func runSynthChild(t *testing.T, dir, mode string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	keyExp := time.Now().Add(2 * time.Hour)
	st := synthStatus(keyExp)
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{3: {RegionID: 3, RegionCode: "fra", RegionName: "Frankfurt"}}}

	var nodeLookupsBeforeUp atomic.Int64
	backend := &synthBackend{}

	lc := &local.Client{
		OmitAuth: true,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/localapi/v0/watch-ipn-bus":
				pr, pw := io.Pipe()
				go func() {
					defer pw.Close()
					b, _ := json.Marshal(ipn.Notify{InitialStatus: st, Health: &health.State{}})
					_, _ = pw.Write(append(b, '\n'))
					<-r.Context().Done()
				}()
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: pr}, nil
			case "/localapi/v0/status":
				b, _ := json.Marshal(st)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}, nil
			case "/localapi/v0/derpmap":
				b, _ := json.Marshal(dm)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}, nil
			case "/localapi/v0/ping":
				// Sleep 1.1s per sample; with 3 samples (+ 2*250ms spacing = ~3.8s)
				// this proves POST /v2/ping is not cut off by ordinaryTimeout (3s).
				select {
				case <-time.After(1100 * time.Millisecond):
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				b, _ := json.Marshal(&ipnstate.PingResult{Endpoint: "198.51.100.10:41641", LatencySeconds: 0.012})
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}, nil
			default:
				return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not found"))}, nil
			}
		}),
	}

	relayClient := &synthRelayClient{
		sessions: []status.ServerSession{
			{
				VNI:     101,
				Client1: status.ClientInfo{Endpoint: netip.MustParseAddrPort("192.0.2.1:1001"), PacketsTx: 10, BytesTx: 100},
				Client2: status.ClientInfo{Endpoint: netip.MustParseAddrPort("192.0.2.2:1002"), PacketsTx: 5, BytesTx: 50},
			},
			{
				VNI:     102,
				Client1: status.ClientInfo{Endpoint: netip.MustParseAddrPort("192.0.2.3:1003"), PacketsTx: 1, BytesTx: 10},
				Client2: status.ClientInfo{Endpoint: netip.MustParseAddrPort("192.0.2.4:1004"), PacketsTx: 2, BytesTx: 20},
			},
		},
	}
	if mode == "unconfirmed_relay" {
		relayClient.fault = "udp"
	}

	dialer := synthDialFunc(func(callCtx context.Context, dst netip.AddrPort) (net.Conn, error) {
		// Simulate >3s probe latency on port 8443 to prove POST /v2/probe/tcp
		// is not cut off by ordinaryTimeout (3s).
		if dst.Port() == 8443 {
			select {
			case <-time.After(3200 * time.Millisecond):
			case <-callCtx.Done():
				return nil, callCtx.Err()
			}
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(io.Discard, b)
		}()
		return a, nil
	})

	relayGuard := func() bool { return true }
	switch mode {
	case "prod_default_guard":
		relayGuard = relayGuardFunc(runtime.GOOS, false, false, false)
	case "linux_daemon_sleep_guard":
		relayGuard = relayGuardFunc(runtime.GOOS, false, false, true)
	}

	var factory gate.ListenerFactory = &synthLoopFactory{}
	var server *tsnet.Server
	if root, ok := strings.CutPrefix(mode, "https:"); ok {
		server = &tsnet.Server{Dir: root}
		factory = setupSyntheticTLS(t, dir, root, lc)
	}
	rt := newPluginRuntime(ctx, runtimeConfig{
		Backend: backend,
		Node: func() (*tsnet.Server, *local.Client, string, string) {
			if !backend.Identity().Match {
				nodeLookupsBeforeUp.Add(1)
				return nil, nil, "", ""
			}
			return server, lc, testTailnet, testSuffix
		},
		Dialer:      func(*tsnet.Server) peer.PeerTCPDialer { return dialer },
		GateFactory: factory,
		GateLookup: func(context.Context, netip.AddrPort, uint16) (string, []string) {
			return "n-db", []string{"tag:ops"}
		},
		GateOwner:   gate.LoopbackOwner,
		RelayClient: relayClient,
		RelayAuth: func(_ context.Context, gen uint64, end time.Time) (relay.Grant, error) {
			return relay.Grant{
				Generation: gen,
				Expires:    end,
				NodeCaps:   tailcfg.NodeCapMap{},
				PeerCaps:   tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelay: nil},
			}, nil
		},
		RelayGuard:          relayGuard,
		RelayForceExit:      func() { cancel() },
		RelaySampleInterval: 10 * time.Second,
	})
	defer rt.Close()

	rt.observe.SetTransport(
		nil, // use real lc.Ping
		dialer,
		func(context.Context) (*netcheck.Report, netcheck.RegionLatency) {
			return &netcheck.Report{
				Now:           time.Now(),
				UDP:           true,
				IPv4:          true,
				IPv4CanSend:   true,
				RegionLatency: netcheck.RegionLatency{3: 15 * time.Millisecond},
			}, netcheck.RegionLatency{3: 15 * time.Millisecond}
		},
		func(context.Context) (*netcheck.Report, error) {
			return &netcheck.Report{
				Now:           time.Now(),
				UDP:           true,
				IPv4:          true,
				IPv4CanSend:   true,
				RegionLatency: netcheck.RegionLatency{3: 12 * time.Millisecond},
			}, nil
		},
	)

	if err := ipc.Run(ctx, dir, "fixture", rt.Backend(), rt.Hooks()); err != nil {
		t.Fatal(err)
	}
	if nodeLookupsBeforeUp.Load() != 0 {
		t.Fatalf("observer or node source polled before POST /v2/up: %d", nodeLookupsBeforeUp.Load())
	}
}

func testTuple(values ...any) []byte {
	var out []byte
	for _, v := range values {
		var b []byte
		switch x := v.(type) {
		case []byte:
			b = x
		case string:
			b = []byte(x)
		case uint32:
			b = binary.BigEndian.AppendUint32(nil, x)
		case uint64:
			b = binary.BigEndian.AppendUint64(nil, x)
		default:
			panic("unexpected type")
		}
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		out = append(out, b...)
	}
	return out
}

func testEncode(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func testDecode(s string) []byte { v, _ := base64.RawURLEncoding.DecodeString(s); return v }
func testProof(secret []byte, values ...any) string {
	m := hmac.New(sha256.New, secret)
	m.Write(testTuple(values...))
	return testEncode(m.Sum(nil))
}

type udsClient struct {
	t           *testing.T
	dir         string
	cmd         *exec.Cmd
	death       *os.File
	instance    []byte
	instanceStr string
	controlKey  []byte
	respKey     []byte
	openKey     []byte
	acceptKey   []byte
	seq         uint64
	respSeq     uint64
	tunnelSeq   uint64
}

func startUDSPlugin(t *testing.T, testName, mode string) *udsClient {
	t.Helper()
	pid, uid := uint32(os.Getpid()), uint32(os.Geteuid())
	token := parentToken(t, pid, uid)
	instance := testDecode(ipc.NewID())
	secret := bytes.Repeat([]byte{42}, 32)
	temp, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(temp, fmt.Sprintf("hr-%x", instance))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	parent, death, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { death.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+testName+"$")
	cmd.ExtraFiles = []*os.File{r, parent}
	cmd.Env = append(os.Environ(), "HOOPA_RUNTIME_TEST_CHILD="+dir, "HOOPA_RUNTIME_TEST_MODE="+mode, "GORACE=atexit_sleep_ms=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		death.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	r.Close()
	parent.Close()

	for _, field := range []any{uint32(ipc.Protocol), instance, secret, pid, uid, token} {
		if err := binary.Write(w, binary.BigEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()

	uc := &udsClient{
		t:           t,
		dir:         dir,
		cmd:         cmd,
		death:       death,
		instance:    instance,
		instanceStr: testEncode(instance),
	}

	// Perform mutual Hello on control socket.
	ctrl := uc.dial("c", 5*time.Second)
	defer ctrl.Close()
	br := bufio.NewReader(ctrl)
	daemonNonce := bytes.Repeat([]byte{7}, 32)
	hello := map[string]any{
		"phase":         "challenge",
		"protocol":      ipc.Protocol,
		"hoopa_version": "fixture",
		"instance_id":   uc.instanceStr,
		"daemon_nonce":  testEncode(daemonNonce),
	}
	res := uc.rawRequest(ctrl, br, "POST", "/v2/hello", nil, mustJSON(t, hello), 200)
	var ch struct {
		Nonce string `json:"plugin_nonce"`
	}
	if err := json.NewDecoder(res.Body).Decode(&ch); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	var caps []byte
	for _, capName := range ipc.CapabilitiesList {
		caps = append(caps, testTuple(capName)...)
	}
	transcript := testTuple(uint32(ipc.Protocol), "fixture", ipc.Upstream, instance, pid, uint32(cmd.Process.Pid), daemonNonce, testDecode(ch.Nonce), caps)
	delete(hello, "daemon_nonce")
	hello["phase"] = "finish"
	hello["nonce_proof"] = testProof(secret, "hoopa-ring/2/hello", "finish", "daemon", transcript)
	uc.rawRequest(ctrl, br, "POST", "/v2/hello", nil, mustJSON(t, hello), 200).Body.Close()

	salt := sha256.Sum256(transcript)
	derive := func(use, dir string) []byte {
		k, err := hkdf.Key(sha256.New, secret, salt[:], string(testTuple("hoopa-ring/2/session", use, dir, instance)), 32)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	uc.controlKey = derive("control", "daemon-to-plugin")
	uc.respKey = derive("control", "plugin-to-daemon")
	uc.openKey = derive("tunnel", "daemon-to-plugin")
	uc.acceptKey = derive("tunnel", "plugin-to-daemon")
	return uc
}

func (u *udsClient) dial(name string, timeout time.Duration) *net.UnixConn {
	u.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(u.dir, name), Net: "unix"})
		if err == nil {
			if timeout > 0 {
				_ = c.SetDeadline(time.Now().Add(timeout))
			}
			return c
		}
		if time.Now().After(deadline) {
			u.t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (u *udsClient) rawRequest(c net.Conn, br *bufio.Reader, method, path string, h http.Header, body []byte, want int) *http.Response {
	u.t.Helper()
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "%s %s HTTP/1.1\r\nHost: hoopa-ring\r\nContent-Length: %d\r\n", method, path, len(body))
	if h != nil {
		_ = h.Write(&msg)
	}
	msg.WriteString("\r\n")
	msg.Write(body)
	if _, err := msg.WriteTo(c); err != nil {
		u.t.Fatal(method, path, err)
	}
	res, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		u.t.Fatal(method, path, err)
	}
	if want > 0 && res.StatusCode != want {
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		u.t.Fatalf("%s %s: got HTTP %d, want %d: %s", method, path, res.StatusCode, want, raw)
	}
	return res
}

func (u *udsClient) controlCall(method, path string, gen uint64, hash string, payload any, timeout time.Duration, wantStatus int) (http.Header, []byte) {
	u.t.Helper()
	c := u.dial("c", timeout)
	defer c.Close()
	br := bufio.NewReader(c)
	u.seq++
	seq := u.seq
	now := uint64(time.Now().UnixMilli())
	reqID, nonce := ipc.NewID(), ipc.NewID()
	var body []byte
	if payload != nil {
		body = mustJSON(u.t, payload)
	}
	sum := sha256.Sum256(body)
	h := http.Header{}
	for k, v := range map[string]string{
		"Instance-ID":     u.instanceStr,
		"Auth-Generation": strconv.FormatUint(gen, 10),
		"Request-ID":      reqID,
		"Seq":             strconv.FormatUint(seq, 10),
		"Policy-Hash":     hash,
		"Nonce":           nonce,
		"Issued-At":       strconv.FormatUint(now, 10),
		"First-Issued-At": strconv.FormatUint(now, 10),
	} {
		h.Set("Ring-"+k, v)
	}
	h.Set("Ring-MAC", testProof(u.controlKey, "hoopa-ring/2/control/request", method, path, u.instance, gen, testDecode(reqID), seq, testDecode(hash), testDecode(nonce), now, now, sum[:]))
	res := u.rawRequest(c, br, method, path, h, body, wantStatus)
	defer res.Body.Close()
	respBody, err := io.ReadAll(res.Body)
	if err != nil {
		u.t.Fatal(err)
	}
	// Verify Ring-Server-MAC in response!
	respSeq, err := strconv.ParseUint(res.Header.Get("Ring-Resp-Seq"), 10, 64)
	if err != nil || respSeq <= u.respSeq {
		u.t.Fatalf("%s %s: invalid Ring-Resp-Seq %q (prev %d)", method, path, res.Header.Get("Ring-Resp-Seq"), u.respSeq)
	}
	u.respSeq = respSeq
	respSum := sha256.Sum256(respBody)
	wantMAC := testProof(u.respKey, "hoopa-ring/2/control/response", uint32(res.StatusCode), method, path, u.instance, gen, testDecode(reqID), respSeq, seq, testDecode(nonce), respSum[:])
	if res.Header.Get("Ring-Server-MAC") != wantMAC {
		u.t.Fatalf("%s %s: server MAC mismatch", method, path)
	}
	return res.Header, respBody
}

func (u *udsClient) openWatch(gen uint64) (*net.UnixConn, *bufio.Reader) {
	u.t.Helper()
	c := u.dial("c", 0)
	br := bufio.NewReader(c)
	u.seq++
	seq := u.seq
	now := uint64(time.Now().UnixMilli())
	reqID, nonce := ipc.NewID(), ipc.NewID()
	emptySum := sha256.Sum256(nil)
	h := http.Header{}
	for k, v := range map[string]string{
		"Instance-ID":     u.instanceStr,
		"Auth-Generation": strconv.FormatUint(gen, 10),
		"Request-ID":      reqID,
		"Seq":             strconv.FormatUint(seq, 10),
		"Policy-Hash":     "",
		"Nonce":           nonce,
		"Issued-At":       strconv.FormatUint(now, 10),
		"First-Issued-At": strconv.FormatUint(now, 10),
	} {
		h.Set("Ring-"+k, v)
	}
	h.Set("Ring-MAC", testProof(u.controlKey, "hoopa-ring/2/control/request", "GET", "/v2/watch", u.instance, gen, testDecode(reqID), seq, []byte(nil), testDecode(nonce), now, now, emptySum[:]))
	res := u.rawRequest(c, br, "GET", "/v2/watch", h, nil, 200)
	respSeq, err := strconv.ParseUint(res.Header.Get("Ring-Resp-Seq"), 10, 64)
	if err != nil || respSeq <= u.respSeq {
		u.t.Fatalf("watch Ring-Resp-Seq invalid: %q", res.Header.Get("Ring-Resp-Seq"))
	}
	u.respSeq = respSeq
	wantMAC := testProof(u.respKey, "hoopa-ring/2/control/response", uint32(200), "GET", "/v2/watch", u.instance, gen, testDecode(reqID), respSeq, seq, testDecode(nonce), emptySum[:])
	if res.Header.Get("Ring-Server-MAC") != wantMAC {
		u.t.Fatal("watch initial header Ring-Server-MAC mismatch")
	}
	return c, br
}

func (u *udsClient) openTunnel(gen uint64, host string, port uint16, runID string, wantStatus int) (*net.UnixConn, *http.Response) {
	u.t.Helper()
	c := u.dial("d", 5*time.Second)
	br := bufio.NewReader(c)
	u.tunnelSeq++
	seq := u.tunnelSeq
	o := ipc.Open{StreamID: ipc.NewID(), Generation: gen, Diagnostic: runID}
	o.Destination.Host = host
	o.Destination.Port = port
	body := mustJSON(u.t, o)
	sum := sha256.Sum256(body)
	nonce := ipc.NewID()
	h := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"hoopa-ring-tunnel/2"}}
	for k, v := range map[string]string{
		"Instance-ID":     u.instanceStr,
		"Auth-Generation": strconv.FormatUint(gen, 10),
		"Stream-ID":       o.StreamID,
		"Tunnel-Seq":      strconv.FormatUint(seq, 10),
		"Nonce":           nonce,
	} {
		h.Set("Ring-"+k, v)
	}
	h.Set("Ring-MAC", testProof(u.openKey, "hoopa-ring/2/tunnel/open", "POST", "/v2/tunnel", u.instance, gen, testDecode(o.StreamID), seq, testDecode(nonce), sum[:]))
	res := u.rawRequest(c, br, "POST", "/v2/tunnel", h, body, wantStatus)
	return c, res
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	c.Close()
	return port
}

func makeDeadline(d time.Duration) ipc.Deadline {
	now := time.Now()
	return ipc.Deadline{TTL: uint64(d.Milliseconds()), Issued: uint64(now.UnixMilli()), End: uint64(now.Add(d).UnixMilli())}
}

func TestRuntimeEndToEndUDS(t *testing.T) {
	if dir := os.Getenv("HOOPA_RUNTIME_TEST_CHILD"); dir != "" {
		runSynthChild(t, dir, os.Getenv("HOOPA_RUNTIME_TEST_MODE"))
		return
	}

	// Start two real loopback TCP targets so gate.LoopbackOwner verifies them on Linux.
	targetA, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetA.Close()
	targetB, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetB.Close()

	u := startUDSPlugin(t, "TestRuntimeEndToEndUDS", "full")

	// 1. Before /v2/up, status is stopped.
	_, raw := u.controlCall("GET", "/v2/status", 0, "", nil, 5*time.Second, 200)
	var preEnv struct {
		OK     bool       `json:"ok"`
		Result ipc.Status `json:"result"`
	}
	if err := json.Unmarshal(raw, &preEnv); err != nil || !preEnv.OK || preEnv.Result.State != "stopped" {
		t.Fatalf("pre-up status: %s (%v)", raw, err)
	}

	// 2. Explicit POST /v2/up activates backend and starts observe.Run (WatchIPNBus).
	u.controlCall("POST", "/v2/up", 0, "", ipc.Up{
		Identity: "id-synth",
		Dir:      "/tmp/synth",
		Hostname: "hoopa-ring",
		Tailnet:  testTailnet,
		Suffix:   testSuffix,
		Deadline: makeDeadline(time.Minute),
	}, 5*time.Second, 202)

	// Wait for observe.Run to ingest initial IPN status & peer directory.
	var liveStatus ipc.Status
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, raw = u.controlCall("GET", "/v2/status", 0, "", nil, 5*time.Second, 200)
		var env struct {
			Result ipc.Status `json:"result"`
		}
		_ = json.Unmarshal(raw, &env)
		liveStatus = env.Result
		if liveStatus.Connected != nil && *liveStatus.Connected && liveStatus.HomeDERP != nil && *liveStatus.HomeDERP == 3 && liveStatus.EventSeq > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if liveStatus.Connected == nil || !*liveStatus.Connected || liveStatus.HomeDERP == nil || *liveStatus.HomeDERP != 3 || liveStatus.ObservationGeneration == 0 || liveStatus.EventSeq == 0 {
		t.Fatalf("observer status not projected: %+v", liveStatus)
	}

	// 3. Activate gen=1 with Outbound + 2 Inbound Gates + Relay + Diagnostics.
	relayPort := freeUDPPort(t)
	d := makeDeadline(5 * time.Minute)
	globalFilter := ipc.SourceFilter{State: "restricted", Peers: []string{"n-db"}, Tags: []string{}}
	omitted := ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}
	p1 := ipc.Policy{
		Deadline: d,
		Outbound: ipc.Outbound{Enabled: true, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{"db.corp.internal": "n-db"}},
		Inbound: ipc.Inbound{
			Enabled: true,
			Global:  globalFilter,
			Denied:  []uint16{17890, 19090},
			Leases: []ipc.Lease{
				{Kind: "gate", Protocol: "tcp", ID: "lease-a", Revision: 1, Name: "gate-a", Listen: 23001, Target: targetA.Addr().String(), Sources: []ipc.SourceFilter{globalFilter, omitted, omitted}, TTL: d.TTL, End: d.End},
				{Kind: "gate", Protocol: "tcp", ID: "lease-b", Revision: 1, Name: "gate-b", Listen: 23002, Target: targetB.Addr().String(), Sources: []ipc.SourceFilter{globalFilter, omitted, omitted}, TTL: d.TTL, End: d.End},
			},
		},
		Relay: ipc.Relay{
			Enabled:   true,
			Port:      &relayPort,
			Endpoints: []string{"192.0.2.10:41000"},
		},
		Diagnostics: ipc.DiagnosticGrant{Passive: true, Explicit: true, Background: true, Deadline: &d},
	}
	h1, err := ipc.PolicyHash(&p1)
	if err != nil {
		t.Fatal(err)
	}
	u.controlCall("POST", "/v2/policy/revoke", 1, h1, ipc.Revoke{Generation: 1, Hash: h1, Peers: []string{}, Leases: []string{}}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/prepare", 1, h1, ipc.Prepare{Generation: 1, Hash: h1, Policy: p1}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/commit", 1, h1, ipc.Commit{
		Generation: 1,
		Hash:       h1,
		Permit:     ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: 1, Hash: h1, TTL: 5000, End: makeDeadline(5 * time.Second).End},
	}, 5*time.Second, 200)

	// 4. Verify GET /v2/status live active_counts.
	_, raw = u.controlCall("GET", "/v2/status", 1, "", nil, 5*time.Second, 200)
	var stEnv struct {
		Result ipc.Status `json:"result"`
	}
	if err := json.Unmarshal(raw, &stEnv); err != nil {
		t.Fatal(err)
	}
	if stEnv.Result.Counts["gates"] != 2 || !stEnv.Result.Effective.Outbound || !stEnv.Result.Effective.Inbound || !stEnv.Result.Effective.Relay {
		t.Fatalf("unexpected live status: %+v", stEnv.Result)
	}

	// 5. Verify paginated GET /v2/inbound/list.
	_, raw = u.controlCall("GET", "/v2/inbound/list?limit=1", 1, "", nil, 5*time.Second, 200)
	var inPage1 struct {
		Result inboundListResponse `json:"result"`
	}
	if err := json.Unmarshal(raw, &inPage1); err != nil || len(inPage1.Result.Items) != 1 || inPage1.Result.NextCursor == nil {
		t.Fatalf("inbound page 1: %s (%v)", raw, err)
	}
	_, raw = u.controlCall("GET", "/v2/inbound/list?limit=1&cursor="+*inPage1.Result.NextCursor, 1, "", nil, 5*time.Second, 200)
	var inPage2 struct {
		Result inboundListResponse `json:"result"`
	}
	if err := json.Unmarshal(raw, &inPage2); err != nil || len(inPage2.Result.Items) != 1 || inPage2.Result.NextCursor != nil {
		t.Fatalf("inbound page 2: %s (%v)", raw, err)
	}
	if inPage1.Result.Items[0].ID == inPage2.Result.Items[0].ID {
		t.Fatal("duplicate item across inbound pages")
	}
	// Wrong-view cursor must fail with 400 invalid_request.
	u.controlCall("GET", "/v2/relay/sessions?cursor="+*inPage1.Result.NextCursor, 1, "", nil, 5*time.Second, 400)

	// 6. Verify paginated GET /v2/relay/sessions.
	_, raw = u.controlCall("GET", "/v2/relay/sessions?limit=1", 1, "", nil, 5*time.Second, 200)
	var relPage1 struct {
		Result relaySessionsResponse `json:"result"`
	}
	if err := json.Unmarshal(raw, &relPage1); err != nil {
		t.Fatal(err)
	}
	r1 := relPage1.Result
	if r1.ObservationGeneration == 0 || r1.RelayState != "running" || r1.ReportedUDPPort == nil || *r1.ReportedUDPPort != relayPort ||
		r1.SessionCount != 2 || r1.SampleAtUnixMS == nil || len(r1.Items) != 1 || r1.NextCursor == nil || r1.Coverage != "complete" {
		t.Fatalf("relay sessions page 1 mismatch: %+v", r1)
	}
	_, raw = u.controlCall("GET", "/v2/relay/sessions?limit=1&cursor="+*r1.NextCursor, 1, "", nil, 5*time.Second, 200)
	var relPage2 struct {
		Result relaySessionsResponse `json:"result"`
	}
	if err := json.Unmarshal(raw, &relPage2); err != nil || len(relPage2.Result.Items) != 1 || relPage2.Result.NextCursor != nil {
		t.Fatalf("relay sessions page 2: %s (%v)", raw, err)
	}

	// 7. Open GET /v2/watch and verify snapshot_begin -> snapshot_peers -> snapshot_end.
	watchConn, watchBR := u.openWatch(1)
	defer watchConn.Close()
	readFrame := func() map[string]any {
		t.Helper()
		_ = watchConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := watchBR.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var f map[string]any
		if err := json.Unmarshal(line, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	fBegin := readFrame()
	fPeers := readFrame()
	fEnd := readFrame()
	if fBegin["type"] != "snapshot_begin" || fPeers["type"] != "snapshot_peers" || fEnd["type"] != "snapshot_end" ||
		fBegin["instance_id"] != u.instanceStr || fBegin["watermark_seq"] != fEnd["watermark_seq"] {
		t.Fatalf("watch snapshot sequence invalid: %v / %v / %v", fBegin, fPeers, fEnd)
	}

	// 8. POST /v2/ping taking ~3.8s (3 samples x 1.1s + spacing) must succeed (> ordinaryTimeout 3s!).
	startPing := time.Now()
	_, raw = u.controlCall("POST", "/v2/ping", 1, "", map[string]any{
		"peer_ref":          "n-db",
		"method":            "disco",
		"samples":           3,
		"timeout_ms":        2000,
		"trigger":           "explicit",
		"diagnostic_run_id": testRunID,
	}, 15*time.Second, 200)
	if time.Since(startPing) < 3*time.Second {
		t.Fatalf("ping returned too fast (%v); expected >3s simulated latency", time.Since(startPing))
	}
	var pingEnv struct {
		OK     bool `json:"ok"`
		Result struct {
			ProbeID string `json:"probe_id"`
			Samples []any  `json:"samples"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &pingEnv); err != nil || !pingEnv.OK || pingEnv.Result.ProbeID == "" || len(pingEnv.Result.Samples) != 3 {
		t.Fatalf("ping response: %s (%v)", raw, err)
	}

	// 9. Paired POST /v2/probe/tcp taking 3.2s (> ordinaryTimeout 3s!) reusing diagnostic_run_id succeeds once,
	//    then returns 429 + Retry-After on second call.
	startProbe := time.Now()
	_, raw = u.controlCall("POST", "/v2/probe/tcp", 1, "", map[string]any{
		"peer_ref":          "n-db",
		"port":              8443,
		"timeout_ms":        4500,
		"trigger":           "explicit",
		"diagnostic_run_id": testRunID,
	}, 10*time.Second, 200)
	if time.Since(startProbe) < 3*time.Second || !strings.Contains(string(raw), `"outcome":"connected"`) {
		t.Fatalf("probe/tcp elapsed=%v body=%s", time.Since(startProbe), raw)
	}
	hdr429, _ := u.controlCall("POST", "/v2/probe/tcp", 1, "", map[string]any{
		"peer_ref":          "n-db",
		"port":              8443,
		"timeout_ms":        3000,
		"trigger":           "explicit",
		"diagnostic_run_id": testRunID,
	}, 10*time.Second, 429)
	if ra := hdr429.Get("Retry-After"); ra == "" {
		t.Fatalf("missing Retry-After header on 429 response: %v", hdr429)
	}

	// 10. Paired L6 POST /v2/tunnel reusing active diagnostic_run_id allows concurrent
	//     and retried dials (101) without double-charging budget, while unreserved IDs fail 429.
	tun1, res1 := u.openTunnel(1, "db.corp.internal", 443, testRunID, 101)
	tun2, res2 := u.openTunnel(1, "db.corp.internal", 443, testRunID, 101)
	res1.Body.Close()
	tun1.Close()
	res2.Body.Close()
	tun2.Close()
	tun3, res3 := u.openTunnel(1, "db.corp.internal", 443, testRunID, 101)
	res3.Body.Close()
	tun3.Close()
	tunBad, resBad := u.openTunnel(1, "db.corp.internal", 443, strings.Repeat("f", 32), 429)
	resBad.Body.Close()
	tunBad.Close()

	// 11. POST /v2/netcheck (node + standalone + budget_exhausted on repeat standalone).
	u.controlCall("POST", "/v2/netcheck", 1, "", map[string]any{"source": "node"}, 10*time.Second, 200)
	u.controlCall("POST", "/v2/netcheck", 1, "", map[string]any{"source": "standalone", "trigger": "explicit"}, 15*time.Second, 200)
	hdrNC429, _ := u.controlCall("POST", "/v2/netcheck", 1, "", map[string]any{"source": "standalone", "trigger": "explicit"}, 15*time.Second, 429)
	if hdrNC429.Get("Retry-After") == "" {
		t.Fatalf("missing Retry-After on netcheck 429: %v", hdrNC429)
	}

	// 12. POST /v2/policy/revoke disabling all capabilities returns real 3-way OS-verified relay_revocation
	//     and emits live gate_update + relay_update events on GET /v2/watch!
	h2 := testEncode(make([]byte, 32))
	_, raw = u.controlCall("POST", "/v2/policy/revoke", 2, h2, ipc.Revoke{
		Generation: 2,
		Hash:       h2,
		Keep:       ipc.Capabilities{},
		Peers:      []string{},
		Leases:     []string{},
		Terminate:  false,
	}, 5*time.Second, 200)
	var revEnv struct {
		OK     bool `json:"ok"`
		Result struct {
			RevokedCounts   map[string]uint64   `json:"revoked_counts"`
			RelayRevocation ipc.RelayRevocation `json:"relay_revocation"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &revEnv); err != nil || !revEnv.OK {
		t.Fatalf("revoke response: %s (%v)", raw, err)
	}
	if !revEnv.Result.RelayRevocation.Confirmed() {
		t.Fatalf("expected 3-way confirmed relay_revocation, got %+v", revEnv.Result.RelayRevocation)
	}
	if revEnv.Result.RevokedCounts["gates"] != 2 || revEnv.Result.RevokedCounts["relay_sessions"] != 2 {
		t.Fatalf("unexpected revoked_counts: %+v", revEnv.Result.RevokedCounts)
	}

	// Drain live watch events and verify both gate_update ("closed") and relay_update ("disabled") arrived.
	var sawGateClosed, sawRelayDisabled bool
	for range 10 {
		if sawGateClosed && sawRelayDisabled {
			break
		}
		f := readFrame()
		if f["type"] != "event" {
			continue
		}
		data, _ := f["data"].(map[string]any)
		switch data["kind"] {
		case "gate_update":
			if data["state"] == "closed" {
				sawGateClosed = true
			}
		case "relay_update":
			if data["relay_state"] == "disabled" {
				sawRelayDisabled = true
			}
		}
	}
	if !sawGateClosed || !sawRelayDisabled {
		t.Fatalf("missing watch events: gate_closed=%v relay_disabled=%v", sawGateClosed, sawRelayDisabled)
	}

	// 13. Clean shutdown.
	u.controlCall("POST", "/v2/shutdown", 2, "", map[string]string{"reason_code": "test_done"}, 5*time.Second, 202)
	if err := u.cmd.Wait(); err != nil {
		t.Fatalf("plugin wait: %v", err)
	}
}

func TestRuntimeUnconfirmedRelayRevocationStopsPlugin(t *testing.T) {
	if dir := os.Getenv("HOOPA_RUNTIME_TEST_CHILD"); dir != "" {
		runSynthChild(t, dir, os.Getenv("HOOPA_RUNTIME_TEST_MODE"))
		return
	}

	u := startUDSPlugin(t, "TestRuntimeUnconfirmedRelayRevocationStopsPlugin", "unconfirmed_relay")
	u.controlCall("POST", "/v2/up", 0, "", ipc.Up{
		Identity: "id-synth",
		Dir:      "/tmp/synth",
		Hostname: "hoopa-ring",
		Tailnet:  testTailnet,
		Suffix:   testSuffix,
		Deadline: makeDeadline(time.Minute),
	}, 5*time.Second, 202)

	relayPort := freeUDPPort(t)
	d := makeDeadline(5 * time.Minute)
	p := ipc.Policy{
		Deadline: d,
		Outbound: ipc.Outbound{Enabled: false, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}},
		Inbound:  ipc.Inbound{Enabled: false, Global: ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}, Denied: []uint16{}, Leases: []ipc.Lease{}},
		Relay:    ipc.Relay{Enabled: true, Port: &relayPort, Endpoints: []string{}},
	}
	h1, err := ipc.PolicyHash(&p)
	if err != nil {
		t.Fatal(err)
	}
	u.controlCall("POST", "/v2/policy/revoke", 1, h1, ipc.Revoke{Generation: 1, Hash: h1, Peers: []string{}, Leases: []string{}}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/prepare", 1, h1, ipc.Prepare{Generation: 1, Hash: h1, Policy: p}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/commit", 1, h1, ipc.Commit{
		Generation: 1,
		Hash:       h1,
		Permit:     ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: 1, Hash: h1, TTL: 5000, End: makeDeadline(5 * time.Second).End},
	}, 5*time.Second, 200)

	// Because fault="udp" keeps the UDP socket open, revoke MUST fail closed with
	// HTTP 503 revocation_unconfirmed and stop the plugin process.
	h2 := testEncode(make([]byte, 32))
	_, raw := u.controlCall("POST", "/v2/policy/revoke", 2, h2, ipc.Revoke{Generation: 2, Hash: h2, Peers: []string{}, Leases: []string{}}, 5*time.Second, 503)
	if !strings.Contains(string(raw), `"revocation_unconfirmed"`) {
		t.Fatalf("expected revocation_unconfirmed error, got %s", raw)
	}
	done := make(chan error, 1)
	go func() { done <- u.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("plugin did not exit after unconfirmed Relay revocation")
	}
}

func TestLoopbackOwnerLinuxDetectsReplacement(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux /proc/net/tcp loopback owner check")
	}
	ln1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(ln1.Addr().String())
	owner1, err := gate.LoopbackOwner(t.Context(), ap, nil)
	if err != nil || owner1 == "" {
		t.Fatalf("initial owner check failed: %q %v", owner1, err)
	}
	conn, err := net.DialTimeout("tcp4", ap.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Verify before Accept (in listen queue) AND after Accept!
	if ownerPre, err := gate.LoopbackOwner(t.Context(), ap, conn); err != nil || ownerPre != owner1 {
		t.Fatalf("pre-accept owner mismatch: got %q (%v), want %q", ownerPre, err, owner1)
	}
	accepted, err := ln1.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if ownerPost, err := gate.LoopbackOwner(t.Context(), ap, conn); err != nil || ownerPost != owner1 {
		t.Fatalf("post-accept owner mismatch: got %q (%v), want %q", ownerPost, err, owner1)
	}
	accepted.Close()
	conn.Close()
	ln1.Close()

	// Closed listener must fail closed.
	if _, err := gate.LoopbackOwner(t.Context(), ap, nil); err == nil {
		t.Fatal("closed loopback target still reported valid owner")
	}

	// Rebinding the exact same loopback port must produce a distinct socket identity.
	ln2, err := net.Listen("tcp4", ap.String())
	if err != nil {
		t.Skipf("could not rebind %s immediately: %v", ap, err)
	}
	defer ln2.Close()
	owner2, err := gate.LoopbackOwner(t.Context(), ap, nil)
	if err != nil || owner2 == "" || owner2 == owner1 {
		t.Fatalf("listener replacement not detected: owner1=%q owner2=%q err=%v", owner1, owner2, err)
	}
}

func TestLabRelayGuardFlagRequiresLabMode(t *testing.T) {
	if os.Getenv("HOOPA_TEST_MAIN_FLAG") == "1" {
		os.Args = []string{"hoopa-ring", "-lab-relay-guard"}
		main()
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLabRelayGuardFlagRequiresLabMode$")
	cmd.Env = append(os.Environ(), "HOOPA_TEST_MAIN_FLAG=1")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("expected exit code 2 for -lab-relay-guard without -lab-mode, got err=%v out=%s", err, out)
	}
}

func TestRuntimeGenerationRotationRebindsGateAndRelay(t *testing.T) {
	if dir := os.Getenv("HOOPA_RUNTIME_TEST_CHILD"); dir != "" {
		runSynthChild(t, dir, os.Getenv("HOOPA_RUNTIME_TEST_MODE"))
		return
	}
	targetA, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetA.Close()

	u := startUDSPlugin(t, "TestRuntimeGenerationRotationRebindsGateAndRelay", "full")
	u.controlCall("POST", "/v2/up", 0, "", ipc.Up{
		Identity: "id-synth",
		Dir:      "/tmp/synth",
		Hostname: "hoopa-ring",
		Tailnet:  testTailnet,
		Suffix:   testSuffix,
		Deadline: makeDeadline(time.Minute),
	}, 5*time.Second, 202)

	relayPort := freeUDPPort(t)
	d1 := makeDeadline(5 * time.Minute)
	globalFilter := ipc.SourceFilter{State: "restricted", Peers: []string{"n-db"}, Tags: []string{}}
	omitted := ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}
	lease := ipc.Lease{
		Kind: "gate", Protocol: "tcp",
		ID:       "lease-rotate",
		Revision: 1,
		Name:     "gate-rotate",
		Listen:   23101,
		Target:   targetA.Addr().String(),
		Sources:  []ipc.SourceFilter{globalFilter, omitted, omitted},
		TTL:      d1.TTL,
		End:      d1.End,
	}
	p1 := ipc.Policy{
		Deadline: d1,
		Outbound: ipc.Outbound{Enabled: true, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}},
		Inbound:  ipc.Inbound{Enabled: true, Global: globalFilter, Denied: []uint16{17890, 19090}, Leases: []ipc.Lease{lease}},
		Relay:    ipc.Relay{Enabled: true, Port: &relayPort, Endpoints: []string{}},
	}
	h1, err := ipc.PolicyHash(&p1)
	if err != nil {
		t.Fatal(err)
	}
	u.controlCall("POST", "/v2/policy/revoke", 1, h1, ipc.Revoke{Generation: 1, Hash: h1, Peers: []string{}, Leases: []string{}}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/prepare", 1, h1, ipc.Prepare{Generation: 1, Hash: h1, Policy: p1}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/commit", 1, h1, ipc.Commit{
		Generation: 1,
		Hash:       h1,
		Permit:     ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: 1, Hash: h1, TTL: 5000, End: makeDeadline(5 * time.Second).End},
	}, 5*time.Second, 200)

	// Rotate to gen=2 keeping Outbound+Inbound+Relay while tightening the surviving Gate lease at the same revision.
	d2 := makeDeadline(2 * time.Minute)
	p2 := p1
	p2.Deadline = d2
	p2.Inbound.Deadline = &d2
	leaseShort := lease
	leaseShort.TTL = d2.TTL
	leaseShort.End = d2.End
	p2.Inbound.Leases = []ipc.Lease{leaseShort}
	h2, err := ipc.PolicyHash(&p2)
	if err != nil {
		t.Fatal(err)
	}
	u.controlCall("POST", "/v2/policy/revoke", 2, h2, ipc.Revoke{
		Generation: 2,
		Hash:       h2,
		Keep:       ipc.Capabilities{Outbound: true, Inbound: true, Relay: true},
		Peers:      []string{},
		Leases:     []string{},
	}, 5*time.Second, 200)
	u.controlCall("POST", "/v2/policy/prepare", 2, h2, ipc.Prepare{Generation: 2, Hash: h2, Policy: p2}, 5*time.Second, 200)
	_, raw := u.controlCall("POST", "/v2/policy/commit", 2, h2, ipc.Commit{
		Generation: 2,
		Hash:       h2,
		Permit:     ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: 2, Hash: h2, TTL: 5000, End: makeDeadline(5 * time.Second).End},
	}, 5*time.Second, 200)
	if !strings.Contains(string(raw), fmt.Sprintf(`"relay_udp_port":%d`, relayPort)) {
		t.Fatalf("expected rebound relay_udp_port in commit ACK: %s", raw)
	}

	// Clean shutdown confirms 3-way Relay release.
	u.controlCall("POST", "/v2/shutdown", 2, "", map[string]string{"reason_code": "rotate_done"}, 5*time.Second, 202)
	if err := u.cmd.Wait(); err != nil {
		t.Fatalf("plugin wait: %v", err)
	}
}

func TestDaemonSleepGuardPolicyAndFlags(t *testing.T) {
	if dir := os.Getenv("HOOPA_RUNTIME_TEST_CHILD"); dir != "" {
		runSynthChild(t, dir, os.Getenv("HOOPA_RUNTIME_TEST_MODE"))
		return
	}
	if os.Getenv("HOOPA_TEST_MAIN_DAEMON_GUARD_PROTO") == "1" {
		os.Args = []string{"hoopa-ring", "-daemon-sleep-guard", "-protocol"}
		main()
		return
	}

	// Unit matrix covering Linux & Darwin flag validation and guard predicates.
	if err := validateRelayGuardFlags("darwin", false, false, true); err == nil {
		t.Fatal("expected error for -daemon-sleep-guard on darwin")
	}
	if err := validateRelayGuardFlags("linux", false, true, false); err == nil {
		t.Fatal("expected error for -lab-relay-guard without -lab-mode")
	}
	if err := validateRelayGuardFlags("linux", false, false, true); err != nil {
		t.Fatalf("unexpected error for -daemon-sleep-guard on linux: %v", err)
	}
	if relayGuardFunc("linux", false, false, false)() {
		t.Fatal("default production Linux launch must fail closed without -daemon-sleep-guard")
	}
	if !relayGuardFunc("linux", false, false, true)() {
		t.Fatal("Linux -daemon-sleep-guard must permit Relay guard check")
	}
	if relayGuardFunc("darwin", false, false, true)() {
		t.Fatal("Darwin must never permit -daemon-sleep-guard")
	}
	if !relayGuardFunc("darwin", true, true, false)() {
		t.Fatal("explicit -lab-mode -lab-relay-guard must remain supported")
	}

	if runtime.GOOS != "linux" {
		return
	}

	// Verify real main() accepts -daemon-sleep-guard on Linux.
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDaemonSleepGuardPolicyAndFlags$")
	cmd.Env = append(os.Environ(), "HOOPA_TEST_MAIN_DAEMON_GUARD_PROTO=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), strconv.Itoa(ProtocolVersion)) {
		t.Fatalf("main -daemon-sleep-guard -protocol failed: err=%v out=%s", err, out)
	}

	// (a) Default production launch without -daemon-sleep-guard MUST fail closed with relay_suspend_guard_unavailable.
	t.Run("default_production_fails_closed", func(t *testing.T) {
		u := startUDSPlugin(t, "TestDaemonSleepGuardPolicyAndFlags", "prod_default_guard")
		u.controlCall("POST", "/v2/up", 0, "", ipc.Up{
			Identity: "id-synth",
			Dir:      "/tmp/synth",
			Hostname: "hoopa-ring",
			Tailnet:  testTailnet,
			Suffix:   testSuffix,
			Deadline: makeDeadline(time.Minute),
		}, 5*time.Second, 202)
		relayPort := freeUDPPort(t)
		d := makeDeadline(5 * time.Minute)
		p := ipc.Policy{
			Deadline: d,
			Outbound: ipc.Outbound{Enabled: false, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}},
			Inbound:  ipc.Inbound{Enabled: false, Global: ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}, Denied: []uint16{}, Leases: []ipc.Lease{}},
			Relay:    ipc.Relay{Enabled: true, Port: &relayPort, Endpoints: []string{}},
		}
		h1, err := ipc.PolicyHash(&p)
		if err != nil {
			t.Fatal(err)
		}
		u.controlCall("POST", "/v2/policy/revoke", 1, h1, ipc.Revoke{Generation: 1, Hash: h1, Peers: []string{}, Leases: []string{}}, 5*time.Second, 200)
		_, raw := u.controlCall("POST", "/v2/policy/prepare", 1, h1, ipc.Prepare{Generation: 1, Hash: h1, Policy: p}, 5*time.Second, 503)
		if !strings.Contains(string(raw), `"relay_suspend_guard_unavailable"`) {
			t.Fatalf("expected relay_suspend_guard_unavailable, got %s", raw)
		}
		u.controlCall("POST", "/v2/shutdown", 1, "", map[string]string{"reason_code": "guard_denied_done"}, 5*time.Second, 202)
		if err := u.cmd.Wait(); err != nil {
			t.Fatalf("plugin wait: %v", err)
		}
	})

	// (b) Linux -daemon-sleep-guard permits Relay prepare & commit.
	t.Run("linux_daemon_sleep_guard_permits_relay", func(t *testing.T) {
		u := startUDSPlugin(t, "TestDaemonSleepGuardPolicyAndFlags", "linux_daemon_sleep_guard")
		u.controlCall("POST", "/v2/up", 0, "", ipc.Up{
			Identity: "id-synth",
			Dir:      "/tmp/synth",
			Hostname: "hoopa-ring",
			Tailnet:  testTailnet,
			Suffix:   testSuffix,
			Deadline: makeDeadline(time.Minute),
		}, 5*time.Second, 202)
		relayPort := freeUDPPort(t)
		d := makeDeadline(5 * time.Minute)
		p := ipc.Policy{
			Deadline: d,
			Outbound: ipc.Outbound{Enabled: false, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}},
			Inbound:  ipc.Inbound{Enabled: false, Global: ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}, Denied: []uint16{}, Leases: []ipc.Lease{}},
			Relay:    ipc.Relay{Enabled: true, Port: &relayPort, Endpoints: []string{}},
		}
		h1, err := ipc.PolicyHash(&p)
		if err != nil {
			t.Fatal(err)
		}
		u.controlCall("POST", "/v2/policy/revoke", 1, h1, ipc.Revoke{Generation: 1, Hash: h1, Peers: []string{}, Leases: []string{}}, 5*time.Second, 200)
		u.controlCall("POST", "/v2/policy/prepare", 1, h1, ipc.Prepare{Generation: 1, Hash: h1, Policy: p}, 5*time.Second, 200)
		_, raw := u.controlCall("POST", "/v2/policy/commit", 1, h1, ipc.Commit{
			Generation: 1,
			Hash:       h1,
			Permit:     ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: 1, Hash: h1, TTL: 5000, End: makeDeadline(5 * time.Second).End},
		}, 5*time.Second, 200)
		if !strings.Contains(string(raw), fmt.Sprintf(`"relay_udp_port":%d`, relayPort)) {
			t.Fatalf("expected relay_udp_port in commit ACK: %s", raw)
		}
		u.controlCall("POST", "/v2/shutdown", 1, "", map[string]string{"reason_code": "guard_allowed_done"}, 5*time.Second, 202)
		if err := u.cmd.Wait(); err != nil {
			t.Fatalf("plugin wait: %v", err)
		}
	})
}
