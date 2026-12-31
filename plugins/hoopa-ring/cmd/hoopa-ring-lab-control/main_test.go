package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"

	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/stun"
	"tailscale.com/tsnet"
	"tailscale.com/tstest"
	"tailscale.com/types/logger"
)

// Run main in a child so the fixture exercises the real stdout and lifetime
// pipes and process-wide tsnet options cannot affect other tests.
func TestLab(t *testing.T) {
	switch os.Getenv("HOOPA_LAB_TEST") {
	case "server":
		// Prime Go's permanent process-wide signal dispatcher before
		// counting goroutines created by the helper.
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		signal.Stop(ch)
		tstest.ResourceCheck(t)
		os.Args = []string{os.Args[0], "--gate-peers=n-admin,n-phone,n-work"}
		main()
		return
	case "client":
		tstest.ResourceCheck(t)
		defer http.DefaultClient.CloseIdleConnections()
		testClient(t)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLab$")
	cmd.Env = append(os.Environ(), "HOOPA_LAB_TEST=server")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdout)
	defer func() {
		stdin.Close()
		output, _ := io.ReadAll(reader)
		if err := cmd.Wait(); err != nil {
			t.Errorf("shutdown: %v\n%s", err, output)
		}
	}()
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatal("ready", err)
	}
	var info ready
	if err := json.Unmarshal(line, &info); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(info.ControlURL, "https://127.0.0.1:") || !strings.HasPrefix(info.AdminURL, "http://127.0.0.1:") || info.Suffix != suffix || info.Tailnet != tailnet || len(info.Peers) != 4 {
		t.Fatal("bad ready record")
	}
	client := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLab$")
	client.Env = append(os.Environ(), "HOOPA_LAB_TEST=client", "GODEBUG=x509usefallbackroots=1")
	client.Stdin = bytes.NewReader(line)
	if output, err := client.CombinedOutput(); err != nil {
		t.Fatalf("client: %v\n%s", err, output)
	}
}

func testClient(t *testing.T) {
	configureLab()
	var info ready
	if err := json.NewDecoder(os.Stdin).Decode(&info); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(info.CA)) {
		t.Fatal("invalid trust anchor")
	}
	x509.SetFallbackRoots(roots)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	s := &tsnet.Server{Hostname: "hoopa-ring", ControlURL: info.ControlURL, Tailnet: tailnet, Store: new(mem.Store), Ephemeral: true, Dir: t.TempDir(),
		SystemDial: localOnly, Logf: logger.Discard, UserLogf: logger.Discard}
	defer s.Close()
	st, err := s.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.CurrentTailnet == nil || st.CurrentTailnet.MagicDNSSuffix != suffix {
		t.Fatal("lab suffix", st.CurrentTailnet)
	}
	admin := func(path, body string, want int) string {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req, err := http.NewRequestWithContext(ctx, method, info.AdminURL+"/admin/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatal(path, res.Status, err, string(data))
		}
		return string(data)
	}
	var inv inventory
	if err := json.Unmarshal([]byte(admin("nodes", "", 200)), &inv); err != nil || inv.Count != 5 || len(inv.Managed) != 1 || inv.Managed[0].ID != string(st.Self.ID) || inv.Managed[0].Key != st.Self.PublicKey.String() {
		t.Fatal("managed identity", err, inv)
	}
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	waitDB := func(want bool) string {
		t.Helper()
		for {
			st, err := lc.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var db string
			for _, peer := range st.Peer {
				if peer.ID == "n-db" {
					db = peer.TailscaleIPs[0].String()
				}
			}
			if (db != "") == want {
				return db
			}
			select {
			case <-ctx.Done():
				t.Fatal("db visibility", want)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	addr := net.JoinHostPort(waitDB(true), "8080")
	dialer := peer.NewNetstackDialer(s)
	dst := netip.MustParseAddrPort(addr)
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialPeerTCP(ctx, dst)
	}}
	get := func(path string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := get("/id")
	data, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || string(data) != "PEER" {
		t.Fatal("peer response", string(data), err)
	}
	stream := get("/stream")
	defer stream.Body.Close()
	frames := bufio.NewReader(stream.Body)
	for _, want := range []string{"1\n", "2\n", "3\n"} {
		if line, err := frames.ReadString('\n'); err != nil || line != want {
			t.Fatal("frame", line, err)
		}
	}
	stream.Body.Close()
	ln, err := s.Listen("tcp", ":18081")
	if err != nil {
		t.Fatal(err)
	}
	gate := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "GATE") })}
	go gate.Serve(ln)
	defer gate.Close()
	admin("set-grants", `{"gate_peers":["n-admin"],"relay":true}`, 204)
	if got := admin("dial-gate", `{"peer":"n-admin","port":18081}`, 200); got != "GATE" {
		t.Fatal("Gate", got)
	}
	admin("withdraw-peer", `{"peer":"n-db"}`, 204)
	waitDB(false)
	if conn, err := dialer.DialPeerTCP(ctx, dst); err != peer.ErrPeerDenied {
		if conn != nil {
			conn.Close()
		}
		t.Fatal("withdrawn route", err)
	}
	admin("dial-gate", `{"peer":"n-phone","port":18081}`, 502)
	admin("withdraw-peer", `{"peer":"n-db","restore":true}`, 204)
	if net.JoinHostPort(waitDB(true), "8080") != addr {
		t.Fatal("identity changed on restore")
	}
}

func TestLoopbackSTUN(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); serveSTUN(server) }()
	defer func() { server.Close(); <-done }()
	c, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	id := stun.NewTxID()
	if _, err := c.Write(stun.Request(id)); err != nil {
		t.Fatal(err)
	}
	var buf [2048]byte
	n, err := c.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	got, addr, err := stun.ParseResponse(buf[:n])
	if err != nil || got != id || addr.String() != c.LocalAddr().String() {
		t.Fatal("STUN mapping", addr, err)
	}
}
