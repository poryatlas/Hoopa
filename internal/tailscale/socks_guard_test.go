package tailscale

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4GateSocksGuardFailClosed(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	forwarded := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			var hello [3]byte
			var header [4]byte
			if _, err := io.ReadFull(conn, hello[:]); err == nil && hello == [3]byte{5, 1, 0} {
				_, _ = conn.Write([]byte{5, 0})
				if _, err := io.ReadFull(conn, header[:]); err == nil {
					host, code := readSOCKSHost(conn, header[3])
					var port [2]byte
					if _, err := io.ReadFull(conn, port[:]); err == nil && code == 0 {
						forwarded <- host
						socksReply(conn, 0)
						_, _ = io.Copy(conn, conn)
					}
				}
			}
			_ = conn.Close()
		}
	}()
	defer func() {
		_ = upstream.Close()
		<-done
	}()
	running := &RawStatus{
		BackendState: "Running", CurrentTailnet: &RawTailnetInfo{MagicDNSSuffix: "tail.ts.net"},
		Peer: map[string]*RawPeer{"box": {
			HostName: "OriginalBox", DNSName: "box.tail.ts.net.", TailscaleIPs: []string{"100.64.0.5", "fd7a:115c:a1e0::9"},
			AllowedIPs: []string{"10.42.0.0/16", "0.0.0.0/0", "::/0"},
		}},
	}
	var failRefresh atomic.Bool
	guard, err := startSOCKSGuard("127.0.0.1:0", upstream.Addr().String(), func(context.Context) (*RawStatus, error) {
		if failRefresh.Load() {
			return nil, errors.New("status fixture failed")
		}
		return &RawStatus{BackendState: "NeedsLogin"}, nil
	}, nil, "", true)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.close()
	guard.configure("", true, false)
	connect := func(t *testing.T, host string, cmd, want byte) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", guard.listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte{5, 1, 0})
		var method [2]byte
		if _, err := io.ReadFull(conn, method[:]); err != nil || method != [2]byte{5, 0} {
			t.Fatalf("greeting: %v, %v", method, err)
		}
		packet := append([]byte{5, cmd, 0, 3, byte(len(host))}, host...)
		_, _ = conn.Write(append(packet, 0, 80))
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != want {
			t.Fatalf("CONNECT %s: %x, %v, want reply %02x", host, reply, err, want)
		}
		return conn
	}
	connect(t, "100.64.0.5", 1, socksDenied) // lazy status on first request
	connect(t, "198.51.100.20", 1, socksDenied)
	for _, tc := range []struct {
		host   string
		target string
	}{
		{"example.com", ""}, {"203.0.113.42", ""}, {"2001:db8::42", ""},
		{"unknown.tail.ts.net", ""}, {"box.tail.ts.net.evil.test", ""}, {"evil-ts.net", ""}, {"10.43.0.10", ""},
		{"BOX.TAIL.TS.NET.", "100.64.0.5"}, {"OriginalBox", "100.64.0.5"},
		{"100.64.0.9", ""}, {"100.64.0.5", "100.64.0.5"}, {"fd7a:115c:a1e0::9", "fd7a:115c:a1e0::9"},
		{"10.42.0.10", "10.42.0.10"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			guard.policy.Store(newSOCKSPolicy(running, "", true))
			if tc.target == "" {
				connect(t, tc.host, 1, socksDenied)
				return
			}
			conn := connect(t, tc.host, 1, 0)
			if got := <-forwarded; got != tc.target {
				t.Fatalf("forwarded %s, want %s", got, tc.target)
			}
			payload := []byte("through guard")
			_, _ = conn.Write(payload)
			received := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, received); err != nil || string(received) != string(payload) {
				t.Fatalf("proxied payload %q: %v", received, err)
			}
		})
	}
	guard.policy.Store(newSOCKSPolicy(running, "", false))
	connect(t, "10.42.0.10", 1, socksDenied)
	connect(t, "100.64.0.5", 3, 7) // UDP ASSOCIATE
	guard.policy.Store(newSOCKSPolicy(running, "exit", true))
	connect(t, "example.com", 1, socksDenied)
	running.Peer["exit"] = &RawPeer{ID: "actual", HostName: "exit", DNSName: "exit.tail.ts.net.", TailscaleIPs: []string{"100.64.0.55"}, ExitNode: true, Online: true}
	running.ExitNodeStatus = &RawExitNodeStatus{ID: "actual", Online: false, TailscaleIPs: []string{"100.64.0.55/32", "fd7a:115c:a1e0::55/128"}}
	guard.policy.Store(newSOCKSPolicy(running, "exit", true))
	connect(t, "example.com", 1, socksDenied)
	running.ExitNodeStatus.Online = true
	for _, wrong := range []string{"100.64.0.56", "another", "exit.tail.ts.net.evil.test"} {
		guard.policy.Store(newSOCKSPolicy(running, wrong, true))
		connect(t, "example.com", 1, socksDenied)
	}
	for _, match := range []string{"100.64.0.55", "fd7a:115c:a1e0::55", "Exit", "EXIT.TAIL.TS.NET."} {
		guard.policy.Store(newSOCKSPolicy(running, match, true))
		_ = connect(t, "example.com", 1, 0).Close()
		if got := <-forwarded; got != "example.com" {
			t.Fatalf("exit forwarded %q", got)
		}
	}
	for _, tc := range []struct {
		name    string
		backend string
		exit    *RawExitNodeStatus
		want    byte
	}{
		{"online", "Running", &RawExitNodeStatus{ID: "selected", Online: true}, 0},
		{"offline", "Running", &RawExitNodeStatus{ID: "selected", Online: false}, socksDenied},
		{"missing", "Running", nil, socksDenied},
		{"missing_id", "Running", &RawExitNodeStatus{Online: true}, socksDenied},
		{"needs_login", "NeedsLogin", &RawExitNodeStatus{ID: "selected", Online: true}, socksDenied},
	} {
		t.Run("auto_any/"+tc.name, func(t *testing.T) {
			status := &RawStatus{BackendState: tc.backend, ExitNodeStatus: tc.exit}
			guard.policy.Store(newSOCKSPolicy(status, " Auto:Any ", true))
			_ = connect(t, "example.com", 1, tc.want).Close()
			if tc.want == 0 && <-forwarded != "example.com" {
				t.Fatal("selected exit node did not forward public traffic")
			}
		})
	}
	failRefresh.Store(true)
	expired := newSOCKSPolicy(running, "exit", true)
	expired.refreshAt = time.Now().Add(-time.Second)
	expired.expires = time.Now().Add(-time.Second)
	guard.policy.Store(expired)
	connect(t, "example.com", 1, socksDenied)
	select {
	case unexpected := <-forwarded:
		t.Fatalf("blocked request reached upstream: %s", unexpected)
	default:
	}
}

func TestV4GateSocksGuardSingleflightInvalidation(t *testing.T) {
	var calls atomic.Int32
	started := make(chan int32, 32)
	releaseOld := make(chan struct{})
	releaseNew := make(chan struct{})
	guard, err := startSOCKSGuard("127.0.0.1:0", "", func(ctx context.Context) (*RawStatus, error) {
		call := calls.Add(1)
		started <- call
		host, release := "old-exit", releaseOld
		if call == 2 {
			host, release = "new-exit", releaseNew
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
		}
		return &RawStatus{BackendState: "Running", Peer: map[string]*RawPeer{
			host: {ID: host, HostName: host, Online: true, ExitNode: true},
		}}, nil
	}, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.close()

	waitForRefresh := func(want int32) {
		t.Helper()
		select {
		case call := <-started:
			if call != want {
				t.Fatalf("refresh call %d, want %d", call, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("refresh %d did not start", want)
		}
	}
	oldDone := make(chan struct{})
	guard.configure("old-exit", false, false)
	go func() {
		defer close(oldDone)
		guard.refresh(context.Background())
	}()
	waitForRefresh(1)

	guard.configure("new-exit", true, false)
	if _, ok := guard.policy.Load().target("example.com"); ok {
		t.Fatal("invalidated policy still permits traffic")
	}
	var group sync.WaitGroup
	for range 24 {
		group.Add(1)
		go func() {
			defer group.Done()
			guard.refresh(context.Background())
		}()
	}
	waitForRefresh(2)
	close(releaseNew)
	group.Wait()
	if got := calls.Load(); got != 2 {
		t.Fatalf("got %d status calls, want one per policy generation", got)
	}
	if p := guard.policy.Load(); p == nil || p.ActiveExitNodeID != "new-exit" || !p.exitNodeReady() {
		t.Fatalf("new exit was not admitted: %+v", p)
	}

	close(releaseOld)
	<-oldDone
	if p := guard.policy.Load(); p == nil || p.ActiveExitNodeID != "new-exit" || !p.exitNodeReady() {
		t.Fatalf("retired refresh overwrote active policy: %+v", p)
	}
}

func TestV4SocksGuardSnapshotRequiresCurrentProcessAndAppliedPolicy(t *testing.T) {
	var probes atomic.Int32
	status := &RawStatus{BackendState: "Running"}
	g, err := startSOCKSGuard("127.0.0.1:0", "127.0.0.1:1", func(context.Context) (*RawStatus, error) {
		probes.Add(1)
		return status, nil
	}, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	process := store.GateProcessIdentity{PID: 20, Starttime: 100}
	replacement := store.GateProcessIdentity{PID: 20, Starttime: 101}
	g.bindProcess(process)
	g.configureApplied(process, "", false, "applied")
	g.refresh(t.Context())
	if !g.forwardingSnapshot(process, "applied") || g.forwardingSnapshot(replacement, "applied") || g.forwardingSnapshot(process, "changed") {
		t.Fatal("snapshot accepted a different process or preference signature")
	}
	g.pauseUnverifiedProxy()
	if g.forwardingSnapshot(process, "applied") {
		t.Fatal("paused control proxy kept forwarding evidence")
	}
	g.resumeVerifiedProxy()
	if g.forwardingSnapshot(process, "applied") || probes.Load() != 1 {
		t.Fatal("reading an invalidated snapshot refreshed the guard")
	}
	g.refresh(t.Context())
	if !g.forwardingSnapshot(process, "applied") || probes.Load() != 2 {
		t.Fatal("successful verification did not restore forwarding")
	}
}
