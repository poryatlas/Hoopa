package daemon

import (
	"bytes"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// Freeze the scheduler to simulate the interval between startup and automatic
// cleanup. Verify a failed revocation remains observable and recoverable.
func TestSSHGateAuditAndReap(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "host", Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath}}
	cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
	l, err := net.Listen("unix", cfg.Gate.HostSocket)
	us1Must(t, err)
	defer l.Close()
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	for _, req := range []string{
		`{"name":"short","target":"http://127.0.0.1:3000","ttl":"10m"}`,
		`{"name":"keep","target":"127.0.0.1:3001","proto":"tcp","port":8443,"ttl":"2h"}`,
	} {
		rec := f.do("POST", "/v1/gate/open", req)
		if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte("daemon_scheduled")) {
			t.Fatal(rec.Body)
		}
	}
	f.advanceClock(11 * time.Minute)
	verify := func(pending bool) {
		t.Helper()
		rec := f.do("GET", "/v1/gate/audit", "")
		body := rec.Body.Bytes()
		if rec.Code != 200 || !bytes.Contains(body, []byte(`"verified":true`)) || !bytes.Contains(body, []byte(`"name":"keep"`)) || bytes.Contains(body, []byte("pending_removal")) != pending || bytes.Contains(body, []byte("127.0.0.1")) {
			t.Fatalf("audit: %s", body)
		}
	}
	verify(true)
	writeStubControl(t, stubs.controlFile, map[string]any{"remove_error": "unavailable"})
	if rec := f.do("POST", "/v1/gate/reap", "{}"); rec.Code == 200 {
		t.Fatal("failed cleanup reported success")
	}
	verify(true)
	writeStubControl(t, stubs.controlFile, map[string]any{})
	for range 2 {
		if rec := f.do("POST", "/v1/gate/reap", "{}"); rec.Code != 200 {
			t.Fatal(rec.Body)
		}
		verify(false)
	}
	serve := readFakeServeState(t, cfg.Gate.HostSocket)
	if _, ok := serve.TCP["443"]; ok || serve.TCP["8443"].TCPForward == "" {
		t.Fatalf("wrong Serve ports after cleanup: %v", serve.TCP)
	}
}
