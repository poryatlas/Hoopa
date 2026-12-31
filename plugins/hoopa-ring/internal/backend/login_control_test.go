package backend

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

func TestInteractiveLoginWithLoopbackControl(t *testing.T) {
	// tsnet workers can still read cached process-wide settings during
	// cleanup. Set them before the child starts and never mutate them.
	const child = "HOOPA_TEST_LOGIN_CONTROL"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), child+"=1",
			"TS_ASSUME_NETWORK_UP_FOR_TEST=true", "TS_DISABLE_PORTMAPPER=true",
			"TS_NO_LOGS_NO_SUPPORT=true", "TS_DEBUG_ALWAYS_USE_DERP=false",
			"TS_AUTHKEY=", "TS_AUTH_KEY=", "TS_CLIENT_SECRET=", "TS_CLIENT_ID=",
			"TS_ID_TOKEN=", "TS_AUDIENCE=", "TSNET_FORCE_LOGIN=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("loopback login child: %v\n%s", err, out)
		}
		return
	}

	const tailnetID, magicDNS = "net-fixture", "fixture.ts.net"
	// A single-node tailnet needs a live DERP connection to reach Running.
	derp := derpserver.New(key.NewNode(), discard)
	derpHTTP := httptest.NewTLSServer(derpserver.Handler(derp))
	t.Cleanup(func() {
		derpHTTP.CloseClientConnections()
		derpHTTP.Close()
		derp.Close()
	})
	derpAddr := derpHTTP.Listener.Addr().(*net.TCPAddr)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctrl := &testcontrol.Server{
		ExplicitBaseURL: "http://" + addr, RequireAuth: true, TailnetID: tailnetID, MagicDNSDomain: magicDNS,
		DERPMap: &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {RegionID: 1, RegionCode: "fixture", Nodes: []*tailcfg.DERPNode{{
				Name: "fixture-derp", RegionID: 1, HostName: derpAddr.IP.String(), IPv4: derpAddr.IP.String(),
				IPv6: "none", DERPPort: derpAddr.Port, STUNPort: -1, InsecureForTests: true,
			}}},
		}},
		DNSConfig: &tailcfg.DNSConfig{Proxied: true}, Logf: discard,
	}
	httpServer := &httptest.Server{Listener: ln, Config: &http.Server{Handler: ctrl, ReadHeaderTimeout: 3 * time.Second}}
	httpServer.Start()
	t.Cleanup(httpServer.Close)

	dir := privateDir(t)
	store, err := guardedStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &tsnet.Server{
		Dir: dir, Store: store, Hostname: "ring-fixture", ControlURL: ctrl.ExplicitBaseURL,
		Logf: discard, UserLogf: discard,
		SystemDial: func(ctx context.Context, network, target string) (net.Conn, error) {
			if target != addr {
				return nil, errors.New("dial outside loopback control fixture")
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		},
	}
	node := &Server{server: s, ref: "fixture"}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Error(err)
		}
	})
	node.client, err = s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	node.cancel = cancel
	go node.observe(ctx)
	waitForLoginState(t, ctx, node, "needs_login")

	req := ipc.Login{Identity: "fixture"}
	op, code := node.Login(ctx, req)
	if code != "" || op.State != "auth_login" {
		t.Fatalf("interactive login state=%q code=%q", op.State, code)
	}
	assertUnbound(t, node)
	authURL, err := url.Parse(op.AuthURL)
	if err != nil || authURL.Scheme != "http" || authURL.Host != addr || !strings.HasPrefix(authURL.Path, "/auth/") ||
		!ctrl.CompleteAuth(op.AuthURL) {
		t.Fatal("control fixture could not complete the interactive URL")
	}
	id := waitForLoginState(t, ctx, node, "needs_confirmation")
	if id.TailnetID != tailnetID || id.MagicDNSSuffix != magicDNS ||
		!ipc.ValidStableID(id.SelfStableID) || len(id.NodeKeyHash) != 64 {
		t.Fatalf("candidate identity: %+v", id)
	}
	assertUnbound(t, node)

	req.Confirm = tailnetID
	if op, code := node.Login(ctx, req); code != "" || op.State != "running" || op.AuthURL != "" {
		t.Fatalf("confirmation state=%q code=%q", op.State, code)
	}
	if running := node.Identity(); !running.Match || running.State != "running" || running.TailnetID != id.TailnetID ||
		running.SelfStableID != id.SelfStableID || running.NodeKeyHash != id.NodeKeyHash {
		t.Fatalf("running identity: %+v", running)
	}
	reopened, err := guardedStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if tailnet, ok := boundTailnet(reopened, ""); !ok || tailnet != tailnetID {
		t.Fatalf("reopened binding=%q valid=%t", tailnet, ok)
	}
}

func waitForLoginState(t *testing.T, ctx context.Context, node *Server, want string) ipc.Identity {
	t.Helper()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		id := node.Identity()
		if id.State == want {
			return id
		}
		if id.State == "failed" || id.State == "identity_mismatch" {
			t.Fatalf("waiting for %s: %+v", want, id)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s, observed %+v: %v", want, id, ctx.Err())
		case <-ticker.C:
		}
	}
}
