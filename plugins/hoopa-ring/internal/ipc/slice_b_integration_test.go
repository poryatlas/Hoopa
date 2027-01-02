package ipc_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/backend"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/certificate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/gate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/bakedroots"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

type atomicBackend struct {
	snap atomic.Pointer[ipc.Identity]
}

func newAtomicBackend(id ipc.Identity) *atomicBackend {
	b := &atomicBackend{}
	b.Store(id)
	return b
}

func (b *atomicBackend) Store(id ipc.Identity) {
	cp := id
	b.snap.Store(&cp)
}

func (b *atomicBackend) Identity() ipc.Identity {
	if id := b.snap.Load(); id != nil {
		return *id
	}
	return ipc.Identity{State: "stopped"}
}

func (b *atomicBackend) IdentitySnapshot() ipc.Identity { return b.Identity() }

func (b *atomicBackend) Up(context.Context, ipc.Up) (ipc.Operation, string) {
	return ipc.Operation{ID: ipc.NewID(), State: b.Identity().State}, ""
}
func (b *atomicBackend) Login(context.Context, ipc.Login) (ipc.Operation, string) {
	return ipc.Operation{ID: ipc.NewID(), State: b.Identity().State}, ""
}
func (b *atomicBackend) Logout(context.Context, ipc.Logout) (string, string) { return "confirmed", "" }
func (b *atomicBackend) Close() error                                        { return nil }

type mapListeners struct {
	mu sync.Mutex
	m  map[string]net.Listener
}

func (l *mapListeners) Listen(network, addr string) (net.Listener, error) {
	if network != "tcp" {
		return nil, errors.New("unsupported network")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]net.Listener{}
	}
	l.m[addr] = ln
	l.mu.Unlock()
	return ln, nil
}

func (l *mapListeners) Addr(key string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ln := l.m[key]; ln != nil {
		return ln.Addr().String()
	}
	return ""
}

type hookResources struct {
	m          *gate.Manager
	onRevoke   func(gen uint64, keep ipc.Capabilities, peers, ids []string) (any, string)
	onActivate func(ctx context.Context, gen uint64, p ipc.Policy) (any, string)
}

func (r *hookResources) Prepare(ctx context.Context, gen uint64, p ipc.Policy) string {
	if err := r.m.Validate(ctx, gen, p.Inbound); err != nil {
		return err.Error()
	}
	return ""
}

func (r *hookResources) Activate(ctx context.Context, gen uint64, p ipc.Policy) (any, string) {
	if r.onActivate != nil {
		return r.onActivate(ctx, gen, p)
	}
	if err := r.m.Reconcile(ctx, gen, p.Inbound); err != nil {
		return nil, err.Error()
	}
	return nil, ""
}

func (r *hookResources) Revoke(gen uint64, keep ipc.Capabilities, peers, ids []string) (any, string) {
	if r.onRevoke != nil {
		return r.onRevoke(gen, keep, peers, ids)
	}
	if _, _, err := r.m.RevokeInbound(gen, keep.Inbound, ids...); err != nil {
		return nil, err.Error()
	}
	return nil, ""
}

func makeGatePolicy(nowMS uint64, outerTTLMS, inboundTTLMS uint64, leases []ipc.Lease) (ipc.Policy, string) {
	global := ipc.SourceFilter{State: "restricted", Peers: []string{"peer-1"}, Tags: []string{}}
	omitted := ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}
	for i := range leases {
		if len(leases[i].Sources) == 0 {
			leases[i].Sources = []ipc.SourceFilter{global, omitted, omitted}
		}
	}
	p := ipc.Policy{
		Deadline: ipc.Deadline{TTL: outerTTLMS, End: nowMS + outerTTLMS, Issued: nowMS},
		Outbound: ipc.Outbound{Mode: "allowlist", Peers: []string{}, Aliases: map[string]string{}},
		Inbound: ipc.Inbound{
			Enabled:  true,
			Deadline: &ipc.Deadline{TTL: inboundTTLMS, End: nowMS + inboundTTLMS, Issued: nowMS},
			Global:   global,
			Denied:   []uint16{},
			Leases:   leases,
		},
		Relay: ipc.Relay{Endpoints: []string{}},
	}
	hash, err := ipc.PolicyHash(&p)
	if err != nil {
		panic(err)
	}
	return p, hash
}

func makeTCPLease(id, name string, listen uint16, target string, ttlMS, endMS uint64) ipc.Lease {
	return ipc.Lease{
		Kind:     "gate",
		Protocol: "tcp",
		ID:       id,
		Revision: 1,
		Name:     name,
		Listen:   listen,
		Target:   target,
		TTL:      ttlMS,
		End:      endMS,
	}
}

func newLoopbackTarget(t *testing.T) (*net.TCPListener, string) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().String()
}

func dialGateFlow(t *testing.T, gateAddr string, targetLn *net.TCPListener) (net.Conn, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", gateAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial gate %s: %v", gateAddr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = targetLn.SetDeadline(time.Now().Add(2 * time.Second))
	dst, err := targetLn.Accept()
	if err != nil {
		t.Fatalf("target accept: %v", err)
	}
	t.Cleanup(func() { _ = dst.Close() })
	return c, dst
}

func mustForward(t *testing.T, src, dst net.Conn, payload []byte) {
	t.Helper()
	_ = src.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = dst.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := src.Write(payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(dst, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read mismatch: got=%q err=%v", got, err)
	}
}

func assertConnClosedNoBytes(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [16]byte
	n, err := c.Read(buf[:])
	if n != 0 || err == nil {
		t.Fatalf("expected closed connection with 0 bytes, got n=%d data=%q err=%v", n, buf[:n], err)
	}
}

func selfSignedLoopbackCAPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Regression test for B-P1-1 (REAL backend.Server + REAL ipc.Server + REAL gate.Manager):
// runs with NO 25ms ipc.Server monitor goroutine so the ONLY way Gate forwarding
// can reject is via direct lock-free reads of backend.Server's atomic identity.
func TestRealBackendIPCAndGateImmediateInvalidation(t *testing.T) {
	const childEnv = "HOOPA_TEST_SLICE_B_REAL_BACKEND"
	if os.Getenv(childEnv) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), childEnv+"=1",
			"TS_ASSUME_NETWORK_UP_FOR_TEST=true", "TS_DISABLE_PORTMAPPER=true",
			"TS_NO_LOGS_NO_SUPPORT=true", "TS_DEBUG_ALWAYS_USE_DERP=false",
			"TS_AUTHKEY=", "TS_AUTH_KEY=", "TS_CLIENT_SECRET=", "TS_CLIENT_ID=",
			"TS_ID_TOKEN=", "TS_AUDIENCE=", "TSNET_FORCE_LOGIN=",
			"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "http_proxy=", "https_proxy=", "all_proxy=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("real backend integration child failed: %v\n%s", err, out)
		}
		return
	}

	const tailnetID, magicDNS = "net-sliceb", "sliceb.ts.net"
	derp := derpserver.New(key.NewNode(), func(string, ...any) {})
	derpHTTP := httptest.NewTLSServer(derpserver.Handler(derp))
	t.Cleanup(func() {
		derpHTTP.CloseClientConnections()
		derpHTTP.Close()
		derp.Close()
	})
	derpAddr := derpHTTP.Listener.Addr().(*net.TCPAddr)
	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &testcontrol.Server{
		ExplicitBaseURL: "http://" + ctrlLn.Addr().String(),
		RequireAuth:     false,
		TailnetID:       tailnetID,
		MagicDNSDomain:  magicDNS,
		DERPMap: &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {RegionID: 1, RegionCode: "sliceb", Nodes: []*tailcfg.DERPNode{{
				Name: "sliceb-derp", RegionID: 1, HostName: derpAddr.IP.String(), IPv4: derpAddr.IP.String(),
				IPv6: "none", DERPPort: derpAddr.Port, STUNPort: -1, InsecureForTests: true,
			}}},
		}},
		DNSConfig: &tailcfg.DNSConfig{Proxied: true},
		Logf:      func(string, ...any) {},
	}
	ctrlSrv := &httptest.Server{Listener: ctrlLn, Config: &http.Server{Handler: ctrl, ReadHeaderTimeout: 3 * time.Second}}
	ctrlSrv.Start()
	t.Cleanup(ctrlSrv.Close)

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}

	node := &backend.Server{LabMode: true}
	t.Cleanup(func() { _ = node.Close() })
	nowMS := uint64(time.Now().UnixMilli())
	upCtx, upCancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer upCancel()
	if _, code := node.Up(upCtx, ipc.Up{
		Identity:   "sliceb-id",
		Dir:        dir,
		Hostname:   "sliceb-ring",
		Tailnet:    tailnetID,
		Suffix:     magicDNS,
		ControlURL: ctrl.ExplicitBaseURL,
		ControlCA:  selfSignedLoopbackCAPEM(t),
		Deadline:   ipc.Deadline{TTL: 60000, End: nowMS + 60000, Issued: nowMS},
	}); code != "" {
		t.Fatalf("real backend Up failed: %s", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for !node.IdentitySnapshot().Match {
		if time.Now().After(deadline) {
			t.Fatalf("real backend never reached running matched state: %+v", node.IdentitySnapshot())
		}
		time.Sleep(25 * time.Millisecond)
	}

	targetLn, targetAddr := newLoopbackTarget(t)
	ls := &mapListeners{}
	gm := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
		func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-1", nil })
	t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

	res := &hookResources{m: gm}
	startReading, err := ipc.ContinuousReading()
	if err != nil {
		t.Fatal(err)
	}
	h := ipc.NewSliceBHarnessAt(t, node, res, startReading)
	// Use live clocks (no 25ms monitor goroutine started!).
	h.SetClock(ipc.ContinuousReading)
	gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
	gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)
	gm.SetClockFault(h.Server().FenceClockFault)

	ms := uint64(time.Now().UnixMilli())
	lease := makeTCPLease("lease-real-backend", "demo", 8443, targetAddr, 60000, ms+60000)
	p, hash := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{lease})
	if code := h.Revoke(1, hash, ipc.Capabilities{}, nil); code != "" {
		t.Fatalf("revoke: %s", code)
	}
	if code := h.Prepare(t.Context(), 1, hash, p); code != "" {
		t.Fatalf("prepare: %s", code)
	}
	if code := h.Commit(t.Context(), 1, hash, 5000); code != "" {
		t.Fatalf("commit: %s", code)
	}

	client, target := dialGateFlow(t, ls.Addr(":8443"), targetLn)
	mustForward(t, client, target, []byte("before-backend-invalidation"))

	// Invalidate the REAL backend.Server atomically (Logout stores auth_logout on s.snapshot).
	// Notice NO ipc.Server.monitor() is running at all, proving ZERO 25ms tick delay!
	logoutCtx, logoutCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer logoutCancel()
	_, _ = node.Logout(logoutCtx, ipc.Logout{
		Identity: "sliceb-id",
		Deadline: ipc.Deadline{TTL: 5000, End: uint64(time.Now().UnixMilli()) + 5000, Issued: uint64(time.Now().UnixMilli())},
	})

	_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = client.Write([]byte("after-backend-invalidation"))
	assertConnClosedNoBytes(t, target)
	assertConnClosedNoBytes(t, client)

	if !h.Server().AdmissionSnapshot().Fenced || h.Context().Err() == nil {
		t.Fatal("real backend invalidation did not immediately fence ipc.Server on Gate write")
	}
}

// Regression test for B-P1-1 across all invalidation states (failed,
// identity_mismatch, expired KeyExpiry, and dynamically shortened KeyExpiry +
// 150ms masked suspend) on both Gate forwarding and Certificate lookups with
// ZERO 25ms monitor goroutine running.
func TestAtomicBackendInvalidationImmediateGateAndCertRejection(t *testing.T) {
	for _, trigger := range []string{"failed", "identity_mismatch", "key_expiry_expired", "key_expiry_shortened_boot_pause"} {
		t.Run(trigger, func(t *testing.T) {
			start := time.Now()
			var clockOffsetMono, clockOffsetBoot atomic.Int64
			curReading := func() ipc.ClockReading {
				return ipc.ClockReading{
					Time: start.Add(time.Duration(clockOffsetMono.Load())),
					Boot: 10*time.Second + time.Duration(clockOffsetBoot.Load()),
				}
			}
			syncClock := func() {
				r := curReading()
				ipc.SetAcceleratedClock(t, &r)
			}
			syncClock()
			t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

			const host = "node.sliceb.ts.net"
			node := newAtomicBackend(ipc.Identity{
				State:                    "running",
				Match:                    true,
				TailnetID:                "net-1",
				SelfStableID:             "self-1",
				NodeKeyHash:              strings.Repeat("a", 64),
				DNSName:                  host,
				MagicDNSSuffix:           "sliceb.ts.net",
				CertDomains:              []string{host},
				IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
			})

			targetLn, targetAddr := newLoopbackTarget(t)
			ls := &mapListeners{}
			gm := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
				func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-1", nil })
			t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

			res := &hookResources{m: gm}
			h := ipc.NewSliceBHarness(t, node, res, start)
			h.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })
			gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
			gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)
			gm.SetClockFault(h.Server().FenceClockFault)

			ms := uint64(start.UnixMilli())
			lease := makeTCPLease("lease-b1", "demo", 8443, targetAddr, 60000, ms+60000)
			p, hash := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{lease})
			if code := h.Revoke(1, hash, ipc.Capabilities{}, nil); code != "" {
				t.Fatalf("revoke: %s", code)
			}
			if code := h.Prepare(t.Context(), 1, hash, p); code != "" {
				t.Fatalf("prepare: %s", code)
			}
			if code := h.Commit(t.Context(), 1, hash, 5000); code != "" {
				t.Fatalf("commit: %s", code)
			}

			client, target := dialGateFlow(t, ls.Addr(":8443"), targetLn)
			mustForward(t, client, target, []byte("ok"))

			// Trigger backend atomic snapshot change WITHOUT running monitor() or check().
			switch trigger {
			case "failed":
				node.Store(ipc.Identity{State: "failed"})
			case "identity_mismatch":
				node.Store(ipc.Identity{State: "identity_mismatch"})
			case "key_expiry_expired":
				id := node.Identity()
				exp := uint64(start.UnixMilli()) // already expired
				id.KeyExpiry = &exp
				node.Store(id)
			case "key_expiry_shortened_boot_pause":
				// Dynamically shorten KeyExpiry to +50ms; first forwarding check binds
				// the 3-clock cutoff at boot=10s+50ms.
				id := node.Identity()
				exp := uint64(start.Add(50 * time.Millisecond).UnixMilli())
				id.KeyExpiry = &exp
				node.Store(id)
				mustForward(t, client, target, []byte("bind-key-expiry"))
				// Now simulate a 150ms masked suspend (<250ms wake threshold, UTC/mono +10ms < 50ms).
				clockOffsetMono.Store(int64(10 * time.Millisecond))
				clockOffsetBoot.Store(int64(150 * time.Millisecond))
				syncClock()
			}

			_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = client.Write([]byte("must-drop"))
			assertConnClosedNoBytes(t, target)
			assertConnClosedNoBytes(t, client)

			if !h.Server().AdmissionSnapshot().Fenced || h.Context().Err() == nil {
				t.Fatalf("%s did not immediately fence ipc.Server", trigger)
			}
		})
	}
}

// Regression test for B-P1-2: Revoke must publish the narrowed AdmissionState
// atomically BEFORE invoking potentially blocking resource cleanup so affected
// Gates stop accepting and forwarding immediately even if outbound cleanup stalls,
// while kept leases continue uninterrupted.
func TestRevokePublishesAdmissionBeforeBlockingCleanup(t *testing.T) {
	start := time.Now()
	r := ipc.ClockReading{Time: start, Boot: 10 * time.Second}
	ipc.SetAcceleratedClock(t, &r)
	t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

	node := newAtomicBackend(ipc.Identity{State: "running", Match: true})
	targetRevLn, targetRevAddr := newLoopbackTarget(t)
	targetKeptLn, targetKeptAddr := newLoopbackTarget(t)
	ls := &mapListeners{}
	gm := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
		func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-1", nil })
	t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

	enteredRevoke := make(chan struct{})
	releaseRevoke := make(chan struct{})
	var blockNext atomic.Bool

	res := &hookResources{
		m: gm,
		onRevoke: func(gen uint64, keep ipc.Capabilities, peers, ids []string) (any, string) {
			if blockNext.CompareAndSwap(true, false) {
				close(enteredRevoke)
				<-releaseRevoke
			}
			if _, _, err := gm.RevokeInbound(gen, keep.Inbound, ids...); err != nil {
				return nil, err.Error()
			}
			return nil, ""
		},
	}

	h := ipc.NewSliceBHarness(t, node, res, start)
	h.SetClock(func() (ipc.ClockReading, error) { return r, nil })
	gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
	gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)

	ms := uint64(start.UnixMilli())
	lRev := makeTCPLease("lease-revoked", "rev", 8443, targetRevAddr, 60000, ms+60000)
	lKept := makeTCPLease("lease-kept", "kept", 8444, targetKeptAddr, 60000, ms+60000)
	p, hash := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{lRev, lKept})
	if code := h.Revoke(1, hash, ipc.Capabilities{}, nil); code != "" {
		t.Fatalf("revoke 1: %s", code)
	}
	if code := h.Prepare(t.Context(), 1, hash, p); code != "" {
		t.Fatalf("prepare 1: %s", code)
	}
	if code := h.Commit(t.Context(), 1, hash, 5000); code != "" {
		t.Fatalf("commit 1: %s", code)
	}

	revClient, revTarget := dialGateFlow(t, ls.Addr(":8443"), targetRevLn)
	keptClient, keptTarget := dialGateFlow(t, ls.Addr(":8444"), targetKeptLn)
	mustForward(t, revClient, revTarget, []byte("rev-ok"))
	mustForward(t, keptClient, keptTarget, []byte("kept-ok"))

	// Start gen=2 partial Revoke removing lease-revoked while keeping lease-kept,
	// with Resources.Revoke stalled BEFORE gate.RevokeInbound can run.
	blockNext.Store(true)
	revokeDone := make(chan string, 1)
	go func() {
		revokeDone <- h.Revoke(2, hash, ipc.Capabilities{Inbound: true}, []string{"lease-revoked"})
	}()
	<-enteredRevoke

	// Even while Resources.Revoke is STILL blocked (and Server.mu is held!):
	snap := h.Server().AdmissionSnapshot()
	if snap.Committed || !snap.EffectiveInbound {
		t.Fatalf("expected Committed=false EffectiveInbound=true during partial revoke, got %+v", snap)
	}
	if _, ok := snap.AllowedLeases["lease-revoked"]; ok {
		t.Fatal("lease-revoked still present in AllowedLeases during blocked cleanup")
	}
	if _, ok := snap.AllowedLeases["lease-kept"]; !ok {
		t.Fatal("lease-kept missing from AllowedLeases during partial revoke")
	}

	// Active flow on lease-revoked MUST stop immediately with zero bytes delivered.
	_ = revClient.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = revClient.Write([]byte("after-revoke-before-cleanup"))
	assertConnClosedNoBytes(t, revTarget)
	assertConnClosedNoBytes(t, revClient)

	// New connection to lease-revoked MUST be rejected immediately with zero target dials.
	c2, err := net.DialTimeout("tcp", ls.Addr(":8443"), time.Second)
	if err == nil {
		assertConnClosedNoBytes(t, c2)
		_ = c2.Close()
	}

	// Meanwhile lease-kept MUST continue forwarding with zero drops!
	mustForward(t, keptClient, keptTarget, []byte("kept-still-alive"))

	close(releaseRevoke)
	if code := <-revokeDone; code != "" {
		t.Fatalf("revoke 2 failed: %s", code)
	}
}

// Regression test for B-P1-3: newly reconciled Gate listeners MUST NOT accept
// or forward a single byte during ACTIVATING before Commit finishes, while
// already-committed kept leases continue zero-drop forwarding.
func TestActivatingGateListenerRejectsTrafficBeforeCommit(t *testing.T) {
	for _, outcome := range []string{"commit_succeeds", "activate_fails"} {
		t.Run(outcome, func(t *testing.T) {
			start := time.Now()
			r := ipc.ClockReading{Time: start, Boot: 10 * time.Second}
			ipc.SetAcceleratedClock(t, &r)
			t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

			node := newAtomicBackend(ipc.Identity{State: "running", Match: true})
			keptTargetLn, keptTargetAddr := newLoopbackTarget(t)
			newTargetLn, newTargetAddr := newLoopbackTarget(t)
			ls := &mapListeners{}
			gm := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
				func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-1", nil })
			t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

			reconciledCh := make(chan struct{})
			releaseActivate := make(chan struct{})
			var holdGen2 atomic.Bool

			res := &hookResources{
				m: gm,
				onActivate: func(ctx context.Context, gen uint64, p ipc.Policy) (any, string) {
					if err := gm.Reconcile(ctx, gen, p.Inbound); err != nil {
						return nil, err.Error()
					}
					if gen == 2 && holdGen2.CompareAndSwap(true, false) {
						close(reconciledCh)
						<-releaseActivate
						if outcome == "activate_fails" {
							_, _, _ = gm.RevokeInbound(gen, false)
							return nil, "relay_unavailable"
						}
					}
					return nil, ""
				},
			}

			h := ipc.NewSliceBHarness(t, node, res, start)
			h.SetClock(func() (ipc.ClockReading, error) { return r, nil })
			gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
			gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)

			ms := uint64(start.UnixMilli())
			lKept := makeTCPLease("lease-kept", "kept", 8443, keptTargetAddr, 60000, ms+60000)
			p1, hash1 := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{lKept})
			if code := h.Revoke(1, hash1, ipc.Capabilities{}, nil); code != "" {
				t.Fatalf("revoke 1: %s", code)
			}
			if code := h.Prepare(t.Context(), 1, hash1, p1); code != "" {
				t.Fatalf("prepare 1: %s", code)
			}
			if code := h.Commit(t.Context(), 1, hash1, 5000); code != "" {
				t.Fatalf("commit 1: %s", code)
			}
			keptClient, keptTarget := dialGateFlow(t, ls.Addr(":8443"), keptTargetLn)
			mustForward(t, keptClient, keptTarget, []byte("gen1-ok"))

			// Rotate to gen=2 keeping lease-kept and adding brand-new lease-new.
			lNew := makeTCPLease("lease-new", "new", 8444, newTargetAddr, 60000, ms+60000)
			p2, hash2 := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{lKept, lNew})
			if code := h.Revoke(2, hash2, ipc.Capabilities{Inbound: true}, nil); code != "" {
				t.Fatalf("revoke 2: %s", code)
			}
			if code := h.Prepare(t.Context(), 2, hash2, p2); code != "" {
				t.Fatalf("prepare 2: %s", code)
			}

			holdGen2.Store(true)
			commitDone := make(chan string, 1)
			go func() {
				commitDone <- h.Commit(t.Context(), 2, hash2, 5000)
			}()
			<-reconciledCh

			// Right now gate.Reconcile HAS ALREADY BOUND :8444 and started accept(),
			// but Commit is still stuck in ACTIVATING!
			snap := h.Server().AdmissionSnapshot()
			if snap.Committed {
				t.Fatal("AdmissionState.Committed must be false during ACTIVATING")
			}
			if _, ok := snap.AllowedLeases["lease-new"]; ok {
				t.Fatal("lease-new must NOT be in AllowedLeases during ACTIVATING")
			}
			if _, ok := snap.AllowedLeases["lease-kept"]; !ok {
				t.Fatal("lease-kept must remain in AllowedLeases during ACTIVATING")
			}

			// Kept lease still forwards with zero drops.
			mustForward(t, keptClient, keptTarget, []byte("during-activating"))

			// New lease :8444 MUST reject immediately with zero dials to newTargetLn!
			cPre, err := net.DialTimeout("tcp", ls.Addr(":8444"), time.Second)
			if err != nil {
				t.Fatalf("dial staged listener: %v", err)
			}
			_, _ = cPre.Write([]byte("premature-byte"))
			assertConnClosedNoBytes(t, cPre)
			_ = cPre.Close()

			_ = newTargetLn.SetDeadline(time.Now().Add(100 * time.Millisecond))
			if unexpected, err := newTargetLn.Accept(); err == nil {
				_ = unexpected.Close()
				t.Fatal("newTargetLn received a dial while lease-new was still in ACTIVATING!")
			}

			close(releaseActivate)
			code := <-commitDone
			if outcome == "commit_succeeds" {
				if code != "" {
					t.Fatalf("commit 2 failed: %s", code)
				}
				// Now lease-new is committed and MUST accept & forward cleanly.
				newClient, newTarget := dialGateFlow(t, ls.Addr(":8444"), newTargetLn)
				mustForward(t, newClient, newTarget, []byte("post-commit-ok"))
			} else {
				if code == "" {
					t.Fatal("expected commit 2 failure")
				}
				if !h.Server().AdmissionSnapshot().Fenced {
					t.Fatal("failed commit did not fence server")
				}
			}
		})
	}
}

// Regression test for B-P1-4: original 3-clock cutoffs (PolicyDeadline,
// InboundDeadline, AllowedLeases[id]) computed at policy validation/prepare
// time MUST be preserved in AdmissionState and enforced on the forwarding path
// so a 150ms masked pause between Prepare and Activate can never extend the
// boot cutoff.
func TestOriginalThreeClockBoundsEnforcedOnForwardingPath(t *testing.T) {
	start := time.Now()
	var monoOff, bootOff atomic.Int64
	curReading := func() ipc.ClockReading {
		return ipc.ClockReading{
			Time: start.Add(time.Duration(monoOff.Load())),
			Boot: 10*time.Second + time.Duration(bootOff.Load()),
		}
	}
	syncClock := func() {
		r := curReading()
		ipc.SetAcceleratedClock(t, &r)
	}
	syncClock()
	t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

	node := newAtomicBackend(ipc.Identity{State: "running", Match: true})
	targetLn, targetAddr := newLoopbackTarget(t)
	ls := &mapListeners{}
	gm := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
		func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-1", nil })
	t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

	res := &hookResources{m: gm}
	h := ipc.NewSliceBHarness(t, node, res, start)
	h.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })
	gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
	gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)

	// At t0 (mono=0, boot=10s), prepare policy with 1h outer deadline,
	// 200ms InboundDeadline, and 200ms lease cutoff.
	ms := uint64(start.UnixMilli())
	lease := makeTCPLease("lease-3clk", "short", 8443, targetAddr, 200, ms+200)
	p, hash := makeGatePolicy(ms, 3600*1000, 200, []ipc.Lease{lease})
	if code := h.Revoke(1, hash, ipc.Capabilities{}, nil); code != "" {
		t.Fatalf("revoke: %s", code)
	}
	if code := h.Prepare(t.Context(), 1, hash, p); code != "" {
		t.Fatalf("prepare: %s", code)
	}

	// Simulate a 150ms masked pause (boot +150ms, mono/UTC +10ms; <250ms wake
	// threshold so clocks remain trusted!) BETWEEN Prepare and Commit/Reconcile!
	// Gate's local candidate() reconstructs bootEnd = 10s+150ms+190ms = 10s+340ms,
	// while IPC's original cutoff is strictly boot=10s+200ms!
	monoOff.Store(int64(10 * time.Millisecond))
	bootOff.Store(int64(150 * time.Millisecond))
	syncClock()
	if code := h.Check(); code != "" {
		t.Fatalf("check after 150ms masked pause failed: %s", code)
	}
	if code := h.Commit(t.Context(), 1, hash, 5000); code != "" {
		t.Fatalf("commit after 150ms masked pause failed: %s", code)
	}

	snap := h.Server().AdmissionSnapshot()
	wantBoot := 10*time.Second + time.UnixMilli(int64(ms+200)).Sub(start)
	if snap.InboundDeadline.Boot != wantBoot {
		t.Fatalf("InboundDeadline.Boot = %v, want original %v", snap.InboundDeadline.Boot, wantBoot)
	}
	if snap.AllowedLeases["lease-3clk"].Boot != wantBoot {
		t.Fatalf("AllowedLeases[lease-3clk].Boot = %v, want original %v", snap.AllowedLeases["lease-3clk"].Boot, wantBoot)
	}

	// Open an active flow at boot=10s+150ms (still 50ms before original 200ms boot cutoff).
	client, target := dialGateFlow(t, ls.Addr(":8443"), targetLn)
	mustForward(t, client, target, []byte("before-original-boot-cutoff"))

	// Advance +55ms on all clocks: mono/UTC = +65ms (< 200ms!),
	// boot = 10s+205ms (> original 10s+200ms, STILL < gate's reconstructed 10s+340ms!).
	monoOff.Store(int64(65 * time.Millisecond))
	bootOff.Store(int64(205 * time.Millisecond))
	syncClock()

	_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = client.Write([]byte("after-original-boot-cutoff"))
	assertConnClosedNoBytes(t, target)
	assertConnClosedNoBytes(t, client)
}

// Regression test for B-P1-7: locally detected clock faults in gate.Manager and
// certificate.Manager immediately fence the wired ipc.Server atomically without
// deadlock, terminating the entire plugin instance.
func TestLocalClockFaultInGateAndCertFencesIPCServer(t *testing.T) {
	t.Run("gate_clock_fault_fences_ipc", func(t *testing.T) {
		start := time.Now()
		r := ipc.ClockReading{Time: start, Boot: 10 * time.Second}
		ipc.SetAcceleratedClock(t, &r)
		t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

		node := newAtomicBackend(ipc.Identity{State: "running", Match: true})
		targetLn, targetAddr := newLoopbackTarget(t)
		ls := &mapListeners{}
		gm := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
			func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-1", nil })
		t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

		res := &hookResources{m: gm}
		h := ipc.NewSliceBHarness(t, node, res, start)
		// Keep ipc.Server's own clock healthy so ONLY Gate's local clock fault can fence it!
		h.SetClock(func() (ipc.ClockReading, error) { return r, nil })
		gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
		gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)
		gm.SetClockFault(h.Server().FenceClockFault)

		ms := uint64(start.UnixMilli())
		lease := makeTCPLease("lease-cf", "cf", 8443, targetAddr, 60000, ms+60000)
		p, hash := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{lease})
		if code := h.Revoke(1, hash, ipc.Capabilities{}, nil); code != "" {
			t.Fatalf("revoke: %s", code)
		}
		if code := h.Prepare(t.Context(), 1, hash, p); code != "" {
			t.Fatalf("prepare: %s", code)
		}
		if code := h.Commit(t.Context(), 1, hash, 5000); code != "" {
			t.Fatalf("commit: %s", code)
		}

		client, target := dialGateFlow(t, ls.Addr(":8443"), targetLn)
		mustForward(t, client, target, []byte("ok"))

		// Inject a zero/failed clock reading into Gate's ContinuousNow clock.
		bad := ipc.ClockReading{}
		ipc.SetAcceleratedClock(t, &bad)

		_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = client.Write([]byte("trigger-gate-clock-fault"))
		assertConnClosedNoBytes(t, target)
		assertConnClosedNoBytes(t, client)

		// ipc.Server MUST now be atomically fenced even though ipc.Server's own clock stayed healthy!
		if !h.Server().AdmissionSnapshot().Fenced || h.Context().Err() == nil {
			t.Fatal("Gate local clock fault did not fence ipc.Server")
		}
		if err := h.Server().CheckAdmissionAt(r); !errors.Is(err, ipc.ErrAdmissionFenced) {
			t.Fatalf("CheckAdmissionAt after Gate clock fault got %v, want ErrAdmissionFenced", err)
		}
	})

	t.Run("certificate_clock_fault_fences_ipc", func(t *testing.T) {
		start := time.Now()
		r := ipc.ClockReading{Time: start, Boot: 10 * time.Second}
		const host = "node.cf.ts.net"
		node := newAtomicBackend(ipc.Identity{
			State:                    "running",
			Match:                    true,
			TailnetID:                "net-1",
			SelfStableID:             "self-1",
			NodeKeyHash:              strings.Repeat("a", 64),
			DNSName:                  host,
			MagicDNSSuffix:           "cf.ts.net",
			CertDomains:              []string{host},
			IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
		})
		h := ipc.NewSliceBHarness(t, node, nil, start)
		h.SetClock(func() (ipc.ClockReading, error) { return r, nil })

		var certClockFail atomic.Bool
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0700)
		bakedroots.ResetForTest(t, nil)
		lc := &local.Client{OmitAuth: true}
		cm := certificate.New(t.Context(), node.Identity, func() (string, *local.Client) { return dir, lc },
			func(context.Context, string) (string, error) { return strings.Repeat("b", 64), nil })
		cm.SetClock(func() (ipc.ClockReading, error) {
			if certClockFail.Load() {
				return ipc.ClockReading{}, errors.New("cert_clock_broken")
			}
			return r, nil
		})
		cm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
		cm.SetClockFault(h.Server().FenceClockFault)
		defer cm.Close()

		certClockFail.Store(true)
		if cert := cm.Certificate(ipc.Lease{Protocol: "https", FQDN: host, ID: "lease-https"}); cert != nil {
			t.Fatal("expected nil cert on clock failure")
		}
		if !h.Server().AdmissionSnapshot().Fenced || h.Context().Err() == nil {
			t.Fatal("certificate.Manager local clock fault did not fence ipc.Server")
		}
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeSyntheticCertPEM(t *testing.T, fqdn string, notBefore, notAfter time.Time) (chainPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{fqdn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey})
}

// Regression test for B-01 (P1): committed TCP service leases must immediately
// reject forwarding and new accepts on live node-key rotation (and stale
// identity observation) on the lock-free admission path WITHOUT running the
// 25ms IPC monitor loop.
func TestRegressionR2_B01_TCPServiceImmediateNodeKeyRotationWithoutMonitor(t *testing.T) {
	for _, tc := range []string{"node_key_rotation", "stale_identity_observation"} {
		t.Run(tc, func(t *testing.T) {
			start := time.Now()
			var monoOff, bootOff atomic.Int64
			curReading := func() ipc.ClockReading {
				return ipc.ClockReading{
					Time: start.Add(time.Duration(monoOff.Load())),
					Boot: 10*time.Second + time.Duration(bootOff.Load()),
				}
			}
			syncClock := func() {
				r := curReading()
				ipc.SetAcceleratedClock(t, &r)
			}
			syncClock()
			t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

			keyA := strings.Repeat("a", 64)
			keyB := strings.Repeat("b", 64)

			node := newAtomicBackend(ipc.Identity{
				State:                    "running",
				Match:                    true,
				TailnetID:                "net-b01",
				SelfStableID:             "self-b01",
				NodeKeyHash:              keyA,
				DNSName:                  "node.b01.ts.net",
				MagicDNSSuffix:           "b01.ts.net",
				IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
			})

			svcTargetLn, svcTargetAddr := newLoopbackTarget(t)
			gateTargetLn, gateTargetAddr := newLoopbackTarget(t)
			ls := &mapListeners{}
			gm := gate.NewManager(ls,
				func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
				func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-b01", nil })
			t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

			proof, err := gm.TargetProof(t.Context(), svcTargetAddr)
			if err != nil {
				t.Fatalf("TargetProof: %v", err)
			}

			res := &hookResources{m: gm}
			h := ipc.NewSliceBHarness(t, node, res, start)
			// NO IPC monitor loop is started!
			h.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })
			gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
			gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)
			gm.SetClockFault(h.Server().FenceClockFault)

			ms := uint64(start.UnixMilli())
			svcLease := ipc.Lease{
				Kind:            "service",
				Protocol:        "tcp",
				ServiceID:       "svc-b01",
				ServiceRevision: 1,
				GrantSeq:        1,
				TargetProof:     proof,
				ID:              "lease-svc-tcp",
				Revision:        1,
				Name:            "svc-tcp",
				Listen:          8443,
				Target:          svcTargetAddr,
				TTL:             60000,
				End:             ms + 60000,
			}
			plainGateLease := makeTCPLease("lease-plain-gate", "plain-gate", 8444, gateTargetAddr, 60000, ms+60000)

			p, hash := makeGatePolicy(ms, 60000, 60000, []ipc.Lease{svcLease, plainGateLease})
			if code := h.Revoke(1, hash, ipc.Capabilities{}, nil); code != "" {
				t.Fatalf("revoke: %s", code)
			}
			if code := h.Prepare(t.Context(), 1, hash, p); code != "" {
				t.Fatalf("prepare: %s", code)
			}
			if code := h.Commit(t.Context(), 1, hash, 5000); code != "" {
				t.Fatalf("commit: %s", code)
			}

			snap := h.Server().AdmissionSnapshot()
			svcAdm, ok := snap.AllowedLeases["lease-svc-tcp"]
			if !ok || !svcAdm.RequiresTargetProof || svcAdm.NodeBinding.NodeKeyHash != keyA {
				t.Fatalf("AllowedLeases missing service node binding: %+v", svcAdm)
			}

			svcClient, svcTarget := dialGateFlow(t, ls.Addr(":8443"), svcTargetLn)
			gateClient, gateTarget := dialGateFlow(t, ls.Addr(":8444"), gateTargetLn)
			mustForward(t, svcClient, svcTarget, []byte("before-rotation-svc"))
			mustForward(t, gateClient, gateTarget, []byte("before-rotation-gate"))

			switch tc {
			case "node_key_rotation":
				// Rotate node key A -> B while staying State="running", Match=true, fresh observation!
				rotated := node.Identity()
				rotated.NodeKeyHash = keyB
				rotated.IdentityObservedAtUnixMS = uint64(curReading().Time.UnixMilli())
				node.Store(rotated)
			case "stale_identity_observation":
				// Advance clocks 6s past IdentityObservedAtUnixMS (>5s freshness window) with same key A.
				monoOff.Store(int64(6 * time.Second))
				bootOff.Store(int64(6 * time.Second))
				syncClock()
			}

			// Direct lock-free admission check for the TCP service MUST fail closed immediately.
			if err := h.Server().CheckAdmissionForLease("lease-svc-tcp", curReading()); !errors.Is(err, ipc.ErrTargetDenied) {
				t.Fatalf("CheckAdmissionForLease(lease-svc-tcp) got %v, want ErrTargetDenied", err)
			}

			// Existing TCP service connection MUST stop immediately with 0 bytes delivered.
			_ = svcClient.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = svcClient.Write([]byte("after-rotation-must-drop"))
			assertConnClosedNoBytes(t, svcTarget)
			assertConnClosedNoBytes(t, svcClient)

			// New connection to TCP service MUST be rejected with 0 target dials.
			if c2, err := net.DialTimeout("tcp", ls.Addr(":8443"), time.Second); err == nil {
				assertConnClosedNoBytes(t, c2)
				_ = c2.Close()
			}
			_ = svcTargetLn.SetDeadline(time.Now().Add(80 * time.Millisecond))
			if unexpected, err := svcTargetLn.Accept(); err == nil {
				_ = unexpected.Close()
				t.Fatal("TCP service dialed target after live node-key rotation/staleness")
			}

			// Plain non-service TCP gate (no TargetProof) stays unaffected and server is not fenced.
			mustForward(t, gateClient, gateTarget, []byte("plain-gate-unaffected"))
		})
	}
}

// Regression test for B-02 (P1): certificate.Activate must adopt the effective
// resampled ClockReading returned by IPC CheckAdmissionSample and reject a
// preparation permit that expired before the resampled effective time, even
// when Activate's own local read was still before the permit deadline.
func TestRegressionR2_B02_CertificateActivateRejectsExpiredPrepOnIPCResample(t *testing.T) {
	start := time.Now()
	const fqdn = "node.b02.ts.net"
	proof := strings.Repeat("d", 64)
	keyHash := strings.Repeat("a", 64)

	var ipcOffset atomic.Int64
	ipcClock := func() ipc.ClockReading {
		d := time.Duration(ipcOffset.Load())
		return ipc.ClockReading{Time: start.Add(d), Boot: 10*time.Second + d}
	}

	node := newAtomicBackend(ipc.Identity{
		State:                    "running",
		Match:                    true,
		TailnetID:                "net-b02",
		SelfStableID:             "self-b02",
		NodeKeyHash:              keyHash,
		DNSName:                  fqdn,
		MagicDNSSuffix:           "b02.ts.net",
		CertDomains:              []string{fqdn},
		IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
	})

	h := ipc.NewSliceBHarness(t, node, nil, start)
	h.SetClock(func() (ipc.ClockReading, error) { return ipcClock(), nil })

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	chainPEM, keyPEM := makeSyntheticCertPEM(t, fqdn, start.Add(-time.Hour), start.Add(90*24*time.Hour))
	bakedroots.ResetForTest(t, chainPEM)

	lc := &local.Client{OmitAuth: true, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		body := io.MultiReader(bytes.NewReader(keyPEM), bytes.NewReader(chainPEM))
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)}, nil
	})}

	var activatePhase atomic.Bool
	var activateClockReads atomic.Int32
	cm := certificate.New(t.Context(), node.Identity, func() (string, *local.Client) { return dir, lc },
		func(context.Context, string) (string, error) { return proof, nil })
	cm.SetClock(func() (ipc.ClockReading, error) {
		if !activatePhase.Load() {
			return ipc.ClockReading{Time: start, Boot: 10 * time.Second}, nil
		}
		n := activateClockReads.Add(1)
		if n == 1 {
			// First read inside m.prepared: 10ms (< 50ms permit deadline, matches IPC 10ms).
			return ipc.ClockReading{Time: start.Add(10 * time.Millisecond), Boot: 10*time.Second + 10*time.Millisecond}, nil
		}
		// Second read inside Activate: 20ms (still < 50ms permit deadline!).
		// Simulate goroutine pause right after reading 20ms: while paused, IPC
		// monitor advances state.Last to 75ms and live clock advances to 80ms.
		if n == 2 {
			ipcOffset.Store(int64(75 * time.Millisecond))
			if code := h.Check(); code != "" {
				t.Errorf("IPC check at 75ms failed: %s", code)
			}
			ipcOffset.Store(int64(80 * time.Millisecond))
		}
		return ipc.ClockReading{Time: start.Add(20 * time.Millisecond), Boot: 10*time.Second + 20*time.Millisecond}, nil
	})
	cm.SetAdmissionSampleCheck(h.Server().CheckAdmissionSample)
	cm.SetClockFault(h.Server().FenceClockFault)
	defer cm.Close()

	// Enable inbound at gen=1 and prepare an HTTPS permit expiring at +50ms.
	cm.Revoke(1, false, nil)
	if !cm.Activate(1, ipc.Inbound{Enabled: true}) {
		t.Fatal("initial inbound enable failed")
	}
	prepEnd := uint64(start.Add(50 * time.Millisecond).UnixMilli())
	q := ipc.CertificateRequest{
		Action:          "prepare",
		FQDN:            fqdn,
		OperationID:     "op-b02",
		LeaseID:         "lease-b02",
		ServiceRevision: 1,
		Target:          "127.0.0.1:8080",
		TargetProof:     proof,
		NotAfterUnixMS:  prepEnd,
	}
	if _, code := cm.Control(t.Context(), 1, q); code != "" {
		t.Fatalf("Control(prepare) failed: %s", code)
	}
	lease := ipc.Lease{
		Kind:            "service",
		Protocol:        "https",
		ServiceID:       "svc-b02",
		ServiceRevision: 1,
		GrantSeq:        1,
		FQDN:            fqdn,
		TargetProof:     proof,
		ID:              q.LeaseID,
		Revision:        1,
		Name:            "https-b02",
		Listen:          8443,
		Target:          q.Target,
		TTL:             60000,
		End:             uint64(start.Add(time.Minute).UnixMilli()),
	}
	deadline := time.Now().Add(2 * time.Second)
	for cm.Certificate(lease) == nil {
		if time.Now().After(deadline) {
			t.Fatal("prepared certificate never became ready")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Move preparation permit into m.transfer at gen=2.
	cm.Revoke(2, true, nil)

	// Advance IPC to 10ms so read #1 passes, then Activate read #2 reads stale 20ms
	// while IPC advances to 75ms and CheckAdmissionSample resamples 80ms (> 50ms permit!).
	ipcOffset.Store(int64(10 * time.Millisecond))
	if code := h.Check(); code != "" {
		t.Fatalf("IPC check at 10ms failed: %s", code)
	}
	activatePhase.Store(true)
	if cm.Activate(2, ipc.Inbound{Enabled: true, Leases: []ipc.Lease{lease}}) {
		t.Fatal("Activate promoted an expired preparation permit after IPC resampled past permit deadline")
	}
	if cm.Certificate(lease) != nil {
		t.Fatal("Certificate() returned non-nil after rejected Activate")
	}
	if h.Server().AdmissionSnapshot().Fenced {
		t.Fatal("healthy IPC resample should not have fenced server")
	}
}

// Regression test for B-03 (P1): committed HTTPS certificate permits must
// inherit IPC's original 3-clock lease deadlines (InboundDeadline +
// AllowedLeases[leaseID]) and enforce per-lease admission at Activate and
// before any renewal attempt, while keeping pre-commit preparation permits
// separate so pre-issuance before Commit continues to work cleanly.
func TestRegressionR2_B03_CommittedHTTPSPermitInheritsIPCBoundsAndBlocksRenewal(t *testing.T) {
	start := time.Now()
	const fqdn = "node.b03.ts.net"
	proof := strings.Repeat("e", 64)
	keyHash := strings.Repeat("a", 64)

	var monoOff, bootOff atomic.Int64
	curReading := func() ipc.ClockReading {
		return ipc.ClockReading{
			Time: start.Add(time.Duration(monoOff.Load())),
			Boot: 10*time.Second + time.Duration(bootOff.Load()),
		}
	}
	syncClock := func() {
		r := curReading()
		ipc.SetAcceleratedClock(t, &r)
	}
	syncClock()
	t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

	node := newAtomicBackend(ipc.Identity{
		State:                    "running",
		Match:                    true,
		TailnetID:                "net-b03",
		SelfStableID:             "self-b03",
		NodeKeyHash:              keyHash,
		DNSName:                  fqdn,
		MagicDNSSuffix:           "b03.ts.net",
		CertDomains:              []string{fqdn},
		IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
	})

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Issue a valid cert that is ALREADY inside its renewal window (NotBefore=start-22h,
	// NotAfter=start+2h => renewalAt ~ start-6h <= start), so committed renewal would
	// fire immediately unless blocked by IPC's original 3-clock boot deadline.
	chainPEM, keyPEM := makeSyntheticCertPEM(t, fqdn, start.Add(-22*time.Hour), start.Add(2*time.Hour))
	bakedroots.ResetForTest(t, chainPEM)

	var acmeCalls atomic.Int32
	lc := &local.Client{OmitAuth: true, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		n := acmeCalls.Add(1)
		if n == 1 {
			// Write cache files just like tsnet LocalClient does on initial issuance.
			certsDir := filepath.Join(dir, "certs")
			_ = os.MkdirAll(certsDir, 0700)
			_ = os.WriteFile(filepath.Join(certsDir, fqdn+".key"), keyPEM, 0600)
			_ = os.WriteFile(filepath.Join(certsDir, fqdn+".crt"), chainPEM, 0644)
		}
		body := io.MultiReader(bytes.NewReader(keyPEM), bytes.NewReader(chainPEM))
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)}, nil
	})}

	// Gate proof calls deterministically:
	// - Pre-commit prepare worker: allow calls #1 (startup), #2 (pre-issuance), #3 (post-issuance publish),
	//   then hold call #4 (looping renewal) until Revoke(2) cancels the prepare worker so no retry backoff is written.
	// - Post-commit worker: allow call #1 (startup before cache load), then hold call #2 (pre-renewal check
	//   immediately before CertPairWithValidity) until we advance boot past IPC's original 200ms cutoff.
	var holdRenewalProof atomic.Bool
	enteredRenewalProof := make(chan struct{})
	releaseRenewalProof := make(chan struct{})
	var enteredOnce sync.Once
	var preCommitProofCalls atomic.Int32
	var postCommitProofCalls atomic.Int32

	_, targetAddr := newLoopbackTarget(t)
	ls := &mapListeners{}
	gm := gate.NewManager(ls,
		func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
		func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-b03", nil })
	t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

	proof, err = gm.TargetProof(t.Context(), targetAddr)
	if err != nil {
		t.Fatalf("TargetProof: %v", err)
	}

	cm := certificate.New(t.Context(), node.Identity, func() (string, *local.Client) { return dir, lc },
		func(ctx context.Context, _ string) (string, error) {
			if holdRenewalProof.Load() {
				if postCommitProofCalls.Add(1) >= 2 {
					enteredOnce.Do(func() { close(enteredRenewalProof) })
					select {
					case <-releaseRenewalProof:
					case <-ctx.Done():
						return "", ctx.Err()
					}
				}
				return proof, nil
			}
			if preCommitProofCalls.Add(1) >= 5 {
				<-ctx.Done()
				return "", ctx.Err()
			}
			return proof, nil
		})
	cm.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })
	defer cm.Close()

	gm.SetCertificate(cm.Certificate)

	res := &certGateResources{gm: gm, cm: cm}
	h := ipc.NewSliceBHarness(t, node, res, start)
	h.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })

	// Wire certificate.Manager and gate.Manager identically to cmd/hoopa-ring/runtime.go.
	cm.SetAdmissionSampleCheck(h.Server().CheckAdmissionSample)
	cm.SetInboundAdmissionCheck(h.Server().CheckInboundAdmissionSample)
	cm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLeaseSample)
	cm.SetActivatingLeaseCheck(h.Server().CheckActivatingLeaseSample, h.Server().IsActivatingLease)
	cm.SetClockFault(h.Server().FenceClockFault)
	gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
	gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)
	gm.SetClockFault(h.Server().FenceClockFault)

	// Step 1: Commit gen=1 with Inbound enabled (0 leases) so pre-commit certificate
	// preparation is permitted.
	ms := uint64(start.UnixMilli())
	p1, hash1 := makeGatePolicy(ms, 3600*1000, 3600*1000, []ipc.Lease{})
	if code := h.Revoke(1, hash1, ipc.Capabilities{}, nil); code != "" {
		t.Fatalf("revoke 1: %s", code)
	}
	if code := h.Prepare(t.Context(), 1, hash1, p1); code != "" {
		t.Fatalf("prepare 1: %s", code)
	}
	if code := h.Commit(t.Context(), 1, hash1, 5000); code != "" {
		t.Fatalf("commit 1: %s", code)
	}

	// Step 2: Pre-commit preparation (lease-b03 is NOT in AllowedLeases yet!).
	// Verify valid pre-issuance before Commit works cleanly.
	q := ipc.CertificateRequest{
		Action:          "prepare",
		FQDN:            fqdn,
		OperationID:     "op-b03",
		LeaseID:         "lease-b03",
		ServiceRevision: 1,
		Target:          targetAddr,
		TargetProof:     proof,
		NotAfterUnixMS:  ms + 60000,
	}
	if _, code := cm.Control(t.Context(), 1, q); code != "" {
		t.Fatalf("pre-commit Control(prepare) failed: %s", code)
	}
	httpsLease := ipc.Lease{
		Kind:            "service",
		Protocol:        "https",
		ServiceID:       "svc-b03",
		ServiceRevision: 1,
		GrantSeq:        1,
		FQDN:            fqdn,
		TargetProof:     proof,
		ID:              q.LeaseID,
		Revision:        1,
		Name:            "https-b03",
		Listen:          8443,
		Target:          targetAddr,
		TTL:             200,
		End:             ms + 200,
	}
	deadline := time.Now().Add(2 * time.Second)
	for cm.Certificate(httpsLease) == nil {
		if time.Now().After(deadline) {
			t.Fatal("pre-commit certificate issuance did not become ready")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Step 3: Revoke(2, keep.Inbound=true) and Prepare(2) at t0 (boot=10s) with
	// 1h outer deadline, 200ms InboundDeadline, and 200ms HTTPS lease cutoff.
	p2, hash2 := makeGatePolicy(ms, 3600*1000, 200, []ipc.Lease{httpsLease})
	if code := h.Revoke(2, hash2, ipc.Capabilities{Inbound: true}, nil); code != "" {
		t.Fatalf("revoke 2: %s", code)
	}
	if code := h.Prepare(t.Context(), 2, hash2, p2); code != "" {
		t.Fatalf("prepare 2: %s", code)
	}
	preCommitACME := acmeCalls.Load()

	// Step 4: Simulate a 150ms masked boot pause (boot +150ms, UTC/mono +10ms;
	// <250ms wake threshold so clocks stay trusted) BETWEEN Prepare and Commit/Activate!
	monoOff.Store(int64(10 * time.Millisecond))
	bootOff.Store(int64(150 * time.Millisecond))
	syncClock()
	if code := h.Check(); code != "" {
		t.Fatalf("check after 150ms boot pause failed: %s", code)
	}

	// Hold the renewal worker right before CertPairWithValidity during Activate/Commit.
	holdRenewalProof.Store(true)
	if code := h.Commit(t.Context(), 2, hash2, 5000); code != "" {
		t.Fatalf("commit 2 after 150ms boot pause failed: %s", code)
	}

	// Before original boot deadline (10s+150ms < 10s+200ms), committed cert is valid.
	if cm.Certificate(httpsLease) == nil {
		t.Fatal("committed certificate rejected before original IPC boot deadline")
	}

	// Wait until the committed renewal worker reaches its pre-renewal authorization check.
	select {
	case <-enteredRenewalProof:
	case <-time.After(2 * time.Second):
		t.Fatal("committed renewal worker did not reach pre-renewal check")
	}

	// Step 5: Advance clocks +55ms: UTC/mono = +65ms (< 200ms nominal!),
	// boot = 10s+205ms (> original IPC boot deadline 10s+200ms, yet < buggy 10s+340ms!).
	monoOff.Store(int64(65 * time.Millisecond))
	bootOff.Store(int64(205 * time.Millisecond))
	syncClock()

	// Per-lease IPC admission and lock-free Certificate() MUST reject immediately.
	if _, err := h.Server().CheckAdmissionForLeaseSample(httpsLease.ID, curReading()); err == nil {
		t.Fatal("CheckAdmissionForLeaseSample allowed lease past original IPC boot deadline")
	}
	if cm.Certificate(httpsLease) != nil {
		t.Fatal("Certificate() served cert past original IPC boot deadline")
	}

	// Release the proof gate; renewal worker MUST abort without calling CertPairWithValidity!
	close(releaseRenewalProof)
	time.Sleep(150 * time.Millisecond)

	if got := acmeCalls.Load(); got != preCommitACME {
		t.Fatalf("renewal started past original IPC boot deadline: acmeCalls=%d, want %d (no post-commit renewal)", got, preCommitACME)
	}
}

type noopResources struct{}

func (*noopResources) Prepare(context.Context, uint64, ipc.Policy) string { return "" }
func (*noopResources) Activate(context.Context, uint64, ipc.Policy) (any, string) {
	return nil, ""
}
func (*noopResources) Revoke(uint64, ipc.Capabilities, []string, []string) (any, string) {
	return nil, ""
}

type certGateResources struct {
	gm *gate.Manager
	cm *certificate.Manager
}

func (r *certGateResources) Prepare(ctx context.Context, gen uint64, p ipc.Policy) string {
	if len(p.Inbound.Leases) > 0 {
		if !r.cm.Prepared(gen, p.Inbound) {
			return "lease_expired"
		}
		if err := r.gm.Validate(ctx, gen, p.Inbound); err != nil {
			return err.Error()
		}
	}
	return ""
}

func (r *certGateResources) Activate(ctx context.Context, gen uint64, p ipc.Policy) (any, string) {
	if !r.cm.Prepared(gen, p.Inbound) {
		return nil, "lease_expired"
	}
	if err := r.gm.Reconcile(ctx, gen, p.Inbound); err != nil {
		return nil, err.Error()
	}
	if !r.cm.Activate(gen, p.Inbound) {
		return nil, "revocation_unconfirmed"
	}
	return nil, ""
}

func (r *certGateResources) Revoke(gen uint64, keep ipc.Capabilities, _ []string, ids []string) (any, string) {
	r.cm.Revoke(gen, keep.Inbound, ids)
	if _, _, err := r.gm.RevokeInbound(gen, keep.Inbound, ids...); err != nil {
		return nil, err.Error()
	}
	return nil, ""
}

// Regression test for R3-B1 (P1): certificate pre-commit preparation must
// enforce IPC's original InboundDeadline and preparation 3-clock boot deadline
// (captured before blocking on TargetProof), aborting pre-issuance before
// CertPairWithValidity even without running the IPC monitor loop while keeping
// valid pre-commit preparation working cleanly without a committed LeaseID.
func TestRegressionR3_B01_CertPreIssuanceEnforcesOriginalInboundBootCutoff(t *testing.T) {
	setupScenario := func(t *testing.T, inboundTTLMS, prepTTLMS uint64, injectBootPauseDuringPrepare bool, holdWorkerBeforeACME bool) (
		h *ipc.SliceBHarness,
		cm *certificate.Manager,
		httpsLease ipc.Lease,
		prepReq ipc.CertificateRequest,
		monoOff *atomic.Int64,
		bootOff *atomic.Int64,
		syncClock func(),
		curReading func() ipc.ClockReading,
		acmeCalls *atomic.Int32,
		enteredPreIssuance chan struct{},
		releasePreIssuance chan struct{},
	) {
		t.Helper()
		start := time.Now()
		const fqdn = "node.r3b01.ts.net"
		keyHash := strings.Repeat("a", 64)

		monoOff = &atomic.Int64{}
		bootOff = &atomic.Int64{}
		curReading = func() ipc.ClockReading {
			return ipc.ClockReading{
				Time: start.Add(time.Duration(monoOff.Load())),
				Boot: 10*time.Second + time.Duration(bootOff.Load()),
			}
		}
		syncClock = func() {
			r := curReading()
			ipc.SetAcceleratedClock(t, &r)
		}
		syncClock()
		t.Cleanup(func() { ipc.SetAcceleratedClock(t, nil) })

		node := newAtomicBackend(ipc.Identity{
			State:                    "running",
			Match:                    true,
			TailnetID:                "net-r3b01",
			SelfStableID:             "self-r3b01",
			NodeKeyHash:              keyHash,
			DNSName:                  fqdn,
			MagicDNSSuffix:           "r3b01.ts.net",
			CertDomains:              []string{fqdn},
			IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
		})

		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		chainPEM, keyPEM := makeSyntheticCertPEM(t, fqdn, start.Add(-time.Hour), start.Add(90*24*time.Hour))
		bakedroots.ResetForTest(t, chainPEM)

		acmeCalls = &atomic.Int32{}
		lc := &local.Client{OmitAuth: true, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			acmeCalls.Add(1)
			certsDir := filepath.Join(dir, "certs")
			_ = os.MkdirAll(certsDir, 0700)
			_ = os.WriteFile(filepath.Join(certsDir, fqdn+".key"), keyPEM, 0600)
			_ = os.WriteFile(filepath.Join(certsDir, fqdn+".crt"), chainPEM, 0644)
			body := io.MultiReader(bytes.NewReader(keyPEM), bytes.NewReader(chainPEM))
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)}, nil
		})}

		_, targetAddr := newLoopbackTarget(t)
		ls := &mapListeners{}
		gm := gate.NewManager(ls,
			func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer-1", nil },
			func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "owner-r3b01", nil })
		t.Cleanup(func() { _ = gm.Revoke(^uint64(0)) })

		proof, err := gm.TargetProof(t.Context(), targetAddr)
		if err != nil {
			t.Fatalf("TargetProof: %v", err)
		}

		enteredPreIssuance = make(chan struct{})
		releasePreIssuance = make(chan struct{})
		var enteredOnce sync.Once
		var proofCalls atomic.Int32

		cm = certificate.New(t.Context(), node.Identity, func() (string, *local.Client) { return dir, lc },
			func(ctx context.Context, _ string) (string, error) {
				call := proofCalls.Add(1)
				if call == 1 && injectBootPauseDuringPrepare {
					// Masked 150ms boot pause during Control(prepare)'s TargetProof:
					// UTC/mono advance only 10ms (<250ms wake threshold).
					monoOff.Store(int64(10 * time.Millisecond))
					bootOff.Store(int64(150 * time.Millisecond))
					syncClock()
				}
				// Call #2 is worker startup authorized(g); call #3 is the pre-issuance
				// authorized(g) immediately preceding CertPairWithValidity.
				if holdWorkerBeforeACME && call == 3 {
					enteredOnce.Do(func() { close(enteredPreIssuance) })
					select {
					case <-releasePreIssuance:
					case <-ctx.Done():
						return "", ctx.Err()
					}
				}
				return proof, nil
			})
		cm.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })
		t.Cleanup(func() { cm.Close() })
		gm.SetCertificate(cm.Certificate)

		res := &certGateResources{gm: gm, cm: cm}
		h = ipc.NewSliceBHarness(t, node, res, start)
		h.SetClock(func() (ipc.ClockReading, error) { return curReading(), nil })

		// Wire identically to cmd/hoopa-ring/runtime.go.
		cm.SetAdmissionSampleCheck(h.Server().CheckAdmissionSample)
		cm.SetInboundAdmissionCheck(h.Server().CheckInboundAdmissionSample)
		cm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLeaseSample)
		cm.SetActivatingLeaseCheck(h.Server().CheckActivatingLeaseSample, h.Server().IsActivatingLease)
		cm.SetClockFault(h.Server().FenceClockFault)
		gm.SetAdmissionCheck(h.Server().CheckAdmissionAt)
		gm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLease)
		gm.SetClockFault(h.Server().FenceClockFault)

		// Commit gen=1 with 1h outer policy and requested InboundDeadline (0 leases).
		ms := uint64(start.UnixMilli())
		p1, hash1 := makeGatePolicy(ms, 3600*1000, inboundTTLMS, []ipc.Lease{})
		if code := h.Revoke(1, hash1, ipc.Capabilities{}, nil); code != "" {
			t.Fatalf("revoke 1: %s", code)
		}
		if code := h.Prepare(t.Context(), 1, hash1, p1); code != "" {
			t.Fatalf("prepare 1: %s", code)
		}
		if code := h.Commit(t.Context(), 1, hash1, 5000); code != "" {
			t.Fatalf("commit 1: %s", code)
		}

		prepReq = ipc.CertificateRequest{
			Action:          "prepare",
			FQDN:            fqdn,
			OperationID:     "op-r3b01",
			LeaseID:         "lease-r3b01",
			ServiceRevision: 1,
			Target:          targetAddr,
			TargetProof:     proof,
			NotAfterUnixMS:  ms + prepTTLMS,
		}
		httpsLease = ipc.Lease{
			Kind:            "service",
			Protocol:        "https",
			ServiceID:       "svc-r3b01",
			ServiceRevision: 1,
			GrantSeq:        1,
			FQDN:            fqdn,
			TargetProof:     proof,
			ID:              prepReq.LeaseID,
			Revision:        1,
			Name:            "https-r3b01",
			Listen:          8443,
			Target:          targetAddr,
			TTL:             prepTTLMS,
			End:             ms + prepTTLMS,
		}
		return
	}

	t.Run("inbound_and_prep_200ms_boot_pause_blocks_preissuance", func(t *testing.T) {
		h, cm, httpsLease, prepReq, monoOff, bootOff, syncClock, curReading, acmeCalls, enteredPreIssuance, releasePreIssuance :=
			setupScenario(t, 200, 200, true, true)

		if _, code := cm.Control(t.Context(), 1, prepReq); code != "" {
			t.Fatalf("Control(prepare) failed at boot=150ms (<200ms): %s", code)
		}

		// Wait until pre-issuance worker reaches its pre-ACME authorization check.
		select {
		case <-enteredPreIssuance:
		case <-time.After(2 * time.Second):
			t.Fatal("pre-issuance worker did not reach pre-ACME check")
		}

		// Advance boot to 205ms (UTC/mono +65ms, still <200ms nominal and <340ms
		// stretched bug bound) WITHOUT running the IPC monitor loop or h.Check()!
		monoOff.Store(int64(65 * time.Millisecond))
		bootOff.Store(int64(205 * time.Millisecond))
		syncClock()

		// Outer policy (1h) is still live, while lock-free inbound admission MUST reject.
		if _, err := h.Server().CheckAdmissionSample(curReading()); err != nil {
			t.Fatalf("outer CheckAdmissionSample unexpectedly failed: %v", err)
		}
		if _, _, err := h.Server().CheckInboundAdmissionSample(curReading()); !errors.Is(err, ipc.ErrWindowClosed) {
			t.Fatalf("CheckInboundAdmissionSample got %v, want ErrWindowClosed", err)
		}

		// Release worker proof gate: worker MUST abort without calling CertPairWithValidity!
		close(releasePreIssuance)

		deadline := time.Now().Add(2 * time.Second)
		for {
			resp, code := cm.Control(t.Context(), 1, ipc.CertificateRequest{Action: "status", OperationID: prepReq.OperationID})
			if code == "" && resp.State == "cancelled" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("expired preparation permit was not pruned: state=%q code=%q", resp.State, code)
			}
			time.Sleep(5 * time.Millisecond)
		}
		cm.Close()

		if got := acmeCalls.Load(); got != 0 {
			t.Fatalf("pre-issuance worker called CertPairWithValidity %d times past original 200ms boot cutoff, want 0", got)
		}
		if cm.Certificate(httpsLease) != nil {
			t.Fatal("Certificate() returned non-nil for expired preparation permit")
		}
		if h.Server().AdmissionSnapshot().Fenced {
			t.Fatal("inbound-only expiry spuriously fenced outer server")
		}
	})

	t.Run("prep_200ms_only_boot_pause_blocks_preissuance", func(t *testing.T) {
		// InboundDeadline is 1h, while the prep permit itself has 200ms.
		// Proves Control(prepare) captures prepCutoffAtEntry BEFORE TargetProof
		// so a 150ms boot pause during TargetProof cannot stretch boot cutoff to 340ms.
		_, cm, httpsLease, prepReq, monoOff, bootOff, syncClock, _, acmeCalls, enteredPreIssuance, releasePreIssuance :=
			setupScenario(t, 3600*1000, 200, true, true)

		if _, code := cm.Control(t.Context(), 1, prepReq); code != "" {
			t.Fatalf("Control(prepare) failed at boot=150ms (<200ms): %s", code)
		}
		select {
		case <-enteredPreIssuance:
		case <-time.After(2 * time.Second):
			t.Fatal("pre-issuance worker did not reach pre-ACME check")
		}

		monoOff.Store(int64(65 * time.Millisecond))
		bootOff.Store(int64(205 * time.Millisecond))
		syncClock()
		close(releasePreIssuance)

		deadline := time.Now().Add(2 * time.Second)
		for {
			resp, code := cm.Control(t.Context(), 1, ipc.CertificateRequest{Action: "status", OperationID: prepReq.OperationID})
			if code == "" && resp.State == "cancelled" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("prep permit with stretched boot cutoff was not pruned: state=%q code=%q", resp.State, code)
			}
			time.Sleep(5 * time.Millisecond)
		}
		cm.Close()

		if got := acmeCalls.Load(); got != 0 {
			t.Fatalf("pre-issuance called CertPairWithValidity %d times past prep entry boot cutoff, want 0", got)
		}
		if cm.Certificate(httpsLease) != nil {
			t.Fatal("Certificate() returned non-nil for expired prep permit")
		}
	})

	t.Run("effective_inbound_lost_blocks_preissuance", func(t *testing.T) {
		h, cm, _, prepReq, _, _, _, curReading, acmeCalls, enteredPreIssuance, releasePreIssuance :=
			setupScenario(t, 3600*1000, 60000, false, true)

		if _, code := cm.Control(t.Context(), 1, prepReq); code != "" {
			t.Fatalf("Control(prepare) failed: %s", code)
		}
		select {
		case <-enteredPreIssuance:
		case <-time.After(2 * time.Second):
			t.Fatal("pre-issuance worker did not reach pre-ACME check")
		}

		// Disable EffectiveInbound (keep=Capabilities{}) before releasing worker.
		_, hash2 := makeGatePolicy(uint64(curReading().Time.UnixMilli()), 3600*1000, 3600*1000, []ipc.Lease{})
		if code := h.Revoke(2, hash2, ipc.Capabilities{}, nil); code != "" {
			t.Fatalf("revoke 2: %s", code)
		}
		if _, _, err := h.Server().CheckInboundAdmissionSample(curReading()); !errors.Is(err, ipc.ErrLeaseNotAllowed) {
			t.Fatalf("CheckInboundAdmissionSample got %v, want ErrLeaseNotAllowed", err)
		}
		close(releasePreIssuance)
		cm.Close()

		if got := acmeCalls.Load(); got != 0 {
			t.Fatalf("pre-issuance called CertPairWithValidity %d times after EffectiveInbound lost, want 0", got)
		}
	})

	t.Run("valid_precommit_preparation_without_committed_lease_succeeds", func(t *testing.T) {
		_, cm, httpsLease, prepReq, _, _, _, _, acmeCalls, _, _ :=
			setupScenario(t, 200, 200, true, false)

		// At boot=150ms (<200ms) with no committed LeaseID in AllowedLeases,
		// valid pre-commit preparation must still issue cleanly.
		if _, code := cm.Control(t.Context(), 1, prepReq); code != "" {
			t.Fatalf("Control(prepare) failed: %s", code)
		}
		deadline := time.Now().Add(2 * time.Second)
		for cm.Certificate(httpsLease) == nil {
			if time.Now().After(deadline) {
				t.Fatal("valid pre-commit preparation did not issue certificate")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := acmeCalls.Load(); got != 1 {
			t.Fatalf("acmeCalls = %d, want 1", got)
		}
	})
}

// Regression test for R3-B2 (P1): when checkAdmissionBase takes its single
// resample (fresh) and a newer healthy AdmissionState snapshot (latest.Last)
// is published concurrently before latest is loaded, checkAdmissionBase must
// adopt latest.Last as the effective reading (never returning the older fresh
// sample) so certificate.Activate rejects a preparation permit that already
// expired by latest.Last.
func TestRegressionR3_B02_ResampleAdoptsNewerConcurrentSnapshotAndRejectsExpiredActivate(t *testing.T) {
	t.Run("check_admission_and_activating_lease_adopt_concurrent_latest_snapshot", func(t *testing.T) {
		start := time.Now()
		const fqdn = "node.r3b02.ts.net"
		proof := strings.Repeat("f", 64)
		keyHash := strings.Repeat("a", 64)

		at := func(d time.Duration) ipc.ClockReading {
			return ipc.ClockReading{Time: start.Add(d), Boot: 10*time.Second + d}
		}

		node := newAtomicBackend(ipc.Identity{
			State:                    "running",
			Match:                    true,
			TailnetID:                "net-r3b02",
			SelfStableID:             "self-r3b02",
			NodeKeyHash:              keyHash,
			DNSName:                  fqdn,
			MagicDNSSuffix:           "r3b02.ts.net",
			CertDomains:              []string{fqdn},
			IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
		})

		var mu sync.Mutex
		curClock := at(0)
		injectConcurrent := false
		concurrentPublished := false
		resamples := 0

		var h *ipc.SliceBHarness
		h = ipc.NewSliceBHarness(t, node, &noopResources{}, start)
		h.SetClock(func() (ipc.ClockReading, error) {
			mu.Lock()
			if injectConcurrent && !concurrentPublished {
				concurrentPublished = true
				resamples++
				// Publish a newer healthy snapshot (latest.Last = +80ms) concurrently
				// RIGHT BEFORE checkAdmissionBase runs `latest := s.admission.Load()`,
				// then return fresh = +25ms to the outer checkAdmissionBase call.
				curClock = at(80 * time.Millisecond)
				mu.Unlock()
				if code := h.Check(); code != "" {
					t.Errorf("concurrent h.Check() at +80ms failed: %s", code)
				}
				return at(25 * time.Millisecond), nil
			}
			r := curClock
			mu.Unlock()
			return r, nil
		})

		ms := uint64(start.UnixMilli())
		p1, hash1 := makeGatePolicy(ms, 3600*1000, 3600*1000, []ipc.Lease{})
		if code := h.Revoke(1, hash1, ipc.Capabilities{}, nil); code != "" {
			t.Fatalf("revoke 1: %s", code)
		}
		if code := h.Prepare(t.Context(), 1, hash1, p1); code != "" {
			t.Fatalf("prepare 1: %s", code)
		}
		if code := h.Commit(t.Context(), 1, hash1, 5000); code != "" {
			t.Fatalf("commit 1: %s", code)
		}

		// Advance published state.Last to +20ms.
		mu.Lock()
		curClock = at(20 * time.Millisecond)
		mu.Unlock()
		if code := h.Check(); code != "" {
			t.Fatalf("h.Check() at +20ms failed: %s", code)
		}

		// Arm concurrent snapshot publication (+80ms) during single resample (+25ms).
		mu.Lock()
		injectConcurrent = true
		concurrentPublished = false
		resamples = 0
		mu.Unlock()

		eff, err := h.Server().CheckAdmissionSample(at(10 * time.Millisecond))
		if err != nil {
			t.Fatalf("CheckAdmissionSample failed: %v", err)
		}
		want := at(80 * time.Millisecond)
		if eff != want {
			t.Fatalf("CheckAdmissionSample effective=%+v, want latest.Last %+v", eff, want)
		}
		mu.Lock()
		gotResamples := resamples
		mu.Unlock()
		if gotResamples != 1 {
			t.Fatalf("CheckAdmissionSample resamples=%d, want 1", gotResamples)
		}
		if h.Server().AdmissionSnapshot().Fenced {
			t.Fatal("healthy concurrent snapshot adoption spuriously fenced server")
		}

		// Also verify CheckInboundAdmissionSample and CheckActivatingLeaseSample
		// adopt the newer concurrent latest.Last (+160ms over fresh +105ms, when
		// state.Last = +100ms and caller passes +90ms).
		mu.Lock()
		injectConcurrent = false
		curClock = at(100 * time.Millisecond)
		mu.Unlock()
		if code := h.Check(); code != "" {
			t.Fatalf("h.Check() at +100ms failed: %s", code)
		}

		// Commit gen=2 with a lease whose cutoff is at +130ms (so +105ms fresh < +130ms,
		// while concurrent latest.Last = +160ms >= +130ms!).
		shortLease := ipc.Lease{
			Kind:            "service",
			Protocol:        "https",
			ServiceID:       "svc-r3b02",
			ServiceRevision: 1,
			GrantSeq:        1,
			FQDN:            fqdn,
			TargetProof:     proof,
			ID:              "lease-r3b02-short",
			Revision:        1,
			Name:            "https-r3b02",
			Listen:          8443,
			Target:          "127.0.0.1:8080",
			TTL:             130,
			End:             ms + 130,
		}
		longLease := shortLease
		longLease.ID = "lease-r3b02-long"
		longLease.ServiceID = "svc-r3b02-long"
		longLease.Name = "https-r3b02-long"
		longLease.Listen = 8444
		longLease.TTL = 3600 * 1000
		longLease.End = ms + 3600*1000

		p2, hash2 := makeGatePolicy(ms, 3600*1000, 3600*1000, []ipc.Lease{longLease, shortLease})
		// Commit gen=2 at +100ms (still before +130ms shortLease end).
		if code := h.Revoke(2, hash2, ipc.Capabilities{Inbound: true}, nil); code != "" {
			t.Fatalf("revoke 2: %s", code)
		}
		if code := h.Prepare(t.Context(), 2, hash2, p2); code != "" {
			t.Fatalf("prepare 2: %s", code)
		}
		if code := h.Commit(t.Context(), 2, hash2, 5000); code != "" {
			t.Fatalf("commit 2: %s", code)
		}

		// Re-arm concurrent snapshot: state.Last = +100ms, caller passes +90ms,
		// single resample returns +105ms while concurrent h.Check() publishes +160ms!
		h.SetClock(func() (ipc.ClockReading, error) {
			mu.Lock()
			if injectConcurrent && !concurrentPublished {
				concurrentPublished = true
				resamples++
				curClock = at(160 * time.Millisecond)
				mu.Unlock()
				if code := h.Check(); code != "" {
					t.Errorf("concurrent h.Check() at +160ms failed: %s", code)
				}
				return at(105 * time.Millisecond), nil
			}
			r := curClock
			mu.Unlock()
			return r, nil
		})

		mu.Lock()
		injectConcurrent = true
		concurrentPublished = false
		resamples = 0
		mu.Unlock()
		if _, eff, err := h.Server().CheckActivatingLeaseSample(2, longLease.ID, at(90*time.Millisecond)); err != nil {
			t.Fatalf("CheckActivatingLeaseSample(long) failed: %v", err)
		} else if eff != at(160*time.Millisecond) {
			t.Fatalf("CheckActivatingLeaseSample(long) eff=%+v, want %+v", eff, at(160*time.Millisecond))
		}
		mu.Lock()
		gotResamples = resamples
		mu.Unlock()
		if gotResamples != 1 {
			t.Fatalf("CheckActivatingLeaseSample resamples=%d, want 1", gotResamples)
		}

		// Short lease (+130ms) MUST be rejected with ErrLeaseExpired / ErrLeaseNotAllowed
		// (never allowed with the older +105ms fresh reading).
		if _, _, err := h.Server().CheckActivatingLeaseSample(2, shortLease.ID, at(90*time.Millisecond)); err == nil {
			t.Fatal("CheckActivatingLeaseSample allowed lease that expired by concurrent latest.Last")
		}
		if h.Server().AdmissionSnapshot().Fenced {
			t.Fatal("healthy CheckActivatingLeaseSample check spuriously fenced server")
		}
	})

	t.Run("certificate_activate_rejects_expired_prep_permit_on_concurrent_snapshot", func(t *testing.T) {
		start := time.Now()
		const fqdn = "node.r3b02-act.ts.net"
		proof := strings.Repeat("d", 64)
		keyHash := strings.Repeat("a", 64)

		at := func(d time.Duration) ipc.ClockReading {
			return ipc.ClockReading{Time: start.Add(d), Boot: 10*time.Second + d}
		}

		node := newAtomicBackend(ipc.Identity{
			State:                    "running",
			Match:                    true,
			TailnetID:                "net-r3b02-act",
			SelfStableID:             "self-r3b02-act",
			NodeKeyHash:              keyHash,
			DNSName:                  fqdn,
			MagicDNSSuffix:           "r3b02-act.ts.net",
			CertDomains:              []string{fqdn},
			IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
		})

		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		chainPEM, keyPEM := makeSyntheticCertPEM(t, fqdn, start.Add(-time.Hour), start.Add(90*24*time.Hour))
		bakedroots.ResetForTest(t, chainPEM)

		lc := &local.Client{OmitAuth: true, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			body := io.MultiReader(bytes.NewReader(keyPEM), bytes.NewReader(chainPEM))
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)}, nil
		})}

		var mu sync.Mutex
		ipcClockVal := at(0)
		injectConcurrent := false
		concurrentPublished := false
		resamples := 0

		var activatePhase atomic.Bool
		var activateReads atomic.Int32
		var h *ipc.SliceBHarness

		cm := certificate.New(t.Context(), node.Identity, func() (string, *local.Client) { return dir, lc },
			func(context.Context, string) (string, error) { return proof, nil })
		cm.SetClock(func() (ipc.ClockReading, error) {
			if !activatePhase.Load() {
				return at(0), nil
			}
			n := activateReads.Add(1)
			if n == 1 {
				// First read inside m.prepared: +10ms (matches state.Last=+10ms, < +50ms prepCutoff).
				return at(10 * time.Millisecond), nil
			}
			if n == 2 {
				// Before Activate's second read runs CheckAdmissionSample(+10ms):
				// advance published state.Last to +20ms and arm the concurrent +80ms snapshot
				// publisher so the single resample returns +25ms while latest.Last = +80ms.
				mu.Lock()
				ipcClockVal = at(20 * time.Millisecond)
				mu.Unlock()
				if code := h.Check(); code != "" {
					t.Errorf("h.Check() at +20ms failed: %s", code)
				}
				mu.Lock()
				injectConcurrent = true
				concurrentPublished = false
				resamples = 0
				mu.Unlock()
			}
			// Caller passes +10ms (< +20ms state.Last and < +50ms prepCutoff!).
			return at(10 * time.Millisecond), nil
		})
		defer cm.Close()

		h = ipc.NewSliceBHarness(t, node, nil, start)
		h.SetClock(func() (ipc.ClockReading, error) {
			mu.Lock()
			if injectConcurrent && !concurrentPublished {
				concurrentPublished = true
				resamples++
				ipcClockVal = at(80 * time.Millisecond)
				mu.Unlock()
				if code := h.Check(); code != "" {
					t.Errorf("concurrent h.Check() at +80ms failed: %s", code)
				}
				return at(25 * time.Millisecond), nil
			}
			r := ipcClockVal
			mu.Unlock()
			return r, nil
		})

		cm.SetAdmissionSampleCheck(h.Server().CheckAdmissionSample)
		cm.SetInboundAdmissionCheck(h.Server().CheckInboundAdmissionSample)
		cm.SetLeaseAdmissionCheck(h.Server().CheckAdmissionForLeaseSample)
		cm.SetClockFault(h.Server().FenceClockFault)

		// Commit gen=1 with Inbound enabled (1h outer, 1h inbound, 0 leases).
		ms := uint64(start.UnixMilli())
		p1, hash1 := makeGatePolicy(ms, 3600*1000, 3600*1000, []ipc.Lease{})
		if code := h.Revoke(1, hash1, ipc.Capabilities{}, nil); code != "" {
			t.Fatalf("revoke 1: %s", code)
		}
		if code := h.Prepare(t.Context(), 1, hash1, p1); code != "" {
			t.Fatalf("prepare 1: %s", code)
		}
		if code := h.Commit(t.Context(), 1, hash1, 5000); code != "" {
			t.Fatalf("commit 1: %s", code)
		}
		cm.Revoke(1, false, nil)
		if !cm.Activate(1, ipc.Inbound{Enabled: true}) {
			t.Fatal("initial cm.Activate(1) failed")
		}

		// Prepare HTTPS permit expiring at +50ms.
		q := ipc.CertificateRequest{
			Action:          "prepare",
			FQDN:            fqdn,
			OperationID:     "op-r3b02",
			LeaseID:         "lease-r3b02",
			ServiceRevision: 1,
			Target:          "127.0.0.1:8080",
			TargetProof:     proof,
			NotAfterUnixMS:  uint64(start.Add(50 * time.Millisecond).UnixMilli()),
		}
		if _, code := cm.Control(t.Context(), 1, q); code != "" {
			t.Fatalf("Control(prepare) failed: %s", code)
		}
		lease := ipc.Lease{
			Kind:            "service",
			Protocol:        "https",
			ServiceID:       "svc-r3b02",
			ServiceRevision: 1,
			GrantSeq:        1,
			FQDN:            fqdn,
			TargetProof:     proof,
			ID:              q.LeaseID,
			Revision:        1,
			Name:            "https-r3b02",
			Listen:          8443,
			Target:          q.Target,
			TTL:             60000,
			End:             uint64(start.Add(time.Minute).UnixMilli()),
		}
		deadline := time.Now().Add(2 * time.Second)
		for cm.Certificate(lease) == nil {
			if time.Now().After(deadline) {
				t.Fatal("prepared certificate never became ready")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Move prep permit into cm.transfer at gen=2.
		cm.Revoke(2, true, nil)

		// Advance IPC state.Last to +10ms so m.prepared passes, then Activate hits
		// the concurrent snapshot (+80ms > +50ms prepCutoff) during single resample (+25ms).
		mu.Lock()
		ipcClockVal = at(10 * time.Millisecond)
		mu.Unlock()
		if code := h.Check(); code != "" {
			t.Fatalf("h.Check() at +10ms failed: %s", code)
		}

		activatePhase.Store(true)
		if cm.Activate(2, ipc.Inbound{Enabled: true, Leases: []ipc.Lease{lease}}) {
			t.Fatal("Activate promoted expired +50ms preparation permit when concurrent snapshot was at +80ms")
		}
		mu.Lock()
		gotResamples := resamples
		mu.Unlock()
		if gotResamples != 1 {
			t.Fatalf("expected exactly 1 resample, got %d", gotResamples)
		}
		if cm.Certificate(lease) != nil {
			t.Fatal("Certificate() returned non-nil after rejected Activate")
		}
		if h.Server().AdmissionSnapshot().Fenced {
			t.Fatal("healthy concurrent snapshot adoption spuriously fenced server")
		}
	})

	t.Run("concurrent_snapshot_clock_contradiction_fences_closed", func(t *testing.T) {
		start := time.Now()
		at := func(mono, boot time.Duration) ipc.ClockReading {
			return ipc.ClockReading{Time: start.Add(mono), Boot: 10*time.Second + boot}
		}

		node := newAtomicBackend(ipc.Identity{
			State:                    "running",
			Match:                    true,
			TailnetID:                "net-r3b02-fault",
			SelfStableID:             "self-r3b02-fault",
			NodeKeyHash:              strings.Repeat("a", 64),
			DNSName:                  "node.r3b02-fault.ts.net",
			MagicDNSSuffix:           "r3b02-fault.ts.net",
			CertDomains:              []string{"node.r3b02-fault.ts.net"},
			IdentityObservedAtUnixMS: uint64(start.UnixMilli()),
		})

		var mu sync.Mutex
		curClock := at(0, 0)
		injectFault := false
		published := false

		h := ipc.NewSliceBHarness(t, node, nil, start)
		h.SetClock(func() (ipc.ClockReading, error) {
			mu.Lock()
			if injectFault && !published {
				published = true
				// Publish healthy latest.Last = (+80ms, +80ms) concurrently while
				// returning a cross-clock contradictory fresh = (+25ms, +170ms)
				// (boot jumped 90ms ahead of latest.Last while mono is 55ms behind!).
				curClock = at(80*time.Millisecond, 80*time.Millisecond)
				mu.Unlock()
				if code := h.Check(); code != "" {
					t.Errorf("h.Check() at +80ms failed: %s", code)
				}
				return at(25*time.Millisecond, 170*time.Millisecond), nil
			}
			r := curClock
			mu.Unlock()
			return r, nil
		})

		mu.Lock()
		curClock = at(20*time.Millisecond, 20*time.Millisecond)
		mu.Unlock()
		if code := h.Check(); code != "" {
			t.Fatalf("h.Check() at +20ms failed: %s", code)
		}

		mu.Lock()
		injectFault = true
		mu.Unlock()
		if _, err := h.Server().CheckAdmissionSample(at(10*time.Millisecond, 10*time.Millisecond)); !errors.Is(err, ipc.ErrClockUntrusted) {
			t.Fatalf("got %v, want ErrClockUntrusted", err)
		}
		if !h.Server().AdmissionSnapshot().Fenced {
			t.Fatal("cross-clock contradiction with concurrent snapshot did not fence server")
		}
	})
}
