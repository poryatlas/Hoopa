package certificate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/net/bakedroots"
)

const name = "node.fixture.ts.net"

type keypair struct{ chain, key []byte }

func issue(t *testing.T, life, remaining time.Duration) keypair {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(remaining)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: end.Add(-life), NotAfter: end, DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})}
}

func (p keypair) response() *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(io.MultiReader(bytes.NewReader(p.key), bytes.NewReader(p.chain)))}
}

type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r), nil
}

var testBinding = binding{tailnet: "tailnet", node: "node-1", nodeKeyHash: strings.Repeat("a", 64), name: name}

func testRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func seed(t *testing.T, root string, p keypair) {
	t.Helper()
	c, err := openCache(root, testBinding)
	if err != nil {
		t.Fatal(err)
	}
	if c.write(name+".key", p.key) != nil || c.write(name+".crt", p.chain) != nil {
		t.Fatal("seed failed")
	}
}

func identity() ipc.Identity {
	return ipc.Identity{State: "running", Match: true, SelfStableID: testBinding.node, TailnetID: testBinding.tailnet, NodeKeyHash: strings.Repeat("a", 64),
		DNSName: name, MagicDNSSuffix: "fixture.ts.net", CertDomains: []string{name}, IdentityObservedAtUnixMS: uint64(time.Now().UnixMilli())}
}

func synctestClock(origin time.Time) func() (ipc.ClockReading, error) {
	return func() (ipc.ClockReading, error) {
		now := time.Now()
		return ipc.ClockReading{Time: now, Boot: now.Sub(origin)}, nil
	}
}

func start(t *testing.T, root string, transport roundTrip) *Manager {
	t.Helper()
	lc := &local.Client{OmitAuth: true, Transport: transport}
	m := New(t.Context(), identity, func() (string, *local.Client) { return root, lc }, func(context.Context, string) (string, error) { return strings.Repeat("b", 64), nil })
	m.SetClock(synctestClock(time.Now()))
	m.Revoke(1, false, nil)
	if !m.Activate(1, ipc.Inbound{Enabled: true}) {
		t.Fatal("inbound unavailable")
	}
	return m
}

func request(id string) ipc.CertificateRequest {
	return ipc.CertificateRequest{Action: "prepare", FQDN: name, OperationID: id, LeaseID: "lease-" + id, Target: "127.0.0.1:8080", TargetProof: strings.Repeat("b", 64), NotAfterUnixMS: uint64(time.Now().Add(5 * time.Minute).UnixMilli())}
}
func control(t *testing.T, m *Manager, req ipc.CertificateRequest) ipc.CertificateResponse {
	t.Helper()
	s, code := m.Control(t.Context(), 1, req)
	if code != "" {
		t.Fatal(code)
	}
	return s
}

func status(t *testing.T, m *Manager) ipc.CertificateResponse {
	t.Helper()
	return control(t, m, ipc.CertificateRequest{Action: "status", FQDN: name})
}

func TestRestartBackoffAndRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		oldEnd := time.Now().Add(10 * 24 * time.Hour)
		old := issue(t, 90*24*time.Hour, 10*24*time.Hour)
		next := issue(t, 91*24*time.Hour, 90*24*time.Hour)
		bakedroots.ResetForTest(t, bytes.Join([][]byte{old.chain, next.chain}, nil))
		seed(t, root, old)
		var calls atomic.Int32
		transport := func(r *http.Request) *http.Response {
			minimum, err := time.ParseDuration(r.URL.Query().Get("min_validity"))
			if err != nil || minimum <= time.Until(oldEnd) {
				t.Error("renewal did not request a fresh certificate")
			}
			if calls.Add(1) == 1 {
				return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"120"}}, Body: io.NopCloser(strings.NewReader("limited"))}
			}
			return next.response()
		}
		lease := ipc.Lease{Protocol: "https", FQDN: name}
		m := start(t, root, transport)
		if status(t, m).State != "cert_pending" || m.Certificate(lease) != nil || calls.Load() != 0 {
			t.Fatal("read-only inspection triggered issuance")
		}
		control(t, m, request("a"))
		synctest.Wait()
		s := status(t, m)
		if s.State != "renewal_degraded" || s.RetryAtUnixMS < uint64(time.Now().Add(120*time.Second).UnixMilli()) || m.Certificate(lease) == nil || calls.Load() != 1 {
			t.Fatalf("degraded status: %+v calls=%d", s, calls.Load())
		}
		m.Close()
		m = start(t, root, transport)
		defer m.Close()
		control(t, m, request("b"))
		synctest.Wait()
		if status(t, m) != s || m.Certificate(lease) == nil || calls.Load() != 1 {
			t.Fatal("backoff or usable chain lost on restart")
		}
		time.Sleep(119 * time.Second)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("retry too early")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if status(t, m).State != "ready" || calls.Load() != 2 || m.Certificate(lease).Leaf.NotAfter.Sub(time.Now()) < 89*24*time.Hour {
			t.Fatal("missing renewed certificate")
		}
	})
}

func TestSharedPermitCancellationAndLateCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, 91*24*time.Hour, 90*24*time.Hour)
		bakedroots.ResetForTest(t, fresh.chain)
		var calls atomic.Int32
		var cancelled atomic.Bool
		m := start(t, root, func(r *http.Request) *http.Response {
			if r.URL.Query().Get("min_validity") != "1s" {
				t.Error("cache miss must use a small positive threshold")
			}
			calls.Add(1)
			<-r.Context().Done()
			cancelled.Store(true)
			return fresh.response()
		})
		defer m.Close()
		bad := request("denied")
		bad.FQDN = "other.fixture.ts.net"
		if _, code := m.Control(t.Context(), 1, bad); code == "" {
			t.Fatal("wrong name accepted")
		}
		bad = request("wrong")
		bad.TargetProof = strings.Repeat("c", 64)
		if _, code := m.Control(t.Context(), 1, bad); code == "" {
			t.Fatal("target changed")
		}
		if _, code := m.Control(t.Context(), 0, request("old")); code == "" {
			t.Fatal("stale generation accepted")
		}
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("denied operation triggered issuance")
		}
		for _, id := range []string{"a", "b"} {
			control(t, m, request(id))
		}
		synctest.Wait()
		control(t, m, ipc.CertificateRequest{Action: "cancel", OperationID: "a"})
		synctest.Wait()
		if cancelled.Load() || calls.Load() != 1 {
			t.Fatal("lost shared permit or duplicated issuance")
		}
		control(t, m, ipc.CertificateRequest{Action: "cancel", OperationID: "b"})
		synctest.Wait()
		if !cancelled.Load() || status(t, m).State == "ready" {
			t.Fatal("late result admitted")
		}
		if _, code := m.Control(t.Context(), 1, request("b")); code == "" {
			t.Fatal("cancelled permit replay")
		}
	})
}

func TestRenewalFailureAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		old := issue(t, 90*24*time.Hour, 10*time.Second)
		bakedroots.ResetForTest(t, old.chain)
		seed(t, root, old)
		var calls atomic.Int32
		m := start(t, root, func(r *http.Request) *http.Response {
			calls.Add(1)
			return old.response()
		})
		defer m.Close()
		control(t, m, request("a"))
		synctest.Wait()
		l := ipc.Lease{Protocol: "https", FQDN: name}
		if status(t, m).State != "renewal_degraded" || m.Certificate(l) == nil {
			t.Fatal("same certificate treated as renewed")
		}
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if status(t, m).State != "cert_expired" || m.Certificate(l) != nil || calls.Load() != 1 {
			t.Fatal("expired chain still served or retry loop")
		}
	})
}

func TestCacheAndTrustBoundary(t *testing.T) {
	old := issue(t, time.Hour, 30*time.Minute)
	other := issue(t, time.Hour, 30*time.Minute)
	if _, err := verify(name, old.chain, old.key, time.Now()); err == nil {
		t.Fatal("private root trusted in production")
	}
	bakedroots.ResetForTest(t, old.chain)
	if _, err := verify(name, old.chain, other.key, time.Now()); err == nil {
		t.Fatal("key mismatch accepted")
	}
	if _, err := verify("host.fixture.ts.net", old.chain, old.key, time.Now()); err == nil {
		t.Fatal("different SAN accepted")
	}
	root := testRoot(t)
	seed(t, root, old)
	foreign := testBinding
	foreign.node = "new-node"
	if _, err := openCache(root, foreign); err == nil {
		t.Fatal("foreign cache adopted")
	}
	if Quarantine(root) != nil {
		t.Fatal("quarantine failed")
	}
	empty, err := openCache(root, foreign)
	if err != nil {
		t.Fatal(err)
	}
	if pair, err := empty.readPair(time.Now()); pair != nil || err != nil {
		t.Fatal("old key retained after reset")
	}
	for _, file := range []string{name + ".key", name + ".crt", "acme-account.key.pem", ".ring-owner", testBinding.retryFile()} {
		t.Run(file, func(t *testing.T) {
			root := testRoot(t)
			seed(t, root, old)
			path := filepath.Join(root, "certs", file)
			if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0666); err != nil {
				t.Fatal(err)
			}
			if _, err := openCache(root, testBinding); err == nil {
				t.Fatal("writable cache accepted")
			}
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(root, "dest")
			if err := os.Link(path, dest); err != nil {
				t.Fatal(err)
			}
			if _, err := openCache(root, testBinding); err == nil {
				t.Fatal("hardlink accepted")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dest, path); err != nil {
				t.Fatal(err)
			}
			if _, err := openCache(root, testBinding); err == nil {
				t.Fatal("symlink accepted")
			}
		})
	}
}

func TestPermitTransferMatchesExactlyOneLiveEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
		bakedroots.ResetForTest(t, fresh.chain)
		seed(t, root, fresh)
		m := start(t, root, func(*http.Request) *http.Response { t.Error("unexpected CA request"); return fresh.response() })
		defer m.Close()
		q := request("one")
		q.ServiceRevision = 12
		control(t, m, q)
		synctest.Wait()
		if status(t, m).State != "ready" {
			t.Fatal("missing cached chain")
		}
		m.Revoke(2, true, nil)
		l := ipc.Lease{Kind: "service", Protocol: "https", ServiceRevision: q.ServiceRevision, ID: q.LeaseID, FQDN: q.FQDN, Target: q.Target, TargetProof: q.TargetProof, TTL: 60000, End: uint64(time.Now().Add(time.Minute).UnixMilli())}
		in := func(l ipc.Lease) ipc.Inbound { return ipc.Inbound{Enabled: true, Leases: []ipc.Lease{l}} }
		for _, change := range []func(*ipc.Lease){
			func(l *ipc.Lease) { l.ServiceRevision++ },
			func(l *ipc.Lease) { l.TargetProof = strings.Repeat("c", 64) },
			func(l *ipc.Lease) { l.Target = "127.0.0.1:8081" },
			func(l *ipc.Lease) { l.FQDN = "other.fixture.ts.net" },
			func(l *ipc.Lease) { l.ID = "new-lease" },
		} {
			bad := l
			change(&bad)
			if m.Prepared(2, in(bad)) {
				t.Fatal("permission transferred to a different entry")
			}
		}
		if !m.Prepared(2, in(l)) || !m.Activate(2, in(l)) {
			t.Fatal("prepared lease rejected")
		}
		synctest.Wait()
		m.Revoke(3, true, nil)
		if !m.Prepared(3, in(l)) || !m.Activate(3, in(l)) {
			t.Fatal("renewed lease rejected")
		}
		m.Release(l.ID)
		m.Revoke(4, true, nil)
		if m.Prepared(4, in(l)) {
			t.Fatal("released lease revived")
		}
	})
}

func TestCancelledWhileInspectingAndWorkerWatchdog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var exits atomic.Int32
		stuck := make(chan struct{})
		m := start(t, testRoot(t), func(r *http.Request) *http.Response {
			<-stuck
			return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("unavailable"))}
		})
		defer m.Close()
		defer close(stuck)
		m.SetForceExit(func() { exits.Add(1) })
		q := request("a")
		entered, release := make(chan struct{}), make(chan struct{})
		m.proof = func(ctx context.Context, target string) (string, error) {
			close(entered)
			<-release
			return q.TargetProof, nil
		}
		done := make(chan string, 1)
		go func() { _, code := m.Control(t.Context(), 1, q); done <- code }()
		<-entered
		control(t, m, ipc.CertificateRequest{Action: "cancel", OperationID: q.OperationID})
		close(release)
		if <-done == "" {
			t.Fatal("late inspection bypassed cancellation")
		}
		m.proof = func(ctx context.Context, target string) (string, error) { return q.TargetProof, nil }
		control(t, m, request("b"))
		synctest.Wait()
		m.Revoke(2, false, nil)
		time.Sleep(1600 * time.Millisecond)
		synctest.Wait()
		if exits.Load() != 1 {
			t.Fatal("worker teardown went unconfirmed without watchdog")
		}
	})
}

func TestRenewAfterExpiryRequiresFreshPermission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		old := issue(t, time.Hour, 3*time.Second)
		fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
		bakedroots.ResetForTest(t, bytes.Join([][]byte{old.chain, fresh.chain}, nil))
		seed(t, root, old)
		var calls atomic.Int32
		m := start(t, root, func(r *http.Request) *http.Response {
			if calls.Add(1) == 1 {
				return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("unavailable"))}
			}
			return fresh.response()
		})
		defer m.Close()
		control(t, m, request("one"))
		synctest.Wait()
		if status(t, m).State != "renewal_degraded" {
			t.Fatal("offline renewal dropped valid leaf")
		}
		control(t, m, ipc.CertificateRequest{Action: "cancel", OperationID: "one"})
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls.Load() != 1 || status(t, m).State != "cert_expired" {
			t.Fatal("revoked worker renewed")
		}
		if s := control(t, m, request("two")); s.State != "cert_pending" {
			t.Fatal("stale error masked fresh permit")
		}
		synctest.Wait()
		if calls.Load() != 2 || status(t, m).State != "ready" {
			t.Fatal("fresh permit could not restore availability")
		}
	})
}

func TestTargetLostWhileAnotherPermitArrives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, time.Hour, 59*time.Minute)
		bakedroots.ResetForTest(t, fresh.chain)
		var calls, checks atomic.Int32
		m := start(t, root, func(r *http.Request) *http.Response { calls.Add(1); return fresh.response() })
		defer m.Close()
		first, second := request("first"), request("second")
		second.Target = "127.0.0.1:8081"
		entered, release := make(chan struct{}), make(chan struct{})
		m.proof = func(ctx context.Context, target string) (string, error) {
			if target == first.Target && checks.Add(1) > 1 {
				close(entered)
				<-release
				return "", os.ErrNotExist
			}
			return first.TargetProof, nil
		}
		control(t, m, first)
		<-entered
		control(t, m, second)
		close(release)
		synctest.Wait()
		if control(t, m, ipc.CertificateRequest{Action: "status", OperationID: first.OperationID}).State != "cancelled" ||
			control(t, m, ipc.CertificateRequest{Action: "status", OperationID: second.OperationID}).State != "ready" || calls.Load() != 1 {
			t.Fatal("lost target was retained or interrupted another valid permission")
		}
	})
}

func TestBackToBackRevokeKeepPreservesCommittedPermitsOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
		bakedroots.ResetForTest(t, fresh.chain)
		seed(t, root, fresh)
		m := start(t, root, func(*http.Request) *http.Response { t.Error("unexpected CA request"); return fresh.response() })
		defer m.Close()

		in := func(leases ...ipc.Lease) ipc.Inbound { return ipc.Inbound{Enabled: true, Leases: leases} }

		// Gen 1 -> Gen 2: commit active HTTPS lease web-1.
		q1 := request("web-1")
		q1.ServiceRevision = 1
		control(t, m, q1)
		synctest.Wait()
		if status(t, m).State != "ready" {
			t.Fatal("missing cached chain")
		}
		l1 := ipc.Lease{
			Kind: "service", Protocol: "https", ServiceRevision: q1.ServiceRevision,
			ID: q1.LeaseID, FQDN: q1.FQDN, Target: q1.Target, TargetProof: q1.TargetProof,
			TTL: 60000, End: uint64(time.Now().Add(time.Minute).UnixMilli()),
		}
		m.Revoke(2, true, nil)
		if !m.Prepared(2, in(l1)) || !m.Activate(2, in(l1)) {
			t.Fatal("initial commit failed")
		}
		synctest.Wait()

		// At Gen 2, also prepare an uncommitted operation for a second lease.
		qExtra := request("extra")
		qExtra.ServiceRevision = 1
		if _, code := m.Control(t.Context(), 2, qExtra); code != "" {
			t.Fatalf("prepare extra failed: %s", code)
		}
		synctest.Wait()
		lExtra := ipc.Lease{
			Kind: "service", Protocol: "https", ServiceRevision: qExtra.ServiceRevision,
			ID: qExtra.LeaseID, FQDN: qExtra.FQDN, Target: qExtra.Target, TargetProof: qExtra.TargetProof,
			TTL: 60000, End: uint64(time.Now().Add(time.Minute).UnixMilli()),
		}

		// Gen 3 Revoke(keep=true): both committed l1 and ready uncommitted lExtra transfer for immediate Gen 3 Prepare.
		m.Revoke(3, true, nil)
		if !m.Prepared(3, in(l1, lExtra)) {
			t.Fatal("Gen 3 should see both committed and ready prepared leases")
		}

		// Gen 4 Revoke(keep=true) preempts Gen 3 before Commit:
		// committed l1 MUST survive; uncommitted lExtra MUST NOT survive.
		m.Revoke(4, true, nil)
		if !m.Prepared(4, in(l1)) {
			t.Fatal("committed lease lost across back-to-back Revoke(keep=true)")
		}
		if m.Prepared(4, in(lExtra)) || m.Prepared(4, in(l1, lExtra)) {
			t.Fatal("uncommitted operation permit leaked across preempting Revoke")
		}
		if !m.Activate(4, in(l1)) {
			t.Fatal("Gen 4 Activate failed for surviving committed lease")
		}
		synctest.Wait()

		// Explicit ids removal revokes immediately even across back-to-back Revoke(keep=true).
		m.Revoke(5, true, nil)
		m.Revoke(6, true, []string{l1.ID})
		if m.Prepared(6, in(l1)) {
			t.Fatal("explicitly removed lease survived back-to-back Revoke")
		}

		// keep=false revokes immediately even across back-to-back Revoke.
		if !m.Activate(6, in()) {
			t.Fatal("Gen 6 empty Activate failed")
		}
		q2 := request("web-2")
		q2.ServiceRevision = 1
		if _, code := m.Control(t.Context(), 6, q2); code != "" {
			t.Fatalf("prepare web-2 failed: %s", code)
		}
		synctest.Wait()
		l2 := ipc.Lease{
			Kind: "service", Protocol: "https", ServiceRevision: q2.ServiceRevision,
			ID: q2.LeaseID, FQDN: q2.FQDN, Target: q2.Target, TargetProof: q2.TargetProof,
			TTL: 60000, End: uint64(time.Now().Add(time.Minute).UnixMilli()),
		}
		m.Revoke(7, true, nil)
		if !m.Activate(7, in(l2)) {
			t.Fatal("Gen 7 Activate failed")
		}
		synctest.Wait()
		m.Revoke(8, true, nil)
		m.Revoke(9, false, nil)
		if m.Prepared(9, in(l2)) {
			t.Fatal("lease survived keep=false revocation")
		}
	})
}

func TestNodeKeyHashRotationInvalidatesBindingAndCancelAcrossGen(t *testing.T) {
	// Disk ownership and retry filenames must remain backward compatible (independent of nodeKeyHash).
	b1 := binding{tailnet: "tailnet", node: "node-1", nodeKeyHash: strings.Repeat("a", 64), name: name}
	b2 := binding{tailnet: "tailnet", node: "node-1", nodeKeyHash: strings.Repeat("c", 64), name: name}
	if b1.owner() != b2.owner() || b1.retryFile() != b2.retryFile() {
		t.Fatal("cache ownership or retry filename changed with nodeKeyHash")
	}

	synctest.Test(t, func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
		bakedroots.ResetForTest(t, fresh.chain)
		seed(t, root, fresh)

		var keyHash atomic.Value
		keyHash.Store(strings.Repeat("a", 64))
		var acmeCalls atomic.Int32
		lc := &local.Client{OmitAuth: true, Transport: roundTrip(func(*http.Request) *http.Response {
			acmeCalls.Add(1)
			return fresh.response()
		})}
		m := New(t.Context(), func() ipc.Identity {
			id := identity()
			id.NodeKeyHash = keyHash.Load().(string)
			return id
		}, func() (string, *local.Client) { return root, lc }, func(context.Context, string) (string, error) {
			return strings.Repeat("b", 64), nil
		})
		m.SetClock(synctestClock(time.Now()))
		defer m.Close()
		m.Revoke(1, false, nil)
		if !m.Activate(1, ipc.Inbound{Enabled: true}) {
			t.Fatal("inbound unavailable")
		}

		q := request("op-rot")
		if _, code := m.Control(t.Context(), 1, q); code != "" {
			t.Fatalf("prepare failed: %s", code)
		}
		synctest.Wait()
		l := ipc.Lease{Protocol: "https", FQDN: name}
		if m.Certificate(l) == nil || status(t, m).State != "ready" {
			t.Fatal("expected ready cert before rotation")
		}

		// Rotating NodeKeyHash must immediately invalidate Certificate() and stop the active group on prune.
		keyHash.Store(strings.Repeat("c", 64))
		if m.Certificate(l) != nil {
			t.Fatal("Certificate() remained valid after NodeKeyHash rotation")
		}
		time.Sleep(150 * time.Millisecond)
		synctest.Wait()
		if status(t, m).State == "ready" {
			t.Fatal("status remained ready after NodeKeyHash rotation")
		}

		// Cancel must work cleanly even if m.generation advanced past the original prepare generation.
		q2 := request("op-cancel-gen")
		if _, code := m.Control(t.Context(), 1, q2); code != "" {
			t.Fatalf("prepare op-cancel-gen failed: %s", code)
		}
		synctest.Wait()
		m.Revoke(2, true, nil)
		l2 := ipc.Lease{
			Kind: "service", Protocol: "https", ID: q2.LeaseID, FQDN: q2.FQDN,
			Target: q2.Target, TargetProof: q2.TargetProof,
			TTL: 60000, End: uint64(time.Now().Add(time.Minute).UnixMilli()),
		}
		if !m.Prepared(2, ipc.Inbound{Enabled: true, Leases: []ipc.Lease{l2}}) {
			t.Fatal("expected op-cancel-gen in transfer before cancel")
		}
		if _, code := m.Control(t.Context(), 1, ipc.CertificateRequest{Action: "cancel", OperationID: q2.OperationID}); code != "" {
			t.Fatalf("cancel from prior generation failed: %s", code)
		}
		if m.Prepared(2, ipc.Inbound{Enabled: true, Leases: []ipc.Lease{l2}}) {
			t.Fatal("cancelled operation remained in transfer")
		}
		if _, code := m.Control(t.Context(), 3, ipc.CertificateRequest{Action: "cancel", OperationID: q2.OperationID}); code != "generation_mismatch" {
			t.Fatalf("future generation cancel got %q, want generation_mismatch", code)
		}
		if acmeCalls.Load() != 0 {
			t.Fatalf("unexpected ACME calls: %d", acmeCalls.Load())
		}
	})
}

func TestCertificateUsesSuspendAwareClockAndIPCAdmission(t *testing.T) {
	t.Run("boot_clock_jump_expires_permit_before_mono_or_utc", func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
		bakedroots.ResetForTest(t, fresh.chain)
		seed(t, root, fresh)

		startAt := time.Now()
		var bootOffsetMS atomic.Int64
		var monoOffsetMS atomic.Int64
		curClock := func() (ipc.ClockReading, error) {
			return ipc.ClockReading{
				Time: startAt.Add(time.Duration(monoOffsetMS.Load()) * time.Millisecond),
				Boot: time.Duration(bootOffsetMS.Load()) * time.Millisecond,
			}, nil
		}
		lc := &local.Client{OmitAuth: true, Transport: roundTrip(func(*http.Request) *http.Response {
			t.Error("unexpected ACME call")
			return fresh.response()
		})}
		m := New(t.Context(), func() ipc.Identity {
			id := identity()
			id.IdentityObservedAtUnixMS = uint64(startAt.Add(time.Duration(monoOffsetMS.Load()) * time.Millisecond).UnixMilli())
			return id
		}, func() (string, *local.Client) { return root, lc }, func(context.Context, string) (string, error) {
			return strings.Repeat("b", 64), nil
		})
		m.SetClock(curClock)
		defer m.Close()

		m.Revoke(1, false, nil)
		if !m.Activate(1, ipc.Inbound{Enabled: true}) {
			t.Fatal("inbound unavailable")
		}

		// Issue a 50ms permit.
		q := ipc.CertificateRequest{
			Action:          "prepare",
			FQDN:            name,
			OperationID:     "op-boot-jump",
			LeaseID:         "lease-boot-jump",
			ServiceRevision: 1,
			Target:          "127.0.0.1:8080",
			TargetProof:     strings.Repeat("b", 64),
			NotAfterUnixMS:  uint64(startAt.Add(50 * time.Millisecond).UnixMilli()),
		}
		if _, code := m.Control(t.Context(), 1, q); code != "" {
			t.Fatalf("prepare failed: %s", code)
		}
		lease := ipc.Lease{
			Kind: "service", Protocol: "https", ServiceRevision: 1, ID: q.LeaseID,
			FQDN: name, Target: q.Target, TargetProof: q.TargetProof,
			TTL: 50, End: q.NotAfterUnixMS,
		}
		// Wait for cached cert to publish while clock is still at t=0.
		deadline := time.Now().Add(2 * time.Second)
		for m.Certificate(lease) == nil {
			if time.Now().After(deadline) {
				t.Fatal("cached certificate never became ready")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Jump suspend-aware boot clock by 150ms (<250ms wake threshold, so clock stays trusted!)
		// while Go mono and UTC only advance 10ms (NOT crossing the 50ms permit cutoff!).
		monoOffsetMS.Store(10)
		bootOffsetMS.Store(150)

		if cert := m.Certificate(lease); cert != nil {
			t.Fatal("Certificate() served cached cert after 150ms boot jump crossed 50ms permit")
		}
		m.mu.Lock()
		now, ok := m.readLocked()
		if !ok {
			m.mu.Unlock()
			t.Fatal("150ms boot jump should remain trusted under 250ms policy")
		}
		m.prune(now)
		groupActive := m.group != nil
		m.mu.Unlock()
		if groupActive {
			t.Fatal("prune did not expire permit and stop group on 150ms boot jump")
		}
	})

	t.Run("ipc_admission_fenced_and_key_expiry_rejects_prepare_prune_and_serve", func(t *testing.T) {
		root := testRoot(t)
		fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
		bakedroots.ResetForTest(t, fresh.chain)
		seed(t, root, fresh)

		startAt := time.Now()
		var offsetMS atomic.Int64
		curClock := func() (ipc.ClockReading, error) {
			d := time.Duration(offsetMS.Load()) * time.Millisecond
			return ipc.ClockReading{Time: startAt.Add(d), Boot: d}, nil
		}
		var admissionErr atomic.Pointer[error]
		lc := &local.Client{OmitAuth: true, Transport: roundTrip(func(*http.Request) *http.Response {
			t.Error("unexpected ACME call")
			return fresh.response()
		})}
		m := New(t.Context(), func() ipc.Identity {
			id := identity()
			id.IdentityObservedAtUnixMS = uint64(startAt.Add(time.Duration(offsetMS.Load()) * time.Millisecond).UnixMilli())
			return id
		}, func() (string, *local.Client) { return root, lc }, func(context.Context, string) (string, error) {
			return strings.Repeat("b", 64), nil
		})
		m.SetClock(curClock)
		m.SetAdmissionCheck(func(now ipc.ClockReading) error {
			if p := admissionErr.Load(); p != nil {
				return *p
			}
			return nil
		})
		defer m.Close()

		m.Revoke(1, false, nil)
		if !m.Activate(1, ipc.Inbound{Enabled: true}) {
			t.Fatal("inbound unavailable")
		}

		q := ipc.CertificateRequest{
			Action:          "prepare",
			FQDN:            name,
			OperationID:     "op-ipc-adm",
			LeaseID:         "lease-ipc-adm",
			ServiceRevision: 1,
			Target:          "127.0.0.1:8080",
			TargetProof:     strings.Repeat("b", 64),
			NotAfterUnixMS:  uint64(startAt.Add(time.Minute).UnixMilli()),
		}
		if _, code := m.Control(t.Context(), 1, q); code != "" {
			t.Fatalf("prepare failed: %s", code)
		}
		lease := ipc.Lease{
			Kind: "service", Protocol: "https", ServiceRevision: 1, ID: q.LeaseID,
			FQDN: name, Target: q.Target, TargetProof: q.TargetProof,
			TTL: 60000, End: q.NotAfterUnixMS,
		}
		deadline := time.Now().Add(2 * time.Second)
		for m.Certificate(lease) == nil {
			if time.Now().After(deadline) {
				t.Fatal("cached certificate never became ready")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Flip IPC admission to fenced (e.g. KeyExpiry / heartbeat cutoff).
		errFenced := ipc.ErrAdmissionFenced
		admissionErr.Store(&errFenced)

		// Lock-free Certificate(l) rejects immediately.
		if cert := m.Certificate(lease); cert != nil {
			t.Fatal("Certificate() served cached cert after IPC admission fenced")
		}
		// Prepare rejects immediately with IPC error code.
		q2 := q
		q2.OperationID = "op-ipc-adm-2"
		q2.LeaseID = "lease-ipc-adm-2"
		if _, code := m.Control(t.Context(), 1, q2); code != ipc.ErrAdmissionFenced.Error() {
			t.Fatalf("Prepare after IPC fence got %q, want %q", code, ipc.ErrAdmissionFenced.Error())
		}
		// prune cleared cached snapshot and stopped worker group.
		m.mu.Lock()
		stopped := m.group == nil && m.current.Load() == nil
		m.mu.Unlock()
		if !stopped {
			t.Fatal("prune did not clear cached snapshot and stop group on IPC fence")
		}
	})
}

// Regression test for B-P1-6: Activate must verify the preparation permit's
// original 3-clock cutoff against the second readLocked sample before clearing
// m.transfer or creating any committed permit.
func TestActivateRejectsExpiredPreparationPermitOnSecondRead(t *testing.T) {
	for _, clockAxis := range []string{"boot_expired", "mono_expired", "utc_expired"} {
		t.Run(clockAxis, func(t *testing.T) {
			root := testRoot(t)
			fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
			bakedroots.ResetForTest(t, fresh.chain)
			seed(t, root, fresh)

			startAt := time.Now()
			var phase atomic.Int32
			var activateReads atomic.Int32
			curClock := func() (ipc.ClockReading, error) {
				if phase.Load() == 0 {
					return ipc.ClockReading{Time: startAt, Boot: 0}, nil
				}
				n := activateReads.Add(1)
				if n == 1 {
					// First readLocked (inside m.prepared): still valid on all 3 clocks (< 50ms).
					return ipc.ClockReading{Time: startAt.Add(10 * time.Millisecond), Boot: 10 * time.Millisecond}, nil
				}
				// Second readLocked (inside Activate after m.prepared): crosses the 50ms
				// preparation permit cutoff on the target axis while staying trusted (<250ms).
				switch clockAxis {
				case "boot_expired":
					// 130ms masked pause (<250ms wake threshold): boot=150ms crosses 50ms boot cutoff
					// while mono and UTC are only +20ms.
					return ipc.ClockReading{Time: startAt.Add(20 * time.Millisecond), Boot: 150 * time.Millisecond}, nil
				case "mono_expired":
					// Advance all clocks by +60ms cleanly (trusted): crosses 50ms mono cutoff
					// while boot and UTC cutoffs are adjusted to +200ms below.
					return ipc.ClockReading{Time: startAt.Add(60 * time.Millisecond), Boot: 60 * time.Millisecond}, nil
				default:
					// Advance all clocks by +60ms cleanly (trusted): crosses 50ms UTC cutoff
					// while mono and boot cutoffs are adjusted to +200ms below.
					return ipc.ClockReading{Time: startAt.Add(60 * time.Millisecond), Boot: 60 * time.Millisecond}, nil
				}
			}

			lc := &local.Client{OmitAuth: true, Transport: roundTrip(func(*http.Request) *http.Response {
				t.Error("unexpected ACME call")
				return fresh.response()
			})}
			m := New(t.Context(), func() ipc.Identity {
				id := identity()
				id.IdentityObservedAtUnixMS = uint64(startAt.UnixMilli())
				return id
			}, func() (string, *local.Client) { return root, lc }, func(context.Context, string) (string, error) {
				return strings.Repeat("b", 64), nil
			})
			m.SetClock(curClock)
			defer m.Close()

			m.Revoke(1, false, nil)
			if !m.Activate(1, ipc.Inbound{Enabled: true}) {
				t.Fatal("initial inbound enable failed")
			}
			prepEnd := uint64(startAt.Add(50 * time.Millisecond).UnixMilli())
			q := ipc.CertificateRequest{
				Action:          "prepare",
				FQDN:            name,
				OperationID:     "op-b-p1-6-" + clockAxis,
				LeaseID:         "lease-b-p1-6-" + clockAxis,
				ServiceRevision: 1,
				Target:          "127.0.0.1:8080",
				TargetProof:     strings.Repeat("b", 64),
				NotAfterUnixMS:  prepEnd,
			}
			if _, code := m.Control(t.Context(), 1, q); code != "" {
				t.Fatalf("prepare failed: %s", code)
			}
			lease := ipc.Lease{
				Kind: "service", Protocol: "https", ServiceRevision: 1, ID: q.LeaseID,
				FQDN: name, Target: q.Target, TargetProof: q.TargetProof,
				TTL: 60000, End: uint64(startAt.Add(time.Minute).UnixMilli()),
			}
			deadline := time.Now().Add(2 * time.Second)
			for m.Certificate(lease) == nil {
				if time.Now().After(deadline) {
					t.Fatal("cached certificate never became ready")
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Move preparation permit into m.transfer at gen=2.
			m.Revoke(2, true, nil)

			// Isolate the exact clock axis under test so ONLY that single axis crosses on read #2.
			m.mu.Lock()
			if p, ok := m.transfer[lease.ID]; ok {
				switch clockAxis {
				case "mono_expired":
					p.cutoff.Boot = 200 * time.Millisecond
					p.cutoff.UTC = uint64(startAt.Add(200 * time.Millisecond).UnixMilli())
					m.transfer[lease.ID] = p
				case "utc_expired":
					p.cutoff.Boot = 200 * time.Millisecond
					p.cutoff.Mono = startAt.Add(200 * time.Millisecond)
					m.transfer[lease.ID] = p
				}
			}
			m.mu.Unlock()

			// Trigger the 2-sample transition inside Activate.
			phase.Store(1)
			if m.Activate(2, ipc.Inbound{Enabled: true, Leases: []ipc.Lease{lease}}) {
				t.Fatalf("Activate consumed an expired preparation permit on %s", clockAxis)
			}
			if activateReads.Load() < 2 {
				t.Fatalf("expected at least 2 clock reads during Activate, got %d", activateReads.Load())
			}
			m.mu.Lock()
			hasGroup := m.group != nil
			m.mu.Unlock()
			if hasGroup {
				t.Fatal("Activate created a committed permit group after preparation permit expired")
			}
			if cert := m.Certificate(lease); cert != nil {
				t.Fatal("Certificate() returned a cert after rejected Activate")
			}
		})
	}
}

// Regression test for B-P1-7: locally detected clock faults in certificate.Manager
// must immediately invoke onClockFault (both on lock-free Certificate() and locked paths).
func TestCertificateClockFaultInvokesCallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault int32
		path  string
	}{
		{"cert_lookup_clock_error", 1, "certificate"},
		{"control_backward_jump", 2, "control"},
		{"control_masked_250ms_suspend", 3, "control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := testRoot(t)
			fresh := issue(t, 90*24*time.Hour, 89*24*time.Hour)
			bakedroots.ResetForTest(t, fresh.chain)
			seed(t, root, fresh)

			startAt := time.Now()
			var mode atomic.Int32
			lc := &local.Client{OmitAuth: true, Transport: roundTrip(func(*http.Request) *http.Response {
				return fresh.response()
			})}
			m := New(t.Context(), func() ipc.Identity {
				id := identity()
				id.IdentityObservedAtUnixMS = uint64(startAt.UnixMilli())
				return id
			}, func() (string, *local.Client) { return root, lc }, func(context.Context, string) (string, error) {
				return strings.Repeat("b", 64), nil
			})
			m.SetClock(func() (ipc.ClockReading, error) {
				switch mode.Load() {
				case 1:
					return ipc.ClockReading{}, errors.New("clock_io_error")
				case 2:
					return ipc.ClockReading{Time: startAt.Add(-10 * time.Millisecond), Boot: 0}, nil
				case 3:
					return ipc.ClockReading{Time: startAt.Add(time.Second), Boot: time.Second + ipc.WakeThreshold}, nil
				default:
					return ipc.ClockReading{Time: startAt.Add(50 * time.Millisecond), Boot: 50 * time.Millisecond}, nil
				}
			})
			defer m.Close()

			var faultCalls atomic.Int32
			m.SetClockFault(func(err error) {
				if err != nil {
					faultCalls.Add(1)
				}
			})

			m.Revoke(1, false, nil)
			if !m.Activate(1, ipc.Inbound{Enabled: true}) {
				t.Fatal("activate failed")
			}

			mode.Store(tc.fault)
			if tc.path == "certificate" {
				if cert := m.Certificate(ipc.Lease{Protocol: "https", FQDN: name, ID: "l1"}); cert != nil {
					t.Fatal("Certificate() returned non-nil on clock error")
				}
			} else {
				if _, code := m.Control(t.Context(), 1, ipc.CertificateRequest{Action: "status", FQDN: name}); code != "clock_untrusted" {
					t.Fatalf("Control got %q, want clock_untrusted", code)
				}
			}
			if faultCalls.Load() == 0 {
				t.Fatalf("onClockFault was not invoked for %s", tc.name)
			}
		})
	}
}
