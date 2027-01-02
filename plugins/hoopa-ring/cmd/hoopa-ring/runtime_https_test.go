package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/gate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/net/bakedroots"
)

const testFQDN = "self." + testSuffix

type loopbackFactory struct{ dir string }

func (f loopbackFactory) Listen(network, address string) (net.Listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(f.dir, "listener"), []byte(ln.Addr().String()), 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Only the test subprocess can substitute the CA. Keep the private key on
// the issuing side and write the same cache names as tsnet. A second process
// loads the public test root but cannot issue again.
func setupSyntheticTLS(t *testing.T, dir, root string, lc *local.Client) gate.ListenerFactory {
	t.Helper()
	path := filepath.Join(root, "certs", testFQDN)
	chain, err := os.ReadFile(path + ".crt")
	var key []byte
	if os.IsNotExist(err) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{testFQDN}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	} else if err != nil {
		t.Fatal(err)
	}
	bakedroots.ResetForTest(t, chain)
	base := lc.Transport
	lc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/localapi/v0/cert/"+testFQDN {
			return base.RoundTrip(r)
		}
		if key == nil || r.URL.Query().Get("min_validity") != "1s" || os.WriteFile(path+".key", key, 0600) != nil || os.WriteFile(path+".crt", chain, 0644) != nil {
			t.Error("unexpected issuance or failed synthetic cache write")
			return nil, io.ErrUnexpectedEOF
		}
		response := io.MultiReader(bytes.NewReader(key), bytes.NewReader(chain))
		key = nil
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(response)}, nil
	})
	return loopbackFactory{dir}
}

func TestRuntimeHTTPSServiceUDS(t *testing.T) {
	if dir := os.Getenv("HOOPA_RUNTIME_TEST_CHILD"); dir != "" {
		runSynthChild(t, dir, os.Getenv("HOOPA_RUNTIME_TEST_MODE"))
		return
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(root, 0700) != nil {
		t.Fatal("no private fixture directory")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != testFQDN || r.URL.RequestURI() != "/ws?x=%2B" || r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("Forwarded") != "" {
			t.Error("incorrect application request")
			http.Error(w, "denied", 403)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			kind, msg, err := ws.Read(r.Context())
			if err != nil || ws.Write(r.Context(), kind, msg) != nil {
				return
			}
		}
	}))
	defer target.Close()
	for range 2 {
		exerciseHTTPS(t, root, target.Listener.Addr().String())
	}
}

func exerciseHTTPS(t *testing.T, root, target string) {
	u := startUDSPlugin(t, "TestRuntimeHTTPSServiceUDS", "https:"+root)
	const budget = 3 * time.Second
	u.controlCall("POST", "/v2/up", 0, "", ipc.Up{Identity: "id-synth", Dir: root, Hostname: "hoopa-ring", Tailnet: testTailnet, Suffix: testSuffix, Deadline: makeDeadline(time.Minute)}, budget, 202)
	filter := ipc.SourceFilter{State: "restricted", Peers: []string{"n-db"}, Tags: []string{}}
	omitted := ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}
	commit := func(gen uint64, leases []ipc.Lease, removed ...string) {
		t.Helper()
		d := makeDeadline(5 * time.Minute)
		p := ipc.Policy{Deadline: d, Outbound: ipc.Outbound{Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}},
			Inbound: ipc.Inbound{Enabled: true, Deadline: &d, Global: filter, Denied: []uint16{17890, 19090}, Leases: leases},
			Relay:   ipc.Relay{Endpoints: []string{}}}
		hash, err := ipc.PolicyHash(&p)
		if err != nil {
			t.Fatal(err)
		}
		u.controlCall("POST", "/v2/policy/revoke", gen, hash, ipc.Revoke{Generation: gen, Hash: hash, Keep: ipc.Capabilities{Inbound: gen > 1}, Peers: []string{}, Leases: append([]string{}, removed...)}, budget, 200)
		u.controlCall("POST", "/v2/policy/prepare", gen, hash, ipc.Prepare{Generation: gen, Hash: hash, Policy: p}, budget, 200)
		u.controlCall("POST", "/v2/policy/commit", gen, hash, ipc.Commit{Generation: gen, Hash: hash, Permit: ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: gen, Hash: hash, TTL: 3000, End: makeDeadline(budget).End}}, budget, 200)
	}
	commit(1, []ipc.Lease{})
	_, raw := u.controlCall("POST", "/v2/inbound/inspect", 1, "", ipc.InspectRequest{Target: target}, budget, 200)
	var proof struct{ Result ipc.InspectResponse }
	if json.Unmarshal(raw, &proof) != nil || len(proof.Result.TargetProof) != 64 {
		t.Fatal("missing proof")
	}
	cert := func(gen uint64, q ipc.CertificateRequest) ipc.CertificateResponse {
		t.Helper()
		_, raw := u.controlCall("POST", "/v2/inbound/certificate", gen, "", q, budget, 200)
		var env struct{ Result ipc.CertificateResponse }
		if json.Unmarshal(raw, &env) != nil || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatal("unexpected certificate response")
		}
		return env.Result
	}
	op := ipc.NewID()
	q := ipc.CertificateRequest{Action: "prepare", FQDN: testFQDN, OperationID: op, ServiceRevision: 1, LeaseID: "web-lease", Target: target, TargetProof: proof.Result.TargetProof, NotAfterUnixMS: makeDeadline(time.Minute).End}
	state := cert(1, q)
	for end := time.Now().Add(budget); state.State == "cert_pending" && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
		state = cert(1, ipc.CertificateRequest{Action: "status", OperationID: op})
	}
	if state.State != "ready" || state.ExpiresAtUnixMS == 0 {
		t.Fatalf("certificate %q", state.State)
	}
	d := makeDeadline(time.Minute)
	l := ipc.Lease{Kind: "service", Protocol: "https", ID: q.LeaseID, Name: "web", ServiceID: "web-service", ServiceRevision: q.ServiceRevision, GrantSeq: 1, Revision: 1,
		FQDN: testFQDN, Listen: 443, Target: target, TargetProof: q.TargetProof, Sources: []ipc.SourceFilter{filter, omitted, omitted}, TTL: d.TTL, End: d.End}
	commit(2, []ipc.Lease{l})
	if got := cert(2, ipc.CertificateRequest{Action: "status", FQDN: testFQDN}); got != state {
		t.Fatalf("active certificate %+v", got)
	}
	pool := x509.NewCertPool()
	chain, err := os.ReadFile(filepath.Join(root, "certs", testFQDN+".crt"))
	if err != nil || !pool.AppendCertsFromPEM(chain) {
		t.Fatal("missing chain")
	}
	addr, err := os.ReadFile(filepath.Join(u.dir, "listener"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", string(addr))
	}}}
	ws, _, err := websocket.Dial(ctx, "wss://"+testFQDN+"/ws?x=%2B", &websocket.DialOptions{HTTPClient: client, HTTPHeader: http.Header{"Forwarded": {"untrusted"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	echo := func() {
		t.Helper()
		if err := ws.Write(ctx, websocket.MessageText, []byte("fixture")); err != nil {
			t.Fatal(err)
		}
		if _, got, err := ws.Read(ctx); err != nil || string(got) != "fixture" {
			t.Fatalf("echo failed %v", err)
		}
	}
	echo()
	d = makeDeadline(2 * time.Minute)
	l.GrantSeq, l.Revision, l.TTL, l.End = 2, 2, d.TTL, d.End
	commit(3, []ipc.Lease{l})
	echo()
	start := time.Now()
	commit(4, []ipc.Lease{}, l.ID)
	revoked, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if _, _, err := ws.Read(revoked); err == nil || time.Since(start) >= 2*time.Second {
		t.Fatal("WSS survived revocation")
	}
	_, raw = u.controlCall("GET", "/v2/status", 4, "", nil, budget, 200)
	var status struct{ Result ipc.Status }
	if json.Unmarshal(raw, &status) != nil || status.Result.Counts["gates"] != 0 || status.Result.Counts["gate_flows"] != 0 {
		t.Fatal("resources not released")
	}
	u.controlCall("POST", "/v2/shutdown", 4, "", map[string]string{"reason_code": "test_done"}, budget, 202)
	if err := u.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeHTTPSPreemptedRevokeKeepsWSSStream(t *testing.T) {
	if dir := os.Getenv("HOOPA_RUNTIME_TEST_CHILD"); dir != "" {
		runSynthChild(t, dir, os.Getenv("HOOPA_RUNTIME_TEST_MODE"))
		return
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(root, 0700) != nil {
		t.Fatal("no private fixture directory")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			kind, msg, err := ws.Read(r.Context())
			if err != nil || ws.Write(r.Context(), kind, msg) != nil {
				return
			}
		}
	}))
	defer target.Close()

	u := startUDSPlugin(t, "TestRuntimeHTTPSPreemptedRevokeKeepsWSSStream", "https:"+root)
	const budget = 3 * time.Second
	u.controlCall("POST", "/v2/up", 0, "", ipc.Up{Identity: "id-synth", Dir: root, Hostname: "hoopa-ring", Tailnet: testTailnet, Suffix: testSuffix, Deadline: makeDeadline(time.Minute)}, budget, 202)
	filter := ipc.SourceFilter{State: "restricted", Peers: []string{"n-db"}, Tags: []string{}}
	omitted := ipc.SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}
	makePolicy := func(outbound bool, leases []ipc.Lease) (ipc.Policy, string) {
		t.Helper()
		d := makeDeadline(5 * time.Minute)
		p := ipc.Policy{
			Deadline: d,
			Outbound: ipc.Outbound{Enabled: outbound, Mode: "all_visible", Peers: []string{}, Aliases: map[string]string{}},
			Inbound:  ipc.Inbound{Enabled: true, Deadline: &d, Global: filter, Denied: []uint16{17890, 19090}, Leases: leases},
			Relay:    ipc.Relay{Endpoints: []string{}},
		}
		hash, err := ipc.PolicyHash(&p)
		if err != nil {
			t.Fatal(err)
		}
		return p, hash
	}
	commit := func(gen uint64, outbound bool, leases []ipc.Lease, keep ipc.Capabilities) {
		t.Helper()
		p, hash := makePolicy(outbound, leases)
		u.controlCall("POST", "/v2/policy/revoke", gen, hash, ipc.Revoke{Generation: gen, Hash: hash, Keep: keep, Peers: []string{}, Leases: []string{}}, budget, 200)
		u.controlCall("POST", "/v2/policy/prepare", gen, hash, ipc.Prepare{Generation: gen, Hash: hash, Policy: p}, budget, 200)
		u.controlCall("POST", "/v2/policy/commit", gen, hash, ipc.Commit{Generation: gen, Hash: hash, Permit: ipc.Permit{ID: ipc.NewID(), Instance: u.instanceStr, Generation: gen, Hash: hash, TTL: 3000, End: makeDeadline(budget).End}}, budget, 200)
	}

	commit(1, true, []ipc.Lease{}, ipc.Capabilities{})
	_, raw := u.controlCall("POST", "/v2/inbound/inspect", 1, "", ipc.InspectRequest{Target: target.Listener.Addr().String()}, budget, 200)
	var proof struct{ Result ipc.InspectResponse }
	if json.Unmarshal(raw, &proof) != nil || len(proof.Result.TargetProof) != 64 {
		t.Fatal("missing proof")
	}
	op := ipc.NewID()
	q := ipc.CertificateRequest{
		Action: "prepare", FQDN: testFQDN, OperationID: op, ServiceRevision: 1,
		LeaseID: "web-lease", Target: target.Listener.Addr().String(),
		TargetProof: proof.Result.TargetProof, NotAfterUnixMS: makeDeadline(time.Minute).End,
	}
	cert := func(gen uint64, req ipc.CertificateRequest) ipc.CertificateResponse {
		t.Helper()
		_, raw := u.controlCall("POST", "/v2/inbound/certificate", gen, "", req, budget, 200)
		var env struct{ Result ipc.CertificateResponse }
		if json.Unmarshal(raw, &env) != nil {
			t.Fatal("unexpected certificate response")
		}
		return env.Result
	}
	state := cert(1, q)
	for end := time.Now().Add(budget); state.State == "cert_pending" && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
		state = cert(1, ipc.CertificateRequest{Action: "status", OperationID: op})
	}
	if state.State != "ready" {
		t.Fatalf("certificate %q", state.State)
	}

	d := makeDeadline(time.Minute)
	l := ipc.Lease{
		Kind: "service", Protocol: "https", ID: q.LeaseID, Name: "web",
		ServiceID: "web-service", ServiceRevision: q.ServiceRevision, GrantSeq: 1, Revision: 1,
		FQDN: testFQDN, Listen: 443, Target: target.Listener.Addr().String(), TargetProof: q.TargetProof,
		Sources: []ipc.SourceFilter{filter, omitted, omitted}, TTL: d.TTL, End: d.End,
	}
	commit(2, true, []ipc.Lease{l}, ipc.Capabilities{Outbound: true, Inbound: true})

	pool := x509.NewCertPool()
	chain, err := os.ReadFile(filepath.Join(root, "certs", testFQDN+".crt"))
	if err != nil || !pool.AppendCertsFromPEM(chain) {
		t.Fatal("missing chain")
	}
	addr, err := os.ReadFile(filepath.Join(u.dir, "listener"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", string(addr))
		},
	}}
	ws, _, err := websocket.Dial(ctx, "wss://"+testFQDN+"/ws?x=%2B", &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	echo := func(msg string) {
		t.Helper()
		if err := ws.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		if _, got, err := ws.Read(ctx); err != nil || string(got) != msg {
			t.Fatalf("echo %q failed: got=%q err=%v", msg, got, err)
		}
	}
	echo("before-preempt")

	// Gen 3 Revoke(keep.Inbound=true) is preempted before Commit by Gen 4 Revoke(keep.Inbound=true, outbound disabled).
	_, hash3 := makePolicy(true, []ipc.Lease{l})
	u.controlCall("POST", "/v2/policy/revoke", 3, hash3, ipc.Revoke{
		Generation: 3, Hash: hash3, Keep: ipc.Capabilities{Outbound: true, Inbound: true}, Peers: []string{}, Leases: []string{},
	}, budget, 200)

	// Gen 4 preempts Gen 3 with an unrelated outbound reduction while keeping inbound HTTPS alive.
	commit(4, false, []ipc.Lease{l}, ipc.Capabilities{Outbound: false, Inbound: true})

	// The active WSS stream must survive back-to-back Revoke(keep=true) -> Prepare -> Commit without dropping.
	echo("after-preempt")
	_, raw = u.controlCall("GET", "/v2/status", 4, "", nil, budget, 200)
	var st struct{ Result ipc.Status }
	if json.Unmarshal(raw, &st) != nil || st.Result.Counts["gates"] != 1 || st.Result.Counts["gate_flows"] != 1 {
		t.Fatalf("unexpected counts after preempted revoke: %+v", st.Result.Counts)
	}

	u.controlCall("POST", "/v2/shutdown", 4, "", map[string]string{"reason_code": "test_done"}, budget, 202)
	if err := u.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
