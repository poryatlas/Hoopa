package gate

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

const testHost = "node.lab.ts.net"

type webGate struct {
	*harness
	l     ipc.Lease
	roots *x509.CertPool
	cert  atomic.Pointer[tls.Certificate]
}

func webCertificate(t *testing.T, serial int64) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Also trust the alternate SAN and IP in the isolated client pool. A
	// failed handshake must be attributable to the server's SNI check.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: []string{testHost, "wrong.lab.ts.net"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{PrivateKey: key, Certificate: [][]byte{der}, Leaf: leaf}
}

func web(t *testing.T, port uint16, service bool) *webGate {
	t.Helper()
	w := &webGate{harness: setup(t), roots: x509.NewCertPool()}
	cert := webCertificate(t, 1)
	w.cert.Store(cert)
	w.roots.AddCert(cert.Leaf)
	w.m.SetCertificate(func(l ipc.Lease) *tls.Certificate {
		if l.FQDN != testHost {
			return nil
		}
		return w.cert.Load()
	})
	w.l = w.lease("web", port, time.Hour)
	w.l.Protocol, w.l.FQDN = "https", testHost
	proof, err := w.m.TargetProof(t.Context(), w.l.Target)
	if err != nil {
		t.Fatal(err)
	}
	w.l.TargetProof = proof
	if service {
		asService(&w.l)
	}
	return w
}

func asService(l *ipc.Lease) {
	l.Kind = "service"
	l.ServiceID = "svc-" + l.ID
	l.ServiceRevision, l.GrantSeq = 1, 1
}

func (w *webGate) tlsClient(t *testing.T, alpn ...string) *tls.Conn {
	t.Helper()
	c := tls.Client(w.client(t, w.l), &tls.Config{RootCAs: w.roots, ServerName: testHost, NextProtos: alpn})
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *webGate) acceptTarget(t *testing.T) net.Conn {
	t.Helper()
	w.backend.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	c, err := w.backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(2 * time.Second))
	return c
}

func (w *webGate) assertNoDial(t *testing.T) {
	t.Helper()
	w.backend.(*net.TCPListener).SetDeadline(time.Now().Add(25 * time.Millisecond))
	if c, err := w.backend.Accept(); err == nil {
		c.Close()
		t.Fatal("rejected request reached backend")
	}
}

func (w *webGate) assertEmpty(t *testing.T) {
	t.Helper()
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	if len(w.m.live) != 0 || w.m.pending != 0 || w.m.connections != 0 {
		t.Fatalf("live=%d pending=%d connections=%d", len(w.m.live), w.m.pending, w.m.connections)
	}
}

func TestHTTPSReverseProxy(t *testing.T) {
	for _, port := range []uint16{443, 8443} {
		t.Run(strconv.Itoa(int(port)), func(t *testing.T) {
			w := web(t, port, false)
			w.open(t, 1, w.l)
			c := w.tlsClient(t, "h2", "http/1.1")
			if c.ConnectionState().NegotiatedProtocol != "http/1.1" {
				t.Fatal("not HTTP/1.1")
			}
			host := testHost
			if port != 443 {
				host += ":8443"
			}
			const path = "/%2Ffile/%20?b=2&a=z%2F%20+&a=3"
			fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s:%d\r\nOrigin: https://%s\r\nContent-Length: 5\r\nAuthorization: Bearer synthetic\r\nCookie: synthetic=1\r\nForwarded: spoof\r\nX-Forwarded-Proto: http\r\nX-Forwarded-Host: spoof\r\nX-Forwarded-For: spoof\r\nX-Forwarded-Port: 1\r\nX-Real-IP: spoof\r\nTailscale-User-Login: spoof\r\nX-Auth-Request-User: spoof\r\nConnection: x-drop\r\nX-Drop: spoof\r\n\r\nhello", path, testHost, port, host)
			dst := w.acceptTarget(t)
			br := bufio.NewReader(dst)
			r, err := http.ReadRequest(br)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "hello" || r.RequestURI != path || r.Host != host || r.Header.Get("X-Forwarded-Host") != host || r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("Origin") != "https://"+host || r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("Cookie") != "synthetic=1" {
				t.Fatal("request changed")
			}
			for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Port", "X-Real-IP", "Tailscale-User-Login", "X-Auth-Request-User", "X-Drop"} {
				if r.Header.Get(key) != "" {
					t.Fatal("spoofed header", key)
				}
			}
			io.WriteString(dst, "HTTP/1.1 200 OK\r\nSet-Cookie: synthetic=1; Secure\r\nContent-Length: 2\r\n\r\nok")
			cr := bufio.NewReader(c)
			resp, err := http.ReadResponse(cr, nil)
			if err != nil {
				t.Fatal(err)
			}
			reply, err := io.ReadAll(resp.Body)
			if err != nil || string(reply) != "ok" || resp.Header.Get("Set-Cookie") != "synthetic=1; Secure" {
				t.Fatal("response changed")
			}
			fmt.Fprintf(c, "OPTIONS /api HTTP/1.1\r\nHost: %s\r\nOrigin: https://client.invalid\r\n\r\n", host)
			next, err := http.ReadRequest(br)
			if err != nil || next.Method != "OPTIONS" || next.Header.Get("Origin") != "https://client.invalid" {
				t.Fatal("OPTIONS keepalive", err)
			}
			io.WriteString(dst, "HTTP/1.1 204 No Content\r\n\r\n")
			resp, err = http.ReadResponse(cr, nil)
			if err != nil || resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("CORS", err)
			}
			end := time.Now().Add(2 * time.Second)
			if err := w.m.Revoke(2); err != nil {
				t.Fatal(err)
			}
			closed(t, c, end)
			closed(t, dst, end)
			w.assertEmpty(t)
		})
	}
}

func TestHTTPSDeniedBeforeDial(t *testing.T) {
	w := web(t, 8443, false)
	w.open(t, 1, w.l)
	for _, sni := range []string{"127.0.0.1", "wrong.lab.ts.net"} {
		c := tls.Client(w.client(t, w.l), &tls.Config{RootCAs: w.roots, ServerName: sni})
		c.SetDeadline(time.Now().Add(time.Second))
		if c.Handshake() == nil {
			t.Fatal("wrong SNI")
		}
		c.Close()
	}
	for _, raw := range []string{
		"GET / HTTP/1.1\r\nHost: " + testHost,
		"GET / HTTP/1.1\r\nHost: " + testHost + ":443",
		"GET / HTTP/1.1\r\nHost: other.lab.ts.net:8443",
		"GET https://" + testHost + ":8443/ HTTP/1.1\r\nHost: " + testHost + ":8443",
		"CONNECT " + testHost + ":8443 HTTP/1.1\r\nHost: " + testHost + ":8443",
		"GET /ws HTTP/1.1\r\nHost: " + testHost + ":8443\r\nConnection: upgrade\r\nUpgrade: tunnel",
		"GET /ws HTTP/1.1\r\nHost: " + testHost + ":8443\r\nConnection: upgrade\r\nUpgrade: websocket\r\nUpgrade: tunnel",
	} {
		c := w.tlsClient(t)
		io.WriteString(c, raw+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode < 400 {
			t.Fatal("request accepted", raw, err)
		}
		c.Close()
	}
	w.denied.Store(true)
	closed(t, w.client(t, w.l), time.Now().Add(time.Second))
	w.assertNoDial(t)
}

func (w *webGate) upgrade(t *testing.T, complete bool) (net.Conn, net.Conn) {
	t.Helper()
	c := w.tlsClient(t)
	io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: "+testHost+"\r\nOrigin: https://"+testHost+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	dst := w.acceptTarget(t)
	req, err := http.ReadRequest(bufio.NewReader(dst))
	if err != nil || req.Header.Get("Upgrade") != "websocket" || req.Header.Get("Origin") != "https://"+testHost {
		t.Fatal("missing upgrade", err)
	}
	if complete {
		io.WriteString(dst, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != 101 {
			t.Fatal("upgrade failed", err)
		}
		c.SetDeadline(time.Time{})
		dst.SetDeadline(time.Time{})
		send(t, c, dst)
		send(t, dst, c)
	}
	return c, dst
}

func TestHTTPSRevokePhases(t *testing.T) {
	for _, phase := range []string{"handshake", "upload", "response", "upgrading", "upgraded", "acl", "certificate", "dial"} {
		t.Run(phase, func(t *testing.T) {
			w := web(t, 443, true)
			started, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			if phase == "dial" {
				w.m.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
					close(started)
					<-ctx.Done()
					close(release)
					close(returned)
					return c, err
				}
			}
			w.open(t, 1, w.l)
			var c, dst net.Conn
			switch phase {
			case "handshake":
				c = w.client(t, w.l)
				c.Write([]byte{0x16})
				until := time.Now().Add(time.Second)
				for {
					w.m.mu.Lock()
					n := w.m.pending
					w.m.mu.Unlock()
					if n == 1 {
						break
					}
					if time.Now().After(until) {
						t.Fatal("handshake never registered")
					}
					time.Sleep(time.Millisecond)
				}
			case "upload", "response", "dial":
				c = w.tlsClient(t)
				if phase == "upload" {
					io.WriteString(c, "POST / HTTP/1.1\r\nHost: "+testHost+"\r\nContent-Length: 1000000\r\n\r\npartial")
				} else {
					io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+testHost+"\r\n\r\n")
				}
				dst = w.acceptTarget(t)
				if phase == "dial" {
					<-started
				} else {
					br := bufio.NewReader(dst)
					req, err := http.ReadRequest(br)
					if err != nil {
						t.Fatal(err)
					}
					if phase == "upload" {
						if _, err := io.ReadFull(req.Body, make([]byte, 7)); err != nil {
							t.Fatal(err)
						}
					} else {
						io.WriteString(dst, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
						resp, err := http.ReadResponse(bufio.NewReader(c), nil)
						if err != nil {
							t.Fatal(err)
						}
						if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
							t.Fatal(err)
						}
					}
				}
			default:
				c, dst = w.upgrade(t, phase != "upgrading")
			}
			end := time.Now().Add(2 * time.Second)
			switch phase {
			case "certificate":
				w.cert.Store(nil)
			case "acl":
				w.denied.Store(true)
			default:
				if err := w.m.Revoke(2); err != nil {
					t.Fatal(err)
				}
			}
			closed(t, c, end)
			if dst != nil {
				closed(t, dst, end)
			} else {
				w.assertNoDial(t)
			}
			if phase == "dial" {
				select {
				case <-release:
				default:
					t.Fatal("dial context not cancelled")
				}
				select {
				case <-returned:
				default:
					t.Fatal("late dial not drained")
				}
			}
			if time.Now().After(end) {
				t.Fatal("cleanup missed deadline")
			}
			if phase == "acl" {
				if _, flows := w.m.Counts(); flows != 0 {
					t.Fatal("active flow after ACL loss")
				}
			} else {
				w.assertEmpty(t)
			}
		})
	}
}

func TestHTTPSReplacementBeforeDial(t *testing.T) {
	w := web(t, 443, true)
	var swapped atomic.Bool
	prevOwner := w.m.owner
	w.m.owner = func(ctx context.Context, target netip.AddrPort, conn net.Conn) (string, error) {
		if swapped.Load() {
			return "other-process", nil
		}
		return prevOwner(ctx, target, conn)
	}
	w.open(t, 1, w.l)
	c := w.tlsClient(t)
	swapped.Store(true)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+testHost+"\r\n\r\n")
	closed(t, c, time.Now().Add(time.Second))
	w.assertNoDial(t)
}

func TestWSSPeerWithdrawalDoesNotCloseOtherStreams(t *testing.T) {
	w := web(t, 443, true)
	var first atomic.Uint32
	var withdrawn atomic.Bool
	w.l.Sources[2].Peers = []string{"n-laptop", "n-phone"}
	w.m.lookup = func(ctx context.Context, remote netip.AddrPort, port uint16) (string, []string) {
		first.CompareAndSwap(0, uint32(remote.Port()))
		if uint32(remote.Port()) != first.Load() {
			return "n-phone", []string{"tag:ops"}
		}
		if withdrawn.Load() {
			return "", nil
		}
		return "n-laptop", []string{"tag:ops"}
	}
	w.open(t, 1, w.l)
	a, ad := w.upgrade(t, true)
	b, bd := w.upgrade(t, true)
	withdrawn.Store(true)
	end := time.Now().Add(2 * time.Second)
	closed(t, a, end)
	closed(t, ad, end)
	send(t, b, bd)
	send(t, bd, b)
	if gates, flows := w.m.Counts(); gates != 1 || flows != 1 {
		t.Fatalf("gates=%d flows=%d", gates, flows)
	}
}

func TestHTTPSRevokeWatchdog(t *testing.T) {
	w := web(t, 443, true)
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var forced atomic.Bool
	w.m.SetForceExit(func() { forced.Store(true) })
	w.m.dial = func(context.Context, string, string) (net.Conn, error) {
		close(started)
		<-release
		return nil, net.ErrClosed
	}
	w.open(t, 1, w.l)
	c := w.tlsClient(t)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+testHost+"\r\n\r\n")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("dial not started")
	}
	end := time.Now().Add(2 * time.Second)
	if err := w.m.Revoke(2); err != ErrUnconfirmed || !forced.Load() || time.Now().After(end) {
		t.Fatal("unconfirmed revoke did not trigger watchdog", err)
	}
	closed(t, c, end)
	w.assertEmpty(t)
}
