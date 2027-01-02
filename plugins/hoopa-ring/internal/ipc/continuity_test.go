package ipc_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/gate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

type liveListeners map[string]net.Listener

func (l liveListeners) Listen(network, addr string) (net.Listener, error) {
	if l[addr] != nil || network != "tcp" {
		return nil, errors.New("listener replaced")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	l[addr] = ln
	return ln, err
}

type liveResources struct{ m *gate.Manager }

func (r liveResources) Revoke(gen uint64, keep ipc.Capabilities, _, ids []string) (any, string) {
	if _, _, err := r.m.RevokeInbound(gen, keep.Inbound, ids...); err != nil {
		return nil, err.Error()
	}
	return nil, ""
}
func (r liveResources) Prepare(ctx context.Context, gen uint64, p ipc.Policy) string {
	if err := r.m.Validate(ctx, gen, p.Inbound); err != nil {
		return err.Error()
	}
	return ""
}
func (r liveResources) Activate(ctx context.Context, gen uint64, p ipc.Policy) (any, string) {
	if err := r.m.Reconcile(ctx, gen, p.Inbound); err != nil {
		return nil, err.Error()
	}
	return nil, ""
}

// The authenticated IPC server and actual Gate manager share one accelerated
// 96-hour clock. Loopback sockets model the Tailnet listener and HTTP target.
// The TLS handshake uses an ephemeral test certificate and an isolated pool.
func TestAuthenticatedHeartbeat96Hours(t *testing.T) {
	const host = "node.lab.ts.net"
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target := ln.Addr().String()
	ls := liveListeners{}
	m := gate.NewManager(ls, func(context.Context, netip.AddrPort, uint16) (string, []string) { return "peer", nil }, func(context.Context, netip.AddrPort, net.Conn) (string, error) { return "fixture", nil })
	defer m.Revoke(^uint64(0))
	proof, err := m.TargetProof(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	m.SetCertificate(func(l ipc.Lease) *tls.Certificate {
		if l.FQDN != host {
			return nil
		}
		return &tls.Certificate{PrivateKey: key, Certificate: [][]byte{der}, Leaf: cert}
	})
	connect := func(addr string) (net.Conn, net.Conn) {
		t.Helper()
		c, err := net.DialTimeout("tcp", ls[addr].Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if addr == ":443" {
			c = tls.Client(c, &tls.Config{ServerName: host, RootCAs: roots})
			if _, err := io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: "+host+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
		}
		ln.SetDeadline(time.Now().Add(3 * time.Second))
		dst, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dst.Close() })
		dst.SetDeadline(time.Now().Add(3 * time.Second))
		if addr == ":443" {
			req, err := http.ReadRequest(bufio.NewReader(dst))
			if err != nil || req.Header.Get("Upgrade") != "websocket" {
				t.Fatal("upgrade", err)
			}
			io.WriteString(dst, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
			response, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil || response.StatusCode != 101 {
				t.Fatal("WSS handshake", err)
			}
		}
		return c, dst
	}
	transfer := func(src, dst net.Conn, msg []byte) {
		t.Helper()
		src.SetWriteDeadline(time.Now().Add(2 * time.Second))
		dst.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := src.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(dst, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatal("stream continuity", err)
		}
	}
	var tcp, raw, ws, web net.Conn
	var round byte
	ipc.ExerciseHeartbeat96Hours(t, liveResources{m}, target, proof, host, func() {
		if tcp == nil {
			tcp, raw = connect(":8443")
			ws, web = connect(":443")
		}
		round++
		transfer(tcp, raw, []byte{round})
		transfer(raw, tcp, []byte{round})
		// A masked binary frame followed by its unmasked echo.
		transfer(ws, web, []byte{0x82, 0x81, 1, 2, 3, 4, round ^ 1})
		transfer(web, ws, []byte{0x82, 1, round})
		if gates, flows := m.Counts(); gates != 2 || flows != 2 {
			t.Fatal("lost streams", gates, flows)
		}
	})
	if gates, flows := m.Counts(); gates != 0 || flows != 0 || round != 10 {
		t.Fatal("teardown", gates, flows, round)
	}
}
