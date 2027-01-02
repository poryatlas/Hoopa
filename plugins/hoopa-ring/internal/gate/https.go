package gate

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

// Check the grant at the raw write boundary as well as on each request.
// The same socket stays registered when ReverseProxy hijacks a WebSocket.
type downstream struct {
	net.Conn
	m *Manager
	g *listener
	f *flow
}

func (c *downstream) Write(p []byte) (int, error) {
	if !c.m.current(c.g, c.f) {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *downstream) Close() error {
	c.f.cancel()
	return c.Conn.Close()
}

func (m *Manager) handshake(g *listener, f *flow) (*tls.Conn, error) {
	m.mu.Lock()
	if !m.currentLocked(g, f) {
		m.mu.Unlock()
		return nil, ErrLease
	}
	limit := min(5*time.Second, g.cutoff.Sub(m.readLocked().at))
	m.mu.Unlock()
	if limit <= 0 {
		return nil, ErrLease
	}
	raw := &downstream{f.src, m, g, f}
	conn := tls.Server(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// Every handshake, including a reconnect, must pass SNI and
		// snapshot verification. No TLS callback can obtain a certificate.
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if ipc.NormalizeDNSName(hello.ServerName) != g.fqdn {
				return nil, ErrSource
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if !m.currentLocked(g, f) {
				return nil, ErrLease
			}
			cert := m.certificate(g.lease)
			if cert == nil {
				return nil, ErrLease
			}
			return cert, nil
		},
	})
	ctx, cancel := context.WithTimeout(f.ctx, limit)
	defer cancel()
	if err := conn.SetDeadline(time.Now().Add(limit)); err != nil {
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return conn, conn.SetDeadline(time.Time{})
}

// singleListener hands net/http one already-authenticated stream. Its
// lifetime follows the raw socket even after StateHijacked (no StateClosed).
type singleListener struct {
	ctx      context.Context
	conn     net.Conn
	accepted bool
}

func (l *singleListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.ctx.Done()
	return nil, net.ErrClosed
}
func (l *singleListener) Close() error   { return l.conn.Close() }
func (l *singleListener) Addr() net.Addr { return l.conn.LocalAddr() }

func (m *Manager) newTransport(g *listener, f *flow) *http.Transport {
	return &http.Transport{
		Proxy:           nil,
		MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1,
		IdleConnTimeout: 60 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != g.target.String() {
				return nil, ErrTarget
			}
			c, err := m.dialTarget(ctx, g, f)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	}
}

func externalHost(g *listener) string {
	if g.record.Listen == 443 {
		return g.fqdn
	}
	return net.JoinHostPort(g.fqdn, strconv.Itoa(int(g.record.Listen)))
}

func validRequest(r *http.Request, g *listener) bool {
	host := externalHost(g)
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method == http.MethodConnect ||
		r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" ||
		!strings.HasPrefix(r.RequestURI, "/") && !(r.RequestURI == "*" && r.Method == http.MethodOptions) ||
		!strings.EqualFold(r.Host, host) && !(g.record.Listen == 443 && strings.EqualFold(r.Host, host+":443")) {
		return false
	}
	if _, err := url.QueryUnescape(r.URL.RawQuery); err != nil {
		return false
	}
	upgrade := false
	for _, v := range r.Header.Values("Connection") {
		for token := range strings.SplitSeq(v, ",") {
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "upgrade":
				upgrade = true
			case "origin", "cookie", "authorization", "host", "sec-websocket-version", "sec-websocket-key":
				return false
			}
		}
	}
	values := r.Header.Values("Upgrade")
	if !upgrade {
		return len(values) == 0
	}
	if len(values) != 1 || !strings.EqualFold(values[0], "websocket") || r.Method != http.MethodGet ||
		len(r.Header.Values("Sec-WebSocket-Version")) != 1 || r.Header.Get("Sec-WebSocket-Version") != "13" ||
		len(r.Header.Values("Sec-WebSocket-Key")) != 1 {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	return err == nil && len(key) == 16
}

func rewriteRequest(p *httputil.ProxyRequest, g *listener) {
	out := p.Out
	out.URL.Scheme, out.URL.Host = "http", g.target.String()
	// Preserve application-signed query strings and escaped path bytes.
	// validRequest has already checked the percent encoding.
	out.URL.RawQuery = p.In.URL.RawQuery
	out.Host = externalHost(g)
	out.Trailer = nil
	for key := range out.Header {
		k := strings.ToLower(key)
		if k == "forwarded" || k == "x-real-ip" || k == "remote-user" || k == "x-remote-user" || k == "x-user" || k == "x-original-url" || k == "x-rewrite-url" ||
			strings.HasPrefix(k, "x-forwarded-") || strings.HasPrefix(k, "tailscale-") || strings.HasPrefix(k, "x-tailscale-") ||
			strings.HasPrefix(k, "x-hoopa-") || strings.HasPrefix(k, "x-auth-request-") || strings.HasPrefix(k, "x-authenticated-") {
			delete(out.Header, key)
		}
	}
	out.Header.Set("X-Forwarded-Host", out.Host)
	out.Header.Set("X-Forwarded-Proto", "https")
}

func (m *Manager) serveHTTP(g *listener, f *flow, conn *tls.Conn) {
	// net/http and ReverseProxy errors can include arbitrary request data.
	// Keep only category counters and never pass raw errors to the logger.
	silent := log.New(io.Discard, "", 0)
	proxy := &httputil.ReverseProxy{
		Transport: f.transport, ErrorLog: silent,
		Rewrite: func(p *httputil.ProxyRequest) { rewriteRequest(p, g) },
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols && (!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(resp.Request.Header.Get("Upgrade"), "websocket")) {
				return ErrTarget
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			m.mu.Lock()
			g.record.Counts.TargetFailures++
			m.mu.Unlock()
			http.Error(w, "target_unavailable", http.StatusBadGateway)
		},
	}
	srv := &http.Server{
		BaseContext: func(net.Listener) context.Context { return f.ctx },
		ErrorLog:    silent, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
		DisableGeneralOptionsHandler: true, IdleTimeout: 90 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !m.startWork(g, f) {
				return
			}
			defer f.work.Done()
			if !validRequest(r, g) {
				w.Header().Set("Connection", "close")
				http.Error(w, "invalid_request", http.StatusBadRequest)
				return
			}
			if !m.recheck(r.Context(), g, f, f.peer) {
				f.cancel()
				return
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	_ = srv.Serve(&singleListener{ctx: f.ctx, conn: conn})
}
