package notify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const (
	defaultSendTimeout = 5 * time.Second
	maxDingTalkAckSize = 16 * 1024
)

// ErrRedirectBlocked is returned by the notification client's redirect policy.
var ErrRedirectBlocked = errors.New("redirect_blocked")

// ClientBuilder selects the HTTP transport for a frozen fetch mode. A nil
// builder supports direct requests only. For byte-level write tracking, use an
// *http.Transport. Other transports can report completed writes through
// the httptrace WroteRequest hook.
type ClientBuilder func(fetch store.FetchConfig, timeout time.Duration) (*http.Client, error)

// SendOutcome describes one attempt. Ambiguous is per attempt. The worker
// combines it with the delivery's persisted ambiguity flag on completion.
type SendOutcome struct {
	Status       string
	Reason       string
	HTTPStatus   *int
	WroteAnyByte bool
	Ambiguous    bool
	Confirmed    bool
}

// Send performs one bounded POST using the frozen target. now is the signing
// time for this attempt. Reasons contain only safe, stable classifications.
func Send(ctx context.Context, target FrozenTarget, ev RenderEvent, now time.Time, buildClient ClientBuilder) SendOutcome {
	if isTerminalLogTarget(target) {
		return SendOutcome{Status: "failed", Reason: "builtin_channel_not_testable"}
	}
	if target.Fetch.Mode == "" {
		target.Fetch.Mode = "direct"
	}
	contents := make(map[string]verifiedSecretFile, 3)
	for _, ref := range []struct {
		path, digest string
		required     bool
	}{
		{target.URLFile, target.URLFileSHA256, true},
		{target.SecretFile, target.SecretFileSHA256, false},
		{target.HeadersFile, target.HeadersFileSHA256, false},
	} {
		if !ref.required && ref.path == "" && ref.digest == "" {
			continue
		}
		file, ok := contents[ref.path]
		if !ok {
			var err error
			file, err = readVerifiedSecretFileOnce(ref.path)
			if err != nil {
				return secretChangedOutcome()
			}
			contents[ref.path] = file
		}
		if file.digest != ref.digest {
			return secretChangedOutcome()
		}
	}
	urlBytes := contents[target.URLFile].data
	if _, err := webhookOrigin(urlBytes, ChannelConfig{
		Fetch: target.Fetch, AllowInsecureLoopback: target.AllowInsecureLoopback,
	}); err != nil {
		return SendOutcome{Status: "failed", Reason: "invalid_webhook_url"}
	}
	rawURL := strings.TrimSpace(string(urlBytes))
	if target.ChannelType == "dingtalk" && target.SecretFile != "" {
		secret := string(contents[target.SecretFile].data)
		signedURL, _, _, err := SignDingTalkURL(rawURL, secret, now)
		if err != nil {
			return SendOutcome{Status: "failed", Reason: "invalid_webhook_url"}
		}
		rawURL = signedURL
	}
	headers := make(http.Header)
	if target.HeadersFile != "" {
		raw := contents[target.HeadersFile].data
		var values map[string]string
		if err := validateHeaderFile(raw); err != nil || yaml.Unmarshal(raw, &values) != nil {
			return SendOutcome{Status: "failed", Reason: "invalid_webhook_headers"}
		}
		for name, value := range values {
			headers.Set(name, value)
		}
	}
	headers.Set("Content-Type", "application/json; charset=utf-8")

	body, err := RenderPayload(target, ev)
	if err != nil {
		return SendOutcome{Status: "failed", Reason: "invalid_webhook_payload"}
	}
	timeout := time.Duration(target.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultSendTimeout
	}
	explicitProxy := target.Fetch.Mode == "route" || target.Fetch.Mode == "proxy_url"
	if explicitProxy && buildClient == nil {
		return SendOutcome{Status: "failed", Reason: "route_unavailable"}
	}
	if target.Fetch.Mode != "proxy_url" {
		if err := target.Fetch.Validate(); err != nil {
			return SendOutcome{Status: "failed", Reason: "transport_error"}
		}
	}
	client := &http.Client{}
	if buildClient != nil {
		client, err = buildClient(target.Fetch, timeout)
		if err != nil {
			return transportFailure(err, false)
		}
		if client == nil {
			return transportFailure(nil, false)
		}
		if explicitProxy && client.Transport == nil {
			return SendOutcome{Status: "failed", Reason: "route_unavailable"}
		}
	}
	return sendPOST(ctx, client, timeout, rawURL, headers, body, target.ChannelType)
}

type verifiedSecretFile struct {
	data   []byte
	digest string
}

func readVerifiedSecretFileOnce(path string) (verifiedSecretFile, error) {
	// The configuration reader verifies the opened FD and bounds the read.
	data, err := readNotifySecretFile(path)
	if err != nil {
		return verifiedSecretFile{}, err
	}
	sum := sha256.Sum256(data)
	return verifiedSecretFile{data: data, digest: hex.EncodeToString(sum[:])}, nil
}

func secretChangedOutcome() SendOutcome {
	return SendOutcome{Status: "secret_changed", Reason: "channel_secret_changed_after_enqueue"}
}

func transportFailure(err error, wrote bool) SendOutcome {
	if wrote {
		return SendOutcome{Status: "unconfirmed", Reason: "indeterminate_ack", WroteAnyByte: true, Ambiguous: true}
	}
	var routeErr *route.UnavailableError
	if errors.As(err, &routeErr) {
		return SendOutcome{Status: "failed", Reason: "route_unavailable"}
	}
	return SendOutcome{Status: "failed", Reason: "transport_error"}
}

func sendPOST(ctx context.Context, template *http.Client, timeout time.Duration, rawURL string, headers http.Header, body []byte, channelType string) SendOutcome {
	var wroteAnyByte atomic.Bool
	var wireStatus atomic.Int32
	var requestConn atomic.Pointer[writeTrackingConn]
	_, usesHTTPTransport := template.Transport.(*http.Transport)
	trackedTransport := template.Transport == nil || usesHTTPTransport
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			// The connection now carries the webhook request. Proxy and TLS
			// handshakes have already finished.
			if conn, ok := info.Conn.(*writeTrackingConn); ok {
				conn.armed.Store(true)
				requestConn.Store(conn)
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if !trackedTransport && info.Err == nil {
				wroteAnyByte.Store(true)
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return SendOutcome{Status: "failed", Reason: "invalid_webhook_url"}
	}
	req.Header = headers
	req.GetBody = nil // A delivery attempt must never replay a POST automatically.

	client := *template
	client.Timeout = timeout
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirectBlocked }
	transport := client.Transport
	if transport == nil {
		transport = &http.Transport{
			DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
			TLSHandshakeTimeout:    timeout,
			MaxResponseHeaderBytes: 1 << 20,
		}
	}
	if base, ok := transport.(*http.Transport); ok {
		tracked, err := trackRequestIO(req, base, timeout, &wroteAnyByte, &wireStatus)
		if err != nil {
			return transportFailure(err, false)
		}
		defer tracked.CloseIdleConnections()
		transport = tracked
	}

	// net/http can return an error with no response when a 3xx Location
	// cannot be parsed. Retain the status observed at the transport boundary.
	var status int
	client.Transport = notificationRoundTripper(func(req *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(req)
		if resp != nil {
			status = resp.StatusCode
		}
		return resp, err
	})
	resp, err := client.Do(req)
	if resp != nil {
		defer resp.Body.Close()
		status = resp.StatusCode
	}
	if status == 0 {
		status = int(wireStatus.Load())
	}
	var httpStatus *int
	if status != 0 {
		httpStatus = &status
	}
	outcome := SendOutcome{Status: "failed", HTTPStatus: httpStatus}
	switch {
	case (status >= 300 && status < 400) || errors.Is(err, ErrRedirectBlocked):
		outcome.Reason = "redirect_blocked"
	case status != 0 && (status < 200 || status >= 300):
		outcome.Reason = "http_error"
	case err != nil:
		outcome = transportFailure(err, finishWriteTracking(requestConn.Load(), &wroteAnyByte) || status != 0)
		outcome.HTTPStatus = httpStatus
		return outcome
	case channelType == "dingtalk":
		code, ok := dingTalkAck(resp)
		switch {
		case !ok:
			outcome.Status, outcome.Reason, outcome.Ambiguous = "unconfirmed", "indeterminate_ack", true
		case code != 0:
			outcome.Reason = "dingtalk_errcode"
		default:
			outcome.Status, outcome.Confirmed = "confirmed", true
		}
	default:
		outcome.Status, outcome.Confirmed = "confirmed", true
	}
	outcome.WroteAnyByte = finishWriteTracking(requestConn.Load(), &wroteAnyByte)
	return outcome
}

func dingTalkAck(resp *http.Response) (int, bool) {
	body, err := store.ReadBounded(resp.Body, maxDingTalkAckSize)
	if err != nil {
		return 0, false
	}
	var ack map[string]json.RawMessage
	if json.Unmarshal(body, &ack) != nil {
		return 0, false
	}
	var code *int
	if json.Unmarshal(ack["errcode"], &code) != nil || code == nil {
		return 0, false
	}
	return *code, true
}

type notificationRoundTripper func(*http.Request) (*http.Response, error)

func (fn notificationRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type writeTrackingConn struct {
	net.Conn
	armed      atomic.Bool
	wrote      *atomic.Bool
	writeMu    sync.Mutex
	status     *atomic.Int32
	line       [16]byte
	lineLen    int
	interim    bool
	statusDone bool
}

func (c *writeTrackingConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.Conn.Write(p)
	if n > 0 && c.armed.Load() {
		c.wrote.Store(true)
	}
	return n, err
}

func (c *writeTrackingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.armed.Load() && !c.statusDone {
		c.readStatusLine(p[:n])
	}
	return n, err
}

func (c *writeTrackingConn) readStatusLine(p []byte) {
	for _, b := range p {
		if b != '\n' {
			// Keep only the version and status prefix. The reason phrase
			// may be long, and the parser allows spaces before the code.
			if b == ' ' && c.lineLen > 0 && c.line[c.lineLen-1] == ' ' {
				continue
			}
			if c.lineLen < len(c.line) {
				c.line[c.lineLen] = b
				c.lineLen++
			}
			continue
		}
		line := strings.TrimSuffix(string(c.line[:c.lineLen]), "\r")
		c.lineLen = 0
		if c.interim {
			c.interim = line != ""
			continue
		}
		version, status, ok := strings.Cut(line, " ")
		status, _, _ = strings.Cut(strings.TrimLeft(status, " "), " ")
		_, _, validVersion := http.ParseHTTPVersion(version)
		code, err := strconv.Atoi(status)
		if !ok || !validVersion || err != nil || len(status) != 3 || code < 100 {
			c.statusDone = true
			return
		}
		if code < 200 && code != http.StatusSwitchingProtocols {
			c.interim = true
			continue
		}
		c.status.Store(int32(code))
		c.statusDone = true
		return
	}
}

func trackRequestIO(req *http.Request, base *http.Transport, timeout time.Duration, wrote *atomic.Bool, status *atomic.Int32) (*http.Transport, error) {
	transport := base.Clone()
	transport.DisableKeepAlives = true
	// Track HTTP/1.1 response lines, including responses whose remaining
	// headers are truncated before net/http can return a Response.
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	transport.TLSNextProto = nil
	dial := transport.DialContext
	if dial == nil {
		if transport.Dial != nil {
			dial = func(_ context.Context, network, addr string) (net.Conn, error) {
				return transport.Dial(network, addr)
			}
		} else {
			dial = (&net.Dialer{}).DialContext
		}
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("webhook dialer returned no connection")
		}
		return &writeTrackingConn{Conn: conn, wrote: wrote, status: status}, nil
	}
	customTLS := transport.DialTLSContext
	if customTLS == nil && transport.DialTLS != nil {
		customTLS = func(_ context.Context, network, addr string) (net.Conn, error) {
			return transport.DialTLS(network, addr)
		}
	}
	var proxy *url.URL
	if req.URL.Scheme == "https" && transport.Proxy != nil {
		var err error
		proxy, err = transport.Proxy(req)
		if err != nil {
			return nil, err
		}
		// The TLS dial below opens the tunnel first so tracking can wrap the
		// endpoint's decrypted stream, even when going through a proxy.
		transport.Proxy = nil
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var conn net.Conn
		var err error
		switch {
		case proxy != nil:
			conn, err = openWebhookTunnel(ctx, base, proxy, network, addr, dial, customTLS)
		case customTLS != nil:
			conn, err = customTLS(ctx, network, addr)
		default:
			conn, err = dial(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("webhook dialer returned no connection")
		}
		if proxy != nil || customTLS == nil {
			conn = webhookTLSClient(conn, base.TLSClientConfig, addr)
		}
		if err := handshakeWebhookTLS(ctx, conn, base.TLSHandshakeTimeout); err != nil {
			return nil, err
		}
		return &writeTrackingConn{Conn: conn, wrote: wrote, status: status}, nil
	}
	return transport, nil
}

type webhookDialFunc func(context.Context, string, string) (net.Conn, error)

func webhookTLSClient(conn net.Conn, template *tls.Config, addr string) *tls.Conn {
	config := &tls.Config{}
	if template != nil {
		config = template.Clone()
	}
	if config.ServerName == "" {
		config.ServerName, _, _ = net.SplitHostPort(addr)
	}
	config.NextProtos = []string{"http/1.1"}
	return tls.Client(conn, config)
}

func handshakeWebhookTLS(ctx context.Context, conn net.Conn, timeout time.Duration) error {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		closeWebhookConn(conn)
		return err
	}
	return nil
}

func openWebhookTunnel(ctx context.Context, base *http.Transport, proxy *url.URL, network, addr string, dial, customTLS webhookDialFunc) (net.Conn, error) {
	proxyAddr := proxy.Host
	if proxy.Port() == "" {
		port := "80"
		switch proxy.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		}
		proxyAddr = net.JoinHostPort(proxy.Hostname(), port)
	}
	proxyDial := dial
	if proxy.Scheme == "https" && customTLS != nil {
		proxyDial = customTLS
	}
	conn, err := proxyDial(ctx, network, proxyAddr)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("webhook proxy dialer returned no connection")
	}
	if proxy.Scheme == "https" {
		if customTLS == nil {
			conn = webhookTLSClient(conn, base.TLSClientConfig, proxyAddr)
		}
		if err := handshakeWebhookTLS(ctx, conn, base.TLSHandshakeTimeout); err != nil {
			return nil, err
		}
	}

	stop := context.AfterFunc(ctx, func() { closeWebhookConn(conn) })
	defer stop()
	if proxy.Scheme == "socks5" || proxy.Scheme == "socks5h" {
		err = connectWebhookSOCKS(conn, addr)
	} else {
		err = connectWebhookHTTP(ctx, conn, base, proxy, addr)
	}
	if err != nil {
		closeWebhookConn(conn)
		return nil, err
	}
	return conn, nil
}

func connectWebhookHTTP(ctx context.Context, conn net.Conn, base *http.Transport, proxy *url.URL, addr string) error {
	headers := base.ProxyConnectHeader.Clone()
	if base.GetProxyConnectHeader != nil {
		var err error
		headers, err = base.GetProxyConnectHeader(ctx, proxy, addr)
		if err != nil {
			return err
		}
		headers = headers.Clone()
	}
	connect := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: headers}
	if proxy.User != nil {
		if connect.Header == nil {
			connect.Header = make(http.Header)
		}
		password, _ := proxy.User.Password()
		connect.SetBasicAuth(proxy.User.Username(), password)
		connect.Header.Set("Proxy-Authorization", connect.Header.Get("Authorization"))
		connect.Header.Del("Authorization")
	}
	if err := connect.Write(conn); err != nil {
		return err
	}
	limit := base.MaxResponseHeaderBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, limit)), connect)
	if err != nil {
		return err
	}
	if base.OnProxyConnectResponse != nil {
		if err := base.OnProxyConnectResponse(ctx, proxy, connect, resp); err != nil {
			return err
		}
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New("webhook proxy rejected CONNECT")
	}
	return nil
}

func connectWebhookSOCKS(conn net.Conn, addr string) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply[:2]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return errors.New("webhook SOCKS proxy requires unsupported authentication")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || len(host) > 255 {
		return errors.New("invalid webhook SOCKS destination")
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip.To4() != nil {
		req = append(append(req, 1), ip.To4()...)
	} else if ip != nil {
		req = append(append(req, 4), ip.To16()...)
	} else {
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = append(req, byte(portNumber>>8), byte(portNumber))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return errors.New("webhook SOCKS proxy rejected CONNECT")
	}
	var addressBytes int
	switch reply[3] {
	case 1:
		addressBytes = net.IPv4len
	case 4:
		addressBytes = net.IPv6len
	case 3:
		if _, err := io.ReadFull(conn, reply[:1]); err != nil {
			return err
		}
		addressBytes = int(reply[0])
	default:
		return errors.New("invalid webhook SOCKS proxy reply")
	}
	_, err = io.CopyN(io.Discard, conn, int64(addressBytes+2))
	return err
}

func closeWebhookConn(conn net.Conn) {
	for {
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			_ = conn.Close()
			return
		}
		conn = tlsConn.NetConn()
	}
}

func finishWriteTracking(conn *writeTrackingConn, wrote *atomic.Bool) bool {
	if conn != nil {
		// A response can arrive before the goroutine writing the request
		// returns from Write. Close the single-use connection to release any
		// blocked write, then wait for its byte count before reading the latch.
		closeWebhookConn(conn.Conn)
		conn.writeMu.Lock()
		conn.writeMu.Unlock()
	}
	return wrote.Load()
}
