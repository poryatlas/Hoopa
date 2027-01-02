package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
)

// ClientConfig binds this session to one verified direct child. VerifyPeer
// checks the original live child handle in addition to the kernel PID/UID check.
// OnStop initiates the supervisor's single reap path (after closing FD 4).
type ClientConfig struct {
	Sockets                        *SocketDir
	PluginPID                      uint32
	SpawnedAt                      time.Time
	HoopaVersion, TailscaleVersion string
	RequiredCapabilities           []string
	VerifyPeer                     func(*net.UnixConn, uint32) error
	DeathWriter                    io.Closer
	OnStop                         func()
	LabMode                        bool
}

type Client struct {
	config ClientConfig
	auth   session
	life   context.Context
	cancel context.CancelFunc
	once   sync.Once
}

func (c *Client) Close() {
	c.once.Do(func() {
		c.cancel()
		if c.config.DeathWriter != nil {
			c.config.DeathWriter.Close()
		}
		if c.config.OnStop != nil {
			c.config.OnStop()
		}
	})
}

func (c *Client) fail() error { c.Close(); return ErrAuthentication }

// connection owns exactly one exchange, except for the same-socket hello.
// The initially bounded reader also retains any bytes read beyond a 101.
type connection struct {
	*net.UnixConn
	limit                 *io.LimitedReader
	reader                *bufio.Reader
	stopContext, stopLife func() bool
}

func (p *connection) Close() error {
	p.stopContext()
	p.stopLife()
	return p.UnixConn.Close()
}
func (p *connection) Read(b []byte) (int, error) { return p.reader.Read(b) }

func (c *Client) dial(ctx context.Context, name string, deadline time.Time) (*connection, error) {
	if c.life.Err() != nil {
		return nil, ErrAuthentication
	}
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := c.config.Sockets.verify(name); err != nil {
		c.Close()
		return nil, err
	}
	path := c.config.Sockets.ControlPath()
	if name == "d" {
		path = c.config.Sockets.DataPath()
	}
	raw, err := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	conn := raw.(*net.UnixConn)
	limit := &io.LimitedReader{R: conn}
	p := &connection{UnixConn: conn, limit: limit, reader: bufio.NewReader(limit)}
	closeConn := func() { conn.Close() }
	p.stopContext = context.AfterFunc(ctx, closeConn)
	p.stopLife = context.AfterFunc(c.life, closeConn)
	pid, uid, credErr := platform.UnixPeerCredentials(conn)
	if credErr != nil || pid != int(c.config.PluginPID) || uid != os.Geteuid() || conn.SetDeadline(deadline) != nil || c.config.VerifyPeer(conn, c.config.PluginPID) != nil || c.config.Sockets.verify(name) != nil {
		p.Close()
		return nil, c.fail()
	}
	return p, nil
}

// Marshal only registered origin-form targets. No proxy, redirect, retry,
// compression, pipelining or ambient HTTP transport configuration applies.
func request(path string, in any) (*http.Request, []byte, error) {
	method := "GET"
	var body []byte
	if in != nil {
		method = "POST"
		var err error
		body, err = jsonv2.Marshal(in, jsonv2.Deterministic(true))
		limit := MaxRequestBytes
		if path == "/v2/policy/prepare" {
			limit = MaxPrepareBytes
		}
		if err != nil || len(body) > limit {
			return nil, nil, ErrInvalidRequest
		}
	}
	r, err := http.NewRequest(method, "http://hoopa-ring"+path, nil)
	if err != nil || r.URL.RequestURI() != path {
		return nil, nil, ErrInvalidRequest
	}
	r.Header.Set("Host", "hoopa-ring")
	r.Header.Set("Content-Length", decimal(uint64(len(body))))
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r, body, nil
}

func (p *connection) exchange(r *http.Request, body []byte) (*http.Response, error) {
	var buf bytes.Buffer
	buf.WriteString(r.Method + " " + r.URL.RequestURI() + " HTTP/1.1\r\n")
	if err := r.Header.Write(&buf); err != nil {
		return nil, err
	}
	buf.WriteString("\r\n")
	if buf.Len() > MaxHeaderBytes {
		return nil, ErrInvalidRequest
	}
	if _, err := p.Write(buf.Bytes()); err != nil {
		return nil, err
	}
	if len(body) > 0 {
		if _, err := p.Write(body); err != nil {
			return nil, err
		}
	}
	p.limit.N = MaxHeaderBytes - int64(p.reader.Buffered())
	res, err := http.ReadResponse(p.reader, r)
	if err != nil {
		return nil, err
	}
	if res.Proto != "HTTP/1.1" || len(res.Header.Values("Content-Encoding")) != 0 || len(res.Trailer) != 0 {
		return nil, ErrAuthentication
	}
	p.limit.N = math.MaxInt64
	return res, nil
}

func readBody(res *http.Response) ([]byte, error) {
	if res.ContentLength > MaxResponseBytes {
		return nil, ErrAuthentication
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxResponseBytes+1))
	if err != nil || len(body) > MaxResponseBytes {
		return nil, ErrAuthentication
	}
	res.Body.Close()
	return body, nil
}

// json/v2 rejects duplicate names, unknown members, invalid UTF-8 and
// overflowing numbers. Also enforce presence and explicit nullability.
func strict(data []byte, dst any) error {
	var obj map[string]any
	if jsonv2.Unmarshal(data, dst, jsonv2.RejectUnknownMembers(true)) != nil ||
		jsonv2.Unmarshal(data, &obj) != nil || obj == nil || !required(obj, reflect.TypeOf(dst).Elem()) {
		return ErrAuthentication
	}
	return nil
}
func required(v any, t reflect.Type) bool {
	if t == reflect.TypeFor[json.RawMessage]() {
		return v != nil
	}
	if v == nil {
		return t.Kind() == reflect.Pointer
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := v.(map[string]any)
		if !ok {
			return false
		}
		for field := range t.Fields() {
			name, opt, _ := strings.Cut(field.Tag.Get("json"), ",")
			value, ok := obj[name]
			if !ok && (opt == "omitempty" || opt == "omitzero") {
				continue
			}
			if !ok || (field.Type == reflect.TypeFor[*IPCError]() && value == nil) || !required(value, field.Type) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		for _, x := range v.([]any) {
			if !required(x, t.Elem()) {
				return false
			}
		}
	case reflect.Map:
		for _, x := range v.(map[string]any) {
			if !required(x, t.Elem()) {
				return false
			}
		}
	}
	return true
}

func result(data []byte, instance, id string, generation uint64, status, want int, out any) error {
	var e Envelope
	if strict(data, &e) != nil || e.Protocol != Protocol || e.InstanceID != instance || e.AuthGeneration != generation ||
		decode(e.RequestID, 16) == nil || id != "" && e.RequestID != id || e.OK != (e.Error == nil) || e.OK != (e.Result != nil) {
		return ErrAuthentication
	}
	if e.Error != nil {
		if status != e.Error.HTTPStatus() {
			return ErrAuthentication
		}
		return e.Error
	}
	if status != want || out == nil {
		return ErrAuthentication
	}
	return strict(e.Result, out)
}

func (p *connection) hello(in any) ([]byte, error) {
	r, body, err := request("/v2/hello", in)
	if err != nil {
		return nil, err
	}
	res, err := p.exchange(r, body)
	if err != nil || res.StatusCode != 200 {
		return nil, ErrAuthentication
	}
	return readBody(res)
}

// Hello consumes the one-time key even on failure. The supervisor waits for
// child socket readiness before calling Hello; SpawnedAt includes that wait.
func Hello(ctx context.Context, cfg ClientConfig, b *BootstrapRecord) (*Client, error) {
	life, cancel := context.WithCancel(context.Background())
	c := &Client{config: cfg, life: life, cancel: cancel}
	if b == nil {
		return nil, c.fail()
	}
	defer clear(b.Key[:])
	end := cfg.SpawnedAt.Add(5 * time.Second)
	if cfg.Sockets == nil || cfg.VerifyPeer == nil || cfg.DeathWriter == nil || cfg.OnStop == nil ||
		cfg.PluginPID == 0 || cfg.HoopaVersion == "" || cfg.TailscaleVersion == "" || cfg.SpawnedAt.After(time.Now()) ||
		!time.Now().Before(end) || b.Protocol != Protocol || b.Key == [32]byte{} {
		return nil, c.fail()
	}
	p, err := c.dial(ctx, "c", end)
	if err != nil {
		c.Close()
		return nil, err
	}
	defer p.Close()
	if challenge := time.Now().Add(3 * time.Second); challenge.Before(end) {
		end = challenge
	}
	if p.SetDeadline(end) != nil {
		return nil, c.fail()
	}
	id := encode(b.InstanceID[:])
	challenge := HelloChallengeRequest{"challenge", Protocol, cfg.HoopaVersion, id, encode(randomBytes(32))}
	raw, err := p.hello(challenge)
	var response HelloChallengeResponse
	if err != nil || strict(raw, &response) != nil || response.TailscaleVersion != cfg.TailscaleVersion || p.reader.Buffered() != 0 {
		return nil, c.fail()
	}
	required := make([]string, 0, len(cfg.RequiredCapabilities)+1)
	required = append(required, cfg.RequiredCapabilities...)
	required = append(required, CapabilityClockPolicyV2)
	transcript, err := helloTranscript(challenge, response, b.ParentPID, cfg.PluginPID, required)
	defer clear(transcript)
	if err != nil || !hmac.Equal(decode(response.NonceProof, 32), helloProof(b.Key, "challenge", "plugin", transcript)) {
		return nil, c.fail()
	}
	keys, err := deriveKeys(b.Key, transcript, b.InstanceID[:])
	if err != nil {
		return nil, c.fail()
	}
	finish := HelloFinishRequest{"finish", Protocol, cfg.HoopaVersion, id, encode(helloProof(b.Key, "finish", "daemon", transcript))}
	raw, err = p.hello(finish)
	var ack HelloFinishResponse
	if err != nil || result(raw, id, "", 0, 200, 200, &ack) != nil ||
		!hmac.Equal(decode(ack.NonceProof, 32), helloProof(keys.controlResponse, "ack", "plugin", transcript)) ||
		ctx.Err() != nil || !time.Now().Before(end) {
		return nil, c.fail()
	}
	c.auth.instance = id
	c.auth.keys = keys
	return c, nil
}

const ordinaryTimeout = 3 * time.Second

// BudgetExhaustedError wraps a 429 budget_exhausted IPCError when the plugin
// supplies a valid Retry-After header.
type BudgetExhaustedError struct {
	*IPCError
	RetryAfterMS uint64
}

func (e *BudgetExhaustedError) Unwrap() error { return e.IPCError }

func (c *Client) control(ctx context.Context, path string, gen uint64, hash string, in, out any, status int, timeout time.Duration) (*connection, *http.Response, error) {
	r, body, err := request(path, in)
	if err != nil {
		return nil, nil, err
	}
	defer clear(body)
	p, err := c.dial(ctx, "c", time.Now().Add(timeout))
	if err != nil {
		return nil, nil, err
	}
	streaming := false
	defer func() {
		if !streaming {
			p.Close()
		}
	}()
	a, err := c.auth.signRequest(r, body, gen, hash, uint64(time.Now().UnixMilli()))
	if err != nil {
		return nil, nil, err
	}
	res, err := p.exchange(r, body)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, c.fail()
	}
	watch := out == nil && res.StatusCode == 200
	var raw []byte
	if !watch {
		raw, err = readBody(res)
	}
	if err != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil || c.auth.verifyResponse(a, res, raw) != nil || c.life.Err() != nil {
		return nil, nil, c.fail()
	}
	if watch {
		if single(res.Header, "Content-Type") != "application/x-ndjson" || p.SetDeadline(time.Time{}) != nil {
			return nil, nil, c.fail()
		}
		streaming = true
		return p, res, nil
	}
	err = result(raw, c.auth.instance, a.id, gen, res.StatusCode, status, out)
	if errors.Is(err, ErrAuthentication) {
		return nil, nil, c.fail()
	}
	if res.StatusCode == http.StatusTooManyRequests {
		var ipcErr *IPCError
		if errors.As(err, &ipcErr) && ipcErr.Code == "budget_exhausted" {
			if ra := single(res.Header, "Retry-After"); ra != "" {
				if secs, parseErr := strconv.ParseUint(ra, 10, 64); parseErr == nil && secs > 0 && secs <= math.MaxUint64/1000 {
					return nil, nil, &BudgetExhaustedError{IPCError: ipcErr, RetryAfterMS: secs * 1000}
				}
			}
		}
	}
	return nil, nil, err
}

func (c *Client) call(ctx context.Context, path string, gen uint64, hash string, in, out any, status int, timeout time.Duration) error {
	_, _, err := c.control(ctx, path, gen, hash, in, out, status, timeout)
	return err
}

func (c *Client) Up(ctx context.Context, gen uint64, in UpRequest) (UpResponse, error) {
	if in.TestControlURL != "" || in.TestControlCAPEM != "" {
		u, err := url.Parse(in.TestControlURL)
		if !c.config.LabMode || in.TestControlCAPEM == "" || err != nil || u.User != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
			return UpResponse{}, ErrInvalidRequest
		}
	}
	var out UpResponse
	err := c.call(ctx, "/v2/up", gen, "", in, &out, 202, ordinaryTimeout)
	return out, err
}
func (c *Client) Login(ctx context.Context, gen uint64, in LoginRequest) (LoginResponse, error) {
	if len(in.AuthKey) > 16<<10 {
		return LoginResponse{}, ErrInvalidRequest
	}
	var out LoginResponse
	err := c.call(ctx, "/v2/login", gen, "", in, &out, 202, ordinaryTimeout)
	return out, err
}
func (c *Client) Status(ctx context.Context, gen uint64, summary bool) (StatusResponse, error) {
	path := "/v2/status"
	if summary {
		path += "?view=summary"
	}
	var out StatusResponse
	err := c.call(ctx, path, gen, "", nil, &out, 200, ordinaryTimeout)
	return out, err
}
func (c *Client) PolicyRevoke(ctx context.Context, in RevokeRequest) (RevokeResponse, error) {
	if decode(in.PolicyHash, 32) == nil {
		return RevokeResponse{}, ErrPolicyHash
	}
	var out RevokeResponse
	err := c.call(ctx, "/v2/policy/revoke", in.AuthGeneration, in.PolicyHash, in, &out, 200, ordinaryTimeout)
	if err == nil && out.PolicyHash != in.PolicyHash {
		return RevokeResponse{}, c.fail()
	}
	return out, err
}
func (c *Client) PolicyPrepare(ctx context.Context, in PrepareRequest) (PrepareResponse, error) {
	digest, err := PolicyDigest(in.Policy)
	if err != nil {
		return PrepareResponse{}, err
	}
	if digest != in.PolicyHash {
		return PrepareResponse{}, ErrPolicyHash
	}
	var out PrepareResponse
	err = c.call(ctx, "/v2/policy/prepare", in.AuthGeneration, in.PolicyHash, in, &out, 200, ordinaryTimeout)
	if err == nil && (out.State != "READY" || out.InstanceID != c.auth.instance || out.AuthGeneration != in.AuthGeneration || out.PolicyHash != digest) {
		return PrepareResponse{}, c.fail()
	}
	return out, err
}
func (c *Client) PolicyCommit(ctx context.Context, in CommitRequest) (CommitResponse, error) {
	permit := in.CommitPermit
	if decode(permit.ID, 16) == nil || permit.AuthGeneration != in.AuthGeneration || permit.InstanceID != c.auth.instance || permit.PolicyHash != in.PolicyHash || decode(in.PolicyHash, 32) == nil {
		return CommitResponse{}, &IPCError{Code: "commit_permit_invalid"}
	}
	var out CommitResponse
	err := c.call(ctx, "/v2/policy/commit", in.AuthGeneration, in.PolicyHash, in, &out, 200, ordinaryTimeout)
	if err == nil && (out.InstanceID != c.auth.instance || out.AuthGeneration != in.AuthGeneration || out.PolicyHash != in.PolicyHash) {
		return CommitResponse{}, c.fail()
	}
	return out, err
}
func (c *Client) Renew(ctx context.Context, in RenewRequest) (RenewResponse, error) {
	if !validChallenge(in.HeartbeatSeq, in.Challenge) || in.TTLMS == 0 || in.TTLMS > 13000 {
		return RenewResponse{}, ErrInvalidRequest
	}
	var out RenewResponse
	err := c.call(ctx, "/v2/renew", in.AuthGeneration, "", in, &out, 200, ordinaryTimeout)
	if err == nil && (out.AcceptedHeartbeatSeq != in.HeartbeatSeq || out.Challenge != in.Challenge || out.EffectiveNotAfterUnixMS > in.NotAfterUnixMS || out.EffectiveNotAfterUnixMS <= uint64(time.Now().UnixMilli())) {
		return RenewResponse{}, c.fail()
	}
	return out, err
}

func (c *Client) Inspect(ctx context.Context, gen uint64, in InspectRequest) (InspectResponse, error) {
	var out InspectResponse
	err := c.call(ctx, "/v2/inbound/inspect", gen, "", in, &out, 200, ordinaryTimeout)
	return out, err
}

func (c *Client) Certificate(ctx context.Context, gen uint64, in CertificateRequest) (CertificateResponse, error) {
	var out CertificateResponse
	err := c.call(ctx, "/v2/inbound/certificate", gen, "", in, &out, 200, ordinaryTimeout)
	return out, err
}

type Page struct {
	Cursor string
	Limit  uint64
}

func (c *Client) page(ctx context.Context, path string, gen uint64, p Page, out any) error {
	if p.Limit > 1000 {
		return ErrInvalidRequest
	}
	q := url.Values{}
	if p.Cursor != "" {
		q.Set("cursor", p.Cursor)
	}
	if p.Limit > 0 {
		q.Set("limit", decimal(p.Limit))
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.call(ctx, path, gen, "", nil, out, 200, ordinaryTimeout)
}
func (c *Client) InboundList(ctx context.Context, gen uint64, p Page) (InboundListResponse, error) {
	var out InboundListResponse
	err := c.page(ctx, "/v2/inbound/list", gen, p, &out)
	return out, err
}
func (c *Client) RelaySessions(ctx context.Context, gen uint64, p Page) (RelaySessionsResponse, error) {
	var out RelaySessionsResponse
	err := c.page(ctx, "/v2/relay/sessions", gen, p, &out)
	return out, err
}

var diagnosticID = regexp.MustCompile("^[0-9a-f]{32}$")

func validProbe(trigger, id string) bool {
	return (trigger == "explicit" || trigger == "background") && (id == "" || diagnosticID.MatchString(id))
}
func diagnosticTimeout(ms uint64) time.Duration {
	if ms == 0 {
		return ordinaryTimeout
	}
	return time.Duration(min(ms, uint64(60000)))*time.Millisecond + time.Second
}
func pingTimeout(samples, perSampleMS uint64) time.Duration {
	if perSampleMS == 0 {
		perSampleMS = 2000
	}
	totalMS := samples*perSampleMS + (samples-1)*250 + 1000
	return max(ordinaryTimeout, time.Duration(min(totalMS, uint64(20000)))*time.Millisecond)
}
func (c *Client) Ping(ctx context.Context, gen uint64, in PingRequest) (PingResponse, error) {
	if !validProbe(in.Trigger, in.DiagnosticRunID) || in.Samples < 1 || in.Samples > 10 || in.Method != "disco" && in.Method != "tsmp" {
		return PingResponse{}, ErrInvalidRequest
	}
	var out PingResponse
	err := c.call(ctx, "/v2/ping", gen, "", in, &out, 200, pingTimeout(in.Samples, in.TimeoutMS))
	return out, err
}
func (c *Client) ProbeTCP(ctx context.Context, gen uint64, in ProbeTCPRequest) (ProbeTCPResponse, error) {
	if !validProbe(in.Trigger, in.DiagnosticRunID) || in.Port == 0 || in.TimeoutMS > 5000 {
		return ProbeTCPResponse{}, ErrInvalidRequest
	}
	if in.TimeoutMS == 0 {
		in.TimeoutMS = 3000
	}
	var out ProbeTCPResponse
	err := c.call(ctx, "/v2/probe/tcp", gen, "", in, &out, 200, diagnosticTimeout(in.TimeoutMS))
	return out, err
}
func (c *Client) Netcheck(ctx context.Context, gen uint64, in NetcheckRequest) (NetcheckResponse, error) {
	if in.Source != "" && in.Source != "node" && in.Source != "standalone" || (in.Trigger != "" || in.Source == "standalone") && !validProbe(in.Trigger, "") {
		return NetcheckResponse{}, ErrInvalidRequest
	}
	timeout := diagnosticTimeout(in.TimeoutMS)
	if in.Source == "standalone" && in.TimeoutMS == 0 {
		timeout = 9 * time.Second
	}
	var out NetcheckResponse
	err := c.call(ctx, "/v2/netcheck", gen, "", in, &out, 200, timeout)
	return out, err
}
func (c *Client) Logout(ctx context.Context, gen uint64, in LogoutRequest) (LogoutResponse, error) {
	var out LogoutResponse
	err := c.call(ctx, "/v2/logout", gen, "", in, &out, 200, ordinaryTimeout)
	return out, err
}
func (c *Client) Shutdown(ctx context.Context, gen uint64, in ShutdownRequest) (ShutdownResponse, error) {
	var out ShutdownResponse
	err := c.call(ctx, "/v2/shutdown", gen, "", in, &out, 202, ordinaryTimeout)
	return out, err
}

// OpenTunnel hands ownership of one verified raw stream to the caller.
// Context cancellation bounds the handshake; Close and CloseWrite remain
// available after handoff. Closing the client also closes live streams.
func (c *Client) OpenTunnel(ctx context.Context, in TunnelOpenRequest) (net.Conn, error) {
	if in.StreamID == "" {
		in.StreamID = NewID()
	}
	if in.DialTimeoutMS == 0 {
		in.DialTimeoutMS = 5000
	}
	if decode(in.StreamID, 16) == nil || in.Destination.Host == "" || in.Destination.Port == 0 ||
		in.DiagnosticRunID != "" && !diagnosticID.MatchString(in.DiagnosticRunID) || in.DialTimeoutMS > math.MaxInt64/uint64(time.Millisecond) {
		return nil, ErrInvalidRequest
	}
	r, body, err := request("/v2/tunnel", in)
	if err != nil {
		return nil, err
	}
	p, err := c.dial(ctx, "d", time.Now().Add(time.Duration(in.DialTimeoutMS)*time.Millisecond))
	if err != nil {
		return nil, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			p.Close()
		}
	}()
	a, err := c.auth.signTunnel(r, body, in)
	if err != nil {
		return nil, err
	}
	res, err := p.exchange(r, body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 101 {
		// OPEN refusal is denial-only. It can never authorize a stream.
		data, err := readBody(res)
		if err == nil && res.StatusCode >= 400 {
			return nil, result(data, c.auth.instance, a.id, a.generation, res.StatusCode, 101, nil)
		}
		return nil, ErrAuthentication
	}
	if c.auth.verifyTunnel(a, res, in.Destination) != nil || !p.stopContext() || ctx.Err() != nil ||
		c.life.Err() != nil || p.SetDeadline(time.Time{}) != nil {
		return nil, ErrAuthentication
	}
	handedOff = true
	return p, nil
}

type WatchCursor struct {
	InstanceID string
	AfterSeq   uint64
}

// WatchStream is a single-reader NDJSON stream. Discard any pending snapshot
// on error; only snapshot_end makes a new snapshot and its watermark usable.
type WatchStream struct {
	conn                          *connection
	closer                        io.Closer
	lines                         *bufio.Reader
	instance, previous            string
	ready                         bool
	head, chunk, seen, generation uint64
	snapshot                      *SnapshotBegin
}

// NewWatchStream wraps an NDJSON WatchFrame stream reader for in-process testing
// while still enforcing the full decodeFrame and accept state machine.
func NewWatchStream(instance string, rc io.ReadCloser) *WatchStream {
	return &WatchStream{
		closer:   rc,
		lines:    bufio.NewReaderSize(rc, MaxWatchLine+1),
		instance: instance,
	}
}

func (c *Client) Watch(ctx context.Context, gen uint64, cursor *WatchCursor) (*WatchStream, error) {
	path := "/v2/watch"
	w := &WatchStream{instance: c.auth.instance}
	if cursor != nil {
		if decode(cursor.InstanceID, 16) == nil {
			return nil, ErrInvalidRequest
		}
		path += "?after_seq=" + decimal(cursor.AfterSeq) + "&watch_instance_id=" + cursor.InstanceID
		w.ready = cursor.InstanceID == w.instance
		if w.ready {
			w.head = cursor.AfterSeq
		} else {
			w.previous = cursor.InstanceID
		}
	}
	p, res, err := c.control(ctx, path, gen, "", nil, nil, 200, ordinaryTimeout)
	if err != nil {
		return nil, err
	}
	w.conn = p
	w.lines = bufio.NewReaderSize(res.Body, MaxWatchLine+1)
	return w, nil
}
func (w *WatchStream) Close() error {
	if w.closer != nil {
		return w.closer.Close()
	}
	return w.conn.Close()
}

func (f *WatchFrame) UnmarshalJSON(data []byte) error {
	decoded, err := decodeFrame(data)
	if err == nil {
		*f = decoded
	}
	return err
}

func decodeFrame(data []byte) (WatchFrame, error) {
	if len(data) > MaxWatchLine {
		return WatchFrame{}, ErrAuthentication
	}
	var raw watchFrame[json.RawMessage]
	if strict(data, &raw) != nil || decode(raw.InstanceID, 16) == nil {
		return WatchFrame{}, ErrAuthentication
	}
	f := WatchFrame{Type: raw.Type, Seq: raw.Seq, WatermarkSeq: raw.WatermarkSeq, InstanceID: raw.InstanceID, AuthGeneration: raw.AuthGeneration, ObservedAtUnixMS: raw.ObservedAtUnixMS}
	if (f.Type == "event") != (f.Seq != nil) || (f.Seq == nil) != (f.WatermarkSeq != nil) {
		return WatchFrame{}, ErrAuthentication
	}
	switch f.Type {
	case "snapshot_begin":
		f.Data = &SnapshotBegin{}
	case "snapshot_peers":
		f.Data = &SnapshotPeers{}
	case "snapshot_end":
		f.Data = &SnapshotEnd{}
	case "gap":
		f.Data = &Gap{}
	case "heartbeat":
		f.Data = &Heartbeat{}
	case "event":
		var event struct {
			Kind string `json:"kind"`
		}
		if jsonv2.Unmarshal(raw.Data, &event) != nil {
			return WatchFrame{}, ErrAuthentication
		}
		switch event.Kind {
		case "path_transition":
			f.Data = &PathTransition{}
		case "control_update":
			f.Data = &ControlUpdate{}
		case "relay_update":
			f.Data = &RelayUpdate{}
		case "gate_update":
			f.Data = &GateUpdate{}
		case "peer_directory_update":
			f.Data = &PeerDirectoryUpdate{}
		default:
			return WatchFrame{}, ErrAuthentication
		}
	default:
		return WatchFrame{}, ErrAuthentication
	}
	if err := strict(raw.Data, f.Data); err != nil {
		return WatchFrame{}, err
	}
	switch d := f.Data.(type) {
	case *PeerDirectoryUpdate:
		if d.Action != "upsert" && d.Action != "remove" || (d.Action == "upsert") != (d.Peer != nil) || d.Peer != nil && d.Peer.PeerStableID != d.PeerStableID {
			return WatchFrame{}, ErrAuthentication
		}
	case *GateUpdate:
		if d.State != "open" && d.State != "closed" && d.State != "expired" {
			return WatchFrame{}, ErrAuthentication
		}
	}
	return f, nil
}

func (w *WatchStream) accept(f WatchFrame) bool {
	if f.InstanceID != w.instance {
		return false
	}
	if f.Seq != nil {
		if !w.ready || w.head == math.MaxUint64 || *f.Seq != w.head+1 {
			return false
		}
		w.head++
		return true
	}
	head := *f.WatermarkSeq
	if w.snapshot != nil && (head != w.head || f.AuthGeneration != w.generation) {
		return false
	}
	switch d := f.Data.(type) {
	case *Gap:
		if w.snapshot != nil || head != d.HeadSeq || head < w.head || d.PreviousInstanceID != w.previous {
			return false
		}
		if w.previous == "" && (d.MissingFrom == nil || d.MissingTo == nil || *d.MissingFrom > *d.MissingTo || *d.MissingTo > head) {
			return false
		}
		w.previous = ""
		w.ready = false
		w.head = head
	case *SnapshotBegin:
		if w.snapshot != nil || w.ready || w.previous != "" || head < w.head || (d.PeerTotal == 0) != (d.ChunkCount == 0) || d.ChunkCount > d.PeerTotal {
			return false
		}
		snapshot := *d
		w.snapshot, w.head, w.chunk, w.seen, w.ready, w.generation = &snapshot, head, 0, 0, false, f.AuthGeneration
	case *SnapshotPeers:
		if w.snapshot == nil || d.ChunkIndex != w.chunk || w.chunk >= w.snapshot.ChunkCount || len(d.Peers) == 0 || uint64(len(d.Peers)) > w.snapshot.PeerTotal-w.seen {
			return false
		}
		w.seen += uint64(len(d.Peers))
		w.chunk++
	case *SnapshotEnd:
		if w.snapshot == nil || w.chunk != w.snapshot.ChunkCount || w.seen != w.snapshot.PeerTotal || d.PeerTotal != w.seen {
			return false
		}
		w.snapshot = nil
		w.ready = true
	case *Heartbeat:
		return w.ready && head == w.head
	default:
		return false
	}
	return true
}

func (w *WatchStream) Next() (WatchFrame, error) {
	line, err := w.lines.ReadSlice('\n')
	if err != nil {
		w.Close()
		if errors.Is(err, io.EOF) && (len(line) > 0 || !w.ready) {
			err = io.ErrUnexpectedEOF
		}
		return WatchFrame{}, err
	}
	f, err := decodeFrame(line[:len(line)-1])
	if err != nil || !w.accept(f) {
		w.Close()
		return WatchFrame{}, ErrAuthentication
	}
	return f, nil
}
