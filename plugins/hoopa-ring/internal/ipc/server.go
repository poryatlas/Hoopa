package ipc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ordinaryTimeout   = 3 * time.Second
	probeTCPTimeout   = 6 * time.Second
	diagnosticTimeout = 20 * time.Second
)

func requestTimeout(method, path string) time.Duration {
	if method != "POST" {
		return ordinaryTimeout
	}
	switch path {
	case "/v2/probe/tcp":
		return probeTCPTimeout
	case "/v2/ping", "/v2/netcheck":
		return diagnosticTimeout
	default:
		return ordinaryTimeout
	}
}

// A stalled resource close must not indefinitely hold the authorization
// lock or produce a successful revoke receipt. Only the child uses this guard.
type guardedResources struct{ Resources }

func (g guardedResources) Revoke(gen uint64, keep Capabilities, peers, leases []string) (any, string) {
	watchdog := time.AfterFunc(1800*time.Millisecond, func() { os.Exit(1) })
	defer watchdog.Stop()
	return g.Resources.Revoke(gen, keep, peers, leases)
}

// Run owns the inherited pipes and both listeners for the life of this
// process. The independent exit timer also covers stuck upstream teardown.
func Run(ctx context.Context, dir, version string, node Backend, hooks Hooks) error {
	spawn := time.Now()
	parent, err := pipeReader(4)
	if err != nil {
		return err
	}
	defer parent.Close()
	b := new(bootstrap)
	if hooks.Resources != nil {
		hooks.Resources = guardedResources{hooks.Resources}
	}
	s := newServer(ctx, version, b, node, hooks)
	s.spawn = spawn
	ctx, cancel := s.ctx, s.stop
	defer cancel()
	go watchParent(parent, cancel)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		<-ctx.Done()
		select {
		case <-finished:
		case <-time.After(1800 * time.Millisecond):
			os.Exit(1)
		}
	}()
	f, err := pipeReader(3)
	if err != nil {
		return err
	}
	timer := time.AfterFunc(time.Until(spawn.Add(5*time.Second)), func() { cancel(); f.Close() })
	defer timer.Stop()
	interrupt := context.AfterFunc(ctx, func() { f.Close() })
	defer interrupt()
	defer clear(b.Key[:])
	if err := b.read(f); err != nil {
		return err
	}
	s.instance = encode(b.Instance[:])
	s.mu.Lock()
	s.publishAdmissionLocked(s.clock.last)
	s.mu.Unlock()
	if s.hooks.OnBootstrap != nil {
		s.hooks.OnBootstrap(s.instance)
	}
	unix.Umask(0177)
	control, err := openSocket(dir, "c", b)
	if err != nil {
		return err
	}
	defer control.close()
	data, err := openSocket(dir, "d", b)
	if err != nil {
		return err
	}
	defer data.close()
	unix.Umask(0077)
	go s.monitor()
	go s.serve(control, false, timer)
	go s.serve(data, true, timer)
	<-ctx.Done()
	control.UnixListener.Close()
	data.UnixListener.Close()
	s.mu.Lock()
	if s.liveTimer != nil {
		s.liveTimer.Stop()
	}
	s.closing = true
	s.publishAdmissionLocked(s.clock.last)
	s.erase()
	_, _ = s.narrow(Capabilities{}, nil, nil)
	s.mu.Unlock()
	return node.Close()
}

func (s *Server) serve(sock *socket, data bool, timer *time.Timer) {
	var n atomic.Uint64
	slots := make(chan struct{}, 64)
	if data {
		slots = make(chan struct{}, 272)
	}
	for {
		c, err := sock.accept()
		if err != nil {
			s.stop()
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer c.Close()
				done := context.AfterFunc(s.ctx, func() { c.Close() })
				defer done()
				s.connection(c, n.Add(1), data, timer)
			}()
		default:
			c.Close()
		}
	}
}

// Read the header separately to impose an exact byte cap before net/http
// parses or coalesces any fields. Only an explicitly framed body follows.
func readRequest(br *bufio.Reader) (*http.Request, []byte, error) {
	var header bytes.Buffer
	seen := map[string]bool{}
	for {
		line, err := br.ReadSlice('\n')
		if err != nil || header.Len()+len(line) > 8192 || !bytes.HasSuffix(line, []byte("\r\n")) {
			return nil, nil, badJSON
		}
		if header.Len() != 0 && len(line) > 2 {
			name, _, ok := strings.Cut(string(line), ":")
			name = strings.ToLower(name)
			if !ok || seen[name] || strings.TrimSpace(name) != name {
				return nil, nil, badJSON
			}
			seen[name] = true
		}
		header.Write(line)
		if len(line) == 2 {
			break
		}
	}
	r, err := http.ReadRequest(bufio.NewReader(&header))
	if err != nil || r.Proto != "HTTP/1.1" || r.Host != "hoopa-ring" || !strings.HasPrefix(r.RequestURI, "/") || r.RequestURI != r.URL.RequestURI() ||
		seen["transfer-encoding"] || seen["content-encoding"] || seen["proxy-authorization"] || seen["expect"] || seen["trailer"] ||
		!seen["content-length"] || r.Method == "GET" && r.ContentLength != 0 || r.ContentLength < 0 {
		return nil, nil, badJSON
	}
	limit := int64(64 << 10)
	if r.RequestURI == "/v2/policy/prepare" {
		limit = prepareLimit
	}
	if r.ContentLength > limit {
		return nil, nil, badJSON
	}
	raw := make([]byte, int(r.ContentLength))
	if _, err := io.ReadFull(br, raw); err != nil || br.Buffered() != 0 {
		return nil, nil, badJSON
	}
	return r, raw, nil
}

func (s *Server) connection(c net.Conn, id uint64, data bool, timer *time.Timer) {
	br := bufio.NewReaderSize(c, 8192)
	defer func() {
		if data {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.confirmed && s.challengeConn == id {
			s.erase()
			s.stop()
		}
	}()
	for {
		c.SetDeadline(time.Now().Add(ordinaryTimeout))
		r, raw, err := readRequest(br)
		if err != nil {
			return
		}
		s.mu.Lock()
		now, code := s.check()
		if code != "" {
			s.mu.Unlock()
			return
		}
		if data {
			open, code := s.open(r, raw)
			s.mu.Unlock()
			if code != "" {
				writeHTTP(c, errorStatus(code), http.Header{}, encodeReply(s.instance, attempt{id: open.StreamID, gen: open.Generation}, nil, code), false)
				return
			}
			if c.SetDeadline(time.Time{}) != nil {
				return
			}
			s.hooks.Tunnel(s.ctx, c, open)
			return
		}
		if !s.confirmed {
			if r.RequestURI != "/v2/hello" || r.Method != "POST" {
				s.mu.Unlock()
				return
			}
			out, code := s.hello(id, raw, now)
			clear(raw)
			confirmed := s.confirmed
			s.mu.Unlock()
			if code != "" {
				writeHTTP(c, errorStatus(code), http.Header{}, encodeReply(s.instance, attempt{id: NewID()}, nil, code), false)
				s.stop()
				return
			}
			body, _ := json.Marshal(out)
			if !writeHTTP(c, 200, http.Header{}, body, false) {
				s.stop()
				return
			}
			if confirmed {
				timer.Stop()
			}
		} else {
			timeout := requestTimeout(r.Method, r.URL.Path)
			a, rec, code := s.verify(r, raw, now.Time)
			var pending *receipt
			if rec == nil && code == "" {
				pending = s.writes[a.id]
			}
			if timeout > ordinaryTimeout {
				_ = c.SetDeadline(time.Now().Add(timeout + ordinaryTimeout))
			}
			response := s.process(a, r, raw, rec, code, now)
			if response.exit {
				s.closing = true
				s.publishAdmissionLocked(now)
				// Leave time to flush the final receipt without allowing a blocked
				// writer to postpone the independent teardown watchdog.
				time.AfterFunc(100*time.Millisecond, s.stop)
			}
			s.mu.Unlock()
			clear(raw)
			status, body := response.status, response.body
			if response.stream != nil {
				body = nil
			}
			if pending != nil {
				pending.status, pending.data, pending.headers = status, body, response.headers.Clone()
				if response.sanitized != nil {
					pending.data = response.sanitized
				}
				close(pending.done)
			}
			if timeout > ordinaryTimeout {
				_ = c.SetDeadline(time.Now().Add(ordinaryTimeout))
			}
			h := s.sign(a, status, body)
			if h != nil {
				for k, vals := range response.headers {
					h[k] = append([]string(nil), vals...)
				}
			}
			if h == nil || !writeHTTP(c, status, h, body, response.stream != nil) {
				if response.exit || r.URL.Path == "/v2/policy/commit" {
					s.stop()
				}
				return
			}
			if response.exit {
				s.stop()
				return
			}
			if response.stream != nil {
				c.SetDeadline(time.Time{})
				response.stream(c)
				return
			}
		}
		if r.Close {
			return
		}
	}
}

func writeHTTP(w io.Writer, status int, h http.Header, body []byte, stream bool) bool {
	h.Set("Cache-Control", "no-store")
	if stream {
		h.Set("Content-Type", "application/x-ndjson")
		h.Set("Connection", "close")
	} else {
		h.Set("Content-Type", "application/json")
		h.Set("Content-Length", decimal(uint64(len(body))))
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if h.Write(&buf) != nil {
		return false
	}
	buf.WriteString("\r\n")
	buf.Write(body)
	_, err := buf.WriteTo(w)
	return err == nil
}

type reply struct {
	status          int
	body, sanitized []byte
	headers         http.Header
	stream          func(io.Writer)
	exit            bool
}

func encodeReply(instance string, a attempt, result any, code string) []byte {
	e := envelope{Protocol: Protocol, Instance: instance, ID: a.id, Generation: a.gen, OK: code == "", Result: result}
	if code != "" {
		e.Result = nil
		e.Error = &failure{code, code == "operation_timeout" || code == "plugin_not_ready", code}
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > 256<<10 {
		return encodeReply(instance, a, nil, "invalid_request")
	}
	return raw
}
func errorStatus(code string) int {
	switch code {
	case "invalid_request":
		return 400
	case "authentication_failed":
		return 401
	case "capability_disabled", "lockdown", "window_closed", "peer_denied", "target_denied":
		return 403
	case "lease_not_found", "peer_not_found":
		return 404
	case "instance_mismatch", "generation_mismatch", "policy_hash_mismatch", "commit_permit_invalid", "request_id_conflict", "revision_mismatch", "identity_in_use", "port_conflict", "needs_login":
		return 409
	case "lease_expired", "request_expired":
		return 410
	case "protocol_unsupported":
		return 426
	case "budget_exhausted":
		return 429
	case "operation_timeout":
		return 504
	default:
		return 503
	}
}

func route(r *http.Request) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery || r.URL.RawPath != "" {
		return nil, false
	}
	if r.Method == "POST" {
		return q, len(q) == 0
	}
	if r.Method != "GET" {
		return nil, false
	}
	for key, vals := range q {
		if len(vals) != 1 {
			return nil, false
		}
		value := vals[0]
		n, ok := number(value)
		switch r.URL.Path {
		case "/v2/status":
			if key != "view" || value != "summary" {
				return nil, false
			}
		case "/v2/watch":
			if !(key == "after_seq" && ok || key == "watch_instance_id" && binaryField(value, 16) != nil) {
				return nil, false
			}
		case "/v2/inbound/list", "/v2/relay/sessions":
			if !(key == "cursor" && value != "" || key == "limit" && ok && n >= 1 && n <= 1000) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return q, true
}

// Called with mu held. Release it around all potentially blocking operations.
func (s *Server) process(a attempt, r *http.Request, raw []byte, rec *receipt, code string, now sample) reply {
	var out reply
	out.status = 200
	var result any
	ctx, cancel := context.WithTimeout(s.ctx, requestTimeout(r.Method, r.URL.Path))
	defer cancel()
	if rec != nil {
		s.mu.Unlock()
		select {
		case <-rec.done:
			out.status, out.body, out.headers = rec.status, rec.data, rec.headers.Clone()
		case <-ctx.Done():
			code = "operation_timeout"
		}
		s.mu.Lock()
		if code == "" {
			return out
		}
	}
	q, ok := route(r)
	if code == "" && (!ok || r.Method == "POST" && !ValidObject(raw)) {
		code = "invalid_request"
	}
	if code == "" && a.gen != s.gen && r.URL.Path != "/v2/policy/revoke" && r.URL.Path != "/v2/up" {
		code = "generation_mismatch"
	}
	if code == "" {
		code = "invalid_request"
		switch r.Method + " " + r.URL.Path {
		case "POST /v2/inbound/inspect", "POST /v2/inbound/certificate":
			result, code = s.inboundControl(ctx, a.gen, r.URL.Path, q, raw, now)
		case "GET /v2/status":
			result, code = s.status(now), ""
		case "POST /v2/renew":
			var v Renew
			if decode(raw, &v) {
				result, code = s.renew(a, v, now)
			}
		case "POST /v2/policy/revoke":
			var v Revoke
			if decode(raw, &v) {
				result, code = s.revokeLocked(a, v, true)
				if code == "revocation_unconfirmed" {
					out.exit = true
				}
			}
		case "POST /v2/policy/prepare":
			var v Prepare
			if decode(raw, &v) {
				result, code = s.prepare(ctx, a, v, now)
			}
		case "POST /v2/policy/commit":
			var v Commit
			if decode(raw, &v) {
				result, code = s.commit(ctx, a, v, now)
			}
		case "POST /v2/up":
			var v Up
			if !decode(raw, &v) || s.started || s.starting || s.logout || a.gen < s.gen {
				break
			}
			end, valid := v.Deadline.bound(now, maxGrant)
			if !valid {
				code = "request_expired"
				break
			}
			s.starting = true
			s.nodePort = v.Port
			s.cancel = cancel
			s.advanceGeneration(a.gen)
			s.transition = end.earlier(after(now, 5*time.Minute))
			s.publishAdmissionLocked(now)
			s.mu.Unlock()
			result, code = s.backend.Up(ctx, v)
			s.mu.Lock()
			s.starting = false
			if a.gen != s.gen || ctx.Err() != nil {
				code = "operation_timeout"
			}
			s.started = code == ""
			s.publishAdmissionLocked(now)
			if !s.started {
				out.exit = true
			} else if s.hooks.OnUp != nil {
				onUp := s.hooks.OnUp
				s.mu.Unlock()
				onUp()
				s.mu.Lock()
			}
			out.status = 202
		case "POST /v2/login":
			var v Login
			if !decode(raw, &v) || !s.started || s.loggingIn || s.logout || s.effective != (Capabilities{}) {
				break
			}
			state := s.backend.Identity().State
			if state != "needs_login" && state != "needs_confirmation" {
				break
			}
			end, valid := v.Deadline.bound(now, maxGrant)
			if !valid {
				code = "request_expired"
				break
			}
			if s.transition.mono.IsZero() {
				s.transition = end
			} else {
				s.transition = s.transition.earlier(end)
			}
			loginCtx, cancelLogin := context.WithTimeout(ctx, s.transition.mono.Sub(now.Time))
			defer cancelLogin()
			s.loggingIn = true
			s.cancel = cancelLogin
			s.publishAdmissionLocked(now)
			s.mu.Unlock()
			op, errCode := s.backend.Login(loginCtx, v)
			s.mu.Lock()
			s.loggingIn = false
			s.publishAdmissionLocked(now)
			if a.gen != s.gen || loginCtx.Err() != nil {
				errCode = "operation_timeout"
			}
			result, code = op, errCode
			if op.AuthURL != "" {
				op.AuthURL = ""
				out.sanitized = encodeReply(s.instance, a, op, code)
			}
			out.status = 202
			if code != "" {
				out.exit = true
			}
		case "POST /v2/logout":
			var v Logout
			if !decode(raw, &v) || !s.started || s.logout || s.effective != (Capabilities{}) || s.phase != "REVOKED" && s.phase != "TERMINAL" {
				break
			}
			end, valid := v.Deadline.bound(now, maxGrant)
			if !valid {
				code = "request_expired"
				break
			}
			s.logout = true
			s.transition = end
			s.publishAdmissionLocked(now)
			s.mu.Unlock()
			state, errCode := s.backend.Logout(ctx, v)
			s.mu.Lock()
			result, code = object{"operation_id": NewID(), "logout_state": state}, errCode
			out.exit = true
		case "POST /v2/shutdown":
			var v struct {
				Reason string `json:"reason_code"`
			}
			if !decode(raw, &v) || v.Reason == "" {
				break
			}
			s.logout = true
			s.phase = "TERMINAL"
			s.publishAdmissionLocked(now)
			if s.cancel != nil {
				s.cancel()
			}
			outcome, errCode := s.narrow(Capabilities{}, nil, nil)
			if errCode != "" {
				code = "revocation_unconfirmed"
			} else {
				code = ""
				result = object{"closing": true, "revoked_counts": outcome.RevokedCounts}
				out.status = 202
			}
			out.exit = true
		case "GET /v2/watch":
			code = "capability_disabled"
			if s.hooks.Watch != nil {
				base := s.status(now)
				syncFn := s.hooks.SyncStatus
				watchFn := s.hooks.Watch
				s.mu.Unlock()
				if syncFn != nil {
					syncFn(base)
				}
				out.stream, code = watchFn(s.ctx, a.gen, q)
				s.mu.Lock()
			}
		case "GET /v2/inbound/list", "GET /v2/relay/sessions", "POST /v2/ping", "POST /v2/probe/tcp", "POST /v2/netcheck":
			code = "capability_disabled"
			if f := s.hooks.Control[r.URL.Path]; f != nil {
				s.mu.Unlock()
				result, code = f(ctx, a.gen, q, raw)
				s.mu.Lock()
			}
		}
	}
	if code != "" {
		out.status = errorStatus(code)
		out.stream = nil
		if code == "budget_exhausted" {
			if ra, ok := result.(interface{ RetryAfterSeconds() uint64 }); ok {
				out.headers = http.Header{"Retry-After": {decimal(max(uint64(1), ra.RetryAfterSeconds()))}}
			}
		}
	}
	out.body = encodeReply(s.instance, a, result, code)
	return out
}

type Open struct {
	StreamID    string `json:"stream_id"`
	Generation  uint64 `json:"generation"`
	Destination struct {
		Host string `json:"host"`
		Port uint16 `json:"port"`
	} `json:"destination"`
	DialTimeout uint64 `json:"dial_timeout_ms"`
	Route       string `json:"route_ref,omitempty"`
	Diagnostic  string `json:"diagnostic_run_id,omitempty"`
	accept      func(netip.AddrPort) (http.Header, error)
	current     func() bool
	instance    string
}

// AcceptHeaders rechecks authorization after dial and signs the actual target.
func (o Open) AcceptHeaders(target netip.AddrPort) (http.Header, error) { return o.accept(target) }

// Current checks the live capability, identity and clocks before forwarding.
// Rebound generation and peer ownership are checked by the resource registry.
func (o Open) Current() bool { return o.current != nil && o.current() }

func (o Open) Reject(c net.Conn, code string) {
	if c.SetWriteDeadline(time.Now().Add(ordinaryTimeout)) == nil {
		writeHTTP(c, errorStatus(code), http.Header{"Connection": {"close"}}, encodeReply(o.instance, attempt{id: o.StreamID, gen: o.Generation}, nil, code), false)
	}
}

// NormalizeDNSName shares the policy parser's exact ASCII DNS normalization.
func NormalizeDNSName(s string) string { return dnsName(s) }

func ValidDiagnosticRun(id string) bool { return runID.MatchString(id) }

var runID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (s *Server) open(r *http.Request, body []byte) (Open, string) {
	var o Open
	h := r.Header
	if !s.confirmed || r.RequestURI != "/v2/tunnel" || r.Method != "POST" || !strings.EqualFold(h.Get("Connection"), "Upgrade") || h.Get("Upgrade") != "hoopa-ring-tunnel/2" || !decode(body, &o) {
		return o, "invalid_request"
	}
	for name, values := range h {
		if len(values) != 1 {
			return o, "authentication_failed"
		}
		switch strings.ToLower(name) {
		case "ring-instance-id", "ring-auth-generation", "ring-stream-id", "ring-tunnel-seq", "ring-nonce", "ring-mac":
		default:
			if strings.HasPrefix(strings.ToLower(name), "ring-") {
				return o, "authentication_failed"
			}
		}
	}
	seq, ok := number(h.Get("Ring-Tunnel-Seq"))
	id, nonce := binaryField(o.StreamID, 16), binaryField(h.Get("Ring-Nonce"), 16)
	if !ok || seq <= s.tunnelSeq || id == nil || nonce == nil || h.Get("Ring-Stream-ID") != o.StreamID || h.Get("Ring-Instance-ID") != s.instance || h.Get("Ring-Auth-Generation") != decimal(o.Generation) {
		return o, "authentication_failed"
	}
	sum := sha256.Sum256(body)
	proof := mac(s.keys.open, "hoopa-ring/2/tunnel/open", r.Method, r.RequestURI, s.boot.Instance[:], o.Generation, id, seq, nonce, sum[:])
	if !hmac.Equal(proof, binaryField(h.Get("Ring-MAC"), 32)) || s.streams[o.StreamID] || s.streams[encode(nonce)] {
		return o, "authentication_failed"
	}
	if len(s.streams) >= 131072 {
		s.stop()
		return o, "budget_exhausted"
	}
	s.streams[o.StreamID] = true
	s.streams[encode(nonce)] = true
	s.tunnelSeq = seq
	if o.Generation != s.gen || !s.effective.Outbound || s.phase != "COMMITTED" || s.hooks.Tunnel == nil {
		return o, "capability_disabled"
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || o.Destination.Host == "" || o.Destination.Port == 0 || o.DialTimeout > uint64((1<<63-1)/time.Millisecond) ||
		fields["diagnostic_run_id"] != nil && !ValidDiagnosticRun(o.Diagnostic) || fields["route_ref"] != nil && !ValidStableID(o.Route) {
		return o, "invalid_request"
	}
	diagnosticAllowed := func() bool {
		return o.Diagnostic == "" || s.active != nil && s.active.policy.Diagnostics.Explicit && s.active.policy.Diagnostics.Deadline != nil
	}
	if !diagnosticAllowed() {
		return o, "capability_disabled"
	}
	o.instance = s.instance
	o.current = func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, code := s.check()
		return code == "" && s.effective.Outbound && diagnosticAllowed()
	}
	o.accept = func(target netip.AddrPort) (http.Header, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, code := s.check(); code != "" || s.gen != o.Generation || s.phase != "COMMITTED" || !s.effective.Outbound || !target.IsValid() || target.Addr().Zone() != "" || target.Addr().Is4In6() || target.Port() != o.Destination.Port || !diagnosticAllowed() {
			return nil, errors.New("peer_denied")
		}
		if ip, err := netip.ParseAddr(o.Destination.Host); err == nil && (ip.Zone() != "" || ip.Unmap() != target.Addr()) {
			return nil, errors.New("peer_denied")
		}
		proof := mac(s.keys.accept, "hoopa-ring/2/tunnel/accept", uint32(101), s.boot.Instance[:], o.Generation, id, seq, nonce, target.String())
		h := http.Header{}
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "hoopa-ring-tunnel/2")
		h.Set("Ring-Stream-ID", o.StreamID)
		h.Set("Ring-Tunnel-Seq", decimal(seq))
		h.Set("Ring-Auth-Generation", decimal(o.Generation))
		h.Set("Ring-Target-Addr", target.String())
		h.Set("Ring-Server-MAC", encode(proof))
		return h, nil
	}
	return o, ""
}
