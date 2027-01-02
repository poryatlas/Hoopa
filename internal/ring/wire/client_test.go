package wire

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type testLifecycle struct{ closed, stopped bool }

func (l *testLifecycle) Close() error { l.closed = true; return nil }

func testConfig(d *SocketDir, life *testLifecycle) ClientConfig {
	return ClientConfig{Sockets: d, PluginPID: uint32(os.Getpid()), SpawnedAt: time.Now(), HoopaVersion: "v0.6", TailscaleVersion: "v1.106.8",
		RequiredCapabilities: []string{"peer_tcp"}, VerifyPeer: func(*net.UnixConn, uint32) error { return nil }, DeathWriter: life, OnStop: func() { life.stopped = true }}
}

func serveOnce(t *testing.T, l *net.UnixListener, handle func(*net.UnixConn, *bufio.Reader)) func() {
	t.Helper()
	done := make(chan struct{})
	l.SetDeadline(time.Now().Add(4 * time.Second))
	go func() {
		defer close(done)
		conn, err := l.AcceptUnix()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		handle(conn, bufio.NewReader(conn))
	}()
	return func() { <-done }
}

func reply(c net.Conn, status int, h http.Header, data []byte) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if status != 101 {
		h.Set("Content-Length", strconv.Itoa(len(data)))
		if h.Get("Content-Type") == "" {
			h.Set("Content-Type", "application/json")
		}
	}
	h.Write(&buf)
	buf.WriteString("\r\n")
	buf.Write(data)
	c.Write(buf.Bytes())
}

func fakeHello(t *testing.T, l *net.UnixListener, boot BootstrapRecord, badAck bool) func() {
	return fakeHelloWithCaps(t, l, boot, []string{CapabilityClockPolicyV2, "peer_tcp"}, badAck)
}

func fakeHelloWithCaps(t *testing.T, l *net.UnixListener, boot BootstrapRecord, caps []string, badAck bool) func() {
	return serveOnce(t, l, func(c *net.UnixConn, br *bufio.Reader) {
		r, err := http.ReadRequest(br)
		var req HelloChallengeRequest
		if err != nil || r.Host != "hoopa-ring" || r.RequestURI != "/v2/hello" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Phase != "challenge" {
			t.Error("challenge", err)
			return
		}
		res := HelloChallengeResponse{Protocol, "v0.6", "v1.106.8", req.InstanceID, caps, encode(randomBytes(32)), ""}
		tr, err := helloTranscript(req, res, boot.ParentPID, uint32(os.Getpid()), nil)
		if err != nil {
			t.Error(err)
			return
		}
		res.NonceProof = encode(helloProof(boot.Key, "challenge", "plugin", tr))
		data, _ := json.Marshal(res)
		reply(c, 200, http.Header{}, data)
		r, err = http.ReadRequest(br)
		if err != nil {
			return
		}
		var finish HelloFinishRequest
		if json.NewDecoder(r.Body).Decode(&finish) != nil || finish.Phase != "finish" || !hmac.Equal(decode(finish.NonceProof, 32), helloProof(boot.Key, "finish", "daemon", tr)) {
			t.Error("finish", err)
			return
		}
		keys, err := deriveKeys(boot.Key, tr, boot.InstanceID[:])
		if err != nil {
			t.Error(err)
			return
		}
		if badAck {
			keys.controlResponse = keys.controlRequest
		}
		ack, _ := json.Marshal(HelloFinishResponse{encode(helloProof(keys.controlResponse, "ack", "plugin", tr))})
		data, _ = json.Marshal(Envelope{Protocol: Protocol, RequestID: NewID(), InstanceID: req.InstanceID, OK: true, Result: ack})
		reply(c, 200, http.Header{}, data)
	})
}

func TestHandshakeFailureStopsChild(t *testing.T) {
	d := testDirectory(t)
	l := listen(t, d.ControlPath())
	for _, tc := range []string{"bad_ack", "past_spawn", "wrong_pid"} {
		t.Run(tc, func(t *testing.T) {
			life := &testLifecycle{}
			cfg := testConfig(d, life)
			boot := NewBootstrap([32]byte{1})
			switch tc {
			case "bad_ack":
				defer fakeHello(t, l, *boot, true)()
			case "past_spawn":
				cfg.SpawnedAt = time.Now().Add(-5 * time.Second)
			case "wrong_pid":
				cfg.PluginPID++
			}
			c, err := Hello(t.Context(), cfg, boot)
			if err == nil || c != nil || !life.closed || !life.stopped || boot.Key != [32]byte{} {
				t.Fatal("failed hello left authority")
			}
		})
	}
}

func TestControlAndTunnelOverUnix(t *testing.T) {
	d := testDirectory(t)
	ctl, data := listen(t, d.ControlPath()), listen(t, d.DataPath())
	life := &testLifecycle{}
	boot := NewBootstrap([32]byte{1})
	done := fakeHello(t, ctl, *boot, false)
	c, err := Hello(t.Context(), testConfig(d, life), boot)
	done()
	if err != nil || boot.Key != [32]byte{} {
		t.Fatal("hello", err)
	}
	defer c.Close()
	s := &c.auth
	for i := 1; i <= 3; i++ {
		done = serveOnce(t, ctl, func(conn *net.UnixConn, br *bufio.Reader) {
			req, err := http.ReadRequest(br)
			if err != nil {
				t.Error(err)
				return
			}
			h := req.Header
			a := attempt{req.Method, req.RequestURI, h.Get("Ring-Request-ID"), h.Get("Ring-Nonce"), 7, uint64(i)}
			issued, _ := strconv.ParseUint(h.Get("Ring-Issued-At"), 10, 64)
			sum := sha256.Sum256(nil)
			proof := mac(s.keys.controlRequest, []byte("hoopa-ring/2/control/request"), []byte("GET"), []byte(req.RequestURI), decode(s.instance, 16), u64(7), decode(a.id, 16), u64(a.seq), nil, decode(a.nonce, 16), u64(issued), u64(issued), sum[:])
			if !hmac.Equal(proof, decode(h.Get("Ring-MAC"), 32)) || req.Host != "hoopa-ring" || h.Get("Ring-Seq") != decimal(a.seq) || issued == 0 || h.Get("Ring-First-Issued-At") != decimal(issued) {
				t.Error("request MAC")
				return
			}
			if i == 2 {
				if req.RequestURI != "/v2/watch" {
					t.Error(req.RequestURI)
					return
				}
				headers := responseHeaders(s, a, 200, 2, nil)
				headers.Set("Content-Type", "application/x-ndjson")
				var frames bytes.Buffer
				for _, frame := range []WatchFrame{
					{Type: "snapshot_begin", WatermarkSeq: new(uint64(0)), InstanceID: s.instance, Data: SnapshotBegin{}},
					{Type: "snapshot_end", WatermarkSeq: new(uint64(0)), InstanceID: s.instance, Data: SnapshotEnd{}},
					{Type: "event", Seq: new(uint64(1)), InstanceID: s.instance, Data: ControlUpdate{Kind: "control_update"}},
				} {
					json.NewEncoder(&frames).Encode(frame)
				}
				reply(conn, 200, headers, frames.Bytes())
				return
			}
			if req.RequestURI != "/v2/status?view=summary" {
				t.Error(req.RequestURI)
				return
			}
			out, _ := json.Marshal(StatusResponse{ObservationGeneration: mathMax, ControlConnected: new(false)})
			raw, _ := json.Marshal(Envelope{Protocol: Protocol, RequestID: a.id, InstanceID: s.instance, AuthGeneration: 7, OK: true, Result: out})
			headers := responseHeaders(s, a, 200, uint64(i), raw)
			if i == 3 {
				headers.Del("Ring-Server-MAC")
			}
			reply(conn, 200, headers, raw)
		})
		switch i {
		case 1:
			out, err := c.Status(t.Context(), 7, true)
			if err != nil || out.ObservationGeneration != mathMax || out.ControlConnected == nil || *out.ControlConnected {
				t.Error("status", err)
			}
			testTunnels(t, c, data)
		case 2:
			w, err := c.Watch(t.Context(), 7, nil)
			if err != nil {
				t.Error("watch", err)
				break
			}
			for _, want := range []string{"snapshot_begin", "snapshot_end", "event"} {
				f, err := w.Next()
				if err != nil || f.Type != want {
					t.Error(want, err)
					break
				}
			}
			w.Close()
		case 3:
			if _, err := c.Status(t.Context(), 7, true); err != ErrAuthentication || !life.closed || !life.stopped {
				t.Error("unverified response did not close instance", err)
			}
		}
		done()
	}
}

const mathMax = ^uint64(0)

func testTunnels(t *testing.T, c *Client, l *net.UnixListener) {
	s := &c.auth
	for i, mode := range []string{"valid", "wrong_ip", "missing_mac", "refused"} {
		seq := uint64(i + 1)
		done := serveOnce(t, l, func(conn *net.UnixConn, br *bufio.Reader) {
			r, err := http.ReadRequest(br)
			if err != nil {
				t.Error(err)
				return
			}
			body, _ := io.ReadAll(r.Body)
			h := r.Header
			stream, nonce := h.Get("Ring-Stream-ID"), h.Get("Ring-Nonce")
			sum := sha256.Sum256(body)
			proof := mac(s.keys.tunnelOpen, []byte("hoopa-ring/2/tunnel/open"), []byte("POST"), []byte("/v2/tunnel"), decode(s.instance, 16), u64(7), decode(stream, 16), u64(seq), decode(nonce, 16), sum[:])
			if !hmac.Equal(proof, decode(h.Get("Ring-MAC"), 32)) {
				t.Error("open proof")
				return
			}
			if mode == "refused" {
				denial, _ := json.Marshal(Envelope{Protocol: Protocol, RequestID: stream, InstanceID: s.instance, AuthGeneration: 7, Error: &IPCError{Code: "peer_denied"}})
				reply(conn, 403, http.Header{}, denial)
				return
			}
			target := "100.64.0.2:443"
			if mode == "wrong_ip" {
				target = "100.64.0.3:443"
			}
			h.Set("Ring-Target-Addr", target)
			if mode != "missing_mac" {
				h.Set("Ring-Server-MAC", encode(mac(s.keys.tunnelAccept, []byte("hoopa-ring/2/tunnel/accept"), u32(101), decode(s.instance, 16), u64(7), decode(stream, 16), u64(seq), decode(nonce, 16), []byte(target))))
			}
			h.Del("Content-Length")
			reply(conn, 101, h, []byte("buffered"))
		})
		stream, err := c.OpenTunnel(t.Context(), TunnelOpenRequest{Generation: 7, Destination: Destination{"100.64.0.2", 443}})
		done()
		if mode == "valid" {
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(stream)
			stream.Close()
			if err != nil || string(got) != "buffered" {
				t.Fatal("lost bytes", err)
			}
		} else if stream != nil || err == nil || mode == "refused" && err.Error() != "peer_denied" {
			t.Error(mode, err)
		}
	}
}

func TestStrictResponsesAndLabGuard(t *testing.T) {
	for _, bad := range []string{`{}`, `{"nonce_proof":null}`, `{"nonce_proof":"x","nonce_proof":"y"}`, `{"nonce_proof":"x","extra":1}`, `{"Nonce_Proof":"x"}`, `{"nonce_proof":"x"}{}`} {
		if strict([]byte(bad), &HelloFinishResponse{}) == nil {
			t.Error("accepted", bad)
		}
	}
	for _, lab := range []bool{false, true} {
		c := Client{config: ClientConfig{LabMode: lab}}
		for _, host := range []string{"127.0.0.1", "[::1]", "localhost", "127.0.0.2", "example.org", "127.0.0.1@example.org"} {
			if lab && (host == "127.0.0.1" || host == "[::1]") {
				continue
			}
			if _, err := c.Up(t.Context(), 1, UpRequest{TestControlURL: "https://" + host, TestControlCAPEM: "synthetic"}); err != ErrInvalidRequest {
				t.Error(host, err)
			}
		}
	}
	if _, _, err := request("/v2/up", UpRequest{Hostname: strings.Repeat("a", MaxRequestBytes)}); err == nil {
		t.Fatal("request cap")
	}
}

func TestHandshakeRejectsMissingClockPolicyV2Capability(t *testing.T) {
	d := testDirectory(t)
	l := listen(t, d.ControlPath())
	life := &testLifecycle{}
	cfg := testConfig(d, life)
	// Caller does NOT explicitly list clock_policy_v2: Hello must still enforce it
	// so older 0.2.3 plugins cannot silently negotiate mixed clock semantics.
	cfg.RequiredCapabilities = []string{"peer_tcp"}
	boot := NewBootstrap([32]byte{2})
	legacyCaps := []string{"bounded_heartbeat", "disco_ping", "https_gate", "ipn_watch", "netcheck", "netstack_only", "peer_relay", "peer_tcp", "services", "tcp_gate"}
	done := fakeHelloWithCaps(t, l, *boot, legacyCaps, false)
	c, err := Hello(t.Context(), cfg, boot)
	done()
	if err != ErrAuthentication || c != nil || !life.closed || !life.stopped || boot.Key != [32]byte{} {
		t.Fatalf("expected handshake rejection for missing clock_policy_v2: client=%v err=%v closed=%v stopped=%v", c, err, life.closed, life.stopped)
	}
}
