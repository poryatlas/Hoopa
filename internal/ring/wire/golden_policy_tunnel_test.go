package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

type policyVectors struct {
	States                []struct{ Name, YAML, Body string }
	Policy                Policy
	CanonicalPolicy, Hash string
	Variants              []struct{ Name, Hash string }
	Reject                []string
	Aliases               []struct{ Name, Host, Owner, Target string }
	Commits, Acks         []string
	Transactions          []struct {
		Name, Error      string
		Steps            []string
		Published, Bound uint64
	}
}

type dialCounts struct{ HostDNS, TCPAccept, HTTP, AlternateProxy int }

type tunnelVectors struct {
	Connect, SocksConnectHex, HalfClose string
	Exchanges                           []exchangeVector
	RequestReject, ResponseReject       []string
	Dials                               []struct {
		Name, Error, Reply    string
		Status, NetstackCalls int
		Canaries              dialCounts
	}
}

func TestGoldenPolicy(t *testing.T) {
	v := golden[policyVectors](t, "policy")
	if len(v.States) != 4 || len(v.Variants) != 5 || len(v.Reject) != 2 || len(v.Aliases) != 5 || len(v.Commits) != 2 || len(v.Acks) != 2 || len(v.Transactions) != 11 {
		t.Fatal("policy inventory")
	}
	for _, tc := range v.States {
		t.Run(tc.Name, func(t *testing.T) {
			cfg, err := store.DecodeRingConfig([]byte(tc.YAML))
			if err != nil {
				t.Fatal(err)
			}
			o := cfg.Outbound
			_, body, err := request("/v1/policy/prepare", Outbound{Enabled: o.Enabled, PolicyMode: o.PolicyMode, AllowedPeers: o.AllowedPeers, Aliases: o.Aliases})
			if err != nil || o.AllowedPeers == nil || string(body) != tc.Body {
				t.Fatal("outbound projection", string(body), err)
			}
		})
	}
	// Decode a fresh copy for each mutation. The plugin normalizes sets in place.
	canonical := func() Policy {
		var p Policy
		if err := json.Unmarshal([]byte(v.CanonicalPolicy), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	raw, err := CanonicalPolicyJSON(v.Policy)
	hash, e := PolicyDigest(v.Policy)
	if err != nil || e != nil || string(raw) != v.CanonicalPolicy || hash != v.Hash {
		t.Fatal("canonical policy", err, e)
	}
	for _, tc := range v.Variants {
		t.Run(tc.Name, func(t *testing.T) {
			p := canonical()
			switch tc.Name {
			case "reordered":
				slices.Reverse(p.Outbound.AllowedPeers)
				slices.Reverse(p.Inbound.DeniedTargets)
			case "source_filters":
				p.Inbound.ActiveLeases[0].SourceFilters[2].Tags = []string{"tag:dev"}
			case "outbound.deadline":
				p.Outbound.Deadline.NotAfterUnixMS--
			case "inbound.deadline":
				p.Inbound.Deadline.NotAfterUnixMS--
			case "relay.deadline":
				p.Relay.Deadline.NotAfterUnixMS--
			default:
				t.Fatal(tc.Name)
			}
			if hash, err := PolicyDigest(p); err != nil || hash != tc.Hash || (hash == v.Hash) != (tc.Name == "reordered") {
				t.Fatal("policy digest", hash, err)
			}
		})
	}
	for _, change := range v.Reject {
		t.Run(change, func(t *testing.T) {
			p := canonical()
			switch change {
			case "all_visible_nonempty":
				p.Outbound.PolicyMode = "all_visible"
			case "alias_conflict":
				p.Outbound.Aliases["DB.Corp.Internal."] = "n-work"
			default:
				t.Fatal(change)
			}
			if _, err := PolicyDigest(p); err == nil || err.Error() != "invalid_request" {
				t.Fatal("invalid policy", err)
			}
		})
	}
	// Only a current, exact owner can satisfy an alias, even when the new
	// owner is also allowed. The directory implementation lives above IPC.
	o := canonical().Outbound
	for _, tc := range v.Aliases {
		t.Run(tc.Name, func(t *testing.T) {
			var target string
			if id := o.Aliases[tc.Host]; id != "" && id == tc.Owner && slices.Contains(o.AllowedPeers, id) {
				target = "100.64.0.2:8080"
			}
			if target != tc.Target {
				t.Fatal("alias binding", target)
			}
		})
	}
	checkTransactions(t, v)
}

// Publish is daemon-local. Replay the receipt requirements independently of
// the plugin's state machine, using the exact commit and actual ACK JSON.
func checkTransactions(t *testing.T, v policyVectors) {
	var commits [2]CommitRequest
	var acks [2]CommitResponse
	for i, body := range v.Commits {
		c, ack := &commits[i], &acks[i]
		if strict([]byte(body), c) != nil || strict([]byte(v.Acks[i]), ack) != nil {
			t.Fatal("commit schema")
		}
		_, raw, err := request("/v1/policy/commit", c)
		p := c.CommitPermit
		if err != nil || string(raw) != body || c.AuthGeneration != uint64(i+1) || p.AuthGeneration != c.AuthGeneration || p.PolicyHash != v.Hash || c.PolicyHash != v.Hash || p.InstanceID != golden[helloVectors](t, "hello").Challenge.InstanceID || decode(p.ID, 16) == nil {
			t.Fatal("permit binding", err)
		}
		deadlines := CapabilityDeadlines{v.Policy.Outbound.Deadline, v.Policy.Inbound.Deadline, v.Policy.Relay.Deadline}
		if !reflect.DeepEqual(ack.CapabilityDeadlines, deadlines) || ack.AuthGeneration != c.AuthGeneration || ack.PolicyHash != v.Hash || ack.InstanceID != p.InstanceID || ack.Deadline != v.Policy.Deadline || ack.Effective != (Capabilities{true, true, true}) || !slices.Equal(ack.Bindings.ListenPorts, []uint16{18081}) || ack.Bindings.RelayUDPPort == nil || *ack.Bindings.RelayUDPPort != 41000 {
			t.Fatal("activation binding")
		}
	}
	for _, tc := range v.Transactions {
		t.Run(tc.Name, func(t *testing.T) {
			var fence, ready, ack, published, bound uint64
			var code string
			spent := map[string]bool{}
			for _, step := range tc.Steps {
				if code != "" {
					t.Fatal("step after rejection", step)
				}
				gen := uint64(1)
				if strings.HasSuffix(step, "2") || step == "used" {
					gen = 2
				}
				switch step {
				case "revoke", "revoke2", "keep2":
					fence, ready, ack, published = gen, 0, 0, 0
					if step == "keep2" && bound != 0 {
						bound = gen
					} else {
						bound = 0
					}
				case "prepare", "prepare2":
					if gen != fence || ready != 0 {
						code = "generation_mismatch"
					} else {
						ready = gen
					}
				case "commit", "commit2", "expired", "used", "lost", "fail":
					p := commits[gen-1].CommitPermit
					if step == "used" {
						p.ID = commits[0].CommitPermit.ID
					}
					now := v.Policy.Deadline.IssuedAtUnixMS
					if step == "expired" {
						now += p.TTLMS
					}
					switch {
					case spent[p.ID] || now >= p.NotAfterUnixMS:
						code = "commit_permit_invalid"
					case gen != ready:
						code = "generation_mismatch"
					case step == "fail":
						code = "revocation_unconfirmed"
					default:
						spent[p.ID] = true
						bound, ready = gen, 0
						if step != "lost" {
							ack = acks[gen-1].AuthGeneration
						}
					}
				case "publish", "publish2":
					if ack != gen || fence != gen {
						code = "generation_mismatch"
					} else {
						published = gen
					}
				default:
					t.Fatal(step)
				}
			}
			if code != tc.Error || published != tc.Published || bound != tc.Bound {
				t.Fatal(code, published, bound)
			}
		})
	}
}

// signTunnel normally chooses a fresh nonce. Scope the synthetic input to
// this call in a serial test so the production signer emits the known answer.
func signGoldenOpen(s *session, r *http.Request, body []byte, o TunnelOpenRequest, nonce []byte) (attempt, error) {
	original := rand.Reader
	defer func() { rand.Reader = original }()
	rand.Reader = io.MultiReader(bytes.NewReader(nonce), original)
	return s.signTunnel(r, body, o)
}

func TestGoldenTunnel(t *testing.T) {
	v := golden[tunnelVectors](t, "tunnel")
	if len(v.Exchanges) != 2 || len(v.RequestReject) != 9 || len(v.ResponseReject) != 7 || len(v.Dials) != 6 {
		t.Fatal("tunnel inventory")
	}
	connect, err := http.ReadRequest(bufio.NewReader(strings.NewReader(v.Connect)))
	if err != nil || connect.Method != "CONNECT" || connect.Host != "db.corp.internal:8080" || connect.RequestURI != connect.Host {
		t.Fatal("CONNECT framing", err)
	}
	k := goldenKeys(t)
	for i, x := range v.Exchanges {
		var o TunnelOpenRequest
		if strict([]byte(x.Body), &o) != nil || x.Path != "/v1/tunnel" || x.Method != "POST" || x.Status != 101 || (i == 1) != diagnosticID.MatchString(o.DiagnosticRunID) {
			t.Fatal("OPEN schema")
		}
		r, body, err := request(x.Path, o)
		if err != nil || string(body) != x.Body {
			t.Fatal("OPEN bytes", err)
		}
		h, rh := goldenHeaders(x.Headers), goldenHeaders(x.ResponseHeaders)
		seq := headerNumber(t, h, "Ring-Tunnel-Seq")
		inst := h.Get("Ring-Instance-ID")
		nonce, id := decode(h.Get("Ring-Nonce"), 16), decode(o.StreamID, 16)
		s := session{keys: k, instance: inst, tunnelSeq: seq - 1}
		a, err := signGoldenOpen(&s, r, body, o, nonce)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range x.Headers {
			if !slices.Equal(r.Header.Values(name), []string{value}) {
				t.Fatal("OPEN header", name)
			}
		}
		digest := sha256.Sum256(body)
		req := tuple([]byte("hoopa-ring/1/tunnel/open"), []byte(x.Method), []byte(x.Path), decode(inst, 16), u64(o.Generation), id, u64(seq), nonce, digest[:])
		accept := func(target string) []byte {
			return tuple([]byte("hoopa-ring/1/tunnel/accept"), u32(101), decode(inst, 16), u64(o.Generation), id, u64(seq), nonce, []byte(target))
		}
		checkHex(t, "tunnel open", req, x.RequestHex)
		checkHex(t, "tunnel accept", accept(rh.Get("Ring-Target-Addr")), x.ResponseHex)
		if s.verifyTunnel(a, &http.Response{StatusCode: x.Status, Header: rh}, o.Destination) != nil {
			t.Fatal("valid reverse proof")
		}
		if i == 1 {
			checkSOCKSConnect(t, v.SocksConnectHex, o.Destination.Host, o.Destination.Port)
			// A diagnostic reservation cannot be added or removed after signing.
			o.DiagnosticRunID = ""
			changed, b, err := request(x.Path, o)
			s.tunnelSeq = seq - 1
			if err != nil {
				t.Fatal(err)
			}
			if _, err := signGoldenOpen(&s, changed, b, o, nonce); err != nil || changed.Header.Get("Ring-MAC") == h.Get("Ring-MAC") {
				t.Fatal("diagnostic binding")
			}
			continue
		}
		for _, change := range v.ResponseReject {
			t.Run(change, func(t *testing.T) {
				bad := rh.Clone()
				attempt := a
				var target string
				switch change {
				case "missing_mac":
					bad.Del("Ring-Server-MAC")
				case "tampered_mac":
					bad.Set("Ring-Server-MAC", h.Get("Ring-MAC"))
				case "wrong_port":
					target = "100.64.0.2:8081"
				case "malformed_target":
					target = "db.corp.internal:8080"
				case "substituted_ip":
					target = "100.64.0.3:8080"
				case "substituted_socket":
					bad = goldenHeaders(v.Exchanges[1].ResponseHeaders)
					d := testDirectory(t)
					l := listen(t, d.DataPath())
					cfg := testConfig(d, &testLifecycle{})
					cfg.VerifyPeer = func(*net.UnixConn, uint32) error { return ErrAuthentication }
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					client := &Client{config: cfg, life: ctx, cancel: cancel}
					defer serveOnce(t, l, func(_ *net.UnixConn, br *bufio.Reader) {
						if _, err := br.ReadByte(); err != io.EOF {
							t.Error("OPEN sent before peer verification", err)
						}
					})()
					if conn, err := client.OpenTunnel(ctx, o); conn != nil || err != ErrAuthentication || ctx.Err() == nil {
						t.Fatal("socket substitution", err)
					}
				case "late_dial":
					attempt.generation++
				default:
					t.Fatal(change)
				}
				// Re-sign malformed numeric targets so a matching MAC alone cannot pass.
				if target != "" {
					bad.Set("Ring-Target-Addr", target)
					bad.Set("Ring-Server-MAC", wrongMAC(k.tunnelAccept[:], accept(target)))
				}
				if s.verifyTunnel(attempt, &http.Response{StatusCode: 101, Header: bad}, o.Destination) == nil {
					t.Fatal("accepted invalid 101")
				}
			})
		}
		for _, change := range v.RequestReject {
			switch change {
			case "empty_host", "zero_port", "invalid_diagnostic":
				bad := o
				switch change {
				case "empty_host":
					bad.Destination.Host = ""
				case "zero_port":
					bad.Destination.Port = 0
				case "invalid_diagnostic":
					bad.DiagnosticRunID = strings.Repeat("A", 32)
				}
				if c, err := new(Client).OpenTunnel(t.Context(), bad); err != ErrInvalidRequest || c != nil {
					t.Fatal("invalid OPEN", change, err)
				}
			case "replayed_stream", "replayed_seq", "replayed_nonce", "diagnostic_run_id", "diagnostic_disabled", "early_payload":
			// Receiver-only checks are exercised in the plugin suite.
			default:
				t.Fatal(change)
			}
		}
		checkDialReplies(t, v, o, k)
	}
}

// Drive the actual client over a private socket. A denial must neither
// return a stream nor hand buffered application data to another transport.
func checkDialReplies(t *testing.T, v tunnelVectors, o TunnelOpenRequest, k sessionKeys) {
	d := testDirectory(t)
	l := listen(t, d.DataPath())
	x := v.Exchanges[0]
	for _, tc := range v.Dials {
		t.Run("dial/"+tc.Name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := goldenHeaders(x.Headers)
			seq := headerNumber(t, h, "Ring-Tunnel-Seq")
			c := &Client{config: testConfig(d, &testLifecycle{}), life: ctx, cancel: cancel, auth: session{instance: h.Get("Ring-Instance-ID"), keys: k, tunnelSeq: seq - 1}}
			trap := installDialCanaries(t, tc.Name == "positive_control", tc.Canaries)
			done := serveOnce(t, l, func(conn *net.UnixConn, br *bufio.Reader) {
				r, err := http.ReadRequest(br)
				if err != nil {
					t.Error(err)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != x.Body {
					t.Error("unexpected OPEN", err)
					return
				}
				if tc.Status != 101 {
					reply(conn, tc.Status, http.Header{}, []byte(tc.Reply))
					return
				}
				rh := goldenHeaders(x.ResponseHeaders)
				proof := mac(k.tunnelAccept, []byte("hoopa-ring/1/tunnel/accept"), u32(101), decode(c.auth.instance, 16), u64(o.Generation), decode(o.StreamID, 16), u64(seq), decode(r.Header.Get("Ring-Nonce"), 16), []byte(rh.Get("Ring-Target-Addr")))
				rh.Set("Ring-Server-MAC", encode(proof))
				reply(conn, 101, rh, nil)
				if _, err := br.ReadByte(); err != io.EOF {
					t.Error("expected write EOF", err)
					return
				}
				io.WriteString(conn, v.HalfClose)
			})
			stream, err := c.OpenTunnel(ctx, o)
			if tc.Name != "positive_control" {
				done()
				if err == nil || err.Error() != tc.Error || stream != nil || tc.Canaries != (dialCounts{}) {
					t.Fatal("unexpected fallback", err)
				}
				// Repeat the same denial for both a literal loopback target
				// and a name whose host resolution is trapped in memory.
				for _, host := range []string{"127.0.0.1", "canary.invalid."} {
					probe := o
					probe.Destination = Destination{host, trap}
					probe.StreamID = NewID()
					var denial Envelope
					if strict([]byte(tc.Reply), &denial) != nil {
						t.Fatal("denial schema")
					}
					denial.RequestID = probe.StreamID
					data, err := json.Marshal(denial)
					if err != nil {
						t.Fatal(err)
					}
					finish := serveOnce(t, l, func(conn *net.UnixConn, br *bufio.Reader) {
						r, err := http.ReadRequest(br)
						if err != nil {
							t.Error(err)
							return
						}
						io.Copy(io.Discard, r.Body)
						reply(conn, tc.Status, http.Header{}, data)
					})
					stream, err := c.OpenTunnel(ctx, probe)
					finish()
					if stream != nil || err == nil || err.Error() != tc.Error {
						t.Fatal("canary", host, err)
					}
				}
				return
			}
			defer done()
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if err := stream.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(stream)
			if err != nil || string(got) != v.HalfClose || len(got) == 0 {
				t.Fatal("lost reverse bytes after half-close", err)
			}
		})
	}
}

// Serial, per-case traps. The positive control exercises the same counters
// that must remain untouched on denial. No DNS packet leaves the process.
func installDialCanaries(t *testing.T, positive bool, want dialCounts) uint16 {
	t.Helper()
	var dns, tcp, requests, proxy atomic.Int32
	oldResolver, oldTransport := net.DefaultResolver, http.DefaultTransport
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		dns.Store(1) // one logical lookup may involve several resolver retries
		return nil, net.ErrClosed
	}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.IsAbs() {
			proxy.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			tcp.Add(1)
		}
	}
	server.Start()
	addr := server.Listener.Addr().(*net.TCPAddr)
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr.String()}), DisableKeepAlives: true}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		server.Close()
		net.DefaultResolver, http.DefaultTransport = oldResolver, oldTransport
		got := dialCounts{int(dns.Load()), int(tcp.Load()), int(requests.Load()), int(proxy.Load())}
		if got != want {
			t.Errorf("canaries got %+v, want %+v", got, want)
		}
	})
	if positive {
		net.DefaultResolver.LookupIP(t.Context(), "ip4", "canary.invalid.")
		res, err := http.Get("http://canary.invalid/id")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	return uint16(addr.Port)
}

// The daemon receives a domain-form SOCKS5 CONNECT from the managed
// proxy. The route and diagnostic ID are never part of these bytes.
func checkSOCKSConnect(t *testing.T, want, host string, port uint16) {
	t.Helper()
	frame := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	checkHex(t, "SOCKS5 CONNECT", binary.BigEndian.AppendUint16(frame, port), want)
}
