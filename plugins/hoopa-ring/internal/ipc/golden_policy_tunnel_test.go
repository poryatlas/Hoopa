package ipc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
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

type tunnelVectors struct {
	Connect, SocksConnectHex, HalfClose string
	Exchanges                           []exchangeVector
	RequestReject, ResponseReject       []string
	Dials                               []struct {
		Name, Error, Reply    string
		Status, NetstackCalls int
		Canaries              struct{ HostDNS, TCPAccept, HTTP, AlternateProxy int }
	}
}

func TestGoldenPolicy(t *testing.T) {
	v := golden[policyVectors](t, "policy")
	if len(v.States) != 4 || len(v.Variants) != 5 || len(v.Reject) != 2 || len(v.Aliases) != 5 || len(v.Commits) != 2 || len(v.Acks) != 2 || len(v.Transactions) != 11 {
		t.Fatal("policy inventory")
	}
	for _, tc := range v.States {
		t.Run(tc.Name, func(t *testing.T) {
			var o Outbound
			if !decode([]byte(tc.Body), &o) || string(marshal(o)) != tc.Body {
				t.Fatal("outbound wire encoding")
			}
			p := testPolicy(1700000000000)
			p.Outbound = o
			if _, err := PolicyHash(&p); err != nil {
				t.Fatal(err)
			}
			wantMode := "allowlist"
			if tc.Name == "omitted" || tc.Name == "null" {
				wantMode = "all_visible"
			}
			ids := []string{}
			if tc.Name == "listed" {
				ids = []string{"n-db", "n-work"}
			}
			if o.Mode != wantMode || !reflect.DeepEqual(o.Peers, ids) {
				t.Fatal("outbound state", o)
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
	hash, err := PolicyHash(&v.Policy)
	sum := sha256.Sum256([]byte(v.CanonicalPolicy))
	if err != nil || hash != v.Hash || hash != encode(sum[:]) || !reflect.DeepEqual(v.Policy, canonical()) {
		t.Fatal("canonical policy", err)
	}
	for _, tc := range v.Variants {
		t.Run(tc.Name, func(t *testing.T) {
			p := canonical()
			switch tc.Name {
			case "reordered":
				slices.Reverse(p.Outbound.Peers)
				slices.Reverse(p.Inbound.Denied)
			case "source_filters":
				p.Inbound.Leases[0].Sources[2].Tags = []string{"tag:dev"}
			case "outbound.deadline":
				p.Outbound.Deadline.End--
			case "inbound.deadline":
				p.Inbound.Deadline.End--
			case "relay.deadline":
				p.Relay.Deadline.End--
			default:
				t.Fatal(tc.Name)
			}
			if hash, err := PolicyHash(&p); err != nil || hash != tc.Hash || (hash == v.Hash) != (tc.Name == "reordered") {
				t.Fatal("policy digest", hash, err)
			}
		})
	}
	for _, change := range v.Reject {
		t.Run(change, func(t *testing.T) {
			p := canonical()
			switch change {
			case "all_visible_nonempty":
				p.Outbound.Mode = "all_visible"
			case "alias_conflict":
				p.Outbound.Aliases["DB.Corp.Internal."] = "n-work"
			default:
				t.Fatal(change)
			}
			if _, err := PolicyHash(&p); err == nil || err.Error() != "invalid_request" {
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
			if id := o.Aliases[tc.Host]; id != "" && id == tc.Owner && slices.Contains(o.Peers, id) {
				target = "100.64.0.2:8080"
			}
			if target != tc.Target {
				t.Fatal("alias binding", target)
			}
		})
	}
	checkTransactions(t, v)
}

type goldenResources struct {
	bound uint64
	fail  bool
}

func (r *goldenResources) Revoke(gen uint64, keep Capabilities, _, _ []string) (any, string) {
	if r.bound != 0 && keep.Outbound {
		r.bound = gen
	} else {
		r.bound = 0
	}
	return bindings(), ""
}
func (*goldenResources) Prepare(context.Context, uint64, Policy) string { return "" }
func (r *goldenResources) Activate(_ context.Context, gen uint64, p Policy) (any, string) {
	if r.fail {
		return nil, "operation_timeout"
	}
	r.bound = gen
	return object{"listen_ports": []uint16{p.Inbound.Leases[0].Listen}, "relay_udp_port": p.Relay.Port}, ""
}

func checkTransactions(t *testing.T, v policyVectors) {
	var commits [2]Commit
	for i, body := range v.Commits {
		if !decode([]byte(body), &commits[i]) || string(marshal(commits[i])) != body {
			t.Fatal("commit schema")
		}
	}
	for _, tc := range v.Transactions {
		t.Run(tc.Name, func(t *testing.T) {
			s, _ := fixture(t)
			now := s.sample()
			s.started, s.confirmed, s.live = true, true, after(now, lifetime)
			resources := new(goldenResources)
			s.hooks.Resources = resources
			s.hooks.RelayGuard = func() bool { return true }
			s.mu.Lock()
			defer s.mu.Unlock()
			var code string
			var ack, published uint64
			for _, step := range tc.Steps {
				if code != "" {
					t.Fatal("step after rejection", step)
				}
				gen := uint64(1)
				if strings.HasSuffix(step, "2") || step == "used" {
					gen = 2
				}
				a := attempt{gen: gen, hash: v.Hash, first: uint64(now.UnixMilli())}
				switch step {
				case "revoke", "revoke2", "keep2":
					keep := Capabilities{}
					if step == "keep2" {
						keep = v.Policy.vector()
					}
					_, code = s.revoke(a, Revoke{gen, v.Hash, keep, []string{}, []string{}, false})
					published, ack = 0, 0
				case "prepare", "prepare2":
					var p Policy
					if !decode([]byte(v.CanonicalPolicy), &p) {
						t.Fatal("policy schema")
					}
					_, code = s.prepare(t.Context(), a, Prepare{gen, v.Hash, p}, now)
					if code == "" && (s.phase != "READY" || s.effective.Outbound != (resources.bound != 0)) {
						t.Fatal("prepare changed admission")
					}
				case "commit", "commit2", "expired", "used", "lost", "fail":
					c := commits[gen-1]
					if step == "used" {
						// Replay the permit as issued, including its original generation.
						c.Permit = commits[0].Permit
					}
					if step == "expired" {
						c.Permit.End = a.first
					}
					resources.fail = step == "fail"
					var reply any
					reply, code = s.commit(t.Context(), a, c, now)
					if code == "" {
						if string(marshal(reply)) != v.Acks[gen-1] || s.phase != "COMMITTED" {
							t.Fatal("activation ACK", string(marshal(reply)))
						}
						if step != "lost" {
							ack = gen
						}
					}
					if resources.fail && s.ctx.Err() == nil {
						t.Fatal("activation failure left instance running")
					}
				case "publish", "publish2":
					// Publish is local to the daemon, never an extra RPC.
					if ack != gen || s.gen != gen || s.phase != "COMMITTED" {
						code = "generation_mismatch"
					} else {
						published = gen
					}
				default:
					t.Fatal(step)
				}
			}
			if code != tc.Error || published != tc.Published || resources.bound != tc.Bound {
				t.Fatal(code, published, resources.bound)
			}
		})
	}
}

func tunnelServer(t *testing.T, k keys, gen uint64) *Server {
	s, _ := fixture(t)
	s.keys = k
	now := s.sample()
	s.started, s.confirmed, s.live = true, true, after(now, lifetime)
	s.gen, s.phase = gen, "COMMITTED"
	s.hooks.Tunnel = func(context.Context, net.Conn, Open) {}
	p := testPolicy(uint64(now.UnixMilli()))
	p.Diagnostics.Explicit = true
	p.Diagnostics.Deadline = &p.Deadline
	g, code := s.validate(p, now, p.Deadline.Issued)
	if code != "" {
		t.Fatal(code)
	}
	s.active, s.effective = g, p.vector()
	return s
}

func TestGoldenTunnel(t *testing.T) {
	v := golden[tunnelVectors](t, "tunnel")
	if len(v.Exchanges) != 2 || len(v.RequestReject) != 9 || len(v.ResponseReject) != 7 || len(v.Dials) != 6 {
		t.Fatal("tunnel inventory")
	}
	k := goldenKeys(t)
	for i, x := range v.Exchanges {
		r := x.request(t)
		h := r.Header
		gen, seq := headerNumber(t, h, "Ring-Auth-Generation"), headerNumber(t, h, "Ring-Tunnel-Seq")
		s := tunnelServer(t, k, gen)
		o, code := s.open(r, []byte(x.Body))
		if code != "" || string(marshal(o)) != x.Body || x.Status != 101 || (i == 1) != runID.MatchString(o.Diagnostic) {
			t.Fatal("OPEN", code)
		}
		if i == 1 {
			checkSOCKSConnect(t, v.SocksConnectHex, o.Destination.Host, o.Destination.Port)
			connect, err := http.ReadRequest(bufio.NewReader(strings.NewReader(v.Connect)))
			if err != nil || connect.Method != "CONNECT" || connect.Host != fmt.Sprintf("%s:%d", o.Destination.Host, o.Destination.Port) {
				t.Fatal("CONNECT framing", err)
			}
		}
		id, nonce := binaryField(o.StreamID, 16), binaryField(h.Get("Ring-Nonce"), 16)
		digest := sha256.Sum256([]byte(x.Body))
		req := tuple("hoopa-ring/2/tunnel/open", x.Method, x.Path, s.boot.Instance[:], gen, id, seq, nonce, digest[:])
		target := x.ResponseHeaders["Ring-Target-Addr"]
		res := tuple("hoopa-ring/2/tunnel/accept", uint32(x.Status), s.boot.Instance[:], gen, id, seq, nonce, target)
		checkHex(t, "tunnel open", req, x.RequestHex)
		checkHex(t, "tunnel accept", res, x.ResponseHex)
		headers, err := o.AcceptHeaders(netip.MustParseAddrPort(target))
		if err != nil || !reflect.DeepEqual(headers, goldenHeaders(x.ResponseHeaders)) {
			t.Fatal("reverse proof", err)
		}
		if i == 0 {
			checkDialOutcomes(t, v, k, gen)
			for _, change := range v.ResponseReject {
				t.Run("accept/"+change, func(t *testing.T) {
					bad := netip.MustParseAddrPort(target)
					switch change {
					case "wrong_port":
						bad = netip.AddrPortFrom(bad.Addr(), bad.Port()+1)
					case "malformed_target":
						bad = netip.AddrPort{}
					case "substituted_ip":
						bad = netip.MustParseAddrPort("100.64.0.3:8080")
					case "late_dial":
						s.gen++
						defer func() { s.gen-- }()
					case "missing_mac", "tampered_mac", "substituted_socket":
						// Compare a substituted proof against this exact OPEN.
						proof := ""
						if change == "tampered_mac" {
							proof = h.Get("Ring-MAC")
						}
						if change == "substituted_socket" {
							proof = v.Exchanges[1].ResponseHeaders["Ring-Server-MAC"]
						}
						if hmac.Equal(binaryField(proof, 32), binaryField(headers.Get("Ring-Server-MAC"), 32)) {
							t.Fatal("reverse proof not bound")
						}
						return
					default:
						t.Fatal(change)
					}
					if h, err := o.AcceptHeaders(bad); err == nil || h != nil {
						t.Fatal("signed unverified target")
					}
				})
			}
			continue
		}
		for _, change := range v.RequestReject {
			t.Run("open/"+change, func(t *testing.T) {
				s := tunnelServer(t, k, gen)
				r := x.request(t)
				raw := []byte(x.Body)
				bad := o
				want := "authentication_failed"
				switch change {
				case "replayed_stream":
					s.streams[o.StreamID] = true
				case "replayed_nonce":
					s.streams[h.Get("Ring-Nonce")] = true
				case "replayed_seq":
					s.tunnelSeq = seq
				case "diagnostic_run_id":
					bad.Diagnostic = strings.Repeat("f", 32)
					raw = marshal(bad) // original MAC must fail for a different valid ID
				case "diagnostic_disabled":
					s.active.policy.Diagnostics.Explicit = false
					want = "capability_disabled"
				case "invalid_diagnostic", "empty_host", "zero_port":
					switch change {
					case "invalid_diagnostic":
						bad.Diagnostic = strings.ToUpper(o.Diagnostic)
					case "empty_host":
						bad.Destination.Host = ""
					case "zero_port":
						bad.Destination.Port = 0
					}
					raw = marshal(bad)
					sum := sha256.Sum256(raw)
					r.Header.Set("Ring-MAC", encode(mac(k.open, "hoopa-ring/2/tunnel/open", x.Method, x.Path, s.boot.Instance[:], gen, id, seq, nonce, sum[:])))
					want = "invalid_request"
				case "early_payload":
					var b bytes.Buffer
					fmt.Fprintf(&b, "POST /v2/tunnel HTTP/1.1\r\nHost: hoopa-ring\r\nContent-Length: %d\r\n", len(raw))
					r.Header.Write(&b)
					b.WriteString("\r\n" + x.Body)
					frame := b.String()
					if _, body, err := readRequest(bufio.NewReader(strings.NewReader(frame))); err != nil || string(body) != x.Body {
						t.Fatal("valid framing", err)
					}
					if _, _, err := readRequest(bufio.NewReader(strings.NewReader(frame + v.HalfClose))); err == nil {
						t.Fatal("accepted early payload")
					}
					return
				default:
					t.Fatal(change)
				}
				if _, code := s.open(r, raw); code != want {
					t.Fatalf("got %q, want %q", code, want)
				}
			})
		}
	}
}

// Model the callback boundary offline. The adapter's real tsd.System matrix
// runs in peer.TestNetstackCallbacks. The process lab tests route withdrawal
// against a running tsnet node independently of these wire error bytes.
func checkDialOutcomes(t *testing.T, v tunnelVectors, k keys, gen uint64) {
	x := v.Exchanges[0]
	dst := netip.MustParseAddrPort(x.ResponseHeaders["Ring-Target-Addr"])
	for _, tc := range v.Dials {
		t.Run("dial/"+tc.Name, func(t *testing.T) {
			s := tunnelServer(t, k, gen)
			o, code := s.open(x.request(t), []byte(x.Body))
			if code != "" {
				t.Fatal(code)
			}
			var calls int
			owns := func(ip netip.Addr) bool { return tc.Name != "withdrawn_route" && ip == dst.Addr() }
			dial := func() error {
				calls++
				if tc.Name == "late_dial" {
					s.gen++
				}
				_, err := o.AcceptHeaders(dst)
				return err
			}
			switch tc.Name {
			case "nil_adapter":
				if c, err := peer.NewNetstackDialer(nil).DialPeerTCP(t.Context(), dst); err != peer.ErrNetstackUnavailable || c != nil {
					t.Fatal("nil adapter", err)
				}
				code = peer.ErrNetstackUnavailable.Error()
			case "nil_use_netstack_for_ip":
				owns = nil
			case "nil_netstack_dial_tcp":
				dial = nil
			case "withdrawn_route", "late_dial", "positive_control":
			default:
				t.Fatal(tc.Name)
			}
			if code == "" {
				switch {
				case owns == nil || dial == nil:
					code = peer.ErrNetstackUnavailable.Error()
				case !owns(dst.Addr()):
					code = peer.ErrPeerDenied.Error()
				default:
					if err := dial(); err != nil {
						code = err.Error()
					}
				}
			}
			if calls != tc.NetstackCalls || code != tc.Error {
				t.Fatal("dial", calls, code)
			}
			if code == "" {
				if tc.Status != 101 || tc.Reply != "" || tc.Canaries.HostDNS != 1 || tc.Canaries.TCPAccept != 1 || tc.Canaries.HTTP != 1 || tc.Canaries.AlternateProxy != 1 {
					t.Fatal("positive control")
				}
				return
			}
			raw := encodeReply(s.instance, attempt{id: o.StreamID, gen: o.Generation}, nil, code)
			if errorStatus(code) != tc.Status || string(raw) != tc.Reply || !reflect.ValueOf(tc.Canaries).IsZero() {
				t.Fatal("denial bytes or fallback", string(raw))
			}
		})
	}
}

// The daemon receives a domain-form SOCKS5 CONNECT from the managed
// proxy. The route and diagnostic ID are never part of these bytes.
func checkSOCKSConnect(t *testing.T, want, host string, port uint16) {
	t.Helper()
	frame := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	checkHex(t, "SOCKS5 CONNECT", binary.BigEndian.AppendUint16(frame, port), want)
}
