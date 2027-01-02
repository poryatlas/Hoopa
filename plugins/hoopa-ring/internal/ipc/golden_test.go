package ipc

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These known answers are fixed inputs, not generated from either Go codec.
// Each module runs independently with GOWORK=off.
type bootVectors struct {
	Protocol, ParentPID, ParentUID            uint32
	BootID, InstanceID, KeyHex, StartTokenHex string
	StartTicks                                uint64
	Records                                   []struct {
		Name, FD3Hex string
		Valid        bool
	}
	Paths []struct {
		Path, Error string
		Bytes       int
	}
	Guards []string
}

type helloVectors struct {
	SpawnMS       int64
	PluginPID     uint32
	Challenge     hello
	Response      challengeResponse
	Finish        hello
	Ack           ackProof
	TranscriptHex string
	KeysHex       struct{ ControlRequest, ControlResponse, TunnelOpen, TunnelAccept string }
	Reject        []string
	Timing        []struct {
		StartMS, FinishMS int64
		Valid             bool
	}
}

type exchangeVector struct {
	Method, Path, Body, RequestHex, Reply, ResponseHex string
	Headers, ResponseHeaders                           map[string]string
	Status                                             int
}

type controlVectors struct {
	NowMS                         int64
	Policy                        Policy
	CanonicalPolicy               string
	Exchanges                     []exchangeVector
	RequestReject, ResponseReject []string
	Attempts                      []struct {
		Name, Error, RequestID, Nonce, BodySuffix, MAC string
		ElapsedMS, IssuedMS, FirstMS                   int64
	}
	NonceCapacity int
}

type liveVectors struct {
	StartMS, CadenceMS, CutoffMS, WatchdogMS, ExitMS, RotateAtMS uint64
	NextGeneration                                               uint64
	Slice                                                        Deadline
	RenewBody                                                    string
	Renewals                                                     []struct {
		Name                                       string
		ReceivedMS, TTLMS, AbsoluteMS, EffectiveMS uint64
	}
	ClockSamples []struct {
		Name                   string
		WallMS, MonoMS, BootMS int64
		Trusted                bool
	}
	Events []struct {
		Name, Error    string
		WallMS, BootMS int64
	}
}

func golden[T any](t *testing.T, family string) T {
	t.Helper()
	raw, err := os.ReadFile("../../../../contracts/ring/v2/" + family + "/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v T
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if d.Decode(new(any)) != io.EOF {
		t.Fatal("trailing fixture data")
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func checkHex(t *testing.T, field string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Fatalf("%s differs from golden bytes", field)
	}
}

func goldenHeaders(v map[string]string) http.Header {
	h := http.Header{}
	for k, x := range v {
		h.Set(k, x)
	}
	return h
}

func headerNumber(t *testing.T, h http.Header, k string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(h.Get(k), 10, 64)
	if err != nil || decimal(n) != h.Get(k) {
		t.Fatal("noncanonical header", k)
	}
	return n
}

// Two independent opens must conflict, including within the same process.
func checkLockConflict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.lock")
	first, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := unix.Flock(int(first.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(second.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		t.Fatal("second identity lock", err)
	}
}

func goldenBoot(t *testing.T) bootstrap {
	v := golden[bootVectors](t, "bootstrap")
	token := sha256.Sum256(tuple("linux", v.BootID, v.ParentPID, v.ParentUID, v.StartTicks))
	checkHex(t, "parent token", token[:], v.StartTokenHex)
	return bootstrap{v.Protocol, [16]byte(binaryField(v.InstanceID, 16)), [32]byte(unhex(t, v.KeyHex)), v.ParentPID, v.ParentUID, token}
}

func goldenPipe(t *testing.T, data []byte) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	if _, err = w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGoldenBootstrap(t *testing.T) {
	v := golden[bootVectors](t, "bootstrap")
	b := goldenBoot(t)
	raw, err := binary.Append(nil, binary.BigEndian, b)
	if err != nil || len(raw) != 92 || len(v.Records) != 9 || len(v.Paths) != 3 || len(v.Guards) != 4 {
		t.Fatal("invalid bootstrap inventory", err)
	}
	for _, tc := range v.Records {
		t.Run(tc.Name, func(t *testing.T) {
			input := unhex(t, tc.FD3Hex)
			if bytes.Equal(input, raw) != tc.Valid {
				t.Fatal("FD 3 record")
			}
			// Preserve every mutation while rebasing only the fixed identity
			// to the native direct parent required by bootstrap.read.
			if len(input) == 92 {
				pid, uid := uint32(os.Getppid()), uint32(os.Geteuid())
				token, err := startToken(pid, uid)
				if err != nil {
					t.Fatal(err)
				}
				binary.BigEndian.PutUint32(input[52:], pid+binary.BigEndian.Uint32(input[52:])-b.PID)
				binary.BigEndian.PutUint32(input[56:], uid+binary.BigEndian.Uint32(input[56:])-b.UID)
				if bytes.Equal(input[60:], b.Token[:]) {
					copy(input[60:], token[:])
				}
			}
			var got bootstrap
			err := got.read(goldenPipe(t, input))
			if (err == nil) != tc.Valid || tc.Valid && (got.Instance != b.Instance || got.Key != b.Key) || !tc.Valid && got.Key != [32]byte{} {
				t.Fatal("read", err)
			}
			if tc.Name == "swapped_fd3_fd4" {
				stopped := false
				watchParent(goldenPipe(t, raw), func() { stopped = true })
				if !stopped {
					t.Fatal("FD 4 data ignored")
				}
			}
		})
	}
	for _, tc := range v.Paths {
		path, err := socketPath(filepath.Dir(tc.Path), filepath.Base(tc.Path))
		var code string
		if err != nil {
			code = err.Error()
		}
		if len(tc.Path) != tc.Bytes || code != tc.Error || err == nil && path != tc.Path {
			t.Fatal("path", tc.Bytes, code)
		}
	}
	for _, guard := range v.Guards {
		t.Run(guard, func(t *testing.T) {
			switch guard {
			case "bad_mode", "symlink":
				root := "/tmp"
				if runtime.GOOS == "darwin" {
					root = "/private/tmp"
				}
				base, err := os.MkdirTemp(root, "ring-")
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(base)
				dir := filepath.Join(base, "hr-"+hex.EncodeToString(b.Instance[:]))
				if guard == "symlink" {
					if err := os.Symlink(t.TempDir(), dir); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Mkdir(dir, 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(dir, 0755); err != nil {
						t.Fatal(err)
					}
				}
				b.UID = uint32(os.Geteuid())
				if sock, err := openSocket(dir, "c", &b); err != unsafeSocket {
					if sock != nil {
						sock.close()
					}
					t.Fatal("unexpected socket result", err)
				}
			case "leaked_writer":
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				defer w.Close()
				if _, err := pipeReader(int(w.Fd())); err != badBootstrap {
					t.Fatal("writer accepted as FD 4")
				}
			case "identity_in_use":
				checkLockConflict(t)
			default:
				t.Fatal(guard)
			}
		})
	}
}

type challengeResponse struct {
	Protocol     uint32   `json:"protocol"`
	Version      string   `json:"hoopa_version"`
	Upstream     string   `json:"tailscale_version"`
	Instance     string   `json:"instance_id"`
	Capabilities []string `json:"capabilities"`
	Nonce        string   `json:"plugin_nonce"`
	Proof        string   `json:"nonce_proof"`
}
type ackProof struct {
	Proof string `json:"nonce_proof"`
}

func goldenServer(t *testing.T) *Server {
	v := golden[helloVectors](t, "hello")
	b := goldenBoot(t)
	s := newServer(t.Context(), v.Challenge.Version, &b, &fakeNode{}, Hooks{})
	s.spawn = time.UnixMilli(v.SpawnMS)
	t.Cleanup(func() {
		s.stop()
		if s.liveTimer != nil {
			s.liveTimer.Stop()
		}
	})
	return s
}

func goldenKeys(t *testing.T) keys {
	v := golden[helloVectors](t, "hello")
	b := goldenBoot(t)
	tr := helloTranscript(&b, v.Challenge.Version, v.PluginPID, binaryField(v.Challenge.Nonce, 32), binaryField(v.Response.Nonce, 32))
	checkHex(t, "hello transcript", tr, v.TranscriptHex)
	var k keys
	if err := k.derive(b.Key[:], tr, b.Instance[:]); err != nil {
		t.Fatal(err)
	}
	checkHex(t, "request", k.request, v.KeysHex.ControlRequest)
	checkHex(t, "response", k.response, v.KeysHex.ControlResponse)
	checkHex(t, "open", k.open, v.KeysHex.TunnelOpen)
	checkHex(t, "accept", k.accept, v.KeysHex.TunnelAccept)
	return k
}

func TestGoldenHello(t *testing.T) {
	v := golden[helloVectors](t, "hello")
	b, k := goldenBoot(t), goldenKeys(t)
	tr := unhex(t, v.TranscriptHex)
	if len(v.Reject) != 11 || len(v.Timing) != 4 || v.Response.Instance != v.Challenge.Instance || v.Response.Protocol != Protocol || v.Response.Version != v.Challenge.Version || v.Response.Upstream != Upstream || !slices.Equal(v.Response.Capabilities, CapabilitiesList) {
		t.Fatal("hello inventory")
	}
	for _, change := range append([]string{"valid"}, v.Reject...) {
		t.Run(change, func(t *testing.T) {
			s := goldenServer(t)
			req, res, finish, ack := v.Challenge, v.Response, v.Finish, v.Ack
			parent, child := b.PID, v.PluginPID
			switch change {
			case "valid":
			case "protocol":
				req.Protocol = 1
			case "release":
				req.Version += "x"
			case "upstream":
				res.Upstream += "x"
			case "instance":
				req.Instance = encode(make([]byte, 16))
			case "daemon_nonce":
				req.Nonce = res.Nonce
			case "plugin_nonce":
				res.Nonce = req.Nonce
			case "parent_pid":
				parent++
			case "plugin_pid":
				child++
			case "challenge_proof":
				res.Proof = finish.Proof
			case "finish_proof":
				finish.Proof = res.Proof
			case "ack_proof":
				ack.Proof = res.Proof
			default:
				t.Fatal(change)
			}
			now := sample{Time: s.spawn}
			_, code := s.hello(1, marshal(req), now)
			// Reconstruct the peer's view, including any differing version or PID.
			var caps []byte
			for _, c := range res.Capabilities {
				caps = append(caps, tuple(c)...)
			}
			peer := tuple(req.Protocol, req.Version, res.Upstream, binaryField(req.Instance, 16), parent, child, binaryField(req.Nonce, 32), binaryField(res.Nonce, 32), caps)
			switch change {
			case "protocol", "release":
				if code != "protocol_unsupported" {
					t.Fatal("version check", code)
				}
				return
			case "instance":
				if code != "instance_mismatch" {
					t.Fatal("instance check", code)
				}
				return
			}
			if code != "" {
				t.Fatal("challenge", code)
			}
			// Use the fixed peer transcript in place of the real PID and
			// server nonce, then exercise the production finish verifier.
			s.transcript = bytes.Clone(peer)
			challengeOK := encode(mac(b.Key[:], "hoopa-ring/2/hello", "challenge", "plugin", peer)) == res.Proof
			out, code := s.hello(1, marshal(finish), now)
			if change == "finish_proof" || !bytes.Equal(tr, peer) {
				if code != "authentication_failed" || s.confirmed {
					t.Fatal("accepted mismatched finish", code)
				}
				return
			}
			if code != "" {
				t.Fatal(code)
			}
			ackOK := out.(envelope).Result.(object)["nonce_proof"] == ack.Proof &&
				encode(mac(k.response, "hoopa-ring/2/hello", "ack", "plugin", peer)) == ack.Proof
			if (challengeOK && ackOK) != (change == "valid") {
				t.Fatal("proof binding")
			}
		})
	}
	for _, tc := range v.Timing {
		s := goldenServer(t)
		at := func(ms int64) sample {
			return sample{time.UnixMilli(v.SpawnMS + ms), time.Duration(ms) * time.Millisecond}
		}
		if _, code := s.hello(1, marshal(v.Challenge), at(tc.StartMS)); code != "" {
			t.Fatal(code)
		}
		// Substitute the deterministic transcript for the per-process PID and random nonce.
		s.transcript = bytes.Clone(tr)
		out, code := s.hello(1, marshal(v.Finish), at(tc.FinishMS))
		if (code == "") != tc.Valid || s.confirmed != tc.Valid {
			t.Fatal(tc, code)
		}
		if tc.Valid && (out.(envelope).Result.(object)["nonce_proof"] != v.Ack.Proof || s.boot.Key != [32]byte{}) {
			t.Fatal("finish ack")
		}
	}
}

func wrongMAC(key, data []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return encode(m.Sum(nil))
}

// Check the pre-HMAC byte strings separately so that a failure identifies
// framing, body serialization, or the directional proof independently.
func (x exchangeVector) checkTuples(t *testing.T, requestKey, responseKey []byte) {
	t.Helper()
	h, r := goldenHeaders(x.Headers), goldenHeaders(x.ResponseHeaders)
	gen, seq, resp := headerNumber(t, h, "Ring-Auth-Generation"), headerNumber(t, h, "Ring-Seq"), headerNumber(t, r, "Ring-Resp-Seq")
	issued, first := headerNumber(t, h, "Ring-Issued-At"), headerNumber(t, h, "Ring-First-Issued-At")
	inst, id, nonce := binaryField(h.Get("Ring-Instance-ID"), 16), binaryField(h.Get("Ring-Request-ID"), 16), binaryField(h.Get("Ring-Nonce"), 16)
	hash := binaryField(h.Get("Ring-Policy-Hash"), 32)
	body, reply := sha256.Sum256([]byte(x.Body)), sha256.Sum256([]byte(x.Reply))
	req := tuple([]byte("hoopa-ring/2/control/request"), []byte(x.Method), []byte(x.Path), inst, gen, id, seq, hash, nonce, issued, first, body[:])
	res := tuple([]byte("hoopa-ring/2/control/response"), uint32(x.Status), []byte(x.Method), []byte(x.Path), inst, gen, id, resp, seq, nonce, reply[:])
	checkHex(t, "request tuple", req, x.RequestHex)
	checkHex(t, "response tuple", res, x.ResponseHex)
	for _, p := range []struct {
		key, data []byte
		signature string
	}{
		{requestKey, req, h.Get("Ring-MAC")}, {responseKey, res, r.Get("Ring-Server-MAC")},
	} {
		m := hmac.New(sha256.New, p.key)
		m.Write(p.data)
		if encode(m.Sum(nil)) != p.signature {
			t.Fatal("incorrect directional MAC")
		}
	}
}

func (x exchangeVector) request(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequest(x.Method, "http://hoopa-ring"+x.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.RequestURI = x.Path
	r.Header = goldenHeaders(x.Headers)
	return r
}

func TestGoldenControlAuth(t *testing.T) {
	v := golden[controlVectors](t, "control-auth")
	k := goldenKeys(t)
	if len(v.Exchanges) != 2 || len(v.RequestReject) != 8 || len(v.ResponseReject) != 11 || len(v.Attempts) != 8 {
		t.Fatal("control inventory")
	}
	digest, err := PolicyHash(&v.Policy)
	sum := sha256.Sum256([]byte(v.CanonicalPolicy))
	if err != nil || digest != encode(sum[:]) || digest != v.Exchanges[0].Headers["Ring-Policy-Hash"] {
		t.Fatal("canonical policy", err)
	}
	for _, x := range v.Exchanges {
		t.Run(x.Method, func(t *testing.T) {
			x.checkTuples(t, k.request, k.response)
			r := x.request(t)
			h, rh := r.Header, goldenHeaders(x.ResponseHeaders)
			gen, seq, resp := headerNumber(t, h, "Ring-Auth-Generation"), headerNumber(t, h, "Ring-Seq"), headerNumber(t, rh, "Ring-Resp-Seq")
			id, nonce := h.Get("Ring-Request-ID"), h.Get("Ring-Nonce")
			now := time.UnixMilli(v.NowMS)
			s := goldenServer(t)
			s.keys = k
			a, rec, code := s.verify(r, []byte(x.Body), now)
			if code != "" || rec != nil || a.seq != seq || a.gen != gen || a.id != id || a.nonce != nonce {
				t.Fatal("valid request", code)
			}
			if x.Reply != "" {
				reply := encodeReply(s.instance, a, nil, "generation_mismatch")
				if string(reply) != x.Reply {
					t.Fatal("error envelope")
				}
			}
			s.responseSeq = resp - 1
			if !reflect.DeepEqual(s.sign(a, x.Status, []byte(x.Reply)), rh) {
				t.Fatal("response headers")
			}
			for _, change := range v.RequestReject {
				t.Run("request/"+change, func(t *testing.T) {
					bad := x.request(t)
					body := []byte(x.Body)
					var previous uint64
					var seen string
					switch change {
					case "body":
						body = append(body, ' ')
					case "path":
						bad.RequestURI = "/v2/status"
					case "query":
						bad.RequestURI = bad.URL.Path + "?after_seq=43"
					case "direction":
						bad.Header.Set("Ring-MAC", wrongMAC(k.response, unhex(t, x.RequestHex)))
					case "duplicate":
						bad.Header.Add("ring-seq", decimal(seq))
					case "old_seq":
						previous = seq + 1
					case "replayed_seq":
						previous = seq
					case "replayed_nonce":
						seen = nonce
					default:
						t.Fatal(change)
					}
					receiver := goldenServer(t)
					receiver.keys = k
					receiver.requestSeq = previous
					if seen != "" {
						receiver.nonces[seen] = now.Add(time.Second)
					}
					if _, _, code := receiver.verify(bad, body, now); code != "authentication_failed" || receiver.requestSeq != previous || len(receiver.writes) != 0 {
						t.Fatal("request accepted or consumed", code)
					}
				})
			}
			for _, change := range v.ResponseReject {
				t.Run("response/"+change, func(t *testing.T) {
					bad := rh.Clone()
					status, path, reply, previous := x.Status, x.Path, []byte(x.Reply), uint64(0)
					switch change {
					case "body":
						reply = append(reply, ' ')
					case "path":
						path = "/v2/status"
					case "query":
						path = r.URL.Path + "?after_seq=43"
					case "status":
						status++
					case "direction":
						bad.Set("Ring-Server-MAC", wrongMAC(k.request, unhex(t, x.ResponseHex)))
					case "duplicate":
						bad.Add("ring-resp-seq", decimal(resp))
					case "old_seq":
						previous = resp + 1
					case "replayed_seq":
						previous = resp
					case "echo_seq":
						bad.Set("Ring-Echo-Seq", decimal(seq+1))
					case "echo_nonce":
						bad.Set("Ring-Echo-Nonce", id)
					case "missing_mac":
						bad.Del("Ring-Server-MAC")
					default:
						t.Fatal(change)
					}
					sender := goldenServer(t)
					sender.keys = k
					sender.responseSeq = max(previous, resp-1)
					changed := a
					changed.path = path
					expected := sender.sign(changed, status, reply)
					if reflect.DeepEqual(expected, bad) {
						t.Fatal("not distinguishable from signed response")
					}
				})
			}
		})
	}
	x := v.Exchanges[0]
	for _, tc := range v.Attempts {
		t.Run(tc.Name, func(t *testing.T) {
			s := goldenServer(t)
			s.keys = k
			now := time.UnixMilli(v.NowMS)
			body := []byte(x.Body)
			a, _, code := s.verify(x.request(t), body, now)
			if code != "" {
				t.Fatal(code)
			}
			a.issued, a.first = uint64(v.NowMS+tc.IssuedMS), uint64(v.NowMS+tc.FirstMS)
			a.seq++
			retry := a.id == tc.RequestID
			a.id, a.nonce = tc.RequestID, tc.Nonce
			body = append(body, tc.BodySuffix...)
			r := signed(s.boot, k, a, body)
			if r.Header.Get("Ring-MAC") != tc.MAC {
				t.Fatal("retry MAC")
			}
			_, rec, code := s.verify(r, body, now.Add(time.Duration(tc.ElapsedMS)*time.Millisecond))
			if code != tc.Error || (rec != nil) != (retry && code == "") || rec != nil && rec != s.writes[a.id] {
				t.Fatal("retry result", code)
			}
		})
	}
	t.Run("nonce_capacity", func(t *testing.T) {
		s := goldenServer(t)
		s.keys = k
		now := time.UnixMilli(v.NowMS)
		for i := range v.NonceCapacity {
			s.nonces[strconv.Itoa(i)] = now.Add(time.Second)
		}
		if _, _, code := s.verify(v.Exchanges[1].request(t), nil, now); code != "budget_exhausted" || s.ctx.Err() == nil || len(s.nonces) != maxNonces {
			t.Fatal("nonce budget", code)
		}
	})
}

func TestGoldenLiveness(t *testing.T) {
	v := golden[liveVectors](t, "liveness")
	var req Renew
	if !decode([]byte(v.RenewBody), &req) || string(marshal(req)) != v.RenewBody || req.TTL != v.CutoffMS || req.End != v.StartMS+v.CadenceMS+v.CutoffMS {
		t.Fatal("heartbeat encoding")
	}
	if len(v.Renewals) != 9 || len(v.Events) != 7 || v.CadenceMS != uint64(heartbeat.Milliseconds()) || v.CutoffMS != uint64(lifetime.Milliseconds()) || v.WatchdogMS != 2000 || v.ExitMS != v.CutoffMS+v.WatchdogMS || v.ExitMS > 15000 {
		t.Fatal("liveness budget")
	}
	start := sample{Time: time.UnixMilli(int64(v.StartMS))}
	slice, ok := v.Slice.bound(start, maxGrant)
	if !ok || slice.remaining(start) != uint64(maxGrant.Milliseconds()) || slice.utc-v.RotateAtMS != 900000 || v.NextGeneration != req.Generation+1 {
		t.Fatal("continuous rotation")
	}
	ready := func(t *testing.T) *Server {
		s := goldenServer(t)
		s.confirmed = true
		s.gen = req.Generation
		s.live = after(start, lifetime)
		s.clock.trust(start)
		return s
	}
	for _, tc := range v.Renewals {
		t.Run(tc.Name, func(t *testing.T) {
			s := ready(t)
			at := time.Duration(tc.ReceivedMS) * time.Millisecond
			s.sample = func() sample { return sample{start.Add(at), at} }
			r := req
			r.TTL = tc.TTLMS
			r.End = v.StartMS + tc.AbsoluteMS
			switch tc.Name {
			case "retry_sequence":
				s.heartbeatSeq = r.Seq
			case "repeat_challenge":
				r.Seq++
			case "wrong_generation":
				r.Generation++
			}
			original := s.live
			now, code := s.check()
			var result any
			if code == "" {
				result, code = s.renew(attempt{gen: s.gen, first: v.StartMS + v.CadenceMS}, r, now)
			}
			if tc.EffectiveMS == 0 {
				if code == "" || s.live != original {
					t.Fatal("refreshed stale lease")
				}
				return
			}
			if code != "" || s.live.utc != v.StartMS+tc.EffectiveMS || s.live.remaining(now) != tc.EffectiveMS-tc.ReceivedMS {
				t.Fatal("cutoff", s.live, code)
			}
			ack := result.(object)
			if ack["accepted_heartbeat_seq"] != r.Seq || ack["challenge"] != r.Challenge || ack["effective_not_after_unix_ms"] != s.live.utc {
				t.Fatal("receipt")
			}
		})
	}
	if len(v.ClockSamples) != 10 {
		t.Fatal("incomplete clock samples")
	}
	for _, tc := range v.ClockSamples {
		t.Run(tc.Name, func(t *testing.T) {
			wall := time.Duration(tc.WallMS) * time.Millisecond
			mono := time.Duration(tc.MonoMS) * time.Millisecond
			boot := time.Duration(tc.BootMS) * time.Millisecond
			trusted := TrustedElapsed(wall, mono, boot)
			if trusted != tc.Trusted {
				t.Fatal("clock trust", trusted)
			}
		})
	}
	// The server event fixture uses time.UnixMilli, so monotonic elapsed
	// time equals wall elapsed time. The table above varies all three.
	for _, tc := range v.Events {
		t.Run(tc.Name, func(t *testing.T) {
			s := ready(t)
			s.sample = func() sample {
				return sample{start.Add(time.Duration(tc.WallMS) * time.Millisecond), time.Duration(tc.BootMS) * time.Millisecond}
			}
			switch tc.Name {
			case "wake":
				s.Wake()
			case "fd4_eof":
				watchParent(goldenPipe(t, nil), s.stop)
			}
			if _, code := s.check(); code != tc.Error {
				t.Fatal("admission", code)
			}
			if tc.Error != "" {
				s.sample = func() sample { return start }
				if _, code := s.check(); code != "plugin_not_ready" || s.ctx.Err() == nil {
					t.Fatal("revived terminal instance")
				}
			}
		})
	}
}

// Invoked by the daemon module's opt-in Unix socket test. The fake node
// never starts tsnet or dials any host.
type stuckNode struct{ *fakeNode }

func (*stuckNode) Close() error { select {} }

func TestGoldenServerProcess(t *testing.T) {
	dir := os.Getenv("HOOPA_RING_GOLDEN_CHILD")
	if dir == "" {
		t.Skip("child process only")
	}
	fake := &fakeNode{id: Identity{State: "running", Match: true}}
	var node Backend = fake
	if os.Getenv("HOOPA_RING_STALL") == "1" {
		node = &stuckNode{fake}
	}
	hooks := Hooks{Tunnel: func(_ context.Context, c net.Conn, o Open) {
		h, err := o.AcceptHeaders(netip.MustParseAddrPort("100.64.0.7:443"))
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n")
		h.Write(c)
		io.WriteString(c, "\r\nok")
	}}
	hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
		"/v2/inbound/inspect": func(context.Context, uint64, url.Values, json.RawMessage) (any, string) {
			return InspectResponse{TargetProof: strings.Repeat("a", 64)}, ""
		},
		"/v2/inbound/certificate": func(context.Context, uint64, url.Values, json.RawMessage) (any, string) {
			return CertificateResponse{State: "cert_pending"}, ""
		},
	}
	if err := Run(t.Context(), dir, "fixture", node, hooks); err != nil {
		t.Fatal(err)
	}
}
