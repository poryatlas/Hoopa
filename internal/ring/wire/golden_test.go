package wire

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
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/poryatlas/hoopa/internal/platform"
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
	Challenge     HelloChallengeRequest
	Response      HelloChallengeResponse
	Finish        HelloFinishRequest
	Ack           HelloFinishResponse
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
	raw, err := os.ReadFile("../../../contracts/ring/v2/" + family + "/vectors.json")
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

func goldenBoot(t *testing.T) BootstrapRecord {
	v := golden[bootVectors](t, "bootstrap")
	token := LinuxStartToken(v.BootID, v.ParentPID, v.ParentUID, v.StartTicks)
	checkHex(t, "parent token", token[:], v.StartTokenHex)
	return BootstrapRecord{v.Protocol, [16]byte(decode(v.InstanceID, 16)), [32]byte(unhex(t, v.KeyHex)), v.ParentPID, v.ParentUID, token}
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
			var r BootstrapRecord
			if len(input) != BootstrapSize {
				return
			}
			if _, err := binary.Decode(input, binary.BigEndian, &r); err != nil {
				t.Fatal(err)
			}
			// Rebase the fixture's process fields to this test process. A
			// different start token can only be detected by the receiver.
			r.ParentPID += uint32(os.Getpid()) - b.ParentPID
			r.ParentUID += uint32(os.Geteuid()) - b.ParentUID
			p, err := NewLaunchPipes()
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			reader := inherited(t, p.BootstrapRead)
			err = p.Deliver(&r)
			got, readErr := io.ReadAll(reader)
			if readErr != nil || (err == nil && r.ParentStartToken == b.ParentStartToken) != tc.Valid {
				t.Fatal("delivery", err, readErr)
			}
			if err != nil && len(got) != 0 {
				t.Fatal("bytes delivered after rejection")
			}
			if err == nil {
				binary.BigEndian.PutUint32(input[52:], r.ParentPID)
				binary.BigEndian.PutUint32(input[56:], r.ParentUID)
				if !bytes.Equal(got, input) {
					t.Fatal("delivered record differs")
				}
			}
		})
	}
	for _, tc := range v.Paths {
		var code string
		if err := ValidateSocketPath(tc.Path); err != nil {
			code = err.Error()
		}
		if len(tc.Path) != tc.Bytes || code != tc.Error {
			t.Fatal("path", tc.Bytes, code)
		}
	}
	for _, guard := range v.Guards {
		t.Run(guard, func(t *testing.T) {
			switch guard {
			case "bad_mode", "symlink":
				d := testDirectory(t)
				path := d.ControlPath()
				if guard == "symlink" {
					if err := os.Symlink(d.DataPath(), path); err != nil {
						t.Fatal(err)
					}
					defer os.Remove(path)
				} else {
					listen(t, path)
					if err := os.Chmod(path, 0660); err != nil {
						t.Fatal(err)
					}
				}
				if d.verify("c") != ErrSocketPath {
					t.Fatal("unsafe socket accepted")
				}
			case "leaked_writer":
				p, err := NewLaunchPipes()
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				flags, err := unix.FcntlInt(p.DeathWrite.Fd(), unix.F_GETFD, 0)
				files, e := p.ExtraFiles(nil)
				if err != nil || e != nil || flags&unix.FD_CLOEXEC == 0 || len(files) != 2 || files[0] != p.BootstrapRead || files[1] != p.DeathRead {
					t.Fatal("unsafe FD inheritance")
				}
			case "identity_in_use":
				checkLockConflict(t)
			default:
				t.Fatal(guard)
			}
		})
	}
}

func goldenKeys(t *testing.T) sessionKeys {
	v := golden[helloVectors](t, "hello")
	b := goldenBoot(t)
	tr, err := helloTranscript(v.Challenge, v.Response, b.ParentPID, v.PluginPID, []string{CapabilityClockPolicyV2, "peer_tcp", "netstack_only"})
	if err != nil {
		t.Fatal(err)
	}
	checkHex(t, "hello transcript", tr, v.TranscriptHex)
	k, err := deriveKeys(b.Key, tr, b.InstanceID[:])
	if err != nil {
		t.Fatal(err)
	}
	checkHex(t, "request", k.controlRequest[:], v.KeysHex.ControlRequest)
	checkHex(t, "response", k.controlResponse[:], v.KeysHex.ControlResponse)
	checkHex(t, "open", k.tunnelOpen[:], v.KeysHex.TunnelOpen)
	checkHex(t, "accept", k.tunnelAccept[:], v.KeysHex.TunnelAccept)
	return k
}

func TestGoldenHello(t *testing.T) {
	v := golden[helloVectors](t, "hello")
	b, k := goldenBoot(t), goldenKeys(t)
	if len(v.Reject) != 11 || len(v.Timing) != 4 || v.Challenge.Phase != "challenge" || v.Challenge.Protocol != b.Protocol || v.Challenge.InstanceID != encode(b.InstanceID[:]) || v.Response.TailscaleVersion != "v1.106.8" {
		t.Fatal("hello inventory")
	}
	for _, change := range append([]string{"valid"}, v.Reject...) {
		t.Run(change, func(t *testing.T) {
			req, res, finish, ack := v.Challenge, v.Response, v.Finish, v.Ack
			parent, child := b.ParentPID, v.PluginPID
			switch change {
			case "valid":
			case "protocol":
				res.Protocol = 1
			case "release":
				res.HoopaVersion += "x"
			case "upstream":
				res.TailscaleVersion += "x"
			case "instance":
				res.InstanceID = encode(make([]byte, 16))
			case "daemon_nonce":
				req.DaemonNonce = res.PluginNonce
			case "plugin_nonce":
				res.PluginNonce = req.DaemonNonce
			case "parent_pid":
				parent++
			case "plugin_pid":
				child++
			case "challenge_proof":
				res.NonceProof = finish.NonceProof
			case "finish_proof":
				finish.NonceProof = res.NonceProof
			case "ack_proof":
				ack.NonceProof = res.NonceProof
			default:
				t.Fatal(change)
			}
			tr, err := helloTranscript(req, res, parent, child, nil)
			ok := err == nil && res.NonceProof == encode(helloProof(b.Key, "challenge", "plugin", tr)) &&
				finish == (HelloFinishRequest{"finish", Protocol, req.HoopaVersion, req.InstanceID, encode(helloProof(b.Key, "finish", "daemon", tr))}) &&
				ack.NonceProof == encode(helloProof(k.controlResponse, "ack", "plugin", tr))
			if ok != (change == "valid") {
				t.Fatal("proof binding")
			}
		})
	}
	for _, tc := range v.Timing {
		spawn := time.UnixMilli(v.SpawnMS)
		start, finish := spawn.Add(time.Duration(tc.StartMS)*time.Millisecond), spawn.Add(time.Duration(tc.FinishMS)*time.Millisecond)
		if (finish.Before(start.Add(ordinaryTimeout)) && finish.Before(spawn.Add(5*time.Second))) != tc.Valid {
			t.Fatal(tc)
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
	inst, id, nonce := decode(h.Get("Ring-Instance-ID"), 16), decode(h.Get("Ring-Request-ID"), 16), decode(h.Get("Ring-Nonce"), 16)
	hash := decode(h.Get("Ring-Policy-Hash"), 32)
	body, reply := sha256.Sum256([]byte(x.Body)), sha256.Sum256([]byte(x.Reply))
	req := tuple([]byte("hoopa-ring/2/control/request"), []byte(x.Method), []byte(x.Path), inst, u64(gen), id, u64(seq), hash, nonce, u64(issued), u64(first), body[:])
	res := tuple([]byte("hoopa-ring/2/control/response"), u32(uint32(x.Status)), []byte(x.Method), []byte(x.Path), inst, u64(gen), id, u64(resp), u64(seq), nonce, reply[:])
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
	canon, err := CanonicalPolicyJSON(v.Policy)
	digest, e := PolicyDigest(v.Policy)
	if err != nil || e != nil || string(canon) != v.CanonicalPolicy || digest != v.Exchanges[0].Headers["Ring-Policy-Hash"] {
		t.Fatal("canonical policy", err, e)
	}
	for _, x := range v.Exchanges {
		t.Run(x.Method, func(t *testing.T) {
			x.checkTuples(t, k.controlRequest[:], k.controlResponse[:])
			r := x.request(t)
			h, rh := r.Header, goldenHeaders(x.ResponseHeaders)
			gen, seq, resp := headerNumber(t, h, "Ring-Auth-Generation"), headerNumber(t, h, "Ring-Seq"), headerNumber(t, rh, "Ring-Resp-Seq")
			id, nonce := h.Get("Ring-Request-ID"), h.Get("Ring-Nonce")
			s := session{instance: h.Get("Ring-Instance-ID"), keys: k, requestSeq: seq - 1}
			var in any
			if x.Method == "POST" {
				in = new(RevokeRequest)
				if strict([]byte(x.Body), in) != nil {
					t.Fatal("request body")
				}
			}
			out, body, err := request(x.Path, in)
			if err != nil || string(body) != x.Body {
				t.Fatal("serialized body", err)
			}
			a, err := s.signAttempt(out, body, gen, h.Get("Ring-Policy-Hash"), id, nonce, uint64(v.NowMS), uint64(v.NowMS))

			if err != nil {
				t.Fatal(err)
			}
			for name, want := range x.Headers {
				if !slices.Equal(out.Header.Values(name), []string{want}) {
					t.Fatal(name)
				}
			}
			if s.verifyResponse(a, &http.Response{StatusCode: x.Status, Header: rh}, []byte(x.Reply)) != nil {
				t.Fatal("valid response")
			}
			if x.Reply != "" {
				err := result([]byte(x.Reply), s.instance, id, gen, x.Status, 200, new(RevokeResponse))
				if ipc, ok := err.(*IPCError); !ok || ipc.Code != "generation_mismatch" {
					t.Fatal("authenticated error envelope", err)
				}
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
						bad.Header.Set("Ring-MAC", wrongMAC(k.controlResponse[:], unhex(t, x.RequestHex)))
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
					// Sign the actual target and body again, preserving the attempt
					// identity. Replays must advance the sequence and use a new nonce.
					sender := session{instance: s.instance, keys: k, requestSeq: max(previous, seq-1)}
					fresh, err := http.NewRequest(x.Method, "http://hoopa-ring"+bad.RequestURI, nil)
					if err != nil {
						t.Fatal(err)
					}
					nextNonce := nonce
					if seen == nonce {
						nextNonce = v.Attempts[0].Nonce
					}
					if _, err := sender.signAttempt(fresh, body, gen, h.Get("Ring-Policy-Hash"), id, nextNonce, uint64(v.NowMS), uint64(v.NowMS)); err != nil {
						t.Fatal(err)
					}
					if reflect.DeepEqual(fresh.Header, bad.Header) {
						t.Fatal("mutation preserved all signed headers")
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
						bad.Set("Ring-Server-MAC", wrongMAC(k.controlRequest[:], unhex(t, x.ResponseHex)))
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
					receiver := session{instance: s.instance, keys: k, responseSeq: previous}
					changed := a
					changed.path = path
					if receiver.verifyResponse(changed, &http.Response{StatusCode: status, Header: bad}, reply) == nil || receiver.responseSeq != previous {
						t.Fatal("accepted or consumed invalid response")
					}
				})
			}
		})
	}
	// Receiver-side window and conflict decisions are checked against
	// the same exact signed bytes in the plugin suite.
	x := v.Exchanges[0]
	for _, tc := range v.Attempts {
		t.Run(tc.Name, func(t *testing.T) {
			r := x.request(t)
			h := r.Header
			s := session{instance: h.Get("Ring-Instance-ID"), keys: k, requestSeq: headerNumber(t, h, "Ring-Seq")}
			body := []byte(x.Body + tc.BodySuffix)
			issued, first := uint64(v.NowMS+tc.IssuedMS), uint64(v.NowMS+tc.FirstMS)
			a, err := s.signAttempt(r, body, headerNumber(t, h, "Ring-Auth-Generation"), h.Get("Ring-Policy-Hash"), tc.RequestID, tc.Nonce, issued, first)
			if err != nil || h.Get("Ring-MAC") != tc.MAC || h.Get("Ring-First-Issued-At") != decimal(first) || h.Get("Ring-Issued-At") != decimal(issued) {
				t.Fatal("retry binding", err)
			}
			var code string
			switch {
			case tc.IssuedMS > tc.ElapsedMS+2000 || tc.ElapsedMS-tc.IssuedMS >= 10000 || tc.FirstMS > tc.IssuedMS || tc.ElapsedMS-tc.FirstMS >= 60000:
				code = "request_expired"
			case a.id == x.Headers["Ring-Request-ID"] && (tc.FirstMS != 0 || string(body) != x.Body):
				code = "request_id_conflict"
			}
			if code != tc.Error || v.NonceCapacity != 8192 {
				t.Fatal(code)
			}
		})
	}
}

// The supervisor imports wire. Keep the contract checks here independent
// of its clock implementation, which is exercised by ring/clock_test.go.
func TestGoldenLiveness(t *testing.T) {
	v := golden[liveVectors](t, "liveness")
	var req RenewRequest
	if err := strict([]byte(v.RenewBody), &req); err != nil {
		t.Fatal(err)
	}
	_, raw, err := request("/v2/renew", req)
	if err != nil || string(raw) != v.RenewBody || !validChallenge(req.HeartbeatSeq, req.Challenge) || req.TTLMS != v.CutoffMS || req.NotAfterUnixMS != v.StartMS+v.CadenceMS+v.CutoffMS {
		t.Fatal("heartbeat encoding", err)
	}
	if len(v.Renewals) != 9 || len(v.Events) != 7 || v.CadenceMS != 5000 || v.CutoffMS != 13000 || v.WatchdogMS != 2000 || v.ExitMS != v.CutoffMS+v.WatchdogMS || v.ExitMS > 15000 {
		t.Fatal("liveness budget")
	}
	if v.Slice != (Deadline{43200000, v.StartMS + 43200000, v.StartMS}) || v.RotateAtMS != v.Slice.NotAfterUnixMS-900000 || v.NextGeneration != req.AuthGeneration+1 {
		t.Fatal("continuous rotation")
	}
	for _, tc := range v.Renewals {
		t.Run(tc.Name, func(t *testing.T) {
			r := req
			r.TTLMS = tc.TTLMS
			r.NotAfterUnixMS = v.StartMS + tc.AbsoluteMS
			ack := RenewResponse{r.HeartbeatSeq, r.Challenge, min(r.NotAfterUnixMS, v.StartMS+v.CadenceMS+r.TTLMS)}
			gen := r.AuthGeneration
			switch tc.Name {
			case "retry_sequence":
				ack.AcceptedHeartbeatSeq--
			case "repeat_challenge":
				ack.Challenge = encode(make([]byte, 16))
			case "wrong_generation":
				gen++
			}
			var effective uint64
			if gen == r.AuthGeneration && ack.AcceptedHeartbeatSeq == r.HeartbeatSeq && ack.Challenge == r.Challenge && tc.ReceivedMS < v.CutoffMS && ack.EffectiveNotAfterUnixMS > v.StartMS+tc.ReceivedMS {
				effective = ack.EffectiveNotAfterUnixMS - v.StartMS
			}
			if effective != tc.EffectiveMS {
				t.Fatal("receipt bound", effective)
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
			trusted := TrustedClockElapsed(wall, mono, boot)
			if trusted != tc.Trusted {
				t.Fatalf("clock trust got %v (class %s), want %v", trusted, ClassifyClockElapsed(wall, mono, boot), tc.Trusted)
			}
		})
	}
	// The server event fixture uses time.UnixMilli, so monotonic elapsed
	// time equals wall elapsed time. The table above varies all three.
	for _, tc := range v.Events {
		t.Run(tc.Name, func(t *testing.T) {
			var code string
			switch {
			case tc.Name == "fd4_eof" || tc.Name == "wake":
				p, err := NewLaunchPipes()
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				ctx, cancel := context.WithCancel(t.Context())
				c := Client{life: ctx, cancel: cancel, config: ClientConfig{DeathWriter: p.DeathWrite}}
				c.Close()
				if ctx.Err() == nil {
					t.Fatal("admission remained open")
				}
				if _, err := p.DeathRead.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("missing parent EOF", err)
				}
				code = "plugin_not_ready"
			case !TrustedClockElapsed(time.Duration(tc.WallMS)*time.Millisecond, time.Duration(tc.WallMS)*time.Millisecond, time.Duration(tc.BootMS)*time.Millisecond):
				code = "clock_untrusted"
			case max(tc.WallMS, tc.BootMS) >= int64(v.CutoffMS):
				code = "request_expired"
			}
			if code != tc.Error {
				t.Fatal(code)
			}
		})
	}
}

// Build the independent plugin's ./internal/ipc test binary with go test -c
// and set HOOPA_RING_IPC_TEST_BINARY to its absolute path for a real UDS run.
func TestGoldenCrossModuleUDS(t *testing.T) {
	binary := os.Getenv("HOOPA_RING_IPC_TEST_BINARY")
	if binary == "" {
		t.Skip("set HOOPA_RING_IPC_TEST_BINARY to the plugin IPC test binary")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("absolute test binary path required")
	}
	t.Run("control", func(t *testing.T) { runGoldenChild(t, binary, false) })
	t.Run("stalled_cleanup", func(t *testing.T) { runGoldenChild(t, binary, true) })
}

func runGoldenChild(t *testing.T, binary string, stall bool) {
	boot, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := platform.ProcessStarttime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	token, err := ParentStartToken(boot, start)
	if err != nil {
		t.Fatal(err)
	}
	record := NewBootstrap(token)
	d := testDirectory(t)
	p, err := NewLaunchPipes()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 22*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestGoldenServerProcess$")
	cmd.Env = []string{"HOOPA_RING_GOLDEN_CHILD=" + d.Path(), "GORACE=atexit_sleep_ms=0"}
	if stall {
		cmd.Env = append(cmd.Env, "HOOPA_RING_STALL=1")
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.ExtraFiles, err = p.ExtraFiles(nil)
	if err != nil {
		t.Fatal(err)
	}
	spawn := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	pid := cmd.Process.Pid
	birth, err := platform.ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Deliver(record); err != nil {
		t.Fatal(err)
	}
	for d.verify("c") != nil || d.verify("d") != nil {
		if time.Since(spawn) >= 5*time.Second {
			t.Fatal("socket readiness timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
	client, err := Hello(ctx, ClientConfig{
		Sockets: d, PluginPID: uint32(pid), SpawnedAt: spawn, HoopaVersion: "fixture", TailscaleVersion: "v1.106.8",
		RequiredCapabilities: []string{CapabilityClockPolicyV2, "peer_tcp", "netstack_only"}, DeathWriter: p.DeathWrite, OnStop: func() {},
		VerifyPeer: func(_ *net.UnixConn, child uint32) error {
			current, err := platform.ProcessStarttime(int(child))
			if err != nil || current != birth || int(child) != pid {
				return ErrAuthentication
			}
			return nil
		},
	}, record)
	if err != nil {
		t.Fatal("hello", err)
	}
	defer client.Close()
	status, err := client.Status(ctx, 0, true)
	if err != nil || status.State != "running" {
		t.Fatal("status", err)
	}
	if stall {
		// No heartbeat or parent EOF. The backend blocks permanently on
		// Close, so only the independent hard-exit watchdog can reap it.
		started := time.Now()
		err := cmd.Wait()
		elapsed := time.Since(started)
		v := golden[liveVectors](t, "liveness")
		if err == nil || cmd.ProcessState.ExitCode() != 1 || ctx.Err() != nil || elapsed > time.Duration(v.ExitMS)*time.Millisecond || time.Since(spawn) < time.Duration(v.CutoffMS)*time.Millisecond {
			t.Fatal("lost authorization exit", elapsed, err)
		}
		t.Logf("stalled backend exited in %v", elapsed)
		return
	}
	renew := RenewRequest{0, 1, NewChallenge(1), 13000, uint64(time.Now().UnixMilli()) + 13000}
	if _, err := client.Renew(ctx, renew); err != nil {
		t.Fatal("renew", err)
	}
	if _, err := client.Renew(ctx, renew); err == nil || err.Error() != "request_expired" {
		t.Fatal("stale challenge", err)
	}
	now := uint64(time.Now().UnixMilli())
	deadline := Deadline{60000, now + 60000, now}
	if _, err := client.Up(ctx, 0, UpRequest{IdentityRef: "fixture", IdentityDirRef: "fixture", Hostname: "fixture", ExpectedTailnet: "synthetic", Deadline: deadline}); err != nil {
		t.Fatal("up", err)
	}
	inspected, err := client.Inspect(ctx, 0, InspectRequest{Target: "127.0.0.1:8080"})
	if err != nil || inspected.TargetProof != strings.Repeat("a", 64) {
		t.Fatal("inspect", err)
	}
	cert, err := client.Certificate(ctx, 0, CertificateRequest{Action: "status", FQDN: "node.lab.ts.net"})
	if err != nil || cert.State != "cert_pending" {
		t.Fatal("certificate status", err)
	}
	_, err = client.Certificate(ctx, 0, CertificateRequest{Action: "prepare", OperationID: NewID(), LeaseID: NewID(), FQDN: "node.lab.ts.net", Target: "127.0.0.1:8080", TargetProof: inspected.TargetProof, NotAfterUnixMS: now + 5000})
	if err == nil || err.Error() != "capability_disabled" {
		t.Fatal("uncommitted certificate preparation", err)
	}
	policy := golden[controlVectors](t, "control-auth").Policy
	policy.Deadline = deadline
	hash, err := PolicyDigest(policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PolicyRevoke(ctx, RevokeRequest{AuthGeneration: 1, PolicyHash: hash}); err != nil {
		t.Fatal("revoke", err)
	}
	if _, err := client.PolicyPrepare(ctx, PrepareRequest{1, hash, policy}); err != nil {
		t.Fatal("prepare", err)
	}
	permit := CommitPermit{NewID(), client.auth.instance, 1, hash, 5000, now + 5000}
	if _, err := client.PolicyCommit(ctx, CommitRequest{1, hash, permit}); err != nil {
		t.Fatal("commit", err)
	}
	conn, err := client.OpenTunnel(ctx, TunnelOpenRequest{Generation: 1, Destination: Destination{"100.64.0.7", 443}})
	if err != nil {
		t.Fatal("tunnel", err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var payload [2]byte
	if _, err := io.ReadFull(conn, payload[:]); err != nil || string(payload[:]) != "ok" {
		t.Fatal("tunnel payload", err)
	}
	ack, err := client.Shutdown(ctx, 1, ShutdownRequest{ReasonCode: "stop"})
	if err != nil || !ack.Closing {
		t.Fatal("shutdown", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal("reap", err)
	}
}
