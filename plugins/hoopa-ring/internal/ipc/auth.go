package ipc

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func encode(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func binaryField(s string, n int) []byte {
	if len(s) != base64.RawURLEncoding.EncodedLen(n) {
		return nil
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != n {
		return nil
	}
	return b
}
func random(n int) []byte     { b := make([]byte, n); rand.Read(b); return b }
func NewID() string           { return encode(random(16)) }
func decimal(n uint64) string { return strconv.FormatUint(n, 10) }
func number(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && s == decimal(n)
}

func tuple(fields ...any) []byte {
	var out []byte
	for _, field := range fields {
		var b []byte
		switch v := field.(type) {
		case uint32:
			b = binary.BigEndian.AppendUint32(nil, v)
		case uint64:
			b = binary.BigEndian.AppendUint64(nil, v)
		case string:
			b = []byte(v)
		case []byte:
			b = v
		default:
			panic("invalid transcript field")
		}
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		out = append(out, b...)
	}
	return out
}
func mac(key []byte, fields ...any) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(tuple(fields...))
	return h.Sum(nil)
}

type keys struct{ request, response, open, accept []byte }

func (k *keys) derive(secret, transcript, instance []byte) error {
	salt := sha256.Sum256(transcript)
	for _, label := range []struct {
		use, dir string
		dest     *[]byte
	}{
		{"control", "daemon-to-plugin", &k.request}, {"control", "plugin-to-daemon", &k.response},
		{"tunnel", "daemon-to-plugin", &k.open}, {"tunnel", "plugin-to-daemon", &k.accept},
	} {
		info := tuple("hoopa-ring/2/session", label.use, label.dir, instance)
		v, err := hkdf.Key(sha256.New, secret, salt[:], string(info), 32)
		if err != nil {
			return err
		}
		*label.dest = v
	}
	return nil
}

type hello struct {
	Phase    string `json:"phase"`
	Protocol uint32 `json:"protocol"`
	Version  string `json:"hoopa_version"`
	Instance string `json:"instance_id"`
	Nonce    string `json:"daemon_nonce,omitempty"`
	Proof    string `json:"nonce_proof,omitempty"`
}

func helloTranscript(b *bootstrap, version string, pluginPID uint32, daemon, plugin []byte) []byte {
	var caps []byte
	for _, c := range CapabilitiesList {
		caps = append(caps, tuple(c)...)
	}
	return tuple(uint32(Protocol), version, Upstream, b.Instance[:], b.PID, pluginPID, daemon, plugin, caps)
}

func (s *Server) hello(conn uint64, body []byte, now sample) (any, string) {
	var h hello
	if s.confirmed || !now.Before(s.spawn.Add(5*time.Second)) || !decode(body, &h) {
		return nil, "authentication_failed"
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || len(fields) != 5 {
		return nil, "invalid_request"
	}
	if h.Protocol != Protocol || h.Version != s.version {
		return nil, "protocol_unsupported"
	}
	if h.Instance != s.instance {
		return nil, "instance_mismatch"
	}
	b := s.boot
	switch h.Phase {
	case "challenge":
		daemon := binaryField(h.Nonce, 32)
		if s.transcript != nil || h.Proof != "" || daemon == nil {
			return nil, "authentication_failed"
		}
		plugin := random(32)
		s.transcript = helloTranscript(b, s.version, uint32(os.Getpid()), daemon, plugin)
		s.challengeConn = conn
		s.challengeEnd = now.Add(3 * time.Second)
		proof := mac(b.Key[:], "hoopa-ring/2/hello", "challenge", "plugin", s.transcript)
		return object{"protocol": Protocol, "hoopa_version": s.version, "tailscale_version": Upstream, "instance_id": s.instance, "capabilities": CapabilitiesList, "plugin_nonce": encode(plugin), "nonce_proof": encode(proof)}, ""
	case "finish":
		defer s.erase()
		if h.Nonce != "" || s.transcript == nil || s.challengeConn != conn || !now.Before(s.challengeEnd) {
			return nil, "authentication_failed"
		}
		want := mac(b.Key[:], "hoopa-ring/2/hello", "finish", "daemon", s.transcript)
		if !hmac.Equal(binaryField(h.Proof, 32), want) || s.keys.derive(b.Key[:], s.transcript, b.Instance[:]) != nil {
			return nil, "authentication_failed"
		}
		ack := mac(s.keys.response, "hoopa-ring/2/hello", "ack", "plugin", s.transcript)
		s.confirmed = true
		s.arm(after(now, lifetime), now)
		s.publishAdmissionLocked(now)
		return envelope{Protocol: Protocol, ID: NewID(), Instance: s.instance, OK: true, Result: object{"nonce_proof": encode(ack)}}, ""
	}
	return nil, "invalid_request"
}
func (s *Server) erase() { clear(s.boot.Key[:]); clear(s.transcript); s.transcript = nil }

type attempt struct {
	method, path, id, nonce, hash string
	gen, seq, issued, first       uint64
}
type receipt struct {
	binding [32]byte
	end     time.Time
	done    chan struct{}
	status  int
	data    []byte
	headers http.Header
}
type authState struct {
	keys                               keys
	requestSeq, responseSeq, tunnelSeq uint64
	nonces                             map[string]time.Time
	writes                             map[string]*receipt
	streams                            map[string]bool
}

const (
	maxNonces  = 8192
	maxWrites  = 1024
	extraSlots = 128
)

func (s *Server) verify(r *http.Request, body []byte, now time.Time) (attempt, *receipt, string) {
	h := r.Header
	gen, gok := number(h.Get("Ring-Auth-Generation"))
	seq, sok := number(h.Get("Ring-Seq"))
	issued, iok := number(h.Get("Ring-Issued-At"))
	first, fok := number(h.Get("Ring-First-Issued-At"))
	a := attempt{r.Method, r.RequestURI, h.Get("Ring-Request-ID"), h.Get("Ring-Nonce"), h.Get("Ring-Policy-Hash"), gen, seq, issued, first}
	id, nonce, hash := binaryField(a.id, 16), binaryField(a.nonce, 16), binaryField(a.hash, 32)
	for _, name := range []string{"Instance-ID", "Auth-Generation", "Request-ID", "Seq", "Policy-Hash", "Nonce", "Issued-At", "First-Issued-At", "MAC"} {
		if len(h.Values("Ring-"+name)) != 1 {
			return a, nil, "authentication_failed"
		}
	}
	if !gok || !sok || !iok || !fok || id == nil || nonce == nil || a.hash != "" && hash == nil {
		return a, nil, "authentication_failed"
	}
	if h.Get("Ring-Instance-ID") != s.instance {
		return a, nil, "instance_mismatch"
	}
	sum := sha256.Sum256(body)
	proof := mac(s.keys.request, "hoopa-ring/2/control/request", a.method, a.path, s.boot.Instance[:], gen, id, seq, hash, nonce, issued, first, sum[:])
	if !hmac.Equal(proof, binaryField(h.Get("Ring-MAC"), 32)) || seq <= s.requestSeq {
		return a, nil, "authentication_failed"
	}
	ms := uint64(now.UnixMilli())
	if issued > ms+2000 || issued+10000 <= ms || first == 0 || first > issued || first+60000 <= ms {
		return a, nil, "request_expired"
	}
	if _, seen := s.nonces[a.nonce]; seen {
		return a, nil, "authentication_failed"
	}
	reserve := 0
	switch a.path {
	case "/v2/renew", "/v2/policy/revoke", "/v2/shutdown":
		reserve = extraSlots
	}
	if len(s.nonces) >= maxNonces+reserve || len(s.writes) >= maxWrites+reserve {
		s.stop()
		return a, nil, "budget_exhausted"
	}
	s.requestSeq = seq
	s.nonces[a.nonce] = now.Add(12 * time.Second)
	if strings.HasPrefix(a.path, "/v2/policy/") != (hash != nil) {
		return a, nil, "policy_hash_mismatch"
	}
	binding := sha256.Sum256(tuple(a.method, a.path, gen, hash, first, sum[:]))
	if rec := s.writes[a.id]; rec != nil {
		if binding != rec.binding || r.Method != "POST" {
			return a, nil, "request_id_conflict"
		}
		return a, rec, ""
	}
	if r.Method == "POST" {
		s.writes[a.id] = &receipt{binding: binding, end: now.Add(time.Duration(first+60000-ms) * time.Millisecond), done: make(chan struct{})}
	}
	return a, nil, ""
}

func (s *Server) sign(a attempt, status int, body []byte) http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responseSeq++
	if s.responseSeq == 0 {
		s.stop()
		return nil
	}
	sum := sha256.Sum256(body)
	proof := mac(s.keys.response, "hoopa-ring/2/control/response", uint32(status), a.method, a.path, s.boot.Instance[:], a.gen, binaryField(a.id, 16), s.responseSeq, a.seq, binaryField(a.nonce, 16), sum[:])
	h := http.Header{}
	h.Set("Ring-Instance-ID", s.instance)
	h.Set("Ring-Request-ID", a.id)
	h.Set("Ring-Auth-Generation", decimal(a.gen))
	h.Set("Ring-Resp-Seq", decimal(s.responseSeq))
	h.Set("Ring-Echo-Seq", decimal(a.seq))
	h.Set("Ring-Echo-Nonce", a.nonce)
	h.Set("Ring-Server-MAC", encode(proof))
	return h
}
