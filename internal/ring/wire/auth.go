package wire

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

var ErrAuthentication = &IPCError{Code: "authentication_failed"}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decode(s string, size int) []byte {
	if len(s) != base64.RawURLEncoding.EncodedLen(size) {
		return nil
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != size {
		return nil
	}
	return b
}

func randomBytes(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
func NewID() string            { return encode(randomBytes(16)) }

// NewChallenge binds the heartbeat sequence to a fresh 128-bit nonce.
func NewChallenge(seq uint64) string {
	return encode(append(u64(seq), randomBytes(16)...))
}

func validChallenge(seq uint64, challenge string) bool {
	raw := decode(challenge, 24)
	return seq != 0 && raw != nil && binary.BigEndian.Uint64(raw) == seq
}

func u32(v uint32) []byte     { return binary.BigEndian.AppendUint32(nil, v) }
func u64(v uint64) []byte     { return binary.BigEndian.AppendUint64(nil, v) }
func decimal(v uint64) string { return strconv.FormatUint(v, 10) }

func tuple(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

func mac(key [32]byte, fields ...[]byte) []byte {
	h := hmac.New(sha256.New, key[:])
	h.Write(tuple(fields...))
	return h.Sum(nil)
}

func helloTranscript(req HelloChallengeRequest, res HelloChallengeResponse, parent, child uint32, required []string) ([]byte, error) {
	instance := decode(req.InstanceID, 16)
	daemonNonce, pluginNonce := decode(req.DaemonNonce, 32), decode(res.PluginNonce, 32)
	if req.Protocol != Protocol || res.Protocol != Protocol || req.InstanceID != res.InstanceID || instance == nil || daemonNonce == nil || pluginNonce == nil || req.HoopaVersion != res.HoopaVersion || parent == 0 || child == 0 || res.Capabilities == nil {
		return nil, ErrAuthentication
	}
	var capabilities []byte
	for i, c := range res.Capabilities {
		if i > 0 && res.Capabilities[i-1] >= c {
			return nil, ErrAuthentication
		}
		switch c {
		case "bounded_heartbeat", CapabilityClockPolicyV2, "https_gate", "services", "peer_tcp", "netstack_only", "tcp_gate", "peer_relay", "ipn_watch", "disco_ping", "netcheck":
		default:
			return nil, ErrAuthentication
		}
		capabilities = append(capabilities, tuple([]byte(c))...)
	}
	for _, c := range required {
		found := false
		for _, cap := range res.Capabilities {
			if cap == c {
				found = true
				break
			}
		}
		if !found {
			return nil, ErrAuthentication
		}
	}
	return tuple(u32(Protocol), []byte(req.HoopaVersion), []byte(res.TailscaleVersion), instance, u32(parent), u32(child), daemonNonce, pluginNonce, capabilities), nil
}

func helloProof(key [32]byte, phase, role string, transcript []byte) []byte {
	return mac(key, []byte("hoopa-ring/2/hello"), []byte(phase), []byte(role), transcript)
}

type sessionKeys struct {
	controlRequest, controlResponse, tunnelOpen, tunnelAccept [32]byte
}

func deriveKeys(secret [32]byte, transcript, instance []byte) (sessionKeys, error) {
	salt := sha256.Sum256(transcript)
	var keys sessionKeys
	for _, label := range []struct {
		use, direction string
		dst            *[32]byte
	}{
		{"control", "daemon-to-plugin", &keys.controlRequest},
		{"control", "plugin-to-daemon", &keys.controlResponse},
		{"tunnel", "daemon-to-plugin", &keys.tunnelOpen},
		{"tunnel", "plugin-to-daemon", &keys.tunnelAccept},
	} {
		info := tuple([]byte("hoopa-ring/2/session"), []byte(label.use), []byte(label.direction), instance)
		b, err := hkdf.Key(sha256.New, secret[:], salt[:], string(info), 32)
		if err != nil {
			return sessionKeys{}, err
		}
		copy(label.dst[:], b)
		clear(b)
	}
	return keys, nil
}

// Sequence spaces are independent. Never hold the lock over a network
// operation: a slow diagnostic must not block revocation or a heartbeat.
type session struct {
	instance                           string
	keys                               sessionKeys
	mu                                 sync.Mutex
	requestSeq, responseSeq, tunnelSeq uint64
}

type attempt struct {
	method, path, id, nonce string
	generation, seq         uint64
}

func (s *session) signRequest(r *http.Request, body []byte, generation uint64, policyHash string, now uint64) (attempt, error) {
	return s.signAttempt(r, body, generation, policyHash, NewID(), NewID(), now, now)
}

// A logical retry retains the ID and first issuance, while each attempt
// binds a fresh nonce, sequence and timestamp.
func (s *session) signAttempt(r *http.Request, body []byte, generation uint64, policyHash, id, nonce string, now, first uint64) (attempt, error) {
	a := attempt{method: r.Method, path: r.URL.RequestURI(), id: id, nonce: nonce, generation: generation}
	hash := decode(policyHash, 32)
	if policyHash != "" && hash == nil {
		return attempt{}, ErrPolicyHash
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requestSeq == math.MaxUint64 {
		return attempt{}, ErrAuthentication
	}
	s.requestSeq++
	a.seq = s.requestSeq
	h := r.Header
	h.Set("Ring-Instance-ID", s.instance)
	h.Set("Ring-Auth-Generation", decimal(generation))
	h.Set("Ring-Request-ID", a.id)
	h.Set("Ring-Seq", decimal(a.seq))
	h.Set("Ring-Policy-Hash", policyHash)
	h.Set("Ring-Nonce", a.nonce)
	h.Set("Ring-Issued-At", decimal(now))
	h.Set("Ring-First-Issued-At", decimal(first))
	digest := sha256.Sum256(body)
	proof := mac(s.keys.controlRequest, []byte("hoopa-ring/2/control/request"), []byte(a.method), []byte(a.path), decode(s.instance, 16), u64(generation), decode(a.id, 16), u64(a.seq), hash, decode(a.nonce, 16), u64(now), u64(first), digest[:])
	h.Set("Ring-MAC", encode(proof))
	return a, nil
}

// net/http canonicalizes header names and retains each field value.
func single(h http.Header, name string) string {
	if fields := h.Values(name); len(fields) == 1 {
		return fields[0]
	}
	return ""
}

func matches(h http.Header, name, want string) bool {
	return hmac.Equal([]byte(single(h, name)), []byte(want))
}

func (s *session) verifyResponse(a attempt, res *http.Response, body []byte) error {
	h := res.Header
	raw := single(h, "Ring-Resp-Seq")
	seq, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || raw != decimal(seq) || !matches(h, "Ring-Instance-ID", s.instance) ||
		!matches(h, "Ring-Auth-Generation", decimal(a.generation)) || !matches(h, "Ring-Request-ID", a.id) ||
		!matches(h, "Ring-Echo-Seq", decimal(a.seq)) || !matches(h, "Ring-Echo-Nonce", a.nonce) {
		return ErrAuthentication
	}
	digest := sha256.Sum256(body)
	proof := mac(s.keys.controlResponse, []byte("hoopa-ring/2/control/response"), u32(uint32(res.StatusCode)), []byte(a.method), []byte(a.path), decode(s.instance, 16), u64(a.generation), decode(a.id, 16), u64(seq), u64(a.seq), decode(a.nonce, 16), digest[:])
	if !hmac.Equal(decode(single(h, "Ring-Server-MAC"), 32), proof) {
		return ErrAuthentication
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq <= s.responseSeq {
		return ErrAuthentication
	}
	s.responseSeq = seq
	return nil
}

const tunnelUpgrade = "hoopa-ring-tunnel/2"

func (s *session) signTunnel(r *http.Request, body []byte, open TunnelOpenRequest) (attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnelSeq == math.MaxUint64 {
		return attempt{}, ErrAuthentication
	}
	s.tunnelSeq++
	a := attempt{r.Method, r.URL.RequestURI(), open.StreamID, NewID(), open.Generation, s.tunnelSeq}
	h := r.Header
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", tunnelUpgrade)
	h.Set("Ring-Instance-ID", s.instance)
	h.Set("Ring-Auth-Generation", decimal(a.generation))
	h.Set("Ring-Stream-ID", a.id)
	h.Set("Ring-Tunnel-Seq", decimal(a.seq))
	h.Set("Ring-Nonce", a.nonce)
	digest := sha256.Sum256(body)
	proof := mac(s.keys.tunnelOpen, []byte("hoopa-ring/2/tunnel/open"), []byte(a.method), []byte(a.path), decode(s.instance, 16), u64(a.generation), decode(a.id, 16), u64(a.seq), decode(a.nonce, 16), digest[:])
	h.Set("Ring-MAC", encode(proof))
	return a, nil
}

func (s *session) verifyTunnel(a attempt, res *http.Response, dst Destination) error {
	h := res.Header
	target := single(h, "Ring-Target-Addr")
	addr, err := netip.ParseAddrPort(target)
	if res.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(single(h, "Connection"), "Upgrade") ||
		!matches(h, "Upgrade", tunnelUpgrade) || !matches(h, "Ring-Stream-ID", a.id) || !matches(h, "Ring-Tunnel-Seq", decimal(a.seq)) ||
		!matches(h, "Ring-Auth-Generation", decimal(a.generation)) || err != nil || addr.String() != target ||
		addr.Port() != dst.Port || addr.Addr().Zone() != "" || addr.Addr().Is4In6() {
		return ErrAuthentication
	}
	if ip, err := netip.ParseAddr(dst.Host); err == nil && ip.Unmap() != addr.Addr() {
		return ErrAuthentication
	}
	proof := mac(s.keys.tunnelAccept, []byte("hoopa-ring/2/tunnel/accept"), u32(101), decode(s.instance, 16), u64(a.generation), decode(a.id, 16), u64(a.seq), decode(a.nonce, 16), []byte(target))
	if !hmac.Equal(decode(single(h, "Ring-Server-MAC"), 32), proof) {
		return ErrAuthentication
	}
	return nil
}
