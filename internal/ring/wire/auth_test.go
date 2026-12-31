package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
)

func TestHelloKnownAnswers(t *testing.T) {
	var secret [32]byte
	for n := range secret {
		secret[n] = byte(n)
	}
	instance := encode(secret[:16])
	req := HelloChallengeRequest{"challenge", 1, "v0.6", instance, encode(bytes.Repeat([]byte{1}, 32))}
	res := HelloChallengeResponse{1, "v0.6", "v1.106.8", instance, []string{"ipn_watch", "peer_tcp"}, encode(bytes.Repeat([]byte{2}, 32)), ""}
	tr, err := helloTranscript(req, res, 300, 400, []string{"peer_tcp"})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := deriveKeys(secret, tr, secret[:16])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(tr)
	for _, tc := range []struct {
		name string
		got  []byte
		want string
	}{
		{"transcript", sum[:], "bc0f7a9550489b303174da63a205c0f29301537fbcbdc166830c0df83e47baa8"},
		{"challenge", helloProof(secret, "challenge", "plugin", tr), "b34c729ac43c696d2ca4a7e3a98c9acecd1ecd5f0ff7f4e35acbe8783aae8694"},
		{"finish", helloProof(secret, "finish", "daemon", tr), "42cb19440d394a7388fa492e0268c4ccf89c22fa70a1effc534ede6675c60921"},
		{"ack", helloProof(keys.controlResponse, "ack", "plugin", tr), "ee616432dc250368770fdc531f603de8068c0243df606d9565ba1922a55d038d"},
		{"request", keys.controlRequest[:], "95adddb01e375cabcf80b4ff8505876025167b08153d27a2c7a4d83548161da1"},
		{"response", keys.controlResponse[:], "18bd452135a8582c49a7e02581c55f1f7f893a73a520ef7198416ca0e933094d"},
		{"open", keys.tunnelOpen[:], "e6de06b8cfcff142a2881bf94ea28d01810ba79c881721e8bf4194bb4fe6392d"},
		{"accept", keys.tunnelAccept[:], "c38e818475e2594c7e61cf59e9bbc72e1911862014f0270392ccf419b457fac6"},
	} {
		if hex.EncodeToString(tc.got) != tc.want {
			t.Error(tc.name)
		}
	}
	for _, caps := range [][]string{{"peer_tcp", "ipn_watch"}, {"peer_tcp", "peer_tcp"}, {"unknown"}, {"ipn_watch"}} {
		res.Capabilities = caps
		if _, err := helloTranscript(req, res, 300, 400, []string{"peer_tcp"}); err == nil {
			t.Error("accepted", caps)
		}
	}
}

func responseHeaders(s *session, a attempt, status int, seq uint64, body []byte) http.Header {
	h := http.Header{}
	h.Set("Ring-Instance-ID", s.instance)
	h.Set("Ring-Auth-Generation", decimal(a.generation))
	h.Set("Ring-Request-ID", a.id)
	h.Set("Ring-Resp-Seq", decimal(seq))
	h.Set("Ring-Echo-Seq", decimal(a.seq))
	h.Set("Ring-Echo-Nonce", a.nonce)
	sum := sha256.Sum256(body)
	h.Set("Ring-Server-MAC", encode(mac(s.keys.controlResponse, []byte("hoopa-ring/1/control/response"), u32(uint32(status)), []byte(a.method), []byte(a.path), decode(s.instance, 16), u64(a.generation), decode(a.id, 16), u64(seq), u64(a.seq), decode(a.nonce, 16), sum[:])))
	return h
}

func TestResponseProofAndReplay(t *testing.T) {
	s := &session{instance: NewID()}
	r, b, err := request("/v1/status?view=summary", nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.signRequest(r, b, 12, "", 100)
	if err != nil || len(r.Header.Values("Ring-Policy-Hash")) != 1 || r.Header.Get("Ring-First-Issued-At") != "100" {
		t.Fatal("request headers", err)
	}
	body := []byte("{}")
	h := responseHeaders(s, a, 200, 2, body)
	for name := range h {
		bad := h.Clone()
		bad.Add(name, h.Get(name))
		if s.verifyResponse(a, &http.Response{StatusCode: 200, Header: bad}, body) == nil {
			t.Error("accepted repeated header", name)
		}
		bad.Set(name, "0")
		if s.verifyResponse(a, &http.Response{StatusCode: 200, Header: bad}, body) == nil {
			t.Error("accepted mismatched header", name)
		}
	}
	res := &http.Response{StatusCode: 200, Header: h}
	changed := a
	changed.path = "/v1/status"
	if s.verifyResponse(changed, res, body) == nil || s.verifyResponse(a, res, nil) == nil || s.verifyResponse(a, &http.Response{StatusCode: 202, Header: h}, body) == nil {
		t.Fatal("accepted tampering")
	}
	if s.verifyResponse(a, res, body) != nil || s.verifyResponse(a, res, body) == nil {
		t.Fatal("response sequence")
	}
	res.Header = responseHeaders(s, a, 200, 1, body)
	if s.verifyResponse(a, res, body) == nil {
		t.Fatal("accepted stale response")
	}
}
