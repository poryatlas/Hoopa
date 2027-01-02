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
	req := HelloChallengeRequest{"challenge", Protocol, "v0.6", instance, encode(bytes.Repeat([]byte{1}, 32))}
	res := HelloChallengeResponse{Protocol, "v0.6", "v1.106.8", instance, []string{"ipn_watch", "peer_tcp"}, encode(bytes.Repeat([]byte{2}, 32)), ""}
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
		{"transcript", sum[:], "bdabdfb71c99a57ab9a9b13e2d7519e19f3c249361794e155934b7765b652180"},
		{"challenge", helloProof(secret, "challenge", "plugin", tr), "5cbcbd4e1cd7a9cb0510cecaadda43dab9c1bcff7babc4ffb1121df994be582a"},
		{"finish", helloProof(secret, "finish", "daemon", tr), "da8c76eee12cde65f452f2927d623cb6915cc0be71aae22b0e200f14acd7fd78"},
		{"ack", helloProof(keys.controlResponse, "ack", "plugin", tr), "11c3c3772d2d93fe0d490d00d0baba941262f078f925bfc80c817017089c8398"},
		{"request", keys.controlRequest[:], "68277c036c0f7eb7d06abbb9a35fea35766a8710b0ad14263c740151df5ccad9"},
		{"response", keys.controlResponse[:], "5e9fa1c9d29e4de6e9571df046d5d2456c8210595e467844b623b78805db1562"},
		{"open", keys.tunnelOpen[:], "7181ac8b090a1b6f43f4ea81dc79469da1ad28d768b06c56858b50eee830ddf2"},
		{"accept", keys.tunnelAccept[:], "ff342979254b4a4c737f3dbb0b53f41b386ce443c1e48e3c8c8072cfc53b9c22"},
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
	h.Set("Ring-Server-MAC", encode(mac(s.keys.controlResponse, []byte("hoopa-ring/2/control/response"), u32(uint32(status)), []byte(a.method), []byte(a.path), decode(s.instance, 16), u64(a.generation), decode(a.id, 16), u64(seq), u64(a.seq), decode(a.nonce, 16), sum[:])))
	return h
}

func TestResponseProofAndReplay(t *testing.T) {
	s := &session{instance: NewID()}
	r, b, err := request("/v2/status?view=summary", nil)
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
	changed.path = "/v2/status"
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
