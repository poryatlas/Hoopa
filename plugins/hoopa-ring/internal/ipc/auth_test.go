package ipc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

type fakeNode struct {
	id     Identity
	logins int
}

func (n *fakeNode) Up(context.Context, Up) (Operation, string) {
	return Operation{NewID(), n.id.State, ""}, ""
}
func (n *fakeNode) Login(_ context.Context, v Login) (Operation, string) {
	n.logins++
	if n.id.State == "needs_confirmation" && v.AuthKey == "" && v.Confirm == n.id.TailnetID {
		n.id.State, n.id.Match = "running", true
		return Operation{ID: NewID(), State: "running"}, ""
	}
	return Operation{NewID(), "auth_login", "https://fixture.invalid/interactive"}, ""
}
func (n *fakeNode) Logout(context.Context, Logout) (string, string) { return "confirmed", "" }
func (n *fakeNode) Identity() Identity                              { return n.id }
func (n *fakeNode) Close() error                                    { return nil }

func fixture(t *testing.T) (*Server, time.Time) {
	t.Helper()
	now := time.UnixMilli(1700000000000)
	b := &bootstrap{Protocol: Protocol, PID: 300}
	for i := range b.Key {
		b.Key[i] = byte(i)
	}
	copy(b.Instance[:], b.Key[:])
	s := newServer(t.Context(), "v0.6", b, &fakeNode{id: Identity{State: "running", Match: true}}, Hooks{})
	s.spawn = now
	s.sample = func() sample { return sample{now, 10 * time.Second} }
	t.Cleanup(s.stop)
	return s, now
}
func marshal(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// Same synthetic Protocol 2 inputs as the independent daemon known answers.
func TestDirectionalKeys(t *testing.T) {
	s, _ := fixture(t)
	b := s.boot
	transcript := tuple(uint32(Protocol), "v0.6", Upstream, b.Instance[:], uint32(300), uint32(400), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), tuple("ipn_watch", "peer_tcp"))
	if err := s.keys.derive(b.Key[:], transcript, b.Instance[:]); err != nil {
		t.Fatal(err)
	}
	for want, got := range map[string][]byte{
		"68277c036c0f7eb7d06abbb9a35fea35766a8710b0ad14263c740151df5ccad9": s.keys.request,
		"5e9fa1c9d29e4de6e9571df046d5d2456c8210595e467844b623b78805db1562": s.keys.response,
		"7181ac8b090a1b6f43f4ea81dc79469da1ad28d768b06c56858b50eee830ddf2": s.keys.open,
		"ff342979254b4a4c737f3dbb0b53f41b386ce443c1e48e3c8c8072cfc53b9c22": s.keys.accept,
		"5cbcbd4e1cd7a9cb0510cecaadda43dab9c1bcff7babc4ffb1121df994be582a": mac(b.Key[:], "hoopa-ring/2/hello", "challenge", "plugin", transcript),
		"da8c76eee12cde65f452f2927d623cb6915cc0be71aae22b0e200f14acd7fd78": mac(b.Key[:], "hoopa-ring/2/hello", "finish", "daemon", transcript),
		"11c3c3772d2d93fe0d490d00d0baba941262f078f925bfc80c817017089c8398": mac(s.keys.response, "hoopa-ring/2/hello", "ack", "plugin", transcript),
	} {
		if hex.EncodeToString(got) != want {
			t.Error("protocol vector mismatch")
		}
	}
}
func TestHelloBindingAndExpiration(t *testing.T) {
	for _, tc := range []struct {
		delay, finish time.Duration
		conn          uint64
		ok            bool
	}{
		{0, time.Second, 1, true}, {0, 3 * time.Second, 1, false}, {4 * time.Second, time.Second, 1, false}, {0, time.Second, 2, false},
	} {
		s, now := fixture(t)
		h := hello{Phase: "challenge", Version: s.version, Protocol: Protocol, Instance: s.instance, Nonce: encode(random(32))}
		if _, code := s.hello(1, marshal(h), sample{now.Add(tc.delay), tc.delay}); code != "" {
			t.Fatal(code)
		}
		h.Phase = "finish"
		h.Nonce = ""
		h.Proof = encode(mac(s.boot.Key[:], "hoopa-ring/2/hello", "finish", "daemon", s.transcript))
		_, code := s.hello(tc.conn, marshal(h), sample{now.Add(tc.delay + tc.finish), tc.delay + tc.finish})
		if (code == "") != tc.ok {
			t.Fatal("unexpected hello result", tc, code)
		}
		if tc.ok && (s.boot.Key != [32]byte{} || s.transcript != nil) {
			t.Fatal("retained bootstrap secret")
		}
	}
}
func signed(b *bootstrap, k keys, a attempt, body []byte) *http.Request {
	h := http.Header{}
	h.Set("Ring-Instance-ID", encode(b.Instance[:]))
	h.Set("Ring-Auth-Generation", decimal(a.gen))
	h.Set("Ring-Request-ID", a.id)
	h.Set("Ring-Seq", decimal(a.seq))
	h.Set("Ring-Policy-Hash", a.hash)
	h.Set("Ring-Nonce", a.nonce)
	h.Set("Ring-Issued-At", decimal(a.issued))
	h.Set("Ring-First-Issued-At", decimal(a.first))
	sum := sha256.Sum256(body)
	h.Set("Ring-MAC", encode(mac(k.request, "hoopa-ring/2/control/request", a.method, a.path, b.Instance[:], a.gen, binaryField(a.id, 16), a.seq, binaryField(a.hash, 32), binaryField(a.nonce, 16), a.issued, a.first, sum[:])))
	r, _ := http.NewRequest(a.method, "http://hoopa-ring"+a.path, nil)
	r.RequestURI = a.path
	r.Header = h
	return r
}
func TestReplayAndRetry(t *testing.T) {
	s, now := fixture(t)
	ms := uint64(now.UnixMilli())
	a := attempt{"POST", "/v2/renew", NewID(), NewID(), "", 0, 1, ms, ms}
	body := []byte("{}")
	r := signed(s.boot, s.keys, a, body)
	if _, _, code := s.verify(r, []byte("{ }"), now); code != "authentication_failed" {
		t.Fatal("body tamper")
	}
	if _, _, code := s.verify(r, body, now); code != "" {
		t.Fatal(code)
	}
	if _, _, code := s.verify(r, body, now); code != "authentication_failed" {
		t.Fatal("seq replay")
	}
	a.seq++
	if _, _, code := s.verify(signed(s.boot, s.keys, a, body), body, now); code != "authentication_failed" {
		t.Fatal("nonce replay")
	}
	a.nonce = NewID()
	if _, rec, code := s.verify(signed(s.boot, s.keys, a, body), body, now); code != "" || rec != s.writes[a.id] || rec == nil {
		t.Fatal("missing original receipt")
	}
	a.seq++
	a.nonce = NewID()
	body = []byte("{ }")
	if _, _, code := s.verify(signed(s.boot, s.keys, a, body), body, now); code != "request_id_conflict" {
		t.Fatal("changed retry", code)
	}
	a.seq++
	a.nonce = NewID()
	a.issued = ms + 60000
	if _, _, code := s.verify(signed(s.boot, s.keys, a, body), body, now.Add(time.Minute)); code != "request_expired" {
		t.Fatal("expired retry")
	}
	a.issued = ms + 2001
	if _, _, code := s.verify(signed(s.boot, s.keys, a, body), body, now); code != "request_expired" {
		t.Fatal("future skew")
	}
}
