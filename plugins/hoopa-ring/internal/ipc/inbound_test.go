package ipc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func authorizedService(t *testing.T) (*Server, sample, CertificateRequest) {
	t.Helper()
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	node := s.backend.(*fakeNode)
	node.id = Identity{Match: true, State: "running", SelfStableID: "self", TailnetID: "test", NodeKeyHash: strings.Repeat("b", 64),
		DNSName: "Node.Lab.ts.net.", MagicDNSSuffix: "Lab.TS.net.", CertDomains: []string{"node.lab.ts.net"}, IdentityObservedAtUnixMS: ms}
	s.started, s.confirmed, s.live = true, true, after(now, lifetime)
	s.gen, s.phase = 1, "COMMITTED"
	p := testPolicy(ms)
	p.Inbound.Enabled = true
	s.hooks.Resources = &wiringResources{}
	s.effective = p.vector()
	g, code := s.validate(p, now, ms)
	if code != "" {
		t.Fatal(code)
	}
	s.active = g
	v := golden[serviceVectors](t, "services")
	var req CertificateRequest
	if !decode([]byte(v.Prepare), &req) {
		t.Fatal("prepare")
	}
	return s, now, req
}

func TestInboundControlsRequireCurrentPermit(t *testing.T) {
	const path = "/v2/inbound/certificate"
	s, now, req := authorizedService(t)
	var calls int
	s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
		path: func(context.Context, uint64, url.Values, json.RawMessage) (any, string) {
			calls++
			return CertificateResponse{State: "cert_pending"}, ""
		},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	call := func(g uint64, route string, body []byte) int {
		r, err := http.NewRequest("POST", "http://hoopa-ring"+route, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s.process(attempt{gen: g, id: NewID()}, r, body, nil, "", now).status
	}
	raw := marshal(req)
	if call(1, path, raw) != 200 || calls != 1 {
		t.Fatal("valid permit rejected")
	}
	for _, change := range []func(*CertificateRequest){
		func(q *CertificateRequest) { q.TargetProof = "" },
		func(q *CertificateRequest) { q.LeaseID = "" },
		func(q *CertificateRequest) { q.FQDN = "node.evil.ts.net" },
		func(q *CertificateRequest) { q.FQDN = "node.lab.ts.net." },
		func(q *CertificateRequest) { q.Target = "127.0.0.1:443" },
		func(q *CertificateRequest) { q.Target = "localhost:8080" },
		func(q *CertificateRequest) { q.Target = "192.0.2.1:8080" },
		func(q *CertificateRequest) { q.NotAfterUnixMS = uint64(now.UnixMilli()) },
		func(q *CertificateRequest) { q.NotAfterUnixMS = uint64(now.Add(61 * time.Second).UnixMilli()) },
	} {
		q := req
		change(&q)
		if call(1, path, marshal(q)) == 200 {
			t.Fatal("unbound permit", q)
		}
	}
	if call(2, path, raw) != 409 || call(1, "/v1/inbound/certificate", raw) != 400 || call(1, path, append(raw[:len(raw)-1], []byte(`,"unknown":true}`)...)) != 400 {
		t.Fatal("route or generation bypass")
	}
	node := s.backend.(*fakeNode)
	node.id.CertDomains = nil
	if call(1, path, marshal(req)) != 409 {
		t.Fatal("missing certificate domain")
	}
	node.id.CertDomains = []string{req.FQDN}
	s.effective.Inbound = false
	if call(1, path, marshal(req)) != 403 || calls != 1 {
		t.Fatal("unapproved request reached hook", calls)
	}
}

func TestServiceGrantContinuity(t *testing.T) {
	s, now, req := authorizedService(t)
	ms := uint64(now.UnixMilli())
	p := s.active.policy
	v := golden[serviceVectors](t, "services")
	var first, next Lease
	if !decode([]byte(v.Leases[4].Lease), &first) || !decode([]byte(v.Leases[5].Lease), &next) {
		t.Fatal("lease")
	}
	p.Inbound.Leases = []Lease{first}
	p.Inbound.Global = first.Sources[0]
	g, code := s.validate(p, now, ms)
	if code != "" {
		t.Fatal("initial", code)
	}
	s.leases, s.active = g.leases, g
	p.Inbound.Leases = []Lease{next}
	if _, code := s.validate(p, now, ms); code != "" {
		t.Fatal("renew", code)
	}
	for _, change := range []func(*Lease){
		func(l *Lease) { l.GrantSeq++; l.Revision++ },
		func(l *Lease) { l.ServiceRevision++ },
		func(l *Lease) { l.ServiceID = "other" },
		func(l *Lease) { l.TargetProof = strings.Repeat("a", 64) },
		func(l *Lease) { l.Target = "127.0.0.1:8081" },
		func(l *Lease) { l.Protocol = "tcp"; l.FQDN = "" },
		func(l *Lease) { l.GrantSeq--; l.Revision-- },
	} {
		l := next
		change(&l)
		p.Inbound.Leases = []Lease{l}
		if _, code := s.validate(p, now, ms); code != "revision_mismatch" {
			t.Fatal("bad successor", code)
		}
	}
	node := s.backend.(*fakeNode)
	node.id.SelfStableID = "replacement"
	p.Inbound.Leases = []Lease{next}
	if _, code := s.validate(p, now, ms); code != "revision_mismatch" {
		t.Fatal("replacement", code)
	}
	if !s.expire(now) || !s.closed[req.LeaseID] || len(s.leases) != 0 {
		t.Fatal("old authorization survived identity change")
	}
}

func TestInboundControlCancelsPrepareOnPostCallbackRejection(t *testing.T) {
	const path = "/v2/inbound/certificate"
	newReq := func(t *testing.T, body []byte) *http.Request {
		t.Helper()
		r, err := http.NewRequest("POST", "http://hoopa-ring"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("node_key_hash_rotation", func(t *testing.T) {
		s, now, req := authorizedService(t)
		node := s.backend.(*fakeNode)
		var cancelCalls int
		var cancelReq CertificateRequest
		var cancelGen uint64
		var cancelCtxErr error
		s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
			path: func(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
				var q CertificateRequest
				if !decode(raw, &q) {
					t.Fatal("invalid control payload")
				}
				switch q.Action {
				case "prepare":
					node.id.NodeKeyHash = strings.Repeat("c", 64)
					return CertificateResponse{State: "cert_pending"}, ""
				case "cancel":
					cancelCalls++
					cancelReq = q
					cancelGen = gen
					cancelCtxErr = ctx.Err()
					return CertificateResponse{State: "cancelled"}, ""
				default:
					t.Fatalf("unexpected action %q", q.Action)
					return nil, "invalid_request"
				}
			},
		}
		s.mu.Lock()
		rep := s.process(attempt{gen: 1, id: NewID()}, newReq(t, marshal(req)), marshal(req), nil, "", now)
		s.mu.Unlock()
		if rep.status != 403 || !strings.Contains(string(rep.body), `"capability_disabled"`) {
			t.Fatalf("got status=%d body=%s, want 403 capability_disabled", rep.status, rep.body)
		}
		if cancelCalls != 1 || cancelReq.Action != "cancel" || cancelReq.OperationID != req.OperationID || cancelGen != 1 || cancelCtxErr != nil {
			t.Fatalf("unexpected cancel call: calls=%d req=%+v gen=%d ctxErr=%v", cancelCalls, cancelReq, cancelGen, cancelCtxErr)
		}
	})

	t.Run("generation_mismatch", func(t *testing.T) {
		s, now, req := authorizedService(t)
		var cancelCalls int
		var cancelGen uint64
		var cancelOp string
		s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
			path: func(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
				var q CertificateRequest
				if !decode(raw, &q) {
					t.Fatal("invalid control payload")
				}
				switch q.Action {
				case "prepare":
					s.mu.Lock()
					s.gen = 2
					s.mu.Unlock()
					return CertificateResponse{State: "cert_pending"}, ""
				case "cancel":
					cancelCalls++
					cancelGen = gen
					cancelOp = q.OperationID
					return CertificateResponse{State: "cancelled"}, ""
				default:
					t.Fatalf("unexpected action %q", q.Action)
					return nil, "invalid_request"
				}
			},
		}
		s.mu.Lock()
		rep := s.process(attempt{gen: 1, id: NewID()}, newReq(t, marshal(req)), marshal(req), nil, "", now)
		s.mu.Unlock()
		if rep.status != 409 || !strings.Contains(string(rep.body), `"generation_mismatch"`) {
			t.Fatalf("got status=%d body=%s, want 409 generation_mismatch", rep.status, rep.body)
		}
		if cancelCalls != 1 || cancelGen != 2 || cancelOp != req.OperationID {
			t.Fatalf("unexpected cancel call: calls=%d gen=%d op=%q", cancelCalls, cancelGen, cancelOp)
		}
	})

	t.Run("request_expired", func(t *testing.T) {
		s, now, req := authorizedService(t)
		req.NotAfterUnixMS = uint64(now.Add(500 * time.Millisecond).UnixMilli())
		cur := now
		s.sample = func() sample { return cur }
		var cancelCalls int
		var cancelCtxErr error
		s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
			path: func(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
				var q CertificateRequest
				if !decode(raw, &q) {
					t.Fatal("invalid control payload")
				}
				switch q.Action {
				case "prepare":
					cur = sample{cur.Add(600 * time.Millisecond), cur.boot + 600*time.Millisecond}
					return CertificateResponse{State: "cert_pending"}, ""
				case "cancel":
					cancelCalls++
					cancelCtxErr = ctx.Err()
					return CertificateResponse{State: "cancelled"}, ""
				default:
					t.Fatalf("unexpected action %q", q.Action)
					return nil, "invalid_request"
				}
			},
		}
		s.mu.Lock()
		rep := s.process(attempt{gen: 1, id: NewID()}, newReq(t, marshal(req)), marshal(req), nil, "", now)
		s.mu.Unlock()
		if rep.status != 410 || !strings.Contains(string(rep.body), `"request_expired"`) {
			t.Fatalf("got status=%d body=%s, want 410 request_expired", rep.status, rep.body)
		}
		if cancelCalls != 1 || cancelCtxErr != nil {
			t.Fatalf("unexpected cancel call: calls=%d ctxErr=%v", cancelCalls, cancelCtxErr)
		}
	})

	t.Run("hook_error_skips_cancel", func(t *testing.T) {
		s, now, req := authorizedService(t)
		node := s.backend.(*fakeNode)
		var cancelCalls int
		s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
			path: func(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
				var q CertificateRequest
				if !decode(raw, &q) {
					t.Fatal("invalid control payload")
				}
				if q.Action == "cancel" {
					cancelCalls++
					return CertificateResponse{State: "cancelled"}, ""
				}
				node.id.NodeKeyHash = strings.Repeat("c", 64)
				return nil, "request_id_conflict"
			},
		}
		s.mu.Lock()
		rep := s.process(attempt{gen: 1, id: NewID()}, newReq(t, marshal(req)), marshal(req), nil, "", now)
		s.mu.Unlock()
		if rep.status != 403 || cancelCalls != 0 {
			t.Fatalf("got status=%d cancelCalls=%d, want 403 and 0 cancels", rep.status, cancelCalls)
		}
	})

	t.Run("boot_pause_exceeds_prep_bound_cancels", func(t *testing.T) {
		s, now, req := authorizedService(t)
		req.NotAfterUnixMS = uint64(now.Add(200 * time.Millisecond).UnixMilli())
		cur := now
		s.sample = func() sample { return cur }
		s.clock.trust(now)
		var cancelCalls int
		s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
			path: func(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
				var q CertificateRequest
				if !decode(raw, &q) {
					t.Fatal("invalid control payload")
				}
				switch q.Action {
				case "prepare":
					// Masked 205ms boot pause (<250ms wake threshold) while UTC/mono
					// advance only 10ms (<200ms NotAfterUnixMS): prepBound must expire on boot.
					cur = sample{cur.Add(10 * time.Millisecond), cur.boot + 205*time.Millisecond}
					return CertificateResponse{State: "cert_pending"}, ""
				case "cancel":
					cancelCalls++
					return CertificateResponse{State: "cancelled"}, ""
				default:
					t.Fatalf("unexpected action %q", q.Action)
					return nil, "invalid_request"
				}
			},
		}
		s.mu.Lock()
		rep := s.process(attempt{gen: 1, id: NewID()}, newReq(t, marshal(req)), marshal(req), nil, "", now)
		s.mu.Unlock()
		if rep.status != 410 || !strings.Contains(string(rep.body), `"request_expired"`) {
			t.Fatalf("got status=%d body=%s, want 410 request_expired", rep.status, rep.body)
		}
		if cancelCalls != 1 {
			t.Fatalf("cancelCalls = %d, want 1", cancelCalls)
		}
	})
}
