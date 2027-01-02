package ipc

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"
)

type wiringResources struct {
	outcome RevokeOutcome
	errCode string
}

func (w *wiringResources) Prepare(context.Context, uint64, Policy) string { return "" }
func (w *wiringResources) Activate(context.Context, uint64, Policy) (any, string) {
	return bindings(), ""
}
func (w *wiringResources) Revoke(uint64, Capabilities, []string, []string) (any, string) {
	return w.outcome, w.errCode
}

type fakeBudgetErr struct{ secs uint64 }

func (f fakeBudgetErr) RetryAfterSeconds() uint64 { return f.secs }

func TestSurvivingLeaseShortenAtSameRevision(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	s.started = true
	s.hooks.Resources = &wiringResources{}

	p := testPolicy(ms)
	p.Deadline = Deadline{TTL: 120000, End: ms + 120000, Issued: ms}
	p.Inbound.Enabled = true
	p.Inbound.Global = SourceFilter{State: "restricted", Peers: []string{"n-admin"}, Tags: []string{}}
	f := p.Inbound.Global
	omitted := SourceFilter{State: "omitted", Peers: []string{}, Tags: []string{}}
	lease := Lease{Kind: "gate", Protocol: "tcp",
		ID:       "lease-survive",
		Revision: 1,
		Name:     "web",
		Listen:   22001,
		Target:   "127.0.0.1:8080",
		Sources:  []SourceFilter{f, omitted, omitted},
		TTL:      60000,
		End:      ms + 60000,
	}
	p.Inbound.Leases = []Lease{lease}
	h1, err := PolicyHash(&p)
	if err != nil {
		t.Fatal(err)
	}
	a1 := attempt{gen: 1, hash: h1, first: ms}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, code := s.revoke(a1, Revoke{Generation: 1, Hash: h1, Peers: []string{}, Leases: []string{}}); code != "" {
		t.Fatal(code)
	}
	if _, code := s.prepare(t.Context(), a1, Prepare{Generation: 1, Hash: h1, Policy: p}, now); code != "" {
		t.Fatal(code)
	}
	if _, code := s.commit(t.Context(), a1, Commit{Generation: 1, Hash: h1, Permit: Permit{NewID(), s.instance, 1, h1, 5000, ms + 5000}}, now); code != "" {
		t.Fatal(code)
	}

	// Simulate 10 seconds passing and outer/inbound deadline tightening to +20s from now.
	later := sample{now.Add(10 * time.Second), now.boot + 10*time.Second}
	laterMS := uint64(later.UnixMilli())

	// Same revision with shortened TTL and shortened End must succeed.
	short := p
	short.Deadline = Deadline{TTL: 30000, End: laterMS + 30000, Issued: laterMS}
	short.Inbound.Deadline = &Deadline{TTL: 20000, End: laterMS + 20000, Issued: laterMS}
	shortLease := lease
	shortLease.TTL = 20000
	shortLease.End = laterMS + 20000 // strictly earlier than original ms+60000
	short.Inbound.Leases = []Lease{shortLease}
	if _, err := PolicyHash(&short); err != nil {
		t.Fatal(err)
	}
	g, code := s.validate(short, later, laterMS)
	if code != "" {
		t.Fatalf("shortened surviving lease at same revision rejected: %q", code)
	}
	if g.leases[lease.ID].end.utc != shortLease.End {
		t.Fatalf("unexpected capped end: got %d want %d", g.leases[lease.ID].end.utc, shortLease.End)
	}

	// Same revision with equal End and updated remaining TTL must also succeed.
	sameEnd := p
	sameEnd.Deadline = Deadline{TTL: 120000, End: laterMS + 120000, Issued: laterMS}
	sameLease := lease
	sameLease.TTL = 50000 // remaining TTL after 10s elapsed
	sameLease.End = lease.End
	sameEnd.Inbound.Leases = []Lease{sameLease}
	if _, err := PolicyHash(&sameEnd); err != nil {
		t.Fatal(err)
	}
	if _, code := s.validate(sameEnd, later, laterMS); code != "" {
		t.Fatalf("unchanged End surviving lease with updated TTL rejected: %q", code)
	}

	// Same revision attempting to EXTEND End must still fail with revision_mismatch.
	extSameRev := p
	extSameRev.Deadline = Deadline{TTL: 120000, End: laterMS + 120000, Issued: laterMS}
	extLease := lease
	extLease.TTL = 80000
	extLease.End = lease.End + 10000
	extSameRev.Inbound.Leases = []Lease{extLease}
	if _, err := PolicyHash(&extSameRev); err != nil {
		t.Fatal(err)
	}
	if _, code := s.validate(extSameRev, later, laterMS); code != "revision_mismatch" {
		t.Fatalf("same-revision extension got %q, want revision_mismatch", code)
	}

	// Same revision mutating immutable target must still fail with revision_mismatch.
	mutTarget := sameEnd
	mutLease := sameLease
	mutLease.Target = "127.0.0.1:8081"
	mutTarget.Inbound.Leases = []Lease{mutLease}
	if _, err := PolicyHash(&mutTarget); err != nil {
		t.Fatal(err)
	}
	if _, code := s.validate(mutTarget, later, laterMS); code != "revision_mismatch" {
		t.Fatalf("mutated target at same revision got %q, want revision_mismatch", code)
	}

	// Bumped revision extending End within bounds must succeed.
	extBump := extSameRev
	extLease.Revision = 2
	extBump.Inbound.Leases = []Lease{extLease}
	if _, err := PolicyHash(&extBump); err != nil {
		t.Fatal(err)
	}
	if _, code := s.validate(extBump, later, laterMS); code != "" {
		t.Fatalf("bumped-revision extension rejected: %q", code)
	}
}

func TestRevokeOutcomeAndRelayProofEnforcement(t *testing.T) {
	yes, no := true, false

	t.Run("confirmed_3way_revoke_and_counts", func(t *testing.T) {
		s, _ := fixture(t)
		s.started, s.confirmed = true, true
		s.effective = Capabilities{Outbound: true, Inbound: true, Relay: true}
		r := &wiringResources{
			outcome: RevokeOutcome{
				Bindings: object{"listen_ports": []uint16{}, "relay_udp_port": nil},
				RevokedCounts: map[string]uint64{
					"outbound_flows": 3,
					"gates":          1,
					"gate_flows":     2,
					"relay_sessions": 4,
				},
				RelayRevocation: &RelayRevocation{SessionsZero: &yes, PrefsCleared: &yes, UDPReleased: &yes},
			},
		}
		s.hooks.Resources = r
		hash := encode(make([]byte, 32))
		res, code := s.revoke(attempt{gen: 2, hash: hash}, Revoke{Generation: 2, Hash: hash, Peers: []string{}, Leases: []string{}})
		if code != "" {
			t.Fatalf("revoke failed: %q", code)
		}
		out := res.(object)
		rc := out["revoked_counts"].(map[string]uint64)
		if rc["outbound_flows"] != 3 || rc["gates"] != 1 || rc["gate_flows"] != 2 || rc["relay_sessions"] != 4 {
			t.Fatalf("revoked_counts = %+v", rc)
		}
		rr := out["relay_revocation"].(*RelayRevocation)
		if !rr.Confirmed() {
			t.Fatalf("relay_revocation not confirmed: %+v", rr)
		}
	})

	for _, tc := range []struct {
		name string
		rr   *RelayRevocation
	}{
		{"nil_receipt", nil},
		{"sessions_false", &RelayRevocation{SessionsZero: &no, PrefsCleared: &yes, UDPReleased: &yes}},
		{"prefs_missing", &RelayRevocation{SessionsZero: &yes, PrefsCleared: nil, UDPReleased: &yes}},
		{"udp_false", &RelayRevocation{SessionsZero: &yes, PrefsCleared: &yes, UDPReleased: &no}},
	} {
		t.Run("unconfirmed_"+tc.name, func(t *testing.T) {
			s, _ := fixture(t)
			s.started, s.confirmed = true, true
			s.effective = Capabilities{Relay: true}
			s.hooks.Resources = &wiringResources{
				outcome: RevokeOutcome{
					Bindings:        bindings(),
					RevokedCounts:   counts(),
					RelayRevocation: tc.rr,
				},
			}
			hash := encode(make([]byte, 32))
			if _, code := s.revoke(attempt{gen: 2, hash: hash}, Revoke{Generation: 2, Hash: hash, Peers: []string{}, Leases: []string{}}); code != "revocation_unconfirmed" {
				t.Fatalf("got %q, want revocation_unconfirmed", code)
			}
			if s.ctx.Err() == nil {
				t.Fatal("server did not stop on unconfirmed Relay revocation")
			}
		})
	}

	t.Run("shutdown_counts_and_unconfirmed_fail_closed", func(t *testing.T) {
		s, _ := fixture(t)
		now := s.sample()
		ms := uint64(now.UnixMilli())
		s.started, s.confirmed, s.live = true, true, after(now, lifetime)
		s.effective = Capabilities{Outbound: true, Relay: true}
		s.hooks.Resources = &wiringResources{
			outcome: RevokeOutcome{
				RevokedCounts:   map[string]uint64{"outbound_flows": 2, "relay_sessions": 1},
				RelayRevocation: &RelayRevocation{SessionsZero: &yes, PrefsCleared: &yes, UDPReleased: &yes},
			},
		}
		a := attempt{method: "POST", path: "/v2/shutdown", id: NewID(), nonce: NewID(), gen: 0, seq: 1, issued: ms, first: ms}
		body := []byte(`{"reason_code":"user_stop"}`)
		s.mu.Lock()
		rep := s.process(a, signed(s.boot, s.keys, a, body), body, nil, "", now)
		s.mu.Unlock()
		if rep.status != 202 || !rep.exit {
			t.Fatalf("shutdown status=%d exit=%v body=%s", rep.status, rep.exit, rep.body)
		}
		var env struct {
			OK     bool `json:"ok"`
			Result struct {
				Closing       bool              `json:"closing"`
				RevokedCounts map[string]uint64 `json:"revoked_counts"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rep.body, &env); err != nil || !env.OK || !env.Result.Closing || env.Result.RevokedCounts["outbound_flows"] != 2 || env.Result.RevokedCounts["relay_sessions"] != 1 {
			t.Fatalf("unexpected shutdown body: %s (%v)", rep.body, err)
		}

		// Now test shutdown failing closed when UDP release proof is false.
		s2, _ := fixture(t)
		s2.started, s2.confirmed, s2.live = true, true, after(now, lifetime)
		s2.effective = Capabilities{Relay: true}
		s2.hooks.Resources = &wiringResources{
			outcome: RevokeOutcome{
				RelayRevocation: &RelayRevocation{SessionsZero: &yes, PrefsCleared: &yes, UDPReleased: &no},
			},
		}
		s2.mu.Lock()
		rep2 := s2.process(a, signed(s2.boot, s2.keys, a, body), body, nil, "", now)
		s2.mu.Unlock()
		if rep2.status != 503 || !rep2.exit {
			t.Fatalf("unconfirmed shutdown status=%d exit=%v body=%s", rep2.status, rep2.exit, rep2.body)
		}
	})
}

func TestStatusOverlayDiagnosticsExpiryOnUpAndRetryAfter(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())

	// OnUp must only run after explicit POST /v2/up succeeds.
	upCalls := 0
	s.hooks.OnUp = func() { upCalls++ }
	s.confirmed, s.live = true, after(now, lifetime)
	if upCalls != 0 {
		t.Fatal("OnUp called before /v2/up")
	}
	upBody := marshal(Up{Identity: "id", Dir: "/tmp/node", Hostname: "ring", Deadline: Deadline{TTL: 60000, End: ms + 60000, Issued: ms}})
	aUp := attempt{method: "POST", path: "/v2/up", id: NewID(), nonce: NewID(), gen: 0, seq: 1, issued: ms, first: ms}
	s.mu.Lock()
	repUp := s.process(aUp, signed(s.boot, s.keys, aUp, upBody), upBody, nil, "", now)
	s.mu.Unlock()
	if repUp.status != 202 || upCalls != 1 {
		t.Fatalf("POST /v2/up status=%d upCalls=%d body=%s", repUp.status, upCalls, repUp.body)
	}

	// Status overlay projection.
	connected := true
	homeDERP := uint16(7)
	keyExp := ms + 3600000
	obsAt := ms
	zero := uint64(0)
	ev := Evidence{Source: "ipn", Observed: &obsAt, Age: &zero, Freshness: "fresh", Confidence: "high", Coverage: "complete"}
	s.hooks.Status = func(time.Time) StatusOverlay {
		return StatusOverlay{
			BackendState:          "Running",
			ObservationGeneration: 4,
			Connected:             &connected,
			Control:               &ev,
			HomeDERP:              &homeDERP,
			KeyExpiry:             &keyExp,
			KeyExpiryKnown:        true,
			EventSeq:              19,
			Observation:           &ev,
			Counts:                map[string]uint64{"outbound_flows": 2, "gates": 1, "gate_flows": 3, "relay_sessions": 5},
		}
	}
	st := s.status(now)
	if st.ObservationGeneration != 4 || st.Connected == nil || !*st.Connected || st.HomeDERP == nil || *st.HomeDERP != 7 ||
		st.KeyExpiry == nil || *st.KeyExpiry != keyExp || st.EventSeq != 19 || st.Control.Source != "ipn" ||
		st.Counts["outbound_flows"] != 2 || st.Counts["gates"] != 1 || st.Counts["gate_flows"] != 3 || st.Counts["relay_sessions"] != 5 {
		t.Fatalf("status overlay mismatch: %+v", st)
	}

	// Request timeouts for diagnostic vs ordinary endpoints.
	if requestTimeout("POST", "/v2/probe/tcp") != 6*time.Second ||
		requestTimeout("POST", "/v2/ping") != 20*time.Second ||
		requestTimeout("POST", "/v2/netcheck") != 20*time.Second ||
		requestTimeout("POST", "/v2/policy/revoke") != 3*time.Second ||
		requestTimeout("GET", "/v2/status") != 3*time.Second {
		t.Fatal("unexpected endpoint timeout table")
	}

	// 429 budget_exhausted carries Retry-After header without breaking signed JSON envelope.
	s.hooks.Control = map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
		"/v2/ping": func(context.Context, uint64, url.Values, json.RawMessage) (any, string) {
			return fakeBudgetErr{secs: 4}, "budget_exhausted"
		},
	}
	aPing := attempt{method: "POST", path: "/v2/ping", id: NewID(), nonce: NewID(), gen: 0, seq: 2, issued: ms, first: ms}
	pingBody := []byte(`{"peer_ref":"p1","trigger":"explicit"}`)
	s.mu.Lock()
	repPing := s.process(aPing, signed(s.boot, s.keys, aPing, pingBody), pingBody, nil, "", now)
	s.mu.Unlock()
	if repPing.status != 429 || repPing.headers.Get("Retry-After") != "4" {
		t.Fatalf("429 headers=%v status=%d", repPing.headers, repPing.status)
	}

	// Autonomous Diagnostics.Deadline expiry notifies OnDiagnosticsExpired without disabling Outbound.
	var expiredGen uint64
	s.hooks.OnDiagnosticsExpired = func(gen uint64) { expiredGen = gen }
	s.gen, s.phase = 3, "COMMITTED"
	s.effective = Capabilities{Outbound: true}
	p := testPolicy(ms)
	p.Diagnostics = DiagnosticGrant{Explicit: true, Background: true, Deadline: &Deadline{TTL: 1000, End: ms + 1000, Issued: ms}}
	s.active = &grant{
		policy: p,
		outer:  after(now, 10*time.Second),
		limits: [4]cutoff{after(now, 10*time.Second), after(now, 10*time.Second), after(now, 10*time.Second), after(now, time.Second)},
	}
	if !s.expire(sample{now.Add(time.Second), now.boot + time.Second}) {
		t.Fatal("outbound should remain active when only diagnostics expires")
	}
	if expiredGen != 3 || !s.effective.Outbound || s.active.policy.Diagnostics.Explicit || s.active.policy.Diagnostics.Background {
		t.Fatalf("diagnostics expiry failed: gen=%d effective=%+v diag=%+v", expiredGen, s.effective, s.active.policy.Diagnostics)
	}
}
