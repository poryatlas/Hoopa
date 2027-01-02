package ipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testPolicy(ms uint64) Policy {
	return Policy{
		Deadline: Deadline{60000, ms + 60000, ms},
		Outbound: Outbound{Enabled: true, Mode: "allowlist", Peers: []string{"b", "a&c", "b"}, Aliases: map[string]string{"Host.": "b"}},
		Inbound:  Inbound{Global: SourceFilter{"omitted", []string{}, []string{}}, Denied: []uint16{443, 80, 443}, Leases: []Lease{}},
		Relay:    Relay{Endpoints: []string{}},
	}
}
func TestCanonicalAndStrict(t *testing.T) {
	p := testPolicy(1000)
	hash, err := PolicyHash(&p)
	if err != nil {
		t.Fatal(err)
	}
	p.Outbound.Peers = []string{"b", "a&c"}
	if got, err := PolicyHash(&p); err != nil || got != hash || p.Outbound.Aliases["host"] != "b" {
		t.Fatal("normalization changed digest", err)
	}
	p.Diagnostics.Passive = true
	if got, _ := PolicyHash(&p); got == hash {
		t.Fatal("passive not bound")
	}
	raw := marshal(p)
	if !decode(raw, &Policy{}) {
		t.Fatal("valid policy rejected")
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"allowed_peers":["a\u0026c","b"]`), []byte(`"allowed_peers":null`), 1),
		bytes.Replace(raw, []byte(`"policy_mode"`), []byte(`"Policy_mode"`), 1),
		bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":false,"enabled":true`), 1),
		append(raw, '{', '}'),
	} {
		if decode(bad, &Policy{}) {
			t.Error("accepted invalid schema")
		}
	}
	p.Outbound.Aliases["HOST."] = "b"
	if _, err := PolicyHash(&p); err == nil {
		t.Fatal("accepted duplicate normalized alias")
	}
}

func TestAliasOutsideAllowlistCanonicalizes(t *testing.T) {
	// Inbound-only / relay-only policy with empty allowlist and configured aliases
	// must canonicalize cleanly (allowlist enforcement happens at dial admission).
	inOnly := testPolicy(1000)
	inOnly.Outbound.Enabled = false
	inOnly.Outbound.Mode = "allowlist"
	inOnly.Outbound.Peers = []string{}
	inOnly.Outbound.Aliases = map[string]string{"DB.Corp.Internal.": "n-excluded"}
	if _, err := PolicyHash(&inOnly); err != nil {
		t.Fatalf("inbound-only policy with alias rejected: %v", err)
	}
	if inOnly.Outbound.Aliases["db.corp.internal"] != "n-excluded" {
		t.Fatalf("alias not normalized: %+v", inOnly.Outbound.Aliases)
	}

	// Partial outbound allowlist with alias targeting a peer absent from allowed_peers.
	partial := testPolicy(1000)
	partial.Outbound.Enabled = true
	partial.Outbound.Mode = "allowlist"
	partial.Outbound.Peers = []string{"n-allowed"}
	partial.Outbound.Aliases = map[string]string{"db.corp.internal": "n-excluded"}
	if _, err := PolicyHash(&partial); err != nil {
		t.Fatalf("partial allowlist policy with excluded alias rejected: %v", err)
	}

	// Invalid alias target ID, invalid DNS name, and >256 aliases still fail with invalid_request.
	badID := partial
	badID.Outbound.Aliases = map[string]string{"db.corp.internal": "bad/id"}
	if _, err := PolicyHash(&badID); err == nil || err.Error() != "invalid_request" {
		t.Fatalf("bad alias id got %v, want invalid_request", err)
	}
	tooMany := partial
	tooMany.Outbound.Aliases = make(map[string]string, 257)
	for i := range 257 {
		tooMany.Outbound.Aliases[strings.Repeat("a", 1+i/26)+string(rune('a'+i%26))+".corp.internal"] = "n-excluded"
	}
	if _, err := PolicyHash(&tooMany); err == nil || err.Error() != "invalid_request" {
		t.Fatalf("257 aliases got %v, want invalid_request", err)
	}
}
func TestTransactionAndPreemption(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	s.started = true
	p := testPolicy(ms)
	p.Inbound.Enabled = true
	p.Outbound.Deadline = &Deadline{1000, ms + 1000, ms}
	digest, err := PolicyHash(&p)
	if err != nil {
		t.Fatal(err)
	}
	a := attempt{gen: 1, hash: digest, first: ms}
	prepare := Prepare{1, digest, p}
	revoke := Revoke{1, digest, Capabilities{}, []string{}, []string{}, false}
	permit := Permit{NewID(), s.instance, 1, digest, 500, ms + 500}
	commit := Commit{1, digest, permit}
	ctx := t.Context()
	if _, code := s.prepare(ctx, a, prepare, now); code != "generation_mismatch" {
		t.Fatal("unfenced prepare")
	}
	if _, code := s.revoke(a, revoke); code != "" {
		t.Fatal(code)
	}
	if _, code := s.commit(ctx, a, commit, now); code != "generation_mismatch" {
		t.Fatal("commit before READY")
	}
	wrong := prepare
	wrong.Policy.Diagnostics.Passive = true
	if _, code := s.prepare(ctx, a, wrong, now); code != "policy_hash_mismatch" {
		t.Fatal(code)
	}
	if _, code := s.prepare(ctx, a, prepare, now); code != "" || s.effective.Outbound {
		t.Fatal("prepare", code)
	}
	invalid := commit
	invalid.Permit.Instance = NewID()
	if _, code := s.commit(ctx, a, invalid, now); code != "commit_permit_invalid" {
		t.Fatal("wrong instance")
	}
	if _, code := s.commit(ctx, a, commit, now); code != "" || !s.effective.Outbound {
		t.Fatal("commit", code)
	}
	if _, code := s.commit(ctx, a, commit, now); code != "commit_permit_invalid" {
		t.Fatal("reused permit")
	}
	if !s.expire(sample{now.Add(time.Second), now.boot + time.Second}) || s.effective.Outbound || !s.effective.Inbound {
		t.Fatal("independent expiry")
	}
	a.gen = 2
	revoke.Generation = 2
	revoke.Terminate = true
	if _, code := s.revoke(a, revoke); code != "" || s.effective.Inbound {
		t.Fatal("terminal revoke", code)
	}
	prepare.Generation = 2
	if _, code := s.prepare(ctx, a, prepare, now); code != "generation_mismatch" {
		t.Fatal("terminal prepare")
	}
}

type resources struct {
	activating chan struct{}
	onRevoke   func([]string)
}

func (r resources) Prepare(context.Context, uint64, Policy) string { return "" }
func (r resources) Activate(ctx context.Context, _ uint64, _ Policy) (any, string) {
	close(r.activating)
	<-ctx.Done()
	return nil, "operation_timeout"
}
func (r resources) Revoke(_ uint64, _ Capabilities, _, leases []string) (any, string) {
	if r.onRevoke != nil {
		r.onRevoke(leases)
	}
	return bindings(), ""
}

func TestHigherRevokeDuringActivation(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	s.started = true
	s.confirmed = true
	s.live = after(now, lifetime)
	s.leaseIDLimit = 1
	ms := uint64(now.UnixMilli())
	p := testPolicy(ms)
	p.Inbound.Enabled = true
	f := p.Inbound.Global
	p.Inbound.Leases = []Lease{{Kind: "gate", Protocol: "tcp", ID: "staged", Revision: 1, Name: "staged", Listen: 1234,
		Target: "127.0.0.1:444", Sources: []SourceFilter{f, f, f}, TTL: 1000, End: ms + 1000}}
	digest, _ := PolicyHash(&p)
	a := attempt{gen: 1, hash: digest, first: ms}
	var revoked []string
	r := resources{activating: make(chan struct{}), onRevoke: func(ids []string) { revoked = ids }}
	s.hooks.Resources = r
	rev := Revoke{1, digest, Capabilities{}, []string{}, []string{}, false}
	s.mu.Lock()
	if _, code := s.revoke(a, rev); code != "" {
		t.Fatal(code)
	}
	if _, code := s.prepare(t.Context(), a, Prepare{1, digest, p}, now); code != "" {
		t.Fatal(code)
	}
	s.mu.Unlock()
	done := make(chan string, 1)
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, code := s.commit(t.Context(), a, Commit{1, digest, Permit{NewID(), s.instance, 1, digest, 500, ms + 500}}, now)
		done <- code
	}()
	select {
	case <-r.activating:
	case <-time.After(time.Second):
		t.Fatal("activation missing")
	}
	rev.Generation = 2
	rev.Leases = []string{"unseen"}
	s.mu.Lock()
	_, code := s.revoke(attempt{gen: 2, hash: digest}, rev)
	retired := s.closed["staged"] && len(s.closed) == 1 && s.leaseIDsSealed && len(s.spent) == 0
	s.mu.Unlock()
	if code != "" {
		t.Fatal(code)
	}
	if !retired || len(revoked) != 2 || revoked[1] != "staged" {
		t.Fatal("superseded activation lost its reserved retirement slot", revoked)
	}
	select {
	case code := <-done:
		if code == "" || s.effective.Outbound {
			t.Fatal("stale activation")
		}
	case <-time.After(time.Second):
		t.Fatal("activation not cancelled")
	}
}
func TestLeaseConstraints(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	s.started = true
	ms := uint64(now.UnixMilli())
	p := testPolicy(ms)
	p.Inbound.Enabled = true
	f := p.Inbound.Global
	l := Lease{Kind: "gate", Protocol: "tcp", ID: "l1", Revision: 1, Name: "web", Listen: 1234, Target: "127.0.0.1:443", Sources: []SourceFilter{f, f, f}, TTL: 1000, End: ms + 1000}
	p.Inbound.Leases = []Lease{l}
	if _, err := PolicyHash(&p); err == nil || err.Error() != "target_denied" {
		t.Fatal(err)
	}
	p.Inbound.Leases[0].Target = "[::1]:444"
	if _, err := PolicyHash(&p); err != nil {
		t.Fatal(err)
	}
	s.hooks.Resources = resources{}
	s.closed["l1"] = true
	if _, code := s.validate(p, now, ms); code != "lease_expired" {
		t.Fatal("closed gate reused", code)
	}
	delete(s.closed, "l1")
	p.Inbound.Deadline = &Deadline{500, ms + 500, ms}
	if _, code := s.validate(p, now, ms); code != "lease_expired" {
		t.Fatal("uncapped lease")
	}
}

func TestT19IPCLeaseIDBudget(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	s.started, s.confirmed, s.live = true, true, after(now, lifetime)
	s.leaseIDLimit = 4
	s.hooks.Resources = &wiringResources{}
	proof := strings.Repeat("a", 64)
	s.backend.(*fakeNode).id = Identity{State: "running", Match: true, TailnetID: "tailnet", SelfStableID: "self", NodeKeyHash: proof, IdentityObservedAtUnixMS: ms}
	const holder = "holder"
	f := testPolicy(ms).Inbound.Global
	lease := func(id string, port uint16) Lease {
		return Lease{Kind: "service", Protocol: "tcp", ID: id, Revision: 1, Name: id,
			Listen: port, Target: "127.0.0.1:23000", Sources: []SourceFilter{f, f, f}, TTL: 10000, End: ms + 10000,
			ServiceID: "svc-" + id, ServiceRevision: 1, GrantSeq: 1, TargetProof: proof}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := Capabilities{Outbound: true, Inbound: true}
	turn := func(want string, retire []string, leases ...Lease) {
		t.Helper()
		p := testPolicy(ms)
		p.Inbound.Enabled, p.Inbound.Leases = true, leases
		hash, err := PolicyHash(&p)
		if err != nil {
			t.Fatal(err)
		}
		gen := s.gen + 1
		a := attempt{gen: gen, hash: hash, first: ms}
		if _, code := s.revoke(a, Revoke{gen, hash, keep, []string{}, retire, false}); code != "" {
			t.Fatal("revoke", code)
		}
		_, code := s.prepare(t.Context(), a, Prepare{gen, hash, p}, now)
		if code != want {
			t.Fatalf("prepare generation %d = %q, want %q", gen, code, want)
		}
		if code == "" {
			permit := Permit{NewID(), s.instance, gen, hash, 500, ms + 500}
			if _, code := s.commit(t.Context(), a, Commit{gen, hash, permit}, now); code != "" {
				t.Fatal("commit", code)
			}
		}
	}
	active := lease(holder, 23100)
	turn("", []string{}, active)
	for range 25 {
		active.Revision++
		active.GrantSeq++
		turn("", []string{}, active)
		if len(s.leases) != 1 || len(s.closed) != 0 {
			t.Fatal("rotation used another lease ID slot")
		}
	}
	for i := range 3 {
		old := lease(fmt.Sprintf("old-%d", i), uint16(23101+i))
		turn("", []string{}, active, old)
		turn("lease_expired", []string{old.ID}, active, old)
	}
	fifth := lease("fifth", 23105)
	turn("budget_exhausted", []string{}, active, fifth)
	active.Revision++
	active.GrantSeq++
	turn("", []string{"unseen-revoke"}, active)
	if s.leases[holder].lease.Revision != active.Revision || !s.effective.Inbound || len(s.closed) != 3 || !s.leaseIDsSealed {
		t.Fatal("budget exhaustion changed the active lease or lost retirement history")
	}
	turn("lease_expired", []string{}, active, lease("old-0", 23101))
	turn("budget_exhausted", []string{}, active, fifth)
	// Shut down with the lease budget still full and a live listener grant.
	r, err := http.NewRequest(http.MethodPost, "http://hoopa-ring/v2/shutdown", nil)
	if err != nil {
		t.Fatal(err)
	}
	response := s.process(attempt{gen: s.gen, id: NewID()}, r, []byte(`{"reason_code":"test"}`), nil, "", now)
	if response.status != http.StatusAccepted || !response.exit || len(s.leases) != 0 || len(s.closed) != 4 || !s.closed[holder] {
		t.Fatal("shutdown did not revoke the surviving lease", response.status)
	}
}

func TestT20SpentPermitsStayWithinGeneration(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	s.started = true
	p := testPolicy(ms)
	hash, err := PolicyHash(&p)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var previous Permit
	for gen := uint64(1); gen <= 100; gen++ {
		a := attempt{gen: gen, hash: hash, first: ms}
		rev := Revoke{gen, hash, p.vector(), []string{}, []string{}, false}
		if _, code := s.revoke(a, rev); code != "" || len(s.spent) != 0 {
			t.Fatalf("generation %d: revoke %q, spent records %d", gen, code, len(s.spent))
		}
		if _, code := s.prepare(t.Context(), a, Prepare{gen, hash, p}, now); code != "" {
			t.Fatal("prepare", code)
		}
		permit := Permit{encode(binary.BigEndian.AppendUint64(make([]byte, 8), gen)), s.instance, gen, hash, 500, ms + 500}
		future := permit
		future.Generation++
		commit := func(permit Permit) string {
			_, code := s.commit(t.Context(), a, Commit{gen, hash, permit}, now)
			return code
		}
		if code := commit(future); code != "commit_permit_invalid" {
			t.Fatal("future permit", code)
		}
		if gen > 1 {
			if code := commit(previous); code != "commit_permit_invalid" {
				t.Fatal("previous generation permit", code)
			}
		}
		if code := commit(permit); code != "" {
			t.Fatal("valid permit", code)
		}
		if _, code := s.revoke(a, rev); code != "generation_mismatch" {
			t.Fatal("same-generation revoke", code)
		}
		if code := commit(permit); code != "commit_permit_invalid" || len(s.spent) != 1 {
			t.Fatalf("generation %d: repeated permit %q, spent records %d", gen, code, len(s.spent))
		}
		previous = permit
	}
}

func TestDeadlineAndRenewal(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	end, ok := (Deadline{3000, ms + 4000, ms - 1000}).bound(now, maxGrant)
	if !ok || end.remaining(now) != 2000 || !end.expired(sample{now.Time, now.boot + 2*time.Second}) {
		t.Fatal("relative cutoff")
	}
	for _, d := range []Deadline{{0, ms + 1, ms}, {1000, ms + 5000, ms + 3000}, {1, ms, ms - 2000}, {math.MaxUint64, ms + 1, ms}} {
		if _, ok := d.bound(now, maxGrant); ok {
			t.Error("invalid deadline", d)
		}
	}
	s.confirmed = true
	s.live = after(now, lifetime)
	a := attempt{first: ms - 2000}
	v := Renew{0, 1, encode(append(binary.BigEndian.AppendUint64(nil, 1), random(16)...)), 13000, ms + 11000}
	if _, code := s.renew(a, v, now); code != "" || s.live.remaining(now) != 11000 {
		t.Fatal(code)
	}
	v.Seq++
	if _, code := s.renew(a, v, now); code != "request_expired" {
		t.Fatal("repeated challenge")
	}
	s.sample = func() sample { return sample{now.Add(11 * time.Second), now.boot + 11*time.Second} }
	if _, code := s.check(); code != "request_expired" || s.ctx.Err() == nil {
		t.Fatal("no liveness teardown")
	}
}
func TestClockTrust(t *testing.T) {
	for _, jump := range []time.Duration{-time.Millisecond, 3 * time.Second} {
		s, _ := fixture(t)
		now := s.sample()
		if _, code := s.check(); code != "" {
			t.Fatal(code)
		}
		s.sample = func() sample {
			if jump < 0 {
				return sample{now.Add(jump), now.boot}
			}
			return sample{now.Time, now.boot + jump}
		}
		if _, code := s.check(); code != "clock_untrusted" || s.ctx.Err() == nil {
			t.Fatal("clock recovered", jump)
		}
	}
}
func TestLoginDoesNotCacheURL(t *testing.T) {
	s, _ := fixture(t)
	s.started = true
	node := s.backend.(*fakeNode)
	node.id = Identity{State: "needs_login"}
	now := s.sample()
	ms := uint64(now.UnixMilli())
	s.transition = after(now, time.Minute)
	a := attempt{"POST", "/v2/login", NewID(), NewID(), "", 0, 1, ms, ms}
	body := marshal(Login{Identity: "fixture", Deadline: Deadline{60000, ms + 60000, ms}})
	s.mu.Lock()
	out := s.process(a, signed(s.boot, s.keys, a, body), body, nil, "", now)
	s.mu.Unlock()
	if out.status != 202 || !strings.Contains(string(out.body), "auth_url") || out.sanitized == nil || bytes.Contains(out.sanitized, []byte("auth_url")) {
		t.Fatal("interactive URL lifetime")
	}
}

func TestPendingConfirmationStatusAndLoginAdmission(t *testing.T) {
	s, _ := fixture(t)
	s.started = true
	node := s.backend.(*fakeNode)
	now := s.sample()
	ms := uint64(now.UnixMilli())
	expiry := ms + 60000
	node.id = Identity{State: "needs_confirmation", TailnetID: "net-1", MagicDNSSuffix: "fixture.ts.net",
		SelfStableID: "node-1", NodeKeyHash: strings.Repeat("a", 64), KeyExpiry: &expiry}
	s.hooks.Status = func(time.Time) StatusOverlay {
		return StatusOverlay{BackendState: "Running", KeyExpiryKnown: true}
	}
	s.transition = after(now, time.Minute)

	st := s.status(now)
	if st.State != "needs_confirmation" || st.BackendState != "needs_confirmation" || st.Match == nil || *st.Match || st.LoginRequired ||
		st.TailnetID != node.id.TailnetID || st.MagicDNSSuffix != node.id.MagicDNSSuffix || st.SelfStableID != node.id.SelfStableID ||
		st.NodeKeyHash != node.id.NodeKeyHash || st.KeyExpiry == nil || *st.KeyExpiry != expiry || st.Effective != (Capabilities{}) {
		t.Fatalf("unexpected status: %+v", st)
	}
	if _, code := s.validate(testPolicy(ms), now, ms); code != "needs_login" {
		t.Fatalf("unconfirmed identity admitted to policy: %s", code)
	}
	a := attempt{"POST", "/v2/login", NewID(), NewID(), "", 0, 1, ms, ms}
	body := marshal(Login{Identity: "fixture", Confirm: "net-1", Deadline: Deadline{60000, ms + 60000, ms}})
	s.mu.Lock()
	out := s.process(a, signed(s.boot, s.keys, a, body), body, nil, "", now)
	s.mu.Unlock()
	if out.status != 202 || !bytes.Contains(out.body, []byte(`"backend_state":"running"`)) || bytes.Contains(out.body, []byte("auth_url")) ||
		out.sanitized != nil || out.exit || node.logins != 1 {
		t.Fatalf("confirmation admission: status=%d, body=%s, calls=%d", out.status, out.body, node.logins)
	}
}
