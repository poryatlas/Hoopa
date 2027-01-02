package daemon

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

func labServiceApproval(action string, p ring.IngressPlan) []string {
	args := []string{"ring", "service", action, p.Name, "--plan-digest", p.PlanDigest,
		"--expires-at", p.ExpiresAt.Format(time.RFC3339Nano), "--expected-auth-generation", fmt.Sprint(p.ExpectedAuthGeneration),
		"--expected-service-revision", fmt.Sprint(p.ExpectedServiceRevision), "--request-id", testRingRequestID()}
	if action == "enable" {
		args = append(args, "--confirm-long-lived")
	}
	return args
}

// Both synthetic peers use the release-tagged plugin's real TCP listener.
func TestUS3RingGateRelayTCPService(t *testing.T) {
	const base = `mode: bidirectional
inbound:
  default_ttl: 5m
  max_ttl: 1h
  allow_peers: [n-admin, n-phone]
`
	l := newRingLabWithOptions(t, ringLabOptions{extraRingConfig: base})
	coreID, reloads := l.record().ProcessIdentity, l.reloads.Load()
	target := startLabGateTarget(t, "SERVICE")
	preview := startLabGateTarget(t, "PREVIEW")
	ports := us1Ports(t, 2)
	servicePort, gatePort := ports[0], ports[1]
	l.config("[n-db]", base+fmt.Sprintf(`  services:
    echo:
      protocol: tcp
      port: %d
      target: %s
      allow_peers: [n-admin]
      resume: when-authorized
`, servicePort, target.addr))

	plan := func() ring.IngressPlan {
		t.Helper()
		return us5Decode[ring.IngressPlan](t, l.cliJSON(0, "ring", "service", "plan", "echo"))
	}
	status := func() ring.ServiceStatus {
		t.Helper()
		return us5Decode[ring.ServiceStatus](t, l.cliJSON(0, "ring", "service", "status", "echo"))
	}
	if p := plan(); p.Committed || p.PlanDigest != "" || p.Reason != "config_uncommitted" {
		t.Fatalf("uncommitted plan: committed=%t reason=%q", p.Committed, p.Reason)
	}
	type configReply struct {
		Desired   string   `json:"desired_digest"`
		Committed string   `json:"committed_digest"`
		Revision  uint64   `json:"committed_revision"`
		Added     []string `json:"services_added"`
		Applied   bool     `json:"applied"`
		Ready     bool     `json:"core_ready"`
	}
	cfg := us5Decode[configReply](t, l.cliJSON(0, "ring", "apply", "--dry-run"))
	if cfg.Applied || !cfg.Ready || !store.IsSHA256(cfg.Desired) || len(cfg.Added) != 1 || cfg.Added[0] != "echo" {
		t.Fatalf("unexpected config plan: %+v", cfg)
	}
	applied := us5Decode[configReply](t, l.cliJSON(0, "ring", "apply", "--desired-digest", cfg.Desired, "--expected-revision", fmt.Sprint(cfg.Revision)))
	if !applied.Applied || applied.Revision != cfg.Revision+1 || applied.Committed != cfg.Desired {
		t.Fatalf("unexpected config commit: %+v", applied)
	}
	_, pub := l.publication()
	if p := plan(); !p.Committed || p.Approved || p.PlanDigest != "" || pub.manager.Load().Snapshot().PluginPID != 0 {
		t.Fatal("config commit or preview started the plugin or authorized an unbound service")
	}

	// Enrollment alone grants only the requested outbound session. The
	// explicit template activation below enables continuous inbound access.
	l.up()
	if p := plan(); p.PlanDigest != "" || p.Reason != "authorization_denied" {
		t.Fatalf("outbound-only plan: reason=%q", p.Reason)
	}
	l.cliJSON(0, "ring", "up")
	l.cliJSON(0, "ring", "status", "--require-ready")
	identity := l.identity()
	l.audit()
	p := plan()
	if p.Kind != "service" || p.Name != "echo" || p.Protocol != "tcp" || p.Port != servicePort || p.Target != target.addr ||
		p.PublicDisclosure || p.Authorization != "continuous" || p.CommittedRevision != applied.Revision || p.ExpectedServiceRevision != 0 ||
		!store.IsSHA256(p.PlanDigest) || !store.IsSHA256(p.TargetProof) || !p.ExpiresAt.After(time.Now()) {
		t.Fatalf("unexpected first approval plan: reason=%q authorization=%q revision=%d", p.Reason, p.Authorization, p.ExpectedServiceRevision)
	}
	deny := func(peer string) {
		t.Helper()
		hits := target.hits.Load()
		if code, _ := l.gateFetch(peer, servicePort); code != http.StatusBadGateway || target.hits.Load() != hits {
			t.Fatalf("expected %s to be denied without reaching service, HTTP %d", peer, code)
		}
	}
	code, reply := l.ringAPI(http.MethodPost, "services/enable", map[string]any{
		"request_id": testRingRequestID(), "name": p.Name, "plan_digest": p.PlanDigest, "expires_at": p.ExpiresAt,
		"expected_auth_generation": p.ExpectedAuthGeneration, "expected_service_revision": p.ExpectedServiceRevision,
	})
	if code != http.StatusBadRequest || reply.Error == nil || reply.Error.Code != "invalid_request" {
		t.Fatalf("missing long-lived consent: HTTP %d error=%+v", code, reply.Error)
	}
	if s := status(); !s.Committed || s.Approved || s.Listener != "closed" || s.Reason != "approval_required" {
		t.Fatalf("unexpected unapproved service: %+v", s)
	}
	deny("n-admin")

	enable := labServiceApproval("enable", p)
	op := us5Decode[ring.IngressOperation](t, l.cliJSON(0, enable...))
	if op.State != "succeeded" || op.OperationID == "" || op.LeaseID == "" {
		t.Fatalf("TCP enable: state=%q reason=%q", op.State, op.Reason)
	}
	active := status()
	if !active.Approved || active.Paused || active.Listener != "ready" || active.GrantSeq != 1 || active.ServiceRevision == 0 ||
		!active.Deadline.Equal(op.Deadline) || !active.Deadline.After(time.Now()) || active.Deadline.After(time.Now().Add(time.Hour)) ||
		active.RotateAt.IsZero() || !active.RotateAt.Before(active.Deadline) {
		t.Fatalf("unexpected active service: %+v", active)
	}
	if code, body := l.gateFetch("n-admin", servicePort); code != http.StatusOK || body != "SERVICE" || target.hits.Load() != 1 {
		t.Fatalf("approved service fetch: HTTP %d body=%q", code, body)
	}
	deny("n-phone")
	serviceFrames, serviceEnded := l.gateFrames("n-admin", servicePort)

	// Publishing a temporary Gate must keep the existing service stream.
	l.cliJSON(0, "ring", "open", "preview", "--port", fmt.Sprint(gatePort), "--target", preview.addr, "--ttl", "5m", "--allow-peer", "n-phone")
	gateFrames, gateEnded := l.gateFrames("n-phone", gatePort)
	before := serviceFrames.Load()
	v2MihomoEventually(t, "service stream after Gate publication", func() bool { return serviceFrames.Load() >= before+3 })

	// The Gate publication changed the generation. A stale generation must
	// not block a pause, and only the affected stream should be torn down.
	start := time.Now()
	code, reply = l.ringAPI(http.MethodPost, "services/pause", map[string]any{
		"request_id": testRingRequestID(), "name": p.Name, "expected_auth_generation": p.ExpectedAuthGeneration,
	})
	if code != http.StatusOK || !reply.OK {
		t.Fatalf("pause: HTTP %d error=%+v", code, reply.Error)
	}
	expectClosed := func(action string, start time.Time, ended <-chan time.Time) {
		t.Helper()
		select {
		case end := <-ended:
			if end.Before(start) || end.Sub(start) > 2*time.Second {
				t.Fatalf("stream ended %s after %s", end.Sub(start), action)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("stream survived %s", action)
		}
	}
	expectClosed("service pause", start, serviceEnded)
	if retry := us5Decode[ring.IngressOperation](t, l.cliJSON(0, enable...)); retry != op {
		t.Fatal("retry of old enable did not return the original receipt")
	}
	paused := status()
	if !paused.Approved || !paused.Paused || paused.ServiceRevision <= active.ServiceRevision || paused.Listener != "closed" || paused.Reason != "service_paused" {
		t.Fatalf("unexpected paused service: %+v", paused)
	}
	disk, err := store.LoadRingServices(l.state)
	us1Must(t, err)
	if a := disk.Approvals[p.Name]; !a.Paused || a.Revision != paused.ServiceRevision || disk.Pending != "" {
		t.Fatal("acknowledged pause was not durable")
	}
	deny("n-admin")
	before = gateFrames.Load()
	v2MihomoEventually(t, "Gate stream after service pause", func() bool { return gateFrames.Load() >= before+3 })
	if code, body := l.gateFetch("n-phone", gatePort); code != http.StatusOK || body != "PREVIEW" {
		t.Fatalf("temporary Gate after pause: HTTP %d body=%q", code, body)
	}
	// Resume must issue a fresh lease. Closing only the temporary Gate
	// must leave that lease and its original connection intact.
	resumed := us5Decode[ring.IngressOperation](t, l.cliJSON(0, labServiceApproval("resume", plan())...))
	if resumed.State != "succeeded" || resumed.LeaseID == "" || resumed.LeaseID == op.LeaseID {
		t.Fatalf("resume did not publish a new lease: state=%q reason=%q", resumed.State, resumed.Reason)
	}
	serviceFrames, serviceEnded = l.gateFrames("n-admin", servicePort)
	start = time.Now()
	l.cliJSON(0, "ring", "close", "preview")
	expectClosed("Gate close", start, gateEnded)
	before = serviceFrames.Load()
	v2MihomoEventually(t, "service stream after Gate close", func() bool { return serviceFrames.Load() >= before+3 })
	start = time.Now()
	l.cliJSON(0, "ring", "service", "disable", p.Name)
	expectClosed("service disable", start, serviceEnded)
	if s := status(); s.Approved || s.Listener != "closed" || s.ServiceRevision <= paused.ServiceRevision {
		t.Fatalf("unexpected disabled service: %+v", s)
	}
	if l.identity() != identity || l.record().ProcessIdentity != coreID || l.reloads.Load() != reloads {
		t.Fatal("ingress changes replaced Ring identity or restarted/reloaded Mihomo")
	}
}
