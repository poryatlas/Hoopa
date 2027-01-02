package ring

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const ingressTestDomain = "self.lab.ts.net"

// Responses are changed only at synctest quiescence points. No real issuer,
// listener, host clock or Tailnet is needed for these Manager transactions.
type ingressTestPlugin struct {
	*retryTestPluginStateful
	domain, certDomain, proof, certState string
	age                                  time.Duration
	prepares, cancels                    []wire.CertificateRequest
	delayUntilCancelled                  bool
	certificateCancel                    func(context.Context, uint64, wire.CertificateRequest) (wire.CertificateResponse, error)
}

func (p *ingressTestPlugin) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	ack, err := p.retryTestPluginStateful.PolicyCommit(ctx, req)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.prepared.Inbound.ActiveLeases {
		ack.Bindings.ListenPorts = append(ack.Bindings.ListenPorts, l.ListenPort)
	}
	return ack, err
}

func (p *ingressTestPlugin) Status(ctx context.Context, gen uint64, summary bool) (wire.StatusResponse, error) {
	s, err := p.retryTestPluginStateful.Status(ctx, gen, summary)
	p.mu.Lock()
	defer p.mu.Unlock()
	s.DNSName, s.CertDomains = p.domain, []string{p.certDomain}
	s.IdentityObservedAtUnixMS = uint64(time.Now().Add(-p.age).UnixMilli())
	return s, err
}

func (p *ingressTestPlugin) Inspect(context.Context, uint64, wire.InspectRequest) (wire.InspectResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return wire.InspectResponse{TargetProof: p.proof}, nil
}

func (p *ingressTestPlugin) Certificate(ctx context.Context, gen uint64, r wire.CertificateRequest) (wire.CertificateResponse, error) {
	switch r.Action {
	case "prepare":
		p.mu.Lock()
		p.prepares = append(p.prepares, r)
		p.mu.Unlock()
		if p.delayUntilCancelled {
			<-ctx.Done()
			return wire.CertificateResponse{State: "ready"}, nil
		}
	case "cancel":
		p.mu.Lock()
		p.cancels = append(p.cancels, r)
		cancel := p.certificateCancel
		p.mu.Unlock()
		if cancel != nil {
			return cancel(ctx, gen, r)
		}
		return wire.CertificateResponse{State: "cancelled"}, nil
	case "status":
	default:
		return wire.CertificateResponse{}, ErrValidation
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return wire.CertificateResponse{State: p.certState}, nil
}

func (p *ingressTestPlugin) setCertificateState(state string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.certState = state
}

func (p *ingressTestPlugin) setProof(proof string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.proof = proof
}

const ingressFixtureConfig = `schema_version: v2
mode: inbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
`

func newIngressFixture(t *testing.T) (*Manager, *ingressTestPlugin) {
	t.Helper()
	return newIngressFixtureWithConfig(t, ingressFixtureConfig)
}

func newIngressFixtureWithConfig(t *testing.T, config string) (*Manager, *ingressTestPlugin) {
	t.Helper()
	m, f := newRetryFixture(t, config, nil)
	daemon, err := m.paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.Close()
	lock, err := m.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err == nil {
		_, err = lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), 0, "")
	}
	lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	p := &ingressTestPlugin{retryTestPluginStateful: f, domain: ingressTestDomain + ".", certDomain: ingressTestDomain, proof: store.SHA256Hex([]byte("synthetic listener")), certState: "ready"}
	f.c.PluginTransport = p
	m.launch = func(context.Context) (*child, error) { return f.c, nil }
	m.SetServiceCoreReady(true)
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return m, p
}

func ingressConsent(p IngressPlan) IngressApproval {
	return IngressApproval{
		RequestID: wire.NewID(), PlanDigest: p.PlanDigest, ExpiresAt: p.ExpiresAt,
		ExpectedAuthGeneration: p.ExpectedAuthGeneration, ExpectedServiceRevision: p.ExpectedServiceRevision,
		ConfirmLongLived: p.Kind == "service", ConfirmedFQDN: p.FQDN,
	}
}

func webPlan(t *testing.T, m *Manager) IngressPlan {
	t.Helper()
	p, err := m.ServicePlan(t.Context(), "web")
	if err != nil || p.Reason != "" || p.PlanDigest == "" || p.FQDN != ingressTestDomain || !p.PublicDisclosure || !p.Committed {
		t.Fatal("web plan", err, p.Reason, p.FQDN)
	}
	return p
}

func checkIngressOperation(t *testing.T, m *Manager, op IngressOperation, want string) IngressOperation {
	t.Helper()
	synctest.Wait()
	result, err := m.Operation(t.Context(), op.OperationID, false)
	if err != nil || result.State != want || result.LeaseID != op.LeaseID {
		t.Fatalf("want %s, got %+v (%v)", want, result, err)
	}
	return result
}

func TestIngressServiceHTTPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f := newIngressFixture(t)
		p := webPlan(t, m)
		for _, edit := range []func(*IngressApproval){
			func(a *IngressApproval) { a.ConfirmLongLived = false },
			func(a *IngressApproval) { a.ConfirmedFQDN = "" },
			func(a *IngressApproval) { a.ConfirmedFQDN = "other.lab.ts.net" },
		} {
			a := ingressConsent(p)
			edit(&a)
			if _, err := m.ChangeService(t.Context(), "enable", "web", a); !errors.Is(err, ErrApprovalRequired) {
				t.Fatal("missing consent", err)
			}
		}
		synctest.Wait()
		if len(f.prepares) != 0 || webPlan(t, m).Approved {
			t.Fatal("issued or persisted without both confirmations")
		}
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(p))
		if err != nil || op.State != "pending" {
			t.Fatal("enable", op, err)
		}
		checkIngressOperation(t, m, op, "succeeded")
		live := m.Snapshot().Inbound.ActiveLeases
		if len(live) != 1 || len(f.prepares) != 1 {
			t.Fatal("missing publication", live, f.prepares)
		}
		l, q := live[0], f.prepares[0]
		if l.Kind != "service" || l.Protocol != "https" || l.LeaseID != op.LeaseID || l.ServiceRevision == 0 || l.GrantSeq != 1 || l.FQDN != p.FQDN ||
			q.OperationID != op.OperationID || q.LeaseID != l.LeaseID || q.ServiceRevision != l.ServiceRevision ||
			q.TargetProof != p.TargetProof || q.Target != p.Target || q.FQDN != p.FQDN || q.NotAfterUnixMS != uint64(p.ExpiresAt.UnixMilli()) {
			t.Fatal("permit mismatch", l, q)
		}
	})
}

func TestIngressStaleApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f := newIngressFixture(t)
		p := webPlan(t, m)
		for _, edit := range []func(*IngressApproval){
			func(a *IngressApproval) { a.PlanDigest = "invalid" },
			func(a *IngressApproval) { a.ExpectedAuthGeneration++ },
			func(a *IngressApproval) { a.ExpectedServiceRevision++ },
			func(a *IngressApproval) { a.ExpiresAt = a.ExpiresAt.Add(time.Second) },
			func(a *IngressApproval) { f.setProof(store.SHA256Hex([]byte("replacement"))) },
			func(a *IngressApproval) {
				f.setProof(p.TargetProof)
				time.Sleep(time.Until(p.ExpiresAt))
				synctest.Wait()
			},
		} {
			a := ingressConsent(p)
			edit(&a)
			if _, err := m.ChangeService(t.Context(), "enable", "web", a); !errors.Is(err, ErrPlanExpired) {
				t.Fatal("stale consent", err)
			}
		}
		synctest.Wait()
		if len(f.prepares) != 0 || webPlan(t, m).Approved {
			t.Fatal("stale plan authorized issuance")
		}
	})
}

func TestIngressDomainEligibility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f := newIngressFixture(t)
		for _, tc := range []struct {
			name, cert, reason string
			age                time.Duration
		}{
			{ingressTestDomain, "other.lab.ts.net", "domain_unavailable", 0},
			{"outside.example.org", "outside.example.org", "domain_unavailable", 0},
			{"alias." + ingressTestDomain, "alias." + ingressTestDomain, "domain_unavailable", 0},
			{ingressTestDomain, ingressTestDomain, "identity_unverified", 6 * time.Minute},
		} {
			f.mu.Lock()
			f.domain, f.certDomain, f.age = tc.name, tc.cert, tc.age
			f.mu.Unlock()
			p, err := m.ServicePlan(t.Context(), "web")
			if err != nil || p.Reason != tc.reason || p.PlanDigest != "" {
				t.Fatal("ineligible identity", tc, p.Reason, err)
			}
		}
	})
}

func TestIngressPendingService(t *testing.T) {
	for _, action := range []string{"cancel", "pause", "disable", "replace-target", "rate-limit"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, f := newIngressFixture(t)
				f.delayUntilCancelled = action == "cancel" || action == "pause" || action == "disable"
				f.setCertificateState("cert_pending")
				op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
				if err != nil {
					t.Fatal(err)
				}
				checkIngressOperation(t, m, op, "provisioning")
				if len(f.prepares) != 1 || len(m.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("unexpected listener before readiness")
				}
				want := "cancelled"
				switch action {
				case "cancel":
					_, err = m.Operation(t.Context(), op.OperationID, true)
				case "pause", "disable":
					_, err = m.ChangeService(t.Context(), action, "web", IngressApproval{})
				case "replace-target":
					f.setProof(store.SHA256Hex([]byte("new target")))
					f.setCertificateState("ready")
					want = "expired"
					time.Sleep(250 * time.Millisecond)
				case "rate-limit":
					f.setCertificateState("cert_rate_limited")
					want = "failed"
					time.Sleep(250 * time.Millisecond)
				}
				if err != nil {
					t.Fatal(err)
				}
				res := checkIngressOperation(t, m, op, want)
				if action == "rate-limit" && res.Reason != "cert_rate_limited" {
					t.Fatal(res)
				}
				if len(f.cancels) != 1 || f.cancels[0].OperationID != op.OperationID || len(m.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("late publication or missing cancel", f.cancels)
				}
				if want == "cancelled" {
					time.Sleep(7 * time.Second)
					synctest.Wait()
					checkIngressStop(t, m, action == "disable")
					if len(f.prepares) != 1 {
						t.Fatal("retry after stop")
					}
				}
			})
		})
	}
}

func checkIngressStop(t *testing.T, m *Manager, disabled bool) {
	t.Helper()
	state, err := store.LoadRingServices(m.root)
	a := state.Approvals["web"]
	if err != nil || state.Pending != "" || a.Revision == 0 || (a.ID == "") != disabled || a.Paused == disabled {
		t.Fatal("stop not persisted", a, state.Pending, err)
	}
	rows, err := m.ServiceList(t.Context(), "web")
	want := "service_paused"
	if disabled {
		want = "approval_required"
	}
	if err != nil || len(rows) != 1 || rows[0].Listener != "closed" || rows[0].Reason != want || len(m.Snapshot().Inbound.ActiveLeases) != 0 {
		t.Fatal("stop not effective", rows, err)
	}
}

func TestIngressActiveServiceStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f := newIngressFixture(t)
		for _, action := range []string{"enable", "resume"} {
			a := ingressConsent(webPlan(t, m))
			stop := "pause"
			if action == "resume" {
				a.ConfirmLongLived = false
				a.ConfirmedFQDN = ""
				stop = "disable"
			}
			op, err := m.ChangeService(t.Context(), action, "web", a)
			if err != nil {
				t.Fatal(action, err)
			}
			checkIngressOperation(t, m, op, "succeeded")
			rows, err := m.ServiceList(t.Context(), "web")
			if err != nil || len(rows) != 1 || rows[0].Listener != "ready" || rows[0].Certificate != "ready" {
				t.Fatal(rows, err)
			}
			if _, err := m.ChangeService(t.Context(), stop, "web", IngressApproval{}); err != nil {
				t.Fatal(stop, err)
			}
			time.Sleep(7 * time.Second)
			synctest.Wait()
			checkIngressStop(t, m, stop == "disable")
		}
		if _, err := m.ChangeService(t.Context(), "resume", "web", ingressConsent(webPlan(t, m))); !errors.Is(err, ErrApprovalRequired) {
			t.Fatal("disabled approval reused", err)
		}
		if len(f.prepares) != 2 {
			t.Fatal("unexpected preparation count", len(f.prepares))
		}
	})
}

func TestIngressTemporaryHTTPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f := newIngressFixture(t)
		req := GateOpenRequest{Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3774", Protocol: "https", TTL: time.Minute, Invocation: store.RingSources{AllowPeers: []string{"n-client"}}}
		p, err := m.GatePlan(t.Context(), req)
		if err != nil || p.Reason != "" || p.Kind != "gate" || p.FQDN != ingressTestDomain {
			t.Fatal("gate plan", p.Reason, err)
		}
		a := ingressConsent(p)
		a.ConfirmedFQDN = ""
		if _, err := m.OpenHTTPS(t.Context(), req, a); !errors.Is(err, ErrApprovalRequired) {
			t.Fatal("missing domain consent", err)
		}
		start := time.Now()
		f.setCertificateState("cert_pending")
		op, err := m.OpenHTTPS(t.Context(), req, ingressConsent(p))
		if err != nil {
			t.Fatal(err)
		}
		checkIngressOperation(t, m, op, "provisioning")
		f.setCertificateState("renewal_degraded")
		time.Sleep(250 * time.Millisecond)
		result := checkIngressOperation(t, m, op, "succeeded")
		live := m.Snapshot().Inbound.ActiveLeases
		end := start.Add(req.TTL)
		if len(f.prepares) != 1 || f.prepares[0].ServiceRevision != 0 || f.prepares[0].NotAfterUnixMS != uint64(end.UnixMilli()) ||
			len(live) != 1 || live[0].Kind != "gate" || live[0].Protocol != "https" || live[0].FQDN != p.FQDN || result.Deadline.After(end) {
			t.Fatal("temporary grant exceeded permit", live, f.prepares, result)
		}
		time.Sleep(time.Until(end) + time.Second)
		synctest.Wait()
		if len(m.Snapshot().Inbound.ActiveLeases) != 0 || len(f.prepares) != 1 {
			t.Fatal("temporary HTTPS silently extended")
		}
	})
}

type offsetClock struct {
	base, origin time.Time
}

func (c offsetClock) Sample() (ClockSample, error) {
	d := time.Since(c.origin)
	return ClockSample{UTC: c.base.Add(d), Monotonic: d, Boot: d}, nil
}

func TestIngressOperationRetryAndRetentionUseManagerClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		seed, _ := newIngressFixture(t)
		origin := time.Now()
		const offset = 6 * time.Hour
		m, p := restartIngressManagerWithClock(t, seed, offsetClock{base: origin.UTC().Add(offset), origin: origin})
		p.c.PluginTransport = &observedIngressPlugin{ingressTestPlugin: p}
		p.age = -offset
		p.setCertificateState("cert_unavailable")
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: m.Snapshot().AuthGeneration}); err != nil {
			t.Fatal("up", err)
		}
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
		if err != nil {
			t.Fatal("enable", err)
		}
		checkIngressOperation(t, m, op, "failed")
		at, err := m.clock.check(false)
		if err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		finished, retry := m.ingress.operations[op.OperationID].finished, m.ingress.retry["web"]
		m.mu.Unlock()
		if !finished.Equal(at.UTC) || !retry.Equal(at.UTC.Add(5*time.Second)) {
			t.Fatal("provision recorded timestamps outside the manager clock", finished, retry, at.UTC)
		}
		proof := webPlan(t, m).TargetProof
		retryState := func() (time.Time, int) {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.ingress.retry["web"], len(m.ingress.operations)
		}

		// Only the synctest clock advances. Drive reconciliation at
		// both sides of the cooldown and make its first retry fail
		// during planning, before certificate provisioning.
		p.setProof("invalid")
		time.Sleep(5*time.Second - time.Millisecond)
		synctest.Wait()
		m.syncIngress(t.Context(), p.c)
		synctest.Wait()
		if retry, operations := retryState(); !retry.Equal(finished.Add(5*time.Second)) || operations != 1 {
			t.Fatal("retried before the five-second boundary", retry, operations)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		m.syncIngress(t.Context(), p.c)
		synctest.Wait()
		if retry, operations := retryState(); !retry.Equal(finished.Add(10*time.Second)) || operations != 1 {
			t.Fatal("reconciliation did not record a fresh cooldown", retry, operations)
		}
		p.setProof(proof)
		p.setCertificateState("ready")
		time.Sleep(5*time.Second - time.Millisecond)
		synctest.Wait()
		m.syncIngress(t.Context(), p.c)
		synctest.Wait()
		if _, operations := retryState(); operations != 1 {
			t.Fatal("retried before the reconciliation cooldown elapsed")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		m.syncIngress(t.Context(), p.c)
		synctest.Wait()
		_, operations := retryState()
		if live := m.Snapshot().Inbound.ActiveLeases; operations != 2 || len(live) != 1 || live[0].GateName != "web" {
			t.Fatal("service did not retry at the boundary", operations, live)
		}

		// New operations trigger retention cleanup. Open one on either
		// side of the first operation's ten-minute boundary.
		open := func(name string, port uint16) {
			t.Helper()
			req := tcpTestGate()
			req.Name, req.ListenPort, req.Protocol = name, port, "https"
			plan, err := m.GatePlan(t.Context(), req)
			if err != nil || plan.Reason != "" {
				t.Fatal("gate plan", plan.Reason, err)
			}
			next, err := m.OpenHTTPS(t.Context(), req, ingressConsent(plan))
			if err != nil {
				t.Fatal("open HTTPS", err)
			}
			checkIngressOperation(t, m, next, "succeeded")
		}
		time.Sleep(10*time.Minute - 10*time.Second - time.Millisecond)
		synctest.Wait()
		open("before", 7443)
		if _, err := m.Operation(t.Context(), op.OperationID, false); err != nil {
			t.Fatal("operation expired before ten minutes", err)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		open("after", 7444)
		if _, err := m.Operation(t.Context(), op.OperationID, false); !errors.Is(err, ErrLeaseNotFound) {
			t.Fatal("operation was retained beyond ten minutes", err)
		}
	})
}

func TestIngressClockUsesLastTrustedUTC(t *testing.T) {
	source := fixedClock()
	c := newManagerClock(source)
	if got := c.ingressUTC(); !got.Equal(source.UTC) || got.Location() != time.UTC {
		t.Fatal("initial UTC", got)
	}
	last := source.UTC
	source.advance(6 * time.Hour)
	source.err = errors.New("unavailable")
	if got := c.ingressUTC(); !got.Equal(last) || got.Location() != time.UTC {
		t.Fatal("clock read failure changed the last trusted UTC", got)
	}
	if got := new(managerClock).ingressUTC(); !got.IsZero() {
		t.Fatal("uninitialized clock returned a timestamp", got)
	}
}

func TestIngressPlanUsesManagerClock(t *testing.T) {
	for _, scope := range []string{"session", "inbound"} {
		t.Run(scope, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				seed, _ := newIngressFixture(t)
				paths, root := seed.paths, seed.root
				if err := seed.Shutdown(t.Context()); err != nil {
					t.Fatal("shutdown seed", err)
				}

				const clockLag = 24 * time.Hour
				base := time.Now().UTC().Add(-clockLag)
				clk := offsetClock{base: base, origin: time.Now()}
				next, err := NewManager(paths, root, Options{Clock: clk})
				if err != nil {
					t.Fatal("new manager", err)
				}
				t.Cleanup(func() { _ = next.Shutdown(context.Background()) })
				p := &ingressTestPlugin{
					retryTestPluginStateful: limitsPlugin(),
					domain:                  ingressTestDomain + ".",
					certDomain:              ingressTestDomain,
					proof:                   store.SHA256Hex([]byte("synthetic listener")),
					certState:               "ready",
					age:                     clockLag,
				}
				p.c.PluginTransport = p
				next.launch = func(context.Context) (*child, error) { return p.c, nil }
				next.SetServiceCoreReady(true)

				// Persist a manual limit deadline in the future relative to
				// m.clock (base + 1h) but in the past relative to wall time.Now().
				deadline := base.Add(time.Hour)
				if !deadline.Before(time.Now()) {
					t.Fatalf("expected deadline %v before wall time.Now() %v", deadline, time.Now())
				}
				var persisted store.RingLimits
				if scope == "session" {
					persisted.Session = store.RingSessionLimit{
						RingTimeLimit: store.RingTimeLimit{IssuedAt: base, Deadline: deadline},
						Inbound:       true,
					}
				} else {
					persisted.Inbound = store.RingTimeLimit{IssuedAt: base, Deadline: deadline}
				}
				if _, err := next.disk.SaveLimits(store.RingLimits{}, persisted); err != nil {
					t.Fatal("save limits", err)
				}

				lock, err := next.paths.LockConfigReadOnly(t.Context())
				if err != nil {
					t.Fatal("lock config", err)
				}
				cfg, ok, err := store.LoadRingConfig(lock.Root())
				lock.Close()
				if err != nil || !ok {
					t.Fatal("load config", ok, err)
				}
				schedule, err := NewScheduleEvaluator(next.paths.StateDir, cfg)
				if err != nil {
					t.Fatal("schedule", err)
				}
				sample, err := next.clock.check(false)
				if err != nil {
					t.Fatal("clock check", err)
				}
				next.mu.Lock()
				plan, err := next.baselinePolicyLocked(cfg, schedule, sample.UTC)
				gen := next.state.AuthGeneration
				next.mu.Unlock()
				if err != nil {
					t.Fatal("baseline policy", err)
				}
				if plan.input.Session != nil || plan.input.Inbound != nil {
					t.Fatalf("expected restarted baseline with persisted Limits only, got %+v", plan.input)
				}
				pol := plan.policy()
				if err := next.start(t.Context(), gen, cfg.Node, pol.Deadline, false); err != nil {
					t.Fatal("start", err)
				}
				if err := next.apply(t.Context(), wire.NewID(), gen+1, pol, policyChange{policy: plan}); err != nil {
					t.Fatal("apply", err)
				}
				synctest.Wait()

				sp, err := next.ServicePlan(t.Context(), "web")
				if err != nil || sp.Reason != "" {
					t.Fatalf("service plan failed: reason=%q err=%v", sp.Reason, err)
				}
				if sp.Authorization != "manual" {
					t.Fatalf("ServicePlan Authorization = %q, want %q", sp.Authorization, "manual")
				}
				gp, err := next.GatePlan(t.Context(), GateOpenRequest{
					Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3774", Protocol: "https",
					TTL: time.Minute, Invocation: store.RingSources{AllowPeers: []string{"n-client"}},
				})
				if err != nil || gp.Reason != "" {
					t.Fatalf("gate plan failed: reason=%q err=%v", gp.Reason, err)
				}
				if gp.Authorization != "manual" {
					t.Fatalf("GatePlan Authorization = %q, want %q", gp.Authorization, "manual")
				}
			})
		})
	}
}

func TestPendingHTTPSPrepareCancelledOnConfigInvalidationEvenIfRestored(t *testing.T) {
	const baseConfig = `schema_version: v2
mode: inbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  default_ttl: 30m
  allow_peers: [n-client]
`
	for _, tc := range []struct {
		name       string
		invalidate func(t *testing.T, m *Manager)
	}{
		{
			name: "global_sources_removed",
			invalidate: func(t *testing.T, m *Manager) {
				t.Helper()
				withoutGlobal := strings.Replace(baseConfig, "  allow_peers: [n-client]\n", "", 1)
				writeIngressDeclaration(t, m, withoutGlobal)
			},
		},
		{
			name: "ring_yaml_deleted",
			invalidate: func(t *testing.T, m *Manager) {
				t.Helper()
				lock, err := m.paths.LockConfig(true)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				if err := os.Remove(m.paths.RingConfigPath()); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, f := newIngressFixtureWithConfig(t, baseConfig)
				f.setCertificateState("cert_pending")
				req := GateOpenRequest{
					Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3774",
					Protocol: "https", TTL: time.Hour,
				}
				p, err := m.GatePlan(t.Context(), req)
				if err != nil || p.Reason != "" || p.PlanDigest == "" {
					t.Fatalf("gate plan failed: reason=%q err=%v", p.Reason, err)
				}
				op, err := m.OpenHTTPS(t.Context(), req, ingressConsent(p))
				if err != nil {
					t.Fatal("open HTTPS", err)
				}
				checkIngressOperation(t, m, op, "provisioning")
				if len(m.Snapshot().Inbound.ActiveLeases) != 0 || len(f.prepares) != 1 {
					t.Fatalf("unexpected pre-invalidation state: leases=%d prepares=%d", len(m.Snapshot().Inbound.ActiveLeases), len(f.prepares))
				}

				tc.invalidate(t, m)
				// Let watchIngress observe and process the invalidated config.
				time.Sleep(1100 * time.Millisecond)
				synctest.Wait()

				// Restore the original ring.yaml before releasing the certificate response.
				writeIngressDeclaration(t, m, baseConfig)
				f.setCertificateState("ready")
				time.Sleep(500 * time.Millisecond)
				synctest.Wait()

				res := checkIngressOperation(t, m, op, "cancelled")
				if res.State != "cancelled" {
					t.Fatalf("operation state = %q, want cancelled", res.State)
				}
				f.mu.Lock()
				cancels := append([]wire.CertificateRequest(nil), f.cancels...)
				f.mu.Unlock()
				if len(cancels) != 1 || cancels[0].OperationID != op.OperationID {
					t.Fatalf("plugin cancels = %+v, want 1 cancel for %s", cancels, op.OperationID)
				}
				if live := m.Snapshot().Inbound.ActiveLeases; len(live) != 0 {
					t.Fatalf("cancelled temporary HTTPS Gate published listener after restore: %+v", live)
				}
			})
		})
	}
}

func TestPendingHTTPSPrepareCancelledOnConflictingServiceDeclaration(t *testing.T) {
	const baseConfig = `schema_version: v2
mode: inbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  default_ttl: 30m
  allow_peers: [n-client]
`
	for _, tc := range []struct {
		name    string
		service string
	}{
		{
			name:    "same_name",
			service: "  services:\n    temporary: {protocol: https, port: 8443, target: \"127.0.0.1:3884\", allow_peers: [n-client], resume: manual}\n",
		},
		{
			name:    "same_port",
			service: "  services:\n    other: {protocol: https, port: 7443, target: \"127.0.0.1:3884\", allow_peers: [n-client], resume: manual}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, f := newIngressFixtureWithConfig(t, baseConfig)
				f.setCertificateState("cert_pending")
				req := GateOpenRequest{
					Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3774",
					Protocol: "https", TTL: time.Hour,
				}
				p, err := m.GatePlan(t.Context(), req)
				if err != nil || p.Reason != "" || p.PlanDigest == "" {
					t.Fatalf("gate plan failed: reason=%q err=%v", p.Reason, err)
				}
				op, err := m.OpenHTTPS(t.Context(), req, ingressConsent(p))
				if err != nil {
					t.Fatal("open HTTPS", err)
				}
				checkIngressOperation(t, m, op, "provisioning")
				if len(m.Snapshot().Inbound.ActiveLeases) != 0 || len(f.prepares) != 1 {
					t.Fatalf("unexpected pre-conflict state: leases=%d prepares=%d", len(m.Snapshot().Inbound.ActiveLeases), len(f.prepares))
				}

				// Add a valid conflicting service declaration without changing BaseDigest or approvals.
				writeIngressDeclaration(t, m, baseConfig+tc.service)
				// Let watchIngress observe and cancel the pending temporary HTTPS Gate.
				time.Sleep(1100 * time.Millisecond)
				synctest.Wait()

				// Restore the original ring.yaml before releasing the certificate response.
				writeIngressDeclaration(t, m, baseConfig)
				f.setCertificateState("ready")
				time.Sleep(500 * time.Millisecond)
				synctest.Wait()

				res := checkIngressOperation(t, m, op, "cancelled")
				if res.State != "cancelled" {
					t.Fatalf("operation state = %q, want cancelled", res.State)
				}
				f.mu.Lock()
				cancels := append([]wire.CertificateRequest(nil), f.cancels...)
				f.mu.Unlock()
				if len(cancels) != 1 || cancels[0].OperationID != op.OperationID {
					t.Fatalf("plugin cancels = %+v, want 1 cancel for %s", cancels, op.OperationID)
				}
				if live := m.Snapshot().Inbound.ActiveLeases; len(live) != 0 {
					t.Fatalf("cancelled temporary HTTPS Gate published listener after restore: %+v", live)
				}
			})
		})
	}
}
