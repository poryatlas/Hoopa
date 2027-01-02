package ring

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// This transport can retire a listener independently or delay its observation.
type observedIngressPlugin struct {
	*ingressTestPlugin
	absent, response                          string
	hold                                      chan struct{}
	listBlock                                 *ingressBarrier
	prepareBlock, commitBlock, terminateBlock *ingressBarrier
	ignoreClose                               atomic.Bool
}

func (p *observedIngressPlugin) Close() {
	if !p.ignoreClose.Load() {
		p.ingressTestPlugin.Close()
	}
}

func (p *observedIngressPlugin) observe(absent, response string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.absent, p.response = absent, response
}

func (p *observedIngressPlugin) InboundList(ctx context.Context, generation uint64, req wire.Page) (wire.InboundListResponse, error) {
	page, err := p.ingressTestPlugin.InboundList(ctx, generation, req)
	if err != nil {
		return page, err
	}
	p.mu.Lock()
	mode, hold, block := p.response, p.hold, p.listBlock
	p.hold, p.listBlock = nil, nil
	page.Items = slices.DeleteFunc(page.Items, func(l wire.Gate) bool { return l.LeaseID == p.absent })
	p.mu.Unlock()
	if err := block.wait(ctx); err != nil {
		return wire.InboundListResponse{}, err
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return wire.InboundListResponse{}, ctx.Err()
		}
	}
	switch mode {
	case "missing":
		page.Items = nil
	case "duplicate":
		page.Items = append(page.Items, page.Items[0])
	case "lease_id":
		page.Items[0].LeaseID = wire.NewID()
	case "revision":
		page.Items[0].LeaseRevision++
	case "name":
		page.Items[0].GateName = "other"
	case "port":
		page.Items[0].ListenPort++
	case "target":
		page.Items[0].Target = "127.0.0.1:1"
	case "expiry":
		page.Items[0].ExpiresAtUnixMS++
	case "closed":
		page.Items[0].State = "closed"
	case "partial":
		cursor := "more"
		page.NextCursor = &cursor
	case "timeout":
		<-ctx.Done()
		return wire.InboundListResponse{}, ctx.Err()
	}
	return page, nil
}

func observedIngressFixture(t *testing.T) (*Manager, *observedIngressPlugin, IngressOperation, IngressOperation) {
	t.Helper()
	m, p := newObservedIngressManager(t, ingressFixtureConfig)
	web := enableObservedService(t, m, "web")
	gate := openObservedHTTPS(t, m)
	assertObservedWeb(t, m, "ready", "")
	return m, p, web, gate
}

func newObservedIngressManager(t *testing.T, config string) (*Manager, *observedIngressPlugin) {
	t.Helper()
	initial, _ := newIngressFixtureWithConfig(t, config)
	m, base := restartIngressManager(t, initial)
	p := &observedIngressPlugin{ingressTestPlugin: base}
	p.c.PluginTransport = p
	p.c.kill = func() {
		p.killed.Store(true)
		p.Close()
	}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: m.Snapshot().AuthGeneration}); err != nil {
		t.Fatal(err)
	}
	return m, p
}

func enableObservedService(t *testing.T, m *Manager, name string) IngressOperation {
	t.Helper()
	plan, err := m.ServicePlan(t.Context(), name)
	if err != nil || plan.Reason != "" {
		t.Fatal("service plan", name, plan.Reason, err)
	}
	op, err := m.ChangeService(t.Context(), "enable", name, ingressConsent(plan))
	if err != nil {
		t.Fatal(err)
	}
	return checkIngressOperation(t, m, op, "succeeded")
}

func openObservedHTTPS(t *testing.T, m *Manager) IngressOperation {
	t.Helper()
	req := GateOpenRequest{Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3774", Protocol: "https", TTL: time.Hour,
		Invocation: store.RingSources{AllowPeers: []string{"n-client"}}}
	plan, err := m.GatePlan(t.Context(), req)
	if err != nil || plan.Reason != "" {
		t.Fatal(plan.Reason, err)
	}
	gate, err := m.OpenHTTPS(t.Context(), req, ingressConsent(plan))
	if err != nil {
		t.Fatal(err)
	}
	return checkIngressOperation(t, m, gate, "succeeded")
}

func assertObservedWeb(t *testing.T, m *Manager, listener, reason string) {
	t.Helper()
	rows, err := m.ServiceList(t.Context(), "web")
	if err != nil || len(rows) != 1 || rows[0].Listener != listener || rows[0].Reason != reason {
		t.Fatalf("want %q (%s), got %+v, %v", listener, reason, rows, err)
	}
}

func TestIngressObservationTargetReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, web, gate := observedIngressFixture(t)
		original := webPlan(t, m)
		p.setProof(store.SHA256Hex([]byte("replacement listener")))
		p.observe(web.LeaseID, "")
		assertObservedWeb(t, m, "closed", "listener_closed")
		time.Sleep(8 * time.Second)
		synctest.Wait()
		assertObservedWeb(t, m, "closed", "target_reconfirm_required")
		live := m.Snapshot().Inbound.ActiveLeases
		if len(live) != 1 || live[0].LeaseID != gate.LeaseID || len(p.prepares) != 2 {
			t.Fatal("replacement issued or unrelated gate withdrawn", live)
		}
		p.setProof(original.TargetProof)
		time.Sleep(6 * time.Second)
		synctest.Wait()
		assertObservedWeb(t, m, "ready", "")
		live = m.Snapshot().Inbound.ActiveLeases
		if len(live) != 2 || len(p.prepares) != 3 || !slices.ContainsFunc(live, func(l wire.Lease) bool {
			return l.Kind == "service" && l.LeaseID != web.LeaseID && l.LeaseID == p.prepares[2].LeaseID &&
				l.ServiceRevision == original.ExpectedServiceRevision && l.TargetProof == original.TargetProof
		}) {
			t.Fatal("original listener did not receive a new run", live)
		}
	})
}

func TestIngressObservationIncompleteList(t *testing.T) {
	for _, mode := range []string{"partial", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, web, gate := observedIngressFixture(t)
				before := m.Snapshot()
				p.observe(web.LeaseID, mode)
				assertObservedWeb(t, m, "unknown", "listener_unconfirmed")
				time.Sleep(4 * time.Second)
				synctest.Wait()
				after := m.Snapshot()
				if before.AuthGeneration != after.AuthGeneration || len(after.Inbound.ActiveLeases) != 2 || len(p.prepares) != 2 {
					t.Fatal("inconclusive read changed grants")
				}
				p.observe(gate.LeaseID, "")
				time.Sleep(3 * time.Second)
				synctest.Wait()
				assertObservedWeb(t, m, "ready", "")
				live := m.Snapshot().Inbound.ActiveLeases
				if len(live) != 1 || live[0].LeaseID != web.LeaseID || len(p.prepares) != 2 {
					t.Fatal("retired temporary listener restored or service disturbed", live)
				}
			})
		})
	}
}

func TestIngressObservationDelayedReply(t *testing.T) {
	for _, read := range []string{"status", "reconcile"} {
		t.Run(read, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, web, gate := observedIngressFixture(t)
				hold := make(chan struct{})
				p.mu.Lock()
				p.hold = hold
				if read == "reconcile" {
					p.absent = web.LeaseID
				}
				p.mu.Unlock()
				done := make(chan struct{})
				var rows []ServiceStatus
				var readErr error
				go func() {
					defer close(done)
					if read == "status" {
						rows, readErr = m.ServiceList(t.Context(), "web")
					} else {
						m.syncIngress(t.Context(), p.c)
					}
				}()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("expected delayed observation")
				default:
				}
				if _, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{}); err != nil {
					t.Fatal(err)
				}
				resumed, err := m.ChangeService(t.Context(), "resume", "web", ingressConsent(webPlan(t, m)))
				if err != nil {
					t.Fatal(err)
				}
				checkIngressOperation(t, m, resumed, "succeeded")
				close(hold)
				<-done
				if read == "status" && (readErr != nil || len(rows) != 1 || rows[0].Listener != "unknown" || rows[0].Reason != "listener_unconfirmed") {
					t.Fatal("stale ready reply", rows, readErr)
				}
				live := m.Snapshot().Inbound.ActiveLeases
				if len(live) != 2 || !slices.ContainsFunc(live, func(l wire.Lease) bool { return l.LeaseID == gate.LeaseID }) ||
					!slices.ContainsFunc(live, func(l wire.Lease) bool { return l.LeaseID == resumed.LeaseID }) {
					t.Fatal("old observation withdrew new run", live)
				}
				assertObservedWeb(t, m, "ready", "")
			})
		})
	}
}

// A partial revoke must acknowledge every surviving binding, including
// the independent temporary Gate in this fixture.
func (p *observedIngressPlugin) PolicyRevoke(ctx context.Context, req wire.RevokeRequest) (wire.RevokeResponse, error) {
	if req.Terminate {
		p.mu.Lock()
		b := p.terminateBlock
		p.terminateBlock = nil
		p.mu.Unlock()
		if err := b.wait(ctx); err != nil {
			return wire.RevokeResponse{}, err
		}
	}
	p.mu.Lock()
	p.listeners = slices.DeleteFunc(p.listeners, func(l wire.Lease) bool { return l.LeaseID == p.absent })
	p.mu.Unlock()
	return p.ingressTestPlugin.PolicyRevoke(ctx, req)
}

func (p *observedIngressPlugin) PolicyPrepare(ctx context.Context, req wire.PrepareRequest) (wire.PrepareResponse, error) {
	p.mu.Lock()
	b := p.prepareBlock
	p.prepareBlock = nil
	p.mu.Unlock()
	if err := b.wait(ctx); err != nil {
		return wire.PrepareResponse{}, err
	}
	return p.ingressTestPlugin.PolicyPrepare(ctx, req)
}

func (p *observedIngressPlugin) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	p.mu.Lock()
	b := p.commitBlock
	p.commitBlock = nil
	p.mu.Unlock()
	if err := b.wait(ctx); err != nil {
		return wire.CommitResponse{}, err
	}
	return p.ingressTestPlugin.PolicyCommit(ctx, req)
}
