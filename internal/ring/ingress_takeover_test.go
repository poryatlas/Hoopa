package ring

import (
	"context"
	"errors"
	"io"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type ingressBarrier struct {
	entered chan struct{}
	unblock chan struct{}
	release func()
}

func newIngressBarrier(t *testing.T) *ingressBarrier {
	t.Helper()
	entered, unblock := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	t.Cleanup(release)
	return &ingressBarrier{entered, unblock, release}
}

func (b *ingressBarrier) wait(ctx context.Context) error {
	if b == nil {
		return nil
	}
	close(b.entered)
	select {
	case <-b.unblock:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func holdGatePublication(t *testing.T, g *GateRegistry, reduction bool) *ingressBarrier {
	t.Helper()
	b := newIngressBarrier(t)
	g.mu.Lock()
	publish := g.opts.Publish
	g.opts.Publish = func(ctx context.Context, gen uint64, denied []uint16, leases []wire.Lease) error {
		meta, _ := ctx.Value(gatePublishMetaKey{}).(gatePublishMeta)
		if meta.noGenCAS == reduction {
			g.opts.Publish = publish
			if err := b.wait(ctx); err != nil {
				return err
			}
		}
		return publish(ctx, gen, denied, leases)
	}
	g.mu.Unlock()
	return b
}

func holdServiceFirstWrite(t *testing.T, m *Manager, writeErr error) *ingressBarrier {
	t.Helper()
	b := newIngressBarrier(t)
	m.mu.Lock()
	m.ingress.writeServices = func(root *store.Root, s store.RingServiceState) error {
		if s.Pending == "services" {
			_ = b.wait(context.Background())
			if writeErr != nil {
				return writeErr
			}
		}
		return store.SaveRingServices(root, s)
	}
	m.mu.Unlock()
	return b
}

func onIngressJournalWrite(m *Manager, reason string) <-chan struct{} {
	done := make(chan struct{})
	signal := sync.OnceFunc(func() { close(done) })
	m.mu.Lock()
	write := m.ingress.writeServices
	m.ingress.writeServices = func(root *store.Root, s store.RingServiceState) error {
		err := write(root, s)
		if s.Pending == reason {
			signal()
		}
		return err
	}
	m.mu.Unlock()
	return done
}

func observedPorts(t *testing.T, p *observedIngressPlugin, want ...uint16) {
	t.Helper()
	list, err := p.InboundList(t.Context(), 0, wire.Page{})
	var got []uint16
	for _, l := range list.Items {
		got = append(got, l.ListenPort)
	}
	slices.Sort(got)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("plugin listeners = %v (%v), want %v", got, err, want)
	}
}

func tcpTestGate() GateOpenRequest {
	return GateOpenRequest{Name: "extra", ListenPort: 7444, Target: "127.0.0.1:3775", TTL: time.Hour,
		Invocation: store.RingSources{AllowPeers: []string{"n-client"}}}
}

func pauseTestService(ctx context.Context, m *Manager, name string) error {
	_, err := m.ChangeService(ctx, "pause", name, IngressApproval{})
	return err
}

func asyncIngressAction(action func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- action() }()
	return done
}

func requireIngressWaiting(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("action completed while held: %v", err)
	default:
	}
}

func TestIngressExpansionConcurrentWithdraw(t *testing.T) {
	for _, expansion := range []string{"open", "extend"} {
		for _, withdrawal := range []string{"pause", "close-all"} {
			t.Run(expansion+"/"+withdrawal, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					m, p, web, gate := observedIngressFixture(t)
					g := m.gates
					oldProjection := m.gateProjection.Load()
					gen := oldProjection.AuthGeneration
					pub := holdGatePublication(t, g, false)
					write := holdServiceFirstWrite(t, m, nil)
					expansionDone := asyncIngressAction(func() error {
						if expansion == "extend" {
							ref := GateRef{LeaseID: gate.LeaseID, ExpectedLeaseRevision: new(uint64(1))}
							_, err := m.ExtendGate(t.Context(), wire.NewID(), gen, ref, 90*time.Minute)
							return err
						}
						_, err := m.OpenGate(t.Context(), wire.NewID(), gen, tcpTestGate())
						return err
					})
					<-pub.entered
					observedPorts(t, p, 443, 7443)
					var closed GateCloseResult
					withdrawDone := asyncIngressAction(func() error {
						if withdrawal == "pause" {
							return pauseTestService(t.Context(), m, "web")
						}
						var err error
						closed, err = m.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
						return err
					})
					<-write.entered
					m.mu.Lock()
					writing := m.ingress.revoking && m.ingress.firstWriteDone != nil
					m.mu.Unlock()
					if !writing {
						t.Fatal("withdrawal did not fence the expansion before its first write")
					}
					pub.release()
					if err := <-expansionDone; !errors.Is(err, ErrStopped) {
						t.Fatalf("expansion = %v, want ErrStopped", err)
					}
					write.release()
					if err := <-withdrawDone; err != nil {
						t.Fatal("withdrawal", err)
					}
					var retained []uint16
					if withdrawal == "pause" {
						retained = []uint16{7443}
						if live := g.List(); len(live) != 1 || live[0].LeaseID != gate.LeaseID || live[0].LeaseRevision != 1 {
							t.Fatal("pause changed the temporary Gate", live)
						}
					} else if !slices.Equal(closed.Closed, []string{gate.LeaseID, web.LeaseID}) || closed.RemainingLeases != 0 || closed.Unconfirmed != 0 ||
						!m.retiredLeases[gate.LeaseID] || !m.retiredLeases[web.LeaseID] {
						t.Fatal("wrong close-all result", closed)
					}
					observedPorts(t, p, retained...)
					g.mu.Lock()
					generation := g.opts.Generation
					g.mu.Unlock()
					if generation == 0 || m.gates != g || m.child != p.c {
						t.Fatal("healthy registry or child was discarded")
					}
					bounds, denied := g.opts.Bounds, slices.Clone(g.reserved)
					g.installCommitted(oldProjection)
					if g.opts.Bounds != bounds || !slices.Equal(g.reserved, denied) || g.opts.Generation != generation {
						t.Fatal("stale sync changed registry options")
					}
					stale := withGatePublishMeta(t.Context(), gatePublishMeta{expected: gen})
					if _, err := g.Open(stale, tcpTestGate()); !errors.Is(err, ErrGeneration) {
						t.Fatal("registry accepted stale expansion", err)
					}
					if _, err := g.Extend(stale, GateRef{LeaseID: gate.LeaseID}, time.Hour); !errors.Is(err, ErrGeneration) {
						t.Fatal("registry accepted stale extension", err)
					}
					if _, err := m.OpenGate(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, tcpTestGate()); err != nil {
						t.Fatal("healthy registry could not publish", err)
					}
					observedPorts(t, p, append(retained, 7444)...)
				})
			})
		}
	}
}

func TestIngressWithdrawAttachedRegistryRequiresProof(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reapErr error
		all     bool
	}{
		{name: "confirmed"},
		{name: "unconfirmed", reapErr: ErrUnconfirmed},
		{name: "close-all-confirmed", all: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, web, gate := observedIngressFixture(t)
				g := m.gates
				p.c.reapErr = tc.reapErr
				g.mu.Lock()
				g.opts.Publish = func(context.Context, uint64, []uint16, []wire.Lease) error { return nil }
				g.mu.Unlock()
				observedPorts(t, p, 443, 7443)
				var err error
				if tc.all {
					var res GateCloseResult
					res, err = m.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
					if !slices.Equal(res.Closed, []string{gate.LeaseID, web.LeaseID}) || len(m.retiredLeases) != 0 {
						t.Fatal("close-all result or verified-exit history", res)
					}
				} else {
					err = pauseTestService(t.Context(), m, "web")
				}
				if !errors.Is(err, tc.reapErr) || (!p.c.exited() || !p.killed.Load()) {
					t.Fatal("unproven withdrawal did not force-reap original", err)
				}
				pending := ""
				if tc.reapErr != nil {
					pending = "services"
					if !m.Snapshot().Lockdown.Active {
						t.Fatal("unconfirmed exit did not fail closed")
					}
				} else {
					observedPorts(t, p)
				}
				requireIngressJournal(t, m, pending, false, "web")
			})
		})
	}
	t.Run("clock-failed-after-commit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, p, _, _ := observedIngressFixture(t)
			g := m.gates
			g.mu.Lock()
			publish := g.opts.Publish
			g.opts.Publish = func(ctx context.Context, gen uint64, denied []uint16, leases []wire.Lease) error {
				if err := publish(ctx, gen, denied, leases); err != nil {
					return err
				}
				g.clock.mu.Lock()
				g.clock.blocked = ErrClockUntrusted
				g.clock.mu.Unlock()
				return nil
			}
			g.mu.Unlock()
			if _, err := m.OpenGate(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, tcpTestGate()); !errors.Is(err, ErrClockUntrusted) {
				t.Fatal("untrusted post-commit clock", err)
			}
			if m.gates != nil || !p.c.exited() || !p.killed.Load() {
				t.Fatal("post-commit clock error left the registry attached")
			}
			observedPorts(t, p)
		})
	})
}

func twoObservedIngressServices(t *testing.T, outbound bool) (*Manager, *observedIngressPlugin, IngressOperation, IngressOperation) {
	t.Helper()
	return observedIngressServicesWithCapabilities(t, outbound, false)
}

type observedRelayIngressPlugin struct{ *observedIngressPlugin }

func (p *observedRelayIngressPlugin) PolicyRevoke(ctx context.Context, req wire.RevokeRequest) (wire.RevokeResponse, error) {
	ack, err := p.observedIngressPlugin.PolicyRevoke(ctx, req)
	if req.Keep.Relay {
		p.mu.Lock()
		ack.Bindings.RelayUDPPort = p.prepared.Relay.UDPPort
		p.mu.Unlock()
	} else {
		ack.RelayRevocation = relayProof()
	}
	return ack, err
}

func (p *observedRelayIngressPlugin) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	ack, err := p.observedIngressPlugin.PolicyCommit(ctx, req)
	p.mu.Lock()
	ack.Bindings.RelayUDPPort = p.prepared.Relay.UDPPort
	p.mu.Unlock()
	return ack, err
}

func observedIngressServicesWithCapabilities(t *testing.T, outbound, relay bool) (*Manager, *observedIngressPlugin, IngressOperation, IngressOperation) {
	t.Helper()
	config := ingressFixtureConfig + `    api: {protocol: https, port: 8443, target: "127.0.0.1:3883", allow_peers: [n-client], resume: when-authorized}
outbound: {allowed_peers: [n-client]}
`
	if relay {
		config += "relay: {port: 3478}\n"
	}
	initial, _ := newIngressFixtureWithConfig(t, config)
	m, base := restartIngressManager(t, initial)
	p := &observedIngressPlugin{ingressTestPlugin: base}
	p.c.PluginTransport = p
	if relay {
		m.sleepMonitor = &relayMonitor{}
		p.c.PluginTransport = &observedRelayIngressPlugin{p}
	}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: m.Snapshot().AuthGeneration}); err != nil {
		t.Fatal(err)
	}
	if outbound {
		if err := m.SetCapability(t.Context(), "outbound", true, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if relay {
		if err := m.EnableRelay(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	enable := func(name string) IngressOperation {
		plan, err := m.ServicePlan(t.Context(), name)
		if err != nil || plan.Reason != "" {
			t.Fatal("plan", name, plan.Reason, err)
		}
		op, err := m.ChangeService(t.Context(), "enable", name, ingressConsent(plan))
		if err != nil {
			t.Fatal("enable", name, err)
		}
		return checkIngressOperation(t, m, op, "succeeded")
	}
	a, b := enable("web"), enable("api")
	observedPorts(t, p, 443, 8443)
	return m, p, a, b
}

func requireIngressJournal(t *testing.T, m *Manager, pending string, tombstoned bool, names ...string) store.RingServiceState {
	t.Helper()
	s, err := store.LoadRingServices(m.root)
	m.mu.Lock()
	inMemory, fault := m.ingress.disk, m.ingress.fault
	m.mu.Unlock()
	if err != nil || !reflect.DeepEqual(s, inMemory) || fault || s.Pending != pending {
		t.Fatalf("journal = %+v (%v), memory = %+v, fault = %v, want pending %q", s, err, inMemory, fault, pending)
	}
	for _, name := range names {
		a := s.Approvals[name]
		if a.Revision == 0 || a.Paused == tombstoned || (a.ID == "") != tombstoned {
			t.Fatalf("unexpected approval for %s: %+v", name, a)
		}
	}
	return s
}

func releaseIngressFirstWrite(t *testing.T, m *Manager, write *ingressBarrier) {
	t.Helper()
	<-write.entered
	m.mu.Lock()
	written := m.ingress.firstWriteDone
	m.mu.Unlock()
	if written == nil {
		t.Fatal("service journal write was not registered")
	}
	write.release()
	<-written
	requireIngressJournal(t, m, "services", false, "web")
}

func requireCommittedIngressLeases(t *testing.T, m *Manager, want ...string) {
	t.Helper()
	s := m.Snapshot()
	var ids []string
	for _, l := range s.Inbound.ActiveLeases {
		ids = append(ids, l.LeaseID)
	}
	hash, err := wire.PolicyDigest(s.Policy)
	if !slices.Equal(ids, want) || err != nil || hash != s.PolicyHash {
		t.Fatalf("committed leases = %v, want %v, policy hash matches = %v (%v)", ids, want, hash == s.PolicyHash, err)
	}
}

func TestIngressPauseConcurrentCapabilityReduction(t *testing.T) {
	for _, name := range []string{"outbound", "relay"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, web, api := observedIngressServicesWithCapabilities(t, true, name == "relay")
				g := m.gates
				pub := newIngressBarrier(t)
				defer pub.release()
				g.mu.Lock()
				publish := g.opts.Publish
				g.opts.Publish = func(ctx context.Context, _ uint64, _ []uint16, _ []wire.Lease) error {
					g.opts.Publish = publish
					if err := pub.wait(ctx); err != nil {
						return err
					}
					// The capability reduction owns listener removal in this test.
					return ErrStopped
				}
				g.mu.Unlock()
				write := holdServiceFirstWrite(t, m, nil)
				defer write.release()
				pause := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
				<-pub.entered
				releaseIngressFirstWrite(t, m, write)

				// Observe the committed policy while its registry sync waits on
				// the withdrawal callback. The callback itself cannot update live.
				committed := make(chan struct{})
				notify := sync.OnceFunc(func() { close(committed) })
				m.mu.Lock()
				m.portReservations = func() PortReservationInput {
					notify()
					return PortReservationInput{}
				}
				m.mu.Unlock()
				reduced := asyncIngressAction(func() error {
					if name == "relay" {
						_, err := m.DisableRelay(t.Context(), wire.NewID())
						return err
					}
					return m.SetCapability(t.Context(), name, false, 0)
				})
				select {
				case <-committed:
				case err := <-reduced:
					t.Fatalf("%s returned before committing: %v", name, err)
				}
				requireCommittedIngressLeases(t, m, api.LeaseID)
				s := m.Snapshot()
				if *capability(&s.Effective, name) || !s.Effective.Inbound || p.c.exited() {
					t.Fatal("wrong surviving capabilities", s.Effective)
				}
				durable, err := m.disk.Snapshot()
				if err != nil || name == "outbound" && !durable.PerCapabilityStops.Outbound.Active ||
					name == "relay" && !durable.PerCapabilityStops.Relay.Active {
					t.Fatal("capability stop was not durable", durable.PerCapabilityStops, err)
				}
				observedPorts(t, p, 8443)
				requireIngressWaiting(t, pause)
				pub.release()
				if err := <-reduced; err != nil {
					t.Fatal("capability reduction", err)
				}
				if live := g.List(); len(live) != 1 || live[0].LeaseID != api.LeaseID {
					t.Fatal("registry diverged from the committed leases", live)
				}
				g.mu.Lock()
				retired := g.retired[web.LeaseID]
				g.mu.Unlock()
				if !retired {
					t.Fatal("paused lease was not retired")
				}
				if err := <-pause; err != nil {
					t.Fatal("pause", err)
				}
				requireIngressJournal(t, m, "", false, "web")
			})
		})
	}
}

func TestIngressPauseConcurrentSingleGateClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, web, gate := observedIngressFixture(t)
		g := m.gates
		gen := m.Snapshot().AuthGeneration
		pub := holdGatePublication(t, g, true)
		defer pub.release()
		var result GateCloseResult
		closed := asyncIngressAction(func() error {
			var err error
			result, err = m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: gate.LeaseID}, false)
			return err
		})
		<-pub.entered
		write := holdServiceFirstWrite(t, m, nil)
		defer write.release()
		pause := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
		releaseIngressFirstWrite(t, m, write)
		pub.release()

		if err := <-closed; err != nil || !slices.Equal(result.Closed, []string{gate.LeaseID}) ||
			result.RemainingLeases != 0 || result.Unconfirmed != 0 {
			t.Fatal("single Gate close", result, err)
		}
		if err := <-pause; err != nil {
			t.Fatal("pause", err)
		}
		if got := m.Snapshot().AuthGeneration; got != gen+1 {
			t.Fatalf("Gate close and pause committed %d generations, want 1", got-gen)
		}
		requireCommittedIngressLeases(t, m)
		if live := g.List(); len(live) != 0 {
			t.Fatal("registry retained revoked leases", live)
		}
		g.mu.Lock()
		retired := g.retired[web.LeaseID] && g.retired[gate.LeaseID]
		g.mu.Unlock()
		if !retired || p.c.exited() {
			t.Fatal("close did not retire both leases on the original child")
		}
		observedPorts(t, p)
		requireIngressJournal(t, m, "", false, "web")
	})
}

func scopedIngressStop(ctx context.Context, m *Manager, scope string) error {
	switch scope {
	case "manual":
		_, err := m.Down(ctx, wire.NewID())
		return err
	case "lockdown":
		_, err := m.Lockdown(ctx, wire.NewID())
		return err
	case "logout":
		_, err := m.Logout(ctx, wire.NewID())
		return err
	default:
		return m.SetCapability(ctx, "inbound", false, 0)
	}
}

func TestIngressScopedStopOvertakesPause(t *testing.T) {
	for _, scope := range []string{"manual", "lockdown", "logout", "inbound"} {
		t.Run(scope, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, _, _ := twoObservedIngressServices(t, false)
				binding := m.Snapshot().Binding
				pub := holdGatePublication(t, m.gates, true)
				pause := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
				<-pub.entered
				synctest.Wait()
				requireIngressJournal(t, m, "services", false, "web")
				if err := scopedIngressStop(t.Context(), m, scope); err != nil {
					t.Fatal("upper stop", err)
				}
				requireIngressWaiting(t, pause)
				assertIngressStopBarrier(t, m, scope)
				observedPorts(t, p)
				want := requireIngressJournal(t, m, "", scope == "logout", "web", "api")
				pub.release()
				if err := <-pause; err != nil {
					t.Fatal("pause", err)
				}
				if got := requireIngressJournal(t, m, "", scope == "logout", "web", "api"); !reflect.DeepEqual(want, got) {
					t.Fatal("former owner changed the completed journal")
				}
				next, replay := restartIngressManager(t, m)
				if scope == "lockdown" {
					if err := next.Unlock(wire.NewID(), next.Snapshot().AuthGeneration); err != nil {
						t.Fatal("unlock", err)
					}
				}
				if scope == "logout" {
					if next.Snapshot().Binding.Valid() {
						t.Fatal("logout kept its binding")
					}
					if err := next.disk.BindTailnet(binding); err != nil {
						t.Fatal("re-enroll synthetic identity", err)
					}
				}
				if err := next.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: next.Snapshot().AuthGeneration}); err != nil {
					t.Fatal("up after restart", err)
				}
				time.Sleep(7 * time.Second)
				synctest.Wait()
				if !next.Snapshot().Effective.Inbound || len(replay.prepares) != 0 || len(next.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("an approval revived after restart")
				}
				requireIngressJournal(t, next, "", scope == "logout", "web", "api")
			})
		})
	}
	t.Run("promotes-even-when-all-approvals-are-paused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, p, web, api := twoObservedIngressServices(t, false)
			pub := holdGatePublication(t, m.gates, true)
			var closed GateCloseResult
			closeAll := asyncIngressAction(func() error {
				var err error
				closed, err = m.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
				return err
			})
			<-pub.entered
			synctest.Wait()
			paused := requireIngressJournal(t, m, "services", false, "web", "api")
			terminate := newIngressBarrier(t)
			p.mu.Lock()
			p.terminateBlock = terminate
			p.mu.Unlock()
			persisted := onIngressJournalWrite(m, "manual")
			global := asyncIngressAction(func() error { return scopedIngressStop(t.Context(), m, "manual") })
			<-terminate.entered
			<-persisted
			promoted := requireIngressJournal(t, m, "manual", false, "web", "api")
			if promoted.Revision != paused.Revision || !reflect.DeepEqual(promoted.Approvals, paused.Approvals) {
				t.Fatal("promotion revised already paused approvals")
			}
			terminate.release()
			if err := <-global; err != nil {
				t.Fatal("down", err)
			}
			pub.release()
			if err := <-closeAll; err != nil || !slices.Equal(closed.Closed, []string{api.LeaseID, web.LeaseID}) {
				t.Fatal("close-all after promotion", closed, err)
			}
			requireIngressJournal(t, m, "", false, "web", "api")
		})
	})
}

type ingressStreamEnd struct {
	closed chan struct{}
	close  func()
}

func newIngressStreamEnd() *ingressStreamEnd {
	ch := make(chan struct{})
	return &ingressStreamEnd{ch, sync.OnceFunc(func() { close(ch) })}
}

func (e *ingressStreamEnd) Close() error {
	e.close()
	return nil
}

func TestIngressBidirectionalStopOvertakesPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, _, _ := twoObservedIngressServices(t, true)
		before := m.Snapshot()
		local, remote := newIngressStreamEnd(), newIngressStreamEnd()
		s, streamCtx, err := m.BeginStream(t.Context(), "n-client", local)
		if err != nil {
			t.Fatal("begin stream", err)
		}
		defer s.Close()
		if err := s.Attach(remote); err != nil {
			t.Fatal("attach", err)
		}
		pub := holdGatePublication(t, m.gates, true)
		pause := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
		<-pub.entered
		synctest.Wait()
		requireIngressJournal(t, m, "services", false, "web")
		if err := scopedIngressStop(t.Context(), m, "inbound"); err != nil {
			t.Fatal("inbound off", err)
		}
		requireIngressWaiting(t, pause)
		pub.release()
		if err := <-pause; err != nil {
			t.Fatal("pause", err)
		}
		after := m.Snapshot()
		if after.Effective != (wire.Capabilities{Outbound: true}) || m.child != p.c || p.c.exited() ||
			!reflect.DeepEqual(before.Outbound, after.Outbound) || !s.Check() || streamCtx.Err() != nil {
			t.Fatal("inbound stop disrupted the surviving outbound grant or stream")
		}
		select {
		case <-local.closed:
			t.Fatal("local stream end was closed")
		case <-remote.closed:
			t.Fatal("remote stream end was closed")
		default:
		}
		disk, err := m.disk.Snapshot()
		if err != nil || !disk.PerCapabilityStops.Inbound.Active {
			t.Fatal("inbound stop not durable", disk.PerCapabilityStops, err)
		}
		observedPorts(t, p)
		requireIngressJournal(t, m, "", false, "web", "api")
		if err := m.SetCapability(t.Context(), "inbound", true, time.Hour); err != nil {
			t.Fatal("inbound on", err)
		}
		time.Sleep(7 * time.Second)
		synctest.Wait()
		observedPorts(t, p)
		requireIngressJournal(t, m, "", false, "web", "api")
	})
}

func TestIngressPauseDuringInboundStop(t *testing.T) {
	for _, phase := range []string{"prepare", "commit"} {
		for _, scope := range []string{"", "manual", "lockdown", "logout"} {
			name := phase + "/keep-outbound"
			if scope != "" {
				name = phase + "/" + scope
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					m, p, web, api := twoObservedIngressServices(t, true)
					var priorTombstone store.RingApproval
					names, ids := []string{"web", "api"}, []string{api.LeaseID, web.LeaseID}
					if phase == "prepare" && scope == "logout" {
						if _, err := m.ChangeService(t.Context(), "disable", "api", IngressApproval{}); err != nil {
							t.Fatal("disable api", err)
						}
						priorTombstone = requireIngressJournal(t, m, "", true, "api").Approvals["api"]
						names, ids = []string{"web"}, []string{web.LeaseID}
					}
					before := m.Snapshot()
					block := newIngressBarrier(t)
					p.mu.Lock()
					if phase == "prepare" {
						p.prepareBlock = block
					} else {
						p.commitBlock = block
					}
					p.mu.Unlock()
					inbound := asyncIngressAction(func() error { return scopedIngressStop(t.Context(), m, "inbound") })
					<-block.entered
					durable, err := m.disk.Snapshot()
					if err != nil || !durable.PerCapabilityStops.Inbound.Active {
						t.Fatal("inbound stop was not durable before publication", durable, err)
					}
					p.mu.Lock()
					remote := p.effective
					p.mu.Unlock()
					if remote != (wire.Capabilities{Outbound: true}) {
						t.Fatal("inbound revoke did not leave just outbound", remote)
					}
					initial := requireIngressJournal(t, m, "", false, names...)

					pause := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
					synctest.Wait()
					var closed GateCloseResult
					closeAll := asyncIngressAction(func() error {
						var err error
						closed, err = m.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
						return err
					})
					synctest.Wait()
					requireIngressWaiting(t, inbound)
					requireIngressWaiting(t, pause)
					requireIngressWaiting(t, closeAll)
					if got := requireIngressJournal(t, m, "", false, names...); !reflect.DeepEqual(initial, got) {
						t.Fatal("withdrawal changed the completed inbound journal")
					}

					if scope == "" {
						block.release()
						if err := <-inbound; err != nil {
							t.Fatal("healthy inbound stop was cancelled", err)
						}
						after := m.Snapshot()
						if m.child != p.c || p.c.exited() || after.Effective != (wire.Capabilities{Outbound: true}) ||
							!reflect.DeepEqual(after.Outbound, before.Outbound) {
							t.Fatal("healthy outbound authority was interrupted")
						}
					} else {
						terminate := newIngressBarrier(t)
						p.mu.Lock()
						p.terminateBlock = terminate
						p.mu.Unlock()
						var persisted <-chan struct{}
						if scope == "logout" {
							persisted = onIngressJournalWrite(m, scope)
						}
						global := asyncIngressAction(func() error { return scopedIngressStop(t.Context(), m, scope) })
						<-terminate.entered
						if persisted != nil {
							<-persisted
							promoted := requireIngressJournal(t, m, scope, true, names...)
							if priorTombstone.Revision != 0 && promoted.Approvals["api"] != priorTombstone {
								t.Fatal("takeover changed a prior tombstone")
							}
						}
						requireIngressWaiting(t, global)
						requireIngressWaiting(t, pause)
						requireIngressWaiting(t, closeAll)
						terminate.release()
						if err := <-global; err != nil {
							t.Fatal("global stop", err)
						}
						durable, err := m.disk.Snapshot()
						if err != nil || !durable.PerCapabilityStops.Inbound.Active ||
							durable.ManualStop.Active != (scope != "lockdown") ||
							durable.Lockdown.Active != (scope == "lockdown") {
							t.Fatal("enclosing stop did not preserve both barriers", durable, err)
						}
						if err := <-inbound; err != nil && !errors.Is(err, ErrStopped) && !errors.Is(err, ErrGeneration) && !errors.Is(err, ErrLockdown) {
							t.Fatal("unexpected preempted inbound stop result", err)
						}
						block.release()
						if !p.c.exited() {
							t.Fatal("global stop did not terminate the original child")
						}
					}
					if err := <-pause; err != nil {
						t.Fatal("pause", err)
					}
					if err := <-closeAll; err != nil || closed.Unconfirmed != 0 || closed.RemainingLeases != 0 || !slices.Equal(closed.Closed, ids) {
						t.Fatal("close-all after concurrent revocation", closed, err)
					}
					journal := requireIngressJournal(t, m, "", scope == "logout", "web", "api")
					if priorTombstone.Revision != 0 && journal.Approvals["api"] != priorTombstone {
						t.Fatal("a later withdrawal changed the tombstone")
					}
					observedPorts(t, p)
				})
			})
		}
	}
	t.Run("first-write-failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, p, _, _ := twoObservedIngressServices(t, true)
			pub := holdGatePublication(t, m.gates, true)
			write := holdServiceFirstWrite(t, m, io.ErrShortWrite)
			pause := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
			<-write.entered
			<-pub.entered
			inbound := asyncIngressAction(func() error { return scopedIngressStop(t.Context(), m, "inbound") })
			synctest.Wait()
			requireIngressWaiting(t, inbound)
			p.mu.Lock()
			fenced := p.effective == (wire.Capabilities{Outbound: true})
			p.mu.Unlock()
			m.mu.Lock()
			waiting := m.ingress.enclosingStopDone != nil && m.ingress.firstWriteDone != nil
			m.mu.Unlock()
			if !waiting || !fenced {
				t.Fatal("inbound stop waited for the journal before fencing")
			}
			write.release()
			if err := <-inbound; !errors.Is(err, ErrServicePersistence) {
				t.Fatal("inbound stop accepted a failed first write", err)
			}
			pub.release()
			if err := <-pause; !errors.Is(err, ErrServicePersistence) {
				t.Fatal("pause accepted a failed first write", err)
			}
			m.mu.Lock()
			fault, lockdown, registry := m.ingress.fault, m.state.Lockdown.Active, m.gates
			m.mu.Unlock()
			if !fault || !lockdown || !p.c.exited() || registry != nil {
				t.Fatal("a journal failure failed to isolate the original child")
			}
			observedPorts(t, p)
		})
	})
}

type failingIngressStopPlugin struct {
	*observedIngressPlugin
	fail      string
	delayExit bool
}

func (p *failingIngressStopPlugin) PolicyPrepare(ctx context.Context, r wire.PrepareRequest) (wire.PrepareResponse, error) {
	if p.fail == "prepare" {
		return wire.PrepareResponse{}, io.ErrUnexpectedEOF
	}
	return p.observedIngressPlugin.PolicyPrepare(ctx, r)
}

func (p *failingIngressStopPlugin) PolicyCommit(ctx context.Context, r wire.CommitRequest) (wire.CommitResponse, error) {
	if p.fail == "commit" {
		return wire.CommitResponse{}, io.ErrUnexpectedEOF
	}
	return p.observedIngressPlugin.PolicyCommit(ctx, r)
}

func (p *failingIngressStopPlugin) PolicyRevoke(ctx context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	if p.fail == "revoke" {
		return wire.RevokeResponse{}, io.ErrUnexpectedEOF
	}
	return p.observedIngressPlugin.PolicyRevoke(ctx, r)
}

func (p *failingIngressStopPlugin) Shutdown(ctx context.Context, g uint64, r wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	if p.fail == "shutdown" {
		return wire.ShutdownResponse{}, io.ErrUnexpectedEOF
	}
	return p.observedIngressPlugin.Shutdown(ctx, g, r)
}

func (p *failingIngressStopPlugin) Logout(context.Context, uint64, wire.LogoutRequest) (wire.LogoutResponse, error) {
	return wire.LogoutResponse{}, io.ErrUnexpectedEOF
}

func (p *failingIngressStopPlugin) Close() {
	if !p.delayExit {
		p.observedIngressPlugin.Close()
	}
}

func outboundOnlyForTest(ctx context.Context, m *Manager) error {
	return m.SetMode(ctx, ModeRequest{ID: wire.NewID(), Mode: "outbound-only", For: time.Hour, Expected: m.Snapshot().AuthGeneration})
}

func requireIngressStopUsable(t *testing.T, m *Manager) {
	t.Helper()
	if plan, err := m.ServicePlan(t.Context(), "web"); err != nil || plan.Reason == "persistence_unconfirmed" {
		t.Fatal("service plan", plan.Reason, err)
	}
	if _, err := m.withdrawServices(t.Context(), allApprovals, false, true); err != nil {
		t.Fatal("withdraw services", err)
	}
	if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
		t.Fatal("down", err)
	}
	if _, err := m.Lockdown(t.Context(), wire.NewID()); err != nil {
		t.Fatal("lockdown", err)
	}
}

func TestIngressInboundStopSurvivesOutboundFailure(t *testing.T) {
	for _, phase := range []string{"prepare", "commit"} {
		for _, action := range []string{"inbound", "outbound-only"} {
			t.Run(action+"/"+phase, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					m, p, _, _ := twoObservedIngressServices(t, true)
					synctest.Wait()
					p.c.PluginTransport = &failingIngressStopPlugin{observedIngressPlugin: p, fail: phase}
					stop := outboundOnlyForTest
					if action == "inbound" {
						stop = func(ctx context.Context, m *Manager) error { return scopedIngressStop(ctx, m, "inbound") }
					}
					if err := stop(t.Context(), m); !errors.Is(err, ErrUnconfirmed) || !p.c.exited() {
						t.Fatal("replacement failure did not abort the child", err)
					}
					durable, err := m.disk.Snapshot()
					if err != nil || !durable.PerCapabilityStops.Inbound.Active {
						t.Fatal("replacement lost the durable inbound stop", durable, err)
					}
					requireIngressJournal(t, m, "", false, "web", "api")
					requireIngressStopUsable(t, m)
				})
			})
		}
	}
}

func TestIngressInboundStopSurvivesScopelessPreemption(t *testing.T) {
	for _, phase := range []string{"prepare", "commit"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, _, _ := twoObservedIngressServices(t, true)
				block := newIngressBarrier(t)
				p.mu.Lock()
				if phase == "prepare" {
					p.prepareBlock = block
				} else {
					p.commitBlock = block
				}
				p.mu.Unlock()
				outbound := asyncIngressAction(func() error { return outboundOnlyForTest(t.Context(), m) })
				<-block.entered
				if err := m.SetCapability(t.Context(), "outbound", false, 0); err != nil {
					t.Fatal("disable last capability", err)
				}
				if err := <-outbound; !errors.Is(err, ErrGeneration) || !p.c.exited() {
					t.Fatal("replacement was not preempted by outbound off", err)
				}
				requireIngressJournal(t, m, "", false, "web", "api")
				requireIngressStopUsable(t, m)
			})
		})
	}
}

func TestIngressStopFailureAfterDurableBarrier(t *testing.T) {
	for _, tc := range []struct{ scope, fail string }{
		{"inbound", "revoke"}, {"manual", "revoke"}, {"manual", "shutdown"}, {"logout", "logout"},
	} {
		t.Run(tc.scope+"/"+tc.fail, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, _, _ := twoObservedIngressServices(t, true)
				binding := m.Snapshot().Binding
				synctest.Wait()
				p.c.PluginTransport = &failingIngressStopPlugin{observedIngressPlugin: p, fail: tc.fail}
				want := ErrUnconfirmed
				if tc.scope == "logout" {
					want = ErrLogout
				}
				if err := scopedIngressStop(t.Context(), m, tc.scope); !errors.Is(err, want) || !p.c.exited() {
					t.Fatal("failure did not confirm local exit", err)
				}
				if m.Snapshot().Binding != binding {
					t.Fatal("unconfirmed logout cleared the binding")
				}
				durable, err := m.disk.Snapshot()
				if err != nil || durable.PerCapabilityStops.Inbound.Active != (tc.scope == "inbound") ||
					durable.ManualStop.Active != (tc.scope == "manual" || tc.scope == "logout") {
					t.Fatal("failure lost the durable stop", durable, err)
				}
				requireIngressJournal(t, m, "", tc.scope == "logout", "web", "api")
				requireIngressStopUsable(t, m)
			})
		})
	}
}

func TestIngressLockdownTakesOverUnconfirmedStop(t *testing.T) {
	for _, scope := range []string{"inbound", "manual"} {
		for _, exit := range []string{"timeout", "reap-error"} {
			t.Run(scope+"/"+exit, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					m, p, _, _ := twoObservedIngressServices(t, true)
					synctest.Wait()
					delayExit := exit == "timeout"
					p.c.PluginTransport = &failingIngressStopPlugin{observedIngressPlugin: p, fail: "revoke", delayExit: delayExit}
					if delayExit {
						p.c.kill = func() {}
					} else {
						p.c.reapErr = io.ErrUnexpectedEOF
					}
					if err := scopedIngressStop(t.Context(), m, scope); !errors.Is(err, ErrUnconfirmed) {
						t.Fatal("unproven initial stop", err)
					}
					prior := requireIngressJournal(t, m, scope, false, "web", "api")

					written := onIngressJournalWrite(m, "lockdown")
					lockdown := asyncIngressAction(func() error { return scopedIngressStop(t.Context(), m, "lockdown") })
					synctest.Wait()
					select {
					case <-written:
					default:
						t.Fatal("lockdown did not take over the journal")
					}
					promoted := requireIngressJournal(t, m, "lockdown", false, "web", "api")
					durable, err := m.disk.Snapshot()
					if err != nil || !durable.Lockdown.Active || durable.ManualStop.Active != (scope == "manual") ||
						durable.PerCapabilityStops.Inbound.Active != (scope == "inbound") ||
						promoted.Revision != prior.Revision || !reflect.DeepEqual(promoted.Approvals, prior.Approvals) {
						t.Fatal("promotion lost durable protections", durable, promoted, err)
					}
					if !delayExit {
						if err := <-lockdown; err != ErrUnconfirmed {
							t.Fatal("lockdown did not report the remaining reap error", err)
						}
						return
					}
					requireIngressWaiting(t, lockdown)
					p.Close()
					if err := <-lockdown; err != nil {
						t.Fatal("lockdown after verified exit", err)
					}
					requireIngressJournal(t, m, "", false, "web", "api")
				})
			})
		}
	}
}
