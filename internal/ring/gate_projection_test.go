package ring

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

func openProjectionGate(t *testing.T, m *Manager, port uint16) RingInboundLease {
	t.Helper()
	req := tcpTestGate()
	req.Name, req.ListenPort = fmt.Sprintf("gate-%d", port), port
	l, err := m.OpenGate(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, req)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func projectionPlan(m *Manager) lifecyclePolicy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return *m.active
}

func holdProjectionInstall(t *testing.T, m *Manager) *ingressBarrier {
	t.Helper()
	b := newIngressBarrier(t)
	m.mu.Lock()
	var held atomic.Bool
	m.beforeGateInstall = func(*gateProjection) {
		if held.CompareAndSwap(false, true) {
			_ = b.wait(t.Context())
		}
	}
	m.mu.Unlock()
	return b
}

func holdConfigDecision(t *testing.T, m *Manager) *ingressBarrier {
	t.Helper()
	b := newIngressBarrier(t)
	m.mu.Lock()
	m.afterConfigDecision = func() { _ = b.wait(t.Context()) }
	m.mu.Unlock()
	return b
}

func requireProjectionInventory(t *testing.T, m *Manager, p *observedIngressPlugin, ids ...string) {
	t.Helper()
	s := m.Snapshot()
	proj := m.gateProjection.Load()
	inventory, err := p.InboundList(t.Context(), s.AuthGeneration, wire.Page{})
	if err != nil || p.c.exited() || p.killed.Load() || s.Phase != "ready" ||
		proj.AuthGeneration != s.AuthGeneration || proj.InstanceID != s.InstanceID {
		t.Fatal("plugin or projection no longer current", s.Phase, s.AuthGeneration, proj.AuthGeneration, err)
	}
	rows := proj.Registry.List()
	if len(rows) != len(ids) || len(proj.Leases) != len(ids) ||
		len(s.Inbound.ActiveLeases) != len(ids) || len(inventory.Items) != len(ids) {
		t.Fatalf("lease counts manager=%d projection=%d registry=%d plugin=%d want=%d",
			len(s.Inbound.ActiveLeases), len(proj.Leases), len(rows), len(inventory.Items), len(ids))
	}
	for _, id := range ids {
		i := slices.IndexFunc(s.Inbound.ActiveLeases, func(l wire.Lease) bool { return l.LeaseID == id })
		if i < 0 {
			t.Fatal("missing manager lease", id)
		}
		l := s.Inbound.ActiveLeases[i]
		if !slices.ContainsFunc(rows, func(row RingInboundLease) bool {
			return row.LeaseID == id && row.LeaseRevision == l.LeaseRevision && row.LeaseGeneration == s.AuthGeneration
		}) || !slices.ContainsFunc(inventory.Items, func(item wire.Gate) bool {
			return item.LeaseID == id && item.LeaseRevision == l.LeaseRevision && item.ExpiresAtUnixMS == l.NotAfterUnixMS
		}) {
			t.Fatal("registry or plugin does not match manager lease", id, l.LeaseRevision)
		}
	}
}

func assertCommittedProjectionIDs(t *testing.T, m *Manager, ids ...string) {
	t.Helper()
	slices.Sort(ids)
	requireCommittedIngressLeases(t, m, ids...)
}

func TestConfigPartialGateRetirementConcurrentPublish(t *testing.T) {
	for _, operation := range []string{"open", "extend", "rotate", "close"} {
		t.Run(operation, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, web, removed := observedIngressFixture(t)
				keep := openProjectionGate(t, m, 7445)
				b := holdProjectionInstall(t, m)
				defer b.release()
				cfg := projectionPlan(m).config
				done := asyncIngressAction(func() error {
					return m.ReconcileAppliedConfig(t.Context(), cfg, []uint16{7443})
				})
				<-b.entered
				s := m.Snapshot()
				ids := []string{web.LeaseID, keep.LeaseID}
				switch operation {
				case "open":
					req := tcpTestGate()
					req.Name, req.ListenPort = "candidate", 7446
					if _, err := m.OpenGate(t.Context(), wire.NewID(), s.AuthGeneration, req); !errors.Is(err, ErrGeneration) {
						t.Fatal("open crossed the publication fence", err)
					}
				case "extend":
					ref := GateRef{LeaseID: keep.LeaseID, ExpectedLeaseRevision: &keep.LeaseRevision}
					if _, err := m.ExtendGate(t.Context(), wire.NewID(), s.AuthGeneration, ref, 90*time.Minute); !errors.Is(err, ErrGeneration) {
						t.Fatal("extend crossed the publication fence", err)
					}
				case "rotate":
					if err := m.rollIngress(t.Context(), s.AuthGeneration, projectionPlan(m), s.Policy, true); !errors.Is(err, ErrGeneration) {
						t.Fatal("rotate crossed the publication fence", err)
					}
				case "close":
					res, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: keep.LeaseID}, false)
					if err != nil || !slices.Equal(res.Closed, []string{keep.LeaseID}) {
						t.Fatal("close", res, err)
					}
					ids = ids[:1]
				}
				requireProjectionInventory(t, m, p, ids...)
				b.release()
				if err := <-done; err != nil {
					t.Fatal("config reconcile", err)
				}
				requireProjectionInventory(t, m, p, ids...)
				if !m.retiredLeases[removed.LeaseID] {
					t.Fatal("removed Gate is missing from instance history")
				}
			})
		})
	}
}

func TestGateRebaseInstallsCommittedSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, keep, removeA := observedIngressFixture(t)
		removeC := openProjectionGate(t, m, 7445)
		decision, installation := holdConfigDecision(t, m), holdProjectionInstall(t, m)
		defer decision.release()
		defer installation.release()
		cfg := projectionPlan(m).config
		reconcile := asyncIngressAction(func() error {
			return m.ReconcileAppliedConfig(t.Context(), cfg, []uint16{7443})
		})
		<-decision.entered
		closePub := holdGatePublication(t, m.gates, true)
		defer closePub.release()
		closed := asyncIngressAction(func() error {
			res, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: removeC.LeaseID}, false)
			if err == nil && !slices.Equal(res.Closed, []string{removeC.LeaseID}) {
				return fmt.Errorf("close result: %+v", res)
			}
			return err
		})
		<-closePub.entered
		decision.release()
		<-installation.entered
		assertCommittedProjectionIDs(t, m, keep.LeaseID, removeC.LeaseID)
		closePub.release()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		installation.release()
		if err := <-reconcile; err != nil {
			t.Fatal(err)
		}
		requireProjectionInventory(t, m, p, keep.LeaseID)
		if !m.retiredLeases[removeA.LeaseID] || !m.retiredLeases[removeC.LeaseID] {
			t.Fatal("concurrent removals were not both recorded")
		}
	})
}

func TestGateExpirationCannotAdoptLaterGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, keep, expires := observedIngressFixture(t)
		remove := openProjectionGate(t, m, 7445)
		g := m.gates
		expiry := newIngressBarrier(t)
		defer expiry.release()
		g.mu.Lock()
		publish := g.opts.Publish
		g.opts.Publish = func(ctx context.Context, generation uint64, denied []uint16, leases []wire.Lease) error {
			err := publish(ctx, generation, denied, leases)
			g.opts.Publish = publish
			_ = expiry.wait(ctx)
			return err
		}
		g.mu.Unlock()
		expiring, err := g.Lookup(GateRef{LeaseID: expires.LeaseID})
		if err != nil {
			t.Fatal(err)
		}
		before := m.Snapshot().AuthGeneration
		if err := g.ObserveGate(before, wire.GateUpdate{LeaseID: expiring.LeaseID, LeaseRevision: expiring.LeaseRevision,
			GateName: expiring.GateName, Target: expiring.Target, ListenPort: expiring.ListenPort, State: "expired"}); err != nil {
			t.Fatal(err)
		}
		<-expiry.entered
		assertCommittedProjectionIDs(t, m, keep.LeaseID, remove.LeaseID)
		installation := holdProjectionInstall(t, m)
		defer installation.release()
		plan, state := projectionPlan(m), m.Snapshot()
		state.Inbound.ActiveLeases = slices.DeleteFunc(state.Inbound.ActiveLeases, func(l wire.Lease) bool { return l.LeaseID == remove.LeaseID })
		done := asyncIngressAction(func() error {
			return m.apply(t.Context(), wire.NewID(), state.AuthGeneration, state.Policy, policyChange{policy: &plan, reduction: true})
		})
		<-installation.entered
		expiry.release()
		// The reaper must install the newer lease inventory together with its
		// generation, while the non-Gate callback still waits at its barrier.
		synctest.Wait()
		requireProjectionInventory(t, m, p, keep.LeaseID)
		g.mu.Lock()
		if len(g.expired) != 0 || g.opts.Generation != before+2 || g.seq != m.gateSequence() {
			t.Errorf("expiry carried an inconsistent projection: pending=%v generation=%d sequence=%d", g.expired, g.opts.Generation, g.seq)
		}
		g.mu.Unlock()
		installation.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestGateReconcileCannotOverwriteNewRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, web, temporary := observedIngressFixture(t)
		g := m.gates
		old, err := g.Lookup(GateRef{LeaseID: temporary.LeaseID})
		if err != nil {
			t.Fatal(err)
		}
		before := m.gateProjection.Load()
		cfg := writeIngressDeclaration(t, m, strings.Replace(ingressFixtureConfig, "inbound:\n", "inbound:\n  warn_before: 2m\n", 1))
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.TightenForApply(t.Context(), plan); err != nil {
			t.Fatal("tighten", err)
		}
		if m.gateProjection.Load().Config.WarnBefore != before.Config.WarnBefore {
			t.Fatal("metadata published before the durable commit")
		}
		receipt := commitIngressDeclaration(t, m, cfg)
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
			t.Fatal("install", err)
		}
		configOnly := m.gateProjection.Load()
		if configOnly.AuthGeneration != before.AuthGeneration || configOnly.PolicyHash != before.PolicyHash ||
			configOnly.Sequence != before.Sequence+1 || configOnly.Config.WarnBefore != cfg.Inbound.WarnBefore {
			t.Fatal("metadata change did not get its own projection sequence", before.Sequence, configOnly.Sequence, configOnly.AuthGeneration)
		}
		ref := GateRef{LeaseID: old.LeaseID, ExpectedLeaseRevision: &old.LeaseRevision}
		extended, err := m.ExtendGate(t.Context(), wire.NewID(), configOnly.AuthGeneration, ref, 90*time.Minute)
		if err != nil {
			t.Fatal("renewal", err)
		}
		g.tick(old.LeaseID, old.LeaseRevision)
		g.installCommitted(configOnly)
		current, err := g.Lookup(GateRef{LeaseID: old.LeaseID})
		if err != nil || current.LeaseRevision != extended.LeaseRevision || !current.ExpiresAt.Equal(extended.ExpiresAt) ||
			m.gateProjection.Load().Config.WarnBefore != cfg.Inbound.WarnBefore {
			t.Fatal("late install or stale timer changed renewed Gate", current.LeaseRevision, err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID, temporary.LeaseID)
	})
}

func TestConfigReconcileConcurrentCapabilityChange(t *testing.T) {
	for _, scenario := range []string{"same-hash", "different-hash", "starting"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, web, temp := observedIngressFixture(t)
				if scenario != "starting" {
					if err := m.SetCapability(t.Context(), "outbound", true, time.Hour); err != nil {
						t.Fatal("initial outbound", err)
					}
				}
				initial := m.Snapshot()
				plan := projectionPlan(m)
				cfg := plan.config
				cfg.Inbound.WarnBefore = time.Minute
				var ports []uint16
				if scenario == "different-hash" {
					ports = []uint16{7443}
				}
				// Add outbound through the same four-phase path used by
				// capability toggles while keeping the inbound grant intact.
				enable := func() error {
					next := initial.Policy
					next.Outbound.Enabled, next.Outbound.Deadline = true, &next.Deadline
					updated := plan
					updated.update(&next)
					return m.apply(t.Context(), wire.NewID(), initial.AuthGeneration, next, policyChange{policy: &updated})
				}
				if scenario == "starting" {
					start := newIngressBarrier(t)
					defer start.release()
					p.mu.Lock()
					p.prepareBlock = start
					p.mu.Unlock()
					done := asyncIngressAction(enable)
					<-start.entered
					if m.Snapshot().Phase != "starting" {
						t.Fatal("enable did not reach Prepare")
					}
					if err := m.ReconcileAppliedConfig(t.Context(), cfg, nil); !errors.Is(err, ErrGeneration) {
						t.Fatal("starting must conflict", err)
					}
					start.release()
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				} else {
					decision := holdConfigDecision(t, m)
					defer decision.release()
					done := asyncIngressAction(func() error {
						return m.ReconcileAppliedConfig(t.Context(), cfg, ports)
					})
					<-decision.entered
					if err := m.SetCapability(t.Context(), "outbound", false, 0); err != nil {
						t.Fatal("concurrent revoke", err)
					}
					committed := m.gateProjection.Load()
					decision.release()
					if err := <-done; !errors.Is(err, ErrGeneration) {
						t.Fatal("stale configuration decision", err)
					}
					if m.gateProjection.Load() != committed {
						t.Fatal("stale config published over the capability change")
					}
				}
				if s := m.Snapshot(); s.Effective.Outbound != (scenario == "starting") || !s.Effective.Inbound || s.AuthGeneration != initial.AuthGeneration+1 {
					t.Fatal("concurrent capability vector changed", s.Effective, s.AuthGeneration)
				}
				requireProjectionInventory(t, m, p, web.LeaseID, temp.LeaseID)
			})
		})
	}
}

func TestLongRunningIngressHistoryBoundedDaemon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := rotationFixture(t, "  default_ttl: 1m\n  max_ttl: 1m\n  warn_before: 0s\n")
		f.mu.Lock()
		f.leaseHistoryLimit = 4
		f.mu.Unlock()
		service := rotationService(t, f)
		for range 6 {
			old := rotationService(t, f)
			rotationAdvance(t, f, old.NotAfterUnixMS-uint64(grantLead(time.Minute).Milliseconds()))
			s := f.Snapshot()
			if err := f.rollIngress(t.Context(), s.AuthGeneration, projectionPlan(f.Manager), s.Policy, false); err != nil {
				t.Fatal("service rotation consumed a slot", err)
			}
			if next := rotationService(t, f); next.LeaseID != service.LeaseID || next.GrantSeq != old.GrantSeq+1 {
				t.Fatal("rotation did not continue the existing run", next.GrantSeq, old.GrantSeq)
			}
		}
		g := f.gates
		for i := range 3 {
			l := openProjectionGate(t, f.Manager, uint16(7445+i))
			if err := g.ObserveGate(l.LeaseGeneration, wire.GateUpdate{LeaseID: l.LeaseID, LeaseRevision: l.LeaseRevision,
				GateName: l.GateName, Target: l.Target, ListenPort: l.ListenPort, State: "expired"}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			g.mu.Lock()
			if len(g.expired) != 0 || len(g.retired) != i+1 {
				t.Errorf("pending expiry was not compacted: pending %v, retired %v", g.expired, g.retired)
			}
			g.mu.Unlock()
		}
		before := f.Snapshot()
		if _, err := f.OpenGate(t.Context(), wire.NewID(), before.AuthGeneration, tcpTestGate()); !errors.Is(err, ErrBudgetExhausted) {
			t.Fatal("new ID above instance budget", err)
		}
		res, err := f.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
		if err != nil || !slices.Equal(res.Closed, []string{service.LeaseID}) || len(f.retiredLeases) != 4 {
			t.Fatal("full budget blocked revocation or released history", res, err)
		}
		plan, err := f.ServicePlan(t.Context(), "web")
		if err != nil || plan.Reason != "" {
			t.Fatal("service resume plan", plan.Reason, err)
		}
		if _, err := f.ChangeService(t.Context(), "resume", "web", ingressConsent(plan)); !errors.Is(err, ErrBudgetExhausted) {
			t.Fatal("new service run above instance budget", err)
		}
		if _, err := f.Down(t.Context(), wire.NewID()); err != nil || !f.first.c.exited() || len(f.retiredLeases) != 0 {
			t.Fatal("confirmed exit did not release history", err)
		}
		synctest.Wait()
		if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: f.Snapshot().AuthGeneration}); err != nil {
			t.Fatal("replacement", err)
		}
		if l := openProjectionGate(t, f.Manager, 7445); l.LeaseID == "" || f.Snapshot().InstanceID == before.InstanceID {
			t.Fatal("replacement lacks a fresh budget", l.LeaseID)
		}
	})
}

func TestRingCloseGateWaitsForConcurrentPolicy(t *testing.T) {
	for _, scenario := range []string{"prepare", "commit", "concurrent-close", "new-revision", "replacement", "unconfirmed"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := strings.Replace(ingressFixtureConfig, "mode: inbound-only", "mode: bidirectional", 1)
				m, plugin := newObservedIngressManager(t, cfg)
				target, kept := openProjectionGate(t, m, 7445), openProjectionGate(t, m, 7446)
				block := newIngressBarrier(t)
				defer block.release()
				if scenario == "unconfirmed" {
					plugin.ignoreClose.Store(true)
					plugin.c.kill = func() { plugin.killed.Store(true) }
				}
				plugin.mu.Lock()
				if scenario == "commit" {
					plugin.commitBlock = block
				} else {
					plugin.prepareBlock = block
				}
				plugin.mu.Unlock()

				var replaceRevision bool
				change := asyncIngressAction(func() error {
					if scenario == "new-revision" {
						state := m.Snapshot()
						next := state.Policy
						for i, lease := range next.Inbound.ActiveLeases {
							if lease.LeaseID == target.LeaseID {
								next.Inbound.ActiveLeases[i].LeaseRevision++
								replaceRevision = true
							}
						}
						lifecycle := projectionPlan(m)
						return m.apply(t.Context(), wire.NewID(), state.AuthGeneration, next, policyChange{policy: &lifecycle})
					}
					return m.SetCapability(t.Context(), "outbound", false, 0)
				})
				<-block.entered
				if scenario == "unconfirmed" {
					// A deny acknowledged before a policy was prepared
					// is not a receipt for aborting the published grant.
					plugin.c.inboundRevoked.Store(m.Snapshot().AuthGeneration)
				}

				var oldRegistry *ingressBarrier
				if scenario == "replacement" {
					oldRegistry = holdGatePublication(t, m.gates, true)
					defer oldRegistry.release()
				}
				fire := captureStopTimer(t, m)
				ref := GateRef{Name: target.GateName}
				if scenario == "new-revision" {
					ref.ExpectedLeaseRevision = &target.LeaseRevision
				}
				var result GateCloseResult
				done := asyncIngressAction(func() error {
					var err error
					result, err = m.CloseGate(t.Context(), wire.NewID(), ref, false)
					return err
				})
				kill := <-fire
				requireIngressWaiting(t, done)
				var other <-chan error
				if scenario == "concurrent-close" {
					other = asyncIngressAction(func() error {
						_, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: target.LeaseID}, false)
						return err
					})
					<-fire
					requireIngressWaiting(t, other)
				}
				switch scenario {
				case "replacement":
					<-oldRegistry.entered
					m.serial.Lock()
					err := m.abort(plugin.c)
					m.serial.Unlock()
					if err != nil {
						t.Fatal(err)
					}
					block.release()
					<-change
					replacement := &observedIngressPlugin{ingressTestPlugin: &ingressTestPlugin{retryTestPluginStateful: limitsPlugin()}}
					replacement.c.PluginTransport = replacement
					m.serial.Lock()
					m.launch = func(context.Context) (*child, error) { return replacement.c, nil }
					m.serial.Unlock()
					if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: m.Snapshot().AuthGeneration}); err != nil {
						t.Fatal("start replacement instance", err)
					}
					reopened := openProjectionGate(t, m, target.ListenPort)
					oldRegistry.release()
					if err := <-done; err != nil || result.Unconfirmed != 0 || len(result.Closed) != 0 {
						t.Fatal("original exit did not prove close", result, err)
					}
					kill()
					requireProjectionInventory(t, m, replacement, reopened.LeaseID)
				case "unconfirmed":
					// Leave both the replacement and original process exit
					// uncertain at the original deadline.
					time.Sleep(HardExitWatchdog)
					synctest.Wait()
					kill()
					if err := <-done; !errors.Is(err, ErrUnconfirmed) || result.Unconfirmed != 1 || !plugin.killed.Load() {
						t.Fatal("unreaped close was reported as confirmed", result, err)
					}
					block.release()
					plugin.ingressTestPlugin.Close()
					<-change
				default:
					block.release()
					if err := <-change; err != nil {
						t.Fatal("concurrent policy update", err)
					}
					err := <-done
					if scenario == "new-revision" {
						if !replaceRevision || !errors.Is(err, ErrLeaseRevisionMismatch) {
							t.Fatal("close accepted replaced lease revision", replaceRevision, result, err)
						}
						requireProjectionInventory(t, m, plugin, target.LeaseID, kept.LeaseID)
					} else {
						if err != nil || result.Unconfirmed != 0 {
							t.Fatal("close did not replay its intent", result, err)
						}
						if other != nil {
							if err := <-other; err != nil {
								t.Fatal("concurrent close", err)
							}
						}
						requireProjectionInventory(t, m, plugin, kept.LeaseID)
					}
					kill()
					if plugin.killed.Load() {
						t.Fatal("settled close left its watchdog armed")
					}
				}
				select {
				case <-fire:
					t.Fatal("close retry armed an additional watchdog")
				default:
				}
			})
		})
	}
}

func TestRingCloseGateSurvivesConcurrentConfigRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, plugin := newObservedIngressManager(t, ingressFixtureConfig)
		gate := openProjectionGate(t, m, 7445)
		initial := m.gateProjection.Load()
		block := holdGatePublication(t, initial.Registry, true)
		defer block.release()
		fire := captureStopTimer(t, m)
		done := asyncIngressAction(func() error {
			result, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: gate.LeaseID}, false)
			if err == nil && (!slices.Equal(result.Closed, []string{gate.LeaseID}) || result.RemainingLeases != 0) {
				t.Errorf("unexpected close result: %+v", result)
			}
			return err
		})
		<-block.entered
		closeTimer := <-fire
		cfg := projectionPlan(m).config
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.TightenForApply(t.Context(), plan); err != nil {
			t.Fatal(err)
		}
		receipt := commitIngressDeclaration(t, m, cfg)
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
			t.Fatal(err)
		}
		next := m.gateProjection.Load()
		if next.Child != initial.Child || next.ConfigRevision <= initial.ConfigRevision ||
			len(next.Leases) != 1 || next.Leases[0].LeaseID != gate.LeaseID {
			t.Fatal("config apply did not retain the target on the original child")
		}
		block.release()
		if err := <-done; err != nil {
			t.Fatal("close across configuration revision", err)
		}
		closeTimer()
		requireProjectionInventory(t, m, plugin)
		select {
		case <-fire:
			t.Fatal("close rearmed its watchdog")
		default:
		}
	})
}
