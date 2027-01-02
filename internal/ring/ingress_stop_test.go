package ring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func (*ingressTestPlugin) Logout(context.Context, uint64, wire.LogoutRequest) (wire.LogoutResponse, error) {
	return wire.LogoutResponse{LogoutState: "confirmed"}, nil
}

func runningIngressService(t *testing.T) (*Manager, IngressOperation) {
	t.Helper()
	m, _ := newIngressFixture(t)
	op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
	if err != nil {
		t.Fatal(err)
	}
	checkIngressOperation(t, m, op, "succeeded")
	return m, op
}

// Drop all volatile state without invoking Down or completing a pending stop.
// Keep the same public identity and target proof so an incorrect automatic
// recovery would really be able to reissue the grant.
func restartIngressManager(t *testing.T, m *Manager) (*Manager, *ingressTestPlugin) {
	t.Helper()
	return restartIngressManagerWithClock(t, m, virtualClock{time.Now()})
}

func restartIngressManagerWithClock(t *testing.T, m *Manager, clock Clock) (*Manager, *ingressTestPlugin) {
	t.Helper()
	if err := m.Shutdown(t.Context()); err != nil {
		t.Fatal("shutdown", err)
	}
	next, err := NewManager(m.paths, m.root, Options{Clock: clock})
	if err != nil {
		t.Fatal("restart", err)
	}
	t.Cleanup(func() { _ = next.Shutdown(context.Background()) })
	p := &ingressTestPlugin{
		retryTestPluginStateful: limitsPlugin(),
		domain:                  ingressTestDomain, certDomain: ingressTestDomain,
		proof: store.SHA256Hex([]byte("synthetic listener")), certState: "ready",
	}
	p.c.PluginTransport = p
	next.launch = func(context.Context) (*child, error) { return p.c, nil }
	next.SetServiceCoreReady(true)
	return next, p
}

func assertIngressStopBarrier(t *testing.T, m *Manager, scope string) {
	t.Helper()
	s := m.Snapshot()
	if s.ManualStop.Active != (scope == "manual" || scope == "logout") ||
		s.Lockdown.Active != (scope == "lockdown") ||
		s.PerCapabilityStops.Inbound.Active != (scope == "inbound") ||
		s.PerCapabilityStops.Outbound.Active || s.PerCapabilityStops.Relay.Active {
		t.Fatalf("wrong stop scope after %s: manual=%v lockdown=%v capabilities=%+v", scope, s.ManualStop, s.Lockdown, s.PerCapabilityStops)
	}
}

func explicitUpAfterStop(t *testing.T, m *Manager, p *ingressTestPlugin, disabled bool) {
	t.Helper()
	if m.Snapshot().Lockdown.Active {
		if err := m.Unlock(wire.NewID(), m.Snapshot().AuthGeneration); err != nil {
			t.Fatal("unlock", err)
		}
		checkIngressStop(t, m, disabled)
	}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: m.Snapshot().AuthGeneration}); err != nil {
		t.Fatal("explicit up", err)
	}
	time.Sleep(7 * time.Second)
	synctest.Wait()
	if !m.Snapshot().Effective.Inbound || len(p.prepares) != 0 {
		t.Fatal("unexpected issuance or missing inbound authority")
	}
	checkIngressStop(t, m, disabled)
}

func TestIngressStopPendingRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, scope string
		disable     bool
	}{
		{"pause", "services", false}, {"disable", "services", true}, {"close-all", "services", false},
		{"down", "manual", false}, {"lockdown", "lockdown", false}, {"logout", "logout", true}, {"inbound", "inbound", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, op := runningIngressService(t)
				match := allApprovals
				if tc.name == "pause" || tc.name == "disable" {
					match = func(name string, _ store.RingApproval) bool { return name == "web" }
				}
				// Interrupt immediately after the first durable reduction,
				// before the enclosing stop or final marker clear.
				m.mu.Lock()
				err := m.beginStopLocked(tc.scope, match, tc.disable)
				m.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				pending, err := store.LoadRingServices(m.root)
				if err != nil || pending.Pending != tc.scope || pending.StoppedAt.IsZero() ||
					pending.Approvals["web"].Paused == tc.disable || (pending.Approvals["web"].ID == "") != tc.disable {
					t.Fatal("first write failed to reduce permissions", pending, err)
				}
				if err := store.CheckRingServiceRollback(m.root); err == nil {
					t.Fatal("rollback accepted unfinished stop")
				}
				m, replay := restartIngressManager(t, m)
				m.baseline(m.Snapshot().AuthGeneration)
				time.Sleep(7 * time.Second)
				synctest.Wait()
				if m.Snapshot().Effective.Inbound != (tc.scope == "services") || len(replay.prepares) != 0 {
					t.Fatal("baseline ignored replayed scope")
				}
				checkIngressStop(t, m, tc.disable)
				assertIngressStopBarrier(t, m, tc.scope)
				if _, err := m.Operation(t.Context(), op.OperationID, false); !errors.Is(err, ErrLeaseNotFound) {
					t.Fatal("old operation survived", err)
				}
				// Restart once more to check that replay was durable and
				// idempotent, even before an explicit up or unlock.
				next, p := restartIngressManager(t, m)
				assertIngressStopBarrier(t, next, tc.scope)
				recovered, err := store.LoadRingServices(next.root)
				if err != nil || recovered.Revision != pending.Revision || recovered.Approvals["web"] != pending.Approvals["web"] ||
					!recovered.StoppedAt.IsZero() || recovered.Pending != "" {
					t.Fatal("replay changed approval", recovered, err)
				}
				explicitUpAfterStop(t, next, p, tc.disable)
			})
		})
	}
}

func TestIngressStopPublicActions(t *testing.T) {
	for _, scope := range []string{"services", "manual", "lockdown", "inbound", "logout"} {
		t.Run(scope, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, op := runningIngressService(t)
				var err error
				switch scope {
				case "services":
					var res GateCloseResult
					res, err = m.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
					if err == nil && (len(res.Closed) != 1 || res.Closed[0] != op.LeaseID || res.RemainingLeases != 0 || res.Unconfirmed != 0) {
						t.Fatal(res)
					}
				case "manual":
					_, err = m.Down(t.Context(), wire.NewID())
				case "lockdown":
					_, err = m.Lockdown(t.Context(), wire.NewID())
				case "inbound":
					err = m.SetCapability(t.Context(), "inbound", false, 0)
				case "logout":
					_, err = m.Logout(t.Context(), wire.NewID())
				}
				if err != nil {
					t.Fatal(scope, err)
				}
				checkIngressStop(t, m, scope == "logout")
				next, p := restartIngressManager(t, m)
				assertIngressStopBarrier(t, next, scope)
				if scope == "logout" {
					if next.Snapshot().Binding.Valid() {
						t.Fatal("confirmed logout retained identity")
					}
					checkIngressStop(t, next, true)
					return
				}
				explicitUpAfterStop(t, next, p, false)
			})
		})
	}
}

func TestIngressStopCorruptJournal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := runningIngressService(t)
		if err := m.root.WriteFileAtomic("ring/services.json", []byte("{"), store.PrivateFileMode); err != nil {
			t.Fatal(err)
		}
		if _, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{}); !errors.Is(err, ErrServicePersistence) {
			t.Fatal("false durable stop confirmation", err)
		}
		if len(m.Snapshot().Inbound.ActiveLeases) != 0 {
			t.Fatal("listener survived failed journal write")
		}
		next, p := restartIngressManager(t, m)
		if err := next.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: next.Snapshot().AuthGeneration}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(7 * time.Second)
		synctest.Wait()
		plan, err := next.ServicePlan(t.Context(), "web")
		if err != nil || plan.Reason != "persistence_unconfirmed" || plan.PlanDigest != "" ||
			len(p.prepares) != 0 || len(next.Snapshot().Inbound.ActiveLeases) != 0 {
			t.Fatal("corrupt journal permitted recovery", plan.Reason, err)
		}
		if _, err := store.LoadRingServices(next.root); !errors.Is(err, store.ErrRingStateUnsafe) {
			t.Fatal("corruption was silently repaired", err)
		}
	})
}

// Positive control for the recovery tests. With no user stop, the same
// fixture must restore the approved service under a fresh, finite lease.
func TestIngressStopRecoveryControl(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, op := runningIngressService(t)
		next, p := restartIngressManager(t, m)
		next.baseline(next.Snapshot().AuthGeneration)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		live := next.Snapshot().Inbound.ActiveLeases
		if len(p.prepares) != 1 || len(live) != 1 || live[0].LeaseID == op.LeaseID ||
			live[0].NotAfterUnixMS <= uint64(time.Now().UnixMilli()) ||
			live[0].NotAfterUnixMS > uint64(time.Now().Add(ContinuousSlice).UnixMilli()) {
			t.Fatal("control failed to reauthorize", live)
		}
	})
}

func TestIngressStopOnlyInbound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, f := newIngressFixture(t)
		if err := m.SetCapability(t.Context(), "outbound", true, time.Hour); err != nil {
			t.Fatal("outbound", err)
		}
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
		if err != nil {
			t.Fatal(err)
		}
		checkIngressOperation(t, m, op, "succeeded")
		before := m.Snapshot()
		if err := m.SetCapability(t.Context(), "inbound", false, 0); err != nil {
			t.Fatal("disable inbound", err)
		}
		after := m.Snapshot()
		if after.InstanceID != before.InstanceID || after.Effective != (wire.Capabilities{Outbound: true}) ||
			after.Outbound.Deadline == nil || *after.Outbound.Deadline != *before.Outbound.Deadline {
			t.Fatal("inbound stop changed outbound authority", after.Effective)
		}
		checkIngressStop(t, m, false)
		if err := m.SetCapability(t.Context(), "inbound", true, time.Hour); err != nil {
			t.Fatal("enable inbound", err)
		}
		time.Sleep(7 * time.Second)
		synctest.Wait()
		checkIngressStop(t, m, false)
		if !m.Snapshot().Effective.Inbound || len(f.prepares) != 1 {
			t.Fatal("capability re-enable reissued the service")
		}
	})
}

func TestIngressWithdrawConcurrentNonReduction(t *testing.T) {
	t.Run("deterministic-empty-leases", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, _ := runningIngressService(t)
			m.mu.Lock()
			g := m.gates
			state := m.state.clone()
			m.mu.Unlock()

			entered := make(chan struct{})
			release := make(chan struct{})
			origPublish := g.opts.Publish
			g.mu.Lock()
			g.opts.Publish = func(ctx context.Context, gen uint64, denied []uint16, leases []wire.Lease) error {
				close(entered)
				<-release
				return origPublish(ctx, gen, denied, leases)
			}
			g.mu.Unlock()

			pauseDone := make(chan error, 1)
			go func() {
				_, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{})
				pauseDone <- err
			}()
			<-entered
			synctest.Wait()

			// Empty-lease non-reduction transactions must be rejected while revoking.
			if err := m.SetCapability(t.Context(), "outbound", true, time.Hour); !errors.Is(err, ErrStopped) {
				close(release)
				t.Fatalf("non-reduction outbound enable during revoke: got %v, want ErrStopped", err)
			}
			emptyInbound := state.Policy
			emptyInbound.Inbound.ActiveLeases = nil
			if err := m.Apply(t.Context(), wire.NewID(), state.AuthGeneration, emptyInbound); !errors.Is(err, ErrStopped) {
				close(release)
				t.Fatalf("non-reduction empty-lease Apply during revoke: got %v, want ErrStopped", err)
			}
			close(release)

			if err := <-pauseDone; err != nil {
				t.Fatal("pause failed", err)
			}
			disk, err := store.LoadRingServices(m.root)
			if err != nil || disk.Pending != "" || !disk.Approvals["web"].Paused {
				t.Fatalf("unexpected service disk state: %+v (%v)", disk, err)
			}
			plan, err := m.ServicePlan(t.Context(), "web")
			if err != nil || plan.Reason == "persistence_unconfirmed" {
				t.Fatalf("service plan wedged after pause: %+v (%v)", plan, err)
			}
			if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
				t.Fatal("down after pause", err)
			}
			if _, err := m.Lockdown(t.Context(), wire.NewID()); err != nil {
				t.Fatal("lockdown after pause", err)
			}
		})
	})

	t.Run("concurrent-nil-gates-inbound-on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, _ := runningIngressService(t)
			m, _ = restartIngressManager(t, m)
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Mode: "outbound-only", For: time.Hour, Expected: m.Snapshot().AuthGeneration}); err != nil {
				t.Fatal("outbound-only", err)
			}
			synctest.Wait()
			m.mu.Lock()
			hasChild, hasGates := m.child != nil, m.gates != nil
			m.mu.Unlock()
			if !hasChild || hasGates {
				t.Fatalf("expected live child with nil gates, got child=%v gates=%v", hasChild, hasGates)
			}

			pauseDone := make(chan error, 1)
			enableDone := make(chan error, 1)
			go func() {
				_, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{})
				pauseDone <- err
			}()
			go func() {
				enableDone <- m.SetCapability(t.Context(), "inbound", true, time.Hour)
			}()
			if err := <-pauseDone; err != nil {
				t.Fatal("pause failed", err)
			}
			if err := <-enableDone; err != nil && !errors.Is(err, ErrStopped) && !errors.Is(err, ErrGeneration) {
				t.Fatal("unexpected inbound enable error", err)
			}
			disk, err := store.LoadRingServices(m.root)
			if err != nil || disk.Pending != "" || !disk.Approvals["web"].Paused {
				t.Fatalf("service state wedged: %+v (%v)", disk, err)
			}
			plan, err := m.ServicePlan(t.Context(), "web")
			if err != nil || plan.Reason == "persistence_unconfirmed" {
				t.Fatalf("service plan wedged: %+v (%v)", plan, err)
			}
			if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
				t.Fatal("down", err)
			}
			if _, err := m.Lockdown(t.Context(), wire.NewID()); err != nil {
				t.Fatal("lockdown", err)
			}
		})
	})
}

func TestIngressWithdrawConcurrentReductionReplacesGates(t *testing.T) {
	for _, tc := range []string{"reset-first", "publish-stale"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := runningIngressService(t)
				m.mu.Lock()
				g1, orig := m.gates, m.child
				state := m.state.clone()
				plan := *m.active
				m.mu.Unlock()

				entered := make(chan struct{})
				release := make(chan struct{})
				origPublish := g1.opts.Publish
				g1.mu.Lock()
				g1.opts.Publish = func(ctx context.Context, gen uint64, denied []uint16, leases []wire.Lease) error {
					close(entered)
					<-release
					if tc == "reset-first" {
						return nil
					}
					return origPublish(ctx, gen, denied, leases)
				}
				g1.mu.Unlock()

				pauseDone := make(chan error, 1)
				go func() {
					_, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{})
					pauseDone <- err
				}()
				<-entered
				synctest.Wait()

				// Concurrent reduction drops active leases on the same live child,
				// replacing m.gates (g1 -> g2) while withdrawServices holds i.revoking.
				reduced := state.Policy
				reduced.Inbound.ActiveLeases = nil
				if err := m.apply(t.Context(), wire.NewID(), state.AuthGeneration, reduced, policyChange{policy: &plan, reduction: true}); err != nil {
					close(release)
					t.Fatal("concurrent reduction", err)
				}
				m.mu.Lock()
				sameChild, replacedGates := m.child == orig, m.gates != nil && m.gates != g1
				m.mu.Unlock()
				if !sameChild || !replacedGates {
					close(release)
					t.Fatalf("expected replaced gates on same child, got sameChild=%v replacedGates=%v", sameChild, replacedGates)
				}
				close(release)

				if err := <-pauseDone; err != nil {
					t.Fatal("pause failed after concurrent reduction", err)
				}
				disk, err := store.LoadRingServices(m.root)
				if err != nil || disk.Pending != "" || !disk.Approvals["web"].Paused {
					t.Fatalf("unexpected service state: %+v (%v)", disk, err)
				}
				m.mu.Lock()
				stillSame := m.child == orig && !orig.exited()
				m.mu.Unlock()
				if !stillSame || m.Snapshot().Phase != "ready" || len(m.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatalf("healthy child was disturbed: same=%v snapshot=%+v", stillSame, m.Snapshot())
				}
				checkIngressStop(t, m, false)
				if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
					t.Fatal("down", err)
				}
			})
		})
	}
}

func TestIngressWithdrawUncertainChildAborted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reapErr error
		pending string
	}{
		{"detached-lease-present-verified", nil, ""},
		{"detached-lease-present-reap-failed", ErrUnconfirmed, "services"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := runningIngressService(t)
				m.mu.Lock()
				g1, orig := m.gates, m.child
				orig.reapErr = tc.reapErr
				bounds := m.gateBoundsLocked()
				inCfg := m.currentInboundConfigLocked(m.state.Policy)
				gen := m.state.AuthGeneration
				clk := m.clock.current.Load()
				m.mu.Unlock()

				g2, err := NewGateRegistry(GateOptions{
					Config:     inCfg,
					Bounds:     bounds,
					Ports:      PortReservationInput{ControlAPIPort: 18080, MihomoControllerPort: 19090},
					Generation: gen,
					Clock:      clk,
					Publish:    m.PublishGates,
				})
				if err != nil {
					t.Fatal("new gate registry", err)
				}

				entered := make(chan struct{})
				release := make(chan struct{})
				g1.mu.Lock()
				g1.opts.Publish = func(context.Context, uint64, []uint16, []wire.Lease) error {
					close(entered)
					<-release
					return nil
				}
				g1.mu.Unlock()

				pauseDone := make(chan error, 1)
				go func() {
					_, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{})
					pauseDone <- err
				}()
				<-entered
				synctest.Wait()

				// Replace m.gates while target lease "web" is still active on orig.
				m.mu.Lock()
				m.gates = g2
				m.mu.Unlock()
				close(release)

				err = <-pauseDone
				if !errors.Is(err, tc.reapErr) {
					t.Fatalf("pause got %v, want %v", err, tc.reapErr)
				}
				if !orig.exited() {
					t.Fatal("uncertain live child was not aborted")
				}
				disk, loadErr := store.LoadRingServices(m.root)
				if loadErr != nil || !disk.Approvals["web"].Paused || disk.Pending != tc.pending {
					t.Fatalf("unexpected service state: %+v (%v)", disk, loadErr)
				}
				if tc.reapErr != nil {
					if !m.Snapshot().Lockdown.Active {
						t.Fatal("failed reap did not trigger lockdown")
					}
					return
				}
				if len(m.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("active leases survived abort")
				}
				plan, planErr := m.ServicePlan(t.Context(), "web")
				if planErr != nil || plan.Reason == "persistence_unconfirmed" {
					t.Fatalf("service state wedged after verified abort: %+v (%v)", plan, planErr)
				}
			})
		})
	}

	t.Run("revoke-timeout-reap-failed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, _ := runningIngressService(t)
			m.mu.Lock()
			g1, orig := m.gates, m.child
			orig.reapErr = ErrUnconfirmed
			m.mu.Unlock()

			g1.mu.Lock()
			g1.opts.Publish = func(ctx context.Context, _ uint64, _ []uint16, _ []wire.Lease) error {
				<-ctx.Done()
				return ctx.Err()
			}
			g1.mu.Unlock()

			_, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{})
			if !errors.Is(err, ErrUnconfirmed) {
				t.Fatalf("pause timeout got %v, want ErrUnconfirmed", err)
			}
			if !orig.exited() {
				t.Fatal("timed-out child was not aborted")
			}
			disk, loadErr := store.LoadRingServices(m.root)
			if loadErr != nil || !disk.Approvals["web"].Paused || disk.Pending != "services" {
				t.Fatalf("expected Pending=services after failed reap, got %+v (%v)", disk, loadErr)
			}
			if !m.Snapshot().Lockdown.Active {
				t.Fatal("failed reap did not trigger lockdown")
			}
		})
	})
}

func TestRingStopsUseTrustedClockAndReplay(t *testing.T) {
	for _, action := range []string{"down", "logout", "lockdown", "unlock", "inbound", "service", "replay", "failed_sample", "first_sample_failed"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				seed, _ := newIngressFixture(t)
				source := fixedClock()
				want := source.UTC.UTC()
				if action == "first_sample_failed" {
					source.err = errors.New("clock unavailable")
					want = time.Now().UTC()
				}
				m, p := restartIngressManagerWithClock(t, seed, source)
				var journalAt time.Time
				m.ingress.writeServices = func(root *store.Root, next store.RingServiceState) error {
					if next.Pending != "" {
						journalAt = next.StoppedAt
					}
					return store.SaveRingServices(root, next)
				}
				if action == "logout" || action == "inbound" || action == "service" {
					p.age = time.Now().Sub(want)
					if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: m.Snapshot().AuthGeneration}); err != nil {
						t.Fatal(err)
					}
				}
				var err error
				switch action {
				case "down", "first_sample_failed":
					_, err = m.Down(t.Context(), wire.NewID())
				case "logout":
					_, err = m.Logout(t.Context(), wire.NewID())
				case "lockdown", "unlock", "failed_sample":
					_, err = m.Lockdown(t.Context(), wire.NewID())
					if err == nil && action != "lockdown" {
						synctest.Wait()
						gen := m.Snapshot().AuthGeneration
						if action == "failed_sample" {
							source.err = errors.New("clock unavailable")
							if err := m.Unlock(wire.NewID(), gen); !errors.Is(err, ErrClockUntrusted) || !m.Snapshot().Lockdown.Active {
								t.Fatal("unlock cleared lockdown with an untrusted clock", err)
							}
							_, err = m.Down(t.Context(), wire.NewID())
						} else {
							source.advance(time.Second)
							want = source.UTC.UTC()
							err = m.Unlock(wire.NewID(), gen)
							journalAt = want // unlock has no service journal
						}
					}
				case "inbound":
					err = m.SetCapability(t.Context(), "inbound", false, 0)
				case "service":
					enableObservedService(t, m, "web")
					err = pauseTestService(t.Context(), m, "web")
				case "replay":
					m.mu.Lock()
					err = m.beginStopLocked("manual", allApprovals, false)
					m.mu.Unlock()
					if err == nil {
						source.advance(time.Second)
						m, _ = restartIngressManagerWithClock(t, m, source)
					}
				}
				if err != nil || !journalAt.Equal(want) {
					t.Fatal("service stop journal used the wrong clock", journalAt, want, err)
				}
				state, err := m.disk.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				stop := state.ManualStop
				switch action {
				case "lockdown":
					stop = state.Lockdown
				case "inbound":
					stop = state.PerCapabilityStops.Inbound
				case "service":
					return
				}
				if !stop.RecordedAt.Equal(want) || !stop.Active {
					t.Fatal("durable stop used the wrong clock", stop, want)
				}
			})
		})
	}
}

func TestRingOffsetStopRemainsInForceAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		seed, _, _ := scheduledIngressFixture(t)
		start := time.Now()
		clock := offsetClock{base: start.UTC().Add(7 * 24 * time.Hour), origin: start}
		m, _ := restartIngressManagerWithClock(t, seed, clock)
		m.baseline(m.Snapshot().AuthGeneration)
		if !m.Snapshot().Effective.Inbound {
			t.Fatal("fixture did not start in the offset window")
		}
		if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
			t.Fatal(err)
		}
		m, _ = restartIngressManagerWithClock(t, m, clock)
		m.baseline(m.Snapshot().AuthGeneration)
		if state := m.Snapshot(); state.Effective.Inbound || !state.ManualStop.Active || !state.ManualStop.RecordedAt.Equal(clock.base) {
			t.Fatalf("restart released an offset-clock stop in the same window: %+v", state.ManualStop)
		}
	})
}

type damageOnInspectPlugin struct {
	*ingressTestPlugin
	onInspect func()
}

func (p *damageOnInspectPlugin) Inspect(ctx context.Context, gen uint64, req wire.InspectRequest) (wire.InspectResponse, error) {
	if p.onInspect != nil {
		fn := p.onInspect
		p.onInspect = nil
		fn()
	}
	return p.ingressTestPlugin.Inspect(ctx, gen, req)
}

func TestAutoResumeRejectsDamagedServicesBeforePrepare(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, m *Manager)
	}{
		{
			name: "deleted",
			damage: func(t *testing.T, m *Manager) {
				t.Helper()
				if err := os.Remove(filepath.Join(m.paths.StateDir, "ring", "services.json")); err != nil {
					t.Fatal("remove services.json", err)
				}
			},
		},
		{
			name: "corrupt",
			damage: func(t *testing.T, m *Manager) {
				t.Helper()
				if err := m.root.WriteFileAtomic("ring/services.json", []byte("{"), store.PrivateFileMode); err != nil {
					t.Fatal("corrupt services.json", err)
				}
			},
		},
	} {
		t.Run(tc.name+"/sync_inspect", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := runningIngressService(t)
				next, p := restartIngressManager(t, m)
				var damaged atomic.Bool
				p.c.PluginTransport = &damageOnInspectPlugin{
					ingressTestPlugin: p,
					onInspect: func() {
						tc.damage(t, next)
						damaged.Store(true)
					},
				}
				next.baseline(next.Snapshot().AuthGeneration)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if !damaged.Load() {
					t.Fatal("auto-resume never reached target inspection")
				}
				next.mu.Lock()
				fault := next.ingress.fault
				next.mu.Unlock()
				if !fault {
					t.Fatal("damaged services.json did not latch persistence fault")
				}
				p.mu.Lock()
				prepares := len(p.prepares)
				p.mu.Unlock()
				if prepares != 0 || len(next.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatalf("damaged services.json permitted auto-resume prepare/publish: prepares=%d leases=%d",
						prepares, len(next.Snapshot().Inbound.ActiveLeases))
				}
				plan, err := next.ServicePlan(t.Context(), "web")
				if err != nil || plan.Reason != "persistence_unconfirmed" || plan.PlanDigest != "" {
					t.Fatalf("expected persistence_unconfirmed after fault, got reason=%q err=%v", plan.Reason, err)
				}
			})
		})

		t.Run(tc.name+"/direct_register", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := runningIngressService(t)
				next, p := restartIngressManager(t, m)
				next.baseline(next.Snapshot().AuthGeneration)
				plan := webPlan(t, next)
				tc.damage(t, next)
				if _, _, err := next.registerIngress(t.Context(), plan, nil, "auto"); !errors.Is(err, ErrServicePersistence) {
					t.Fatalf("registerIngress(auto) got %v, want ErrServicePersistence", err)
				}
				next.mu.Lock()
				fault := next.ingress.fault
				next.mu.Unlock()
				if !fault {
					t.Fatal("registerIngress(auto) did not latch persistence fault")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				p.mu.Lock()
				prepares := len(p.prepares)
				p.mu.Unlock()
				if prepares != 0 || len(next.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatalf("damaged services.json sent certificate prepare: prepares=%d leases=%d",
						prepares, len(next.Snapshot().Inbound.ActiveLeases))
				}
			})
		})
	}
}
