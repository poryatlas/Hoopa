package ring

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const tcpIngressConfig = `schema_version: v2
mode: inbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  services:
    web: {protocol: tcp, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
`

func TestIngressCoreEvidenceChangesDuringCommit(t *testing.T) {
	for _, point := range []string{"prepare", "before-permit", "after-permit", "readback"} {
		t.Run(point, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p := newObservedIngressManager(t, ingressFixtureConfig)
				evidence := CoreEvidence{Required: true, Ready: true, SnapshotID: "core-a", CoreGeneration: 1, CommitRevision: 1}
				m.SetCoreEvidence(evidence)
				m.mu.Lock()
				version := m.ingress.core.Version
				m.mu.Unlock()
				plan := webPlan(t, m)
				barrier := newIngressBarrier(t)
				defer barrier.release()
				switch point {
				case "prepare", "readback":
					p.mu.Lock()
					if point == "prepare" {
						p.prepareBlock = barrier
					} else {
						p.listBlock = barrier
					}
					p.mu.Unlock()
				case "before-permit", "after-permit":
					m.mu.Lock()
					wait := func() { _ = barrier.wait(t.Context()) }
					if point == "before-permit" {
						m.beforeIngressPermit = wait
					} else {
						m.beforeIngressCommit = wait
					}
					m.mu.Unlock()
				}
				op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(plan))
				if err != nil {
					t.Fatal(err)
				}
				<-barrier.entered
				m.InvalidateCoreEvidence()
				m.SetCoreEvidence(evidence)
				m.mu.Lock()
				advanced := m.ingress.core.Version == version+2
				m.mu.Unlock()
				if !advanced {
					t.Fatal("restored evidence reused a version")
				}
				barrier.release()
				synctest.Wait()
				result, err := m.Operation(t.Context(), op.OperationID, false)
				if err != nil || result.State == "succeeded" || !p.c.reaped() ||
					len(m.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("stale core evidence published an ingress grant", result, err, p.c.reaped())
				}
			})
		})
	}
}

func TestMixedNodeCoreLossWithdrawsProtectedOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p := newObservedIngressManager(t, ingressFixtureConfig+
			`    tcp: {protocol: tcp, port: 8443, target: "127.0.0.1:3883", allow_peers: [n-client], resume: when-authorized}
`)
		enableObservedService(t, m, "web")
		enableObservedService(t, m, "tcp")
		openObservedHTTPS(t, m)
		gate := openProjectionGate(t, m, 7445)
		m.InvalidateCoreEvidence()
		m.syncIngress(t.Context(), p.c)
		requireProjectionInventory(t, m, p, gate.LeaseID)
		m.mu.Lock()
		web, tcp := m.ingress.disk.Approvals["web"], m.ingress.disk.Approvals["tcp"]
		m.mu.Unlock()
		if web.ID == "" || tcp.ID == "" {
			t.Fatal("core evidence loss removed service consent")
		}
	})
}

func TestIngressCommitRequiresExactListenerReadback(t *testing.T) {
	for _, fault := range []string{"missing", "duplicate", "lease_id", "revision", "name", "port", "target", "expiry", "closed", "partial", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p := newObservedIngressManager(t, tcpIngressConfig)
				plan, err := m.ServicePlan(t.Context(), "web")
				if err != nil || plan.Reason != "" {
					t.Fatal("plan", plan.Reason, err)
				}
				block := newIngressBarrier(t)
				defer block.release()
				p.mu.Lock()
				p.listBlock = block
				p.mu.Unlock()
				p.observe("", fault)
				var op IngressOperation
				done := asyncIngressAction(func() error {
					var err error
					op, err = m.ChangeService(t.Context(), "enable", "web", ingressConsent(plan))
					return err
				})
				<-block.entered
				p.mu.Lock()
				committed := len(p.listeners) == 1
				p.mu.Unlock()
				if !committed {
					t.Fatal("readback did not follow a successful plugin commit")
				}
				block.release()
				if err := <-done; !errors.Is(err, ErrUnconfirmed) || op.State == "succeeded" || !p.c.reaped() ||
					len(m.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("unconfirmed commit retained authority", op, err, p.c.reaped())
				}
				if queried, queryErr := m.Operation(t.Context(), op.OperationID, false); queryErr != nil || queried != op {
					t.Fatal("query changed terminal operation", queried, queryErr)
				}
			})
		})
	}
}

func writeIngressDeclaration(t *testing.T, m *Manager, yaml string) store.RingConfiguration {
	t.Helper()
	lock, err := m.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := os.WriteFile(m.paths.RingConfigPath(), []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func commitIngressDeclaration(t *testing.T, m *Manager, cfg store.RingConfiguration) ConfigCommitReceipt {
	t.Helper()
	daemon, err := m.paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.Close()
	lock, err := m.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	prior, err := store.LoadRingCommit(m.root)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), prior.Revision, "")
	if err != nil {
		t.Fatal(err)
	}
	return ConfigCommitReceipt{Revision: commit.Revision, Digest: commit.Digest}
}

func TestStaleConfigObservationPreservesNewApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p := newObservedIngressManager(t, tcpIngressConfig)
		old := enableObservedService(t, m, "web")
		ordinary := openProjectionGate(t, m, 7445)
		prior := m.gateProjection.Load()
		writeIngressDeclaration(t, m, strings.Replace(tcpIngressConfig, "3773", "3775", 1))

		barrier := newIngressBarrier(t)
		defer barrier.release()
		m.mu.Lock()
		m.afterIngressObservation = func() { _ = barrier.wait(t.Context()) }
		m.mu.Unlock()
		done := asyncIngressAction(func() error { m.syncIngress(t.Context(), p.c); return nil })
		<-barrier.entered
		m.mu.Lock()
		m.afterIngressObservation = nil
		m.mu.Unlock()

		cfg := writeIngressDeclaration(t, m, strings.Replace(tcpIngressConfig, "3773", "3777", 1))
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.TightenForApply(t.Context(), plan); err != nil {
			t.Fatal("tighten", err)
		}
		receipt := commitIngressDeclaration(t, m, cfg)
		if _, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: ordinary.LeaseID}, false); err != nil {
			t.Fatal("revoke before installing the committed declaration", err)
		}
		if p := m.gateProjection.Load(); p.ConfigRevision != prior.ConfigRevision || p.ConfigDigest != prior.ConfigDigest {
			t.Fatal("revocation published the new commit revision before installation")
		}
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
			t.Fatal("install", err)
		}
		projection := m.gateProjection.Load()
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil || m.gateProjection.Load() != projection {
			t.Fatal("replaying the receipt republished the projection", err)
		}
		wrongTx := receipt
		wrongTx.TxID = wire.NewID()
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, wrongTx); !errors.Is(err, ErrGeneration) {
			t.Fatal("receipt accepted a transaction that was never committed", err)
		}
		unrelated := m.BeginConfigApply()
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
			t.Fatal("receipt replay during another publication", err)
		}
		m.mu.Lock()
		fenced := m.configFence != nil
		m.mu.Unlock()
		unrelated()
		if !fenced {
			t.Fatal("an old receipt released another publication's fence")
		}
		fresh := enableObservedService(t, m, "web")
		barrier.release()
		<-done
		requireProjectionInventory(t, m, p, fresh.LeaseID)
		if fresh.LeaseID == old.LeaseID {
			t.Fatal("fixture did not publish a distinct run")
		}
		assertObservedWeb(t, m, "ready", "")
	})
}

func TestServiceListSeparatesDesiredAndActualListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := newObservedIngressManager(t, tcpIngressConfig)
		old := enableObservedService(t, m, "web")
		edited := strings.NewReplacer("protocol: tcp", "protocol: https", "port: 443", "port: 8443", "3773", "3777").Replace(tcpIngressConfig)
		writeIngressDeclaration(t, m, edited)
		rows, err := m.ServiceList(t.Context(), "web")
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		r := rows[0]
		if r.Committed || r.CommittedRevision != 1 || r.Listener == "ready" || r.Reason != "config_uncommitted" ||
			r.Desired != (ServiceDesired{Protocol: "https", Port: 8443, Target: "127.0.0.1:3777", Resume: "when-authorized"}) ||
			r.Actual == nil || *r.Actual != (ServiceActual{Protocol: "tcp", Port: 443, Target: "127.0.0.1:3773", LeaseID: old.LeaseID, LeaseRevision: 1, State: "open"}) {
			t.Fatalf("desired or actual listener was conflated: %+v actual=%+v", r, r.Actual)
		}
	})
}

func TestServiceListAndStatusExposeUncommittedDeletedApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := runningIngressService(t)
		if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
			t.Fatal("down", err)
		}
		edited, _, _ := strings.Cut(ingressFixtureConfig, "inbound:")
		writeIngressDeclaration(t, m, edited)
		disk, err := store.LoadRingServices(m.root)
		a := disk.Approvals["web"]
		if err != nil || a.ID == "" || !a.Paused {
			t.Fatal("retained approval", a, err)
		}
		for _, name := range []string{"", "web"} {
			rows, err := m.ServiceList(t.Context(), name)
			if err != nil || len(rows) != 1 {
				t.Fatal("service lookup", name, rows, err)
			}
			s := rows[0]
			if s.Name != "web" || !s.Approved || !s.Paused || s.ServiceRevision != a.Revision ||
				s.Resume != a.Resume || s.FQDN != a.FQDN || s.Committed || s.CommittedRevision != 1 ||
				s.Reason != "config_uncommitted" || s.Desired != (ServiceDesired{}) || s.Actual != nil {
				t.Fatalf("retained approval missing information: %+v", s)
			}
		}
		if _, err := m.ChangeService(t.Context(), "disable", "web", IngressApproval{}); err != nil {
			t.Fatal("disable", err)
		}
		if rows, err := m.ServiceList(t.Context(), ""); err != nil || len(rows) != 0 {
			t.Fatal("disabled orphan is still listed", rows, err)
		}
		if _, err := m.ServiceList(t.Context(), "web"); !errors.Is(err, ErrLeaseNotFound) {
			t.Fatal("disabled orphan is still queryable", err)
		}
	})
}

func TestSynchronousTCPServiceReturnsTypedCause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := newObservedIngressManager(t, tcpIngressConfig)
		openProjectionGate(t, m, 7445)
		plan, err := m.ServicePlan(t.Context(), "web")
		if err != nil || plan.Reason != "" {
			t.Fatal("plan", plan.Reason, err)
		}
		barrier := holdGatePublication(t, m.gates, false)
		defer barrier.release()
		var op IngressOperation
		done := asyncIngressAction(func() error {
			var err error
			op, err = m.ChangeService(t.Context(), "enable", "web", ingressConsent(plan))
			return err
		})
		<-barrier.entered
		m.mu.Lock()
		m.leaseHistoryLimit = len(m.retiredLeases)
		m.mu.Unlock()
		barrier.release()
		if err := <-done; op.State != "failed" || !errors.Is(err, ErrBudgetExhausted) {
			t.Fatal("TCP service swallowed typed error", op, err)
		}
		if queried, queryErr := m.Operation(t.Context(), op.OperationID, false); queryErr != nil || queried != op {
			t.Fatal("operation query returned the mutation error", queried, queryErr)
		}
	})
}

func TestTightenForApplyMonotone(t *testing.T) {
	t.Run("inbound source filter", testTightenForApplyInboundSourceFilter)
	synctest.Test(t, func(t *testing.T) {
		m, p, web, api := observedIngressServicesWithCapabilities(t, true, true)
		before := m.Snapshot()
		old := projectionPlan(m).config
		cfg := cloneRingConfig(old)
		cfg.Outbound.AllowedPeers = []string{"n-client", "n-added"}
		cfg.Outbound.Aliases = map[string]string{"new": "n-added"}
		cfg.Relay.Port++
		cfg.Relay.StaticEndpoints = []string{"127.0.0.1:3479"}
		cfg.Diagnostics.ActiveProbes = true
		cfg.Inbound.WarnBefore = time.Minute
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, []uint16{7443})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.TightenForApply(t.Context(), plan); err != nil {
			t.Fatal(err)
		}
		after := m.Snapshot()
		if after.Outbound.PolicyMode != before.Outbound.PolicyMode ||
			!slices.Equal(after.Outbound.AllowedPeers, before.Outbound.AllowedPeers) || len(after.Outbound.Aliases) != 0 ||
			after.Relay.Enabled || after.Relay.UDPPort != nil || len(after.Relay.StaticEndpoints) != 0 ||
			after.Diagnostics.Background || after.Deadline.NotAfterUnixMS > before.Deadline.NotAfterUnixMS {
			t.Fatal("configuration tighten expanded policy", after.Policy)
		}
		if m.gateProjection.Load().Config.WarnBefore != old.Inbound.WarnBefore ||
			!slices.Contains(m.gateProjection.Load().Reserved, 7443) {
			t.Fatal("candidate gate settings published before commit or reservation missing")
		}
		req := tcpTestGate()
		req.Name, req.ListenPort = "new-gate", 7445
		if _, err := m.OpenGate(t.Context(), wire.NewID(), after.AuthGeneration, req); !errors.Is(err, ErrGeneration) {
			t.Fatal("publication fence admitted a Gate", err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID, api.LeaseID)
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, ConfigCommitReceipt{Revision: 2, Digest: store.RingConfigDigest(cfg)}); !errors.Is(err, ErrGeneration) {
			t.Fatal("uncommitted config installed", err)
		}
	})
}

func testTightenForApplyInboundSourceFilter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		peers []string
		want  wire.SourceFilter
	}{
		{"narrow", []string{"n-client"}, wire.SourceFilter{State: "restricted", Peers: []string{"n-client"}}},
		{"widen", []string{"n-client", "n-ops", "n-added"}, wire.SourceFilter{State: "restricted", Peers: []string{"n-client", "n-ops"}}},
		{"omit", nil, wire.SourceFilter{State: "restricted", Peers: []string{"n-client", "n-ops"}}},
		{"disjoint", []string{"n-added"}, wire.SourceFilter{State: "empty_deny_all"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config := strings.Replace(tcpIngressConfig, "inbound:\n", "inbound:\n  allow_peers: [n-client, n-ops]\n", 1)
				m, p := newObservedIngressManager(t, config)
				gate := openProjectionGate(t, m, 7445)
				requireProjectionInventory(t, m, p, gate.LeaseID)
				cfg := cloneRingConfig(projectionPlan(m).config)
				cfg.Inbound.AllowPeers = tc.peers
				release := m.BeginConfigApply()
				defer release()
				plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := plan.policy.Inbound.GlobalSourceFilter; !sourceFilterEqual(got, tc.want) {
					t.Fatalf("planned global source filter = %+v, want %+v", got, tc.want)
				}
				if err := m.TightenForApply(t.Context(), plan); err != nil {
					t.Fatal(err)
				}
				if got := m.Snapshot().Inbound.GlobalSourceFilter; !sourceFilterEqual(got, tc.want) {
					t.Fatalf("live global source filter = %+v, want %+v", got, tc.want)
				}
				requireProjectionInventory(t, m, p)
			})
		})
	}
}

func TestInstallCommittedConfigRefreshesIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to time.Duration
		manual   string
	}{
		{name: "enable timeout", to: time.Minute},
		{name: "disable timeout", from: time.Minute},
		{name: "manual session", to: time.Minute, manual: "session"},
		{name: "manual capability", to: time.Minute, manual: "inbound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _, window := scheduledIngressFixtureWithIdleTimeout(t, tc.from)
				if tc.manual != "" {
					grantLimit(t, m, tc.manual == "inbound", 3*time.Minute)
				}
				// Let the old idle tracker accumulate proof before applying.
				time.Sleep(20 * time.Second)
				cfg := writeIngressDeclaration(t, m, scheduledIngressYAML(tc.to))
				ctx := t.Context()
				release := m.BeginConfigApply()
				defer release()
				plan, err := m.PlanAppliedConfig(ctx, cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := m.TightenForApply(ctx, plan); err != nil {
					t.Fatal(err)
				}
				m.mu.Lock()
				before := m.active.decision
				m.mu.Unlock()
				if before.IdleTimeout != tc.from {
					t.Fatalf("uncommitted idle timeout = %s, want %s", before.IdleTimeout, tc.from)
				}
				if err := m.InstallCommittedConfig(ctx, cfg, nil, commitIngressDeclaration(t, m, cfg)); err != nil {
					t.Fatal(err)
				}
				m.mu.Lock()
				after := m.active.decision
				m.mu.Unlock()
				want := tc.to
				if tc.manual != "" {
					want = 0
				}
				if after.CurrentWindow == nil || after.CurrentWindow.InstanceID != window.SuppressedWindowID || after.IdleTimeout != want {
					t.Fatalf("committed window = %+v, timeout = %s, want %s, %s", after.CurrentWindow, after.IdleTimeout, window.SuppressedWindowID, want)
				}
				if after.Effective != before.Effective || after.Deadline != before.Deadline ||
					after.CapabilityDeadlines != before.CapabilityDeadlines || after.ShouldRunPlugin != before.ShouldRunPlugin ||
					after.SliceEnd != before.SliceEnd || after.RotateAt != before.RotateAt {
					t.Fatal("installing schedule metadata changed live authority")
				}

				time.Sleep(59 * time.Second)
				synctest.Wait()
				if !m.Snapshot().Effective.Inbound {
					t.Fatal("inbound stopped before the new idle timeout elapsed")
				}
				time.Sleep(3 * time.Second)
				if want > 0 {
					checkIngressIdleStop(t, m, window)
				} else if s := m.Snapshot(); !s.Effective.Inbound || s.SuppressedWindowID != "" {
					t.Fatalf("idle timeout suppressed the authorized run: %s %+v", s.Phase, s.RingSuppression)
				}
			})
		})
	}
}
