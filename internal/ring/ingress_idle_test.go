package ring

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const scheduledIngressConfig = `schema_version: v2
mode: inbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
schedule:
  timezone: UTC
  idle_timeout: 1m
  windows:
    - {id: first, days: [sat], start: "00:00", end: "00:04"}
    - {id: next, days: [sat], start: "00:05", end: "00:10"}
`

func scheduledIngressFixture(t *testing.T) (*Manager, *ingressTestPlugin, store.RingSuppression) {
	t.Helper()
	return scheduledIngressFixtureWithIdleTimeout(t, time.Minute)
}

// synctest starts at Saturday midnight UTC. Use the regular schedule,
// watcher and baseline paths, with no explicit override of the idle policy.
func scheduledIngressFixtureWithIdleTimeout(t *testing.T, idle time.Duration) (*Manager, *ingressTestPlugin, store.RingSuppression) {
	t.Helper()
	yaml := scheduledIngressYAML(idle)
	initial, _ := newRetryFixture(t, yaml, nil)
	daemon, err := initial.paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.Close()
	lock, err := initial.paths.LockConfig(true)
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
	if err := initial.disk.ArmTemplate(initial.Snapshot().Binding, store.RingArmedTemplateFromConfig(cfg)); err != nil {
		t.Fatal(err)
	}
	m, p := restartIngressManager(t, initial)
	m.baseline(m.Snapshot().AuthGeneration)
	synctest.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil || m.active.decision.CurrentWindow == nil || m.active.decision.IdleTimeout != idle || !m.state.Effective.Inbound {
		t.Fatal("missing scheduled inbound authority")
	}
	w := m.active.decision.CurrentWindow
	return m, p, store.RingSuppression{SuppressedWindowID: w.InstanceID, SuppressionEnd: w.EndsAt}
}

func scheduledIngressYAML(idle time.Duration) string {
	return strings.Replace(scheduledIngressConfig, "idle_timeout: 1m", "idle_timeout: "+idle.String(), 1)
}

func checkIngressIdleStop(t *testing.T, m *Manager, want store.RingSuppression) {
	t.Helper()
	synctest.Wait()
	s := m.Snapshot()
	if s.Phase != "stopped" || s.InstanceID != "" || s.Effective != (wire.Capabilities{}) ||
		len(s.Inbound.ActiveLeases) != 0 || s.RingSuppression != want || s.ManualStop.Active {
		t.Fatal("expected current-window idle stop", s.Phase, s.Effective, s.RingSuppression, want)
	}
	disk, err := m.disk.Snapshot()
	if err != nil || disk.RingSuppression != want {
		t.Fatal("suppression was not durable", disk.RingSuppression, err)
	}
}

func TestIngressIdleUnpublished(t *testing.T) {
	for _, reason := range []string{"provisioning", "waiting_target"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p, window := scheduledIngressFixture(t)
				p.delayUntilCancelled = reason == "provisioning"
				op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
				if err != nil {
					t.Fatal(err)
				}
				if reason == "waiting_target" {
					// Start with a genuinely approved service. On restart
					// the same port has no identifiable listener.
					checkIngressOperation(t, m, op, "succeeded")
					m, p = restartIngressManager(t, m)
					p.setProof("")
					m.baseline(m.Snapshot().AuthGeneration)
				}
				time.Sleep(59 * time.Second)
				synctest.Wait()
				if s := m.Snapshot(); !s.Effective.Inbound || len(s.Inbound.ActiveLeases) != 0 {
					t.Fatal("premature idle stop or unexpected publication")
				}
				if reason == "provisioning" {
					checkIngressOperation(t, m, op, "provisioning")
					if len(p.prepares) != 1 {
						t.Fatal("missing outstanding certificate operation")
					}
				} else {
					assertObservedWeb(t, m, "closed", "waiting_target")
					if len(p.prepares) != 0 {
						t.Fatal("missing target started certificate operation")
					}
				}
				time.Sleep(3 * time.Second)
				checkIngressIdleStop(t, m, window)
				if reason == "provisioning" {
					// The fake returns ready only after cancellation.
					checkIngressOperation(t, m, op, "cancelled")
					cancelled := len(p.cancels) == 1 && p.cancels[0].OperationID == op.OperationID
					if !cancelled && p.c.inboundRevoked.Load() == 0 {
						t.Fatal("certificate permit survived idle stop")
					}
				}
				next, ready := restartIngressManager(t, m)
				before := next.Snapshot().AuthGeneration
				next.baseline(before)
				time.Sleep(time.Until(window.SuppressionEnd) - time.Second)
				checkIngressIdleStop(t, next, window)
				if next.Snapshot().AuthGeneration != before {
					t.Fatal("restored dependency bypassed idle suppression")
				}
				// The next scheduled boundary may authorize a fresh run.
				time.Sleep(64 * time.Second)
				synctest.Wait()
				live := next.Snapshot().Inbound.ActiveLeases
				if len(live) != 1 || live[0].LeaseID == op.LeaseID || len(ready.prepares) != 1 || next.Snapshot().SuppressedWindowID != "" {
					t.Fatal("next window did not authorize a fresh run", next.Snapshot().Phase, live)
				}
			})
		})
	}
}

func TestIngressIdlePublishedWithoutTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p, window := scheduledIngressFixture(t)
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
		if err != nil {
			t.Fatal(err)
		}
		checkIngressOperation(t, m, op, "succeeded")
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		s := m.Snapshot()
		if s.SuppressedWindowID != "" || len(s.Inbound.ActiveLeases) != 1 || s.Inbound.ActiveLeases[0].LeaseID != op.LeaseID || len(p.prepares) != 1 {
			t.Fatal("idle policy stopped or replaced a published listener", s.Phase)
		}
		assertObservedWeb(t, m, "ready", "")
		if _, err := m.ChangeService(t.Context(), "pause", "web", IngressApproval{}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(59 * time.Second)
		synctest.Wait()
		if !m.Snapshot().Effective.Inbound {
			t.Fatal("time with an open listener counted toward idle timeout")
		}
		time.Sleep(3 * time.Second)
		checkIngressIdleStop(t, m, window)
	})
}

func TestLateOperationCancelAfterIdlePreservesApprovalAndResumedRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, first, window := scheduledIngressFixture(t)
		first.delayUntilCancelled = true
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
		if err != nil {
			t.Fatal(err)
		}
		checkIngressOperation(t, m, op, "provisioning")
		before, err := store.LoadRingServices(m.root)
		if err != nil {
			t.Fatal(err)
		}
		approval := before.Approvals["web"]
		if approval.ID == "" || approval.Paused {
			t.Fatalf("expected an active approval, got %+v", approval)
		}

		time.Sleep(62 * time.Second)
		checkIngressIdleStop(t, m, window)
		terminal := checkIngressOperation(t, m, op, "cancelled")
		checkLateCancel := func() {
			t.Helper()
			got, err := m.Operation(t.Context(), op.OperationID, true)
			if err != nil || got != terminal {
				t.Fatalf("late cancel = %+v, %v, want %+v", got, err, terminal)
			}
			disk, err := store.LoadRingServices(m.root)
			if err != nil || disk.Revision != before.Revision || disk.Approvals["web"] != approval {
				t.Fatalf("late cancel changed the durable approval: %+v, %v", disk, err)
			}
		}
		checkLateCancel()

		next := &ingressTestPlugin{
			retryTestPluginStateful: limitsPlugin(),
			domain:                  ingressTestDomain, certDomain: ingressTestDomain,
			proof: first.proof, certState: "ready",
		}
		next.c.PluginTransport = next
		m.serial.Lock()
		m.launch = func(context.Context) (*child, error) { return next.c, nil }
		m.serial.Unlock()
		time.Sleep(time.Until(window.SuppressionEnd) + 64*time.Second)
		synctest.Wait()
		live := m.Snapshot()
		if live.InstanceID != next.c.id || len(live.Inbound.ActiveLeases) != 1 ||
			live.Inbound.ActiveLeases[0].LeaseID == op.LeaseID || len(next.prepares) != 1 {
			t.Fatalf("next window did not resume the approved service: %s %+v", live.Phase, live.Inbound.ActiveLeases)
		}

		fire := captureStopTimer(t, m)
		checkLateCancel()
		m.mu.Lock()
		var published *ingressWork
		for _, w := range m.ingress.operations {
			if w.leaseID == live.Inbound.ActiveLeases[0].LeaseID {
				published = w
				break
			}
		}
		m.mu.Unlock()
		if published == nil {
			t.Fatal("resumed operation missing from history")
		}
		got, err := m.Operation(t.Context(), published.id, true)
		if err != nil || got.State != "succeeded" {
			t.Fatal("same-instance completed operation accepted cancellation", got, err)
		}
		if _, err := m.Operation(t.Context(), wire.NewID(), true); !errors.Is(err, ErrLeaseNotFound) {
			t.Fatal("unknown operation did not fail", err)
		}
		if _, err := m.ChangeService(t.Context(), "pause", "absent", IngressApproval{}); !errors.Is(err, ErrLeaseNotFound) {
			t.Fatal("unknown service did not fail", err)
		}
		if _, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{LeaseID: wire.NewID()}, false); !errors.Is(err, ErrLeaseNotFound) {
			t.Fatal("unknown Gate did not fail", err)
		}
		select {
		case callback := <-fire:
			callback()
			t.Fatal("late or invalid target armed a watchdog")
		default:
		}
		time.Sleep(HardExitWatchdog)
		synctest.Wait()
		after := m.Snapshot()
		if after.InstanceID != live.InstanceID || after.AuthGeneration != live.AuthGeneration ||
			len(after.Inbound.ActiveLeases) != 1 || after.Inbound.ActiveLeases[0].LeaseID != live.Inbound.ActiveLeases[0].LeaseID {
			t.Fatalf("late cancel disturbed the resumed listener: %s %+v", after.Phase, after.Inbound.ActiveLeases)
		}
	})
}
