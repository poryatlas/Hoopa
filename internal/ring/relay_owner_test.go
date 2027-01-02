package ring

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestRelaySampleConcurrentGenerationChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := relayOptions()
		old := o.Binding.AuthGeneration
		now := time.Now().UTC()
		entered, release := make(chan struct{}), make(chan struct{})
		o.Sessions = relayReader(func(_ context.Context, gen uint64, _ wire.Page) (wire.RelaySessionsResponse, error) {
			if gen == old {
				close(entered)
				<-release
			}
			return relayReport(now, 0), nil
		})
		o.Idle = &IdleTracker{}
		o.Activity = func() (EffectiveDecision, ActivitySnapshot) {
			return EffectiveDecision{Effective: wire.Capabilities{Relay: true}}, ActivitySnapshot{Complete: true}
		}
		o.OnIdle = func(store.RingSuppression) { t.Error("stale sample triggered idle") }
		r := NewRelayCoordinator(o)
		r.active, r.bound = true, true
		prior := relaySampleBaseline{lastSample: now.Add(-RelaySampleInterval), lastObservation: now.Add(-RelaySampleInterval), observationGeneration: 9}
		r.baseline = prior
		done := asyncIngressAction(func() error {
			_, err := r.SampleOnce(t.Context())
			return err
		})
		<-entered
		r.SetAuthGeneration(old + 1)
		close(release)
		if err := <-done; !errors.Is(err, ErrGeneration) {
			t.Fatal(err)
		}
		if got := r.Status(); got.AuthGeneration != old+1 || !got.SampleAt.IsZero() || r.baseline != prior {
			t.Fatal("old generation updated sample state", got)
		}
		if got, err := r.SampleOnce(t.Context()); err != nil || got.AuthGeneration != old+1 || !got.BaselinePresent {
			t.Fatal("new generation sample failed", got, err)
		}
	})
}

func testRelayOwner(m *Manager, gen uint64) (*relayOwner, RelayBinding) {
	b := RelayBinding{InstanceID: m.child.id, AuthGeneration: m.state.AuthGeneration, ServiceGeneration: gen, UDPPort: 4321}
	owner := &relayOwner{Child: m.child, InstanceID: b.InstanceID, ServiceGeneration: b.ServiceGeneration, authGeneration: b.AuthGeneration}
	o := relayOptions()
	o.Binding = b
	o.armRevocation = owner.arm
	o.Seal = func() { m.sealForRelay(owner, b) }
	o.Revoke = func(ctx context.Context, binding RelayBinding) (wire.RevokeResponse, error) {
		return m.revokeRelayFromCoordinator(ctx, owner, binding)
	}
	o.forceReapByDeadline = func(binding RelayBinding, end time.Time) {
		m.forceReapRelay(owner, binding, end)
	}
	owner.Coordinator = NewRelayCoordinator(o)
	return owner, b
}

func TestRelayOldCoordinatorCannotReapReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p := newIngressFixture(t)
		old, oldBinding := testRelayOwner(m, 1)
		replacement, newBinding := testRelayOwner(m, 2)
		var kills atomic.Int32
		p.c.kill = func() { kills.Add(1); p.Close() }
		m.mu.Lock()
		m.activeRelayOwner, m.relay = old, old.Coordinator
		m.mu.Unlock()

		// A termination task may already be armed when the replacement
		// commits on the same process and reuses the same UDP port.
		watch := old.arm(time.Now().Add(HardExitWatchdog))
		_ = old.armIdle(oldBinding.AuthGeneration, watch.proof.Deadline)
		old.retire()
		m.mu.Lock()
		m.activeRelayOwner, m.relay = replacement, replacement.Coordinator
		m.lastRelayStatus = RingRelayStatus{RelayBinding: newBinding, Revocation: relayProof()}
		m.active.decision.CurrentWindow = &WindowInstance{InstanceID: "current"}
		m.active.decision.IdleTimeout = time.Minute
		m.mu.Unlock()
		if _, err := m.revokeRelayFromCoordinator(t.Context(), old, oldBinding); !errors.Is(err, ErrUnconfirmed) {
			t.Fatal("reused another service's receipt", err)
		}
		m.handleRelayIdle(old, oldBinding, store.RingSuppression{SuppressedWindowID: "current", SuppressionEnd: time.Now().Add(time.Hour)})
		m.forceReapRelay(old, oldBinding, watch.proof.Deadline)
		<-time.After(HardExitWatchdog + time.Millisecond)
		synctest.Wait()
		m.mu.Lock()
		same := m.child == p.c && m.activeRelayOwner == replacement && m.state.AuthGeneration == newBinding.AuthGeneration && !m.closed
		m.mu.Unlock()
		if !same || p.c.exited() || kills.Load() != 0 {
			t.Fatal("old coordinator affected replacement")
		}
	})
}

type relayReapPlugin struct {
	*ingressTestPlugin
	failure string
}

func (p *relayReapPlugin) PolicyRevoke(ctx context.Context, req wire.RevokeRequest) (wire.RevokeResponse, error) {
	resp, err := p.ingressTestPlugin.PolicyRevoke(ctx, req)
	if p.failure != "never-bound" {
		resp.RelayRevocation = relayProof()
	}
	return resp, err
}

func (p *relayReapPlugin) Shutdown(context.Context, uint64, wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	switch p.failure {
	case "shutdown-error":
		return wire.ShutdownResponse{}, io.ErrUnexpectedEOF
	case "not-closing":
		return wire.ShutdownResponse{}, nil
	default:
		return wire.ShutdownResponse{Closing: true}, nil
	}
}

func (p *relayReapPlugin) Close() {
	if p.failure != "reap-timeout" {
		p.ingressTestPlugin.Close()
	}
}

func TestRelayWakeRequiresConfirmedReap(t *testing.T) {
	t.Run("confirmed-before-bind", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, p := newIngressFixture(t)
			owner, _ := testRelayOwner(m, 1)
			p.c.PluginTransport = &relayReapPlugin{ingressTestPlugin: p, failure: "never-bound"}
			m.mu.Lock()
			m.pendingRelayOwner = owner
			m.mu.Unlock()
			if err := owner.Coordinator.Revoke(t.Context()); err != nil {
				t.Fatal(err)
			}
			if m.child != nil || !p.c.reaped() || m.pendingRelayOwner != nil || m.closed {
				t.Fatal("verified pre-bind exit did not release ownership")
			}
		})
	})
	for _, failure := range []string{"shutdown-error", "not-closing", "reap-timeout", "reap-error"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, p := newIngressFixture(t)
				owner, binding := testRelayOwner(m, 1)
				c := p.c
				c.PluginTransport = &relayReapPlugin{ingressTestPlugin: p, failure: failure}
				c.kill = func() {}
				if failure == "reap-error" {
					c.reapErr = io.ErrUnexpectedEOF
				}
				defer p.Close()
				m.mu.Lock()
				if failure == "reap-timeout" {
					m.pendingRelayOwner = owner
					owner.commitSent = true
				} else {
					m.activeRelayOwner, m.relay = owner, owner.Coordinator
					m.state.Effective.Relay = true
				}
				m.mu.Unlock()
				if err := owner.Coordinator.Revoke(t.Context()); !errors.Is(err, ErrUnconfirmed) {
					t.Fatal("sleep acknowledged without confirmed exit", err)
				}
				m.handleWake()
				if _, ok := m.reconcileWake(t.Context(), m.clock.current.Load(), wakeMarker{}); ok {
					t.Fatal("wake released the unconfirmed child")
				}
				synctest.Wait()
				m.mu.Lock()
				retained := m.closed && m.child == c && (m.pendingRelayOwner == owner || m.activeRelayOwner == owner)
				recorded := m.lastRelayStatus.ServiceGeneration == binding.ServiceGeneration
				m.mu.Unlock()
				if !retained || recorded {
					t.Fatal("incomplete sleep left a reusable revocation receipt")
				}
				m.launch = func(context.Context) (*child, error) {
					t.Error("launched a new instance after failed sleep revocation")
					return nil, ErrUnconfirmed
				}
				if err := m.SetMode(t.Context(), ModeRequest{Up: true, Expected: m.Snapshot().AuthGeneration}); err == nil {
					t.Fatal("Up succeeded during unconfirmed sleep")
				}
			})
		})
	}
}
