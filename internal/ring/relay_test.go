package ring

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type relayMonitor struct {
	err   error
	sleep func(context.Context) error
	wake  func()
}

func (*relayMonitor) Supported() bool { return true }
func (m *relayMonitor) Start(_ context.Context, sleep func(context.Context) error, wake func()) error {
	m.sleep, m.wake = sleep, wake
	return m.err
}

func relayProof() wire.RelayRevocation {
	return wire.RelayRevocation{SessionsZero: new(true), PrefsCleared: new(true), UDPReleased: new(true)}
}

func relayOptions() RelayOptions {
	return RelayOptions{
		Binding:       RelayBinding{InstanceID: "child", AuthGeneration: 12, ServiceGeneration: 9, UDPPort: 4321},
		GrantVerified: true, GrantFresh: true, Monitor: &relayMonitor{},
		Bind: func(context.Context, RelayBinding) error { return nil },
		Seal: func() {}, ForceReap: func(RelayBinding) {},
		Revoke: func(context.Context, RelayBinding) (wire.RevokeResponse, error) {
			return wire.RevokeResponse{RelayRevocation: relayProof()}, nil
		},
	}
}

func TestRelayAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*RelayOptions)
		want   error
	}{
		{"native_guard", func(o *RelayOptions) {
			o.Monitor = platform.PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "missing.sock")}
		}, ErrRelaySuspendGuardUnavailable},
		{"nil_guard", func(o *RelayOptions) { o.Monitor = nil }, ErrRelaySuspendGuardUnavailable},
		{"registration", func(o *RelayOptions) { o.Monitor = &relayMonitor{err: platform.ErrPreSleepUnproven} }, ErrRelaySuspendGuardUnavailable},
		{"grant", func(o *RelayOptions) { o.GrantVerified = false }, ErrRelayUnavailable},
		{"disabled", func(o *RelayOptions) { o.NodeAttrDisableRelayServer = true }, ErrRelayUnavailable},
		{"stale", func(o *RelayOptions) { o.GrantFresh = false }, ErrRelayUnavailable},
		{"zero", func(o *RelayOptions) { o.Binding.UDPPort = 0 }, wire.ErrInvalidRequest},
		{"privileged", func(o *RelayOptions) { o.Binding.UDPPort = 1023 }, wire.ErrInvalidRequest},
		{"reserved", func(o *RelayOptions) { o.Reserved = []uint16{4321} }, ErrReservedPort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := relayOptions()
			o.Bind = func(context.Context, RelayBinding) error { t.Fatal("bound on refusal"); return nil }
			tc.change(&o)
			if err := NewRelayCoordinator(o).Enable(t.Context()); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
}

func TestRelayRevocation(t *testing.T) {
	for _, name := range []string{"complete", "sessions", "prefs", "udp", "contradiction", "timeout"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := relayOptions()
				var sealed bool
				var calls, reaps int
				o.Seal = func() { sealed = true }
				o.ForceReap = func(b RelayBinding) {
					if b != o.Binding {
						t.Error(b)
					}
					reaps++
				}
				o.Revoke = func(ctx context.Context, b RelayBinding) (wire.RevokeResponse, error) {
					if !sealed || b != o.Binding {
						t.Error("incorrect revocation fence", b)
					}
					calls++
					resp := wire.RevokeResponse{RelayRevocation: relayProof()}
					switch name {
					case "sessions":
						resp.RelayRevocation.SessionsZero = nil
					case "prefs":
						resp.RelayRevocation.PrefsCleared = new(false)
					case "udp":
						resp.RelayRevocation.UDPReleased = nil
					case "contradiction":
						resp.Bindings.RelayUDPPort = &b.UDPPort
					case "timeout":
						<-ctx.Done()
					}
					return resp, nil
				}
				r := NewRelayCoordinator(o)
				if err := r.Enable(t.Context()); err != nil {
					t.Fatal(err)
				}
				err := o.Monitor.(*relayMonitor).sleep(t.Context())
				synctest.Wait()
				if name == "complete" {
					if err != nil || reaps != 0 || !*r.Revocation().UDPReleased {
						t.Fatal(err, reaps)
					}
				} else if !errors.Is(err, ErrUnconfirmed) || reaps != 1 {
					t.Fatal(err, reaps)
				}
				if err != r.Revoke(t.Context()) || calls != 1 {
					t.Fatal("duplicate revocation", calls)
				}
				o.Monitor.(*relayMonitor).wake()
				if err = r.Enable(t.Context()); err != ErrGeneration {
					t.Fatal("reused generation", err)
				}
			})
		})
	}
}

type relayReader func(context.Context, uint64, wire.Page) (wire.RelaySessionsResponse, error)

func (f relayReader) RelaySessions(ctx context.Context, g uint64, p wire.Page) (wire.RelaySessionsResponse, error) {
	return f(ctx, g, p)
}

func relayReport(at time.Time, n uint64) wire.RelaySessionsResponse {
	return wire.RelaySessionsResponse{
		RelayState: "enabled", ReportedUDPPort: new(uint16(4321)), ObservationGeneration: 9,
		SampleAtUnixMS: new(uint64(at.UnixMilli())), SessionCount: 1, ActiveCount: &n, Coverage: "complete",
		Items: []wire.RelaySession{{SessionAlias: "opaque", Active: new(n != 0), PacketsTXDelta: &n, OverlayBytesTXDelta: new(100 * n),
			DirectionalDeltas: &wire.DirectionalDeltas{ClientAToBPacketsTXDelta: &n, ClientAToBOverlayBytesTXDelta: new(100 * n), ClientBToAPacketsTXDelta: new(uint64(0)), ClientBToAOverlayBytesTXDelta: new(uint64(0))}}},
	}
}

func TestRelaySampleBaseline(t *testing.T) {
	var baseline relaySampleBaseline
	binding := relayOptions().Binding
	at := time.Now().UTC()
	next := func(change func(*wire.RelaySessionsResponse)) RingRelayStatus {
		at = at.Add(RelaySampleInterval)
		resp := relayReport(at, 1)
		if change != nil {
			change(&resp)
		}
		return baseline.observe(binding, resp, at)
	}
	unknown := func(s RingRelayStatus) {
		t.Helper()
		if s.BaselinePresent || s.ActiveCount != nil || s.PacketsTXDelta != nil || s.OverlayBytesTXDelta != nil || s.DirectionalDeltas != nil {
			t.Fatal("invented delta", s)
		}
	}
	unknown(next(nil))
	s := next(nil)
	if !s.BaselinePresent || *s.ActiveCount != 1 || *s.PacketsTXDelta != 1 || *s.OverlayBytesTXDelta != 100 || *s.DirectionalDeltas.ClientAToBOverlayBytesTXDelta != 100 {
		t.Fatal(s)
	}
	unknown(next(func(p *wire.RelaySessionsResponse) { p.ActiveCount = nil; p.Items[0].PacketsTXDelta = nil }))
	if !next(nil).BaselinePresent {
		t.Fatal("no recovery after reset")
	}
	unknown(next(func(p *wire.RelaySessionsResponse) { p.Items[0].OverlayBytesTXDelta = nil }))
	at = at.Add(RelaySampleInterval)
	s = next(nil)
	unknown(s)
	if !s.Gap {
		t.Fatal("missed interval")
	}
	s = next(func(p *wire.RelaySessionsResponse) { p.SessionCount = 257 })
	unknown(s)
	if !s.Gap || s.Coverage != "partial" {
		t.Fatal(s)
	}
	unknown(next(nil))
	s = next(func(p *wire.RelaySessionsResponse) {
		p.SampleAtUnixMS = new(uint64(at.Add(-16 * time.Second).UnixMilli()))
	})
	unknown(s)
	if s.Freshness != "stale" || !s.Gap {
		t.Fatal(s)
	}
}

func TestRelayLiveIdleFeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now().UTC()
		end := start.Add(time.Hour)
		o := relayOptions()
		d := EffectiveDecision{ShouldRunPlugin: true, Effective: wire.Capabilities{Relay: true}, IdleTimeout: time.Minute,
			CurrentWindow: &WindowInstance{StartsAt: start, EndsAt: end, InstanceID: "window"}, Deadline: *policyDeadline(start, end)}
		o.Idle = &IdleTracker{}
		o.Activity = func() (EffectiveDecision, ActivitySnapshot) { return d, ActivitySnapshot{Complete: true} }
		var stopped []store.RingSuppression
		o.OnIdle = func(s store.RingSuppression) {
			if time.Since(start) != 160*time.Second {
				t.Error("activity or lost sample counted as idle", time.Since(start))
			}
			stopped = append(stopped, s)
		}
		var calls int
		o.Sessions = relayReader(func(_ context.Context, g uint64, p wire.Page) (wire.RelaySessionsResponse, error) {
			if g != 12 || p.Limit != 256 || time.Since(start) != time.Duration(calls)*5*time.Second {
				t.Error(g, p, calls, time.Since(start))
			}
			calls++
			var n uint64
			if time.Since(start) <= time.Minute {
				n = 1
			}
			if time.Since(start) == 90*time.Second {
				return wire.RelaySessionsResponse{}, errors.New("missing report")
			}
			return relayReport(time.Now(), n), nil
		})
		r := NewRelayCoordinator(o)
		if err := r.Enable(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer r.Revoke(t.Context())
		synctest.Wait()
		time.Sleep(160 * time.Second)
		synctest.Wait()
		if calls != 33 || len(stopped) != 1 || stopped[0].SuppressedWindowID != "window" || !stopped[0].SuppressionEnd.Equal(end) {
			t.Fatal(calls, stopped)
		}
	})
}

func TestRelaySuspendDuringBind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := relayOptions()
		binding := make(chan struct{})
		o.Bind = func(ctx context.Context, _ RelayBinding) error {
			close(binding)
			<-ctx.Done()
			return ctx.Err()
		}
		r := NewRelayCoordinator(o)
		result := make(chan error, 1)
		go func() { result <- r.Enable(t.Context()) }()
		<-binding
		if err := o.Monitor.(*relayMonitor).sleep(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		s := r.Status()
		if s.Effective == nil || *s.Effective || s.Revocation.UDPReleased == nil || !*s.Revocation.UDPReleased {
			t.Fatal(s)
		}
	})
}
