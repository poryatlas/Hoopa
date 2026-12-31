package platform_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
)

// This monitor models a blocking inhibitor. It does not claim that the
// current host can actually hold suspend or intercept the first wake packet.
type simulatedInhibitor struct {
	preSleep func(context.Context) error
	wake     func()
}

func (*simulatedInhibitor) Supported() bool { return true }
func (m *simulatedInhibitor) Start(_ context.Context, preSleep func(context.Context) error, wake func()) error {
	m.preSleep, m.wake = preSleep, wake
	return nil
}

func TestSleepWakePreSleepBarrier(t *testing.T) {
	before, err := platform.BoottimeNow()
	if err != nil || before <= 0 {
		t.Fatal(before, err)
	}
	after, err := platform.BoottimeNow()
	if err != nil || after < before {
		t.Fatal(before, after, err)
	}
	native := platform.PreSleepGuard{}
	if !native.Supported() && !errors.Is(native.Start(t.Context(), nil, nil), platform.ErrPreSleepUnproven) {
		t.Fatal("unverified host accepted a suspend guard")
	}
	unproven := platform.PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "missing-dbus.sock")}
	if unproven.Supported() || !errors.Is(unproven.Start(t.Context(), nil, nil), platform.ErrPreSleepUnproven) {
		t.Fatal("missing D-Bus socket must fail closed")
	}
	monitor := &simulatedInhibitor{}
	var steps []string
	var admitted bool
	c := ring.NewRelayCoordinator(ring.RelayOptions{
		Binding: ring.RelayBinding{InstanceID: "child", AuthGeneration: 5, ServiceGeneration: 2, UDPPort: 4321},
		Monitor: monitor, GrantVerified: true, GrantFresh: true,
		Bind: func(context.Context, ring.RelayBinding) error {
			if monitor.preSleep == nil {
				t.Fatal("bound before inhibitor registration")
			}
			admitted = true
			return nil
		},
		Seal: func() { admitted = false; steps = append(steps, "seal") },
		Revoke: func(context.Context, ring.RelayBinding) (wire.RevokeResponse, error) {
			if admitted {
				t.Error("admission remained open")
			}
			steps = append(steps, "sessions_zero", "prefs_cleared", "udp_released")
			return wire.RevokeResponse{RelayRevocation: wire.RelayRevocation{SessionsZero: new(true), PrefsCleared: new(true), UDPReleased: new(true)}}, nil
		},
		ForceReap: func(ring.RelayBinding) { t.Error("unexpected force reap") },
		OnWake: func() {
			if admitted {
				t.Error("admission open on wake")
			}
			steps = append(steps, "wake_denied")
		},
	})
	if err := c.Enable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := monitor.preSleep(t.Context()); err != nil {
		t.Fatal(err)
	}
	steps = append(steps, "suspend")
	monitor.wake()
	if err := c.Enable(t.Context()); !errors.Is(err, ring.ErrGeneration) {
		t.Fatal("old grant reused", err)
	}
	if !slices.Equal(steps, []string{"seal", "sessions_zero", "prefs_cleared", "udp_released", "suspend", "wake_denied"}) {
		t.Fatal(steps)
	}
}
