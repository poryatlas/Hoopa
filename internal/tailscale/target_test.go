package tailscale

import (
	"errors"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4GateTargetsProtectCurrentAndDesiredListeners(t *testing.T) {
	cfg := store.TailscaleConfig{Mode: "userspace"}
	cfg.Userspace.Outbound.Enabled = true
	cfg.Userspace.Outbound.Listen = "127.0.0.1:18004"
	ctx := TargetValidationContext{
		Config: cfg, DaemonListen: "127.0.0.1:18001", ControllerListen: "[::1]:18002",
		LiveListeners: map[string]string{
			"live daemon": "localhost:18003", "private SOCKS": "127.0.0.1:18005",
			"live controller": "0.0.0.0:18006", "live guard": "[::]:18007",
		},
		DesiredRoutePorts: map[uint16]string{18008: "desired"},
		PublishedRoutes: map[string]store.ActiveRouteState{
			"published": {ListenHost: "0.0.0.0", ListenPort: 18009, Status: "available"},
		},
	}
	for _, target := range []string{
		"http://[::1]:18001", "http://127.0.0.1:18002", "http://[::1]:18003",
		"http://127.0.0.1:18004", "http://[::1]:18005", "http://127.0.0.1:18006",
		"http://127.0.0.1:18007", "http://[::1]:18008", "http://127.0.0.1:18009",
	} {
		t.Run(target, func(t *testing.T) {
			_, err := ValidateAndResolveOpen(OpenRequest{Name: "test", Target: target}, ctx)
			assertErrorCode(t, err, "gate_target_forbidden")
		})
	}
	lease, err := ValidateAndResolveOpen(OpenRequest{Name: "test", Route: "published"}, ctx)
	if err != nil || lease.Target != "127.0.0.1:18009" || lease.RouteName != "published" {
		t.Fatalf("route resolved to %+v, %v", lease, err)
	}
}

func assertErrorCode(t *testing.T, err error, want string) {
	t.Helper()
	var info *store.ErrorInfo
	if !errors.As(err, &info) || info.Code != want {
		t.Fatalf("error %v, want %s", err, want)
	}
}
