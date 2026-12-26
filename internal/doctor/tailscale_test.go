package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

func doctorSocketTempDir(t *testing.T) string {
	t.Helper()
	parent := ""
	// Leave room for MkdirTemp's suffix and the longest socket path in
	// these tests within Linux's 108-byte sockaddr_un.sun_path.
	if len(filepath.Join(os.TempDir(), "hdts-0123456789", "runtime", "tailscale-gate.sock")) >= 108 {
		parent = "/tmp"
	}
	dir, err := os.MkdirTemp(parent, "hdts-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func TestV4DoctorTailscale(t *testing.T) {
	t.Run("bare doctor emits zero tailscale JSON keys even when host socket exists", func(t *testing.T) {
		home := t.TempDir()
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		// Create an actual Unix socket file to simulate /var/run/tailscale/tailscaled.sock.
		sockPath := filepath.Join(doctorSocketTempDir(t), "tailscaled.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer ln.Close()

		tsRep, err := EvaluateTailscale(context.Background(), paths, TailscaleOptions{
			Explicit:   false,
			Offline:    false,
			HostSocket: sockPath,
			Env:        []string{"HTTP_PROXY=http://127.0.0.1:7890"},
		})
		if err != nil {
			t.Fatalf("EvaluateTailscale: %v", err)
		}
		if tsRep != nil {
			t.Fatalf("expected nil Tailscale report on bare doctor when tailscale.yaml absent, got %+v", tsRep)
		}

		// Verify marshaled doctor.Report has zero "tailscale" JSON key.
		rep := Report{Scope: "overview", Mode: "inspect", Tailscale: tsRep}
		rep.Reduce()
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("marshal report: %v", err)
		}
		if strings.Contains(string(raw), `"tailscale"`) {
			t.Fatalf("bare doctor JSON must not contain tailscale key: %s", string(raw))
		}
	})

	t.Run("explicit --tailscale --offline never invokes live RPC and emits offline advisories", func(t *testing.T) {
		home := t.TempDir()
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatalf("open config dir: %v", err)
		}
		defer cfgRoot.Close()

		// Create an insecure 0644 auth key file to trigger auth key advisory.
		badKey := filepath.Join(t.TempDir(), "bad.key")
		if err := os.WriteFile(badKey, []byte("tskey-auth-k1SecretPermTest\n"), 0o644); err != nil {
			t.Fatalf("write bad key: %v", err)
		}
		cfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Userspace: store.UserspaceNodeConfig{
				AuthKeyFile: badKey,
			},
			ExtraMihomoOutbounds: []store.ExtraMihomoOutbound{
				{Name: "corp", Hostname: "hoopa-corp"},
				{Name: "lab", AuthKeyFile: filepath.Join(t.TempDir(), "missing.key")},
			},
		}
		if err := store.WriteTailscaleConfig(cfgRoot, cfg); err != nil {
			t.Fatalf("write tailscale.yaml: %v", err)
		}

		liveCalled := false
		tsRep, err := EvaluateTailscale(context.Background(), paths, TailscaleOptions{
			Explicit: true,
			Offline:  true,
			Env:      []string{"HTTP_PROXY=http://127.0.0.1:7890", "NO_PROXY=127.0.0.1"},
			LiveFetch: func(ctx context.Context) (*tailscale.DiagnosticReport, error) {
				liveCalled = true
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("EvaluateTailscale: %v", err)
		}
		if liveCalled {
			t.Fatal("LiveFetch must NEVER be called under --offline")
		}
		if tsRep == nil {
			t.Fatal("expected non-nil Tailscale report")
		}
		if tsRep.Connectivity != nil {
			t.Fatalf("expected nil Connectivity under --offline, got %+v", tsRep.Connectivity)
		}
		for _, want := range []string{"ambient_proxy_hijack_risk", "tailscale_auth_key_insecure", "tailscale_auth_key_missing", "extra_outbound_state_uninitialized"} {
			if !slices.Contains(tsRep.Advisories, want) {
				t.Fatalf("expected advisory %q in %v", want, tsRep.Advisories)
			}
		}
		// Ensure secret value never leaks into serialized JSON.
		raw, _ := json.Marshal(tsRep)
		if !strings.Contains(string(raw), `"auth_key_configured":true`) || !strings.Contains(string(raw), `"auth_key_configured":false`) {
			t.Fatalf("auth-key declaration status missing from report: %s", raw)
		}
		if strings.Contains(string(raw), "tskey-auth-") {
			t.Fatalf("secret leaked in doctor report JSON: %s", string(raw))
		}
	})

	t.Run("host mode detects missing host socket and disabled coexistence", func(t *testing.T) {
		home := t.TempDir()
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatalf("open config dir: %v", err)
		}
		defer cfgRoot.Close()
		f := false
		cfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "host",
			Coexistence:   store.CoexistenceConfig{DirectTailnetCIDRs: &f, DirectTSNetSuffix: &f},
		}
		if err := store.WriteTailscaleConfig(cfgRoot, cfg); err != nil {
			t.Fatalf("write tailscale.yaml: %v", err)
		}

		// Missing host socket advisory.
		tsRep, err := EvaluateTailscale(context.Background(), paths, TailscaleOptions{
			Explicit:   false,
			Offline:    true,
			HostSocket: filepath.Join(t.TempDir(), "missing.sock"),
		})
		if err != nil || tsRep == nil {
			t.Fatalf("EvaluateTailscale: rep=%v err=%v", tsRep, err)
		}
		if !slices.Contains(tsRep.Advisories, "host_tailscaled_socket_missing") {
			t.Fatalf("expected host_tailscaled_socket_missing, got %v", tsRep.Advisories)
		}

		// Present host socket with coexistence disabled triggers advisory.
		sockPath := filepath.Join(doctorSocketTempDir(t), "host.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer ln.Close()
		tsRep2, err := EvaluateTailscale(context.Background(), paths, TailscaleOptions{
			Explicit:   false,
			Offline:    true,
			HostSocket: sockPath,
		})
		if err != nil || tsRep2 == nil {
			t.Fatalf("EvaluateTailscale 2: rep=%v err=%v", tsRep2, err)
		}
		if !slices.Contains(tsRep2.Advisories, "host_coexistence_disabled") {
			t.Fatalf("expected host_coexistence_disabled, got %v", tsRep2.Advisories)
		}
	})
}

func TestV4DoctorTailscaleOverall(t *testing.T) {
	for _, tc := range []struct {
		name, state, want, reason string
		advisories                []string
		leaseFailed, netcheck     bool
	}{
		{name: "healthy host", state: "running", want: "pass", reason: "ok"},
		{name: "host needs login", state: "needs_login", want: "warn", reason: "needs_login"},
		{name: "missing tailscale binary", state: "unavailable", want: "fail", reason: "unavailable"},
		{name: "invalid", state: "invalid", want: "fail", reason: "invalid"},
		{name: "degraded", state: "degraded", want: "warn", reason: "degraded"},
		{name: "explicit netcheck failed", state: "running", want: "warn", reason: "netcheck_error", netcheck: true},
		{name: "failed lease cleanup", state: "running", want: "fail", reason: GateCleanupFailed, leaseFailed: true},
		{name: "cleanup advisory", state: "running", want: "fail", reason: GateCleanupFailed, advisories: []string{GateCleanupFailed}},
		{name: "unreadable ownership", state: "running", want: "fail", reason: GateStateUnavailable, advisories: []string{GateStateUnavailable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := tailscale.DiagnosticReport{Mode: "host", ProviderState: tc.state, Advisories: tc.advisories}
			if tc.netcheck {
				live.Connectivity = &tailscale.ConnectivitySummary{NetcheckError: "netcheck exited with status 1"}
			}
			if tc.leaseFailed {
				live.Leases = []tailscale.LeaseView{{Name: "preview", CleanupFailed: true}}
			}
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ts, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{
				Explicit: true, Env: []string{},
				LiveFetch: func(context.Context) (*tailscale.DiagnosticReport, error) { return &live, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			requireTailscaleOutcome(t, ts, tc.want, tc.reason)
		})
	}
	t.Run("offline host socket has unknown provider state", func(t *testing.T) {
		home := doctorSocketTempDir(t)
		socket := filepath.Join(home, "host.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatal(err)
		}
		root, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if err := store.WriteTailscaleConfig(root, store.TailscaleConfig{Mode: "host"}); err != nil {
			t.Fatal(err)
		}
		ts, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{Explicit: true, Offline: true, Env: []string{}, HostSocket: socket})
		if err != nil {
			t.Fatal(err)
		}
		requireTailscaleOutcome(t, ts, "warn", "unknown")
	})
	t.Run("offline disabled baseline", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ts, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{
			Explicit: true, Offline: true,
			HostSocket: filepath.Join(paths.RuntimeDir, "missing.sock"),
			Env:        []string{"HTTP_PROXY=http://127.0.0.1:7890"},
		})
		if err != nil {
			t.Fatal(err)
		}
		requireTailscaleOutcome(t, ts, "pass", "ok")
	})
	t.Run("disabled with broken extra outbound", func(t *testing.T) {
		ts := &tailscale.DiagnosticReport{
			Mode: "disabled", ProviderState: "stopped", Advisories: []string{"extra_outbound_state_uninitialized"},
		}
		requireTailscaleOutcome(t, ts, "warn", "extra_outbound_state_uninitialized")
	})
}

func requireTailscaleOutcome(t *testing.T, ts *tailscale.DiagnosticReport, status, reason string) {
	t.Helper()
	report := Report{Scope: "overview", Mode: "inspect", Tailscale: ts}
	want := Complete
	if status == "fail" {
		want = Finding
	}
	if got := report.Reduce(); got != want || report.Overall != status || report.TailscaleCheck == nil ||
		report.TailscaleCheck.Status != status || report.TailscaleCheck.Reason != reason {
		t.Fatalf("outcome=%s overall=%s check=%+v report=%+v", got, report.Overall, report.TailscaleCheck, ts)
	}
}

func TestV4DoctorPrivateTailscaleOutboundHealth(t *testing.T) {
	for _, source := range []string{"live_daemon", "offline_snapshot"} {
		t.Run(source, func(t *testing.T) {
			report := Report{Scope: "overview", Routes: []RouteReport{NewRoute("tailnet", "pinned")}}
			payload := fmt.Sprintf(`{
				"source":%q,"latest_observed_at":null,"published_at":null,"subscriptions":[],
				"routes":[{"name":"tailnet","type":"pinned","node_availability":{
					"status":"ineligible","reason":"private_tailscale_outbound","last_probe_at":null}}]
			}`, source)
			if err := ProjectHealth(&report, []byte(payload), source, nil); err != nil {
				t.Fatal(err)
			}
			nodes := report.Routes[0].NodeAvailability
			if nodes.Status != "ineligible" || nodes.NodeDetails == nil || nodes.Reason != "private_tailscale_outbound" {
				t.Fatalf("private outbound health was lost: %+v", nodes)
			}
		})
	}
}

func TestV4DoctorTailscaleOmitsInteractiveAuthURL(t *testing.T) {
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := store.WriteTailscaleConfig(root, store.TailscaleConfig{Mode: "userspace"}); err != nil {
		t.Fatal(err)
	}

	for _, explicit := range []bool{false, true} {
		authURL := "https://login.example.test/device"
		original := tailscale.DiagnosticReport{Mode: "userspace", ProviderState: "needs_login", AuthURL: &authURL}
		rep, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{
			Explicit: explicit,
			LiveFetch: func(context.Context) (*tailscale.DiagnosticReport, error) {
				return &original, nil
			},
		})
		if err != nil || rep == nil || rep.AuthURL != nil || !slices.Contains(rep.Advisories, "userspace_not_authenticated") {
			t.Fatalf("doctor live report (explicit=%t): %+v (%v)", explicit, rep, err)
		}
		raw, err := json.Marshal(Report{Tailscale: rep})
		if err != nil || strings.Contains(string(raw), "auth_url") || strings.Contains(string(raw), authURL) {
			t.Fatalf("doctor JSON exposed interactive authentication: %s (%v)", raw, err)
		}
		if original.AuthURL == nil {
			t.Fatal("doctor changed the source report used by interactive callers")
		}
	}
}

func TestV4DoctorConfiguredHostSocket(t *testing.T) {
	paths, err := store.ResolvePaths(doctorSocketTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	sock := filepath.Join(filepath.Dir(paths.ConfigDir), "custom.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := store.TailscaleConfig{SchemaVersion: store.SchemaVersion, Mode: "host", Gate: store.GatePolicyConfig{HostSocket: sock}}
	if err := store.WriteTailscaleConfig(root, cfg); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		opts TailscaleOptions
		want bool
	}{
		{"configured", TailscaleOptions{Offline: true}, true},
		{"override", TailscaleOptions{Offline: true, HostSocket: sock + ".missing"}, false},
		{"prefer daemon observation", TailscaleOptions{LiveFetch: func(context.Context) (*tailscale.DiagnosticReport, error) {
			return &tailscale.DiagnosticReport{Coexistence: tailscale.CoexistenceSummary{HostSocketPresent: false}}, nil
		}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := EvaluateTailscale(context.Background(), paths, tc.opts)
			if err != nil || rep.Coexistence.HostSocketPresent != tc.want {
				t.Fatalf("report=%+v err=%v", rep, err)
			}
		})
	}
}

func TestV4DoctorOfflineProviderEvidence(t *testing.T) {
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.Close()
	disk, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	pid := os.Getpid()
	boot, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Hour)
	active := store.GateLease{
		Name: "web", TargetKind: "loopback", Target: "127.0.0.1:3000", Proto: "tcp",
		Port: 8443, OpenedAt: now, ExpiresAt: expires,
	}
	failed := active
	failed.Name, failed.Port, failed.CleanupFailed = "cleanup", 8444, true
	failed.ExpiresAt = now.Add(time.Minute)
	state := store.GateRuntimeState{
		Mode: "userspace", SocketPath: tailscale.GateSocketPath(paths),
		Process:        &store.GateProcessIdentity{BootID: boot, PID: pid, Starttime: start, UID: os.Geteuid(), ExeDev: dev, ExeIno: ino},
		OutboundActive: true, OutboundListen: "127.0.0.1:10855", IdentityMode: "persistent",
		Leases: map[string]store.GateLease{active.Name: active, failed.Name: failed},
	}
	if err := store.WriteGateRuntimeState(disk, state); err != nil {
		t.Fatal(err)
	}
	for _, desired := range []string{"mode: [\n", "schema_version: v1\nmode: disabled\n"} {
		if err := cfg.WriteFileAtomic(store.TailscaleFile, []byte(desired), 0600); err != nil {
			t.Fatal(err)
		}
		rep, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{
			Offline: true, Env: []string{}, Now: now,
			LiveFetch: func(context.Context) (*tailscale.DiagnosticReport, error) {
				t.Fatal("offline doctor attempted a live probe")
				return nil, nil
			},
		})
		if err != nil || rep == nil || rep.Mode != "userspace" || rep.ProviderState != "unknown" ||
			rep.Node.OutboundActive || rep.Node.OutboundListen != state.OutboundListen ||
			rep.ActiveGateLeases != 1 || rep.EarliestGateExpiry == nil || !rep.EarliestGateExpiry.Equal(expires) ||
			len(rep.Leases) != 2 || !rep.Leases[0].CleanupFailed || rep.Connectivity != nil {
			t.Fatalf("offline report for %q: %+v, %v", desired, rep, err)
		}
		wire, err := json.Marshal(rep)
		if err != nil || !strings.Contains(string(wire), `"cleanup_failed":true`) {
			t.Fatalf("retryable cleanup status missing from report: %s, %v", wire, err)
		}
		if strings.Contains(desired, "[") && !slices.Contains(rep.Advisories, "tailscale_config_unavailable") {
			t.Fatalf("missing config advisory: %v", rep.Advisories)
		}
		requireTailscaleOutcome(t, rep, "fail", GateCleanupFailed)
	}
	if err := disk.WriteFileAtomic(store.GateStateFile, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{Offline: true})
	if err != nil || rep == nil || rep.ProviderState != "unknown" ||
		ActiveGateLeaseCount(rep) != nil || rep.Leases != nil || rep.EarliestGateExpiry != nil {
		t.Fatalf("unreadable Gate state: %+v, %v", rep, err)
	}
}

func TestV4DoctorOfflineManagedGateSocket(t *testing.T) {
	home := doctorSocketTempDir(t)
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	runtime, err := paths.OpenRuntime(true)
	if err != nil {
		t.Fatal(err)
	}
	runtime.Close()

	now := time.Now().UTC().Truncate(time.Second)
	socket := tailscale.GateSocketPath(paths)
	otherSocket := filepath.Join(home, "external.sock")
	other, err := net.Listen("unix", otherSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	state := store.GateRuntimeState{
		Mode: "userspace", SocketPath: socket, IdentityMode: "persistent",
		Leases: map[string]store.GateLease{"web": {
			Name: "web", TargetKind: "loopback", Target: "127.0.0.1:3000", Proto: "tcp",
			Port: 8443, OpenedAt: now, ExpiresAt: now.Add(time.Hour),
		}},
	}
	write := func(t *testing.T, path string) {
		t.Helper()
		record := state
		record.SocketPath = path
		if err := store.WriteGateRuntimeState(disk, record); err != nil {
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, unavailable bool) {
		t.Helper()
		rep, err := EvaluateTailscale(t.Context(), paths, TailscaleOptions{
			Offline: true, Env: []string{}, Now: now,
			LiveFetch: func(context.Context) (*tailscale.DiagnosticReport, error) {
				t.Fatal("offline doctor attempted a live probe")
				return nil, nil
			},
		})
		if err != nil || rep == nil {
			t.Fatalf("offline report: %+v, %v", rep, err)
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if unavailable {
			if ActiveGateLeaseCount(rep) != nil || rep.ProviderState != "unknown" ||
				rep.Leases != nil || rep.EarliestGateExpiry != nil ||
				!strings.Contains(string(raw), `"active_gate_leases":null`) ||
				!strings.Contains(string(raw), `"leases":null`) {
				t.Fatalf("invalid managed socket exposed ownership: %s", raw)
			}
		} else if count := ActiveGateLeaseCount(rep); count == nil || *count != 1 ||
			len(rep.Leases) != 1 || rep.Leases[0].Name != "web" || rep.ProviderState != "stopped" {
			t.Fatalf("verified record lost offline ownership: %s", raw)
		}
	}

	t.Run("socket outside runtime", func(t *testing.T) {
		write(t, otherSocket)
		check(t, true)
	})
	write(t, socket)
	t.Run("symlink at managed path", func(t *testing.T) {
		if err := os.Symlink(otherSocket, socket); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(socket) })
		check(t, true)
	})
	t.Run("regular file at managed path", func(t *testing.T) {
		if err := os.WriteFile(socket, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(socket) })
		check(t, true)
	})
	t.Run("real managed socket after repair", func(t *testing.T) {
		managed, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer managed.Close()
		check(t, false)
	})
	t.Run("missing managed socket keeps recorded leases", func(t *testing.T) {
		check(t, false)
	})
}
