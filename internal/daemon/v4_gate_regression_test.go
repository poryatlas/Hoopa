package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

func v4GateEvents(t *testing.T, f *v4GateDaemonFixture, eventType string) []notify.EventWithDeliveries {
	t.Helper()
	res, err := notify.QueryEvents(t.Context(), f.server.telemetry.WriterDB(), notify.EventListOptions{
		ScopeKind: "gate", Type: eventType, Limit: 20, Source: "live_daemon", DaemonState: "running",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Events
}

func assertV4GateEvent(t *testing.T, f *v4GateDaemonFixture, kind, lease, reason string) {
	t.Helper()
	events := v4GateEvents(t, f, kind)
	for _, event := range events {
		var details struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(event.Context, &details); err != nil {
			t.Fatal(err)
		}
		if event.ScopeName == lease && details.Reason == reason {
			return
		}
	}
	t.Fatalf("missing %s for %s (%s): %+v", kind, lease, reason, events)
}

func TestV4GateIntegrationRetainsFailedTeardown(t *testing.T) {
	for _, tc := range []struct {
		name, mode, reason string
	}{
		{"shutdown", "userspace", "daemon_stop"},
		{"logout", "userspace", "logout"},
		{"host_shutdown", "host", "daemon_stop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: tc.mode, Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			if tc.mode == "host" {
				cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
				listener, err := net.Listen("unix", cfg.Gate.HostSocket)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
			}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
				t.Fatalf("open: %d %s", rec.Code, rec.Body)
			}
			before, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil {
				t.Fatal(err)
			}
			writeStubControl(t, stubs.controlFile, map[string]any{
				"reset_error": "connection refused", "remove_error": "connection refused",
			})
			defer writeStubControl(t, stubs.controlFile, map[string]any{})
			if tc.reason == "logout" {
				rec := f.do(http.MethodPost, "/v1/gate/logout", `{}`)
				if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "serve_reset_failed") {
					t.Fatalf("logout: %d %s", rec.Code, rec.Body)
				}
				if !tailscale.IsVerifiedProcessAlive(before.Process) || slices.ContainsFunc(readFakeCalls(t, before.SocketPath), func(args []string) bool {
					return slices.Equal(args, []string{"logout"})
				}) {
					t.Fatal("logout continued after failed Serve reset")
				}
			} else {
				category := "serve_reset_failed"
				if tc.mode == "host" {
					category = "serve_remove_failed"
				}
				if err := f.server.gate.Shutdown(t.Context()); err == nil || !strings.Contains(err.Error(), category) {
					t.Fatalf("shutdown lost cleanup failure: %v", err)
				}
				if tc.mode == "userspace" {
					waitForCondition(t, time.Second, "stub tailscaled stopped", func() bool { return !pidAlive(before.Process.PID) })
				}
			}
			after, exists, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || !exists || !after.Leases["web"].CleanupFailed ||
				(after.Process != nil) != (tc.reason == "logout") {
				t.Fatalf("failed teardown did not preserve flagged lease: %+v (%v)", after, err)
			}
			if !readFakeServeState(t, before.SocketPath).TCP["443"].HTTPS {
				t.Fatal("stub mapping should remain after refusing cleanup")
			}
			assertV4GateEvent(t, f, "gate_cleanup_failed", "web", tc.reason)
			if events := v4GateEvents(t, f, "gate_closed"); len(events) != 0 {
				t.Fatalf("failed teardown emitted gate_closed: %+v", events)
			}
		})
	}
}

func TestV4GateIntegrationPendingServeResetSurvivesRestart(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		IdentityMode: "persistent", TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "connection refused"})
	if err := f.server.gate.Shutdown(t.Context()); err == nil || !strings.Contains(err.Error(), "serve_reset_failed") {
		t.Fatalf("shutdown: %v", err)
	}
	st, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || st.Process != nil || !st.Leases["web"].CleanupFailed {
		t.Fatalf("shutdown lost pending reset: %+v (%v)", st, err)
	}
	sock := st.SocketPath
	restartV4GateManager(t, f, st.Leases["web"].ExpiresAt.Add(time.Second))
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || st.Process != nil || len(st.Leases) != 0 {
		t.Fatalf("boot expiry lost pending reset: %+v (%v)", st, err)
	}
	if !readFakeServeState(t, sock).TCP["443"].HTTPS {
		t.Fatal("fixture should retain persistent Serve configuration while stopped")
	}
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "serve_reset_failed") {
		t.Fatalf("reconnect reported success before reset: %d %s", rec.Code, rec.Body)
	}
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || st.Process != nil || len(st.Leases) != 0 {
		t.Fatalf("failed reconnect retained a Gate-only process or lost pending reset: %+v (%v)", st, err)
	}
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	waitForCondition(t, time.Second, "failed login's tailscaled process stopped", func() bool { return !pidAlive(pid) })
	rec := f.do(http.MethodGet, "/v1/gate/status", "")
	var status struct {
		Data tailscale.DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || rec.Code != http.StatusOK || status.Data.ProviderState != "stopped" {
		t.Fatalf("failed login still shows a running provider: %d %s", rec.Code, rec.Body)
	}

	writeStubControl(t, stubs.controlFile, map[string]any{})
	before := len(readFakeCalls(t, sock))
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	calls := readFakeCalls(t, sock)[before:]
	if !slices.ContainsFunc(calls, func(args []string) bool { return slices.Equal(args, []string{"serve", "reset"}) }) {
		t.Fatalf("login did not retry Serve reset: %v", calls)
	}
	st, _, err = store.ReadGateRuntimeState(f.server.state)
	serve := readFakeServeState(t, sock)
	if err != nil || st.PendingServeReset || len(st.Leases) != 0 || len(serve.TCP) != 0 || len(serve.Web) != 0 {
		t.Fatalf("reset left stale state: %+v, serve %+v (%v)", st, serve, err)
	}
}

func TestV4GateIntegrationFailedReconnectStopsGateOnlyWithRemainingLease(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		IdentityMode: "persistent", TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	for _, req := range []string{
		`{"name":"web","target":"http://127.0.0.1:3000","port":443}`,
		`{"name":"preview","target":"http://127.0.0.1:3001","port":8443}`,
	} {
		if rec := f.do(http.MethodPost, "/v1/gate/open", req); rec.Code != http.StatusOK {
			t.Fatalf("open: %d %s", rec.Code, rec.Body)
		}
	}
	st, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || st.OutboundActive || !tailscale.IsVerifiedProcessAlive(st.Process) {
		t.Fatalf("expected a live Gate-only node: %+v (%v)", st, err)
	}
	sock := st.SocketPath
	preview := st.Leases["preview"]
	if err := tailscale.StopVerifiedProcess(t.Context(), st.Process, sock); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(http.MethodPost, "/v1/gate/close", `{"name":"web"}`); rec.Code != http.StatusOK {
		t.Fatalf("close offline: %d %s", rec.Code, rec.Body)
	}
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || len(st.Leases) != 1 || st.Leases["preview"] != preview {
		t.Fatalf("offline close did not retain the valid lease and pending reset: %+v (%v)", st, err)
	}
	if serve := readFakeServeState(t, sock); !serve.TCP["443"].HTTPS || !serve.TCP["8443"].HTTPS {
		t.Fatalf("offline fixture lost a persistent Serve mapping: %+v", serve)
	}

	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "connection refused"})
	defer writeStubControl(t, stubs.controlFile, map[string]any{})
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "serve_reset_failed") {
		t.Fatalf("login with failed Serve reset: %d %s", rec.Code, rec.Body)
	}
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || st.Process != nil || !st.PendingServeReset || !st.MappingsPending || len(st.Leases) != 1 || st.Leases["preview"] != preview {
		t.Fatalf("failed login did not stop the node and retain the valid lease: %+v (%v)", st, err)
	}
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	waitForCondition(t, time.Second, "failed login's tailscaled process stopped", func() bool { return !pidAlive(pid) })

	writeStubControl(t, stubs.controlFile, map[string]any{})
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK {
		t.Fatalf("login with healthy Serve reset: %d %s", rec.Code, rec.Body)
	}
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	serve := readFakeServeState(t, sock)
	if err != nil || !exists || st.PendingServeReset || st.MappingsPending || !tailscale.IsVerifiedProcessAlive(st.Process) ||
		len(st.Leases) != 1 || st.Leases["preview"] != preview || len(serve.TCP) != 1 || !serve.TCP["8443"].HTTPS {
		t.Fatalf("reconnect did not clear :443 and restore :8443: %+v, Serve %+v (%v)", st, serve, err)
	}
}

func TestV4GateIntegrationDeferredCleanupIncidentSurvivesRestart(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		IdentityMode: "persistent", TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	assertIncident := func(key, want string) {
		t.Helper()
		var state string
		err := f.server.telemetry.WriterDB().QueryRowContext(t.Context(), `SELECT state FROM incidents WHERE incident_key = ?`, key).Scan(&state)
		if err != nil || state != want {
			t.Fatalf("incident %s = %q, want %q (%v)", key, state, want, err)
		}
	}
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000","port":443}`); rec.Code != http.StatusOK {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	adapter := daemonGateAdapter{server: f.server}
	adapter.RecordGateEvent(t.Context(), tailscale.GateEvent{
		EventType: "gate_expiring", Transition: notify.TransitionOpened, Severity: "warning",
		LeaseName: "web", Summary: "Gate web is expiring", OccurredAt: f.now.Add(-time.Second),
	})
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "connection refused"})
	defer writeStubControl(t, stubs.controlFile, map[string]any{})
	if rec := f.do(http.MethodPost, "/v1/gate/close", `{"name":"web"}`); rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "serve_reset_failed") {
		t.Fatalf("close with failed Serve reset: %d %s", rec.Code, rec.Body)
	}
	assertIncident("gate_cleanup_failed:web", "open")
	assertIncident("gate_expiring:web", "open")
	st, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.Leases["web"].CleanupFailed || !st.Leases["web"].ExpiresAt.After(f.now) {
		t.Fatalf("failed close did not retain the unexpired lease: %+v (%v)", st, err)
	}
	sock := st.SocketPath
	if err := tailscale.StopVerifiedProcess(t.Context(), st.Process, sock); err != nil {
		t.Fatal(err)
	}
	f.stopDaemon(false)
	f = startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, f.now)
	f.stopScheduler()
	assertIncident("gate_cleanup_failed:web", "open")
	assertIncident("gate_expiring:web", "resolved")
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || !slices.Equal(st.PendingCleanupLeases, []string{"web"}) ||
		len(st.Leases) != 0 || !readFakeServeState(t, sock).TCP["443"].HTTPS {
		t.Fatalf("startup did not preserve deferred Serve cleanup: %+v (%v)", st, err)
	}
	events := v4GateEvents(t, f, "gate_closed")
	if len(events) != 1 || events[0].ScopeName != "web" || !strings.Contains(string(events[0].Context), `"cleanup_pending":true`) {
		t.Fatalf("offline close did not report pending cleanup: %+v", events)
	}

	const mixedResetError = "HTTP 503 Service Unavailable\nno serve config"
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": mixedResetError})
	rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`)
	var body struct {
		Error store.ErrorInfo `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusInternalServerError ||
		!strings.Contains(body.Error.Message, "serve_reset_failed") || strings.Contains(body.Error.Message, mixedResetError) {
		t.Fatalf("login swallowed mixed Serve reset failure: %d %s (%v)", rec.Code, rec.Body, err)
	}
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || !slices.Equal(st.PendingCleanupLeases, []string{"web"}) ||
		st.Process != nil || !readFakeServeState(t, sock).TCP["443"].HTTPS {
		t.Fatalf("failed login did not retain pending cleanup and :443 with the node stopped: %+v (%v)", st, err)
	}
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	waitForCondition(t, time.Second, "failed login's tailscaled process stopped", func() bool { return !pidAlive(pid) })
	assertIncident("gate_cleanup_failed:web", "open")

	writeStubControl(t, stubs.controlFile, map[string]any{})
	f.stopDaemon(false)
	f = startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, f.now)
	f.stopScheduler()
	assertIncident("gate_cleanup_failed:web", "open")
	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK {
		t.Fatalf("login with healthy Serve reset: %d %s", rec.Code, rec.Body)
	}
	st, exists, err = store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || st.PendingServeReset || st.PendingCleanupLeases != nil || len(readFakeServeState(t, sock).TCP) != 0 {
		t.Fatalf("login did not confirm removal of persistent Serve state: %+v (%v)", st, err)
	}
	assertIncident("gate_cleanup_failed:web", "resolved")
}

func TestV4GateIntegrationSchedulerRetriesPendingServeReset(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		IdentityMode: "persistent", TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "connection refused"})
	if err := f.server.gate.Shutdown(t.Context()); err == nil || !strings.Contains(err.Error(), "serve_reset_failed") {
		t.Fatalf("shutdown did not report the failed reset: %v", err)
	}
	// Restart with shared outbound enabled and a persistent Serve config that
	// the CLI refuses to reset until the stub recovers.
	cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))}
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	// A shared node can have an available local socket before it is Running.
	writeStubControl(t, stubs.controlFile, map[string]any{"override_backend_state": "NeedsLogin", "reset_error": "connection refused"})
	restartV4GateManager(t, f, f.now)
	st, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !st.PendingServeReset || !st.OutboundActive || !tailscale.IsVerifiedProcessAlive(st.Process) ||
		len(st.Leases) != 0 || !readFakeServeState(t, st.SocketPath).TCP["443"].HTTPS {
		t.Fatalf("missing live shared node or pending reset after boot cleanup: %+v (%v)", st, err)
	}
	before := len(readFakeCalls(t, st.SocketPath))
	f.server.gate.StartScheduler(t.Context())
	waitForCondition(t, 4*time.Second, "Serve reset on consecutive scheduler ticks", func() bool {
		attempts := 0
		for _, args := range readFakeCalls(t, st.SocketPath)[before:] {
			if slices.Equal(args, []string{"serve", "reset"}) {
				attempts++
			}
		}
		return attempts >= 2
	})
	got, exists, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || !exists || !got.PendingServeReset || !tailscale.IsVerifiedProcessAlive(st.Process) {
		t.Fatalf("failed reset discarded state or stopped shared outbound: %+v (%v)", got, err)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"override_backend_state": "NeedsLogin"})
	waitForCondition(t, 4*time.Second, "scheduler clearing a pending Serve reset", func() bool {
		got, exists, err := store.ReadGateRuntimeState(f.server.state)
		return err == nil && exists && !got.PendingServeReset && got.Process != nil && *got.Process == *st.Process
	})
	if serve := readFakeServeState(t, st.SocketPath); len(serve.TCP) != 0 || len(serve.Web) != 0 {
		t.Fatalf("scheduler left stale Serve mappings: %+v", serve)
	}
}

func restartV4GateManager(t *testing.T, f *v4GateDaemonFixture, now time.Time) {
	t.Helper()
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	adapter := daemonGateAdapter{server: f.server}
	manager := tailscale.NewManager(f.paths, f.server.state, adapter, adapter)
	manager.SetClock(func() time.Time { return now })
	f.server.gate = manager
	if err := manager.StartupReconcile(t.Context()); err != nil {
		t.Fatalf("startup reconcile: %v", err)
	}
}

func TestV4GateIntegrationPropagatesUpTransportTimeout(t *testing.T) {
	const authURL = "https://login.tailscale.com/a/fake"
	const authPrompt = "To authenticate, visit: " + authURL
	const observedWait = `timeout waiting for Tailscale service to enter a Running state; check health with "tailscale status"`
	for _, tc := range []struct {
		name, authURL, upError, upStdout string
		pending                          bool
	}{
		{name: "localapi_without_auth_url", upError: "localapi: context deadline exceeded"},
		{name: "localapi_with_auth_url", authURL: authURL, upError: "localapi: context deadline exceeded"},
		{name: "timeout_without_auth_url", upError: "timeout waiting for tailscale service to enter a running state"},
		{name: "timeout_with_auth_url", authURL: authURL, upError: "timeout waiting for tailscale service to enter a running state"},
		{name: "socket_timeout_with_auth_url", authURL: authURL, upError: "dial unix /tmp/x.sock: i/o timeout"},
		{name: "interactive_with_socket_timeout", authURL: authURL, upError: authPrompt + "\ndial unix /tmp/x.sock: i/o timeout"},
		{name: "interactive_with_tls_handshake_timeout", authURL: authURL, upError: authPrompt + "\nnet/http: TLS handshake timeout"},
		{name: "interactive_with_unix_read_deadline", authURL: authURL, upError: authPrompt + "\nread unix @->/tmp/x.sock: context deadline exceeded"},
		{name: "interactive_with_unrecognized_wait", authURL: authURL, upError: authPrompt + "\ntimeout waiting for tailscale service to enter a running state"},
		{name: "interactive_with_http_503", authURL: authURL, upError: authPrompt + "\nHTTP 503 Service Unavailable"},
		{name: "interactive_with_connection_timeout", authURL: authURL, upError: authPrompt + "\nsocket: connection timed out"},
		{name: "interactive_with_error_on_stdout", authURL: authURL, upError: authPrompt, upStdout: "HTTP 503 Service Unavailable"},
		{name: "interactive_with_trailing_tokens", authURL: authURL, upError: authPrompt + " please try again"},
		{name: "interactive_with_different_auth_url", authURL: authURL, upError: authPrompt + "-other"},
		{name: "unrelated_visit_prompt", authURL: authURL, upError: "Visit: https://help.example.test/"},
		{name: "official_wait_without_prompt", authURL: authURL, upError: observedWait},
		{name: "bare_auth_url_without_prompt", authURL: authURL, upError: authURL},
		{name: "bare_auth_url_and_official_wait_without_prompt", authURL: authURL, upError: authURL + "\n" + observedWait},
		{name: "interactive_with_auth_url", authURL: authURL, upError: authPrompt, pending: true},
		{name: "official_interactive_output", authURL: authURL, upError: "\nTo authenticate, visit:\n\n\t" + authURL + "\n\n" + observedWait, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			writeStubControl(t, stubs.controlFile, map[string]any{
				"override_backend_state": "NeedsLogin", "auth_url": tc.authURL, "up_error": tc.upError, "up_stdout": tc.upStdout,
			})
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`)
			if tc.pending {
				var body struct {
					Data tailscale.LoginResult `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK ||
					body.Data.ProviderState != "needs_login" || body.Data.AuthURL == nil || *body.Data.AuthURL != tc.authURL {
					t.Fatalf("interactive login did not return needs_login with its URL: %d %s (%v)", rec.Code, rec.Body, err)
				}
			} else {
				var body struct {
					Error store.ErrorInfo `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusInternalServerError ||
					!strings.Contains(body.Error.Message, "tailscale up failed") ||
					strings.Contains(body.Error.Message, tc.upError) || (tc.upStdout != "" && strings.Contains(body.Error.Message, tc.upStdout)) {
					t.Fatalf("login swallowed Up failure: %d %s (%v)", rec.Code, rec.Body, err)
				}
			}
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || st.PreferenceSignature != "" {
				t.Fatalf("failed or pending login recorded applied preferences: %+v (%v)", st, err)
			}
			cfg.Userspace.Outbound = store.UserspaceOutboundConfig{
				Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t)),
			}
			if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
				t.Fatal(err)
			}
			err = f.server.gate.ReconcileDesired(t.Context(), nil)
			if tc.pending && err != nil || !tc.pending && (err == nil || !strings.Contains(err.Error(), "tailscale up failed") ||
				strings.Contains(err.Error(), tc.upError) || (tc.upStdout != "" && strings.Contains(err.Error(), tc.upStdout))) {
				t.Fatalf("unexpected reconcile result for %q: %v", tc.upError, err)
			}
			st, exists, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || !exists || st.PreferenceSignature != "" {
				t.Fatalf("failed or pending reconcile recorded applied preferences: %+v (%v)", st, err)
			}
		})
	}
}

func TestV4GateIntegrationCanceledServeAddRollback(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		fail       bool
	}{
		{"userspace_rollback", "userspace", false},
		{"userspace_cleanup_failure", "userspace", true},
		{"host_rollback", "host", false},
		{"host_cleanup_failure", "host", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: tc.mode, Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			ready := filepath.Join(t.TempDir(), "serve-added")
			capture := filepath.Join(t.TempDir(), "open-intent.json")
			control := map[string]any{
				"serve_add_marker": ready, "serve_add_release": filepath.Join(t.TempDir(), "unreleased"),
				"serve_add_capture": capture,
			}
			if tc.mode == "host" {
				cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
				ln, err := net.Listen("unix", cfg.Gate.HostSocket)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ln.Close() })
				control["preexisting_serve"] = map[string]any{"TCP": map[string]any{"29999": map[string]string{"TCPForward": "127.0.0.1:22"}}}
			}
			if tc.fail {
				control["remove_error"] = "connection refused"
			}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			control["gate_state_path"] = filepath.Join(f.paths.StateDir, store.GateStateFile)
			writeStubControl(t, stubs.controlFile, control)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/gate/open", strings.NewReader(`{"name":"web","target":"http://127.0.0.1:3000"}`))
			req.Header.Set("Authorization", "Bearer "+f.server.discovery.Token)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				rec := httptest.NewRecorder()
				f.server.handler().ServeHTTP(rec, req)
				done <- rec
			}()
			waitForCondition(t, 4*time.Second, "ServeAdd writing the mapping", func() bool {
				_, err := os.Stat(ready)
				return err == nil
			})
			raw, err := os.ReadFile(capture)
			if err != nil {
				t.Fatal(err)
			}
			var pending store.GateRuntimeState
			if err := json.Unmarshal(raw, &pending); err != nil || !pending.Leases["web"].PendingOpen {
				t.Fatalf("ServeAdd ran without a durable open intent: %+v (%v)", pending, err)
			}
			if tc.mode == "userspace" && !tailscale.IsVerifiedProcessAlive(pending.Process) {
				t.Fatalf("open intent is missing the identity of the running process: %+v", pending.Process)
			}
			sock := cfg.Gate.HostSocket
			if tc.mode == "userspace" {
				sock = tailscale.GateSocketPath(f.paths)
			}
			if !readFakeServeState(t, sock).TCP["443"].HTTPS {
				t.Fatal("mapping must exist before cancellation")
			}
			cancel()
			select {
			case rec := <-done:
				if rec.Code == http.StatusOK {
					t.Fatalf("cancelled Open succeeded: %s", rec.Body)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("cancelled Open did not complete rollback")
			}
			st, exists, err := store.ReadGateRuntimeState(f.server.state)
			serve := readFakeServeState(t, sock)
			if err != nil || exists != tc.fail || serve.TCP["443"].HTTPS != tc.fail {
				t.Fatalf("rollback left inconsistent state: %+v, serve %+v (%v)", st, serve, err)
			}
			if tc.mode == "host" && serve.TCP["29999"].TCPForward != "127.0.0.1:22" {
				t.Fatalf("rollback changed unrelated host mapping: %+v", serve)
			}
			if tc.fail {
				lease := st.Leases["web"]
				if !lease.PendingOpen || !lease.CleanupFailed || !lease.ExpiresAt.After(lease.OpenedAt) {
					t.Fatalf("uncertain mapping lost cleanup state or TTL: %+v", lease)
				}
				assertV4GateEvent(t, f, "gate_cleanup_failed", "web", "open_rollback")
				writeStubControl(t, stubs.controlFile, map[string]any{})
				waitForCondition(t, 4*time.Second, "scheduler cleanup retry", func() bool {
					_, exists, err := store.ReadGateRuntimeState(f.server.state)
					return err == nil && !exists
				})
				if readFakeServeState(t, sock).TCP["443"].HTTPS {
					t.Fatal("scheduler cleanup left the mapping")
				}
			} else if tc.mode == "userspace" {
				pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
				waitForCondition(t, time.Second, "Gate-only process stopped", func() bool { return !pidAlive(pid) })
			}
		})
	}
}

func TestV4GateIntegrationStartupRevokesInterruptedOpen(t *testing.T) {
	for _, mode := range []string{"host", "userspace"} {
		t.Run(mode, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: mode, Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			if mode == "host" {
				cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
				listener, err := net.Listen("unix", cfg.Gate.HostSocket)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
			}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			f.stopScheduler()
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
				t.Fatalf("open: %d %s", rec.Code, rec.Body)
			}
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil {
				t.Fatal(err)
			}
			lease := st.Leases["web"]
			if lease.PendingOpen || !readFakeServeState(t, st.SocketPath).TCP["443"].HTTPS {
				t.Fatalf("successful open did not commit its lease and mapping: %+v", lease)
			}
			lease.PendingOpen = true
			st.Leases["web"] = lease
			if err := store.WriteGateRuntimeState(f.server.state, st); err != nil {
				t.Fatal(err)
			}

			restartV4GateManager(t, f, lease.OpenedAt.Add(time.Second))
			after, exists, err := store.ReadGateRuntimeState(f.server.state)
			serve := readFakeServeState(t, st.SocketPath)
			if err != nil || exists || len(after.Leases) != 0 || len(serve.TCP) != 0 || len(serve.Web) != 0 {
				t.Fatalf("startup left an interrupted open: %+v, serve %+v (%v)", after, serve, err)
			}
			if tailscale.IsVerifiedProcessAlive(st.Process) {
				t.Fatal("startup left a Gate-only process running")
			}
			assertV4GateEvent(t, f, "gate_closed", "web", "interrupted_open")
		})
	}
}

func TestV4GateIntegrationRetriesUnexpiredHostCleanup(t *testing.T) {
	for _, retry := range []string{"startup", "restart", "scheduler"} {
		t.Run(retry, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "host", Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath}}
			cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
			listener, err := net.Listen("unix", cfg.Gate.HostSocket)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			f.stopScheduler()
			if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"http://127.0.0.1:3000"}`); rec.Code != http.StatusOK {
				t.Fatalf("open: %d %s", rec.Code, rec.Body)
			}
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil {
				t.Fatal(err)
			}
			lease := st.Leases["web"]
			now := lease.OpenedAt.Add(time.Second)
			if !lease.ExpiresAt.After(now) {
				t.Fatalf("fixture lease already expired: %+v", lease)
			}
			lease.PendingOpen = true
			st.Leases[lease.Name] = lease
			if err := store.WriteGateRuntimeState(f.server.state, st); err != nil {
				t.Fatal(err)
			}
			writeStubControl(t, stubs.controlFile, map[string]any{"remove_error": "connection refused"})
			adapter := daemonGateAdapter{server: f.server}
			f.server.gate = tailscale.NewManager(f.paths, f.server.state, adapter, adapter)
			f.server.gate.SetClock(func() time.Time { return now })
			if err := f.server.gate.StartupReconcile(t.Context()); err == nil || !strings.Contains(err.Error(), "serve_remove_failed") {
				t.Fatalf("startup did not report the failed cleanup: %v", err)
			}
			after, exists, err := store.ReadGateRuntimeState(f.server.state)
			failed := after.Leases[lease.Name]
			if err != nil || !exists || !failed.PendingOpen || !failed.CleanupFailed || !failed.ExpiresAt.Equal(lease.ExpiresAt) ||
				!readFakeServeState(t, st.SocketPath).TCP["443"].HTTPS {
				t.Fatalf("failed startup lost the interrupted lease or mapping: %+v (%v)", after, err)
			}
			assertV4GateEvent(t, f, "gate_cleanup_failed", lease.Name, "interrupted_open")
			writeStubControl(t, stubs.controlFile, map[string]any{})
			switch retry {
			case "startup":
				if err := f.server.gate.StartupReconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "restart":
				restartV4GateManager(t, f, now)
			case "scheduler":
				f.server.gate.StartScheduler(t.Context())
			}
			waitForCondition(t, 4*time.Second, "host cleanup and incident resolution before expiry", func() bool {
				var state string
				err := f.server.telemetry.WriterDB().QueryRowContext(t.Context(), `SELECT state FROM incidents WHERE incident_key = ?`, "gate_cleanup_failed:"+lease.Name).Scan(&state)
				return err == nil && state == notify.IncidentResolved
			})
			us1Must(t, f.server.gate.StopScheduler(t.Context()))
			after, exists, err = store.ReadGateRuntimeState(f.server.state)
			serve := readFakeServeState(t, st.SocketPath)
			if err != nil || exists || len(after.Leases) != 0 || len(serve.TCP) != 0 || len(serve.Web) != 0 {
				t.Fatalf("cleanup retry left a lease or mapping: %+v, serve %+v (%v)", after, serve, err)
			}
		})
	}
}

func TestV4GateIntegrationRevokesRouteAfterCoreStop(t *testing.T) {
	f, _ := newV4RouteGateFixture(t)
	f.stopScheduler()
	// Simulate a published core whose process has already exited when stop is requested.
	f.server.current.CoreHealth = "healthy"
	if rec := f.do(http.MethodPost, "/v1/core/stop", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", rec.Code, rec.Body)
	}
	if got := f.server.publishedRuntime.Load().Routes["work"].Status; got != "unavailable" {
		t.Fatalf("stop published route status %q", got)
	}
	assertV4RouteGateRevoked(t, f, "route_unavailable")
}

func TestV4GateIntegrationSchedulerRevokesChangedRoutes(t *testing.T) {
	for _, reason := range []string{"route_unavailable", "route_port_changed", "circuit_breaker"} {
		t.Run(reason, func(t *testing.T) {
			f, _ := newV4RouteGateFixture(t)
			routes := map[string]store.ActiveRouteState{"work": f.published["work"]}
			active := routes["work"]
			switch reason {
			case "route_unavailable":
				delete(routes, "work")
			case "route_port_changed":
				active.ListenPort++
				routes["work"] = active
			case "circuit_breaker":
				now := time.Now().UTC()
				if err := store.WriteBreakers(f.server.state, store.BreakerState{SchemaVersion: store.SchemaVersion,
					Breakers: map[string]store.ActiveBreaker{"route:work": {
						Target: "route:work", ScopeKind: "route", ScopeName: "work", Reason: "test",
						TriggeredAt: now, ExpiresAt: now.Add(time.Hour),
					}},
				}); err != nil {
					t.Fatal(err)
				}
			}
			f.server.publishedRuntime.Store(&store.RuntimeState{Routes: routes})
			waitForCondition(t, 4*time.Second, "scheduler Gate close event", func() bool {
				return len(v4GateEvents(t, f, "gate_closed")) != 0
			})
			assertV4RouteGateRevoked(t, f, reason)
		})
	}
}

func TestV4GateIntegrationApplyRejectsControlProxyLoop(t *testing.T) {
	f, cfg := newV4RouteGateFixture(t)
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "work"}
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	var conflict *store.ErrorInfo
	if err := f.server.gate.ValidateApplyModeChange(cfg); !errors.As(err, &conflict) || conflict.Code != "gate_conflict" {
		t.Fatalf("validate accepted a control proxy loop: %v", err)
	}
	rec := f.do(http.MethodPost, "/v1/apply", `{}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "gate_conflict") || !strings.Contains(rec.Body.String(), "exposed") {
		t.Fatalf("apply accepted a control proxy loop: %d %s", rec.Code, rec.Body)
	}
	// Run through several 200 ms scheduler ticks before invoking the
	// explicit reconciliation that is allowed to act on the desired edit.
	timer := time.NewTimer(850 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if readFakeServeState(t, tailscale.GateSocketPath(f.paths)).TCP["28201"].TCPForward == "" {
		t.Fatal("rejected apply changed the Gate mapping")
	}
	if err := f.server.gate.ReconcileDesired(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	assertV4RouteGateRevoked(t, f, "control_proxy_loop")
}

func TestV4GateIntegrationLoginRevokesControlProxyLoop(t *testing.T) {
	f, cfg := newV4RouteGateFixture(t)
	f.stopScheduler()
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := tailscale.StopVerifiedProcess(t.Context(), st.Process, st.SocketPath); err != nil {
		t.Fatal(err)
	}
	if readFakeServeState(t, st.SocketPath).TCP["28201"].TCPForward == "" {
		t.Fatal("fixture should retain the Serve mapping after the process stops")
	}
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "work"}
	if err := store.WriteTailscaleConfig(f.cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}

	if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	assertV4RouteGateRevoked(t, f, "control_proxy_loop")
}

func newV4RouteGateFixture(t *testing.T) (*v4GateDaemonFixture, store.TailscaleConfig) {
	t.Helper()
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	const routePort = 18651
	routes := []route.Route{{Name: "work", Type: route.Pinned, ListenPort: routePort, Subscriptions: []string{"sub1"}}}
	published := map[string]store.ActiveRouteState{"work": {
		Type: "pinned", ListenHost: "127.0.0.1", ListenPort: routePort, Status: "available",
		ProxyURL: fmt.Sprintf("http://127.0.0.1:%d", routePort),
	}}
	f := newV4GateDaemonFixture(t, cfg, routes, published)
	if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"published","route":"work","port":28201}`); rec.Code != http.StatusOK {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	return f, cfg
}

func assertV4RouteGateRevoked(t *testing.T, f *v4GateDaemonFixture, reason string) {
	t.Helper()
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	if err != nil || len(st.Leases) != 0 || readFakeServeState(t, tailscale.GateSocketPath(f.paths)).TCP["28201"].TCPForward != "" {
		t.Fatalf("route revocation left its Gate active: %+v (%v)", st, err)
	}
	assertV4GateEvent(t, f, "gate_closed", "published", reason)
}

func TestV4GateStatusKeepsActualProviderAndLease(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	cfg.Userspace.Outbound.Enabled = true
	cfg.Userspace.Outbound.Listen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	writeStubControl(t, stubs.controlFile, map[string]any{"initial_backend_state": "NeedsLogin"})
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	socket := tailscale.GateSocketPath(f.paths)
	launch := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
	if !pidAlive(launch.PID) {
		t.Fatal("fixture tailscaled must be alive")
	}
	before := len(readFakeCalls(t, socket))
	summary := f.server.gate.StatusSummary(t.Context())
	if summary["provider_state"] != "needs_login" || summary["outbound_active"] != false ||
		len(readFakeCalls(t, socket)) != before {
		t.Fatalf("summary inferred authentication or probed: %+v", summary)
	}
	live, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
	if err != nil || live.ProviderState != "needs_login" || live.Node.OutboundActive ||
		!slices.Contains(live.Advisories, "userspace_outbound_stopped") {
		t.Fatalf("unauthenticated outbound report: %+v, %v", live, err)
	}
	before = len(readFakeCalls(t, socket))
	f.advanceClock(5 * time.Second)
	if summary := f.server.gate.StatusSummary(t.Context()); summary["provider_state"] == "running" || len(readFakeCalls(t, socket)) != before {
		t.Fatalf("summary accepted a stale observation: %+v", summary)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{"override_backend_state": "Running"})
	rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"web","target":"127.0.0.1:3000","port":28213}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	f.advanceClock(5 * time.Second)
	before = len(readFakeCalls(t, socket))
	if summary = f.server.gate.StatusSummary(t.Context()); summary["provider_state"] == "running" ||
		len(readFakeCalls(t, socket)) != before {
		t.Fatalf("summary reported stale Running or issued a probe: %+v", summary)
	}
	for _, config := range []string{"mode: [\n", "schema_version: v1\nmode: disabled\n"} {
		us1Must(t, f.cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte(config), 0600))
		if strings.Contains(config, "mode: disabled") {
			if rec := f.do(http.MethodPost, "/v1/apply", `{}`); rec.Code != http.StatusConflict {
				t.Fatalf("provider switch returned %d %s", rec.Code, rec.Body)
			}
		}
		summary = f.server.gate.StatusSummary(t.Context())
		exp, _ := summary["earliest_gate_expiry"].(*time.Time)
		if summary["mode"] != "userspace" || summary["active_gate_leases"] != 1 || exp == nil {
			t.Fatalf("desired config %q hid the active lease: %+v", config, summary)
		}
		report, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
		if err != nil || report.Mode != "userspace" || len(report.Leases) != 1 || !report.Leases[0].ExpiresAt.Equal(*exp) {
			t.Fatalf("desired config %q hid runtime: %+v %v", config, report, err)
		}
	}
}

func TestV4GateOpenInvalidRequestsLeaveProviderAndMappingsUntouched(t *testing.T) {
	f, cfg := newV4RouteGateFixture(t)
	f.stopScheduler()
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "work"}
	cfg.Gate.Presets = map[string]store.GatePreset{"fixture": {Target: "127.0.0.1:3001"}}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	socket := tailscale.GateSocketPath(f.paths)
	before := len(readFakeCalls(t, socket))
	for _, body := range []string{
		`{"name":"invalid"}`,
		`{"name":"invalid","target":"127.0.0.1:3001","preset":"fixture"}`,
		`{"name":"invalid","target":"127.0.0.1:3001","ttl":"1s"}`,
		`{"name":"invalid","target":"http://127.0.0.1:18651"}`,
		`{"name":"invalid","route":"work","port":28202}`,
		`{"name":"published","target":"127.0.0.1:3001"}`,
	} {
		rec := f.do(http.MethodPost, "/v1/gate/open", body)
		if rec.Code < 400 || len(readFakeCalls(t, socket)) != before {
			t.Fatalf("rejected open mutated provider: %s -> %d %s", body, rec.Code, rec.Body)
		}
	}
	if readFakeServeState(t, socket).TCP["28201"].TCPForward == "" {
		t.Fatal("validation revoked the existing mapping")
	}
}

func TestV4GateLoginHostAndExplicitTimeout(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	sock := filepath.Join(shortTempDir(t), "host.sock")
	host, err := net.Listen("unix", sock)
	us1Must(t, err)
	defer host.Close()
	cfg := store.TailscaleConfig{Mode: "host", Gate: store.GatePolicyConfig{HostSocket: sock},
		Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath}}
	const authURL = "https://login.tailscale.com/a/host-fixture"
	writeStubControl(t, stubs.controlFile, map[string]any{"initial_backend_state": "NeedsLogin", "auth_url": authURL})
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	for _, limit := range []int{0, -1, 4, 301} {
		rec := f.do(http.MethodPost, "/v1/gate/login", fmt.Sprintf(`{"timeout_sec":%d}`, limit))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_request") {
			t.Fatalf("timeout %d accepted: %d %s", limit, rec.Code, rec.Body)
		}
	}
	result := f.do(http.MethodPost, "/v1/gate/login", `{"wait":true,"timeout_sec":5}`)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), authURL) ||
		!strings.Contains(result.Body.String(), "needs_login") || strings.Contains(result.Body.String(), "login_attempt_id") {
		t.Fatalf("host login returned %d %s", result.Code, result.Body)
	}
	if calls := readFakeCalls(t, sock); len(calls) != 1 || calls[0][0] != "status" {
		t.Fatalf("host login calls = %v", calls)
	}
	us1Must(t, host.Close())
	result = f.do(http.MethodPost, "/v1/gate/login", `{}`)
	if result.Code != http.StatusForbidden || !strings.Contains(result.Body.String(), "tailscale_operator_required") ||
		!strings.Contains(result.Body.String(), "--operator") || !strings.Contains(result.Body.String(), "mode set userspace") {
		t.Fatalf("missing host socket returned %d %s", result.Code, result.Body)
	}
}

func TestV4GateRawHTTPEnvelopeRedaction(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	key := filepath.Join(t.TempDir(), "key")
	us1Must(t, os.WriteFile(key, []byte("opaque-fixture-loaded-key"), 0600))
	sock := filepath.Join(shortTempDir(t), "host.sock")
	host, err := net.Listen("unix", sock)
	us1Must(t, err)
	defer host.Close()
	cfg := store.TailscaleConfig{Mode: "host", Gate: store.GatePolicyConfig{HostSocket: sock},
		Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath, AuthKeyFile: key}}
	const authURL = "https://login.tailscale.com/a/envelope-fixture"
	writeStubControl(t, stubs.controlFile, map[string]any{
		"initial_backend_state": "NeedsLogin", "auth_url": authURL,
		"status_hostname": "opaque-fixture-loaded-key opaque-webhook Bearer fixture-bearer tskey-auth-fixture-token https://hook.invalid/x?token=fixture-query",
	})
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	webhookFile := filepath.Join(t.TempDir(), "webhook-url")
	secretFile := filepath.Join(t.TempDir(), "webhook-secret")
	us1Must(t, os.WriteFile(webhookFile, []byte("https://hook.invalid/events"), 0600))
	us1Must(t, os.WriteFile(secretFile, []byte("opaque-webhook"), 0600))
	enabled := true
	us1WriteYAML(t, f.cfgRoot, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{
			Name: "ops-hook", InstanceID: "0123456789abcdef0123456789abcdef", Type: "dingtalk",
			Enabled: &enabled, URLFile: webhookFile, SecretFile: secretFile, Fetch: store.FetchConfig{Mode: "direct"},
			TimeoutMS: 5000, MaxAttempts: 3, MaxPendingDeliveries: 32,
		}},
	})
	assertSafe := func(body string) {
		t.Helper()
		for _, secret := range []string{"opaque-fixture-loaded-key", "fixture-bearer", "tskey-auth-fixture-token", "fixture-query", "opaque-webhook"} {
			if strings.Contains(body, secret) {
				t.Fatalf("raw HTTP envelope contains %q: %s", secret, body)
			}
		}
		if !strings.Contains(body, authURL) {
			t.Fatalf("raw HTTP envelope lost the live login URL: %s", body)
		}
	}
	rec := f.do(http.MethodGet, "/v1/gate/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status returned %d %s", rec.Code, rec.Body)
	}
	assertSafe(rec.Body.String())

	// Exercise the same authenticated wrapper used by every Gate endpoint
	// with nested typed data in an error detail.
	errRec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/gate/status", nil)
	f.server.gateHandler(errRec, req, func(context.Context) (any, error) {
		return nil, store.ControlError("gate_cleanup_failed", "Bearer fixture-bearer", map[string]any{
			"nested": []any{map[string]any{
				"auth_url": authURL, "webhook_secret": "opaque-webhook",
				"description": "opaque-fixture-loaded-key tskey-auth-fixture-token https://hook.invalid/x?token=fixture-query",
			}},
		})
	})
	if errRec.Code != http.StatusInternalServerError {
		t.Fatalf("error returned %d %s", errRec.Code, errRec.Body)
	}
	assertSafe(errRec.Body.String())
}

func TestV4GateLogoutStoppedPersistentIdentity(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			dir := tailscale.GateStateDir(f.paths)
			us1Must(t, os.MkdirAll(dir, 0700))
			key := filepath.Join(dir, "tailscaled.state")
			us1Must(t, os.WriteFile(key, []byte("saved-fixture-identity"), 0600))
			if fail {
				writeStubControl(t, stubs.controlFile, map[string]any{"logout_error": "fixture denied logout"})
			}
			rec := f.do(http.MethodPost, "/v1/gate/logout", `{}`)
			_, err := os.Stat(key)
			if fail {
				if err != nil || rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "logged_out") {
					t.Fatalf("failed logout returned %d %s, identity: %v", rec.Code, rec.Body, err)
				}
			} else if !os.IsNotExist(err) || rec.Code != http.StatusOK {
				t.Fatalf("logout returned %d %s, identity: %v", rec.Code, rec.Body, err)
			}
			launch := readFakeLaunchRecord(t, dir)
			waitForCondition(t, time.Second, "temporary logout node reaped", func() bool {
				return !pidAlive(launch.PID)
			})
		})
	}
	t.Run("serve cleanup failure", func(t *testing.T) {
		f, cfg := newV4RouteGateFixture(t)
		f.stopScheduler()
		stubPath := filepath.Join(filepath.Dir(cfg.Userspace.TailscaleBinary), "control.json")
		writeStubControl(t, stubPath, map[string]any{"reset_error": "fixture cannot remove Serve"})
		rec := f.do(http.MethodPost, "/v1/gate/logout", `{}`)
		st, _, err := store.ReadGateRuntimeState(f.server.state)
		us1Must(t, err)
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "gate_cleanup_failed") ||
			!st.PendingServeReset || !st.Leases["published"].CleanupFailed {
			t.Fatalf("failed cleanup was not retained: %d %s %+v", rec.Code, rec.Body, st)
		}
		writeStubControl(t, stubPath, map[string]any{})
	})
}

func TestV4GateWarningRenewalDeliversOncePerDeadline(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}, Gate: store.GatePolicyConfig{ExpiringWarnBefore: "2m"}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	defer f.server.gate.Shutdown(context.Background())
	f.clockMu.Lock()
	f.now = time.Now().UTC().Add(-10 * time.Minute)
	f.clockMu.Unlock()
	payloads := startGateTestWebhook(t, f.server, f.cfgRoot, "preview")
	rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"preview","target":"127.0.0.1:3000","ttl":"3m"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("open failed: %d %s", rec.Code, rec.Body)
	}
	f.advanceClock(time.Minute)
	waitForCondition(t, 3*time.Second, "first expiry warning", func() bool {
		return len(v4GateEvents(t, f, "gate_expiring")) == 1
	})
	rec = f.do(http.MethodPost, "/v1/gate/extend", `{"name":"preview","ttl":"3m"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("extend failed: %d %s", rec.Code, rec.Body)
	}

	time.Sleep(450 * time.Millisecond)
	if got := len(v4GateEvents(t, f, "gate_expiring")); got != 1 {
		t.Fatalf("early duplicate warning after extension: %d", got)
	}
	f.advanceClock(3 * time.Minute)
	waitForCondition(t, 3*time.Second, "fresh deadline warning", func() bool {
		return len(v4GateEvents(t, f, "gate_expiring")) == 2
	})
	f.advanceClock(time.Second)
	if rec = f.do(http.MethodPost, "/v1/gate/close", `{"name":"preview"}`); rec.Code != http.StatusOK {
		t.Fatalf("close failed: %d %s", rec.Code, rec.Body)
	}
	assertGatePayloads(t, f.server, payloads, "preview:gate_opened:completed", "preview:gate_expiring:opened",
		"preview:gate_expiring:opened", "preview:gate_closed:completed", "preview:gate_expiring:recovered")
}

func TestV4GateStatusSharesOneProbeTimeout(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	sock := filepath.Join(shortTempDir(t), "host.sock")
	host, err := net.Listen("unix", sock)
	us1Must(t, err)
	defer host.Close()
	cfg := store.TailscaleConfig{Mode: "host", Gate: store.GatePolicyConfig{HostSocket: sock},
		Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath}}
	writeStubControl(t, stubs.controlFile, map[string]any{"status_delay": 0.35, "netcheck_delay": 2})
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	start := time.Now()
	rec := f.do(http.MethodGet, "/v1/gate/status?netcheck=true&timeout_ms=650", "")
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "netcheck_error") ||
		!strings.Contains(rec.Body.String(), `"provider_state":"running"`) || elapsed > time.Second {
		t.Fatalf("status + netcheck did not share the deadline: %s, %d %s", elapsed, rec.Code, rec.Body)
	}
	writeStubControl(t, stubs.controlFile, map[string]any{})
	if rec := f.do(http.MethodGet, "/v1/gate/status?timeout_ms=60000", ""); rec.Code != http.StatusOK {
		t.Fatalf("60s budget rejected: %d %s", rec.Code, rec.Body)
	}
}

func TestV4GateStatusControlProxyUnavailableAndTripped(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Network: store.UserspaceNetworkConfig{ControlProxy: store.ControlProxyConfig{Mode: "route", Route: "work"}},
	}}
	cfg.Userspace.Outbound.Enabled = true
	cfg.Userspace.Outbound.Listen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	const port = 18651
	routes := []route.Route{{Name: "work", Type: route.Pinned, ListenPort: port, Subscriptions: []string{"sub1"}}}
	f := newV4GateDaemonFixture(t, cfg, routes, nil)
	assertDegraded := func() {
		t.Helper()
		report, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
		if err != nil || report.ControlProxy.RouteStatus != "degraded" || !slices.Contains(report.Advisories, "control_proxy_degraded") ||
			report.Node.OutboundActive {
			t.Fatalf("unavailable route diagnostic: %+v, %v", report, err)
		}
	}
	assertDegraded()
	if _, err := os.Stat(filepath.Join(tailscale.GateStateDir(f.paths), "daemon-launch.json")); !os.IsNotExist(err) {
		t.Fatalf("userspace launched without its control proxy: %v", err)
	}
	f.server.publishedRuntime.Store(&store.RuntimeState{Routes: map[string]store.ActiveRouteState{
		"work": {Type: "pinned", ListenHost: "127.0.0.1", ListenPort: port,
			Status: "available", ProxyURL: fmt.Sprintf("http://127.0.0.1:%d", port)},
	}})
	now := time.Now().UTC()
	us1Must(t, store.WriteBreakers(f.server.state, store.BreakerState{
		SchemaVersion: store.SchemaVersion,
		Breakers:      map[string]store.ActiveBreaker{"route:work": {ScopeKind: "route", ScopeName: "work", TriggeredAt: now, ExpiresAt: now.Add(time.Hour)}},
	}))
	assertDegraded()
}

func TestV4GateExternalControlProxyProtectsLiveAndDesiredEndpoints(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Network: store.UserspaceNetworkConfig{ControlProxy: store.ControlProxyConfig{Mode: "route", Route: "external"}},
	}}
	cfg.Userspace.Outbound.Enabled = true
	cfg.Userspace.Outbound.Listen = fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	routes := []route.Route{{Name: "external", Type: route.External, ProxyURL: proxy.URL}}
	f := newV4GateDaemonFixture(t, cfg, routes, nil)
	launch := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths))
	if launch.Env["HTTPS_PROXY"] != proxy.URL {
		t.Fatalf("control proxy launch address = %q, want %q", launch.Env["HTTPS_PROXY"], proxy.URL)
	}
	desired := fmt.Sprintf("http://127.0.0.1:%d", allocFreeLoopbackPort(t))
	routes[0].ProxyURL = desired
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
	proxy.Close()
	for _, target := range []string{proxy.URL, desired} {
		rec := f.do(http.MethodPost, "/v1/gate/open", fmt.Sprintf(`{"name":"loop","target":%q}`, target))
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "gate_target_forbidden") {
			t.Fatalf("external control proxy target %q returned %d %s", target, rec.Code, rec.Body)
		}
	}
	rec := f.do(http.MethodGet, "/v1/gate/status", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"route_status":"degraded"`) ||
		!strings.Contains(rec.Body.String(), "control_proxy_degraded") {
		t.Fatalf("unavailable external proxy reported healthy: %d %s", rec.Code, rec.Body)
	}
}

func TestV4GateOutboundSummaryUsesBoundPolicyWithoutProbing(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{
			Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t)), ExitNode: "100.64.0.88",
		},
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	f.stopScheduler()
	socket := tailscale.GateSocketPath(f.paths)
	summary := func(want bool) {
		t.Helper()
		before := len(readFakeCalls(t, socket))
		for range 3 {
			if got := f.server.gate.StatusSummary(t.Context()); got["outbound_active"] != want {
				t.Fatalf("summary forwarding evidence: %+v, want active=%v", got, want)
			}
		}
		if after := len(readFakeCalls(t, socket)); after != before {
			t.Fatalf("StatusSummary issued %d CLI probes", after-before)
		}
	}
	for _, tc := range []struct {
		name string
		exit any
		want bool
	}{
		{"absent", nil, false},
		{"offline", map[string]any{"ID": "test-exit", "TailscaleIPs": []string{"100.64.0.88"}, "Online": false}, false},
		{"mismatched", map[string]any{"ID": "test-exit", "TailscaleIPs": []string{"100.64.0.89"}, "Online": true}, false},
		{"recovered", map[string]any{"ID": "test-exit", "TailscaleIPs": []string{"100.64.0.88"}, "Online": true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeStubControl(t, stubs.controlFile, map[string]any{"exit_node_status": tc.exit})
			if rec := f.do(http.MethodPost, "/v1/gate/login", `{"wait":false}`); rec.Code != http.StatusOK {
				t.Fatalf("login: %s", rec.Body)
			}
			full, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
			if err != nil || full.Node.OutboundActive != tc.want {
				t.Fatalf("full status forwarding evidence: %+v (%v)", full, err)
			}
			summary(tc.want)
		})
	}
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	us1Must(t, err)
	changed := st
	process := *st.Process
	process.Starttime++
	changed.Process = &process
	us1Must(t, store.WriteGateRuntimeState(f.server.state, changed))
	summary(false)
	us1Must(t, store.WriteGateRuntimeState(f.server.state, st))
	summary(true)

	key := filepath.Join(t.TempDir(), "missing")
	cfg.Userspace.AuthKeyFile = key
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	if err := f.server.gate.ReconcileDesired(t.Context(), nil); err == nil {
		t.Fatal("apply accepted an unverified preference change")
	}
	summary(false)
	cfg.Userspace.AuthKeyFile = ""
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	_, err = f.server.gate.Login(t.Context(), false, time.Second)
	us1Must(t, err)
	summary(true)
}

func TestV4GateExpiryContinuesDuringStalledOpenAndRollback(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "host", Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath}}
	cfg.Gate.HostSocket = filepath.Join(shortTempDir(t), "host.sock")
	listener, err := net.Listen("unix", cfg.Gate.HostSocket)
	us1Must(t, err)
	defer listener.Close()
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	for i, ttl := range []string{"1m", "2m", "2m", "5m"} {
		rec := f.do(http.MethodPost, "/v1/gate/open",
			fmt.Sprintf(`{"name":"lease-%d","target":"127.0.0.1:3020","proto":"tcp","port":%d,"ttl":%q}`, i, 28511+i, ttl))
		if rec.Code != http.StatusOK {
			t.Fatalf("open initial lease: %s", rec.Body)
		}
	}
	marker := filepath.Join(t.TempDir(), "added")
	release := filepath.Join(t.TempDir(), "release")
	writeStubControl(t, stubs.controlFile, map[string]any{
		"serve_add_marker": marker, "serve_add_release": release,
		"remove_delay_ports": map[string]float64{"28512": 2.0},
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- f.do(http.MethodPost, "/v1/gate/open",
			`{"name":"stalled","target":"127.0.0.1:3021","proto":"tcp","port":28515,"ttl":"1m"}`)
	}()
	waitForCondition(t, time.Second, "second ServeAdd has installed its uncommitted mapping", func() bool {
		_, err := os.Stat(marker)
		return err == nil
	})
	absent := func(port string) bool {
		return readFakeServeState(t, cfg.Gate.HostSocket).TCP[port].TCPForward == ""
	}
	f.advanceClock(time.Minute)
	waitForCondition(t, 1500*time.Millisecond, "first expired mapping removed during second Open", func() bool {
		return absent("28511")
	})
	f.advanceClock(time.Minute)
	waitForCondition(t, 1500*time.Millisecond, "healthy removal survives its stalled batch peer", func() bool {
		return absent("28513")
	})
	writeStubControl(t, stubs.controlFile, map[string]any{})
	us1Must(t, os.WriteFile(release, nil, 0o600))
	select {
	case rec := <-done:
		if rec.Code == http.StatusOK {
			t.Fatalf("expired pending Open committed: %s", rec.Body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Open rollback exceeded its cleanup deadline")
	}
	waitForCondition(t, 2*time.Second, "timed-out removal is retried and rollback removes uncommitted mapping", func() bool {
		return absent("28512") && absent("28515")
	})
	if absent("28514") {
		t.Fatal("expiry removed the valid mapping")
	}
}

func TestV4GateSharedExpiryFailClosedAndRestoresOnlyValidMappings(t *testing.T) {
	for _, identity := range []string{"persistent", "ephemeral", "successful_reset"} {
		t.Run(identity, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			identityMode := identity
			if identity == "successful_reset" {
				identityMode = "persistent"
			}
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				IdentityMode: identityMode, TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			open := func(payload string) {
				t.Helper()
				if rec := f.do(http.MethodPost, "/v1/gate/open", payload); rec.Code != http.StatusOK {
					t.Fatalf("open: %s", rec.Body)
				}
			}
			open(`{"name":"expires","target":"127.0.0.1:3020","proto":"tcp","port":28521,"ttl":"1m"}`)
			if identity != "successful_reset" {
				open(`{"name":"survives","target":"127.0.0.1:3021","proto":"tcp","port":28522,"ttl":"5m"}`)
				writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "reset denied", "remove_error_ports": []string{"28521"}})
			}
			pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
			sock := tailscale.GateSocketPath(f.paths)
			f.advanceClock(time.Minute)
			if identity == "successful_reset" {
				waitForCondition(t, 1900*time.Millisecond, "successful shared Serve reset", func() bool {
					return readFakeServeState(t, sock).TCP["28521"].TCPForward == ""
				})
				if launch := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)); launch.PID != pid || !pidAlive(pid) {
					t.Fatal("successful shared Serve reset restarted the outbound process")
				}
				return
			}
			waitForCondition(t, 1900*time.Millisecond, "shared process stopped after failed expiry reset", func() bool { return !pidAlive(pid) })
			st, exists, err := store.ReadGateRuntimeState(f.server.state)
			if err != nil || !exists || !st.PendingServeReset || !slices.Contains(st.PendingCleanupLeases, "expires") ||
				st.Leases["survives"].Name == "" {
				t.Fatalf("failed reset lost cleanup or valid lease state: %+v (%v)", st, err)
			}
			waitForCondition(t, time.Second, "cleanup failure event", func() bool { return len(v4GateEvents(t, f, "gate_cleanup_failed")) != 0 })
			writeStubControl(t, stubs.controlFile, map[string]any{})
			waitForCondition(t, 5*time.Second, "reset, valid mapping and outbound recovered", func() bool {
				st, _, err := store.ReadGateRuntimeState(f.server.state)
				serve := readFakeServeState(t, sock)
				return err == nil && !st.PendingServeReset && st.Process != nil && st.Process.PID != pid &&
					serve.TCP["28521"].TCPForward == "" && serve.TCP["28522"].TCPForward != "" &&
					f.server.gate.StatusSummary(t.Context())["outbound_active"] == true
			})
			waitForCondition(t, time.Second, "cleanup recovery event", func() bool {
				for _, event := range v4GateEvents(t, f, "gate_cleanup_failed") {
					if event.ScopeName == "expires" && event.Transition == "recovered" {
						return true
					}
				}
				return false
			})
		})
	}
}

func TestV4GateLoginCancellationSurvivesProbeTimeout(t *testing.T) {
	for _, tc := range []string{"unauthenticated", "authenticated", "superseded", "shared"} {
		t.Run(tc, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			writeStubControl(t, stubs.controlFile, map[string]any{"initial_backend_state": "NeedsLogin"})
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			if tc == "shared" {
				cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))}
			}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			login := func() tailscale.LoginResult {
				t.Helper()
				result, err := f.server.gate.Login(t.Context(), false, 4*time.Second)
				us1Must(t, err)
				if result.LoginAttemptID == "" {
					t.Fatalf("no interactive login attempt: %+v", result)
				}
				return result
			}
			first := login()
			pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
			writeStubControl(t, stubs.controlFile, map[string]any{"status_delay": 2.0})
			if err := f.server.gate.CancelUnauthLogin(t.Context(), first.LoginAttemptID); (err != nil) != (tc != "shared") {
				t.Fatalf("unexpected result from timed-out cancellation: %v", err)
			}
			control := map[string]any{}
			if tc == "authenticated" {
				control["override_backend_state"] = "Running"
			}
			writeStubControl(t, stubs.controlFile, control)
			if tc == "superseded" && login().LoginAttemptID == first.LoginAttemptID {
				t.Fatal("first login was not superseded")
			}
			if tc == "unauthenticated" {
				waitForCondition(t, 2*time.Second, "scheduler stops abandoned Gate-only process", func() bool { return !pidAlive(pid) })
			} else {
				start := len(readFakeCalls(t, tailscale.GateSocketPath(f.paths)))
				waitForCondition(t, 2*time.Second, "scheduler observes current login", func() bool {
					return len(readFakeCalls(t, tailscale.GateSocketPath(f.paths))) > start
				})
				if !pidAlive(pid) {
					t.Fatalf("cancellation stopped the %s process", tc)
				}
			}
		})
	}
}

func TestV4GateProcessCleanupFailuresAreReportedOnCloseAndExpiry(t *testing.T) {
	for _, endpoint := range []string{"close", "expiry"} {
		for _, fault := range []string{"down_error", "logout_error", "socket_unlink"} {
			t.Run(endpoint+"/"+fault, func(t *testing.T) {
				stubs := buildFakeTailscaleStubs(t)
				cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
					TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				}}
				if fault == "logout_error" {
					cfg.Userspace.IdentityMode = "ephemeral"
				}
				f := newV4GateDaemonFixture(t, cfg, nil, nil)
				if rec := f.do(http.MethodPost, "/v1/gate/open", `{"name":"preview","target":"127.0.0.1:3000","ttl":"1m"}`); rec.Code != http.StatusOK {
					t.Fatalf("open: %s", rec.Body)
				}
				st, _, err := store.ReadGateRuntimeState(f.server.state)
				us1Must(t, err)
				if fault == "socket_unlink" {
					us1Must(t, os.Remove(st.SocketPath))
					us1Must(t, os.Mkdir(st.SocketPath, 0o700))
					defer os.Remove(st.SocketPath)
				} else {
					writeStubControl(t, stubs.controlFile, map[string]any{fault: "fixture cleanup failure"})
				}
				reason := "user_close"
				if endpoint == "close" {
					rec := f.do(http.MethodPost, "/v1/gate/close", `{"all":true}`)
					if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "gate_cleanup_failed") {
						t.Fatalf("close swallowed the cleanup failure: %d %s", rec.Code, rec.Body)
					}
				} else {
					f.advanceClock(time.Minute)
					reason = "ttl_expired"
				}
				waitForCondition(t, 1900*time.Millisecond, "verified child stopped despite failed cleanup", func() bool {
					return !tailscale.IsVerifiedProcessAlive(st.Process)
				})
				waitForCondition(t, 2*time.Second, "durable cleanup failure event", func() bool {
					return len(v4GateEvents(t, f, "gate_cleanup_failed")) != 0
				})
				assertV4GateEvent(t, f, "gate_cleanup_failed", "preview", reason)
				current, _, err := store.ReadGateRuntimeState(f.server.state)
				us1Must(t, err)
				if !current.ProcessCleanupFailed || current.ProcessCleanupScopes["preview"].IsZero() || len(current.Leases) != 0 {
					t.Fatal("teardown lost process cleanup evidence after removing the lease")
				}
				if fault == "socket_unlink" {
					us1Must(t, os.Remove(st.SocketPath))
				}
				writeStubControl(t, stubs.controlFile, map[string]any{})
				if endpoint == "close" {
					restartV4GateManager(t, f, f.now)
				}
				waitForCondition(t, 3*time.Second, "verified process cleanup recovery", func() bool {
					events := v4GateEvents(t, f, "gate_cleanup_failed")
					return slices.ContainsFunc(events, func(event notify.EventWithDeliveries) bool {
						return event.ScopeName == "preview" && event.Transition == "recovered"
					})
				})
				assertV4GateCleanupRecoveryCount(t, f, "preview", 1)
			})
		}
	}
}

func useV4GateMockMihomo(t *testing.T, f *v4GateDaemonFixture) {
	t.Helper()
	cfg, err := store.LoadConfig(f.cfgRoot)
	us1Must(t, err)
	mock := &contractAPI{t: t, paths: f.paths, config: f.cfgRoot, cfg: cfg, ports: make(map[uint16]uint16)}
	mock.useMockCore()
	mock.addSubscription()
	f.server.telemetryBarrier = make(chan struct{}, 1)
	us1Must(t, store.WriteConfig(f.cfgRoot, mock.cfg))
}

func newV4OfflineHostGate(t *testing.T) (*v4GateDaemonFixture, fakeTailscaleStubs, string) {
	t.Helper()
	stubs := buildFakeTailscaleStubs(t)
	sock := filepath.Join(shortTempDir(t), "host.sock")
	ln, err := net.Listen("unix", sock)
	us1Must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	cfg := store.TailscaleConfig{Mode: "host", Userspace: store.UserspaceNodeConfig{TailscaleBinary: stubs.tailscalePath}}
	cfg.Gate.HostSocket = sock
	return newV4GateDaemonFixture(t, cfg, nil, nil), stubs, sock
}

func requireV4GateHTTP(t *testing.T, f *v4GateDaemonFixture, path, body string, status int, code string) {
	t.Helper()
	rec := f.do(http.MethodPost, path, body)
	if rec.Code != status || code != "" && !strings.Contains(rec.Body.String(), code) {
		t.Fatalf("%s returned %d, want %d (%s): %s", path, rec.Code, status, code, rec.Body)
	}
}

func TestV4GatePreBindRevocationWaitsForValidation(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	sock := tailscale.GateSocketPath(f.paths)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	listen := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	requireV4GateHTTP(t, f, "/v1/gate/open",
		fmt.Sprintf(`{"name":"existing","target":%q,"proto":"tcp","port":28551}`, listen), 200, "")
	cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: listen}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	candidate := contractRoute("new-route", allocFreeLoopbackPort(t))
	candidate.Subscriptions = []string{"absent"}
	writeRoutes := func(r route.Route) {
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{r}})
	}
	before, err := os.ReadFile(filepath.Join(f.paths.StateDir, store.GateStateFile))
	us1Must(t, err)
	calls := readFakeCalls(t, sock)
	unchanged := func() {
		t.Helper()
		after, err := os.ReadFile(filepath.Join(f.paths.StateDir, store.GateStateFile))
		us1Must(t, err)
		if string(after) != string(before) || readFakeServeState(t, sock).TCP["28551"].TCPForward == "" ||
			len(readFakeCalls(t, sock)) != len(calls) {
			t.Fatalf("failed apply changed lease ownership or Serve")
		}
	}
	writeRoutes(candidate)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 422, "validation_failed")
	unchanged()
	candidate.Subscriptions = []string{"primary"}
	writeRoutes(candidate)
	f.server.opts.ValidateExec = func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) {
		return []byte("fixture rejected candidate"), errors.New("mihomo -t failed")
	}
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 422, "validation_failed")
	unchanged()
	f.server.opts.ValidateExec = func(context.Context, *os.File, *os.File, *os.File) ([]byte, error) { return nil, nil }
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_delay": 0.4})
	applied := make(chan *httptest.ResponseRecorder, 1)
	go func() { applied <- f.do(http.MethodPost, "/v1/apply", "{}") }()
	waitForCondition(t, time.Second, "validated apply issued Serve reset", func() bool {
		return slices.ContainsFunc(readFakeCalls(t, sock)[len(calls):], func(args []string) bool {
			return slices.Equal(args, []string{"serve", "reset"})
		})
	})
	if !f.server.runtimeMu.TryLock() {
		t.Error("pre-bind Gate cleanup held runtimeMu")
	} else {
		f.server.runtimeMu.Unlock()
	}
	check, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	lock, err := f.paths.LockConfigContext(check, true)
	if err != nil {
		t.Errorf("pre-bind Gate cleanup held the config lock: %v", err)
	} else {
		us1Must(t, lock.Close())
	}
	select {
	case result := <-applied:
		if result.Code != http.StatusOK {
			t.Fatalf("validated apply returned %d: %s", result.Code, result.Body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("validated apply did not return")
	}
	if readFakeServeState(t, sock).TCP["28551"].TCPForward != "" {
		t.Fatal("validated bind left the old literal mapping in Serve")
	}
}

func TestV4GateApplyFencesRemovedRouteWhileHostCleanupFails(t *testing.T) {
	f, stubs, sock := newV4OfflineHostGate(t)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	a := contractRoute("original", allocFreeLoopbackPort(t))
	c := contractRoute("unrelated", allocFreeLoopbackPort(t))
	writeRoutes := func(routes ...route.Route) {
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
	}
	writeRoutes(a, c)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"exposed","route":"original","port":28552}`, 200, "")
	writeStubControl(t, stubs.controlFile, map[string]any{"remove_error_ports": []string{"28552"}})
	writeRoutes(c)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "gate_reconcile_error")
	st, _, err := store.ReadGateRuntimeState(f.server.state)
	us1Must(t, err)
	if lease := st.Leases["exposed"]; !lease.CleanupFailed || lease.RouteName != a.Name ||
		lease.Target != fmt.Sprintf("127.0.0.1:%d", a.ListenPort) {
		t.Fatalf("lost the original endpoint's owner: %+v", lease)
	}
	b := contractRoute("replacement", a.ListenPort)
	writeRoutes(b, c)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 409, "gate_conflict")
	if readFakeServeState(t, sock).TCP["28552"].TCPForward == "" {
		t.Fatal("failed host cleanup did not leave the fixture mapping")
	}
	c.Filter.Nodes = []string{contractSecond}
	writeRoutes(c)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	writeStubControl(t, stubs.controlFile, map[string]any{})
	requireV4GateHTTP(t, f, "/v1/gate/close", `{"name":"exposed"}`, 200, "")
	writeRoutes(b, c)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	assertV4GateEvent(t, f, "gate_closed", "exposed", "route_unavailable")
}

func TestV4GateKnownOwnershipSurvivesRejectedFile(t *testing.T) {
	for _, fault := range []string{"permissions", "corruption"} {
		t.Run(fault, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
				Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"expires","target":"127.0.0.1:3009","proto":"tcp","port":28553,"ttl":"1m"}`, 200, "")
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"survives","target":"127.0.0.1:3010","proto":"tcp","port":28554,"ttl":"5m"}`, 200, "")
			file := filepath.Join(f.paths.StateDir, store.GateStateFile)
			original, err := os.ReadFile(file)
			us1Must(t, err)
			rejected := original
			if fault == "permissions" {
				us1Must(t, os.Chmod(file, 0o644))
			} else {
				rejected = []byte("{broken")
				us1Must(t, os.WriteFile(file, rejected, 0o600))
			}
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"denied","target":"127.0.0.1:3011","proto":"tcp","port":28555}`, 500, "gate_state_unavailable")
			pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
			sock := tailscale.GateSocketPath(f.paths)
			unknown := tailscale.NewManager(f.paths, f.server.state, nil, nil)
			if err := unknown.Shutdown(t.Context()); err == nil || !pidAlive(pid) ||
				readFakeServeState(t, sock).TCP["28553"].TCPForward == "" {
				t.Fatalf("cold cleanup acted on unknown ownership: %v", err)
			}
			f.advanceClock(time.Minute)
			waitForCondition(t, 2*time.Second, "known lease expired", func() bool {
				return readFakeServeState(t, sock).TCP["28553"].TCPForward == ""
			})
			us1Must(t, f.server.gate.Shutdown(t.Context()))
			waitForCondition(t, time.Second, "verified child reaped after shutdown", func() bool { return !pidAlive(pid) })
			if len(readFakeServeState(t, sock).TCP) != 0 {
				t.Fatal("known Serve state survived shutdown")
			}
			data, err := os.ReadFile(file)
			us1Must(t, err)
			if string(data) != string(rejected) {
				t.Fatal("cleanup overwrote rejected ownership")
			}
			us1Must(t, os.WriteFile(file, original, 0o600))
			us1Must(t, os.Chmod(file, 0o600))
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"repaired","target":"127.0.0.1:3011","proto":"tcp","port":28555}`, 200, "")
			if mappings := readFakeServeState(t, sock).TCP; len(mappings) != 1 || mappings["28555"].TCPForward == "" {
				t.Fatalf("repaired file resurrected prior mappings: %+v", mappings)
			}
		})
	}
}

func TestV4GateUnreadableOwnershipFencesApply(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	port := allocFreeLoopbackPort(t)
	requireV4GateHTTP(t, f, "/v1/gate/open",
		fmt.Sprintf(`{"name":"active","target":"127.0.0.1:%d","proto":"tcp","port":28556}`, port), 200, "")
	file := filepath.Join(f.paths.StateDir, store.GateStateFile)
	us1Must(t, os.Chmod(file, 0o644))
	t.Cleanup(func() { _ = os.Chmod(file, 0o600) })
	for _, mode := range []string{"host", "disabled"} {
		changed := cfg
		changed.Mode = mode
		us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, changed))
		requireV4GateHTTP(t, f, "/v1/apply", "{}", 409, "gate_conflict")
	}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	for i, port := range []uint16{port, allocFreeLoopbackPort(t)} {
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{contractRoute("changed", port)}})
		if i == 0 {
			requireV4GateHTTP(t, f, "/v1/apply", "{}", 409, "gate_conflict")
		} else {
			requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
		}
	}
	if readFakeServeState(t, tailscale.GateSocketPath(f.paths)).TCP["28556"].TCPForward == "" {
		t.Fatal("unrelated apply altered the live lease")
	}
}

func TestV4GateOpenValidatesBeforeReservedCleanup(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	target := fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))
	requireV4GateHTTP(t, f, "/v1/gate/open",
		fmt.Sprintf(`{"name":"existing","target":%q,"proto":"tcp","port":28557}`, target), 200, "")
	cfg.Userspace.Outbound = store.UserspaceOutboundConfig{Enabled: true, Listen: target}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	sock := tailscale.GateSocketPath(f.paths)
	calls := len(readFakeCalls(t, sock))
	file := filepath.Join(f.paths.StateDir, store.GateStateFile)
	before, err := os.ReadFile(file)
	us1Must(t, err)
	for _, req := range []struct {
		body   string
		status int
	}{
		{`{"name":"bad","target":"example.org:99","proto":"tcp","port":28558}`, 422},
		{`{"name":"bad","target":"127.0.0.1:3030","proto":"tcp","port":28558,"ttl":"1s"}`, 422},
		{`{"name":"existing","target":"127.0.0.1:3030","proto":"tcp","port":28558}`, 409},
	} {
		requireV4GateHTTP(t, f, "/v1/gate/open", req.body, req.status, "")
		after, err := os.ReadFile(file)
		us1Must(t, err)
		if string(after) != string(before) || len(readFakeCalls(t, sock)) != calls ||
			readFakeServeState(t, sock).TCP["28557"].TCPForward == "" {
			t.Fatalf("invalid Open mutated ownership or contacted Tailscale: %s", req.body)
		}
	}
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"valid","target":"127.0.0.1:3030","proto":"tcp","port":28558}`, 200, "")
	serve := readFakeServeState(t, sock)
	if serve.TCP["28557"].TCPForward != "" || serve.TCP["28558"].TCPForward == "" {
		t.Fatalf("valid Open did not enforce the reservation: %+v", serve)
	}
}

func TestV4GateOnlyExpiryStopsOnServeFailure(t *testing.T) {
	for _, identity := range []string{"persistent", "ephemeral"} {
		t.Run(identity, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				IdentityMode: identity, TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"expired","target":"127.0.0.1:3030","proto":"tcp","port":28561,"ttl":"1m"}`, 200, "")
			if identity == "persistent" {
				requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"sibling","target":"127.0.0.1:3031","proto":"tcp","port":28562,"ttl":"5m"}`, 200, "")
			}
			writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "fixture reset failure", "remove_error_ports": []string{"28561"}})
			pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
			sock := tailscale.GateSocketPath(f.paths)
			if readFakeServeState(t, sock).TCP["28561"].TCPForward == "" {
				t.Fatal("fixture mapping was not installed")
			}
			f.advanceClock(time.Minute)
			waitForCondition(t, 2*time.Second, "verified node stopped on expiry", func() bool { return !pidAlive(pid) })
			current, _, err := store.ReadGateRuntimeState(f.server.state)
			us1Must(t, err)
			if !current.PendingServeReset || !slices.Contains(current.PendingCleanupLeases, "expired") {
				t.Fatalf("failed expiry lost reset evidence: %+v", current)
			}
			waitForCondition(t, time.Second, "expiry failure was journaled", func() bool {
				return len(v4GateEvents(t, f, "gate_cleanup_failed")) != 0
			})
			writeStubControl(t, stubs.controlFile, map[string]any{})
			if identity == "persistent" {
				waitForCondition(t, 5*time.Second, "only the valid sibling was restored", func() bool {
					state := readFakeServeState(t, sock)
					return state.TCP["28561"].TCPForward == "" && state.TCP["28562"].TCPForward != ""
				})
			}
		})
	}
}

func TestV4GateExpiryDeadlineIncludesConcurrentClose(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"manual","target":"127.0.0.1:3030","proto":"tcp","port":28563,"ttl":"5m"}`, 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"expires","target":"127.0.0.1:3031","proto":"tcp","port":28564,"ttl":"1m"}`, 200, "")
	writeStubControl(t, stubs.controlFile, map[string]any{
		"remove_delay_ports": map[string]float64{"28563": 1.2, "28564": 1.0}, "reset_delay": 1.0,
	})
	sock := tailscale.GateSocketPath(f.paths)
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.do(http.MethodPost, "/v1/gate/close", `{"name":"manual"}`) }()
	waitForCondition(t, time.Second, "manual removal already running", func() bool {
		return slices.ContainsFunc(readFakeCalls(t, sock), func(args []string) bool {
			return slices.Contains(args, "--tcp=28563") && slices.Contains(args, "off")
		})
	})
	f.advanceClock(time.Minute)
	waitForCondition(t, 2*time.Second, "expired mapping unreachable despite stalled close", func() bool {
		return !pidAlive(pid) || readFakeServeState(t, sock).TCP["28564"].TCPForward == ""
	})
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("manual close remained blocked")
	}
	writeStubControl(t, stubs.controlFile, map[string]any{})
}

func TestV4GatePersistentResetSurvivesEphemeralIdentity(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		IdentityMode: "persistent", TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"persistent","target":"127.0.0.1:3030","proto":"tcp","port":28565,"ttl":"1m"}`, 200, "")
	sock := tailscale.GateSocketPath(f.paths)
	pid := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).PID
	writeStubControl(t, stubs.controlFile, map[string]any{"reset_error": "fixture reset failure"})
	f.advanceClock(time.Minute)
	waitForCondition(t, 2*time.Second, "persistent process dead after expiry", func() bool { return !pidAlive(pid) })
	waitForCondition(t, time.Second, "persistent incident opened", func() bool {
		return len(v4GateEvents(t, f, "gate_cleanup_failed")) == 1
	})
	staleServe, err := os.ReadFile(sock + ".fake-state.json")
	us1Must(t, err)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	f.stopDaemon(false)
	cfg.Userspace.IdentityMode = "ephemeral"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	writeStubControl(t, stubs.controlFile, map[string]any{})
	ephemeral := startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, f.now)
	requireV4GateHTTP(t, ephemeral, "/v1/gate/login", `{"wait":false}`, 200, "")
	// The fixture uses one file per socket. Give the ephemeral node its own
	// Serve state, and restore the persistent fixture's stale mapping later.
	ephemeralRunner := tailscale.Runner{Binary: stubs.tailscalePath, SocketPath: sock, HomeDir: tailscale.GateStateDir(f.paths)}
	us1Must(t, ephemeralRunner.ServeReset(t.Context()))
	st, _, err := store.ReadGateRuntimeState(ephemeral.server.state)
	us1Must(t, err)
	if st.IdentityMode != "ephemeral" || st.PendingServeReset || !slices.Contains(st.DeferredServeResets["persistent"].Names, "persistent") {
		t.Fatalf("temporary identity consumed the original reset intent: %+v", st)
	}
	if events := v4GateEvents(t, ephemeral, "gate_cleanup_failed"); len(events) != 1 || events[0].Transition != "opened" {
		t.Fatalf("temporary identity resolved the persistent incident: %+v", events)
	}
	ephemeral.stopDaemon(true)
	us1Must(t, os.WriteFile(sock+".fake-state.json", staleServe, 0o600))
	cfg.Userspace.IdentityMode = "persistent"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	before := len(readFakeCalls(t, sock))
	persistent := startV4GateDaemonFixture(t, f.paths, f.cfgRoot, nil, f.now)
	requireV4GateHTTP(t, persistent, "/v1/gate/login", `{"wait":false}`, 200, "")
	st, _, err = store.ReadGateRuntimeState(persistent.server.state)
	us1Must(t, err)
	if st.PendingServeReset || len(st.DeferredServeResets) != 0 ||
		readFakeServeState(t, sock).TCP["28565"].TCPForward != "" ||
		!slices.ContainsFunc(readFakeCalls(t, sock)[before:], func(args []string) bool {
			return slices.Equal(args, []string{"serve", "reset"})
		}) {
		t.Fatalf("original identity did not confirm its reset: %+v", st)
	}
	assertV4GateCleanupRecoveryCount(t, persistent, "persistent", 1)
	assertV4GateEvent(t, persistent, "gate_expired", "persistent", "ttl_expired")
}

func assertV4GateCleanupRecoveryCount(t *testing.T, f *v4GateDaemonFixture, scope string, want int) {
	t.Helper()
	var count int
	us1Must(t, f.server.telemetry.WriterDB().QueryRowContext(t.Context(), `
		SELECT count(*) FROM events
		WHERE scope_kind='gate' AND scope_name=? AND event_type='gate_cleanup_failed' AND transition='recovered'
	`, scope).Scan(&count))
	if count != want {
		t.Fatalf("gate %q has %d cleanup recoveries, want %d", scope, count, want)
	}
}

func TestV4GateRouteCleanupRetryKeepsOriginalReason(t *testing.T) {
	for _, recovery := range []string{"scheduler", "restart"} {
		t.Run(recovery, func(t *testing.T) {
			f, stubs, sock := newV4OfflineHostGate(t)
			us1Must(t, f.server.gate.StopScheduler(t.Context()))
			routeState := store.ActiveRouteState{Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 18661, Status: "available"}
			f.server.publishedRuntime.Store(&store.RuntimeState{Routes: map[string]store.ActiveRouteState{"work": routeState}})
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"exposed","route":"work","port":28566}`, 200, "")
			writeStubControl(t, stubs.controlFile, map[string]any{"remove_error_ports": []string{"28566"}})
			err := f.server.gate.RevokeRouteLeases(t.Context(), "work", "circuit_breaker")
			if err == nil {
				t.Fatal("fixture failed to retain the mapping")
			}
			writeStubControl(t, stubs.controlFile, map[string]any{})
			if recovery == "restart" {
				restartV4GateManager(t, f, f.now)
			} else {
				f.server.gate.StartScheduler(t.Context())
			}
			waitForCondition(t, 2*time.Second, "cleanup emitted closure", func() bool {
				return len(v4GateEvents(t, f, "gate_closed")) != 0
			})
			if events := v4GateEvents(t, f, "gate_closed"); len(events) != 1 || readFakeServeState(t, sock).TCP["28566"].TCPForward != "" {
				t.Fatalf("retry did not settle exactly one mapping: %+v", events)
			}
			assertV4GateEvent(t, f, "gate_closed", "exposed", "circuit_breaker")
		})
	}
}

func TestV4GateExplicitLogoutReportsCleanupFailure(t *testing.T) {
	for _, fault := range []string{"logout_error", "socket"} {
		t.Run(fault, func(t *testing.T) {
			stubs := buildFakeTailscaleStubs(t)
			cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
				TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
			}}
			f := newV4GateDaemonFixture(t, cfg, nil, nil)
			us1Must(t, f.server.gate.StopScheduler(t.Context()))
			requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"logout-scope","target":"127.0.0.1:3030"}`, 200, "")
			st, _, err := store.ReadGateRuntimeState(f.server.state)
			us1Must(t, err)
			identityFile := filepath.Join(tailscale.GateStateDir(f.paths), "tailscaled.state")
			us1Must(t, os.WriteFile(identityFile, []byte("persistent fixture identity"), 0o600))
			if fault == "socket" {
				us1Must(t, os.Remove(st.SocketPath))
				us1Must(t, os.Mkdir(st.SocketPath, 0o700))
				t.Cleanup(func() { _ = os.Remove(st.SocketPath) })
			} else {
				writeStubControl(t, stubs.controlFile, map[string]any{"logout_error": "failed with " + gateTestToken})
			}
			rec := f.do(http.MethodPost, "/v1/gate/logout", "{}")
			if rec.Code != 500 || !strings.Contains(rec.Body.String(), "gate_cleanup_failed") {
				t.Fatalf("logout lost typed failure: %d %s", rec.Code, rec.Body)
			}
			assertGateEventRedacted(t, rec.Body.String())
			current, _, err := store.ReadGateRuntimeState(f.server.state)
			us1Must(t, err)
			if len(current.Leases) != 0 || current.ProcessCleanupScopes["logout-scope"].IsZero() ||
				tailscale.IsVerifiedProcessAlive(st.Process) || len(readFakeServeState(t, st.SocketPath).TCP) != 0 {
				t.Fatalf("logout did not reset Serve, stop process and retain scope: %+v", current)
			}
			assertV4GateEvent(t, f, "gate_cleanup_failed", "logout-scope", "logout")
			for _, event := range v4GateEvents(t, f, "gate_cleanup_failed") {
				assertGateEventRedacted(t, event.Summary+string(event.Context))
			}
			if fault == "socket" {
				us1Must(t, os.Remove(st.SocketPath))
			}
			writeStubControl(t, stubs.controlFile, map[string]any{})
			requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
			if _, err := os.Stat(identityFile); !os.IsNotExist(err) {
				t.Fatalf("logout retry left the saved identity: %v", err)
			}
			assertV4GateCleanupRecoveryCount(t, f, "logout-scope", 1)
		})
	}
}

func TestV4GateExternalProxyFollowsPublishedManagedAlias(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t))},
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	managed := route.Route{Name: "tailscale-only", Type: route.Pinned, ListenPort: allocFreeLoopbackPort(t), Tailscale: []string{"default"}}
	alias := route.Route{Name: "alias", Type: route.External, ProxyURL: fmt.Sprintf("http://127.0.0.1:%d", managed.ListenPort)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	us1Must(t, err)
	defer ln.Close()
	independent := route.Route{Name: "independent", Type: route.External, ProxyURL: "http://" + ln.Addr().String()}
	writeRoutes := func(routes ...route.Route) {
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
	}
	writeRoutes(managed, alias, independent)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/logout", "{}", 200, "")
	sock := tailscale.GateSocketPath(f.paths)
	calls := len(readFakeCalls(t, sock))
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: "alias"}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/gate/login", `{"wait":false}`, 422, "routing loop")
	writeRoutes(alias, independent)
	requireV4GateHTTP(t, f, "/v1/gate/login", `{"wait":false}`, 409, "route_unavailable")
	if len(readFakeCalls(t, sock)) != calls {
		t.Fatal("ineligible published alias reached the Tailscale command runner")
	}
	cfg.Userspace.Network.ControlProxy.Route = "independent"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/gate/login", `{"wait":false}`, 200, "")
	if env := readFakeLaunchRecord(t, tailscale.GateStateDir(f.paths)).Env; env["HTTP_PROXY"] != independent.ProxyURL {
		t.Fatalf("independent loopback proxy was not injected: %q", env["HTTP_PROXY"])
	}
}

func TestV4GateRevokesExternalAliasExposureBeforeProxyUse(t *testing.T) {
	f, cfg := newV4RouteGateFixture(t)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	useV4GateMockMihomo(t, f)
	host, err := net.Listen("tcp", "127.0.0.1:18651")
	us1Must(t, err)
	defer host.Close()
	alias := route.Route{Name: "alias", Type: route.External, ProxyURL: "http://127.0.0.1:18651"}
	us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{alias}})
	cfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: alias.Name}
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 409, "gate_conflict")
	us1Must(t, f.server.gate.ReconcileDesired(t.Context(), nil))
	assertV4RouteGateRevoked(t, f, "control_proxy_loop")
}

func TestV4GateGuardKeepsAppliedPreferencesDuringUnrelatedOpen(t *testing.T) {
	stubs := buildFakeTailscaleStubs(t)
	// Give the owned SOCKS listener an offline handshake so we can
	// distinguish a guard policy rejection from successful forwarding.
	source, err := os.ReadFile(stubs.tailscaledPath)
	us1Must(t, err)
	pattern := "while running:\n    try:\n        conn, _ = srv.accept()"
	replacement := `def serve_socks():
    import struct
    while running:
        with socks_srv.accept()[0] as conn:
            with conn.makefile("rb") as stream:
                if stream.read(3) != b"\x05\x01\x00":
                    continue
                conn.sendall(b"\x05\x00")
                header = stream.read(4)
                if len(header) != 4 or header[3] != 3:
                    continue
                stream.read(stream.read(1)[0] + 2)
                conn.sendall(struct.pack("!BBBBIH", 5, 0, 0, 1, 0, 0))

if socks_srv is not None:
    import threading
    threading.Thread(target=serve_socks, daemon=True).start()

` + pattern
	if !strings.Contains(string(source), pattern) {
		t.Fatal("fixture SOCKS listener changed")
	}
	us1Must(t, os.WriteFile(stubs.tailscaledPath, []byte(strings.Replace(string(source), pattern, replacement, 1)), 0o700))
	cfg := store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{
		TailscaledBinary: stubs.tailscaledPath, TailscaleBinary: stubs.tailscalePath,
		Outbound: store.UserspaceOutboundConfig{Enabled: true, Listen: fmt.Sprintf("127.0.0.1:%d", allocFreeLoopbackPort(t)),
			ExitNode: "100.64.0.88"},
	}}
	f := newV4GateDaemonFixture(t, cfg, nil, nil)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	check := func(want bool) {
		t.Helper()
		full, err := f.server.gate.Status(t.Context(), false, time.Second, nil)
		us1Must(t, err)
		if full.Node.OutboundActive != want || f.server.gate.StatusSummary(t.Context())["outbound_active"] != want {
			t.Fatalf("diagnostics did not reflect the verified preferences: %+v", full.Node)
		}
		conn, err := net.DialTimeout("tcp", cfg.Userspace.Outbound.Listen, time.Second)
		us1Must(t, err)
		defer conn.Close()
		us1Must(t, conn.SetDeadline(time.Now().Add(time.Second)))
		_, err = conn.Write([]byte{5, 1, 0})
		us1Must(t, err)
		var greeting [2]byte
		_, err = io.ReadFull(conn, greeting[:])
		us1Must(t, err)
		target := "fixture.test"
		request := append([]byte{5, 1, 0, 3, byte(len(target))}, target...)
		_, err = conn.Write(append(request, 0, 80))
		us1Must(t, err)
		var reply [10]byte
		_, err = io.ReadFull(conn, reply[:])
		us1Must(t, err)
		if want && reply[1] != 0 || !want && reply[1] != 2 {
			t.Fatalf("unexpected CONNECT response %x, want forwarding=%v", reply, want)
		}
	}
	check(false)
	cfg.Userspace.Outbound.ExitNode = "100.64.0.89"
	us1Must(t, store.WriteTailscaleConfig(f.cfgRoot, cfg))
	writeStubControl(t, stubs.controlFile, map[string]any{"exit_node_status": map[string]any{
		"ID": "new-exit", "TailscaleIPs": []string{"100.64.0.89"}, "Online": true,
	}})
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"unrelated","target":"127.0.0.1:3030"}`, 200, "")
	check(false)
	requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	check(true)
}
