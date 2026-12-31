package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/store"
)

func runCLIWithOutput(t *testing.T, home string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	exit := app.Run(append([]string{"--home", home}, args...))
	return exit, stdout.String(), stderr.String()
}

func TestRingDiagCLIValidationAndOffline(t *testing.T) {
	home := t.TempDir()

	// Offline doctor returns v2 envelope, zero writes to empty home.
	data := runRingCLI(t, home, "", 0, "ring", "doctor", "--offline")
	var doc map[string]any
	opsMust(t, json.Unmarshal(data, &doc))
	if doc["layers"] == nil || doc["observation"] == nil {
		t.Fatalf("offline doctor missing fields: %s", data)
	}

	// Offline doctor human rendering works without error.
	exit, stdout, stderr := runCLIWithOutput(t, home, "ring", "doctor", "--offline")
	if exit != 0 || stderr != "" || !strings.Contains(stdout, "Ring Doctor (") {
		t.Fatalf("offline doctor human exit=%d stdout=%q stderr=%q", exit, stdout, stderr)
	}

	// Help flags for all Phase 6 commands exit 0.
	for _, sub := range []string{"status", "watch", "peers", "ping", "netcheck", "doctor", "history", "logs"} {
		runRingCLI(t, home, "", 0, "ring", sub, "--help")
	}

	// Usage / exit-2 validation across Phase 6 commands.
	badArgs := []string{
		"ring watch --unknown",
		"ring peers extra",
		"ring peers --limit 0",
		"ring peers --limit 1001",
		"ring ping",
		"ring ping db.corp.internal --method icmp",
		"ring ping db.corp.internal --samples 11",
		"ring ping db.corp.internal --samples 3 --count 3",
		"ring netcheck --timeout 3s",
		"ring netcheck --standalone --timeout 15s",
		"ring netcheck --standalone --timeout 0s",
		"ring doctor --port 22",
		"ring doctor --peer db.corp.internal --route daily",
		"ring doctor --offline --peer db.corp.internal",
		"ring doctor --peer db.corp.internal --port 0",
		"ring history --since not-a-time",
		"ring history --limit 1001",
		"ring logs --lines 0",
		"ring logs --lines 1001",
		"events list --scope-kind invalid_kind",
	}
	for _, line := range badArgs {
		fields := strings.Fields(line)
		if fields[0] == "ring" {
			runRingCLI(t, home, "", 2, fields...)
		} else {
			exit, _, _ := runCLIWithOutput(t, home, append([]string{"--json"}, fields...)...)
			if exit != 2 {
				t.Fatalf("%q exit %d, want 2", line, exit)
			}
		}
	}

	// Zero writes to empty home directory.
	entries, err := os.ReadDir(home)
	opsMust(t, err)
	if len(entries) != 0 {
		t.Fatalf("offline/validation commands wrote to home: %v", entries)
	}
}

func TestRingDiagCLIAuthenticatedCommands(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)

	var seenHistorySince atomic.Value
	var seenScopeKinds []string
	var lastPingBody atomic.Value
	var lastNetcheckBody atomic.Value
	var lastDiagnoseBody atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			t.Errorf("missing/wrong authorization on %s", r.URL.Path)
		}
		switch r.URL.Path {
		case "/v2/ring/status":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{
				"phase":"ready","mode":"bidirectional","auth_generation":7,"lockdown":false,
				"effective":{"outbound":true,"inbound":true,"relay":false},
				"plugin":{"state":"running","backend_state":"running","observation":{"source":"ipn","freshness":"fresh","confidence":"high","coverage":"complete"}},
				"bridge":{"state":"ready"},
				"control_connected":true,
				"home_derp":1,
				"key_expiry_at":"2030-01-01T00:00:00Z",
				"key_expiry_remaining_sec":86400,
				"peer_path_summary":{"direct":2,"derp":1,"peer_relay":0,"idle":0,"unknown":0,"offline":0,"stale":0},
				"degradation_warnings":[{"code":"ring_path_degraded","severity":"warning","peer_alias":"db.corp.internal","confidence":"high","suggested_command":"hoopa ring doctor"}],
				"degradation_warnings_truncated":false,
				"gate_count":1,
				"active_gates":[{"name":"ssh","lease_id":"l-1","port":2222,"expires_at":"2030-01-01T01:00:00Z","remaining_sec":3600,"active_connections":1}],
				"active_gates_truncated":false,
				"relay":{"configured":false,"effective":false}
			}}`)
		case "/v2/ring/peers":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"items":[{"id":"n-db","alias":"db.corp.internal","online":true,"path":"direct","home_derp":1,"rtt_ms":1.5,"observation":{"source":"ipn","freshness":"fresh","confidence":"high","coverage":"complete"}}],"next_cursor":null}}`)
		case "/v2/ring/ping":
			raw, _ := io.ReadAll(r.Body)
			lastPingBody.Store(string(raw))
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"peer_alias":"db.corp.internal","method":"tsmp","samples":[{"index":1,"warmup":false,"result":"ok","path":"direct","rtt_ms":1.2,"observed_at":"2030-01-01T00:00:00Z"}],"attempted":1,"stable_path":"direct","probe_induced_change":false,"p50_ms":1.2,"jitter_ms":0.1,"observation":{"source":"tsmp","freshness":"fresh","confidence":"high","coverage":"complete"}}}`)
		case "/v2/ring/netcheck":
			raw, _ := io.ReadAll(r.Body)
			lastNetcheckBody.Store(string(raw))
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"source":"standalone","observation":{"source":"standalone","freshness":"fresh","confidence":"high","coverage":"complete"},"nat":{"udp":true,"udp_send_ok":true,"ipv4":true,"ipv4_send_ok":true,"ipv6":false,"ipv6_send_ok":false,"mapping_varies_by_destination":false,"port_mapping":null},"derp_regions":[{"id":1,"name":"lab","latency_ms":12.3,"metric":"probe","observation":{"source":"standalone","freshness":"fresh","confidence":"high","coverage":"complete"}}]}}`)
		case "/v2/ring/diagnose":
			raw, _ := io.ReadAll(r.Body)
			lastDiagnoseBody.Store(string(raw))
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"layers":[{"level":"L0","status":"executed","outcome":"pass","observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"complete"}},{"level":"L6","status":"executed","outcome":"pass","observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"complete"}}],"netcheck":null,"probe":null,"route_evidence":{"route":"daily","ingress":{"status":"pass","code":"http_200","observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"complete"}},"client_path":{"status":"attributed","state":"ring","code":null,"route_ref":"daily","core_identity_verified":true,"bridge_hit":true,"observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"complete"}},"invalid_port_self_check":{"status":"pass","code":"proxy_refused","observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"complete"}},"transport_verified":true,"application_outcome":"inconclusive_no_app_probe"},"findings":[],"observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"complete"}}}`)
		case "/v2/ring/history":
			seenHistorySince.Store(r.URL.Query().Get("since"))
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"items":[{"seq":1,"instance_id":"w-1","observed_at":"2030-01-01T00:00:00Z","kind":"path_transition","peer_alias":"db.corp.internal","previous_path":"direct","path":"derp","region":1}],"next_cursor":null,"coverage":"complete","gapped":false}}`)
		case "/v2/ring/logs":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"lines":["2030-01-01T00:00:00Z [info] ring: started"],"truncated":false}}`)
		case "/v2/ring/watch":
			w.Header().Set("Content-Type", "application/x-ndjson")
			io.WriteString(w, `{"schema_version":"v2","type":"snapshot_begin","seq":null,"cursor":null,"instance_id":"w-1","auth_generation":7,"observed_at":"2030-01-01T00:00:00Z","source":{"kind":"daemon"},"data":{"peer_total":0,"chunk_count":0,"status":{"phase":"ready"}}}`+"\n")
			io.WriteString(w, `{"schema_version":"v2","type":"snapshot_end","seq":null,"cursor":"cur1","instance_id":"w-1","auth_generation":7,"observed_at":"2030-01-01T00:00:00Z","source":{"kind":"daemon"},"data":{"peer_total":0,"chunk_count":0,"status_seq":1}}`+"\n")
			io.WriteString(w, `{"schema_version":"v2","type":"event","seq":2,"cursor":"cur2","instance_id":"w-1","auth_generation":7,"observed_at":"2030-01-01T00:00:01Z","source":{"kind":"plugin"},"data":{"kind":"path_transition","peer_alias":"db.corp.internal","previous_path":"direct","path":"derp","region":1}}`+"\n")
		case "/v1/events":
			seenScopeKinds = append(seenScopeKinds, r.URL.Query().Get("scope_kind"))
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"schema_version":"v1","ok":true,"data":{"events":[],"next_cursor":null,"truncated":false}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))

	// 1. Rich human status formatting
	exit, stdout, stderr := runCLIWithOutput(t, home, "ring", "status")
	if exit != 0 || stderr != "" {
		t.Fatalf("human status exit=%d stderr=%q", exit, stderr)
	}
	for _, want := range []string{"Control: connected=true", "home_derp=1", "key_expiry=", "Peers: direct=2", "Gates: active=1", "Degradation warnings:"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("human status missing %q:\n%s", want, stdout)
		}
	}

	// 2. peers (JSON + human)
	runRingCLI(t, home, "", 0, "ring", "peers")
	exit, stdout, _ = runCLIWithOutput(t, home, "ring", "peers")
	if exit != 0 || !strings.Contains(stdout, "db.corp.internal") || !strings.Contains(stdout, "direct") {
		t.Fatalf("human peers exit=%d stdout=%q", exit, stdout)
	}

	// 3. ping (--method tsmp, --count alias)
	runRingCLI(t, home, "", 0, "ring", "ping", "db.corp.internal", "--method", "tsmp", "--count", "3")
	if body, _ := lastPingBody.Load().(string); !strings.Contains(body, `"method":"tsmp"`) || !strings.Contains(body, `"samples":3`) {
		t.Fatalf("unexpected ping request body: %s", body)
	}
	exit, stdout, _ = runCLIWithOutput(t, home, "ring", "ping", "db.corp.internal")
	if exit != 0 || !strings.Contains(stdout, "stable_path=direct") {
		t.Fatalf("human ping exit=%d stdout=%q", exit, stdout)
	}

	// 4. netcheck (--active alias + --timeout)
	runRingCLI(t, home, "", 0, "ring", "netcheck", "--active", "--timeout", "4s")
	if body, _ := lastNetcheckBody.Load().(string); !strings.Contains(body, `"standalone":true`) || !strings.Contains(body, `"timeout_ms":4000`) {
		t.Fatalf("unexpected netcheck request body: %s", body)
	}
	exit, stdout, _ = runCLIWithOutput(t, home, "ring", "netcheck")
	if exit != 0 || !strings.Contains(stdout, "Netcheck: source=standalone") || !strings.Contains(stdout, "lab") {
		t.Fatalf("human netcheck exit=%d stdout=%q", exit, stdout)
	}

	// 5. doctor (full L6 flags + human output)
	runRingCLI(t, home, "", 0, "ring", "doctor", "--peer", "db.corp.internal", "--port", "22", "--route", "daily")
	if body, _ := lastDiagnoseBody.Load().(string); !strings.Contains(body, `"peer":"db.corp.internal"`) || !strings.Contains(body, `"port":22`) || !strings.Contains(body, `"route":"daily"`) {
		t.Fatalf("unexpected diagnose request body: %s", body)
	}
	exit, stdout, _ = runCLIWithOutput(t, home, "ring", "doctor", "--peer", "db.corp.internal", "--port", "22", "--route", "daily")
	if exit != 0 || !strings.Contains(stdout, "Route L6 (daily): ingress=pass(http_200) client_path=attributed/ring") {
		t.Fatalf("human doctor exit=%d stdout=%q", exit, stdout)
	}

	// 6. history (relative --since 2h converted to UTC RFC3339 Z!)
	runRingCLI(t, home, "", 0, "ring", "history", "--peer", "db.corp.internal", "--since", "2h", "--limit", "25")
	sinceGot, _ := seenHistorySince.Load().(string)
	if !strings.HasSuffix(sinceGot, "Z") {
		t.Fatalf("relative --since did not convert to UTC RFC3339 Z: %q", sinceGot)
	}
	if parsed, err := time.Parse(time.RFC3339, sinceGot); err != nil || time.Since(parsed) < 110*time.Minute || time.Since(parsed) > 130*time.Minute {
		t.Fatalf("relative --since parsed unexpectedly: %q (%v)", sinceGot, err)
	}
	exit, stdout, _ = runCLIWithOutput(t, home, "ring", "history")
	if exit != 0 || !strings.Contains(stdout, "path_transition") {
		t.Fatalf("human history exit=%d stdout=%q", exit, stdout)
	}

	// 7. logs
	runRingCLI(t, home, "", 0, "ring", "logs", "--lines", "50")
	exit, stdout, _ = runCLIWithOutput(t, home, "ring", "logs")
	if exit != 0 || !strings.Contains(stdout, "[info] ring: started") {
		t.Fatalf("human logs exit=%d stdout=%q", exit, stdout)
	}

	// 8. watch (NDJSON --json AND human streaming)
	exit, stdout, stderr = runCLIWithOutput(t, home, "--json", "ring", "watch")
	if exit != 0 || stderr != "" || strings.Count(strings.TrimSpace(stdout), "\n") != 2 {
		t.Fatalf("watch --json exit=%d stdout=%q stderr=%q", exit, stdout, stderr)
	}
	exit, stdout, stderr = runCLIWithOutput(t, home, "ring", "watch")
	if exit != 0 || stderr != "" || !strings.Contains(stdout, "[snapshot_begin]") || !strings.Contains(stdout, "path_transition") {
		t.Fatalf("watch human exit=%d stdout=%q stderr=%q", exit, stdout, stderr)
	}

	// 9. events list --scope-kind (ring, ring_peer, gate, route, core, all)
	for _, sk := range []string{"ring", "ring_peer", "gate", "route", "core", "all"} {
		exit, _, stderr = runCLIWithOutput(t, home, "--json", "events", "list", "--scope-kind", sk)
		if exit != 0 || stderr != "" {
			t.Fatalf("events list --scope-kind %s exit=%d stderr=%q", sk, exit, stderr)
		}
	}
	wantScopes := []string{"ring", "ring_peer", "gate", "route", "core", "all"}
	if len(seenScopeKinds) != len(wantScopes) {
		t.Fatalf("seen scope_kinds = %v, want %v", seenScopeKinds, wantScopes)
	}
	for i, w := range wantScopes {
		if seenScopeKinds[i] != w {
			t.Fatalf("scope_kind[%d] = %q, want %q", i, seenScopeKinds[i], w)
		}
	}
}

func TestRingOfflineDoctorFailureExitCodeAndPlatformGuards(t *testing.T) {
	// 1. Offline doctor MUST exit 1 (diagnostic_failed) AND still emit the report
	//    (JSON error.details + human stdout table) when L0 plugin_identity_mismatch fails!
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	ringBinDir := filepath.Join(paths.StateDir, "deps", "hoopa-ring")
	opsMust(t, os.MkdirAll(ringBinDir, 0700))
	opsMust(t, os.WriteFile(filepath.Join(ringBinDir, "selected.json"), []byte(`{"current":"v0.0.0-tampered"}`), 0600))

	exit, stdout, stderr := runCLIWithOutput(t, home, "--json", "ring", "doctor", "--offline")
	if exit != ExitRuntime || stderr != "" {
		t.Fatalf("offline doctor --json failure exit=%d stderr=%q stdout=%s", exit, stderr, stdout)
	}
	var env struct {
		SchemaVersion string           `json:"schema_version"`
		OK            bool             `json:"ok"`
		Error         *store.ErrorInfo `json:"error"`
	}
	opsMust(t, json.Unmarshal([]byte(stdout), &env))
	if env.SchemaVersion != "v2" || env.OK || env.Error == nil || env.Error.Code != "diagnostic_failed" || env.Error.ExitCode != ExitRuntime {
		t.Fatalf("unexpected offline doctor --json failure envelope: %s", stdout)
	}
	if env.Error.Details == nil || env.Error.Details["layers"] == nil || env.Error.Details["findings"] == nil {
		t.Fatalf("offline doctor --json failure missing report details: %s", stdout)
	}
	if !strings.Contains(stdout, `"plugin_identity_mismatch"`) {
		t.Fatalf("offline doctor --json failure missing plugin_identity_mismatch finding: %s", stdout)
	}

	exit, stdout, stderr = runCLIWithOutput(t, home, "ring", "doctor", "--offline")
	if exit != ExitRuntime {
		t.Fatalf("offline doctor text failure exit=%d, want %d (stdout=%q stderr=%q)", exit, ExitRuntime, stdout, stderr)
	}
	for _, want := range []string{"Ring Doctor (", "L0", "fail", "plugin_identity_mismatch"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("offline doctor text failure missing %q:\n%s", want, stdout)
		}
	}

	// 2. printDepsReport uses runtime.GOOS rather than hardcoded "linux".
	var buf bytes.Buffer
	printDepsReport(&buf, "CLI", deps.Report{Arch: "arm64", Scenario: "managed", Ready: true})
	wantOS := runtime.GOOS + "/arm64"
	if !strings.Contains(buf.String(), wantOS) {
		t.Fatalf("printDepsReport did not print %q: %s", wantOS, buf.String())
	}

	// 3. checkUserServicePlatform fails fast on non-Linux before writing any systemd unit file.
	if err := checkUserServicePlatform("linux"); err != nil {
		t.Fatalf("checkUserServicePlatform(linux) = %v, want nil", err)
	}
	if err := checkUserServicePlatform("darwin"); err == nil || !strings.Contains(err.Error(), "hoopa daemon run") {
		t.Fatalf("checkUserServicePlatform(darwin) = %v, want validation error advising hoopa daemon run", err)
	}
}
