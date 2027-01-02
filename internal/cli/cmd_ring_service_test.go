package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

const ringPreviewConfig = `schema_version: v2
mode: inbound-only
inbound:
  allow_peers: [n-phone]
  services:
    web:
      protocol: https
      port: 443
      target: "127.0.0.1:3773"
      allow_peers: [n-phone]
      resume: when-authorized
    dev:
      protocol: tcp
      port: 2222
      target: "[::1]:22"
      allow_tags: [tag:ops]
  presets:
    demo:
      port: 8443
      target: "127.0.0.1:3000"
      ttl: 20m
`

func TestRingIngressOfflinePreviews(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	root, err := store.OpenRoot(paths.ConfigDir, true)
	opsMust(t, err)
	defer root.Close()
	opsMust(t, root.WriteFileAtomic(store.RingConfigFile, []byte(ringPreviewConfig), store.PrivateFileMode))
	opsMust(t, root.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 21088, rule_mode: rules}]\n"), store.PrivateFileMode))
	for _, tc := range []struct{ args, want string }{
		{"apply --dry-run --offline", `"committed_revision":0`},
		{"apply --dry-run", `"services_added":["dev","web"]`},
		{"service plan web --offline", `"public_certificate_transparency":true`},
		{"service plan web", `"resume":"when-authorized"`},
		{"service status dev --offline", `"approved":null`},
		{"service list", `"services":[`},
		{"open demo --protocol https --dry-run --offline", `"ttl":"20m0s"`},
		{"open demo --dry-run", `"protocol":"tcp"`},
		{"open preview --protocol https --port 8444 --target 127.0.0.1:3000 --allow-tag tag:ops --dry-run", `"tags":["tag:ops"]`},
	} {
		raw := runRingCLI(t, home, "", 0, append([]string{"ring"}, strings.Fields(tc.args)...)...)
		if !bytes.Contains(raw, []byte(tc.want)) || !bytes.Contains(raw, []byte(`"offline":true`)) {
			t.Errorf("%s: %s", tc.args, raw)
		}
		for _, forbidden := range []string{"plan_digest", "expected_auth_generation", "expected_service_revision", "expires_at", "target_proof", "confirmed_fqdn", "operation_id"} {
			if bytes.Contains(raw, []byte(forbidden)) {
				t.Errorf("%s leaked %s", tc.args, forbidden)
			}
		}
	}
	for _, bad := range []string{
		"service plan missing", "open missing --dry-run", "open demo --target 127.0.0.1:4000 --port 8444 --dry-run",
		"open demo2 --target 127.0.0.1:21088 --port 8444 --dry-run", "open demo2 --target 127.0.0.1:3000 --port 443 --dry-run",
		"open demo2 --target 192.0.2.1:3000 --port 8444 --dry-run", "open demo2 --target 127.0.0.1:17890 --port 8444 --dry-run",
	} {
		runRingCLI(t, home, "", ExitValidation, append([]string{"ring"}, strings.Fields(bad)...)...)
	}
	for _, cmd := range []string{"service pause web", "service disable web", "operation status example-id", "apply"} {
		runRingCLI(t, home, "", ExitDaemonOffline, append([]string{"ring"}, strings.Fields(cmd)...)...)
	}
	for dir, count := range map[string]int{home: 1, paths.ConfigDir: 2} {
		files, err := os.ReadDir(dir)
		opsMust(t, err)
		if len(files) != count {
			t.Fatalf("preview wrote unexpected files %v", files)
		}
	}
	before, err := root.ReadFile(store.RingConfigFile)
	opsMust(t, err)
	if string(before) != ringPreviewConfig {
		t.Fatal("preview rewrote the declaration")
	}
}

func TestRingIngressCLIFieldsAndMethods(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	digest := strings.Repeat("b", 64)
	id := strings.Repeat("c", 32)
	const expiry = "2031-02-03T04:05:06.789Z"
	const generation = "18446744073709551614"
	plan := " --plan-digest " + digest + " --expires-at " + expiry + " --expected-auth-generation " + generation
	gate := "open preview --protocol https --port 8443 --target 127.0.0.1:3000 --ttl 30m --allow-peer n-phone"
	type call struct {
		path string
		body map[string]json.RawMessage
	}
	calls := make(chan call, 16)
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			t.Error("missing authorization")
		}
		var body map[string]json.RawMessage
		if r.Method == "GET" {
			if r.ContentLength != 0 {
				t.Error("unexpected GET body")
			}
		} else if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body["request_id"]) != 34 {
			t.Errorf("invalid write %s %s", r.Method, r.URL)
		}
		calls <- call{r.Method + " " + strings.TrimPrefix(r.URL.RequestURI(), "/v2/ring/"), body}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/ring/config/plan":
			if broken.Load() {
				io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"desired_digest":"`+digest+`"}}`)
				return
			}
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"desired_digest":"`+digest+`","committed_revision":`+generation+`}}`)
		case "/v2/ring/services/enable", "/v2/ring/services/resume", "/v2/ring/inbound/open":
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"operation_id":"op-1","state":"provisioning"}}`)
		default:
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{}}`)
		}
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))
	run := func(args string, exit int, want ...string) map[string]json.RawMessage {
		t.Helper()
		runRingCLI(t, home, "", exit, append([]string{"ring"}, strings.Fields(args)...)...)
		if len(calls) != len(want) {
			t.Fatalf("%s issued %d requests, want %v", args, len(calls), want)
		}
		var last call
		for _, req := range want {
			last = <-calls
			if last.path != req {
				t.Fatalf("%s got %s, want %s", args, last.path, req)
			}
		}
		return last.body
	}
	run("apply --dry-run --offline", ExitValidation)
	run("service list --offline", 0)
	run("open preview --target 127.0.0.1:3000 --port 8443 --allow-peer n-phone --dry-run --offline", 0)
	run("apply --dry-run", 0, "GET config/plan")
	apply := run("apply", 0, "GET config/plan", "POST config/apply")
	if string(apply["desired_digest"]) != `"`+digest+`"` || string(apply["expected_revision"]) != generation || len(apply) != 3 {
		t.Fatal("apply lost its reviewed digest or revision")
	}
	apply = run("apply --desired-digest "+digest+" --expected-revision 0 --request-id "+id, 0, "POST config/apply")
	if string(apply["expected_revision"]) != "0" || string(apply["request_id"]) != `"`+id+`"` {
		t.Fatal("explicit initial revision or request ID was replaced")
	}
	broken.Store(true)
	run("apply", ExitRuntime, "GET config/plan")
	run("service plan web", 0, "GET services/plan?name=web")
	run("service list", 0, "GET services/list")
	run("service status web", 0, "GET services/status?name=web")
	run("operation status op-1", 0, "GET operations/status?id=op-1")
	for _, action := range []string{"enable", "resume"} {
		args := "service " + action + " web" + plan + " --expected-service-revision 0"
		if action == "enable" {
			args += " --confirm-long-lived --confirm-fqdn web.lab.ts.net"
		}
		body := run(args, 0, "POST services/"+action)
		if string(body["expected_auth_generation"]) != generation || string(body["expected_service_revision"]) != "0" ||
			string(body["expires_at"]) != `"`+expiry+`"` || string(body["plan_digest"]) != `"`+digest+`"` ||
			(string(body["confirm_long_lived"]) == "true") != (action == "enable") || (string(body["confirmed_fqdn"]) == `"web.lab.ts.net"`) != (action == "enable") {
			t.Errorf("incorrect approval %s", body)
		}
	}
	for _, action := range []string{"pause", "disable"} {
		body := run("service "+action+" web", 0, "POST services/"+action)
		if len(body) != 2 || string(body["name"]) != `"web"` {
			t.Fatalf("unexpected revocation fields %s", body)
		}
	}
	cancel := run("operation cancel op-1", 0, "POST operations/cancel")
	if len(cancel) != 2 || string(cancel["operation_id"]) != `"op-1"` {
		t.Errorf("unexpected cancellation %s", cancel)
	}
	preview := run(gate+" --dry-run", 0, "POST inbound/plan")
	open := run(gate+plan+" --confirm-fqdn web.lab.ts.net", 0, "POST inbound/open")
	if len(preview) != 7 || preview["expected_auth_generation"] != nil || open["expected_service_revision"] != nil ||
		open["confirm_long_lived"] != nil || string(open["expected_auth_generation"]) != generation || string(open["confirmed_fqdn"]) != `"web.lab.ts.net"` {
		t.Fatalf("wrong Gate request %s %s", preview, open)
	}
	for _, key := range []string{"name", "protocol", "port", "target", "ttl", "allow_peers"} {
		if !bytes.Equal(open[key], preview[key]) {
			t.Errorf("Gate preview drift in %s", key)
		}
	}
	for _, bad := range []string{
		"apply --offline", "apply --expected-revision 0", "apply --desired-digest " + digest, "apply --dry-run=false",
		"service", "service plan", "service status web?x", "service list x", "service pause web --offline",
		"service enable web --confirm-long-lived", "service enable web" + plan + " --expected-service-revision 0",
		"service enable web" + plan + " --confirm-long-lived", "service resume web" + plan + " --expected-service-revision -1",
		"service resume web" + plan + " --expected-service-revision 0 --confirm-long-lived", "service disable web --request-id bad",
		"operation cancel", "operation status op-1?id=other", "operation cancel op-1 --request-id " + id + " --request-id " + id,
		"open web --protocol http", gate, gate + plan, gate + plan + " --confirm-fqdn web.lab.ts.net --dry-run",
		gate + plan + " --confirm-fqdn web.lab.ts.net --confirm-long-lived", gate + " --dry-run --protocol tcp",
		"open demo --offline", "open demo --protocol tcp --plan-digest " + digest, "open demo --dry-run=false",
		"open demo --allow-peer --dry-run", gate + plan + " --confirm-fqdn --dry-run",
	} {
		run(bad, ExitUsage)
	}
	for _, cmd := range []string{"apply", "service", "operation", "open", "close"} {
		run(cmd+" --help", 0)
	}
	if !slices.Contains(completionCandidates(paths, []string{"ring", "service"}, false), "enable") {
		t.Fatal("missing service completion")
	}
}

func TestIngressMutationTerminalExitCodes(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
		exit   int
	}{
		{"plan_expired", 410, 6}, {"approval_required", 409, 6}, {"lease_conflict", 409, 6},
		{"auth_generation_conflict", 409, 6}, {"target_denied", 403, 6}, {"capability_disabled", 403, 6},
		{"reserved_port", 422, 3}, {"budget_exhausted", 429, 6}, {"request_canceled", 499, 130},
		{"operation_timeout", 504, 1}, {"revocation_unconfirmed", 500, 1},
		{"service_stop_not_durable", 500, 1}, {"internal_error", 500, 1},
	} {
		t.Run(tc.code, func(t *testing.T) {
			home := t.TempDir()
			paths, err := store.ResolvePaths(home)
			opsMust(t, err)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				op := map[string]any{"operation_id": "fixture-op", "state": "failed", "reason": tc.code}
				switch r.URL.Path {
				case "/v2/ring/services/enable":
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(envelope{SchemaVersion: "v2", Error: &store.ErrorInfo{
						Code: tc.code, Message: "server decision", ExitCode: tc.exit, Details: op,
					}})
				case "/v2/ring/services/resume", "/v2/ring/operations/status":
					_ = json.NewEncoder(w).Encode(envelope{SchemaVersion: "v2", OK: true, Data: op})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))
			approval := []string{"--plan-digest", strings.Repeat("b", 64), "--expires-at", "2031-02-03T04:05:06Z",
				"--expected-auth-generation", "1", "--expected-service-revision", "0"}
			for _, action := range []string{"enable", "resume"} {
				args := append([]string{"ring", "service", action, "web"}, approval...)
				if action == "enable" {
					args = append(args, "--confirm-long-lived")
				}
				var stdout, stderr bytes.Buffer
				app := App{Stdout: &stdout, Stderr: &stderr}
				exit := app.Run(append([]string{"--home", home, "--json"}, args...))
				var env struct {
					OK    bool
					Error *store.ErrorInfo
				}
				opsMust(t, json.Unmarshal(stdout.Bytes(), &env))
				if exit != tc.exit || env.OK || env.Error == nil || env.Error.Code != tc.code ||
					env.Error.Details["operation_id"] != "fixture-op" || env.Error.Details["state"] != "failed" ||
					env.Error.Details["reason"] != tc.code || action == "enable" && env.Error.Message != "server decision" {
					t.Fatalf("%s exited %d: %s %s", action, exit, &stdout, &stderr)
				}
			}
			raw := runRingCLI(t, home, "", 0, "ring", "operation", "status", "fixture-op")
			if !bytes.Contains(raw, []byte(`"state":"failed"`)) {
				t.Fatalf("operation status lost its real state: %s", raw)
			}
		})
	}
}

func TestRingUncommittedConfigTextHint(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/ring/services/enable" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(envelope{SchemaVersion: "v2", Error: &store.ErrorInfo{
			Code: "config_uncommitted", Message: "Ring configuration has uncommitted changes", ExitCode: ExitRouteUnavailable,
			Details: map[string]any{"next_step": "Run hoopa ring apply token=fixture-secret"},
		}})
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))

	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}
	exit := app.Run([]string{"--home", home, "ring", "service", "enable", "web",
		"--plan-digest", strings.Repeat("b", 64), "--expires-at", "2031-02-03T04:05:06Z",
		"--expected-auth-generation", "1", "--expected-service-revision", "0", "--confirm-long-lived"})
	const want = "Ring configuration has uncommitted changes\nNext step: Run hoopa ring apply token=<redacted>\n"
	if exit != ExitRouteUnavailable || stdout.Len() != 0 || stderr.String() != want {
		t.Fatalf("exit=%d, stdout=%q, stderr=%q", exit, &stdout, &stderr)
	}
}

func TestRingServicePlanHumanWhenAuthorizedNote(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	root, err := store.OpenRoot(paths.ConfigDir, true)
	opsMust(t, err)
	defer root.Close()
	opsMust(t, root.WriteFileAtomic(store.RingConfigFile, []byte(ringPreviewConfig), store.PrivateFileMode))

	// "web" has resume: when-authorized -> human output must include the auto-resume note.
	var stdout, stderr bytes.Buffer
	app := App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	exit := app.Run([]string{"--home", home, "ring", "service", "plan", "web", "--offline"})
	if exit != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "auto-resume") {
		t.Fatalf("web plan: exit=%d stderr=%q stdout=%q", exit, stderr.String(), stdout.String())
	}

	// "dev" has default resume (manual) -> human output must NOT include the auto-resume note.
	stdout.Reset()
	stderr.Reset()
	exit = app.Run([]string{"--home", home, "ring", "service", "plan", "dev", "--offline"})
	if exit != 0 || stderr.Len() != 0 || strings.Contains(stdout.String(), "auto-resume") {
		t.Fatalf("dev plan: exit=%d stderr=%q stdout=%q", exit, stderr.String(), stdout.String())
	}
}
