package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func runRingCLI(t *testing.T, home, input string, want int, args ...string) json.RawMessage {
	t.Helper()
	var out, stderr bytes.Buffer
	app := App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &stderr}
	exit := app.Run(append([]string{"--home", home, "--json"}, args...))
	var env struct {
		Schema string `json:"schema_version"`
		OK     bool
		Data   json.RawMessage
		Error  *store.ErrorInfo
	}
	version := "v2"
	if args[0] == "route" {
		version = "v1"
	}
	if exit != want || stderr.Len() != 0 || bytes.Count(out.Bytes(), []byte("\n")) != 1 || json.Unmarshal(out.Bytes(), &env) != nil || env.Schema != version || env.OK != (want == 0) || want != 0 && (env.Error == nil || env.Error.ExitCode != want) || strings.Contains(out.String(), "fixture-private-key") {
		t.Fatalf("%v exit %d, expected %d, response %s stderr %s", args, exit, want, out.String(), stderr.String())
	}
	return env.Data
}

func TestRingOfflineAndUsage(t *testing.T) {
	home := t.TempDir()
	data := runRingCLI(t, home, "", 0, "ring", "status", "--offline")
	var fields map[string]any
	opsMust(t, json.Unmarshal(data, &fields))
	for _, name := range []string{"effective", "lockdown", "control_connected", "gate_count", "active_gates"} {
		if value, ok := fields[name]; !ok || value != nil {
			t.Fatalf("%s=%v", name, value)
		}
	}
	if fields["phase"] != "unknown" {
		t.Fatal("invented offline phase")
	}
	runRingCLI(t, home, "", 6, "ring", "status", "--offline", "--require-ready")
	runRingCLI(t, home, "", 4, "ring", "status")
	runRingCLI(t, home, "", 4, "ring", "up")
	for _, args := range []string{"up --mode auto", "up --mode stopped --for 2h", "up --for 61.5s", "up --for 59s", "up --for 1h --for 1h", "up --relay=false", "up --mode bidirectional --outbound=true --inbound=true --relay=false", "login --cancel x --confirm-tailnet y", "login --cancel x --auth-key-stdin", "login --auth-key secret", "down --offline", "logout x", "status --offline --offline"} {
		runRingCLI(t, home, "", 2, append([]string{"ring"}, strings.Fields(args)...)...)
	}
	for _, key := range []string{"", "key\nsecond", strings.Repeat("x", 16385)} {
		runRingCLI(t, home, key, 2, "ring", "login", "--auth-key-stdin")
	}
	runRingCLI(t, home, "", 0, "ring", "login", "--help")
	entries, err := os.ReadDir(home)
	opsMust(t, err)
	if len(entries) != 0 {
		t.Fatal("offline/invalid command wrote workspace")
	}
}

func TestRingAuthenticatedCommands(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	var reads, writes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			t.Error("missing authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v2/ring/status" {
			reads.Add(1)
			if r.Method != "GET" {
				t.Error("status method")
			}
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"auth_generation":18446744073709551614,"phase":"needs_login","lockdown":false,"effective":{"outbound":false}}}`)
			return
		}
		writes.Add(1)
		var body map[string]json.RawMessage
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || !regexp.MustCompile(`^"[0-9a-f]{32}"$`).Match(body["request_id"]) {
			t.Error("wrong mutation")
		}
		grant := r.URL.Path == "/v2/ring/login" && body["cancel"] == nil || r.URL.Path == "/v2/ring/up" && string(body["mode"]) != `"stopped"`
		if grant && string(body["expected_auth_generation"]) != "18446744073709551614" || !grant && body["expected_auth_generation"] != nil {
			t.Error("generation mismatch")
		}
		if r.URL.Path == "/v2/ring/login" && grant {
			if string(body["auth_key"]) != `"fixture-private-key"` {
				t.Error("missing key")
			}
			w.WriteHeader(202)
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"operation_id":"op","state":"pending","expires_at":null}}`)
			return
		}
		if r.URL.Path == "/v2/ring/up" && grant {
			w.WriteHeader(409)
			io.WriteString(w, `{"schema_version":"v2","ok":false,"error":{"code":"auth_generation_conflict","message":"conflict","exit_code":6,"details":{}}}`)
			return
		}
		io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{}}`)
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))
	runRingCLI(t, home, "", 6, "ring", "up", "--mode", "outbound-only", "--for", "2h")
	runRingCLI(t, home, "fixture-private-key\n", 0, "ring", "login", "--auth-key-stdin")
	for _, args := range []string{"down", "logout", "up --mode stopped", "login --cancel op"} {
		runRingCLI(t, home, "", 0, append([]string{"ring"}, strings.Fields(args)...)...)
	}
	if reads.Load() != 2 || writes.Load() != 6 {
		t.Fatalf("unexpected retries: %d reads %d writes", reads.Load(), writes.Load())
	}
}

func TestRingRouteEdits(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	root, err := store.OpenRoot(paths.ConfigDir, true)
	opsMust(t, err)
	defer root.Close()
	opsMust(t, root.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: daily, type: rule-routed, listen_port: 21088, rule_mode: rules}]\n"), 0600))
	runRingCLI(t, home, "", 0, "route", "add", "private", "--type", "pinned", "--port", "21089", "--target", "ring")
	for _, want := range []bool{true, false} {
		data := runRingCLI(t, home, "", 0, "route", "set", "daily", "--ring", "auto", "--ring-domain", "DB.corp.internal")
		var edit struct {
			Route, Ring string
			Changed     bool
		}
		opsMust(t, json.Unmarshal(data, &edit))
		if edit.Route != "daily" || edit.Ring != "auto" || edit.Changed != want {
			t.Fatal(string(data))
		}
	}
	before, err := root.ReadFile(store.RoutesFile)
	opsMust(t, err)
	var routes route.File
	opsMust(t, store.DecodeYAML(before, &routes))
	if !slices.Equal(routes.Routes[0].RingDomains, []string{"db.corp.internal"}) || !routes.Routes[1].IsRingPinned() {
		t.Fatalf("wrong routes %v", routes)
	}
	for _, args := range []string{"set daily --ring auto --ring-domain *.invalid", "set daily --ring auto --ring-domain DB.corp.internal --ring-domain db.corp.internal", "set private --ring off", "add bad --type pinned --port 21090 --target ring --sub primary"} {
		runRingCLI(t, home, "", 3, append([]string{"route"}, strings.Fields(args)...)...)
	}
	runRingCLI(t, home, "", 2, "route", "set", "daily", "--ring", "auto", "--ring-domain", "db", "--clear-ring-domains")
	after, err := root.ReadFile(store.RoutesFile)
	opsMust(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected edits changed routes")
	}
	data := runRingCLI(t, home, "", 0, "route", "set", "daily", "--ring", "off", "--clear-ring-domains")
	if !bytes.Contains(data, []byte(`"changed":true`)) {
		t.Fatal(string(data))
	}
}

func TestRingLifecycleCommands(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	type mutation struct {
		method, path string
		body         map[string]any
	}
	calls := make(chan mutation, 1)
	var reads atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/ring/status" {
			reads.Add(1)
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"auth_generation":73}}`)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		calls <- mutation{r.Method, strings.TrimPrefix(r.URL.Path, "/v2/ring/"), body}
		io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{}}`)
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))
	for _, tc := range []struct {
		args, path string
		grant      bool
	}{
		{"mode stopped", "mode", false}, {"mode outbound-only --for 1m", "mode", true}, {"mode inbound-only --for 1m", "mode", true},
		{"mode relay-only --for 1m", "mode", true}, {"mode bidirectional --for 1m", "mode", true},
		{"outbound enable --for 1m", "capabilities", true}, {"inbound enable --for 1m", "capabilities", true}, {"relay enable --for 1m", "capabilities", true},
		{"outbound disable", "capabilities", false}, {"inbound disable", "capabilities", false}, {"relay disable", "capabilities", false},
		{"relay on --for 1m", "relay/on", true}, {"relay off", "relay/off", false}, {"lockdown", "lockdown", false}, {"unlock", "unlock", true},
	} {
		args := strings.Fields(tc.args)
		runRingCLI(t, home, "", 0, append([]string{"ring"}, args...)...)
		call := <-calls
		method := "POST"
		if tc.path == "mode" || tc.path == "capabilities" {
			method = "PUT"
		}
		if call.method != method || call.path != tc.path || call.body["request_id"] == nil || (call.body["expected_auth_generation"] == float64(73)) != tc.grant || (reads.Swap(0) == 1) != tc.grant ||
			tc.path == "mode" && call.body["mode"] != args[1] || tc.path == "capabilities" && (call.body["enabled"] != tc.grant || call.body["capability"] != args[0]) ||
			(call.body["for"] == "1m") != strings.Contains(tc.args, "--for") {
			t.Fatalf("%s: %+v", tc.args, call)
		}
	}
	for _, args := range []string{"mode", "mode auto", "mode stopped --for 1m", "mode --mode outbound-only", "outbound on", "relay disable --for 1m", "inbound enable --for 15s", "unlock --for 1h", "lockdown x"} {
		runRingCLI(t, home, "", 2, append([]string{"ring"}, strings.Fields(args)...)...)
	}
}

func TestRingLifecycleExitCodes(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	failures := make(chan store.ErrorInfo, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := <-failures
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]any{"schema_version": "v2", "ok": false, "error": info})
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))
	for code, exit := range map[string]int{"lockdown_not_durable": 1, "revocation_unconfirmed": 1, "invalid_request": 2, "capability_conflict": 3, "daemon_stopping": 4, "unauthorized": 5, "lockdown": 6, "clock_untrusted": 6, "request_canceled": 130} {
		failures <- store.ErrorInfo{Code: code, Message: code, ExitCode: exit}
		runRingCLI(t, home, "", exit, "ring", "lockdown")
	}
}

func TestRingGateAndRelayCLICommands(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)

	type recordedCall struct {
		method, path string
		body         map[string]any
	}
	var calls []recordedCall
	var listJSON atomic.Value
	listJSON.Store(`{"schema_version":"v2","ok":true,"data":{"leases":[{"name":"demo","lease_id":"lease-1","lease_revision":4},{"name":"ssh","lease_id":"lease-2","lease_revision":2}]}}`)
	var extendStatus atomic.Int32
	extendStatus.Store(200)
	var relayOnStatus atomic.Int32
	relayOnStatus.Store(200)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sub := strings.TrimPrefix(r.URL.Path, "/v2/ring/")
		var body map[string]any
		if r.Method != http.MethodGet {
			dec := json.NewDecoder(r.Body)
			dec.UseNumber()
			if err := dec.Decode(&body); err != nil {
				t.Errorf("decode %s %s: %v", r.Method, sub, err)
			}
		}
		calls = append(calls, recordedCall{r.Method, sub, body})
		switch sub {
		case "status":
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"auth_generation":91}}`)
		case "inbound/list":
			io.WriteString(w, listJSON.Load().(string))
		case "audit":
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"verified":true,"gates":[],"relay":{"configured":false},"issues":[]}}`)
		case "relay/status":
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"configured":true,"effective":false,"revocation":{"sessions_zero":true,"prefs_cleared":true,"udp_released":true}}}`)
		case "inbound/open":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"lease":{"name":"demo","lease_id":"lease-1","lease_revision":1,"state":"open"}}}`)
		case "inbound/extend":
			if extendStatus.Load() == 409 {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"schema_version":"v2","ok":false,"error":{"code":"lease_revision_mismatch","message":"revision mismatch","exit_code":6,"details":{}}}`)
				return
			}
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"lease":{"name":"demo","lease_id":"lease-1","lease_revision":5,"state":"open"}}}`)
		case "inbound/close":
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"closed":["lease-1"],"remaining_leases":0,"unconfirmed":0}}`)
		case "relay/on":
			if relayOnStatus.Load() == 503 {
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, `{"schema_version":"v2","ok":false,"error":{"code":"relay_suspend_guard_unavailable","message":"guard unavailable","exit_code":6,"details":{}}}`)
				return
			}
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"status":{},"stop_protected":false,"revocation_confirmed":true,"revoked":{},"unconfirmed":0}}`)
		default:
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{}}`)
		}
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))

	// 1. open (ad hoc with repeatable --allow-peer and --allow-tag, both --port/--ttl and --name/--listen-port/--for forms, and --preset).
	calls = nil
	runRingCLI(t, home, "", 0, "ring", "open", "demo", "--target", "127.0.0.1:8080", "--port", "18080", "--ttl", "30m", "--allow-peer", "n-a", "--allow-peer", "n-b", "--allow-tag", "tag:ops")
	if len(calls) != 2 || calls[0].path != "status" || calls[1].method != "POST" || calls[1].path != "inbound/open" ||
		calls[1].body["name"] != "demo" || calls[1].body["target"] != "127.0.0.1:8080" ||
		calls[1].body["port"].(json.Number).String() != "18080" || calls[1].body["ttl"] != "30m" ||
		calls[1].body["expected_auth_generation"].(json.Number).String() != "91" ||
		len(calls[1].body["allow_peers"].([]any)) != 2 || len(calls[1].body["allow_tags"].([]any)) != 1 {
		t.Fatalf("unexpected open calls: %+v", calls)
	}

	calls = nil
	runRingCLI(t, home, "", 0, "ring", "open", "--name", "web", "--target", "[::1]:8081", "--listen-port", "18081", "--for", "15m")
	if len(calls) != 2 || calls[1].body["name"] != "web" || calls[1].body["port"].(json.Number).String() != "18081" || calls[1].body["ttl"] != "15m" {
		t.Fatalf("unexpected --name/--listen-port/--for open call: %+v", calls)
	}

	calls = nil
	runRingCLI(t, home, "", 0, "ring", "open", "--preset", "ssh", "--for", "10m")
	if len(calls) != 2 || calls[1].body["name"] != "ssh" || calls[1].body["target"] != nil || calls[1].body["port"] != nil || calls[1].body["ttl"] != "10m" {
		t.Fatalf("unexpected --preset open call: %+v", calls)
	}

	// 2. list, audit, relay status (GET read-only).
	for _, tc := range []struct {
		args []string
		path string
	}{
		{[]string{"ring", "list"}, "inbound/list"},
		{[]string{"ring", "audit"}, "audit"},
		{[]string{"ring", "relay", "status"}, "relay/status"},
	} {
		calls = nil
		runRingCLI(t, home, "", 0, tc.args...)
		if len(calls) != 1 || calls[0].method != "GET" || calls[0].path != tc.path {
			t.Fatalf("%v unexpected calls: %+v", tc.args, calls)
		}
	}

	// 3. extend by name WITHOUT --revision: performs live GET /v2/ring/inbound/list lookup to resolve lease_id + lease_revision.
	calls = nil
	runRingCLI(t, home, "", 0, "ring", "extend", "demo", "--for", "45m")
	if len(calls) != 3 || calls[0].path != "inbound/list" || calls[1].path != "status" || calls[2].path != "inbound/extend" ||
		calls[2].body["name"] != "demo" || calls[2].body["lease_id"] != "lease-1" ||
		calls[2].body["expected_lease_revision"].(json.Number).String() != "4" || calls[2].body["ttl"] != "45m" {
		t.Fatalf("extend by name live lookup wrong: %+v", calls)
	}

	// 4. extend by --lease-id WITHOUT --revision: resolves live revision preserving immutable --lease-id.
	calls = nil
	runRingCLI(t, home, "", 0, "ring", "extend", "--lease-id", "lease-2", "--ttl", "1h")
	if len(calls) != 3 || calls[0].path != "inbound/list" || calls[2].body["lease_id"] != "lease-2" ||
		calls[2].body["name"] != "ssh" || calls[2].body["expected_lease_revision"].(json.Number).String() != "2" {
		t.Fatalf("extend by --lease-id live lookup wrong: %+v", calls)
	}

	// 5. CRITICAL: extend with stale immutable --lease-id when same name was reopened under a NEW lease_id
	// MUST fail with lease_not_found (exit 3) and NEVER swap to the replacement lease!
	listJSON.Store(`{"schema_version":"v2","ok":true,"data":{"leases":[{"name":"demo","lease_id":"lease-reopened","lease_revision":1}]}}`)
	calls = nil
	runRingCLI(t, home, "", 3, "ring", "extend", "demo", "--lease-id", "lease-1", "--for", "30m")
	if len(calls) != 1 || calls[0].path != "inbound/list" {
		t.Fatalf("stale --lease-id swapped or issued write: %+v", calls)
	}
	listJSON.Store(`{"schema_version":"v2","ok":true,"data":{"leases":[{"name":"demo","lease_id":"lease-1","lease_revision":4}]}}`)

	// 6. extend WITH explicit --revision sends it verbatim and propagates HTTP 409 lease_revision_mismatch as exit 6!
	extendStatus.Store(409)
	calls = nil
	runRingCLI(t, home, "", 6, "ring", "extend", "demo", "--for", "30m", "--revision", "2")
	if len(calls) != 3 || calls[2].body["expected_lease_revision"].(json.Number).String() != "2" {
		t.Fatalf("explicit --revision was not sent verbatim: %+v", calls)
	}
	// With both --lease-id and --revision, no list lookup is needed and both go verbatim.
	calls = nil
	runRingCLI(t, home, "", 6, "ring", "extend", "--lease-id", "lease-1", "--revision", "2", "--for", "30m")
	if len(calls) != 2 || calls[0].path != "status" || calls[1].path != "inbound/extend" ||
		calls[1].body["lease_id"] != "lease-1" || calls[1].body["expected_lease_revision"].(json.Number).String() != "2" {
		t.Fatalf("--lease-id + --revision should skip list and send verbatim: %+v", calls)
	}
	extendStatus.Store(200)

	// 7. close by name (resolves lease_id, omits expected_lease_revision and expected_auth_generation).
	calls = nil
	runRingCLI(t, home, "", 0, "ring", "close", "demo")
	if len(calls) != 2 || calls[0].path != "inbound/list" || calls[1].path != "inbound/close" ||
		calls[1].body["lease_id"] != "lease-1" || calls[1].body["expected_lease_revision"] != nil || calls[1].body["expected_auth_generation"] != nil {
		t.Fatalf("close by name wrong: %+v", calls)
	}

	// 8. close by --lease-id WITH --revision sends both verbatim without status/list lookup.
	calls = nil
	runRingCLI(t, home, "", 0, "ring", "close", "--lease-id", "lease-1", "--revision", "4")
	if len(calls) != 1 || calls[0].path != "inbound/close" || calls[0].body["lease_id"] != "lease-1" ||
		calls[0].body["expected_lease_revision"].(json.Number).String() != "4" || calls[0].body["expected_auth_generation"] != nil {
		t.Fatalf("close by --lease-id wrong: %+v", calls)
	}

	// 9. close --all sends {request_id, all: true} with no generation check.
	calls = nil
	runRingCLI(t, home, "", 0, "ring", "close", "--all")
	if len(calls) != 1 || calls[0].path != "inbound/close" || calls[0].body["all"] != true || calls[0].body["expected_auth_generation"] != nil {
		t.Fatalf("close --all wrong: %+v", calls)
	}

	// 10. relay on propagates 503 relay_suspend_guard_unavailable as exit 6.
	relayOnStatus.Store(503)
	runRingCLI(t, home, "", 6, "ring", "relay", "on", "--for", "5m")
	relayOnStatus.Store(200)

	// 11. Invalid flag combinations exit 2 without talking to daemon!
	calls = nil
	for _, bad := range []string{
		"open",
		"open demo --preset demo",
		"open demo --name demo",
		"open --preset ssh --target 127.0.0.1:22 --port 18022",
		"open demo --target 127.0.0.1:8080",
		"open demo --port 18080",
		"open demo --target 127.0.0.1:8080 --port 0",
		"open demo --target 127.0.0.1:8080 --port 18080 --listen-port 18081",
		"open demo --target 127.0.0.1:8080 --port 18080 --ttl 5m --for 5m",
		"open demo --target 127.0.0.1:8080 --port 18080 --ttl 30s",
		"list extra",
		"audit extra",
		"relay status extra",
		"extend",
		"extend demo",
		"extend demo --for 5m --ttl 5m",
		"extend demo --for 10s",
		"extend demo --for 5m --revision 0",
		"extend demo --for 5m --revision abc",
		"close",
		"close --all demo",
		"close --all --lease-id abc",
		"close --all --revision 1",
		"close --all=false",
		"close demo --revision 0",
	} {
		runRingCLI(t, home, "", 2, append([]string{"ring"}, strings.Fields(bad)...)...)
	}
	if len(calls) != 0 {
		t.Fatalf("usage errors contacted daemon: %+v", calls)
	}
	// Help works cleanly for all new subcommands!
	for _, op := range []string{"open", "list", "extend", "close", "audit", "relay"} {
		runRingCLI(t, home, "", 0, "ring", op, "--help")
	}
}

func TestRingCLIExplicitOverridesRequireFor(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)

	var daemonCalls atomic.Int64
	type recordedCall struct {
		method, path string
		body         map[string]any
	}
	var lastCall atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sub := strings.TrimPrefix(r.URL.Path, "/v2/ring/")
		if sub == "status" {
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"auth_generation":42}}`)
			return
		}
		daemonCalls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode %s %s: %v", r.Method, sub, err)
		}
		lastCall.Store(recordedCall{method: r.Method, path: sub, body: body})
		io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{}}`)
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))

	// Non-zero explicit overrides without --for MUST fail with exit 2 and explain both explicit paths,
	// without contacting the daemon.
	for _, args := range []string{
		"up --mode outbound-only",
		"up --mode inbound-only",
		"up --mode relay-only",
		"up --mode bidirectional",
		"up --outbound=true --inbound=false --relay=false",
		"mode outbound-only",
		"mode bidirectional",
		"outbound enable",
		"inbound enable",
		"relay enable",
		"relay on",
	} {
		// JSON mode check
		var out, stderr bytes.Buffer
		app := App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &stderr}
		exit := app.Run(append([]string{"--home", home, "--json", "ring"}, strings.Fields(args)...))
		if exit != ExitUsage || stderr.Len() != 0 {
			t.Fatalf("%q (--json): exit=%d stderr=%q stdout=%q", args, exit, stderr.String(), out.String())
		}
		var env struct {
			OK    bool             `json:"ok"`
			Error *store.ErrorInfo `json:"error"`
		}
		opsMust(t, json.Unmarshal(out.Bytes(), &env))
		if env.OK || env.Error == nil || env.Error.Code != "invalid_request" || env.Error.ExitCode != ExitUsage {
			t.Fatalf("%q (--json): unexpected error envelope %s", args, out.String())
		}
		if !strings.Contains(env.Error.Message, "--for") || !strings.Contains(env.Error.Message, "hoopa ring up") {
			t.Fatalf("%q (--json): message missing two-path guidance: %q", args, env.Error.Message)
		}

		// Human mode check
		out.Reset()
		stderr.Reset()
		exit = app.Run(append([]string{"--home", home, "ring"}, strings.Fields(args)...))
		if exit != ExitUsage || !strings.Contains(stderr.String(), "--for") || !strings.Contains(stderr.String(), "hoopa ring up") {
			t.Fatalf("%q (human): exit=%d stderr=%q stdout=%q", args, exit, stderr.String(), out.String())
		}
	}
	if daemonCalls.Load() != 0 {
		t.Fatalf("missing --for usage errors contacted daemon %d times", daemonCalls.Load())
	}

	// Stop/disable commands and bare/bounded template up MUST succeed without --for (or with --for for template up).
	for _, tc := range []struct {
		args    string
		wantFor any
	}{
		{"down", nil},
		{"up --mode stopped", nil},
		{"up --outbound=false --inbound=false --relay=false", nil},
		{"mode stopped", nil},
		{"outbound disable", nil},
		{"inbound disable", nil},
		{"relay disable", nil},
		{"relay off", nil},
		{"up", nil},
		{"up --for 1h", "1h"},
	} {
		runRingCLI(t, home, "", 0, append([]string{"ring"}, strings.Fields(tc.args)...)...)
		call := lastCall.Load().(recordedCall)
		if call.body["for"] != tc.wantFor {
			t.Fatalf("%q: body[for]=%v, want %v", tc.args, call.body["for"], tc.wantFor)
		}
	}
}

func TestRingCLIStatusTransparencyAndClockDiagnostics(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)

	var payload atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, payload.Load().(string))
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))

	// 1. session_expired distinguished from manual_stop, with template_armed=false.
	payload.Store(`{"schema_version":"v2","ok":true,"data":{
		"phase":"stopped","mode":"stopped","auth_generation":5,"lockdown":false,
		"desired":{"outbound":true,"inbound":false,"relay":false},
		"effective":{"outbound":false,"inbound":false,"relay":false},
		"stop_reason":"session_expired",
		"stop_protection":"manual_stop",
		"stop_trigger_reason":"session_expired",
		"template_armed":false,
		"authorization_kind":"none",
		"clock_diagnostics":{"recovery_state":"healthy","kernel_wake_known":true,"kernel_wake_counter":1},
		"plugin":{"state":"stopped","observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"partial"}},
		"bridge":{"state":"rejecting","verified":true},
		"control_observation":{"source":"local","freshness":"unknown","confidence":"unknown","coverage":"unknown"},
		"degradation_warnings":[],"degradation_warnings_truncated":false,
		"gate_count":0,"active_gates":[],"active_gates_truncated":false,
		"relay":{"configured":false,"effective":false},
		"legacy_exposure":{"ready":true,"scope_count":0,"blocker_count":0,"scopes":[],"blockers":[],"truncated":false},
		"observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"partial"}
	}}`)

	exit, stdout, stderr := runCLIWithOutput(t, home, "ring", "status")
	if exit != 0 || stderr != "" {
		t.Fatalf("human status (session_expired) exit=%d stderr=%q", exit, stderr)
	}
	for _, want := range []string{
		"Template armed: false",
		"Stop: reason=session_expired  protection=manual_stop  trigger=session_expired",
		"Authorization: kind=none",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("human status (session_expired) missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "Clock diagnostics:") {
		t.Fatalf("healthy status should omit clock diagnostics line:\n%s", stdout)
	}

	raw := runRingCLI(t, home, "", 0, "ring", "status")
	var decoded map[string]any
	opsMust(t, json.Unmarshal(raw, &decoded))
	if decoded["stop_reason"] != "session_expired" || decoded["stop_protection"] != "manual_stop" ||
		decoded["stop_trigger_reason"] != "session_expired" || decoded["template_armed"] != false {
		t.Fatalf("JSON status (session_expired) mismatch: %s", raw)
	}

	// 2. Active continuous template + manual capability details.
	payload.Store(`{"schema_version":"v2","ok":true,"data":{
		"phase":"ready","mode":"bidirectional","auth_generation":9,"lockdown":false,
		"desired":{"outbound":true,"inbound":true,"relay":false},
		"effective":{"outbound":true,"inbound":true,"relay":false},
		"template_armed":true,
		"authorization_kind":"template_continuous",
		"wire_end":"2030-01-01T12:00:00Z",
		"rotate_at":"2030-01-01T11:45:00Z",
		"auto_renew":true,
		"ticket_rotation":true,
		"limited_by":["wire_slice"],
		"capability_details":{
			"outbound":{"authorization_kind":"template_continuous","wire_end":"2030-01-01T12:00:00Z","rotate_at":"2030-01-01T11:45:00Z","auto_renew":true,"ticket_rotation":true,"limited_by":["wire_slice"]},
			"inbound":{"authorization_kind":"manual_capability","hard_end":"2030-01-01T00:30:00Z","wire_end":"2030-01-01T00:30:00Z","auto_renew":false,"ticket_rotation":false,"limited_by":["requested_duration"]}
		},
		"plugin":{"state":"running","identity_match":true,"observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"partial"}},
		"bridge":{"state":"ready","verified":true},
		"control_observation":{"source":"local","freshness":"unknown","confidence":"unknown","coverage":"unknown"},
		"degradation_warnings":[],"degradation_warnings_truncated":false,
		"gate_count":0,"active_gates":[],"active_gates_truncated":false,
		"relay":{"configured":false,"effective":false},
		"legacy_exposure":{"ready":true,"scope_count":0,"blocker_count":0,"scopes":[],"blockers":[],"truncated":false},
		"observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"partial"}
	}}`)

	exit, stdout, stderr = runCLIWithOutput(t, home, "ring", "status")
	if exit != 0 || stderr != "" {
		t.Fatalf("human status (active) exit=%d stderr=%q", exit, stderr)
	}
	for _, want := range []string{
		"Template armed: true",
		"Authorization: kind=template_continuous hard_end=unbounded wire_end=2030-01-01T12:00:00Z rotate_at=2030-01-01T11:45:00Z auto_renew=true ticket_rotation=true limited_by=wire_slice",
		"Capability details:",
		"- outbound: kind=template_continuous hard_end=unbounded wire_end=2030-01-01T12:00:00Z auto_renew=true ticket_rotation=true rotate_at=2030-01-01T11:45:00Z limited_by=wire_slice",
		"- inbound: kind=manual_capability hard_end=2030-01-01T00:30:00Z wire_end=2030-01-01T00:30:00Z auto_renew=false ticket_rotation=false limited_by=requested_duration",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("human status (active) missing %q:\n%s", want, stdout)
		}
	}

	// 3. Clock fault diagnostics rendered with fault_kind, recovery_state, recovery_blocker, deltas.
	payload.Store(`{"schema_version":"v2","ok":true,"data":{
		"phase":"blocked","mode":"stopped","auth_generation":10,"lockdown":false,
		"desired":{"outbound":false,"inbound":false,"relay":false},
		"effective":{"outbound":false,"inbound":false,"relay":false},
		"stop_reason":"clock_untrusted",
		"stop_trigger_reason":"clock_untrusted",
		"template_armed":true,
		"authorization_kind":"none",
		"clock_diagnostics":{
			"boot_minus_mono_ms":1200,
			"utc_minus_boot_ms":-5000,
			"utc_delta_ms":-5000,
			"kernel_wake_counter":3,
			"kernel_wake_known":true,
			"clock_fault_kind":"utc_backward",
			"recovery_state":"terminal_restart_required",
			"recovery_blocker":"tracker_terminal"
		},
		"plugin":{"state":"unverified","observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"partial"}},
		"bridge":{"state":"rejecting","verified":true},
		"control_observation":{"source":"local","freshness":"unknown","confidence":"unknown","coverage":"unknown"},
		"degradation_warnings":[],"degradation_warnings_truncated":false,
		"gate_count":0,"active_gates":[],"active_gates_truncated":false,
		"relay":{"configured":false,"effective":false},
		"legacy_exposure":{"ready":true,"scope_count":0,"blocker_count":0,"scopes":[],"blockers":[],"truncated":false},
		"observation":{"source":"local","freshness":"fresh","confidence":"high","coverage":"partial"}
	}}`)

	exit, stdout, stderr = runCLIWithOutput(t, home, "ring", "status")
	if exit != 0 || stderr != "" {
		t.Fatalf("human status (clock fault) exit=%d stderr=%q", exit, stderr)
	}
	for _, want := range []string{
		"Clock diagnostics: fault_kind=utc_backward recovery_state=terminal_restart_required recovery_blocker=tracker_terminal",
		"boot_minus_mono_ms=1200",
		"utc_minus_boot_ms=-5000",
		"utc_delta_ms=-5000",
		"kernel_wake_counter=3",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("human status (clock fault) missing %q:\n%s", want, stdout)
		}
	}

	// 4. --require-ready propagates template_empty and outside_window with exit 6.
	for _, reason := range []string{"template_empty", "outside_window"} {
		payload.Store(`{"schema_version":"v2","ok":true,"data":{
			"phase":"stopped","mode":"stopped","auth_generation":10,"lockdown":false,
			"desired":{"outbound":false,"inbound":false,"relay":false},
			"effective":{"outbound":false,"inbound":false,"relay":false},
			"stop_reason":"` + reason + `",
			"stop_trigger_reason":"` + reason + `"
		}}`)
		var out, errBuf bytes.Buffer
		app := App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}
		exit := app.Run([]string{"--home", home, "--json", "ring", "status", "--require-ready"})
		if exit != ExitRouteUnavailable || !strings.Contains(out.String(), `"`+reason+`"`) {
			t.Fatalf("require-ready %s: exit=%d stdout=%s stderr=%s", reason, exit, out.String(), errBuf.String())
		}
	}
}

func TestRingCLI72hForVs12hGateTTL(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)

	var daemonCalls atomic.Int64
	var lastFor atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sub := strings.TrimPrefix(r.URL.Path, "/v2/ring/")
		if sub == "status" {
			io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{"auth_generation":42}}`)
			return
		}
		daemonCalls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode %s %s: %v", r.Method, sub, err)
		}
		lastFor.Store(body["for"])
		io.WriteString(w, `{"schema_version":"v2","ok":true,"data":{}}`)
	}))
	defer srv.Close()
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))

	// 1. CLI accepts ring up --mode outbound-only --for 72h.
	runRingCLI(t, home, "", 0, "ring", "up", "--mode", "outbound-only", "--for", "72h")
	if daemonCalls.Load() != 1 || lastFor.Load() != "72h" {
		t.Fatalf("72h up call mismatch: calls=%d for=%v", daemonCalls.Load(), lastFor.Load())
	}

	// 2. CLI rejects --for 73h (exit 2) without contacting daemon.
	runRingCLI(t, home, "", ExitUsage, "ring", "up", "--mode", "outbound-only", "--for", "73h")
	if daemonCalls.Load() != 1 {
		t.Fatalf("73h up should not contact daemon: calls=%d", daemonCalls.Load())
	}

	// 3. CLI still rejects temporary Gate open --ttl 13h (exit 2) without contacting daemon.
	runRingCLI(t, home, "", ExitUsage, "ring", "open", "g1", "--protocol", "tcp", "--port", "8443", "--target", "127.0.0.1:3000", "--allow-peer", "n-admin", "--ttl", "13h")
	if daemonCalls.Load() != 1 {
		t.Fatalf("13h gate open should not contact daemon: calls=%d", daemonCalls.Load())
	}
}
