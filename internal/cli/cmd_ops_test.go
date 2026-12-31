package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

type opsCLI struct {
	t    *testing.T
	home string
}

func newOpsCLI(t *testing.T, handler http.HandlerFunc) opsCLI {
	t.Helper()
	token := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("missing daemon token")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	root, err := paths.OpenRuntime(true)
	opsMust(t, err)
	defer root.Close()
	pid := os.Getpid()
	bootID, err := platform.BootID()
	opsMust(t, err)
	start, err := platform.ProcessStarttime(pid)
	opsMust(t, err)
	dev, ino, err := platform.ProcessExeIdentity(pid)
	opsMust(t, err)
	id := platform.NativeProcessIdentity(pid, os.Geteuid(), bootID, start, dev, ino)
	opsMust(t, root.WriteJSONAtomic(store.DaemonDiscoveryFile, store.DaemonDiscovery{
		SchemaVersion: "v1", APIVersion: "v1", StateDir: paths.StateDir, ConfigDir: paths.ConfigDir,
		Platform: id.Platform, BootSession: id.BootSession, StartTime: id.StartTime,
		BootID: id.BootID, PID: id.PID, UID: id.UID, Starttime: id.Starttime, ExeDev: id.ExeDev, ExeIno: id.ExeIno,
		Listen: server.Listener.Addr().String(), Token: token, StartedAt: time.Now(),
	}))
	return opsCLI{t: t, home: home}
}

func (f opsCLI) run(exit int, input string, args ...string) (string, string) {
	f.t.Helper()
	var out, stderr bytes.Buffer
	app := App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &stderr}
	if code := app.Run(append([]string{"--home", f.home}, args...)); code != exit {
		f.t.Fatalf("%v exited %d, want %d\nstdout %s\nstderr %s", args, code, exit, out.String(), stderr.String())
	}
	return out.String(), stderr.String()
}

func opsMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func opsReply(w http.ResponseWriter, data string) {
	fmt.Fprintf(w, `{"schema_version":"v1","ok":true,"data":%s}`, data)
}

func opsReplyError(w http.ResponseWriter, code string, details map[string]any) {
	status, _ := store.ControlErrorStatus(code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(envelope{SchemaVersion: "v1", Error: store.ControlError(code, "fixture diagnostic", details)})
}

const opsNodesJSON = `{"generation":17,"snapshot_id":"snapshot-a","nodes":[{"index":2,"name":"fixture::hk"},{"index":4,"name":"fixture::us"}]}`

func TestUnitOpsGroupsAndIndexedDelay(t *testing.T) {
	const base = "/v1/groups/main"
	const probeURL = "http://127.0.0.1:11200/generate_204?token=fixture-query-token"
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/groups":
			opsReply(w, `{"generation":17,"groups":[{"route":"main","now":"fixture::hk","selection_synced":true}]}`)
		case "GET " + base + "/nodes":
			if r.URL.RawQuery != "" && (r.URL.Query().Get("q") != "Us" || r.URL.Query().Get("regex") != "us$") {
				t.Errorf("unexpected node query %q", r.URL.RawQuery)
			}
			opsReply(w, opsNodesJSON)
		case "POST " + base + "/delay":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if reflect.DeepEqual(body["nodes"], []any{"missing"}) {
				opsReplyError(w, "invalid_request", nil)
				return
			}
			want := map[string]any{"nodes": []any{"fixture::us"}, "generation": float64(17), "snapshot_id": "snapshot-a",
				"url": probeURL, "timeout_ms": float64(500), "concurrency": float64(32)}
			if !reflect.DeepEqual(body, want) {
				t.Errorf("delay did not bind the indexed node and options: %v", body)
			}
			opsReply(w, `{"url":"`+probeURL+`","results":[{"node":"fixture::us","delay_ms":null,"reachable":false,"error":"timeout"}]}`)
		default:
			t.Errorf("unexpected RPC %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if out, _ := f.run(0, "", "groups"); !strings.Contains(out, "fixture::hk") || !strings.Contains(out, "SYNCED") {
		t.Fatalf("groups table missing live selection: %s", out)
	}
	if out, _ := f.run(0, "", "nodes", "main", "--q", "Us", "--regex", "us$", "--json"); !strings.Contains(out, `"index":4`) {
		t.Fatalf("nodes lost original index: %s", out)
	}
	out, _ := f.run(0, "", "delay", "main", "4", "--url", probeURL, "--timeout=500", "--concurrency", "32", "--json")
	if strings.Contains(out, "fixture-query-token") || !strings.Contains(out, `"error":"timeout"`) || !strings.Contains(out, `"schema_version":"v1"`) {
		t.Fatalf("unexpected delay JSON: %s", out)
	}
	for _, args := range [][]string{
		{"delay", "main", "9999"}, {"delay", "main", "0"}, {"delay", "main", "missing"},
		{"delay", "main", "--timeout", "0"}, {"delay", "main", "--timeout", "30001"},
		{"delay", "main", "--concurrency=0"}, {"delay", "main", "--concurrency=33"},
		{"delay", "main", "--url", "http://fixture:" + "sample-password" + "@127.0.0.1:11200/"},
		{"nodes", "main", "--regex", "["}, {"watch", "--interval=0s"},
	} {
		out, stderr := f.run(2, "", args...)
		if strings.Contains(out+stderr, "sample-password") {
			t.Fatal("invalid URL leaked userinfo")
		}
	}
}

func TestUnitOpsErrorTransparency(t *testing.T) {
	for _, code := range []string{"generation_conflict", "too_many_requests", "request_timeout", "route_unavailable", "internal_error"} {
		t.Run(code, func(t *testing.T) {
			details := map[string]any{"disk_replaced": false, "selection_synced": true, "reason": "fixture"}
			f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					opsReply(w, opsNodesJSON)
					return
				}
				opsReplyError(w, code, details)
			})
			_, exit := store.ControlErrorStatus(code)
			for _, args := range [][]string{{"delay", "main", "2"}, {"select", "main", "2"}, {"pick", "main"}} {
				out, _ := f.run(exit, "2\n", append(args, "--json")...)
				var reply envelope
				opsMust(t, json.Unmarshal([]byte(out), &reply))
				if reply.OK || reply.Error == nil || reply.Error.Code != code || reply.Error.ExitCode != exit ||
					!reflect.DeepEqual(reply.Error.Details, details) || reply.Error.Message != "fixture diagnostic" {
					t.Fatalf("%s lost the error details: %s", args[0], out)
				}
			}
		})
	}
}

func TestUnitOpsProviderTextIsSafeInPlainOutput(t *testing.T) {
	const raw = "provider\x1b[2J\x07node"
	const node = "fixture::" + raw
	const diagnostic = "provider\x1b[2J\x07error"
	encodedNode, err := json.Marshal(node)
	opsMust(t, err)
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/groups/main/nodes":
			opsReply(w, fmt.Sprintf(`{"generation":1,"snapshot_id":"snapshot","nodes":[{"index":1,"name":%s}]}`, encodedNode))
		case "PUT /v1/groups/main/select":
			var req struct {
				Node string `json:"node"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.Node == "missing" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(envelope{SchemaVersion: "v1",
					Error: store.ControlError("invalid_request", diagnostic, nil)})
				return
			}
			if req.Node != node {
				t.Errorf("indexed select changed the raw node sent to the daemon: %q", req.Node)
			}
			opsReply(w, fmt.Sprintf(`{"now":%s}`, encodedNode))
		default:
			t.Errorf("unexpected RPC %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	source := filepath.Join(f.home, "fixture-source.yaml")
	opsMust(t, os.WriteFile(source, fmt.Appendf(nil, "proxies: [{name: %q, type: http, server: 127.0.0.1, port: 8123}]\n", raw), 0o600))
	f.run(0, "", "sub", "add", "fixture", "--file", source)
	checkPlain := func(output, display string) {
		t.Helper()
		if strings.ContainsAny(output, "\x1b\x07") || !strings.Contains(output, display) {
			t.Fatalf("unexpected plain output %q", output)
		}
	}
	out, _ := f.run(0, "", "sub", "show", "fixture")
	checkPlain(out, "fixture::provider [2J node")
	out, _ = f.run(0, "", "select", "main", "1")
	checkPlain(out, "fixture::provider [2J node")
	_, stderr := f.run(ExitUsage, "", "select", "main", "missing")
	checkPlain(stderr, "provider [2J error")
	out, _ = f.run(ExitUsage, "", "select", "main", "missing", "--json")
	var reply envelope
	opsMust(t, json.Unmarshal([]byte(out), &reply))
	if reply.Error == nil || reply.Error.Message != diagnostic {
		t.Fatalf("JSON select error changed the diagnostic: %s", out)
	}
	for _, args := range [][]string{{"sub", "show", "fixture", "--json"}, {"select", "main", "1", "--json"}} {
		out, _ := f.run(0, "", args...)
		if !strings.Contains(out, string(encodedNode)) {
			t.Fatalf("JSON %s altered the provider label: %s", args[0], out)
		}
	}

	paths, err := store.ResolvePaths(f.home)
	opsMust(t, err)
	cache, err := store.OpenRoot(paths.CacheDir, false)
	opsMust(t, err)
	defer cache.Close()
	const metaPath = "subscriptions/fixture.meta.json"
	var meta sub.SubscriptionCacheMeta
	opsMust(t, cache.ReadJSON(metaPath, &meta))
	meta.LastStatus, meta.LastError = "refresh_failed", diagnostic
	opsMust(t, cache.WriteJSONAtomic(metaPath, meta))
	out, _ = f.run(0, "", "sub", "list")
	checkPlain(out, "provider [2J error")
}

func TestUnitOpsConnectionsAndPick(t *testing.T) {
	const lists = `{"connections":[{"id":"session/a","route":"main","destination":"service.test:443"}],"upload_total":123,"download_total":456}`
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.EscapedPath() {
		case "GET /v1/connections", "DELETE /v1/connections":
			if r.URL.Query().Get("route") != "main" || r.URL.Query().Get("host") != "svc+a" {
				t.Errorf("connection filters lost: %s", r.URL.RawQuery)
			}
			if r.Method == http.MethodGet {
				opsReply(w, lists)
			} else {
				opsReply(w, `{"matched_count":1,"requested_count":1,"remaining_matched_count":0,"failed_ids":[]}`)
			}
		case "DELETE /v1/connections/session%2Fa":
			opsReply(w, `{"id":"session/a","requested":true}`)
		case "GET /v1/groups/main/nodes":
			if r.URL.Query().Get("q") != "fixture" || r.URL.Query().Get("regex") != "(hk|us)$" {
				t.Errorf("pick filters lost: %s", r.URL.RawQuery)
			}
			opsReply(w, opsNodesJSON)
		case "POST /v1/groups/main/delay", "PUT /v1/groups/main/select":
			var body struct {
				Generation uint64   `json:"generation"`
				SnapshotID string   `json:"snapshot_id"`
				Nodes      []string `json:"nodes"`
				Node       string   `json:"node"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Generation != 17 || body.SnapshotID != "snapshot-a" {
				t.Errorf("pick RPC lost its guard: %+v, %v", body, err)
			}
			if r.Method == http.MethodPost {
				if !reflect.DeepEqual(body.Nodes, []string{"fixture::hk", "fixture::us"}) {
					t.Errorf("pick delay included nodes outside the displayed list: %v", body.Nodes)
				}
				opsReply(w, `{"results":[{"node":"fixture::us","delay_ms":7}]}`)
			} else {
				if body.Node != "fixture::us" {
					t.Errorf("pick selected %q", body.Node)
				}
				opsReply(w, `{"now":"fixture::us","selection_synced":true}`)
			}
		default:
			t.Errorf("unexpected RPC %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	for op, want := range map[string]string{"list": `"id":"session/a"`, "close-all": `"failed_ids":[]`} {
		out, _ := f.run(0, "", "conns", op, "--route", "main", "--host=svc+a", "--json")
		if !strings.Contains(out, want) {
			t.Fatalf("conns %s: %s", op, out)
		}
	}
	f.run(0, "", "conns", "close", "session/a")
	for _, query := range []string{"4", "US", "/::us$/"} {
		out, prompt := f.run(0, query+"\n", "pick", "main", "--q=fixture", "--regex=(hk|us)$", "--delay", "--json")
		if json.Valid([]byte(out)) == false || !strings.Contains(out, `"now":"fixture::us"`) ||
			!strings.Contains(prompt, "7") || !strings.Contains(prompt, "Select an index") || strings.Contains(out+prompt, "\x1b[") {
			t.Fatalf("unexpected pick rendering: %q %q", out, prompt)
		}
	}
	f.run(2, "1\n", "pick", "main", "--q=fixture", "--regex=(hk|us)$")
}

func TestUnitOpsDelayInterruptWhileReadingResponse(t *testing.T) {
	received, canceled := make(chan struct{}), make(chan struct{})
	cleanup := make(chan struct{})
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(received)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-cleanup:
		}
	})
	t.Cleanup(func() { close(cleanup) })
	var output bytes.Buffer
	done := make(chan int, 1)
	go func() {
		app := App{Stdout: &output, Stderr: io.Discard}
		done <- app.Run([]string{"--home", f.home, "delay", "main", "--json"})
	}()
	opsAwait(t, received, 3*time.Second)
	process, err := os.FindProcess(os.Getpid())
	opsMust(t, err)
	opsMust(t, process.Signal(os.Interrupt))
	select {
	case code := <-done:
		if code != ExitInterrupted || !strings.Contains(output.String(), `"code":"request_canceled"`) {
			t.Fatalf("interrupt exited %d: %s", code, &output)
		}
	case <-time.After(time.Second):
		t.Fatal("delay did not return terminal control within one second")
	}
	opsAwait(t, canceled, time.Second)
}

type opsSnapshotWriter chan string

func (w opsSnapshotWriter) Write(p []byte) (int, error) {
	select {
	case w <- string(p):
	default:
	}
	return len(p), nil
}

func TestUnitOpsWatchNDJSON(t *testing.T) {
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/routes":
			opsReply(w, `{"generation":17,"routes":[{"name":"main","live_node":"fixture::us"},{"name":"other"}]}`)
		case "/v1/connections":
			if r.URL.Query().Get("route") != "main" {
				t.Error("watch did not filter connection RPC")
			}
			opsReply(w, `{"connections":[],"upload_total":4,"download_total":2}`)
		default:
			t.Errorf("unexpected watch RPC %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	output := make(opsSnapshotWriter, 8)
	done := make(chan int, 1)
	go func() {
		app := App{Stdout: output, Stderr: io.Discard}
		done <- app.Run([]string{"--home", f.home, "watch", "--route", "main", "--interval=10ms", "--json"})
	}()
	for range 2 {
		select {
		case line := <-output:
			if !json.Valid([]byte(line)) || !strings.HasSuffix(line, "\n") || !strings.Contains(line, `"schema_version":"v1"`) ||
				!strings.Contains(line, `"connections":[]`) || !strings.Contains(line, `"live_node":"fixture::us"`) || strings.Contains(line, `"other"`) {
				t.Fatalf("invalid watch snapshot: %q", line)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("watch did not emit a live snapshot")
		}
	}
	process, err := os.FindProcess(os.Getpid())
	opsMust(t, err)
	opsMust(t, process.Signal(os.Interrupt))
	select {
	case code := <-done:
		if code != ExitInterrupted {
			t.Fatalf("watch exited %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("watch did not exit after SIGINT")
	}
}

func opsAwait(t *testing.T, ch <-chan struct{}, timeout time.Duration) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(timeout):
		t.Fatal("operation did not reach expected boundary")
	}
}
