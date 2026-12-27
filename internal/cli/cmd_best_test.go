package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitOpsBestCommandAndAutoSelectionCLI(t *testing.T) {
	const base = "/v1/groups/main"
	const nodesPayload = `{"generation":9,"snapshot_id":"snap-best","strategy":"url-test","auto_group_name":"hoopa-auto::main","nodes":[{"index":1,"name":"fixture::hk-1"},{"index":2,"name":"fixture::hk-2"},{"index":3,"name":"fixture::us-1"}]}`

	t.Run("picks_fastest_with_candidate_tiebreak_and_applies_by_default", func(t *testing.T) {
		var selectCalls int
		f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET " + base + "/nodes":
				if r.URL.Query().Get("q") != "hk" || r.URL.Query().Get("regex") != "hk-[12]$" {
					t.Errorf("unexpected query %q", r.URL.RawQuery)
				}
				opsReply(w, nodesPayload)
			case "POST " + base + "/delay":
				var body map[string]any
				opsMust(t, json.NewDecoder(r.Body).Decode(&body))
				want := map[string]any{
					"nodes":       []any{"fixture::hk-1", "fixture::hk-2", "fixture::us-1"},
					"generation":  float64(9),
					"snapshot_id": "snap-best",
					"url":         "https://probe.invalid/204",
					"timeout_ms":  float64(2500),
					"concurrency": float64(4),
				}
				if !reflect.DeepEqual(body, want) {
					t.Errorf("unexpected delay payload: %#v, want %#v", body, want)
				}
				// Results intentionally out of order; hk-1 and hk-2 tie at 42ms, hk-1 wins by candidate order.
				opsReply(w, `{"url":"https://probe.invalid/204","timeout_ms":2500,"results":[`+
					`{"node":"fixture::us-1","delay_ms":120,"reachable":true,"error":""},`+
					`{"node":"fixture::hk-2","delay_ms":42,"reachable":true,"error":""},`+
					`{"node":"fixture::hk-1","delay_ms":42,"reachable":true,"error":""}`+
					`]}`)
			case "PUT " + base + "/select":
				selectCalls++
				var body map[string]any
				opsMust(t, json.NewDecoder(r.Body).Decode(&body))
				want := map[string]any{"node": "fixture::hk-1", "generation": float64(9), "snapshot_id": "snap-best"}
				if !reflect.DeepEqual(body, want) {
					t.Errorf("unexpected select payload: %#v", body)
				}
				opsReply(w, `{"previous_node":"fixture::us-1","now":"fixture::hk-1"}`)
			default:
				t.Errorf("unexpected RPC %s %s", r.Method, r.URL)
				w.WriteHeader(http.StatusNotFound)
			}
		})
		out, _ := f.run(0, "", "best", "main", "--q", "hk", "--regex", "hk-[12]$",
			"--url", "https://probe.invalid/204", "--timeout", "2500", "--concurrency", "4", "--json")
		if selectCalls != 1 {
			t.Fatalf("selectCalls = %d, want 1", selectCalls)
		}
		var env envelope
		opsMust(t, json.Unmarshal([]byte(out), &env))
		if !env.OK {
			t.Fatalf("expected ok envelope: %s", out)
		}
		data, _ := json.Marshal(env.Data)
		if !strings.Contains(string(data), `"best_node":"fixture::hk-1"`) ||
			!strings.Contains(string(data), `"best_delay_ms":42`) ||
			!strings.Contains(string(data), `"applied":true`) ||
			!strings.Contains(string(data), `"dry_run":false`) {
			t.Fatalf("unexpected best JSON output: %s", data)
		}
	})

	t.Run("dry_run_skips_select_and_apply_flag_works", func(t *testing.T) {
		var selectCalls int
		f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET " + base + "/nodes":
				opsReply(w, nodesPayload)
			case "POST " + base + "/delay":
				opsReply(w, `{"results":[{"node":"fixture::hk-1","delay_ms":null,"reachable":false,"error":"timeout"},{"node":"fixture::hk-2","delay_ms":55,"reachable":true,"error":""}]}`)
			case "PUT " + base + "/select":
				selectCalls++
				opsReply(w, `{"previous_node":"fixture::hk-1","now":"fixture::hk-2"}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		out, _ := f.run(0, "", "best", "main", "--dry-run")
		if selectCalls != 0 || !strings.Contains(out, "main best fixture::hk-2 (55ms, dry-run; 1/2 reachable)") {
			t.Fatalf("unexpected dry-run output=%q selectCalls=%d", out, selectCalls)
		}
		out, _ = f.run(0, "", "best", "main", "--apply")
		if selectCalls != 1 || !strings.Contains(out, "main selected fixture::hk-2 (55ms; 1/2 reachable)") {
			t.Fatalf("unexpected apply output=%q selectCalls=%d", out, selectCalls)
		}
		// --dry-run and --apply are mutually exclusive (exit 2).
		f.run(ExitUsage, "", "best", "main", "--dry-run", "--apply")
		f.run(ExitRouteUnavailable, "", "best")
		f.run(ExitUsage, "", "best", "main", "--regex", "[")
		f.run(ExitUsage, "", "best", "main", "--timeout", "10")
	})

	t.Run("zero_reachable_fails_closed_without_selecting", func(t *testing.T) {
		var selectCalls int
		f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET " + base + "/nodes":
				opsReply(w, nodesPayload)
			case "POST " + base + "/delay":
				opsReply(w, `{"results":[{"node":"fixture::hk-1","delay_ms":null,"reachable":false,"error":"timeout"},{"node":"fixture::hk-2","delay_ms":null,"reachable":false,"error":"refused"}]}`)
			case "PUT " + base + "/select":
				selectCalls++
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		out, _ := f.run(ExitRuntime, "", "best", "main", "--json")
		if selectCalls != 0 {
			t.Fatalf("fail-closed violation: selectCalls=%d", selectCalls)
		}
		var env envelope
		opsMust(t, json.Unmarshal([]byte(out), &env))
		if env.OK || env.Error == nil || env.Error.Code != "no_reachable_nodes" || env.Error.ExitCode != ExitRuntime {
			t.Fatalf("unexpected zero-reachable envelope: %s", out)
		}
	})

	t.Run("select_auto_and_route_cli_strategy_and_persisted_auto_selection", func(t *testing.T) {
		f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "PUT " + base + "/select":
				var req struct {
					Node string `json:"node"`
				}
				opsMust(t, json.NewDecoder(r.Body).Decode(&req))
				if req.Node != "auto" {
					t.Errorf("expected node 'auto', got %q", req.Node)
				}
				opsReply(w, `{"previous_node":"fixture::hk-1","now":"hoopa-auto::main"}`)
			case "GET /v1/groups":
				opsReply(w, `{"generation":9,"groups":[{"route":"main","strategy":"url-test","auto_group_name":"hoopa-auto::main","now":"hoopa-auto::main","effective_node":"hoopa-auto::main","selection_synced":true}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		out, _ := f.run(0, "", "select", "main", "auto")
		if !strings.Contains(out, "main selected hoopa-auto::main") {
			t.Fatalf("unexpected select auto output: %q", out)
		}
		out, _ = f.run(0, "", "groups")
		if !strings.Contains(out, "STRATEGY") || !strings.Contains(out, "url-test") || !strings.Contains(out, "hoopa-auto::main") {
			t.Fatalf("unexpected groups output: %q", out)
		}

		// When daemon provides resolved_node (and optional resolved_delay_ms), groups displays "auto -> <leaf> (<ms>ms)".
		fResolved := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/groups" {
				opsReply(w, `{"generation":9,"groups":[{"route":"main","strategy":"url-test","auto_group_name":"hoopa-auto::main","now":"hoopa-auto::main","resolved_node":"fixture::hk-1","resolved_delay_ms":42,"effective_node":"hoopa-auto::main","selection_synced":true},{"route":"backup","strategy":"fallback","auto_group_name":"hoopa-auto::backup","now":"hoopa-auto::backup","resolved_node":"fixture::us-1","effective_node":"hoopa-auto::backup","selection_synced":true}]}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})
		out, _ = fResolved.run(0, "", "groups")
		if !strings.Contains(out, "auto -> fixture::hk-1 (42ms)") || !strings.Contains(out, "auto -> fixture::us-1") {
			t.Fatalf("expected resolved live node display in groups output: %q", out)
		}

		// Route add/update/show with strategy flags and persisted hoopa-auto::<route> selection.
		source := filepath.Join(f.home, "sub.yaml")
		opsMust(t, os.WriteFile(source, []byte("proxies: [{name: HK-01, type: http, server: 127.0.0.1, port: 8080}]\n"), 0o600))
		f.run(0, "", "sub", "add", "sub-a", "--file", source)
		f.run(0, "", "route", "add", "overseas", "--type", "rule-routed", "--port", "28201", "--sub", "sub-a",
			"--strategy", "url-test", "--strategy-url", "https://probe.invalid/204",
			"--strategy-interval", "120", "--strategy-tolerance", "25", "--strategy-timeout", "3000", "--strategy-lazy", "false")

		// Seed selections.json with hoopa-auto::overseas and verify route show parses it cleanly.
		paths, err := store.ResolvePaths(f.home)
		opsMust(t, err)
		stateRoot, err := store.OpenRoot(paths.StateDir, true)
		opsMust(t, err)
		defer stateRoot.Close()
		opsMust(t, stateRoot.WriteJSONAtomic("selections.json", map[string]any{
			"schema_version": "v1",
			"routes": map[string]any{
				"overseas": map[string]any{
					"desired_node":    "hoopa-auto::overseas",
					"effective_node":  "hoopa-auto::overseas",
					"fallback_active": false,
					"updated_at":      "2026-01-01T00:00:00Z",
				},
			},
		}))
		showOut, _ := f.run(0, "", "route", "show", "overseas", "--json")
		var showEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Route     route.Route        `json:"route"`
				Selection persistedSelection `json:"selection"`
			} `json:"data"`
		}
		opsMust(t, json.Unmarshal([]byte(showOut), &showEnv))
		if !showEnv.OK || showEnv.Data.Route.Strategy != "url-test" ||
			showEnv.Data.Selection.DesiredNode != "hoopa-auto::overseas" ||
			showEnv.Data.Selection.EffectiveNode != "hoopa-auto::overseas" {
			t.Fatalf("unexpected route show output: %s", showOut)
		}

		// Transition url-test -> fallback clears tolerance automatically; --clear-strategy-options and --strategy select work cleanly.
		f.run(0, "", "route", "update", "overseas", "--strategy", "fallback")
		f.run(ExitUsage, "", "route", "update", "overseas", "--clear-strategy-options", "--strategy-interval", "60")
		f.run(0, "", "route", "update", "overseas", "--clear-strategy-options")
		f.run(0, "", "route", "update", "overseas", "--strategy", "select")
		f.run(ExitValidation, "", "route", "update", "overseas", "--strategy", "select", "--strategy-interval", "60")

		// Rule-mode CLI flags for rule-routed vs pinned routes.
		f.run(0, "", "route", "update", "overseas", "--rule-mode", "hybrid")
		f.run(0, "", "route", "update", "overseas", "--rule-mode", "subscription", "--rule-source", "sub-a")
		f.run(ExitUsage, "", "route", "update", "overseas", "--clear-rule-source", "--rule-source", "sub-a")
		f.run(0, "", "route", "update", "overseas", "--rule-mode", "custom")
		f.run(ExitValidation, "", "route", "add", "bad-pin", "--type", "pinned", "--port", "28202", "--sub", "sub-a", "--rule-mode", "hybrid")
	})
}
