package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func (f opsCLI) setDefaultRoute(name string) {
	f.t.Helper()
	paths, err := store.ResolvePaths(f.home)
	opsMust(f.t, err)
	lock, err := paths.LockConfig(true)
	opsMust(f.t, err)
	defer lock.Close()
	cfg := store.DefaultConfig()
	cfg.DefaultRoute = name
	opsMust(f.t, store.WriteConfig(lock.Root(), cfg))
	opsMust(f.t, saveRoutes(lock.Root(), route.File{
		SchemaVersion: store.SchemaVersion,
		Routes:        []route.Route{{Name: "main", Type: route.Pinned, ListenPort: 28100, Subscriptions: []string{"fixture"}}},
	}))
}

func TestUnitOpsDefaultRouteRPCParity(t *testing.T) {
	// Compare the full request sequences including filters, node indices and
	// snapshot guards against the existing explicit syntax.
	calls := make(chan string, 16)
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		calls <- r.Method + " " + r.URL.RequestURI() + " " + string(body)
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/groups/main/nodes":
			opsReply(w, opsNodesJSON)
		case "POST /v1/groups/main/delay":
			opsReply(w, `{"results":[{"node":"fixture::us","delay_ms":7,"reachable":true}]}`)
		case "PUT /v1/groups/main/select":
			opsReply(w, `{"now":"fixture::us"}`)
		default:
			t.Errorf("unexpected RPC %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	f.setDefaultRoute("main")
	t.Setenv("HOOPA_ROUTE", "other")
	run := func(args []string) []string {
		t.Helper()
		out, _ := f.run(ExitOK, "4\n", append(args, "--json")...)
		if !json.Valid([]byte(out)) || len(calls) == 0 {
			t.Fatalf("%q returned %q with %d RPCs", args, out, len(calls))
		}
		var log []string
		for len(calls) > 0 {
			log = append(log, <-calls)
		}
		return log
	}
	for _, args := range [][]string{
		{"nodes", "--q", "us", "--regex=us$"},
		{"pick", "--delay", "--q=fixture"},
		{"best", "--dry-run", "--timeout", "500"},
		{"best", "--apply", "--concurrency=2"},
		{"select", "auto"}, {"select", "fixture::us"}, {"select", "4"},
		{"delay"}, {"delay", "--timeout", "500"},
		{"delay", "--node", "4", "--concurrency=2"}, {"delay", "--node", "fixture::us"},
	} {
		explicit := append([]string{args[0], "main"}, args[1:]...)
		if len(explicit) > 2 && explicit[2] == "--node" {
			explicit = slices.Delete(explicit, 2, 3)
		}
		if got, want := run(args), run(explicit); !slices.Equal(got, want) {
			t.Errorf("%q RPCs = %q, want %q", args, got, want)
		}
	}
}

func TestUnitOpsDefaultRouteFailsClosed(t *testing.T) {
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/groups/4/delay" {
			// A single numeric positional argument is still a group name.
			opsReply(w, `{"results":[]}`)
			return
		}
		t.Errorf("unexpected RPC %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	})
	for _, code := range []string{"default_route_unset", "route_not_found"} {
		if code == "route_not_found" {
			f.setDefaultRoute("removed")
		}
		for _, args := range [][]string{{"nodes"}, {"pick"}, {"select", "auto"}, {"delay", "--node=4"}, {"best"}} {
			out, _ := f.run(ExitRouteUnavailable, "", append(args, "--json")...)
			var reply envelope
			opsMust(t, json.Unmarshal([]byte(out), &reply))
			if reply.OK || reply.Error == nil || reply.Error.Code != code {
				t.Errorf("%q did not report %s: %s", args, code, out)
			}
		}
	}
	f.setDefaultRoute("main")
	f.run(ExitOK, "", "delay", "4")
	for _, args := range [][]string{
		{"select"}, {"select", ""}, {"select", "--bad"}, {"select", "0"}, {"select", "99999999999999999999999999999"}, {"select", "a", "b", "c"},
		{"nodes", ""}, {"nodes", "main", "other"}, {"nodes", "--q", "us", "other"},
		{"pick", "--regex", "["}, {"best", "--dry-run", "--apply"},
		{"delay", "main", "4", "--node=2"}, {"delay", "--node=2", "--node", "4"},
		{"delay", "--node", ""}, {"delay", "--node=0"}, {"delay", "--node", "--timeout"},
		{"delay", "--node", "4", "main"}, {"delay", "fixture::us"}, {"delay", "main", "4", "other"},
	} {
		_, diagnostic := f.run(ExitUsage, "", args...)
		if !strings.Contains(diagnostic, "Usage: hoopa "+args[0]) {
			t.Errorf("%q missing usage: %s", args, diagnostic)
		}
	}
}
