package daemon

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) handleDepsCheck(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err == nil && len(query) == 1 && len(query["tool"]) == 1 && query.Get("tool") == binselect.RingTool {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		result, err := deps.ManageRing(ctx, s.paths, deps.Request{Tool: binselect.RingTool, Action: "check"})
		daemon := deps.RingRuntime{State: "matching", Version: &result.CLIVersion}
		plugin := deps.RingRuntime{State: "unknown"}
		if s.ring != nil {
			state := s.ring.Snapshot()
			// The manager publishes an instance only after authenticating
			// the child against this exact daemon release in IPC hello.
			switch {
			case state.Phase == "starting" || state.Phase == "revoking" || state.Phase == "blocked":
			case state.InstanceID != "":
				plugin = daemon
			default:
				plugin.State = "absent"
			}
		}
		result.Observe(daemon, plugin)
		prepareResponse(result, err).write(w)
		return
	}
	scenario := "auto"
	if query.Has("scenario") {
		scenario = query.Get("scenario")
	}
	if err != nil || len(query) > 0 && (!query.Has("scenario") || len(query) != 1 || len(query["scenario"]) != 1) || !deps.ValidScenario(scenario) {
		writeError(w, store.ControlError("invalid_request", "Invalid dependency scenario", nil))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	result, err := deps.Check(ctx, s.paths, scenario)
	prepareResponse(result, err).write(w)
}
