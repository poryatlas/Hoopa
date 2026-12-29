package daemon

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) handleDepsCheck(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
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
