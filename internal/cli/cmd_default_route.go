package cli

import (
	"strings"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// A leading positional argument always names a group, even if numeric.
// Keep an explicitly empty argument distinct from an omitted one.
func splitGroupArg(args []string) (*string, []string) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return nil, args
	}
	return &args[0], args[1:]
}

// Explicit routes and pools belong to the daemon's published view. Only an
// omitted group needs the local default, including any pending route removal.
// Release the config lock before making an RPC or waiting for pick input.
func operationGroup(paths store.Paths, requested *string, usage string) (string, error) {
	if requested != nil {
		if store.ValidateRouteName(*requested) != nil {
			return "", commandUsage("Expected a route or pool name", usage)
		}
		return *requested, nil
	}
	lock, cfg, file, err := loadRouteView(paths, false)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if cfg.DefaultRoute == "" {
		return "", &store.ErrorInfo{
			Code: "default_route_unset", ExitCode: ExitRouteUnavailable,
			Message: "No default route is configured. Specify a route or run hoopa route default set <name>",
			Details: map[string]any{},
		}
	}
	if routeIndex(file.Routes, cfg.DefaultRoute) < 0 {
		return "", &route.UnavailableError{Route: cfg.DefaultRoute, Code: "route_not_found"}
	}
	return cfg.DefaultRoute, nil
}
