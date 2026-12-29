package compiler

import (
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// RouteDiff is shared by validation previews and runtime history.
type RouteDiff = routeDiff

// CompareSnapshots exposes the same field-only diff used by apply --dry-run.
// Compiled YAML can contain credentials and must never be returned to clients.
func CompareSnapshots(current, target store.SnapshotBundle) (routeDiff, error) {
	return compareSnapshots(current, target)
}

// CheckSnapshotHandoffs applies normal publication rules when the source is
// an immutable, previously compiled manifest instead of desired routes.
func CheckSnapshotHandoffs(manifest store.RuntimeSnapshot, prior map[string]store.ActiveRouteState) error {
	routes := make([]route.Route, 0, len(manifest.Routes))
	for _, r := range manifest.Routes {
		routes = append(routes, route.Route{Name: r.Name, Type: route.Type(r.Type), ListenPort: r.ListenPort})
	}
	return validatePortHandoffs(routes, prior)
}
