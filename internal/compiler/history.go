package compiler

import (
	"fmt"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// RouteDiff is shared by validation previews and runtime history.
type RouteDiff = routeDiff

// CompareSnapshots exposes the same field-only diff used by apply --dry-run.
// Compiled YAML can contain credentials and must never be returned to clients.
func CompareSnapshots(current, target store.SnapshotBundle) (routeDiff, error) {
	if err := ValidateRetainedSnapshot(target); err != nil {
		return routeDiff{}, err
	}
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

// ValidateRetainedSnapshot inspects the actual immutable payload. Old manifests
// did not identify coexistence rules, and a valid digest only proves integrity.
func ValidateRetainedSnapshot(bundle store.SnapshotBundle) error {
	retired := fmt.Errorf("%w: legacy Tailscale snapshot requires migration", store.ErrSnapshotCorrupt)
	if len(bundle.Manifest.TailscaleOutbounds) != 0 {
		return retired
	}
	legacy, err := ring.LegacySnapshotYAML(bundle.YAML)
	if err != nil {
		return store.ErrSnapshotCorrupt
	}
	if legacy {
		return retired
	}
	return nil
}
