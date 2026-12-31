package cli

import (
	"fmt"

	"github.com/poryatlas/hoopa/internal/store"
)

const retiredMigrationHint = "Run 'hoopa ring migrate --dry-run' to inspect workspace migration status and use 'hoopa ring' commands."

func retiredMigrationError(surface string) error {
	return &store.ErrorInfo{
		Code:     "migration_required",
		Message:  fmt.Sprintf("%s is retired in Hoopa v1.0; migrate to Hoopa Ring", surface),
		ExitCode: ExitValidation,
		Details: map[string]any{
			"hint": retiredMigrationHint,
		},
	}
}

func tailscaleCommand(inv Invocation, args []string) error {
	return retiredMigrationError("hoopa tailscale")
}
