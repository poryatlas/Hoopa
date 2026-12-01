package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const rollbackUsage = "hoopa rollback"

func (a App) rollbackCommand(inv Invocation, args []string) error {
	if len(args) != 0 {
		return commandUsage("Unexpected rollback arguments", rollbackUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(120 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodPost, "/v1/rollback", struct{}{})
	if err != nil {
		return err
	}
	var result struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	return printControlResult(inv, data, fmt.Sprintf("Rolled back to %s", result.SnapshotID))
}
