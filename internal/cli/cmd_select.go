package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const selectUsage = "hoopa select <route> <node-or-index|auto>"

func (a App) selectCommand(inv Invocation, args []string) error {
	if len(args) != 2 || store.ValidateRouteName(args[0]) != nil || args[1] == "" {
		return commandUsage("Expected a route and node name, index, or auto", selectUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return opsError(inv, err)
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	path := groupPath(args[0])
	node := args[1]
	request := map[string]any{"node": node}
	if index, err := strconv.Atoi(node); err == nil {
		row, view, err := resolveNodeIndex(ctx, client, args[0], index, selectUsage)
		if err != nil {
			return opsError(inv, err)
		}
		node = row.Name
		request["node"] = node
		request["generation"], request["snapshot_id"] = view.Generation, view.SnapshotID
	}
	data, err := client.call(ctx, http.MethodPut, path+"/select", request)
	if err != nil {
		return opsError(inv, err)
	}
	display := node
	var reply struct {
		Now string `json:"now"`
	}
	if json.Unmarshal(data, &reply) == nil && reply.Now != "" {
		display = reply.Now
	}
	return printControlResult(inv, data, fmt.Sprintf("%s selected %s", args[0], opsCell(display)))
}
