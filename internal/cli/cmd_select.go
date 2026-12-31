package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const selectUsage = "hoopa select [route-or-pool] <node-or-index|auto|ring>"

func (a App) selectCommand(inv Invocation, args []string) error {
	if len(args) != 1 && len(args) != 2 {
		return commandUsage("Expected a node name, index, or auto and an optional route", selectUsage)
	}
	node := args[len(args)-1]
	if node == "" {
		return commandUsage("Expected a nonempty node name, index, or auto", selectUsage)
	}
	index, indexErr := strconv.Atoi(node)
	var requested *string
	if len(args) == 2 {
		requested = &args[0]
	} else if strings.HasPrefix(node, "-") || (indexErr == nil && index < 1) || errors.Is(indexErr, strconv.ErrRange) {
		return commandUsage("Expected a node name, positive index, or auto", selectUsage)
	}
	name, err := operationGroup(inv.Paths, requested, selectUsage)
	if err != nil {
		return err
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return opsError(inv, err)
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	path := groupPath(name)
	request := map[string]any{"node": node}
	if indexErr == nil {
		row, view, err := resolveNodeIndex(ctx, client, name, index, selectUsage)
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
		Now    string `json:"now"`
		Synced bool   `json:"selection_synced"`
	}
	if json.Unmarshal(data, &reply) == nil && reply.Now != "" {
		display = reply.Now
	}
	if node == "ring" && (reply.Now != "ring" || !reply.Synced) {
		return errors.New("Ring selection was not confirmed")
	}
	return printControlResult(inv, data, fmt.Sprintf("%s selected %s", name, opsCell(display)))
}
