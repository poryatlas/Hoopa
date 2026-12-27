package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	delayUsage      = "hoopa delay [route-or-pool [node-or-index] | [route-or-pool] --node <node-or-index>] [--url <u>] [--timeout <ms>] [--concurrency <n>] [--json]"
	delayRPCTimeout = 310 * time.Second
)

type delayRows struct {
	Results []struct {
		Node    string `json:"node"`
		DelayMS *int   `json:"delay_ms"`
		Error   string `json:"error"`
	} `json:"results"`
}

func (a App) delayCommand(inv Invocation, args []string) error {
	requested, args := splitGroupArg(args)
	var targets []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		targets, args = []string{args[0]}, args[1:]
	}
	request := map[string]any{}
	flags := commandFlags("delay")
	flags.Func("node", "probe one node by name or index", func(value string) error {
		targets = append(targets, value)
		return nil
	})
	flags.Func("url", "probe URL", func(value string) error {
		if err := store.ValidateProbeURL(value); err != nil {
			return err
		}
		request["url"] = value
		return nil
	})
	flags.Func("timeout", "probe timeout in milliseconds", delayIntFlag(request, "timeout_ms", 500, 30000))
	flags.Func("concurrency", "parallel probes", delayIntFlag(request, "concurrency", 1, 32))
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid delay arguments. Expected a node or index, a valid probe URL without userinfo, timeout 500..30000, or concurrency 1..32", delayUsage)
	}
	var node string
	if len(targets) > 0 {
		if len(targets) > 1 || targets[0] == "" || strings.HasPrefix(targets[0], "-") {
			return commandUsage("Specify one node name or index either positionally or with --node", delayUsage)
		}
		node = targets[0]
	}
	index, indexErr := strconv.Atoi(node)
	indexed := indexErr == nil
	if (indexed && index < 1) || errors.Is(indexErr, strconv.ErrRange) {
		return commandUsage("Expected a node name or positive node index", delayUsage)
	}
	name, err := operationGroup(inv.Paths, requested, delayUsage)
	if err != nil {
		return err
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(delayRPCTimeout)
	defer cancel()
	if indexed {
		row, view, err := resolveNodeIndex(ctx, client, name, index, delayUsage)
		if err != nil {
			return err
		}
		node = row.Name
		request["generation"], request["snapshot_id"] = view.Generation, view.SnapshotID
	}
	if node != "" {
		request["nodes"] = []string{node}
	}
	data, err := client.call(ctx, http.MethodPost, groupPath(name)+"/delay", request)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var outcome delayRows
	if err := json.Unmarshal(data, &outcome); err != nil {
		return err
	}
	table := opsTable(inv.Stdout)
	fmt.Fprintln(table, "NODE\tDELAY (ms)")
	for _, row := range outcome.Results {
		fmt.Fprintf(table, "%s\t%s\n", opsCell(row.Node), delayCell(row.DelayMS, row.Error))
	}
	return table.Flush()
}

func delayIntFlag(request map[string]any, key string, lower, upper int) func(string) error {
	return func(raw string) error {
		value, err := strconv.Atoi(raw)
		if err != nil || value < lower || value > upper {
			return errors.New("value is outside the allowed range")
		}
		request[key] = value
		return nil
	}
}
