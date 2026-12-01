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
	delayUsage      = "hoopa delay <route> [<node-or-index>] [--url <u>] [--timeout <ms>] [--concurrency <n>] [--json]"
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
	if len(args) == 0 || store.ValidateRouteName(args[0]) != nil {
		return commandUsage("Delay requires a route name", delayUsage)
	}
	name, args := args[0], args[1:]
	var node string
	var index int
	var indexed bool
	if len(args) > 0 {
		candidate := args[0]
		value, err := strconv.Atoi(candidate)
		if err == nil || errors.Is(err, strconv.ErrRange) || !strings.HasPrefix(candidate, "-") {
			node, args = candidate, args[1:]
			indexed, index = err == nil, value
			if node == "" || (indexed && index < 1) || errors.Is(err, strconv.ErrRange) {
				return commandUsage("Expected a node name or positive node index", delayUsage)
			}
		}
	}
	request := map[string]any{}
	flags := commandFlags("delay")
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
		return commandUsage("Expected a valid probe URL without userinfo, timeout 500..30000, or concurrency 1..32", delayUsage)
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
