package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const bestUsage = "hoopa best <route> [--q <substr>] [--regex <re>] [--url <u>] [--timeout <ms>] [--concurrency <n>] [--dry-run] [--apply] [--json]"

type bestDelayRow struct {
	Node      string `json:"node"`
	DelayMS   *int   `json:"delay_ms"`
	Reachable bool   `json:"reachable"`
	Error     string `json:"error"`
}

func (a App) bestCommand(inv Invocation, args []string) error {
	if len(args) == 0 || store.ValidateRouteName(args[0]) != nil {
		return commandUsage("Best requires a route name", bestUsage)
	}
	name := args[0]
	flags := commandFlags("best")
	var filters nodeFilters
	filters.flags(flags)
	delayRequest := map[string]any{}
	flags.Func("url", "probe URL", func(value string) error {
		if err := store.ValidateProbeURL(value); err != nil {
			return err
		}
		delayRequest["url"] = value
		return nil
	})
	flags.Func("timeout", "probe timeout in milliseconds", delayIntFlag(delayRequest, "timeout_ms", 500, 30000))
	flags.Func("concurrency", "parallel probes", delayIntFlag(delayRequest, "concurrency", 1, 32))
	dryRunFlag := flags.Bool("dry-run", false, "probe and show the fastest node without switching")
	applyFlag := flags.Bool("apply", false, "switch the route to the fastest reachable node")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid best flags or arguments", bestUsage)
	}
	if flagPresent(flags, "dry-run") && flagPresent(flags, "apply") {
		return commandUsage("--dry-run and --apply are mutually exclusive", bestUsage)
	}
	if _, err := regexp.Compile(filters.pattern); err != nil {
		return commandUsage("Invalid node filter", bestUsage)
	}
	dryRun := *dryRunFlag || (flagPresent(flags, "apply") && !*applyFlag)

	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return opsError(inv, err)
	}
	ctx, stop := commandContext(0)
	defer stop()

	rpc, cancel := context.WithTimeout(ctx, 15*time.Second)
	nodesData, err := client.call(rpc, http.MethodGet, filters.path(name), nil)
	cancel()
	if err != nil {
		return opsError(inv, err)
	}
	var view nodeList
	if err := json.Unmarshal(nodesData, &view); err != nil {
		return opsError(inv, err)
	}
	if view.EmptyRejected {
		return opsError(inv, emptyNodeList(name))
	}
	if len(view.Nodes) == 0 {
		return commandUsage("No nodes match the filters", bestUsage)
	}

	nodes := make([]string, 0, len(view.Nodes))
	rank := make(map[string]int, len(view.Nodes))
	for i, row := range view.Nodes {
		nodes = append(nodes, row.Name)
		rank[row.Name] = i
	}
	delayRequest["nodes"] = nodes
	delayRequest["generation"] = view.Generation
	delayRequest["snapshot_id"] = view.SnapshotID

	rpc, cancel = context.WithTimeout(ctx, delayRPCTimeout)
	delayData, err := client.call(rpc, http.MethodPost, groupPath(name)+"/delay", delayRequest)
	cancel()
	if err != nil {
		return opsError(inv, err)
	}
	var probe struct {
		URL       string         `json:"url"`
		TimeoutMS int            `json:"timeout_ms"`
		Results   []bestDelayRow `json:"results"`
	}
	if err := json.Unmarshal(delayData, &probe); err != nil {
		return opsError(inv, err)
	}

	var best *bestDelayRow
	reachable := 0
	for i := range probe.Results {
		row := &probe.Results[i]
		if !row.Reachable || row.DelayMS == nil {
			continue
		}
		reachable++
		if best == nil || *row.DelayMS < *best.DelayMS ||
			(*row.DelayMS == *best.DelayMS && rank[row.Node] < rank[best.Node]) {
			best = row
		}
	}
	if best == nil {
		return opsError(inv, &store.ErrorInfo{
			Code:     "no_reachable_nodes",
			ExitCode: ExitRuntime,
			Message:  fmt.Sprintf("No reachable nodes found for route %q", name),
			Details: map[string]any{
				"route":       name,
				"generation":  view.Generation,
				"snapshot_id": view.SnapshotID,
				"dry_run":     dryRun,
				"applied":     false,
				"probed":      len(probe.Results),
				"reachable":   0,
				"results":     probe.Results,
			},
		})
	}

	result := map[string]any{
		"route":         name,
		"generation":    view.Generation,
		"snapshot_id":   view.SnapshotID,
		"dry_run":       dryRun,
		"applied":       false,
		"best_node":     best.Node,
		"best_delay_ms": *best.DelayMS,
		"probed":        len(probe.Results),
		"reachable":     reachable,
		"results":       probe.Results,
	}
	if probe.URL != "" {
		result["url"] = probe.URL
	}
	if probe.TimeoutMS != 0 {
		result["timeout_ms"] = probe.TimeoutMS
	}

	if !dryRun {
		selectReq := map[string]any{
			"node":        best.Node,
			"generation":  view.Generation,
			"snapshot_id": view.SnapshotID,
		}
		rpc, cancel = context.WithTimeout(ctx, 15*time.Second)
		selectData, err := client.call(rpc, http.MethodPut, groupPath(name)+"/select", selectReq)
		cancel()
		if err != nil {
			return opsError(inv, err)
		}
		var selected struct {
			PreviousNode string `json:"previous_node"`
			Now          string `json:"now"`
		}
		if err := json.Unmarshal(selectData, &selected); err == nil {
			result["previous_node"] = selected.PreviousNode
			result["now"] = selected.Now
		}
		result["applied"] = true
	}

	if inv.JSON {
		return WriteSuccess(inv.Stdout, result)
	}
	if dryRun {
		_, err = fmt.Fprintf(inv.Stdout, "%s best %s (%dms, dry-run; %d/%d reachable)\n",
			name, opsCell(best.Node), *best.DelayMS, reachable, len(probe.Results))
		return err
	}
	_, err = fmt.Fprintf(inv.Stdout, "%s selected %s (%dms; %d/%d reachable)\n",
		name, opsCell(best.Node), *best.DelayMS, reachable, len(probe.Results))
	return err
}
