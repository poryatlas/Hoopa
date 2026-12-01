package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const pickUsage = "hoopa pick <route> [--q <substr>] [--regex <re>] [--delay] [--json]"

func (a App) pickCommand(inv Invocation, args []string) error {
	if len(args) == 0 || store.ValidateRouteName(args[0]) != nil {
		return commandUsage("Pick requires a route name", pickUsage)
	}
	name := args[0]
	flags := commandFlags("pick")
	var filters nodeFilters
	filters.flags(flags)
	probe := flags.Bool("delay", false, "probe the displayed nodes")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid pick flags or arguments", pickUsage)
	}
	if _, err := regexp.Compile(filters.pattern); err != nil {
		return commandUsage("Invalid node filter", pickUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, stop := commandContext(0)
	defer stop()
	rpc, cancel := context.WithTimeout(ctx, 15*time.Second)
	data, err := client.call(rpc, http.MethodGet, filters.path(name), nil)
	cancel()
	if err != nil {
		return err
	}
	var view nodeList
	if err := json.Unmarshal(data, &view); err != nil {
		return err
	}
	if view.EmptyRejected {
		return emptyNodeList(name)
	}
	if len(view.Nodes) == 0 {
		return commandUsage("No nodes match the filters", pickUsage)
	}
	guard := map[string]any{"generation": view.Generation, "snapshot_id": view.SnapshotID}
	if *probe {
		nodes := make([]string, 0, len(view.Nodes))
		for _, row := range view.Nodes {
			nodes = append(nodes, row.Name)
		}
		input := map[string]any{"generation": view.Generation, "snapshot_id": view.SnapshotID, "nodes": nodes}
		rpc, cancel := context.WithTimeout(ctx, delayRPCTimeout)
		data, err := client.call(rpc, http.MethodPost, groupPath(name)+"/delay", input)
		cancel()
		if err != nil {
			return err
		}
		var delays delayRows
		if err := json.Unmarshal(data, &delays); err != nil {
			return err
		}
		positions := make(map[string]int, len(view.Nodes))
		for i, row := range view.Nodes {
			positions[row.Name] = i
		}
		for _, row := range delays.Results {
			if i, found := positions[row.Node]; found {
				view.Nodes[i].LastDelayMS, view.Nodes[i].ProbeError = row.DelayMS, row.Error
			}
		}
	}
	out := inv.Stdout
	if inv.JSON {
		out = inv.Stderr
	}
	if err := printNodes(out, view.Nodes); err != nil {
		return err
	}
	if _, err := fmt.Fprint(out, "Select an index, unique keyword, or /regex/: "); err != nil {
		return err
	}
	node, err := readPick(ctx, inv.Stdin, view.Nodes)
	if err != nil {
		return err
	}
	guard["node"] = node
	rpc, cancel = context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, err = client.call(rpc, http.MethodPut, groupPath(name)+"/select", guard)
	if err != nil {
		return err
	}
	return printControlResult(inv, data, fmt.Sprintf("%s selected %s", name, opsCell(node)))
}

func readPick(ctx context.Context, input io.Reader, nodes []nodeRow) (string, error) {
	if input == nil {
		return "", commandUsage("Pick requires input", pickUsage)
	}
	type lineResult struct {
		text string
		err  error
	}
	line := make(chan lineResult, 1)
	go func() {
		reader := bufio.NewReader(input)
		text, err := reader.ReadString('\n')
		line <- lineResult{text, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-line:
		if result.err != nil && !errors.Is(result.err, io.EOF) {
			return "", result.err
		}
		return pickNode(strings.TrimSpace(result.text), nodes)
	}
}

func pickNode(query string, nodes []nodeRow) (string, error) {
	if query == "" {
		return "", commandUsage("Expected a node selection", pickUsage)
	}
	if index, err := strconv.Atoi(query); err == nil {
		for _, row := range nodes {
			if row.Index == index {
				return row.Name, nil
			}
		}
		return "", commandUsage("Node index is outside the displayed list", pickUsage)
	}
	for _, row := range nodes {
		if row.Name == query {
			return row.Name, nil
		}
	}
	var pattern *regexp.Regexp
	if len(query) >= 2 && strings.HasPrefix(query, "/") && strings.HasSuffix(query, "/") {
		var err error
		pattern, err = regexp.Compile(query[1 : len(query)-1])
		if err != nil {
			return "", commandUsage("Invalid selection regex", pickUsage)
		}
	}
	var match string
	keyword := strings.ToLower(query)
	for _, row := range nodes {
		matched := strings.Contains(strings.ToLower(row.Name), keyword)
		if pattern != nil {
			matched = pattern.MatchString(row.Name)
		}
		if matched {
			if match != "" {
				return "", commandUsage("Selection matches several nodes, use an index", pickUsage)
			}
			match = row.Name
		}
	}
	if match == "" {
		return "", commandUsage("Selection does not match a displayed node", pickUsage)
	}
	return match, nil
}
