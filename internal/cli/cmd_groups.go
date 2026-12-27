package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	groupsUsage = "hoopa groups [--json]"
	nodesUsage  = "hoopa nodes [route-or-pool] [--q <substr>] [--regex <re>] [--json]"
)

func groupPath(name string) string { return "/v1/groups/" + url.PathEscape(name) }

func (a App) groupsCommand(inv Invocation, args []string) error {
	if len(args) != 0 {
		return commandUsage("Groups accepts no arguments", groupsUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodGet, "/v1/groups", nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var view struct {
		Groups []struct {
			Route           string  `json:"route"`
			Kind            string  `json:"kind"`
			AutoGroupName   string  `json:"auto_group_name"`
			Strategy        string  `json:"strategy"`
			Now             *string `json:"now"`
			ResolvedNode    *string `json:"resolved_node"`
			ResolvedDelayMS *int    `json:"resolved_delay_ms"`
			DesiredNode     string  `json:"desired_node"`
			EffectiveNode   string  `json:"effective_node"`
			SelectionSynced bool    `json:"selection_synced"`
			FallbackActive  bool    `json:"fallback_active"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		return err
	}
	hasPools := false
	for _, row := range view.Groups {
		if row.Kind == "pool" {
			hasPools = true
			break
		}
	}
	table := opsTable(inv.Stdout)
	if hasPools {
		fmt.Fprintln(table, "GROUP\tKIND\tSTRATEGY\tLIVE\tDESIRED\tEFFECTIVE\tSYNCED\tFALLBACK")
	} else {
		fmt.Fprintln(table, "ROUTE\tSTRATEGY\tLIVE\tDESIRED\tEFFECTIVE\tSYNCED\tFALLBACK")
	}
	for _, row := range view.Groups {
		strategy := row.Strategy
		if strategy == "" {
			strategy = "select"
		}
		live := formatLiveGroupCell(row.Now, row.AutoGroupName, row.ResolvedNode, row.ResolvedDelayMS)
		if hasPools {
			kind := row.Kind
			if kind == "" {
				kind = "route"
			}
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%t\t%t\n", opsCell(row.Route), kind, opsCell(strategy), live, opsCell(row.DesiredNode),
				opsCell(row.EffectiveNode), row.SelectionSynced, row.FallbackActive)
		} else {
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%t\t%t\n", opsCell(row.Route), opsCell(strategy), live, opsCell(row.DesiredNode),
				opsCell(row.EffectiveNode), row.SelectionSynced, row.FallbackActive)
		}
	}
	return table.Flush()
}

func formatLiveGroupCell(now *string, autoGroup string, resolved *string, delayMS *int) string {
	if now == nil {
		return "-"
	}
	if resolved == nil || *resolved == "" || *resolved == *now {
		if pool, ok := strings.CutPrefix(*now, "hoopa-pool::"); ok {
			return opsCell(pool)
		}
		return opsCell(*now)
	}
	prefix := opsCell(*now)
	if autoGroup != "" && *now == autoGroup {
		prefix = "auto"
	} else if pool, ok := strings.CutPrefix(*now, "hoopa-pool::"); ok {
		prefix = opsCell(pool)
	}
	text := prefix + " -> " + opsCell(*resolved)
	if delayMS != nil {
		text += fmt.Sprintf(" (%dms)", *delayMS)
	}
	return text
}

type nodeRow struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`
	Selected    bool   `json:"selected"`
	LastDelayMS *int   `json:"last_delay_ms"`
	ProbeError  string `json:"-"`
}

type nodeList struct {
	Generation    uint64    `json:"generation"`
	SnapshotID    string    `json:"snapshot_id"`
	EmptyRejected bool      `json:"empty_rejected"`
	Nodes         []nodeRow `json:"nodes"`
}

type nodeFilters struct{ keyword, pattern string }

func (f *nodeFilters) flags(flags *flag.FlagSet) {
	flags.StringVar(&f.keyword, "q", "", "filter by keyword")
	flags.StringVar(&f.pattern, "regex", "", "filter by regular expression")
}

func (f nodeFilters) path(name string) string {
	params := url.Values{}
	if f.keyword != "" {
		params.Set("q", f.keyword)
	}
	if f.pattern != "" {
		params.Set("regex", f.pattern)
	}
	return withQuery(groupPath(name)+"/nodes", params)
}

func withQuery(path string, params url.Values) string {
	if len(params) == 0 {
		return path
	}
	return path + "?" + params.Encode()
}

func (a App) nodesCommand(inv Invocation, args []string) error {
	requested, args := splitGroupArg(args)
	flags := commandFlags("nodes")
	var filters nodeFilters
	filters.flags(flags)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid nodes flags or arguments", nodesUsage)
	}
	if _, err := regexp.Compile(filters.pattern); err != nil {
		return commandUsage("Invalid node filter", nodesUsage)
	}
	name, err := operationGroup(inv.Paths, requested, nodesUsage)
	if err != nil {
		return err
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodGet, filters.path(name), nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var view nodeList
	if err := json.Unmarshal(data, &view); err != nil {
		return err
	}
	return printNodes(inv.Stdout, view.Nodes)
}

func resolveNodeIndex(ctx context.Context, client *controlClient, name string, index int, usage string) (nodeRow, nodeList, error) {
	if index < 1 {
		return nodeRow{}, nodeList{}, commandUsage("Node index must be at least 1", usage)
	}
	data, err := client.call(ctx, http.MethodGet, (nodeFilters{}).path(name), nil)
	if err != nil {
		return nodeRow{}, nodeList{}, err
	}
	var view nodeList
	if err := json.Unmarshal(data, &view); err != nil {
		return nodeRow{}, nodeList{}, err
	}
	if view.EmptyRejected {
		return nodeRow{}, view, emptyNodeList(name)
	}
	for _, row := range view.Nodes {
		if row.Index == index && row.Name != "" {
			return row, view, nil
		}
	}
	return nodeRow{}, view, commandUsage("Node index is outside the candidate list", usage)
}

func emptyNodeList(name string) error {
	return store.ControlError("route_unavailable", "The route has no eligible candidates", map[string]any{
		"route": name, "reason": "empty_rejected",
	})
}

func printNodes(w io.Writer, rows []nodeRow) error {
	table := opsTable(w)
	fmt.Fprintln(table, "INDEX\tNODE\tSELECTED\tDELAY (ms)")
	for _, row := range rows {
		fmt.Fprintf(table, "%d\t%s\t%t\t%s\n", row.Index, opsCell(row.Name), row.Selected, delayCell(row.LastDelayMS, row.ProbeError))
	}
	return table.Flush()
}

func opsTable(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) }

func opsCell(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, store.Redact(value))
}

func opsError(inv Invocation, err error) error {
	if inv.JSON || err == nil {
		return err
	}
	info := describeError(err)
	info.Message = opsCell(info.Message)
	return &info
}

func liveCell(name *string) string {
	if name == nil {
		return "-"
	}
	return opsCell(*name)
}

func delayCell(delay *int, outcome string) string {
	if delay != nil {
		return strconv.Itoa(*delay)
	}
	if outcome != "" {
		return opsCell(outcome)
	}
	return "-"
}
