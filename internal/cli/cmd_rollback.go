package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
)

const rollbackUsage = "hoopa rollback [list | diff [previous|SNAPSHOT] | previous | --to SNAPSHOT]"

func (a App) rollbackCommand(inv Invocation, args []string) error {
	method, path := http.MethodPost, "/v1/rollback"
	var body any = struct{}{}
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "list":
		method, path, body = http.MethodGet, "/v1/history", nil
	case len(args) >= 1 && len(args) <= 2 && args[0] == "diff":
		target := "previous"
		if len(args) == 2 {
			target = args[1]
		}
		method, path, body = http.MethodGet, "/v1/history?target="+url.QueryEscape(target), nil
	case len(args) == 1 && args[0] == "previous", len(args) == 2 && args[0] == "--to":
		path = "/v1/history/restore"
		body = map[string]string{"target": args[len(args)-1]}
	default:
		return commandUsage("Unexpected rollback arguments", rollbackUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(120 * time.Second)
	defer cancel()
	data, err := client.call(ctx, method, path, body)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}

	var result struct {
		SnapshotID   string            `json:"snapshot_id"`
		AlreadyLKG   bool              `json:"already_lkg"`
		Active       string            `json:"active_snapshot_id"`
		Health       string            `json:"core_health"`
		LKG          string            `json:"last_known_good"`
		Target       string            `json:"target_snapshot_id"`
		CurrentPorts map[string]uint16 `json:"current_ports"`
		TargetPorts  map[string]uint16 `json:"target_ports"`
		History      []struct {
			ID       string `json:"snapshot_id"`
			Verified string `json:"verified_at"`
		} `json:"history"`
		RouteDiff compiler.RouteDiff `json:"route_diff"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	var out strings.Builder
	switch {
	case path == "/v1/rollback":
		if result.AlreadyLKG {
			fmt.Fprintf(&out, "Already at the last known good snapshot %s. Reverified. Use hoopa rollback previous to undo the last publication.", result.SnapshotID)
		} else {
			fmt.Fprintf(&out, "Reverified last known good snapshot %s. Disk configuration unchanged.", result.SnapshotID)
		}
	case method == http.MethodPost:
		fmt.Fprintf(&out, "Restored runtime %s. Disk configuration unchanged. A future apply will use the disk configuration.", result.SnapshotID)
	case result.Target != "":
		fmt.Fprintf(&out, "Runtime %s -> %s (core restart, disk configuration unchanged)", result.Active, result.Target)
		diff := result.RouteDiff
		for _, r := range diff.Added {
			fmt.Fprintf(&out, "\n+ %s on %d", r, result.TargetPorts[r])
		}
		for _, r := range diff.Removed {
			fmt.Fprintf(&out, "\n- %s on %d", r, result.CurrentPorts[r])
		}
		for _, r := range diff.Changed {
			fmt.Fprintf(&out, "\n~ %s %s", r.Name, strings.Join(r.Fields, ", "))
			if result.CurrentPorts[r.Name] != result.TargetPorts[r.Name] {
				fmt.Fprintf(&out, " (%d -> %d)", result.CurrentPorts[r.Name], result.TargetPorts[r.Name])
			}
		}
		if len(diff.GlobalChanges) > 0 {
			fmt.Fprintf(&out, "\nGlobal changes %s", strings.Join(diff.GlobalChanges, ", "))
		}
	default:
		fmt.Fprintf(&out, "Active %s (%s), last known good %s", result.Active, result.Health, result.LKG)
		for i, item := range result.History {
			fmt.Fprintf(&out, "\n%d  %s  %s", i+1, item.ID, item.Verified)
		}
		if len(result.History) == 0 {
			fmt.Fprint(&out, "\nNo previous verified snapshots.")
		}
	}
	_, err = fmt.Fprintln(inv.Stdout, out.String())
	return err
}
