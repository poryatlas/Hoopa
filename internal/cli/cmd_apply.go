package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
)

const applyUsage = "hoopa apply [--dry-run]"

func (a App) applyCommand(inv Invocation, args []string) error {
	flags := commandFlags("apply")
	dryRun := flags.Bool("dry-run", false, "validate without publishing")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid apply arguments", applyUsage)
	}
	ctx, cancel := commandContext(120 * time.Second)
	defer cancel()
	if *dryRun {
		listen, err := EffectiveDaemonListen(inv.Paths)
		if err != nil {
			return err
		}
		result, err := compiler.DryRun(ctx, inv.Paths, listen, a.validateDryRun)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, result)
		}
		return printDryRun(inv.Stdout, result)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	data, err := client.call(ctx, http.MethodPost, "/v1/apply", map[string]bool{"dry_run": false})
	if err != nil {
		return err
	}
	var result struct {
		Action             string `json:"action"`
		SnapshotID         string `json:"snapshot_id"`
		Starts             int    `json:"starts"`
		Reloads            int    `json:"reloads"`
		GateReconcileError string `json:"gate_reconcile_error"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	message := fmt.Sprintf("%s %s (%d starts, %d reloads)", result.Action, result.SnapshotID, result.Starts, result.Reloads)
	if result.GateReconcileError != "" {
		message += "\nTailscale Gate reconciliation failed: " + result.GateReconcileError
	}
	return printControlResult(inv, data, message)
}

func printDryRun(w io.Writer, result compiler.DryRunResult) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Dry run %s (%d starts, %d reloads)\n", result.CandidateSnapshotID, result.Starts, result.Reloads)
	fmt.Fprintf(&out, "Mihomo config SHA-256 %s\nRuntime input SHA-256 %s\n", result.MihomoConfigSHA256, result.RuntimeInputSHA256)
	if result.PlannedExecMode == "restart" {
		fmt.Fprintln(&out, "Mihomo restart required by native Tailscale outbound changes.")
	}
	if result.EphemeralSecret {
		fmt.Fprintln(&out, "Using an ephemeral controller secret for validation.")
	}
	for _, listener := range result.PlannedListeners {
		fmt.Fprintf(&out, "Listen %s at %s (%s)\n", listener.Route, listener.ProxyURL, listener.Protocol)
	}
	diff := result.RouteDiff
	for _, list := range []struct {
		label string
		items []string
	}{
		{"Added routes", diff.Added}, {"Removed routes", diff.Removed},
		{"Unchanged routes", diff.Unchanged}, {"Global changes", diff.GlobalChanges},
	} {
		if len(list.items) > 0 {
			fmt.Fprintf(&out, "%s %s\n", list.label, strings.Join(list.items, ", "))
		}
	}
	for _, change := range diff.Changed {
		fmt.Fprintf(&out, "Changed %s (%s)\n", change.Name, strings.Join(change.Fields, ", "))
	}
	_, err := io.WriteString(w, out.String())
	return err
}
