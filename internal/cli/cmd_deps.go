package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/deps"
)

func depsSynopsis(op string) string {
	const tool = " <mihomo|tailscale>"
	const end = " [--dry-run] [--json]"
	switch op {
	case "check":
		return "hoopa deps check [--scenario auto|external|managed|gate|outbound|host] [--offline] [--strict] [--json]\nDefault: auto, compare with the local daemon if present. --offline skips the daemon. --strict exits 3 on missing requirements.\nExample: hoopa deps check --scenario gate --strict"
	case "list":
		return "hoopa deps list [--json]\nShow pinned and installed versions. Example: hoopa deps list --json"
	case "install", "update":
		return "hoopa deps " + op + tool + " [--release <version>] [--file <archive>] [--no-select]" + end + "\nDefault: download the preferred pinned release and select it for the next launch. --dry-run never downloads.\nExample: hoopa deps " + op + " tailscale --dry-run"
	case "use":
		return "hoopa deps use" + tool + " --release <version|path>" + end + "\nSelect an installed release or return to PATH. Example: hoopa deps use mihomo --release path --dry-run"
	case "rollback":
		return "hoopa deps rollback" + tool + end + "\nReturn to the previous selection. Example: hoopa deps rollback mihomo --dry-run"
	case "prune":
		return "hoopa deps prune" + tool + " [--release <version>]" + end + "\nStop the daemon first. The previous selection is retained unless named. Example: hoopa deps prune tailscale --dry-run"
	}
	return "hoopa deps <check|list|install|update|use|rollback|prune> [--json]"
}

func (a App) depsCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("Expected a dependency operation", depsSynopsis(""))
	}
	op, args := args[0], args[1:]
	ctx, cancel := inv.v2CommandContext(210 * time.Second)
	defer cancel()
	flags := commandFlags("deps " + op)
	usage := func() error { return commandUsage("Invalid dependency arguments", depsSynopsis(op)) }
	switch op {
	case "check":
		scenario := flags.String("scenario", "auto", "choose required tools")
		offline := flags.Bool("offline", false, "skip daemon inspection")
		strict := flags.Bool("strict", false, "exit 3 if requirements are unmet")
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !deps.ValidScenario(*scenario) {
			return usage()
		}
		local, err := deps.Check(ctx, inv.Paths, *scenario)
		if err != nil {
			return err
		}
		result := struct {
			CLI         deps.Report  `json:"cli"`
			Daemon      *deps.Report `json:"daemon"`
			DaemonState string       `json:"daemon_state"`
			Ready       bool         `json:"ready"`
		}{CLI: local, Ready: local.Ready, DaemonState: "skipped"}
		if !*offline {
			listen, err := EffectiveDaemonListen(inv.Paths)
			if err != nil {
				return err
			}
			result.DaemonState = "offline"
			if listen != "" {
				client, err := a.openControlClient(inv.Paths)
				if err != nil {
					return err
				}
				queryCtx, stop := inv.v2CommandContext(10 * time.Second)
				defer stop()
				data, err := client.call(queryCtx, http.MethodGet, "/v1/deps/check?scenario="+*scenario, nil)
				var remote deps.Report
				if err != nil || json.Unmarshal(data, &remote) != nil || remote.Scenario != *scenario {
					result.DaemonState = "unknown"
					result.Ready = false
				} else {
					result.DaemonState = "online"
					result.Daemon = &remote
					result.Ready = result.Ready && remote.Ready
				}
			}
		}
		if inv.JSON {
			err = WriteSuccess(inv.Stdout, result)
		} else {
			var b strings.Builder
			printDepsReport(&b, "CLI", local)
			if result.Daemon != nil {
				printDepsReport(&b, "daemon", *result.Daemon)
			} else {
				fmt.Fprintln(&b, "daemon", result.DaemonState)
			}
			fmt.Fprintln(&b, "Binary checks only. For rule data run hoopa core geodata check. For live readiness run hoopa status.")
			_, err = io.WriteString(inv.Stdout, b.String())
		}
		if err == nil && *strict && !result.Ready {
			return reportedExit(ExitValidation)
		}
		return err
	case "list":
		if len(args) != 0 {
			return usage()
		}
		rows, err := deps.List(inv.Paths)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"releases": rows})
		}
		for _, r := range rows {
			if _, err = fmt.Fprintf(inv.Stdout, "%s %s linux/%s %s selected=%t previous=%t\n", r.Tool, r.Version, r.Arch, r.Status, r.Selected, r.Previous); err != nil {
				return err
			}
		}
		return nil
	case "install", "update", "use", "rollback", "prune":
		if len(args) == 0 || args[0] != "mihomo" && args[0] != "tailscale" {
			return usage()
		}
		req := deps.Request{Action: op, Tool: args[0]}
		flags.BoolVar(&req.DryRun, "dry-run", false, "preview without downloading or changing files")
		if op != "rollback" {
			flags.StringVar(&req.Release, "release", "", "pinned version")
		}
		if op == "install" || op == "update" {
			flags.StringVar(&req.File, "file", "", "official local archive")
			flags.BoolVar(&req.NoSelect, "no-select", false, "only install")
		}
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || op == "use" && req.Release == "" || flagPresent(flags, "file") && req.File == "" || flagPresent(flags, "release") && req.Release == "" {
			return usage()
		}
		result, err := deps.Manage(ctx, inv.Paths, req)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, result)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s %s dry-run=%t changed=%t selection=%s\n", op, req.Tool, result.Release, result.DryRun, result.Changed, result.Selection)
		if op == "prune" {
			fmt.Fprintln(&b, "Releases to prune", result.Pruned)
		} else {
			fmt.Fprintf(&b, "Source %s\nTarget %s\n", result.Source, result.Target)
			if result.SHA256 != "" {
				fmt.Fprintln(&b, "SHA-256", result.SHA256)
			}
			fmt.Fprintln(&b, "Explicit paths take precedence. Running processes are unchanged.")
		}
		_, err = io.WriteString(inv.Stdout, b.String())
		return err
	default:
		return usage()
	}
}

func printDepsReport(w io.Writer, label string, r deps.Report) {
	fmt.Fprintf(w, "%s linux/%s scenario=%s ready=%t\n", label, r.Arch, r.Scenario, r.Ready)
	for _, b := range r.Binaries {
		fmt.Fprintf(w, "  %s required=%t %s source=%s", b.Name, b.Required, b.Status, b.Source)
		if b.PathID != "" {
			fmt.Fprintf(w, " id=%s arch=%s mode=%s", b.PathID, b.Arch, b.Mode)
		}
		if b.Version != "" {
			fmt.Fprintf(w, " version=%s pinned=%t", b.Version, b.Pinned)
		}
		fmt.Fprintf(w, " runtime=%s", b.Runtime)
		if b.RunningVersion != "" {
			fmt.Fprintf(w, " live=%s", b.RunningVersion)
		}
		if b.RunningMatches != nil {
			fmt.Fprintf(w, " same_file=%t", *b.RunningMatches)
		}
		fmt.Fprintln(w)
	}
}
