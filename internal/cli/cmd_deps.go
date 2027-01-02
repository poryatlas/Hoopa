package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
)

func depsSynopsis(op string) string {
	const tool = " <mihomo>"
	const end = " [--dry-run] [--json]"
	switch op {
	case "check":
		return "hoopa deps check hoopa-ring [--offline] [--strict] [--json]\nhoopa deps check [--scenario auto|external|managed] [--offline] [--strict] [--json]\nDefault: auto, compare with the local daemon if present. --offline skips the daemon. --strict exits 3 on missing requirements.\nExample: hoopa deps check --scenario managed --strict"
	case "list":
		return "hoopa deps list [--json]\nShow pinned and installed versions. Example: hoopa deps list --json"
	case "migrate":
		return "hoopa deps migrate hoopa-ring --to 0.2.3|0.2.2 --cli /absolute/path/to/hoopa --old-cli-sha256 <digest> [--file <archive>] [--json]\nRun a separate trusted 0.2.3 CLI offline. Disable services and stop the daemon first. Upgrade requires the local 0.2.3 companion archive. Rollback restores the saved 0.2.2 pair and compatible Ring config, leaving initialized Ring locked down. Repeat after interruption."
	case "upgrade":
		return "hoopa deps upgrade hoopa-ring [--file <archive>]" + end + "\nSelect the verified CLI release for the next launch."
	case "install", "update":
		ring := ""
		if op == "install" {
			ring = "hoopa deps install hoopa-ring [--file <archive>]" + end + "\n"
		}
		return ring + "hoopa deps " + op + tool + " [--release <version>] [--file <archive>] [--no-select]" + end + "\nDefault: download the preferred pinned release and select it for the next launch. --dry-run never downloads.\nExample: hoopa deps " + op + " mihomo --dry-run"
	case "use":
		return "hoopa deps use" + tool + " --release <version|path>" + end + "\nSelect an installed release or return to PATH. Example: hoopa deps use mihomo --release path --dry-run"
	case "rollback":
		return "hoopa deps rollback" + tool + end + "\nReturn to the previous selection. Example: hoopa deps rollback mihomo --dry-run"
	case "prune":
		return "hoopa deps prune hoopa-ring" + end + "\nhoopa deps prune" + tool + " [--release <version>]" + end + "\nStop the daemon first. The previous selection is retained unless named. Example: hoopa deps prune mihomo --dry-run"
	}
	return "hoopa deps <check|list|install|upgrade|migrate|update|use|rollback|prune> [--json]"
}

func (a App) depsCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("Expected a dependency operation", depsSynopsis(""))
	}
	op, args := args[0], args[1:]
	if len(args) != 0 && args[0] == binselect.RingTool {
		err := a.ringDepsCommand(inv, op, args[1:])
		var reported reportedExit
		if !inv.JSON || err == nil || errors.As(err, &reported) || errors.Is(err, context.Canceled) {
			return err
		}
		info := describeError(err)
		if writeErr := writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", Error: &info}); writeErr != nil {
			return writeErr
		}
		return reportedExit(info.ExitCode)
	}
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
			if _, err = fmt.Fprintf(inv.Stdout, "%s %s %s/%s %s selected=%t previous=%t\n", r.Tool, r.Version, runtime.GOOS, r.Arch, r.Status, r.Selected, r.Previous); err != nil {
				return err
			}
		}
		return nil
	case "install", "update", "use", "rollback", "prune":
		if len(args) == 0 || args[0] != "mihomo" {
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
	fmt.Fprintf(w, "%s %s/%s scenario=%s ready=%t\n", label, runtime.GOOS, r.Arch, r.Scenario, r.Ready)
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

func (a App) ringDepsCommand(inv Invocation, op string, args []string) error {
	flags := commandFlags("deps " + op + " hoopa-ring")
	q := deps.Request{Tool: binselect.RingTool, Action: op}
	var strict, offline bool
	usage := func() error { return commandUsage("Invalid Ring dependency arguments", depsSynopsis(op)) }
	switch op {
	case "migrate":
		var m deps.RingMigration
		flags.StringVar(&m.To, "to", "", "target paired release")
		flags.StringVar(&m.CLI, "cli", "", "installed CLI to replace")
		flags.StringVar(&m.OldCLISHA256, "old-cli-sha256", "", "trusted original 0.2.2 CLI SHA-256")
		flags.StringVar(&m.File, "file", "", "local 0.2.3 companion archive")
		if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 ||
			!m.Valid() || flagPresent(flags, "file") && m.File == "" {
			return usage()
		}
		ctx, cancel := inv.v2CommandContext(210 * time.Second)
		defer cancel()
		result, err := deps.MigrateRing(ctx, inv.Paths, m)
		if err != nil {
			return err
		}
		if inv.JSON {
			return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: result})
		}
		_, err = fmt.Fprintf(inv.Stdout, "hoopa and hoopa-ring %s revision=%s phase=%s lockdown=%t\n", result.Version, result.Revision, result.Phase, result.Lockdown)
		return err
	case "check":
		flags.BoolVar(&offline, "offline", false, "skip runtime inspection")
		flags.BoolVar(&strict, "strict", false, "exit 3 if verification fails")
	case "install", "upgrade":
		flags.StringVar(&q.File, "file", "", "trusted release archive")
		fallthrough
	case "prune":
		flags.BoolVar(&q.DryRun, "dry-run", false, "preview without network or writes")
	default:
		return usage()
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || flagPresent(flags, "file") && q.File == "" {
		return usage()
	}
	ctx, cancel := inv.v2CommandContext(210 * time.Second)
	defer cancel()
	result, err := deps.ManageRing(ctx, inv.Paths, q)
	if err != nil {
		return err
	}
	if op == "check" && !offline {
		a.observeRingDeps(ctx, inv, &result)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if inv.JSON {
		err = writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: result})
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "hoopa-ring %s cli=%s ready=%t dry-run=%t\n", op, result.CLIVersion, result.Ready, result.DryRun)
		if d := result.Disk; d != nil {
			fmt.Fprintf(&b, "disk %s %s/%s source=%s verified=%t\n", d.Version, d.OS, d.Arch, d.Source, d.DigestVerified)
		} else {
			fmt.Fprintln(&b, "disk missing or unverified")
		}
		for _, item := range []struct {
			name    string
			runtime deps.RingRuntime
		}{{"daemon", result.Daemon}, {"plugin", result.Plugin}} {
			fmt.Fprint(&b, item.name, " ", item.runtime.State)
			if item.runtime.Version != nil {
				fmt.Fprint(&b, " ", *item.runtime.Version)
			}
			fmt.Fprintln(&b)
		}
		for _, action := range result.Actions {
			fmt.Fprintln(&b, action.Kind, action.Version)
		}
		_, err = io.WriteString(inv.Stdout, b.String())
	}
	if err == nil && strict && !result.Ready {
		return reportedExit(ExitValidation)
	}
	return err
}

func (a App) observeRingDeps(ctx context.Context, inv Invocation, result *deps.RingReport) {
	client, err := a.openReadClient(inv.Paths, true)
	if errors.Is(err, ErrDaemonAbsentOrDead) {
		result.ObserveDaemonAbsent(inv.Paths)
		return
	}
	if err != nil {
		result.Ready = false
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data, err := client.callV2(ctx, http.MethodGet, "/v1/deps/check?tool=hoopa-ring", nil)
	var remote deps.RingReport
	if err != nil || json.Unmarshal(data, &remote) != nil || remote.Operation != "check" ||
		remote.Daemon.Version == nil || *remote.Daemon.Version != remote.CLIVersion {
		result.Ready = false
		return
	}
	result.Observe(remote.Daemon, remote.Plugin)
	result.Ready = result.Ready && remote.Ready && result.Disk != nil && remote.Disk != nil && *result.Disk == *remote.Disk
}
