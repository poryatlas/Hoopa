package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/store"
)

func policyRuleSetSynopsis(op string) string {
	switch op {
	case "add":
		return "hoopa policy ruleset add <name> --behavior <domain|ipcidr|classical> [--format <text|yaml|mrs>] (--url <url> | --file <path> | --url-file <path>) [--direct | --route <name>] [--refresh-enable | --refresh-disable] [--refresh-interval <sec>] [--auto-apply <true|false>] [--no-fetch]"
	case "update":
		return "hoopa policy ruleset update <name> [--behavior <domain|ipcidr|classical>] [--format <text|yaml|mrs>] [--url <url> | --file <path> | --url-file <path>] [--direct | --route <name>] [--refresh-enable | --refresh-disable] [--refresh-interval <sec>] [--auto-apply <true|false>] [--no-fetch]"
	case "remove":
		return "hoopa policy ruleset remove <name>"
	case "list":
		return "hoopa policy ruleset list"
	case "show":
		return "hoopa policy ruleset show <name>"
	case "refresh":
		return "hoopa policy ruleset refresh [<name> | --all] [--direct | --route <name>]"
	default:
		return "hoopa policy ruleset <add|update|remove|list|show|refresh> [args...]"
	}
}

func policyRuleSets(inv Invocation, mgr policy.Manager, op string, args []string) error {
	usage := policyRuleSetSynopsis(op)
	switch op {
	case "list":
		if len(args) != 0 {
			return commandUsage("policy ruleset list takes no arguments", usage)
		}
		views, err := mgr.ListRuleSets()
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"rulesets": views})
		}
		if len(views) == 0 {
			_, err = fmt.Fprintln(inv.Stdout, "No rulesets configured")
			return err
		}
		tw := opsTable(inv.Stdout)
		fmt.Fprintln(tw, "NAME\tBEHAVIOR\tFORMAT\tSTATUS\tRULES\tSKIPPED\tREFRESH")
		for _, v := range views {
			rulesCell := strconv.Itoa(v.Cache.RuleCount)
			if v.Config.Format == "mrs" {
				if v.Cache.HasValidCache {
					rulesCell = fmt.Sprintf("%d B", v.Cache.ByteSize)
				} else {
					rulesCell = "-"
				}
			}
			refreshCell := "off"
			if v.Refresh.Enabled {
				refreshCell = fmt.Sprintf("every %ds", v.Refresh.IntervalSec)
				if v.Refresh.AutoApply {
					refreshCell += "+apply"
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
				opsCell(v.Config.Name), v.Config.Behavior, v.Config.Format,
				v.Cache.LastStatus, rulesCell, v.Cache.SkippedRules, refreshCell)
		}
		return tw.Flush()

	case "show":
		if len(args) != 1 || strings.HasPrefix(args[0], "-") {
			return commandUsage("policy ruleset show requires a ruleset name", usage)
		}
		view, err := mgr.GetRuleSet(args[0])
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, view)
		}
		fmt.Fprintf(inv.Stdout, "Name: %s\nBehavior: %s\nFormat: %s\nFetch: %s\nStatus: %s\nValid cache: %t\n",
			opsCell(view.Config.Name), view.Config.Behavior, view.Config.Format,
			formatFetchMode(view.Config.Fetch), view.Cache.LastStatus, view.Cache.HasValidCache)
		if view.Config.Format == "mrs" {
			fmt.Fprintf(inv.Stdout, "Size: %d bytes\n", view.Cache.ByteSize)
		} else {
			fmt.Fprintf(inv.Stdout, "Rules: %d (skipped: %d)\n", view.Cache.RuleCount, view.Cache.SkippedRules)
		}
		if view.Cache.LastValidSHA256 != "" {
			fmt.Fprintf(inv.Stdout, "SHA256: %s\n", view.Cache.LastValidSHA256)
		}
		if view.Cache.LastValidAt != nil {
			fmt.Fprintf(inv.Stdout, "Last valid: %s\n", view.Cache.LastValidAt.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(inv.Stdout, "Scheduled refresh: enabled=%t interval=%ds auto_apply=%t\n",
			view.Refresh.Enabled, view.Refresh.IntervalSec, view.Refresh.AutoApply)
		if view.Cache.LastError != "" {
			fmt.Fprintf(inv.Stdout, "Last error: %s\n", opsCell(view.Cache.LastError))
		}
		return nil

	case "remove":
		if len(args) != 1 || strings.HasPrefix(args[0], "-") {
			return commandUsage("policy ruleset remove requires a ruleset name", usage)
		}
		if err := mgr.RemoveRuleSet(args[0]); err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"removed": args[0]})
		}
		_, err := fmt.Fprintf(inv.Stdout, "Removed ruleset %s\n", opsCell(args[0]))
		return err

	case "add", "update":
		if len(args) < 1 || strings.HasPrefix(args[0], "-") {
			return commandUsage("policy ruleset "+op+" requires a ruleset name", usage)
		}
		name := args[0]
		flags := commandFlags("policy ruleset " + op)
		behavior := flags.String("behavior", "", "ruleset behavior (domain|ipcidr|classical)")
		format := flags.String("format", "", "ruleset format (text|yaml|mrs)")
		srcURL := flags.String("url", "", "ruleset source URL")
		srcFile := flags.String("file", "", "ruleset local file path")
		urlFile := flags.String("url-file", "", "ruleset private URL file path")
		direct := flags.Bool("direct", false, "fetch directly")
		routeName := flags.String("route", "", "fetch through a declared route")
		refreshEnable := flags.Bool("refresh-enable", false, "enable scheduled refresh")
		refreshDisable := flags.Bool("refresh-disable", false, "disable scheduled refresh")
		refreshInterval := flags.Int("refresh-interval", 0, "scheduled refresh interval seconds")
		autoApply := flags.String("auto-apply", "", "auto-apply on digest change (true|false)")
		noFetch := flags.Bool("no-fetch", false, "save declaration without fetching now")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return commandUsage("invalid policy ruleset "+op+" arguments", usage)
		}
		if *direct && *routeName != "" {
			return commandUsage("specify at most one of --direct or --route", usage)
		}
		if *refreshEnable && *refreshDisable {
			return commandUsage("specify at most one of --refresh-enable or --refresh-disable", usage)
		}
		sourceCount := 0
		if *srcURL != "" {
			sourceCount++
		}
		if *srcFile != "" {
			sourceCount++
		}
		if *urlFile != "" {
			sourceCount++
		}
		if sourceCount > 1 {
			return commandUsage("specify at most one of --url, --file, or --url-file", usage)
		}
		var enabledPtr *bool
		if *refreshEnable {
			v := true
			enabledPtr = &v
		} else if *refreshDisable {
			v := false
			enabledPtr = &v
		}
		var intervalPtr *int
		if *refreshInterval != 0 {
			v := *refreshInterval
			intervalPtr = &v
		}
		var autoApplyPtr *bool
		if *autoApply != "" {
			parsed, err := strconv.ParseBool(*autoApply)
			if err != nil {
				return commandUsage("--auto-apply must be true or false", usage)
			}
			autoApplyPtr = &parsed
		}
		var fetchCfg store.FetchConfig
		setFetch := false
		if *direct {
			fetchCfg = store.FetchConfig{Mode: "direct"}
			setFetch = true
		} else if *routeName != "" {
			fetchCfg = store.FetchConfig{Mode: "route", Route: *routeName}
			setFetch = true
		}

		ctx, cancel := commandContext(90 * time.Second)
		defer cancel()
		if op == "add" {
			if *behavior == "" || sourceCount != 1 {
				return commandUsage("policy ruleset add requires --behavior and one of --url, --file, or --url-file", usage)
			}
			cfg := policy.RuleSetConfig{
				Name:       name,
				Behavior:   *behavior,
				Format:     *format,
				SourceURL:  *srcURL,
				SourceFile: *srcFile,
				URLFile:    *urlFile,
				Fetch:      fetchCfg,
			}
			if enabledPtr != nil || intervalPtr != nil || autoApplyPtr != nil {
				cfg.Refresh = &policy.GFWListRefreshConfig{
					Enabled:     enabledPtr,
					IntervalSec: intervalPtr,
					AutoApply:   autoApplyPtr,
				}
			}
			view, err := mgr.AddRuleSet(ctx, cfg, !*noFetch)
			if err != nil {
				return err
			}
			if inv.JSON {
				return WriteSuccess(inv.Stdout, view)
			}
			if view.Config.Format == "mrs" && view.Refresh.AutoApply {
				fmt.Fprintln(inv.Stdout, "Note: binary .mrs ruleset updates require restarting Mihomo when applied.")
			}
			_, err = fmt.Fprintf(inv.Stdout, "Added ruleset %s (%s/%s, status=%s)\n",
				opsCell(view.Config.Name), view.Config.Behavior, view.Config.Format, view.Cache.LastStatus)
			return err
		}

		view, err := mgr.UpdateRuleSet(ctx, name, policy.RuleSetUpdateOptions{
			Behavior:    *behavior,
			Format:      *format,
			SetSource:   sourceCount == 1,
			SourceURL:   *srcURL,
			SourceFile:  *srcFile,
			URLFile:     *urlFile,
			SetFetch:    setFetch,
			Fetch:       fetchCfg,
			Enabled:     enabledPtr,
			IntervalSec: intervalPtr,
			AutoApply:   autoApplyPtr,
		}, sourceCount == 1 && !*noFetch)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, view)
		}
		if view.Config.Format == "mrs" && view.Refresh.AutoApply {
			fmt.Fprintln(inv.Stdout, "Note: binary .mrs ruleset updates require restarting Mihomo when applied.")
		}
		_, err = fmt.Fprintf(inv.Stdout, "Updated ruleset %s (%s/%s, status=%s)\n",
			opsCell(view.Config.Name), view.Config.Behavior, view.Config.Format, view.Cache.LastStatus)
		return err

	case "refresh":
		flags := commandFlags("policy ruleset refresh")
		all := flags.Bool("all", false, "refresh all declared rulesets")
		direct := flags.Bool("direct", false, "fetch directly")
		routeName := flags.String("route", "", "fetch through a declared route")
		if err := flags.Parse(args); err != nil {
			return commandUsage("invalid policy ruleset refresh arguments", usage)
		}
		if *direct && *routeName != "" {
			return commandUsage("specify at most one of --direct or --route", usage)
		}
		var fetchOverride store.FetchConfig
		if *direct {
			fetchOverride = store.FetchConfig{Mode: "direct"}
		} else if *routeName != "" {
			fetchOverride = store.FetchConfig{Mode: "route", Route: *routeName}
		}
		ctx, cancel := commandContext(120 * time.Second)
		defer cancel()
		if *all {
			if flags.NArg() != 0 {
				return commandUsage("--all does not accept a ruleset name", usage)
			}
			views, err := mgr.ListRuleSets()
			if err != nil {
				return err
			}
			results := make([]policy.RuleSetRefreshResult, 0, len(views))
			var firstErr error
			for _, v := range views {
				res, err := mgr.RefreshRuleSet(ctx, v.Config.Name, fetchOverride)
				if err != nil && firstErr == nil {
					firstErr = err
				}
				results = append(results, res)
			}
			if inv.JSON {
				if firstErr != nil {
					return firstErr
				}
				return WriteSuccess(inv.Stdout, map[string]any{"results": results})
			}
			for _, res := range results {
				fmt.Fprintf(inv.Stdout, "%s: status=%s changed=%t\n", opsCell(res.Name), res.Status, res.Changed)
			}
			return firstErr
		}
		if flags.NArg() != 1 {
			return commandUsage("policy ruleset refresh requires <name> or --all", usage)
		}
		res, err := mgr.RefreshRuleSet(ctx, flags.Arg(0), fetchOverride)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, res)
		}
		if res.Cache.Format == "mrs" {
			_, err = fmt.Fprintf(inv.Stdout, "Refreshed ruleset %s (mrs, %d bytes, changed=%t)\n",
				opsCell(res.Name), res.Cache.ByteSize, res.Changed)
			return err
		}
		_, err = fmt.Fprintf(inv.Stdout, "Refreshed ruleset %s (%d rules, %d skipped, changed=%t)\n",
			opsCell(res.Name), res.Cache.RuleCount, res.Cache.SkippedRules, res.Changed)
		return err

	default:
		return commandUsage("unknown policy ruleset operation", usage)
	}
}

func formatFetchMode(f store.FetchConfig) string {
	if f.Mode == "route" && f.Route != "" {
		return "route:" + f.Route
	}
	return "direct"
}
