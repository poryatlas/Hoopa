package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const (
	policyUsage        = "hoopa policy <whitelist|blacklist|reject|rule|ruleset|gfwlist|override|test> <operation> [args...]"
	policyTypes        = "domain|domain_suffix|domain_keyword|ip_cidr|ip_cidr6|geoip|geosite"
	policyRuleTypes    = "domain|domain_suffix|domain_keyword|ip_cidr|ip_cidr6|geoip|geosite|whitelist|reject|blacklist|gfwlist|ruleset"
	policyTestUsage    = "hoopa policy test <host-or-ip> [--route <name>] [--json]"
	gfwListUpdateHelp  = "hoopa policy gfwlist update [--file <path> | --url <url> | --url-file <path>] [--direct | --route <name>]"
	gfwListRefreshHelp = "hoopa policy gfwlist refresh [--enable | --disable] [--interval <sec>] [--auto-apply <true|false>] [--url-file <path> | --url <url> | --file <path>] [--direct | --route <name>]"
)

func policySynopsis(group, op string) string {
	prefix := "hoopa policy " + group + " "
	switch group {
	case "whitelist", "blacklist", "reject":
		switch op {
		case "add", "remove":
			return prefix + op + " --type <" + policyTypes + "> <value>"
		case "list":
			return prefix + op
		default:
			return prefix + "<add|remove|list> [args...]"
		}
	case "rule":
		switch op {
		case "add":
			return "hoopa policy rule add --type <" + policyRuleTypes + "> [value] --target <DIRECT|REJECT|PROXY|pool> [--at <index>]"
		case "remove":
			return "hoopa policy rule remove <index>"
		case "move":
			return "hoopa policy rule move <from> <to>"
		case "list":
			return "hoopa policy rule list"
		default:
			return "hoopa policy rule <add|remove|move|list> [args...]"
		}
	case "ruleset":
		return policyRuleSetSynopsis(op)
	case "test":
		return policyTestUsage
	case "gfwlist":
		switch op {
		case "update":
			return gfwListUpdateHelp
		case "refresh":
			return gfwListRefreshHelp
		case "enable", "disable", "status":
			return prefix + op
		default:
			return prefix + "<enable|disable|status|update|refresh> [args...]"
		}
	case "override":
		switch op {
		case "set":
			return prefix + "set --file <path>"
		case "validate":
			return prefix + "validate [--file <path>]"
		case "show", "clear":
			return prefix + op
		default:
			return prefix + "<show|validate|set|clear> [args...]"
		}
	default:
		return policyUsage
	}
}

func (a App) policyCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a policy group is required", policyUsage)
	}
	group := args[0]
	if group == "test" {
		return policyTest(inv, args[1:])
	}
	if len(args) == 1 {
		return commandUsage("a policy operation is required", policySynopsis(group, ""))
	}
	mgr := policy.Manager{Fetcher: a.explicitFetcher(inv.Paths)}
	op, args := args[1], args[2:]
	switch group {
	case "whitelist", "blacklist", "reject":
		return policyRules(inv, mgr, group, op, args)
	case "rule":
		return policyOrderedRules(inv, mgr, op, args)
	case "ruleset":
		return policyRuleSets(inv, mgr, op, args)
	case "gfwlist":
		return policyGFWList(inv, mgr, op, args)
	case "override":
		return policyOverride(inv, mgr, op, args)
	default:
		return commandUsage("unknown policy group", policyUsage)
	}
}

func policyTest(inv Invocation, args []string) error {
	var routeName, target string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--route":
			if i+1 >= len(args) || args[i+1] == "" {
				return commandUsage("--route requires a route name", policyTestUsage)
			}
			i++
			routeName = args[i]
		case strings.HasPrefix(arg, "--route="):
			routeName = strings.TrimPrefix(arg, "--route=")
			if routeName == "" {
				return commandUsage("--route requires a route name", policyTestUsage)
			}
		case strings.HasPrefix(arg, "-"):
			return commandUsage("invalid policy test flag", policyTestUsage)
		default:
			if target != "" {
				return commandUsage("policy test accepts a single host or IP", policyTestUsage)
			}
			target = arg
		}
	}
	if target == "" {
		return commandUsage("a host or IP target is required", policyTestUsage)
	}
	if routeName != "" {
		if err := store.ValidateRouteName(routeName); err != nil {
			return err
		}
	}
	result, err := compiler.EvaluatePolicy(inv.Paths, routeName, target)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, result)
	}
	mode := ""
	if result.RuleMode != "" {
		mode = " (" + result.RuleMode + ")"
	}
	_, err = fmt.Fprintf(inv.Stdout, "%s on route %s%s -> %s [%s: %s]\n",
		opsCell(result.Input), opsCell(result.Route), mode, opsCell(result.Target), opsCell(result.Source), opsCell(result.Rule))
	if err == nil && len(result.UninspectedRuleSets) > 0 {
		_, err = fmt.Fprintf(inv.Stdout, "Note: binary .mrs ruleset(s) evaluated earlier could not be inspected offline: %s\n",
			opsCell(strings.Join(result.UninspectedRuleSets, ", ")))
	}
	return err
}

func policyOrderedRules(inv Invocation, mgr policy.Manager, op string, args []string) error {
	usage := policySynopsis("rule", op)
	switch op {
	case "list":
		if len(args) != 0 {
			return commandUsage("policy rule list takes no arguments", usage)
		}
		rules, err := mgr.ListOrderedRules()
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"rules": rules})
		}
		if len(rules) == 0 {
			_, err = fmt.Fprintln(inv.Stdout, "No ordered routing rules configured")
			return err
		}
		tw := opsTable(inv.Stdout)
		fmt.Fprintln(tw, "#\tTYPE\tVALUE\tTARGET")
		for i, r := range rules {
			val := r.Value
			if val == "" {
				val = "-"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", i+1, r.Type, opsCell(val), opsCell(r.Target))
		}
		return tw.Flush()
	case "add":
		var ruleType, target, value string
		var at int
		for i := 0; i < len(args); i++ {
			arg := args[i]
			switch {
			case arg == "--type":
				if i+1 >= len(args) {
					return commandUsage("--type requires a value", usage)
				}
				i++
				ruleType = args[i]
			case strings.HasPrefix(arg, "--type="):
				ruleType = strings.TrimPrefix(arg, "--type=")
			case arg == "--target":
				if i+1 >= len(args) {
					return commandUsage("--target requires a value", usage)
				}
				i++
				target = args[i]
			case strings.HasPrefix(arg, "--target="):
				target = strings.TrimPrefix(arg, "--target=")
			case arg == "--at":
				if i+1 >= len(args) {
					return commandUsage("--at requires an integer", usage)
				}
				i++
				n, err := strconv.Atoi(args[i])
				if err != nil || n < 1 {
					return commandUsage("--at must be a positive integer", usage)
				}
				at = n
			case strings.HasPrefix(arg, "--at="):
				n, err := strconv.Atoi(strings.TrimPrefix(arg, "--at="))
				if err != nil || n < 1 {
					return commandUsage("--at must be a positive integer", usage)
				}
				at = n
			case strings.HasPrefix(arg, "-"):
				return commandUsage("invalid policy rule add flag", usage)
			default:
				if value != "" {
					return commandUsage("policy rule add accepts at most one value", usage)
				}
				value = arg
			}
		}
		if ruleType == "" || target == "" {
			return commandUsage("--type and --target are required", usage)
		}
		rules, err := mgr.AddOrderedRule(policy.PolicyRule{Type: ruleType, Value: value, Target: target}, at)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"rules": rules})
		}
		_, err = fmt.Fprintf(inv.Stdout, "Ordered routing rules now have %d entries\n", len(rules))
		return err
	case "remove":
		if len(args) != 1 {
			return commandUsage("policy rule remove requires a 1-based index", usage)
		}
		idx, err := strconv.Atoi(args[0])
		if err != nil || idx < 1 {
			return commandUsage("policy rule remove index must be a positive integer", usage)
		}
		removed, rules, err := mgr.RemoveOrderedRule(idx)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"removed": removed, "rules": rules})
		}
		_, err = fmt.Fprintf(inv.Stdout, "Removed rule #%d (%s -> %s)\n", idx, removed.Type, opsCell(removed.Target))
		return err
	case "move":
		if len(args) != 2 {
			return commandUsage("policy rule move requires <from> <to>", usage)
		}
		from, err1 := strconv.Atoi(args[0])
		to, err2 := strconv.Atoi(args[1])
		if err1 != nil || err2 != nil || from < 1 || to < 1 {
			return commandUsage("policy rule move indices must be positive integers", usage)
		}
		rules, err := mgr.MoveOrderedRule(from, to)
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"rules": rules})
		}
		_, err = fmt.Fprintf(inv.Stdout, "Moved rule #%d to #%d\n", from, to)
		return err
	default:
		return commandUsage("unknown policy rule operation", policySynopsis("rule", ""))
	}
}

func policyRules(inv Invocation, mgr policy.Manager, group, op string, args []string) error {
	synopsis := policySynopsis(group, op)
	var rules []policy.Rule
	var err error
	switch op {
	case "list":
		if len(args) != 0 {
			return commandUsage("policy list takes no arguments", synopsis)
		}
		rules, err = mgr.ListRules(group)
	case "add", "remove":
		flags := commandFlags("policy " + group + " " + op)
		typ := flags.String("type", "", "rule type")
		if err := flags.Parse(args); err != nil || flags.NArg() != 1 || *typ == "" || flags.Arg(0) == "" {
			return commandUsage("--type and a single rule value are required", synopsis)
		}
		rules, err = mgr.EditRule(group, policy.Rule{Type: *typ, Value: flags.Arg(0)}, op == "add")
	default:
		return commandUsage("unknown policy rule operation", synopsis)
	}
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"list": group, "rules": rules})
	}
	if len(rules) == 0 {
		_, err := fmt.Fprintf(inv.Stdout, "No %s rules\n", group)
		return err
	}
	for _, rule := range rules {
		if _, err := fmt.Fprintf(inv.Stdout, "%s\t%s\n", rule.Type, rule.Value); err != nil {
			return err
		}
	}
	return nil
}

func policyGFWList(inv Invocation, mgr policy.Manager, op string, args []string) error {
	synopsis := policySynopsis("gfwlist", op)
	if op != "update" && op != "refresh" && len(args) != 0 {
		return commandUsage("unexpected GFWList arguments", synopsis)
	}
	switch op {
	case "enable", "disable":
		enabled := op == "enable"
		if err := mgr.SetGFWListEnabled(enabled); err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]bool{"enabled": enabled})
		}
		_, err := fmt.Fprintf(inv.Stdout, "GFWList %sd\n", op)
		return err
	case "status":
		status, err := mgr.GFWListStatus()
		return writeGFWListStatus(inv, status, err)
	case "update":
		flags := commandFlags("policy gfwlist update")
		file := flags.String("file", "", "local GFWList text")
		url := flags.String("url", "", "remote GFWList URL")
		urlFile := flags.String("url-file", "", "private 0600 file containing a GFWList URL")
		fetch := addFetchFlags(flags)
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
			return commandUsage("invalid GFWList update flags or arguments", synopsis)
		}
		hasFile, hasURL, hasURLFile := flagPresent(flags, "file"), flagPresent(flags, "url"), flagPresent(flags, "url-file")
		sourceFlags := 0
		if hasFile {
			sourceFlags++
		}
		if hasURL {
			sourceFlags++
		}
		if hasURLFile {
			sourceFlags++
		}
		if sourceFlags > 1 {
			return commandUsage("--file, --url, and --url-file are mutually exclusive", synopsis)
		}
		if (hasFile && *file == "") || (hasURL && *url == "") || (hasURLFile && *urlFile == "") {
			return commandUsage("--file, --url, and --url-file require a value", synopsis)
		}
		mode, err := fetch.mode(flags, synopsis)
		if err != nil {
			return err
		}
		status, err := mgr.UpdateGFWListWithOptions(context.Background(), policy.GFWListUpdateOptions{
			File:    *file,
			URL:     *url,
			URLFile: *urlFile,
			Fetch:   mode,
		})
		return writeGFWListStatus(inv, status, err)
	case "refresh":
		return policyGFWListRefresh(inv, mgr, args, synopsis)
	default:
		return commandUsage("unknown GFWList operation", synopsis)
	}
}

func policyGFWListRefresh(inv Invocation, mgr policy.Manager, args []string, synopsis string) error {
	if len(args) == 0 {
		view, err := mgr.GetGFWListRefresh()
		return writeGFWListRefresh(inv, view, err)
	}
	flags := commandFlags("policy gfwlist refresh")
	enable := flags.Bool("enable", false, "enable scheduled GFWList refresh")
	disable := flags.Bool("disable", false, "disable scheduled GFWList refresh")
	interval := flags.String("interval", "", "refresh interval in seconds (300..604800)")
	autoApply := flags.String("auto-apply", "", "automatically apply when GFWList changes (true|false)")
	file := flags.String("file", "", "local GFWList source file")
	url := flags.String("url", "", "remote GFWList source URL")
	urlFile := flags.String("url-file", "", "private 0600 file containing a GFWList URL")
	fetch := addFetchFlags(flags)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid GFWList refresh flags or arguments", synopsis)
	}
	hasEnable, hasDisable := flagPresent(flags, "enable"), flagPresent(flags, "disable")
	if hasEnable && hasDisable {
		return commandUsage("--enable and --disable are mutually exclusive", synopsis)
	}
	hasFile, hasURL, hasURLFile := flagPresent(flags, "file"), flagPresent(flags, "url"), flagPresent(flags, "url-file")
	sourceFlags := 0
	if hasFile {
		sourceFlags++
	}
	if hasURL {
		sourceFlags++
	}
	if hasURLFile {
		sourceFlags++
	}
	if sourceFlags > 1 {
		return commandUsage("--file, --url, and --url-file are mutually exclusive", synopsis)
	}
	if (hasFile && *file == "") || (hasURL && *url == "") || (hasURLFile && *urlFile == "") {
		return commandUsage("--file, --url, and --url-file require a value", synopsis)
	}
	mode, err := fetch.mode(flags, synopsis)
	if err != nil {
		return err
	}
	var update policy.GFWListRefreshUpdate
	if hasEnable && *enable {
		v := true
		update.Enabled = &v
	} else if hasDisable && *disable {
		v := false
		update.Enabled = &v
	}
	if flagPresent(flags, "interval") {
		n, err := strconv.Atoi(*interval)
		if err != nil {
			return commandUsage("--interval must be an integer between 300 and 604800", synopsis)
		}
		update.IntervalSec = &n
	}
	if flagPresent(flags, "auto-apply") {
		v, err := strconv.ParseBool(*autoApply)
		if err != nil {
			return commandUsage("--auto-apply must be true or false", synopsis)
		}
		update.AutoApply = &v
	}
	if sourceFlags == 1 {
		update.SetSource = true
		update.SourceFile, update.SourceURL, update.URLFile = *file, *url, *urlFile
	}
	if mode.Mode != "" {
		update.SetFetch = true
		update.Fetch = mode
	}
	view, err := mgr.SetGFWListRefresh(update)
	return writeGFWListRefresh(inv, view, err)
}

func writeGFWListRefresh(inv Invocation, view policy.GFWListRefreshView, err error) error {
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, view)
	}
	state := "disabled"
	if view.Enabled {
		state = "enabled"
	}
	source := "none"
	if view.SourceType != "" {
		source = view.SourceType + " " + opsCell(view.SourcePath)
	}
	fetch := view.Fetch.Mode
	if fetch == "route" && view.Fetch.Route != "" {
		fetch += " " + view.Fetch.Route
	}
	_, err = fmt.Fprintf(inv.Stdout, "GFWList refresh %s (interval %ds, auto_apply %t, source %s, fetch %s)\n",
		state, view.IntervalSec, view.AutoApply, source, fetch)
	return err
}

func writeGFWListStatus(inv Invocation, status policy.GFWListStatus, err error) error {
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, status)
	}
	state := "disabled"
	if status.Enabled {
		state = "enabled"
	}
	if !status.HasValidCache {
		if _, err := fmt.Fprintf(inv.Stdout, "GFWList %s, no valid cache\n", state); err != nil {
			return err
		}
	} else {
		last := ""
		if status.FetchedAt != nil {
			last = ", fetched " + status.FetchedAt.Format(time.RFC3339)
		}
		direct := ""
		if status.DirectDomainCount > 0 {
			direct = fmt.Sprintf(", %d direct exceptions", status.DirectDomainCount)
		}
		if _, err := fmt.Fprintf(inv.Stdout, "GFWList %s, %d cached domains%s, %d skipped lines%s\n",
			state, status.DomainCount, direct, status.SkippedLines, last); err != nil {
			return err
		}
	}
	if status.Refresh != nil {
		rState := "disabled"
		if status.Refresh.Enabled {
			rState = "enabled"
		}
		if _, err := fmt.Fprintf(inv.Stdout, "Scheduled refresh %s (interval %ds, auto_apply %t)\n",
			rState, status.Refresh.IntervalSec, status.Refresh.AutoApply); err != nil {
			return err
		}
	}
	return nil
}

func policyOverride(inv Invocation, mgr policy.Manager, op string, args []string) error {
	synopsis := policySynopsis("override", op)
	var override policy.Override
	var err error
	switch op {
	case "show", "clear":
		if len(args) != 0 {
			return commandUsage("unexpected override arguments", synopsis)
		}
		if op == "show" {
			override, err = mgr.Override("")
		} else {
			err = mgr.ClearOverride()
		}
	case "validate", "set":
		flags := commandFlags("policy override " + op)
		file := flags.String("file", "", "local override YAML to validate")
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
			(*file == "" && (op == "set" || flagPresent(flags, "file"))) {
			return commandUsage("invalid override flags or missing file path", synopsis)
		}
		if op == "validate" {
			override, err = mgr.Override(*file)
		} else {
			override, err = mgr.SetOverride(*file)
		}
	default:
		return commandUsage("unknown override operation", synopsis)
	}
	if err != nil {
		return err
	}
	if inv.JSON {
		for key, value := range override {
			if s, ok := value.(string); ok {
				override[key] = store.RedactPrivateURLs(s)
			}
		}
		return WriteSuccess(inv.Stdout, map[string]any{"override": override})
	}
	switch op {
	case "validate":
		_, err := fmt.Fprintln(inv.Stdout, "Override is valid")
		return err
	case "set":
		_, err := fmt.Fprintln(inv.Stdout, "Saved override.yaml")
		return err
	case "clear":
		_, err := fmt.Fprintln(inv.Stdout, "Cleared override.yaml")
		return err
	}
	if override == nil {
		_, err := fmt.Fprintln(inv.Stdout, "No override configured")
		return err
	}
	data, err := yaml.Marshal(override)
	if err != nil {
		return err
	}
	_, err = io.WriteString(inv.Stdout, store.RedactPrivateURLs(strings.TrimRight(string(data), "\n"))+"\n")
	return err
}
