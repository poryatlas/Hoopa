package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const (
	policyUsage       = "hoopa policy <whitelist|blacklist|gfwlist|override> <operation> [args...]"
	policyTypes       = "domain|domain_suffix|domain_keyword|ip_cidr|ip_cidr6|geoip|geosite"
	gfwListUpdateHelp = "hoopa policy gfwlist update [--file <path> | --url <url>] [--direct | --route <name>]"
)

func policySynopsis(group, op string) string {
	prefix := "hoopa policy " + group + " "
	switch group {
	case "whitelist", "blacklist":
		switch op {
		case "add", "remove":
			return prefix + op + " --type <" + policyTypes + "> <value>"
		case "list":
			return prefix + op
		default:
			return prefix + "<add|remove|list> [args...]"
		}
	case "gfwlist":
		switch op {
		case "update":
			return gfwListUpdateHelp
		case "enable", "disable", "status":
			return prefix + op
		default:
			return prefix + "<enable|disable|status|update> [args...]"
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
	if len(args) == 1 {
		return commandUsage("a policy operation is required", policySynopsis(group, ""))
	}
	mgr := policy.Manager{Fetcher: a.explicitFetcher(inv.Paths)}
	op, args := args[1], args[2:]
	switch group {
	case "whitelist", "blacklist":
		return policyRules(inv, mgr, group, op, args)
	case "gfwlist":
		return policyGFWList(inv, mgr, op, args)
	case "override":
		return policyOverride(inv, mgr, op, args)
	default:
		return commandUsage("unknown policy group", policyUsage)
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
	if op != "update" && len(args) != 0 {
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
		fetch := addFetchFlags(flags)
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
			return commandUsage("invalid GFWList update flags or arguments", synopsis)
		}
		hasFile, hasURL := flagPresent(flags, "file"), flagPresent(flags, "url")
		if hasFile && hasURL {
			return commandUsage("--file and --url are mutually exclusive", synopsis)
		}
		if (hasFile && *file == "") || (hasURL && *url == "") {
			return commandUsage("--file and --url require a value", synopsis)
		}
		mode, err := fetch.mode(flags, synopsis)
		if err != nil {
			return err
		}
		status, err := mgr.UpdateGFWList(context.Background(), *file, *url, mode)
		return writeGFWListStatus(inv, status, err)
	default:
		return commandUsage("unknown GFWList operation", synopsis)
	}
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
		_, err := fmt.Fprintf(inv.Stdout, "GFWList %s, no valid cache\n", state)
		return err
	}
	last := ""
	if status.FetchedAt != nil {
		last = ", fetched " + status.FetchedAt.Format(time.RFC3339)
	}
	_, err = fmt.Fprintf(inv.Stdout, "GFWList %s, %d cached domains, %d skipped lines%s\n",
		state, status.DomainCount, status.SkippedLines, last)
	return err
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
