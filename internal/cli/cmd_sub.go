package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

const (
	subUsage       = "hoopa sub <add|list|show|update|validate|remove> [args...]"
	subAddUsage    = "hoopa sub add <name> (--file <path> | --url-file <path>) [--direct | --route <name>] [--shared true|false|unknown]"
	subUpdateUsage = "hoopa sub update (<name> | --all) [--direct | --route <name>]"
)

func subSynopsis(op string) string {
	switch op {
	case "add":
		return subAddUsage
	case "update":
		return subUpdateUsage
	case "list":
		return "hoopa sub list"
	case "show", "validate", "remove":
		return "hoopa sub " + op + " <name>"
	default:
		return subUsage
	}
}

func (a App) explicitFetcher(paths store.Paths) route.Fetcher {
	openCore := a.OpenCoreLiveness
	if a.LocalCoreLiveness != nil {
		openCore = func(*store.Root) route.LocalCoreLiveness { return a.LocalCoreLiveness }
	}
	if openCore == nil {
		openCore = func(state *store.Root) route.LocalCoreLiveness { return platform.LocalCoreLiveness{State: state} }
	}
	alive := a.TaintAlive
	if alive == nil {
		alive = platform.TaintAlive
	}
	return route.Fetcher{Paths: paths, OpenCoreLiveness: openCore, TaintAlive: alive}
}

type fetchFlags struct {
	direct bool
	route  string
}

func addFetchFlags(flags *flag.FlagSet) *fetchFlags {
	f := &fetchFlags{}
	flags.BoolVar(&f.direct, "direct", false, "fetch without a proxy")
	flags.StringVar(&f.route, "route", "", "fetch via a route")
	return f
}

func (f *fetchFlags) mode(flags *flag.FlagSet, synopsis string) (store.FetchConfig, error) {
	if flagPresent(flags, "route") {
		if flagPresent(flags, "direct") {
			return store.FetchConfig{}, commandUsage("--direct and --route are mutually exclusive", synopsis)
		}
		if f.route == "" {
			return store.FetchConfig{}, commandUsage("--route requires a name", synopsis)
		}
		return store.FetchConfig{Mode: "route", Route: f.route}, nil
	}
	if f.direct {
		return store.FetchConfig{Mode: "direct"}, nil
	}
	return store.FetchConfig{}, nil
}

func flagPresent(flags *flag.FlagSet, name string) bool {
	present := false
	flags.Visit(func(f *flag.Flag) { present = present || f.Name == name })
	return present
}

func (a App) subCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a subscription operation is required", subUsage)
	}
	mgr := sub.Manager{Fetcher: a.explicitFetcher(inv.Paths)}
	op, args := args[0], args[1:]
	switch op {
	case "add":
		return subAdd(inv, mgr, args)
	case "update":
		return subUpdate(inv, mgr, args)
	case "list":
		if len(args) != 0 {
			return commandUsage("sub list takes no arguments", subSynopsis(op))
		}
		list, err := mgr.List()
		if err != nil {
			return opsError(inv, subResultError(sub.Summary{}, err))
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"subscriptions": list})
		}
		if len(list) == 0 {
			_, err = fmt.Fprintln(inv.Stdout, "No subscriptions declared")
			return err
		}
		for _, entry := range list {
			if _, err := fmt.Fprintln(inv.Stdout, subSummaryText(entry)); err != nil {
				return err
			}
		}
		return nil
	case "show", "validate", "remove":
		if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return commandUsage("a single subscription name is required", subSynopsis(op))
		}
		return subNamed(inv, mgr, op, args[0])
	default:
		return commandUsage("unknown subscription operation", subUsage)
	}
}

func subAdd(inv Invocation, mgr sub.Manager, args []string) error {
	if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		return commandUsage("a subscription name is required", subAddUsage)
	}
	flags := commandFlags("sub add")
	file := flags.String("file", "", "local subscription file")
	urlFile := flags.String("url-file", "", "private file containing a subscription URL")
	shared := flags.String("shared", "unknown", "whether the subscription is shared across devices")
	fetch := addFetchFlags(flags)
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid sub add flags or arguments", subAddUsage)
	}
	if flagPresent(flags, "file") == flagPresent(flags, "url-file") || (*file == "" && *urlFile == "") {
		return commandUsage("exactly one of --file or --url-file with a path is required", subAddUsage)
	}
	mode, err := fetch.mode(flags, subAddUsage)
	if err != nil {
		return err
	}
	var opts sub.AddOptions
	switch *shared {
	case "true", "false":
		value := *shared == "true"
		opts.SharedMultiDevice = &value
	case "unknown":
	default:
		return commandUsage("--shared must be true, false, or unknown", subAddUsage)
	}
	path, sourceType := *file, "file"
	if *urlFile != "" {
		path, sourceType = *urlFile, "url_file"
	}
	result, err := mgr.AddWithOptions(context.Background(), args[0], sourceType, path, mode, opts)
	return writeSubResult(inv, result, err, true)
}

func subUpdate(inv Invocation, mgr sub.Manager, args []string) error {
	flags := commandFlags("sub update")
	all := flags.Bool("all", false, "update every subscription")
	fetch := addFetchFlags(flags)
	var name string
	if len(args) != 0 && args[0] != "" && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil || flags.NArg() > 1 || (name != "" && flags.NArg() != 0) {
		return commandUsage("invalid sub update flags or arguments", subUpdateUsage)
	}
	if flags.NArg() == 1 {
		name = flags.Arg(0)
		if name == "" || strings.HasPrefix(name, "-") {
			return commandUsage("invalid subscription name argument", subUpdateUsage)
		}
	}
	if (name != "" && flagPresent(flags, "all")) || (name == "" && !*all) {
		return commandUsage("specify either a subscription name or --all", subUpdateUsage)
	}
	mode, err := fetch.mode(flags, subUpdateUsage)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *all {
		results, err := mgr.UpdateAll(ctx, mode)
		if err != nil {
			return opsError(inv, subResultError(sub.Summary{}, err))
		}
		return writeSubUpdates(inv, results)
	}
	result, err := mgr.Update(ctx, name, mode)
	return writeSubResult(inv, result, err, true)
}

func subNamed(inv Invocation, mgr sub.Manager, op, name string) error {
	switch op {
	case "show":
		view, err := mgr.Show(name)
		if err != nil {
			return opsError(inv, subResultError(sub.Summary{}, err))
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"subscription": view})
		}
		fetch := view.Fetch.Mode
		if view.Fetch.Route != "" && fetch == "route" {
			fetch += " " + view.Fetch.Route
		}
		_, err = fmt.Fprintf(inv.Stdout, "%s\nSource file %q\nFetch mode %s\n", subSummaryText(view.Summary), view.SourcePath, fetch)
		if err != nil {
			return err
		}
		if view.SkippedNodes > 0 {
			if _, err := fmt.Fprintf(inv.Stdout, "Warning: skipped %d built-in non-remote pseudo-node(s)\n", view.SkippedNodes); err != nil {
				return err
			}
		}
		if view.RuleCount > 0 || view.SkippedRules > 0 {
			if _, err := fmt.Fprintf(inv.Stdout, "Inline rules %d available (%d skipped)\n", view.RuleCount, view.SkippedRules); err != nil {
				return err
			}
		}
		for _, node := range view.Nodes {
			if _, err := fmt.Fprintln(inv.Stdout, opsCell(node)); err != nil {
				return err
			}
		}
		return nil
	case "validate":
		result, err := mgr.Validate(name)
		return writeSubResult(inv, result, err, false)
	default:
		if err := mgr.Remove(name); err != nil {
			return opsError(inv, subResultError(sub.Summary{}, err))
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]string{"subscription": name})
		}
		_, err := fmt.Fprintf(inv.Stdout, "Removed subscription %q\n", name)
		return err
	}
}

func subCacheText(s sub.Summary) string {
	if !s.HasValidCache {
		return "no cached subscription is available"
	}
	parts := []string{fmt.Sprintf("%d nodes", s.NodeCount)}
	if s.RuleCount > 0 {
		parts = append(parts, fmt.Sprintf("%d rules", s.RuleCount))
	}
	if s.SkippedNodes > 0 {
		parts = append(parts, fmt.Sprintf("%d pseudo-nodes skipped", s.SkippedNodes))
	}
	parts = append(parts, fmt.Sprintf("cached snapshot age %s", time.Duration(*s.CacheAgeSeconds)*time.Second))
	return strings.Join(parts, ", ")
}

func subSummaryText(s sub.Summary) string {
	text := fmt.Sprintf("%s (%s, %s, %s)", s.Name, s.SourceType, s.LastStatus, subCacheText(s))
	if s.LastValidAt != nil {
		text += ", last valid " + s.LastValidAt.Format(time.RFC3339)
	}
	if s.LastAttemptAt != nil {
		text += ", last attempt " + s.LastAttemptAt.Format(time.RFC3339)
	}
	if s.LastError != "" {
		text += ": " + opsCell(s.LastError)
	}
	return text
}

func subResultError(result sub.Summary, err error) *store.ErrorInfo {
	info := describeError(err)
	info.Message = store.RedactPrivateURLs(info.Message)
	if result.Name != "" {
		info.Message = fmt.Sprintf("subscription %q: %s (%s)", result.Name, info.Message, subCacheText(result))
		if info.Details == nil {
			info.Details = make(map[string]any)
		}
		info.Details["subscription"] = result
	}
	return &info
}

func subRefreshText(result sub.Summary) string {
	text := subSummaryText(result)
	if result.SkippedNodes > 0 {
		text += fmt.Sprintf("\nWarning: skipped %d built-in non-remote pseudo-node(s)", result.SkippedNodes)
	}
	if result.UserinfoError != "" {
		text += "\nQuota metadata warning: " + opsCell(store.RedactPrivateURLs(result.UserinfoError))
		if result.Userinfo == nil {
			text += " (prior valid baseline preserved if present)"
		}
	}
	return text
}

func writeSubResult(inv Invocation, result sub.Summary, err error, refresh bool) error {
	if err != nil {
		return opsError(inv, subResultError(result, err))
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"subscription": result})
	}
	printText := subSummaryText
	if refresh {
		printText = subRefreshText
	}
	_, err = fmt.Fprintln(inv.Stdout, printText(result))
	return err
}

func writeSubUpdates(inv Invocation, results []sub.RefreshResult) error {
	type record struct {
		sub.Summary
		OK    bool             `json:"ok"`
		Error *store.ErrorInfo `json:"error,omitempty"`
	}
	records := make([]record, 0, len(results))
	failed := 0
	for _, result := range results {
		entry := record{Summary: result.Summary, OK: result.Err == nil}
		if result.Err != nil {
			failed++
			// The result already contains the subscription fields.
			entry.Error = subResultError(sub.Summary{}, result.Err)
		}
		records = append(records, entry)
		if !inv.JSON {
			if entry.Error != nil {
				_, err := fmt.Fprintln(inv.Stdout, opsCell(subResultError(result.Summary, result.Err).Message))
				if err != nil {
					return err
				}
			} else if _, err := fmt.Fprintln(inv.Stdout, subRefreshText(result.Summary)); err != nil {
				return err
			}
		}
	}
	data := map[string]any{"subscriptions": records}
	if failed != 0 {
		return &store.ErrorInfo{
			Code: "subscription_refresh_failed", ExitCode: ExitRuntime, Details: data,
			Message: fmt.Sprintf("%d of %d subscriptions failed to refresh", failed, len(results)),
		}
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	if len(results) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No subscriptions declared")
		return err
	}
	return nil
}
