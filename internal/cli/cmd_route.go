package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

const (
	routeUsage        = "hoopa route <add|set|update|remove|list|show|default> [args...]"
	routeSetUsage     = "hoopa route set <name> --ring auto|off [--ring-domain NAME]... [--clear-ring-domains]"
	routeAddUsage     = "hoopa route add <name> --type <external|rule-routed|pinned> [flags]"
	routeDefaultUsage = "hoopa route default [set <name> | clear | show]"
)

func commandUsage(message, synopsis string) *store.ErrorInfo {
	return &store.ErrorInfo{
		Code: "invalid_request", Message: message, ExitCode: ExitUsage,
		Details: map[string]any{"usage": "Usage: " + synopsis},
	}
}

func commandFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func routeCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a route operation is required", routeUsage)
	}
	op, args := args[0], args[1:]
	switch op {
	case "default":
		return routeDefault(inv, args)
	case "list":
		if len(args) != 0 {
			return commandUsage("route list takes no arguments", "hoopa route list")
		}
	case "show", "remove":
		if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return commandUsage("a single route name is required", "hoopa route "+op+" <name>")
		}
	case "add", "update", "set":
		if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return commandUsage("a route name is required", "hoopa route "+op+" <name> [flags]")
		}
	default:
		return commandUsage("unknown route operation", routeUsage)
	}

	lock, cfg, file, err := loadRouteView(inv.Paths, op != "list" && op != "show")
	if err != nil {
		return err
	}
	defer lock.Close()
	if op == "list" {
		return listRoutes(inv, lock, file.Routes)
	}

	name := args[0]
	index := routeIndex(file.Routes, name)
	if op != "add" && index < 0 {
		return &route.UnavailableError{Route: name, Code: "route_not_found"}
	}

	switch op {
	case "show":
		return showRoute(inv, lock, file.Routes[index])
	case "remove":
		copy(file.Routes[index:], file.Routes[index+1:])
		clear(file.Routes[len(file.Routes)-1:])
		file.Routes = file.Routes[:len(file.Routes)-1]
		clearedDefault := cfg.DefaultRoute == name
		retireLock, err := inv.Paths.LockSubRetireContext(context.Background(), true)
		if err != nil {
			return err
		}
		if clearedDefault {
			err = lock.RemoveRouteClearDefault(name)
		} else {
			err = saveRoutes(lock.Root(), file)
		}
		if err := errors.Join(err, retireLock.Close()); err != nil {
			return err
		}
		if err := lock.Close(); err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"route": name, "cleared_default": clearedDefault})
		}
		message := fmt.Sprintf("Removed route %q", name)
		if clearedDefault {
			message += fmt.Sprintf(" and cleared default route %q", name)
		}
		_, err = fmt.Fprintln(inv.Stdout, message)
		return err
	default:
		return editRoute(inv, lock, cfg, file, index, op, name, args[1:])
	}
}

func loadRouteView(paths store.Paths, exclusive bool) (*store.ConfigLock, store.Config, route.File, error) {
	return readRouteView(paths.LockConfig(exclusive))
}

func loadDoctorRouteView(ctx context.Context, paths store.Paths) (*store.ConfigLock, store.Config, route.File, error) {
	lock, cfg, file, err := readRouteView(paths.LockConfigReadOnly(ctx))
	if err != nil {
		return nil, store.Config{}, route.File{}, err
	}
	// The overview renders every declaration, including unpublished ones.
	// A partially edited table must not leak unvalidated identifiers.
	for _, declared := range file.Routes {
		if err = ctx.Err(); err != nil {
			break
		}
		if err = declared.Validate(); err != nil {
			break
		}
	}
	if err != nil {
		lock.Close()
		return nil, store.Config{}, route.File{}, err
	}
	return lock, cfg, file, nil
}

func readRouteView(lock *store.ConfigLock, err error) (*store.ConfigLock, store.Config, route.File, error) {
	if err != nil {
		return nil, store.Config{}, route.File{}, err
	}
	cfg, err := lock.LoadConfig()
	if err != nil {
		lock.Close()
		return nil, store.Config{}, route.File{}, err
	}
	file, err := route.LoadRoutes(lock)
	if err != nil {
		lock.Close()
		return nil, store.Config{}, route.File{}, err
	}
	return lock, cfg, file, nil
}

func routeIndex(routes []route.Route, name string) int {
	for i, declared := range routes {
		if declared.Name == name {
			return i
		}
	}
	return -1
}

func hasPoolName(pools []route.Pool, name string) bool {
	for _, p := range pools {
		if p.Name == name {
			return true
		}
	}
	return false
}

func openDiskRuntime(paths store.Paths) (route.DiskRuntime, error) {
	root, err := store.OpenRoot(paths.StateDir, false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return route.DiskRuntime{}, err
	}
	return route.DiskRuntime{State: root, ConfigDir: paths.ConfigDir}, nil
}

func editRoute(inv Invocation, lock *store.ConfigLock, cfg store.Config, file route.File, index int, op, name string, args []string) error {
	add := op == "add"
	candidate := route.Route{Name: name}
	if add {
		if index >= 0 {
			return fmt.Errorf("%w: duplicate route name %q", store.ErrValidation, name)
		}
	} else {
		candidate = file.Routes[index]
	}
	changed := true
	if op == "set" {
		if err := parseRingRoute(&candidate, args); err != nil {
			return err
		}
		old := file.Routes[index]
		changed = old.Ring != candidate.Ring || !equalStrings(old.RingDomains, candidate.RingDomains)
	} else if err := parseRouteEdit(&candidate, op, args); err != nil {
		return err
	}
	if add {
		file.Routes = append(file.Routes, candidate)
	} else {
		file.Routes[index] = candidate
	}

	subscriptions, err := declaredSubscriptions(lock.Root(), file.Routes)
	if err != nil {
		return err
	}
	listen, err := EffectiveDaemonListen(inv.Paths)
	if err != nil {
		return err
	}
	if err := route.ValidateRoutes(file.Routes, cfg, listen, subscriptions); err != nil {
		return err
	}
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	if add {
		if hasPoolName(poolsFile.Pools, name) {
			return fmt.Errorf("%w: route name %q collides with pool %q", store.ErrValidation, name, name)
		}
	}
	if candidate.DefaultTarget != "" && candidate.DefaultTarget != store.RingTarget && candidate.DefaultTarget != "DIRECT" && candidate.DefaultTarget != "REJECT" && candidate.DefaultTarget != "PROXY" {
		if !hasPoolName(poolsFile.Pools, candidate.DefaultTarget) {
			if routeIndex(file.Routes, candidate.DefaultTarget) >= 0 {
				return fmt.Errorf("%w: route %q default_target cannot target route %q; declare an internal pool instead", store.ErrValidation, name, candidate.DefaultTarget)
			}
			return fmt.Errorf("%w: route %q default_target references undeclared pool %q", store.ErrValidation, name, candidate.DefaultTarget)
		}
	}
	disk, err := openDiskRuntime(inv.Paths)
	if err != nil {
		return err
	}
	if disk.State != nil {
		defer disk.State.Close()
	}
	if err := route.CheckNameReservation(lock, candidate, add, disk, disk); err != nil {
		return err
	}
	if add {
		if err := materializeConfig(lock.Root(), cfg); err != nil {
			return err
		}
	}
	if changed {
		if err := saveRoutes(lock.Root(), file); err != nil {
			return err
		}
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		if op == "set" || add && candidate.IsRingPinned() {
			mode := candidate.Ring
			if add {
				mode = candidate.Target
			}
			return WriteSuccess(inv.Stdout, map[string]any{"route": name, "ring": mode, "changed": changed})
		}
		return WriteSuccess(inv.Stdout, map[string]any{"route": candidate})
	}
	verb := "Updated"
	if add {
		verb = "Added"
	}
	_, err = fmt.Fprintf(inv.Stdout, "%s route %q\n", verb, name)
	return err
}

func parseRouteEdit(candidate *route.Route, op string, args []string) error {
	flags := commandFlags("route " + op)
	if op == "add" {
		flags.StringVar(&candidate.Target, "target", "", "exclusive pinned target")
	}
	typ := flags.String("type", string(candidate.Type), "route type")
	port := flags.String("port", strconv.Itoa(int(candidate.ListenPort)), "managed listen port")
	flags.StringVar(&candidate.ProxyURL, "url", candidate.ProxyURL, "external proxy URL")
	flags.StringVar(&candidate.ListenHost, "bind", candidate.ListenHost, "managed listen address")
	flags.StringVar(&candidate.Description, "desc", candidate.Description, "description")
	flags.StringVar(&candidate.EmptyPolicy, "empty-policy", candidate.EmptyPolicy, "block or reject")
	strategyFlag := flags.String("strategy", candidate.Strategy, "select, url-test, or fallback")
	strategyURL := flags.String("strategy-url", "", "probe URL for url-test/fallback")
	strategyInterval := flags.String("strategy-interval", "", "probe interval in seconds (15..86400)")
	strategyTolerance := flags.String("strategy-tolerance", "", "url-test tolerance in milliseconds (0..5000)")
	strategyTimeout := flags.String("strategy-timeout", "", "probe timeout in milliseconds (500..30000)")
	strategyLazy := flags.String("strategy-lazy", "", "lazy probing (true|false)")
	ruleModeFlag := flags.String("rule-mode", candidate.RuleMode, "custom, hybrid, subscription, or rules (rule-routed only)")
	ruleSourceFlag := flags.String("rule-source", candidate.RuleSource, "subscription providing inline rules")
	defaultTargetFlag := flags.String("default-target", candidate.DefaultTarget, "default target for rule_mode rules (DIRECT|REJECT|PROXY|ring|<pool>)")
	var clearStrategyOpts, clearRuleSource, clearDefaultTarget, clearTiers bool
	if op == "update" {
		flags.BoolVar(&clearStrategyOpts, "clear-strategy-options", false, "clear strategy_options")
		flags.BoolVar(&clearRuleSource, "clear-rule-source", false, "clear rule_source")
		flags.BoolVar(&clearDefaultTarget, "clear-default-target", false, "clear default_target")
		flags.BoolVar(&clearTiers, "clear-tiers", false, "clear failover tiers")
	}
	var tierSpecs []string
	flags.Func("tier", "failover tier spec (repeatable on pinned routes: sub1,sub2[;include=<re>][;exclude=<re>][;strategy=url-test|fallback|select])", func(spec string) error {
		tierSpecs = append(tierSpecs, spec)
		return nil
	})

	lists := []struct {
		flag  string
		clear string
		dest  *[]string
		items []string
		wipe  bool
	}{
		{flag: "sub", clear: "clear-subs", dest: &candidate.Subscriptions},
		{flag: "include", clear: "clear-include", dest: &candidate.Filter.Include},
		{flag: "exclude", clear: "clear-exclude", dest: &candidate.Filter.Exclude},
		{flag: "node", clear: "clear-nodes", dest: &candidate.Filter.Nodes},
		{flag: "no-proxy", clear: "clear-no-proxy", dest: &candidate.NoProxy},
	}
	for i := range lists {
		list := &lists[i]
		flags.Func(list.flag, "replace list (repeatable)", func(item string) error {
			list.items = append(list.items, item)
			return nil
		})
		if op == "update" && list.clear != "" {
			flags.BoolVar(&list.wipe, list.clear, false, "clear list")
		}
	}

	synopsis := "hoopa route " + op + " <name> [flags]"
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid route flags or arguments", synopsis)
	}
	if flagPresent(flags, "target") && (candidate.Target != store.RingTarget || *typ != "pinned" || !flagPresent(flags, "port") || duplicateRingFlags(args, "type", "target", "port", "bind", "desc")) {
		return commandUsage("expected a pinned Ring target with a port", routeAddUsage)
	}
	if op == "add" && *typ == "" {
		return commandUsage("--type is required", routeAddUsage)
	}
	if op == "update" && route.Type(*typ) != candidate.Type {
		return commandUsage("route type is immutable", synopsis)
	}
	candidate.Type = route.Type(*typ)
	n, err := strconv.ParseUint(*port, 10, 16)
	if err != nil {
		return fmt.Errorf("%w: --port must be a valid listen port", store.ErrValidation)
	}
	candidate.ListenPort = uint16(n)

	for _, list := range lists {
		if list.wipe && list.items != nil {
			return commandUsage("cannot combine --"+list.flag+" with --"+list.clear, synopsis)
		}
		if list.wipe || list.items != nil {
			*list.dest = list.items
		}
	}

	hasStrategyURL := flagPresent(flags, "strategy-url")
	hasStrategyInterval := flagPresent(flags, "strategy-interval")
	hasStrategyTolerance := flagPresent(flags, "strategy-tolerance")
	hasStrategyTimeout := flagPresent(flags, "strategy-timeout")
	hasStrategyLazy := flagPresent(flags, "strategy-lazy")
	hasStrategyOpt := hasStrategyURL || hasStrategyInterval || hasStrategyTolerance || hasStrategyTimeout || hasStrategyLazy
	if clearStrategyOpts && hasStrategyOpt {
		return commandUsage("cannot combine --clear-strategy-options with strategy option flags", synopsis)
	}
	prevStrategy := candidate.EffectiveStrategy()
	if flagPresent(flags, "strategy") {
		candidate.Strategy = *strategyFlag
		if *strategyFlag == "select" && !hasStrategyOpt {
			candidate.StrategyOptions = nil
		} else if *strategyFlag == "fallback" && prevStrategy == "url-test" && !hasStrategyTolerance && candidate.StrategyOptions != nil {
			opts := *candidate.StrategyOptions
			opts.Tolerance = nil
			candidate.StrategyOptions = &opts
		}
	}
	if clearStrategyOpts {
		candidate.StrategyOptions = nil
	}
	if hasStrategyOpt {
		var opts route.StrategyOptions
		if candidate.StrategyOptions != nil {
			opts = *candidate.StrategyOptions
		}
		if hasStrategyURL {
			opts.URL = *strategyURL
		}
		if hasStrategyInterval {
			v, err := strconv.Atoi(*strategyInterval)
			if err != nil {
				return fmt.Errorf("%w: --strategy-interval must be an integer", store.ErrValidation)
			}
			opts.Interval = &v
		}
		if hasStrategyTolerance {
			v, err := strconv.Atoi(*strategyTolerance)
			if err != nil {
				return fmt.Errorf("%w: --strategy-tolerance must be an integer", store.ErrValidation)
			}
			opts.Tolerance = &v
		}
		if hasStrategyTimeout {
			v, err := strconv.Atoi(*strategyTimeout)
			if err != nil {
				return fmt.Errorf("%w: --strategy-timeout must be an integer", store.ErrValidation)
			}
			opts.Timeout = &v
		}
		if hasStrategyLazy {
			v, err := strconv.ParseBool(*strategyLazy)
			if err != nil {
				return fmt.Errorf("%w: --strategy-lazy must be true or false", store.ErrValidation)
			}
			opts.Lazy = &v
		}
		candidate.StrategyOptions = &opts
	}
	if opts := candidate.StrategyOptions; opts != nil && opts.URL == "" && opts.Interval == nil &&
		opts.Tolerance == nil && opts.Timeout == nil && opts.Lazy == nil {
		candidate.StrategyOptions = nil
	}

	hasRuleMode := flagPresent(flags, "rule-mode")
	hasRuleSource := flagPresent(flags, "rule-source")
	hasDefaultTarget := flagPresent(flags, "default-target")
	if clearRuleSource && hasRuleSource {
		return commandUsage("cannot combine --clear-rule-source with --rule-source", synopsis)
	}
	if clearDefaultTarget && hasDefaultTarget {
		return commandUsage("cannot combine --clear-default-target with --default-target", synopsis)
	}
	if clearTiers && len(tierSpecs) > 0 {
		return commandUsage("cannot combine --clear-tiers with --tier", synopsis)
	}
	if hasRuleMode {
		candidate.RuleMode = *ruleModeFlag
		if (*ruleModeFlag == "custom" || *ruleModeFlag == "rules") && !hasRuleSource {
			candidate.RuleSource = ""
		}
		if *ruleModeFlag != "rules" && !hasDefaultTarget {
			candidate.DefaultTarget = ""
		}
	}
	if clearRuleSource {
		candidate.RuleSource = ""
	}
	if hasRuleSource {
		candidate.RuleSource = *ruleSourceFlag
	}
	if clearDefaultTarget {
		candidate.DefaultTarget = ""
	}
	if hasDefaultTarget {
		switch strings.ToUpper(strings.TrimSpace(*defaultTargetFlag)) {
		case "DIRECT", "REJECT", "PROXY":
			candidate.DefaultTarget = strings.ToUpper(strings.TrimSpace(*defaultTargetFlag))
		default:
			candidate.DefaultTarget = strings.TrimSpace(*defaultTargetFlag)
		}
	}
	if clearTiers {
		candidate.Tiers = nil
	}
	if len(tierSpecs) > 0 {
		tiers := make([]route.Tier, 0, len(tierSpecs))
		for _, spec := range tierSpecs {
			tier, err := parseTierSpec(spec)
			if err != nil {
				return err
			}
			tiers = append(tiers, tier)
		}
		candidate.Tiers = tiers
	}
	return nil
}

func parseTierSpec(spec string) (route.Tier, error) {
	var tier route.Tier
	for _, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, val, hasEq := strings.Cut(part, "=")
		if !hasEq {
			for _, sub := range strings.Split(part, ",") {
				if s := strings.TrimSpace(sub); s != "" {
					tier.Subscriptions = append(tier.Subscriptions, s)
				}
			}
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "sub", "subs", "subscriptions":
			for _, sub := range strings.Split(val, ",") {
				if s := strings.TrimSpace(sub); s != "" {
					tier.Subscriptions = append(tier.Subscriptions, s)
				}
			}
		case "name":
			tier.Name = strings.TrimSpace(val)
		case "include":
			tier.Filter.Include = append(tier.Filter.Include, val)
		case "exclude":
			tier.Filter.Exclude = append(tier.Filter.Exclude, val)
		case "node":
			tier.Filter.Nodes = append(tier.Filter.Nodes, val)
		case "strategy":
			tier.Strategy = strings.TrimSpace(val)
		default:
			return route.Tier{}, fmt.Errorf("%w: unknown --tier attribute %q", store.ErrValidation, key)
		}
	}
	if len(tier.Subscriptions) == 0 {
		return route.Tier{}, fmt.Errorf("%w: --tier requires at least one subscription", store.ErrValidation)
	}
	return tier, nil
}

func declaredSubscriptions(config *store.Root, routes []route.Route) (map[string]struct{}, error) {
	found := make(map[string]struct{})
	for _, declared := range routes {
		// Validate subscription names before using them as path components.
		if err := declared.Validate(); err != nil {
			return nil, err
		}
		for _, name := range declared.AllSubscriptions() {
			if _, exists := found[name]; exists {
				continue
			}
			data, err := config.ReadFile("subscriptions/" + name + ".yaml")
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if err := validateSubscriptionDeclaration(name, data); err != nil {
				return nil, err
			}
			found[name] = struct{}{}
		}
	}
	return found, nil
}

func validateSubscriptionDeclaration(name string, data []byte) error {
	var source struct {
		SchemaVersion     string            `yaml:"schema_version"`
		Name              string            `yaml:"name"`
		SourceType        string            `yaml:"source_type"`
		SourcePath        string            `yaml:"source_path"`
		Fetch             store.FetchConfig `yaml:"fetch"`
		RegistrationID    string            `yaml:"registration_id,omitempty"`
		SharedMultiDevice *bool             `yaml:"shared_multi_device,omitempty"`
	}
	source.Fetch.Mode = "direct"
	if err := store.DecodeYAML(data, &source); err != nil {
		return fmt.Errorf("subscription %q: %w", name, err)
	}
	if source.SchemaVersion != store.SchemaVersion || source.Name != name ||
		(source.SourceType != "file" && source.SourceType != "url_file") ||
		strings.TrimSpace(source.SourcePath) == "" || strings.ContainsRune(source.SourcePath, 0) ||
		!filepath.IsAbs(source.SourcePath) {
		return fmt.Errorf("%w: subscription %q requires its name, schema_version v1, a file or url_file source_type, and an absolute source_path", store.ErrValidation, name)
	}
	if source.RegistrationID != "" {
		if err := sub.ValidateRegistrationID(source.RegistrationID); err != nil {
			return fmt.Errorf("subscription %q: %w", name, err)
		}
	}
	if err := source.Fetch.Validate(); err != nil {
		return fmt.Errorf("subscription %q: %w", name, err)
	}
	if source.Fetch.Mode == "direct" && source.Fetch.Route != "" {
		if err := store.ValidateRouteName(source.Fetch.Route); err != nil {
			return fmt.Errorf("subscription %q fetch.route: %w", name, err)
		}
	}
	return nil
}

func materializeConfig(root *store.Root, cfg store.Config) error {
	file, err := root.OpenFile(store.ConfigFile, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return store.WriteConfig(root, cfg)
	}
	if err != nil {
		return err
	}
	return file.Close()
}

func saveRoutes(config *store.Root, file route.File) error {
	data, err := yaml.Marshal(file)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(store.RoutesFile, data, store.PrivateFileMode)
}

type routeListing struct {
	Name        string     `json:"name"`
	Type        route.Type `json:"type"`
	Description string     `json:"description,omitempty"`
	Status      string     `json:"status"`
	ProxyURL    string     `json:"proxy_url,omitempty"`
	Reason      string     `json:"reason,omitempty"`
}

func describeRoute(declared route.Route, state store.RuntimeState, tx *store.ApplyTransaction, txErr error) routeListing {
	entry := routeListing{
		Name: declared.Name, Type: declared.Type, Description: declared.Description, Status: "unpublished",
	}
	active, published := state.Routes[declared.Name]
	if declared.Type == route.External {
		switch {
		case txErr != nil || (tx != nil && containsString(tx.CandidateRouteNames, declared.Name)):
			entry.Status, entry.Reason = "unavailable", "apply_in_progress"
		case published && route.Type(active.Type) != declared.Type:
			entry.Status, entry.Reason = "unavailable", "route_type_conflict"
		default:
			entry.Status, entry.ProxyURL = "available", declared.ProxyURL
		}
	} else if published && route.Type(active.Type) == declared.Type {
		entry.Status, entry.ProxyURL, entry.Reason = active.Status, active.ProxyURL, active.Reason
	}
	return entry
}

func listRoutes(inv Invocation, lock *store.ConfigLock, declared []route.Route) error {
	disk, err := openDiskRuntime(inv.Paths)
	if err != nil {
		return err
	}
	if disk.State != nil {
		defer disk.State.Close()
	}
	// Read the WAL first so a reservation remains visible during publication.
	tx, txErr := disk.ReadInFlightTx()
	state, err := disk.ReadRuntimeState()
	if err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	entries := make([]routeListing, 0, len(declared))
	for _, item := range declared {
		if err := item.Validate(); err != nil {
			return err
		}
		entries = append(entries, describeRoute(item, state, tx, txErr))
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"routes": entries})
	}
	if len(entries) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No routes declared")
		return err
	}
	for _, entry := range entries {
		if _, err := fmt.Fprintf(inv.Stdout, "%s\t%s\t%s\t%s\t%s\n",
			entry.Name, entry.Type, entry.Status, entry.ProxyURL, store.Redact(entry.Description)); err != nil {
			return err
		}
	}
	return nil
}

type persistedSelection struct {
	DesiredNode    string `json:"desired_node" yaml:"desired_node"`
	EffectiveNode  string `json:"effective_node" yaml:"effective_node"`
	FallbackActive bool   `json:"fallback_active" yaml:"fallback_active"`
	UpdatedAt      string `json:"updated_at" yaml:"updated_at"`
}

func (s *persistedSelection) UnmarshalJSON(data []byte) error {
	var wire struct {
		DesiredNode    *string `json:"desired_node"`
		EffectiveNode  *string `json:"effective_node"`
		FallbackActive *bool   `json:"fallback_active"`
		UpdatedAt      *string `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.DesiredNode == nil || wire.EffectiveNode == nil || wire.FallbackActive == nil || wire.UpdatedAt == nil {
		return errors.New("incomplete route selection")
	}
	if *wire.DesiredNode != "" {
		if err := route.ValidateSelectionNode(*wire.DesiredNode); err != nil {
			return err
		}
	}
	if *wire.EffectiveNode != "" {
		if err := route.ValidateSelectionNode(*wire.EffectiveNode); err != nil {
			return err
		}
	}
	if _, err := time.Parse(time.RFC3339, *wire.UpdatedAt); err != nil {
		return err
	}
	*s = persistedSelection{*wire.DesiredNode, *wire.EffectiveNode, *wire.FallbackActive, *wire.UpdatedAt}
	return nil
}

func showRoute(inv Invocation, lock *store.ConfigLock, declared route.Route) error {
	if err := declared.Validate(); err != nil {
		return err
	}
	disk, err := openDiskRuntime(inv.Paths)
	if err != nil {
		return err
	}
	if disk.State != nil {
		defer disk.State.Close()
	}
	tx, txErr := disk.ReadInFlightTx()
	state, err := disk.ReadRuntimeState()
	if err != nil {
		return err
	}
	var selections struct {
		SchemaVersion string                        `json:"schema_version"`
		Routes        map[string]persistedSelection `json:"routes"`
	}
	err = disk.State.ReadJSON("selections.json", &selections)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && (selections.SchemaVersion != store.SchemaVersion || selections.Routes == nil) {
		return fmt.Errorf("%w: selections.json must contain a v1 route selection map", store.ErrValidation)
	}
	if err := lock.Close(); err != nil {
		return err
	}
	var selection *persistedSelection
	if stored, ok := selections.Routes[declared.Name]; ok {
		selection = &stored
	}

	entry := describeRoute(declared, state, tx, txErr)
	data := struct {
		Route     route.Route         `json:"route" yaml:"route"`
		Status    string              `json:"status" yaml:"status"`
		ProxyURL  string              `json:"proxy_url,omitempty" yaml:"proxy_url,omitempty"`
		Reason    string              `json:"reason,omitempty" yaml:"reason,omitempty"`
		Selection *persistedSelection `json:"selection,omitempty" yaml:"selection,omitempty"`
	}{declared, entry.Status, entry.ProxyURL, entry.Reason, selection}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	rendered, err := yaml.Marshal(data)
	if err != nil {
		return err
	}
	_, err = io.WriteString(inv.Stdout, store.Redact(string(rendered)))
	return err
}

func routeDefault(inv Invocation, args []string) error {
	op := "show"
	if len(args) != 0 {
		op, args = args[0], args[1:]
	}
	valid := false
	switch op {
	case "set":
		valid = len(args) == 1 && args[0] != "" && !strings.HasPrefix(args[0], "-")
	case "show", "clear":
		valid = len(args) == 0
	}
	if !valid {
		return commandUsage("invalid route default arguments", routeDefaultUsage)
	}

	lock, err := inv.Paths.LockConfig(op != "show")
	if err != nil {
		return err
	}
	defer lock.Close()
	cfg, err := lock.LoadConfig()
	if err != nil {
		return err
	}
	switch op {
	case "set":
		file, err := route.LoadRoutes(lock)
		if err != nil {
			return err
		}
		if routeIndex(file.Routes, args[0]) < 0 {
			return &route.UnavailableError{Route: args[0], Code: "route_not_found"}
		}
		cfg.DefaultRoute = args[0]
	case "clear":
		cfg.DefaultRoute = ""
	}
	if op != "show" {
		if err := store.WriteConfig(lock.Root(), cfg); err != nil {
			return err
		}
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]string{"default_route": cfg.DefaultRoute})
	}
	if cfg.DefaultRoute == "" {
		_, err = fmt.Fprintln(inv.Stdout, "No default route set")
	} else {
		_, err = fmt.Fprintln(inv.Stdout, cfg.DefaultRoute)
	}
	return err
}

func parseRingRoute(r *route.Route, args []string) error {
	flags := commandFlags("route set")
	mode := flags.String("ring", "", "auto or off")
	clear := flags.Bool("clear-ring-domains", false, "remove exact names")
	var domains []string
	flags.Func("ring-domain", "exact name", func(d string) error { domains = append(domains, d); return nil })
	if flags.Parse(args) != nil || flags.NArg() != 0 || duplicateRingFlags(args, "ring", "clear-ring-domains") || (*mode != "auto" && *mode != "off") || len(domains) > 0 && (*clear || *mode == "off") {
		return commandUsage("invalid Ring route options", routeSetUsage)
	}
	r.Ring = *mode
	if *mode == "off" || *clear || domains != nil {
		r.RingDomains = domains
	}
	normalized, err := r.NormalizedRingDomains()
	if err != nil {
		return err
	}
	r.RingDomains = normalized
	return r.Validate()
}
