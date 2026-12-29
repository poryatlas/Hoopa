package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const (
	poolUsage    = "hoopa pool <add|update|remove|list|show> [args...]"
	poolAddUsage = "hoopa pool add <name> (--sub <name>... [--tailscale <name>...] | --tailscale <name>... | --pool <name>...) [flags]"
)

func poolSynopsis(op string) string {
	switch op {
	case "add":
		return poolAddUsage
	case "update":
		return "hoopa pool update <name> [flags]"
	case "remove", "show":
		return "hoopa pool " + op + " <name>"
	case "list":
		return "hoopa pool list"
	default:
		return poolUsage
	}
}

func poolCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a pool operation is required", poolUsage)
	}
	op, args := args[0], args[1:]
	switch op {
	case "list":
		if len(args) != 0 {
			return commandUsage("pool list takes no arguments", "hoopa pool list")
		}
	case "show", "remove":
		if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return commandUsage("a single pool name is required", poolSynopsis(op))
		}
	case "add", "update":
		if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return commandUsage("a pool name is required", poolSynopsis(op))
		}
	default:
		return commandUsage("unknown pool operation", poolUsage)
	}

	exclusive := op != "list" && op != "show"
	lock, cfg, routesFile, err := loadRouteView(inv.Paths, exclusive)
	if err != nil {
		return err
	}
	defer lock.Close()
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}

	if op == "list" {
		return listPools(inv, poolsFile.Pools)
	}

	name := args[0]
	index := slices.IndexFunc(poolsFile.Pools, func(p route.Pool) bool { return p.Name == name })
	if op != "add" && index < 0 {
		return store.ControlError("not_found", fmt.Sprintf("pool %q not found", name), map[string]any{"pool": name})
	}

	switch op {
	case "show":
		return showPool(inv, poolsFile.Pools[index])
	case "remove":
		if err := checkPoolRemovalRefs(lock, poolsFile.Pools, routesFile.Routes, name); err != nil {
			return err
		}
		poolsFile.Pools = slices.Delete(poolsFile.Pools, index, index+1)
		tsCfg, configured, err := store.LoadTailscaleConfig(lock.Root())
		if err != nil {
			return err
		}
		if configured {
			if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routesFile.Routes, poolsFile.Pools, tsCfg); err != nil {
				return err
			}
		}
		if err := savePools(lock.Root(), poolsFile); err != nil {
			return err
		}
		if err := lock.Close(); err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"pool": name})
		}
		_, err = fmt.Fprintf(inv.Stdout, "Removed pool %q\n", name)
		return err
	default:
		return editPool(inv, lock, cfg, routesFile.Routes, poolsFile, index, op, name, args[1:])
	}
}

func checkPoolRemovalRefs(lock *store.ConfigLock, pools []route.Pool, routes []route.Route, name string) error {
	for _, p := range pools {
		if p.Name != name && slices.Contains(p.Pools, name) {
			return fmt.Errorf("%w: pool %q is referenced by composite pool %q", store.ErrValidation, name, p.Name)
		}
	}
	for _, r := range routes {
		if r.DefaultTarget == name {
			return fmt.Errorf("%w: pool %q is referenced by route %q default_target", store.ErrValidation, name, r.Name)
		}
	}
	routing, err := policy.LoadRoutingPolicy(lock.Root())
	if err != nil {
		return err
	}
	for i, rule := range routing.Rules {
		if rule.Target == name {
			return fmt.Errorf("%w: pool %q is referenced by routing.yaml rules[%d]", store.ErrValidation, name, i)
		}
	}
	return nil
}

func editPool(inv Invocation, lock *store.ConfigLock, cfg store.Config, routes []route.Route, file route.PoolsFile, index int, op, name string, args []string) error {
	add := op == "add"
	candidate := route.Pool{Name: name}
	if add {
		if index >= 0 {
			return fmt.Errorf("%w: duplicate pool name %q", store.ErrValidation, name)
		}
	} else {
		candidate = file.Pools[index]
	}
	if err := parsePoolEdit(&candidate, op, args); err != nil {
		return err
	}
	if add {
		file.Pools = append(file.Pools, candidate)
	} else {
		file.Pools[index] = candidate
	}

	subs, err := declaredPoolSubscriptions(lock.Root(), file.Pools)
	if err != nil {
		return err
	}
	tsCfg, configured, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return err
	}
	if err := route.ValidatePoolsWithTailscale(file.Pools, routes, subs, tsCfg.DeclaredOutbounds()); err != nil {
		return err
	}
	if configured {
		if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routes, file.Pools, tsCfg); err != nil {
			return err
		}
	}
	if add {
		// Ensure the pool name does not collide with a published or in-flight route.
		disk, err := openDiskRuntime(inv.Paths)
		if err != nil {
			return err
		}
		if disk.State != nil {
			defer disk.State.Close()
		}
		if err := checkPoolNameReservation(name, disk, disk); err != nil {
			return err
		}
		if err := materializeConfig(lock.Root(), cfg); err != nil {
			return err
		}
	}
	if err := savePools(lock.Root(), file); err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"pool": candidate})
	}
	verb := "Updated"
	if add {
		verb = "Added"
	}
	_, err = fmt.Fprintf(inv.Stdout, "%s pool %q\n", verb, name)
	if err == nil && add && len(routes) == 0 {
		_, err = fmt.Fprintf(inv.Stdout, "A pool has no listener. To use it, add a route on a free port, for example hoopa route add gateway --type rule-routed --port 28181 --rule-mode rules --default-target %s\n", name)
	}
	return err
}

func checkPoolNameReservation(name string, txs route.InFlightTxReader, state route.RuntimeStateReader) error {
	tx, err := txs.ReadInFlightTx()
	if err != nil {
		return err
	}
	if tx != nil && slices.Contains(tx.CandidateRouteNames, name) {
		return fmt.Errorf("%w: pool name %q is reserved by an in-flight managed route", store.ErrValidation, name)
	}
	published, err := state.ReadRuntimeState()
	if err != nil {
		return err
	}
	if active, ok := published.Routes[name]; ok {
		return fmt.Errorf("%w: pool name %q is reserved by a published %s route", store.ErrValidation, name, active.Type)
	}
	return nil
}

func parsePoolEdit(candidate *route.Pool, op string, args []string) error {
	flags := commandFlags("pool " + op)
	flags.StringVar(&candidate.Description, "desc", candidate.Description, "description")
	flags.StringVar(&candidate.EmptyPolicy, "empty-policy", candidate.EmptyPolicy, "block or reject")
	strategyFlag := flags.String("strategy", candidate.Strategy, "select, url-test, or fallback")
	strategyURL := flags.String("strategy-url", "", "probe URL for url-test/fallback")
	strategyInterval := flags.String("strategy-interval", "", "probe interval in seconds (15..86400)")
	strategyTolerance := flags.String("strategy-tolerance", "", "url-test tolerance in milliseconds (0..5000)")
	strategyTimeout := flags.String("strategy-timeout", "", "probe timeout in milliseconds (500..30000)")
	strategyLazy := flags.String("strategy-lazy", "", "lazy probing (true|false)")
	var clearStrategyOpts bool
	if op == "update" {
		flags.BoolVar(&clearStrategyOpts, "clear-strategy-options", false, "clear strategy_options")
	}

	lists := []struct {
		flag  string
		clear string
		dest  *[]string
		items []string
		wipe  bool
	}{
		{flag: "sub", clear: "clear-subs", dest: &candidate.Subscriptions},
		{flag: "tailscale", clear: "clear-tailscale", dest: &candidate.Tailscale},
		{flag: "pool", clear: "clear-pools", dest: &candidate.Pools},
		{flag: "include", clear: "clear-include", dest: &candidate.Filter.Include},
		{flag: "exclude", clear: "clear-exclude", dest: &candidate.Filter.Exclude},
		{flag: "node", clear: "clear-nodes", dest: &candidate.Filter.Nodes},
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

	synopsis := poolSynopsis(op)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid pool flags or arguments", synopsis)
	}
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
	return nil
}

func declaredPoolSubscriptions(config *store.Root, pools []route.Pool) (map[string]struct{}, error) {
	found := make(map[string]struct{})
	for _, p := range pools {
		if err := p.Validate(); err != nil {
			return nil, err
		}
		for _, name := range p.Subscriptions {
			if _, exists := found[name]; exists {
				continue
			}
			data, err := config.ReadFile("subscriptions/" + name + ".yaml")
			if err != nil {
				continue
			}
			if err := validateSubscriptionDeclaration(name, data); err != nil {
				return nil, err
			}
			found[name] = struct{}{}
		}
	}
	return found, nil
}

func savePools(config *store.Root, file route.PoolsFile) error {
	file.SchemaVersion = store.SchemaVersion
	if file.Pools == nil {
		file.Pools = []route.Pool{}
	}
	data, err := yaml.Marshal(file)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(store.PoolsFile, data, store.PrivateFileMode)
}

func listPools(inv Invocation, pools []route.Pool) error {
	sorted := slices.Clone(pools)
	slices.SortFunc(sorted, func(a, b route.Pool) int { return strings.Compare(a.Name, b.Name) })
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"pools": sorted})
	}
	if len(sorted) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No pools configured")
		return err
	}
	tw := opsTable(inv.Stdout)
	fmt.Fprintln(tw, "NAME\tKIND\tSTRATEGY\tMEMBERS\tEMPTY")
	for _, p := range sorted {
		var parts []string
		if p.IsComposite() {
			parts = p.Pools
		} else {
			parts = append(parts, p.Subscriptions...)
			for _, ts := range p.Tailscale {
				parts = append(parts, "tailscale:"+ts)
			}
		}
		members := strings.Join(parts, ",")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", opsCell(p.Name), p.Kind(), p.EffectiveStrategy(), opsCell(members), p.EffectiveEmptyPolicy())
	}
	return tw.Flush()
}

func showPool(inv Invocation, p route.Pool) error {
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"pool": p})
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Pool: %s\n", opsCell(p.Name))
	fmt.Fprintf(&out, "Kind: %s\n", p.Kind())
	fmt.Fprintf(&out, "Strategy: %s\n", p.EffectiveStrategy())
	fmt.Fprintf(&out, "Empty policy: %s\n", p.EffectiveEmptyPolicy())
	if p.Description != "" {
		fmt.Fprintf(&out, "Description: %s\n", opsCell(p.Description))
	}
	if p.IsComposite() {
		fmt.Fprintf(&out, "Child pools: %s\n", opsCell(strings.Join(p.Pools, ", ")))
	} else {
		if len(p.Subscriptions) > 0 {
			fmt.Fprintf(&out, "Subscriptions: %s\n", opsCell(strings.Join(p.Subscriptions, ", ")))
		}
		if len(p.Tailscale) > 0 {
			fmt.Fprintf(&out, "Tailscale: %s\n", opsCell(strings.Join(p.Tailscale, ", ")))
		}
		if len(p.Filter.Include) > 0 {
			fmt.Fprintf(&out, "Filter include: %s\n", opsCell(strings.Join(p.Filter.Include, ", ")))
		}
		if len(p.Filter.Exclude) > 0 {
			fmt.Fprintf(&out, "Filter exclude: %s\n", opsCell(strings.Join(p.Filter.Exclude, ", ")))
		}
		if len(p.Filter.Nodes) > 0 {
			fmt.Fprintf(&out, "Filter nodes: %s\n", opsCell(strings.Join(p.Filter.Nodes, ", ")))
		}
	}
	_, err := fmt.Fprint(inv.Stdout, out.String())
	return err
}
