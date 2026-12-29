package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

const (
	tailscaleUsage            = "hoopa tailscale <show|mode|coexistence|userspace|outbound|login|logout|status|logs> [args...]"
	tailscaleModeUsage        = "hoopa tailscale mode set <disabled|host|userspace>"
	tailscaleCoexistenceUsage = "hoopa tailscale coexistence set [--direct-cidrs true|false] [--direct-ts-net true|false]"
	tailscaleUserspaceUsage   = "hoopa tailscale userspace set [flags]"
	tailscaleOutboundUsage    = "hoopa tailscale outbound <add|update|remove|list|show> [args...]"
)

func tailscaleSynopsis(op, subOp string) string {
	switch op {
	case "login", "logout", "status", "logs":
		return strings.Replace(gateSynopsis(op), "hoopa gate", "hoopa tailscale", 1)
	case "show":
		return "hoopa tailscale show"
	case "mode":
		return tailscaleModeUsage
	case "coexistence":
		return tailscaleCoexistenceUsage
	case "userspace":
		return tailscaleUserspaceUsage
	case "outbound":
		switch subOp {
		case "add":
			return "hoopa tailscale outbound add <name> [flags]"
		case "update":
			return "hoopa tailscale outbound update <name> [flags]"
		case "remove", "show":
			return "hoopa tailscale outbound " + subOp + " <name>"
		case "list":
			return "hoopa tailscale outbound list"
		}
		return tailscaleOutboundUsage
	default:
		return tailscaleUsage
	}
}

func tailscaleCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a tailscale subcommand is required", tailscaleUsage)
	}
	op, rest := args[0], args[1:]
	switch op {
	case "show":
		if len(rest) != 0 {
			return commandUsage("tailscale show takes no arguments", "hoopa tailscale show")
		}
		lock, err := inv.Paths.LockConfig(false)
		if err != nil {
			return err
		}
		defer lock.Close()
		tsCfg, exists, err := store.LoadTailscaleConfig(lock.Root())
		if err != nil {
			return err
		}
		return printTailscaleConfig(inv, tsCfg, exists)
	case "mode":
		return tailscaleModeCommand(inv, rest)
	case "coexistence":
		return tailscaleCoexistenceCommand(inv, rest)
	case "userspace":
		return tailscaleUserspaceCommand(inv, rest)
	case "outbound":
		return tailscaleOutboundCommand(inv, rest)
	default:
		return commandUsage("unknown tailscale subcommand", tailscaleUsage)
	}
}

func tailscaleModeCommand(inv Invocation, args []string) error {
	if len(args) != 2 || args[0] != "set" {
		return commandUsage("expected: "+tailscaleModeUsage, tailscaleModeUsage)
	}
	mode := args[1]
	switch mode {
	case "disabled", "host", "userspace":
	default:
		return fmt.Errorf("%w: tailscale mode must be disabled, host, or userspace", store.ErrValidation)
	}
	lock, cfg, routesFile, err := loadRouteView(inv.Paths, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return err
	}
	tsCfg.SchemaVersion = store.SchemaVersion
	tsCfg.Mode = mode
	if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routesFile.Routes, poolsFile.Pools, tsCfg); err != nil {
		return err
	}
	if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(tailscaleRedactedSummary(tsCfg, true))
	}
	_, err = fmt.Fprintf(inv.Stdout, "Updated tailscale mode to %s\n", mode)
	return err
}

func tailscaleCoexistenceCommand(inv Invocation, args []string) error {
	if len(args) < 1 || args[0] != "set" {
		return commandUsage("expected: "+tailscaleCoexistenceUsage, tailscaleCoexistenceUsage)
	}
	flags := commandFlags("tailscale coexistence set")
	directCIDRs := flags.String("direct-cidrs", "", "direct Tailnet IPv4/IPv6 CIDRs (true|false)")
	directTSNet := flags.String("direct-ts-net", "", "direct *.ts.net suffix (true|false)")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid tailscale coexistence flags", tailscaleCoexistenceUsage)
	}
	hasCIDRs := flagPresent(flags, "direct-cidrs")
	hasTSNet := flagPresent(flags, "direct-ts-net")
	if !hasCIDRs && !hasTSNet {
		return commandUsage("specify at least one coexistence flag", tailscaleCoexistenceUsage)
	}
	lock, cfg, routesFile, err := loadRouteView(inv.Paths, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return err
	}
	tsCfg.SchemaVersion = store.SchemaVersion
	if hasCIDRs {
		v, err := strconv.ParseBool(*directCIDRs)
		if err != nil {
			return fmt.Errorf("%w: --direct-cidrs must be true or false", store.ErrValidation)
		}
		tsCfg.Coexistence.DirectTailnetCIDRs = &v
	}
	if hasTSNet {
		v, err := strconv.ParseBool(*directTSNet)
		if err != nil {
			return fmt.Errorf("%w: --direct-ts-net must be true or false", store.ErrValidation)
		}
		tsCfg.Coexistence.DirectTSNetSuffix = &v
	}
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routesFile.Routes, poolsFile.Pools, tsCfg); err != nil {
		return err
	}
	if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(tailscaleRedactedSummary(tsCfg, true))
	}
	eff := tsCfg.EffectiveCoexistence()
	_, err = fmt.Fprintf(inv.Stdout, "Updated tailscale coexistence (direct_tailnet_cidrs=%v, direct_ts_net_suffix=%v)\n", eff.DirectTailnetCIDRs, eff.DirectTSNetSuffix)
	return err
}

func tailscaleUserspaceCommand(inv Invocation, args []string) error {
	if len(args) < 1 || args[0] != "set" {
		return commandUsage("expected: "+tailscaleUserspaceUsage, tailscaleUserspaceUsage)
	}
	flags := commandFlags("tailscale userspace set")
	hostname := flags.String("hostname", "", "DNS label hostname")
	controlURL := flags.String("control-url", "", "optional https:// Headscale URL")
	authKeyFile := flags.String("auth-key-file", "", "owner-only 0600 auth key file path")
	clearAuthKey := flags.Bool("clear-auth-key-file", false, "clear auth_key_file")
	identity := flags.String("identity", "", "persistent or ephemeral")
	outbound := flags.String("outbound", "", "enable userspace outbound proxy (true|false)")
	outboundListen := flags.String("outbound-listen", "", "loopback address:port for userspace outbound")
	exitNode := flags.String("exit-node", "", "Tailnet exit node IP/hostname or auto:any")
	clearExitNode := flags.Bool("clear-exit-node", false, "clear exit_node")
	exitNodeAllowLAN := flags.String("exit-node-allow-lan", "", "allow LAN access with exit node (true|false)")
	acceptRoutes := flags.String("accept-routes", "", "accept advertised subnet routes (true|false)")
	udpPort := flags.String("udp-port", "", "fixed WireGuard UDP port (0..65535)")
	controlProxyDirect := flags.Bool("control-proxy-direct", false, "use direct control-plane/DERP connection")
	controlProxyRoute := flags.String("control-proxy-route", "", "route control-plane/DERP through a Hoopa route")
	noLogsNoSupport := flags.String("no-logs-no-support", "", "pass --no-logs-no-support (true|false)")
	tailscaledBin := flags.String("tailscaled-binary", "", "tailscaled binary name or absolute path")
	tailscaleBin := flags.String("tailscale-binary", "", "tailscale binary name or absolute path")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid tailscale userspace flags", tailscaleUserspaceUsage)
	}
	if *clearAuthKey && flagPresent(flags, "auth-key-file") {
		return commandUsage("cannot combine --auth-key-file with --clear-auth-key-file", tailscaleUserspaceUsage)
	}
	if *clearExitNode && flagPresent(flags, "exit-node") {
		return commandUsage("cannot combine --exit-node with --clear-exit-node", tailscaleUserspaceUsage)
	}
	if *controlProxyDirect && flagPresent(flags, "control-proxy-route") {
		return commandUsage("cannot combine --control-proxy-direct with --control-proxy-route", tailscaleUserspaceUsage)
	}

	lock, cfg, routesFile, err := loadRouteView(inv.Paths, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return err
	}
	tsCfg.SchemaVersion = store.SchemaVersion

	if flagPresent(flags, "hostname") {
		tsCfg.Userspace.Hostname = *hostname
	}
	if flagPresent(flags, "control-url") {
		tsCfg.Userspace.ControlURL = *controlURL
	}
	if *clearAuthKey {
		tsCfg.Userspace.AuthKeyFile = ""
	}
	if flagPresent(flags, "auth-key-file") {
		tsCfg.Userspace.AuthKeyFile = *authKeyFile
	}
	if flagPresent(flags, "identity") {
		tsCfg.Userspace.IdentityMode = *identity
	}
	if flagPresent(flags, "outbound") {
		v, err := strconv.ParseBool(*outbound)
		if err != nil {
			return fmt.Errorf("%w: --outbound must be true or false", store.ErrValidation)
		}
		tsCfg.Userspace.Outbound.Enabled = v
	}
	if flagPresent(flags, "outbound-listen") {
		tsCfg.Userspace.Outbound.Listen = *outboundListen
	}
	if *clearExitNode {
		tsCfg.Userspace.Outbound.ExitNode = ""
		tsCfg.Userspace.Outbound.ExitNodeAllowLAN = false
	}
	if flagPresent(flags, "exit-node") {
		tsCfg.Userspace.Outbound.ExitNode = *exitNode
	}
	if flagPresent(flags, "exit-node-allow-lan") {
		v, err := strconv.ParseBool(*exitNodeAllowLAN)
		if err != nil {
			return fmt.Errorf("%w: --exit-node-allow-lan must be true or false", store.ErrValidation)
		}
		tsCfg.Userspace.Outbound.ExitNodeAllowLAN = v
	}
	if flagPresent(flags, "accept-routes") {
		v, err := strconv.ParseBool(*acceptRoutes)
		if err != nil {
			return fmt.Errorf("%w: --accept-routes must be true or false", store.ErrValidation)
		}
		tsCfg.Userspace.Outbound.AcceptRoutes = &v
	}
	if flagPresent(flags, "udp-port") {
		n, err := strconv.ParseUint(*udpPort, 10, 16)
		if err != nil {
			return fmt.Errorf("%w: --udp-port must be 0..65535", store.ErrValidation)
		}
		tsCfg.Userspace.Network.UDPPort = uint16(n)
	}
	if *controlProxyDirect {
		tsCfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "direct"}
	}
	if flagPresent(flags, "control-proxy-route") {
		tsCfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{Mode: "route", Route: *controlProxyRoute}
	}
	if flagPresent(flags, "no-logs-no-support") {
		v, err := strconv.ParseBool(*noLogsNoSupport)
		if err != nil {
			return fmt.Errorf("%w: --no-logs-no-support must be true or false", store.ErrValidation)
		}
		tsCfg.Userspace.Network.NoLogsNoSupport = &v
	}
	if flagPresent(flags, "tailscaled-binary") {
		tsCfg.Userspace.TailscaledBinary = *tailscaledBin
	}
	if flagPresent(flags, "tailscale-binary") {
		tsCfg.Userspace.TailscaleBinary = *tailscaleBin
	}

	if tsCfg.Userspace.AuthKeyFile != "" {
		if _, err := store.ReadTailscaleAuthKeyFile(tsCfg.Userspace.AuthKeyFile); err != nil {
			return err
		}
	}
	if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routesFile.Routes, poolsFile.Pools, tsCfg); err != nil {
		return err
	}
	if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(tailscaleRedactedSummary(tsCfg, true))
	}
	_, err = fmt.Fprintf(inv.Stdout, "Updated tailscale userspace configuration (mode=%s, outbound=%v)\n", tsCfg.EffectiveMode(), tsCfg.Userspace.Outbound.Enabled)
	return err
}

func validateTailscaleConfigCrossRefs(paths store.Paths, config *store.Root, cfg store.Config, routes []route.Route, pools []route.Pool, tsCfg store.TailscaleConfig) error {
	if err := tsCfg.Validate(); err != nil {
		return err
	}
	declared := tsCfg.DeclaredOutbounds()
	for _, p := range pools {
		for _, alias := range p.Tailscale {
			if _, ok := declared[alias]; !ok {
				return fmt.Errorf("%w: cannot remove or disable tailscale outbound %q while referenced by pool %q", store.ErrValidation, alias, p.Name)
			}
		}
	}
	for _, r := range routes {
		for _, alias := range r.Tailscale {
			if _, ok := declared[alias]; !ok {
				return fmt.Errorf("%w: cannot remove or disable tailscale outbound %q while referenced by route %q", store.ErrValidation, alias, r.Name)
			}
		}
	}
	routeNames := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		routeNames[r.Name] = struct{}{}
	}
	if err := store.ValidateTailscaleConfigCrossRefs(tsCfg, routeNames, cfg.Daemon.Listen, cfg.Core.ControllerListen); err != nil {
		return err
	}
	tsListen := tsCfg.ReservedOutboundListen()
	if tsListen != "" || len(tsCfg.Gate.Presets) > 0 {
		liveListen, err := EffectiveDaemonListen(paths)
		if err != nil {
			return err
		}
		if liveListen != "" && liveListen != cfg.Daemon.Listen {
			if err := store.ValidateTailscaleConfigCrossRefs(tsCfg, nil, liveListen, ""); err != nil {
				return err
			}
		}
		if tsListen != "" {
			if err := validateTailscaleOutboundPort(tsListen, cfg, liveListen, routes); err != nil {
				return err
			}
		}
	}
	if tsCfg.Userspace.Network.ControlProxy.EffectiveMode() == "route" {
		routing, subscriptions, err := tailscale.LoadControlProxyInputs(config, paths.CacheDir, routes, pools)
		if err != nil {
			return err
		}
		// Validate settings for future userspace activation as well as settings
		// for the current provider.
		proxyConfig := tsCfg
		proxyConfig.Mode = "userspace"
		if err := tailscale.ValidateControlProxyRoute(proxyConfig, routes, pools, cfg, routing, subscriptions); err != nil {
			return err
		}
		if slices.ContainsFunc(routes, func(r route.Route) bool {
			return r.Name == proxyConfig.Userspace.Network.ControlProxy.Route && r.Type == route.External
		}) {
			return validateExternalProxyPublication(paths, proxyConfig, routes)
		}
	}
	return nil
}

func validateExternalProxyPublication(paths store.Paths, cfg store.TailscaleConfig, routes []route.Route) error {
	state, err := paths.PrecheckStateOwnerReadOnly()
	if err != nil || state == nil {
		return err
	}
	defer state.Close()
	published, err := store.ReadRuntimeState(state, paths.ConfigDir)
	if err != nil {
		return err
	}
	gates, _, err := store.ReadGateRuntimeState(state)
	if err != nil {
		return err
	}
	var bundle store.SnapshotBundle
	if published.ActiveSnapshotID != "" {
		bundle, err = store.ReadSnapshot(state, published.ActiveSnapshotID)
		if err != nil {
			return err
		}
	}
	return tailscale.ValidateExternalControlProxyPublication(cfg, routes, published, gates, bundle)
}

func validateTailscaleOutboundPort(tsListen string, cfg store.Config, liveListen string, routes []route.Route) error {
	tsAP, err := store.ParseLoopbackAddrPort(tsListen)
	if err != nil {
		return err
	}
	for _, listen := range []string{cfg.Daemon.Listen, liveListen} {
		if daemonAP, err := store.ParseLoopbackAddrPort(listen); err == nil && daemonAP.Port() == tsAP.Port() {
			return fmt.Errorf("%w: tailscale userspace outbound shares port %d with daemon", store.ErrValidation, tsAP.Port())
		}
	}
	if ctrlAP, err := store.ParseLoopbackAddrPort(cfg.Core.ControllerListen); err == nil && ctrlAP.Port() == tsAP.Port() {
		return fmt.Errorf("%w: tailscale userspace outbound shares port %d with core controller", store.ErrValidation, tsAP.Port())
	}
	for _, r := range routes {
		if r.Type != route.External && r.ListenPort == tsAP.Port() {
			return fmt.Errorf("%w: tailscale userspace outbound shares port %d with route %q", store.ErrValidation, tsAP.Port(), r.Name)
		}
	}
	return nil
}

func tailscaleCLISecrets(paths store.Paths) []string {
	if paths.ConfigDir == "" {
		return nil
	}
	root, err := store.OpenRootReadOnly(paths.ConfigDir)
	if err != nil {
		return nil
	}
	defer root.Close()
	cfg, _, err := store.LoadTailscaleConfig(root)
	if err != nil {
		return nil
	}
	return cfg.ActiveAuthKeySecrets()
}

func (inv Invocation) writeTailscaleJSON(data any) error {
	return WriteSuccess(inv.Stdout, data, tailscaleCLISecrets(inv.Paths)...)
}

func authKeyFileStatus(path string) string {
	if path == "" {
		return "not_configured"
	}
	if _, err := store.ReadTailscaleAuthKeyFile(path); err != nil {
		return "invalid_or_unreadable"
	}
	return "configured_ok"
}

func tailscaleRedactedSummary(cfg store.TailscaleConfig, configured bool) map[string]any {
	coex := cfg.EffectiveCoexistence()
	extras := make([]map[string]any, 0, len(cfg.ExtraMihomoOutbounds))
	for _, ex := range cfg.ExtraMihomoOutbounds {
		extras = append(extras, map[string]any{
			"name":                       ex.Name,
			"proxy_name":                 "hoopa-ts-" + ex.Name,
			"hostname":                   ex.EffectiveHostname(),
			"control_url":                ex.ControlURL,
			"auth_key_file_status":       authKeyFileStatus(ex.AuthKeyFile),
			"ephemeral":                  ex.Ephemeral,
			"accept_routes":              ex.EffectiveAcceptRoutes(),
			"exit_node":                  ex.ExitNode,
			"exit_node_allow_lan_access": ex.ExitNodeAllowLAN,
			"magic_dns":                  ex.MagicDNS,
			"dns_domains":                ex.EffectiveDNSDomains(),
		})
	}
	return map[string]any{
		"configured": configured,
		"mode":       cfg.EffectiveMode(),
		"coexistence": map[string]any{
			"direct_tailnet_cidrs": coex.DirectTailnetCIDRs,
			"direct_ts_net_suffix": coex.DirectTSNetSuffix,
		},
		"userspace": map[string]any{
			"hostname":             cfg.Userspace.EffectiveHostname(),
			"control_url":          cfg.Userspace.ControlURL,
			"auth_key_file_status": authKeyFileStatus(cfg.Userspace.AuthKeyFile),
			"identity_mode":        cfg.Userspace.EffectiveIdentityMode(),
			"outbound": map[string]any{
				"enabled":                    cfg.Userspace.Outbound.Enabled,
				"listen":                     cfg.Userspace.Outbound.EffectiveListen(),
				"exit_node":                  cfg.Userspace.Outbound.ExitNode,
				"exit_node_allow_lan_access": cfg.Userspace.Outbound.ExitNodeAllowLAN,
				"accept_routes":              cfg.Userspace.Outbound.EffectiveAcceptRoutes(),
			},
			"network": map[string]any{
				"udp_port":           cfg.Userspace.Network.UDPPort,
				"no_logs_no_support": cfg.Userspace.Network.EffectiveNoLogsNoSupport(),
				"control_proxy": map[string]any{
					"mode":  cfg.Userspace.Network.ControlProxy.EffectiveMode(),
					"route": cfg.Userspace.Network.ControlProxy.Route,
				},
			},
		},
		"extra_mihomo_outbounds": extras,
	}
}

func printTailscaleConfig(inv Invocation, cfg store.TailscaleConfig, configured bool) error {
	if inv.JSON {
		return inv.writeTailscaleJSON(tailscaleRedactedSummary(cfg, configured))
	}
	coex := cfg.EffectiveCoexistence()
	var out strings.Builder
	fmt.Fprintf(&out, "Tailscale mode: %s (configured=%v)\n", cfg.EffectiveMode(), configured)
	fmt.Fprintf(&out, "Coexistence: direct_tailnet_cidrs=%v, direct_ts_net_suffix=%v\n", coex.DirectTailnetCIDRs, coex.DirectTSNetSuffix)
	if cfg.EffectiveMode() == "userspace" || cfg.Userspace.AuthKeyFile != "" {
		fmt.Fprintf(&out, "Userspace auth_key_file: %s\n", authKeyFileStatus(cfg.Userspace.AuthKeyFile))
	}
	if cfg.EffectiveMode() == "userspace" {
		fmt.Fprintf(&out, "Userspace: hostname=%s, identity=%s, outbound=%v (%s)\n",
			cfg.Userspace.EffectiveHostname(), cfg.Userspace.EffectiveIdentityMode(),
			cfg.Userspace.Outbound.Enabled, cfg.Userspace.Outbound.EffectiveListen())
		fmt.Fprintf(&out, "Network: udp_port=%d, control_proxy=%s", cfg.Userspace.Network.UDPPort, cfg.Userspace.Network.ControlProxy.EffectiveMode())
		if cfg.Userspace.Network.ControlProxy.Route != "" {
			fmt.Fprintf(&out, " (route=%s)", cfg.Userspace.Network.ControlProxy.Route)
		}
		fmt.Fprintln(&out)
	}
	if len(cfg.ExtraMihomoOutbounds) > 0 {
		fmt.Fprintln(&out, "Extra Mihomo outbounds:")
		for _, ex := range cfg.ExtraMihomoOutbounds {
			fmt.Fprintf(&out, "  %s (auth_key_file=%s)\n", ex.Name, authKeyFileStatus(ex.AuthKeyFile))
		}
	}
	_, err := fmt.Fprint(inv.Stdout, out.String())
	return err
}

// tailscaleOutboundCommand is expanded in Phase 7 (T034); keep a clean handler here.
func tailscaleOutboundCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("an outbound operation is required", tailscaleOutboundUsage)
	}
	op, rest := args[0], args[1:]
	switch op {
	case "list":
		if len(rest) != 0 {
			return commandUsage("outbound list takes no arguments", "hoopa tailscale outbound list")
		}
		lock, err := inv.Paths.LockConfig(false)
		if err != nil {
			return err
		}
		defer lock.Close()
		tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
		if err != nil {
			return err
		}
		if inv.JSON {
			return inv.writeTailscaleJSON(map[string]any{"outbounds": tailscaleRedactedSummary(tsCfg, true)["extra_mihomo_outbounds"]})
		}
		if len(tsCfg.ExtraMihomoOutbounds) == 0 {
			_, err = fmt.Fprintln(inv.Stdout, "No extra Mihomo Tailscale outbounds configured")
			return err
		}
		tw := opsTable(inv.Stdout)
		fmt.Fprintln(tw, "NAME\tPROXY\tEXIT_NODE\tMAGIC_DNS")
		for _, ex := range tsCfg.ExtraMihomoOutbounds {
			fmt.Fprintf(tw, "%s\thoopa-ts-%s\t%s\t%v\n", ex.Name, ex.Name, ex.ExitNode, ex.MagicDNS)
		}
		return tw.Flush()
	case "show":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return commandUsage("an outbound name is required", "hoopa tailscale outbound show <name>")
		}
		lock, err := inv.Paths.LockConfig(false)
		if err != nil {
			return err
		}
		defer lock.Close()
		tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(tsCfg.ExtraMihomoOutbounds, func(e store.ExtraMihomoOutbound) bool { return e.Name == rest[0] })
		if idx < 0 {
			return store.ControlError("not_found", fmt.Sprintf("tailscale outbound %q not found", rest[0]), map[string]any{"outbound": rest[0]})
		}
		ex := tsCfg.ExtraMihomoOutbounds[idx]
		if inv.JSON {
			summary := tailscaleRedactedSummary(tsCfg, true)["extra_mihomo_outbounds"].([]map[string]any)
			return inv.writeTailscaleJSON(map[string]any{"outbound": summary[idx]})
		}
		_, err = fmt.Fprintf(inv.Stdout, "Outbound: %s (proxy=hoopa-ts-%s, hostname=%s, exit_node=%s, magic_dns=%v)\n",
			ex.Name, ex.Name, ex.EffectiveHostname(), ex.ExitNode, ex.MagicDNS)
		return err
	case "remove":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return commandUsage("an outbound name is required", "hoopa tailscale outbound remove <name>")
		}
		name := rest[0]
		lock, cfg, routesFile, err := loadRouteView(inv.Paths, true)
		if err != nil {
			return err
		}
		defer lock.Close()
		poolsFile, err := route.LoadPools(lock)
		if err != nil {
			return err
		}
		tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(tsCfg.ExtraMihomoOutbounds, func(e store.ExtraMihomoOutbound) bool { return e.Name == name })
		if idx < 0 {
			return store.ControlError("not_found", fmt.Sprintf("tailscale outbound %q not found", name), map[string]any{"outbound": name})
		}
		tsCfg.ExtraMihomoOutbounds = slices.Delete(tsCfg.ExtraMihomoOutbounds, idx, idx+1)
		if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routesFile.Routes, poolsFile.Pools, tsCfg); err != nil {
			return err
		}
		if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
			return err
		}
		if err := lock.Close(); err != nil {
			return err
		}
		if inv.JSON {
			return inv.writeTailscaleJSON(map[string]any{"outbound": name})
		}
		_, err = fmt.Fprintf(inv.Stdout, "Removed tailscale outbound %q\n", name)
		return err
	case "add", "update":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return commandUsage("an outbound name is required", tailscaleSynopsis("outbound", op))
		}
		return tailscaleOutboundEdit(inv, op, rest[0], rest[1:])
	default:
		return commandUsage("unknown tailscale outbound operation", tailscaleOutboundUsage)
	}
}

func tailscaleOutboundEdit(inv Invocation, op, name string, args []string) error {
	synopsis := tailscaleSynopsis("outbound", op)
	flags := commandFlags("tailscale outbound " + op)
	hostname := flags.String("hostname", "", "DNS label hostname")
	controlURL := flags.String("control-url", "", "optional https:// Headscale URL")
	authKeyFile := flags.String("auth-key-file", "", "owner-only 0600 auth key file path")
	clearAuthKey := flags.Bool("clear-auth-key-file", false, "clear auth_key_file")
	ephemeral := flags.String("ephemeral", "", "ephemeral node (true|false)")
	acceptRoutes := flags.String("accept-routes", "", "accept subnet routes (true|false)")
	exitNode := flags.String("exit-node", "", "Tailnet exit node IP/hostname")
	clearExitNode := flags.Bool("clear-exit-node", false, "clear exit_node")
	exitNodeAllowLAN := flags.String("exit-node-allow-lan", "", "allow LAN access with exit node (true|false)")
	magicDNS := flags.String("magic-dns", "", "enable internal ts:// MagicDNS (true|false)")
	clearDNSDomains := flags.Bool("clear-dns-domains", false, "clear dns_domains")
	var dnsDomains []string
	flags.Func("dns-domain", "MagicDNS domain suffix (repeatable)", func(v string) error {
		dnsDomains = append(dnsDomains, v)
		return nil
	})
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid tailscale outbound flags", synopsis)
	}
	if *clearAuthKey && flagPresent(flags, "auth-key-file") {
		return commandUsage("cannot combine --auth-key-file with --clear-auth-key-file", synopsis)
	}
	if *clearExitNode && flagPresent(flags, "exit-node") {
		return commandUsage("cannot combine --exit-node with --clear-exit-node", synopsis)
	}
	if *clearDNSDomains && len(dnsDomains) > 0 {
		return commandUsage("cannot combine --dns-domain with --clear-dns-domains", synopsis)
	}

	lock, cfg, routesFile, err := loadRouteView(inv.Paths, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	tsCfg, _, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return err
	}
	tsCfg.SchemaVersion = store.SchemaVersion
	idx := slices.IndexFunc(tsCfg.ExtraMihomoOutbounds, func(e store.ExtraMihomoOutbound) bool { return e.Name == name })
	var entry store.ExtraMihomoOutbound
	if op == "add" {
		if idx >= 0 {
			return fmt.Errorf("%w: duplicate tailscale outbound %q", store.ErrValidation, name)
		}
		entry = store.ExtraMihomoOutbound{Name: name}
	} else {
		if idx < 0 {
			return store.ControlError("not_found", fmt.Sprintf("tailscale outbound %q not found", name), map[string]any{"outbound": name})
		}
		entry = tsCfg.ExtraMihomoOutbounds[idx]
	}

	if flagPresent(flags, "hostname") {
		entry.Hostname = *hostname
	}
	if flagPresent(flags, "control-url") {
		entry.ControlURL = *controlURL
	}
	if *clearAuthKey {
		entry.AuthKeyFile = ""
	}
	if flagPresent(flags, "auth-key-file") {
		entry.AuthKeyFile = *authKeyFile
	}
	if flagPresent(flags, "ephemeral") {
		v, err := strconv.ParseBool(*ephemeral)
		if err != nil {
			return fmt.Errorf("%w: --ephemeral must be true or false", store.ErrValidation)
		}
		entry.Ephemeral = v
	}
	if flagPresent(flags, "accept-routes") {
		v, err := strconv.ParseBool(*acceptRoutes)
		if err != nil {
			return fmt.Errorf("%w: --accept-routes must be true or false", store.ErrValidation)
		}
		entry.AcceptRoutes = &v
	}
	if *clearExitNode {
		entry.ExitNode = ""
		entry.ExitNodeAllowLAN = false
	}
	if flagPresent(flags, "exit-node") {
		entry.ExitNode = *exitNode
	}
	if flagPresent(flags, "exit-node-allow-lan") {
		v, err := strconv.ParseBool(*exitNodeAllowLAN)
		if err != nil {
			return fmt.Errorf("%w: --exit-node-allow-lan must be true or false", store.ErrValidation)
		}
		entry.ExitNodeAllowLAN = v
	}
	if flagPresent(flags, "magic-dns") {
		v, err := strconv.ParseBool(*magicDNS)
		if err != nil {
			return fmt.Errorf("%w: --magic-dns must be true or false", store.ErrValidation)
		}
		entry.MagicDNS = v
	}
	if *clearDNSDomains {
		entry.DNSDomains = nil
	} else if len(dnsDomains) > 0 {
		entry.DNSDomains = dnsDomains
	}

	if entry.AuthKeyFile != "" {
		if _, err := store.ReadTailscaleAuthKeyFile(entry.AuthKeyFile); err != nil {
			return err
		}
	}
	if op == "add" {
		tsCfg.ExtraMihomoOutbounds = append(tsCfg.ExtraMihomoOutbounds, entry)
	} else {
		tsCfg.ExtraMihomoOutbounds[idx] = entry
	}
	if err := validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routesFile.Routes, poolsFile.Pools, tsCfg); err != nil {
		return err
	}
	if err := store.WriteTailscaleConfig(lock.Root(), tsCfg); err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		outIdx := slices.IndexFunc(tsCfg.ExtraMihomoOutbounds, func(e store.ExtraMihomoOutbound) bool { return e.Name == name })
		summary := tailscaleRedactedSummary(tsCfg, true)["extra_mihomo_outbounds"].([]map[string]any)
		return inv.writeTailscaleJSON(map[string]any{"outbound": summary[outIdx]})
	}
	verb := "Updated"
	if op == "add" {
		verb = "Added"
	}
	_, err = fmt.Fprintf(inv.Stdout, "%s tailscale outbound %q\n", verb, name)
	return err
}
