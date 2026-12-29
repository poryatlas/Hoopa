package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

const (
	gateUsage       = "hoopa gate <open|list|status|audit|reap|extend|close|login|logout|logs> [args...]"
	gateOpenUsage   = "hoopa gate open <name> (--target <addr> | --route <route> | --preset <preset>) [--proto https|http|tcp] [--port <1..65535>] [--path </prefix>] [--ttl <dur>]"
	gateListUsage   = "hoopa gate list [--offline]"
	gateStatusUsage = "hoopa gate status [--netcheck | --offline] [--timeout <1s..60s>]"
	gateExtendUsage = "hoopa gate extend (<name> | --all) --ttl <dur>"
	gateCloseUsage  = "hoopa gate close (<name> | --all)"
	gateLoginUsage  = "hoopa gate login [--no-wait] [--timeout <5s..300s>]"
	gateLogoutUsage = "hoopa gate logout"
	gateLogsUsage   = "hoopa gate logs [--lines <1..1000>]"
)

func gateSynopsis(op string) string {
	switch op {
	case "audit", "reap":
		return "hoopa gate " + op
	case "open":
		return gateOpenUsage
	case "list":
		return gateListUsage
	case "status":
		return gateStatusUsage
	case "extend":
		return gateExtendUsage
	case "close":
		return gateCloseUsage
	case "login":
		return gateLoginUsage
	case "logout":
		return gateLogoutUsage
	case "logs":
		return gateLogsUsage
	default:
		return gateUsage
	}
}

func (a App) gateCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a gate subcommand is required", gateUsage)
	}
	op, rest := args[0], args[1:]
	switch op {
	case "audit", "reap":
		if len(rest) > 0 {
			return commandUsage("No arguments expected", gateSynopsis(op))
		}
		return a.gateAudit(inv, op)
	case "open":
		return a.gateOpenCommand(inv, rest)
	case "list":
		return a.gateListCommand(inv, rest)
	case "status":
		return a.gateStatusCommand(inv, rest)
	case "extend":
		return a.gateExtendCommand(inv, rest)
	case "close":
		return a.gateCloseCommand(inv, rest)
	case "login":
		return a.gateLoginCommand(inv, rest)
	case "logout":
		return a.gateLogoutCommand(inv, rest)
	case "logs":
		return a.gateLogsCommand(inv, rest)
	default:
		return commandUsage("unknown gate subcommand", gateUsage)
	}
}

func (a App) gateOpenCommand(inv Invocation, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return commandUsage("a gate mapping name is required", gateOpenUsage)
	}
	name := args[0]
	for _, arg := range args[1:] {
		if arg == "--funnel" || strings.HasPrefix(arg, "--funnel=") {
			return store.ControlError("gate_target_forbidden", "public Tailscale Funnel is unconditionally forbidden in Hoopa v0.3; Gates are private Tailnet serve only", nil)
		}
	}
	flags := commandFlags("gate open")
	var req tailscale.OpenRequest
	req.Name = name
	var portStr string
	flags.StringVar(&req.Target, "target", "", "loopback target address")
	flags.StringVar(&req.Route, "route", "", "published Hoopa route name")
	flags.StringVar(&req.Preset, "preset", "", "preset name from config/tailscale.yaml")
	flags.StringVar(&req.Proto, "proto", "", "https, http, or tcp")
	flags.StringVar(&portStr, "port", "", "exposed Tailnet port (1..65535)")
	flags.StringVar(&req.Path, "path", "", "HTTP/HTTPS URL path prefix")
	flags.StringVar(&req.TTL, "ttl", "", "lease TTL duration (e.g. 2h)")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate open flags", gateOpenUsage)
	}
	sourceFlags := 0
	for _, flag := range []string{"target", "route", "preset"} {
		if flagPresent(flags, flag) {
			sourceFlags++
		}
	}
	if sourceFlags != 1 || tailscale.ValidateOpenSource(req) != nil {
		return commandUsage("specify exactly one of --target, --route, or --preset", gateOpenUsage)
	}
	if flagPresent(flags, "port") {
		n, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("%w: --port must be 1..65535", store.ErrValidation)
		}
		req.Port = uint16(n)
	}

	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(35 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodPost, "/v1/gate/open", req)
	if err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	var res tailscale.OpenResult
	if err := json.Unmarshal(data, &res); err != nil {
		return err
	}
	_, err = fmt.Fprintf(inv.Stdout, "Opened gate %q (%s -> %s, expires %s)\nPrivate Tailnet only. Hoopa schedules removal. Background Serve may persist during a daemon outage. Verify with hoopa gate audit.\n",
		res.Lease.Name, gateLeaseAddress(res.Lease, nil), res.Lease.Target, res.Lease.ExpiresAt.Format(time.RFC3339))
	return err
}

func (a App) gateListCommand(inv Invocation, args []string) error {
	flags := commandFlags("gate list")
	offline := flags.Bool("offline", false, "read persisted state/gate-state.json without RPC")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate list flags", gateListUsage)
	}
	var rep tailscale.DiagnosticReport
	var err error
	if *offline {
		rep, err = readOfflineGateReport(inv.Paths)
	} else {
		ctx, cancel := inv.v2CommandContext(15 * time.Second)
		defer cancel()
		rep, err = a.fetchGateStatus(ctx, inv.Paths, false, 0)
	}
	if err != nil {
		return err
	}
	count := doctor.ActiveGateLeaseCount(&rep)
	cleanup := doctor.GateCleanupCheck(rep.Advisories, rep.Leases)
	if inv.JSON {
		data := map[string]any{"mode": rep.Mode, "leases": rep.Leases, "active_gate_leases": count}
		if count == nil || cleanup != nil {
			data["advisories"] = rep.Advisories
		}
		if cleanup != nil {
			data["gate_cleanup"] = cleanup
			if rep.CleanupFailedGateLeases > 0 {
				data["cleanup_failed_gate_leases"] = rep.CleanupFailedGateLeases
			}
		}
		return inv.writeTailscaleJSON(data)
	}
	var out strings.Builder
	if count == nil {
		fmt.Fprintf(&out, "Active Gate leases: unknown (%s)\n", doctor.GateStateUnavailable)
	} else if cleanup != nil {
		fmt.Fprintf(&out, "Active Gate leases: %d\n", *count)
	}
	printGateCleanupWarning(&out, cleanup)
	if _, err := fmt.Fprint(inv.Stdout, out.String()); err != nil || count == nil {
		return err
	}
	return printGateLeaseTable(inv, rep.Leases, rep.Node.TailscaleIPs)
}

func (a App) gateStatusCommand(inv Invocation, args []string) error {
	flags := commandFlags("gate status")
	netcheck := flags.Bool("netcheck", false, "run live tailscale netcheck probe")
	offline := flags.Bool("offline", false, "read persisted local state only")
	timeoutStr := flags.String("timeout", "10s", "command timeout (1s..60s)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate status flags", gateStatusUsage)
	}
	if *offline && *netcheck {
		return commandUsage("--offline cannot be combined with --netcheck", gateStatusUsage)
	}
	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil || timeout < time.Second || timeout > 60*time.Second {
		return commandUsage("--timeout must be between 1s and 60s", gateStatusUsage)
	}
	ctx, cancel := inv.v2CommandContext(timeout)
	defer cancel()
	var rep tailscale.DiagnosticReport
	if *offline {
		rep, err = readOfflineGateReport(inv.Paths)
	} else {
		rep, err = a.fetchGateStatus(ctx, inv.Paths, *netcheck, timeout)
		if err != nil && !*netcheck && describeError(err).Code == "daemon_offline" {
			rep, err = readOfflineGateReport(inv.Paths)
			rep.Advisories = append(rep.Advisories, "daemon_unavailable")
		}
	}
	if err != nil {
		return err
	}
	rep.SetAmbientProxyAdvisory(os.Environ())
	if inv.JSON {
		return inv.writeTailscaleJSON(rep)
	}
	return printGateStatus(inv, rep)
}

func (a App) fetchGateStatus(ctx context.Context, paths store.Paths, netcheck bool, timeout time.Duration) (tailscale.DiagnosticReport, error) {
	var rep tailscale.DiagnosticReport
	client, err := a.openControlClient(paths)
	if err != nil {
		return rep, err
	}
	q := url.Values{}
	if timeout > 0 {
		q.Set("timeout_ms", strconv.FormatInt(timeout.Milliseconds(), 10))
	}
	if netcheck {
		q.Set("netcheck", "true")
	}
	data, err := client.call(ctx, http.MethodGet, withQuery("/v1/gate/status", q), nil)
	if err != nil {
		return rep, err
	}
	wire := struct {
		*tailscale.DiagnosticReport
		ActiveGateLeases *int `json:"active_gate_leases"`
	}{DiagnosticReport: &rep}
	if err := json.Unmarshal(data, &wire); err != nil {
		return rep, err
	}
	unavailable := slices.Contains(rep.Advisories, doctor.GateStateUnavailable)
	if wire.ActiveGateLeases == nil || unavailable {
		if !unavailable {
			rep.Advisories = append(rep.Advisories, doctor.GateStateUnavailable)
		}
		rep.Leases, rep.EarliestGateExpiry = nil, nil
	} else {
		rep.ActiveGateLeases = *wire.ActiveGateLeases
	}
	return rep, nil
}

func (a App) gateExtendCommand(inv Invocation, args []string) error {
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	flags := commandFlags("gate extend")
	all := flags.Bool("all", false, "extend all active gate leases")
	ttl := flags.String("ttl", "", "new TTL from now")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate extend flags", gateExtendUsage)
	}
	if (name == "") == !*all || strings.TrimSpace(*ttl) == "" {
		return commandUsage("specify (<name> | --all) and --ttl <dur>", gateExtendUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodPost, "/v1/gate/extend", map[string]any{
		"name": name, "all": *all, "ttl": *ttl,
	})
	if err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	var res struct {
		Leases []tailscale.LeaseView `json:"leases"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return err
	}
	_, err = fmt.Fprintf(inv.Stdout, "Extended %d gate lease(s)\n", len(res.Leases))
	return err
}

func (a App) gateCloseCommand(inv Invocation, args []string) error {
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	flags := commandFlags("gate close")
	all := flags.Bool("all", false, "close all active gate leases")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate close flags", gateCloseUsage)
	}
	if (name == "") == !*all {
		return commandUsage("specify exactly one of <name> or --all", gateCloseUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(30 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodPost, "/v1/gate/close", map[string]any{
		"name": name, "all": *all,
	})
	if err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	var res tailscale.CloseResult
	if err := json.Unmarshal(data, &res); err != nil {
		return err
	}
	_, err = fmt.Fprintf(inv.Stdout, "Closed %d gate lease(s) (remaining=%d, daemon_stopped=%v)\n",
		len(res.Closed), res.RemainingLeases, res.DaemonStopped)
	return err
}

func (a App) gateLoginCommand(inv Invocation, args []string) error {
	flags := commandFlags("gate login")
	noWait := flags.Bool("no-wait", false, "return immediately with AuthURL instead of waiting")
	timeoutStr := flags.String("timeout", "60s", "login wait timeout (5s..300s)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate login flags", gateLoginUsage)
	}
	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil || timeout < 5*time.Second || timeout > 300*time.Second {
		return commandUsage("--timeout must be between 5s and 300s", gateLoginUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(timeout)
	defer cancel()
	var attemptID string
	abandon := func() error {
		if attemptID == "" {
			return nil
		}
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		_, err := client.call(cleanup, http.MethodPost, "/v1/gate/login", map[string]any{
			"cancel": true, "login_attempt_id": attemptID,
		})
		return err
	}
	data, err := client.call(ctx, http.MethodPost, "/v1/gate/login", map[string]any{
		"wait":        false,
		"timeout_sec": int(timeout.Seconds()),
	})
	if err != nil {
		if !*noWait && ctx.Err() != nil {
			return errors.Join(gateLoginWaitError(ctx), abandon())
		}
		return err
	}
	var res tailscale.LoginResult
	if err := json.Unmarshal(data, &res); err != nil {
		return err
	}
	if res.Provider == "userspace" && res.ProviderState == "needs_login" {
		attemptID = res.LoginAttemptID
	}
	var shownURL string
	printAuthURL := func() error {
		if res.AuthURL == nil || *res.AuthURL == "" || *res.AuthURL == shownURL || res.ProviderState == "running" {
			return nil
		}
		shownURL = store.Redact(*res.AuthURL, tailscaleCLISecrets(inv.Paths)...)
		if inv.JSON && *noWait {
			return nil
		}
		out := inv.Stdout
		if inv.JSON {
			out = inv.Stderr
		}
		_, err := fmt.Fprintf(out, "Authenticate at: %s\nState: %s\n", shownURL, res.ProviderState)
		return err
	}
	if err := printAuthURL(); err != nil {
		if !*noWait {
			return errors.Join(err, abandon())
		}
		return err
	}
	if !*noWait && attemptID != "" {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for res.ProviderState != "running" {
			select {
			case <-ctx.Done():
				return errors.Join(gateLoginWaitError(ctx), abandon())
			case <-ticker.C:
				status, err := client.call(ctx, http.MethodGet, "/v1/gate/status", nil)
				if err != nil {
					if ctx.Err() != nil {
						return errors.Join(gateLoginWaitError(ctx), abandon())
					}
					return errors.Join(err, abandon())
				}
				var report tailscale.DiagnosticReport
				if err := json.Unmarshal(status, &report); err != nil {
					return errors.Join(err, abandon())
				}
				res = tailscale.LoginResult{
					Provider:      res.Provider,
					ProviderState: report.ProviderState, AuthURL: report.AuthURL,
					DNSName: report.Node.DNSName, TailscaleIPs: report.Node.TailscaleIPs,
				}
				if err := printAuthURL(); err != nil {
					return errors.Join(err, abandon())
				}
			}
		}
		data, err = json.Marshal(res)
		if err != nil {
			return err
		}
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	if shownURL != "" && res.ProviderState != "running" {
		return nil
	}
	_, err = fmt.Fprintf(inv.Stdout, "Tailscale state: %s (dns=%s, ips=%s)\n",
		res.ProviderState, res.DNSName, strings.Join(res.TailscaleIPs, ","))
	return err
}

func gateLoginWaitError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return store.ControlError("request_timeout", "timed out waiting for interactive Tailscale login", nil)
	}
	return context.Cause(ctx)
}

func (a App) gateLogoutCommand(inv Invocation, args []string) error {
	if len(args) != 0 {
		return commandUsage("gate logout takes no arguments", gateLogoutUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(30 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodPost, "/v1/gate/logout", struct{}{})
	if err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	_, err = fmt.Fprintln(inv.Stdout, "Logged out userspace Tailscale node and revoked all active gates")
	return err
}

func (a App) gateLogsCommand(inv Invocation, args []string) error {
	flags := commandFlags("gate logs")
	lines := flags.Int("lines", 100, "number of trailing log lines (1..1000)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid gate logs flags", gateLogsUsage)
	}
	if *lines < 1 || *lines > 1000 {
		return commandUsage("--lines must be between 1 and 1000", gateLogsUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	q := url.Values{"lines": {strconv.Itoa(*lines)}}
	data, err := client.call(ctx, http.MethodGet, withQuery("/v1/gate/logs", q), nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	var res struct {
		Lines []string `json:"lines"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return err
	}
	for _, line := range res.Lines {
		if _, err := fmt.Fprintln(inv.Stdout, line); err != nil {
			return err
		}
	}
	return nil
}

func readOfflineGateReport(paths store.Paths) (tailscale.DiagnosticReport, error) {
	report, err := doctor.EvaluateTailscale(context.Background(), paths, doctor.TailscaleOptions{
		Explicit: true, Offline: true,
	})
	if err != nil {
		return tailscale.DiagnosticReport{}, err
	}
	return *report, nil
}

func gateLeaseAddress(lease tailscale.LeaseView, ips []string) string {
	if lease.URL != "" {
		return lease.URL
	}
	port := strconv.Itoa(int(lease.Port))
	if lease.Proto == "tcp" {
		for _, ip := range ips {
			if addr, err := netip.ParseAddr(ip); err == nil {
				return "tcp://" + net.JoinHostPort(addr.String(), port)
			}
		}
		return "<unavailable>:" + port
	}
	path := lease.Path
	if path == "" {
		path = "/"
	}
	return lease.Proto + "://<magicdns-unavailable>:" + port + path
}

func printGateCleanupWarning(out io.Writer, cleanup *doctor.Check) {
	if cleanup != nil && cleanup.Hint != nil {
		fmt.Fprintf(out, "  Warning (%s): %s\n", cleanup.Reason, *cleanup.Hint)
	}
}

func printGateLeaseTable(inv Invocation, leases []tailscale.LeaseView, ips []string) error {
	if len(leases) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No active gate leases")
		return err
	}
	tw := opsTable(inv.Stdout)
	fmt.Fprintln(tw, "NAME\tPROTO\tPORT\tPATH\tTARGET\tEXPIRES\tREMAINING\tURL\tCLEANUP")
	for _, l := range leases {
		p := l.Path
		if p == "" {
			p = "-"
		}
		cleanup := "-"
		if l.CleanupFailed {
			cleanup = "cleanup_failed"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%ds\t%s\t%s\n",
			opsCell(l.Name), l.Proto, l.Port, opsCell(p), opsCell(l.Target),
			l.ExpiresAt.Format(time.RFC3339), l.RemainingSec, opsCell(gateLeaseAddress(l, ips)), cleanup)
	}
	return tw.Flush()
}

func printGateStatus(inv Invocation, rep tailscale.DiagnosticReport) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Tailscale mode: %s (state=%s)\n", rep.Mode, rep.ProviderState)
	if rep.AuthURL != nil && *rep.AuthURL != "" {
		fmt.Fprintf(&out, "Auth URL: %s\n", *rep.AuthURL)
	}
	if rep.Node.DNSName != "" || len(rep.Node.TailscaleIPs) > 0 {
		fmt.Fprintf(&out, "Node: dns=%s ips=%s\n",
			rep.Node.DNSName, strings.Join(rep.Node.TailscaleIPs, ","))
	}
	printTailscaleOutbound(&out, rep.Node)
	count := doctor.ActiveGateLeaseCount(&rep)
	cleanup := doctor.GateCleanupCheck(rep.Advisories, rep.Leases)
	if count == nil {
		fmt.Fprintln(&out, "Active Gate leases: unknown")
	} else if rep.EarliestGateExpiry != nil {
		fmt.Fprintf(&out, "Active Gate leases: %d (earliest expiry %s)\n", *count, rep.EarliestGateExpiry.Format(time.RFC3339))
	} else if cleanup != nil {
		fmt.Fprintf(&out, "Active Gate leases: %d\n", *count)
	}
	printGateCleanupWarning(&out, cleanup)
	fmt.Fprintf(&out, "Coexistence: host_socket=%v direct_cidrs=%v direct_ts_net=%v\n",
		rep.Coexistence.HostSocketPresent, rep.Coexistence.DirectTailnetCIDRs, rep.Coexistence.DirectTSNetSuffix)
	if rep.ControlProxy.Mode == "route" {
		fmt.Fprintf(&out, "Control proxy: route=%s (status=%s; accelerates control-plane and DERP TCP only)\n",
			rep.ControlProxy.Route, rep.ControlProxy.RouteStatus)
	}
	if rep.Connectivity != nil {
		c := rep.Connectivity
		fmt.Fprintf(&out, "Connectivity: udp=%s ipv4=%s ipv6=%s symmetric_nat=%s captive_portal=%s preferred_derp=%d\n",
			doctorValue(c.UDP), doctorValue(c.IPv4), doctorValue(c.IPv6), doctorValue(c.SymmetricNAT), doctorValue(c.CaptivePortal), c.PreferredDERP)
		if c.NetcheckError != "" {
			fmt.Fprintf(&out, "  Netcheck: %s\n", c.NetcheckError)
		}
		printDERPLatencies(&out, c)
		for _, p := range c.ActivePeers {
			fmt.Fprintf(&out, "  peer %s: %s\n", gatePeerName(p), gatePeerPath(p))
		}
	}
	if len(rep.Advisories) > 0 {
		fmt.Fprintf(&out, "Advisories: %s\n", strings.Join(rep.Advisories, ", "))
	}
	if _, err := fmt.Fprint(inv.Stdout, out.String()); err != nil {
		return err
	}
	if count == nil {
		return nil
	}
	return printGateLeaseTable(inv, rep.Leases, rep.Node.TailscaleIPs)
}

func gatePeerName(p tailscale.PeerPathSummary) string {
	for _, name := range []string{p.DNSName, p.HostName} {
		if strings.TrimSpace(name) != "" {
			return opsCell(name)
		}
	}
	if len(p.TailscaleIPs) != 0 {
		return opsCell(p.TailscaleIPs[0])
	}
	return "<unavailable>"
}

func gatePeerPath(p tailscale.PeerPathSummary) string {
	switch p.Mode {
	case "direct":
		return fmt.Sprintf("direct (%s)", p.CurAddr)
	case "peer-relay":
		return fmt.Sprintf("peer-relay (%s)", p.PeerRelay)
	case "derp":
		return fmt.Sprintf("DERP(%s)", p.Relay)
	default:
		return p.Mode
	}
}

func printTailscaleOutbound(out io.Writer, node tailscale.NodeSummary) {
	activity := "inactive"
	if node.OutboundActive {
		activity = "active"
	}
	fmt.Fprintf(out, "  Outbound: %s", activity)
	if node.OutboundListen != "" {
		fmt.Fprintf(out, " (listen %s)", node.OutboundListen)
	}
	fmt.Fprintln(out)
}

func printDERPLatencies(out io.Writer, c *tailscale.ConnectivitySummary) {
	for _, region := range slices.Sorted(maps.Keys(c.DERPLatenciesMS)) {
		fmt.Fprintf(out, "    DERP region %s: %g ms\n", opsCell(region), c.DERPLatenciesMS[region])
	}
}

func (a App) gateAudit(inv Invocation, op string) error {
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	method := http.MethodGet
	var body any
	if op == "reap" {
		method = http.MethodPost
		body = struct{}{}
	}
	data, err := client.call(ctx, method, "/v1/gate/"+op, body)
	if err != nil {
		return err
	}
	if inv.JSON {
		return inv.writeTailscaleJSON(data)
	}
	var report tailscale.Audit
	if err := json.Unmarshal(data, &report); err != nil {
		return err
	}
	fmt.Fprintf(inv.Stdout, "Serve %s verified=%t cleanup_pending=%t at %s\n", report.Mode, report.Verified, report.CleanupPending, report.ObservedAt.Format(time.RFC3339))
	for _, m := range report.Mappings {
		fmt.Fprintf(inv.Stdout, "  %s %s due=%t\n", store.RedactIdentifier(m.Name), m.State, m.Due)
	}
	return nil
}
