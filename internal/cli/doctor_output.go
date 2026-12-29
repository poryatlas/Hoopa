package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// Render errors while the invocation deadline and signal handler are still
// active. Returning reportedExit prevents a second write after a partial one.
func reportDoctorError(ctx context.Context, inv Invocation, err error) error {
	var buf bytes.Buffer
	out := inv.Stderr
	if inv.JSON {
		out = inv.Stdout
	}
	code := (App{Stdout: &buf, Stderr: &buf}).report(inv.JSON, err)
	if writeErr := writeDoctor(ctx, out, buf.Bytes(), code == ExitInterrupted); writeErr != nil {
		return writeErr
	}
	return reportedExit(code)
}

// Keep cancellation active through the last write. An interruption or
// timeout may still deliver its terminal message if the output is ready,
// but must never wait for an SSH terminal or downstream reader to drain.
func writeDoctor(ctx context.Context, out io.Writer, data []byte, interruption bool) error {
	file, ok := out.(*os.File)
	if !ok {
		if n, err := out.Write(data); err != nil || n != len(data) {
			return reportedExit(ExitRuntime)
		}
		return nil
	}
	fd := int(file.Fd())
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return reportedExit(ExitRuntime)
	}
	kind := st.Mode & unix.S_IFMT
	if kind == unix.S_IFIFO || kind == unix.S_IFCHR && isDoctorTerminal(fd) {
		// Open a separate file description. Setting O_NONBLOCK on a dup
		// would also change the flags of the invoking shell.
		private, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
		if err == nil {
			defer unix.Close(private)
			fd = private
		} else if kind == unix.S_IFCHR {
			return reportedExit(ExitRuntime)
		}
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for len(data) > 0 {
		if ctx.Err() == context.Canceled && !interruption {
			return reportedExit(ExitInterrupted)
		}
		// A FIFO inherited from a different owner may not be reopenable.
		// Keep each write within Linux PIPE_BUF after checking readiness.
		ready, err := unix.Poll(poll, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || ready > 0 && poll[0].Revents&unix.POLLOUT == 0 {
			return reportedExit(ExitRuntime)
		}
		if ready > 0 {
			block := data[:min(4096, len(data))]
			var n int
			if kind == unix.S_IFSOCK {
				n, err = unix.SendmsgN(fd, block, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
			} else {
				n, err = unix.Write(fd, block)
			}
			switch {
			case n > 0:
				data = data[n:]
				continue
			case errors.Is(err, unix.EINTR):
				continue
			case !errors.Is(err, unix.EAGAIN):
				return reportedExit(ExitRuntime)
			}
		}
		select {
		case <-ctx.Done():
			if ctx.Err() == context.Canceled {
				return reportedExit(ExitInterrupted)
			}
			return reportedExit(ExitRuntime)
		case <-time.After(5 * time.Millisecond):
		}
	}
	return nil
}

func isDoctorTerminal(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return err == nil
}

func reportDoctor(ctx context.Context, inv Invocation, r doctor.Report, o doctorOptions) error {
	r.ObservedAt = time.Now().UTC()
	outcome := r.Reduce()
	var buf bytes.Buffer
	if inv.JSON {
		var secrets []string
		if r.Tailscale != nil {
			secrets = tailscaleCLISecrets(inv.Paths)
		}
		if err := WriteSuccess(&buf, r, secrets...); err != nil {
			return reportDoctorError(ctx, inv, err)
		}
	} else {
		printDoctor(&buf, r)
	}
	if ctx.Err() == context.Canceled {
		return reportDoctorError(ctx, inv, context.Cause(ctx))
	}
	if err := writeDoctor(ctx, inv.Stdout, buf.Bytes(), false); err != nil {
		return err
	}
	// Only a successfully rendered report can yield a strict postcondition.
	if o.strict {
		rows := map[string]store.RouteReadiness{}
		for _, row := range r.Routes {
			v := store.RouteReadiness{}
			if row.Readiness != nil && row.Ingress.Status == "pass" {
				v = *row.Readiness
			}
			rows[row.Name] = v
		}
		if err := requireReady(rows, o.route); err != nil {
			return err
		}
	}
	switch outcome {
	case doctor.RouteUnavailable:
		return reportedExit(ExitRouteUnavailable)
	case doctor.Finding:
		return reportedExit(ExitRuntime)
	default:
		return nil
	}
}

func doctorValue[T any](p *T) string {
	if p == nil {
		return "unknown"
	}
	if stamp, ok := any(*p).(time.Time); ok {
		return stamp.UTC().Format(time.RFC3339)
	}
	return fmt.Sprint(*p)
}
func printDoctor(out *bytes.Buffer, r doctor.Report) {
	check := func(label string, c doctor.Check) {
		fmt.Fprintf(out, "  %s  %s/%s", label, c.Status, c.Reason)
		if c.Hint != nil {
			fmt.Fprintf(out, "  %s", *c.Hint)
		}
		fmt.Fprintln(out)
	}
	nodes := func(n doctor.NodeSignal) {
		fmt.Fprintf(out, "  Nodes  %s", n.Status)
		if n.NodeDetails != nil {
			fmt.Fprintf(out, "/%s  last probe %s", n.Reason, doctorValue(n.LastProbeAt))
		}
		fmt.Fprintln(out)
		if n.NodeDetails != nil && n.Reason == doctor.PrivateTailscaleOutbound {
			fmt.Fprintln(out, "    Private Tailscale outbounds are exempt from public internet probes.")
		}
	}
	fmt.Fprintf(out, "Doctor %s  %s  %s  %s\n", r.Scope, r.Mode, r.Overall, r.ObservedAt.Format(time.RFC3339))
	fmt.Fprintf(out, "Health source %s  observed %s  published %s\n", r.Source, doctorValue(r.EvidenceAt), doctorValue(r.PublishedAt))
	if r.Target != nil {
		fmt.Fprintln(out, "Target", *r.Target)
	}
	for _, code := range r.Advisories {
		if code == "resident_reuse_possible" {
			fmt.Fprintln(out, envfmt.ResidentReuseAdvisory)
			continue
		}
		fmt.Fprintln(out, code)
	}
	if r.Scope == "overview" {
		fmt.Fprintln(out, "Inspect one route with hoopa doctor --route <name>.")
	}
	printNotifyHealth(out, r.Notify)
	fmt.Fprintf(out, "Routes (%d)\n", len(r.Routes))
	for _, row := range r.Routes {
		fmt.Fprintf(out, "%s  %s  port %s\n", row.Name, doctorValue(row.Type), doctorValue(row.Port))
		check("Availability", row.Availability)
		check("Ingress", row.Ingress)
		if row.Readiness != nil {
			fmt.Fprintln(out, "  ", localReadiness(*row.Readiness))
		}
		nodes(row.NodeAvailability)
		if s := row.Snapshot; s != nil {
			fmt.Fprintf(out, "  Snapshot %s  generation %d  verified %s\n", s.ID, s.Generation, doctorValue(s.VerifiedAt))
			check("Membership", s.Membership)
			for _, sub := range s.Subscriptions {
				fmt.Fprintf(out, "    %s  active age (s) %s (%s)  health %s\n", sub.Name, doctorValue(sub.ActiveAgeSeconds), sub.AgeReason, sub.HealthMatch)
			}
		}
		check("Probe", row.Probe.Check)
		if row.Probe.IP != nil {
			fmt.Fprintf(out, "    Exit IP %s  region %s\n", *row.Probe.IP, doctorValue(row.Probe.Region))
		}
		label := "client path " + row.ClientPath.Verdict
		if row.ClientPath.Disposition != nil {
			label += " (" + *row.ClientPath.Disposition + ")"
		}
		check(label, row.ClientPath.Check)
		check("Self-check", row.SelfCheck.Check)
		if r.Mode == "self_check" {
			fmt.Fprintf(out, "    Baseline %s  trial %s\n", row.SelfCheck.Baseline, row.SelfCheck.Trial)
		}
	}
	fmt.Fprintf(out, "Subscriptions (%d)\n", len(r.Subscriptions))
	for _, h := range r.Subscriptions {
		q, f := h.PlanQuota, h.RefreshHealth
		fmt.Fprintf(out, "%s  plan %s  expiry %s  expires in (s) %s  estimated remaining (bytes) %s  snapshot age (s) %s\n", h.Name, q.Status, q.ExpiryStatus, doctorValue(q.ExpireInSeconds), doctorValue(q.EstimatedRemainingBytes), doctorValue(q.SnapshotAgeSeconds))
		if q.LocalDeltaIsLowerBound {
			fmt.Fprintln(out, "  Observed local usage is a lower bound on new usage.")
		}
		if q.IncompleteCoverage {
			fmt.Fprintln(out, "  Usage has incomplete coverage.")
		}
		cache := "no valid cache"
		if f.HasValidCache {
			cache = "valid cache retained"
		}
		fmt.Fprintf(out, "  Refresh %s  %s  age (s) %s  last valid %s  attempted %s\n", f.Status, cache, doctorValue(f.CacheAgeSeconds), doctorValue(f.LastValidAt), doctorValue(f.LastAttemptAt))
		nodes(h.NodeAvailability)
		if h.Hint != nil {
			fmt.Fprintf(out, "  %s\n", *h.Hint)
		}
	}
	if len(r.DirectErrors) > 0 {
		fmt.Fprintf(out, "Recent DIRECT dial errors (%d)\n", len(r.DirectErrors))
		for _, item := range r.DirectErrors {
			fmt.Fprintf(out, "  %s  count=%d  %s\n", opsCell(item.Host), item.Count, opsCell(item.LastError))
		}
		fmt.Fprintln(out, "  Hint: inspect with 'hoopa policy test <host>' or add to blacklist / ordered rules.")
	}
	if ts := r.Tailscale; ts != nil {
		fmt.Fprintf(out, "Tailscale  mode=%s  state=%s\n", ts.Mode, ts.ProviderState)
		if r.TailscaleCheck != nil {
			check("Provider check", *r.TailscaleCheck)
		}
		if ts.Node.DNSName != "" || len(ts.Node.TailscaleIPs) > 0 {
			fmt.Fprintf(out, "  Node  dns=%s  ips=%v\n", ts.Node.DNSName, ts.Node.TailscaleIPs)
		}
		printTailscaleOutbound(out, ts.Node)
		fmt.Fprintf(out, "  Coexistence  host_socket=%t  direct_cidrs=%t  direct_ts_net=%t\n",
			ts.Coexistence.HostSocketPresent, ts.Coexistence.DirectTailnetCIDRs, ts.Coexistence.DirectTSNetSuffix)
		fmt.Fprintf(out, "  Control proxy  mode=%s", ts.ControlProxy.Mode)
		if ts.ControlProxy.Route != "" {
			fmt.Fprintf(out, "  route=%s (%s)", ts.ControlProxy.Route, ts.ControlProxy.RouteStatus)
		}
		fmt.Fprintln(out)
		if count := doctor.ActiveGateLeaseCount(ts); count == nil {
			fmt.Fprintln(out, "  Gate leases (active count unknown)")
		} else {
			fmt.Fprintf(out, "  Gate leases (%d active)", *count)
			if ts.EarliestGateExpiry != nil {
				fmt.Fprintf(out, "  earliest expiry=%s", ts.EarliestGateExpiry.Format(time.RFC3339))
			}
			fmt.Fprintln(out)
			for _, l := range ts.Leases {
				fmt.Fprintf(out, "    %s  %s -> %s  remaining=%ds", l.Name, gateLeaseAddress(l, ts.Node.TailscaleIPs), l.Target, l.RemainingSec)
				if l.CleanupFailed {
					fmt.Fprint(out, "  cleanup_failed")
				}
				fmt.Fprintln(out)
			}
		}
		if c := ts.Connectivity; c != nil {
			fmt.Fprintf(out, "  Connectivity  udp=%s  ipv4=%s  ipv6=%s  symmetric_nat=%s  captive_portal=%s  preferred_derp=%d\n",
				doctorValue(c.UDP), doctorValue(c.IPv4), doctorValue(c.IPv6), doctorValue(c.SymmetricNAT), doctorValue(c.CaptivePortal), c.PreferredDERP)
			if c.NetcheckError != "" {
				fmt.Fprintf(out, "    Netcheck  %s\n", c.NetcheckError)
			}
			printDERPLatencies(out, c)
			for _, p := range c.ActivePeers {
				fmt.Fprintf(out, "    Peer %s  %s\n", gatePeerName(p), gatePeerPath(p))
			}
		}
		if len(ts.ExtraOutbounds) > 0 {
			fmt.Fprintf(out, "  Extra Mihomo outbounds (%d)\n", len(ts.ExtraOutbounds))
			for _, ex := range ts.ExtraOutbounds {
				fmt.Fprintf(out, "    %s  state_dir_ready=%t  auth_key=%t  magic_dns=%t\n",
					ex.Name, ex.StateDirReady, ex.AuthKeyConfigured, ex.MagicDNS)
			}
		}
		if len(ts.Advisories) > 0 {
			fmt.Fprintf(out, "  Advisories  %v\n", ts.Advisories)
		}
	}
}
