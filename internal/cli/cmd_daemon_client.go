package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func (a App) daemonCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("Expected daemon run, status or stop", daemonUsage)
	}
	if args[0] == "run" {
		return daemonRun(inv, args[1:])
	}
	if args[0] != "status" && args[0] != "stop" {
		return commandUsage("Expected daemon run, status or stop", daemonUsage)
	}
	if args[0] == "status" {
		if len(args) != 1 {
			return commandUsage("Expected daemon run, status or stop", daemonUsage)
		}
		client, err := a.openControlClient(inv.Paths)
		if err != nil {
			return err
		}
		return a.onlineStatus(inv, client, true)
	}

	flags := commandFlags("daemon stop")
	withCore := flags.Bool("with-core", false, "also stop the managed Mihomo core before stopping the daemon")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid daemon stop arguments", daemonStopUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}

	pidfd, err := platform.OpenVerifiedPidfd(client.identity)
	if err != nil {
		return daemonOffline()
	}
	defer unix.Close(pidfd)

	var coreData json.RawMessage
	if *withCore {
		coreCtx, coreCancel := commandContext(120 * time.Second)
		coreData, err = client.call(coreCtx, http.MethodPost, "/v1/core/stop", struct{}{})
		coreCancel()
		if err != nil {
			return err
		}
	}

	ctx, cancel := commandContext(75 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodPost, "/v1/daemon/stop", struct{}{})
	if err != nil {
		return err
	}
	wait := a.WaitProcessExit
	if wait == nil {
		wait = platform.PollPidfd
	}
	if err := wait(ctx, pidfd); err != nil {
		return fmt.Errorf("wait for daemon exit: %w", err)
	}
	if *withCore {
		if inv.JSON {
			var daemonObj map[string]any
			if err := json.Unmarshal(data, &daemonObj); err == nil && daemonObj != nil {
				daemonObj["core_preserved"] = false
				return WriteSuccess(inv.Stdout, map[string]any{
					"core":   coreData,
					"daemon": daemonObj,
				})
			}
			return WriteSuccess(inv.Stdout, map[string]any{
				"core":   coreData,
				"daemon": data,
			})
		}
		if err := printCoreResult(inv.Stdout, "stop", coreData); err != nil {
			return err
		}
		_, err := fmt.Fprintln(inv.Stdout, "Daemon stopped")
		return err
	}
	return printControlResult(inv, data, "Daemon stopped")
}

const statusUsage = "hoopa status [--offline] [--require-ready [--route <name>]]"

type statusTailscaleSummary struct {
	Mode                    string        `json:"mode"`
	ProviderState           string        `json:"provider_state"`
	OutboundActive          bool          `json:"outbound_active"`
	ActiveGateLeases        *int          `json:"active_gate_leases"`
	OverdueGateLeases       int           `json:"overdue_gate_leases,omitempty"`
	CleanupFailedGateLeases int           `json:"cleanup_failed_gate_leases,omitempty"`
	EarliestGateExpiry      *time.Time    `json:"earliest_gate_expiry"`
	Advisories              []string      `json:"advisories,omitempty"`
	GateCleanup             *doctor.Check `json:"gate_cleanup,omitempty"`
}

func (a App) statusCommand(inv Invocation, args []string) error {
	flags := commandFlags("status")
	offline := flags.Bool("offline", false, "read disk status")
	strict := flags.Bool("require-ready", false, "return 6 for unmet or unknown local prerequisites")
	only := flags.String("route", "", "limit the postcondition to this route")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || flagPresent(flags, "route") && (!*strict || store.ValidateRouteName(*only) != nil) {
		return commandUsage("Invalid status arguments", statusUsage)
	}
	inv.requireReady, inv.readyRoute = *strict, *only
	if *offline {
		data, err := daemon.ReadOfflineStatus(inv.Paths)
		if err != nil {
			return err
		}
		report, err := doctor.EvaluateTailscale(context.Background(), inv.Paths, doctor.TailscaleOptions{Offline: true})
		if err != nil {
			return err
		}
		if report != nil {
			ts := statusTailscaleSummary{
				Mode: report.Mode, ProviderState: report.ProviderState, OutboundActive: report.Node.OutboundActive,
				ActiveGateLeases: doctor.ActiveGateLeaseCount(report), EarliestGateExpiry: report.EarliestGateExpiry,
				CleanupFailedGateLeases: report.CleanupFailedGateLeases,
			}
			for _, lease := range report.Leases {
				if !lease.ExpiresAt.After(time.Now()) {
					ts.OverdueGateLeases++
				}
			}
			if ts.ActiveGateLeases == nil {
				ts.Advisories = []string{doctor.GateStateUnavailable}
			}
			ts.GateCleanup = doctor.GateCleanupCheck(report.Advisories, report.Leases)
			if ts.GateCleanup != nil {
				ts.Advisories = append(ts.Advisories, ts.GateCleanup.Reason)
			}
			data["tailscale"] = ts
		}
		raw, err := json.Marshal(data)
		if err != nil {
			return err
		}
		return printStatus(inv, raw, false)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	return a.onlineStatus(inv, client, false)
}

func (a App) onlineStatus(inv Invocation, client *controlClient, daemonOnly bool) error {
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodGet, "/v1/status", nil)
	if err != nil {
		return err
	}
	return printStatus(inv, data, daemonOnly)
}

func printStatus(inv Invocation, data json.RawMessage, daemonOnly bool) (retErr error) {
	var summary struct {
		Notify  *notify.Health `json:"notify"`
		Startup *struct {
			Result, Reason string
			Attempts       int
		} `json:"startup"`
		Daemon struct {
			State      string `json:"state"`
			PID        int    `json:"pid"`
			Listen     string `json:"listen"`
			RuntimeDir string `json:"runtime_dir"`
		} `json:"daemon"`
		Core struct {
			State string `json:"state"`
		} `json:"core"`
		Generation       uint64 `json:"generation"`
		ActiveSnapshotID string `json:"active_snapshot_id"`
		Routes           []struct {
			Name      string                `json:"name"`
			Status    string                `json:"status"`
			Readiness *store.RouteReadiness `json:"readiness"`
		} `json:"routes"`
		Subscriptions []struct {
			Name          string `json:"name"`
			LastStatus    string `json:"last_status"`
			NodeCount     int    `json:"node_count"`
			HasValidCache bool   `json:"has_valid_cache"`
		} `json:"subscriptions_summary"`
		Tailscale *statusTailscaleSummary `json:"tailscale,omitempty"`
	}
	if err := json.Unmarshal(data, &summary); err != nil {
		return err
	}
	if inv.requireReady {
		defer func() {
			if retErr != nil {
				return
			}
			rows := map[string]store.RouteReadiness{}
			for _, r := range summary.Routes {
				v := store.RouteReadiness{}
				if r.Readiness != nil && r.Status == "available" {
					v = *r.Readiness
				}
				rows[r.Name] = v
			}
			retErr = requireReady(rows, inv.readyRoute)
		}()
	}
	var cleanup *doctor.Check
	if ts := summary.Tailscale; ts != nil {
		cleanup = ts.GateCleanup
		if cleanup == nil {
			advisories := ts.Advisories
			if ts.CleanupFailedGateLeases > 0 && !slices.Contains(advisories, doctor.GateCleanupFailed) {
				advisories = append(advisories, doctor.GateCleanupFailed)
			}
			cleanup = doctor.GateCleanupCheck(advisories, nil)
		}
	}
	if inv.JSON {
		if cleanup == nil || summary.Tailscale.GateCleanup != nil {
			return WriteSuccess(inv.Stdout, data)
		}
		return writeStatusCleanupJSON(inv, data, cleanup)
	}
	var out strings.Builder
	if summary.Daemon.State == "running" {
		fmt.Fprintf(&out, "Daemon running (PID %d, %s)\n", summary.Daemon.PID, summary.Daemon.Listen)
	} else {
		fmt.Fprintf(&out, "Daemon %s\n", summary.Daemon.State)
	}
	if daemonOnly {
		fmt.Fprintf(&out, "Runtime directory %s\n", summary.Daemon.RuntimeDir)
	} else {
		if summary.ActiveSnapshotID == "" {
			summary.ActiveSnapshotID = "none"
		}
		fmt.Fprintf(&out, "Core %s\nGeneration %d\nActive snapshot %s\n",
			summary.Core.State, summary.Generation, summary.ActiveSnapshotID)
		printNotifyHealth(&out, summary.Notify)
		if startup := summary.Startup; startup != nil {
			fmt.Fprintf(&out, "Core startup %s %s (attempts=%d)\n", startup.Result, startup.Reason, startup.Attempts)
		}
		counts := make(map[string]int)
		for _, r := range summary.Routes {
			counts[r.Status]++
		}
		fmt.Fprintf(&out, "Routes %d (%d available, %d unavailable, %d unpublished)\n",
			len(summary.Routes), counts["available"], counts["unavailable"], counts["unpublished"])
		for _, r := range summary.Routes {
			fmt.Fprintf(&out, "  %s (%s)", r.Name, r.Status)
			if r.Readiness != nil {
				fmt.Fprint(&out, " ", localReadiness(*r.Readiness))
			}
			fmt.Fprintln(&out)
		}
		fmt.Fprintf(&out, "Subscriptions %d\n", len(summary.Subscriptions))
		for _, sub := range summary.Subscriptions {
			cache := "no valid cache"
			if sub.HasValidCache {
				cache = fmt.Sprintf("%d cached nodes", sub.NodeCount)
			}
			fmt.Fprintf(&out, "  %s (%s, %s)\n", sub.Name, sub.LastStatus, cache)
		}
	}
	if ts := summary.Tailscale; ts != nil {
		if ts.ActiveGateLeases == nil || slices.Contains(ts.Advisories, doctor.GateStateUnavailable) {
			fmt.Fprintf(&out, "Tailscale %s (%s, outbound=%v, active_gates=unknown, %s)\n",
				ts.Mode, ts.ProviderState, ts.OutboundActive, doctor.GateStateUnavailable)
		} else if !daemonOnly || cleanup != nil {
			fmt.Fprintf(&out, "Tailscale %s (%s, outbound=%v, active_gates=%d",
				ts.Mode, ts.ProviderState, ts.OutboundActive, *ts.ActiveGateLeases)
			if ts.OverdueGateLeases > 0 {
				fmt.Fprintf(&out, ", overdue_gates=%d", ts.OverdueGateLeases)
			}
			if ts.CleanupFailedGateLeases > 0 {
				fmt.Fprintf(&out, ", cleanup_failed_gates=%d", ts.CleanupFailedGateLeases)
			}
			fmt.Fprintln(&out, ")")
		}
		printGateCleanupWarning(&out, cleanup)
	}
	_, err := fmt.Fprint(inv.Stdout, out.String())
	return err
}

func writeStatusCleanupJSON(inv Invocation, data json.RawMessage, cleanup *doctor.Check) error {
	// Retain the rest of the status payload, including fields newer daemons add.
	var status, provider map[string]json.RawMessage
	if err := json.Unmarshal(data, &status); err != nil {
		return err
	}
	if err := json.Unmarshal(status["tailscale"], &provider); err != nil {
		return err
	}
	check, err := json.Marshal(cleanup)
	if err != nil {
		return err
	}
	provider["gate_cleanup"] = check
	status["tailscale"], err = json.Marshal(provider)
	if err != nil {
		return err
	}
	return WriteSuccess(inv.Stdout, status)
}
