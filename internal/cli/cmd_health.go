package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

const (
	healthStatusSynopsis = "hoopa health [status] [--sub <name>] [--route <name>] [--pool <name>] [--offline] [--json]"
	healthCheckSynopsis  = "hoopa health check [--sub <name> | --all] [--outage] [--json]"
)

func (a App) healthCommand(inv Invocation, args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "status":
			args = args[1:]
		case "check":
			return a.healthCheck(inv, args[1:])
		default:
			return commandUsage("Unknown health command", healthStatusSynopsis+"\n       "+healthCheckSynopsis)
		}
	}
	return a.healthStatus(inv, args)
}

func (a App) healthStatus(inv Invocation, args []string) error {
	flags := commandFlags("health status")
	name := flags.String("sub", "", "filter by subscription")
	routeName := flags.String("route", "", "filter by route")
	poolName := flags.String("pool", "", "filter by pool")
	offline := flags.Bool("offline", false, "read the offline snapshot")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid health status arguments", healthStatusSynopsis)
	}
	if flagPresent(flags, "sub") && sub.ValidateName(*name) != nil {
		return commandUsage("Invalid subscription name", healthStatusSynopsis)
	}
	if flagPresent(flags, "route") && store.ValidateRouteName(*routeName) != nil {
		return commandUsage("Invalid route name", healthStatusSynopsis)
	}
	if flagPresent(flags, "pool") && store.ValidateRouteName(*poolName) != nil {
		return commandUsage("Invalid pool name", healthStatusSynopsis)
	}

	opts := meter.HealthQueryOptions{Subscription: *name, Route: *routeName, Pool: *poolName, Source: "offline_snapshot", DaemonState: "unknown"}
	query := url.Values{}
	if opts.Subscription != "" {
		query.Set("subscription", opts.Subscription)
	}
	if opts.Route != "" {
		query.Set("route", opts.Route)
	}
	if opts.Pool != "" {
		query.Set("pool", opts.Pool)
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := a.CallV2WithFallback(ctx, inv.Paths, *offline, http.MethodGet, withQuery("/v1/health", query),
		func(ctx context.Context) (json.RawMessage, error) {
			return readOfflineHealth(ctx, inv.Paths, opts)
		})
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		return err
	}
	var status meter.HealthResponse
	if err := json.Unmarshal(data, &status); err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, status)
	}
	return printHealthStatus(inv.Stdout, status)
}

func readOfflineHealth(ctx context.Context, paths store.Paths, opts meter.HealthQueryOptions) (json.RawMessage, error) {
	reader, state, err := meter.OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	var db *sql.DB
	if state != meter.OfflineStateEmpty {
		defer reader.Close()
		db = reader.DB()
	}
	status, err := meter.QueryHealth(ctx, db, opts)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	switch {
	case errors.Is(err, meter.ErrHealthSubscriptionNotFound):
		return nil, quotaSubscriptionNotFound()
	case errors.Is(err, meter.ErrHealthRouteNotFound):
		return nil, store.ControlError("not_found", "Route not found", map[string]any{"reason": "route_not_found"})
	case errors.Is(err, meter.ErrHealthPoolNotFound):
		return nil, store.ControlError("not_found", "Pool not found", map[string]any{"reason": "pool_not_found"})
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w: could not read health data", meter.ErrTelemetrySnapshotCorrupt)
	}
	for i := range status.Subscriptions {
		signal := &status.Subscriptions[i].RefreshHealth
		if signal.LastError != nil {
			message := store.RedactPrivateURLs(*signal.LastError)
			signal.LastError = &message
		}
	}
	return json.Marshal(status)
}

func printHealthStatus(w io.Writer, status meter.HealthResponse) error {
	var out strings.Builder
	appendReportMetadata(&out, status.DaemonState, status.LatestObservedAt)
	if len(status.Subscriptions) == 0 {
		fmt.Fprintln(&out, "No subscriptions.")
	} else {
		table := opsTable(&out)
		fmt.Fprintln(table, "SUBSCRIPTION\tPLAN QUOTA\tREFRESH HEALTH\tLIVE NODE AVAILABILITY")
		for _, item := range status.Subscriptions {
			quota, refresh, nodes := item.PlanQuota, item.RefreshHealth, item.NodeAvailability
			fmt.Fprintf(table, "%s\t%s (expiry %s, %s remaining)\t%s (cache age %s)\t%s (%s)\n",
				opsCell(item.Name), quota.State, quota.ExpiryState, quotaAmount(quota.EstimatedRemainingBytes, "bytes"),
				refresh.Status, quotaAmount(refresh.CacheAgeSec, "seconds"), nodes.State, opsCell(nodes.Reason))
		}
		_ = table.Flush()
	}
	if len(status.Routes) == 0 {
		fmt.Fprintln(&out, "No routes.")
	} else {
		table := opsTable(&out)
		fmt.Fprintln(table, "ROUTE\tTYPE\tLIVE NODE AVAILABILITY")
		for _, item := range status.Routes {
			nodes := item.NodeAvailability
			fmt.Fprintf(table, "%s\t%s\t%s (%s)\n", opsCell(item.Name), item.Type, nodes.State, opsCell(nodes.Reason))
		}
		_ = table.Flush()
	}
	if len(status.Pools) > 0 {
		table := opsTable(&out)
		fmt.Fprintln(table, "POOL\tKIND\tLIVE NODE AVAILABILITY")
		for _, item := range status.Pools {
			nodes := item.NodeAvailability
			fmt.Fprintf(table, "%s\t%s\t%s (%s)\n", opsCell(item.Name), item.Kind, nodes.State, opsCell(nodes.Reason))
		}
		_ = table.Flush()
	}
	if at := status.Monitoring.LastOutageRoundAt; at != nil {
		fmt.Fprintf(&out, "Last outage round at %s\n", opsCell(*at))
	} else {
		fmt.Fprintln(&out, "No outage rounds recorded.")
	}
	fmt.Fprintf(&out, "Last direct connectivity: %s\n", opsCell(status.Monitoring.LastDirectConnectivity))
	_, err := io.WriteString(w, out.String())
	return err
}

type healthCheckReply struct {
	Refreshed []struct {
		Subscription    string `json:"subscription"`
		Status          string `json:"status"`
		ErrorCode       string `json:"error_code"`
		Error           string `json:"error"`
		CacheAgeSeconds *int64 `json:"cache_age_seconds"`
	} `json:"refreshed"`
	OutageRound          *meter.OutageRoundRecord `json:"outage_round"`
	PartialFailure       bool                     `json:"partial_failure"`
	OfflineSnapshotStale bool                     `json:"offline_snapshot_stale"`
}

// reportedExit carries a nonzero exit code after the command writes its output.
type reportedExit int

func (reportedExit) Error() string { return "command reported an unsuccessful result" }

type healthCheckExit = reportedExit

func (a App) healthCheck(inv Invocation, args []string) error {
	var request struct {
		Subscription string `json:"subscription"`
		All          bool   `json:"all"`
		Outage       bool   `json:"outage"`
	}
	flags := commandFlags("health check")
	flags.StringVar(&request.Subscription, "sub", "", "refresh a subscription")
	flags.BoolVar(&request.All, "all", false, "refresh all subscriptions")
	flags.BoolVar(&request.Outage, "outage", false, "run an outage check")
	flags.Bool("offline", false, "unsupported for health checks")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid health check arguments", healthCheckSynopsis)
	}
	if flagPresent(flags, "offline") {
		return commandUsage("--offline is not supported on health check", healthCheckSynopsis)
	}
	if flagPresent(flags, "sub") && sub.ValidateName(request.Subscription) != nil {
		return commandUsage("Invalid subscription name", healthCheckSynopsis)
	}
	if request.Subscription != "" && request.All {
		return commandUsage("Specify --sub or --all", healthCheckSynopsis)
	}
	if request.Subscription == "" && !request.All && !request.Outage {
		return commandUsage("Specify --sub, --all or --outage", healthCheckSynopsis)
	}

	ctx, cancel := commandContext(0)
	defer cancel()
	data, err := a.CallV2LiveOnly(ctx, inv.Paths, false, http.MethodPost, "/v1/health/check", request)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		return err
	}
	var reply healthCheckReply
	if err := json.Unmarshal(data, &reply); err != nil {
		return err
	}
	if inv.JSON {
		err = WriteSuccess(inv.Stdout, data)
	} else {
		err = printHealthCheck(inv.Stdout, reply)
	}
	if err != nil {
		return err
	}
	if request.Outage && request.Subscription != "" {
		for _, item := range reply.Refreshed {
			if item.ErrorCode == "route_unavailable" {
				return healthCheckExit(ExitRouteUnavailable)
			}
		}
	}
	if reply.PartialFailure {
		return healthCheckExit(ExitRuntime)
	}
	return nil
}

func printHealthCheck(w io.Writer, reply healthCheckReply) error {
	var out strings.Builder
	if len(reply.Refreshed) == 0 && reply.OutageRound == nil {
		fmt.Fprintln(&out, "No subscriptions refreshed.")
	}
	for _, item := range reply.Refreshed {
		fmt.Fprintf(&out, "%s  %s", opsCell(item.Subscription), item.Status)
		if item.Error != "" {
			fmt.Fprintf(&out, " (%s)", opsCell(store.RedactPrivateURLs(item.Error)))
		}
		if item.Status != "ok" && item.CacheAgeSeconds != nil {
			fmt.Fprintf(&out, "  Cached nodes preserved (age %s)", quotaAmount(item.CacheAgeSeconds, "seconds"))
		}
		fmt.Fprintln(&out)
	}
	if round := reply.OutageRound; round != nil {
		fmt.Fprintf(&out, "Outage round #%d (%s, direct %s, outcome %s)\n", round.RoundID,
			round.ExecutionStatus, round.DirectCheckOutcome, round.Outcome)
	}
	if reply.OfflineSnapshotStale {
		fmt.Fprintln(&out, "Offline telemetry snapshot is stale.")
	}
	_, err := io.WriteString(w, out.String())
	return err
}
