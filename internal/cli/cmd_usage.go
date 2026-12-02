package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

const usageSynopsis = "hoopa usage [summary|by-route|by-sub|by-process|by-domain|by-node] [--window day|week|month] [--compare] [--offline] [--json]"

func (a App) usageCommand(inv Invocation, args []string) error {
	by := "summary"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "summary":
		case "by-route", "by-process", "by-domain", "by-node":
			by = strings.TrimPrefix(args[0], "by-")
		case "by-sub":
			by = "subscription"
		default:
			return commandUsage("Unknown usage breakdown", usageSynopsis)
		}
		args = args[1:]
	}

	flags := commandFlags("usage")
	window := flags.String("window", "day", "UTC calendar window")
	compare := flags.Bool("compare", false, "compare completed windows")
	offline := flags.Bool("offline", false, "read the offline snapshot")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid usage arguments", usageSynopsis)
	}
	switch *window {
	case "day", "week", "month":
	default:
		return commandUsage("Expected --window day, week or month", usageSynopsis)
	}

	opts := meter.UsageQueryOptions{
		Window: *window, By: by, Compare: *compare, Source: "offline_snapshot", DaemonState: "unknown",
	}
	query := url.Values{"window": {*window}, "by": {by}, "compare": {strconv.FormatBool(*compare)}}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := a.CallV2WithFallback(ctx, inv.Paths, *offline, http.MethodGet, withQuery("/v1/usage", query),
		func(ctx context.Context) (json.RawMessage, error) {
			reader, state, err := meter.OpenOfflineSnapshot(ctx, inv.Paths)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				return nil, err
			}
			if state == meter.OfflineStateEmpty {
				return json.Marshal(meter.QueryUsageEmpty(opts))
			}
			defer reader.Close()
			usage, err := meter.QueryUsage(ctx, reader.DB(), opts)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return nil, err
				}
				return nil, fmt.Errorf("%w: could not read usage data", meter.ErrTelemetrySnapshotCorrupt)
			}
			return json.Marshal(usage)
		})
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var usage meter.UsageResponse
	if err := json.Unmarshal(data, &usage); err != nil {
		return err
	}
	return printUsageReport(inv.Stdout, usage)
}

func printUsageReport(w io.Writer, usage meter.UsageResponse) error {
	var out strings.Builder
	window := usage.Window
	totals := usage.Totals
	fmt.Fprintf(&out, "Usage %s UTC [%s, %s)\n", window.Kind, window.StartAt, window.EndAt)
	appendReportMetadata(&out, usage.DaemonState, usage.LatestObservedAt)
	fmt.Fprintf(&out, "Coverage %s  Has gap: %t\n", window.Coverage, window.HasGap)
	fmt.Fprintf(&out, "Gap included: %d bytes\n", totals.GapIncludedBytes)
	for _, gap := range usage.OverlappingGaps {
		fmt.Fprintf(&out, "  Gap [%s, %s) %s\n", gap.StartAt, gap.EndAt, gap.Reason)
	}
	if window.OverflowTruncated {
		fmt.Fprintln(&out, "Some breakdown entries were grouped into 'other'. Byte totals are exact.")
	}
	fmt.Fprintf(&out, "Bytes  proxied %d  direct %d  unattributed %d  total %d\n",
		totals.ProxiedBytes, totals.DirectBytes, totals.UnattributedBytes, totals.TotalBytes)
	if !usage.HasObservations {
		fmt.Fprintln(&out, "Usage unknown. No metering observations.")
	}
	if totals.UnseenTailUnknown {
		fmt.Fprintln(&out, "Unobserved traffic is unknown.")
	}
	if len(usage.Items) != 0 {
		fmt.Fprintf(&out, "Breakdown by %s\n", usage.By)
		for _, item := range usage.Items {
			key := store.Redact(item.Key)
			if key == "" {
				key = "unknown"
			}
			switch {
			case item.TotalBytes == nil:
				fmt.Fprintf(&out, "  %q  unknown (%s)\n", key, item.Reason)
			case item.TrafficClass == "unknown" || item.TelemetryStatus == "unknown" || item.TrafficClass == "unattributed":
				fmt.Fprintf(&out, "  %q  %d bytes (attribution unknown)\n", key, *item.TotalBytes)
			default:
				fmt.Fprintf(&out, "  %q  %d bytes (%s)\n", key, *item.TotalBytes, item.TrafficClass)
			}
		}
	}
	if comparison := usage.Comparison; comparison != nil {
		fmt.Fprintln(&out, "Comparison of completed UTC windows")
		current, previous := comparison.CurrentCompleted, comparison.PreviousCompleted
		fmt.Fprintf(&out, "  Current  [%s, %s) %d bytes  coverage %s  has gap %t\n",
			current.StartAt, current.EndAt, current.TotalBytes, current.Coverage, current.HasGap)
		fmt.Fprintf(&out, "  Previous [%s, %s) %d bytes  coverage %s  has gap %t\n",
			previous.StartAt, previous.EndAt, previous.TotalBytes, previous.Coverage, previous.HasGap)
		percent := "unknown"
		if comparison.DeltaPct != nil {
			percent = fmt.Sprintf("%+.2f%%", *comparison.DeltaPct)
		}
		fmt.Fprintf(&out, "  Change %+d bytes (%s)\n", comparison.DeltaBytes, percent)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func appendReportMetadata(out *strings.Builder, daemonState string, latestObservedAt *string) {
	latestObserved := "none"
	if latestObservedAt != nil && *latestObservedAt != "" {
		latestObserved = *latestObservedAt
	}
	fmt.Fprintf(out, "Daemon state: %s\nLatest observed: %s\n", daemonState, latestObserved)
}
