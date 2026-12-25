package cli

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

const usageSynopsis = "hoopa usage [summary|by-route|by-pool|by-sub|by-process|by-domain|by-node] [--window day|week|month] [--compare] [--tz utc|local] [--top <n>] [--trend hourly|daily] [--raw-bytes] [--export-csv] [--offline] [--json]"

func (a App) usageCommand(inv Invocation, args []string) error {
	by := "summary"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "summary":
		case "by-route", "by-pool", "by-process", "by-domain", "by-node":
			by = strings.TrimPrefix(args[0], "by-")
		case "by-sub":
			by = "subscription"
		default:
			return commandUsage("Unknown usage breakdown", usageSynopsis)
		}
		args = args[1:]
	}

	flags := commandFlags("usage")
	window := flags.String("window", "day", "calendar window")
	compare := flags.Bool("compare", false, "compare completed windows")
	offline := flags.Bool("offline", false, "read the offline snapshot")
	rawBytes := flags.Bool("raw-bytes", false, "show raw byte counts")
	top := flags.Int("top", 0, "limit breakdown rows")
	tz := flags.String("tz", "utc", "calendar timezone (utc|local)")
	trend := flags.String("trend", "", "include trend buckets (hourly|daily)")
	exportCSV := flags.Bool("export-csv", false, "export usage table as CSV")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid usage arguments", usageSynopsis)
	}
	topSet := false
	flags.Visit(func(f *flag.Flag) { topSet = topSet || f.Name == "top" })
	switch *window {
	case "day", "week", "month":
	default:
		return commandUsage("Expected --window day, week or month", usageSynopsis)
	}
	tzNorm := strings.ToLower(strings.TrimSpace(*tz))
	switch tzNorm {
	case "utc", "local":
	default:
		return commandUsage("Expected --tz utc or local", usageSynopsis)
	}
	trendNorm := strings.ToLower(strings.TrimSpace(*trend))
	switch trendNorm {
	case "", "hourly", "daily":
	default:
		return commandUsage("Expected --trend hourly or daily", usageSynopsis)
	}
	if (topSet && *top < 1) || *top < 0 || *top > 10000 {
		return commandUsage("Expected --top between 1 and 10000", usageSynopsis)
	}
	if *exportCSV && inv.JSON {
		return commandUsage("Cannot combine --export-csv with --json", usageSynopsis)
	}

	opts := meter.UsageQueryOptions{
		Window: *window, By: by, Compare: *compare,
		Timezone: tzNorm, Top: *top, Trend: trendNorm,
		Source: "offline_snapshot", DaemonState: "unknown",
	}
	query := url.Values{"window": {*window}, "by": {by}, "compare": {strconv.FormatBool(*compare)}}
	if tzNorm != "utc" {
		query.Set("tz", tzNorm)
	}
	if *top > 0 {
		query.Set("top", strconv.Itoa(*top))
	}
	if trendNorm != "" {
		query.Set("trend", trendNorm)
	}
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
	if *exportCSV {
		return writeUsageCSV(inv.Stdout, usage, trendNorm)
	}
	return printUsageReport(inv.Stdout, usage, *rawBytes, trendNorm)
}

func formatUsageBytes(n int64, raw bool) string {
	if raw {
		return strconv.FormatInt(n, 10)
	}
	neg := n < 0
	abs := float64(n)
	if neg {
		abs = -abs
	}
	prefix := ""
	if neg {
		prefix = "-"
	}
	const (
		kib = 1024.0
		mib = 1024.0 * kib
		gib = 1024.0 * mib
		tib = 1024.0 * gib
	)
	switch {
	case abs < kib:
		return fmt.Sprintf("%s%d B", prefix, int64(abs))
	case abs < mib:
		return fmt.Sprintf("%s%.1f KiB", prefix, abs/kib)
	case abs < gib:
		return fmt.Sprintf("%s%.1f MiB", prefix, abs/mib)
	case abs < tib:
		return fmt.Sprintf("%s%.2f GiB", prefix, abs/gib)
	default:
		return fmt.Sprintf("%s%.2f TiB", prefix, abs/tib)
	}
}

func formatSignedUsageBytes(n int64, raw bool) string {
	if raw {
		return fmt.Sprintf("%+d bytes", n)
	}
	if n > 0 {
		return "+" + formatUsageBytes(n, false)
	}
	return formatUsageBytes(n, false)
}

func formatObservedConns(conns *int64) string {
	if conns == nil {
		return "-"
	}
	return strconv.FormatInt(*conns, 10)
}

func printUsageReport(w io.Writer, usage meter.UsageResponse, rawBytes bool, requestedTrend string) error {
	var out strings.Builder
	window := usage.Window
	totals := usage.Totals
	tzLabel := window.Timezone
	if tzLabel == "" {
		tzLabel = "UTC"
	}
	fmt.Fprintf(&out, "Usage %s %s [%s, %s)\n", window.Kind, tzLabel, window.StartAt, window.EndAt)
	if window.TimezoneFallback != "" {
		fmt.Fprintf(&out, "Timezone note: local hourly buckets do not cover the full window; fell back to UTC daily (%s).\n", window.TimezoneFallback)
	}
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
	if totals.ObservedConns != nil {
		fmt.Fprintf(&out, "Transfer  up %s  down %s  total %s  conns %d\n",
			formatUsageBytes(totals.UploadBytes, rawBytes),
			formatUsageBytes(totals.DownloadBytes, rawBytes),
			formatUsageBytes(totals.TotalBytes, rawBytes),
			*totals.ObservedConns)
	} else {
		fmt.Fprintf(&out, "Transfer  up %s  down %s  total %s\n",
			formatUsageBytes(totals.UploadBytes, rawBytes),
			formatUsageBytes(totals.DownloadBytes, rawBytes),
			formatUsageBytes(totals.TotalBytes, rawBytes))
	}
	if !usage.HasObservations {
		fmt.Fprintln(&out, "Usage unknown. No metering observations.")
	}
	if totals.UnseenTailUnknown {
		fmt.Fprintln(&out, "Unobserved traffic is unknown.")
	}
	if len(usage.Items) != 0 {
		fmt.Fprintf(&out, "Breakdown by %s\n", usage.By)
		tw := tabwriter.NewWriter(&out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  KEY\tUP\tDOWN\tTOTAL\tCONNS\tCLASS")
		for _, item := range usage.Items {
			key := store.Redact(item.Key)
			if key == "" {
				key = "unknown"
			}
			switch {
			case item.TotalBytes == nil:
				fmt.Fprintf(tw, "  %s\t-\t-\tunknown\t-\t%s\n", key, item.Reason)
			case item.TrafficClass == "unknown" || item.TelemetryStatus == "unknown" || item.TrafficClass == "unattributed":
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\tattribution unknown\n",
					key,
					formatUsageBytes(*item.UploadBytes, rawBytes),
					formatUsageBytes(*item.DownloadBytes, rawBytes),
					formatUsageBytes(*item.TotalBytes, rawBytes),
					formatObservedConns(item.ObservedConns))
			default:
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
					key,
					formatUsageBytes(*item.UploadBytes, rawBytes),
					formatUsageBytes(*item.DownloadBytes, rawBytes),
					formatUsageBytes(*item.TotalBytes, rawBytes),
					formatObservedConns(item.ObservedConns),
					item.TrafficClass)
			}
		}
		_ = tw.Flush()
	}
	if len(usage.Trend) != 0 {
		label := requestedTrend
		if label == "" {
			label = "series"
		}
		fmt.Fprintf(&out, "Trend (%s)\n", label)
		tw := tabwriter.NewWriter(&out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  BUCKET\tUP\tDOWN\tTOTAL\tPROXIED\tDIRECT\tCONNS")
		for _, pt := range usage.Trend {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				pt.Bucket,
				formatUsageBytes(pt.UploadBytes, rawBytes),
				formatUsageBytes(pt.DownloadBytes, rawBytes),
				formatUsageBytes(pt.TotalBytes, rawBytes),
				formatUsageBytes(pt.ProxiedBytes, rawBytes),
				formatUsageBytes(pt.DirectBytes, rawBytes),
				formatObservedConns(pt.ObservedConns))
		}
		_ = tw.Flush()
	} else if requestedTrend != "" {
		fmt.Fprintf(&out, "Trend (%s): no data\n", requestedTrend)
	}
	if comparison := usage.Comparison; comparison != nil {
		fmt.Fprintf(&out, "Comparison of completed %s windows\n", tzLabel)
		current, previous := comparison.CurrentCompleted, comparison.PreviousCompleted
		fmt.Fprintf(&out, "  Current  [%s, %s) %s  coverage %s  has gap %t\n",
			current.StartAt, current.EndAt, formatUsageBytes(current.TotalBytes, rawBytes), current.Coverage, current.HasGap)
		fmt.Fprintf(&out, "  Previous [%s, %s) %s  coverage %s  has gap %t\n",
			previous.StartAt, previous.EndAt, formatUsageBytes(previous.TotalBytes, rawBytes), previous.Coverage, previous.HasGap)
		percent := "unknown"
		if comparison.DeltaPct != nil {
			percent = fmt.Sprintf("%+.2f%%", *comparison.DeltaPct)
		}
		fmt.Fprintf(&out, "  Change %s (%s)\n", formatSignedUsageBytes(comparison.DeltaBytes, rawBytes), percent)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func writeUsageCSV(w io.Writer, usage meter.UsageResponse, requestedTrend string) error {
	cw := csv.NewWriter(w)
	connsStr := func(c *int64) string {
		if c == nil {
			return ""
		}
		return strconv.FormatInt(*c, 10)
	}
	bytesStr := func(v *int64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatInt(*v, 10)
	}
	switch {
	case requestedTrend != "" && usage.By == "summary":
		if err := cw.Write([]string{"bucket", "upload_bytes", "download_bytes", "total_bytes", "proxied_bytes", "direct_bytes", "observed_conns"}); err != nil {
			return err
		}
		for _, pt := range usage.Trend {
			if err := cw.Write([]string{
				pt.Bucket,
				strconv.FormatInt(pt.UploadBytes, 10),
				strconv.FormatInt(pt.DownloadBytes, 10),
				strconv.FormatInt(pt.TotalBytes, 10),
				strconv.FormatInt(pt.ProxiedBytes, 10),
				strconv.FormatInt(pt.DirectBytes, 10),
				connsStr(pt.ObservedConns),
			}); err != nil {
				return err
			}
		}
	case usage.By != "summary":
		if err := cw.Write([]string{"key", "traffic_class", "upload_bytes", "download_bytes", "total_bytes", "observed_conns", "telemetry_status", "reason"}); err != nil {
			return err
		}
		for _, item := range usage.Items {
			if err := cw.Write([]string{
				store.Redact(item.Key),
				item.TrafficClass,
				bytesStr(item.UploadBytes),
				bytesStr(item.DownloadBytes),
				bytesStr(item.TotalBytes),
				connsStr(item.ObservedConns),
				item.TelemetryStatus,
				item.Reason,
			}); err != nil {
				return err
			}
		}
	default:
		if err := cw.Write([]string{
			"window_kind", "timezone", "start_at", "end_at", "coverage",
			"upload_bytes", "download_bytes", "total_bytes",
			"proxied_bytes", "direct_bytes", "unattributed_bytes",
			"gap_included_bytes", "observed_conns",
		}); err != nil {
			return err
		}
		if err := cw.Write([]string{
			usage.Window.Kind,
			usage.Window.Timezone,
			usage.Window.StartAt,
			usage.Window.EndAt,
			usage.Window.Coverage,
			strconv.FormatInt(usage.Totals.UploadBytes, 10),
			strconv.FormatInt(usage.Totals.DownloadBytes, 10),
			strconv.FormatInt(usage.Totals.TotalBytes, 10),
			strconv.FormatInt(usage.Totals.ProxiedBytes, 10),
			strconv.FormatInt(usage.Totals.DirectBytes, 10),
			strconv.FormatInt(usage.Totals.UnattributedBytes, 10),
			strconv.FormatInt(usage.Totals.GapIncludedBytes, 10),
			connsStr(usage.Totals.ObservedConns),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func appendReportMetadata(out *strings.Builder, daemonState string, latestObservedAt *string) {
	latestObserved := "none"
	if latestObservedAt != nil && *latestObservedAt != "" {
		latestObserved = *latestObservedAt
	}
	fmt.Fprintf(out, "Daemon state: %s\nLatest observed: %s\n", daemonState, latestObserved)
}
