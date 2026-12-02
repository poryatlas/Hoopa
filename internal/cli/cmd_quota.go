package cli

import (
	"context"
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

const quotaSynopsis = "hoopa quota [list | show <sub-name>] [--offline] [--json]"

func (a App) quotaCommand(inv Invocation, args []string) error {
	opts := meter.QuotaQueryOptions{Source: "offline_snapshot", DaemonState: "unknown"}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "list":
			args = args[1:]
		case "show":
			if len(args) < 2 || sub.ValidateName(args[1]) != nil {
				return commandUsage("Quota show requires a valid subscription name", quotaSynopsis)
			}
			opts.Subscription = args[1]
			args = args[2:]
		default:
			return commandUsage("Unknown quota command", quotaSynopsis)
		}
	}
	flags := commandFlags("quota")
	offline := flags.Bool("offline", false, "read the offline snapshot")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid quota arguments", quotaSynopsis)
	}
	query := url.Values{}
	if opts.Subscription != "" {
		query.Set("subscription", opts.Subscription)
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := a.CallV2WithFallback(ctx, inv.Paths, *offline, http.MethodGet, withQuery("/v1/quota", query),
		func(ctx context.Context) (json.RawMessage, error) {
			reader, state, err := meter.OpenOfflineSnapshot(ctx, inv.Paths)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				return nil, err
			}
			if state == meter.OfflineStateEmpty {
				if opts.Subscription != "" {
					return nil, quotaSubscriptionNotFound()
				}
				return json.Marshal(meter.QueryQuotaEmpty(opts))
			}
			defer reader.Close()
			quota, err := meter.QueryQuota(ctx, reader.DB(), opts)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				switch {
				case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
					return nil, err
				case errors.Is(err, meter.ErrQuotaSubscriptionNotFound):
					return nil, quotaSubscriptionNotFound()
				default:
					return nil, fmt.Errorf("%w: could not read quota data", meter.ErrTelemetrySnapshotCorrupt)
				}
			}
			return json.Marshal(quota)
		})
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var quota meter.QuotaResponse
	if err := json.Unmarshal(data, &quota); err != nil {
		return err
	}
	return printQuotaReport(inv.Stdout, quota)
}

func quotaSubscriptionNotFound() *store.ErrorInfo {
	return store.ControlError("not_found", "Subscription not found", map[string]any{"reason": "subscription_not_found"})
}

func printQuotaReport(w io.Writer, quota meter.QuotaResponse) error {
	var out strings.Builder
	appendReportMetadata(&out, quota.DaemonState, quota.LatestObservedAt)
	if len(quota.Subscriptions) == 0 {
		fmt.Fprintln(&out, "No subscriptions.")
	}
	for _, item := range quota.Subscriptions {
		fmt.Fprintf(&out, "%s (%s)\n", item.Name, item.QuotaStatus)
		if item.UserinfoError != "" {
			fmt.Fprintf(&out, "  Quota metadata warning: %s\n", opsCell(store.RedactPrivateURLs(item.UserinfoError)))
		}
		fmt.Fprintf(&out, "  Remote used / total: %s / %s\n",
			quotaAmount(item.ProviderUsedBytes, "bytes"), quotaAmount(item.ProviderTotalBytes, "bytes"))
		age := quotaAmount(item.SnapshotAgeSeconds, "seconds")
		if item.SnapshotStale {
			age += " (stale)"
		}
		fetchedAt := "unknown"
		if item.SnapshotFetchedAt != nil && *item.SnapshotFetchedAt != "" {
			fetchedAt = *item.SnapshotFetchedAt
		}
		fmt.Fprintf(&out, "  Snapshot age: %s\n  Snapshot fetched: %s\n", age, fetchedAt)
		fmt.Fprintf(&out, "  Raw local attributable bytes: %d (%d upload, %d download)\n",
			item.RawLocalDeltaBytes, item.RawLocalUploadBytes, item.RawLocalDownloadBytes)
		pct := "unknown"
		if item.EstimatedUsedPct != nil {
			pct = fmt.Sprintf("%.2f%%", *item.EstimatedUsedPct)
		}
		fmt.Fprintf(&out, "  Estimated used: %s (%s), remaining: %s\n",
			quotaAmount(item.EstimatedUsedBytes, "bytes"), pct, quotaAmount(item.EstimatedRemainingBytes, "bytes"))
		expiry := quotaAmount(item.ExpireInSeconds, "seconds remaining")
		if item.ExpiryStatus == "expired" {
			expiry = "expired"
		}
		fmt.Fprintf(&out, "  Expiry: %s\n", expiry)
		if item.LocalDeltaIsLowerBound {
			fmt.Fprintln(&out, "  The local delta is a lower-bound estimate. Usage on other devices sharing the plan "+
				"can make the estimated remaining quota optimistic (higher than the provider's actual remaining quota).")
		}
		if item.IncompleteCoverage {
			fmt.Fprintln(&out, "  Local metering has incomplete coverage.")
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func quotaAmount[T int64 | uint64](value *T, unit string) string {
	if value == nil {
		return "unknown"
	}
	return fmt.Sprintf("%d %s", *value, unit)
}
