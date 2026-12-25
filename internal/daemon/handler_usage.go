package daemon

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		opts, err := parseUsageQuery(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}
		if s.telemetry == nil {
			return meter.QueryUsageEmpty(opts), nil
		}

		ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		cfg, err := s.syncMonitoringConfigBarrier(ctx)
		if err != nil {
			return nil, err
		}
		if err := s.drainPendingSettlementHandoffs(ctx); err != nil {
			return nil, err
		}
		if err := s.syncRouteInventoryBarrier(ctx); err != nil {
			return nil, err
		}

		runtime, err := core.ReadRuntime(s.state)
		opts.CoreStopped = err == nil && runtime == nil
		opts.LiveCollectorInterrupted = s.collectorInterrupted.Load() || err != nil
		if runtime != nil {
			fd, err := platform.OpenVerifiedPidfd(runtime.ProcessIdentity)
			if err == nil {
				_ = unix.Close(fd)
			} else {
				opts.CoreStopped = core.IsStaleProcess(err)
				opts.LiveCollectorInterrupted = true
			}
		}
		opts.Now = time.Now().UTC()
		opts.SampleIntervalMS = cfg.EffectiveMetering().SampleIntervalMS
		usage, err := meter.QueryUsage(ctx, s.telemetry.WriterDB(), opts)
		for i := range usage.Items {
			usage.Items[i].Key = store.Redact(usage.Items[i].Key, s.discovery.Token)
		}
		return usage, err
	})
}

func parseUsageQuery(raw string) (meter.UsageQueryOptions, error) {
	invalid := func() (meter.UsageQueryOptions, error) {
		return meter.UsageQueryOptions{}, store.ControlError("invalid_request", "Invalid usage query", map[string]any{"reason": "malformed_query"})
	}
	params, err := url.ParseQuery(raw)
	if err != nil {
		return invalid()
	}
	opts := meter.UsageQueryOptions{Source: "live_daemon", DaemonState: "running"}
	for key, values := range params {
		if len(values) != 1 {
			return invalid()
		}
		value := values[0]
		switch key {
		case "window":
			switch value {
			case "day", "week", "month":
				opts.Window = value
			default:
				return invalid()
			}
		case "by":
			switch value {
			case "summary", "route", "pool", "subscription", "process", "domain", "node":
				opts.By = value
			default:
				return invalid()
			}
		case "compare":
			if value != "true" && value != "false" {
				return invalid()
			}
			opts.Compare = value == "true"
		case "tz":
			switch value {
			case "utc", "local":
				opts.Timezone = value
			default:
				return invalid()
			}
		case "top":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > 10000 {
				return invalid()
			}
			opts.Top = n
		case "trend":
			switch value {
			case "hourly", "daily":
				opts.Trend = value
			default:
				return invalid()
			}
		default:
			return invalid()
		}
	}
	return opts, nil
}
