package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

func (s *Server) handleQuota(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		opts, err := parseQuotaQuery(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}
		if s.telemetry == nil {
			if opts.Subscription != "" {
				return nil, quotaSubscriptionNotFound()
			}
			return meter.QueryQuotaEmpty(opts), nil
		}

		ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		if _, err := s.syncMonitoringConfigBarrier(ctx); err != nil {
			return nil, err
		}
		if err := s.drainPendingSettlementHandoffs(ctx); err != nil {
			return nil, err
		}
		imported, err := s.importPendingJournals(ctx)
		if imported.Changed {
			s.triggerTelemetryPublish()
		}
		if err != nil {
			return nil, err
		}

		quota, err := meter.QueryQuota(ctx, s.telemetry.WriterDB(), opts)
		if errors.Is(err, meter.ErrQuotaSubscriptionNotFound) {
			return nil, quotaSubscriptionNotFound()
		}
		return quota, err
	})
}

func parseQuotaQuery(raw string) (meter.QuotaQueryOptions, error) {
	opts := meter.QuotaQueryOptions{Source: "live_daemon", DaemonState: "running"}
	params, err := url.ParseQuery(raw)
	if err == nil {
		if len(params) == 0 {
			return opts, nil
		}
		values := params["subscription"]
		if len(params) == 1 && len(values) == 1 && sub.ValidateName(values[0]) == nil {
			opts.Subscription = values[0]
			return opts, nil
		}
	}
	return meter.QuotaQueryOptions{}, store.ControlError("invalid_request", "Invalid quota query",
		map[string]any{"reason": "malformed_query"})
}

func quotaSubscriptionNotFound() *store.ErrorInfo {
	return store.ControlError("not_found", "Subscription not found", map[string]any{"reason": "subscription_not_found"})
}
