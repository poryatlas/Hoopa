package daemon

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/http"
	"net/url"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		opts, err := parseHealthQuery(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}
		defer s.wakeHealthPublisher()
		return s.readLiveHealth(ctx, opts)
	})
}

func parseHealthQuery(raw string) (meter.HealthQueryOptions, error) {
	invalid := func() (meter.HealthQueryOptions, error) {
		return meter.HealthQueryOptions{}, store.ControlError("invalid_request", "Invalid health query",
			map[string]any{"reason": "malformed_query"})
	}
	params, err := url.ParseQuery(raw)
	if err != nil {
		return invalid()
	}
	var opts meter.HealthQueryOptions
	for key, values := range params {
		if len(values) != 1 {
			return invalid()
		}
		switch key {
		case "subscription":
			if sub.ValidateName(values[0]) != nil {
				return invalid()
			}
			opts.Subscription = values[0]
		case "route":
			if store.ValidateRouteName(values[0]) != nil {
				return invalid()
			}
			opts.Route = values[0]
		case "pool":
			if store.ValidateRouteName(values[0]) != nil {
				return invalid()
			}
			opts.Pool = values[0]
		default:
			return invalid()
		}
	}
	return opts, nil
}

func (s *Server) readLiveHealth(ctx context.Context, opts meter.HealthQueryOptions) (meter.HealthResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	opts.Source, opts.DaemonState = "live_daemon", "running"
	var db *sql.DB
	if s.telemetry != nil {
		cfg, err := s.syncMonitoringConfigBarrier(ctx)
		if err != nil {
			return meter.HealthResponse{}, err
		}
		if err := s.drainPendingSettlementHandoffs(ctx); err != nil {
			return meter.HealthResponse{}, err
		}
		if err := s.syncRouteInventoryBarrier(ctx); err != nil {
			return meter.HealthResponse{}, err
		}
		if err := s.syncHealthObservations(ctx, cfg.EffectiveHealth().Refresh); err != nil {
			return meter.HealthResponse{}, err
		}
		if err := s.reconcileOutageInventory(ctx); err != nil {
			return meter.HealthResponse{}, err
		}
		db = s.telemetry.WriterDB()
	}
	status, err := meter.QueryHealth(ctx, db, opts)
	switch {
	case errors.Is(err, meter.ErrHealthSubscriptionNotFound):
		return meter.HealthResponse{}, quotaSubscriptionNotFound()
	case errors.Is(err, meter.ErrHealthRouteNotFound):
		return meter.HealthResponse{}, store.ControlError("not_found", "Route not found",
			map[string]any{"reason": "route_not_found"})
	case errors.Is(err, meter.ErrHealthPoolNotFound):
		return meter.HealthResponse{}, store.ControlError("not_found", "Pool not found",
			map[string]any{"reason": "pool_not_found"})
	case err != nil:
		return meter.HealthResponse{}, err
	}
	for i := range status.Subscriptions {
		signal := &status.Subscriptions[i].RefreshHealth
		if signal.LastError != nil {
			message := s.redactHealthError(*signal.LastError)
			signal.LastError = &message
		}
	}
	return status, nil
}

func (s *Server) wakeHealthPublisher() {
	if s.telemetry != nil && s.telemetry.IsDirty() {
		s.triggerTelemetryPublish()
	}
}

type healthCheckRequest struct {
	Subscription string `json:"subscription"`
	All          bool   `json:"all"`
	Outage       bool   `json:"outage"`
}

type healthCheckResponse struct {
	Refreshed            []healthRefreshResult    `json:"refreshed"`
	OutageRound          *meter.OutageRoundRecord `json:"outage_round"`
	PartialFailure       bool                     `json:"partial_failure"`
	OfflineSnapshotStale bool                     `json:"offline_snapshot_stale"`
	Health               meter.HealthResponse     `json:"health"`
}

func (s *Server) handleHealthCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		reply := prepareResponse(nil, store.ControlError("method_not_allowed", "This endpoint requires POST", nil))
		reply.status = http.StatusMethodNotAllowed
		reply.write(w)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, store.ControlError("invalid_request", "Health checks do not accept query parameters",
			map[string]any{"reason": "malformed_query"}))
		return
	}
	var request healthCheckRequest
	if err := readRequestV2(r, &request); err != nil {
		writeError(w, err)
		return
	}
	var syntaxErr error
	switch {
	case request.Subscription != "" && request.All:
		syntaxErr = store.ControlError("invalid_request", "Specify a subscription or all subscriptions", nil)
	case request.Subscription == "" && !request.All && !request.Outage:
		syntaxErr = store.ControlError("invalid_request", "Specify a subscription refresh or outage check", nil)
	case request.Subscription != "" && sub.ValidateName(request.Subscription) != nil:
		syntaxErr = store.ControlError("invalid_request", "Invalid subscription name", nil)
	}
	if syntaxErr != nil {
		writeError(w, syntaxErr)
		return
	}
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		cfg, err := s.validateHealthCheck(ctx, request)
		if err != nil {
			return nil, err
		}
		if s.telemetry == nil {
			return nil, store.ControlError("internal_error", "Telemetry store is unavailable", nil)
		}

		reply := healthCheckResponse{Refreshed: []healthRefreshResult{}}
		if request.Outage {
			round, err := s.runManualOutageCheck(ctx, cfg)
			if err != nil {
				return nil, err
			}
			reply.OutageRound = &round
		}
		if request.Subscription != "" || request.All {
			reply.Refreshed, err = s.refreshHealthSubscriptions(ctx, request.Subscription)
			if err != nil {
				return nil, err
			}
			for _, item := range reply.Refreshed {
				reply.PartialFailure = reply.PartialFailure || item.Status == "refresh_failed"
			}
		}
		reply.Health, err = s.readLiveHealth(ctx, meter.HealthQueryOptions{})
		if err != nil {
			s.wakeHealthPublisher()
			return nil, err
		}
		publishCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		reply.OfflineSnapshotStale = s.publishSnapshotBestEffort(publishCtx)
		if request.Subscription != "" && !request.Outage && reply.Refreshed[0].ErrorCode == "route_unavailable" {
			return nil, store.ControlError("route_unavailable", "Subscription outbound route is unavailable",
				map[string]any{"reason": "outbound_route_unavailable"})
		}
		return reply, nil
	})
}

func (s *Server) validateHealthCheck(ctx context.Context, request healthCheckRequest) (store.Config, error) {
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	var cfg store.Config
	if request.Subscription != "" {
		lock, err := s.paths.LockConfigContext(ctx, false)
		if err != nil {
			return cfg, err
		}
		_, err = sub.LoadSource(lock.Root(), request.Subscription)
		closeErr := lock.Close()
		if errors.Is(err, fs.ErrNotExist) {
			return cfg, quotaSubscriptionNotFound()
		}
		if err := errors.Join(err, closeErr); err != nil {
			return cfg, err
		}
	}
	if !request.Outage {
		return cfg, nil
	}
	cfg, err := s.loadOutageConfig(ctx)
	if err == nil {
		outage := cfg.EffectiveHealth().Outage
		_, err = store.ValidateOutageTargets(outage.Targets, outage.AllowLoopbackTargets, true)
	}
	var targetErr *store.OutageTargetError
	if errors.As(err, &targetErr) {
		reason := store.ReasonInsufficientOutageTargets
		if targetErr.Reason == store.ReasonLoopbackTargetsNotAllowed {
			reason = targetErr.Reason
		}
		err = store.ControlError("validation_failed", targetErr.Message, map[string]any{"reason": reason})
	}
	return cfg, err
}
