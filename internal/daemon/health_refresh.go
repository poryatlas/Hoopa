package daemon

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

func (s *Server) healthSubscriptionManager() sub.Manager {
	return sub.Manager{Fetcher: route.Fetcher{
		Paths:      s.paths,
		TaintAlive: platform.TaintAlive,
		OpenCoreLiveness: func(state *store.Root) route.LocalCoreLiveness {
			return platform.LocalCoreLiveness{State: state}
		},
	}}
}

// healthRefreshLoop admits a refresh batch only with a fresh, enabled config.
// Local health evaluation runs on the publisher cadence independently of this
// worker, so a slow fetch cannot delay expiry transitions.
func (s *Server) healthRefreshLoop() {
	defer s.telemetryWG.Done()
	ctx := s.telemetryCtx
	if s.shutdown.preflightCtx != nil {
		preflight, cancel := s.shutdown.preflight(ctx)
		defer cancel()
		ctx = preflight
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var lastRefresh time.Time
	for ctx.Err() == nil {
		readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		cfg, err := s.loadEffectiveConfigReadOnly(readCtx)
		cancel()
		refresh := cfg.EffectiveHealth().Refresh
		switch {
		case err != nil:
			// The periodic local evaluation reports config errors.
		case !refresh.Enabled:
			lastRefresh = time.Time{}
		case lastRefresh.IsZero() || time.Since(lastRefresh) >= time.Duration(refresh.IntervalSec)*time.Second:
			if err := s.runScheduledHealthRefresh(ctx); err != nil && ctx.Err() == nil {
				log.Printf("hoopa: scheduled subscription refresh: %s", s.redactHealthError(err.Error()))
			}
			lastRefresh = time.Now()
			s.evaluateHealthBestEffort(ctx)
			s.wakeHealthPublisher()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) runScheduledHealthRefresh(ctx context.Context) error {
	readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	lock, err := s.paths.LockConfigContext(readCtx, false)
	cancel()
	if err != nil {
		return err
	}
	files, err := lock.Root().ReadDirNames("subscriptions")
	closeErr := lock.Close()
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err := errors.Join(err, closeErr); err != nil {
		return err
	}
	slices.Sort(files)
	manager := s.healthSubscriptionManager()
	for _, file := range files {
		name, ok := strings.CutSuffix(file, ".yaml")
		if !ok || sub.ValidateName(name) != nil {
			continue
		}

		// An operator can disable refresh while a previous fetch is in flight.
		readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		cfg, err := s.loadEffectiveConfigReadOnly(readCtx)
		cancel()
		if err != nil || !cfg.EffectiveHealth().Refresh.Enabled {
			return err
		}
		if _, err := manager.Update(ctx, name, store.FetchConfig{}); err != nil && ctx.Err() == nil {
			log.Printf("hoopa: scheduled refresh of %q: %s", name, s.redactHealthError(err.Error()))
		}
	}
	return ctx.Err()
}

func (s *Server) evaluateHealthBestEffort(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, telemetryBarrierTimeout)
	cfg, err := s.syncMonitoringConfigBarrier(ctx)
	cancel()
	if err != nil {
		cfg = store.DefaultConfig()
		if !errors.Is(err, context.Canceled) {
			log.Printf("hoopa: periodic monitoring config sync: %s", s.redactHealthError(err.Error()))
		}
	}
	refresh := cfg.EffectiveHealth().Refresh
	ctx, cancel = context.WithTimeout(parent, telemetryBarrierTimeout)
	_, err = s.importPendingJournalsWithConfig(ctx, refresh)
	cancel()
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("hoopa: periodic subscription journal import: %s", s.redactHealthError(err.Error()))
	}

	// Committed quota baselines can still cross expiry and quota thresholds
	// when a journal cannot be read. Give evaluation its own deadline.
	ctx, cancel = context.WithTimeout(parent, telemetryBarrierTimeout)
	defer cancel()
	sink := s.prepareIncidentSink(ctx)
	_, err = meter.EvaluateHealthThresholds(ctx, s.telemetry, refresh, time.Now().UTC(), sink)
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("hoopa: periodic health evaluation: %s", s.redactHealthError(err.Error()))
	}
}

func (s *Server) syncHealthObservations(ctx context.Context, cfg store.EffectiveHealthRefreshConfig) error {
	if _, err := s.importPendingJournalsWithConfig(ctx, cfg); err != nil {
		return err
	}
	sink := s.prepareIncidentSink(ctx)
	_, err := meter.EvaluateHealthThresholds(ctx, s.telemetry, cfg, time.Now().UTC(), sink)
	return err
}

type healthRefreshResult struct {
	Subscription    string `json:"subscription"`
	Status          string `json:"status"`
	ErrorCode       string `json:"error_code"`
	Error           string `json:"error"`
	CacheAgeSeconds *int64 `json:"cache_age_seconds"`
}

// refreshHealthSubscriptions lets Manager own declaration/cache locking. The
// daemon takes neither runtimeMu nor .config.lock around the fetches.
func (s *Server) refreshHealthSubscriptions(ctx context.Context, name string) ([]healthRefreshResult, error) {
	manager := s.healthSubscriptionManager()
	var results []sub.RefreshResult
	if name != "" {
		summary, err := manager.Update(ctx, name, store.FetchConfig{})
		summary.Name = name
		results = []sub.RefreshResult{{Summary: summary, Err: err}}
	} else {
		var err error
		results, err = manager.UpdateAll(ctx, store.FetchConfig{})
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	refreshed := make([]healthRefreshResult, 0, len(results))
	for _, result := range results {
		item := healthRefreshResult{
			Subscription: result.Name, Status: "ok", CacheAgeSeconds: result.CacheAgeSeconds,
		}
		if result.Err != nil {
			item.Status, item.ErrorCode = "refresh_failed", "refresh_failed"
			item.Error = s.redactHealthError(result.Err.Error())
			var unavailable *route.UnavailableError
			if errors.As(result.Err, &unavailable) {
				item.ErrorCode = "route_unavailable"
			}
		}
		refreshed = append(refreshed, item)
	}
	return refreshed, nil
}

func (s *Server) redactHealthError(message string) string {
	return store.RedactPrivateURLs(store.Redact(message, s.discovery.Token))
}
