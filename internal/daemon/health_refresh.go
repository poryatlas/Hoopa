package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

func (s *Server) explicitFetcher() route.Fetcher {
	return route.Fetcher{
		Paths:      s.paths,
		TaintAlive: platform.TaintAlive,
		OpenCoreLiveness: func(state *store.Root) route.LocalCoreLiveness {
			return platform.LocalCoreLiveness{State: state}
		},
	}
}

func (s *Server) healthSubscriptionManager() sub.Manager {
	return sub.Manager{Fetcher: s.explicitFetcher()}
}

func (s *Server) policyManager() policy.Manager {
	return policy.Manager{Fetcher: s.explicitFetcher()}
}

func (s *Server) loadRoutingPolicyReadOnly(ctx context.Context) (policy.RoutingPolicy, error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return policy.RoutingPolicy{}, err
	}
	routing, err := policy.LoadRoutingPolicy(lock.Root())
	_ = lock.Close()
	return routing, err
}

// gfwlistRefreshLoop runs opt-in periodic GFWList cache refreshes when
// gfwlist.refresh.enabled is true and a refresh source is configured.
// Failures keep the last valid cache untouched; auto_apply triggers an atomic
// apply (with automatic LKG rollback) only when the cache digest changes.
func (s *Server) gfwlistRefreshLoop() {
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
		routing, err := s.loadRoutingPolicyReadOnly(readCtx)
		cancel()
		refresh := routing.GFWList.EffectiveRefresh()
		switch {
		case err != nil:
		case !refresh.Enabled || !routing.GFWList.HasRefreshSource():
			lastRefresh = time.Time{}
		case lastRefresh.IsZero() || time.Since(lastRefresh) >= time.Duration(refresh.IntervalSec)*time.Second:
			if _, err := s.runScheduledGFWListRefresh(ctx); err != nil && ctx.Err() == nil {
				log.Printf("hoopa: scheduled gfwlist refresh: %s", s.redactHealthError(err.Error()))
			}
			lastRefresh = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type gfwlistRefreshOutcome struct {
	Changed bool
	Applied bool
}

func (s *Server) runScheduledGFWListRefresh(ctx context.Context) (gfwlistRefreshOutcome, error) {
	readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	routing, err := s.loadRoutingPolicyReadOnly(readCtx)
	cancel()
	if err != nil {
		return gfwlistRefreshOutcome{}, err
	}
	refresh := routing.GFWList.EffectiveRefresh()
	if !refresh.Enabled || !routing.GFWList.HasRefreshSource() {
		return gfwlistRefreshOutcome{}, nil
	}
	mgr := s.policyManager()
	before, _ := mgr.GFWListStatus()
	after, err := mgr.UpdateGFWListWithOptions(ctx, policy.GFWListUpdateOptions{})
	if err != nil {
		return gfwlistRefreshOutcome{}, err
	}
	changed := !before.HasValidCache || after.SHA256 != before.SHA256
	outcome := gfwlistRefreshOutcome{Changed: changed}
	if !changed {
		return outcome, nil
	}
	// Re-check routing policy before auto-applying in case an operator disabled it mid-fetch.
	readCtx, cancel = context.WithTimeout(ctx, telemetryBarrierTimeout)
	routing, err = s.loadRoutingPolicyReadOnly(readCtx)
	cancel()
	if err != nil {
		return outcome, err
	}
	refresh = routing.GFWList.EffectiveRefresh()
	if !routing.GFWList.Enabled || !refresh.Enabled || !refresh.AutoApply {
		return outcome, nil
	}
	applied, err := s.autoApplyManaged(ctx)
	outcome.Applied = applied
	return outcome, err
}

func (s *Server) autoApplyManaged(ctx context.Context) (bool, error) {
	applied := false
	var applyErr error
	res := s.mutationResponse(ctx, func(ctx context.Context) (any, error) {
		if s.current.ActiveSnapshotID == "" || s.current.CoreHealth == "stopped" || s.current.CoreHealth == "isolated" {
			return nil, nil
		}
		result, err := s.apply(ctx)
		if err != nil {
			applyErr = err
			return result, err
		}
		applied = true
		return result, nil
	})
	if applyErr != nil {
		return false, applyErr
	}
	if res.status >= http.StatusBadRequest {
		var env response
		if json.Unmarshal(res.body, &env) == nil && env.Error != nil {
			return false, env.Error
		}
		return false, fmt.Errorf("managed auto-apply rejected with HTTP %d", res.status)
	}
	return applied, nil
}

// geodataRefreshLoop runs opt-in periodic GeoData cache refreshes when
// core.geodata_sources.refresh.enabled is true and at least one GeoData URL
// is configured. Failures preserve the last valid cache; auto_apply triggers
// an atomic apply (with LKG rollback) only when a downloaded file digest changes.
func (s *Server) geodataRefreshLoop() {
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
		sources := cfg.Core.GeoDataSources
		refresh := sources.EffectiveRefresh()
		switch {
		case err != nil:
		case !refresh.Enabled || !sources.HasRefreshSource():
			lastRefresh = time.Time{}
		case lastRefresh.IsZero() || time.Since(lastRefresh) >= time.Duration(refresh.IntervalSec)*time.Second:
			if _, err := s.runScheduledGeoDataRefresh(ctx); err != nil && ctx.Err() == nil {
				log.Printf("hoopa: scheduled geodata refresh: %s", s.redactHealthError(err.Error()))
			}
			lastRefresh = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type geodataRefreshOutcome struct {
	Changed bool
	Applied bool
}

func (s *Server) cachedGeoDataDigests() map[string]string {
	digests := make(map[string]string, 2)
	cache, err := store.OpenRoot(s.paths.CacheDir, false)
	if err != nil {
		return digests
	}
	defer cache.Close()
	for _, name := range []string{core.GeoIPFile, core.GeoSiteFile} {
		if data, _, err := core.ReadGeoData(cache, "", name); err == nil {
			digests[name] = store.SHA256Hex(data)
		}
	}
	return digests
}

func (s *Server) runScheduledGeoDataRefresh(ctx context.Context) (geodataRefreshOutcome, error) {
	readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	cfg, err := s.loadEffectiveConfigReadOnly(readCtx)
	cancel()
	if err != nil {
		return geodataRefreshOutcome{}, err
	}
	sources := cfg.Core.GeoDataSources
	refresh := sources.EffectiveRefresh()
	if !refresh.Enabled || !sources.HasRefreshSource() {
		return geodataRefreshOutcome{}, nil
	}
	before := s.cachedGeoDataDigests()
	downloaded, err := core.DownloadGeoData(ctx, s.paths, s.explicitFetcher(), sources, store.FetchConfig{})
	if err != nil {
		return geodataRefreshOutcome{}, err
	}
	changed := false
	for _, f := range downloaded {
		if f.SHA256 != "" && before[f.Name] != f.SHA256 {
			changed = true
			break
		}
	}
	outcome := geodataRefreshOutcome{Changed: changed}
	if !changed {
		return outcome, nil
	}
	readCtx, cancel = context.WithTimeout(ctx, telemetryBarrierTimeout)
	cfg, err = s.loadEffectiveConfigReadOnly(readCtx)
	cancel()
	if err != nil {
		return outcome, err
	}
	refresh = cfg.Core.GeoDataSources.EffectiveRefresh()
	if !refresh.Enabled || !refresh.AutoApply {
		return outcome, nil
	}
	applied, err := s.autoApplyManaged(ctx)
	outcome.Applied = applied
	return outcome, err
}

// rulesetRefreshLoop runs opt-in periodic rule-set refreshes for declared
// rulesets with refresh.enabled=true. Failures preserve existing caches;
// auto_apply triggers an atomic apply (hot-reload for text/yaml, clean restart
// for binary .mrs) only when a ruleset digest changes.
func (s *Server) rulesetRefreshLoop() {
	defer s.telemetryWG.Done()
	ctx := s.telemetryCtx
	if s.shutdown.preflightCtx != nil {
		preflight, cancel := s.shutdown.preflight(ctx)
		defer cancel()
		ctx = preflight
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastRefresh := make(map[string]time.Time)
	for ctx.Err() == nil {
		readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		routing, err := s.loadRoutingPolicyReadOnly(readCtx)
		cancel()
		if err == nil {
			active := make(map[string]struct{}, len(routing.RuleSets))
			for _, rs := range routing.RuleSets {
				active[rs.Name] = struct{}{}
				refresh := rs.EffectiveRefresh()
				if !refresh.Enabled || !rs.HasRefreshSource() {
					delete(lastRefresh, rs.Name)
					continue
				}
				prev := lastRefresh[rs.Name]
				if prev.IsZero() || time.Since(prev) >= time.Duration(refresh.IntervalSec)*time.Second {
					if _, err := s.runScheduledRuleSetRefresh(ctx, rs.Name); err != nil && ctx.Err() == nil {
						log.Printf("hoopa: scheduled ruleset %q refresh: %s", rs.Name, s.redactHealthError(err.Error()))
					}
					lastRefresh[rs.Name] = time.Now()
				}
			}
			for name := range lastRefresh {
				if _, ok := active[name]; !ok {
					delete(lastRefresh, name)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type rulesetRefreshOutcome struct {
	Changed bool
	Applied bool
}

func (s *Server) runScheduledRuleSetRefresh(ctx context.Context, name string) (rulesetRefreshOutcome, error) {
	readCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	routing, err := s.loadRoutingPolicyReadOnly(readCtx)
	cancel()
	if err != nil {
		return rulesetRefreshOutcome{}, err
	}
	idx := slices.IndexFunc(routing.RuleSets, func(rs policy.RuleSetConfig) bool { return rs.Name == name })
	if idx < 0 {
		return rulesetRefreshOutcome{}, nil
	}
	rs := routing.RuleSets[idx]
	refresh := rs.EffectiveRefresh()
	if !refresh.Enabled || !rs.HasRefreshSource() {
		return rulesetRefreshOutcome{}, nil
	}
	res, err := s.policyManager().RefreshRuleSet(ctx, name, store.FetchConfig{})
	if err != nil {
		return rulesetRefreshOutcome{}, err
	}
	outcome := rulesetRefreshOutcome{Changed: res.Changed}
	if !res.Changed {
		return outcome, nil
	}
	readCtx, cancel = context.WithTimeout(ctx, telemetryBarrierTimeout)
	routing, err = s.loadRoutingPolicyReadOnly(readCtx)
	cancel()
	if err != nil {
		return outcome, err
	}
	idx = slices.IndexFunc(routing.RuleSets, func(r policy.RuleSetConfig) bool { return r.Name == name })
	if idx < 0 {
		return outcome, nil
	}
	refresh = routing.RuleSets[idx].EffectiveRefresh()
	if !refresh.Enabled || !refresh.AutoApply {
		return outcome, nil
	}
	applied, err := s.autoApplyManaged(ctx)
	outcome.Applied = applied
	return outcome, err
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
