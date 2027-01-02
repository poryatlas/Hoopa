package daemon

import (
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	guardrailEvalInterval  = 5 * time.Second
	guardrailActionTimeout = 30 * time.Second
	maxReportedLargeConns  = 4096
)

func (s *Server) guardrailContext() (context.Context, context.CancelFunc) {
	base := s.telemetryCtx
	if base == nil {
		base = context.Background()
	}
	var preflightCancel context.CancelFunc
	if s.shutdown.preflightCtx != nil {
		base, preflightCancel = s.shutdown.preflight(base)
	}
	ctx, cancel := context.WithTimeout(base, guardrailActionTimeout)
	return ctx, func() {
		cancel()
		if preflightCancel != nil {
			preflightCancel()
		}
	}
}

func saturatingSumInt64(a, b uint64) int64 {
	if a >= math.MaxInt64 || b >= math.MaxInt64 || a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return int64(a + b)
}

func (s *Server) evaluateGuardrailsAfterTick(ctx context.Context, cfg store.Config, input meter.TickInput) {
	now := input.ObservedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.expireBreakersIfNeeded(ctx, now)

	g := cfg.EffectiveMetering().Guardrails
	if !g.Enabled || s.telemetry == nil {
		return
	}
	// Single-connection large-transfer audit runs on every tick for immediate visibility.
	if g.LargeConnectionBytes > 0 {
		s.auditLargeConnections(ctx, g.LargeConnectionBytes, input.Connections, now)
	}

	// Rolling window burst & local monthly budget checks are throttled to guardrailEvalInterval.
	s.guardrailMu.Lock()
	due := s.lastGuardrailEval.IsZero() || now.Sub(s.lastGuardrailEval) >= guardrailEvalInterval
	if due {
		s.lastGuardrailEval = now
	}
	s.guardrailMu.Unlock()
	if !due {
		return
	}
	if err := s.evaluateGuardrailThresholds(ctx, g, now); err != nil && ctx.Err() == nil {
		log.Printf("hoopa: guardrail evaluation warning: %s", s.redactHealthError(err.Error()))
	}
}

func (s *Server) auditLargeConnections(ctx context.Context, threshold int64, conns []meter.ObservedConnection, now time.Time) {
	var newlyLarge []meter.ObservedConnection
	s.guardrailMu.Lock()
	if s.reportedLargeConns == nil {
		s.reportedLargeConns = make(map[string]time.Time)
	}
	for k, seenAt := range s.reportedLargeConns {
		if now.Sub(seenAt) > 24*time.Hour {
			delete(s.reportedLargeConns, k)
		}
	}
	for _, c := range conns {
		if c.TrafficClass != "proxied" {
			continue
		}
		total := saturatingSumInt64(c.Upload, c.Download)
		if total < threshold {
			continue
		}
		key := c.ConnID + "|" + c.ConnStart
		if _, reported := s.reportedLargeConns[key]; reported {
			continue
		}
		if len(s.reportedLargeConns) >= maxReportedLargeConns {
			var oldestKey string
			var oldestAt time.Time
			for k, t := range s.reportedLargeConns {
				if oldestKey == "" || t.Before(oldestAt) {
					oldestKey, oldestAt = k, t
				}
			}
			if oldestKey != "" {
				delete(s.reportedLargeConns, oldestKey)
			}
		}
		s.reportedLargeConns[key] = now
		newlyLarge = append(newlyLarge, c)
	}
	s.guardrailMu.Unlock()

	for _, c := range newlyLarge {
		scopeKind, scopeName := "route", c.RouteName
		if scopeName == "" {
			scopeKind, scopeName = "core", "mihomo"
		}
		total := saturatingSumInt64(c.Upload, c.Download)
		safeDomain := store.RedactPrivateURLs(nonEmptyOr(c.Domain, "unknown"))
		obs := meter.IncidentObservation{
			IncidentKey: fmt.Sprintf("large_connection:%s:%s", c.ConnID, c.ConnStart),
			EventType:   "large_connection",
			Severity:    "warning",
			ScopeKind:   scopeKind,
			ScopeName:   scopeName,
			SourceKey:   fmt.Sprintf("large_connection:%s:%s", c.ConnID, c.ConnStart),
			ObservedAt:  now,
			Summary:     fmt.Sprintf("Large proxied connection observed (%d bytes) to %s", total, safeDomain),
			Context: map[string]any{
				"conn_id":         c.ConnID,
				"route":           c.RouteName,
				"pool":            c.PoolName,
				"domain":          safeDomain,
				"process":         c.ProcessName,
				"upload_bytes":    c.Upload,
				"download_bytes":  c.Download,
				"total_bytes":     total,
				"threshold_bytes": threshold,
			},
			DiagnosticCommand: "hoopa conns list",
			DoctorCommand:     "hoopa usage by-domain --top 10",
		}
		if c.RouteName != "" {
			obs.AffectedRoutes = []string{c.RouteName}
		}
		_ = s.commitGuardrailObservation(ctx, obs)
	}
}

func applyBurstBaseline(target, windowBucket string, now time.Time, windowSec int, ev store.BreakerEvidence, baselines map[string]store.BreakerBaseline) store.BreakerEvidence {
	b, ok := baselines[target]
	if !ok {
		return ev
	}
	overlap := time.Duration(windowSec)*time.Second + time.Hour
	if b.WindowBucket != windowBucket && (b.ResetAt.IsZero() || now.Sub(b.ResetAt) >= overlap) {
		return ev
	}
	out := ev
	if b.WindowTotalBytes > 0 {
		out.TotalBytes -= b.WindowTotalBytes
		if out.TotalBytes < 0 {
			out.TotalBytes = 0
		}
	}
	if b.WindowUploadBytes > 0 {
		out.UploadBytes -= b.WindowUploadBytes
		if out.UploadBytes < 0 {
			out.UploadBytes = 0
		}
	}
	return out
}

func (s *Server) evaluateGuardrailThresholds(ctx context.Context, g store.EffectiveGuardrailsConfig, now time.Time) error {
	if s.telemetry == nil {
		return nil
	}
	db := s.telemetry.WriterDB()
	var baselines map[string]store.BreakerBaseline
	if st, err := store.ReadBreakers(s.state); err == nil {
		baselines = st.Baselines
	}

	var windowSnap meter.GuardrailWindowSnapshot
	var windowLoaded bool
	ensureWindow := func() (meter.GuardrailWindowSnapshot, error) {
		if windowLoaded {
			return windowSnap, nil
		}
		var err error
		windowSnap, err = meter.QueryGuardrailWindow(ctx, db, now, g.WindowSec)
		if err == nil {
			windowLoaded = true
		}
		return windowSnap, err
	}

	// 1. Rolling window burst checks (bidirectional: upload and/or total).
	if g.BurstTotalBytes > 0 || g.BurstUploadBytes > 0 {
		snap, err := ensureWindow()
		if err != nil {
			return err
		}
		activeRuntime := s.publishedRuntime.Load()
		activeRoutes := make(map[string]bool)
		pinnedRoutes := make(map[string]bool)
		if activeRuntime != nil {
			for name, r := range activeRuntime.Routes {
				activeRoutes[name] = true
				if r.Type == string(route.Pinned) {
					pinnedRoutes[name] = true
				}
			}
		}
		windowBucket := meter.FormatHourBucket(now)

		checkScope := func(scopeKind, scopeName string, rawEv store.BreakerEvidence) {
			target := scopeKind + ":" + scopeName
			ev := applyBurstBaseline(target, windowBucket, now, g.WindowSec, rawEv, baselines)
			reason := ""
			if g.BurstUploadBytes > 0 && ev.UploadBytes >= g.BurstUploadBytes {
				reason = "burst_upload"
			} else if g.BurstTotalBytes > 0 && ev.TotalBytes >= g.BurstTotalBytes {
				reason = "burst_total"
			}
			if reason == "" {
				return
			}
			sev := "warning"
			if g.Action == "reject" {
				sev = "critical"
			}
			obs := meter.IncidentObservation{
				IncidentKey: fmt.Sprintf("traffic_burst:%s:%s:%s", scopeKind, scopeName, windowBucket),
				EventType:   "traffic_burst",
				Severity:    sev,
				ScopeKind:   scopeKind,
				ScopeName:   scopeName,
				SourceKey:   fmt.Sprintf("traffic_burst:%s:%s:%s:%s", scopeKind, scopeName, reason, windowBucket),
				ObservedAt:  now,
				Summary:     fmt.Sprintf("Proxied traffic %s burst on %s:%s (%d total, %d upload in %ds)", reason, scopeKind, scopeName, ev.TotalBytes, ev.UploadBytes, g.WindowSec),
				Context: map[string]any{
					"reason":             reason,
					"scope_kind":         scopeKind,
					"scope_name":         scopeName,
					"window_sec":         g.WindowSec,
					"upload_bytes":       ev.UploadBytes,
					"download_bytes":     ev.DownloadBytes,
					"total_bytes":        ev.TotalBytes,
					"burst_total_bytes":  g.BurstTotalBytes,
					"burst_upload_bytes": g.BurstUploadBytes,
					"action":             g.Action,
					"top_domains":        snap.TopDomains,
					"top_processes":      snap.TopProcesses,
				},
				DiagnosticCommand: "hoopa usage by-domain --top 10",
				DoctorCommand:     "hoopa breaker list",
			}
			if scopeKind == "route" {
				obs.AffectedRoutes = []string{scopeName}
			}
			_ = s.commitGuardrailObservation(ctx, obs)
			if g.Action == "reject" {
				if err := s.tripCircuitBreaker(ctx, scopeKind, scopeName, reason, now, g.BreakerTTLSec, ev, snap.TopDomains, snap.TopProcesses); err != nil && ctx.Err() == nil {
					log.Printf("hoopa: circuit breaker activation warning for %s: %s", target, s.redactHealthError(err.Error()))
				}
			}
		}

		evaluatedRoutes := make(map[string]bool)
		// Always evaluate pinned routes at route granularity (strict Fail-Closed).
		routeNames := make([]string, 0, len(snap.ByRoute))
		for name := range snap.ByRoute {
			routeNames = append(routeNames, name)
		}
		sort.Strings(routeNames)
		for _, name := range routeNames {
			if g.BreakerScope == "route" || pinnedRoutes[name] || len(snap.ByPool) == 0 {
				evaluatedRoutes[name] = true
				checkScope("route", name, snap.ByRoute[name])
			}
		}
		// Evaluate pools when breaker_scope == "pool" (preserves DIRECT and healthy sibling pools).
		// Classic non-pinned rule-routed routes without pools emit hoopa-route::<name> into ByPool;
		// because route and pool names are globally disjoint, any key matching an active route is
		// classified as route:<name> rather than a nonexistent pool:<name>.
		if g.BreakerScope == "pool" {
			poolNames := make([]string, 0, len(snap.ByPool))
			for name := range snap.ByPool {
				poolNames = append(poolNames, name)
			}
			sort.Strings(poolNames)
			for _, name := range poolNames {
				if activeRoutes[name] {
					if !evaluatedRoutes[name] {
						evaluatedRoutes[name] = true
						checkScope("route", name, snap.ByPool[name])
					}
					continue
				}
				checkScope("pool", name, snap.ByPool[name])
			}
		}
	}

	// 2. Local monthly budget checks (fallback when Subscription-Userinfo is absent).
	monthKey := now.UTC().Format("2006-01")
	scopes := make([]string, 0, len(g.LocalMonthlyBudgets))
	for scope := range g.LocalMonthlyBudgets {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		budget := g.LocalMonthlyBudgets[scope]
		kind, name, ok := strings.Cut(scope, ":")
		if !ok {
			continue
		}
		up, down, err := meter.QueryMonthlyProxiedBytes(ctx, db, now, kind, name)
		if err != nil {
			return err
		}
		total := up + down
		if total <= 0 || budget.LimitBytes <= 0 {
			continue
		}
		pct := int(total * 100 / budget.LimitBytes)
		var eventType, severity string
		switch {
		case pct >= budget.CriticalPct:
			eventType, severity = "local_budget_critical", "critical"
		case pct >= budget.WarningPct:
			eventType, severity = "local_budget_warning", "warning"
		default:
			continue
		}
		scopeKind := kind
		if kind == "sub" {
			scopeKind = "subscription"
		}
		obs := meter.IncidentObservation{
			IncidentKey: fmt.Sprintf("local_budget:%s:%s", scope, monthKey),
			EventType:   eventType,
			Severity:    severity,
			ScopeKind:   scopeKind,
			ScopeName:   name,
			SourceKey:   fmt.Sprintf("local_budget:%s:%s:%s", scope, monthKey, eventType),
			ObservedAt:  now,
			Summary:     fmt.Sprintf("Local monthly budget %s for %s (%d%% of %d bytes)", eventType, scope, pct, budget.LimitBytes),
			Context: map[string]any{
				"scope":          scope,
				"month":          monthKey,
				"upload_bytes":   up,
				"download_bytes": down,
				"total_bytes":    total,
				"limit_bytes":    budget.LimitBytes,
				"used_pct":       pct,
			},
			DiagnosticCommand: "hoopa usage --window month",
			DoctorCommand:     "hoopa breaker list",
		}
		if kind == "route" {
			obs.AffectedRoutes = []string{name}
		}
		_ = s.commitGuardrailObservation(ctx, obs)
		if g.Action == "reject" && (kind == "route" || kind == "pool") {
			effectiveMonthly := total
			if b, hasBase := baselines[scope]; hasBase && b.MonthKey == monthKey && b.MonthTotalBytes > 0 {
				effectiveMonthly -= b.MonthTotalBytes
				if effectiveMonthly < 0 {
					effectiveMonthly = 0
				}
			}
			if effectiveMonthly >= budget.LimitBytes {
				snap, _ := ensureWindow()
				ev := store.BreakerEvidence{Key: name, UploadBytes: up, DownloadBytes: down, TotalBytes: total}
				if err := s.tripCircuitBreaker(ctx, kind, name, "local_monthly_budget", now, g.BreakerTTLSec, ev, snap.TopDomains, snap.TopProcesses); err != nil && ctx.Err() == nil {
					log.Printf("hoopa: circuit breaker activation warning for %s: %s", scope, s.redactHealthError(err.Error()))
				}
			}
		}
	}
	return nil
}

func (s *Server) captureResetBaseline(ctx context.Context, scopeKind, scopeName string, now time.Time) store.BreakerBaseline {
	base := store.BreakerBaseline{
		WindowBucket: meter.FormatHourBucket(now),
		MonthKey:     now.UTC().Format("2006-01"),
		ResetAt:      now.UTC(),
	}
	if s.telemetry == nil {
		return base
	}
	db := s.telemetry.WriterDB()
	windowSec := 3600
	if cfg, err := s.loadEffectiveConfigReadOnly(ctx); err == nil {
		windowSec = cfg.EffectiveMetering().Guardrails.WindowSec
	}
	if snap, err := meter.QueryGuardrailWindow(ctx, db, now, windowSec); err == nil {
		var ev store.BreakerEvidence
		if scopeKind == "route" {
			ev = snap.ByRoute[scopeName]
		} else {
			ev = snap.ByPool[scopeName]
		}
		base.WindowTotalBytes = ev.TotalBytes
		base.WindowUploadBytes = ev.UploadBytes
	}
	if up, down, err := meter.QueryMonthlyProxiedBytes(ctx, db, now, scopeKind, scopeName); err == nil {
		base.MonthTotalBytes = up + down
	}
	return base
}

func (s *Server) tripCircuitBreaker(ctx context.Context, scopeKind, scopeName, reason string, now time.Time, ttlSec int, ev store.BreakerEvidence, topDomains, topProcesses []store.BreakerEvidence) error {
	if scopeKind != "route" && scopeKind != "pool" {
		return nil
	}
	target := scopeKind + ":" + scopeName
	s.guardrailMu.Lock()
	st, err := store.ReadBreakers(s.state)
	if err != nil {
		s.guardrailMu.Unlock()
		return err
	}
	if existing, ok := st.Breakers[target]; ok && now.Before(existing.ExpiresAt) {
		s.guardrailMu.Unlock()
		return nil
	}
	breaker := store.ActiveBreaker{
		Target:       target,
		ScopeKind:    scopeKind,
		ScopeName:    scopeName,
		Reason:       reason,
		TriggeredAt:  now,
		ExpiresAt:    now.Add(time.Duration(ttlSec) * time.Second),
		WindowBytes:  ev.TotalBytes,
		UploadBytes:  ev.UploadBytes,
		TopDomains:   topDomains,
		TopProcesses: topProcesses,
	}
	st.Breakers[target] = breaker
	err = store.WriteBreakers(s.state, st)
	s.guardrailMu.Unlock()
	if err != nil {
		return err
	}

	// Apply Fail-Closed REJECT config first; roll back breakers.json if live apply fails so
	// persisted breaker state never diverges from live Mihomo.
	_, applyErr := s.autoApplyManaged(ctx)
	if applyErr != nil {
		s.guardrailMu.Lock()
		if cur, readErr := store.ReadBreakers(s.state); readErr == nil {
			delete(cur.Breakers, target)
			_ = store.WriteBreakers(s.state, cur)
		}
		s.guardrailMu.Unlock()
		return applyErr
	}

	obs := meter.IncidentObservation{
		IncidentKey: "circuit_breaker:" + target,
		EventType:   "circuit_breaker",
		Severity:    "critical",
		ScopeKind:   scopeKind,
		ScopeName:   scopeName,
		SourceKey:   fmt.Sprintf("circuit_breaker:%s:%d", target, now.UnixNano()),
		ObservedAt:  now,
		Summary:     fmt.Sprintf("Fail-Closed circuit breaker tripped on %s (%s); traffic set to REJECT until %s", target, reason, breaker.ExpiresAt.Format(time.RFC3339)),
		Context: map[string]any{
			"target":        target,
			"reason":        reason,
			"expires_at":    breaker.ExpiresAt.Format(time.RFC3339),
			"window_bytes":  ev.TotalBytes,
			"upload_bytes":  ev.UploadBytes,
			"top_domains":   topDomains,
			"top_processes": topProcesses,
		},
		DiagnosticCommand: "hoopa breaker reset " + target,
		DoctorCommand:     "hoopa breaker list",
	}
	if scopeKind == "route" {
		obs.AffectedRoutes = []string{scopeName}
	}
	_ = s.commitGuardrailObservation(ctx, obs)

	// Immediately terminate active connections belonging to the tripped target.
	var filter connectionFilter
	if scopeKind == "route" {
		filter.route = scopeName
	} else {
		filter.pool = scopeName
	}
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, _ = s.closeMatchingConnections(closeCtx, filter)
	cancel()
	return nil
}

func (s *Server) expireBreakersIfNeeded(ctx context.Context, now time.Time) {
	if s.state == nil {
		return
	}
	if s.shutdown.preflightCtx != nil && s.shutdown.preflightCtx.Err() != nil {
		return
	}
	s.guardrailMu.Lock()
	st, err := store.ReadBreakers(s.state)
	if err != nil || len(st.Breakers) == 0 {
		s.guardrailMu.Unlock()
		return
	}
	expiredEntries := make(map[string]store.ActiveBreaker)
	prevBaselines := make(map[string]store.BreakerBaseline)
	hadPrevBaseline := make(map[string]bool)
	for target, b := range st.Breakers {
		if !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) {
			expiredEntries[target] = b
			if pb, ok := st.Baselines[target]; ok {
				prevBaselines[target] = pb
				hadPrevBaseline[target] = true
			}
			delete(st.Breakers, target)
		}
	}
	if len(expiredEntries) == 0 {
		s.guardrailMu.Unlock()
		return
	}
	s.guardrailMu.Unlock()

	// Capture reset baselines outside guardrailMu so historical traffic in the same window/month
	// does not immediately re-trip expired breakers.
	newBaselines := make(map[string]store.BreakerBaseline, len(expiredEntries))
	for target, b := range expiredEntries {
		newBaselines[target] = s.captureResetBaseline(ctx, b.ScopeKind, b.ScopeName, now)
	}

	s.guardrailMu.Lock()
	st, err = store.ReadBreakers(s.state)
	if err != nil {
		s.guardrailMu.Unlock()
		return
	}
	removed := make([]string, 0, len(expiredEntries))
	for target := range expiredEntries {
		if b, ok := st.Breakers[target]; ok && !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) {
			delete(st.Breakers, target)
			st.Baselines[target] = newBaselines[target]
			removed = append(removed, target)
		}
	}
	if len(removed) == 0 {
		s.guardrailMu.Unlock()
		return
	}
	writeErr := store.WriteBreakers(s.state, st)
	s.guardrailMu.Unlock()
	if writeErr != nil {
		return
	}

	if _, applyErr := s.autoApplyManaged(ctx); applyErr != nil {
		// Restore expired entries so a later tick retries live restoration instead of leaving
		// Mihomo stuck in REJECT.
		s.guardrailMu.Lock()
		if cur, readErr := store.ReadBreakers(s.state); readErr == nil {
			for _, target := range removed {
				cur.Breakers[target] = expiredEntries[target]
				if hadPrevBaseline[target] {
					cur.Baselines[target] = prevBaselines[target]
				} else {
					delete(cur.Baselines, target)
				}
			}
			_ = store.WriteBreakers(s.state, cur)
		}
		s.guardrailMu.Unlock()
		if ctx.Err() == nil {
			log.Printf("hoopa: circuit breaker expiry restore warning: %s", s.redactHealthError(applyErr.Error()))
		}
		return
	}

	sort.Strings(removed)
	for _, target := range removed {
		_ = s.commitGuardrailResolution(ctx, meter.IncidentResolution{
			IncidentKey:       "circuit_breaker:" + target,
			SourceKey:         fmt.Sprintf("circuit_breaker:%s:expired:%d", target, now.UnixNano()),
			ResolvedAt:        now,
			Summary:           fmt.Sprintf("Circuit breaker on %s expired and restored", target),
			Context:           map[string]any{"target": target, "reason": "ttl_expired"},
			DiagnosticCommand: "hoopa breaker list",
		})
	}
}

func (s *Server) commitGuardrailObservation(ctx context.Context, obs meter.IncidentObservation) error {
	if s.telemetry == nil {
		return nil
	}
	sink := s.prepareIncidentSink(ctx)
	tx, err := s.telemetry.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, emitted, err := sink.ObserveTx(ctx, tx, obs)
	if err != nil {
		return err
	}
	if !emitted {
		return tx.Commit()
	}
	now := obs.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := meter.BumpCommitSeqTx(ctx, tx, &now, true); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.telemetry.MarkDirty()
	s.wakeHealthPublisher()
	return nil
}

func (s *Server) commitGuardrailResolution(ctx context.Context, res meter.IncidentResolution) error {
	if s.telemetry == nil {
		return nil
	}
	sink := s.prepareIncidentSink(ctx)
	tx, err := s.telemetry.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	emitted, err := sink.ResolveTx(ctx, tx, res)
	if err != nil {
		return err
	}
	if !emitted {
		return tx.Commit()
	}
	now := res.ResolvedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := meter.BumpCommitSeqTx(ctx, tx, &now, true); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.telemetry.MarkDirty()
	s.wakeHealthPublisher()
	return nil
}

func (s *Server) handleBreakers(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		if r.URL.RawQuery != "" {
			return nil, store.ControlError("invalid_request", "GET /v1/breakers does not accept query parameters", nil)
		}
		now := time.Now().UTC()
		s.expireBreakersIfNeeded(ctx, now)

		cfg, err := s.loadEffectiveConfigReadOnly(ctx)
		if err != nil {
			return nil, err
		}
		st, err := store.ReadBreakers(s.state)
		if err != nil {
			return nil, err
		}
		items := make([]store.ActiveBreaker, 0, len(st.Breakers))
		keys := make([]string, 0, len(st.Breakers))
		for key := range st.Breakers {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			items = append(items, st.Breakers[key])
		}
		g := cfg.EffectiveMetering().Guardrails
		return map[string]any{
			"guardrails_enabled": g.Enabled,
			"action":             g.Action,
			"breakers":           items,
		}, nil
	})
}

func (s *Server) handleBreakerReset(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		if err := readRequest(r, &struct{}{}); err != nil {
			return nil, err
		}
		rawTarget := strings.TrimSpace(r.PathValue("target"))
		if rawTarget == "" {
			return nil, store.ControlError("invalid_request", "A circuit breaker target is required", nil)
		}
		s.guardrailMu.Lock()
		st, err := store.ReadBreakers(s.state)
		if err != nil {
			s.guardrailMu.Unlock()
			return nil, err
		}
		target := ""
		if _, ok := st.Breakers[rawTarget]; ok {
			target = rawTarget
		} else {
			var matches []string
			for key, b := range st.Breakers {
				if b.ScopeName == rawTarget {
					matches = append(matches, key)
				}
			}
			if len(matches) == 1 {
				target = matches[0]
			} else if len(matches) > 1 {
				s.guardrailMu.Unlock()
				return nil, store.ControlError("invalid_request", "Ambiguous breaker target; specify route:<name> or pool:<name>", nil)
			}
		}
		if target == "" {
			s.guardrailMu.Unlock()
			return nil, store.ControlError("not_found", "Active circuit breaker not found", map[string]any{"target": store.Redact(rawTarget)})
		}
		removed := st.Breakers[target]
		prevBaseline, hadPrevBaseline := st.Baselines[target]
		s.guardrailMu.Unlock()

		now := time.Now().UTC()
		newBaseline := s.captureResetBaseline(ctx, removed.ScopeKind, removed.ScopeName, now)

		s.guardrailMu.Lock()
		st, err = store.ReadBreakers(s.state)
		if err != nil {
			s.guardrailMu.Unlock()
			return nil, err
		}
		if _, stillThere := st.Breakers[target]; !stillThere {
			s.guardrailMu.Unlock()
			return nil, store.ControlError("not_found", "Active circuit breaker not found", map[string]any{"target": store.Redact(rawTarget)})
		}
		delete(st.Breakers, target)
		st.Baselines[target] = newBaseline
		err = store.WriteBreakers(s.state, st)
		s.guardrailMu.Unlock()
		if err != nil {
			return nil, err
		}

		applied, applyErr := s.autoApplyManaged(ctx)
		if applyErr != nil {
			s.guardrailMu.Lock()
			if cur, readErr := store.ReadBreakers(s.state); readErr == nil {
				cur.Breakers[target] = removed
				if hadPrevBaseline {
					cur.Baselines[target] = prevBaseline
				} else {
					delete(cur.Baselines, target)
				}
				_ = store.WriteBreakers(s.state, cur)
			}
			s.guardrailMu.Unlock()
			return nil, applyErr
		}

		_ = s.commitGuardrailResolution(ctx, meter.IncidentResolution{
			IncidentKey:       "circuit_breaker:" + target,
			SourceKey:         fmt.Sprintf("circuit_breaker:%s:manual_reset:%d", target, now.UnixNano()),
			ResolvedAt:        now,
			Summary:           fmt.Sprintf("Circuit breaker on %s manually reset", target),
			Context:           map[string]any{"target": target, "reason": "manual_reset"},
			DiagnosticCommand: "hoopa breaker list",
		})
		return map[string]any{
			"reset":   target,
			"applied": applied,
		}, nil
	})
}

func nonEmptyOr(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}
