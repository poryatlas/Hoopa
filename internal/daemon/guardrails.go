package daemon

import (
	"context"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const guardrailEvalInterval = 5 * time.Second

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
		total := int64(c.Upload + c.Download)
		if total < threshold {
			continue
		}
		key := c.ConnID + "|" + c.ConnStart
		if _, reported := s.reportedLargeConns[key]; reported {
			continue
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
		total := int64(c.Upload + c.Download)
		obs := meter.IncidentObservation{
			IncidentKey: fmt.Sprintf("large_connection:%s:%s", c.ConnID, c.ConnStart),
			EventType:   "large_connection",
			Severity:    "warning",
			ScopeKind:   scopeKind,
			ScopeName:   scopeName,
			SourceKey:   fmt.Sprintf("large_connection:%s:%s", c.ConnID, c.ConnStart),
			ObservedAt:  now,
			Summary:     fmt.Sprintf("Large proxied connection observed (%d bytes) to %s", total, nonEmptyOr(c.Domain, "unknown")),
			Context: map[string]any{
				"conn_id":         c.ConnID,
				"route":           c.RouteName,
				"pool":            c.PoolName,
				"domain":          store.RedactPrivateURLs(c.Domain),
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

func (s *Server) evaluateGuardrailThresholds(ctx context.Context, g store.EffectiveGuardrailsConfig, now time.Time) error {
	if s.telemetry == nil {
		return nil
	}
	db := s.telemetry.WriterDB()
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
		pinnedRoutes := make(map[string]bool)
		if activeRuntime != nil {
			for name, r := range activeRuntime.Routes {
				if r.Type == string(route.Pinned) {
					pinnedRoutes[name] = true
				}
			}
		}
		windowBucket := meter.FormatHourBucket(now)

		checkScope := func(scopeKind, scopeName string, ev store.BreakerEvidence) {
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
				_ = s.tripCircuitBreaker(ctx, scopeKind, scopeName, reason, now, g.BreakerTTLSec, ev, snap.TopDomains, snap.TopProcesses)
			}
		}

		// Always evaluate pinned routes at route granularity (strict Fail-Closed).
		for _, name := range slices.Sorted(maps.Keys(snap.ByRoute)) {
			if g.BreakerScope == "route" || pinnedRoutes[name] || len(snap.ByPool) == 0 {
				checkScope("route", name, snap.ByRoute[name])
			}
		}
		// Evaluate pools when breaker_scope == "pool" (preserves DIRECT and healthy sibling pools).
		if g.BreakerScope == "pool" {
			for _, name := range slices.Sorted(maps.Keys(snap.ByPool)) {
				if pinnedRoutes[name] {
					continue
				}
				checkScope("pool", name, snap.ByPool[name])
			}
		}
	}

	// 2. Local monthly budget checks (fallback when Subscription-Userinfo is absent).
	monthKey := now.UTC().Format("2006-01")
	for _, scope := range slices.Sorted(maps.Keys(g.LocalMonthlyBudgets)) {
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
		if g.Action == "reject" && total >= budget.LimitBytes && (kind == "route" || kind == "pool") {
			snap, _ := ensureWindow()
			ev := store.BreakerEvidence{Key: name, UploadBytes: up, DownloadBytes: down, TotalBytes: total}
			_ = s.tripCircuitBreaker(ctx, kind, name, "local_monthly_budget", now, g.BreakerTTLSec, ev, snap.TopDomains, snap.TopProcesses)
		}
	}
	return nil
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

	// Apply Fail-Closed REJECT config, then immediately close active matching connections.
	_, applyErr := s.autoApplyManaged(ctx)
	var filter connectionFilter
	if scopeKind == "route" {
		filter.route = scopeName
	} else {
		filter.pool = scopeName
	}
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = s.closeMatchingConnections(closeCtx, filter)
	return applyErr
}

func (s *Server) expireBreakersIfNeeded(ctx context.Context, now time.Time) {
	if s.state == nil {
		return
	}
	s.guardrailMu.Lock()
	st, err := store.ReadBreakers(s.state)
	if err != nil || len(st.Breakers) == 0 {
		s.guardrailMu.Unlock()
		return
	}
	var expired []string
	for target, b := range st.Breakers {
		if !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) {
			expired = append(expired, target)
			delete(st.Breakers, target)
		}
	}
	if len(expired) == 0 {
		s.guardrailMu.Unlock()
		return
	}
	writeErr := store.WriteBreakers(s.state, st)
	s.guardrailMu.Unlock()
	if writeErr != nil {
		return
	}
	for _, target := range expired {
		_ = s.commitGuardrailResolution(ctx, meter.IncidentResolution{
			IncidentKey:       "circuit_breaker:" + target,
			SourceKey:         fmt.Sprintf("circuit_breaker:%s:expired:%d", target, now.UnixNano()),
			ResolvedAt:        now,
			Summary:           fmt.Sprintf("Circuit breaker on %s expired and restored", target),
			Context:           map[string]any{"target": target, "reason": "ttl_expired"},
			DiagnosticCommand: "hoopa breaker list",
		})
	}
	_, _ = s.autoApplyManaged(ctx)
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
	if r.URL.RawQuery != "" {
		writeError(w, store.ControlError("invalid_request", "GET /v1/breakers does not accept query parameters", nil))
		return
	}
	now := time.Now().UTC()
	s.expireBreakersIfNeeded(r.Context(), now)

	cfg, err := s.loadEffectiveConfigReadOnly(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	st, err := store.ReadBreakers(s.state)
	if err != nil {
		writeError(w, err)
		return
	}
	items := make([]store.ActiveBreaker, 0, len(st.Breakers))
	for _, key := range slices.Sorted(maps.Keys(st.Breakers)) {
		items = append(items, st.Breakers[key])
	}
	g := cfg.EffectiveMetering().Guardrails
	writeSuccess(w, map[string]any{
		"guardrails_enabled": g.Enabled,
		"action":             g.Action,
		"breakers":           items,
	})
}

func (s *Server) handleBreakerReset(w http.ResponseWriter, r *http.Request) {
	if err := readRequest(r, &struct{}{}); err != nil {
		writeError(w, err)
		return
	}
	rawTarget := strings.TrimSpace(r.PathValue("target"))
	if rawTarget == "" {
		writeError(w, store.ControlError("invalid_request", "A circuit breaker target is required", nil))
		return
	}
	s.guardrailMu.Lock()
	st, err := store.ReadBreakers(s.state)
	if err != nil {
		s.guardrailMu.Unlock()
		writeError(w, err)
		return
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
			writeError(w, store.ControlError("invalid_request", "Ambiguous breaker target; specify route:<name> or pool:<name>", nil))
			return
		}
	}
	if target == "" {
		s.guardrailMu.Unlock()
		writeError(w, store.ControlError("not_found", "Active circuit breaker not found", map[string]any{"target": store.Redact(rawTarget)}))
		return
	}
	delete(st.Breakers, target)
	err = store.WriteBreakers(s.state, st)
	s.guardrailMu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now().UTC()
	_ = s.commitGuardrailResolution(r.Context(), meter.IncidentResolution{
		IncidentKey:       "circuit_breaker:" + target,
		SourceKey:         fmt.Sprintf("circuit_breaker:%s:manual_reset:%d", target, now.UnixNano()),
		ResolvedAt:        now,
		Summary:           fmt.Sprintf("Circuit breaker on %s manually reset", target),
		Context:           map[string]any{"target": target, "reason": "manual_reset"},
		DiagnosticCommand: "hoopa breaker list",
	})
	applied, applyErr := s.autoApplyManaged(r.Context())
	if applyErr != nil {
		writeError(w, applyErr)
		return
	}
	writeSuccess(w, map[string]any{
		"reset":   target,
		"applied": applied,
	})
}

func nonEmptyOr(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}
