package meter

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// IncidentSink records incident changes in the supplied transaction. A daemon
// sink also enqueues deliveries in that transaction. Emitted reports a new
// event, while ObserveTx also returns the occurrence ID for continuations.
type IncidentSink interface {
	ObserveTx(context.Context, *sql.Tx, IncidentObservation) (occID string, emitted bool, err error)
	ResolveTx(context.Context, *sql.Tx, IncidentResolution) (emitted bool, err error)
	SupersedeTx(context.Context, *sql.Tx, IncidentSupersession) (emitted bool, err error)
}

type IncidentObservation struct {
	IncidentKey       string
	EventType         string
	Severity          string
	ScopeKind         string
	ScopeName         string
	AffectedRoutes    []string
	SourceKey         string
	ObservedAt        time.Time
	Summary           string
	Context           any
	DiagnosticCommand string
	DoctorCommand     string
}

type IncidentResolution struct {
	IncidentKey       string
	SourceKey         string
	ResolvedAt        time.Time
	Summary           string
	Context           any
	DiagnosticCommand string
	DoctorCommand     string
}

type IncidentSupersession struct {
	IncidentKey              string
	SupersededByOccurrenceID string
	SourceKey                string
	ObservedAt               time.Time
	Summary                  string
	Context                  any
	DiagnosticCommand        string
	DoctorCommand            string
}

// SQLIncidentSink writes durable local history when no delivery sink is supplied.
type SQLIncidentSink struct{}

func incidentSinkOrLocal(sink IncidentSink) IncidentSink {
	if sink == nil {
		return SQLIncidentSink{}
	}
	return sink
}

func (SQLIncidentSink) ObserveTx(ctx context.Context, tx *sql.Tx, in IncidentObservation) (string, bool, error) {
	if in.IncidentKey == "" || in.SourceKey == "" || in.EventType == "" {
		return "", false, errors.New("incident observation requires an incident key, source key, and event type")
	}
	if incidentSeverityRank(in.Severity) == 0 {
		return "", false, fmt.Errorf("invalid incident severity %q", in.Severity)
	}
	occID, err := replayedIncident(ctx, tx, in.IncidentKey, in.SourceKey)
	if err != nil || occID != "" {
		return occID, false, err
	}
	routes, err := json.Marshal(append([]string{}, in.AffectedRoutes...))
	if err != nil {
		return "", false, err
	}
	at := FormatTimestamp(in.ObservedAt)
	var severity, lastEventType string
	err = tx.QueryRowContext(ctx, `
		SELECT i.occurrence_id, i.severity, COALESCE((
			SELECT e.event_type FROM events AS e
			WHERE e.occurrence_id = i.occurrence_id AND e.transition IN ('opened', 'escalated')
			ORDER BY e.event_seq DESC LIMIT 1
		), i.event_type)
		FROM incidents AS i WHERE i.incident_key = ? AND i.state = 'open'
	`, in.IncidentKey).Scan(&occID, &severity, &lastEventType)
	transition := ""
	switch {
	case errors.Is(err, sql.ErrNoRows):
		occID, err = incidentID("occ_")
		if err != nil {
			return "", false, err
		}
		transition = "opened"
		_, err = tx.ExecContext(ctx, `
			INSERT INTO incidents (occurrence_id, incident_key, event_type, severity, scope_kind,
				scope_name, affected_routes_json, state, last_source_key, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
		`, occID, in.IncidentKey, in.EventType, in.Severity, in.ScopeKind, in.ScopeName, string(routes), in.SourceKey, at, at)
	case err == nil:
		if incidentSeverityRank(in.Severity) > incidentSeverityRank(severity) {
			severity = in.Severity
			transition = "escalated"
		} else if in.Severity == severity && IsFinalThresholdEscalation(lastEventType, in.EventType) {
			transition = "escalated"
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE incidents SET occurrence_count = occurrence_count + 1, last_source_key = ?,
				last_seen_at = MAX(last_seen_at, ?), severity = ?, affected_routes_json = ?
			WHERE occurrence_id = ?
		`, in.SourceKey, at, severity, string(routes), occID)
	}
	if err != nil {
		return "", false, err
	}
	if err := insertIncidentObservation(ctx, tx, in.IncidentKey, in.SourceKey, occID, at); err != nil {
		return "", false, err
	}
	if transition == "" {
		return occID, false, nil
	}
	if err := insertIncidentEvent(ctx, tx, occID, transition, in); err != nil {
		return "", false, err
	}
	return occID, true, nil
}

// IsFinalThresholdEscalation identifies a threshold increase within the same
// critical severity. The two event types must belong to the same occurrence.
func IsFinalThresholdEscalation(previous, current string) bool {
	return previous == "quota_critical" && current == "quota_exhausted" ||
		previous == "expiry_critical" && current == "expired"
}

func (SQLIncidentSink) ResolveTx(ctx context.Context, tx *sql.Tx, in IncidentResolution) (bool, error) {
	return closeSQLIncident(ctx, tx, IncidentSupersession{
		IncidentKey: in.IncidentKey, SourceKey: in.SourceKey, ObservedAt: in.ResolvedAt,
		Summary: in.Summary, Context: in.Context, DiagnosticCommand: in.DiagnosticCommand, DoctorCommand: in.DoctorCommand,
	}, "resolved", "recovered")
}

func (SQLIncidentSink) SupersedeTx(ctx context.Context, tx *sql.Tx, in IncidentSupersession) (bool, error) {
	return closeSQLIncident(ctx, tx, in, "superseded", "superseded")
}

func closeSQLIncident(ctx context.Context, tx *sql.Tx, in IncidentSupersession, state, transition string) (bool, error) {
	if in.IncidentKey == "" || in.SourceKey == "" {
		return false, errors.New("incident closure requires an incident key and source key")
	}
	replayedID, err := replayedIncident(ctx, tx, in.IncidentKey, in.SourceKey)
	if err != nil || replayedID != "" {
		return false, err
	}
	event := IncidentObservation{
		SourceKey: in.SourceKey, ObservedAt: in.ObservedAt, Summary: in.Summary,
		Context: in.Context, DiagnosticCommand: in.DiagnosticCommand, DoctorCommand: in.DoctorCommand,
	}
	var occID string
	err = tx.QueryRowContext(ctx, `
		SELECT occurrence_id, event_type, severity, scope_kind, scope_name
		FROM incidents WHERE incident_key = ? AND state = 'open'
	`, in.IncidentKey).Scan(&occID, &event.EventType, &event.Severity, &event.ScopeKind, &event.ScopeName)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if transition == "recovered" {
		event.Severity = "info"
	}
	at := FormatTimestamp(in.ObservedAt)
	if _, err := tx.ExecContext(ctx, `
		UPDATE incidents SET state = ?, superseded_by_occurrence_id = NULLIF(?, ''), last_source_key = ?,
			last_seen_at = MAX(last_seen_at, ?), resolved_at = ?
		WHERE occurrence_id = ?
	`, state, in.SupersededByOccurrenceID, in.SourceKey, at, at, occID); err != nil {
		return false, err
	}
	if err := insertIncidentObservation(ctx, tx, in.IncidentKey, in.SourceKey, occID, at); err != nil {
		return false, err
	}
	if err := insertIncidentEvent(ctx, tx, occID, transition, event); err != nil {
		return false, err
	}
	return true, nil
}

func replayedIncident(ctx context.Context, tx *sql.Tx, key, source string) (string, error) {
	var occurrence string
	err := tx.QueryRowContext(ctx, `
		SELECT occurrence_id FROM incident_observations WHERE incident_key = ? AND source_key = ?
	`, key, source).Scan(&occurrence)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return occurrence, err
}

func insertIncidentObservation(ctx context.Context, tx *sql.Tx, key, source, occurrence, at string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at) VALUES (?, ?, ?, ?)
	`, key, source, occurrence, at)
	return err
}

func insertIncidentEvent(ctx context.Context, tx *sql.Tx, occID, transition string, in IncidentObservation) error {
	eventID, err := incidentID("evt_")
	if err != nil {
		return err
	}
	contextJSON := "{}"
	switch v := in.Context.(type) {
	case nil:
	case string:
		if v != "" {
			contextJSON = v
		}
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		contextJSON = string(raw)
	}
	if in.DiagnosticCommand == "" {
		in.DiagnosticCommand = "hoopa events"
	}
	if in.DoctorCommand == "" {
		in.DoctorCommand = "hoopa doctor"
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO events (event_id, source_key, occurrence_id, transition, event_type, severity, scope_kind,
			scope_name, summary, context_json, diagnostic_command, doctor_command, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, eventID, in.SourceKey, occID, transition, in.EventType, in.Severity, in.ScopeKind, in.ScopeName,
		in.Summary, contextJSON, in.DiagnosticCommand, in.DoctorCommand, FormatTimestamp(in.ObservedAt))
	return err
}

func incidentID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func incidentSeverityRank(severity string) int {
	switch severity {
	case "info":
		return 1
	case "warning":
		return 2
	case "critical":
		return 3
	default:
		return 0
	}
}

type healthSubscriptionState struct {
	health.SubscriptionHealthInput
	attemptSeq         uint64
	lastAttemptKey     string
	updatedAt          string
	snapshotID         int64
	snapshotAttemptSeq uint64
	billingCycle       int64
	quotaState         health.ThresholdState
	expiryState        health.ThresholdState
	openedExpiryAt     sql.NullInt64
}

// Published schema v1 images can predate candidate binding.
func outageDigestColumns(ctx context.Context, tx *sql.Tx) (string, error) {
	columns := ""
	for _, name := range []string{"candidate_digest", "current_candidate_digest"} {
		exists, err := hasTelemetryColumn(ctx, tx, "outage_state", name)
		if err != nil {
			return "", err
		}
		if exists {
			columns += "COALESCE(o." + name + ", ''), "
		} else {
			columns += "'', "
		}
	}
	return columns, nil
}

func readHealthSubscriptions(ctx context.Context, tx *sql.Tx, name, registrationID string) ([]healthSubscriptionState, error) {
	return queryHealthSubscriptions(ctx, tx, name, registrationID, storedQuotaCoverage, `qa.opened_expiry_at`)
}

func queryHealthSubscriptions(ctx context.Context, tx *sql.Tx, name, registrationID, coverage, openedExpiry string) ([]healthSubscriptionState, error) {
	where := `WHERE h.active = 1`
	var args []any
	if name != "" {
		where += ` AND h.subscription_name = ?`
		args = append(args, name)
	}
	if registrationID != "" {
		where += ` AND h.registration_id = ?`
		args = append(args, registrationID)
	}
	digests, err := outageDigestColumns(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT h.subscription_name, h.registration_id, h.shared_multi_device, h.has_valid_cache, h.last_valid_at,
			h.last_attempt_at, h.last_status, h.last_error, h.userinfo_error, h.updated_at,
			COALESCE(qa.local_proxied_upload, 0), COALESCE(qa.local_proxied_download, 0), `+coverage+`,
			COALESCE(qa.last_evaluated_quota_state, 'unknown'), COALESCE(qa.last_evaluated_expiry_state, 'unknown'), `+openedExpiry+`,
			COALESCE(q.snapshot_row_id, 0), COALESCE(q.attempt_seq, 0), COALESCE(q.billing_cycle_id, 0),
			COALESCE(q.provider_upload, 0), COALESCE(q.provider_download, 0), q.provider_total, q.provider_expire, q.fetched_at,
			COALESCE(o.availability_state, ''), COALESCE(o.reason, ''), COALESCE(o.consecutive_fail_rounds, 0), o.last_probe_at,
			`+digests+`COALESCE(c.last_ingested_seq, 0)
		FROM subscription_health_state AS h
		LEFT JOIN quota_accumulators AS qa USING (registration_id)
		LEFT JOIN quota_snapshots AS q ON q.snapshot_row_id = qa.active_snapshot_row_id
		LEFT JOIN outage_state AS o ON o.scope_kind = 'subscription' AND o.scope_name = h.registration_id
		LEFT JOIN quota_ingest_cursors AS c ON c.registration_id = h.registration_id
		`+where+`
		ORDER BY h.subscription_name, h.registration_id
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []healthSubscriptionState
	for rows.Next() {
		var row healthSubscriptionState
		var localUpload, localDownload, providerUpload, providerDownload int64
		var valid, attempt, expire, fetched, probe sql.NullString
		if err := rows.Scan(&row.Name, &row.RegistrationID, &row.Quota.SharedMultiDevice,
			&row.Refresh.HasValidCache, &valid, &attempt, &row.Refresh.LastStatus, &row.Refresh.LastError,
			&row.Refresh.UserinfoError, &row.updatedAt, &localUpload, &localDownload, &row.Quota.IncompleteCoverage,
			&row.quotaState, &row.expiryState, &row.openedExpiryAt, &row.snapshotID, &row.snapshotAttemptSeq,
			&row.billingCycle, &providerUpload, &providerDownload,
			&row.Quota.ProviderTotalBytes, &expire, &fetched, &row.Probe.State, &row.Probe.Reason,
			&row.Probe.ConsecutiveFailRounds, &probe, &row.Probe.CandidateDigest, &row.Probe.CurrentCandidateDigest, &row.attemptSeq); err != nil {
			return nil, err
		}
		for _, stamp := range []struct {
			raw sql.NullString
			out **time.Time
		}{
			{valid, &row.Refresh.LastValidAt}, {attempt, &row.Refresh.LastAttemptAt},
			{expire, &row.Quota.ProviderExpireAt}, {fetched, &row.Quota.SnapshotFetchedAt}, {probe, &row.Probe.LastProbeAt},
		} {
			*stamp.out, err = parseNullableHealthTime(stamp.raw)
			if err != nil {
				return nil, err
			}
		}
		row.lastAttemptKey = attempt.String
		if row.Probe.State == "ineligible" {
			row.IneligibleReason = row.Probe.Reason
		}
		if fetched.Valid {
			providerUsed, err := AddInt64Checked(providerUpload, providerDownload)
			if err != nil {
				return nil, fmt.Errorf("project health quota for %q: %w", row.Name, err)
			}
			localDelta, err := AddInt64Checked(localUpload, localDownload)
			if err != nil {
				return nil, fmt.Errorf("project health quota for %q: %w", row.Name, err)
			}
			row.Quota.EstimatedUsedBytes = uint64(providerUsed) + uint64(localDelta)
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func parseNullableHealthTime(raw sql.NullString) (*time.Time, error) {
	if !raw.Valid {
		return nil, nil
	}
	stamp, err := ParseTimestamp(raw.String)
	if err != nil {
		return nil, err
	}
	return &stamp, nil
}

// readHealthRefreshConfigTx loads the settings that are current in the same
// transaction as the observation and any resulting incident transitions.
func readHealthRefreshConfigTx(ctx context.Context, tx *sql.Tx, fallback *store.EffectiveHealthRefreshConfig) (store.EffectiveHealthRefreshConfig, error) {
	var cfg store.EffectiveHealthRefreshConfig
	err := tx.QueryRowContext(ctx, `
		SELECT scheduled_refresh_enabled, refresh_interval_sec, quota_warning_pct,
		       quota_critical_pct, expiry_warning_days, expiry_critical_days
		FROM monitoring_config_snapshot WHERE id = 1
	`).Scan(&cfg.Enabled, &cfg.IntervalSec, &cfg.QuotaWarningPct, &cfg.QuotaCriticalPct,
		&cfg.ExpiryWarningDays, &cfg.ExpiryCriticalDays)
	if errors.Is(err, sql.ErrNoRows) {
		if fallback != nil {
			return *fallback, nil
		}
		return (store.Config{}).EffectiveHealth().Refresh, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("read monitoring refresh config: %w", err)
	}
	return cfg, nil
}

// EvaluateHealthThresholdsTx evaluates committed health observations and updates
// threshold tracking within the caller's write transaction.
func EvaluateHealthThresholdsTx(ctx context.Context, tx *sql.Tx, cfg store.EffectiveHealthRefreshConfig, now time.Time, sink IncidentSink) (bool, error) {
	effectiveCfg, err := readHealthRefreshConfigTx(ctx, tx, &cfg)
	if err != nil {
		return false, err
	}
	sink = incidentSinkOrLocal(sink)
	subs, err := readHealthSubscriptions(ctx, tx, "", "")
	if err != nil {
		return false, err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT commit_seq FROM snapshot_meta WHERE id = 1`).Scan(&seq); err != nil {
		return false, err
	}
	source := fmt.Sprintf("health_eval:%d", seq)
	changed := false
	for _, row := range subs {
		refreshChanged, err := row.evaluateRefresh(ctx, tx, sink, now)
		if err != nil {
			return false, err
		}
		thresholdChanged, err := row.evaluateThresholds(ctx, tx, effectiveCfg, sink, now, source, true, false)
		if err != nil {
			return false, err
		}
		changed = changed || refreshChanged || thresholdChanged
	}
	retiredChanged, err := supersedeRetiredHealthIncidents(ctx, tx, now, sink)
	return changed || retiredChanged, err
}

func supersedeRetiredHealthIncidents(ctx context.Context, tx *sql.Tx, now time.Time, sink IncidentSink) (bool, error) {
	retired, err := readRetiredHealthIncidents(ctx, tx)
	if err != nil {
		return false, err
	}
	changed := false
	for _, incident := range retired {
		emitted, err := sink.SupersedeTx(ctx, tx, IncidentSupersession{
			IncidentKey: incident.key, SourceKey: "subscription_retired:" + incident.occurrenceID,
			ObservedAt: now, Summary: "Subscription was retired", Context: map[string]any{"reason": "retired"},
			DiagnosticCommand: "hoopa health status",
		})
		if err != nil {
			return false, err
		}
		changed = changed || emitted
	}
	return changed, nil
}

// EvaluateHealthThresholds commits a standalone health evaluation and marks the
// offline image dirty if it changed durable state.
func EvaluateHealthThresholds(ctx context.Context, s *Store, cfg store.EffectiveHealthRefreshConfig, now time.Time, sink IncidentSink) (bool, error) {
	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	changed, err := EvaluateHealthThresholdsTx(ctx, tx, cfg, now, sink)
	if err != nil || !changed {
		return false, err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, &now, true); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.MarkDirty()
	return true, nil
}

func (row healthSubscriptionState) evaluateRefresh(ctx context.Context, tx *sql.Tx, sink IncidentSink, now time.Time) (bool, error) {
	key := "sub_refresh_failed:" + row.RegistrationID
	attemptKey, observedAt := row.lastAttemptKey, now
	if row.Refresh.LastAttemptAt != nil {
		observedAt = *row.Refresh.LastAttemptAt
	} else {
		attemptKey = row.updatedAt
	}
	source := "sub_refresh:" + row.RegistrationID + ":" + attemptKey
	if row.attemptSeq != 0 {
		source = fmt.Sprintf("sub_refresh:%s:attempt:%d", row.RegistrationID, row.attemptSeq)
	}
	command := "hoopa health status --sub " + row.Name
	switch row.Refresh.LastStatus {
	case "refresh_failed":
		replayed, err := replayedIncident(ctx, tx, key, source)
		if err != nil || replayed != "" {
			return false, err
		}
		routes, err := subscriptionAffectedRoutes(ctx, tx, row.RegistrationID)
		if err != nil {
			return false, err
		}
		var cacheAge *int64
		if row.Refresh.HasValidCache {
			cacheAge = health.ProjectRefreshHealth(row.Refresh, observedAt, store.EffectiveHealthRefreshConfig{}).CacheAgeSec
		}
		_, _, err = sink.ObserveTx(ctx, tx, IncidentObservation{
			IncidentKey: key, SourceKey: source, EventType: "sub_refresh_failed", Severity: "warning",
			ScopeKind: "subscription", ScopeName: row.RegistrationID, AffectedRoutes: routes, ObservedAt: observedAt,
			Summary: "Subscription refresh failed", DiagnosticCommand: command,
			Context: map[string]any{"subscription": row.Name, "error": store.Redact(row.Refresh.LastError), "cache_age_seconds": cacheAge},
		})
		// A distinct continuing observation also changes the replay ledger.
		return err == nil, err
	case "ok":
		return sink.ResolveTx(ctx, tx, IncidentResolution{
			IncidentKey: key, SourceKey: source + ":recovered", ResolvedAt: observedAt,
			Summary: "Subscription refresh recovered", DiagnosticCommand: command,
			Context: map[string]any{"subscription": row.Name},
		})
	default:
		return false, nil
	}
}

func (row healthSubscriptionState) evaluateThresholds(ctx context.Context, tx *sql.Tx, cfg store.EffectiveHealthRefreshConfig, sink IncidentSink, now time.Time, source string, includeExpiry, acceptedAttempt bool) (bool, error) {
	if row.snapshotID == 0 {
		return false, nil
	}
	signal := health.ProjectPlanQuota(row.Quota, now, cfg)
	quotaKey := fmt.Sprintf("quota:%s:%d", row.RegistrationID, row.billingCycle)
	expiryKey := "expiry:" + row.RegistrationID
	oldQuotaKey, err := previousQuotaIncidentKey(ctx, tx, row.RegistrationID, quotaKey)
	if err != nil {
		return false, err
	}
	cycleReset := oldQuotaKey != ""
	nextQuota, quotaEvents := health.EvaluateQuotaEvents(row.quotaState, signal.State, cycleReset)
	nextExpiry := row.expiryState
	openedExpiry := row.openedExpiryAt
	var expiryEvent health.ThresholdEvent
	if includeExpiry {
		nextExpiry, expiryEvent = health.EvaluateExpiryEvent(row.expiryState, signal.ExpiryState)
		expire := row.Quota.ProviderExpireAt
		if expire != nil && !openedExpiry.Valid && health.ExpiryEvent(health.ThresholdUnknown, row.expiryState).Type != "" {
			// Recover the high-water mark from earlier snapshots before using
			// the current expiry to continue or resolve the open incident.
			if err := tx.QueryRowContext(ctx, `
				SELECT MAX(unixepoch(qs.provider_expire)) FROM quota_snapshots AS qs
				WHERE qs.registration_id = ? AND qs.snapshot_row_id < ? AND qs.provider_expire IS NOT NULL
			`, row.RegistrationID, row.snapshotID).Scan(&openedExpiry); err != nil {
				return false, err
			}
		}
		if expiryEvent.Transition == "recovered" {
			// A clock or configuration change can make the same expiry look healthy.
			// Require the accepted attempt to have supplied a later provider expiry.
			canRecover := acceptedAttempt && row.snapshotAttemptSeq == row.attemptSeq && expire != nil
			if canRecover && openedExpiry.Valid && expire.Unix() > openedExpiry.Int64 {
				openedExpiry = sql.NullInt64{}
			} else {
				nextExpiry, expiryEvent = row.expiryState, health.ThresholdEvent{}
			}
		} else if expire != nil && health.ExpiryEvent(health.ThresholdUnknown, nextExpiry).Type != "" &&
			(!openedExpiry.Valid || expire.Unix() > openedExpiry.Int64) {
			openedExpiry = sql.NullInt64{Int64: expire.Unix(), Valid: true}
		}
	}
	observedAt := now
	if acceptedAttempt && row.Refresh.LastAttemptAt != nil {
		observedAt = *row.Refresh.LastAttemptAt
	}
	changed := false
	var routes []string
	record := func(key string, event health.ThresholdEvent) error {
		eventSource := fmt.Sprintf("%s:%s:%d:%s:%s", key, source, row.snapshotID, event.Type, event.Transition)
		if acceptedAttempt {
			eventSource = key + ":" + source
			if event.Transition == "recovered" {
				eventSource += ":recovered"
			}
		}
		if event.Transition == "continuing" {
			// A continuation can update an existing occurrence only.
			var open bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
				SELECT 1 FROM incidents WHERE incident_key = ? AND state = 'open'
			)`, key).Scan(&open); err != nil || !open {
				return err
			}
		}
		data := map[string]any{
			"subscription": row.Name, "billing_cycle_id": row.billingCycle,
			"snapshot_age_seconds": signal.SnapshotAgeSeconds, "estimated_remaining_bytes": signal.EstimatedRemainingBytes,
			"expire_in_seconds": signal.ExpireInSeconds,
		}
		command := "hoopa health status --sub " + row.Name
		if event.Transition == "recovered" {
			emitted, err := sink.ResolveTx(ctx, tx, IncidentResolution{
				IncidentKey: key, SourceKey: eventSource, ResolvedAt: now, Summary: event.Type + " recovered",
				Context: data, DiagnosticCommand: command,
			})
			changed = changed || emitted
			return err
		}
		if routes == nil {
			var err error
			routes, err = subscriptionAffectedRoutes(ctx, tx, row.RegistrationID)
			if err != nil {
				return err
			}
		}
		_, _, err := sink.ObserveTx(ctx, tx, IncidentObservation{
			IncidentKey: key, SourceKey: eventSource, ObservedAt: observedAt, EventType: event.Type, Severity: event.Severity,
			ScopeKind: "subscription", ScopeName: row.RegistrationID, AffectedRoutes: routes, Summary: event.Type,
			Context: data, DiagnosticCommand: command,
		})
		changed = true
		return err
	}
	if cycleReset {
		// Resolve the previous occurrence even if a legacy accumulator has no
		// prior threshold recorded. Then apply the new cycle's opening event.
		var closeEvent health.ThresholdEvent
		if len(quotaEvents) > 0 && quotaEvents[0].Transition == "recovered" {
			closeEvent, quotaEvents = quotaEvents[0], quotaEvents[1:]
		} else {
			closeEvent = health.ThresholdEvent{Type: "quota", Transition: "recovered"}
		}
		if err := record(oldQuotaKey, closeEvent); err != nil {
			return false, err
		}
	}
	for _, event := range quotaEvents {
		if err := record(quotaKey, event); err != nil {
			return false, err
		}
	}
	if expiryEvent != (health.ThresholdEvent{}) {
		if err := record(expiryKey, expiryEvent); err != nil {
			return false, err
		}
	}
	if acceptedAttempt && len(quotaEvents) == 0 && !cycleReset {
		event := health.QuotaEvent(health.ThresholdUnknown, signal.State)
		if event.Type != "" {
			event.Transition = "continuing"
			if err := record(quotaKey, event); err != nil {
				return false, err
			}
		}
	}
	if acceptedAttempt && includeExpiry && expiryEvent.Type == "" {
		event := health.ExpiryEvent(health.ThresholdUnknown, signal.ExpiryState)
		if event.Type != "" {
			event.Transition = "continuing"
			if err := record(expiryKey, event); err != nil {
				return false, err
			}
		}
	}
	if nextQuota == row.quotaState && nextExpiry == row.expiryState && openedExpiry == row.openedExpiryAt {
		return changed, nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE quota_accumulators SET last_evaluated_quota_state = ?, last_evaluated_expiry_state = ?, opened_expiry_at = ?
		WHERE registration_id = ?
	`, nextQuota, nextExpiry, openedExpiry, row.RegistrationID); err != nil {
		return false, err
	}
	return true, nil
}

func subscriptionAffectedRoutes(ctx context.Context, tx *sql.Tx, registrationID string) ([]string, error) {
	// Membership is authoritative only when the latest publication has verified
	// provenance. An unknown publication cannot inherit an older route set.
	rows, err := tx.QueryContext(ctx, `
		WITH latest AS (
			SELECT provenance_known, subscriptions_json, routes_json
			FROM publication_provenance ORDER BY publication_seq DESC LIMIT 1
		)
		SELECT DISTINCT route.value ->> 'name' AS route_name
		FROM latest, json_each(latest.subscriptions_json) AS sub, json_each(latest.routes_json) AS route
		WHERE latest.provenance_known = 1 AND sub.value ->> 'registration_id' = ?
			AND EXISTS (
				SELECT 1 FROM json_each(sub.value, '$.all_nodes') AS node
				JOIN json_each(route.value, '$.eligible_candidates') AS candidate ON candidate.value = node.value
			)
		ORDER BY route_name
	`, registrationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	routes := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		routes = append(routes, name)
	}
	return routes, rows.Err()
}

func previousQuotaIncidentKey(ctx context.Context, tx *sql.Tx, regID, currentKey string) (string, error) {
	var key string
	err := tx.QueryRowContext(ctx, `
		SELECT incident_key FROM incidents
		WHERE state = 'open' AND scope_kind = 'subscription' AND scope_name = ? AND incident_key != ?
			AND event_type IN ('quota_warning', 'quota_critical', 'quota_exhausted')
		ORDER BY first_seen_at LIMIT 1
	`, regID, currentKey).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return key, err
}

type incidentRef struct {
	key          string
	occurrenceID string
}

func readRetiredHealthIncidents(ctx context.Context, tx *sql.Tx) ([]incidentRef, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT i.incident_key, i.occurrence_id
		FROM incidents AS i JOIN subscription_health_state AS h ON h.registration_id = i.scope_name
		WHERE h.active = 0 AND i.state = 'open' AND i.scope_kind = 'subscription'
			AND i.event_type IN ('sub_refresh_failed', 'quota_warning', 'quota_critical', 'quota_exhausted',
				'expiry_warning', 'expiry_critical', 'expired')
		ORDER BY i.incident_key
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []incidentRef
	for rows.Next() {
		var incident incidentRef
		if err := rows.Scan(&incident.key, &incident.occurrenceID); err != nil {
			return nil, err
		}
		result = append(result, incident)
	}
	return result, rows.Err()
}

var (
	ErrHealthSubscriptionNotFound = errors.New("subscription not found")
	ErrHealthRouteNotFound        = errors.New("route not found")
	ErrHealthPoolNotFound         = errors.New("pool not found")
)

type HealthQueryOptions struct {
	Subscription string
	Route        string
	Pool         string
	Now          time.Time
	Source       string
	DaemonState  string
}

type HealthMonitoring struct {
	MeteringEnabled         bool    `json:"metering_enabled"`
	ScheduledRefreshEnabled bool    `json:"scheduled_refresh_enabled"`
	OutageDetectionEnabled  bool    `json:"outage_detection_enabled"`
	LastOutageRoundAt       *string `json:"last_outage_round_at"`
	LastDirectConnectivity  string  `json:"last_direct_connectivity"`
}

type HealthPlanQuota struct {
	State                   health.ThresholdState `json:"status"`
	ExpiryState             health.ThresholdState `json:"expiry_status"`
	EstimatedRemainingBytes *int64                `json:"estimated_remaining_bytes"`
	ExpireInSeconds         *int64                `json:"expire_in_seconds"`
	LocalDeltaIsLowerBound  bool                  `json:"local_delta_is_lower_bound"`
	IncompleteCoverage      bool                  `json:"incomplete_coverage"`
	SnapshotAgeSeconds      *int64                `json:"snapshot_age_seconds"`
}

type HealthRefreshSignal struct {
	Status        string     `json:"status"`
	HasValidCache bool       `json:"has_valid_cache"`
	LastValidAt   *time.Time `json:"last_valid_at"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	CacheAgeSec   *int64     `json:"cache_age_seconds"`
	LastError     *string    `json:"last_error"`
}

type HealthSubscription struct {
	Name             string                        `json:"name"`
	RegistrationID   string                        `json:"registration_id"`
	PlanQuota        HealthPlanQuota               `json:"plan_quota"`
	RefreshHealth    HealthRefreshSignal           `json:"refresh_health"`
	NodeAvailability health.NodeAvailabilitySignal `json:"node_availability"`
}

type HealthResponse struct {
	Source           string               `json:"source"`
	DaemonState      string               `json:"daemon_state"`
	CommitSeq        *uint64              `json:"commit_seq"`
	HasObservations  bool                 `json:"has_observations"`
	LatestObservedAt *string              `json:"latest_observed_at"`
	PublishedAt      *string              `json:"published_at"`
	Monitoring       HealthMonitoring     `json:"monitoring"`
	Subscriptions    []HealthSubscription `json:"subscriptions"`
	Routes           []health.RouteHealth `json:"routes"`
	Pools            []health.PoolHealth  `json:"pools,omitempty"`
	LastOutageRound  *OutageRoundRecord   `json:"-"`
}

// QueryHealthEmpty projects an uninitialized home.
func QueryHealthEmpty(opts HealthQueryOptions) HealthResponse {
	if opts.Source == "" {
		opts.Source = "offline_snapshot"
	}
	if opts.DaemonState == "" {
		opts.DaemonState = "unknown"
		if opts.Source == "live_daemon" {
			opts.DaemonState = "running"
		}
	}
	return HealthResponse{
		Source: opts.Source, DaemonState: opts.DaemonState,
		Monitoring: HealthMonitoring{
			MeteringEnabled: (store.Config{}).EffectiveMetering().Enabled, LastDirectConnectivity: "unknown",
		},
		Subscriptions: []HealthSubscription{}, Routes: []health.RouteHealth{},
	}
}

// QueryHealth projects a consistent snapshot of the three health signals.
func QueryHealth(ctx context.Context, db *sql.DB, opts HealthQueryOptions) (HealthResponse, error) {
	if opts.Subscription != "" {
		if err := sub.ValidateName(opts.Subscription); err != nil {
			return HealthResponse{}, err
		}
	}
	if opts.Route != "" {
		if err := store.ValidateRouteName(opts.Route); err != nil {
			return HealthResponse{}, err
		}
	}
	if opts.Pool != "" {
		if err := store.ValidateRouteName(opts.Pool); err != nil {
			return HealthResponse{}, err
		}
	}
	out := QueryHealthEmpty(opts)
	if db == nil {
		return out, checkHealthFilters(opts, 0, 0, 0)
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return HealthResponse{}, err
	}
	defer tx.Rollback()
	tickUncertain, err := retainedQuotaTickUncertainty(ctx, tx)
	if err != nil {
		return HealthResponse{}, err
	}
	cfg, err := queryHealthMetadata(ctx, tx, &out, tickUncertain)
	if err != nil {
		return HealthResponse{}, err
	}

	// Expiry incident tracking is only needed by the writer. Legacy images
	// can lack the opened_expiry_at column.
	subs, err := queryHealthSubscriptions(ctx, tx, opts.Subscription, "", projectedQuotaCoverage(tickUncertain), `NULL`)
	if err != nil {
		return HealthResponse{}, err
	}
	routes, err := readHealthRoutes(ctx, tx, opts.Route)
	if err != nil {
		return HealthResponse{}, err
	}
	pools, err := readHealthPools(ctx, tx, opts.Pool)
	if err != nil {
		return HealthResponse{}, err
	}
	if err := checkHealthFilters(opts, len(subs), len(routes), len(pools)); err != nil {
		return HealthResponse{}, err
	}
	inputs := make([]health.SubscriptionHealthInput, 0, len(subs))
	for _, row := range subs {
		row.Quota.IncompleteCoverage = row.Quota.IncompleteCoverage || !out.Monitoring.MeteringEnabled
		inputs = append(inputs, row.SubscriptionHealthInput)
	}
	summary, err := health.ProjectHealthSummary(inputs, routes, "", "", opts.Now, cfg)
	if err != nil {
		return HealthResponse{}, err
	}
	for _, row := range summary.Subscriptions {
		quota, refresh := row.PlanQuota, row.RefreshHealth
		out.Subscriptions = append(out.Subscriptions, HealthSubscription{
			Name: row.Name, RegistrationID: row.RegistrationID, NodeAvailability: row.NodeAvailability,
			PlanQuota: HealthPlanQuota{
				State: quota.State, ExpiryState: quota.ExpiryState, EstimatedRemainingBytes: quota.EstimatedRemainingBytes,
				ExpireInSeconds: quota.ExpireInSeconds, LocalDeltaIsLowerBound: quota.LocalDeltaIsLowerBound,
				IncompleteCoverage: quota.IncompleteCoverage, SnapshotAgeSeconds: quota.SnapshotAgeSeconds,
			},
			RefreshHealth: HealthRefreshSignal{
				Status: refresh.Status, HasValidCache: refresh.HasValidCache, LastAttemptAt: refresh.LastAttemptAt,
				LastValidAt: refresh.LastValidAt, CacheAgeSec: refresh.CacheAgeSec, LastError: refresh.LastError,
			},
		})
	}
	out.Routes = summary.Routes
	if len(pools) > 0 {
		out.Pools = make([]health.PoolHealth, 0, len(pools))
		for _, p := range pools {
			out.Pools = append(out.Pools, health.ProjectPoolHealth(p))
		}
	}
	return out, tx.Commit()
}

func checkHealthFilters(opts HealthQueryOptions, subs, routes, pools int) error {
	if opts.Subscription != "" && subs == 0 {
		return ErrHealthSubscriptionNotFound
	}
	if opts.Route != "" && routes == 0 {
		return ErrHealthRouteNotFound
	}
	if opts.Pool != "" && pools == 0 {
		return ErrHealthPoolNotFound
	}
	return nil
}

func queryHealthMetadata(ctx context.Context, tx *sql.Tx, out *HealthResponse, tickUncertain string) (store.EffectiveHealthRefreshConfig, error) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	localObservation, err := latestQuotaObservationSQL(ctx, tx, tickUncertain)
	if err != nil {
		return cfg, err
	}
	hasPoolInventory, err := hasTelemetryTable(ctx, tx, "pool_inventory_snapshot")
	if err != nil {
		return cfg, err
	}
	poolObservation := ""
	if hasPoolInventory {
		poolObservation = "\n\t\t\t\tUNION ALL SELECT MAX(updated_at) FROM pool_inventory_snapshot"
	}
	var seq uint64
	var latest, published sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT commit_seq, published_at,
			(SELECT MAX(observed_at) FROM (
				SELECT updated_at AS observed_at FROM monitoring_config_snapshot
				UNION ALL SELECT last_outage_round_at FROM monitoring_config_snapshot
				UNION ALL SELECT MAX(updated_at) FROM route_inventory_snapshot`+poolObservation+`
				UNION ALL SELECT MAX(updated_at) FROM subscription_health_state
				UNION ALL SELECT MAX(last_attempt_at) FROM subscription_health_state
				UNION ALL SELECT MAX(last_valid_at) FROM subscription_health_state
				UNION ALL SELECT MAX(fetched_at) FROM quota_snapshots
				UNION ALL `+localObservation+`
				UNION ALL SELECT MAX(last_probe_at) FROM outage_state
				UNION ALL SELECT MAX(COALESCE(completed_at, started_at)) FROM outage_rounds
			))
		FROM snapshot_meta WHERE id = 1
	`).Scan(&seq, &published, &latest)
	if err != nil {
		return cfg, err
	}
	out.CommitSeq = &seq
	out.HasObservations = latest.Valid
	out.LatestObservedAt, err = wireNullableTimestamp(latest)
	if err != nil {
		return cfg, err
	}
	if out.Source == "offline_snapshot" {
		out.PublishedAt, err = wireNullableTimestamp(published)
		if err != nil {
			return cfg, err
		}
	}
	var lastRoundAt sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT metering_enabled, scheduled_refresh_enabled, refresh_interval_sec, outage_detection_enabled,
			quota_warning_pct, quota_critical_pct, expiry_warning_days, expiry_critical_days,
			last_outage_round_at, last_direct_connectivity
		FROM monitoring_config_snapshot WHERE id = 1
	`).Scan(&out.Monitoring.MeteringEnabled, &cfg.Enabled, &cfg.IntervalSec, &out.Monitoring.OutageDetectionEnabled,
		&cfg.QuotaWarningPct, &cfg.QuotaCriticalPct, &cfg.ExpiryWarningDays, &cfg.ExpiryCriticalDays,
		&lastRoundAt, &out.Monitoring.LastDirectConnectivity)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return cfg, err
	}
	out.Monitoring.ScheduledRefreshEnabled = cfg.Enabled
	out.Monitoring.LastOutageRoundAt, err = wireNullableTimestamp(lastRoundAt)
	if err != nil {
		return cfg, err
	}
	round, err := scanOutageRound(tx.QueryRowContext(ctx, outageRoundSelect+" ORDER BY round_id DESC LIMIT 1"))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return cfg, err
	}
	if err == nil {
		out.LastOutageRound = &round
	}
	return cfg, nil
}

func readHealthRoutes(ctx context.Context, tx *sql.Tx, filter string) ([]health.RouteHealthInput, error) {
	digests, err := outageDigestColumns(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT r.route_name, r.route_type, r.status, r.reason,
			`+digests+`COALESCE(o.availability_state, ''), COALESCE(o.reason, ''), COALESCE(o.consecutive_fail_rounds, 0), o.last_probe_at
		FROM route_inventory_snapshot AS r
		LEFT JOIN outage_state AS o ON o.scope_kind = 'route' AND o.scope_name = r.route_name
		WHERE ? = '' OR r.route_name = ? ORDER BY r.route_name
	`, filter, filter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []health.RouteHealthInput
	for rows.Next() {
		var row health.RouteHealthInput
		var probe sql.NullString
		if err := rows.Scan(&row.Name, &row.Type, &row.Status, &row.Reason, &row.Probe.CandidateDigest, &row.Probe.CurrentCandidateDigest,
			&row.Probe.State, &row.Probe.Reason, &row.Probe.ConsecutiveFailRounds, &probe); err != nil {
			return nil, err
		}
		row.Probe.LastProbeAt, err = parseNullableHealthTime(probe)
		if err != nil {
			return nil, err
		}
		// A settled ineligible outage state can carry a more precise reason
		// (for example no eligible candidates) than route availability alone.
		if row.Probe.State == "ineligible" && row.Status == "available" && (row.Reason == "" || row.Reason == "ok") {
			row.Reason = row.Probe.Reason
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func readHealthPools(ctx context.Context, tx *sql.Tx, filter string) ([]health.PoolHealthInput, error) {
	hasTable, err := hasTelemetryTable(ctx, tx, "pool_inventory_snapshot")
	if err != nil || !hasTable {
		return nil, err
	}
	digests, err := outageDigestColumns(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT p.pool_name, p.pool_kind, p.status, p.reason,
			`+digests+`COALESCE(o.availability_state, ''), COALESCE(o.reason, ''), COALESCE(o.consecutive_fail_rounds, 0), o.last_probe_at
		FROM pool_inventory_snapshot AS p
		LEFT JOIN outage_state AS o ON o.scope_kind = 'pool' AND o.scope_name = p.pool_name
		WHERE ? = '' OR p.pool_name = ? ORDER BY p.pool_name
	`, filter, filter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []health.PoolHealthInput
	for rows.Next() {
		var row health.PoolHealthInput
		var probe sql.NullString
		if err := rows.Scan(&row.Name, &row.Kind, &row.Status, &row.Reason, &row.Probe.CandidateDigest, &row.Probe.CurrentCandidateDigest,
			&row.Probe.State, &row.Probe.Reason, &row.Probe.ConsecutiveFailRounds, &probe); err != nil {
			return nil, err
		}
		row.Probe.LastProbeAt, err = parseNullableHealthTime(probe)
		if err != nil {
			return nil, err
		}
		if row.Probe.State == "ineligible" && row.Status == "available" && (row.Reason == "" || row.Reason == "ok") {
			row.Reason = row.Probe.Reason
		}
		result = append(result, row)
	}
	return result, rows.Err()
}
