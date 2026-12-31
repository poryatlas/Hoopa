package notify

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"

	IncidentOpen       = "open"
	IncidentResolved   = "resolved"
	IncidentSuperseded = "superseded"
	IncidentCompleted  = "completed"

	TransitionOpened     = "opened"
	TransitionEscalated  = "escalated"
	TransitionRecovered  = "recovered"
	TransitionSuperseded = "superseded"
	TransitionCompleted  = "completed"
	TransitionTest       = "test"
)

// ObservationInput describes a single causal observation recorded inside a
// caller-owned SQLite transaction.
type ObservationInput struct {
	IncidentKey       string
	EventType         string
	Severity          string
	ForceEscalate     bool // Emit an escalation for an existing occurrence even at the same severity.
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

// ResolveInput resolves an open incident (emitting at most one "recovered" event).
type ResolveInput struct {
	IncidentKey       string
	SourceKey         string
	ResolvedAt        time.Time
	Summary           string
	Context           any
	DiagnosticCommand string
	DoctorCommand     string
}

// SupersedeInput supersedes an open incident (emitting at most one "superseded"
// event and NEVER sending a fake recovery notification).
type SupersedeInput struct {
	IncidentKey              string
	SupersededByOccurrenceID string
	SourceKey                string
	ObservedAt               time.Time
	Summary                  string
	Context                  any
	DiagnosticCommand        string
	DoctorCommand            string
}

// TestEventInput records a one-shot test event (occurrence_id = NULL, transition = 'test').
type TestEventInput struct {
	SourceKey         string
	ScopeKind         string
	ScopeName         string
	Summary           string
	Context           any
	DiagnosticCommand string
	DoctorCommand     string
	CreatedAt         time.Time
}

// RecordResult summarizes what a transaction-scoped incident/event write did.
type RecordResult struct {
	Replayed       bool
	Continued      bool
	NoOpenIncident bool
	OccurrenceID   string
	EventID        string
	EventSeq       int64
	Transition     string
	EventType      string
	Severity       string
	ScopeKind      string
	ScopeName      string
	Summary        string
	ContextJSON    string
	CreatedAt      string
}

func (r RecordResult) hasNewEvent() bool {
	return r.EventID != "" && !r.Replayed
}

// SeverityRank maps info < warning < critical for escalation checks.
func SeverityRank(sev string) int {
	switch sev {
	case SeverityInfo:
		return 1
	case SeverityWarning:
		return 2
	case SeverityCritical:
		return 3
	default:
		return 0
	}
}

func maxSeverity(a, b string) string {
	if SeverityRank(b) > SeverityRank(a) {
		return b
	}
	return a
}

// Ring observations must be safe before they enter SQLite, even when the
// caller supplies untyped context or free-form diagnostic text.
func sanitizeRingObservation(in *ObservationInput) error {
	if !isRingScope(in.ScopeKind) && RingScope(in.EventType) == "" {
		return nil
	}
	if !isRingScope(in.ScopeKind) || RingScope(in.EventType) != in.ScopeKind {
		return notifyValidation("invalid_ring_scope")
	}
	in.ScopeName = safeRingAlias(in.ScopeName)
	in.AffectedRoutes = nil
	in.Summary = in.EventType
	in.DiagnosticCommand, in.DoctorCommand = ringAction, ringAction
	in.Context = safeRingContext(in.Context)
	return nil
}

func safeRingContext(v any) RingEvidence {
	raw, err := encodeContextJSON(v)
	if err != nil {
		return RingEvidence{}
	}
	return ringEvidence(raw)
}

// RecordObservationTx records a stateful incident observation inside tx.
//
// It checks the logical-incident-scoped replay ledger incident_observations(incident_key, source_key)
// BEFORE selecting or creating an occurrence, so BOTH same-occurrence replay
// (open(A) -> continue(B) -> replay(A)) AND post-recovery replay
// (open(A) -> continue(B) -> recover -> replay(B)) are strict no-ops that never
// inflate occurrence_count, mutate timestamps/severity, or open a phantom occurrence.
// Call EnqueueDeliveriesTx with the result before committing tx.
func RecordObservationTx(ctx context.Context, tx *sql.Tx, in ObservationInput) (RecordResult, error) {
	if err := sanitizeRingObservation(&in); err != nil {
		return RecordResult{}, err
	}
	if in.IncidentKey == "" || in.SourceKey == "" || in.EventType == "" || in.ScopeKind == "" || in.ScopeName == "" {
		return RecordResult{}, errors.New("incident observation requires incident_key, source_key, event_type, scope_kind, and scope_name")
	}
	if SeverityRank(in.Severity) == 0 {
		return RecordResult{}, fmt.Errorf("invalid severity %q", in.Severity)
	}

	// Step 1: Logical-incident-scoped replay ledger check BEFORE selecting/creating occurrence.
	var replayedOccID string
	err := tx.QueryRowContext(ctx, `
		SELECT occurrence_id
		FROM incident_observations
		WHERE incident_key = ? AND source_key = ?
	`, in.IncidentKey, in.SourceKey).Scan(&replayedOccID)
	if err == nil {
		return RecordResult{Replayed: true, OccurrenceID: replayedOccID}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RecordResult{}, fmt.Errorf("query incident_observations replay ledger: %w", err)
	}

	ts := meter.FormatTimestamp(in.ObservedAt)
	routesJSON, err := encodeStringSliceJSON(in.AffectedRoutes)
	if err != nil {
		return RecordResult{}, err
	}
	ctxJSON, err := encodeContextJSON(in.Context)
	if err != nil {
		return RecordResult{}, err
	}
	diagCmd := in.DiagnosticCommand
	if diagCmd == "" {
		diagCmd = "hoopa events"
	}
	doctorCmd := in.DoctorCommand
	if doctorCmd == "" {
		doctorCmd = "hoopa doctor"
	}

	// Step 2: Check for an existing open occurrence of incident_key.
	var openOccID, curSeverity, curEventType string
	err = tx.QueryRowContext(ctx, `
		SELECT occurrence_id, severity, event_type
		FROM incidents
		WHERE incident_key = ? AND state = 'open'
	`, in.IncidentKey).Scan(&openOccID, &curSeverity, &curEventType)

	if errors.Is(err, sql.ErrNoRows) {
		occID, err := newID("occ_")
		if err != nil {
			return RecordResult{}, err
		}
		evtID, err := newID("evt_")
		if err != nil {
			return RecordResult{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO incidents (
				occurrence_id, incident_key, event_type, severity,
				scope_kind, scope_name, affected_routes_json, state,
				superseded_by_occurrence_id, occurrence_count, last_source_key,
				first_seen_at, last_seen_at, resolved_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', NULL, 1, ?, ?, ?, NULL)
		`, occID, in.IncidentKey, in.EventType, in.Severity,
			in.ScopeKind, in.ScopeName, routesJSON, in.SourceKey, ts, ts); err != nil {
			return RecordResult{}, fmt.Errorf("insert open incident: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at)
			VALUES (?, ?, ?, ?)
		`, in.IncidentKey, in.SourceKey, occID, ts); err != nil {
			return RecordResult{}, fmt.Errorf("insert incident_observations: %w", err)
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO events (
				event_id, source_key, occurrence_id, transition,
				event_type, severity, scope_kind, scope_name,
				summary, context_json, diagnostic_command, doctor_command, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, evtID, in.SourceKey, occID, TransitionOpened,
			in.EventType, in.Severity, in.ScopeKind, in.ScopeName,
			in.Summary, ctxJSON, diagCmd, doctorCmd, ts)
		if err != nil {
			return RecordResult{}, fmt.Errorf("insert opened event: %w", err)
		}
		seq, _ := res.LastInsertId()
		return RecordResult{
			OccurrenceID: occID,
			EventID:      evtID,
			EventSeq:     seq,
			Transition:   TransitionOpened,
			EventType:    in.EventType,
			Severity:     in.Severity,
			ScopeKind:    in.ScopeKind,
			ScopeName:    in.ScopeName,
			Summary:      in.Summary,
			ContextJSON:  ctxJSON,
			CreatedAt:    ts,
		}, nil
	}
	if err != nil {
		return RecordResult{}, fmt.Errorf("select open incident: %w", err)
	}

	// Open occurrence already exists: record observation, increment occurrence_count,
	// and emit an escalation when the severity or threshold increases.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at)
		VALUES (?, ?, ?, ?)
	`, in.IncidentKey, in.SourceKey, openOccID, ts); err != nil {
		return RecordResult{}, fmt.Errorf("insert continuing incident_observations: %w", err)
	}

	nextSeverity := maxSeverity(curSeverity, in.Severity)
	escalated := in.ForceEscalate || SeverityRank(in.Severity) > SeverityRank(curSeverity) ||
		meter.IsFinalThresholdEscalation(curEventType, in.EventType)
	if escalated {
		curEventType = in.EventType
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE incidents
		SET occurrence_count = occurrence_count + 1,
		    last_source_key = ?,
		    last_seen_at = CASE WHEN ? > last_seen_at THEN ? ELSE last_seen_at END,
		    severity = ?, event_type = ?,
		    affected_routes_json = ?
		WHERE occurrence_id = ?
	`, in.SourceKey, ts, ts, nextSeverity, curEventType, routesJSON, openOccID); err != nil {
		return RecordResult{}, fmt.Errorf("update open incident: %w", err)
	}

	if !escalated {
		return RecordResult{
			Continued:    true,
			OccurrenceID: openOccID,
			EventType:    in.EventType,
			Severity:     nextSeverity,
			ScopeKind:    in.ScopeKind,
			ScopeName:    in.ScopeName,
		}, nil
	}

	evtID, err := newID("evt_")
	if err != nil {
		return RecordResult{}, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, evtID, in.SourceKey, openOccID, TransitionEscalated,
		in.EventType, nextSeverity, in.ScopeKind, in.ScopeName,
		in.Summary, ctxJSON, diagCmd, doctorCmd, ts)
	if err != nil {
		return RecordResult{}, fmt.Errorf("insert escalated event: %w", err)
	}
	seq, _ := res.LastInsertId()
	return RecordResult{
		OccurrenceID: openOccID,
		EventID:      evtID,
		EventSeq:     seq,
		Transition:   TransitionEscalated,
		EventType:    in.EventType,
		Severity:     nextSeverity,
		ScopeKind:    in.ScopeKind,
		ScopeName:    in.ScopeName,
		Summary:      in.Summary,
		ContextJSON:  ctxJSON,
		CreatedAt:    ts,
	}, nil
}

// ResolveIncidentTx transitions an open incident to "resolved" and emits its
// single "recovered" event inside tx. Call EnqueueRecoveryDeliveriesTx with
// the result before committing tx.
func ResolveIncidentTx(ctx context.Context, tx *sql.Tx, in ResolveInput) (RecordResult, error) {
	if in.IncidentKey == "" || in.SourceKey == "" {
		return RecordResult{}, errors.New("resolve incident requires incident_key and source_key")
	}

	var replayedOccID string
	err := tx.QueryRowContext(ctx, `
		SELECT occurrence_id
		FROM incident_observations
		WHERE incident_key = ? AND source_key = ?
	`, in.IncidentKey, in.SourceKey).Scan(&replayedOccID)
	if err == nil {
		return RecordResult{Replayed: true, OccurrenceID: replayedOccID}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RecordResult{}, fmt.Errorf("query incident_observations replay ledger: %w", err)
	}

	var occID, eventType, severity, scopeKind, scopeName string
	err = tx.QueryRowContext(ctx, `
		SELECT occurrence_id, event_type, severity, scope_kind, scope_name
		FROM incidents
		WHERE incident_key = ? AND state = 'open'
	`, in.IncidentKey).Scan(&occID, &eventType, &severity, &scopeKind, &scopeName)
	if errors.Is(err, sql.ErrNoRows) {
		return RecordResult{NoOpenIncident: true}, nil
	}
	if err != nil {
		return RecordResult{}, fmt.Errorf("select open incident to resolve: %w", err)
	}

	if isRingScope(scopeKind) {
		if RingScope(eventType) != scopeKind {
			return RecordResult{}, notifyValidation("invalid_ring_scope")
		}
		scopeName, in.Summary, in.Context = safeRingAlias(scopeName), eventType, safeRingContext(in.Context)
		in.DiagnosticCommand, in.DoctorCommand = ringAction, ringAction
	}
	ts := meter.FormatTimestamp(in.ResolvedAt)
	ctxJSON, err := encodeContextJSON(in.Context)
	if err != nil {
		return RecordResult{}, err
	}
	diagCmd := in.DiagnosticCommand
	if diagCmd == "" {
		diagCmd = "hoopa events"
	}
	doctorCmd := in.DoctorCommand
	if doctorCmd == "" {
		doctorCmd = "hoopa doctor"
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE incidents
		SET state = 'resolved',
		    last_source_key = ?,
		    last_seen_at = CASE WHEN ? > last_seen_at THEN ? ELSE last_seen_at END,
		    resolved_at = ?
		WHERE occurrence_id = ?
	`, in.SourceKey, ts, ts, ts, occID); err != nil {
		return RecordResult{}, fmt.Errorf("resolve incident: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at)
		VALUES (?, ?, ?, ?)
	`, in.IncidentKey, in.SourceKey, occID, ts); err != nil {
		return RecordResult{}, fmt.Errorf("insert resolve incident_observations: %w", err)
	}

	evtID, err := newID("evt_")
	if err != nil {
		return RecordResult{}, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, evtID, in.SourceKey, occID, TransitionRecovered,
		eventType, SeverityInfo, scopeKind, scopeName,
		in.Summary, ctxJSON, diagCmd, doctorCmd, ts)
	if err != nil {
		return RecordResult{}, fmt.Errorf("insert recovered event: %w", err)
	}
	seq, _ := res.LastInsertId()
	return RecordResult{
		OccurrenceID: occID,
		EventID:      evtID,
		EventSeq:     seq,
		Transition:   TransitionRecovered,
		EventType:    eventType,
		Severity:     SeverityInfo,
		ScopeKind:    scopeKind,
		ScopeName:    scopeName,
		Summary:      in.Summary,
		ContextJSON:  ctxJSON,
		CreatedAt:    ts,
	}, nil
}

// SupersedeIncidentTx transitions an open incident to "superseded" and records
// its single "superseded" event inside tx (never emitting a recovery alert).
func SupersedeIncidentTx(ctx context.Context, tx *sql.Tx, in SupersedeInput) (RecordResult, error) {
	if in.IncidentKey == "" || in.SourceKey == "" {
		return RecordResult{}, errors.New("supersede incident requires incident_key and source_key")
	}

	var replayedOccID string
	err := tx.QueryRowContext(ctx, `
		SELECT occurrence_id
		FROM incident_observations
		WHERE incident_key = ? AND source_key = ?
	`, in.IncidentKey, in.SourceKey).Scan(&replayedOccID)
	if err == nil {
		return RecordResult{Replayed: true, OccurrenceID: replayedOccID}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RecordResult{}, fmt.Errorf("query incident_observations replay ledger: %w", err)
	}

	var occID, eventType, severity, scopeKind, scopeName string
	err = tx.QueryRowContext(ctx, `
		SELECT occurrence_id, event_type, severity, scope_kind, scope_name
		FROM incidents
		WHERE incident_key = ? AND state = 'open'
	`, in.IncidentKey).Scan(&occID, &eventType, &severity, &scopeKind, &scopeName)
	if errors.Is(err, sql.ErrNoRows) {
		return RecordResult{NoOpenIncident: true}, nil
	}
	if err != nil {
		return RecordResult{}, fmt.Errorf("select open incident to supersede: %w", err)
	}

	if isRingScope(scopeKind) {
		if RingScope(eventType) != scopeKind {
			return RecordResult{}, notifyValidation("invalid_ring_scope")
		}
		scopeName, in.Summary, in.Context = safeRingAlias(scopeName), eventType, safeRingContext(in.Context)
		in.DiagnosticCommand, in.DoctorCommand = ringAction, ringAction
	}
	ts := meter.FormatTimestamp(in.ObservedAt)
	ctxJSON, err := encodeContextJSON(in.Context)
	if err != nil {
		return RecordResult{}, err
	}
	diagCmd := in.DiagnosticCommand
	if diagCmd == "" {
		diagCmd = "hoopa events"
	}
	doctorCmd := in.DoctorCommand
	if doctorCmd == "" {
		doctorCmd = "hoopa doctor"
	}
	var supersededBy any
	if in.SupersededByOccurrenceID != "" {
		supersededBy = in.SupersededByOccurrenceID
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE incidents
		SET state = 'superseded',
		    superseded_by_occurrence_id = ?,
		    last_source_key = ?,
		    last_seen_at = CASE WHEN ? > last_seen_at THEN ? ELSE last_seen_at END,
		    resolved_at = ?
		WHERE occurrence_id = ?
	`, supersededBy, in.SourceKey, ts, ts, ts, occID); err != nil {
		return RecordResult{}, fmt.Errorf("supersede incident: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at)
		VALUES (?, ?, ?, ?)
	`, in.IncidentKey, in.SourceKey, occID, ts); err != nil {
		return RecordResult{}, fmt.Errorf("insert supersede incident_observations: %w", err)
	}

	evtID, err := newID("evt_")
	if err != nil {
		return RecordResult{}, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, evtID, in.SourceKey, occID, TransitionSuperseded,
		eventType, severity, scopeKind, scopeName,
		in.Summary, ctxJSON, diagCmd, doctorCmd, ts)
	if err != nil {
		return RecordResult{}, fmt.Errorf("insert superseded event: %w", err)
	}
	seq, _ := res.LastInsertId()
	return RecordResult{
		OccurrenceID: occID,
		EventID:      evtID,
		EventSeq:     seq,
		Transition:   TransitionSuperseded,
		EventType:    eventType,
		Severity:     severity,
		ScopeKind:    scopeKind,
		ScopeName:    scopeName,
		Summary:      in.Summary,
		ContextJSON:  ctxJSON,
		CreatedAt:    ts,
	}, nil
}

// RecordCompletedEventTx records a one-shot completed incident/event (such as
// automatic_rollback) idempotently by source_key via ON CONFLICT(source_key) DO NOTHING.
// Call EnqueueDeliveriesTx with the result before committing tx.
func RecordCompletedEventTx(ctx context.Context, tx *sql.Tx, in ObservationInput) (RecordResult, error) {
	if err := sanitizeRingObservation(&in); err != nil {
		return RecordResult{}, err
	}
	if in.IncidentKey == "" || in.SourceKey == "" || in.EventType == "" || in.ScopeKind == "" || in.ScopeName == "" {
		return RecordResult{}, errors.New("completed event requires incident_key, source_key, event_type, scope_kind, and scope_name")
	}
	if SeverityRank(in.Severity) == 0 {
		return RecordResult{}, fmt.Errorf("invalid severity %q", in.Severity)
	}

	var existingEventID string
	var existingOccID sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT event_id, occurrence_id FROM events WHERE source_key = ?`, in.SourceKey).Scan(&existingEventID, &existingOccID)
	if err == nil {
		return RecordResult{Replayed: true, EventID: existingEventID, OccurrenceID: existingOccID.String}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RecordResult{}, fmt.Errorf("check completed event source_key: %w", err)
	}

	ts := meter.FormatTimestamp(in.ObservedAt)
	routesJSON, err := encodeStringSliceJSON(in.AffectedRoutes)
	if err != nil {
		return RecordResult{}, err
	}
	ctxJSON, err := encodeContextJSON(in.Context)
	if err != nil {
		return RecordResult{}, err
	}
	diagCmd := in.DiagnosticCommand
	if diagCmd == "" {
		diagCmd = "hoopa status"
	}
	doctorCmd := in.DoctorCommand
	if doctorCmd == "" {
		doctorCmd = "hoopa doctor"
	}

	occID, err := newID("occ_")
	if err != nil {
		return RecordResult{}, err
	}
	evtID, err := newID("evt_")
	if err != nil {
		return RecordResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incidents (
			occurrence_id, incident_key, event_type, severity,
			scope_kind, scope_name, affected_routes_json, state,
			superseded_by_occurrence_id, occurrence_count, last_source_key,
			first_seen_at, last_seen_at, resolved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', NULL, 1, ?, ?, ?, ?)
	`, occID, in.IncidentKey, in.EventType, in.Severity,
		in.ScopeKind, in.ScopeName, routesJSON, in.SourceKey, ts, ts, ts); err != nil {
		return RecordResult{}, fmt.Errorf("insert completed incident: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(incident_key, source_key) DO NOTHING
	`, in.IncidentKey, in.SourceKey, occID, ts); err != nil {
		return RecordResult{}, fmt.Errorf("insert completed incident_observations: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(source_key) DO NOTHING
	`, evtID, in.SourceKey, occID, TransitionCompleted,
		in.EventType, in.Severity, in.ScopeKind, in.ScopeName,
		in.Summary, ctxJSON, diagCmd, doctorCmd, ts)
	if err != nil {
		return RecordResult{}, fmt.Errorf("insert completed event: %w", err)
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return RecordResult{Replayed: true}, nil
	}
	seq, _ := res.LastInsertId()
	return RecordResult{
		OccurrenceID: occID,
		EventID:      evtID,
		EventSeq:     seq,
		Transition:   TransitionCompleted,
		EventType:    in.EventType,
		Severity:     in.Severity,
		ScopeKind:    in.ScopeKind,
		ScopeName:    in.ScopeName,
		Summary:      in.Summary,
		ContextJSON:  ctxJSON,
		CreatedAt:    ts,
	}, nil
}

// RecordRollbackEventTx translates a durable pending-events/rollback-<tx_id>.json
// handoff into a completed apply_rolled_back event and enqueues its prepared
// recipients in the same transaction, recording any terminal preparation
// failures alongside healthy recipients. Prepare recipients before opening tx.
func RecordRollbackEventTx(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent, recipients ...FrozenTarget) (RecordResult, error) {
	ts := ev.CompletedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	summary := fmt.Sprintf("Automatic rollback restored LKG snapshot %s after %s failed", ev.SnapshotID, ev.Operation)
	if ev.SnapshotID == "" {
		summary = fmt.Sprintf("Automatic rollback isolated managed core after %s failed", ev.Operation)
	}
	errCode := ""
	errMsg := ""
	if ev.Error != nil {
		errCode = ev.Error.Code
		errMsg = store.Redact(ev.Error.Message)
	}
	result, err := RecordCompletedEventTx(ctx, tx, ObservationInput{
		IncidentKey: "automatic_rollback:" + ev.TxID,
		EventType:   "apply_rolled_back",
		Severity:    SeverityWarning,
		ScopeKind:   "core",
		ScopeName:   "core",
		SourceKey:   "automatic_rollback:" + ev.TxID,
		ObservedAt:  ts,
		Summary:     summary,
		Context: map[string]any{
			"tx_id":                ev.TxID,
			"operation":            ev.Operation,
			"outcome":              ev.Outcome,
			"recovered_on_startup": ev.RecoveredOnStartup,
			"generation":           ev.Generation,
			"snapshot_id":          ev.SnapshotID,
			"previous_snapshot_id": ev.PreviousSnapshotID,
			"error_code":           errCode,
			"error_message":        errMsg,
		},
		DiagnosticCommand: "hoopa status",
		DoctorCommand:     "hoopa doctor",
	})
	if err != nil {
		return RecordResult{}, err
	}
	if _, err := EnqueueDeliveriesTx(ctx, tx, result, recipients, ts); err != nil {
		return RecordResult{}, err
	}
	return result, nil
}

// RecordTestEventTx inserts a one-shot test event (occurrence_id = NULL, transition = 'test').
// The caller can enqueue and claim its named delivery before committing tx.
func RecordTestEventTx(ctx context.Context, tx *sql.Tx, in TestEventInput) (RecordResult, error) {
	if in.SourceKey == "" {
		id, err := newID("test_")
		if err != nil {
			return RecordResult{}, err
		}
		in.SourceKey = id
	}
	scopeKind := in.ScopeKind
	if isRingScope(scopeKind) {
		return RecordResult{}, notifyValidation("invalid_ring_scope")
	}
	if scopeKind == "" {
		scopeKind = "core"
	}
	scopeName := in.ScopeName
	if scopeName == "" {
		scopeName = "core"
	}
	ts := meter.FormatTimestamp(in.CreatedAt)
	ctxJSON, err := encodeContextJSON(in.Context)
	if err != nil {
		return RecordResult{}, err
	}
	diagCmd := in.DiagnosticCommand
	if diagCmd == "" {
		diagCmd = "hoopa notify channels"
	}
	doctorCmd := in.DoctorCommand
	if doctorCmd == "" {
		doctorCmd = "hoopa doctor"
	}
	evtID, err := newID("evt_")
	if err != nil {
		return RecordResult{}, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES (?, ?, NULL, ?, 'notify_test', ?, ?, ?, ?, ?, ?, ?, ?)
	`, evtID, in.SourceKey, TransitionTest, SeverityInfo, scopeKind, scopeName,
		in.Summary, ctxJSON, diagCmd, doctorCmd, ts)
	if err != nil {
		return RecordResult{}, fmt.Errorf("insert test event: %w", err)
	}
	seq, _ := res.LastInsertId()
	return RecordResult{
		EventID:     evtID,
		EventSeq:    seq,
		Transition:  TransitionTest,
		EventType:   "notify_test",
		Severity:    SeverityInfo,
		ScopeKind:   scopeKind,
		ScopeName:   scopeName,
		Summary:     in.Summary,
		ContextJSON: ctxJSON,
		CreatedAt:   ts,
	}, nil
}

func newID(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func encodeStringSliceJSON(items []string) (string, error) {
	if len(items) == 0 {
		return "[]", nil
	}
	data, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func encodeContextJSON(v any) (string, error) {
	if v == nil {
		return "{}", nil
	}
	if raw, ok := v.(string); ok {
		if raw == "" {
			return "{}", nil
		}
		return raw, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
