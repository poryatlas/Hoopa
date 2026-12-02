package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

// EnqueuedDelivery identifies a newly materialized delivery and its initial state.
type EnqueuedDelivery struct {
	DeliveryID            int64
	EventID               string
	ChannelInstanceID     string
	ChannelName           string
	ChannelType           string
	PredecessorDeliveryID *int64
	Status                string
	LastError             string
}

// PrepareRollbackTargets matches warning-level completed rollback events and
// freezes their external recipients before the rollback import transaction.
func PrepareRollbackTargets(cfg NotifyConfig) ([]FrozenTarget, error) {
	matches := MatchRules(cfg, rollbackMatchEvent())
	var targets []FrozenTarget
	for _, match := range matches {
		if match.Channel.Type == TerminalLogName {
			continue
		}
		target, err := PrepareFrozenTarget(match.Channel)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}
	return targets, nil
}

// MatchedTargets selects the external recipients for an operational event,
// including failed preparations. It does not read configuration or secret files.
func (cfg PreparedNotifyConfig) MatchedTargets(ev MatchEventInput) []FrozenTarget {
	var targets []FrozenTarget
	for _, match := range MatchRules(cfg.Config, ev) {
		if target, ok := cfg.targets[match.Channel.InstanceID]; ok {
			target.SendRecovery = match.SendRecovery
			targets = append(targets, target)
		}
	}
	return targets
}

// RollbackTargets selects the prepared external recipients of a rollback.
func (cfg PreparedNotifyConfig) RollbackTargets() []FrozenTarget {
	return cfg.MatchedTargets(rollbackMatchEvent())
}

func rollbackMatchEvent() MatchEventInput {
	return MatchEventInput{
		Transition: TransitionCompleted,
		EventType:  "apply_rolled_back",
		Severity:   SeverityWarning,
		ScopeKind:  "core",
		ScopeName:  "core",
	}
}

// EnqueueDeliveriesTx materializes frozen recipients for a newly opened,
// escalated, or completed event before the caller commits the event transaction.
// Failed preparations settle immediately as failed deliveries.
// For an explicit test event, pass the single named recipient. Test deliveries
// have one attempt and bypass the operational queue limit.
func EnqueueDeliveriesTx(ctx context.Context, tx *sql.Tx, eventResult RecordResult, recipients []FrozenTarget, now time.Time) ([]EnqueuedDelivery, error) {
	if !eventResult.hasNewEvent() {
		return nil, nil
	}
	test := eventResult.Transition == TransitionTest
	switch eventResult.Transition {
	case TransitionOpened, TransitionEscalated, TransitionCompleted:
	case TransitionTest:
		if len(recipients) != 1 || isTerminalLogTarget(recipients[0]) {
			return nil, notifyValidation("test delivery requires one external channel")
		}
		if recipients[0].PrepError != "" {
			return nil, notifyValidation(channelSecretUnreadable)
		}
	default:
		return nil, nil
	}
	ts := meter.FormatTimestamp(now)
	var enqueued []EnqueuedDelivery
	for _, target := range recipients {
		if isTerminalLogTarget(target) {
			continue
		}
		status, reason := "pending", ""
		var nextAttempt, completedAt any = ts, nil
		switch {
		case target.PrepError != "":
			status, reason = "failed", channelSecretUnreadable
			nextAttempt, completedAt = nil, ts
		case test:
			target.MaxAttempts = 1
		default:
			maxPending := target.MaxPendingDeliveries
			if maxPending <= 0 {
				maxPending = 256
			}
			var activeCount int
			err := tx.QueryRowContext(ctx, `
				SELECT COUNT(*)
				FROM channel_deliveries AS d
				JOIN events AS e ON e.event_id = d.event_id
				WHERE d.channel_instance_id = ? AND d.status IN ('pending', 'in_flight')
				  AND e.transition != 'recovered'
			`, target.ChannelInstanceID).Scan(&activeCount)
			if err != nil {
				return nil, fmt.Errorf("count active channel deliveries: %w", err)
			}
			if activeCount >= maxPending {
				status, reason = "dropped", "channel_queue_full"
				nextAttempt, completedAt = nil, ts
			}
		}
		frozen := "{}"
		if target.PrepError == "" {
			raw, err := json.Marshal(target)
			if err != nil {
				return nil, fmt.Errorf("encode frozen delivery target: %w", err)
			}
			frozen = string(raw)
		}
		row := tx.QueryRowContext(ctx, `
			INSERT INTO channel_deliveries (
				event_id, channel_instance_id, channel_name, channel_type,
				frozen_target_json, status, max_attempts, next_attempt_at, completed_at, last_error
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(event_id, channel_instance_id) DO NOTHING
		`+enqueuedDeliveryReturning,
			eventResult.EventID, target.ChannelInstanceID, target.ChannelName, target.ChannelType,
			frozen, status, target.MaxAttempts, nextAttempt, completedAt, reason)
		delivery, err := scanEnqueuedDelivery(row)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("insert channel delivery: %w", err)
		}
		enqueued = append(enqueued, delivery)
	}
	return enqueued, nil
}

// EnqueueRecoveryDeliveriesTx binds each recovery to the persisted opening
// delivery, using its exact frozen target and no channel queue limit.
func EnqueueRecoveryDeliveriesTx(ctx context.Context, tx *sql.Tx, recoveredResult RecordResult, now time.Time) ([]EnqueuedDelivery, error) {
	if !recoveredResult.hasNewEvent() || recoveredResult.Transition != TransitionRecovered || recoveredResult.OccurrenceID == "" {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `
		INSERT INTO channel_deliveries (
			event_id, channel_instance_id, channel_name, channel_type, predecessor_delivery_id,
			frozen_target_json, status, max_attempts, next_attempt_at
		)
		SELECT ?, d.channel_instance_id, d.channel_name, d.channel_type, d.delivery_id,
		       d.frozen_target_json, 'pending', d.max_attempts, ?
		FROM events AS e JOIN channel_deliveries AS d ON d.event_id = e.event_id
		WHERE e.occurrence_id = ? AND e.transition = 'opened'
		  AND d.status IN ('pending', 'in_flight', 'confirmed', 'unconfirmed')
		  AND json_type(d.frozen_target_json, '$.send_recovery') = 'true'
		ON CONFLICT(event_id, channel_instance_id) DO NOTHING
	`+enqueuedDeliveryReturning, recoveredResult.EventID, meter.FormatTimestamp(now), recoveredResult.OccurrenceID)
	if err != nil {
		return nil, fmt.Errorf("insert recovery deliveries: %w", err)
	}
	defer rows.Close()
	var enqueued []EnqueuedDelivery
	for rows.Next() {
		delivery, err := scanEnqueuedDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("read recovery delivery: %w", err)
		}
		enqueued = append(enqueued, delivery)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read recovery deliveries: %w", err)
	}
	return enqueued, nil
}

func isTerminalLogTarget(target FrozenTarget) bool {
	return target.ChannelName == TerminalLogName || target.ChannelType == TerminalLogName ||
		target.ChannelInstanceID == TerminalLogInstanceID
}

const enqueuedDeliveryReturning = `
	RETURNING delivery_id, event_id, channel_instance_id, channel_name, channel_type,
	          predecessor_delivery_id, status, last_error
`

func scanEnqueuedDelivery(row interface{ Scan(...any) error }) (EnqueuedDelivery, error) {
	var delivery EnqueuedDelivery
	err := row.Scan(&delivery.DeliveryID, &delivery.EventID, &delivery.ChannelInstanceID,
		&delivery.ChannelName, &delivery.ChannelType, &delivery.PredecessorDeliveryID,
		&delivery.Status, &delivery.LastError)
	return delivery, err
}

// PruneNotificationRetentionTx removes expired notification history in tx.
// The caller owns the commit and any snapshot sequence update.
func PruneNotificationRetentionTx(ctx context.Context, tx *sql.Tx, retentionEventsDays int, now time.Time) error {
	_, err := pruneNotificationRetentionTx(ctx, tx, retentionEventsDays, now)
	return err
}

// PruneNotificationRetention removes expired notification history in its own
// transaction and marks the offline snapshot dirty if any rows were removed.
func PruneNotificationRetention(ctx context.Context, s *meter.Store, retentionEventsDays int, now time.Time) error {
	tx, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed, err := pruneNotificationRetentionTx(ctx, tx, retentionEventsDays, now)
	if err != nil || !changed {
		return err
	}
	if _, err := meter.BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkDirty()
	return nil
}

func pruneNotificationRetentionTx(ctx context.Context, tx *sql.Tx, retentionEventsDays int, now time.Time) (bool, error) {
	if retentionEventsDays <= 0 {
		retentionEventsDays = (store.Config{}).EffectiveMetering().RetentionEventsDays
	}
	cutoff := meter.FormatTimestamp(now.UTC().AddDate(0, 0, -retentionEventsDays))
	var changed bool
	for _, query := range []string{
		// Even a recent terminal delivery can reference an expired predecessor.
		`WITH RECURSIVE retained(delivery_id) AS (
			SELECT d.delivery_id FROM channel_deliveries AS d
			JOIN events AS e ON e.event_id = d.event_id
			LEFT JOIN incidents AS i ON i.occurrence_id = e.occurrence_id
			WHERE d.status IN ('pending', 'in_flight') OR i.state = 'open'
			   OR COALESCE(d.completed_at, e.created_at) >= ?1
			UNION
			SELECT d.predecessor_delivery_id FROM channel_deliveries AS d
			JOIN retained AS r ON r.delivery_id = d.delivery_id
			WHERE d.predecessor_delivery_id IS NOT NULL
		)
		DELETE FROM channel_deliveries WHERE delivery_id NOT IN (SELECT delivery_id FROM retained)`,
		retainedNotificationIncidentsSQL + `
		DELETE FROM events WHERE created_at < ?1
		  AND NOT EXISTS (SELECT 1 FROM channel_deliveries AS d WHERE d.event_id = events.event_id)
		  AND (occurrence_id IS NULL OR occurrence_id NOT IN (SELECT occurrence_id FROM retained))`,
		retainedNotificationIncidentsSQL + `
		DELETE FROM incidents WHERE occurrence_id NOT IN (SELECT occurrence_id FROM retained)
		  AND NOT EXISTS (SELECT 1 FROM events AS e WHERE e.occurrence_id = incidents.occurrence_id)`,
	} {
		result, err := tx.ExecContext(ctx, query, cutoff)
		if err != nil {
			return false, fmt.Errorf("prune notification history: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		changed = changed || n > 0
	}
	return changed, nil
}

// Retaining an incident preserves its opening event and observation ledger.
// Keep the supersession target for retained incidents, too.
const retainedNotificationIncidentsSQL = `
	WITH RECURSIVE retained(occurrence_id) AS (
		SELECT occurrence_id FROM incidents WHERE state = 'open' OR COALESCE(resolved_at, last_seen_at) >= ?1
		UNION
		SELECT e.occurrence_id FROM events AS e WHERE e.occurrence_id IS NOT NULL
			AND (e.created_at >= ?1 OR EXISTS (SELECT 1 FROM channel_deliveries AS d WHERE d.event_id = e.event_id))
		UNION
		SELECT i.superseded_by_occurrence_id FROM incidents AS i JOIN retained AS r
			ON r.occurrence_id = i.occurrence_id WHERE i.superseded_by_occurrence_id IS NOT NULL
	)
`
