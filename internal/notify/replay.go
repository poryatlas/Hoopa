package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

type ReplayItem struct {
	EventID string `json:"event_id"`
	Channel string `json:"channel"`
}

type ReplayResult struct {
	Applied    bool         `json:"applied"`
	Deliveries []ReplayItem `json:"deliveries"`
	Deferred   int          `json:"deferred"`
}

// ReplayOpen matches the latest transition of each still-open incident against
// current recipients. Recheck inside the single writer transaction on every
// apply, even after preview. Never resend ambiguous or already queued attempts.
func ReplayOpen(ctx context.Context, db *sql.DB, cfg PreparedNotifyConfig, apply bool, clock func() time.Time) (ReplayResult, error) {
	result := ReplayResult{Applied: apply, Deliveries: []ReplayItem{}}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ReplayResult{}, err
	}
	defer tx.Rollback()
	// Waiting for the writer may cross a lease expiry or a UTC month boundary.
	now := clock().UTC()
	rows, err := tx.QueryContext(ctx, `
        SELECT e.event_id, e.transition, e.event_type, e.severity, i.scope_kind, i.scope_name,
               i.affected_routes_json, CASE WHEN e.scope_kind IN ('ring','ring_peer') THEN ''
                   ELSE COALESCE(json_extract(e.context_json, '$.subscription'),'') END,
               e.scope_kind, e.scope_name, e.created_at, e.context_json
          FROM incidents i JOIN events e USING(occurrence_id)
         WHERE i.state='open' AND e.event_seq IN (
             SELECT MAX(event_seq) FROM events WHERE transition IN ('opened','escalated') GROUP BY occurrence_id
         ) AND e.event_type NOT IN ('large_connection','traffic_burst')
           AND (e.event_type NOT IN ('local_budget_warning','local_budget_critical') OR json_extract(e.context_json,'$.month')=?)
           AND (e.event_type NOT IN ('gate_expiring','circuit_breaker') OR
                julianday(json_extract(e.context_json,'$.expires_at'))>julianday(?))
           AND NOT (e.event_type='gate_expiring' AND i.incident_key='gate_expiring:' || i.scope_name || ':rearmed')
         ORDER BY e.event_seq`, now.Format("2006-01"), meter.FormatTimestamp(now))
	if err != nil {
		return ReplayResult{}, err
	}
	defer rows.Close()
	type candidate struct {
		event  RecordResult
		target FrozenTarget
	}
	var candidates []candidate
	for rows.Next() {
		var ev MatchEventInput
		var id, routes, scope, name, created, raw string
		if err := rows.Scan(&id, &ev.Transition, &ev.EventType, &ev.Severity, &ev.ScopeKind, &ev.ScopeName, &routes, &ev.SubscriptionName, &scope, &name, &created, &raw); err != nil {
			return ReplayResult{}, err
		}
		if isRingScope(scope) || isRingScope(ev.ScopeKind) || RingScope(ev.EventType) != "" {
			// Validate the retained event before even previewing a replay.
			// Claims re-render it from SQLite at every delivery attempt.
			if scope != ev.ScopeKind {
				return ReplayResult{}, notifyValidation("invalid_ring_scope")
			}
			if _, err := renderRingPayload(RenderEvent{
				EventID: id, Transition: ev.Transition, EventType: ev.EventType, Severity: ev.Severity,
				ScopeKind: scope, ScopeName: name, CreatedAt: created, Context: json.RawMessage(raw),
			}); err != nil {
				return ReplayResult{}, err
			}
			ev.ScopeName = safeRingAlias(name)
		} else if err := json.Unmarshal([]byte(routes), &ev.AffectedRoutes); err != nil {
			return ReplayResult{}, err
		}
		for _, target := range cfg.MatchedTargets(ev) {
			if target.PrepError != "" {
				return ReplayResult{}, notifyValidation(channelSecretUnreadable)
			}
			candidates = append(candidates, candidate{RecordResult{EventID: id, Transition: ev.Transition}, target})
		}
	}
	if err := rows.Err(); err != nil {
		return ReplayResult{}, err
	}
	remaining := map[string]int{}
	for _, c := range candidates {
		id := c.target.ChannelInstanceID
		var delivery int64
		var status string
		var ambiguous bool
		err = tx.QueryRowContext(ctx, `SELECT delivery_id,status,ambiguity_flag FROM channel_deliveries
            WHERE event_id=? AND channel_instance_id=?`, c.event.EventID, id).Scan(&delivery, &status, &ambiguous)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ReplayResult{}, err
		}
		if err == nil && (ambiguous || (status != "failed" && status != "dropped")) {
			continue
		}
		if _, ok := remaining[id]; !ok {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM channel_deliveries d JOIN events e USING(event_id)
                WHERE d.channel_instance_id=? AND d.status IN ('pending','in_flight') AND e.transition!='recovered'`, id).Scan(&n); err != nil {
				return ReplayResult{}, err
			}
			remaining[id] = c.target.MaxPendingDeliveries - n
		}
		if remaining[id] <= 0 {
			result.Deferred++
			continue
		}
		remaining[id]--
		result.Deliveries = append(result.Deliveries, ReplayItem{c.event.EventID, store.RedactPrivateURLs(c.target.ChannelName)})
		if !apply {
			continue
		}
		if delivery == 0 {
			if _, err := EnqueueDeliveriesTx(ctx, tx, c.event, []FrozenTarget{c.target}, now); err != nil {
				return ReplayResult{}, err
			}
			continue
		}
		// Preserve the event and delivery identity. A repaired configuration
		// starts a new bounded attempt cycle with newly frozen secret digests.
		frozen, err := json.Marshal(c.target)
		if err != nil {
			return ReplayResult{}, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE channel_deliveries SET status='pending',channel_name=?,channel_type=?,
            frozen_target_json=?,max_attempts=?,attempt_count=0,next_attempt_at=?,completed_at=NULL,
            claim_token='',lease_until=NULL,last_error='',last_http_status=NULL WHERE delivery_id=?`,
			c.target.ChannelName, c.target.ChannelType, string(frozen), c.target.MaxAttempts, meter.FormatTimestamp(now), delivery)
		if err != nil {
			return ReplayResult{}, err
		}
	}
	if apply && len(result.Deliveries) > 0 {
		if _, err := meter.BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
			return ReplayResult{}, err
		}
		if err := tx.Commit(); err != nil {
			return ReplayResult{}, err
		}
	}
	return result, nil
}
