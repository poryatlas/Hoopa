package meter

import (
	"context"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// PruneRetention removes expired telemetry while preserving active references
// and tick detail needed to replay the oldest unacknowledged observation.
func PruneRetention(ctx context.Context, s *Store, cfg store.EffectiveMeteringConfig, now time.Time, oldestUnackObsAt *time.Time) error {
	defaults := (store.Config{}).EffectiveMetering()
	if cfg.RetentionDailyDays <= 0 {
		cfg.RetentionDailyDays = defaults.RetentionDailyDays
	}
	if cfg.RetentionHourlyDays <= 0 {
		cfg.RetentionHourlyDays = defaults.RetentionHourlyDays
	}
	if cfg.RetentionEventsDays <= 0 {
		cfg.RetentionEventsDays = defaults.RetentionEventsDays
	}

	now = now.UTC()
	dailyCutoff := FormatUTCDay(now.AddDate(0, 0, -cfg.RetentionDailyDays))
	dailyStart := dailyCutoff + "T00:00:00.000000000Z"
	gapCutoff := dailyStart
	if oldestUnackObsAt != nil {
		gapCutoff = min(gapCutoff, FormatTimestamp(*oldestUnackObsAt))
	}
	hourlyCutoff := now.AddDate(0, 0, -cfg.RetentionHourlyDays)
	tickCutoff := hourlyCutoff
	if oldestUnackObsAt != nil && oldestUnackObsAt.Before(tickCutoff) {
		tickCutoff = *oldestUnackObsAt
	}
	tickStart := FormatTimestamp(tickCutoff)
	eventCutoff := FormatTimestamp(now.AddDate(0, 0, -cfg.RetentionEventsDays))

	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed := false
	exec := func(query string, args ...any) (bool, error) {
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		changed = changed || n > 0
		return n > 0, err
	}
	dailyPruned, err := exec(`DELETE FROM usage_daily WHERE utc_day < ?`, dailyCutoff)
	if err != nil {
		return err
	}
	ticksPruned, err := exec(`DELETE FROM meter_ticks WHERE observed_at < ?`, tickStart)
	if err != nil {
		return err
	}
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`UPDATE snapshot_meta SET retention_daily_floor = ?
		  WHERE id = 1 AND COALESCE(retention_daily_floor, '') < ?
		    AND (? OR metering_started_at < ?)`, []any{dailyCutoff, dailyCutoff, dailyPruned, dailyStart}},
		{`UPDATE snapshot_meta SET detail_coverage_floor = ?
		  WHERE id = 1 AND COALESCE(detail_coverage_floor, '') < ?
		    AND (? OR metering_started_at < ?)`, []any{tickStart, tickStart, ticksPruned, tickStart}},
		{`DELETE FROM usage_hourly WHERE bucket_hour < ?`, []any{FormatHourBucket(hourlyCutoff)}},
		{`DELETE FROM usage_pool_daily WHERE utc_day < ?`, []any{dailyCutoff}},
		{`DELETE FROM usage_pool_hourly WHERE bucket_hour < ?`, []any{FormatHourBucket(hourlyCutoff)}},
		{`DELETE FROM outage_rounds WHERE started_at < ? AND NOT EXISTS (
			SELECT 1 FROM outage_state WHERE last_round_id = outage_rounds.round_id
		  )`, []any{FormatTimestamp(hourlyCutoff)}},
		{`DELETE FROM telemetry_gaps WHERE end_at < ? AND NOT EXISTS (
			SELECT 1 FROM metering_segments WHERE open_upload_gap_id = telemetry_gaps.gap_id
			   OR open_download_gap_id = telemetry_gaps.gap_id
		  )`, []any{gapCutoff}},
		{pruneDeliveriesSQL, []any{eventCutoff}},
		{retainedIncidentsSQL + `
		  DELETE FROM events WHERE created_at < ?1 AND event_id NOT IN (SELECT event_id FROM channel_deliveries)
		    AND (occurrence_id IS NULL OR occurrence_id NOT IN (SELECT occurrence_id FROM retained))`, []any{eventCutoff}},
		{retainedIncidentsSQL + `
		  DELETE FROM incidents WHERE occurrence_id NOT IN (SELECT occurrence_id FROM retained)
		    AND NOT EXISTS (SELECT 1 FROM events WHERE events.occurrence_id = incidents.occurrence_id)`, []any{eventCutoff}},
	} {
		if _, err := exec(stmt.query, stmt.args...); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkDirty()
	return nil
}

// Every retained delivery keeps the entire predecessor chain. This includes
// recent terminal deliveries, which can still hold a foreign key to older rows.
const pruneDeliveriesSQL = `
	WITH RECURSIVE retained(delivery_id) AS (
		SELECT d.delivery_id FROM channel_deliveries AS d
		JOIN events AS e ON e.event_id = d.event_id
		LEFT JOIN incidents AS i ON i.occurrence_id = e.occurrence_id
		WHERE d.status IN ('pending', 'in_flight') OR COALESCE(d.completed_at, e.created_at) >= ? OR i.state = 'open'
		UNION
		SELECT d.predecessor_delivery_id FROM channel_deliveries AS d JOIN retained AS r
			ON r.delivery_id = d.delivery_id WHERE d.predecessor_delivery_id IS NOT NULL
	)
	DELETE FROM channel_deliveries WHERE delivery_id NOT IN (SELECT delivery_id FROM retained)
`

// A retained event or delivery keeps its incident and the incident's opening
// event. Follow supersession references for each retained incident.
const retainedIncidentsSQL = `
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
