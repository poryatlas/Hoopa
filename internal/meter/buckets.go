package meter

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

type usageDelta struct {
	connection ObservedConnection
	bytes      [2]int64
	conns      int64
	ambiguous  bool
}

type tickAggregates struct {
	segmentID       int64
	startedAt       string
	observedAt      time.Time
	deltas          []usageDelta
	ambiguous       bool
	provenanceKnown bool
	gapEnd          string
	cardinality     int
	stage           func(string) error
}

type usageCounts struct {
	upload, download, conns int64
	ambiguous               bool
}

func (c usageCounts) add(other usageCounts) (usageCounts, error) {
	u, err := AddInt64Checked(c.upload, other.upload)
	if err != nil {
		return usageCounts{}, err
	}
	d, err := AddInt64Checked(c.download, other.download)
	if err != nil {
		return usageCounts{}, err
	}
	if _, err := AddInt64Checked(u, d); err != nil {
		return usageCounts{}, err
	}
	conns, err := AddInt64Checked(c.conns, other.conns)
	if err != nil {
		return usageCounts{}, err
	}
	return usageCounts{u, d, conns, c.ambiguous || other.ambiguous}, nil
}

type bucketPair struct{ key, registration string }

type bucketKey struct {
	bucketPair
	class string
}

type bucketRows map[bucketKey]usageCounts

var dimensions = [...]string{"total", "route", "subscription", "process", "domain", "node"}
var overflowKey = bucketKey{bucketPair: bucketPair{key: "other"}, class: "overflow"}

func (rows bucketRows) add(key bucketKey, counts usageCounts) error {
	total, err := rows[key].add(counts)
	if err == nil {
		rows[key] = total
	}
	return err
}

// RecordTickAggregatesTx records the tick, bounded usage buckets, and quota
// deltas in the reconciliation transaction. Gap bytes remain in telemetry_gaps.
func RecordTickAggregatesTx(ctx context.Context, tx *sql.Tx, tick tickAggregates) error {
	incoming := make(map[string]bucketRows)
	poolIncoming := make(bucketRows)
	registrations := make(map[string]usageCounts)
	var unattributed usageCounts
	for _, delta := range tick.deltas {
		c := delta.connection
		counts := usageCounts{delta.bytes[0], delta.bytes[1], delta.conns, delta.ambiguous}
		keys := [...]string{"total", c.RouteName, c.SubscriptionName, c.ProcessName, c.Domain, c.NodeName}
		for i, dimension := range dimensions {
			if i != 0 && counts.upload == 0 && counts.download == 0 && counts.conns == 0 {
				continue
			}
			key := bucketKey{bucketPair{keys[i], c.RegistrationID}, c.TrafficClass}
			if i == 0 {
				key.registration = ""
			} else if dimension == "process" && key.key == "unknown" {
				key.key = ""
			}
			if incoming[dimension] == nil {
				incoming[dimension] = make(bucketRows)
			}
			if err := incoming[dimension].add(key, counts); err != nil {
				return err
			}
		}
		if counts.upload != 0 || counts.download != 0 || counts.conns != 0 {
			poolKey := bucketKey{bucketPair{c.PoolName, c.RegistrationID}, c.TrafficClass}
			if err := poolIncoming.add(poolKey, counts); err != nil {
				return err
			}
		}
		if counts.upload == 0 && counts.download == 0 && !counts.ambiguous {
			continue
		}
		byteCounts := usageCounts{upload: counts.upload, download: counts.download, ambiguous: counts.ambiguous}
		switch {
		case c.TrafficClass == "proxied" && c.RegistrationID != "":
			total, err := registrations[c.RegistrationID].add(byteCounts)
			if err != nil {
				return err
			}
			registrations[c.RegistrationID] = total
		case c.TrafficClass != "direct":
			var err error
			unattributed, err = unattributed.add(byteCounts)
			if err != nil {
				return err
			}
		}
	}

	now := FormatTimestamp(tick.observedAt)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO meter_ticks (segment_id, started_at, observed_at, registration_id,
			core_unattributed_upload, core_unattributed_download, sampling_ambiguous, provenance_unknown)
		VALUES (?, ?, ?, '', ?, ?, ?, ?)
	`, tick.segmentID, tick.startedAt, now, unattributed.upload, unattributed.download, tick.ambiguous, !tick.provenanceKnown); err != nil {
		return err
	}
	for id, counts := range registrations {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO meter_ticks (segment_id, started_at, observed_at, registration_id,
				proxied_upload, proxied_download) VALUES (?, ?, ?, ?, ?, ?)
		`, tick.segmentID, tick.startedAt, now, id, counts.upload, counts.download); err != nil {
			return err
		}
	}
	if err := tick.stage("meter_ticks"); err != nil {
		return err
	}
	if err := recordUsageBuckets(ctx, tx, tick, incoming); err != nil {
		return err
	}
	if err := recordPoolUsageBuckets(ctx, tx, tick, poolIncoming); err != nil {
		return err
	}

	for id, counts := range registrations {
		if err := accumulateQuota(ctx, tx, id, tick.startedAt, now, counts); err != nil {
			return err
		}
	}
	taintThrough := tick.gapEnd
	if unattributed.upload != 0 || unattributed.download != 0 || tick.ambiguous || !tick.provenanceKnown {
		taintThrough = max(taintThrough, now)
	}
	if taintThrough != "" {
		if err := markQuotaCoverageTx(ctx, tx, taintThrough); err != nil {
			return err
		}
	}
	return tick.stage("quota_accumulators")
}

func markQuotaCoverageTx(ctx context.Context, tx *sql.Tx, observedAt string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO quota_accumulators (registration_id, incomplete_coverage, last_local_observed_at)
		SELECT reg.registration_id, 1, ?1
		FROM (
			SELECT registration_id FROM subscription_health_state WHERE active = 1
			UNION SELECT registration_id FROM quota_accumulators
		) AS reg
		LEFT JOIN subscription_health_state AS h USING (registration_id)
		LEFT JOIN quota_ingest_cursors AS c USING (registration_id)
		LEFT JOIN quota_accumulators AS a USING (registration_id)
		LEFT JOIN quota_snapshots AS q ON q.snapshot_row_id = a.active_snapshot_row_id
		WHERE COALESCE(h.active, 1) = 1 AND COALESCE(c.retired, 0) = 0
			AND (q.fetched_at IS NULL OR q.fetched_at <= ?1)
		ON CONFLICT (registration_id) DO UPDATE SET
			incomplete_coverage = 1,
			last_local_observed_at = MAX(last_local_observed_at, excluded.last_local_observed_at)
	`, observedAt)
	return err
}

func accumulateQuota(ctx context.Context, tx *sql.Tx, id, start, end string, counts usageCounts) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO quota_accumulators (registration_id) VALUES (?)
		ON CONFLICT(registration_id) DO NOTHING
	`, id); err != nil {
		return err
	}
	var baseline sql.NullString
	var current usageCounts
	if err := tx.QueryRowContext(ctx, `
		SELECT q.fetched_at, a.local_proxied_upload, a.local_proxied_download
		FROM quota_accumulators AS a
		LEFT JOIN quota_snapshots AS q ON q.snapshot_row_id = a.active_snapshot_row_id
		WHERE a.registration_id = ?
	`, id).Scan(&baseline, &current.upload, &current.download); err != nil {
		return err
	}

	switch {
	case !baseline.Valid || start > baseline.String:
		total, err := current.add(counts)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE quota_accumulators SET local_proxied_upload = ?, local_proxied_download = ?,
				last_local_observed_at = MAX(last_local_observed_at, ?)
			WHERE registration_id = ?
		`, total.upload, total.download, end, id)
		return err
	case end >= baseline.String:
		_, err := tx.ExecContext(ctx, `
			UPDATE quota_accumulators SET incomplete_coverage = 1,
				last_local_observed_at = MAX(last_local_observed_at, ?)
			WHERE registration_id = ?
		`, end, id)
		return err
	default:
		return nil
	}
}

type bucketTable struct {
	name, column, bucket, first, end string
}

func recordUsageBuckets(ctx context.Context, tx *sql.Tx, tick tickAggregates, incoming map[string]bucketRows) error {
	dayStart := calendarStart("day", tick.observedAt)
	day := FormatUTCDay(dayStart)
	nextDay := dayStart.AddDate(0, 0, 1)
	var endDay, endHour string
	if nextDay.Year() <= 9999 {
		endDay, endHour = FormatUTCDay(nextDay), FormatTimestamp(nextDay)
	}
	capacity := tick.cardinality
	if capacity <= 0 {
		capacity = (store.Config{}).EffectiveMetering().MaxCardinalityPerDay
	}

	evicted := make(map[string][]bucketPair)
	truncated := false
	if total := incoming["total"]; len(total) != 0 {
		if _, err := rankedPairs(ctx, tx, day, "total", total); err != nil {
			return err
		}
	}
	for _, dimension := range dimensions[1:] {
		rows := incoming[dimension]
		pairs, err := rankedPairs(ctx, tx, day, dimension, rows)
		if err != nil {
			return err
		}
		if len(pairs) <= capacity {
			continue
		}
		truncated = true
		losing := make(map[bucketPair]bool, len(pairs)-capacity)
		for _, pair := range pairs[capacity:] {
			losing[pair.key] = true
			if pair.retained {
				evicted[dimension] = append(evicted[dimension], pair.key)
			}
		}
		var folded usageCounts
		for key, counts := range rows {
			if losing[key.bucketPair] {
				folded, err = folded.add(counts)
				if err != nil {
					return err
				}
				delete(rows, key)
			}
		}
		if folded != (usageCounts{}) {
			if err := rows.add(overflowKey, folded); err != nil {
				return err
			}
		}
	}
	for _, table := range []bucketTable{
		{"usage_daily", "utc_day", day, day, endDay},
		{"usage_hourly", "bucket_hour", FormatHourBucket(tick.observedAt), FormatTimestamp(dayStart), endHour},
	} {
		if err := table.write(ctx, tx, incoming, evicted); err != nil {
			return err
		}
		if table.name == "usage_daily" && (truncated || len(incoming["total"]) != 0) {
			if _, err := tx.ExecContext(ctx, `
				UPDATE usage_daily SET overflow_truncated = 1
				WHERE utc_day = ? AND dimension = 'total' AND overflow_truncated = 0
				AND (? OR EXISTS (SELECT 1 FROM usage_daily
					WHERE utc_day = ? AND dimension = 'total' AND overflow_truncated = 1))
			`, day, truncated, day); err != nil {
				return err
			}
		}
		if err := tick.stage(table.name); err != nil {
			return err
		}
	}
	return nil
}

type rankedPair struct {
	key      bucketPair
	bytes    int64
	retained bool
}

func rankedPairs(ctx context.Context, tx *sql.Tx, day, dimension string, incoming bucketRows) ([]rankedPair, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT dim_key, registration_id, upload_bytes, download_bytes
		FROM usage_daily WHERE utc_day = ? AND dimension = ? AND traffic_class != 'overflow'
	`, day, dimension)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pairs := make(map[bucketPair]rankedPair)
	add := func(key bucketPair, up, down int64, retained bool) error {
		pair := pairs[key]
		delta, err := AddInt64Checked(up, down)
		if err != nil {
			return err
		}
		total, err := AddInt64Checked(pair.bytes, delta)
		if err != nil {
			return err
		}
		pairs[key] = rankedPair{key, total, retained || pair.retained}
		return nil
	}
	for rows.Next() {
		var key bucketPair
		var up, down int64
		if err := rows.Scan(&key.key, &key.registration, &up, &down); err != nil {
			return nil, err
		}
		if err := add(key, up, down, true); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for key, counts := range incoming {
		if err := add(key.bucketPair, counts.upload, counts.download, false); err != nil {
			return nil, err
		}
	}
	ranked := make([]rankedPair, 0, len(pairs))
	for _, pair := range pairs {
		ranked = append(ranked, pair)
	}
	slices.SortFunc(ranked, func(a, b rankedPair) int {
		if a.bytes > b.bytes {
			return -1
		}
		if a.bytes < b.bytes {
			return 1
		}
		if n := strings.Compare(a.key.key, b.key.key); n != 0 {
			return n
		}
		return strings.Compare(a.key.registration, b.key.registration)
	})
	return ranked, nil
}

func (table bucketTable) write(ctx context.Context, tx *sql.Tx, incoming map[string]bucketRows, evicted map[string][]bucketPair) error {
	if len(incoming) == 0 && len(evicted) == 0 {
		return nil
	}
	// Table and column names come from the two fixed bucket definitions.
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`
		INSERT INTO %[1]s (%[2]s, dimension, dim_key, traffic_class, registration_id,
			upload_bytes, download_bytes, conn_count, sampling_ambiguous) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (%[2]s, dimension, dim_key, traffic_class, registration_id) DO UPDATE SET
			upload_bytes = %[1]s.upload_bytes + excluded.upload_bytes,
			download_bytes = %[1]s.download_bytes + excluded.download_bytes,
			conn_count = %[1]s.conn_count + excluded.conn_count,
			sampling_ambiguous = %[1]s.sampling_ambiguous OR excluded.sampling_ambiguous
		WHERE %[1]s.upload_bytes <= ? - %[1]s.download_bytes
			AND %[1]s.conn_count <= ?
	`, table.name, table.column))
	if err != nil {
		return err
	}
	defer stmt.Close()
	write := func(bucket, dimension string, key bucketKey, counts usageCounts) error {
		volume, err := AddInt64Checked(counts.upload, counts.download)
		if err != nil {
			return err
		}
		res, err := stmt.ExecContext(ctx, bucket, dimension, key.key, key.class, key.registration,
			counts.upload, counts.download, counts.conns, counts.ambiguous, math.MaxInt64-volume, math.MaxInt64-counts.conns)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			return ErrCounterOverflow
		}
		return err
	}

	for _, dimension := range dimensions {
		for _, pair := range evicted[dimension] {
			historical, err := table.evictPair(ctx, tx, dimension, pair)
			if err != nil {
				return err
			}
			for bucket, counts := range historical {
				if err := write(bucket, dimension, overflowKey, counts); err != nil {
					return err
				}
			}
		}
		for key, counts := range incoming[dimension] {
			if err := write(table.bucket, dimension, key, counts); err != nil {
				return err
			}
		}
	}
	return nil
}

func (table bucketTable) evictPair(ctx context.Context, tx *sql.Tx, dimension string, pair bucketPair) (map[string]usageCounts, error) {
	match := fmt.Sprintf(` FROM %s WHERE %s >= ?
		AND dimension = ? AND dim_key = ? AND registration_id = ? AND traffic_class != 'overflow'`,
		table.name, table.column)
	args := []any{table.first, dimension, pair.key, pair.registration}
	if table.end != "" {
		match += " AND " + table.column + " < ?"
		args = append(args, table.end)
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+table.column+", upload_bytes, download_bytes, conn_count, sampling_ambiguous"+match, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	historical := make(map[string]usageCounts)
	for rows.Next() {
		var bucket string
		var counts usageCounts
		if err := rows.Scan(&bucket, &counts.upload, &counts.download, &counts.conns, &counts.ambiguous); err != nil {
			return nil, err
		}
		total, err := historical[bucket].add(counts)
		if err != nil {
			return nil, err
		}
		historical[bucket] = total
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, "DELETE"+match, args...)
	return historical, err
}

func recordPoolUsageBuckets(ctx context.Context, tx *sql.Tx, tick tickAggregates, incoming bucketRows) error {
	if len(incoming) == 0 {
		return nil
	}
	dayStart := calendarStart("day", tick.observedAt)
	day := FormatUTCDay(dayStart)
	nextDay := dayStart.AddDate(0, 0, 1)
	var endDay, endHour string
	if nextDay.Year() <= 9999 {
		endDay, endHour = FormatUTCDay(nextDay), FormatTimestamp(nextDay)
	}
	capacity := tick.cardinality
	if capacity <= 0 {
		capacity = (store.Config{}).EffectiveMetering().MaxCardinalityPerDay
	}

	pairs, err := rankedPoolPairs(ctx, tx, day, incoming)
	if err != nil {
		return err
	}
	var evicted []bucketPair
	truncated := false
	if len(pairs) > capacity {
		truncated = true
		losing := make(map[bucketPair]bool, len(pairs)-capacity)
		for _, pair := range pairs[capacity:] {
			losing[pair.key] = true
			if pair.retained {
				evicted = append(evicted, pair.key)
			}
		}
		var folded usageCounts
		for key, counts := range incoming {
			if losing[key.bucketPair] {
				folded, err = folded.add(counts)
				if err != nil {
					return err
				}
				delete(incoming, key)
			}
		}
		if folded != (usageCounts{}) {
			if err := incoming.add(overflowKey, folded); err != nil {
				return err
			}
		}
	}
	for _, table := range []bucketTable{
		{"usage_pool_daily", "utc_day", day, day, endDay},
		{"usage_pool_hourly", "bucket_hour", FormatHourBucket(tick.observedAt), FormatTimestamp(dayStart), endHour},
	} {
		if err := table.writePool(ctx, tx, incoming, evicted); err != nil {
			return err
		}
		if table.name == "usage_pool_daily" && truncated {
			if _, err := tx.ExecContext(ctx, `
				UPDATE usage_pool_daily SET overflow_truncated = 1 WHERE utc_day = ? AND overflow_truncated = 0
			`, day); err != nil {
				return err
			}
		}
	}
	return nil
}

func rankedPoolPairs(ctx context.Context, tx *sql.Tx, day string, incoming bucketRows) ([]rankedPair, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT dim_key, registration_id, upload_bytes, download_bytes
		FROM usage_pool_daily WHERE utc_day = ? AND traffic_class != 'overflow'
	`, day)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pairs := make(map[bucketPair]rankedPair)
	add := func(key bucketPair, up, down int64, retained bool) error {
		pair := pairs[key]
		delta, err := AddInt64Checked(up, down)
		if err != nil {
			return err
		}
		total, err := AddInt64Checked(pair.bytes, delta)
		if err != nil {
			return err
		}
		pairs[key] = rankedPair{key, total, retained || pair.retained}
		return nil
	}
	for rows.Next() {
		var key bucketPair
		var up, down int64
		if err := rows.Scan(&key.key, &key.registration, &up, &down); err != nil {
			return nil, err
		}
		if err := add(key, up, down, true); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for key, counts := range incoming {
		if err := add(key.bucketPair, counts.upload, counts.download, false); err != nil {
			return nil, err
		}
	}
	ranked := make([]rankedPair, 0, len(pairs))
	for _, pair := range pairs {
		ranked = append(ranked, pair)
	}
	slices.SortFunc(ranked, func(a, b rankedPair) int {
		if a.bytes > b.bytes {
			return -1
		}
		if a.bytes < b.bytes {
			return 1
		}
		if n := strings.Compare(a.key.key, b.key.key); n != 0 {
			return n
		}
		return strings.Compare(a.key.registration, b.key.registration)
	})
	return ranked, nil
}

func (table bucketTable) writePool(ctx context.Context, tx *sql.Tx, incoming bucketRows, evicted []bucketPair) error {
	if len(incoming) == 0 && len(evicted) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`
		INSERT INTO %[1]s (%[2]s, dim_key, traffic_class, registration_id,
			upload_bytes, download_bytes, conn_count, sampling_ambiguous) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (%[2]s, dim_key, traffic_class, registration_id) DO UPDATE SET
			upload_bytes = %[1]s.upload_bytes + excluded.upload_bytes,
			download_bytes = %[1]s.download_bytes + excluded.download_bytes,
			conn_count = %[1]s.conn_count + excluded.conn_count,
			sampling_ambiguous = %[1]s.sampling_ambiguous OR excluded.sampling_ambiguous
		WHERE %[1]s.upload_bytes <= ? - %[1]s.download_bytes
			AND %[1]s.conn_count <= ?
	`, table.name, table.column))
	if err != nil {
		return err
	}
	defer stmt.Close()
	write := func(bucket string, key bucketKey, counts usageCounts) error {
		volume, err := AddInt64Checked(counts.upload, counts.download)
		if err != nil {
			return err
		}
		res, err := stmt.ExecContext(ctx, bucket, key.key, key.class, key.registration,
			counts.upload, counts.download, counts.conns, counts.ambiguous, math.MaxInt64-volume, math.MaxInt64-counts.conns)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			return ErrCounterOverflow
		}
		return err
	}
	for _, pair := range evicted {
		historical, err := table.evictPoolPair(ctx, tx, pair)
		if err != nil {
			return err
		}
		for bucket, counts := range historical {
			if err := write(bucket, overflowKey, counts); err != nil {
				return err
			}
		}
	}
	for key, counts := range incoming {
		if err := write(table.bucket, key, counts); err != nil {
			return err
		}
	}
	return nil
}

func (table bucketTable) evictPoolPair(ctx context.Context, tx *sql.Tx, pair bucketPair) (map[string]usageCounts, error) {
	match := fmt.Sprintf(` FROM %s WHERE %s >= ?
		AND dim_key = ? AND registration_id = ? AND traffic_class != 'overflow'`,
		table.name, table.column)
	args := []any{table.first, pair.key, pair.registration}
	if table.end != "" {
		match += " AND " + table.column + " < ?"
		args = append(args, table.end)
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+table.column+", upload_bytes, download_bytes, conn_count, sampling_ambiguous"+match, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	historical := make(map[string]usageCounts)
	for rows.Next() {
		var bucket string
		var counts usageCounts
		if err := rows.Scan(&bucket, &counts.upload, &counts.download, &counts.conns, &counts.ambiguous); err != nil {
			return nil, err
		}
		total, err := historical[bucket].add(counts)
		if err != nil {
			return nil, err
		}
		historical[bucket] = total
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, "DELETE"+match, args...)
	return historical, err
}
