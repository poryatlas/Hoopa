package meter

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// GuardrailWindowSnapshot summarizes recent proxied traffic by route, pool,
// domain, and process across a rolling window backed by usage_hourly/usage_pool_hourly.
type GuardrailWindowSnapshot struct {
	ByRoute      map[string]store.BreakerEvidence
	ByPool       map[string]store.BreakerEvidence
	TopDomains   []store.BreakerEvidence
	TopProcesses []store.BreakerEvidence
}

// QueryGuardrailWindow reads proxied bytes over the trailing windowSec window
// ending at now (aligned to inclusive UTC hour buckets).
func QueryGuardrailWindow(ctx context.Context, db *sql.DB, now time.Time, windowSec int) (GuardrailWindowSnapshot, error) {
	out := GuardrailWindowSnapshot{
		ByRoute: map[string]store.BreakerEvidence{},
		ByPool:  map[string]store.BreakerEvidence{},
	}
	if db == nil {
		return out, nil
	}
	if windowSec <= 0 {
		windowSec = 3600
	}
	now = now.UTC()
	startBucket := FormatHourBucket(now.Add(-time.Duration(windowSec) * time.Second))
	endBucket := FormatHourBucket(now.Add(time.Hour))

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT dimension, dim_key, SUM(upload_bytes), SUM(download_bytes)
		FROM usage_hourly
		WHERE bucket_hour >= ?1 AND bucket_hour < ?2
		  AND traffic_class = 'proxied'
		  AND dimension IN ('route', 'domain', 'process')
		GROUP BY dimension, dim_key
	`, startBucket, endBucket)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var domains, processes []store.BreakerEvidence
	for rows.Next() {
		var dim, key string
		var up, down int64
		if err := rows.Scan(&dim, &key, &up, &down); err != nil {
			return out, err
		}
		if key == "" {
			key = "unknown"
		}
		ev := store.BreakerEvidence{Key: key, UploadBytes: up, DownloadBytes: down, TotalBytes: up + down}
		switch dim {
		case "route":
			out.ByRoute[key] = ev
		case "domain":
			domains = append(domains, ev)
		case "process":
			processes = append(processes, ev)
		}
	}
	if err := rows.Err(); err != nil {
		return out, err
	}

	hasPoolHourly, err := hasTelemetryTable(ctx, tx, "usage_pool_hourly")
	if err != nil {
		return out, err
	}
	if hasPoolHourly {
		pRows, err := tx.QueryContext(ctx, `
			SELECT dim_key, SUM(upload_bytes), SUM(download_bytes)
			FROM usage_pool_hourly
			WHERE bucket_hour >= ?1 AND bucket_hour < ?2
			  AND traffic_class = 'proxied'
			GROUP BY dim_key
		`, startBucket, endBucket)
		if err != nil {
			return out, err
		}
		defer pRows.Close()
		for pRows.Next() {
			var key string
			var up, down int64
			if err := pRows.Scan(&key, &up, &down); err != nil {
				return out, err
			}
			if key == "" || key == "DIRECT" {
				continue
			}
			out.ByPool[key] = store.BreakerEvidence{Key: key, UploadBytes: up, DownloadBytes: down, TotalBytes: up + down}
		}
		if err := pRows.Err(); err != nil {
			return out, err
		}
	}

	sortTop := func(items []store.BreakerEvidence, limit int) []store.BreakerEvidence {
		slices.SortFunc(items, func(a, b store.BreakerEvidence) int {
			if a.TotalBytes != b.TotalBytes {
				return cmp.Compare(b.TotalBytes, a.TotalBytes)
			}
			return strings.Compare(a.Key, b.Key)
		})
		if len(items) > limit {
			items = items[:limit]
		}
		return items
	}
	out.TopDomains = sortTop(domains, 5)
	out.TopProcesses = sortTop(processes, 5)
	return out, tx.Commit()
}

// QueryMonthlyProxiedBytes returns proxied upload+download bytes in the current
// UTC calendar month for scopeKind ("sub"|"route"|"pool") and scopeName.
func QueryMonthlyProxiedBytes(ctx context.Context, db *sql.DB, now time.Time, scopeKind, scopeName string) (uploadBytes, downloadBytes int64, err error) {
	if db == nil {
		return 0, 0, nil
	}
	now = now.UTC()
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	monthEnd := monthStart.AddDate(0, 1, 0)
	startDay := FormatUTCDay(monthStart)
	endDay := FormatUTCDay(monthEnd)

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	if scopeKind == "pool" {
		hasTable, err := hasTelemetryTable(ctx, tx, "usage_pool_daily")
		if err != nil || !hasTable {
			return 0, 0, err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
			FROM usage_pool_daily
			WHERE utc_day >= ?1 AND utc_day < ?2 AND dim_key = ?3 AND traffic_class = 'proxied'
		`, startDay, endDay, scopeName).Scan(&uploadBytes, &downloadBytes)
		return uploadBytes, downloadBytes, err
	}
	dim := scopeKind
	if dim == "sub" {
		dim = "subscription"
	}
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
		FROM usage_daily
		WHERE utc_day >= ?1 AND utc_day < ?2 AND dimension = ?3 AND dim_key = ?4 AND traffic_class = 'proxied'
	`, startDay, endDay, dim, scopeName).Scan(&uploadBytes, &downloadBytes)
	return uploadBytes, downloadBytes, err
}
