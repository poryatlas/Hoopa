package meter

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// QuotaBaselineResult identifies the installed or previously ingested baseline.
type QuotaBaselineResult struct {
	SnapshotRowID      int64
	BillingCycleID     int64
	InferredCycleReset bool
	Installed          bool
}

// InstallQuotaBaselineTx installs a valid provider baseline and replays the
// retained detail in the caller's journal ingestion transaction.
func InstallQuotaBaselineTx(ctx context.Context, tx *sql.Tx, obs sub.ObservationEntry) (QuotaBaselineResult, error) {
	info := obs.Userinfo
	if info == nil || obs.Status == "refresh_failed" {
		return QuotaBaselineResult{}, nil
	}
	providerUsed, err := AddInt64Checked(info.Upload, info.Download)
	if err != nil {
		return QuotaBaselineResult{}, nil
	}
	if obs.FetchedAt == nil || obs.FetchedAt.IsZero() {
		return QuotaBaselineResult{}, errors.New("quota baseline requires a fetch timestamp")
	}
	cut := FormatTimestamp(*obs.FetchedAt)

	result := QuotaBaselineResult{BillingCycleID: 1}
	var prevUpload, prevDownload int64
	err = tx.QueryRowContext(ctx, `
		SELECT q.billing_cycle_id, q.provider_upload, q.provider_download
		FROM quota_accumulators AS a
		JOIN quota_snapshots AS q ON q.snapshot_row_id = a.active_snapshot_row_id
		WHERE a.registration_id = ?
	`, obs.RegistrationID).Scan(&result.BillingCycleID, &prevUpload, &prevDownload)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return QuotaBaselineResult{}, err
	case uint64(providerUsed) < uint64(prevUpload)+uint64(prevDownload):
		result.BillingCycleID, err = AddInt64Checked(result.BillingCycleID, 1)
		if err != nil {
			return QuotaBaselineResult{}, err
		}
		result.InferredCycleReset = true
	}

	err = tx.QueryRowContext(ctx, `
		INSERT INTO quota_snapshots (
			registration_id, subscription_name, attempt_seq, fetched_at, billing_cycle_id,
			inferred_cycle_reset, provider_upload, provider_download, provider_total, provider_expire
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (registration_id, attempt_seq) DO NOTHING
		RETURNING snapshot_row_id
	`, obs.RegistrationID, obs.SubscriptionName, obs.AttemptSeq, cut, result.BillingCycleID,
		boolToInt(result.InferredCycleReset), info.Upload, info.Download, info.Total,
		FormatTimestampPtr(info.Expire)).Scan(&result.SnapshotRowID)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
			SELECT snapshot_row_id, billing_cycle_id, inferred_cycle_reset
			FROM quota_snapshots WHERE registration_id = ? AND attempt_seq = ?
		`, obs.RegistrationID, obs.AttemptSeq).
			Scan(&result.SnapshotRowID, &result.BillingCycleID, &result.InferredCycleReset)
		return result, err
	}
	if err != nil {
		return QuotaBaselineResult{}, err
	}

	local, incomplete, lastLocal, err := replayQuotaTicks(ctx, tx, obs.RegistrationID, cut)
	if err != nil {
		return QuotaBaselineResult{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO quota_accumulators (
			registration_id, active_snapshot_row_id, billing_cycle_id, local_proxied_upload,
			local_proxied_download, incomplete_coverage, last_local_observed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (registration_id) DO UPDATE SET
			active_snapshot_row_id = excluded.active_snapshot_row_id,
			billing_cycle_id = excluded.billing_cycle_id,
			local_proxied_upload = excluded.local_proxied_upload,
			local_proxied_download = excluded.local_proxied_download,
			incomplete_coverage = excluded.incomplete_coverage,
			last_local_observed_at = MAX(last_local_observed_at, excluded.last_local_observed_at)
	`, obs.RegistrationID, result.SnapshotRowID, result.BillingCycleID,
		local.upload, local.download, boolToInt(incomplete), lastLocal)
	if err != nil {
		return QuotaBaselineResult{}, err
	}
	result.Installed = true
	return result, nil
}

func replayQuotaTicks(ctx context.Context, tx *sql.Tx, registration, cut string) (usageCounts, bool, string, error) {
	var local usageCounts
	var incomplete bool
	var lastLocal string
	if err := tx.QueryRowContext(ctx, `
		SELECT (?1 != '' AND (metering_started_at IS NULL OR ?1 < metering_started_at))
			OR (detail_coverage_floor IS NOT NULL AND ?1 < detail_coverage_floor)
			OR EXISTS (SELECT 1 FROM telemetry_gaps WHERE end_at >= ?1)
			OR (?1 != '' AND COALESCE((
				SELECT provenance_known = 0 FROM publication_provenance
				ORDER BY publication_seq DESC LIMIT 1
			), 0)),
			COALESCE((SELECT MAX(end_at) FROM telemetry_gaps WHERE end_at >= ?1), '')
		FROM snapshot_meta WHERE id = 1
	`, cut).Scan(&incomplete, &lastLocal); err != nil {
		return local, false, "", err
	}

	// An empty cut replays all retained lifetime evidence. With a baseline,
	// ticks with observed_at < cut are strictly before it.
	rows, err := tx.QueryContext(ctx, `
		SELECT started_at, observed_at, registration_id, proxied_upload, proxied_download,
			core_unattributed_upload > 0 OR core_unattributed_download > 0 OR sampling_ambiguous = 1 OR provenance_unknown = 1
		FROM meter_ticks WHERE observed_at >= ?
	`, cut)
	if err != nil {
		return local, false, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var started, observed, id string
		var counts usageCounts
		var tainted bool
		if err := rows.Scan(&started, &observed, &id, &counts.upload, &counts.download, &tainted); err != nil {
			return local, false, "", err
		}
		if tainted {
			incomplete = true
			lastLocal = max(lastLocal, observed)
		}
		if id != registration || (counts.upload == 0 && counts.download == 0) {
			continue
		}
		lastLocal = max(lastLocal, observed)
		if started > cut {
			local, err = local.add(counts)
			if err != nil {
				return local, false, "", err
			}
		} else {
			incomplete = true
		}
	}
	return local, incomplete, lastLocal, rows.Err()
}

func (s *JournalImportSummary) initializeLifetimeQuota(ctx context.Context, tx *sql.Tx, registration string, firstRegistration bool) error {
	var initialized bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM quota_accumulators
			WHERE registration_id = ? AND (active_snapshot_row_id IS NOT NULL OR NOT ?))
	`, registration, firstRegistration).Scan(&initialized); err != nil || initialized {
		return err
	}
	local, incomplete, lastLocal, err := replayQuotaTicks(ctx, tx, registration, "")
	if err != nil {
		return err
	}
	// An accumulator may already contain local bytes recorded before the
	// declaration was ingested, including bytes whose detail has been pruned.
	return s.write(ctx, tx, `
		INSERT INTO quota_accumulators (registration_id, local_proxied_upload,
			local_proxied_download, incomplete_coverage, last_local_observed_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (registration_id) DO UPDATE SET
			local_proxied_upload = MAX(local_proxied_upload, excluded.local_proxied_upload),
			local_proxied_download = MAX(local_proxied_download, excluded.local_proxied_download),
			incomplete_coverage = MAX(incomplete_coverage, excluded.incomplete_coverage),
			last_local_observed_at = MAX(last_local_observed_at, excluded.last_local_observed_at)
	`, registration, local.upload, local.download, boolToInt(incomplete), lastLocal)
}

// ErrQuotaSubscriptionNotFound reports a filter that matches no active registration.
var ErrQuotaSubscriptionNotFound = errors.New("subscription not found")

type QuotaQueryOptions struct {
	Subscription string
	Now          time.Time
	Source       string
	DaemonState  string
}

// QuotaResponse is the common live and offline quota data payload.
type QuotaResponse struct {
	Source           string              `json:"source"`
	DaemonState      string              `json:"daemon_state"`
	CommitSeq        *uint64             `json:"commit_seq"`
	HasObservations  bool                `json:"has_observations"`
	LatestObservedAt *string             `json:"latest_observed_at"`
	PublishedAt      *string             `json:"published_at"`
	Subscriptions    []QuotaSubscription `json:"subscriptions"`
}

type QuotaSubscription struct {
	Name                    string   `json:"name"`
	RegistrationID          string   `json:"registration_id"`
	QuotaStatus             string   `json:"quota_status"`
	ExpiryStatus            string   `json:"expiry_status"`
	HasProviderSnapshot     bool     `json:"has_provider_snapshot"`
	SnapshotFetchedAt       *string  `json:"snapshot_fetched_at"`
	SnapshotAgeSeconds      *int64   `json:"snapshot_age_seconds"`
	SnapshotStale           bool     `json:"snapshot_stale"`
	BillingCycleID          int64    `json:"billing_cycle_id"`
	InferredCycleReset      bool     `json:"inferred_cycle_reset"`
	ProviderUploadBytes     *int64   `json:"provider_upload_bytes"`
	ProviderDownloadBytes   *int64   `json:"provider_download_bytes"`
	ProviderUsedBytes       *int64   `json:"provider_used_bytes"`
	ProviderTotalBytes      *int64   `json:"provider_total_bytes"`
	ProviderExpireAt        *string  `json:"provider_expire_at"`
	ExpireInSeconds         *int64   `json:"expire_in_seconds"`
	RawLocalUploadBytes     int64    `json:"raw_local_upload_bytes"`
	RawLocalDownloadBytes   int64    `json:"raw_local_download_bytes"`
	RawLocalDeltaBytes      int64    `json:"raw_local_delta_bytes"`
	EstimatedUsedBytes      *uint64  `json:"estimated_used_bytes"`
	EstimatedRemainingBytes *int64   `json:"estimated_remaining_bytes"`
	EstimatedUsedPct        *float64 `json:"estimated_used_pct"`
	SharedMultiDevice       *bool    `json:"shared_multi_device"`
	LocalDeltaIsLowerBound  bool     `json:"local_delta_is_lower_bound"`
	MultiplierUnmodeled     bool     `json:"multiplier_unmodeled"`
	IncompleteCoverage      bool     `json:"incomplete_coverage"`
	UserinfoError           string   `json:"userinfo_error"`
}

// QueryQuotaEmpty projects an uninitialized home using the same wire schema.
func QueryQuotaEmpty(opts QuotaQueryOptions) QuotaResponse {
	if opts.Source == "" {
		opts.Source = "offline_snapshot"
	}
	if opts.DaemonState == "" {
		opts.DaemonState = "unknown"
		if opts.Source == "live_daemon" {
			opts.DaemonState = "running"
		}
	}
	return QuotaResponse{
		Source: opts.Source, DaemonState: opts.DaemonState, Subscriptions: []QuotaSubscription{},
	}
}

// QueryQuota projects quota data and monitoring settings from one SQLite snapshot.
func QueryQuota(ctx context.Context, db *sql.DB, opts QuotaQueryOptions) (QuotaResponse, error) {
	if opts.Subscription != "" {
		if err := sub.ValidateName(opts.Subscription); err != nil {
			return QuotaResponse{}, err
		}
	}
	result := QueryQuotaEmpty(opts)
	if db == nil {
		if opts.Subscription != "" {
			return QuotaResponse{}, ErrQuotaSubscriptionNotFound
		}
		return result, nil
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return QuotaResponse{}, err
	}
	defer tx.Rollback()
	var commitSeq uint64
	var latest, published sql.NullString
	tickUncertain, err := retainedQuotaTickUncertainty(ctx, tx)
	if err != nil {
		return QuotaResponse{}, err
	}
	localObservation, err := latestQuotaObservationSQL(ctx, tx, tickUncertain)
	if err != nil {
		return QuotaResponse{}, err
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT commit_seq, published_at,
			EXISTS (SELECT 1 FROM quota_snapshots) OR EXISTS (SELECT 1 FROM subscription_health_state)
				OR EXISTS (SELECT 1 FROM quota_accumulators WHERE local_proxied_upload > 0 OR local_proxied_download > 0),
			(SELECT MAX(observed_at) FROM (
				SELECT fetched_at AS observed_at FROM quota_snapshots
				UNION ALL SELECT last_attempt_at FROM subscription_health_state
				UNION ALL SELECT last_valid_at FROM subscription_health_state
				UNION ALL `+localObservation+`
			))
		FROM snapshot_meta WHERE id = 1
	`).Scan(&commitSeq, &published, &result.HasObservations, &latest); err != nil {
		return QuotaResponse{}, err
	}
	result.CommitSeq = &commitSeq
	if result.LatestObservedAt, err = wireNullableTimestamp(latest); err != nil {
		return QuotaResponse{}, err
	}
	if result.Source == "offline_snapshot" {
		if result.PublishedAt, err = wireNullableTimestamp(published); err != nil {
			return QuotaResponse{}, err
		}
	}
	cfg := store.Config{}
	enabled, refresh := cfg.EffectiveMetering().Enabled, cfg.EffectiveHealth().Refresh
	err = tx.QueryRowContext(ctx, `
		SELECT metering_enabled, scheduled_refresh_enabled, refresh_interval_sec,
			quota_warning_pct, quota_critical_pct, expiry_warning_days, expiry_critical_days
		FROM monitoring_config_snapshot WHERE id = 1
	`).Scan(&enabled, &refresh.Enabled, &refresh.IntervalSec, &refresh.QuotaWarningPct,
		&refresh.QuotaCriticalPct, &refresh.ExpiryWarningDays, &refresh.ExpiryCriticalDays)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return QuotaResponse{}, err
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT h.subscription_name, h.registration_id, h.shared_multi_device, h.last_status, h.userinfo_error,
			COALESCE(qa.local_proxied_upload, 0), COALESCE(qa.local_proxied_download, 0),
			`+projectedQuotaCoverage(tickUncertain)+`, COALESCE(q.billing_cycle_id, 0),
			COALESCE(q.inferred_cycle_reset, 0), q.provider_upload, q.provider_download,
			q.provider_total, q.provider_expire, q.fetched_at
		FROM subscription_health_state AS h
		LEFT JOIN quota_accumulators AS qa USING (registration_id)
		LEFT JOIN quota_snapshots AS q ON q.snapshot_row_id = qa.active_snapshot_row_id
		WHERE h.active = 1 AND (? = '' OR h.subscription_name = ?)
		ORDER BY h.subscription_name, h.registration_id
	`, opts.Subscription, opts.Subscription)
	if err != nil {
		return QuotaResponse{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var item QuotaSubscription
		var status string
		var expire, fetched sql.NullString
		if err := rows.Scan(&item.Name, &item.RegistrationID, &item.SharedMultiDevice, &status,
			&item.UserinfoError, &item.RawLocalUploadBytes, &item.RawLocalDownloadBytes,
			&item.IncompleteCoverage, &item.BillingCycleID, &item.InferredCycleReset,
			&item.ProviderUploadBytes, &item.ProviderDownloadBytes, &item.ProviderTotalBytes,
			&expire, &fetched); err != nil {
			return QuotaResponse{}, err
		}
		item.IncompleteCoverage = item.IncompleteCoverage || !enabled
		if err := item.project(opts.Now, refresh, status, fetched, expire); err != nil {
			return QuotaResponse{}, fmt.Errorf("project quota for %q: %w", item.Name, err)
		}
		result.Subscriptions = append(result.Subscriptions, item)
	}
	if err := rows.Err(); err != nil {
		return QuotaResponse{}, err
	}
	if opts.Subscription != "" && len(result.Subscriptions) == 0 {
		return QuotaResponse{}, ErrQuotaSubscriptionNotFound
	}
	return result, tx.Commit()
}

func (item *QuotaSubscription) project(now time.Time, cfg store.EffectiveHealthRefreshConfig, refreshStatus string, fetched, expire sql.NullString) error {
	item.MultiplierUnmodeled = true
	var err error
	item.RawLocalDeltaBytes, err = AddInt64Checked(item.RawLocalUploadBytes, item.RawLocalDownloadBytes)
	if err != nil {
		return err
	}
	input := health.PlanQuotaInput{
		ProviderTotalBytes: item.ProviderTotalBytes,
		SharedMultiDevice:  item.SharedMultiDevice,
	}
	if fetched.Valid {
		item.HasProviderSnapshot = true
		fetchedAt, err := ParseTimestamp(fetched.String)
		if err != nil {
			return err
		}
		fetchedWire := FormatWireTimestamp(fetchedAt)
		item.SnapshotFetchedAt = &fetchedWire
		input.SnapshotFetchedAt = &fetchedAt
		staleSeconds := 86400
		if cfg.Enabled {
			staleSeconds = max(2*cfg.IntervalSec, 7200)
		}
		item.SnapshotStale = refreshStatus == "refresh_failed" || now.After(fetchedAt.Add(time.Duration(staleSeconds)*time.Second))

		providerUsed, err := AddInt64Checked(*item.ProviderUploadBytes, *item.ProviderDownloadBytes)
		if err != nil {
			return err
		}
		used := uint64(providerUsed) + uint64(item.RawLocalDeltaBytes)
		item.ProviderUsedBytes, item.EstimatedUsedBytes = &providerUsed, &used
		input.EstimatedUsedBytes = used
		if expire.Valid {
			expiresAt, err := ParseTimestamp(expire.String)
			if err != nil {
				return err
			}
			expiryWire := FormatWireTimestamp(expiresAt)
			item.ProviderExpireAt = &expiryWire
			input.ProviderExpireAt = &expiresAt
		}
	}

	signal := health.ProjectPlanQuota(input, now, cfg)
	item.QuotaStatus, item.ExpiryStatus = string(signal.State), string(signal.ExpiryState)
	item.EstimatedRemainingBytes, item.EstimatedUsedPct = signal.EstimatedRemainingBytes, signal.EstimatedUsedPct
	item.SnapshotAgeSeconds, item.ExpireInSeconds = signal.SnapshotAgeSeconds, signal.ExpireInSeconds
	item.LocalDeltaIsLowerBound = signal.LocalDeltaIsLowerBound
	return nil
}
