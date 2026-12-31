package meter

import (
	"context"
	"database/sql"
)

const TelemetrySchemaVersion = 2

// liveSchemaDDL creates the current telemetry schema. Only incidents and
// events support Ring scopes. Outage state remains limited to proxy health.
const liveSchemaDDL = `
CREATE TABLE IF NOT EXISTS snapshot_meta (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	schema_version INTEGER NOT NULL,
	commit_seq INTEGER NOT NULL,
	has_observations INTEGER NOT NULL CHECK (has_observations IN (0, 1)),
	latest_observed_at TEXT,
	published_at TEXT,
	metering_started_at TEXT,
	metering_last_observed_at TEXT,
	detail_coverage_floor TEXT,
	retention_daily_floor TEXT
);

CREATE TABLE IF NOT EXISTS monitoring_config_snapshot (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	metering_enabled INTEGER NOT NULL CHECK (metering_enabled IN (0, 1)),
	scheduled_refresh_enabled INTEGER NOT NULL CHECK (scheduled_refresh_enabled IN (0, 1)),
	refresh_interval_sec INTEGER NOT NULL,
	outage_detection_enabled INTEGER NOT NULL CHECK (outage_detection_enabled IN (0, 1)),
	quota_warning_pct INTEGER NOT NULL,
	quota_critical_pct INTEGER NOT NULL,
	expiry_warning_days INTEGER NOT NULL,
	expiry_critical_days INTEGER NOT NULL,
	last_outage_round_at TEXT,
	last_direct_connectivity TEXT NOT NULL DEFAULT 'unknown',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS route_inventory_snapshot (
	route_name TEXT PRIMARY KEY,
	route_type TEXT NOT NULL CHECK (route_type IN ('external', 'rule-routed', 'pinned')),
	status TEXT NOT NULL,
	reason TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pool_inventory_snapshot (
	pool_name TEXT PRIMARY KEY,
	pool_kind TEXT NOT NULL CHECK (pool_kind IN ('leaf', 'composite')),
	status TEXT NOT NULL,
	reason TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription_health_state (
	registration_id TEXT PRIMARY KEY,
	subscription_name TEXT NOT NULL,
	active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
	source_type TEXT NOT NULL,
	shared_multi_device INTEGER CHECK (shared_multi_device IS NULL OR shared_multi_device IN (0, 1)),
	declaration_updated_at TEXT NOT NULL DEFAULT '',
	declaration_capture_seq INTEGER NOT NULL DEFAULT 0,
	has_valid_cache INTEGER NOT NULL CHECK (has_valid_cache IN (0, 1)),
	last_valid_at TEXT,
	last_valid_sha256 TEXT NOT NULL DEFAULT '',
	node_count INTEGER NOT NULL DEFAULT 0,
	last_attempt_at TEXT,
	last_status TEXT NOT NULL CHECK (last_status IN ('ok', 'refresh_failed', 'never_fetched')),
	last_error TEXT NOT NULL DEFAULT '',
	userinfo_error TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metering_segments (
	segment_id INTEGER PRIMARY KEY AUTOINCREMENT,
	boot_id TEXT NOT NULL,
	pid INTEGER NOT NULL,
	starttime INTEGER NOT NULL,
	core_started_at TEXT NOT NULL,
	started_at TEXT NOT NULL,
	last_sample_at TEXT NOT NULL,
	ended_at TEXT,
	checkpoint_seq INTEGER NOT NULL,
	last_upload_total INTEGER NOT NULL,
	last_download_total INTEGER NOT NULL,
	upload_hwm INTEGER NOT NULL,
	download_hwm INTEGER NOT NULL,
	upload_continuous INTEGER NOT NULL CHECK (upload_continuous IN (0, 1)),
	download_continuous INTEGER NOT NULL CHECK (download_continuous IN (0, 1)),
	open_upload_gap_id INTEGER REFERENCES telemetry_gaps(gap_id),
	open_download_gap_id INTEGER REFERENCES telemetry_gaps(gap_id),
	end_reason TEXT NOT NULL DEFAULT '' CHECK (end_reason IN ('', 'core_restarted', 'core_stopped', 'core_replaced')),
	unseen_tail_unknown INTEGER NOT NULL DEFAULT 0 CHECK (unseen_tail_unknown IN (0, 1)),
	last_committed_pub_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS conn_checkpoints (
	segment_id INTEGER NOT NULL REFERENCES metering_segments(segment_id) ON DELETE CASCADE,
	conn_id TEXT NOT NULL,
	conn_start TEXT NOT NULL,
	last_upload INTEGER NOT NULL,
	last_download INTEGER NOT NULL,
	route_name TEXT NOT NULL,
	subscription_name TEXT NOT NULL,
	registration_id TEXT NOT NULL,
	process_name TEXT NOT NULL,
	domain TEXT NOT NULL,
	node_name TEXT NOT NULL,
	pool_name TEXT NOT NULL DEFAULT '',
	traffic_class TEXT NOT NULL CHECK (traffic_class IN ('proxied', 'direct', 'unattributed')),
	PRIMARY KEY (segment_id, conn_id, conn_start)
);

CREATE TABLE IF NOT EXISTS telemetry_gaps (
	gap_id INTEGER PRIMARY KEY AUTOINCREMENT,
	segment_id INTEGER NOT NULL REFERENCES metering_segments(segment_id),
	start_at TEXT NOT NULL,
	end_at TEXT NOT NULL,
	reason TEXT NOT NULL CHECK (reason IN ('daemon_downtime', 'controller_unreachable', 'core_pre_adoption', 'core_replaced_tail', 'counter_regressed', 'clock_step')),
	continuous_upload INTEGER NOT NULL CHECK (continuous_upload IN (0, 1)),
	continuous_download INTEGER NOT NULL CHECK (continuous_download IN (0, 1)),
	start_upload_total INTEGER,
	end_upload_total INTEGER,
	gap_upload_bytes INTEGER,
	start_download_total INTEGER,
	end_download_total INTEGER,
	gap_download_bytes INTEGER,
	CHECK (start_at <= end_at)
);
CREATE TRIGGER IF NOT EXISTS telemetry_gaps_interval_insert BEFORE INSERT ON telemetry_gaps
WHEN NEW.start_at > NEW.end_at BEGIN
	SELECT RAISE(ABORT, 'reversed telemetry gap interval');
END;
CREATE TRIGGER IF NOT EXISTS telemetry_gaps_interval_update BEFORE UPDATE ON telemetry_gaps
WHEN NEW.start_at > NEW.end_at BEGIN
	SELECT RAISE(ABORT, 'reversed telemetry gap interval');
END;
CREATE INDEX IF NOT EXISTS idx_telemetry_gaps_interval ON telemetry_gaps(start_at, end_at);

CREATE TABLE IF NOT EXISTS meter_ticks (
	tick_id INTEGER PRIMARY KEY AUTOINCREMENT,
	segment_id INTEGER NOT NULL REFERENCES metering_segments(segment_id),
	started_at TEXT NOT NULL,
	observed_at TEXT NOT NULL,
	registration_id TEXT NOT NULL,
	proxied_upload INTEGER NOT NULL DEFAULT 0,
	proxied_download INTEGER NOT NULL DEFAULT 0,
	core_unattributed_upload INTEGER NOT NULL DEFAULT 0,
	core_unattributed_download INTEGER NOT NULL DEFAULT 0,
	sampling_ambiguous INTEGER NOT NULL DEFAULT 0 CHECK (sampling_ambiguous IN (0, 1)),
	provenance_unknown INTEGER NOT NULL DEFAULT 0 CHECK (provenance_unknown IN (0, 1)),
	CHECK (started_at <= observed_at)
);
CREATE TRIGGER IF NOT EXISTS meter_ticks_interval_insert BEFORE INSERT ON meter_ticks
WHEN NEW.started_at > NEW.observed_at BEGIN
	SELECT RAISE(ABORT, 'reversed meter tick interval');
END;
CREATE TRIGGER IF NOT EXISTS meter_ticks_interval_update BEFORE UPDATE ON meter_ticks
WHEN NEW.started_at > NEW.observed_at BEGIN
	SELECT RAISE(ABORT, 'reversed meter tick interval');
END;
CREATE INDEX IF NOT EXISTS idx_meter_ticks_reg_interval ON meter_ticks(registration_id, started_at, observed_at);
CREATE INDEX IF NOT EXISTS idx_meter_ticks_observed ON meter_ticks(observed_at);

CREATE TABLE IF NOT EXISTS usage_hourly (
	bucket_hour TEXT NOT NULL,
	dimension TEXT NOT NULL CHECK (dimension IN ('total', 'route', 'subscription', 'process', 'domain', 'node')),
	dim_key TEXT NOT NULL,
	traffic_class TEXT NOT NULL CHECK (traffic_class IN ('proxied', 'direct', 'unattributed', 'overflow')),
	registration_id TEXT NOT NULL,
	upload_bytes INTEGER NOT NULL,
	download_bytes INTEGER NOT NULL,
	conn_count INTEGER NOT NULL DEFAULT 0,
	sampling_ambiguous INTEGER NOT NULL DEFAULT 0 CHECK (sampling_ambiguous IN (0, 1)),
	PRIMARY KEY (bucket_hour, dimension, dim_key, traffic_class, registration_id)
);

CREATE TABLE IF NOT EXISTS usage_daily (
	utc_day TEXT NOT NULL,
	dimension TEXT NOT NULL CHECK (dimension IN ('total', 'route', 'subscription', 'process', 'domain', 'node')),
	dim_key TEXT NOT NULL,
	traffic_class TEXT NOT NULL CHECK (traffic_class IN ('proxied', 'direct', 'unattributed', 'overflow')),
	registration_id TEXT NOT NULL,
	upload_bytes INTEGER NOT NULL,
	download_bytes INTEGER NOT NULL,
	conn_count INTEGER NOT NULL DEFAULT 0,
	sampling_ambiguous INTEGER NOT NULL DEFAULT 0 CHECK (sampling_ambiguous IN (0, 1)),
	overflow_truncated INTEGER NOT NULL DEFAULT 0 CHECK (overflow_truncated IN (0, 1)),
	PRIMARY KEY (utc_day, dimension, dim_key, traffic_class, registration_id)
);

CREATE TABLE IF NOT EXISTS usage_pool_hourly (
	bucket_hour TEXT NOT NULL,
	dim_key TEXT NOT NULL,
	traffic_class TEXT NOT NULL CHECK (traffic_class IN ('proxied', 'direct', 'unattributed', 'overflow')),
	registration_id TEXT NOT NULL,
	upload_bytes INTEGER NOT NULL,
	download_bytes INTEGER NOT NULL,
	conn_count INTEGER NOT NULL DEFAULT 0,
	sampling_ambiguous INTEGER NOT NULL DEFAULT 0 CHECK (sampling_ambiguous IN (0, 1)),
	PRIMARY KEY (bucket_hour, dim_key, traffic_class, registration_id)
);

CREATE TABLE IF NOT EXISTS usage_pool_daily (
	utc_day TEXT NOT NULL,
	dim_key TEXT NOT NULL,
	traffic_class TEXT NOT NULL CHECK (traffic_class IN ('proxied', 'direct', 'unattributed', 'overflow')),
	registration_id TEXT NOT NULL,
	upload_bytes INTEGER NOT NULL,
	download_bytes INTEGER NOT NULL,
	conn_count INTEGER NOT NULL DEFAULT 0,
	sampling_ambiguous INTEGER NOT NULL DEFAULT 0 CHECK (sampling_ambiguous IN (0, 1)),
	overflow_truncated INTEGER NOT NULL DEFAULT 0 CHECK (overflow_truncated IN (0, 1)),
	PRIMARY KEY (utc_day, dim_key, traffic_class, registration_id)
);

CREATE TABLE IF NOT EXISTS publication_provenance (
	publication_seq INTEGER PRIMARY KEY AUTOINCREMENT,
	tx_id TEXT NOT NULL UNIQUE,
	generation INTEGER NOT NULL,
	snapshot_id TEXT NOT NULL,
	provenance_id TEXT NOT NULL,
	published_at TEXT NOT NULL,
	provenance_known INTEGER NOT NULL CHECK (provenance_known IN (0, 1)),
	subscriptions_json TEXT NOT NULL,
	routes_json TEXT NOT NULL,
	pools_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS quota_ingest_cursors (
	registration_id TEXT PRIMARY KEY,
	subscription_name TEXT NOT NULL,
	retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
	last_ingested_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS quota_snapshots (
	snapshot_row_id INTEGER PRIMARY KEY AUTOINCREMENT,
	registration_id TEXT NOT NULL,
	subscription_name TEXT NOT NULL,
	attempt_seq INTEGER NOT NULL,
	fetched_at TEXT NOT NULL,
	billing_cycle_id INTEGER NOT NULL,
	inferred_cycle_reset INTEGER NOT NULL DEFAULT 0 CHECK (inferred_cycle_reset IN (0, 1)),
	provider_upload INTEGER NOT NULL,
	provider_download INTEGER NOT NULL,
	provider_total INTEGER,
	provider_expire TEXT,
	UNIQUE (registration_id, attempt_seq)
);

CREATE TABLE IF NOT EXISTS quota_accumulators (
	registration_id TEXT PRIMARY KEY,
	active_snapshot_row_id INTEGER REFERENCES quota_snapshots(snapshot_row_id),
	billing_cycle_id INTEGER NOT NULL DEFAULT 0,
	local_proxied_upload INTEGER NOT NULL DEFAULT 0,
	local_proxied_download INTEGER NOT NULL DEFAULT 0,
	incomplete_coverage INTEGER NOT NULL DEFAULT 0 CHECK (incomplete_coverage IN (0, 1)),
	last_local_observed_at TEXT NOT NULL DEFAULT '',
	last_evaluated_quota_state TEXT NOT NULL DEFAULT 'unknown',
	last_evaluated_expiry_state TEXT NOT NULL DEFAULT 'unknown',
	opened_expiry_at INTEGER
);

CREATE TABLE IF NOT EXISTS outage_rounds (
	round_id INTEGER PRIMARY KEY AUTOINCREMENT,
	trigger_kind TEXT NOT NULL CHECK (trigger_kind IN ('scheduled', 'followup', 'manual', 'startup_reset')),
	started_at TEXT NOT NULL,
	completed_at TEXT,
	epoch_key TEXT NOT NULL,
	qualifying_targets_json TEXT NOT NULL,
	execution_status TEXT NOT NULL CHECK (execution_status IN ('completed', 'skipped_capacity', 'interrupted', 'epoch_changed')),
	direct_check_outcome TEXT NOT NULL CHECK (direct_check_outcome IN ('ok', 'local_network_loss', 'insufficient_targets', 'not_run')),
	outcome TEXT NOT NULL CHECK (outcome IN ('completed', 'local_network_loss', 'insufficient_targets', 'skipped_capacity', 'interrupted', 'epoch_changed'))
);

CREATE TABLE IF NOT EXISTS outage_state (
	scope_kind TEXT NOT NULL CHECK (scope_kind IN ('route', 'subscription', 'pool')),
	scope_name TEXT NOT NULL,
	availability_state TEXT NOT NULL CHECK (availability_state IN ('healthy', 'degraded', 'outage', 'indeterminate', 'unknown', 'ineligible')),
	reason TEXT NOT NULL DEFAULT '',
	epoch_key TEXT NOT NULL DEFAULT '',
	candidate_digest TEXT NOT NULL DEFAULT '',
	current_candidate_digest TEXT NOT NULL DEFAULT '',
	consecutive_fail_rounds INTEGER NOT NULL DEFAULT 0,
	first_fail_round_at TEXT,
	last_fail_round_at TEXT,
	last_round_id INTEGER REFERENCES outage_rounds(round_id),
	last_probe_at TEXT,
	last_probed_state TEXT NOT NULL DEFAULT '',
	last_probed_reason TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (scope_kind, scope_name)
);

CREATE TABLE IF NOT EXISTS incidents (
	occurrence_id TEXT PRIMARY KEY,
	incident_key TEXT NOT NULL,
	event_type TEXT NOT NULL,
	severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
	scope_kind TEXT NOT NULL CHECK (scope_kind IN ('route', 'subscription', 'pool', 'core', 'gate', 'ring', 'ring_peer')),
	scope_name TEXT NOT NULL,
	affected_routes_json TEXT NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('open', 'resolved', 'superseded', 'completed')),
	superseded_by_occurrence_id TEXT,
	occurrence_count INTEGER NOT NULL DEFAULT 1,
	last_source_key TEXT NOT NULL,
	first_seen_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	resolved_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_open ON incidents(incident_key) WHERE state = 'open';

CREATE TABLE IF NOT EXISTS incident_observations (
	incident_key TEXT NOT NULL,
	source_key TEXT NOT NULL,
	occurrence_id TEXT NOT NULL REFERENCES incidents(occurrence_id) ON DELETE CASCADE,
	observed_at TEXT NOT NULL,
	PRIMARY KEY (incident_key, source_key)
);

CREATE TABLE IF NOT EXISTS events (
	event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT NOT NULL UNIQUE,
	source_key TEXT NOT NULL UNIQUE,
	occurrence_id TEXT REFERENCES incidents(occurrence_id),
	transition TEXT NOT NULL CHECK (transition IN ('opened', 'escalated', 'recovered', 'superseded', 'completed', 'test')),
	event_type TEXT NOT NULL,
	severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
	scope_kind TEXT NOT NULL CHECK (scope_kind IN ('route', 'subscription', 'pool', 'core', 'gate', 'ring', 'ring_peer')),
	scope_name TEXT NOT NULL,
	summary TEXT NOT NULL,
	context_json TEXT NOT NULL,
	diagnostic_command TEXT NOT NULL,
	doctor_command TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_occ_transition ON events(occurrence_id, transition) WHERE occurrence_id IS NOT NULL AND transition IN ('opened', 'recovered', 'superseded');

CREATE TABLE IF NOT EXISTS channel_deliveries (
	delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT NOT NULL REFERENCES events(event_id),
	channel_instance_id TEXT NOT NULL,
	channel_name TEXT NOT NULL,
	channel_type TEXT NOT NULL,
	predecessor_delivery_id INTEGER REFERENCES channel_deliveries(delivery_id),
	frozen_target_json TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('pending', 'in_flight', 'confirmed', 'failed', 'dropped', 'unconfirmed')),
	claim_token TEXT NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL,
	ambiguity_flag INTEGER NOT NULL DEFAULT 0 CHECK (ambiguity_flag IN (0, 1)),
	next_attempt_at TEXT,
	lease_until TEXT,
	completed_at TEXT,
	last_http_status INTEGER,
	last_error TEXT NOT NULL DEFAULT '',
	UNIQUE (event_id, channel_instance_id)
);
CREATE INDEX IF NOT EXISTS idx_channel_deliveries_status ON channel_deliveries(channel_instance_id, status, next_attempt_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_deliveries_channel_in_flight ON channel_deliveries(channel_instance_id) WHERE status = 'in_flight';
`

// These additive columns keep the v1 format readable across upgrades.
var telemetryColumns = [...]struct{ table, name, definition, backfill string }{
	// Legacy ticks carry no publication sequence to establish their provenance.
	{"meter_ticks", "provenance_unknown", "INTEGER NOT NULL DEFAULT 0 CHECK (provenance_unknown IN (0, 1))",
		`UPDATE meter_ticks SET provenance_unknown = 1 WHERE provenance_unknown = 0`},
	{"quota_accumulators", "last_local_observed_at", "TEXT NOT NULL DEFAULT ''", ""},
	{"quota_accumulators", "opened_expiry_at", "INTEGER", ""},
	{"subscription_health_state", "declaration_updated_at", "TEXT NOT NULL DEFAULT ''", ""},
	{"subscription_health_state", "declaration_capture_seq", "INTEGER NOT NULL DEFAULT 0", ""},
	{"metering_segments", "ended_at", "TEXT", ""},
	{"metering_segments", "last_committed_pub_seq", "INTEGER NOT NULL DEFAULT 0", ""},
	{"outage_state", "candidate_digest", "TEXT NOT NULL DEFAULT ''", ""},
	{"outage_state", "current_candidate_digest", "TEXT NOT NULL DEFAULT ''", ""},
	{"outage_state", "last_probed_state", "TEXT NOT NULL DEFAULT ''", `
		UPDATE outage_state SET last_probed_state = availability_state
		WHERE last_probe_at IS NOT NULL AND availability_state IN ('healthy', 'outage', 'indeterminate')`},
	{"outage_state", "last_probed_reason", "TEXT NOT NULL DEFAULT ''", `
		UPDATE outage_state SET last_probed_reason = reason
		WHERE last_probe_at IS NOT NULL AND availability_state IN ('healthy', 'outage', 'indeterminate')`},
	{"usage_hourly", "conn_count", "INTEGER NOT NULL DEFAULT 0", ""},
	{"usage_daily", "conn_count", "INTEGER NOT NULL DEFAULT 0", ""},
	{"conn_checkpoints", "pool_name", "TEXT NOT NULL DEFAULT ''", ""},
	{"publication_provenance", "pools_json", "TEXT NOT NULL DEFAULT '[]'", ""},
}

const repairOpenedExpiry = `
	WITH retained_baselines AS MATERIALIZED (
		SELECT qa.registration_id, (
			SELECT MAX(unixepoch(qs.provider_expire)) FROM quota_snapshots AS qs
			WHERE qs.registration_id = qa.registration_id AND qs.provider_expire IS NOT NULL
				AND (qa.active_snapshot_row_id IS NULL OR qs.snapshot_row_id <= qa.active_snapshot_row_id)
		) AS expire_at
		FROM quota_accumulators AS qa
		WHERE qa.last_evaluated_expiry_state IN ('warning', 'critical', 'expired')
	)
	UPDATE quota_accumulators AS qa SET opened_expiry_at = baseline.expire_at
	FROM retained_baselines AS baseline
	WHERE qa.registration_id = baseline.registration_id AND baseline.expire_at IS NOT NULL
		AND (qa.opened_expiry_at IS NULL OR qa.opened_expiry_at < baseline.expire_at)`

const (
	// Match the eligibility for core-wide uncertainty in markQuotaCoverageTx.
	quotaRegistrationActive = `NOT EXISTS (
		SELECT 1 FROM subscription_health_state AS h WHERE h.registration_id = qa.registration_id AND h.active = 0
	) AND NOT EXISTS (
		SELECT 1 FROM quota_ingest_cursors AS c WHERE c.registration_id = qa.registration_id AND c.retired = 1
	)`
	quotaTickAtOrAfterBaseline = `
		FROM meter_ticks AS t
		LEFT JOIN quota_snapshots AS qs ON qs.snapshot_row_id = qa.active_snapshot_row_id
		WHERE (qs.fetched_at IS NULL OR t.observed_at >= qs.fetched_at)`
	quotaTickUncertainPrefix = `(` + quotaRegistrationActive + ` AND (
		t.core_unattributed_upload > 0 OR t.core_unattributed_download > 0 OR t.sampling_ambiguous = 1`
	quotaTickUncertain  = quotaTickUncertainPrefix + ` OR t.provenance_unknown = 1))`
	quotaTickAttributed = `(t.registration_id = qa.registration_id AND (t.proxied_upload > 0 OR t.proxied_download > 0))`
	quotaGapUncertain   = `
		FROM telemetry_gaps AS g
		LEFT JOIN quota_snapshots AS qs ON qs.snapshot_row_id = qa.active_snapshot_row_id
		WHERE (qs.fetched_at IS NULL OR g.end_at >= qs.fetched_at) AND ` + quotaRegistrationActive
	storedQuotaCoverage = `COALESCE(qa.incomplete_coverage, 0)`
)

func retainedQuotaCoverage(tickUncertain string) string {
	return `(
			EXISTS (SELECT 1 ` + quotaGapUncertain + `)
			OR EXISTS (
				SELECT 1 ` + quotaTickAtOrAfterBaseline + `
				AND (` + tickUncertain + ` OR (` + quotaTickAttributed + ` AND t.started_at <= qs.fetched_at))
			)
		)`
}

var repairQuotaCoverage = `
	UPDATE quota_accumulators AS qa SET incomplete_coverage = 1
	WHERE incomplete_coverage = 0 AND ` + retainedQuotaCoverage(quotaTickUncertain)

func projectedQuotaCoverage(tickUncertain string) string {
	return `(` + storedQuotaCoverage + ` OR (qa.registration_id IS NOT NULL AND ` + retainedQuotaCoverage(tickUncertain) + `))`
}

func latestRetainedQuotaObservation(tickUncertain string) string {
	return `MAX(
		COALESCE((SELECT MAX(g.end_at) ` + quotaGapUncertain + `), ''),
		COALESCE((
			SELECT MAX(t.observed_at) ` + quotaTickAtOrAfterBaseline + `
			AND (` + tickUncertain + ` OR ` + quotaTickAttributed + `)
		), '')
	)`
}

// Preserve observations whose evidence has already been pruned.
var repairQuotaObservedAt = `
	UPDATE quota_accumulators AS qa SET last_local_observed_at = ` + latestRetainedQuotaObservation(quotaTickUncertain) + `
	WHERE ` + latestRetainedQuotaObservation(quotaTickUncertain) + ` > last_local_observed_at`

// latestQuotaObservationSQL includes retained evidence even in images with a
// stale persisted timestamp. The persisted value covers already pruned detail.
func latestQuotaObservationSQL(ctx context.Context, tx *sql.Tx, tickUncertain string) (string, error) {
	hasLocalStamp, err := hasTelemetryColumn(ctx, tx, "quota_accumulators", "last_local_observed_at")
	if err != nil {
		return "", err
	}
	persisted := `SELECT NULL`
	if hasLocalStamp {
		persisted = `SELECT MAX(NULLIF(last_local_observed_at, '')) FROM quota_accumulators`
	}
	return persisted + `
		UNION ALL SELECT MAX(NULLIF(` + latestRetainedQuotaObservation(tickUncertain) + `, '')) FROM quota_accumulators AS qa`, nil
}

func retainedQuotaTickUncertainty(ctx context.Context, tx *sql.Tx) (string, error) {
	hasProvenance, err := hasTelemetryColumn(ctx, tx, "meter_ticks", "provenance_unknown")
	if err != nil {
		return "", err
	}
	// Without the provenance column, only recorded bytes or ambiguity can
	// establish that a tick contributed to freshness in the immutable image.
	if hasProvenance {
		return quotaTickUncertain, nil
	}
	return quotaTickUncertainPrefix + `))`, nil
}

func hasTelemetryColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name = ?)`, table, column).Scan(&exists)
	return exists, err
}

func hasTelemetryTable(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)`, table).Scan(&exists)
	return exists, err
}
