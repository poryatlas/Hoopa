package meter

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// CapturedJournal is a copy of a reconciled registration and its remaining
// committed observations in ascending attempt sequence.
type CapturedJournal struct {
	RegistrationID    string
	SubscriptionName  string
	HeadSeq           uint64
	Retired           bool
	Entries           []sub.ObservationEntry
	Meta              sub.SubscriptionCacheMeta
	SourceType        string
	SharedMultiDevice *bool
	// CaptureSeq orders authoritative declarations independently of file timestamps.
	// An unsequenced capture (zero) cannot replace an equal-head declaration.
	CaptureSeq uint64
	// DeclarationUpdatedAt is the captured declaration's file timestamp.
	DeclarationUpdatedAt time.Time
}

type journalCursor struct {
	seq     uint64
	retired bool
}

// JournalImportSummary describes an ingestion transaction. Changed is also
// reported when SQLite commits successfully and a subsequent prune fails.
type JournalImportSummary struct {
	Changed          bool
	CommitSeq        int64
	Observations     int
	Baselines        int
	LatestObservedAt *time.Time
	cursors          map[string]journalCursor
}

// ImportOptions enables transaction-scoped health evaluation during ingestion.
// Without a monitoring config snapshot, evaluation uses the supplied refresh
// configuration or defaults. Without a sink, it records events locally.
type ImportOptions struct {
	HealthRefreshConfig *store.EffectiveHealthRefreshConfig
	IncidentSink        IncidentSink
}

// JournalImporter serializes capture, SQLite commit, and pruning for a Store.
// Call it outside runtimeMu, .config.lock,
// probeBudgetMu, outageCommitMu, and SQLite.
type JournalImporter struct {
	store     *Store
	phaseHook func(phase string)
}

func NewJournalImporter(s *Store) *JournalImporter {
	return &JournalImporter{store: s}
}

func (i *JournalImporter) phase(name string) {
	if i.phaseHook != nil {
		i.phaseHook(name)
	}
}

// ImportPendingJournals copies, ingests, and acknowledges committed journals
// in three phases. Each phase releases its lock before the next begins.
func (i *JournalImporter) ImportPendingJournals(ctx context.Context, paths store.Paths) (JournalImportSummary, error) {
	return i.ImportPendingJournalsWithOptions(ctx, paths, ImportOptions{})
}

// ImportPendingJournalsWithOptions evaluates health for each accepted attempt
// in the same transaction when health options are supplied.
func (i *JournalImporter) ImportPendingJournalsWithOptions(ctx context.Context, paths store.Paths, opts ImportOptions) (JournalImportSummary, error) {
	select {
	case i.store.journalImportSem <- struct{}{}:
	case <-ctx.Done():
		return JournalImportSummary{}, ctx.Err()
	}
	defer func() { <-i.store.journalImportSem }()
	i.phase("import_locked")

	captured, err := i.captureJournals(ctx, paths)
	if err != nil {
		return JournalImportSummary{}, fmt.Errorf("capture subscription journals: %w", err)
	}

	summary, err := i.commit(ctx, captured, opts)
	if err != nil {
		return JournalImportSummary{}, fmt.Errorf("commit subscription journals: %w", err)
	}
	if summary.Changed {
		i.store.MarkDirty()
	}
	i.phase("sqlite_committed")

	err = i.withConfigLock(ctx, paths, "config_locked_prune", "config_unlocked_prune",
		func(config, cache *store.Root) error {
			return i.prune(ctx, config, cache, summary.cursors)
		})
	if err != nil {
		return summary, fmt.Errorf("prune subscription journals after SQLite commit: %w", err)
	}
	return summary, nil
}

// captureJournals runs with journalImportSem held. Seed outside .config.lock
// so capturing the declaration never nests the lock with SQLite access.
func (i *JournalImporter) captureJournals(ctx context.Context, paths store.Paths) ([]CapturedJournal, error) {
	if i.store.journalCaptureSeq == 0 {
		if err := i.store.writerDB.QueryRowContext(ctx, `
			SELECT COALESCE(MAX(declaration_capture_seq), 0) FROM subscription_health_state
		`).Scan(&i.store.journalCaptureSeq); err != nil {
			return nil, err
		}
	}
	if i.store.journalCaptureSeq == math.MaxInt64 {
		return nil, errors.New("subscription declaration capture sequence exhausted")
	}
	i.store.journalCaptureSeq++
	var captured []CapturedJournal
	err := i.withConfigLock(ctx, paths, "config_locked_capture", "config_unlocked_capture",
		func(config, cache *store.Root) error {
			var err error
			captured, err = i.capture(ctx, config, cache)
			return err
		})
	return captured, err
}

func (i *JournalImporter) withConfigLock(ctx context.Context, paths store.Paths, acquired, released string, fn func(config, cache *store.Root) error) (err error) {
	lock, err := paths.LockConfigContext(ctx, true)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lock.Close())
		i.phase(released)
	}()
	i.phase(acquired)
	if err := ctx.Err(); err != nil {
		return err
	}

	cache, err := store.OpenRoot(paths.CacheDir, false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if cache != nil {
		defer cache.Close()
	}
	return fn(lock.Root(), cache)
}

func (i *JournalImporter) capture(ctx context.Context, config, cache *store.Root) ([]CapturedJournal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := sub.SyncAuthoritativeSubDirs(config, cache); err != nil {
		return nil, err
	}
	i.phase("sub_dirs_synced")
	journals, err := sub.ReconcileAllObservationsContext(ctx, config, cache)
	if err != nil {
		return nil, err
	}
	captured := make([]CapturedJournal, 0, len(journals))
	for _, journal := range journals {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var declarationUpdatedAt time.Time
		if !journal.Head.Retired {
			name := "subscriptions/" + journal.Head.SubscriptionName + ".yaml"
			file, stat, err := config.OpenFileVerifiedReadOnly(name)
			if err != nil {
				return nil, fmt.Errorf("capture subscription declaration revision: %w", err)
			}
			if err := file.Close(); err != nil {
				return nil, err
			}
			declarationUpdatedAt = time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC()
		}
		captured = append(captured, CapturedJournal{
			RegistrationID: journal.Head.RegistrationID, SubscriptionName: journal.Head.SubscriptionName,
			HeadSeq: journal.Head.HeadSeq, Retired: journal.Head.Retired, Entries: journal.Entries,
			Meta: journal.Meta, SourceType: journal.SourceType, SharedMultiDevice: journal.SharedMultiDevice,
			CaptureSeq:           i.store.journalCaptureSeq,
			DeclarationUpdatedAt: declarationUpdatedAt,
		})
	}
	i.phase("captured")
	return captured, nil
}

func (i *JournalImporter) commit(ctx context.Context, captured []CapturedJournal, opts ImportOptions) (JournalImportSummary, error) {
	tx, err := i.store.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return JournalImportSummary{}, err
	}
	defer tx.Rollback()
	summary, err := CommitCapturedJournalWithOptionsTx(ctx, tx, captured, time.Now(), opts)
	if err != nil {
		return JournalImportSummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return JournalImportSummary{}, err
	}
	return summary, nil
}

func (i *JournalImporter) prune(ctx context.Context, config, cache *store.Root, cursors map[string]journalCursor) error {
	// Re-read authoritative heads after reacquiring the lock. A refresh or
	// removal may have committed while the importer held the SQLite writer.
	current, err := sub.ReconcileAllObservationsContext(ctx, config, cache)
	if err != nil {
		return err
	}
	for _, journal := range current {
		if err := ctx.Err(); err != nil {
			return err
		}
		head := journal.Head
		cursor, ok := cursors[head.RegistrationID]
		if !ok || cursor.retired != head.Retired {
			continue
		}
		if head.Retired && cursor.seq != head.HeadSeq {
			continue
		}
		if err := sub.PruneObservationsContext(ctx, cache, head.RegistrationID, cursor.seq, cursor.retired); err != nil {
			return err
		}
	}
	i.phase("pruned")
	return ctx.Err()
}

// CommitCapturedJournalTx applies captures against the current cursors and
// advances commit_seq once for the batch. The caller commits on success or
// rolls back on error.
func CommitCapturedJournalTx(ctx context.Context, tx *sql.Tx, captured []CapturedJournal, now time.Time) (JournalImportSummary, error) {
	return CommitCapturedJournalWithOptionsTx(ctx, tx, captured, now, ImportOptions{})
}

// CommitCapturedJournalWithOptionsTx ingests captures with optional health
// evaluation. The caller commits on success or rolls back on error.
func CommitCapturedJournalWithOptionsTx(ctx context.Context, tx *sql.Tx, captured []CapturedJournal, now time.Time, opts ImportOptions) (JournalImportSummary, error) {
	summary := JournalImportSummary{cursors: make(map[string]journalCursor, len(captured))}
	var cfg store.EffectiveHealthRefreshConfig
	var sink IncidentSink
	if opts.HealthRefreshConfig != nil || opts.IncidentSink != nil {
		var err error
		cfg, err = readHealthRefreshConfigTx(ctx, tx, opts.HealthRefreshConfig)
		if err != nil {
			return JournalImportSummary{}, err
		}
		sink = incidentSinkOrLocal(opts.IncidentSink)
	}
	for _, journal := range captured {
		cursor, err := summary.applyJournal(ctx, tx, journal, now, cfg, sink)
		if err != nil {
			return JournalImportSummary{}, fmt.Errorf("ingest registration %q: %w", journal.RegistrationID, err)
		}
		summary.cursors[journal.RegistrationID] = cursor
	}
	if sink != nil {
		changed, err := supersedeRetiredHealthIncidents(ctx, tx, now, sink)
		if err != nil {
			return JournalImportSummary{}, err
		}
		summary.Changed = summary.Changed || changed
	}
	if summary.Changed {
		seq, err := BumpCommitSeqTx(ctx, tx, summary.LatestObservedAt, summary.Observations > 0 || summary.LatestObservedAt != nil)
		if err != nil {
			return JournalImportSummary{}, err
		}
		summary.CommitSeq = seq
	}
	return summary, nil
}

func (s *JournalImportSummary) applyJournal(ctx context.Context, tx *sql.Tx, journal CapturedJournal, now time.Time, cfg store.EffectiveHealthRefreshConfig, sink IncidentSink) (journalCursor, error) {
	var current journalCursor
	exists := true
	if err := tx.QueryRowContext(ctx, `
		SELECT last_ingested_seq, retired FROM quota_ingest_cursors WHERE registration_id = ?
	`, journal.RegistrationID).Scan(&current.seq, &current.retired); errors.Is(err, sql.ErrNoRows) {
		exists = false
	} else if err != nil {
		return journalCursor{}, err
	}

	advancing := journal.HeadSeq > current.seq
	retiring := journal.Retired && !current.retired
	evaluateAttempts := sink != nil && !current.retired
	stamp := FormatTimestamp(now)
	meta := journal.Meta
	if advancing {
		var latest sub.ObservationEntry
		seq := current.seq
		for _, obs := range journal.Entries {
			if obs.AttemptSeq <= current.seq {
				continue
			}
			if obs.AttemptSeq <= seq || obs.AttemptSeq > journal.HeadSeq ||
				obs.PrevCommittedSeq > seq || obs.RegistrationID != journal.RegistrationID {
				return journalCursor{}, errors.New("invalid captured observation chain")
			}
			baseline, err := InstallQuotaBaselineTx(ctx, tx, obs)
			if err != nil {
				return journalCursor{}, err
			}
			if baseline.Installed {
				s.Baselines++
			}
			s.Observations++
			s.recordObservedAt(&obs.AttemptedAt)
			s.recordObservedAt(obs.FetchedAt)
			s.recordObservedAt(obs.LastValidAt)
			seq, latest = obs.AttemptSeq, obs
			if evaluateAttempts {
				// Apply each accepted observation while the registration is
				// active. Retirement, if captured, settles after the last one.
				active := journal
				active.Retired = false
				if active.SourceType == "" {
					active.SourceType, active.SharedMultiDevice = obs.SourceType, obs.SharedMultiDevice
				}
				if err := s.syncHealth(ctx, tx, active, observationHealthMeta(obs), stamp); err != nil {
					return journalCursor{}, err
				}
				if err := evaluateJournalHealth(ctx, tx, journal.RegistrationID, seq, now, cfg, sink); err != nil {
					return journalCursor{}, err
				}
			}
		}
		if seq != journal.HeadSeq {
			return journalCursor{}, errors.New("captured journal is missing its unacknowledged head")
		}
		meta = observationHealthMeta(latest)
		if journal.SourceType == "" {
			journal.SourceType, journal.SharedMultiDevice = latest.SourceType, latest.SharedMultiDevice
		}
	}

	// Retirement is sticky. A retirement-only capture can change liveness
	// without overwriting a newer observation already in SQLite.
	healthSynced := advancing && evaluateAttempts
	var err error
	switch {
	case retiring && (healthSynced || !advancing && exists):
		err = s.write(ctx, tx, `
			UPDATE subscription_health_state SET active = 0, updated_at = ?
			WHERE registration_id = ? AND active = 1
		`, stamp, journal.RegistrationID)
	case exists && !current.retired && !journal.Retired && journal.HeadSeq == current.seq:
		err = s.write(ctx, tx, `
			UPDATE subscription_health_state SET subscription_name = ?1, source_type = ?2,
				shared_multi_device = ?3, updated_at = ?4,
				declaration_updated_at = ?5, declaration_capture_seq = ?6
			WHERE registration_id = ?7 AND declaration_capture_seq < ?6
				AND (subscription_name IS NOT ?1 OR source_type IS NOT ?2
					OR shared_multi_device IS NOT ?3 OR declaration_updated_at IS NOT ?5)
		`, journal.SubscriptionName, journal.SourceType, journal.SharedMultiDevice, stamp,
			journal.declarationRevision(), journal.CaptureSeq, journal.RegistrationID)
		if err == nil {
			// Persist the ordering fence for identical captures without
			// advancing the public commit sequence on a prune retry.
			_, err = tx.ExecContext(ctx, `
				UPDATE subscription_health_state SET declaration_capture_seq = ?1
				WHERE registration_id = ?2 AND declaration_capture_seq < ?1
			`, journal.CaptureSeq, journal.RegistrationID)
		}
	case !current.retired && !healthSynced && (advancing || retiring || current.seq == 0):
		err = s.syncHealth(ctx, tx, journal, meta, stamp)
	}
	if err != nil {
		return journalCursor{}, err
	}
	next := journalCursor{seq: max(current.seq, journal.HeadSeq), retired: current.retired || journal.Retired}
	if !next.retired && journal.HeadSeq >= current.seq {
		if err := s.initializeLifetimeQuota(ctx, tx, journal.RegistrationID, !exists); err != nil {
			return journalCursor{}, err
		}
	}
	if !exists || next != current || (!current.retired && current.seq == 0) {
		err = s.write(ctx, tx, `
			INSERT INTO quota_ingest_cursors (registration_id, subscription_name, retired, last_ingested_seq)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (registration_id) DO UPDATE SET
				subscription_name = CASE WHEN quota_ingest_cursors.retired = 0
					AND excluded.last_ingested_seq >= quota_ingest_cursors.last_ingested_seq
					THEN excluded.subscription_name ELSE quota_ingest_cursors.subscription_name END,
				retired = excluded.retired,
				last_ingested_seq = excluded.last_ingested_seq
			WHERE retired != excluded.retired OR last_ingested_seq != excluded.last_ingested_seq
				OR (retired = 0 AND last_ingested_seq = 0 AND subscription_name != excluded.subscription_name)
		`, journal.RegistrationID, journal.SubscriptionName, boolToInt(next.retired), next.seq)
	}
	return next, err
}

func observationHealthMeta(obs sub.ObservationEntry) sub.SubscriptionCacheMeta {
	lastError := obs.LastError
	if lastError == "" {
		lastError = obs.Error
	}
	return sub.SubscriptionCacheMeta{
		HasValidCache: obs.HasValidCache, LastValidAt: obs.LastValidAt,
		LastValidSHA256: obs.LastValidSHA256, NodeCount: obs.NodeCount,
		LastAttemptAt: &obs.AttemptedAt, LastStatus: obs.Status,
		LastError: lastError, UserinfoError: obs.UserinfoError,
	}
}

func evaluateJournalHealth(ctx context.Context, tx *sql.Tx, registrationID string, seq uint64, now time.Time, cfg store.EffectiveHealthRefreshConfig, sink IncidentSink) error {
	rows, err := readHealthSubscriptions(ctx, tx, "", registrationID)
	if err != nil {
		return err
	}
	source := fmt.Sprintf("journal:%s:%d", registrationID, seq)
	for _, row := range rows {
		row.attemptSeq = seq
		if _, err := row.evaluateRefresh(ctx, tx, sink, now); err != nil {
			return err
		}
		if _, err := row.evaluateThresholds(ctx, tx, cfg, sink, now, source, true, true); err != nil {
			return err
		}
	}
	return nil
}

func (journal CapturedJournal) declarationRevision() string {
	if journal.DeclarationUpdatedAt.IsZero() {
		return ""
	}
	return FormatTimestamp(journal.DeclarationUpdatedAt)
}

func (s *JournalImportSummary) syncHealth(ctx context.Context, tx *sql.Tx, journal CapturedJournal, meta sub.SubscriptionCacheMeta, stamp string) error {
	if meta.LastStatus == "" {
		meta.LastStatus = "never_fetched"
	}
	err := s.write(ctx, tx, `
		INSERT INTO subscription_health_state (
			registration_id, subscription_name, active, source_type, shared_multi_device,
			has_valid_cache, last_valid_at, last_valid_sha256, node_count, last_attempt_at,
			last_status, last_error, userinfo_error, updated_at, declaration_updated_at, declaration_capture_seq
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (registration_id) DO UPDATE SET
			active = excluded.active,
			subscription_name = CASE WHEN excluded.declaration_capture_seq > declaration_capture_seq
				OR declaration_capture_seq = 0 THEN excluded.subscription_name ELSE subscription_name END,
			source_type = CASE WHEN excluded.declaration_capture_seq > declaration_capture_seq
				OR declaration_capture_seq = 0 THEN excluded.source_type ELSE source_type END,
			shared_multi_device = CASE WHEN excluded.declaration_capture_seq > declaration_capture_seq
				OR declaration_capture_seq = 0 THEN excluded.shared_multi_device ELSE shared_multi_device END,
			declaration_updated_at = CASE WHEN excluded.declaration_capture_seq > declaration_capture_seq
				OR declaration_capture_seq = 0 THEN excluded.declaration_updated_at ELSE declaration_updated_at END,
			declaration_capture_seq = MAX(declaration_capture_seq, excluded.declaration_capture_seq),
			has_valid_cache = excluded.has_valid_cache, last_valid_at = excluded.last_valid_at,
			last_valid_sha256 = excluded.last_valid_sha256, node_count = excluded.node_count,
			last_attempt_at = excluded.last_attempt_at, last_status = excluded.last_status,
			last_error = excluded.last_error, userinfo_error = excluded.userinfo_error,
			updated_at = excluded.updated_at
	`, journal.RegistrationID, journal.SubscriptionName, boolToInt(!journal.Retired),
		journal.SourceType, journal.SharedMultiDevice, boolToInt(meta.HasValidCache),
		FormatTimestampPtr(meta.LastValidAt), meta.LastValidSHA256, meta.NodeCount,
		FormatTimestampPtr(meta.LastAttemptAt), meta.LastStatus, store.RedactPrivateURLs(meta.LastError),
		meta.UserinfoError, stamp, journal.declarationRevision(), journal.CaptureSeq)
	if err == nil {
		s.recordObservedAt(meta.LastAttemptAt)
		s.recordObservedAt(meta.LastValidAt)
	}
	return err
}

func (s *JournalImportSummary) write(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	s.Changed = s.Changed || n > 0
	return err
}

func (s *JournalImportSummary) recordObservedAt(t *time.Time) {
	if t != nil && !t.IsZero() && (s.LatestObservedAt == nil || t.After(*s.LatestObservedAt)) {
		observed := t.UTC()
		s.LatestObservedAt = &observed
	}
}
