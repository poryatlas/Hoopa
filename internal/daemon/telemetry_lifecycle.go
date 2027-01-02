package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// startTelemetry opens <state>/telemetry.db, runs startup legacy bootstrap and
// pending-event imports, synchronizes monitoring_config_snapshot, publishes the
// initial immutable telemetry-ro.db image, and starts the background snapshot
// publisher loop. It runs strictly OUTSIDE runtimeMu, .config.lock, and probeBudgetMu.
func (s *Server) startTelemetry(ctx context.Context) error {
	return s.startTelemetryAfter(ctx, nil)
}

func (s *Server) startTelemetryAfter(ctx context.Context, startupDone <-chan struct{}) error {
	if s.telemetry != nil {
		return nil
	}
	ms, err := meter.Open(ctx, s.state)
	if errors.Is(err, meter.ErrTelemetrySnapshotCorrupt) {
		return store.ControlError("telemetry_live_corrupt", "Live telemetry.db is corrupt. Keep the daemon stopped, run hoopa telemetry check and hoopa telemetry backup, then preview hoopa telemetry restore.", map[string]any{"database": meter.TelemetryDBFile})
	}
	if err != nil {
		return err
	}
	s.telemetry = ms
	s.journalImporter = meter.NewJournalImporter(s.telemetry)
	s.publishTrigger = make(chan struct{}, 1)
	s.telemetryBarrier = make(chan struct{}, 1)
	s.collectorWake = make(chan struct{}, 1)
	s.notifyEnqueue = make(chan struct{}, 1)
	s.meteringReconciler = meter.NewReconciler(ms)
	s.collectorInterrupted.Store(true)
	s.telemetryCtx, s.telemetryCancel = context.WithCancel(context.Background())

	cfg, err := s.loadOutageConfig(ctx)
	if err == nil {
		if syncErr := s.telemetry.SyncMonitoringConfig(ctx, cfg, time.Now().UTC()); syncErr != nil {
			log.Printf("hoopa: sync monitoring_config_snapshot warning: %s", store.Redact(syncErr.Error()))
		}
	}

	if _, err := meter.ResetPartialOutageStreaks(ctx, s.telemetry, "startup_reset", "startup_reset",
		cfg.EffectiveHealth().Outage.MinConsecutiveRounds, time.Now().UTC()); err != nil {
		s.telemetryCancel()
		s.telemetry = nil
		s.journalImporter = nil
		return errors.Join(err, ms.Close())
	}
	s.drainPendingSettlementHandoffs(ctx)
	s.importJournalsBestEffort(ctx)
	if err := s.syncRouteInventoryBarrier(ctx); err != nil {
		log.Printf("hoopa: sync route inventory warning: %s", store.Redact(err.Error()))
	}
	s.reconcileOutageInventoryBestEffort(ctx)

	dispatcher := notify.NewDispatcher(ms, notify.DispatcherOptions{
		ClientBuilder: s.notifyClientBuilder(s.telemetryCtx),
	})
	if err := dispatcher.Start(s.telemetryCtx); err != nil {
		s.telemetryCancel()
		s.telemetry = nil
		s.journalImporter = nil
		return errors.Join(fmt.Errorf("start notification dispatcher: %w", err), ms.Close())
	}
	s.notifyDispatcher = dispatcher

	if err := s.telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: time.Now().UTC()}); err != nil {
		// A clean reopen may have no telemetry writes to trigger a retry.
		s.telemetry.MarkDirty()
		log.Printf("hoopa: initial telemetry-ro.db publish warning: %s", store.Redact(err.Error()))
	}

	publishInterval := time.Duration(cfg.EffectiveMetering().PublishIntervalSec) * time.Second
	if publishInterval <= 0 {
		publishInterval = 5 * time.Second
	}
	workers := []func(){
		func() { s.roPublishLoop(publishInterval) },
		func() { s.telemetryLoop(cfg.EffectiveMetering().Enabled) },
		s.healthRefreshLoop, s.gfwlistRefreshLoop, s.geodataRefreshLoop, s.rulesetRefreshLoop,
		s.outageLoop, s.notifyEnqueueLoop,
	}
	s.telemetryWG.Add(len(workers))
	for _, work := range workers {
		go func() {
			if startupDone != nil {
				// Scheduled refreshes can dispatch an apply. Startup owns
				// transaction recovery until the manager and core are ready.
				select {
				case <-startupDone:
				case <-s.telemetryCtx.Done():
					s.telemetryWG.Done()
					return
				}
			}
			work()
		}()
	}
	return nil
}

// stopTelemetry cancels background workers, drains pending handoffs and
// subscription journals, publishes telemetry-ro.db with a TRUNCATE WAL
// checkpoint, and closes SQLite handles before releasing .daemon.lock.
func (s *Server) stopTelemetry() error {
	if s.telemetry == nil {
		return nil
	}
	if s.telemetryCancel != nil {
		s.telemetryCancel()
	}
	if s.notifyDispatcher != nil {
		s.notifyDispatcher.Wait()
	}
	s.telemetryWG.Wait()
	s.notifyDispatcher = nil
	s.notifyEnqueuedEvents = nil

	finalCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	s.drainPendingSettlementHandoffs(finalCtx)
	configCtx, cancelConfig := context.WithTimeout(finalCtx, 350*time.Millisecond)
	cfg, err := s.loadEffectiveConfigReadOnly(configCtx)
	cancelConfig()
	if err != nil {
		log.Printf("hoopa: final monitoring config read warning: %s", s.redactHealthError(err.Error()))
		cfg = store.DefaultConfig()
	}
	// Journal ingest prefers the committed thresholds in SQLite. The
	// defaults let shutdown drain journals even if config.yaml is invalid.
	journalCtx, cancelJournal := context.WithTimeout(finalCtx, 350*time.Millisecond)
	if _, importErr := s.importPendingJournalsWithConfig(journalCtx, cfg.EffectiveHealth().Refresh); importErr != nil {
		log.Printf("hoopa: final subscription journal import warning: %s", s.redactHealthError(importErr.Error()))
	}
	cancelJournal()
	if err == nil {
		_ = s.telemetry.SyncMonitoringConfig(finalCtx, cfg, time.Now().UTC())
	}
	inventoryCtx, cancelInventory := context.WithTimeout(finalCtx, 350*time.Millisecond)
	_ = s.syncRouteInventoryBarrier(inventoryCtx)
	s.reconcileOutageInventoryBestEffort(inventoryCtx)
	cancelInventory()
	if s.telemetry.IsDirty() || !s.telemetry.HasPublishedSnapshot() {
		if err := s.telemetry.PublishReadOnlySnapshot(finalCtx, meter.PublishOptions{
			Now:         time.Now().UTC(),
			TruncateWAL: true,
		}); err != nil {
			log.Printf("hoopa: final telemetry-ro.db publish warning: %s", store.Redact(err.Error()))
		}
	}
	closeErr := s.telemetry.Close()
	s.telemetry = nil
	s.journalImporter = nil
	return closeErr
}

func (s *Server) roPublishLoop(interval time.Duration) {
	defer s.telemetryWG.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastRetentionPrune time.Time
	for {
		pollJournals := false
		select {
		case <-s.telemetryCtx.Done():
			return
		case <-s.publishTrigger:
		case <-ticker.C:
			pollJournals = true
		}
		if s.telemetryCtx.Err() != nil || s.telemetry == nil {
			return
		}
		s.drainPendingSettlementHandoffs(s.telemetryCtx)
		if pollJournals {
			s.evaluateHealthBestEffort(s.telemetryCtx)
			s.reconcileOutageInventoryBestEffort(s.telemetryCtx)
			now := time.Now().UTC()
			s.expireBreakersIfNeeded(s.telemetryCtx, now)
			if now.Sub(lastRetentionPrune) >= time.Hour {
				s.pruneTelemetryHistory(s.telemetryCtx, now)
				lastRetentionPrune = now
			}
		}
		if !s.telemetry.IsDirty() {
			continue
		}
		if err := s.telemetry.PublishReadOnlySnapshot(s.telemetryCtx, meter.PublishOptions{
			Now: time.Now().UTC(),
		}); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("hoopa: periodic telemetry-ro.db publish warning: %s", store.Redact(err.Error()))
		}
	}
}

func (s *Server) pruneTelemetryHistory(ctx context.Context, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	cfg, err := s.loadEffectiveConfigReadOnly(ctx)
	if err == nil {
		metering := cfg.EffectiveMetering()
		oldest, retentionErr := s.oldestUnacknowledgedObservation(ctx)
		// Pruning detail requires a complete bound for all pending baselines.
		if retentionErr == nil {
			retentionErr = meter.PruneRetention(ctx, s.telemetry, metering, now, oldest)
		}
		err = errors.Join(retentionErr, notify.PruneNotificationRetention(ctx, s.telemetry, metering.RetentionEventsDays, now))
	}
	if err != nil && ctx.Err() == nil {
		log.Printf("hoopa: telemetry retention warning: %s", store.RedactPrivateURLs(err.Error()))
	}
}

const observationJournalDir = "subscriptions/observations"

func readObservationHead(cache *store.Root, id string) (sub.JournalHead, error) {
	var head sub.JournalHead
	if cache == nil {
		return head, fs.ErrNotExist
	}
	if err := sub.ValidateRegistrationID(id); err != nil {
		return head, err
	}
	err := cache.ReadJSON(observationJournalDir+"/"+id+"/head.json", &head)
	if err == nil && (head.RegistrationID != id || head.SchemaVersion != store.SchemaVersion) {
		err = errors.New("invalid subscription observation journal head")
	}
	return head, err
}

func (s *Server) oldestUnacknowledgedObservation(ctx context.Context) (*time.Time, error) {
	db := s.telemetry.WriterDB()
	rows, err := db.QueryContext(ctx, `SELECT registration_id, last_ingested_seq FROM quota_ingest_cursors`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cursors := make(map[string]uint64)
	for rows.Next() {
		var id string
		var seq uint64
		if err := rows.Scan(&id, &seq); err != nil {
			return nil, err
		}
		cursors[id] = seq
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	oldest, unreadable, err := s.scanUnacknowledgedObservations(ctx, cursors)
	if err != nil {
		return nil, err
	}
	// The importer may have committed and pruned entries since the first cursor
	// read. Only ignore unreadable entries that SQLite has since acknowledged.
	// The scan has released .config.lock before these queries.
	for _, entry := range unreadable {
		var seq uint64
		err := db.QueryRowContext(ctx, `SELECT last_ingested_seq FROM quota_ingest_cursors WHERE registration_id = ?`,
			entry.registrationID).Scan(&seq)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if seq < entry.seq {
			return nil, fmt.Errorf("unacknowledged subscription observation %d: %w", entry.seq, entry.err)
		}
	}
	return oldest, nil
}

type unreadableObservation struct {
	registrationID string
	seq            uint64
	err            error
}

func (s *Server) scanUnacknowledgedObservations(ctx context.Context, cursors map[string]uint64) (*time.Time, []unreadableObservation, error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	defer lock.Close()
	cache, err := store.OpenRootReadOnly(s.paths.CacheDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer cache.Close()
	// Cache metadata can advance before head.json is durably replaced.
	cacheEntries, err := cache.ReadDirNames("subscriptions")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	heads := make(map[string]uint64)
	for _, entry := range cacheEntries {
		name, ok := strings.CutSuffix(entry, ".meta.json")
		if !ok || sub.ValidateName(name) != nil {
			continue
		}
		var meta sub.SubscriptionCacheMeta
		if err := cache.ReadJSON("subscriptions/"+entry, &meta); err != nil {
			return nil, nil, err
		}
		if meta.HeadSeq != nil && sub.ValidateRegistrationID(meta.RegistrationID) == nil {
			heads[meta.RegistrationID] = *meta.HeadSeq
		}
	}
	ids, err := cache.ReadDirNames(observationJournalDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	for _, id := range ids {
		if sub.ValidateRegistrationID(id) != nil {
			continue
		}
		head, err := readObservationHead(cache, id)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		// Retired registrations still need detail until their committed
		// observations have been acknowledged by SQLite.
		if head.HeadSeq > 0 {
			heads[id] = max(heads[id], head.HeadSeq)
		}
	}
	var oldest *time.Time
	var unreadable []unreadableObservation
	for id, headSeq := range heads {
		for seq := headSeq; seq > cursors[id]; {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			var obs sub.ObservationEntry
			if err := cache.ReadJSON(observationJournalDir+"/"+id+"/"+strconv.FormatUint(seq, 10)+".json", &obs); err != nil {
				unreadable = append(unreadable, unreadableObservation{registrationID: id, seq: seq, err: err})
				break
			}
			if obs.RegistrationID != id || obs.AttemptSeq != seq || obs.PrevCommittedSeq >= seq || obs.AttemptedAt.IsZero() {
				return nil, nil, errors.New("invalid subscription observation journal entry")
			}
			at := obs.AttemptedAt
			if obs.FetchedAt != nil && obs.FetchedAt.Before(at) {
				at = *obs.FetchedAt
			}
			if oldest == nil || at.Before(*oldest) {
				oldest = &at
			}
			seq = obs.PrevCommittedSeq
		}
	}
	return oldest, unreadable, nil
}

// importPendingJournals runs outside runtimeMu, .config.lock, and probeBudgetMu.
// Complete legacy migration before allowing any journal capture.
func (s *Server) importPendingJournals(ctx context.Context) (meter.JournalImportSummary, error) {
	cfg, err := s.loadEffectiveConfigReadOnly(ctx)
	if err != nil {
		return meter.JournalImportSummary{}, err
	}
	return s.importPendingJournalsWithConfig(ctx, cfg.EffectiveHealth().Refresh)
}

func (s *Server) importPendingJournalsWithConfig(ctx context.Context, cfg store.EffectiveHealthRefreshConfig) (meter.JournalImportSummary, error) {
	if err := s.enterTelemetryBarrier(ctx); err != nil {
		return meter.JournalImportSummary{}, err
	}
	var bootstrapErr error
	if !s.legacyBootstrapDone {
		manager := sub.Manager{Fetcher: route.Fetcher{Paths: s.paths}}
		bootstrapErr = manager.BootstrapAllLegacy(ctx)
		s.legacyBootstrapDone = bootstrapErr == nil
	}
	s.leaveTelemetryBarrier()
	if bootstrapErr != nil {
		return meter.JournalImportSummary{}, fmt.Errorf("bootstrap legacy subscriptions: %w", bootstrapErr)
	}
	sink := s.prepareIncidentSink(ctx)
	// The importer serializes the remaining phases and marks committed changes dirty.
	return s.journalImporter.ImportPendingJournalsWithOptions(ctx, s.paths, meter.ImportOptions{
		HealthRefreshConfig: &cfg,
		IncidentSink:        sink,
	})
}

func (s *Server) importJournalsBestEffort(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	if _, err := s.importPendingJournals(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("hoopa: pending subscription journal import warning: %s", store.Redact(err.Error()))
	}
}

// triggerTelemetryPublish wakes the background publisher without blocking or
// acquiring any lock.
func (s *Server) triggerTelemetryPublish() {
	if s.publishTrigger == nil {
		return
	}
	select {
	case s.publishTrigger <- struct{}{}:
	default:
	}
}

// publishSnapshotBestEffort attempts an immediate telemetry-ro.db publication
// after a state transition. Live SQLite commit remains authoritative: if
// publication fails, it logs a redacted warning, leaves roDirty=true for retry,
// and returns offlineSnapshotStale=true without failing the live action.
func (s *Server) publishSnapshotBestEffort(ctx context.Context) (offlineSnapshotStale bool) {
	if s.telemetry == nil {
		return false
	}
	if err := s.telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: time.Now().UTC()}); err != nil {
		log.Printf("hoopa: immediate telemetry-ro.db publish warning: %s", store.Redact(err.Error()))
		s.telemetry.MarkDirty()
		s.triggerTelemetryPublish()
		return true
	}
	return false
}

// loadEffectiveConfigReadOnly loads config.yaml under a brief LOCK_SH and
// immediately releases .config.lock before any SQLite or network operation.
func (s *Server) loadEffectiveConfigReadOnly(ctx context.Context) (store.Config, error) {
	return s.loadEffectiveConfigObserved(ctx, nil)
}

func (s *Server) loadEffectiveConfigObserved(ctx context.Context, observe func(store.Config)) (store.Config, error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return store.DefaultConfig(), err
	}
	cfg, err := lock.LoadConfigWithDaemonListen(s.effectiveListen())
	if err == nil && observe != nil {
		observe(cfg)
	}
	_ = lock.Close()
	return cfg, err
}

// syncMonitoringConfigBarrier ensures monitoring_config_snapshot matches the
// current config.yaml strictly outside runtimeMu and .config.lock.
func (s *Server) syncMonitoringConfigBarrier(ctx context.Context) (store.Config, error) {
	if err := s.enterTelemetryBarrier(ctx); err != nil {
		return store.DefaultConfig(), err
	}
	defer s.leaveTelemetryBarrier()
	cfg, err := s.loadOutageConfig(ctx)
	if err != nil {
		return cfg, err
	}
	if s.telemetry != nil {
		if err := s.telemetry.SyncMonitoringConfig(ctx, cfg, time.Now().UTC()); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// drainPendingSettlementHandoffs imports durable stop, publication, and
// rollback handoffs outside runtimeMu, .config.lock, and probeBudgetMu.
func (s *Server) drainPendingSettlementHandoffs(ctx context.Context) error {
	if s.telemetry == nil {
		return nil
	}
	prepared, prepErr := s.loadOperationalNotifyConfig(ctx)
	if err := s.enterTelemetryBarrier(ctx); err != nil {
		return err
	}
	defer s.leaveTelemetryBarrier()
	if err := s.importPendingMeteringStopsLocked(ctx); err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("hoopa: pending stop import warning: %s", store.Redact(err.Error()))
		}
		return err
	}
	_, _, pubErr := meter.ImportPendingProvenance(ctx, s.telemetry)
	if err := pubErr; err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("hoopa: pending provenance import warning: %s", store.Redact(err.Error()))
	}
	var rollbackErr error
	if prepErr == nil {
		imported, err := meter.ImportPendingRollbacks(ctx, s.telemetry, s.rollbackRecorderTx(prepared.RollbackTargets()))
		rollbackErr = err
		if imported > 0 {
			s.wakeNotifyDispatcher()
		}
	} else if !errors.Is(prepErr, context.Canceled) {
		log.Printf("hoopa: pending rollback import deferred: notification configuration unavailable")
	}
	if err := rollbackErr; err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("hoopa: pending rollback import warning: %s", store.Redact(err.Error()))
	}
	return errors.Join(pubErr, rollbackErr)
}

func (s *Server) hasPendingSettlementHandoffs() bool {
	for _, prefix := range []string{"stop-", "pub-", "rollback-"} {
		if pending, _ := store.ListPendingEvents(s.state, prefix); len(pending) != 0 {
			return true
		}
	}
	return false
}

// The barrier orders handoff imports, the collector's final sequence check and
// commit, and snapshot refreshes. It is released before controller I/O.
func (s *Server) enterTelemetryBarrier(ctx context.Context) error {
	select {
	case s.telemetryBarrier <- struct{}{}:
		// All provenance import paths, including the metering collector,
		// hold this barrier. Runtime settlement brackets newly created
		// handoffs that arrive while a barrier holder is already running.
		pending, err := store.ListPendingEvents(s.state, "pub-")
		s.publicationLoad = !s.publicationLoaded || err != nil || len(pending) != 0
		if !s.publicationLoad {
			var seq int64
			err := s.telemetry.WriterDB().QueryRowContext(ctx, `
				SELECT COALESCE(MAX(publication_seq), 0) FROM publication_provenance
			`).Scan(&seq)
			s.publicationLoad = err == nil && seq != s.publicationSeq
		}
		if s.publicationLoad {
			s.BeginEpochChange()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) leaveTelemetryBarrier() {
	if !s.publicationLoad {
		<-s.telemetryBarrier
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), telemetryBarrierTimeout)
	defer cancel()
	pub, err := s.readOutagePublication(ctx)
	var seq uint64
	if err == nil {
		// publication_seq is minted by the provenance commit. Reserve zero
		// for failed reads and use one for the empty initial publication.
		seq = uint64(pub.seq) + 1
		s.publicationSeq = pub.seq
		s.publicationLoaded = true
	} else {
		s.publicationLoaded = false
	}
	<-s.telemetryBarrier
	s.EndEpochChange("publication", seq, pub.epochComponent())
}

func (s *Server) rollbackRecorderTx(targets []notify.FrozenTarget) meter.RollbackRecorderTx {
	return func(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent) (bool, error) {
		res, err := notify.RecordRollbackEventTx(ctx, tx, ev, targets...)
		if err != nil {
			return false, err
		}
		return !res.Replayed && res.EventID != "", nil
	}
}

// onRuntimeMutationSettled is invoked strictly AFTER runtimeMu is released so
// newly written settlement handoffs and updated
// config.yaml are imported and published to telemetry-ro.db synchronously
// (best-effort) with zero lock nesting before the HTTP mutation returns.
func (s *Server) onRuntimeMutationSettled(ctx context.Context, finishEpoch func()) {
	if s.telemetry == nil {
		return
	}
	if ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	s.drainPendingSettlementHandoffs(ctx)
	_, _ = s.syncMonitoringConfigBarrier(ctx)
	if err := s.syncRouteInventoryBarrier(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("hoopa: sync route inventory warning: %s", store.Redact(err.Error()))
	}
	finishEpoch()
	s.reconcileOutageInventoryBestEffort(ctx)
	select {
	case s.collectorWake <- struct{}{}:
	default:
	}
	if s.telemetry.IsDirty() {
		_ = s.publishSnapshotBestEffort(ctx)
	}
}

// v2Handler is the lock-free shutdown-admission and cancellation wrapper for
// all v0.2 HTTP endpoints. It NEVER acquires runtimeMu, .config.lock, or
// probeBudgetMu, immediately returns 503 daemon_stopping while draining, and
// cancels the request context when shutdown begins.
func (s *Server) v2Handler(w http.ResponseWriter, r *http.Request, op func(context.Context) (any, error)) {
	if !s.shutdown.admitV2() {
		writeError(w, daemonStopping())
		return
	}
	defer s.shutdown.v2WG.Done()

	ctx, cancel := s.shutdown.preflight(r.Context())
	defer cancel()

	if s.shutdown.preflightCtx.Err() != nil {
		writeError(w, daemonStopping())
		return
	}
	data, err := op(ctx)
	if err != nil && s.shutdown.preflightCtx.Err() != nil && errors.Is(err, context.Canceled) {
		writeError(w, daemonStopping())
		return
	}
	prepareResponse(data, err).write(w)
}
