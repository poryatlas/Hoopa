package meter

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// RollbackRecorderTx is an optional callback used by daemon/notify to record a
// pending automatic rollback event (and enqueue its channel deliveries) inside
// ImportPendingRollbacks' single SQLite transaction.
type RollbackRecorderTx func(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent) (inserted bool, err error)

// ImportPendingProvenance imports all durable <state>/pending-events/pub-*.json
// handoffs into publication_provenance in deterministic settlement order
// (generation ASC, published_at ASC, tx_id ASC), unlinking each handoff file
// (with parent dir fsync) ONLY AFTER its SQLite transaction commits.
//
// Returns the number of newly inserted rows and the current MAX(publication_seq).
func ImportPendingProvenance(ctx context.Context, s *Store) (int, int64, error) {
	if s == nil || s.writerDB == nil || s.stateRoot == nil {
		return 0, 0, errors.New("telemetry store is closed")
	}
	names, err := store.ListPendingEvents(s.stateRoot, "pub-")
	if err != nil {
		return 0, 0, fmt.Errorf("list pending provenance handoffs: %w", err)
	}

	type pendingItem struct {
		filename    string
		event       store.PendingPubEvent
		publishedTS string
	}
	items := make([]pendingItem, 0, len(names))
	for _, name := range names {
		ev, err := store.ReadPendingPubEvent(s.stateRoot, name)
		if err != nil {
			return 0, 0, fmt.Errorf("read pending provenance %s: %w", name, err)
		}
		normTS := FormatTimestamp(ev.PublishedAt)
		items = append(items, pendingItem{
			filename:    name,
			event:       ev,
			publishedTS: normTS,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].event.Generation != items[j].event.Generation {
			return items[i].event.Generation < items[j].event.Generation
		}
		if items[i].publishedTS != items[j].publishedTS {
			return items[i].publishedTS < items[j].publishedTS
		}
		return items[i].event.TxID < items[j].event.TxID
	})

	imported := 0
	for _, item := range items {
		ev := item.event
		subsJSON := "[]"
		routesJSON := "[]"
		poolsJSON := "[]"
		known := 0
		if ev.ProvenanceKnown && ev.ProvenanceID != "" {
			prov, err := store.ReadProvenance(s.stateRoot, ev.ProvenanceID)
			if err != nil {
				return imported, 0, fmt.Errorf("read provenance %s for tx %s: %w", ev.ProvenanceID, ev.TxID, err)
			}
			bSubs, err := json.Marshal(prov.Subscriptions)
			if err != nil {
				return imported, 0, err
			}
			bRoutes, err := json.Marshal(prov.Routes)
			if err != nil {
				return imported, 0, err
			}
			subsJSON = string(bSubs)
			routesJSON = string(bRoutes)
			if len(prov.Pools) > 0 {
				bPools, err := json.Marshal(prov.Pools)
				if err != nil {
					return imported, 0, err
				}
				poolsJSON = string(bPools)
			}
			known = 1
		}

		tx, err := s.writerDB.BeginTx(ctx, nil)
		if err != nil {
			return imported, 0, err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO publication_provenance (
				tx_id, generation, snapshot_id, provenance_id, published_at,
				provenance_known, subscriptions_json, routes_json, pools_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(tx_id) DO NOTHING
		`, ev.TxID, ev.Generation, ev.SnapshotID, ev.ProvenanceID, item.publishedTS, known, subsJSON, routesJSON, poolsJSON)
		if err != nil {
			_ = tx.Rollback()
			return imported, 0, fmt.Errorf("insert publication_provenance tx %s: %w", ev.TxID, err)
		}
		rows, _ := res.RowsAffected()
		if rows > 0 {
			if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
				_ = tx.Rollback()
				return imported, 0, err
			}
		}
		if err := tx.Commit(); err != nil {
			return imported, 0, fmt.Errorf("commit publication_provenance tx %s: %w", ev.TxID, err)
		}
		if rows > 0 {
			imported++
			s.MarkDirty()
		}
		// Unlink handoff + dir-fsync strictly AFTER SQLite commit.
		if err := store.RemovePendingEvent(s.stateRoot, item.filename); err != nil {
			return imported, 0, fmt.Errorf("remove imported provenance handoff %s: %w", item.filename, err)
		}
	}

	var maxSeq int64
	if err := s.writerDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(publication_seq), 0) FROM publication_provenance`).Scan(&maxSeq); err != nil {
		return imported, 0, err
	}
	return imported, maxSeq, nil
}

// ImportPendingRollbacks imports all durable <state>/pending-events/rollback-*.json
// handoffs idempotently into SQLite (via ON CONFLICT(source_key) DO NOTHING),
// unlinking each handoff file (with parent dir fsync) ONLY AFTER SQLite commit.
func ImportPendingRollbacks(ctx context.Context, s *Store, recorder RollbackRecorderTx) (int, error) {
	if s == nil || s.writerDB == nil || s.stateRoot == nil {
		return 0, errors.New("telemetry store is closed")
	}
	names, err := store.ListPendingEvents(s.stateRoot, "rollback-")
	if err != nil {
		return 0, fmt.Errorf("list pending rollback handoffs: %w", err)
	}

	type pendingItem struct {
		filename   string
		event      store.PendingRollbackEvent
		occurredTS string
		occurredAt time.Time
	}
	items := make([]pendingItem, 0, len(names))
	for _, name := range names {
		ev, err := store.ReadPendingRollbackEvent(s.stateRoot, name)
		if err != nil {
			return 0, fmt.Errorf("read pending rollback %s: %w", name, err)
		}
		completed := ev.CompletedAt.UTC()
		if completed.IsZero() {
			completed = time.Now().UTC()
		}
		items = append(items, pendingItem{
			filename:   name,
			event:      ev,
			occurredTS: FormatTimestamp(completed),
			occurredAt: completed,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].occurredTS != items[j].occurredTS {
			return items[i].occurredTS < items[j].occurredTS
		}
		return items[i].event.TxID < items[j].event.TxID
	})

	imported := 0
	for _, item := range items {
		ev := item.event
		tx, err := s.writerDB.BeginTx(ctx, nil)
		if err != nil {
			return imported, err
		}

		var inserted bool
		if recorder != nil {
			inserted, err = recorder(ctx, tx, ev)
		} else {
			inserted, err = defaultRecordRollbackTx(ctx, tx, ev, item.occurredTS)
		}
		if err != nil {
			_ = tx.Rollback()
			return imported, fmt.Errorf("record rollback tx %s: %w", ev.TxID, err)
		}
		if inserted {
			obsAt := item.occurredAt
			if _, err := BumpCommitSeqTx(ctx, tx, &obsAt, true); err != nil {
				_ = tx.Rollback()
				return imported, err
			}
		}
		if err := tx.Commit(); err != nil {
			return imported, fmt.Errorf("commit rollback tx %s: %w", ev.TxID, err)
		}
		if inserted {
			imported++
			s.MarkDirty()
		}
		if err := store.RemovePendingEvent(s.stateRoot, item.filename); err != nil {
			return imported, fmt.Errorf("remove imported rollback handoff %s: %w", item.filename, err)
		}
	}
	return imported, nil
}

// ImportPendingStops closes segments for confirmed core stops and removes the
// corresponding handoffs after the SQLite commit. The count includes only
// newly closed segments.
func ImportPendingStops(ctx context.Context, state *store.Root, s *Store) (int, error) {
	if s == nil || s.writerDB == nil || state == nil {
		return 0, errors.New("telemetry store is closed")
	}
	events, err := store.ListPendingStopEvents(state)
	if err != nil {
		return 0, fmt.Errorf("list pending stop handoffs: %w", err)
	}
	imported := 0
	for _, ev := range events {
		closed, err := importPendingStop(ctx, s, ev)
		if err != nil {
			return imported, fmt.Errorf("import stop handoff %s: %w", ev.TxID, err)
		}
		if closed {
			imported++
			s.MarkDirty()
		}
		if err := store.RemovePendingStopEvent(state, ev.TxID); err != nil && !errors.Is(err, os.ErrNotExist) {
			return imported, fmt.Errorf("remove imported stop handoff %s: %w", ev.TxID, err)
		}
	}
	return imported, nil
}

func importPendingStop(ctx context.Context, s *Store, ev store.PendingStopEvent) (bool, error) {
	stoppedAt, err := time.Parse(time.RFC3339Nano, ev.StoppedAt)
	if err != nil {
		return false, err
	}
	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	segment, err := loadOpenSegment(ctx, tx, &CoreIdentity{BootID: ev.BootID, PID: ev.PID, Starttime: ev.Starttime})
	if err != nil {
		return false, err
	}
	if segment.id != 0 {
		if err := closeStoppedSegmentTx(ctx, tx, segment, stoppedAt); err != nil {
			return false, err
		}
		if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return segment.id != 0, nil
}

func defaultRecordRollbackTx(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent, ts string) (bool, error) {
	sourceKey := "automatic_rollback:" + ev.TxID
	var existing string
	err := tx.QueryRowContext(ctx, `SELECT event_id FROM events WHERE source_key = ?`, sourceKey).Scan(&existing)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	occID, err := randomHexID("occ_")
	if err != nil {
		return false, err
	}
	evtID, err := randomHexID("evt_")
	if err != nil {
		return false, err
	}
	summary := fmt.Sprintf("Automatic rollback restored LKG snapshot %s after %s failed", ev.SnapshotID, ev.Operation)
	if ev.SnapshotID == "" {
		summary = fmt.Sprintf("Automatic rollback isolated managed core after %s failed", ev.Operation)
	}
	errMsg := ""
	errCode := ""
	if ev.Error != nil {
		errCode = ev.Error.Code
		errMsg = store.Redact(ev.Error.Message)
	}
	ctxBytes, err := json.Marshal(map[string]any{
		"tx_id":                ev.TxID,
		"operation":            ev.Operation,
		"outcome":              ev.Outcome,
		"recovered_on_startup": ev.RecoveredOnStartup,
		"generation":           ev.Generation,
		"snapshot_id":          ev.SnapshotID,
		"previous_snapshot_id": ev.PreviousSnapshotID,
		"error_code":           errCode,
		"error_message":        errMsg,
	})
	if err != nil {
		return false, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incidents (
			occurrence_id, incident_key, event_type, severity,
			scope_kind, scope_name, affected_routes_json, state,
			superseded_by_occurrence_id, occurrence_count, last_source_key,
			first_seen_at, last_seen_at, resolved_at
		) VALUES (?, ?, 'apply_rolled_back', 'warning', 'core', 'core', '[]', 'completed', NULL, 1, ?, ?, ?, ?)
	`, occID, sourceKey, sourceKey, ts, ts, ts); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(incident_key, source_key) DO NOTHING
	`, sourceKey, sourceKey, occID, ts); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES (?, ?, ?, 'completed', 'apply_rolled_back', 'warning', 'core', 'core', ?, ?, 'hoopa status', 'hoopa doctor', ?)
		ON CONFLICT(source_key) DO NOTHING
	`, evtID, sourceKey, occID, summary, string(ctxBytes), ts)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows > 0, nil
}

func randomHexID(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}
