package meter

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// CoreIdentity identifies a verified process independently of its wall-clock start.
type CoreIdentity struct {
	BootID        string
	PID           int
	Starttime     uint64
	CoreStartedAt time.Time
}

// ObservedConnection contains the counters and resolved attribution of a live connection.
type ObservedConnection struct {
	ConnID, ConnStart                     string
	Upload, Download                      uint64
	RouteName, SubscriptionName, PoolName string
	RegistrationID, ProcessName           string
	Domain, NodeName, TrafficClass        string
}

// TickInput is one validated controller sample and its collection context.
type TickInput struct {
	Core                       CoreIdentity
	ObservedAt                 time.Time
	UploadTotal, DownloadTotal uint64
	Connections                []ObservedConnection
	PubSeqBefore, PubSeqAfter  int64
	ProvenanceKnown            bool
	InterruptionReason         string
	MeteringCfg                store.EffectiveMeteringConfig
	HealthRefreshConfig        *store.EffectiveHealthRefreshConfig
	IncidentSink               IncidentSink

	// A zero previous sequence uses the stored sequence for the same core.
	PrevPublicationSeq, PublicationSeq int64
	// A closing frame from the old publication leaves the boundary pending
	// until a fresh frame under the replacement publication commits.
	DeferPubBoundary bool

	// An expected value of zero matches the absence of an active segment.
	ExpectedSegmentID, ExpectedCheckpointSeq *int64
}

// ErrCheckpointConflict indicates that the active checkpoint differs from the caller's expectation.
var ErrCheckpointConflict = errors.New("metering segment checkpoint changed")

// Reconciler serializes sample ingestion and interruption/segment transitions.
// Create one per collector lifetime so the first sample can detect daemon downtime.
type Reconciler struct {
	store *Store
	mu    sync.Mutex

	adopted              bool
	latchedInvalidSample bool
	txStageHook          func(stage string) error
}

func NewReconciler(s *Store) *Reconciler { return &Reconciler{store: s} }

// MarkInvalidSample latches an interruption without advancing any persisted checkpoint.
func (r *Reconciler) MarkInvalidSample() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.latchedInvalidSample = true
}

func (r *Reconciler) MarkControllerUnreachable() { r.MarkInvalidSample() }

func (r *Reconciler) IngestTick(ctx context.Context, input TickInput) error {
	return r.CommitTickTx(ctx, input)
}

type directionState struct {
	last, hwm  int64
	continuous bool
	openGap    sql.NullInt64
}

type segmentState struct {
	id, seq, starttime, lastCommittedPubSeq int64
	bootID                                  string
	pid                                     int
	startedAt, lastSample                   string
	directions                              [2]directionState
}

func loadActiveSegment(ctx context.Context, tx *sql.Tx) (segmentState, error) {
	return loadOpenSegment(ctx, tx, nil)
}

func loadOpenSegment(ctx context.Context, tx *sql.Tx, core *CoreIdentity) (segmentState, error) {
	var s segmentState
	u, d := &s.directions[0], &s.directions[1]
	query := `
		SELECT segment_id, checkpoint_seq, boot_id, pid, starttime, started_at, last_sample_at,
		       last_upload_total, last_download_total, upload_hwm, download_hwm,
		       upload_continuous, download_continuous, open_upload_gap_id, open_download_gap_id, last_committed_pub_seq
		FROM metering_segments WHERE end_reason = ''`
	var args []any
	if core != nil {
		starttime, err := Uint64ToInt64Checked(core.Starttime)
		if err != nil {
			// This identity cannot have a persisted segment.
			return s, nil
		}
		query += " AND boot_id = ? AND pid = ? AND starttime = ?"
		args = []any{core.BootID, core.PID, starttime}
	}
	err := tx.QueryRowContext(ctx, query+" ORDER BY segment_id DESC LIMIT 1", args...).
		Scan(&s.id, &s.seq, &s.bootID, &s.pid, &s.starttime, &s.startedAt, &s.lastSample,
			&u.last, &d.last, &u.hwm, &d.hwm, &u.continuous, &d.continuous, &u.openGap, &d.openGap, &s.lastCommittedPubSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return segmentState{}, nil
	}
	return s, err
}

type connKey struct{ id, start string }

type connectionCheckpoint struct {
	ObservedConnection
	bytes       [2]int64
	delta       [2]int64
	newObserved bool
}

func checkedCounters(up, down uint64) ([2]int64, error) {
	u, err := Uint64ToInt64Checked(up)
	if err != nil {
		return [2]int64{}, err
	}
	d, err := Uint64ToInt64Checked(down)
	return [2]int64{u, d}, err
}

func checkConnections(input []ObservedConnection) (map[connKey]connectionCheckpoint, error) {
	conns := make(map[connKey]connectionCheckpoint, len(input))
	for _, conn := range input {
		counts, err := checkedCounters(conn.Upload, conn.Download)
		if err != nil {
			return nil, err
		}
		started, err := ParseTimestamp(conn.ConnStart)
		if err != nil {
			return nil, fmt.Errorf("invalid metering sample conn_start: %w", err)
		}
		conn.ConnStart = FormatTimestamp(started)
		key := connKey{conn.ConnID, conn.ConnStart}
		if _, duplicate := conns[key]; duplicate {
			return nil, errors.New("duplicate metering connection identity")
		}
		switch conn.TrafficClass {
		case "proxied", "direct", "unattributed":
		default:
			conn.TrafficClass = "unattributed"
		}
		conns[key] = connectionCheckpoint{ObservedConnection: conn, bytes: counts}
	}
	return conns, nil
}

func loadConnectionCheckpoints(ctx context.Context, tx *sql.Tx, segmentID int64) (map[connKey]connectionCheckpoint, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT conn_id, conn_start, last_upload, last_download, route_name, subscription_name,
		       registration_id, process_name, domain, node_name, pool_name, traffic_class
		FROM conn_checkpoints WHERE segment_id = ?
	`, segmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	conns := make(map[connKey]connectionCheckpoint)
	for rows.Next() {
		var key connKey
		var conn connectionCheckpoint
		if err := rows.Scan(&key.id, &key.start, &conn.bytes[0], &conn.bytes[1], &conn.RouteName,
			&conn.SubscriptionName, &conn.RegistrationID, &conn.ProcessName, &conn.Domain,
			&conn.NodeName, &conn.PoolName, &conn.TrafficClass); err != nil {
			return nil, err
		}
		conn.ConnID, conn.ConnStart = key.id, key.start
		conns[key] = conn
	}
	return conns, rows.Err()
}

func saveConnectionCheckpoints(ctx context.Context, tx *sql.Tx, segmentID int64, current, previous map[connKey]connectionCheckpoint) error {
	for key := range previous {
		if _, live := current[key]; live {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM conn_checkpoints WHERE segment_id = ? AND conn_id = ? AND conn_start = ?
		`, segmentID, key.id, key.start); err != nil {
			return err
		}
	}
	if len(current) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO conn_checkpoints (
			segment_id, conn_id, conn_start, last_upload, last_download, route_name, subscription_name,
			registration_id, process_name, domain, node_name, pool_name, traffic_class
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(segment_id, conn_id, conn_start) DO UPDATE SET
			last_upload = excluded.last_upload, last_download = excluded.last_download,
			route_name = excluded.route_name, subscription_name = excluded.subscription_name,
			registration_id = excluded.registration_id, process_name = excluded.process_name,
			domain = excluded.domain, node_name = excluded.node_name, pool_name = excluded.pool_name,
			traffic_class = excluded.traffic_class
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for key, c := range current {
		if _, err := stmt.ExecContext(ctx, segmentID, key.id, key.start, c.bytes[0], c.bytes[1],
			c.RouteName, c.SubscriptionName, c.RegistrationID, c.ProcessName, c.Domain, c.NodeName,
			c.PoolName, c.TrafficClass); err != nil {
			return err
		}
	}
	return nil
}

type gapDirection struct {
	continuous        bool
	start, end, bytes sql.NullInt64
}

func knownCounter(n int64) sql.NullInt64 { return sql.NullInt64{Int64: n, Valid: true} }

func insertGap(ctx context.Context, tx *sql.Tx, segmentID int64, start, end, reason string, directions [2]gapDirection) (int64, error) {
	u, d := directions[0], directions[1]
	if _, err := AddInt64Checked(u.bytes.Int64, d.bytes.Int64); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO telemetry_gaps (
			segment_id, start_at, end_at, reason, continuous_upload, continuous_download,
			start_upload_total, end_upload_total, gap_upload_bytes,
			start_download_total, end_download_total, gap_download_bytes
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, segmentID, start, end, reason, u.continuous, d.continuous, u.start, u.end, u.bytes, d.start, d.end, d.bytes)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// extendRegressionGap only updates a direction's dedicated regression row.
func extendRegressionGap(ctx context.Context, tx *sql.Tx, id int64, end string) (string, error) {
	err := tx.QueryRowContext(ctx, `
		UPDATE telemetry_gaps SET end_at = MAX(end_at, ?) WHERE gap_id = ? AND reason = 'counter_regressed'
		RETURNING end_at
	`, end, id).Scan(&end)
	return end, err
}

type gapChanges struct {
	segmentID int64
	latestEnd string
}

func (g *gapChanges) insert(ctx context.Context, tx *sql.Tx, start, end, reason string, directions [2]gapDirection) error {
	_, err := insertGap(ctx, tx, g.segmentID, start, end, reason, directions)
	g.latestEnd = max(g.latestEnd, end)
	return err
}

func (g *gapChanges) trackRegression(ctx context.Context, tx *sql.Tx, dir int, state *directionState, start, end string) error {
	if state.openGap.Valid {
		actualEnd, err := extendRegressionGap(ctx, tx, state.openGap.Int64, end)
		g.latestEnd = max(g.latestEnd, actualEnd)
		return err
	}
	var gap [2]gapDirection
	gap[1-dir] = gapDirection{continuous: true, bytes: knownCounter(0)}
	id, err := insertGap(ctx, tx, g.segmentID, start, end, "counter_regressed", gap)
	if err != nil {
		return err
	}
	state.openGap = knownCounter(id)
	g.latestEnd = max(g.latestEnd, end)
	return nil
}

func (g *gapChanges) resume(ctx context.Context, tx *sql.Tx, s *segmentState, counters [2]int64, now, reason string) error {
	var frozen [2]gapDirection
	for dir, next := range counters {
		state := &s.directions[dir]
		frozen[dir] = gapDirection{start: knownCounter(state.last), end: knownCounter(next)}
		switch {
		case state.continuous && next >= state.hwm:
			frozen[dir].continuous = true
			frozen[dir].bytes = knownCounter(next - state.hwm)
			state.hwm = next
		default:
			if err := g.trackRegression(ctx, tx, dir, state, now, now); err != nil {
				return err
			}
			state.continuous = next > state.hwm
			if state.continuous {
				frozen[dir].bytes = knownCounter(next - state.hwm)
				state.hwm = next
				state.openGap = sql.NullInt64{}
			}
		}
		state.last = next
	}
	return g.insert(ctx, tx, min(s.lastSample, now), max(s.lastSample, now), reason, frozen)
}

func (g *gapChanges) reconcileCounters(ctx context.Context, tx *sql.Tx, s *segmentState, counters [2]int64, start, end string) (delta [2]int64, attributable [2]bool, err error) {
	for dir, next := range counters {
		state := &s.directions[dir]
		if !state.continuous || next < state.last {
			if err := g.trackRegression(ctx, tx, dir, state, start, end); err != nil {
				return delta, attributable, err
			}
			state.continuous = next > state.hwm
			if state.continuous {
				delta[dir] = next - state.hwm
				state.hwm = next
				state.openGap = sql.NullInt64{}
			}
		} else {
			delta[dir] = next - state.last
			attributable[dir] = true
			state.hwm = next
		}
		state.last = next
	}
	return delta, attributable, nil
}

func missingDimension(value string) bool { return value == "" || value == "unknown" }

func attributeTick(coreDelta [2]int64, attributable [2]bool, current, previous map[connKey]connectionCheckpoint, crossing, rebaseline bool) ([]usageDelta, bool) {
	residual := coreDelta
	var skew [2]bool
	for key, conn := range current {
		if old, found := previous[key]; found {
			fresh := conn.ObservedConnection
			conn.ObservedConnection = old.ObservedConnection
			if !crossing {
				if missingDimension(conn.ProcessName) && !missingDimension(fresh.ProcessName) {
					conn.ProcessName = fresh.ProcessName
				}
				if missingDimension(conn.Domain) && !missingDimension(fresh.Domain) {
					conn.Domain = fresh.Domain
				}
				if missingDimension(conn.NodeName) && !missingDimension(fresh.NodeName) {
					conn.NodeName = fresh.NodeName
				}
				if missingDimension(conn.PoolName) && !missingDimension(fresh.PoolName) {
					conn.PoolName = fresh.PoolName
				}
			}
			if !rebaseline {
				for dir, count := range conn.bytes {
					conn.bytes[dir] = max(count, old.bytes[dir])
					if !attributable[dir] || skew[dir] || count <= old.bytes[dir] {
						continue
					}
					delta := count - old.bytes[dir]
					if delta > residual[dir] {
						skew[dir] = true
						residual[dir] = coreDelta[dir]
						continue
					}
					residual[dir] -= delta
					conn.delta[dir] = delta
				}
			}
		} else if crossing {
			conn.ObservedConnection = ObservedConnection{TrafficClass: "unattributed"}
		} else if !rebaseline {
			conn.newObserved = true
		}
		current[key] = conn
	}

	deltas := make([]usageDelta, 0, len(current)+1)
	for _, conn := range current {
		for dir := range skew {
			if skew[dir] {
				conn.delta[dir] = 0
			}
		}
		var conns int64
		if conn.newObserved {
			conns = 1
		}
		if conn.delta != [2]int64{} || conns > 0 {
			deltas = append(deltas, usageDelta{connection: conn.ObservedConnection, bytes: conn.delta, conns: conns})
		}
	}
	ambiguous := crossing || skew[0] || skew[1]
	if residual != [2]int64{} || ambiguous {
		deltas = append(deltas, usageDelta{
			connection: ObservedConnection{TrafficClass: "unattributed"},
			bytes:      residual, ambiguous: ambiguous,
		})
	}
	return deltas, ambiguous
}

func closeSegmentTx(ctx context.Context, tx *sql.Tx, s segmentState, reason string, unknownTail bool, endedAt string) error {
	for _, direction := range s.directions {
		if direction.openGap.Valid {
			if _, err := extendRegressionGap(ctx, tx, direction.openGap.Int64, s.lastSample); err != nil {
				return err
			}
		}
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE metering_segments SET end_reason = ?, unseen_tail_unknown = ?, ended_at = NULLIF(?, ''),
		       open_upload_gap_id = NULL, open_download_gap_id = NULL
		WHERE segment_id = ? AND checkpoint_seq = ? AND end_reason = ''
	`, reason, unknownTail, endedAt, s.id, s.seq)
	if err := checkSegmentUpdate(res, err); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM conn_checkpoints WHERE segment_id = ?`, s.id)
	return err
}

func checkSegmentUpdate(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		err = ErrCheckpointConflict
	}
	return err
}

func closeStoppedSegmentTx(ctx context.Context, tx *sql.Tx, s segmentState, stopTime time.Time) error {
	stop := FormatTimestamp(stopTime)
	start := s.lastSample
	if start == "" {
		start = s.startedAt
	}
	if err := closeSegmentTx(ctx, tx, s, "core_stopped", true, stop); err != nil {
		return err
	}
	if stop < start {
		if _, err := insertGap(ctx, tx, s.id, stop, start, "clock_step", [2]gapDirection{}); err != nil {
			return err
		}
	}
	if _, err := insertGap(ctx, tx, s.id, min(start, stop), stop, "core_replaced_tail", [2]gapDirection{}); err != nil {
		return err
	}
	return markQuotaCoverageTx(ctx, tx, max(start, stop))
}

// CloseActiveSegment closes the active segment and records any unverified
// tail through a confirmed explicit stop.
func (r *Reconciler) CloseActiveSegment(ctx context.Context, reason string, stopTime time.Time) error {
	if reason != "core_stopped" && reason != "core_restarted" {
		return fmt.Errorf("invalid clean metering segment end reason %q", reason)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.store.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s, err := loadActiveSegment(ctx, tx)
	if err != nil || s.id == 0 {
		return err
	}
	if reason == "core_stopped" {
		err = closeStoppedSegmentTx(ctx, tx, s, stopTime)
	} else {
		err = closeSegmentTx(ctx, tx, s, reason, false, "")
	}
	if err != nil {
		return err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.store.MarkDirty()
	return nil
}

func (r *Reconciler) stage(stage string) error {
	if r.txStageHook == nil {
		return nil
	}
	return r.txStageHook(stage)
}

// CommitTickTx reconciles and commits one sample, including every derived aggregate.
func (r *Reconciler) CommitTickTx(ctx context.Context, input TickInput) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	counts, err := checkedCounters(input.UploadTotal, input.DownloadTotal)
	if err != nil {
		r.latchedInvalidSample = true
		return err
	}
	conns, err := checkConnections(input.Connections)
	if err != nil {
		r.latchedInvalidSample = true
		return err
	}
	starttime, err := Uint64ToInt64Checked(input.Core.Starttime)
	if err != nil {
		return err
	}

	tx, err := r.store.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s, err := loadActiveSegment(ctx, tx)
	if err != nil {
		return err
	}
	if (input.ExpectedSegmentID != nil && *input.ExpectedSegmentID != s.id) ||
		(input.ExpectedCheckpointSeq != nil && *input.ExpectedCheckpointSeq != s.seq) {
		return ErrCheckpointConflict
	}
	sameCore := s.id != 0 && s.bootID == input.Core.BootID && s.pid == input.Core.PID && s.starttime == starttime
	var committedPubSeq int64
	if sameCore {
		committedPubSeq = s.lastCommittedPubSeq
	}
	prevPubSeq := input.PrevPublicationSeq
	if prevPubSeq == 0 {
		prevPubSeq = committedPubSeq
	}
	// Upgraded segments can have checkpoints without a publication sequence.
	// Fence unseen connections until the first frame establishes that sequence.
	crossing := input.DeferPubBoundary ||
		(input.PublicationSeq > 0 && prevPubSeq != input.PublicationSeq && (prevPubSeq > 0 || sameCore))
	if input.PubSeqBefore > 0 || input.PubSeqAfter > 0 {
		// A publication can settle after the caller sampled its after-sequence.
		var dbMaxPubSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(publication_seq), 0) FROM publication_provenance`).Scan(&dbMaxPubSeq); err != nil {
			return err
		}
		crossing = crossing || dbMaxPubSeq != input.PubSeqBefore || input.PubSeqAfter != input.PubSeqBefore
	}
	if input.DeferPubBoundary {
		if committedPubSeq == 0 && prevPubSeq > 0 {
			committedPubSeq = prevPubSeq
		}
	} else if input.PublicationSeq > 0 {
		committedPubSeq = input.PublicationSeq
	}

	now := FormatTimestamp(input.ObservedAt)
	coreStarted := FormatTimestamp(input.Core.CoreStartedAt)
	gaps := gapChanges{segmentID: s.id}
	start := now
	if s.id != 0 {
		start = min(s.lastSample, now)
		if now < s.lastSample {
			if err := gaps.insert(ctx, tx, now, s.lastSample, "clock_step", [2]gapDirection{}); err != nil {
				return err
			}
		}
	}

	tick := tickAggregates{
		startedAt: start, observedAt: input.ObservedAt, provenanceKnown: input.ProvenanceKnown,
		cardinality: input.MeteringCfg.MaxCardinalityPerDay, stage: r.stage,
	}
	var previous map[connKey]connectionCheckpoint
	var delta [2]int64
	var attributable [2]bool
	rebaseline := !sameCore
	if !sameCore {
		if s.id != 0 {
			if err := closeSegmentTx(ctx, tx, s, "core_replaced", true, ""); err != nil {
				return err
			}
			if err := gaps.insert(ctx, tx, s.lastSample, max(s.lastSample, coreStarted), "core_replaced_tail", [2]gapDirection{}); err != nil {
				return err
			}
		}
		tick.startedAt = now
		res, err := tx.ExecContext(ctx, `
			INSERT INTO metering_segments (
				boot_id, pid, starttime, core_started_at, started_at, last_sample_at, checkpoint_seq,
				last_upload_total, last_download_total, upload_hwm, download_hwm, upload_continuous, download_continuous,
				last_committed_pub_seq
			) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 1, 1, ?)
		`, input.Core.BootID, input.Core.PID, starttime, coreStarted, now, now,
			counts[0], counts[1], counts[0], counts[1], committedPubSeq)
		if err != nil {
			return err
		}
		gaps.segmentID, err = res.LastInsertId()
		if err != nil {
			return err
		}
		if counts != [2]int64{} {
			var initial [2]gapDirection
			for dir, count := range counts {
				initial[dir] = gapDirection{true, knownCounter(0), knownCounter(count), knownCounter(count)}
			}
			if err := gaps.insert(ctx, tx, min(coreStarted, now), now, "core_pre_adoption", initial); err != nil {
				return err
			}
		}
	} else {
		previous, err = loadConnectionCheckpoints(ctx, tx, s.id)
		if err != nil {
			return err
		}
		reason := input.InterruptionReason
		switch {
		case r.latchedInvalidSample:
			reason = "controller_unreachable"
		case reason == "" && !r.adopted:
			reason = "daemon_downtime"
		}
		if reason != "" {
			rebaseline = true
			if err := gaps.resume(ctx, tx, &s, counts, now, reason); err != nil {
				return err
			}
		} else {
			delta, attributable, err = gaps.reconcileCounters(ctx, tx, &s, counts, start, now)
			if err != nil {
				return err
			}
			if _, err := AddInt64Checked(delta[0], delta[1]); err != nil {
				return err
			}
		}

		u, d := s.directions[0], s.directions[1]
		result, err := tx.ExecContext(ctx, `
			UPDATE metering_segments SET checkpoint_seq = checkpoint_seq + 1, last_sample_at = ?,
				last_upload_total = ?, last_download_total = ?, upload_hwm = ?, download_hwm = ?,
				upload_continuous = ?, download_continuous = ?, open_upload_gap_id = ?, open_download_gap_id = ?,
				last_committed_pub_seq = ?
			WHERE segment_id = ? AND checkpoint_seq = ? AND end_reason = ''
		`, now, u.last, d.last, u.hwm, d.hwm, u.continuous, d.continuous, u.openGap, d.openGap, committedPubSeq, s.id, s.seq)
		if err := checkSegmentUpdate(result, err); err != nil {
			return err
		}
	}
	if err := r.stage("metering_segments"); err != nil {
		return err
	}
	if err := r.stage("telemetry_gaps"); err != nil {
		return err
	}
	tick.deltas, tick.ambiguous = attributeTick(delta, attributable, conns, previous, crossing, rebaseline)
	if err := saveConnectionCheckpoints(ctx, tx, gaps.segmentID, conns, previous); err != nil {
		return err
	}
	if err := r.stage("conn_checkpoints"); err != nil {
		return err
	}
	tick.segmentID = gaps.segmentID
	tick.gapEnd = gaps.latestEnd
	if err := RecordTickAggregatesTx(ctx, tx, tick); err != nil {
		return err
	}
	if input.HealthRefreshConfig != nil || input.IncidentSink != nil {
		checkpointSeq := int64(1)
		if sameCore {
			checkpointSeq = s.seq + 1
		}
		if err := evaluateTickThresholds(ctx, tx, tick, checkpointSeq, input); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE snapshot_meta SET metering_started_at = COALESCE(metering_started_at, ?),
		     metering_last_observed_at = MAX(COALESCE(metering_last_observed_at, ''), ?)
		WHERE id = 1
	`, now, now); err != nil {
		return err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, &input.ObservedAt, true); err != nil {
		return err
	}
	if err := r.stage("snapshot_meta"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.adopted = true
	r.latchedInvalidSample = false
	r.store.MarkDirty()
	return nil
}

func evaluateTickThresholds(ctx context.Context, tx *sql.Tx, tick tickAggregates, checkpointSeq int64, input TickInput) error {
	registrations := make(map[string]struct{})
	for _, delta := range tick.deltas {
		c := delta.connection
		if c.TrafficClass == "proxied" && c.RegistrationID != "" && delta.bytes != [2]int64{} {
			registrations[c.RegistrationID] = struct{}{}
		}
	}
	if len(registrations) == 0 {
		return nil
	}
	cfg, err := readHealthRefreshConfigTx(ctx, tx, input.HealthRefreshConfig)
	if err != nil {
		return err
	}
	source := fmt.Sprintf("meter_tick:%d:%d", tick.segmentID, checkpointSeq)
	sink := incidentSinkOrLocal(input.IncidentSink)
	regIDs := make([]string, 0, len(registrations))
	for registrationID := range registrations {
		regIDs = append(regIDs, registrationID)
	}
	sort.Strings(regIDs)
	for _, registrationID := range regIDs {
		rows, err := readHealthSubscriptions(ctx, tx, "", registrationID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			// accumulateQuota only adds to an active baseline when the full
			// delta interval starts strictly after the baseline's fetch time.
			fetched := row.Quota.SnapshotFetchedAt
			if fetched == nil || tick.startedAt <= FormatTimestamp(*fetched) {
				continue
			}
			if _, err := row.evaluateThresholds(ctx, tx, cfg, sink, tick.observedAt, source, false, false); err != nil {
				return err
			}
		}
	}
	return nil
}
