package meter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/store"
)

// OutageRoundRecord is a persisted round. Epoch and target data are available
// to Go callers, while the health-check API carries the diagnostic tuple.
type OutageRoundRecord struct {
	RoundID            int64    `json:"round_id"`
	TriggerKind        string   `json:"trigger_kind"`
	StartedAt          string   `json:"started_at"`
	CompletedAt        *string  `json:"completed_at"`
	EpochKey           string   `json:"-"`
	QualifyingTargets  []string `json:"-"`
	ExecutionStatus    string   `json:"execution_status"`
	DirectCheckOutcome string   `json:"direct_check_outcome"`
	Outcome            string   `json:"outcome"`
}

type OutageCommitRequest struct {
	Inventory health.OutageInventory
	// InventoryCapturedAt dates the route observations in a capacity skip.
	// If zero, settlement uses StartedAt, then CompletedAt.
	InventoryCapturedAt time.Time
	// RouteCapturedAt overrides InventoryCapturedAt for rechecked routes in a capacity skip.
	RouteCapturedAt    map[string]time.Time
	Config             store.EffectiveHealthOutageConfig
	TriggerKind        string
	StartedAt          time.Time
	CompletedAt        time.Time
	EpochKey           string
	CurrentEpochKey    string
	MissedCadenceGap   bool
	QualifyingTargets  []string
	ExecutionStatus    string
	DirectCheckOutcome string
	Outcome            string
	Probes             map[string]map[string]health.ProbeOutcome
	// Deprecated: CommitOutageRound always checks the publication sequence.
	CheckPubFence       bool
	StartPublicationSeq int64
	// RetiredRegistrations supplements the SQLite retirement fence with the
	// authoritative registration state captured by the caller.
	RetiredRegistrations map[string]bool
	// VerifyBeforeCommit checks live fences inside settlement without acquiring
	// the config lock or accessing the SQLite writer. It may run twice.
	VerifyBeforeCommit func(ctx context.Context) (stale bool, err error)
	// CheckInterrupted rechecks the round after acquiring the SQLite writer.
	CheckInterrupted func() bool
	// RefreshCompletedAt records settlement time after acquiring the writer and
	// checking for interruption, including when a round falls back to a diagnostic.
	RefreshCompletedAt bool
	// CommitFence runs at the final commit boundary for completed rounds. It
	// must either call commit synchronously and return its error with an empty
	// outcome, or return an error or diagnostic outcome without calling commit.
	CommitFence func(ctx context.Context, commit func() error) (abortOutcome string, err error)
}

type OutageCommitResult struct {
	Round               OutageRoundRecord
	CommitSeq           int64
	HasPartialStreak    bool
	PartialStreaksReset int64
	EventsEmitted       int
}

const outageRoundSelect = `
	SELECT round_id, trigger_kind, started_at, completed_at, epoch_key,
		qualifying_targets_json, execution_status, direct_check_outcome, outcome
	FROM outage_rounds`

// ReadOutageRoundByID returns the recorded round and reports sql.ErrNoRows if
// the ID is absent.
func ReadOutageRoundByID(ctx context.Context, db *sql.DB, roundID int64) (OutageRoundRecord, error) {
	return scanOutageRound(db.QueryRowContext(ctx, outageRoundSelect+" WHERE round_id = ?", roundID))
}

func scanOutageRound(row *sql.Row) (OutageRoundRecord, error) {
	var round OutageRoundRecord
	var started, targets string
	var completed sql.NullString
	if err := row.Scan(&round.RoundID, &round.TriggerKind, &started, &completed, &round.EpochKey, &targets,
		&round.ExecutionStatus, &round.DirectCheckOutcome, &round.Outcome); err != nil {
		return OutageRoundRecord{}, err
	}
	stamp, err := ParseTimestamp(started)
	if err != nil {
		return OutageRoundRecord{}, err
	}
	round.StartedAt = FormatWireTimestamp(stamp)
	round.CompletedAt, err = wireNullableTimestamp(completed)
	if err != nil {
		return OutageRoundRecord{}, err
	}
	if err := json.Unmarshal([]byte(targets), &round.QualifyingTargets); err != nil {
		return OutageRoundRecord{}, fmt.Errorf("decode qualifying targets: %w", err)
	}
	if round.QualifyingTargets == nil {
		round.QualifyingTargets = []string{}
	}
	return round, nil
}

// LoadOutageStatesTx reads verdicts and their authoritative incident liveness
// from one transaction. Subscription keys are immutable registration IDs.
func LoadOutageStatesTx(ctx context.Context, tx *sql.Tx) (routes, subs map[string]health.OutageTrackState, err error) {
	routes, subs, _, err = LoadOutageStatesWithPoolsTx(ctx, tx)
	return routes, subs, err
}

// LoadOutageStatesWithPoolsTx reads route, subscription, and pool outage states.
func LoadOutageStatesWithPoolsTx(ctx context.Context, tx *sql.Tx) (routes, subs, pools map[string]health.OutageTrackState, err error) {
	rows, err := tx.QueryContext(ctx, `
		WITH open_outages AS (
			SELECT scope_kind, scope_name FROM incidents
			WHERE state = 'open' AND (
				(scope_kind = 'route' AND incident_key = 'route_outage:' || scope_name) OR
				(scope_kind = 'subscription' AND incident_key = 'subscription_outage:' || scope_name) OR
				(scope_kind = 'pool' AND incident_key = 'pool_outage:' || scope_name)
			)
		)
		SELECT o.scope_kind, o.scope_name, o.availability_state, o.reason, o.epoch_key, o.candidate_digest, o.current_candidate_digest, o.consecutive_fail_rounds,
			o.first_fail_round_at, o.last_fail_round_at, COALESCE(o.last_round_id, 0), o.last_probe_at,
			EXISTS (SELECT 1 FROM open_outages AS i WHERE i.scope_kind = o.scope_kind AND i.scope_name = o.scope_name)
		FROM outage_state AS o
		UNION ALL
		SELECT i.scope_kind, i.scope_name, 'outage', 'all_candidates_failed', '', '', '', 0, NULL, NULL, 0, NULL, 1
		FROM open_outages AS i
		WHERE NOT EXISTS (
			SELECT 1 FROM outage_state AS o WHERE o.scope_kind = i.scope_kind AND o.scope_name = i.scope_name
		)
	`)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	routes = make(map[string]health.OutageTrackState)
	subs = make(map[string]health.OutageTrackState)
	pools = make(map[string]health.OutageTrackState)
	for rows.Next() {
		var kind, name string
		var firstFail, lastFail, probe sql.NullString
		var state health.OutageTrackState
		if err := rows.Scan(&kind, &name, &state.State, &state.Reason, &state.EpochKey, &state.CandidateDigest, &state.CurrentCandidateDigest, &state.ConsecutiveFailRounds,
			&firstFail, &lastFail, &state.LastRoundID, &probe, &state.Open); err != nil {
			return nil, nil, nil, err
		}
		if firstFail.Valid {
			state.FirstFailRoundAt, err = ParseTimestamp(firstFail.String)
			if err != nil {
				return nil, nil, nil, err
			}
		}
		if lastFail.Valid {
			state.LastFailRoundAt, err = ParseTimestamp(lastFail.String)
			if err != nil {
				return nil, nil, nil, err
			}
		}
		state.LastProbeAt, err = parseNullableHealthTime(probe)
		if err != nil {
			return nil, nil, nil, err
		}
		switch kind {
		case "route":
			routes[name] = state
		case "pool":
			pools[name] = state
		default:
			subs[name] = state
		}
	}
	return routes, subs, pools, rows.Err()
}

// PersistOverlapSkip records the incoming scheduled tick while the active
// round still holds admission. It uses the same atomic diagnostic path as an
// active round settlement.
func PersistOverlapSkip(ctx context.Context, s *Store, startedAt, completedAt time.Time, epochKey string, qualifyingTargets []string) (OutageRoundRecord, error) {
	return PersistOverlapSkipWithTrigger(ctx, s, "scheduled", startedAt, completedAt, epochKey, qualifyingTargets)
}

// PersistOverlapSkipWithTrigger records the incoming trigger while an active
// round holds admission.
func PersistOverlapSkipWithTrigger(ctx context.Context, s *Store, triggerKind string, startedAt, completedAt time.Time, epochKey string, qualifyingTargets []string) (OutageRoundRecord, error) {
	if triggerKind == "" {
		triggerKind = "scheduled"
	}
	result, err := commitOutageRound(ctx, s, OutageCommitRequest{
		TriggerKind: triggerKind, StartedAt: startedAt, CompletedAt: completedAt, EpochKey: epochKey,
		QualifyingTargets: qualifyingTargets, ExecutionStatus: "skipped_capacity",
		DirectCheckOutcome: "not_run", Outcome: "skipped_capacity",
	}, nil, true)
	return result.Round, err
}

// ResetPartialOutageStreaks resets and returns the number of partial streaks.
// A reset with no affected scopes leaves the round and snapshot history alone.
func ResetPartialOutageStreaks(ctx context.Context, s *Store, triggerKind, reason string, _ int, now time.Time) (int64, error) {
	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	count, err := resetPartialOutageStreaksTx(ctx, tx, reason)
	if err != nil || count == 0 {
		return 0, err
	}
	if triggerKind == "" {
		triggerKind = "scheduled"
	}
	if _, err := insertOutageRound(ctx, tx, OutageCommitRequest{
		TriggerKind: triggerKind, StartedAt: now, CompletedAt: now,
		ExecutionStatus: "interrupted", DirectCheckOutcome: "not_run", Outcome: "interrupted",
	}); err != nil {
		return 0, err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, &now, true); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.MarkDirty()
	return count, nil
}

func resetPartialOutageStreaksTx(ctx context.Context, tx *sql.Tx, reason string) (int64, error) {
	res, err := tx.ExecContext(ctx, `
		UPDATE outage_state AS o SET consecutive_fail_rounds = 0, availability_state = 'unknown',
			reason = ?1, epoch_key = '', first_fail_round_at = NULL, last_fail_round_at = NULL
		WHERE o.consecutive_fail_rounds > 0
		  AND (?1 != 'skipped_capacity' OR o.availability_state != 'ineligible')
		  AND NOT EXISTS (
			SELECT 1 FROM incidents AS i
			WHERE i.incident_key = o.scope_kind || '_outage:' || o.scope_name AND i.state = 'open'
		  )
	`, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CommitOutageRound atomically settles the round under the daemon's existing
// outageCommitMu ordering and persists any resulting incidents through sink.
func CommitOutageRound(ctx context.Context, s *Store, req OutageCommitRequest, sink IncidentSink) (OutageCommitResult, error) {
	if req.Config.MinConsecutiveRounds <= 0 {
		req.Config.MinConsecutiveRounds = (store.Config{}).EffectiveHealth().Outage.MinConsecutiveRounds
	}
	return commitOutageRound(ctx, s, req, sink, false)
}

func commitOutageRound(ctx context.Context, s *Store, req OutageCommitRequest, sink IncidentSink, overlapSkip bool) (OutageCommitResult, error) {
	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return OutageCommitResult{}, err
	}
	defer tx.Rollback()
	epochChanged := req.Outcome == "epoch_changed" || req.CurrentEpochKey != "" && req.CurrentEpochKey != req.EpochKey
	if !overlapSkip {
		checkingInterruption := req.Outcome == "completed" && req.CheckInterrupted != nil
		interrupted := checkingInterruption && req.CheckInterrupted()
		if interrupted {
			req.ExecutionStatus, req.Outcome = "interrupted", "interrupted"
		}
		req.RefreshCompletedAt = req.RefreshCompletedAt || checkingInterruption
		if req.RefreshCompletedAt {
			req.CompletedAt = time.Now().UTC()
		}
		if interrupted {
			return settleOutageRoundTx(ctx, s, tx, req, sink)
		}
		var currentSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(publication_seq), 0) FROM publication_provenance`).Scan(&currentSeq); err != nil {
			return OutageCommitResult{}, err
		}
		epochChanged = epochChanged || currentSeq != req.StartPublicationSeq
	}
	if !epochChanged {
		epochChanged, err = hasRetiredOutageRegistration(ctx, tx, req.Inventory.Subscriptions, req.RetiredRegistrations)
		if err != nil {
			return OutageCommitResult{}, err
		}
	}
	if !overlapSkip && !epochChanged && req.VerifyBeforeCommit != nil {
		epochChanged, err = req.VerifyBeforeCommit(ctx)
		if err != nil {
			return OutageCommitResult{}, err
		}
	}
	if epochChanged {
		req.ExecutionStatus, req.Outcome = "epoch_changed", "epoch_changed"
	}
	return settleOutageRoundTx(ctx, s, tx, req, sink)
}

func settleOutageRoundTx(ctx context.Context, s *Store, tx *sql.Tx, req OutageCommitRequest, sink IncidentSink) (OutageCommitResult, error) {
	if !validOutageTuple(req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome) {
		return OutageCommitResult{}, fmt.Errorf("invalid outage round tuple %q/%q/%q", req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome)
	}
	round, err := insertOutageRound(ctx, tx, req)
	if err != nil {
		return OutageCommitResult{}, err
	}
	if err := updateOutageMonitoring(ctx, tx, req.CompletedAt, req.DirectCheckOutcome); err != nil {
		return OutageCommitResult{}, err
	}
	result := OutageCommitResult{Round: round}
	if req.Outcome == "completed" {
		qualified, err := commitOutageVerdicts(ctx, tx, req, &result, incidentSinkOrLocal(sink))
		if err != nil {
			return OutageCommitResult{}, err
		}
		if !qualified {
			req.ExecutionStatus, req.Outcome = "interrupted", "interrupted"
			if _, err := tx.ExecContext(ctx, `
				UPDATE outage_rounds SET execution_status = 'interrupted', outcome = 'interrupted' WHERE round_id = ?
			`, round.RoundID); err != nil {
				return OutageCommitResult{}, err
			}
			result.Round.ExecutionStatus, result.Round.Outcome = req.ExecutionStatus, req.Outcome
		}
	}
	if req.Outcome != "completed" {
		result.PartialStreaksReset, err = resetPartialOutageStreaksTx(ctx, tx, req.Outcome)
		if err != nil {
			return OutageCommitResult{}, err
		}
	}
	if req.Outcome == "skipped_capacity" {
		capturedAt := req.InventoryCapturedAt
		if capturedAt.IsZero() {
			capturedAt = req.StartedAt
		}
		if capturedAt.IsZero() {
			capturedAt = req.CompletedAt
		}
		inventory, _, err := reconcileOutageRouteObservations(ctx, tx, req.Inventory, capturedAt, req.RouteCapturedAt, true)
		if err != nil {
			return OutageCommitResult{}, err
		}
		if err := markSkippedOutageScopesTx(ctx, tx, inventory); err != nil {
			return OutageCommitResult{}, err
		}
	} else if req.ExecutionStatus == "completed" {
		stamp := FormatTimestamp(req.CompletedAt)
		for _, route := range req.Inventory.Routes {
			if _, err := upsertOutageRouteInventory(ctx, tx, route, stamp, true); err != nil {
				return OutageCommitResult{}, err
			}
		}
		if _, err := syncPoolInventoryTx(ctx, tx, req.Inventory.Pools, stamp); err != nil {
			return OutageCommitResult{}, err
		}
	}
	result.CommitSeq, err = BumpCommitSeqTx(ctx, tx, &req.CompletedAt, true)
	if err != nil {
		return OutageCommitResult{}, err
	}
	abortOutcome, err := commitOutageTx(ctx, tx, req)
	if err != nil {
		return OutageCommitResult{}, err
	}
	if abortOutcome != "" {
		if abortOutcome != "epoch_changed" && abortOutcome != "interrupted" {
			return OutageCommitResult{}, fmt.Errorf("invalid outage commit fence outcome %q", abortOutcome)
		}
		if err := tx.Rollback(); err != nil {
			return OutageCommitResult{}, err
		}
		// The final fence already decided the outcome. Persist it in a fresh
		// transaction once the provisional verdicts have been rolled back.
		diagnosticTx, err := s.writerDB.BeginTx(ctx, nil)
		if err != nil {
			return OutageCommitResult{}, err
		}
		defer diagnosticTx.Rollback()
		if req.RefreshCompletedAt {
			req.CompletedAt = time.Now().UTC()
		}
		req.ExecutionStatus, req.Outcome = abortOutcome, abortOutcome
		return settleOutageRoundTx(ctx, s, diagnosticTx, req, sink)
	}
	s.MarkDirty()
	return result, nil
}

func commitOutageTx(ctx context.Context, tx *sql.Tx, req OutageCommitRequest) (string, error) {
	if req.Outcome != "completed" {
		return "", tx.Commit()
	}
	if req.VerifyBeforeCommit != nil {
		stale, err := req.VerifyBeforeCommit(ctx)
		if err != nil {
			return "", err
		}
		if stale {
			return "epoch_changed", nil
		}
	}
	if req.CommitFence != nil {
		return req.CommitFence(ctx, tx.Commit)
	}
	return "", tx.Commit()
}

func upsertOutageRouteInventory(ctx context.Context, tx *sql.Tx, route health.OutageRoute, stamp string, refreshTimestamp bool) (bool, error) {
	query := `
		INSERT INTO route_inventory_snapshot (route_name, route_type, status, reason, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (route_name) DO UPDATE SET
			route_type = excluded.route_type, status = excluded.status, reason = excluded.reason, updated_at = excluded.updated_at
		WHERE route_type != excluded.route_type OR status != excluded.status OR reason != excluded.reason
	`
	if refreshTimestamp {
		query = `
			INSERT INTO route_inventory_snapshot (route_name, route_type, status, reason, updated_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (route_name) DO UPDATE SET
				route_type = excluded.route_type, status = excluded.status, reason = excluded.reason, updated_at = excluded.updated_at
			WHERE route_type != excluded.route_type OR status != excluded.status OR reason != excluded.reason OR updated_at < excluded.updated_at
		`
	}
	res, err := tx.ExecContext(ctx, query, route.Name, route.Type, route.Status, route.Reason, stamp)
	if err != nil {
		return false, err
	}
	count, err := res.RowsAffected()
	return count > 0, err
}

func reconcileOutageRouteObservations(ctx context.Context, tx *sql.Tx, inv health.OutageInventory, capturedAt time.Time, routeCapturedAt map[string]time.Time, refreshTimestamp bool) (health.OutageInventory, bool, error) {
	// Use the same observations for both the route and subscription verdicts.
	if inv.Routes != nil {
		r := make([]health.OutageRoute, len(inv.Routes))
		copy(r, inv.Routes)
		inv.Routes = r
	}
	changed := false
	for i, route := range inv.Routes {
		observedAt := routeCapturedAt[route.Name]
		if observedAt.IsZero() {
			observedAt = capturedAt
		}
		stamp := FormatTimestamp(observedAt)
		var status, reason string
		err := tx.QueryRowContext(ctx, `
			SELECT status, reason FROM route_inventory_snapshot WHERE route_name = ? AND updated_at > ?
		`, route.Name, stamp).Scan(&status, &reason)
		if err == nil {
			inv.Routes[i].Status, inv.Routes[i].Reason = status, reason
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return inv, false, err
		}
		updated, err := upsertOutageRouteInventory(ctx, tx, route, stamp, refreshTimestamp)
		if err != nil {
			return inv, false, err
		}
		changed = changed || updated
	}
	return inv, changed, nil
}

func markSkippedOutageScopesTx(ctx context.Context, tx *sql.Tx, inv health.OutageInventory) error {
	if len(inv.Routes) == 0 && len(inv.Subscriptions) == 0 {
		// An overlap skip has no captured inventory. Use the stored eligibility.
		_, err := tx.ExecContext(ctx, `
			UPDATE outage_state AS o SET availability_state = 'unknown', reason = 'skipped_capacity',
				consecutive_fail_rounds = 0, epoch_key = '', first_fail_round_at = NULL, last_fail_round_at = NULL
			WHERE o.availability_state != 'ineligible'
				AND NOT EXISTS (
					SELECT 1 FROM incidents AS i
					WHERE i.incident_key = o.scope_kind || '_outage:' || o.scope_name AND i.state = 'open'
				)
		`)
		return err
	}
	inv = outageInventoryWithDigests(inv)
	eligibility := health.ReconcileOutageInventory(inv, nil, nil)
	bindCurrentOutageDigests(inv, eligibility)
	partial, err := partialOutageSubscriptions(ctx, tx, inv, eligibility)
	if err != nil {
		return err
	}
	upsert := func(kind, name string, state health.OutageTrackState, partial bool) error {
		if state.State != "ineligible" {
			state.State, state.Reason = "unknown", "skipped_capacity"
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO outage_state (scope_kind, scope_name, availability_state, reason, current_candidate_digest)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (scope_kind, scope_name) DO UPDATE SET
				availability_state = excluded.availability_state, reason = excluded.reason, consecutive_fail_rounds = 0,
				epoch_key = '', first_fail_round_at = NULL, last_fail_round_at = NULL,
				current_candidate_digest = excluded.current_candidate_digest
			WHERE excluded.availability_state = 'ineligible' OR NOT EXISTS (
				SELECT 1 FROM incidents AS i
				WHERE i.incident_key = outage_state.scope_kind || '_outage:' || outage_state.scope_name AND i.state = 'open'
			)
		`, kind, name, state.State, state.Reason, state.CurrentCandidateDigest)
		if err != nil || state.State == "ineligible" {
			return err
		}
		// An eligible scope with an open occurrence has no fresh probe in a
		// capacity skip. Restore its availability without resetting evidence.
		restoredState, restoredReason := openOutageAvailability(partial)
		_, err = tx.ExecContext(ctx, `
			UPDATE outage_state AS o SET availability_state = ?, reason = ?, current_candidate_digest = ?
			WHERE scope_kind = ? AND scope_name = ? AND availability_state = 'ineligible'
				AND EXISTS (
					SELECT 1 FROM incidents AS i
					WHERE i.incident_key = o.scope_kind || '_outage:' || o.scope_name AND i.state = 'open'
				)
		`, restoredState, restoredReason, state.CurrentCandidateDigest, kind, name)
		return err
	}
	for name, state := range eligibility.Routes {
		if err := upsert("route", name, state, false); err != nil {
			return err
		}
	}
	for id, state := range eligibility.Subscriptions {
		if err := upsert("subscription", id, state, partial[id]); err != nil {
			return err
		}
	}
	for name, state := range eligibility.Pools {
		if err := upsert("pool", name, state, false); err != nil {
			return err
		}
	}
	return nil
}

func syncPoolInventoryTx(ctx context.Context, tx *sql.Tx, pools []health.OutagePool, stamp string) (bool, error) {
	hasTable, err := hasTelemetryTable(ctx, tx, "pool_inventory_snapshot")
	if err != nil || !hasTable {
		return false, err
	}
	wanted := make(map[string]health.OutagePool, len(pools))
	for _, p := range pools {
		if p.Status == "removed" || p.Reason == "removed" {
			continue
		}
		if p.Kind == "" {
			p.Kind = "leaf"
		}
		wanted[p.Name] = p
	}
	rows, err := tx.QueryContext(ctx, `SELECT pool_name, pool_kind, status, reason FROM pool_inventory_snapshot`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	current := make(map[string]struct{ kind, status, reason string })
	for rows.Next() {
		var name, kind, status, reason string
		if err := rows.Scan(&name, &kind, &status, &reason); err != nil {
			return false, err
		}
		current[name] = struct{ kind, status, reason string }{kind, status, reason}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	equal := len(current) == len(wanted)
	if equal {
		for name, p := range wanted {
			cur, ok := current[name]
			if !ok || cur.kind != p.Kind || cur.status != p.Status || cur.reason != p.Reason {
				equal = false
				break
			}
		}
	}
	if equal {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pool_inventory_snapshot`); err != nil {
		return false, err
	}
	poolNames := make([]string, 0, len(wanted))
	for name := range wanted {
		poolNames = append(poolNames, name)
	}
	sort.Strings(poolNames)
	for _, name := range poolNames {
		p := wanted[name]
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO pool_inventory_snapshot (pool_name, pool_kind, status, reason, updated_at)
			VALUES (?, ?, ?, ?, ?)
		`, p.Name, p.Kind, p.Status, p.Reason, stamp); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Retirement can commit independently of publication provenance.
func hasRetiredOutageRegistration(ctx context.Context, tx *sql.Tx, subscriptions []health.OutageSubscription, authoritative map[string]bool) (bool, error) {
	for _, sub := range subscriptions {
		if authoritative[sub.RegistrationID] {
			return true, nil
		}
		var retired bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM quota_ingest_cursors WHERE registration_id = ?1 AND retired = 1
				UNION ALL
				SELECT 1 FROM subscription_health_state WHERE registration_id = ?1 AND active = 0
			)
		`, sub.RegistrationID).Scan(&retired)
		if err != nil || retired {
			return retired, err
		}
	}
	return false, nil
}

func validOutageTuple(execution, direct, outcome string) bool {
	switch execution {
	case "completed":
		return direct == "ok" && outcome == "completed" ||
			(direct == "local_network_loss" || direct == "insufficient_targets") && outcome == direct
	case "skipped_capacity", "epoch_changed":
		return outcome == execution && (direct == "ok" || direct == "not_run" ||
			direct == "local_network_loss" || direct == "insufficient_targets")
	case "interrupted":
		return outcome == execution && (direct == "ok" || direct == "not_run")
	default:
		return false
	}
}

func insertOutageRound(ctx context.Context, tx *sql.Tx, req OutageCommitRequest) (OutageRoundRecord, error) {
	targets := append([]string{}, req.QualifyingTargets...)
	rawTargets, err := json.Marshal(targets)
	if err != nil {
		return OutageRoundRecord{}, err
	}
	completed := FormatWireTimestamp(req.CompletedAt)
	round := OutageRoundRecord{
		TriggerKind: req.TriggerKind, StartedAt: FormatWireTimestamp(req.StartedAt), CompletedAt: &completed,
		EpochKey: req.EpochKey, QualifyingTargets: targets, ExecutionStatus: req.ExecutionStatus,
		DirectCheckOutcome: req.DirectCheckOutcome, Outcome: req.Outcome,
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO outage_rounds (trigger_kind, started_at, completed_at, epoch_key, qualifying_targets_json,
			execution_status, direct_check_outcome, outcome)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING round_id
	`, req.TriggerKind, FormatTimestamp(req.StartedAt), FormatTimestamp(req.CompletedAt), req.EpochKey,
		string(rawTargets), req.ExecutionStatus, req.DirectCheckOutcome, req.Outcome).Scan(&round.RoundID)
	return round, err
}

func updateOutageMonitoring(ctx context.Context, tx *sql.Tx, completed time.Time, direct string) error {
	defaults := store.Config{}
	refresh := defaults.EffectiveHealth().Refresh
	stamp := FormatTimestamp(completed)
	_, err := tx.ExecContext(ctx, `
		INSERT INTO monitoring_config_snapshot (id, metering_enabled, scheduled_refresh_enabled, refresh_interval_sec,
			outage_detection_enabled, quota_warning_pct, quota_critical_pct, expiry_warning_days, expiry_critical_days,
			last_outage_round_at, last_direct_connectivity, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(NULLIF(?, 'not_run'), 'unknown'), ?)
		ON CONFLICT (id) DO UPDATE SET last_outage_round_at = excluded.last_outage_round_at,
			last_direct_connectivity = CASE WHEN ? = 'not_run' THEN monitoring_config_snapshot.last_direct_connectivity
				ELSE excluded.last_direct_connectivity END
	`, defaults.EffectiveMetering().Enabled, refresh.Enabled, refresh.IntervalSec, defaults.EffectiveHealth().Outage.Enabled,
		refresh.QuotaWarningPct, refresh.QuotaCriticalPct, refresh.ExpiryWarningDays, refresh.ExpiryCriticalDays,
		stamp, direct, stamp, direct)
	return err
}

func commitOutageVerdicts(ctx context.Context, tx *sql.Tx, req OutageCommitRequest, result *OutageCommitResult, sink IncidentSink) (bool, error) {
	routes, subs, pools, err := LoadOutageStatesWithPoolsTx(ctx, tx)
	if err != nil {
		return false, err
	}
	currentEpochKey := req.CurrentEpochKey
	if currentEpochKey == "" {
		currentEpochKey = req.EpochKey
	}
	inventory := activeOutageInventory(req.Inventory)
	id := result.Round.RoundID
	verdict := health.EvaluateOutageRound(health.RoundEvaluationInput{
		OutageInventory: inventory, Config: req.Config,
		PreviousRoutes: routes, PreviousSubscriptions: subs, PreviousPools: pools,
		RoundID: id, TriggerKind: req.TriggerKind, StartedAt: req.StartedAt, CompletedAt: req.CompletedAt,
		EpochKey: req.EpochKey, CurrentEpochKey: currentEpochKey, MissedCadenceGap: req.MissedCadenceGap,
		ExecutionStatus: req.ExecutionStatus, DirectCheckOutcome: req.DirectCheckOutcome, Outcome: req.Outcome,
		QualifyingTargets: req.QualifyingTargets, Probes: req.Probes,
	})
	if !verdict.Qualified {
		return false, nil
	}
	bindCurrentOutageDigests(inventory, verdict)
	if _, err := persistOutageVerdicts(ctx, tx, routes, subs, pools, verdict, id); err != nil {
		return false, err
	}
	transitions := appendContinuingOutages(verdict.Transitions, subs, verdict.Subscriptions, id, health.OpenSubscriptionOutage)
	transitions = appendContinuingOutages(transitions, routes, verdict.Routes, id, health.OpenRouteOutage)
	transitions = appendContinuingOutages(transitions, pools, verdict.Pools, id, health.OpenPoolOutage)
	result.EventsEmitted, err = applyOutageTransitions(ctx, tx, sink, inventory, transitions, req.CompletedAt, id)
	result.HasPartialStreak = hasPartialStreak(verdict)
	return true, err
}

// Continuing failures use the same observation path as newly opened outages.
// The incident sink advances the occurrence without emitting another opening.
func appendContinuingOutages(transitions []health.OutageTransition, previous, current map[string]health.OutageTrackState, roundID int64, kind health.OutageTransitionKind) []health.OutageTransition {
	scopes := make([]string, 0, len(current))
	for scope := range current {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		state := current[scope]
		if previous[scope].Open && state.Open && state.LastRoundID == roundID && state.Reason == "all_candidates_failed" {
			transitions = append(transitions, health.OutageTransition{Kind: kind, ScopeName: scope, Reason: state.Reason})
		}
	}
	return transitions
}

func hasPartialStreak(verdict health.RoundEvaluationOutput) bool {
	for _, states := range []map[string]health.OutageTrackState{verdict.Routes, verdict.Subscriptions, verdict.Pools} {
		for _, s := range states {
			if !s.Open && s.ConsecutiveFailRounds > 0 {
				return true
			}
		}
	}
	return false
}

func activeOutageInventory(inv health.OutageInventory) health.OutageInventory {
	inv = outageInventoryWithDigests(inv)
	routes := inv.Routes[:0]
	for _, r := range inv.Routes {
		if r.Status != "removed" && r.Reason != "removed" {
			routes = append(routes, r)
		}
	}
	inv.Routes = routes
	subs := inv.Subscriptions[:0]
	for _, s := range inv.Subscriptions {
		if s.IneligibleReason != "retired" && s.IneligibleReason != "removed" {
			subs = append(subs, s)
		}
	}
	inv.Subscriptions = subs
	pools := inv.Pools[:0]
	for _, p := range inv.Pools {
		if p.Status != "removed" && p.Reason != "removed" {
			pools = append(pools, p)
		}
	}
	inv.Pools = pools
	return inv
}

func outageInventoryWithDigests(inv health.OutageInventory) health.OutageInventory {
	if inv.Routes != nil {
		r := make([]health.OutageRoute, len(inv.Routes))
		copy(r, inv.Routes)
		inv.Routes = r
	}
	if inv.Subscriptions != nil {
		s := make([]health.OutageSubscription, len(inv.Subscriptions))
		copy(s, inv.Subscriptions)
		inv.Subscriptions = s
	}
	if inv.Pools != nil {
		p := make([]health.OutagePool, len(inv.Pools))
		copy(p, inv.Pools)
		inv.Pools = p
	}
	for i, route := range inv.Routes {
		if route.CurrentCandidateDigest == "" {
			inv.Routes[i].CurrentCandidateDigest = health.CandidateDigest([]store.ProvenanceRoute{route.ProvenanceRoute}, nil)
		}
	}
	for i, sub := range inv.Subscriptions {
		if sub.CurrentCandidateDigest == "" {
			inv.Subscriptions[i].CurrentCandidateDigest = health.CandidateDigest(nil, []store.ProvenanceSubscription{sub.ProvenanceSubscription})
		}
	}
	for i, pool := range inv.Pools {
		if pool.CurrentCandidateDigest == "" {
			inv.Pools[i].CurrentCandidateDigest = health.CandidateDigestWithPools(nil, nil, []store.ProvenancePool{pool.ProvenancePool})
		}
	}
	return inv
}

// ReconcileOutageInventoryStore applies lifecycle changes immediately, even
// when a probe round cannot run, and supersedes obsolete incidents.
func ReconcileOutageInventoryStore(ctx context.Context, s *Store, inv health.OutageInventory, now time.Time, sink IncidentSink) error {
	return ReconcileOutageInventoryStoreAt(ctx, s, inv, now, now, sink)
}

// ReconcileOutageInventoryStoreAt applies lifecycle changes using the capture
// time to order route observations and now to record settlement.
func ReconcileOutageInventoryStoreAt(ctx context.Context, s *Store, inv health.OutageInventory, capturedAt, now time.Time, sink IncidentSink) error {
	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	routes, subs, pools, err := LoadOutageStatesWithPoolsTx(ctx, tx)
	if err != nil {
		return err
	}
	if capturedAt.IsZero() {
		capturedAt = now
	}
	inv, inventoryChanged, err := reconcileOutageRouteObservations(ctx, tx, inv, capturedAt, nil, false)
	if err != nil {
		return err
	}
	poolsInvChanged, err := syncPoolInventoryTx(ctx, tx, inv.Pools, FormatTimestamp(capturedAt))
	if err != nil {
		return err
	}
	inventoryChanged = inventoryChanged || poolsInvChanged
	inv = activeOutageInventory(inv)
	verdict := health.ReconcileOutageInventoryWithPools(inv, routes, subs, pools)
	eligibility := health.ReconcileOutageInventoryWithPools(inv, nil, nil, nil)
	partial, err := partialOutageSubscriptions(ctx, tx, inv, eligibility)
	if err != nil {
		return err
	}
	restoreOutageEligibility(verdict.Routes, eligibility.Routes, nil, nil)
	restoreOutageEligibility(verdict.Subscriptions, eligibility.Subscriptions, subs, partial)
	restoreOutageEligibility(verdict.Pools, eligibility.Pools, nil, nil)
	bindCurrentOutageDigests(inv, verdict)
	changed, err := persistOutageVerdicts(ctx, tx, routes, subs, pools, verdict, 0)
	if err != nil {
		return err
	}
	events, err := applyOutageTransitions(ctx, tx, incidentSinkOrLocal(sink), inv, verdict.Transitions, now, 0)
	if err != nil || (!inventoryChanged && !changed && events == 0) {
		return err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, &now, true); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkDirty()
	return nil
}

func partialOutageSubscriptions(ctx context.Context, tx *sql.Tx, inv health.OutageInventory, eligibility health.RoundEvaluationOutput) (map[string]bool, error) {
	if len(inv.Subscriptions) == 0 {
		return nil, nil
	}
	eligibleNodes := make(map[string]bool)
	for _, route := range inv.Routes {
		if eligibility.Routes[route.Name].State != "ineligible" {
			for _, node := range route.EligibleCandidates {
				eligibleNodes[node] = true
			}
		}
	}
	for _, pool := range inv.Pools {
		if eligibility.Pools[pool.Name].State != "ineligible" {
			for _, node := range pool.EligibleCandidates {
				eligibleNodes[node] = true
			}
		}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT scope_name, last_probed_state FROM outage_state WHERE scope_kind = 'subscription'
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lastProbed := make(map[string]string, len(inv.Subscriptions))
	for rows.Next() {
		var id, state string
		if err := rows.Scan(&id, &state); err != nil {
			return nil, err
		}
		lastProbed[id] = state
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	partial := make(map[string]bool, len(inv.Subscriptions))
	for _, sub := range inv.Subscriptions {
		probed := lastProbed[sub.RegistrationID]
		// An ineligible legacy row has no probe verdict to backfill. A
		// multi-node outage may have had only partial coverage before upgrade.
		hasIneligible := false
		for _, node := range sub.AllNodes {
			if !eligibleNodes[node] {
				hasIneligible = true
				break
			}
		}
		partial[sub.RegistrationID] = probed == "indeterminate" || (probed == "" && len(sub.AllNodes) > 1) ||
			len(sub.AllNodes) == 0 || hasIneligible
	}
	return partial, nil
}

func openOutageAvailability(partial bool) (state, reason string) {
	if partial {
		return "indeterminate", "partial_coverage"
	}
	return "outage", "all_candidates_failed"
}

func restoreOutageEligibility(states, eligibility, previous map[string]health.OutageTrackState, partial map[string]bool) {
	for name, state := range states {
		if eligibility[name].State == "ineligible" || (state.State != "ineligible" && previous[name].State != "ineligible") {
			continue
		}
		state.State, state.Reason = "unknown", "no_probe_evidence"
		if state.Open {
			state.State, state.Reason = openOutageAvailability(partial[name])
		}
		states[name] = state
	}
}

func bindCurrentOutageDigests(inv health.OutageInventory, verdict health.RoundEvaluationOutput) {
	for _, route := range inv.Routes {
		state := verdict.Routes[route.Name]
		state.CurrentCandidateDigest = route.CurrentCandidateDigest
		verdict.Routes[route.Name] = state
	}
	for _, sub := range inv.Subscriptions {
		if state, exists := verdict.Subscriptions[sub.RegistrationID]; exists {
			state.CurrentCandidateDigest = sub.CurrentCandidateDigest
			verdict.Subscriptions[sub.RegistrationID] = state
		}
	}
	for _, pool := range inv.Pools {
		if state, exists := verdict.Pools[pool.Name]; exists {
			state.CurrentCandidateDigest = pool.CurrentCandidateDigest
			verdict.Pools[pool.Name] = state
		}
	}
}

func persistOutageVerdicts(ctx context.Context, tx *sql.Tx, routes, subs, pools map[string]health.OutageTrackState, verdict health.RoundEvaluationOutput, probedRoundID int64) (bool, error) {
	routesChanged, err := persistOutageScopes(ctx, tx, "route", routes, verdict.Routes, probedRoundID)
	if err != nil {
		return false, err
	}
	subsChanged, err := persistOutageScopes(ctx, tx, "subscription", subs, verdict.Subscriptions, probedRoundID)
	if err != nil {
		return false, err
	}
	poolsChanged, err := persistOutageScopes(ctx, tx, "pool", pools, verdict.Pools, probedRoundID)
	return routesChanged || subsChanged || poolsChanged, err
}

func persistOutageScopes(ctx context.Context, tx *sql.Tx, kind string, previous, current map[string]health.OutageTrackState, probedRoundID int64) (bool, error) {
	changed := false
	for name := range previous {
		if _, present := current[name]; present {
			continue
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM outage_state WHERE scope_kind = ? AND scope_name = ?`, kind, name)
		if err != nil {
			return false, err
		}
		count, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		changed = changed || count > 0
	}
	for name, state := range current {
		if state.State == "" {
			state.State, state.Reason = "unknown", "no_probe_evidence"
		}
		if reflect.DeepEqual(state, previous[name]) {
			continue
		}
		var probedState, probedReason string
		if probedRoundID != 0 && state.LastRoundID == probedRoundID && state.LastProbeAt != nil {
			switch state.State {
			case "healthy", "outage", "indeterminate":
				probedState, probedReason = state.State, state.Reason
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO outage_state (scope_kind, scope_name, availability_state, reason, epoch_key,
				candidate_digest, current_candidate_digest, consecutive_fail_rounds, first_fail_round_at,
				last_fail_round_at, last_round_id, last_probe_at, last_probed_state, last_probed_reason)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, 0), ?, ?, ?)
			ON CONFLICT (scope_kind, scope_name) DO UPDATE SET availability_state = excluded.availability_state,
				reason = excluded.reason, epoch_key = excluded.epoch_key,
				candidate_digest = excluded.candidate_digest, current_candidate_digest = excluded.current_candidate_digest,
				consecutive_fail_rounds = excluded.consecutive_fail_rounds,
				first_fail_round_at = excluded.first_fail_round_at, last_fail_round_at = excluded.last_fail_round_at,
				last_round_id = excluded.last_round_id, last_probe_at = excluded.last_probe_at,
				last_probed_state = COALESCE(NULLIF(excluded.last_probed_state, ''), outage_state.last_probed_state),
				last_probed_reason = CASE WHEN excluded.last_probed_state != '' THEN excluded.last_probed_reason ELSE outage_state.last_probed_reason END
		`, kind, name, state.State, state.Reason, state.EpochKey, state.CandidateDigest, state.CurrentCandidateDigest, state.ConsecutiveFailRounds,
			optionalOutageTime(state.FirstFailRoundAt), optionalOutageTime(state.LastFailRoundAt), state.LastRoundID,
			FormatTimestampPtr(state.LastProbeAt), probedState, probedReason); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

func optionalOutageTime(value time.Time) *string {
	if value.IsZero() {
		return nil
	}
	return FormatTimestampPtr(&value)
}

func applyOutageTransitions(ctx context.Context, tx *sql.Tx, sink IncidentSink, inv health.OutageInventory, transitions []health.OutageTransition, now time.Time, roundID int64) (int, error) {
	events := 0
	openedSubscriptions := make(map[string]string)
	for _, transition := range transitions {
		scope := transition.ScopeName
		kind, eventType := "route", "route_outage"
		switch transition.Kind {
		case health.OpenSubscriptionOutage, health.ResolveSubscriptionOutage, health.SupersedeSubscriptionOutage:
			kind, eventType = "subscription", "subscription_outage"
		case health.OpenPoolOutage, health.ResolvePoolOutage, health.SupersedePoolOutage:
			kind, eventType = "pool", "pool_outage"
		}
		key := eventType + ":" + scope
		source := fmt.Sprintf("outage_round:%d:%s", roundID, key)
		if roundID == 0 {
			occID, err := openOutageOccurrence(ctx, tx, key)
			if err != nil {
				return 0, err
			}
			source = "outage_inventory:" + occID
		}
		data := map[string]any{"reason": transition.Reason}
		if roundID != 0 {
			data["round_id"] = roundID
		}
		command := "hoopa health status --route " + scope
		switch kind {
		case "subscription":
			command = "hoopa health status"
			for _, s := range inv.Subscriptions {
				if s.RegistrationID == scope {
					data["subscription"] = s.Name
					command = "hoopa health status --sub " + s.Name
					break
				}
			}
		case "pool":
			command = "hoopa health status --pool " + scope
			for _, p := range inv.Pools {
				if p.Name == scope && p.Kind != "" {
					data["pool_kind"] = p.Kind
					break
				}
			}
		default:
			routeType, err := outageEventRouteType(ctx, tx, inv, scope)
			if err != nil {
				return 0, err
			}
			data["route_type"] = routeType
		}
		var emitted bool
		var err error
		switch transition.Kind {
		case health.OpenRouteOutage, health.OpenSubscriptionOutage, health.OpenPoolOutage:
			affected := []string{scope}
			switch kind {
			case "subscription":
				affected = outageAffectedRoutes(inv, scope)
			case "pool":
				affected = []string{}
			}
			summary := "All tested candidates failed against every verified target"
			if data["route_type"] == "rule-routed" {
				summary = "All tested proxied candidates failed against every verified target. Direct traffic may still operate."
			} else if kind == "pool" {
				summary = "All tested candidates in pool failed against every verified target."
			}
			var occID string
			occID, emitted, err = sink.ObserveTx(ctx, tx, IncidentObservation{
				IncidentKey: key, SourceKey: source, EventType: eventType, Severity: "critical",
				ScopeKind: kind, ScopeName: scope, AffectedRoutes: affected, ObservedAt: now, Context: data,
				Summary: summary, DiagnosticCommand: command,
			})
			if kind == "subscription" {
				openedSubscriptions[scope] = occID
			}
		case health.ResolveRouteOutage, health.ResolveSubscriptionOutage, health.ResolvePoolOutage:
			emitted, err = sink.ResolveTx(ctx, tx, IncidentResolution{
				IncidentKey: key, SourceKey: source, ResolvedAt: now, Context: data,
				Summary: "A fresh candidate probe succeeded", DiagnosticCommand: command,
			})
		case health.SupersedeRouteOutage, health.SupersedeSubscriptionOutage, health.SupersedePoolOutage:
			var supersededBy string
			for _, regID := range transition.ExplainingRegistrationIDs {
				supersededBy = openedSubscriptions[regID]
				if supersededBy == "" {
					supersededBy, err = openOutageOccurrence(ctx, tx, "subscription_outage:"+regID)
					if err != nil {
						return 0, err
					}
				}
				if supersededBy != "" {
					break
				}
			}
			if len(transition.ExplainingRegistrationIDs) != 0 {
				data["explaining_registration_ids"] = transition.ExplainingRegistrationIDs
				if supersededBy == "" {
					return 0, fmt.Errorf("missing subscription outage occurrence superseding %s", key)
				}
			}
			emitted, err = sink.SupersedeTx(ctx, tx, IncidentSupersession{
				IncidentKey: key, SourceKey: source, SupersededByOccurrenceID: supersededBy, ObservedAt: now, Context: data,
				Summary: "Outage superseded: " + transition.Reason, DiagnosticCommand: command,
			})
		default:
			return 0, fmt.Errorf("unsupported outage transition %q", transition.Kind)
		}
		if err != nil {
			return 0, fmt.Errorf("record %s: %w", transition.Kind, err)
		}
		if emitted {
			events++
		}
	}
	return events, nil
}

func outageEventRouteType(ctx context.Context, tx *sql.Tx, inv health.OutageInventory, name string) (string, error) {
	for _, route := range inv.Routes {
		if route.Name == name && route.Type != "" {
			return route.Type, nil
		}
	}
	var routeType string
	err := tx.QueryRowContext(ctx, `SELECT route_type FROM route_inventory_snapshot WHERE route_name = ?`, name).Scan(&routeType)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return routeType, err
}

func openOutageOccurrence(ctx context.Context, tx *sql.Tx, key string) (string, error) {
	var occurrence string
	err := tx.QueryRowContext(ctx, `SELECT occurrence_id FROM incidents WHERE incident_key = ? AND state = 'open'`, key).Scan(&occurrence)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return occurrence, err
}

func outageAffectedRoutes(inv health.OutageInventory, regID string) []string {
	nodes := make(map[string]bool)
	for _, s := range inv.Subscriptions {
		if s.RegistrationID == regID {
			for _, node := range s.AllNodes {
				nodes[node] = true
			}
			break
		}
	}
	affected := make(map[string]struct{})
	for _, route := range inv.Routes {
		for _, node := range route.EligibleCandidates {
			if nodes[node] {
				affected[route.Name] = struct{}{}
				break
			}
		}
	}
	if len(affected) == 0 {
		return nil
	}
	out := make([]string, 0, len(affected))
	for name := range affected {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
