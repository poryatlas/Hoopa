package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	defaultDispatchPollInterval = time.Second
	deliveryLeaseGrace          = 30 * time.Second
	deliveryCompletionTimeout   = 10 * time.Second
	shutdownCompletionTimeout   = 200 * time.Millisecond
)

// DispatcherOptions controls polling and the transport used by delivery workers.
type DispatcherOptions struct {
	PollInterval  time.Duration
	ClientBuilder ClientBuilder
}

// Dispatcher runs at most one asynchronous worker per due channel instance.
type Dispatcher struct {
	store   *meter.Store
	opts    DispatcherOptions
	wake    chan struct{}
	done    chan struct{}
	started atomic.Bool
}

// NewDispatcher constructs a dispatcher without starting any work.
func NewDispatcher(s *meter.Store, opts DispatcherOptions) *Dispatcher {
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultDispatchPollInterval
	}
	return &Dispatcher{store: s, opts: opts, wake: make(chan struct{}, 1), done: make(chan struct{})}
}

// Start recovers all outstanding claims before starting dispatch. Call it
// outside daemon runtime/config/probe locks and before admitting test sends.
// Cancel ctx to stop dispatch, then Wait before closing the store.
func (d *Dispatcher) Start(ctx context.Context) error {
	if !d.started.CompareAndSwap(false, true) {
		return errors.New("notification dispatcher already started")
	}
	if err := recoverInFlight(ctx, d.store, time.Now(), true); err != nil {
		d.started.Store(false)
		return err
	}
	go d.run(ctx)
	return nil
}

// Wait waits for a successfully started dispatcher and its workers to exit.
func (d *Dispatcher) Wait() { <-d.done }

// Wake requests a scan without blocking the enqueuer.
func (d *Dispatcher) Wake() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *Dispatcher) run(ctx context.Context) {
	ticker := time.NewTicker(d.opts.PollInterval)
	defer ticker.Stop()
	var workers sync.WaitGroup
	defer close(d.done)
	defer workers.Wait()

	var activeMu sync.Mutex
	active := map[string]bool{}
	for ctx.Err() == nil {
		channels, err := dueChannels(ctx, d.store.WriterDB(), time.Now())
		if err != nil {
			logDispatchError(ctx, err)
		}
		for _, channel := range channels {
			activeMu.Lock()
			if active[channel] {
				activeMu.Unlock()
				continue
			}
			active[channel] = true
			activeMu.Unlock()

			workers.Add(1)
			go func() {
				defer workers.Done()
				drained := false
				defer func() {
					activeMu.Lock()
					delete(active, channel)
					activeMu.Unlock()
					if drained {
						// A Wake may have arrived while the worker was
						// finishing its last empty scan.
						d.Wake()
					}
				}()
				for ctx.Err() == nil {
					changed, err := d.processChannel(ctx, channel, time.Now)
					if err != nil {
						logDispatchError(ctx, err)
						return
					}
					if !changed {
						drained = true
						return
					}
				}
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-ticker.C:
			if err := RecoverExpiredInFlight(ctx, d.store, time.Now()); err != nil {
				logDispatchError(ctx, err)
			}
		}
	}
}

func logDispatchError(ctx context.Context, err error) {
	if ctx.Err() == nil {
		log.Printf("hoopa: notification dispatch: %s", store.RedactPrivateURLs(err.Error()))
	}
}

const dueOrSuppressible = `
	d.status = 'pending' AND (
		(p.status IN ('failed', 'dropped')) OR
		(d.next_attempt_at <= ? AND (d.predecessor_delivery_id IS NULL OR p.status IN ('confirmed', 'unconfirmed')))
	)
`

func dueChannels(ctx context.Context, db *sql.DB, now time.Time) ([]string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT d.channel_instance_id
		FROM channel_deliveries AS d
		LEFT JOIN channel_deliveries AS p ON p.delivery_id = d.predecessor_delivery_id
		WHERE `+dueOrSuppressible+` AND NOT EXISTS (
			SELECT 1 FROM channel_deliveries AS active
			WHERE active.channel_instance_id = d.channel_instance_id AND active.status = 'in_flight'
		)
		ORDER BY d.channel_instance_id
	`, meter.FormatTimestamp(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var channels []string
	for rows.Next() {
		var channel string
		if err := rows.Scan(&channel); err != nil {
			return nil, err
		}
		channels = append(channels, channel)
	}
	return channels, rows.Err()
}

// RecoverExpiredInFlight clears expired claims, preserving uncertainty about
// whether the receiver accepted the attempt.
func RecoverExpiredInFlight(ctx context.Context, s *meter.Store, now time.Time) error {
	return recoverInFlight(ctx, s, now, false)
}

func recoverInFlight(ctx context.Context, s *meter.Store, now time.Time, recoverAll bool) error {
	tx, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		UPDATE channel_deliveries
		SET ambiguity_flag = 1, claim_token = '', lease_until = NULL,
		    status = CASE WHEN attempt_count < max_attempts THEN 'pending' ELSE 'unconfirmed' END,
		    next_attempt_at = CASE WHEN attempt_count < max_attempts THEN ?1 END,
		    completed_at = CASE WHEN attempt_count >= max_attempts THEN ?1 END,
		    last_error = CASE WHEN attempt_count >= max_attempts THEN 'claim_expired_or_crashed' ELSE last_error END
		WHERE status = 'in_flight' AND (?2 OR lease_until <= ?1)
	`, meter.FormatTimestamp(now), recoverAll)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	return commitDeliveryMutation(ctx, s, tx, nil)
}

// DeliveryClaim is an attempt's durable identity and frozen send input.
type DeliveryClaim struct {
	DeliveryID int64
	ClaimToken string
	Target     FrozenTarget
	Event      RenderEvent
}

// ClaimNextDueDeliveryTx suppresses recoveries whose openings failed or were
// dropped, then claims at most one due eligible delivery for the channel.
// An occupied channel yields no claim. changed reports a claim or suppression.
// Commit tx before sending.
func ClaimNextDueDeliveryTx(ctx context.Context, tx *sql.Tx, channelInstanceID string, now time.Time) (claim *DeliveryClaim, changed bool, err error) {
	occupied, err := channelInFlightTx(ctx, tx, channelInstanceID)
	if err != nil || occupied {
		return nil, false, err
	}
	ts := meter.FormatTimestamp(now)
	res, err := tx.ExecContext(ctx, `
		UPDATE channel_deliveries AS d
		SET status = 'dropped', completed_at = ?, next_attempt_at = NULL,
		    last_error = CASE p.status WHEN 'dropped' THEN 'opening_delivery_not_sent'
		                               ELSE 'opening_delivery_unconfirmed_or_failed' END
		FROM channel_deliveries AS p
		WHERE d.channel_instance_id = ? AND d.status = 'pending'
		  AND d.predecessor_delivery_id = p.delivery_id AND p.status IN ('failed', 'dropped')
	`, ts, channelInstanceID)
	if err != nil {
		return nil, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}

	var deliveryID int64
	err = tx.QueryRowContext(ctx, `
		SELECT d.delivery_id
		FROM channel_deliveries AS d
		LEFT JOIN channel_deliveries AS p ON p.delivery_id = d.predecessor_delivery_id
		WHERE d.channel_instance_id = ? AND d.status = 'pending' AND d.next_attempt_at <= ?
		  AND (d.predecessor_delivery_id IS NULL OR p.status IN ('confirmed', 'unconfirmed'))
		ORDER BY d.next_attempt_at, d.delivery_id LIMIT 1
	`, channelInstanceID, ts).Scan(&deliveryID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, n != 0, nil
	}
	if err != nil {
		return nil, false, err
	}
	claim, err = claimDeliveryTx(ctx, tx, deliveryID, now)
	return claim, err == nil, err
}

func channelInFlightTx(ctx context.Context, tx *sql.Tx, channelInstanceID string) (bool, error) {
	var occupied bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM channel_deliveries
			WHERE channel_instance_id = ? AND status = 'in_flight'
		)
	`, channelInstanceID).Scan(&occupied)
	return occupied, err
}

func claimDeliveryTx(ctx context.Context, tx *sql.Tx, deliveryID int64, now time.Time) (*DeliveryClaim, error) {
	claim := &DeliveryClaim{DeliveryID: deliveryID}
	ev := &claim.Event
	var frozen, affectedRoutes, contextJSON string
	err := tx.QueryRowContext(ctx, `
		SELECT d.frozen_target_json, e.event_id, e.event_type, e.severity, e.transition,
		       e.scope_kind, e.scope_name, e.summary, e.context_json, e.diagnostic_command,
		       e.doctor_command, e.created_at, COALESCE(i.affected_routes_json, '[]'),
		       COALESCE(i.occurrence_count, 1)
		FROM channel_deliveries AS d
		JOIN events AS e ON e.event_id = d.event_id
		LEFT JOIN incidents AS i ON i.occurrence_id = e.occurrence_id
		WHERE d.delivery_id = ? AND d.status = 'pending'
	`, deliveryID).Scan(&frozen, &ev.EventID, &ev.EventType, &ev.Severity, &ev.Transition,
		&ev.ScopeKind, &ev.ScopeName, &ev.Summary, &contextJSON, &ev.DiagnosticCommand,
		&ev.DoctorCommand, &ev.CreatedAt, &affectedRoutes, &ev.OccurrenceCount)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(frozen), &claim.Target); err != nil {
		return nil, errors.New("invalid frozen notification target")
	}
	if err := json.Unmarshal([]byte(affectedRoutes), &ev.AffectedRoutes); err != nil {
		return nil, errors.New("invalid notification incident routes")
	}
	ev.Context = json.RawMessage(contextJSON)
	ev.EventType = publicEventType(ev.EventType)
	claim.ClaimToken, err = newID("claim_")
	if err != nil {
		return nil, err
	}
	lease := meter.FormatTimestamp(now.Add(deliverySendTimeout(claim.Target) + deliveryLeaseGrace))
	res, err := tx.ExecContext(ctx, `
		UPDATE channel_deliveries
		SET status = 'in_flight', attempt_count = attempt_count + 1, claim_token = ?,
		    lease_until = ?, next_attempt_at = NULL
		WHERE delivery_id = ? AND status = 'pending'
	`, claim.ClaimToken, lease, claim.DeliveryID)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, sql.ErrNoRows
	}
	return claim, nil
}

func deliverySendTimeout(target FrozenTarget) time.Duration {
	timeout := time.Duration(target.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		return defaultSendTimeout
	}
	return timeout
}

// CompleteClaimTx applies the sender outcome only if the claim still owns the
// in-flight delivery. A stale claim makes no changes, including to commit_seq.
func CompleteClaimTx(ctx context.Context, tx *sql.Tx, deliveryID int64, claimToken string, outcome SendOutcome, now time.Time) (status string, stale bool, err error) {
	const fence = " WHERE delivery_id = ? AND status = 'in_flight' AND claim_token = ?"
	var attempts, maxAttempts int
	var ambiguous bool
	err = tx.QueryRowContext(ctx, `
		SELECT attempt_count, max_attempts, ambiguity_flag FROM channel_deliveries
	`+fence, deliveryID, claimToken).Scan(&attempts, &maxAttempts, &ambiguous)
	if errors.Is(err, sql.ErrNoRows) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}

	secretChanged := outcome.Status == "secret_changed" || outcome.Reason == "channel_secret_changed_after_enqueue"
	reason := store.RedactPrivateURLs(outcome.Reason)
	if secretChanged {
		reason = "channel_secret_changed_after_enqueue"
	}
	ambiguous = ambiguous || (outcome.Ambiguous && !secretChanged && !outcome.Confirmed)
	var completedAt, nextAttempt any
	switch {
	case outcome.Confirmed:
		status, reason = "confirmed", ""
	case !secretChanged && attempts < maxAttempts:
		status = "pending"
		// Validated channels allow at most five attempts. Cap the shift for
		// older persisted rows that may have a larger limit.
		delay := time.Second << min(max(attempts-1, 0), 6)
		nextAttempt = meter.FormatTimestamp(now.Add(delay))
	case ambiguous:
		status = "unconfirmed"
	default:
		status = "failed"
	}
	if status != "pending" {
		completedAt = meter.FormatTimestamp(now)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE channel_deliveries
		SET status = ?, ambiguity_flag = ?, next_attempt_at = ?, completed_at = ?,
		    last_http_status = ?, last_error = ?, claim_token = '', lease_until = NULL
	`+fence, status, ambiguous, nextAttempt, completedAt, outcome.HTTPStatus, reason, deliveryID, claimToken)
	if err != nil {
		return "", false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", false, err
	}
	if n == 0 {
		return "", true, nil
	}
	return status, false, nil
}

func commitDeliveryMutation(ctx context.Context, s *meter.Store, tx *sql.Tx, observedAt *time.Time) error {
	if _, err := meter.BumpCommitSeqTx(ctx, tx, observedAt, observedAt != nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkDirty()
	return nil
}

// ProcessOnce recovers expired leases and processes one due channel work item
// at a fixed time. Use this without a running dispatcher for deterministic tests.
func (d *Dispatcher) ProcessOnce(ctx context.Context, now time.Time) (bool, error) {
	if err := RecoverExpiredInFlight(ctx, d.store, now); err != nil {
		return false, err
	}
	channels, err := dueChannels(ctx, d.store.WriterDB(), now)
	if err != nil || len(channels) == 0 {
		return false, err
	}
	return d.ClaimAndCompleteOne(ctx, channels[0], now)
}

// ClaimAndCompleteOne processes at most one due delivery for a particular
// channel at a fixed time. It reports work done, including recovery suppression.
func (d *Dispatcher) ClaimAndCompleteOne(ctx context.Context, channelInstanceID string, now time.Time) (bool, error) {
	return d.processChannel(ctx, channelInstanceID, func() time.Time { return now })
}

func (d *Dispatcher) processChannel(ctx context.Context, channel string, clock func() time.Time) (bool, error) {
	claim, changed, err := d.claimDueForChannel(ctx, channel, clock)
	if err != nil || claim == nil {
		return changed, err
	}
	outcome := Send(ctx, claim.Target, claim.Event, clock(), d.opts.ClientBuilder)

	finishCtx, cancel := dispatchCompletionContext(ctx)
	defer cancel()
	tx, err := d.store.WriterDB().BeginTx(finishCtx, nil)
	if err != nil {
		return true, err
	}
	defer tx.Rollback()
	_, stale, err := CompleteClaimTx(finishCtx, tx, claim.DeliveryID, claim.ClaimToken, outcome, clock())
	if err != nil || stale {
		return true, err
	}
	return true, commitDeliveryMutation(finishCtx, d.store, tx, nil)
}

func dispatchCompletionContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if !errors.Is(ctx.Err(), context.Canceled) {
		return context.WithTimeout(ctx, deliveryCompletionTimeout)
	}
	// A canceled request can leave an indeterminate acknowledgement. Give
	// this completion a short chance to persist it before lease recovery
	// takes over. A caller's earlier deadline still applies.
	deadline := time.Now().Add(shutdownCompletionTimeout)
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	return context.WithDeadline(context.WithoutCancel(ctx), deadline)
}

func (d *Dispatcher) claimDueForChannel(ctx context.Context, channel string, clock func() time.Time) (*DeliveryClaim, bool, error) {
	tx, err := d.store.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	claim, changed, err := ClaimNextDueDeliveryTx(ctx, tx, channel, clock())
	if err != nil || !changed {
		return nil, false, err
	}
	if err := commitDeliveryMutation(ctx, d.store, tx, nil); err != nil {
		return nil, false, fmt.Errorf("commit delivery claim: %w", err)
	}
	return claim, true, nil
}
