package notify

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

const testSendSlotPollInterval = 25 * time.Millisecond

// TestSendResult is the persisted outcome of an explicit channel test.
type TestSendResult struct {
	EventID              string `json:"event_id"`
	Channel              string `json:"channel"`
	Status               string `json:"status"`
	HTTPStatus           *int   `json:"http_status"`
	Error                string `json:"error"`
	OfflineSnapshotStale bool   `json:"offline_snapshot_stale"`
}

// RunTestSend commits a one-shot claim, sends through the production sender,
// and records the outcome before attempting the optional offline publication.
// Call outside daemon runtime/config/probe locks. A nil clock uses time.Now.
func RunTestSend(ctx context.Context, s *meter.Store, cfg NotifyConfig, channelName string, clientBuilder ClientBuilder, publishSnapshot func(context.Context) bool, clock func() time.Time) (TestSendResult, error) {
	if channelName == TerminalLogName {
		return TestSendResult{}, store.ControlError("validation_failed", "built-in channel terminal-log cannot be tested via notify test",
			map[string]any{"reason": "builtin_channel_not_testable"})
	}
	index := slices.IndexFunc(cfg.Channels, func(ch ChannelConfig) bool { return ch.Name == channelName })
	if index < 0 {
		return TestSendResult{}, store.ControlError("not_found", "notification channel not found",
			map[string]any{"reason": "channel_not_found"})
	}
	ch := cfg.Channels[index]
	if !ch.IsEnabled() {
		return TestSendResult{}, store.ControlError("validation_failed", "notification channel is disabled",
			map[string]any{"reason": "channel_disabled"})
	}
	if ch.Fetch.Mode == "" {
		ch.Fetch.Mode = "direct"
	}
	target, err := PrepareFrozenTarget(ch)
	if err != nil {
		return TestSendResult{}, store.ControlError("validation_failed", "notification channel has an invalid secret file",
			map[string]any{"reason": "invalid_secret_file"})
	}
	if target.Fetch.Mode == "route" {
		var client *http.Client
		if clientBuilder != nil {
			client, err = clientBuilder(target.Fetch, deliverySendTimeout(target))
		}
		if ctx.Err() != nil {
			return TestSendResult{}, ctx.Err()
		}
		if err != nil || client == nil || client.Transport == nil {
			return TestSendResult{}, testSendRouteUnavailable()
		}
	}

	if clock == nil {
		clock = time.Now
	}
	safeName := store.RedactPrivateURLs(channelName)
	claim, err := awaitTestSendClaim(ctx, s, target, safeName, clock)
	if err != nil {
		return TestSendResult{}, err
	}
	// The slot wait may outlast the route observed during preflight. Send
	// resolves a fresh transport and records any pre-write route failure.
	outcome := Send(ctx, claim.Target, claim.Event, clock(), clientBuilder)
	result, err := completeTestSend(ctx, s, claim, safeName, outcome, clock)
	if err != nil {
		return TestSendResult{}, err
	}
	result.OfflineSnapshotStale = publishSnapshot == nil || publishSnapshot(ctx)
	if result.Status == "confirmed" {
		return result, nil
	}
	if result.Status == "failed" && result.Error == "route_unavailable" {
		return result, testSendRouteUnavailable()
	}

	var httpStatus any
	if result.HTTPStatus != nil {
		httpStatus = *result.HTTPStatus
	}
	return result, store.ControlError("notify_delivery_failed", "notification test delivery failed", map[string]any{
		"event_id": result.EventID, "channel": result.Channel, "status": result.Status,
		"http_status": httpStatus, "reason": result.Error, "offline_snapshot_stale": result.OfflineSnapshotStale,
	})
}

func testSendRouteUnavailable() error {
	return store.ControlError("route_unavailable", "notification outbound route is unavailable",
		map[string]any{"reason": "outbound_route_unavailable"})
}

func awaitTestSendClaim(ctx context.Context, s *meter.Store, target FrozenTarget, channelName string, clock func() time.Time) (*DeliveryClaim, error) {
	for {
		claim, err := claimTestSend(ctx, s, target, channelName, clock)
		// Cancellation during a poll can surface as SQLite's SQLITE_INTERRUPT.
		// Preserve the same result as cancellation between polls. A committed
		// claim must still go through completion.
		if claim == nil && err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || claim != nil {
			return claim, err
		}
		// The claim transaction has released the writer. Let the current
		// delivery finish, or the dispatcher recover its expired lease.
		timer := time.NewTimer(testSendSlotPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func claimTestSend(ctx context.Context, s *meter.Store, target FrozenTarget, channelName string, clock func() time.Time) (*DeliveryClaim, error) {
	tx, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	occupied, err := channelInFlightTx(ctx, tx, target.ChannelInstanceID)
	if err != nil || occupied {
		return nil, err
	}
	now := clock()
	event, err := RecordTestEventTx(ctx, tx, TestEventInput{
		Summary:   "Notification channel test for " + channelName,
		Context:   map[string]any{"channel": channelName},
		CreatedAt: now,
	})
	if err != nil {
		return nil, err
	}
	deliveries, err := EnqueueDeliveriesTx(ctx, tx, event, []FrozenTarget{target}, now)
	if err != nil {
		return nil, err
	}
	if len(deliveries) != 1 {
		return nil, fmt.Errorf("expected one test delivery, got %d", len(deliveries))
	}
	claim, err := claimDeliveryTx(ctx, tx, deliveries[0].DeliveryID, now)
	if err != nil {
		return nil, err
	}
	if err := commitDeliveryMutation(ctx, s, tx, &now); err != nil {
		return nil, err
	}
	return claim, nil
}

func completeTestSend(ctx context.Context, s *meter.Store, claim *DeliveryClaim, channelName string, outcome SendOutcome, clock func() time.Time) (TestSendResult, error) {
	finishCtx, cancel := dispatchCompletionContext(ctx)
	defer cancel()
	tx, err := s.WriterDB().BeginTx(finishCtx, nil)
	if err != nil {
		return TestSendResult{}, err
	}
	defer tx.Rollback()

	status, stale, err := CompleteClaimTx(finishCtx, tx, claim.DeliveryID, claim.ClaimToken, outcome, clock())
	if err != nil {
		return TestSendResult{}, err
	}
	result := TestSendResult{
		EventID: claim.Event.EventID, Channel: channelName, Status: status,
		HTTPStatus: outcome.HTTPStatus, Error: store.RedactPrivateURLs(outcome.Reason),
	}
	if stale {
		// Lease recovery already settled this single-attempt row. Report
		// its authoritative state and leave the expired claim fenced out.
		err := tx.QueryRowContext(finishCtx, `
			SELECT status, last_error, last_http_status FROM channel_deliveries WHERE delivery_id = ?
		`, claim.DeliveryID).Scan(&result.Status, &result.Error, &result.HTTPStatus)
		return result, err
	}
	if status == "confirmed" {
		result.Error = ""
	}
	return result, commitDeliveryMutation(finishCtx, s, tx, nil)
}
