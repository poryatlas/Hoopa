package daemon

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

type notifyState struct {
	config notify.NotifyConfig
}

// The verified read-only root allows an absent config directory on legacy homes.
func (s *Server) openNotifyConfigRoot(ctx context.Context) (*store.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	root, err := store.OpenRootReadOnly(s.paths.ConfigDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, store.ControlError("validation_failed", "Cannot open notification configuration directory", nil)
	}
	return root, nil
}

func (s *Server) loadNotifyConfigAndPrepare(ctx context.Context) (notifyState, error) {
	root, err := s.openNotifyConfigRoot(ctx)
	if err != nil || root == nil {
		return notifyState{config: notify.NotifyConfig{SchemaVersion: store.SchemaVersion}}, err
	}
	defer root.Close()
	cfg, _, err := notify.LoadNotifyConfig(root)
	return notifyState{config: cfg}, err
}

// Prepare operational recipients before starting the SQLite transaction.
func (s *Server) loadOperationalNotifyConfig(ctx context.Context) (notify.PreparedNotifyConfig, error) {
	root, err := s.openNotifyConfigRoot(ctx)
	if err != nil || root == nil {
		return notify.PreparedNotifyConfig{}, err
	}
	defer root.Close()

	return notify.LoadNotifyConfigResilient(root)
}

// prepareIncidentSink keeps local observations available when notification
// configuration cannot be loaded. Call before entering SQLite or .config.lock.
func (s *Server) prepareIncidentSink(ctx context.Context) meter.IncidentSink {
	prepared, _ := s.loadOperationalNotifyConfig(ctx)
	return daemonIncidentSink{server: s, prepared: prepared}
}

// The collector and outage commit prepare their sink at the call site, before
// entering the SQLite transaction.
func (s *Server) incidentSink() meter.IncidentSink {
	return s.prepareIncidentSink(context.Background())
}

type daemonIncidentSink struct {
	server   *Server
	prepared notify.PreparedNotifyConfig
}

func (s daemonIncidentSink) ObserveTx(ctx context.Context, tx *sql.Tx, in meter.IncidentObservation) (string, bool, error) {
	result, err := notify.RecordObservationTx(ctx, tx, notify.ObservationInput{
		IncidentKey: in.IncidentKey, EventType: in.EventType, Severity: in.Severity,
		ScopeKind: in.ScopeKind, ScopeName: in.ScopeName, AffectedRoutes: in.AffectedRoutes,
		SourceKey: in.SourceKey, ObservedAt: in.ObservedAt, Summary: in.Summary,
		Context: in.Context, DiagnosticCommand: in.DiagnosticCommand, DoctorCommand: in.DoctorCommand,
	})
	if err != nil || result.Replayed || result.EventID == "" {
		return result.OccurrenceID, false, err
	}
	fields, _ := in.Context.(map[string]any)
	subscription, _ := fields["subscription"].(string)
	targets := s.prepared.MatchedTargets(notify.MatchEventInput{
		EventType: result.EventType, Transition: result.Transition, Severity: result.Severity,
		ScopeKind: in.ScopeKind, ScopeName: in.ScopeName, SubscriptionName: subscription,
		AffectedRoutes: in.AffectedRoutes,
	})
	deliveries, err := notify.EnqueueDeliveriesTx(ctx, tx, result, targets, time.Now().UTC())
	if err == nil && len(deliveries) != 0 {
		s.server.noteNotifyEnqueue(result.EventID)
	}
	return result.OccurrenceID, err == nil, err
}

func (s daemonIncidentSink) ResolveTx(ctx context.Context, tx *sql.Tx, in meter.IncidentResolution) (bool, error) {
	result, err := notify.ResolveIncidentTx(ctx, tx, notify.ResolveInput{
		IncidentKey: in.IncidentKey, SourceKey: in.SourceKey, ResolvedAt: in.ResolvedAt,
		Summary: in.Summary, Context: in.Context, DiagnosticCommand: in.DiagnosticCommand, DoctorCommand: in.DoctorCommand,
	})
	if err != nil || result.Replayed || result.EventID == "" {
		return false, err
	}
	deliveries, err := notify.EnqueueRecoveryDeliveriesTx(ctx, tx, result, time.Now().UTC())
	if err == nil && len(deliveries) != 0 {
		s.server.noteNotifyEnqueue(result.EventID)
	}
	return err == nil, err
}

func (s daemonIncidentSink) SupersedeTx(ctx context.Context, tx *sql.Tx, in meter.IncidentSupersession) (bool, error) {
	result, err := notify.SupersedeIncidentTx(ctx, tx, notify.SupersedeInput(in))
	return err == nil && !result.Replayed && result.EventID != "", err
}

func (s *Server) noteNotifyEnqueue(eventID string) {
	if s.notifyEnqueue == nil {
		return
	}
	s.notifyEnqueueMu.Lock()
	s.notifyEnqueuedEvents = append(s.notifyEnqueuedEvents, eventID)
	s.notifyEnqueueMu.Unlock()
	select {
	case s.notifyEnqueue <- struct{}{}:
	default:
	}
}

// The IncidentSink callers own their commits. Check for the enqueued event on
// the single writer connection once it is free, so a rollback cannot trigger
// a delivery or mark a snapshot dirty.
func (s *Server) notifyEnqueueLoop() {
	defer s.telemetryWG.Done()
	ctx := s.telemetryCtx
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.notifyEnqueue:
		}
		s.notifyEnqueueMu.Lock()
		events := s.notifyEnqueuedEvents
		s.notifyEnqueuedEvents = nil
		s.notifyEnqueueMu.Unlock()
		for _, id := range events {
			var exists bool
			err := s.telemetry.WriterDB().QueryRowContext(ctx,
				"SELECT EXISTS (SELECT 1 FROM channel_deliveries WHERE event_id = ?)", id).Scan(&exists)
			if err == nil && exists {
				s.wakeNotifyDispatcher()
				break
			}
		}
	}
}

func (s *Server) wakeNotifyDispatcher() {
	s.telemetry.MarkDirty()
	s.triggerTelemetryPublish()
	if s.notifyDispatcher != nil {
		s.notifyDispatcher.Wake()
	}
}

func (s *Server) notifyClientBuilder(ctx context.Context) notify.ClientBuilder {
	fetcher := s.healthSubscriptionManager().Fetcher
	return func(fetch store.FetchConfig, timeout time.Duration) (*http.Client, error) {
		setupCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		return fetcher.NewZeroRedirectHTTPClient(setupCtx, fetch, timeout)
	}
}
