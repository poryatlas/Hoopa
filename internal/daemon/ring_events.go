package daemon

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strconv"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

const pendingRingEventsFile = "ring-events-pending.json"

// RingEvent is a confirmed transition from the Ring monitor. ScopeID is the
// stable subject (lease ID for a Gate). Raw observation identities are used
// only to derive workspace-local aliases and replay keys.
type RingEvent struct {
	Source, InstanceID, ScopeID string
	Sequence, LeaseRevision     uint64
	Code, Severity, Transition  string
	ForceEscalate               bool
	OccurredAt                  time.Time
	Evidence                    notify.RingEvidence
}

type pendingRingEvent struct {
	Alias         string              `json:"scope_alias"`
	SourceKey     string              `json:"source_key"`
	Code          string              `json:"code"`
	Severity      string              `json:"severity"`
	Transition    string              `json:"transition"`
	ForceEscalate bool                `json:"force_escalate,omitempty"`
	OccurredAt    time.Time           `json:"occurred_at"`
	Evidence      notify.RingEvidence `json:"evidence"`
}

// RingEventJournal serializes submission and replay for one daemon. The
// owner calls Replay on startup and after a deferred write. Call outside
// runtime and configuration locks.
type RingEventJournal struct {
	server *Server
	mu     sync.Mutex
}

func NewRingEventJournal(s *Server) *RingEventJournal {
	return &RingEventJournal{server: s}
}

func ringAlias(parts ...string) string {
	// Length-prefix the components so arbitrary identifiers cannot collide
	// through a separator embedded in a private name.
	h := sha256.New()
	for _, p := range parts {
		io.WriteString(h, strconv.Itoa(len(p))+":")
		io.WriteString(h, p)
	}
	return "ring-" + hex.EncodeToString(h.Sum(nil)[:12])
}

func (j *RingEventJournal) Record(ctx context.Context, in RingEvent) error {
	if in.Source == "" || in.InstanceID == "" || in.ScopeID == "" || j.server.state == nil {
		return errors.New("missing Ring observation identity")
	}
	scope := notify.RingScope(in.Code)
	alias := ringAlias(j.server.state.Path(), scope, in.ScopeID)
	transitionTag := in.Transition
	if in.ForceEscalate {
		transitionTag = notify.TransitionEscalated
	}
	source := ringAlias(alias, in.Code, transitionTag, in.Source, in.InstanceID, strconv.FormatUint(in.Sequence, 10))
	if in.Code == "ring_gate_expiring" {
		// A renewed lease gets a new warning. Repeated samples of the same
		// revision (even across plugin restarts) must not warn twice.
		alias = ringAlias(alias, strconv.FormatUint(in.LeaseRevision, 10))
		source = ringAlias(alias, in.Code, in.Transition)
	}
	ev := pendingRingEvent{
		Alias: alias, SourceKey: source, Code: in.Code, Severity: in.Severity,
		Transition: in.Transition, ForceEscalate: in.ForceEscalate,
		OccurredAt: in.OccurredAt.UTC(), Evidence: in.Evidence.Sanitized(),
	}
	return j.flush(ctx, &ev)
}

func (j *RingEventJournal) Replay(ctx context.Context) error { return j.flush(ctx, nil) }

func (ev pendingRingEvent) valid() bool {
	switch ev.Transition {
	case notify.TransitionOpened, notify.TransitionRecovered, notify.TransitionCompleted:
	default:
		return false
	}
	return notify.RingScope(ev.Code) != "" && notify.SeverityRank(ev.Severity) != 0 &&
		!ev.OccurredAt.IsZero() && notify.ValidRingAlias(ev.Alias) && notify.ValidRingAlias(ev.SourceKey)
}

func (j *RingEventJournal) pending() ([]pendingRingEvent, error) {
	f, st, err := j.server.state.OpenFileVerifiedReadOnly(pendingRingEventsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var events []pendingRingEvent
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if st.Nlink != 1 || dec.Decode(&events) != nil || len(events) == 0 || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid pending Ring events")
	}
	for i := range events {
		if !events[i].valid() {
			return nil, errors.New("invalid pending Ring transition")
		}
		events[i].Evidence = events[i].Evidence.Sanitized()
	}
	return events, nil
}

func (j *RingEventJournal) flush(ctx context.Context, next *pendingRingEvent) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.server
	if s.state == nil {
		return errors.New("Ring journal state unavailable")
	}
	events, err := j.pending()
	if err != nil {
		return err
	}
	if next != nil {
		if !next.valid() {
			return errors.New("invalid Ring transition")
		}
		seen := false
		for _, ev := range events {
			if ev.SourceKey == next.SourceKey {
				seen = true
				break
			}
		}
		if !seen {
			events = append(events, *next)
			if err := s.state.WriteJSONAtomic(pendingRingEventsFile, events); err != nil {
				return err
			}
		}
	}
	if len(events) == 0 {
		return nil
	}
	if s.telemetry == nil || s.telemetry.WriterDB() == nil {
		return errors.New("Ring telemetry unavailable")
	}
	// As with other operational events, preserve local evidence when notify
	// configuration cannot be read. Never hold the writer during config I/O.
	prepared, _ := s.loadOperationalNotifyConfig(ctx)
	alertsEnabled := s.ringAlertsEnabled()
	tx, err := s.telemetry.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var latest time.Time
	for _, ev := range events {
		changed, err := ev.persist(ctx, tx, prepared, alertsEnabled)
		if err != nil {
			return errors.New("Ring event transaction deferred")
		}
		if changed && ev.OccurredAt.After(latest) {
			latest = ev.OccurredAt
		}
	}
	if !latest.IsZero() {
		if _, err := meter.BumpCommitSeqTx(ctx, tx, &latest, true); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !latest.IsZero() && alertsEnabled {
		s.wakeNotifyDispatcher()
	}
	// A crash here leaves the same source keys for the SQLite replay ledger.
	return s.state.RemoveFile(pendingRingEventsFile)
}

func (s *Server) ringAlertsEnabled() bool {
	if s.paths.ConfigDir == "" {
		return false
	}
	root, err := store.OpenRootReadOnly(s.paths.ConfigDir)
	if err != nil {
		return false
	}
	defer root.Close()
	cfg, present, err := store.LoadRingConfig(root)
	if err != nil || !present {
		return false
	}
	return cfg.Diagnostics.Alerts
}

func (ev pendingRingEvent) persist(ctx context.Context, tx *sql.Tx, cfg notify.PreparedNotifyConfig, alertsEnabled bool) (bool, error) {
	scope := notify.RingScope(ev.Code)
	in := notify.ObservationInput{
		IncidentKey: scope + ":" + ev.Alias + ":" + ev.Code, SourceKey: ev.SourceKey,
		ScopeKind: scope, ScopeName: ev.Alias, EventType: ev.Code,
		Severity: ev.Severity, ForceEscalate: ev.ForceEscalate,
		ObservedAt: ev.OccurredAt, Context: ev.Evidence,
	}
	var result notify.RecordResult
	var err error
	switch ev.Transition {
	case notify.TransitionOpened:
		result, err = notify.RecordObservationTx(ctx, tx, in)
	case notify.TransitionRecovered:
		result, err = notify.ResolveIncidentTx(ctx, tx, notify.ResolveInput{
			IncidentKey: in.IncidentKey, SourceKey: ev.SourceKey, ResolvedAt: ev.OccurredAt, Context: ev.Evidence,
		})
	case notify.TransitionCompleted:
		result, err = notify.RecordCompletedEventTx(ctx, tx, in)
	}
	if err != nil || result.Replayed || result.NoOpenIncident {
		return false, err
	}
	if !alertsEnabled {
		return true, nil
	}
	if result.Transition == notify.TransitionRecovered {
		_, err = notify.EnqueueRecoveryDeliveriesTx(ctx, tx, result, ev.OccurredAt)
	} else if result.EventID != "" {
		targets := cfg.MatchedTargets(notify.MatchEventInput{
			EventType: result.EventType, Transition: result.Transition, Severity: result.Severity,
			ScopeKind: scope, ScopeName: ev.Alias,
		})
		_, err = notify.EnqueueDeliveriesTx(ctx, tx, result, targets, ev.OccurredAt)
	}
	return true, err
}
