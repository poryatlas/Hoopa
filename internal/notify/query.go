package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

var (
	ErrInvalidEventID = errors.New("invalid event ID")
	ErrEventNotFound  = errors.New("event not found")
	eventIDPattern    = regexp.MustCompile(`^(?:[0-9a-f]{32}|[a-zA-Z0-9_-]{8,64})$`)
)

// ValidateEventID checks the lookup token before querying retained history.
func ValidateEventID(id string) error {
	if !eventIDPattern.MatchString(id) {
		return ErrInvalidEventID
	}
	return nil
}

type EventListOptions struct {
	Source      string
	DaemonState string
	Type        string
	Severity    string
	ScopeKind   string
	ScopeName   string
	State       string
	AfterSeq    uint64
	Limit       int
}

type SingleEventOptions struct {
	Source      string
	DaemonState string
}

type EventMetadata struct {
	Source           string  `json:"source"`
	DaemonState      string  `json:"daemon_state"`
	CommitSeq        *uint64 `json:"commit_seq"`
	HasObservations  bool    `json:"has_observations"`
	LatestObservedAt *string `json:"latest_observed_at"`
	PublishedAt      *string `json:"published_at"`
}

type EventListResponse struct {
	EventMetadata
	NextAfterSeq uint64                `json:"next_after_seq"`
	HasMore      bool                  `json:"has_more"`
	Incidents    []IncidentSummary     `json:"incidents"`
	Events       []EventWithDeliveries `json:"events"`
}

type EventDetailResponse struct {
	EventMetadata
	Event    EventWithDeliveries `json:"event"`
	Incident *IncidentSummary    `json:"incident"`
}

type IncidentSummary struct {
	OccurrenceID             string   `json:"occurrence_id"`
	IncidentKey              string   `json:"incident_key"`
	EventType                string   `json:"event_type"`
	Severity                 string   `json:"severity"`
	ScopeKind                string   `json:"scope_kind"`
	ScopeName                string   `json:"scope_name"`
	AffectedRoutes           []string `json:"affected_routes"`
	State                    string   `json:"state"`
	SupersededByOccurrenceID *string  `json:"superseded_by_occurrence_id"`
	OccurrenceCount          int      `json:"occurrence_count"`
	FirstSeenAt              string   `json:"first_seen_at"`
	LastSeenAt               string   `json:"last_seen_at"`
	ResolvedAt               *string  `json:"resolved_at"`
}

type EventWithDeliveries struct {
	EventSeq          uint64            `json:"event_seq"`
	EventID           string            `json:"event_id"`
	OccurrenceID      *string           `json:"occurrence_id"`
	Transition        string            `json:"transition"`
	EventType         string            `json:"event_type"`
	Severity          string            `json:"severity"`
	ScopeKind         string            `json:"scope_kind"`
	ScopeName         string            `json:"scope_name"`
	Summary           string            `json:"summary"`
	Context           json.RawMessage   `json:"context"`
	DiagnosticCommand string            `json:"diagnostic_command"`
	DoctorCommand     string            `json:"doctor_command"`
	CreatedAt         string            `json:"created_at"`
	Deliveries        []DeliverySummary `json:"deliveries"`
}

type DeliverySummary struct {
	ChannelName    string  `json:"channel_name"`
	ChannelType    string  `json:"channel_type"`
	Origin         string  `json:"-"`
	Status         string  `json:"status"`
	AttemptCount   int     `json:"attempt_count"`
	MaxAttempts    int     `json:"max_attempts"`
	LastHTTPStatus *int    `json:"last_http_status"`
	LastError      string  `json:"last_error"`
	AmbiguityFlag  bool    `json:"-"`
	CompletedAt    *string `json:"completed_at"`
}

const (
	eventColumns = `
		e.event_seq, e.event_id, e.occurrence_id, e.transition, e.event_type,
		e.severity, e.scope_kind, e.scope_name, e.summary, e.context_json,
		e.diagnostic_command, e.doctor_command, e.created_at
	`
	incidentColumns = `
		i.occurrence_id, i.incident_key, i.event_type, i.severity, i.scope_kind, i.scope_name,
		i.affected_routes_json, i.state, i.superseded_by_occurrence_id, i.occurrence_count,
		i.first_seen_at, i.last_seen_at, i.resolved_at
	`
)

func newEventMetadata(source, daemonState string) EventMetadata {
	if source == "" {
		source = "offline_snapshot"
	}
	if daemonState == "" {
		daemonState = "unknown"
		if source == "live_daemon" {
			daemonState = "running"
		}
	}
	return EventMetadata{Source: source, DaemonState: daemonState}
}

// QueryEventsEmpty projects an uninitialized home with the requested cursor.
func QueryEventsEmpty(opts EventListOptions) EventListResponse {
	return EventListResponse{
		EventMetadata: newEventMetadata(opts.Source, opts.DaemonState),
		NextAfterSeq:  opts.AfterSeq, Incidents: []IncidentSummary{}, Events: []EventWithDeliveries{},
	}
}

// QueryEvents reads a stable page and its incidents and deliveries in one
// SQLite snapshot. A nil db represents an uninitialized home.
func QueryEvents(ctx context.Context, db *sql.DB, opts EventListOptions) (EventListResponse, error) {
	if opts.Limit == 0 {
		opts.Limit = 50
	}
	if err := validateEventListOptions(opts); err != nil {
		return EventListResponse{}, err
	}
	result := QueryEventsEmpty(opts)
	if db == nil {
		return result, nil
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return EventListResponse{}, err
	}
	defer tx.Rollback()
	if err := readEventMetadata(ctx, tx, &result.EventMetadata); err != nil {
		return EventListResponse{}, err
	}
	if opts.AfterSeq <= math.MaxInt64 {
		filter, args := eventFilters(opts, "e")
		args = append([]any{opts.AfterSeq}, args...)
		args = append(args, opts.Limit+1)
		result.Events, err = queryEventRows(ctx, tx, `
			SELECT `+eventColumns+`
			FROM events AS e LEFT JOIN incidents AS i ON i.occurrence_id = e.occurrence_id
			WHERE e.event_seq > ?`+filter+` ORDER BY e.event_seq ASC LIMIT ?
		`, args...)
		if err != nil {
			return EventListResponse{}, err
		}
		if len(result.Events) > opts.Limit {
			result.Events, result.HasMore = result.Events[:opts.Limit], true
		}
		if len(result.Events) > 0 {
			result.NextAfterSeq = result.Events[len(result.Events)-1].EventSeq
		}
	}

	if err := readEventDeliveries(ctx, tx, result.Events); err != nil {
		return EventListResponse{}, err
	}
	result.Incidents, err = readPageIncidents(ctx, tx, opts, result.Events)
	if err != nil {
		return EventListResponse{}, err
	}
	return result, tx.Commit()
}

func validateEventListOptions(opts EventListOptions) error {
	if opts.Limit < 1 || opts.Limit > 500 {
		return invalidEventQuery("limit must be between 1 and 500")
	}
	if opts.Type != "" && opts.Type != "notify_test" && !isOperationalEvent(opts.Type) {
		return invalidEventQuery("unsupported event type")
	}
	if opts.Severity != "" && SeverityRank(opts.Severity) == 0 {
		return invalidEventQuery("unsupported event severity")
	}
	switch opts.ScopeKind {
	case "", "route", "subscription", "pool", "core", "gate", "ring", "ring_peer":
	default:
		return invalidEventQuery("unsupported event scope kind")
	}
	switch opts.State {
	case "", IncidentOpen, IncidentResolved, IncidentSuperseded, IncidentCompleted:
	default:
		return invalidEventQuery("unsupported incident state")
	}
	return nil
}

func invalidEventQuery(message string) error {
	return store.ControlError("invalid_request", message, map[string]any{"reason": "malformed_query"})
}

func eventFilters(opts EventListOptions, alias string) (string, []any) {
	var sqlFilter strings.Builder
	var args []any
	if opts.Type != "" {
		sqlFilter.WriteString(" AND (" + alias + ".event_type = ?")
		args = append(args, opts.Type)
		if opts.Type == "apply_rolled_back" {
			sqlFilter.WriteString(" OR " + alias + ".event_type = 'automatic_rollback'")
		}
		sqlFilter.WriteString(")")
	}
	for _, filter := range []struct{ col, value string }{
		{alias + ".severity", opts.Severity}, {alias + ".scope_kind", opts.ScopeKind},
		{alias + ".scope_name", opts.ScopeName}, {"i.state", opts.State},
	} {
		if filter.value != "" {
			sqlFilter.WriteString(" AND " + filter.col + " = ?")
			args = append(args, filter.value)
		}
	}
	return sqlFilter.String(), args
}

func readEventMetadata(ctx context.Context, tx *sql.Tx, result *EventMetadata) error {
	var commitSeq uint64
	var latest, published *string
	if err := tx.QueryRowContext(ctx, `
		WITH latest_times AS (
			SELECT (SELECT MAX(created_at) FROM events) AS event_at,
			       (SELECT MAX(last_seen_at) FROM incidents) AS incident_at
		)
		SELECT commit_seq, event_at IS NOT NULL,
		       NULLIF(MAX(COALESCE(event_at, ''), COALESCE(incident_at, '')), ''), published_at
		FROM snapshot_meta CROSS JOIN latest_times WHERE id = 1
	`).Scan(&commitSeq, &result.HasObservations, &latest, &published); err != nil {
		return err
	}
	result.CommitSeq = &commitSeq
	result.LatestObservedAt = latest
	if result.Source == "offline_snapshot" {
		result.PublishedAt = published
	}
	return normalizeEventTimes(result.LatestObservedAt, result.PublishedAt)
}

// QueryEventByID looks up an event across the full retained history.
func QueryEventByID(ctx context.Context, db *sql.DB, eventID string, opts SingleEventOptions) (EventDetailResponse, error) {
	if err := ValidateEventID(eventID); err != nil {
		return EventDetailResponse{}, err
	}
	if db == nil {
		return EventDetailResponse{}, ErrEventNotFound
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return EventDetailResponse{}, err
	}
	defer tx.Rollback()

	events, err := queryEventRows(ctx, tx, "SELECT "+eventColumns+" FROM events AS e WHERE e.event_id = ?", eventID)
	if err != nil {
		return EventDetailResponse{}, err
	}
	if len(events) == 0 {
		return EventDetailResponse{}, ErrEventNotFound
	}
	if err := readEventDeliveries(ctx, tx, events); err != nil {
		return EventDetailResponse{}, err
	}
	result := EventDetailResponse{Event: events[0], EventMetadata: newEventMetadata(opts.Source, opts.DaemonState)}
	if result.Event.OccurrenceID != nil {
		incident, err := scanIncident(tx.QueryRowContext(ctx, "SELECT "+incidentColumns+" FROM incidents AS i WHERE i.occurrence_id = ?", *result.Event.OccurrenceID))
		if err != nil {
			return EventDetailResponse{}, err
		}
		result.Incident = &incident
	}
	if err := readEventMetadata(ctx, tx, &result.EventMetadata); err != nil {
		return EventDetailResponse{}, err
	}
	return result, tx.Commit()
}

func queryEventRows(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]EventWithDeliveries, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []EventWithDeliveries{}
	for rows.Next() {
		var e EventWithDeliveries
		var rawContext string
		if err := rows.Scan(&e.EventSeq, &e.EventID, &e.OccurrenceID, &e.Transition,
			&e.EventType, &e.Severity, &e.ScopeKind, &e.ScopeName, &e.Summary,
			&rawContext, &e.DiagnosticCommand, &e.DoctorCommand, &e.CreatedAt); err != nil {
			return nil, err
		}
		if err := normalizeEventTimes(&e.CreatedAt); err != nil {
			return nil, err
		}
		if isRingScope(e.ScopeKind) {
			if RingScope(e.EventType) != e.ScopeKind || !ringEventID.MatchString(e.EventID) {
				return nil, errors.New("invalid stored Ring event")
			}
			e.ScopeName, e.Summary = safeRingAlias(e.ScopeName), e.EventType
			e.DiagnosticCommand, e.DoctorCommand = ringAction, ringAction
			e.Context, err = json.Marshal(ringEvidence(rawContext))
		} else {
			e.EventType = publicEventType(e.EventType)
			e.ScopeName = store.RedactPrivateURLs(e.ScopeName)
			e.Summary = store.RedactPrivateURLs(e.Summary)
			e.DiagnosticCommand = store.RedactPrivateURLs(e.DiagnosticCommand)
			e.DoctorCommand = store.RedactPrivateURLs(e.DoctorCommand)
			e.Context, err = redactEventContext(rawContext)
		}
		if err != nil {
			return nil, err
		}
		e.Deliveries = []DeliverySummary{}
		events = append(events, e)
	}
	return events, rows.Err()
}

func publicEventType(eventType string) string {
	if eventType == "automatic_rollback" {
		return "apply_rolled_back"
	}
	return eventType
}

func redactEventContext(raw string) (json.RawMessage, error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var fields map[string]any
	if err := decoder.Decode(&fields); err != nil {
		return nil, errors.New("invalid stored event context")
	}
	if fields == nil {
		fields = map[string]any{}
	}
	return json.Marshal(redactEventValue(fields))
}

func redactEventValue(value any) any {
	switch v := value.(type) {
	case string:
		return store.RedactPrivateURLs(v)
	case []any:
		for i := range v {
			v[i] = redactEventValue(v[i])
		}
	case map[string]any:
		for key, item := range v {
			if strings.EqualFold(key, "headers") || store.SensitiveField(key) {
				v[key] = "<redacted>"
			} else {
				v[key] = redactEventValue(item)
			}
		}
	}
	return value
}

func readEventDeliveries(ctx context.Context, tx *sql.Tx, events []EventWithDeliveries) error {
	if len(events) == 0 {
		return nil
	}
	ids := make([]any, len(events))
	indexes := make(map[string]int, len(events))
	for i, e := range events {
		ids[i], indexes[e.EventID] = e.EventID, i
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT event_id, channel_name, channel_type,
		       COALESCE(json_extract(frozen_target_json, '$.origin'), ''),
		       status, attempt_count, max_attempts, ambiguity_flag,
		       last_http_status, last_error, completed_at
		FROM channel_deliveries WHERE event_id IN (`+eventPlaceholders(len(ids))+`)
		ORDER BY delivery_id
	`, ids...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var eventID string
		var d DeliverySummary
		if err := rows.Scan(&eventID, &d.ChannelName, &d.ChannelType, &d.Origin, &d.Status, &d.AttemptCount, &d.MaxAttempts,
			&d.AmbiguityFlag, &d.LastHTTPStatus, &d.LastError, &d.CompletedAt); err != nil {
			return err
		}
		if err := normalizeEventTimes(d.CompletedAt); err != nil {
			return err
		}
		if d.Origin != "" {
			d.Origin = store.RedactWebhookURL(d.Origin)
		}
		d.ChannelName = store.RedactPrivateURLs(d.ChannelName)
		d.LastError = store.RedactPrivateURLs(d.LastError)
		i := indexes[eventID]
		if isRingScope(events[i].ScopeKind) && d.LastError != "" {
			d.LastError = "delivery_failed"
		}
		events[i].Deliveries = append(events[i].Deliveries, d)
	}
	return rows.Err()
}

func readPageIncidents(ctx context.Context, tx *sql.Tx, opts EventListOptions, events []EventWithDeliveries) ([]IncidentSummary, error) {
	filter, args := eventFilters(opts, "i")
	query := "SELECT " + incidentColumns + " FROM incidents AS i WHERE (i.state = 'open'" + filter + ")"
	ids := make([]any, 0, len(events))
	for _, event := range events {
		if event.OccurrenceID != nil {
			ids = append(ids, *event.OccurrenceID)
		}
	}
	if len(ids) > 0 {
		query += " OR i.occurrence_id IN (" + eventPlaceholders(len(ids)) + ")"
		args = append(args, ids...)
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY i.occurrence_id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	incidents := []IncidentSummary{}
	for rows.Next() {
		incident, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		incidents = append(incidents, incident)
	}
	return incidents, rows.Err()
}

func scanIncident(row interface{ Scan(...any) error }) (IncidentSummary, error) {
	var i IncidentSummary
	var routes string
	if err := row.Scan(&i.OccurrenceID, &i.IncidentKey, &i.EventType, &i.Severity,
		&i.ScopeKind, &i.ScopeName, &routes, &i.State, &i.SupersededByOccurrenceID,
		&i.OccurrenceCount, &i.FirstSeenAt, &i.LastSeenAt, &i.ResolvedAt); err != nil {
		return IncidentSummary{}, err
	}
	if err := json.Unmarshal([]byte(routes), &i.AffectedRoutes); err != nil {
		return IncidentSummary{}, errors.New("invalid stored incident routes")
	}
	if err := normalizeEventTimes(&i.FirstSeenAt, &i.LastSeenAt, i.ResolvedAt); err != nil {
		return IncidentSummary{}, err
	}
	if isRingScope(i.ScopeKind) {
		if RingScope(i.EventType) != i.ScopeKind {
			return IncidentSummary{}, errors.New("invalid stored Ring incident")
		}
		i.ScopeName = safeRingAlias(i.ScopeName)
		i.IncidentKey = i.ScopeKind + ":" + i.ScopeName + ":" + i.EventType
		i.AffectedRoutes = []string{}
		return i, nil
	}
	i.EventType = publicEventType(i.EventType)
	i.IncidentKey = store.RedactPrivateURLs(i.IncidentKey)
	i.ScopeName = store.RedactPrivateURLs(i.ScopeName)
	i.AffectedRoutes = redactedLabels(i.AffectedRoutes)
	return i, nil
}

func eventPlaceholders(n int) string { return strings.Repeat("?,", n-1) + "?" }

func normalizeEventTimes(values ...*string) error {
	for _, value := range values {
		if value == nil {
			continue
		}
		t, err := meter.ParseTimestamp(*value)
		if err != nil {
			return errors.New("invalid stored event timestamp")
		}
		*value = meter.FormatWireTimestamp(t)
	}
	return nil
}

type NotifyChannelsResponse struct {
	Channels []NotifyChannelSummary `json:"channels"`
	Rules    []NotifyRuleSummary    `json:"rules"`
}

type NotifyChannelSummary struct {
	Name                  string            `json:"name"`
	InstanceID            string            `json:"instance_id"`
	Type                  string            `json:"type"`
	Preset                string            `json:"preset"`
	Builtin               bool              `json:"builtin"`
	Enabled               bool              `json:"enabled"`
	Fetch                 store.FetchConfig `json:"fetch"`
	AllowInsecureLoopback bool              `json:"allow_insecure_loopback"`
	TimeoutMS             int               `json:"timeout_ms"`
	MaxAttempts           int               `json:"max_attempts"`
	MaxPendingDeliveries  int               `json:"max_pending_deliveries"`
	HasSecretRef          bool              `json:"has_secret_ref"`
	PendingDeliveries     int64             `json:"pending_deliveries"`
	InFlightCount         int64             `json:"in_flight_count"`
	ConfirmedCount        int64             `json:"confirmed_count"`
	FailedCount           int64             `json:"failed_count"`
	UnconfirmedCount      int64             `json:"unconfirmed_count"`
	DroppedCount          int64             `json:"dropped_count"`
}

type NotifyRuleSummary struct {
	Name          string   `json:"name"`
	Routes        []string `json:"routes"`
	Subscriptions []string `json:"subscriptions"`
	Events        []string `json:"events"`
	MinSeverity   string   `json:"min_severity"`
	Channels      []string `json:"channels"`
}

// QueryNotifyChannels projects configured channels and their retained delivery
// counts by instance ID. The built-in terminal log has no webhook deliveries.
func QueryNotifyChannels(ctx context.Context, db *sql.DB, cfg NotifyConfig) (NotifyChannelsResponse, error) {
	result := NotifyChannelsResponse{
		Channels: []NotifyChannelSummary{{
			Name: TerminalLogName, InstanceID: TerminalLogInstanceID, Type: TerminalLogName,
			Builtin: true, Enabled: true, Fetch: store.FetchConfig{Mode: "direct"},
		}},
		Rules: make([]NotifyRuleSummary, 0, len(cfg.Rules)),
	}
	for _, rule := range cfg.Rules {
		result.Rules = append(result.Rules, NotifyRuleSummary{
			Name: store.RedactPrivateURLs(rule.Name), Routes: redactedLabels(rule.Routes),
			Subscriptions: redactedLabels(rule.Subscriptions), Events: redactedLabels(rule.Events),
			MinSeverity: rule.MinSeverity, Channels: redactedLabels(rule.Channels),
		})
	}
	indexes := make(map[string]int, len(cfg.Channels))
	for _, ch := range cfg.Channels {
		fetch := ch.Fetch
		if fetch.Mode == "" {
			fetch.Mode = "direct"
		}
		fetch.Route = store.RedactPrivateURLs(fetch.Route)
		indexes[ch.InstanceID] = len(result.Channels)
		result.Channels = append(result.Channels, NotifyChannelSummary{
			Name: store.RedactPrivateURLs(ch.Name), InstanceID: ch.InstanceID, Type: ch.Type, Preset: ch.Preset,
			Enabled: ch.IsEnabled(), Fetch: fetch, AllowInsecureLoopback: ch.AllowInsecureLoopback,
			TimeoutMS: ch.TimeoutMS, MaxAttempts: ch.MaxAttempts, MaxPendingDeliveries: ch.MaxPendingDeliveries,
			HasSecretRef: ch.URLFile != "" || ch.SecretFile != "" || ch.HeadersFile != "",
		})
	}
	if db == nil || len(indexes) == 0 {
		return result, nil
	}

	rows, err := db.QueryContext(ctx, `
		SELECT channel_instance_id, status, COUNT(*) FROM channel_deliveries
		GROUP BY channel_instance_id, status
	`)
	if err != nil {
		return NotifyChannelsResponse{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, status string
		var total int64
		if err := rows.Scan(&id, &status, &total); err != nil {
			return NotifyChannelsResponse{}, err
		}
		index, ok := indexes[id]
		if !ok {
			continue
		}
		ch := &result.Channels[index]
		switch status {
		case "pending":
			ch.PendingDeliveries = total
		case "in_flight":
			ch.InFlightCount = total
		case "confirmed":
			ch.ConfirmedCount = total
		case "failed":
			ch.FailedCount = total
		case "unconfirmed":
			ch.UnconfirmedCount = total
		case "dropped":
			ch.DroppedCount = total
		}
	}
	return result, rows.Err()
}

func redactedLabels(labels []string) []string {
	result := make([]string, len(labels))
	for i, label := range labels {
		result[i] = store.RedactPrivateURLs(label)
	}
	return result
}
