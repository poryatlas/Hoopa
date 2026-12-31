package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	eventsListSynopsis = "hoopa events [list] [--type <event-type>] [--severity info|warning|critical] [--scope-kind route|subscription|pool|core|gate|ring|ring_peer|all] [--scope <name>] [--state open|resolved|superseded|completed] [--after-seq <N>] [--limit <1..500>] [--offline] [--json]"
	eventsShowSynopsis = "hoopa events show <event-id> [--offline] [--json]"
)

func (a App) eventsCommand(inv Invocation, args []string) error {
	synopsis := eventsListSynopsis
	var eventID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "list":
			args = args[1:]
		case "show":
			if len(args) < 2 {
				return commandUsage("Events show requires an event ID", eventsShowSynopsis)
			}
			eventID, args, synopsis = args[1], args[2:], eventsShowSynopsis
			if err := notify.ValidateEventID(eventID); err != nil {
				return eventLookupError(err)
			}
		default:
			return commandUsage("Unknown events command", eventsListSynopsis+"\n       "+eventsShowSynopsis)
		}
	}

	flags := commandFlags("events")
	offline := flags.Bool("offline", false, "read the offline snapshot")
	opts := notify.EventListOptions{Limit: 50}
	after := "0"
	if eventID == "" {
		flags.StringVar(&opts.Type, "type", "", "event type")
		flags.StringVar(&opts.Severity, "severity", "", "event severity")
		flags.StringVar(&opts.ScopeKind, "scope-kind", "", "event scope kind")
		flags.StringVar(&opts.ScopeName, "scope", "", "event scope name")
		flags.StringVar(&opts.State, "state", "", "incident state")
		flags.StringVar(&after, "after-seq", "0", "event sequence cursor")
		flags.IntVar(&opts.Limit, "limit", 50, "page size")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid events arguments", synopsis)
	}

	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	path := "/v1/events/" + eventID
	if eventID == "" {
		var err error
		opts.AfterSeq, err = strconv.ParseUint(after, 10, 64)
		invalid := err != nil || opts.Limit < 1 || opts.Limit > 500
		flags.Visit(func(f *flag.Flag) {
			value := f.Value.String()
			invalid = invalid || strings.TrimSpace(value) == "" || strings.ContainsRune(value, 0)
		})
		if invalid {
			return commandUsage("Invalid events filter or pagination value", synopsis)
		}
		rawScopeKind := opts.ScopeKind
		if rawScopeKind == "all" {
			opts.ScopeKind = ""
		}
		if _, err := notify.QueryEvents(ctx, nil, opts); err != nil {
			return err
		}
		query := url.Values{"limit": {strconv.Itoa(opts.Limit)}, "after_seq": {strconv.FormatUint(opts.AfterSeq, 10)}}
		for name, value := range map[string]string{
			"type": opts.Type, "severity": opts.Severity, "scope_kind": rawScopeKind,
			"scope_name": opts.ScopeName, "state": opts.State,
		} {
			if value != "" {
				query.Set(name, value)
			}
		}
		path = withQuery("/v1/events", query)
	}
	data, err := a.CallV2WithFallback(ctx, inv.Paths, *offline, http.MethodGet, path, func(ctx context.Context) (json.RawMessage, error) {
		return queryOfflineEvents(ctx, inv.Paths, eventID, opts)
	})
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var out strings.Builder
	if eventID != "" {
		var result notify.EventDetailResponse
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
		appendReportMetadata(&out, result.DaemonState, result.LatestObservedAt)
		if result.Incident != nil {
			appendIncidentSummary(&out, *result.Incident)
		}
		appendEventSummary(&out, result.Event)
	} else {
		var result notify.EventListResponse
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
		appendReportMetadata(&out, result.DaemonState, result.LatestObservedAt)
		for _, incident := range result.Incidents {
			appendIncidentSummary(&out, incident)
		}
		for _, event := range result.Events {
			appendEventSummary(&out, event)
		}
		if len(result.Events) == 0 {
			fmt.Fprintln(&out, "No events.")
		}
		if result.HasMore {
			fmt.Fprintf(&out, "Next page: --after-seq %d\n", result.NextAfterSeq)
		}
	}
	_, err = fmt.Fprint(inv.Stdout, out.String())
	return err
}

func queryOfflineEvents(ctx context.Context, paths store.Paths, eventID string, opts notify.EventListOptions) (json.RawMessage, error) {
	reader, state, err := meter.OpenOfflineSnapshot(ctx, paths)
	if err != nil {
		return nil, err
	}
	var db *sql.DB
	if state != meter.OfflineStateEmpty {
		defer reader.Close()
		db = reader.DB()
	}

	var result any
	if eventID == "" {
		result, err = notify.QueryEvents(ctx, db, opts)
	} else {
		result, err = notify.QueryEventByID(ctx, db, eventID, notify.SingleEventOptions{})
	}
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, eventLookupError(err)
	}
	return json.Marshal(result)
}

func eventLookupError(err error) error {
	switch {
	case errors.Is(err, notify.ErrInvalidEventID):
		return store.ControlError("invalid_request", "invalid event ID", map[string]any{"reason": "invalid_event_id"})
	case errors.Is(err, notify.ErrEventNotFound):
		return store.ControlError("not_found", "event not found", map[string]any{"reason": "event_not_found"})
	default:
		return fmt.Errorf("%w: could not read event history", meter.ErrTelemetrySnapshotCorrupt)
	}
}

func appendIncidentSummary(out *strings.Builder, item notify.IncidentSummary) {
	fmt.Fprintf(out, "Incident %s %s %s %s/%s %s (%d observations, %s to %s)\n",
		item.OccurrenceID, item.EventType, item.Severity, item.ScopeKind, item.ScopeName,
		item.State, item.OccurrenceCount, item.FirstSeenAt, item.LastSeenAt)
}

func appendEventSummary(out *strings.Builder, item notify.EventWithDeliveries) {
	fmt.Fprintf(out, "%d %s %s %s %s %s/%s %s\n",
		item.EventSeq, item.EventID, item.CreatedAt, item.EventType, item.Severity,
		item.ScopeKind, item.ScopeName, item.Transition)
	fmt.Fprintf(out, "  %s\n", item.Summary)
	for _, delivery := range item.Deliveries {
		fmt.Fprintf(out, "  %s %s (%d/%d attempts)", delivery.ChannelName, delivery.Status, delivery.AttemptCount, delivery.MaxAttempts)
		if delivery.LastHTTPStatus != nil {
			fmt.Fprintf(out, " HTTP %d", *delivery.LastHTTPStatus)
		}
		if delivery.LastError != "" {
			fmt.Fprintf(out, " %s", delivery.LastError)
		}
		fmt.Fprintln(out)
	}
	if item.DiagnosticCommand != "" {
		fmt.Fprintf(out, "  Diagnose: %s\n", item.DiagnosticCommand)
	}
	if item.DoctorCommand != "" {
		fmt.Fprintf(out, "  Doctor: %s\n", item.DoctorCommand)
	}
}
