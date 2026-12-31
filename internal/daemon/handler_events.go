package daemon

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		opts, err := parseEventsQuery(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}
		if _, err := notify.QueryEvents(ctx, nil, opts); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		return notify.QueryEvents(ctx, s.eventReadDB(), opts)
	})
}

func (s *Server) handleEvent(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		if r.URL.RawQuery != "" {
			return nil, malformedEventsQuery()
		}
		eventID := r.PathValue("event_id")
		if notify.ValidateEventID(eventID) != nil {
			return nil, store.ControlError("invalid_request", "invalid event ID", map[string]any{"reason": "invalid_event_id"})
		}
		ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		event, err := notify.QueryEventByID(ctx, s.eventReadDB(), eventID, notify.SingleEventOptions{Source: "live_daemon", DaemonState: "running"})
		if errors.Is(err, notify.ErrEventNotFound) {
			return nil, store.ControlError("not_found", "event not found", map[string]any{"reason": "event_not_found"})
		}
		return event, err
	})
}

func (s *Server) eventReadDB() *sql.DB {
	if s.telemetry == nil {
		return nil
	}
	if s.hasPendingSettlementHandoffs() {
		s.triggerTelemetryPublish()
	}
	return s.telemetry.WriterDB()
}

func parseEventsQuery(raw string) (notify.EventListOptions, error) {
	params, err := url.ParseQuery(raw)
	if err != nil {
		return notify.EventListOptions{}, malformedEventsQuery()
	}
	opts := notify.EventListOptions{Source: "live_daemon", DaemonState: "running"}
	for key, values := range params {
		if len(values) != 1 || strings.TrimSpace(values[0]) == "" || strings.ContainsRune(values[0], 0) {
			return notify.EventListOptions{}, malformedEventsQuery()
		}
		value := values[0]
		switch key {
		case "type":
			opts.Type = value
		case "severity":
			opts.Severity = value
		case "scope_kind":
			switch value {
			case "route", "subscription", "pool", "core", "gate", "ring", "ring_peer":
				opts.ScopeKind = value
			case "all":
				opts.ScopeKind = ""
			default:
				return notify.EventListOptions{}, malformedEventsQuery()
			}
		case "scope_name":
			opts.ScopeName = value
		case "state":
			opts.State = value
		case "after_seq":
			opts.AfterSeq, err = strconv.ParseUint(value, 10, 64)
		case "limit":
			opts.Limit, err = strconv.Atoi(value)
			if opts.Limit < 1 || opts.Limit > 500 {
				return notify.EventListOptions{}, malformedEventsQuery()
			}
		default:
			return notify.EventListOptions{}, malformedEventsQuery()
		}
		if err != nil {
			return notify.EventListOptions{}, malformedEventsQuery()
		}
	}
	return opts, nil
}

func malformedEventsQuery() error {
	return store.ControlError("invalid_request", "Invalid events query", map[string]any{"reason": "malformed_query"})
}
