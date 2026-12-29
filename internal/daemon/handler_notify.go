package daemon

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) handleNotifyChannels(w http.ResponseWriter, r *http.Request) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		if r.URL.RawQuery != "" {
			return nil, malformedNotifyQuery()
		}
		ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		prepared, err := s.loadNotifyConfigAndPrepare(ctx)
		if err != nil {
			return nil, err
		}
		var db *sql.DB
		if s.telemetry != nil {
			db = s.telemetry.WriterDB()
		}
		return notify.QueryNotifyChannels(ctx, db, prepared.config)
	})
}

func (s *Server) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		reply := prepareResponse(nil, store.ControlError("method_not_allowed", "This endpoint requires POST", nil))
		reply.status = http.StatusMethodNotAllowed
		reply.write(w)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, malformedNotifyQuery())
		return
	}
	var req struct {
		Channel string `json:"channel"`
	}
	if err := readRequestV2(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if strings.TrimSpace(req.Channel) == "" || strings.ContainsRune(req.Channel, 0) {
		writeError(w, store.ControlError("invalid_request", "A valid channel name is required", nil))
		return
	}
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		// Bound the wait for an occupied channel as well as the single send.
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		prepared, err := s.loadNotifyConfigAndPrepare(ctx)
		if err != nil {
			return nil, err
		}
		if s.telemetry == nil {
			return nil, store.ControlError("internal_error", "Telemetry store is unavailable", nil)
		}
		publish := func(ctx context.Context) bool {
			ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
			defer cancel()
			return s.publishSnapshotBestEffort(ctx)
		}
		return notify.RunTestSend(ctx, s.telemetry, prepared.config, req.Channel, s.notifyClientBuilder(ctx), publish, time.Now)
	})
}

func malformedNotifyQuery() error {
	return store.ControlError("invalid_request", "Notification endpoints do not accept query parameters",
		map[string]any{"reason": "malformed_query"})
}

func (s *Server) notificationHealth(ctx context.Context) notify.Health {
	if !s.shutdown.admitV2() {
		return notify.Health{State: "unknown"}
	}
	defer s.shutdown.v2WG.Done()
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	var db *sql.DB
	if s.telemetry != nil {
		db = s.telemetry.WriterDB()
	}
	return notify.QueryHealth(ctx, s.paths, db, true)
}

func (s *Server) handleNotifyReplay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		reply := prepareResponse(nil, store.ControlError("method_not_allowed", "This endpoint requires POST", nil))
		reply.status = http.StatusMethodNotAllowed
		reply.write(w)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, malformedNotifyQuery())
		return
	}
	var req struct {
		Apply bool `json:"apply"`
	}
	if err := readRequestV2(r, &req); err != nil {
		writeError(w, err)
		return
	}
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
		defer cancel()
		cfg, err := s.loadOperationalNotifyConfig(ctx)
		if err != nil || len(cfg.BrokenChannels) > 0 {
			return nil, store.ControlError("validation_failed", "Check notify.yaml and enabled channel files", nil)
		}
		if s.telemetry == nil {
			return nil, store.ControlError("internal_error", "Telemetry store is unavailable", nil)
		}
		result, err := notify.ReplayOpen(ctx, s.telemetry.WriterDB(), cfg, req.Apply, time.Now().UTC())
		if err != nil {
			return nil, store.ControlError("internal_error", "Cannot prepare notification replay", nil)
		}
		if req.Apply && len(result.Deliveries) > 0 {
			s.wakeNotifyDispatcher()
		}
		return result, nil
	})
}
