package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

// Health deliberately contains no recipient names, origins, errors or secret references.
type Health struct {
	State         string `json:"state"`
	Pending       int    `json:"pending"`
	Retrying      int    `json:"retrying"`
	Failed        int    `json:"failed"`
	DeliveryKnown bool   `json:"delivery_known"`
}

// Unknown delivery counts are null, distinct from a verified empty queue.
func (h Health) MarshalJSON() ([]byte, error) {
	if !h.DeliveryKnown {
		return json.Marshal(struct {
			State         string `json:"state"`
			DeliveryKnown bool   `json:"delivery_known"`
			Pending       *int   `json:"pending"`
			Retrying      *int   `json:"retrying"`
			Failed        *int   `json:"failed"`
		}{State: h.State})
	}
	type wire Health
	return json.Marshal(wire(h))
}

// Do not project unknown server strings or malformed counters into a doctor
// report. This also permits a newer daemon to add states safely.
func (h *Health) UnmarshalJSON(raw []byte) error {
	type wire Health
	var v wire
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*h = Health{State: "unknown"}
	switch v.State {
	case "unconfigured", "disabled", "config_error", "ready", "pending", "retrying", "failed", "unknown":
		if v.Pending >= 0 && v.Failed >= 0 && v.Retrying >= 0 && v.Retrying <= v.Pending {
			*h = Health(v)
		}
	}
	return nil
}

// OfflineHealth only checks local syntax and the last published delivery ledger.
// In particular, doctor --offline never follows references to secret files.
func OfflineHealth(ctx context.Context, paths store.Paths) Health {
	reader, _, err := meter.OpenOfflineSnapshot(ctx, paths)
	if err == nil && reader != nil {
		defer reader.Close()
		return QueryHealth(ctx, paths, reader.DB(), false)
	}
	return QueryHealth(ctx, paths, nil, false)
}

func QueryHealth(ctx context.Context, paths store.Paths, db *sql.DB, live bool) Health {
	root, err := store.OpenDiagnosticRoot(paths.ConfigDir)
	if err != nil {
		return Health{State: "config_error"}
	}
	if root != nil {
		defer root.Close()
	}
	cfg, exists, err := readNotifyConfig(root)
	if err != nil {
		return Health{State: "config_error"}
	}
	h := Health{State: "unconfigured"}
	if exists {
		h.State = "disabled"
		for _, ch := range cfg.Channels {
			if !ch.IsEnabled() {
				continue
			}
			if live && ValidateSecretFiles(ch) != nil {
				h.State = "config_error"
				break
			}
			if slices.ContainsFunc(cfg.Rules, func(r RuleConfig) bool { return slices.Contains(r.Channels, ch.Name) }) {
				h.State = "ready"
			}
		}
	}
	// Count outstanding deliveries even if a channel has since been removed.
	// Historical errors on resolved incidents belong in notify channels.
	if db != nil {
		err = db.QueryRowContext(ctx, `
            SELECT COUNT(*) FILTER (WHERE d.status IN ('pending','in_flight')),
                   COUNT(*) FILTER (WHERE d.status='pending' AND d.attempt_count>0),
                   COUNT(*) FILTER (WHERE d.status IN ('failed','unconfirmed','dropped') AND
                     (i.state='open' OR d.delivery_id IN (
                        SELECT MAX(delivery_id) FROM channel_deliveries GROUP BY channel_instance_id)))
            FROM channel_deliveries d JOIN events e USING(event_id)
            LEFT JOIN incidents i USING(occurrence_id)
        `).Scan(&h.Pending, &h.Retrying, &h.Failed)
		h.DeliveryKnown = err == nil
	}
	if h.State == "ready" {
		switch {
		case !h.DeliveryKnown:
			h.State = "unknown"
		case h.Failed > 0:
			h.State = "failed"
		case h.Retrying > 0:
			h.State = "retrying"
		case h.Pending > 0:
			h.State = "pending"
		case !live:
			h.State = "unknown"
		}
	}
	return h
}
