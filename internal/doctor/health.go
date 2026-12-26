package doctor

import (
	"encoding/json"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

const PrivateTailscaleOutbound = "private_tailscale_outbound"

// A nullable v0.2 field has two valid representations. Omission is a schema
// error, distinct from an explicit null indicating absent evidence.
type nullable[T any] struct {
	value   *T
	present bool
}

func (n *nullable[T]) UnmarshalJSON(b []byte) error {
	n.present = true
	return json.Unmarshal(b, &n.value)
}

type healthView struct {
	Source        string               `json:"source"`
	Evidence      nullable[time.Time]  `json:"latest_observed_at"`
	Published     nullable[time.Time]  `json:"published_at"`
	Subscriptions []healthSubscription `json:"subscriptions"`
	Routes        []struct {
		Name string     `json:"name"`
		Type string     `json:"type"`
		Node healthNode `json:"node_availability"`
	} `json:"routes"`
}

type healthSubscription struct {
	Name         string `json:"name"`
	Registration string `json:"registration_id"`
	Plan         struct {
		Status     string          `json:"status"`
		Expiry     string          `json:"expiry_status"`
		Age        nullable[int64] `json:"snapshot_age_seconds"`
		Remaining  nullable[int64] `json:"estimated_remaining_bytes"`
		ExpireIn   nullable[int64] `json:"expire_in_seconds"`
		Lower      *bool           `json:"local_delta_is_lower_bound"`
		Incomplete *bool           `json:"incomplete_coverage"`
	} `json:"plan_quota"`
	Refresh struct {
		Status      string              `json:"status"`
		HasCache    *bool               `json:"has_valid_cache"`
		LastValid   nullable[time.Time] `json:"last_valid_at"`
		LastAttempt nullable[time.Time] `json:"last_attempt_at"`
		Age         nullable[int64]     `json:"cache_age_seconds"`
	} `json:"refresh_health"`
	Node healthNode `json:"node_availability"`
}

type healthNode struct {
	Status string              `json:"status"`
	Reason string              `json:"reason"`
	Probe  nullable[time.Time] `json:"last_probe_at"`
}

func timestamp(at *time.Time) *string {
	if at == nil {
		return nil
	}
	return Ptr(at.UTC().Format(time.RFC3339Nano))
}

func utcTime(at *time.Time) *time.Time {
	if at == nil {
		return nil
	}
	return Ptr(at.UTC())
}

func (n healthNode) project() (NodeSignal, error) {
	if !n.Probe.present || n.Reason == "" {
		return NodeSignal{}, errObject
	}
	switch n.Status {
	case "unknown", "ineligible", "healthy", "degraded", "outage", "indeterminate":
	default:
		return NodeSignal{}, errObject
	}
	switch n.Reason {
	case "ok", "no_probe_evidence", "skipped_capacity", "no_tested_candidates", "no_eligible_candidates",
		"external_route", "unpublished", "changing", "isolated", "empty_rejected", "core_stopped", "listener_missing",
		"identity_unverified", "selector_write_unconfirmed", "snapshot_corrupt", "apply_in_progress", "isolation_unverified",
		"partial_coverage", "subscription_outage", "all_candidates_failed", "startup_reset", "interrupted",
		"local_network_loss", "insufficient_targets", "epoch_changed", "removed", "retired", "unsupported_route_type",
		"controller_unresponsive", "rollback_failed_isolated", "selection_replay_failed", "unavailable", PrivateTailscaleOutbound:
	default:
		n.Reason = "unknown_reason"
	}
	return NodeSignal{Status: n.Status, NodeDetails: &NodeDetails{Reason: n.Reason, LastProbeAt: utcTime(n.Probe.value)}}, nil
}

func nonnegative(v nullable[int64]) bool { return v.present && (v.value == nil || *v.value >= 0) }

func (s healthSubscription) project() (SubscriptionHealth, error) {
	p, r := s.Plan, s.Refresh
	var h SubscriptionHealth
	if sub.ValidateName(s.Name) != nil || !nonnegative(p.Age) || !nonnegative(p.Remaining) || !p.ExpireIn.present ||
		p.Lower == nil || p.Incomplete == nil || r.HasCache == nil || !r.LastValid.present || !r.LastAttempt.present || !nonnegative(r.Age) {
		return h, errObject
	}
	switch p.Status {
	case "ok", "unknown", "warning", "critical", "exhausted":
	default:
		return h, errObject
	}
	switch p.Expiry {
	case "ok", "unknown", "warning", "critical", "expired":
	default:
		return h, errObject
	}
	switch r.Status {
	case "ok", "never_fetched", "refresh_failed":
	default:
		return h, errObject
	}
	nodes, err := s.Node.project()
	if err != nil {
		return h, err
	}
	h.Name = s.Name
	h.NodeAvailability = nodes
	h.PlanQuota = PlanQuota{
		Status: p.Status, ExpiryStatus: p.Expiry, SnapshotAgeSeconds: p.Age.value,
		EstimatedRemainingBytes: p.Remaining.value, ExpireInSeconds: p.ExpireIn.value,
		LocalDeltaIsLowerBound: *p.Lower, IncompleteCoverage: *p.Incomplete,
	}
	h.RefreshHealth = RefreshHealth{
		Status: r.Status, HasValidCache: *r.HasCache, LastValidAt: utcTime(r.LastValid.value),
		LastAttemptAt: utcTime(r.LastAttempt.value), CacheAgeSeconds: r.Age.value,
	}
	if h.Warning() {
		h.Hint = Ptr("hoopa health status --sub " + h.Name)
	}
	return h, nil
}

// ProjectHealth accepts a trusted offline projection or an already validated
// control envelope payload. Validate the entire inventory before filtering.
func ProjectHealth(report *Report, data []byte, source string, registrations map[string]string) error {
	var view healthView
	if json.Unmarshal(data, &view) != nil || view.Source != source || !view.Evidence.present || !view.Published.present || view.Subscriptions == nil || view.Routes == nil {
		return errObject
	}
	subs := make(map[string]SubscriptionHealth, len(view.Subscriptions))
	ids := make(map[string]string, len(view.Subscriptions))
	for _, s := range view.Subscriptions {
		if _, dup := ids[s.Name]; dup {
			return errObject
		}
		h, err := s.project()
		if err != nil {
			return err
		}
		subs[s.Name], ids[s.Name] = h, s.Registration
	}
	signals := make(map[string]NodeSignal, len(view.Routes))
	kinds := make(map[string]string, len(view.Routes))
	for _, r := range view.Routes {
		if _, dup := signals[r.Name]; dup || store.ValidateRouteName(r.Name) != nil || (r.Type != "external" && r.Type != "pinned" && r.Type != "rule-routed") {
			return errObject
		}
		n, err := r.Node.project()
		if err != nil {
			return err
		}
		signals[r.Name], kinds[r.Name] = n, r.Type
	}
	report.Source, report.EvidenceAt, report.PublishedAt = source, timestamp(view.Evidence.value), timestamp(view.Published.value)
	report.Subscriptions = []SubscriptionHealth{}
	linked := map[string]bool{}
	for i := range report.Routes {
		row := &report.Routes[i]
		row.NodeAvailability = NodeSignal{Status: "unknown"}
		if row.Type != nil && kinds[row.Name] == *row.Type && !row.typeConflict {
			row.NodeAvailability = signals[row.Name]
		}
		if row.Snapshot == nil {
			continue
		}
		for j := range row.Snapshot.Subscriptions {
			member := &row.Snapshot.Subscriptions[j]
			id, observed := registrations[member.Name], ids[member.Name]
			switch {
			case id == "" || observed == "":
				member.HealthMatch = "not_observed"
			case id != observed:
				member.HealthMatch = "registration_mismatch"
			default:
				member.HealthMatch = "matched"
				linked[member.Name] = true
			}
		}
	}
	for _, s := range view.Subscriptions {
		if report.Scope == "overview" || linked[s.Name] {
			report.Subscriptions = append(report.Subscriptions, subs[s.Name])
		}
	}
	return nil
}
