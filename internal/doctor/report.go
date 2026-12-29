// Package doctor evaluates diagnostic evidence without assigning CLI exit codes.
package doctor

import (
	"cmp"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

type Outcome string

const (
	Complete         Outcome = "complete"
	Finding          Outcome = "finding"
	RouteUnavailable Outcome = "route_unavailable"
)

type DirectErrorSummary struct {
	Host      string `json:"host"`
	Count     int    `json:"count"`
	LastError string `json:"last_error"`
	LastSeen  string `json:"last_seen,omitempty"`
}

type Report struct {
	Notify         *notify.Health              `json:"notify,omitempty"`
	ObservedAt     time.Time                   `json:"observed_at"`
	Scope          string                      `json:"scope"`
	Source         string                      `json:"source"`
	EvidenceAt     *string                     `json:"evidence_at"`
	PublishedAt    *string                     `json:"published_at"`
	Subscriptions  []SubscriptionHealth        `json:"subscriptions"`
	Mode           string                      `json:"mode"`
	Target         *string                     `json:"target"`
	Advisories     []string                    `json:"advisories"`
	Routes         []RouteReport               `json:"routes"`
	DirectErrors   []DirectErrorSummary        `json:"direct_errors,omitempty"`
	Tailscale      *tailscale.DiagnosticReport `json:"tailscale,omitempty"`
	TailscaleCheck *Check                      `json:"tailscale_check,omitempty"`
	Overall        string                      `json:"overall"`
}
type Check struct {
	Status string  `json:"status"`
	Reason string  `json:"reason"`
	Hint   *string `json:"hint"`
}
type RouteReport struct {
	Readiness        *store.RouteReadiness `json:"readiness,omitempty"`
	typeConflict     bool
	Name             string     `json:"name"`
	Type             *string    `json:"type"`
	Availability     Check      `json:"availability"`
	Ingress          Check      `json:"ingress"`
	Port             *uint16    `json:"port"`
	NodeAvailability NodeSignal `json:"node_availability"`
	Snapshot         *Snapshot  `json:"snapshot"`
	Probe            Probe      `json:"probe"`
	ClientPath       ClientPath `json:"client_path"`
	SelfCheck        SelfCheck  `json:"self_check"`
}
type Snapshot struct {
	ID            string         `json:"id"`
	Generation    uint64         `json:"generation"`
	VerifiedAt    *time.Time     `json:"verified_at"`
	Membership    Check          `json:"membership"`
	Subscriptions []Subscription `json:"subscriptions"`
}
type Subscription struct {
	activeFetchedAt  *time.Time
	Name             string `json:"name"`
	ActiveAgeSeconds *int64 `json:"active_age_seconds"`
	AgeReason        string `json:"age_reason"`
	HealthMatch      string `json:"health_match"`
}

func (s *Subscription) updateAge(at time.Time) {
	if s.activeFetchedAt == nil || at.IsZero() {
		return
	}
	if s.activeFetchedAt.After(at) {
		s.ActiveAgeSeconds, s.AgeReason = nil, "clock_skew"
		return
	}
	s.ActiveAgeSeconds, s.AgeReason = Ptr(int64(at.Sub(*s.activeFetchedAt)/time.Second)), "matched"
}

type SubscriptionHealth struct {
	Name             string        `json:"name"`
	PlanQuota        PlanQuota     `json:"plan_quota"`
	RefreshHealth    RefreshHealth `json:"refresh_health"`
	NodeAvailability NodeSignal    `json:"node_availability"`
	Hint             *string       `json:"hint"`
}
type PlanQuota struct {
	Status                  string `json:"status"`
	ExpiryStatus            string `json:"expiry_status"`
	SnapshotAgeSeconds      *int64 `json:"snapshot_age_seconds"`
	EstimatedRemainingBytes *int64 `json:"estimated_remaining_bytes"`
	ExpireInSeconds         *int64 `json:"expire_in_seconds"`
	LocalDeltaIsLowerBound  bool   `json:"local_delta_is_lower_bound"`
	IncompleteCoverage      bool   `json:"incomplete_coverage"`
}
type RefreshHealth struct {
	Status          string     `json:"status"`
	HasValidCache   bool       `json:"has_valid_cache"`
	LastValidAt     *time.Time `json:"last_valid_at"`
	LastAttemptAt   *time.Time `json:"last_attempt_at"`
	CacheAgeSeconds *int64     `json:"cache_age_seconds"`
}
type NodeSignal struct {
	Status string `json:"status"`
	*NodeDetails
}
type NodeDetails struct {
	Reason      string     `json:"reason"`
	LastProbeAt *time.Time `json:"last_probe_at"`
}
type Probe struct {
	Check  Check   `json:"check"`
	IP     *string `json:"ip"`
	Region *string `json:"region"`
}
type ClientPath struct {
	Check       Check   `json:"check"`
	Verdict     string  `json:"verdict"`
	Disposition *string `json:"disposition"`
}
type SelfCheck struct {
	Check    Check  `json:"check"`
	Baseline string `json:"baseline"`
	Trial    string `json:"trial"`
}

func Ptr[T any](v T) *T { return &v }
func Result(status, reason, hint string) Check {
	c := Check{Status: status, Reason: reason}
	if hint != "" {
		c.Hint = &hint
	}
	return c
}
func NewRoute(name, kind string) RouteReport {
	omitted := Result("skipped", "not_requested", "")
	r := RouteReport{Name: name, NodeAvailability: NodeSignal{Status: "unknown"},
		Probe:      Probe{Check: omitted},
		ClientPath: ClientPath{Check: Result("unknown", "no_client_observed", ""), Verdict: "unknown"},
		SelfCheck:  SelfCheck{Check: omitted, Baseline: "not_run", Trial: "not_run"}}
	if kind != "" {
		r.Type = &kind
	}
	return r
}

func (h SubscriptionHealth) Warning() bool {
	return h.PlanQuota.Status != "ok" || h.PlanQuota.ExpiryStatus != "ok" || h.PlanQuota.IncompleteCoverage || h.RefreshHealth.Status != "ok" || h.NodeAvailability.Status != "healthy"
}
func (r RouteReport) healthWarning() bool {
	if r.Type == nil || *r.Type == "external" {
		return false
	}
	if r.Snapshot == nil || r.Snapshot.Membership.Status != "pass" || r.NodeAvailability.Status != "healthy" {
		return true
	}
	for _, s := range r.Snapshot.Subscriptions {
		if s.ActiveAgeSeconds == nil || s.HealthMatch != "matched" {
			return true
		}
	}
	return false
}

// Reduce orders the owned report and combines independent observations. It
// never infers the client verdict from a successful listener or action.
func (r *Report) Reduce() Outcome {
	if r.Routes == nil {
		r.Routes = []RouteReport{}
	}
	if r.Subscriptions == nil {
		r.Subscriptions = []SubscriptionHealth{}
	}
	if r.Advisories == nil {
		r.Advisories = []string{}
	}
	slices.SortFunc(r.Routes, func(a, b RouteReport) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(r.Subscriptions, func(a, b SubscriptionHealth) int { return cmp.Compare(a.Name, b.Name) })
	var failed, unavailable, inconclusive, warning, positive bool
	if r.Notify != nil {
		warning = r.Notify.State == "config_error" || r.Notify.Failed > 0 || r.Notify.Retrying > 0
	}
	inconclusive = slices.Contains(r.Advisories, "publication_changed") || slices.Contains(r.Advisories, "timeout")
	for _, h := range r.Subscriptions {
		warning = warning || h.Warning()
	}
	for _, row := range r.Routes {
		if s := row.Snapshot; s != nil {
			if s.Subscriptions == nil {
				s.Subscriptions = []Subscription{}
			}
			for i := range s.Subscriptions {
				s.Subscriptions[i].updateAge(r.ObservedAt)
			}
			slices.SortFunc(s.Subscriptions, func(a, b Subscription) int { return cmp.Compare(a.Name, b.Name) })
		}
		warning = warning || row.healthWarning() || row.Readiness != nil && (row.Readiness.State == "blocked" || row.Readiness.State == "partial")
		for _, c := range []Check{row.Availability, row.Ingress} {
			switch c.Status {
			case "fail":
				unavailable = true
			case "unknown":
				inconclusive = true
			case "warn":
				warning = true
			}
		}
		positive = positive || row.Ingress.Status == "pass"
		var action Check
		switch r.Mode {
		case "observe":
			action = row.ClientPath.Check
		case "probe":
			action = row.Probe.Check
		case "self_check":
			action = row.SelfCheck.Check
		default:
			continue
		}
		switch action.Status {
		case "fail":
			failed = true
		case "warn":
			warning = true
		case "pass":
			positive = true
		default:
			inconclusive = true
		}
	}
	r.TailscaleCheck = nil
	if r.Tailscale != nil {
		check := checkTailscale(r.Tailscale)
		r.TailscaleCheck = &check
		switch check.Status {
		case "fail":
			failed = true
		case "warn":
			warning = true
		case "pass":
			positive = positive || len(r.Routes) == 0
		}
	}
	switch {
	case unavailable && r.Scope == "route":
		r.Overall = "fail"
		return RouteUnavailable
	case unavailable || failed:
		r.Overall = "fail"
		return Finding
	case inconclusive:
		r.Overall = "unknown"
		return Finding
	case warning:
		r.Overall = "warn"
	case !positive:
		r.Overall = "unknown"
	default:
		r.Overall = "pass"
	}
	return Complete
}
