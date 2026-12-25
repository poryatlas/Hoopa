package health

import (
	"math"
	"math/bits"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// ThresholdState describes quota utilization or expiry, evaluated independently.
type ThresholdState string

const (
	ThresholdUnknown   ThresholdState = "unknown"
	ThresholdOK        ThresholdState = "ok"
	ThresholdWarning   ThresholdState = "warning"
	ThresholdCritical  ThresholdState = "critical"
	ThresholdExhausted ThresholdState = "exhausted"
	ThresholdExpired   ThresholdState = "expired"
)

type PlanQuotaInput struct {
	SnapshotFetchedAt  *time.Time
	ProviderTotalBytes *int64
	ProviderExpireAt   *time.Time
	EstimatedUsedBytes uint64 // Provider baseline plus attributable local bytes.
	SharedMultiDevice  *bool
	IncompleteCoverage bool
}

type PlanQuotaSignal struct {
	State                   ThresholdState `json:"status"`
	ExpiryState             ThresholdState `json:"expiry_status"`
	EstimatedRemainingBytes *int64         `json:"estimated_remaining_bytes"`
	EstimatedUsedPct        *float64       `json:"estimated_used_pct"`
	ExpireInSeconds         *int64         `json:"expire_in_seconds"`
	LocalDeltaIsLowerBound  bool           `json:"local_delta_is_lower_bound"`
	IncompleteCoverage      bool           `json:"incomplete_coverage"`
	SnapshotAgeSeconds      *int64         `json:"snapshot_age_seconds"`
}

// ProjectPlanQuota evaluates a provider baseline and the local estimate at now.
func ProjectPlanQuota(in PlanQuotaInput, now time.Time, cfg store.EffectiveHealthRefreshConfig) PlanQuotaSignal {
	out := PlanQuotaSignal{
		State:                  ThresholdUnknown,
		ExpiryState:            ThresholdUnknown,
		LocalDeltaIsLowerBound: in.SharedMultiDevice == nil || *in.SharedMultiDevice,
		IncompleteCoverage:     in.IncompleteCoverage,
		SnapshotAgeSeconds:     ageSeconds(in.SnapshotFetchedAt, now),
	}
	if in.SnapshotFetchedAt == nil {
		return out
	}
	if in.ProviderTotalBytes != nil && *in.ProviderTotalBytes >= 0 {
		total := uint64(*in.ProviderTotalBytes)
		used := in.EstimatedUsedBytes
		remaining := int64(total - min(used, total))
		out.EstimatedRemainingBytes = &remaining
		if total > 0 {
			pct := math.Round(float64(used)/float64(total)*10000) / 100
			out.EstimatedUsedPct = &pct
		}
		switch {
		case used >= total:
			out.State = ThresholdExhausted
		case reachesQuotaThreshold(used, total, cfg.QuotaCriticalPct):
			out.State = ThresholdCritical
		case reachesQuotaThreshold(used, total, cfg.QuotaWarningPct):
			out.State = ThresholdWarning
		default:
			out.State = ThresholdOK
		}
	}
	if in.ProviderExpireAt != nil {
		expire := *in.ProviderExpireAt
		remaining := secondsBetween(now, expire)
		out.ExpireInSeconds = &remaining
		const day = 24 * time.Hour
		switch {
		case !expire.After(now):
			out.ExpiryState = ThresholdExpired
		case !expire.After(now.Add(time.Duration(cfg.ExpiryCriticalDays) * day)):
			out.ExpiryState = ThresholdCritical
		case !expire.After(now.Add(time.Duration(cfg.ExpiryWarningDays) * day)):
			out.ExpiryState = ThresholdWarning
		default:
			out.ExpiryState = ThresholdOK
		}
	}
	return out
}

func reachesQuotaThreshold(used, total uint64, pct int) bool {
	usedHi, usedLo := bits.Mul64(used, 100)
	thresholdHi, thresholdLo := bits.Mul64(total, uint64(pct))
	return usedHi > thresholdHi || usedHi == thresholdHi && usedLo >= thresholdLo
}

type ThresholdEvent struct {
	Type       string
	Severity   string
	Transition string
}

// EvaluateQuotaEvents returns the threshold to persist and the events in order.
// previous is the tracked threshold and current is the observed quota status.
func EvaluateQuotaEvents(previous, current ThresholdState, cycleReset bool) (ThresholdState, []ThresholdEvent) {
	var events []ThresholdEvent
	if cycleReset {
		// Close the old cycle before evaluating the new occurrence.
		if closeEvent := QuotaEvent(previous, ThresholdOK); closeEvent != (ThresholdEvent{}) {
			events = append(events, closeEvent)
		}
		previous = ThresholdUnknown
	}
	if event := QuotaEvent(previous, current); event != (ThresholdEvent{}) {
		events = append(events, event)
	}
	return trackedThreshold(previous, current), events
}

// EvaluateExpiryEvent returns the threshold to persist and any expiry event.
// previous is the tracked threshold and current is the observed expiry status.
func EvaluateExpiryEvent(previous, current ThresholdState) (ThresholdState, ThresholdEvent) {
	return trackedThreshold(previous, current), ExpiryEvent(previous, current)
}

func trackedThreshold(previous, current ThresholdState) ThresholdState {
	if current == ThresholdUnknown && previous != "" {
		return previous
	}
	return current
}

// QuotaEvent returns the event for a change in quota state, or a zero event
// when the observation repeats a threshold or supplies no new alert evidence.
func QuotaEvent(previous, current ThresholdState) ThresholdEvent {
	return thresholdEvent(previous, current, "quota_warning", "quota_critical", ThresholdExhausted, "quota_exhausted")
}

// ExpiryEvent returns the event for a change in expiry state.
func ExpiryEvent(previous, current ThresholdState) ThresholdEvent {
	return thresholdEvent(previous, current, "expiry_warning", "expiry_critical", ThresholdExpired, "expired")
}

func thresholdEvent(previous, current ThresholdState, warning, critical string, final ThresholdState, finalEvent string) ThresholdEvent {
	events := [...]string{"", warning, critical, finalEvent}
	rank := func(state ThresholdState) int {
		switch state {
		case ThresholdWarning:
			return 1
		case ThresholdCritical:
			return 2
		case final:
			return 3
		default:
			return 0
		}
	}
	before, after := rank(previous), rank(current)
	switch {
	case before > 0 && current == ThresholdOK:
		return ThresholdEvent{Type: events[before], Severity: "info", Transition: "recovered"}
	case after > before:
		severity := "critical"
		if after == 1 {
			severity = "warning"
		}
		transition := "escalated"
		if before == 0 {
			transition = "opened"
		}
		return ThresholdEvent{Type: events[after], Severity: severity, Transition: transition}
	default:
		return ThresholdEvent{}
	}
}

type RefreshHealthInput struct {
	HasValidCache     bool
	LastValidAt       *time.Time
	LastAttemptAt     *time.Time
	LastStatus        string
	LastError         string
	UserinfoError     string
	SnapshotFetchedAt *time.Time
}

type RefreshHealthSignal struct {
	State         string     `json:"-"` // Includes cache staleness for internal consumers.
	Status        string     `json:"status"`
	HasValidCache bool       `json:"has_valid_cache"`
	CacheAgeSec   *int64     `json:"cache_age_seconds"`
	LastValidAt   *time.Time `json:"last_valid_at"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	LastError     *string    `json:"last_error"`
	UserinfoError string     `json:"userinfo_error"`
	SnapshotStale bool       `json:"snapshot_stale"`
}

// ProjectRefreshHealth reports the result of the last refresh and evaluates
// the ages of the cached nodes and provider baseline independently.
func ProjectRefreshHealth(in RefreshHealthInput, now time.Time, cfg store.EffectiveHealthRefreshConfig) RefreshHealthSignal {
	out := RefreshHealthSignal{
		Status:        "never_fetched",
		HasValidCache: in.HasValidCache,
		CacheAgeSec:   ageSeconds(in.LastValidAt, now),
		LastValidAt:   in.LastValidAt,
		LastAttemptAt: in.LastAttemptAt,
		UserinfoError: in.UserinfoError,
	}
	switch {
	case in.LastStatus == "refresh_failed":
		out.Status = "refresh_failed"
	case in.HasValidCache:
		out.Status = "ok"
	}
	if in.LastError != "" {
		message := store.Redact(in.LastError)
		out.LastError = &message
	}
	staleAfter := 24 * time.Hour
	if cfg.Enabled {
		staleAfter = time.Duration(max(2*cfg.IntervalSec, 7200)) * time.Second
	}
	staleBefore := now.Add(-staleAfter)
	out.SnapshotStale = in.SnapshotFetchedAt != nil &&
		(out.Status == "refresh_failed" || in.SnapshotFetchedAt.Before(staleBefore))
	out.State = out.Status
	if out.State == "ok" && in.LastValidAt != nil && in.LastValidAt.Before(staleBefore) {
		out.State = "stale"
	}
	return out
}

func ageSeconds(at *time.Time, now time.Time) *int64 {
	if at == nil {
		return nil
	}
	age := max(0, secondsBetween(*at, now))
	return &age
}

// secondsBetween truncates toward zero without time.Duration's range limit.
func secondsBetween(start, end time.Time) int64 {
	seconds := end.Unix() - start.Unix()
	if seconds > 0 && end.Nanosecond() < start.Nanosecond() {
		seconds--
	} else if seconds < 0 && end.Nanosecond() > start.Nanosecond() {
		seconds++
	}
	return seconds
}

type NodeAvailabilitySignal struct {
	State                  string     `json:"status"`
	Reason                 string     `json:"reason"`
	LastProbeAt            *time.Time `json:"last_probe_at"`
	ConsecutiveFailRounds  int        `json:"consecutive_fail_rounds"`
	CandidateDigest        string     `json:"-"` // Membership associated with the probe evidence.
	CurrentCandidateDigest string     `json:"-"` // Optional membership for projection.
}

// ProjectNodeAvailability uses only current eligibility and prior probe evidence.
func ProjectNodeAvailability(prior NodeAvailabilitySignal, ineligibleReason string) NodeAvailabilitySignal {
	if ineligibleReason != "" {
		return NodeAvailabilitySignal{State: "ineligible", Reason: ineligibleReason, LastProbeAt: prior.LastProbeAt}
	}
	if prior.State == "unknown" && prior.Reason == "skipped_capacity" {
		return NodeAvailabilitySignal{State: "unknown", Reason: "skipped_capacity", LastProbeAt: prior.LastProbeAt}
	}
	if candidateEvidenceChanged(prior.CandidateDigest, prior.CurrentCandidateDigest) {
		return NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence", LastProbeAt: prior.LastProbeAt}
	}
	if prior.State == "ineligible" && prior.Reason == "no_tested_candidates" {
		return prior
	}
	if prior.LastProbeAt == nil || prior.LastProbeAt.IsZero() {
		return NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence"}
	}
	switch prior.State {
	case "healthy", "degraded", "outage", "indeterminate", "unknown":
		return prior
	default:
		return NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence"}
	}
}

func candidateEvidenceChanged(probed, current string) bool {
	return current != "" && probed != current
}

type SubscriptionHealthInput struct {
	Name             string
	RegistrationID   string
	Quota            PlanQuotaInput
	Refresh          RefreshHealthInput
	Probe            NodeAvailabilitySignal
	IneligibleReason string
}

type RouteHealthInput struct {
	Name          string
	Type          string
	Status        string
	Reason        string
	EmptyRejected bool
	Probe         NodeAvailabilitySignal
}

type SubscriptionHealth struct {
	Name             string                 `json:"name"`
	RegistrationID   string                 `json:"registration_id"`
	PlanQuota        PlanQuotaSignal        `json:"plan_quota"`
	RefreshHealth    RefreshHealthSignal    `json:"refresh_health"`
	NodeAvailability NodeAvailabilitySignal `json:"node_availability"`
}

type RouteHealth struct {
	Name             string                 `json:"name"`
	Type             string                 `json:"type"`
	NodeAvailability NodeAvailabilitySignal `json:"node_availability"`
}

type PoolHealthInput struct {
	Name          string
	Kind          string
	Status        string
	Reason        string
	EmptyRejected bool
	Probe         NodeAvailabilitySignal
}

type PoolHealth struct {
	Name             string                 `json:"name"`
	Kind             string                 `json:"kind"`
	NodeAvailability NodeAvailabilitySignal `json:"node_availability"`
}

// ProjectPoolHealth projects one pool's node availability signal.
func ProjectPoolHealth(p PoolHealthInput) PoolHealth {
	return PoolHealth{
		Name:             p.Name,
		Kind:             p.Kind,
		NodeAvailability: ProjectNodeAvailability(p.Probe, poolIneligibleReason(p.Status, p.Reason, p.EmptyRejected)),
	}
}

func poolIneligibleReason(status, reason string, emptyRejected bool) string {
	switch {
	case status == "unpublished" || reason == "unpublished":
		return "unpublished"
	case reason == "apply_in_progress" || status == "changing":
		return "changing"
	case reason == "isolation_unverified" || status == "isolated":
		return "isolated"
	case reason != "" && reason != "ok":
		return reason
	case emptyRejected:
		return "empty_rejected"
	case status != "available":
		return "unpublished"
	default:
		return ""
	}
}

type HealthSummary struct {
	Subscriptions []SubscriptionHealth `json:"subscriptions"`
	Routes        []RouteHealth        `json:"routes"`
}

// ProjectHealthSummary applies each optional name filter to its own inventory.
// The caller supplies the read snapshot and attaches API envelope metadata.
func ProjectHealthSummary(subscriptions []SubscriptionHealthInput, routes []RouteHealthInput, subscriptionFilter, routeFilter string, now time.Time, cfg store.EffectiveHealthRefreshConfig) (HealthSummary, error) {
	out := HealthSummary{Subscriptions: []SubscriptionHealth{}, Routes: []RouteHealth{}}
	for _, s := range subscriptions {
		if subscriptionFilter != "" && s.Name != subscriptionFilter {
			continue
		}
		refresh := s.Refresh
		refresh.SnapshotFetchedAt = s.Quota.SnapshotFetchedAt
		out.Subscriptions = append(out.Subscriptions, SubscriptionHealth{
			Name: s.Name, RegistrationID: s.RegistrationID,
			PlanQuota:        ProjectPlanQuota(s.Quota, now, cfg),
			RefreshHealth:    ProjectRefreshHealth(refresh, now, cfg),
			NodeAvailability: ProjectNodeAvailability(s.Probe, s.IneligibleReason),
		})
	}
	if subscriptionFilter != "" && len(out.Subscriptions) == 0 {
		return HealthSummary{}, store.ControlError("not_found", "Subscription not found", nil)
	}
	for _, r := range routes {
		if routeFilter != "" && r.Name != routeFilter {
			continue
		}
		out.Routes = append(out.Routes, RouteHealth{
			Name: r.Name, Type: r.Type,
			NodeAvailability: ProjectNodeAvailability(r.Probe, routeIneligibleReason(r.Type, r.Status, r.Reason, r.EmptyRejected)),
		})
	}
	if routeFilter != "" && len(out.Routes) == 0 {
		return HealthSummary{}, store.ControlError("not_found", "Route not found", nil)
	}
	return out, nil
}

func routeIneligibleReason(routeType, status, reason string, emptyRejected bool) string {
	switch {
	case routeType == "external":
		return "external_route"
	case status == "unpublished" || reason == "unpublished":
		return "unpublished"
	case reason == "apply_in_progress" || status == "changing":
		return "changing"
	case reason == "isolation_unverified" || status == "isolated":
		return "isolated"
	case reason != "" && reason != "ok":
		return reason
	case emptyRejected:
		return "empty_rejected"
	case status != "available":
		return "unpublished"
	default:
		return ""
	}
}
