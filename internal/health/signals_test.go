package health

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV2UnitHealthSignalsSeparateQuotaRefreshAndProbeEvidence(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	lastValid, lastAttempt, lastProbe := now.Add(-3*time.Hour), now.Add(-time.Minute), now.Add(-time.Hour)
	total := int64(1000)
	sub := SubscriptionHealthInput{
		Name: "primary", RegistrationID: "registration-primary",
		Quota: PlanQuotaInput{SnapshotFetchedAt: &lastValid, ProviderTotalBytes: &total, EstimatedUsedBytes: 960},
		Refresh: RefreshHealthInput{
			HasValidCache: true, LastValidAt: &lastValid, LastAttemptAt: &lastAttempt,
			LastStatus: "refresh_failed", LastError: "upstream returned 403",
		},
	}
	route := RouteHealthInput{Name: "edge", Type: "pinned", Status: "available"}
	for _, tc := range []struct {
		name  string
		prior NodeAvailabilitySignal
		want  NodeAvailabilitySignal
	}{
		{"unprobed", NodeAvailabilitySignal{}, NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence"}},
		{"healthy_without_probe_timestamp", NodeAvailabilitySignal{State: "healthy"}, NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence"}},
		{"prior_probe", NodeAvailabilitySignal{State: "healthy", Reason: "ok", LastProbeAt: &lastProbe}, NodeAvailabilitySignal{State: "healthy", Reason: "ok", LastProbeAt: &lastProbe}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub.Probe, route.Probe = tc.prior, tc.prior
			summary, err := ProjectHealthSummary([]SubscriptionHealthInput{sub}, []RouteHealthInput{route}, "", "", now, cfg)
			if err != nil {
				t.Fatal(err)
			}
			got := summary.Subscriptions[0]
			if got.PlanQuota.State != ThresholdCritical || got.PlanQuota.ExpiryState != ThresholdUnknown {
				t.Fatalf("plan quota = %+v", got.PlanQuota)
			}
			r := got.RefreshHealth
			if r.State != "refresh_failed" || !r.HasValidCache || !r.SnapshotStale ||
				r.CacheAgeSec == nil || *r.CacheAgeSec != 10800 ||
				r.LastValidAt == nil || !r.LastValidAt.Equal(lastValid) ||
				r.LastAttemptAt == nil || !r.LastAttemptAt.Equal(lastAttempt) ||
				r.LastError == nil || *r.LastError != sub.Refresh.LastError {
				t.Fatalf("refresh health = %+v", r)
			}
			if got.NodeAvailability != tc.want || summary.Routes[0].NodeAvailability != tc.want {
				t.Fatalf("subscription availability = %+v, route availability = %+v, want %+v",
					got.NodeAvailability, summary.Routes[0].NodeAvailability, tc.want)
			}

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Quota        map[string]json.RawMessage `json:"plan_quota"`
				Refresh      map[string]json.RawMessage `json:"refresh_health"`
				Availability map[string]json.RawMessage `json:"node_availability"`
			}
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if string(wire.Quota["status"]) != `"critical"` ||
				string(wire.Refresh["status"]) != `"refresh_failed"` ||
				string(wire.Availability["status"]) != `"`+tc.want.State+`"` {
				t.Fatalf("health response = %s", raw)
			}
		})
	}
}

func TestV2UnitHealthSignalsCandidateBinding(t *testing.T) {
	lastProbe := time.Unix(1700000000, 0).UTC()
	for _, tc := range []struct {
		name, probed, current, state, reason string
	}{
		{"legacy", "", "", "healthy", "ok"},
		{"same_candidates", "old", "old", "healthy", "ok"},
		{"replacement_candidates", "old", "new", "unknown", "no_probe_evidence"},
		{"unbound_prior_probe", "", "new", "unknown", "no_probe_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := NodeAvailabilitySignal{
				State: "healthy", Reason: "ok", LastProbeAt: &lastProbe,
				CandidateDigest: tc.probed, CurrentCandidateDigest: tc.current,
			}
			got := ProjectNodeAvailability(prior, "")
			if got.State != tc.state || got.Reason != tc.reason || got.LastProbeAt != &lastProbe {
				t.Fatalf("projected availability = %+v, want %s/%s with prior timestamp", got, tc.state, tc.reason)
			}
			encoded, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &fields); err != nil || len(fields) != 4 {
				t.Fatalf("availability wire shape = %s, err = %v", encoded, err)
			}
			if tc.state == "unknown" {
				prior.State, prior.Reason, prior.ConsecutiveFailRounds = "degraded", "all_candidates_failed", 1
				want := NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence", LastProbeAt: &lastProbe}
				if got := ProjectNodeAvailability(prior, ""); got != want {
					t.Fatalf("projected partial streak = %+v, want %+v", got, want)
				}
			}
		})
	}
}

func TestV2UnitHealthSignalsSkippedCapacityProjection(t *testing.T) {
	lastProbe := time.Unix(1700000000, 0).UTC()
	for _, tc := range []struct {
		name  string
		probe *time.Time
	}{
		{"without_prior_probe", nil},
		{"with_prior_probe", &lastProbe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := NodeAvailabilitySignal{State: "unknown", Reason: "skipped_capacity", LastProbeAt: tc.probe}
			if got := ProjectNodeAvailability(prior, ""); got != prior {
				t.Fatalf("projected availability = %+v, want %+v", got, prior)
			}
			want := NodeAvailabilitySignal{State: "ineligible", Reason: "core_stopped", LastProbeAt: tc.probe}
			if got := ProjectNodeAvailability(prior, "core_stopped"); got != want {
				t.Fatalf("projected ineligible availability = %+v, want %+v", got, want)
			}
		})
	}
}

func TestV2UnitHealthSignalsFromOutageRounds(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth()
	start := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	const regID, node, route = "primary-id", "primary::node", "edge"
	targets := []string{"https://first.example/204", "https://second.example/204"}
	provSub := store.ProvenanceSubscription{Name: "primary", RegistrationID: regID, AllNodes: []string{node}}
	provRoute := store.ProvenanceRoute{Name: route, Type: "pinned", EligibleCandidates: []string{node}}
	epoch := func(pubSeq int64) string {
		return EpochKey("core", pubSeq, CandidateDigest([]store.ProvenanceRoute{provRoute}, []store.ProvenanceSubscription{provSub}),
			store.OutageTargetsDigest(targets, false))
	}
	in := RoundEvaluationInput{
		Config:             cfg.Outage,
		ExecutionStatus:    "completed",
		DirectCheckOutcome: "ok",
		Outcome:            "completed",
		TriggerKind:        "manual",
		QualifyingTargets:  targets,
	}
	reachable := CandidateDelayOutcome(0)
	if reachable != CandidateReachable {
		t.Fatalf("zero delay outcome = %v", reachable)
	}
	for i, step := range []struct {
		name        string
		offset      time.Duration
		probe       ProbeOutcome
		state       string
		failures    int
		transitions []OutageTransitionKind
	}{
		{"reachable", 0, reachable, "healthy", 0, nil},
		{"fail", time.Second, CandidateTargetFailed, "degraded", 1, nil},
		{"early_manual", 31 * time.Second, CandidateTargetFailed, "degraded", 1, nil},
		{"confirm", 32 * time.Second, CandidateTargetFailed, "outage", 2, []OutageTransitionKind{OpenSubscriptionOutage}},
		{"recover_with_partial_coverage", 33 * time.Second, reachable, "healthy", 0, []OutageTransitionKind{ResolveSubscriptionOutage}},
	} {
		t.Run(step.name, func(t *testing.T) {
			pubSeq := int64(1)
			if step.name == "recover_with_partial_coverage" {
				pubSeq = 2
				provSub.AllNodes = append(provSub.AllNodes, "primary::untested")
			}
			in.OutageInventory = OutageInventory{
				Routes:        []OutageRoute{{ProvenanceRoute: provRoute, Status: "available"}},
				Subscriptions: []OutageSubscription{{ProvenanceSubscription: provSub}},
			}
			in.RoundID = int64(i + 1)
			in.StartedAt = start.Add(step.offset)
			in.CompletedAt = in.StartedAt.Add(time.Second)
			in.EpochKey = epoch(pubSeq)
			in.CurrentEpochKey = in.EpochKey
			in.Probes = map[string]map[string]ProbeOutcome{node: {targets[0]: step.probe, targets[1]: CandidateTargetFailed}}
			verdict := EvaluateOutageRound(in)
			if !verdict.Qualified {
				t.Fatal("complete round did not qualify")
			}
			var kinds []OutageTransitionKind
			for _, transition := range verdict.Transitions {
				kinds = append(kinds, transition.Kind)
				if transition.ScopeName != regID {
					t.Fatalf("transition scope = %q, want registration ID %q", transition.ScopeName, regID)
				}
			}
			if !slices.Equal(kinds, step.transitions) {
				t.Fatalf("transitions = %v, want %v", kinds, step.transitions)
			}
			if step.state == "outage" && !slices.Equal(verdict.RouteExplanations[route], []string{regID}) {
				t.Fatalf("route explanations = %v", verdict.RouteExplanations)
			}
			summary, err := ProjectHealthSummary([]SubscriptionHealthInput{{
				Name: "primary", RegistrationID: regID, Probe: verdict.Subscriptions[regID].NodeAvailabilitySignal,
				Refresh: RefreshHealthInput{HasValidCache: true, LastValidAt: &start, LastStatus: "refresh_failed"},
			}}, []RouteHealthInput{{
				Name: route, Type: "pinned", Status: "available", Probe: verdict.Routes[route].NodeAvailabilitySignal,
			}}, "", "", in.CompletedAt, cfg.Refresh)
			if err != nil {
				t.Fatal(err)
			}
			got := summary.Subscriptions[0]
			if got.RefreshHealth.State != "refresh_failed" || got.NodeAvailability.State != step.state ||
				got.NodeAvailability.ConsecutiveFailRounds != step.failures || summary.Routes[0].NodeAvailability.State != step.state {
				t.Fatalf("subscription availability = %+v, route availability = %+v, want %q with refresh_failed",
					got.NodeAvailability, summary.Routes[0].NodeAvailability, step.state)
			}
			in.PreviousRoutes, in.PreviousSubscriptions = verdict.Routes, verdict.Subscriptions
		})
	}
}

func TestV2UnitHealthSignalsIneligibleRoutes(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	lastProbe := now.Add(-time.Minute)
	for _, tc := range []struct {
		reason string
		route  RouteHealthInput
	}{
		{"external_route", RouteHealthInput{Type: "external", Status: "available"}},
		{"unpublished", RouteHealthInput{Type: "pinned", Status: "unpublished"}},
		{"empty_rejected", RouteHealthInput{Type: "pinned", Status: "available", EmptyRejected: true}},
		{"core_stopped", RouteHealthInput{Type: "pinned", Status: "unavailable", Reason: "core_stopped"}},
		{"isolated", RouteHealthInput{Type: "pinned", Status: "unavailable", Reason: "isolated"}},
		{"changing", RouteHealthInput{Type: "rule-routed", Status: "unavailable", Reason: "apply_in_progress"}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			r := tc.route
			r.Probe = NodeAvailabilitySignal{State: "outage", Reason: "all_candidates_failed", LastProbeAt: &lastProbe, ConsecutiveFailRounds: 2}
			summary, err := ProjectHealthSummary(nil, []RouteHealthInput{r}, "", "", now, cfg)
			if err != nil {
				t.Fatal(err)
			}
			got := summary.Routes[0].NodeAvailability
			if got.State != "ineligible" || got.Reason != tc.reason || got.ConsecutiveFailRounds != 0 || got.LastProbeAt != &lastProbe {
				t.Fatalf("availability = %+v, want ineligible / %s", got, tc.reason)
			}
		})
	}
}

func TestV2UnitHealthSignalsIndependentFilters(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	subs := []SubscriptionHealthInput{{Name: "primary", RegistrationID: "primary-id"}, {Name: "backup", RegistrationID: "backup-id"}}
	routes := []RouteHealthInput{{Name: "east", Type: "pinned", Status: "available"}, {Name: "west", Type: "rule-routed", Status: "available"}}
	for _, tc := range []struct {
		name, sub, route     string
		wantSubs, wantRoutes []string
	}{
		{"unfiltered", "", "", []string{"primary", "backup"}, []string{"east", "west"}},
		{"subscription", "backup", "", []string{"backup"}, []string{"east", "west"}},
		{"route", "", "west", []string{"primary", "backup"}, []string{"west"}},
		{"both", "primary", "west", []string{"primary"}, []string{"west"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ProjectHealthSummary(subs, routes, tc.sub, tc.route, now, cfg)
			if err != nil {
				t.Fatal(err)
			}
			var subNames, routeNames []string
			for _, s := range got.Subscriptions {
				subNames = append(subNames, s.Name)
				if s.RegistrationID != s.Name+"-id" {
					t.Fatalf("lost registration identity: %+v", s)
				}
			}
			for _, r := range got.Routes {
				routeNames = append(routeNames, r.Name)
			}
			if !slices.Equal(subNames, tc.wantSubs) || !slices.Equal(routeNames, tc.wantRoutes) {
				t.Fatalf("subscriptions = %v, routes = %v, want %v and %v", subNames, routeNames, tc.wantSubs, tc.wantRoutes)
			}
		})
	}
	for _, filters := range [][2]string{{"missing", "west"}, {"primary", "missing"}} {
		_, err := ProjectHealthSummary(subs, routes, filters[0], filters[1], now, cfg)
		var notFound *store.ErrorInfo
		if !errors.As(err, &notFound) || notFound.Code != "not_found" {
			t.Fatalf("filters %v: error = %v, want not_found", filters, err)
		}
	}
	empty, err := ProjectHealthSummary(nil, nil, "", "", now, cfg)
	if err != nil || empty.Subscriptions == nil || empty.Routes == nil {
		t.Fatalf("empty summary = %+v, %v", empty, err)
	}
}

func TestV2UnitHealthSignalsExactQuota(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	total := int64(math.MaxInt64 / 100 * 100)
	zero := int64(0)
	warning, critical := uint64(total/100*80), uint64(total/100*95)
	for _, tc := range []struct {
		name  string
		total *int64
		used  uint64
		state ThresholdState
	}{
		{"missing_total", nil, warning, ThresholdUnknown},
		{"zero_total", &zero, 0, ThresholdExhausted},
		{"before_warning", &total, warning - 1, ThresholdOK},
		{"at_warning", &total, warning, ThresholdWarning},
		{"before_critical", &total, critical - 1, ThresholdWarning},
		{"at_critical", &total, critical, ThresholdCritical},
		{"before_exhausted", &total, uint64(total) - 1, ThresholdCritical},
		{"at_exhausted", &total, uint64(total), ThresholdExhausted},
		{"above_int64", &total, math.MaxUint64, ThresholdExhausted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ProjectPlanQuota(PlanQuotaInput{
				SnapshotFetchedAt: &now, ProviderTotalBytes: tc.total, EstimatedUsedBytes: tc.used,
			}, now, cfg)
			if got.State != tc.state || got.ExpiryState != ThresholdUnknown {
				t.Fatalf("quota state = %q, expiry state = %q, want %q and unknown", got.State, got.ExpiryState, tc.state)
			}
			switch {
			case tc.total == nil:
				if got.EstimatedRemainingBytes != nil || got.EstimatedUsedPct != nil {
					t.Fatalf("unknown quota with estimates: %+v", got)
				}
			case *tc.total == 0:
				if got.EstimatedRemainingBytes == nil || *got.EstimatedRemainingBytes != 0 || got.EstimatedUsedPct != nil {
					t.Fatalf("zero quota estimates = %+v", got)
				}
			default:
				wantRemaining := int64(uint64(*tc.total) - min(tc.used, uint64(*tc.total)))
				if got.EstimatedRemainingBytes == nil || *got.EstimatedRemainingBytes != wantRemaining || got.EstimatedUsedPct == nil {
					t.Fatalf("quota estimates = %+v, want %d remaining and a display percentage", got, wantRemaining)
				}
			}
			if tc.name == "before_warning" && *got.EstimatedUsedPct != 80 {
				t.Fatalf("display used pct = %v, want rounded 80", *got.EstimatedUsedPct)
			}
		})
	}
	expire := now.Add(time.Hour)
	got := ProjectPlanQuota(PlanQuotaInput{ProviderTotalBytes: &total, ProviderExpireAt: &expire, EstimatedUsedBytes: warning}, now, cfg)
	if got.State != ThresholdUnknown || got.ExpiryState != ThresholdUnknown || got.SnapshotAgeSeconds != nil {
		t.Fatalf("no provider snapshot = %+v", got)
	}
}

func TestV2UnitHealthSignalsExactExpiry(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	expire := base.Add(30 * 24 * time.Hour)
	for _, tc := range []struct {
		name    string
		until   time.Duration
		state   ThresholdState
		seconds int64
	}{
		{"before_warning", 7*24*time.Hour + time.Nanosecond, ThresholdOK, 604800},
		{"at_warning", 7 * 24 * time.Hour, ThresholdWarning, 604800},
		{"before_critical", 2*24*time.Hour + time.Nanosecond, ThresholdWarning, 172800},
		{"at_critical", 2 * 24 * time.Hour, ThresholdCritical, 172800},
		{"before_expiry", time.Nanosecond, ThresholdCritical, 0},
		{"at_expiry", 0, ThresholdExpired, 0},
		{"after_expiry", -3*time.Second - time.Nanosecond, ThresholdExpired, -3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ProjectPlanQuota(PlanQuotaInput{SnapshotFetchedAt: &base, ProviderExpireAt: &expire}, expire.Add(-tc.until), cfg)
			if got.State != ThresholdUnknown || got.ExpiryState != tc.state ||
				got.ExpireInSeconds == nil || *got.ExpireInSeconds != tc.seconds {
				t.Fatalf("quota projection = %+v, want unknown quota and %q expiry with %d seconds", got, tc.state, tc.seconds)
			}
		})
	}
	cfg.ExpiryCriticalDays = 0
	got := ProjectPlanQuota(PlanQuotaInput{SnapshotFetchedAt: &base, ProviderExpireAt: &expire}, expire.Add(-time.Nanosecond), cfg)
	if got.ExpiryState != ThresholdWarning {
		t.Fatalf("expiry with zero critical days = %q, want warning before expiry", got.ExpiryState)
	}
}

func TestV2UnitHealthSignalsRefreshSnapshotStaleness(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		enabled  bool
		interval int
		age      time.Duration
		stale    bool
	}{
		{"disabled_at_boundary", false, 7200, 24 * time.Hour, false},
		{"disabled_past_boundary", false, 7200, 24*time.Hour + time.Nanosecond, true},
		{"enabled_floor", true, 300, 2 * time.Hour, false},
		{"enabled_past_floor", true, 300, 2*time.Hour + time.Nanosecond, true},
		{"enabled_double_interval", true, 7200, 4 * time.Hour, false},
		{"enabled_past_double_interval", true, 7200, 4*time.Hour + time.Nanosecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Enabled, cfg.IntervalSec = tc.enabled, tc.interval
			old := now.Add(-tc.age)
			got := ProjectRefreshHealth(RefreshHealthInput{
				HasValidCache: true, LastValidAt: &now, LastAttemptAt: &now,
				LastStatus: "ok", SnapshotFetchedAt: &old, UserinfoError: "missing_required_fields",
			}, now, cfg)
			if got.SnapshotStale != tc.stale || got.State != "ok" || got.UserinfoError != "missing_required_fields" ||
				got.CacheAgeSec == nil || *got.CacheAgeSec != 0 {
				t.Fatalf("refresh health = %+v, want fresh cache and snapshot_stale=%t", got, tc.stale)
			}
		})
	}
	got := ProjectRefreshHealth(RefreshHealthInput{}, now, cfg)
	if got.State != "never_fetched" || got.HasValidCache || got.CacheAgeSec != nil || got.SnapshotStale {
		t.Fatalf("legacy refresh health = %+v", got)
	}
	got = ProjectRefreshHealth(RefreshHealthInput{LastStatus: "refresh_failed", LastAttemptAt: &now}, now, cfg)
	if got.State != "refresh_failed" || got.HasValidCache || got.CacheAgeSec != nil || got.SnapshotStale {
		t.Fatalf("failed first refresh with no snapshot = %+v", got)
	}
	old := now.Add(-48 * time.Hour)
	got = ProjectRefreshHealth(RefreshHealthInput{HasValidCache: true, LastValidAt: &old}, now, cfg)
	if got.State != "stale" || got.Status != "ok" || got.SnapshotStale {
		t.Fatalf("old cache with no provider snapshot = %+v", got)
	}
}

func TestV2UnitHealthSignalsThresholdEvents(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	t0 := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	total, expire := int64(100), t0.Add(30*24*time.Hour)
	in := PlanQuotaInput{SnapshotFetchedAt: &t0, ProviderTotalBytes: &total, ProviderExpireAt: &expire}
	quotaState, expiryState := ThresholdUnknown, ThresholdUnknown
	for _, step := range []struct {
		name          string
		now           time.Time
		used          uint64
		expire        time.Time
		fetched       bool
		quota, expiry ThresholdEvent
	}{
		{"fetch", t0, 80, expire, true, ThresholdEvent{"quota_warning", "warning", "opened"}, ThresholdEvent{}},
		{"byte_delta", t0.Add(time.Minute), 95, expire, false, ThresholdEvent{"quota_critical", "critical", "escalated"}, ThresholdEvent{}},
		{"exhaust_quota", t0.Add(2 * time.Minute), 100, expire, false, ThresholdEvent{"quota_exhausted", "critical", "escalated"}, ThresholdEvent{}},
		{"expiry_warning_clock", expire.Add(-7 * 24 * time.Hour), 100, expire, false, ThresholdEvent{}, ThresholdEvent{"expiry_warning", "warning", "opened"}},
		{"expiry_critical_clock", expire.Add(-2 * 24 * time.Hour), 100, expire, false, ThresholdEvent{}, ThresholdEvent{"expiry_critical", "critical", "escalated"}},
		{"expired_clock", expire, 100, expire, false, ThresholdEvent{}, ThresholdEvent{"expired", "critical", "escalated"}},
		{"renewal_fetch", expire.Add(time.Hour), 5, expire.Add(30 * 24 * time.Hour), true, ThresholdEvent{"quota_exhausted", "info", "recovered"}, ThresholdEvent{"expired", "info", "recovered"}},
	} {
		t.Run(step.name, func(t *testing.T) {
			in.EstimatedUsedBytes = step.used
			if step.fetched {
				in.SnapshotFetchedAt = &step.now
				in.ProviderExpireAt = &step.expire
			}
			current := ProjectPlanQuota(in, step.now, cfg)
			nextQuota, events := EvaluateQuotaEvents(quotaState, current.State, false)
			var wantQuota []ThresholdEvent
			if step.quota != (ThresholdEvent{}) {
				wantQuota = []ThresholdEvent{step.quota}
			}
			if !slices.Equal(events, wantQuota) {
				t.Fatalf("quota events = %+v, want %+v", events, wantQuota)
			}
			nextExpiry, event := EvaluateExpiryEvent(expiryState, current.ExpiryState)
			if event != step.expiry {
				t.Fatalf("expiry event = %+v, want %+v", event, step.expiry)
			}
			_, q := EvaluateQuotaEvents(nextQuota, current.State, false)
			_, e := EvaluateExpiryEvent(nextExpiry, current.ExpiryState)
			if len(q) != 0 || e != (ThresholdEvent{}) {
				t.Fatalf("repeated state produced quota event %+v or expiry event %+v", q, e)
			}
			quotaState, expiryState = nextQuota, nextExpiry
		})
	}
	if event := QuotaEvent(ThresholdCritical, ThresholdWarning); event != (ThresholdEvent{}) {
		t.Fatalf("quota downgrade within warning range produced %+v", event)
	}
	if event := ExpiryEvent(ThresholdCritical, ThresholdUnknown); event != (ThresholdEvent{}) {
		t.Fatalf("missing provider expiry produced %+v", event)
	}
}

func TestV2UnitHealthSignalsThresholdEventsAcrossMissingProviderFields(t *testing.T) {
	cfg := (store.Config{}).EffectiveHealth().Refresh
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	total, criticalExpiry := int64(100), now.Add(time.Hour)
	in := PlanQuotaInput{
		SnapshotFetchedAt: &now, ProviderTotalBytes: &total, ProviderExpireAt: &criticalExpiry, EstimatedUsedBytes: 95,
	}
	critical := ProjectPlanQuota(in, now, cfg)
	quotaState, openedQuota := EvaluateQuotaEvents(ThresholdUnknown, critical.State, false)
	expiryState, openedExpiry := EvaluateExpiryEvent(ThresholdUnknown, critical.ExpiryState)
	if !slices.Equal(openedQuota, []ThresholdEvent{{"quota_critical", "critical", "opened"}}) ||
		openedExpiry != (ThresholdEvent{"expiry_critical", "critical", "opened"}) {
		t.Fatalf("opening events = %+v and %+v", openedQuota, openedExpiry)
	}
	missing := ProjectPlanQuota(PlanQuotaInput{SnapshotFetchedAt: &now, EstimatedUsedBytes: 95}, now, cfg)
	if missing.State != ThresholdUnknown || missing.ExpiryState != ThresholdUnknown {
		t.Fatalf("missing provider fields projected as %+v", missing)
	}
	quotaState, quotaEvents := EvaluateQuotaEvents(quotaState, missing.State, false)
	expiryState, expiryEvent := EvaluateExpiryEvent(expiryState, missing.ExpiryState)
	if quotaState != ThresholdCritical || expiryState != ThresholdCritical || len(quotaEvents) != 0 || expiryEvent != (ThresholdEvent{}) {
		t.Fatalf("missing fields left quota at %q (%+v) and expiry at %q (%+v)", quotaState, quotaEvents, expiryState, expiryEvent)
	}

	healthyExpiry := now.Add(30 * 24 * time.Hour)
	for _, tc := range []struct {
		name   string
		used   uint64
		expire time.Time
		state  ThresholdState
		quota  []ThresholdEvent
		expiry ThresholdEvent
	}{
		{"valid_critical", 95, criticalExpiry, ThresholdCritical, nil, ThresholdEvent{}},
		{"valid_ok", 5, healthyExpiry, ThresholdOK, []ThresholdEvent{{"quota_critical", "info", "recovered"}}, ThresholdEvent{"expiry_critical", "info", "recovered"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in.EstimatedUsedBytes, in.ProviderExpireAt = tc.used, &tc.expire
			observed := ProjectPlanQuota(in, now, cfg)
			gotQuotaState, gotQuotaEvents := EvaluateQuotaEvents(quotaState, observed.State, false)
			gotExpiryState, gotExpiryEvent := EvaluateExpiryEvent(expiryState, observed.ExpiryState)
			if gotQuotaState != tc.state || !slices.Equal(gotQuotaEvents, tc.quota) ||
				gotExpiryState != tc.state || gotExpiryEvent != tc.expiry {
				t.Fatalf("quota = %q (%+v), expiry = %q (%+v), want %q (%+v and %+v)",
					gotQuotaState, gotQuotaEvents, gotExpiryState, gotExpiryEvent, tc.state, tc.quota, tc.expiry)
			}
		})
	}
}

func TestV2UnitHealthSignalsQuotaBillingCycleRollover(t *testing.T) {
	recovered := ThresholdEvent{"quota_critical", "info", "recovered"}
	opened := ThresholdEvent{"quota_critical", "critical", "opened"}
	for _, tc := range []struct {
		name     string
		previous ThresholdState
		current  ThresholdState
		want     []ThresholdEvent
	}{
		{"critical_to_critical", ThresholdCritical, ThresholdCritical, []ThresholdEvent{recovered, opened}},
		{"critical_to_ok", ThresholdCritical, ThresholdOK, []ThresholdEvent{recovered}},
		{"critical_to_unknown", ThresholdCritical, ThresholdUnknown, []ThresholdEvent{recovered}},
		{"ok_to_critical", ThresholdOK, ThresholdCritical, []ThresholdEvent{opened}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, got := EvaluateQuotaEvents(tc.previous, tc.current, true)
			if state != tc.current || !slices.Equal(got, tc.want) {
				t.Fatalf("tracked quota = %q (%+v), want %q (%+v)", state, got, tc.current, tc.want)
			}
			if _, events := EvaluateQuotaEvents(state, tc.current, false); len(events) != 0 {
				t.Fatalf("repeating the new cycle observation emitted %+v", events)
			}
		})
	}
}

func outageRoundWithPriorStreaks() RoundEvaluationInput {
	cfg := (store.Config{}).EffectiveHealth().Outage
	start := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	lastProbe := start.Add(-time.Duration(cfg.ReprobeIntervalSec) * time.Second)
	partial := OutageTrackState{
		NodeAvailabilitySignal: NodeAvailabilitySignal{
			State: "degraded", Reason: "all_candidates_failed", LastProbeAt: &lastProbe, ConsecutiveFailRounds: 1,
		},
		EpochKey: "epoch", FirstFailRoundAt: lastProbe.Add(-time.Second), LastFailRoundAt: lastProbe, LastRoundID: 1,
	}
	open := partial
	open.State, open.Open, open.ConsecutiveFailRounds = "outage", true, cfg.MinConsecutiveRounds
	targets := []string{"https://first.example/204", "https://second.example/204"}
	return RoundEvaluationInput{
		OutageInventory: OutageInventory{
			Routes: []OutageRoute{
				{ProvenanceRoute: store.ProvenanceRoute{Name: "edge", Type: "pinned", EligibleCandidates: []string{"failing"}}, Status: "available"},
				{ProvenanceRoute: store.ProvenanceRoute{Name: "backup", Type: "pinned", EligibleCandidates: []string{"reachable"}}, Status: "available"},
			},
			Subscriptions: []OutageSubscription{
				{ProvenanceSubscription: store.ProvenanceSubscription{Name: "primary", RegistrationID: "primary-id", AllNodes: []string{"failing"}}},
				{ProvenanceSubscription: store.ProvenanceSubscription{Name: "backup", RegistrationID: "backup-id", AllNodes: []string{"reachable"}}},
			},
		},
		Config: cfg, PreviousRoutes: map[string]OutageTrackState{"edge": partial, "backup": open},
		PreviousSubscriptions: map[string]OutageTrackState{"primary-id": partial, "backup-id": open},
		RoundID:               2, TriggerKind: "scheduled", StartedAt: start, CompletedAt: start.Add(time.Second),
		EpochKey: "epoch", CurrentEpochKey: "epoch", ExecutionStatus: "completed", DirectCheckOutcome: "ok", Outcome: "completed",
		QualifyingTargets: targets,
		Probes: map[string]map[string]ProbeOutcome{
			"failing":   {targets[0]: CandidateTargetFailed, targets[1]: CandidateTargetFailed},
			"reachable": {targets[0]: CandidateReachable, targets[1]: CandidateTargetFailed},
		},
	}
}

func assertHealthSignalsDiagnosticRound(t *testing.T, in RoundEvaluationInput, got RoundEvaluationOutput, reason string) {
	t.Helper()
	if got.Qualified || len(got.Transitions) != 0 {
		t.Fatalf("diagnostic round qualified = %v, transitions = %+v", got.Qualified, got.Transitions)
	}
	for _, tc := range []struct {
		name     string
		partial  string
		open     string
		previous map[string]OutageTrackState
		current  map[string]OutageTrackState
	}{
		{"route", "edge", "backup", in.PreviousRoutes, got.Routes},
		{"subscription", "primary-id", "backup-id", in.PreviousSubscriptions, got.Subscriptions},
	} {
		previous := tc.previous[tc.partial]
		state := tc.current[tc.partial]
		want := NodeAvailabilitySignal{State: "unknown", Reason: reason, LastProbeAt: previous.LastProbeAt}
		if state.NodeAvailabilitySignal != want || state.Open || state.EpochKey != "" ||
			!state.FirstFailRoundAt.IsZero() || !state.LastFailRoundAt.IsZero() || state.LastRoundID != previous.LastRoundID {
			t.Errorf("%s discarded streak = %+v, want %+v with cleared confirmation markers", tc.name, state, want)
		}
		if projected := ProjectNodeAvailability(state.NodeAvailabilitySignal, ""); projected != want {
			t.Errorf("projected %s availability = %+v, want %+v", tc.name, projected, want)
		}
		if open := tc.current[tc.open]; open != tc.previous[tc.open] {
			t.Errorf("open %s = %+v, want %+v", tc.name, open, tc.previous[tc.open])
		}
	}
}

func TestV2UnitHealthSignalsOutageRoundDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		timeoutMS, windowSec    int
		deadline                time.Duration
		wantSubscriptionOpening bool
	}{
		{"minimum", 5000, 180, 30 * time.Second, true},
		{"scaled", 15000, 180, 60 * time.Second, true},
		{"confirmation_window_cap", 15000, 45, 45 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageRoundWithPriorStreaks()
			in.Config.TimeoutMS, in.Config.ConfirmationWindowSec = tc.timeoutMS, tc.windowSec
			in.CompletedAt = in.StartedAt.Add(tc.deadline)
			atDeadline := EvaluateOutageRound(in)
			var opened, recovered bool
			for _, transition := range atDeadline.Transitions {
				opened = opened || transition.Kind == OpenSubscriptionOutage
				recovered = recovered || transition.Kind == ResolveSubscriptionOutage
			}
			if !atDeadline.Qualified || opened != tc.wantSubscriptionOpening || !recovered {
				t.Fatalf("at deadline qualified = %v, transitions = %+v", atDeadline.Qualified, atDeadline.Transitions)
			}
			in.CompletedAt = in.CompletedAt.Add(time.Nanosecond)
			assertHealthSignalsDiagnosticRound(t, in, EvaluateOutageRound(in), "interrupted")
		})
	}
}

func TestV2UnitHealthSignalsDiagnosticRoundClearsPartialStreaks(t *testing.T) {
	for _, tc := range []struct {
		execution, direct, outcome string
	}{
		{"skipped_capacity", "not_run", "skipped_capacity"},
		{"interrupted", "ok", "interrupted"},
		{"completed", "local_network_loss", "local_network_loss"},
		{"completed", "insufficient_targets", "insufficient_targets"},
		{"epoch_changed", "ok", "epoch_changed"},
	} {
		t.Run(tc.outcome, func(t *testing.T) {
			in := outageRoundWithPriorStreaks()
			in.ExecutionStatus, in.DirectCheckOutcome, in.Outcome = tc.execution, tc.direct, tc.outcome
			assertHealthSignalsDiagnosticRound(t, in, EvaluateOutageRound(in), tc.outcome)
		})
	}
}

func TestV2UnitHealthSignalsRoundWithoutTestedCandidates(t *testing.T) {
	for _, tc := range []struct {
		name, routeType, routeReason string
		candidates                   []string
	}{
		{"external_only", "external", "external_route", []string{"failing"}},
		{"no_eligible_candidates", "pinned", "no_eligible_candidates", nil},
		{"empty_candidate_matrix", "pinned", "no_tested_candidates", []string{"failing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageRoundWithPriorStreaks()
			in.Routes, in.Subscriptions = in.Routes[:1], in.Subscriptions[:1]
			in.Routes[0].Type, in.Routes[0].EligibleCandidates = tc.routeType, tc.candidates
			if tc.name == "empty_candidate_matrix" {
				in.Probes = nil
			}
			got := EvaluateOutageRound(in)
			wantTransitions := []OutageTransition{
				{Kind: SupersedeSubscriptionOutage, ScopeName: "backup-id", Reason: "retired"},
				{Kind: SupersedeRouteOutage, ScopeName: "backup", Reason: "removed"},
			}
			if got.Qualified || !slices.EqualFunc(got.Transitions, wantTransitions, func(a, b OutageTransition) bool {
				return a.Kind == b.Kind && a.ScopeName == b.ScopeName && a.Reason == b.Reason && len(a.ExplainingRegistrationIDs) == 0
			}) {
				t.Fatalf("zero-candidate round qualified = %v, transitions = %+v, want %+v", got.Qualified, got.Transitions, wantTransitions)
			}
			if route := got.Routes["edge"]; route.Reason != tc.routeReason || route.LastProbeAt != in.PreviousRoutes["edge"].LastProbeAt {
				t.Errorf("route state = %+v, want %s with prior probe timestamp", route, tc.routeReason)
			}
			sub := got.Subscriptions["primary-id"]
			wantSub := NodeAvailabilitySignal{State: "ineligible", Reason: "no_tested_candidates", LastProbeAt: in.PreviousSubscriptions["primary-id"].LastProbeAt}
			if sub.NodeAvailabilitySignal != wantSub || sub.Open {
				t.Errorf("subscription state = %+v, want %+v", sub, wantSub)
			}
		})
	}
}
