package health

import (
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func TestV2UnitHealthOutageTargetValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		targets []string
		allow   bool
		enabled bool
		keys    []string
		reason  string
	}{
		{name: "localhost_default", targets: []string{"http://LOCALHOST.:8080"}, reason: store.ReasonLoopbackTargetsNotAllowed},
		{name: "ipv4_loopback_default", targets: []string{"http://127.0.0.2:8080"}, reason: store.ReasonLoopbackTargetsNotAllowed},
		{name: "ipv6_loopback_default", targets: []string{"http://[::1]:8080"}, reason: store.ReasonLoopbackTargetsNotAllowed},
		{name: "mapped_loopback_default", targets: []string{"http://[::ffff:127.0.0.1]:8080"}, reason: store.ReasonLoopbackTargetsNotAllowed},
		{name: "unspecified_ipv4", targets: []string{"http://0.0.0.0:8080"}, allow: true, reason: store.ReasonInvalidOutageTarget},
		{name: "unspecified_ipv6", targets: []string{"http://[::]:8080"}, reason: store.ReasonInvalidOutageTarget},
		{name: "same_loopback_listener", targets: []string{"http://127.0.0.1:8080/a", "https://127.0.0.1:8080/b"},
			allow: true, enabled: true, reason: store.ReasonDuplicateOutageTarget},
		{name: "default_and_explicit_loopback_port", targets: []string{"https://localhost/a", "http://LOCALHOST.:443/b"},
			allow: true, enabled: true, reason: store.ReasonDuplicateOutageTarget},
		{name: "same_remote_host_while_disabled", targets: []string{"http://Probe.Example.:8080/a", "https://probe.example:8443/b"},
			reason: store.ReasonDuplicateOutageTarget},
		{name: "distinct_remote_hosts", targets: []string{"https://One.Example./204", "http://two.example:8080/200", "https://three.example/204"},
			enabled: true, keys: []string{"host:one.example", "host:two.example", "host:three.example"}},
		{name: "distinct_loopback_ports", targets: []string{"http://127.0.0.1:8080", "https://[::ffff:127.0.0.1]:8443"},
			allow: true, enabled: true, keys: []string{"loopback:127.0.0.1:8080", "loopback:127.0.0.1:8443"}},
		{name: "embedded_userinfo", targets: []string{"https://fixture:" + "invalid@probe.example/204"}, reason: store.ReasonInvalidOutageTarget},
		{name: "single_target_enabled", targets: []string{"https://probe.example/204"}, enabled: true, reason: store.ReasonInsufficientOutageTargets},
		{name: "single_target_disabled", targets: []string{"https://probe.example/204"}, keys: []string{"host:probe.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := store.ValidateOutageTargets(tc.targets, tc.allow, tc.enabled)
			assertOutageTargetError(t, err, tc.reason)
			if !slices.Equal(keys, tc.keys) {
				t.Errorf("validated independence keys = %v, want %v", keys, tc.keys)
			}
			cfg := store.DefaultConfig()
			cfg.Health = &store.HealthConfig{Outage: &store.HealthOutageConfig{Enabled: &tc.enabled, Targets: tc.targets}}
			if tc.allow {
				cfg.Health.Outage.AllowLoopbackTargets = &tc.allow
			}
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root, err := store.OpenRoot(filepath.Join(dir, "config"), true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			raw, err := yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFileAtomic(store.ConfigFile, raw, store.PrivateFileMode); err != nil {
				t.Fatal(err)
			}
			_, err = store.LoadConfig(root)
			assertOutageTargetError(t, err, tc.reason)
		})
	}
}

func TestV2UnitHealthOutageIndependenceKey(t *testing.T) {
	for _, tc := range []struct {
		name, target, key, reason string
		allow, loopback           bool
	}{
		{name: "remote_ignores_port", target: "https://Probe.Example.:8443/path", key: "host:probe.example"},
		{name: "loopback_requires_opt_in", target: "http://[::ffff:127.0.0.1]", loopback: true, reason: store.ReasonLoopbackTargetsNotAllowed},
		{name: "http_loopback_default_port", target: "http://LOCALHOST.", allow: true, loopback: true, key: "loopback:localhost:80"},
		{name: "https_loopback_default_port", target: "https://localhost", allow: true, loopback: true, key: "loopback:localhost:443"},
		{name: "same_listener_across_schemes", target: "http://localhost:443", allow: true, loopback: true, key: "loopback:localhost:443"},
		{name: "userinfo_rejected", target: "https://fixture@probe.example", reason: store.ReasonInvalidOutageTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, loopback, err := store.IndependenceKey(tc.target, tc.allow)
			assertOutageTargetError(t, err, tc.reason)
			if key != tc.key || loopback != tc.loopback {
				t.Errorf("IndependenceKey = (%q, %t), want (%q, %t)", key, loopback, tc.key, tc.loopback)
			}
		})
	}
}

func assertOutageTargetError(t *testing.T, err error, reason string) {
	t.Helper()
	if reason == "" {
		if err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		return
	}
	var targetErr *store.OutageTargetError
	if !errors.Is(err, store.ErrValidation) || !errors.As(err, &targetErr) || targetErr.Reason != reason {
		t.Fatalf("validation error = %v, want OutageTargetError with reason %q", err, reason)
	}
}

func TestV2UnitHealthOutageCandidateOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay int64
		want  ProbeOutcome
	}{
		{"zero_delay", 0, CandidateReachable},
		{"positive_delay", 42, CandidateReachable},
		{"negative_delay", -1, ControllerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CandidateDelayOutcome(tc.delay); got != tc.want {
				t.Fatalf("CandidateDelayOutcome(%d) = %v, want %v", tc.delay, got, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name          string
		first, second ProbeOutcome
		qualified     bool
		state, reason string
		failures      int
	}{
		{"both_targets_failed", CandidateTargetFailed, CandidateTargetFailed, true, "degraded", "all_candidates_failed", 1},
		{"one_target_reachable", CandidateTargetFailed, CandidateDelayOutcome(0), true, "healthy", "ok", 0},
		{"controller_error_overrides_success", CandidateDelayOutcome(0), ControllerError, false, "unknown", "interrupted", 0},
		{"missing_target_result", CandidateTargetFailed, 0, false, "unknown", "interrupted", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageTestRound([]OutageRoute{outageTestRoute("edge", "node")}, nil)
			if !tc.qualified {
				outageTestRecordRound(&in)
				outageTestAdvance(&in, 5*time.Second, time.Second)
			}
			in.Probes["node"] = map[string]ProbeOutcome{in.QualifyingTargets[0]: tc.first}
			if tc.second != 0 {
				in.Probes["node"][in.QualifyingTargets[1]] = tc.second
			}
			got := EvaluateOutageRound(in)
			assertOutageRound(t, got, tc.qualified)
			assertOutageState(t, got.Routes, "edge", tc.state, tc.reason, tc.failures, false)
		})
	}
}

func TestV2UnitHealthOutageEpochKey(t *testing.T) {
	routes := []store.ProvenanceRoute{outageTestRoute("edge", "node").ProvenanceRoute}
	subs := []store.ProvenanceSubscription{outageTestSub("primary", "reg", "node", "other").ProvenanceSubscription}
	candidates := CandidateDigest(routes, subs)
	routes[0].EligibleCandidates = []string{"other"}
	changedCandidates := CandidateDigest(routes, subs)
	targets := []string{"https://one.example/204", "https://two.example/204"}
	digest := store.OutageTargetsDigest(targets, false)
	base := EpochKey("core-a", 1, candidates, digest)
	for _, tc := range []struct {
		name, key string
		same      bool
	}{
		{"core_id", EpochKey("core-b", 1, candidates, digest), false},
		{"publication_seq", EpochKey("core-a", 2, candidates, digest), false},
		{"candidate_membership", EpochKey("core-a", 1, changedCandidates, digest), false},
		{"target_reload", EpochKey("core-a", 1, candidates, store.OutageTargetsDigest([]string{targets[0], "https://three.example/204"}, false)), false},
		{"loopback_policy_reload", EpochKey("core-a", 1, candidates, store.OutageTargetsDigest(targets, true)), false},
		{"target_reordering", EpochKey("core-a", 1, candidates, store.OutageTargetsDigest([]string{targets[1], targets[0]}, false)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.key == base) != tc.same {
				t.Errorf("epoch key = %q, base = %q, want equal = %t", tc.key, base, tc.same)
			}
		})
	}
}

func TestV2UnitHealthOutageShouldResetPartialStreak(t *testing.T) {
	in := outageTestRound([]OutageRoute{outageTestRoute("edge", "node")}, nil)
	prior := outageTestRecordRound(&in).Routes["edge"]
	window := time.Duration(in.Config.ConfirmationWindowSec) * time.Second
	missingFirst, missingLast, open := prior, prior, prior
	missingFirst.FirstFailRoundAt = time.Time{}
	missingLast.LastFailRoundAt = time.Time{}
	open.Open = true
	for _, tc := range []struct {
		name            string
		start, complete time.Time
		epoch           string
		missed          bool
		state           OutageTrackState
		want            bool
	}{
		{"early_same_epoch", in.CompletedAt.Add(time.Second), in.CompletedAt.Add(2 * time.Second), in.EpochKey, false, prior, false},
		{"before_prior_completion", in.CompletedAt.Add(-time.Nanosecond), in.CompletedAt, in.EpochKey, false, prior, true},
		{"window_inclusive", in.StartedAt.Add(window - time.Second), in.StartedAt.Add(window), in.EpochKey, false, prior, false},
		{"window_overrun", in.StartedAt.Add(window - time.Second), in.StartedAt.Add(window + time.Nanosecond), in.EpochKey, false, prior, true},
		{"changed_epoch", in.CompletedAt, in.CompletedAt.Add(time.Second), "new-epoch", false, prior, true},
		{"missed_cadence", in.CompletedAt, in.CompletedAt.Add(time.Second), in.EpochKey, true, prior, true},
		{"missing_first_timestamp", in.CompletedAt, in.CompletedAt.Add(time.Second), in.EpochKey, false, missingFirst, true},
		{"missing_last_timestamp", in.CompletedAt, in.CompletedAt.Add(time.Second), in.EpochKey, false, missingLast, true},
		{"open_outage", in.CompletedAt, in.CompletedAt.Add(time.Second), "new-epoch", true, open, false},
		{"no_streak", in.CompletedAt, in.CompletedAt.Add(time.Second), "new-epoch", true, OutageTrackState{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldResetPartialStreak(tc.state, tc.start, tc.complete, in.Config, tc.epoch, tc.missed); got != tc.want {
				t.Errorf("ShouldResetPartialStreak = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestV2UnitHealthOutageManualSpacingAndRecovery(t *testing.T) {
	in := outageTestRound([]OutageRoute{outageTestRoute("edge", "node")}, nil)
	in.Config.MinConsecutiveRounds = 3
	in.CompletedAt = in.StartedAt.Add(2 * time.Second)
	first := outageTestRecordRound(&in)
	assertOutageRound(t, first, true)
	streak := assertOutageState(t, first.Routes, "edge", "degraded", "all_candidates_failed", 1, false)

	outageTestAdvance(&in, 4*time.Second, time.Second)
	in.TriggerKind = "manual"
	early := outageTestRecordRound(&in)
	assertOutageRound(t, early, true)
	earlyState := assertOutageState(t, early.Routes, "edge", "degraded", "all_candidates_failed", 1, false)
	if earlyState.FirstFailRoundAt != streak.FirstFailRoundAt || earlyState.LastFailRoundAt != streak.LastFailRoundAt {
		t.Fatalf("early manual round moved streak timestamps: first = %+v, manual = %+v", streak, earlyState)
	}

	// The third probe starts at the reprobe boundary measured from the counted failure.
	outageTestAdvance(&in, 0, 2*time.Second)
	second := outageTestRecordRound(&in)
	assertOutageRound(t, second, true)
	assertOutageState(t, second.Routes, "edge", "degraded", "all_candidates_failed", 2, false)

	outageTestAdvance(&in, 5*time.Second, time.Second)
	opened := outageTestRecordRound(&in)
	assertOutageRound(t, opened, true, OutageTransition{Kind: OpenRouteOutage, ScopeName: "edge", Reason: "all_candidates_failed"})
	assertOutageState(t, opened.Routes, "edge", "outage", "all_candidates_failed", 3, true)

	outageTestAdvance(&in, time.Nanosecond, time.Second)
	in.Probes["node"][in.QualifyingTargets[0]] = CandidateDelayOutcome(0)
	recovered := outageTestRecordRound(&in)
	assertOutageRound(t, recovered, true, OutageTransition{Kind: ResolveRouteOutage, ScopeName: "edge", Reason: "candidate_reachable"})
	assertOutageState(t, recovered.Routes, "edge", "healthy", "ok", 0, false)

	outageTestAdvance(&in, 0, time.Second)
	in.Probes["node"][in.QualifyingTargets[0]] = CandidateTargetFailed
	assertOutageRound(t, outageTestRecordRound(&in), true)
	outageTestAdvance(&in, time.Nanosecond, time.Second)
	in.Probes["node"][in.QualifyingTargets[0]] = CandidateDelayOutcome(0)
	healthy := EvaluateOutageRound(in)
	assertOutageRound(t, healthy, true)
	assertOutageState(t, healthy.Routes, "edge", "healthy", "ok", 0, false)
}

func TestV2UnitHealthOutageConfirmationWindow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		over  time.Duration
		opens bool
	}{
		{name: "exact_boundary", opens: true},
		{name: "completion_exceeds_window", over: time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageTestRound([]OutageRoute{outageTestRoute("edge", "node")}, nil)
			firstStarted := in.StartedAt
			assertOutageRound(t, outageTestRecordRound(&in), true)
			in.RoundID++
			in.StartedAt = firstStarted.Add(39 * time.Second)
			in.CompletedAt = firstStarted.Add(40*time.Second + tc.over)
			got := EvaluateOutageRound(in)
			if tc.opens {
				assertOutageRound(t, got, true, OutageTransition{Kind: OpenRouteOutage, ScopeName: "edge", Reason: "all_candidates_failed"})
				assertOutageState(t, got.Routes, "edge", "outage", "all_candidates_failed", 2, true)
				return
			}
			assertOutageRound(t, got, true)
			state := assertOutageState(t, got.Routes, "edge", "degraded", "all_candidates_failed", 1, false)
			if state.FirstFailRoundAt != in.StartedAt || state.LastFailRoundAt != in.CompletedAt {
				t.Errorf("fresh streak timestamps = (%s, %s), want (%s, %s)",
					state.FirstFailRoundAt, state.LastFailRoundAt, in.StartedAt, in.CompletedAt)
			}
		})
	}
}

func TestV2UnitHealthOutageRoundDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		timeoutMS, windowSec int
		deadline             time.Duration
	}{
		{"thirty_second_floor", 5000, 100, 30 * time.Second},
		{"four_times_timeout", 12000, 100, 48 * time.Second},
		{"confirmation_window_cap", 12000, 40, 40 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageTestRound([]OutageRoute{outageTestRoute("edge", "node")}, []OutageSubscription{outageTestSub("primary", "reg", "node")})
			in.Config.TimeoutMS, in.Config.ConfirmationWindowSec = tc.timeoutMS, tc.windowSec
			assertOutageRound(t, outageTestRecordRound(&in), true)
			outageTestAdvance(&in, 5*time.Second, tc.deadline)
			if got := EvaluateOutageRound(in); !got.Qualified {
				t.Fatalf("round ending exactly at %s did not qualify: %+v", tc.deadline, got)
			}
			in.CompletedAt = in.CompletedAt.Add(time.Nanosecond)
			got := EvaluateOutageRound(in)
			assertOutageRound(t, got, false)
			assertOutageReset(t, got.Routes, in.PreviousRoutes, "edge", "interrupted")
			assertOutageReset(t, got.Subscriptions, in.PreviousSubscriptions, "reg", "interrupted")
		})
	}
}

func TestV2UnitHealthOutageCoverageAndEscalation(t *testing.T) {
	in := outageTestRound(
		[]OutageRoute{outageTestRoute("edge", "first")},
		[]OutageSubscription{outageTestSub("primary", "reg", "first", "second")},
	)
	_, openRoute := outageTestConfirm(&in)
	assertOutageRound(t, openRoute, true, OutageTransition{Kind: OpenRouteOutage, ScopeName: "edge", Reason: "all_candidates_failed"})
	assertOutageState(t, openRoute.Routes, "edge", "outage", "all_candidates_failed", 2, true)
	assertOutageState(t, openRoute.Subscriptions, "reg", "indeterminate", "partial_coverage", 0, false)

	in.Routes[0].EligibleCandidates = []string{"first", "second"}
	outageTestSetProbe(&in, "second", CandidateTargetFailed)
	outageTestSetEpoch(&in, 2)
	outageTestAdvance(&in, 5*time.Second, time.Second)
	first, escalated := outageTestConfirm(&in)
	assertOutageRound(t, first, true)
	assertOutageState(t, first.Subscriptions, "reg", "degraded", "all_candidates_failed", 1, false)
	assertOutageRound(t, escalated, true,
		OutageTransition{Kind: OpenSubscriptionOutage, ScopeName: "reg", Reason: "all_candidates_failed"},
		OutageTransition{Kind: SupersedeRouteOutage, ScopeName: "edge", Reason: "subscription_outage", ExplainingRegistrationIDs: []string{"reg"}},
	)
	assertOutageState(t, escalated.Subscriptions, "reg", "outage", "all_candidates_failed", 2, true)
	assertOutageState(t, escalated.Routes, "edge", "outage", "subscription_outage", 0, false)

	outageTestAdvance(&in, 5*time.Second, time.Second)
	explained := outageTestRecordRound(&in)
	assertOutageRound(t, explained, true)
	assertOutageState(t, explained.Routes, "edge", "outage", "subscription_outage", 0, false)
	if ids := explained.RouteExplanations["edge"]; !slices.Equal(ids, []string{"reg"}) {
		t.Fatalf("route explanations = %v, want [reg]", ids)
	}

	// Widening the published inventory had opened the subscription incident.
	// Removing coverage for one node still allows a fresh success to resolve it.
	in.Routes[0].EligibleCandidates = []string{"first"}
	delete(in.Probes, "second")
	outageTestSetEpoch(&in, 3)
	outageTestAdvance(&in, time.Nanosecond, time.Second)
	in.Probes["first"][in.QualifyingTargets[0]] = CandidateDelayOutcome(0)
	recovered := outageTestRecordRound(&in)
	assertOutageRound(t, recovered, true,
		OutageTransition{Kind: ResolveSubscriptionOutage, ScopeName: "reg", Reason: "candidate_reachable"})
	assertOutageState(t, recovered.Subscriptions, "reg", "healthy", "ok", 0, false)
	assertOutageState(t, recovered.Routes, "edge", "healthy", "ok", 0, false)

	outageTestAdvance(&in, 5*time.Second, time.Second)
	assertOutageRound(t, EvaluateOutageRound(in), true)
}

func TestV2UnitHealthOutageEmptyCandidates(t *testing.T) {
	for _, tc := range []struct {
		name         string
		nodes        []string
		unusedProbes bool
		routeReason  string
	}{
		{name: "empty_route_and_subscription", routeReason: "no_eligible_candidates"},
		{name: "no_probe_results", nodes: []string{"node"}, routeReason: "no_tested_candidates"},
		{name: "probes_outside_eligible_inventory", routeReason: "no_eligible_candidates", unusedProbes: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageTestRound(
				[]OutageRoute{outageTestRoute("edge", tc.nodes...)},
				[]OutageSubscription{outageTestSub("primary", "reg", tc.nodes...)},
			)
			clear(in.Probes)
			if tc.unusedProbes {
				outageTestSetProbe(&in, "unpublished-node", CandidateTargetFailed)
			}
			partial := outageTestPrior(in, false)
			in.PreviousRoutes = map[string]OutageTrackState{"edge": partial}
			in.PreviousSubscriptions = map[string]OutageTrackState{"reg": partial}
			got := EvaluateOutageRound(in)
			assertOutageRound(t, got, false)
			assertOutageState(t, got.Subscriptions, "reg", "ineligible", "no_tested_candidates", 0, false)
			if tc.routeReason == "no_tested_candidates" {
				assertOutageReset(t, got.Routes, in.PreviousRoutes, "edge", tc.routeReason)
			} else {
				assertOutageState(t, got.Routes, "edge", "ineligible", tc.routeReason, 0, false)
			}
		})
	}
}

func TestV2UnitHealthOutageMultiSubscriptionRoute(t *testing.T) {
	for _, tc := range []struct {
		name            string
		secondReachable bool
		secondPartial   bool
	}{
		{name: "all_candidates_fail"},
		{name: "one_subscription_candidate_reachable", secondReachable: true},
		{name: "one_open_subscription_cannot_explain_every_candidate", secondPartial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageTestRound(
				[]OutageRoute{outageTestRoute("edge", "east-node", "west-node")},
				[]OutageSubscription{
					outageTestSub("east", "east-reg", "east-node"),
					outageTestSub("west", "west-reg", "west-node"),
				},
			)
			in.Routes[0].Type = "rule-routed"
			if tc.secondPartial {
				in.Subscriptions[1].AllNodes = append(in.Subscriptions[1].AllNodes, "west-untested")
			}
			outageTestSetEpoch(&in, 1)
			if tc.secondReachable {
				in.Probes["west-node"][in.QualifyingTargets[0]] = CandidateReachable
			}
			first, got := outageTestConfirm(&in)
			assertOutageRound(t, first, true)
			east := OutageTransition{Kind: OpenSubscriptionOutage, ScopeName: "east-reg", Reason: "all_candidates_failed"}
			assertOutageState(t, got.Subscriptions, "east-reg", "outage", "all_candidates_failed", 2, true)
			switch {
			case tc.secondReachable:
				assertOutageRound(t, got, true, east)
				assertOutageState(t, got.Subscriptions, "west-reg", "healthy", "ok", 0, false)
				assertOutageState(t, got.Routes, "edge", "healthy", "ok", 0, false)
			case tc.secondPartial:
				assertOutageRound(t, got, true, east,
					OutageTransition{Kind: OpenRouteOutage, ScopeName: "edge", Reason: "all_candidates_failed"})
				assertOutageState(t, got.Subscriptions, "west-reg", "indeterminate", "partial_coverage", 0, false)
				assertOutageState(t, got.Routes, "edge", "outage", "all_candidates_failed", 2, true)
			default:
				assertOutageRound(t, got, true, east,
					OutageTransition{Kind: OpenSubscriptionOutage, ScopeName: "west-reg", Reason: "all_candidates_failed"})
				assertOutageState(t, got.Subscriptions, "west-reg", "outage", "all_candidates_failed", 2, true)
				assertOutageState(t, got.Routes, "edge", "outage", "subscription_outage", 0, false)
				if ids := got.RouteExplanations["edge"]; !slices.Equal(ids, []string{"east-reg", "west-reg"}) {
					t.Fatalf("route explanations = %v, want both registration IDs", ids)
				}
			}
		})
	}
}

func TestV2UnitHealthOutageRegistrationIdentity(t *testing.T) {
	in := outageTestRound(
		[]OutageRoute{outageTestRoute("edge", "same-name::node")},
		[]OutageSubscription{outageTestSub("same-name", "original-reg", "same-name::node")},
	)
	first, opened := outageTestConfirm(&in)
	assertOutageRound(t, first, true)
	assertOutageRound(t, opened, true,
		OutageTransition{Kind: OpenSubscriptionOutage, ScopeName: "original-reg", Reason: "all_candidates_failed"})
	assertOutageState(t, opened.Subscriptions, "original-reg", "outage", "all_candidates_failed", 2, true)

	in.Subscriptions[0].RegistrationID = "replacement-reg"
	outageTestSetEpoch(&in, 2)
	outageTestAdvance(&in, 5*time.Second, time.Second)
	replacement, replacementOpened := outageTestConfirm(&in)
	assertOutageRound(t, replacement, true,
		OutageTransition{Kind: SupersedeSubscriptionOutage, ScopeName: "original-reg", Reason: "retired"})
	if len(replacement.Subscriptions) != 1 {
		t.Fatalf("subscription states = %+v, want only the replacement registration ID", replacement.Subscriptions)
	}
	assertOutageState(t, replacement.Subscriptions, "replacement-reg", "degraded", "all_candidates_failed", 1, false)
	assertOutageRound(t, replacementOpened, true,
		OutageTransition{Kind: OpenSubscriptionOutage, ScopeName: "replacement-reg", Reason: "all_candidates_failed"})
}

func TestV2UnitHealthOutageReconcileInventory(t *testing.T) {
	for _, tc := range []struct {
		name, routeReason, subReason string
		removeRoute, retireSub       bool
		keepSubOpen                  bool
	}{
		{name: "route_removed", routeReason: "removed", subReason: "unpublished", removeRoute: true},
		{name: "removed_route_still_published", routeReason: "removed", subReason: "no_tested_candidates", keepSubOpen: true},
		{name: "subscription_retired", subReason: "retired", retireSub: true},
		{name: "subscription_unpublished", subReason: "unpublished"},
		{name: "last_backing_route_unpublished", routeReason: "unpublished", subReason: "unpublished"},
		{name: "empty_rejected", routeReason: "empty_rejected", subReason: "empty_rejected"},
		{name: "core_stopped", routeReason: "core_stopped", subReason: "core_stopped"},
		{name: "isolated", routeReason: "isolated", subReason: "isolated", keepSubOpen: true},
		{name: "subscription_changing", subReason: "changing", keepSubOpen: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := outageTestRoute("edge", "node")
			sub := outageTestSub("primary", "reg", "node")
			inventory := OutageInventory{}
			if !tc.removeRoute {
				switch tc.routeReason {
				case "unpublished", "isolated":
					route.Status = tc.routeReason
				case "empty_rejected":
					route.EmptyRejected = true
				case "core_stopped", "removed":
					route.Status, route.Reason = "unavailable", tc.routeReason
				}
				inventory.Routes = []OutageRoute{route}
			}
			if !tc.retireSub {
				sub.IneligibleReason = tc.subReason
				inventory.Subscriptions = []OutageSubscription{sub}
			}
			inventory.Routes = append(inventory.Routes, outageTestRoute("unrelated", "other-node"))
			open := outageTestPrior(outageTestRound(nil, nil), true)
			routes := map[string]OutageTrackState{"edge": open}
			subPrior := open
			if !tc.keepSubOpen {
				subPrior.State, subPrior.Reason = "ineligible", "no_tested_candidates"
			}
			subs := map[string]OutageTrackState{"reg": subPrior}
			got := ReconcileOutageInventory(inventory, routes, subs)
			wantTransitions := 0
			for _, scope := range []struct {
				key, reason string
				removed     bool
				keepOpen    bool
				kind        OutageTransitionKind
				states      map[string]OutageTrackState
			}{
				{"edge", tc.routeReason, tc.removeRoute, false, SupersedeRouteOutage, got.Routes},
				{"reg", tc.subReason, tc.retireSub, tc.keepSubOpen, SupersedeSubscriptionOutage, got.Subscriptions},
			} {
				var want []OutageTransition
				if scope.reason != "" && !scope.keepOpen {
					want = append(want, OutageTransition{Kind: scope.kind, ScopeName: scope.key, Reason: scope.reason})
					wantTransitions++
				}
				var actual []OutageTransition
				for _, transition := range got.Transitions {
					if transition.ScopeName == scope.key {
						actual = append(actual, transition)
					}
				}
				if !reflect.DeepEqual(actual, want) {
					t.Errorf("%s transitions = %+v, want %+v", scope.key, actual, want)
				}
				switch state, present := scope.states[scope.key]; {
				case scope.removed && present:
					t.Errorf("removed scope %q retained state %+v", scope.key, state)
				case scope.removed:
				case scope.reason == "" && (!present || state != open):
					t.Errorf("untouched scope %q = %+v (present %t), want %+v", scope.key, state, present, open)
				case scope.reason != "":
					want := open
					want.State, want.Reason = "ineligible", scope.reason
					want.Open = scope.keepOpen
					want.resetPartial()
					if !present || state != want {
						t.Errorf("scope %q = %+v (present %t), want %+v", scope.key, state, present, want)
					}
				}
			}
			if len(got.Transitions) != wantTransitions {
				t.Errorf("transitions = %+v, want exactly %d supersessions", got.Transitions, wantTransitions)
			}
		})
	}
}

func TestV2UnitHealthOutageSubscriptionSurvivesProbeIneligibility(t *testing.T) {
	for _, reason := range []string{"no_tested_candidates", "listener_missing", "tainted", "changing", "isolated"} {
		t.Run(reason, func(t *testing.T) {
			in := outageTestRound(
				[]OutageRoute{outageTestRoute("edge", "node")},
				[]OutageSubscription{outageTestSub("primary", "reg", "node")},
			)
			first, opened := outageTestConfirm(&in)
			assertOutageRound(t, opened, true,
				OutageTransition{Kind: OpenSubscriptionOutage, ScopeName: "reg", Reason: "all_candidates_failed"})
			original := opened.Subscriptions["reg"]

			in.Routes[0].Status, in.Routes[0].Reason = "unavailable", "listener_missing"
			if reason != "no_tested_candidates" {
				in.Subscriptions[0].IneligibleReason = reason
			}
			partial := ReconcileOutageInventory(in.OutageInventory, first.Routes, first.Subscriptions)
			assertOutageRound(t, partial, false)
			assertOutageState(t, partial.Subscriptions, "reg", "ineligible", reason, 0, false)

			outageTestAdvance(&in, 5*time.Second, time.Second)
			missing := outageTestRecordRound(&in)
			assertOutageRound(t, missing, false)
			wantMissing := original
			wantMissing.State, wantMissing.Reason = "ineligible", reason
			if got := missing.Subscriptions["reg"]; got != wantMissing {
				t.Fatalf("outage during ineligibility = %+v, want %+v", got, wantMissing)
			}

			in.Routes[0].Status, in.Routes[0].Reason = "available", ""
			in.Subscriptions[0].IneligibleReason = ""
			outageTestAdvance(&in, 5*time.Second, time.Second)
			continued := EvaluateOutageRound(in)
			assertOutageRound(t, continued, true)
			assertOutageState(t, continued.Subscriptions, "reg", "outage", "all_candidates_failed", original.ConsecutiveFailRounds, true)

			outageTestSetProbe(&in, "node", CandidateReachable)
			recovered := EvaluateOutageRound(in)
			assertOutageRound(t, recovered, true,
				OutageTransition{Kind: ResolveSubscriptionOutage, ScopeName: "reg", Reason: "candidate_reachable"})
			assertOutageState(t, recovered.Subscriptions, "reg", "healthy", "ok", 0, false)
		})
	}
}

func TestV2UnitHealthOutageReconcileCandidateReplacement(t *testing.T) {
	for _, priorStatus := range []string{"healthy", "degraded", "outage"} {
		t.Run(priorStatus, func(t *testing.T) {
			in := outageTestRound(
				[]OutageRoute{outageTestRoute("edge", "replacement")},
				[]OutageSubscription{outageTestSub("primary", "reg", "replacement")},
			)
			in.Routes[0].CurrentCandidateDigest = "new-route"
			in.Subscriptions[0].CurrentCandidateDigest = "new-subscription"
			wasOpen := priorStatus == "outage"
			priorRoute := outageTestPrior(in, wasOpen)
			priorRoute.CandidateDigest = "old-route"
			priorRoute.State = priorStatus
			if priorStatus == "healthy" {
				priorRoute.Reason = "ok"
				priorRoute.clearStreak()
			}
			priorSub := priorRoute
			priorSub.CandidateDigest = "old-subscription"
			in.PreviousRoutes = map[string]OutageTrackState{"edge": priorRoute}
			in.PreviousSubscriptions = map[string]OutageTrackState{"reg": priorSub}
			got := ReconcileOutageInventory(in.OutageInventory, in.PreviousRoutes, in.PreviousSubscriptions)
			assertOutageRound(t, got, false)
			route := assertOutageState(t, got.Routes, "edge", "unknown", "no_probe_evidence", 0, wasOpen)
			sub := assertOutageState(t, got.Subscriptions, "reg", "unknown", "no_probe_evidence", 0, wasOpen)
			for _, tracked := range []struct {
				current, prior OutageTrackState
			}{{route, priorRoute}, {sub, priorSub}} {
				if tracked.current.LastProbeAt != tracked.prior.LastProbeAt || tracked.current.CandidateDigest != tracked.prior.CandidateDigest ||
					tracked.current.EpochKey != "" || !tracked.current.FirstFailRoundAt.IsZero() || !tracked.current.LastFailRoundAt.IsZero() {
					t.Fatalf("reconciled tracking = %+v, prior = %+v", tracked.current, tracked.prior)
				}
			}

			in.PreviousRoutes, in.PreviousSubscriptions = got.Routes, got.Subscriptions
			outageTestAdvance(&in, time.Second, time.Second)
			outageTestSetProbe(&in, "replacement", CandidateReachable)
			probed := EvaluateOutageRound(in)
			if wasOpen {
				assertOutageRound(t, probed, true,
					OutageTransition{Kind: ResolveSubscriptionOutage, ScopeName: "reg", Reason: "candidate_reachable"},
					OutageTransition{Kind: ResolveRouteOutage, ScopeName: "edge", Reason: "candidate_reachable"})
			} else {
				assertOutageRound(t, probed, true)
			}
			reconciled := ReconcileOutageInventory(in.OutageInventory, probed.Routes, probed.Subscriptions)
			route = assertOutageState(t, reconciled.Routes, "edge", "healthy", "ok", 0, false)
			sub = assertOutageState(t, reconciled.Subscriptions, "reg", "healthy", "ok", 0, false)
			if route.CandidateDigest != in.Routes[0].CurrentCandidateDigest || sub.CandidateDigest != in.Subscriptions[0].CurrentCandidateDigest {
				t.Fatalf("fresh probe did not bind candidate memberships: route = %+v, subscription = %+v", route, sub)
			}
		})
	}
}

func TestV2UnitHealthOutageCapacitySkipClearsHealthyProjection(t *testing.T) {
	in := outageTestRound(nil, nil)
	healthy := outageTestPrior(in, false)
	healthy.State, healthy.Reason = "healthy", "ok"
	healthy.clearStreak()
	ineligible := OutageTrackState{NodeAvailabilitySignal: NodeAvailabilitySignal{State: "ineligible", Reason: "core_stopped"}}
	in.PreviousRoutes = map[string]OutageTrackState{"edge": healthy, "stopped": ineligible}
	in.PreviousSubscriptions = map[string]OutageTrackState{"reg": healthy, "unprobed-reg": {}}
	in.Outcome, in.ExecutionStatus = "skipped_capacity", "skipped_capacity"
	got := EvaluateOutageRound(in)
	assertOutageRound(t, got, false)
	assertOutageReset(t, got.Routes, in.PreviousRoutes, "edge", "skipped_capacity")
	assertOutageReset(t, got.Subscriptions, in.PreviousSubscriptions, "reg", "skipped_capacity")
	if got.Routes["stopped"] != ineligible {
		t.Fatalf("capacity skip changed the ineligible route: %+v", got.Routes["stopped"])
	}
	state := assertOutageState(t, got.Subscriptions, "unprobed-reg", "unknown", "skipped_capacity", 0, false)
	if state.LastProbeAt != nil {
		t.Fatalf("capacity skip fabricated a probe timestamp: %+v", state)
	}
}

func TestV2UnitHealthOutageReconcileCapacitySkip(t *testing.T) {
	for _, tc := range []struct {
		name, recorded, probed, current, wantReason string
	}{
		{"same_inventory_before_first_probe", "digest-a", "", "digest-a", "skipped_capacity"},
		{"changed_inventory_before_first_probe", "digest-a", "", "digest-b", "no_probe_evidence"},
		{"first_inventory_for_legacy_row", "", "", "digest-a", "skipped_capacity"},
		{"same_inventory_with_legacy_probe_digest", "", "digest-a", "digest-a", "skipped_capacity"},
		{"changed_inventory_with_legacy_probe_digest", "", "digest-a", "digest-b", "no_probe_evidence"},
		{"recorded_inventory_takes_precedence", "digest-b", "digest-a", "digest-b", "skipped_capacity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := outageTestRoute("edge", "node")
			route.CurrentCandidateDigest = tc.current
			prior := OutageTrackState{NodeAvailabilitySignal: NodeAvailabilitySignal{
				State: "unknown", Reason: "skipped_capacity",
				CandidateDigest: tc.probed, CurrentCandidateDigest: tc.recorded,
			}}
			if tc.probed != "" {
				lastProbe := outageTestRound(nil, nil).CompletedAt
				prior.LastProbeAt = &lastProbe
			}
			got := ReconcileOutageInventory(OutageInventory{Routes: []OutageRoute{route}},
				map[string]OutageTrackState{"edge": prior}, nil)
			assertOutageRound(t, got, false)
			state := assertOutageState(t, got.Routes, "edge", "unknown", tc.wantReason, 0, false)
			if state.LastProbeAt != prior.LastProbeAt || state.CandidateDigest != tc.probed || state.CurrentCandidateDigest != tc.current {
				t.Fatalf("reconciled state = %+v, want probe evidence from %+v and current digest %q", state, prior, tc.current)
			}
		})
	}
}

func TestV2UnitHealthOutageDiagnosticRounds(t *testing.T) {
	for _, tc := range []struct {
		name, trigger, execution, direct, outcome, reason string
		targets                                           int
		changeEpoch                                       bool
	}{
		{"local_network_loss", "manual", "completed", "local_network_loss", "local_network_loss", "local_network_loss", 2, false},
		{"insufficient_targets", "manual", "completed", "insufficient_targets", "insufficient_targets", "insufficient_targets", 2, false},
		{"single_qualifying_target", "manual", "completed", "ok", "completed", "insufficient_targets", 1, false},
		{"skipped_capacity", "manual", "skipped_capacity", "ok", "skipped_capacity", "skipped_capacity", 2, false},
		{"overlap_after_local_network_loss", "manual", "skipped_capacity", "local_network_loss", "skipped_capacity", "skipped_capacity", 2, false},
		{"overlap_after_insufficient_targets", "manual", "skipped_capacity", "insufficient_targets", "skipped_capacity", "skipped_capacity", 2, false},
		{"overlap_before_direct_checks", "manual", "skipped_capacity", "not_run", "skipped_capacity", "skipped_capacity", 2, false},
		{"interrupted_after_direct_checks", "manual", "interrupted", "ok", "interrupted", "interrupted", 2, false},
		{"interrupted_before_direct_checks", "manual", "interrupted", "not_run", "interrupted", "interrupted", 2, false},
		{"epoch_changed_outcome", "manual", "epoch_changed", "ok", "epoch_changed", "epoch_changed", 2, false},
		{"epoch_changed_at_settlement", "manual", "completed", "ok", "completed", "epoch_changed", 2, true},
		{"startup_same_surviving_core", "startup_reset", "completed", "not_run", "completed", "startup_reset", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := outageTestRound(
				[]OutageRoute{outageTestRoute("partial-route", "failed"), outageTestRoute("open-route", "reachable")},
				[]OutageSubscription{outageTestSub("primary", "partial-reg", "failed"), outageTestSub("backup", "open-reg", "reachable")},
			)
			partial, open := outageTestPrior(in, false), outageTestPrior(in, true)
			in.PreviousRoutes = map[string]OutageTrackState{"partial-route": partial, "open-route": open}
			in.PreviousSubscriptions = map[string]OutageTrackState{"partial-reg": partial, "open-reg": open}
			outageTestAdvance(&in, 5*time.Second, time.Second)
			in.Probes["reachable"][in.QualifyingTargets[0]] = CandidateDelayOutcome(0)
			in.TriggerKind, in.ExecutionStatus, in.DirectCheckOutcome, in.Outcome = tc.trigger, tc.execution, tc.direct, tc.outcome
			in.QualifyingTargets = in.QualifyingTargets[:tc.targets]
			if tc.changeEpoch {
				in.CurrentEpochKey = EpochKey("new-core", 1, "", store.OutageTargetsDigest(in.QualifyingTargets, false))
			}
			got := EvaluateOutageRound(in)
			assertOutageRound(t, got, false)
			assertOutageReset(t, got.Routes, in.PreviousRoutes, "partial-route", tc.reason)
			assertOutageReset(t, got.Subscriptions, in.PreviousSubscriptions, "partial-reg", tc.reason)
			if got.Routes["open-route"] != open || got.Subscriptions["open-reg"] != open {
				t.Errorf("diagnostic round altered open outages: route = %+v, subscription = %+v",
					got.Routes["open-route"], got.Subscriptions["open-reg"])
			}
		})
	}
}

func TestV2UnitHealthOutageMissedCadenceAndSettledEpochChange(t *testing.T) {
	for _, name := range []string{"missed_cadence", "target_only_reload_between_rounds"} {
		t.Run(name, func(t *testing.T) {
			in := outageTestRound(
				[]OutageRoute{outageTestRoute("partial-edge", "first"), outageTestRoute("open-edge", "second", "third")},
				[]OutageSubscription{outageTestSub("primary", "partial-reg", "first"), outageTestSub("backup", "open-reg", "second")},
			)
			partial := outageTestRecordRound(&in)
			assertOutageRound(t, partial, true)
			in.PreviousRoutes["open-edge"] = outageTestPrior(in, true)
			in.PreviousSubscriptions["open-reg"] = outageTestPrior(in, true)
			outageTestAdvance(&in, 5*time.Second, time.Second)
			if name == "missed_cadence" {
				in.MissedCadenceGap = true
			} else {
				in.QualifyingTargets[1] = "https://replacement.example/204"
				outageTestSetEpoch(&in, 1)
				outageTestSetProbe(&in, "first", CandidateTargetFailed)
				outageTestSetProbe(&in, "second", CandidateTargetFailed)
				outageTestSetProbe(&in, "third", CandidateTargetFailed)
			}
			got := EvaluateOutageRound(in)
			assertOutageRound(t, got, true)
			route := assertOutageState(t, got.Routes, "partial-edge", "degraded", "all_candidates_failed", 1, false)
			sub := assertOutageState(t, got.Subscriptions, "partial-reg", "degraded", "all_candidates_failed", 1, false)
			for _, state := range []OutageTrackState{route, sub} {
				if state.FirstFailRoundAt != in.StartedAt || state.LastFailRoundAt != in.CompletedAt || state.EpochKey != in.EpochKey {
					t.Errorf("first failure in fresh streak = %+v, want current round in epoch %q", state, in.EpochKey)
				}
			}
			assertOutageState(t, got.Subscriptions, "open-reg", "outage", "all_candidates_failed", 2, true)
			assertOutageState(t, got.Routes, "open-edge", "outage", "all_candidates_failed", 2, true)
		})
	}
}

func outageTestRoute(name string, nodes ...string) OutageRoute {
	return OutageRoute{
		ProvenanceRoute: store.ProvenanceRoute{Name: name, Type: "pinned", EligibleCandidates: nodes},
		Status:          "available",
	}
}

func outageTestSub(name, id string, nodes ...string) OutageSubscription {
	return OutageSubscription{
		ProvenanceSubscription: store.ProvenanceSubscription{Name: name, RegistrationID: id, AllNodes: nodes},
	}
}

func outageTestRound(routes []OutageRoute, subs []OutageSubscription) RoundEvaluationInput {
	cfg := store.DefaultConfig().EffectiveHealth().Outage
	cfg.ReprobeIntervalSec, cfg.ConfirmationWindowSec = 5, 40
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := RoundEvaluationInput{
		OutageInventory: OutageInventory{Routes: routes, Subscriptions: subs},
		Config:          cfg, RoundID: 1, TriggerKind: "scheduled",
		StartedAt: start, CompletedAt: start.Add(time.Second),
		ExecutionStatus: "completed", DirectCheckOutcome: "ok", Outcome: "completed",
		QualifyingTargets: []string{"https://one.example/204", "https://two.example/204"},
		Probes:            make(map[string]map[string]ProbeOutcome),
	}
	for _, route := range routes {
		for _, node := range route.EligibleCandidates {
			outageTestSetProbe(&in, node, CandidateTargetFailed)
		}
	}
	outageTestSetEpoch(&in, 1)
	return in
}

func outageTestSetEpoch(in *RoundEvaluationInput, publicationSeq int64) {
	routes := make([]store.ProvenanceRoute, 0, len(in.Routes))
	for _, route := range in.Routes {
		routes = append(routes, route.ProvenanceRoute)
	}
	subs := make([]store.ProvenanceSubscription, 0, len(in.Subscriptions))
	for _, sub := range in.Subscriptions {
		subs = append(subs, sub.ProvenanceSubscription)
	}
	in.EpochKey = EpochKey("core", publicationSeq, CandidateDigest(routes, subs),
		store.OutageTargetsDigest(in.QualifyingTargets, in.Config.AllowLoopbackTargets))
	in.CurrentEpochKey = in.EpochKey
}

func outageTestSetProbe(in *RoundEvaluationInput, node string, outcome ProbeOutcome) {
	in.Probes[node] = make(map[string]ProbeOutcome, len(in.QualifyingTargets))
	for _, target := range in.QualifyingTargets {
		in.Probes[node][target] = outcome
	}
}

func outageTestAdvance(in *RoundEvaluationInput, gap, duration time.Duration) {
	in.RoundID++
	in.StartedAt = in.CompletedAt.Add(gap)
	in.CompletedAt = in.StartedAt.Add(duration)
}

func outageTestRecordRound(in *RoundEvaluationInput) RoundEvaluationOutput {
	out := EvaluateOutageRound(*in)
	in.PreviousRoutes, in.PreviousSubscriptions = out.Routes, out.Subscriptions
	return out
}

func outageTestConfirm(in *RoundEvaluationInput) (RoundEvaluationOutput, RoundEvaluationOutput) {
	first := outageTestRecordRound(in)
	outageTestAdvance(in, time.Duration(in.Config.ReprobeIntervalSec)*time.Second, time.Second)
	return first, outageTestRecordRound(in)
}

func outageTestPrior(in RoundEvaluationInput, open bool) OutageTrackState {
	prior := OutageTrackState{
		NodeAvailabilitySignal: NodeAvailabilitySignal{
			State: "degraded", Reason: "all_candidates_failed", ConsecutiveFailRounds: 1,
			LastProbeAt: &in.CompletedAt,
		},
		EpochKey: in.EpochKey, FirstFailRoundAt: in.StartedAt, LastFailRoundAt: in.CompletedAt, LastRoundID: in.RoundID,
	}
	if open {
		prior.Open = true
		prior.State = "outage"
		prior.ConsecutiveFailRounds = in.Config.MinConsecutiveRounds
	}
	return prior
}

func assertOutageRound(t *testing.T, got RoundEvaluationOutput, qualified bool, transitions ...OutageTransition) {
	t.Helper()
	if got.Qualified != qualified || !reflect.DeepEqual(got.Transitions, transitions) {
		t.Fatalf("qualified = %t, transitions = %+v, want qualified = %t, transitions = %+v",
			got.Qualified, got.Transitions, qualified, transitions)
	}
}

func assertOutageState(t *testing.T, states map[string]OutageTrackState, key, state, reason string, failures int, open bool) OutageTrackState {
	t.Helper()
	got, exists := states[key]
	if !exists || got.State != state || got.Reason != reason || got.ConsecutiveFailRounds != failures || got.Open != open {
		t.Fatalf("scope %q = %+v (present %t), want %s/%s, %d failures, open=%t",
			key, got, exists, state, reason, failures, open)
	}
	return got
}

func assertOutageReset(t *testing.T, states, previous map[string]OutageTrackState, key, reason string) {
	t.Helper()
	got := assertOutageState(t, states, key, "unknown", reason, 0, false)
	prior := previous[key]
	if got.LastProbeAt == nil || prior.LastProbeAt == nil || !got.LastProbeAt.Equal(*prior.LastProbeAt) ||
		got.LastRoundID != prior.LastRoundID || got.EpochKey != "" || !got.FirstFailRoundAt.IsZero() || !got.LastFailRoundAt.IsZero() {
		t.Errorf("reset for %q = %+v, want cleared streak and preserved probe evidence from %+v", key, got, prior)
	}
}
