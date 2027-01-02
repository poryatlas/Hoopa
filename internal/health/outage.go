package health

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

type ProbeOutcome uint8

const (
	CandidateReachable ProbeOutcome = iota + 1
	CandidateTargetFailed
	ControllerError
)

// CandidateDelayOutcome classifies a decoded controller delay in milliseconds.
func CandidateDelayOutcome(delayMS int64) ProbeOutcome {
	if delayMS < 0 {
		return ControllerError
	}
	return CandidateReachable
}

// EpochKey identifies the core, publication, candidates and target policy.
func EpochKey(coreID string, pubSeq int64, candidateDigest string, targetsDigest string) string {
	raw, _ := json.Marshal([]any{coreID, pubSeq, candidateDigest, targetsDigest})
	return store.SHA256Hex(raw)
}

// CandidateDigest hashes publication membership independent of inventory or
// candidate order. Registration IDs are part of the identity of a candidate set.
func CandidateDigest(routes []store.ProvenanceRoute, subs []store.ProvenanceSubscription) string {
	return CandidateDigestWithPools(routes, subs, nil)
}

// CandidateDigestWithPools hashes routes, subscriptions, and optional pools.
// When pools is empty, the output is identical to CandidateDigest.
func CandidateDigestWithPools(routes []store.ProvenanceRoute, subs []store.ProvenanceSubscription, pools []store.ProvenancePool) string {
	normalized := store.PublicationProvenance{
		Routes:        append([]store.ProvenanceRoute{}, routes...),
		Subscriptions: append([]store.ProvenanceSubscription{}, subs...),
	}
	for i, r := range normalized.Routes {
		normalized.Routes[i].EligibleCandidates = sortedSet(r.EligibleCandidates)
	}
	for i, s := range normalized.Subscriptions {
		normalized.Subscriptions[i].AllNodes = sortedSet(s.AllNodes)
	}
	sort.Slice(normalized.Routes, func(i, j int) bool { return normalized.Routes[i].Name < normalized.Routes[j].Name })
	sort.Slice(normalized.Subscriptions, func(i, j int) bool {
		a, b := normalized.Subscriptions[i], normalized.Subscriptions[j]
		if a.RegistrationID != b.RegistrationID {
			return a.RegistrationID < b.RegistrationID
		}
		return a.Name < b.Name
	})
	if len(pools) > 0 {
		normalized.Pools = append([]store.ProvenancePool{}, pools...)
		for i, p := range normalized.Pools {
			normalized.Pools[i].EligibleCandidates = sortedSet(p.EligibleCandidates)
		}
		sort.Slice(normalized.Pools, func(i, j int) bool { return normalized.Pools[i].Name < normalized.Pools[j].Name })
	}
	raw, _ := json.Marshal(normalized)
	return store.SHA256Hex(raw)
}

func sortedSet(values []string) []string {
	result := append([]string{}, values...)
	sort.Strings(result)
	if len(result) < 2 {
		return result
	}
	k := 1
	for i := 1; i < len(result); i++ {
		if result[i] != result[i-1] {
			result[k] = result[i]
			k++
		}
	}
	clear(result[k:])
	return result[:k]
}

type OutageTrackState struct {
	NodeAvailabilitySignal
	EpochKey         string
	Open             bool      // Whether an incident is open for this scope.
	FirstFailRoundAt time.Time // Start of the first counted failed round.
	LastFailRoundAt  time.Time // Completion of the most recent counted failed round.
	LastRoundID      int64
}

// ShouldResetPartialStreak reports whether prior failed rounds can still count.
// A startup reset uses missedCadenceGap=true. An early round in the same epoch
// may leave the streak intact, but must respect spacing before advancing it.
func ShouldResetPartialStreak(state OutageTrackState, roundStartedAt, roundCompletedAt time.Time, cfg store.EffectiveHealthOutageConfig, currentEpochKey string, missedCadenceGap bool) bool {
	if state.Open || state.ConsecutiveFailRounds <= 0 {
		return false
	}
	return missedCadenceGap || state.EpochKey != currentEpochKey ||
		state.FirstFailRoundAt.IsZero() || state.LastFailRoundAt.IsZero() ||
		roundStartedAt.Before(state.LastFailRoundAt) ||
		roundCompletedAt.Sub(state.FirstFailRoundAt) > time.Duration(cfg.ConfirmationWindowSec)*time.Second
}

type OutageRoute struct {
	store.ProvenanceRoute
	Status                 string // "available" represents a verified, published route.
	Reason                 string
	IneligibleReason       string
	CurrentCandidateDigest string // Optional membership to compare against the last probe.
}

type OutageSubscription struct {
	store.ProvenanceSubscription
	IneligibleReason       string
	CurrentCandidateDigest string // Optional membership to compare against the last probe.
}

type OutagePool struct {
	store.ProvenancePool
	Status                 string
	Reason                 string
	IneligibleReason       string
	CurrentCandidateDigest string
}

// OutageInventory contains all current routes, pools, and active subscription
// registrations. Subscription node membership comes from verified publication.
type OutageInventory struct {
	Routes        []OutageRoute
	Subscriptions []OutageSubscription
	Pools         []OutagePool
}

type RoundEvaluationInput struct {
	OutageInventory
	Config                store.EffectiveHealthOutageConfig
	PreviousRoutes        map[string]OutageTrackState
	PreviousSubscriptions map[string]OutageTrackState // Keyed by registration ID.
	PreviousPools         map[string]OutageTrackState
	RoundID               int64
	TriggerKind           string
	StartedAt             time.Time
	CompletedAt           time.Time
	EpochKey              string // Captured at round admission.
	CurrentEpochKey       string // Authoritative at settlement.
	MissedCadenceGap      bool
	ExecutionStatus       string
	DirectCheckOutcome    string
	Outcome               string
	QualifyingTargets     []string
	Probes                map[string]map[string]ProbeOutcome // Candidate → verified target URL → result.
}

type OutageTransitionKind string

const (
	OpenSubscriptionOutage      OutageTransitionKind = "open_subscription_outage"
	ResolveSubscriptionOutage   OutageTransitionKind = "resolve_subscription_outage"
	SupersedeSubscriptionOutage OutageTransitionKind = "supersede_subscription_outage"
	OpenRouteOutage             OutageTransitionKind = "open_route_outage"
	ResolveRouteOutage          OutageTransitionKind = "resolve_route_outage"
	SupersedeRouteOutage        OutageTransitionKind = "supersede_route_outage"
	OpenPoolOutage              OutageTransitionKind = "open_pool_outage"
	ResolvePoolOutage           OutageTransitionKind = "resolve_pool_outage"
	SupersedePoolOutage         OutageTransitionKind = "supersede_pool_outage"
)

type OutageTransition struct {
	Kind                      OutageTransitionKind
	ScopeName                 string // Route name, pool name, or subscription registration ID.
	Reason                    string
	ExplainingRegistrationIDs []string
}

type RoundEvaluationOutput struct {
	Qualified         bool
	Routes            map[string]OutageTrackState
	Subscriptions     map[string]OutageTrackState // Keyed by registration ID.
	Pools             map[string]OutageTrackState
	RouteExplanations map[string][]string // Route → explaining registration IDs.
	PoolExplanations  map[string][]string // Pool → explaining registration IDs.
	Transitions       []OutageTransition
}

// ReconcileOutageInventory handles lifecycle supersession on settled inventory
// changes, including when the core has stopped and a probe round cannot run.
func ReconcileOutageInventory(inventory OutageInventory, previousRoutes, previousSubscriptions map[string]OutageTrackState) RoundEvaluationOutput {
	return ReconcileOutageInventoryWithPools(inventory, previousRoutes, previousSubscriptions, nil)
}

// ReconcileOutageInventoryWithPools extends ReconcileOutageInventory with pool scopes.
func ReconcileOutageInventoryWithPools(inventory OutageInventory, previousRoutes, previousSubscriptions, previousPools map[string]OutageTrackState) RoundEvaluationOutput {
	out := RoundEvaluationOutput{
		Routes:            make(map[string]OutageTrackState, len(inventory.Routes)),
		Subscriptions:     make(map[string]OutageTrackState, len(inventory.Subscriptions)),
		Pools:             make(map[string]OutageTrackState, len(inventory.Pools)),
		RouteExplanations: make(map[string][]string),
		PoolExplanations:  make(map[string][]string),
	}
	backedCandidates := make(map[string]bool)
	for _, r := range inventory.Routes {
		if r.ineligibleReason() == "" {
			for _, node := range r.EligibleCandidates {
				backedCandidates[node] = true
			}
		}
	}
	for _, p := range inventory.Pools {
		if p.ineligibleReason() == "" {
			for _, node := range p.EligibleCandidates {
				backedCandidates[node] = true
			}
		}
	}
	for _, s := range inventory.Subscriptions {
		id := s.RegistrationID
		if id == "" {
			continue
		}
		state := previousSubscriptions[id]
		reason := s.IneligibleReason
		if reason == "" {
			hasBacked := false
			for _, node := range s.AllNodes {
				if backedCandidates[node] {
					hasBacked = true
					break
				}
			}
			if !hasBacked {
				// Supersession requires explicit lifecycle evidence from the inventory.
				reason = "no_tested_candidates"
			}
		}
		out.Subscriptions[id] = out.reconcileScope(state, id, reason, s.CurrentCandidateDigest, SupersedeSubscriptionOutage)
	}
	for _, r := range inventory.Routes {
		state := previousRoutes[r.Name]
		out.Routes[r.Name] = out.reconcileScope(state, r.Name, r.ineligibleReason(), r.CurrentCandidateDigest, SupersedeRouteOutage)
	}
	for _, p := range inventory.Pools {
		state := previousPools[p.Name]
		out.Pools[p.Name] = out.reconcileScope(state, p.Name, p.ineligibleReason(), p.CurrentCandidateDigest, SupersedePoolOutage)
	}
	out.supersedeMissing(previousSubscriptions, out.Subscriptions, SupersedeSubscriptionOutage, "retired")
	out.supersedeMissing(previousRoutes, out.Routes, SupersedeRouteOutage, "removed")
	out.supersedeMissing(previousPools, out.Pools, SupersedePoolOutage, "removed")
	return out
}

func (p OutagePool) ineligibleReason() string {
	if p.IneligibleReason != "" {
		return p.IneligibleReason
	}
	reason := poolIneligibleReason(p.Status, p.Reason, p.EmptyRejected)
	switch {
	case reason != "":
		return reason
	case len(p.EligibleCandidates) == 0:
		return "no_eligible_candidates"
	default:
		return ""
	}
}

func (r OutageRoute) ineligibleReason() string {
	if r.IneligibleReason != "" {
		return r.IneligibleReason
	}
	reason := routeIneligibleReason(r.Type, r.Status, r.Reason, r.EmptyRejected)
	switch {
	case reason != "":
		return reason
	case r.Type != "pinned" && r.Type != "rule-routed":
		return "unsupported_route_type"
	case len(r.EligibleCandidates) == 0:
		return "no_eligible_candidates"
	default:
		return ""
	}
}

func (out *RoundEvaluationOutput) reconcileScope(state OutageTrackState, scope, reason, currentDigest string, kind OutageTransitionKind) OutageTrackState {
	if reason == "" {
		priorDigest := state.CandidateDigest
		if state.State == "unknown" && state.Reason == "skipped_capacity" {
			// A skipped round is tied to inventory, even before the first probe.
			priorDigest = state.CurrentCandidateDigest
			if priorDigest == "" {
				priorDigest = state.CandidateDigest
			}
			if priorDigest == "" {
				priorDigest = currentDigest
			}
		}
		state.CurrentCandidateDigest = currentDigest
		if candidateEvidenceChanged(priorDigest, currentDigest) {
			state.clearStreak()
			state.State, state.Reason = "unknown", "no_probe_evidence"
		}
		return state
	}
	supersede := false
	switch reason {
	case "unpublished", "empty_rejected", "core_stopped", "removed":
		supersede = true
	case "external_route", "isolated", "no_eligible_candidates", "private_tailscale_outbound":
		supersede = kind == SupersedeRouteOutage || kind == SupersedePoolOutage
	}
	if state.Open && supersede {
		out.Transitions = append(out.Transitions, OutageTransition{Kind: kind, ScopeName: scope, Reason: reason})
		state.Open = false
	}
	state.resetPartial()
	state.State, state.Reason = "ineligible", reason
	return state
}

func (out *RoundEvaluationOutput) supersedeMissing(previous, current map[string]OutageTrackState, kind OutageTransitionKind, reason string) {
	scopes := make([]string, 0, len(previous))
	for scope := range previous {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		if _, exists := current[scope]; !exists && previous[scope].Open {
			out.Transitions = append(out.Transitions, OutageTransition{Kind: kind, ScopeName: scope, Reason: reason})
		}
	}
}

// EvaluateOutageRound returns the entire joint verdict for one atomic commit.
// Diagnostic or incomplete rounds only clear partial confirmation streaks.
func EvaluateOutageRound(in RoundEvaluationInput) RoundEvaluationOutput {
	reachable, reason := in.candidateResults()
	if reason != "" {
		return RoundEvaluationOutput{
			Routes:        resetPartialStreaks(in.PreviousRoutes, in.Config.MinConsecutiveRounds, reason),
			Subscriptions: resetPartialStreaks(in.PreviousSubscriptions, in.Config.MinConsecutiveRounds, reason),
			Pools:         resetPartialStreaks(in.PreviousPools, in.Config.MinConsecutiveRounds, reason),
		}
	}

	out := ReconcileOutageInventoryWithPools(in.OutageInventory, in.PreviousRoutes, in.PreviousSubscriptions, in.PreviousPools)
	out.Qualified = len(reachable) > 0
	owners := make(map[string]string)
	for _, s := range in.Subscriptions {
		id := s.RegistrationID
		for _, node := range s.AllNodes {
			if owner, exists := owners[node]; exists && owner != id {
				owners[node] = "" // Ambiguous ownership cannot explain a route outage.
			} else {
				owners[node] = id
			}
		}
		if id == "" || s.IneligibleReason != "" {
			continue
		}
		state := out.Subscriptions[id]
		tested, fullyCovered, passed := candidateEvidence(s.AllNodes, reachable)
		if tested {
			state.LastRoundID = in.RoundID
			state.LastProbeAt = &in.CompletedAt
			state.CandidateDigest = s.CurrentCandidateDigest
		}
		switch {
		case passed && (state.Open || fullyCovered):
			out.markHealthy(&state, id, ResolveSubscriptionOutage)
		case !tested:
			state = out.reconcileScope(state, id, "no_tested_candidates", s.CurrentCandidateDigest, SupersedeSubscriptionOutage)
		case !fullyCovered:
			state.resetPartial()
			state.State, state.Reason = "indeterminate", "partial_coverage"
		default:
			out.markFailed(&state, in, id, OpenSubscriptionOutage)
		}
		out.Subscriptions[id] = state
	}
	if !out.Qualified {
		out.Routes = resetPartialStreaks(out.Routes, in.Config.MinConsecutiveRounds, "no_tested_candidates")
		out.Pools = resetPartialStreaks(out.Pools, in.Config.MinConsecutiveRounds, "no_tested_candidates")
		return out
	}
	for _, r := range in.Routes {
		if r.ineligibleReason() != "" {
			continue
		}
		state := out.Routes[r.Name]
		state.LastProbeAt = &in.CompletedAt
		state.CandidateDigest = r.CurrentCandidateDigest
		state.LastRoundID = in.RoundID
		_, _, passed := candidateEvidence(r.EligibleCandidates, reachable)
		if passed {
			out.markHealthy(&state, r.Name, ResolveRouteOutage)
		} else if ids := explainingSubscriptions(r.EligibleCandidates, owners, out.Subscriptions); len(ids) != 0 {
			out.RouteExplanations[r.Name] = ids
			if state.Open {
				out.Transitions = append(out.Transitions, OutageTransition{
					Kind: SupersedeRouteOutage, ScopeName: r.Name, Reason: "subscription_outage",
					ExplainingRegistrationIDs: ids,
				})
				state.Open = false
			}
			state.clearStreak()
			state.State, state.Reason = "outage", "subscription_outage"
		} else {
			out.markFailed(&state, in, r.Name, OpenRouteOutage)
		}
		out.Routes[r.Name] = state
	}
	for _, p := range in.Pools {
		if p.ineligibleReason() != "" {
			continue
		}
		state := out.Pools[p.Name]
		state.LastProbeAt = &in.CompletedAt
		state.CandidateDigest = p.CurrentCandidateDigest
		state.LastRoundID = in.RoundID
		_, _, passed := candidateEvidence(p.EligibleCandidates, reachable)
		if passed {
			out.markHealthy(&state, p.Name, ResolvePoolOutage)
		} else if ids := explainingSubscriptions(p.EligibleCandidates, owners, out.Subscriptions); len(ids) != 0 {
			out.PoolExplanations[p.Name] = ids
			if state.Open {
				out.Transitions = append(out.Transitions, OutageTransition{
					Kind: SupersedePoolOutage, ScopeName: p.Name, Reason: "subscription_outage",
					ExplainingRegistrationIDs: ids,
				})
				state.Open = false
			}
			state.clearStreak()
			state.State, state.Reason = "outage", "subscription_outage"
		} else {
			out.markFailed(&state, in, p.Name, OpenPoolOutage)
		}
		out.Pools[p.Name] = state
	}
	return out
}

func (in RoundEvaluationInput) candidateResults() (map[string]bool, string) {
	roundDeadline := min(max(4*time.Duration(in.Config.TimeoutMS)*time.Millisecond, 30*time.Second),
		time.Duration(in.Config.ConfirmationWindowSec)*time.Second)
	switch {
	case in.TriggerKind == "startup_reset":
		return nil, "startup_reset"
	case !in.StartedAt.IsZero() && in.CompletedAt.Sub(in.StartedAt) > roundDeadline:
		return nil, "interrupted"
	case in.Outcome != "" && in.Outcome != "completed":
		return nil, in.Outcome
	case in.ExecutionStatus != "" && in.ExecutionStatus != "completed":
		return nil, in.ExecutionStatus
	case in.DirectCheckOutcome == "local_network_loss" || in.DirectCheckOutcome == "insufficient_targets":
		return nil, in.DirectCheckOutcome
	case in.EpochKey != "" && in.EpochKey != in.CurrentEpochKey:
		return nil, "epoch_changed"
	case in.ExecutionStatus != "completed", in.DirectCheckOutcome != "ok", in.Outcome != "completed",
		in.EpochKey == "", in.StartedAt.IsZero(), in.CompletedAt.Before(in.StartedAt):
		return nil, "interrupted"
	}
	if _, err := store.ValidateOutageTargets(in.QualifyingTargets, in.Config.AllowLoopbackTargets, true); err != nil {
		return nil, "insufficient_targets"
	}
	if len(in.Probes) == 0 {
		return nil, ""
	}
	reachable := make(map[string]bool)
	evaluateNode := func(node string) bool {
		if _, seen := reachable[node]; seen {
			return true
		}
		passed := false
		for _, target := range in.QualifyingTargets {
			switch in.Probes[node][target] {
			case CandidateReachable:
				passed = true
			case CandidateTargetFailed:
			default: // Missing result or controller failure invalidates the round.
				return false
			}
		}
		reachable[node] = passed
		return true
	}
	for _, r := range in.Routes {
		if r.ineligibleReason() != "" {
			continue
		}
		for _, node := range r.EligibleCandidates {
			if !evaluateNode(node) {
				return nil, "interrupted"
			}
		}
	}
	for _, p := range in.Pools {
		if p.ineligibleReason() != "" {
			continue
		}
		for _, node := range p.EligibleCandidates {
			if !evaluateNode(node) {
				return nil, "interrupted"
			}
		}
	}
	return reachable, ""
}

func candidateEvidence(nodes []string, reachable map[string]bool) (tested, fullyCovered, passed bool) {
	fullyCovered = len(nodes) > 0
	for _, node := range nodes {
		ok, present := reachable[node]
		tested = tested || present
		fullyCovered = fullyCovered && present
		passed = passed || ok
	}
	return
}

func explainingSubscriptions(nodes []string, owners map[string]string, states map[string]OutageTrackState) []string {
	ids := make(map[string]struct{})
	for _, node := range nodes {
		id := owners[node]
		if id == "" || !states[id].Open {
			return nil
		}
		ids[id] = struct{}{}
	}
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (out *RoundEvaluationOutput) markHealthy(state *OutageTrackState, scope string, kind OutageTransitionKind) {
	if state.Open {
		out.Transitions = append(out.Transitions, OutageTransition{Kind: kind, ScopeName: scope, Reason: "candidate_reachable"})
		state.Open = false
	}
	state.clearStreak()
	state.State, state.Reason = "healthy", "ok"
}

func (out *RoundEvaluationOutput) markFailed(state *OutageTrackState, in RoundEvaluationInput, scope string, kind OutageTransitionKind) {
	state.Reason = "all_candidates_failed"
	if state.Open {
		state.State = "outage"
		return
	}
	if ShouldResetPartialStreak(*state, in.StartedAt, in.CompletedAt, in.Config, in.EpochKey, in.MissedCadenceGap) {
		state.clearStreak()
	}
	if state.ConsecutiveFailRounds == 0 {
		state.FirstFailRoundAt = in.StartedAt
	}
	if state.ConsecutiveFailRounds == 0 || in.StartedAt.Sub(state.LastFailRoundAt) >= time.Duration(in.Config.ReprobeIntervalSec)*time.Second {
		state.ConsecutiveFailRounds++
		state.LastFailRoundAt = in.CompletedAt
		state.EpochKey = in.EpochKey
	}
	state.State = "degraded"
	if state.ConsecutiveFailRounds >= in.Config.MinConsecutiveRounds {
		state.State, state.Open = "outage", true
		out.Transitions = append(out.Transitions, OutageTransition{Kind: kind, ScopeName: scope, Reason: state.Reason})
	}
}

func (s *OutageTrackState) clearStreak() {
	s.ConsecutiveFailRounds = 0
	s.FirstFailRoundAt = time.Time{}
	s.LastFailRoundAt = time.Time{}
	s.EpochKey = ""
}

func (s *OutageTrackState) resetPartial() {
	if !s.Open {
		s.clearStreak()
	}
}

func resetPartialStreaks(previous map[string]OutageTrackState, minRounds int, reason string) map[string]OutageTrackState {
	out := make(map[string]OutageTrackState, len(previous))
	for key, state := range previous {
		capacitySkip := reason == "skipped_capacity" && state.State != "ineligible"
		partial := state.ConsecutiveFailRounds > 0 && state.ConsecutiveFailRounds < minRounds
		if !state.Open && (capacitySkip || partial) {
			state.State, state.Reason = "unknown", reason
		}
		state.resetPartial()
		out[key] = state
	}
	return out
}
