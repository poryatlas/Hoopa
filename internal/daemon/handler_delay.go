package daemon

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	maxDelayRequests = 16
	maxDelayNodes    = 1024
	maxDelayWorkers  = 32
	maxDelayDeadline = 300 * time.Second
)

func snapshotRouteIndex(routes []store.SnapshotRoute, name string) int {
	for i, r := range routes {
		if r.Name == name {
			return i
		}
	}
	return -1
}

func snapshotPoolIndex(pools []store.SnapshotPool, name string) int {
	for i, p := range pools {
		if p.Name == name {
			return i
		}
	}
	return -1
}

func hasRouteName(routes []route.Route, name string) bool {
	for _, r := range routes {
		if r.Name == name {
			return true
		}
	}
	return false
}

func hasPoolName(pools []route.Pool, name string) bool {
	for _, p := range pools {
		if p.Name == name {
			return true
		}
	}
	return false
}

type delayRequest struct {
	Nodes       []string `json:"nodes"`
	Generation  *uint64  `json:"generation"`
	SnapshotID  *string  `json:"snapshot_id"`
	URL         *string  `json:"url"`
	TimeoutMS   *int     `json:"timeout_ms"`
	Concurrency *int     `json:"concurrency"`
}

type delayNodeResult struct {
	Node      string `json:"node"`
	DelayMS   *int   `json:"delay_ms"`
	Reachable bool   `json:"reachable"`
	Error     string `json:"error"`
}

type delayResult struct {
	Route      string            `json:"route"`
	Generation uint64            `json:"generation"`
	SnapshotID string            `json:"snapshot_id"`
	URL        string            `json:"url"`
	TimeoutMS  int               `json:"timeout_ms"`
	Canceled   bool              `json:"canceled"`
	Results    []delayNodeResult `json:"results"`
}

type delayPlan struct {
	request          delayRequest
	name, snapshotID string
	isPool           bool
	generation       uint64
	epoch            uint64
	dirtySeq         uint64
	coreID           route.CoreIdentity
	groupName        string
	nodes            []string
	probe            store.ProbeConfig
	client           *core.ProbeClient
}

func (s *Server) handleDelay(w http.ResponseWriter, r *http.Request) {
	s.shutdown.mu.Lock()
	if s.shutdown.draining {
		s.shutdown.mu.Unlock()
		writeError(w, daemonStopping())
		return
	}
	if s.shutdown.delayRequests >= maxDelayRequests {
		s.shutdown.mu.Unlock()
		writeError(w, store.ControlError("too_many_requests", "Too many concurrent delay requests", nil))
		return
	}
	s.shutdown.delayRequests++
	s.shutdown.mu.Unlock()
	defer func() {
		s.shutdown.mu.Lock()
		s.shutdown.delayRequests--
		s.shutdown.mu.Unlock()
	}()

	data, err := s.delay(r)
	reply := prepareResponse(data, err)
	if reply.status == 499 {
		log.Print("POST /v1/groups/{route}/delay 499 request_canceled")
	}
	reply.write(w)
}

func (s *Server) delay(r *http.Request) (delayResult, error) {
	admittedAt := time.Now()
	name := r.PathValue("route")
	s.probeBudgetMu.Lock()
	plan := delayPlan{
		name: name, snapshotID: s.budgetSnapshotID, generation: s.budgetGen,
		epoch: s.budgetEpoch, dirtySeq: s.budgetDirtySeq, coreID: s.currentBudgetCoreID,
	}
	active, published := s.budgetRoutes[name]
	dirty := s.budgetDirty
	s.probeBudgetMu.Unlock()
	if dirty || plan.epoch%2 != 0 {
		return delayResult{}, routeUnavailable(name, "apply_in_progress")
	}
	if err := readRequest(r, &plan.request); err != nil {
		if r.Context().Err() != nil {
			return delayResult{}, r.Context().Err()
		}
		return delayResult{}, err
	}
	if err := plan.request.validate(); err != nil {
		return delayResult{}, err
	}
	limit := maxDelayDeadline
	if s.opts.DelayRequestDeadline > 0 {
		limit = min(limit, s.opts.DelayRequestDeadline)
	}
	preflightLimit := s.delayPreflightLimit(&plan, published, limit)
	admission, cancelAdmission := context.WithDeadline(r.Context(), admittedAt.Add(preflightLimit))
	defer cancelAdmission()
	preflight, stop := s.shutdown.preflight(admission)
	err := s.prepareDelay(preflight, &plan, active, published)
	if ctxErr := preflight.Err(); ctxErr != nil {
		err = ctxErr
	}
	stop()
	if err != nil {
		s.probeBudgetMu.Lock()
		dirty := s.budgetDirty || s.budgetDirtySeq != plan.dirtySeq
		s.probeBudgetMu.Unlock()
		switch {
		case dirty:
			return delayResult{}, routeUnavailable(name, "apply_in_progress")
		case admission.Err() != nil:
			return delayResult{}, admission.Err()
		case s.shutdown.probeDispatchCtx.Err() != nil:
			return delayResult{}, daemonStopping()
		default:
			return delayResult{}, err
		}
	}
	workers := plan.probe.Concurrency
	waves := (len(plan.nodes) + workers - 1) / workers
	total := min(limit, time.Duration(waves*plan.probe.TimeoutMS)*time.Millisecond+10*time.Second)
	if s.opts.DelayRequestDeadline > 0 {
		total = limit
	}
	ctx, cancel := context.WithDeadline(r.Context(), admittedAt.Add(total))
	defer cancel()
	return s.runDelay(ctx, &plan)
}

func invalidDelay(message string) error {
	return store.ControlError("invalid_request", message, nil)
}

func (r delayRequest) validate() error {
	if r.TimeoutMS != nil && (*r.TimeoutMS < 500 || *r.TimeoutMS > 30000) {
		return invalidDelay("timeout_ms must be between 500 and 30000")
	}
	if r.Concurrency != nil && (*r.Concurrency < 1 || *r.Concurrency > maxDelayWorkers) {
		return invalidDelay("concurrency must be between 1 and 32")
	}
	if r.URL != nil && store.ValidateProbeURL(*r.URL) != nil {
		return invalidDelay("Probe URL must be an HTTP or HTTPS URL without userinfo")
	}
	return nil
}

func (s *Server) prepareDelay(ctx context.Context, plan *delayPlan, active store.ActiveRouteState, published bool) error {
	inputs, err := loadStatusInputs(ctx, s.paths, s.effectiveListen(), false)
	if err != nil {
		return err
	}
	var bundle store.SnapshotBundle
	var bundleErr error
	if plan.snapshotID != "" {
		bundle, bundleErr = s.managedBundle(plan.snapshotID)
	}
	var groupName string
	var probeDefault, probeAllowed []string
	if published {
		if plan.coreID.PID == 0 {
			return coreStopped()
		}
		if active.Status != "available" {
			return routeUnavailable(plan.name, active.Reason)
		}
		if bundleErr != nil {
			return routeUnavailable(plan.name, "snapshot_corrupt")
		}
		index := snapshotRouteIndex(bundle.Manifest.Routes, plan.name)
		if index < 0 {
			return routeUnavailable(plan.name, "unpublished")
		}
		r := bundle.Manifest.Routes[index]
		if r.GroupName == "" {
			return invalidDelay("Route has no direct selector; probe an outbound pool instead")
		}
		if r.BreakerTripped {
			return routeUnavailable(plan.name, "breaker_tripped")
		}
		if r.EmptyRejected || len(r.Candidates) == 0 {
			return routeUnavailable(plan.name, "empty_rejected")
		}
		groupName = r.GroupName
		probeDefault = r.Candidates
		probeAllowed = r.Candidates
	} else {
		pIdx := -1
		if plan.snapshotID != "" && bundleErr == nil {
			pIdx = snapshotPoolIndex(bundle.Manifest.Pools, plan.name)
		}
		if pIdx < 0 {
			if hasRouteName(inputs.routes, plan.name) || hasPoolName(inputs.pools, plan.name) {
				return routeUnavailable(plan.name, "unpublished")
			}
			return store.ControlError("route_not_found", "Route does not exist", map[string]any{"route": store.Redact(plan.name)})
		}
		if plan.coreID.PID == 0 {
			return coreStopped()
		}
		if active := s.publishedRuntime.Load(); active != nil && active.CoreHealth != "" && active.CoreHealth != "healthy" {
			return routeUnavailable(plan.name, active.CoreHealth)
		}
		p := bundle.Manifest.Pools[pIdx]
		if p.BreakerTripped {
			return routeUnavailable(plan.name, "breaker_tripped")
		}
		if p.EmptyRejected || len(p.Members) == 0 {
			return routeUnavailable(plan.name, "empty_rejected")
		}
		plan.isPool = true
		groupName = p.GroupName
		probeDefault = p.Members
		probeAllowed = append(cloneStrings(p.Members), p.Candidates...)
	}
	runtime, err := core.ReadRuntime(s.state)
	if err != nil {
		return err
	}
	if runtime == nil || runtime.CoreIdentity != plan.coreID {
		return delayConflict()
	}
	alive, err := platform.TaintAlive(plan.coreID)
	if err != nil {
		return err
	}
	if !alive {
		s.probeBudgetMu.Lock()
		if !s.budgetSealed && s.currentBudgetCoreID == plan.coreID {
			err = s.resetProbeBudgetLocked()
		}
		s.probeBudgetMu.Unlock()
		if err != nil {
			return err
		}
		return coreStopped()
	}
	plan.groupName = groupName
	if err := s.checkProbeTaint(plan); err != nil {
		return err
	}
	if plan.request.stale(plan.generation, plan.snapshotID) {
		return delayConflict()
	}
	reqNodes := plan.request.Nodes
	if len(reqNodes) == 0 {
		reqNodes = probeDefault
	}
	plan.nodes, err = effectiveProbeNodes(reqNodes, probeAllowed)
	if err != nil {
		return err
	}
	plan.probe = inputs.config.Probe
	if plan.request.URL != nil {
		plan.probe.URL = *plan.request.URL
	}
	if plan.request.TimeoutMS != nil {
		plan.probe.TimeoutMS = *plan.request.TimeoutMS
	}
	if plan.request.Concurrency != nil {
		plan.probe.Concurrency = *plan.request.Concurrency
	}
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return err
	}
	plan.client, err = core.NewProbeClient(*runtime, secret, core.ClientOptions{
		VerifyPeer: s.opts.PeerVerify, ConnWrapHook: s.opts.ConnWrapHook,
	})
	return err
}

func effectiveProbeNodes(requested, candidates []string) ([]string, error) {
	allowed := make(map[string]bool, len(candidates))
	for _, node := range candidates {
		allowed[node] = true
	}
	if len(requested) == 0 {
		requested = candidates
	}
	nodes := make([]string, 0, min(len(requested), maxDelayNodes))
	for _, node := range requested {
		if available, known := allowed[node]; !known {
			return nil, invalidDelay("Node is not a candidate for this route")
		} else if available {
			allowed[node] = false
			nodes = append(nodes, node)
			if len(nodes) > maxDelayNodes {
				return nil, invalidDelay("Delay requests are limited to 1024 distinct nodes")
			}
		}
	}
	return nodes, nil
}

func (r delayRequest) stale(generation uint64, snapshotID string) bool {
	return (r.Generation != nil && *r.Generation != generation) ||
		(r.SnapshotID != nil && *r.SnapshotID != snapshotID)
}

func delayConflict() error {
	return store.ControlError("generation_conflict", "The requested snapshot or generation changed", nil)
}

func coreStopped() error {
	return store.ControlError("core_stopped", "The managed core is stopped", nil)
}

func (s *Server) checkProbeTaint(plan *delayPlan) error {
	taint, err := route.ReadSelectorTaint(s.state)
	if err != nil {
		return err
	}
	if taint != nil && taint.CoreIdentity == plan.coreID && containsString(taint.TaintedGroups, plan.groupName) {
		return routeUnavailable(plan.name, "selector_write_unconfirmed")
	}
	return nil
}

func (s *Server) delayPreflightLimit(plan *delayPlan, published bool, ceiling time.Duration) time.Duration {
	if s.opts.DelayRequestDeadline > 0 {
		return ceiling
	}
	nodeCount := 0
	if len(plan.request.Nodes) > 0 {
		seen := make(map[string]struct{}, min(len(plan.request.Nodes), maxDelayNodes+1))
		for _, node := range plan.request.Nodes {
			seen[node] = struct{}{}
			if len(seen) > maxDelayNodes {
				break
			}
		}
		nodeCount = len(seen)
	} else if plan.snapshotID != "" {
		if bundle, err := s.managedBundle(plan.snapshotID); err == nil {
			if idx := snapshotRouteIndex(bundle.Manifest.Routes, plan.name); idx >= 0 {
				nodeCount = len(bundle.Manifest.Routes[idx].Candidates)
			} else if pIdx := snapshotPoolIndex(bundle.Manifest.Pools, plan.name); pIdx >= 0 {
				nodeCount = len(bundle.Manifest.Pools[pIdx].Members)
			}
		}
	}
	if nodeCount <= 0 || nodeCount > maxDelayNodes {
		return ceiling
	}
	upperTimeoutMS := 30000
	if plan.request.TimeoutMS != nil {
		upperTimeoutMS = *plan.request.TimeoutMS
	}
	upperWaves := nodeCount
	if nodeCount == 1 {
		upperWaves = 1
	} else if plan.request.Concurrency != nil {
		upperWaves = (nodeCount + *plan.request.Concurrency - 1) / *plan.request.Concurrency
	}
	return min(ceiling, time.Duration(upperWaves*upperTimeoutMS)*time.Millisecond+10*time.Second)
}

type delayProgress struct {
	// Protected by probeBudgetMu until all results arrive or the handler exits.
	pending int
	done    bool
	results []delayNodeResult
}

func (s *Server) runDelay(ctx context.Context, plan *delayPlan) (delayResult, error) {
	stopReq := context.AfterFunc(ctx, s.wakeProbeWaiters)
	defer stopReq()
	stopDrain := context.AfterFunc(s.shutdown.probeDispatchCtx, s.wakeProbeWaiters)
	defer stopDrain()

	progress := &delayProgress{results: make([]delayNodeResult, len(plan.nodes))}
	s.probeBudgetMu.Lock()
	waiting := false
	leaveWait := func() {
		if waiting {
			waiting = false
			s.interactiveWaiters--
			s.probeBudgetCond.Broadcast()
		}
	}
	defer func() {
		progress.done = true
		leaveWait()
		s.probeBudgetMu.Unlock()
	}()
	for next := 0; ; {
		if err := s.checkDelayLocked(ctx, plan); err != nil {
			return delayResult{}, err
		}
		if s.budgetEpoch%2 != 0 || progress.pending != 0 {
			s.probeBudgetCond.Wait()
			continue
		}
		if err := s.checkProbeTaint(plan); err != nil {
			return delayResult{}, err
		}
		if next == len(plan.nodes) {
			return delayResult{
				Route: plan.name, Generation: plan.generation, SnapshotID: plan.snapshotID,
				URL: store.Redact(store.RedactURL(plan.probe.URL)), TimeoutMS: plan.probe.TimeoutMS, Results: progress.results,
			}, nil
		}
		window := s.probeWindowLocked(plan.coreID)
		capacity := maxProbeSlots - window.OrphanedSlots
		if capacity <= 0 {
			return delayResult{}, store.ControlError("too_many_requests", "All upstream probe slots are reserved", map[string]any{
				"orphaned_probe_slots": maxProbeSlots, "hint": "run hoopa core restart to reset probe capacity",
			})
		}
		batch := min(len(plan.nodes)-next, plan.probe.Concurrency, capacity-window.InFlightSlots)
		if batch == 0 {
			if !waiting {
				waiting = true
				s.interactiveWaiters++
			}
			if s.opts.beforeProbeWait != nil {
				s.opts.beforeProbeWait()
			}
			s.probeBudgetCond.Wait()
			continue
		}
		if err := s.reserveProbeSlotsLocked(window, batch); err != nil {
			return delayResult{}, store.ControlError("internal_error", "Could not reserve upstream probe slots", nil)
		}
		// The fsync can overlap cancellation. No worker has been dispatched yet.
		if err := s.checkDelayLocked(ctx, plan); err != nil {
			s.saveProbeWindowLocked(window)
			return delayResult{}, err
		}
		leaveWait()
		progress.pending = batch
		for index := next; index < next+batch; index++ {
			s.delaySampleSeq++
			sampleSeq := s.delaySampleSeq
			go s.dispatchProbe(ctx, plan, progress, index, sampleSeq)
		}
		next += batch
	}
}

func (s *Server) dispatchProbe(handlerCtx context.Context, plan *delayPlan, progress *delayProgress, index int, sampleSeq uint64) {
	beforeFirstWrite := func() error {
		s.probeBudgetMu.Lock()
		defer s.probeBudgetMu.Unlock()
		if progress.done {
			return delayConflict()
		}
		if err := s.checkDelayLocked(handlerCtx, plan); err != nil {
			return err
		}
		// checkDelayLocked defers these checks while an apply is in progress.
		if s.currentBudgetCoreID != plan.coreID || s.budgetSnapshotID != plan.snapshotID {
			return delayConflict()
		}
		return nil
	}
	node := plan.nodes[index]
	outcome, err := plan.client.Delay(s.probeRPCContext, node, plan.probe.URL, plan.probe.TimeoutMS, beforeFirstWrite)
	result := delayNodeResult{Node: node, DelayMS: outcome.DelayMS, Reachable: err == nil}
	if err != nil {
		result.Error = store.Redact(err.Error(), plan.probe.URL)
	}
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if s.budgetSealed || s.currentBudgetCoreID != plan.coreID || s.probeWindow == nil {
		return
	}
	orphaned := 0
	if !outcome.ResponseReceived {
		alive, err := platform.TaintAlive(plan.coreID)
		if err == nil && !alive {
			if err := s.resetProbeBudgetLocked(); err != nil {
				log.Print("Could not remove the exited core's probe window")
			}
			return
		}
		if outcome.WroteAnyByte {
			orphaned = 1
		}
	}
	s.releaseProbeSlotsLocked(1, orphaned)
	// Require exact monotonic generation + snapshot + sequence ordering so a
	// slow response from an earlier A→B→A generation or probe never overwrites newer state.
	if s.budgetGen == plan.generation && s.budgetSnapshotID == plan.snapshotID &&
		(outcome.WroteAnyByte || s.checkDelayLocked(handlerCtx, plan) == nil) {
		if s.lastDelays == nil {
			s.lastDelays = make(map[string]delaySample)
		}
		if prev, exists := s.lastDelays[node]; !exists || sampleSeq >= prev.seq {
			var measured *int
			if result.DelayMS != nil {
				v := *result.DelayMS
				measured = &v
			}
			s.lastDelays[node] = delaySample{delayMS: measured, seq: sampleSeq}
		}
	}
	progress.results[index] = result
	progress.pending--
}
