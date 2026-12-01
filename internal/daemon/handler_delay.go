package daemon

import (
	"context"
	"log"
	"net/http"
	"slices"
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
	maxProbeSlots    = 64
	maxDelayDeadline = 300 * time.Second
)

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
	if !published {
		if slices.ContainsFunc(inputs.routes, func(r route.Route) bool { return r.Name == plan.name }) {
			return routeUnavailable(plan.name, "unpublished")
		}
		return store.ControlError("route_not_found", "Route does not exist", map[string]any{"route": store.Redact(plan.name)})
	}
	if plan.coreID.PID == 0 {
		return coreStopped()
	}
	if active.Status != "available" {
		return routeUnavailable(plan.name, active.Reason)
	}
	bundle, err := s.managedBundle(plan.snapshotID)
	if err != nil {
		return routeUnavailable(plan.name, "snapshot_corrupt")
	}
	index := slices.IndexFunc(bundle.Manifest.Routes, func(r store.SnapshotRoute) bool { return r.Name == plan.name })
	if index < 0 {
		return routeUnavailable(plan.name, "unpublished")
	}
	r := bundle.Manifest.Routes[index]
	if r.EmptyRejected || len(r.Candidates) == 0 {
		return routeUnavailable(plan.name, "empty_rejected")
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
	plan.groupName = r.GroupName
	if err := s.checkProbeTaint(plan); err != nil {
		return err
	}
	if plan.request.stale(plan.generation, plan.snapshotID) {
		return delayConflict()
	}
	plan.nodes, err = effectiveProbeNodes(plan.request.Nodes, r.Candidates)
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
	if taint != nil && taint.CoreIdentity == plan.coreID && slices.Contains(taint.TaintedGroups, plan.groupName) {
		return routeUnavailable(plan.name, "selector_write_unconfirmed")
	}
	return nil
}

func (s *Server) checkDelayLocked(ctx context.Context, plan *delayPlan) error {
	if s.budgetDirty || s.budgetDirtySeq != plan.dirtySeq {
		return routeUnavailable(plan.name, "apply_in_progress")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.budgetSealed || s.shutdown.probeDispatchCtx.Err() != nil {
		return daemonStopping()
	}
	if s.budgetEpoch%2 != 0 {
		// An in-progress apply can still mark the budget dirty when it
		// settles. Delay generation checks until that outcome is known.
		return nil
	}
	if plan.request.stale(s.budgetGen, s.budgetSnapshotID) ||
		(plan.request.Generation != nil && plan.epoch != s.budgetEpoch) ||
		plan.snapshotID != s.budgetSnapshotID {
		// Keep all waves on the content used to expand the node list.
		return delayConflict()
	}
	if s.currentBudgetCoreID.PID == 0 {
		return coreStopped()
	}
	if s.currentBudgetCoreID != plan.coreID {
		return delayConflict()
	}
	if active := s.budgetRoutes[plan.name]; active.Status != "available" {
		return routeUnavailable(plan.name, active.Reason)
	}
	return nil
}

type delaySample struct {
	delayMS *int
	seq     uint64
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
	} else if published && plan.snapshotID != "" {
		if bundle, err := s.managedBundle(plan.snapshotID); err == nil {
			if idx := slices.IndexFunc(bundle.Manifest.Routes, func(r store.SnapshotRoute) bool { return r.Name == plan.name }); idx >= 0 {
				nodeCount = len(bundle.Manifest.Routes[idx].Candidates)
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
	defer func() {
		progress.done = true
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
		window := probeWindow{CoreIdentity: plan.coreID}
		if s.probeWindow != nil {
			window = *s.probeWindow
		}
		capacity := maxProbeSlots - window.OrphanedSlots
		if capacity <= 0 {
			return delayResult{}, store.ControlError("too_many_requests", "All upstream probe slots are reserved", map[string]any{
				"orphaned_probe_slots": maxProbeSlots, "hint": "run hoopa core restart to reset probe capacity",
			})
		}
		batch := min(len(plan.nodes)-next, plan.probe.Concurrency, capacity-window.InFlightSlots)
		if batch == 0 {
			if s.opts.beforeProbeWait != nil {
				s.opts.beforeProbeWait()
			}
			s.probeBudgetCond.Wait()
			continue
		}
		reserved := window
		reserved.InFlightSlots += batch
		if err := s.writeStateJSON(probeWindowFile, reserved); err != nil {
			return delayResult{}, store.ControlError("internal_error", "Could not reserve upstream probe slots", nil)
		}
		// The fsync can overlap cancellation. No worker has been dispatched yet.
		if err := s.checkDelayLocked(ctx, plan); err != nil {
			s.saveProbeWindowLocked(window)
			return delayResult{}, err
		}
		s.probeWindow = &reserved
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
	if s.budgetSealed || s.currentBudgetCoreID != plan.coreID {
		return
	}
	defer s.probeBudgetCond.Broadcast()
	window := *s.probeWindow
	window.InFlightSlots--
	if !outcome.ResponseReceived {
		alive, err := platform.TaintAlive(plan.coreID)
		if err == nil && !alive {
			if err := s.resetProbeBudgetLocked(); err != nil {
				log.Print("Could not remove the exited core's probe window")
			}
			return
		}
		if outcome.WroteAnyByte {
			window.OrphanedSlots++
		}
	}
	s.saveProbeWindowLocked(window)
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

func (s *Server) saveProbeWindowLocked(window probeWindow) {
	s.probeWindow = &window
	if err := s.writeStateJSON(probeWindowFile, window); err != nil {
		// The durable pre-dispatch count conservatively covers this slot.
		log.Print("Could not persist upstream probe settlement")
	}
}

func (s *Server) resetProbeBudgetLocked() error {
	s.setProbeCoreLocked(route.CoreIdentity{})
	s.probeWindow = nil
	s.probeBudgetCond.Broadcast()
	return removeFile(s.state, probeWindowFile)
}

func (s *Server) setProbeCoreLocked(id route.CoreIdentity) {
	if s.currentBudgetCoreID != id {
		s.lastDelays = nil
		s.currentBudgetCoreID = id
	}
}

func (s *Server) wakeProbeWaiters() {
	s.probeBudgetMu.Lock()
	s.probeBudgetCond.Broadcast()
	s.probeBudgetMu.Unlock()
}

func (s *Server) sealProbeBudget() error {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	stop := context.AfterFunc(ctx, s.wakeProbeWaiters)
	defer stop()
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	for s.probeWindow != nil && s.probeWindow.InFlightSlots > 0 && ctx.Err() == nil {
		s.probeBudgetCond.Wait()
	}
	s.budgetSealed = true
	s.probeBudgetCond.Broadcast()
	if s.probeWindow == nil || (s.probeWindow.InFlightSlots == 0 && s.probeWindow.OrphanedSlots == 0) {
		return removeFile(s.state, probeWindowFile)
	}
	return s.writeStateJSON(probeWindowFile, *s.probeWindow)
}
