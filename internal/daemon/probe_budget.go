package daemon

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
)

const (
	probeWindowFile           = "probe-window.json"
	maxProbeBudget            = 64
	maxProbeSlots             = maxProbeBudget
	maxBackgroundProbeCeiling = 32
)

type probeWindow struct {
	route.CoreIdentity
	InFlightSlots int `json:"in_flight_slots"`
	OrphanedSlots int `json:"orphaned_slots"`
}

func (s *Server) checkDelayLocked(ctx context.Context, plan *delayPlan) error {
	if s.budgetDirty || s.budgetDirtySeq != plan.dirtySeq {
		return routeUnavailable(plan.name, "apply_in_progress")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.budgetSealing || s.budgetSealed || s.probeDispatchStopped() {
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
	if !plan.isPool {
		if active := s.budgetRoutes[plan.name]; active.Status != "available" {
			return routeUnavailable(plan.name, active.Reason)
		}
	} else if s.budgetCoreHealth != "" && s.budgetCoreHealth != "healthy" {
		return routeUnavailable(plan.name, s.budgetCoreHealth)
	}
	return nil
}

type delaySample struct {
	delayMS *int
	seq     uint64
}

var (
	// ErrBackgroundProbeCapacity indicates the whole wave could not be reserved.
	ErrBackgroundProbeCapacity = errors.New("background probe capacity unavailable")
	// ErrBackgroundProbeEpochChanged indicates the captured core or epoch is stale.
	ErrBackgroundProbeEpochChanged = errors.New("background probe core epoch changed")
)

type backgroundProbeSlot uint8

const (
	probeSlotReserved backgroundProbeSlot = iota
	probeSlotDispatched
	probeSlotReleased
)

// BackgroundWaveReservation holds a persisted wave of indexed probe slots.
// Use each index for one RPC, call ReleaseSlot after that RPC returns, and
// call Finish when done with the wave. The server's probeBudgetMu protects
// the slot states.
type BackgroundWaveReservation struct {
	server         *Server
	ctx            context.Context
	coreID         route.CoreIdentity
	epoch          uint64
	windowRevision uint64
	slots          []backgroundProbeSlot
	stopCancel     func() bool
	stopDrain      func() bool
}

// ReserveBackgroundProbeWave reserves the entire wave without waiting for
// capacity. Pass the coreMutationEpoch captured at round start to every wave.
// The caller bounds waveSize by the configured probe concurrency and waits
// for the current wave to settle before admitting the next one.
func (s *Server) ReserveBackgroundProbeWave(ctx context.Context, coreID route.CoreIdentity, epoch uint64, waveSize int) (*BackgroundWaveReservation, error) {
	if waveSize < 1 || waveSize > maxBackgroundProbeCeiling {
		return nil, ErrBackgroundProbeCapacity
	}
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.probeDispatchStopped() {
		return nil, daemonStopping()
	}
	if s.budgetSealing || s.budgetSealed || s.budgetDirty || s.interactiveWaiters != 0 {
		return nil, ErrBackgroundProbeCapacity
	}
	if epoch%2 != 0 || epoch != s.budgetEpoch || coreID.PID == 0 || coreID != s.currentBudgetCoreID {
		return nil, ErrBackgroundProbeEpochChanged
	}
	window := s.probeWindowLocked(coreID)
	if window.InFlightSlots+window.OrphanedSlots+waveSize > maxBackgroundProbeCeiling {
		return nil, ErrBackgroundProbeCapacity
	}
	if s.probeWindowDirty {
		// Repair the durable counts before attempting a new reservation. A
		// failed write may have replaced the file without confirming its sync.
		if err := s.persistProbeWindowLocked(window); err != nil {
			return nil, errors.Join(ErrBackgroundProbeCapacity, err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s.probeDispatchStopped() {
			return nil, daemonStopping()
		}
	}
	if err := s.reserveProbeSlotsLocked(window, waveSize); err != nil {
		return nil, errors.Join(ErrBackgroundProbeCapacity, err)
	}
	// Cancellation or drain can race with the disk write without taking the
	// leaf lock. No first-write gate has been given to workers yet.
	if err := ctx.Err(); err != nil {
		s.saveProbeWindowLocked(window)
		return nil, err
	}
	if s.probeDispatchStopped() {
		s.saveProbeWindowLocked(window)
		return nil, daemonStopping()
	}
	wave := &BackgroundWaveReservation{
		server: s, ctx: ctx, coreID: coreID, epoch: epoch, windowRevision: s.probeWindowRevision,
		slots: make([]backgroundProbeSlot, waveSize),
	}
	wave.stopCancel = context.AfterFunc(ctx, wave.Finish)
	if s.shutdown.probeDispatchCtx != nil {
		wave.stopDrain = context.AfterFunc(s.shutdown.probeDispatchCtx, wave.Finish)
	}
	if s.backgroundWaves == nil {
		s.backgroundWaves = make(map[*BackgroundWaveReservation]struct{})
	}
	s.backgroundWaves[wave] = struct{}{}
	return wave, nil
}

// BeforeFirstWrite gates the first socket write and marks the slot dispatched.
// Pass it as the probe client's callback, with the context used for the RPC.
func (w *BackgroundWaveReservation) BeforeFirstWrite(ctx context.Context, slot int) error {
	s := w.server
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.budgetSealing || s.budgetSealed || s.probeDispatchStopped() {
		return daemonStopping()
	}
	if !w.currentLocked() || w.epoch != s.budgetEpoch || s.budgetDirty {
		return ErrBackgroundProbeEpochChanged
	}
	if _, active := s.backgroundWaves[w]; !active || slot < 0 || slot >= len(w.slots) || w.slots[slot] == probeSlotReleased {
		return context.Canceled
	}
	w.slots[slot] = probeSlotDispatched
	return nil
}

// ReleaseSlot settles a probe after the client returns. Set ambiguous when
// the write latch fired and the controller did not return a response.
func (w *BackgroundWaveReservation) ReleaseSlot(slot int, ambiguous bool) {
	s := w.server
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if slot < 0 || slot >= len(w.slots) || w.slots[slot] == probeSlotReleased {
		return
	}
	w.slots[slot] = probeSlotReleased
	if !s.budgetSealed && w.currentLocked() {
		orphaned := 0
		if ambiguous {
			orphaned = 1
		}
		s.releaseProbeSlotsLocked(1, orphaned)
	}
}

// Finish releases any slots that have yet to pass the first-write gate. A
// dispatched slot remains reserved until its worker calls ReleaseSlot.
// Round cancellation and daemon drain also call Finish.
func (w *BackgroundWaveReservation) Finish() {
	s := w.server
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	w.finishLocked()
}

func (w *BackgroundWaveReservation) finishLocked() {
	s := w.server
	if _, active := s.backgroundWaves[w]; !active {
		return
	}
	delete(s.backgroundWaves, w)
	w.stopCancel()
	if w.stopDrain != nil {
		w.stopDrain()
	}
	unwritten := 0
	for slot, state := range w.slots {
		if state == probeSlotReserved {
			w.slots[slot] = probeSlotReleased
			unwritten++
		}
	}
	if unwritten > 0 && !s.budgetSealed && w.currentLocked() {
		s.releaseProbeSlotsLocked(unwritten, 0)
	}
}

func (w *BackgroundWaveReservation) currentLocked() bool {
	s := w.server
	return w.windowRevision == s.probeWindowRevision && w.coreID == s.currentBudgetCoreID &&
		s.probeWindow != nil && w.coreID == s.probeWindow.CoreIdentity
}

func (s *Server) probeDispatchStopped() bool {
	return s.shutdown.probeDispatchCtx != nil && s.shutdown.probeDispatchCtx.Err() != nil
}

func (s *Server) probeWindowLocked(coreID route.CoreIdentity) probeWindow {
	if s.probeWindow != nil && s.probeWindow.CoreIdentity == coreID {
		return *s.probeWindow
	}
	return probeWindow{CoreIdentity: coreID}
}

func (s *Server) guardedProbeCoreLocked() route.CoreIdentity {
	if s.probeWindow != nil {
		return s.probeWindow.CoreIdentity
	}
	return s.currentBudgetCoreID
}

func (s *Server) reserveProbeSlotsLocked(window probeWindow, slots int) error {
	window.InFlightSlots += slots
	if err := s.persistProbeWindowLocked(window); err != nil {
		s.probeBudgetCond.Broadcast()
		return err
	}
	s.probeWindow = &window
	return nil
}

func (s *Server) releaseProbeSlotsLocked(inFlight, orphaned int) {
	window := *s.probeWindow
	window.InFlightSlots -= inFlight
	window.OrphanedSlots += orphaned
	s.saveProbeWindowLocked(window)
}

func (s *Server) persistProbeWindowLocked(window probeWindow) error {
	err := s.writeStateJSON(probeWindowFile, window)
	s.probeWindowDirty = err != nil
	return err
}

func (s *Server) saveProbeWindowLocked(window probeWindow) {
	s.probeWindow = &window
	if err := s.persistProbeWindowLocked(window); err != nil {
		// The durable pre-dispatch count conservatively covers these slots.
		log.Print("Could not persist upstream probe settlement")
	}
	s.probeBudgetCond.Broadcast()
}

func (s *Server) resetProbeBudgetLocked() error {
	s.setProbeCoreLocked(route.CoreIdentity{})
	s.probeWindow = nil
	s.probeWindowRevision++
	err := removeFile(s.state, probeWindowFile)
	s.probeWindowDirty = err != nil
	s.probeBudgetCond.Broadcast()
	return err
}

func (s *Server) setProbeCore(id route.CoreIdentity) {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	s.setProbeCoreLocked(id)
}

func (s *Server) setProbeCoreLocked(id route.CoreIdentity) {
	if s.currentBudgetCoreID != id {
		s.lastDelays = nil
		s.currentBudgetCoreID = id
	}
	s.probeBudgetCond.Broadcast()
}

func (s *Server) foldProbeWindow(coreID route.CoreIdentity) error {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	defer s.probeBudgetCond.Broadcast()
	s.probeWindow = nil
	s.probeWindowRevision++
	var window probeWindow
	err := s.state.ReadJSON(probeWindowFile, &window)
	if errors.Is(err, fs.ErrNotExist) {
		s.probeWindowDirty = false
		s.setProbeCoreLocked(coreID)
		return nil
	}
	s.probeWindowDirty = true
	if err != nil {
		return err
	}
	if window.BootID == "" || window.PID <= 0 || window.Starttime == 0 ||
		window.InFlightSlots < 0 || window.OrphanedSlots < 0 {
		return errors.New("invalid probe budget window")
	}
	alive, err := platform.TaintAlive(window.CoreIdentity)
	if err != nil {
		return err
	}
	if !alive {
		s.setProbeCoreLocked(coreID)
		err := removeFile(s.state, probeWindowFile)
		s.probeWindowDirty = err != nil
		return err
	}
	window.OrphanedSlots = min(maxProbeBudget, min(maxProbeBudget, window.OrphanedSlots)+min(maxProbeBudget, window.InFlightSlots))
	window.InFlightSlots = 0
	if err := s.persistProbeWindowLocked(window); err != nil {
		return err
	}
	s.probeWindow = &window
	if coreID != window.CoreIdentity {
		// Keep the live window even when core.json is missing or disagrees.
		coreID = route.CoreIdentity{}
	}
	s.setProbeCoreLocked(coreID)
	return nil
}

func (s *Server) fillNodeDelays(coreID route.CoreIdentity, snapshotID string, generation uint64, nodes []nodeView) {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if coreID != s.currentBudgetCoreID || snapshotID != s.budgetSnapshotID ||
		generation != s.budgetGen || s.budgetDirty || s.budgetEpoch%2 != 0 {
		return
	}
	for i := range nodes {
		if sample, measured := s.lastDelays[nodes[i].Name]; measured && sample.delayMS != nil {
			delay := *sample.delayMS
			nodes[i].LastDelayMS = &delay
		}
	}
}

func (s *Server) cachedNodeDelay(coreID route.CoreIdentity, snapshotID string, generation uint64, node string) *int {
	if node == "" {
		return nil
	}
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if coreID != s.currentBudgetCoreID || snapshotID != s.budgetSnapshotID ||
		generation != s.budgetGen || s.budgetDirty || s.budgetEpoch%2 != 0 {
		return nil
	}
	if sample, measured := s.lastDelays[node]; measured && sample.delayMS != nil {
		delay := *sample.delayMS
		return &delay
	}
	return nil
}

func (s *Server) wakeProbeWaiters() {
	s.probeBudgetMu.Lock()
	s.probeBudgetCond.Broadcast()
	s.probeBudgetMu.Unlock()
}

// SealProbeBudget immediately closes admission and gives already dispatched
// probes a bounded window to settle. Remaining in-flight slots are persisted
// for the next daemon to fold into orphans if the same core survives.
func (s *Server) SealProbeBudget() error {
	if s.shutdown.probeDispatchCancel != nil {
		s.shutdown.probeDispatchCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	stop := context.AfterFunc(ctx, s.wakeProbeWaiters)
	defer stop()
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	s.budgetSealing = true
	for wave := range s.backgroundWaves {
		wave.finishLocked()
	}
	s.probeBudgetCond.Broadcast()
	for !s.budgetSealed && s.probeWindow != nil && s.probeWindow.InFlightSlots > 0 && ctx.Err() == nil {
		s.probeBudgetCond.Wait()
	}
	s.budgetSealed = true
	s.probeBudgetCond.Broadcast()
	if s.probeWindow == nil || (s.probeWindow.InFlightSlots == 0 && s.probeWindow.OrphanedSlots == 0) {
		return removeFile(s.state, probeWindowFile)
	}
	return s.persistProbeWindowLocked(*s.probeWindow)
}

func (s *Server) sealProbeBudget() error {
	return s.SealProbeBudget()
}
