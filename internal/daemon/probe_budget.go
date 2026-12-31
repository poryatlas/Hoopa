package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"log"
	"maps"
	"regexp"
	"slices"
	"sync"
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

// reserveCoreL6Slot consumes one slot from the daemon's core probe budget for
// an L6 full-route diagnostic probe against the managed Mihomo core.
func (s *Server) reserveCoreL6Slot(ctx context.Context) (func(), error) {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.budgetSealing || s.budgetSealed || s.probeDispatchStopped() {
		return nil, daemonStopping()
	}
	coreID := s.currentBudgetCoreID
	if coreID.PID == 0 {
		return func() {}, nil
	}
	window := s.probeWindowLocked(coreID)
	if window.InFlightSlots+window.OrphanedSlots+1 > maxProbeBudget {
		return nil, ringBudgetExhausted(time.Second)
	}
	if err := s.reserveProbeSlotsLocked(window, 1); err != nil {
		return nil, err
	}
	rev := s.probeWindowRevision
	var once sync.Once
	return func() {
		once.Do(func() {
			s.probeBudgetMu.Lock()
			defer s.probeBudgetMu.Unlock()
			if !s.budgetSealed && s.probeWindowRevision == rev && s.currentBudgetCoreID == coreID && s.probeWindow != nil && s.probeWindow.CoreIdentity == coreID {
				s.releaseProbeSlotsLocked(1, 0)
			}
		})
	}, nil
}

// ============================================================================
// Ring Active Diagnostic Probe Budget Engine (Control API v6)
// ============================================================================

const (
	RingProbeTriggerExplicit   = "explicit"
	RingProbeTriggerBackground = "background"

	ringMaxConcurrentProbes     = 2
	ringMaxConcurrentPerPeer    = 1
	ringMaxBackgroundConcurrent = 1

	ringExplicitPeerInterval       = 30 * time.Second
	ringExplicitStandaloneInterval = 60 * time.Second
	ringBackgroundPeerInterval     = 120 * time.Second
	ringBackgroundInstanceWindow   = 60 * time.Second
	ringBackgroundInstanceMax      = 6
	ringBackgroundStandaloneInt    = 300 * time.Second
)

// RingProbeStage identifies the active diagnostic stage consuming Ring budget.
type RingProbeStage uint8

const (
	RingProbeStagePing RingProbeStage = 1 << iota
	RingProbeStageTCP
	RingProbeStageL6
	RingProbeStageNetcheck
)

var (
	ErrRingProbeDenied  = errors.New("capability_disabled")
	ErrRingProbeInvalid = errors.New("invalid_request")

	ringDiagnosticRunIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// BudgetError is returned when Ring active diagnostic concurrency or
// replenishment budgets are exhausted.
type BudgetError struct {
	Code         string `json:"code"`
	RetryAfterMS uint64 `json:"retry_after_ms"`
}

func (e *BudgetError) Error() string { return e.Code }

func ringBudgetExhausted(wait time.Duration) *BudgetError {
	ms := (wait + time.Millisecond - 1) / time.Millisecond
	if ms < 1 {
		ms = 1
	}
	return &BudgetError{Code: "budget_exhausted", RetryAfterMS: uint64(ms)}
}

// RingProbeBudgetOptions configures RingProbeBudget.
type RingProbeBudgetOptions struct {
	Now           func() time.Time
	ReserveCoreL6 func(ctx context.Context) (release func(), err error)
}

// RingProbeRequest describes one active Ring diagnostic admission attempt.
type RingProbeRequest struct {
	Trigger             string
	Stage               RingProbeStage
	PeerID              string
	DiagnosticRunID     string
	ExplicitEligible    bool
	ActiveProbesEnabled bool
}

type ringActiveProbe struct {
	trigger         string
	stage           RingProbeStage
	peerID          string
	diagnosticRunID string
	cancel          context.CancelFunc
	done            chan struct{}
}

type ringDiagnosticRun struct {
	peerID     string
	expiresAt  time.Time
	usedStages RingProbeStage
	cancelled  bool
}

// RingProbeLease represents one admitted active Ring diagnostic slot.
// Call Release once the diagnostic finishes or aborts.
type RingProbeLease struct {
	Ctx             context.Context
	DiagnosticRunID string

	budget      *RingProbeBudget
	entry       *ringActiveProbe
	coreRelease func()
	once        sync.Once
}

func (l *RingProbeLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.entry.cancel()
		if l.coreRelease != nil {
			l.coreRelease()
		}
		b := l.budget
		b.mu.Lock()
		delete(b.active, l.entry)
		close(l.entry.done)
		b.mu.Unlock()
	})
}

// RingProbeBudget enforces daemon-side Ring active probe concurrency ceilings,
// reserved explicit slot non-starvation, shared diagnostic_run_id L4+L5+L6
// reservations, and independent explicit vs background replenishment counters.
type RingProbeBudget struct {
	mu            sync.Mutex
	now           func() time.Time
	reserveCoreL6 func(ctx context.Context) (func(), error)

	active          map[*ringActiveProbe]struct{}
	explicitWaiters int

	explicitPeerUntil   map[string]time.Time
	explicitNetcheckEnd time.Time
	runs                map[string]*ringDiagnosticRun

	backgroundPeerUntil   map[string]time.Time
	backgroundNetcheckEnd time.Time
	backgroundWindow      []time.Time
}

func NewRingProbeBudget(opts RingProbeBudgetOptions) *RingProbeBudget {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &RingProbeBudget{
		now:                 opts.Now,
		reserveCoreL6:       opts.ReserveCoreL6,
		active:              make(map[*ringActiveProbe]struct{}),
		explicitPeerUntil:   make(map[string]time.Time),
		runs:                make(map[string]*ringDiagnosticRun),
		backgroundPeerUntil: make(map[string]time.Time),
	}
}

// IssueDiagnosticRunID generates a 32-character lowercase hex run identifier.
func (b *RingProbeBudget) IssueDiagnosticRunID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func validRingProbeStage(s RingProbeStage) bool {
	return s == RingProbeStagePing || s == RingProbeStageTCP || s == RingProbeStageL6 || s == RingProbeStageNetcheck
}

// Acquire admits one active Ring diagnostic probe if authorized and within
// concurrency and replenishment budgets.
func (b *RingProbeBudget) Acquire(ctx context.Context, req RingProbeRequest) (*RingProbeLease, error) {
	if !validRingProbeStage(req.Stage) {
		return nil, ErrRingProbeInvalid
	}
	if req.Trigger != RingProbeTriggerExplicit && req.Trigger != RingProbeTriggerBackground {
		return nil, ErrRingProbeInvalid
	}
	if req.Stage == RingProbeStageNetcheck {
		if req.PeerID != "" || req.DiagnosticRunID != "" {
			return nil, ErrRingProbeInvalid
		}
	} else if req.PeerID == "" {
		return nil, ErrRingProbeInvalid
	}
	if req.DiagnosticRunID != "" {
		if req.Trigger != RingProbeTriggerExplicit || !ringDiagnosticRunIDRe.MatchString(req.DiagnosticRunID) {
			return nil, ErrRingProbeInvalid
		}
	}
	if req.Stage == RingProbeStageL6 && req.Trigger != RingProbeTriggerExplicit {
		return nil, ErrRingProbeInvalid
	}
	if !req.ExplicitEligible {
		return nil, ErrRingProbeDenied
	}
	if req.Trigger == RingProbeTriggerBackground && !req.ActiveProbesEnabled {
		return nil, ErrRingProbeDenied
	}

	bg := req.Trigger == RingProbeTriggerBackground

	b.mu.Lock()
	for {
		if err := ctx.Err(); err != nil {
			b.mu.Unlock()
			return nil, err
		}
		now := b.now()
		b.gcLocked(now)

		// 1. Check replenishment quotas before touching concurrency or preemption.
		var run *ringDiagnosticRun
		if bg {
			var wait time.Duration
			if len(b.backgroundWindow) >= ringBackgroundInstanceMax {
				wait = max(wait, b.backgroundWindow[0].Add(ringBackgroundInstanceWindow).Sub(now))
			}
			if req.Stage == RingProbeStageNetcheck {
				if now.Before(b.backgroundNetcheckEnd) {
					wait = max(wait, b.backgroundNetcheckEnd.Sub(now))
				}
			} else if until, ok := b.backgroundPeerUntil[req.PeerID]; ok && now.Before(until) {
				wait = max(wait, until.Sub(now))
			}
			if wait > 0 {
				b.mu.Unlock()
				return nil, ringBudgetExhausted(wait)
			}
		} else {
			if req.Stage == RingProbeStageNetcheck {
				if now.Before(b.explicitNetcheckEnd) {
					wait := b.explicitNetcheckEnd.Sub(now)
					b.mu.Unlock()
					return nil, ringBudgetExhausted(wait)
				}
			} else {
				if req.DiagnosticRunID != "" {
					if existing, ok := b.runs[req.DiagnosticRunID]; ok {
						if existing.cancelled || existing.peerID != req.PeerID || !now.Before(existing.expiresAt) || existing.usedStages&req.Stage != 0 {
							wait := existing.expiresAt.Sub(now)
							if wait <= 0 {
								wait = time.Second
							}
							b.mu.Unlock()
							return nil, ringBudgetExhausted(wait)
						}
						run = existing
					}
				}
				if run == nil {
					if until, ok := b.explicitPeerUntil[req.PeerID]; ok && now.Before(until) {
						wait := until.Sub(now)
						b.mu.Unlock()
						return nil, ringBudgetExhausted(wait)
					}
				}
			}
		}

		// 2. Enforce shared concurrency ceiling (max 2 total, max 1 per peer)
		//    and reserved explicit slot (max 1 concurrent background).
		var activeBG int
		var yieldBG *ringActiveProbe
		var samePeerBlocked bool
		for op := range b.active {
			if op.trigger == RingProbeTriggerBackground {
				activeBG++
			}
			samePeer := req.PeerID != "" && op.peerID == req.PeerID
			if bg {
				if samePeer {
					samePeerBlocked = true
				}
			} else {
				if samePeer {
					if op.trigger == RingProbeTriggerBackground {
						yieldBG = op
					} else {
						samePeerBlocked = true
					}
				} else if op.trigger == RingProbeTriggerBackground && len(b.active) >= ringMaxConcurrentProbes {
					yieldBG = op
				}
			}
		}
		if samePeerBlocked {
			b.mu.Unlock()
			return nil, ringBudgetExhausted(time.Second)
		}
		if yieldBG != nil {
			yieldBG.cancel()
			b.explicitWaiters++
			doneCh := yieldBG.done
			b.mu.Unlock()
			select {
			case <-ctx.Done():
				b.mu.Lock()
				b.explicitWaiters--
				b.mu.Unlock()
				return nil, ctx.Err()
			case <-doneCh:
				b.mu.Lock()
				b.explicitWaiters--
				continue
			}
		}
		if bg && (activeBG >= ringMaxBackgroundConcurrent || b.explicitWaiters > 0) {
			b.mu.Unlock()
			return nil, ringBudgetExhausted(time.Second)
		}
		if len(b.active) >= ringMaxConcurrentProbes {
			b.mu.Unlock()
			return nil, ringBudgetExhausted(time.Second)
		}

		// 3. Reserve concurrency slot optimistically before optional core L6 check.
		opCtx, opCancel := context.WithCancel(ctx)
		entry := &ringActiveProbe{
			trigger:         req.Trigger,
			stage:           req.Stage,
			peerID:          req.PeerID,
			diagnosticRunID: req.DiagnosticRunID,
			cancel:          opCancel,
			done:            make(chan struct{}),
		}
		b.active[entry] = struct{}{}

		// Record replenishment budget atomically.
		var rollbackReplenishment func()
		if bg {
			b.backgroundWindow = append(b.backgroundWindow, now)
			if req.Stage == RingProbeStageNetcheck {
				prev := b.backgroundNetcheckEnd
				b.backgroundNetcheckEnd = now.Add(ringBackgroundStandaloneInt)
				rollbackReplenishment = func() {
					b.backgroundNetcheckEnd = prev
					if len(b.backgroundWindow) > 0 {
						b.backgroundWindow = b.backgroundWindow[:len(b.backgroundWindow)-1]
					}
				}
			} else {
				prev, had := b.backgroundPeerUntil[req.PeerID]
				b.backgroundPeerUntil[req.PeerID] = now.Add(ringBackgroundPeerInterval)
				rollbackReplenishment = func() {
					if had {
						b.backgroundPeerUntil[req.PeerID] = prev
					} else {
						delete(b.backgroundPeerUntil, req.PeerID)
					}
					if len(b.backgroundWindow) > 0 {
						b.backgroundWindow = b.backgroundWindow[:len(b.backgroundWindow)-1]
					}
				}
			}
		} else {
			if req.Stage == RingProbeStageNetcheck {
				prev := b.explicitNetcheckEnd
				b.explicitNetcheckEnd = now.Add(ringExplicitStandaloneInterval)
				rollbackReplenishment = func() { b.explicitNetcheckEnd = prev }
			} else if run != nil {
				run.usedStages |= req.Stage
				rollbackReplenishment = func() { run.usedStages &^= req.Stage }
			} else {
				prev, had := b.explicitPeerUntil[req.PeerID]
				until := now.Add(ringExplicitPeerInterval)
				b.explicitPeerUntil[req.PeerID] = until
				var createdRun bool
				if req.DiagnosticRunID != "" {
					b.runs[req.DiagnosticRunID] = &ringDiagnosticRun{
						peerID:     req.PeerID,
						expiresAt:  until,
						usedStages: req.Stage,
					}
					createdRun = true
				}
				rollbackReplenishment = func() {
					if had {
						b.explicitPeerUntil[req.PeerID] = prev
					} else {
						delete(b.explicitPeerUntil, req.PeerID)
					}
					if createdRun {
						delete(b.runs, req.DiagnosticRunID)
					}
				}
			}
		}
		coreHook := b.reserveCoreL6
		b.mu.Unlock()

		var coreRelease func()
		if req.Stage == RingProbeStageL6 && coreHook != nil {
			rel, err := coreHook(opCtx)
			if err != nil {
				opCancel()
				b.mu.Lock()
				if rollbackReplenishment != nil {
					rollbackReplenishment()
				}
				delete(b.active, entry)
				close(entry.done)
				b.mu.Unlock()
				return nil, err
			}
			coreRelease = rel
		}

		return &RingProbeLease{
			Ctx:             opCtx,
			DiagnosticRunID: req.DiagnosticRunID,
			budget:          b,
			entry:           entry,
			coreRelease:     coreRelease,
		}, nil
	}
}

func (b *RingProbeBudget) CancelRun(diagnosticRunID string) {
	if diagnosticRunID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if r, ok := b.runs[diagnosticRunID]; ok {
		r.cancelled = true
	}
	for op := range b.active {
		if op.diagnosticRunID == diagnosticRunID {
			op.cancel()
		}
	}
}

func (b *RingProbeBudget) CancelPeer(peerID string) {
	if peerID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.runs {
		if r.peerID == peerID {
			r.cancelled = true
		}
	}
	for op := range b.active {
		if op.peerID == peerID {
			op.cancel()
		}
	}
}

func (b *RingProbeBudget) CancelAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.runs {
		r.cancelled = true
	}
	for op := range b.active {
		op.cancel()
	}
}

func (b *RingProbeBudget) gcLocked(now time.Time) {
	maps.DeleteFunc(b.explicitPeerUntil, func(_ string, until time.Time) bool {
		return !now.Before(until)
	})
	maps.DeleteFunc(b.backgroundPeerUntil, func(_ string, until time.Time) bool {
		return !now.Before(until)
	})
	maps.DeleteFunc(b.runs, func(_ string, r *ringDiagnosticRun) bool {
		return now.Sub(r.expiresAt) > time.Minute
	})
	b.backgroundWindow = slices.DeleteFunc(b.backgroundWindow, func(t time.Time) bool {
		return now.Sub(t) >= ringBackgroundInstanceWindow
	})
}
