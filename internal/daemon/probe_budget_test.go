package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func newV2ProbeBudgetServer(t *testing.T) (*Server, route.CoreIdentity) {
	t.Helper()
	s, boot := unitServer(t)
	pid := os.Getpid()
	start, err := platform.ProcessStarttime(pid)
	us1Must(t, err)
	id := route.NativeCoreIdentity(pid, boot, start)
	s.setProbeCore(id)
	s.budgetRoutes = map[string]store.ActiveRouteState{"a": {Status: "available"}}
	s.probeRPCContext = t.Context()
	s.shutdown.probeDispatchCtx, s.shutdown.probeDispatchCancel = context.WithCancel(t.Context())
	t.Cleanup(func() { us1Must(t, s.SealProbeBudget()) })
	return s, id
}

func v2ProbeWindow(t *testing.T, s *Server, id route.CoreIdentity, inFlight, orphaned int) {
	t.Helper()
	var disk probeWindow
	us1Must(t, s.state.ReadJSON(probeWindowFile, &disk))
	if want := (probeWindow{CoreIdentity: id, InFlightSlots: inFlight, OrphanedSlots: orphaned}); disk != want {
		t.Fatalf("durable probe window = %+v, want %+v", disk, want)
	}
}

func v2ProbePlan(t *testing.T, id route.CoreIdentity, nodes int, serve http.HandlerFunc) delayPlan {
	t.Helper()
	controller := httptest.NewServer(serve)
	t.Cleanup(controller.Close)
	client := v2ProbeClient(t, id, controller, func(context.Context, net.Conn, platform.ProcessIdentity) error {
		return nil
	})
	plan := delayPlan{
		name: "a", coreID: id, client: client, nodes: make([]string, nodes),
		probe: store.ProbeConfig{URL: us5ProbeURL, TimeoutMS: 500, Concurrency: min(nodes, maxDelayWorkers)},
	}
	for i := range plan.nodes {
		plan.nodes[i] = fmt.Sprintf("node-%d", i)
	}
	return plan
}

func v2ProbeClient(t *testing.T, id route.CoreIdentity, controller *httptest.Server, verify core.PeerVerifyFunc) *core.ProbeClient {
	t.Helper()
	dev, ino, err := platform.ProcessExeIdentity(id.PID)
	us1Must(t, err)
	client, err := core.NewProbeClient(core.CoreRuntimeState{
		ProcessIdentity:  platform.NativeProcessIdentity(id.PID, os.Geteuid(), id.BootToken(), id.StartToken(), dev, ino),
		ControllerListen: controller.Listener.Addr().String(),
	}, "fixture", core.ClientOptions{VerifyPeer: verify})
	us1Must(t, err)
	return client
}

func TestV2UnitDaemonProbeBudgetBackgroundCeiling(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, size := range []int{-1, 0, maxBackgroundProbeCeiling + 1} {
		if _, err := s.ReserveBackgroundProbeWave(ctx, id, 0, size); !errors.Is(err, ErrBackgroundProbeCapacity) {
			t.Fatalf("invalid wave %d: %v", size, err)
		}
	}
	hits := make(chan struct{}, maxDelayWorkers+1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	plan := v2ProbePlan(t, id, maxDelayWorkers, func(w http.ResponseWriter, r *http.Request) {
		hits <- struct{}{}
		select {
		case <-resume:
			_, _ = io.WriteString(w, `{"delay":0}`)
		case <-r.Context().Done():
		}
	})
	defer release()
	wave, err := s.ReserveBackgroundProbeWave(ctx, id, 0, maxBackgroundProbeCeiling)
	us1Must(t, err)
	defer wave.Finish()
	v2ProbeWindow(t, s, id, 32, 0)
	if _, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 1); !errors.Is(err, ErrBackgroundProbeCapacity) {
		t.Fatalf("second wave beyond 32 slots: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		result, err := s.runDelay(ctx, &plan)
		if err == nil {
			for _, node := range result.Results {
				if !node.Reachable || node.DelayMS == nil || *node.DelayMS != 0 {
					err = fmt.Errorf("interactive probe did not settle successfully: %+v", node)
					break
				}
			}
		}
		done <- err
	}()
	for range maxDelayWorkers {
		select {
		case <-hits:
		case <-ctx.Done():
			t.Fatal("interactive wave did not retain 32 dispatch slots")
		}
	}
	v2ProbeWindow(t, s, id, maxProbeBudget, 0)
	wave.Finish()
	if _, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 1); !errors.Is(err, ErrBackgroundProbeCapacity) {
		t.Fatalf("32 interactive slots alone exhaust background headroom: %v", err)
	}
	release()
	select {
	case err := <-done:
		us1Must(t, err)
	case <-ctx.Done():
		t.Fatal("interactive wave did not settle")
	}
	v2ProbeWindow(t, s, id, 0, 0)

	// The real controller path marks dispatch at the first socket write.
	wave, err = s.ReserveBackgroundProbeWave(ctx, id, 0, 1)
	us1Must(t, err)
	defer wave.Finish()
	outcome, err := plan.client.Delay(ctx, plan.nodes[0], plan.probe.URL, plan.probe.TimeoutMS, func() error {
		return wave.BeforeFirstWrite(ctx, 0)
	})
	wave.ReleaseSlot(0, outcome.WroteAnyByte && !outcome.ResponseReceived)
	us1Must(t, err)
	if outcome.DelayMS == nil || *outcome.DelayMS != 0 || !outcome.WroteAnyByte || !outcome.ResponseReceived {
		t.Fatalf("unexpected background probe outcome: %+v", outcome)
	}
	v2ProbeWindow(t, s, id, 0, 0)
}

func TestV2UnitDaemonProbeBudgetInteractiveWaiterPriority(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	parked, paused, resume := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.opts.beforeProbeWait = sync.OnceFunc(func() { close(parked) })
	relock := &us5WaitRelock{Locker: &s.probeBudgetMu}
	s.probeBudgetCond = sync.NewCond(relock)
	unpause := sync.OnceFunc(func() { close(resume) })
	defer unpause()
	pause := func() {
		close(paused)
		<-resume
	}
	s.probeBudgetMu.Lock()
	s.saveProbeWindowLocked(probeWindow{CoreIdentity: id, InFlightSlots: maxProbeBudget})
	s.probeBudgetMu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := s.runDelay(ctx, &delayPlan{
			name: "a", coreID: id, nodes: []string{"node"}, probe: store.ProbeConfig{Concurrency: 1},
		})
		done <- err
	}()
	us2Await(t, parked)
	s.probeBudgetMu.Lock()
	relock.pause.Store(&pause)
	s.releaseProbeSlotsLocked(maxProbeBudget, 0)
	s.probeBudgetMu.Unlock()
	us2Await(t, paused)
	if _, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 1); !errors.Is(err, ErrBackgroundProbeCapacity) {
		t.Fatalf("background stole newly available capacity from waiter: %v", err)
	}
	cancel()
	unpause()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled waiter did not exit")
	}
	wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 32)
	us1Must(t, err)
	wave.Finish()
	v2ProbeWindow(t, s, id, 0, 0)
}

func TestV2UnitDaemonProbeBudgetCancelAndOrphan(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	wave, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 2)
	us1Must(t, err)
	defer wave.Finish()
	defer cancel()
	us1Must(t, wave.BeforeFirstWrite(ctx, 0))
	cancel()

	us5Await(t, func() bool {
		s.probeBudgetMu.Lock()
		defer s.probeBudgetMu.Unlock()
		return s.probeWindow.InFlightSlots == 1
	}, "cancel did not release the pre-dial slot")
	v2ProbeWindow(t, s, id, 1, 0)
	if err := wave.BeforeFirstWrite(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled pre-wire slot reached dispatch: %v", err)
	}
	wave.ReleaseSlot(0, true)
	wave.ReleaseSlot(0, true)
	wave.ReleaseSlot(1, false)
	v2ProbeWindow(t, s, id, 0, 1)
	if _, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 32); !errors.Is(err, ErrBackgroundProbeCapacity) {
		t.Fatalf("orphan did not count toward background ceiling: %v", err)
	}
}

func TestV2UnitDaemonProbeBudgetCancelDuringPeerVerification(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"delay":0}`)
	}))
	defer controller.Close()
	verifying, resume := make(chan struct{}), make(chan struct{})
	defer close(resume)
	client := v2ProbeClient(t, id, controller, func(ctx context.Context, _ net.Conn, _ platform.ProcessIdentity) error {
		close(verifying)
		<-resume
		return ctx.Err()
	})
	wave, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 1)
	us1Must(t, err)
	defer wave.Finish()
	done := make(chan core.ProbeResult, 1)
	go func() {
		outcome, _ := client.Delay(ctx, "node", us5ProbeURL, 500, func() error {
			return wave.BeforeFirstWrite(ctx, 0)
		})
		done <- outcome
	}()
	us2Await(t, verifying)
	cancel()
	wave.Finish()
	// Finish must free the slot while the dial is still being verified.
	v2ProbeWindow(t, s, id, 0, 0)
	select {
	case outcome := <-done:
		if outcome.WroteAnyByte || outcome.ResponseReceived {
			t.Fatalf("canceled dial reached the wire: %+v", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled probe did not return")
	}
}

func TestV2UnitDaemonProbeBudgetCancelDuringReservation(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.opts.stateIO = func(_ string, _ stateFileOperation, write func() error) error {
		err := write()
		cancel()
		return err
	}
	if wave, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 8); wave != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("reservation canceled during write: %v, %v", wave, err)
	}
	v2ProbeWindow(t, s, id, 0, 0)
}

func TestV2UnitDaemonProbeBudgetSealAndFold(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 32)
	us1Must(t, err)
	defer wave.Finish()
	us1Must(t, wave.BeforeFirstWrite(t.Context(), 0))
	us1Must(t, wave.BeforeFirstWrite(t.Context(), 1))
	us1Must(t, wave.BeforeFirstWrite(t.Context(), 2))
	wave.ReleaseSlot(0, true)
	us1Must(t, s.SealProbeBudget())
	v2ProbeWindow(t, s, id, 2, 1)
	wave.ReleaseSlot(1, false)
	wave.ReleaseSlot(2, true)
	v2ProbeWindow(t, s, id, 2, 1)
	if wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 1); wave != nil || err == nil || controlError(err).Code != "daemon_stopping" {
		t.Fatalf("sealed budget admitted background work: %v, %v", wave, err)
	}
	_, err = s.runDelay(t.Context(), &delayPlan{coreID: id})
	if err == nil || controlError(err).Code != "daemon_stopping" {
		t.Fatalf("sealed budget admitted interactive work: %v", err)
	}

	restarted := &Server{state: s.state}
	restarted.probeBudgetCond = sync.NewCond(&restarted.probeBudgetMu)
	dev, ino, err := platform.ProcessExeIdentity(id.PID)
	us1Must(t, err)
	rt := &core.CoreRuntimeState{ProcessIdentity: platform.NativeProcessIdentity(id.PID, os.Geteuid(), id.BootToken(), id.StartToken(), dev, ino)}
	for range 2 {
		us1Must(t, restarted.foldPIDGuards(rt))
		v2ProbeWindow(t, restarted, id, 0, 3)
	}
	if _, err := restarted.ReserveBackgroundProbeWave(t.Context(), id, 0, 30); !errors.Is(err, ErrBackgroundProbeCapacity) {
		t.Fatalf("same-core fold lost orphans: %v", err)
	}
	afterFold, err := restarted.ReserveBackgroundProbeWave(t.Context(), id, 0, 29)
	us1Must(t, err)
	afterFold.Finish()

	prior := id
	if runtime.GOOS == "darwin" {
		prior.StartTime++
	} else {
		prior.Starttime++
	}
	us1Must(t, s.state.WriteJSONAtomic(probeWindowFile, probeWindow{CoreIdentity: prior, InFlightSlots: 2, OrphanedSlots: 1}))
	us1Must(t, restarted.foldPIDGuards(rt))
	if _, err := restarted.state.ReadFile(probeWindowFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("replacement core retained stale occupancy: %v", err)
	}
	fresh, err := restarted.ReserveBackgroundProbeWave(t.Context(), id, 0, 32)
	us1Must(t, err)
	fresh.Finish()
}

func TestV2UnitDaemonProbeBudgetDirtyRecovery(t *testing.T) {
	for _, afterWrite := range []bool{false, true} {
		t.Run(fmt.Sprintf("after_write_%t", afterWrite), func(t *testing.T) {
			s, id := newV2ProbeBudgetServer(t)
			fault := errors.New("injected probe-window write failure")
			s.opts.stateIO = func(_ string, _ stateFileOperation, write func() error) error {
				if afterWrite {
					if err := write(); err != nil {
						return err
					}
				}
				return fault
			}
			if wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 8); wave != nil ||
				!errors.Is(err, ErrBackgroundProbeCapacity) || !errors.Is(err, fault) {
				t.Fatalf("failed persistence admitted wave: %v, %v", wave, err)
			}
			if s.probeWindow != nil || !s.probeWindowDirty {
				t.Fatal("failed write did not roll back in-memory reservation and mark persistence dirty")
			}
			if afterWrite {
				v2ProbeWindow(t, s, id, 8, 0)
			}
			if wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 1); wave != nil ||
				!errors.Is(err, ErrBackgroundProbeCapacity) || !errors.Is(err, fault) {
				t.Fatalf("failed repair admitted a wave: %v, %v", wave, err)
			}
			writes := 0
			s.opts.stateIO = func(_ string, _ stateFileOperation, write func() error) error {
				writes++
				if writes == 2 {
					v2ProbeWindow(t, s, id, 0, 0)
					return fault
				}
				return write()
			}
			if wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 32); wave != nil ||
				!errors.Is(err, ErrBackgroundProbeCapacity) || !errors.Is(err, fault) || writes != 2 {
				t.Fatalf("failed reservation after repair admitted a wave: %v, %v (%d writes)", wave, err, writes)
			}
			s.opts.stateIO = nil
			wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 32)
			us1Must(t, err)
			v2ProbeWindow(t, s, id, 32, 0)
			wave.Finish()
			v2ProbeWindow(t, s, id, 0, 0)
			s.markDrift()
			if _, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 1); !errors.Is(err, ErrBackgroundProbeCapacity) {
				t.Fatalf("dirty runtime admitted background work: %v", err)
			}
		})
	}
}

func TestV2UnitDaemonProbeBudgetEpochFence(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 1)
	us1Must(t, err)
	defer wave.Finish()
	s.advanceEpoch()
	s.advanceEpoch()
	if err := wave.BeforeFirstWrite(t.Context(), 0); !errors.Is(err, ErrBackgroundProbeEpochChanged) {
		t.Fatalf("stale wave reached dispatch: %v", err)
	}
	if _, err := s.ReserveBackgroundProbeWave(t.Context(), id, 0, 1); !errors.Is(err, ErrBackgroundProbeEpochChanged) {
		t.Fatalf("new reservation accepted stale epoch: %v", err)
	}
	wave.Finish()
	v2ProbeWindow(t, s, id, 0, 0)
}

func TestV2UnitDaemonProbeBudgetConcurrent(t *testing.T) {
	s, id := newV2ProbeBudgetServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	plan := v2ProbePlan(t, id, 12, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"delay":1}`)
	})
	plan.probe.Concurrency = 4
	const workers = 4
	start := make(chan struct{})
	done := make(chan error, workers*2)
	for range workers {
		go func() {
			<-start
			result, err := s.runDelay(ctx, &plan)
			if err == nil {
				for _, node := range result.Results {
					if !node.Reachable {
						err = fmt.Errorf("interactive probe failed: %s", node.Error)
						break
					}
				}
			}
			done <- err
		}()
		go func() {
			<-start
			for range 6 {
				wave, err := s.ReserveBackgroundProbeWave(ctx, id, 0, 4)
				if errors.Is(err, ErrBackgroundProbeCapacity) {
					continue
				}
				if err != nil {
					done <- err
					return
				}
				outcome, err := plan.client.Delay(ctx, plan.nodes[0], plan.probe.URL, 500, func() error {
					return wave.BeforeFirstWrite(ctx, 0)
				})
				wave.ReleaseSlot(0, outcome.WroteAnyByte && !outcome.ResponseReceived)
				wave.Finish()
				if err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	close(start)
	for range cap(done) {
		select {
		case err := <-done:
			us1Must(t, err)
		case <-ctx.Done():
			t.Fatal("concurrent interactive and background workers did not settle")
		}
	}
	v2ProbeWindow(t, s, id, 0, 0)
}

func TestProbeBudgetExplicitAndBackgroundIsolation(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	b := NewRingProbeBudget(RingProbeBudgetOptions{Now: clock})

	// 1. Disallowed eligibility / disabled active_probes yield ErrRingProbeDenied.
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p1", ExplicitEligible: false,
	}); !errors.Is(err, ErrRingProbeDenied) {
		t.Fatalf("ineligible explicit got %v, want ErrRingProbeDenied", err)
	}
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: "p1", ExplicitEligible: true, ActiveProbesEnabled: false,
	}); !errors.Is(err, ErrRingProbeDenied) {
		t.Fatalf("background without active_probes got %v, want ErrRingProbeDenied", err)
	}

	// 2. Background is capped at 1 concurrent so 1 explicit slot is ALWAYS reserved.
	bg1, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: "p-bg1", ExplicitEligible: true, ActiveProbesEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var be *BudgetError
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: "p-bg2", ExplicitEligible: true, ActiveProbesEnabled: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" || be.RetryAfterMS == 0 {
		t.Fatalf("second concurrent background probe should fail with BudgetError, got %v", err)
	}

	// Explicit probe on different peer succeeds immediately without waiting for bg1!
	ex1, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-ex1", ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("explicit slot starved by background: %v", err)
	}
	// A 2nd explicit probe preempts bg1 so background never starves explicit!
	go func() {
		<-bg1.Ctx.Done()
		bg1.Release()
	}()
	ex2, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-ex2", ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("second explicit probe did not preempt background: %v", err)
	}
	// Now 2 explicit probes hold both global slots -> 3rd explicit probe fails immediately with BudgetError!
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-ex3", ExplicitEligible: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" {
		t.Fatalf("3rd concurrent explicit probe should fail with budget_exhausted, got %v", err)
	}
	// Max 1 concurrent per peer.
	ex2.Release()
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageTCP, PeerID: "p-ex1", ExplicitEligible: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" {
		t.Fatalf("same-peer concurrent probe should fail with budget_exhausted, got %v", err)
	}
	ex1.Release()

	// 3. Explicit per-peer 30s cooldown vs background per-peer 120s cooldown & 6/instance/60s cap.
	advance(10 * time.Second)
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-ex1", ExplicitEligible: true,
	}); !errors.As(err, &be) || be.RetryAfterMS < 19000 || be.RetryAfterMS > 20000 {
		t.Fatalf("expected ~20s RetryAfterMS on explicit peer cooldown, got %v (%+v)", err, be)
	}
	advance(21 * time.Second)
	eA2, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-ex1", ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("explicit peer cooldown did not clear after 31s: %v", err)
	}
	eA2.Release()

	// Background per-peer 120s cooldown on p-bg1 (only 31s elapsed -> ~89s remaining).
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: "p-bg1", ExplicitEligible: true, ActiveProbesEnabled: true,
	}); !errors.As(err, &be) || be.RetryAfterMS < 88000 || be.RetryAfterMS > 90000 {
		t.Fatalf("background per-peer 120s cooldown failed: %v (%+v)", err, be)
	}

	// Background 6/instance/60s ceiling (p-bg1 already counted 31s ago -> 5 more allowed within 60s).
	for i := range 5 {
		l, err := b.Acquire(t.Context(), RingProbeRequest{
			Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: fmt.Sprintf("p-burst-%d", i),
			ExplicitEligible: true, ActiveProbesEnabled: true,
		})
		if err != nil {
			t.Fatalf("bg burst %d failed: %v", i, err)
		}
		l.Release()
	}
	// 7th background probe within 60s MUST fail with BudgetError!
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: "p-burst-over",
		ExplicitEligible: true, ActiveProbesEnabled: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" {
		t.Fatalf("expected background 6/60s cap exhaustion, got %v", err)
	}
	// Exhausting background MUST NOT exhaust explicit!
	exFresh, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-burst-over", ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("background exhaustion affected explicit budget: %v", err)
	}
	exFresh.Release()

	// 4. Standalone netcheck: explicit 1/60s vs background 1/300s independent counters.
	advance(65 * time.Second)
	nEx, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageNetcheck, ExplicitEligible: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	nEx.Release()
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageNetcheck, ExplicitEligible: true,
	}); !errors.As(err, &be) || be.RetryAfterMS < 59000 {
		t.Fatalf("explicit standalone netcheck 60s limit failed: %v", err)
	}
	// Background standalone still available independently!
	nBg, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStageNetcheck, ExplicitEligible: true, ActiveProbesEnabled: true,
	})
	if err != nil {
		t.Fatalf("explicit netcheck blocked background netcheck: %v", err)
	}
	nBg.Release()
	advance(61 * time.Second)
	// Explicit netcheck refreshed after 60s, while background netcheck still needs ~239s!
	nEx2, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageNetcheck, ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("explicit netcheck did not refresh after 61s: %v", err)
	}
	nEx2.Release()
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStageNetcheck, ExplicitEligible: true, ActiveProbesEnabled: true,
	}); !errors.As(err, &be) || be.RetryAfterMS < 238000 {
		t.Fatalf("background standalone netcheck 300s limit failed: %v (%+v)", err, be)
	}
}

func TestProbeBudgetSharedDiagnosticRunIDAndPreemption(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	var coreReserved int
	b := NewRingProbeBudget(RingProbeBudgetOptions{
		Now: clock,
		ReserveCoreL6: func(context.Context) (func(), error) {
			coreReserved++
			return func() {}, nil
		},
	})

	runID := b.IssueDiagnosticRunID()
	if !ringDiagnosticRunIDRe.MatchString(runID) {
		t.Fatalf("invalid issued diagnostic_run_id %q", runID)
	}

	// Paired L4 + L5 + L6 with same diagnostic_run_id share one 30s per-peer reservation!
	l4, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p1", DiagnosticRunID: runID, ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("L4 acquire: %v", err)
	}
	l4.Release()

	l5, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageTCP, PeerID: "p1", DiagnosticRunID: runID, ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("paired L5 acquire: %v", err)
	}
	l5.Release()

	l6, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageL6, PeerID: "p1", DiagnosticRunID: runID, ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("paired L6 acquire: %v", err)
	}
	l6.Release()
	if coreReserved != 1 {
		t.Fatalf("expected L6 to reserve core budget once, got %d", coreReserved)
	}

	// Repeating L5 on the same diagnostic_run_id MUST fail with budget_exhausted!
	var be *BudgetError
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageTCP, PeerID: "p1", DiagnosticRunID: runID, ExplicitEligible: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" {
		t.Fatalf("duplicate L5 stage on same runID should fail, got %v", err)
	}
	// Using same runID for a different peer MUST fail!
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageTCP, PeerID: "p2", DiagnosticRunID: runID, ExplicitEligible: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" {
		t.Fatalf("cross-peer reuse of runID should fail, got %v", err)
	}

	// CancelRun revokes a diagnostic_run_id so remaining unused stages fail!
	advance(31 * time.Second)
	runID2 := b.IssueDiagnosticRunID()
	l4b, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p1", DiagnosticRunID: runID2, ExplicitEligible: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	b.CancelRun(runID2)
	select {
	case <-l4b.Ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("CancelRun did not cancel active lease ctx")
	}
	l4b.Release()
	if _, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStageTCP, PeerID: "p1", DiagnosticRunID: runID2, ExplicitEligible: true,
	}); !errors.As(err, &be) || be.Code != "budget_exhausted" {
		t.Fatalf("cancelled runID admitted L5: %v", err)
	}

	// Explicit probe preempts background probe holding the same peer!
	advance(31 * time.Second)
	bg, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerBackground, Stage: RingProbeStagePing, PeerID: "p-preempt",
		ExplicitEligible: true, ActiveProbesEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		<-bg.Ctx.Done()
		bg.Release()
	}()
	ex, err := b.Acquire(t.Context(), RingProbeRequest{
		Trigger: RingProbeTriggerExplicit, Stage: RingProbeStagePing, PeerID: "p-preempt", ExplicitEligible: true,
	})
	if err != nil {
		t.Fatalf("explicit probe failed to preempt background probe on same peer: %v", err)
	}
	ex.Release()
}

func TestProbeBudgetConcurrentRace(t *testing.T) {
	b := NewRingProbeBudget(RingProbeBudgetOptions{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			trigger := RingProbeTriggerExplicit
			if id%2 == 1 {
				trigger = RingProbeTriggerBackground
			}
			lease, err := b.Acquire(t.Context(), RingProbeRequest{
				Trigger: trigger, Stage: RingProbeStagePing, PeerID: fmt.Sprintf("peer-%d", id),
				ExplicitEligible: true, ActiveProbesEnabled: true,
			})
			if err == nil {
				time.Sleep(2 * time.Millisecond)
				lease.Release()
			}
		}(i)
	}
	wg.Wait()
}
