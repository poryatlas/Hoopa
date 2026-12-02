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
	id := route.CoreIdentity{BootID: boot, PID: pid, Starttime: start}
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
		ProcessIdentity:  platform.ProcessIdentity{CoreIdentity: id, UID: os.Geteuid(), ExeDev: dev, ExeIno: ino},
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
	runtime := &core.CoreRuntimeState{ProcessIdentity: platform.ProcessIdentity{CoreIdentity: id}}
	for range 2 {
		us1Must(t, restarted.foldPIDGuards(runtime))
		v2ProbeWindow(t, restarted, id, 0, 3)
	}
	if _, err := restarted.ReserveBackgroundProbeWave(t.Context(), id, 0, 30); !errors.Is(err, ErrBackgroundProbeCapacity) {
		t.Fatalf("same-core fold lost orphans: %v", err)
	}
	afterFold, err := restarted.ReserveBackgroundProbeWave(t.Context(), id, 0, 29)
	us1Must(t, err)
	afterFold.Finish()

	prior := id
	prior.Starttime++
	us1Must(t, s.state.WriteJSONAtomic(probeWindowFile, probeWindow{CoreIdentity: prior, InFlightSlots: 2, OrphanedSlots: 1}))
	us1Must(t, restarted.foldPIDGuards(runtime))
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
