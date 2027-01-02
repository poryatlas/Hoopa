package ring

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func serviceRotationFixture(t *testing.T, limits string) *wakeFixture {
	t.Helper()
	f := newWakeFixture(t, "inbound:\n"+limits+`  services:
    web: {protocol: tcp, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
`, 0)
	f.SetServiceCoreReady(true)
	return f
}

func rotationFixture(t *testing.T, limits string) *wakeFixture {
	t.Helper()
	f := serviceRotationFixture(t, limits)
	p, err := f.ServicePlan(t.Context(), "web")
	if err != nil || p.Reason != "" {
		t.Fatal("plan", p.Reason, err)
	}
	op, err := f.ChangeService(t.Context(), "enable", "web", IngressApproval{
		RequestID: wire.NewID(), PlanDigest: p.PlanDigest, ExpiresAt: p.ExpiresAt, ConfirmLongLived: true,
		ExpectedAuthGeneration: p.ExpectedAuthGeneration, ExpectedServiceRevision: p.ExpectedServiceRevision,
	})
	if err != nil || op.State != "succeeded" {
		t.Fatal("enable", op.State, op.Reason, err)
	}
	synctest.Wait()
	return f
}

// Advance all three authority clocks in heartbeat-sized steps. Drive the real
// liveness state machine without running a full filesystem rescan every virtual
// second. A synctest tick at the boundary runs watchPolicy and its transaction.
func rotationAdvance(t *testing.T, f *wakeFixture, until uint64) {
	t.Helper()
	synctest.Wait()
	now, _ := f.source.Sample()
	left := time.UnixMilli(int64(until)).Sub(now.UTC)
	if left <= 0 {
		t.Fatal("rotation clock did not advance", left)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for left > 0 {
		step := min(left, RenewalCadence)
		left -= step
		f.source.mu.Lock()
		f.source.offset.UTC = f.source.offset.UTC.Add(step)
		f.source.offset.Monotonic += step
		f.source.offset.Boot += step
		f.source.mu.Unlock()
		live, gen := f.child.live, f.state.AuthGeneration
		req, err := live.Next(gen)
		if err != nil {
			t.Fatal("issue", err)
		}
		ack, err := f.first.Renew(t.Context(), req)
		if err == nil {
			err = live.Accept(gen, ack)
		}
		if err != nil {
			t.Fatal("heartbeat", req.HeartbeatSeq, err)
		}
	}
}

func rotationService(t *testing.T, f *wakeFixture) wire.Lease {
	t.Helper()
	s := f.Snapshot()
	for _, l := range s.Inbound.ActiveLeases {
		if l.Kind == "service" && l.GateName == "web" && s.Phase == "ready" && s.Effective.Inbound {
			return l
		}
	}
	t.Fatal("no active service", s.Phase, s.StopReason, s.AuthGeneration)
	return wire.Lease{}
}

func TestIngressRotationAcross36Hours(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := rotationFixture(t, "")
		initial := f.Snapshot()
		temporary, err := f.OpenGate(t.Context(), wire.NewID(), initial.AuthGeneration, GateOpenRequest{
			Name: "temporary", ListenPort: 7443, Target: "127.0.0.1:3774", TTL: ContinuousSlice,
			Invocation: store.RingSources{AllowPeers: []string{"n-client"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		first := rotationService(t, f)
		if first.GrantSeq != 1 || temporary.NotAfterUnixMS != first.NotAfterUnixMS {
			t.Fatal("initial lease bounds", first.GrantSeq, temporary.NotAfterUnixMS, first.NotAfterUnixMS)
		}
		registry := f.gates
		for round := 1; round <= 3; round++ {
			old := rotationService(t, f)
			before := f.Snapshot()
			rotationAdvance(t, f, old.NotAfterUnixMS-uint64(RotateEarly.Milliseconds()))
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			current := rotationService(t, f)
			after := f.Snapshot()
			if after.AuthGeneration != before.AuthGeneration+1 || after.InstanceID != initial.InstanceID ||
				current.GrantSeq != old.GrantSeq+1 || current.LeaseRevision != old.LeaseRevision+1 ||
				!continuesIngress(old, current) || current.NotAfterUnixMS <= old.NotAfterUnixMS ||
				current.NotAfterUnixMS != after.Inbound.Deadline.NotAfterUnixMS || current.TTLMS > uint64(ContinuousSlice.Milliseconds()) {
				t.Fatal("grant rotation", round, before.AuthGeneration, after.AuthGeneration, old.GrantSeq, current.GrantSeq, old.NotAfterUnixMS, current.NotAfterUnixMS)
			}
			if round == 1 {
				preserved := func(l wire.Lease) bool {
					return l.Kind == "gate" && l.LeaseID == temporary.LeaseID && l.NotAfterUnixMS == temporary.NotAfterUnixMS && l.LeaseRevision == temporary.LeaseRevision
				}
				leases, err := registry.ActiveLeases()
				if err != nil || len(leases) != 2 || !slices.ContainsFunc(leases, preserved) || !slices.ContainsFunc(after.Inbound.ActiveLeases, preserved) {
					t.Fatal("temporary Gate was withdrawn or extended during rotation", err)
				}
			}
			// Simulate callbacks already queued when the old timer was stopped.
			rotationAdvance(t, f, old.NotAfterUnixMS+1)
			registry.mu.Lock()
			timer := registry.live[old.LeaseID].timer
			registry.mu.Unlock()
			registry.tick(old.LeaseID, old.LeaseRevision)
			registry.mu.Lock()
			unchanged := registry.live[old.LeaseID].timer == timer
			registry.mu.Unlock()
			if timer == nil || !unchanged {
				t.Fatal("stale callback replaced the current timer")
			}
			if round == 1 {
				registry.tick(temporary.LeaseID, temporary.LeaseRevision)
			}
			synctest.Wait()
			if got := rotationService(t, f); got.GrantSeq != current.GrantSeq || got.LeaseID != first.LeaseID || len(f.Snapshot().Inbound.ActiveLeases) != 1 {
				t.Fatal("expired term affected a successor", round)
			}
		}
		rotationAdvance(t, f, first.NotAfterUnixMS+uint64((25*time.Hour).Milliseconds()))
		time.Sleep(time.Second)
		synctest.Wait()
		if current := rotationService(t, f); current.GrantSeq != 4 || current.ServiceID != first.ServiceID || current.LeaseID != first.LeaseID || f.launches.Load() != 1 {
			t.Fatal("37h continuity", current.GrantSeq, f.launches.Load())
		}
	})
}

func TestIngressRotationConcurrentPause(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reapErr error
		pending string
	}{
		{"verified", nil, ""},
		{"unconfirmed", ErrUnconfirmed, "services"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := rotationFixture(t, "  default_ttl: 1m\n  max_ttl: 1m\n  warn_before: 0s\n")
				old := rotationService(t, f)
				f.mu.Lock()
				f.child.reapErr = tc.reapErr
				f.mu.Unlock()
				f.first.delay.Store(true)
				rotationAdvance(t, f, old.NotAfterUnixMS-uint64(grantLead(time.Minute).Milliseconds()))
				select {
				case <-f.first.entered:
				case <-time.After(time.Second):
					t.Fatal("short service grant did not reach Commit")
				}
				start := time.Now()
				done := make(chan error, 1)
				go func() {
					_, err := f.ChangeService(t.Context(), "pause", "web", IngressApproval{})
					done <- err
				}()
				// Pause must complete without waiting for the late Commit response.
				select {
				case err := <-done:
					close(f.first.release)
					if !errors.Is(err, tc.reapErr) {
						t.Fatal("pause", err, "want", tc.reapErr)
					}
				case <-time.After(HardExitWatchdog):
					close(f.first.release)
					t.Fatal("pause exceeded watchdog")
				}
				if time.Since(start) > HardExitWatchdog || !f.first.c.exited() || len(f.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("ambiguous Commit was not fenced")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				disk, err := store.LoadRingServices(f.root)
				if err != nil || !disk.Approvals["web"].Paused || disk.Pending != tc.pending || len(f.Snapshot().Inbound.ActiveLeases) != 0 {
					t.Fatal("late Commit revived a paused service", err, disk.Pending)
				}
			})
		})
	}
}

func TestIngressRotationShorterThanRoot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := rotationFixture(t, "  default_ttl: 1m\n  max_ttl: 1m\n  warn_before: 0s\n")
		before := f.Snapshot()
		initial := rotationService(t, f)
		// Run every supervisor, policy, registry and ingress timer, including
		// the original expiry, with no explicit clock or callback injection.
		time.Sleep(61 * time.Second)
		synctest.Wait()
		current := rotationService(t, f)
		after := f.Snapshot()
		if after.InstanceID != before.InstanceID || after.AuthGeneration != before.AuthGeneration+1 ||
			after.Inbound.Deadline.NotAfterUnixMS != before.Inbound.Deadline.NotAfterUnixMS ||
			!continuesIngress(initial, current) || current.GrantSeq != 2 || current.NotAfterUnixMS <= initial.NotAfterUnixMS ||
			current.TTLMS > uint64(time.Minute.Milliseconds()) || after.HeartbeatSeq < 11 {
			t.Fatal("short service grant", current.GrantSeq, current.TTLMS, after.HeartbeatSeq)
		}
	})
}

func TestShortTTLServicePlanAndStatusRotateAtMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := serviceRotationFixture(t, "  default_ttl: 1m\n  max_ttl: 1m\n  warn_before: 0s\n")
		start, _ := f.source.Sample()
		preview, err := f.ServicePlan(t.Context(), "web")
		if err != nil || preview.Reason != "" || preview.Authorization != "continuous" ||
			!preview.RotateAt.Equal(start.UTC.Add(54*time.Second)) {
			t.Fatal("initial preview", preview.Authorization, preview.Reason, preview.RotateAt, err)
		}
		time.Sleep(time.Second)
		issued, _ := f.source.Sample()
		want := issued.UTC.Add(54 * time.Second)
		op, err := f.ChangeService(t.Context(), "enable", "web", ingressConsent(preview))
		if err != nil || op.State != "succeeded" {
			t.Fatal("enable with the earlier preview", op.State, op.Reason, err)
		}
		plan, err := f.ServicePlan(t.Context(), "web")
		if err != nil || plan.Reason != "" || !plan.RotateAt.Equal(want) {
			t.Fatal("active grant preview", plan.Reason, plan.RotateAt, "want", want, err)
		}
		status, err := f.ServiceList(t.Context(), "web")
		if err != nil || len(status) != 1 || status[0].GrantSeq != 1 || !status[0].RotateAt.Equal(plan.RotateAt) {
			t.Fatal("plan and status rotation differ", plan.RotateAt, status, err)
		}
	})
}

func TestIngressRotationTemplateRetainsRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := rotationFixture(t, "")
		first := rotationService(t, f)
		if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Expected: f.Snapshot().AuthGeneration}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		got := rotationService(t, f)
		if got.LeaseID != first.LeaseID || got.NotAfterUnixMS != first.NotAfterUnixMS || got.GrantSeq != first.GrantSeq {
			t.Fatal("explicit activation replaced the run or moved its cutoff")
		}
	})
}
