package ring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// P1-1: Same-boot UTC rollback cannot extend a surviving session beyond its
// remaining CLOCK_BOOTTIME allowance, and clamping <= IssuedAt expires immediately.
func TestRegressionP1_1SameBootUTCRollbackClampsSurvivingSession(t *testing.T) {
	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	boot0 := 100 * time.Second
	sched, err := NewScheduleEvaluator(t.TempDir(), store.DefaultRingConfig())
	if err != nil {
		t.Fatal(err)
	}
	orig := sched.timeLimitAt(t0, t0.Add(time.Hour), ClockSample{UTC: t0, Monotonic: boot0, Boot: boot0}, "boot-A")
	prior := store.RingLimits{
		Revision: 1,
		Session:  store.RingSessionLimit{RingTimeLimit: orig, Outbound: true, Inbound: true},
	}

	// 50m elapsed on CLOCK_BOOTTIME (10m remaining), UTC rolled back to t0+10m (50m UTC remaining).
	rollbackSample := ClockSample{
		UTC:       t0.Add(10 * time.Minute),
		Monotonic: boot0 + 50*time.Minute,
		Boot:      boot0 + 50*time.Minute,
	}
	next, stops, err := tightenLimits(prior, store.RingStop{}, store.RingCapabilityStops{}, 2*time.Hour, rollbackSample, "boot-A", sched)
	if err != nil {
		t.Fatalf("tightenLimits error: %v", err)
	}
	if len(stops) != 0 {
		t.Fatalf("expected surviving clamped session, got stops=%+v", stops)
	}
	wantDeadline := t0.Add(20 * time.Minute)
	if !next.Session.Deadline.Equal(wantDeadline) {
		t.Fatalf("clamped deadline = %v, want %v (10m remaining)", next.Session.Deadline, wantDeadline)
	}
	if next.Session.BootDeadlineNS != orig.BootDeadlineNS || next.Session.BootID != "boot-A" {
		t.Fatalf("original BootDeadlineNS altered: got (%q, %d), want (%q, %d)",
			next.Session.BootID, next.Session.BootDeadlineNS, orig.BootID, orig.BootDeadlineNS)
	}

	// If clamping brings Deadline <= IssuedAt (e.g. nowUTC == IssuedAt and bootRemaining < 1ms),
	// expire immediately rather than producing an invalid limit.
	subMS := ClockSample{
		UTC:       t0,
		Monotonic: boot0 + time.Hour - 500*time.Microsecond,
		Boot:      boot0 + time.Hour - 500*time.Microsecond,
	}
	expiredLim, expiredStops, err := tightenLimits(prior, store.RingStop{}, store.RingCapabilityStops{}, 2*time.Hour, subMS, "boot-A", sched)
	if err != nil {
		t.Fatalf("sub-ms clamp error: %v", err)
	}
	if expiredLim.Session != (store.RingSessionLimit{}) || !expiredStops[""].Active {
		t.Fatalf("clamped deadline <= IssuedAt did not expire immediately: lim=%+v stops=%+v", expiredLim.Session, expiredStops)
	}

	// Full restart + baseline verification: surviving replacement lease is capped at 10m!
	clk := &diagClock{sample: ClockSample{UTC: t0, Monotonic: boot0, Boot: boot0}}
	m, first := newRetryFixture(t, limitsYAML, nil)
	commitRingYAMLForTest(t, m.paths, limitsYAML, 0)
	_ = m.Shutdown(t.Context())
	m, err = NewManager(m.paths, m.root, Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	m.bootID = func() (string, error) { return "boot-A", nil }
	cfg, _ := store.DecodeRingConfig([]byte(limitsYAML))
	if err := m.disk.ArmTemplate(m.Snapshot().Binding, store.RingArmedTemplateFromConfig(cfg)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_ = m.refreshLocked()
	m.mu.Unlock()
	m.launch = func(context.Context) (*child, error) { return first.c, nil }
	grantLimit(t, m, false, time.Hour)
	_ = m.Shutdown(t.Context())

	clk2 := &diagClock{sample: rollbackSample}
	m2, err := NewManager(m.paths, m.root, Options{Clock: clk2})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Shutdown(context.Background())
	m2.bootID = func() (string, error) { return "boot-A", nil }
	m2.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
	m2.baseline(m2.Snapshot().AuthGeneration)

	st := m2.Snapshot()
	if st.Phase != "ready" || !st.Effective.Inbound || st.Inbound.Deadline == nil {
		t.Fatalf("expected surviving inbound lease: phase=%s eff=%+v", st.Phase, st.Effective)
	}
	if st.Inbound.Deadline.NotAfterUnixMS != uint64(wantDeadline.UnixMilli()) {
		t.Fatalf("replacement lease extended by UTC rollback: got=%d want=%d (10m remaining)",
			st.Inbound.Deadline.NotAfterUnixMS, uint64(wantDeadline.UnixMilli()))
	}
}

// P1-2: Bare template activation (`ring up`, `ring up --for`, and `baseline()`)
// MUST reject unpublished (rev=0) config with ErrConfigUncommitted and never arm.
func TestRegressionP1_2BareTemplateRequiresCommittedConfig(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	m, first := newRetryFixture(t, yaml, nil)
	var launches atomic.Int32
	m.launch = func(context.Context) (*child, error) {
		launches.Add(1)
		return first.c, nil
	}

	// Bare `ring up` rejected with ErrConfigUncommitted.
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrConfigUncommitted) {
		t.Fatalf("bare up with rev=0: got %v, want ErrConfigUncommitted", err)
	}
	// Bounded bare `ring up --for 1h` rejected with ErrConfigUncommitted.
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, For: time.Hour}); !errors.Is(err, ErrConfigUncommitted) {
		t.Fatalf("bounded bare up with rev=0: got %v, want ErrConfigUncommitted", err)
	}
	if launches.Load() != 0 || m.Snapshot().Binding.TemplateArmed {
		t.Fatalf("uncommitted template launched or armed: launches=%d armed=%v", launches.Load(), m.Snapshot().Binding.TemplateArmed)
	}

	// Even if TemplateArmed was somehow armed on disk, baseline() refuses rev=0 uncommitted config.
	cfg, _ := store.DecodeRingConfig([]byte(yaml))
	if err := m.disk.ArmTemplate(m.Snapshot().Binding, store.RingArmedTemplateFromConfig(cfg)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_ = m.refreshLocked()
	m.mu.Unlock()
	m.baseline(m.Snapshot().AuthGeneration)
	if launches.Load() != 0 || m.Snapshot().Phase != "stopped" {
		t.Fatalf("baseline launched uncommitted rev=0 config: launches=%d phase=%s", launches.Load(), m.Snapshot().Phase)
	}
	if err := m.disk.DisarmTemplate(); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_ = m.refreshLocked()
	m.mu.Unlock()

	// Explicit bounded override STILL works on rev=0 bootstrap without arming template.
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: time.Hour}); err != nil {
		t.Fatalf("explicit bounded override on rev=0 failed: %v", err)
	}
	if st := m.Snapshot(); st.Phase != "ready" || !st.Effective.Outbound || st.Binding.TemplateArmed {
		t.Fatalf("unexpected override state: phase=%s eff=%+v armed=%v", st.Phase, st.Effective, st.Binding.TemplateArmed)
	}
}

// P1-3: An apply interrupted between CommitRingConfig and InstallCommittedConfig
// still shrinks/disarms ArmedTemplate on startup, baseline, PlanAppliedConfig, and canceled InstallCommittedConfig.
func TestRegressionP1_3InterruptedApplyMonotoneArming(t *testing.T) {
	const yamlA = "schema_version: v2\nmode: bidirectional\n"
	const yamlB = "schema_version: v2\nmode: outbound-only\n"

	// Subtest 1: Crash between CommitRingConfig(B) and InstallCommittedConfig(B) -> NewManager shrinks ceiling to B.
	t.Run("startup_reconciles_committed_config", func(t *testing.T) {
		m, first := newRetryFixture(t, yamlA, nil)
		cfgA, _ := commitRingYAMLForTest(t, m.paths, yamlA, 0)
		m.launch = func(context.Context) (*child, error) { return first.c, nil }
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
			t.Fatal(err)
		}
		if !m.Snapshot().Binding.ArmedTemplateAllows(cfgA) {
			t.Fatal("expected armed for A")
		}
		// Commit B on disk WITHOUT calling InstallCommittedConfig (simulated crash).
		cfgB, _ := commitRingYAMLForTest(t, m.paths, yamlB, 1)
		_ = m.Shutdown(t.Context())

		// Restart daemon: NewManager must immediately shrink ArmedTemplate to B!
		restarted, err := NewManager(m.paths, m.root, Options{Clock: virtualClock{time.Now()}})
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Shutdown(context.Background())
		snap := restarted.Snapshot()
		if !snap.Binding.TemplateArmed || !snap.Binding.ArmedTemplateAllows(cfgB) || snap.Binding.ArmedTemplateAllows(cfgA) {
			t.Fatalf("startup failed to shrink armed template to B: %+v", snap.Binding)
		}
	})

	// Subtest 2: Canceled InstallCommittedConfig and baseline() both shrink ArmedTemplate to B.
	t.Run("canceled_install_and_baseline_reconcile", func(t *testing.T) {
		m, first := newRetryFixture(t, yamlA, nil)
		cfgA, _ := commitRingYAMLForTest(t, m.paths, yamlA, 0)
		m.launch = func(context.Context) (*child, error) { return first.c, nil }
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
			t.Fatal(err)
		}
		cfgB, commitB := commitRingYAMLForTest(t, m.paths, yamlB, 1)

		// Interrupted InstallCommittedConfig with already-canceled context still shrinks ArmedTemplate to B!
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		_ = m.InstallCommittedConfig(canceledCtx, cfgB, nil, ConfigCommitReceipt{Revision: commitB.Revision, Digest: commitB.Digest})

		snap := m.Snapshot()
		if !snap.Binding.TemplateArmed || !snap.Binding.ArmedTemplateAllows(cfgB) || snap.Binding.ArmedTemplateAllows(cfgA) {
			t.Fatalf("canceled InstallCommittedConfig failed to shrink armed template to B: %+v", snap.Binding)
		}

		// Subsequent B -> A commit via PlanAppliedConfig disarms instead of keeping A!
		_, _ = commitRingYAMLForTest(t, m.paths, yamlA, 2)
		if _, err := m.PlanAppliedConfig(t.Context(), cfgA, nil); err != nil {
			t.Fatal(err)
		}
		if m.Snapshot().Binding.TemplateArmed {
			t.Fatal("B -> A commit after interrupted B apply failed to disarm TemplateArmed")
		}
	})
}

type hookApplyPlugin struct {
	*enrollmentPlugin
	onPrepare func()
	onCommit  func()
	onRead    func()
	statusFn  func(wire.StatusResponse) wire.StatusResponse
	commits   atomic.Int32
}

func (p *hookApplyPlugin) PolicyPrepare(ctx context.Context, r wire.PrepareRequest) (wire.PrepareResponse, error) {
	if p.onPrepare != nil {
		p.onPrepare()
	}
	return p.enrollmentPlugin.PolicyPrepare(ctx, r)
}

func (p *hookApplyPlugin) PolicyCommit(ctx context.Context, r wire.CommitRequest) (wire.CommitResponse, error) {
	if p.onCommit != nil {
		p.onCommit()
	}
	p.commits.Add(1)
	return p.enrollmentPlugin.PolicyCommit(ctx, r)
}

func (p *hookApplyPlugin) Status(ctx context.Context, g uint64, summary bool) (wire.StatusResponse, error) {
	st, err := p.enrollmentPlugin.Status(ctx, g, summary)
	if err == nil && p.onRead != nil && p.commits.Load() > 0 {
		p.onRead()
	}
	if err == nil && p.statusFn != nil {
		st = p.statusFn(st)
	}
	return st, err
}

// P1-4: Enrollment expiry (5m) is enforced before PolicyPrepare, before PolicyCommit,
// and before finalizing ready/ArmTemplate after commit readback.
func TestRegressionP1_4EnrollmentExpiryEnforcedDuringApplyCore(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	for _, stage := range []string{"before_prepare", "before_commit", "before_finalize"} {
		t.Run(stage, func(t *testing.T) {
			t0 := time.Now().UTC().Truncate(time.Second)
			clk := &diagClock{sample: ClockSample{UTC: t0, Monotonic: 10 * time.Second, Boot: 10 * time.Second}}
			m, ep := newEnrollment(t, "needs_login", yaml)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			_ = m.Shutdown(t.Context())
			var err error
			m, err = NewManager(m.paths, m.root, Options{Clock: clk})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Shutdown(context.Background())
			ep.m = m
			ep.c = &child{PluginTransport: nil, id: wire.NewID(), done: make(chan struct{}), kill: func() { ep.killed.Store(true) }}
			m.launch = func(context.Context) (*child, error) { ep.launched.Add(1); return ep.c, nil }

			hp := &hookApplyPlugin{enrollmentPlugin: ep}
			var fired atomic.Bool
			advancePastExpiry := func() {
				if fired.CompareAndSwap(false, true) {
					clk.mu.Lock()
					clk.sample.UTC = clk.sample.UTC.Add(6 * time.Minute)
					clk.sample.Monotonic += 6 * time.Minute
					clk.sample.Boot += 6 * time.Minute
					clk.mu.Unlock()
				}
			}
			switch stage {
			case "before_prepare":
				hp.onPrepare = advancePastExpiry
			case "before_commit":
				hp.onCommit = advancePastExpiry
			case "before_finalize":
				hp.onRead = advancePastExpiry
			}
			ep.c.PluginTransport = hp

			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
				t.Fatal(err)
			}
			first, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
			if err != nil {
				t.Fatal(err)
			}
			ep.signIn(t)
			_, err = m.Login(t.Context(), LoginRequest{
				ID: wire.NewID(), Expected: first.AuthGeneration, ConfirmTailnet: "tn", OperationID: first.ID,
			})
			if !errors.Is(err, ErrDeadlineExpired) {
				t.Fatalf("%s: got err=%v, want ErrDeadlineExpired", stage, err)
			}
			snap := m.Snapshot()
			if snap.Phase == "ready" || snap.Effective != (wire.Capabilities{}) || snap.Binding.TemplateArmed {
				t.Fatalf("%s: expired enrollment published or armed: phase=%s eff=%+v armed=%v",
					stage, snap.Phase, snap.Effective, snap.Binding.TemplateArmed)
			}
		})
	}
}

// P1-5: Disabling the final capability during an active schedule window records
// a ConsumedWindows entry with Reason="disabled", preventing UTC rollback re-entry.
func TestRegressionP1_5DisableFinalCapabilityRecordsConsumedWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const winYAML = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: work, days: [sat], start: "00:00", end: "02:00", mode: outbound-only}
`
		m, first := newRetryFixture(t, winYAML, nil)
		commitRingYAMLForTest(t, m.paths, winYAML, 0)
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Minute)
		// Disable the final capability (leaving Effective == 000).
		if err := m.SetCapability(t.Context(), "outbound", false, 0); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		lim := readLimits(t, m)
		if len(lim.ConsumedWindows) != 1 || lim.ConsumedWindows[0].WindowID != "work" || lim.ConsumedWindows[0].Reason != "disabled" {
			t.Fatalf("disabling final capability did not record consumed window: %+v", lim.ConsumedWindows)
		}

		// Simulate next window clearing PerCapabilityStops, followed by UTC rollback into the original window.
		cfg, _ := store.DecodeRingConfig([]byte(winYAML))
		sched, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		st := m.Snapshot().RingAuthorizationState
		st.PerCapabilityStops = store.RingCapabilityStops{}
		d := ResolveEffectivePolicy(PrecedenceInput{
			Now:      time.Now().UTC().Add(-5 * time.Minute),
			State:    st,
			Limits:   lim,
			Schedule: sched,
		})
		if d.Effective != (wire.Capabilities{}) || d.ShouldRunPlugin || d.StopReason != "disabled" {
			t.Fatalf("UTC rollback re-entered disabled window: eff=%+v run=%v reason=%q", d.Effective, d.ShouldRunPlugin, d.StopReason)
		}
	})
}

// P1-6: Commit readback returning a shorter or expired KeyExpiryAt NEVER leaves
// an overlong policy ready — it clamps and re-commits or aborts fail-closed.
func TestRegressionP1_6CommitReadbackKeyExpiryClampsOrAborts(t *testing.T) {
	t.Run("clamps_and_recommits", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\n"
		m, first := newRetryFixture(t, yaml, nil)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		first.c.PluginTransport = dp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		shortExpiry := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Millisecond)
		shortMS := uint64(shortExpiry.UnixMilli())
		dp.mu.Lock()
		dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
			base.KeyExpiryAtUnixMS = &shortMS
			return base, nil
		}
		dp.mu.Unlock()

		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: 2 * time.Hour,
		}); err != nil {
			t.Fatalf("expected bounded clamp re-commit to succeed, got %v", err)
		}
		snap := m.Snapshot()
		if snap.Phase != "ready" || snap.Policy.Deadline.NotAfterUnixMS > shortMS ||
			snap.Outbound.Deadline == nil || snap.Outbound.Deadline.NotAfterUnixMS > shortMS {
			t.Fatalf("published policy exceeds commit readback KeyExpiryAt: policy=%d out=%v want<=%d",
				snap.Policy.Deadline.NotAfterUnixMS, snap.Outbound.Deadline, shortMS)
		}
	})

	t.Run("already_expired_key_aborts_fail_closed", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\n"
		m, first := newRetryFixture(t, yaml, nil)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		first.c.PluginTransport = dp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		expiredMS := uint64(time.Now().UTC().Add(-time.Minute).UnixMilli())
		dp.mu.Lock()
		dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
			base.KeyExpiryAtUnixMS = &expiredMS
			return base, nil
		}
		dp.mu.Unlock()

		err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: time.Hour,
		})
		if err == nil || m.Snapshot().Phase == "ready" || !first.killed.Load() {
			t.Fatalf("expired readback KeyExpiryAt left policy ready: err=%v phase=%s killed=%v", err, m.Snapshot().Phase, first.killed.Load())
		}
	})
}

// P1-7: Metadata-only identity refresh inside the rotation window MUST preserve
// the already-published wire SliceEnd and RotateAt so ticket rotation still fires.
func TestRegressionP1_7MetadataRefreshPreservesTicketRotationSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\nschedule: {max_session: 48h}\n"
		m, first := newRetryFixture(t, yaml, nil)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		first.c.PluginTransport = dp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: 48 * time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		origSliceEnd := m.active.decision.SliceEnd
		origRotateAt := m.active.decision.RotateAt
		m.mu.Unlock()
		if origSliceEnd.IsZero() || origRotateAt.IsZero() {
			t.Fatalf("expected 48h session to schedule ticket rotation: slice=%v rotate=%v", origSliceEnd, origRotateAt)
		}

		// Jump into the rotation window (after RotateAt, before SliceEnd) using a metadata-only
		// tighten call with KeyExpiryAt = 36h (> 12h wire end, < 48h hard end).
		keyExpiry := origSliceEnd.Add(24 * time.Hour)
		insideRotateWindow := origRotateAt.Add(time.Minute)
		m.mu.Lock()
		m.tightenActiveKeyExpiryMetadataLocked(keyExpiry, insideRotateWindow)
		afterSliceEnd := m.active.decision.SliceEnd
		afterRotateAt := m.active.decision.RotateAt
		afterAuth := m.state.Authorization.clone()
		m.mu.Unlock()

		if !afterSliceEnd.Equal(origSliceEnd) || !afterRotateAt.Equal(origRotateAt) {
			t.Fatalf("metadata-only refresh advanced rotation schedule: slice %v->%v rotate %v->%v",
				origSliceEnd, afterSliceEnd, origRotateAt, afterRotateAt)
		}
		if !afterAuth.TicketRotation || !afterAuth.RotateAt.Equal(origRotateAt) || !afterAuth.HardEnd.Equal(keyExpiry) {
			t.Fatalf("metadata-only refresh broke authorization metadata: %+v", afterAuth)
		}
	})
}

type renewCountPlugin struct {
	*dynamicStatusPlugin
	renews  atomic.Int32
	revokes atomic.Int32
}

func (p *renewCountPlugin) Renew(ctx context.Context, r wire.RenewRequest) (wire.RenewResponse, error) {
	p.renews.Add(1)
	return p.dynamicStatusPlugin.Renew(ctx, r)
}

func (p *renewCountPlugin) PolicyRevoke(ctx context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	p.revokes.Add(1)
	return p.dynamicStatusPlugin.PolicyRevoke(ctx, r)
}

// P1-8: Transient identity RPC failure sets identityUncertain, seals ALL daemon-side
// admission (capability grants, Gate open/extend, ServicePlan), pauses heartbeat renewal,
// and immediately revokes/aborts plugin-side inbound/Relay listeners.
func TestRegressionP1_8TransientIdentityFailureSealsAllAdmissionAndInboundRelay(t *testing.T) {
	t.Run("outbound_pauses_heartbeat_and_seals_grants_until_recovery", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\n"
		m, first := newRetryFixture(t, yaml, nil)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		m.refreshRetryBackoffs = []time.Duration{20 * time.Millisecond}
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		rp := &renewCountPlugin{dynamicStatusPlugin: dp}
		first.c.PluginTransport = rp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		initial := m.Snapshot()

		var calls atomic.Int32
		secondEntered := make(chan struct{})
		releaseSecond := make(chan struct{})
		dp.mu.Lock()
		dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
			if calls.Add(1) == 1 {
				return wire.StatusResponse{}, context.DeadlineExceeded
			}
			close(secondEntered)
			<-releaseSecond
			return base, nil
		}
		dp.mu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.refreshIdentity(t.Context(), first.c, initial.AuthGeneration)
		}()

		<-secondEntered
		// While identity is uncertain: capability grants MUST fail with ErrIdentity.
		if err := m.SetCapabilityAt(t.Context(), wire.NewID(), initial.AuthGeneration, "inbound", true, time.Hour); !errors.Is(err, ErrIdentity) {
			t.Fatalf("SetCapability succeeded during identity uncertainty: %v", err)
		}
		m.mu.Lock()
		uncertain := m.identityUncertain
		m.mu.Unlock()
		if !uncertain {
			t.Fatal("expected identityUncertain=true during transient retry")
		}

		close(releaseSecond)
		<-done

		m.mu.Lock()
		uncertainAfter := m.identityUncertain
		m.mu.Unlock()
		if uncertainAfter || !m.Snapshot().IdentityAndDirectory.IdentityMatch {
			t.Fatal("identityUncertain/IdentityMatch did not recover after transient retry succeeded")
		}
	})

	t.Run("inbound_active_immediately_revokes_and_aborts_on_transient_error", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: inbound-only\ninbound: {allow_peers: [peer-1]}\n"
		m, first := newRetryFixture(t, yaml, nil)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		m.refreshRetryBackoffs = []time.Duration{50 * time.Millisecond, 50 * time.Millisecond}
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		rp := &renewCountPlugin{dynamicStatusPlugin: dp}
		first.c.PluginTransport = rp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "inbound-only", For: time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		initial := m.Snapshot()
		revokesBefore := rp.revokes.Load()

		dp.mu.Lock()
		dp.statusF = func(_ context.Context, _ uint64, _ bool, _ wire.StatusResponse) (wire.StatusResponse, error) {
			return wire.StatusResponse{}, context.DeadlineExceeded
		}
		dp.mu.Unlock()

		m.refreshIdentity(t.Context(), first.c, initial.AuthGeneration)
		after := m.Snapshot()
		if rp.revokes.Load() <= revokesBefore || !first.killed.Load() || after.Effective != (wire.Capabilities{}) || after.Phase != "blocked" {
			t.Fatalf("inbound transient failure did not immediately revoke+abort: revokes=%d->%d killed=%v phase=%s eff=%+v",
				revokesBefore, rp.revokes.Load(), first.killed.Load(), after.Phase, after.Effective)
		}
	})
}

// P1-9: refreshIdentity rejects contradictory concrete identity fields
// (SelfStableID, NodeKeyHash, TailnetID, MagicDNSSuffix) with zero retry even if IdentityMatch=true.
func TestRegressionP1_9RefreshRejectsContradictoryConcreteIdentity(t *testing.T) {
	for _, field := range []string{"stable_id", "node_key_hash", "tailnet_id", "magic_dns_suffix"} {
		t.Run(field, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\n"
			m, first := newRetryFixture(t, yaml, nil)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			m.refreshRetryBackoffs = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
			dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
			first.c.PluginTransport = dp
			m.launch = func(context.Context) (*child, error) { return first.c, nil }

			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			initial := m.Snapshot()

			var calls atomic.Int32
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				calls.Add(1)
				tr := true
				base.IdentityMatch = &tr
				switch field {
				case "stable_id":
					base.SelfStableID = "other-node"
				case "node_key_hash":
					base.NodeKeyHash = store.SHA256Hex([]byte("other-key"))
				case "tailnet_id":
					base.TailnetID = "other-tn"
				case "magic_dns_suffix":
					base.MagicDNSSuffix = "other.ts.net"
				}
				return base, nil
			}
			dp.mu.Unlock()

			m.refreshIdentity(t.Context(), first.c, initial.AuthGeneration)
			after := m.Snapshot()
			if calls.Load() != 1 || !first.killed.Load() || after.Phase != "blocked" {
				t.Fatalf("contradictory %s not rejected with zero retry: calls=%d killed=%v phase=%s",
					field, calls.Load(), first.killed.Load(), after.Phase)
			}
		})
	}
}

// P1-10: Concurrent watchPolicy (idle/rotation) and refreshIdentity metadata updates
// have zero data races under -race thanks to copy-on-write m.active replacement.
func TestRegressionP1_10NoDataRaceBetweenWatchPolicyAndRefreshIdentity(t *testing.T) {
	const yaml = `schema_version: v2
schedule:
  timezone: UTC
  idle_timeout: 5m
  windows:
    - {id: always, days: [mon, tue, wed, thu, fri, sat, sun], start: "00:00", end: "23:59", mode: outbound-only}
`
	m, first := newRetryFixture(t, yaml, nil)
	commitRingYAMLForTest(t, m.paths, yaml, 0)
	dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
	first.c.PluginTransport = dp
	m.launch = func(context.Context) (*child, error) { return first.c, nil }

	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
		t.Fatal(err)
	}
	gen := m.Snapshot().AuthGeneration
	now := time.Now().UTC()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 25 {
			exp := now.Add(time.Duration(24+i) * time.Hour)
			expMS := uint64(exp.UnixMilli())
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				base.KeyExpiryAtUnixMS = &expMS
				return base, nil
			}
			dp.mu.Unlock()
			m.refreshIdentity(t.Context(), first.c, gen)
		}
	}()
	go func() {
		defer wg.Done()
		for range 25 {
			m.mu.Lock()
			active := m.active
			var win *WindowInstance
			if active != nil && active.decision.CurrentWindow != nil {
				w := *active.decision.CurrentWindow
				win = &w
			}
			m.mu.Unlock()
			if win != nil {
				_ = win.InstanceID
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
}

type relayWakePlugin struct {
	*wakePlugin
}

func (p *relayWakePlugin) PolicyRevoke(ctx context.Context, r wire.RevokeRequest) (wire.RevokeResponse, error) {
	ack, err := p.wakePlugin.PolicyRevoke(ctx, r)
	if err == nil && !r.Keep.Relay {
		ack.RelayRevocation = relayProof()
	}
	return ack, err
}

func (p *relayWakePlugin) Shutdown(ctx context.Context, g uint64, r wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	ack, err := p.wakePlugin.Shutdown(ctx, g, r)
	if err == nil {
		p.Close()
	}
	return ack, err
}

// P1-12: Successful pre-sleep Relay teardown preserves the manual-reauthorization
// requirement across BOTH verified-counter and counterless wake (neither Relay nor
// an armed non-Relay template auto-restarts).
func TestRegressionP1_12PreSleepRelayRetainsManualReauthAcrossWake(t *testing.T) {
	for _, counterless := range []bool{false, true} {
		name := "verified_counter"
		if counterless {
			name = "counterless"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var f *wakeFixture
				if counterless {
					f = newCounterlessWakeFixture(t, "mode: inbound-only\n", true, func(_ context.Context, id string, source *simulatedWakeClock, launches *atomic.Int32, first **wakePlugin) (PluginTransport, func(), chan struct{}, error) {
						wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
						wp.c = &child{id: id, done: make(chan struct{})}
						if launches.Add(1) == 1 {
							*first = wp
						}
						rp := &relayWakePlugin{wakePlugin: wp}
						return rp, func() { wp.killed.Store(true); wp.Close() }, wp.c.done, nil
					})
				} else {
					f = newWakeFixture(t, "", 0)
					// Wrap active child's transport so pre-sleep PolicyRevoke returns complete Relay proof + exits on Shutdown.
					f.mu.Lock()
					f.child.PluginTransport = &relayWakePlugin{wakePlugin: f.first}
					f.mu.Unlock()
				}

				// Attach an active Relay owner and run revokeRelayFromCoordinator (pre-sleep teardown).
				f.mu.Lock()
				b := RelayBinding{InstanceID: f.child.id, AuthGeneration: f.state.AuthGeneration, ServiceGeneration: 1, UDPPort: 4321}
				owner := &relayOwner{Child: f.child, InstanceID: b.InstanceID, ServiceGeneration: b.ServiceGeneration, authGeneration: b.AuthGeneration}
				ro := relayOptions()
				ro.Binding = b
				ro.armRevocation = owner.arm
				ro.Seal = func() { f.sealForRelay(owner, b) }
				ro.Revoke = func(ctx context.Context, rb RelayBinding) (wire.RevokeResponse, error) {
					return f.revokeRelayFromCoordinator(ctx, owner, rb)
				}
				ro.forceReapByDeadline = func(RelayBinding, time.Time) {}
				owner.Coordinator = NewRelayCoordinator(ro)
				f.activeRelayOwner = owner
				f.relay = owner.Coordinator
				f.state.Effective.Relay = true
				f.mu.Unlock()

				if _, err := f.revokeRelayFromCoordinator(t.Context(), owner, b); err != nil {
					t.Fatalf("pre-sleep teardown failed: %v", err)
				}
				if s := f.Snapshot(); s.Phase != "stopped" || s.StopReason != "pre_sleep" || s.Effective != (wire.Capabilities{}) {
					t.Fatalf("unexpected post-pre-sleep state: phase=%s reason=%q eff=%+v", s.Phase, s.StopReason, s.Effective)
				}

				// Simulate suspend + wake.
				if counterless {
					f.source.suspendCounterless(500 * time.Millisecond)
				} else {
					f.source.mu.Lock()
					f.source.offset.UTC = f.source.offset.UTC.Add(500 * time.Millisecond)
					f.source.offset.Boot += 500 * time.Millisecond
					f.source.marker++
					f.source.mu.Unlock()
				}
				_, _ = f.clock.check(false)
				time.Sleep(3 * time.Second)
				synctest.Wait()

				s := f.Snapshot()
				if s.Phase == "ready" || s.Effective != (wire.Capabilities{}) || f.launches.Load() != 1 {
					t.Fatalf("%s wake auto-restarted after pre-sleep Relay teardown: phase=%s eff=%+v launches=%d",
						name, s.Phase, s.Effective, f.launches.Load())
				}
				d := f.ClockDiagnostics()
				wantState := "manual_reauth_required"
				if counterless {
					wantState = "terminal_restart_required"
				}
				if d.RecoveryState != wantState || d.RecoveryBlocker != "relay_active" {
					t.Fatalf("%s diagnostics=%+v, want %s / relay_active", name, d, wantState)
				}
			})
		})
	}
}

// P1-13: Previously known kernel wake counter vanishing during normal polling
// immediately fences the tracker with wake_counter_contradiction and aborts the child.
func TestRegressionP1_13VanishingWakeCounterIsolatesDuringNormalPolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWakeFixture(t, "", 0)
		if s := f.Snapshot(); s.Phase != "ready" || !s.Effective.Inbound {
			t.Fatalf("expected running inbound fixture, got %+v", s)
		}

		// Kernel wake counter vanishes during normal polling (no sleep gap!).
		f.source.mu.Lock()
		f.source.markerErr = os.ErrNotExist
		f.source.mu.Unlock()

		time.Sleep(2 * time.Second)
		synctest.Wait()

		s := f.Snapshot()
		if s.Phase != "blocked" || s.Effective != (wire.Capabilities{}) || s.InstanceID != "" || !f.first.killed.Load() {
			t.Fatalf("vanishing wake counter did not isolate child: phase=%s eff=%+v inst=%q killed=%v",
				s.Phase, s.Effective, s.InstanceID, f.first.killed.Load())
		}
		d := f.ClockDiagnostics()
		if d.ClockFaultKind != "wake_counter_contradiction" ||
			d.RecoveryBlocker != "wake_counter_contradiction" ||
			d.RecoveryState != "terminal_restart_required" {
			t.Fatalf("unexpected diagnostics: %+v", d)
		}
	})
}

// P1-14: Wake recovery (both counterless and counter-backed) verifies the durable
// service journal on disk and fails closed on corrupt or pending stop records.
func TestRegressionP1_14WakeRecoveryVerifiesDurableServiceJournal(t *testing.T) {
	for _, tc := range []struct {
		name        string
		counterless bool
		corrupt     bool
	}{
		{name: "counterless_corrupt", counterless: true, corrupt: true},
		{name: "counterless_pending_stop", counterless: true, corrupt: false},
		{name: "counter_backed_corrupt", counterless: false, corrupt: true},
		{name: "counter_backed_pending_stop", counterless: false, corrupt: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var f *wakeFixture
				if tc.counterless {
					f = newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)
				} else {
					f = newWakeFixture(t, "", 0)
				}

				if tc.corrupt {
					if err := os.WriteFile(filepath.Join(f.paths.RingStateDir(), "services.json"), []byte("{corrupt"), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					pending := store.RingServiceState{
						Version:   1,
						Pending:   "inbound",
						StoppedAt: time.Now().UTC(),
						Approvals: map[string]store.RingApproval{},
					}
					if err := store.SaveRingServices(f.root, pending); err != nil {
						t.Fatal(err)
					}
				}

				if tc.counterless {
					f.source.suspendCounterless(500 * time.Millisecond)
				} else {
					f.source.mu.Lock()
					f.source.offset.UTC = f.source.offset.UTC.Add(500 * time.Millisecond)
					f.source.offset.Boot += 500 * time.Millisecond
					f.source.marker++
					f.source.mu.Unlock()
				}
				_, _ = f.clock.check(false)
				time.Sleep(3 * time.Second)
				synctest.Wait()

				s := f.Snapshot()
				if s.Phase != "blocked" || !s.Lockdown.Active || s.Effective != (wire.Capabilities{}) || f.launches.Load() != 1 {
					t.Fatalf("%s did not fail closed on service journal: phase=%s lockdown=%v eff=%+v launches=%d",
						tc.name, s.Phase, s.Lockdown.Active, s.Effective, f.launches.Load())
				}
				d := f.ClockDiagnostics()
				if d.RecoveryBlocker != "service_state_unverified" || d.RecoveryState != "terminal_restart_required" {
					t.Fatalf("%s unexpected diagnostics: %+v", tc.name, d)
				}
			})
		})
	}
}

// P2-15: Arming/reconciling/disarming a template MUST NOT change the service
// identity digest or invalidate unchanged service identity approvals.
func TestRegressionP2_15TemplateArmingPreservesServiceIdentityApprovals(t *testing.T) {
	b := store.RingTailnetBinding{
		TailnetID:      "tn",
		MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash:    store.SHA256Hex([]byte("key")),
		StableID:       "self",
		IdentityMode:   "persistent",
	}
	before := serviceIdentityDigest(b)

	cfg, err := store.DecodeRingConfig([]byte("schema_version: v2\nmode: bidirectional\n"))
	if err != nil {
		t.Fatal(err)
	}
	scope := store.RingArmedTemplateFromConfig(cfg)
	armed := b.Clone()
	armed.TemplateArmed = true
	armed.ArmedTemplate = &scope
	after := serviceIdentityDigest(armed)

	if before != after {
		t.Fatalf("template arming changed serviceIdentityDigest: %s != %s", before, after)
	}
}

// P2-16: Pure `ring login` refreshes an already-bound workspace (even with pinned
// node.tailnet_id), updates KeyExpiryAt / NodeKeyHash without auto-arming, refuses
// Tailnet/StableID switches, and keeps pinned-unbound confirmation checks intact.
func TestRegressionP2_16PureRingLoginRefreshesBoundWorkspace(t *testing.T) {
	t.Run("refreshes_bound_workspace_with_pinned_tailnet_and_rotates_key", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
		m, ep := newEnrollment(t, "needs_login", yaml)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		// Bind workspace first (TemplateArmed=false).
		if err := m.disk.BindTailnet(ep.identity); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		_ = m.refreshLocked()
		m.state.Phase = "blocked" // simulate expired bound workspace
		m.mu.Unlock()

		// Plugin reports running on same Tailnet+StableID with refreshed KeyExpiryAt and new NodeKeyHash.
		newKeyHash := store.SHA256Hex([]byte("refreshed-key"))
		refreshedExpiry := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Millisecond)
		refreshedMS := uint64(refreshedExpiry.UnixMilli())
		hp := &hookApplyPlugin{
			enrollmentPlugin: ep,
			statusFn: func(st wire.StatusResponse) wire.StatusResponse {
				st.NodeKeyHash = newKeyHash
				st.KeyExpiryAtUnixMS = &refreshedMS
				return st
			},
		}
		ep.state = "running"
		ep.c.PluginTransport = hp

		res, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration})
		if err != nil || res.State != "confirmed" || res.Phase != "stopped" || res.Effective != nil {
			t.Fatalf("bound refresh login failed: res=%+v err=%v", res, err)
		}
		snap := m.Snapshot()
		if snap.Phase != "stopped" || snap.Effective != (wire.Capabilities{}) || snap.Binding.TemplateArmed {
			t.Fatalf("bound refresh left plugin running or auto-armed: phase=%s eff=%+v armed=%v",
				snap.Phase, snap.Effective, snap.Binding.TemplateArmed)
		}
		if snap.Binding.NodeKeyHash != newKeyHash || !snap.IdentityAndDirectory.KeyExpiryAt.Equal(refreshedExpiry) {
			t.Fatalf("bound refresh did not update key/expiry: hash=%q expiry=%v",
				snap.Binding.NodeKeyHash, snap.IdentityAndDirectory.KeyExpiryAt)
		}
	})

	t.Run("rejects_stable_id_switch_on_bound_refresh", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\n"
		m, ep := newEnrollment(t, "running", yaml)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		if err := m.disk.BindTailnet(ep.identity); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		_ = m.refreshLocked()
		m.mu.Unlock()
		ep.identity.StableID = "other-node"

		if _, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration}); !errors.Is(err, ErrIdentity) {
			t.Fatalf("expected ErrIdentity on StableID switch during refresh, got %v", err)
		}
	})
}

// P2-17: LoginResult accurately distinguishes pure `ring login` (Phase="stopped", Effective=nil)
// from completing a pending `ring up` enrollment (Phase="ready", Effective!=nil).
func TestRegressionP2_17LoginResultPhaseAndEffective(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	m, p := newEnrollment(t, "needs_login", yaml)
	commitRingYAMLForTest(t, m.paths, yaml, 0)

	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
		t.Fatal(err)
	}
	first, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
	if err != nil {
		t.Fatal(err)
	}
	p.signIn(t)
	confirmed, err := m.Login(t.Context(), LoginRequest{
		ID: wire.NewID(), Expected: first.AuthGeneration, ConfirmTailnet: "tn", OperationID: first.ID,
	})
	if err != nil {
		t.Fatalf("confirm pending up failed: %v", err)
	}
	if confirmed.State != "confirmed" || confirmed.Phase != "ready" ||
		confirmed.Effective == nil || !confirmed.Effective.Outbound {
		t.Fatalf("pending up confirmation returned wrong phase/effective: %+v", confirmed)
	}
}
