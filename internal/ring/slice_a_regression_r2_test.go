package ring

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// A-P1-1: Standalone pure AuthN `ring login` on a previously armed workspace
// must atomically clear TemplateArmed / ArmedTemplate / ArmedCommitRevision on
// both same-key re-login and rotated-key refresh so baseline never auto-starts.
func TestRegressionR2_A_P1_1_PureLoginAtomicallyDisarmsArmedTemplate(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	for _, rotateKey := range []bool{false, true} {
		name := "same_key"
		if rotateKey {
			name = "rotated_key"
		}
		t.Run(name, func(t *testing.T) {
			m, ep := newEnrollment(t, "running", yaml)
			cfg, commit := commitRingYAMLForTest(t, m.paths, yaml, 0)
			if err := m.disk.BindTailnet(ep.identity); err != nil {
				t.Fatal(err)
			}
			if err := m.disk.ArmTemplate(ep.identity, store.RingArmedTemplateFromConfig(cfg), commit.Revision); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			if err := m.refreshLocked(); err != nil {
				m.mu.Unlock()
				t.Fatal(err)
			}
			m.state.Phase = "blocked"
			m.mu.Unlock()

			wantKey := ep.identity.NodeKeyHash
			if rotateKey {
				wantKey = store.SHA256Hex([]byte("rotated-login-key"))
			}
			hp := &hookApplyPlugin{
				enrollmentPlugin: ep,
				statusFn: func(st wire.StatusResponse) wire.StatusResponse {
					st.NodeKeyHash = wantKey
					return st
				},
			}
			ep.c.PluginTransport = hp

			res, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration})
			if err != nil || res.State != "confirmed" || res.Phase != "stopped" || res.Effective != nil {
				t.Fatalf("pure login failed: res=%+v err=%v", res, err)
			}

			snap := m.Snapshot()
			if snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil || snap.Binding.ArmedCommitRevision != 0 {
				t.Fatalf("pure login preserved armed template: %+v", snap.Binding)
			}
			if snap.Binding.NodeKeyHash != wantKey {
				t.Fatalf("NodeKeyHash = %q, want %q", snap.Binding.NodeKeyHash, wantKey)
			}

			// Verify persisted binding on disk is disarmed and baseline() does not auto-start.
			diskSnap, err := m.disk.Snapshot()
			if err != nil || diskSnap.Binding.TemplateArmed || diskSnap.Binding.ArmedTemplate != nil || diskSnap.Binding.ArmedCommitRevision != 0 {
				t.Fatalf("disk binding not disarmed: %+v err=%v", diskSnap.Binding, err)
			}
			var launches atomic.Int32
			m.launch = func(context.Context) (*child, error) {
				launches.Add(1)
				return limitsPlugin().c, nil
			}
			m.baseline(m.Snapshot().AuthGeneration)
			if launches.Load() != 0 || m.Snapshot().Phase != "stopped" {
				t.Fatalf("baseline auto-started after pure login: launches=%d phase=%s", launches.Load(), m.Snapshot().Phase)
			}
		})
	}
}

// A-P1-2: Interrupted CommitRingConfig -> InstallCommittedConfig across A -> B -> A
// must not bypass the monotone ArmedTemplate ceiling.
func TestRegressionR2_A_P1_2_InterruptedCommitABACannotBypassArmedCeiling(t *testing.T) {
	const yamlA = "schema_version: v2\nmode: bidirectional\n"
	const yamlB = "schema_version: v2\nmode: outbound-only\n"

	t.Run("startup_disarms_when_yaml_reverted_to_A_after_uninstalled_commit_B", func(t *testing.T) {
		m, first := newRetryFixture(t, yamlA, nil)
		cfgA, commitA := commitRingYAMLForTest(t, m.paths, yamlA, 0)
		m.launch = func(context.Context) (*child, error) { return first.c, nil }
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		if snap := m.Snapshot(); !snap.Binding.TemplateArmed || snap.Binding.ArmedCommitRevision != commitA.Revision {
			t.Fatalf("expected armed at rev %d, got %+v", commitA.Revision, snap.Binding)
		}
		if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
			t.Fatal(err)
		}

		// Commit B (rev 2) on disk WITHOUT InstallCommittedConfig (simulated crash).
		_, _ = commitRingYAMLForTest(t, m.paths, yamlB, 1)

		// Before restart, user edits ring.yaml back to A (so ring.yaml != committed B digest).
		cfgRoot, err := store.OpenRoot(m.paths.ConfigDir, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(yamlA), store.PrivateFileMode); err != nil {
			cfgRoot.Close()
			t.Fatal(err)
		}
		cfgRoot.Close()
		_ = m.Shutdown(t.Context())

		// Restart daemon: NewManager observes commit rev 2 > armedRev 1 with non-matching ring.yaml -> MUST disarm fail-closed!
		restarted, err := NewManager(m.paths, m.root, Options{Clock: virtualClock{time.Now()}})
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Shutdown(context.Background())

		snap := restarted.Snapshot()
		if snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil || snap.Binding.ArmedCommitRevision != 0 {
			t.Fatalf("startup failed to disarm on unreconciled commit rev 2 with reverted yaml A: %+v", snap.Binding)
		}

		// Even after committing A as rev 3, baseline must NOT auto-start bidirectional template A.
		_, commitA3 := commitRingYAMLForTest(t, restarted.paths, yamlA, 2)
		if err := restarted.InstallCommittedConfig(t.Context(), cfgA, nil, ConfigCommitReceipt{Revision: commitA3.Revision, Digest: commitA3.Digest}); err != nil {
			t.Fatal(err)
		}
		if restarted.Snapshot().Binding.TemplateArmed {
			t.Fatal("committing A at rev 3 re-armed template without fresh ring up")
		}
		var launches atomic.Int32
		restarted.launch = func(context.Context) (*child, error) {
			launches.Add(1)
			return limitsPlugin().c, nil
		}
		restarted.baseline(restarted.Snapshot().AuthGeneration)
		if launches.Load() != 0 {
			t.Fatalf("baseline auto-started after interrupted A->B->A: launches=%d", launches.Load())
		}
	})

	t.Run("install_disarms_when_commit_revision_jumps_over_unreconciled_B", func(t *testing.T) {
		m, first := newRetryFixture(t, yamlA, nil)
		cfgA, commitA := commitRingYAMLForTest(t, m.paths, yamlA, 0)
		m.launch = func(context.Context) (*child, error) { return first.c, nil }
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
			t.Fatal(err)
		}
		if m.Snapshot().Binding.ArmedCommitRevision != commitA.Revision {
			t.Fatalf("expected ArmedCommitRevision=%d, got %d", commitA.Revision, m.Snapshot().Binding.ArmedCommitRevision)
		}

		// Commit B (rev 2) then A (rev 3) directly on disk without reconciling rev 2.
		_, _ = commitRingYAMLForTest(t, m.paths, yamlB, 1)
		_, commitA3 := commitRingYAMLForTest(t, m.paths, yamlA, 2)

		// InstallCommittedConfig for rev 3 sees rev 3 > armedRev+1 (2) -> fail-closed disarm!
		if err := m.InstallCommittedConfig(t.Context(), cfgA, nil, ConfigCommitReceipt{Revision: commitA3.Revision, Digest: commitA3.Digest}); err != nil {
			t.Fatal(err)
		}
		snap := m.Snapshot()
		if snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil || snap.Binding.ArmedCommitRevision != 0 {
			t.Fatalf("InstallCommittedConfig did not disarm after skipped rev 2: %+v", snap.Binding)
		}
	})
}

// A-P1-3: Policy commit readback must verify concrete identity fields via
// statusMatchesBinding before releasing stops, arming template, or entering ready.
func TestRegressionR2_A_P1_3_CommitReadbackConcreteIdentityMismatchAborts(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	fields := []struct {
		name   string
		mutate func(*wire.StatusResponse)
	}{
		{name: "node_key_hash", mutate: func(st *wire.StatusResponse) { st.NodeKeyHash = store.SHA256Hex([]byte("spoofed-key")) }},
		{name: "self_stable_id", mutate: func(st *wire.StatusResponse) { st.SelfStableID = "spoofed-node" }},
		{name: "tailnet_id", mutate: func(st *wire.StatusResponse) { st.TailnetID = "spoofed-tailnet" }},
		{name: "magic_dns_suffix", mutate: func(st *wire.StatusResponse) { st.MagicDNSSuffix = "evil.ts.net" }},
	}

	for _, tc := range fields {
		t.Run(tc.name, func(t *testing.T) {
			m, ep := newEnrollment(t, "running", yaml)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			if err := m.disk.BindTailnet(ep.identity); err != nil {
				t.Fatal(err)
			}
			// Persist an active ManualStop so we verify commit readback mismatch never releases it.
			if err := m.disk.SetManualStop(store.RingStop{Active: true, Reason: "manual", RecordedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			if err := m.refreshLocked(); err != nil {
				m.mu.Unlock()
				t.Fatal(err)
			}
			m.mu.Unlock()

			var commits atomic.Int32
			hp := &hookApplyPlugin{
				enrollmentPlugin: ep,
				onCommit: func() {
					commits.Add(1)
				},
				statusFn: func(st wire.StatusResponse) wire.StatusResponse {
					if commits.Load() > 0 {
						// Plugin still claims IdentityMatch=true while returning a mismatched concrete identity field.
						match := true
						st.IdentityMatch = &match
						tc.mutate(&st)
					}
					return st
				},
			}
			ep.c.PluginTransport = hp

			err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true})
			if !errors.Is(err, ErrIdentity) {
				t.Fatalf("commit readback %s mismatch: got err=%v, want ErrIdentity", tc.name, err)
			}
			snap := m.Snapshot()
			if snap.Phase == "ready" || snap.Effective != (wire.Capabilities{}) {
				t.Fatalf("mismatch entered ready: phase=%s eff=%+v", snap.Phase, snap.Effective)
			}
			if !snap.ManualStop.Active {
				t.Fatal("commit readback mismatch released ManualStop protection")
			}
			if snap.Binding.TemplateArmed {
				t.Fatal("commit readback mismatch persisted TemplateArmed=true")
			}
		})
	}
}

// A-P1-4: Ticket rotation on an 18h session when UTC cumulatively lags Boot by 1s
// (within ClockTolerance) must tighten limits.json and preserve the same-boot
// boot_deadline_ns anchor without slipping 1s past the original authorization.
func TestRegressionR2_A_P1_4_TicketRotationPreservesSameBootAnchor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBoundedWakeFixture(t, "schedule: {max_session: 48h}\n")
		f.bootID = func() (string, error) { return "boot-A", nil }
		startSample, err := f.source.Sample()
		if err != nil {
			t.Fatal(err)
		}
		t0 := startSample.UTC

		if err := f.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: 18 * time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		limBefore := readLimits(t, f.Manager)
		if limBefore.Session.BootID != "boot-A" || limBefore.Session.BootDeadlineNS <= 0 {
			t.Fatalf("unexpected initial limits: %+v", limBefore.Session)
		}
		origBootDeadline := time.Duration(limBefore.Session.BootDeadlineNS)
		genBefore := f.Snapshot().AuthGeneration

		// Advance smoothly to 10s before RotateAt (keeping heartbeats healthy).
		advanceWakeClockTo(t, f, t0.Add(ContinuousSlice-RotateEarly-10*time.Second))

		// Introduce cumulative 1s UTC lag behind Boot (within 2s ClockTolerance).
		f.source.mu.Lock()
		f.source.offset.UTC = f.source.offset.UTC.Add(-time.Second)
		f.source.mu.Unlock()

		// Cross RotateAt so real watchPolicy triggers rotate().
		advanceWakeClockTo(t, f, t0.Add(ContinuousSlice-RotateEarly+2*time.Second))

		snap := f.Snapshot()
		if snap.AuthGeneration != genBefore+1 || snap.Phase != "ready" || !snap.Effective.Outbound || snap.Outbound.Deadline == nil {
			t.Fatalf("rotation did not complete cleanly: gen=%d->%d phase=%s eff=%+v", genBefore, snap.AuthGeneration, snap.Phase, snap.Effective)
		}

		// Wire deadline and persisted limits.json UTC deadline must both be tightened by 1s.
		wantUTC := t0.Add(18*time.Hour - time.Second)
		if snap.Outbound.Deadline.NotAfterUnixMS > uint64(wantUTC.UnixMilli()) {
			t.Fatalf("rotated wire deadline slipped past boot anchor: got=%d want<=%d",
				snap.Outbound.Deadline.NotAfterUnixMS, uint64(wantUTC.UnixMilli()))
		}
		limAfter := readLimits(t, f.Manager)
		if limAfter.Session.Deadline.After(wantUTC) || limAfter.Session.BootDeadlineNS > int64(origBootDeadline) {
			t.Fatalf("limits.json slipped past boot anchor: %+v wantUTC<=%v wantBoot<=%d",
				limAfter.Session, wantUTC, int64(origBootDeadline))
		}

		// Daemon in-memory boot deadline must NEVER slip past the original boot_deadline_ns.
		f.mu.Lock()
		boundOut := f.bounds["outbound"]
		boundSess := f.bounds["session"]
		f.mu.Unlock()
		if boundOut.boot > origBootDeadline || boundSess.boot > origBootDeadline {
			t.Fatalf("rebound boot deadline slipped past original authorization: out=%v sess=%v orig=%v",
				boundOut.boot, boundSess.boot, origBootDeadline)
		}
	})
}

// A-P1-5: KeyExpiryAt tightening in refreshIdentity must persist monotonically to
// limits.json (both UTC Deadline and same-boot BootDeadlineNS) so a subsequent
// refresh returning a later KeyExpiryAt cannot relax hard_end back to 48h.
func TestRegressionR2_A_P1_5_KeyExpiryTightenPersistsMonotonicallyAcrossRefreshes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBoundedWakeFixture(t, "schedule: {max_session: 72h}\n")
		f.bootID = func() (string, error) { return "boot-A", nil }
		startSample, err := f.source.Sample()
		if err != nil {
			t.Fatal(err)
		}
		t0 := startSample.UTC

		var keyExpiryMS atomic.Uint64
		keyExpiryMS.Store(uint64(t0.Add(72 * time.Hour).UnixMilli()))
		dp := &dynamicStatusPlugin{
			retryTestPluginStateful: &retryTestPluginStateful{},
			statusF: func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				ms := keyExpiryMS.Load()
				base.KeyExpiryAtUnixMS = &ms
				return base, nil
			},
		}
		dp.c = &child{PluginTransport: dp, id: wire.NewID(), done: make(chan struct{}), kill: dp.Close}
		f.first = &wakePlugin{retryTestPluginStateful: dp.retryTestPluginStateful, clock: f.source}
		f.launch = func(context.Context) (*child, error) { return dp.c, nil }

		if err := f.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: 48 * time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		limInit := readLimits(t, f.Manager)
		wantHardEnd := t0.Add(20 * time.Hour).Truncate(time.Millisecond)
		wantBootNS := limInit.Session.BootDeadlineNS - int64(28*time.Hour)

		// 1st refresh at t0+1h: KeyExpiryAt tightens to t0+20h (> 12h wire ticket, < 48h session).
		advanceWakeClockTo(t, f, t0.Add(time.Hour))
		keyExpiryMS.Store(uint64(wantHardEnd.UnixMilli()))
		f.refreshIdentity(t.Context(), dp.c, f.Snapshot().AuthGeneration)

		lim1 := readLimits(t, f.Manager)
		if !lim1.Session.Deadline.Equal(wantHardEnd) || lim1.Session.BootDeadlineNS > wantBootNS+int64(2*time.Millisecond) {
			t.Fatalf("1st refresh did not monotonically tighten limits.json: got=%+v wantUTC=%v wantBootNS<=%d",
				lim1.Session, wantHardEnd, wantBootNS)
		}
		if snap := f.Snapshot(); !snap.Authorization.HardEnd.Equal(wantHardEnd) {
			t.Fatalf("1st refresh Authorization.HardEnd = %v, want %v", snap.Authorization.HardEnd, wantHardEnd)
		}

		// 2nd refresh at t0+2h: KeyExpiryAt relaxes back to t0+60h -> limits.json and HardEnd MUST stay at 20h!
		advanceWakeClockTo(t, f, t0.Add(2*time.Hour))
		keyExpiryMS.Store(uint64(t0.Add(60 * time.Hour).UnixMilli()))
		f.refreshIdentity(t.Context(), dp.c, f.Snapshot().AuthGeneration)

		lim2 := readLimits(t, f.Manager)
		if !lim2.Session.Deadline.Equal(wantHardEnd) || lim2.Session.BootDeadlineNS != lim1.Session.BootDeadlineNS {
			t.Fatalf("2nd refresh relaxed limits.json: got=%+v want=%+v", lim2.Session, lim1.Session)
		}
		if snap := f.Snapshot(); !snap.Authorization.HardEnd.Equal(wantHardEnd) {
			t.Fatalf("2nd refresh relaxed Authorization.HardEnd to %v, want %v", snap.Authorization.HardEnd, wantHardEnd)
		}

		// Ticket rotation at 11h45m must cap the rotated ticket at 20h (never 48h).
		advanceWakeClockTo(t, f, t0.Add(ContinuousSlice-RotateEarly+time.Second))

		rot := f.Snapshot()
		if rot.Outbound.Deadline == nil || rot.Outbound.Deadline.NotAfterUnixMS != uint64(wantHardEnd.UnixMilli()) ||
			!rot.Authorization.HardEnd.Equal(wantHardEnd) {
			t.Fatalf("rotation after relaxed KeyExpiryAt exceeded persisted 20h ceiling: dl=%+v auth=%+v",
				rot.Outbound.Deadline, rot.Authorization)
		}
	})
}

// A-P1-6: Relay pre_sleep ManualStop protection must survive daemon restart and
// MUST NOT be auto-released by schedule window rollover.
func TestRegressionR2_A_P1_6_RelayPreSleepSurvivesDaemonRestartAndWindowRollover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const winYAML = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - id: win1
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "09:00"
      end: "10:00"
      outbound: true
    - id: win2
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "11:00"
      end: "12:00"
      outbound: true
`
		tWin1 := time.Date(2027, 1, 4, 9, 30, 0, 0, time.UTC) // inside window 1
		clk1 := &diagClock{sample: ClockSample{UTC: tWin1, Monotonic: 10 * time.Second, Boot: 10 * time.Second}}
		m, _ := newRetryFixture(t, winYAML, nil)
		cfg, commit := commitRingYAMLForTest(t, m.paths, winYAML, 0)
		_ = m.Shutdown(t.Context())

		var err error
		m, err = NewManager(m.paths, m.root, Options{Clock: clk1})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.disk.ArmTemplate(m.Snapshot().Binding, store.RingArmedTemplateFromConfig(cfg), commit.Revision); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		_ = m.refreshLocked()
		m.mu.Unlock()

		// Launch child wrapped in relayWakePlugin so revokeRelayFromCoordinator completes 3-way proof.
		source := &simulatedWakeClock{start: time.Now(), offset: clk1.sample, marker: 1}
		wp := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source, entered: make(chan struct{}), release: make(chan struct{})}
		wp.c = &child{id: wire.NewID(), done: make(chan struct{}), kill: wp.Close}
		rp := &relayWakePlugin{wakePlugin: wp}
		wp.c.PluginTransport = rp
		m.launch = func(context.Context) (*child, error) { return wp.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true}); err != nil {
			t.Fatal(err)
		}

		// Attach active Relay owner and execute pre-sleep revocation.
		m.mu.Lock()
		b := RelayBinding{InstanceID: m.child.id, AuthGeneration: m.state.AuthGeneration, ServiceGeneration: 1, UDPPort: 4321}
		owner := &relayOwner{Child: m.child, InstanceID: b.InstanceID, ServiceGeneration: b.ServiceGeneration, authGeneration: b.AuthGeneration}
		ro := relayOptions()
		ro.Binding = b
		ro.armRevocation = owner.arm
		ro.Seal = func() { m.sealForRelay(owner, b) }
		ro.Revoke = func(ctx context.Context, rb RelayBinding) (wire.RevokeResponse, error) {
			return m.revokeRelayFromCoordinator(ctx, owner, rb)
		}
		ro.forceReapByDeadline = func(RelayBinding, time.Time) {}
		owner.Coordinator = NewRelayCoordinator(ro)
		m.activeRelayOwner = owner
		m.relay = owner.Coordinator
		m.state.Effective.Relay = true
		m.mu.Unlock()

		if _, err := m.revokeRelayFromCoordinator(t.Context(), owner, b); err != nil {
			t.Fatalf("pre-sleep revocation failed: %v", err)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}

		// Restart daemon in the NEXT schedule window (11:15 UTC).
		tWin2 := time.Date(2027, 1, 4, 11, 15, 0, 0, time.UTC)
		clk2 := &diagClock{sample: ClockSample{UTC: tWin2, Monotonic: 2 * time.Hour, Boot: 2 * time.Hour}}
		restarted, err := NewManager(m.paths, m.root, Options{Clock: clk2})
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Shutdown(context.Background())

		// Verify startup restored relayPreSleepPending and diagnostics report manual_reauth_required.
		restarted.mu.Lock()
		restoredPending := restarted.relayPreSleepPending
		restarted.mu.Unlock()
		if !restoredPending {
			t.Fatal("daemon restart failed to restore relayPreSleepPending from ManualStop{Reason: pre_sleep}")
		}
		if d := restarted.ClockDiagnostics(); d.RecoveryState != "manual_reauth_required" || d.RecoveryBlocker != "relay_active" {
			t.Fatalf("restarted pre_sleep diagnostics = %+v, want manual_reauth_required / relay_active", d)
		}

		// Direct precedence check: schedule window rollover MUST NOT release ManualStop when Reason=="pre_sleep".
		sched, err := NewScheduleEvaluator(restarted.paths.StateDir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		decision := ResolveEffectivePolicy(PrecedenceInput{
			Now:      tWin2,
			State:    restarted.Snapshot().RingAuthorizationState,
			Schedule: sched,
		})
		if decision.ShouldRunPlugin || !decision.ManualStop.Active || decision.ManualStop.Reason != "pre_sleep" {
			t.Fatalf("ResolveEffectivePolicy released pre_sleep stop at next window: shouldRun=%v stop=%+v",
				decision.ShouldRunPlugin, decision.ManualStop)
		}

		// baseline() at next window must NOT auto-start.
		var launches atomic.Int32
		restarted.launch = func(context.Context) (*child, error) {
			launches.Add(1)
			return limitsPlugin().c, nil
		}
		restarted.baseline(restarted.Snapshot().AuthGeneration)
		if launches.Load() != 0 || restarted.Snapshot().Phase != "stopped" {
			t.Fatalf("baseline auto-started across window boundary after pre_sleep restart: launches=%d phase=%s",
				launches.Load(), restarted.Snapshot().Phase)
		}

		// Explicit manual `ring up` DOES clear pre_sleep and authorize the window.
		if err := restarted.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: restarted.Snapshot().AuthGeneration, Up: true}); err != nil {
			t.Fatalf("explicit ring up after pre_sleep restart failed: %v", err)
		}
		if snap := restarted.Snapshot(); snap.Phase != "ready" || !snap.Effective.Outbound || snap.ManualStop.Active {
			t.Fatalf("explicit ring up did not clear pre_sleep cleanly: phase=%s eff=%+v stop=%+v",
				snap.Phase, snap.Effective, snap.ManualStop)
		}
	})
}

// A-P1-7: If watchPolicy -> lost -> abort clears Relay runtime state during a
// forced suspend BEFORE reconcileWake runs, latchedRelayBeforeReconcile must
// still forbid automatic recovery even when a trusted wake counter increments.
func TestRegressionR2_A_P1_7_WatchPolicyLostAbortLatchesRelayBeforeReconcileWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWakeFixture(t, "", 0)
		if s := f.Snapshot(); s.Phase != "ready" {
			t.Fatalf("expected running fixture, got %+v", s)
		}

		// Attach active Relay participation WITHOUT running pre-sleep revocation.
		f.mu.Lock()
		b := RelayBinding{InstanceID: f.child.id, AuthGeneration: f.state.AuthGeneration, ServiceGeneration: 1, UDPPort: 4321}
		owner := &relayOwner{Child: f.child, InstanceID: b.InstanceID, ServiceGeneration: b.ServiceGeneration, authGeneration: b.AuthGeneration}
		ro := relayOptions()
		ro.Binding = b
		ro.armRevocation = owner.arm
		ro.Seal = func() { f.sealForRelay(owner, b) }
		ro.Revoke = func(context.Context, RelayBinding) (wire.RevokeResponse, error) {
			return wire.RevokeResponse{RelayRevocation: relayProof()}, nil
		}
		ro.forceReapByDeadline = func(RelayBinding, time.Time) {}
		owner.Coordinator = NewRelayCoordinator(ro)
		f.activeRelayOwner = owner
		f.relay = owner.Coordinator
		f.state.Effective.Relay = true
		c := f.child
		f.mu.Unlock()

		// Simulate forced suspend (UTC + Boot jump, trusted wake counter increments)
		// and force lost -> abort BEFORE reconcileWake processes the wake.
		f.source.mu.Lock()
		f.source.offset.UTC = f.source.offset.UTC.Add(500 * time.Millisecond)
		f.source.offset.Boot += 500 * time.Millisecond
		f.source.marker++
		f.source.mu.Unlock()

		// Trigger clock check + lost(c) directly (same race as watchPolicy beating startWakeMonitor).
		_, _ = f.clock.check(false)
		f.lost(c)

		// Verify runtime Relay fields are cleared, yet latchedRelayBeforeReconcile held true.
		f.mu.Lock()
		latched := f.latchedRelayBeforeReconcile
		cleared := f.activeRelayOwner == nil && f.relay == nil && !f.state.Effective.Relay && f.active == nil
		f.mu.Unlock()
		if !cleared || !latched {
			t.Fatalf("expected cleared runtime + latchedRelayBeforeReconcile=true, got cleared=%v latched=%v", cleared, latched)
		}

		// Allow wake monitor goroutine to finish reconcileWake with the incremented trusted counter.
		time.Sleep(3 * time.Second)
		synctest.Wait()

		snap := f.Snapshot()
		if snap.Phase == "ready" || snap.Effective != (wire.Capabilities{}) || f.launches.Load() != 1 {
			t.Fatalf("reconcileWake auto-started armed template after latched Relay abort: phase=%s eff=%+v launches=%d",
				snap.Phase, snap.Effective, f.launches.Load())
		}
		if !snap.ManualStop.Active || snap.ManualStop.Reason != "pre_sleep" {
			t.Fatalf("expected durable pre_sleep ManualStop after unrevoked Relay wake, got %+v", snap.ManualStop)
		}
		if d := f.ClockDiagnostics(); d.RecoveryState != "manual_reauth_required" || d.RecoveryBlocker != "relay_active" {
			t.Fatalf("diagnostics = %+v, want manual_reauth_required / relay_active", d)
		}
	})
}

// A-P2-8: At 11h46m of an 18h session (inside the final rotation window when
// rotation temporarily failed), metadata refresh must NOT clamp HardEnd to 12h
// or cancel the final ticket rotation; once config is restored/committed, the
// final rotation must still fire up to 18h.
func TestRegressionR2_A_P2_8_MetadataRefreshAt11h46mPreservesFinalRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const decl = "schedule: {max_session: 48h}\n"
		const fullYAML = "schema_version: v2\nmode: inbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n" + decl
		bf := newBoundedWakeFixtureWithDaemon(t, decl)
		f := bf.wakeFixture
		startSample, err := f.source.Sample()
		if err != nil {
			t.Fatal(err)
		}
		t0 := startSample.UTC

		keyExpiry := t0.Add(30 * 24 * time.Hour)
		keyMS := uint64(keyExpiry.UnixMilli())
		dp := &dynamicStatusPlugin{
			retryTestPluginStateful: &retryTestPluginStateful{},
			statusF: func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				base.KeyExpiryAtUnixMS = &keyMS
				return base, nil
			},
		}
		dp.c = &child{PluginTransport: dp, id: wire.NewID(), done: make(chan struct{}), kill: dp.Close}
		f.first = &wakePlugin{retryTestPluginStateful: dp.retryTestPluginStateful, clock: f.source}
		f.launch = func(context.Context) (*child, error) { return dp.c, nil }

		if err := f.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: 18 * time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		wantHardEnd := t0.Add(18 * time.Hour).Truncate(time.Millisecond)
		wantWireEnd := t0.Add(12 * time.Hour).Truncate(time.Millisecond)
		wantRotateAt := t0.Add(11*time.Hour + 45*time.Minute).Truncate(time.Millisecond)
		genBefore := f.Snapshot().AuthGeneration

		// Advance smoothly to 11h44m, then introduce an uncommitted config edit so rotation at 11h45m fails.
		advanceWakeClockTo(t, f, t0.Add(11*time.Hour+44*time.Minute))
		cfgRoot, err := store.OpenRoot(f.paths.ConfigDir, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\nmode: inbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\nschedule: {max_session: 24h}\n"), store.PrivateFileMode); err != nil {
			cfgRoot.Close()
			t.Fatal(err)
		}
		cfgRoot.Close()

		// Advance to 11h46m (1m past RotateAt; remaining 6h14m < 12h ContinuousSlice).
		advanceWakeClockTo(t, f, t0.Add(11*time.Hour+46*time.Minute))
		if f.Snapshot().AuthGeneration != genBefore {
			t.Fatalf("expected uncommitted config to block rotation, gen=%d->%d", genBefore, f.Snapshot().AuthGeneration)
		}

		// Now refreshIdentity runs at 11h46m!
		f.refreshIdentity(t.Context(), dp.c, genBefore)

		snap := f.Snapshot()
		if !snap.Authorization.HardEnd.Equal(wantHardEnd) || !snap.Authorization.WireEnd.Equal(wantWireEnd) {
			t.Fatalf("refreshIdentity at 11h46m clamped HardEnd: hard=%v wire=%v wantHard=%v wantWire=%v",
				snap.Authorization.HardEnd, snap.Authorization.WireEnd, wantHardEnd, wantWireEnd)
		}
		if !snap.Authorization.TicketRotation || !snap.Authorization.RotateAt.Equal(wantRotateAt) {
			t.Fatalf("refreshIdentity at 11h46m canceled final rotation: %+v", snap.Authorization)
		}
		hasWireSlice := false
		for _, item := range snap.Authorization.LimitedBy {
			if item == "wire_slice" {
				hasWireSlice = true
				break
			}
		}
		if !hasWireSlice {
			t.Fatalf("refreshIdentity at 11h46m dropped wire_slice from LimitedBy: %v", snap.Authorization.LimitedBy)
		}

		// Restore and commit config at 11h47m via InstallCommittedConfig; rotation schedule must STILL hold.
		advanceWakeClockTo(t, f, t0.Add(11*time.Hour+47*time.Minute))
		cfgRoot, err = store.OpenRoot(f.paths.ConfigDir, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(fullYAML), store.PrivateFileMode); err != nil {
			cfgRoot.Close()
			t.Fatal(err)
		}
		cfgRoot.Close()
		cfg, err := store.DecodeRingConfig([]byte(fullYAML))
		if err != nil {
			t.Fatal(err)
		}
		receipt := bf.commitConfig(t, cfg)
		if err := f.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
			t.Fatal(err)
		}

		// Let watchPolicy execute the final rotation cleanly up to 18h!
		advanceWakeClockTo(t, f, t0.Add(11*time.Hour+47*time.Minute+3*time.Second))
		final := f.Snapshot()
		if final.AuthGeneration != genBefore+1 || final.Outbound.Deadline == nil ||
			final.Outbound.Deadline.NotAfterUnixMS != uint64(wantHardEnd.UnixMilli()) ||
			final.Authorization.TicketRotation {
			t.Fatalf("final rotation after config restore failed: gen=%d->%d dl=%+v auth=%+v",
				genBefore, final.AuthGeneration, final.Outbound.Deadline, final.Authorization)
		}
	})
}

// A-P2-9: Counterless Relay terminal clock fault must report terminal_restart_required
// while retaining recovery_blocker=relay_active, clock_fault_kind=wake_unverified,
// and clear log guidance requiring daemon restart + manual reauthorization.
func TestRegressionR2_A_P2_9_CounterlessRelayTerminalRestartRequired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCounterlessWakeFixture(t, "mode: inbound-only\n", true, nil)

		f.mu.Lock()
		b := RelayBinding{InstanceID: f.child.id, AuthGeneration: f.state.AuthGeneration, ServiceGeneration: 1, UDPPort: 4321}
		owner := &relayOwner{Child: f.child, InstanceID: b.InstanceID, ServiceGeneration: b.ServiceGeneration, authGeneration: b.AuthGeneration}
		ro := relayOptions()
		ro.Binding = b
		ro.armRevocation = owner.arm
		ro.Seal = func() { f.sealForRelay(owner, b) }
		ro.Revoke = func(context.Context, RelayBinding) (wire.RevokeResponse, error) {
			return wire.RevokeResponse{RelayRevocation: relayProof()}, nil
		}
		ro.forceReapByDeadline = func(RelayBinding, time.Time) {}
		owner.Coordinator = NewRelayCoordinator(ro)
		f.activeRelayOwner = owner
		f.relay = owner.Coordinator
		f.state.Effective.Relay = true
		f.mu.Unlock()

		f.source.suspendCounterless(500 * time.Millisecond)
		_, _ = f.clock.check(false)
		time.Sleep(3 * time.Second)
		synctest.Wait()

		d := f.ClockDiagnostics()
		if d.RecoveryState != "terminal_restart_required" ||
			d.RecoveryBlocker != "relay_active" ||
			d.ClockFaultKind != "wake_unverified" {
			t.Fatalf("counterless Relay diagnostics = %+v, want terminal_restart_required / relay_active / wake_unverified", d)
		}
		if !f.ClockUntrusted() {
			t.Fatal("expected tracker to be terminally blocked with ErrClockUntrusted")
		}
		lines, _ := f.Logs(20)
		foundLog := false
		for _, line := range lines {
			if strings.Contains(line, "daemon restart") && strings.Contains(line, "manual reauthorization") {
				foundLog = true
				break
			}
		}
		if !foundLog {
			t.Fatalf("expected log mentioning daemon restart and manual reauthorization, got %v", lines)
		}
	})
}
