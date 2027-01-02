package ring

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

var _ io.Closer = noopCloser{}

type boundedWakeFixture struct {
	*wakeFixture
	daemon *store.DaemonLock
}

func newBoundedWakeFixtureWithDaemon(t *testing.T, declaration string) *boundedWakeFixture {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgYAML := "schema_version: v2\nmode: inbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n" + declaration
	if err := os.WriteFile(paths.RingConfigPath(), []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	daemon, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Close() })
	root := daemon.Root()
	disk, err := store.InitializeRingState(root)
	if err != nil {
		t.Fatal(err)
	}
	binding := store.RingTailnetBinding{
		StableID: "self", NodeKeyHash: store.SHA256Hex([]byte("test")),
		TailnetID: "tn", MagicDNSSuffix: "lab.ts.net", IdentityMode: "persistent",
	}
	if err := disk.BindTailnet(binding); err != nil {
		t.Fatal(err)
	}
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.CommitStateOwner(daemon); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		lock.Close()
		t.Fatal(err)
	}
	if _, err := lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), 0, ""); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	lock.Close()
	if err := disk.ArmTemplate(binding, store.RingArmedTemplateFromConfig(cfg)); err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	source := &simulatedWakeClock{start: time.Now(), offset: ClockSample{UTC: time.Now().UTC(), Monotonic: time.Second, Boot: time.Second}, marker: 1}
	m, err := NewManager(paths, root, Options{Clock: source})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	f := &wakeFixture{Manager: m, source: source}
	m.launch = func(context.Context) (*child, error) {
		p := &wakePlugin{retryTestPluginStateful: &retryTestPluginStateful{}, clock: source}
		p.c = &child{PluginTransport: p, id: wire.NewID(), done: make(chan struct{}), kill: p.Close}
		if f.launches.Add(1) == 1 {
			f.first = p
		}
		return p.c, nil
	}
	f.SetServiceCoreReady(true)
	return &boundedWakeFixture{wakeFixture: f, daemon: daemon}
}

func (bf *boundedWakeFixture) commitConfig(t *testing.T, cfg store.RingConfiguration) ConfigCommitReceipt {
	t.Helper()
	lock, err := bf.paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	prior, err := store.LoadRingCommit(bf.root)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := lock.CommitRingConfig(bf.daemon, store.NewRingCommit(cfg, "", ""), prior.Revision, "")
	if err != nil {
		t.Fatal(err)
	}
	return ConfigCommitReceipt{Revision: commit.Revision, Digest: commit.Digest}
}

func newBoundedWakeFixture(t *testing.T, body string) *wakeFixture {
	t.Helper()
	f := newWakeFixture(t, body, 0)
	// Stop the initial template grant so tests start from a clean bound state.
	if _, err := f.Down(t.Context(), wire.NewID()); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return f
}

func advanceWakeClockTo(t *testing.T, f *wakeFixture, target time.Time) {
	t.Helper()
	rotationAdvance(t, f, uint64(target.UTC().UnixMilli()))
	time.Sleep(150 * time.Millisecond)
	synctest.Wait()
}

func TestRingBounded72hSessionRollsSlicesAndHardStops(t *testing.T) {
	t.Run("12h_boundaries", func(t *testing.T) {
		now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
		cfg := store.DefaultRingConfig()
		cfg.Outbound.Enabled = true
		cfg.Schedule.MaxSession = store.RingMaxSessionCap

		for _, tc := range []struct {
			name        string
			dur         time.Duration
			wantRotate  bool
			wantWireEnd time.Time
		}{
			{"12h-1s", 12*time.Hour - time.Second, false, now.Add(12*time.Hour - time.Second)},
			{"12h", 12 * time.Hour, false, now.Add(12 * time.Hour)},
			{"12h+1s", 12*time.Hour + time.Second, true, now.Add(12 * time.Hour)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := policyInput(t, now, cfg)
				in.Session = &ManualSession{
					ManualGrant:  ManualGrant{IssuedAt: now, Deadline: now.Add(tc.dur)},
					Capabilities: wire.Capabilities{Outbound: true},
				}
				d := ResolveEffectivePolicy(in)
				if !d.ShouldRunPlugin || d.Authorization.AutoRenew {
					t.Fatalf("unexpected auto_renew or stopped: %+v", d.Authorization)
				}
				if d.Authorization.TicketRotation != tc.wantRotate {
					t.Fatalf("ticket_rotation = %v, want %v", d.Authorization.TicketRotation, tc.wantRotate)
				}
				if !d.Authorization.HardEnd.Equal(now.Add(tc.dur)) || !d.SessionHardEnd.Equal(now.Add(tc.dur)) {
					t.Fatalf("hard_end = %v (session=%v), want %v", d.Authorization.HardEnd, d.SessionHardEnd, now.Add(tc.dur))
				}
				if !d.Authorization.WireEnd.Equal(tc.wantWireEnd) {
					t.Fatalf("wire_end = %v, want %v", d.Authorization.WireEnd, tc.wantWireEnd)
				}
				hasWireSlice := slices.Contains(d.Authorization.LimitedBy, "wire_slice")
				if hasWireSlice != tc.wantRotate || d.RotateAt.IsZero() == tc.wantRotate {
					t.Fatalf("rotate metadata mismatch: rotate_at=%v limited_by=%v", d.RotateAt, d.Authorization.LimitedBy)
				}
			})
		}
	})

	t.Run("full_72h_session_and_gate_non_extension", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newBoundedWakeFixture(t, "schedule: {max_session: 72h}\n")
			startSample, err := f.source.Sample()
			if err != nil {
				t.Fatal(err)
			}
			start := startSample.UTC
			hardEnd := start.Add(72 * time.Hour)

			// Start a 72h manual session (bidirectional) so temporary Gates can be opened.
			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
				Mode: "bidirectional", For: 72 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()

			initial := f.Snapshot()
			if initial.Phase != "ready" || initial.Effective != (wire.Capabilities{Outbound: true, Inbound: true}) {
				t.Fatalf("unexpected initial state: phase=%s eff=%v", initial.Phase, initial.Effective)
			}
			if initial.Authorization.AutoRenew || !initial.Authorization.TicketRotation ||
				!initial.Authorization.HardEnd.Equal(hardEnd) ||
				!initial.Authorization.WireEnd.Equal(start.Add(ContinuousSlice)) ||
				!initial.Authorization.RotateAt.Equal(start.Add(ContinuousSlice-RotateEarly)) ||
				!slices.Contains(initial.Authorization.LimitedBy, "wire_slice") {
				t.Fatalf("initial 72h authorization metadata: %+v", initial.Authorization)
			}
			if lim := readLimits(t, f.Manager); lim.Session.IssuedAt != start || lim.Session.Deadline != hardEnd {
				t.Fatalf("limits.json did not persist 72h hard_end: %+v", lim)
			}

			// Advance to 11h44m (1 minute before first slice rotation) and open a 5m temporary Gate.
			advanceWakeClockTo(t, f, start.Add(ContinuousSlice-RotateEarly-time.Minute))
			gate, err := f.OpenGate(t.Context(), wire.NewID(), f.Snapshot().AuthGeneration, GateOpenRequest{
				Name: "short-gate", ListenPort: 7443, Target: "127.0.0.1:3774", TTL: 5 * time.Minute,
				Invocation: store.RingSources{AllowPeers: []string{"n-client"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			gateNotAfter := gate.NotAfterUnixMS

			// Roll through ALL 12h wire slices up to hardEnd (6 rotations for 72h).
			rotations := 0
			for {
				snap := f.Snapshot()
				if snap.Authorization.RotateAt.IsZero() {
					break
				}
				rotations++
				if rotations > 10 {
					t.Fatalf("too many rotations (%d): %+v", rotations, snap.Authorization)
				}
				prevGen := snap.AuthGeneration
				rotateTarget := snap.Authorization.RotateAt
				advanceWakeClockTo(t, f, rotateTarget)

				after := f.Snapshot()
				if after.AuthGeneration != prevGen+1 || after.InstanceID != initial.InstanceID {
					t.Fatalf("rotation %d: gen %d->%d inst %q->%q", rotations, prevGen, after.AuthGeneration, initial.InstanceID, after.InstanceID)
				}
				if after.Authorization.AutoRenew || !after.Authorization.HardEnd.Equal(hardEnd) {
					t.Fatalf("rotation %d altered auto_renew/hard_end: %+v", rotations, after.Authorization)
				}
				if after.Deadline.TTLMS > uint64(ContinuousSlice.Milliseconds()) {
					t.Fatalf("rotation %d wire TTL exceeded 12h: %d", rotations, after.Deadline.TTLMS)
				}
				if lim := readLimits(t, f.Manager); lim.Session.IssuedAt != start || lim.Session.Deadline != hardEnd {
					t.Fatalf("rotation %d altered durable limits: %+v", rotations, lim)
				}
				// On rotation 1 (at 11h45m), the 5m temporary Gate MUST still be live with its EXACT original NotAfterUnixMS.
				if rotations == 1 {
					var found *wire.Lease
					for i := range after.Inbound.ActiveLeases {
						if after.Inbound.ActiveLeases[i].LeaseID == gate.LeaseID {
							found = &after.Inbound.ActiveLeases[i]
							break
						}
					}
					if found == nil || found.NotAfterUnixMS != gateNotAfter {
						t.Fatalf("temporary Gate extended or lost across session rotation: got=%+v wantNotAfter=%d", found, gateNotAfter)
					}
					// Advance 6 minutes of virtual time so the Gate's 5m timer fires and withdraws it
					// without affecting the 72h session.
					time.Sleep(6 * time.Minute)
					synctest.Wait()
					for _, l := range f.Snapshot().Inbound.ActiveLeases {
						if l.LeaseID == gate.LeaseID {
							t.Fatalf("expired temporary Gate survived past 5m TTL: %+v", l)
						}
					}
				}
			}
			if rotations < 6 {
				t.Fatalf("expected at least 6 slice rotations for 72h session, got %d", rotations)
			}
			finalSlice := f.Snapshot()
			if finalSlice.Authorization.TicketRotation || !finalSlice.Authorization.WireEnd.Equal(hardEnd) || !finalSlice.Authorization.HardEnd.Equal(hardEnd) {
				t.Fatalf("final slice should align wire_end==hard_end without rotation: %+v", finalSlice.Authorization)
			}

			// Advance past 72h hard_end -> must hard-stop with session_expired!
			advanceWakeClockTo(t, f, hardEnd.Add(time.Second))
			stopped := f.Snapshot()
			if stopped.Effective != (wire.Capabilities{}) || stopped.Phase != "stopped" ||
				!stopped.ManualStop.Active || stopped.ManualStop.Reason != "session_expired" ||
				!stopped.ManualStop.RecordedAt.Equal(hardEnd) {
				t.Fatalf("72h session did not hard-stop with session_expired: phase=%s eff=%v stop=%+v",
					stopped.Phase, stopped.Effective, stopped.ManualStop)
			}
		})
	})
}

func TestRingSingleCapabilityOverrideOver12hRotatesIndependently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBoundedWakeFixture(t, "schedule: {max_session: 72h}\n")
		startSample, err := f.source.Sample()
		if err != nil {
			t.Fatal(err)
		}
		start := startSample.UTC

		// Enable outbound for 6h and inbound for 24h independently.
		if err := f.SetCapabilityAt(t.Context(), wire.NewID(), f.Snapshot().AuthGeneration, "outbound", true, 6*time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := f.SetCapabilityAt(t.Context(), wire.NewID(), f.Snapshot().AuthGeneration, "inbound", true, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		snap := f.Snapshot()
		if snap.Effective != (wire.Capabilities{Outbound: true, Inbound: true}) {
			t.Fatalf("unexpected effective vector: %v", snap.Effective)
		}
		if snap.Authorization.Outbound == nil || snap.Authorization.Outbound.TicketRotation ||
			!snap.Authorization.Outbound.HardEnd.Equal(start.Add(6*time.Hour)) {
			t.Fatalf("unexpected outbound auth: %+v", snap.Authorization.Outbound)
		}
		if snap.Authorization.Inbound == nil || !snap.Authorization.Inbound.TicketRotation || snap.Authorization.Inbound.AutoRenew ||
			!snap.Authorization.Inbound.HardEnd.Equal(start.Add(24*time.Hour)) ||
			!snap.Authorization.Inbound.WireEnd.Equal(start.Add(12*time.Hour)) {
			t.Fatalf("unexpected inbound auth: %+v", snap.Authorization.Inbound)
		}
		lim := readLimits(t, f.Manager)
		if lim.Outbound.Deadline != start.Add(6*time.Hour) || lim.Inbound.Deadline != start.Add(24*time.Hour) {
			t.Fatalf("limits mismatch: %+v", lim)
		}

		// At 6h+1s: outbound expires with capability_expired, while 24h inbound stays intact.
		advanceWakeClockTo(t, f, start.Add(6*time.Hour+time.Second))
		mid := f.Snapshot()
		if mid.Effective != (wire.Capabilities{Inbound: true}) || !mid.PerCapabilityStops.Outbound.Active ||
			mid.PerCapabilityStops.Outbound.Reason != "capability_expired" ||
			mid.Authorization.Inbound == nil || !mid.Authorization.Inbound.TicketRotation ||
			!mid.Authorization.Inbound.HardEnd.Equal(start.Add(24*time.Hour)) {
			t.Fatalf("outbound expiry broke 24h inbound: eff=%v stops=%+v auth=%+v", mid.Effective, mid.PerCapabilityStops, mid.Authorization)
		}

		// At 11h45m: 24h inbound rotates its wire slice independently (still same plugin instance).
		genBeforeRot := mid.AuthGeneration
		advanceWakeClockTo(t, f, start.Add(ContinuousSlice-RotateEarly))
		rot1 := f.Snapshot()
		if rot1.AuthGeneration != genBeforeRot+1 || rot1.InstanceID != snap.InstanceID ||
			rot1.Effective != (wire.Capabilities{Inbound: true}) ||
			rot1.Authorization.Inbound == nil || !rot1.Authorization.Inbound.TicketRotation ||
			!rot1.Authorization.Inbound.HardEnd.Equal(start.Add(24*time.Hour)) ||
			rot1.Inbound.Deadline.NotAfterUnixMS <= uint64(start.Add(12*time.Hour).UnixMilli()) {
			t.Fatalf("first 24h inbound rotation failed: gen=%d->%d eff=%v auth=%+v dl=%+v",
				genBeforeRot, rot1.AuthGeneration, rot1.Effective, rot1.Authorization.Inbound, rot1.Inbound.Deadline)
		}

		// Second rotation at 23h30m lands on final hard_end (24h).
		advanceWakeClockTo(t, f, rot1.Authorization.RotateAt)
		rot2 := f.Snapshot()
		if rot2.Effective != (wire.Capabilities{Inbound: true}) || rot2.Authorization.TicketRotation ||
			!rot2.Authorization.WireEnd.Equal(start.Add(24*time.Hour)) {
			t.Fatalf("second 24h inbound rotation failed: eff=%v auth=%+v", rot2.Effective, rot2.Authorization)
		}

		// Past 24h: inbound expires cleanly with capability_expired.
		advanceWakeClockTo(t, f, start.Add(24*time.Hour+time.Second))
		end := f.Snapshot()
		if end.Effective != (wire.Capabilities{}) || !end.PerCapabilityStops.Inbound.Active ||
			end.PerCapabilityStops.Inbound.Reason != "capability_expired" {
			t.Fatalf("24h inbound did not hard-stop: eff=%v stops=%+v", end.Effective, end.PerCapabilityStops)
		}
	})
}

func TestRingHotMaxSessionTighteningUnchangedWireHashAndImmediateExpiry(t *testing.T) {
	t.Run("unchanged_wire_hash_persists_tightened_hard_end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			bf := newBoundedWakeFixtureWithDaemon(t, "schedule: {max_session: 72h}\n")
			f := bf.wakeFixture
			startSample, _ := f.source.Sample()
			start := startSample.UTC

			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: 48 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if lim := readLimits(t, f.Manager); lim.Session.Deadline != start.Add(48*time.Hour) {
				t.Fatalf("expected 48h durable limit, got %+v", lim)
			}

			// Advance 1h (still on [0..12h] wire slice), tighten max_session to 24h.
			advanceWakeClockTo(t, f, start.Add(time.Hour))
			cfg24 := writeIngressDeclaration(t, f.Manager, "schema_version: v2\nmode: bidirectional\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\nschedule: {max_session: 24h}\n")
			release := f.BeginConfigApply()
			defer release()
			plan, err := f.PlanAppliedConfig(t.Context(), cfg24, nil)
			if err != nil {
				t.Fatal(err)
			}
			if plan.hash != plan.oldHash || plan.stop {
				t.Fatalf("expected unchanged wire hash on [0..12h] slice, got stop=%v old=%s new=%s", plan.stop, plan.oldHash, plan.hash)
			}
			if err := f.TightenForApply(t.Context(), plan); err != nil {
				t.Fatal(err)
			}
			// Pre-W2 invariant: limits.json untouched until InstallCommittedConfig.
			if lim := readLimits(t, f.Manager); lim.Session.Deadline != start.Add(48*time.Hour) {
				t.Fatalf("TightenForApply mutated limits before W2: %+v", lim)
			}
			receipt := bf.commitConfig(t, cfg24)
			if err := f.InstallCommittedConfig(t.Context(), cfg24, nil, receipt); err != nil {
				t.Fatal(err)
			}
			release()

			// Even with unchanged wire policy hash, limits.json & Authorization MUST immediately reflect 24h!
			if lim := readLimits(t, f.Manager); lim.Session.Deadline != start.Add(24*time.Hour) || lim.Session.IssuedAt != start {
				t.Fatalf("InstallCommittedConfig failed to persist 24h ceiling: %+v", lim)
			}
			snap := f.Snapshot()
			if !snap.Authorization.HardEnd.Equal(start.Add(24*time.Hour)) ||
				!slices.Contains(snap.Authorization.LimitedBy, "max_session") {
				t.Fatalf("Authorization did not reflect tightened 24h ceiling: %+v", snap.Authorization)
			}

			// Advance through 24h: must hard-stop at 24h, not 48h!
			for !f.Snapshot().Authorization.RotateAt.IsZero() {
				advanceWakeClockTo(t, f, f.Snapshot().Authorization.RotateAt)
			}
			advanceWakeClockTo(t, f, start.Add(24*time.Hour+time.Second))
			done := f.Snapshot()
			if done.Effective != (wire.Capabilities{}) || !done.ManualStop.Active || done.ManualStop.Reason != "session_expired" ||
				!done.ManualStop.RecordedAt.Equal(start.Add(24*time.Hour)) {
				t.Fatalf("tightened 24h session did not expire at 24h: eff=%v stop=%+v", done.Effective, done.ManualStop)
			}
		})
	})

	t.Run("immediate_expiry_records_stop_and_never_falls_back_to_template", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, _ := limitFixture(t, limitsYAML+"schedule: {max_session: 72h}\n")
			start := time.Now().UTC()
			grantLimit(t, m, false, 48*time.Hour)
			time.Sleep(time.Hour)

			// Tighten max_session below elapsed time (30m < 1h).
			cfg30 := writeIngressDeclaration(t, m, limitsYAML+"schedule: {max_session: 30m}\n")
			release := m.BeginConfigApply()
			plan, err := m.PlanAppliedConfig(t.Context(), cfg30, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !plan.stop {
				t.Fatal("expected plan.stop=true when tightening below elapsed time")
			}
			if err := m.TightenForApply(t.Context(), plan); err != nil {
				t.Fatal(err)
			}
			receipt := commitIngressDeclaration(t, m, cfg30)
			if err := m.InstallCommittedConfig(t.Context(), cfg30, nil, receipt); err != nil {
				t.Fatal(err)
			}
			release()

			st := m.Snapshot()
			if st.Effective != (wire.Capabilities{}) || !st.ManualStop.Active || st.ManualStop.Reason != "session_expired" ||
				!st.ManualStop.RecordedAt.Equal(start.Add(30*time.Minute)) {
				t.Fatalf("missing session_expired stop: eff=%v stop=%+v", st.Effective, st.ManualStop)
			}
			if lim := readLimits(t, m); lim.Session != (store.RingSessionLimit{}) {
				t.Fatalf("expired session limit was not retired: %+v", lim)
			}

			// Restart: must stay stopped and NEVER fall back to the armed bidirectional template!
			m = restartLimits(t, m, time.Minute)
			restarted := m.Snapshot()
			if restarted.Effective != (wire.Capabilities{}) || restarted.InstanceID != "" ||
				!restarted.ManualStop.Active || restarted.ManualStop.Reason != "session_expired" {
				t.Fatalf("restarted manager fell back to template after tightened expiry: eff=%v stop=%+v",
					restarted.Effective, restarted.ManualStop)
			}
		})
	})
}

func TestRingLimitsBootIDRollbackAndConsumedWindowAntiReentry(t *testing.T) {
	t.Run("same_boot_utc_rollback_expires_by_boottime", func(t *testing.T) {
		t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
		clk := &diagClock{sample: ClockSample{UTC: t0, Monotonic: 100 * time.Second, Boot: 100 * time.Second}}
		m, first := newRetryFixture(t, limitsYAML, nil)
		commitRingYAMLForTest(t, m.paths, limitsYAML, 0)
		m.Shutdown(t.Context())
		var err error
		m, err = NewManager(m.paths, m.root, Options{Clock: clk})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Shutdown(context.Background())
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
		lim := readLimits(t, m)
		wantBootNS := int64((100 * time.Second) + time.Hour)
		if lim.Session.BootID != "boot-A" || lim.Session.BootDeadlineNS != wantBootNS {
			t.Fatalf("boot anchor not persisted: %+v wantBootNS=%d", lim.Session, wantBootNS)
		}

		// Simulate restart on SAME boot ("boot-A") where CLOCK_BOOTTIME advanced 2h past
		// BootDeadlineNS, while UTC was rolled back to t0+10m (< Deadline, > IssuedAt).
		m.Shutdown(t.Context())
		clk2 := &diagClock{sample: ClockSample{UTC: t0.Add(10 * time.Minute), Monotonic: 100*time.Second + 2*time.Hour, Boot: 100*time.Second + 2*time.Hour}}
		m2, err := NewManager(m.paths, m.root, Options{Clock: clk2})
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Shutdown(context.Background())
		m2.bootID = func() (string, error) { return "boot-A", nil }
		m2.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
		m2.baseline(m2.Snapshot().AuthGeneration)

		st := m2.Snapshot()
		if st.Effective != (wire.Capabilities{}) || st.InstanceID != "" ||
			!st.ManualStop.Active || st.ManualStop.Reason != "session_expired" ||
			!st.ManualStop.RecordedAt.Equal(t0.Add(time.Hour)) {
			t.Fatalf("same-boot UTC rollback failed to expire by BOOTTIME: eff=%v stop=%+v", st.Effective, st.ManualStop)
		}
		if lim2 := readLimits(t, m2); lim2.Session != (store.RingSessionLimit{}) {
			t.Fatalf("expired limit not cleared: %+v", lim2)
		}
	})

	t.Run("cross_boot_clears_anchor_and_rejects_utc_before_issued", func(t *testing.T) {
		t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
		clk := &diagClock{sample: ClockSample{UTC: t0, Monotonic: 100 * time.Second, Boot: 100 * time.Second}}
		m, first := newRetryFixture(t, limitsYAML, nil)
		commitRingYAMLForTest(t, m.paths, limitsYAML, 0)
		m.Shutdown(t.Context())
		var err error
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
		m.Shutdown(t.Context())

		// Reboot onto boot-B with large Boot uptime (10h > old BootDeadlineNS) and valid UTC (t0+10m).
		clkB := &diagClock{sample: ClockSample{UTC: t0.Add(10 * time.Minute), Monotonic: 10 * time.Hour, Boot: 10 * time.Hour}}
		mB, err := NewManager(m.paths, m.root, Options{Clock: clkB})
		if err != nil {
			t.Fatal(err)
		}
		mB.bootID = func() (string, error) { return "boot-B", nil }
		mB.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
		mB.baseline(mB.Snapshot().AuthGeneration)
		if st := mB.Snapshot(); st.Phase != "ready" || !st.Effective.Inbound {
			t.Fatalf("cross-boot falsely compared boottime: phase=%s eff=%v stop=%s", st.Phase, st.Effective, st.StopReason)
		}
		if limB := readLimits(t, mB); limB.Session.BootID != "" || limB.Session.BootDeadlineNS != 0 {
			t.Fatalf("cross-boot did not clear stale boot anchor: %+v", limB.Session)
		}
		mB.Shutdown(t.Context())

		// Now boot-B restarts with UTC rolled back BEFORE IssuedAt (t0-5m) -> fail-closed ErrClockUntrusted.
		clkRollback := &diagClock{sample: ClockSample{UTC: t0.Add(-5 * time.Minute), Monotonic: 10 * time.Second, Boot: 10 * time.Second}}
		mC, err := NewManager(m.paths, m.root, Options{Clock: clkRollback})
		if err != nil {
			t.Fatal(err)
		}
		defer mC.Shutdown(context.Background())
		mC.bootID = func() (string, error) { return "boot-B", nil }
		mC.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
		mC.baseline(mC.Snapshot().AuthGeneration)
		if st := mC.Snapshot(); st.InstanceID != "" || st.StopReason != ErrClockUntrusted.Error() {
			t.Fatalf("UTC before IssuedAt was not rejected fail-closed: inst=%q reason=%q", st.InstanceID, st.StopReason)
		}
	})

	t.Run("consumed_window_prevents_utc_rollback_reentry_and_explicit_up_releases_only_on_commit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const winYAML = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: work, days: [sat], start: "00:00", end: "02:00", mode: outbound-only}
`
			fullWinYAML := winYAML + "node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
			m, p := newEnrollment(t, "running", fullWinYAML)
			commitRingYAMLForTest(t, m.paths, fullWinYAML, 0)
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Minute)
			// Down during active window records ConsumedWindows entry with manual_stop.
			if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			lim := readLimits(t, m)
			if len(lim.ConsumedWindows) != 1 || lim.ConsumedWindows[0].WindowID != "work" || lim.ConsumedWindows[0].Reason != "manual_stop" {
				t.Fatalf("Down did not record ConsumedWindow: %+v", lim.ConsumedWindows)
			}
			consumedID := lim.ConsumedWindows[0].InstanceID

			// Even if ManualStop were absent and UTC rolled back to 00:05 inside the same window,
			// ResolveEffectivePolicy MUST deny with the recorded reason.
			cfg, err := store.DecodeRingConfig([]byte(winYAML))
			if err != nil {
				t.Fatal(err)
			}
			sched, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
			if err != nil {
				t.Fatal(err)
			}
			rollbackNow := lim.ConsumedWindows[0].StartsAt.Add(5 * time.Minute)
			d := ResolveEffectivePolicy(PrecedenceInput{
				Now:      rollbackNow,
				State:    store.RingAuthorizationState{Initialized: true},
				Limits:   lim,
				Schedule: sched,
			})
			if d.ShouldRunPlugin || d.StopReason != "manual_stop" {
				t.Fatalf("UTC rollback re-entered consumed window: run=%v reason=%q", d.ShouldRunPlugin, d.StopReason)
			}

			// Failed explicit `ring up` must NOT clear ConsumedWindows on disk.
			p.mu.Lock()
			p.lose = "commit"
			p.mu.Unlock()
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true}); err == nil {
				t.Fatal("expected failed commit")
			}
			synctest.Wait()
			if afterFail := readLimits(t, m); len(afterFail.ConsumedWindows) != 1 || afterFail.ConsumedWindows[0].InstanceID != consumedID {
				t.Fatalf("failed explicit up cleared ConsumedWindow: %+v", afterFail.ConsumedWindows)
			}

			// Successful explicit `ring up` clears the matching ConsumedWindow after publication succeeds.
			p.mu.Lock()
			p.lose = ""
			p.mu.Unlock()
			m.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true}); err != nil {
				t.Fatalf("explicit up failed: %v", err)
			}
			if afterOK := readLimits(t, m); len(afterOK.ConsumedWindows) != 0 {
				t.Fatalf("successful explicit up did not clear ConsumedWindow: %+v", afterOK.ConsumedWindows)
			}
		})
	})
}

func TestRingServiceApprovalDigestVersioning(t *testing.T) {
	const baseBody = `mode: inbound-only
inbound:
  services:
    web: {protocol: tcp, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
`
	cfg12, err := store.DecodeRingConfig([]byte("schema_version: v2\n" + baseBody + "schedule: {max_session: 12h}\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg72, err := store.DecodeRingConfig([]byte("schema_version: v2\n" + baseBody + "schedule: {max_session: 72h}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if store.RingServiceDigestV1(cfg12, "web") == store.RingServiceDigestV1(cfg72, "web") {
		t.Fatal("v1 digest should change when max_session changes")
	}
	if store.RingServiceDigestV2(cfg12, "web") != store.RingServiceDigestV2(cfg72, "web") {
		t.Fatal("v2 digest must be invariant to max_session-only edit")
	}
	if store.RingServiceDigest(cfg12, "web") != store.RingServiceDigestV2(cfg12, "web") {
		t.Fatal("RingServiceDigest must return v2 digest")
	}
	if store.RingConfigDigest(cfg12) == store.RingConfigDigest(cfg72) {
		t.Fatal("RingConfigDigest must still include max_session")
	}

	t.Run("v2_approval_survives_max_session_edit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const decl = `inbound:
  services:
    web: {protocol: tcp, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
`
			bf := newBoundedWakeFixtureWithDaemon(t, decl)
			f := bf.wakeFixture
			if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			initialCfg, _, err := store.LoadRingConfig(f.configRoot(t))
			if err != nil {
				t.Fatal(err)
			}
			p, err := f.ServicePlan(t.Context(), "web")
			if err != nil || p.Reason != "" {
				t.Fatalf("plan: reason=%q err=%v", p.Reason, err)
			}
			op, err := f.ChangeService(t.Context(), "enable", "web", IngressApproval{
				RequestID: wire.NewID(), PlanDigest: p.PlanDigest, ExpiresAt: p.ExpiresAt, ConfirmLongLived: true,
				ExpectedAuthGeneration: p.ExpectedAuthGeneration, ExpectedServiceRevision: p.ExpectedServiceRevision,
			})
			if err != nil || op.State != "succeeded" {
				t.Fatalf("enable: %+v %v", op, err)
			}
			svcState, err := store.LoadRingServices(f.root)
			if err != nil {
				t.Fatal(err)
			}
			app := svcState.Approvals["web"]
			if app.DigestVersion != 2 || app.PolicyDigest != store.RingServiceDigestV2(initialCfg, "web") {
				t.Fatalf("new approval missing v2 digest metadata: %+v", app)
			}

			// Raise max_session from 12h -> 72h; v2 approval MUST survive without revocation.
			updatedYAML := "schema_version: v2\nmode: inbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n" + decl + "schedule: {max_session: 72h}\n"
			updatedCfg := writeIngressDeclaration(t, f.Manager, updatedYAML)
			release := f.BeginConfigApply()
			plan, err := f.PlanAppliedConfig(t.Context(), updatedCfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.revoke) != 0 {
				t.Fatalf("v2 approval was revoked on max_session edit: %+v", plan.revoke)
			}
			if err := f.TightenForApply(t.Context(), plan); err != nil {
				t.Fatal(err)
			}
			receipt := bf.commitConfig(t, updatedCfg)
			if err := f.InstallCommittedConfig(t.Context(), updatedCfg, nil, receipt); err != nil {
				t.Fatal(err)
			}
			release()

			svcAfter, err := store.LoadRingServices(f.root)
			if err != nil {
				t.Fatal(err)
			}
			if svcAfter.Approvals["web"] != app {
				t.Fatalf("v2 approval changed unexpectedly: got=%+v want=%+v", svcAfter.Approvals["web"], app)
			}
			list, err := f.ServiceList(t.Context(), "web")
			if err != nil || len(list) != 1 || !list[0].Approved || list[0].Reason == "approval_required" {
				t.Fatalf("v2 service not recognized after max_session edit: %+v err=%v", list, err)
			}
		})
	})

	t.Run("legacy_v1_approval_works_unchanged_and_revokes_on_max_session_raise", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const decl = `inbound:
  services:
    web: {protocol: tcp, port: 443, target: "127.0.0.1:3773", allow_peers: [n-client], resume: when-authorized}
`
			bf := newBoundedWakeFixtureWithDaemon(t, decl)
			f := bf.wakeFixture
			if err := f.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			// Seed a legacy v1 approval (DigestVersion: 0, PolicyDigest: V1) matching max_session=12h.
			plan0, err := f.ServicePlan(t.Context(), "web")
			if err != nil || plan0.Reason != "" {
				t.Fatalf("plan0: %q %v", plan0.Reason, err)
			}
			legacyCfg, _, err := store.LoadRingConfig(f.configRoot(t))
			if err != nil {
				t.Fatal(err)
			}
			v1App := store.RingApproval{
				Revision:       1,
				ID:             ingressID(),
				DigestVersion:  0,
				PolicyDigest:   store.RingServiceDigestV1(legacyCfg, "web"),
				IdentityDigest: plan0.IdentityDigest,
				TargetProof:    plan0.TargetProof,
				Resume:         "when-authorized",
			}
			if !store.RingServiceApprovalMatches(v1App, legacyCfg, "web") {
				t.Fatal("v1 approval failed to match unchanged config")
			}
			v1State := store.RingServiceState{Version: 1, Revision: 1, Approvals: map[string]store.RingApproval{"web": v1App}}
			f.mu.Lock()
			if err := f.saveServicesLocked(v1State); err != nil {
				f.mu.Unlock()
				t.Fatal(err)
			}
			f.mu.Unlock()

			// While max_session is unchanged (12h), v1 approval is valid and NOT revoked.
			listBefore, err := f.ServiceList(t.Context(), "web")
			if err != nil || len(listBefore) != 1 || !listBefore[0].Approved || listBefore[0].Reason == "approval_required" {
				t.Fatalf("legacy v1 approval rejected while max_session unchanged: %+v err=%v", listBefore, err)
			}
			planSame, err := f.PlanAppliedConfig(t.Context(), legacyCfg, nil)
			if err != nil || len(planSame.revoke) != 0 {
				t.Fatalf("legacy v1 approval revoked without config change: revoke=%+v err=%v", planSame.revoke, err)
			}

			// Raise max_session from 12h -> 72h: legacy v1 approval MUST be revoked!
			raisedCfg := writeIngressDeclaration(t, f.Manager, "schema_version: v2\nmode: inbound-only\nnode: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"+decl+"schedule: {max_session: 72h}\n")
			if store.RingServiceApprovalMatches(v1App, raisedCfg, "web") {
				t.Fatal("legacy v1 approval must not match after max_session raise")
			}
			release := f.BeginConfigApply()
			planRaise, err := f.PlanAppliedConfig(t.Context(), raisedCfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if planRaise.revoke["web"] != versionOf(v1App) {
				t.Fatalf("expected legacy v1 approval in plan.revoke, got %+v", planRaise.revoke)
			}
			if err := f.TightenForApply(t.Context(), planRaise); err != nil {
				t.Fatal(err)
			}
			receipt := bf.commitConfig(t, raisedCfg)
			if err := f.InstallCommittedConfig(t.Context(), raisedCfg, nil, receipt); err != nil {
				t.Fatal(err)
			}
			release()

			svcAfter, err := store.LoadRingServices(f.root)
			if err != nil {
				t.Fatal(err)
			}
			if svcAfter.Approvals["web"].ID != "" {
				t.Fatalf("legacy v1 approval was not tombstoned on max_session raise: %+v", svcAfter.Approvals["web"])
			}
		})
	})
}

func (f *wakeFixture) configRoot(t *testing.T) *store.Root {
	t.Helper()
	r, err := store.OpenRoot(f.paths.ConfigDir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

type keyExpiryEnrollmentPlugin struct {
	*enrollmentPlugin
	mu        sync.Mutex
	keyExpiry time.Time
}

func (p *keyExpiryEnrollmentPlugin) Status(ctx context.Context, g uint64, summary bool) (wire.StatusResponse, error) {
	st, err := p.enrollmentPlugin.Status(ctx, g, summary)
	p.mu.Lock()
	ke := p.keyExpiry
	p.mu.Unlock()
	if !ke.IsZero() {
		ms := uint64(ke.UTC().UnixMilli())
		st.KeyExpiryAtUnixMS = &ms
	}
	return st, err
}

type dynamicStatusPlugin struct {
	*retryTestPluginStateful
	mu      sync.Mutex
	statusF func(ctx context.Context, gen uint64, summary bool, base wire.StatusResponse) (wire.StatusResponse, error)
}

func (p *dynamicStatusPlugin) Status(ctx context.Context, gen uint64, summary bool) (wire.StatusResponse, error) {
	base, err := p.retryTestPluginStateful.Status(ctx, gen, summary)
	p.mu.Lock()
	fn := p.statusF
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, gen, summary, base)
	}
	return base, err
}

func TestRingKeyExpiryClampingOnBindRotationAndRefresh(t *testing.T) {
	t.Run("initial_bind_clamps_policy_and_limits_and_rejects_expired_key", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\nschedule: {max_session: 72h}\n"
			m, ep := newEnrollment(t, "needs_confirmation", yaml)
			now := time.Now().UTC()
			keyExp := now.Add(2 * time.Hour)
			kp := &keyExpiryEnrollmentPlugin{enrollmentPlugin: ep, keyExpiry: keyExp}
			ep.c.PluginTransport = kp

			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Mode: "outbound-only", For: 48 * time.Hour,
			}); !errors.Is(err, ErrNeedsLogin) {
				t.Fatalf("expected ErrNeedsLogin, got %v", err)
			}
			login, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Login(t.Context(), LoginRequest{
				ID: wire.NewID(), Expected: login.AuthGeneration, ConfirmTailnet: login.TailnetID, OperationID: login.ID,
			}); err != nil {
				t.Fatalf("confirm login failed: %v", err)
			}

			snap := m.Snapshot()
			if snap.Phase != "ready" || snap.Deadline.NotAfterUnixMS != uint64(keyExp.UnixMilli()) {
				t.Fatalf("initial bind did not clamp wire deadline to KeyExpiryAt: phase=%s dl=%d want=%d",
					snap.Phase, snap.Deadline.NotAfterUnixMS, keyExp.UnixMilli())
			}
			if !snap.Authorization.HardEnd.Equal(keyExp) || snap.Authorization.TicketRotation ||
				!slices.Contains(snap.Authorization.LimitedBy, "identity_expiry") {
				t.Fatalf("initial bind authorization not clamped: %+v", snap.Authorization)
			}
			if lim := readLimits(t, m); lim.Session.Deadline != keyExp {
				t.Fatalf("staged/committed limits not clamped to KeyExpiryAt: %+v want=%v", lim.Session, keyExp)
			}
		})

		// Expired KeyExpiryAt on bind must be rejected with ErrIdentity.
		synctest.Test(t, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\n"
			m, ep := newEnrollment(t, "needs_confirmation", yaml)
			kp := &keyExpiryEnrollmentPlugin{enrollmentPlugin: ep, keyExpiry: time.Now().UTC().Add(-time.Second)}
			ep.c.PluginTransport = kp

			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Mode: "outbound-only", For: time.Hour,
			}); !errors.Is(err, ErrIdentity) {
				t.Fatalf("expected ErrIdentity for expired node key on bind, got %v", err)
			}
			assertUnbound(t, m)
		})
	})

	t.Run("rotation_clamps_next_slice_to_key_expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newBoundedWakeFixture(t, "schedule: {max_session: 72h}\n")
			startSample, _ := f.source.Sample()
			start := startSample.UTC

			if err := f.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: f.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: 48 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()

			// Set KeyExpiryAt to start+15h (longer than first 12h slice, shorter than 48h session).
			keyExp := start.Add(15 * time.Hour)
			f.mu.Lock()
			f.state.IdentityAndDirectory.KeyExpiryAt = keyExp
			f.mu.Unlock()

			advanceWakeClockTo(t, f, start.Add(ContinuousSlice-RotateEarly))
			after := f.Snapshot()
			if after.Phase != "ready" || after.Deadline.NotAfterUnixMS != uint64(keyExp.UnixMilli()) ||
				after.Authorization.TicketRotation || !after.Authorization.HardEnd.Equal(keyExp) ||
				!slices.Contains(after.Authorization.LimitedBy, "identity_expiry") {
				t.Fatalf("rotation did not clamp to KeyExpiryAt: dl=%d want=%d auth=%+v",
					after.Deadline.NotAfterUnixMS, keyExp.UnixMilli(), after.Authorization)
			}
		})
	})

	t.Run("live_refresh_identity_tightens_earlier_key_expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\nschedule: {max_session: 72h}\n"
			m, first := newRetryFixture(t, yaml, nil)
			dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
			first.c.PluginTransport = dp
			m.launch = func(context.Context) (*child, error) { return first.c, nil }

			start := time.Now().UTC()
			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: 12 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			before := m.Snapshot()
			if before.Deadline.NotAfterUnixMS != uint64(start.Add(12*time.Hour).UnixMilli()) {
				t.Fatalf("unexpected initial deadline: %d", before.Deadline.NotAfterUnixMS)
			}

			// Live Status suddenly reports a much earlier KeyExpiryAt (now + 20m).
			earlyKey := start.Add(20 * time.Minute)
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				ms := uint64(earlyKey.UnixMilli())
				base.KeyExpiryAtUnixMS = &ms
				base.ObservationGeneration = 20
				return base, nil
			}
			dp.mu.Unlock()

			m.refreshIdentity(t.Context(), first.c, before.AuthGeneration)
			after := m.Snapshot()
			if after.Phase != "ready" || after.AuthGeneration != before.AuthGeneration+1 ||
				after.Deadline.NotAfterUnixMS != uint64(earlyKey.UnixMilli()) ||
				!after.Authorization.HardEnd.Equal(earlyKey) ||
				!slices.Contains(after.Authorization.LimitedBy, "identity_expiry") {
				t.Fatalf("refreshIdentity did not tighten live deadline to KeyExpiryAt: phase=%s gen=%d->%d dl=%d want=%d auth=%+v",
					after.Phase, before.AuthGeneration, after.AuthGeneration, after.Deadline.NotAfterUnixMS, earlyKey.UnixMilli(), after.Authorization)
			}
		})
	})
}

func TestRingRefreshIdentityTransientRetryVsDefiniteMismatch(t *testing.T) {
	t.Run("transient_rpc_error_seals_admission_and_recovers_on_retry", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\n"
		m, first := newRetryFixture(t, yaml, nil)
		m.refreshRetryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		first.c.PluginTransport = dp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		initial := m.Snapshot()

		var calls atomic.Int32
		secondEntered := make(chan struct{})
		releaseSecond := make(chan struct{})
		dp.mu.Lock()
		dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
			n := calls.Add(1)
			if n == 1 {
				return wire.StatusResponse{}, context.DeadlineExceeded
			}
			if n == 2 {
				close(secondEntered)
				<-releaseSecond
			}
			base.ObservationGeneration = 25
			return base, nil
		}
		dp.mu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.refreshIdentity(t.Context(), first.c, initial.AuthGeneration)
		}()

		<-secondEntered
		// While retry is in flight, admission MUST be sealed immediately!
		mid := m.Snapshot()
		if mid.IdentityAndDirectory.IdentityMatch {
			t.Fatal("transient Status error did not immediately seal IdentityMatch=false")
		}
		if _, _, err := m.BeginStream(t.Context(), "peer-1", noopCloser{}); !errors.Is(err, ErrStopped) {
			t.Fatalf("BeginStream succeeded while identity was unverified: %v", err)
		}

		close(releaseSecond)
		<-done

		after := m.Snapshot()
		if calls.Load() != 2 || first.killed.Load() || after.Phase != "ready" ||
			after.InstanceID != initial.InstanceID || after.AuthGeneration != initial.AuthGeneration ||
			!after.IdentityAndDirectory.IdentityMatch || after.IdentityAndDirectory.DirectoryVersion != 25 {
			t.Fatalf("transient retry did not cleanly recover: calls=%d killed=%v phase=%s gen=%d->%d match=%v dirVer=%d",
				calls.Load(), first.killed.Load(), after.Phase, initial.AuthGeneration, after.AuthGeneration,
				after.IdentityAndDirectory.IdentityMatch, after.IdentityAndDirectory.DirectoryVersion)
		}
		stream, _, err := m.BeginStream(t.Context(), "peer-1", noopCloser{})
		if err != nil {
			t.Fatalf("BeginStream failed after identity recovery: %v", err)
		}
		stream.Close()
	})

	t.Run("exhausted_retries_abort_fail_closed", func(t *testing.T) {
		const yaml = "schema_version: v2\nmode: outbound-only\n"
		m, first := newRetryFixture(t, yaml, nil)
		m.refreshRetryBackoffs = []time.Duration{2 * time.Millisecond, 2 * time.Millisecond}
		dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
		first.c.PluginTransport = dp
		m.launch = func(context.Context) (*child, error) { return first.c, nil }

		if err := m.SetMode(t.Context(), ModeRequest{
			ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration,
			Mode: "outbound-only", For: time.Hour,
		}); err != nil {
			t.Fatal(err)
		}
		initial := m.Snapshot()

		var calls atomic.Int32
		dp.mu.Lock()
		dp.statusF = func(_ context.Context, _ uint64, _ bool, _ wire.StatusResponse) (wire.StatusResponse, error) {
			calls.Add(1)
			return wire.StatusResponse{}, context.DeadlineExceeded
		}
		dp.mu.Unlock()

		m.refreshIdentity(t.Context(), first.c, initial.AuthGeneration)
		after := m.Snapshot()
		if calls.Load() != 3 || !first.killed.Load() || after.Phase != "blocked" || after.AuthGeneration != initial.AuthGeneration+1 {
			t.Fatalf("exhausted retries did not abort fail-closed: calls=%d killed=%v phase=%s gen=%d->%d",
				calls.Load(), first.killed.Load(), after.Phase, initial.AuthGeneration, after.AuthGeneration)
		}
	})

	for _, kind := range []string{"identity_mismatch", "login_required", "dir_regression"} {
		t.Run("definite_failure_zero_retry/"+kind, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\n"
			m, first := newRetryFixture(t, yaml, nil)
			m.refreshRetryBackoffs = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
			dp := &dynamicStatusPlugin{retryTestPluginStateful: first}
			first.c.PluginTransport = dp
			m.launch = func(context.Context) (*child, error) { return first.c, nil }

			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			initial := m.Snapshot()

			var calls atomic.Int32
			dp.mu.Lock()
			dp.statusF = func(_ context.Context, _ uint64, _ bool, base wire.StatusResponse) (wire.StatusResponse, error) {
				calls.Add(1)
				switch kind {
				case "identity_mismatch":
					f := false
					base.IdentityMatch = &f
				case "login_required":
					base.LoginRequired = true
				case "dir_regression":
					base.ObservationGeneration = 1
				}
				return base, nil
			}
			dp.mu.Unlock()

			m.refreshIdentity(t.Context(), first.c, initial.AuthGeneration)
			after := m.Snapshot()
			if calls.Load() != 1 || !first.killed.Load() || after.Phase != "blocked" || after.AuthGeneration != initial.AuthGeneration+1 {
				t.Fatalf("%s did not immediately abort with zero retry: calls=%d killed=%v phase=%s gen=%d->%d",
					kind, calls.Load(), first.killed.Load(), after.Phase, initial.AuthGeneration, after.AuthGeneration)
			}
		})
	}
}
