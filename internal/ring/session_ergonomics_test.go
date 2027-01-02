package ring

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func commitRingYAMLForTest(t *testing.T, paths store.Paths, yaml string, expectedRev uint64) (store.RingConfiguration, store.RingCommit) {
	t.Helper()
	if err := os.MkdirAll(paths.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.RingConfigPath(), []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	daemon, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.Close()
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		t.Fatal(err)
	}
	commit, err := lock.CommitRingConfig(daemon, store.NewRingCommit(cfg, "", ""), expectedRev, "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg, commit
}

func TestRingLoginAuthNOnlyDoesNotAutoStartAcrossRestartOrNextWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const yaml = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: first, days: [sat], start: "00:00", end: "00:02", mode: outbound-only}
    - {id: next, days: [sat], start: "00:03", end: "00:05", mode: outbound-only}
`
		m, p := newEnrollment(t, "needs_login", yaml)
		commitRingYAMLForTest(t, m.paths, yaml, 0)

		first, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID()})
		if err != nil || first.State != "pending" || first.URL == "" {
			t.Fatalf("start login: state=%q err=%v", first.State, err)
		}
		if snap := m.Snapshot(); snap.Desired != (wire.Capabilities{}) || snap.Effective != (wire.Capabilities{}) {
			t.Fatalf("auth-only login requested business capabilities: desired=%v effective=%v", snap.Desired, snap.Effective)
		}
		p.signIn(t)
		cand, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: first.AuthGeneration})
		if err != nil || cand.State != "needs_confirmation" {
			t.Fatalf("candidate: state=%q err=%v", cand.State, err)
		}
		done, err := m.Login(t.Context(), LoginRequest{
			ID: wire.NewID(), Expected: first.AuthGeneration,
			ConfirmTailnet: cand.TailnetID, OperationID: first.ID,
		})
		if err != nil || done.State != "confirmed" {
			t.Fatalf("confirm: state=%q err=%v", done.State, err)
		}

		snap := m.Snapshot()
		if !snap.Binding.SameIdentity(p.identity) || snap.Binding.TemplateArmed || snap.Binding.ArmedTemplate != nil {
			t.Fatalf("auth-only login armed template: %+v", snap.Binding)
		}
		if snap.Phase != "stopped" || snap.InstanceID != "" || snap.Desired != (wire.Capabilities{}) || snap.Effective != (wire.Capabilities{}) {
			t.Fatalf("auth-only login left plugin running: phase=%s id=%q desired=%v eff=%v", snap.Phase, snap.InstanceID, snap.Desired, snap.Effective)
		}
		if snap.Authorization.AuthorizationKind != "none" {
			t.Fatalf("expected authorization_kind=none, got %q", snap.Authorization.AuthorizationKind)
		}

		// Restart manager during active window -> baseline MUST stay stopped.
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		restarted, err := NewManager(m.paths, m.root, Options{Clock: virtualClock{time.Now()}})
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Shutdown(context.Background())
		var launches int
		restarted.launch = func(context.Context) (*child, error) {
			launches++
			return nil, errors.New("should not launch")
		}
		restarted.baseline(restarted.Snapshot().AuthGeneration)
		synctest.Wait()
		if launches != 0 || restarted.Snapshot().Phase != "stopped" || restarted.Snapshot().Effective != (wire.Capabilities{}) {
			t.Fatalf("login-only auto-started on restart: launches=%d phase=%s", launches, restarted.Snapshot().Phase)
		}

		// Advance across the next scheduled window boundary (00:03) -> timer & baseline MUST stay stopped.
		time.Sleep(3*time.Minute + 5*time.Second)
		synctest.Wait()
		restarted.baseline(restarted.Snapshot().AuthGeneration)
		synctest.Wait()
		if launches != 0 || restarted.Snapshot().Phase != "stopped" || restarted.Snapshot().Effective != (wire.Capabilities{}) {
			t.Fatalf("login-only auto-started on next window: launches=%d phase=%s", launches, restarted.Snapshot().Phase)
		}
	})
}

func TestRingUpTemplateEmptyAndOutsideWindowRejected(t *testing.T) {
	t.Run("template_empty", func(t *testing.T) {
		for _, yaml := range []string{"schema_version: v2\n", "schema_version: v2\nmode: stopped\n"} {
			m, first := newRetryFixture(t, yaml, nil)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			var launches int
			m.launch = func(context.Context) (*child, error) {
				launches++
				return first.c, nil
			}
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrTemplateEmpty) {
				t.Fatalf("bare up on empty template: got %v, want ErrTemplateEmpty", err)
			}
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, For: time.Hour}); !errors.Is(err, ErrTemplateEmpty) {
				t.Fatalf("bounded up on empty template: got %v, want ErrTemplateEmpty", err)
			}
			if launches != 0 || m.Snapshot().Binding.TemplateArmed {
				t.Fatalf("empty template launched or armed: launches=%d armed=%v", launches, m.Snapshot().Binding.TemplateArmed)
			}
		}
	})

	t.Run("outside_window", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: later, days: [sat], start: "02:00", end: "03:00", mode: outbound-only}
`
			m, first := newRetryFixture(t, yaml, nil)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			m.launch = func(context.Context) (*child, error) { return first.c, nil }
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrOutsideWindow) {
				t.Fatalf("bare up outside window: got %v, want ErrOutsideWindow", err)
			}
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, For: time.Hour}); !errors.Is(err, ErrOutsideWindow) {
				t.Fatalf("bounded up outside window: got %v, want ErrOutsideWindow", err)
			}
			if m.Snapshot().Binding.TemplateArmed {
				t.Fatal("rejected outside-window up armed template")
			}

			// Explicit capability override with --for succeeds outside window without arming template.
			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration,
				Mode: "outbound-only", For: time.Hour,
			}); err != nil {
				t.Fatalf("explicit override outside window failed: %v", err)
			}
			snap := m.Snapshot()
			if snap.Phase != "ready" || snap.Effective != (wire.Capabilities{Outbound: true}) || snap.Binding.TemplateArmed {
				t.Fatalf("unexpected override state: phase=%s eff=%v armed=%v", snap.Phase, snap.Effective, snap.Binding.TemplateArmed)
			}
			if snap.Authorization.AuthorizationKind != "manual_session" || snap.Authorization.AutoRenew {
				t.Fatalf("unexpected override auth metadata: %+v", snap.Authorization)
			}
		})
	})
}

func TestRingExplicitOverrideRequiresDuration(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	m, first := newRetryFixture(t, yaml, nil)
	m.launch = func(context.Context) (*child, error) { return first.c, nil }

	// Explicit mode matching template still requires For.
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Mode: "outbound-only"}); !errors.Is(err, ErrDurationRequired) {
		t.Fatalf("SetMode outbound-only without For: got %v, want ErrDurationRequired", err)
	}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Mode: "outbound-only"}); !errors.Is(err, ErrDurationRequired) {
		t.Fatalf("SetMode Up+outbound-only without For: got %v, want ErrDurationRequired", err)
	}
	outCaps := wire.Capabilities{Outbound: true}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Capabilities: &outCaps}); !errors.Is(err, ErrDurationRequired) {
		t.Fatalf("SetMode explicit capabilities without For: got %v, want ErrDurationRequired", err)
	}
	if err := m.SetCapabilityAt(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, "outbound", true, 0); !errors.Is(err, ErrDurationRequired) {
		t.Fatalf("SetCapabilityAt enable outbound without For: got %v, want ErrDurationRequired", err)
	}
	if err := m.SetCapabilityAt(t.Context(), wire.NewID(), m.Snapshot().AuthGeneration, "inbound", true, 0); !errors.Is(err, ErrDurationRequired) {
		t.Fatalf("SetCapabilityAt enable inbound without For: got %v, want ErrDurationRequired", err)
	}

	// stopped, all-zero capabilities, and disable succeed without For.
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Mode: "stopped"}); err != nil {
		t.Fatalf("SetMode stopped without For: %v", err)
	}
	zeroCaps := wire.Capabilities{}
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Capabilities: &zeroCaps}); err != nil {
		t.Fatalf("SetMode zero capabilities without For: %v", err)
	}
	if err := m.SetCapabilityAt(t.Context(), wire.NewID(), 0, "outbound", false, 0); err != nil {
		t.Fatalf("SetCapabilityAt disable without For: %v", err)
	}
}

type hookEnrollmentPlugin struct {
	*enrollmentPlugin
	confirmed bool
	onConfirm func()
}

func (p *hookEnrollmentPlugin) Login(ctx context.Context, g uint64, req wire.LoginRequest) (wire.LoginResponse, error) {
	resp, err := p.enrollmentPlugin.Login(ctx, g, req)
	if err == nil && req.ConfirmTailnet != "" {
		p.loginMu.Lock()
		p.confirmed = true
		p.loginMu.Unlock()
	}
	return resp, err
}

func (p *hookEnrollmentPlugin) Status(ctx context.Context, g uint64, summary bool) (wire.StatusResponse, error) {
	p.loginMu.Lock()
	var fn func()
	if p.confirmed && p.onConfirm != nil {
		fn = p.onConfirm
		p.onConfirm = nil
	}
	p.loginMu.Unlock()
	if fn != nil {
		fn()
	}
	return p.enrollmentPlugin.Status(ctx, g, summary)
}

func TestRingEnrollmentFreezeDetectsABACommitAndWindowExpiry(t *testing.T) {
	t.Run("aba_commit_before_confirm", func(t *testing.T) {
		const yamlA = "schema_version: v2\nmode: outbound-only\n"
		const yamlB = "schema_version: v2\nmode: inbound-only\n"
		m, p := newEnrollment(t, "needs_login", yamlA)
		commitRingYAMLForTest(t, m.paths, yamlA, 0)

		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
			t.Fatal(err)
		}
		start, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
		if err != nil {
			t.Fatal(err)
		}
		p.signIn(t)

		// Mutate commit A -> B -> A so YAML bytes match A again, but revision bumped 1 -> 2 -> 3.
		commitRingYAMLForTest(t, m.paths, yamlB, 1)
		commitRingYAMLForTest(t, m.paths, yamlA, 2)

		_, err = m.Login(t.Context(), LoginRequest{
			ID: wire.NewID(), Expected: 1, ConfirmTailnet: "tn", OperationID: start.ID,
		})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation on A->B->A commit bump, got %v", err)
		}
		assertUnbound(t, m)
	})

	t.Run("aba_commit_after_confirm_binds_identity_only", func(t *testing.T) {
		const yamlA = "schema_version: v2\nmode: outbound-only\n"
		const yamlB = "schema_version: v2\nmode: inbound-only\n"
		m, p := newEnrollment(t, "needs_login", yamlA)
		commitRingYAMLForTest(t, m.paths, yamlA, 0)
		hook := &hookEnrollmentPlugin{
			enrollmentPlugin: p,
			onConfirm: func() {
				commitRingYAMLForTest(t, m.paths, yamlB, 1)
				commitRingYAMLForTest(t, m.paths, yamlA, 2)
			},
		}
		p.c.PluginTransport = hook

		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
			t.Fatal(err)
		}
		start, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
		if err != nil {
			t.Fatal(err)
		}
		p.signIn(t)
		_, err = m.Login(t.Context(), LoginRequest{
			ID: wire.NewID(), Expected: 1, ConfirmTailnet: "tn", OperationID: start.ID,
		})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation after post-confirm A->B->A, got %v", err)
		}
		snap := m.Snapshot()
		if !snap.Binding.SameIdentity(p.identity) || snap.Binding.TemplateArmed || snap.Phase != "stopped" || snap.Effective != (wire.Capabilities{}) {
			t.Fatalf("post-confirm A->B->A must bind identity disarmed and stay stopped: phase=%s armed=%v eff=%v binding=%+v",
				snap.Phase, snap.Binding.TemplateArmed, snap.Effective, snap.Binding)
		}
	})

	t.Run("window_expiry_during_confirmation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: short, days: [sat], start: "00:00", end: "00:02", mode: outbound-only}
`
			m, p := newEnrollment(t, "needs_login", yaml)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			hook := &hookEnrollmentPlugin{
				enrollmentPlugin: p,
				onConfirm: func() {
					// Advance clock past window end (00:02) after plugin confirms identity.
					time.Sleep(2*time.Minute + time.Second)
				},
			}
			p.c.PluginTransport = hook

			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
				t.Fatal(err)
			}
			start, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
			if err != nil {
				t.Fatal(err)
			}
			p.signIn(t)
			_, err = m.Login(t.Context(), LoginRequest{
				ID: wire.NewID(), Expected: 1, ConfirmTailnet: "tn", OperationID: start.ID,
			})
			if !errors.Is(err, ErrOutsideWindow) {
				t.Fatalf("expected ErrOutsideWindow when window ends during confirm, got %v", err)
			}
			snap := m.Snapshot()
			if !snap.Binding.SameIdentity(p.identity) || snap.Binding.TemplateArmed || snap.Phase != "stopped" || snap.Effective != (wire.Capabilities{}) {
				t.Fatalf("window expiry must bind identity disarmed and keep business stopped: phase=%s armed=%v eff=%v",
					snap.Phase, snap.Binding.TemplateArmed, snap.Effective)
			}
		})
	})

	t.Run("deadline_expiry_during_confirmation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\n"
			m, p := newEnrollment(t, "needs_login", yaml)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			hook := &hookEnrollmentPlugin{
				enrollmentPlugin: p,
				onConfirm: func() {
					time.Sleep(time.Minute + time.Second)
				},
			}
			p.c.PluginTransport = hook

			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, For: time.Minute}); !errors.Is(err, ErrNeedsLogin) {
				t.Fatal(err)
			}
			start, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
			if err != nil {
				t.Fatal(err)
			}
			p.signIn(t)
			_, err = m.Login(t.Context(), LoginRequest{
				ID: wire.NewID(), Expected: 1, ConfirmTailnet: "tn", OperationID: start.ID,
			})
			if !errors.Is(err, ErrDeadlineExpired) {
				t.Fatalf("expected ErrDeadlineExpired when deadline expires during confirm, got %v", err)
			}
			snap := m.Snapshot()
			if !snap.Binding.SameIdentity(p.identity) || snap.Binding.TemplateArmed || snap.Phase != "stopped" || snap.Effective != (wire.Capabilities{}) {
				t.Fatalf("deadline expiry must bind identity disarmed and keep business stopped: phase=%s armed=%v eff=%v",
					snap.Phase, snap.Binding.TemplateArmed, snap.Effective)
			}
		})
	})
}

type diagClock struct {
	mu      sync.Mutex
	sample  ClockSample
	err     error
	wakeSeq uint64
	hasWake bool
}

func (c *diagClock) Sample() (ClockSample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sample, c.err
}

func (c *diagClock) WakeSequence() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasWake {
		return 0, os.ErrNotExist
	}
	return c.wakeSeq, nil
}

func TestRingStatusAuthorizationTransparencyAndClockDiagnostics(t *testing.T) {
	t.Run("template_continuous_and_manual_capability", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = "schema_version: v2\nmode: outbound-only\nschedule: {max_session: 45m}\n"
			m, first := newRetryFixture(t, yaml, nil)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			m.launch = func(context.Context) (*child, error) { return first.c, nil }

			// 1. Continuous template activation (`ring up`).
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatal(err)
			}
			a, _ := m.Status(t.Context())
			now := time.Now().UTC()
			var ps PublicStatus
			cd := m.ClockDiagnostics()
			PopulatePublicStatusTransparency(&ps, a, now, &cd)
			if ps.TemplateArmed == nil || !*ps.TemplateArmed {
				t.Fatalf("expected template_armed=true, got %v", ps.TemplateArmed)
			}
			if ps.AuthorizationKind == nil || *ps.AuthorizationKind != "template_continuous" {
				t.Fatalf("expected template_continuous, got %v", ps.AuthorizationKind)
			}
			if ps.HardEnd != nil || ps.WireEnd == nil || ps.RotateAt == nil {
				t.Fatalf("continuous template ends: hard=%v wire=%v rotate=%v", ps.HardEnd, ps.WireEnd, ps.RotateAt)
			}
			if ps.AutoRenew == nil || !*ps.AutoRenew || ps.TicketRotation == nil || !*ps.TicketRotation {
				t.Fatalf("continuous template flags: autoRenew=%v ticketRotation=%v", ps.AutoRenew, ps.TicketRotation)
			}
			if !slices.Equal(ps.LimitedBy, []string{"wire_slice"}) {
				t.Fatalf("continuous limited_by=%v, want [wire_slice]", ps.LimitedBy)
			}
			if ps.CapabilityDetails == nil || ps.CapabilityDetails.Outbound == nil ||
				ps.CapabilityDetails.Outbound.AuthorizationKind != "template_continuous" || !ps.CapabilityDetails.Outbound.AutoRenew {
				t.Fatalf("unexpected outbound detail: %+v", ps.CapabilityDetails)
			}

			// Verify JSON round-trip includes new fields cleanly.
			raw, err := json.Marshal(ps)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"template_armed", "authorization_kind", "wire_end", "rotate_at", "auto_renew", "ticket_rotation", "limited_by", "capability_details", "clock_diagnostics"} {
				if _, ok := decoded[key]; !ok {
					t.Fatalf("missing JSON field %q in %s", key, string(raw))
				}
			}
			if _, ok := decoded["hard_end"]; ok {
				t.Fatalf("continuous template should omit hard_end: %s", string(raw))
			}

			// 2. Add manual capability (`inbound` for 20m) onto running continuous outbound.
			if err := m.SetCapabilityAt(t.Context(), wire.NewID(), a.AuthGeneration, "inbound", true, 20*time.Minute); err != nil {
				t.Fatal(err)
			}
			a, _ = m.Status(t.Context())
			ps = PublicStatus{}
			PopulatePublicStatusTransparency(&ps, a, now, nil)
			if ps.CapabilityDetails == nil || ps.CapabilityDetails.Inbound == nil ||
				ps.CapabilityDetails.Inbound.AuthorizationKind != "manual_capability" ||
				ps.CapabilityDetails.Inbound.AutoRenew || ps.CapabilityDetails.Inbound.HardEnd == nil {
				t.Fatalf("unexpected inbound manual_capability detail: %+v", ps.CapabilityDetails)
			}

			// 3. Manual session capped by max_session (45m).
			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: a.AuthGeneration, Mode: "outbound-only", For: 45 * time.Minute,
			}); err != nil {
				t.Fatal(err)
			}
			a, _ = m.Status(t.Context())
			ps = PublicStatus{}
			PopulatePublicStatusTransparency(&ps, a, now, nil)
			if ps.AuthorizationKind == nil || *ps.AuthorizationKind != "manual_session" ||
				ps.AutoRenew == nil || *ps.AutoRenew || ps.SessionDeadline == nil || ps.HardEnd == nil ||
				!slices.Equal(ps.LimitedBy, []string{"max_session", "requested_duration"}) {
				t.Fatalf("unexpected manual_session status: kind=%v auto=%v limited=%v", ps.AuthorizationKind, ps.AutoRenew, ps.LimitedBy)
			}

			// 4. Down records stop_protection & stop_trigger_reason.
			if _, err := m.Down(t.Context(), wire.NewID()); err != nil {
				t.Fatal(err)
			}
			a, _ = m.Status(t.Context())
			ps = PublicStatus{}
			PopulatePublicStatusTransparency(&ps, a, now, nil)
			if ps.StopProtection == nil || *ps.StopProtection != "manual_stop" ||
				ps.StopTriggerReason == nil || *ps.StopTriggerReason != "manual_stop" ||
				ps.AuthorizationKind == nil || *ps.AuthorizationKind != "none" {
				t.Fatalf("unexpected stopped transparency: prot=%v trigger=%v kind=%v", ps.StopProtection, ps.StopTriggerReason, ps.AuthorizationKind)
			}
		})
	})

	t.Run("template_window_and_template_bounded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const yaml = `schema_version: v2
schedule:
  timezone: UTC
  max_session: 4h
  windows:
    - {id: work, days: [sat], start: "00:00", end: "02:00", mode: bidirectional}
`
			m, first := newRetryFixture(t, yaml, nil)
			commitRingYAMLForTest(t, m.paths, yaml, 0)
			m.launch = func(context.Context) (*child, error) { return first.c, nil }

			// Windowed template (`ring up`).
			if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
				t.Fatal(err)
			}
			a, _ := m.Status(t.Context())
			var ps PublicStatus
			PopulatePublicStatusTransparency(&ps, a, time.Now().UTC(), nil)
			if ps.AuthorizationKind == nil || *ps.AuthorizationKind != "template_window" ||
				ps.AutoRenew == nil || !*ps.AutoRenew || ps.TicketRotation == nil || *ps.TicketRotation ||
				ps.HardEnd == nil || ps.WireEnd == nil || *ps.HardEnd != *ps.WireEnd ||
				!slices.Equal(ps.LimitedBy, []string{"window_end"}) {
				t.Fatalf("unexpected template_window: kind=%v auto=%v rot=%v hard=%v wire=%v limited=%v",
					ps.AuthorizationKind, ps.AutoRenew, ps.TicketRotation, ps.HardEnd, ps.WireEnd, ps.LimitedBy)
			}

			// Bounded template (`ring up --for 30m`, shorter than window).
			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: a.AuthGeneration, Up: true, For: 30 * time.Minute,
			}); err != nil {
				t.Fatal(err)
			}
			a, _ = m.Status(t.Context())
			ps = PublicStatus{}
			PopulatePublicStatusTransparency(&ps, a, time.Now().UTC(), nil)
			if ps.AuthorizationKind == nil || *ps.AuthorizationKind != "template_bounded" ||
				ps.AutoRenew == nil || *ps.AutoRenew || ps.SessionDeadline == nil ||
				!slices.Equal(ps.LimitedBy, []string{"requested_duration"}) {
				t.Fatalf("unexpected template_bounded (30m): kind=%v auto=%v limited=%v", ps.AuthorizationKind, ps.AutoRenew, ps.LimitedBy)
			}

			// Bounded template (`ring up --for 3h`, capped by 2h window_end).
			if err := m.SetMode(t.Context(), ModeRequest{
				ID: wire.NewID(), Expected: a.AuthGeneration, Up: true, For: 3 * time.Hour,
			}); err != nil {
				t.Fatal(err)
			}
			a, _ = m.Status(t.Context())
			ps = PublicStatus{}
			PopulatePublicStatusTransparency(&ps, a, time.Now().UTC(), nil)
			if ps.AuthorizationKind == nil || *ps.AuthorizationKind != "template_bounded" ||
				ps.AutoRenew == nil || *ps.AutoRenew ||
				!slices.Equal(ps.LimitedBy, []string{"window_end"}) {
				t.Fatalf("unexpected template_bounded (3h capped by window): kind=%v auto=%v limited=%v", ps.AuthorizationKind, ps.AutoRenew, ps.LimitedBy)
			}
		})
	})

	t.Run("clock_diagnostics_faults", func(t *testing.T) {
		base := ClockSample{UTC: time.UnixMilli(1700000000000).UTC(), Monotonic: 10 * time.Second, Boot: 10 * time.Second}

		// Healthy with kernel wake counter.
		clk := &diagClock{sample: base, wakeSeq: 42, hasWake: true}
		mc := newManagerClock(clk)
		if _, err := mc.check(false); err != nil {
			t.Fatal(err)
		}
		dto := mc.ClockDiagnostics()
		if dto.RecoveryState != "healthy" || dto.RecoveryBlocker != "" || dto.ClockFaultKind != "" ||
			!dto.KernelWakeKnown || dto.KernelWakeCounter == nil || *dto.KernelWakeCounter != 42 ||
			dto.BootMinusMonoMS == nil || *dto.BootMinusMonoMS != 0 || dto.UTCMinusBootMS == nil || *dto.UTCMinusBootMS != 0 {
			t.Fatalf("healthy clock diagnostics mismatch: %+v", dto)
		}

		// Fault classifications.
		for _, tc := range []struct {
			name        string
			mutate      func(*diagClock)
			wantFault   string
			wantState   string
			wantBlocker string
			checkDeltas func(*testing.T, ClockDiagnosticsDTO)
		}{
			{
				name: "utc_skew",
				mutate: func(c *diagClock) {
					c.sample.UTC = c.sample.UTC.Add(5 * time.Second)
				},
				wantFault:   "utc_skew",
				wantState:   "terminal_restart_required",
				wantBlocker: "tracker_terminal",
				checkDeltas: func(t *testing.T, d ClockDiagnosticsDTO) {
					if d.UTCMinusBootMS == nil || *d.UTCMinusBootMS != 5000 || d.UTCDeltaMS == nil || *d.UTCDeltaMS != 5000 {
						t.Fatalf("utc_skew deltas: %+v", d)
					}
				},
			},
			{
				name: "utc_backward",
				mutate: func(c *diagClock) {
					c.sample.UTC = c.sample.UTC.Add(-1500 * time.Millisecond)
				},
				wantFault:   "utc_backward",
				wantState:   "terminal_restart_required",
				wantBlocker: "tracker_terminal",
				checkDeltas: func(t *testing.T, d ClockDiagnosticsDTO) {
					if d.UTCDeltaMS == nil || *d.UTCDeltaMS != -1500 {
						t.Fatalf("utc_backward delta: %+v", d)
					}
				},
			},
			{
				name: "mono_backward",
				mutate: func(c *diagClock) {
					c.sample.Monotonic -= time.Second
				},
				wantFault:   "mono_backward",
				wantState:   "terminal_restart_required",
				wantBlocker: "tracker_terminal",
			},
			{
				name: "boot_backward",
				mutate: func(c *diagClock) {
					c.sample.Boot -= time.Second
				},
				wantFault:   "boot_backward",
				wantState:   "terminal_restart_required",
				wantBlocker: "tracker_terminal",
			},
			{
				name: "sample_error",
				mutate: func(c *diagClock) {
					c.err = errors.New("clock broken")
				},
				wantFault:   "sample_error",
				wantState:   "terminal_restart_required",
				wantBlocker: "clock_sample_failed",
			},
			{
				name: "sleep_gap_without_wake_counter",
				mutate: func(c *diagClock) {
					c.hasWake = false
					c.sample.UTC = c.sample.UTC.Add(3 * time.Second)
					c.sample.Boot += 3 * time.Second
				},
				wantFault:   "sleep_gap",
				wantState:   "reconciling",
				wantBlocker: "kernel_wake_counter_unavailable",
				checkDeltas: func(t *testing.T, d ClockDiagnosticsDTO) {
					if d.BootMinusMonoMS == nil || *d.BootMinusMonoMS != 3000 || d.KernelWakeKnown {
						t.Fatalf("sleep_gap deltas: %+v", d)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := &diagClock{sample: base, wakeSeq: 7, hasWake: true}
				mc := newManagerClock(c)
				if _, err := mc.check(false); err != nil {
					t.Fatal(err)
				}
				tc.mutate(c)
				if _, err := mc.check(false); err == nil {
					t.Fatal("expected clock fault")
				}
				d := mc.ClockDiagnostics()
				if d.ClockFaultKind != tc.wantFault || d.RecoveryState != tc.wantState || d.RecoveryBlocker != tc.wantBlocker {
					t.Fatalf("got fault=%q state=%q blocker=%q, want fault=%q state=%q blocker=%q",
						d.ClockFaultKind, d.RecoveryState, d.RecoveryBlocker, tc.wantFault, tc.wantState, tc.wantBlocker)
				}
				if tc.checkDeltas != nil {
					tc.checkDeltas(t, d)
				}
			})
		}

		// Verify wake_unverified transition when counterless resume fails.
		c := &diagClock{sample: base, hasWake: false}
		mc = newManagerClock(c)
		if _, err := mc.check(false); err != nil {
			t.Fatal(err)
		}
		c.sample.UTC = c.sample.UTC.Add(2 * time.Second)
		c.sample.Boot += 2 * time.Second
		if _, err := mc.check(false); !errors.Is(err, ErrReconcileRequired) {
			t.Fatalf("expected ErrReconcileRequired, got %v", err)
		}
		if mc.resume(mc.current.Load(), wakeMarker{}) {
			t.Fatal("counterless resume unexpectedly succeeded")
		}
		d := mc.ClockDiagnostics()
		if d.ClockFaultKind != "wake_unverified" || d.RecoveryState != "terminal_restart_required" || d.RecoveryBlocker != "kernel_wake_counter_unavailable" {
			t.Fatalf("wake_unverified diagnostics: %+v", d)
		}
	})
}
