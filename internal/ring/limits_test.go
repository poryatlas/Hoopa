package ring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const limitsYAML = "schema_version: v2\nmode: bidirectional\n"

func limitsPlugin() *retryTestPluginStateful {
	p := &retryTestPluginStateful{}
	p.c = &child{PluginTransport: p, id: wire.NewID(), done: make(chan struct{}), kill: p.Close}
	return p
}

func limitFixture(t *testing.T, yaml string) (*Manager, *retryTestPluginStateful) {
	t.Helper()
	m, first := newRetryFixture(t, yaml, []time.Duration{time.Second})
	if yaml != "" {
		cfg, _ := commitRingYAMLForTest(t, m.paths, yaml, 0)
		if err := m.disk.ArmTemplate(m.Snapshot().Binding, store.RingArmedTemplateFromConfig(cfg)); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		_ = m.refreshLocked()
		m.mu.Unlock()
	}
	m.launch = func(context.Context) (*child, error) { return first.c, nil }
	return m, first
}

func readLimits(t *testing.T, m *Manager) store.RingLimits {
	t.Helper()
	l, err := m.disk.Limits()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Discard the volatile policy and child without Down, expiry processing,
// or writing any stop. Only the durable state is shared with the new daemon.
func restartLimits(t *testing.T, m *Manager, elapsed time.Duration) *Manager {
	t.Helper()
	m.serial.Lock()
	m.mu.Lock()
	c := m.child
	m.mu.Unlock()
	if c != nil {
		if err := m.abort(c); err != nil {
			t.Fatal(err)
		}
	}
	m.serial.Unlock()
	if err := m.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(elapsed)
	next, err := NewManager(m.paths, m.root, Options{Clock: virtualClock{time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = next.Shutdown(context.Background()) })
	next.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
	next.baseline(next.Snapshot().AuthGeneration)
	return next
}

func grantLimit(t *testing.T, m *Manager, single bool, ttl time.Duration) {
	t.Helper()
	gen := m.Snapshot().AuthGeneration
	var err error
	if single {
		err = m.SetCapabilityAt(t.Context(), wire.NewID(), gen, "inbound", true, ttl)
	} else {
		err = m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: gen, Mode: "inbound-only", For: ttl})
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestRingLimitsCrashRecovery(t *testing.T) {
	for _, scope := range []string{"session", "inbound"} {
		for _, when := range []string{"before", "after"} {
			t.Run(scope+"/"+when, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					single := scope == "inbound"
					m, _ := limitFixture(t, limitsYAML)
					deadline := time.Now().UTC().Add(time.Hour)
					grantLimit(t, m, single, time.Hour)
					l := readLimits(t, m)
					if single && l.Inbound.Deadline != deadline || !single && (l.Session.Deadline != deadline || !l.Session.Inbound || l.Session.Outbound) {
						t.Fatalf("incorrect scope: %+v", l)
					}
					if when == "before" {
						m = restartLimits(t, m, 50*time.Minute)
						st := m.Snapshot()
						if st.Phase != "ready" || !st.Effective.Inbound || st.Effective.Outbound != single ||
							st.Inbound.Deadline.TTLMS != 600000 || st.Inbound.Deadline.NotAfterUnixMS != uint64(deadline.UnixMilli()) {
							t.Fatalf("restored %v, inbound deadline %+v", st.Effective, st.Inbound.Deadline)
						}
						if single && st.Outbound.Deadline.TTLMS != uint64(ContinuousSlice.Milliseconds()) {
							t.Fatal("inbound countdown shortened outbound")
						}
						// Crash again in the same hour. No new issuance.
						m = restartLimits(t, m, 9*time.Minute)
						if st := m.Snapshot(); st.Inbound.Deadline == nil || st.Inbound.Deadline.TTLMS != 60000 {
							t.Fatal("restart extended the limit")
						}
					}
					m = restartLimits(t, m, deadline.Sub(time.Now())+time.Minute)
					for range 2 {
						st := m.Snapshot()
						if st.Effective != (wire.Capabilities{Outbound: single}) || st.ManualStop.Active == single || st.PerCapabilityStops.Inbound.Active != single {
							t.Fatalf("bad expiry: %+v %+v", st.Effective, st.RingAuthorizationState)
						}
						stop, reason := st.ManualStop, "session_expired"
						if single {
							stop, reason = st.PerCapabilityStops.Inbound, "capability_expired"
						}
						if stop.Reason != reason || stop.RecordedAt != deadline || !stop.NextStart.IsZero() {
							t.Fatalf("expiry evidence: %+v", stop)
						}
						if l := readLimits(t, m); !l.Session.Deadline.IsZero() || !l.Inbound.Deadline.IsZero() {
							t.Fatal("expired record was not retired")
						}
						m = restartLimits(t, m, time.Hour)
					}
					if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true}); err != nil {
						t.Fatal(err)
					}
					m = restartLimits(t, m, time.Hour)
					if st := m.Snapshot(); st.Effective != (wire.Capabilities{Outbound: true, Inbound: true}) || st.Inbound.Deadline.TTLMS != uint64(ContinuousSlice.Milliseconds()) {
						t.Fatalf("explicit template start did not release limits: %+v", st.Effective)
					}
				})
			})
		}
	}
}

func TestRingLimitsNeverGrantRights(t *testing.T) {
	for _, scope := range []string{"session", "inbound"} {
		t.Run(scope, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := limitFixture(t, "schema_version: v2\nmode: outbound-only\n")
				grantLimit(t, m, scope == "inbound", time.Hour)
				m = restartLimits(t, m, 10*time.Minute)
				if st := m.Snapshot(); st.Effective != (wire.Capabilities{Outbound: scope == "inbound"}) {
					t.Fatalf("limit became a grant: %v", st.Effective)
				}
				if err := os.Remove(m.paths.RingConfigPath()); err != nil {
					t.Fatal(err)
				}
				m = restartLimits(t, m, time.Minute)
				if st := m.Snapshot(); st.InstanceID != "" || st.Effective != (wire.Capabilities{}) {
					t.Fatal("missing baseline revived a temporary authorization")
				}
				m = restartLimits(t, m, time.Hour)
				if st := m.Snapshot(); !st.ManualStop.Active && !st.PerCapabilityStops.Inbound.Active {
					t.Fatal("missing baseline lost expiry evidence")
				}
			})
		})
	}
}

func TestRingLimitsReleaseWindows(t *testing.T) {

	const schedule = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: current, days: [sat], start: "00:00", end: "01:00", mode: bidirectional}
    - {id: tied, days: [sat], start: "01:00", end: "02:00", mode: bidirectional}
    - {id: next, days: [sat], start: "03:00", end: "04:00", mode: bidirectional}
`
	const edited = `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: earlier, days: [sat], start: "02:00", end: "04:00", mode: bidirectional}
    - {id: real, days: [sat], start: "04:00", end: "05:00", mode: bidirectional}
`
	for _, scope := range []string{"session", "inbound"} {
		t.Run(scope, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now().UTC() // Saturday midnight in the synctest clock.
				m, _ := limitFixture(t, schedule)
				single := scope == "inbound"
				if single {
					if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
						t.Fatal(err)
					}
					grantLimit(t, m, true, 2*time.Hour) // shortened to the window end
				} else {
					grantLimit(t, m, false, time.Hour)
				}
				l := readLimits(t, m)
				record := l.Session.RingTimeLimit
				if single {
					record = l.Inbound
				}
				if record.Deadline != start.Add(time.Hour) || record.NextStart != start.Add(3*time.Hour) {
					t.Fatalf("wrong window boundary: %+v", record)
				}
				m = restartLimits(t, m, 50*time.Minute)
				if st := m.Snapshot(); !st.Effective.Inbound || st.Inbound.Deadline.TTLMS != 600000 {
					t.Fatal("same-window restart lost countdown")
				}
				m = restartLimits(t, m, 10*time.Minute)
				if st := m.Snapshot(); st.Effective != (wire.Capabilities{Outbound: single}) {
					t.Fatalf("expiry did not win tie: %v", st.Effective)
				}
				editedCfg, _ := commitRingYAMLForTest(t, m.paths, edited, 1)
				if err := m.disk.ArmTemplate(m.Snapshot().Binding, store.RingArmedTemplateFromConfig(editedCfg)); err != nil {
					t.Fatal(err)
				}
				m = restartLimits(t, m, 2*time.Hour)
				st := m.Snapshot()
				stop := st.ManualStop
				if single {
					stop = st.PerCapabilityStops.Inbound
				}
				if st.Effective.Inbound || stop.NextStart != start.Add(4*time.Hour) {
					t.Fatalf("edited window released early: %+v", stop)
				}
				m = restartLimits(t, m, time.Hour)
				if st := m.Snapshot(); !st.Effective.Inbound || st.ManualStop.Active || st.PerCapabilityStops.Inbound.Active {
					t.Fatalf("actual new window did not release: %+v", st.RingAuthorizationState)
				}
			})
		})
	}
}

func TestRingLimitsLoginAndInterruptedRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		yaml := limitsYAML + "schedule: {max_session: 45m}\n"
		m, p := newEnrollment(t, "needs_confirmation", yaml)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		start := time.Now().UTC()
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Mode: "bidirectional", For: 45 * time.Minute}); !errors.Is(err, ErrNeedsLogin) {
			t.Fatal(err)
		}
		login, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
		if err != nil || login.State != "needs_confirmation" {
			t.Fatal(login.State, err)
		}
		if l := readLimits(t, m); l.Revision != 0 {
			t.Fatal("pending login changed limits")
		}
		time.Sleep(time.Minute)
		// Simulate loss after binding and before the first policy commits.
		p.lose = "prepare"
		_, err = m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: login.AuthGeneration, ConfirmTailnet: login.TailnetID, OperationID: login.ID})
		if err == nil {
			t.Fatal("unexpected login success")
		}
		if l := readLimits(t, m); l.Session.IssuedAt != start || l.Session.Deadline != start.Add(45*time.Minute) {
			t.Fatalf("lost initial bounded login: %+v", l)
		}
		// Failed first-time login must NOT arm automatic startup across restart.
		m = restartLimits(t, m, 34*time.Minute)
		if st := m.Snapshot(); st.Phase != "stopped" || st.Binding.TemplateArmed || st.Effective != (wire.Capabilities{}) {
			t.Fatalf("failed bounded login auto-started after restart: phase=%s armed=%v eff=%v", st.Phase, st.Binding.TemplateArmed, st.Effective)
		}
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true}); err != nil {
			t.Fatal(err)
		}
		m = restartLimits(t, m, 11*time.Minute)
		if st := m.Snapshot(); st.Inbound.Deadline == nil || st.Inbound.Deadline.TTLMS != uint64(ContinuousSlice.Milliseconds()) {
			t.Fatal("explicit up did not release the login limit")
		}
	})
}

func TestRingLimitsFailedReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		yaml := limitsYAML + "node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}\n"
		m, p := newEnrollment(t, "running", yaml)
		commitRingYAMLForTest(t, m.paths, yaml, 0)
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		grantLimit(t, m, false, time.Hour)
		original := readLimits(t, m)
		p.lose = "commit"
		err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "bidirectional", For: 2 * time.Hour})
		if err == nil {
			t.Fatal("failed commit reported success")
		}
		if got := readLimits(t, m); !got.Equal(original) {
			t.Fatalf("lost commit released prior ceiling: %+v", got)
		}
		m = restartLimits(t, m, 50*time.Minute)
		if st := m.Snapshot(); st.Effective != (wire.Capabilities{Inbound: true}) || st.Inbound.Deadline.TTLMS != 600000 {
			t.Fatal("failed expansion replayed")
		}
	})
}

func TestRingLimitsCorruptionFencesChild(t *testing.T) {
	m, first := limitFixture(t, limitsYAML)
	grantLimit(t, m, false, time.Hour)
	if err := os.Remove(filepath.Join(m.paths.RingStateDir(), "limits.json")); err != nil {
		t.Fatal(err)
	}
	err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true})
	if !errors.Is(err, ErrLockdown) || !first.killed.Load() || m.Snapshot().Effective != (wire.Capabilities{}) {
		t.Fatalf("corrupt limits left a child active: %v", err)
	}
	m = restartLimits(t, m, 0)
	if st := m.Snapshot(); !st.Lockdown.Active || st.InstanceID != "" {
		t.Fatalf("corrupt limits did not fence startup: %+v", st.Effective)
	}
}

func TestRingLimitsPluginRetry(t *testing.T) {
	for _, scope := range []string{"session", "inbound"} {
		for _, when := range []string{"before", "after"} {
			t.Run(scope+"/"+when, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					m, first := limitFixture(t, limitsYAML)
					single := scope == "inbound"
					delay := 20 * time.Second
					if when == "after" {
						delay = 70 * time.Second
					}
					m.retryBackoffs = []time.Duration{delay}
					deadline := time.Now().UTC().Add(time.Minute)
					grantLimit(t, m, single, time.Minute)
					m.launch = func(context.Context) (*child, error) { return limitsPlugin().c, nil }
					first.crash()
					synctest.Wait()
					time.Sleep(delay)
					synctest.Wait()
					st := m.Snapshot()
					if when == "before" {
						if st.Effective != (wire.Capabilities{Outbound: single, Inbound: true}) ||
							st.Inbound.Deadline.NotAfterUnixMS != uint64(deadline.UnixMilli()) || st.InstanceID == first.c.id {
							t.Fatalf("retry did not observe original limit: %v, %v", st.Effective, st.Inbound.Deadline)
						}
						time.Sleep(41 * time.Second)
						synctest.Wait()
						st = m.Snapshot()
					}
					stop := st.ManualStop
					if single {
						stop = st.PerCapabilityStops.Inbound
					}
					if st.Effective != (wire.Capabilities{Outbound: single}) || !stop.Active || stop.RecordedAt != deadline {
						t.Fatalf("retry or timer missed expiry: %v, %+v", st.Effective, stop)
					}
				})
			})
		}
	}
}

func TestRingLimitsIndependentChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := limitFixture(t, limitsYAML)
		grantLimit(t, m, false, time.Hour)
		m = restartLimits(t, m, 30*time.Minute)
		if err := m.SetCapability(t.Context(), "outbound", true, time.Hour); err != nil {
			t.Fatal(err)
		}
		if st := m.Snapshot(); !st.Effective.Outbound || st.Outbound.Deadline.NotAfterUnixMS != st.Inbound.Deadline.NotAfterUnixMS {
			t.Fatal("single change escaped recovered session")
		}
		grantLimit(t, m, true, 10*time.Minute)
		m = restartLimits(t, m, 11*time.Minute)
		if st := m.Snapshot(); st.Effective != (wire.Capabilities{Outbound: true}) || !st.PerCapabilityStops.Inbound.Active ||
			st.Outbound.Deadline.TTLMS != uint64((19*time.Minute).Milliseconds()) {
			t.Fatalf("lost independent deadlines: %v %+v", st.Effective, st.PerCapabilityStops)
		}
		m = restartLimits(t, m, 20*time.Minute)
		if !m.Snapshot().ManualStop.Active {
			t.Fatal("outer countdown disappeared")
		}
		grantLimit(t, m, true, time.Hour)
		m = restartLimits(t, m, time.Minute)
		if st := m.Snapshot(); st.Effective != (wire.Capabilities{Inbound: true}) || !st.PerCapabilityStops.Outbound.Active {
			t.Fatalf("partial release reopened other rights: %v %+v", st.Effective, st.PerCapabilityStops)
		}
	})
}

func TestRingLimitsRejectStalePublication(t *testing.T) {
	for _, scope := range []string{"session", "inbound"} {
		t.Run(scope, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := limitFixture(t, limitsYAML)
				grantLimit(t, m, scope == "inbound", time.Hour)
				m = restartLimits(t, m, 50*time.Minute)
				st := m.Snapshot()
				p := st.Policy
				d := policyDeadline(time.Now(), time.Now().Add(time.Hour))
				p.Inbound.Deadline = d
				if scope == "session" {
					p.Deadline = *d
				}
				if err := m.Apply(t.Context(), wire.NewID(), st.AuthGeneration, p); !errors.Is(err, ErrStopped) {
					t.Fatalf("unguarded apply extended recovered limit: %v", err)
				}
				if after := m.Snapshot(); after.AuthGeneration != st.AuthGeneration || after.Inbound.Deadline.TTLMS != 600000 {
					t.Fatal("rejected publication affected the live authorization")
				}
			})
		})
	}
}

func TestRingLimitsClockBeforeIssue(t *testing.T) {
	m, _ := limitFixture(t, limitsYAML)
	future := time.Now().UTC().Add(time.Hour)
	l := store.RingLimits{Inbound: store.RingTimeLimit{IssuedAt: future, Deadline: future.Add(time.Hour)}}
	if _, err := m.disk.SaveLimits(store.RingLimits{}, l); err != nil {
		t.Fatal(err)
	}
	m.baseline(m.Snapshot().AuthGeneration)
	if st := m.Snapshot(); st.InstanceID != "" || st.StopReason != ErrClockUntrusted.Error() {
		t.Fatal("restored against a clock preceding original issuance")
	}
}

func TestRingLimitsFirstLoginPersistenceFailure(t *testing.T) {
	m, _ := newEnrollment(t, "needs_confirmation", limitsYAML)
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Mode: "bidirectional", For: time.Hour}); !errors.Is(err, ErrNeedsLogin) {
		t.Fatal(err)
	}
	login, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(m.paths.RingStateDir(), "limits.json"), 0700); err != nil {
		t.Fatal(err)
	}
	_, err = m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: login.AuthGeneration, ConfirmTailnet: login.TailnetID, OperationID: login.ID})
	if !errors.Is(err, ErrLockdown) {
		t.Fatalf("login did not fail closed on first limit write: %v", err)
	}
	if err := m.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	disk, err := store.OpenRingState(m.root)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if s, err := disk.Snapshot(); err != nil || s.Binding.StableID != "" {
		t.Fatalf("binding escaped its limit: %+v %v", s.Binding, err)
	}
}

func TestRingLimitsAdjacentWindowRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := limitFixture(t, `schema_version: v2
schedule:
  timezone: UTC
  windows:
    - {id: first, days: [sat], start: "00:00", end: "00:02", mode: bidirectional}
    - {id: next, days: [sat], start: "00:02", end: "00:05", mode: bidirectional}
`)
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		grantLimit(t, m, true, time.Minute)
		m = restartLimits(t, m, 50*time.Second)
		time.Sleep(11 * time.Second)
		synctest.Wait()
		st := m.Snapshot()
		if !st.Effective.Outbound || st.Effective.Inbound || !st.PerCapabilityStops.Inbound.Active {
			t.Fatalf("old window did not retain just outbound: %+v", st.Effective)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if next := m.Snapshot(); !next.Effective.Inbound || next.InstanceID == st.InstanceID || next.PerCapabilityStops.Inbound.Active {
			t.Fatalf("eligible adjacent window missed: %v %+v", next.Effective, next.PerCapabilityStops)
		}
	})
}

func TestRingConfigTightensDurableSessionAtCommit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
		elapsed time.Duration
	}{
		{"expired", false, 20 * time.Minute},
		{"restarted", true, 6 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := limitFixture(t, limitsYAML+"schedule: {max_session: 2h}\n")
				grantLimit(t, m, false, time.Hour)
				prior := readLimits(t, m)
				end := prior.Session.IssuedAt.Add(10 * time.Minute)
				if tc.restart {
					m = restartLimits(t, m, 5*time.Minute)
					time.Sleep(tc.elapsed - 5*time.Minute)
				} else {
					time.Sleep(tc.elapsed)
				}
				cfg := writeIngressDeclaration(t, m, limitsYAML+"schedule: {max_session: 10m}\n")
				synctest.Wait()
				before, projection := m.Snapshot(), m.gateProjection.Load()
				release := m.BeginConfigApply()
				defer release()
				plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !readLimits(t, m).Equal(prior) || !reflect.DeepEqual(m.Snapshot().Policy, before.Policy) || m.gateProjection.Load() != projection {
					t.Fatalf("planning changed installed state: limits %t policy %t projection %t; original=%+v current=%+v",
						!readLimits(t, m).Equal(prior), !reflect.DeepEqual(m.Snapshot().Policy, before.Policy), m.gateProjection.Load() != projection, prior, readLimits(t, m))
				}
				if err := m.TightenForApply(t.Context(), plan); err != nil {
					t.Fatal(err)
				}
				if !readLimits(t, m).Equal(prior) || m.Snapshot().ManualStop != before.ManualStop {
					t.Fatal("precommit narrowing wrote candidate limits or stops")
				}
				receipt := commitIngressDeclaration(t, m, cfg)
				if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
					t.Fatal(err)
				}
				state, limits := m.Snapshot(), readLimits(t, m)
				if tc.restart {
					if state.Phase != "ready" || state.Inbound.Deadline == nil || state.Inbound.Deadline.NotAfterUnixMS != uint64(end.UnixMilli()) ||
						limits.Session.Deadline != end || limits.Session.IssuedAt != prior.Session.IssuedAt || !limits.Session.Inbound {
						t.Fatalf("restart lost original ceiling: %+v %+v", state.Inbound, limits)
					}
				} else if state.Effective != (wire.Capabilities{}) || state.ManualStop.RecordedAt != end ||
					state.ManualStop.Reason != "session_expired" || limits.Session != (store.RingSessionLimit{}) {
					t.Fatalf("expired session remained authorized: %+v %+v", state.ManualStop, limits)
				}
				if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil || !readLimits(t, m).Equal(limits) {
					t.Fatal("repeated receipt advanced limits", err)
				}
				m = restartLimits(t, m, 0)
				if got := readLimits(t, m); !got.Equal(limits) {
					t.Fatalf("recovery advanced settled limits: %+v", got)
				}
			})
		})
	}
}

func TestRingTightenLimitsPreservesScopeAndStopEvidence(t *testing.T) {
	start := fixedClock().UTC.UTC()
	now := start.Add(20 * time.Minute)
	for _, name := range capabilityNames {
		t.Run(name, func(t *testing.T) {
			prior := store.RingLimits{Revision: 1}
			*capabilityLimit(&prior, name) = store.RingTimeLimit{IssuedAt: start, Deadline: start.Add(time.Hour), NextStart: start.Add(2 * time.Hour)}
			next, stops, err := tightenLimits(prior, store.RingStop{}, store.RingCapabilityStops{}, 10*time.Minute, ClockSample{UTC: start.Add(5 * time.Minute)}, "", nil)
			want := prior.Clone()
			capabilityLimit(&want, name).Deadline = start.Add(10 * time.Minute)
			if err != nil || !next.Equal(want) || len(stops) != 0 {
				t.Fatal(next, stops, err)
			}
			cfg := store.DefaultRingConfig()
			cfg.Outbound.Enabled, cfg.Inbound.Enabled, cfg.Relay.Enabled = true, true, true
			cfg.Schedule.MaxSession = 10 * time.Minute
			schedule, err := NewScheduleEvaluator(t.TempDir(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			state := RingAuthorizationState{RingAuthorizationState: store.RingAuthorizationState{Initialized: true}}
			candidate, _, err := configTightening(nil, state, cfg, schedule, prior, ClockSample{UTC: start.Add(5 * time.Minute)}, "")
			if err != nil {
				t.Fatal(err)
			}
			d := candidate.decision.CapabilityDeadlines
			for bit, got := range map[string]*wire.Deadline{"outbound": d.Outbound, "inbound": d.Inbound, "relay": d.Relay} {
				end := start.Add(5*time.Minute + ContinuousSlice)
				if bit == name {
					end = start.Add(10 * time.Minute)
				}
				if got == nil || got.NotAfterUnixMS != uint64(end.UnixMilli()) {
					t.Fatalf("%s independent ceiling changed %s deadline: %+v, want %v", name, bit, got, end)
				}
			}
			old := store.RingStop{Active: true, RecordedAt: start.Add(15 * time.Minute), NextStart: start.Add(3 * time.Hour), Reason: "disabled"}
			var capStops store.RingCapabilityStops
			switch name {
			case "outbound":
				capStops.Outbound = old
			case "inbound":
				capStops.Inbound = old
			case "relay":
				capStops.Relay = old
			}
			next, stops, err = tightenLimits(prior, store.RingStop{}, capStops, 10*time.Minute, ClockSample{UTC: now}, "", nil)
			if err != nil || !next.Equal(store.RingLimits{Revision: 1}) || len(stops) != 0 {
				t.Fatal("earlier expiry displaced stricter stop", next, stops, err)
			}
			_, _, err = tightenLimits(prior, store.RingStop{}, capStops, 10*time.Minute, ClockSample{UTC: start.Add(-time.Second)}, "", nil)
			if !errors.Is(err, ErrClockUntrusted) {
				t.Fatal("future issuance was accepted", err)
			}
		})
	}
	next, stops, err := tightenLimits(store.RingLimits{}, store.RingStop{}, store.RingCapabilityStops{}, 10*time.Minute, ClockSample{UTC: now}, "", nil)
	if err != nil || !next.Equal(store.RingLimits{}) || len(stops) != 0 {
		t.Fatal("continuous template acquired a manual timer", next, stops, err)
	}
}
