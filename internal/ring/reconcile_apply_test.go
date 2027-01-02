package ring

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestRingConfigInventoryAndRegistryIsolation(t *testing.T) {
	cfg := store.DefaultRingConfig()
	cfg.Inbound.Services["web"] = store.RingService{Protocol: "https", Port: 443, Target: "127.0.0.1:3000", RingSources: store.RingSources{AllowPeers: []string{"phone"}}}
	cloned := cloneInboundConfig(cfg.Inbound)
	cfg.Inbound.Services["web"].AllowPeers[0] = "changed"
	delete(cfg.Inbound.Services, "web")
	if got := cloned.Services["web"]; !slices.Equal(got.AllowPeers, []string{"phone"}) {
		t.Fatal("registry changed with an unpublished declaration")
	}
	m := &Manager{
		portReservations: func() PortReservationInput {
			return PortReservationInput{ControlAPIPort: 8081, MihomoControllerPort: 8082, TLSBridgePort: 8083, Reserved: []uint16{8084}}
		},
		child: &child{node: store.RingNodeConfig{UDPPort: 8085}},
	}
	rp := uint16(8086)
	m.state.Relay.UDPPort = &rp
	ports, _, err := m.ConfigInventory()
	if err != nil || !slices.Equal(ports, []uint16{8081, 8082, 8083, 8084, 8085, 8086}) {
		t.Fatalf("incomplete runtime inventory: %v %v", ports, err)
	}
}

func TestRingConfigKeepsServiceDeadline(t *testing.T) {
	o := gateOptions()
	svc := store.RingService{Protocol: "tcp", Port: 443, Target: "127.0.0.1:3773", RingSources: store.RingSources{AllowPeers: []string{"alice"}}}
	o.Config.Services["web"] = svc
	filters, err := gateFilters(o.Config.RingSources, svc.RingSources, store.RingSources{})
	if err != nil {
		t.Fatal(err)
	}
	g := newTestGates(t, o)
	defer g.Reset()
	work := &ingressWork{
		plan: IngressPlan{Name: "web", Protocol: svc.Protocol, Port: svc.Port, Target: svc.Target, ExpectedAuthGeneration: o.Generation,
			Sources: filters, TargetProof: strings.Repeat("a", 64)},
		approval: store.RingApproval{ID: ingressID(), Revision: 1},
		leaseID:  ingressID(),
	}
	first, err := g.Open(t.Context(), GateOpenRequest{Name: "web", Protocol: svc.Protocol, ListenPort: svc.Port, Target: svc.Target, TTL: time.Hour, permit: work})
	if err != nil {
		t.Fatal(err)
	}
	tight := o.Bounds
	tight.InboundDeadline = first.OpenedAt.Add(15 * time.Minute)
	if err := g.Tighten(t.Context(), tight, o.Config.MaxTTL, o.Ports); err != nil {
		t.Fatal(err)
	}
	shortened := g.List()[0]
	if !shortened.ExpiresAt.Before(first.ExpiresAt) || shortened.GrantSeq <= first.GrantSeq {
		t.Fatal("tightening did not narrow the service grant")
	}
	// An unrelated edit and a less restrictive bound cannot renew a grant.
	o.Config = cloneInboundConfig(o.Config)
	svc.Port = 8443
	o.Config.Services["other"] = svc
	g.mu.Lock()
	g.opts.Config = cloneInboundConfig(o.Config)
	g.mu.Unlock()
	if err := g.Tighten(t.Context(), o.Bounds, o.Config.MaxTTL, o.Ports); err != nil {
		t.Fatal(err)
	}
	now, err := g.clock.check(false)
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	next := g.reconcileGatesLocked(o.Config, filters[0], o.Bounds, o.Ports, now)
	g.mu.Unlock()
	if len(next) != 1 || next[first.LeaseID].GrantSeq != shortened.GrantSeq ||
		!next[first.LeaseID].ExpiresAt.Equal(shortened.ExpiresAt) {
		t.Fatal("generic reconciliation changed a retained service grant")
	}
}

func TestRingConfigGatePreviewIsReadOnly(t *testing.T) {
	o := gateOptions()
	o.Config.Presets["admin"] = store.RingPreset{Target: "127.0.0.1:22", Port: 2022, TTL: time.Minute, RingSources: store.RingSources{AllowPeers: []string{"alice"}}}
	g := newTestGates(t, o)
	defer g.Reset()
	if _, err := g.Open(t.Context(), GateOpenRequest{Name: "admin"}); err != nil {
		t.Fatal(err)
	}
	testGateOpen(t, g, time.Hour)
	m := &Manager{gates: g}
	cfg := store.DefaultRingConfig()
	cfg.Inbound = cloneInboundConfig(o.Config)
	cfg.Inbound.MaxTTL = 20 * time.Minute
	cfg.Inbound.Presets["admin"].AllowPeers[0] = "bob"
	closeGates, shorten, err := m.ConfigGateImpact(cfg)
	if err != nil || !slices.Equal(closeGates, []string{"admin"}) || !slices.Equal(shorten, []string{"ssh"}) || len(g.List()) != 2 {
		t.Fatalf("incorrect preview: close=%v shorten=%v err=%v", closeGates, shorten, err)
	}
}

func TestPlanAppliedConfigAfterLocalDiagnosticExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const initial = `schema_version: v2
mode: outbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
schedule:
  timezone: UTC
  windows:
    - {id: diagnostics, days: [sat], start: "00:00", end: "00:01"}
`
		m, plugin := newRetryFixture(t, initial, nil)
		m.launch = func(context.Context) (*child, error) { return plugin.c, nil }
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Mode: "outbound-only", For: time.Hour}); err != nil {
			t.Fatal(err)
		}
		before := m.Snapshot()
		if !before.Diagnostics.Explicit || before.Diagnostics.Deadline == nil {
			t.Fatal("expected an active diagnostic window")
		}

		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		expired := m.Snapshot()
		localHash, err := wire.PolicyDigest(expired.Policy)
		if err != nil || expired.Diagnostics.Explicit || expired.Diagnostics.Deadline != nil ||
			!expired.Effective.Outbound || expired.PolicyHash != before.PolicyHash || localHash == expired.PolicyHash {
			t.Fatal("expected local diagnostic expiry with the published hash and outbound still active", err)
		}

		cfg := writeIngressDeclaration(t, m, initial+"diagnostics: {passive: false}\n")
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal("plan", err)
		}
		if plan.oldHash != localHash {
			t.Fatal("plan did not use the locally reduced policy digest")
		}
		if err := m.TightenForApply(t.Context(), plan); err != nil {
			t.Fatal("tighten", err)
		}
		receipt := commitIngressDeclaration(t, m, cfg)
		if err := m.InstallCommittedConfig(t.Context(), cfg, nil, receipt); err != nil {
			t.Fatal("install", err)
		}
		after := m.Snapshot()
		if !after.Effective.Outbound || after.Diagnostics.Passive || after.Diagnostics.Explicit ||
			after.PolicyHash != plan.hash || after.AuthGeneration != before.AuthGeneration+1 {
			t.Fatal("expected the tightened policy to be published with outbound still active")
		}
	})
}

func TestRingConfigGateImpactMatchesAuthorizationPlan(t *testing.T) {
	const windows = "schedule:\n  windows:\n    - {id: current, days: [sat], start: \"00:00\", end: \"03:00\"}\n"
	const base = "schema_version: v2\nmode: bidirectional\n"
	for _, tc := range []struct {
		name, start     string
		manual, restart bool
		elapsed         time.Duration
		edit            func(*store.RingConfiguration)
		want            string
	}{
		{"outside_new_window", base, false, false, 0, func(cfg *store.RingConfiguration) {
			cfg.Schedule.Windows = []store.RingWindow{{ID: "later", Days: []string{"sat"}, Start: "04:00", End: "05:00", Inbound: true}}
		}, "revoke"},
		{"window_loses_inbound", base + windows, false, false, 0, func(cfg *store.RingConfiguration) {
			cfg.Schedule.Windows[0].Inbound = false
		}, "revoke"},
		{"window_ends_earlier", base + windows, false, false, 0, func(cfg *store.RingConfiguration) {
			cfg.Schedule.Windows[0].End = "00:25"
		}, "shorten"},
		{"manual_shortens", base, true, false, 5 * time.Minute, func(cfg *store.RingConfiguration) {
			cfg.Schedule.MaxSession = 10 * time.Minute
		}, "shorten"},
		{"manual_expires", base, true, false, 20 * time.Minute, func(cfg *store.RingConfiguration) {
			cfg.Schedule.MaxSession = 10 * time.Minute
		}, "revoke"},
		{"limits_after_restart", base, true, true, 5 * time.Minute, func(cfg *store.RingConfiguration) {
			cfg.Schedule.MaxSession = 10 * time.Minute
		}, "shorten"},
		{"valid_override", base, true, false, 0, func(cfg *store.RingConfiguration) {
			cfg.Schedule.Windows = []store.RingWindow{{ID: "later", Days: []string{"sat"}, Start: "04:00", End: "05:00", Outbound: true}}
		}, ""},
		{"window_expands", base + windows, false, false, 0, func(cfg *store.RingConfiguration) {
			cfg.Schedule.Windows[0].End = "05:00"
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, plugin := newObservedIngressManager(t, tc.start)
				if tc.manual {
					grantLimit(t, m, false, time.Hour)
				}
				time.Sleep(tc.elapsed)
				if tc.restart {
					var p *ingressTestPlugin
					m, p = restartIngressManager(t, m)
					plugin = &observedIngressPlugin{ingressTestPlugin: p}
					p.c.PluginTransport = plugin
					m.baseline(m.Snapshot().AuthGeneration)
				}
				gate := openProjectionGate(t, m, 7445)
				synctest.Wait()
				cfg := cloneRingConfig(projectionPlan(m).config)
				tc.edit(&cfg)
				projection := m.gateProjection.Load()
				g := projection.Registry
				g.mu.Lock()
				seq, timer := g.seq, g.live[gate.LeaseID].timer
				g.mu.Unlock()
				before, err := m.disk.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				limits := readLimits(t, m)
				plugin.mu.Lock()
				generation, pending := plugin.generation, plugin.pending
				plugin.mu.Unlock()
				revoke, shorten, err := m.ConfigGateImpact(cfg)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				var actual string
				idx := slices.IndexFunc(plan.policy.Inbound.ActiveLeases, func(l wire.Lease) bool { return l.LeaseID == gate.LeaseID })
				if idx < 0 {
					actual = "revoke"
				} else if plan.policy.Inbound.ActiveLeases[idx].NotAfterUnixMS < gate.NotAfterUnixMS {
					actual = "shorten"
				}
				if actual != tc.want || (tc.want == "revoke") != slices.Equal(revoke, []string{gate.GateName}) ||
					(tc.want == "shorten") != slices.Equal(shorten, []string{gate.GateName}) {
					t.Fatalf("preview and plan: revoke=%v shorten=%v plan=%s want=%s", revoke, shorten, actual, tc.want)
				}
				g.mu.Lock()
				registryChanged := g.seq != seq || g.live[gate.LeaseID].timer != timer
				g.mu.Unlock()
				plugin.mu.Lock()
				pluginChanged := plugin.generation != generation || plugin.pending.AuthGeneration != pending.AuthGeneration
				plugin.mu.Unlock()
				after, err := m.disk.Snapshot()
				if err != nil || after != before || !readLimits(t, m).Equal(limits) ||
					m.gateProjection.Load() != projection || registryChanged || pluginChanged {
					t.Fatal("preview changed authorization, leases, timers, or plugin")
				}
			})
		})
	}
}
