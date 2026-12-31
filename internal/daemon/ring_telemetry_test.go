package daemon

import (
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestRingTelemetryZeroDoubleCountingAndIsolatedCounters(t *testing.T) {
	ctx := t.Context()
	s, boot := unitServer(t)
	s.telemetryBarrier = make(chan struct{}, 1)

	cfgRoot, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer cfgRoot.Close()
	cfg := store.DefaultConfig()
	us1Must(t, store.WriteConfig(cfgRoot, cfg))

	telemetry, err := meter.Open(ctx, s.state)
	us1Must(t, err)
	defer telemetry.Close()
	s.telemetry = telemetry
	reconciler := meter.NewReconciler(telemetry)

	pid := os.Getpid()
	starttime, err := platform.ProcessStarttime(pid)
	us1Must(t, err)
	exeDev, exeIno, err := platform.ProcessExeIdentity(pid)
	us1Must(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	runtimeState := &core.CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			Platform: runtime.GOOS, BootID: boot, PID: pid, Starttime: starttime,
			UID: os.Getuid(), ExeDev: exeDev, ExeIno: exeIno,
		},
		StartedAt:        now.Add(-time.Minute),
		ControllerListen: "127.0.0.1:19090",
	}
	us1Must(t, s.state.WriteJSONAtomic(core.RuntimeFile, runtimeState))

	active := store.RuntimeState{
		ConfigDir:          s.paths.ConfigDir,
		CoreHealth:         "healthy",
		ActiveSnapshotID:   "snap-ring-meter-1",
		ActiveProvenanceID: "prov-ring-meter-1",
		Routes: map[string]store.ActiveRouteState{
			"daily":   {Type: string(route.RuleRouted), ListenPort: 21080},
			"private": {Type: string(route.Pinned), ListenPort: 21081},
		},
	}
	s.publishedRuntime.Store(&active)

	// Seed provenance & quota baseline so any unattributed byte or taint flips incomplete_coverage=1.
	subsJSON, err := json.Marshal([]store.ProvenanceSubscription{{
		Name:           "primary",
		RegistrationID: "reg-primary",
		AllNodes:       []string{"primary::node1"},
	}})
	us1Must(t, err)
	db := telemetry.WriterDB()
	_, err = db.ExecContext(ctx, `
		INSERT INTO publication_provenance (publication_seq, tx_id, generation, snapshot_id, provenance_id, published_at, provenance_known, subscriptions_json, routes_json, pools_json)
		VALUES (1, 'tx-ring-meter-1', 1, ?, ?, ?, 1, ?, '[]', '[]')
	`, active.ActiveSnapshotID, active.ActiveProvenanceID, meter.FormatTimestamp(now.Add(-30*time.Second)), string(subsJSON))
	us1Must(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO subscription_health_state (registration_id, subscription_name, active, source_type, has_valid_cache, last_status, updated_at)
		VALUES ('reg-primary', 'primary', 1, 'url', 1, 'ok', ?)
	`, meter.FormatTimestamp(now.Add(-30*time.Second)))
	us1Must(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO quota_accumulators (registration_id, local_proxied_upload, local_proxied_download, incomplete_coverage, last_local_observed_at)
		VALUES ('reg-primary', 0, 0, 0, '')
	`)
	us1Must(t, err)

	pin, err := s.pinMeteringPublication(ctx)
	us1Must(t, err)
	if !pin.known || pin.seq != 1 {
		t.Fatalf("unexpected pin: %+v", pin)
	}

	// Verify attributeConnection recognizes hoopa-ring-default and no longer treats retired hoopa-ts-* as special.
	ringAttr := pin.attributeConnection(ctx, core.ValidatedConnection{
		ID: "ring-check", Start: now.Format(time.RFC3339), Upload: 100, Download: 200,
		Chains:   []string{store.RingProxy, "hoopa-route::private"},
		Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::private", InboundPort: 21081, Host: "db.lab.ts.net"},
	})
	if ringAttr.TrafficClass != "ring" || ringAttr.NodeName != store.RingProxy || ringAttr.RouteName != "private" {
		t.Fatalf("unexpected Ring attribution: %+v", ringAttr)
	}
	legacyAttr := pin.attributeConnection(ctx, core.ValidatedConnection{
		ID: "legacy-check", Start: now.Format(time.RFC3339), Upload: 10, Download: 20,
		Chains:   []string{"hoopa-ts-default"},
		Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "legacy.ts.net"},
	})
	if legacyAttr.TrafficClass == "ring" || legacyAttr.TrafficClass == "proxied" {
		t.Fatalf("retired hoopa-ts-* must not be classified as ring/proxied: attr=%+v", legacyAttr)
	}

	meteringCfg := cfg.EffectiveMetering()
	tStart := now.Add(-10 * time.Second).Format(time.RFC3339)

	// Tick 1 (segment baseline): sub-1 opens at 0 bytes before Ring connections open.
	seq, err := s.commitConnectionsSample(ctx, reconciler, runtimeState, meteringCfg, pin, 0, core.ValidatedConnectionsSample{
		UploadTotal:   0,
		DownloadTotal: 0,
		Connections: []core.ValidatedConnection{
			{
				ID: "sub-1", Start: tStart, Upload: 0, Download: 0,
				Chains:   []string{"primary::node1", "hoopa-pool::fast", "hoopa-route::daily"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "api.example.com", Process: "curl"},
			},
		},
	})
	us1Must(t, err)
	if seq != 1 {
		t.Fatalf("tick 1 seq = %d, want 1", seq)
	}

	// Tick 2: sub opens (up 1000, down 2000) + ring1 opens (up 5000, down 9000) -> totals (6000, 11000).
	_, err = s.commitConnectionsSample(ctx, reconciler, runtimeState, meteringCfg, pin, seq, core.ValidatedConnectionsSample{
		UploadTotal:   6000,
		DownloadTotal: 11000,
		Connections: []core.ValidatedConnection{
			{
				ID: "sub-1", Start: tStart, Upload: 1000, Download: 2000,
				Chains:   []string{"primary::node1", "hoopa-pool::fast", "hoopa-route::daily"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "api.example.com", Process: "curl"},
			},
			{
				ID: "ring-1", Start: tStart, Upload: 5000, Download: 9000,
				Chains:   []string{store.RingProxy, "hoopa-route::private"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::private", InboundPort: 21081, Host: "db.lab.ts.net", Process: "psql"},
			},
		},
	})
	us1Must(t, err)

	// Tick 3: sub grows (+1500/+4000 -> 2500/6000), ring1 grows (+3000/+5000 -> 8000/14000),
	// ring2 opens on daily (+1200/+3400) -> totals (11700, 23400).
	_, err = s.commitConnectionsSample(ctx, reconciler, runtimeState, meteringCfg, pin, seq, core.ValidatedConnectionsSample{
		UploadTotal:   11700,
		DownloadTotal: 23400,
		Connections: []core.ValidatedConnection{
			{
				ID: "sub-1", Start: tStart, Upload: 2500, Download: 6000,
				Chains:   []string{"primary::node1", "hoopa-pool::fast", "hoopa-route::daily"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "api.example.com", Process: "curl"},
			},
			{
				ID: "ring-1", Start: tStart, Upload: 8000, Download: 14000,
				Chains:   []string{store.RingProxy, "hoopa-route::private"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::private", InboundPort: 21081, Host: "db.lab.ts.net", Process: "psql"},
			},
			{
				ID: "ring-2", Start: tStart, Upload: 1200, Download: 3400,
				Chains:   []string{store.RingProxy, "hoopa-route::daily"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "build.lab.ts.net", Process: "ssh"},
			},
		},
	})
	us1Must(t, err)

	// Tick 4: ring1 closed (absent from Connections while Mihomo totals retain its bytes),
	// sub grows (+500/+1500 -> 3000/7500), ring2 grows (+800/+1600 -> 2000/5000) -> totals (13000, 26500).
	_, err = s.commitConnectionsSample(ctx, reconciler, runtimeState, meteringCfg, pin, seq, core.ValidatedConnectionsSample{
		UploadTotal:   13000,
		DownloadTotal: 26500,
		Connections: []core.ValidatedConnection{
			{
				ID: "sub-1", Start: tStart, Upload: 3000, Download: 7500,
				Chains:   []string{"primary::node1", "hoopa-pool::fast", "hoopa-route::daily"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "api.example.com", Process: "curl"},
			},
			{
				ID: "ring-2", Start: tStart, Upload: 2000, Download: 5000,
				Chains:   []string{store.RingProxy, "hoopa-route::daily"},
				Metadata: core.RawConnectionMetadata{InboundName: "hoopa-in::daily", InboundPort: 21080, Host: "build.lab.ts.net", Process: "ssh"},
			},
		},
	})
	us1Must(t, err)

	// Feed Gate and Relay observations into meter.RingCounters on the same instance and verify
	// isolated counters record deltas without touching usage_hourly/usage_daily.
	inst := s.ringCounterInstance(runtimeState)
	s.observeRingGateCounters(inst, ring.GateDTO{
		LeaseID: "lease-1", Name: "ssh",
		Counts: ring.GateCountsDTO{Allowed: 1, AppTXBytes: 100, AppRXBytes: 200},
	})
	s.observeRingGateCounters(inst, ring.GateDTO{
		LeaseID: "lease-1", Name: "ssh",
		Counts: ring.GateCountsDTO{Allowed: 3, AppTXBytes: 450, AppRXBytes: 900},
	})
	b1, p1, a1 := uint64(64), uint64(1), uint64(1)
	b2, p2, a2 := uint64(128), uint64(2), uint64(1)
	s.observeRingRelayCounters(inst, &ring.RelayStatusDTO{
		OverlayBytesTXDelta: &b1, PacketsTXDelta: &p1, ActiveCount: &a1,
		DirectionalDeltas: &ring.RelayDirectionDeltaDTO{ClientAToBOverlayBytesTXDelta: &b1, ClientAToBPacketsTXDelta: &p1},
	})
	s.observeRingRelayCounters(inst, &ring.RelayStatusDTO{
		OverlayBytesTXDelta: &b2, PacketsTXDelta: &p2, ActiveCount: &a2,
		DirectionalDeltas: &ring.RelayDirectionDeltaDTO{ClientAToBOverlayBytesTXDelta: &b2, ClientAToBPacketsTXDelta: &p2},
	})

	// 1. usage_hourly & usage_daily contain EXACTLY subscription bytes (3000 up / 7500 down) and ZERO Ring bytes!
	for _, table := range []string{"usage_hourly", "usage_daily"} {
		var up, down int64
		us1Must(t, db.QueryRowContext(ctx, `SELECT COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0) FROM `+table+` WHERE dimension = 'total'`).Scan(&up, &down))
		if up != 3000 || down != 7500 {
			t.Fatalf("%s total = (%d, %d), want (3000, 7500)", table, up, down)
		}
		var ringRows int
		us1Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE dim_key = ? OR dim_key = 'private' OR traffic_class = 'unattributed'`, store.RingProxy).Scan(&ringRows))
		if ringRows != 0 {
			t.Fatalf("%s leaked %d Ring/unattributed rows", table, ringRows)
		}
	}

	// 2. usage_pool_hourly & usage_pool_daily contain ONLY subscription pool bytes (3000 / 7500).
	for _, table := range []string{"usage_pool_hourly", "usage_pool_daily"} {
		var up, down int64
		us1Must(t, db.QueryRowContext(ctx, `SELECT COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0) FROM `+table).Scan(&up, &down))
		if up != 3000 || down != 7500 {
			t.Fatalf("%s total = (%d, %d), want (3000, 7500)", table, up, down)
		}
	}

	// 3. meter_ticks records 0 core_unattributed bytes and exact subscription proxied bytes.
	var unattrUp, unattrDown, proxiedUp, proxiedDown int64
	us1Must(t, db.QueryRowContext(ctx, `SELECT COALESCE(SUM(core_unattributed_upload),0), COALESCE(SUM(core_unattributed_download),0), COALESCE(SUM(proxied_upload),0), COALESCE(SUM(proxied_download),0) FROM meter_ticks`).Scan(&unattrUp, &unattrDown, &proxiedUp, &proxiedDown))
	if unattrUp != 0 || unattrDown != 0 || proxiedUp != 3000 || proxiedDown != 7500 {
		t.Fatalf("meter_ticks unattr=(%d,%d) proxied=(%d,%d), want (0,0) and (3000,7500)", unattrUp, unattrDown, proxiedUp, proxiedDown)
	}

	// 4. quota_accumulators retains incomplete_coverage == 0 and exact subscription bytes.
	var qUp, qDown int64
	var incomplete int
	us1Must(t, db.QueryRowContext(ctx, `SELECT local_proxied_upload, local_proxied_download, incomplete_coverage FROM quota_accumulators WHERE registration_id = 'reg-primary'`).Scan(&qUp, &qDown, &incomplete))
	if incomplete != 0 || qUp != 3000 || qDown != 7500 {
		t.Fatalf("quota_accumulators = (%d, %d, incomplete=%d), want (3000, 7500, 0)", qUp, qDown, incomplete)
	}

	// 5. Isolated meter.RingCounters recorded Ring outbound, Gate, and Relay deltas separately!
	snap := s.ringCounterSnapshot()
	outTX := snap[meter.RingCounterKey{Scope: "outbound", Alias: store.RingProxy, Direction: "tx"}]
	outRX := snap[meter.RingCounterKey{Scope: "outbound", Alias: store.RingProxy, Direction: "rx"}]
	if outTX.Bytes != 10000 || outRX.Bytes != 19000 || outTX.Sessions != 2 {
		t.Fatalf("unexpected isolated outbound RingCounters: tx=%+v rx=%+v", outTX, outRX)
	}
	gateTX := snap[meter.RingCounterKey{Scope: "gate", Alias: "ssh", Session: "lease-1", Direction: "tx"}]
	gateRX := snap[meter.RingCounterKey{Scope: "gate", Alias: "ssh", Session: "lease-1", Direction: "rx"}]
	if gateTX.Bytes != 350 || gateRX.Bytes != 700 || gateTX.Sessions != 2 {
		t.Fatalf("unexpected isolated gate RingCounters: tx=%+v rx=%+v", gateTX, gateRX)
	}
	relayTX := snap[meter.RingCounterKey{Scope: "relay", Alias: "relay", Direction: "tx"}]
	relayAB := snap[meter.RingCounterKey{Scope: "relay", Alias: "relay", Direction: "a_to_b"}]
	if relayTX.Bytes != 128 || relayTX.Packets != 2 || relayAB.Bytes != 128 {
		t.Fatalf("unexpected isolated relay RingCounters: tx=%+v ab=%+v", relayTX, relayAB)
	}
}
