package meter

import (
	"context"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestV2UnitMeterUsageByPoolAndPoolOutage(t *testing.T) {
	ctx := context.Background()
	cst := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 1, 16, 30, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 1, 17, 10, 0, 0, time.UTC) // Dec 2 01:10+08:00
	t2 := time.Date(2026, 12, 2, 2, 10, 0, 0, time.UTC)  // Dec 2 10:10+08:00
	now := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)

	f := newMeterFixture(t, t0)

	// Adoption tick.
	f.tick(t0, 0, 0)

	// Traffic through single entry route "main" splitting across pools us-auto, jp-auto, and DIRECT.
	cUS := meterConn("c-us", t1, 0, 0)
	cUS.RouteName = "main"
	cUS.PoolName = "us-auto"
	cJP := meterConn("c-jp", t2, 0, 0)
	cJP.RouteName = "main"
	cJP.PoolName = "jp-auto"
	cDir := ObservedConnection{
		ConnID: "c-dir", ConnStart: FormatTimestamp(t2),
		RouteName: "main", PoolName: "DIRECT", NodeName: "DIRECT", Domain: "cn.example", TrafficClass: "direct",
	}

	f.tick(t1, 0, 0, cUS)
	cUS.Upload, cUS.Download = 1000, 3000
	f.tick(t1.Add(time.Second), 1000, 3000, cUS)

	f.tick(t2, 1000, 3000, cUS, cJP, cDir)
	cJP.Upload, cJP.Download = 500, 1500
	cDir.Upload, cDir.Download = 200, 800
	f.tick(t2.Add(time.Second), 1700, 5300, cUS, cJP, cDir)

	// Local CST day (Dec 2 +08:00) includes BOTH t1 (us-auto) and t2 (jp-auto + DIRECT).
	localPool := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "local", Location: cst, By: "pool"})
	byPool := make(map[string]UsageItem, len(localPool.Items))
	for _, item := range localPool.Items {
		byPool[item.Key] = item
	}
	if item := byPool["us-auto"]; item.TotalBytes == nil || *item.TotalBytes != 4000 || item.ObservedConns == nil || *item.ObservedConns != 1 {
		t.Fatalf("unexpected us-auto local usage: %+v", item)
	}
	if item := byPool["jp-auto"]; item.TotalBytes == nil || *item.TotalBytes != 2000 || item.ObservedConns == nil || *item.ObservedConns != 1 {
		t.Fatalf("unexpected jp-auto local usage: %+v", item)
	}
	if item := byPool["DIRECT"]; item.TotalBytes == nil || *item.TotalBytes != 1000 || item.TrafficClass != "direct" {
		t.Fatalf("unexpected DIRECT local usage: %+v", item)
	}

	// Entry-route breakdown keeps single-port inbound semantics ("main" has all 7000 bytes).
	localRoute := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "local", Location: cst, By: "route"})
	var mainSum int64
	for _, item := range localRoute.Items {
		if item.Key == "main" && item.TotalBytes != nil {
			mainSum += *item.TotalBytes
		}
	}
	if mainSum != 7000 {
		t.Fatalf("expected inbound route main total 7000, got %d (%+v)", mainSum, localRoute.Items)
	}

	// UTC day Dec 2 only sees jp-auto + DIRECT (not t1's us-auto).
	utcPool := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "utc", By: "pool"})
	if len(utcPool.Items) != 2 {
		t.Fatalf("expected 2 UTC Dec 2 pool items (jp-auto + DIRECT), got %+v", utcPool.Items)
	}

	// Retention pruning removes expired pool daily/hourly rows.
	cfg := store.DefaultConfig().EffectiveMetering()
	cfg.RetentionDailyDays = 1
	cfg.RetentionHourlyDays = 1
	if err := PruneRetention(ctx, f.store, cfg, now.AddDate(0, 0, 5), nil); err != nil {
		t.Fatalf("PruneRetention failed: %v", err)
	}
	var poolDailyCount, poolHourlyCount int
	if err := f.store.WriterDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_pool_daily`).Scan(&poolDailyCount); err != nil {
		t.Fatal(err)
	}
	if err := f.store.WriterDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_pool_hourly`).Scan(&poolHourlyCount); err != nil {
		t.Fatal(err)
	}
	if poolDailyCount != 0 || poolHourlyCount != 0 {
		t.Fatalf("expected pool buckets pruned, got daily=%d hourly=%d", poolDailyCount, poolHourlyCount)
	}

	// Pool outage persistence, opening incident, and recovery transition.
	outageCfg := store.DefaultConfig().EffectiveHealth().Outage
	outageCfg.MinConsecutiveRounds = 2
	inv := health.OutageInventory{
		Pools: []health.OutagePool{
			{
				ProvenancePool: store.ProvenancePool{Name: "us-auto", Kind: "leaf", EligibleCandidates: []string{"sub-a::us-1"}},
				Status:         "available", Reason: "ok", CurrentCandidateDigest: "d1",
			},
		},
	}
	targetA, targetB := "https://one.example/generate_204", "https://two.example/generate_204"
	failProbes := map[string]map[string]health.ProbeOutcome{
		"sub-a::us-1": {targetA: health.CandidateTargetFailed, targetB: health.CandidateTargetFailed},
	}
	okProbes := map[string]map[string]health.ProbeOutcome{
		"sub-a::us-1": {targetA: health.CandidateReachable, targetB: health.CandidateReachable},
	}
	for i := range 2 {
		ts := now.Add(time.Duration(i) * time.Minute)
		res, err := CommitOutageRound(ctx, f.store, OutageCommitRequest{
			Inventory: inv, Config: outageCfg, TriggerKind: "scheduled",
			StartedAt: ts, CompletedAt: ts.Add(time.Second), EpochKey: "ep",
			QualifyingTargets: []string{targetA, targetB}, ExecutionStatus: "completed",
			DirectCheckOutcome: "ok", Outcome: "completed", Probes: failProbes,
		}, nil)
		if err != nil {
			t.Fatalf("fail round %d: %v", i, err)
		}
		if i == 1 && res.EventsEmitted != 1 {
			t.Fatalf("expected pool_outage event emitted on round 2, got %+v", res)
		}
	}
	// Verify open pool_outage incident exists, then recover it.
	var openCount int
	if err := f.store.WriterDB().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM incidents WHERE state = 'open' AND scope_kind = 'pool' AND scope_name = 'us-auto' AND event_type = 'pool_outage'
	`).Scan(&openCount); err != nil {
		t.Fatal(err)
	}
	if openCount != 1 {
		t.Fatalf("expected 1 open pool_outage incident, got %d", openCount)
	}
	res, err := CommitOutageRound(ctx, f.store, OutageCommitRequest{
		Inventory: inv, Config: outageCfg, TriggerKind: "scheduled",
		StartedAt: now.Add(3 * time.Minute), CompletedAt: now.Add(3*time.Minute + time.Second), EpochKey: "ep",
		QualifyingTargets: []string{targetA, targetB}, ExecutionStatus: "completed",
		DirectCheckOutcome: "ok", Outcome: "completed", Probes: okProbes,
	}, nil)
	if err != nil || res.EventsEmitted != 1 {
		t.Fatalf("expected pool_outage recovery event, got res=%+v err=%v", res, err)
	}

	// Legacy offline DB without usage_pool_* tables degrades gracefully to empty items.
	_, err = f.store.WriterDB().ExecContext(ctx, `DROP TABLE usage_pool_daily`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.store.WriterDB().ExecContext(ctx, `DROP TABLE usage_pool_hourly`)
	if err != nil {
		t.Fatal(err)
	}
	legacy := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "utc", By: "pool"})
	if len(legacy.Items) != 0 {
		t.Fatalf("expected empty items on legacy DB without pool tables, got %+v", legacy.Items)
	}
}
