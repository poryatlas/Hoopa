package meter

import (
	"context"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV2UnitMeterObservedConnsAndLegacyDB(t *testing.T) {
	ctx := context.Background()
	start := meterMonday
	f := newMeterFixture(t, start)

	// Adoption tick (rebaseline=true): initial open connection is not double-counted as newly observed.
	pre := meterConn("pre", start, 0, 0)
	pre.Domain = "pre.example"
	f.tick(start, 0, 0, pre)

	// Post-adoption tick: two newly observed connections appear (one short 0-byte, one carrying traffic later).
	c1 := meterConn("c1", start.Add(time.Second), 0, 0)
	c1.Domain = "telemetry.example"
	c2 := meterConn("c2", start.Add(time.Second), 0, 0)
	c2.Domain = "telemetry.example"
	f.tick(start.Add(time.Second), 0, 0, pre, c1, c2)

	// Next tick: c1 closes without further bytes; c2 transfers 2048 up / 4096 down; c3 newly arrives.
	c2.Upload, c2.Download = 2048, 4096
	c3 := meterConn("c3", start.Add(2*time.Second), 0, 0)
	c3.Domain = "api.example"
	f.tick(start.Add(2*time.Second), 2048, 4096, pre, c2, c3)

	got := f.usage(UsageQueryOptions{Now: start.Add(3 * time.Second), By: "domain"})
	if got.Totals.ObservedConns == nil || *got.Totals.ObservedConns != 3 {
		t.Fatalf("Totals.ObservedConns = %v, want 3", got.Totals.ObservedConns)
	}
	byDomain := make(map[string]UsageItem, len(got.Items))
	for _, item := range got.Items {
		byDomain[item.Key] = item
	}
	if item := byDomain["telemetry.example"]; item.ObservedConns == nil || *item.ObservedConns != 2 ||
		item.UploadBytes == nil || *item.UploadBytes != 2048 || item.DownloadBytes == nil || *item.DownloadBytes != 4096 {
		t.Fatalf("telemetry.example item = %+v", item)
	}
	if item := byDomain["api.example"]; item.ObservedConns == nil || *item.ObservedConns != 1 ||
		item.TotalBytes == nil || *item.TotalBytes != 0 {
		t.Fatalf("api.example item = %+v", item)
	}

	// Verify legacy DB without conn_count column still queries cleanly.
	_, err := f.store.WriterDB().ExecContext(ctx, `ALTER TABLE usage_daily DROP COLUMN conn_count`)
	if err != nil {
		t.Fatalf("drop usage_daily.conn_count: %v", err)
	}
	_, err = f.store.WriterDB().ExecContext(ctx, `ALTER TABLE usage_hourly DROP COLUMN conn_count`)
	if err != nil {
		t.Fatalf("drop usage_hourly.conn_count: %v", err)
	}
	legacy := f.usage(UsageQueryOptions{Now: start.Add(3 * time.Second), By: "domain"})
	if legacy.Totals.ObservedConns != nil || legacy.Totals.TotalBytes != 6144 {
		t.Fatalf("legacy query totals = %+v", legacy.Totals)
	}
	for _, item := range legacy.Items {
		if item.ObservedConns != nil {
			t.Fatalf("expected nil ObservedConns on legacy DB, got %+v", item)
		}
	}
}

func TestV2UnitMeterUsageLocalTZTopAndTrend(t *testing.T) {
	ctx := context.Background()
	cst := time.FixedZone("CST", 8*3600)
	ist := time.FixedZone("IST", 5*3600+30*60)

	// Dec 1 17:00 UTC == Dec 2 01:00+08:00 (CST)
	// Dec 2 02:00 UTC == Dec 2 10:00+08:00 (CST)
	t0 := time.Date(2026, 12, 1, 16, 30, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 1, 17, 10, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 2, 10, 0, 0, time.UTC)
	now := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC) // Dec 2 11:00+08:00

	f := newMeterFixture(t, t0)
	c1 := meterConn("c1", t0, 0, 0)
	c1.Domain = "alpha.example"
	c2 := meterConn("c2", t0, 0, 0)
	c2.Domain = "beta.example"
	f.tick(t0, 0, 0, c1, c2)

	c1.Upload, c1.Download = 1000, 2000
	f.tick(t1, 1000, 2000, c1, c2)

	c2.Upload, c2.Download = 500, 1500
	f.tick(t2, 1500, 3500, c1, c2)

	// UTC day Dec 2 only sees t2 (2000 bytes).
	utcUsage := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "utc", By: "domain"})
	if utcUsage.Totals.TotalBytes != 2000 || utcUsage.Window.Timezone != "UTC" || utcUsage.Window.TimezoneFallback != "" {
		t.Fatalf("utc usage = %+v", utcUsage)
	}

	// Local CST day Dec 2 covers [Dec 1 16:00Z, Dec 2 16:00Z), seeing BOTH t1 + t2 (5000 bytes).
	localUsage := f.usage(UsageQueryOptions{
		Now: now, Window: "day", Timezone: "local", Location: cst,
		By: "domain", Top: 1, Trend: "hourly",
	})
	if localUsage.Window.Timezone != "CST" || localUsage.Window.TimezoneFallback != "" {
		t.Fatalf("local window = %+v", localUsage.Window)
	}
	if localUsage.Totals.TotalBytes != 5000 {
		t.Fatalf("local totals = %+v, want 5000", localUsage.Totals)
	}
	if len(localUsage.Items) != 1 || localUsage.Items[0].Key != "alpha.example" || *localUsage.Items[0].TotalBytes != 3000 {
		t.Fatalf("local top-1 items = %+v", localUsage.Items)
	}
	if len(localUsage.Trend) != 2 || localUsage.Trend[0].Bucket != "2026-12-02T01:00+08:00" || localUsage.Trend[0].TotalBytes != 3000 ||
		localUsage.Trend[1].Bucket != "2026-12-02T10:00+08:00" || localUsage.Trend[1].TotalBytes != 2000 {
		t.Fatalf("local hourly trend = %+v", localUsage.Trend)
	}

	// Daily trend in local CST collapses both hours into single local date 2026-12-02.
	dailyTrend := f.usage(UsageQueryOptions{
		Now: now, Window: "day", Timezone: "local", Location: cst, Trend: "daily",
	})
	if len(dailyTrend.Trend) != 1 || dailyTrend.Trend[0].Bucket != "2026-12-02" || dailyTrend.Trend[0].TotalBytes != 5000 {
		t.Fatalf("local daily trend = %+v", dailyTrend.Trend)
	}

	// Sub-hour timezone offset (IST +05:30) honestly falls back to UTC daily.
	istUsage := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "local", Location: ist})
	if istUsage.Window.Timezone != "UTC" || istUsage.Window.TimezoneFallback != "utc_daily_fallback" || istUsage.Totals.TotalBytes != 2000 {
		t.Fatalf("ist fallback usage = %+v", istUsage)
	}

	// If hourly retention floor is newer than local period start, honestly fall back to UTC daily.
	cfg := store.DefaultConfig().EffectiveMetering()
	cfg.RetentionHourlyDays = 1
	if err := PruneRetention(ctx, f.store, cfg, now.AddDate(0, 0, 1), nil); err != nil {
		t.Fatalf("PruneRetention: %v", err)
	}
	prunedLocal := f.usage(UsageQueryOptions{Now: now, Window: "day", Timezone: "local", Location: cst})
	if prunedLocal.Window.Timezone != "UTC" || prunedLocal.Window.TimezoneFallback != "utc_daily_fallback" {
		t.Fatalf("expected utc_daily_fallback after hourly prune, got %+v", prunedLocal.Window)
	}
}
