package cli

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitOpsUsageFormatsAndCSV(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	ctx := t.Context()
	telemetry, err := meter.Open(ctx, f.stateRoot())
	opsMust(t, err)
	t.Cleanup(func() { opsMust(t, telemetry.Close()) })

	dayStart := time.Now().UTC().Truncate(24 * time.Hour)
	t0 := dayStart.Add(time.Minute)
	rec := meter.NewReconciler(telemetry)
	base := meter.TickInput{
		Core:            meter.CoreIdentity{BootID: "boot", PID: 123, Starttime: 1, CoreStartedAt: t0},
		ObservedAt:      t0,
		ProvenanceKnown: true,
		MeteringCfg:     store.DefaultConfig().EffectiveMetering(),
	}
	opsMust(t, rec.IngestTick(ctx, base))

	c1 := meter.ObservedConnection{
		ConnID: "c1", ConnStart: meter.FormatTimestamp(t0.Add(time.Second)),
		TrafficClass: "proxied", RouteName: "main", SubscriptionName: "sub-a", RegistrationID: "reg-a",
		Domain: "heavy.example", NodeName: "sub-a::hk", ProcessName: "curl",
	}
	c2 := meter.ObservedConnection{
		ConnID: "c2", ConnStart: meter.FormatTimestamp(t0.Add(time.Second)),
		TrafficClass: "proxied", RouteName: "main", SubscriptionName: "sub-a", RegistrationID: "reg-a",
		Domain: "light.example", NodeName: "sub-a::hk", ProcessName: "curl",
	}
	t1 := base
	t1.ObservedAt = t0.Add(time.Second)
	t1.Connections = []meter.ObservedConnection{c1, c2}
	opsMust(t, rec.IngestTick(ctx, t1))

	c1.Upload, c1.Download = 2048, 4096
	c2.Upload, c2.Download = 512, 512
	t2 := base
	t2.ObservedAt = t0.Add(2 * time.Second)
	t2.UploadTotal, t2.DownloadTotal = 2560, 4608
	t2.Connections = []meter.ObservedConnection{c1, c2}
	opsMust(t, rec.IngestTick(ctx, t2))
	opsMust(t, telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: t2.ObservedAt}))

	// Default human-readable breakdown includes UP/DOWN/TOTAL/CONNS headers and KiB formatting.
	out, stderr := f.call(0, "usage", "by-domain", "--offline", "--trend", "hourly")
	if stderr != "" {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	for _, want := range []string{
		"Transfer  up 2.5 KiB  down 4.5 KiB  total 7.0 KiB  conns 2\n",
		"KEY", "UP", "DOWN", "TOTAL", "CONNS", "CLASS",
		"heavy.example", "2.0 KiB", "4.0 KiB", "6.0 KiB",
		"Trend (hourly)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("usage output missing %q:\n%s", want, out)
		}
	}

	// --raw-bytes and --top 1.
	rawOut, _ := f.call(0, "usage", "by-domain", "--offline", "--raw-bytes", "--top", "1")
	if !strings.Contains(rawOut, "heavy.example") || strings.Contains(rawOut, "light.example") ||
		!strings.Contains(rawOut, "2048") || !strings.Contains(rawOut, "4096") {
		t.Fatalf("unexpected --raw-bytes --top 1 output:\n%s", rawOut)
	}

	// --export-csv produces valid RFC 4180 CSV with raw integer bytes and observed_conns.
	csvOut, _ := f.call(0, "usage", "by-domain", "--offline", "--export-csv")
	records, err := csv.NewReader(strings.NewReader(csvOut)).ReadAll()
	opsMust(t, err)
	if len(records) != 3 || records[0][0] != "key" || records[0][5] != "observed_conns" ||
		records[1][0] != "heavy.example" || records[1][2] != "2048" || records[1][3] != "4096" || records[1][5] != "1" {
		t.Fatalf("unexpected CSV records: %#v", records)
	}

	// --export-csv and --json are mutually exclusive.
	f.call(ExitUsage, "usage", "--offline", "--export-csv", "--json")
}
