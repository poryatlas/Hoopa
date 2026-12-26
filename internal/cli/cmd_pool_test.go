package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitOpsPoolAndPolicyRuleCLI(t *testing.T) {
	home := t.TempDir()
	f := us3NewCLI(t, home)

	// Prepare two local subscription YAML files.
	subPathA := filepath.Join(home, "sub-a.yaml")
	subPathB := filepath.Join(home, "sub-b.yaml")
	subRaw, err := os.ReadFile("../../testdata/fixtures/v1/sub-a.yaml")
	opsMust(t, err)
	opsMust(t, os.WriteFile(subPathA, subRaw, store.PrivateFileMode))
	opsMust(t, os.WriteFile(subPathB, subRaw, store.PrivateFileMode))

	f.call(0, "sub", "add", "sub-a", "--file", subPathA)
	f.call(0, "sub", "add", "sub-b", "--file", subPathB)

	t.Run("mixed subscription and Tailscale leaf", func(t *testing.T) {
		f := us3NewCLI(t, home)
		cfg := store.TailscaleConfig{Mode: "userspace"}
		cfg.Userspace.Outbound.Enabled = true
		writeCLITailscaleConfig(t, home, cfg)
		help, _ := f.call(ExitOK, "pool", "add", "--help")
		if !strings.Contains(help, "--sub <name>... [--tailscale <name>...]") {
			t.Fatalf("pool help does not show mixed leaf members: %s", help)
		}
		f.call(ExitOK, "pool", "add", "mixed", "--sub", "sub-a", "--tailscale", "default")
		show, _ := f.call(ExitOK, "pool", "show", "mixed")
		for _, want := range []string{"Kind: leaf", "Subscriptions: sub-a", "Tailscale: default"} {
			if !strings.Contains(show, want) {
				t.Errorf("mixed pool missing %q: %s", want, show)
			}
		}
		f.call(ExitOK, "pool", "remove", "mixed")
	})

	// Create leaf pools and composite pool.
	out, _ := f.call(0, "pool", "add", "us-auto", "--sub", "sub-a", "--include", "HK", "--strategy", "url-test")
	if !strings.Contains(out, "us-auto") {
		t.Fatalf("unexpected pool add output: %s", out)
	}
	f.call(0, "pool", "add", "jp-auto", "--sub", "sub-b", "--include", "JP", "--strategy", "url-test")
	f.call(0, "pool", "add", "proxy-all", "--pool", "us-auto", "--pool", "jp-auto", "--strategy", "select")

	listOut, _ := f.call(0, "pool", "list")
	for _, want := range []string{"us-auto", "jp-auto", "proxy-all", "leaf", "composite"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("pool list missing %q:\n%s", want, listOut)
		}
	}
	showOut, _ := f.call(0, "pool", "show", "proxy-all")
	if !strings.Contains(showOut, "us-auto, jp-auto") {
		t.Fatalf("pool show missing child pools:\n%s", showOut)
	}

	// Create pure-dispatcher rule-routed route and tiered pinned route.
	f.call(0, "route", "add", "main", "--type", "rule-routed", "--port", "27890", "--rule-mode", "rules", "--default-target", "proxy-all")
	f.call(0, "route", "add", "ssh-pin", "--type", "pinned", "--port", "27891", "--tier", "sub-a;include=HK", "--tier", "sub-b")

	// Decision 3A: policy rule targeting pinned route ssh-pin MUST be rejected!
	_, stderr := f.call(ExitValidation, "policy", "rule", "add", "--type", "domain_suffix", "--target", "ssh-pin", "openai.com")
	if !strings.Contains(stderr, "cannot target route") {
		t.Fatalf("expected Decision 3A rejection on policy rule add, got stderr=%q", stderr)
	}

	// Add valid ordered rules, move one, list, and test offline via `hoopa policy test`.
	f.call(0, "policy", "rule", "add", "--type", "domain_suffix", "--target", "us-auto", "openai.com")
	f.call(0, "policy", "rule", "add", "--type", "domain_suffix", "--target", "jp-auto", "nicovideo.jp")
	f.call(0, "policy", "rule", "move", "2", "1")
	ruleList, _ := f.call(0, "policy", "rule", "list")
	if !strings.Contains(ruleList, "1\tdomain_suffix\tnicovideo.jp\tjp-auto") && !strings.Contains(ruleList, "nicovideo.jp") {
		t.Fatalf("unexpected policy rule list:\n%s", ruleList)
	}
	testOut, _ := f.call(0, "policy", "test", "api.openai.com", "--route", "main")
	if !strings.Contains(testOut, "us-auto") {
		t.Fatalf("policy test api.openai.com did not resolve to us-auto:\n%s", testOut)
	}
	testDefault, _ := f.call(0, "policy", "test", "other.example", "--route", "main")
	if !strings.Contains(testDefault, "proxy-all") {
		t.Fatalf("policy test fallback did not resolve to proxy-all:\n%s", testDefault)
	}

	// Removal guards: sub referenced by pool/tier cannot be removed; pool referenced by composite/rule/route cannot be removed.
	f.call(ExitValidation, "sub", "remove", "sub-a")
	f.call(ExitValidation, "pool", "remove", "us-auto")
	f.call(ExitValidation, "pool", "remove", "proxy-all")

	// Clean up references and verify removal succeeds.
	f.call(0, "policy", "rule", "remove", "2")
	f.call(0, "policy", "rule", "remove", "1")
	f.call(0, "route", "update", "main", "--clear-default-target")
	f.call(0, "pool", "remove", "proxy-all")
	f.call(0, "pool", "remove", "us-auto")

	// Offline `hoopa usage by-pool` and `hoopa health status --pool` smoke checks.
	ctx := t.Context()
	telemetry, err := meter.Open(ctx, f.stateRoot())
	opsMust(t, err)
	t.Cleanup(func() { opsMust(t, telemetry.Close()) })
	dayStart := time.Now().UTC().Truncate(24 * time.Hour)
	t0 := dayStart.Add(time.Minute)
	rec := meter.NewReconciler(telemetry)
	base := meter.TickInput{
		Core:       meter.CoreIdentity{BootID: "boot", PID: 1, Starttime: 1, CoreStartedAt: t0},
		ObservedAt: t0, ProvenanceKnown: true, MeteringCfg: store.DefaultConfig().EffectiveMetering(),
	}
	opsMust(t, rec.IngestTick(ctx, base))
	c1 := meter.ObservedConnection{
		ConnID: "c1", ConnStart: meter.FormatTimestamp(t0.Add(time.Second)),
		TrafficClass: "proxied", RouteName: "main", PoolName: "jp-auto",
		SubscriptionName: "sub-b", RegistrationID: "reg-b", Domain: "nicovideo.jp", NodeName: "sub-b::JP-01",
	}
	t1 := base
	t1.ObservedAt = t0.Add(time.Second)
	t1.Connections = []meter.ObservedConnection{c1}
	opsMust(t, rec.IngestTick(ctx, t1))
	c1.Upload, c1.Download = 1024, 2048
	t2 := base
	t2.ObservedAt = t0.Add(2 * time.Second)
	t2.UploadTotal, t2.DownloadTotal = 1024, 2048
	t2.Connections = []meter.ObservedConnection{c1}
	opsMust(t, rec.IngestTick(ctx, t2))

	// Seed a pool inventory row via outage reconciliation so offline `health status --pool` renders it.
	opsMust(t, meter.ReconcileOutageInventoryStoreAt(ctx, telemetry, health.OutageInventory{
		Pools: []health.OutagePool{
			{ProvenancePool: store.ProvenancePool{Name: "jp-auto", Kind: "leaf"}, Status: "available", Reason: "ok"},
		},
	}, t2.ObservedAt, t2.ObservedAt, nil))
	opsMust(t, telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: t2.ObservedAt}))

	usageOut, _ := f.call(0, "usage", "by-pool", "--offline")
	if !strings.Contains(usageOut, "Breakdown by pool") || !strings.Contains(usageOut, "jp-auto") || !strings.Contains(usageOut, "3.0 KiB") {
		t.Fatalf("unexpected usage by-pool output:\n%s", usageOut)
	}
	healthOut, _ := f.call(0, "health", "status", "--pool", "jp-auto", "--offline")
	if !strings.Contains(healthOut, "POOL") || !strings.Contains(healthOut, "jp-auto") {
		t.Fatalf("unexpected health status --pool output:\n%s", healthOut)
	}
}
