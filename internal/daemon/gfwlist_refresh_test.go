package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestContractRegressionGFWListScheduledRefresh(t *testing.T) {
	var body atomic.Value
	body.Store("||initial.example\n")
	var failStatus atomic.Int32
	var hits atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if code := failStatus.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer server.Close()

	f := newContractLifecycle(t)
	splitRoute := route.Route{
		Name:          "split",
		Type:          route.RuleRouted,
		ListenHost:    "127.0.0.1",
		ListenPort:    us1Ports(t, 1)[0],
		Subscriptions: []string{"primary"},
	}
	f.writeRoutes(splitRoute)

	urlFile := filepath.Join(t.TempDir(), "gfwlist.url")
	us1Must(t, os.WriteFile(urlFile, []byte(server.URL+"/gfwlist.txt\n"), 0o600))

	writePolicy := func(enabled, refreshEnabled, autoApply bool, withSource bool) {
		t.Helper()
		re := refreshEnabled
		aa := autoApply
		p := policy.RoutingPolicy{
			SchemaVersion: store.SchemaVersion,
			GFWList: policy.GFWListConfig{
				Enabled: enabled,
				Fetch:   store.FetchConfig{Mode: "direct"},
				Refresh: &policy.GFWListRefreshConfig{
					Enabled:   &re,
					AutoApply: &aa,
				},
			},
		}
		if withSource {
			p.GFWList.URLFile = urlFile
		}
		us1WriteYAML(t, f.config, "routing.yaml", p)
	}

	// 1. Disabled by default -> zero network hits.
	writePolicy(false, false, false, true)
	outcome, err := f.server.runScheduledGFWListRefresh(context.Background())
	us1Must(t, err)
	if outcome.Changed || outcome.Applied || hits.Load() != 0 {
		t.Fatalf("disabled refresh made unexpected progress: outcome=%+v hits=%d", outcome, hits.Load())
	}

	// 2. Enabled without configured source -> zero network hits.
	writePolicy(false, true, false, false)
	outcome, err = f.server.runScheduledGFWListRefresh(context.Background())
	us1Must(t, err)
	if outcome.Changed || outcome.Applied || hits.Load() != 0 {
		t.Fatalf("sourceless refresh made unexpected progress: outcome=%+v hits=%d", outcome, hits.Load())
	}

	// Seed initial GFWList cache and apply the route so an LKG snapshot exists.
	writePolicy(true, true, false, true)
	outcome, err = f.server.runScheduledGFWListRefresh(context.Background())
	us1Must(t, err)
	if !outcome.Changed || outcome.Applied || hits.Load() != 1 {
		t.Fatalf("initial cache warm: outcome=%+v hits=%d", outcome, hits.Load())
	}
	rec := f.request(context.Background(), http.MethodPost, "/v1/apply", `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial apply failed: %d %s", rec.Code, rec.Body)
	}
	initialSnapshot := f.server.current.ActiveSnapshotID

	// 3. auto_apply=false: digest change updates cache without applying, and dry-run surfaces policy_rules diff.
	body.Store("||updated.example\n@@||dl.google.com\n")
	outcome, err = f.server.runScheduledGFWListRefresh(context.Background())
	us1Must(t, err)
	if !outcome.Changed || outcome.Applied {
		t.Fatalf("auto_apply=false outcome=%+v, want Changed=true Applied=false", outcome)
	}
	if f.server.current.ActiveSnapshotID != initialSnapshot {
		t.Fatalf("auto_apply=false altered active snapshot %s -> %s", initialSnapshot, f.server.current.ActiveSnapshotID)
	}
	dryRun, err := compiler.DryRun(context.Background(), f.paths, f.server.effectiveListen(), f.server.opts.ValidateExec)
	us1Must(t, err)
	if len(dryRun.RouteDiff.Changed) != 1 || dryRun.RouteDiff.Changed[0].Name != "split" ||
		!slices.Contains(dryRun.RouteDiff.Changed[0].Fields, "policy_rules") {
		t.Fatalf("dry-run did not detect pending GFWList policy change: %+v", dryRun.RouteDiff)
	}
	v2Status, err := f.server.policyManager().GFWListStatus()
	us1Must(t, err)
	if !v2Status.HasValidCache || v2Status.DirectDomainCount != 1 {
		t.Fatalf("unexpected v2 GFWList status: %+v", v2Status)
	}

	// 4. Fetch failure & parse failure both preserve the last valid cache.
	failStatus.Store(http.StatusInternalServerError)
	if _, err := f.server.runScheduledGFWListRefresh(context.Background()); err == nil {
		t.Fatal("expected fetch error on HTTP 500")
	}
	failStatus.Store(0)
	body.Store("! only comments, no valid positive domains\n")
	if _, err := f.server.runScheduledGFWListRefresh(context.Background()); err == nil {
		t.Fatal("expected parse error on empty GFWList")
	}
	afterErrStatus, err := f.server.policyManager().GFWListStatus()
	us1Must(t, err)
	if afterErrStatus.SHA256 != v2Status.SHA256 {
		t.Fatalf("failed refresh overwrote valid cache: %s -> %s", v2Status.SHA256, afterErrStatus.SHA256)
	}

	// 5. auto_apply=true: unchanged digest does not trigger apply; changed digest applies atomically.
	writePolicy(true, true, true, true)
	body.Store("||updated.example\n@@||dl.google.com\n")
	outcome, err = f.server.runScheduledGFWListRefresh(context.Background())
	us1Must(t, err)
	if outcome.Changed || outcome.Applied {
		t.Fatalf("unchanged digest triggered apply: %+v", outcome)
	}
	if f.server.current.ActiveSnapshotID != initialSnapshot {
		t.Fatalf("unchanged digest altered active snapshot: %s", f.server.current.ActiveSnapshotID)
	}

	body.Store("||autoapplied.example\n@@||dl.google.com\n")
	outcome, err = f.server.runScheduledGFWListRefresh(context.Background())
	us1Must(t, err)
	if !outcome.Changed || !outcome.Applied {
		t.Fatalf("changed digest with auto_apply=true did not apply: %+v", outcome)
	}
	appliedSnapshot := f.server.current.ActiveSnapshotID
	if appliedSnapshot == initialSnapshot || appliedSnapshot == "" {
		t.Fatalf("auto_apply did not publish new snapshot: %s", appliedSnapshot)
	}

	// 6. auto_apply failure automatically rolls back and preserves the LKG snapshot.
	f.failSelectorReads(2)
	body.Store("||rollback-trigger.example\n")
	outcome, err = f.server.runScheduledGFWListRefresh(context.Background())
	if err == nil || !outcome.Changed || outcome.Applied {
		t.Fatalf("expected failed auto_apply rollback, got outcome=%+v err=%v", outcome, err)
	}
	if f.server.current.ActiveSnapshotID != appliedSnapshot || f.server.current.CoreHealth != "healthy" {
		t.Fatalf("auto_apply failure did not preserve LKG: active=%s want=%s health=%s",
			f.server.current.ActiveSnapshotID, appliedSnapshot, f.server.current.CoreHealth)
	}
}
