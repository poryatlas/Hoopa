package daemon

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func testGeoSiteBlob(categories ...string) []byte {
	var out []byte
	for _, cat := range categories {
		entry := append([]byte{0x0a, byte(len(cat))}, cat...)
		out = append(out, 0x0a, byte(len(entry)))
		out = append(out, entry...)
	}
	return out
}

func TestContractRegressionGeoDataScheduledRefresh(t *testing.T) {
	v1Site := testGeoSiteBlob("cn", "category-ads-all")
	v2Site := testGeoSiteBlob("cn", "category-ads-all", "extra-v2")
	v3Site := testGeoSiteBlob("cn", "category-ads-all", "extra-v3")
	v4Site := testGeoSiteBlob("cn", "category-ads-all", "extra-v4")

	var body atomic.Value
	body.Store(v1Site)
	var failStatus atomic.Int32
	var hits atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if code := failStatus.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		_, _ = w.Write(body.Load().([]byte))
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
	us1WriteYAML(t, f.config, "routing.yaml", policy.RoutingPolicy{
		SchemaVersion: store.SchemaVersion,
		Reject:        []policy.Rule{{Type: "geosite", Value: "category-ads-all"}},
		GFWList:       policy.GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
	})

	writeGeoRefreshConfig := func(enabled, autoApply, withURL bool) {
		t.Helper()
		lock, err := f.paths.LockConfig(true)
		us1Must(t, err)
		defer lock.Close()
		cfg, err := lock.LoadConfig()
		us1Must(t, err)
		en, aa := enabled, autoApply
		cfg.Core.GeoDataSources = store.GeoDataSources{
			Fetch:   store.FetchConfig{Mode: "direct"},
			Refresh: &store.GeoDataRefreshConfig{Enabled: &en, AutoApply: &aa},
		}
		if withURL {
			cfg.Core.GeoDataSources.GeoSiteURL = server.URL + "/geosite.dat"
		}
		us1Must(t, store.WriteConfig(lock.Root(), cfg))
	}

	// 1. Disabled by default -> zero hits.
	writeGeoRefreshConfig(false, false, true)
	outcome, err := f.server.runScheduledGeoDataRefresh(context.Background())
	us1Must(t, err)
	if outcome.Changed || outcome.Applied || hits.Load() != 0 {
		t.Fatalf("disabled refresh made unexpected progress: outcome=%+v hits=%d", outcome, hits.Load())
	}

	// 2. Enabled without URL -> zero hits.
	writeGeoRefreshConfig(true, false, false)
	outcome, err = f.server.runScheduledGeoDataRefresh(context.Background())
	us1Must(t, err)
	if outcome.Changed || outcome.Applied || hits.Load() != 0 {
		t.Fatalf("sourceless refresh made unexpected progress: outcome=%+v hits=%d", outcome, hits.Load())
	}

	// Seed initial GeoSite cache and apply so an LKG snapshot exists.
	writeGeoRefreshConfig(true, false, true)
	outcome, err = f.server.runScheduledGeoDataRefresh(context.Background())
	us1Must(t, err)
	if !outcome.Changed || outcome.Applied || hits.Load() != 1 {
		t.Fatalf("initial geodata warm failed: outcome=%+v hits=%d", outcome, hits.Load())
	}
	rec := f.request(context.Background(), http.MethodPost, "/v1/apply", `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial apply failed: %d %s", rec.Code, rec.Body)
	}
	initialSnapshot := f.server.current.ActiveSnapshotID

	// 3. auto_apply=false: digest change updates cache without applying.
	body.Store(v2Site)
	outcome, err = f.server.runScheduledGeoDataRefresh(context.Background())
	us1Must(t, err)
	if !outcome.Changed || outcome.Applied {
		t.Fatalf("auto_apply=false outcome=%+v, want Changed=true Applied=false", outcome)
	}
	if f.server.current.ActiveSnapshotID != initialSnapshot {
		t.Fatalf("auto_apply=false altered active snapshot %s -> %s", initialSnapshot, f.server.current.ActiveSnapshotID)
	}

	// 4. HTTP 500 and malformed protobuf preserve previous valid cache.
	failStatus.Store(http.StatusInternalServerError)
	if _, err := f.server.runScheduledGeoDataRefresh(context.Background()); err == nil {
		t.Fatal("expected fetch error on HTTP 500")
	}
	failStatus.Store(0)
	body.Store([]byte("not valid protobuf"))
	if _, err := f.server.runScheduledGeoDataRefresh(context.Background()); err == nil {
		t.Fatal("expected validation error on corrupt geosite.dat")
	}
	cache, err := store.OpenRoot(f.paths.CacheDir, false)
	us1Must(t, err)
	cached, _, err := core.ReadGeoData(cache, "", core.GeoSiteFile)
	cache.Close()
	us1Must(t, err)
	if !bytes.Equal(cached, v2Site) {
		t.Fatal("failed refresh corrupted cached geosite.dat")
	}

	// 5. auto_apply=true: unchanged digest does not trigger apply; changed digest applies atomically.
	writeGeoRefreshConfig(true, true, true)
	body.Store(v2Site)
	outcome, err = f.server.runScheduledGeoDataRefresh(context.Background())
	us1Must(t, err)
	if outcome.Changed || outcome.Applied {
		t.Fatalf("unchanged digest triggered apply: %+v", outcome)
	}

	body.Store(v3Site)
	outcome, err = f.server.runScheduledGeoDataRefresh(context.Background())
	us1Must(t, err)
	if !outcome.Changed || !outcome.Applied {
		t.Fatalf("changed digest with auto_apply=true did not apply: %+v", outcome)
	}
	appliedSnapshot := f.server.current.ActiveSnapshotID
	if appliedSnapshot == initialSnapshot || appliedSnapshot == "" {
		t.Fatalf("auto_apply did not publish new snapshot: %s", appliedSnapshot)
	}

	// 6. auto_apply failure rolls back cleanly and preserves LKG.
	f.failSelectorReads(2)
	body.Store(v4Site)
	outcome, err = f.server.runScheduledGeoDataRefresh(context.Background())
	if err == nil || !outcome.Changed || outcome.Applied {
		t.Fatalf("expected failed auto_apply rollback, got outcome=%+v err=%v", outcome, err)
	}
	if f.server.current.ActiveSnapshotID != appliedSnapshot || f.server.current.CoreHealth != "healthy" {
		t.Fatalf("auto_apply failure did not preserve LKG: active=%s want=%s health=%s",
			f.server.current.ActiveSnapshotID, appliedSnapshot, f.server.current.CoreHealth)
	}
}
