package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func geoTestMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	geoTestMust(t, err)
	return dir
}

func geoTestMMDB() []byte {
	str := func(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }
	data := append([]byte{0, 0, 17, 0, 0, 1}, make([]byte, 16)...)
	data = append(data, str("CN")...)
	data = append(data, mmdbMarker...)
	data = append(data, 0xe7)
	for _, entry := range []struct {
		key   string
		value []byte
	}{
		{"node_count", []byte{0xc1, 1}}, {"record_size", []byte{0xa1, 24}},
		{"ip_version", []byte{0xa1, 4}}, {"database_type", str("GeoIP2-Country")},
		{"binary_format_major_version", []byte{0xa1, 2}}, {"binary_format_minor_version", []byte{0xa0}},
		{"build_epoch", []byte{0, 2}},
	} {
		data = append(data, str(entry.key)...)
		data = append(data, entry.value...)
	}
	return data
}

func geoTestSite(category string) []byte {
	// GeoSiteList{entry: [GeoSite{country_code: category}]}.
	entry := append([]byte{0x0a, byte(len(category))}, category...)
	return append([]byte{0x0a, byte(len(entry))}, entry...)
}

func geoTestWriteConfig(t *testing.T, paths store.Paths, cfg store.Config) {
	t.Helper()
	lock, err := paths.LockConfig(true)
	geoTestMust(t, err)
	defer lock.Close()
	geoTestMust(t, store.WriteConfig(lock.Root(), cfg))
}

func TestUnitGeodataCheckCacheAndReadOnlyFallback(t *testing.T) {
	paths, err := store.ResolvePaths(t.TempDir())
	geoTestMust(t, err)
	cfg := store.DefaultConfig()
	cfg.Core.Binary = "/nonexistent/mihomo"
	cfg.Core.GeoDataDir = canonicalTempDir(t)
	fallbackIP := filepath.Join(cfg.Core.GeoDataDir, GeoIPFile)
	fallbackSite := filepath.Join(cfg.Core.GeoDataDir, GeoSiteFile)
	geoTestMust(t, os.WriteFile(fallbackIP, geoTestMMDB(), 0o400))
	geoTestMust(t, os.WriteFile(fallbackSite, geoTestSite("CN"), 0o400))
	lock, err := paths.LockConfig(true)
	geoTestMust(t, err)
	geoTestMust(t, store.WriteConfig(lock.Root(), cfg))
	geoTestMust(t, lock.Close())

	files, err := CheckGeoData(paths)
	geoTestMust(t, err)
	if len(files) != 2 || files[0].Path != fallbackIP || files[1].Path != fallbackSite || !files[0].Valid || !files[1].Valid {
		t.Fatalf("invalid fallback result: %+v", files)
	}
	cache, err := store.OpenRoot(paths.CacheDir, true)
	geoTestMust(t, err)
	defer cache.Close()
	dir, err := cache.MkdirAll(geoDataDir)
	geoTestMust(t, err)
	defer dir.Close()
	geoTestMust(t, dir.WriteFileAtomic(GeoSiteFile, geoTestSite("cn"), store.PrivateFileMode))
	files, err = CheckGeoData(paths)
	geoTestMust(t, err)
	if files[0].Path != fallbackIP || files[1].Path != filepath.Join(paths.CacheDir, geoDataDir, GeoSiteFile) {
		t.Fatalf("cache did not take precedence: %+v", files)
	}
	geoTestMust(t, dir.WriteFileAtomic(GeoSiteFile, geoTestSite("jp"), store.PrivateFileMode))
	files, err = CheckGeoData(paths)
	if !errors.Is(err, store.ErrValidation) || !files[1].Present || files[1].Valid {
		t.Fatalf("corrupt cache was accepted or masked by fallback: %+v %v", files, err)
	}
	geoTestMust(t, dir.RemoveFile(GeoSiteFile))
	geoTestMust(t, os.Remove(fallbackSite))
	files, err = CheckGeoData(paths)
	if !errors.Is(err, store.ErrValidation) || files[1].Present {
		t.Fatalf("missing GeoSite reported as present: %+v %v", files, err)
	}
	badMMDB := geoTestMMDB()
	badMMDB[2] = 2
	if err := ValidateGeoData(GeoIPFile, badMMDB, nil); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("MMDB tree accepted an out-of-bounds record: %v", err)
	}
}

func TestUnitGeodataDownloadExplicitTransport(t *testing.T) {
	paths, err := store.ResolvePaths(t.TempDir())
	geoTestMust(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	mmdb, site := geoTestMMDB(), geoTestSite("CN")
	var directCalls, proxyCalls atomic.Int32
	var badSite atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directCalls.Add(1)
		if r.URL.Path == "/ip" {
			_, _ = w.Write(mmdb)
			return
		}
		if badSite.Load() {
			_, _ = w.Write(geoTestSite("jp"))
			return
		}
		_, _ = w.Write(site)
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		if r.URL.Host != "origin.invalid" {
			w.WriteHeader(502)
			return
		}
		_, _ = w.Write(site)
	}))
	defer proxy.Close()

	cfg := store.DefaultConfig()
	cfg.Core.Binary = "/nonexistent/mihomo"
	cfg.Core.GeoDataSources = store.GeoDataSources{
		GeoIPURL: origin.URL + "/ip", GeoSiteURL: origin.URL + "/site", Fetch: store.FetchConfig{Mode: "direct"},
	}
	lock, err := paths.LockConfig(true)
	geoTestMust(t, err)
	geoTestMust(t, store.WriteConfig(lock.Root(), cfg))
	geoTestMust(t, lock.Root().WriteFileAtomic(store.RoutesFile,
		[]byte("schema_version: v1\nroutes: [{name: forwarded, type: external, proxy_url: "+proxy.URL+"}]\n"), store.PrivateFileMode))
	geoTestMust(t, lock.Close())
	_, err = DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, store.FetchConfig{})
	geoTestMust(t, err)
	if directCalls.Load() != 2 || proxyCalls.Load() != 0 {
		t.Fatalf("direct fetch used the wrong transport: %d direct, %d proxy", directCalls.Load(), proxyCalls.Load())
	}
	files, err := CheckGeoData(paths)
	geoTestMust(t, err)
	if len(files) != 2 {
		t.Fatalf("download did not publish both GeoData files: %+v", files)
	}

	proxyMode := store.FetchConfig{Mode: "route", Route: "forwarded"}
	cfg.Core.GeoDataSources = store.GeoDataSources{GeoSiteURL: "http://origin.invalid/site", Fetch: store.FetchConfig{Mode: "direct"}}
	geoTestWriteConfig(t, paths, cfg)
	_, err = DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, proxyMode)
	geoTestMust(t, err)
	cfg.Core.GeoDataSources.GeoSiteURL = origin.URL + "/site"
	geoTestWriteConfig(t, paths, cfg)
	if _, err := DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, proxyMode); err == nil {
		t.Fatal("a failed proxy fetch silently fell back to direct")
	}
	if directCalls.Load() != 2 || proxyCalls.Load() != 2 {
		t.Fatalf("route fetch used the wrong transport: %d direct, %d proxy", directCalls.Load(), proxyCalls.Load())
	}
	badSite.Store(true)
	if _, err := DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, store.FetchConfig{}); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("invalid GeoData download: %v", err)
	}
	saved, err := os.ReadFile(filepath.Join(paths.CacheDir, geoDataDir, GeoSiteFile))
	geoTestMust(t, err)
	if !bytes.Equal(saved, site) {
		t.Fatal("a failed download overwrote the valid GeoData")
	}
}

func TestUnitGeodataDownloadConfinesTargetsAndRevalidatesConfig(t *testing.T) {
	for _, testCase := range []string{"out_of_root", "linked_directory", "linked_leaf", "invalid_config_after_fetch"} {
		t.Run(testCase, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			geoTestMust(t, err)
			cache, err := store.OpenRoot(paths.CacheDir, true)
			geoTestMust(t, err)
			defer cache.Close()
			outside := t.TempDir()
			sentinel := filepath.Join(outside, GeoSiteFile)
			geoTestMust(t, os.WriteFile(sentinel, []byte("unchanged"), store.PrivateFileMode))
			target := filepath.Join(paths.CacheDir, geoDataDir)
			switch testCase {
			case "linked_directory":
				geoTestMust(t, os.Symlink(outside, target))
			case "linked_leaf":
				geoTestMust(t, os.Mkdir(target, store.PrivateDirMode))
				geoTestMust(t, os.Symlink(sentinel, filepath.Join(target, GeoSiteFile)))
			}
			var fetchErr error
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if testCase == "invalid_config_after_fetch" {
					lock, err := paths.LockConfig(true)
					if err == nil {
						err = errors.Join(lock.Root().WriteFileAtomic(store.ConfigFile, []byte("{}"), store.PrivateFileMode), lock.Close())
					}
					fetchErr = err
				}
				_, _ = io.WriteString(w, string(geoTestSite("cn")))
			}))
			defer server.Close()
			cfg := store.DefaultConfig()
			cfg.Core.GeoDataSources.GeoSiteURL = server.URL
			geoTestWriteConfig(t, paths, cfg)
			if testCase == "out_of_root" {
				paths.CacheDir = outside
			}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			_, err = DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, store.FetchConfig{})
			server.Close()
			geoTestMust(t, fetchErr)
			if !errors.Is(err, store.ErrValidation) {
				t.Fatalf("unsafe download target or inputs: %v", err)
			}
			original, err := os.ReadFile(sentinel)
			geoTestMust(t, err)
			if string(original) != "unchanged" {
				t.Fatal("download wrote outside its cache directory")
			}
		})
	}
}

func TestUnitGeodataRejectsStaleDownloads(t *testing.T) {
	for _, changed := range []string{"url", "default_fetch"} {
		t.Run(changed, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			geoTestMust(t, err)
			arrival, resume := make(chan struct{}), make(chan struct{})
			oldSite := geoTestSite("CN")
			newSite := append(geoTestSite("cn"), geoTestSite("test")...)
			sourceA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(arrival)
				select {
				case <-resume:
					_, _ = w.Write(oldSite)
				case <-r.Context().Done():
				}
			}))
			defer sourceA.Close()
			sourceB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(newSite)
			}))
			defer sourceB.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := store.DefaultConfig()
			cfg.Core.GeoDataSources.GeoSiteURL = sourceA.URL
			geoTestWriteConfig(t, paths, cfg)
			if changed == "default_fetch" {
				lock, err := paths.LockConfigContext(ctx, true)
				geoTestMust(t, err)
				err = lock.Root().WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: forwarded, type: external, proxy_url: "+sourceB.URL+"}]\n"), store.PrivateFileMode)
				geoTestMust(t, errors.Join(err, lock.Close()))
			}
			initial := cfg.Core.GeoDataSources
			done := make(chan error, 1)
			go func() {
				files, err := DownloadGeoData(ctx, paths, route.Fetcher{}, initial, store.FetchConfig{})
				if len(files) != 0 {
					err = fmt.Errorf("stale download reported %d cache writes: %w", len(files), err)
				}
				done <- err
			}()
			select {
			case <-arrival:
			case <-ctx.Done():
				t.Fatal("source A did not pause during its download")
			}
			if changed == "url" {
				cfg.Core.GeoDataSources.GeoSiteURL = sourceB.URL
			} else {
				cfg.Core.GeoDataSources.Fetch = store.FetchConfig{Mode: "route", Route: "forwarded"}
			}
			geoTestWriteConfig(t, paths, cfg)
			files, err := DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, store.FetchConfig{})
			geoTestMust(t, err)
			if len(files) != 1 || !files[0].Valid {
				t.Fatalf("source B did not publish a cache entry: %+v", files)
			}
			close(resume)
			var info *store.ErrorInfo
			if err := <-done; !errors.As(err, &info) || info.Code != "generation_conflict" || info.ExitCode != 1 {
				t.Fatalf("stale download returned %v", err)
			}
			saved, err := os.ReadFile(files[0].Path)
			geoTestMust(t, err)
			if !bytes.Equal(saved, newSite) {
				t.Fatal("source A overwrote source B's cache entry")
			}
		})
	}
}

func TestUnitGeodataSecondFileWriteFailure(t *testing.T) {
	const fixtureHome = "HOOPA_TEST_GEODATA_FILE_LIMIT_HOME"
	if home := os.Getenv(fixtureHome); home != "" {
		paths, err := store.ResolvePaths(home)
		geoTestMust(t, err)
		lock, err := paths.LockConfig(false)
		geoTestMust(t, err)
		cfg, err := lock.LoadConfig()
		geoTestMust(t, errors.Join(err, lock.Close()))
		// Apply the limit only to this subprocess so other tests and Go tools
		// can still write files larger than the fixture's first download.
		signal.Ignore(unix.SIGXFSZ)
		var limit unix.Rlimit
		geoTestMust(t, unix.Getrlimit(unix.RLIMIT_FSIZE, &limit))
		limit.Cur = uint64(len(geoTestMMDB()))
		geoTestMust(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &limit))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		files, err := DownloadGeoData(ctx, paths, route.Fetcher{}, cfg.Core.GeoDataSources, store.FetchConfig{})
		if !errors.Is(err, unix.EFBIG) || len(files) != 0 {
			t.Fatalf("second staging write returned %+v, %v", files, err)
		}
		return
	}
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	geoTestMust(t, err)
	cache, err := store.OpenRoot(paths.CacheDir, true)
	geoTestMust(t, err)
	defer cache.Close()
	dir, err := cache.MkdirAll(geoDataDir)
	geoTestMust(t, err)
	defer dir.Close()
	ip, site := geoTestMMDB(), geoTestSite("CN")
	oldIP := bytes.Replace(ip, []byte("CN"), []byte("US"), 1)
	geoTestMust(t, dir.WriteFileAtomic(GeoIPFile, oldIP, store.PrivateFileMode))
	geoTestMust(t, dir.WriteFileAtomic(GeoSiteFile, site, store.PrivateFileMode))
	first := filepath.Join(paths.CacheDir, geoDataDir, GeoIPFile)
	before, err := os.Stat(first)
	geoTestMust(t, err)
	largeSite := bytes.Repeat(site, len(ip)/len(site)+2)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := largeSite
		if r.URL.Path == "/ip" {
			data = ip
		}
		_, _ = w.Write(data)
	}))
	defer source.Close()
	cfg := store.DefaultConfig()
	cfg.Core.GeoDataSources.GeoIPURL, cfg.Core.GeoDataSources.GeoSiteURL = source.URL+"/ip", source.URL+"/site"
	geoTestWriteConfig(t, paths, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	exe, err := os.Executable()
	geoTestMust(t, err)
	child := exec.CommandContext(ctx, exe, "-test.run=^TestUnitGeodataSecondFileWriteFailure$")
	child.Env = append(os.Environ(), fixtureHome+"="+home)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("staging limit fixture: %v\n%s", err, out)
	}
	after, err := os.Stat(first)
	geoTestMust(t, err)
	gotIP, err := dir.ReadFile(GeoIPFile)
	geoTestMust(t, err)
	gotSite, err := dir.ReadFile(GeoSiteFile)
	geoTestMust(t, err)
	if !os.SameFile(before, after) || !bytes.Equal(gotIP, oldIP) || !bytes.Equal(gotSite, site) {
		t.Fatal("second staging write changed existing cache entries")
	}
	entries, err := dir.ReadDirNames(".")
	geoTestMust(t, err)
	slices.Sort(entries)
	if !slices.Equal(entries, []string{GeoIPFile, GeoSiteFile}) {
		t.Fatalf("second staging write left temporary files: %q", entries)
	}
}

func TestUnitGeodataSecondRenameRestoresFirstFile(t *testing.T) {
	for _, tc := range []string{"present", "absent"} {
		t.Run(tc, func(t *testing.T) {
			root, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), geoDataDir), true)
			geoTestMust(t, err)
			defer root.Close()
			fd, err := root.OpenDirFD(".")
			geoTestMust(t, err)
			defer fd.Close()
			if tc == "present" {
				geoTestMust(t, root.WriteFileAtomic(GeoIPFile, []byte("old ip"), store.PrivateFileMode))
			}
			geoTestMust(t, root.WriteFileAtomic(GeoSiteFile, []byte("old site"), store.PrivateFileMode))
			err = replaceGeoData(root, fd, []geoDataDownload{{GeoIPFile, []byte("new ip")}, {GeoSiteFile, []byte("new site")}},
				func(from int, temp string, to int, name string) error {
					if name == GeoSiteFile {
						if data, err := root.ReadFile(GeoIPFile); err != nil || string(data) != "new ip" {
							t.Errorf("first rename was never performed: %q, %v", data, err)
						}
						return unix.ENOSPC
					}
					return unix.Renameat(from, temp, to, name)
				})
			if !errors.Is(err, unix.ENOSPC) {
				t.Fatalf("second rename returned %v", err)
			}
			want := []string{GeoSiteFile}
			if tc == "present" {
				got, err := root.ReadFile(GeoIPFile)
				geoTestMust(t, err)
				if string(got) != "old ip" {
					t.Fatalf("first file was not restored: %q", got)
				}
				want = []string{GeoIPFile, GeoSiteFile}
			}
			entries, err := root.ReadDirNames(".")
			geoTestMust(t, err)
			slices.Sort(entries)
			if !slices.Equal(entries, want) {
				t.Fatalf("cache entries after rollback = %q, want %q", entries, want)
			}
			if data, err := root.ReadFile(GeoSiteFile); err != nil || string(data) != "old site" {
				t.Fatalf("second file was changed: %q, %v", data, err)
			}
		})
	}
}

func geoTestSiteWithRules(entries ...struct {
	category string
	rules    []struct {
		kind  byte
		value string
	}
}) []byte {
	var out []byte
	for _, e := range entries {
		var entry []byte
		entry = append(entry, 0x0a, byte(len(e.category)))
		entry = append(entry, e.category...)
		for _, r := range e.rules {
			var dom []byte
			if r.kind != 0 {
				dom = append(dom, 0x08, r.kind)
			}
			dom = append(dom, 0x12, byte(len(r.value)))
			dom = append(dom, r.value...)
			entry = append(entry, 0x12, byte(len(dom)))
			entry = append(entry, dom...)
		}
		out = append(out, 0x0a, byte(len(entry)))
		out = append(out, entry...)
	}
	return out
}

func geoTestMMDBMap(code string) []byte {
	str := func(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }
	// Record at offset 0: {"country": {"iso_code": code}}
	innerMap := append([]byte{0xe1}, str("iso_code")...)
	innerMap = append(innerMap, str(code)...)
	outerMap := append([]byte{0xe1}, str("country")...)
	outerMap = append(outerMap, innerMap...)
	data := append([]byte{0, 0, 17, 0, 0, 1}, make([]byte, 16)...)
	data = append(data, outerMap...)
	data = append(data, mmdbMarker...)
	data = append(data, 0xe7)
	for _, entry := range []struct {
		key   string
		value []byte
	}{
		{"node_count", []byte{0xc1, 1}}, {"record_size", []byte{0xa1, 24}},
		{"ip_version", []byte{0xa1, 4}}, {"database_type", str("GeoIP2-Country")},
		{"binary_format_major_version", []byte{0xa1, 2}}, {"binary_format_minor_version", []byte{0xa0}},
		{"build_epoch", []byte{0, 2}},
	} {
		data = append(data, str(entry.key)...)
		data = append(data, entry.value...)
	}
	return data
}

func TestUnitGeodataMatchGeoSiteAndGeoIP(t *testing.T) {
	siteData := geoTestSiteWithRules(
		struct {
			category string
			rules    []struct {
				kind  byte
				value string
			}
		}{
			category: "cn",
			rules: []struct {
				kind  byte
				value string
			}{
				{kind: 2, value: "baidu.com"},
			},
		},
		struct {
			category string
			rules    []struct {
				kind  byte
				value string
			}
		}{
			category: "category-ads-all",
			rules: []struct {
				kind  byte
				value string
			}{
				{kind: 0, value: "telemetry"},
				{kind: 1, value: `^ad[0-9]+\.example\.com$`},
				{kind: 2, value: "doubleclick.net"},
				{kind: 3, value: "exact.tracker.test"},
			},
		},
	)
	if err := ValidateGeoData(GeoSiteFile, siteData, map[string]struct{}{"category-ads-all": {}}); err != nil {
		t.Fatalf("ValidateGeoData site: %v", err)
	}
	for _, tc := range []struct {
		category, domain string
		want             bool
	}{
		{"category-ads-all", "metrics.telemetry.foo", true},
		{"category-ads-all", "ad42.example.com", true},
		{"category-ads-all", "sub.doubleclick.net", true},
		{"category-ads-all", "doubleclick.net", true},
		{"category-ads-all", "exact.tracker.test", true},
		{"category-ads-all", "sub.exact.tracker.test", false},
		{"category-ads-all", "clean.example.org", false},
		{"cn", "www.baidu.com", true},
	} {
		got, err := MatchGeoSite(siteData, tc.category, tc.domain)
		if err != nil || got != tc.want {
			t.Errorf("MatchGeoSite(%q, %q) = (%v, %v), want (%v, nil)", tc.category, tc.domain, got, err, tc.want)
		}
	}
	if _, err := MatchGeoSite(siteData, "missing-cat", "example.com"); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("missing category returned %v, want ErrValidation", err)
	}

	// Direct-string MetaCubeX metadb fixture and nested MaxMind Country map fixture.
	for name, blob := range map[string][]byte{
		"direct_string": geoTestMMDB(),
		"country_map":   geoTestMMDBMap("CN"),
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateGeoData(GeoIPFile, blob, nil); err != nil {
				t.Fatalf("ValidateGeoData: %v", err)
			}
			// First bit 0 -> 1.2.3.4 matches CN; first bit 1 -> 203.0.113.1 has no entry.
			if got, err := MatchGeoIP(blob, "cn", netip.MustParseAddr("1.2.3.4")); err != nil || !got {
				t.Fatalf("1.2.3.4 match = (%v, %v), want (true, nil)", got, err)
			}
			if got, err := MatchGeoIP(blob, "US", netip.MustParseAddr("1.2.3.4")); err != nil || got {
				t.Fatalf("1.2.3.4 US match = (%v, %v), want (false, nil)", got, err)
			}
			if got, err := MatchGeoIP(blob, "CN", netip.MustParseAddr("203.0.113.1")); err != nil || got {
				t.Fatalf("203.0.113.1 match = (%v, %v), want (false, nil)", got, err)
			}
		})
	}
}
