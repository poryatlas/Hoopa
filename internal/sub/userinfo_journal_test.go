package sub

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const v2UserinfoHeader = "Subscription-Userinfo"

func TestV2UnitSubUserinfoAndJournalFetchedAt(t *testing.T) {
	manager, cache, body := v2SubSetup(t)
	headersSent, bodyReleased := make(chan time.Time, 1), make(chan time.Time, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set(v2UserinfoHeader, "invalid_redirect_header")
			http.Redirect(w, r, "/subscription", http.StatusFound)
			return
		}
		w.Header().Set(v2UserinfoHeader, "upload=10; download=20")
		headersSent <- time.Now()
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(80 * time.Millisecond)
		bodyReleased <- time.Now()
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	result, err := manager.Add(context.Background(), "primary", "url_file", v2SubInput(t, server.URL), store.FetchConfig{})
	v2SubMust(t, err)
	entry := v2SubRead[ObservationEntry](t, cache, filepath.Join(journalDir(result.RegistrationID), "1.json"))
	meta := v2SubRead[SubscriptionCacheMeta](t, cache, metaName("primary"))
	sent, released := <-headersSent, <-bodyReleased
	if entry.FetchedAt == nil || entry.FetchedAt.Before(sent) || !entry.FetchedAt.Before(released) {
		t.Fatalf("journal fetched_at = %v, want a time between header flush %v and body release %v", entry.FetchedAt, sent, released)
	}
	if meta.LastValidAt == nil || !meta.LastValidAt.Equal(*entry.FetchedAt) || entry.Status != "ok" {
		t.Fatalf("metadata last_valid_at = %v, journal fetched_at = %v, status = %q", meta.LastValidAt, entry.FetchedAt, entry.Status)
	}
	v2SubCheckUserinfo(t, entry.Userinfo, entry.UserinfoError, &SubscriptionUserinfo{Upload: 10, Download: 20}, "")
}

func TestV2UnitSubUserinfoAndJournalHeaderFixtures(t *testing.T) {
	expire := time.Unix(1798761600, 0).UTC()
	valid := []*SubscriptionUserinfo{
		{Upload: 1073741824, Download: 5368709120, Total: v2SubPtr[int64](107374182400), Expire: &expire},
		{Upload: 0, Download: 4096, Total: v2SubPtr[int64](1048576)},
		{Upload: 100, Download: 200, Total: v2SubPtr[int64](1000)},
		{Upload: 512, Download: 1024},
	}
	validLines := v2SubFixtureLines(t, "userinfo-valid.txt")
	if len(validLines) != len(valid) {
		t.Fatalf("valid fixtures = %d, want %d", len(validLines), len(valid))
	}
	for i, line := range validLines {
		t.Run(fmt.Sprintf("valid_%d", i+1), func(t *testing.T) {
			got, code := ParseSubscriptionUserinfo(http.Header{v2UserinfoHeader: {line}})
			v2SubCheckUserinfo(t, got, code, valid[i], "")
		})
	}

	edges := map[string]*SubscriptionUserinfo{
		"total_zero":                 {Upload: 100, Download: 200, Total: v2SubPtr[int64](0), Expire: &expire},
		"missing_download":           nil,
		"invalid_syntax_negative":    nil,
		"duplicate_required_key":     nil,
		"duplicate_optional_total":   {Upload: 10, Download: 30},
		"required_overflow_sum":      nil,
		"optional_total_overflow":    {Upload: 100, Download: 200},
		"optional_expire_overflow":   {Upload: 100, Download: 200, Total: v2SubPtr[int64](1000)},
		"optional_expire_year_10000": {Upload: 100, Download: 200, Total: v2SubPtr[int64](1000)},
	}
	for _, line := range v2SubFixtureLines(t, "userinfo-edge-cases.txt") {
		fields := strings.SplitN(line, "|", 3)
		if len(fields) != 3 {
			t.Fatalf("invalid edge fixture %q", line)
		}
		name, wantCode, header := fields[0], fields[1], fields[2]
		want, ok := edges[name]
		if !ok {
			t.Fatalf("unexpected or repeated edge fixture %q", name)
		}
		delete(edges, name)
		t.Run(name, func(t *testing.T) {
			got, code := ParseSubscriptionUserinfo(http.Header{v2UserinfoHeader: {header}})
			v2SubCheckUserinfo(t, got, code, want, wantCode)
		})
	}
	if len(edges) != 0 {
		t.Fatalf("missing edge fixtures for %v", edges)
	}
}

func TestV2UnitSubUserinfoAndJournalHeaderPrecedence(t *testing.T) {
	const (
		overflow = "9223372036854775808"
		base     = "upload=1;download=2"
		padding  = base + ";x="
	)
	limit := padding + strings.Repeat("é", (1024-len(padding))/2) + strings.Repeat("x", (1024-len(padding))%2)
	baseline := &SubscriptionUserinfo{Upload: 1, Download: 2}
	maxExpire := time.Unix(253402300799, 0).UTC()
	cases := []struct {
		name    string
		headers []string
		code    string
		want    *SubscriptionUserinfo
	}{
		{name: "header_absent"},
		{"repeated_beats_oversize_and_syntax", []string{limit + "x", "malformed"}, "multiple_userinfo_headers", nil},
		{"oversize_beats_syntax", []string{limit + ";broken"}, "header_too_large", nil},
		{"exactly_1024_bytes", []string{limit}, "", baseline},
		{"syntax_beats_duplicate", []string{base + ";UPLOAD=3;malformed"}, "invalid_syntax", nil},
		{"required_syntax_beats_duplicate", []string{base + ";UPLOAD=+3"}, "invalid_syntax", nil},
		{"duplicate_required_beats_overflow", []string{base + ";UPLOAD=" + overflow}, "duplicate_userinfo_key", nil},
		{"duplicate_optional_beats_overflow", []string{base + ";total=" + overflow + ";TOTAL=10"}, "duplicate_userinfo_key", baseline},
		{"duplicate_expire_beats_overflow", []string{base + ";expire=1;Expire=" + overflow}, "duplicate_userinfo_key", baseline},
		{"upload_overflow_beats_missing", []string{"upload=" + overflow}, "userinfo_overflow", nil},
		{"download_overflow", []string{"upload=0;download=" + overflow}, "userinfo_overflow", nil},
		{"overflow_beats_invalid_expire", []string{base + ";total=" + overflow + ";expire=" + overflow}, "userinfo_overflow", baseline},
		{"missing_download_beats_total_overflow", []string{"upload=1;total=" + overflow}, "missing_required_fields", nil},
		{"missing_upload_beats_invalid_expire", []string{"download=2;expire=" + overflow}, "missing_required_fields", nil},
		{"zero_expire_omitted", []string{base + ";expire=0"}, "", baseline},
		{"malformed_optional_fields", []string{base + ";total=-1;expire=unknown"}, "", baseline},
		{"exact_integer_and_expire_boundaries", []string{"upload=9223372036854775806;download=1;total=9223372036854775807;expire=253402300799"}, "",
			&SubscriptionUserinfo{Upload: math.MaxInt64 - 1, Download: 1, Total: v2SubPtr[int64](math.MaxInt64), Expire: &maxExpire}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(http.Header)
			for _, value := range tc.headers {
				headers.Add(v2UserinfoHeader, value)
			}
			got, code := ParseSubscriptionUserinfo(headers)
			v2SubCheckUserinfo(t, got, code, tc.want, tc.code)
		})
	}
}

func TestV2UnitSubUserinfoAndJournalBaselineReplacement(t *testing.T) {
	const initial = "upload=10;download=20;total=1000;expire=1798761600"
	initialExpire := time.Unix(1798761600, 0).UTC()
	previous := &SubscriptionUserinfo{Upload: 10, Download: 20, Total: v2SubPtr[int64](1000), Expire: &initialExpire}
	cases := []struct {
		name, header, code string
		want               *SubscriptionUserinfo
	}{
		{"total_overflow", "upload=30;download=40;total=9223372036854775808;expire=1798761601", "userinfo_overflow",
			&SubscriptionUserinfo{Upload: 30, Download: 40, Expire: v2SubPtr(time.Unix(1798761601, 0).UTC())}},
		{"expire_overflow", "upload=50;download=60;total=2000;expire=9223372036854775808", "invalid_expire_timestamp",
			&SubscriptionUserinfo{Upload: 50, Download: 60, Total: v2SubPtr[int64](2000)}},
		{"required_overflow", "upload=9223372036854775808;download=60;total=2000", "userinfo_overflow", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager, cache, body := v2SubSetup(t)
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				header := initial
				if requests.Add(1) > 1 {
					header = tc.header
				}
				w.Header().Set(v2UserinfoHeader, header)
				_, _ = w.Write(body)
			}))
			t.Cleanup(server.Close)

			first, err := manager.Add(context.Background(), "primary", "url_file", v2SubInput(t, server.URL), store.FetchConfig{})
			v2SubMust(t, err)
			v2SubCheckUserinfo(t, first.Userinfo, first.UserinfoError, previous, "")
			_, err = manager.Update(context.Background(), "primary", store.FetchConfig{})
			v2SubMust(t, err)
			journals := v2SubReconcile(t, manager, cache)
			if len(journals) != 1 || len(journals[0].Entries) != 2 || journals[0].Head.HeadSeq != 2 {
				t.Fatalf("expected two committed observations, got %+v", journals)
			}
			journal := journals[0]
			entry := journal.Entries[1]
			if journal.Meta.LastStatus != "ok" || entry.Status != "ok" || !journal.Meta.HasValidCache || !entry.HasValidCache {
				t.Fatalf("userinfo defect changed refresh health: meta = %+v, entry = %+v", journal.Meta, entry)
			}
			v2SubCheckUserinfo(t, journal.Entries[0].Userinfo, journal.Entries[0].UserinfoError, previous, "")
			v2SubCheckUserinfo(t, journal.Meta.Userinfo, journal.Meta.UserinfoError, tc.want, tc.code)
			v2SubCheckUserinfo(t, entry.Userinfo, entry.UserinfoError, tc.want, tc.code)
		})
	}
}

func TestV2UnitSubUserinfoAndJournalLegacyBootstrap(t *testing.T) {
	const id = "11111111111111111111111111111111"
	cases := []struct {
		name                 string
		declarationCommitted bool
		metaCommitted        bool
		neverFetched         bool
	}{
		{name: "before_declaration_write"},
		{name: "between_declaration_and_metadata_writes", declarationCommitted: true},
		{name: "after_metadata_write", declarationCommitted: true, metaCommitted: true},
		{name: "never_fetched_before_declaration_write", neverFetched: true},
		{name: "never_fetched_after_declaration_write", declarationCommitted: true, neverFetched: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager, cache, body := v2SubSetup(t)
			const name = "primary"
			input := v2SubInput(t, string(body))
			lock := v2SubLock(t, manager)
			source := SubscriptionSource{SchemaVersion: store.SchemaVersion, Name: name, SourceType: "file", SourcePath: input, Fetch: store.FetchConfig{Mode: "direct"}}
			if tc.declarationCommitted {
				source.RegistrationID = id
			}
			v2SubWriteSource(t, lock.Root(), source)
			stamp := time.Unix(1700000000, 0).UTC()
			digest := store.SHA256Hex(body)
			legacy := SubscriptionCacheMeta{
				Name: name, LastStatus: "ok", LastAttemptAt: &stamp, HasValidCache: true,
				LastValidAt: &stamp, LastValidSHA256: digest, NodeCount: 3,
			}
			if !tc.neverFetched {
				if tc.metaCommitted {
					legacy.RegistrationID, legacy.HeadSeq = id, v2SubPtr[uint64](0)
				}
				v2SubMust(t, cache.WriteFileAtomic(payloadName(name, digest), body, store.PrivateFileMode))
				v2SubMust(t, cache.WriteJSONAtomic(metaName(name), legacy))
			}
			v2SubMust(t, lock.Close())

			if !tc.declarationCommitted {
				lock := v2SubLock(t, manager)
				legacySource, err := LoadSource(lock.Root(), name)
				v2SubMust(t, err)
				v2SubMust(t, lock.Close())
				if legacySource.RegistrationID != "" {
					t.Fatalf("loading the legacy declaration assigned registration %q", legacySource.RegistrationID)
				}
			}

			var stableID string
			for range 2 {
				v2SubMust(t, manager.BootstrapAllLegacy(context.Background()))
				lock := v2SubLock(t, manager)
				storedSource, err := LoadSource(lock.Root(), name)
				v2SubMust(t, err)
				v2SubMust(t, lock.Close())
				v2SubMust(t, ValidateRegistrationID(storedSource.RegistrationID))
				if stableID == "" {
					stableID = storedSource.RegistrationID
					legacy.RegistrationID, legacy.HeadSeq = stableID, v2SubPtr[uint64](0)
				}
				source.RegistrationID = stableID
				if !storedSource.Equal(source) || (tc.declarationCommitted && stableID != id) {
					t.Fatalf("bootstrap changed the stored declaration: %+v", storedSource)
				}
				if tc.neverFetched {
					v2SubAbsent(t, cache, metaName(name))
				} else {
					stored := v2SubRead[SubscriptionCacheMeta](t, cache, metaName(name))
					if !reflect.DeepEqual(stored, legacy) {
						t.Fatalf("cached v0.1 state was lost or stamped incorrectly: %+v", stored)
					}
				}
			}
			journals := v2SubReconcile(t, manager, cache)
			if len(journals) != 1 || journals[0].Head.RegistrationID != stableID || journals[0].Head.Retired ||
				journals[0].Head.HeadSeq != 0 || len(journals[0].Entries) != 0 {
				t.Fatalf("bootstrap did not preserve a zero-head active registration: %+v", journals)
			}
			if tc.neverFetched {
				if meta := journals[0].Meta; meta.LastStatus != "never_fetched" || meta.HasValidCache || meta.LastAttemptAt != nil {
					t.Fatalf("bootstrap changed never_fetched metadata: %+v", meta)
				}
			} else {
				parsed, err := LoadCached(cache, name)
				v2SubMust(t, err)
				if len(parsed.Nodes) != legacy.NodeCount {
					t.Fatalf("legacy cache has %d nodes, want %d", len(parsed.Nodes), legacy.NodeCount)
				}
			}
			updated, err := manager.Update(context.Background(), name, store.FetchConfig{})
			v2SubMust(t, err)
			entry := v2SubRead[ObservationEntry](t, cache, filepath.Join(journalDir(stableID), "1.json"))
			if updated.RegistrationID != stableID || entry.AttemptSeq != 1 || entry.PrevCommittedSeq != 0 {
				t.Fatalf("first refresh after bootstrap: registration = %q, entry = %+v", updated.RegistrationID, entry)
			}
		})
	}
}

func TestV2UnitSubUserinfoAndJournalRejectExplicitEmptyRegistrationID(t *testing.T) {
	for _, value := range []string{`""`, "null"} {
		t.Run(value, func(t *testing.T) {
			manager, cache, body := v2SubSetup(t)
			const name = "primary"
			declaration, err := yaml.Marshal(SubscriptionSource{
				SchemaVersion: store.SchemaVersion, Name: name, SourceType: "file",
				SourcePath: v2SubInput(t, string(body)), Fetch: store.FetchConfig{Mode: "direct"},
			})
			v2SubMust(t, err)
			declaration = append(declaration, "registration_id: "+value+"\n"...)
			lock := v2SubLock(t, manager)
			v2SubMust(t, lock.Root().WriteFileAtomic(sourceName(name), declaration, store.PrivateFileMode))
			v2SubMust(t, lock.Close())
			v2SubMust(t, cache.WriteJSONAtomic(metaName(name), SubscriptionCacheMeta{Name: name, LastStatus: "never_fetched"}))
			originalMeta, err := cache.ReadFile(metaName(name))
			v2SubMust(t, err)

			if err := manager.BootstrapAllLegacy(t.Context()); !errors.Is(err, store.ErrValidation) {
				t.Fatalf("bootstrap error = %v, want validation error", err)
			}
			if _, err := manager.Update(t.Context(), name, store.FetchConfig{}); !errors.Is(err, store.ErrValidation) {
				t.Fatalf("update error = %v, want validation error", err)
			}
			lock = v2SubLock(t, manager)
			current, err := lock.Root().ReadFile(sourceName(name))
			v2SubMust(t, err)
			v2SubMust(t, lock.Close())
			currentMeta, err := cache.ReadFile(metaName(name))
			v2SubMust(t, err)
			if !slices.Equal(current, declaration) || !slices.Equal(currentMeta, originalMeta) {
				t.Fatal("invalid registration rewrote the declaration or metadata")
			}
			v2SubAbsent(t, cache, observationsDir)
		})
	}
}

func TestV2UnitSubUserinfoAndJournalConcurrentAdd(t *testing.T) {
	manager, cache, body := v2SubSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type gate struct {
		arrived, release, wrote chan struct{}
	}
	gates := map[string]gate{
		"/first":  {make(chan struct{}), make(chan struct{}), make(chan struct{})},
		"/second": {make(chan struct{}), make(chan struct{}), make(chan struct{})},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := gates[r.URL.Path]
		close(g.arrived)
		select {
		case <-g.release:
			_, _ = w.Write(body)
			w.(http.Flusher).Flush()
			close(g.wrote)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	type addResult struct {
		summary Summary
		err     error
	}
	start := func(path string) <-chan addResult {
		input := v2SubInput(t, server.URL+path)
		result := make(chan addResult, 1)
		go func() {
			summary, err := manager.Add(ctx, "primary", "url_file", input, store.FetchConfig{})
			result <- addResult{summary, err}
		}()
		return result
	}
	first, second := start("/first"), start("/second")
	v2SubWait(t, ctx, gates["/first"].arrived)
	v2SubWait(t, ctx, gates["/second"].arrived)

	// Inspect raw state under the same lock as reconciliation, before it can repair a missing head.
	inspect := func(lock *store.ConfigLock) []ReconciledJournal {
		t.Helper()
		ids, err := cache.ReadDirNames(observationsDir)
		if !errors.Is(err, fs.ErrNotExist) {
			v2SubMust(t, err)
		}
		for _, id := range ids {
			source, err := LoadSource(lock.Root(), "primary")
			if err != nil || source.RegistrationID != id {
				t.Fatalf("config lock exposed uncommitted journal %q: declaration = %+v, err = %v", id, source, err)
			}
			head := v2SubRead[JournalHead](t, cache, filepath.Join(journalDir(id), "head.json"))
			if head.HeadSeq != 1 || head.Retired || head.RegistrationID != id {
				t.Fatalf("unexpected initial journal head %+v", head)
			}
		}
		journals, err := ReconcileAllObservations(lock.Root(), cache)
		v2SubMust(t, err)
		return journals
	}
	observe := func() []ReconciledJournal {
		t.Helper()
		lock, err := manager.Fetcher.Paths.LockConfigContext(ctx, true)
		v2SubMust(t, err)
		defer lock.Close()
		return inspect(lock)
	}
	func() {
		lock, err := manager.Fetcher.Paths.LockConfigContext(ctx, true)
		v2SubMust(t, err)
		defer lock.Close()
		if journals := inspect(lock); len(journals) != 0 {
			t.Fatalf("in-flight fetches exposed journals: %+v", journals)
		}
		close(gates["/first"].release)
		v2SubWait(t, ctx, gates["/first"].wrote)
		if journals := inspect(lock); len(journals) != 0 {
			t.Fatalf("add staged entries while another caller held the config lock: %+v", journals)
		}
	}()

	var winner addResult
	for {
		observe()
		select {
		case winner = <-first:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		default:
			continue
		}
		break
	}
	v2SubMust(t, winner.err)
	close(gates["/second"].release)
	observe()
	select {
	case loser := <-second:
		if !errors.Is(loser.err, store.ErrValidation) || !strings.Contains(loser.err.Error(), "already exists") {
			t.Fatalf("same-name add returned %v, want already exists", loser.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	journals := observe()
	if len(journals) != 1 || journals[0].Head.RegistrationID != winner.summary.RegistrationID || len(journals[0].Entries) != 1 {
		t.Fatalf("same-name add changed the sole committed registration: %+v", journals)
	}
}

func TestV2UnitSubUserinfoAndJournalConcurrentRefresh(t *testing.T) {
	manager, cache, initialBody := v2SubSetup(t)
	fastBody := v2SubFixture(t, "v1", "sub-b.yaml")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	slowStarted, releaseSlow := make(chan struct{}), make(chan struct{})
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			_, _ = w.Write(initialBody)
		case 2:
			w.Header().Set(v2UserinfoHeader, "upload=10;download=20")
			w.(http.Flusher).Flush()
			close(slowStarted)
			select {
			case <-releaseSlow:
				_, _ = w.Write(initialBody)
			case <-r.Context().Done():
			}
		default:
			w.Header().Set(v2UserinfoHeader, "upload=100;download=200")
			_, _ = w.Write(fastBody)
		}
	}))
	t.Cleanup(server.Close)

	const name = "primary"
	added, err := manager.Add(ctx, name, "url_file", v2SubInput(t, server.URL), store.FetchConfig{})
	v2SubMust(t, err)
	dir := journalDir(added.RegistrationID)
	slowDone := make(chan error, 1)
	go func() {
		_, err := manager.Update(ctx, name, store.FetchConfig{})
		slowDone <- err
	}()
	v2SubWait(t, ctx, slowStarted)
	allocator := v2SubRead[observationSequence](t, cache, filepath.Join(dir, "next-seq.json"))
	reserveLock, err := os.Stat(filepath.Join(cache.Path(), dir, ".reserve.lock"))
	v2SubMust(t, err)
	if reserveLock.Mode() != store.PrivateFileMode {
		t.Fatalf("reservation lock mode = %v, want %v", reserveLock.Mode(), store.PrivateFileMode)
	}

	fast, err := manager.Update(ctx, name, store.FetchConfig{})
	v2SubMust(t, err)
	fastMeta := v2SubRead[SubscriptionCacheMeta](t, cache, metaName(name))
	close(releaseSlow)
	select {
	case err := <-slowDone:
		if err == nil || err.Error() != `subscription "primary" has a newer refresh attempt` {
			t.Fatalf("slow refresh returned %v, want a newer refresh attempt error", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if allocator.NextSeq != 3 || fast.HeadSeq == nil || *fast.HeadSeq != 3 {
		t.Fatalf("allocator during slow fetch = %+v, fast refresh = %+v, want next sequence and committed head of 3", allocator, fast)
	}
	stored := v2SubRead[SubscriptionCacheMeta](t, cache, metaName(name))
	if !reflect.DeepEqual(stored, fastMeta) || stored.LastValidSHA256 != store.SHA256Hex(fastBody) {
		t.Fatalf("committed metadata = %+v, want fast refresh metadata %+v", stored, fastMeta)
	}
	v2SubCheckUserinfo(t, stored.Userinfo, stored.UserinfoError, &SubscriptionUserinfo{Upload: 100, Download: 200}, "")
	loaded, err := LoadCached(cache, name)
	v2SubMust(t, err)
	if loaded.SHA256 != stored.LastValidSHA256 {
		t.Fatalf("cached digest = %q, want %q", loaded.SHA256, stored.LastValidSHA256)
	}
	v2SubAbsent(t, cache, payloadName(name, added.LastValidSHA256))
	v2SubAbsent(t, cache, filepath.Join(dir, "2.json"))
	journals := v2SubReconcile(t, manager, cache)
	if len(journals) != 1 || journals[0].Head.HeadSeq != 3 {
		t.Fatalf("expected one journal committed at 3, got %+v", journals)
	}
	v2SubCheckSequence(t, journals[0].Entries, []uint64{1, 3})
}

func TestV2UnitSubUserinfoAndJournalRefreshCrash(t *testing.T) {
	for _, tc := range []struct {
		name           string
		commitMetadata bool
		wantPrev       uint64
		wantChain      []uint64
	}{
		{"before_metadata_commit", false, 3, []uint64{1, 2, 3, 5}},
		{"after_metadata_commit", true, 4, []uint64{1, 2, 3, 4, 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, cache, body := v2SubSetup(t)
			added, err := manager.Add(context.Background(), "primary", "file", v2SubInput(t, string(body)), store.FetchConfig{})
			v2SubMust(t, err)
			for range 2 {
				_, err := manager.Update(context.Background(), "primary", store.FetchConfig{})
				v2SubMust(t, err)
			}
			id := added.RegistrationID
			dir := journalDir(id)
			lock := v2SubLock(t, manager)
			entry := v2SubRead[ObservationEntry](t, cache, filepath.Join(dir, "3.json"))
			entry.AttemptSeq, entry.PrevCommittedSeq = 4, 3
			v2SubMust(t, setNextSequence(cache, id, 5))
			v2SubMust(t, cache.WriteJSONAtomic(filepath.Join(dir, "4.json"), entry))
			if tc.commitMetadata {
				meta := v2SubRead[SubscriptionCacheMeta](t, cache, metaName("primary"))
				meta.HeadSeq = v2SubPtr[uint64](4)
				v2SubMust(t, cache.WriteJSONAtomic(metaName("primary"), meta))
			}
			v2SubMust(t, lock.Close())

			_, err = manager.Update(context.Background(), "primary", store.FetchConfig{})
			v2SubMust(t, err)
			fifth := v2SubRead[ObservationEntry](t, cache, filepath.Join(dir, "5.json"))
			if fifth.PrevCommittedSeq != tc.wantPrev {
				t.Fatalf("observation 5 links to %d, want %d", fifth.PrevCommittedSeq, tc.wantPrev)
			}
			journals := v2SubReconcile(t, manager, cache)
			if len(journals) != 1 || journals[0].Head.HeadSeq != 5 {
				t.Fatalf("expected one journal committed at 5, got %+v", journals)
			}
			v2SubCheckSequence(t, journals[0].Entries, tc.wantChain)
		})
	}
}

func TestV2UnitSubUserinfoAndJournalSyncExistingParent(t *testing.T) {
	_, cache, _ := v2SubSetup(t)
	const id = "11111111111111111111111111111111"
	source := SubscriptionSource{Name: "primary", RegistrationID: id, SourceType: "file"}
	dir, err := cache.MkdirAll(journalDir(id))
	v2SubMust(t, err)
	v2SubMust(t, dir.Close())

	var syncs []string
	failAt := "observations"
	syncFailure := errors.New("injected observations directory fsync failure")
	v2SubWatchSync(t, cache, observationsDir, failAt, &syncs, &failAt, syncFailure)
	attempt := time.Now().UTC()
	meta := SubscriptionCacheMeta{
		Name: source.Name, RegistrationID: id, HeadSeq: v2SubPtr[uint64](1),
		LastAttemptAt: &attempt, LastStatus: "refresh_failed",
	}
	if err := stageInitialObservation(cache, source, route.HTTPResponse{}, meta); !errors.Is(err, syncFailure) {
		t.Fatalf("staging in existing journal returned %v, want %v", err, syncFailure)
	}
	entry := filepath.Join(journalDir(id), "1.json")
	v2SubAbsent(t, cache, entry)
	v2SubAbsent(t, cache, metaName(source.Name))
	failAt = ""
	v2SubMust(t, stageInitialObservation(cache, source, route.HTTPResponse{}, meta))
	v2SubExists(t, cache, entry)
	v2SubExists(t, cache, metaName(source.Name))
}

func TestV2UnitSubUserinfoAndJournalReconcileRegistrations(t *testing.T) {
	manager, cache, body := v2SubSetup(t)
	const name = "primary"
	first, err := manager.Add(context.Background(), name, "file", v2SubInput(t, string(body)), store.FetchConfig{})
	v2SubMust(t, err)
	lock := v2SubLock(t, manager)
	// Simulate the committed unlink from Remove, before retirement and cache cleanup.
	v2SubMust(t, os.Remove(filepath.Join(lock.Root().Path(), sourceName(name))))
	v2SubMust(t, lock.Close())

	secondBody := v2SubFixture(t, "v1", "sub-b.yaml")
	second, err := manager.Add(context.Background(), name, "file", v2SubInput(t, string(secondBody)), store.FetchConfig{})
	v2SubMust(t, err)
	if first.RegistrationID == second.RegistrationID {
		t.Fatal("same-name add reused the retired registration ID")
	}
	firstHeadFile := filepath.Join(journalDir(first.RegistrationID), "head.json")
	secondHeadFile := filepath.Join(journalDir(second.RegistrationID), "head.json")
	firstHead := v2SubRead[JournalHead](t, cache, firstHeadFile)
	if !firstHead.Retired || firstHead.HeadSeq != 1 {
		t.Fatalf("same-name add did not reconcile previous registration: %+v", firstHead)
	}
	v2SubAbsent(t, cache, payloadName(name, first.LastValidSHA256))

	lock = v2SubLock(t, manager)
	defer lock.Close()
	// Present the three states together, including a live registration missing its head.
	firstHead.Retired = false
	v2SubMust(t, cache.WriteJSONAtomic(firstHeadFile, firstHead))
	v2SubMust(t, cache.RemoveFile(secondHeadFile))
	const abandonedID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	abandoned := SubscriptionSource{Name: "abandoned", RegistrationID: abandonedID, SourceType: "file"}
	abandonedMeta := second.SubscriptionCacheMeta
	abandonedMeta.Name, abandonedMeta.RegistrationID = abandoned.Name, abandonedID
	v2SubMust(t, stageInitialObservation(cache, abandoned, route.HTTPResponse{Body: secondBody, FetchedAt: *abandonedMeta.LastValidAt}, abandonedMeta))
	abandonedPayload := payloadName(abandoned.Name, abandonedMeta.LastValidSHA256)
	abandonedEntry := filepath.Join(journalDir(abandonedID), "1.json")
	orphanPayload := payloadName("payload.only", second.LastValidSHA256)
	v2SubMust(t, cache.WriteFileAtomic(orphanPayload, secondBody, store.PrivateFileMode))

	legacySource, err := LoadSource(lock.Root(), name)
	v2SubMust(t, err)
	legacySource.Name, legacySource.RegistrationID = "legacy-source", ""
	v2SubWriteSource(t, lock.Root(), legacySource)
	legacySourcePayload := payloadName(legacySource.Name, second.LastValidSHA256)
	v2SubMust(t, cache.WriteFileAtomic(legacySourcePayload, secondBody, store.PrivateFileMode))
	legacyMeta := second.SubscriptionCacheMeta
	legacyMeta.Name, legacyMeta.RegistrationID, legacyMeta.HeadSeq = "legacy-meta", "", nil
	v2SubMust(t, cache.WriteJSONAtomic(metaName(legacyMeta.Name), legacyMeta))
	legacyMetaPayload := payloadName(legacyMeta.Name, second.LastValidSHA256)
	v2SubMust(t, cache.WriteFileAtomic(legacyMetaPayload, secondBody, store.PrivateFileMode))

	var syncs []string
	var failAt string
	syncFailure := errors.New("injected authoritative parent fsync failure")
	v2SubWatchSync(t, lock.Root(), subscriptionDir, "config", &syncs, &failAt, syncFailure)
	v2SubWatchSync(t, cache, subscriptionDir, "cache", &syncs, &failAt, syncFailure)
	for _, parent := range []string{"config", "cache"} {
		failAt = parent
		syncs = nil
		journals, err := ReconcileAllObservations(lock.Root(), cache)
		if !errors.Is(err, syncFailure) || len(journals) != 0 {
			t.Fatalf("%s fsync failure returned journals %+v, err = %v", parent, journals, err)
		}
		wantSyncs := []string{"config"}
		if parent == "cache" {
			wantSyncs = append(wantSyncs, "cache")
		}
		if !slices.Equal(syncs, wantSyncs) {
			t.Fatalf("first syncs = %v, want %v", syncs, wantSyncs)
		}
		if head := v2SubRead[JournalHead](t, cache, firstHeadFile); head.Retired {
			t.Fatalf("registration was retired despite %s fsync failure: %+v", parent, head)
		}
		v2SubAbsent(t, cache, secondHeadFile)
		v2SubExists(t, cache, abandonedEntry)
		v2SubExists(t, cache, metaName(abandoned.Name))
		v2SubExists(t, cache, abandonedPayload)
		v2SubExists(t, cache, orphanPayload)
	}

	failAt = ""
	syncs = nil
	journals, err := ReconcileAllObservations(lock.Root(), cache)
	v2SubMust(t, err)
	if len(syncs) < 2 || !slices.Equal(syncs[:2], []string{"config", "cache"}) {
		t.Fatalf("reconciliation did not sync both authoritative parents before mutating: %v", syncs)
	}
	byID := make(map[string]ReconciledJournal)
	for _, journal := range journals {
		byID[journal.Head.RegistrationID] = journal
	}
	retired, active := byID[first.RegistrationID], byID[second.RegistrationID]
	if len(journals) != 2 || !retired.Head.Retired || retired.Head.HeadSeq != 1 || active.Head.Retired || active.Head.HeadSeq != 1 ||
		active.Meta.RegistrationID != second.RegistrationID || active.Meta.LastValidSHA256 != second.LastValidSHA256 {
		t.Fatalf("incorrect registration classification after same-name reuse: %+v", journals)
	}
	v2SubCheckSequence(t, retired.Entries, []uint64{1})
	v2SubCheckSequence(t, active.Entries, []uint64{1})
	if head := v2SubRead[JournalHead](t, cache, secondHeadFile); head.Retired || head.HeadSeq != 1 {
		t.Fatalf("active head was not repaired: %+v", head)
	}
	v2SubExists(t, cache, payloadName(name, second.LastValidSHA256))
	v2SubAbsent(t, cache, journalDir(abandonedID))
	v2SubAbsent(t, cache, metaName(abandoned.Name))
	v2SubAbsent(t, cache, abandonedPayload)
	v2SubAbsent(t, cache, orphanPayload)
	v2SubExists(t, cache, legacySourcePayload)
	v2SubExists(t, cache, legacyMetaPayload)
}

func TestV2UnitSubRemoveWaitsForRetireLock(t *testing.T) {
	manager, cache, body := v2SubSetup(t)
	const name = "primary"
	added, err := manager.Add(t.Context(), name, "file", v2SubInput(t, string(body)), store.FetchConfig{})
	v2SubMust(t, err)
	paths := manager.Fetcher.Paths
	config, err := store.OpenRoot(paths.ConfigDir, false)
	v2SubMust(t, err)
	defer config.Close()
	headFile := filepath.Join(journalDir(added.RegistrationID), "head.json")

	shared, err := paths.LockSubRetireContext(t.Context(), false)
	v2SubMust(t, err)
	defer shared.Close()
	done := make(chan error, 1)
	go func() { done <- manager.Remove(name) }()
	select {
	case err := <-done:
		t.Fatalf("remove finished while retirement lock was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	v2SubExists(t, config, sourceName(name))
	if head := v2SubRead[JournalHead](t, cache, headFile); head.Retired {
		t.Fatalf("head retired while shared retirement lock was held: %+v", head)
	}

	v2SubMust(t, shared.Close())
	select {
	case err := <-done:
		v2SubMust(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("remove did not finish after the retirement lock was released")
	}
	v2SubAbsent(t, config, sourceName(name))
	if head := v2SubRead[JournalHead](t, cache, headFile); !head.Retired {
		t.Fatalf("head not retired after removal: %+v", head)
	}
}

func TestV2UnitSubUserinfoAndJournalPruning(t *testing.T) {
	for _, staged := range []bool{false, true} {
		name := "retired_without_staged_entry"
		if staged {
			name = "preserves_active_higher_sequence_then_cleans_retired_directory"
		}
		t.Run(name, func(t *testing.T) {
			manager, cache, body := v2SubSetup(t)
			const subName = "primary"
			added, err := manager.Add(context.Background(), subName, "file", v2SubInput(t, string(body)), store.FetchConfig{})
			v2SubMust(t, err)
			_, err = manager.Update(context.Background(), subName, store.FetchConfig{})
			v2SubMust(t, err)
			id := added.RegistrationID
			dir := journalDir(id)
			firstFile, secondFile, thirdFile := filepath.Join(dir, "1.json"), filepath.Join(dir, "2.json"), filepath.Join(dir, "3.json")
			headFile, allocatorFile := filepath.Join(dir, "head.json"), filepath.Join(dir, "next-seq.json")
			lock := v2SubLock(t, manager)
			if staged {
				third := v2SubRead[ObservationEntry](t, cache, secondFile)
				third.AttemptSeq, third.PrevCommittedSeq = 3, 2
				v2SubMust(t, setNextSequence(cache, id, 4))
				v2SubMust(t, cache.WriteJSONAtomic(thirdFile, third))
			}
			v2SubMust(t, SyncAuthoritativeSubDirs(lock.Root(), cache))
			v2SubMust(t, PruneObservations(cache, id, 1, false))
			v2SubAbsent(t, cache, firstFile)
			v2SubExists(t, cache, secondFile)
			v2SubExists(t, cache, headFile)
			v2SubExists(t, cache, allocatorFile)
			if staged {
				v2SubExists(t, cache, thirdFile)
			}
			v2SubMust(t, lock.Close())
			journals := v2SubReconcile(t, manager, cache)
			if len(journals) != 1 || journals[0].Head.HeadSeq != 2 {
				t.Fatalf("pruning changed active head: %+v", journals)
			}
			v2SubCheckSequence(t, journals[0].Entries, []uint64{2})

			retiredMeta := journals[0].Meta
			v2SubMust(t, manager.Remove(subName))
			lock = v2SubLock(t, manager)
			defer lock.Close()
			v2SubMust(t, SyncAuthoritativeSubDirs(lock.Root(), cache))
			for _, ack := range []struct {
				seq     uint64
				retired bool
			}{{2, false}, {1, true}} {
				v2SubMust(t, PruneObservations(cache, id, ack.seq, ack.retired))
				v2SubExists(t, cache, headFile)
				v2SubExists(t, cache, secondFile)
			}
			v2SubMust(t, cache.WriteJSONAtomic(metaName(subName), retiredMeta))
			v2SubMust(t, SyncAuthoritativeSubDirs(lock.Root(), cache))
			v2SubMust(t, PruneObservations(cache, id, 2, true))
			v2SubExists(t, cache, headFile)
			v2SubExists(t, cache, secondFile)
			v2SubMust(t, cache.RemoveFile(metaName(subName)))
			v2SubMust(t, SyncAuthoritativeSubDirs(lock.Root(), cache))
			v2SubMust(t, PruneObservations(cache, id, 2, true))
			v2SubAbsent(t, cache, dir)
			v2SubMust(t, PruneObservations(cache, id, 2, true))
		})
	}
}

func v2SubSetup(t *testing.T) (Manager, *store.Root, []byte) {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	v2SubMust(t, err)
	manager := Manager{Fetcher: route.Fetcher{Paths: paths}}
	lock := v2SubLock(t, manager)
	v2SubMust(t, ensureSubscriptionDir(lock.Root()))
	v2SubMust(t, lock.Close())
	cache, err := store.OpenRoot(paths.CacheDir, true)
	v2SubMust(t, err)
	t.Cleanup(func() { v2SubMust(t, cache.Close()) })
	v2SubMust(t, ensureSubscriptionDir(cache))
	return manager, cache, v2SubFixture(t, "v1", "sub-a.yaml")
}

func v2SubLock(t *testing.T, manager Manager) *store.ConfigLock {
	t.Helper()
	lock, err := manager.Fetcher.Paths.LockConfig(true)
	v2SubMust(t, err)
	t.Cleanup(func() { _ = lock.Close() })
	return lock
}

func v2SubReconcile(t *testing.T, manager Manager, cache *store.Root) []ReconciledJournal {
	t.Helper()
	lock := v2SubLock(t, manager)
	defer lock.Close()
	journals, err := ReconcileAllObservations(lock.Root(), cache)
	v2SubMust(t, err)
	return journals
}

func v2SubWatchSync(t *testing.T, root *store.Root, dir, label string, calls *[]string, failAt *string, failure error) {
	t.Helper()
	parent, err := root.OpenDir(dir)
	v2SubMust(t, err)
	var target unix.Stat_t
	v2SubMust(t, unix.Fstat(parent.FD(), &target))
	v2SubMust(t, parent.Close())

	// Use store.Root's existing per-instance fsync seam without adding a production API.
	field := reflect.ValueOf(root).Elem().FieldByName("syncDir")
	if !field.IsValid() || field.Type() != reflect.TypeFor[func(int) error]() {
		t.Fatal("store.Root fsync seam has changed")
	}
	syncDir := (*func(int) error)(field.Addr().UnsafePointer())
	original := *syncDir
	t.Cleanup(func() { *syncDir = original })
	*syncDir = func(fd int) error {
		var current unix.Stat_t
		if err := unix.Fstat(fd, &current); err != nil {
			return err
		}
		if current.Dev == target.Dev && current.Ino == target.Ino {
			*calls = append(*calls, label)
			if *failAt == label {
				return failure
			}
		} else {
			*calls = append(*calls, "other")
		}
		return original(fd)
	}
}

func v2SubWriteSource(t *testing.T, config *store.Root, source SubscriptionSource) {
	t.Helper()
	data, err := yaml.Marshal(source)
	v2SubMust(t, err)
	v2SubMust(t, config.WriteFileAtomic(sourceName(source.Name), data, store.PrivateFileMode))
}

func v2SubRead[T any](t *testing.T, root *store.Root, path string) T {
	t.Helper()
	var result T
	v2SubMust(t, root.ReadJSON(path, &result))
	return result
}

func v2SubAbsent(t *testing.T, root *store.Root, path string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(root.Path(), path)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s should be absent, stat error = %v", path, err)
	}
}

func v2SubExists(t *testing.T, root *store.Root, path string) {
	t.Helper()
	_, err := os.Stat(filepath.Join(root.Path(), path))
	v2SubMust(t, err)
}

func v2SubFixture(t *testing.T, version, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", version, name))
	v2SubMust(t, err)
	return data
}

func v2SubFixtureLines(t *testing.T, name string) []string {
	t.Helper()
	var lines []string
	for line := range strings.SplitSeq(string(v2SubFixture(t, "v2", name)), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

func v2SubInput(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "source")
	v2SubMust(t, os.WriteFile(path, []byte(contents), store.PrivateFileMode))
	return path
}

func v2SubCheckUserinfo(t *testing.T, info *SubscriptionUserinfo, code string, want *SubscriptionUserinfo, wantCode string) {
	t.Helper()
	if code != wantCode || !reflect.DeepEqual(info, want) {
		t.Fatalf("userinfo = %+v (%q), want %+v (%q)", info, code, want, wantCode)
	}
}

func v2SubCheckSequence(t *testing.T, entries []ObservationEntry, want []uint64) {
	t.Helper()
	var seqs []uint64
	for _, entry := range entries {
		seqs = append(seqs, entry.AttemptSeq)
	}
	if !slices.Equal(seqs, want) {
		t.Fatalf("committed observations = %v, want %v", seqs, want)
	}
}

func v2SubWait(t *testing.T, ctx context.Context, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func v2SubPtr[T any](value T) *T { return &value }

func v2SubMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
