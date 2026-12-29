package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"golang.org/x/sys/unix"
)

const us2V2ProviderTotal = 10_000_000

func TestV2US2QuotaLifecycleMihomoScenarioB(t *testing.T) {
	f := us1NewFixture(t)
	f.cliJSON(0, "sub", "remove", "fixture")
	ports := us1Ports(t, 4)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	sampleMS, publishSec, refresh := 100, 300, false
	f.cfg.Metering = &store.MeteringConfig{SampleIntervalMS: &sampleMS, PublishIntervalSec: &publishSec}
	f.cfg.Health = &store.HealthConfig{Refresh: &store.HealthRefreshConfig{Enabled: &refresh}}
	us1Must(t, store.WriteConfig(f.input, f.cfg))

	payload := strings.Repeat("0123456789abcdef", 2048)
	pinChunks, directChunks := make(chan string), make(chan string)
	origin := us2V2Origin(t, pinChunks, directChunks, payload)
	upstream, tunnels := v2MihomoTunnel(t, origin.Listener.Addr().String())
	proxyAddr := upstream.Listener.Addr().(*net.TCPAddr)
	yaml := fmt.Sprintf("proxies: [{name: local, type: http, server: %s, port: %d}]\n", proxyAddr.IP, proxyAddr.Port)
	var used atomic.Int64
	expire := time.Now().Add(365 * 24 * time.Hour).Unix()
	subscription := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := used.Load()
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d",
			n*3/5, n-n*3/5, us2V2ProviderTotal, expire))
		io.WriteString(w, yaml)
	}))
	t.Cleanup(subscription.Close)
	urlFile := filepath.Join(f.home, "subscription-url")
	us1Must(t, os.WriteFile(urlFile, []byte(subscription.URL+"\n"), 0600))

	used.Store(100)
	old := us2V2Sub(t, f.cliJSON(0, "sub", "add", "primary", "--url-file", urlFile))
	if old.LastValidSHA256 != store.SHA256Hex([]byte(yaml)) {
		t.Fatalf("initial cache digest = %q, want digest of fixture payload", old.LastValidSHA256)
	}
	for i, n := range []int64{10, 120} {
		used.Store(n)
		update := us2V2Sub(t, f.cliJSON(0, "sub", "update", "primary"))
		if update.LastValidSHA256 != old.LastValidSHA256 || update.RegistrationID != old.RegistrationID ||
			update.HeadSeq == nil || *update.HeadSeq != uint64(i+2) {
			t.Fatalf("unchanged-YAML refresh at provider used %d lost its journal observation: %+v", n, update)
		}
	}
	for _, declaration := range [][2]string{{"shared", "true"}, {"private", "false"}, {"unknown", "unknown"}} {
		f.cliJSON(0, "sub", "add", declaration[0], "--url-file", urlFile, "--shared", declaration[1])
	}

	daemon := v2MihomoStartDaemon(t, f)
	// Inspect the startup publication before any quota read can ingest the journal.
	us2V2AssertStartupHistory(t, f, old.RegistrationID)
	primary := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, primary, old.RegistrationID, 120, 0)
	if primary.BillingCycleID != 2 || primary.InferredCycleReset || !primary.IncompleteCoverage {
		t.Fatalf("unexpected latest baseline after offline rollover: %+v", primary)
	}
	startup := us2V2Quota(t, f, "list")
	shared, private := true, false
	for name, declaration := range map[string]*bool{"primary": nil, "shared": &shared, "private": &private, "unknown": nil} {
		row := us2V2Find(t, startup, name)
		if !reflect.DeepEqual(row.SharedMultiDevice, declaration) || row.LocalDeltaIsLowerBound != (declaration == nil || *declaration) {
			t.Fatalf("wrong shared/lower-bound projection for %q: %+v", name, row)
		}
	}

	// Each first quota read must see the preceding ordinary CLI mutation.
	// The disabled refresh worker and long publisher interval isolate the read barrier.
	used.Store(200)
	live := us2V2Sub(t, f.cliJSON(0, "sub", "add", "live", "--url-file", urlFile))
	us2V2AssertQuota(t, us2V2Show(t, f, "live"), live.RegistrationID, 200, 0)
	us2V2AssertQuota(t, us2V2Find(t, us2V2Quota(t, f, "list"), "live"), live.RegistrationID, 200, 0)
	used.Store(250)
	f.cliJSON(0, "sub", "update", "live")
	us2V2AssertQuota(t, us2V2Show(t, f, "live"), live.RegistrationID, 250, 0)
	f.cliJSON(0, "sub", "remove", "live")
	if rows := us2V2Quota(t, f, "list").Subscriptions; len(rows) != len(startup.Subscriptions) ||
		slices.ContainsFunc(rows, func(row meter.QuotaSubscription) bool { return row.Name == "live" }) {
		t.Fatalf("first quota list after removal still includes the removed registration: %+v", rows)
	}
	if reply := f.cliJSON(3, "quota", "show", "live"); reply.Error == nil || reply.Error.Code != "not_found" ||
		reply.Error.Details["reason"] != "subscription_not_found" {
		t.Fatalf("removed registration did not return subscription_not_found: %+v", reply)
	}
	daemon.stop(t, f)

	// Restart before starting Mihomo so startup replay can be checked twice,
	// and use frequent publication for observing active connection checkpoints.
	publishSec = 1
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	pin := us1Route("pin-us", route.Pinned, "127.0.0.1", ports[2])
	direct := us1Route("overseas", route.RuleRouted, "127.0.0.1", ports[3])
	f.cliJSON(0, "route", "add", pin.Name, "--type", string(pin.Type), "--bind", pin.ListenHost,
		"--port", strconv.Itoa(int(pin.ListenPort)), "--sub", "primary", "--node", "primary::local")
	f.cliJSON(0, "route", "add", direct.Name, "--type", string(direct.Type), "--bind", direct.ListenHost,
		"--port", strconv.Itoa(int(direct.ListenPort)), "--sub", "shared", "--node", "shared::local")
	us1WriteYAML(t, f.input, "routing.yaml", policy.RoutingPolicy{
		SchemaVersion: "v1",
		GFWList:       policy.GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
		Whitelist:     []policy.Rule{{Type: "ip_cidr", Value: "127.0.0.1/32"}},
	})
	daemon = v2MihomoStartDaemon(t, f)
	us2V2AssertStartupHistory(t, f, old.RegistrationID)
	first := f.apply(1, 0)
	initial := us2V2State(t, f)
	if first.SnapshotID == "" || initial.ActiveSnapshotID != first.SnapshotID {
		t.Fatalf("initial apply did not publish its snapshot %q: %+v", first.SnapshotID, initial)
	}
	oldProvenance := us2V2Provenance(t, f, initial, old)
	process := f.record()
	controller := v2MihomoController(t, f, process)
	pinClient, directClient := us1Through(us1RouteURL(pin)), us1Through(us1RouteURL(direct))

	pinBody := us2V2OpenStream(t, f, pinClient, origin.URL+"/pin", pin.Name, "proxied", old.RegistrationID)
	directBody := us2V2OpenStream(t, f, directClient, origin.URL+"/direct", direct.Name, "direct", "")
	before := v2MihomoCounts(v2MihomoConnections(t, controller))
	usage := v2MihomoAwaitUsage(t, f, before)
	if tunnels.Load() != 1 {
		t.Fatalf("expected one tunnel for pinned and DIRECT connections, got %d", tunnels.Load())
	}

	// Install a live baseline after both connections are known. Their initial
	// bytes can be unattributed before the collector has a checkpoint.
	used.Store(300)
	f.cliJSON(0, "sub", "update", "primary")
	fresh := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, fresh, old.RegistrationID, 300, 0)
	if fresh.IncompleteCoverage || fresh.SnapshotFetchedAt == nil {
		t.Fatalf("expected a clean post-startup quota cut: %+v", fresh)
	}
	cut, err := time.Parse(time.RFC3339Nano, *fresh.SnapshotFetchedAt)
	us1Must(t, err)
	// Mihomo samples global and per-connection counters separately. Send each
	// exact-attribution burst just after a fresh sample, while both are idle.
	// A burst straddling a sample can legitimately be marked unattributed
	// (see TestV2UnitMeterQuotaSamplingSkew).
	sendChunk := func(body io.Reader, chunks chan<- string) {
		t.Helper()
		after := time.Now()
		v2MihomoEventually(t, "fresh idle checkpoint after the quota cut", func() bool {
			report := v2MihomoLiveUsage(t, f)
			if report.LatestObservedAt == nil {
				return false
			}
			stamp, err := time.Parse(time.RFC3339Nano, *report.LatestObservedAt)
			us1Must(t, err)
			return stamp.After(cut) && stamp.After(after) && time.Since(stamp) < time.Duration(sampleMS)*time.Millisecond/2
		})
		us2V2Chunk(t, body, chunks, payload)
	}

	sendChunk(pinBody, pinChunks)
	pinnedCounts := v2MihomoCounts(v2MihomoConnections(t, controller))
	v2MihomoAwaitUsage(t, f, pinnedCounts)
	pinned := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, pinned, old.RegistrationID, 300, pinnedCounts.minus(before).total())
	if pinned.RawLocalDownloadBytes < int64(len(payload)) || pinned.IncompleteCoverage {
		t.Fatalf("known pinned stream did not accrue a clean quota delta: %+v", pinned)
	}

	sendChunk(directBody, directChunks)
	directCounts := v2MihomoCounts(v2MihomoConnections(t, controller))
	afterDirect := v2MihomoAwaitUsage(t, f, directCounts)
	directQuota := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, directQuota, old.RegistrationID, 300, pinned.RawLocalDeltaBytes)
	if afterDirect.Totals.DirectBytes-usage.Totals.DirectBytes < int64(len(payload)) ||
		tunnels.Load() != 1 || directQuota.IncompleteCoverage {
		t.Fatalf("sampled DIRECT payload was not accounted for separately: totals=%+v quota=%+v tunnels=%d",
			afterDirect.Totals, directQuota, tunnels.Load())
	}
	us1Must(t, directBody.Close())
	us1Must(t, pinBody.Close())
	v2MihomoQuiesced(t, controller)

	// A fresh DIRECT connection can add core bytes before it has a checkpoint.
	// Those bytes are unattributed and must mark coverage without charging primary.
	v2MihomoPost(t, directClient, origin.URL, payload)
	afterBurst := v2MihomoAwaitUsage(t, f, v2MihomoCounts(v2MihomoQuiesced(t, controller)))
	burstQuota := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, burstQuota, old.RegistrationID, 300, pinned.RawLocalDeltaBytes)
	if afterBurst.Totals.UnattributedBytes <= afterDirect.Totals.UnattributedBytes ||
		tunnels.Load() != 1 || !burstQuota.IncompleteCoverage {
		t.Fatalf("unattributed DIRECT bytes did not disclose incomplete coverage: totals=%+v quota=%+v tunnels=%d",
			afterBurst.Totals, burstQuota, tunnels.Load())
	}

	// A managed route requires a declared source, so temporarily point the
	// desired pin at the existing shared subscription without applying it.
	f.cliJSON(0, "route", "update", pin.Name, "--sub", "shared", "--node", "shared::local")
	f.cliJSON(0, "sub", "remove", "primary")
	replacement := us2V2Sub(t, f.cliJSON(0, "sub", "add", "primary", "--url-file", urlFile))
	if replacement.RegistrationID == old.RegistrationID || replacement.LastValidSHA256 != old.LastValidSHA256 {
		t.Fatalf("same-content re-add failed to mint a new registration: old=%+v new=%+v", old, replacement)
	}
	f.cliJSON(0, "route", "update", pin.Name, "--sub", "primary", "--node", "primary::local")
	us2V2AssertQuota(t, us2V2Show(t, f, "primary"), replacement.RegistrationID, 300, 0)

	rebound := us2V2ApplyWithPendingTraffic(t, f, pinClient, origin.URL, payload, initial, replacement.RegistrationID)
	reboundState := us2V2State(t, f)
	if rebound.Action != "applied" || rebound.SnapshotID != first.SnapshotID ||
		reboundState.ActiveSnapshotID != first.SnapshotID || reboundState.ActiveProvenanceID == initial.ActiveProvenanceID ||
		f.record().ProcessIdentity != process.ProcessIdentity {
		t.Fatalf("same-content apply did not settle a metadata-only rebind: apply=%+v state=%+v", rebound, reboundState)
	}
	us2V2Provenance(t, f, reboundState, replacement)
	oldPath := filepath.Join(store.ProvenanceDir, initial.ActiveProvenanceID+".json")
	preserved, err := f.state.ReadFile(oldPath)
	us1Must(t, err)
	if !bytes.Equal(preserved, oldProvenance) {
		t.Fatal("same-content apply overwrote the previous provenance file")
	}

	rebindUsage := v2MihomoAwaitUsage(t, f, v2MihomoCounts(v2MihomoQuiesced(t, controller)))
	rebindQuota := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, rebindQuota, replacement.RegistrationID, 300, 0)
	if rebindUsage.Totals.UnattributedBytes-afterBurst.Totals.UnattributedBytes < int64(len(payload)) ||
		!rebindQuota.IncompleteCoverage || tunnels.Load() != 2 {
		t.Fatalf("traffic while provenance import was paused was not disclosed as unattributed: totals=%+v quota=%+v",
			rebindUsage.Totals, rebindQuota)
	}

	newBody := us2V2OpenStream(t, f, pinClient, origin.URL+"/pin", pin.Name, "proxied", replacement.RegistrationID)
	beforeNew := v2MihomoCounts(v2MihomoConnections(t, controller))
	v2MihomoAwaitUsage(t, f, beforeNew)
	newStart := us2V2Show(t, f, "primary")
	sendChunk(newBody, pinChunks)
	afterNew := v2MihomoCounts(v2MihomoConnections(t, controller))
	v2MihomoAwaitUsage(t, f, afterNew)
	newQuota := us2V2Show(t, f, "primary")
	us2V2AssertQuota(t, newQuota, replacement.RegistrationID, 300, newStart.RawLocalDeltaBytes+afterNew.minus(beforeNew).total())
	if newQuota.RawLocalDownloadBytes-newStart.RawLocalDownloadBytes < int64(len(payload)) {
		t.Fatalf("rebound pinned stream did not accrue to the replacement registration: %s", us2V2JSON(newQuota))
	}
	us1Must(t, newBody.Close())
	v2MihomoQuiesced(t, controller)

	held, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer held.Close()
	f.cliJSON(0, "route", "add", "occupied", "--type", "pinned", "--bind", "127.0.0.1",
		"--port", strconv.Itoa(held.Addr().(*net.TCPAddr).Port), "--sub", "primary", "--node", "primary::local")
	failed := f.cliJSON(7, "apply")
	if failed.Error == nil || failed.Error.Code != "apply_rolled_back" {
		t.Fatalf("occupied candidate listener did not trigger LKG rollback: %+v", failed)
	}
	receipt, err := store.ReadApplyLastRecord(f.state)
	us1Must(t, err)
	restored := us2V2State(t, f)
	if receipt == nil || receipt.Outcome != "rolled_back" || receipt.Starts != 0 || receipt.Reloads != 2 ||
		receipt.TxID != restored.CommittedTxID || receipt.SnapshotID != first.SnapshotID || restored.CoreHealth != "healthy" ||
		restored.ActiveSnapshotID != first.SnapshotID || restored.LKGSnapshotID != first.SnapshotID ||
		restored.ActiveProvenanceID != reboundState.LKGProvenanceID || restored.LKGProvenanceID != reboundState.LKGProvenanceID {
		t.Fatalf("failed apply did not restore the exact rebound LKG: receipt=%+v state=%+v", receipt, restored)
	}
	f.cliJSON(0, "route", "remove", "occupied")
	v2MihomoAwaitPublished(t, f, "rollback provenance and retired quota totals", func(r *meter.OfflineReader) bool {
		var provenance string
		err := r.DB().QueryRow("SELECT provenance_id FROM publication_provenance WHERE tx_id = ?", receipt.TxID).Scan(&provenance)
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		us1Must(t, err)
		var retired bool
		var local int64
		us1Must(t, r.DB().QueryRow(`SELECT c.retired, a.local_proxied_upload + a.local_proxied_download
			FROM quota_accumulators AS a JOIN quota_ingest_cursors AS c USING (registration_id)
			WHERE a.registration_id = ?`, old.RegistrationID).Scan(&retired, &local))
		if provenance != reboundState.LKGProvenanceID || !retired || local != pinned.RawLocalDeltaBytes {
			t.Fatalf("rollback publication or retired registration changed: provenance=%q retired=%t old delta=%d",
				provenance, retired, local)
		}
		return true
	})
	us2V2AssertQuota(t, us2V2Show(t, f, "primary"), replacement.RegistrationID, 300, newQuota.RawLocalDeltaBytes)
	liveAt := time.Now()
	finalLive := us2V2Quota(t, f, "list")
	daemon.stop(t, f)
	us2V2AssertOffline(t, f, finalLive, liveAt)
	t.Logf("offline provider history 100 -> 10 -> 120; pinned delta=%d bytes; rebound delta=%d bytes; snapshot=%s provenance=%s -> %s",
		pinned.RawLocalDeltaBytes, newQuota.RawLocalDeltaBytes, first.SnapshotID, initial.ActiveProvenanceID, restored.ActiveProvenanceID)
}

func us2V2Sub(t *testing.T, reply us1RPC) sub.Summary {
	t.Helper()
	var result struct {
		Subscription sub.Summary `json:"subscription"`
	}
	us1Must(t, json.Unmarshal(reply.Data, &result))
	us1Must(t, sub.ValidateRegistrationID(result.Subscription.RegistrationID))
	return result.Subscription
}

func us2V2Quota(t *testing.T, f *us1Fixture, args ...string) meter.QuotaResponse {
	t.Helper()
	var quota meter.QuotaResponse
	us1Must(t, json.Unmarshal(f.cliJSON(0, append([]string{"quota"}, args...)...).Data, &quota))
	if !slices.Contains(args, "--offline") && (quota.Source != "live_daemon" || quota.DaemonState != "running") {
		t.Fatalf("quota %v did not read the active daemon: %+v", args, quota)
	}
	return quota
}

func us2V2Find(t *testing.T, report meter.QuotaResponse, name string) meter.QuotaSubscription {
	t.Helper()
	for _, q := range report.Subscriptions {
		if q.Name == name {
			return q
		}
	}
	t.Fatalf("quota missing subscription %q: %+v", name, report.Subscriptions)
	return meter.QuotaSubscription{}
}

func us2V2Show(t *testing.T, f *us1Fixture, name string) meter.QuotaSubscription {
	t.Helper()
	report := us2V2Quota(t, f, "show", name)
	if len(report.Subscriptions) != 1 {
		t.Fatalf("quota show %q returned %d subscriptions", name, len(report.Subscriptions))
	}
	return us2V2Find(t, report, name)
}

func us2V2AssertQuota(t *testing.T, q meter.QuotaSubscription, registration string, provider, raw int64) {
	t.Helper()
	if q.RegistrationID != registration || !q.HasProviderSnapshot || q.UserinfoError != "" || q.SnapshotStale ||
		q.ProviderUsedBytes == nil || *q.ProviderUsedBytes != provider ||
		q.ProviderTotalBytes == nil || *q.ProviderTotalBytes != us2V2ProviderTotal ||
		q.RawLocalDeltaBytes != raw || q.RawLocalUploadBytes+q.RawLocalDownloadBytes != raw ||
		q.EstimatedUsedBytes == nil || *q.EstimatedUsedBytes != uint64(provider+raw) {
		t.Fatalf("quota mismatch for %q registration %s: %s; want provider=%d raw=%d estimate=%d",
			q.Name, registration, us2V2JSON(q), provider, raw, provider+raw)
	}
}

func us2V2JSON(value any) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

func us2V2AssertStartupHistory(t *testing.T, f *us1Fixture, registration string) {
	t.Helper()
	reader := v2MihomoOpenPublished(t, f)
	defer reader.Close()
	var cursor int
	var retired, refresh bool
	us1Must(t, reader.DB().QueryRow(`SELECT last_ingested_seq, retired, scheduled_refresh_enabled
		FROM quota_ingest_cursors CROSS JOIN monitoring_config_snapshot WHERE registration_id = ?`,
		registration).Scan(&cursor, &retired, &refresh))
	if cursor != 3 || retired || refresh {
		t.Fatalf("startup cursor=%d retired=%t refresh=%t, want 3/false/false", cursor, retired, refresh)
	}
	type snapshot struct {
		seq, used, cycle int64
		reset            bool
	}
	rows, err := reader.DB().Query(`SELECT attempt_seq, provider_upload + provider_download, billing_cycle_id, inferred_cycle_reset
		FROM quota_snapshots WHERE registration_id = ? ORDER BY snapshot_row_id`, registration)
	us1Must(t, err)
	defer rows.Close()
	var got []snapshot
	for rows.Next() {
		var item snapshot
		us1Must(t, rows.Scan(&item.seq, &item.used, &item.cycle, &item.reset))
		got = append(got, item)
	}
	us1Must(t, rows.Err())
	want := []snapshot{{1, 100, 1, false}, {2, 10, 2, true}, {3, 120, 2, false}}
	if !slices.Equal(got, want) {
		t.Fatalf("startup quota journal order: got %+v want %+v", got, want)
	}
}

func us2V2Origin(t *testing.T, pin, direct <-chan string, payload string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var chunks <-chan string
		switch r.URL.Path {
		case "/pin":
			chunks = pin
		case "/direct":
			chunks = direct
		case "/burst":
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != payload {
				http.Error(w, "bad request payload", http.StatusBadRequest)
				return
			}
			io.WriteString(w, payload)
			return
		default:
			http.NotFound(w, r)
			return
		}
		flusher := w.(http.Flusher)
		io.WriteString(w, "!")
		flusher.Flush()
		select {
		case chunk := <-chunks:
			io.WriteString(w, chunk)
			flusher.Flush()
			<-r.Context().Done()
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func us2V2OpenStream(t *testing.T, f *us1Fixture, client *http.Client, target, routeName, class, registration string) io.ReadCloser {
	t.Helper()
	resp, err := client.Get(target)
	us1Must(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	marker := make([]byte, 1)
	_, err = io.ReadFull(resp.Body, marker)
	us1Must(t, err)
	if resp.StatusCode != http.StatusOK || string(marker) != "!" {
		t.Fatalf("%s stream returned %s and marker %q", routeName, resp.Status, marker)
	}
	v2MihomoAwaitPublished(t, f, routeName+" connection checkpoint", func(r *meter.OfflineReader) bool {
		var matches int
		us1Must(t, r.DB().QueryRow(`SELECT COUNT(*) FROM conn_checkpoints
			WHERE route_name = ? AND traffic_class = ? AND registration_id = ?`, routeName, class, registration).Scan(&matches))
		return matches == 1
	})
	return resp.Body
}

func us2V2Chunk(t *testing.T, body io.Reader, chunks chan<- string, payload string) {
	t.Helper()
	select {
	case chunks <- payload:
	case <-time.After(3 * time.Second):
		t.Fatal("origin did not accept payload for the open stream")
	}
	got := make([]byte, len(payload))
	_, err := io.ReadFull(body, got)
	us1Must(t, err)
	if string(got) != payload {
		t.Fatalf("stream returned a different %d-byte payload", len(got))
	}
}

func us2V2State(t *testing.T, f *us1Fixture) store.RuntimeState {
	t.Helper()
	state, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(t, err)
	return state
}

func us2V2Provenance(t *testing.T, f *us1Fixture, state store.RuntimeState, source sub.Summary) []byte {
	t.Helper()
	id := state.ActiveProvenanceID
	if !store.IsSHA256(id) || state.LKGProvenanceID != id || state.ActiveSnapshotID != state.LKGSnapshotID {
		t.Fatalf("active/LKG bindings differ: %+v", state)
	}
	raw, err := f.state.ReadFile(filepath.Join(store.ProvenanceDir, id+".json"))
	us1Must(t, err)
	var prov store.PublicationProvenance
	us1Must(t, json.Unmarshal(raw, &prov))
	if store.SHA256Hex(raw) != id || prov.SnapshotID != state.ActiveSnapshotID ||
		!slices.ContainsFunc(prov.Subscriptions, func(entry store.ProvenanceSubscription) bool {
			return entry.Name == "primary" && entry.RegistrationID == source.RegistrationID && entry.PayloadSHA256 == source.LastValidSHA256
		}) {
		t.Fatalf("provenance %q is not bound to the expected registration %q and snapshot %q: %s",
			id, source.RegistrationID, state.ActiveSnapshotID, raw)
	}
	return raw
}

func us2V2ApplyWithPendingTraffic(t *testing.T, f *us1Fixture, client *http.Client, target, payload string, previous store.RuntimeState, registration string) applyResult {
	t.Helper()
	// Keep SQLite's writer lock until a public apply has written its new
	// publication handoff and a short request has already crossed Mihomo.
	dbURI := url.URL{Scheme: "file", Path: filepath.Join(f.paths.StateDir, meter.TelemetryDBFile), RawQuery: "mode=rw&_pragma=busy_timeout(2000)"}
	db, err := sql.Open("sqlite", dbURI.String())
	us1Must(t, err)
	defer db.Close()
	conn, err := db.Conn(t.Context())
	us1Must(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	us1Must(t, err)
	type cliResult struct {
		out  []byte
		exit int
	}
	var reply cliResult
	done := make(chan struct{})
	go func() {
		reply.out, reply.exit = f.command("apply")
		close(done)
	}()
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		<-done
	}()
	deadline := time.Now().Add(4 * time.Second)
	for {
		state := us2V2State(t, f)
		event, err := store.ReadPendingPubEvent(f.state, "pub-"+state.CommittedTxID+".json")
		pending := err == nil && state.ActiveProvenanceID != previous.ActiveProvenanceID &&
			event.ProvenanceID == state.ActiveProvenanceID && event.SnapshotID == previous.ActiveSnapshotID
		if pending {
			break
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("read pending rebind handoff: %v", err)
		}
		select {
		case <-done:
			t.Fatalf("apply returned early with exit %d before the new provenance handoff for %s: %s", reply.exit, registration, reply.out)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for the pending same-snapshot publication for %s: %+v", registration, state)
		}
		time.Sleep(20 * time.Millisecond)
	}
	v2MihomoPost(t, client, target, payload)
	_, err = conn.ExecContext(t.Context(), "ROLLBACK")
	us1Must(t, err)
	<-done
	if reply.exit != 0 {
		t.Fatalf("same-content apply exit %d: %s", reply.exit, reply.out)
	}
	var envelope us1RPC
	var result applyResult
	us1Must(t, json.Unmarshal(reply.out, &envelope))
	us1Must(t, json.Unmarshal(envelope.Data, &result))
	if result.Starts != 0 || result.Reloads != 0 {
		t.Fatalf("metadata-only apply dispatched Mihomo operations: %s", envelope.Data)
	}
	return result
}

func us2V2AssertOffline(t *testing.T, f *us1Fixture, live meter.QuotaResponse, liveAt time.Time) {
	t.Helper()
	reader := v2MihomoOpenPublished(t, f)
	seq := uint64(reader.Meta().CommitSeq)
	us1Must(t, reader.Close())
	us1Must(t, os.Chmod(f.paths.StateDir, 0500))
	defer func() { us1Must(t, os.Chmod(f.paths.StateDir, 0700)) }()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	us1Must(t, err)
	defer unix.Close(fd)
	const writes = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	us1Must(t, filepath.WalkDir(f.home, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_, err = unix.InotifyAddWatch(fd, path, writes)
		}
		return err
	}))

	offline := us2V2Quota(t, f, "--offline")
	if offline.Source != "offline_snapshot" || offline.DaemonState != "unknown" || offline.CommitSeq == nil ||
		*offline.CommitSeq != seq || live.CommitSeq == nil || seq < *live.CommitSeq ||
		offline.HasObservations != live.HasObservations || len(offline.Subscriptions) != len(live.Subscriptions) {
		t.Fatalf("offline quota metadata or row count differs: live=%s offline=%s published seq=%d",
			us2V2JSON(live), us2V2JSON(offline), seq)
	}
	elapsed := int64(time.Since(liveAt)/time.Second) + 1
	for i, row := range offline.Subscriptions {
		want := live.Subscriptions[i]
		if row.SnapshotAgeSeconds == nil || want.SnapshotAgeSeconds == nil || row.ExpireInSeconds == nil || want.ExpireInSeconds == nil ||
			*row.SnapshotAgeSeconds < *want.SnapshotAgeSeconds || *row.SnapshotAgeSeconds-*want.SnapshotAgeSeconds > elapsed ||
			*row.ExpireInSeconds > *want.ExpireInSeconds || *want.ExpireInSeconds-*row.ExpireInSeconds > elapsed {
			t.Fatalf("offline time-dependent fields drifted after %ds: live=%s offline=%s", elapsed, us2V2JSON(want), us2V2JSON(row))
		}
		row.SnapshotAgeSeconds, row.ExpireInSeconds = want.SnapshotAgeSeconds, want.ExpireInSeconds
		if !reflect.DeepEqual(row, want) {
			t.Fatalf("offline quota projection differs: live=%s offline=%s", us2V2JSON(want), us2V2JSON(row))
		}
	}
	var events [4096]byte
	n, err := unix.Read(fd, events[:])
	if !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("offline quota mutated the filesystem: read %d bytes, err=%v, events=%x", n, err, events[:max(n, 0)])
	}
}
