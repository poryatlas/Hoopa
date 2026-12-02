package daemon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"golang.org/x/sys/unix"
)

type us3V2Fixture struct {
	*us1Fixture
	server    *httptest.Server
	requests  atomic.Int64
	forbidden atomic.Bool
	nodePort  atomic.Int32
	origin    *httptest.Server
	nodeHits  *atomic.Int64
	chunks    chan string
	streams   atomic.Int64
	probes    [2]atomic.Int64
	pin       route.Route
	desired   route.Route
}

func us3V2NewFixture(t *testing.T, legacy bool) *us3V2Fixture {
	t.Helper()
	f := &us3V2Fixture{us1Fixture: us1NewFixture(t), chunks: make(chan string, 1)}
	us1Must(t, f.input.RemoveFile("subscriptions/fixture.yaml"))
	f.origin = httptest.NewServer(http.HandlerFunc(f.serveOrigin))
	t.Cleanup(f.origin.Close)
	t.Cleanup(func() { close(f.chunks) })
	node, nodeHits := v2MihomoTunnel(t, f.origin.Listener.Addr().String())
	f.nodeHits = nodeHits
	f.nodePort.Store(int32(node.Listener.Addr().(*net.TCPAddr).Port))
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if f.forbidden.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1073741824")
		_, _ = w.Write(f.subscriptionYAML())
	}))
	t.Cleanup(f.server.Close)

	ports := us1Ports(t, 4)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	f.cfg.Probe.URL = f.server.URL + "/probe"
	if !legacy {
		sampleMS, publishSec := 100, 1
		f.cfg.Metering = &store.MeteringConfig{SampleIntervalMS: &sampleMS, PublishIntervalSec: &publishSec}
	}
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.pin = us1Route("pin-us", route.Pinned, "127.0.0.1", ports[2], "primary::local")
	f.pin.Subscriptions = []string{"primary"}
	f.desired = f.pin
	f.desired.Name, f.desired.ListenPort = "desired-only", ports[3]
	f.routes(f.pin)

	if legacy {
		// v0.1 stored the declaration and last valid payload without a
		// registration ID, head sequence, or observation journal.
		us1WriteYAML(t, f.input, "subscriptions/primary.yaml", sub.SubscriptionSource{
			SchemaVersion: "v1", Name: "primary", SourceType: "url_file",
			SourcePath: f.urlFile(), Fetch: store.FetchConfig{Mode: "direct"},
		})
		raw := f.subscriptionYAML()
		digest := store.SHA256Hex(raw)
		now := time.Now().UTC()
		us1Must(t, f.cache.WriteFileAtomic("subscriptions/primary."+digest+".raw.yaml", raw, store.PrivateFileMode))
		us1Must(t, f.cache.WriteJSONAtomic("subscriptions/primary.meta.json", sub.SubscriptionCacheMeta{
			Name: "primary", HasValidCache: true, LastValidAt: &now, LastValidSHA256: digest,
			NodeCount: 1, LastAttemptAt: &now, LastStatus: "ok",
		}))
	} else {
		f.cliJSON(0, "sub", "add", "primary", "--url-file", f.urlFile(), "--direct")
	}
	return f
}

func (f *us3V2Fixture) serveOrigin(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/stream":
		f.streams.Add(1)
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "first\n")
		flusher.Flush()
		for {
			select {
			case chunk, ok := <-f.chunks:
				if !ok {
					return
				}
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		}
	case "/probe-one", "/probe-two":
		index := 0
		if r.URL.Path == "/probe-two" {
			index = 1
		}
		f.probes[index].Add(1)
		// Give real controller delay measurements a nonzero duration.
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	default:
		_, _ = fmt.Fprintln(w, "cached-node")
	}
}

func (f *us3V2Fixture) stream() (*http.Response, *bufio.Reader) {
	f.t.Helper()
	client := us1Through(us1RouteURL(f.pin))
	client.Timeout = 30 * time.Second
	resp, err := client.Get(f.origin.URL + "/stream")
	us1Must(f.t, err)
	f.t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("stream returned HTTP %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	us1Line(f.t, reader, "first\n")
	return resp, reader
}

func (f *us3V2Fixture) subscriptionYAML() []byte {
	return fmt.Appendf(nil, "proxies: [{name: local, type: http, server: 127.0.0.1, port: %d}]\n", f.nodePort.Load())
}

func (f *us3V2Fixture) urlFile() string {
	f.t.Helper()
	path := filepath.Join(f.home, "subscription-url")
	us1Must(f.t, os.WriteFile(path, []byte(f.server.URL+"/subscription\n"), 0600))
	return path
}

func (f *us3V2Fixture) startApplied() *v2MihomoDaemon {
	f.t.Helper()
	daemon := v2MihomoStartDaemon(f.t, f.us1Fixture)
	f.apply(1, 0)
	return daemon
}

func (f *us3V2Fixture) health() meter.HealthResponse {
	f.t.Helper()
	var reply meter.HealthResponse
	us1Must(f.t, json.Unmarshal(f.api(http.MethodGet, "/v1/health", nil, http.StatusOK).Data, &reply))
	return reply
}

func us3V2Primary(t *testing.T, status meter.HealthResponse) meter.HealthSubscription {
	t.Helper()
	for _, item := range status.Subscriptions {
		if item.Name == "primary" {
			return item
		}
	}
	t.Fatalf("health missing primary subscription: %+v", status.Subscriptions)
	return meter.HealthSubscription{}
}

func us3V2DecodeCheck(t *testing.T, rpc us1RPC) healthCheckResponse {
	t.Helper()
	var reply healthCheckResponse
	if rpc.Error != nil {
		t.Fatalf("unexpected health check error: %+v", rpc.Error)
	}
	us1Must(t, json.Unmarshal(rpc.Data, &reply))
	return reply
}

func us3V2Refreshed(t *testing.T, reply healthCheckResponse, name, status, code string) healthRefreshResult {
	t.Helper()
	for _, item := range reply.Refreshed {
		if item.Subscription == name && item.Status == status && item.ErrorCode == code {
			return item
		}
	}
	t.Fatalf("no refresh result for %q with status %q and code %q: %+v", name, status, code, reply.Refreshed)
	return healthRefreshResult{}
}

func TestV2US3HealthAndOutageMihomoRefreshLegacyDefault(t *testing.T) {
	f := us3V2NewFixture(t, true)
	daemon := f.startApplied()
	controller := v2MihomoController(t, f.us1Fixture, f.record())
	payload := strings.Repeat("legacy metering ", 2048) + "\n"
	// Keep the HTTP response open while the default one-second collector
	// samples the pinned connection.
	stream, reader := f.stream()
	f.chunks <- payload
	us1Line(t, reader, payload)
	start := time.Now().UTC()
	interval := time.Duration(f.cfg.EffectiveMetering().PublishIntervalSec) * time.Second
	v2MihomoAwaitPublished(t, f.us1Fixture, "legacy home to publish after a full health cadence", func(r *meter.OfflineReader) bool {
		stamp := r.Meta().PublishedAt
		if stamp == nil {
			return false
		}
		at, err := meter.ParseTimestamp(*stamp)
		us1Must(t, err)
		return !at.Before(start.Add(interval))
	})
	counts := v2MihomoCounts(v2MihomoConnections(t, controller))
	report := v2MihomoAwaitUsage(t, f.us1Fixture, counts)
	us1Must(t, stream.Body.Close())
	status := f.health()
	primary := us3V2Primary(t, status)
	if !status.Monitoring.MeteringEnabled || status.Monitoring.ScheduledRefreshEnabled || status.Monitoring.OutageDetectionEnabled ||
		status.LastOutageRound != nil || primary.RefreshHealth.Status != "ok" || report.Totals.DownloadBytes < int64(len(payload)) {
		t.Fatalf("legacy health or local metering is incorrect: health=%+v primary=%+v totals=%+v", status, primary, report.Totals)
	}
	daemon.stop(t, f.us1Fixture)
	if requests, tunnels := f.requests.Load(), f.nodeHits.Load(); requests != 0 || tunnels != 1 {
		t.Fatalf("legacy home made %d subscription or probe requests and opened %d tunnels, want only the explicit forwarding stream", requests, tunnels)
	}
}

func TestV2US3HealthAndOutageMihomoRefreshExplicitFetch(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	// In CGI mode ProxyFromEnvironment rejects HTTP_PROXY even for loopback.
	// A regression to the ambient transport therefore fails this local test.
	t.Setenv("REQUEST_METHOD", "GET")
	f := us3V2NewFixture(t, false)
	daemon := f.startApplied()
	before, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(t, err)
	identity := f.record().ProcessIdentity
	receipt, err := f.state.ReadFile(store.ApplyLastFile)
	us1Must(t, err)

	newNode, newNodeHits := v2MihomoTunnel(t, f.origin.Listener.Addr().String())
	f.nodePort.Store(int32(newNode.Listener.Addr().(*net.TCPAddr).Port))
	enabled := true
	f.cfg.Health = &store.HealthConfig{Refresh: &store.HealthRefreshConfig{Enabled: &enabled}}
	count := f.requests.Load()
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	v2MihomoEventually(t, "opt-in scheduled refresh of updated subscription YAML", func() bool {
		meta := us3V2CacheMeta(t, f)
		return meta.LastValidSHA256 == store.SHA256Hex(f.subscriptionYAML())
	})
	if got := f.requests.Load() - count; got != 1 {
		t.Fatalf("scheduled refresh made %d HTTP requests, want 1", got)
	}

	enabled = false
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	count = f.requests.Load()
	time.Sleep(2100 * time.Millisecond) // Two scheduler polls with refresh disabled.
	if status := f.health(); status.Monitoring.ScheduledRefreshEnabled || f.requests.Load() != count {
		t.Fatalf("disabled scheduled refresh continued: enabled=%v requests=%d", status.Monitoring.ScheduledRefreshEnabled, f.requests.Load()-count)
	}
	for _, selection := range [][]string{{"--sub", "primary"}, {"--all"}} {
		reply := us3V2DecodeCheck(t, f.cliJSON(0, append([]string{"health", "check"}, selection...)...))
		if reply.PartialFailure || reply.OfflineSnapshotStale || len(reply.Refreshed) != 1 {
			t.Fatalf("explicit direct refresh %v: %+v", selection, reply)
		}
		us3V2Refreshed(t, reply, "primary", "ok", "")
	}
	if got := f.requests.Load() - count; got != 2 {
		t.Fatalf("manual direct refreshes made %d HTTP requests, want 2", got)
	}
	// Disable must be observed by the worker and reset cadence. Re-enabling
	// now must refresh immediately even though the regular interval has not elapsed.
	count = f.requests.Load()
	attempt := us3V2CacheMeta(t, f).LastAttemptAt
	enabled = true
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	v2MihomoEventually(t, "scheduled refresh after re-enabling", func() bool {
		meta := us3V2CacheMeta(t, f)
		return meta.LastStatus == "ok" && meta.LastAttemptAt != nil && meta.LastAttemptAt.After(*attempt)
	})
	if got := f.requests.Load() - count; got != 1 {
		t.Fatalf("re-enabled scheduled refresh made %d HTTP requests, want 1", got)
	}

	after, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(t, err)
	afterReceipt, err := f.state.ReadFile(store.ApplyLastFile)
	us1Must(t, err)
	if after.ActiveSnapshotID != before.ActiveSnapshotID || after.ActiveProvenanceID != before.ActiveProvenanceID ||
		after.Generation != before.Generation || f.record().ProcessIdentity != identity || !bytes.Equal(afterReceipt, receipt) {
		t.Fatalf("refresh altered apply state: snapshots %s -> %s, generations %d -> %d, receipts %s -> %s",
			before.ActiveSnapshotID, after.ActiveSnapshotID, before.Generation, after.Generation, receipt, afterReceipt)
	}
	nodeHits := f.nodeHits.Load()
	us1Get(t, us1RouteURL(f.pin), f.origin.URL+"/forward", "cached-node")
	if f.nodeHits.Load() != nodeHits+1 || newNodeHits.Load() != 0 {
		t.Fatal("refresh replaced the node used by the active snapshot")
	}
	daemon.stop(t, f.us1Fixture)
}

func us3V2CacheMeta(t *testing.T, f *us3V2Fixture) sub.SubscriptionCacheMeta {
	t.Helper()
	var meta sub.SubscriptionCacheMeta
	us1Must(t, f.cache.ReadJSON("subscriptions/primary.meta.json", &meta))
	return meta
}

func TestV2US3HealthAndOutageMihomoRefreshUnavailableRoute(t *testing.T) {
	f := us3V2NewFixture(t, false)
	daemon := f.startApplied()
	f.routes(f.pin, f.desired)
	f.cliJSON(0, "sub", "add", "secondary", "--url-file", f.urlFile(), "--direct")
	source, err := sub.LoadSource(f.input, "secondary")
	us1Must(t, err)
	source.Fetch = store.FetchConfig{Mode: "route", Route: f.desired.Name}
	us1WriteYAML(t, f.input, "subscriptions/secondary.yaml", source)

	count := f.requests.Load()
	for _, rpc := range []us1RPC{
		f.api(http.MethodPost, "/v1/health/check", healthCheckRequest{Subscription: "secondary"}, http.StatusConflict),
		f.cliJSON(6, "health", "check", "--sub", "secondary"),
	} {
		if rpc.Error == nil || rpc.Error.Code != "route_unavailable" || rpc.Error.ExitCode != 6 {
			t.Fatalf("single-sub check: got %+v, want route_unavailable with exit 6", rpc.Error)
		}
	}
	if f.requests.Load() != count {
		t.Fatal("single-sub route failures fell back to direct fetch")
	}
	for _, rpc := range []us1RPC{
		f.api(http.MethodPost, "/v1/health/check", healthCheckRequest{All: true}, http.StatusOK),
		f.cliJSON(1, "health", "check", "--all"),
	} {
		reply := us3V2DecodeCheck(t, rpc)
		if !reply.PartialFailure || len(reply.Refreshed) != 2 {
			t.Fatalf("bulk check did not report the partial failure: %+v", reply)
		}
		us3V2Refreshed(t, reply, "primary", "ok", "")
		us3V2Refreshed(t, reply, "secondary", "refresh_failed", "route_unavailable")
	}
	if got := f.requests.Load() - count; got != 2 {
		t.Fatalf("two bulk checks made %d requests, want only the two primary fetches", got)
	}
	daemon.stop(t, f.us1Fixture)
}

func TestV2US3HealthAndOutageMihomoRefreshForbiddenURLUnprobed(t *testing.T) {
	us3V2CheckForbiddenURL(t, false)
}

func TestV2US3HealthAndOutageMihomoRefreshForbiddenURLPriorProbed(t *testing.T) {
	us3V2CheckForbiddenURL(t, true)
}

func us3V2CheckForbiddenURL(t *testing.T, priorProbe bool) {
	t.Helper()
	f := us3V2NewFixture(t, false)
	var secondDirectHits atomic.Int64
	if priorProbe {
		second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			secondDirectHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(second.Close)
		allowLoopback := true
		f.cfg.Probe.Concurrency = 1
		f.cfg.Health = &store.HealthConfig{Outage: &store.HealthOutageConfig{
			AllowLoopbackTargets: &allowLoopback, Targets: []string{f.origin.URL + "/probe-one", second.URL + "/probe-two"},
		}}
		us1Must(t, store.WriteConfig(f.input, f.cfg))
	}
	daemon := f.startApplied()
	wantNodeState := "unknown"
	if priorProbe {
		count := f.nodeHits.Load()
		probe := us3V2DecodeCheck(t, f.cliJSON(0, "health", "check", "--outage"))
		round := probe.OutageRound
		if round == nil || round.ExecutionStatus != "completed" || round.Outcome != "completed" ||
			round.DirectCheckOutcome != "ok" || round.CompletedAt == nil || f.nodeHits.Load()-count < 2 {
			t.Fatalf("no qualifying candidate probe round: round=%+v cached-node requests=%d", round, f.nodeHits.Load()-count)
		}
		if first, second, direct := f.probes[0].Load(), f.probes[1].Load(), secondDirectHits.Load(); first < 2 || second < 1 || direct < 1 {
			t.Fatalf("qualifying round did not reach both targets directly and over the node: probe-one=%d probe-two=%d second direct=%d", first, second, direct)
		}
		wantNodeState = "healthy"
	}

	controller := v2MihomoController(t, f.us1Fixture, f.record())
	v2MihomoQuiesced(t, controller)
	stream, reader := f.stream()
	defer stream.Body.Close()
	connections := v2MihomoConnections(t, controller).Connections
	if len(connections) != 1 || !slices.Contains(connections[0].Chains, "primary::local") {
		t.Fatalf("expected one live connection via the cached node: %+v", connections)
	}
	connectionID := connections[0].ID
	v2MihomoAwaitPublished(t, f.us1Fixture, "active pinned stream checkpoint", func(r *meter.OfflineReader) bool {
		var n int
		us1Must(t, r.DB().QueryRow("SELECT COUNT(*) FROM conn_checkpoints WHERE route_name = 'pin-us' AND traffic_class = 'proxied'").Scan(&n))
		return n == 1
	})

	before := us3V2Primary(t, f.health())
	if before.RefreshHealth.Status != "ok" || before.NodeAvailability.State != wantNodeState ||
		(before.NodeAvailability.LastProbeAt != nil) != priorProbe {
		t.Fatalf("incorrect initial health for priorProbe=%v: %+v", priorProbe, before)
	}
	f.forbidden.Store(true)
	count := f.requests.Load()
	reply := us3V2DecodeCheck(t, f.cliJSON(1, "health", "check", "--sub", "primary"))
	failed := us3V2Refreshed(t, reply, "primary", "refresh_failed", "refresh_failed")
	after := us3V2Primary(t, reply.Health)
	if !reply.PartialFailure || f.requests.Load() != count+1 || !strings.Contains(failed.Error, "403") ||
		after.RefreshHealth.Status != "refresh_failed" || !after.RefreshHealth.HasValidCache ||
		after.RefreshHealth.CacheAgeSec == nil || *after.RefreshHealth.CacheAgeSec < 0 {
		t.Fatalf("HTTP 403 did not preserve the valid cache and report refresh failure: result=%+v health=%+v", failed, after)
	}
	if !reflect.DeepEqual(after.NodeAvailability, before.NodeAvailability) ||
		(!priorProbe && after.NodeAvailability.Reason != "no_probe_evidence") {
		t.Fatalf("failed refresh changed node evidence: before=%+v, after=%+v", before.NodeAvailability, after.NodeAvailability)
	}
	if priorProbe && (after.RefreshHealth.LastAttemptAt == nil ||
		!after.NodeAvailability.LastProbeAt.Before(*after.RefreshHealth.LastAttemptAt)) {
		t.Fatalf("healthy evidence did not predate the failed refresh: %+v", after)
	}

	payload := strings.Repeat("still forwarding ", 2048) + "\n"
	f.chunks <- payload
	us1Line(t, reader, payload)
	connections = v2MihomoConnections(t, controller).Connections
	if len(connections) != 1 || connections[0].ID != connectionID || f.streams.Load() != 1 {
		t.Fatalf("existing pinned stream was disconnected or replaced: before=%s, after=%+v", connectionID, connections)
	}

	if !priorProbe {
		remaining := after.PlanQuota.EstimatedRemainingBytes
		if remaining == nil {
			t.Fatal("failed refresh discarded the provider quota baseline")
		}
		v2MihomoEventually(t, "plan quota to incorporate post-403 pinned traffic", func() bool {
			afterBytes := us3V2Primary(t, f.health())
			value := afterBytes.PlanQuota.EstimatedRemainingBytes
			return value != nil && *remaining-*value >= int64(len(payload))
		})
		event := us3V2RefreshFailureEvent(t, f)
		us1Must(t, stream.Body.Close())
		daemon.stop(t, f.us1Fixture)
		daemon = v2MihomoStartDaemon(t, f.us1Fixture)
		if restored := us3V2RefreshFailureEvent(t, f); restored.EventID != event.EventID || restored.EventSeq != event.EventSeq {
			t.Fatalf("refresh failure event changed across daemon restart: before=%+v, after=%+v", event, restored)
		}
		if f.requests.Load() != count+1 {
			t.Fatal("daemon restart fetched the forbidden subscription with scheduled refresh disabled")
		}
	}
	daemon.stop(t, f.us1Fixture)
}

func us3V2RefreshFailureEvent(t *testing.T, f *us3V2Fixture) notify.EventWithDeliveries {
	t.Helper()
	var reply notify.EventListResponse
	rpc := f.api(http.MethodGet, "/v1/events?type=sub_refresh_failed", nil, http.StatusOK)
	us1Must(t, json.Unmarshal(rpc.Data, &reply))
	if len(reply.Events) != 1 || reply.Events[0].Transition != "opened" || reply.Events[0].EventID == "" {
		t.Fatalf("expected a single durable refresh failure event: %+v", reply.Events)
	}
	return reply.Events[0]
}

func TestV2US3HealthAndOutageMihomoRefreshInventoryAndOffline(t *testing.T) {
	f := us3V2NewFixture(t, false)
	daemon := f.startApplied()
	f.routes(f.pin, f.desired)
	us3V2RouteReason(t, f.health(), f.desired.Name, "unpublished")
	f.cliJSON(0, "core", "stop")
	stopped := f.health()
	us3V2RouteReason(t, stopped, f.pin.Name, "core_stopped")
	us3V2RouteReason(t, stopped, f.desired.Name, "unpublished")

	// Obstruct only the final snapshot rename so the test works even when
	// run with privileges that bypass directory write permissions.
	path := filepath.Join(f.paths.StateDir, meter.TelemetryRODBFile)
	obstruction, err := os.MkdirTemp(f.paths.StateDir, "blocked-snapshot-")
	us1Must(t, err)
	us1Must(t, unix.Renameat2(unix.AT_FDCWD, obstruction, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE))
	count := f.requests.Load()
	stale := us3V2DecodeCheck(t, f.cliJSON(0, "health", "check", "--sub", "primary"))
	us3V2Refreshed(t, stale, "primary", "ok", "")
	before, after := us3V2Primary(t, stopped).RefreshHealth, us3V2Primary(t, stale.Health).RefreshHealth
	if !stale.OfflineSnapshotStale || stale.PartialFailure || after.LastValidAt == nil || before.LastValidAt == nil ||
		!after.LastValidAt.After(*before.LastValidAt) || f.requests.Load() != count+1 {
		t.Fatalf("publication failure hid the committed successful refresh: before=%+v after=%+v reply=%+v", before, after, stale)
	}
	us1Must(t, unix.Renameat2(unix.AT_FDCWD, obstruction, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE))
	us1Must(t, os.Remove(obstruction))
	// Health GET wakes the publisher while the last committed snapshot is
	// dirty. Recovery must publish the refresh without a second fetch.
	live := f.health()
	v2MihomoEventually(t, "read-only snapshot to recover from the rename failure", func() bool {
		reader, state, err := meter.OpenOfflineSnapshot(t.Context(), f.paths)
		if errors.Is(err, meter.ErrTelemetrySnapshotUnavailable) || state == meter.OfflineStateEmpty && err == nil {
			return false
		}
		us1Must(t, err)
		defer reader.Close()
		return live.CommitSeq != nil && reader.Meta().CommitSeq >= int64(*live.CommitSeq)
	})
	daemon.stop(t, f.us1Fixture)
	us3V2AssertOfflineReadOnly(t, f, live)
	if f.requests.Load() != count+1 {
		t.Fatal("offline snapshot repair or offline commands fetched the subscription")
	}
}

func us3V2RouteReason(t *testing.T, status meter.HealthResponse, name, reason string) {
	t.Helper()
	for _, item := range status.Routes {
		if item.Name == name && item.NodeAvailability.State == "ineligible" && item.NodeAvailability.Reason == reason {
			return
		}
	}
	t.Fatalf("missing ineligible route %q (%s): %+v", name, reason, status.Routes)
}

func us3V2AssertOfflineReadOnly(t *testing.T, f *us3V2Fixture, live meter.HealthResponse) {
	t.Helper()
	us1Must(t, os.Chmod(f.paths.StateDir, 0500))
	defer func() { us1Must(t, os.Chmod(f.paths.StateDir, 0700)) }()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	us1Must(t, err)
	defer unix.Close(fd)
	const writes = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	us1Must(t, filepath.WalkDir(f.home, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_, err = unix.InotifyAddWatch(fd, path, writes)
		}
		return err
	}))

	var offline meter.HealthResponse
	us1Must(t, json.Unmarshal(f.cliJSON(0, "health", "status", "--offline").Data, &offline))
	rejected := f.cliJSON(2, "health", "check", "--sub", "primary", "--offline")
	if rejected.Error == nil || rejected.Error.ExitCode != 2 {
		t.Fatalf("offline health check did not return a usage error: %+v", rejected)
	}
	var events [4096]byte
	n, err := unix.Read(fd, events[:])
	if !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("offline health commands mutated the home: read %d bytes, err=%v, events=%x", n, err, events[:max(n, 0)])
	}
	if offline.Source != "offline_snapshot" || offline.DaemonState != "unknown" ||
		live.CommitSeq == nil || offline.CommitSeq == nil || *offline.CommitSeq < *live.CommitSeq {
		t.Fatalf("offline health metadata fell behind live: offline=%+v live=%+v", offline, live)
	}
	for _, status := range []*meter.HealthResponse{&live, &offline} {
		for i := range status.Subscriptions {
			// These ages are computed at query time and can cross a second
			// boundary between the live and offline calls.
			item := &status.Subscriptions[i]
			item.RefreshHealth.CacheAgeSec = nil
			item.PlanQuota.SnapshotAgeSeconds = nil
		}
	}
	if !reflect.DeepEqual(offline.Subscriptions, live.Subscriptions) ||
		!reflect.DeepEqual(offline.Routes, live.Routes) || !reflect.DeepEqual(offline.Monitoring, live.Monitoring) {
		t.Fatalf("offline health disagrees with live signals: offline=%+v live=%+v", offline, live)
	}
}
