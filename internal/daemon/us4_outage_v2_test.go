package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

const us4V2CheckPath = "/v1/health/check"

func TestV2US3HealthAndOutageMihomoOutageTargetQualification(t *testing.T) {
	f := us1NewFixture(t)
	upstream := us5Proxy(t, 0, false)
	proxies := us4V2NodeYAML(t, []map[string]any{upstream.node("node-a")})
	var refreshes atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		refreshes.Add(1)
		w.Header().Set("Subscription-Userinfo", "upload=1000; download=0; total=1000")
		_, _ = w.Write(proxies)
	}))
	t.Cleanup(source.Close)
	us1Must(t, f.input.RemoveFile("subscriptions/fixture.yaml"))
	us4V2Register(t, f, "fixture", "url-file", []byte(source.URL))
	routeA := us1Route("a", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0])
	f.routes(routeA)

	first, second := us4V2DirectTargets(t)
	targets := []string{first.url, second.url}
	// The legacy probe URL is a local canary in this v0.1 configuration.
	f.cfg.Probe.URL = first.url
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	legacyConfig, err := f.input.ReadFile(store.ConfigFile)
	us1Must(t, err)
	d := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	db := us4V2Telemetry(t, f)

	// Send explicit proxy traffic, then wait for the default sampler and local
	// quota evaluator to run. The origin URL is served by the mock upstream.
	resp, err := us1Through(us1RouteURL(routeA)).Get(first.url)
	us1Must(t, err)
	us1Must(t, resp.Body.Close())
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("proxied fixture traffic returned %d", resp.StatusCode)
	}
	v2MihomoEventually(t, "local metering and quota event", func() bool {
		usage, err := meter.QueryUsage(t.Context(), db, meter.UsageQueryOptions{})
		us1Must(t, err)
		return usage.Totals.TotalBytes > 0 &&
			us4V2Count(t, db, "SELECT COUNT(*) FROM events WHERE event_type = 'quota_exhausted'") == 1
	})
	currentConfig, err := f.input.ReadFile(store.ConfigFile)
	us1Must(t, err)
	if !bytes.Equal(legacyConfig, currentConfig) {
		t.Fatal("daemon changed the legacy configuration")
	}
	if refreshes.Load() != 1 || first.hits.Load() != 0 || second.hits.Load() != 0 || upstream.hits.Load() != 1 ||
		us4V2Count(t, db, "SELECT COUNT(*) FROM outage_rounds WHERE trigger_kind = 'scheduled'") != 0 {
		t.Fatalf("unsolicited requests with v0.1 config: source=%d direct=%d/%d upstream=%d",
			refreshes.Load()-1, first.hits.Load(), second.hits.Load(), upstream.hits.Load()-1)
	}

	f.cfg.Health = &store.HealthConfig{Outage: &store.HealthOutageConfig{Targets: targets}}
	t.Run("default_loopback_rejection", func(t *testing.T) {
		fixture := *f
		fixture.t = t
		// Save the invalid config directly so the already-running daemon can
		// exercise manual validation even with scheduling disabled.
		us1WriteYAML(t, f.input, store.ConfigFile, f.cfg)
		request := healthCheckRequest{Outage: true}
		for _, reply := range []us1RPC{
			fixture.api(http.MethodPost, us4V2CheckPath, request, http.StatusUnprocessableEntity),
			fixture.cliJSON(3, "health", "check", "--outage"),
		} {
			if info := us5Error(t, reply, "validation_failed"); info.Details["reason"] != store.ReasonLoopbackTargetsNotAllowed {
				t.Fatalf("unexpected loopback rejection: %+v", info)
			}
		}
		if first.hits.Load()+second.hits.Load() != 0 {
			t.Fatal("loopback rejection dispatched direct probes")
		}
	})

	first.status.Store(http.StatusServiceUnavailable)
	second.status.Store(http.StatusServiceUnavailable)
	enabled := true
	f.cfg.Health.Outage.Enabled = &enabled
	f.cfg.Health.Outage.AllowLoopbackTargets = &enabled
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	v2MihomoEventually(t, "initial scheduled network loss diagnostic", func() bool {
		return us4V2Count(t, db, `SELECT COUNT(*) FROM outage_rounds WHERE trigger_kind = 'scheduled'
			AND execution_status = 'completed' AND direct_check_outcome = 'local_network_loss'
			AND outcome = 'local_network_loss'`) == 1
	})
	for _, tc := range []struct {
		name         string
		firstStatus  int32
		secondStatus int32
		outcome      string
		qualifiers   []string
	}{
		{"local_network_loss", 503, 503, "local_network_loss", nil},
		{"single_200", 503, 200, "insufficient_targets", targets[1:]},
		{"single_204", 503, 204, "insufficient_targets", targets[1:]},
		{"redirect", 302, 204, "insufficient_targets", targets[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := *f
			fixture.t = t
			first.status.Store(tc.firstStatus)
			second.status.Store(tc.secondStatus)
			out := fixture.api(http.MethodPost, us4V2CheckPath, healthCheckRequest{Outage: true}, http.StatusOK)
			round := us4V2ManualRound(t, db, out, "completed", tc.outcome, tc.outcome, targets)
			if !slices.Equal(round.QualifyingTargets, tc.qualifiers) || first.redirects.Load()+second.redirects.Load() != 0 {
				t.Fatalf("qualifying targets = %q, want %q; redirect destination hits = %d",
					round.QualifyingTargets, tc.qualifiers, first.redirects.Load()+second.redirects.Load())
			}
			if upstream.hits.Load() != 1 || us4V2OutageEventCount(t, db) != 0 ||
				us4V2Count(t, db, "SELECT COUNT(*) FROM channel_deliveries") != 0 {
				t.Fatal("nonqualifying direct checks dispatched candidate probes or recorded outage events")
			}
		})
	}
	d.stop(t, f)
}

func TestV2US3HealthAndOutageMihomoOutageBackgroundHeadroom(t *testing.T) {
	const waveSize = 32
	f := us1NewFixture(t)
	first, second := us4V2DirectTargets(t)
	targets := []string{first.url, second.url}
	us4V2WriteOutageConfig(t, f, targets, false, 30000)
	f.cfg.Probe.Concurrency = waveSize
	us1Must(t, store.WriteConfig(f.input, f.cfg))

	backgroundHits, interactiveHits := make(chan struct{}, 2*waveSize), make(chan struct{}, waveSize)
	releaseBackground := make(chan struct{})
	defer close(releaseBackground)
	var interactiveRelease atomic.Pointer[chan struct{}]
	proxy := us4V2GatedProxy(t, func(path string) {
		if path == "/interactive" {
			gate := interactiveRelease.Load()
			select {
			case interactiveHits <- struct{}{}:
			case <-t.Context().Done():
				return
			}
			select {
			case <-*gate:
			case <-t.Context().Done():
			}
			return
		}
		select {
		case backgroundHits <- struct{}{}:
		case <-t.Context().Done():
			return
		}
		select {
		case <-releaseBackground:
		case <-t.Context().Done():
		}
	})
	addr := proxy.Listener.Addr().(*net.TCPAddr)
	var nodes []map[string]any
	for i := range waveSize {
		nodes = append(nodes, map[string]any{"name": fmt.Sprintf("node-%02d", i), "type": "http", "server": addr.IP.String(), "port": addr.Port})
	}
	us4V2RegisterNodes(t, f, nodes)
	f.routes(us1Route("a", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0]))
	d := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	id := f.record().CoreIdentity

	enabled := true
	f.cfg.Health.Outage.Enabled = &enabled
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	for range waveSize {
		outageWait(t, backgroundHits)
	}
	us4V2AssertWindow(t, f, id, waveSize, 0)

	delay := func(inFlight, orphaned int) {
		t.Helper()
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		interactiveRelease.Store(&gate)
		type commandResult struct {
			out  []byte
			exit int
		}
		done := make(chan commandResult, 1)
		go func() {
			out, exit := f.command("delay", "a", "--url", first.url+"/interactive", "--timeout", "10000", "--concurrency", "32")
			done <- commandResult{out, exit}
		}()
		for range waveSize {
			outageWait(t, interactiveHits)
		}
		us4V2AssertWindow(t, f, id, inFlight+waveSize, orphaned)
		release()
		command := outageWait(t, done)
		if command.exit != 0 {
			t.Fatalf("hoopa delay exit %d: %s", command.exit, command.out)
		}
		var envelope us1RPC
		us1Must(t, json.Unmarshal(command.out, &envelope))
		result := us5Decode[delayResult](t, envelope)
		if result.Canceled || len(result.Results) != waveSize {
			t.Fatalf("interactive wave did not finish: %+v", result)
		}
		for _, row := range result.Results {
			if !row.Reachable || row.DelayMS == nil || row.Error != "" {
				t.Fatalf("interactive probe failed: %+v", row)
			}
		}
		us4V2AssertWindow(t, f, id, inFlight, orphaned)
	}

	delay(waveSize, 0)
	d.kill(t)
	us4V2AssertWindow(t, f, id, waveSize, 0)
	restarted := v2MihomoStartDaemon(t, f)
	if got := f.record().CoreIdentity; got != id {
		t.Fatalf("daemon restart replaced the Mihomo process: got %+v, want %+v", got, id)
	}
	us4V2AssertWindow(t, f, id, 0, waveSize)
	db := us4V2Telemetry(t, f)
	v2MihomoEventually(t, "scheduled background wave denied after fold", func() bool {
		return us4V2Count(t, db, `SELECT COUNT(*) FROM outage_rounds WHERE trigger_kind = 'scheduled'
			AND execution_status = 'skipped_capacity' AND direct_check_outcome = 'ok'
			AND outcome = 'skipped_capacity'`) == 1
	})
	if len(backgroundHits) != 0 {
		t.Fatalf("background dispatch exceeded the reserve: %d additional upstream hits", len(backgroundHits))
	}
	delay(0, waveSize)
	if us4V2OutageEventCount(t, db) != 0 {
		t.Fatal("the capacity-limited round recorded an outage event")
	}
	restarted.stop(t, f)
	us4V2AssertWindow(t, f, id, 0, waveSize)
}

func TestV2US3HealthAndOutageMihomoOutageEscalationAndRecovery(t *testing.T) {
	f := us1NewFixture(t)
	first, second := us4V2DirectTargets(t)
	targets := []string{first.url, second.url}
	us4V2WriteOutageConfig(t, f, targets, false, 500)
	const reprobeSec = 5
	reprobe := reprobeSec
	f.cfg.Health.Outage.ReprobeIntervalSec = &reprobe
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	nodeA, nodeB := us5Proxy(t, 6*time.Millisecond, true), us5Proxy(t, 6*time.Millisecond, true)
	us4V2RegisterNodes(t, f, []map[string]any{nodeA.node("node-a"), nodeB.node("node-b")})
	source, err := sub.LoadSource(f.input, "fixture")
	us1Must(t, err)
	ports := us1Ports(t, 2)
	routeA := us1Route("a", route.Pinned, "127.0.0.1", ports[0], "fixture::node-a")
	f.routes(routeA)
	d := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	db := us4V2Telemetry(t, f)

	check := func() (healthCheckResponse, meter.OutageRoundRecord) {
		t.Helper()
		out := f.api(http.MethodPost, us4V2CheckPath, healthCheckRequest{Outage: true}, http.StatusOK)
		round := us4V2ManualRound(t, db, out, "completed", "ok", "completed", targets)
		return us5Decode[healthCheckResponse](t, out), round
	}
	waitReprobe := func(round meter.OutageRoundRecord) {
		t.Helper()
		completed, err := meter.ParseTimestamp(*round.CompletedAt)
		us1Must(t, err)
		time.Sleep(time.Until(completed.Add(reprobeSec * time.Second)))
	}
	_, failure := check()
	if us4V2OutageEventCount(t, db) != 0 {
		t.Fatal("partial-coverage failure round 1 opened an incident")
	}
	waitReprobe(failure)
	partial, _ := check()
	if len(partial.Health.Routes) != 1 || partial.Health.Routes[0].Name != "a" ||
		partial.Health.Routes[0].NodeAvailability.State != "outage" ||
		len(partial.Health.Subscriptions) != 1 || partial.Health.Subscriptions[0].RegistrationID != source.RegistrationID ||
		partial.Health.Subscriptions[0].NodeAvailability.State != "indeterminate" ||
		partial.Health.Subscriptions[0].NodeAvailability.Reason != "partial_coverage" ||
		nodeA.hits.Load() == 0 || nodeB.hits.Load() != 0 {
		t.Fatalf("partial candidate coverage produced unexpected health: %+v; upstream hits %d/%d",
			partial.Health, nodeA.hits.Load(), nodeB.hits.Load())
	}
	events := us4V2Events(t, f)
	if len(events.Incidents) != 1 || len(events.Events) != 1 ||
		events.Incidents[0].IncidentKey != "route_outage:a" || events.Incidents[0].State != "open" ||
		events.Events[0].Transition != "opened" {
		t.Fatalf("expected exactly one route outage: %+v", events)
	}
	routeOccurrence := events.Incidents[0].OccurrenceID

	f.routes(routeA, us1Route("b", route.Pinned, "127.0.0.1", ports[1]))
	f.apply(0, 1)
	_, failure = check()
	if us4V2OutageEventCount(t, db) != 1 || nodeB.hits.Load() == 0 {
		t.Fatal("full-coverage failure round 1 did not test node-b, or changed the existing incident")
	}
	waitReprobe(failure)
	full, escalation := check()
	if len(full.Health.Subscriptions) != 1 || full.Health.Subscriptions[0].NodeAvailability.State != "outage" {
		t.Fatalf("full candidate failure did not report subscription outage: %+v", full.Health)
	}
	events = us4V2Events(t, f)
	subscriptionKey := "subscription_outage:" + source.RegistrationID
	routeIndex := slices.IndexFunc(events.Incidents, func(i notify.IncidentSummary) bool { return i.OccurrenceID == routeOccurrence })
	subIndex := slices.IndexFunc(events.Incidents, func(i notify.IncidentSummary) bool { return i.IncidentKey == subscriptionKey })
	if len(events.Incidents) != 2 || len(events.Events) != 3 || routeIndex == -1 || subIndex == -1 {
		t.Fatalf("unexpected escalation incidents or events: %+v", events)
	}
	routeIncident, subIncident := events.Incidents[routeIndex], events.Incidents[subIndex]
	if routeIncident.State != "superseded" || routeIncident.SupersededByOccurrenceID == nil ||
		*routeIncident.SupersededByOccurrenceID != subIncident.OccurrenceID || subIncident.State != "open" ||
		subIncident.ScopeName != source.RegistrationID ||
		us4V2Count(t, db, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'") != 0 {
		t.Fatalf("route-to-subscription escalation failed: %+v", events)
	}

	nodeB.stall.Store(false)
	recovered, recovery := check()
	if len(recovered.Health.Subscriptions) != 1 || recovered.Health.Subscriptions[0].NodeAvailability.State != "healthy" ||
		recovery.RoundID != escalation.RoundID+1 {
		t.Fatalf("subscription did not recover on the next round: %+v, round %+v", recovered.Health, recovery)
	}
	events = us4V2Events(t, f)
	var recoveries []notify.EventWithDeliveries
	for _, event := range events.Events {
		if event.Transition == "recovered" {
			recoveries = append(recoveries, event)
		}
	}
	if len(recoveries) != 1 || recoveries[0].OccurrenceID == nil || *recoveries[0].OccurrenceID != subIncident.OccurrenceID {
		t.Fatalf("expected one recovery on the subscription incident: %+v", recoveries)
	}
	var evidence struct {
		RoundID int64 `json:"round_id"`
	}
	us1Must(t, json.Unmarshal(recoveries[0].Context, &evidence))
	if evidence.RoundID != recovery.RoundID {
		t.Fatalf("recovery event cites round %d, want %d", evidence.RoundID, recovery.RoundID)
	}
	check()
	if got := us4V2Count(t, db, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'"); got != 1 {
		t.Fatalf("repeated success recorded %d recoveries, want one", got)
	}
	d.stop(t, f)
}

func TestV2US3HealthAndOutageMihomoOutageHTTPAndCLI(t *testing.T) {
	f := us1NewFixture(t)
	first, second := us4V2DirectTargets(t)
	targets := []string{first.url, second.url}
	us4V2WriteOutageConfig(t, f, targets, false, 500)
	upstream := us5Proxy(t, 6*time.Millisecond, false)
	us4V2RegisterNodes(t, f, []map[string]any{upstream.node("node-a")})
	f.routes(us1Route("a", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0]))
	d := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	db := us4V2Telemetry(t, f)

	us5Error(t, f.api(http.MethodPost, us4V2CheckPath, struct{}{}, http.StatusBadRequest), "invalid_request")
	f.cliJSON(2, "health", "check")
	assertRefreshOnly := func(out us1RPC) {
		t.Helper()
		reply := us5Decode[healthCheckResponse](t, out)
		raw := us5Decode[map[string]json.RawMessage](t, out)
		if reply.PartialFailure || string(raw["outage_round"]) != "null" || string(raw["partial_failure"]) != "false" ||
			len(reply.Refreshed) != 1 || reply.Refreshed[0].Status != "ok" {
			t.Fatalf("successful refresh-only returned %s", out.Data)
		}
	}
	assertRefreshOnly(f.api(http.MethodPost, us4V2CheckPath, healthCheckRequest{All: true}, http.StatusOK))
	assertRefreshOnly(f.cliJSON(0, "health", "check", "--all"))
	if got := us4V2Count(t, db, "SELECT COUNT(*) FROM outage_rounds"); got != 0 {
		t.Fatalf("refresh-only recorded %d outage rounds", got)
	}

	var sourceHits atomic.Int32
	proxies := us4V2NodeYAML(t, []map[string]any{upstream.node("node-a")})
	sourceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sourceHits.Add(1)
		_, _ = w.Write(proxies)
	}))
	t.Cleanup(sourceServer.Close)
	const unavailable = "route-fetch"
	sourceURL := sourceServer.URL + "/subscription?token=fixture-private-source"
	us4V2Register(t, f, unavailable, "url-file", []byte(sourceURL))
	lock, err := f.paths.LockConfig(true)
	us1Must(t, err)
	source, err := sub.LoadSource(lock.Root(), unavailable)
	us1Must(t, err)
	source.Fetch = store.FetchConfig{Mode: "route", Route: "missing-route"}
	us1WriteYAML(t, lock.Root(), "subscriptions/"+unavailable+".yaml", source)
	us1Must(t, lock.Close())

	combined := healthCheckRequest{Subscription: unavailable, Outage: true}
	assertCombined := func(out us1RPC) {
		t.Helper()
		reply := us5Decode[healthCheckResponse](t, out)
		if !reply.PartialFailure || len(reply.Refreshed) != 1 || reply.Refreshed[0].Subscription != unavailable ||
			reply.Refreshed[0].Status != "refresh_failed" || reply.Refreshed[0].ErrorCode != "route_unavailable" {
			t.Fatalf("combined check returned %s", out.Data)
		}
		us4V2ManualRound(t, db, out, "completed", "ok", "completed", append(slices.Clone(targets), sourceURL))
	}
	assertCombined(f.api(http.MethodPost, us4V2CheckPath, combined, http.StatusOK))
	assertCombined(f.cliJSON(6, "health", "check", "--sub", unavailable, "--outage"))

	all := f.cliJSON(1, "health", "check", "--all", "--outage")
	allReply := us5Decode[healthCheckResponse](t, all)
	if !allReply.PartialFailure || len(allReply.Refreshed) != 2 || !slices.ContainsFunc(allReply.Refreshed, func(item healthRefreshResult) bool {
		return item.Subscription == unavailable && item.Status == "refresh_failed" && item.ErrorCode == "route_unavailable"
	}) {
		t.Fatalf("all-subscriptions partial failure returned %s", all.Data)
	}
	us4V2ManualRound(t, db, all, "completed", "ok", "completed", targets)
	outageOnly := f.cliJSON(0, "health", "check", "--outage")
	if got := us5Decode[healthCheckResponse](t, outageOnly); got.PartialFailure || len(got.Refreshed) != 0 {
		t.Fatalf("outage-only check refreshed subscriptions: %s", outageOnly.Data)
	}
	us4V2ManualRound(t, db, outageOnly, "completed", "ok", "completed", targets)

	before := first.hits.Load() + second.hits.Load()
	disallow := false
	f.cfg.Health.Outage.AllowLoopbackTargets = &disallow
	us1WriteYAML(t, f.input, store.ConfigFile, f.cfg)
	for _, out := range []us1RPC{
		f.api(http.MethodPost, us4V2CheckPath, combined, http.StatusUnprocessableEntity),
		f.cliJSON(3, "health", "check", "--sub", unavailable, "--outage"),
	} {
		if info := us5Error(t, out, "validation_failed"); info.Details["reason"] != store.ReasonLoopbackTargetsNotAllowed {
			t.Fatalf("target validation did not take precedence: %+v", info)
		}
	}
	if first.hits.Load()+second.hits.Load() != before || sourceHits.Load() != 1 {
		t.Fatal("validation or fail-closed route handling sent unexpected upstream requests")
	}
	d.stop(t, f)
}

func TestV2US3HealthAndOutageMihomoOutageBudgetAdmissionGuards(t *testing.T) {
	f := us1NewFixture(t)
	first, _ := us4V2DirectTargets(t)
	upstream := us5Proxy(t, 6*time.Millisecond, false)
	us4V2RegisterNodes(t, f, []map[string]any{upstream.node("node-a")})
	f.routes(us1Route("a", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0]))
	d := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	d.stop(t, f)
	record := f.record()
	id := record.CoreIdentity

	var verifyGate atomic.Pointer[func(context.Context)]
	var fault atomic.Bool
	writeErr := errors.New("injected probe-window sync failure")
	wire := us5NewProbeGate(t, false)
	wire.open()
	parked := make(chan struct{})
	opts := Options{
		beforeProbeWait: sync.OnceFunc(func() { close(parked) }),
		PeerVerify: func(ctx context.Context, conn net.Conn, peer platform.ProcessIdentity) error {
			if err := platform.VerifyTCPPeer(ctx, conn, peer); err != nil {
				return err
			}
			if gate := verifyGate.Swap(nil); gate != nil {
				(*gate)(ctx)
			}
			return nil
		},
		ConnWrapHook: wire.wrap,
		stateIO: func(name string, op stateFileOperation, perform func() error) error {
			if err := perform(); err != nil {
				return err
			}
			if name == probeWindowFile && op == stateWrite && fault.Load() {
				return writeErr
			}
			return nil
		},
	}
	// Use the live controller with an in-process daemon so the test can park
	// a waiter at its condition variable and pause peer verification.
	s := us5InProcessServer(t, &us5Fixture{us1Fixture: f}, opts)
	relock := &us5WaitRelock{Locker: &s.probeBudgetMu}
	s.probeBudgetCond = sync.NewCond(relock)
	epoch := s.coreMutationEpoch.Load()
	secret, err := store.ReadCoreSecret(f.state)
	us1Must(t, err)
	client, err := core.NewProbeClient(*record, secret, core.ClientOptions{
		VerifyPeer: opts.PeerVerify, ConnWrapHook: opts.ConnWrapHook,
	})
	us1Must(t, err)
	probe := func(ctx context.Context, wave *BackgroundWaveReservation) health.ProbeOutcome {
		return probeOutageCandidate(ctx, client, wave, 0, "fixture::node-a", first.url, 1000)
	}
	delayBody := fmt.Sprintf(`{"url":%q,"timeout_ms":1000}`, first.url)

	t.Run("interactive_waiter_priority", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		pause, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		s.probeBudgetMu.Lock()
		s.saveProbeWindowLocked(probeWindow{CoreIdentity: id, InFlightSlots: 64})
		s.probeBudgetMu.Unlock()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- us5InProcessRequest(s, ctx, http.MethodPost, us5DelayPath, delayBody)
		}()
		outageWait(t, parked)
		s.probeBudgetMu.Lock()
		pauseRelock := func() { close(pause); <-resume }
		relock.pause.Store(&pauseRelock)
		s.releaseProbeSlotsLocked(64, 0)
		s.probeBudgetMu.Unlock()
		outageWait(t, pause)
		us4V2AssertWindow(t, f, id, 0, 0)
		if wave, err := s.ReserveBackgroundProbeWave(ctx, id, epoch, 1); wave != nil || !errors.Is(err, ErrBackgroundProbeCapacity) {
			t.Fatalf("background competed with the parked interactive waiter: wave=%v err=%v", wave, err)
		}
		release()
		result := us5Decode[delayResult](t, us5RecorderReply(t, outageWait(t, done), http.StatusOK))
		if len(result.Results) != 1 || !result.Results[0].Reachable {
			t.Fatalf("interactive waiter did not probe the live core: %+v", result)
		}
		us4V2AssertWindow(t, f, id, 0, 0)
	})

	t.Run("pre_wire_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		entered := make(chan struct{})
		gate := func(ctx context.Context) { close(entered); <-ctx.Done() }
		verifyGate.Store(&gate)
		hits, writes := upstream.hits.Load(), len(wire.writes)
		wave, err := s.ReserveBackgroundProbeWave(ctx, id, epoch, 1)
		us1Must(t, err)
		defer wave.Finish()
		done := make(chan health.ProbeOutcome, 1)
		go func() { done <- probe(ctx, wave) }()
		outageWait(t, entered)
		us4V2AssertWindow(t, f, id, 1, 0)
		cancel()
		if got := outageWait(t, done); got != health.ControllerError {
			t.Fatalf("canceled probe result = %v", got)
		}
		us4V2AssertWindow(t, f, id, 0, 0)
		if upstream.hits.Load() != hits || len(wire.writes) != writes {
			t.Fatal("pre-wire cancellation sent probe bytes")
		}
	})

	t.Run("dirty_and_sealed_budget", func(t *testing.T) {
		hits, writes := upstream.hits.Load(), len(wire.writes)
		fault.Store(true)
		defer fault.Store(false)
		for _, durableSlots := range []int{1, 0} {
			wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, epoch, 1)
			if wave != nil || !errors.Is(err, ErrBackgroundProbeCapacity) || !errors.Is(err, writeErr) {
				t.Fatalf("failed probe-window sync admitted a wave: wave=%v err=%v", wave, err)
			}
			us4V2AssertWindow(t, f, id, durableSlots, 0)
		}
		if upstream.hits.Load() != hits || len(wire.writes) != writes {
			t.Fatal("dirty probe window dispatched a request")
		}
		fault.Store(false)
		wave, err := s.ReserveBackgroundProbeWave(t.Context(), id, epoch, 1)
		us1Must(t, err)
		defer wave.Finish()
		if got := probe(t.Context(), wave); got != health.CandidateReachable {
			t.Fatalf("repaired probe budget returned %v", got)
		}
		us4V2AssertWindow(t, f, id, 0, 0)

		us1Must(t, s.SealProbeBudget())
		wave, err = s.ReserveBackgroundProbeWave(t.Context(), id, epoch, 1)
		if wave != nil || err == nil || controlError(err).Code != "daemon_stopping" {
			t.Fatalf("sealed budget admitted a background wave: wave=%v err=%v", wave, err)
		}
		result := us5InProcessRequest(s, t.Context(), http.MethodPost, us5DelayPath, delayBody)
		us5Error(t, us5RecorderReply(t, result, http.StatusServiceUnavailable), "daemon_stopping")
		if upstream.hits.Load() != hits+1 || len(wire.writes) != writes+1 {
			t.Fatal("sealed probe budget dispatched a request")
		}
	})
}

type us4V2Target struct {
	url       string
	status    atomic.Int32
	hits      atomic.Int32
	redirects atomic.Int32
}

func us4V2DirectTargets(t *testing.T) (*us4V2Target, *us4V2Target) {
	t.Helper()
	newTarget := func() *us4V2Target {
		target := &us4V2Target{}
		target.status.Store(http.StatusNoContent)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect-destination" {
				target.redirects.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			target.hits.Add(1)
			if status := int(target.status.Load()); status == http.StatusFound {
				http.Redirect(w, r, "/redirect-destination", status)
			} else {
				w.WriteHeader(status)
			}
		}))
		t.Cleanup(server.Close)
		target.url = server.URL
		return target
	}
	return newTarget(), newTarget()
}

func us4V2GatedProxy(t *testing.T, gate func(string)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
		_, _ = fmt.Fprint(stream, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if stream.Flush() != nil {
			return
		}
		inner, err := http.ReadRequest(stream.Reader)
		if err != nil {
			return
		}
		defer inner.Body.Close()
		gate(inner.URL.Path)
		_, _ = fmt.Fprint(stream, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		_ = stream.Flush()
	}))
	t.Cleanup(server.Close)
	return server
}

func us4V2NodeYAML(t *testing.T, nodes []map[string]any) []byte {
	t.Helper()
	body, err := yaml.Marshal(map[string]any{"proxies": nodes})
	us1Must(t, err)
	return body
}

func us4V2RegisterNodes(t *testing.T, f *us1Fixture, nodes []map[string]any) {
	t.Helper()
	us1Must(t, f.input.RemoveFile("subscriptions/fixture.yaml"))
	us4V2Register(t, f, "fixture", "file", us4V2NodeYAML(t, nodes))
}

func us4V2Register(t *testing.T, f *us1Fixture, name, sourceType string, body []byte) {
	t.Helper()
	path := filepath.Join(f.home, name+"-input")
	us1Must(t, os.WriteFile(path, body, store.PrivateFileMode))
	f.cliJSON(0, "sub", "add", name, "--"+sourceType, path)
}

func us4V2WriteOutageConfig(t *testing.T, f *us1Fixture, targets []string, enabled bool, timeoutMS int) {
	t.Helper()
	allow := true
	f.cfg.Health = &store.HealthConfig{Outage: &store.HealthOutageConfig{
		Enabled: &enabled, Targets: targets, AllowLoopbackTargets: &allow, TimeoutMS: &timeoutMS,
	}}
	us1Must(t, store.WriteConfig(f.input, f.cfg))
}

func us4V2Telemetry(t *testing.T, f *us1Fixture) *sql.DB {
	t.Helper()
	dsn := url.URL{Scheme: "file", Path: filepath.Join(f.paths.StateDir, meter.TelemetryDBFile)}
	db, err := sql.Open("sqlite", dsn.String()+"?mode=ro&_pragma=busy_timeout(5000)")
	us1Must(t, err)
	t.Cleanup(func() { us1Must(t, db.Close()) })
	return db
}

func us4V2Count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var count int
	us1Must(t, db.QueryRowContext(t.Context(), query).Scan(&count))
	return count
}

func us4V2OutageEventCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	return us4V2Count(t, db, `SELECT COUNT(*) FROM events JOIN incidents USING (occurrence_id)
		WHERE incidents.event_type IN ('route_outage', 'subscription_outage')`)
}

func us4V2Events(t *testing.T, f *us1Fixture) notify.EventListResponse {
	t.Helper()
	return us5Decode[notify.EventListResponse](t, f.api(http.MethodGet, "/v1/events", nil, http.StatusOK))
}

func us4V2ManualRound(t *testing.T, db *sql.DB, out us1RPC, execution, direct, outcome string, privateURLs []string) meter.OutageRoundRecord {
	t.Helper()
	reply := us5Decode[healthCheckResponse](t, out)
	if reply.OutageRound == nil {
		t.Fatalf("manual check did not return an outage round: %s", out.Data)
	}
	row, err := meter.ReadOutageRoundByID(t.Context(), db, reply.OutageRound.RoundID)
	us1Must(t, err)
	assertOutageTuple(t, row, "manual", execution, direct, outcome)
	wire := row
	wire.EpochKey, wire.QualifyingTargets = "", nil
	if !reflect.DeepEqual(wire, *reply.OutageRound) {
		t.Fatalf("persisted manual round = %+v, HTTP projection = %+v", wire, *reply.OutageRound)
	}
	if bytes.Contains(out.Data, []byte(`"qualifying_targets"`)) || bytes.Contains(out.Data, []byte(`"epoch_key"`)) {
		t.Fatalf("manual check exposed internal round fields: %s", out.Data)
	}
	for _, privateURL := range privateURLs {
		if strings.Contains(string(out.Data), privateURL) {
			t.Fatalf("manual check exposed a raw target URL: %s", out.Data)
		}
	}
	return row
}

func us4V2AssertWindow(t *testing.T, f *us1Fixture, id route.CoreIdentity, inFlight, orphaned int) {
	t.Helper()
	var got probeWindow
	us1Must(t, f.state.ReadJSON(probeWindowFile, &got))
	want := probeWindow{CoreIdentity: id, InFlightSlots: inFlight, OrphanedSlots: orphaned}
	if got != want {
		t.Fatalf("durable probe window = %+v, want %+v", got, want)
	}
}
