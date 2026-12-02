package daemon

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const us5V2IncidentType = "sub_refresh_failed"

func us5V2Fixture(t *testing.T, binary string) (*us1Fixture, route.Route, *us1Upstream) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "hoopa-home")
	us1Must(t, os.Mkdir(home, 0700))
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	f := us1OpenFixture(t, home, paths, binary)
	upstream := us1MockProxy(t, "us5-upstream")
	ports := us1Ports(t, 3)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	pinned := us1Route("pin-local", route.Pinned, "127.0.0.1", ports[2], "fixture::local")
	f.routes(pinned)

	sampleMS := 100
	f.cfg.Metering = &store.MeteringConfig{SampleIntervalMS: &sampleMS}
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	// Replace the legacy fixture declaration with a registered, journaled source.
	us1Must(t, f.input.RemoveFile("subscriptions/fixture.yaml"))
	us5V2Subscription(t, f, upstream)
	f.cliJSON(0, "sub", "add", "fixture", "--file", filepath.Join(home, "fixture-source.yaml"))
	return f, pinned, upstream
}

func us5V2Subscription(t *testing.T, f *us1Fixture, upstream *us1Upstream) {
	t.Helper()
	addr := upstream.server.Listener.Addr().(*net.TCPAddr)
	src := fmt.Appendf(nil, "proxies: [{name: local, type: http, server: %s, port: %d}]\n", addr.IP, addr.Port)
	us1Must(t, os.WriteFile(filepath.Join(f.home, "fixture-source.yaml"), src, 0600))
}

func us5V2Channel(t *testing.T, f *us1Fixture, index int, name, target string) notify.ChannelConfig {
	t.Helper()
	ref := name + ".url"
	us1Must(t, f.input.WriteFileAtomic(ref, []byte(target+"\n"), 0600))
	enabled := true
	return notify.ChannelConfig{
		Name: name, InstanceID: fmt.Sprintf("%032x", index), Type: "webhook", Preset: "generic",
		URLFile: filepath.Join(f.paths.ConfigDir, ref), Enabled: &enabled,
		Fetch: store.FetchConfig{Mode: "direct"}, AllowInsecureLoopback: true,
		TimeoutMS: 5000, MaxAttempts: 1, MaxPendingDeliveries: 16,
	}
}

func us5V2NotifyConfig(t *testing.T, f *us1Fixture, channels []notify.ChannelConfig, rules ...notify.RuleConfig) {
	t.Helper()
	us1WriteYAML(t, f.input, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: "v1", Channels: channels, Rules: rules,
	})
}

func us5V2Rule(channel string, events ...string) notify.RuleConfig {
	return notify.RuleConfig{
		Name: "operations", Events: events, MinSeverity: "warning", Channels: []string{channel},
	}
}

func us5V2Decode[T any](t *testing.T, data json.RawMessage) T {
	t.Helper()
	var value T
	us1Must(t, json.Unmarshal(data, &value))
	return value
}

func us5V2NoSecrets(t *testing.T, where string, data []byte, secrets []string) {
	t.Helper()
	for i, value := range secrets {
		if bytes.Contains(data, []byte(value)) {
			t.Errorf("%s disclosed private fixture value %d", where, i)
		}
	}
}

func us5V2CLI(t *testing.T, f *us1Fixture, exit int, secrets []string, args ...string) us1RPC {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.cli, append([]string{"--home", f.home, "--json"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	us5V2NoSecrets(t, "CLI stdout", stdout.Bytes(), secrets)
	us5V2NoSecrets(t, "CLI stderr", stderr.Bytes(), secrets)
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != exit {
		t.Fatalf("CLI %v expected exit %d, got %v", args, exit, err)
	}
	return us5V2Decode[us1RPC](t, stdout.Bytes())
}

func us5V2Send(t *testing.T, f *us1Fixture, name string, status int) us1RPC {
	t.Helper()
	return f.api(http.MethodPost, "/v1/notify/test", map[string]string{"channel": name}, status)
}

func us5V2TestFailure(t *testing.T, reply us1RPC, status string, httpStatus any) string {
	t.Helper()
	e := reply.Error
	if e == nil || e.Code != "notify_delivery_failed" || e.Details["status"] != status {
		t.Fatalf("test send error = %+v, want notify_delivery_failed with status %q", e, status)
	}
	got, present := e.Details["http_status"]
	if !present || got != httpStatus {
		t.Fatalf("test send http_status = %v (present %t), want %v", got, present, httpStatus)
	}
	id, _ := e.Details["event_id"].(string)
	us1Must(t, notify.ValidateEventID(id))
	return id
}

func us5V2Show(t *testing.T, f *us1Fixture, id string) notify.EventDetailResponse {
	t.Helper()
	reply := f.api(http.MethodGet, "/v1/events/"+id, nil, http.StatusOK)
	return us5V2Decode[notify.EventDetailResponse](t, reply.Data)
}

func us5V2Delivery(t *testing.T, event notify.EventWithDeliveries, channel string) notify.DeliverySummary {
	t.Helper()
	for _, delivery := range event.Deliveries {
		if delivery.ChannelName == channel {
			return delivery
		}
	}
	t.Fatalf("event %s has no delivery for channel %s", event.EventID, channel)
	return notify.DeliverySummary{}
}

func us5V2DeliveryAmbiguous(t *testing.T, db *sql.DB, eventID, channel string) bool {
	t.Helper()
	var ambiguous bool
	us1Must(t, db.QueryRowContext(t.Context(), `SELECT ambiguity_flag FROM channel_deliveries WHERE event_id = ? AND channel_name = ?`,
		eventID, channel).Scan(&ambiguous))
	return ambiguous
}

func TestV2US5NotifyDeliveryTestSend(t *testing.T) {
	f, _, _ := us5V2Fixture(t, us1BuildCLI(t))
	const secret = "fixture-signing-private-value-us5"
	const dingToken = "fixture-ding-private-token-us5"
	const genericToken = "fixture-generic-private-token-us5"
	var mode atomic.Int32
	var requests atomic.Int32
	ding := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		query := r.URL.Query()
		stamp := query.Get("timestamp")
		ms, err := strconv.ParseInt(stamp, 10, 64)
		age := time.Since(time.UnixMilli(ms))
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = io.WriteString(mac, stamp+"\n"+secret)
		signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		var body struct {
			MsgType string `json:"msgtype"`
		}
		if r.Method != http.MethodPost || query.Get("access_token") != dingToken ||
			err != nil || age < -time.Second || age > 30*time.Second ||
			query.Get("sign") != signature || !strings.Contains(r.URL.RawQuery, "sign="+url.QueryEscape(signature)) ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body.MsgType != "markdown" {
			t.Error("DingTalk received an invalid signed POST")
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		switch mode.Load() {
		case 1:
			w.Header().Set("Content-Length", "64")
			_, _ = io.WriteString(w, `{"errcode":0}`)
		case 2:
			_, _ = fmt.Fprintf(w, `{"errcode":42,"errmsg":%q}`, secret+" "+dingToken)
		default:
			_, _ = io.WriteString(w, `{"errcode":0}`)
		}
	}))
	t.Cleanup(ding.Close)
	generic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		http.Error(w, genericToken, http.StatusInternalServerError)
	}))
	t.Cleanup(generic.Close)

	dingURL := ding.URL + "/robot/send?access_token=" + dingToken
	genericURL := generic.URL + "/private/" + genericToken
	dingChannel := us5V2Channel(t, f, 1, "ops-dingtalk", dingURL)
	dingChannel.Type, dingChannel.Preset = "dingtalk", ""
	dingChannel.SecretFile = filepath.Join(f.paths.ConfigDir, "dingtalk.secret")
	us1Must(t, f.input.WriteFileAtomic("dingtalk.secret", []byte(secret), 0600))
	webhook := us5V2Channel(t, f, 2, "ops-webhook", genericURL)
	us5V2NotifyConfig(t, f, []notify.ChannelConfig{dingChannel, webhook})
	private := []string{secret, dingToken, genericToken, dingURL, genericURL}
	config, err := os.ReadFile(filepath.Join(f.paths.ConfigDir, notify.NotifyConfigFile))
	us1Must(t, err)
	us5V2NoSecrets(t, "refs-only notify.yaml", config, private)

	daemon := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	db := us4V2Telemetry(t, f)
	discovery, err := f.discovery()
	us1Must(t, err)
	private = append(private, discovery.Token)
	send := func(exit int, args ...string) us1RPC { return us5V2CLI(t, f, exit, private, args...) }

	ok := us5V2Decode[notify.TestSendResult](t, send(0, "notify", "test", dingChannel.Name).Data)
	if ok.Status != "confirmed" || ok.HTTPStatus == nil || *ok.HTTPStatus != 200 || requests.Load() != 1 {
		t.Fatalf("successful DingTalk acknowledgement: %+v (%d requests)", ok, requests.Load())
	}
	us1Must(t, notify.ValidateEventID(ok.EventID))

	for _, tc := range []struct {
		mode       int32
		name       string
		want       string
		httpStatus any
		ambiguous  bool
	}{
		{1, dingChannel.Name, "unconfirmed", float64(200), true},
		{2, dingChannel.Name, "failed", float64(200), false},
		{0, webhook.Name, "failed", float64(500), false},
	} {
		mode.Store(tc.mode)
		id := us5V2TestFailure(t, us5V2Send(t, f, tc.name, 502), tc.want, tc.httpStatus)
		cliID := us5V2TestFailure(t, send(1, "notify", "test", tc.name), tc.want, tc.httpStatus)
		for _, eventID := range []string{id, cliID} {
			delivery := us5V2Delivery(t, us5V2Show(t, f, eventID).Event, tc.name)
			ambiguous := us5V2DeliveryAmbiguous(t, db, eventID, tc.name)
			if delivery.Status != tc.want || ambiguous != tc.ambiguous || delivery.AttemptCount != 1 {
				t.Fatalf("unexpected test delivery: %+v, ambiguity_flag=%v", delivery, ambiguous)
			}
		}
	}
	if requests.Load() != 5 {
		t.Fatalf("DingTalk received %d requests, want 5 complete POSTs", requests.Load())
	}

	ding.Close()
	us5V2TestFailure(t, us5V2Send(t, f, dingChannel.Name, 502), "failed", nil)
	us5V2TestFailure(t, send(1, "notify", "test", dingChannel.Name), "failed", nil)
	for _, reply := range []us1RPC{
		us5V2Send(t, f, "terminal-log", 422),
		send(3, "notify", "test", "terminal-log"),
	} {
		e := reply.Error
		if e == nil || e.Code != "validation_failed" || e.Details["reason"] != "builtin_channel_not_testable" ||
			e.Message != "built-in channel terminal-log cannot be tested via notify test" {
			t.Fatalf("terminal-log error = %+v", e)
		}
	}
	send(2, "notify", "channels", "--offline")
	send(2, "notify", "test", dingChannel.Name, "--offline")
	channels := us5V2Decode[notify.NotifyChannelsResponse](t, send(0, "notify", "channels").Data)
	if !slices.ContainsFunc(channels.Channels, func(ch notify.NotifyChannelSummary) bool {
		return ch.Name == dingChannel.Name && ch.Enabled && ch.HasSecretRef
	}) {
		t.Fatal("notify channels omitted the enabled DingTalk channel's secret-reference indicator")
	}
	send(0, "events", "list")
	send(0, "events", "show", ok.EventID)
	for _, path := range []string{"/v1/notify/channels", "/v1/events", "/v1/events/" + ok.EventID} {
		response, err := f.request(t.Context(), http.MethodGet, path, nil)
		us1Must(t, err)
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		us1Must(t, err)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned HTTP %d", path, response.StatusCode)
		}
		us5V2NoSecrets(t, path, body, private)
	}
	daemon.stop(t, f)
	us5V2NoSecrets(t, "daemon stdout/stderr", daemon.log.Bytes(), private)
	us5V2AuditHome(t, f, private)
}

func TestV2US5NotifyDeliveryRedirects(t *testing.T) {
	f, _, _ := us5V2Fixture(t, us1BuildCLI(t))
	var redirected, sends atomic.Int32
	destination := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	crossOrigin := httptest.NewServer(destination)
	t.Cleanup(crossOrigin.Close)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			destination.ServeHTTP(w, r)
			return
		}
		sends.Add(1)
		code, _ := strconv.Atoi(r.URL.Query().Get("code"))
		location := "/target"
		if r.URL.Path == "/cross" {
			location = crossOrigin.URL + location
		}
		w.Header().Set("Location", location)
		w.WriteHeader(code)
	}))
	t.Cleanup(receiver.Close)

	var channels []notify.ChannelConfig
	rule := notify.RuleConfig{Name: "redirects", Events: []string{us5V2IncidentType}, MinSeverity: "warning"}
	for _, origin := range []string{"same", "cross"} {
		for code := 301; code <= 308; code++ {
			name := fmt.Sprintf("%s-%d", origin, code)
			target := fmt.Sprintf("%s/%s?code=%d", receiver.URL, origin, code)
			channels = append(channels, us5V2Channel(t, f, len(channels)+1, name, target))
			rule.Channels = append(rule.Channels, name)
		}
	}
	us5V2NotifyConfig(t, f, channels, rule)
	daemon := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	readDB := us4V2Telemetry(t, f)
	us5V2BreakSubscription(t, f)
	opening := us5V2SingleOpening(t, f)
	for _, channel := range channels {
		t.Run(channel.Name, func(t *testing.T) {
			code, err := strconv.Atoi(channel.Name[len(channel.Name)-3:])
			us1Must(t, err)
			delivery := us5V2AwaitDelivery(t, f, opening.EventID, channel.Name, "failed")
			if us5V2DeliveryAmbiguous(t, readDB, opening.EventID, channel.Name) || delivery.AttemptCount != 1 ||
				delivery.LastHTTPStatus == nil || *delivery.LastHTTPStatus != code {
				t.Fatalf("redirect delivery = %+v", delivery)
			}
		})
	}
	if sends.Load() != int32(len(channels)) || redirected.Load() != 0 {
		t.Fatalf("redirect source requests=%d, destination requests=%d, want %d and 0", sends.Load(), redirected.Load(), len(channels))
	}
	daemon.stop(t, f)
}

func us5V2Refresh(t *testing.T, f *us1Fixture, failed bool) {
	t.Helper()
	reply := f.api(http.MethodPost, "/v1/health/check", healthCheckRequest{Subscription: "fixture"}, http.StatusOK)
	result := us5V2Decode[healthCheckResponse](t, reply.Data)
	want := "ok"
	if failed {
		want = "refresh_failed"
	}
	if result.PartialFailure != failed || len(result.Refreshed) != 1 || result.Refreshed[0].Status != want {
		t.Fatalf("health refresh = %+v, want status %s", result.Refreshed, want)
	}
}

func us5V2BreakSubscription(t *testing.T, f *us1Fixture) {
	t.Helper()
	us1Must(t, os.Remove(filepath.Join(f.home, "fixture-source.yaml")))
	us5V2Refresh(t, f, true)
}

func us5V2Events(t *testing.T, f *us1Fixture, kind string) []notify.EventWithDeliveries {
	t.Helper()
	reply := f.api(http.MethodGet, "/v1/events?type="+kind, nil, http.StatusOK)
	page := us5V2Decode[notify.EventListResponse](t, reply.Data)
	if page.HasMore {
		t.Fatalf("unexpected second page of %s events", kind)
	}
	return page.Events
}

func us5V2UnderSecond(t *testing.T, step string, start time.Time) {
	t.Helper()
	elapsed := time.Since(start)
	t.Logf("%s took %s", step, elapsed)
	if elapsed >= time.Second {
		t.Errorf("%s took %s, want < 1s", step, elapsed)
	}
}

func TestV2US5NotifyDeliveryStalledReceiver(t *testing.T) {
	f, pinned, upstream := us5V2Fixture(t, us1BuildCLI(t))
	entered, release := make(chan struct{}, 1), make(chan struct{})
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		entered <- struct{}{}
		<-release
	}))
	t.Cleanup(stalled.Close)
	t.Cleanup(func() { close(release) })
	channel := us5V2Channel(t, f, 1, "stalled-webhook", stalled.URL)
	channel.TimeoutMS = 30000
	us5V2NotifyConfig(t, f, []notify.ChannelConfig{channel}, us5V2Rule(channel.Name, us5V2IncidentType))

	daemon := v2MihomoStartDaemon(t, f)
	first := f.apply(1, 0)
	process := f.record()
	proxy, err := url.Parse(us1RouteURL(pinned))
	us1Must(t, err)
	streamCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, "http://upstream.invalid/stream", nil)
	us1Must(t, err)
	upstream.chunks <- "start\n"
	stream, err := client.Do(req)
	us1Must(t, err)
	defer stream.Body.Close()
	marker := make([]byte, len("start\n"))
	_, err = io.ReadFull(stream.Body, marker)
	us1Must(t, err)
	if stream.StatusCode != http.StatusOK || string(marker) != "start\n" || upstream.streams.Load() != 1 {
		t.Fatal("initial stream did not traverse the pinned Mihomo exit")
	}

	var before meter.UsageResponse
	v2MihomoEventually(t, "initial stream metering", func() bool {
		before = v2MihomoLiveUsage(t, f)
		return before.CommitSeq != nil && before.Totals.DownloadBytes >= int64(len(marker))
	})
	us5V2BreakSubscription(t, f)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("operational alert did not reach the stalled receiver")
	}
	events := us5V2Events(t, f, us5V2IncidentType)
	if len(events) != 1 || us5V2Delivery(t, events[0], channel.Name).Status != "in_flight" {
		t.Fatalf("operational delivery did not remain in flight: %+v", events)
	}

	payload := strings.Repeat("notification-stall-traffic\n", 1024)
	start := time.Now()
	timer := time.AfterFunc(time.Second, cancel)
	upstream.chunks <- payload
	body := make([]byte, len(payload))
	_, err = io.ReadFull(stream.Body, body)
	timer.Stop()
	us5V2UnderSecond(t, "ongoing proxied forwarding", start)
	us1Must(t, err)
	if string(body) != payload {
		t.Fatal("proxied stream payload changed during delivery")
	}
	usageCtx, cancelUsage := context.WithDeadline(t.Context(), start.Add(time.Second))
	defer cancelUsage()
	for {
		resp, err := f.request(usageCtx, http.MethodGet, "/v1/usage?window=day&by=summary", nil)
		us1Must(t, err)
		var reply us1RPC
		err = json.NewDecoder(resp.Body).Decode(&reply)
		resp.Body.Close()
		us1Must(t, err)
		if resp.StatusCode != http.StatusOK || reply.Error != nil {
			t.Fatalf("live usage returned HTTP %d: %+v", resp.StatusCode, reply.Error)
		}
		after := us5V2Decode[meter.UsageResponse](t, reply.Data)
		if after.CommitSeq != nil && *after.CommitSeq > *before.CommitSeq &&
			after.Totals.DownloadBytes-before.Totals.DownloadBytes >= int64(len(payload)) {
			us5V2UnderSecond(t, "committed metering progress in GET /v1/usage", start)
			break
		}
		select {
		case <-usageCtx.Done():
			t.Fatalf("GET /v1/usage did not commit the forwarded bytes within 1s (before=%+v after=%+v)", before.Totals, after.Totals)
		case <-time.After(10 * time.Millisecond):
		}
	}

	f.cfg.Core.LogLevel = "info"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	start = time.Now()
	published := f.apply(0, 1)
	us5V2UnderSecond(t, "live hoopa apply publication", start)
	if published.SnapshotID == first.SnapshotID || published.Generation <= first.Generation ||
		f.record().ProcessIdentity != process.ProcessIdentity {
		t.Fatalf("live publication did not advance on the existing core: %+v", published)
	}

	start = time.Now()
	status := us5V2Decode[struct {
		ActiveSnapshotID string `json:"active_snapshot_id"`
		Generation       uint64 `json:"generation"`
	}](t, f.cliJSON(0, "status").Data)
	us5V2UnderSecond(t, "interactive hoopa status --json", start)
	if status.ActiveSnapshotID != published.SnapshotID || status.Generation != published.Generation {
		t.Fatalf("status does not reflect live publication: %+v", status)
	}
	if got := us5V2Delivery(t, us5V2Show(t, f, events[0].EventID).Event, channel.Name); got.Status != "in_flight" {
		t.Fatalf("webhook settled before shutdown: %+v", got)
	}

	start = time.Now()
	f.cliJSON(0, "daemon", "stop")
	select {
	case <-daemon.done:
		us1Must(t, daemon.err)
		us5V2UnderSecond(t, "clean daemon shutdown", start)
	case <-time.After(time.Until(start.Add(time.Second))):
		t.Fatal("clean daemon shutdown exceeded 1s with a stalled webhook")
	}
}

type us5V2Receiver struct {
	mu       sync.Mutex
	receipts []notify.RenderEvent
}

func (r *us5V2Receiver) record(t *testing.T, w http.ResponseWriter, request *http.Request) (notify.RenderEvent, int) {
	t.Helper()
	var event notify.RenderEvent
	body, err := io.ReadAll(request.Body)
	if err != nil || json.Unmarshal(body, &event) != nil || request.Method != http.MethodPost ||
		notify.ValidateEventID(event.EventID) != nil || event.DiagnosticCommand == "" ||
		event.DoctorCommand == "" || event.ScopeName == "" || event.Summary == "" ||
		len(event.Context) == 0 {
		t.Error("webhook received an incomplete operational POST")
		http.Error(w, "invalid event", http.StatusBadRequest)
		return event, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.receipts = append(r.receipts, event)
	return event, len(r.receipts)
}

func (r *us5V2Receiver) assertIDs(t *testing.T, want ...string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var got []string
	for _, receipt := range r.receipts {
		got = append(got, receipt.EventID)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("webhook receipt IDs = %v, want %v in order", got, want)
	}
}

func us5V2SingleOpening(t *testing.T, f *us1Fixture) notify.EventWithDeliveries {
	t.Helper()
	events := us5V2Events(t, f, us5V2IncidentType)
	if len(events) != 1 || events[0].Transition != "opened" || events[0].OccurrenceID == nil {
		t.Fatalf("expected exactly one opening and no recovery: %+v", events)
	}
	return events[0]
}

func us5V2IncidentPair(t *testing.T, f *us1Fixture, openingID string) notify.EventWithDeliveries {
	t.Helper()
	return us5V2EventPairForKind(t, f, us5V2IncidentType, openingID)
}

func us5V2EventPairForKind(t *testing.T, f *us1Fixture, kind, openingID string) notify.EventWithDeliveries {
	t.Helper()
	events := us5V2Events(t, f, kind)
	if len(events) != 2 || events[0].EventID != openingID || events[0].Transition != "opened" ||
		events[1].Transition != "recovered" || events[1].EventID == openingID ||
		events[0].EventSeq >= events[1].EventSeq || events[0].OccurrenceID == nil ||
		events[1].OccurrenceID == nil || *events[0].OccurrenceID != *events[1].OccurrenceID {
		t.Fatalf("expected one opening and one recovery for %s in order: %+v", openingID, events)
	}
	detail := us5V2Show(t, f, events[1].EventID)
	if detail.Incident == nil || detail.Incident.State != "resolved" || detail.Incident.ResolvedAt == nil {
		t.Fatalf("recovery did not resolve the original incident: %+v", detail.Incident)
	}
	return events[1]
}

func us5V2AwaitDelivery(t *testing.T, f *us1Fixture, eventID, channel, status string) notify.DeliverySummary {
	t.Helper()
	var found notify.DeliverySummary
	v2MihomoEventually(t, fmt.Sprintf("%s delivery %s to reach %s", channel, eventID, status), func() bool {
		found = us5V2Delivery(t, us5V2Show(t, f, eventID).Event, channel)
		return found.Status == status
	})
	return found
}

func TestV2US5NotifyDeliveryAutomaticRollback(t *testing.T) {
	f, pinned, _ := us5V2Fixture(t, us1BuildCLI(t))
	var received us5V2Receiver
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		event, _ := received.record(t, w, r)
		if event.EventType != "apply_rolled_back" || event.Transition != "completed" || event.Severity != "warning" {
			t.Errorf("unexpected rollback webhook event: %+v", event)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(webhook.Close)
	channel := us5V2Channel(t, f, 1, "rollback-webhook", webhook.URL)
	us5V2NotifyConfig(t, f, []notify.ChannelConfig{channel}, us5V2Rule(channel.Name, "apply_rolled_back", "recovery"))

	daemon := v2MihomoStartDaemon(t, f)
	first := f.apply(1, 0)

	held, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer held.Close()
	occupied := us1Route("occupied", route.Pinned, "127.0.0.1", uint16(held.Addr().(*net.TCPAddr).Port), "fixture::local")
	f.routes(pinned, occupied)
	reply := f.cliJSON(7, "apply")
	if reply.Error == nil || reply.Error.Code != "apply_rolled_back" {
		t.Fatalf("live apply did not automatically roll back: %+v", reply.Error)
	}
	receipt, err := store.ReadApplyLastRecord(f.state)
	us1Must(t, err)
	after, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(t, err)
	if receipt == nil || receipt.Outcome != "rolled_back" || receipt.Reloads != 2 ||
		after.ActiveSnapshotID != first.SnapshotID || after.CoreHealth != "healthy" {
		t.Fatalf("automatic rollback did not restore the healthy active snapshot: receipt=%+v state=%+v", receipt, after)
	}
	f.routes(pinned)
	us1Get(t, us1RouteURL(pinned), "http://upstream.invalid/rollback", "us5-upstream")

	assertCompleted := func() string {
		t.Helper()
		events := us5V2Events(t, f, "apply_rolled_back")
		if len(events) != 1 || events[0].Transition != "completed" || events[0].Severity != "warning" {
			t.Fatalf("want one completed rollback warning and no recovery: %+v", events)
		}
		detail := us5V2Show(t, f, events[0].EventID)
		if detail.Incident == nil || detail.Incident.State != "completed" || detail.Incident.OccurrenceCount != 1 {
			t.Fatalf("rollback incident was not terminal at creation: %+v", detail.Incident)
		}
		return events[0].EventID
	}
	id := assertCompleted()
	us5V2AwaitDelivery(t, f, id, channel.Name, "confirmed")
	daemon.stop(t, f)
	daemon = v2MihomoStartDaemon(t, f)
	if got := assertCompleted(); got != id {
		t.Fatalf("restart changed rollback event ID from %s to %s", id, got)
	}
	explicit := us5V2Decode[rollbackResult](t, f.cliJSON(0, "rollback").Data)
	if explicit.Operation != "rollback" || explicit.Outcome != "rolled_back" ||
		explicit.SnapshotID != after.LKGSnapshotID || explicit.Generation <= after.Generation {
		t.Fatalf("explicit rollback did not settle on the last known good snapshot: %+v", explicit)
	}
	if got := assertCompleted(); got != id {
		t.Fatalf("explicit rollback changed automatic event ID from %s to %s", id, got)
	}
	daemon.stop(t, f)
	received.assertIDs(t, id)
}

func TestV2US5NotifyDeliveryRestartOrdering(t *testing.T) {
	f, _, upstream := us5V2Fixture(t, us1BuildCLI(t))
	var received us5V2Receiver
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.record(t, w, r)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(webhook.Close)
	channel := us5V2Channel(t, f, 1, "ordered-webhook", webhook.URL)
	us5V2NotifyConfig(t, f, []notify.ChannelConfig{channel}, us5V2Rule(channel.Name, us5V2IncidentType, "recovery"))

	daemon := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	us5V2BreakSubscription(t, f)
	opening := us5V2SingleOpening(t, f)
	us5V2AwaitDelivery(t, f, opening.EventID, channel.Name, "confirmed")
	daemon.stop(t, f)

	daemon = v2MihomoStartDaemon(t, f)
	if after := us5V2SingleOpening(t, f); after.EventID != opening.EventID {
		t.Fatalf("mid-incident restart changed the opening: %+v", after)
	}
	received.assertIDs(t, opening.EventID)
	us5V2Subscription(t, f, upstream)
	us5V2Refresh(t, f, false)
	recovery := us5V2IncidentPair(t, f, opening.EventID)
	us5V2AwaitDelivery(t, f, recovery.EventID, channel.Name, "confirmed")
	daemon.stop(t, f)

	daemon = v2MihomoStartDaemon(t, f)
	if after := us5V2IncidentPair(t, f, opening.EventID); after.EventID != recovery.EventID {
		t.Fatalf("restart changed the recovery: %+v", after)
	}
	daemon.stop(t, f)
	received.assertIDs(t, opening.EventID, recovery.EventID)
}

func TestV2US5NotifyDeliveryEscalationSignedRestart(t *testing.T) {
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
	ports := us1Ports(t, 2)
	routeA := us1Route("a", route.Pinned, "127.0.0.1", ports[0], "fixture::node-a")
	f.routes(routeA)

	const secret = "fixture-escalation-signing-private-value"
	const token = "fixture-escalation-token"
	var genericReceipts, signedReceipts us5V2Receiver
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, count := genericReceipts.record(t, w, r); count != 0 {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(webhook.Close)
	dingtalk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		stamp := query.Get("timestamp")
		ms, err := strconv.ParseInt(stamp, 10, 64)
		age := time.Since(time.UnixMilli(ms))
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = io.WriteString(mac, stamp+"\n"+secret)
		signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		var body struct {
			MsgType  string `json:"msgtype"`
			Markdown struct {
				Text string `json:"text"`
			} `json:"markdown"`
		}
		if r.Method != http.MethodPost || query.Get("access_token") != token ||
			err != nil || age < -time.Second || age > 30*time.Second ||
			!hmac.Equal([]byte(query.Get("sign")), []byte(signature)) ||
			!strings.Contains(r.URL.RawQuery, "sign="+url.QueryEscape(signature)) ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body.MsgType != "markdown" {
			t.Error("invalid signed DingTalk outage POST")
			http.Error(w, "invalid signature or payload", http.StatusBadRequest)
			return
		}
		_, after, found := strings.Cut(body.Markdown.Text, "\nEvent ID: ")
		id, _, _ := strings.Cut(after, "\n")
		if !found || notify.ValidateEventID(id) != nil {
			t.Error("signed outage payload is missing its event ID")
			http.Error(w, "invalid event", http.StatusBadRequest)
			return
		}
		signedReceipts.mu.Lock()
		signedReceipts.receipts = append(signedReceipts.receipts, notify.RenderEvent{EventID: id})
		signedReceipts.mu.Unlock()
		io.WriteString(w, `{"errcode":0}`)
	}))
	t.Cleanup(dingtalk.Close)
	generic := us5V2Channel(t, f, 1, "generic", webhook.URL)
	signed := us5V2Channel(t, f, 2, "signed-dingtalk", dingtalk.URL+"/robot/send?access_token="+token)
	signed.Type, signed.Preset = "dingtalk", ""
	signed.SecretFile = filepath.Join(f.paths.ConfigDir, "dingtalk.secret")
	us1Must(t, f.input.WriteFileAtomic("dingtalk.secret", []byte(secret), 0600))
	channels := []notify.ChannelConfig{generic, signed}
	rule := us5V2Rule(generic.Name, "route_outage", "subscription_outage", "recovery")
	rule.Channels = append(rule.Channels, signed.Name)
	us5V2NotifyConfig(t, f, channels, rule)

	d := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	db := us4V2Telemetry(t, f)
	check := func() meter.OutageRoundRecord {
		t.Helper()
		out := f.api(http.MethodPost, us4V2CheckPath, healthCheckRequest{Outage: true}, http.StatusOK)
		return us4V2ManualRound(t, db, out, "completed", "ok", "completed", targets)
	}
	twice := func() {
		t.Helper()
		firstFailure := check()
		ended, err := meter.ParseTimestamp(*firstFailure.CompletedAt)
		us1Must(t, err)
		time.Sleep(time.Until(ended.Add(reprobeSec * time.Second)))
		check()
	}
	eventID := func(kind, transition string) string {
		t.Helper()
		var found []string
		for _, e := range us5V2Events(t, f, kind) {
			if e.Transition == transition {
				found = append(found, e.EventID)
			}
		}
		if len(found) != 1 {
			t.Fatalf("found %d %s %s events, want 1", len(found), kind, transition)
		}
		return found[0]
	}
	checkConfirmed := func(id string) {
		t.Helper()
		for _, ch := range channels {
			status := http.StatusNoContent
			if ch.Type == "dingtalk" {
				status = http.StatusOK
			}
			got := us5V2AwaitDelivery(t, f, id, ch.Name, "confirmed")
			if got.AttemptCount != 1 || got.LastHTTPStatus == nil || *got.LastHTTPStatus != status {
				t.Fatalf("%s delivery acknowledgement = %+v", ch.Name, got)
			}
		}
	}

	twice()
	routeOpening := eventID("route_outage", "opened")
	checkConfirmed(routeOpening)
	f.routes(routeA, us1Route("b", route.Pinned, "127.0.0.1", ports[1]))
	f.apply(0, 1)
	twice()
	subOpening := eventID("subscription_outage", "opened")
	checkConfirmed(subOpening)
	routeDetail, subDetail := us5V2Show(t, f, routeOpening), us5V2Show(t, f, subOpening)
	if routeDetail.Incident == nil || subDetail.Incident == nil || routeDetail.Incident.State != "superseded" ||
		routeDetail.Incident.SupersededByOccurrenceID == nil ||
		*routeDetail.Incident.SupersededByOccurrenceID != subDetail.Incident.OccurrenceID {
		t.Fatalf("opening did not supersede the route with its subscription: %+v %+v", routeDetail.Incident, subDetail.Incident)
	}

	// Hold only recovery rows at enqueue time. They must survive restart
	// without the worker claiming them or either receiver seeing a POST.
	path := url.URL{Scheme: "file", Path: filepath.Join(f.paths.StateDir, meter.TelemetryDBFile)}
	controlDB, err := sql.Open("sqlite", path.String()+"?mode=rw&_pragma=busy_timeout(5000)")
	us1Must(t, err)
	defer controlDB.Close()
	_, err = controlDB.Exec(`
		CREATE TRIGGER hold_fixture_recovery AFTER INSERT ON channel_deliveries
		WHEN (SELECT transition FROM events WHERE event_id = NEW.event_id) = 'recovered'
		BEGIN
			UPDATE channel_deliveries SET next_attempt_at = '9999-01-01T00:00:00.000000000Z'
			WHERE delivery_id = NEW.delivery_id;
		END`)
	us1Must(t, err)
	nodeB.stall.Store(false)
	check()
	recovery := us5V2EventPairForKind(t, f, "subscription_outage", subOpening)
	for _, ch := range channels {
		if got := us5V2Delivery(t, recovery, ch.Name); got.Status != "pending" || got.AttemptCount != 0 {
			t.Fatalf("%s recovery was dispatched before daemon restart: %+v", ch.Name, got)
		}
	}
	genericReceipts.assertIDs(t, routeOpening, subOpening)
	signedReceipts.assertIDs(t, routeOpening, subOpening)
	d.stop(t, f)
	d = v2MihomoStartDaemon(t, f)
	if got := us5V2EventPairForKind(t, f, "subscription_outage", subOpening); got.EventID != recovery.EventID {
		t.Fatalf("restart changed the committed recovery ID: %s -> %s", recovery.EventID, got.EventID)
	}
	_, err = controlDB.Exec("DROP TRIGGER hold_fixture_recovery")
	us1Must(t, err)
	_, err = controlDB.Exec("UPDATE channel_deliveries SET next_attempt_at = ? WHERE event_id = ? AND status = 'pending'",
		meter.FormatTimestamp(time.Now().UTC()), recovery.EventID)
	us1Must(t, err)
	checkConfirmed(recovery.EventID)
	check()
	if n := us4V2Count(t, db, `SELECT COUNT(*) FROM events WHERE event_type = 'route_outage' AND transition = 'recovered'`); n != 0 ||
		us4V2Count(t, db, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'") != 1 ||
		us4V2Count(t, db, "SELECT COUNT(*) FROM channel_deliveries") != 6 {
		t.Fatal("outage escalation generated extra events or deliveries")
	}
	d.stop(t, f)
	genericReceipts.assertIDs(t, routeOpening, subOpening, recovery.EventID)
	signedReceipts.assertIDs(t, routeOpening, subOpening, recovery.EventID)
}

func TestV2US5NotifyDeliveryAcknowledgedCrashAndDroppedReply(t *testing.T) {
	binary := us1BuildCLI(t)
	t.Run("stable-id-across-dropped-replies", func(t *testing.T) {
		us5V2AcknowledgedCrash(t, binary, 3, "indeterminate_ack")
	})
	t.Run("crashed-final-claim", func(t *testing.T) {
		us5V2AcknowledgedCrash(t, binary, 1, "claim_expired_or_crashed")
	})
}

func us5V2AcknowledgedCrash(t *testing.T, binary string, maxAttempts int, lastError string) {
	t.Helper()
	f, _, upstream := us5V2Fixture(t, binary)
	var received us5V2Receiver
	ack := make(chan struct{})
	ackRead := make(chan error, 1)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		event, attempt := received.record(t, w, r)
		if event.Transition == "recovered" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack operational receiver: %v", err)
			return
		}
		defer conn.Close()
		if attempt > 1 {
			// The complete POST was accepted and recorded. Drop its reply.
			return
		}
		select {
		case <-ack:
		case <-t.Context().Done():
			return
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = io.WriteString(stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		if err == nil {
			err = stream.Flush()
		}
		if err == nil {
			// Connection: close lets the receiver observe the sender finish
			// reading the acknowledgement without exposing a production hook.
			_, err = stream.ReadByte()
		}
		ackRead <- err
	}))
	t.Cleanup(webhook.Close)
	channel := us5V2Channel(t, f, 1, "crash-webhook", webhook.URL)
	channel.MaxAttempts, channel.TimeoutMS = maxAttempts, 15000
	us5V2NotifyConfig(t, f, []notify.ChannelConfig{channel}, us5V2Rule(channel.Name, us5V2IncidentType, "recovery"))

	daemon := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	readDB := us4V2Telemetry(t, f)
	us5V2BreakSubscription(t, f)
	opening := us5V2SingleOpening(t, f)
	v2MihomoEventually(t, "receiver accepts the opening", func() bool {
		received.mu.Lock()
		defer received.mu.Unlock()
		return len(received.receipts) == 1
	})
	us5V2Subscription(t, f, upstream)
	us5V2Refresh(t, f, false)
	recovery := us5V2IncidentPair(t, f, opening.EventID)
	if got := us5V2Delivery(t, recovery, channel.Name); got.Status != "pending" || got.AttemptCount != 0 {
		t.Fatalf("recovery overtook the blocked opening: %+v", got)
	}
	received.assertIDs(t, opening.EventID)

	path := url.URL{Scheme: "file", Path: filepath.Join(f.paths.StateDir, meter.TelemetryDBFile)}
	db, err := sql.Open("sqlite", path.String()+"?mode=rw&_pragma=busy_timeout(3000)")
	us1Must(t, err)
	defer db.Close()
	lock, err := db.Conn(t.Context())
	us1Must(t, err)
	defer lock.Close()
	// Let the real sender consume the acknowledgement while an independent
	// SQLite writer prevents the daemon from committing its completion.
	_, err = lock.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	us1Must(t, err)
	defer lock.ExecContext(context.Background(), "ROLLBACK")
	close(ack)
	select {
	case err := <-ackRead:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("sender did not close after reading the acknowledgement: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for the acknowledged connection to close")
	}
	var status string
	var attempts int
	us1Must(t, lock.QueryRowContext(t.Context(),
		"SELECT status, attempt_count FROM channel_deliveries WHERE event_id = ? AND channel_name = ?",
		opening.EventID, channel.Name).Scan(&status, &attempts))
	if status != "in_flight" || attempts != 1 {
		t.Fatalf("expected acknowledgement before first claim commit, got %s attempt %d", status, attempts)
	}
	daemon.kill(t)
	_, err = lock.ExecContext(t.Context(), "ROLLBACK")
	us1Must(t, err)

	daemon = v2MihomoStartDaemon(t, f)
	settled := us5V2AwaitDelivery(t, f, opening.EventID, channel.Name, "unconfirmed")
	if !us5V2DeliveryAmbiguous(t, readDB, opening.EventID, channel.Name) || settled.AttemptCount != maxAttempts || settled.MaxAttempts != maxAttempts ||
		settled.CompletedAt == nil || settled.LastHTTPStatus != nil || settled.LastError != lastError {
		t.Fatalf("crashed opening and dropped replies did not settle at the retry bound: %+v", settled)
	}
	if got := us5V2IncidentPair(t, f, opening.EventID); got.EventID != recovery.EventID {
		t.Fatalf("replayed pending recovery under a different ID: %+v", got)
	}
	us5V2AwaitDelivery(t, f, recovery.EventID, channel.Name, "confirmed")
	daemon.stop(t, f)
	want := append(slices.Repeat([]string{opening.EventID}, maxAttempts), recovery.EventID)
	received.assertIDs(t, want...)
}

func TestV2US5NotifyDeliverySecretRotation(t *testing.T) {
	binary := us1BuildCLI(t)
	t.Run("after-indeterminate-reply", func(t *testing.T) {
		us5V2SecretRotation(t, binary, false)
	})
	t.Run("during-dispatch", func(t *testing.T) {
		us5V2SecretRotation(t, binary, true)
	})
}

func us5V2SecretRotation(t *testing.T, binary string, duringDispatch bool) {
	t.Helper()
	f, _, upstream := us5V2Fixture(t, binary)
	var received us5V2Receiver
	firstAccepted, dropReply := make(chan struct{}), make(chan struct{})
	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, attempt := received.record(t, w, r)
		if attempt == 1 {
			close(firstAccepted)
			select {
			case <-dropReply:
			case <-t.Context().Done():
				return
			}
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("drop reply: %v", err)
			return
		}
		_ = conn.Close()
	}))
	t.Cleanup(original.Close)
	var rotatedConnections atomic.Int32
	rotated := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rotated.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			rotatedConnections.Add(1)
		}
	}
	rotated.Start()
	t.Cleanup(rotated.Close)
	channel := us5V2Channel(t, f, 1, "rotated-webhook", original.URL)
	channel.MaxAttempts = 3
	us5V2NotifyConfig(t, f, []notify.ChannelConfig{channel}, us5V2Rule(channel.Name, us5V2IncidentType, "recovery"))

	daemon := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	readDB := us4V2Telemetry(t, f)
	us5V2BreakSubscription(t, f)
	opening := us5V2SingleOpening(t, f)
	select {
	case <-firstAccepted:
	case <-time.After(5 * time.Second):
		t.Fatal("original receiver did not accept the opening")
	}
	if duringDispatch {
		got := us5V2Delivery(t, us5V2Show(t, f, opening.EventID).Event, channel.Name)
		if got.Status != "in_flight" || got.AttemptCount != 1 {
			t.Fatalf("expected initial dispatch in flight before rotation: %+v", got)
		}
	} else {
		close(dropReply)
		v2MihomoEventually(t, "first indeterminate attempt commits before rotation", func() bool {
			got := us5V2Delivery(t, us5V2Show(t, f, opening.EventID).Event, channel.Name)
			return got.Status == "pending" && got.AttemptCount == 1 && us5V2DeliveryAmbiguous(t, readDB, opening.EventID, channel.Name)
		})
	}
	us1Must(t, f.input.WriteFileAtomic(filepath.Base(channel.URLFile), []byte(rotated.URL+"\n"), 0600))
	if duringDispatch {
		close(dropReply)
	} else {
		daemon.stop(t, f)
		daemon = v2MihomoStartDaemon(t, f)
	}

	settled := us5V2AwaitDelivery(t, f, opening.EventID, channel.Name, "unconfirmed")
	if !us5V2DeliveryAmbiguous(t, readDB, opening.EventID, channel.Name) || settled.LastError != "channel_secret_changed_after_enqueue" ||
		settled.AttemptCount != 2 || settled.CompletedAt == nil {
		t.Fatalf("rotation did not preserve prior ambiguity: %+v", settled)
	}
	us5V2Subscription(t, f, upstream)
	us5V2Refresh(t, f, false)
	recovery := us5V2IncidentPair(t, f, opening.EventID)
	got := us5V2AwaitDelivery(t, f, recovery.EventID, channel.Name, "failed")
	if us5V2DeliveryAmbiguous(t, readDB, recovery.EventID, channel.Name) || got.LastError != "channel_secret_changed_after_enqueue" {
		t.Fatalf("recovery failed to retain the opening recipient's fingerprint: %+v", got)
	}
	daemon.stop(t, f)
	received.assertIDs(t, opening.EventID)
	if got := rotatedConnections.Load(); got != 0 {
		t.Fatalf("delivery opened %d connections to the rotated webhook, want zero", got)
	}
}

func TestV2US5NotifyDeliveryDeepHistory(t *testing.T) {
	f, _, _ := us5V2Fixture(t, us1BuildCLI(t))
	const count, limit = 537, 50
	ctx := t.Context()
	old := time.Now().Add(-24 * time.Hour)
	ids := make([]string, 0, count)
	func() {
		db, err := meter.Open(ctx, f.state)
		us1Must(t, err)
		defer func() { us1Must(t, db.Close()) }()
		tx, err := db.WriterDB().BeginTx(ctx, nil)
		us1Must(t, err)
		defer tx.Rollback()
		for i := range count {
			recorded, err := notify.RecordTestEventTx(ctx, tx, notify.TestEventInput{
				Summary: "Historical fixture event", CreatedAt: old.Add(time.Duration(i) * time.Second),
			})
			us1Must(t, err)
			ids = append(ids, recorded.EventID)
		}
		_, err = meter.BumpCommitSeqTx(ctx, tx, &old, true)
		us1Must(t, err)
		us1Must(t, tx.Commit())
		db.MarkDirty()
		us1Must(t, db.PublishReadOnlySnapshot(ctx, meter.PublishOptions{TruncateWAL: true}))
	}()

	daemon := v2MihomoStartDaemon(t, f)
	f.apply(1, 0)
	var cursor uint64
	pages := 0
	for offset := 0; offset < count; {
		reply := f.cliJSON(0, "events", "list", "--limit", "50", "--after-seq", strconv.FormatUint(cursor, 10))
		page := us5V2Decode[notify.EventListResponse](t, reply.Data)
		wantSize := min(limit, count-offset)
		if len(page.Events) != wantSize || page.HasMore != (offset+wantSize < count) {
			t.Fatalf("page from %d: size=%d has_more=%t, want %d and %t",
				cursor, len(page.Events), page.HasMore, wantSize, offset+wantSize < count)
		}
		for i, event := range page.Events {
			if event.EventSeq <= cursor || event.EventID != ids[offset+i] {
				t.Fatalf("page skipped or duplicated historical event %d: seq=%d id=%s", offset+i, event.EventSeq, event.EventID)
			}
			cursor = event.EventSeq
		}
		if page.NextAfterSeq != cursor {
			t.Fatalf("next_after_seq=%d, want %d", page.NextAfterSeq, cursor)
		}
		offset += wantSize
		pages++
	}

	oldest := ids[0]
	assertOldest := func(source string, args ...string) {
		t.Helper()
		event := us5V2Decode[notify.EventDetailResponse](t, f.cliJSON(0, append([]string{"events", "show", oldest}, args...)...).Data)
		if event.Source != source || event.Event.EventID != oldest || event.Event.EventSeq != 1 || event.CommitSeq == nil {
			t.Fatalf("events show did not return the oldest retained event from %s: %+v", source, event)
		}
	}
	assertOldest("live_daemon")
	for _, tc := range []struct {
		id, code, reason string
		httpStatus, exit int
	}{
		{"short", "invalid_request", "invalid_event_id", 400, 2},
		{"missing_event_fixture", "not_found", "event_not_found", 404, 3},
	} {
		for _, reply := range []us1RPC{
			f.api(http.MethodGet, "/v1/events/"+tc.id, nil, tc.httpStatus),
			f.cliJSON(tc.exit, "events", "show", tc.id),
		} {
			if reply.Error == nil || reply.Error.Code != tc.code || reply.Error.Details["reason"] != tc.reason {
				t.Fatalf("invalid event lookup contract for %q: %+v", tc.id, reply.Error)
			}
		}
	}
	daemon.stop(t, f)

	us5V2AuditHome(t, f, nil)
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
	assertOldest("offline_snapshot", "--offline")
	var mutations [4096]byte
	if n, err := unix.Read(fd, mutations[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("offline event lookup wrote under --home: inotify read %d bytes, error %v", n, err)
	}
	t.Logf("walked %d events over %d pages and found the oldest online and offline with zero filesystem mutations", count, pages)
}

func us5V2AuditHome(t *testing.T, f *us1Fixture, secrets []string) {
	t.Helper()
	coreHome := filepath.Join(f.paths.StateDir, core.HomeDir)
	var dirs, files int
	us1Must(t, filepath.WalkDir(f.home, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		var want fs.FileMode
		switch {
		case entry.IsDir():
			dirs++
			want = fs.ModeDir | 0700
			if path == coreHome {
				// Mihomo's provisioned data-plane home is deliberately read-only.
				want = fs.ModeDir | 0500
			}
		case info.Mode().IsRegular():
			files++
			want = 0600
			if filepath.Dir(path) == coreHome {
				want = 0400
			}
		default:
			return fmt.Errorf("unexpected filesystem entry %s with mode %v", path, info.Mode())
		}
		if info.Mode() != want {
			t.Errorf("%s has mode %v, want %v", path, info.Mode(), want)
		}
		if info.Mode().IsRegular() && len(secrets) != 0 &&
			(strings.HasSuffix(path, ".log") || strings.HasSuffix(path, ".log.1")) {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			us5V2NoSecrets(t, filepath.Base(path), raw, secrets)
		}
		return nil
	}))
	t.Logf("audited permissions on %d directories and %d files under --home", dirs, files)
}
