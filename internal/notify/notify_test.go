package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const customFixtureTemplate = `{"id":{{event_id}},"type":{{event_type}},"scope":{{scope_name}},"summary":{{summary}},"context":{{context}},"check":{{diagnostic_command}},"doctor":{{doctor_command}}}`

func notifyFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "v2", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func fixtureChannel(t *testing.T, endpoint, channelType string) ChannelConfig {
	t.Helper()
	path := filepath.Join(canonicalTempDir(t), "webhook-url")
	writeNotifyFile(t, path, endpoint)
	enabled := true
	return ChannelConfig{
		Name: "ops", InstanceID: strings.Repeat("1", 32), Type: channelType, Enabled: &enabled,
		URLFile: path, AllowInsecureLoopback: true, Fetch: store.FetchConfig{Mode: "direct"},
		TimeoutMS: 1000, MaxAttempts: 1, MaxPendingDeliveries: 16,
	}
}

func writeNotifyFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func freezeNotifyTarget(t *testing.T, ch ChannelConfig) FrozenTarget {
	t.Helper()
	target, err := PrepareFrozenTarget(ch)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func notifyTx(t *testing.T, s *meter.Store, body func(*sql.Tx)) {
	t.Helper()
	tx, err := s.WriterDB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	body(tx)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestV2UnitNotifyConfig(t *testing.T) {
	valid := string(notifyFixture(t, "notify-valid.yaml"))
	cfg, err := ParseNotifyConfig([]byte(valid))
	if err != nil || len(cfg.Channels) != 4 || len(cfg.Rules) != 1 || cfg.Channels[0].IsEnabled() {
		t.Fatalf("valid config = %+v, %v", cfg, err)
	}
	for _, tc := range []struct{ name, content string }{
		{"inline", string(notifyFixture(t, "notify-invalid-inline.yaml"))},
		{"reserved", string(notifyFixture(t, "notify-invalid-refs.yaml"))},
		{"duplicate-channel", strings.Replace(valid, "name: tg-alerts", "name: feishu-alerts", 1)},
		{"duplicate-instance", strings.Replace(valid, "e3f4a5b6c7d8091a2b3c4d5e6f7a8b9c", cfg.Channels[1].InstanceID, 1)},
		{"dangling-rule", strings.Replace(valid, "      - custom-hook", "      - missing", 1)},
		{"unsupported-applications", strings.Replace(valid, "    routes: []", "    applications: [demo]", 1)},
		{"telegram-missing-chat", strings.Replace(valid, "    chat_id:", "    # chat_id:", 1)},
		{"dingtalk-preset", strings.Replace(valid, "    type: dingtalk", "    type: dingtalk\n    preset: generic", 1)},
		{"webhook-signing-secret", strings.Replace(valid, "    preset: feishu", "    preset: feishu\n    secret_file: /fixture/secret", 1)},
		{"duplicate-json-key", strings.Replace(valid, `"type":{{event_type}}`, `"id":{{event_type}}`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseNotifyConfig([]byte(tc.content)); !errors.Is(err, store.ErrValidation) {
				t.Fatalf("wanted validation error, got %v", err)
			}
		})
	}
	for _, placeholder := range []string{"event_id", "scope_name", "summary", "context", "diagnostic_command", "doctor_command"} {
		t.Run("missing-"+placeholder, func(t *testing.T) {
			in := strings.Replace(valid, "{{"+placeholder+"}}", "null", 1)
			if _, err := ParseNotifyConfig([]byte(in)); !errors.Is(err, store.ErrValidation) {
				t.Fatalf("wanted validation error, got %v", err)
			}
		})
	}

	root, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "config"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cfgFile := filepath.Join(root.Path(), NotifyConfigFile)
	writeNotifyFile(t, cfgFile, "schema_version: v1\nchannels: []\nrules: []\n")
	if cfg, exists, err := LoadNotifyConfig(root); err != nil || !exists || len(cfg.Channels) != 0 {
		t.Fatalf("empty config = %+v, %t, %v", cfg, exists, err)
	}
	if err := os.Chmod(cfgFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadNotifyConfig(root); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("permissive notify.yaml accepted: %v", err)
	}
	if _, err := LoadNotifyConfigResilient(root); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("resilient loader accepted permissive notify.yaml: %v", err)
	}
	if err := os.Chmod(cfgFile, 0600); err != nil {
		t.Fatal(err)
	}
	writeNotifyFile(t, cfgFile, "channels: [")
	if _, err := LoadNotifyConfigResilient(root); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("resilient loader accepted invalid YAML: %v", err)
	}
}

func TestV2UnitNotifySecretFiles(t *testing.T) {
	requests := make(chan http.Header, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ch := fixtureChannel(t, server.URL, "webhook")
	ch.HeadersFile = filepath.Join(filepath.Dir(ch.URLFile), "headers")
	writeNotifyFile(t, ch.HeadersFile, "X-First: &shared sample-value\nX-Second: *shared\n")
	target := freezeNotifyTarget(t, ch)

	// Rotation after verification but before opening the network client
	// must never change the URL or header bytes used by this attempt.
	build := func(fetch store.FetchConfig, timeout time.Duration) (*http.Client, error) {
		replacement := ch.URLFile + ".new"
		writeNotifyFile(t, replacement, server.URL+"/changed")
		if err := os.Rename(replacement, ch.URLFile); err != nil {
			return nil, err
		}
		writeNotifyFile(t, ch.HeadersFile, "X-First: changed\n")
		return (route.Fetcher{}).NewZeroRedirectHTTPClient(t.Context(), fetch, timeout)
	}
	if outcome := Send(t.Context(), target, RenderEvent{}, time.Now(), build); !outcome.Confirmed {
		t.Fatalf("verified bytes were lost: %+v", outcome)
	}
	header := <-requests
	if header.Get("X-First") != "sample-value" || header.Get("X-Second") != "sample-value" {
		t.Fatalf("header aliases or verified bytes lost: %v", header)
	}
	outcome := Send(t.Context(), target, RenderEvent{}, time.Now(), nil)
	if outcome.Status != "secret_changed" || outcome.Reason != "channel_secret_changed_after_enqueue" || outcome.WroteAnyByte || len(requests) != 0 {
		t.Fatalf("rotation after enqueue: %+v, requests %d", outcome, len(requests))
	}
	for _, bad := range []string{`X-First: &shared "bad\r\nvalue"
X-Second: *shared
`, "Host: example.invalid\n", "X-First: &number 1\nX-Second: *number\n"} {
		writeNotifyFile(t, ch.HeadersFile, bad)
		if _, err := PrepareFrozenTarget(ch); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("invalid header file accepted: %v", err)
		}
	}
	ch.HeadersFile = ""
	if err := os.Chmod(ch.URLFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareFrozenTarget(ch); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("permissive URL file accepted: %v", err)
	}
	if err := os.Chmod(ch.URLFile, 0600); err != nil {
		t.Fatal(err)
	}
	link, fifo := ch.URLFile+".link", ch.URLFile+".fifo"
	if err := os.Symlink(ch.URLFile, link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo} {
		ch.URLFile = path
		done := make(chan error, 1)
		go func(ch ChannelConfig) {
			_, err := PrepareFrozenTarget(ch)
			done <- err
		}(ch)
		select {
		case err := <-done:
			if !errors.Is(err, store.ErrValidation) {
				t.Fatalf("accepted %s: %v", filepath.Ext(path), err)
			}
		case <-time.After(time.Second):
			t.Fatalf("blocked opening %s", filepath.Ext(path))
		}
	}
}

func TestV2UnitNotifyPayloadGoldens(t *testing.T) {
	var ev RenderEvent
	if err := json.Unmarshal(notifyFixture(t, "golden/generic.json"), &ev); err != nil {
		t.Fatal(err)
	}
	for _, preset := range []string{"dingtalk", "generic", "feishu", "slack", "telegram", "custom"} {
		t.Run(preset, func(t *testing.T) {
			target := FrozenTarget{ChannelType: "webhook", Preset: preset, CustomBodyTemplate: customFixtureTemplate,
				TelegramChatID: "-1001234567890"}
			var want json.RawMessage
			if preset == "dingtalk" {
				target.ChannelType = "dingtalk"
				var vector struct {
					Payload json.RawMessage `json:"payload"`
				}
				if err := json.Unmarshal(notifyFixture(t, "golden/dingtalk-signed.json"), &vector); err != nil {
					t.Fatal(err)
				}
				want = vector.Payload
			} else {
				want = notifyFixture(t, "golden/"+preset+".json")
			}
			for attempt := 1; attempt <= 2; attempt++ {
				got, err := RenderPayload(target, ev)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(decodeNotifyJSON(t, got), decodeNotifyJSON(t, want)) {
					t.Fatalf("attempt %d payload mismatch\ngot: %s\nwant: %s", attempt, got, want)
				}
			}
		})
	}
}

func decodeNotifyJSON(t *testing.T, raw []byte) any {
	t.Helper()
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestV2UnitNotifyDingTalkSigning(t *testing.T) {
	now := time.UnixMilli(1764599460000)
	const base = "https://webhook.invalid/hook?timestamp=old&timestamp=older&sign=old&sign=older&keep=a&keep=b"
	raw, ms, sign, err := SignDingTalkURL(base, "unit-signing-key", now)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	const wantSign = "u4s6zh5ggnM89Dd1rtJWIXvjX6B6/cxdOOOL+MsXYRo="
	q := signed.Query()
	if ms != now.UnixMilli() || sign != wantSign || !reflect.DeepEqual(q, url.Values{
		"timestamp": {"1764599460000"}, "sign": {wantSign}, "keep": {"a", "b"},
	}) || !strings.Contains(signed.RawQuery, "sign="+url.QueryEscape(wantSign)) {
		t.Fatalf("unexpected signed URL %q", raw)
	}
}

func TestV2UnitNotifyRedirects(t *testing.T) {
	var followed atomic.Int32
	cross := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	defer cross.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			followed.Add(1)
			return
		}
		var code int
		if _, err := fmt.Sscan(r.URL.Query().Get("code"), &code); err != nil {
			t.Error(err)
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("location"), code)
	}))
	defer origin.Close()
	for status := 301; status <= 308; status++ {
		for _, destination := range []struct{ name, url string }{{"same", "/redirected"}, {"cross", cross.URL}} {
			t.Run(fmt.Sprintf("%d-%s", status, destination.name), func(t *testing.T) {
				query := url.Values{"code": {fmt.Sprint(status)}, "location": {destination.url}}
				target := freezeNotifyTarget(t, fixtureChannel(t, origin.URL+"?"+query.Encode(), "webhook"))
				outcome := Send(t.Context(), target, RenderEvent{}, time.Now(), nil)
				checkSendOutcome(t, outcome, "failed", "redirect_blocked", status, true, false)
			})
		}
	}
	if n := followed.Load(); n != 0 {
		t.Fatalf("followed %d redirects", n)
	}
}

func checkSendOutcome(t *testing.T, outcome SendOutcome, status, reason string, httpStatus int, wrote, ambiguous bool) {
	t.Helper()
	gotHTTPStatus := 0
	if outcome.HTTPStatus != nil {
		gotHTTPStatus = *outcome.HTTPStatus
	}
	if outcome.Status != status || outcome.Reason != reason || gotHTTPStatus != httpStatus ||
		outcome.WroteAnyByte != wrote || outcome.Ambiguous != ambiguous || outcome.Confirmed != (status == "confirmed") {
		t.Fatalf("got %+v (HTTP %d), want %s/%s HTTP %d wrote=%t ambiguous=%t",
			outcome, gotHTTPStatus, status, reason, httpStatus, wrote, ambiguous)
	}
}

type zeroWriteTLSConn struct{ net.Conn }

func (c zeroWriteTLSConn) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestV2UnitNotifyZeroByteTLSFailure(t *testing.T) {
	target := freezeNotifyTarget(t, fixtureChannel(t, "https://webhook.invalid/hook", "dingtalk"))
	build := func(store.FetchConfig, time.Duration) (*http.Client, error) {
		return &http.Client{Transport: &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				t.Cleanup(func() { server.Close() })
				return zeroWriteTLSConn{client}, nil
			},
		}}, nil
	}
	outcome := Send(t.Context(), target, RenderEvent{}, time.Now(), build)
	checkSendOutcome(t, outcome, "failed", "transport_error", 0, false, false)
}

func TestV2UnitNotifyAcknowledgements(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		status, reason string
		httpStatus     int
		ambiguous      bool
	}{
		{"truncated-503", "HTTP/1.1 503 Service Unavailable\r\n", "failed", "http_error", 503, false},
		{"truncated-200", "HTTP/1.1 200 OK\r\n", "unconfirmed", "indeterminate_ack", 200, true},
		{"truncated-body", "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{", "unconfirmed", "indeterminate_ack", 200, true},
		{"invalid-ack", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnull", "unconfirmed", "indeterminate_ack", 200, true},
		{"rejected-ack", "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"errcode\":1}", "failed", "dingtalk_errcode", 200, false},
		{"confirmed-ack", "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"errcode\":0}", "confirmed", "", 200, false},
		{"post-write-eof", "", "unconfirmed", "indeterminate_ack", 0, true},
		{"interim-then-503", "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 503 Service Unavailable\r\n", "failed", "http_error", 503, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, protocol := range []string{"http", "https"} {
				t.Run(protocol, func(t *testing.T) {
					handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if _, err := io.Copy(io.Discard, r.Body); err != nil {
							t.Error(err)
							return
						}
						conn, buf, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						defer conn.Close()
						if _, err := buf.WriteString(tc.response); err != nil {
							t.Error(err)
						}
						if err := buf.Flush(); err != nil {
							t.Error(err)
						}
					})
					server := httptest.NewUnstartedServer(handler)
					if protocol == "https" {
						server.StartTLS()
					} else {
						server.Start()
					}
					defer server.Close()
					target := freezeNotifyTarget(t, fixtureChannel(t, server.URL, "dingtalk"))
					build := func(store.FetchConfig, time.Duration) (*http.Client, error) { return server.Client(), nil }
					outcome := Send(t.Context(), target, RenderEvent{}, time.Now(), build)
					checkSendOutcome(t, outcome, tc.status, tc.reason, tc.httpStatus, true, tc.ambiguous)
				})
			}
		})
	}
}

func TestV2UnitNotifyRuleMatching(t *testing.T) {
	ch := fixtureChannel(t, "https://webhook.invalid/hook", "webhook")
	cfg := NotifyConfig{Channels: []ChannelConfig{ch}, Rules: []RuleConfig{{
		Channels: []string{ch.Name}, Events: []string{"quota_exhausted", "route_outage", "apply_rolled_back", "recovery"},
		Routes: []string{"route-a"}, Subscriptions: []string{"sub-a"}, MinSeverity: SeverityCritical,
	}}}
	ev := MatchEventInput{
		EventType: "quota_exhausted", Transition: TransitionOpened, Severity: SeverityCritical,
		ScopeKind: "subscription", SubscriptionName: "sub-a", ScopeName: "registration-a",
		AffectedRoutes: []string{"route-b", "route-a"},
	}
	if recipients := MatchRules(cfg, ev); len(recipients) != 1 || !recipients[0].SendRecovery {
		t.Fatalf("expected one opening recipient with recovery, got %+v", recipients)
	}
	for _, change := range []func(*MatchEventInput){
		func(e *MatchEventInput) { e.Severity = SeverityWarning },
		func(e *MatchEventInput) { e.SubscriptionName = "sub-b" },
		func(e *MatchEventInput) { e.AffectedRoutes = []string{"route-b"} },
		func(e *MatchEventInput) { e.EventType, e.ScopeKind, e.ScopeName = "route_outage", "route", "route-a" },
		func(e *MatchEventInput) { e.EventType, e.ScopeKind, e.ScopeName = "apply_rolled_back", "core", "core" },
		func(e *MatchEventInput) { e.Transition = TransitionRecovered },
	} {
		other := ev
		change(&other)
		if recipients := MatchRules(cfg, other); len(recipients) != 0 {
			t.Fatalf("non-matching event %+v returned %+v", other, recipients)
		}
	}
	cfg.Rules[0].Events = []string{"recovery"}
	if recipients := MatchRules(cfg, ev); len(recipients) != 0 {
		t.Fatalf("recovery-only rule subscribed to opening: %+v", recipients)
	}
}

func observation(key, eventType, severity string, now time.Time) ObservationInput {
	return ObservationInput{
		IncidentKey: key, EventType: eventType, Severity: severity, ScopeKind: "subscription",
		ScopeName: "fixture-subscription", SourceKey: key + ":" + eventType, ObservedAt: now,
	}
}

func recordNotifyObservation(t *testing.T, tx *sql.Tx, in ObservationInput, targets ...FrozenTarget) (RecordResult, []EnqueuedDelivery) {
	t.Helper()
	event, err := RecordObservationTx(t.Context(), tx, in)
	if err != nil {
		t.Fatal(err)
	}
	deliveries, err := EnqueueDeliveriesTx(t.Context(), tx, event, targets, in.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	return event, deliveries
}

func TestV2UnitNotifyFinalEscalations(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := t.Context()
	target := freezeNotifyTarget(t, fixtureChannel(t, "https://webhook.invalid/hook", "webhook"))
	now := time.Now()
	for _, tc := range []struct {
		from, to string
		force    bool
	}{
		{"quota_critical", "quota_exhausted", false},
		{"expiry_critical", "expired", false},
		{"route_outage", "subscription_outage", true},
	} {
		t.Run(tc.to, func(t *testing.T) {
			notifyTx(t, s, func(tx *sql.Tx) {
				start, _ := recordNotifyObservation(t, tx, observation(tc.from, tc.from, SeverityCritical, now), target)
				in := observation(tc.from, tc.to, SeverityCritical, now.Add(time.Minute))
				in.ForceEscalate = tc.force
				end, deliveries := recordNotifyObservation(t, tx, in, target)
				if end.Transition != TransitionEscalated || end.OccurrenceID != start.OccurrenceID ||
					end.EventType != tc.to || end.Severity != SeverityCritical || len(deliveries) != 1 ||
					deliveries[0].Status != "pending" {
					t.Fatalf("escalation = %+v, deliveries = %+v", end, deliveries)
				}
				in.SourceKey += ":repeated"
				in.ForceEscalate = false
				repeat, deliveries := recordNotifyObservation(t, tx, in, target)
				if !repeat.Continued || len(deliveries) != 0 {
					t.Fatalf("repeated threshold = %+v, deliveries = %+v", repeat, deliveries)
				}
				recovery, err := ResolveIncidentTx(ctx, tx, ResolveInput{
					IncidentKey: tc.from, SourceKey: tc.from + ":resolved", ResolvedAt: now.Add(2 * time.Minute),
				})
				if err != nil || recovery.EventType != tc.to || recovery.Transition != TransitionRecovered {
					t.Fatalf("recovery = %+v, %v", recovery, err)
				}
			})
		})
	}
}

func TestV2UnitNotifyRollbackDeliveryAtomicity(t *testing.T) {
	s, state := openNotifyTestStore(t)
	ctx := t.Context()
	ch := fixtureChannel(t, "https://webhook.invalid/hook", "webhook")
	cfg := NotifyConfig{Channels: []ChannelConfig{ch}, Rules: []RuleConfig{
		{Events: []string{"apply_rolled_back"}, MinSeverity: SeverityWarning, Channels: []string{TerminalLogName, ch.Name}},
	}}
	targets, err := PrepareRollbackTargets(cfg)
	if err != nil || len(targets) != 1 || targets[0].ChannelInstanceID != ch.InstanceID {
		t.Fatalf("rollback targets = %+v, %v", targets, err)
	}
	ev := store.PendingRollbackEvent{
		TxID: "0000000000000004", Operation: "apply", Outcome: "rolled_back",
		Generation: 4, SnapshotID: "fixture", PreviousSnapshotID: "fixture", CompletedAt: time.Now(),
	}
	if err := store.WritePendingRollbackEvent(state, ev); err != nil {
		t.Fatal(err)
	}
	importRollback := func(target FrozenTarget) (int, error) {
		return meter.ImportPendingRollbacks(ctx, s, func(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent) (bool, error) {
			result, err := RecordRollbackEventTx(ctx, tx, ev, target)
			return result.hasNewEvent(), err
		})
	}
	if _, err := s.WriterDB().ExecContext(ctx, `
		CREATE TRIGGER reject_delivery BEFORE INSERT ON channel_deliveries
		BEGIN SELECT RAISE(ABORT, 'fixture enqueue failure'); END
	`); err != nil {
		t.Fatal(err)
	}
	if count, err := importRollback(targets[0]); err == nil || count != 0 {
		t.Fatalf("failed delivery enqueue imported %d rollbacks: %v", count, err)
	}
	if got := countNotifyRows(t, s, "events"); got != 0 {
		t.Fatalf("rollback event escaped failed transaction: %d", got)
	}
	if _, err := s.WriterDB().ExecContext(ctx, "DROP TRIGGER reject_delivery"); err != nil {
		t.Fatal(err)
	}
	if count, err := importRollback(targets[0]); err != nil || count != 1 {
		t.Fatalf("retry imported %d rollbacks: %v", count, err)
	}
	var typ, severity, transition, source string
	err = s.WriterDB().QueryRowContext(ctx, `
		SELECT e.event_type, e.severity, e.transition, e.source_key FROM events AS e
		JOIN channel_deliveries AS d ON d.event_id = e.event_id WHERE d.channel_instance_id = ?
	`, ch.InstanceID).Scan(&typ, &severity, &transition, &source)
	if err != nil || typ != "apply_rolled_back" || severity != SeverityWarning || transition != TransitionCompleted ||
		source != "automatic_rollback:"+ev.TxID {
		t.Fatalf("unexpected persisted rollback %s %s %s %s: %v", typ, severity, transition, source, err)
	}
	if err := store.WritePendingRollbackEvent(state, ev); err != nil {
		t.Fatal(err)
	}
	if count, err := importRollback(targets[0]); err != nil || count != 0 || countNotifyRows(t, s, "channel_deliveries") != 1 {
		t.Fatalf("replay imported %d rollbacks: %v", count, err)
	}
}

func countNotifyRows(t *testing.T, s *meter.Store, table string) int {
	t.Helper()
	var count int
	if err := s.WriterDB().QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestV2UnitNotifyQueueCapAndRecoveryOrdering(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := t.Context()
	ch := fixtureChannel(t, "https://webhook.invalid/hook", "webhook")
	ch.Preset, ch.CustomBodyTemplate = "custom", customFixtureTemplate
	ch.MaxPendingDeliveries, ch.SendRecovery = 1, true
	target := freezeNotifyTarget(t, ch)
	ch.Preset, ch.CustomBodyTemplate, ch.Enabled = "generic", "", nil
	now := time.Now()
	var opening, recovery EnqueuedDelivery
	notifyTx(t, s, func(tx *sql.Tx) {
		_, queued := recordNotifyObservation(t, tx, observation("original", "quota_warning", SeverityWarning, now), target)
		if len(queued) != 1 || queued[0].Status != "pending" {
			t.Fatalf("opening deliveries: %+v", queued)
		}
		opening = queued[0]
		_, droppedOpening := recordNotifyObservation(t, tx, observation("another", "quota_warning", SeverityWarning, now), target)
		_, droppedEscalation := recordNotifyObservation(t, tx, observation("original", "quota_critical", SeverityCritical, now), target)
		completed, err := RecordCompletedEventTx(ctx, tx, observation("completed", "apply_rolled_back", SeverityWarning, now))
		if err != nil {
			t.Fatal(err)
		}
		droppedCompleted, err := EnqueueDeliveriesTx(ctx, tx, completed, []FrozenTarget{target}, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, drops := range [][]EnqueuedDelivery{droppedOpening, droppedEscalation, droppedCompleted} {
			if len(drops) != 1 || drops[0].Status != "dropped" || drops[0].LastError != "channel_queue_full" {
				t.Fatalf("queue cap not enforced: %+v", drops)
			}
		}
		for _, key := range []string{"original", "another"} {
			resolved, err := ResolveIncidentTx(ctx, tx, ResolveInput{IncidentKey: key, SourceKey: key + ":recovered", ResolvedAt: now})
			if err != nil {
				t.Fatal(err)
			}
			candidates, err := EnqueueRecoveryDeliveriesTx(ctx, tx, resolved, now.Add(-time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if key == "another" {
				if len(candidates) != 0 {
					t.Fatalf("queued recovery after a dropped opening: %+v", candidates)
				}
				continue
			}
			if len(candidates) != 1 || candidates[0].Status != "pending" ||
				candidates[0].PredecessorDeliveryID == nil || *candidates[0].PredecessorDeliveryID != opening.DeliveryID {
				t.Fatalf("invalid recovery deliveries: %+v", candidates)
			}
			recovery = candidates[0]
		}

		claim, changed, err := ClaimNextDueDeliveryTx(ctx, tx, target.ChannelInstanceID, now)
		if err != nil || !changed || claim == nil || claim.DeliveryID != opening.DeliveryID {
			t.Fatalf("opening claim = %+v, %t, %v", claim, changed, err)
		}
		status, stale, err := CompleteClaimTx(ctx, tx, claim.DeliveryID, claim.ClaimToken, SendOutcome{Confirmed: true}, now)
		if err != nil || stale || status != "confirmed" {
			t.Fatalf("opening completion = %s, %t, %v", status, stale, err)
		}
		claim, changed, err = ClaimNextDueDeliveryTx(ctx, tx, target.ChannelInstanceID, now)
		if err != nil || !changed || claim == nil || claim.DeliveryID != recovery.DeliveryID || claim.Target != target {
			t.Fatalf("recovery claim = %+v, %t, %v", claim, changed, err)
		}
	})
	if got := countNotifyRows(t, s, "events"); got != 6 {
		t.Fatalf("wanted six local events, got %d", got)
	}
}

func TestV2UnitNotifyBrokenChannelOpeningAndRecovery(t *testing.T) {
	ctx := t.Context()
	s, _ := openNotifyTestStore(t)
	received := make(chan RenderEvent, 4)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event RenderEvent
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- event
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()

	healthy := fixtureChannel(t, receiver.URL, "webhook")
	brokenURLFile := filepath.Join(canonicalTempDir(t), "missing-private-url")
	root, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "config"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	configPath := filepath.Join(root.Path(), NotifyConfigFile)
	raw := fmt.Sprintf(`schema_version: v1
channels:
  - name: broken
    instance_id: "22222222222222222222222222222222"
    type: webhook
    enabled: true
    url_file: %q
  - name: %s
    instance_id: %q
    type: webhook
    enabled: true
    url_file: %q
    allow_insecure_loopback: true
rules:
  - name: operations
    events: [sub_refresh_failed, recovery, apply_rolled_back]
    channels: [broken, %s, terminal-log]
`, brokenURLFile, healthy.Name, healthy.InstanceID, healthy.URLFile, healthy.Name)
	writeNotifyFile(t, configPath, raw)
	if _, _, err := LoadNotifyConfig(root); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("strict loader accepted missing secret: %v", err)
	}
	prepared, err := LoadNotifyConfigResilient(root)
	if err != nil || !reflect.DeepEqual(prepared.BrokenChannels, map[string]string{"broken": "channel_secret_unreadable"}) {
		t.Fatalf("broken channels = %v, err = %v", prepared.BrokenChannels, err)
	}

	now := time.Date(2026, 12, 1, 14, 51, 0, 0, time.UTC)
	in := observation("refresh-failure", "sub_refresh_failed", SeverityWarning, now)
	targets := prepared.MatchedTargets(MatchEventInput{
		EventType: in.EventType, Transition: TransitionOpened, Severity: in.Severity,
		ScopeKind: in.ScopeKind, ScopeName: in.ScopeName,
	})
	var opened, recovered RecordResult
	notifyTx(t, s, func(tx *sql.Tx) {
		var enqueued []EnqueuedDelivery
		opened, enqueued = recordNotifyObservation(t, tx, in, targets...)
		if len(enqueued) != 2 || enqueued[0].Status != "failed" || enqueued[1].Status != "pending" {
			t.Fatalf("opening deliveries: %+v", enqueued)
		}
		recovered, err = ResolveIncidentTx(ctx, tx, ResolveInput{
			IncidentKey: in.IncidentKey, SourceKey: "refresh-recovered", ResolvedAt: now.Add(time.Second),
		})
		if err != nil {
			t.Fatal(err)
		}
		deliveries, err := EnqueueRecoveryDeliveriesTx(ctx, tx, recovered, now.Add(time.Second))
		if err != nil || len(deliveries) != 1 || deliveries[0].ChannelName != healthy.Name ||
			deliveries[0].PredecessorDeliveryID == nil || *deliveries[0].PredecessorDeliveryID != enqueued[1].DeliveryID {
			t.Fatalf("recovery deliveries: %+v, %v", deliveries, err)
		}
	})

	dispatcher := NewDispatcher(s, DispatcherOptions{ClientBuilder: func(fetch store.FetchConfig, timeout time.Duration) (*http.Client, error) {
		return (route.Fetcher{}).NewZeroRedirectHTTPClient(ctx, fetch, timeout)
	}})
	for _, event := range []RecordResult{opened, recovered} {
		changed, err := dispatcher.ClaimAndCompleteOne(ctx, healthy.InstanceID, now.Add(time.Second))
		if err != nil || !changed {
			t.Fatalf("dispatch %s: changed=%t, %v", event.Transition, changed, err)
		}
		select {
		case request := <-received:
			if request.EventID != event.EventID || request.Transition != event.Transition {
				t.Fatalf("receiver got %s for %s, want %s for %s", request.Transition, request.EventID, event.Transition, event.EventID)
			}
		default:
			t.Fatalf("receiver missed %s", event.Transition)
		}
	}

	page, err := QueryEvents(ctx, s.WriterDB(), EventListOptions{Source: "live_daemon"})
	if err != nil || len(page.Events) != 2 || len(page.Events[0].Deliveries) != 2 || len(page.Events[1].Deliveries) != 1 {
		t.Fatalf("opening and recovery history: %+v, %v", page.Events, err)
	}
	failed := page.Events[0].Deliveries[0]
	wantCompleted := meter.FormatWireTimestamp(now)
	if failed.ChannelName != "broken" || failed.Status != "failed" || failed.AttemptCount != 0 ||
		failed.AmbiguityFlag || failed.LastHTTPStatus != nil || failed.LastError != "channel_secret_unreadable" ||
		failed.CompletedAt == nil || *failed.CompletedAt != wantCompleted {
		t.Fatalf("broken delivery: %+v", failed)
	}
	for _, delivery := range []DeliverySummary{page.Events[0].Deliveries[1], page.Events[1].Deliveries[0]} {
		if delivery.ChannelName != healthy.Name || delivery.Status != "confirmed" || delivery.AttemptCount != 1 {
			t.Fatalf("healthy delivery: %+v", delivery)
		}
	}
	var frozen string
	var nextAttempt *string
	err = s.WriterDB().QueryRowContext(ctx, `
		SELECT frozen_target_json, next_attempt_at FROM channel_deliveries WHERE event_id = ? AND channel_name = 'broken'
	`, opened.EventID).Scan(&frozen, &nextAttempt)
	if err != nil || frozen != "{}" || nextAttempt != nil {
		t.Fatalf("broken delivery must have an empty frozen target and no next attempt, got %q, %v, %v", frozen, nextAttempt, err)
	}

	var rollback RecordResult
	notifyTx(t, s, func(tx *sql.Tx) {
		rollback, err = RecordRollbackEventTx(ctx, tx, store.PendingRollbackEvent{
			TxID: "0000000000000005", Operation: "apply", Outcome: "rolled_back", CompletedAt: now.Add(2 * time.Second),
		}, prepared.RollbackTargets()...)
		if err != nil {
			t.Fatal(err)
		}
	})
	detail, err := QueryEventByID(ctx, s.WriterDB(), rollback.EventID, SingleEventOptions{Source: "live_daemon"})
	deliveries := detail.Event.Deliveries
	if err != nil || len(deliveries) != 2 || deliveries[0].Status != "failed" ||
		deliveries[0].LastError != "channel_secret_unreadable" || deliveries[1].Status != "pending" {
		t.Fatalf("rollback deliveries: %+v, %v", deliveries, err)
	}
}

func TestV2UnitNotifyExclusiveClaims(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := t.Context()
	requests := make(chan struct{}, 2)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- struct{}{}
		select {
		case <-release:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	ch := fixtureChannel(t, server.URL, "webhook")
	target := freezeNotifyTarget(t, ch)
	cfg := NotifyConfig{Channels: []ChannelConfig{ch}}
	now := time.Now()
	var claim *DeliveryClaim
	notifyTx(t, s, func(tx *sql.Tx) {
		recordNotifyObservation(t, tx, observation("first", "quota_warning", SeverityWarning, now), target)
		recordNotifyObservation(t, tx, observation("second", "quota_warning", SeverityWarning, now), target)
		var changed bool
		var err error
		claim, changed, err = ClaimNextDueDeliveryTx(ctx, tx, ch.InstanceID, now)
		if err != nil || !changed || claim == nil {
			t.Fatalf("operational claim = %+v, %t, %v", claim, changed, err)
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE channel_deliveries SET status = 'in_flight' WHERE status = 'pending' AND channel_instance_id = ?
		`, ch.InstanceID)
		if err == nil || !strings.Contains(err.Error(), "UNIQUE constraint failed") {
			t.Fatalf("partial unique index permitted a second in-flight row: %v", err)
		}
	})
	timeout, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	if result, err := RunTestSend(timeout, s, cfg, ch.Name, nil, nil, nil); !errors.Is(err, context.DeadlineExceeded) || result.EventID != "" {
		t.Fatalf("test send did not wait for operational claim: %+v, %v", result, err)
	}
	if len(requests) != 0 || countNotifyRows(t, s, "events") != 2 {
		t.Fatal("waiting test emitted a request or committed a test event")
	}
	notifyTx(t, s, func(tx *sql.Tx) {
		status, stale, err := CompleteClaimTx(ctx, tx, claim.DeliveryID, claim.ClaimToken, SendOutcome{Confirmed: true}, now)
		if err != nil || stale || status != "confirmed" {
			t.Fatalf("operational completion = %s, %t, %v", status, stale, err)
		}
	})

	sendCtx, stopSend := context.WithCancel(ctx)
	defer stopSend()
	done := make(chan error, 1)
	go func() {
		_, err := RunTestSend(sendCtx, s, cfg, ch.Name, nil, nil, nil)
		done <- err
	}()
	select {
	case <-requests:
	case <-time.After(time.Second):
		t.Fatal("test send never reached the receiver")
	}
	notifyTx(t, s, func(tx *sql.Tx) {
		claim, changed, err := ClaimNextDueDeliveryTx(ctx, tx, ch.InstanceID, now)
		if err != nil || changed || claim != nil {
			t.Fatalf("operational work bypassed test claim: %+v, %t, %v", claim, changed, err)
		}
	})
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestV2UnitNotifyLeaseRecoveryAndStaleCompletion(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := t.Context()
	target := freezeNotifyTarget(t, fixtureChannel(t, "https://webhook.invalid/hook", "dingtalk"))
	times := []time.Time{
		time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 11, 1, 0, 0, 35, 0, time.UTC),
	}
	claim, err := claimTestSend(ctx, s, target, target.ChannelName, func() time.Time { return times[0] })
	if err != nil || claim == nil {
		t.Fatalf("test claim = %+v, %v", claim, err)
	}
	var expiry string
	if err := s.WriterDB().QueryRowContext(ctx, "SELECT lease_until FROM channel_deliveries").Scan(&expiry); err != nil ||
		expiry != meter.FormatTimestamp(times[0].Add(deliverySendTimeout(target)+deliveryLeaseGrace)) {
		t.Fatalf("lease = %s, %v", expiry, err)
	}
	if err := RecoverExpiredInFlight(ctx, s, times[1]); err != nil {
		t.Fatal(err)
	}
	// Recovery must retain any diagnostic already persisted on the row. A
	// stale HTTP 200 cannot replace the authoritative failed acknowledgement.
	if _, err := s.WriterDB().ExecContext(ctx, "UPDATE channel_deliveries SET last_http_status = 503"); err != nil {
		t.Fatal(err)
	}
	outcome := SendOutcome{Confirmed: true, HTTPStatus: new(int)}
	*outcome.HTTPStatus = 200
	result, err := completeTestSend(ctx, s, claim, target.ChannelName, outcome, func() time.Time { return times[1] })
	if err != nil || result.Status != "unconfirmed" || result.Error != "claim_expired_or_crashed" ||
		result.HTTPStatus == nil || *result.HTTPStatus != 503 {
		t.Fatalf("stale completion = %+v, %v", result, err)
	}
	var ambiguous, attempts int
	var token string
	if err := s.WriterDB().QueryRowContext(ctx, "SELECT ambiguity_flag, attempt_count, claim_token FROM channel_deliveries").Scan(&ambiguous, &attempts, &token); err != nil ||
		ambiguous != 1 || attempts != 1 || token != "" {
		t.Fatalf("recovered claim = ambiguity %d, attempts %d, token %q, %v", ambiguous, attempts, token, err)
	}
}

func TestV2UnitNotifyTestSendClockAndAck(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := t.Context()
	signTime := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signTime <- r.URL.Query().Get("timestamp")
		io.WriteString(w, "{")
	}))
	defer server.Close()
	ch := fixtureChannel(t, server.URL, "dingtalk")
	ch.SecretFile = ch.URLFile + ".sign"
	writeNotifyFile(t, ch.SecretFile, "fixture-signing-value")
	cfg := NotifyConfig{Channels: []ChannelConfig{ch}}
	now := time.Now().UTC().Truncate(time.Millisecond)
	var calls atomic.Int32
	clock := func() time.Time {
		return now.Add(time.Duration(calls.Add(1)-1) * time.Second)
	}
	tx, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	type sendResult struct {
		result TestSendResult
		err    error
	}
	done := make(chan sendResult, 1)
	beforeWait := s.WriterDB().Stats().WaitCount
	go func() {
		result, err := RunTestSend(ctx, s, cfg, ch.Name, nil, nil, clock)
		done <- sendResult{result, err}
	}()

	limit := time.Now().Add(time.Second)
	for s.WriterDB().Stats().WaitCount == beforeWait && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	if s.WriterDB().Stats().WaitCount == beforeWait || calls.Load() != 0 {
		t.Fatalf("claim clock sampled before writer acquisition (%d calls)", calls.Load())
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	control := requireNotifyError(t, got.err, "notify_delivery_failed", 502, 1)
	if got.result.Status != "unconfirmed" || got.result.HTTPStatus == nil || *got.result.HTTPStatus != 200 ||
		control.Details["status"] != "unconfirmed" || control.Details["http_status"] != 200 ||
		<-signTime != fmt.Sprint(now.Add(time.Second).UnixMilli()) || calls.Load() != 3 {
		t.Fatalf("clock or acknowledgement mismatch: %+v, %+v, %d calls", got.result, control, calls.Load())
	}
	var created, completed string
	err = s.WriterDB().QueryRowContext(ctx, `
		SELECT e.created_at, d.completed_at FROM events AS e JOIN channel_deliveries AS d USING(event_id)
	`).Scan(&created, &completed)
	if err != nil || created != meter.FormatTimestamp(now) || completed != meter.FormatTimestamp(now.Add(2*time.Second)) {
		t.Fatalf("recorded times = %s, %s, %v", created, completed, err)
	}
}

func requireNotifyError(t *testing.T, err error, code string, status, exitCode int) *store.ErrorInfo {
	t.Helper()
	var info *store.ErrorInfo
	if !errors.As(err, &info) || info.Code != code || info.ExitCode != exitCode {
		t.Fatalf("expected %s exit %d, got %v", code, exitCode, err)
	}
	if gotStatus, _ := store.ControlErrorStatus(info.Code); gotStatus != status {
		t.Fatalf("expected HTTP %d, got %d", status, gotStatus)
	}
	return info
}

func TestV2UnitNotifyTestSendRejections(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := t.Context()
	var fixtures struct {
		Builtin struct {
			Error store.ErrorInfo `json:"error"`
		} `json:"notify_test_builtin_rejected"`
	}
	if err := json.Unmarshal(notifyFixture(t, "golden/api-envelopes.json"), &fixtures); err != nil {
		t.Fatal(err)
	}
	_, err := RunTestSend(ctx, s, NotifyConfig{}, TerminalLogName, nil, nil, nil)
	got := requireNotifyError(t, err, "validation_failed", 422, 3)
	if got.Message != fixtures.Builtin.Error.Message || !reflect.DeepEqual(got.Details, fixtures.Builtin.Error.Details) {
		t.Fatalf("built-in rejection = %+v, want %+v", got, fixtures.Builtin.Error)
	}

	dead, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyURL := "http://" + dead.Addr().String()
	if err := dead.Close(); err != nil {
		t.Fatal(err)
	}
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer config.Close()
	routes := fmt.Sprintf("schema_version: v1\nroutes: [{name: offline, type: external, proxy_url: %q}]\n", proxyURL)
	if err := config.WriteFileAtomic(store.RoutesFile, []byte(routes), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	ch := fixtureChannel(t, "https://webhook.invalid/hook", "webhook")
	ch.Fetch = store.FetchConfig{Mode: "route", Route: "offline"}
	ch.AllowInsecureLoopback = false
	build := func(fetch store.FetchConfig, timeout time.Duration) (*http.Client, error) {
		return (route.Fetcher{Paths: paths}).NewZeroRedirectHTTPClient(ctx, fetch, timeout)
	}
	result, err := RunTestSend(ctx, s, NotifyConfig{Channels: []ChannelConfig{ch}}, ch.Name, build, nil, nil)
	got = requireNotifyError(t, err, "route_unavailable", 409, 6)
	if got.Details["reason"] != "outbound_route_unavailable" || result.Status != "failed" || result.HTTPStatus != nil {
		t.Fatalf("offline route = %+v, %+v", result, got)
	}
}

func TestV2UnitNotifyTestSendResolvesRouteAfterClaim(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ch := fixtureChannel(t, "https://webhook.invalid/hook", "webhook")
	ch.Fetch = store.FetchConfig{Mode: "route", Route: "pinned"}
	ch.AllowInsecureLoopback = false
	target := freezeNotifyTarget(t, ch)
	occupied, err := claimTestSend(ctx, s, target, ch.Name, time.Now)
	if err != nil || occupied == nil {
		t.Fatalf("initial claim = %+v, %v", occupied, err)
	}
	writer, err := s.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()

	var unavailable atomic.Bool
	var requests atomic.Int32
	build := func(fetch store.FetchConfig, _ time.Duration) (*http.Client, error) {
		if unavailable.Load() {
			return nil, &route.UnavailableError{Route: fetch.Route, Code: "route_unavailable", Reason: "unpublished"}
		}
		return &http.Client{Transport: notificationRoundTripper(func(*http.Request) (*http.Response, error) {
			requests.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})}, nil
	}
	type sendResult struct {
		result TestSendResult
		err    error
	}
	done := make(chan sendResult, 1)
	beforeWait := s.WriterDB().Stats().WaitCount
	cfg := NotifyConfig{Channels: []ChannelConfig{ch}}
	go func() {
		result, err := RunTestSend(ctx, s, cfg, ch.Name, build, nil, nil)
		done <- sendResult{result, err}
	}()
	// The request enters the writer queue only after preflight. Unpublish
	// the route before freeing the channel slot in the same transaction.
	for s.WriterDB().Stats().WaitCount == beforeWait && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("test send did not queue for its delivery claim")
	}
	unavailable.Store(true)
	if _, _, err := CompleteClaimTx(ctx, writer, occupied.DeliveryID, occupied.ClaimToken, SendOutcome{Confirmed: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := commitDeliveryMutation(ctx, s, writer, nil); err != nil {
		t.Fatal(err)
	}

	got := <-done
	control := requireNotifyError(t, got.err, "route_unavailable", 409, 6)
	if control.Details["reason"] != "outbound_route_unavailable" || requests.Load() != 0 || got.result.HTTPStatus != nil {
		t.Fatalf("queued send = %+v, %+v, requests = %d", got.result, control, requests.Load())
	}
	var status, lastError string
	var ambiguous bool
	err = s.WriterDB().QueryRowContext(ctx, `
		SELECT status, last_error, ambiguity_flag FROM channel_deliveries WHERE event_id = ?
	`, got.result.EventID).Scan(&status, &lastError, &ambiguous)
	if err != nil || status != "failed" || lastError != "route_unavailable" || ambiguous {
		t.Fatalf("persisted queued send = %s, %s, ambiguous=%t, %v", status, lastError, ambiguous, err)
	}
	result, err := RunTestSend(ctx, s, cfg, ch.Name, build, nil, nil)
	requireNotifyError(t, err, "route_unavailable", 409, 6)
	if result.EventID != "" || countNotifyRows(t, s, "events") != 2 {
		t.Fatalf("unavailable preflight created a test event: %+v", result)
	}
}

func TestV2UnitNotifyTestSendShutdownWithBusyWriter(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch := fixtureChannel(t, "https://webhook.invalid/hook", "webhook")
	started := make(chan struct{})
	build := func(store.FetchConfig, time.Duration) (*http.Client, error) {
		return &http.Client{Transport: notificationRoundTripper(func(r *http.Request) (*http.Response, error) {
			close(started)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := RunTestSend(ctx, s, NotifyConfig{Channels: []ChannelConfig{ch}}, ch.Name, build, nil, nil)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("test send did not start")
	}
	writer, err := s.WriterDB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked completion = %v, want deadline exceeded", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("test send did not exit within 500ms while its writer was busy")
	}
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.WriterDB().QueryRowContext(t.Context(), "SELECT status FROM channel_deliveries").Scan(&status); err != nil || status != "in_flight" {
		t.Fatalf("shutdown claim = %s, %v", status, err)
	}
}

func TestV2UnitNotifyDispatcherShutdown(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	target := freezeNotifyTarget(t, fixtureChannel(t, server.URL, "webhook"))
	now := time.Now()
	notifyTx(t, s, func(tx *sql.Tx) {
		recordNotifyObservation(t, tx, observation("shutdown", "quota_warning", SeverityWarning, now), target)
	})
	dispatcher := NewDispatcher(s, DispatcherOptions{PollInterval: 10 * time.Millisecond})
	if err := dispatcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { dispatcher.Wait(); close(done) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dispatcher did not send the queued delivery")
	}
	writer, err := s.WriterDB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("dispatcher did not exit within 500ms while its writer was busy")
	}
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.WriterDB().QueryRowContext(t.Context(), "SELECT status FROM channel_deliveries").Scan(&status); err != nil || status != "in_flight" {
		t.Fatalf("shutdown claim = %s, %v", status, err)
	}
	if err := RecoverExpiredInFlight(t.Context(), s, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.WriterDB().QueryRowContext(t.Context(), "SELECT status FROM channel_deliveries").Scan(&status); err != nil || status != "unconfirmed" {
		t.Fatalf("recovered shutdown claim = %s, %v", status, err)
	}
}

func TestV2UnitNotifyDeepQueryAndHeaderRedaction(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	var last RecordResult
	ctx := t.Context()
	now := time.Now()
	notifyTx(t, s, func(tx *sql.Tx) {
		for i := range 502 {
			var err error
			last, err = RecordTestEventTx(ctx, tx, TestEventInput{
				SourceKey: fmt.Sprintf("fixture-%d", i), CreatedAt: now, Context: map[string]any{
					"nested": []any{map[string]any{"Headers": map[string]string{"X-Webhook-Key": "sample-private-value"}, "safe": 7}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	page, err := QueryEvents(ctx, s.WriterDB(), EventListOptions{Limit: 500})
	if err != nil || len(page.Events) != 500 || !page.HasMore {
		t.Fatalf("first event page: %d, more=%t, %v", len(page.Events), page.HasMore, err)
	}
	found, err := QueryEventByID(ctx, s.WriterDB(), last.EventID, SingleEventOptions{})
	if err != nil || found.Event.EventSeq != uint64(last.EventSeq) {
		t.Fatalf("event beyond first page = %+v, %v", found, err)
	}
	if got := string(found.Event.Context); got != `{"nested":[{"Headers":"<redacted>","safe":7}]}` &&
		got != `{"nested":[{"Headers":"\u003credacted\u003e","safe":7}]}` {
		t.Fatalf("unexpected headers projection: %s", got)
	}
}

func TestV2UnitNotifyEventLatestObservation(t *testing.T) {
	ctx := t.Context()
	s, state := openNotifyTestStore(t)
	paths, err := store.ResolvePaths(filepath.Dir(state.Path()))
	if err != nil {
		t.Fatal(err)
	}
	openedAt := time.Date(2026, 12, 1, 14, 51, 0, 0, time.UTC)
	in := observation("refresh-failure", "sub_refresh_failed", SeverityWarning, openedAt)
	var opening RecordResult

	check := func(db *sql.DB, source string, want time.Time) {
		t.Helper()
		wantLatest := meter.FormatWireTimestamp(want)
		assertLatest := func(meta EventMetadata) {
			t.Helper()
			if !meta.HasObservations || meta.LatestObservedAt == nil || *meta.LatestObservedAt != wantLatest {
				t.Fatalf("%s metadata = %+v, want latest_observed_at = %s", source, meta, wantLatest)
			}
		}
		page, err := QueryEvents(ctx, db, EventListOptions{Source: source})
		if err != nil || len(page.Events) != 1 || page.Events[0].CreatedAt != meter.FormatWireTimestamp(openedAt) ||
			len(page.Incidents) != 1 || page.Incidents[0].LastSeenAt != wantLatest {
			t.Fatalf("%s event list: %+v, %v", source, page, err)
		}
		assertLatest(page.EventMetadata)
		found, err := QueryEventByID(ctx, db, opening.EventID, SingleEventOptions{Source: source})
		if err != nil || found.Incident == nil || found.Incident.LastSeenAt != wantLatest {
			t.Fatalf("%s event detail: %+v, %v", source, found, err)
		}
		assertLatest(found.EventMetadata)
	}

	for i, observedAt := range []time.Time{openedAt, openedAt.Add(time.Nanosecond)} {
		in.SourceKey = fmt.Sprintf("refresh-attempt-%d", i)
		in.ObservedAt = observedAt
		notifyTx(t, s, func(tx *sql.Tx) {
			result, err := RecordObservationTx(ctx, tx, in)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				opening = result
			} else if !result.Continued || result.EventID != "" || result.OccurrenceID != opening.OccurrenceID {
				t.Fatalf("observation failed to continue the original incident: %+v", result)
			}
			if _, err := meter.BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
				t.Fatal(err)
			}
		})
		check(s.WriterDB(), "live_daemon", observedAt)
		if err := s.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: observedAt.Add(time.Second)}); err != nil {
			t.Fatal(err)
		}
		offline, snapshotState, err := meter.OpenOfflineSnapshot(ctx, paths)
		if err != nil || snapshotState != meter.OfflineStateReady {
			t.Fatalf("open offline snapshot: %v, %v", snapshotState, err)
		}
		defer offline.Close()
		check(offline.DB(), "offline_snapshot", observedAt)
	}
}

func TestV2UnitNotifyDeliverySummaryWireJSON(t *testing.T) {
	ok := http.StatusOK
	completedAt := "2026-12-01T14:51:01Z"
	for _, tc := range []struct {
		name       string
		httpStatus *int
		wireStatus string
	}{
		{"http-status", &ok, "200"},
		{"null-http-status", nil, "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summary := DeliverySummary{
				ChannelName: "ops-dingtalk", ChannelType: "dingtalk", Origin: "https://webhook.invalid",
				Status: "confirmed", AttemptCount: 1, MaxAttempts: 3,
				LastHTTPStatus: tc.httpStatus, LastError: "", AmbiguityFlag: true, CompletedAt: &completedAt,
			}
			wire, err := json.Marshal(summary)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]json.RawMessage
			if err := json.Unmarshal(wire, &got); err != nil {
				t.Fatal(err)
			}
			want := map[string]json.RawMessage{
				"channel_name": json.RawMessage(`"ops-dingtalk"`), "channel_type": json.RawMessage(`"dingtalk"`),
				"status": json.RawMessage(`"confirmed"`), "attempt_count": json.RawMessage("1"),
				"max_attempts": json.RawMessage("3"), "last_http_status": json.RawMessage(tc.wireStatus),
				"last_error": json.RawMessage(`""`), "completed_at": json.RawMessage(`"2026-12-01T14:51:01Z"`),
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("DeliverySummary wire JSON = %s, want fields %v", wire, want)
			}
		})
	}
}

func TestV2UnitNotifyRoutedTLSStatus(t *testing.T) {
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, err := buf.WriteString("HTTP/1.1 503 Service Unavailable\r\n"); err != nil {
			t.Error(err)
		}
		if err := buf.Flush(); err != nil {
			t.Error(err)
		}
	}))
	defer receiver.Close()
	endpoint, err := url.Parse(receiver.URL)
	if err != nil {
		t.Fatal(err)
	}
	var endpointDials atomic.Int32
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			var proxyURL string
			if scheme == "socks5" || scheme == "socks5h" {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				proxyURL = scheme + "://" + listener.Addr().String()
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
						t.Error(err)
						return
					}
					if err := socksFixtureConnect(conn, endpoint.Port()); err != nil {
						t.Error(err)
						return
					}
					endpointDials.Add(1)
					relayFixtureConnection(t, conn, endpoint.Host)
				}()
			} else {
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodConnect || r.Host != endpoint.Host {
						t.Errorf("unexpected proxy request %s %s", r.Method, r.Host)
						http.Error(w, "invalid fixture request", http.StatusBadRequest)
						return
					}
					conn, buf, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
						t.Error(err)
						return
					}
					if err := buf.Flush(); err != nil {
						t.Error(err)
						return
					}
					endpointDials.Add(1)
					relayFixtureConnection(t, conn, endpoint.Host)
				})
				proxy := httptest.NewUnstartedServer(handler)
				if scheme == "https" {
					proxy.StartTLS()
				} else {
					proxy.Start()
				}
				defer proxy.Close()
				proxyURL = proxy.URL
			}
			ch := fixtureChannel(t, receiver.URL, "dingtalk")
			ch.Fetch = store.FetchConfig{Mode: "proxy_url", Route: proxyURL}
			target := freezeNotifyTarget(t, ch)
			build := func(fetch store.FetchConfig, timeout time.Duration) (*http.Client, error) {
				client, err := (route.Fetcher{}).NewZeroRedirectHTTPClient(t.Context(), fetch, timeout)
				if err != nil {
					return nil, err
				}
				client.Transport.(*http.Transport).TLSClientConfig = receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				return client, nil
			}
			before := endpointDials.Load()
			outcome := Send(t.Context(), target, RenderEvent{}, time.Now(), build)
			checkSendOutcome(t, outcome, "failed", "http_error", 503, true, false)
			if endpointDials.Load() != before+1 {
				t.Fatal("webhook did not go through the configured proxy")
			}
		})
	}
}

func relayFixtureConnection(t *testing.T, downstream net.Conn, destination string) {
	t.Helper()
	upstream, err := net.DialTimeout("tcp", destination, time.Second)
	if err != nil {
		t.Error(err)
		return
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(upstream, downstream)
		upstream.Close()
	}()
	io.Copy(downstream, upstream)
	downstream.Close()
	<-done
}

func socksFixtureConnect(conn net.Conn, port string) error {
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return err
	}
	if string(greeting) != "\x05\x01\x00" {
		return fmt.Errorf("unexpected SOCKS greeting %x", greeting)
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return err
	}
	request := make([]byte, 10)
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if string(request[:8]) != "\x05\x01\x00\x01\x7f\x00\x00\x01" || fmt.Sprint(int(request[8])*256+int(request[9])) != port {
		return fmt.Errorf("unexpected SOCKS CONNECT %x", request)
	}
	_, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	return err
}

func TestV2UnitNotifyStickyAmbiguity(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		first SendOutcome
		last  SendOutcome
		want  string
	}{
		{"rotate-definitive", SendOutcome{Status: "failed"}, secretChangedOutcome(), "failed"},
		{"rotate-ambiguous", SendOutcome{Ambiguous: true}, secretChangedOutcome(), "unconfirmed"},
		{"http-rejection-after-ambiguous", SendOutcome{Ambiguous: true}, SendOutcome{Status: "failed", Reason: "http_error"}, "unconfirmed"},
		{"redirect-after-ambiguous", SendOutcome{Ambiguous: true}, SendOutcome{Status: "failed", Reason: "redirect_blocked"}, "unconfirmed"},
		{"errcode-after-ambiguous", SendOutcome{Ambiguous: true}, SendOutcome{Status: "failed", Reason: "dingtalk_errcode"}, "unconfirmed"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			s, _ := openNotifyTestStore(t)
			ch := fixtureChannel(t, "https://webhook.invalid/", "dingtalk")
			ch.MaxAttempts = 2
			target := freezeNotifyTarget(t, ch)
			now := time.Now()
			ctx := t.Context()
			notifyTx(t, s, func(tx *sql.Tx) {
				ev, _ := recordNotifyObservation(t, tx, observation("ambiguous", "quota_warning", SeverityWarning, now), target)
				attempts := []SendOutcome{scenario.first, scenario.last}
				var previousToken string
				for i, attempt := range attempts {
					at := now.Add(time.Duration(i) * time.Minute)
					claim, changed, err := ClaimNextDueDeliveryTx(ctx, tx, ch.InstanceID, at)
					if err != nil || !changed || claim == nil || claim.Event.EventID != ev.EventID {
						t.Fatalf("attempt %d claim = %+v, %t, %v", i, claim, changed, err)
					}
					want := "pending"
					if i == 1 {
						want = scenario.want
						_, stale, err := CompleteClaimTx(ctx, tx, claim.DeliveryID, previousToken, SendOutcome{Confirmed: true}, at)
						if err != nil || !stale || previousToken == claim.ClaimToken {
							t.Fatalf("previous claim was accepted or reused: stale=%t, %v", stale, err)
						}
					}
					previousToken = claim.ClaimToken
					status, stale, err := CompleteClaimTx(ctx, tx, claim.DeliveryID, claim.ClaimToken, attempt, at)
					if err != nil || stale || status != want {
						t.Fatalf("attempt %d = %s, %t, %v, want %s", i, status, stale, err, want)
					}
				}
				var ambiguous bool
				if err := tx.QueryRowContext(ctx, "SELECT ambiguity_flag FROM channel_deliveries").Scan(&ambiguous); err != nil ||
					ambiguous != scenario.first.Ambiguous {
					t.Fatalf("sticky ambiguity = %t, %v", ambiguous, err)
				}
			})
		})
	}
}

func TestV2UnitNotifyRetention(t *testing.T) {
	for _, days := range []int{0, 7} {
		t.Run(fmt.Sprint(days), func(t *testing.T) {
			s, _ := openNotifyTestStore(t)
			ch := fixtureChannel(t, "https://webhook.invalid/", "webhook")
			ch.SendRecovery = true
			target := freezeNotifyTarget(t, ch)
			ctx := t.Context()
			now := time.Now()
			old := now.AddDate(0, 0, -100)
			var keep = make(map[string]string)
			var prune, intermediate string
			notifyTx(t, s, func(tx *sql.Tx) {
				// An open incident retains the opening and observation ledger.
				open, _ := recordNotifyObservation(t, tx, observation("open", "quota_warning", SeverityWarning, old))
				keep["open"] = open.EventID
				// Closed incidents are still retained by pending and in-flight recoveries.
				for _, key := range []string{"pending", "in_flight"} {
					in := observation(key, "expiry_warning", SeverityWarning, old)
					open, deliveries := recordNotifyObservation(t, tx, in, target)
					keep[key] = open.EventID
					claim, err := claimDeliveryTx(ctx, tx, deliveries[0].DeliveryID, old)
					if err != nil {
						t.Fatal(err)
					}
					_, _, err = CompleteClaimTx(ctx, tx, claim.DeliveryID, claim.ClaimToken, SendOutcome{Confirmed: true}, old)
					if err != nil {
						t.Fatal(err)
					}
					closed, err := ResolveIncidentTx(ctx, tx, ResolveInput{IncidentKey: key, SourceKey: key + ":resolved", ResolvedAt: old})
					if err != nil {
						t.Fatal(err)
					}
					recoveries, err := EnqueueRecoveryDeliveriesTx(ctx, tx, closed, old)
					if err != nil || len(recoveries) != 1 {
						t.Fatalf("recovery rows: %+v, %v", recoveries, err)
					}
					if key == "in_flight" {
						if _, err := claimDeliveryTx(ctx, tx, recoveries[0].DeliveryID, old); err != nil {
							t.Fatal(err)
						}
					}
				}
				completed, err := RecordCompletedEventTx(ctx, tx, observation("old", "apply_rolled_back", SeverityWarning, old))
				if err != nil {
					t.Fatal(err)
				}
				prune = completed.EventID
				completed, err = RecordCompletedEventTx(ctx, tx, observation("intermediate", "apply_rolled_back", SeverityWarning, now.AddDate(0, 0, -10)))
				if err != nil {
					t.Fatal(err)
				}
				intermediate = completed.EventID
			})
			if err := PruneNotificationRetention(ctx, s, days, now); err != nil {
				t.Fatal(err)
			}
			for key, id := range keep {
				if _, err := QueryEventByID(ctx, s.WriterDB(), id, SingleEventOptions{}); err != nil {
					t.Fatalf("opening %s was pruned: %v", key, err)
				}
			}
			if _, err := QueryEventByID(ctx, s.WriterDB(), prune, SingleEventOptions{}); err == nil {
				t.Fatal("expired completed incident survived retention")
			}
			if _, err := QueryEventByID(ctx, s.WriterDB(), intermediate, SingleEventOptions{}); (err != nil) != (days == 7) {
				t.Fatalf("intermediate event under %d-day retention: %v", days, err)
			}
			wantObservations := 5
			if days == 0 {
				wantObservations++
			}
			if got := countNotifyRows(t, s, "incident_observations"); got != wantObservations {
				t.Fatalf("retained observation ledger rows = %d, want %d", got, wantObservations)
			}
		})
	}
}
