package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

const (
	crV2CLIMissingEvent = "00000000000000000000000000000000"
	crV2CLISignalHome   = "HOOPA_T051_SIGNAL_CHILD_HOME"
)

func TestV2ContractRegressionCLIAllFiveTrees(t *testing.T) {
	if childHome := os.Getenv(crV2CLISignalHome); childHome != "" {
		app := App{Stdout: os.Stdout, Stderr: os.Stderr}
		os.Exit(app.Run([]string{"--home", childHome, "--json", "usage"}))
	}

	raw := us3Read(t, "../../testdata/fixtures/v2/golden/api-envelopes.json")
	var goldens map[string]json.RawMessage
	opsMust(t, json.Unmarshal([]byte(raw), &goldens))
	type readCommand struct {
		key, human string
		args       []string
	}
	readCommands := []readCommand{
		{"usage_empty_offline", "Usage unknown. No metering observations.", []string{"usage"}},
		{"quota_empty_offline", "No subscriptions.", []string{"quota"}},
		{"health_empty_offline", "No outage rounds recorded.", []string{"health", "status"}},
		{"events_empty_offline", "No events.", []string{"events", "list"}},
	}
	liveCommands := []struct {
		key, human string
		exit       int
		args       []string
	}{
		{"health_check_ok", "No subscriptions refreshed.", 0, []string{"health", "check", "--all"}},
		{"notify_channels_default", "terminal-log (terminal-log, enabled)", 0, []string{"notify", "channels"}},
		{"notify_test_builtin_rejected", "built-in channel terminal-log cannot be tested", 3, []string{"notify", "test", "terminal-log"}},
	}

	t.Run("help", func(t *testing.T) {
		for _, args := range [][]string{
			{"usage"}, {"quota"}, {"health", "status"}, {"health", "check"},
			{"events", "list"}, {"events", "show"}, {"notify", "channels"}, {"notify", "test"}, {"sub", "add"},
		} {
			t.Run(strings.Join(args, "_"), func(t *testing.T) {
				f := us3NewCLI(t, filepath.Join(t.TempDir(), "help-home"))
				human, stderr := f.call(0, append(append([]string{}, args...), "--help")...)
				jsonOut, jsonErr := f.call(0, append([]string{"--help", "--json"}, args...)...)
				usage := us3JSON[map[string]string](t, jsonOut)["usage"]
				if stderr != "" || jsonErr != "" || strings.TrimSpace(human) != usage ||
					!strings.Contains(usage, "hoopa "+args[0]) ||
					(args[0] == "sub" && !strings.Contains(usage, "--shared true|false|unknown")) {
					t.Fatalf("%v help output %q, %q, stderr %q %q", args, human, usage, stderr, jsonErr)
				}
			})
		}
	})

	t.Run("uninitialized_home", func(t *testing.T) {
		f := us3NewCLI(t, filepath.Join(t.TempDir(), "empty-home"))
		for _, tc := range readCommands {
			for _, flags := range [][]string{{"--json"}, {"--json", "--offline"}} {
				now := time.Now().UTC()
				out, errOut := f.call(0, append(append([]string{}, tc.args...), flags...)...)
				if errOut != "" {
					t.Errorf("%v: unexpected stderr %q", tc.args, errOut)
				}
				crV2CLIGolden(t, out, goldens[tc.key], now, time.Time{})
			}
			human, stderr := f.call(0, append(append([]string{}, tc.args...), "--offline")...)
			if stderr != "" || !strings.Contains(human, tc.human) {
				t.Errorf("%v: expected %q in stdout, got %q, stderr %q", tc.args, tc.human, human, stderr)
			}
			crV2CLIReportMetadata(t, human, "unknown", "none")
		}
		out, _ := f.call(3, "events", "show", crV2CLIMissingEvent, "--offline", "--json")
		crV2CLIGolden(t, out, goldens["event_show_not_found"], time.Time{}, time.Time{})
		for _, tc := range liveCommands {
			out, stderr := f.call(4, append([]string{"--json"}, tc.args...)...)
			crV2CLIError(t, out, stderr, 4, "daemon_offline", "")
		}
		for _, args := range [][]string{{"health", "check"}, {"notify", "channels"}, {"notify", "test", "foo"}} {
			out, stderr := f.call(2, append(args, "--offline", "--json")...)
			crV2CLIError(t, out, stderr, 2, "invalid_request", "")
		}
		for _, args := range [][]string{
			{"notify", "test", "--offline", "foo"}, {"notify", "test", "--bogus", "foo"},
			{"notify", "test", "--", "-ops", "--offline"}, {"notify", "test", "-ops"},
			{"events", "list", "--scope-name", "foo"}, {"events", "list", "--after", "1"},
		} {
			out, stderr := f.call(2, append([]string{"--json"}, args...)...)
			crV2CLIError(t, out, stderr, 2, "invalid_request", "")
		}
		_, err := os.Lstat(f.home)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("empty-home commands created %s or stat failed: %v", f.home, err)
		}
	})

	t.Run("live_and_offline", func(t *testing.T) {
		f := us3NewCLI(t, t.TempDir())
		config, err := store.OpenRoot(f.paths.ConfigDir, true)
		opsMust(t, err)
		t.Cleanup(func() { opsMust(t, config.Close()) })
		cfg := store.DefaultConfig()
		cfg.Core.Binary = testTrueBinary(t)
		opsMust(t, store.WriteConfig(config, cfg))
		initializedAt := time.Now().UTC()
		discovery, stop := crV2CLIStartDaemon(t, f.paths)
		for _, tc := range readCommands {
			now := time.Now().UTC()
			out, stderr := f.call(0, append([]string{"--json"}, tc.args...)...)
			crV2CLIGolden(t, out, goldens[tc.key], now, initializedAt)
			if stderr != "" {
				t.Errorf("%v: unexpected stderr %q", tc.args, stderr)
			}
			human, stderr := f.call(0, tc.args...)
			if !strings.Contains(human, tc.human) || stderr != "" {
				t.Errorf("%v: expected %q in stdout, got %q, stderr %q", tc.args, tc.human, human, stderr)
			}
		}
		for _, tc := range liveCommands {
			out, stderr := f.call(tc.exit, append([]string{"--json"}, tc.args...)...)
			if stderr != "" {
				t.Errorf("%v: unexpected stderr %q", tc.args, stderr)
			}
			crV2CLIGolden(t, out, goldens[tc.key], time.Time{}, initializedAt)
			human, stderr := f.call(tc.exit, tc.args...)
			if !strings.Contains(human+stderr, tc.human) {
				t.Errorf("%v: expected %q in human output", tc.args, tc.human)
			}
		}
		out, _ := f.call(3, "events", "show", crV2CLIMissingEvent, "--json")
		crV2CLIGolden(t, out, goldens["event_show_not_found"], time.Time{}, time.Time{})
		out, stderr := f.call(2, "events", "show", "bad!", "--json")
		crV2CLIError(t, out, stderr, 2, "invalid_request", "invalid_event_id")

		badToken := discovery
		badToken.Token = strings.Repeat("b", 64)
		writeTestDiscovery(t, f.paths, badToken)
		out, stderr = f.call(5, "usage", "--json")
		crV2CLIError(t, out, stderr, 5, "unauthorized", "")
		crV2CLINoSecrets(t, out+stderr, discovery.Token, badToken.Token)
		writeTestDiscovery(t, f.paths, discovery)

		var delivered atomic.Int32
		var disconnect atomic.Bool
		const headerSecret = "fixture-private-header-value"
		receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Fixture") != headerSecret {
				t.Error("notification did not send its configured custom header")
			}
			delivered.Add(1)
			if disconnect.Load() {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(receiver.Close)
		webhook := receiver.URL + "/fixture-private-webhook"
		urlFile := filepath.Join(f.paths.ConfigDir, "webhook.secret")
		routeURLFile := filepath.Join(f.paths.ConfigDir, "routed.secret")
		headersFile := filepath.Join(f.paths.ConfigDir, "headers.secret")
		opsMust(t, os.WriteFile(urlFile, []byte(webhook+"\n"), 0o600))
		opsMust(t, os.WriteFile(routeURLFile, []byte(strings.Replace(webhook, "http://", "https://", 1)+"\n"), 0o600))
		opsMust(t, os.WriteFile(headersFile, []byte("X-Fixture: "+headerSecret+"\n"), 0o600))
		enabled := true
		hook := notify.ChannelConfig{
			Name: "webhook", Type: "webhook", InstanceID: strings.Repeat("a", 32), Enabled: &enabled,
			URLFile: urlFile, HeadersFile: headersFile, Fetch: store.FetchConfig{Mode: "direct"},
			AllowInsecureLoopback: true, TimeoutMS: 500, MaxAttempts: 1, MaxPendingDeliveries: 16,
		}
		routed := hook
		routed.Name, routed.InstanceID, routed.URLFile = "routed", strings.Repeat("b", 32), routeURLFile
		routed.Fetch = store.FetchConfig{Mode: "route", Route: "missing-route"}
		dash := hook
		dash.Name, dash.InstanceID = "-ops", strings.Repeat("c", 32)
		yml, err := yaml.Marshal(notify.NotifyConfig{SchemaVersion: "v1", Channels: []notify.ChannelConfig{hook, routed, dash}})
		opsMust(t, err)
		opsMust(t, config.WriteFileAtomic("notify.yaml", yml, 0o600))
		secrets := []string{discovery.Token, webhook, "fixture-private-webhook", headerSecret, urlFile, routeURLFile, headersFile}

		out, stderr = f.call(6, "notify", "test", "routed", "--json")
		crV2CLIError(t, out, stderr, 6, "route_unavailable", "outbound_route_unavailable")
		crV2CLINoSecrets(t, out+stderr, secrets...)
		if got := delivered.Load(); got != 0 {
			t.Fatalf("unavailable explicit route sent %d webhooks", got)
		}
		for _, args := range [][]string{{"notify", "channels"}, {"notify", "channels", "--json"}, {"notify", "test", "webhook"}} {
			out, stderr := f.call(0, args...)
			crV2CLINoSecrets(t, out+stderr, secrets...)
			if stderr != "" || !strings.Contains(out, "webhook") {
				t.Errorf("%v: missing configured channel or unexpected stderr", args)
			}
		}
		out, stderr = f.call(0, "notify", "test", "--", "-ops", "--json")
		crV2CLINoSecrets(t, out+stderr, secrets...)
		sent := us3JSON[notify.TestSendResult](t, out)
		if stderr != "" || sent.Channel != "-ops" || sent.Status != "confirmed" || sent.EventID == "" || sent.OfflineSnapshotStale ||
			sent.HTTPStatus == nil || *sent.HTTPStatus != 200 || delivered.Load() != 2 {
			t.Fatalf("unexpected test delivery outcome %+v, received %d", sent, delivered.Load())
		}
		disconnect.Store(true)
		out, stderr = f.call(1, "notify", "test", "--", "-ops", "--json")
		crV2CLIError(t, out, stderr, 1, "notify_delivery_failed", "")
		crV2CLINoSecrets(t, out+stderr, secrets...)
		details := contractJSON(t, []byte(out))["error"].(map[string]any)["details"].(map[string]any)
		failedID, ok := details["event_id"].(string)
		if !ok || failedID == "" || failedID == sent.EventID || details["http_status"] != nil || delivered.Load() != 3 {
			t.Fatalf("unexpected disconnected delivery outcome %v, received %d", details, delivered.Load())
		}

		history := append(append([]readCommand{}, readCommands...),
			readCommand{args: []string{"events", "show", sent.EventID}},
			readCommand{args: []string{"events", "show", failedID}},
		)
		online := make([]map[string]any, len(history))
		for i, tc := range history {
			out, stderr := f.call(0, append([]string{"--json"}, tc.args...)...)
			crV2CLINoSecrets(t, out+stderr, secrets...)
			online[i] = contractJSON(t, []byte(out))
			if tc.args[0] == "events" {
				crV2CLIDeliveryHistory(t, tc.args, online[i], sent.EventID, failedID)
			}
			if tc.args[0] == "events" && i < len(history)-1 {
				human, stderr := f.call(0, tc.args...)
				crV2CLINoSecrets(t, human+stderr, secrets...)
				if !strings.Contains(human, "-ops confirmed") {
					t.Errorf("%v: human history lost delivery state", tc.args)
				}
			}
		}
		confirmed := online[len(history)-2]["data"].(map[string]any)["event"].(map[string]any)
		out, stderr = f.call(0, "events", "list", "--scope", "core", "--after-seq", confirmed["event_seq"].(json.Number).String(), "--json")
		filtered := contractJSON(t, []byte(out))["data"].(map[string]any)["events"].([]any)
		if stderr != "" || len(filtered) != 1 || filtered[0].(map[string]any)["event_id"] != failedID {
			t.Fatalf("unexpected events after the confirmed delivery: %s, stderr %q", out, stderr)
		}
		stop()

		// A corrupt discovery file makes an accidental attempt to consult the daemon fail.
		runtime, err := f.paths.OpenRuntime(true)
		opsMust(t, err)
		opsMust(t, runtime.WriteFileAtomic(store.DaemonDiscoveryFile, []byte("{invalid"), 0o600))
		opsMust(t, runtime.Close())
		opsMust(t, os.Chmod(f.paths.StateDir, 0o500))
		t.Cleanup(func() { opsMust(t, os.Chmod(f.paths.StateDir, 0o700)) })
		before := crV2CLIFileImage(t, f.home)
		for i, tc := range history {
			out, stderr := f.call(0, append(append([]string{"--json"}, tc.args...), "--offline")...)
			crV2CLINoSecrets(t, out+stderr, secrets...)
			offline := contractJSON(t, []byte(out))
			if tc.args[0] == "events" {
				crV2CLIDeliveryHistory(t, tc.args, offline, sent.EventID, failedID)
				latest, ok := offline["data"].(map[string]any)["latest_observed_at"].(string)
				if !ok || latest == "" {
					t.Fatalf("%v: missing latest observation in %s", tc.args, out)
				}
				human, stderr := f.call(0, append(append([]string{}, tc.args...), "--offline")...)
				crV2CLINoSecrets(t, human+stderr, secrets...)
				if stderr != "" {
					t.Errorf("%v: unexpected offline stderr %q", tc.args, stderr)
				}
				crV2CLIReportMetadata(t, human, "unknown", latest)
			}
			crV2CLIProjection(t, tc.args, online[i], offline)
		}
		if after := crV2CLIFileImage(t, f.home); !reflect.DeepEqual(before, after) {
			t.Error("explicit offline reads changed the custom home")
		}
	})

	t.Run("broken_snapshots", func(t *testing.T) {
		broken := us3NewCLI(t, t.TempDir())
		state := broken.stateRoot()
		for _, tc := range []struct{ file, code string }{
			{"telemetry.db", "telemetry_snapshot_unavailable"},
			{"telemetry-ro.db", "telemetry_snapshot_corrupt"},
		} {
			opsMust(t, state.WriteFileAtomic(tc.file, []byte("not a sqlite image"), 0o600))
			for _, args := range [][]string{{"usage"}, {"quota"}, {"health", "status"}, {"events", "list"}, {"events", "show", crV2CLIMissingEvent}} {
				out, stderr := broken.call(1, append(append([]string{"--json"}, args...), "--offline")...)
				crV2CLIError(t, out, stderr, 1, tc.code, "")
			}
		}
	})

	t.Run("sub_add_shared", func(t *testing.T) {
		crV2CLISubShared(t)
	})
	t.Run("signals", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sig  syscall.Signal
		}{{"SIGINT", syscall.SIGINT}, {"SIGTERM", syscall.SIGTERM}} {
			t.Run(tc.name, func(t *testing.T) { crV2CLISignal(t, tc.sig, tc.name) })
		}
	})
}

func crV2CLIDeliveryHistory(t *testing.T, args []string, envelope map[string]any, confirmedID, failedID string) {
	t.Helper()
	data := envelope["data"].(map[string]any)
	var events []any
	if args[1] == "list" {
		events = data["events"].([]any)
	} else {
		events = []any{data["event"]}
	}
	seen := make(map[string]bool)
	for _, value := range events {
		event := value.(map[string]any)
		id := event["event_id"].(string)
		seen[id] = true
		deliveries := event["deliveries"].([]any)
		if len(deliveries) != 1 {
			t.Fatalf("%v: event %s has %d deliveries, want 1", args, id, len(deliveries))
		}
		delivery := deliveries[0].(map[string]any)
		if len(delivery) != 8 {
			t.Fatalf("%v: event %s has unexpected delivery fields: %v", args, id, delivery)
		}
		for _, key := range []string{"channel_name", "channel_type", "status", "attempt_count", "max_attempts", "last_http_status", "last_error", "completed_at"} {
			if _, ok := delivery[key]; !ok {
				t.Errorf("%v: event %s delivery is missing %s", args, id, key)
			}
		}
		var wantStatus any = json.Number("200")
		if id == failedID {
			wantStatus = nil
		}
		if got := delivery["last_http_status"]; got != wantStatus {
			t.Errorf("%v: event %s last_http_status = %v (%T), want %v", args, id, got, got, wantStatus)
		}
	}
	if (args[1] == "list" && (!seen[confirmedID] || !seen[failedID])) || (args[1] == "show" && !seen[args[2]]) {
		t.Errorf("%v: missing expected delivery history, got event IDs %v", args, seen)
	}
}

func TestV2ContractRegressionCLIUsageOfflineMeasuredGap(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	out, stderr := f.call(0, "usage", "summary", "--offline")
	if stderr != "" || !strings.Contains(out, "Latest observed: none\n") {
		t.Fatalf("empty offline usage = %q, stderr %q", out, stderr)
	}
	ctx := t.Context()
	telemetry, err := meter.Open(ctx, f.stateRoot())
	opsMust(t, err)
	t.Cleanup(func() { opsMust(t, telemetry.Close()) })

	dayStart := time.Now().UTC().Truncate(24 * time.Hour)
	start := dayStart.Add(time.Minute)
	last := start.Add(time.Hour + 123*time.Nanosecond)
	first := meter.TickInput{
		Core:       meter.CoreIdentity{BootID: "fixture-boot", PID: 123, Starttime: 1, CoreStartedAt: start},
		ObservedAt: start, ProvenanceKnown: true,
		MeteringCfg: store.DefaultConfig().EffectiveMetering(),
	}
	collector := meter.NewReconciler(telemetry)
	opsMust(t, collector.IngestTick(ctx, first))
	next := first
	next.ObservedAt, next.UploadTotal, next.DownloadTotal = start.Add(time.Second), 2, 3
	opsMust(t, collector.IngestTick(ctx, next))
	opsMust(t, telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: next.ObservedAt}))

	out, stderr = f.call(0, "usage", "summary", "--offline")
	if stderr != "" || !strings.Contains(out, "Has gap: false\n") ||
		!strings.Contains(out, "Gap included: 0 bytes\n") || !strings.Contains(out, " total 5\n") {
		t.Fatalf("measured gap-free offline usage = %q, stderr %q", out, stderr)
	}

	resume := next
	resume.ObservedAt = last
	resume.UploadTotal += 30
	resume.DownloadTotal += 50
	// A new collector resumes on the same process with both counters continuous.
	opsMust(t, meter.NewReconciler(telemetry).IngestTick(ctx, resume))
	opsMust(t, telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: last.Add(time.Minute)}))

	out, stderr = f.call(0, "usage", "summary", "--offline")
	if stderr != "" {
		t.Fatalf("unexpected offline usage stderr: %q", stderr)
	}
	for _, want := range []string{
		"Daemon state: unknown\n",
		"Latest observed: " + last.Format(time.RFC3339Nano) + "\n",
		"Has gap: true\n",
		"Gap included: 80 bytes\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("offline usage missing %q in %q", want, out)
		}
	}
}

func TestV2ContractRegressionCLIQuotaOfflineObservationTimes(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	ctx := t.Context()
	telemetry, err := meter.Open(ctx, f.stateRoot())
	opsMust(t, err)
	t.Cleanup(func() { opsMust(t, telemetry.Close()) })

	fetched := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	observed := fetched.Add(2 * time.Hour)
	const registrationID = "fixture-quota"
	total := int64(1000)
	tx, err := telemetry.WriterDB().BeginTx(ctx, nil)
	opsMust(t, err)
	defer tx.Rollback()
	_, err = meter.CommitCapturedJournalTx(ctx, tx, []meter.CapturedJournal{
		{
			RegistrationID: registrationID, SubscriptionName: "primary", SourceType: "url_file", HeadSeq: 1,
			Entries: []sub.ObservationEntry{{
				RegistrationID: registrationID, SubscriptionName: "primary", SourceType: "url_file", AttemptSeq: 1,
				AttemptedAt: fetched, FetchedAt: &fetched, Status: "ok", HasValidCache: true, LastValidAt: &fetched,
				Userinfo: &sub.SubscriptionUserinfo{Upload: 20, Download: 30, Total: &total},
			}},
		},
		{RegistrationID: "fixture-no-quota", SubscriptionName: "secondary", SourceType: "file"},
	}, fetched)
	opsMust(t, err)
	opsMust(t, tx.Commit())

	start := fetched.Add(time.Second)
	sample := meter.TickInput{
		Core:       meter.CoreIdentity{BootID: "fixture-boot", PID: 123, Starttime: 1, CoreStartedAt: start},
		ObservedAt: start, ProvenanceKnown: true, MeteringCfg: store.DefaultConfig().EffectiveMetering(),
		Connections: []meter.ObservedConnection{{
			ConnID: "fixture-connection", ConnStart: meter.FormatTimestamp(start), TrafficClass: "proxied",
			RouteName: "edge", NodeName: "primary::node", SubscriptionName: "primary", RegistrationID: registrationID,
		}},
	}
	collector := meter.NewReconciler(telemetry)
	opsMust(t, collector.IngestTick(ctx, sample))
	sample.ObservedAt, sample.UploadTotal, sample.Connections[0].Upload = observed, 7, 7
	opsMust(t, collector.IngestTick(ctx, sample))
	opsMust(t, telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: observed.Add(time.Minute)}))

	quota, stderr := f.call(0, "quota", "--offline")
	if stderr != "" {
		t.Fatalf("unexpected offline quota stderr %q", stderr)
	}
	const latest = "2026-01-01T10:00:00Z"
	crV2CLIReportMetadata(t, quota, "unknown", latest)
	if !regexp.MustCompile(`  Snapshot age: [0-9]+ seconds( \(stale\))?\n  Snapshot fetched: 2026-01-01T08:00:00Z\n`).MatchString(quota) {
		t.Errorf("offline quota missing provider fetch time alongside snapshot age in %q", quota)
	}
	for _, want := range []string{
		"  Snapshot age: unknown\n  Snapshot fetched: unknown\n",
		"  Raw local attributable bytes: 7 (7 upload, 0 download)\n",
	} {
		if !strings.Contains(quota, want) {
			t.Errorf("offline quota missing %q in %q", want, quota)
		}
	}
	status, stderr := f.call(0, "health", "--offline")
	if stderr != "" {
		t.Fatalf("unexpected offline health stderr %q", stderr)
	}
	crV2CLIReportMetadata(t, status, "unknown", latest)
}

func TestV2ContractRegressionOutageOccurrenceSurvivesListenerLoss(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	ctx := t.Context()
	telemetry, err := meter.Open(ctx, f.stateRoot())
	opsMust(t, err)
	t.Cleanup(func() { opsMust(t, telemetry.Close()) })

	const registrationID = "fixture-reg"
	const node = "primary::node"
	firstTarget, secondTarget := "https://one.example/204", "https://two.example/204"
	start := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	req := meter.OutageCommitRequest{
		Inventory: health.OutageInventory{
			Routes: []health.OutageRoute{{
				ProvenanceRoute: store.ProvenanceRoute{Name: "edge", Type: "pinned", EligibleCandidates: []string{node}},
				Status:          "available",
			}},
			Subscriptions: []health.OutageSubscription{{
				ProvenanceSubscription: store.ProvenanceSubscription{Name: "primary", RegistrationID: registrationID, AllNodes: []string{node}},
			}},
		},
		Config:      store.DefaultConfig().EffectiveHealth().Outage,
		TriggerKind: "scheduled", StartedAt: start, CompletedAt: start.Add(time.Second), EpochKey: "fixture-epoch",
		ExecutionStatus: "completed", DirectCheckOutcome: "ok", Outcome: "completed",
		QualifyingTargets: []string{firstTarget, secondTarget},
		Probes: map[string]map[string]health.ProbeOutcome{
			node: {firstTarget: health.CandidateTargetFailed, secondTarget: health.CandidateTargetFailed},
		},
	}
	commitRound := func(wantEvents int) {
		t.Helper()
		result, err := meter.CommitOutageRound(ctx, telemetry, req, nil)
		opsMust(t, err)
		if result.Round.Outcome != "completed" || result.EventsEmitted != wantEvents {
			t.Fatalf("round %d outcome %s with %d events, want completed with %d", result.Round.RoundID, result.Round.Outcome, result.EventsEmitted, wantEvents)
		}
		req.StartedAt = req.CompletedAt.Add(time.Duration(req.Config.ReprobeIntervalSec) * time.Second)
		req.CompletedAt = req.StartedAt.Add(time.Second)
	}
	commitRound(0)
	commitRound(1)
	db := telemetry.WriterDB()
	const openOccurrence = `SELECT occurrence_id FROM incidents WHERE incident_key = ? AND state = 'open'`
	key := "subscription_outage:" + registrationID
	var original string
	opsMust(t, db.QueryRowContext(ctx, openOccurrence, key).Scan(&original))
	if original == "" {
		t.Fatal("opening did not produce an occurrence ID")
	}
	checkOccurrence := func() {
		t.Helper()
		var current string
		var events int
		opsMust(t, db.QueryRowContext(ctx, openOccurrence, key).Scan(&current))
		opsMust(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE event_type = 'subscription_outage'`).Scan(&events))
		if current != original || events != 1 {
			t.Fatalf("open occurrence = %q with %d events, want %q with only its opening event", current, events, original)
		}
	}
	req.Inventory.Routes[0].Status, req.Inventory.Routes[0].Reason = "unavailable", "listener_missing"
	opsMust(t, meter.ReconcileOutageInventoryStore(ctx, telemetry, req.Inventory, req.StartedAt, nil))
	checkOccurrence()
	req.Inventory.Routes[0].Status, req.Inventory.Routes[0].Reason = "available", ""
	for range req.Config.MinConsecutiveRounds {
		commitRound(0)
	}
	checkOccurrence()
}

func TestV2ContractRegressionCLIQuotaMetadataWarning(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	body := us3Read(t, "../../testdata/fixtures/v1/sub-a.yaml")
	const malformedHeader = "upload=not-a-number; download=20; total=1000"
	var userinfo atomic.Value
	userinfo.Store(malformedHeader)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", userinfo.Load().(string))
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(upstream.Close)
	sourceURL := upstream.URL + "/fixture-private-subscription"
	sourceFile := filepath.Join(f.home, "subscription.secret")
	opsMust(t, os.WriteFile(sourceFile, []byte(sourceURL+"\n"), 0o600))
	checkWarning := func(args ...string) {
		t.Helper()
		out, stderr := f.call(0, args...)
		crV2CLINoSecrets(t, out+stderr, sourceURL, "not-a-number")
		if stderr != "" || !strings.Contains(out, "primary (url_file, ok,") ||
			!strings.Contains(out, "Quota metadata warning: invalid_syntax (prior valid baseline preserved if present)") {
			t.Fatalf("%v: missing refresh success or metadata warning: %q, stderr %q", args, out, stderr)
		}
	}
	checkWarning("sub", "add", "primary", "--url-file", sourceFile, "--shared", "true")
	userinfo.Store("upload=10; download=20; total=1000; expire=253402300800")
	out, stderr := f.call(0, "sub", "update", "primary")
	if stderr != "" || !strings.Contains(out, "Quota metadata warning: invalid_expire_timestamp") ||
		strings.Contains(out, "prior valid baseline preserved") {
		t.Fatalf("invalid expiry should warn while retaining the new counters: %q, stderr %q", out, stderr)
	}
	userinfo.Store("upload=10; download=20; total=1000")
	out, stderr = f.call(0, "sub", "update", "primary")
	if stderr != "" || strings.Contains(out, "Quota metadata warning") {
		t.Fatalf("valid metadata produced a warning: %q, stderr %q", out, stderr)
	}
	userinfo.Store(malformedHeader)
	checkWarning("sub", "update", "primary")
	checkWarning("sub", "update", "--all")

	_, stop := crV2CLIStartDaemon(t, f.paths)
	out, stderr = f.call(0, "quota")
	crV2CLINoSecrets(t, out+stderr, sourceURL, "not-a-number")
	if stderr != "" {
		t.Fatalf("unexpected quota stderr: %q", stderr)
	}
	for _, want := range []string{
		"Quota metadata warning: invalid_syntax", "Remote used / total: 30 bytes / 1000 bytes",
		"lower-bound estimate", "Usage on other devices sharing the plan", "estimated remaining quota optimistic",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("quota missing %q in %q", want, out)
		}
	}
	stop()
}

func TestV2ContractRegressionCLIPopulatedHealthStatus(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	first, second := httptest.NewServer(handler), httptest.NewServer(handler)
	t.Cleanup(first.Close)
	t.Cleanup(second.Close)
	config, err := store.OpenRoot(f.paths.ConfigDir, true)
	opsMust(t, err)
	cfg := store.DefaultConfig()
	cfg.Core.Binary = testTrueBinary(t)
	allowLoopback := true
	cfg.Health = &store.HealthConfig{
		Outage: &store.HealthOutageConfig{AllowLoopbackTargets: &allowLoopback, Targets: []string{first.URL, second.URL}},
	}
	opsMust(t, store.WriteConfig(config, cfg))
	opsMust(t, config.Close())
	_, stop := crV2CLIStartDaemon(t, f.paths)
	out, _ := f.call(0, "health", "check", "--outage", "--json")
	round := us3JSON[healthCheckReply](t, out).OutageRound
	if round == nil || round.CompletedAt == nil || round.DirectCheckOutcome != "local_network_loss" {
		t.Fatalf("expected a completed outage round with local network loss: %s", out)
	}
	for _, flags := range [][]string{nil, {"--offline"}} {
		args := append([]string{"health", "status"}, flags...)
		out, stderr := f.call(0, append(args, "--json")...)
		data := contractJSON(t, []byte(out))["data"].(map[string]any)
		monitoring := data["monitoring"].(map[string]any)
		if _, exists := data["last_outage_round"]; exists {
			t.Errorf("%v: exposed undocumented last_outage_round: %s", args, out)
		}
		if stderr != "" || monitoring["last_outage_round_at"] != *round.CompletedAt ||
			monitoring["last_direct_connectivity"] != round.DirectCheckOutcome {
			t.Errorf("%v: incorrect monitoring JSON %v, stderr %q", args, monitoring, stderr)
		}
		human, stderr := f.call(0, args...)
		if stderr != "" || !strings.Contains(human, "Last outage round at "+*round.CompletedAt) ||
			!strings.Contains(human, "Last direct connectivity: "+round.DirectCheckOutcome) {
			t.Errorf("%v: missing outage monitoring in human output %q, stderr %q", args, human, stderr)
		}
	}
	stop()
}

func crV2CLIGolden(t *testing.T, out string, golden json.RawMessage, now, initializedAt time.Time) {
	t.Helper()
	got, want := contractJSON(t, []byte(out)), contractJSON(t, golden)
	if data, ok := want["data"].(map[string]any); ok {
		if !initializedAt.IsZero() {
			if data["source"] == "offline_snapshot" {
				data["source"], data["daemon_state"], data["commit_seq"] = "live_daemon", "running", json.Number("1")
			}
			actual := got["data"].(map[string]any)
			expected := data
			if nested, ok := data["health"].(map[string]any); ok {
				expected = nested
				actual = actual["health"].(map[string]any)
			}
			if expected["monitoring"] != nil {
				// The live daemon saves its initial monitoring config as an observation.
				observed, err := time.Parse(time.RFC3339Nano, fmt.Sprint(actual["latest_observed_at"]))
				if err != nil || observed.Before(initializedAt) || observed.After(time.Now().UTC()) {
					t.Fatalf("invalid observation time for initial monitoring config: %v (%v)", actual["latest_observed_at"], err)
				}
				expected["commit_seq"], expected["has_observations"], expected["latest_observed_at"] = json.Number("1"), true, actual["latest_observed_at"]
			}
		}
		if expected, ok := data["window"].(map[string]any); ok {
			actual := got["data"].(map[string]any)["window"].(map[string]any)
			from, err := time.Parse(time.RFC3339, fmt.Sprint(actual["start_at"]))
			opsMust(t, err)
			to, err := time.Parse(time.RFC3339, fmt.Sprint(actual["end_at"]))
			opsMust(t, err)
			if from.Before(now.Truncate(24*time.Hour)) || from.After(time.Now().UTC().Truncate(24*time.Hour)) ||
				!from.Equal(from.UTC().Truncate(24*time.Hour)) || to.Sub(from) != 24*time.Hour {
				t.Fatalf("invalid UTC day boundaries %s to %s", from, to)
			}
			expected["start_at"], expected["end_at"] = from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %s\nwant %+v", out, want)
	}
}

func crV2CLIStartDaemon(t *testing.T, paths store.Paths) (store.DaemonDiscovery, func()) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	opsMust(t, err)
	listen := l.Addr().String()
	opsMust(t, l.Close())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = daemon.Run(ctx, paths, daemon.Options{Listen: listen, SettlementTimeout: time.Second})
		close(done)
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
			opsMust(t, runErr)
		case <-time.After(10 * time.Second):
			t.Error("fixture daemon did not stop")
		}
	})
	t.Cleanup(stop)
	timeout := time.NewTimer(8 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if root, err := paths.OpenRuntime(false); err == nil {
			discovery, err := store.ReadDaemonDiscovery(root)
			opsMust(t, root.Close())
			if err == nil {
				return discovery, stop
			}
		}
		select {
		case <-done:
			t.Fatalf("fixture daemon exited before publishing discovery: %v", runErr)
		case <-timeout.C:
			t.Fatal("fixture daemon did not publish discovery")
		case <-tick.C:
		}
	}
}

func crV2CLIError(t *testing.T, out, stderr string, exit int, code, reason string) {
	t.Helper()
	var env struct {
		SchemaVersion string          `json:"schema_version"`
		OK            *bool           `json:"ok"`
		Data          json.RawMessage `json:"data"`
		Error         store.ErrorInfo `json:"error"`
	}
	if stderr != "" || json.Unmarshal([]byte(out), &env) != nil || env.SchemaVersion != "v1" ||
		env.OK == nil || *env.OK || env.Data != nil || env.Error.ExitCode != exit || env.Error.Code != code ||
		env.Error.Message == "" || (reason != "" && env.Error.Details["reason"] != reason) {
		t.Fatalf("want v1 error %q (exit %d, reason %q), got %s, stderr %q", code, exit, reason, out, stderr)
	}
}

func crV2CLINoSecrets(t *testing.T, output string, secrets ...string) {
	t.Helper()
	for i, secret := range secrets {
		if strings.Contains(output, secret) {
			t.Errorf("stdout/stderr exposed secret fixture %d", i)
		}
	}
}

func crV2CLIReportMetadata(t *testing.T, output, daemonState, latest string) {
	t.Helper()
	for _, line := range []string{"Daemon state: " + daemonState, "Latest observed: " + latest} {
		if strings.Count(output, line+"\n") != 1 {
			t.Errorf("expected one %q line in %q", line, output)
		}
	}
}

func crV2CLIProjection(t *testing.T, args []string, live, offline map[string]any) {
	t.Helper()
	l, o := live["data"].(map[string]any), offline["data"].(map[string]any)
	if l["source"] != "live_daemon" || l["daemon_state"] != "running" || l["published_at"] != nil ||
		o["source"] != "offline_snapshot" || o["daemon_state"] != "unknown" {
		t.Fatalf("%v: incorrect source metadata", args)
	}
	if _, err := time.Parse(time.RFC3339Nano, fmt.Sprint(o["published_at"])); err != nil {
		t.Fatalf("%v: missing snapshot publication time: %v", args, err)
	}
	for _, key := range []string{"source", "daemon_state", "published_at"} {
		delete(l, key)
		delete(o, key)
	}
	if !reflect.DeepEqual(live, offline) {
		t.Errorf("%v: online and offline data differ\nonline  %+v\noffline %+v", args, live, offline)
	}
}

type crV2CLIFile struct {
	mode    fs.FileMode
	modTime time.Time
	hash    string
}

func crV2CLIFileImage(t *testing.T, root string) map[string]crV2CLIFile {
	t.Helper()
	image := make(map[string]crV2CLIFile)
	opsMust(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := crV2CLIFile{mode: info.Mode(), modTime: info.ModTime()}
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry.hash = store.SHA256Hex(raw)
		}
		image[path] = entry
		return nil
	}))
	return image
}

func crV2CLISubShared(t *testing.T) {
	t.Helper()
	f := us3NewCLI(t, t.TempDir())
	body := us3Read(t, "../../testdata/fixtures/v1/sub-a.yaml")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(upstream.Close)
	urlPath := "/fixture-private-subscription"
	sourceURL := upstream.URL + urlPath
	sourceFile := filepath.Join(f.home, "subscription.secret")
	opsMust(t, os.WriteFile(sourceFile, []byte(sourceURL+"\n"), 0o600))
	config, err := store.OpenRoot(f.paths.ConfigDir, true)
	opsMust(t, err)
	defer config.Close()
	for _, tc := range []struct{ name, shared string }{{"shared", "true"}, {"dedicated", "false"}, {"unknown", "unknown"}} {
		args := []string{"sub", "add", tc.name, "--url-file", sourceFile, "--shared", tc.shared}
		if tc.name != "shared" {
			args = append(args, "--json")
		}
		out, stderr := f.call(0, args...)
		crV2CLINoSecrets(t, out+stderr, sourceURL, urlPath)
		source, err := sub.LoadSource(config, tc.name)
		opsMust(t, err)
		if tc.shared == "unknown" {
			if source.SharedMultiDevice != nil {
				t.Error("unknown --shared should persist as null/omitted")
			}
		} else if source.SharedMultiDevice == nil || *source.SharedMultiDevice != (tc.shared == "true") {
			t.Errorf("--shared=%s did not persist", tc.shared)
		}
		if tc.name == "shared" {
			if !strings.Contains(out, tc.name) {
				t.Errorf("missing subscription name in human output: %s", out)
			}
		} else {
			us3JSON[map[string]any](t, out)
		}
	}
	out, stderr := f.call(2, "sub", "add", "invalid", "--url-file", sourceFile, "--shared", "maybe", "--json")
	crV2CLIError(t, out, stderr, 2, "invalid_request", "")
	crV2CLINoSecrets(t, out+stderr, sourceURL, urlPath)
}

func crV2CLISignal(t *testing.T, sig syscall.Signal, reason string) {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	started := make(chan string, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- r.Method + " " + r.URL.Path
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	discovery := liveTestDiscovery(t, paths, server.Listener.Addr().String())
	writeTestDiscovery(t, paths, discovery)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	binary, err := os.Executable()
	opsMust(t, err)
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestV2ContractRegressionCLIAllFiveTrees$")
	cmd.Env = append(os.Environ(), crV2CLISignalHome+"="+home)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	opsMust(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case got := <-started:
		if got != "GET /v1/usage" {
			t.Errorf("unexpected request before signal: %s", got)
		}
	case err := <-done:
		t.Fatalf("CLI exited before starting RPC: %v, %s %s", err, &stdout, &stderr)
	case <-ctx.Done():
		<-done
		t.Fatalf("CLI did not start RPC before timeout: %s %s", &stdout, &stderr)
	}
	opsMust(t, cmd.Process.Signal(sig))
	err = <-done
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 130 {
		t.Fatalf("CLI exit after %s: %v, %s %s", reason, err, &stdout, &stderr)
	}
	crV2CLIError(t, stdout.String(), stderr.String(), 130, "interrupted", reason)
	crV2CLINoSecrets(t, stdout.String()+stderr.String(), discovery.Token)
}

func TestV2ContractRegressionV1CanonicalCompat(t *testing.T) {
	base, home := t.TempDir(), t.TempDir()
	for _, key := range []string{"HOOPA_HOME", "HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(key, base)
	}
	f := us3NewCLI(t, home)
	config, err := store.OpenRoot(f.paths.ConfigDir, true)
	opsMust(t, err)
	defer config.Close()
	schemas := filepath.Join(contractGoldenDir, "schemas")
	for _, name := range []string{"config.yaml", "routes.yaml", "routing.yaml", "override.yaml"} {
		opsMust(t, config.WriteFileAtomic(name, []byte(us3Read(t, filepath.Join(schemas, name))), 0o600))
	}
	source := filepath.Join(f.home, "sub-input.yaml")
	us3Write(t, source, us3Read(t, "../../testdata/fixtures/v1/sub-a.yaml"), 0o600)
	f.call(0, "sub", "add", "primary", "--file", source, "--shared", "true")
	candidate := contractCompile(t, f.paths)
	contractGoldenBytes(t, "schemas/mihomo.yaml", candidate.YAML)
	manifest, err := store.CanonicalJSON(candidate.Manifest)
	opsMust(t, err)
	contractGoldenBytes(t, "schemas/manifest.json", manifest)
	if got := store.SHA256Hex(candidate.YAML); candidate.Manifest.MihomoConfigSHA256 != got {
		t.Fatalf("compiled config digest = %s, manifest has %s", got, candidate.Manifest.MihomoConfigSHA256)
	}

	vector := []byte(us3Read(t, filepath.Join(schemas, "canonical-snapshot.json")))
	var legacy store.RuntimeSnapshot
	opsMust(t, json.Unmarshal(vector, &legacy))
	legacy.SnapshotID, legacy.RuntimeInputSHA256, legacy.MihomoConfigSHA256 = "", "", ""
	const digest = "2917f7a6db181ec39b344aac232963f7bb443d37e78a7b08f7b7c43e43a42e52"
	opsMust(t, legacy.SetDigests(digest))
	canonical, err := store.CanonicalJSON(legacy)
	opsMust(t, err)
	if legacy.SnapshotID != "baf4e553bf6a0031" || legacy.MihomoConfigSHA256 != digest || !bytes.Equal(canonical, vector) {
		t.Fatalf("v0.1 canonical digest or bytes changed: %s", canonical)
	}

	declared, err := sub.LoadSource(config, "primary")
	opsMust(t, err)
	journal := "cache/subscriptions/observations/" + declared.RegistrationID
	state := f.stateRoot()
	provenance, err := store.StageProvenance(state, candidate.Provenance)
	opsMust(t, err)
	opsMust(t, store.WritePendingPubEvent(state, store.PendingPubEvent{
		TxID: "1111111111111111", Operation: "apply", Generation: 2, SnapshotID: candidate.Manifest.SnapshotID,
		ProvenanceID: provenance, ProvenanceKnown: true, PublishedAt: time.Now().UTC(),
	}))
	opsMust(t, config.WriteFileAtomic("notify.yaml", []byte("schema_version: v1\nchannels: []\nrules: []\n"), 0o600))
	pathsAndModes := map[string]fs.FileMode{
		"state/provenance":                               fs.ModeDir | 0o700,
		"state/provenance/" + provenance + ".json":       0o600,
		"state/pending-events":                           fs.ModeDir | 0o700,
		"state/pending-events/pub-1111111111111111.json": 0o600,
		"config/notify.yaml":                             0o600,
		"cache/subscriptions/observations":               fs.ModeDir | 0o700,
		journal:                                          fs.ModeDir | 0o700,
		journal + "/head.json":                           0o600,
	}
	for path, mode := range pathsAndModes {
		crV2CLIMode(t, home, path, mode)
	}
	_, stop := crV2CLIStartDaemon(t, f.paths)
	f.call(0, "notify", "channels", "--json")
	f.call(0, "usage", "--offline", "--json")
	stop()
	for _, path := range []string{"state/telemetry.db", "state/telemetry-ro.db"} {
		crV2CLIMode(t, home, path, 0o600)
	}
	entries, err := os.ReadDir(base)
	opsMust(t, err)
	if len(entries) != 0 {
		t.Fatalf("redirected commands wrote to the fallback home: %v", entries)
	}
}

func crV2CLIMode(t *testing.T, home, relative string, mode fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(filepath.Join(home, relative))
	if err != nil {
		t.Errorf("custom home %s: %v", relative, err)
	} else if info.Mode() != mode {
		t.Errorf("custom home %s mode = %s, want %s", relative, info.Mode(), mode)
	}
}
