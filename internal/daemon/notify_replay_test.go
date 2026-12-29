package daemon

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestNotifyReplayControlAndStatus(t *testing.T) {
	f := newContractAPI(t)
	f.start()
	s := f.server
	const endpoint = "/v1/notify/replay"
	crV2CheckAuth(t, s, http.MethodPost, endpoint)
	req := func(method, path, body string, status int) string {
		t.Helper()
		rec := crV2Request(t, s, method, path, body, "Bearer "+s.discovery.Token)
		if rec.Code != status || strings.Contains(rec.Body.String(), "private-fixture") {
			t.Fatalf("response %d %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	req("GET", endpoint, "", 405)
	req("POST", endpoint+"?apply=true", "{}", 400)
	req("POST", endpoint, `{"apply":false,"apply":true}`, 400)
	us1Must(t, f.config.WriteFileAtomic(notify.NotifyConfigFile, []byte("private-fixture: ["), 0600))
	if status := req("GET", "/v1/status", "", 200); !strings.Contains(status, `"state":"config_error"`) {
		t.Fatalf("bad config invisible in %s", status)
	}
	req("POST", endpoint, "{}", 422)
	// Use an isolated writer without a dispatcher. Inspect committed rows
	// directly so no HTTP request to a notification recipient can be made.
	var err error
	s.telemetry, err = meter.Open(t.Context(), s.state)
	us1Must(t, err)
	defer s.telemetry.Close()
	db := s.telemetry.WriterDB()
	tx, err := db.BeginTx(t.Context(), nil)
	us1Must(t, err)
	defer tx.Rollback()
	_, err = notify.RecordObservationTx(t.Context(), tx, notify.ObservationInput{
		IncidentKey: "test", EventType: "route_outage", Severity: "warning", ScopeKind: "route", ScopeName: "main",
		SourceKey: "fixture", ObservedAt: time.Now().UTC(), Summary: "private-fixture"})
	us1Must(t, err)
	us1Must(t, tx.Commit())
	enabled := true
	us1Must(t, f.config.WriteFileAtomic("private-fixture", []byte("https://private-fixture.invalid/test"), 0600))
	us1WriteYAML(t, f.config, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{Name: "ops", Type: "webhook", InstanceID: strings.Repeat("1", 32), Enabled: &enabled,
			URLFile: filepath.Join(f.paths.ConfigDir, "private-fixture"), Fetch: store.FetchConfig{Mode: "direct"}, TimeoutMS: 1000, MaxAttempts: 1, MaxPendingDeliveries: 16}},
		Rules: []notify.RuleConfig{us5V2Rule("ops", "route_outage")},
	})
	for _, tc := range []struct {
		body             string
		expected, queued int
	}{{"{}", 1, 0}, {`{"apply":true}`, 1, 1}, {`{"apply":true}`, 0, 1}} {
		var result struct {
			Data notify.ReplayResult `json:"data"`
		}
		us1Must(t, json.Unmarshal([]byte(req("POST", endpoint, tc.body, 200)), &result))
		if len(result.Data.Deliveries) != tc.expected || outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries") != tc.queued {
			t.Fatalf("unexpected replay %+v", result)
		}
	}
}
