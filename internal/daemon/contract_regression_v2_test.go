package daemon

import (
	"bytes"
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

const crV2MissingEvent = "/v1/events/00000000000000000000000000000000"

func newWebSocketPublicationTest(t *testing.T) (*Server, func(*Server) (*meteringCheckpoint, func() (net.Conn, <-chan error))) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	streams := make(chan net.Conn)
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" || r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "expected connections WebSocket", http.StatusBadRequest)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack connections WebSocket: %v", err)
			return
		}
		accept := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, err = fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"+
			"Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
		if err == nil {
			err = buf.Flush()
		}
		if err != nil {
			t.Errorf("write connections WebSocket upgrade: %v", err)
			_ = conn.Close()
			return
		}
		select {
		case streams <- conn:
		case <-ctx.Done():
			_ = conn.Close()
		}
	}, 1)
	newCollector := func(s *Server) (*meteringCheckpoint, func() (net.Conn, <-chan error)) {
		runtime, err := core.ReadRuntime(s.state)
		us1Must(t, err)
		reconciler := meter.NewReconciler(s.telemetry)
		cfg := store.DefaultConfig().EffectiveMetering()
		var checkpoint meteringCheckpoint
		openStream := func() (net.Conn, <-chan error) {
			t.Helper()
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				done <- s.collectConnections(ctx, reconciler, runtime, cfg, &checkpoint)
			}()
			t.Cleanup(func() {
				cancel()
				outageWait(t, exited)
			})
			conn := outageWait(t, streams)
			t.Cleanup(func() { _ = conn.Close() })
			us1Must(t, conn.SetWriteDeadline(time.Now().Add(5*time.Second)))
			return conn, done
		}
		return &checkpoint, openStream
	}
	return s, newCollector
}

func publishMeteringTestProvenance(t *testing.T, s *Server, seq int, registration string) {
	t.Helper()
	var subs []store.ProvenanceSubscription
	if registration != "" {
		subs = []store.ProvenanceSubscription{{Name: "fixture", RegistrationID: registration, AllNodes: []string{"shared-node"}}}
	}
	id := fmt.Sprintf("%016x", seq)
	raw, err := json.Marshal(subs)
	us1Must(t, err)
	_, err = s.telemetry.WriterDB().ExecContext(t.Context(), `
		INSERT INTO publication_provenance
			(publication_seq, tx_id, generation, snapshot_id, provenance_id, published_at, provenance_known, routes_json, subscriptions_json)
		VALUES (?, ?, ?, ?, ?, ?, 1, '[]', ?)
	`, seq, id, seq, s.current.ActiveSnapshotID, id, meter.FormatTimestamp(time.Now()), string(raw))
	us1Must(t, err)
	s.current.ActiveProvenanceID = id
	s.publishMemory(s.current)
}

func meteringTestConnection(id string, started time.Time, upload int) string {
	return fmt.Sprintf(`{"id":%q,"upload":%d,"download":0,"start":%q,"metadata":{"process":"fixture"},"chains":["shared-node"]}`,
		id, upload, meter.FormatTimestamp(started))
}

func meteringTestFrame(uploadTotal int, connections ...string) string {
	return fmt.Sprintf(`{"uploadTotal":%d,"downloadTotal":0,"connections":[%s]}`, uploadTotal, strings.Join(connections, ","))
}

func writeMeteringTestFrame(t *testing.T, conn net.Conn, sample string) {
	t.Helper()
	frame := []byte{0x81, byte(len(sample))}
	if len(sample) >= 126 {
		frame = binary.BigEndian.AppendUint16([]byte{0x81, 126}, uint16(len(sample)))
	}
	_, err := conn.Write(append(frame, sample...))
	us1Must(t, err)
}

func TestV2ContractRegressionWebSocketReopenPublicationBoundary(t *testing.T) {
	ctx := t.Context()
	s, newCollector := newWebSocketPublicationTest(t)
	checkpoint, openStream := newCollector(s)
	runtime, err := core.ReadRuntime(s.state)
	us1Must(t, err)
	db := s.telemetry.WriterDB()
	reg1, reg2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	publishMeteringTestProvenance(t, s, 1, reg1)
	first, firstDone := openStream()
	firstSample := meteringTestFrame(0, meteringTestConnection("original", time.Now(), 0))
	writeMeteringTestFrame(t, first, firstSample)
	v2MihomoEventually(t, "first WebSocket sample committed for original registration", func() bool {
		var registration string
		err := db.QueryRowContext(ctx, `SELECT registration_id FROM conn_checkpoints WHERE conn_id = 'original'`).Scan(&registration)
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		us1Must(t, err)
		if registration != reg1 {
			t.Fatalf("original connection registration = %q, want %q", registration, reg1)
		}
		return true
	})
	publishMeteringTestProvenance(t, s, 2, "")
	writeMeteringTestFrame(t, first, firstSample)
	if err := outageWait(t, firstDone); !errors.Is(err, errMeteringReconfigure) {
		t.Fatalf("first stream returned %v, want publication change", err)
	}
	if checkpoint.core != runtime.CoreIdentity || checkpoint.seq != 1 {
		t.Fatalf("last committed checkpoint after first stream = %+v, want same core and publication 1", checkpoint)
	}
	survivorStart := time.Now()
	publishMeteringTestProvenance(t, s, 3, reg2)
	second, secondDone := openStream()
	writeMeteringTestFrame(t, second, meteringTestFrame(5, meteringTestConnection("survivor", survivorStart, 5)))
	writeMeteringTestFrame(t, second, meteringTestFrame(17, meteringTestConnection("survivor", survivorStart, 17)))
	_, err = second.Write([]byte{0x88, 0})
	us1Must(t, err)
	us1Must(t, outageWait(t, secondDone))

	var registration, trafficClass string
	us1Must(t, db.QueryRowContext(ctx, `
		SELECT registration_id, traffic_class FROM conn_checkpoints WHERE conn_id = 'survivor'
	`).Scan(&registration, &trafficClass))
	if registration != "" || trafficClass != "unattributed" {
		t.Errorf("surviving connection attributed to registration %q as %q", registration, trafficClass)
	}
	var replacementBytes, unattributedBytes int64
	us1Must(t, db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN registration_id = ? THEN proxied_upload + proxied_download END), 0),
			COALESCE(SUM(core_unattributed_upload + core_unattributed_download), 0)
		FROM meter_ticks
	`, reg2).Scan(&replacementBytes, &unattributedBytes))
	if replacementBytes != 0 || unattributedBytes != 17 {
		t.Fatalf("reopened stream charged %d bytes to replacement and recorded %d unattributed bytes, want 0 and 17",
			replacementBytes, unattributedBytes)
	}
}

func TestV2ContractRegressionWebSocketReopenSingleReplacement(t *testing.T) {
	s, newCollector := newWebSocketPublicationTest(t)
	checkpoint, openStream := newCollector(s)
	reg1, reg2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	publishMeteringTestProvenance(t, s, 1, reg1)
	first, firstDone := openStream()
	// Capture the queued frame under registration A, before the survivor opens.
	queued := meteringTestFrame(0)
	survivorStart := time.Now()
	publishMeteringTestProvenance(t, s, 2, reg2)
	writeMeteringTestFrame(t, first, queued)
	if err := outageWait(t, firstDone); !errors.Is(err, errMeteringReconfigure) {
		t.Fatalf("first stream returned %v, want publication change", err)
	}

	second, secondDone := openStream()
	writeMeteringTestFrame(t, second, meteringTestFrame(5, meteringTestConnection("survivor", survivorStart, 5)))
	newStart := time.Now()
	writeMeteringTestFrame(t, second, meteringTestFrame(37,
		meteringTestConnection("survivor", survivorStart, 17), meteringTestConnection("new", newStart, 20)))
	writeMeteringTestFrame(t, second, meteringTestFrame(40,
		meteringTestConnection("survivor", survivorStart, 17), meteringTestConnection("new", newStart, 23)))
	_, err := second.Write([]byte{0x88, 0})
	us1Must(t, err)
	us1Must(t, outageWait(t, secondDone))
	assertMeteringReplacement(t, s, reg2, "new", 37)
	if checkpoint.seq != 2 {
		t.Errorf("last committed publication after fresh frames = %d, want 2", checkpoint.seq)
	}
}

func TestV2ContractRegressionWebSocketPublicationBoundarySurvivesDaemonRestart(t *testing.T) {
	testWebSocketPublicationBoundarySurvivesDaemonRestart(t, false)
}

func TestV2ContractRegressionWebSocketPublicationBoundarySurvivesUpgradedDaemonRestart(t *testing.T) {
	testWebSocketPublicationBoundarySurvivesDaemonRestart(t, true)
}

func testWebSocketPublicationBoundarySurvivesDaemonRestart(t *testing.T, upgraded bool) {
	t.Helper()
	ctx := t.Context()
	s, newCollector := newWebSocketPublicationTest(t)
	_, openStream := newCollector(s)
	reg1, reg2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	publishMeteringTestProvenance(t, s, 1, reg1)
	first, firstDone := openStream()
	queued := meteringTestFrame(0)
	survivorStart := time.Now()
	publishMeteringTestProvenance(t, s, 2, reg2)
	writeMeteringTestFrame(t, first, queued)
	if err := outageWait(t, firstDone); !errors.Is(err, errMeteringReconfigure) {
		t.Fatalf("first stream returned %v, want publication change", err)
	}

	const checkpointQuery = `SELECT segment_id, last_committed_pub_seq FROM metering_segments WHERE end_reason = ''`
	var segmentID, publication int64
	us1Must(t, s.telemetry.WriterDB().QueryRowContext(ctx, checkpointQuery).Scan(&segmentID, &publication))
	if publication != 1 {
		t.Fatalf("closing frame persisted publication %d, want 1", publication)
	}
	if upgraded {
		_, err := s.telemetry.WriterDB().ExecContext(ctx, `ALTER TABLE metering_segments DROP COLUMN last_committed_pub_seq`)
		us1Must(t, err)
	}
	us1Must(t, s.telemetry.Close())
	db, err := meter.Open(ctx, s.state)
	us1Must(t, err)
	t.Cleanup(func() { us1Must(t, db.Close()) })
	if upgraded {
		var upgradedSegment int64
		us1Must(t, db.WriterDB().QueryRowContext(ctx, checkpointQuery).Scan(&upgradedSegment, &publication))
		if upgradedSegment != segmentID || publication != 0 {
			t.Fatalf("upgraded segment %d at publication %d, want segment %d with unknown publication", upgradedSegment, publication, segmentID)
		}
	}
	restarted := &Server{
		paths: s.paths, state: s.state, opts: s.opts, telemetry: db,
		telemetryBarrier: make(chan struct{}, 1),
	}
	restarted.publishedRuntime.Store(s.publishedRuntime.Load())
	_, reopenStream := newCollector(restarted)

	second, secondDone := reopenStream()
	writeMeteringTestFrame(t, second, meteringTestFrame(5, meteringTestConnection("survivor", survivorStart, 5)))
	v2MihomoEventually(t, "the replacement stream committed its boundary frame", func() bool {
		var resumedSegment, sequence int64
		us1Must(t, db.WriterDB().QueryRowContext(ctx, checkpointQuery).Scan(&resumedSegment, &sequence))
		if resumedSegment != segmentID {
			t.Fatalf("replacement stream started segment %d, want existing segment %d", resumedSegment, segmentID)
		}
		return sequence == 2
	})
	freshStart := time.Now()
	writeMeteringTestFrame(t, second, meteringTestFrame(37,
		meteringTestConnection("survivor", survivorStart, 17), meteringTestConnection("fresh", freshStart, 20)))
	writeMeteringTestFrame(t, second, meteringTestFrame(40,
		meteringTestConnection("survivor", survivorStart, 17), meteringTestConnection("fresh", freshStart, 23)))
	_, err = second.Write([]byte{0x88, 0})
	us1Must(t, err)
	us1Must(t, outageWait(t, secondDone))
	assertMeteringReplacement(t, restarted, reg2, "fresh", 32)
	var resumedSegment int64
	us1Must(t, db.WriterDB().QueryRowContext(ctx, checkpointQuery).Scan(&resumedSegment, &publication))
	if resumedSegment != segmentID || publication != 2 {
		t.Fatalf("resumed segment %d at publication %d, want segment %d at publication 2", resumedSegment, publication, segmentID)
	}
}

func TestV2ContractRegressionHTTPPollPublicationBoundary(t *testing.T) {
	polls := make(chan chan string)
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response := make(chan string, 1)
		select {
		case polls <- response:
		case <-r.Context().Done():
			return
		}
		select {
		case sample := <-response:
			fmt.Fprint(w, sample)
		case <-r.Context().Done():
		}
	}, 1)
	cfg := store.DefaultConfig()
	interval := 100
	cfg.Metering = &store.MeteringConfig{SampleIntervalMS: &interval}
	writeOutageTestConfig(t, s, cfg, true)
	runtime, err := core.ReadRuntime(s.state)
	us1Must(t, err)
	reg1, reg2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	publishMeteringTestProvenance(t, s, 1, reg1)
	var checkpoint meteringCheckpoint
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- s.collectConnections(ctx, meter.NewReconciler(s.telemetry), runtime, cfg.EffectiveMetering(), &checkpoint)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		outageWait(t, done)
	})

	first := outageWait(t, polls)
	captured := meteringTestFrame(0)
	survivorStart := time.Now()
	publishMeteringTestProvenance(t, s, 2, reg2)
	first <- captured
	outageWait(t, polls) <- meteringTestFrame(5, meteringTestConnection("survivor", survivorStart, 5))
	third := outageWait(t, polls)
	newStart := time.Now()
	third <- meteringTestFrame(37, meteringTestConnection("survivor", survivorStart, 17), meteringTestConnection("new", newStart, 20))
	outageWait(t, polls) <- meteringTestFrame(40, meteringTestConnection("survivor", survivorStart, 17), meteringTestConnection("new", newStart, 23))
	outageWait(t, polls) // The next GET starts only after the preceding sample commits.
	assertMeteringReplacement(t, s, reg2, "new", 37)
}

func assertMeteringReplacement(t *testing.T, s *Server, replacement, freshID string, wantUnattributed int64) {
	t.Helper()
	ctx, db := t.Context(), s.telemetry.WriterDB()
	for _, want := range []struct{ id, registration, class string }{
		{"survivor", "", "unattributed"}, {freshID, replacement, "proxied"},
	} {
		var registration, class string
		us1Must(t, db.QueryRowContext(ctx, `SELECT registration_id, traffic_class FROM conn_checkpoints WHERE conn_id = ?`, want.id).
			Scan(&registration, &class))
		if registration != want.registration || class != want.class {
			t.Errorf("connection %q attributed to %q as %q, want %q as %q", want.id, registration, class, want.registration, want.class)
		}
	}
	var replacementBytes, unattributedBytes int64
	us1Must(t, db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN registration_id = ? THEN proxied_upload + proxied_download END), 0),
			COALESCE(SUM(core_unattributed_upload + core_unattributed_download), 0)
		FROM meter_ticks
	`, replacement).Scan(&replacementBytes, &unattributedBytes))
	if replacementBytes != 3 || unattributedBytes != wantUnattributed {
		t.Errorf("charged %d bytes to replacement and recorded %d unattributed bytes, want 3 from the new connection and %d unattributed",
			replacementBytes, unattributedBytes, wantUnattributed)
	}
}

func TestV2ContractRegressionPopulatedEventsAndHealth(t *testing.T) {
	s := outageTestServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"delay":0}`) }, 1)
	s.discovery.Token = strings.Repeat("a", 64)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")

	ctx, now := t.Context(), time.Now().UTC()
	cfg, err := store.OpenRoot(s.paths.ConfigDir, false)
	us1Must(t, err)
	defer cfg.Close()
	us1Must(t, cfg.WriteFileAtomic("healthy.url", []byte("http://127.0.0.1:1/fixture"), 0600))
	channels := []notify.ChannelConfig{
		{Name: "healthy", InstanceID: strings.Repeat("1", 32), URLFile: filepath.Join(s.paths.ConfigDir, "healthy.url")},
		{Name: "broken", InstanceID: strings.Repeat("2", 32), URLFile: filepath.Join(s.paths.ConfigDir, "private-broken.url")},
	}
	enabled := true
	for i := range channels {
		channels[i].Enabled = &enabled
		channels[i].Type, channels[i].Preset = "webhook", "generic"
		channels[i].Fetch = store.FetchConfig{Mode: "direct"}
		channels[i].AllowInsecureLoopback = true
		channels[i].TimeoutMS, channels[i].MaxAttempts, channels[i].MaxPendingDeliveries = 500, 1, 16
	}
	us1WriteYAML(t, cfg, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion, Channels: channels,
		Rules: []notify.RuleConfig{{
			Name: "operations", Events: []string{"route_outage", "apply_rolled_back", "recovery"},
			MinSeverity: "warning", Channels: []string{"healthy", "broken"},
		}},
	})
	sink := s.prepareIncidentSink(ctx)
	db := s.telemetry.WriterDB()
	tx, err := db.BeginTx(ctx, nil)
	us1Must(t, err)
	defer tx.Rollback()
	_, recorded, err := sink.ObserveTx(ctx, tx, meter.IncidentObservation{
		IncidentKey: "route_outage:main", EventType: "route_outage", Severity: "warning",
		ScopeKind: "route", ScopeName: "main", AffectedRoutes: []string{"main"},
		SourceKey: "fixture-opening", ObservedAt: now, Summary: "fixture opening",
	})
	us1Must(t, err)
	if !recorded {
		t.Fatal("opening was not recorded")
	}
	us1Must(t, tx.Commit())
	var openingID string
	us1Must(t, db.QueryRow("SELECT event_id FROM events WHERE source_key = 'fixture-opening'").Scan(&openingID))
	_, err = db.Exec(`UPDATE channel_deliveries SET status = 'confirmed', last_http_status = 204,
		attempt_count = 1, completed_at = ? WHERE event_id = ? AND channel_name = 'healthy'`,
		meter.FormatTimestamp(now), openingID)
	us1Must(t, err)
	tx, err = db.BeginTx(ctx, nil)
	us1Must(t, err)
	defer tx.Rollback()
	recovered, err := sink.ResolveTx(ctx, tx, meter.IncidentResolution{
		IncidentKey: "route_outage:main", SourceKey: "fixture-recovery", ResolvedAt: now.Add(time.Second),
		Summary: "fixture recovery",
	})
	us1Must(t, err)
	if !recovered {
		t.Fatal("recovery was not recorded")
	}
	us1Must(t, tx.Commit())
	if n := outageCount(t, s, `SELECT COUNT(*) FROM channel_deliveries d JOIN events e USING (event_id)
		WHERE e.transition = 'recovered' AND d.predecessor_delivery_id IS NOT NULL AND d.channel_name = 'healthy' AND d.status = 'pending'`); n != 1 {
		t.Fatalf("healthy queued recoveries = %d, want 1", n)
	}

	writeRollback := func(id string) {
		t.Helper()
		us1Must(t, store.WritePendingRollbackEvent(s.state, store.PendingRollbackEvent{
			TxID: id, Operation: "apply", Outcome: "apply_rolled_back", CompletedAt: now,
		}))
	}
	read := func(path string) map[string]json.RawMessage {
		t.Helper()
		rec := crV2Request(t, s, http.MethodGet, path, "", "Bearer "+s.discovery.Token)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "private-broken.url") {
			t.Fatalf("%s HTTP %d: %s", path, rec.Code, rec.Body)
		}
		var envelope struct{ Data map[string]json.RawMessage }
		us1Must(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
		return envelope.Data
	}
	checkHistory := func() {
		t.Helper()
		var events []map[string]json.RawMessage
		us1Must(t, json.Unmarshal(read("/v1/events")["events"], &events))
		var listed map[string]json.RawMessage
		for _, event := range events {
			if string(event["event_id"]) == strconv.Quote(openingID) {
				listed = event
				break
			}
		}
		var shown map[string]json.RawMessage
		us1Must(t, json.Unmarshal(read("/v1/events/" + openingID)["event"], &shown))
		if listed == nil || !reflect.DeepEqual(listed, shown) {
			t.Fatalf("list and detail differ for %s", openingID)
		}
		var deliveries []map[string]any
		us1Must(t, json.Unmarshal(shown["deliveries"], &deliveries))
		if len(deliveries) != 2 {
			t.Fatalf("opening deliveries = %+v", deliveries)
		}
		for _, delivery := range deliveries {
			var want map[string]any
			switch delivery["channel_name"] {
			case "healthy":
				want = map[string]any{"channel_name": "healthy", "channel_type": "webhook", "status": "confirmed",
					"attempt_count": float64(1), "max_attempts": float64(1), "last_http_status": float64(204),
					"last_error": "", "completed_at": meter.FormatWireTimestamp(now)}
			case "broken":
				want = map[string]any{"channel_name": "broken", "channel_type": "webhook", "status": "failed",
					"attempt_count": float64(0), "max_attempts": float64(1), "last_http_status": nil,
					"last_error": "channel_secret_unreadable", "completed_at": delivery["completed_at"]}
				if _, ok := delivery["completed_at"].(string); !ok {
					t.Fatalf("broken delivery has no completion timestamp: %+v", delivery)
				}
			}
			if !reflect.DeepEqual(delivery, want) {
				t.Fatalf("DeliverySummary = %+v, want %+v", delivery, want)
			}
		}
	}

	writeRollback("1111111111111111")
	checkHistory()
	us1Must(t, s.drainPendingSettlementHandoffs(ctx))
	if n := outageCount(t, s, `SELECT COUNT(*) FROM channel_deliveries d JOIN events e USING (event_id)
		WHERE e.event_type = 'apply_rolled_back' AND ((d.status = 'pending' AND d.channel_name = 'healthy') OR
		(d.status = 'failed' AND d.channel_name = 'broken' AND d.last_error = 'channel_secret_unreadable'))`); n != 2 {
		t.Fatalf("rollback deliveries with isolated preparation results = %d, want 2", n)
	}
	writeRollback("2222222222222222")
	us1Must(t, cfg.WriteFileAtomic(notify.NotifyConfigFile, []byte("channels: [\n"), 0600))
	us1Must(t, s.drainPendingSettlementHandoffs(ctx))
	checkHistory()
	pending, err := store.ListPendingEvents(s.state, "rollback-")
	us1Must(t, err)
	if len(pending) != 1 {
		t.Fatalf("malformed notification configuration lost the pending rollback: %v", pending)
	}
	health := read("/v1/health")
	if health["last_outage_round"] != nil || string(health["has_observations"]) != "true" ||
		!bytes.Contains(health["routes"], []byte(`"status":"healthy"`)) {
		t.Fatalf("populated health response differs from its public contract: %+v", health)
	}
}

func TestV2ContractRegressionCleanShutdownSnapshot(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing=%t", remove), func(t *testing.T) {
			s := outageTestServer(t, nil, 0)
			ctx := t.Context()
			_, err := s.syncMonitoringConfigBarrier(ctx)
			us1Must(t, err)
			_, err = s.importPendingJournals(ctx)
			us1Must(t, err)
			us1Must(t, s.syncRouteInventoryBarrier(ctx))
			us1Must(t, s.reconcileOutageInventory(ctx))
			us1Must(t, s.telemetry.PublishReadOnlySnapshot(ctx, meter.PublishOptions{Now: time.Now().UTC()}))
			if s.telemetry.IsDirty() {
				t.Fatal("fixture snapshot is dirty")
			}
			path := filepath.Join(s.paths.StateDir, meter.TelemetryRODBFile)
			before, err := os.ReadFile(path)
			us1Must(t, err)
			stamp := time.Now().Add(-time.Hour).Truncate(time.Second)
			us1Must(t, os.Chtimes(path, stamp, stamp))
			if remove {
				us1Must(t, os.Remove(path))
			}
			us1Must(t, s.stopTelemetry())
			after, err := os.ReadFile(path)
			us1Must(t, err)
			stat, err := os.Stat(path)
			us1Must(t, err)
			if len(after) == 0 || (!remove && (!bytes.Equal(before, after) || !stat.ModTime().Equal(stamp))) {
				t.Fatal("clean shutdown did not preserve the existing snapshot or restore the missing snapshot")
			}
		})
	}
}

func TestV2ContractRegressionStartupSnapshotRetriesOnCadence(t *testing.T) {
	s, _ := unitServer(t)
	ctx := t.Context()
	interval := 1
	cfg := store.DefaultConfig()
	cfg.Metering = &store.MeteringConfig{PublishIntervalSec: &interval}
	writeOutageTestConfig(t, s, cfg, true)
	us1Must(t, s.startTelemetry(ctx))
	t.Cleanup(func() { us1Must(t, s.stopTelemetry()) })
	before, err := meter.ReadSnapshotMeta(ctx, s.telemetry.WriterDB())
	us1Must(t, err)
	us1Must(t, s.stopTelemetry())

	// Block the atomic rename even when the test runs as root.
	path := filepath.Join(s.paths.StateDir, meter.TelemetryRODBFile)
	us1Must(t, os.Remove(path))
	us1Must(t, os.Mkdir(path, 0o700))
	us1Must(t, s.startTelemetry(ctx))
	if s.telemetry.HasPublishedSnapshot() || !s.telemetry.IsDirty() {
		t.Fatal("failed startup publish did not leave a retry pending")
	}
	us1Must(t, os.Remove(path))

	deadline := time.Now().Add(5 * time.Second)
	for !s.telemetry.HasPublishedSnapshot() {
		if time.Now().After(deadline) {
			t.Fatal("periodic publisher did not retry the failed startup publish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	offline, state, err := meter.OpenOfflineSnapshot(ctx, s.paths)
	us1Must(t, err)
	if state != meter.OfflineStateReady {
		t.Fatalf("offline snapshot state = %v, want ready", state)
	}
	defer offline.Close()
	live, err := meter.ReadSnapshotMeta(ctx, s.telemetry.WriterDB())
	us1Must(t, err)
	after := offline.Meta()
	if after.PublishedAt == nil || after.CommitSeq != before.CommitSeq || live.CommitSeq != before.CommitSeq {
		t.Fatalf("retry published at %v with commit sequence %d, live sequence %d, want unchanged sequence %d",
			after.PublishedAt, after.CommitSeq, live.CommitSeq, before.CommitSeq)
	}
}

func TestV2ContractRegressionPeriodicTelemetryRetention(t *testing.T) {
	s := outageTestServer(t, nil, 0)
	now := time.Now().UTC()
	oneDay := 1
	cfg := store.DefaultConfig()
	cfg.Metering = &store.MeteringConfig{RetentionHourlyDays: &oneDay}
	writeOutageTestConfig(t, s, cfg, true)
	const id = "0123456789abcdef0123456789abcdef"
	writeOutageTestJournal(t, s, id, false, now.AddDate(0, 0, -3))
	old, held := meter.FormatTimestamp(now.AddDate(0, 0, -4)), meter.FormatTimestamp(now.AddDate(0, 0, -2))
	db := s.telemetry.WriterDB()
	_, err := db.Exec(`
		INSERT INTO metering_segments (segment_id, boot_id, pid, starttime, core_started_at, started_at, last_sample_at,
			checkpoint_seq, last_upload_total, last_download_total, upload_hwm, download_hwm, upload_continuous, download_continuous)
		VALUES (1, 'boot', 1, 1, ?1, ?1, ?1, 1, 0, 0, 0, 0, 1, 1);
		INSERT INTO meter_ticks (tick_id, segment_id, started_at, observed_at, registration_id)
		VALUES (1, 1, ?1, ?1, ?3), (2, 1, ?2, ?2, ?3);
		INSERT INTO outage_rounds (round_id, trigger_kind, started_at, completed_at, epoch_key,
			qualifying_targets_json, execution_status, direct_check_outcome, outcome)
		VALUES (1, 'manual', ?1, ?1, 'epoch', '[]', 'completed', 'ok', 'completed'),
		       (2, 'manual', ?1, ?1, 'epoch', '[]', 'completed', 'insufficient_targets', 'insufficient_targets');
		INSERT INTO outage_state (scope_kind, scope_name, availability_state, last_round_id) VALUES ('route', 'main', 'healthy', 1);
		INSERT INTO quota_ingest_cursors (registration_id, subscription_name, last_ingested_seq) VALUES (?3, 'fixture', 1);
	`, old, held, id)
	us1Must(t, err)
	us1Must(t, s.telemetry.PublishReadOnlySnapshot(t.Context(), meter.PublishOptions{Now: now}))
	s.pruneTelemetryHistory(t.Context(), now)
	for _, table := range []string{"meter_ticks", "outage_rounds"} {
		if n := outageCount(t, s, "SELECT COUNT(*) FROM "+table); n != 1 {
			t.Fatalf("%s has %d rows after pruning, want 1", table, n)
		}
	}
	if outageCount(t, s, "SELECT tick_id FROM meter_ticks") != 2 ||
		outageCount(t, s, "SELECT round_id FROM outage_rounds") != 1 || !s.telemetry.IsDirty() {
		t.Fatal("retention deleted a protected tick or referenced round, or failed to mark the snapshot dirty")
	}
	_, err = db.Exec("UPDATE quota_ingest_cursors SET last_ingested_seq = 2 WHERE registration_id = ?", id)
	us1Must(t, err)
	s.pruneTelemetryHistory(t.Context(), now)
	if n := outageCount(t, s, "SELECT COUNT(*) FROM meter_ticks"); n != 0 {
		t.Fatalf("acknowledged ticks retained = %d, want 0", n)
	}
}

func TestV2ContractRegressionRetentionProtectsRetiredJournalReplay(t *testing.T) {
	for _, failure := range []string{"sqlite_write_failure", "missing_entry"} {
		t.Run(failure, func(t *testing.T) {
			s := outageTestServer(t, nil, 0)
			ctx := t.Context()
			now := time.Now().UTC()
			oneDay := 1
			cfg := store.DefaultConfig()
			cfg.Metering = &store.MeteringConfig{RetentionHourlyDays: &oneDay}
			writeOutageTestConfig(t, s, cfg, true)

			const id = "0123456789abcdef0123456789abcdef"
			cut := now.AddDate(0, 0, -3)
			writeOutageTestJournal(t, s, id, true, cut)
			cache, err := store.OpenRoot(s.paths.CacheDir, false)
			us1Must(t, err)
			defer cache.Close()
			entryPath := observationJournalDir + "/" + id + "/2.json"
			entry := sub.ObservationEntry{
				SchemaVersion: store.SchemaVersion, RegistrationID: id, SubscriptionName: "fixture",
				AttemptSeq: 2, PrevCommittedSeq: 1, AttemptedAt: cut, FetchedAt: &cut, Status: "ok",
				SourceType: "url_file", Userinfo: &sub.SubscriptionUserinfo{Upload: 100, Download: 200},
			}
			us1Must(t, cache.WriteJSONAtomic(entryPath, entry))

			db := s.telemetry.WriterDB()
			start := meter.FormatTimestamp(cut.Add(-time.Hour))
			tick := meter.FormatTimestamp(cut.Add(time.Hour))
			_, err = db.ExecContext(ctx, `
		UPDATE snapshot_meta SET metering_started_at = ?1, metering_last_observed_at = ?2 WHERE id = 1;
		INSERT INTO metering_segments (segment_id, boot_id, pid, starttime, core_started_at, started_at, last_sample_at,
			checkpoint_seq, last_upload_total, last_download_total, upload_hwm, download_hwm, upload_continuous, download_continuous)
		VALUES (1, 'boot', 1, 1, ?1, ?1, ?2, 2, 7, 13, 7, 13, 1, 1);
		INSERT INTO meter_ticks (tick_id, segment_id, started_at, observed_at, registration_id, proxied_upload, proxied_download)
		VALUES (1, 1, ?1, ?1, ?3, 0, 0), (2, 1, ?2, ?2, ?3, 7, 13);
		INSERT INTO quota_ingest_cursors (registration_id, subscription_name, last_ingested_seq) VALUES (?3, 'fixture', 1);
	`, start, tick, id)
			us1Must(t, err)
			wantImportError, wantTickSum := "fixture quota baseline write failure", 2
			if failure == "missing_entry" {
				us1Must(t, cache.RemoveFile(entryPath))
				wantImportError, wantTickSum = "missing its unacknowledged head", 3
			} else {
				_, err = db.ExecContext(ctx, `CREATE TRIGGER fail_quota_baseline BEFORE INSERT ON quota_snapshots BEGIN
			SELECT RAISE(ABORT, 'fixture quota baseline write failure');
		END`)
				us1Must(t, err)
			}
			if _, err := s.importPendingJournals(ctx); err == nil || !strings.Contains(err.Error(), wantImportError) {
				t.Fatalf("journal import = %v, want %q", err, wantImportError)
			}
			if n := outageCount(t, s, `SELECT COUNT(*) FROM quota_ingest_cursors WHERE last_ingested_seq = 1 AND retired = 0`); n != 1 {
				t.Fatal("failed import advanced the journal cursor")
			}

			s.pruneTelemetryHistory(ctx, now)
			if n := outageCount(t, s, "SELECT COALESCE(SUM(tick_id), 0) FROM meter_ticks"); n != wantTickSum {
				t.Fatalf("retention left tick ID sum %d, want %d", n, wantTickSum)
			}
			if failure == "missing_entry" {
				us1Must(t, cache.WriteJSONAtomic(entryPath, entry))
			} else {
				_, err = db.ExecContext(ctx, "DROP TRIGGER fail_quota_baseline")
				us1Must(t, err)
			}
			summary, err := s.importPendingJournals(ctx)
			us1Must(t, err)
			if summary.Observations != 1 || summary.Baselines != 1 {
				t.Fatalf("journal retry = %+v, want one observation and baseline", summary)
			}
			var upload, download, seq int
			var incomplete, retired bool
			us1Must(t, db.QueryRowContext(ctx, `
		SELECT local_proxied_upload, local_proxied_download, incomplete_coverage, last_ingested_seq, retired
		FROM quota_accumulators JOIN quota_ingest_cursors USING (registration_id)
		WHERE registration_id = ?
	`, id).Scan(&upload, &download, &incomplete, &seq, &retired))
			if upload != 7 || download != 13 || incomplete || seq != 2 || !retired {
				t.Fatalf("retired baseline replay = upload %d, download %d, incomplete %t, seq %d, retired %t",
					upload, download, incomplete, seq, retired)
			}
			if n := outageCount(t, s, `SELECT COUNT(*) FROM quota_snapshots WHERE provider_upload = 100 AND provider_download = 200`); n != 1 {
				t.Fatalf("matching provider baselines = %d, want 1", n)
			}

			s.pruneTelemetryHistory(ctx, now)
			if n := outageCount(t, s, "SELECT COUNT(*) FROM meter_ticks"); n != 0 {
				t.Fatalf("retention left %d ticks after replay was acknowledged", n)
			}
		})
	}
}

func TestV2ContractRegressionRestartRejectsUnreadableProvenance(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("digest_mismatch=%t", corrupt), func(t *testing.T) {
			s, _ := unitServer(t)
			lock, err := s.paths.LockConfig(true)
			us1Must(t, err)
			us1Must(t, lock.Close())
			provID, err := store.StageProvenance(s.state, store.PublicationProvenance{SnapshotID: "1111111111111111"})
			us1Must(t, err)
			file := store.ProvenanceDir + "/" + provID + ".json"
			want := fs.ErrNotExist
			if corrupt {
				us1Must(t, s.state.WriteFileAtomic(file, []byte("{}"), 0600))
				want = store.ErrSnapshotCorrupt
			} else {
				us1Must(t, s.state.RemoveFile(file))
			}
			previous := "1111111111111111"
			target := rollbackTarget{provenanceID: provID}
			target.bundle.Manifest.SnapshotID = "2222222222222222"
			_, err = s.activateManagedCore(t.Context(), "core_restart", "restart", &activation{}, target, false, &previous)
			if !errors.Is(err, want) {
				t.Fatalf("restart provenance error = %v, want %v", err, want)
			}
			tx, err := store.ReadApplyTransaction(s.state)
			us1Must(t, err)
			if tx != nil {
				t.Fatal("restart staged a WAL before verifying provenance")
			}
		})
	}
}

var crV2Routes = []struct{ method, path string }{
	{"GET", "/v1/status"},
	{"POST", "/v1/daemon/stop"},
	{"POST", "/v1/apply"},
	{"GET", "/v1/apply/last"},
	{"POST", "/v1/rollback"},
	{"GET", "/v1/routes"},
	{"GET", "/v1/groups"},
	{"GET", "/v1/groups/main/nodes"},
	{"PUT", "/v1/groups/main/select"},
	{"POST", "/v1/groups/main/delay"},
	{"GET", "/v1/connections"},
	{"DELETE", "/v1/connections/fixture"},
	{"DELETE", "/v1/connections"},
	{"GET", "/v1/core/status"},
	{"POST", "/v1/core/start"},
	{"POST", "/v1/core/stop"},
	{"POST", "/v1/core/restart"},
	{"GET", "/v1/core/logs"},
}

var crV2NewRoutes = []struct{ method, path, duplicateQuery, body string }{
	{"GET", "/v1/usage", "window=day&window=day", ""},
	{"GET", "/v1/quota", "subscription=main&subscription=main", ""},
	{"GET", "/v1/health", "route=main&route=main", ""},
	{"POST", "/v1/health/check", "all=true&all=true", `{"all":true}`},
	{"GET", "/v1/events", "limit=1&limit=1", ""},
	{"GET", crV2MissingEvent, "event_id=a&event_id=a", ""},
	{"GET", "/v1/notify/channels", "enabled=true&enabled=true", ""},
	{"POST", "/v1/notify/test", "channel=a&channel=a", `{"channel":"terminal-log"}`},
}

func TestV2ContractRegressionAuth26Endpoints(t *testing.T) {
	s := &Server{discovery: store.DaemonDiscovery{Token: strings.Repeat("a", 64)}}
	for _, endpoint := range crV2Routes {
		crV2CheckAuth(t, s, endpoint.method, endpoint.path)
	}
	for _, endpoint := range crV2NewRoutes {
		crV2CheckAuth(t, s, endpoint.method, endpoint.path)
		t.Run("allow"+endpoint.path, func(t *testing.T) {
			wrong := http.MethodHead
			if endpoint.method == http.MethodPost {
				wrong = http.MethodGet
			}
			rec := crV2Request(t, s, wrong, endpoint.path, "", "Bearer "+s.discovery.Token)
			crV2CheckError(t, rec, http.StatusMethodNotAllowed, "method_not_allowed", "")
			if got := rec.Header().Values("Allow"); !reflect.DeepEqual(got, []string{endpoint.method}) {
				t.Fatalf("Allow = %v, want %s", got, endpoint.method)
			}
		})
	}
	for _, addr := range []string{"0.0.0.0:17890", "[::]:17890", "192.0.2.1:17890", "[2001:db8::1]:17890"} {
		t.Run("reject_bind_"+addr, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			us1Must(t, err)
			err = Run(t.Context(), paths, Options{Listen: addr})
			if !errors.Is(err, store.ErrValidation) {
				t.Fatalf("Run with %q = %v, want loopback validation error", addr, err)
			}
		})
	}
}

func crV2CheckAuth(t *testing.T, s *Server, method, path string) {
	t.Helper()
	t.Run(method+path, func(t *testing.T) {
		for _, tc := range []struct{ name, authorization string }{
			{"missing", ""},
			{"invalid", "Bearer " + strings.Repeat("b", 64)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := crV2Request(t, s, method, path, "", tc.authorization)
				crV2CheckError(t, rec, http.StatusUnauthorized, "unauthorized", "")
				if strings.Contains(rec.Body.String(), s.discovery.Token) ||
					(tc.authorization != "" && strings.Contains(rec.Body.String(), strings.TrimPrefix(tc.authorization, "Bearer "))) {
					t.Fatal("unauthorized response disclosed a bearer credential")
				}
			})
		}
	})
}

func crV2Request(t *testing.T, s *Server, method, path, body, authorization string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	return rec
}

func crV2CheckError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, reason string) {
	t.Helper()
	var got struct {
		SchemaVersion string          `json:"schema_version"`
		OK            *bool           `json:"ok"`
		Data          json.RawMessage `json:"data"`
		Error         store.ErrorInfo `json:"error"`
	}
	if rec.Code != status || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
		json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.SchemaVersion != "v1" ||
		got.OK == nil || *got.OK || got.Data != nil || got.Error.Code != code ||
		(reason != "" && got.Error.Details["reason"] != reason) {
		t.Fatalf("HTTP %d %s, want HTTP %d %s (reason %q)", rec.Code, rec.Body, status, code, reason)
	}
	if status != http.StatusMethodNotAllowed {
		exit := map[int]int{http.StatusBadRequest: 2, http.StatusUnauthorized: 5}[status]
		if got.Error.ExitCode != exit || got.Error.Message == "" {
			t.Fatalf("invalid error payload: %s", rec.Body)
		}
	}
}

func TestV2ContractRegressionEnvelopesAndValidation(t *testing.T) {
	f := newContractAPI(t)
	f.start()
	s := f.server
	initializedAt := time.Now().UTC()
	us1Must(t, s.startTelemetry(t.Context()))
	t.Cleanup(func() { us1Must(t, s.stopTelemetry()) })
	raw, err := os.ReadFile("../../testdata/fixtures/v2/golden/api-envelopes.json")
	us1Must(t, err)
	var golden map[string]json.RawMessage
	us1Must(t, json.Unmarshal(raw, &golden))

	for _, tc := range []struct {
		key, method, path, body string
		status                  int
	}{
		{"usage_empty_offline", "GET", "/v1/usage", "", 200},
		{"quota_empty_offline", "GET", "/v1/quota", "", 200},
		{"health_empty_offline", "GET", "/v1/health", "", 200},
		{"events_empty_offline", "GET", "/v1/events", "", 200},
		{"notify_channels_default", "GET", "/v1/notify/channels", "", 200},
		{"health_check_ok", "POST", "/v1/health/check", `{"all":true}`, 200},
		{"notify_test_builtin_rejected", "POST", "/v1/notify/test", `{"channel":"terminal-log"}`, 422},
		{"event_show_not_found", "GET", crV2MissingEvent, "", 404},
	} {
		t.Run(tc.key, func(t *testing.T) {
			start := time.Now().UTC()
			rec := f.request(t.Context(), tc.method, tc.path, tc.body, true)
			if rec.Code != tc.status || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
				t.Fatalf("HTTP %d %s, want HTTP %d JSON", rec.Code, rec.Body, tc.status)
			}
			got, want := readContractJSON(t, rec.Body.Bytes()), readContractJSON(t, golden[tc.key])
			if strings.HasSuffix(tc.key, "_offline") {
				data := want["data"].(map[string]any)
				data["source"], data["daemon_state"], data["commit_seq"] = "live_daemon", "running", json.Number("1")
			}
			// The real daemon commits its monitoring configuration at startup.
			switch tc.key {
			case "health_empty_offline":
				crV2StartupHealth(t, initializedAt, got["data"].(map[string]any), want["data"].(map[string]any))
			case "health_check_ok":
				crV2StartupHealth(t, initializedAt, got["data"].(map[string]any)["health"].(map[string]any),
					want["data"].(map[string]any)["health"].(map[string]any))
			}
			if tc.key == "usage_empty_offline" {
				window := got["data"].(map[string]any)["window"].(map[string]any)
				from, err := time.Parse(time.RFC3339, fmt.Sprint(window["start_at"]))
				us1Must(t, err)
				to, err := time.Parse(time.RFC3339, fmt.Sprint(window["end_at"]))
				us1Must(t, err)
				if from.Before(start.Truncate(24*time.Hour)) || from.After(time.Now().UTC().Truncate(24*time.Hour)) ||
					!from.Equal(from.UTC().Truncate(24*time.Hour)) || to.Sub(from) != 24*time.Hour {
					t.Fatalf("not the current UTC calendar day: %s to %s", from, to)
				}
				expected := want["data"].(map[string]any)["window"].(map[string]any)
				expected["start_at"], expected["end_at"] = from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %s\nwant %+v", rec.Body, want)
			}
		})
	}

	for _, endpoint := range crV2NewRoutes {
		t.Run("validation"+endpoint.path, func(t *testing.T) {
			for _, tc := range []struct{ name, query string }{
				{"unknown_query", "cr-private-query=cr-private-value"},
				{"duplicate_query", endpoint.duplicateQuery},
			} {
				t.Run(tc.name, func(t *testing.T) {
					rec := f.request(t.Context(), endpoint.method, endpoint.path+"?"+tc.query, endpoint.body, true)
					crV2CheckError(t, rec, 400, "invalid_request", "malformed_query")
					if strings.Contains(rec.Body.String(), "cr-private-") {
						t.Fatal("query names or values appeared in the error response")
					}
				})
			}
			if endpoint.method == http.MethodGet {
				rec := f.request(t.Context(), endpoint.method, endpoint.path, "{}", true)
				crV2CheckError(t, rec, 400, "invalid_request", "")
				return
			}
			for _, tc := range []struct{ name, body, reason string }{
				{"unknown_field", endpoint.body[:len(endpoint.body)-1] + `,"cr-private-field":"cr-private-value"}`, "unknown_field"},
				{"duplicate_field", endpoint.body[:len(endpoint.body)-1] + "," + endpoint.body[1:], ""},
				// Trailing whitespace keeps the JSON valid so only the body cap can reject it.
				{"oversized_body", endpoint.body + strings.Repeat(" ", 1<<20), ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					rec := f.request(t.Context(), endpoint.method, endpoint.path, tc.body, true)
					crV2CheckError(t, rec, 400, "invalid_request", tc.reason)
					if strings.Contains(rec.Body.String(), "cr-private-") {
						t.Fatal("submitted JSON key or value appeared in the error response")
					}
				})
			}
		})
	}
	t.Run("malformed_event_id", func(t *testing.T) {
		rec := f.request(t.Context(), "GET", "/v1/events/bad!", "", true)
		crV2CheckError(t, rec, 400, "invalid_request", "invalid_event_id")
	})
}

func crV2StartupHealth(t *testing.T, initializedAt time.Time, got, want map[string]any) {
	t.Helper()
	observed, err := time.Parse(time.RFC3339Nano, fmt.Sprint(got["latest_observed_at"]))
	if err != nil || observed.Before(initializedAt) || observed.After(time.Now().UTC()) {
		t.Fatalf("expected an observation of the initial monitoring config: %v (%v)", got["latest_observed_at"], err)
	}
	want["commit_seq"], want["has_observations"], want["latest_observed_at"] = json.Number("1"), true, got["latest_observed_at"]
}

func TestV2ContractRegressionPermissionsSecretsAndV1Compat(t *testing.T) {
	t.Run("empty_status", func(t *testing.T) {
		f := newContractAPI(t)
		f.start()
		before := crV2StatusGolden(t, f, "status-empty")
		s := f.server
		us1Must(t, s.startTelemetry(t.Context()))
		t.Cleanup(func() { us1Must(t, s.stopTelemetry()) })
		if after := crV2StatusGolden(t, f, "status-empty"); !bytes.Equal(before, after) {
			t.Fatalf("starting telemetry changed the legacy status bytes\nbefore: %s\nafter:  %s", before, after)
		}
	})

	t.Run("legacy_home", func(t *testing.T) {
		f := newContractAPI(t)
		var hits atomic.Int32
		payload, err := os.ReadFile("../../testdata/fixtures/v1/sub-a.yaml")
		us1Must(t, err)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.Method == http.MethodPost {
				_, _ = io.WriteString(w, `{"errcode":0}`)
			} else {
				_, _ = w.Write(payload)
			}
		}))
		t.Cleanup(upstream.Close)
		// Model a v0.1 declaration without registration metadata before a v0.2 startup.
		f.cfg.Probe.URL = upstream.URL + "/legacy-probe"
		urlFile := filepath.Join(f.paths.ConfigDir, "upstream.secret")
		subURL := upstream.URL + "/synthetic-private-subscription"
		us1Must(t, os.WriteFile(urlFile, []byte(subURL+"\n"), 0o600))
		declared, err := f.config.MkdirAll("subscriptions")
		us1Must(t, err)
		us1WriteYAML(t, declared, "legacy.yaml", sub.SubscriptionSource{
			SchemaVersion: "v1", Name: "legacy", SourceType: "url_file", SourcePath: urlFile,
			Fetch: store.FetchConfig{Mode: "direct"},
		})
		us1Must(t, declared.Close())
		f.start()
		s := f.server
		us1Must(t, s.startTelemetry(t.Context()))
		t.Cleanup(func() { us1Must(t, s.stopTelemetry()) })
		for _, path := range []string{"/v1/status", "/v1/usage", "/v1/quota", "/v1/health", "/v1/events", "/v1/notify/channels"} {
			if rec := f.request(t.Context(), "GET", path, "", true); rec.Code != 200 {
				t.Errorf("GET %s: HTTP %d %s", path, rec.Code, rec.Body)
			}
		}
		// Allow one full health worker tick on the unchanged v0.1 config.
		time.Sleep(1100 * time.Millisecond)
		us1Must(t, s.stopTelemetry())
		if got := hits.Load(); got != 0 {
			t.Fatalf("unchanged legacy home made %d unsolicited requests", got)
		}

		manager := sub.Manager{Fetcher: route.Fetcher{Paths: f.paths}}
		_, err = manager.Update(t.Context(), "legacy", store.FetchConfig{})
		us1Must(t, err)
		if got := hits.Load(); got != 1 {
			t.Fatalf("explicit subscription update made %d requests, want 1", got)
		}
		source, err := sub.LoadSource(f.config, "legacy")
		us1Must(t, err)
		observations := "cache/subscriptions/observations/" + source.RegistrationID

		provenanceID, err := store.StageProvenance(s.state, store.PublicationProvenance{SnapshotID: "1111111111111111"})
		us1Must(t, err)
		us1Must(t, store.WritePendingRollbackEvent(s.state, store.PendingRollbackEvent{
			TxID: "2222222222222222", Operation: "apply", Outcome: "apply_rolled_back", CompletedAt: time.Now().UTC(),
			Error: store.ControlError("apply_rolled_back", "fetch "+subURL, nil),
		}))

		webhookURL := upstream.URL + "/synthetic-private-hook"
		const signing = "synthetic-private-signing-value"
		const header = "synthetic-private-header-value"
		webhookFile := filepath.Join(f.paths.ConfigDir, "webhook.secret")
		signingFile := filepath.Join(f.paths.ConfigDir, "signing.secret")
		headersFile := filepath.Join(f.paths.ConfigDir, "headers.secret")
		us1Must(t, os.WriteFile(webhookFile, []byte(webhookURL+"\n"), 0o600))
		us1Must(t, os.WriteFile(signingFile, []byte(signing+"\n"), 0o600))
		us1Must(t, os.WriteFile(headersFile, []byte("X-Fixture: "+header+"\n"), 0o600))
		enabled := true
		cfg, err := yaml.Marshal(notify.NotifyConfig{SchemaVersion: "v1", Channels: []notify.ChannelConfig{
			{Name: "signed", InstanceID: strings.Repeat("a", 32), Type: "dingtalk", Enabled: &enabled,
				URLFile: webhookFile, SecretFile: signingFile, Fetch: store.FetchConfig{Mode: "direct"},
				AllowInsecureLoopback: true, TimeoutMS: 500, MaxAttempts: 1, MaxPendingDeliveries: 16},
			{Name: "webhook", InstanceID: strings.Repeat("b", 32), Type: "webhook", Enabled: &enabled,
				URLFile: webhookFile, HeadersFile: headersFile, Fetch: store.FetchConfig{Mode: "direct"},
				AllowInsecureLoopback: true, TimeoutMS: 500, MaxAttempts: 1, MaxPendingDeliveries: 16},
		}})
		us1Must(t, err)
		us1Must(t, f.config.WriteFileAtomic("notify.yaml", cfg, 0o600))

		for path, mode := range map[string]fs.FileMode{
			"state/telemetry.db":                                  0o600,
			"state/telemetry-ro.db":                               0o600,
			"state/provenance":                                    fs.ModeDir | 0o700,
			"state/provenance/" + provenanceID + ".json":          0o600,
			"state/pending-events":                                fs.ModeDir | 0o700,
			"state/pending-events/rollback-2222222222222222.json": 0o600,
			"config/notify.yaml":                                  0o600,
			"cache/subscriptions/observations":                    fs.ModeDir | 0o700,
			observations:                                          fs.ModeDir | 0o700,
			observations + "/head.json":                           0o600,
		} {
			info, err := os.Lstat(filepath.Join(f.paths.Root, path))
			if err != nil {
				t.Errorf("custom home %s: %v", path, err)
			} else if info.Mode() != mode {
				t.Errorf("custom home %s mode = %s, want %s", path, info.Mode(), mode)
			}
		}

		us1Must(t, s.startTelemetry(t.Context()))
		checkSecrets := func(method, path string, rec *httptest.ResponseRecorder) {
			t.Helper()
			for i, secret := range []string{s.discovery.Token, subURL, webhookURL, signing, header,
				"synthetic-private-subscription", "synthetic-private-hook", webhookFile, signingFile, headersFile} {
				if strings.Contains(rec.Body.String(), secret) {
					t.Errorf("%s %s disclosed secret fixture %d", method, path, i)
				}
			}
		}
		for _, endpoint := range crV2NewRoutes {
			body := endpoint.body
			wantStatus := http.StatusOK
			switch endpoint.path {
			case crV2MissingEvent:
				wantStatus = http.StatusNotFound
			case "/v1/notify/test":
				body, wantStatus = `{"channel":"webhook"}`, http.StatusOK
			}
			rec := f.request(t.Context(), endpoint.method, endpoint.path, body, true)
			if rec.Code != wantStatus {
				t.Errorf("%s %s: HTTP %d, want %d", endpoint.method, endpoint.path, rec.Code, wantStatus)
			}
			checkSecrets(endpoint.method, endpoint.path, rec)
			if endpoint.path == "/v1/events" && rec.Code == http.StatusOK {
				var reply struct {
					Data notify.EventListResponse `json:"data"`
				}
				us1Must(t, json.Unmarshal(rec.Body.Bytes(), &reply))
				found := false
				for _, event := range reply.Data.Events {
					if event.EventType == "apply_rolled_back" {
						found = true
						path := "/v1/events/" + event.EventID
						detail := f.request(t.Context(), "GET", path, "", true)
						if detail.Code != http.StatusOK {
							t.Errorf("populated event detail: HTTP %d, want 200", detail.Code)
						}
						checkSecrets("GET", path, detail)
						break
					}
				}
				if !found {
					t.Error("history did not include the fixture rollback event")
				}
			}
		}
		signed := f.request(t.Context(), "POST", "/v1/notify/test", `{"channel":"signed"}`, true)
		if signed.Code != http.StatusOK {
			t.Errorf("signed test send: HTTP %d, want 200", signed.Code)
		}
		checkSecrets("POST", "/v1/notify/test", signed)
	})

	t.Run("populated_status", func(t *testing.T) {
		f := newContractOps(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/version":
				_, _ = io.WriteString(w, `{"version":"fixture-v1"}`)
			case "/proxies/" + contractGroup:
				_, _ = io.WriteString(w, `{"type":"Selector","now":"primary::HK-01","all":["primary::HK-01","primary::HK-02"]}`)
			default:
				http.NotFound(w, r)
			}
		})
		_, port, err := net.SplitHostPort(f.cfg.Core.ControllerListen)
		us1Must(t, err)
		number, err := strconv.ParseUint(port, 10, 16)
		us1Must(t, err)
		f.ports[uint16(number)] = 19090
		f.addOtherSubscriptionStatuses()
		us1Must(t, f.server.writeStateJSON(selectionsFile, ManualSelections{
			SchemaVersion: "v1", Routes: map[string]RouteSelection{"main": {DesiredNode: "primary::missing"}},
		}))
		crV2StatusGolden(t, f, "status")
	})
}

func crV2StatusGolden(t *testing.T, f *contractAPI, name string) []byte {
	t.Helper()
	rec := f.request(t.Context(), "GET", "/v1/status", "", true)
	raw, err := os.ReadFile(filepath.Join(apiGoldenDir, "control", name+".json"))
	us1Must(t, err)
	body := readContractJSON(t, rec.Body.Bytes())
	uptime := body["data"].(map[string]any)["daemon"].(map[string]any)["uptime_sec"]
	// v1 goldens have sorted keys and fixture values for clock, home, PID and ports.
	// Encode both with the same canonical ordering after normalizing those values.
	got, err := json.Marshal(map[string]any{"status": rec.Code, "body": f.normalize("", body)})
	us1Must(t, err)
	expected := readContractJSON(t, raw)
	// This controller fixture reports a live selector without a proxy
	// listener. Its legacy status stays available, but readiness must fail.
	if name == "status" {
		row := expected["body"].(map[string]any)["data"].(map[string]any)["routes"].([]any)[0].(map[string]any)
		v := row["readiness"].(map[string]any)
		v["listener"], v["state"], v["reason"], v["outbound"] = "unverified", "blocked", "listener_unverified", "unknown"
	}
	want, err := json.Marshal(expected)
	us1Must(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("legacy %s golden mismatch\ngot:  %s\nwant: %s", name, got, want)
	}
	return bytes.Replace(rec.Body.Bytes(), []byte(fmt.Sprintf(`"uptime_sec":%s`, uptime)), []byte(`"uptime_sec":0`), 1)
}
