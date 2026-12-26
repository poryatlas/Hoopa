package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestV3DoctorRead(t *testing.T) {
	t.Run("discovery", doctorDiscoveryMatrix)
	t.Run("live", doctorLiveReads)
	t.Run("envelope", doctorReadEnvelope)
	t.Run("field_aliases", doctorReadFieldAliases)
	t.Run("row_cutoff", doctorRowCutoff)
	t.Run("sample_bytes", doctorSampleBytes)
	t.Run("projection", doctorHealthProjection)
	t.Run("deadline", doctorReadDeadline)
	t.Run("cross_check", doctorReadCrossCheck)
}

func doctorDiscoveryMatrix(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit int
	}{
		{"empty", 0}, {"dead", 0}, {"offline", 0}, {"corrupt", 1}, {"refused", 1}, {"wrong_home", 3}, {"wrong_uid", 3}, {"peer", 5}, {"identity", 5}, {"missing_image", 1}, {"unsafe_image", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			d := liveTestDiscovery(t, f.paths, ln.Addr().String())
			ln.Close()
			switch tc.name {
			case "empty":
			case "missing_image", "unsafe_image":
				f.stateRoot()
				us3Write(t, filepath.Join(f.paths.StateDir, meter.TelemetryDBFile), "unreadable", 0600)
				if tc.name == "unsafe_image" {
					us3Write(t, filepath.Join(f.paths.StateDir, meter.TelemetryRODBFile), "bad", 0644)
				}
			default:
				switch tc.name {
				case "dead":
					f.app.OpenDaemonPidfd = func(platform.ProcessIdentity) (int, error) { return -1, unix.ESRCH }
				case "wrong_home":
					d.StateDir += ".other"
				case "wrong_uid":
					d.UID++
				case "corrupt", "offline":
					d.Token = "canary"
				case "identity":
					f.app.OpenDaemonPidfd = func(platform.ProcessIdentity) (int, error) { return -1, platform.ErrLiveProcessIdentityMismatch }
				case "peer":
					s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("sent request to unverified peer") }))
					defer s.Close()
					d.Listen = s.Listener.Addr().String()
					f.app.PeerVerify = func(context.Context, net.Conn, platform.ProcessIdentity) error { return errors.New("canary") }
				}
				writeTestDiscovery(t, f.paths, d)
			}
			r, err := f.app.openDoctorReader(f.paths, tc.name == "offline")
			var report doctor.Report
			if err == nil {
				_, err = r.read(t.Context(), f.paths, &report, nil, 0, "")
			}
			if ExitCode(err) != tc.exit || strings.Contains(fmt.Sprint(err), "canary") {
				t.Fatalf("exit %d err %v", ExitCode(err), err)
			}
			if tc.exit == 0 && report.Source != "offline_snapshot" {
				t.Fatal(report)
			}
			if tc.name == "empty" {
				if _, err := os.Stat(f.home); !os.IsNotExist(err) {
					t.Fatal("empty home modified")
				}
			}
			if tc.name == "missing_image" && describeError(err).Code != "telemetry_snapshot_unavailable" || tc.name == "unsafe_image" && describeError(err).Code != "telemetry_snapshot_corrupt" {
				t.Fatal(err)
			}
		})
	}
}

const doctorReadStatus = `{"generation":2,"active_snapshot_id":null,"verified_at":null,"core":{"state":"stopped"},"routes":[]}`

func TestV4DoctorNetcheckOptIn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flags    []string
		netcheck string
		offline  bool
	}{
		{name: "bare"},
		{name: "explicit", flags: []string{"--tailscale"}, netcheck: "true"},
		{name: "offline", flags: []string{"--tailscale", "--offline"}, offline: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queries := make(chan string, 4)
			f := newOpsCLI(t, func(w http.ResponseWriter, req *http.Request) {
				if tc.offline {
					t.Errorf("offline doctor requested %s", req.URL)
				}
				switch req.URL.Path {
				case "/v1/status":
					opsReply(w, strings.Replace(doctorReadStatus, `"generation":2`, `"generation":0`, 1))
				case "/v1/health":
					_ = WriteSuccess(w, meter.QueryHealthEmpty(meter.HealthQueryOptions{Source: "live_daemon"}))
				case "/v1/gate/status":
					queries <- req.URL.Query().Get("netcheck")
					opsReply(w, `{"mode":"userspace","provider_state":"running"}`)
				default:
					t.Errorf("unexpected doctor request %s", req.URL)
				}
			})
			paths, err := store.ResolvePaths(f.home)
			opsMust(t, err)
			root, err := store.OpenRoot(paths.ConfigDir, true)
			opsMust(t, err)
			defer root.Close()
			opsMust(t, store.WriteTailscaleConfig(root, store.TailscaleConfig{Mode: "userspace"}))
			_, out, stderr := runGateApp(f.home, append([]string{"--json", "doctor"}, tc.flags...)...)
			if !strings.Contains(out, `"tailscale"`) {
				t.Fatalf("doctor omitted Tailscale diagnostics: %s %s", out, stderr)
			}
			select {
			case got := <-queries:
				if tc.offline || got != tc.netcheck {
					t.Fatalf("netcheck query = %q, want %q (offline=%t)", got, tc.netcheck, tc.offline)
				}
			default:
				if !tc.offline {
					t.Fatalf("doctor did not request Gate status: %s %s", out, stderr)
				}
			}
		})
	}
}

func doctorReaderFixture(t *testing.T, h http.HandlerFunc) (*doctorReader, store.Paths) {
	t.Helper()
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	writeTestDiscovery(t, f.paths, liveTestDiscovery(t, f.paths, server.Listener.Addr().String()))
	f.app.PeerVerify = func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil }
	r, err := f.app.openDoctorReader(f.paths, false)
	if err != nil {
		t.Fatal(err)
	}
	return r, f.paths
}

func doctorLiveReads(t *testing.T) {
	for _, tc := range []struct {
		name  string
		drift bool
		exit  int
	}{
		{"match", false, 0}, {"drift", true, 0}, {"unauthorized", false, 5}, {"stopping", false, 4}, {"stopped_core", false, 1}, {"malformed", false, 1}, {"wrong_source", false, 1}, {"duplicate_route", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, paths := doctorReaderFixture(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
					t.Error("bad request")
				}
				switch req.URL.RequestURI() {
				case "/v1/status":
					status := doctorReadStatus
					if tc.name == "duplicate_route" {
						row := `{"name":"work","type":"pinned","status":"available","reason":"ok","empty_rejected":false}`
						status = strings.Replace(status, "[]", "["+row+","+row+"]", 1)
					}
					if tc.name == "malformed" {
						status = strings.Replace(status, "2", "null", 1)
					}
					_ = WriteSuccess(w, json.RawMessage(status))
				case "/v1/health":
					code := map[string]string{"unauthorized": "unauthorized", "stopping": "daemon_stopping", "stopped_core": "core_stopped"}[tc.name]
					if code != "" {
						httpStatus, _ := store.ControlErrorStatus(code)
						w.WriteHeader(httpStatus)
						_ = WriteError(w, store.ControlError(code, "canary", map[string]any{"canary": 1}))
						return
					}
					data := meter.QueryHealthEmpty(meter.HealthQueryOptions{Source: "live_daemon"})
					if tc.name == "wrong_source" {
						data.Source = "offline_snapshot"
					}
					_ = WriteSuccess(w, data)
				default:
					t.Error(req.URL)
				}
			})
			// A new discovery record must not affect either call.
			writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, "127.0.0.1:1"))
			var report doctor.Report
			gen := uint64(2)
			if tc.drift {
				gen++
			}
			drift, err := r.read(t.Context(), paths, &report, nil, gen, "")
			if ExitCode(err) != tc.exit || drift != tc.drift || strings.Contains(fmt.Sprint(err), "canary") {
				t.Fatalf("drift %v exit %d err %v", drift, ExitCode(err), err)
			}
			if err == nil && report.Source != "live_daemon" {
				t.Fatal(report)
			}
		})
	}
}

func doctorReadEnvelope(t *testing.T) {
	const valid = `{"schema_version":"v1","ok":true,"data":{"rows":[]},"additional":true}`
	for _, bad := range []string{
		valid + "{}", valid[:len(valid)-1],
		strings.Replace(valid, "v1", "v2", 1),
		strings.Replace(valid, `"rows":[]`, `"rows":[],"rows":1`, 1),
		strings.Replace(valid, "true", "false", 1),
		strings.Replace(valid, `{"rows":[]}`, "null", 1),
		strings.Replace(valid, `"ok"`, `"ok":false,"OK"`, 1),
	} {
		r, _ := doctorReaderFixture(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, bad) })
		if _, _, err := r.get(t.Context(), "/v1/status", doctorReadLimit); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	for _, extra := range []int{0, 1} {
		payload := valid + strings.Repeat(" ", doctorReadLimit-len(valid)+extra)
		r, _ := doctorReaderFixture(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, payload) })
		data, n, err := r.get(t.Context(), "/v1/status", doctorReadLimit)
		if n != int64(len(payload)) || (extra == 0 && (err != nil || string(data) != `{"rows":[]}`)) || (extra == 1 && !errors.Is(err, errDoctorReadLimit)) {
			t.Fatalf("bytes=%d extra=%d data=%s err=%v", n, extra, data, err)
		}
	}
	for _, bad := range []string{`{"ip":1,"ip":2}`, `{"IP":1}`, `{"extra":1}`, `{} []`, `[]`, `{"ip":"` + "\xff" + `"}`} {
		var obj struct {
			IP int `json:"ip"`
		}
		if doctor.DecodeObject([]byte(bad), &obj, true) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func doctorReadFieldAliases(t *testing.T) {
	const sample = `{"schema_version":"v1","ok":true,"data":{"connections":[{"id":"a","source":"127.0.0.1:9","route":"work","network":"tcp","destination":"example.invalid:443","rule":"MATCH","chains":["DIRECT"],"start":"","upload":1,"download":0}]}}`
	for _, tc := range []struct {
		name, field, replacement string
		valid                    bool
	}{
		{"schema", `"schema_version"`, `"schema_version":"v2","\u017fchema_version"`, false},
		{"source", `"source"`, `"source":"127.0.0.1:10","\u017fource"`, false},
		{"additive", `"source"`, `"extra":{"i":1,"İ":2},"source"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := strings.Replace(sample, tc.field, tc.replacement, 1)
			r, _ := doctorReaderFixture(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, wire) })
			s := doctorSampler{reader: r, remaining: doctorConnectionBudget}
			rows, err := s.read(t.Context())
			if tc.valid {
				if err != nil || len(rows) != 1 || rows[0].Source != "127.0.0.1:9" {
					t.Fatal(rows, err)
				}
			} else if err == nil || errors.Is(err, doctor.ErrSampleLimit) || rows != nil {
				t.Fatal(rows, err)
			}
		})
	}
	var reply struct {
		Result string `json:"result"`
	}
	if doctor.DecodeObject([]byte(`{"re\u017fult":"reply"}`), &reply, true) == nil {
		t.Error("strict reply accepted an alias for result")
	}
}

func doctorHealthProjection(t *testing.T) {
	at := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	data := meter.QueryHealthEmpty(meter.HealthQueryOptions{Source: "live_daemon"})
	data.LatestObservedAt = doctor.Ptr(at.Format(time.RFC3339))
	data.HasObservations = true
	data.Routes = []health.RouteHealth{{Name: "work", Type: "pinned", NodeAvailability: health.NodeAvailabilitySignal{State: "outage", Reason: "all_candidates_failed", LastProbeAt: &at}}}
	data.Subscriptions = []meter.HealthSubscription{{Name: "feed", RegistrationID: "private-id",
		PlanQuota:        meter.HealthPlanQuota{State: "ok", ExpiryState: "ok", LocalDeltaIsLowerBound: true, ExpireInSeconds: doctor.Ptr(int64(-2))},
		RefreshHealth:    meter.HealthRefreshSignal{Status: "ok", HasValidCache: true, LastValidAt: &at, LastError: doctor.Ptr("canary")},
		NodeAvailability: health.NodeAvailabilitySignal{State: "healthy", Reason: "canary", LastProbeAt: &at}}}
	for _, tc := range []struct {
		scope, reg, match string
		count             int
	}{
		{"overview", "other", "registration_mismatch", 1}, {"route", "other", "registration_mismatch", 0}, {"route", "", "not_observed", 0}, {"route", "private-id", "matched", 1},
	} {
		row := doctor.NewRoute("work", "pinned")
		row.Snapshot = &doctor.Snapshot{Subscriptions: []doctor.Subscription{{Name: "feed"}}}
		report := doctor.Report{Routes: []doctor.RouteReport{row}, Scope: tc.scope}
		raw, _ := json.Marshal(data)
		if err := doctor.ProjectHealth(&report, raw, "live_daemon", map[string]string{"feed": tc.reg}); err != nil {
			t.Fatal(err)
		}
		if row.Snapshot.Subscriptions[0].HealthMatch != tc.match || len(report.Subscriptions) != tc.count || report.Routes[0].NodeAvailability.Status != "outage" {
			t.Fatalf("%v %+v", tc, report)
		}
		if tc.count > 0 {
			h := report.Subscriptions[0]
			if h.Warning() || h.Hint != nil || !h.PlanQuota.LocalDeltaIsLowerBound || h.PlanQuota.EstimatedRemainingBytes != nil || *h.PlanQuota.ExpireInSeconds != -2 || h.NodeAvailability.Reason != "unknown_reason" {
				t.Fatal(h)
			}
		}
		out, _ := json.Marshal(report)
		if strings.Contains(string(out), "canary") || strings.Contains(string(out), "private-id") {
			t.Fatal("private fields escaped")
		}
	}
	// Historical evidence can name the new declaration even though its
	// type differs from the currently published route.
	inv, err := doctor.Collect(t.Context(), store.Config{}, []route.Route{{Name: "work", Type: route.Pinned}}, route.Resolver{}, nil, nil, nil,
		store.RuntimeState{Routes: map[string]store.ActiveRouteState{"work": {Type: "rule-routed"}}}, "work", at)
	if err != nil {
		t.Fatal(err)
	}
	stale := doctor.Report{Scope: "route", Routes: inv.Rows}
	wire, _ := json.Marshal(data)
	if err := doctor.ProjectHealth(&stale, wire, "live_daemon", nil); err != nil || stale.Routes[0].NodeAvailability.Status != "unknown" {
		t.Fatalf("conflicting row borrowed historical health: %+v %v", stale, err)
	}
	data.Subscriptions[0].PlanQuota.IncompleteCoverage = true
	data.Subscriptions[0].PlanQuota.LocalDeltaIsLowerBound = false
	data.Subscriptions[0].RefreshHealth.Status = "refresh_failed"
	report := doctor.Report{Scope: "overview"}
	raw, _ := json.Marshal(data)
	if err := doctor.ProjectHealth(&report, raw, "live_daemon", nil); err != nil {
		t.Fatal(err)
	}
	h := report.Subscriptions[0]
	if h.PlanQuota.LocalDeltaIsLowerBound || !h.PlanQuota.IncompleteCoverage || !h.RefreshHealth.HasValidCache || h.Hint == nil || *h.Hint != "hoopa health status --sub feed" {
		t.Fatal(h)
	}
	data.Subscriptions = append(data.Subscriptions, data.Subscriptions[0])
	dup, _ := json.Marshal(data)
	for _, bad := range []string{string(dup), strings.Replace(string(raw), `"has_valid_cache":true`, `"has_valid_cache":null`, 1), strings.Replace(string(raw), "feed", "../canary", 1), strings.Replace(string(raw), "refresh_failed", "canary", 1)} {
		if doctor.ProjectHealth(&report, []byte(bad), "live_daemon", nil) == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func doctorReadDeadline(t *testing.T) {
	r, paths := doctorReaderFixture(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/status" {
			_ = WriteSuccess(w, json.RawMessage(doctorReadStatus))
			return
		}
		<-req.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	var report doctor.Report
	if _, err := r.read(ctx, paths, &report, nil, 2, ""); !errors.Is(err, context.DeadlineExceeded) || report.Source != "" {
		t.Fatalf("premature inventory %+v %v", report, err)
	}
	report.Source = "live_daemon"
	if _, _, err := r.get(ctx, "/v1/connections", doctorReadLimit); !errors.Is(err, context.DeadlineExceeded) || report.Source != "live_daemon" {
		t.Fatal(err)
	}
}

func doctorReadCrossCheck(t *testing.T) {
	const status = `{"generation":3,"active_snapshot_id":"1234567890abcdef","verified_at":"2026-12-19T00:00:00Z","core":{"state":"healthy"},"routes":[{"name":"work","type":"pinned","status":"available","reason":"","empty_rejected":false,"listen_port":23001}]}`
	row := doctor.NewRoute("work", "pinned")
	row.Port = doctor.Ptr(uint16(23001))
	row.Snapshot = &doctor.Snapshot{VerifiedAt: doctor.Ptr(time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC))}
	row.Availability = doctor.Result("pass", "available", "")
	report := doctor.Report{Scope: "route", Routes: []doctor.RouteReport{row}}
	for _, tc := range []struct {
		find, replace string
		drift         bool
	}{
		{"work", "work", false}, {"healthy", "stopped", true}, {"false", "true", true}, {"23001", "23002", true},
		{"available", "unavailable", true}, {"1234567890abcdef", "abcdef1234567890", true},
		{"00:00:00", "00:00:01", true}, {"pinned", "rule-routed", true}, {"work", "other", true},
	} {
		wire := strings.Replace(status, tc.find, tc.replace, 1)
		if drift, err := doctorStatusDrift([]byte(wire), &report, 3, "1234567890abcdef"); err != nil || drift != tc.drift {
			t.Fatalf("wire %s drift %v err %v", wire, drift, err)
		}
	}
	for _, replacement := range []string{"", `,"listen_port":null`, `,"listen_port":0`} {
		wire := strings.Replace(status, `,"listen_port":23001`, replacement, 1)
		if _, err := doctorStatusDrift([]byte(wire), &report, 3, "1234567890abcdef"); !errors.Is(err, errDoctorReply) {
			t.Errorf("untrusted managed listener %q: %v", replacement, err)
		}
	}
	report.Routes[0] = doctor.NewRoute("work", "external")
	report.Routes[0].Availability = doctor.Result("pass", "declared", "")
	wire := strings.Replace(status, "pinned", "external", 1)
	wire = strings.Replace(wire, "23001", "0", 1)
	if drift, err := doctorStatusDrift([]byte(wire), &report, 2, ""); err != nil || drift {
		t.Fatalf("unrelated publication: drift %v err %v", drift, err)
	}
}

func doctorRowCutoff(t *testing.T) {
	const row = `{"id":"a","source":"","route":"","network":"tcp","destination":"","rule":"","chains":[],"start":"","upload":0,"download":0}`
	const prefix = `{"schema_version":"v1","ok":true,"data":{"connections":[`
	for _, tc := range []struct {
		name, input   string
		stall, exceed bool
	}{
		{"stall", prefix + strings.Repeat(row+",", 4096) + row, true, true},
		{"truncated_after_limit", prefix + strings.Repeat(row+",", 4096) + row, false, true},
		{"invalid_envelope_before_limit", strings.Replace(prefix, "true", "null", 1) + strings.Repeat(row+",", 4097), false, false},
		{"eof_before_limit", prefix + strings.Repeat(row+",", 4096), false, false},
		{"broken_before_limit", prefix + "?," + strings.Repeat(row+",", 4097), false, false},
		{"invalid_field_before_limit", prefix + `{"id":5},` + strings.Repeat(row+",", 4097), false, false},
		{"duplicate_before_limit", prefix + strings.Replace(row, `"id":"a"`, `"id":"a","id":"b"`, 1) + "," + strings.Repeat(row+",", 4097), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := doctorReaderFixture(t, func(w http.ResponseWriter, req *http.Request) {
				io.WriteString(w, tc.input)
				if tc.stall {
					w.(http.Flusher).Flush()
					<-req.Context().Done()
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			s := doctorSampler{reader: r, remaining: doctorConnectionBudget}
			rows, err := s.read(ctx)
			if err == nil || ctx.Err() != nil || rows != nil || errors.Is(err, doctor.ErrSampleLimit) != tc.exceed {
				t.Fatalf("rows %d, err %v, context %v", len(rows), err, ctx.Err())
			}
		})
	}
}

func doctorSampleBytes(t *testing.T) {
	const envelope = `{"extra":{"connections":[{},{}]},"data":{"other":[1],"connections":[]},"schema_version":"v1","ok":true}`
	// Every shorter byte budget must classify an otherwise correct reply as
	// truncated, including a cut inside a key, a row or an additive field.
	wire := strings.Replace(envelope, `"connections":[]`, `"connections":[{"id":"a","source":"","route":"","network":"tcp","destination":"","rule":"","chains":["测试"],"start":"","upload":0,"download":0}]`, 1)
	for limit := 1; limit < len(wire); limit++ {
		if _, err := readConnectionBody(t.Context(), strings.NewReader(wire), int64(limit)); !errors.Is(err, errDoctorReadLimit) {
			t.Fatalf("cut at byte %d of %d: %v", limit, len(wire), err)
		}
	}
	const maxReply = 8 << 20
	data := envelope + strings.Repeat(" ", maxReply-len(envelope))
	r, _ := doctorReaderFixture(t, func(w http.ResponseWriter, req *http.Request) {
		io.WriteString(w, data)
	})
	s := doctorSampler{reader: r, remaining: doctorConnectionBudget}
	for i := 1; i <= 4; i++ {
		rows, err := s.read(t.Context())
		if err != nil || len(rows) != 0 || s.remaining != int64(4-i)*maxReply {
			t.Fatalf("read %d, remaining %d, err %v", i, s.remaining, err)
		}
	}
	if _, err := s.read(t.Context()); !errors.Is(err, doctor.ErrSampleLimit) {
		t.Fatal(err)
	}
	s.remaining = maxReply - 1
	if _, err := s.read(t.Context()); !errors.Is(err, doctor.ErrSampleLimit) {
		t.Fatal(err)
	}
}
