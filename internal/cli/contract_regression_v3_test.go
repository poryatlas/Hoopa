package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func doctorError(t *testing.T, out string, code int) {
	t.Helper()
	var e struct {
		OK     bool
		Schema string `json:"schema_version"`
		Error  store.ErrorInfo
	}
	if json.Unmarshal([]byte(out), &e) != nil || e.Schema != "v1" || e.OK || e.Error.ExitCode != code || e.Error.Code == "" {
		t.Fatalf("want one error envelope, exit %d, got %s", code, out)
	}
}

func TestV3ContractDoctorEntry(t *testing.T) {
	g := readDoctorGolden(t)
	for _, ev := range g.Events {
		t.Run(ev.Phase, func(t *testing.T) {
			f := us3NewCLI(t, filepath.Join(t.TempDir(), "empty"))
			if ev.Doctor != "hoopa doctor" || ev.Phase != "rollback" && ev.Diagnostic != "hoopa health status --sub feed" || ev.Phase == "rollback" && ev.Diagnostic != "hoopa status" {
				t.Fatal(ev)
			}
			out, _ := f.call(0, strings.TrimPrefix(ev.Doctor, "hoopa "))
			if !strings.Contains(out, "overview") || !strings.Contains(out, "hoopa doctor --route") {
				t.Fatal(out)
			}
			if _, err := os.Stat(f.home); !os.IsNotExist(err) {
				t.Fatalf("unexpected home creation: %v", err)
			}
		})
	}
	for _, tc := range g.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
			for _, d := range tc.Declare {
				switch d {
				case "managed":
					f.declareSubscriptions("feed")
					f.call(0, "route", "add", "managed", "--type", "pinned", "--port", "28101", "--sub", "feed")
				case "external":
					f.call(0, "route", "add", "local", "--type", "external", "--url", "http://127.0.0.1:28080")
				default:
					t.Fatalf("bad fixture %s", d)
				}
			}
			out, stderr := f.call(tc.Exit, append([]string{"doctor", "--json"}, tc.Args...)...)
			r := us3JSON[doctor.Report](t, out)
			if stderr != "" || r.ObservedAt.IsZero() || r.Overall != tc.Overall || r.Mode != "inspect" || r.Source != "offline_snapshot" || r.Routes == nil || r.Advisories == nil || r.Subscriptions == nil {
				t.Fatal(out, stderr)
			}
			var rows []string
			for _, row := range r.Routes {
				rows = append(rows, row.Name+":"+row.Availability.Reason)
				if slices.Contains(tc.Args, "--offline") && (row.Ingress.Status != "skipped" || row.Ingress.Reason != "offline") {
					t.Error(out)
				}
				if row.ClientPath.Verdict != "unknown" || row.Probe.Check.Reason != "not_requested" || row.SelfCheck.Check.Reason != "not_requested" {
					t.Error(out)
				}
			}
			if !slices.Equal(rows, tc.Rows) {
				t.Fatal(out)
			}
			plain, stderr := f.call(tc.Exit, append([]string{"doctor"}, tc.Args...)...)
			if stderr != "" || strings.Count(plain, "client path unknown") != len(rows) || !strings.Contains(plain, tc.Overall) {
				t.Error(plain, stderr)
			}
		})
	}
	t.Run("syntax", func(t *testing.T) {
		f := us3NewCLI(t, filepath.Join(t.TempDir(), "empty"))
		for _, args := range [][]string{{"doctor", "--help"}, {"help", "doctor"}} {
			out, _ := f.call(0, args...)
			if !strings.Contains(out, "hoopa doctor") || !strings.Contains(out, "--offline") {
				t.Error(out)
			}
		}
		for _, args := range [][]string{{"feed"}, {"--"}, {"--route="}, {"--route", "bad/name"}, {"--offline", "--offline"}, {"--timeout", "1s", "--timeout=10s"}, {"--timeout", "999ms"}, {"--timeout=61s"}, {"--route=a", "--route", "b"}, {"--target", "node"}, {"--probe", "https://invalid.example"}, {"--self-check"}, {"--observe", "localhost:80"}, {"--offline", "--probe", "a"}} {
			out, stderr := f.call(2, append([]string{"--json", "doctor"}, args...)...)
			doctorError(t, out, 2)
			if stderr != "" {
				t.Error(stderr)
			}
		}
		if _, err := os.Stat(f.home); !os.IsNotExist(err) {
			t.Fatalf("syntax wrote home: %v", err)
		}
	})
	t.Run("unbound", func(t *testing.T) {
		f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
		h := meter.QueryHealthEmpty(meter.HealthQueryOptions{Source: "live_daemon"})
		h.Subscriptions = []meter.HealthSubscription{{Name: "feed", RegistrationID: strings.Repeat("a", 32),
			PlanQuota:        meter.HealthPlanQuota{State: "unknown", ExpiryState: "unknown", LocalDeltaIsLowerBound: true, IncompleteCoverage: true},
			RefreshHealth:    meter.HealthRefreshSignal{Status: "refresh_failed", HasValidCache: true, LastError: doctor.Ptr("SECRET_CANARY")},
			NodeAvailability: health.NodeAvailabilitySignal{State: "unknown", Reason: "no_probe_evidence"}}}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.RequestURI() {
			case "/v1/status":
				_ = WriteSuccess(w, map[string]any{"generation": 0, "active_snapshot_id": nil, "verified_at": nil, "core": map[string]string{"state": "stopped"}, "routes": []any{}})
			case "/v1/health":
				_ = WriteSuccess(w, h)
			default:
				t.Errorf("unexpected RPC %s", r.URL)
			}
		}))
		defer server.Close()
		writeTestDiscovery(t, f.paths, liveTestDiscovery(t, f.paths, server.Listener.Addr().String()))
		out, _ := f.call(0, "doctor", "--json")
		r := us3JSON[doctor.Report](t, out)
		if r.Overall != "warn" || len(r.Routes) != 0 || len(r.Subscriptions) != 1 || strings.Contains(out, "SECRET_CANARY") {
			t.Fatal(out)
		}
		plain, _ := f.call(0, "doctor")
		for _, want := range []string{"refresh_failed", "lower bound", "incomplete coverage", "hoopa health status --sub feed", "retained"} {
			if !strings.Contains(plain, want) {
				t.Error(want, plain)
			}
		}
	})
	t.Run("interrupt", func(t *testing.T) {
		f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
		started := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
		}))
		defer server.Close()
		writeTestDiscovery(t, f.paths, liveTestDiscovery(t, f.paths, server.Listener.Addr().String()))
		cmd := us3Process(t, t.TempDir(), us3BuildHoopa(t), "--home", f.home, "doctor", "--json")
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer cmd.Process.Kill()
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("status read never started")
		}
		start := time.Now()
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err == nil || cmd.ProcessState.ExitCode() != 130 || time.Since(start) > time.Second || stderr.Len() != 0 {
			t.Fatalf("interruption %v %v %s %s", err, time.Since(start), &out, &stderr)
		}
		doctorError(t, out.String(), 130)
	})
}

func TestV3DoctorGuards(t *testing.T) {
	t.Run("retry", func(t *testing.T) {
		for _, stable := range []bool{true, false} {
			f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/status":
					generation := 1
					if calls.Add(1) == 2 && stable {
						generation = 0
					}
					_ = WriteSuccess(w, map[string]any{"generation": generation, "active_snapshot_id": nil, "verified_at": nil, "core": map[string]string{"state": "stopped"}, "routes": []any{}})
				case "/v1/health":
					_ = WriteSuccess(w, meter.QueryHealthEmpty(meter.HealthQueryOptions{Source: "live_daemon"}))
				default:
					t.Error(r.URL)
				}
			}))
			defer server.Close()
			writeTestDiscovery(t, f.paths, liveTestDiscovery(t, f.paths, server.Listener.Addr().String()))
			want := 1
			if stable {
				want = 0
			}
			out, _ := f.call(want, "doctor", "--json")
			report := us3JSON[doctor.Report](t, out)
			if calls.Load() != 2 || report.Overall != "unknown" || slices.Contains(report.Advisories, "publication_changed") == stable {
				t.Fatal(out, calls.Load())
			}
		}
	})

	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(0, "route", "add", "local", "--type", "external", "--url", "http://127.0.0.1:28080")
	v3WriteCustomProfiles(t, f.paths.ConfigDir)
	g, err := f.app.doctorView(t.Context(), f.paths, "local", "custom-env", nil)
	if err != nil {
		t.Fatal(err)
	}
	guard := f.app.doctorGuardCheck(f.paths, "local", "custom-env", g)
	f.call(0, "route", "add", "other", "--type", "external", "--url", "http://127.0.0.1:28081")
	us3WriteJSON(t, f.stateRoot(), store.ApplyTxFile, store.ApplyTransaction{TxID: "elsewhere", AffectedRoutes: []string{"other"}, CandidateRouteNames: []string{"other"}})
	if ok, err := guard(t.Context()); err != nil || !ok {
		t.Fatal("unrelated declaration invalidated external route")
	}
	f.call(0, "route", "update", "local", "--url", "http://127.0.0.1:28082")
	if ok, err := guard(t.Context()); err != nil || ok {
		t.Fatal("accepted changed proxy")
	}
}

func TestV3DoctorProfiles(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(0, "route", "add", "local", "--type", "external", "--url", "http://127.0.0.1:28080")
	v3WriteCustomProfiles(t, f.paths.ConfigDir)
	for _, target := range []string{"generic", "node", "custom-env", "custom-node"} {
		args := []string{"doctor", "--offline", "--route=local", "--target", target}
		out, stderr := f.call(0, append(args, "--json")...)
		r := us3JSON[doctor.Report](t, out)
		if stderr != "" || r.Target == nil || *r.Target != target || r.Overall != "unknown" || r.Routes[0].ClientPath.Verdict != "unknown" {
			t.Fatal(out, stderr)
		}
		advice := target == "custom-env" || target == "custom-node"
		if (advice && !slices.Equal(r.Advisories, []string{"resident_reuse_possible"})) || (!advice && len(r.Advisories) != 0) {
			t.Fatal(out)
		}
		plain, stderr := f.call(0, args...)
		if stderr != "" || !strings.Contains(plain, target) || strings.Contains(plain, "--self-check") != advice {
			t.Fatal(plain, stderr)
		}
	}
	for _, target := range []string{"", "docker", "exec", "cursor", "pi", "t3-acp", "codex", "claude", "unrecognized"} {
		out, _ := f.call(2, "doctor", "--json", "--route=local", "--target", target)
		doctorError(t, out, 2)
	}
}
