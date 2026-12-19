package daemon

import (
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
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
	"golang.org/x/sys/unix"
)

type outageResolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f outageResolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func outageTestServer(t *testing.T, handler http.HandlerFunc, nodes int, otherRoutes ...store.SnapshotRoute) *Server {
	t.Helper()
	s, id := newV2ProbeBudgetServer(t)
	s.telemetryBarrier = make(chan struct{}, 1)
	s.publishTrigger = make(chan struct{}, 1)
	if handler != nil {
		controller := httptest.NewServer(handler)
		t.Cleanup(controller.Close)
		dev, ino, err := platform.ProcessExeIdentity(id.PID)
		us1Must(t, err)
		record := core.CoreRuntimeState{
			ProcessIdentity:  platform.ProcessIdentity{CoreIdentity: id, UID: os.Geteuid(), ExeDev: dev, ExeIno: ino},
			ControllerListen: controller.Listener.Addr().String(),
		}
		us1Must(t, s.state.WriteJSONAtomic(core.RuntimeFile, record))
		_, err = store.EnsureCoreSecret(s.state, "")
		us1Must(t, err)
		names := make([]string, nodes)
		for i := range names {
			names[i] = fmt.Sprintf("fixture::node-%d", i)
		}
		manifest := store.RuntimeSnapshot{
			SchemaVersion: store.SchemaVersion, CompilerVersion: store.CompilerVersionV1,
			ControllerListen: record.ControllerListen,
			Routes: append([]store.SnapshotRoute{{
				Name: "main", Type: "pinned", GroupName: "hoopa-route::main", Candidates: names,
			}}, otherRoutes...),
		}
		yaml := []byte("mixed-port: 0\n")
		us1Must(t, manifest.SetDigests(store.SHA256Hex(yaml)))
		us1Must(t, store.StageSnapshot(s.state, "0000000000000001", manifest, yaml))
		s.current.CoreHealth, s.current.ActiveSnapshotID = "healthy", manifest.SnapshotID
		endpoint := controller.Listener.Addr().(*net.TCPAddr).AddrPort()
		s.current.Routes["main"] = store.ActiveRouteState{
			Type: "pinned", Status: "available", ListenHost: endpoint.Addr().String(), ListenPort: endpoint.Port(),
		}
		s.publishMemory(s.current)
		declareOutageTestRoutes(t, s, "fixture")
		s.opts.PeerVerify = func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil }
		s.BeginEpochChange()
		s.EndEpochChange("core", s.nextEpochSeq(), outageCoreKey(id))
	}
	db, err := meter.Open(t.Context(), s.state)
	us1Must(t, err)
	s.telemetry = db
	s.journalImporter = meter.NewJournalImporter(db)
	t.Cleanup(func() { us1Must(t, db.Close()) })
	us1Must(t, s.drainPendingSettlementHandoffs(t.Context()))
	return s
}

func declareOutageTestRoutes(t *testing.T, s *Server, subscription string) {
	t.Helper()
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	file := route.File{SchemaVersion: store.SchemaVersion}
	for name, r := range s.current.Routes {
		file.Routes = append(file.Routes, route.Route{
			Name: name, Type: route.Type(r.Type), ListenHost: r.ListenHost, ListenPort: r.ListenPort,
			Subscriptions: []string{subscription},
		})
	}
	us1WriteYAML(t, lock.Root(), store.RoutesFile, file)
}

func outageTestTargets(t *testing.T, handler http.HandlerFunc) []string {
	t.Helper()
	targets := []string{}
	for range 2 {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		targets = append(targets, server.URL)
	}
	return targets
}

func writeOutageTestConfig(t *testing.T, s *Server, cfg store.Config, validate bool) {
	t.Helper()
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	if validate {
		us1Must(t, store.WriteConfig(lock.Root(), cfg))
	} else {
		us1WriteYAML(t, lock.Root(), store.ConfigFile, cfg)
	}
}

func outageTestConfig(t *testing.T, s *Server, targets []string, allow bool) store.Config {
	t.Helper()
	cfg := store.DefaultConfig()
	cfg.Health = &store.HealthConfig{Outage: &store.HealthOutageConfig{
		Targets: targets, AllowLoopbackTargets: &allow,
	}}
	reprobe, timeout := 5, 500
	cfg.Health.Outage.ReprobeIntervalSec, cfg.Health.Outage.TimeoutMS = &reprobe, &timeout
	writeOutageTestConfig(t, s, cfg, true)
	_, err := s.loadOutageConfig(t.Context())
	us1Must(t, err)
	return cfg
}

func outageRequest(s *Server, ctx context.Context, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.handleHealthCheck(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/health/check", strings.NewReader(body)))
	return rec
}

func outageReply(t *testing.T, rec *httptest.ResponseRecorder) healthCheckResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("health check HTTP %d: %s", rec.Code, rec.Body)
	}
	var decoded struct {
		Data healthCheckResponse `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &decoded))
	return decoded.Data
}

func readOutageTestHealth(t *testing.T, s *Server) meter.HealthResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handleHealth(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health HTTP %d: %s", rec.Code, rec.Body)
	}
	var decoded struct {
		Data meter.HealthResponse `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &decoded))
	return decoded.Data
}

func assertOutageTuple(t *testing.T, round meter.OutageRoundRecord, trigger, execution, direct, outcome string) {
	t.Helper()
	if round.RoundID <= 0 || round.StartedAt == "" || round.CompletedAt == nil ||
		round.TriggerKind != trigger || round.ExecutionStatus != execution ||
		round.DirectCheckOutcome != direct || round.Outcome != outcome {
		t.Fatalf("round = %+v, want %s %s/%s/%s", round, trigger, execution, direct, outcome)
	}
}

func assertManualOutageRound(t *testing.T, s *Server, rec *httptest.ResponseRecorder, execution, direct, outcome string) meter.OutageRoundRecord {
	t.Helper()
	reply := outageReply(t, rec)
	if reply.OutageRound == nil {
		t.Fatal("health response is missing outage_round")
	}
	wire := reply.OutageRound
	round, err := meter.ReadOutageRoundByID(t.Context(), s.telemetry.WriterDB(), wire.RoundID)
	us1Must(t, err)
	documented := round
	documented.EpochKey, documented.QualifyingTargets = "", nil
	if !reflect.DeepEqual(documented, *wire) {
		t.Fatalf("persisted round's wire fields = %+v, response = %+v", documented, *wire)
	}
	body := rec.Body.String()
	if strings.Contains(body, `"qualifying_targets"`) || strings.Contains(body, `"epoch_key"`) {
		t.Fatalf("health check exposed internal outage round fields: %s", body)
	}
	for _, target := range round.QualifyingTargets {
		if strings.Contains(body, target) {
			t.Fatal("health check exposed a raw outage target")
		}
	}
	assertOutageTuple(t, round, "manual", execution, direct, outcome)
	return round
}

func outageCount(t *testing.T, s *Server, query string) int {
	t.Helper()
	var n int
	us1Must(t, s.telemetry.WriterDB().QueryRowContext(t.Context(), query).Scan(&n))
	return n
}

func assertNoOutageOpening(t *testing.T, s *Server) {
	t.Helper()
	events := outageCount(t, s, `SELECT COUNT(*) FROM events AS e JOIN incidents AS i USING (occurrence_id)
		WHERE e.transition = 'opened' AND i.event_type IN ('route_outage', 'subscription_outage')`)
	deliveries := outageCount(t, s, `SELECT COUNT(*) FROM channel_deliveries`)
	if events != 0 || deliveries != 0 {
		t.Fatalf("outage events = %d, deliveries = %d", events, deliveries)
	}
}

func outageTestPause() (entered <-chan struct{}, resume func(), hook func(context.Context)) {
	in, out := make(chan struct{}), make(chan struct{})
	resume = sync.OnceFunc(func() { close(out) })
	var first sync.Once
	return in, resume, func(ctx context.Context) {
		first.Do(func() {
			close(in)
			select {
			case <-ctx.Done():
			case <-out:
			}
		})
	}
}

func outageWait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for outage test checkpoint")
		var zero T
		return zero
	}
}

func startOutageRequest(t *testing.T, s *Server) <-chan *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan *httptest.ResponseRecorder, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		done <- outageRequest(s, ctx, `{"outage":true}`)
	}()
	t.Cleanup(func() {
		cancel()
		outageWait(t, exited)
	})
	return done
}

func seedOutageFailure(t *testing.T, s *Server) {
	t.Helper()
	assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
	if n := outageCount(t, s, `SELECT COALESCE(MAX(consecutive_fail_rounds), 0) FROM outage_state`); n != 1 {
		t.Fatalf("first failure streak = %d, want 1", n)
	}
	stamp := meter.FormatTimestamp(time.Now().UTC().Add(-10 * time.Second))
	_, err := s.telemetry.WriterDB().ExecContext(t.Context(), `UPDATE outage_state
		SET first_fail_round_at = ?, last_fail_round_at = ? WHERE consecutive_fail_rounds > 0`, stamp, stamp)
	us1Must(t, err)
}

func outageDirectOK(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
func outageCandidateFailed(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "timeout", http.StatusGatewayTimeout)
}

func TestV2UnitHealthOutageDaemonResolverPolicy(t *testing.T) {
	for _, addresses := range [][]string{{"127.0.0.1", "::1"}, {"::ffff:127.1.2.3", "::"}, {"0.0.0.0", "::1"}} {
		t.Run(strings.Join(addresses, ","), func(t *testing.T) {
			s := outageTestServer(t, nil, 0)
			outageTestConfig(t, s, []string{"http://probe-a.example.test", "http://probe-b.example.test"}, false)
			var calls atomic.Int32
			s.opts.OutageDirectResolver = outageResolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
				calls.Add(1)
				i := 0
				if host == "probe-b.example.test" {
					i = 1
				}
				return []netip.Addr{netip.MustParseAddr(addresses[i])}, nil
			})
			s.opts.OutageDirectDialContext = func(context.Context, string, string) (net.Conn, error) {
				t.Error("dial called with a forbidden IP")
				return nil, fmt.Errorf("unexpected dial")
			}
			assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "local_network_loss", "local_network_loss")
			if calls.Load() != 2 {
				t.Fatalf("resolver calls = %d, want 2", calls.Load())
			}
			assertNoOutageOpening(t, s)
		})
	}
}

func TestV2UnitHealthOutageDaemonDirectStatus(t *testing.T) {
	for _, status := range []int{200, 204, 301, 302, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			s := outageTestServer(t, nil, 0)
			var redirected atomic.Bool
			targets := outageTestTargets(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/follow" {
					redirected.Store(true)
					outageDirectOK(w, r)
					return
				}
				w.Header().Set("Location", "/follow")
				w.WriteHeader(status)
			})
			cfg := outageTestConfig(t, s, targets, true)
			passed, outcome := s.checkOutageTargets(t.Context(), cfg.EffectiveHealth().Outage)
			want := "local_network_loss"
			if status == 200 || status == 204 {
				want = "ok"
			}
			if outcome != want || (len(passed) == 2) != (want == "ok") || redirected.Load() {
				t.Fatalf("status %d: passed %v, outcome %q, redirect followed %v", status, passed, outcome, redirected.Load())
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonReverseEpochCompletion(t *testing.T) {
	s := outageTestServer(t, nil, 0)
	targets := outageTestTargets(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	cfg := outageTestConfig(t, s, targets, true)
	keyB := outageTargetsKey(cfg.EffectiveHealth().Outage)
	paused, resume, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		s.BeginEpochChange()
		s.targetsReloadMu.Lock()
		seqA := s.nextEpochSeq()
		s.observeOutageTargets("A")
		revision := s.targetsRevision
		s.targetsReloadMu.Unlock()
		close(paused)
		<-resume
		s.endEpochChange("targets", seqA, "A", revision)
	}()
	resumeA := sync.OnceFunc(func() { close(resume) })
	defer resumeA()
	outageWait(t, paused)
	_, err := s.loadOutageConfig(t.Context())
	us1Must(t, err)
	seqB := s.epochSeq.Load()
	resumeA()
	outageWait(t, finished)
	s.outageCommitMu.Lock()
	changing, applied := s.epochChanging, s.lastAppliedSeq["targets"]
	pub, err := s.readOutagePublication(t.Context())
	s.outageCommitMu.Unlock()
	us1Must(t, err)
	round := assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`),
		"completed", "local_network_loss", "local_network_loss")
	if want := health.EpochKey("", pub.seq, health.CandidateDigest(pub.routes, pub.subscriptions), keyB); changing != 0 || applied != seqB || round.EpochKey != want {
		t.Fatalf("changing=%d applied=%d want=%d epoch=%s want=%s", changing, applied, seqB, round.EpochKey, want)
	}
}

func TestV2UnitHealthOutageDaemonRevertedTargetsClearStreak(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	cfgA := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	cfgB := cfgA
	healthB, outageB := *cfgA.Health, *cfgA.Health.Outage
	cfgB.Health, healthB.Outage = &healthB, &outageB
	outageB.Targets = outageTestTargets(t, outageDirectOK)
	writeOutageTestConfig(t, s, cfgB, true)
	s.BeginEpochChange()
	s.targetsReloadMu.Lock()
	var seqB uint64
	_, err := s.loadEffectiveConfigObserved(t.Context(), func(cfg store.Config) {
		s.observeOutageTargets(outageTargetsKey(cfg.EffectiveHealth().Outage))
		seqB = s.nextEpochSeq()
		s.targetsNeedApply = false
	})
	keyB, revisionB := s.targetsDigest, s.targetsRevision
	s.targetsReloadMu.Unlock()
	us1Must(t, err)

	writeOutageTestConfig(t, s, cfgA, true)
	_, err = s.loadOutageConfig(t.Context())
	us1Must(t, err)
	s.endEpochChange("targets", seqB, keyB, revisionB)
	assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
	assertNoOutageOpening(t, s)
	if n := outageCount(t, s, "SELECT MAX(consecutive_fail_rounds) FROM outage_state"); n != 1 {
		t.Fatalf("reverted targets left failure streak %d, want 1", n)
	}
}

func TestV2UnitHealthOutageDaemonTargetReloadStopsNextWave(t *testing.T) {
	first, resume, pause := outageTestPause()
	defer resume()
	var probes atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if probes.Add(1) == 1 {
			pause(r.Context())
		}
		outageCandidateFailed(w, r)
	}, 2)
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	cfg.Probe.Concurrency = 1
	writeOutageTestConfig(t, s, cfg, true)
	done := startOutageRequest(t, s)
	outageWait(t, first)
	cfg.Health.Outage.Targets = outageTestTargets(t, outageDirectOK)
	writeOutageTestConfig(t, s, cfg, true)
	_, err := s.loadOutageConfig(t.Context())
	us1Must(t, err)
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
	if got := probes.Load(); got != 1 {
		t.Fatalf("target reload allowed %d additional probes", got-1)
	}
	assertNoOutageOpening(t, s)
}

func TestV2UnitHealthOutageDaemonTargetReloadStopsFirstWrite(t *testing.T) {
	first, resume, pause := outageTestPause()
	defer resume()
	var probes atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		outageCandidateFailed(w, r)
	}, 1)
	s.opts.PeerVerify = func(ctx context.Context, _ net.Conn, _ platform.ProcessIdentity) error {
		pause(ctx)
		return nil
	}
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	done := startOutageRequest(t, s)
	outageWait(t, first)
	cfg.Health.Outage.Targets = outageTestTargets(t, outageDirectOK)
	writeOutageTestConfig(t, s, cfg, true)
	_, err := s.loadOutageConfig(t.Context())
	us1Must(t, err)
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
	if got := probes.Load(); got != 0 {
		t.Fatalf("target reload allowed %d probes to write", got)
	}
}

func TestV2UnitHealthOutageDaemonTypedCandidateOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, body, execution, outcome, state string
		status                                int
	}{
		{"mihomo_timeout", `{"message":"An error occurred in the delay test"}`, "completed", "completed", "degraded", 500},
		{"malformed_json", `{"message":`, "interrupted", "interrupted", "", 500},
		{"zero_delay", `{"delay":0}`, "completed", "completed", "healthy", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := outageTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}, 1)
			outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), tc.execution, "ok", tc.outcome)
			if tc.state != "" {
				var got string
				us1Must(t, s.telemetry.WriterDB().QueryRow("SELECT availability_state FROM outage_state WHERE scope_name = 'main'").Scan(&got))
				if got != tc.state {
					t.Fatalf("candidate state = %q, want %q", got, tc.state)
				}
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonEpochCommitOrdering(t *testing.T) {
	for _, component := range []string{"publication", "targets"} {
		for _, order := range []string{"begin-first", "end-first", "commit-first"} {
			t.Run(component+"/"+order, func(t *testing.T) {
				s := outageTestServer(t, outageCandidateFailed, 1)
				outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
				seedOutageFailure(t, s)
				paused, resume, hook := outageTestPause()
				defer resume()
				s.opts.BeforeOutageCommit = hook
				done := startOutageRequest(t, s)
				outageWait(t, paused)
				switch order {
				case "commit-first":
					resume()
					assertManualOutageRound(t, s, outageWait(t, done), "completed", "ok", "completed")
					s.BeginEpochChange()
					s.EndEpochChange(component, s.nextEpochSeq(), "test-change")
					if n := outageCount(t, s, `SELECT COUNT(*) FROM events WHERE transition = 'opened'`); n != 1 {
						t.Fatalf("commit which linearized first opened %d events, want 1", n)
					}
				default:
					s.BeginEpochChange()
					seq := s.nextEpochSeq()
					if order == "end-first" {
						s.EndEpochChange(component, seq, "test-change")
					}
					resume()
					assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
					if order == "begin-first" {
						s.EndEpochChange(component, seq, "test-change")
					}
					assertNoOutageOpening(t, s)
				}
			})
		}
	}
}

func TestV2UnitHealthOutageDaemonOverlap(t *testing.T) {
	for _, direct := range []string{"ok", "local_network_loss", "insufficient_targets", "not_run"} {
		for _, checkpoint := range []string{"after-direct", "during-probes", "before-commit"} {
			if checkpoint == "during-probes" && direct != "ok" {
				continue
			}
			t.Run(direct+"/"+checkpoint, func(t *testing.T) {
				paused, resume, hook := outageTestPause()
				defer resume()
				var second atomic.Bool
				var targetCalls atomic.Int32
				s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
					if second.Load() && checkpoint == "during-probes" {
						hook(r.Context())
					}
					outageCandidateFailed(w, r)
				}, 1)
				targets := outageTestTargets(t, func(w http.ResponseWriter, r *http.Request) {
					if second.Load() {
						switch direct {
						case "local_network_loss":
							w.WriteHeader(http.StatusBadGateway)
							return
						case "insufficient_targets":
							if targetCalls.Add(1) == 2 {
								w.WriteHeader(http.StatusBadGateway)
								return
							}
						case "not_run":
							// Signal while the direct check is in progress,
							// then let the round deadline interrupt it.
							hookWithDeadline := r.Context()
							if checkpoint == "after-direct" {
								hook(hookWithDeadline)
							}
							<-hookWithDeadline.Done()
							return
						}
					}
					outageDirectOK(w, r)
				})
				cfg := outageTestConfig(t, s, targets, true)
				seedOutageFailure(t, s)
				second.Store(true)
				if direct == "not_run" {
					s.opts.outageRoundDeadline = 400 * time.Millisecond
				}
				switch {
				case checkpoint == "before-commit" && direct == "not_run":
					s.opts.BeforeOutageCommit = func(context.Context) { hook(t.Context()) }
				case checkpoint == "before-commit":
					s.opts.BeforeOutageCommit = hook
				case checkpoint == "after-direct" && direct != "not_run":
					s.opts.AfterDirectChecks = hook
				}
				done := startOutageRequest(t, s)
				outageWait(t, paused)
				overlap, err := s.runOutageRound(t.Context(), "scheduled", cfg)
				us1Must(t, err)
				row, err := meter.ReadOutageRoundByID(t.Context(), s.telemetry.WriterDB(), overlap.RoundID)
				us1Must(t, err)
				assertOutageTuple(t, row, "scheduled", "skipped_capacity", "not_run", "skipped_capacity")
				resume()
				active := assertManualOutageRound(t, s, outageWait(t, done), "skipped_capacity", direct, "skipped_capacity")
				if active.RoundID <= row.RoundID {
					t.Fatal("active round did not commit after the separate overlapping tick")
				}
				if n := outageCount(t, s, `SELECT COALESCE(MAX(consecutive_fail_rounds), 0) FROM outage_state`); n != 0 {
					t.Fatalf("overlap kept a partial streak of %d", n)
				}
				assertNoOutageOpening(t, s)
			})
		}
	}
}

func TestV2UnitHealthOutageDaemonWaveDiagnostics(t *testing.T) {
	for _, kind := range []string{"bounded-waves", "malformed-response", "interactive-waiter"} {
		t.Run(kind, func(t *testing.T) {
			var hits atomic.Int32
			s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if kind == "malformed-response" {
					_, _ = io.WriteString(w, `{"delay":`)
					return
				}
				_, _ = io.WriteString(w, `{"delay":0}`)
			}, 20)
			cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			cfg.Probe.Concurrency = 32
			writeOutageTestConfig(t, s, cfg, true)
			want, wantHits := "completed", int32(40)
			switch kind {
			case "malformed-response":
				want, wantHits = "interrupted", 32
			case "interactive-waiter":
				s.probeBudgetMu.Lock()
				s.interactiveWaiters++
				s.probeBudgetMu.Unlock()
				want, wantHits = "skipped_capacity", 0
			}
			assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), want, "ok", want)
			if hits.Load() != wantHits {
				t.Fatalf("controller received %d probes, want %d", hits.Load(), wantHits)
			}
			if kind == "bounded-waves" && outageCount(t, s, `SELECT COUNT(*) FROM outage_state WHERE availability_state = 'healthy'`) != 1 {
				t.Fatal("delay zero did not produce reachable evidence")
			}
			assertNoOutageOpening(t, s)
		})
	}
}

func TestV2UnitHealthOutageDaemonRejectsTrailingProbeData(t *testing.T) {
	for name, body := range map[string]string{
		"trailing_garbage": `{"delay":0}garbage`,
		"second_value":     `{"delay":0}{"delay":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			var malformed atomic.Bool
			s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if malformed.Load() {
					_, _ = io.WriteString(w, body)
					return
				}
				outageCandidateFailed(w, r)
			}, 1)
			targets := outageTestTargets(t, outageDirectOK)
			targets[0] += "?token=fixture-outage-target"
			outageTestConfig(t, s, targets, true)
			seedOutageFailure(t, s)
			assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
			if n := outageCount(t, s, `SELECT COUNT(*) FROM incidents WHERE event_type = 'route_outage' AND state = 'open'`); n != 1 {
				t.Fatalf("open route outages before malformed response = %d, want 1", n)
			}

			malformed.Store(true)
			rec := outageRequest(s, t.Context(), `{"outage":true}`)
			row := assertManualOutageRound(t, s, rec, "interrupted", "ok", "interrupted")
			if !reflect.DeepEqual(row.QualifyingTargets, targets) {
				t.Fatalf("SQLite qualifying targets = %v, want %v", row.QualifyingTargets, targets)
			}
			if strings.Contains(rec.Body.String(), "fixture-outage-target") {
				t.Fatal("health check exposed the target query token")
			}
			if n := outageCount(t, s, `SELECT COUNT(*) FROM events WHERE transition = 'recovered'`); n != 0 {
				t.Fatalf("malformed probe resolved %d incidents, want 0", n)
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonPreservesCompletedDirectFailure(t *testing.T) {
	for _, lateFailure := range []string{"cancellation", "config_read"} {
		t.Run(lateFailure, func(t *testing.T) {
			s := outageTestServer(t, nil, 0)
			cfg := outageTestConfig(t, s, outageTestTargets(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
			}), true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if lateFailure == "cancellation" {
				s.opts.BeforeOutageCommit = func(context.Context) { cancel() }
			} else {
				invalid := cfg
				invalid.SchemaVersion = "invalid"
				s.opts.AfterDirectChecks = func(context.Context) {
					writeOutageTestConfig(t, s, invalid, false)
				}
			}
			round, err := s.runManualOutageCheck(ctx, cfg)
			us1Must(t, err)
			row, err := meter.ReadOutageRoundByID(t.Context(), s.telemetry.WriterDB(), round.RoundID)
			us1Must(t, err)
			assertOutageTuple(t, row, "manual", "completed", "local_network_loss", "local_network_loss")
			assertNoOutageOpening(t, s)
		})
	}
}

func TestV2UnitHealthOutageDaemonApplyLastDoesNotInvalidateRound(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	s.discovery.Token = "fixture-token"
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	for range 3 {
		rec := us5InProcessRequest(s, t.Context(), http.MethodGet, "/v1/apply/last", "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"has_record":false`) {
			t.Fatalf("GET /v1/apply/last returned %d: %s", rec.Code, rec.Body)
		}
	}
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "completed", "ok", "completed")
	if n := outageCount(t, s, `SELECT COUNT(*) FROM events WHERE transition = 'opened' AND event_type = 'route_outage'`); n != 1 {
		t.Fatalf("deciding round opened %d route incidents, want 1", n)
	}
}

func TestV2UnitHealthOutageDaemonCloseConnectionDoesNotInvalidateRound(t *testing.T) {
	var closed atomic.Bool
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/connections/fixture" {
			closed.Store(true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		outageCandidateFailed(w, r)
	}, 1)
	s.discovery.Token = "fixture-token"
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	rec := us5InProcessRequest(s, t.Context(), http.MethodDelete, "/v1/connections/fixture", "")
	if rec.Code != http.StatusOK || !closed.Load() {
		t.Fatalf("close connection returned %d: %s", rec.Code, rec.Body)
	}
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "completed", "ok", "completed")
	if n := outageCount(t, s, `SELECT COUNT(*) FROM events WHERE transition = 'opened' AND event_type = 'route_outage'`); n != 1 {
		t.Fatalf("deciding round opened %d route incidents, want 1", n)
	}
}

func TestV2UnitHealthOutageDaemonFilteredCloseDoesNotInvalidateRound(t *testing.T) {
	var reads, deletes atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			reads.Add(1)
			fmt.Fprint(w, `{"connections":[],"uploadTotal":0,"downloadTotal":0}`)
		case r.Method == http.MethodDelete:
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			outageCandidateFailed(w, r)
		}
	}, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	rec := us5InProcessRequest(s, t.Context(), http.MethodDelete, "/v1/connections?route=main", "")
	var reply struct {
		Data closeConnectionsResult `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &reply))
	if rec.Code != http.StatusOK || reply.Data.MatchedCount != 0 || reply.Data.RequestedCount != 0 ||
		reads.Load() != 2 || deletes.Load() != 0 {
		t.Fatalf("zero-match close returned %d: %s (reads=%d, deletes=%d)", rec.Code, rec.Body, reads.Load(), deletes.Load())
	}
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "completed", "ok", "completed")
	if n := outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'opened' AND event_type = 'route_outage'"); n != 1 {
		t.Fatalf("deciding round opened %d route incidents, want 1", n)
	}
}

func TestV2UnitHealthOutageDaemonMissedRoundReset(t *testing.T) {
	for _, trigger := range []string{"manual", "scheduled"} {
		t.Run(trigger, func(t *testing.T) {
			s := outageTestServer(t, outageCandidateFailed, 1)
			cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			enabled := true
			cfg.Health.Outage.Enabled = &enabled
			writeOutageTestConfig(t, s, cfg, true)
			seedOutageFailure(t, s)
			s.outageCommitMu.Lock()
			// Exceed the reprobe grace period while still inside the confirmation window.
			s.lastRoundEnd = time.Now().Add(-15 * time.Second)
			s.outageCommitMu.Unlock()
			if trigger == "manual" {
				assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
			} else {
				round, err := s.runOutageRound(t.Context(), trigger, cfg)
				us1Must(t, err)
				assertOutageTuple(t, round, trigger, "completed", "ok", "completed")
			}
			if n := outageCount(t, s, `SELECT COUNT(*) FROM outage_rounds WHERE trigger_kind = 'scheduled' AND outcome = 'interrupted'`); n != 1 {
				t.Fatalf("missed-round reset rows = %d, want 1", n)
			}
			if n := outageCount(t, s, `SELECT MAX(consecutive_fail_rounds) FROM outage_state`); n != 1 {
				t.Fatalf("first new failure streak = %d, want 1", n)
			}
			assertNoOutageOpening(t, s)
		})
	}
}

func TestV2UnitHealthOutageDaemonAcceleratedFollowup(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	enabled := true
	cfg.Health.Outage.Enabled = &enabled
	writeOutageTestConfig(t, s, cfg, true)
	s.outageCommitMu.Lock()
	s.lastRoundEnd = time.Now().UTC().Add(-6 * time.Second)
	s.outageCommitMu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	s.telemetryCtx = ctx
	s.telemetryWG.Add(1)
	go s.outageLoop()
	defer func() {
		cancel()
		s.telemetryWG.Wait()
	}()
	v2MihomoEventually(t, "scheduled followup verdict", func() bool {
		return outageCount(t, s, `SELECT COUNT(*) FROM outage_rounds
			WHERE trigger_kind = 'followup' AND execution_status = 'completed' AND outcome = 'completed'`) == 1
	})
	if n := outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'opened' AND event_type = 'route_outage'"); n != 1 {
		t.Fatalf("followup opened %d route incidents, want 1", n)
	}
}

func TestV2UnitHealthOutageDaemonOverlappingFollowupRetainsTrigger(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	enabled := true
	cfg.Health.Outage.Enabled = &enabled
	writeOutageTestConfig(t, s, cfg, true)

	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	s.outageCommitMu.Lock()
	s.lastRoundEnd = time.Now().UTC().Add(-6 * time.Second)
	s.outageCommitMu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	s.telemetryCtx = ctx
	s.telemetryWG.Add(1)
	go s.outageLoop()
	defer func() {
		cancel()
		s.telemetryWG.Wait()
	}()
	v2MihomoEventually(t, "overlapping followup row", func() bool {
		return outageCount(t, s, `SELECT COUNT(*) FROM outage_rounds
			WHERE trigger_kind = 'followup' AND execution_status = 'skipped_capacity'
				AND direct_check_outcome = 'not_run' AND outcome = 'skipped_capacity'`) == 1
	})
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "skipped_capacity", "ok", "skipped_capacity")
	assertNoOutageOpening(t, s)
}

func TestV2UnitHealthOutageDaemonHealthCheckHTTPAndCLI(t *testing.T) {
	s := outageTestServer(t, nil, 0)
	var directHits atomic.Int32
	targets := outageTestTargets(t, func(w http.ResponseWriter, _ *http.Request) {
		directHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	cfg := outageTestConfig(t, s, targets, true)
	binary := filepath.Join(t.TempDir(), "hoopa")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=vendor", "-o", binary, "./cmd/hoopa")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hoopa: %v\n%s", err, output)
	}
	apiHandler := s.handler()
	var forceMalformed atomic.Bool
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forceMalformed.Load() {
			_ = r.Body.Close()
			r.Body = io.NopCloser(strings.NewReader("{}"))
		}
		apiHandler.ServeHTTP(w, r)
	}))
	discovery, err := makeDiscovery(s.paths, api.Listener.Addr().String())
	us1Must(t, err)
	s.discovery = discovery
	api.Start()
	defer api.Close()
	runDir, err := s.paths.OpenRuntime(true)
	us1Must(t, err)
	defer runDir.Close()
	us1Must(t, runDir.WriteJSONAtomic(store.DaemonDiscoveryFile, discovery))

	runCLI := func(t *testing.T, want int, args ...string) string {
		t.Helper()
		args = append([]string{"--home", s.paths.Root, "--json", "health", "check"}, args...)
		cmd := exec.CommandContext(t.Context(), binary, args...)
		out, err := cmd.CombinedOutput()
		exit := cmd.ProcessState.ExitCode()
		if exit != want {
			t.Fatalf("%v exit %d, want %d (%v)\n%s", args[4:], exit, want, err, out)
		}
		return string(out)
	}

	t.Run("malformed", func(t *testing.T) {
		rec := outageRequest(s, t.Context(), `{}`)
		if rec.Code != 400 {
			t.Fatalf("malformed body returned %d: %s", rec.Code, rec.Body)
		}
		runCLI(t, 2)
		runCLI(t, 2, "--offline", "--outage")
		forceMalformed.Store(true)
		defer forceMalformed.Store(false)
		runCLI(t, 2, "--outage")
	})
	t.Run("refresh-all", func(t *testing.T) {
		reply := outageReply(t, outageRequest(s, t.Context(), `{"all":true}`))
		if reply.OutageRound != nil || reply.Refreshed == nil || reply.PartialFailure {
			t.Fatalf("refresh-only response = %+v", reply)
		}
		runCLI(t, 0, "--all")
	})

	sourcePath := filepath.Join(t.TempDir(), "source-url")
	us1Must(t, os.WriteFile(sourcePath, []byte("http://never-dial.example.test/subscription\n"), store.PrivateFileMode))
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	decls, err := lock.Root().MkdirAll("subscriptions")
	us1Must(t, err)
	us1Must(t, decls.Close())
	us1WriteYAML(t, lock.Root(), "subscriptions/primary.yaml", sub.SubscriptionSource{
		SchemaVersion: store.SchemaVersion, Name: "primary", RegistrationID: "0123456789abcdef0123456789abcdef",
		SourceType: "url_file", SourcePath: sourcePath,
		Fetch: store.FetchConfig{Mode: "route", Route: "pending"},
	})
	us1Must(t, lock.Close())

	t.Run("route-unavailable", func(t *testing.T) {
		rec := outageRequest(s, t.Context(), `{"subscription":"primary","outage":true}`)
		assertManualOutageRound(t, s, rec, "completed", "local_network_loss", "local_network_loss")
		reply := outageReply(t, rec)
		if !reply.PartialFailure || len(reply.Refreshed) != 1 || reply.Refreshed[0].Status != "refresh_failed" ||
			reply.Refreshed[0].ErrorCode != "route_unavailable" {
			t.Fatalf("combined response = %+v", reply)
		}
		runCLI(t, 6, "--sub", "primary", "--outage")
		rec = outageRequest(s, t.Context(), `{"subscription":"primary"}`)
		if rec.Code != 409 {
			t.Fatalf("single refresh returned %d: %s", rec.Code, rec.Body)
		}
		runCLI(t, 6, "--sub", "primary")
		runCLI(t, 1, "--all", "--outage")
		runCLI(t, 0, "--outage")
	})
	t.Run("preconditions", func(t *testing.T) {
		hitsBefore := directHits.Load()
		disallow := false
		cfg.Health.Outage.AllowLoopbackTargets = &disallow
		writeOutageTestConfig(t, s, cfg, false)
		rec := outageRequest(s, t.Context(), `{"subscription":"missing","outage":true}`)
		if rec.Code != 404 {
			t.Fatalf("unknown subscription returned %d: %s", rec.Code, rec.Body)
		}
		runCLI(t, 3, "--sub", "missing", "--outage")
		rec = outageRequest(s, t.Context(), `{"subscription":"primary","outage":true}`)
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), "loopback_targets_not_allowed") {
			t.Fatalf("disabled loopback check returned %d: %s", rec.Code, rec.Body)
		}
		runCLI(t, 3, "--sub", "primary", "--outage")
		cfg.Health.Outage.Targets = []string{"http://one.example.test"}
		writeOutageTestConfig(t, s, cfg, true)
		rec = outageRequest(s, t.Context(), `{"outage":true}`)
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), "insufficient_outage_targets") {
			t.Fatalf("insufficient targets returned %d: %s", rec.Code, rec.Body)
		}
		runCLI(t, 3, "--outage")
		if directHits.Load() != hitsBefore {
			t.Fatal("precondition failure dispatched direct checks")
		}
	})
}

func TestV2UnitHealthOutageDaemonStartupResetAndOptIn(t *testing.T) {
	var directHits, candidateHits atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		candidateHits.Add(1)
		outageCandidateFailed(w, r)
	}, 1)
	cfg := outageTestConfig(t, s, outageTestTargets(t, func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		outageDirectOK(w, r)
	}), true)
	disabled := false
	cfg.Metering = &store.MeteringConfig{Enabled: &disabled}
	writeOutageTestConfig(t, s, cfg, true)
	seedOutageFailure(t, s)

	us1Must(t, s.telemetry.Close())
	s.telemetry = nil
	s.partial, s.lastRoundEnd = false, time.Time{}
	us1Must(t, s.startTelemetry(t.Context()))
	defer func() { us1Must(t, s.stopTelemetry()) }()
	if n := outageCount(t, s, `SELECT MAX(consecutive_fail_rounds) FROM outage_state`); n != 0 {
		t.Fatalf("startup kept failure streak %d on the surviving core", n)
	}
	if n := outageCount(t, s, `SELECT COUNT(*) FROM outage_rounds WHERE trigger_kind = 'startup_reset'`); n != 1 {
		t.Fatalf("startup reset rows = %d, want 1", n)
	}
	time.Sleep(1100 * time.Millisecond)
	if directHits.Load() != 2 || candidateHits.Load() != 2 {
		t.Fatalf("disabled scheduler made requests: direct=%d candidate=%d", directHits.Load(), candidateHits.Load())
	}
	enabled := true
	cfg.Health.Outage.Enabled = &enabled
	writeOutageTestConfig(t, s, cfg, true)
	deadline := time.Now().Add(5 * time.Second)
	for outageCount(t, s, `SELECT COUNT(*) FROM outage_rounds WHERE trigger_kind = 'scheduled' AND outcome = 'completed'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("enabling scheduling did not commit an outage round")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if directHits.Load() != 4 || candidateHits.Load() != 4 {
		t.Fatalf("enabled scheduler requests: direct=%d candidate=%d", directHits.Load(), candidateHits.Load())
	}
	assertNoOutageOpening(t, s)
}

func TestV2UnitHealthOutageDaemonSQLitePublicationFence(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	seedOutageFailure(t, s)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	_, err := s.telemetry.WriterDB().ExecContext(t.Context(), `
		INSERT INTO publication_provenance
			(tx_id, generation, snapshot_id, provenance_id, published_at, provenance_known, routes_json, subscriptions_json)
		VALUES ('0000000000000002', 1, '', '', ?, 0, '[]', '[]')`, meter.FormatTimestamp(time.Now().UTC()))
	us1Must(t, err)
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
	assertNoOutageOpening(t, s)
}

func installOutageTestSubscription(t *testing.T, s *Server, otherRoutes ...store.ProvenanceRoute) string {
	t.Helper()
	const registration = "0123456789abcdef0123456789abcdef"
	installOutageTestPublication(t, s, append([]store.ProvenanceRoute{{
		Name: "main", Type: "pinned", EligibleCandidates: []string{"fixture::node-0"},
	}}, otherRoutes...), []store.ProvenanceSubscription{{
		Name: "fixture", RegistrationID: registration, AllNodes: []string{"fixture::node-0"},
	}})
	return registration
}

func installOutageTestPublication(t *testing.T, s *Server, routes []store.ProvenanceRoute, subscriptions []store.ProvenanceSubscription) {
	t.Helper()
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	decls, err := lock.Root().MkdirAll("subscriptions")
	us1Must(t, err)
	us1Must(t, decls.Close())
	for _, membership := range subscriptions {
		us1WriteYAML(t, lock.Root(), "subscriptions/"+membership.Name+".yaml", sub.SubscriptionSource{
			SchemaVersion: store.SchemaVersion, Name: membership.Name, RegistrationID: membership.RegistrationID,
			SourceType: "url_file", SourcePath: filepath.Join(t.TempDir(), "unused"),
			Fetch: store.FetchConfig{Mode: "direct"},
		})
	}
	us1Must(t, lock.Close())

	const provenanceID = "2222222222222222"
	s.current.ActiveProvenanceID = provenanceID
	s.publishMemory(s.current)
	routesJSON, err := json.Marshal(routes)
	us1Must(t, err)
	subscriptionsJSON, err := json.Marshal(subscriptions)
	us1Must(t, err)
	db := s.telemetry.WriterDB()
	_, err = db.ExecContext(t.Context(), `
		INSERT INTO publication_provenance
			(tx_id, generation, snapshot_id, provenance_id, published_at, provenance_known, routes_json, subscriptions_json)
		VALUES ('0000000000000001', 1, ?, ?, ?, 1, ?, ?)
	`, s.current.ActiveSnapshotID, provenanceID, meter.FormatTimestamp(time.Now().UTC()), string(routesJSON), string(subscriptionsJSON))
	us1Must(t, err)
	us1Must(t, s.drainPendingSettlementHandoffs(t.Context()))
}

func TestV2UnitHealthOutageDaemonSQLiteRetirementFence(t *testing.T) {
	for _, source := range []string{"retired_cursor", "inactive_health", "removed_declaration", "retired_head", "retired_head_after_check"} {
		t.Run(source, func(t *testing.T) {
			paused, resume, pauseProbe := outageTestPause()
			defer resume()
			var deciding atomic.Bool
			s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if deciding.Load() {
					pauseProbe(r.Context())
				}
				outageCandidateFailed(w, r)
			}, 1)
			outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			registration := installOutageTestSubscription(t, s)
			enableOutageTestNotifications(t, s, "subscription_outage")
			db := s.telemetry.WriterDB()
			seedOutageFailure(t, s)
			if n := outageCount(t, s, `SELECT COUNT(*) FROM outage_state WHERE scope_kind = 'subscription' AND consecutive_fail_rounds = 1`); n != 1 {
				t.Fatalf("subscription failure streak rows = %d, want 1", n)
			}

			if source == "retired_head_after_check" {
				s.opts.BeforeOutageCommit = pauseProbe
			} else {
				deciding.Store(true)
			}
			done := startOutageRequest(t, s)
			outageWait(t, paused)
			switch source {
			case "retired_cursor":
				_, err := db.ExecContext(t.Context(), `
					INSERT INTO quota_ingest_cursors (registration_id, subscription_name, retired)
					VALUES (?, 'fixture', 1) ON CONFLICT (registration_id) DO UPDATE SET retired = 1
				`, registration)
				us1Must(t, err)
			case "inactive_health":
				_, err := db.ExecContext(t.Context(), `
					INSERT INTO subscription_health_state
						(registration_id, subscription_name, active, source_type, has_valid_cache, last_status, updated_at)
					VALUES (?, 'fixture', 0, 'url_file', 0, 'never_fetched', ?)
					ON CONFLICT (registration_id) DO UPDATE SET active = 0
				`, registration, meter.FormatTimestamp(time.Now().UTC()))
				us1Must(t, err)
			case "removed_declaration":
				lock, err := s.paths.LockConfig(true)
				us1Must(t, err)
				us1Must(t, lock.Root().RemoveFile("subscriptions/fixture.yaml"))
				us1Must(t, lock.Close())
			case "retired_head", "retired_head_after_check":
				writeOutageTestJournal(t, s, registration, true, time.Time{})
			}
			resume()
			round := assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
			var verdicts int
			us1Must(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM outage_state WHERE last_round_id = ?`, round.RoundID).Scan(&verdicts))
			if verdicts != 0 || outageCount(t, s, `SELECT COALESCE(MAX(consecutive_fail_rounds), 0) FROM outage_state`) != 0 {
				t.Fatal("retirement fence retained a partial streak or committed a stale verdict")
			}
			if events, deliveries := outageCount(t, s, "SELECT COUNT(*) FROM events"),
				outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries"); events != 0 || deliveries != 0 {
				t.Fatalf("retired registration produced %d events and %d deliveries", events, deliveries)
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonRetirementDuringFinalListenerCheck(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	installOutageTestSubscription(t, s)
	// The desired route already uses a replacement, while the published
	// snapshot still carries the retiring registration's candidates.
	declareOutageTestRoutes(t, s, "replacement")
	enableOutageTestNotifications(t, s, "subscription_outage")
	seedOutageFailure(t, s)

	paused, resume, pause := outageTestPause()
	defer resume()
	checks := 0
	s.opts.beforeOutageListenerCheck = func(ctx context.Context) {
		checks++
		// The two VerifyBeforeCommit scans have both read the declaration.
		// The final scan runs with provisional verdicts still in SQLite.
		if checks == 3 {
			pause(ctx)
		}
	}
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	manager := sub.Manager{Fetcher: route.Fetcher{Paths: s.paths}}
	us1Must(t, manager.Remove("fixture"))
	resume()
	round := assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
	var verdicts int
	us1Must(t, s.telemetry.WriterDB().QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM outage_state WHERE last_round_id = ?", round.RoundID).Scan(&verdicts))
	if events, deliveries := outageCount(t, s, "SELECT COUNT(*) FROM events"),
		outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries"); verdicts != 0 || events != 0 || deliveries != 0 {
		t.Fatalf("retired registration left %d verdicts, %d events and %d deliveries", verdicts, events, deliveries)
	}
}

func TestV2UnitHealthOutageDaemonCommitHoldsRetirementLock(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	registration := installOutageTestSubscription(t, s)
	declareOutageTestRoutes(t, s, "replacement")
	enableOutageTestNotifications(t, s, "subscription_outage")
	seedOutageFailure(t, s)

	cache, err := store.OpenRoot(s.paths.CacheDir, true)
	us1Must(t, err)
	defer cache.Close()
	config, err := store.OpenRootReadOnly(s.paths.ConfigDir)
	us1Must(t, err)
	defer config.Close()
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.afterOutageFinalSubRead = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)

	// A separate file description cannot acquire the exclusive lock at the
	// commit checkpoint. Remove must therefore wait after preparing its head.
	lockFile, err := config.OpenFile(".sub-retire.lock", os.O_RDONLY)
	us1Must(t, err)
	err = unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	us1Must(t, lockFile.Close())
	if !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("exclusive retirement lock at final read = %v, want would-block", err)
	}
	manager := sub.Manager{Fetcher: route.Fetcher{Paths: s.paths}}
	removed := make(chan error, 1)
	go func() { removed <- manager.Remove("fixture") }()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		head, err := readObservationHead(cache, registration)
		if err == nil {
			if head.Retired {
				t.Fatal("head retired before the outage commit")
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-removed:
			t.Fatalf("remove finished before the outage commit: %v", err)
		case <-timeout.C:
			t.Fatal("remove never reached the retirement checkpoint")
		case <-ticker.C:
		}
	}
	_, err = sub.LoadSource(config, "fixture")
	us1Must(t, err)
	select {
	case err := <-removed:
		t.Fatalf("remove finished before the outage commit: %v", err)
	default:
	}

	resume()
	us1Must(t, outageWait(t, removed))
	assertManualOutageRound(t, s, outageWait(t, done), "completed", "ok", "completed")
	_, err = sub.LoadSource(config, "fixture")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("declaration after removal = %v, want absent", err)
	}
	if n := outageCount(t, s, `SELECT COUNT(*) FROM events WHERE event_type = 'subscription_outage' AND transition = 'opened'`); n != 1 {
		t.Fatalf("subscription openings = %d, want 1", n)
	}
}

func TestV2UnitHealthOutageDaemonDeadlineWhileWaitingForSQLiteWriter(t *testing.T) {
	testOutageDeadlineAtSettlement(t, false)
}

func TestV2UnitHealthOutageDaemonDeadlineAtInterruptionClassification(t *testing.T) {
	testOutageDeadlineAtSettlement(t, true)
}

func testOutageDeadlineAtSettlement(t *testing.T, classifyBeforeWriter bool) {
	t.Helper()
	s := outageTestServer(t, outageCandidateFailed, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	installOutageTestSubscription(t, s)
	enableOutageTestNotifications(t, s, "subscription_outage")
	seedOutageFailure(t, s)

	s.opts.outageRoundDeadline = 2 * time.Second
	entered := make(chan context.Context, 1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	s.opts.BeforeOutageCommit = func(ctx context.Context) {
		entered <- ctx
		select {
		case <-resume:
		case <-ctx.Done():
		}
	}
	done := startOutageRequest(t, s)
	roundCtx := outageWait(t, entered)
	deadline, hasDeadline := roundCtx.Deadline()
	if !hasDeadline {
		t.Fatal("outage round has no deadline")
	}
	db := s.telemetry.WriterDB()
	writer, err := db.BeginTx(t.Context(), nil)
	us1Must(t, err)
	defer writer.Rollback()
	waits := db.Stats().WaitCount
	waitCtx := roundCtx
	if classifyBeforeWriter {
		// Keep the round at the pre-commit hook until the deadline. The
		// daemon observes expiry in its switch, before trying SQLite.
		outageWait(t, roundCtx.Done())
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
	}
	release()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for db.Stats().WaitCount == waits {
		select {
		case <-waitCtx.Done():
			t.Fatal("round did not reach the busy SQLite writer")
		case <-ticker.C:
		}
	}
	outageWait(t, roundCtx.Done())
	if !errors.Is(roundCtx.Err(), context.DeadlineExceeded) {
		t.Fatalf("round context = %v, want deadline exceeded", roundCtx.Err())
	}
	writerReleaseStartedAt := time.Now().UTC()
	us1Must(t, writer.Rollback())
	// assertManualOutageRound compares the HTTP completion time with SQLite.
	round := assertManualOutageRound(t, s, outageWait(t, done), "interrupted", "ok", "interrupted")
	completed, err := meter.ParseTimestamp(*round.CompletedAt)
	us1Must(t, err)
	s.outageCommitMu.Lock()
	lastRoundEnd := s.lastRoundEnd
	s.outageCommitMu.Unlock()
	if completed.Before(deadline) || completed.Before(writerReleaseStartedAt) || !lastRoundEnd.Equal(completed) {
		t.Fatalf("round completed at %s, scheduler recorded %s, deadline %s, writer release started at %s",
			completed, lastRoundEnd, deadline, writerReleaseStartedAt)
	}
	if n := outageCount(t, s, "SELECT COUNT(*) FROM outage_state WHERE consecutive_fail_rounds > 0"); n != 0 {
		t.Fatalf("expired round left %d partial streaks", n)
	}
	assertNoOutageOpening(t, s)
}

func enableOutageTestNotifications(t *testing.T, s *Server, eventType string) {
	t.Helper()
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	root := lock.Root()
	us1Must(t, root.WriteFileAtomic("outage.url", []byte("http://127.0.0.1:1/fixture"), 0600))
	enabled := true
	us1WriteYAML(t, root, notify.NotifyConfigFile, notify.NotifyConfig{
		SchemaVersion: store.SchemaVersion,
		Channels: []notify.ChannelConfig{{
			Name: "webhook", Type: "webhook", InstanceID: strings.Repeat("1", 32),
			URLFile: filepath.Join(s.paths.ConfigDir, "outage.url"), Enabled: &enabled, AllowInsecureLoopback: true,
			Fetch: store.FetchConfig{Mode: "direct"}, TimeoutMS: 500, MaxAttempts: 1, MaxPendingDeliveries: 16,
		}},
		Rules: []notify.RuleConfig{us5V2Rule("webhook", eventType, "recovery")},
	})
}

func TestV2UnitHealthOutageDaemonDeclarationRemovalFencesRecovery(t *testing.T) {
	var reachable atomic.Bool
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if reachable.Load() {
			fmt.Fprint(w, `{"delay":0}`)
			return
		}
		outageCandidateFailed(w, r)
	}, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	installOutageTestSubscription(t, s)
	enableOutageTestNotifications(t, s, "subscription_outage")
	seedOutageFailure(t, s)
	assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
	if n := outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries"); n != 1 {
		t.Fatalf("subscription opening deliveries = %d, want 1", n)
	}
	reachable.Store(true)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	done := startOutageRequest(t, s)
	outageWait(t, paused)
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	us1Must(t, lock.Root().RemoveFile("subscriptions/fixture.yaml"))
	us1Must(t, lock.Close())
	resume()
	assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
	if outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries") != 1 ||
		outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'") != 0 {
		t.Fatal("retiring a captured subscription emitted a recovery")
	}
}

func TestV2UnitHealthOutageDaemonRouteRemovalSupersedesOutage(t *testing.T) {
	for _, checkpoint := range []string{"during_probe", "at_commit_fence", "pending_default_removal"} {
		t.Run(checkpoint, func(t *testing.T) {
			paused, resume, pause := outageTestPause()
			defer resume()
			var reachable atomic.Bool
			var successful atomic.Int32
			s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if reachable.Load() {
					if checkpoint == "during_probe" {
						pause(r.Context())
					}
					successful.Add(1)
					fmt.Fprint(w, `{"delay":0}`)
					return
				}
				outageCandidateFailed(w, r)
			}, 1)
			listener := attachOutageTestListener(t, s)
			declareOutageTestRoutes(t, s, "fixture")
			outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			enableOutageTestNotifications(t, s, "route_outage")
			seedOutageFailure(t, s)
			assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
			if outageCount(t, s, `SELECT COUNT(*) FROM incidents WHERE incident_key = 'route_outage:main' AND state = 'open'`) != 1 ||
				outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries") != 1 {
				t.Fatal("expected one open route incident and one opening delivery")
			}

			if checkpoint != "during_probe" {
				checks := 0
				s.opts.beforeOutageListenerCheck = func(ctx context.Context) {
					checks++
					if checks == 3 { // Both SQLite verification scans have already passed.
						pause(ctx)
					}
				}
			}
			reachable.Store(true)
			done := startOutageRequest(t, s)
			outageWait(t, paused)
			lock, err := s.paths.LockConfig(true)
			us1Must(t, err)
			retireLock, err := s.paths.LockSubRetireContext(t.Context(), true)
			us1Must(t, err)
			if checkpoint == "pending_default_removal" {
				us1Must(t, lock.Root().WriteJSONAtomic(".config-tx.json", map[string]string{
					"op": "remove_route_clear_default", "route": "main",
				}))
			} else {
				us1WriteYAML(t, lock.Root(), store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: []route.Route{}})
			}
			us1Must(t, errors.Join(retireLock.Close(), lock.Close()))
			resume()
			assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")

			assertRemoved := func(reply meter.HealthResponse) {
				t.Helper()
				if len(reply.Routes) != 1 || reply.Routes[0].Name != "main" ||
					reply.Routes[0].NodeAvailability.State != "ineligible" || reply.Routes[0].NodeAvailability.Reason != "removed" {
					t.Fatalf("removed route health = %+v", reply.Routes)
				}
			}
			assertRemoved(readOutageTestHealth(t, s))
			rec := outageRequest(s, t.Context(), `{"outage":true}`)
			assertManualOutageRound(t, s, rec, "interrupted", "ok", "interrupted")
			assertRemoved(outageReply(t, rec).Health)
			if n := successful.Load(); n != 2 {
				t.Fatalf("successful candidate probes = %d, want 2 before the removal fence", n)
			}
			runtime, err := core.ReadRuntime(s.state)
			us1Must(t, err)
			endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
			owned, err := ownsListener(t.Context(), runtime, store.Endpoint{Protocol: "tcp", Host: endpoint.Addr().String(), Port: endpoint.Port()})
			us1Must(t, err)
			if !owned {
				t.Fatal("route removal released the published listener")
			}
			if outageCount(t, s, `SELECT COUNT(*) FROM incidents WHERE incident_key = 'route_outage:main' AND state = 'superseded'`) != 1 ||
				outageCount(t, s, `SELECT COUNT(*) FROM events WHERE event_type = 'route_outage' AND transition = 'superseded'
					AND json_extract(context_json, '$.reason') = 'removed'`) != 1 ||
				outageCount(t, s, `SELECT COUNT(*) FROM events WHERE transition = 'recovered'`) != 0 ||
				outageCount(t, s, `SELECT COUNT(*) FROM channel_deliveries`) != 1 {
				t.Fatal("expected the route incident to be superseded as removed with only its opening delivery")
			}
		})
	}
}

// Use a different socket from the controller so delay probes survive listener loss.
func attachOutageTestListener(t *testing.T, s *Server) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	us1Must(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	r := s.current.Routes["main"]
	r.ListenHost, r.ListenPort = endpoint.Addr().String(), endpoint.Port()
	s.current.Routes["main"] = r
	s.publishMemory(s.current)
	return listener
}

func TestV2UnitHealthOutageDaemonListenerLossFencesVerdicts(t *testing.T) {
	for _, verdict := range []string{"opening", "recovery"} {
		t.Run(verdict, func(t *testing.T) {
			paused, resume, hook := outageTestPause()
			defer resume()
			var deciding atomic.Bool
			var successful atomic.Int32
			s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if deciding.Load() {
					hook(r.Context())
					if verdict == "recovery" {
						successful.Add(1)
						fmt.Fprint(w, `{"delay":0}`)
						return
					}
				}
				outageCandidateFailed(w, r)
			}, 1)
			listener := attachOutageTestListener(t, s)
			outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			installOutageTestSubscription(t, s)
			enableOutageTestNotifications(t, s, "subscription_outage")
			seedOutageFailure(t, s)
			wantOpen := 0
			if verdict == "recovery" {
				assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
				wantOpen = 1
			}
			deciding.Store(true)
			done := startOutageRequest(t, s)
			outageWait(t, paused)
			us1Must(t, listener.Close())
			resume()
			round := assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
			if verdict == "recovery" && successful.Load() != 2 {
				t.Fatalf("controller completed %d successful probes, want 2", successful.Load())
			}
			var verdicts int
			us1Must(t, s.telemetry.WriterDB().QueryRow("SELECT COUNT(*) FROM outage_state WHERE last_round_id = ?", round.RoundID).Scan(&verdicts))
			if verdicts != 0 || outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'opened'") != wantOpen ||
				outageCount(t, s, "SELECT COUNT(*) FROM channel_deliveries") != wantOpen ||
				outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'") != 0 {
				t.Fatal("listener loss allowed stale probe verdicts or deliveries")
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonListenerLossWhileWaitingForRetirementLock(t *testing.T) {
	var reachable atomic.Bool
	var successful atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if reachable.Load() {
			successful.Add(1)
			fmt.Fprint(w, `{"delay":0}`)
			return
		}
		outageCandidateFailed(w, r)
	}, 1)
	listener := attachOutageTestListener(t, s)
	declareOutageTestRoutes(t, s, "fixture")
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	enableOutageTestNotifications(t, s, "route_outage")
	seedOutageFailure(t, s)
	assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
	const openIncident = `SELECT COUNT(*) FROM incidents WHERE incident_key = 'route_outage:main' AND state = 'open'`
	const deliveries = `SELECT COUNT(*) FROM channel_deliveries`
	if outageCount(t, s, openIncident) != 1 || outageCount(t, s, deliveries) != 1 {
		t.Fatal("expected an open route outage and its opening delivery")
	}

	// Model an unrelated removal holding the exclusive retirement lock.
	retireLock, err := s.paths.LockSubRetireContext(t.Context(), true)
	us1Must(t, err)
	defer retireLock.Close()
	reachable.Store(true)
	done := startOutageRequest(t, s)
	// A second descriptor proves CommitFence passed the pre-lock listener
	// check and reached the contended lock, even with a slow race build.
	const fdDir = "/proc/self/fd"
	lockPath := filepath.Join(s.paths.ConfigDir, ".sub-retire.lock")
	deadline := time.Now().Add(5 * time.Second)
	for {
		fds, err := os.ReadDir(fdDir)
		us1Must(t, err)
		opened := 0
		for _, fd := range fds {
			if path, err := os.Readlink(filepath.Join(fdDir, fd.Name())); err == nil && path == lockPath {
				opened++
			}
		}
		if opened == 2 {
			break
		}
		select {
		case rec := <-done:
			t.Fatalf("recovery round finished before waiting for the retirement lock: %s", rec.Body)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("recovery round did not wait for the retirement lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	us1Must(t, listener.Close())
	us1Must(t, retireLock.Close())
	assertManualOutageRound(t, s, outageWait(t, done), "epoch_changed", "ok", "epoch_changed")
	if n := successful.Load(); n != 2 {
		t.Fatalf("successful candidate probes = %d, want 2", n)
	}
	if outageCount(t, s, openIncident) != 1 || outageCount(t, s, deliveries) != 1 ||
		outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'") != 0 {
		t.Fatal("listener loss during the retirement lock wait recovered an outage or emitted a delivery")
	}
}

func TestV2UnitHealthOutageDaemonSubscriptionSurvivesTemporaryListenerLoss(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	s.current.Routes["other"] = s.current.Routes["main"]
	listener := attachOutageTestListener(t, s)
	declareOutageTestRoutes(t, s, "fixture")
	address := listener.Addr().(*net.TCPAddr)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	registration := installOutageTestSubscription(t, s, store.ProvenanceRoute{
		Name: "other", Type: "pinned", EligibleCandidates: []string{"other::node-0"},
	})
	enableOutageTestNotifications(t, s, "subscription_outage")
	seedOutageFailure(t, s)
	check := func() {
		t.Helper()
		assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
	}
	check()
	readOpen := func() string {
		t.Helper()
		var occurrence string
		us1Must(t, s.telemetry.WriterDB().QueryRow(`SELECT occurrence_id FROM incidents
			WHERE event_type = 'subscription_outage' AND scope_name = ? AND state = 'open'`, registration).Scan(&occurrence))
		if opened := outageCount(t, s, `SELECT COUNT(*) FROM events WHERE event_type = 'subscription_outage' AND transition = 'opened'`); opened != 1 ||
			outageCount(t, s, `SELECT COUNT(*) FROM incidents WHERE event_type = 'subscription_outage' AND state = 'superseded'`) != 0 ||
			outageCount(t, s, `SELECT COUNT(*) FROM events WHERE event_type = 'subscription_outage' AND transition = 'recovered'`) != 0 ||
			outageCount(t, s, `SELECT COUNT(*) FROM channel_deliveries`) != 1 {
			t.Fatal("expected one subscription opening and delivery, with no supersession or recovery")
		}
		return occurrence
	}
	original := readOpen()
	subscriptionAvailability := func(status, reason string) health.NodeAvailabilitySignal {
		t.Helper()
		reply := readOutageTestHealth(t, s)
		if len(reply.Subscriptions) != 1 || reply.Subscriptions[0].RegistrationID != registration {
			t.Fatalf("unexpected subscriptions: %+v", reply.Subscriptions)
		}
		avail := reply.Subscriptions[0].NodeAvailability
		if avail.State != status || avail.Reason != reason || avail.LastProbeAt == nil {
			t.Fatalf("subscription availability = %+v, want %s/%s with a prior probe", avail, status, reason)
		}
		return avail
	}
	beforeLoss := subscriptionAvailability("outage", "all_candidates_failed")
	us1Must(t, listener.Close())
	check() // The other route completes the round without testing this subscription.
	duringLoss := subscriptionAvailability("ineligible", "no_tested_candidates")
	if !duringLoss.LastProbeAt.Equal(*beforeLoss.LastProbeAt) {
		t.Fatalf("listener loss changed last_probe_at from %v to %v", beforeLoss.LastProbeAt, duringLoss.LastProbeAt)
	}
	if n := outageCount(t, s, `SELECT COUNT(*) FROM outage_state WHERE scope_kind = 'route' AND reason = 'listener_missing'`); n != 1 {
		t.Fatalf("missing listener was recorded for %d routes, want 1", n)
	}
	if got := readOpen(); got != original {
		t.Fatalf("listener loss changed subscription occurrence from %q to %q", original, got)
	}
	restored, err := net.ListenTCP("tcp4", address)
	us1Must(t, err)
	defer restored.Close()
	for range 2 {
		check()
	}
	subscriptionAvailability("outage", "all_candidates_failed")
	if got := readOpen(); got != original {
		t.Fatalf("listener return changed subscription occurrence from %q to %q", original, got)
	}
}

func writeOutageTestJournal(t *testing.T, s *Server, id string, retired bool, attemptedAt time.Time) {
	t.Helper()
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	cache, err := store.OpenRoot(s.paths.CacheDir, true)
	us1Must(t, err)
	defer cache.Close()
	journal, err := cache.MkdirAll(observationJournalDir + "/" + id)
	us1Must(t, err)
	defer journal.Close()
	us1Must(t, journal.WriteJSONAtomic("head.json", sub.JournalHead{
		SchemaVersion: store.SchemaVersion, RegistrationID: id, SubscriptionName: "fixture", HeadSeq: 2, Retired: retired,
	}))
	if !retired {
		us1Must(t, journal.WriteJSONAtomic("2.json", sub.ObservationEntry{
			SchemaVersion: store.SchemaVersion, RegistrationID: id, AttemptSeq: 2, PrevCommittedSeq: 1,
			AttemptedAt: attemptedAt,
		}))
	}
}

func TestV2UnitHealthOutageDaemonLiveRouteEligibility(t *testing.T) {
	var probes atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		outageCandidateFailed(w, r)
	}, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	runtime, err := core.ReadRuntime(s.state)
	us1Must(t, err)
	us1Must(t, s.state.WriteJSONAtomic(route.SelectorTaintFile, route.SelectorTaint{
		CoreIdentity: runtime.CoreIdentity, TaintedGroups: []string{"hoopa-route::main"},
	}))
	check := func(reason string) {
		t.Helper()
		rec := outageRequest(s, t.Context(), `{"outage":true}`)
		assertManualOutageRound(t, s, rec, "interrupted", "ok", "interrupted")
		got := outageReply(t, rec).Health.Routes
		if probes.Load() != 0 || len(got) != 1 || got[0].NodeAvailability.State != "ineligible" ||
			got[0].NodeAvailability.Reason != reason {
			t.Fatalf("ineligible route reached %d probes or projected the wrong reason: %+v", probes.Load(), got)
		}
	}
	check("selector_write_unconfirmed")
	us1Must(t, s.state.RemoveFile(route.SelectorTaintFile))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	port := listener.Addr().(*net.TCPAddr).AddrPort().Port()
	us1Must(t, listener.Close())
	r := s.current.Routes["main"]
	r.ListenPort = port
	s.current.Routes["main"] = r
	s.publishMemory(s.current)
	check("listener_missing")
}

func TestV2UnitHealthOutageDaemonSupersedesSubscriptionWithoutBacking(t *testing.T) {
	for _, reason := range []string{"core_stopped", "unpublished"} {
		t.Run(reason, func(t *testing.T) {
			s := outageTestServer(t, outageCandidateFailed, 1)
			outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			registration := installOutageTestSubscription(t, s)
			seedOutageFailure(t, s)
			assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
			if n := outageCount(t, s, "SELECT COUNT(*) FROM incidents WHERE event_type = 'subscription_outage' AND state = 'open'"); n != 1 {
				t.Fatalf("subscription incidents open = %d, want 1", n)
			}
			if reason == "core_stopped" {
				s.current.CoreHealth = "stopped"
			} else {
				delete(s.current.Routes, "main")
			}
			s.publishMemory(s.current)
			us1Must(t, s.reconcileOutageInventory(t.Context()))
			var gotReason, incidentState string
			db := s.telemetry.WriterDB()
			us1Must(t, db.QueryRow("SELECT reason FROM outage_state WHERE scope_kind = 'subscription' AND scope_name = ?", registration).Scan(&gotReason))
			us1Must(t, db.QueryRow("SELECT state FROM incidents WHERE event_type = 'subscription_outage'").Scan(&incidentState))
			if gotReason != reason || incidentState != "superseded" ||
				outageCount(t, s, "SELECT COUNT(*) FROM events WHERE transition = 'recovered'") != 0 {
				t.Fatalf("subscription outage reason=%q state=%q after %s", gotReason, incidentState, reason)
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonReplacementCandidateEvidence(t *testing.T) {
	s := outageTestServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"delay":0}`) }, 1)
	outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	installOutageTestSubscription(t, s)
	assertManualOutageRound(t, s, outageRequest(s, t.Context(), `{"outage":true}`), "completed", "ok", "completed")
	if n := outageCount(t, s, "SELECT COUNT(*) FROM outage_state WHERE availability_state = 'healthy'"); n != 2 {
		t.Fatalf("healthy scopes before replacement = %d, want 2", n)
	}
	replaceOutageTestCandidates(t, s)
	us1Must(t, s.reconcileOutageInventory(t.Context()))
	if n := outageCount(t, s, `SELECT COUNT(*) FROM outage_state WHERE
		availability_state = 'unknown' AND reason = 'no_probe_evidence' AND candidate_digest != current_candidate_digest`); n != 2 {
		t.Fatalf("unknown scopes after replacement = %d, want 2", n)
	}
}

func replaceOutageTestCandidates(t *testing.T, s *Server) {
	t.Helper()
	const provenanceID = "3333333333333333"
	db := s.telemetry.WriterDB()
	_, err := db.ExecContext(t.Context(), `
		INSERT INTO publication_provenance (tx_id, generation, snapshot_id, provenance_id, published_at,
			provenance_known, routes_json, subscriptions_json)
		SELECT '0000000000000002', 2, snapshot_id, ?, published_at, provenance_known,
			REPLACE(routes_json, 'node-0', 'node-1'), REPLACE(subscriptions_json, 'node-0', 'node-1')
		FROM publication_provenance WHERE publication_seq = 1`, provenanceID)
	us1Must(t, err)
	s.current.ActiveProvenanceID = provenanceID
	s.publishMemory(s.current)
	us1Must(t, s.drainPendingSettlementHandoffs(t.Context()))
}

func TestV2UnitHealthOutageDaemonFirstCapacitySkipSurvivesLiveHealthRead(t *testing.T) {
	for _, kind := range []string{"overlap", "wave_capacity"} {
		t.Run(kind, func(t *testing.T) {
			s := outageTestServer(t, outageCandidateFailed, 1)
			listener := attachOutageTestListener(t, s)
			address := listener.Addr().(*net.TCPAddr)
			declareOutageTestRoutes(t, s, "fixture")
			cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
			installOutageTestSubscription(t, s)
			assertAvailability := func(reply meter.HealthResponse, state, reason string) {
				t.Helper()
				if len(reply.Routes) != 1 || reply.Routes[0].Name != "main" {
					t.Fatalf("unexpected routes: %+v", reply.Routes)
				}
				avail := reply.Routes[0].NodeAvailability
				if avail.State != state || avail.Reason != reason || avail.LastProbeAt != nil {
					t.Fatalf("route availability = %+v, want %s/%s with no prior probe", avail, state, reason)
				}
			}
			us1Must(t, listener.Close())
			assertAvailability(readOutageTestHealth(t, s), "ineligible", "listener_missing")
			readDigest := func(state, reason string) string {
				t.Helper()
				var digest string
				us1Must(t, s.telemetry.WriterDB().QueryRowContext(t.Context(), `SELECT current_candidate_digest FROM outage_state
			WHERE scope_kind = 'route' AND scope_name = 'main' AND availability_state = ? AND reason = ?
			AND candidate_digest = '' AND last_probe_at IS NULL`, state, reason).Scan(&digest))
				return digest
			}
			before := readDigest("ineligible", "listener_missing")
			restored, err := net.ListenTCP("tcp4", address)
			us1Must(t, err)
			defer restored.Close()

			var rec *httptest.ResponseRecorder
			if kind == "overlap" {
				paused, resume, hook := outageTestPause()
				defer resume()
				s.opts.AfterDirectChecks = hook
				done := startOutageRequest(t, s)
				outageWait(t, paused)
				overlap, err := s.runOutageRound(t.Context(), "scheduled", cfg)
				us1Must(t, err)
				assertOutageTuple(t, overlap, "scheduled", "skipped_capacity", "not_run", "skipped_capacity")
				resume()
				rec = outageWait(t, done)
			} else {
				s.probeBudgetMu.Lock()
				s.interactiveWaiters++
				s.probeBudgetMu.Unlock()
				rec = outageRequest(s, t.Context(), `{"outage":true}`)
				s.probeBudgetMu.Lock()
				s.interactiveWaiters--
				s.probeBudgetMu.Unlock()
			}
			assertManualOutageRound(t, s, rec, "skipped_capacity", "ok", "skipped_capacity")
			assertAvailability(outageReply(t, rec).Health, "unknown", "skipped_capacity")
			assertAvailability(readOutageTestHealth(t, s), "unknown", "skipped_capacity")
			if after := readDigest("unknown", "skipped_capacity"); after == "" || after != before {
				t.Fatalf("capacity skip changed the route's unprobed inventory digest from %q to %q", before, after)
			}
			replaceOutageTestCandidates(t, s)
			assertAvailability(readOutageTestHealth(t, s), "unknown", "no_probe_evidence")
		})
	}
}

func capacitySkipOutageTestServer(t *testing.T, handler http.HandlerFunc) (*Server, *net.TCPListener, store.Config) {
	t.Helper()
	s := outageTestServer(t, handler, 1, store.SnapshotRoute{
		Name: "ready", Type: "pinned", GroupName: "hoopa-route::ready", Candidates: []string{"ready::node-0"},
	})
	s.current.Routes["ready"] = s.current.Routes["main"]
	missing := attachOutageTestListener(t, s)
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	lock, err := s.paths.LockConfig(true)
	us1Must(t, err)
	defer lock.Close()
	routes := route.File{SchemaVersion: store.SchemaVersion}
	for name, active := range s.current.Routes {
		subscription := name
		if name == "main" {
			subscription = "fixture"
		}
		routes.Routes = append(routes.Routes, route.Route{
			Name: name, Type: route.Pinned, ListenHost: active.ListenHost, ListenPort: active.ListenPort,
			Subscriptions: []string{subscription},
		})
	}
	us1WriteYAML(t, lock.Root(), store.RoutesFile, routes)
	us1Must(t, lock.Close())
	installOutageTestPublication(t, s, []store.ProvenanceRoute{
		{Name: "main", Type: "pinned", EligibleCandidates: []string{"fixture::node-0"}},
		{Name: "ready", Type: "pinned", EligibleCandidates: []string{"ready::node-0"}},
	}, []store.ProvenanceSubscription{
		{Name: "fixture", RegistrationID: strings.Repeat("1", 32), AllNodes: []string{"fixture::node-0"}},
		{Name: "ready", RegistrationID: strings.Repeat("2", 32), AllNodes: []string{"ready::node-0"}},
	})
	return s, missing, cfg
}

func TestV2UnitHealthOutageDaemonCapacitySkipPreservesIneligibleSubscriptionOffline(t *testing.T) {
	var candidateHits atomic.Int32
	s, missing, cfg := capacitySkipOutageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		candidateHits.Add(1)
		outageCandidateFailed(w, r)
	})
	us1Must(t, missing.Close())
	assertAvailability := func(report meter.HealthResponse, readyReason string) {
		t.Helper()
		if len(report.Routes) != 2 || len(report.Subscriptions) != 2 {
			t.Fatalf("%s health has routes %+v and subscriptions %+v, want two of each", report.Source, report.Routes, report.Subscriptions)
		}
		check := func(scope, name string, got health.NodeAvailabilitySignal, missingName, missingReason string) {
			t.Helper()
			wantState, wantReason := "unknown", readyReason
			if name == missingName {
				wantState, wantReason = "ineligible", missingReason
			}
			if (name != missingName && name != "ready") || got.State != wantState || got.Reason != wantReason || got.LastProbeAt != nil {
				t.Errorf("%s %s %s availability = %+v, want %s/%s with no probe", report.Source, scope, name, got, wantState, wantReason)
			}
		}
		for _, r := range report.Routes {
			check("route", r.Name, r.NodeAvailability, "main", "listener_missing")
		}
		for _, subscription := range report.Subscriptions {
			check("subscription", subscription.Name, subscription.NodeAvailability, "fixture", "no_tested_candidates")
		}
	}
	assertAvailability(readOutageTestHealth(t, s), "no_probe_evidence")

	s.probeBudgetMu.Lock()
	s.interactiveWaiters++
	s.probeBudgetMu.Unlock()
	ctx := t.Context()
	round, err := s.runManualOutageCheck(ctx, cfg)
	s.probeBudgetMu.Lock()
	s.interactiveWaiters--
	s.probeBudgetMu.Unlock()
	us1Must(t, err)
	assertOutageTuple(t, round, "manual", "skipped_capacity", "ok", "skipped_capacity")
	if hits := candidateHits.Load(); hits != 0 {
		t.Fatalf("capacity skip dispatched %d candidate probes", hits)
	}
	// Publish before GET /v1/health can reconcile the just-committed evidence.
	if s.publishSnapshotBestEffort(ctx) {
		t.Fatal("immediate snapshot publication failed")
	}
	offline, state, err := meter.OpenOfflineSnapshot(ctx, s.paths)
	us1Must(t, err)
	if state != meter.OfflineStateReady {
		t.Fatalf("offline snapshot state = %v, want ready", state)
	}
	defer offline.Close()
	report, err := meter.QueryHealth(ctx, offline.DB(), meter.HealthQueryOptions{})
	us1Must(t, err)
	if report.LastOutageRound == nil || report.LastOutageRound.RoundID != round.RoundID {
		t.Fatalf("offline snapshot round = %+v, want round %d", report.LastOutageRound, round.RoundID)
	}
	assertAvailability(report, "skipped_capacity")
	assertAvailability(readOutageTestHealth(t, s), "skipped_capacity")
}

func TestV2UnitHealthOutageDaemonCapacitySkipPersistsNewIneligibilityOffline(t *testing.T) {
	var candidateHits atomic.Int32
	s, missing, cfg := capacitySkipOutageTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		candidateHits.Add(1)
		fmt.Fprint(w, `{"delay":1}`)
	})
	ctx := t.Context()
	assertManualOutageRound(t, s, outageRequest(s, ctx, `{"outage":true}`), "completed", "ok", "completed")
	hitsBeforeSkip := candidateHits.Load()
	scopes := []struct {
		kind, name, key, state, reason string
		lastProbe                      string
	}{
		{kind: "route", name: "main", key: "main", state: "ineligible", reason: "listener_missing"},
		{kind: "subscription", name: "fixture", key: strings.Repeat("1", 32), state: "ineligible", reason: "no_tested_candidates"},
		{kind: "route", name: "ready", key: "ready", state: "unknown", reason: "skipped_capacity"},
		{kind: "subscription", name: "ready", key: strings.Repeat("2", 32), state: "unknown", reason: "skipped_capacity"},
	}
	db := s.telemetry.WriterDB()
	readState := func(kind, name string) (string, string, sql.NullString) {
		t.Helper()
		var state, reason string
		var lastProbe sql.NullString
		us1Must(t, db.QueryRowContext(ctx, `
			SELECT availability_state, reason, last_probe_at FROM outage_state WHERE scope_kind = ? AND scope_name = ?
		`, kind, name).Scan(&state, &reason, &lastProbe))
		return state, reason, lastProbe
	}
	for i := range scopes {
		scope := &scopes[i]
		state, _, lastProbe := readState(scope.kind, scope.key)
		if state != "healthy" || !lastProbe.Valid {
			t.Fatalf("initial %s %s has state %q and last probe %v, want healthy with probe time",
				scope.kind, scope.name, state, lastProbe)
		}
		scope.lastProbe = lastProbe.String
	}

	us1Must(t, missing.Close())
	s.probeBudgetMu.Lock()
	s.interactiveWaiters++
	s.probeBudgetMu.Unlock()
	round, err := s.runManualOutageCheck(ctx, cfg)
	s.probeBudgetMu.Lock()
	s.interactiveWaiters--
	s.probeBudgetMu.Unlock()
	us1Must(t, err)
	assertOutageTuple(t, round, "manual", "skipped_capacity", "ok", "skipped_capacity")
	if hits := candidateHits.Load() - hitsBeforeSkip; hits != 0 {
		t.Fatalf("capacity skip dispatched %d candidate probes", hits)
	}

	// Inspect the completed transaction and publish its snapshot before any
	// live health query can reconcile the listener loss.
	for _, scope := range scopes {
		state, reason, lastProbe := readState(scope.kind, scope.key)
		if state != scope.state || reason != scope.reason || !lastProbe.Valid || lastProbe.String != scope.lastProbe {
			t.Errorf("SQLite %s %s = %s/%s, last probe %v; want %s/%s at %s",
				scope.kind, scope.name, state, reason, lastProbe, scope.state, scope.reason, scope.lastProbe)
		}
	}
	if s.publishSnapshotBestEffort(ctx) {
		t.Fatal("immediate snapshot publication failed")
	}
	offline, state, err := meter.OpenOfflineSnapshot(ctx, s.paths)
	us1Must(t, err)
	if state != meter.OfflineStateReady {
		t.Fatalf("offline snapshot state = %v, want ready", state)
	}
	defer offline.Close()
	report, err := meter.QueryHealth(ctx, offline.DB(), meter.HealthQueryOptions{})
	us1Must(t, err)
	if report.LastOutageRound == nil || report.LastOutageRound.RoundID != round.RoundID {
		t.Fatalf("offline snapshot round = %+v, want round %d", report.LastOutageRound, round.RoundID)
	}
	routes, subscriptions := map[string]health.NodeAvailabilitySignal{}, map[string]health.NodeAvailabilitySignal{}
	for _, r := range report.Routes {
		routes[r.Name] = r.NodeAvailability
	}
	for _, sub := range report.Subscriptions {
		subscriptions[sub.Name] = sub.NodeAvailability
	}
	for _, scope := range scopes {
		got := routes[scope.name]
		if scope.kind == "subscription" {
			got = subscriptions[scope.name]
		}
		lastProbe, err := meter.ParseTimestamp(scope.lastProbe)
		us1Must(t, err)
		if got.State != scope.state || got.Reason != scope.reason || got.LastProbeAt == nil || !got.LastProbeAt.Equal(lastProbe) {
			t.Errorf("offline %s %s = %+v, want %s/%s with last probe at %s",
				scope.kind, scope.name, got, scope.state, scope.reason, lastProbe)
		}
	}
}

func TestV2UnitHealthOutageDaemonCapacitySkipPreservesListenerLossOffline(t *testing.T) {
	for _, liveRead := range []bool{true, false} {
		t.Run(fmt.Sprintf("live_read=%t", liveRead), func(t *testing.T) {
			s, listener, cfg := capacitySkipOutageTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"delay":1}`)
			})
			ctx := t.Context()
			assertManualOutageRound(t, s, outageRequest(s, ctx, `{"outage":true}`), "completed", "ok", "completed")
			runtime, err := core.ReadRuntime(s.state)
			us1Must(t, err)
			wave, err := s.ReserveBackgroundProbeWave(ctx, runtime.CoreIdentity, s.coreMutationEpoch.Load(), maxBackgroundProbeCeiling)
			us1Must(t, err)
			defer wave.Finish()

			entered, resume, hook := outageTestPause()
			s.opts.BeforeOutageCommit = hook
			type result struct {
				round meter.OutageRoundRecord
				err   error
			}
			done := make(chan result, 1)
			checkCtx, cancel := context.WithCancel(ctx)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				round, err := s.runManualOutageCheck(checkCtx, cfg)
				done <- result{round, err}
			}()
			defer func() {
				cancel()
				resume()
				outageWait(t, exited)
			}()
			outageWait(t, entered)
			us1Must(t, listener.Close())

			assertMissing := func(report meter.HealthResponse) {
				t.Helper()
				for _, route := range report.Routes {
					if route.Name == "main" {
						if got := route.NodeAvailability; got.State != "ineligible" || got.Reason != "listener_missing" {
							t.Fatalf("main availability = %+v, want ineligible/listener_missing", got)
						}
						return
					}
				}
				t.Fatal("health report is missing route main")
			}
			const inventoryQuery = `SELECT updated_at FROM route_inventory_snapshot
				WHERE route_name = 'main' AND status = 'unavailable' AND reason = 'listener_missing'`
			var liveUpdatedAt string
			if liveRead {
				assertMissing(readOutageTestHealth(t, s))
				us1Must(t, s.telemetry.WriterDB().QueryRowContext(ctx, inventoryQuery).Scan(&liveUpdatedAt))
			}
			resume()
			skipped := outageWait(t, done)
			us1Must(t, skipped.err)
			assertOutageTuple(t, skipped.round, "manual", "skipped_capacity", "ok", "skipped_capacity")
			report, offline := publishOutageTestSnapshot(t, s, skipped.round)
			assertMissing(report)
			var offlineUpdatedAt, availability, reason string
			us1Must(t, offline.QueryRowContext(ctx, inventoryQuery).Scan(&offlineUpdatedAt))
			us1Must(t, offline.QueryRowContext(ctx, `
				SELECT availability_state, reason FROM outage_state WHERE scope_kind = 'route' AND scope_name = 'main'
			`).Scan(&availability, &reason))
			if availability != "ineligible" || reason != "listener_missing" {
				t.Errorf("offline outage state = %s/%s, want ineligible/listener_missing", availability, reason)
			}
			if liveRead && offlineUpdatedAt <= liveUpdatedAt {
				t.Errorf("skip recheck timestamp %s did not advance past live inventory at %s", offlineUpdatedAt, liveUpdatedAt)
			}
		})
	}
}

func TestV2UnitHealthOutageDaemonCapacitySkipRecheckSupersedesLiveRestoration(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 1)
	listener := attachOutageTestListener(t, s)
	address := listener.Addr().(*net.TCPAddr)
	declareOutageTestRoutes(t, s, "fixture")
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	installOutageTestSubscription(t, s)
	db := s.telemetry.WriterDB()
	us1Must(t, listener.Close())
	readOutageTestHealth(t, s)
	assertOutageTestMainInventory(t, db, "unavailable", "listener_missing")
	assertOutageTestAvailability(t, db, "route", "main", "ineligible", "listener_missing")

	restored, err := net.ListenTCP("tcp4", address)
	us1Must(t, err)
	defer restored.Close()
	s.probeBudgetMu.Lock()
	s.interactiveWaiters++
	s.probeBudgetMu.Unlock()
	defer func() {
		s.probeBudgetMu.Lock()
		s.interactiveWaiters--
		s.probeBudgetMu.Unlock()
	}()
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	type result struct {
		round meter.OutageRoundRecord
		err   error
	}
	done := make(chan result, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		round, err := s.runManualOutageCheck(t.Context(), cfg)
		done <- result{round, err}
	}()
	t.Cleanup(func() { outageWait(t, exited) })
	outageWait(t, paused)
	readOutageTestHealth(t, s)
	liveAt := assertOutageTestMainInventory(t, db, "available", "")
	us1Must(t, restored.Close())
	resume()
	skipped := outageWait(t, done)
	us1Must(t, skipped.err)
	assertOutageTuple(t, skipped.round, "manual", "skipped_capacity", "ok", "skipped_capacity")
	recheckAt := assertOutageTestMainInventory(t, db, "unavailable", "listener_missing")
	if recheckAt <= liveAt {
		t.Fatalf("listener recheck at %s did not supersede live restoration at %s", recheckAt, liveAt)
	}
	assertOutageTestAvailability(t, db, "route", "main", "ineligible", "listener_missing")

	report, offline := publishOutageTestSnapshot(t, s, skipped.round)
	assertOutageTestMainInventory(t, offline, "unavailable", "listener_missing")
	assertOutageTestAvailability(t, offline, "route", "main", "ineligible", "listener_missing")
	if len(report.Routes) != 1 || report.Routes[0].Name != "main" ||
		report.Routes[0].NodeAvailability.State != "ineligible" || report.Routes[0].NodeAvailability.Reason != "listener_missing" {
		t.Fatalf("offline routes = %+v, want main ineligible/listener_missing", report.Routes)
	}
}

func TestV2UnitHealthOutageDaemonPausedInventoryReadPreservesNewerListenerLoss(t *testing.T) {
	for _, phase := range []string{"outage_reconciliation", "route_snapshot"} {
		t.Run(phase, func(t *testing.T) {
			s, listener, cfg := capacitySkipOutageTestServer(t, outageCandidateFailed)
			db := s.telemetry.WriterDB()
			readOutageTestHealth(t, s)
			assertOutageTestMainInventory(t, db, "available", "")
			paused, resume, hook := outageTestPause()
			defer resume()
			read := s.syncRouteInventoryBarrier
			if phase == "outage_reconciliation" {
				s.opts.afterOutageInventoryRead = hook
				read = func(ctx context.Context) error {
					_, err := s.readLiveHealth(ctx, meter.HealthQueryOptions{})
					return err
				}
			} else {
				s.opts.afterRouteInventoryRead = hook
			}
			ctx, cancel := context.WithTimeout(t.Context(), telemetryBarrierTimeout)
			done := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				done <- read(ctx)
			}()
			defer func() {
				cancel()
				outageWait(t, exited)
			}()
			outageWait(t, paused)
			us1Must(t, listener.Close())
			s.probeBudgetMu.Lock()
			s.interactiveWaiters++
			s.probeBudgetMu.Unlock()
			skipped, err := s.runManualOutageCheck(t.Context(), cfg)
			s.probeBudgetMu.Lock()
			s.interactiveWaiters--
			s.probeBudgetMu.Unlock()
			us1Must(t, err)
			assertOutageTuple(t, skipped, "manual", "skipped_capacity", "ok", "skipped_capacity")
			missingAt := assertOutageTestMainInventory(t, db, "unavailable", "listener_missing")

			resume()
			us1Must(t, outageWait(t, done))
			if got := assertOutageTestMainInventory(t, db, "unavailable", "listener_missing"); got != missingAt {
				t.Errorf("listener loss timestamp changed from %s to %s", missingAt, got)
			}
			assertOutageTestAvailability(t, db, "route", "main", "ineligible", "listener_missing")
			assertOutageTestAvailability(t, db, "subscription", strings.Repeat("1", 32), "ineligible", "no_tested_candidates")
		})
	}
}

func assertOutageTestMainInventory(t *testing.T, db *sql.DB, wantStatus, wantReason string) string {
	t.Helper()
	var status, reason, updatedAt string
	us1Must(t, db.QueryRowContext(t.Context(), `
		SELECT status, reason, updated_at FROM route_inventory_snapshot WHERE route_name = 'main'
	`).Scan(&status, &reason, &updatedAt))
	if status != wantStatus || reason != wantReason {
		t.Fatalf("main inventory = %s/%s, want %s/%s", status, reason, wantStatus, wantReason)
	}
	return updatedAt
}

func assertOutageTestAvailability(t *testing.T, db *sql.DB, kind, name, wantState, wantReason string) {
	t.Helper()
	var state, reason string
	us1Must(t, db.QueryRowContext(t.Context(), `
		SELECT availability_state, reason FROM outage_state WHERE scope_kind = ? AND scope_name = ?
	`, kind, name).Scan(&state, &reason))
	if state != wantState || reason != wantReason {
		t.Fatalf("%s %s availability = %s/%s, want %s/%s", kind, name, state, reason, wantState, wantReason)
	}
}

func publishOutageTestSnapshot(t *testing.T, s *Server, round meter.OutageRoundRecord) (meter.HealthResponse, *sql.DB) {
	t.Helper()
	ctx := t.Context()
	if s.publishSnapshotBestEffort(ctx) {
		t.Fatal("immediate snapshot publication failed")
	}
	offline, state, err := meter.OpenOfflineSnapshot(ctx, s.paths)
	us1Must(t, err)
	if state != meter.OfflineStateReady {
		t.Fatalf("offline snapshot state = %v, want ready", state)
	}
	t.Cleanup(func() { us1Must(t, offline.Close()) })
	report, err := meter.QueryHealth(ctx, offline.DB(), meter.HealthQueryOptions{})
	us1Must(t, err)
	if report.LastOutageRound == nil || report.LastOutageRound.RoundID != round.RoundID {
		t.Fatalf("offline snapshot round = %+v, want round %d", report.LastOutageRound, round.RoundID)
	}
	return report, offline.DB()
}

func TestV2UnitHealthOutageDaemonScheduledRoundRestoresOfflineRoute(t *testing.T) {
	s := outageTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"delay":1}`)
	}, 1)
	listener := attachOutageTestListener(t, s)
	address := listener.Addr().(*net.TCPAddr)
	declareOutageTestRoutes(t, s, "fixture")
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	installOutageTestSubscription(t, s)
	ctx := t.Context()
	before, err := s.runOutageRound(ctx, "scheduled", cfg)
	us1Must(t, err)
	assertOutageTuple(t, before, "scheduled", "completed", "ok", "completed")

	us1Must(t, listener.Close())
	routes := readOutageTestHealth(t, s).Routes
	if len(routes) != 1 || routes[0].Name != "main" {
		t.Fatalf("unexpected live routes: %+v", routes)
	}
	missing := routes[0].NodeAvailability
	if missing.State != "ineligible" || missing.Reason != "listener_missing" || missing.LastProbeAt == nil {
		t.Fatalf("missing route availability = %+v, want listener_missing with prior probe time", missing)
	}
	if n := outageCount(t, s, `SELECT COUNT(*) FROM route_inventory_snapshot WHERE route_name = 'main' AND reason = 'listener_missing'`); n != 1 {
		t.Fatal("live health did not persist the missing listener in route inventory")
	}

	restored, err := net.ListenTCP("tcp4", address)
	us1Must(t, err)
	defer restored.Close()
	round, err := s.runOutageRound(ctx, "scheduled", cfg)
	us1Must(t, err)
	assertOutageTuple(t, round, "scheduled", "completed", "ok", "completed")
	// Read the scheduled commit's image before live health can refresh the inventory.
	report, _ := publishOutageTestSnapshot(t, s, round)
	if len(report.Routes) != 1 || report.Routes[0].Name != "main" {
		t.Fatalf("unexpected offline routes: %+v", report.Routes)
	}
	got := report.Routes[0].NodeAvailability
	probe, err := meter.ParseTimestamp(*round.CompletedAt)
	us1Must(t, err)
	if got.State != "healthy" || got.LastProbeAt == nil || !got.LastProbeAt.After(*missing.LastProbeAt) || !got.LastProbeAt.Equal(probe) {
		t.Fatalf("offline route availability = %+v, want healthy with new probe time %s", got, probe)
	}
}

func TestV2UnitHealthOutageDaemonCapacitySkipRestoresOpenSubscriptionOffline(t *testing.T) {
	var probes atomic.Int32
	s := outageTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		outageCandidateFailed(w, r)
	}, 1)
	listener := attachOutageTestListener(t, s)
	address := listener.Addr().(*net.TCPAddr)
	declareOutageTestRoutes(t, s, "fixture")
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	registration := installOutageTestSubscription(t, s)
	enableOutageTestNotifications(t, s, "subscription_outage")
	ctx := t.Context()
	seedOutageFailure(t, s)
	assertManualOutageRound(t, s, outageRequest(s, ctx, `{"outage":true}`), "completed", "ok", "completed")

	readOpen := func(db *sql.DB, wantState, wantReason string) (string, time.Time) {
		t.Helper()
		var occurrence, state, reason, stamp string
		us1Must(t, db.QueryRowContext(ctx, `
			SELECT i.occurrence_id, o.availability_state, o.reason, o.last_probe_at
			FROM incidents AS i JOIN outage_state AS o USING (scope_kind, scope_name)
			WHERE i.event_type = 'subscription_outage' AND i.scope_name = ? AND i.state = 'open'
		`, registration).Scan(&occurrence, &state, &reason, &stamp))
		if state != wantState || reason != wantReason {
			t.Errorf("persisted subscription availability = %s/%s, want %s/%s", state, reason, wantState, wantReason)
		}
		probe, err := meter.ParseTimestamp(stamp)
		us1Must(t, err)
		var openings, openingDeliveries, recoveries, recoveryDeliveries int
		us1Must(t, db.QueryRowContext(ctx, `
			SELECT COUNT(DISTINCT e.event_id) FILTER (WHERE e.transition = 'opened'),
			       COUNT(d.delivery_id) FILTER (WHERE e.transition = 'opened'),
			       COUNT(DISTINCT e.event_id) FILTER (WHERE e.transition = 'recovered'),
			       COUNT(d.delivery_id) FILTER (WHERE e.transition = 'recovered')
			FROM events AS e LEFT JOIN channel_deliveries AS d USING (event_id)
			WHERE e.event_type = 'subscription_outage' AND e.scope_name = ?
		`, registration).Scan(&openings, &openingDeliveries, &recoveries, &recoveryDeliveries))
		if openings != 1 || openingDeliveries != 1 || recoveries != 0 || recoveryDeliveries != 0 {
			t.Errorf("subscription opening events/deliveries = %d/%d, recovery events/deliveries = %d/%d, want 1/1 and 0/0",
				openings, openingDeliveries, recoveries, recoveryDeliveries)
		}
		return occurrence, probe
	}
	db := s.telemetry.WriterDB()
	original, lastProbe := readOpen(db, "outage", "all_candidates_failed")
	assertOpen := func(db *sql.DB, state, reason string) {
		t.Helper()
		if occurrence, probe := readOpen(db, state, reason); occurrence != original || !probe.Equal(lastProbe) {
			t.Errorf("open occurrence %q last probed at %s, want same occurrence %q last probed at %s",
				occurrence, probe, original, lastProbe)
		}
	}
	assertAvailability := func(report meter.HealthResponse, state, reason string) {
		t.Helper()
		if len(report.Subscriptions) != 1 || report.Subscriptions[0].RegistrationID != registration {
			t.Fatalf("unexpected %s subscriptions: %+v", report.Source, report.Subscriptions)
		}
		got := report.Subscriptions[0].NodeAvailability
		if got.State != state || got.Reason != reason || got.LastProbeAt == nil || !got.LastProbeAt.Equal(lastProbe) {
			t.Errorf("%s availability = %+v, want %s/%s at %s", report.Source, got, state, reason, lastProbe)
		}
	}

	us1Must(t, listener.Close())
	assertAvailability(readOutageTestHealth(t, s), "ineligible", "no_tested_candidates")
	assertOpen(db, "ineligible", "no_tested_candidates")
	restored, err := net.ListenTCP("tcp4", address)
	us1Must(t, err)
	defer restored.Close()
	runtime, err := core.ReadRuntime(s.state)
	us1Must(t, err)
	wave, err := s.ReserveBackgroundProbeWave(ctx, runtime.CoreIdentity, s.coreMutationEpoch.Load(), maxBackgroundProbeCeiling)
	us1Must(t, err)
	defer wave.Finish()
	before := probes.Load()
	round, err := s.runOutageRound(ctx, "scheduled", cfg)
	us1Must(t, err)
	assertOutageTuple(t, round, "scheduled", "skipped_capacity", "ok", "skipped_capacity")
	if delta := probes.Load() - before; delta != 0 {
		t.Errorf("capacity skip dispatched %d candidate probes", delta)
	}
	assertOpen(db, "outage", "all_candidates_failed")
	report, offline := publishOutageTestSnapshot(t, s, round)
	assertAvailability(report, "outage", "all_candidates_failed")
	assertOpen(offline, "outage", "all_candidates_failed")
	assertAvailability(readOutageTestHealth(t, s), "outage", "all_candidates_failed")
	assertOpen(db, "outage", "all_candidates_failed")
}

func TestV2UnitHealthOutageDaemonRestoresOpenPartialCoverageOffline(t *testing.T) {
	s := outageTestServer(t, outageCandidateFailed, 2)
	other := attachOutageTestListener(t, s)
	s.current.Routes["other"] = s.current.Routes["main"]
	main := attachOutageTestListener(t, s)
	address := main.Addr().(*net.TCPAddr)
	declareOutageTestRoutes(t, s, "fixture")
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	registration := strings.Repeat("1", 32)
	installOutageTestPublication(t, s, []store.ProvenanceRoute{
		{Name: "main", Type: "pinned", EligibleCandidates: []string{"fixture::node-0"}},
		{Name: "other", Type: "pinned", EligibleCandidates: []string{"fixture::node-1"}},
	}, []store.ProvenanceSubscription{
		{Name: "fixture", RegistrationID: registration, AllNodes: []string{"fixture::node-0", "fixture::node-1"}},
	})
	enableOutageTestNotifications(t, s, "subscription_outage")
	ctx, db := t.Context(), s.telemetry.WriterDB()
	seedOutageFailure(t, s)
	assertManualOutageRound(t, s, outageRequest(s, ctx, `{"outage":true}`), "completed", "ok", "completed")

	readOpen := func(t *testing.T, db *sql.DB, wantState, wantReason string) (string, time.Time) {
		t.Helper()
		var occurrence, state, reason, stamp string
		us1Must(t, db.QueryRowContext(ctx, `
			SELECT i.occurrence_id, o.availability_state, o.reason, o.last_probe_at
			FROM incidents AS i JOIN outage_state AS o USING (scope_kind, scope_name)
			WHERE i.event_type = 'subscription_outage' AND i.scope_name = ? AND i.state = 'open'
		`, registration).Scan(&occurrence, &state, &reason, &stamp))
		if state != wantState || reason != wantReason {
			t.Fatalf("subscription availability = %s/%s, want %s/%s", state, reason, wantState, wantReason)
		}
		var opened, recovered int
		us1Must(t, db.QueryRowContext(ctx, `
			SELECT COUNT(*) FILTER (WHERE e.transition = 'opened'),
			       COUNT(*) FILTER (WHERE e.transition = 'recovered')
			FROM events AS e JOIN channel_deliveries AS d USING (event_id)
			WHERE e.event_type = 'subscription_outage' AND e.scope_name = ?
		`, registration).Scan(&opened, &recovered))
		if opened != 1 || recovered != 0 {
			t.Fatalf("subscription deliveries = %d opened, %d recovered, want 1 opened and 0 recovered", opened, recovered)
		}
		probeAt, err := meter.ParseTimestamp(stamp)
		us1Must(t, err)
		return occurrence, probeAt
	}
	original, _ := readOpen(t, db, "outage", "all_candidates_failed")
	us1Must(t, other.Close())
	partialRound, err := s.runManualOutageCheck(ctx, cfg)
	us1Must(t, err)
	assertOutageTuple(t, partialRound, "manual", "completed", "ok", "completed")
	occurrence, lastProbe := readOpen(t, db, "indeterminate", "partial_coverage")
	// The wire timestamp may omit trailing zeros present in SQLite.
	completedAt, err := meter.ParseTimestamp(*partialRound.CompletedAt)
	us1Must(t, err)
	if occurrence != original || !lastProbe.Equal(completedAt) {
		t.Fatalf("partial probe occurrence %q at %s, want %q at %s", occurrence, lastProbe, original, completedAt)
	}
	us1Must(t, main.Close())

	for _, restoration := range []string{"capacity_skip", "live_health"} {
		t.Run(restoration, func(t *testing.T) {
			assertAvailability := func(report meter.HealthResponse, state, reason string) {
				t.Helper()
				if len(report.Subscriptions) != 1 || report.Subscriptions[0].RegistrationID != registration {
					t.Fatalf("unexpected subscriptions: %+v", report.Subscriptions)
				}
				got := report.Subscriptions[0].NodeAvailability
				if got.State != state || got.Reason != reason || got.LastProbeAt == nil || !got.LastProbeAt.Equal(lastProbe) {
					t.Fatalf("subscription availability = %+v, want %s/%s at %s", got, state, reason, lastProbe)
				}
			}
			assertOpen := func(db *sql.DB, state, reason string) {
				t.Helper()
				if id, probedAt := readOpen(t, db, state, reason); id != original || !probedAt.Equal(lastProbe) {
					t.Fatalf("open occurrence %q last probed at %s, want %q at %s", id, probedAt, original, lastProbe)
				}
			}
			assertAvailability(readOutageTestHealth(t, s), "ineligible", "no_tested_candidates")
			assertOpen(db, "ineligible", "no_tested_candidates")
			restored, err := net.ListenTCP("tcp4", address)
			us1Must(t, err)
			defer restored.Close()

			round := partialRound
			if restoration == "capacity_skip" {
				runtime, err := core.ReadRuntime(s.state)
				us1Must(t, err)
				wave, err := s.ReserveBackgroundProbeWave(ctx, runtime.CoreIdentity, s.coreMutationEpoch.Load(), maxBackgroundProbeCeiling)
				us1Must(t, err)
				defer wave.Finish()
				round, err = s.runOutageRound(ctx, "scheduled", cfg)
				us1Must(t, err)
				assertOutageTuple(t, round, "scheduled", "skipped_capacity", "ok", "skipped_capacity")
			} else {
				assertAvailability(readOutageTestHealth(t, s), "indeterminate", "partial_coverage")
			}
			assertOpen(db, "indeterminate", "partial_coverage")
			report, offline := publishOutageTestSnapshot(t, s, round)
			assertAvailability(report, "indeterminate", "partial_coverage")
			assertOpen(offline, "indeterminate", "partial_coverage")
			assertAvailability(readOutageTestHealth(t, s), "indeterminate", "partial_coverage")
			assertOpen(db, "indeterminate", "partial_coverage")
			partialRound = round
		})
	}
}

func TestV2UnitHealthOutageDaemonManualWaitCancellation(t *testing.T) {
	s := outageTestServer(t, nil, 0)
	var directHits atomic.Int32
	outageTestConfig(t, s, outageTestTargets(t, func(w http.ResponseWriter, _ *http.Request) {
		directHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}), true)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	first := startOutageRequest(t, s)
	outageWait(t, paused)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	canceled := outageRequest(s, ctx, `{"outage":true}`)
	if canceled.Code != http.StatusGatewayTimeout || directHits.Load() != 2 {
		t.Fatalf("waiting request HTTP %d, direct requests=%d: %s", canceled.Code, directHits.Load(), canceled.Body)
	}
	next := startOutageRequest(t, s)
	resume()
	a := assertManualOutageRound(t, s, outageWait(t, first), "completed", "local_network_loss", "local_network_loss")
	b := assertManualOutageRound(t, s, outageWait(t, next), "completed", "local_network_loss", "local_network_loss")
	if b.RoundID != a.RoundID+1 || directHits.Load() != 4 {
		t.Fatalf("first round %d, next round %d, direct requests=%d", a.RoundID, b.RoundID, directHits.Load())
	}
}

type outageAdmissionContext struct {
	context.Context
	waiting func()
}

func (c outageAdmissionContext) Value(any) any { return nil }

func (c outageAdmissionContext) AfterFunc(f func()) func() bool {
	c.waiting()
	return context.AfterFunc(c.Context, f)
}

func TestV2UnitHealthOutageDaemonQueuedManualCheckDropsRevokedTargets(t *testing.T) {
	s := outageTestServer(t, nil, 0)
	var dials atomic.Int32
	s.opts.OutageDirectDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	cfg := outageTestConfig(t, s, outageTestTargets(t, outageDirectOK), true)
	paused, resume, hook := outageTestPause()
	defer resume()
	s.opts.BeforeOutageCommit = hook
	first := startOutageRequest(t, s)
	outageWait(t, paused)
	dialsBefore := dials.Load()
	if dialsBefore != 2 {
		t.Fatalf("first round dials = %d, want 2", dialsBefore)
	}

	waiting := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	type result struct {
		round meter.OutageRoundRecord
		err   error
	}
	done := make(chan result, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		ctx := outageAdmissionContext{ctx, sync.OnceFunc(func() { close(waiting) })}
		round, err := s.runManualOutageCheck(ctx, cfg)
		done <- result{round, err}
	}()
	t.Cleanup(func() {
		cancel()
		outageWait(t, exited)
	})
	outageWait(t, waiting)

	allowLoopback := false
	reloaded := cfg
	outage := *cfg.Health.Outage
	outage.AllowLoopbackTargets = &allowLoopback
	outage.Targets = []string{"https://production-a.example.test", "https://production-b.example.test"}
	reloaded.Health = &store.HealthConfig{Outage: &outage}
	writeOutageTestConfig(t, s, reloaded, true)
	_, err := s.loadOutageConfig(t.Context())
	us1Must(t, err)

	resume()
	assertManualOutageRound(t, s, outageWait(t, first), "epoch_changed", "ok", "epoch_changed")
	got := outageWait(t, done)
	us1Must(t, got.err)
	row, err := meter.ReadOutageRoundByID(t.Context(), s.telemetry.WriterDB(), got.round.RoundID)
	us1Must(t, err)
	assertOutageTuple(t, row, "manual", "epoch_changed", "not_run", "epoch_changed")
	if extra := dials.Load() - dialsBefore; extra != 0 {
		t.Fatalf("queued round attempted %d additional direct connections, want 0", extra)
	}
	assertNoOutageOpening(t, s)
}
