package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

func TestRuntimeHistoryBoundedAndDistinct(t *testing.T) {
	current := store.RuntimeState{}
	for i := 1; i <= 16; i++ {
		current = healthyState(current, store.RuntimeSnapshot{SnapshotID: fmt.Sprintf("%016x", i)}, fmt.Sprintf("%064x", i))
	}
	if len(current.History) != store.MaxHistory || current.History[0].SnapshotID != "000000000000000f" || current.History[9].SnapshotID != "0000000000000006" {
		t.Fatalf("unexpected history %+v", current.History)
	}
	for _, id := range []string{"0000000000000010", "0000000000000007", "../history", ""} {
		_, err := historyTarget(current, id)
		if id == "0000000000000007" {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("accepted target outside history %q", id)
		}
	}
	target := current.History[3]
	next := healthyState(current, store.RuntimeSnapshot{SnapshotID: target.SnapshotID}, target.ProvenanceID)
	if next.History[0].SnapshotID != current.ActiveSnapshotID || len(next.History) != store.MaxHistory {
		t.Fatal("restore did not preserve the previous current version")
	}
	if _, err := historyTarget(next, target.SnapshotID); err == nil {
		t.Fatal("restored version still in history")
	}
	if planStartup(next).snapshotID == "" {
		t.Fatal("expected startup candidate")
	}
	for _, health := range []string{"stopped", "isolated", "degraded"} {
		next.CoreHealth = health
		if planStartup(next).snapshotID != "" {
			t.Fatalf("auto-start from %s", health)
		}
	}
}

func TestRestoreRetainsBreakers(t *testing.T) {
	state, err := store.OpenRoot(t.TempDir()+"/state", true)
	us1Must(t, err)
	defer state.Close()
	s := &Server{state: state}
	us1Must(t, store.WriteBreakers(state, store.BreakerState{Breakers: map[string]store.ActiveBreaker{"route:a": {}, "pool:b": {}}}))
	m := store.RuntimeSnapshot{Routes: []store.SnapshotRoute{{Name: "a"}}, Pools: []store.SnapshotPool{{Name: "b"}}}
	if err := s.checkSnapshotBreakers(m); err == nil {
		t.Error("ignored active route breaker")
	}
	m.Routes[0].BreakerTripped = true
	if err := s.checkSnapshotBreakers(m); err == nil {
		t.Error("ignored active pool breaker")
	}
	m.Pools[0].BreakerTripped = true
	us1Must(t, s.checkSnapshotBreakers(m))
	us1Must(t, state.WriteFileAtomic(store.BreakersFile, []byte("invalid"), store.PrivateFileMode))
	if err := s.checkSnapshotBreakers(m); err == nil {
		t.Error("unknown breaker state failed open")
	}
}

func us2HistoryAndStartup(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.cfg.Core.Startup = "restore"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.start()
	first := f.apply(1, 0)
	firstPort := f.a.ListenPort
	f.a.ListenPort = us1Ports(t, 1)[0]
	f.routes(f.a, f.b)
	disk, err := f.input.ReadFile(store.RoutesFile)
	us1Must(t, err)
	second := f.apply(0, 1)
	if first.SnapshotID == second.SnapshotID {
		t.Fatal("expected distinct snapshots")
	}
	f.apply(0, 0)
	var listing struct {
		History []store.SnapshotHistoryEntry `json:"history"`
	}
	out := f.cliJSON(0, "rollback", "list").Data
	us1Must(t, json.Unmarshal(out, &listing))
	if len(listing.History) != 1 || listing.History[0].SnapshotID != first.SnapshotID || bytes.Contains(out, []byte("provenance")) {
		t.Fatalf("wrong history %s", out)
	}
	diff := string(f.cliJSON(0, "rollback", "diff").Data)
	if !strings.Contains(diff, "listen_port") || !strings.Contains(diff, fmt.Sprint(firstPort)) || strings.Contains(diff, us2First) {
		t.Fatalf("wrong diff %s", diff)
	}
	f.apiError(http.MethodPost, "/v1/history/restore", map[string]any{"target": "previous", "generation": 0}, 409, "generation_conflict", 1)
	f.cliJSON(3, "rollback", "--to", second.SnapshotID)
	legacy := f.cliJSON(0, "rollback")
	if !bytes.Contains(legacy.Data, []byte(`"already_lkg":true`)) {
		t.Fatalf("no reverify notice %s", legacy.Data)
	}

	claim := func(port uint16) net.Listener {
		l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		us1Must(t, err)
		t.Cleanup(func() { l.Close() })
		return l
	}
	l := claim(firstPort)
	pid := f.record().PID
	f.cliJSON(3, "rollback", "previous")
	f.listeners(pid, f.a, f.b)
	us1Must(t, l.Close())
	f.cliJSON(0, "rollback", "previous")
	old := f.a
	old.ListenPort = firstPort
	f.listeners(f.record().PID, old, f.b)
	if s := f.stateData(); s.ActiveSnapshotID != first.SnapshotID || s.LKGSnapshotID != first.SnapshotID || s.History[0].SnapshotID != second.SnapshotID {
		t.Fatalf("bad restored state %+v", s)
	}
	after, err := f.input.ReadFile(store.RoutesFile)
	us1Must(t, err)
	if !bytes.Equal(disk, after) {
		t.Fatal("history changed the desired routes")
	}
	f.stopControl()
	f.stopPID()
	f.start()
	f.listeners(f.record().PID, old, f.b)
	f.cliJSON(0, "rollback", "--to", second.SnapshotID)
	f.listeners(f.record().PID, f.a, f.b)
	f.stopControl()
	f.stopPID()
	l = claim(f.a.ListenPort)
	f.start()
	f.absent(core.RuntimeFile)
	if f.stateData().CoreHealth != "stopped" {
		t.Fatal("foreign listener unexpectedly activated")
	}
	us1Must(t, l.Close())
	f.stopControl()
	f.start()
	f.absent(core.RuntimeFile)
	f.cliJSON(0, "core", "start")
	f.cliJSON(0, "core", "stop")
	f.stopControl()
	f.start()
	f.absent(core.RuntimeFile)

	before := f.stateData()
	file := fmt.Sprintf("snapshots/%s/mihomo.yaml", first.SnapshotID)
	us1Must(t, f.state.WriteFileAtomic(file, []byte("corrupt"), store.PrivateFileMode))
	f.cliJSON(3, "rollback", "previous")
	if f.stateData().Generation != before.Generation {
		t.Fatal("corrupt target changed runtime")
	}
}

func TestHistoryRestoreCannotReviveExpiredHostGate(t *testing.T) {
	f, _, sock := newV4OfflineHostGate(t)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	ports := us1Ports(t, 2)
	work := contractRoute("work", ports[0])
	extra := contractRoute("extra", ports[1])
	for _, routes := range [][]route.Route{{work, extra}, {work}} {
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
		requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	}
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"work","route":"work","port":28571,"ttl":"1m"}`, 200, "")
	requireV4GateHTTP(t, f, "/v1/gate/open", `{"name":"other","target":"127.0.0.1:3127","proto":"tcp","port":28572,"ttl":"5m"}`, 200, "")
	before := f.server.current.ActiveSnapshotID
	f.advanceClock(2 * time.Minute)
	requireV4GateHTTP(t, f, "/v1/history/restore", `{"target":"previous"}`, 409, "gate_conflict")
	if f.server.current.ActiveSnapshotID != before {
		t.Fatal("expired gate did not block reactivation")
	}
	us1Must(t, f.server.gate.ReconcileExpiredOnBoot(t.Context()))
	requireV4GateHTTP(t, f, "/v1/history/restore", `{"target":"previous"}`, 200, "")
	serve := readFakeServeState(t, sock)
	if serve.TCP["28571"].TCPForward != "" || serve.TCP["28572"].TCPForward == "" {
		t.Fatal("history replayed an expired Gate or revoked an unrelated mapping")
	}
}

func TestHistoryRestoreFailureKeepsThePriorLKG(t *testing.T) {
	f := newContractLifecycle(t)
	f.applyInitial()
	first := f.server.current
	extra := contractRoute("extra", us1Ports(t, 1)[0])
	f.writeRoutes(f.main, extra)
	if rec := f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", true); rec.Code != 200 {
		t.Fatalf("second publication failed: %s", rec.Body)
	}
	second := f.server.current
	if len(second.History) != 1 || second.History[0].SnapshotID != first.ActiveSnapshotID {
		t.Fatal("missing previous snapshot")
	}
	// Prevent verification of the candidate after it has started. The prior
	// publication must remain the recovery target, including its provenance.
	f.failSelectorReads(2)
	rec := f.request(t.Context(), http.MethodPost, "/v1/history/restore", `{"target":"previous"}`, true)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "apply_rolled_back") {
		t.Fatalf("unexpected failed restore %d %s", rec.Code, rec.Body)
	}
	current := f.server.current
	if current.CoreHealth != "healthy" || current.ActiveSnapshotID != second.ActiveSnapshotID || current.LKGProvenanceID != second.LKGProvenanceID || len(current.History) != 1 || current.History[0].SnapshotID != first.ActiveSnapshotID {
		t.Fatalf("failed restore displaced previous LKG %+v", current)
	}
	tx, err := store.ReadApplyTransaction(f.server.state)
	us1Must(t, err)
	if tx != nil {
		t.Fatal("failed restore left a pending transaction")
	}
	// A retired subscription registration cannot be recovered from old bytes.
	us1Must(t, f.config.RemoveFile("subscriptions/primary.yaml"))
	rec = f.request(t.Context(), http.MethodPost, "/v1/history/restore", `{"target":"previous"}`, true)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "subscription_changed") || f.server.current.Generation != current.Generation {
		t.Fatalf("retired registration was not fenced: %d %s", rec.Code, rec.Body)
	}
}

func TestHistoryAndStartupSchema(t *testing.T) {
	legacy := store.DefaultConfig()
	if legacy.Core.Startup != "" {
		t.Fatal("legacy configuration must not auto-start")
	}
	for _, policy := range []string{"manual", "restore", "automatic"} {
		legacy.Core.Startup = policy
		if err := legacy.Validate(); (err != nil) != (policy == "automatic") {
			t.Fatalf("unexpected policy validation for %q: %v", policy, err)
		}
	}
	f := newContractAPI(t)
	f.start()
	for _, request := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/history?token=unsafe", ""},
		{http.MethodGet, "/v1/history?target=previous&target=other", ""},
		{http.MethodPost, "/v1/history/restore", "{}"},
		{http.MethodPost, "/v1/history/restore", `{"target":"previous","restore_disk":true}`},
	} {
		if rec := f.request(t.Context(), request.method, request.path, request.body, true); rec.Code != 400 {
			t.Fatalf("%s: %d %s", request.path, rec.Code, rec.Body)
		}
	}
	if rec := f.request(t.Context(), http.MethodGet, "/v1/history", "", false); rec.Code != 401 {
		t.Fatalf("anonymous history %d", rec.Code)
	}
}

func TestColdRestoreLaunchLimit(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupted=%t", interrupted), func(t *testing.T) {
			f := newContractLifecycle(t)
			f.cfg.Core.Startup = "restore"
			us1Must(t, store.WriteConfig(f.config, f.cfg))
			f.writeRoutes(f.main)
			f.stageCurrent(f.seedSecret())
			s := f.server
			lkg := s.current.LKGSnapshotID
			boot := func() {
				t.Helper()
				_, err := s.startup(t.Context())
				us1Must(t, err)
				s.restoreCoreOnStartup(t.Context())
			}
			launches := 0
			s.opts.beforeLaunch = func(context.Context) { launches++ }
			if interrupted {
				// Lose the state commit after the child is verified. The next
				// daemon must settle the WAL without launching another child.
				s.opts.afterWAL = func(context.Context) {
					s.opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
						if name == store.RuntimeStateFile && op == stateWrite {
							return errors.New("interrupted runtime commit")
						}
						return perform()
					}
				}
			} else {
				f.failSelectorReads(4)
			}
			boot()
			if launches != 1 || s.startupReport.Attempts != 1 || s.startupReport.Result != "failed" {
				t.Fatalf("launches=%d report=%+v", launches, s.startupReport)
			}
			s.opts.stateIO, s.opts.afterWAL, s.opts.getSelector = nil, nil, nil
			boot()
			if launches != 1 || s.current.CoreHealth != "stopped" || s.current.LKGSnapshotID != lkg {
				t.Fatalf("launches=%d health=%s LKG=%s", launches, s.current.CoreHealth, s.current.LKGSnapshotID)
			}
			tx, err := store.ReadApplyTransaction(s.state)
			us1Must(t, err)
			if tx != nil {
				t.Fatal("startup WAL was not settled")
			}
			rec := f.request(t.Context(), http.MethodPost, "/v1/core/start", "{}", true)
			if rec.Code != 200 || launches != 2 || s.current.CoreHealth != "healthy" {
				t.Fatalf("manual recovery failed: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestAutomaticRollbackHonorsNewBreaker(t *testing.T) {
	f := newContractLifecycle(t)
	f.applyInitial()
	s := f.server
	lkg := s.current.LKGSnapshotID
	f.writeRoutes(f.main, contractRoute("extra", us1Ports(t, 1)[0]))
	s.opts.afterWAL = func(context.Context) {
		us1Must(t, store.WriteBreakers(s.state, store.BreakerState{
			Breakers: map[string]store.ActiveBreaker{"route:main": {}},
		}))
	}
	f.failSelectorReads(2)
	rec := f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", true)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "breaker_restore_conflict") || s.current.CoreHealth != "stopped" || s.current.LKGSnapshotID != lkg {
		t.Fatalf("rollback bypassed breaker: %d %s health=%s", rec.Code, rec.Body, s.current.CoreHealth)
	}
}

func TestHistoryFailureDoesNotReviveRetiredSubscription(t *testing.T) {
	for _, stopped := range []bool{true, false} {
		t.Run(fmt.Sprintf("stopped=%t", stopped), func(t *testing.T) {
			f := newContractLifecycle(t)
			f.applyInitial()
			manager := sub.Manager{Fetcher: route.Fetcher{Paths: f.paths}}
			_, err := manager.Add(t.Context(), "secondary", "file", filepath.Join(f.paths.ConfigDir, "fixture-source.yaml"), store.FetchConfig{Mode: "direct"})
			us1Must(t, err)
			extra := contractRoute("extra", us1Ports(t, 1)[0])
			extra.Subscriptions = []string{"secondary"}
			extra.Filter.Nodes = []string{"secondary::HK-01", "secondary::HK-02"}
			f.writeRoutes(f.main, extra)
			if r := f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", true); r.Code != 200 {
				t.Fatal(r.Body)
			}
			if stopped {
				if r := f.request(t.Context(), http.MethodPost, "/v1/core/stop", "{}", true); r.Code != 200 {
					t.Fatal(r.Body)
				}
			}
			us1Must(t, f.config.RemoveFile("subscriptions/secondary.yaml"))
			s := f.server
			lkg := s.current.LKGSnapshotID
			launches := 0
			s.opts.beforeLaunch = func(context.Context) { launches++ }
			f.failSelectorReads(2)
			rec := f.request(t.Context(), http.MethodPost, "/v1/history/restore", `{"target":"previous"}`, true)
			if rec.Code != 500 || launches != 1 || s.current.CoreHealth != "stopped" || s.current.LKGSnapshotID != lkg {
				t.Fatalf("launches=%d health=%s response=%d %s", launches, s.current.CoreHealth, rec.Code, rec.Body)
			}
		})
	}
}

func TestHistoryRestoreRechecksBreakers(t *testing.T) {
	for _, beforeLaunch := range []bool{true, false} {
		t.Run(fmt.Sprintf("before_launch=%t", beforeLaunch), func(t *testing.T) {
			f := newContractLifecycle(t)
			f.applyInitial()
			f.writeRoutes(f.main, contractRoute("extra", us1Ports(t, 1)[0]))
			if r := f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", true); r.Code != 200 {
				t.Fatal(r.Body)
			}
			s := f.server
			lkg := s.current.LKGSnapshotID
			trip := func(context.Context) {
				us1Must(t, store.WriteBreakers(s.state, store.BreakerState{Breakers: map[string]store.ActiveBreaker{"route:main": {}}}))
			}
			launches, want := 0, 0
			if beforeLaunch {
				s.opts.afterWAL = trip
			} else {
				want = 1
			}
			s.opts.beforeLaunch = func(ctx context.Context) {
				launches++
				if !beforeLaunch {
					trip(ctx)
				}
			}
			rec := f.request(t.Context(), http.MethodPost, "/v1/history/restore", `{"target":"previous"}`, true)
			if rec.Code != 500 || launches != want || s.current.CoreHealth != "stopped" || s.current.LKGSnapshotID != lkg {
				t.Fatalf("launches=%d health=%s response=%d %s", launches, s.current.CoreHealth, rec.Code, rec.Body)
			}
		})
	}
}

func TestHistoryRestorePreservesLiteralGate(t *testing.T) {
	f, _, sock := newV4OfflineHostGate(t)
	useV4GateMockMihomo(t, f)
	us1Must(t, f.server.gate.StopScheduler(t.Context()))
	ports := us1Ports(t, 2)
	work := contractRoute("work", ports[0])
	extra := contractRoute("extra", ports[1])
	for _, routes := range [][]route.Route{{work, extra}, {work}} {
		us1WriteYAML(t, f.cfgRoot, store.RoutesFile, route.File{SchemaVersion: store.SchemaVersion, Routes: routes})
		requireV4GateHTTP(t, f, "/v1/apply", "{}", 200, "")
	}
	target := fmt.Sprintf("127.0.0.1:%d", ports[1])
	requireV4GateHTTP(t, f, "/v1/gate/open", fmt.Sprintf(`{"name":"literal","target":%q,"proto":"tcp","port":28573,"ttl":"5m"}`, target), 200, "")
	before := f.server.current.Generation
	lease := round4GateState(t, f).Leases["literal"]
	mapping := readFakeServeState(t, sock).TCP["28573"].TCPForward
	if lease.Port != 28573 || mapping == "" {
		t.Fatal("literal Gate fixture missing")
	}
	requireV4GateHTTP(t, f, "/v1/history/restore", `{"target":"previous"}`, 409, "gate_conflict")
	if round4GateState(t, f).Leases["literal"] != lease || readFakeServeState(t, sock).TCP["28573"].TCPForward != mapping || f.server.current.Generation != before {
		t.Fatal("restore displaced a literal Gate")
	}
}
