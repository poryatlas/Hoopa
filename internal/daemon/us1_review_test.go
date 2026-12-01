package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func us1StartEmptyRoute(t *testing.T) (*us1Fixture, route.Route, applyResult) {
	t.Helper()
	f := us1NewFixture(t)
	ports := us1Ports(t, 3)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	r := us1Route("managed", route.Pinned, "127.0.0.1", ports[2])
	r.EmptyPolicy = "reject"
	f.routes(r)
	f.start()
	return f, r, f.apply(1, 0)
}

func TestUS1PendingLivePIDWALRequiresAllPortsReleased(t *testing.T) {
	for _, mode := range []string{"startup", "live"} {
		t.Run(mode, func(t *testing.T) {
			f, r, first := us1StartEmptyRoute(t)
			old := f.record()
			if mode == "startup" {
				f.stopControl()
			}
			foreign, err := net.Listen("tcp4", "127.0.0.1:0")
			us1Must(t, err)
			defer foreign.Close()
			addr := foreign.Addr().(*net.TCPAddr).AddrPort()
			r.ListenPort = addr.Port()
			f.routes(r)
			secret, err := store.ReadCoreSecret(f.state)
			us1Must(t, err)
			lock, err := f.paths.LockConfig(false)
			us1Must(t, err)
			candidate, compileErr := compiler.Compile(lock, f.cache, compiler.Options{Secret: secret})
			us1Must(t, lock.Close())
			us1Must(t, compileErr)
			id, err := transactionID()
			us1Must(t, err)
			us1Must(t, store.StageSnapshot(f.state, id, candidate.Manifest, candidate.YAML))
			lkg, err := store.ReadSnapshot(f.state, first.SnapshotID)
			us1Must(t, err)
			tx := store.ApplyTransaction{
				TxID: id, Operation: "apply", ExecMode: "reload", State: "applying",
				BootID: old.BootID, PriorCoreRunning: true, PreviousLKGID: first.SnapshotID,
				CandidateSnapshotID: candidate.Manifest.SnapshotID,
				CandidateRouteNames: []string{r.Name}, AffectedRoutes: []string{r.Name},
				PriorEndpoints:     manifestEndpoints(lkg.Manifest),
				CandidateEndpoints: manifestEndpoints(candidate.Manifest),
			}
			us1Must(t, store.WriteApplyTransaction(f.state, tx))
			if mode == "startup" {
				f.start()
			}
			var group struct {
				EmptyRejected bool `json:"empty_rejected"`
			}
			us1Must(t, json.Unmarshal(f.api(http.MethodGet, "/v1/groups/managed/nodes", nil, http.StatusOK).Data, &group))
			if !group.EmptyRejected {
				t.Fatal("fixture route must have no candidates")
			}
			// A named select must reach mutation admission even for this
			// empty-rejected published route.
			reply := f.cliJSON(8, "select", r.Name, "fixture::node")
			if reply.Error == nil || reply.Error.Code != "recovery_required" {
				t.Fatalf("select bypassed blocking recovery: %+v", reply)
			}
			pending, err := store.ReadApplyTransaction(f.state)
			us1Must(t, err)
			if pending == nil || pending.TxID != id || pending.State != "isolation_unverified" ||
				pending.BlockingReason != "isolation_unverified" || pending.PendingLastRecord == nil {
				t.Fatalf("candidate-only reserved port did not retain the WAL: %+v", pending)
			}
			receipt := pending.PendingLastRecord
			state, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
			us1Must(t, err)
			if state.CoreHealth != "degraded" || state.Routes[r.Name].Status != "unavailable" ||
				receipt.Starts != 0 || receipt.Reloads != 0 || receipt.RecoveredOnStartup != (mode == "startup") {
				t.Fatalf("unexpected recovery state=%+v receipt=%+v", state, receipt)
			}
			fd, err := platform.OpenVerifiedPidfd(old.ProcessIdentity)
			if fd >= 0 {
				unix.Close(fd)
			}
			if !core.IsStaleProcess(err) {
				t.Fatalf("old core PID did not exit: %v", err)
			}
			if busy, err := platform.TCPListenConflict(addr); err != nil || !busy {
				t.Fatalf("foreign listener changed during recovery: busy=%t, err=%v", busy, err)
			}
		})
	}
}

func TestUS1LivePortMigrationRollbackRestoresLKG(t *testing.T) {
	f, r, first := us1StartEmptyRoute(t)
	old := f.record()
	previousPort := r.ListenPort
	foreign, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer foreign.Close()
	addr := foreign.Addr().(*net.TCPAddr).AddrPort()
	r.ListenPort = addr.Port()
	f.routes(r)
	reply := f.cliJSON(7, "apply")
	if reply.Error == nil || reply.Error.Code != "apply_rolled_back" {
		t.Fatalf("live migration did not restore LKG: %+v", reply)
	}
	state, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(t, err)
	receipt, err := store.ReadApplyLastRecord(f.state)
	us1Must(t, err)
	if state.CoreHealth != "healthy" || state.ActiveSnapshotID != first.SnapshotID || state.Routes[r.Name].ListenPort != previousPort ||
		receipt == nil || receipt.Starts != 1 || receipt.Reloads != 2 || f.record().PID == old.PID {
		t.Fatalf("unexpected LKG restore state=%+v receipt=%+v", state, receipt)
	}
	if busy, err := platform.TCPListenConflict(addr); err != nil || !busy {
		t.Fatalf("foreign listener changed during live rollback: busy=%t, err=%v", busy, err)
	}
}

func TestUS1HotReloadRedactsAdoptedSinkAndRetainsPriorValues(t *testing.T) {
	f := us1NewFixture(t)
	ports := us1Ports(t, 3)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.routes(us1Route("managed", route.Pinned, "127.0.0.1", ports[2]))
	upstream := us1MockProxy(t, "unused")
	addr := upstream.server.Listener.Addr().(*net.TCPAddr)
	var passwords []string
	writeConfig := func() {
		password, err := store.NewCoreSecret()
		us1Must(t, err)
		passwords = append(passwords, password)
		f.cacheProxies("", []map[string]any{{
			"name": "node", "type": "http", "server": addr.IP.String(), "port": addr.Port,
			"username": "log-proxy-user", "password": password,
		}})
	}
	writeConfig()
	f.start()
	f.apply(1, 0)
	pid := f.record().PID
	type sinkState struct {
		PID               int      `json:"pid"`
		RunID             string   `json:"sink_run_id"`
		RedactionAck      string   `json:"redaction_ack"`
		RedactedSnapshots []string `json:"redacted_snapshots"`
	}
	const markerPath = "logs/.log-sink-state.json"
	var originalSink sinkState
	us1Must(t, f.state.ReadJSON(markerPath, &originalSink))
	if originalSink.PID <= 0 {
		t.Fatal("sink identity is missing")
	}
	for _, stage := range []string{"live", "adopted"} {
		if stage == "adopted" {
			f.stopControl()
			f.start()
		}
		writeConfig()
		reload := f.apply(0, 1)
		var sink sinkState
		us1Must(t, f.state.ReadJSON(markerPath, &sink))
		if f.record().PID != pid || sink.PID != originalSink.PID || sink.RedactionAck != reload.SnapshotID ||
			len(sink.RedactedSnapshots) != len(passwords) {
			t.Fatalf("%s reload lost the core PID or sink acknowledgement: %+v", stage, sink)
		}
		request, err := f.state.ReadFile("logs/.log-sink-reload.json")
		us1Must(t, err)
		if string(request) != fmt.Sprintf(`{"snapshot_id":%q}`, reload.SnapshotID) {
			t.Fatal("redaction handshake stored data other than the snapshot ID")
		}
		// Send opaque log text through the actual Mihomo stdout pipe. None
		// of these lines uses a field name or syntax recognized by Redact.
		pipe, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/1", pid), os.O_WRONLY|unix.O_NONBLOCK, 0)
		us1Must(t, err)
		for i, password := range passwords {
			_, err := fmt.Fprintf(pipe, "fixture %s value %d %s\n", stage, i, password)
			if err != nil {
				pipe.Close()
				t.Fatal(err)
			}
		}
		us1Must(t, pipe.Close())
		until := time.Now().Add(time.Second)
		for {
			log, err := f.state.ReadFile("logs/mihomo.log")
			us1Must(t, err)
			finished, text := true, string(log)
			for i, password := range passwords {
				if strings.Contains(text, password) {
					t.Fatalf("%s reload leaked opaque value %d to disk", stage, i)
				}
				finished = finished && strings.Contains(text, fmt.Sprintf("fixture %s value %d <redacted>\n", stage, i))
			}
			if finished {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("%s sink did not write the redacted fixture lines", stage)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// A legacy/adopted marker cannot prove an acknowledgement. Apply must
	// use a new PID and sink rather than dispatching a same-PID PUT.
	us1Must(t, f.state.WriteJSONAtomic(markerPath, map[string]string{"sink_run_id": originalSink.RunID, "status": "running"}))
	writeConfig()
	f.apply(1, 0)
	if f.record().PID == pid {
		t.Fatal("apply reused the PID after the redaction acknowledgement became unavailable")
	}
}

func TestUS1StatusDeadCoreAndCorruptSnapshot(t *testing.T) {
	f, r, first := us1StartEmptyRoute(t)
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"status"}, []string{"Active snapshot " + first.SnapshotID, "Routes 1 (1 available", r.Name + " (available)", "Subscriptions 1", "fixture (never_fetched"}},
		{[]string{"daemon", "status"}, []string{"Runtime directory " + f.paths.RuntimeDir}},
	} {
		cmd := exec.CommandContext(t.Context(), f.cli, append([]string{"--home", f.home}, tc.args...)...)
		out, err := cmd.CombinedOutput()
		us1Must(t, err)
		for _, want := range tc.want {
			if !strings.Contains(string(out), want) {
				t.Fatalf("%v output missing %q: %s", tc.args, want, out)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fd, err := platform.OpenVerifiedPidfd(f.record().ProcessIdentity)
	us1Must(t, err)
	defer unix.Close(fd)
	us1Must(t, core.StopVerified(ctx, fd))
	var status struct {
		Core struct {
			State string `json:"state"`
			PID   *int   `json:"pid"`
		} `json:"core"`
		Routes []routeView `json:"routes"`
	}
	us1Must(t, json.Unmarshal(f.api(http.MethodGet, "/v1/status", nil, http.StatusOK).Data, &status))
	if status.Core.State != "stopped" || status.Core.PID != nil || len(status.Routes) != 1 ||
		status.Routes[0].Status != "unavailable" || status.Routes[0].Reason != "core_stopped" {
		t.Fatalf("status projected a dead core as serving: %+v", status)
	}
	us1Must(t, f.state.WriteFileAtomic("snapshots/"+first.SnapshotID+"/mihomo.yaml", []byte("changed: true\n"), store.PrivateFileMode))
	var routes struct{ Routes []routeView }
	us1Must(t, json.Unmarshal(f.api(http.MethodGet, "/v1/routes", nil, http.StatusOK).Data, &routes))
	if len(routes.Routes) != 1 || routes.Routes[0].Name != r.Name || routes.Routes[0].Status != "unavailable" || routes.Routes[0].Reason != "snapshot_corrupt" {
		t.Fatalf("routes hid or advertised the corrupt snapshot: %+v", routes.Routes)
	}
	for _, endpoint := range []string{"/v1/groups", "/v1/groups/managed/nodes"} {
		reply := f.api(http.MethodGet, endpoint, nil, http.StatusConflict)
		if reply.Error == nil || reply.Error.Code != "route_unavailable" || reply.Error.Details["reason"] != "snapshot_corrupt" {
			t.Fatalf("%s returned %+v", endpoint, reply)
		}
	}
}
