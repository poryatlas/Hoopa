package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func unitServer(t *testing.T) (*Server, string) {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	s := &Server{state: state, paths: paths, opts: Options{SettlementTimeout: time.Second}}
	s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
	s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(context.Background())
	t.Cleanup(s.shutdown.preflightCancel)
	s.current = store.RuntimeState{ConfigDir: paths.ConfigDir, CoreHealth: "stopped", Routes: map[string]store.ActiveRouteState{}}
	if err := state.WriteJSONAtomic(store.RuntimeStateFile, s.current); err != nil {
		t.Fatal(err)
	}
	boot, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	return s, boot
}

func TestPendingStopStartupReplayBeforeReplacement(t *testing.T) {
	for _, phase := range []string{"settled", "stalled_sink_retry", "stalled_sink_retry_legacy_wal", "applying", "committing", "committed",
		"legacy_retry_applying", "legacy_retry_committing"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			paths, err := store.ResolvePaths(t.TempDir())
			us1Must(t, err)
			openDaemon := func() (*Server, func()) {
				t.Helper()
				lock, err := paths.LockDaemon()
				us1Must(t, err)
				closeDaemon := sync.OnceFunc(func() { us1Must(t, lock.Close()) })
				t.Cleanup(closeDaemon)
				s := &Server{paths: paths, daemonLock: lock, state: lock.Root(), opts: Options{SettlementTimeout: 3 * time.Second}}
				s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
				_, err = s.startup(ctx)
				us1Must(t, err)
				return s, closeDaemon
			}
			old, closeDaemon := openDaemon()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			us1Must(t, err)
			address := listener.Addr().String()
			us1Must(t, listener.Close())
			cmd := exec.Command("/bin/sleep", "60")
			us1Must(t, cmd.Start())
			boot, err := platform.BootID()
			us1Must(t, err)
			pid := cmd.Process.Pid
			starttime, err := platform.ProcessStarttime(pid)
			us1Must(t, err)
			dev, ino, err := platform.ProcessExeIdentity(pid)
			us1Must(t, err)
			record := core.CoreRuntimeState{
				ProcessIdentity:  platform.NativeProcessIdentity(pid, os.Geteuid(), boot, starttime, dev, ino),
				ControllerListen: address,
			}
			if runtime.GOOS == "darwin" {
				h, err := platform.OpenChildProcessHandle(cmd.Process, record.ProcessIdentity)
				us1Must(t, err)
				exited := make(chan error, 1)
				go func() {
					_ = h.Wait(context.Background())
					_ = h.Close()
					exited <- cmd.Wait()
					close(exited)
				}()
				old.trackCoreChild(record.ProcessIdentity, h, exited)
				t.Cleanup(func() {
					_ = cmd.Process.Kill()
					<-exited
				})
			} else {
				t.Cleanup(func() {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				})
			}
			us1Must(t, old.state.WriteJSONAtomic(core.RuntimeFile, record))
			db, err := meter.Open(ctx, old.state)
			us1Must(t, err)
			lastSample := time.Now().UTC().Add(-time.Minute)
			tick := meter.TickInput{
				Core:       meter.CoreIdentity{BootID: boot, PID: pid, Starttime: starttime, CoreStartedAt: lastSample},
				ObservedAt: lastSample, MeteringCfg: store.DefaultConfig().EffectiveMetering(),
			}
			us1Must(t, meter.NewReconciler(db).IngestTick(ctx, tick))
			us1Must(t, db.Close())

			retrying := strings.HasPrefix(phase, "stalled_sink_retry")
			if retrying {
				old.opts.waitLogDrain = func(context.Context, *store.Root) (bool, error) {
					return false, core.ErrLogSinkDrainTimeout
				}
				_, err := old.stopManagedCore(ctx)
				var info *store.ErrorInfo
				if !errors.As(err, &info) || info.Code != "isolation_unverified" {
					t.Fatalf("stop with a stalled sink = %v, want isolation_unverified", err)
				}
				fd, err := platform.OpenProcessPidfd(record.ProcessIdentity)
				if err == nil {
					unix.Close(fd)
				}
				if !core.IsStaleProcess(err) {
					t.Fatalf("process was still running after the failed drain: %v", err)
				}
				wal, err := store.ReadApplyTransaction(old.state)
				us1Must(t, err)
				retained, err := core.ReadRuntime(old.state)
				us1Must(t, err)
				if wal == nil || wal.Operation != "core_stop" || wal.State != "isolation_unverified" ||
					!wal.PriorCoreRunning || retained == nil || retained.CoreIdentity != record.CoreIdentity {
					t.Fatalf("failed drain lost the WAL or runtime identity: %+v, %+v", wal, retained)
				}
				if phase == "stalled_sink_retry_legacy_wal" {
					// Simulate the file left by an older daemon that began a
					// replacement transaction with a false running flag.
					wal.PriorCoreRunning = false
					us1Must(t, old.state.WriteJSONAtomic(store.ApplyTxFile, wal))
				}
				old.opts.waitLogDrain = nil // The sink is now available to drain.
			}
			settled := phase == "settled" || retrying
			faulted := false
			old.opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
				if op == stateWrite && (phase == "committing" && name == store.RuntimeStateFile ||
					phase == "committed" && strings.HasPrefix(name, store.PendingEventsDir+"/stop-")) {
					faulted = true
					return errors.New("simulated crash checkpoint")
				}
				return perform()
			}
			legacyRetry := strings.HasPrefix(phase, "legacy_retry_")
			if legacyRetry {
				work, err := old.inspectLifecycleCore(ctx)
				us1Must(t, err)
				tx, err := old.newApplyTx(store.RuntimeSnapshot{}, "", "stop", work, platform.FileIdentity{})
				us1Must(t, err)
				us1Must(t, old.stopAndDrain(ctx, work))
				// Write the WAL an older daemon would have left. A live retry
				// through beginTransaction would repair the running flag.
				tx.Operation, tx.CandidateConfigPath, tx.PriorCoreRunning = "core_stop", "", false
				tx.State = strings.TrimPrefix(phase, "legacy_retry_")
				if tx.State == "committing" {
					tx.PendingLastRecord = &store.ApplyLastRecord{
						TxID: tx.TxID, Operation: tx.Operation, Outcome: "applied",
						CompletedAt: time.Now().UTC(),
					}
				}
				us1Must(t, store.WriteApplyTransaction(old.state, tx))
			} else if phase == "applying" {
				work, err := old.inspectLifecycleCore(ctx)
				us1Must(t, err)
				_, err = old.beginCoreTransaction(ctx, "core_stop", "stop", work, rollbackTarget{}, false)
				us1Must(t, err)
				us1Must(t, old.stopAndDrain(ctx, work))
			} else {
				_, err := old.stopManagedCore(ctx)
				if settled {
					us1Must(t, err)
				} else if err == nil || !faulted {
					t.Fatalf("stop did not reach the %s checkpoint: %v", phase, err)
				}
			}
			var confirmed store.ApplyLastRecord
			if settled {
				receipt, err := store.ReadApplyLastRecord(old.state)
				us1Must(t, err)
				if receipt == nil || receipt.Outcome != "applied" {
					t.Fatalf("settled stop has no applied receipt: %+v", receipt)
				}
				confirmed = *receipt
				pending, err := store.ListPendingStopEvents(old.state)
				us1Must(t, err)
				if len(pending) != 1 || pending[0].TxID != confirmed.TxID {
					t.Fatalf("live stop settlement left handoffs %v for receipt %s", pending, confirmed.TxID)
				}
				wal, err := store.ReadApplyTransaction(old.state)
				us1Must(t, err)
				runtime, err := core.ReadRuntime(old.state)
				us1Must(t, err)
				if wal != nil || runtime != nil {
					t.Fatalf("settled stop kept the WAL or runtime record: %+v, %+v", wal, runtime)
				}
			} else {
				tx, err := store.ReadApplyTransaction(old.state)
				us1Must(t, err)
				runtime, err := core.ReadRuntime(old.state)
				us1Must(t, err)
				if tx == nil || tx.PriorCoreRunning != !legacyRetry || (tx.State == "committing" && tx.PendingLastRecord == nil) ||
					runtime == nil || runtime.CoreIdentity != record.CoreIdentity {
					t.Fatalf("stop cannot be recovered from WAL: %+v", tx)
				}
				confirmed.TxID = tx.TxID
				if tx.PendingLastRecord != nil {
					confirmed = *tx.PendingLastRecord
				}
			}
			// SQLite was closed before the stop, so daemon startup must replay it.
			closeDaemon()
			startupAt := time.Now().UTC()
			recovered, _ := openDaemon()
			tx, err := store.ReadApplyTransaction(recovered.state)
			us1Must(t, err)
			pending, err := store.ListPendingStopEvents(recovered.state)
			us1Must(t, err)
			if tx != nil || len(pending) != 1 {
				t.Fatalf("startup left WAL %v and stop events %v", tx, pending)
			}
			event := pending[0]
			stoppedAt, err := time.Parse(time.RFC3339Nano, event.StoppedAt)
			us1Must(t, err)
			receipt, err := store.ReadApplyLastRecord(recovered.state)
			us1Must(t, err)
			if receipt == nil || !receipt.CompletedAt.Equal(stoppedAt) ||
				(confirmed.CompletedAt.IsZero() && (stoppedAt.Before(startupAt) || stoppedAt.After(time.Now().UTC()))) {
				t.Fatalf("recovered stop time %s does not match receipt %+v or startup confirmation", stoppedAt, receipt)
			}
			if event.TxID != confirmed.TxID || event.BootID != boot || event.PID != pid || event.Starttime != starttime ||
				(!confirmed.CompletedAt.IsZero() && !confirmed.CompletedAt.Equal(stoppedAt)) {
				t.Fatalf("wrong recovered handoff: %+v, prior receipt: %+v", event, confirmed)
			}
			us1Must(t, recovered.startTelemetry(ctx))
			defer func() { us1Must(t, recovered.stopTelemetry()) }()
			replacementAt := stoppedAt.Add(4 * time.Hour)
			tick.Core.Starttime++
			tick.Core.CoreStartedAt, tick.ObservedAt = replacementAt, replacementAt
			us1Must(t, recovered.meteringReconciler.IngestTick(ctx, tick))

			assertReplayed := func() {
				t.Helper()
				var count int
				var start, end, endReason string
				err := recovered.telemetry.WriterDB().QueryRowContext(ctx, `
					SELECT COUNT(*), COALESCE(MIN(g.start_at), ''), COALESCE(MIN(g.end_at), ''), COALESCE(MIN(s.end_reason), '')
					FROM metering_segments AS s JOIN telemetry_gaps AS g USING (segment_id)
					WHERE s.boot_id = ? AND s.pid = ? AND s.starttime = ? AND g.reason = 'core_replaced_tail'
				`, boot, pid, starttime).Scan(&count, &start, &end, &endReason)
				us1Must(t, err)
				if count != 1 || start != meter.FormatTimestamp(lastSample) || end != meter.FormatTimestamp(stoppedAt) || endReason != "core_stopped" {
					t.Fatalf("stop-tail gaps = %d (%s through %s, %s), want one ending at %s", count, start, end, endReason, event.StoppedAt)
				}
				pending, err := store.ListPendingStopEvents(recovered.state)
				us1Must(t, err)
				if len(pending) != 0 {
					t.Fatalf("committed stop handoff remains on disk: %v", pending)
				}
			}
			assertReplayed()
			us1Must(t, store.WritePendingStopEvent(recovered.state, event))
			us1Must(t, recovered.drainPendingSettlementHandoffs(ctx))
			assertReplayed()
		})
	}
}

func TestUnitDaemonFoldLiveProbeWindowWithoutRuntime(t *testing.T) {
	s, boot := unitServer(t)
	pid := os.Getpid()
	start, err := platform.ProcessStarttime(pid)
	us1Must(t, err)
	window := probeWindow{
		CoreIdentity:  route.NativeCoreIdentity(pid, boot, start),
		InFlightSlots: 12, OrphanedSlots: 60,
	}
	us1Must(t, s.state.WriteJSONAtomic(probeWindowFile, window))
	us1Must(t, s.foldPIDGuards(nil))
	var folded probeWindow
	us1Must(t, s.state.ReadJSON(probeWindowFile, &folded))
	if folded.CoreIdentity != window.CoreIdentity || folded.InFlightSlots != 0 || folded.OrphanedSlots != maxProbeSlots {
		t.Fatalf("startup did not retain the live process's folded window: %+v", folded)
	}
	if s.probeWindow == nil || *s.probeWindow != folded || s.currentBudgetCoreID.PID != 0 {
		t.Fatal("a live window without core.json became dispatchable")
	}
	if err := s.clearPIDGuards(); err == nil {
		t.Fatal("guard cleanup discarded a preserved live process window")
	}
}

func TestUnitDaemonRecoveryDrainPrecedenceOnCorruptLKG(t *testing.T) {
	for _, held := range []bool{true, false} {
		name := "foreign_listener"
		if held {
			name = "draining_and_foreign_listener"
		}
		t.Run(name, func(t *testing.T) {
			s, boot := unitServer(t)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			reason := "unverified_tx_port_conflict"
			if held {
				reason = "isolation_unverified"
				logs, err := s.state.MkdirAll("logs")
				us1Must(t, err)
				defer logs.Close()
				lock, err := logs.OpenFile(".log-sink.lock", os.O_CREATE|os.O_RDWR)
				us1Must(t, err)
				defer lock.Close()
				us1Must(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
			}
			tx := store.ApplyTransaction{
				TxID: "1111111111111111", Operation: "apply", ExecMode: "metadata_only", State: "applying",
				BootID: boot, PreviousLKGID: "2222222222222222", PriorCoreRunning: true,
				CandidateEndpoints: []store.Endpoint{{Protocol: "tcp", Host: "127.0.0.1", Port: uint16(port), Role: "route:managed"}},
			}
			us1Must(t, store.WriteApplyTransaction(s.state, tx))
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			us1Must(t, s.reconcileUncommittedTx(ctx, tx, true))
			pending, err := store.ReadApplyTransaction(s.state)
			us1Must(t, err)
			if pending == nil || pending.BlockingReason != reason || !pending.PriorCoreRunning ||
				pending.PendingLastRecord == nil || !pending.PendingLastRecord.RecoveredOnStartup ||
				pending.PendingLastRecord.Error.Details["failure_reason"] != "lkg_snapshot_corrupt" {
				t.Fatalf("wrong recovery outcome: %+v", pending)
			}
			before, err := s.state.ReadFile(store.ApplyLastFile)
			us1Must(t, err)
			us1Must(t, s.state.RemoveFile(store.ApplyLastFile))
			us1Must(t, s.finalizeCommittedTx(t.Context(), *pending))
			after, err := s.state.ReadFile(store.ApplyLastFile)
			us1Must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatalf("Case 2a replay changed receipt: %s vs %s", before, after)
			}
			pending, err = store.ReadApplyTransaction(s.state)
			us1Must(t, err)
			if pending == nil || pending.State != "isolation_unverified" {
				t.Fatal("committed blocking WAL was removed")
			}
		})
	}
}

func TestUnitDaemonStoppedCoreRecoveryKeepsOccupiedPort(t *testing.T) {
	s, boot := unitServer(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	s.current.ActiveSnapshotID, s.current.LKGSnapshotID = "2222222222222222", "2222222222222222"
	s.current.CoreHealth = "healthy"
	s.current.Routes["managed"] = store.ActiveRouteState{
		Type: "pinned", ListenHost: "127.0.0.1", ListenPort: port,
		ProxyURL: route.ListenProxyURL("127.0.0.1", port), Status: "available",
	}
	us1Must(t, s.state.WriteJSONAtomic(store.RuntimeStateFile, s.current))
	tx := store.ApplyTransaction{
		TxID: "1111111111111111", Operation: "core_stop", ExecMode: "stop", State: "applying",
		BootID: boot, PreviousLKGID: s.current.LKGSnapshotID, PriorCoreRunning: true,
		PriorEndpoints: s.priorEndpoints(nil), AffectedRoutes: []string{"managed"},
	}
	us1Must(t, store.WriteApplyTransaction(s.state, tx))
	us1Must(t, s.reconcileUncommittedTx(context.Background(), tx, true))
	pending, err := store.ReadApplyTransaction(s.state)
	us1Must(t, err)
	receipt, err := store.ReadApplyLastRecord(s.state)
	us1Must(t, err)
	state, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir)
	us1Must(t, err)
	const reason = "unverified_tx_port_conflict"
	if pending == nil || pending.TxID != tx.TxID || pending.State != "isolation_unverified" || pending.BlockingReason != reason ||
		len(pending.PriorEndpoints) != 1 || pending.PriorEndpoints[0] != tx.PriorEndpoints[0] ||
		receipt == nil || receipt.Operation != "core_stop" || receipt.Outcome != "isolation_unverified" ||
		receipt.Error == nil || receipt.Error.Details["reason"] != reason || !receipt.RecoveredOnStartup ||
		len(receipt.ClosedListeners) != 0 || state.CoreHealth != "degraded" ||
		state.Routes["managed"].Status != "unavailable" || state.Routes["managed"].Reason != reason {
		t.Fatalf("stop recovery released an occupied port reservation: state=%+v receipt=%+v WAL=%+v", state, receipt, pending)
	}
}

func TestUnitDaemonRecoveryKeepsUnverifiedLiveIdentity(t *testing.T) {
	s, boot := unitServer(t)
	config, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer config.Close()
	us1Must(t, store.WriteConfig(config, store.DefaultConfig()))
	manifest := store.RuntimeSnapshot{
		SchemaVersion: "v1", CompilerVersion: "hoopa-compiler/v1",
		ControllerListen: "127.0.0.1:19090", SubscriptionDigests: map[string]string{}, GeoDataDigests: map[string]string{},
		Routes: []store.SnapshotRoute{{
			Name: "managed", Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 10808,
			ProxyURL: route.ListenProxyURL("127.0.0.1", 10808), GroupName: "hoopa-route::managed",
			ListenerName: "hoopa-in::managed", EmptyPolicy: "block", Candidates: []string{"sub-a::HK-01"},
		}},
	}
	yamlBytes := []byte("mixed-port: 0\n")
	us1Must(t, manifest.SetDigests(store.SHA256Hex(yamlBytes)))
	us1Must(t, store.StageSnapshot(s.state, "0000000000000001", manifest, yamlBytes))
	s.current.ActiveSnapshotID, s.current.LKGSnapshotID = manifest.SnapshotID, manifest.SnapshotID
	s.current.CoreHealth = "healthy"
	s.current.Routes["managed"] = store.ActiveRouteState{
		Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 10808,
		ProxyURL: route.ListenProxyURL("127.0.0.1", 10808), Status: "available",
	}
	us1Must(t, s.state.WriteJSONAtomic(store.RuntimeStateFile, s.current))
	cmd := exec.Command("/bin/sleep", "8")
	us1Must(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	start, err := platform.ProcessStarttime(cmd.Process.Pid)
	us1Must(t, err)
	dev, ino, err := platform.ProcessExeIdentity(cmd.Process.Pid)
	us1Must(t, err)
	record := core.CoreRuntimeState{
		ProcessIdentity:  platform.NativeProcessIdentity(cmd.Process.Pid, os.Geteuid(), boot, start, dev, ino+1),
		ControllerListen: "127.0.0.1:19090",
	}
	us1Must(t, s.state.WriteJSONAtomic(core.RuntimeFile, record))
	original, err := s.state.ReadFile(core.RuntimeFile)
	us1Must(t, err)
	tx := store.ApplyTransaction{
		TxID: "1111111111111111", Operation: "apply", ExecMode: "restart", State: "applying", BootID: boot,
	}
	us1Must(t, store.WriteApplyTransaction(s.state, tx))
	us1Must(t, s.reconcileUncommittedTx(context.Background(), tx, true))
	blocked, err := store.ReadApplyTransaction(s.state)
	us1Must(t, err)
	if blocked == nil || blocked.BlockingReason != "identity_unverified" {
		t.Fatalf("sampling point 1 did not block: %+v", blocked)
	}
	wal, err := s.state.ReadFile(store.ApplyTxFile)
	us1Must(t, err)
	for _, explicit := range []bool{false, true} {
		err := s.reconcileOrBlockPendingTx(context.Background(), explicit)
		var apiErr *store.ErrorInfo
		if !errors.As(err, &apiErr) ||
			(!explicit && apiErr.Code != "recovery_required") ||
			(explicit && apiErr.Code != "isolation_unverified") {
			t.Fatalf("admission explicit=%t: %v", explicit, err)
		}
	}
	next, err := s.state.ReadFile(core.RuntimeFile)
	us1Must(t, err)
	nextWAL, err := s.state.ReadFile(store.ApplyTxFile)
	us1Must(t, err)
	if !bytes.Equal(original, next) || !bytes.Equal(wal, nextWAL) {
		t.Fatal("sampling point 2 changed the recorded process or WAL")
	}
	rec := httptest.NewRecorder()
	s.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			RecoveryRequired bool `json:"recovery_required"`
			Core             struct {
				State          string  `json:"state"`
				PID            *int    `json:"pid"`
				Version        *string `json:"version"`
				ConflictReason string  `json:"conflict_reason"`
			} `json:"core"`
			Routes []struct {
				Name   string `json:"name"`
				Status string `json:"status"`
				Reason string `json:"reason"`
			} `json:"routes"`
		} `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &env))
	if !env.OK || !env.Data.RecoveryRequired || env.Data.Core.State != "degraded" ||
		env.Data.Core.ConflictReason != "identity_unverified" ||
		env.Data.Core.PID == nil || *env.Data.Core.PID != cmd.Process.Pid || env.Data.Core.Version != nil {
		t.Fatalf("live unverified status projected incoherently: %s", rec.Body.String())
	}
	if len(env.Data.Routes) != 1 || env.Data.Routes[0].Name != "managed" ||
		env.Data.Routes[0].Status != "unavailable" || env.Data.Routes[0].Reason != "identity_unverified" {
		t.Fatalf("live unverified route status overwritten: %+v", env.Data.Routes)
	}
	assertDaemonProcessNotExited(t, cmd.Process.Pid)
}

func TestUnitDaemonApplyFreshnessLeavesStateUnchanged(t *testing.T) {
	s, _ := unitServer(t)
	config, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer config.Close()
	cfg := store.DefaultConfig()
	cfg.Core.Binary = testTrueBinary(t)
	us1Must(t, store.WriteConfig(config, cfg))
	initialState, err := s.state.ReadFile(store.RuntimeStateFile)
	us1Must(t, err)
	initialConfig, err := config.ReadFile(store.ConfigFile)
	us1Must(t, err)
	attempts := 0
	s.opts.ValidateExec = func(_ context.Context, _, _, _ *os.File) ([]byte, error) {
		attempts++
		edit := append(bytes.Clone(initialConfig), bytes.Repeat([]byte("# concurrent edit\n"), attempts)...)
		return nil, config.WriteFileAtomic(store.ConfigFile, edit, store.PrivateFileMode)
	}
	_, err = s.apply(context.Background())
	var apiErr *store.ErrorInfo
	if !errors.As(err, &apiErr) || apiErr.Code != "generation_conflict" || attempts != 3 {
		t.Fatalf("apply attempts %d, error %v", attempts, err)
	}
	next, err := s.state.ReadFile(store.RuntimeStateFile)
	us1Must(t, err)
	names, err := s.state.ReadDirNames(".")
	us1Must(t, err)
	if !bytes.Equal(initialState, next) || len(names) != 1 || names[0] != store.RuntimeStateFile {
		t.Fatalf("freshness exhaustion wrote under state: %v", names)
	}
}

func TestUnitDaemonRollbackPreflightAndCase2dEACCES(t *testing.T) {
	s, boot := unitServer(t)
	secretA, err := store.NewCoreSecret()
	us1Must(t, err)
	secretB, err := store.NewCoreSecret()
	us1Must(t, err)
	_, err = store.EnsureCoreSecret(s.state, secretA)
	us1Must(t, err)
	yamlBytes := []byte("mixed-port: 0\nsecret: " + secretA + "\n")
	manifest := store.RuntimeSnapshot{
		SchemaVersion: "v1", CompilerVersion: "hoopa-compiler/v1",
		ControllerListen: "127.0.0.1:19090", SubscriptionDigests: map[string]string{}, GeoDataDigests: map[string]string{},
		Routes: []store.SnapshotRoute{},
	}
	us1Must(t, manifest.SetDigests(store.SHA256Hex(yamlBytes)))
	us1Must(t, store.StageSnapshot(s.state, "0000000000000001", manifest, yamlBytes))
	bundle := store.SnapshotBundle{Manifest: manifest, YAML: yamlBytes}

	// 1. Read-only 0500 logs directory must fail rollback launch preflight before W1.
	logs, err := s.state.MkdirAll("logs")
	us1Must(t, err)
	us1Must(t, logs.SetDirMode(store.ReadOnlyDirMode))
	logs.Close()
	if err := s.checkRollbackLaunch(bundle); err == nil || errors.Is(err, store.ErrSnapshotCorrupt) {
		t.Fatalf("0500 logs dir preflight returned %v, want non-corruption error", err)
	}
	us1Must(t, os.Chmod(filepath.Join(s.paths.StateDir, "logs"), store.PrivateDirMode))
	us1Must(t, s.checkRollbackLaunch(bundle))

	// 2. Well-formed core.secret differing from LKG YAML secret must fail before W1.
	us1Must(t, s.state.WriteFileAtomic(store.CoreSecretFile, []byte(secretB), store.PrivateFileMode))
	if err := s.checkRollbackLaunch(bundle); err == nil || errors.Is(err, store.ErrSnapshotCorrupt) {
		t.Fatalf("mismatched core.secret preflight returned %v, want non-corruption error", err)
	}
	us1Must(t, s.state.WriteFileAtomic(store.CoreSecretFile, []byte(secretA), store.PrivateFileMode))

	// 3. Case 2d EACCES on snapshot directory must NOT classify as corruption or clear WAL.
	snapPath := filepath.Join(s.paths.StateDir, "snapshots", manifest.SnapshotID)
	us1Must(t, os.Chmod(snapPath, 0o000))
	t.Cleanup(func() { _ = os.Chmod(snapPath, store.PrivateDirMode) })
	tx := store.ApplyTransaction{
		TxID: "aaaaaaaaaaaaaaaa", Operation: "apply", ExecMode: "restart", State: "applying",
		BootID: boot, PreviousLKGID: manifest.SnapshotID, PriorCoreRunning: true,
	}
	us1Must(t, store.WriteApplyTransaction(s.state, tx))
	if err := s.reconcileWithoutPID(context.Background(), tx, &activation{}, true); err == nil {
		t.Fatal("Case 2d EACCES unexpectedly succeeded")
	}
	pending, err := store.ReadApplyTransaction(s.state)
	us1Must(t, err)
	if pending == nil || pending.TxID != tx.TxID || pending.State != "applying" {
		t.Fatalf("Case 2d EACCES mutated or cleared WAL: %+v", pending)
	}
	us1Must(t, os.Chmod(snapPath, store.PrivateDirMode))
	if _, err := s.managedBundle(manifest.SnapshotID); err != nil {
		t.Fatalf("intact snapshot failed after restoring permissions: %v", err)
	}
}

func TestUnitDaemonDrainingApplyLastRejectsPendingFinalization(t *testing.T) {
	s, boot := unitServer(t)
	record := store.ApplyLastRecord{
		TxID: "bbbbbbbbbbbbbbbb", Operation: "apply", CompletedAt: time.Now().UTC(),
		Outcome: "applied", Generation: 1, ClosedListeners: []store.ClosedListener{},
		FallbackNotices: []store.FallbackNotice{},
	}
	// Case A: committed WAL still on disk because (W3) unlink failed.
	tx := store.ApplyTransaction{
		TxID: record.TxID, Operation: "apply", ExecMode: "reload", State: "committing",
		BootID: boot, PendingLastRecord: &record,
	}
	us1Must(t, store.WriteApplyTransaction(s.state, tx))
	s.current.CommittedTxID = tx.TxID
	us1Must(t, store.WriteApplyLastRecord(s.state, record))
	_, err := s.readApplyLast(true)
	var apiErr *store.ErrorInfo
	if !errors.As(err, &apiErr) || apiErr.Code != "daemon_stopping" {
		t.Fatalf("draining read with pending W3 unlink returned %v, want daemon_stopping", err)
	}

	// Case B: retained isolation_unverified WAL with pending receipt fsync.
	tx.State, tx.BlockingReason = "isolation_unverified", "isolation_unverified"
	us1Must(t, store.WriteApplyTransaction(s.state, tx))
	pendingID := tx.TxID
	s.receiptSyncPendingTxID.Store(&pendingID)
	_, err = s.readApplyLast(true)
	if !errors.As(err, &apiErr) || apiErr.Code != "daemon_stopping" {
		t.Fatalf("draining read with pending receipt sync returned %v, want daemon_stopping", err)
	}
	// Once receipt fsync finishes, draining read returns read-only 200.
	s.receiptSyncPendingTxID.Store(nil)
	if _, err := s.readApplyLast(true); err != nil {
		t.Fatalf("settled draining read failed: %v", err)
	}
}

func TestUnitDaemonBindConfigMaterializesDefaultConfig(t *testing.T) {
	t.Run("daemon_run_materializes_v1_defaults_with_listen_override", func(t *testing.T) {
		home := t.TempDir()
		paths, err := store.ResolvePaths(home)
		us1Must(t, err)
		configPath := filepath.Join(paths.ConfigDir, store.ConfigFile)
		if _, err := os.Stat(configPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("expected absent config.yaml before daemon run: %v", err)
		}
		listen := fmt.Sprintf("127.0.0.1:%d", us1Ports(t, 1)[0])
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, paths, Options{Listen: listen, SettlementTimeout: time.Second})
		}()
		var discovery store.DaemonDiscovery
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if runtime, err := paths.OpenRuntime(false); err == nil {
				err = runtime.ReadJSON(store.DaemonDiscoveryFile, &discovery)
				runtime.Close()
				if err == nil && discovery.Listen == listen {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if discovery.Listen != listen {
			cancel()
			t.Fatalf("daemon did not publish discovery on %s: %v", listen, <-done)
		}
		cancel()
		us1Must(t, <-done)

		info, err := os.Stat(configPath)
		us1Must(t, err)
		if info.Mode().Perm() != store.PrivateFileMode {
			t.Fatalf("materialized config.yaml mode = %#o, want %#o", info.Mode().Perm(), store.PrivateFileMode)
		}
		root, err := store.OpenRoot(paths.ConfigDir, false)
		us1Must(t, err)
		defer root.Close()
		got, err := store.LoadConfig(root)
		us1Must(t, err)
		if !reflect.DeepEqual(got, store.DefaultConfig()) {
			t.Fatalf("materialized config.yaml mismatch:\ngot:  %+v\nwant: %+v", got, store.DefaultConfig())
		}
	})

	t.Run("preserves_existing_config_bytes", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		us1Must(t, err)
		lock, err := paths.LockDaemon()
		us1Must(t, err)
		defer lock.Close()
		configRoot, err := store.OpenRoot(paths.ConfigDir, true)
		us1Must(t, err)
		defer configRoot.Close()
		custom := []byte("# user comment preserved\nschema_version: v1\ndefault_route: \"\"\ndaemon:\n  listen: 127.0.0.1:17890\ncore:\n  binary: mihomo\n  controller_listen: 127.0.0.1:19090\n  listener_bind: 127.0.0.1\n  log_level: warning\n  geodata_dir: \"\"\n  geodata_sources:\n    geoip_url: \"\"\n    geosite_url: \"\"\n    fetch:\n      mode: direct\n      route: \"\"\nenv:\n  default_no_proxy:\n    - localhost\n    - 127.0.0.1\n    - \"::1\"\nprobe:\n  url: http://www.gstatic.com/generate_204\n  timeout_ms: 5000\n  concurrency: 8\n")
		us1Must(t, configRoot.WriteFileAtomic(store.ConfigFile, custom, store.PrivateFileMode))
		s := &Server{paths: paths, daemonLock: lock, state: lock.Root(), opts: Options{SettlementTimeout: time.Second}}
		s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
		gotListen, err := s.bindConfig(context.Background())
		us1Must(t, err)
		if gotListen != "127.0.0.1:17890" {
			t.Fatalf("bindConfig listen = %q, want 127.0.0.1:17890", gotListen)
		}
		after, err := configRoot.ReadFile(store.ConfigFile)
		us1Must(t, err)
		if !bytes.Equal(after, custom) {
			t.Fatalf("bindConfig overwrote existing config.yaml:\ngot:\n%s\nwant:\n%s", after, custom)
		}
	})

	t.Run("preflight_failure_does_not_materialize_config", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			setup func(t *testing.T, paths store.Paths, lock *store.DaemonLock, s *Server)
		}{
			{
				name: "listen_collides_with_controller",
				setup: func(_ *testing.T, _ store.Paths, _ *store.DaemonLock, s *Server) {
					s.opts.Listen = "127.0.0.1:19090"
				},
			},
			{
				name: "corrupt_state_json",
				setup: func(t *testing.T, _ store.Paths, lock *store.DaemonLock, _ *Server) {
					us1Must(t, lock.Root().WriteFileAtomic(store.RuntimeStateFile, []byte("{corrupt"), store.PrivateFileMode))
				},
			},
			{
				name: "state_owner_conflict",
				setup: func(t *testing.T, paths store.Paths, _ *store.DaemonLock, _ *Server) {
					cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
					us1Must(t, err)
					defer cfgRoot.Close()
					us1Must(t, cfgRoot.WriteJSONAtomic(".state-owner.json", struct {
						StateDir string `json:"state_dir"`
						Status   string `json:"status"`
					}{t.TempDir(), "committed"}))
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				paths, err := store.ResolvePaths(t.TempDir())
				us1Must(t, err)
				lock, err := paths.LockDaemon()
				us1Must(t, err)
				defer lock.Close()
				s := &Server{paths: paths, daemonLock: lock, state: lock.Root(), opts: Options{SettlementTimeout: time.Second}}
				s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
				tc.setup(t, paths, lock, s)
				if _, err := s.bindConfig(context.Background()); err == nil {
					t.Fatalf("expected bindConfig error for %s", tc.name)
				}
				if _, err := os.Stat(filepath.Join(paths.ConfigDir, store.ConfigFile)); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("bindConfig materialized config.yaml despite %s error: %v", tc.name, err)
				}
			})
		}
	})
}

func TestUnitDaemonRollbackLiveHealthChecks(t *testing.T) {
	s, boot := unitServer(t)
	secret, err := store.NewCoreSecret()
	us1Must(t, err)
	_, err = store.EnsureCoreSecret(s.state, secret)
	us1Must(t, err)
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"version":"v1.19.9"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer ctrl.Close()
	addr := ctrl.Listener.Addr().String()
	pid := os.Getpid()
	start, err := platform.ProcessStarttime(pid)
	us1Must(t, err)
	dev, ino, err := platform.ProcessExeIdentity(pid)
	us1Must(t, err)
	work := &activation{
		runtime: &core.CoreRuntimeState{
			ProcessIdentity:  platform.NativeProcessIdentity(pid, os.Geteuid(), boot, start, dev, ino),
			ControllerListen: addr,
		},
	}
	s.opts.PeerVerify = func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil }
	s.current = store.RuntimeState{
		ConfigDir: s.paths.ConfigDir, CoreHealth: "healthy",
		ActiveSnapshotID: "1111111111111111", LKGSnapshotID: "1111111111111111",
		Routes: map[string]store.ActiveRouteState{},
	}

	// Baseline healthy with 0 routes passes live health verification.
	healthy, err := s.liveCoreHealthy(context.Background(), work)
	us1Must(t, err)
	if !healthy {
		t.Fatal("expected responsive untainted core with zero routes to be live-healthy")
	}

	// Unreconciled drift disqualifies pre-mutation 422 preservation.
	s.markDrift()
	healthy, err = s.liveCoreHealthy(context.Background(), work)
	us1Must(t, err)
	if healthy {
		t.Fatal("drifted core was treated as live-healthy")
	}
	s.unreconciledCoreDrift.Store(false)

	// Canceled caller context aborts live health verification cleanly.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	healthy, err = s.liveCoreHealthy(canceled, work)
	if healthy || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled liveCoreHealthy = (%v, %v), want (false, context.Canceled)", healthy, err)
	}

	// Corrupt selector-taint.json surfaces an error instead of claiming healthy.
	us1Must(t, s.state.WriteFileAtomic(taintFile, []byte("{corrupt"), store.PrivateFileMode))
	healthy, err = s.liveCoreHealthy(context.Background(), work)
	if healthy || err == nil {
		t.Fatalf("corrupt taint liveCoreHealthy = (%v, %v), want error", healthy, err)
	}
}
