package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

type coreIdentityView struct {
	State            string  `json:"state"`
	PID              *int    `json:"pid"`
	Starttime        *uint64 `json:"starttime"`
	ControllerListen *string `json:"controller_listen"`
	Version          *string `json:"version"`
}

func (work *activation) identityView(health string) coreIdentityView {
	result := coreIdentityView{State: health}
	if runtime := work.runtime; runtime != nil {
		result.PID, result.Starttime = &runtime.PID, &runtime.Starttime
		result.ControllerListen = nullable(runtime.ControllerListen)
		result.Version = nullable(store.Redact(work.version))
	}
	return result
}

type coreStatusResult struct {
	coreIdentityView
	ExePath                 *string            `json:"exe_path"`
	ControllerVerifiedByPID bool               `json:"controller_verified_by_pid"`
	Generation              uint64             `json:"generation"`
	ActiveSnapshotID        *string            `json:"active_snapshot_id"`
	Listeners               []verifiedListener `json:"listeners"`
}

func (s *Server) handleCoreStatus(w http.ResponseWriter, r *http.Request) {
	s.runtimeMu.Lock()
	result, err := s.coreStatus(r.Context())
	s.runtimeMu.Unlock()
	prepareResponse(result, err).write(w)
}

func (s *Server) coreStatus(ctx context.Context) (coreStatusResult, error) {
	result := coreStatusResult{
		Generation: s.current.Generation, ActiveSnapshotID: nullable(s.current.ActiveSnapshotID),
		Listeners: []verifiedListener{},
	}
	work, err := s.inspectCore(ctx)
	health := s.current.CoreHealth
	switch {
	case errors.Is(err, core.ErrIdentityUnverified):
		health = "degraded"
	case err != nil:
		return result, err
	case work.runtime == nil:
		tx, err := store.ReadApplyTransaction(s.state)
		if err != nil {
			return result, err
		}
		if tx == nil {
			health = "stopped"
		}
	default:
		result.ControllerVerifiedByPID = s.confirmController(ctx, work) == nil
		result.Listeners = s.liveCoreListeners(ctx, work.runtime)
		if health == "healthy" &&
			(!result.ControllerVerifiedByPID || len(result.Listeners) != len(s.current.Routes) || s.unreconciledCoreDrift.Load()) {
			health = "degraded"
		}
	}
	if work.runtime != nil {
		result.ExePath = nullable(work.runtime.ExePath)
	}
	result.coreIdentityView = work.identityView(health)
	return result, nil
}

func (s *Server) liveCoreListeners(ctx context.Context, runtime *core.CoreRuntimeState) []verifiedListener {
	listeners := make([]verifiedListener, 0, len(s.current.Routes))
	for _, name := range slices.Sorted(maps.Keys(s.current.Routes)) {
		r := s.current.Routes[name]
		endpoint := store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort}
		if owned, err := ownsListener(ctx, runtime, endpoint); err == nil && owned {
			listeners = append(listeners, verifiedListener{name, "tcp", r.ListenHost, r.ListenPort, r.ProxyURL, true})
		}
	}
	return listeners
}

type coreStartResult struct {
	Action            string                 `json:"action"`
	Starts            int                    `json:"starts"`
	Reloads           int                    `json:"reloads"`
	Generation        uint64                 `json:"generation"`
	SnapshotID        string                 `json:"snapshot_id"`
	PreviousSnapshot  *string                `json:"previous_snapshot_id,omitempty"`
	Core              coreIdentityView       `json:"core"`
	VerifiedListeners []verifiedListener     `json:"verified_listeners"`
	FallbackNotices   []store.FallbackNotice `json:"fallback_notices"`
	gatePublication   *tailscale.ApplyPublication
}

func lifecycleResult(action string, result applyResult) coreStartResult {
	return coreStartResult{
		Action: action, Starts: result.Starts, Reloads: result.Reloads, Generation: result.Generation,
		SnapshotID: result.SnapshotID, Core: result.core,
		VerifiedListeners: result.VerifiedListeners, FallbackNotices: result.FallbackNotices,
		gatePublication: result.gatePublication,
	}
}

func (s *Server) handleCoreStart(w http.ResponseWriter, r *http.Request) {
	s.coreMutation(w, r, false, s.startManagedCore)
}

func (s *Server) handleCoreStop(w http.ResponseWriter, r *http.Request) {
	s.coreMutation(w, r, true, s.stopManagedCore)
}

func (s *Server) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	s.coreMutation(w, r, true, s.restartManagedCore)
}

func (s *Server) coreMutation(w http.ResponseWriter, r *http.Request, explicitRecovery bool, op func(context.Context) (any, error)) {
	if err := readRequest(r, &struct{}{}); err != nil {
		writeError(w, err)
		return
	}
	s.runtimeResponse(r.Context(), func(ctx context.Context) (any, error) {
		if err := s.reconcileOrBlockPendingTx(ctx, explicitRecovery); err != nil {
			return nil, err
		}
		return op(ctx)
	}, nil).write(w)
}

func (s *Server) inspectLifecycleCore(ctx context.Context) (*activation, error) {
	work, err := s.inspectCore(ctx)
	if errors.Is(err, core.ErrIdentityUnverified) {
		return nil, identityUnverifiedError()
	}
	return work, err
}

func (s *Server) startManagedCore(ctx context.Context) (any, error) {
	work, err := s.inspectLifecycleCore(ctx)
	if err != nil {
		return nil, err
	}
	if work.runtime != nil {
		if s.current.CoreHealth == "healthy" && !s.unreconciledCoreDrift.Load() && s.confirmController(ctx, work) == nil {
			listeners := s.liveCoreListeners(ctx, work.runtime)
			taints, err := s.taintedGroups(work.runtime)
			if err == nil && len(taints) == 0 && len(listeners) == len(s.current.Routes) {
				return lifecycleResult("noop", applyResult{
					Generation: s.current.Generation, SnapshotID: s.current.ActiveSnapshotID,
					VerifiedListeners: listeners, FallbackNotices: []store.FallbackNotice{},
					core: work.identityView("healthy"),
				}), nil
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, store.ControlError("core_already_running", "The managed core is running and needs recovery", nil)
	}
	if s.current.LKGSnapshotID == "" {
		result, err := s.applyOperation(ctx, "core_start")
		return lifecycleResult("started", result), err
	}
	target := rollbackTarget{provenanceID: s.current.LKGProvenanceID}
	target.bundle, err = s.managedBundle(s.current.LKGSnapshotID)
	if err == nil {
		err = s.validateSnapshotPorts(target.bundle.Manifest)
	}
	if err == nil {
		target.binary, target.identity, err = s.prepareLKG(ctx, work, target.bundle)
	}
	if err != nil {
		return nil, s.corePreflightFailure(ctx, work, "core_start", nil, err)
	}
	defer target.binary.Close()
	return s.activateManagedCore(ctx, "core_start", "start", work, target, false, nil)
}

func (s *Server) restartManagedCore(ctx context.Context) (any, error) {
	retained, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return nil, txWriteError(err)
	}
	work, err := s.inspectLifecycleCore(ctx)
	if err != nil {
		return nil, err
	}
	id, provID := s.current.ActiveSnapshotID, s.current.ActiveProvenanceID
	if work.runtime == nil || id == "" {
		if s.current.LKGSnapshotID != "" {
			id, provID = s.current.LKGSnapshotID, s.current.LKGProvenanceID
		}
	}
	if id == "" {
		return nil, s.corePreflightFailure(ctx, work, "core_restart", retained,
			store.ControlError("no_lkg_snapshot", "No active or last known good snapshot is available", nil))
	}
	target, err := s.checkRestartTarget(ctx, id)
	if err != nil {
		return nil, s.corePreflightFailure(ctx, work, "core_restart", retained, err)
	}
	target.provenanceID = provID
	defer target.binary.Close()
	return s.activateManagedCore(ctx, "core_restart", "restart", work, target, retained != nil, &id)
}

func (s *Server) corePreflightFailure(ctx context.Context, work *activation, operation string, retained *store.ApplyTransaction, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, store.ErrSnapshotCorrupt) {
		err = store.ControlError("validation_failed", "The retained snapshot could not be validated", map[string]any{"reason": "snapshot_corrupt"})
	}
	info := controlError(err)
	if info.Code != "validation_failed" && info.Code != "no_lkg_snapshot" {
		return info
	}
	if info.Details == nil {
		info.Details = make(map[string]any)
	}
	info.Details["starts"], info.Details["reloads"] = 0, 0
	if retained == nil {
		if _, err := s.noChangeRecord(work, operation, "validation_failed", info); err != nil {
			return err
		}
	}
	return info
}

func (s *Server) checkRestartTarget(ctx context.Context, id string) (rollbackTarget, error) {
	var target rollbackTarget
	bundle, err := s.managedBundle(id)
	if err != nil {
		return target, err
	}
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return target, err
	}
	cfg, err := lock.LoadConfigWithDaemonListen(s.effectiveListen())
	lock.Close()
	if err != nil {
		return target, err
	}
	listen, err := store.ParseLoopbackAddrPort(cfg.Core.ControllerListen)
	if err != nil {
		return target, err
	}
	if listen.String() != bundle.Manifest.ControllerListen {
		bundle, err = migrateController(bundle, listen.String())
		if err != nil {
			return target, err
		}
	}
	if err := s.validateSnapshotPorts(bundle.Manifest); err != nil {
		return target, err
	}
	bin, identity, err := core.OpenMihomoBinaryFor(s.paths, cfg.Core.Binary)
	if err != nil {
		return target, err
	}
	if err := s.validateBundle(ctx, bin, bundle); err != nil {
		bin.Close()
		return target, err
	}
	if err := s.checkRollbackLaunch(bundle); err != nil {
		bin.Close()
		return target, err
	}
	return rollbackTarget{bundle: bundle, binary: bin, identity: identity}, nil
}

func (s *Server) validateSnapshotPorts(manifest store.RuntimeSnapshot) error {
	daemon, err := store.ParseLoopbackAddrPort(s.effectiveListen())
	if err != nil {
		return err
	}
	controller, err := store.ParseLoopbackAddrPort(manifest.ControllerListen)
	if err != nil {
		return err
	}
	if daemon.Port() == controller.Port() {
		return fmt.Errorf("%w: daemon and core controller share port %d", store.ErrValidation, daemon.Port())
	}
	ports := map[uint16]string{daemon.Port(): "daemon", controller.Port(): "core controller"}
	for _, r := range manifest.Routes {
		if other, exists := ports[r.ListenPort]; exists {
			return fmt.Errorf("%w: route %q shares listen port %d with %q", store.ErrValidation, r.Name, r.ListenPort, other)
		}
		ports[r.ListenPort] = r.Name
	}
	return nil
}

func migrateController(bundle store.SnapshotBundle, listen string) (store.SnapshotBundle, error) {
	doc, err := store.ParseYAML(bundle.YAML)
	if err != nil {
		return bundle, lkgValidationError(err)
	}
	root := doc.Content[0]
	if root.Kind == yaml.MappingNode {
		for i := 0; i < len(root.Content); i += 2 {
			if root.Content[i].Value != "external-controller" {
				continue
			}
			root.Content[i+1].SetString(listen)
			bundle.YAML, err = yaml.Marshal(doc)
			if err != nil {
				return bundle, err
			}
			bundle.Manifest.ControllerListen = listen
			return bundle, bundle.Manifest.SetDigests(store.SHA256Hex(bundle.YAML))
		}
	}
	return bundle, fmt.Errorf("%w: missing snapshot controller", store.ErrSnapshotCorrupt)
}

// beginCoreTransaction rechecks live PID identity under the config lock and
// uses the common W1 writer to retain any outstanding endpoint reservations.
func (s *Server) beginCoreTransaction(ctx context.Context, operation, mode string, work *activation, target rollbackTarget, stage bool) (store.ApplyTransaction, error) {
	var zero store.ApplyTransaction
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return zero, err
	}
	defer lock.Close()
	if work.runtime != nil {
		fd, err := core.OpenManagedPidfd(ctx, *work.runtime)
		switch {
		case core.IsStaleProcess(err):
			work.runtime, work.controllerConfirmed = nil, false
		case errors.Is(err, core.ErrIdentityUnverified):
			return zero, identityUnverifiedError()
		case err != nil:
			return zero, err
		default:
			unix.Close(fd)
		}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	bundle := target.bundle
	if mode != "stop" {
		if err := s.checkSnapshotBreakers(bundle.Manifest); err != nil {
			return zero, err
		}
	}
	if target.restore != nil {
		if s.gate != nil {
			if err := s.gate.CheckRestoreLeases(bundle.Manifest); err != nil {
				return zero, err
			}
		}
		if err := s.checkRestoreReferences(lock, bundle, *target.restore, &target); err != nil {
			return zero, err
		}
		if err := checkRestorePorts(ctx, work, bundle.Manifest); err != nil {
			return zero, err
		}
	}
	provID := target.provenanceID
	if stage && provID != "" {
		existingProv, err := store.ReadProvenance(s.state, provID)
		if err != nil {
			return zero, fmt.Errorf("read restart provenance: %w", err)
		}
		existingProv.SnapshotID = bundle.Manifest.SnapshotID
		provID, err = store.StageProvenance(s.state, existingProv)
		if err != nil {
			return zero, err
		}
	}
	tx, err := s.newApplyTx(bundle.Manifest, provID, mode, work, target.identity)
	if err != nil {
		return zero, err
	}
	tx.Operation = operation
	tx.RetainedRestore = target.restore != nil
	if mode == "stop" {
		tx.CandidateConfigPath = ""
	}
	if err := lock.CommitStateOwner(s.daemonLock); err != nil {
		return zero, err
	}
	if stage {
		if err := store.StageSnapshot(s.state, tx.TxID, bundle.Manifest, bundle.YAML); err != nil {
			return zero, err
		}
	}
	if err := s.beginTransaction(&tx); err != nil {
		return zero, err
	}
	return tx, nil
}

func (s *Server) activateManagedCore(ctx context.Context, operation, mode string, work *activation, target rollbackTarget, retained bool, previous *string) (any, error) {
	bundle := target.bundle
	release, err := s.fenceCoreBind(ctx, bundle.Manifest, target.restore != nil)
	if err != nil {
		return nil, err
	}
	defer release()
	stage := previous != nil && bundle.Manifest.SnapshotID != *previous
	tx, err := s.beginCoreTransaction(ctx, operation, mode, work, target, stage)
	if err != nil {
		return nil, err
	}
	defer s.advanceEpoch()
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	if s.opts.afterWAL != nil {
		s.opts.afterWAL(settlement)
	}
	if mode == "restart" {
		err = s.stopAndDrain(settlement, work)
	}
	// Serialize the launch and publication of retained snapshots with
	// breaker writers. Recheck after the WAL and drain, then after verifying.
	if target.restore != nil {
		s.guardrailMu.Lock()
		if err == nil {
			err = s.checkRestoreLimits(bundle.Manifest)
		}
	}
	if err == nil {
		err = s.launch(settlement, tx, work, target.binary, bundle)
	}
	if err == nil {
		err = s.verifyActivation(settlement, tx, work, bundle, true)
	}
	if err == nil && retained {
		err = verifyRetiredReservations(settlement, tx, bundle.Manifest)
	}
	if target.restore != nil {
		if err == nil {
			err = s.checkRestoreLimits(bundle.Manifest)
		}
		if err != nil {
			s.guardrailMu.Unlock()
		} else {
			defer s.guardrailMu.Unlock()
		}
	}
	var result applyResult
	if err != nil {
		result, err = s.rollbackOrIsolate(settlement, tx, false, work, err, retained, nil)
	} else {
		next := healthyState(s.current, bundle.Manifest, tx.CandidateProvenanceID)
		if target.restore != nil {
			next.UserspaceOutbound = target.restore.UserspaceOutbound
		}
		priorOutbound := s.current.UserspaceOutbound
		result, err = s.finishTransaction(tx, next, work, "applied", false, nil)
		if err == nil && target.restore != nil && s.gate != nil {
			s.gate.RebindRestoredOutbound(priorOutbound)
		}
	}
	if err != nil {
		return nil, err
	}
	if result.record.Error != nil {
		return nil, result.record.Error
	}
	action := "started"
	if mode == "restart" {
		action = "restarted"
	}
	response := lifecycleResult(action, result)
	response.PreviousSnapshot = previous
	return response, nil
}

type coreStopResult struct {
	Action          string                 `json:"action"`
	StoppedPID      *int                   `json:"stopped_pid"`
	Generation      uint64                 `json:"generation"`
	ClosedListeners []store.ClosedListener `json:"closed_listeners"`
	LogSinkDrained  bool                   `json:"log_sink_drained"`
	LKGSnapshotID   *string                `json:"lkg_snapshot_id"`
}

func (s *Server) stopManagedCore(ctx context.Context) (any, error) {
	retained, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return nil, txWriteError(err)
	}
	work, err := s.inspectLifecycleCore(ctx)
	if err != nil {
		return nil, err
	}
	result := coreStopResult{
		Action: "noop", ClosedListeners: []store.ClosedListener{},
		LKGSnapshotID: nullable(s.current.LKGSnapshotID), Generation: s.current.Generation,
	}
	var drainErr error
	if work.runtime == nil && retained == nil {
		drainCtx, cancel := context.WithTimeout(ctx, s.opts.SettlementTimeout)
		result.LogSinkDrained, drainErr = s.waitLogSinkDrained(drainCtx)
		cancel()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch {
		case drainErr != nil && !errors.Is(drainErr, core.ErrLogSinkDrainTimeout) && !errors.Is(drainErr, core.ErrLogSinkStateRead):
			return nil, drainErr
		case drainErr == nil:
			if err := s.clearStoppedCore(nil); err != nil {
				return nil, err
			}
			if s.current.CoreHealth != "stopped" {
				if err := s.passiveUpdate(unavailableState(s.current, "stopped", "core_stopped")); err != nil {
					return nil, err
				}
				result.Generation = s.current.Generation
			}
			return result, nil
		}
	}
	tx, err := s.beginCoreTransaction(ctx, "core_stop", "stop", work, rollbackTarget{}, false)
	if err != nil {
		return nil, err
	}
	defer s.advanceEpoch()
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	if s.opts.afterWAL != nil {
		s.opts.afterWAL(settlement)
	}
	if work.runtime != nil {
		result.Action, result.StoppedPID = "stopped", &work.runtime.PID
	}
	settled, err := s.settleCoreStop(settlement, tx, work, retained, drainErr)
	if err != nil {
		return nil, err
	}
	if settled.record.Error != nil {
		return nil, settled.record.Error
	}
	result.Generation, result.LogSinkDrained = settled.Generation, work.logSinkDrained
	result.ClosedListeners = append(result.ClosedListeners, settled.record.ClosedListeners...)
	return result, nil
}

func (s *Server) settleCoreStop(ctx context.Context, tx store.ApplyTransaction, work *activation, retained *store.ApplyTransaction, err error) (applyResult, error) {
	hadPID := work.runtime != nil
	if err == nil {
		err = s.stopAndDrain(ctx, work)
	}
	switch {
	case errors.Is(err, core.ErrIdentityUnverified):
		return s.unverifiedTx(tx, work, false, "identity_unverified", "")
	case err != nil:
		return s.unverifiedDrain(tx, work, false, err, "")
	}
	// An explicit stop acknowledges a previously identified foreign port
	// conflict once Hoopa has no live PID and the sink lock is released.
	acceptForeign := !hadPID && retained != nil && retained.BlockingReason == "unverified_tx_port_conflict"
	endpoints := allEndpoints(tx)
	released := make([]store.Endpoint, 0, len(endpoints))
	for _, endpoint := range endpoints {
		busy, err := busyEndpoint(ctx, []store.Endpoint{endpoint}, false)
		if err != nil {
			return s.unverifiedTx(tx, work, false, "isolation_unverified", "")
		}
		if busy && !acceptForeign {
			return s.unverifiedTx(tx, work, false, endpointConflictReason(hadPID), "")
		}
		if !busy {
			released = append(released, endpoint)
		}
	}
	work.closed = closedListeners(released)
	return s.finishStopped(tx, work, false, "core_stopped", "")
}

func (s *Server) handleCoreLogs(w http.ResponseWriter, r *http.Request) {
	q, err := parseLogQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, err)
		return
	}
	if q.mode == "direct_errors" {
		summaries, err := core.ReadDirectDialErrors(s.state, q.lines, q.top)
		prepareResponse(map[string]any{"direct_errors": summaries, "lines_scanned": q.lines}, err).write(w)
		return
	}
	if !q.follow {
		logs, err := core.ReadLogsFiltered(s.state, q.lines, q.filter)
		prepareResponse(map[string]any{"lines": logs}, err).write(w)
		return
	}
	if s.shutdown.streamCtx.Err() != nil {
		writeError(w, daemonStopping())
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.shutdown.streamCtx, cancel)
	defer stop()
	follower, err := core.OpenLogFollowerFiltered(ctx, s.state, q.lines, q.filter)
	if err != nil {
		prepareResponse(nil, err).write(w)
		return
	}
	defer follower.Close()
	w.Header().Set("Content-Type", "application/x-ndjson")
	response := http.NewResponseController(w)
	_ = response.SetWriteDeadline(time.Now().Add(time.Second))
	if err := response.Flush(); err != nil {
		return
	}
	_ = response.SetWriteDeadline(time.Time{})
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	writeEvent := func(event map[string]any) error {
		_ = response.SetWriteDeadline(time.Now().Add(time.Second))
		defer func() { _ = response.SetWriteDeadline(time.Time{}) }()
		if err := encoder.Encode(event); err != nil {
			return err
		}
		return response.Flush()
	}
	err = follower.Follow(ctx, func(line string) error {
		return writeEvent(map[string]any{"schema_version": store.SchemaVersion, "type": "log", "line": line})
	})
	if err != nil && ctx.Err() == nil && s.shutdown.streamCtx.Err() == nil &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		_ = writeEvent(map[string]any{"schema_version": store.SchemaVersion, "type": "error", "error": controlError(err)})
	}
}

type logQuery struct {
	lines  int
	follow bool
	mode   string
	top    int
	filter core.LogFilter
}

func parseLogQuery(raw string) (logQuery, error) {
	query, err := url.ParseQuery(raw)
	invalid := store.ControlError("invalid_request", "Expected lines=1..5000, follow=true|false, optional level=debug|info|warning|error, match, mode=direct_errors, top=1..200", nil)
	if err != nil {
		return logQuery{}, invalid
	}
	out := logQuery{lines: core.DefaultLogLines, top: core.DefaultDirectErrorTop}
	linesSet := false
	for key, values := range query {
		if len(values) != 1 {
			return logQuery{}, invalid
		}
		switch key {
		case "lines":
			out.lines, err = strconv.Atoi(values[0])
			if err != nil || out.lines < 1 || out.lines > core.MaxLogLines {
				return logQuery{}, invalid
			}
			linesSet = true
		case "follow":
			switch values[0] {
			case "true":
				out.follow = true
			case "false":
			default:
				return logQuery{}, invalid
			}
		case "level":
			level, err := core.ParseLogLevel(values[0])
			if err != nil {
				return logQuery{}, invalid
			}
			out.filter.MinLevel = level
		case "match":
			if len(values[0]) > 256 {
				return logQuery{}, invalid
			}
			out.filter.Match = values[0]
		case "mode":
			if values[0] != "direct_errors" {
				return logQuery{}, invalid
			}
			out.mode = values[0]
		case "top":
			out.top, err = strconv.Atoi(values[0])
			if err != nil || out.top < 1 || out.top > core.MaxDirectErrorTop {
				return logQuery{}, invalid
			}
		default:
			return logQuery{}, invalid
		}
	}
	if out.mode == "direct_errors" {
		if out.follow || out.filter.MinLevel != "" || out.filter.Match != "" {
			return logQuery{}, invalid
		}
		if !linesSet {
			out.lines = core.DefaultDirectErrorLines
		}
	}
	return out, nil
}
