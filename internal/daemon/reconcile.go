package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const logSinkStateReadFailed = "log_sink_state_read_failed"

// The daemon must remain available for diagnosis, cleanup and unrelated routes.
func (s *Server) checkLegacyExposure(ctx context.Context) error {
	summary, err := (ring.FilesystemInterlock{}).Check(ctx, s.paths)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return store.ControlError("validation_failed", "Verify legacy Serve cleanup before publishing Ring", map[string]any{"reason": err.Error(), "legacy_exposure": summary, "starts": 0, "reloads": 0})
}

func (s *Server) startup(ctx context.Context) (string, error) {
	listen, err := s.bindConfig(ctx)
	if err != nil {
		return "", err
	}
	return listen, s.reconcileStartup(ctx, nil)
}

// Confirm W2 and promote its Ring stage before a new manager can read the
// previous commit for an automatic baseline launch.
func (s *Server) promoteStartupRingCommit() (bool, error) {
	tx, err := store.ReadApplyTransaction(s.state)
	if err != nil || tx == nil || s.current.CommittedTxID != tx.TxID {
		return false, err
	}
	if err := s.syncState(); err != nil {
		return false, err
	}
	pending, err := s.promoteRingCommit(*tx)
	return pending != nil, err
}

func (s *Server) reconcileStartup(ctx context.Context, ringSettled func()) error {
	s.BeginEpochChange()
	s.runtimeMu.Lock()
	s.adoptingCore = true
	defer func() {
		s.adoptingCore = false
		seq, key := s.nextEpochSeq(), s.outageCoreComponent()
		s.runtimeMu.Unlock()
		s.EndEpochChange("core", seq, key)
	}()

	runtime, err := core.ReadRuntime(s.state)
	if err != nil {
		return err
	}
	if err := s.foldPIDGuards(runtime); err != nil {
		return err
	}
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	tx, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return err
	}
	if tx != nil {
		if s.startupReport != nil {
			// The original transaction owns recovery, especially a pending stop.
			s.startupReport.snapshotID = ""
			s.startupReport.Reason = "transaction_recovery"
		}
		if s.current.CommittedTxID != tx.TxID {
			// Recovery has to confirm the WAL directory sync even after a
			// crash that lost the prior daemon's in-memory durability flags.
			return s.reconcileUncommittedTx(settlement, *tx, true)
		}
		if err := s.syncState(); err != nil {
			return err
		}
		if err := s.finalizeCommittedTx(settlement, *tx); err != nil || tx.State == "isolation_unverified" {
			return err
		}
	}
	if ringSettled != nil {
		ringSettled()
	}
	return s.adoptCore(settlement, runtime)
}

func (s *Server) bindConfig(ctx context.Context) (string, error) {
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return "", err
	}
	defer lock.Close()

	cfg, data, err := lock.LoadConfigBytes(s.opts.Listen)
	if err != nil {
		return "", err
	}
	listen := s.opts.Listen
	if listen == "" {
		listen = cfg.Daemon.Listen
	}
	address, err := store.ParseLoopbackAddrPort(listen)
	if err != nil {
		return "", err
	}
	s.coreBinary = cfg.Core.Binary
	if _, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir); err != nil {
		return "", err
	}
	if _, err := store.ReadApplyTransaction(s.state); err != nil {
		return "", err
	}
	if _, err := core.ReadRuntime(s.state); err != nil {
		return "", err
	}
	if _, err := store.ReadCoreSecret(s.state); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := lock.CommitStateOwner(s.daemonLock); err != nil {
		return "", err
	}
	if data == nil {
		if err := store.WriteConfig(lock.Root(), cfg); err != nil {
			return "", err
		}
	}
	current, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir)
	if err != nil {
		return "", err
	}
	s.publishMemory(current)
	if cfg.Core.Startup == "restore" {
		s.startupReport = planStartup(current)
		// The restore manager is installed after startup. Suppress a Ring cold
		// start here even when its safety store could not be opened.
		if id := s.startupReport.snapshotID; id != "" {
			if bundle, err := s.managedBundle(id); err == nil && compiler.HasRingProxy(bundle.YAML) && s.checkLegacyExposure(ctx) != nil {
				s.startupReport.snapshotID = ""
				s.startupReport.Reason = "legacy_serve_unverified"
			}
		}
	}
	return address.String(), nil
}

func (s *Server) foldPIDGuards(runtime *core.CoreRuntimeState) error {
	taint, err := route.ReadSelectorTaint(s.state)
	if err != nil {
		return err
	}
	var alive bool
	if runtime != nil {
		alive, err = platform.TaintAlive(runtime.CoreIdentity)
		if err != nil {
			return err
		}
	}
	if taint != nil && (!alive || taint.CoreIdentity != runtime.CoreIdentity || len(taint.TaintedGroups) == 0) {
		if err := removeFile(s.state, taintFile); err != nil {
			return err
		}
	}
	var coreID route.CoreIdentity
	if alive {
		coreID = runtime.CoreIdentity
	}
	return s.foldProbeWindow(coreID)
}

func (s *Server) reconcileUncommittedTx(ctx context.Context, tx store.ApplyTransaction, recovered bool) error {
	if err := s.syncState(); err != nil {
		return err
	}
	if err := validateRecoveryTx(tx); err != nil {
		return err
	}
	if err := s.discardStagedRing(); err != nil {
		return err
	}
	s.advanceEpoch()
	defer s.advanceEpoch()

	bootID, err := platform.BootID()
	if err != nil {
		return err
	}
	var counts dispatchCounts
	if !recovered {
		counts = s.txDispatches[tx.TxID]
	}
	if tx.BootID != bootID {
		work := &activation{dispatchCounts: counts}
		if tx.Operation == "core_stop" {
			if tx.State == "committing" && tx.PendingLastRecord != nil {
				work.closed = cloneClosedListeners(tx.PendingLastRecord.ClosedListeners)
			} else {
				var released []store.Endpoint
				for _, endpoint := range allEndpoints(tx) {
					if busy, err := busyEndpoint(ctx, []store.Endpoint{endpoint}, false); err == nil && !busy {
						released = append(released, endpoint)
					}
				}
				work.closed = closedListeners(released)
			}
		}
		_, err := s.finishStopped(tx, work, recovered, "core_stopped", "")
		return err
	}
	work, err := s.inspectCore(ctx)
	work.dispatchCounts = counts
	if errors.Is(err, core.ErrIdentityUnverified) {
		_, err := s.unverifiedTx(tx, work, recovered, "identity_unverified", "")
		return err
	}
	if err != nil {
		return err
	}
	if work.runtime == nil {
		return s.reconcileWithoutPID(ctx, tx, work, recovered)
	}
	if tx.Operation == "core_stop" {
		_, err := s.isolateOrStop(ctx, tx, work, recovered, "core_stopped", "", false)
		return err
	}
	if tx.ExecMode == "metadata_only" {
		var recoveredState store.RuntimeState
		ok, err := s.recoverMetadata(ctx, &tx, work, &recoveredState)
		if err != nil {
			return err
		}
		if ok {
			outcome, info := rollbackOutcome(tx, work)
			_, err := s.finishTransaction(tx, recoveredState, work, outcome, recovered, info)
			return err
		}
	}
	// An uncommitted global operation can have dispatched a signal or a
	// controller call which outlived its original HTTP connection.
	work.ambiguousMutation = true
	_, err = s.rollbackOrIsolate(ctx, tx, recovered, work, nil, true, nil)
	return err
}

func validateRecoveryTx(tx store.ApplyTransaction) error {
	switch tx.Operation {
	case "apply", "rollback", "core_start", "core_restart", "core_stop":
	default:
		return errors.New("invalid apply transaction operation")
	}
	switch tx.ExecMode {
	case "metadata_only", "reload", "start", "restart", "stop":
	default:
		return errors.New("invalid apply transaction execution mode")
	}
	if tx.BootID == "" {
		return errors.New("apply transaction has no boot ID")
	}
	return nil
}

func (s *Server) recoverMetadata(ctx context.Context, tx *store.ApplyTransaction, work *activation, next *store.RuntimeState) (bool, error) {
	taints, err := s.taintedGroups(work.runtime)
	if err != nil || len(taints) != 0 {
		return false, err
	}
	bundle, err := s.managedBundle(s.current.ActiveSnapshotID)
	if err != nil {
		return false, nil
	}
	if err := s.verifyEndpoints(ctx, work, bundle.Manifest, allEndpoints(*tx), false); err != nil {
		return false, nil
	}
	selections, err := readSelections(s.state)
	if err != nil {
		return false, nil
	}
	client, err := s.controller(work.runtime)
	if err != nil {
		return false, nil
	}
	defer client.CloseIdleConnections()
	diverged, uncertain := s.divergedSelections(ctx, client, bundle.Manifest.Routes, selections, bundle.Manifest.Pools)
	if uncertain {
		return false, nil
	}
	widened := sortedUnion(tx.AffectedRoutes, diverged)
	if !equalStrings(tx.AffectedRoutes, widened) {
		tx.AffectedRoutes = widened
		if err := s.updateWALUnderConfigLock(ctx, *tx); err != nil {
			return false, err
		}
	}
	if err := s.replaySelections(ctx, work, bundle.Manifest.Routes, diverged, selections, bundle.Manifest.Pools); err != nil {
		if blocked := s.settlementBlocked(err); blocked != nil {
			return false, blocked
		}
		return false, s.widenTransaction(ctx, tx, "restart", bundle.Manifest, platform.FileIdentity{})
	}
	if err := s.finishSelections(work, selections, bundle.Manifest.Routes, bundle.Manifest.Pools); err != nil {
		return false, s.settlementBlocked(err)
	}
	now := time.Now().UTC()
	*next = s.current
	next.CoreHealth, next.VerifiedAt = "healthy", &now
	next.Routes = routesFromManifest(bundle.Manifest)
	return true, nil
}

func (s *Server) reconcileWithoutPID(ctx context.Context, tx store.ApplyTransaction, work *activation, recovered bool) error {
	if tx.Operation == "core_stop" {
		if _, err := s.waitLogSinkDrained(ctx); err != nil {
			_, err := s.unverifiedDrain(tx, work, recovered, err, "")
			return err
		}
		endpoints := allEndpoints(tx)
		var occupied bool
		for _, endpoint := range endpoints {
			busy, err := busyEndpoint(ctx, []store.Endpoint{endpoint}, false)
			if err != nil {
				_, err := s.unverifiedTx(tx, work, recovered, "isolation_unverified", "")
				return err
			}
			occupied = occupied || busy
		}
		if occupied {
			_, err := s.unverifiedTx(tx, work, recovered, "unverified_tx_port_conflict", "")
			return err
		}
		if tx.State == "committing" && tx.PendingLastRecord != nil {
			work.closed = cloneClosedListeners(tx.PendingLastRecord.ClosedListeners)
		} else {
			work.closed = closedListeners(endpoints)
		}
		_, err := s.finishStopped(tx, work, recovered, "core_stopped", "")
		return err
	}
	detail := ""
	if tx.PriorCoreRunning && tx.PreviousLKGID != "" {
		_, err := s.managedBundle(tx.PreviousLKGID)
		if err == nil {
			if _, err := s.waitLogSinkDrained(ctx); err != nil {
				_, err := s.unverifiedDrain(tx, work, recovered, err, "")
				return err
			}
			_, err := s.rollbackOrIsolate(ctx, tx, recovered, work, nil, true, nil)
			return err
		}
		if !errors.Is(err, store.ErrSnapshotCorrupt) {
			return err
		}
		detail = "lkg_snapshot_corrupt"
	}
	reason := "core_stopped"
	if detail != "" {
		reason = "snapshot_corrupt"
	}
	// Drain takes precedence over endpoint conflicts when there is no live PID.
	_, err := s.isolateOrStop(ctx, tx, work, recovered, reason, detail, false)
	return err
}

func rollbackOutcome(tx store.ApplyTransaction, work *activation) (string, *store.ErrorInfo) {
	switch tx.Operation {
	case "core_start":
		return "applied", nil
	case "rollback":
		return "rolled_back", nil
	default:
		return "rolled_back", store.ControlError("apply_rolled_back", "Activation failed and the last known good configuration was restored", map[string]any{
			"starts": work.starts, "reloads": work.reloads,
		})
	}
}

func (s *Server) rollbackOrIsolate(ctx context.Context, tx store.ApplyTransaction, recovered bool, work *activation, cause error, requireFullRelease bool, prechecked *rollbackTarget) (applyResult, error) {
	if errors.Is(cause, core.ErrIdentityUnverified) {
		return s.unverifiedTx(tx, work, recovered, "identity_unverified", "")
	}
	if errors.Is(cause, core.ErrLogSinkDrainTimeout) || errors.Is(cause, core.ErrLogSinkStateRead) {
		return s.unverifiedDrain(tx, work, recovered, cause, "")
	}
	if err := s.settlementBlocked(cause); err != nil {
		return applyResult{}, err
	}
	// A cold restore already tried this exact LKG. A history restore
	// requested while stopped must not start a different snapshot either.
	// Use the WAL flag even when the candidate survived a daemon crash.
	if tx.RetainedRestore && !tx.PriorCoreRunning {
		return s.isolateOrStop(ctx, tx, work, recovered, "core_stopped", "", false)
	}
	detail := ""
	var target rollbackTarget
	if prechecked != nil {
		if prechecked.mode != "" {
			target = *prechecked
		} else {
			detail = "lkg_snapshot_corrupt"
		}
	} else if tx.PreviousLKGID != "" {
		var err error
		target.bundle, err = s.managedBundle(tx.PreviousLKGID)
		if err != nil {
			if !errors.Is(err, store.ErrSnapshotCorrupt) {
				return applyResult{}, err
			}
			detail = "lkg_snapshot_corrupt"
		}
	}
	lkg := target.bundle
	if lkg.Manifest.SnapshotID != "" {
		if compiler.HasRingProxy(lkg.YAML) && s.checkLegacyExposure(ctx) != nil {
			return s.isolateOrStop(ctx, tx, work, recovered, "core_stopped", "legacy_serve_unverified", false)
		}
		if tx.RetainedRestore {
			entry := store.SnapshotHistoryEntry{SnapshotID: tx.PreviousLKGID, ProvenanceID: tx.PreviousLKGProvenanceID, UserspaceOutbound: s.current.UserspaceOutbound}
			lock, err := s.paths.LockConfigContext(ctx, false)
			if err == nil {
				err = s.checkRestoreReferences(lock, lkg, entry, nil)
				lock.Close()
			}
			if err != nil {
				return s.isolateOrStop(ctx, tx, work, recovered, "core_stopped", "restore_references_changed", false)
			}
		}
		// Automatic rollback and WAL replay bypass beginRollback. A breaker
		// may also have tripped since the original activation was prepared.
		s.guardrailMu.Lock()
		defer s.guardrailMu.Unlock()
		if err := s.checkSnapshotBreakers(lkg.Manifest); err != nil {
			return s.isolateOrStop(ctx, tx, work, recovered, "core_stopped", "breaker_restore_conflict", false)
		}
		hot, err := s.hotCompatible(work, lkg.Manifest)
		if err == nil && hot && (prechecked == nil || target.mode == "reload") {
			if prechecked == nil {
				var bin *os.File
				bin, err = core.OpenRunningMihomoBinary(work.runtime.ProcessIdentity)
				if err == nil {
					err = s.validateBundle(ctx, bin, lkg)
					bin.Close()
				}
			}
			if err == nil {
				if err := s.widenTransaction(ctx, &tx, "reload", lkg.Manifest, platform.FileIdentity{}); err != nil {
					return applyResult{}, err
				}
				err = s.reload(ctx, tx.TxID, work, lkg.Manifest.SnapshotID, lkg.YAML)
				if err == nil {
					err = s.verifyActivation(ctx, tx, work, lkg, false)
				}
				if err == nil && requireFullRelease {
					err = verifyRetiredReservations(ctx, tx, lkg.Manifest)
				}
				if err == nil {
					outcome, info := rollbackOutcome(tx, work)
					return s.finishTransaction(tx, healthyState(s.current, lkg.Manifest, tx.PreviousLKGProvenanceID), work, outcome, recovered, info)
				}
				if errors.Is(err, core.ErrIdentityUnverified) {
					return s.unverifiedTx(tx, work, recovered, "identity_unverified", "")
				}
				if err := s.settlementBlocked(err); err != nil {
					return applyResult{}, err
				}
			}
		}
		// A hot rollback can fail even after HTTP 204 (for example, an
		// existing listener's port changed). Attempt one new PID restore.
		knownPID := work.runtime != nil
		err = s.restartLKG(ctx, &tx, work, target, requireFullRelease)
		if err == nil {
			outcome, info := rollbackOutcome(tx, work)
			return s.finishTransaction(tx, healthyState(s.current, lkg.Manifest, tx.PreviousLKGProvenanceID), work, outcome, recovered, info)
		}
		if errors.Is(err, core.ErrIdentityUnverified) {
			return s.unverifiedTx(tx, work, recovered, "identity_unverified", "")
		}
		if problem := s.settlementBlocked(err); problem != nil {
			return applyResult{}, problem
		}
		if errors.Is(err, core.ErrLogSinkDrainTimeout) || errors.Is(err, core.ErrLogSinkStateRead) {
			return s.unverifiedDrain(tx, work, recovered, err, detail)
		}
		if errors.Is(err, errEndpointReleaseUnverified) {
			return s.unverifiedTx(tx, work, recovered, "isolation_unverified", detail)
		}
		if errors.Is(err, errEndpointStillBusy) {
			return s.unverifiedTx(tx, work, recovered, endpointConflictReason(knownPID), detail)
		}
	}

	allowLiveIsolation := false
	if lkg.Manifest.SnapshotID != "" {
		allowLiveIsolation, _ = s.hotCompatible(work, lkg.Manifest)
	} else if detail == "lkg_snapshot_corrupt" && !recovered {
		// For live failures the candidate may still establish the current
		// PID's compatible GeoData and controller even if the LKG is corrupt.
		if candidate, err := s.managedBundle(tx.CandidateSnapshotID); err == nil {
			allowLiveIsolation, _ = s.hotCompatible(work, candidate.Manifest)
		} else if prechecked != nil && work.runtime != nil {
			// An explicit rollback of a corrupt snapshot can still remove
			// listeners without changing the running controller or GeoData.
			allowLiveIsolation, _ = s.hotCompatible(work, store.RuntimeSnapshot{
				ControllerListen: work.runtime.ControllerListen, GeoDataDigests: work.runtime.LoadedGeoDataDigests,
				RuleSetDigests: work.runtime.LoadedRuleSetDigests,
			})
		}
	}
	if allowLiveIsolation && !work.controllerConfirmed {
		allowLiveIsolation = s.confirmController(ctx, work) == nil
	}
	reason := "core_stopped"
	if detail != "" && work.runtime == nil {
		reason = "snapshot_corrupt"
	}
	return s.isolateOrStop(ctx, tx, work, recovered, reason, detail, allowLiveIsolation)
}

func verifyRetiredReservations(ctx context.Context, tx store.ApplyTransaction, restored store.RuntimeSnapshot) error {
	restoredEndpoints := manifestEndpoints(restored)
	var retired []store.Endpoint
	for _, ep := range allEndpoints(tx) {
		if !containsAddress(restoredEndpoints, ep) {
			retired = append(retired, ep)
		}
	}
	busy, err := busyEndpoint(ctx, retired, false)
	if err != nil {
		return fmt.Errorf("%w: %w", errEndpointReleaseUnverified, err)
	}
	if busy {
		return errEndpointStillBusy
	}
	return nil
}

func endpointConflictReason(knownPID bool) string {
	if knownPID {
		return "isolation_unverified"
	}
	return "unverified_tx_port_conflict"
}

func (s *Server) settlementBlocked(cause error) error {
	var writeErr *transactionUpdateError
	if errors.As(cause, &writeErr) {
		return cause
	}
	if s.pendingStateDirSync {
		s.markDrift()
		var info *store.ErrorInfo
		if errors.As(cause, &info) {
			return info
		}
		return txDiskError(errors.New("state directory durability could not be confirmed"), "tx_commit_durability_unconfirmed")
	}
	return nil
}

func (s *Server) unverifiedDrain(tx store.ApplyTransaction, work *activation, recovered bool, err error, detail string) (applyResult, error) {
	stateReadFailed := errors.Is(err, core.ErrLogSinkStateRead)
	if stateReadFailed {
		detail = logSinkStateReadFailed
	}
	result, settleErr := s.unverifiedTx(tx, work, recovered, "isolation_unverified", detail)
	if settleErr == nil && stateReadFailed && !recovered {
		settleErr = txDiskError(err, logSinkStateReadFailed)
	}
	return result, settleErr
}

func (s *Server) isolateOrStop(ctx context.Context, tx store.ApplyTransaction, work *activation, recovered bool, reason, detail string, allowLiveIsolation bool) (applyResult, error) {
	if allowLiveIsolation && work.runtime != nil && work.controllerConfirmed && !work.ambiguousMutation &&
		work.runtime.LoadedGeoDataDigests != nil {
		if err := s.widenTransaction(ctx, &tx, "reload", store.RuntimeSnapshot{}, platform.FileIdentity{}); err != nil {
			return applyResult{}, err
		}
		if err := s.isolateController(ctx, tx, work); err == nil {
			work.closed = closedListeners(allEndpoints(tx))
			work.notices = nil
			next := unavailableState(s.current, "isolated", "rollback_failed_isolated")
			info := failureOutcome(work, detail)
			return s.finishTransaction(tx, next, work, "failed_unrecovered", recovered, info)
		}
	}
	mode := "restart"
	if tx.Operation == "core_stop" {
		mode = "stop"
	}
	if work.runtime != nil {
		if err := s.widenTransaction(ctx, &tx, mode, store.RuntimeSnapshot{}, platform.FileIdentity{}); err != nil {
			return applyResult{}, err
		}
	}
	knownPID := work.runtime != nil
	err := s.stopAndDrain(ctx, work)
	if errors.Is(err, core.ErrIdentityUnverified) {
		return s.unverifiedTx(tx, work, recovered, "identity_unverified", detail)
	}
	if err != nil {
		return s.unverifiedDrain(tx, work, recovered, err, detail)
	}
	busy, err := busyEndpoint(ctx, allEndpoints(tx), false)
	if err != nil {
		return s.unverifiedTx(tx, work, recovered, "isolation_unverified", detail)
	}
	if busy {
		return s.unverifiedTx(tx, work, recovered, endpointConflictReason(knownPID), detail)
	}
	work.closed = closedListeners(allEndpoints(tx))
	return s.finishStopped(tx, work, recovered, reason, detail)
}

func failureOutcome(work *activation, detail string) *store.ErrorInfo {
	details := map[string]any{"starts": work.starts, "reloads": work.reloads}
	if detail != "" {
		details["reason"] = detail
	}
	return store.ControlError("apply_failed_unrecovered", "Activation failed and managed listeners were isolated", details)
}

func (s *Server) finishStopped(tx store.ApplyTransaction, work *activation, recovered bool, reason, detail string) (applyResult, error) {
	next := s.current
	if next.ActiveSnapshotID != tx.PreviousLKGID {
		if bundle, err := s.managedBundle(tx.PreviousLKGID); err == nil {
			next.Routes = routesFromManifest(bundle.Manifest)
		}
	}
	next.ActiveSnapshotID, next.LKGSnapshotID = tx.PreviousLKGID, tx.PreviousLKGID
	next.ActiveProvenanceID, next.LKGProvenanceID = tx.PreviousLKGProvenanceID, tx.PreviousLKGProvenanceID
	next.VerifiedAt = next.LKGVerifiedAt
	if next.ActiveSnapshotID == "" {
		next.VerifiedAt, next.LKGVerifiedAt = nil, nil
	}
	next = unavailableState(next, "stopped", reason)
	if tx.Operation == "core_stop" {
		return s.finishTransaction(tx, next, work, "applied", recovered, nil)
	}
	work.notices = nil
	return s.finishTransaction(tx, next, work, "failed_unrecovered", recovered, failureOutcome(work, detail))
}

func (s *Server) adoptCore(ctx context.Context, runtime *core.CoreRuntimeState) error {
	if runtime == nil {
		return s.passiveUpdate(unavailableState(s.current, "stopped", "core_stopped"))
	}
	fd, err := platform.OpenProcessHandle(runtime.ProcessIdentity)
	if core.IsStaleProcess(err) {
		if err := s.clearStoppedCore(nil); err != nil {
			return err
		}
		return s.passiveUpdate(unavailableState(s.current, "stopped", "core_stopped"))
	}
	if err != nil {
		return err
	}
	fd.Close()

	work := &activation{runtime: runtime, executablePath: runtime.ExePath}
	if err := s.confirmController(ctx, work); err != nil {
		return s.passiveUpdate(unavailableState(s.current, "degraded", "controller_unresponsive"))
	}
	if s.current.CoreHealth == "isolated" {
		isolated := true
		for _, endpoint := range s.priorEndpoints(nil) {
			owned, err := ownsListener(ctx, runtime, endpoint)
			if err != nil || owned {
				isolated = false
				break
			}
		}
		if isolated {
			return s.passiveUpdate(s.current)
		}
	}
	bundle, err := s.managedBundle(s.current.ActiveSnapshotID)
	if err != nil {
		return s.passiveUpdate(unavailableState(s.current, "degraded", "snapshot_corrupt"))
	}
	if compiler.HasRingProxy(bundle.YAML) && s.checkLegacyExposure(ctx) != nil {
		return s.passiveUpdate(unavailableState(s.current, "degraded", "legacy_serve_unverified"))
	}
	return s.adoptRoutes(ctx, work, bundle)
}

func (s *Server) adoptRoutes(ctx context.Context, work *activation, bundle store.SnapshotBundle) error {
	routes := bundle.Manifest.Routes
	next := s.current
	next.Routes = routesFromManifest(bundle.Manifest)
	next.CoreHealth = "healthy"
	var missingListeners []string
	for _, r := range routes {
		owned, err := ownsListener(ctx, work.runtime, store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort})
		if err != nil || !owned {
			missingListeners = append(missingListeners, r.Name)
			markRouteUnavailable(&next, r.Name, "listener_missing")
		}
	}

	taints, err := s.taintedGroups(work.runtime)
	if err != nil {
		return err
	}
	selections, err := readSelections(s.state)
	if err != nil {
		return err
	}
	client, err := s.controller(work.runtime)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()

	var taintedRoutes, unreadableUntaintedRoutes, divergedUntaintedRoutes []string
	for _, r := range routes {
		tainted := containsString(taints, r.GroupName)
		if tainted {
			taintedRoutes = append(taintedRoutes, r.Name)
		}
		switch {
		case next.Routes[r.Name].Reason == "listener_missing":
			continue
		case tainted:
			markRouteUnavailable(&next, r.Name, "selection_replay_failed")
		case r.GroupName != "" && !r.EmptyRejected && !r.BreakerTripped:
			group, err := s.readGroup(ctx, client, r.GroupName)
			if err != nil || group.Now == "" {
				unreadableUntaintedRoutes = append(unreadableUntaintedRoutes, r.Name)
				markRouteUnavailable(&next, r.Name, "selection_replay_failed")
			} else if group.Now != selections.expected(r).EffectiveNode {
				divergedUntaintedRoutes = append(divergedUntaintedRoutes, r.Name)
			}
		}
	}
	for _, p := range bundle.Manifest.Pools {
		if p.GroupName == "" || p.EmptyRejected || p.BreakerTripped {
			continue
		}
		if containsString(taints, p.GroupName) {
			next.CoreHealth = "degraded"
			continue
		}
		group, err := s.readGroup(ctx, client, p.GroupName)
		if err != nil || group.Now == "" {
			next.CoreHealth = "degraded"
		} else if group.Now != selections.expectedPool(p).EffectiveNode {
			divergedUntaintedRoutes = append(divergedUntaintedRoutes, p.Name)
		}
	}
	if len(taints) > 0 {
		next.CoreHealth = "degraded"
	}
	if next.CoreHealth == "healthy" {
		now := time.Now().UTC()
		next.VerifiedAt = &now
	}
	refreshRing := s.needsRingBinding(bundle.Manifest)
	if len(divergedUntaintedRoutes) == 0 && !refreshRing {
		if err := s.finishSelections(work, selections, routes, bundle.Manifest.Pools); err != nil {
			return err
		}
		return s.passiveUpdate(next)
	}

	mode := "metadata_only"
	replay := divergedUntaintedRoutes
	if refreshRing {
		mode = "reload"
		replay = replayableNames(routes, bundle.Manifest.Pools)
	}
	tx, err := s.newApplyTx(bundle.Manifest, s.current.ActiveProvenanceID, mode, work, platform.FileIdentity{})
	if err != nil {
		return err
	}
	tx.AffectedRoutes = sortedUnion(missingListeners, taintedRoutes, unreadableUntaintedRoutes, divergedUntaintedRoutes)
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return err
	}
	err = s.beginTransaction(&tx)
	lock.Close()
	if err != nil {
		// An unconfirmed W1 that could not be removed still reserves these
		// routes. Startup must stop before publishing a passive state.
		if s.unconfirmedW1TxID != "" {
			return err
		}
		for _, name := range divergedUntaintedRoutes {
			markRouteUnavailable(&next, name, "selection_replay_failed")
		}
		next.VerifiedAt = s.current.VerifiedAt
		return s.passiveUpdate(next)
	}
	defer s.advanceEpoch()
	if refreshRing {
		err = s.reload(ctx, tx.TxID, work, bundle.Manifest.SnapshotID, bundle.YAML)
	}
	if err == nil {
		err = s.replaySelections(ctx, work, routes, replay, selections, bundle.Manifest.Pools)
	}
	if err == nil {
		err = s.finishSelections(work, selections, routes, bundle.Manifest.Pools)
	}
	if err != nil {
		if widenErr := s.widenTransaction(ctx, &tx, "restart", bundle.Manifest, platform.FileIdentity{}); widenErr != nil {
			return widenErr
		}
		work.ambiguousMutation = true
		_, err := s.rollbackOrIsolate(ctx, tx, true, work, err, true, nil)
		return err
	}
	_, err = s.finishTransaction(tx, next, work, "noop", true, nil)
	return err
}

func markRouteUnavailable(state *store.RuntimeState, name, reason string) {
	r := state.Routes[name]
	r.Status, r.Reason = "unavailable", reason
	state.Routes[name] = r
	state.CoreHealth = "degraded"
}
