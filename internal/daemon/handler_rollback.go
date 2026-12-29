package daemon

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func (s *Server) handleApplyLast(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s.runtimeMu.Lock()
	if !s.applyLastSyncPending() {
		tx, err := store.ReadApplyTransaction(s.state)
		if err != nil || tx == nil {
			var data any
			switch {
			case err != nil:
				err = txDiskError(err, "tx_finalization_failed")
			case ctx.Err() != nil && s.shutdown.preflightCtx.Err() == nil:
				err = ctx.Err()
			default:
				data, err = s.readApplyLast(false)
			}
			s.runtimeMu.Unlock()
			prepareResponse(data, err).write(w)
			return
		}
	}
	s.runtimeMu.Unlock()

	// Recovery rechecks the WAL after opening an epoch change and reacquiring runtimeMu.
	s.runtimeResponse(ctx, func(ctx context.Context) (any, error) {
		if err := s.reconcileOrBlockPendingTx(ctx, false); err != nil {
			var info *store.ErrorInfo
			if !errors.As(err, &info) || info.Code != "recovery_required" {
				return nil, err
			}
			// Reconciliation finalized a blocking receipt. Its WAL stays
			// reserved, but the receipt is available to read.
		}
		return s.readApplyLast(false)
	}, func() (any, error) {
		return s.readApplyLast(true)
	}).write(w)
}

func (s *Server) applyLastSyncPending() bool {
	return s.pendingStateDirSync || s.w2DirSyncPendingTxID.Load() != nil ||
		s.receiptSyncPendingTxID.Load() != nil || s.unconfirmedW1TxID != ""
}

func (s *Server) readApplyLast(draining bool) (any, error) {
	var tx *store.ApplyTransaction
	if draining {
		if s.applyLastSyncPending() {
			return nil, daemonStopping()
		}
		var err error
		tx, err = store.ReadApplyTransaction(s.state)
		if err != nil {
			return nil, txWriteError(err)
		}
		if tx != nil && (s.current.CommittedTxID != tx.TxID || tx.State != "isolation_unverified") {
			return nil, daemonStopping()
		}
	}
	record, err := store.ReadApplyLastRecord(s.state)
	if err != nil {
		return nil, txWriteError(err)
	}
	if tx != nil && (record == nil || record.TxID != tx.TxID) {
		return nil, daemonStopping()
	}
	return struct {
		HasRecord bool                   `json:"has_record"`
		Record    *store.ApplyLastRecord `json:"record"`
	}{record != nil, record}, nil
}

type rollbackResult struct {
	AlreadyLKG        bool                   `json:"already_lkg,omitempty"`
	Operation         string                 `json:"operation"`
	Outcome           string                 `json:"outcome"`
	Generation        uint64                 `json:"generation"`
	SnapshotID        string                 `json:"snapshot_id"`
	VerifiedListeners []verifiedListener     `json:"verified_listeners"`
	FallbackNotices   []store.FallbackNotice `json:"fallback_notices"`
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if err := readRequest(r, &struct{}{}); err != nil {
		writeError(w, err)
		return
	}
	s.runtimeResponse(r.Context(), func(ctx context.Context) (any, error) {
		if err := s.reconcileOrBlockPendingTx(ctx, true); err != nil {
			return nil, err
		}
		alreadyLKG := len(s.current.History) != 0 && s.current.CoreHealth == "healthy" && s.current.ActiveSnapshotID == s.current.LKGSnapshotID
		result, err := s.rollback(ctx)
		if err != nil {
			return nil, err
		}
		return rollbackResult{
			AlreadyLKG: alreadyLKG,
			Operation:  result.record.Operation, Outcome: result.record.Outcome,
			Generation: result.Generation, SnapshotID: result.SnapshotID,
			VerifiedListeners: result.VerifiedListeners, FallbackNotices: result.FallbackNotices,
		}, nil
	}, nil).write(w)
}

// rollbackTarget records explicit rollback preflight. A corrupt target keeps
// any verified manifest for reservations when rollback must isolate the core.
type rollbackTarget struct {
	// Only history and automatic cold starts require a fresh check against
	// today's outbound declarations under the final publication lock.
	restore      *store.SnapshotHistoryEntry
	bundle       store.SnapshotBundle
	provenanceID string
	binary       *os.File
	identity     platform.FileIdentity
	mode         string
}

func (s *Server) checkRollbackTarget(ctx context.Context, work *activation) (rollbackTarget, error) {
	var target rollbackTarget
	var err error
	target.bundle, err = s.managedBundle(s.current.LKGSnapshotID)
	if err != nil {
		return target, lkgValidationError(err)
	}
	if err := s.validateSnapshotPorts(target.bundle.Manifest); err != nil {
		return target, err
	}
	hot, err := s.hotCompatible(work, target.bundle.Manifest)
	if err != nil {
		return target, err
	}
	if hot && s.confirmController(ctx, work) == nil {
		if bin, err := core.OpenRunningMihomoBinary(work.runtime.ProcessIdentity); err == nil {
			defer bin.Close()
			if err := s.validateBundle(ctx, bin, target.bundle); err != nil {
				return target, lkgValidationError(err)
			}
			if err := s.checkRollbackLaunch(target.bundle); err != nil {
				return target, err
			}
			target.mode = "reload"
			return target, nil
		}
	}
	target.binary, target.identity, err = s.prepareLKG(ctx, work, target.bundle)
	if err == nil {
		target.mode = "restart"
		if work.runtime == nil {
			target.mode = "start"
		}
	}
	return target, err
}

func (s *Server) rollback(ctx context.Context) (applyResult, error) {
	var zero applyResult
	retained, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return zero, txWriteError(err)
	}
	lkgID := s.current.LKGSnapshotID
	if lkgID == "" {
		info := store.ControlError("no_lkg_snapshot", "No last known good snapshot is available", map[string]any{"starts": 0, "reloads": 0})
		if retained == nil {
			if _, err := s.noChangeRecord(&activation{}, "rollback", "validation_failed", info); err != nil {
				return zero, err
			}
		}
		return zero, info
	}
	work, err := s.inspectCore(ctx)
	if errors.Is(err, core.ErrIdentityUnverified) {
		return zero, identityUnverifiedError()
	}
	if err != nil {
		return zero, err
	}
	if retained != nil && retained.ExecMode != "metadata_only" {
		work.ambiguousMutation = true
	}
	target, err := s.checkRollbackTarget(ctx, work)
	if target.binary != nil {
		defer target.binary.Close()
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if err != nil {
		if !errors.Is(err, store.ErrSnapshotCorrupt) {
			info := controlError(err)
			info.Details = map[string]any{"starts": 0, "reloads": 0}
			return zero, info
		}
		preserve := false
		if retained == nil {
			if s.current.CoreHealth == "stopped" && work.runtime == nil && !s.unreconciledCoreDrift.Load() {
				preserve = true
			} else {
				var healthErr error
				preserve, healthErr = s.liveCoreHealthy(ctx, work)
				if healthErr != nil {
					return zero, healthErr
				}
			}
		}
		if preserve {
			info := store.ControlError("validation_failed", "The last known good snapshot could not be validated", map[string]any{
				"reason": "lkg_snapshot_corrupt",
			})
			if _, err := s.noChangeRecord(work, "rollback", "validation_failed", info); err != nil {
				return zero, err
			}
			return zero, info
		}
	}
	if err == nil {
		release, fenceErr := s.fenceGateBeforeBind(ctx, nil, target.bundle.Manifest, 0, nil, false)
		if fenceErr != nil {
			return zero, fenceErr
		}
		defer release()
	}
	tx, err := s.beginRollback(ctx, work, lkgID, &target)
	if err != nil {
		return zero, err
	}
	defer s.advanceEpoch()
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	if s.opts.afterWAL != nil {
		s.opts.afterWAL(settlement)
	}
	result, err := s.rollbackOrIsolate(settlement, tx, false, work, nil, retained != nil, &target)
	if err == nil && result.record.Error != nil {
		err = result.record.Error
	}
	return result, err
}

func (s *Server) beginRollback(ctx context.Context, work *activation, lkgID string, target *rollbackTarget) (store.ApplyTransaction, error) {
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
	manifest := target.bundle.Manifest
	if target.mode != "" {
		if err := s.checkSnapshotBreakers(manifest); err != nil {
			return zero, err
		}
	}
	manifest.SnapshotID = lkgID
	mode := target.mode
	switch {
	case mode == "":
		mode = "restart" // Reserve the full scope before stopping or isolating.
	case work.runtime == nil:
		if mode == "reload" {
			if err := s.checkRollbackLaunch(target.bundle); err != nil {
				return zero, err
			}
		}
		mode = "start"
	}
	tx, err := s.newApplyTx(manifest, s.current.LKGProvenanceID, mode, work, target.identity)
	if err != nil {
		return zero, err
	}
	tx.Operation = "rollback"
	if err := lock.CommitStateOwner(s.daemonLock); err != nil {
		return zero, err
	}
	if err := s.beginTransaction(&tx); err != nil {
		return zero, err
	}
	return tx, nil
}

func (s *Server) liveCoreHealthy(ctx context.Context, work *activation) (bool, error) {
	if s.current.CoreHealth != "healthy" || work.runtime == nil || s.unreconciledCoreDrift.Load() {
		return false, nil
	}
	if err := s.confirmController(ctx, work); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, nil
	}
	taints, err := s.taintedGroups(work.runtime)
	if err != nil {
		return false, err
	}
	if len(taints) > 0 {
		return false, nil
	}
	for _, r := range s.current.Routes {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if r.Status != "available" {
			return false, nil
		}
		endpoint := store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort}
		owned, err := ownsListener(ctx, work.runtime, endpoint)
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, nil
		}
		if !owned {
			return false, nil
		}
	}
	return true, nil
}

func identityUnverifiedError() *store.ErrorInfo {
	return store.ControlError("isolation_unverified", "The recorded core identity is unresolved", map[string]any{"reason": "identity_unverified"})
}
