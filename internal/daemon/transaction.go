package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

type applyResult struct {
	Readiness          map[string]store.RouteReadiness `json:"readiness,omitempty"`
	Action             string                          `json:"action"`
	Starts             int                             `json:"starts"`
	Reloads            int                             `json:"reloads"`
	Generation         uint64                          `json:"generation"`
	SnapshotID         string                          `json:"snapshot_id"`
	PreviousSnapshotID string                          `json:"previous_snapshot_id"`
	VerifiedListeners  []verifiedListener              `json:"verified_listeners"`
	SelectionResults   []selectionResult               `json:"selection_results"`
	FallbackNotices    []store.FallbackNotice          `json:"fallback_notices"`

	record store.ApplyLastRecord
	core   coreIdentityView
}

type verifiedListener struct {
	Route         string `json:"route"`
	Protocol      string `json:"protocol"`
	Host          string `json:"host"`
	Port          uint16 `json:"port"`
	ProxyURL      string `json:"proxy_url"`
	VerifiedByPID bool   `json:"verified_by_pid"`
}

func transactionID() (string, error) {
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func sortedUnion(sets ...[]string) []string {
	names := make(map[string]struct{})
	for _, set := range sets {
		for _, name := range set {
			names[name] = struct{}{}
		}
	}
	if len(names) == 0 {
		return nil
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func routeNames(routes []store.SnapshotRoute) []string {
	names := make([]string, 0, len(routes))
	for _, r := range routes {
		names = append(names, r.Name)
	}
	return names
}

func manifestEndpoints(manifest store.RuntimeSnapshot) []store.Endpoint {
	out := make([]store.Endpoint, 0, len(manifest.Routes)+1)
	if addr, err := store.ParseLoopbackAddrPort(manifest.ControllerListen); err == nil {
		out = append(out, store.Endpoint{Protocol: "tcp", Host: addr.Addr().String(), Port: addr.Port(), Role: "controller"})
	}
	for _, r := range manifest.Routes {
		out = append(out, store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort, Role: "route:" + r.Name})
	}
	return out
}

func manifestReservedPorts(manifest store.RuntimeSnapshot) []uint16 {
	var ports []uint16
	for _, ep := range manifestEndpoints(manifest) {
		if ep.Port != 0 {
			ports = append(ports, ep.Port)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	if len(ports) <= 1 {
		return ports
	}
	n := 1
	for _, p := range ports[1:] {
		if p != ports[n-1] {
			ports[n] = p
			n++
		}
	}
	return ports[:n]
}

func (s *Server) priorEndpoints(runtime *core.CoreRuntimeState) []store.Endpoint {
	var out []store.Endpoint
	if runtime != nil {
		out = manifestEndpoints(store.RuntimeSnapshot{ControllerListen: runtime.ControllerListen})
	}
	routeNames := make([]string, 0, len(s.current.Routes))
	for name := range s.current.Routes {
		routeNames = append(routeNames, name)
	}
	sort.Strings(routeNames)
	for _, name := range routeNames {
		r := s.current.Routes[name]
		out = append(out, store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort, Role: "route:" + name})
	}
	return out
}

func unionEndpoints(sets ...[]store.Endpoint) []store.Endpoint {
	var endpoints []store.Endpoint
	seen := make(map[store.Endpoint]bool)
	for _, set := range sets {
		for _, endpoint := range set {
			if !seen[endpoint] {
				seen[endpoint] = true
				endpoints = append(endpoints, endpoint)
			}
		}
	}
	return endpoints
}

func allEndpoints(tx store.ApplyTransaction) []store.Endpoint {
	return unionEndpoints(tx.PriorEndpoints, tx.CandidateEndpoints)
}

func (s *Server) globalRoutes(tx store.ApplyTransaction) []string {
	current := make([]string, 0, len(s.current.Routes))
	for name := range s.current.Routes {
		current = append(current, name)
	}
	return sortedUnion(tx.AffectedRoutes, tx.CandidateRouteNames, current)
}

func (s *Server) newApplyTx(manifest store.RuntimeSnapshot, candidateProvenanceID, mode string, work *activation, binary platform.FileIdentity) (store.ApplyTransaction, error) {
	id, err := transactionID()
	if err != nil {
		return store.ApplyTransaction{}, err
	}
	bootID, err := platform.BootID()
	if err != nil {
		return store.ApplyTransaction{}, err
	}
	tx := store.ApplyTransaction{
		TxID: id, Operation: "apply", ExecMode: mode,
		PreviousLKGID:           s.current.LKGSnapshotID,
		PreviousLKGProvenanceID: s.current.LKGProvenanceID,
		PriorCoreRunning:        work.runtime != nil,
		CandidateSnapshotID:     manifest.SnapshotID,
		CandidateProvenanceID:   candidateProvenanceID,
		CandidateConfigPath:     filepath.Join(s.paths.StateDir, "snapshots", manifest.SnapshotID, "mihomo.yaml"),
		MihomoHomeDir:           filepath.Join(s.paths.StateDir, core.HomeDir), BootID: bootID,
		CandidateRouteNames: routeNames(manifest.Routes), CandidateEndpoints: manifestEndpoints(manifest),
		PriorEndpoints: s.priorEndpoints(work.runtime),
		State:          "applying", StartedAt: time.Now().UTC(),
	}
	if mode == "start" || mode == "restart" {
		tx.ExpectedExeDev, tx.ExpectedExeIno = binary.Dev, binary.Ino
	}
	tx.AffectedRoutes = s.globalRoutes(tx)
	return tx, nil
}

func dirSyncUnconfirmed(err error) bool {
	var syncErr *store.ErrDirSyncUnconfirmed
	return errors.As(err, &syncErr)
}

func (s *Server) noteUnsynced(err error) {
	if dirSyncUnconfirmed(err) {
		s.pendingStateDirSync = true
	}
}

func txDiskError(err error, reason string) error {
	return store.ControlError("internal_error", err.Error(), map[string]any{"reason": reason})
}

func txWriteError(err error) error {
	if dirSyncUnconfirmed(err) {
		return txDiskError(err, "tx_commit_durability_unconfirmed")
	}
	return txDiskError(err, "tx_finalization_failed")
}

type stateFileOperation uint8

const (
	stateWrite stateFileOperation = iota
	stateRemove
	stateSync
)

func (s *Server) stateFileIO(name string, op stateFileOperation, perform func() error) error {
	if s.opts.stateIO != nil {
		return s.opts.stateIO(name, op, perform)
	}
	return perform()
}

func (s *Server) syncState() error {
	return s.stateFileIO(".", stateSync, s.state.Sync)
}

func (s *Server) writeStateJSON(name string, value any) error {
	return s.stateFileIO(name, stateWrite, func() error { return s.state.WriteJSONAtomic(name, value) })
}

func (s *Server) writeTx(tx store.ApplyTransaction) error {
	return s.stateFileIO(store.ApplyTxFile, stateWrite, func() error { return store.WriteApplyTransaction(s.state, tx) })
}

func (s *Server) removeTx() error {
	return s.stateFileIO(store.ApplyTxFile, stateRemove, func() error { return store.RemoveApplyTransaction(s.state) })
}

func (s *Server) writeReceipt(receipt store.ApplyLastRecord) error {
	return s.stateFileIO(store.ApplyLastFile, stateWrite, func() error { return store.WriteApplyLastRecord(s.state, receipt) })
}

func (s *Server) writePendingPub(ev store.PendingPubEvent) error {
	return s.stateFileIO(store.PendingEventsDir+"/pub-"+ev.TxID+".json", stateWrite, func() error {
		return store.WritePendingPubEvent(s.state, ev)
	})
}

func (s *Server) writePendingRollback(ev store.PendingRollbackEvent) error {
	return s.stateFileIO(store.PendingEventsDir+"/rollback-"+ev.TxID+".json", stateWrite, func() error {
		return store.WritePendingRollbackEvent(s.state, ev)
	})
}

// beginTransaction is called under LOCK_EX with an idle core epoch. If a
// new WAL's rename was visible but its dir sync failed, it cannot authorize
// side effects. Compensate under the same lock.
func (s *Server) beginTransaction(tx *store.ApplyTransaction) error {
	prior, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return txWriteError(err)
	}
	if prior != nil {
		if prior.State != "isolation_unverified" || prior.TxID == tx.TxID || s.current.CommittedTxID != prior.TxID {
			return txWriteError(errors.New("previous apply transaction must be settled"))
		}
		tx.CandidateRouteNames = sortedUnion(tx.CandidateRouteNames, prior.CandidateRouteNames)
		tx.AffectedRoutes = sortedUnion(tx.AffectedRoutes, prior.AffectedRoutes, prior.CandidateRouteNames)
		tx.PriorEndpoints = unionEndpoints(tx.PriorEndpoints, prior.PriorEndpoints, prior.CandidateEndpoints)
		if tx.Operation == "core_stop" && prior.Operation == "core_stop" {
			tx.PriorCoreRunning = tx.PriorCoreRunning || prior.PriorCoreRunning
			if !tx.PriorCoreRunning {
				// An earlier retry may have lost the running flag. The retained
				// runtime record still carries the identity for clearStoppedCore.
				record, err := core.ReadRuntime(s.state)
				if err != nil {
					return txWriteError(err)
				}
				tx.PriorCoreRunning = record != nil && record.BootToken() == tx.BootID
			}
		}
	}
	if err := s.writeTx(*tx); err != nil {
		if dirSyncUnconfirmed(err) {
			if prior != nil {
				s.pendingStateDirSync = true
				return txWriteError(err)
			}
			switch cleanup := s.removeTx(); {
			case cleanup == nil:
			case dirSyncUnconfirmed(cleanup):
				s.pendingStateDirSync = true
				return txDiskError(errors.Join(err, cleanup), "tx_cleanup_durability_unconfirmed")
			default:
				s.unconfirmedW1TxID = tx.TxID
				return txDiskError(errors.Join(err, cleanup), "tx_finalization_failed")
			}
		}
		return txWriteError(err)
	}
	s.advanceEpoch()
	return nil
}

type transactionUpdateError struct{ error }

func (e *transactionUpdateError) Unwrap() error { return e.error }

// updateTransaction leaves the prior durable WAL in place on pre-rename
// failures. A visible widened WAL must also be synced before any dispatch.
func (s *Server) updateTransaction(tx store.ApplyTransaction) error {
	err := s.writeTx(tx)
	if err != nil {
		s.noteUnsynced(err)
		s.markDrift()
		return &transactionUpdateError{txWriteError(err)}
	}
	return nil
}

func (s *Server) widenTransaction(ctx context.Context, tx *store.ApplyTransaction, mode string, manifest store.RuntimeSnapshot, binary platform.FileIdentity) error {
	routes := sortedUnion(s.globalRoutes(*tx), routeNames(manifest.Routes))
	names := sortedUnion(tx.CandidateRouteNames, routeNames(manifest.Routes))
	var additional []store.Endpoint
	for _, ep := range manifestEndpoints(manifest) {
		if !containsEndpoint(tx.CandidateEndpoints, ep) {
			additional = append(additional, ep)
		}
	}
	endpoints := unionEndpoints(tx.PriorEndpoints, additional)
	if tx.ExecMode == mode && equalStrings(routes, tx.AffectedRoutes) &&
		equalStrings(names, tx.CandidateRouteNames) && equalEndpoints(endpoints, tx.PriorEndpoints) &&
		(binary.Ino == 0 || (tx.ExpectedExeDev == binary.Dev && tx.ExpectedExeIno == binary.Ino)) {
		return nil
	}
	tx.ExecMode, tx.AffectedRoutes = mode, routes
	tx.PriorEndpoints, tx.CandidateRouteNames = endpoints, names
	if binary.Ino != 0 {
		tx.ExpectedExeDev, tx.ExpectedExeIno = binary.Dev, binary.Ino
	}
	return s.updateWALUnderConfigLock(ctx, *tx)
}

func (s *Server) updateWALUnderConfigLock(ctx context.Context, tx store.ApplyTransaction) error {
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		s.markDrift()
		return &transactionUpdateError{txWriteError(err)}
	}
	defer lock.Close()
	return s.updateTransaction(tx)
}

func (s *Server) recordFor(tx store.ApplyTransaction, next store.RuntimeState, work *activation, outcome string, recovered bool, info *store.ErrorInfo) store.ApplyLastRecord {
	return store.ApplyLastRecord{
		TxID: tx.TxID, Operation: tx.Operation, CompletedAt: time.Now().UTC(),
		RecoveredOnStartup: recovered, Outcome: outcome, Starts: work.starts, Reloads: work.reloads,
		Generation: next.Generation, SnapshotID: next.ActiveSnapshotID, PreviousSnapshotID: tx.PreviousLKGID,
		ClosedListeners: work.closed, FallbackNotices: work.notices, Error: info,
	}
}

func (s *Server) finishTransaction(tx store.ApplyTransaction, next store.RuntimeState, work *activation, outcome string, recovered bool, info *store.ErrorInfo) (applyResult, error) {
	next.Generation = s.current.Generation + 1
	record := s.recordFor(tx, next, work, outcome, recovered, info)
	if tx.Operation == "core_stop" && outcome == "applied" && tx.State == "committing" &&
		tx.PendingLastRecord != nil && !tx.PendingLastRecord.CompletedAt.IsZero() {
		// Recovery keeps the confirmed timestamp already recorded in the WAL.
		record.CompletedAt = tx.PendingLastRecord.CompletedAt
	}
	tx.PendingLastRecord = &record
	if outcome != "isolation_unverified" {
		tx.State, tx.BlockingReason = "committing", ""
	}
	if err := s.updateTransaction(tx); err != nil {
		return applyResult{}, err
	}
	s.invalidateCoreEvidence()
	var stored store.RuntimeState
	err := s.stateFileIO(store.RuntimeStateFile, stateWrite, func() error {
		var err error
		stored, err = store.WriteRuntimeState(s.state, next, tx.TxID)
		return err
	})
	if err != nil && !dirSyncUnconfirmed(err) {
		s.markDrift()
		return applyResult{}, txWriteError(err)
	}
	s.publishMemory(stored)
	delete(s.txDispatches, tx.TxID)
	if err != nil {
		s.w2DirSyncPendingTxID.Store(&tx.TxID)
		return applyResult{}, txWriteError(err)
	}
	ctx, cancel := s.settlement(context.Background())
	defer cancel()
	if err := s.finalizeCommittedTx(ctx, tx); err != nil {
		return applyResult{}, err
	}
	return work.result(record, stored), nil
}

func (s *Server) finalizeCommittedTx(ctx context.Context, tx store.ApplyTransaction) error {
	if tx.PendingLastRecord == nil {
		return txDiskError(errors.New("committed transaction has no pending receipt"), "tx_finalization_failed")
	}
	if pending := s.w2DirSyncPendingTxID.Load(); pending != nil && *pending == tx.TxID {
		if err := s.syncState(); err != nil {
			return txDiskError(err, "tx_commit_durability_unconfirmed")
		}
		s.w2DirSyncPendingTxID.Store(nil)
	}
	if s.current.CoreHealth == "stopped" && tx.State != "isolation_unverified" {
		if err := s.clearStoppedCore(&tx); err != nil {
			s.noteUnsynced(err)
			return txDiskError(err, "tx_finalization_failed")
		}
	}
	if err := s.settleCommittedRing(ctx, tx); err != nil {
		return txDiskError(err, "ring_config_finalization_failed")
	}
	prior, err := store.ReadApplyLastRecord(s.state)
	if err != nil {
		return txDiskError(err, "tx_finalization_failed")
	}
	if prior == nil || prior.TxID != tx.TxID {
		if err := s.writeReceipt(*tx.PendingLastRecord); err != nil {
			s.noteUnsynced(err)
			return txDiskError(err, "tx_finalization_failed")
		}
	}
	receipt, err := s.state.OpenFile(store.ApplyLastFile, os.O_RDONLY)
	if err != nil {
		return txDiskError(err, "tx_finalization_failed")
	}
	err = errors.Join(s.stateFileIO(store.ApplyLastFile, stateSync, receipt.Sync), receipt.Close(), s.syncState())
	if err != nil {
		id := tx.TxID
		s.receiptSyncPendingTxID.Store(&id)
		return txDiskError(err, "tx_finalization_failed")
	}
	s.receiptSyncPendingTxID.Store(nil)
	if tx.State == "isolation_unverified" {
		return nil
	}
	// Durably write v0.2 publication provenance & automatic rollback handoffs
	// BEFORE (W3) unlinking apply-tx.json so a crash or I/O error here preserves
	// apply-tx.json for deterministic retry even when apply-last.json already exists.
	if s.current.CoreHealth == "healthy" && s.current.ActiveSnapshotID != "" &&
		tx.PendingLastRecord.Outcome != "noop" && tx.Operation != "core_stop" {
		pubEv := store.PendingPubEvent{
			TxID:            tx.TxID,
			Operation:       tx.Operation,
			Generation:      tx.PendingLastRecord.Generation,
			SnapshotID:      s.current.ActiveSnapshotID,
			ProvenanceID:    s.current.ActiveProvenanceID,
			ProvenanceKnown: s.current.ActiveProvenanceID != "",
			PublishedAt:     tx.PendingLastRecord.CompletedAt,
		}
		if err := s.writePendingPub(pubEv); err != nil {
			s.noteUnsynced(err)
			return txDiskError(err, "tx_finalization_failed")
		}
	}
	if (tx.Operation == "apply" || tx.Operation == "core_restart") && tx.PendingLastRecord.Outcome == "rolled_back" {
		rbEv := store.PendingRollbackEvent{
			TxID:               tx.TxID,
			Operation:          tx.Operation,
			Outcome:            tx.PendingLastRecord.Outcome,
			RecoveredOnStartup: tx.PendingLastRecord.RecoveredOnStartup,
			Generation:         tx.PendingLastRecord.Generation,
			SnapshotID:         tx.PendingLastRecord.SnapshotID,
			PreviousSnapshotID: tx.PendingLastRecord.PreviousSnapshotID,
			CompletedAt:        tx.PendingLastRecord.CompletedAt,
			Error:              tx.PendingLastRecord.Error,
		}
		if err := s.writePendingRollback(rbEv); err != nil {
			s.noteUnsynced(err)
			return txDiskError(err, "tx_finalization_failed")
		}
	}
	if err := s.removeTx(); err != nil {
		s.noteUnsynced(err)
		if dirSyncUnconfirmed(err) {
			return txDiskError(err, "tx_cleanup_durability_unconfirmed")
		}
		return txDiskError(err, "tx_finalization_failed")
	}
	// The Ring handoff is needed until W3 is durable. A leftover handoff
	// has no authority without its matching transaction.
	_ = removeFile(s.state, ringApplyFile)
	s.refreshServiceCoreReadyLocked(ctx)
	return nil
}

const (
	ringApplyFile   = "ring-config-apply.json"
	ringCommitStage = "ring/config_commit.pending.json"
	ringCommitFile  = "ring/config_commit.json"
)

// Retain the validated declaration until W3 so recovery can install exactly
// what W2 authorized even if ring.yaml was edited after the CAS.
type ringApplySettlement struct {
	Receipt  ring.ConfigCommitReceipt `json:"receipt"`
	Config   store.RingConfiguration  `json:"config"`
	Reserved []uint16                 `json:"reserved"`
}

// A WAL without W2 may restore an LKG, including a core_start that reports
// success for the restored core. Its abandoned Ring stage must stay ineligible.
func (s *Server) discardStagedRing() error {
	dir, err := s.state.OpenDir("ring")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	return removeFile(dir, filepath.Base(ringCommitStage))
}

func (s *Server) releasePendingRingApply() {
	if release := s.pendingRingApplyRelease; release != nil {
		s.pendingRingApplyRelease = nil
		release()
	}
}

func (s *Server) promoteRingCommit(tx store.ApplyTransaction) (*ringApplySettlement, error) {
	if tx.State != "committing" || tx.PendingLastRecord == nil || tx.PendingLastRecord.Outcome != "applied" ||
		tx.PendingLastRecord.Error != nil || (tx.Operation != "apply" && tx.Operation != "core_start") {
		return nil, nil
	}
	var pending ringApplySettlement
	if err := s.state.ReadJSON(ringApplyFile, &pending); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	matching := pending.Receipt.TxID == tx.TxID
	if matching && (pending.Receipt.Revision == 0 || pending.Receipt.Digest != store.RingConfigDigest(pending.Config)) {
		return nil, store.ErrRingStateUnsafe
	}
	if err := s.stateFileIO(ringCommitFile, stateWrite, func() error {
		return store.FinalizeRingCommit(s.state, tx)
	}); err != nil {
		if matching && dirSyncUnconfirmed(err) && s.ring != nil {
			_ = s.ring.ReconcileCommittedArmedTemplate(pending.Config)
		}
		return nil, err
	}
	if !matching {
		return nil, nil
	}
	return &pending, nil
}

func (s *Server) settleCommittedRing(ctx context.Context, tx store.ApplyTransaction) error {
	pending, err := s.promoteRingCommit(tx)
	if err != nil || pending == nil {
		return err
	}
	if s.ring == nil {
		return store.ErrRingStateUnsafe
	}
	err = s.installRingConfig(ctx, pending.Config, pending.Reserved, pending.Receipt)
	if errors.Is(err, ring.ErrGeneration) && s.pendingRingApplyRelease != nil {
		// A concurrent stop may have changed the projection since tightening.
		err = s.tightenRingConfig(ctx, ringConfigPublication{config: pending.Config, ports: pending.Reserved})
		if err == nil {
			err = s.installRingConfig(ctx, pending.Config, pending.Reserved, pending.Receipt)
		}
	}
	if err != nil {
		_ = s.ring.ReconcileCommittedArmedTemplate(pending.Config)
		return err
	}
	s.releasePendingRingApply()
	return nil
}

func (s *Server) clearStoppedCore(tx *store.ApplyTransaction) error {
	record, err := core.ReadRuntime(s.state)
	if err != nil {
		return err
	}
	if record != nil {
		fd, err := platform.OpenProcessObserver(record.ProcessIdentity)
		if err == nil {
			fd.Close()
			return errors.New("cannot clear the record of a live process")
		}
		if !core.IsStaleProcess(err) {
			return err
		}
		if tx != nil && tx.Operation == "core_stop" && tx.PendingLastRecord.Outcome == "applied" {
			// A legacy retry WAL can have PriorCoreRunning=false even though the
			// runtime record still identifies the core whose stop was confirmed.
			// Hand off the stop before removing the runtime record or the WAL.
			ev := store.PendingStopEvent{
				TxID: tx.TxID, BootID: record.BootToken(), PID: record.PID, Starttime: record.StartToken(),
				StoppedAt: tx.PendingLastRecord.CompletedAt.UTC().Format(time.RFC3339Nano),
			}
			err := s.stateFileIO(store.PendingEventsDir+"/stop-"+tx.TxID+".json", stateWrite, func() error {
				return store.WritePendingStopEvent(s.state, ev)
			})
			if err != nil {
				return err
			}
		}
	}
	s.recordRingOwner(nil, false)
	if err := s.clearPIDGuards(); err != nil {
		return err
	}
	return removeFile(s.state, core.RuntimeFile)
}

func (s *Server) clearPIDGuards() error {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	guardedCore := s.guardedProbeCoreLocked()
	if guardedCore.PID != 0 {
		alive, err := platform.TaintAlive(guardedCore)
		if err != nil {
			return err
		}
		if alive {
			return errors.New("cannot clear the guards of a live Mihomo process")
		}
	}
	if err := removeFile(s.state, taintFile); err != nil {
		return err
	}
	return s.resetProbeBudgetLocked()
}

func (s *Server) reconcileOrBlockPendingTx(ctx context.Context, explicitRecovery bool) error {
	if s.pendingStateDirSync {
		if err := s.syncState(); err != nil {
			return txDiskError(err, "tx_finalization_failed")
		}
		s.pendingStateDirSync = false
	}
	tx, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return txDiskError(err, "tx_finalization_failed")
	}
	if tx == nil {
		return nil
	}
	if s.current.CommittedTxID == tx.TxID {
		settlement, cancel := s.settlement(ctx)
		defer cancel()
		err = s.finalizeCommittedTx(settlement, *tx)
	} else if s.unconfirmedW1TxID == tx.TxID {
		err = s.removeTx()
		s.noteUnsynced(err)
		if err == nil || dirSyncUnconfirmed(err) {
			s.unconfirmedW1TxID = ""
		}
		if err != nil {
			err = txDiskError(err, "tx_cleanup_durability_unconfirmed")
		}
	} else {
		settlement, cancel := s.settlement(ctx)
		defer cancel()
		err = s.reconcileUncommittedTx(settlement, *tx, false)
		if err != nil {
			var info *store.ErrorInfo
			if errors.As(err, &info) && info.Code == "internal_error" && info.Details["reason"] == logSinkStateReadFailed {
				return info
			}
			return txDiskError(err, "uncommitted_tx_reconcile_failed")
		}
	}
	if err != nil {
		return err
	}
	tx, err = store.ReadApplyTransaction(s.state)
	if err != nil {
		return err
	}
	if tx != nil {
		if explicitRecovery {
			if tx.BlockingReason == "identity_unverified" {
				if _, err := s.inspectCore(ctx); err != nil {
					return identityUnverifiedError()
				}
			}
			return nil
		}
		return store.ControlError("recovery_required", "An unresolved core transaction requires recovery", map[string]any{
			"reason": tx.BlockingReason,
		})
	}
	return nil
}

func (s *Server) passiveUpdate(next store.RuntimeState) error {
	stored, err := store.WriteRuntimeState(s.state, next, "")
	if err == nil || dirSyncUnconfirmed(err) {
		s.publishMemory(stored)
	}
	s.noteUnsynced(err)
	return err
}

func (s *Server) noChangeRecord(work *activation, operation, outcome string, info *store.ErrorInfo) (applyResult, error) {
	id, err := transactionID()
	if err != nil {
		return applyResult{}, err
	}
	tx := store.ApplyTransaction{TxID: id, Operation: operation, PreviousLKGID: s.current.LKGSnapshotID}
	record := s.recordFor(tx, s.current, work, outcome, false, info)
	if err := s.writeReceipt(record); err != nil {
		s.noteUnsynced(err)
		return applyResult{}, txDiskError(err, "tx_finalization_failed")
	}
	return work.result(record, s.current), nil
}

func unavailableState(current store.RuntimeState, health, reason string) store.RuntimeState {
	current.CoreHealth = health
	current.Routes = cloneActiveRouteStateMap(current.Routes)
	for name, r := range current.Routes {
		r.Status, r.Reason = "unavailable", reason
		current.Routes[name] = r
	}
	return current
}

func routesFromManifest(manifest store.RuntimeSnapshot) map[string]store.ActiveRouteState {
	routes := make(map[string]store.ActiveRouteState, len(manifest.Routes))
	for _, r := range manifest.Routes {
		routes[r.Name] = store.ActiveRouteState{
			Type: r.Type, ListenHost: r.ListenHost, ListenPort: r.ListenPort,
			ProxyURL: r.ProxyURL, NoProxy: r.NoProxy, Status: "available",
		}
	}
	return routes
}

func healthyState(current store.RuntimeState, manifest store.RuntimeSnapshot, provenanceID string) store.RuntimeState {
	now := time.Now().UTC()
	// Rotate the history in the same W2 commit as the new LKG. An aborted
	// candidate, WAL replay or same-snapshot restart must never create a version.
	if current.LKGSnapshotID != manifest.SnapshotID {
		history := make([]store.SnapshotHistoryEntry, 0, store.MaxHistory)
		if current.LKGSnapshotID != "" && current.LKGVerifiedAt != nil {
			entry := store.SnapshotHistoryEntry{
				SnapshotID: current.LKGSnapshotID, ProvenanceID: current.LKGProvenanceID,
				VerifiedAt: *current.LKGVerifiedAt,
			}
			if proof := current.UserspaceOutbound; proof != nil && proof.SnapshotID == entry.SnapshotID {
				entry.UserspaceOutbound = proof
			}
			history = append(history, entry)
		}
		for _, entry := range current.History {
			if len(history) == store.MaxHistory {
				break
			}
			if entry.SnapshotID != manifest.SnapshotID {
				history = append(history, entry)
			}
		}
		current.History = history
	}
	current.ActiveSnapshotID, current.LKGSnapshotID = manifest.SnapshotID, manifest.SnapshotID
	current.ActiveProvenanceID, current.LKGProvenanceID = provenanceID, provenanceID
	current.VerifiedAt, current.LKGVerifiedAt = &now, &now
	current.CoreHealth, current.Routes = "healthy", routesFromManifest(manifest)
	return current
}

func (s *Server) unverifiedTx(tx store.ApplyTransaction, work *activation, recovered bool, reason, detail string) (applyResult, error) {
	tx.State, tx.BlockingReason = "isolation_unverified", reason
	tx.AffectedRoutes = s.globalRoutes(tx)
	next := unavailableState(s.current, "degraded", reason)
	next.VerifiedAt = nil
	info := store.ControlError("isolation_unverified", "Could not verify that the managed core was isolated", map[string]any{
		"reason": reason, "failure_reason": detail, "starts": work.starts, "reloads": work.reloads,
	})
	return s.finishTransaction(tx, next, work, "isolation_unverified", recovered, info)
}

func (work *activation) result(record store.ApplyLastRecord, current store.RuntimeState) applyResult {
	listeners := make([]verifiedListener, 0, len(current.Routes))
	if record.Error == nil {
		routeNames := make([]string, 0, len(current.Routes))
		for name := range current.Routes {
			routeNames = append(routeNames, name)
		}
		sort.Strings(routeNames)
		for _, name := range routeNames {
			r := current.Routes[name]
			if r.Status == "available" {
				listeners = append(listeners, verifiedListener{name, "tcp", r.ListenHost, r.ListenPort, r.ProxyURL, true})
			}
		}
	}
	return applyResult{
		Action: record.Outcome, Starts: record.Starts, Reloads: record.Reloads,
		Generation: record.Generation, SnapshotID: record.SnapshotID, PreviousSnapshotID: record.PreviousSnapshotID,
		VerifiedListeners: listeners, SelectionResults: append([]selectionResult{}, work.selections...),
		FallbackNotices: append([]store.FallbackNotice{}, work.notices...), record: record,
		core: work.identityView(current.CoreHealth),
	}
}

func closedListeners(endpoints []store.Endpoint) []store.ClosedListener {
	out := make([]store.ClosedListener, 0, len(endpoints))
	for _, ep := range endpoints {
		if name, ok := strings.CutPrefix(ep.Role, "route:"); ok {
			out = append(out, store.ClosedListener{Route: name, Protocol: ep.Protocol, Host: ep.Host, Port: ep.Port})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Route < out[j].Route })
	return out
}

func (s *Server) managedBundle(id string) (store.SnapshotBundle, error) {
	bundle, err := store.ReadSnapshot(s.state, id)
	if err != nil {
		return bundle, err
	}
	// Every retained activation path, including cold restore and WAL replay,
	// must fence legacy snapshots before exposing any launchable bytes.
	if err := compiler.ValidateRetainedSnapshot(bundle); err != nil {
		return store.SnapshotBundle{}, err
	}
	if _, err := store.ParseLoopbackAddrPort(bundle.Manifest.ControllerListen); err != nil {
		return store.SnapshotBundle{}, fmt.Errorf("%w: invalid snapshot controller", store.ErrSnapshotCorrupt)
	}
	return bundle, nil
}

func optionalRoot(path string) (*store.Root, error) {
	root, err := store.OpenRoot(path, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return root, err
}
