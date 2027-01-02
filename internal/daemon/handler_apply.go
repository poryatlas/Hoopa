package daemon

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"reflect"
	"sort"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	var request struct {
		DryRun bool `json:"dry_run"`
	}
	if err := readRequest(r, &request); err != nil {
		writeError(w, err)
		return
	}
	if request.DryRun {
		if s.shutdown.preflightCtx.Err() != nil {
			writeError(w, daemonStopping())
			return
		}
		ctx, cancel := s.shutdown.preflight(r.Context())
		defer cancel()
		result, err := compiler.DryRun(ctx, s.paths, s.effectiveListen(), s.opts.ValidateExec)
		if s.shutdown.preflightCtx.Err() != nil {
			writeError(w, daemonStopping())
			return
		}
		prepareResponse(result, err).write(w)
		return
	}
	s.mutation(w, r, func(ctx context.Context) (any, error) {
		return s.apply(ctx)
	})
}

type applyPlan struct {
	candidate   compiler.Candidate
	work        *activation
	binary      *os.File
	identity    platform.FileIdentity
	mode        string
	selections  ManualSelections
	replay      []string
	affected    []string
	operation   string
	ringConfig  ringConfigPublication
	ringChanged bool
}

func (s *Server) initReconciledRingDigest() {
	// A desired file, even one used at startup, is not an apply receipt.
	commit, _ := store.LoadRingCommit(s.state)
	s.lastReconciledRingSHA = commit.Digest
}

func sameApplyInputs(a, b compiler.Candidate) bool {
	return a.DesiredInputsSHA256 == b.DesiredInputsSHA256 && a.ProvenanceID == b.ProvenanceID
}

func applyInputConflict() *store.ErrorInfo {
	return store.ControlError("generation_conflict", "Desired inputs changed during apply", map[string]any{"reason": "concurrent_config_change"})
}

func (s *Server) apply(ctx context.Context) (applyResult, error) {
	return s.applyOperation(ctx, "apply")
}

func (s *Server) applyOperation(ctx context.Context, operation string) (applyResult, error) {
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return applyResult{}, err
		}
		secret, err := store.ReadCoreSecret(s.state)
		if errors.Is(err, fs.ErrNotExist) {
			secret, err = store.NewCoreSecret()
		}
		if err != nil {
			return applyResult{}, err
		}
		work, err := s.inspectCore(ctx)
		if errors.Is(err, core.ErrIdentityUnverified) {
			return applyResult{}, store.ControlError("isolation_unverified", err.Error(), map[string]any{"reason": "identity_unverified"})
		}
		if err != nil {
			return applyResult{}, err
		}
		prior, _ := s.managedBundle(s.current.ActiveSnapshotID)
		plan, err := s.planApply(ctx, work, secret, prior)
		if err != nil {
			if ctx.Err() != nil {
				return applyResult{}, ctx.Err()
			}
			if errors.Is(err, store.ErrValidation) {
				info := store.ControlError("validation_failed", err.Error(), map[string]any{"starts": 0, "reloads": 0})
				var ringErr *store.RingConfigError
				if errors.As(err, &ringErr) && ringErr.Code == "ring_suffix_required" {
					info.Details["reason"] = ringErr.Code
				}
				if _, err := s.noChangeRecord(work, operation, "validation_failed", info); err != nil {
					return applyResult{}, err
				}
				return applyResult{}, info
			}
			return applyResult{}, err
		}
		plan.operation = operation
		result, retry, err := s.publishApply(ctx, plan, secret)
		plan.binary.Close()
		if !retry {
			return result, err
		}
	}
	return applyResult{}, store.ControlError("generation_conflict", "Desired inputs changed during apply", map[string]any{
		"reason": "concurrent_config_change", "attempts": 3,
	})
}

func (s *Server) compile(lock *store.ConfigLock, secret string) (compiler.Candidate, error) {
	cache, err := optionalRoot(s.paths.CacheDir)
	if err != nil {
		return compiler.Candidate{}, err
	}
	if cache != nil {
		defer cache.Close()
	}
	activeBreakers, err := store.ActiveBreakerSet(s.state, time.Now().UTC())
	if err != nil {
		return compiler.Candidate{}, err
	}
	opts := compiler.Options{
		DaemonListen: s.effectiveListen(), StateDir: s.paths.StateDir, PriorRoutes: s.current.Routes, Secret: secret,
		ActiveBreakers: activeBreakers,
	}
	if s.ring != nil {
		opts.RingReservedPorts, opts.RingLeases, err = s.ringInventory()
		if err != nil {
			return compiler.Candidate{}, err
		}
	}
	return compiler.Compile(lock, cache, opts)
}

func (s *Server) planApply(ctx context.Context, work *activation, secret string, prior store.SnapshotBundle) (_ applyPlan, err error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return applyPlan{}, err
	}
	defer lock.Close()
	plan := applyPlan{work: work, mode: "start"}
	plan.candidate, err = s.compile(lock, secret)
	if err != nil {
		return applyPlan{}, err
	}
	if s.ring != nil {
		plan.ringConfig, err = s.ringPublication(lock, plan.candidate)
		if err != nil {
			return applyPlan{}, err
		}
		p := plan.ringConfig
		plan.ringChanged = (plan.candidate.Ring != nil || p.prior.Revision != 0) &&
			(p.next.Digest != p.prior.Digest || p.next.Digest != s.lastReconciledRingSHA ||
				p.next.CoreInputsDigest != p.prior.CoreInputsDigest || p.next.BindingDigest != p.prior.BindingDigest ||
				s.ring.NeedsApplyReconcile(p.config))
	} else if plan.candidate.Ring != nil && len(plan.candidate.Ring.Inbound.Services) > 0 {
		return applyPlan{}, store.ErrRingStateUnsafe
	}
	if plan.candidate.RingReferenced || compiler.HasRingProxy(plan.candidate.YAML) {
		if err := s.checkLegacyExposure(ctx); err != nil {
			return applyPlan{}, err
		}
	}
	manifest := plan.candidate.Manifest
	if work.runtime != nil && manifest.ControllerListen != work.runtime.ControllerListen {
		return applyPlan{}, errors.Join(store.ErrValidation, errors.New("cannot change core.controller_listen while Mihomo is running"))
	}
	plan.selections, err = readSelections(s.state)
	if err != nil {
		return applyPlan{}, err
	}
	plan.binary, plan.identity, err = core.OpenMihomoBinaryFor(s.paths, plan.candidate.Config.Core.Binary)
	if err != nil {
		return applyPlan{}, err
	}
	defer func() {
		if err != nil {
			plan.binary.Close()
		}
	}()

	validationBinary := plan.binary
	if work.runtime != nil {
		plan.mode = "restart"
		hot, err := s.hotCompatible(work, manifest)
		if err != nil {
			return applyPlan{}, err
		}
		if hot && s.confirmController(ctx, work) == nil {
			plan.mode = "reload"
			if plan.identity.Dev != work.runtime.ExeDev || plan.identity.Ino != work.runtime.ExeIno {
				liveBin, err := core.OpenRunningMihomoBinary(work.runtime.ProcessIdentity)
				if err != nil {
					plan.mode = "restart"
				} else {
					defer liveBin.Close()
					validationBinary = liveBin
				}
			}
		}
	}
	if err := s.validateCandidate(ctx, validationBinary, plan.candidate.SnapshotBundle); err != nil {
		return applyPlan{}, err
	}
	if plan.mode != "reload" {
		if err := core.CheckLaunchPaths(s.state); err != nil {
			return applyPlan{}, err
		}
	}
	if plan.mode == "reload" && s.current.CoreHealth == "healthy" && !s.unreconciledCoreDrift.Load() &&
		!s.needsRingBinding(manifest) && (!plan.candidate.RingReferenced || s.ringPublished(work.runtime)) &&
		prior.Manifest.RuntimeInputSHA256 == manifest.RuntimeInputSHA256 &&
		s.verifyEndpoints(ctx, work, prior.Manifest, nil, false) == nil {
		plan.mode = "metadata_only"
		client, err := s.controller(work.runtime)
		if err != nil {
			return applyPlan{}, err
		}
		defer client.CloseIdleConnections()
		plan.replay, _ = s.divergedSelections(ctx, client, manifest.Routes, plan.selections, manifest.Pools)
		plan.affected = sortedUnion(metadataChanges(prior.Manifest.Routes, manifest.Routes), plan.replay)
		if manifest.SnapshotID == s.current.ActiveSnapshotID &&
			plan.candidate.ProvenanceID == s.current.ActiveProvenanceID &&
			len(plan.replay) == 0 {
			if plan.ringChanged {
				plan.mode = "ring_only"
			} else {
				plan.mode = "noop"
			}
		}
	}
	return plan, nil
}

func metadataChanges(oldRoutes, newRoutes []store.SnapshotRoute) []string {
	var changed []string
	previous := make(map[string]store.SnapshotRoute, len(oldRoutes))
	for _, r := range oldRoutes {
		previous[r.Name] = r
	}
	for _, r := range newRoutes {
		if !reflect.DeepEqual(previous[r.Name], r) {
			changed = append(changed, r.Name)
		}
		delete(previous, r.Name)
	}
	for name := range previous {
		changed = append(changed, name)
	}
	sort.Strings(changed)
	return changed
}

func (s *Server) publishApply(ctx context.Context, plan applyPlan, secret string) (applyResult, bool, error) {
	var zero applyResult
	if err := ctx.Err(); err != nil {
		return zero, false, err
	}
	bundle, work := plan.candidate.SnapshotBundle, plan.work
	if plan.mode == "noop" {
		lock, err := s.paths.LockConfigContext(ctx, true)
		if err != nil {
			return zero, false, err
		}
		err = s.checkStagedApplyInputs(ctx, lock, plan, secret)
		lock.Close()
		if err != nil {
			return zero, false, err
		}
		work.selections, work.notices = selectionSummary(plan.selections, bundle.Manifest.Routes, bundle.Manifest.Pools)
		result, err := s.noChangeRecord(work, plan.operation, "noop", nil)
		if err == nil {
			s.refreshServiceCoreReadyLocked(ctx)
		}
		return result, false, err
	}
	if plan.mode == "ring_only" {
		release := s.ring.BeginConfigApply()
		defer release()
		commit, err := s.publishRingConfig(ctx, plan, secret, "")
		if err != nil {
			return zero, false, err
		}
		settlement, cancel := s.settlement(ctx)
		defer cancel()
		p := plan.ringConfig
		if err := s.installRingConfig(settlement, p.config, p.ports, ringReceiptFor("", commit)); err != nil {
			s.invalidateCoreEvidence()
			return zero, false, err
		}
		s.refreshServiceCoreReadyLocked(settlement)
		work.selections, work.notices = selectionSummary(plan.selections, bundle.Manifest.Routes, bundle.Manifest.Pools)
		result, err := s.noChangeRecord(work, plan.operation, "applied", nil)
		return result, false, err
	}
	tx, err := s.newApplyTx(bundle.Manifest, plan.candidate.ProvenanceID, plan.mode, work, plan.identity)
	if err != nil {
		return zero, false, err
	}
	tx.Operation = plan.operation
	if tx.ExecMode == "metadata_only" {
		tx.AffectedRoutes = plan.affected
	}
	if plan.ringChanged {
		release := s.ring.BeginConfigApply()
		defer func() {
			if s.current.CommittedTxID != tx.TxID {
				s.pendingRingApplyRelease = nil
			}
			if s.pendingRingApplyRelease == nil {
				release()
			}
		}()
		s.pendingRingApplyRelease = release
	}
	retry, err := s.stageApply(ctx, &tx, &plan, secret)
	if err != nil || retry {
		return zero, retry, err
	}
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return zero, false, err
	}
	err = s.checkStagedApplyInputs(ctx, lock, plan, secret)
	if err == nil {
		err = s.beginTransaction(&tx)
	}
	lock.Close()
	if err != nil {
		return zero, false, err
	}
	defer s.advanceEpoch()
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	if s.opts.afterWAL != nil {
		s.opts.afterWAL(settlement)
	}
	// Revoke and confirm closure of any live Gates conflicting with candidate
	// route/controller ports BEFORE Mihomo binds newly declared listeners.
	// Failed Mihomo publication never reopens those revoked Gates.
	if s.ring != nil && plan.mode != "metadata_only" && len(plan.ringConfig.ports) > 0 {
		if err = s.ring.RevokeConflictingGates(settlement, plan.ringConfig.ports); err != nil {
			result, settleErr := s.rollbackOrIsolate(settlement, tx, false, work, err, false, nil)
			if settleErr == nil && result.record.Error != nil {
				settleErr = result.record.Error
			}
			return result, false, settleErr
		}
	}
	switch plan.mode {
	case "metadata_only":
		err = s.verifyEndpoints(settlement, work, bundle.Manifest, allEndpoints(tx), false)
		if err == nil {
			err = s.replaySelections(settlement, work, bundle.Manifest.Routes, plan.replay, plan.selections, bundle.Manifest.Pools)
		}
		if err == nil {
			err = s.finishSelections(work, plan.selections, bundle.Manifest.Routes, bundle.Manifest.Pools)
		}
	case "reload":
		err = s.reload(settlement, tx.TxID, work, bundle.Manifest.SnapshotID, bundle.YAML)
		if !work.logSinkUnverified {
			break
		}
		// The old sink could not confirm redaction, so no reload was sent.
		// Restart is authorized only by its preflight checks.
		err = s.validateCandidate(settlement, plan.binary, bundle)
		if err == nil {
			err = core.CheckLaunchPaths(s.state)
		}
		if err != nil {
			break
		}
		if err = s.widenTransaction(settlement, &tx, "restart", store.RuntimeSnapshot{}, plan.identity); err != nil {
			break
		}
		fallthrough
	case "restart":
		err = s.stopAndDrain(settlement, work)
		if err == nil {
			err = s.launchCandidate(settlement, tx, work, plan.binary, bundle)
		}
	case "start":
		err = s.launchCandidate(settlement, tx, work, plan.binary, bundle)
	}
	if err == nil && plan.mode != "metadata_only" {
		err = s.verifyActivation(settlement, tx, work, bundle, work.starts > 0)
	}
	var ringStageFailed bool
	if err == nil && plan.ringChanged {
		_, err = s.publishRingConfig(settlement, plan, secret, tx.TxID)
		ringStageFailed = err != nil
		if err != nil {
			if cleanup := s.discardStagedRing(); cleanup != nil {
				s.markDrift()
				return zero, false, txWriteError(errors.Join(err, cleanup))
			}
		}
	}
	if err != nil {
		// The defer still holds the fence while rolling back the core.
		s.pendingRingApplyRelease = nil
		if ringStageFailed && tx.ExecMode == "metadata_only" {
			var restored store.RuntimeState
			ok, recoverErr := s.recoverMetadata(settlement, &tx, work, &restored)
			if recoverErr != nil {
				return zero, false, recoverErr
			}
			if ok {
				outcome, info := rollbackOutcome(tx, work)
				result, settleErr := s.finishTransaction(tx, restored, work, outcome, false, info)
				if settleErr == nil && info != nil {
					settleErr = info
				}
				if settleErr == nil {
					settleErr = err
				}
				return result, false, settleErr
			}
		}
		result, settleErr := s.rollbackOrIsolate(settlement, tx, false, work, err, false, nil)
		if settleErr == nil && result.record.Error != nil {
			settleErr = result.record.Error
		}
		return result, false, settleErr
	}
	outcome := "applied"
	if bundle.Manifest.SnapshotID == s.current.ActiveSnapshotID &&
		plan.candidate.ProvenanceID == s.current.ActiveProvenanceID &&
		plan.mode == "metadata_only" && !plan.ringChanged {
		outcome = "noop"
	}
	next := healthyState(s.current, bundle.Manifest, tx.CandidateProvenanceID)
	result, err := s.finishTransaction(tx, next, work, outcome, false, nil)
	return result, false, err
}

// Recheck after activation and after any narrowing. A failed CAS leaves
// completed revocations in place. On a core publication the record is staged
// until the matching runtime commit has been confirmed durable.
func (s *Server) publishRingConfig(ctx context.Context, plan applyPlan, secret, txID string) (store.RingCommit, error) {
	var commit store.RingCommit
	lock, err := s.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return commit, err
	}
	err = s.checkStagedApplyInputs(ctx, lock, plan, secret)
	lock.Close()
	if err != nil {
		return commit, err
	}
	if err := s.tightenRingConfig(ctx, plan.ringConfig); err != nil {
		return commit, err
	}
	if s.opts.beforeRingCommitLock != nil {
		s.opts.beforeRingCommitLock()
	}
	lock, err = s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return commit, err
	}
	defer lock.Close()
	if err := s.checkStagedApplyInputs(ctx, lock, plan, secret); err != nil {
		return commit, err
	}
	p := plan.ringConfig
	name := ringCommitFile
	if txID != "" {
		name = ringCommitStage
	}
	err = s.stateFileIO(name, stateWrite, func() error {
		var err error
		commit, err = lock.CommitRingConfig(s.daemonLock, p.next, p.prior.Revision, txID)
		return err
	})
	if err != nil {
		if txID == "" && dirSyncUnconfirmed(err) {
			if s.ring != nil {
				_ = s.ring.ReconcileCommittedArmedTemplate(p.config)
			}
			s.invalidateCoreEvidence()
		}
		return commit, err
	}
	if txID != "" {
		err = s.writeStateJSON(ringApplyFile, ringApplySettlement{
			Receipt: ringReceiptFor(txID, commit), Config: p.config, Reserved: p.ports,
		})
	}
	return commit, err
}

func (s *Server) checkStagedApplyInputs(ctx context.Context, lock *store.ConfigLock, plan applyPlan, secret string) error {
	fresh, err := s.compile(lock, secret)
	if errors.Is(err, store.ErrValidation) || (err == nil && !sameApplyInputs(fresh, plan.candidate)) {
		return applyInputConflict()
	}
	if err != nil {
		return err
	}
	if s.ring != nil && (fresh.Ring != nil || plan.ringConfig.prior.Revision != 0) {
		current, err := s.ringPublication(lock, fresh)
		if err != nil {
			return err
		}
		if !plan.ringConfig.matches(current) {
			return applyInputConflict()
		}
	}
	if fresh.RingReferenced || compiler.HasRingProxy(fresh.YAML) {
		if err := s.checkLegacyExposure(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *Server) stageApply(ctx context.Context, tx *store.ApplyTransaction, plan *applyPlan, secret string) (retry bool, err error) {
	if s.opts.beforeApplyLock != nil {
		s.opts.beforeApplyLock(ctx)
	}
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	fresh, err := s.compile(lock, secret)
	if err != nil {
		if errors.Is(err, store.ErrValidation) {
			// The same inputs already compiled under LOCK_SH. Retry the
			// complete preflight on the new desired view.
			return true, nil
		}
		return false, err
	}
	if !sameApplyInputs(fresh, plan.candidate) {
		return true, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if plan.work.runtime != nil {
		fd, err := platform.OpenProcessHandle(plan.work.runtime.ProcessIdentity)
		if core.IsStaleProcess(err) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		fd.Close()
	}
	if err := lock.CommitStateOwner(s.daemonLock); err != nil {
		return false, err
	}
	if _, err := store.EnsureCoreSecret(s.state, secret); err != nil {
		s.noteUnsynced(err)
		return false, err
	}
	bundle := plan.candidate.SnapshotBundle
	for name, digest := range bundle.Manifest.GeoDataDigests {
		if err := store.PinGeoDataBlob(s.state, digest, bundle.GeoData[name]); err != nil {
			return false, err
		}
	}
	for _, digest := range bundle.Manifest.RuleSetDigests {
		if err := store.PinRuleSetBlob(s.state, digest, bundle.RuleSetBlobs[digest]); err != nil {
			return false, err
		}
	}
	if plan.candidate.ProvenanceID != "" {
		provID, err := store.StageProvenance(s.state, plan.candidate.Provenance)
		if err != nil {
			return false, err
		}
		tx.CandidateProvenanceID = provID
	}
	if err := store.StageSnapshot(s.state, tx.TxID, bundle.Manifest, bundle.YAML); err != nil {
		return false, err
	}
	return false, nil
}
