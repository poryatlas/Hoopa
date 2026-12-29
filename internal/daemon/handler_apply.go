package daemon

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
	"golang.org/x/sys/unix"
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
	ctx, cancel := s.shutdown.preflight(r.Context())
	defer cancel()
	if err := s.validateApplyGateMode(ctx); err != nil {
		writeError(w, err)
		return
	}
	s.mutation(w, r, func(ctx context.Context) (any, error) {
		return s.apply(ctx)
	})
}

func (s *Server) validateApplyGateMode(ctx context.Context) error {
	if s.gate == nil {
		return nil
	}
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return err
	}
	cfg, _, configErr := store.LoadTailscaleConfig(lock.Root())
	if err := lock.Close(); err != nil {
		return err
	}
	if configErr != nil {
		// The compiler reports invalid desired config through its normal path.
		return nil
	}
	return s.gate.ValidateApplyModeChange(cfg)
}

func gateOwnershipUnavailable(err error) bool {
	var info *store.ErrorInfo
	return errors.As(err, &info) && info.Details["reason"] == "gate_state_unavailable"
}

func (s *Server) reconcileGateAfterApply(ctx context.Context, publication *tailscale.ApplyPublication, snapshotID string) string {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	cleanup, stop := s.shutdown.preflight(cleanup)
	defer stop()
	err := s.gate.ReconcileAfterApply(cleanup, publication)
	if snapshotID != "" && publication.UsesUserspaceOutbound() && s.gate.MihomoSOCKSEndpoint() == nil {
		err = errors.Join(err, errors.New("the private Mihomo userspace SOCKS5 bridge is unavailable"))
	}
	if err != nil {
		msg := s.gate.Redact(err.Error())
		log.Printf("Tailscale Gate after apply: %s", msg)
		return msg
	}
	return ""
}

type applyPlan struct {
	candidate     compiler.Candidate
	outbound      *store.CommittedUserspaceOutbound
	gateProxyPort uint16
	work          *activation
	binary        *os.File
	identity      platform.FileIdentity
	mode          string
	selections    ManualSelections
	replay        []string
	affected      []string
	operation     string
}

func sameApplyInputs(a, b compiler.Candidate) bool {
	return a.DesiredInputsSHA256 == b.DesiredInputsSHA256 && a.ProvenanceID == b.ProvenanceID &&
		reflect.DeepEqual(a.GateInputs.Tailscale, b.GateInputs.Tailscale)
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
	candidate, err := compiler.Compile(lock, cache, compiler.Options{
		DaemonListen: s.effectiveListen(), StateDir: s.paths.StateDir, PriorRoutes: s.current.Routes, Secret: secret,
		ActiveBreakers: activeBreakers,
	})
	if err != nil {
		return compiler.Candidate{}, err
	}
	// Include the file even when the compiler treats its contents as inert.
	tsBytes, err := lock.Root().ReadFile(store.TailscaleFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return compiler.Candidate{}, err
	}
	if err == nil {
		candidate.DesiredInputsSHA256 = store.SHA256Hex([]byte(candidate.DesiredInputsSHA256 + store.SHA256Hex(tsBytes)))
	}
	return candidate, nil
}

func (s *Server) planApply(ctx context.Context, work *activation, secret string, prior store.SnapshotBundle) (_ applyPlan, err error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return applyPlan{}, err
	}
	defer lock.Close()
	plan := applyPlan{work: work, mode: "start"}
	if s.gate != nil {
		if tsCfg, _, configErr := store.LoadTailscaleConfig(lock.Root()); configErr == nil {
			if err := s.gate.ValidateApplyModeChange(tsCfg); err != nil {
				return applyPlan{}, err
			}
			host, hostErr := lock.LoadConfigWithDaemonListen(s.effectiveListen())
			routes, routesErr := route.LoadRoutes(lock)
			if hostErr == nil && routesErr == nil {
				plan.gateProxyPort = tailscale.ExternalControlProxyPort(tsCfg, routes.Routes)
				endpoints := store.RuntimeSnapshot{ControllerListen: host.Core.ControllerListen}
				for _, r := range routes.Routes {
					endpoints.Routes = append(endpoints.Routes, store.SnapshotRoute{
						Name: r.Name, Type: string(r.Type), ListenPort: r.ListenPort, ProxyURL: r.ProxyURL,
					})
				}
				if err := s.gate.CheckApplyCandidate(tsCfg, endpoints, host.Daemon.Listen, plan.gateProxyPort); err != nil {
					return applyPlan{}, err
				}
			}
		}
	}
	plan.candidate, err = s.compile(lock, secret)
	if err != nil {
		return applyPlan{}, err
	}
	manifest := plan.candidate.Manifest
	if s.gate != nil {
		plan.outbound, err = tailscale.UserspaceOutboundCommit(plan.candidate.GateInputs.Tailscale, manifest.SnapshotID)
		if err != nil {
			return applyPlan{}, err
		}
		plan.gateProxyPort = tailscale.ExternalControlProxyPort(plan.candidate.GateInputs.Tailscale, plan.candidate.GateInputs.Routes)
		if err := s.gate.CheckApplyCandidate(plan.candidate.GateInputs.Tailscale, manifest, plan.candidate.Config.Daemon.Listen, plan.gateProxyPort); err != nil {
			return applyPlan{}, err
		}
	}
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
		if err := core.CheckLaunchPathsForManifest(s.state, manifest); err != nil {
			return applyPlan{}, err
		}
	}
	if plan.mode == "reload" && s.current.CoreHealth == "healthy" && !s.unreconciledCoreDrift.Load() &&
		!s.needsSOCKSBinding(manifest) &&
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
			reflect.DeepEqual(plan.outbound, s.current.UserspaceOutbound) &&
			len(plan.replay) == 0 {
			plan.mode = "noop"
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
	slices.Sort(changed)
	return changed
}

func (s *Server) publishApply(ctx context.Context, plan applyPlan, secret string) (applyResult, bool, error) {
	var zero applyResult
	if err := ctx.Err(); err != nil {
		return zero, false, err
	}
	bundle, work := plan.candidate.SnapshotBundle, plan.work
	if plan.mode == "noop" {
		if s.gate != nil {
			release, err := s.fenceGateBeforeBind(ctx, &plan.candidate.GateInputs.Tailscale, bundle.Manifest, plan.gateProxyPort, nil, false)
			if err != nil {
				return zero, false, err
			}
			defer release()
		}
		lock, err := s.paths.LockConfigContext(ctx, true)
		if err != nil {
			return zero, false, err
		}
		defer lock.Close()
		if err := s.checkStagedApplyInputs(ctx, lock, plan, secret); err != nil {
			return zero, false, err
		}
		work.selections, work.notices = selectionSummary(plan.selections, bundle.Manifest.Routes, bundle.Manifest.Pools)
		result, err := s.noChangeRecord(work, plan.operation, "noop", nil)
		if s.gate != nil && err == nil {
			result.gatePublication = s.commitGateApply(plan)
		}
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
	retry, err := s.stageApply(ctx, &tx, &plan, secret)
	if err != nil || retry {
		return zero, retry, err
	}
	var restartChecked bool
	var restartValidationErr error
	validateRestart := func() {
		if plan.mode != "reload" {
			return
		}
		restartChecked = true
		if plan.identity.Dev != work.runtime.ExeDev || plan.identity.Ino != work.runtime.ExeIno {
			restartValidationErr = s.validateCandidate(ctx, plan.binary, bundle)
		}
		if restartValidationErr == nil {
			restartValidationErr = core.CheckLaunchPathsForManifest(s.state, bundle.Manifest)
		}
	}
	release, err := s.fenceGateBeforeBind(ctx, &plan.candidate.GateInputs.Tailscale, bundle.Manifest, plan.gateProxyPort, validateRestart, false)
	if err != nil {
		return zero, false, err
	}
	defer release()
	lock, err := s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return zero, false, err
	}
	// Gate cleanup runs outside .config.lock. Validate the desired inputs
	// again under the very same lock that covers the WAL write.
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
		if !restartChecked {
			err = s.validateCandidate(settlement, plan.binary, bundle)
		} else {
			err = restartValidationErr
			if err != nil {
				err = store.ControlError("activation_failed", s.gate.Redact(err.Error()), nil)
			}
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
	if err != nil {
		result, settleErr := s.rollbackOrIsolate(settlement, tx, false, work, err, false, nil)
		if settleErr == nil && result.record.Error != nil {
			settleErr = result.record.Error
		}
		return result, false, settleErr
	}
	outcome := "applied"
	if bundle.Manifest.SnapshotID == s.current.ActiveSnapshotID &&
		plan.candidate.ProvenanceID == s.current.ActiveProvenanceID &&
		reflect.DeepEqual(plan.outbound, s.current.UserspaceOutbound) &&
		plan.mode == "metadata_only" {
		outcome = "noop"
	}
	next := healthyState(s.current, bundle.Manifest, tx.CandidateProvenanceID)
	next.UserspaceOutbound = plan.outbound
	result, err := s.finishTransaction(tx, next, work, outcome, false, nil)
	if s.gate != nil && s.current.CommittedTxID == tx.TxID && s.w2DirSyncPendingTxID.Load() == nil {
		result.gatePublication = s.commitGateApply(plan)
	}
	return result, false, err
}

func (s *Server) checkStagedApplyInputs(ctx context.Context, lock *store.ConfigLock, plan applyPlan, secret string) error {
	fresh, err := s.compile(lock, secret)
	if errors.Is(err, store.ErrValidation) || (err == nil && !sameApplyInputs(fresh, plan.candidate)) {
		return applyInputConflict()
	}
	if err != nil {
		return err
	}
	if s.gate != nil {
		outbound, err := tailscale.UserspaceOutboundCommit(fresh.GateInputs.Tailscale, fresh.Manifest.SnapshotID)
		if err != nil || !reflect.DeepEqual(outbound, plan.outbound) {
			return applyInputConflict()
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
		fd, err := platform.OpenVerifiedPidfd(plan.work.runtime.ProcessIdentity)
		if core.IsStaleProcess(err) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		unix.Close(fd)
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

func (s *Server) commitGateApply(plan applyPlan) *tailscale.ApplyPublication {
	return s.gate.CommitApply(plan.candidate.GateInputs, s.current.Routes)
}

// The reservation remains visible through listener activation. Other runtime
// mutations cannot begin during the brief release of runtimeMu for Gate cleanup.
func (s *Server) fenceGateBeforeBind(ctx context.Context, cfg *store.TailscaleConfig, manifest store.RuntimeSnapshot, proxyPort uint16, validateRestart func(), restoring bool) (func(), error) {
	if s.gate == nil {
		return func() {}, nil
	}
	check, release, mayRevoke := s.gate.ReserveBeforeBind(cfg, manifest, s.effectiveListen(), proxyPort, restoring)
	if mayRevoke && validateRestart != nil {
		validateRestart()
	}
	return s.runGatePrebind(ctx, check, release)
}

func (s *Server) fenceCoreBind(ctx context.Context, manifest store.RuntimeSnapshot, preserve bool) (func(), error) {
	if !preserve || s.gate == nil {
		return s.fenceGateBeforeBind(ctx, nil, manifest, 0, nil, false)
	}
	check, release := s.gate.ReserveRestoreBeforeBind(manifest, s.effectiveListen())
	return s.runGatePrebind(ctx, check, release)
}

func (s *Server) runGatePrebind(ctx context.Context, check func(context.Context) error, release func()) (func(), error) {
	s.gatePrebind = make(chan struct{})
	s.runtimeMu.Unlock()
	err := check(ctx)
	s.runtimeMu.Lock()
	close(s.gatePrebind)
	s.gatePrebind = nil
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}
