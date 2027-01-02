package daemon

import (
	"context"
	"errors"
	"io/fs"
	"sort"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// A configuration publication can only narrow existing grants. A separate
// approval transaction owns every new listener, target proof and certificate.
type ringConfigPublication struct {
	config              store.RingConfiguration
	prior, next         store.RingCommit
	ports               []uint16
	approvalRevocations []string
	coreRequired        bool
	coreReady           bool
}

type readOnlyCoreObservationKey struct{}

func (s *Server) invalidateObservedCore(ctx context.Context) {
	if ctx.Value(readOnlyCoreObservationKey{}) == nil {
		s.invalidateCoreEvidence()
	}
}

func (s *Server) ringConfigPlan(ctx context.Context) jsonResponse {
	if s.ring == nil {
		return ringFailure("lockdown")
	}
	ctx = context.WithValue(ctx, readOnlyCoreObservationKey{}, true)
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	lock, err := s.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return ringConfigFailure(err)
	}
	defer lock.Close()
	p, err := s.standaloneRingConfig(ctx, lock)
	if err != nil {
		return ringConfigFailure(err)
	}
	closeGates, shortenGates, err := s.ring.ConfigGateImpact(p.config, p.ports...)
	if err != nil {
		return s.ringErrorResponse(ringCommand{}, err)
	}
	data := p.summary(false)
	data["gates_to_close"] = append([]string{}, closeGates...)
	data["gates_to_shorten"] = append([]string{}, shortenGates...)
	return ringSuccess(data)
}

func (s *Server) ringConfigApply(ctx context.Context, desiredDigest string, expectedRevision uint64) jsonResponse {
	if !s.shutdown.admitMutation() {
		return ringFailure("daemon_stopping")
	}
	defer s.shutdown.mutatingWG.Done()
	ctx, cancel := s.shutdown.preflight(ctx)
	defer cancel()
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	if s.ring == nil {
		return ringFailure("lockdown")
	}
	// Keep the runtime writer lock across both reads. A shared config flock
	// permits a Gate publication already holding its registry lock to finish.
	// Never wait for that registry while holding the exclusive config flock.
	lock, err := s.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return ringConfigFailure(err)
	}
	p, err := s.standaloneRingConfig(ctx, lock)
	if err != nil {
		lock.Close()
		return ringConfigFailure(err)
	}
	if p.next.Digest != desiredDigest || p.prior.Revision != expectedRevision {
		lock.Close()
		return ringFailure("config_revision_conflict")
	}
	if !p.coreReady {
		lock.Close()
		return ringFailureDetails("validation_failed", "Verify the core and run hoopa apply", map[string]any{"reason": "global_apply_required"})
	}
	lock.Close()
	release := s.ring.BeginConfigApply()
	defer release()
	err = s.tightenRingConfig(ctx, p)
	if err != nil {
		return s.ringErrorResponse(ringCommand{}, err)
	}
	lock, err = s.paths.LockConfigContext(ctx, true)
	if err != nil {
		return ringConfigFailure(err)
	}
	fresh, err := s.standaloneRingConfig(ctx, lock)
	if err != nil {
		lock.Close()
		return ringConfigFailure(err)
	}
	if !p.matches(fresh) {
		lock.Close()
		return ringFailure("config_revision_conflict")
	}
	if !fresh.coreReady {
		lock.Close()
		return ringFailureDetails("validation_failed", "Verify the core and run hoopa apply", map[string]any{"reason": "global_apply_required"})
	}
	commit, err := lock.CommitRingConfig(s.daemonLock, fresh.next, expectedRevision, "")
	lock.Close()
	if err != nil {
		if dirSyncUnconfirmed(err) {
			_ = s.ring.ReconcileCommittedArmedTemplate(p.config)
			s.invalidateCoreEvidence()
		}
		return ringConfigFailure(err)
	}
	settlement, cancel := s.settlement(ctx)
	defer cancel()
	if err := s.installRingConfig(settlement, p.config, p.ports, ringReceiptFor("", commit)); err != nil {
		_ = s.ring.ReconcileCommittedArmedTemplate(p.config)
		s.invalidateCoreEvidence()
		return s.ringErrorResponse(ringCommand{}, err)
	}
	p.prior = commit
	s.setCoreEvidence(p.coreRequired, commit)
	return ringSuccess(p.summary(true))
}

func ringConfigFailure(err error) jsonResponse {
	var cfg *store.RingConfigError
	switch {
	case errors.As(err, &cfg):
		return ringFailureDetails(cfg.Code, cfg.Hint, map[string]any{"field": cfg.Field})
	case errors.Is(err, context.Canceled):
		return ringFailure("request_canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return ringFailure("operation_timeout")
	case errors.Is(err, store.ErrRingStateUnsafe):
		return ringFailure("lockdown")
	default:
		return ringFailureDetails("validation_failed", "Cannot verify Ring configuration or port inventory", nil)
	}
}

func (p ringConfigPublication) matches(other ringConfigPublication) bool {
	return p.prior.Revision == other.prior.Revision && p.prior.Digest == other.prior.Digest &&
		p.next.Digest == other.next.Digest && p.next.CoreInputsDigest == other.next.CoreInputsDigest &&
		p.next.BindingDigest == other.next.BindingDigest
}

func (p ringConfigPublication) summary(applied bool) map[string]any {
	added, changed, removed := []string{}, []string{}, []string{}
	for name, digest := range p.next.Services {
		if prior, ok := p.prior.Services[name]; !ok {
			added = append(added, name)
		} else if prior != digest {
			changed = append(changed, name)
		}
	}
	for name := range p.prior.Services {
		if _, ok := p.next.Services[name]; !ok {
			removed = append(removed, name)
		}
	}
	sort.Strings(added)
	sort.Strings(changed)
	sort.Strings(removed)
	return map[string]any{
		"desired_digest": p.next.Digest, "committed_digest": p.prior.Digest, "committed_revision": p.prior.Revision,
		"changed": p.next.Digest != p.prior.Digest, "applied": applied, "core_required": p.coreRequired,
		"core_ready": p.coreReady, "global_apply_required": !p.coreReady,
		"services_added": added, "services_changed": changed, "services_removed": removed,
		"requires_revocation": sortedUnion(changed, removed, p.approvalRevocations), "starts": 0, "reloads": 0,
	}
}

// standaloneRingConfig never opens a core binary, binds a bridge, starts the
// plugin or dials a target. Compilation uses only local inputs. An absent core
// secret is normal in an inbound-only home.
func (s *Server) standaloneRingConfig(ctx context.Context, lock *store.ConfigLock) (ringConfigPublication, error) {
	var zero ringConfigPublication
	tx, err := store.ReadApplyTransaction(s.state)
	if err != nil || tx != nil || s.applyLastSyncPending() {
		return zero, store.ErrValidation
	}
	secret, err := store.ReadCoreSecret(s.state)
	if errors.Is(err, fs.ErrNotExist) {
		secret = compiler.DryRunSecret
	} else if err != nil {
		return zero, err
	}
	candidate, err := s.compile(lock, secret)
	if err != nil {
		return zero, err
	}
	p, err := s.buildRingPublication(ctx, lock, candidate)
	if err != nil {
		return zero, err
	}
	if candidate.Ring == nil && p.prior.Revision == 0 {
		return zero, &store.RingConfigError{Code: "invalid_ring_config", Field: store.RingConfigFile, Hint: "provide a Ring declaration"}
	}
	rt, err := core.ReadRuntime(s.state)
	if err != nil {
		s.invalidateObservedCore(ctx)
		return zero, err
	}
	c := p.config
	hasScheduleCap := false
	for _, w := range c.Schedule.Windows {
		if w.Outbound || w.Relay {
			hasScheduleCap = true
			break
		}
	}
	p.coreRequired = rt != nil || s.current.ActiveSnapshotID != "" || s.current.LKGSnapshotID != "" ||
		len(s.current.Routes) != 0 || s.current.CoreHealth != "stopped" || p.prior.CoreInputsDigest != "" ||
		candidate.RingReferenced || len(candidate.Manifest.Routes) > 0 || c.Outbound.Enabled || c.Relay.Enabled ||
		hasScheduleCap
	if !p.coreRequired {
		p.next.CoreInputsDigest, p.next.BindingDigest = "", ""
		p.coreReady = true
	} else {
		p.coreReady = p.prior.BaseDigest == p.next.BaseDigest && p.prior.CoreInputsDigest == p.next.CoreInputsDigest &&
			p.prior.BindingDigest == p.next.BindingDigest && secret != compiler.DryRunSecret
		if p.coreReady {
			p.coreReady = s.verifiedRingCore(ctx, candidate)
		}
	}
	return p, ctx.Err()
}

func (s *Server) verifiedRingCore(ctx context.Context, candidate compiler.Candidate) (ready bool) {
	if candidate.Manifest.SnapshotID != s.current.ActiveSnapshotID || candidate.ProvenanceID != s.current.ActiveProvenanceID {
		return false
	}
	defer func() {
		if !ready && ctx.Err() == nil {
			s.invalidateObservedCore(ctx)
		}
	}()
	if s.current.CoreHealth != "healthy" || s.unreconciledCoreDrift.Load() {
		return false
	}
	if candidate.ProvenanceID != "" {
		if _, err := store.ReadProvenance(s.state, candidate.ProvenanceID); err != nil {
			return false
		}
	}
	work, err := s.inspectCore(ctx)
	if err != nil || work.runtime == nil || candidate.RingReferenced && !s.ringPublished(work.runtime) {
		return false
	}
	if ok, err := s.hotCompatible(work, candidate.Manifest); err != nil || !ok {
		return false
	}
	return s.verifyEndpoints(ctx, work, candidate.Manifest, nil, false) == nil
}

// Read the original normalized declaration. The compiler may have filled in
// a frozen enrollment suffix for a route, which is part of the core digest.
func (s *Server) ringPublication(lock *store.ConfigLock, candidate compiler.Candidate) (ringConfigPublication, error) {
	return s.buildRingPublication(context.Background(), lock, candidate)
}

func (s *Server) buildRingPublication(ctx context.Context, lock *store.ConfigLock, candidate compiler.Candidate) (ringConfigPublication, error) {
	var p ringConfigPublication
	cfg, present, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		return p, err
	}
	if present != (candidate.Ring != nil) {
		return p, applyInputConflict()
	}
	if present {
		compiled := *candidate.Ring
		if cfg.Node.MagicDNSSuffix == "" {
			compiled.Node.MagicDNSSuffix = ""
		}
		if store.RingConfigDigest(compiled) != store.RingConfigDigest(cfg) {
			return p, applyInputConflict()
		}
	}
	p.config = cfg
	p.prior, err = store.LoadRingCommit(s.state)
	if err != nil {
		return p, err
	}
	bindingDigest, err := s.ringBindingDigest(ctx)
	if err != nil {
		return p, err
	}
	if p.prior.CoreInputsDigest != "" && p.prior.BindingDigest != bindingDigest {
		s.invalidateObservedCore(ctx)
	}
	p.next = store.NewRingCommit(cfg, candidate.CoreInputsSHA256, bindingDigest)
	p.ports = manifestReservedPorts(candidate.Manifest)
	services, err := store.LoadRingServices(s.state)
	if err != nil {
		return p, err
	}
	p.approvalRevocations = store.RingServiceRevocations(services.Approvals, cfg)
	return p, nil
}

func (s *Server) ringBindingDigest(ctx context.Context) (string, error) {
	if s.ring == nil {
		return "", store.ErrRingStateUnsafe
	}
	binding, err := store.FrozenRingBinding(s.state)
	if err != nil || !binding.Equal(s.ring.Snapshot().Binding) {
		s.invalidateObservedCore(ctx)
		return "", store.ErrRingStateUnsafe
	}
	if !binding.Valid() {
		return "", nil
	}
	raw, _ := store.CanonicalJSON(binding.Identity())
	return store.SHA256Hex(raw), nil
}

func (s *Server) tightenRingConfig(ctx context.Context, p ringConfigPublication) error {
	plan, err := s.ring.PlanAppliedConfig(ctx, p.config, p.ports)
	if err != nil {
		return err
	}
	return s.ring.TightenForApply(ctx, plan)
}

func ringReceiptFor(txID string, commit store.RingCommit) ring.ConfigCommitReceipt {
	return ring.ConfigCommitReceipt{TxID: txID, Revision: commit.Revision, Digest: commit.Digest}
}

func (s *Server) installRingConfig(ctx context.Context, cfg store.RingConfiguration, ports []uint16, receipt ring.ConfigCommitReceipt) error {
	if err := s.ring.InstallCommittedConfig(ctx, cfg, ports, receipt); err != nil {
		return err
	}
	s.lastReconciledRingSHA = receipt.Digest
	return nil
}

// The best-effort runtime reservation callback also serves diagnostics. A
// publication must additionally reject missing or inconsistent source files.
func (s *Server) ringInventory() ([]uint16, []wire.Lease, error) {
	var ports []uint16
	var leases []wire.Lease
	if s.ring != nil {
		var err error
		ports, leases, err = s.ring.ConfigInventory()
		if err != nil {
			return nil, nil, err
		}
	}
	disk, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir)
	if err != nil || disk.ConfigDir != s.current.ConfigDir || disk.ActiveSnapshotID != s.current.ActiveSnapshotID || disk.Generation != s.current.Generation ||
		disk.ActiveProvenanceID != s.current.ActiveProvenanceID || disk.CommittedTxID != s.current.CommittedTxID ||
		disk.LKGSnapshotID != s.current.LKGSnapshotID || disk.CoreHealth != s.current.CoreHealth || len(disk.Routes) != len(s.current.Routes) {
		return nil, nil, store.ErrValidation
	}
	if disk.ActiveSnapshotID == "" {
		if len(disk.Routes) > 0 || disk.CoreHealth == "healthy" {
			return nil, nil, store.ErrValidation
		}
		return ports, leases, nil
	}
	active, err := s.managedBundle(disk.ActiveSnapshotID)
	if err != nil || len(active.Manifest.Routes) != len(disk.Routes) {
		return nil, nil, store.ErrValidation
	}
	for _, r := range active.Manifest.Routes {
		for _, published := range []store.ActiveRouteState{disk.Routes[r.Name], s.current.Routes[r.Name]} {
			if published.Type != r.Type || published.ListenHost != r.ListenHost || published.ListenPort != r.ListenPort ||
				published.ProxyURL != r.ProxyURL {
				return nil, nil, store.ErrValidation
			}
		}
	}
	return append(ports, manifestReservedPorts(active.Manifest)...), leases, nil
}

func (s *Server) refreshServiceCoreReady(ctx context.Context) {
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	s.refreshServiceCoreReadyLocked(ctx)
}

func (s *Server) invalidateCoreEvidence() {
	if s.ring != nil {
		s.ring.InvalidateCoreEvidence()
	}
}

func (s *Server) invalidateForCoreMutation() {
	if s.ring != nil {
		// Starting a core also closes the exemption for an inbound-only home.
		s.ring.SetCoreEvidence(ring.CoreEvidence{Required: true})
		s.ring.InvalidateCoreEvidence()
	}
}

func (s *Server) setCoreEvidence(required bool, commit store.RingCommit) {
	s.ring.SetCoreEvidence(ring.CoreEvidence{
		Required: required, Ready: true, SnapshotID: s.current.ActiveSnapshotID,
		CoreGeneration: s.current.Generation, BindingDigest: commit.BindingDigest, CommitRevision: commit.Revision,
	})
}

func (s *Server) refreshServiceCoreReadyLocked(ctx context.Context) {
	if s.ring == nil || ctx.Err() != nil {
		return
	}
	commit, err := s.verifiedRingCommit(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.invalidateCoreEvidence()
		}
		return
	}
	s.setCoreEvidence(commit.CoreInputsDigest != "", commit)
}

func (s *Server) verifiedRingCommit(ctx context.Context) (store.RingCommit, error) {
	commit, err := store.LoadRingCommit(s.state)
	if err != nil || commit.Revision == 0 || commit.Digest != s.lastReconciledRingSHA {
		return store.RingCommit{}, store.ErrRingStateUnsafe
	}
	if s.w2DirSyncPendingTxID.Load() != nil || s.pendingRingApplyRelease != nil {
		return store.RingCommit{}, store.ErrRingStateUnsafe
	}
	binding, err := s.ringBindingDigest(ctx)
	if err != nil || commit.CoreInputsDigest != "" && binding != commit.BindingDigest {
		return store.RingCommit{}, store.ErrRingStateUnsafe
	}
	if commit.CoreInputsDigest == "" {
		rt, err := core.ReadRuntime(s.state)
		if err != nil || rt != nil || s.current.CoreHealth != "stopped" || s.current.ActiveSnapshotID != "" {
			return store.RingCommit{}, store.ErrRingStateUnsafe
		}
		return commit, nil
	}
	lock, err := s.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return store.RingCommit{}, err
	}
	defer lock.Close()
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return store.RingCommit{}, err
	}
	candidate, err := s.compile(lock, secret)
	if err != nil || candidate.CoreInputsSHA256 != commit.CoreInputsDigest || !s.verifiedRingCore(ctx, candidate) {
		return store.RingCommit{}, store.ErrRingStateUnsafe
	}
	return commit, nil
}
