package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/health"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

type outageScheduler struct {
	// Never nest with runtimeMu, .config.lock, or probeBudgetMu.
	outageCommitMu     sync.Mutex
	outageCond         *sync.Cond
	roundActive        bool
	activeRound        *activeOutageRound
	outageEpochVersion atomic.Uint64
	epochChanging      int
	lastAppliedSeq     map[string]uint64
	epochComponents    map[string]string
	currentEpochKey    string

	epochSeq               atomic.Uint64
	targetsReloadMu        sync.Mutex
	targetsDigest          string // guarded by targetsReloadMu
	targetsRevision        uint64 // guarded by targetsReloadMu
	targetsNeedApply       bool   // guarded by targetsReloadMu
	appliedTargetsRevision uint64 // guarded by outageCommitMu
	publicationLoad        bool   // guarded by telemetryBarrier
	publicationSeq         int64  // guarded by telemetryBarrier
	publicationLoaded      bool   // guarded by telemetryBarrier

	// Guarded by outageCommitMu.
	lastRoundEnd   time.Time
	partial        bool
	resetPending   bool
	targetsChanged bool
}

type activeOutageRound struct {
	overlapSeen bool // guarded by outageCommitMu
	coreEpoch   uint64
	version     uint64
	changing    bool
	request     meter.OutageCommitRequest // owned by the executing goroutine
	runtime     *core.CoreRuntimeState
	listeners   []outageRoundListener
}

type outageRoundListener struct {
	routeIndex int
	endpoint   store.Endpoint
}

func (s *outageScheduler) initOutageLocked() {
	if s.outageCond != nil {
		return
	}
	s.outageCond = sync.NewCond(&s.outageCommitMu)
	s.lastAppliedSeq = make(map[string]uint64)
	s.epochComponents = make(map[string]string)
	s.currentEpochKey = health.EpochKey("", 0, "", "")
}

func (s *outageScheduler) BeginEpochChange() {
	s.outageCommitMu.Lock()
	defer s.outageCommitMu.Unlock()
	s.initOutageLocked()
	s.epochChanging++
	s.outageEpochVersion.Add(1)
}

// Mint the sequence while the component's authoritative lock is held.
func (s *outageScheduler) nextEpochSeq() uint64 { return s.epochSeq.Add(1) }

func (s *outageScheduler) EndEpochChange(component string, authSeq uint64, value string) {
	s.endEpochChange(component, authSeq, value, 0)
}

func (s *outageScheduler) endEpochChange(component string, authSeq uint64, value string, targetsRevision uint64) {
	s.outageCommitMu.Lock()
	defer s.outageCommitMu.Unlock()
	s.epochChanging--
	s.outageEpochVersion.Add(1)
	if authSeq > s.lastAppliedSeq[component] {
		if component == "targets" {
			s.targetsChanged = s.targetsChanged || (s.lastAppliedSeq[component] != 0 &&
				(s.epochComponents[component] != value || targetsRevision > s.appliedTargetsRevision))
			s.appliedTargetsRevision = targetsRevision
		}
		s.lastAppliedSeq[component] = authSeq
		s.epochComponents[component] = value
		pubSeq, digest, _ := strings.Cut(s.epochComponents["publication"], ":")
		seq, _ := strconv.ParseInt(pubSeq, 10, 64)
		s.currentEpochKey = health.EpochKey(s.epochComponents["core"], seq, digest, s.epochComponents["targets"])
	}
	s.outageCond.Broadcast()
}

// outageCoreComponent is sampled under runtimeMu at settlement.
func (s *Server) outageCoreComponent() string {
	if s.state == nil {
		return ""
	}
	runtime, err := core.ReadRuntime(s.state)
	if err != nil || runtime == nil {
		return ""
	}
	return outageCoreKey(runtime.CoreIdentity)
}

func outageCoreKey(id route.CoreIdentity) string {
	return fmt.Sprintf("%s:%d:%d", id.BootToken(), id.PID, id.StartToken())
}

func outageTargetsKey(cfg store.EffectiveHealthOutageConfig) string {
	return store.OutageTargetsDigest(cfg.Targets, cfg.AllowLoopbackTargets)
}

// Observe digests in config read order and re-read after opening the epoch
// bracket. The revision preserves intermediate changes across reversed Ends.
func (s *Server) loadOutageConfig(ctx context.Context) (store.Config, error) {
	s.targetsReloadMu.Lock()
	cfg, err := s.loadEffectiveConfigObserved(ctx, func(cfg store.Config) {
		s.observeOutageTargets(outageTargetsKey(cfg.EffectiveHealth().Outage))
	})
	if err != nil || !s.targetsNeedApply {
		s.targetsReloadMu.Unlock()
		return cfg, err
	}

	s.BeginEpochChange()
	var seq uint64
	cfg, reloadErr := s.loadEffectiveConfigObserved(ctx, func(cfg store.Config) {
		s.observeOutageTargets(outageTargetsKey(cfg.EffectiveHealth().Outage))
		seq = s.nextEpochSeq()
		s.targetsNeedApply = false
	})
	key, revision := s.targetsDigest, s.targetsRevision
	s.targetsReloadMu.Unlock()
	s.endEpochChange("targets", seq, key, revision)
	return cfg, reloadErr
}

// observeOutageTargets runs under targetsReloadMu and the shared config lock.
func (s *Server) observeOutageTargets(key string) {
	if key == s.targetsDigest {
		return
	}
	s.targetsDigest = key
	s.targetsRevision++
	s.targetsNeedApply = true
}

type outagePublication struct {
	seq           int64
	snapshotID    string
	provenanceID  string
	known         bool
	routes        []store.ProvenanceRoute
	subscriptions []store.ProvenanceSubscription
	pools         []store.ProvenancePool
}

func (s *Server) readOutagePublication(ctx context.Context) (outagePublication, error) {
	var p outagePublication
	var routes, subs, pools string
	err := s.telemetry.WriterDB().QueryRowContext(ctx, `
		SELECT publication_seq, snapshot_id, provenance_id, provenance_known, routes_json, subscriptions_json, COALESCE(pools_json, '[]')
		FROM publication_provenance ORDER BY publication_seq DESC LIMIT 1
	`).Scan(&p.seq, &p.snapshotID, &p.provenanceID, &p.known, &routes, &subs, &pools)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	return p, errors.Join(json.Unmarshal([]byte(routes), &p.routes), json.Unmarshal([]byte(subs), &p.subscriptions), json.Unmarshal([]byte(pools), &p.pools))
}

func (p outagePublication) epochComponent() string {
	return strconv.FormatInt(p.seq, 10) + ":" + health.CandidateDigestWithPools(p.routes, p.subscriptions, p.pools)
}

func (s *Server) readOutageInventory(ctx context.Context, active *store.RuntimeState, pub outagePublication, runtime *core.CoreRuntimeState) (health.OutageInventory, error) {
	entries, err := s.readRouteInventory(ctx, active, runtime)
	if err != nil {
		return health.OutageInventory{}, err
	}
	var inv health.OutageInventory
	routes := make(map[string]store.ProvenanceRoute)
	subs := make(map[string]store.ProvenanceSubscription)
	pools := make(map[string]store.ProvenancePool)
	pendingHandoff := false
	switch {
	case active == nil || active.ActiveSnapshotID == "":
	case pub.known && pub.snapshotID == active.ActiveSnapshotID && pub.provenanceID == active.ActiveProvenanceID:
		for _, r := range pub.routes {
			routes[r.Name] = r
		}
		for _, sub := range pub.subscriptions {
			subs[sub.RegistrationID] = sub
		}
		for _, p := range pub.pools {
			pools[p.Name] = p
		}
	case active.ActiveProvenanceID == "":
		// Routes in a re-adopted v0.1 snapshot still have verified
		// candidates, with no registration membership evidence.
		bundle, err := store.ReadSnapshot(s.state, active.ActiveSnapshotID)
		if err != nil {
			return inv, err
		}
		for _, r := range bundle.Manifest.Routes {
			routes[r.Name] = store.ProvenanceRoute{
				Name: r.Name, Type: r.Type, EmptyRejected: r.EmptyRejected, EligibleCandidates: r.Candidates,
			}
		}
		for _, p := range bundle.Manifest.Pools {
			pools[p.Name] = store.ProvenancePool{
				Name: p.Name, Kind: p.Kind, EmptyRejected: p.EmptyRejected, EligibleCandidates: p.Candidates,
			}
		}
	default:
		// A recovered publication handoff may still be pending. It cannot
		// supply evidence for a different runtime snapshot.
		pendingHandoff = true
		for i := range entries {
			if entries[i].Status == "available" {
				entries[i].Status, entries[i].Reason = "unavailable", "changing"
			}
		}
	}
	backedNodes := make(map[string]bool)
	coreStopped := active != nil && active.CoreHealth == "stopped"
	publicationID := ""
	if active != nil {
		publicationID = fmt.Sprintf("%d:%s:%s", pub.seq, active.ActiveSnapshotID, active.ActiveProvenanceID)
	}
	privateTS := make(map[string]bool)
	if active != nil && active.ActiveSnapshotID != "" && s.state != nil {
		if bundle, readErr := store.ReadSnapshot(s.state, active.ActiveSnapshotID); readErr == nil {
			for _, ob := range bundle.Manifest.TailscaleOutbounds {
				if !ob.PublicProbeEligible {
					privateTS[ob.ProxyName] = true
				}
			}
		}
	}
	filterPublicCandidates := func(cands []string) ([]string, string) {
		if len(privateTS) == 0 || len(cands) == 0 {
			return cands, ""
		}
		public := make([]string, 0, len(cands))
		for _, c := range cands {
			if !privateTS[c] {
				public = append(public, c)
			}
		}
		if len(public) == 0 {
			return nil, "private_tailscale_outbound"
		}
		return public, ""
	}
	for _, entry := range entries {
		r := routes[entry.RouteName]
		r.Name, r.Type = entry.RouteName, entry.RouteType
		coreStopped = coreStopped || entry.Reason == "core_stopped"
		ineligibleReason := ""
		r.EligibleCandidates, ineligibleReason = filterPublicCandidates(r.EligibleCandidates)
		if active != nil {
			if _, published := active.Routes[entry.RouteName]; published {
				for _, node := range r.EligibleCandidates {
					backedNodes[node] = true
				}
			}
		}
		inv.Routes = append(inv.Routes, health.OutageRoute{
			ProvenanceRoute: r, Status: entry.Status, Reason: entry.Reason,
			IneligibleReason:       ineligibleReason,
			CurrentCandidateDigest: outageCandidateDigest(publicationID, r.EligibleCandidates),
		})
	}

	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return inv, err
	}
	defer lock.Close()
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return inv, err
	}
	for _, declared := range poolsFile.Pools {
		p, published := pools[declared.Name]
		p.Name = declared.Name
		if p.Kind == "" {
			p.Kind = declared.Kind()
		}
		status, reason := "unpublished", "unpublished"
		switch {
		case coreStopped || runtime == nil:
			status, reason = "unavailable", "core_stopped"
		case active != nil && active.CoreHealth == "isolated":
			status, reason = "unavailable", "isolated"
		case pendingHandoff:
			status, reason = "unavailable", "changing"
		case !published:
			status, reason = "unpublished", "unpublished"
		case p.EmptyRejected:
			status, reason = "unavailable", "empty_rejected"
		default:
			status, reason = "available", "ok"
			for _, node := range p.EligibleCandidates {
				backedNodes[node] = true
			}
		}
		ineligibleReason := ""
		p.EligibleCandidates, ineligibleReason = filterPublicCandidates(p.EligibleCandidates)
		if status == "available" && ineligibleReason == "" {
			for _, node := range p.EligibleCandidates {
				backedNodes[node] = true
			}
		}
		inv.Pools = append(inv.Pools, health.OutagePool{
			ProvenancePool: p, Status: status, Reason: reason,
			IneligibleReason:       ineligibleReason,
			CurrentCandidateDigest: outageCandidateDigest(publicationID, p.EligibleCandidates),
		})
	}
	files, err := lock.Root().ReadDirNames("subscriptions")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return inv, err
	}
	for _, file := range files {
		name, ok := strings.CutSuffix(file, ".yaml")
		if !ok || sub.ValidateName(name) != nil {
			continue
		}
		source, err := sub.LoadSource(lock.Root(), name)
		if err != nil {
			return inv, err
		}
		if source.RegistrationID == "" {
			continue
		}
		membership := subs[source.RegistrationID]
		membership.Name, membership.RegistrationID = name, source.RegistrationID
		reason := ""
		hasBacked := false
		for _, node := range membership.AllNodes {
			if backedNodes[node] {
				hasBacked = true
				break
			}
		}
		switch {
		case coreStopped:
			reason = "core_stopped"
		case !hasBacked:
			reason = "unpublished"
		}
		inv.Subscriptions = append(inv.Subscriptions, health.OutageSubscription{
			ProvenanceSubscription: membership, IneligibleReason: reason,
			CurrentCandidateDigest: outageCandidateDigest(publicationID, membership.AllNodes),
		})
	}
	return inv, nil
}

func outageCandidateDigest(publicationID string, candidates []string) string {
	nodes := append([]string{}, candidates...)
	sort.Strings(nodes)
	raw, _ := json.Marshal([]any{publicationID, compactStrings(nodes)})
	return store.SHA256Hex(raw)
}

// Captured registrations are checked against disk even when the journal
// importer has not acknowledged their retirement in SQLite yet.
func (s *Server) retiredOutageRegistrations(ctx context.Context, subscriptions []health.OutageSubscription) (map[string]bool, error) {
	if len(subscriptions) == 0 {
		return nil, nil
	}
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	cache, err := store.OpenRootReadOnly(s.paths.CacheDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if cache != nil {
		defer cache.Close()
	}
	retired := make(map[string]bool)
	for _, captured := range subscriptions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stale, err := outageRegistrationRetired(cache, lock.Root(), captured)
		if err != nil {
			return nil, err
		}
		if stale {
			retired[captured.RegistrationID] = true
		}
	}
	return retired, nil
}

func outageRegistrationRetired(cache, config *store.Root, captured health.OutageSubscription) (bool, error) {
	head, err := readObservationHead(cache, captured.RegistrationID)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if head.Retired {
		return true, nil
	}
	source, err := sub.LoadSource(config, captured.Name)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	return err == nil && source.RegistrationID != captured.RegistrationID, err
}

// verifyOutageEvidence reads atomically replaced declarations inside SQLite
// settlement without acquiring .config.lock. The final check runs under the
// shared retirement lock, which serializes route and subscription removal.
func (s *Server) verifyOutageEvidence(ctx context.Context, inventory health.OutageInventory) (bool, error) {
	eligibleRoutes := make(map[string]bool)
	for _, r := range inventory.Routes {
		if r.Status == "available" && (r.Reason == "" || r.Reason == "ok") && !r.EmptyRejected {
			eligibleRoutes[r.Name] = true
		}
	}
	eligiblePools := make(map[string]bool)
	for _, p := range inventory.Pools {
		if p.Status == "available" && (p.Reason == "" || p.Reason == "ok") && !p.EmptyRejected {
			eligiblePools[p.Name] = true
		}
	}
	if len(eligibleRoutes) == 0 && len(eligiblePools) == 0 && len(inventory.Subscriptions) == 0 {
		return false, nil
	}
	config, err := store.OpenRootReadOnly(s.paths.ConfigDir)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer config.Close()
	if len(eligibleRoutes) > 0 {
		// An interrupted default-route removal can leave a durable intent
		// before routes.yaml changes. Read it first so concurrent replay either
		// leaves a visible intent here or has already updated routes.yaml.
		var removal struct {
			Op    string `json:"op"`
			Route string `json:"route"`
		}
		if err := config.ReadJSON(".config-tx.json", &removal); err == nil {
			if removal.Op != "remove_route_clear_default" || store.ValidateRouteName(removal.Route) != nil {
				return false, errors.New("invalid configuration transaction intent")
			}
			if eligibleRoutes[removal.Route] {
				return true, nil
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		data, err := config.ReadFile(store.RoutesFile)
		if errors.Is(err, fs.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		var declared route.File
		if err := store.DecodeYAML(data, &declared); err != nil {
			return false, err
		}
		if declared.SchemaVersion != store.SchemaVersion || declared.Routes == nil {
			return false, errors.New("routes.yaml must contain a v1 route list")
		}
		for _, r := range declared.Routes {
			delete(eligibleRoutes, r.Name)
		}
		if len(eligibleRoutes) > 0 {
			return true, nil
		}
	}
	if len(eligiblePools) > 0 {
		data, err := config.ReadFile(store.PoolsFile)
		if errors.Is(err, fs.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		var declared route.PoolsFile
		if err := store.DecodeYAML(data, &declared); err != nil {
			return false, err
		}
		if declared.SchemaVersion != store.SchemaVersion || declared.Pools == nil {
			return false, errors.New("pools.yaml must contain a v1 pool list")
		}
		for _, p := range declared.Pools {
			delete(eligiblePools, p.Name)
		}
		if len(eligiblePools) > 0 {
			return true, nil
		}
	}
	if len(inventory.Subscriptions) == 0 {
		return false, nil
	}
	cache, err := store.OpenRootReadOnly(s.paths.CacheDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if cache != nil {
		defer cache.Close()
	}
	for _, captured := range inventory.Subscriptions {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if stale, err := outageRegistrationRetired(cache, config, captured); stale || err != nil {
			return stale, err
		}
	}
	return false, nil
}

func (s *Server) verifyOutageListeners(ctx context.Context, round *activeOutageRound) (bool, error) {
	for _, listener := range round.listeners {
		if s.opts.beforeOutageListenerCheck != nil {
			s.opts.beforeOutageListenerCheck(ctx)
		}
		owned, err := ownsListener(ctx, round.runtime, listener.endpoint)
		if core.IsStaleProcess(err) {
			return true, nil
		}
		if err != nil || !owned {
			return err == nil, err
		}
	}
	return false, nil
}

func (s *Server) reconcileOutageInventory(ctx context.Context) error {
	s.outageCommitMu.Lock()
	version := s.outageEpochVersion.Load()
	changing := s.epochChanging > 0
	s.outageCommitMu.Unlock()
	if changing {
		return nil
	}
	pub, err := s.readOutagePublication(ctx)
	if err != nil {
		return err
	}
	active := s.publishedRuntime.Load()
	if active != nil && active.CoreHealth != "stopped" && active.ActiveSnapshotID != "" &&
		active.ActiveProvenanceID != "" && (!pub.known || pub.snapshotID != active.ActiveSnapshotID ||
		pub.provenanceID != active.ActiveProvenanceID) {
		return nil // Wait for the settled publication's handoff.
	}
	runtime, err := core.ReadRuntime(s.state)
	if err != nil {
		return err
	}
	capturedAt := time.Now().UTC()
	inv, err := s.readOutageInventory(ctx, active, pub, runtime)
	if err != nil {
		return err
	}
	if s.opts.afterOutageInventoryRead != nil {
		s.opts.afterOutageInventoryRead(ctx)
	}
	sink := s.prepareIncidentSink(ctx)
	s.outageCommitMu.Lock()
	defer s.outageCommitMu.Unlock()
	if version != s.outageEpochVersion.Load() {
		return nil
	}
	return meter.ReconcileOutageInventoryStoreAt(ctx, s.telemetry, inv, capturedAt, time.Now().UTC(), sink)
}

func (s *Server) reconcileOutageInventoryBestEffort(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	if err := s.reconcileOutageInventory(ctx); err != nil && ctx.Err() == nil {
		log.Printf("hoopa: reconcile outage inventory: %s", s.redactHealthError(err.Error()))
	}
}

func (s *Server) runManualOutageCheck(ctx context.Context, cfg store.Config) (meter.OutageRoundRecord, error) {
	return s.runOutageRound(ctx, "manual", cfg)
}

func (s *Server) runOutageRound(ctx context.Context, trigger string, cfg store.Config) (meter.OutageRoundRecord, error) {
	outage := cfg.EffectiveHealth().Outage
	// Scheduled overlap must linearize before doing any inventory reads.
	s.outageCommitMu.Lock()
	s.initOutageLocked()
	if trigger == "manual" && s.roundActive {
		stop := context.AfterFunc(ctx, func() {
			s.outageCommitMu.Lock()
			defer s.outageCommitMu.Unlock()
			s.outageCond.Broadcast()
		})
		for s.roundActive && ctx.Err() == nil {
			s.outageCond.Wait()
		}
		stop()
	}
	if err := ctx.Err(); err != nil {
		s.outageCommitMu.Unlock()
		return meter.OutageRoundRecord{}, err
	}
	now := time.Now().UTC()
	if s.roundActive {
		s.activeRound.overlapSeen = true
		round, err := meter.PersistOverlapSkipWithTrigger(ctx, s.telemetry, trigger, now, time.Now().UTC(), s.currentEpochKey, nil)
		if err == nil {
			s.partial = false
		}
		s.outageCommitMu.Unlock()
		s.wakeHealthPublisher()
		return round, err
	}
	barrierCtx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	pub, err := s.readOutagePublication(barrierCtx)
	if err == nil && ((outage.Enabled && s.partial) || s.targetsChanged || s.resetPending) {
		err = s.resetMissedOutageStreaksLocked(barrierCtx, outage, now)
	}
	if err != nil {
		s.outageCommitMu.Unlock()
		return meter.OutageRoundRecord{}, err
	}
	targetsMismatch := s.epochComponents["targets"] != outageTargetsKey(outage)
	round := &activeOutageRound{
		coreEpoch: s.coreMutationEpoch.Load(), version: s.outageEpochVersion.Load(),
		changing: s.epochChanging > 0 || targetsMismatch ||
			s.epochComponents["publication"] != pub.epochComponent(),
		request: meter.OutageCommitRequest{
			Config: outage, TriggerKind: trigger, StartedAt: now, EpochKey: s.currentEpochKey,
			StartPublicationSeq: pub.seq, ExecutionStatus: "interrupted", DirectCheckOutcome: "not_run", Outcome: "interrupted",
		},
	}
	s.roundActive, s.activeRound = true, round
	s.outageCommitMu.Unlock()

	if targetsMismatch {
		return s.commitActiveOutageRound(ctx, ctx, round)
	}

	deadline := min(max(4*time.Duration(outage.TimeoutMS)*time.Millisecond, 30*time.Second),
		time.Duration(outage.ConfirmationWindowSec)*time.Second)
	if s.opts.outageRoundDeadline > 0 {
		deadline = min(deadline, s.opts.outageRoundDeadline)
	}
	roundCtx, stopRound := context.WithDeadline(ctx, now.Add(deadline))
	defer stopRound()
	s.executeOutageRound(roundCtx, round, pub, cfg.Probe.Concurrency)
	// Observe disk edits to targets even if they occurred between scheduler polls.
	if roundCtx.Err() == nil {
		check, stopCheck := context.WithTimeout(roundCtx, telemetryBarrierTimeout)
		_, err := s.loadOutageConfig(check)
		stopCheck()
		if err != nil && !hasDirectOutageDiagnostic(round.request.DirectCheckOutcome) {
			round.request.ExecutionStatus, round.request.Outcome = "interrupted", "interrupted"
		}
	}
	s.outageCommitMu.Lock()
	round.changing = s.outageEpochChangedLocked(round)
	s.outageCommitMu.Unlock()
	return s.commitActiveOutageRound(ctx, roundCtx, round)
}

func (s *Server) outageEpochChangedLocked(round *activeOutageRound) bool {
	return round.changing || s.epochChanging > 0 || s.outageEpochVersion.Load() != round.version ||
		s.currentEpochKey != round.request.EpochKey || s.coreMutationEpoch.Load() != round.coreEpoch ||
		round.request.Outcome == "epoch_changed"
}

func (s *Server) commitActiveOutageRound(ctx, roundCtx context.Context, round *activeOutageRound) (meter.OutageRoundRecord, error) {
	sink := s.prepareIncidentSink(roundCtx)
	req := round.request
	var retirementErr error
	if req.Outcome == "completed" && roundCtx.Err() == nil && !round.changing {
		checkCtx, cancel := context.WithTimeout(roundCtx, telemetryBarrierTimeout)
		req.RetiredRegistrations, retirementErr = s.retiredOutageRegistrations(checkCtx, req.Inventory.Subscriptions)
		cancel()
		if retirementErr != nil && roundCtx.Err() == nil {
			log.Printf("hoopa: verify outage registration retirement: %s", s.redactHealthError(retirementErr.Error()))
		}
	}
	if s.opts.BeforeOutageCommit != nil {
		// The precheck has released .config.lock. Disk changes from this point
		// are fenced by VerifyBeforeCommit inside the SQLite transaction.
		s.opts.BeforeOutageCommit(roundCtx)
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), telemetryBarrierTimeout)
	defer cancel()

	s.outageCommitMu.Lock()
	req.CurrentEpochKey = s.currentEpochKey
	switch {
	case s.outageEpochChangedLocked(round):
		req.ExecutionStatus, req.Outcome = "epoch_changed", "epoch_changed"
	case round.overlapSeen:
		req.ExecutionStatus, req.Outcome = "skipped_capacity", "skipped_capacity"
	case retirementErr != nil || (!hasDirectOutageDiagnostic(req.DirectCheckOutcome) && (roundCtx.Err() != nil || s.probeDispatchStopped())):
		req.ExecutionStatus, req.Outcome = "interrupted", "interrupted"
	}
	if req.Outcome == "skipped_capacity" {
		// A loss observed during the recheck supersedes earlier inventory.
		for _, listener := range round.listeners {
			recheckAt := time.Now().UTC()
			owned, err := ownsListener(commitCtx, round.runtime, listener.endpoint)
			r := &req.Inventory.Routes[listener.routeIndex]
			switch {
			case core.IsStaleProcess(err), err == nil && !owned:
				r.Status, r.Reason = "unavailable", "listener_missing"
			case err != nil:
				r.Status, r.Reason = "unavailable", "identity_unverified"
			default:
				continue
			}
			if req.RouteCapturedAt == nil {
				req.RouteCapturedAt = make(map[string]time.Time)
			}
			req.RouteCapturedAt[r.Name] = recheckAt
		}
	}
	req.CompletedAt = time.Now().UTC()
	req.RefreshCompletedAt = true
	if req.Outcome == "completed" {
		req.CheckInterrupted = func() bool { return roundCtx.Err() != nil || s.probeDispatchStopped() }
		req.VerifyBeforeCommit = func(ctx context.Context) (bool, error) {
			if stale, err := s.verifyOutageEvidence(ctx, req.Inventory); stale || err != nil {
				return stale, err
			}
			return s.verifyOutageListeners(ctx, round)
		}
		req.CommitFence = func(ctx context.Context, commit func() error) (string, error) {
			if req.CheckInterrupted() {
				return "interrupted", nil
			}
			if stale, err := s.verifyOutageListeners(ctx, round); err != nil {
				return "", err
			} else if stale {
				return "epoch_changed", nil
			}
			// Serialize the final declaration checks and commit with removal.
			retireLock, err := s.paths.LockSubRetireContext(ctx, false)
			if err != nil {
				return "", err
			}
			defer retireLock.Close()
			if req.CheckInterrupted() {
				return "interrupted", nil
			}
			if stale, err := s.verifyOutageEvidence(ctx, req.Inventory); err != nil {
				return "", err
			} else if stale {
				return "epoch_changed", nil
			}
			if s.opts.afterOutageFinalSubRead != nil {
				s.opts.afterOutageFinalSubRead(ctx)
			}
			// Listener ownership can change while waiting for the leaf lock.
			// Recheck via procfs without acquiring any other lock.
			if stale, err := s.verifyOutageListeners(ctx, round); err != nil {
				return "", err
			} else if stale {
				return "epoch_changed", nil
			}
			if req.CheckInterrupted() {
				return "interrupted", nil
			}
			return "", commit()
		}
	}
	// CommitOutageRound checks publication and retirement before any verdict.
	// Only completed/ok/completed evaluates the candidate evidence.
	result, err := meter.CommitOutageRound(commitCtx, s.telemetry, req, sink)
	if err == nil {
		s.lastRoundEnd = req.CompletedAt
		if result.Round.CompletedAt != nil {
			if completed, err := meter.ParseTimestamp(*result.Round.CompletedAt); err == nil {
				s.lastRoundEnd = completed
			}
		}
		s.partial = result.HasPartialStreak
	}
	s.resetPending = err != nil
	s.roundActive, s.activeRound = false, nil
	s.outageCond.Broadcast()
	s.outageCommitMu.Unlock()
	s.wakeHealthPublisher()
	return result.Round, err
}

func (s *Server) resetMissedOutageStreaksLocked(ctx context.Context, cfg store.EffectiveHealthOutageConfig, now time.Time) error {
	reason := "interrupted"
	switch {
	case s.targetsChanged:
		reason = "targets_changed"
	case !s.resetPending:
		if !s.partial {
			return nil
		}
		gap := min(2*time.Duration(cfg.ReprobeIntervalSec)*time.Second, time.Duration(cfg.ConfirmationWindowSec)*time.Second)
		var oldestFailure sql.NullString
		err := s.telemetry.WriterDB().QueryRowContext(ctx, `
			SELECT MIN(last_fail_round_at) FROM outage_state AS o
			WHERE o.consecutive_fail_rounds > 0 AND NOT EXISTS (
				SELECT 1 FROM incidents AS i
				WHERE i.incident_key = o.scope_kind || '_outage:' || o.scope_name AND i.state = 'open'
			)
		`).Scan(&oldestFailure)
		if err != nil {
			return err
		}
		if !oldestFailure.Valid {
			s.partial = false
			return nil
		}
		lastFailure, err := meter.ParseTimestamp(oldestFailure.String)
		if err != nil {
			return err
		}
		if now.Sub(s.lastRoundEnd) <= gap && now.Sub(lastFailure) <= time.Duration(cfg.ConfirmationWindowSec)*time.Second {
			return nil
		}
		reason = "missed_round"
	}
	if _, err := meter.ResetPartialOutageStreaks(ctx, s.telemetry, "scheduled", reason, cfg.MinConsecutiveRounds, now); err != nil {
		return err
	}
	s.partial, s.targetsChanged, s.resetPending = false, false, false
	return nil
}

func (s *Server) outageLoop() {
	defer s.telemetryWG.Done()
	ctx := s.telemetryCtx
	if s.shutdown.preflightCtx != nil {
		preflight, cancel := s.shutdown.preflight(ctx)
		defer cancel()
		ctx = preflight
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var lastTick time.Time
	for ctx.Err() == nil {
		readCtx, stop := context.WithTimeout(ctx, telemetryBarrierTimeout)
		cfg, err := s.loadOutageConfig(readCtx)
		stop()
		outage := cfg.EffectiveHealth().Outage
		if err != nil || !outage.Enabled {
			lastTick = time.Time{}
		} else {
			s.outageCommitMu.Lock()
			lastEnd, partial := s.lastRoundEnd, s.partial
			s.outageCommitMu.Unlock()
			cadence := time.Duration(outage.IntervalSec) * time.Second
			trigger := "scheduled"
			if partial {
				cadence = time.Duration(outage.ReprobeIntervalSec) * time.Second
				trigger = "followup"
			}
			now := time.Now()
			if now.Sub(lastTick) >= cadence && now.Sub(lastEnd) >= cadence {
				lastTick = now
				workers.Add(1)
				go func() {
					defer workers.Done()
					if _, err := s.runOutageRound(ctx, trigger, cfg); err != nil && ctx.Err() == nil {
						log.Printf("hoopa: scheduled outage round: %s", s.redactHealthError(err.Error()))
					}
				}()
			}
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
		}
	}
}

func hasDirectOutageDiagnostic(outcome string) bool {
	return outcome == "local_network_loss" || outcome == "insufficient_targets"
}

func (s *Server) executeOutageRound(ctx context.Context, round *activeOutageRound, pub outagePublication, concurrency int) {
	req := &round.request
	targets, outcome := s.checkOutageTargets(ctx, req.Config)
	req.QualifyingTargets, req.DirectCheckOutcome = targets, outcome
	if hasDirectOutageDiagnostic(outcome) {
		req.ExecutionStatus, req.Outcome = "completed", outcome
	}
	if s.opts.AfterDirectChecks != nil {
		s.opts.AfterDirectChecks(ctx)
	}
	if outcome != "ok" || ctx.Err() != nil || round.changing {
		return
	}

	active := s.publishedRuntime.Load()
	runtime, err := core.ReadRuntime(s.state)
	if err != nil || runtime == nil {
		return
	}
	capturedAt := time.Now().UTC()
	inv, err := s.readOutageInventory(ctx, active, pub, runtime)
	if err != nil {
		return
	}
	req.Inventory, req.InventoryCapturedAt = inv, capturedAt
	round.runtime = runtime
	candidates := make(map[string]struct{})
	for i, r := range inv.Routes {
		if r.Status == "available" && (r.Reason == "" || r.Reason == "ok") && !r.EmptyRejected &&
			(r.Type == string(route.Pinned) || r.Type == string(route.RuleRouted)) && len(r.EligibleCandidates) > 0 {
			listener := active.Routes[r.Name]
			round.listeners = append(round.listeners, outageRoundListener{
				routeIndex: i,
				endpoint:   store.Endpoint{Protocol: "tcp", Host: listener.ListenHost, Port: listener.ListenPort},
			})
			for _, node := range r.EligibleCandidates {
				candidates[node] = struct{}{}
			}
		}
	}
	for _, p := range inv.Pools {
		if p.Status == "available" && (p.Reason == "" || p.Reason == "ok") && !p.EmptyRejected && len(p.EligibleCandidates) > 0 {
			for _, node := range p.EligibleCandidates {
				candidates[node] = struct{}{}
			}
		}
	}
	if len(candidates) == 0 {
		return
	}
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return
	}
	client, err := core.NewProbeClient(*runtime, secret, core.ClientOptions{
		VerifyPeer: s.opts.PeerVerify, ConnWrapHook: s.opts.ConnWrapHook,
	})
	if err != nil {
		return
	}

	req.Probes = make(map[string]map[string]health.ProbeOutcome, len(candidates))
	nodes := make([]string, 0, len(candidates))
	for node := range candidates {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	for _, node := range nodes {
		req.Probes[node] = make(map[string]health.ProbeOutcome, len(targets))
	}
	waveSize := min(max(1, concurrency), maxBackgroundProbeCeiling)
	matrixSize := len(nodes) * len(targets)
	for start := 0; start < matrixSize; start += waveSize {
		if s.outageEpochVersion.Load() != round.version {
			req.ExecutionStatus, req.Outcome = "epoch_changed", "epoch_changed"
			return
		}
		size := min(waveSize, matrixSize-start)
		wave, err := s.ReserveBackgroundProbeWave(ctx, runtime.CoreIdentity, round.coreEpoch, size)
		switch {
		case errors.Is(err, ErrBackgroundProbeEpochChanged):
			req.ExecutionStatus, req.Outcome = "epoch_changed", "epoch_changed"
			return
		case errors.Is(err, ErrBackgroundProbeCapacity):
			req.ExecutionStatus, req.Outcome = "skipped_capacity", "skipped_capacity"
			return
		case err != nil:
			return
		}
		results := make([]health.ProbeOutcome, size)
		var workers sync.WaitGroup
		for slot := range size {
			i := start + slot
			workers.Add(1)
			go func() {
				defer workers.Done()
				results[slot] = probeOutageCandidateAtEpoch(ctx, client, wave, round.version, slot, nodes[i/len(targets)], targets[i%len(targets)], req.Config.TimeoutMS)
			}()
		}
		workers.Wait()
		wave.Finish()
		for slot, result := range results {
			if result == health.ControllerError {
				return
			}
			i := start + slot
			req.Probes[nodes[i/len(targets)]][targets[i%len(targets)]] = result
		}
	}
	req.ExecutionStatus, req.Outcome = "completed", "completed"
}

func (w *BackgroundWaveReservation) BeforeDial(ctx context.Context) error {
	s := w.server
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.probeDispatchStopped() || s.budgetSealing || s.budgetSealed {
		return daemonStopping()
	}
	if !w.currentLocked() || w.epoch != s.budgetEpoch || s.budgetDirty {
		return ErrBackgroundProbeEpochChanged
	}
	return nil
}

func probeOutageCandidate(ctx context.Context, client *core.ProbeClient, wave *BackgroundWaveReservation, slot int, node, target string, timeoutMS int) health.ProbeOutcome {
	return probeOutageCandidateAtEpoch(ctx, client, wave, wave.server.outageEpochVersion.Load(), slot, node, target, timeoutMS)
}

func probeOutageCandidateAtEpoch(ctx context.Context, client *core.ProbeClient, wave *BackgroundWaveReservation, epoch uint64, slot int, node, target string, timeoutMS int) health.ProbeOutcome {
	if wave.BeforeDial(ctx) != nil || wave.server.outageEpochVersion.Load() != epoch {
		wave.ReleaseSlot(slot, false)
		return health.ControllerError
	}
	rpcCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond+time.Second)
	defer cancel()
	result, err := client.Delay(rpcCtx, node, target, timeoutMS, func() error {
		if err := wave.BeforeFirstWrite(rpcCtx, slot); err != nil {
			return err
		}
		if wave.server.outageEpochVersion.Load() != epoch {
			return ErrBackgroundProbeEpochChanged
		}
		return nil
	})
	wave.ReleaseSlot(slot, result.WroteAnyByte && !result.ResponseReceived)
	switch {
	case rpcCtx.Err() != nil:
		return health.ControllerError
	case err == nil && result.DelayMS != nil:
		return health.CandidateDelayOutcome(int64(*result.DelayMS))
	case errors.Is(err, core.ErrProbeTargetTimeout):
		return health.CandidateTargetFailed
	default:
		return health.ControllerError
	}
}

type outageDirectResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

func (s *Server) checkOutageTargets(ctx context.Context, cfg store.EffectiveHealthOutageConfig) ([]string, string) {
	directCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutMS)*time.Millisecond)
	defer cancel()
	resolver := s.opts.OutageDirectResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dial := s.opts.OutageDirectDialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ip, err := netip.ParseAddr(host)
			addresses := []netip.Addr{ip}
			if err != nil {
				addresses, err = resolver.LookupNetIP(directCtx, "ip", host)
				if err != nil {
					return nil, err
				}
			}
			err = errors.New("no permitted address for outage target")
			for _, peer := range addresses {
				if !peer.IsValid() || (!cfg.AllowLoopbackTargets && store.IsLoopbackOrUnspecifiedAddr(peer)) {
					continue
				}
				var conn net.Conn
				conn, err = dial(directCtx, network, net.JoinHostPort(peer.String(), port))
				if err == nil {
					if !cfg.AllowLoopbackTargets {
						actual, ok := conn.RemoteAddr().(*net.TCPAddr)
						if !ok || !actual.AddrPort().IsValid() || store.IsLoopbackOrUnspecifiedAddr(actual.AddrPort().Addr()) {
							_ = conn.Close()
							err = errors.New("forbidden outage target peer address")
							continue
						}
					}
					return conn, nil
				}
			}
			return nil, err
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	pass := make([]bool, len(cfg.Targets))
	finished := make([]bool, len(cfg.Targets))
	var workers sync.WaitGroup
	for i, target := range cfg.Targets {
		workers.Add(1)
		go func() {
			defer workers.Done()
			req, err := http.NewRequestWithContext(directCtx, http.MethodGet, target, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			finished[i] = err == nil || ctx.Err() == nil
			if err != nil {
				return
			}
			defer resp.Body.Close()
			pass[i] = resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent
		}()
	}
	workers.Wait()
	targets := []string{}
	keys := make(map[string]struct{})
	for i, target := range cfg.Targets {
		if !pass[i] {
			continue
		}
		key, _, err := store.IndependenceKey(target, cfg.AllowLoopbackTargets)
		if err == nil {
			keys[key] = struct{}{}
			targets = append(targets, target)
		}
	}
	switch {
	case func() bool {
		for _, v := range finished {
			if !v {
				return true
			}
		}
		return false
	}():
		return targets, "not_run"
	case len(keys) == 0:
		return targets, "local_network_loss"
	case len(keys) == 1:
		return targets, "insufficient_targets"
	default:
		return targets, "ok"
	}
}
