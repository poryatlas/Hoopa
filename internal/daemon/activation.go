package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const activationWait = 5 * time.Second

var (
	errEndpointReleaseUnverified = errors.New("could not verify endpoint release")
	errEndpointStillBusy         = errors.New("an endpoint is still in use")
)

type dispatchCounts struct {
	starts  int
	reloads int
}

type activation struct {
	dispatchCounts
	runtime             *core.CoreRuntimeState
	executablePath      string
	controllerConfirmed bool
	version             string
	logSinkDrained      bool
	ambiguousMutation   bool
	logSinkUnverified   bool
	selections          []selectionResult
	notices             []store.FallbackNotice
	closed              []store.ClosedListener
}

func (s *Server) inspectCore(ctx context.Context) (*activation, error) {
	runtime, err := core.ReadRuntime(s.state)
	work := &activation{}
	if err != nil || runtime == nil {
		if s.current.CoreHealth == "healthy" {
			s.invalidateObservedCore(ctx)
		}
		return work, err
	}
	work.executablePath = runtime.ExePath
	fd, err := core.OpenManagedProcess(ctx, *runtime)
	if core.IsStaleProcess(err) {
		s.invalidateObservedCore(ctx)
		return work, nil
	}
	work.runtime = runtime
	if err != nil {
		if ctx.Err() == nil {
			s.invalidateObservedCore(ctx)
		}
		return work, err
	}
	fd.Close()
	return work, nil
}

func (s *Server) controller(runtime *core.CoreRuntimeState) (*core.Client, error) {
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return nil, err
	}
	return runtime.NewClient(secret, s.opts.PeerVerify)
}

func (s *Server) confirmController(ctx context.Context, work *activation) (err error) {
	defer func() {
		if err != nil && ctx.Err() == nil {
			s.invalidateObservedCore(ctx)
		}
	}()
	if work.runtime == nil {
		return errors.New("managed core is stopped")
	}
	client, err := s.controller(work.runtime)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	rpc, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	version, err := client.Version(rpc)
	if err == nil {
		work.controllerConfirmed = true
		work.version = version
	}
	return err
}

func (s *Server) hotCompatible(work *activation, manifest store.RuntimeSnapshot) (bool, error) {
	if work.runtime == nil || work.ambiguousMutation || work.logSinkUnverified || work.runtime.LoadedGeoDataDigests == nil ||
		work.runtime.ControllerListen != manifest.ControllerListen ||
		!maps.Equal(work.runtime.LoadedGeoDataDigests, manifest.GeoDataDigests) ||
		!maps.Equal(work.runtime.LoadedRuleSetDigests, manifest.RuleSetDigests) {
		return false, nil
	}
	taint, err := s.taintedGroups(work.runtime)
	return len(taint) == 0 && err == nil, err
}

func (s *Server) recordDispatches(txID string, work *activation) {
	if s.txDispatches == nil {
		s.txDispatches = make(map[string]dispatchCounts)
	}
	s.txDispatches[txID] = work.dispatchCounts
}

func (s *Server) reload(ctx context.Context, txID string, work *activation, snapshotID string, payload []byte) error {
	return s.reloadSnapshot(ctx, txID, work, snapshotID, payload, true)
}

func (s *Server) reloadSnapshot(ctx context.Context, txID string, work *activation, snapshotID string, payload []byte, updateRedactions bool) error {
	client, err := s.controller(work.runtime)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var binding *ring.BridgeBinding
	if snapshotID != "" {
		bundle, err := s.managedBundle(snapshotID)
		if err != nil {
			return err
		}
		if store.SHA256Hex(payload) != bundle.Manifest.MihomoConfigSHA256 {
			return store.ErrSnapshotCorrupt
		}
		if updateRedactions {
			if err := core.UpdateLogRedactions(ctx, s.state, work.runtime, snapshotID); err != nil {
				work.logSinkUnverified = true
				return fmt.Errorf("could not confirm Mihomo log redactions: %w", err)
			}
		}
		binding, err = s.ringBinding(bundle.YAML)
		if err != nil {
			return err
		}
		payload, err = compiler.BindRingProxy(payload, binding)
		if err != nil {
			return err
		}
	}
	rpc, cancel := context.WithTimeout(ctx, activationWait)
	defer cancel()
	s.invalidateForCoreMutation()
	var mutation core.MutationResult
	if s.opts.reload != nil {
		mutation, err = s.opts.reload(rpc, client, payload)
	} else {
		mutation, err = client.Reload(rpc, payload)
	}
	if mutation.WroteAnyByte || mutation.ResponseReceived {
		work.reloads++
		s.recordDispatches(txID, work)
	}
	if mutation.ResponseReceived {
		work.controllerConfirmed = true
	} else if mutation.WroteAnyByte {
		work.ambiguousMutation = true
	}
	if err == nil {
		s.recordRingOwner(work.runtime, binding != nil)
	}
	return err
}

func (s *Server) needsRingBinding(manifest store.RuntimeSnapshot) bool {
	// Startup adoption runs before daemon discovery. A surviving process
	// cannot keep using the previous daemon's ephemeral binding.
	if (s.adoptingCore || s.discovery.PID == 0) && s.state != nil && manifest.SnapshotID != "" {
		if config, err := store.ReadSnapshotConfig(s.state, manifest.SnapshotID); err == nil && compiler.HasRingProxy(config) {
			return true
		}
	}
	return false
}

func (s *Server) launch(ctx context.Context, tx store.ApplyTransaction, work *activation, binary *os.File, bundle store.SnapshotBundle) error {
	return s.launchCandidate(ctx, tx, work, binary, bundle)
}

func (s *Server) launchCandidate(ctx context.Context, tx store.ApplyTransaction, work *activation, binary *os.File, bundle store.SnapshotBundle) error {
	if err := s.clearManagedPIDGuards(ctx); err != nil {
		s.noteUnsynced(err)
		return err
	}
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return err
	}
	if s.opts.beforeLaunch != nil {
		s.opts.beforeLaunch(ctx)
	}
	s.invalidateForCoreMutation()
	result, err := core.Start(ctx, s.state, tx.TxID, binary, bundle, secret, s.opts.PeerVerify)
	if result.Child != nil && result.Runtime != nil {
		s.trackCoreChild(result.Runtime.ProcessIdentity, result.Child, result.Exit)
	} else if result.Exit != nil {
		waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		select {
		case <-result.Exit:
		case <-waitCtx.Done():
		}
		cancel()
	}
	if result.Started {
		work.starts++
		s.recordDispatches(tx.TxID, work)
	}
	s.noteUnsynced(err)
	if result.Runtime != nil {
		s.setProbeCore(result.Runtime.CoreIdentity)
		work.runtime = result.Runtime
		work.ambiguousMutation = false
		work.logSinkUnverified = false
		work.controllerConfirmed = result.ControllerConfirmed
		work.version = result.Version
	}
	if err == nil {
		s.recordRingOwner(nil, false)
		// Start reads the digest-verified reject snapshot directly from disk.
		// Complete the initial publication under this same WAL before endpoint
		// verification or selector replay. On Darwin, core.Start has just
		// started the log sink with this exact snapshot's redactions, so skip
		// same-PID sink adoption while keeping controlled restarts for later
		// topology edits. Ring grant changes never call reload.
		if compiler.HasRingProxy(bundle.YAML) {
			return s.reloadSnapshot(ctx, tx.TxID, work, bundle.Manifest.SnapshotID, bundle.YAML, runtime.GOOS != "darwin")
		}
	}
	return err
}

func (s *Server) stopAndDrain(ctx context.Context, work *activation) error {
	rt := work.runtime
	if rt == nil {
		var err error
		rt, err = core.ReadRuntime(s.state)
		if err != nil {
			return err
		}
	}
	if rt != nil {
		s.invalidateForCoreMutation()
		id := rt.ProcessIdentity
		id.Platform = store.ProcessPlatform(id.Platform)
		if child := s.loadCoreChild(id); child != nil {
			work.ambiguousMutation = true
			if err := core.StopManagedChild(ctx, child.handle, child.exited, s.opts.signalCore); err != nil {
				return err
			}
			managedCoreChildren.CompareAndDelete(s, child)
		} else {
			fd, err := core.OpenManagedProcess(ctx, *rt)
			switch {
			case core.IsStaleProcess(err):
			case err != nil:
				return err
			default:
				work.ambiguousMutation = true
				err := core.StopManaged(ctx, fd, s.opts.signalCore)
				fd.Close()
				if err != nil {
					return err
				}
			}
		}
		s.recordRingOwner(nil, false)
	}
	drained, err := s.waitLogSinkDrained(ctx)
	if err != nil {
		return err
	}
	if rt != nil && runtime.GOOS == "darwin" {
		if err := s.clearStoppedDarwinPIDGuards(rt.CoreIdentity); err != nil {
			s.noteUnsynced(err)
			return err
		}
	}
	work.logSinkDrained = drained
	work.runtime, work.controllerConfirmed = nil, false
	work.version = ""
	return nil
}

func (s *Server) waitLogSinkDrained(ctx context.Context) (bool, error) {
	if s.opts.waitLogDrain != nil {
		return s.opts.waitLogDrain(ctx, s.state)
	}
	return core.WaitLogSinkDrained(ctx, s.state)
}

func endpointAddress(endpoint store.Endpoint) (netip.AddrPort, error) {
	host, err := store.ParseLoopbackAddr(endpoint.Host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if endpoint.Protocol != "tcp" || endpoint.Port == 0 {
		return netip.AddrPort{}, errors.New("invalid managed listener")
	}
	return netip.AddrPortFrom(host, endpoint.Port), nil
}

func ownsListener(ctx context.Context, runtime *core.CoreRuntimeState, endpoint store.Endpoint) (bool, error) {
	addr, err := endpointAddress(endpoint)
	if err != nil {
		return false, err
	}
	return platform.VerifyTCPListenerContext(ctx, runtime.ProcessIdentity, addr)
}

func busyEndpoint(ctx context.Context, endpoints []store.Endpoint, dataOnly bool) (bool, error) {
	for _, endpoint := range endpoints {
		if dataOnly && endpoint.Role == "controller" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		addr, err := endpointAddress(endpoint)
		if err != nil {
			return false, err
		}
		busy, err := platform.TCPListenConflictContext(ctx, addr)
		if busy || err != nil {
			return busy, err
		}
	}
	return false, nil
}

func (s *Server) verifyEndpoints(ctx context.Context, work *activation, manifest store.RuntimeSnapshot, reserved []store.Endpoint, starting bool) (err error) {
	defer func() {
		if err != nil && ctx.Err() == nil {
			s.invalidateObservedCore(ctx)
		}
	}()
	if work.runtime == nil {
		return errors.New("managed core is stopped")
	}
	if err := s.confirmController(ctx, work); err != nil {
		// Sample the process separately. A verified PID with a broken
		// controller remains eligible for a controlled stop.
		fd, identityErr := core.OpenManagedProcess(ctx, *work.runtime)
		if identityErr == nil {
			fd.Close()
		} else if errors.Is(identityErr, core.ErrIdentityUnverified) {
			return identityErr
		}
		return err
	}
	candidate := manifestEndpoints(manifest)
	for _, endpoint := range candidate {
		if err := ctx.Err(); err != nil {
			return err
		}
		owned, err := ownsListener(ctx, work.runtime, endpoint)
		if starting && !owned && err == nil {
			owned, err = waitForListener(ctx, work.runtime, endpoint)
		}
		if err != nil {
			return err
		}
		if !owned {
			return fmt.Errorf("managed listener %s at %s:%d is missing", endpoint.Role, endpoint.Host, endpoint.Port)
		}
	}
	for _, endpoint := range reserved {
		if containsAddress(candidate, endpoint) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		owned, err := ownsListener(ctx, work.runtime, endpoint)
		if err != nil {
			return err
		}
		if owned {
			return fmt.Errorf("retired managed listener %s at %s:%d is still open", endpoint.Role, endpoint.Host, endpoint.Port)
		}
	}
	return nil
}

// Mihomo can answer /version before it opens all data listeners on startup.
// Wait only for a freshly launched PID and fail promptly on a port conflict.
func waitForListener(ctx context.Context, runtime *core.CoreRuntimeState, endpoint store.Endpoint) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, activationWait)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		busy, err := busyEndpoint(ctx, []store.Endpoint{endpoint}, false)
		if err != nil {
			return false, err
		}
		owned, err := ownsListener(ctx, runtime, endpoint)
		if busy || owned || err != nil {
			return owned, err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-tick.C:
		}
	}
}

func containsAddress(endpoints []store.Endpoint, target store.Endpoint) bool {
	return slices.ContainsFunc(endpoints, func(ep store.Endpoint) bool {
		return ep.Protocol == target.Protocol && ep.Host == target.Host && ep.Port == target.Port
	})
}

func (s *Server) verifyActivation(ctx context.Context, tx store.ApplyTransaction, work *activation, bundle store.SnapshotBundle, starting bool) error {
	if err := s.verifyEndpoints(ctx, work, bundle.Manifest, allEndpoints(tx), starting); err != nil {
		return err
	}
	selections, err := readSelections(s.state)
	if err != nil {
		return err
	}
	if err := s.replaySelections(ctx, work, bundle.Manifest.Routes, replayableNames(bundle.Manifest.Routes, bundle.Manifest.Pools), selections, bundle.Manifest.Pools); err != nil {
		return err
	}
	return s.finishSelections(work, selections, bundle.Manifest.Routes, bundle.Manifest.Pools)
}

func (s *Server) finishSelections(work *activation, selections ManualSelections, routes []store.SnapshotRoute, pools ...[]store.SnapshotPool) error {
	if err := s.reconcileSelections(selections, routes, pools...); err != nil {
		s.noteUnsynced(err)
		return err
	}
	work.selections, work.notices = selectionSummary(selections, routes, pools...)
	return nil
}

func (s *Server) validateBundle(ctx context.Context, binary *os.File, bundle store.SnapshotBundle) error {
	return s.validateCandidate(ctx, binary, bundle)
}

func (s *Server) validateCandidate(ctx context.Context, binary *os.File, bundle store.SnapshotBundle) error {
	scratch, err := store.OpenRoot(s.paths.TmpDir, true)
	if err != nil {
		return store.ControlError("internal_error", fmt.Sprintf("open validation scratch directory: %v", err), nil)
	}
	defer scratch.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	binding, err := s.ringBinding(bundle.YAML)
	if err != nil {
		return err
	}
	return compiler.ValidatePublication(ctx, scratch, binary, bundle, s.opts.ValidateExec, binding)
}

func lkgValidationError(err error) error {
	if errors.Is(err, store.ErrValidation) {
		return fmt.Errorf("%w: %v", store.ErrSnapshotCorrupt, err)
	}
	return err
}

func (s *Server) checkRollbackLaunch(bundle store.SnapshotBundle) error {
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return store.ControlError("internal_error", fmt.Sprintf("read persistent Mihomo secret: %v", err), nil)
	}
	if bundleSecret, err := snapshotYAMLSecret(bundle.YAML); err != nil {
		return fmt.Errorf("%w: %v", store.ErrSnapshotCorrupt, err)
	} else if bundleSecret != secret {
		return store.ControlError("internal_error", "persistent Mihomo secret does not match snapshot configuration", nil)
	}
	if err := core.CheckLaunchPaths(s.state); err != nil {
		return fmt.Errorf("check Mihomo launch paths: %w", err)
	}
	return nil
}

func snapshotYAMLSecret(config []byte) (string, error) {
	doc, err := store.ParseYAML(config)
	if err != nil {
		return "", err
	}
	var fields struct {
		Secret string `yaml:"secret"`
	}
	if err := doc.Decode(&fields); err != nil || fields.Secret == "" {
		return "", errors.New("snapshot config is missing controller secret")
	}
	return fields.Secret, nil
}

func (s *Server) prepareLKG(ctx context.Context, work *activation, bundle store.SnapshotBundle) (*os.File, platform.FileIdentity, error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return nil, platform.FileIdentity{}, err
	}
	defer lock.Close()
	cfg, loadErr := lock.LoadConfigWithDaemonListen(s.effectiveListen())
	binary := work.executablePath
	if loadErr == nil {
		binary = cfg.Core.Binary
	} else if binary == "" {
		binary = s.coreBinary
	}
	if binary == "" {
		return nil, platform.FileIdentity{}, loadErr
	}
	file, identity, err := core.OpenMihomoBinaryFor(s.paths, binary)
	if err != nil {
		return nil, identity, err
	}
	if err := s.validateBundle(ctx, file, bundle); err != nil {
		file.Close()
		return nil, identity, lkgValidationError(err)
	}
	if err := s.checkRollbackLaunch(bundle); err != nil {
		file.Close()
		return nil, identity, err
	}
	return file, identity, nil
}

func (s *Server) effectiveListen() string {
	if s.discovery.Listen != "" {
		return s.discovery.Listen
	}
	return s.opts.Listen
}

func (s *Server) restartLKG(ctx context.Context, tx *store.ApplyTransaction, work *activation, target rollbackTarget, requireFullRelease bool) error {
	bundle := target.bundle
	bin, identity := target.binary, target.identity
	if bin == nil {
		var err error
		bin, identity, err = s.prepareLKG(ctx, work, bundle)
		if err != nil {
			return err
		}
		defer bin.Close()
	} else if err := s.checkRollbackLaunch(bundle); err != nil {
		return err
	}
	mode := "restart"
	if tx.ExecMode == "start" && work.runtime == nil && !tx.PriorCoreRunning {
		mode = "start"
	}
	if err := s.widenTransaction(ctx, tx, mode, bundle.Manifest, identity); err != nil {
		return err
	}
	if err := s.stopAndDrain(ctx, work); err != nil {
		return err
	}
	endpoints := manifestEndpoints(bundle.Manifest)
	if requireFullRelease {
		endpoints = allEndpoints(*tx)
	}
	busy, err := busyEndpoint(ctx, endpoints, false)
	if err != nil {
		return fmt.Errorf("%w: %w", errEndpointReleaseUnverified, err)
	}
	if busy {
		return errEndpointStillBusy
	}
	if err := s.launch(ctx, *tx, work, bin, bundle); err != nil {
		return err
	}
	if err := s.verifyActivation(ctx, *tx, work, bundle, true); err != nil {
		return err
	}
	if requireFullRelease {
		return verifyRetiredReservations(ctx, *tx, bundle.Manifest)
	}
	return nil
}

func (s *Server) isolateController(ctx context.Context, tx store.ApplyTransaction, work *activation) error {
	if runtime.GOOS == "darwin" {
		return errors.New("same-PID isolation is not supported on Darwin")
	}
	if work.runtime == nil || !work.controllerConfirmed || work.ambiguousMutation || work.runtime.LoadedGeoDataDigests == nil {
		return errors.New("same-PID isolation cannot be verified")
	}
	taint, err := s.taintedGroups(work.runtime)
	if err != nil || len(taint) != 0 {
		return errors.New("same-PID isolation has an unresolved selector write")
	}
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return err
	}
	payload, err := yaml.Marshal(map[string]any{
		"external-controller": work.runtime.ControllerListen, "secret": secret,
		"allow-lan": false, "mixed-port": 0, "mode": "rule", "rules": []string{"MATCH,REJECT"},
		"listeners": []any{}, "profile": map[string]bool{"store-selected": false, "store-fake-ip": false},
	})
	if err != nil {
		return err
	}
	// Isolation adds no new secrets to the log stream.
	if err := s.reload(ctx, tx.TxID, work, "", payload); err != nil {
		return err
	}
	if err := s.confirmController(ctx, work); err != nil {
		return err
	}
	busy, err := busyEndpoint(ctx, allEndpoints(tx), true)
	if err != nil {
		return err
	}
	if busy {
		return errors.New("a reserved data listener remains open")
	}
	return nil
}

// Track the direct managed Mihomo child (notably on Darwin where signaling
// requires the unreaped child handle returned by core.Start). Entries are
// cleared once the child exits or when daemon shutdown finishes.
type managedCoreChild struct {
	identity platform.ProcessIdentity
	handle   *platform.ProcessHandle
	exited   chan struct{}
	exitMu   sync.Mutex
	exitErr  error
}

var managedCoreChildren sync.Map // *Server -> *managedCoreChild

func (s *Server) trackCoreChild(id platform.ProcessIdentity, handle *platform.ProcessHandle, exit <-chan error) *managedCoreChild {
	id.Platform = store.ProcessPlatform(id.Platform)
	exited := make(chan struct{})
	tracked := &managedCoreChild{
		identity: id,
		handle:   handle,
		exited:   exited,
	}
	managedCoreChildren.Store(s, tracked)
	if exit != nil {
		go func() {
			err := <-exit
			tracked.exitMu.Lock()
			tracked.exitErr = err
			tracked.exitMu.Unlock()
			close(exited)
			managedCoreChildren.CompareAndDelete(s, tracked)
		}()
	} else {
		go func() {
			_ = handle.Wait(context.Background())
			close(exited)
			managedCoreChildren.CompareAndDelete(s, tracked)
		}()
	}
	if stopDone := s.shutdown.stopDone; stopDone != nil {
		go func() {
			select {
			case <-stopDone:
				managedCoreChildren.CompareAndDelete(s, tracked)
			case <-exited:
			}
		}()
	}
	return tracked
}

func (s *Server) loadCoreChild(id platform.ProcessIdentity) *managedCoreChild {
	value, ok := managedCoreChildren.Load(s)
	if !ok {
		return nil
	}
	child := value.(*managedCoreChild)
	id.Platform = store.ProcessPlatform(id.Platform)
	if child.identity != id {
		return nil
	}
	return child
}

func (s *Server) clearStoppedDarwinPIDGuards(stopped route.CoreIdentity) error {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	guardedCore := s.guardedProbeCoreLocked()
	if guardedCore.PID == 0 || guardedCore != stopped {
		return nil
	}
	if err := removeFile(s.state, taintFile); err != nil {
		return err
	}
	return s.resetProbeBudgetLocked()
}

func (s *Server) clearManagedPIDGuards(ctx context.Context) error {
	if runtime.GOOS != "darwin" {
		return s.clearPIDGuards()
	}
	s.probeBudgetMu.Lock()
	guardedCore := s.guardedProbeCoreLocked()
	s.probeBudgetMu.Unlock()
	if guardedCore.PID != 0 {
		rt, err := core.ReadRuntime(s.state)
		if err != nil {
			return err
		}
		if rt != nil && rt.CoreIdentity == guardedCore {
			id := rt.ProcessIdentity
			id.Platform = store.ProcessPlatform(id.Platform)
			if child := s.loadCoreChild(id); child != nil {
				select {
				case <-child.exited:
				default:
					return errors.New("cannot clear the guards of a live Mihomo process")
				}
			} else {
				fd, err := core.OpenManagedProcess(ctx, *rt)
				if err == nil {
					fd.Close()
					return errors.New("cannot clear the guards of a live Mihomo process")
				}
				if !core.IsStaleProcess(err) {
					return err
				}
			}
			if err := s.clearStoppedDarwinPIDGuards(guardedCore); err != nil {
				return err
			}
		}
	}
	return s.clearPIDGuards()
}

// One binding per daemon lifetime. A freshly adopted core must be republished
// before a no-op is possible, even if the persisted digest is identical.
type ringPublication struct {
	bridge  *ring.Bridge
	manager atomic.Pointer[ring.Manager]
	owner   atomic.Pointer[platform.ProcessIdentity]
}

var ringPublications sync.Map // *Server -> *ringPublication, removed on daemon shutdown

func (s *Server) ringPublished(runtime *core.CoreRuntimeState) bool {
	value, ok := ringPublications.Load(s)
	if !ok || runtime == nil {
		return false
	}
	id := value.(*ringPublication).owner.Load()
	current := runtime.ProcessIdentity
	current.Platform = store.ProcessPlatform(current.Platform)
	return id != nil && *id == current
}

func (s *Server) ringBinding(config []byte) (*ring.BridgeBinding, error) {
	if !compiler.HasRingProxy(config) {
		return nil, nil
	}
	life := s.shutdown.preflightCtx
	if life == nil || life.Err() != nil {
		return nil, nil
	}
	if value, ok := ringPublications.Load(s); ok {
		pub := value.(*ringPublication)
		pub.manager.Store(s.ring)
		pub.bridge.SetArrival(func(ctx context.Context, host string, port uint16) (ring.BridgeCorrelation, error) {
			mgr := pub.manager.Load()
			if mgr == nil {
				return ring.BridgeCorrelation{}, nil
			}
			return mgr.L6Coordinator().Arrival(ctx, host, port)
		})
		binding := pub.bridge.Binding()
		return &binding, nil
	}
	pub := new(ringPublication)
	pub.manager.Store(s.ring)
	verify := s.opts.PeerVerify
	if verify == nil {
		verify = platform.VerifyTCPPeer
	}
	b, err := ring.NewBridge(ring.BridgeOptions{
		PeerVerify: func(ctx context.Context, c net.Conn) error {
			id := pub.owner.Load()
			if id == nil {
				return ring.ErrStopped
			}
			return verify(ctx, c, *id)
		},
		Dial: func(ctx context.Context, host string, port uint16, routeRef string) (net.Conn, error) {
			return pub.manager.Load().DialBridge(ctx, host, port, routeRef)
		},
		Arrival: func(ctx context.Context, host string, port uint16) (ring.BridgeCorrelation, error) {
			mgr := pub.manager.Load()
			if mgr == nil {
				return ring.BridgeCorrelation{}, nil
			}
			return mgr.L6Coordinator().Arrival(ctx, host, port)
		},
	})
	if err != nil {
		return nil, err
	}
	pub.bridge = b
	value, loaded := ringPublications.LoadOrStore(s, pub)
	if loaded {
		b.Close()
	} else {
		context.AfterFunc(life, func() {
			ringPublications.CompareAndDelete(s, pub)
			b.Close()
		})
	}
	binding := value.(*ringPublication).bridge.Binding()
	return &binding, nil
}

func (s *Server) recordRingOwner(runtime *core.CoreRuntimeState, bound bool) {
	if value, ok := ringPublications.Load(s); ok {
		pub := value.(*ringPublication)
		if !bound || runtime == nil {
			if pub.owner.Swap(nil) != nil {
				s.invalidateCoreEvidence()
			}
			return
		}
		id := runtime.ProcessIdentity
		id.Platform = store.ProcessPlatform(id.Platform)
		pub.owner.Store(&id)
	}
}
