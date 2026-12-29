package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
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
		return work, err
	}
	work.executablePath = runtime.ExePath
	fd, err := core.OpenManagedPidfd(ctx, *runtime)
	if core.IsStaleProcess(err) {
		return work, nil
	}
	work.runtime = runtime
	if err != nil {
		return work, err
	}
	unix.Close(fd)
	return work, nil
}

func (s *Server) controller(runtime *core.CoreRuntimeState) (*core.Client, error) {
	secret, err := store.ReadCoreSecret(s.state)
	if err != nil {
		return nil, err
	}
	return runtime.NewClient(secret, s.opts.PeerVerify)
}

func (s *Server) confirmController(ctx context.Context, work *activation) error {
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
		!maps.Equal(work.runtime.LoadedRuleSetDigests, manifest.RuleSetDigests) ||
		!maps.Equal(work.runtime.LoadedTailscaleOutbounds, core.MihomoNativeTailscaleDigests(manifest.TailscaleOutbounds)) {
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
	client, err := s.controller(work.runtime)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var endpoint *store.UserspaceSOCKSEndpoint
	if snapshotID != "" {
		bundle, err := s.managedBundle(snapshotID)
		if err != nil {
			return err
		}
		if store.SHA256Hex(payload) != bundle.Manifest.MihomoConfigSHA256 {
			return store.ErrSnapshotCorrupt
		}
		if len(work.runtime.LoadedTailscaleOutbounds) > 0 {
			if !maps.Equal(work.runtime.LoadedTailscaleOutbounds, core.MihomoNativeTailscaleDigests(bundle.Manifest.TailscaleOutbounds)) {
				return errors.New("snapshot does not match the live Mihomo Tailscale definitions")
			}
			// Matching fingerprints establish that the live log sink received
			// these exact keys at startup. Update it for the rest of the config.
			payload, _, err = core.InjectTailscaleAuthKeys(payload, bundle.Manifest.TailscaleOutbounds)
			if err != nil {
				return err
			}
		}
		if err := core.UpdateLogRedactions(ctx, s.state, work.runtime, snapshotID); err != nil {
			work.logSinkUnverified = true
			return fmt.Errorf("could not confirm Mihomo log redactions: %w", err)
		}
		endpoint = s.mihomoSOCKS(bundle.Manifest)
		payload, err = core.BindUserspaceSOCKS(payload, bundle.Manifest, endpoint)
		if err != nil {
			return err
		}
	}
	rpc, cancel := context.WithTimeout(ctx, activationWait)
	defer cancel()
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
		s.recordSOCKSBinding(endpoint)
	}
	return err
}

func (s *Server) mihomoSOCKS(manifest store.RuntimeSnapshot) *store.UserspaceSOCKSEndpoint {
	if s.gate == nil || manifest.UserspaceSOCKSProxyName() == "" {
		return nil
	}
	return s.gate.MihomoSOCKSEndpoint()
}

func (s *Server) recordSOCKSBinding(endpoint *store.UserspaceSOCKSEndpoint) {
	if endpoint == nil || endpoint.Fingerprint == "" {
		s.coreSOCKSFingerprint.Store(nil)
		return
	}
	fingerprint := endpoint.Fingerprint
	s.coreSOCKSFingerprint.Store(&fingerprint)
}

func (s *Server) loadedSOCKSFingerprint() string {
	if fingerprint := s.coreSOCKSFingerprint.Load(); fingerprint != nil {
		return *fingerprint
	}
	return ""
}

func (s *Server) needsSOCKSBinding(manifest store.RuntimeSnapshot) bool {
	if s.gate == nil || manifest.UserspaceSOCKSProxyName() == "" {
		return false
	}
	endpoint := s.mihomoSOCKS(manifest)
	return endpoint == nil || endpoint.Fingerprint == "" || endpoint.Fingerprint != s.loadedSOCKSFingerprint()
}

func (s *Server) launch(ctx context.Context, tx store.ApplyTransaction, work *activation, binary *os.File, bundle store.SnapshotBundle) error {
	manifest, err := core.UseCurrentTailscaleAuthKeyDigests(bundle.Manifest)
	if err != nil {
		return err
	}
	bundle.Manifest = manifest
	return s.launchCandidate(ctx, tx, work, binary, bundle)
}

func (s *Server) launchCandidate(ctx context.Context, tx store.ApplyTransaction, work *activation, binary *os.File, bundle store.SnapshotBundle) error {
	if err := s.clearPIDGuards(); err != nil {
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
	endpoint := s.mihomoSOCKS(bundle.Manifest)
	result, err := core.Start(ctx, s.state, tx.TxID, binary, bundle, secret, s.opts.PeerVerify, endpoint)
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
		s.recordSOCKSBinding(endpoint)
	}
	return err
}

func (s *Server) stopAndDrain(ctx context.Context, work *activation) error {
	runtime := work.runtime
	if runtime == nil {
		var err error
		runtime, err = core.ReadRuntime(s.state)
		if err != nil {
			return err
		}
	}
	if runtime != nil {
		fd, err := core.OpenManagedPidfd(ctx, *runtime)
		switch {
		case core.IsStaleProcess(err):
		case err != nil:
			return err
		default:
			work.ambiguousMutation = true
			send := s.opts.signalCore
			if send == nil {
				send = platform.PidfdSendSignal
			}
			err := core.StopVerifiedWithSignal(ctx, fd, send)
			unix.Close(fd)
			if err != nil {
				return err
			}
		}
	}
	drained, err := s.waitLogSinkDrained(ctx)
	if err != nil {
		return err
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

func (s *Server) verifyEndpoints(ctx context.Context, work *activation, manifest store.RuntimeSnapshot, reserved []store.Endpoint, starting bool) error {
	if work.runtime == nil {
		return errors.New("managed core is stopped")
	}
	if err := s.confirmController(ctx, work); err != nil {
		// Sample the process separately. A verified PID with a broken
		// controller remains eligible for a controlled stop.
		fd, identityErr := core.OpenManagedPidfd(ctx, *work.runtime)
		if identityErr == nil {
			unix.Close(fd)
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
	manifest, err := core.UseCurrentTailscaleAuthKeyDigests(bundle.Manifest)
	if err != nil {
		return err
	}
	bundle.Manifest = manifest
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
	return compiler.Validate(ctx, scratch, binary, bundle, s.opts.ValidateExec)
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
	if err := core.CheckLaunchPathsForManifest(s.state, bundle.Manifest); err != nil {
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

func (s *Server) fenceAutomaticRestore(ctx context.Context, bundle store.SnapshotBundle) (func(), error) {
	return s.fenceGateBeforeBind(ctx, nil, bundle.Manifest, 0, nil, true)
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
