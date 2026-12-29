package tailscale

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// GateEvent describes a Gate lifecycle transition emitted strictly outside
// gateMu to SQLite + Hoopa's async notification dispatcher.
type GateEvent = store.GateTransition

// GateTransitionKey makes retries independent of queue and SQLite write times.
func GateTransitionKey(ev GateEvent, opened, deadline time.Time) string {
	identity := fmt.Appendf(nil, "%q|%q|%q|%q|%t|%s|%s",
		ev.EventType, ev.Transition, ev.LeaseName, ev.Reason, ev.RearmWarning,
		opened.UTC().Format(time.RFC3339Nano), deadline.UTC().Format(time.RFC3339Nano))
	if ev.CleanupIdentity == "ephemeral" {
		identity = append(identity, "|ephemeral"...)
	}
	return "gate-" + store.SHA256Hex(identity)
}

func forLease(ev GateEvent, lease store.GateLease) GateEvent {
	ev.SourceKey = GateTransitionKey(ev, lease.OpenedAt, lease.ExpiresAt)
	return ev
}

// EventSink records Gate lifecycle transitions outside gateMu.
type EventSink interface {
	RecordGateEvent(ctx context.Context, ev GateEvent)
}

// RuntimeProvider supplies current daemon/route/breaker views to the Gate
// manager without nesting locks with gateMu.
type RuntimeProvider interface {
	DaemonListen() string
	PublishedRoutes() map[string]store.ActiveRouteState
	ActiveBreakers() (map[string]struct{}, error)
}

// Manager exclusively owns Gate lifecycle, managed userspace tailscaled
// orchestration, TTL scheduling, Fail-Closed shutdown, and crash recovery.
// Lock order: gateMu is strictly independent of runtimeMu, .config.lock, and
// probeBudgetMu; all config reads and EventSink writes happen outside gateMu.
type Manager struct {
	paths    store.Paths
	state    *store.Root
	provider RuntimeProvider
	sink     EventSink
	clockMu  sync.RWMutex
	clock    func() time.Time

	gateMu                 gateMutex
	providerMu             gateMutex // serializes provider transitions when gateMu is released for CLI reads
	opening                *store.GateLease
	openingMode            string
	teardownInFlight       bool // userspace only
	hostClosing            map[string]bool
	inFlightHostExpiry     map[string]bool
	serveGeneration        uint64
	retrySharedAfter       time.Time
	retryProcessAfter      time.Time
	runtime                *store.GateRuntimeState // nil when no process, leases, or pending Serve reset
	managedProcess         *managedUserspaceProc
	guard                  *socksGuard
	publishedGuard         atomic.Pointer[socksGuard]
	mihomoSOCKS            atomic.Pointer[mihomoSOCKSBridge]
	observation            atomic.Pointer[backendObservation]
	activeGate             atomic.Pointer[gateApplySnapshot]
	applyMode              atomic.Pointer[applyModeReservation]
	committedApply         atomic.Pointer[ApplyPublication]
	verifiedApply          atomic.Pointer[ApplyPublication]
	verifiedOutbound       atomic.Pointer[store.CommittedUserspaceOutbound]
	loggedOutApply         *ApplyPublication // gateMu protects suppression of stale reconciliation
	applyGeneration        atomic.Uint64
	reconcileBlocked       atomic.Bool
	activeLoginID          string
	cancelLoginID          string
	pendingPreferences     *UpOptions
	liveControlProxyListen string
	bootLoaded             bool
	ownershipRejected      atomic.Bool
	stateExpectedOnDisk    atomic.Bool
	secretMu               sync.Mutex
	authSecrets            map[string]struct{}
	knownState             store.GateRuntimeState
	hasKnownState          bool
	ownershipCleanup       int
	fallbackDirty          bool
	bootEvents             []GateEvent
	eventTail              chan struct{} // orders transitions by the gateMu-protected state changes

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedDone   chan struct{}
}

type backendObservation struct {
	mode, socket, state string
	process             *store.GateProcessIdentity
	socketInfo          os.FileInfo
	confirmedAt         time.Time
}

const backendObservationMaxAge = 4 * time.Second

func (m *Manager) observeBackend(mode string, runner Runner, process *store.GateProcessIdentity, status *RawStatus, err error) {
	state := "unavailable"
	if err == nil && status != nil {
		state = normalizeBackendState(status.BackendState)
	} else {
		var info *store.ErrorInfo
		if errors.As(err, &info) && info.Code == "tailscale_operator_required" {
			state = "operator_required"
		}
	}
	obs := &backendObservation{mode: mode, socket: runner.SocketPath, state: state, process: process, confirmedAt: m.now()}
	if mode == "host" {
		obs.socketInfo, _ = os.Stat(runner.SocketPath)
	}
	m.observation.Store(obs)
}

type gateMutex chan struct{}

func (m gateMutex) Lock()   { m <- struct{}{} }
func (m gateMutex) Unlock() { <-m }

func (m gateMutex) lockContext(ctx context.Context) error {
	select {
	case m <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m gateMutex) tryLock() bool {
	select {
	case m <- struct{}{}:
		return true
	default:
		return false
	}
}

type gateApplySnapshot struct {
	mode         string
	routes       map[string]string // route name to a lease exposing it
	literalPorts map[uint16]string
	targetPorts  map[uint16][]store.GateLease
}

type applyModeReservation struct {
	mode              string
	controlProxyRoute string
	reservedPorts     []uint16
	routePorts        map[uint16]string
	controlProxyPort  uint16
	done              atomic.Bool
	previous          *applyModeReservation
}

func NewManager(paths store.Paths, stateRoot *store.Root, provider RuntimeProvider, sink EventSink) *Manager {
	return &Manager{
		paths:              paths,
		state:              stateRoot,
		provider:           provider,
		sink:               sink,
		clock:              func() time.Time { return time.Now().UTC() },
		gateMu:             make(gateMutex, 1),
		providerMu:         make(gateMutex, 1),
		hostClosing:        make(map[string]bool),
		inFlightHostExpiry: make(map[string]bool),
	}
}

func (m *Manager) now() time.Time {
	m.clockMu.RLock()
	fn := m.clock
	m.clockMu.RUnlock()
	if fn == nil {
		return time.Now().UTC()
	}
	return fn().UTC()
}

// SetClock overrides the time source (used by deterministic TTL expiry tests).
func (m *Manager) SetClock(fn func() time.Time) {
	m.clockMu.Lock()
	m.clock = fn
	m.clockMu.Unlock()
}

func (m *Manager) emit(ctx context.Context, events ...GateEvent) map[string]bool {
	delivered := make(map[string]bool, len(events))
	journal, durable := m.sink.(interface {
		JournalGateEvent(context.Context, GateEvent) error
	})
	for _, ev := range events {
		if ev.OccurredAt.IsZero() {
			ev.OccurredAt = m.now()
		}
		if ev.SourceKey == "" {
			ev.SourceKey = GateTransitionKey(ev, ev.OccurredAt, time.Time{})
		}
		ev = RedactGateEvent(ev, m.CachedAuthKeySecrets())
		if durable {
			if err := journal.JournalGateEvent(context.WithoutCancel(ctx), ev); err != nil {
				break // Leave the outbox in order for the next replay.
			}
		} else if m.sink != nil {
			m.sink.RecordGateEvent(context.WithoutCancel(ctx), ev)
		}
		delivered[ev.SourceKey] = true
	}
	return delivered
}

// unlockWithGateEvents reserves the event order while the transition still
// owns gateMu. Delivery happens after release; the scheduler never waits on a
// sink, and an extension cannot overtake its previous expiry warning.
func (m *Manager) unlockWithGateEvents(ctx context.Context, async bool, events ...GateEvent) {
	if len(events) == 0 {
		m.gateMu.Unlock()
		return
	}
	if st := m.runtime; st != nil && len(st.PendingEvents) > 0 {
		pending := slices.Clone(st.PendingEvents)
		for _, ev := range events {
			if !slices.ContainsFunc(pending, func(record GateEvent) bool { return record.SourceKey == ev.SourceKey }) {
				pending = append(pending, ev)
			}
		}
		events = pending
	}
	previous := m.eventTail
	done := make(chan struct{})
	m.eventTail = done
	now := m.now()
	for i := range events {
		if events[i].OccurredAt.IsZero() {
			events[i].OccurredAt = now
		}
	}
	m.gateMu.Unlock()
	record := func() {
		defer close(done)
		if previous != nil {
			<-previous
		}
		delivered := m.emit(ctx, events...)
		m.gateMu.Lock()
		defer m.gateMu.Unlock()
		if st := m.runtime; st != nil && len(st.PendingEvents) != 0 {
			remaining := slices.DeleteFunc(slices.Clone(st.PendingEvents), func(ev GateEvent) bool {
				return delivered[ev.SourceKey]
			})
			if len(remaining) != len(st.PendingEvents) {
				previous := st.PendingEvents
				st.PendingEvents = remaining
				if m.ownershipRejected.Load() && m.fallbackDirty {
					m.rememberState(*st)
				} else if err := m.persistRuntimeLocked(); err != nil {
					st.PendingEvents = previous
				}
			}
		}
	}
	if async {
		go record()
	} else {
		record()
	}
}

// ApplyInputs are the exact in-memory configuration read by the compiler.
type ApplyInputs struct {
	Host          store.Config
	Tailscale     store.TailscaleConfig
	Routes        []route.Route
	Pools         []route.Pool
	Routing       policy.RoutingPolicy
	Subscriptions map[string]sub.Subscription
}

type ApplyPublication struct {
	generation uint64
	config     configSnapshot
	routes     map[string]store.ActiveRouteState
}

func (p *ApplyPublication) UsesUserspaceOutbound() bool {
	cfg := p.config.tsCfg
	return cfg.EffectiveMode() == "userspace" && cfg.Userspace.Outbound.Enabled
}

// CommitApply invalidates outbound authorization without acquiring gateMu.
// The daemon calls it in publication order while still holding runtimeMu.
func (m *Manager) CommitApply(inputs ApplyInputs, routes map[string]store.ActiveRouteState) *ApplyPublication {
	p := &ApplyPublication{
		generation: m.applyGeneration.Add(1),
		config: configSnapshot{cfg: inputs.Host, tsCfg: inputs.Tailscale, routes: inputs.Routes,
			pools: inputs.Pools, routing: inputs.Routing, subscriptions: inputs.Subscriptions},
		routes: maps.Clone(routes),
	}
	m.committedApply.Store(p)
	return p
}

func (m *Manager) guardMayForward(signature string) bool {
	p := m.committedApply.Load()
	if m.reconcileBlocked.Load() || p != m.verifiedApply.Load() || (p != nil && p.generation != m.applyGeneration.Load()) {
		return false
	}
	proof, required := m.committedUserspaceOutbound()
	verified := m.verifiedOutbound.Load()
	return !required || (proof != nil && verified != nil && *verified == *proof && signature == proof.PreferenceSignature)
}

// Daemon-backed managers verify the durable publication. Standalone managers
// and Gate-only daemons can run without a published core snapshot.
func (m *Manager) committedUserspaceOutbound() (*store.CommittedUserspaceOutbound, bool) {
	if provider, ok := m.provider.(interface {
		GateCommittedUserspaceOutbound() (*store.CommittedUserspaceOutbound, bool)
	}); ok {
		return provider.GateCommittedUserspaceOutbound()
	}
	return nil, false
}

func (m *Manager) MihomoSOCKSEndpoint() *store.UserspaceSOCKSEndpoint {
	bridge := m.mihomoSOCKS.Load()
	if bridge == nil || !bridge.guard.ownsListener() {
		return nil
	}
	return &bridge.endpoint
}

func (m *Manager) CloseMihomoSOCKS() {
	if bridge := m.mihomoSOCKS.Swap(nil); bridge != nil {
		bridge.guard.close()
	}
}

func (m *Manager) prepareMihomoSOCKSLocked(reservation *applyModeReservation, desiredOutboundPort uint16) {
	if m.MihomoSOCKSEndpoint() != nil {
		return
	}
	var candidates []net.Listener
	defer func() {
		for _, listener := range candidates {
			listener.Close()
		}
	}()
	for range 16 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return
		}
		port := listenerPort(listener.Addr().String())
		candidates = append(candidates, listener)
		active := m.activeGate.Load()
		if port == desiredOutboundPort || slices.Contains(reservation.reservedPorts, port) || reservation.routePorts[port] != "" ||
			reservation.controlProxyPort == port || (active != nil && len(active.targetPorts[port]) > 0) ||
			(m.runtime != nil && listenerPort(m.runtime.OutboundListen) == port) {
			continue
		}
		bridge, err := newMihomoSOCKSBridge(listener, m.publishedGuard.Load)
		if err != nil {
			return
		}
		candidates = candidates[:len(candidates)-1]
		m.mihomoSOCKS.Store(bridge)
		return
	}
}

func (m *Manager) authKeySecrets(cfg store.TailscaleConfig) []string {
	return m.cacheAuthKeySecrets(cfg.ActiveAuthKeySecrets()...)
}

func (m *Manager) cacheAuthKeySecrets(current ...string) []string {
	m.secretMu.Lock()
	defer m.secretMu.Unlock()
	if m.authSecrets == nil {
		m.authSecrets = make(map[string]struct{})
	}
	for _, value := range current {
		m.authSecrets[value] = struct{}{}
	}
	return slices.Sorted(maps.Keys(m.authSecrets))
}

func (m *Manager) CachedAuthKeySecrets() []string {
	m.secretMu.Lock()
	defer m.secretMu.Unlock()
	return slices.Sorted(maps.Keys(m.authSecrets))
}

// RedactGateEvent preserves the transition's deterministic identity through
// both the state outbox and the daemon journal.
func RedactGateEvent(ev GateEvent, secrets []string) GateEvent {
	ev.Summary = store.Redact(ev.Summary, secrets...)
	ev.Context = store.RedactValue(ev.Context, secrets...).(map[string]any)
	ev.Reason = store.Redact(ev.Reason, secrets...)
	ev.LeaseName = store.RedactIdentifier(ev.LeaseName, secrets...)
	if strings.ContainsAny(ev.LeaseName, "?#@") {
		ev.LeaseName = "redacted-" + store.SHA256Hex([]byte(ev.LeaseName))
	}
	if !strings.HasPrefix(ev.SourceKey, "gate-") || !store.IsSHA256(strings.TrimPrefix(ev.SourceKey, "gate-")) {
		ev.SourceKey = "gate-" + store.SHA256Hex([]byte(ev.SourceKey))
	}
	return ev
}

func (m *Manager) Redact(text string) string {
	return store.Redact(text, m.CachedAuthKeySecrets()...)
}

type configSnapshot struct {
	cfg           store.Config
	tsCfg         store.TailscaleConfig
	routes        []route.Route
	pools         []route.Pool
	routing       policy.RoutingPolicy
	subscriptions map[string]sub.Subscription
	proxyErr      error
}

// External route declarations resolve independently of Mihomo publication.
func (s configSnapshot) externalControlProxy() (route.Route, string) {
	name := controlProxyRoute(s.tsCfg)
	for _, r := range s.routes {
		if name != "" && r.Name == name && r.Type == route.External && validLoopbackHTTPProxy(r.ProxyURL) {
			u, _ := url.Parse(r.ProxyURL)
			return r, u.Host
		}
	}
	return route.Route{}, ""
}

func (s configSnapshot) resolveControlProxy(ctx context.Context, published map[string]store.ActiveRouteState, breakers map[string]struct{}) (string, string, error) {
	if external, listen := s.externalControlProxy(); listen != "" {
		if _, tripped := breakers["route:"+external.Name]; tripped {
			return "", "degraded", nil
		}
		dialer := net.Dialer{Timeout: 100 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "tcp", listen)
		if err != nil {
			return "", "degraded", nil
		}
		_ = conn.Close()
		return external.ProxyURL, "available", nil
	}
	return ResolveControlProxyURL(s.tsCfg, published, breakers)
}

func (m *Manager) loadConfigSnapshot(ctx context.Context) (configSnapshot, error) {
	lock, err := m.paths.LockConfigContext(ctx, false)
	if err != nil {
		return configSnapshot{}, err
	}
	defer lock.Close()

	var snap configSnapshot
	var daemonListen string
	if m.provider != nil {
		daemonListen = m.provider.DaemonListen()
	}
	if snap.cfg, err = lock.LoadConfigWithDaemonListen(daemonListen); err != nil {
		return snap, err
	}
	if snap.tsCfg, _, err = store.LoadTailscaleConfig(lock.Root()); err != nil {
		return snap, err
	}
	m.authKeySecrets(snap.tsCfg)
	if rf, err := route.LoadRoutes(lock); err != nil {
		return snap, err
	} else {
		snap.routes = rf.Routes
	}
	if pf, err := route.LoadPools(lock); err != nil {
		return snap, err
	} else {
		snap.pools = pf.Pools
	}
	if controlProxyRoute(snap.tsCfg) != "" {
		snap.routing, snap.subscriptions, snap.proxyErr = LoadControlProxyInputs(lock.Root(), m.paths.CacheDir, snap.routes, snap.pools)
	}
	return snap, nil
}

func (m *Manager) optionalTailscaleConfig(ctx context.Context, timeout time.Duration) (store.TailscaleConfig, error) {
	readCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	lock, err := m.paths.LockConfigContext(readCtx, false)
	if err != nil {
		return store.TailscaleConfig{}, err
	}
	cfg, _, err := store.LoadTailscaleConfig(lock.Root())
	lock.Close()
	m.authKeySecrets(cfg)
	return cfg, err
}

func (m *Manager) runnerFor(cfg store.TailscaleConfig, mode, sockPath string) Runner {
	homeDir := GateStateDir(m.paths)
	if mode == "host" {
		homeDir = m.paths.StateDir
	}
	return Runner{
		Binary:       cfg.Userspace.EffectiveTailscaleBinary(),
		Paths:        m.paths,
		SocketPath:   sockPath,
		HomeDir:      homeDir,
		Secrets:      m.authKeySecrets(cfg),
		ProviderMode: mode,
	}
}

// Cleanup uses the CLI and socket that installed the mappings. Old runtime
// records can fall back to the configured binary, then to PATH.
func (m *Manager) runtimeRunner(cfg store.TailscaleConfig, st *store.GateRuntimeState) Runner {
	runner := m.runnerFor(cfg, st.Mode, st.SocketPath)
	if st.TailscaleBinary != "" {
		runner.Binary = st.TailscaleBinary
	}
	return runner
}

func removeLease(ctx context.Context, runner Runner, mode string, lease store.GateLease) error {
	if mode == "host" {
		config, err := runner.ServeStatusJSON(ctx)
		if err != nil {
			return err
		}
		path, ok := hostServeOwnsLease(config, lease)
		if !ok {
			if _, present, _ := inspectServeLease(config, lease); present {
				return fmt.Errorf("cannot safely identify a single host serve mapping for gate %q", lease.Name)
			}
			return nil
		}
		lease.Path = path
	}
	if err := runner.ServeRemove(ctx, lease); err != nil {
		return err
	}
	// Serve is persistent. Do not discard host ownership until the exact
	// mapping has disappeared. A failed read leaves cleanup retryable.
	if mode == "host" {
		config, err := runner.ServeStatusJSON(ctx)
		if err != nil {
			return err
		}
		if _, present, _ := inspectServeLease(config, lease); present {
			return errors.New("Serve removal could not be confirmed")
		}
	}
	return nil
}

func hostServeOwnsLease(config *RawServeConfig, lease store.GateLease) (string, bool) {
	path, present, unique := inspectServeLease(config, lease)
	return path, present && unique
}

// A host can report more than one handler at the same normalized path. An
// exact target match proves presence, but only a unique handler is safe to remove.
func inspectServeLease(config *RawServeConfig, lease store.GateLease) (path string, present, unique bool) {
	port := strconv.Itoa(int(lease.Port))
	handler, ok := config.TCP[port]
	if !ok {
		return "", false, false
	}
	if lease.Proto == "tcp" {
		return "", handler.TerminateTLS == "" && strings.TrimPrefix(handler.TCPForward, "tcp://") == lease.Target, true
	}
	if (lease.Proto == "https" && !handler.HTTPS) || (lease.Proto == "http" && !handler.HTTP) {
		return "", false, false
	}
	normalized := normalizeServePath(lease.Path)
	count := 0
	for addr, web := range config.Web {
		_, webPort, err := net.SplitHostPort(addr)
		if err != nil || webPort != port {
			continue
		}
		for raw, h := range web.Handlers {
			if normalizeServePath(raw) != normalized {
				continue
			}
			count++
			target, _, err := store.ValidateGateLoopbackTarget(h.Proxy, lease.Proto)
			if err == nil && target == lease.Target {
				path = raw
				present = true
			}
		}
	}
	return path, present, count == 1
}

func launchSignature(cfg store.TailscaleConfig, controlProxyURL string) string {
	return store.SHA256Hex(fmt.Appendf(nil, "bin=%q|cli=%q|id=%q|udp=%d|out=%t:%q|nolog=%t|cp=%q",
		cfg.Userspace.EffectiveTailscaledBinary(),
		cfg.Userspace.EffectiveTailscaleBinary(),
		cfg.Userspace.EffectiveIdentityMode(),
		cfg.Userspace.Network.UDPPort,
		cfg.Userspace.Outbound.Enabled,
		cfg.ReservedOutboundListen(),
		cfg.Userspace.Network.EffectiveNoLogsNoSupport(),
		controlProxyURL,
	))
}

func preferenceSignature(opts UpOptions) (string, error) {
	var digest string
	if opts.AuthKeyFile != "" {
		key, err := store.ReadTailscaleAuthKeyFile(opts.AuthKeyFile)
		if err != nil {
			return "", store.ControlError("validation_failed", err.Error(), nil)
		}
		digest = store.SHA256Hex([]byte(key))
	}
	return store.SHA256Hex(fmt.Appendf(nil, "host=%q|control=%q|key=%q|exit=%q|lan=%t|routes=%t",
		opts.Hostname, opts.ControlURL, digest, opts.ExitNode, opts.ExitNodeAllowLAN, opts.AcceptRoutes)), nil
}

// UserspaceOutboundCommit captures the launch configuration and effective Up
// preferences for the runtime publication, including the key's digest only.
func UserspaceOutboundCommit(cfg store.TailscaleConfig, snapshotID string) (*store.CommittedUserspaceOutbound, error) {
	if cfg.EffectiveMode() != "userspace" || !cfg.Userspace.Outbound.Enabled {
		return nil, nil
	}
	data, err := store.CanonicalJSON(cfg.Userspace)
	if err != nil {
		return nil, err
	}
	opts := upOptionsFromConfig(cfg, 0)
	signature, err := preferenceSignature(opts)
	if err != nil {
		return nil, err
	}
	return &store.CommittedUserspaceOutbound{
		SnapshotID: snapshotID, ConfigSHA256: store.SHA256Hex(data), PreferenceSignature: signature,
		ExitNode: opts.ExitNode, AcceptRoutes: opts.AcceptRoutes,
	}, nil
}

func outboundCommitRequired() *store.ErrorInfo {
	return store.ControlError("gate_conflict", "Userspace outbound preferences are unverified for the published snapshot. Run `hoopa apply` to commit the desired configuration.", nil)
}

func (m *Manager) verifyOutboundConfig(cfg store.TailscaleConfig) error {
	proof, required := m.committedUserspaceOutbound()
	if !required || cfg.EffectiveMode() != "userspace" || !cfg.Userspace.Outbound.Enabled {
		return nil
	}
	if proof == nil {
		return outboundCommitRequired()
	}
	desired, err := UserspaceOutboundCommit(cfg, proof.SnapshotID)
	if err != nil {
		return err
	}
	if desired == nil || *proof != *desired {
		return outboundCommitRequired()
	}
	return nil
}

// StartScheduler starts the TTL, warning, and outbound policy scheduler.
func (m *Manager) StartScheduler(ctx context.Context) {
	m.schedMu.Lock()
	defer m.schedMu.Unlock()
	if m.schedCancel != nil {
		return
	}
	schedCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	m.schedCancel = cancel
	m.schedDone = done
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		var hostCleanup sync.WaitGroup
		defer hostCleanup.Wait()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-schedCtx.Done():
				return
			case <-ticker.C:
				_ = m.reapTick(schedCtx, &hostCleanup)
			}
		}
	}()
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-schedCtx.Done():
				return
			case <-ticker.C:
				m.maintainUserspace(schedCtx)
			}
		}
	}()
	go func() {
		workers.Wait()
		close(done)
	}()
}

func (m *Manager) stopScheduler() {
	m.schedMu.Lock()
	cancel := m.schedCancel
	done := m.schedDone
	m.schedCancel = nil
	m.schedDone = nil
	m.schedMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// StopScheduler stops maintenance and waits for its last event handoff. The
// caller can then release the state root without racing an outbox write.
func (m *Manager) StopScheduler(ctx context.Context) error {
	m.stopScheduler()
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	pending := m.eventTail
	m.gateMu.Unlock()
	if pending == nil {
		return nil
	}
	select {
	case <-pending:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StartupReconcile reconciles persisted state/gate-state.json after daemon
// startup/crash using verified pidfd checks, tearing down leases due for cleanup,
// reconciling unexpired leases, and non-blockingly starting shared userspace
// outbound when configured.
func (m *Manager) StartupReconcile(ctx context.Context) error {
	if err := m.providerMu.lockContext(ctx); err != nil {
		return err
	}
	defer m.providerMu.Unlock()
	return m.startupReconcile(ctx)
}

func (m *Manager) startupReconcile(ctx context.Context) error {
	snap, configErr := m.loadConfigSnapshot(ctx)
	var events []GateEvent

	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	defer m.publishGateModeLocked()
	if m.committedApply.Load() != nil {
		// A committed apply owns userspace reconciliation.
		return nil
	}
	var err error
	wasLoaded := m.bootLoaded
	if ownershipErr := m.loadOwnershipLocked(); ownershipErr != nil {
		return ownershipErr
	}
	if wasLoaded {
		events, err = m.cleanupDueLeasesLocked(ctx, snap.tsCfg, m.now(), "ttl_expired_on_startup")
	} else {
		err = m.reconcileExpiredOnBootLocked(ctx, snap.tsCfg)
	}
	events = append(m.bootEvents, events...)
	m.bootEvents = nil
	if m.provider != nil {
		revoked, revokeErr := m.revokeUnavailableRoutesLocked(ctx, m.provider.PublishedRoutes())
		events = append(events, revoked...)
		err = errors.Join(err, revokeErr)
	}
	if configErr != nil {
		st := m.runtime
		if st != nil && st.Mode == "userspace" {
			if len(st.Leases) == 0 {
				return errors.Join(err, m.stopIdleUserspaceLocked(ctx, snap.tsCfg, &events))
			}
			// Older runtime records may refer to an unguarded SOCKS listener.
			if st.OutboundActive && st.InternalSOCKSListen == "" {
				if stopErr := m.stopUserspaceLocked(ctx, m.runtimeRunner(snap.tsCfg, st), st.IdentityMode, st.Process, st.SocketPath); stopErr != nil {
					return errors.Join(err, stopErr)
				}
				st.Process = nil
				return errors.Join(err, m.writeRuntimeLocked(*st))
			}
		}
		return err
	}
	reserved, reservedErr := m.revokeReservedTargetsLocked(ctx, snap)
	events = append(events, reserved...)
	if reservedErr != nil {
		return errors.Join(err, reservedErr)
	}
	revoked, revokeErr := m.revokeControlProxyConflictsLocked(ctx, snap, true)
	events = append(events, revoked...)
	if revokeErr != nil {
		return errors.Join(err, revokeErr)
	}
	reconcileErr := m.reconcileUserspaceLocked(ctx, snap, &events)
	if reconcileErr == nil {
		m.confirmApplyLocked(nil)
	}
	return errors.Join(err, reconcileErr)
}

// ReconcileExpiredOnBoot uses persisted ownership before startup reads desired
// configuration. The sink journals transitions even before SQLite opens.
func (m *Manager) ReconcileExpiredOnBoot(ctx context.Context) error {
	cfg, _ := m.optionalTailscaleConfig(ctx, 100*time.Millisecond)
	m.gateMu.Lock()
	defer func() {
		events := m.bootEvents
		m.bootEvents = nil
		m.unlockWithGateEvents(ctx, false, events...)
	}()
	return m.reconcileExpiredOnBootLocked(ctx, cfg)
}

func (m *Manager) reconcileExpiredOnBootLocked(ctx context.Context, cfg store.TailscaleConfig) error {
	if err := m.loadOwnershipLocked(); err != nil {
		return err
	}
	if m.runtime == nil {
		return nil
	}
	st := m.runtime
	if st.Mode == "userspace" && st.ProcessCleanupFailed && !st.ExplicitLogoutPending && len(st.Leases) == 0 {
		return m.stopIdleUserspaceLocked(ctx, cfg, &m.bootEvents)
	}
	if st.Mode == "userspace" && st.Process != nil && !IsVerifiedProcessAlive(st.Process) {
		if err := StopVerifiedProcess(ctx, st.Process, st.SocketPath); err != nil {
			return err
		}
		st.Process = nil
		st.MappingsPending = len(st.Leases) != 0
		if err := m.persistRuntimeLocked(); err != nil {
			return err
		}
	}
	m.publishGateModeLocked()
	if st.Mode == "userspace" && len(st.Leases) == 0 && !st.OutboundActive && st.Process != nil {
		return m.stopIdleUserspaceLocked(ctx, cfg, &m.bootEvents)
	}
	events, err := m.cleanupDueLeasesLocked(ctx, cfg, m.now(), "ttl_expired_on_startup")
	m.bootEvents = append(m.bootEvents, events...)
	return err
}

func (m *Manager) readOwnership() (store.GateRuntimeState, bool, error) {
	st, exists, err := store.ReadGateRuntimeState(m.state)
	if err == nil && !exists && (m.stateExpectedOnDisk.Load() || m.ownershipRejected.Load()) {
		err = errors.New("expected Gate ownership record is missing")
	}
	if err == nil && exists && st.Mode == "userspace" && st.SocketPath != GateSocketPath(m.paths) {
		err = fmt.Errorf("persisted userspace Gate socket is outside the managed runtime path")
	}
	if err != nil {
		return st, exists, gateOwnershipUnavailable()
	}
	return st, exists, nil
}

func gateOwnershipUnavailable() error {
	return store.ControlError("gate_cleanup_failed", "Gate ownership is unavailable; repair gate-state.json before changing Gate state",
		map[string]any{"reason": "gate_state_unavailable"})
}

func (m *Manager) loadOwnershipLocked() error {
	st, exists, err := m.readOwnership()
	if err == nil && m.ownershipCleanup > 0 && m.ownershipRejected.Load() {
		err = gateOwnershipUnavailable()
	}
	if err != nil {
		m.ownershipRejected.Store(true)
		return err
	}
	refresh := !m.bootLoaded || m.ownershipRejected.Load()
	if m.ownershipRejected.Load() && m.fallbackDirty {
		// A valid replacement permits writes again. Reconcile it with the
		// verified cleanup already done while the file was rejected.
		if m.runtime != nil {
			if err := store.WriteGateRuntimeState(m.state, m.redactedRuntime(*m.runtime)); err != nil {
				return err
			}
		}
		m.fallbackDirty = false
	} else if refresh {
		if exists {
			m.stateExpectedOnDisk.Store(true)
			m.runtime = &st
			m.rememberState(st)
			m.bootEvents = append(m.bootEvents, st.PendingEvents...)
		}
	}
	m.bootLoaded = true
	m.ownershipRejected.Store(false)
	if refresh {
		m.publishGateModeLocked()
	}
	return nil
}

func (m *Manager) rememberState(st store.GateRuntimeState) {
	st.Leases = maps.Clone(st.Leases)
	st.PendingEvents = slices.Clone(st.PendingEvents)
	st.PendingCleanupLeases = slices.Clone(st.PendingCleanupLeases)
	st.ProcessCleanupScopes = maps.Clone(st.ProcessCleanupScopes)
	st.DeferredServeResets = maps.Clone(st.DeferredServeResets)
	st.DeferredProcessCleanup = maps.Clone(st.DeferredProcessCleanup)
	m.knownState = st
	m.hasKnownState = true
}

func (m *Manager) loadCleanupOwnershipLocked() (func(), error) {
	if err := m.loadOwnershipLocked(); err != nil {
		if !m.hasKnownState {
			return func() {}, err
		}
		if m.runtime == nil {
			state := m.knownState
			state.Leases = maps.Clone(state.Leases)
			m.runtime = &state
		}
		m.ownershipCleanup++
		return func() { m.ownershipCleanup-- }, nil
	}
	return func() {}, nil
}

type leaseCleanup struct {
	names             []string
	reason, eventType string
}

func (m *Manager) dueLeasesLocked(now time.Time, expiryReason string) []leaseCleanup {
	if m.runtime == nil {
		return nil
	}
	var interrupted, overdue, retry []string
	for _, name := range slices.Sorted(maps.Keys(m.runtime.Leases)) {
		lease := m.runtime.Leases[name]
		switch {
		case lease.PendingOpen && m.opening != nil && m.opening.Name == name:
			continue
		case lease.PendingOpen:
			interrupted = append(interrupted, name)
		case !lease.ExpiresAt.After(now):
			overdue = append(overdue, name)
		case lease.CleanupFailed:
			retry = append(retry, name)
		}
	}
	return []leaseCleanup{
		{overdue, expiryReason, "gate_expired"},
		{interrupted, "interrupted_open", "gate_closed"},
		{retry, "cleanup_retry", "gate_closed"},
	}
}

func (m *Manager) cleanupDueLeasesLocked(ctx context.Context, cfg store.TailscaleConfig, now time.Time, expiryReason string) ([]GateEvent, error) {
	var events []GateEvent
	var err error
	for _, group := range m.dueLeasesLocked(now, expiryReason) {
		if len(group.names) == 0 {
			continue
		}
		_, evs, cleanupErr := m.closeLeasesLocked(ctx, cfg, group.names, group.reason, group.eventType)
		events = append(events, evs...)
		err = errors.Join(err, cleanupErr)
	}
	return events, err
}

// Each host lease keeps its own removal budget across scheduler ticks. The
// scheduler waits for these workers before handing ownership to Shutdown.
func (m *Manager) dispatchHostCleanupLocked(ctx context.Context, cfg store.TailscaleConfig, work leaseCleanup, workers *sync.WaitGroup) {
	for _, name := range work.names {
		if m.inFlightHostExpiry[name] || m.hostClosing[name] || (m.opening != nil && m.opening.Name == name) {
			continue
		}
		m.inFlightHostExpiry[name] = true
		workers.Add(1)
		go func() {
			defer workers.Done()
			m.gateMu.Lock()
			var events []GateEvent
			defer func() {
				delete(m.inFlightHostExpiry, name)
				m.unlockWithGateEvents(ctx, true, events...)
			}()
			release, err := m.loadCleanupOwnershipLocked()
			if err != nil {
				return
			}
			defer release()
			if m.runtime == nil || m.runtime.Mode != "host" {
				return
			}
			delete(m.inFlightHostExpiry, name)
			// closeLeasesLocked marks hostClosing before releasing gateMu.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 1700*time.Millisecond)
			defer cancel()
			_, events, _ = m.closeLeasesLocked(cleanup, cfg, []string{name}, work.reason, work.eventType)
		}()
	}
}

// Shutdown performs Fail-Closed teardown on hoopa daemon stop / SIGTERM:
// - mode: host: removes ONLY Hoopa-owned serve mappings (never serve reset/down/logout/signal)
// - mode: userspace: serve reset + down/logout + StopVerifiedProcess(pidfd) + remove socket
func (m *Manager) Shutdown(ctx context.Context) error {
	m.stopScheduler()
	cfg, _ := m.optionalTailscaleConfig(ctx, 350*time.Millisecond)

	var events []GateEvent

	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	defer func() {
		previous := m.eventTail
		m.unlockWithGateEvents(ctx, false, events...)
		if previous != nil {
			select {
			case <-previous:
			case <-ctx.Done():
			}
		}
	}()
	defer m.publishGateModeLocked()
	release, err := m.loadCleanupOwnershipLocked()
	if err != nil {
		return err
	}
	defer release()
	events = append(events, m.bootEvents...)
	m.bootEvents = nil
	st := m.runtime
	if st == nil {
		m.closeGuardLocked()
		return nil
	}

	runner := m.runtimeRunner(cfg, st)
	names := slices.Sorted(maps.Keys(st.Leases))

	if st.Mode == "host" {
		_, closed, err := m.closeLeasesLocked(ctx, cfg, names, "daemon_stop", "gate_closed")
		events = append(events, closed...)
		return err
	}

	m.teardownInFlight = true
	defer func() { m.teardownInFlight = false }()
	m.closeGuardLocked()
	cleanupErr := m.resetUserspaceLeasesLocked(ctx, runner, st, &events)
	for _, name := range names {
		if cleanupErr != nil {
			events = append(events, markCleanupFailed(st, st.Leases[name], "daemon_stop", cleanupErr, runner.Secrets))
			continue
		}
		events = append(events, recordLeaseClosed(st, name, "daemon_stop", "gate_closed", hasPendingServeReset(st)))
	}
	if cleanupErr != nil && st.PendingServeReset {
		cleanupErr = errors.Join(cleanupErr, m.persistRuntimeLocked())
	}
	stopErr := m.stopUserspaceLocked(ctx, runner, st.IdentityMode, st.Process, st.SocketPath)
	if stopErr != nil {
		m.reportProcessCleanupLocked(st, &events, names, "daemon_stop", stopErr, runner.Secrets)
	} else {
		st.Process = nil
		completeProcessCleanup(st, &events)
		m.activeLoginID, m.cancelLoginID = "", ""
		m.pendingPreferences = nil
	}
	if err := errors.Join(cleanupErr, stopErr, m.persistRuntimeLocked()); err != nil {
		return store.ControlError("gate_cleanup_failed", m.Redact(err.Error()), nil)
	}
	return nil
}

func (m *Manager) resetUserspaceLeasesLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, events *[]GateEvent) error {
	persistent := st.IdentityMode == "persistent"
	if len(st.Leases) == 0 && !st.PendingServeReset {
		return nil
	}
	if !IsVerifiedProcessAlive(st.Process) {
		if persistent || st.PendingServeReset {
			st.PendingServeReset = true
		}
		return nil
	}
	if !persistent && !st.PendingServeReset {
		ownedTeardown := !m.teardownInFlight
		if ownedTeardown {
			m.teardownInFlight = true
			defer func() { m.teardownInFlight = false }()
		}
		proc := st.Process
		m.serveGeneration++
		m.gateMu.Unlock()
		resetCtx, cancel := context.WithTimeout(ctx, 1300*time.Millisecond)
		err := runner.ServeReset(resetCtx)
		cancel()
		m.gateMu.Lock()
		if m.runtime != st || st.Process != proc {
			return store.ControlError("gate_conflict", "userspace Tailscale changed during Serve reset", nil)
		}
		return err
	}
	if err := m.resetPersistentServeLocked(ctx, runner, st); err != nil {
		st.PendingServeReset = true
		return err
	}
	completePendingServeReset(st, events)
	return nil
}

type OpenResult struct {
	Scope         string    `json:"scope"`
	Revocation    string    `json:"revocation"`
	Mode          string    `json:"mode"`
	ProviderState string    `json:"provider_state"`
	AuthURL       *string   `json:"auth_url"`
	Lease         LeaseView `json:"lease"`
}

func (m *Manager) Open(ctx context.Context, req OpenRequest) (_ OpenResult, resultErr error) {
	if err := ValidateOpenSource(req); err != nil {
		return OpenResult{}, err
	}
	priorApply := m.applyMode.Load()
	snap, err := m.loadConfigSnapshot(ctx)
	if err != nil {
		return OpenResult{}, err
	}
	var events []GateEvent

	if err := m.providerMu.lockContext(ctx); err != nil {
		return OpenResult{}, err
	}
	defer m.providerMu.Unlock()
	if err := m.gateMu.lockContext(ctx); err != nil {
		return OpenResult{}, err
	}
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	defer m.publishGateModeLocked()

	if err := m.loadOwnershipLocked(); err != nil {
		return OpenResult{}, err
	}
	mode := snap.tsCfg.EffectiveMode()
	targetContext := m.targetValidationLocked(snap)
	pubRoutes, existingLeases := targetContext.PublishedRoutes, targetContext.ExistingLeases
	lease, err := ValidateAndResolveOpen(req, targetContext)
	if err != nil {
		return OpenResult{}, err
	}
	if err := m.validateModeLocked(mode); err != nil {
		return OpenResult{}, err
	}
	if m.runtime != nil && lease.TargetKind == "loopback" && m.liveControlProxyListen == "" &&
		m.runtime.ControlProxyRoute != "" && pubRoutes[m.runtime.ControlProxyRoute].ListenPort == 0 &&
		IsVerifiedProcessAlive(m.runtime.Process) {
		return OpenResult{}, store.ControlError("gate_conflict", "the live Tailscale control proxy endpoint has not been verified; retry after reconciliation", nil)
	}
	// Publish this open before checking apply's reservation so both operations
	// see conflicting in-flight changes without nesting gateMu and runtimeMu.
	m.opening, m.openingMode = &lease, mode
	defer func() { m.opening, m.openingMode = nil, "" }()
	m.publishGateModeLocked()
	if applyConflicts(m.applyMode.Load(), priorApply, mode, lease) {
		return OpenResult{}, store.ControlError("gate_conflict", "Tailscale configuration conflicts with this Gate open; retry with the current configuration", nil)
	}
	if m.runtime != nil && exposesRoute(lease, m.runtime.ControlProxyRoute) {
		return OpenResult{}, store.ControlError("gate_target_forbidden", "route currently carries Tailscale control traffic", nil)
	}

	gateEff, err := snap.tsCfg.Gate.Effective()
	if err != nil {
		return OpenResult{}, store.ControlError("validation_failed", err.Error(), nil)
	}

	if mode == "userspace" {
		if err := validateUserspaceAuthKey(snap.tsCfg); err != nil {
			return OpenResult{}, err
		}
		if _, err := m.controlProxyURLLocked(ctx, snap); err != nil {
			return OpenResult{}, err
		}
	}

	enforceReservations := func() error {
		if mode == "userspace" {
			revoked, err := m.revokeControlProxyConflictsLocked(ctx, snap, true)
			events = append(events, revoked...)
			if err != nil {
				return err
			}
		}
		reserved, err := m.revokeReservedTargetsLocked(ctx, snap)
		events = append(events, reserved...)
		return err
	}

	var nodeHost string
	var st *store.GateRuntimeState
	var runner Runner
	if mode == "host" {
		sockPath := gateEff.HostSocket
		if m.runtime != nil && m.runtime.Mode == "host" && len(m.runtime.Leases) > 0 {
			sockPath = m.runtime.SocketPath
		}
		if !CheckHostSocketPresent(sockPath) {
			return OpenResult{}, hostSocketError(sockPath)
		}
		runner = m.runnerFor(snap.tsCfg, "host", sockPath)
		if m.runtime != nil && m.runtime.Mode == "host" && len(m.runtime.Leases) > 0 {
			runner = m.runtimeRunner(snap.tsCfg, m.runtime)
		}
		resolved, err := runner.binaryPath()
		if err != nil {
			return OpenResult{}, err
		}
		runner.Binary = resolved
		m.gateMu.Unlock()
		stJSON, err := runner.StatusJSON(ctx)
		m.observeBackend(mode, runner, nil, stJSON, err)
		var serveCfg *RawServeConfig
		if err == nil && stJSON.BackendState == "Running" {
			serveCfg, err = runner.ServeStatusJSON(ctx)
		}
		m.gateMu.Lock()
		if err != nil {
			return OpenResult{}, err
		}
		if stJSON.BackendState != "Running" {
			return OpenResult{}, store.ControlError("tailscale_auth_required",
				fmt.Sprintf("host Tailscale node is in state %q (expected Running)", stJSON.BackendState),
				map[string]any{"backend_state": stJSON.BackendState})
		}
		nodeHost = statusLeaseHost(stJSON, lease.Proto)
		existingLeases = nil
		if m.runtime != nil {
			existingLeases = m.runtime.Leases
		}
		if HasHostServeConflict(serveCfg, lease, existingLeases) {
			return OpenResult{}, store.ControlError("gate_conflict",
				fmt.Sprintf("existing non-Hoopa host serve rule already occupies port %d (%s %s)", lease.Port, lease.Proto, lease.Path),
				map[string]any{"port": lease.Port, "proto": lease.Proto, "path": lease.Path})
		}
		if err := enforceReservations(); err != nil {
			return OpenResult{}, err
		}
		if err := m.prepareModeLocked(ctx, snap.tsCfg, &events); err != nil {
			return OpenResult{}, err
		}
		st = m.runtime
		if st == nil || st.Mode != "host" || len(st.Leases) == 0 {
			st = &store.GateRuntimeState{
				SchemaVersion:   store.SchemaVersion,
				Mode:            "host",
				SocketPath:      sockPath,
				TailscaleBinary: runner.Binary,
				Leases:          map[string]store.GateLease{},
			}
			carryGateEvidence(st, m.runtime)

		}
	} else {
		// mode: userspace
		if err := enforceReservations(); err != nil {
			return OpenResult{}, err
		}
		cleanIdleOnFailure := false
		next := m.newUserspaceRuntimeState(snap.tsCfg)
		st = &next
		if m.runtime != nil && m.runtime.Mode == "userspace" && IsVerifiedProcessAlive(m.runtime.Process) {
			st = m.runtime
			cleanIdleOnFailure = len(st.Leases) > 0
		} else {
			if err := m.startUserspaceLocked(ctx, snap, st, &events); err != nil {
				return OpenResult{}, err
			}
			cleanIdleOnFailure = true
		}
		defer func() {
			if cleanIdleOnFailure && resultErr != nil && m.runtime == st && st.Process != nil &&
				!st.OutboundActive && len(st.Leases) == 0 && m.activeLoginID == "" {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer cancel()
				resultErr = errors.Join(resultErr, m.stopIdleUserspaceLocked(cleanupCtx, snap.tsCfg, &events))
			}
		}()
		runner = m.runtimeRunner(snap.tsCfg, st)
		stJSON, err := m.ensureUserspaceReadyLocked(ctx, runner, st, m.gateUpOptions(st, snap.tsCfg, 15*time.Second))
		if err != nil {
			return OpenResult{}, errors.Join(err, m.recoverServeResetLocked(ctx, runner, st, stJSON, &events))
		}
		if stJSON.BackendState == "NeedsLogin" {
			var authURL *string
			if st.OutboundActive || len(st.Leases) > 0 {
				authURL = nullableString(stJSON.AuthURL)
			}
			return OpenResult{}, store.ControlError("tailscale_auth_required",
				"userspace Tailscale node requires authentication; run `hoopa gate login` first",
				map[string]any{"auth_url": authURL, "hint": "Run hoopa gate login to authenticate this node"})
		}
		if stJSON.BackendState != "Running" {
			return OpenResult{}, fmt.Errorf("userspace Tailscale is in state %q; expected Running", stJSON.BackendState)
		}
		nodeHost = statusLeaseHost(stJSON, lease.Proto)
		if err := m.syncMappingsLocked(ctx, snap.tsCfg, runner, st, stJSON, &events); err != nil {
			return OpenResult{}, err
		}
	}

	if err := ctx.Err(); err != nil {
		return OpenResult{}, err
	}
	if applyConflicts(m.applyMode.Load(), priorApply, mode, lease) {
		return OpenResult{}, store.ControlError("gate_conflict", "Tailscale configuration conflicts with this Gate open; retry with the current configuration", nil)
	}
	if err := m.checkRouteLeaseLocked(lease); err != nil {
		return OpenResult{}, err
	}
	if err := m.targetValidationLocked(snap).checkReservedPort(leaseTargetPort(lease)); err != nil {
		return OpenResult{}, err
	}
	if !lease.ExpiresAt.After(m.now()) {
		return OpenResult{}, store.ControlError("request_timeout", "Gate lease deadline passed before Serve could start", nil)
	}
	if _, _, err := m.readOwnership(); err != nil {
		return OpenResult{}, err
	}
	m.runtime = st
	lease.PendingOpen = true
	st.Leases[lease.Name] = lease
	if err := m.writeRuntimeLocked(*st); err != nil {
		delete(st.Leases, lease.Name)
		return OpenResult{}, errors.Join(err, m.persistRuntimeLocked())
	}
	proc, serveGeneration := st.Process, m.serveGeneration
	attempted, openErr := m.serveOpenLocked(ctx, runner, lease)
	if openErr == nil {
		switch {
		case m.runtime != st || st.Process != proc || st.FailClosedServeReset || m.serveGeneration != serveGeneration:
			openErr = store.ControlError("gate_conflict", "Gate provider changed while installing Serve", nil)
		case applyConflicts(m.applyMode.Load(), priorApply, mode, lease):
			openErr = store.ControlError("gate_conflict", "Tailscale configuration conflicts with this Gate open; retry with the current configuration", nil)
		case !lease.ExpiresAt.After(m.now()):
			openErr = store.ControlError("request_timeout", "Gate lease deadline passed while installing Serve", nil)
		default:
			openErr = m.targetValidationLocked(snap).checkReservedPort(leaseTargetPort(lease))
		}
	}
	if openErr == nil {
		_, _, openErr = m.readOwnership()
	}
	var opened GateEvent
	if openErr == nil {
		next := *st
		next.Leases = maps.Clone(st.Leases)
		lease.PendingOpen = false
		next.Leases[lease.Name] = lease
		opened = queueTransition(&next, forLease(GateEvent{
			EventType: "gate_opened", Severity: "info", Transition: "completed", LeaseName: lease.Name,
			Reason: "opened", OccurredAt: m.now(),
			Summary: fmt.Sprintf("Opened gate %q (%s:%d -> %s) until %s", lease.Name, lease.Proto, lease.Port, lease.Target, lease.ExpiresAt.Format(time.RFC3339)),
			Context: map[string]any{"lease": lease.Name, "proto": lease.Proto, "port": lease.Port, "target_kind": lease.TargetKind, "expires_at": lease.ExpiresAt.Format(time.RFC3339)},
		}, lease))
		openErr = m.writeRuntimeLocked(next)
		if openErr == nil {
			*st = next
		}
	}
	if openErr != nil {
		if attempted && (mode == "host" || (st.Process == proc && IsVerifiedProcessAlive(proc))) {
			m.gateMu.Unlock()
			cleanupErr := rollbackOpen(ctx, runner, mode, lease)
			m.gateMu.Lock()
			if cleanupErr != nil {
				events = append(events, markCleanupFailed(st, lease, "open_rollback", cleanupErr, runner.Secrets))
				return OpenResult{}, errors.Join(openErr, cleanupErr, m.persistRuntimeLocked())
			}
		}
		if m.runtime == st && st.Process != proc && st.PendingServeReset {
			// A fail-closed stop may have left a persistent Serve entry.
			events = append(events, recordLeaseClosed(st, lease.Name, "interrupted_open", "gate_closed", true))
		} else {
			delete(st.Leases, lease.Name)
		}
		return OpenResult{}, errors.Join(openErr, m.persistRuntimeLocked())
	}

	now := m.now()
	view := leaseToView(lease, nodeHost, now, pubRoutes)
	events = append(events, opened)
	return OpenResult{
		Scope: "private_tailnet", Revocation: "daemon_scheduled",
		Mode:          mode,
		ProviderState: "running",
		AuthURL:       nil,
		Lease:         view,
	}, nil
}

func (m *Manager) targetValidationLocked(snap configSnapshot) TargetValidationContext {
	var pubRoutes map[string]store.ActiveRouteState
	var breakers map[string]struct{}
	var breakerErr error
	liveListeners := make(map[string]string)
	if m.provider != nil {
		pubRoutes = m.provider.PublishedRoutes()
		breakers, breakerErr = m.provider.ActiveBreakers()
		liveListeners["live daemon.listen"] = m.provider.DaemonListen()
		if provider, ok := m.provider.(interface{ GateControllerListen() string }); ok {
			liveListeners["live core.controller_listen"] = provider.GateControllerListen()
		}
	}
	if _, listen := snap.externalControlProxy(); listen != "" {
		liveListeners["desired external Tailscale control proxy"] = listen
	}
	if m.liveControlProxyListen != "" {
		liveListeners["live external Tailscale control proxy"] = m.liveControlProxyListen
	}
	if bridge := m.MihomoSOCKSEndpoint(); bridge != nil {
		liveListeners["private Mihomo userspace SOCKS5 bridge"] = bridge.Listen
	}
	desiredPorts := make(map[uint16]string)
	for _, r := range snap.routes {
		if r.Type != route.External && r.ListenPort != 0 {
			desiredPorts[r.ListenPort] = r.Name
		}
	}
	var existingLeases map[string]store.GateLease
	var liveControlProxy string
	if m.runtime != nil {
		existingLeases = m.runtime.Leases
		liveListeners["live userspace.outbound.listen"] = m.runtime.OutboundListen
		liveListeners["private userspace SOCKS5"] = m.runtime.InternalSOCKSListen
		liveControlProxy = m.runtime.ControlProxyRoute
	}
	return TargetValidationContext{
		Config: snap.tsCfg, DaemonListen: snap.cfg.Daemon.Listen, ControllerListen: snap.cfg.Core.ControllerListen,
		LiveListeners: liveListeners, LiveControlProxyRoute: liveControlProxy, DesiredRoutePorts: desiredPorts,
		PublishedRoutes: pubRoutes, ActiveBreakers: breakers, BreakerError: breakerErr, ExistingLeases: existingLeases, Now: m.now(),
	}
}

func (m *Manager) checkRouteLeaseLocked(lease store.GateLease) error {
	if m.provider == nil {
		return nil
	}
	routes := m.provider.PublishedRoutes()
	if lease.TargetKind != "route" {
		for name := range routes {
			if exposesPublishedRoute(lease, name, routes) {
				return store.ControlError("gate_target_forbidden", "Gate target now matches a published Hoopa route; specify route by name", nil)
			}
		}
		return nil
	}
	breakers, err := m.provider.ActiveBreakers()
	if err != nil {
		return store.ControlError("route_unavailable", "Fail-Closed breaker state is unavailable", nil)
	}
	if _, tripped := breakers["route:"+lease.RouteName]; tripped {
		return store.ControlError("gate_target_forbidden", fmt.Sprintf("route %q is tripped by a circuit breaker", lease.RouteName), nil)
	}
	active, ok := routes[lease.RouteName]
	if !ok || active.Status != "available" || canonicalRouteEndpoint(active) != lease.Target {
		return store.ControlError("route_unavailable", fmt.Sprintf("route %q has changed or is unavailable", lease.RouteName), nil)
	}
	return nil
}

func (m *Manager) serveOpenLocked(ctx context.Context, runner Runner, lease store.GateLease) (bool, error) {
	if err := m.checkRouteLeaseLocked(lease); err != nil {
		return false, err
	}
	budget := min(1500*time.Millisecond, lease.ExpiresAt.Sub(m.now()))
	if budget <= 0 {
		return false, store.ControlError("request_timeout", "Gate lease deadline passed before Serve could start", nil)
	}
	addCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	m.gateMu.Unlock()
	err := runner.ServeAdd(addCtx, lease)
	m.gateMu.Lock()
	if err != nil {
		return true, err
	}
	return true, errors.Join(ctx.Err(), m.checkRouteLeaseLocked(lease))
}

func rollbackOpen(ctx context.Context, runner Runner, mode string, lease store.GateLease) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 650*time.Millisecond)
	defer cancel()
	removeErr := removeLease(cleanup, runner, mode, lease)
	config, statusErr := runner.ServeStatusJSON(cleanup)
	if statusErr != nil {
		return errors.Join(removeErr, statusErr)
	}
	if _, present, _ := inspectServeLease(config, lease); present {
		return errors.Join(removeErr, fmt.Errorf("serve mapping for gate %q is still present after rollback", lease.Name))
	}
	return nil
}

func (m *Manager) Extend(ctx context.Context, name string, all bool, ttlRaw string) ([]LeaseView, error) {
	if (name == "") == !all {
		return nil, store.ControlError("invalid_request", "specify exactly one of name or all=true", nil)
	}
	ttl, err := time.ParseDuration(strings.TrimSpace(ttlRaw))
	if err != nil {
		return nil, store.ControlError("validation_failed", "ttl must be a valid Go duration", nil)
	}
	snap, configErr := m.loadConfigSnapshot(ctx)
	if configErr != nil {
		return nil, store.ControlError("validation_failed", store.Redact(configErr.Error()), nil)
	}
	gateEff, err := snap.tsCfg.Gate.Effective()
	if err != nil {
		return nil, store.ControlError("validation_failed", err.Error(), nil)
	}
	if ttl < store.MinGateTTL || ttl > gateEff.MaxTTL {
		return nil, store.ControlError("validation_failed",
			fmt.Sprintf("ttl %s must be between %s and gate.max_ttl (%s)", ttl, store.MinGateTTL, gateEff.MaxTTL), nil)
	}

	var events []GateEvent
	if err := m.gateMu.lockContext(ctx); err != nil {
		return nil, err
	}
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()

	if err := m.loadOwnershipLocked(); err != nil {
		return nil, err
	}
	if err := m.validateModeLocked(snap.tsCfg.EffectiveMode()); err != nil {
		return nil, err
	}
	notFound := func() error {
		message := "no active Gate leases to extend"
		if !all {
			message = fmt.Sprintf("active Gate lease %q not found", name)
		}
		return store.ControlError("gate_not_found", message, nil)
	}
	if m.runtime == nil {
		return nil, notFound()
	}

	now := m.now()
	proposed := *m.runtime
	proposed.Leases = maps.Clone(m.runtime.Leases)
	var updated []LeaseView
	var extended []GateEvent
	for _, n := range slices.Sorted(maps.Keys(proposed.Leases)) {
		lease := proposed.Leases[n]
		if (!all && name != n) || lease.PendingOpen || lease.CleanupFailed || !lease.ExpiresAt.After(now) {
			continue
		}
		if lease.ExpiresAt.Sub(now) > gateEff.MaxTTL-ttl {
			return nil, store.ControlError("validation_failed",
				fmt.Sprintf("extending gate %q by %s exceeds gate.max_ttl (%s)", n, ttl, gateEff.MaxTTL), nil)
		}
		lease.ExpiresAt = lease.ExpiresAt.Add(ttl)
		if lease.WarnedExpiring {
			extended = append(extended, forLease(GateEvent{
				EventType: "gate_expiring", RearmWarning: true, LeaseName: n,
				Reason: "extended", OccurredAt: now,
			}, lease))
		}
		lease.WarnedExpiring = false
		proposed.Leases[n] = lease
		updated = append(updated, leaseToView(lease, "", now, nil))
	}
	if len(updated) == 0 {
		return nil, notFound()
	}
	for _, ev := range extended {
		queueTransition(&proposed, ev)
	}
	if err := m.writeRuntimeLocked(proposed); err != nil {
		return nil, err
	}
	*m.runtime = proposed
	events = extended
	return updated, nil
}

type CloseResult struct {
	Closed          []string `json:"closed"`
	RemainingLeases int      `json:"remaining_leases"`
	DaemonStopped   bool     `json:"daemon_stopped"`
}

func (m *Manager) Close(ctx context.Context, name string, all bool, reason string) (CloseResult, error) {
	if (name == "") == !all {
		return CloseResult{}, store.ControlError("invalid_request", "specify exactly one of name or all=true", nil)
	}
	if reason == "" {
		reason = "user_close"
	}
	snap, _ := m.loadConfigSnapshot(ctx)

	var events []GateEvent

	m.gateMu.Lock()
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()

	if err := m.loadOwnershipLocked(); err != nil {
		return CloseResult{}, err
	}
	if m.runtime == nil || len(m.runtime.Leases) == 0 {
		if !all {
			return CloseResult{}, store.ControlError("gate_not_found", fmt.Sprintf("gate lease %q not found", name), map[string]any{"name": name})
		}
		return CloseResult{Closed: []string{}, RemainingLeases: 0, DaemonStopped: false}, nil
	}

	var targets []string
	if all {
		targets = slices.Sorted(maps.Keys(m.runtime.Leases))
	} else {
		if _, ok := m.runtime.Leases[name]; !ok {
			return CloseResult{}, store.ControlError("gate_not_found", fmt.Sprintf("gate lease %q not found", name), map[string]any{"name": name})
		}
		targets = []string{name}
	}

	res, evs, err := m.closeLeasesLocked(ctx, snap.tsCfg, targets, reason, "gate_closed")
	events = append(events, evs...)
	return res, err
}

func (m *Manager) closeLeasesLocked(ctx context.Context, cfg store.TailscaleConfig, targets []string, reason, eventType string) (CloseResult, []GateEvent, error) {
	defer m.publishGateModeLocked()
	st := m.runtime
	if st == nil {
		return CloseResult{Closed: []string{}}, nil, nil
	}
	isUserspace := st.Mode == "userspace"
	runner := m.runtimeRunner(cfg, st)
	closed := make([]string, 0, len(targets))
	var events []GateEvent
	var cleanupErr error

	if len(targets) == 0 {
		return CloseResult{Closed: closed, RemainingLeases: len(st.Leases)}, nil, nil
	}
	if isUserspace && m.teardownInFlight {
		return CloseResult{}, nil, store.ControlError("gate_conflict", "Gate cleanup is already in progress", nil)
	}
	leases := make([]store.GateLease, 0, len(targets))
	for _, name := range targets {
		if m.opening != nil && name == m.opening.Name {
			return CloseResult{}, nil, store.ControlError("gate_conflict", "Gate open is still in progress", nil)
		}
		if !isUserspace && (m.hostClosing[name] || m.inFlightHostExpiry[name]) {
			cleanupErr = store.ControlError("gate_conflict", "Gate cleanup is already in progress", nil)
			continue
		}
		if lease, exists := st.Leases[name]; exists {
			leases = append(leases, lease)
		}
	}
	if len(leases) == 0 {
		return CloseResult{Closed: closed, RemainingLeases: len(st.Leases)}, nil, cleanupErr
	}
	if isUserspace {
		m.teardownInFlight = true
		defer func() { m.teardownInFlight = false }()
	} else {
		for _, lease := range leases {
			m.hostClosing[lease.Name] = true
		}
		defer func() {
			for _, lease := range leases {
				delete(m.hostClosing, lease.Name)
			}
		}()
	}
	expiring := strings.HasPrefix(reason, "ttl_expired")
	var expiryDeadline time.Time
	if expiring && len(leases) != 0 && reason != "ttl_expired_on_startup" {
		earliest := slices.MinFunc(leases, func(a, b store.GateLease) int {
			return a.ExpiresAt.Compare(b.ExpiresAt)
		}).ExpiresAt
		// Translate the lease clock to a monotonic budget. Time already
		// spent waiting for another teardown reduces the remaining budget.
		remaining := earliest.Add(1800 * time.Millisecond).Sub(m.now())
		if remaining < -time.Second {
			// A clock jump may reveal leases that have long been overdue.
			// Give their cleanup a bounded attempt instead of skipping it.
			remaining = 1500 * time.Millisecond
		}
		expiryDeadline = time.Now().Add(max(50*time.Millisecond, remaining))
	} else if expiring {
		expiryDeadline = time.Now().Add(1700 * time.Millisecond)
	}
	removeBy := expiryDeadline.Add(-750 * time.Millisecond)
	resetBy := expiryDeadline.Add(-300 * time.Millisecond)
	removingAll := len(leases) == len(st.Leases) && m.opening == nil
	proc := st.Process
	if isUserspace && expiring && removingAll && IsVerifiedProcessAlive(proc) {
		cleanupErr = m.resetAfterExpiryLocked(ctx, runner, st, leases, reason, resetBy, expiryDeadline, &events)
		if cleanupErr == nil {
			for _, lease := range leases {
				closed = append(closed, lease.Name)
				events = append(events, recordLeaseClosed(st, lease.Name, reason, eventType, hasPendingServeReset(st)))
			}
		}
	} else if isUserspace && removingAll {
		resetCtx := ctx
		if expiring {
			var cancel context.CancelFunc
			resetCtx, cancel = context.WithTimeout(ctx, 550*time.Millisecond)
			defer cancel()
		}
		cleanupErr = m.resetUserspaceLeasesLocked(resetCtx, runner, st, &events)
		if cleanupErr != nil {
			for _, lease := range leases {
				events = append(events, markCleanupFailed(st, lease, reason, cleanupErr, runner.Secrets))
			}
			cleanupErr = errors.Join(cleanupErr, m.persistRuntimeLocked())
			return CloseResult{Closed: closed, RemainingLeases: len(st.Leases)}, events, store.ControlError("gate_cleanup_failed",
				fmt.Sprintf("failed to tear down gate serve rules: %s", store.Redact(cleanupErr.Error(), runner.Secrets...)),
				map[string]any{"closed": closed, "remaining_leases": len(st.Leases)})
		}
		for _, lease := range leases {
			closed = append(closed, lease.Name)
			events = append(events, recordLeaseClosed(st, lease.Name, reason, eventType, hasPendingServeReset(st)))
		}
	} else {
		alive := !isUserspace || IsVerifiedProcessAlive(proc)
		errs := make([]error, len(leases))
		if alive {
			perMapping := 1700 * time.Millisecond
			if isUserspace {
				perMapping = 650 * time.Millisecond
				if expiring || reason == "cleanup_retry" || reason == "interrupted_open" {
					perMapping = 400 * time.Millisecond
				}
			}
			mode := st.Mode
			m.gateMu.Unlock()
			var removals sync.WaitGroup
			for i, lease := range leases {
				removals.Add(1)
				go func() {
					defer removals.Done()
					removeCtx, cancel := context.WithTimeout(ctx, perMapping)
					defer cancel()
					if expiring {
						deadline := expiryDeadline
						if isUserspace {
							deadline = removeBy
						}
						var stop context.CancelFunc
						removeCtx, stop = context.WithDeadline(removeCtx, deadline)
						defer stop()
					}
					errs[i] = removeLease(removeCtx, runner, mode, lease)
				}()
			}
			removals.Wait()
			m.gateMu.Lock()
		}
		if m.runtime != st || st.Process != proc {
			return CloseResult{}, nil, store.ControlError("gate_conflict", "Gate provider changed during mapping removal", nil)
		}
		for i, lease := range leases {
			if err := errs[i]; err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
				events = append(events, markCleanupFailed(st, st.Leases[lease.Name], reason, err, runner.Secrets))
				continue
			}
			cleanupPending := !alive && (st.IdentityMode == "persistent" || st.PendingServeReset)
			st.PendingServeReset = st.PendingServeReset || cleanupPending
			closed = append(closed, lease.Name)
			events = append(events, recordLeaseClosed(st, lease.Name, reason, eventType, cleanupPending))
		}
		if isUserspace && expiring && alive && cleanupErr != nil {
			uncertain := slices.DeleteFunc(slices.Clone(leases), func(lease store.GateLease) bool {
				_, exists := st.Leases[lease.Name]
				return !exists
			})
			if err := m.resetAfterExpiryLocked(ctx, runner, st, uncertain, reason, resetBy, expiryDeadline, &events); err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
			} else {
				for _, lease := range leases {
					if _, exists := st.Leases[lease.Name]; exists {
						closed = append(closed, lease.Name)
						events = append(events, recordLeaseClosed(st, lease.Name, reason, eventType, false))
					}
				}
				cleanupErr = nil
			}
		}
	}

	daemonStopped := false
	if len(st.Leases) == 0 {
		st.MappingsPending = false
		if st.Mode == "userspace" && !st.OutboundActive && m.opening == nil {
			stopErr := m.clearUserspaceLocked(ctx, cfg, &events, reason, closed...)
			daemonStopped = !IsVerifiedProcessAlive(st.Process)
			cleanupErr = errors.Join(cleanupErr, stopErr)
		} else {
			cleanupErr = errors.Join(cleanupErr, m.persistRuntimeLocked())
		}
	} else {
		cleanupErr = errors.Join(cleanupErr, m.writeRuntimeLocked(*st))
	}

	res := CloseResult{Closed: closed, RemainingLeases: 0, DaemonStopped: daemonStopped}
	if m.runtime != nil {
		res.RemainingLeases = len(m.runtime.Leases)
	}
	if cleanupErr != nil {
		return res, events, store.ControlError("gate_cleanup_failed",
			fmt.Sprintf("gate cleanup failed: %s", store.Redact(cleanupErr.Error(), runner.Secrets...)),
			map[string]any{"closed": closed, "remaining_leases": res.RemainingLeases})
	}
	return res, events, nil
}

func (m *Manager) resetAfterExpiryLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, expired []store.GateLease, reason string, resetBy, stopBy time.Time, events *[]GateEvent) error {
	var resetErr error
	proc := st.Process
	m.serveGeneration++
	m.gateMu.Unlock()
	budget, cancelBudget := context.WithDeadline(ctx, resetBy)
	defer cancelBudget()
	for range 2 {
		if err := budget.Err(); err != nil {
			resetErr = errors.Join(resetErr, err)
			break
		}
		resetCtx, cancel := context.WithTimeout(budget, 330*time.Millisecond)
		resetErr = runner.serveReset(resetCtx, false)
		cancel()
		if resetErr == nil {
			break
		}
	}
	m.gateMu.Lock()
	if resetErr == nil {
		st.MappingsPending = len(st.Leases) != 0
		return nil
	}
	st.PendingServeReset, st.MappingsPending, st.FailClosedServeReset = true, true, true
	for _, lease := range expired {
		*events = append(*events, markCleanupFailed(st, lease, reason, resetErr, runner.Secrets))
		i, exists := slices.BinarySearch(st.PendingCleanupLeases, lease.Name)
		if !exists {
			st.PendingCleanupLeases = slices.Insert(st.PendingCleanupLeases, i, lease.Name)
		}
	}
	// Persist the reset intent before the verified stop. The child may hold
	// the Serve config even after a successful stop.
	persistErr := m.persistRuntimeLocked()
	m.closeGuardLocked()
	m.retrySharedAfter = time.Now().Add(2 * time.Second)
	m.gateMu.Unlock()
	stopCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), stopBy)
	stopErr := StopVerifiedProcess(stopCtx, proc, st.SocketPath)
	cancel()
	m.gateMu.Lock()
	if stopErr == nil {
		st.Process = nil
		m.activeLoginID, m.cancelLoginID = "", ""
		m.pendingPreferences = nil
	} else {
		names := make([]string, 0, len(expired))
		for _, lease := range expired {
			names = append(names, lease.Name)
		}
		m.reportProcessCleanupLocked(st, events, names, reason, stopErr, runner.Secrets)
	}
	return errors.Join(resetErr, stopErr, persistErr)
}

func markCleanupFailed(st *store.GateRuntimeState, lease store.GateLease, reason string, err error, secrets []string) GateEvent {
	lease.CleanupFailed = true
	if lease.PendingCloseReason == "" {
		lease.PendingCloseReason = reason
		lease.PendingCloseEventType = "gate_closed"
		if strings.HasPrefix(reason, "ttl_expired") {
			lease.PendingCloseEventType = "gate_expired"
		}
	}
	st.Leases[lease.Name] = lease
	reason = lease.PendingCloseReason
	return queueTransition(st, forLease(GateEvent{
		EventType:       "gate_cleanup_failed",
		CleanupIdentity: st.IdentityMode,
		Severity:        "critical",
		Transition:      "opened",
		LeaseName:       lease.Name,
		Reason:          reason,
		Summary:         fmt.Sprintf("Failed to remove gate %q serve mapping: %s", lease.Name, store.Redact(err.Error(), secrets...)),
		Context:         map[string]any{"lease": lease.Name, "reason": reason, "mode": st.Mode},
	}, lease))
}

func recordLeaseClosed(st *store.GateRuntimeState, name, reason, eventType string, cleanupPending bool) GateEvent {
	lease := st.Leases[name]
	delete(st.Leases, name)
	if lease.PendingCloseReason != "" {
		reason = lease.PendingCloseReason
	}
	if lease.PendingCloseEventType != "" {
		eventType = lease.PendingCloseEventType
	}
	event := GateEvent{
		EventType:       eventType,
		CleanupIdentity: st.IdentityMode,
		Severity:        "info",
		Transition:      "completed",
		LeaseName:       name,
		Reason:          reason,
		Summary:         fmt.Sprintf("Closed gate %q (%s)", name, reason),
		Context:         map[string]any{"lease": name, "reason": reason, "mode": st.Mode},
	}
	i, alreadyPending := slices.BinarySearch(st.PendingCleanupLeases, name)
	if cleanupPending && !alreadyPending {
		st.PendingCleanupLeases = slices.Insert(st.PendingCleanupLeases, i, name)
	}
	_, processPending := st.ProcessCleanupScopes[name]
	if cleanupPending || alreadyPending || processPending {
		event.Context["cleanup_pending"] = true
		event.Summary += ", with Serve cleanup pending"
	}
	return queueTransition(st, forLease(event, lease))
}

type LoginResult struct {
	Provider       string   `json:"provider"`
	ProviderState  string   `json:"provider_state"`
	AuthURL        *string  `json:"auth_url"`
	DNSName        string   `json:"dns_name,omitempty"`
	TailscaleIPs   []string `json:"tailscale_ips"`
	LoginAttemptID string   `json:"login_attempt_id,omitempty"`
}

func (m *Manager) Login(ctx context.Context, wait bool, timeout time.Duration) (LoginResult, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, min(timeout, 300*time.Second))
	defer cancel()

	snap, err := m.loadConfigSnapshot(waitCtx)
	if err != nil {
		return LoginResult{}, err
	}
	stJSON, attemptID, err := m.beginLogin(waitCtx, snap)
	cleanup := func() error {
		if attemptID == "" {
			return nil
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return m.CancelUnauthLogin(cleanupCtx, attemptID)
	}
	if err != nil {
		return LoginResult{}, errors.Join(err, cleanup())
	}
	if !wait || attemptID == "" {
		res := loginResultFromStatus(stJSON)
		res.Provider = snap.tsCfg.EffectiveMode()
		res.LoginAttemptID = attemptID
		return res, nil
	}

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			cleanupErr := cleanup()
			if ctx.Err() != nil {
				return LoginResult{}, errors.Join(ctx.Err(), cleanupErr)
			}
			return LoginResult{}, errors.Join(store.ControlError("request_timeout", "timed out waiting for interactive Tailscale login",
				map[string]any{"auth_url": nullableString(stJSON.AuthURL)}), cleanupErr)
		case <-ticker.C:
			if err := m.providerMu.lockContext(waitCtx); err != nil {
				continue
			}
			m.gateMu.Lock()
			if m.runtime == nil || (m.activeLoginID != "" && m.activeLoginID != attemptID) {
				m.gateMu.Unlock()
				m.providerMu.Unlock()
				return LoginResult{}, store.ControlError("gate_conflict", "Tailscale login was superseded", nil)
			}
			runner := m.runtimeRunner(snap.tsCfg, m.runtime)
			next, pollErr := m.readUserspaceStatusLocked(waitCtx, runner, m.runtime, false)
			if m.activeLoginID == "" && (pollErr != nil || next.BackendState != "Running") {
				m.gateMu.Unlock()
				m.providerMu.Unlock()
				return LoginResult{}, store.ControlError("gate_conflict", "Tailscale login was superseded", nil)
			}
			var syncErr error
			var events []GateEvent
			if pollErr == nil && next.BackendState == "Running" {
				syncErr = m.recoverPendingUserspaceLocked(waitCtx, snap.tsCfg, runner, next, &events)
				m.activeLoginID, m.cancelLoginID = "", ""
				m.publishGateModeLocked()
			}
			m.unlockWithGateEvents(ctx, false, events...)
			m.providerMu.Unlock()
			if syncErr != nil {
				return LoginResult{}, syncErr
			}
			if pollErr == nil {
				stJSON = next
				if stJSON.BackendState == "Running" {
					res := loginResultFromStatus(stJSON)
					res.Provider = "userspace"
					return res, nil
				}
			}
		}
	}
}

func (m *Manager) beginLogin(ctx context.Context, snap configSnapshot) (*RawStatus, string, error) {
	if err := m.providerMu.lockContext(ctx); err != nil {
		return nil, "", err
	}
	defer m.providerMu.Unlock()
	if err := m.gateMu.lockContext(ctx); err != nil {
		return nil, "", err
	}
	var events []GateEvent
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	defer m.publishGateModeLocked()

	if err := m.loadOwnershipLocked(); err != nil {
		return nil, "", err
	}
	reserved, reservedErr := m.revokeReservedTargetsLocked(ctx, snap)
	events = append(events, reserved...)
	if reservedErr != nil {
		return nil, "", reservedErr
	}
	if err := m.prepareModeLocked(ctx, snap.tsCfg, &events); err != nil {
		return nil, "", err
	}
	switch snap.tsCfg.EffectiveMode() {
	case "disabled":
		return nil, "", store.ControlError("tailscale_disabled", "Tailscale is disabled in config/tailscale.yaml; set mode to host or userspace first", nil)
	case "host":
		gate, _ := snap.tsCfg.Gate.Effective()
		runner := m.runnerFor(snap.tsCfg, "host", gate.HostSocket)
		if m.runtime != nil && m.runtime.Mode == "host" && len(m.runtime.Leases) > 0 {
			runner = m.runtimeRunner(snap.tsCfg, m.runtime)
		}
		if !CheckHostSocketPresent(runner.SocketPath) {
			return nil, "", hostSocketError(runner.SocketPath)
		}
		m.gateMu.Unlock()
		status, err := runner.StatusJSON(ctx)
		m.observeBackend("host", runner, nil, status, err)
		m.gateMu.Lock()
		return status, "", err
	}

	if err := validateUserspaceAuthKey(snap.tsCfg); err != nil {
		return nil, "", err
	}
	if _, err := m.controlProxyURLLocked(ctx, snap); err != nil {
		return nil, "", err
	}
	revoked, err := m.revokeControlProxyConflictsLocked(ctx, snap, true)
	events = append(events, revoked...)
	if err != nil {
		return nil, "", err
	}
	st := m.runtime
	if st != nil && st.IdentityMode == snap.tsCfg.Userspace.EffectiveIdentityMode() && st.LogoutIdentityRemovalPending {
		if err := m.finishSavedIdentityRemovalLocked(ctx, st, &events); err != nil {
			return nil, "", err
		}
	}
	if st == nil || st.Mode != "userspace" || !IsVerifiedProcessAlive(st.Process) {
		next := m.newUserspaceRuntimeState(snap.tsCfg)
		if err := m.startUserspaceLocked(ctx, snap, &next, &events); err != nil {
			return nil, "", err
		}
		st = &next
	}
	attemptID := rand.Text()
	m.activeLoginID, m.cancelLoginID = attemptID, ""
	runner := m.runtimeRunner(snap.tsCfg, st)
	opts := m.gateUpOptions(st, snap.tsCfg, 2*time.Second)
	if opts.AuthKeyFile != "" {
		opts.Timeout = 15 * time.Second
	}
	status, err := m.applyPreferencesLocked(ctx, runner, st, opts)
	if err != nil && status != nil && status.BackendState == "Running" {
		err = errors.Join(err, m.recoverServeResetLocked(ctx, runner, st, status, &events))
	} else if status != nil {
		err = errors.Join(err, m.syncMappingsLocked(ctx, snap.tsCfg, runner, st, status, &events))
	}
	if err == nil {
		m.loggedOutApply = nil
	}
	if err == nil && status.BackendState == "Running" {
		m.activeLoginID, m.cancelLoginID = "", ""
		attemptID = ""
		if m.committedApply.Load() == nil {
			m.confirmApplyLocked(nil)
		}
	}
	return status, attemptID, err
}

// CancelUnauthLogin cancels an abandoned interactive login in Gate-only mode.
func (m *Manager) CancelUnauthLogin(ctx context.Context, attemptID string) error {
	m.gateMu.Lock()
	if attemptID == "" || attemptID != m.activeLoginID {
		m.gateMu.Unlock()
		return nil
	}
	m.cancelLoginID = attemptID
	m.gateMu.Unlock()
	if err := m.providerMu.lockContext(ctx); err != nil {
		return err
	}
	defer m.providerMu.Unlock()
	m.gateMu.Lock()
	var events []GateEvent
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	return m.retryLoginCancellationLocked(ctx, &events)
}

func (m *Manager) retryLoginCancellationLocked(ctx context.Context, events *[]GateEvent) error {
	st := m.runtime
	id := m.cancelLoginID
	if id == "" || id != m.activeLoginID || st == nil ||
		st.Mode != "userspace" || st.OutboundActive || len(st.Leases) > 0 {
		m.cancelLoginID = ""
		return nil
	}
	if err := m.loadOwnershipLocked(); err != nil {
		return err
	}
	st = m.runtime
	cfg := store.TailscaleConfig{}
	runner := m.runtimeRunner(cfg, st)
	if IsVerifiedProcessAlive(st.Process) {
		probe, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		status, err := m.readUserspaceStatusLocked(probe, runner, st, false)
		cancel()
		if err != nil {
			return err
		}
		if status.BackendState == "Running" {
			m.activeLoginID, m.cancelLoginID = "", ""
			return nil
		}
		if status.BackendState != "NeedsLogin" && status.BackendState != "Stopped" && status.BackendState != "NoState" {
			return nil
		}
	}
	return m.clearUserspaceLocked(ctx, cfg, events, "login_cancel")
}

func hostSocketError(socket string) error {
	const hint = "start the host tailscaled service and run `sudo tailscale set --operator=$USER`, or use `hoopa tailscale mode set userspace`"
	return store.ControlError("tailscale_operator_required",
		fmt.Sprintf("host tailscaled socket %q is unavailable; %s", socket, hint),
		map[string]any{"socket": socket, "hint": hint})
}

func (m *Manager) Logout(ctx context.Context) (logoutResult error) {
	snap, err := m.loadConfigSnapshot(ctx)
	if err != nil {
		return err
	}
	var events []GateEvent

	if err := m.providerMu.lockContext(ctx); err != nil {
		return err
	}
	defer m.providerMu.Unlock()
	m.gateMu.Lock()
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	defer m.publishGateModeLocked()
	publication := m.committedApply.Load()
	defer func() {
		if logoutResult == nil {
			// Cancel recovery of the pre-logout publication without granting
			// it forwarding authorization or suppressing a newer apply.
			m.loggedOutApply = publication
		}
	}()

	if err := m.loadOwnershipLocked(); err != nil {
		return err
	}
	if err := m.prepareModeLocked(ctx, snap.tsCfg, &events); err != nil {
		return err
	}
	switch snap.tsCfg.EffectiveMode() {
	case "disabled":
		return store.ControlError("tailscale_disabled", "Tailscale is disabled in config/tailscale.yaml", nil)
	case "host":
		return store.ControlError("validation_failed", "hoopa gate logout is forbidden in mode: host to protect host SSH connectivity", nil)
	}
	identity := snap.tsCfg.Userspace.EffectiveIdentityMode()
	st := m.runtime
	if st != nil && st.IdentityMode != identity {
		if IsVerifiedProcessAlive(st.Process) || len(st.Leases) != 0 {
			return store.ControlError("gate_conflict", "Apply the desired userspace identity before logging out", nil)
		}
		// Activate only the selected identity's deferred cleanup evidence.
		next := m.newUserspaceRuntimeState(snap.tsCfg)
		m.runtime, st = &next, &next
	}
	m.teardownInFlight = true
	defer func() { m.teardownInFlight = false }()
	var enrolled bool
	if identity == "persistent" {
		identityFile, fileErr := m.state.OpenFile(savedGateIdentityFile, os.O_RDONLY)
		if fileErr == nil {
			enrolled = true
			identityFile.Close()
		} else if !errors.Is(fileErr, fs.ErrNotExist) {
			return fmt.Errorf("inspect persistent userspace Tailscale identity: %w", fileErr)
		}
	}
	startedForLogout := false
	needsSavedIdentity := enrolled && (st == nil || !st.LogoutIdentityRemovalPending)
	if identity == "persistent" && (st == nil || !IsVerifiedProcessAlive(st.Process)) &&
		(needsSavedIdentity || st != nil && !st.LogoutIdentityRemovalPending && hasPendingServeReset(st)) {
		// Start the saved identity without an auth key, an outbound listener,
		// or an interactive Up. Logout must never enroll a different node.
		snap.tsCfg.Userspace.IdentityMode = "persistent"
		snap.tsCfg.Userspace.AuthKeyFile = ""
		snap.tsCfg.Userspace.Outbound.Enabled = false
		snap.tsCfg.Userspace.Network.ControlProxy = store.ControlProxyConfig{}
		snap.proxyErr = nil
		next := m.newUserspaceRuntimeState(snap.tsCfg)
		if err := m.startUserspaceLocked(ctx, snap, &next, &events); err != nil {
			return fmt.Errorf("start the saved userspace identity for logout: %w", err)
		}
		st = &next
		startedForLogout = true
	}
	m.closeGuardLocked()
	if st != nil {
		runner := m.runtimeRunner(snap.tsCfg, st)
		names := slices.Sorted(maps.Keys(st.Leases))
		if identity == "ephemeral" && hasPendingServeReset(st) && !IsVerifiedProcessAlive(st.Process) {
			if err := m.stopLogoutProcess(ctx, st); err != nil {
				return store.ControlError("gate_cleanup_failed", m.Redact(err.Error()), nil)
			}
			// With the ephemeral process gone, its memory-backed Serve
			// state is gone as well. The saved identity is independent.
			completePendingServeReset(st, &events)
		}
		if st.LogoutIdentityRemovalPending {
			return m.finishSavedIdentityRemovalLocked(ctx, st, &events)
		}
		cleanupErr := m.resetUserspaceLeasesLocked(ctx, runner, st, &events)
		if m.runtime != st {
			return store.ControlError("gate_conflict", "userspace Tailscale changed during logout", nil)
		}
		for _, name := range names {
			lease, exists := st.Leases[name]
			if !exists {
				continue
			}
			reason, eventType := "logout", "gate_closed"
			if !lease.ExpiresAt.After(m.now()) {
				reason, eventType = "ttl_expired", "gate_expired"
			}
			if cleanupErr != nil {
				events = append(events, markCleanupFailed(st, lease, reason, cleanupErr, runner.Secrets))
			} else {
				events = append(events, recordLeaseClosed(st, name, reason, eventType, hasPendingServeReset(st)))
			}
		}
		if cleanupErr != nil {
			due := slices.ContainsFunc(slices.Collect(maps.Values(st.Leases)), func(lease store.GateLease) bool {
				return !lease.ExpiresAt.After(m.now())
			})
			if (startedForLogout || due) && IsVerifiedProcessAlive(st.Process) {
				if due && st.IdentityMode == "persistent" {
					st.PendingServeReset = true
				}
				stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 300*time.Millisecond)
				stopErr := StopVerifiedProcess(stopCtx, st.Process, st.SocketPath)
				cancel()
				if stopErr == nil {
					st.Process = nil
				} else {
					m.reportProcessCleanupLocked(st, &events, names, "logout", stopErr, runner.Secrets)
				}
				cleanupErr = errors.Join(cleanupErr, stopErr)
			}
			cleanupErr = errors.Join(cleanupErr, m.persistRuntimeLocked())
			return store.ControlError("gate_cleanup_failed", store.Redact(cleanupErr.Error(), runner.Secrets...),
				map[string]any{"remaining_leases": len(st.Leases), "pending_serve_reset": st.PendingServeReset})
		}
		var logoutErr error
		providerConfirmed := false
		if IsVerifiedProcessAlive(st.Process) {
			commandCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			m.gateMu.Unlock()
			logoutErr = runner.Logout(commandCtx)
			cancel()
			m.gateMu.Lock()
			providerConfirmed = logoutErr == nil
		}
		if enrolled && st.IdentityMode == "persistent" {
			if !providerConfirmed && logoutErr == nil {
				logoutErr = errors.New("could not verify provider logout of the saved identity")
			}
			st.ExplicitLogoutPending = !providerConfirmed
			st.LogoutIdentityRemovalPending = providerConfirmed
			if providerConfirmed {
				if err := m.writeRuntimeLocked(*st); err != nil {
					return store.ControlError("gate_cleanup_failed", m.Redact(err.Error()), nil)
				}
			}
		}
		err := errors.Join(logoutErr, m.stopLogoutProcess(ctx, st))
		if err == nil {
			err = m.removeLoggedOutIdentityLocked(st)
		}
		if err != nil {
			m.reportProcessCleanupLocked(st, &events, names, "logout", err, runner.Secrets)
			err = errors.Join(err, m.persistRuntimeLocked())
			return store.ControlError("gate_cleanup_failed", store.Redact(err.Error(), runner.Secrets...), nil)
		}
		st.MappingsPending = false
		completeProcessCleanup(st, &events)
	}
	m.activeLoginID, m.cancelLoginID = "", ""
	m.pendingPreferences = nil
	return m.persistRuntimeLocked()
}

// Settle the old enrollment before any operation can reuse its state path.
// Persist clearing the proof before a new tailscaled can create new state.
func (m *Manager) finishSavedIdentityRemovalLocked(ctx context.Context, st *store.GateRuntimeState, events *[]GateEvent) error {
	m.closeGuardLocked()
	err := m.stopLogoutProcess(ctx, st)
	next := *st
	if err == nil {
		err = m.removeLoggedOutIdentityLocked(&next)
	}
	if err != nil {
		m.reportProcessCleanupLocked(st, events, nil, "logout", err, m.CachedAuthKeySecrets())
		return store.ControlError("gate_cleanup_failed", m.Redact(errors.Join(err, m.persistRuntimeLocked()).Error()), nil)
	}
	var recovered []GateEvent
	completePendingServeReset(&next, &recovered)
	completeProcessCleanup(&next, &recovered)
	if err := m.writeRuntimeLocked(next); err != nil {
		return store.ControlError("gate_cleanup_failed", m.Redact(err.Error()), nil)
	}
	*st = next
	*events = append(*events, recovered...)
	m.activeLoginID, m.cancelLoginID = "", ""
	m.pendingPreferences = nil
	return nil
}

const savedGateIdentityFile = "tailscale/gate/tailscaled.state"

func (m *Manager) removeLoggedOutIdentityLocked(st *store.GateRuntimeState) error {
	if !st.LogoutIdentityRemovalPending || st.IdentityMode != "persistent" {
		return nil
	}
	if err := m.state.RemoveFile(savedGateIdentityFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	st.LogoutIdentityRemovalPending = false
	return nil
}

func (m *Manager) stopLogoutProcess(ctx context.Context, st *store.GateRuntimeState) error {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := StopVerifiedProcess(stopCtx, st.Process, st.SocketPath); err != nil {
		return err
	}
	st.Process = nil
	return nil
}

// ValidateApplyModeChange rejects desired provider changes that conflict with active Gates.
func (m *Manager) ValidateApplyModeChange(newCfg store.TailscaleConfig) error {
	active := m.activeGate.Load()
	if active == nil {
		return nil
	}
	if desiredMode := newCfg.EffectiveMode(); active.mode != desiredMode {
		return store.ControlError("gate_conflict", "cannot switch Tailscale mode while Gate leases are active; run `hoopa gate close --all` first",
			map[string]any{"current_mode": active.mode, "desired_mode": desiredMode})
	}
	if route := controlProxyRoute(newCfg); route != "" {
		lease := active.routes[route]
		if lease == "" && m.provider != nil {
			lease = active.literalPorts[m.provider.PublishedRoutes()[route].ListenPort]
		}
		if lease != "" {
			return store.ControlError("gate_conflict",
				fmt.Sprintf("route %q is exposed by Gate lease %q; close the lease before using the route for Tailscale control traffic", route, lease),
				map[string]any{"route": route, "lease": lease})
		}
	}
	return nil
}

func controlProxyRoute(cfg store.TailscaleConfig) string {
	if cfg.EffectiveMode() == "userspace" && cfg.Userspace.Network.ControlProxy.EffectiveMode() == "route" {
		return cfg.Userspace.Network.ControlProxy.Route
	}
	return ""
}

func exposesRoute(lease store.GateLease, route string) bool {
	return route != "" && lease.RouteName == route
}

func exposesPublishedRoute(lease store.GateLease, name string, routes map[string]store.ActiveRouteState) bool {
	if exposesRoute(lease, name) {
		return true
	}
	r := routes[name]
	return name != "" && lease.TargetKind == "loopback" && r.ListenPort != 0 && leaseTargetPort(lease) == r.ListenPort
}

func applyConflicts(applying, prior *applyModeReservation, mode string, lease store.GateLease) bool {
	for reservation := applying; reservation != nil; reservation = reservation.previous {
		if reservation.done.Load() && (reservation == prior || reservation != applying) {
			continue
		}
		port := leaseTargetPort(lease)
		owner := reservation.routePorts[port]
		if (reservation.mode != "" && reservation.mode != mode) || exposesRoute(lease, reservation.controlProxyRoute) ||
			reservation.controlProxyPort != 0 && reservation.controlProxyPort == port ||
			slices.Contains(reservation.reservedPorts, port) || owner != "" && owner != lease.RouteName {
			return true
		}
	}
	return false
}

func newApplyReservation(cfg store.TailscaleConfig, manifest store.RuntimeSnapshot, daemonListen string, externalProxyPort uint16) *applyModeReservation {
	reservation := &applyModeReservation{
		mode: cfg.EffectiveMode(), controlProxyRoute: controlProxyRoute(cfg), routePorts: make(map[uint16]string),
		controlProxyPort: externalProxyPort,
	}
	for _, address := range []string{manifest.ControllerListen, cfg.ReservedOutboundListen(), daemonListen} {
		if port := listenerPort(address); port != 0 {
			reservation.reservedPorts = append(reservation.reservedPorts, port)
		}
	}
	for _, route := range manifest.Routes {
		if route.ListenPort != 0 && route.Type != "external" {
			reservation.routePorts[route.ListenPort] = route.Name
		}
		if route.Name == reservation.controlProxyRoute && validLoopbackHTTPProxy(route.ProxyURL) {
			reservation.controlProxyPort = controlProxyPort(route.ProxyURL)
		}
	}
	return reservation
}

// ReserveBeforeBind fences concurrent opens until the validated listener set
// has been published. Snapshot activation has no desired provider change.
// The last result tells apply whether it must prevalidate a fallback restart
// before any Gate mapping can be removed.
func (m *Manager) ReserveBeforeBind(cfg *store.TailscaleConfig, manifest store.RuntimeSnapshot, daemonListen string, proxyPort uint16, strict bool) (check func(context.Context) error, release func(), mayRevoke bool) {
	return m.reserveBeforeBind(cfg, manifest, daemonListen, proxyPort, strict, false)
}

// ReserveRestoreBeforeBind refuses to displace a Gate to recover an older
// snapshot. Check under gateMu so a concurrent Open cannot race the refusal.
func (m *Manager) ReserveRestoreBeforeBind(manifest store.RuntimeSnapshot, daemonListen string) (func(context.Context) error, func()) {
	check, release, _ := m.reserveBeforeBind(nil, manifest, daemonListen, 0, false, true)
	return check, release
}

func (m *Manager) reserveBeforeBind(cfg *store.TailscaleConfig, manifest store.RuntimeSnapshot, daemonListen string, proxyPort uint16, strict, preserve bool) (check func(context.Context) error, release func(), mayRevoke bool) {
	var tsCfg store.TailscaleConfig
	if cfg != nil {
		tsCfg = *cfg
	}
	reservation := newApplyReservation(tsCfg, manifest, daemonListen, proxyPort)
	if cfg == nil {
		reservation.mode = ""
	}
	if strict {
		reservation.reservedPorts = append(reservation.reservedPorts, slices.Sorted(maps.Keys(reservation.routePorts))...)
		clear(reservation.routePorts)
		// The failed activation may still own a live process. Keep its
		// reservation visible to Open while fencing the restore separately.
		if previous := m.applyMode.Load(); previous != nil && !previous.done.Load() {
			reservation.previous = previous
		}
	}
	m.applyMode.Store(reservation)
	if active := m.activeGate.Load(); active != nil {
		for _, leases := range active.targetPorts {
			if slices.ContainsFunc(leases, reservation.revokesTarget) {
				mayRevoke = true
				break
			}
		}
	} else if !m.stateExpectedOnDisk.Load() {
		if saved, _, err := m.readOwnership(); err == nil {
			for _, lease := range saved.Leases {
				if reservation.revokesTarget(lease) {
					mayRevoke = true
					break
				}
			}
		}
	}
	return func(ctx context.Context) error {
		err := m.revokeValidatedBeforeBind(ctx, tsCfg, reservation, strict, preserve)
		if err != nil || manifest.UserspaceSOCKSProxyName() == "" {
			return err
		}
		var desiredOutboundPort uint16
		if cfg == nil {
			desired, _ := m.optionalTailscaleConfig(ctx, 100*time.Millisecond)
			desiredOutboundPort = listenerPort(desired.ReservedOutboundListen())
		}
		if err := m.gateMu.lockContext(ctx); err != nil {
			return err
		}
		defer m.gateMu.Unlock()
		if !m.ownershipRejected.Load() {
			m.prepareMihomoSOCKSLocked(reservation, desiredOutboundPort)
		}
		return nil
	}, func() { reservation.done.Store(true) }, mayRevoke
}

func (r *applyModeReservation) revokesTarget(lease store.GateLease) bool {
	port := leaseTargetPort(lease)
	return slices.Contains(r.reservedPorts, port) || (lease.TargetKind == "loopback" && r.routePorts[port] != "")
}

// CheckApplyCandidate rejects conflicts which cannot be resolved by revoking
// reserved targets after validation, while the candidate is still read-only.
func (m *Manager) CheckApplyCandidate(cfg store.TailscaleConfig, manifest store.RuntimeSnapshot, daemonListen string, externalProxyPort uint16) error {
	apply := newApplyReservation(cfg, manifest, daemonListen, externalProxyPort)
	_, _, ownershipErr := m.readOwnership()
	return m.validateApplyEndpoints(apply, ownershipErr != nil)
}

func (m *Manager) validateApplyEndpoints(apply *applyModeReservation, checkReserved bool) error {
	active := m.activeGate.Load()
	if apply == nil || active == nil {
		return nil
	}
	for port, leases := range active.targetPorts {
		for _, lease := range leases {
			owner := apply.routePorts[port]
			reusedRoute := owner != "" && lease.RouteName != "" && owner != lease.RouteName
			reserved := slices.Contains(apply.reservedPorts, port) || (owner != "" && lease.TargetKind == "loopback")
			fenced := owner != "" && (lease.CleanupFailed || lease.PendingOpen)
			if reusedRoute || fenced || (checkReserved && reserved) {
				return store.ControlError("gate_conflict", "a Gate lease still targets a listener required by apply; retry after Gate reconciliation",
					map[string]any{"port": port, "lease": lease.Name})
			}
			if apply.controlProxyPort != 0 && apply.controlProxyPort == port {
				return store.ControlError("gate_conflict", "a Gate lease exposes the Tailscale control proxy endpoint",
					map[string]any{"port": port, "lease": lease.Name})
			}
		}
	}
	return nil
}

func (m *Manager) publishGateModeLocked() {
	if m.opening != nil {
		m.publishGateApplySnapshotLocked(m.openingMode, m.opening)
		return
	}
	if m.runtime == nil || len(m.runtime.Leases) == 0 {
		m.activeGate.Store(nil)
		return
	}
	m.publishGateApplySnapshotLocked(m.runtime.Mode, nil)
}

func (m *Manager) publishGateApplySnapshotLocked(mode string, opening *store.GateLease) {
	active := &gateApplySnapshot{mode: mode, routes: map[string]string{}, literalPorts: map[uint16]string{}, targetPorts: map[uint16][]store.GateLease{}}
	if m.runtime != nil {
		for name, lease := range m.runtime.Leases {
			port := leaseTargetPort(lease)
			active.targetPorts[port] = append(active.targetPorts[port], lease)
			if lease.TargetKind == "route" {
				if existing := active.routes[lease.RouteName]; existing == "" || name < existing {
					active.routes[lease.RouteName] = name
				}
			} else if port := leaseTargetPort(lease); port != 0 {
				active.literalPorts[port] = name
			}
		}
	}
	if opening != nil {
		port := leaseTargetPort(*opening)
		active.targetPorts[port] = append(active.targetPorts[port], *opening)
		if opening.TargetKind == "route" {
			active.routes[opening.RouteName] = opening.Name
		} else {
			active.literalPorts[port] = opening.Name
		}
	}
	m.activeGate.Store(active)
}

func (m *Manager) validateModeLocked(mode string) error {
	if m.teardownInFlight {
		return store.ControlError("gate_conflict", "Gate cleanup is already in progress", nil)
	}
	if m.runtime == nil || len(m.runtime.Leases) == 0 {
		return nil
	}
	if mode != m.runtime.Mode {
		return store.ControlError("gate_conflict",
			fmt.Sprintf("cannot switch tailscale mode from %q to %q while %d Gate lease(s) are active; run `hoopa gate close --all` first",
				m.runtime.Mode, mode, len(m.runtime.Leases)),
			map[string]any{"current_mode": m.runtime.Mode, "desired_mode": mode, "active_leases": len(m.runtime.Leases)})
	}
	return nil
}

func (m *Manager) prepareModeLocked(ctx context.Context, cfg store.TailscaleConfig, events *[]GateEvent) error {
	mode := cfg.EffectiveMode()
	if err := m.validateModeLocked(mode); err != nil {
		return err
	}
	if mode != "userspace" && m.runtime != nil && m.runtime.Mode == "userspace" {
		return m.clearUserspaceLocked(ctx, cfg, events, "provider_change")
	}
	return nil
}

// ReconcileAfterApply uses only the configuration captured by the committed apply.
func (m *Manager) ReconcileAfterApply(ctx context.Context, publication *ApplyPublication) error {
	if err := m.reconcileApply(ctx, nil, publication); err != nil {
		return err
	}
	// Reconciliation pauses forwarding and discards the previous policy.
	// Refresh through the same bounded probe as maintenance before reporting
	// readiness. A failed or superseded probe still cannot permit forwarding.
	if publication != nil && publication.UsesUserspaceOutbound() && publication == m.committedApply.Load() && publication == m.verifiedApply.Load() {
		if guard := m.publishedGuard.Load(); guard != nil {
			guard.refresh(ctx)
		}
	}
	return nil
}

// ReconcileDesired reconciles a standalone manager without an apply transaction.
func (m *Manager) ReconcileDesired(ctx context.Context, routes map[string]store.ActiveRouteState) error {
	return m.reconcileApply(ctx, routes, m.committedApply.Load())
}

func (m *Manager) reconcileApply(ctx context.Context, newRoutes map[string]store.ActiveRouteState, publication *ApplyPublication) error {
	if publication == nil {
		m.reconcileBlocked.Store(true)
	}
	if err := m.providerMu.lockContext(ctx); err != nil {
		return err
	}
	defer m.providerMu.Unlock()

	var snap configSnapshot
	var configErr error
	if publication == nil {
		snap, configErr = m.loadConfigSnapshot(ctx)
	} else {
		snap, newRoutes = publication.config, publication.routes
	}
	m.authKeySecrets(snap.tsCfg)
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	var events []GateEvent
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	defer m.publishGateModeLocked()
	if publication != m.committedApply.Load() || (publication != nil && publication == m.loggedOutApply) {
		return nil
	}
	if m.guard != nil {
		m.guard.configure("", false, true)
	}
	m.pendingPreferences = nil
	release, err := m.loadCleanupOwnershipLocked()
	if err != nil {
		return err
	}
	defer release()
	if m.provider != nil && (newRoutes == nil || publication != nil) {
		// Revocation must also honor a subsequent core stop or rollback.
		newRoutes = m.provider.PublishedRoutes()
	}
	var revokeErr error
	if configErr == nil || m.runtime != nil && m.runtime.Mode == "userspace" {
		cleanupSnap := snap
		if configErr != nil {
			cleanupSnap.tsCfg.Mode = "userspace"
		}
		revoked, err := m.revokeControlProxyConflictsLocked(ctx, cleanupSnap, true)
		events = append(events, revoked...)
		revokeErr = err
	}
	evicted, routeErr := m.revokeUnavailableRoutesLocked(ctx, newRoutes)
	events = append(events, evicted...)
	revokeErr = errors.Join(revokeErr, routeErr)
	if m.ownershipRejected.Load() {
		return errors.Join(revokeErr, gateOwnershipUnavailable())
	}
	if err := errors.Join(configErr, revokeErr); err != nil {
		return err
	}
	if publication != m.committedApply.Load() {
		return nil
	}
	if err := m.reconcileUserspaceLocked(ctx, snap, &events); err != nil {
		return err
	}
	m.confirmApplyLocked(publication)
	return nil
}

func (m *Manager) confirmApplyLocked(publication *ApplyPublication) {
	if publication != m.committedApply.Load() {
		return
	}
	if publication != nil && publication.UsesUserspaceOutbound() {
		want, err := preferenceSignature(upOptionsFromConfig(publication.config.tsCfg, 0))
		if err != nil || !m.guard.ownsListener() || m.runtime == nil || m.runtime.PendingServeReset || appliedPreferenceSignature(m.runtime) != want {
			return
		}
	}
	proof, required := m.committedUserspaceOutbound()
	if required {
		st := m.runtime
		if proof != nil && m.guard.ownsListener() && st != nil && !st.PendingServeReset &&
			appliedPreferenceSignature(st) == proof.PreferenceSignature &&
			st.AppliedExitNode == proof.ExitNode && st.AppliedAcceptRoutes == proof.AcceptRoutes {
			m.verifiedOutbound.Store(proof)
		} else {
			m.verifiedOutbound.Store(nil)
		}
	}
	m.verifiedApply.Store(publication)
	m.reconcileBlocked.Store(false)
}

func (m *Manager) needsApplyRetryLocked(publication *ApplyPublication) bool {
	return publication != nil && publication != m.loggedOutApply && publication != m.verifiedApply.Load()
}

// RevokeReservedBeforeBind reads desired and live endpoints before a daemon
// bind or apply. It runs outside runtimeMu and the configuration lock.
func (m *Manager) RevokeReservedBeforeBind(ctx context.Context, _ bool) error {
	snap, err := m.loadConfigSnapshot(ctx)
	if err != nil {
		// Startup and apply validate their own inputs. The partial snapshot
		// can still contain valid daemon, controller and SOCKS declarations.
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	var events []GateEvent
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	if err := m.loadOwnershipLocked(); err != nil {
		return err
	}
	events, err = m.revokeReservedTargetsLocked(ctx, snap)
	return err
}

func (m *Manager) revokeValidatedBeforeBind(ctx context.Context, cfg store.TailscaleConfig, apply *applyModeReservation, strict, preserve bool) error {
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	var events []GateEvent
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	ownershipErr := m.loadOwnershipLocked()
	if (strict || preserve) && ownershipErr != nil {
		return ownershipErr
	}
	if apply.mode != "" {
		if err := m.ValidateApplyModeChange(cfg); err != nil {
			return err
		}
	}
	if preserve {
		return m.validateApplyEndpoints(apply, true)
	}
	if err := m.validateApplyEndpoints(apply, ownershipErr != nil); err != nil {
		return err
	}
	if ownershipErr != nil || m.runtime == nil {
		return nil
	}
	var matched []string
	for _, name := range slices.Sorted(maps.Keys(m.runtime.Leases)) {
		if apply.revokesTarget(m.runtime.Leases[name]) {
			matched = append(matched, name)
		}
	}
	if len(matched) == 0 {
		return nil
	}
	_, events, err := m.closeLeasesLocked(ctx, cfg, matched, "reserved_target", "gate_closed")
	if err != nil {
		return err
	}
	return m.validateApplyEndpoints(apply, true)
}

func (m *Manager) revokeReservedTargetsLocked(ctx context.Context, snap configSnapshot) ([]GateEvent, error) {
	return m.revokeReservedTargets(ctx, snap, true)
}

func (m *Manager) revokeReservedTargets(ctx context.Context, snap configSnapshot, includeDesiredProxy bool) ([]GateEvent, error) {
	if m.runtime == nil || len(m.runtime.Leases) == 0 {
		return nil, nil
	}
	targets := m.targetValidationLocked(snap)
	if !includeDesiredProxy {
		delete(targets.LiveListeners, "desired external Tailscale control proxy")
	}
	livePorts := make(map[uint16]struct{}, len(targets.PublishedRoutes))
	for _, active := range targets.PublishedRoutes {
		livePorts[active.ListenPort] = struct{}{}
	}
	var matched []string
	for _, name := range slices.Sorted(maps.Keys(m.runtime.Leases)) {
		lease := m.runtime.Leases[name]
		port := leaseTargetPort(lease)
		_, live := livePorts[port]
		if targets.checkReservedPort(port) != nil ||
			(lease.TargetKind == "loopback" && (targets.DesiredRoutePorts[port] != "" || live)) {
			matched = append(matched, name)
		}
	}
	if len(matched) == 0 {
		return nil, nil
	}
	_, events, err := m.closeLeasesLocked(ctx, snap.tsCfg, matched, "reserved_target", "gate_closed")
	return events, err
}

func (m *Manager) revokeControlProxyConflictsLocked(ctx context.Context, snap configSnapshot, includeDesired bool) ([]GateEvent, error) {
	cfg := snap.tsCfg
	st := m.runtime
	if st == nil || st.Mode != "userspace" {
		return nil, nil
	}
	var routes map[string]store.ActiveRouteState
	if m.provider != nil {
		routes = m.provider.PublishedRoutes()
	}
	var desired string
	var desiredPort uint16
	if includeDesired {
		desired = controlProxyRoute(cfg)
		_, desiredListen := snap.externalControlProxy()
		desiredPort = listenerPort(desiredListen)
	}
	livePort := listenerPort(m.liveControlProxyListen)
	var matched []string
	for _, name := range slices.Sorted(maps.Keys(st.Leases)) {
		lease := st.Leases[name]
		targetPort := leaseTargetPort(lease)
		if exposesPublishedRoute(lease, desired, routes) || exposesPublishedRoute(lease, st.ControlProxyRoute, routes) ||
			(targetPort != 0 && (targetPort == desiredPort || targetPort == livePort)) {
			matched = append(matched, name)
		}
	}
	if len(matched) == 0 {
		return nil, nil
	}
	_, events, err := m.closeLeasesLocked(ctx, cfg, matched, "control_proxy_loop", "gate_closed")
	return events, err
}

// RevokeUnavailableRoutes closes Gates after a route publication changes their targets.
func (m *Manager) RevokeUnavailableRoutes(ctx context.Context, routes map[string]store.ActiveRouteState) error {
	_, _ = m.optionalTailscaleConfig(ctx, 75*time.Millisecond)
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	release, err := m.loadCleanupOwnershipLocked()
	if err != nil {
		m.gateMu.Unlock()
		return err
	}
	if m.provider != nil {
		// Another runtime mutation may have published while we waited for gateMu.
		routes = m.provider.PublishedRoutes()
	}
	events, err := m.revokeUnavailableRoutesLocked(ctx, routes)
	release()
	m.unlockWithGateEvents(ctx, false, events...)
	return err
}

func (m *Manager) revokeUnavailableRoutesLocked(ctx context.Context, routes map[string]store.ActiveRouteState) ([]GateEvent, error) {
	return m.revokeUnavailableRoutes(ctx, routes, nil)
}

func (m *Manager) revokeUnavailableRoutes(ctx context.Context, routes map[string]store.ActiveRouteState, hostWorkers *sync.WaitGroup) ([]GateEvent, error) {
	if m.runtime == nil || len(m.runtime.Leases) == 0 {
		return nil, nil
	}
	var breakers map[string]struct{}
	var breakerErr error
	if m.provider != nil {
		breakers, breakerErr = m.provider.ActiveBreakers()
	}
	var unavailable, portChanged, tripped []string
	for _, name := range slices.Sorted(maps.Keys(m.runtime.Leases)) {
		lease := m.runtime.Leases[name]
		if lease.TargetKind != "route" {
			for routeName := range routes {
				if exposesPublishedRoute(lease, routeName, routes) {
					unavailable = append(unavailable, name)
					break
				}
			}
			continue
		}
		active, ok := routes[lease.RouteName]
		if _, blocked := breakers["route:"+lease.RouteName]; blocked || breakerErr != nil {
			tripped = append(tripped, name)
		} else if !ok || active.Status != "available" {
			unavailable = append(unavailable, name)
		} else if canonicalRouteEndpoint(active) != lease.Target {
			portChanged = append(portChanged, name)
		}
	}
	// Use the persisted CLI and socket even when desired config is unreadable.
	var events []GateEvent
	var err error
	for _, group := range []leaseCleanup{
		{unavailable, "route_unavailable", "gate_closed"},
		{portChanged, "route_port_changed", "gate_closed"},
		{tripped, "circuit_breaker", "gate_closed"},
	} {
		if len(group.names) == 0 {
			continue
		}
		if hostWorkers != nil && m.runtime != nil && m.runtime.Mode == "host" {
			m.dispatchHostCleanupLocked(ctx, store.TailscaleConfig{}, group, hostWorkers)
			continue
		}
		_, evs, closeErr := m.closeLeasesLocked(ctx, store.TailscaleConfig{}, group.names, group.reason, group.eventType)
		events = append(events, evs...)
		err = errors.Join(err, closeErr)
	}
	return events, err
}

func (m *Manager) reconcileUserspaceLocked(ctx context.Context, snap configSnapshot, events *[]GateEvent) error {
	cfg := snap.tsCfg
	if err := m.verifyOutboundConfig(cfg); err != nil {
		m.closeGuardLocked()
		return err
	}
	if err := m.prepareModeLocked(ctx, cfg, events); err != nil {
		return err
	}
	if cfg.EffectiveMode() != "userspace" {
		return nil
	}
	st := m.runtime
	if st != nil && st.Mode != "userspace" {
		st = nil
	}
	wantOutbound := cfg.Userspace.Outbound.Enabled
	if st != nil && st.IdentityMode == cfg.Userspace.EffectiveIdentityMode() && st.LogoutIdentityRemovalPending {
		if err := m.finishSavedIdentityRemovalLocked(ctx, st, events); err != nil {
			return err
		}
	}
	if !wantOutbound {
		m.closeGuardLocked()
	}
	var returningToPendingIdentity bool
	if st != nil {
		_, returningToPendingIdentity = st.DeferredServeResets[cfg.Userspace.EffectiveIdentityMode()]
	}
	if !wantOutbound && !returningToPendingIdentity && (st == nil || len(st.Leases) == 0) {
		if st != nil {
			return m.stopIdleUserspaceLocked(ctx, cfg, events)
		}
		return nil
	}

	cpURL, err := m.controlProxyURLLocked(ctx, snap)
	if err != nil {
		if m.guard != nil {
			m.guard.configure("", false, true)
		}
		return err
	}
	wantLaunchSig := launchSignature(cfg, cpURL)
	opts := upOptionsFromConfig(cfg, 5*time.Second)
	wantPrefSig, err := preferenceSignature(opts)
	if err != nil {
		if m.guard != nil {
			m.guard.configure(opts.ExitNode, opts.AcceptRoutes, true)
		}
		return err
	}
	running := st != nil && IsVerifiedProcessAlive(st.Process)
	newProcess := !running || st.LaunchSignature != wantLaunchSig || (wantOutbound && st.InternalSOCKSListen == "")
	var resetErr error
	if newProcess {
		if st != nil {
			runner := m.runtimeRunner(cfg, st)
			m.closeGuardLocked()
			// Keep a failed reset pending until the replacement persistent
			// node is Running and can confirm removal of its Serve config.
			if !hasPendingServeReset(st) {
				resetErr = m.resetUserspaceLeasesLocked(ctx, runner, st, events)
			}
			if stopErr := m.stopUserspaceLocked(ctx, runner, st.IdentityMode, st.Process, st.SocketPath); stopErr != nil {
				m.reportProcessCleanupLocked(st, events, nil, "provider_change", stopErr, runner.Secrets)
				return errors.Join(resetErr, stopErr, m.persistRuntimeLocked())
			}
			completeProcessCleanup(st, events)
			st.Process = nil
			if err := m.writeRuntimeLocked(*st); err != nil {
				return errors.Join(resetErr, err)
			}
		}
		next := m.newUserspaceRuntimeState(cfg)
		if err := m.startUserspaceLocked(ctx, snap, &next, events); err != nil {
			return errors.Join(resetErr, err)
		}
		st = &next
	}
	_, m.liveControlProxyListen = snap.externalControlProxy()
	runner := m.runtimeRunner(cfg, st)
	if wantOutbound && !m.guard.ownsListener() {
		m.closeGuardLocked()
		resetErr = errors.Join(resetErr, m.startGuardLocked(st, runner))
	}
	var status *RawStatus
	if appliedPreferenceSignature(st) != wantPrefSig || st.AppliedExitNode != opts.ExitNode || st.AppliedAcceptRoutes != opts.AcceptRoutes {
		status, err = m.applyPreferencesLocked(ctx, runner, st, opts)
		if err != nil {
			if status != nil && status.BackendState == "Running" {
				err = errors.Join(err, m.recoverServeResetLocked(ctx, runner, st, status, events))
			} else if status != nil {
				err = errors.Join(err, m.syncMappingsLocked(ctx, cfg, runner, st, status, events))
			}
			return errors.Join(resetErr, err)
		}
	} else if m.guard != nil && !st.PendingServeReset {
		m.guard.configureApplied(*st.Process, st.AppliedExitNode, st.AppliedAcceptRoutes, st.PreferenceSignature)
	}
	if len(st.Leases) > 0 || hasPendingServeReset(st) {
		if status == nil {
			status, err = m.readUserspaceStatusLocked(ctx, runner, st, false)
			if err != nil {
				return errors.Join(resetErr, err)
			}
		}
		if err := m.syncMappingsLocked(ctx, cfg, runner, st, status, events); err != nil {
			return errors.Join(resetErr, err)
		}
	}
	if m.runtime == st && !wantOutbound && len(st.Leases) == 0 {
		return errors.Join(resetErr, m.clearUserspaceLocked(ctx, cfg, events, "idle_cleanup"))
	}
	return errors.Join(resetErr, m.persistRuntimeLocked())
}

func hasPendingServeReset(st *store.GateRuntimeState) bool {
	return st.PendingServeReset
}

func (m *Manager) recoverServeResetLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, status *RawStatus, events *[]GateEvent) error {
	if !hasPendingServeReset(st) || status == nil || status.BackendState != "Running" {
		return nil
	}
	return m.clearPendingServeResetLocked(ctx, runner, st, events)
}

func (m *Manager) resetPersistentServeLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState) error {
	proc, path := st.Process, st.SocketPath
	m.serveGeneration++
	ownedTeardown := !m.teardownInFlight
	if ownedTeardown {
		m.teardownInFlight = true
		defer func() { m.teardownInFlight = false }()
	}
	m.gateMu.Unlock()
	resetCtx, cancel := context.WithTimeout(ctx, 1300*time.Millisecond)
	err := runner.serveReset(resetCtx, false)
	cancel()
	m.gateMu.Lock()
	if m.runtime != st || st.Process != proc {
		return store.ControlError("gate_conflict", "userspace Tailscale changed during Serve reset", nil)
	}
	if err == nil || !st.PendingServeReset || st.Mode != "userspace" || (st.OutboundActive && !st.FailClosedServeReset) {
		return err
	}
	m.closeGuardLocked()
	m.retrySharedAfter = time.Now().Add(2 * time.Second)
	m.gateMu.Unlock()
	stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(ctx), 200*time.Millisecond)
	stopErr := StopVerifiedProcess(stopCtx, proc, path)
	stopCancel()
	m.gateMu.Lock()
	if stopErr == nil {
		st.Process = nil
		m.activeLoginID, m.cancelLoginID = "", ""
		m.pendingPreferences = nil
	}
	st.MappingsPending = len(st.Leases) > 0
	return errors.Join(err, stopErr, m.persistRuntimeLocked())
}

func (m *Manager) clearPendingServeResetLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, events *[]GateEvent) error {
	if err := m.resetPersistentServeLocked(ctx, runner, st); err != nil {
		return err
	}
	next := *st
	next.Leases = maps.Clone(st.Leases)
	var recovered []GateEvent
	completePendingServeReset(&next, &recovered)
	for _, name := range slices.Sorted(maps.Keys(next.Leases)) {
		lease := next.Leases[name]
		switch {
		case lease.CleanupFailed || lease.PendingOpen:
			recovered = append(recovered, recordLeaseClosed(&next, name, "serve_reset_recovered", "gate_closed", false))
		case !lease.ExpiresAt.After(m.now()):
			recovered = append(recovered, recordLeaseClosed(&next, name, "ttl_expired", "gate_expired", false))
		}
	}
	next.MappingsPending = len(next.Leases) > 0
	if err := m.writeRuntimeLocked(next); err != nil {
		return err
	}
	*st = next
	*events = append(*events, recovered...)
	return nil
}

func completePendingServeReset(st *store.GateRuntimeState, events *[]GateEvent) {
	for _, name := range st.PendingCleanupLeases {
		if _, processPending := st.ProcessCleanupScopes[name]; processPending {
			continue
		}
		*events = append(*events, queueTransition(st, GateEvent{
			EventType: "gate_cleanup_failed", CleanupIdentity: st.IdentityMode, Severity: "info", Transition: "recovered",
			LeaseName: name,
			Summary:   fmt.Sprintf("Cleared Serve configuration for gate %q", name),
			Context:   map[string]any{"lease": name, "reason": "serve_reset_recovered", "mode": st.Mode},
		}))
	}
	st.PendingServeReset, st.FailClosedServeReset = false, false
	st.PendingCleanupLeases = nil
}

func (m *Manager) syncMappingsLocked(ctx context.Context, cfg store.TailscaleConfig, runner Runner, st *store.GateRuntimeState, status *RawStatus, events *[]GateEvent) error {
	revoked, err := m.revokeControlProxyConflictsLocked(ctx, configSnapshot{tsCfg: cfg}, false)
	*events = append(*events, revoked...)
	if err != nil || m.runtime != st || st.Process == nil {
		return err
	}
	if m.teardownInFlight && (st.MappingsPending || st.PendingServeReset) {
		return store.ControlError("gate_conflict", "Serve recovery is waiting for active Gate cleanup", nil)
	}
	if err := m.recoverServeResetLocked(ctx, runner, st, status, events); err != nil {
		return err
	}
	if m.guard != nil && appliedPreferenceSignature(st) != "" && !st.PendingServeReset {
		m.guard.configureApplied(*st.Process, st.AppliedExitNode, st.AppliedAcceptRoutes, st.PreferenceSignature)
		m.guard.observeApplied(*st.Process, st.PreferenceSignature, status)
	}
	if len(st.Leases) == 0 {
		return nil
	}
	if status.BackendState != "Running" {
		if !st.MappingsPending {
			st.MappingsPending = true
			return m.writeRuntimeLocked(*st)
		}
		return nil
	}
	if !st.MappingsPending {
		return nil
	}
	proc, serveGeneration := st.Process, m.serveGeneration
	m.gateMu.Unlock()
	installed, err := runner.ServeStatusJSON(ctx)
	m.gateMu.Lock()
	if err != nil {
		return err
	}
	if m.runtime != st || st.Process != proc || m.serveGeneration != serveGeneration {
		return store.ControlError("gate_conflict", "userspace Tailscale changed during Serve recovery", nil)
	}
	restoreCtx, cancel := context.WithTimeout(ctx, 650*time.Millisecond)
	defer cancel()
	for _, name := range slices.Sorted(maps.Keys(st.Leases)) {
		lease := st.Leases[name]
		if lease.PendingOpen || lease.CleanupFailed || !lease.ExpiresAt.After(m.now()) {
			continue
		}
		if err := m.targetValidationLocked(configSnapshot{tsCfg: cfg}).checkReservedPort(leaseTargetPort(lease)); err != nil {
			return err
		}
		if err := m.checkRouteLeaseLocked(lease); err != nil {
			return err
		}
		if _, present := hostServeOwnsLease(installed, lease); present {
			continue
		}
		if err := restoreCtx.Err(); err != nil {
			return err
		}
		attempted, err := m.serveOpenLocked(restoreCtx, runner, lease)
		if err == nil && (!lease.ExpiresAt.After(m.now()) || st.Leases[name].Name == "" || st.Process != proc || m.serveGeneration != serveGeneration) {
			err = store.ControlError("gate_conflict", "Gate lease changed while restoring Serve", nil)
		}
		if err != nil {
			if attempted && st.Process == proc && IsVerifiedProcessAlive(proc) {
				rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 400*time.Millisecond)
				m.gateMu.Unlock()
				rollbackErr := removeLease(rollbackCtx, runner, st.Mode, lease)
				m.gateMu.Lock()
				cancel()
				if rollbackErr != nil {
					*events = append(*events, markCleanupFailed(st, lease, "restore_rollback", rollbackErr, runner.Secrets))
					err = errors.Join(err, rollbackErr, m.persistRuntimeLocked())
				}
			}
			return fmt.Errorf("restore gate %q: %w", name, err)
		}
	}
	st.MappingsPending = false
	if err := m.writeRuntimeLocked(*st); err != nil {
		st.MappingsPending = true
		return err
	}
	return nil
}

func (m *Manager) recoverPendingUserspaceLocked(ctx context.Context, cfg store.TailscaleConfig, runner Runner, status *RawStatus, events *[]GateEvent) error {
	if status.BackendState != "Running" {
		return nil
	}
	m.activeLoginID, m.cancelLoginID = "", ""
	st := m.runtime
	if m.pendingPreferences != nil {
		opts := *m.pendingPreferences
		if p := m.committedApply.Load(); st.OutboundActive && p != nil {
			opts = upOptionsFromConfig(p.config.tsCfg, opts.Timeout)
		}
		next, prefErr := m.applyPreferencesLocked(ctx, runner, st, opts)
		if next != nil {
			status = next
		}
		if prefErr != nil {
			return errors.Join(prefErr, m.recoverServeResetLocked(ctx, runner, st, status, events))
		}
	}
	return m.syncMappingsLocked(ctx, cfg, runner, st, status, events)
}

func (m *Manager) pollPendingUserspaceLocked(ctx context.Context, cfg store.TailscaleConfig, events *[]GateEvent) error {
	st := m.runtime
	if st == nil || st.Mode != "userspace" || (!st.MappingsPending && !hasPendingServeReset(st) && m.pendingPreferences == nil && m.activeLoginID == "") ||
		!IsVerifiedProcessAlive(st.Process) {
		return nil
	}
	runner := m.runtimeRunner(cfg, st)
	status, err := m.readUserspaceStatusLocked(ctx, runner, st, false)
	if err != nil {
		return err
	}
	gateOnly := !st.OutboundActive && m.activeLoginID == "" && len(st.Leases) > 0
	err = m.recoverPendingUserspaceLocked(ctx, cfg, runner, status, events)
	if err == nil && gateOnly && m.runtime == st && st.Process != nil && len(st.Leases) == 0 {
		return m.clearUserspaceLocked(ctx, cfg, events, "idle_cleanup")
	}
	return err
}

// RevokeRouteLeases immediately revokes every active Gate --route lease
// referencing routeName (called when a Fail-Closed circuit breaker trips).
func (m *Manager) RevokeRouteLeases(ctx context.Context, routeName, reason string) error {
	cfg, _ := m.optionalTailscaleConfig(ctx, 75*time.Millisecond)
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	release, err := m.loadCleanupOwnershipLocked()
	if err != nil {
		m.gateMu.Unlock()
		return err
	}
	events, err := m.revokeRouteLeasesLocked(ctx, cfg, routeName, reason)
	release()
	m.unlockWithGateEvents(ctx, false, events...)
	return err
}

func (m *Manager) revokeRouteLeasesLocked(ctx context.Context, cfg store.TailscaleConfig, routeName, reason string) ([]GateEvent, error) {
	if m.runtime == nil || routeName == "" {
		return nil, nil
	}
	var matched []string
	var routes map[string]store.ActiveRouteState
	if m.provider != nil {
		routes = m.provider.PublishedRoutes()
	}
	for name, lease := range m.runtime.Leases {
		if exposesPublishedRoute(lease, routeName, routes) {
			matched = append(matched, name)
		}
	}
	if len(matched) == 0 {
		return nil, nil
	}
	slices.Sort(matched)
	_, events, err := m.closeLeasesLocked(ctx, cfg, matched, reason, "gate_closed")
	return events, err
}

// Status returns the full TailscaleDiagnosticReport for GET /v1/gate/status.
// statusRuntime reads the atomic on-disk snapshot so diagnostics never queue
// behind startup, login, or Serve mutations. A failed desired mode change
// does not override persisted provider ownership.
func (m *Manager) statusRuntime(cfg store.TailscaleConfig) (string, *store.GateRuntimeState, string, bool, error) {
	mode := cfg.EffectiveMode()
	gate, _ := cfg.Gate.Effective()
	st, exists, err := m.readOwnership()
	if err != nil {
		return "unknown", &st, "", false, err
	}
	var socket string
	if exists {
		mode, socket = st.Mode, st.SocketPath
	}
	switch mode {
	case "host":
		if socket == "" {
			socket = gate.HostSocket
		}
		return mode, &st, socket, CheckHostSocketPresent(socket), nil
	case "userspace":
		return mode, &st, socket, IsVerifiedProcessAlive(st.Process), nil
	default:
		return mode, &st, "", false, nil
	}
}

func (m *Manager) Status(ctx context.Context, withNetcheck bool, timeout time.Duration, ambientEnv []string) (DiagnosticReport, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	snap, configErr := m.loadConfigSnapshot(ctx)
	var routes map[string]store.ActiveRouteState
	var breakers map[string]struct{}
	var breakerErr error
	if m.provider != nil {
		routes = m.provider.PublishedRoutes()
		breakers, breakerErr = m.provider.ActiveBreakers()
	}
	cfg := snap.tsCfg
	mode, st, socket, alive, ownershipErr := m.statusRuntime(cfg)
	if configErr != nil && st.Mode == "" {
		mode = "unknown"
	}
	coex := cfg.EffectiveCoexistence()
	gate, _ := cfg.Gate.Effective()
	hostPresent := CheckHostSocketPresent(gate.HostSocket)
	if mode == "host" {
		hostPresent = alive
	}
	proxyMode := cfg.Userspace.Network.ControlProxy.EffectiveMode()
	proxyRoute := controlProxyRoute(cfg)
	_, proxyStatus, proxyErr := snap.resolveControlProxy(ctx, routes, breakers)
	if proxyRoute != "" && (breakerErr != nil || !m.liveControlProxyEligible(snap, routes) || snap.proxyErr != nil ||
		ValidateControlProxyRoute(cfg, snap.routes, snap.pools, snap.cfg, snap.routing, snap.subscriptions) != nil || proxyErr != nil) {
		proxyStatus = "degraded"
	}
	if proxyRoute == "" && st.ControlProxyRoute != "" {
		proxyMode, proxyRoute, proxyStatus = "route", st.ControlProxyRoute, "degraded"
	}

	extra, advisories := InspectExtraOutbounds(m.paths, cfg)
	report := DiagnosticReport{
		Mode: mode, ProviderState: "stopped", Leases: []LeaseView{},
		Node: NodeSummary{TailscaleIPs: []string{}},
		Coexistence: CoexistenceSummary{HostSocketPresent: hostPresent,
			DirectTailnetCIDRs: coex.DirectTailnetCIDRs, DirectTSNetSuffix: coex.DirectTSNetSuffix},
		ControlProxy:   ControlProxySummary{Mode: proxyMode, Route: proxyRoute, RouteStatus: proxyStatus},
		ExtraOutbounds: extra, Advisories: appendUniqueAdvisory([]string{}, advisories...),
	}
	if mode == "userspace" {
		report.Node.Hostname = cfg.Userspace.EffectiveHostname()
		report.Node.IdentityMode = cfg.Userspace.EffectiveIdentityMode()
		report.Node.OutboundListen = cfg.ReservedOutboundListen()
		if st.Mode == "userspace" {
			report.Node.IdentityMode = st.IdentityMode
			report.Node.OutboundListen = st.OutboundListen
		}
	} else if mode == "host" && !alive {
		report.ProviderState = "unavailable"
	} else if mode == "unknown" {
		report.ProviderState = "unknown"
	}
	if ownershipErr != nil {
		report.markOwnershipUnavailable()
	}
	if configErr != nil {
		report.Advisories = appendUniqueAdvisory(report.Advisories, "tailscale_config_unavailable")
	}
	report.SetAmbientProxyAdvisory(ambientEnv)
	report.Advisories = appendUniqueAdvisory(report.Advisories, report.HostCoexistenceAdvisory())
	if mode == "host" && !hostPresent {
		report.Advisories = appendUniqueAdvisory(report.Advisories, "host_tailscaled_socket_missing")
	}
	if proxyStatus == "degraded" {
		report.Advisories = appendUniqueAdvisory(report.Advisories, "control_proxy_degraded")
	}

	forwarding := false
	if alive {
		runner := m.runnerFor(cfg, mode, socket)
		if st.Mode == mode {
			runner = m.runtimeRunner(cfg, st)
		}
		guard := m.publishedGuard.Load()
		var generation uint64
		if guard != nil {
			generation = guard.observationGeneration()
		}
		status, err := runner.StatusJSON(ctx)
		if guard != nil && st.Process != nil {
			forwarding = guard.observeStatus(generation, *st.Process, appliedPreferenceSignature(st), status)
		}
		m.observeBackend(mode, runner, st.Process, status, err)
		if err != nil {
			report.ProviderState = "unavailable"
			var info *store.ErrorInfo
			if errors.As(err, &info) && info.Code == "tailscale_operator_required" {
				report.ProviderState = "operator_required"
				report.Advisories = appendUniqueAdvisory(report.Advisories, "host_operator_required")
			}
		} else {
			report.ProviderState = normalizeBackendState(status.BackendState)
			if report.ProviderState == "needs_login" {
				report.AuthURL = nullableString(status.AuthURL)
			}
			report.Node.TailscaleIPs = append(report.Node.TailscaleIPs, status.TailscaleIPs...)
			if status.Self != nil {
				report.Node.Hostname = status.Self.HostName
				report.Node.DNSName = strings.TrimSuffix(status.Self.DNSName, ".")
				if len(status.Self.TailscaleIPs) != 0 {
					report.Node.TailscaleIPs = slices.Clone(status.Self.TailscaleIPs)
				}
			}
			var netcheck *RawNetcheck
			var netcheckErr error
			if withNetcheck {
				netcheck, netcheckErr = runner.NetcheckJSON(ctx, timeout)
			}
			report.Connectivity = ParseConnectivity(status, netcheck)
			if netcheckErr != nil {
				report.Connectivity.NetcheckError = netcheckErr.Error()
			}
			if v := report.Connectivity.SymmetricNAT; v != nil && *v {
				report.Advisories = appendUniqueAdvisory(report.Advisories, "symmetric_nat_derp_likely")
			}
		}
	}
	// Refresh identity and leases after probes. Expiry and provider changes
	// run independently of diagnostics.
	currentMode, current, _, currentAlive, ownershipErr := m.statusRuntime(cfg)
	if ownershipErr != nil {
		report.markOwnershipUnavailable()
		return report, nil
	}
	if overdue(current, m.now()) > 0 {
		report.Advisories = appendUniqueAdvisory(report.Advisories, "gate_cleanup_overdue")
	}
	if GateCleanupPending(*current) {
		report.Advisories = appendUniqueAdvisory(report.Advisories, "gate_cleanup_failed")
	}
	report.Node.OutboundActive = mode == "userspace" && currentMode == mode && currentAlive &&
		report.ProviderState == "running" && current.OutboundActive && st.Process != nil && current.Process != nil &&
		*st.Process == *current.Process && forwarding && m.outboundEligible(current) && proxyStatus != "degraded"
	if mode == "userspace" && report.Node.OutboundListen != "" && !report.Node.OutboundActive {
		report.Advisories = appendUniqueAdvisory(report.Advisories, "userspace_outbound_stopped")
	}
	now := m.now()
	for _, name := range slices.Sorted(maps.Keys(current.Leases)) {
		report.AddLease(current.Leases[name], now, routes)
	}
	return report, nil
}

func appliedPreferenceSignature(st *store.GateRuntimeState) string {
	if st.Process == nil || st.Process.PID != st.AppliedPreferencePID {
		return ""
	}
	return st.PreferenceSignature
}

func (m *Manager) outboundEligible(st *store.GateRuntimeState) bool {
	guard := m.publishedGuard.Load()
	return guard.ownsListener() && appliedPreferenceSignature(st) != "" && !st.PendingServeReset &&
		guard.forwardingSnapshot(*st.Process, st.PreferenceSignature)
}

// GateCleanupPending reports persisted cleanup debt for live and offline status.
func GateCleanupPending(st store.GateRuntimeState) bool {
	return st.PendingServeReset || st.ProcessCleanupFailed || st.ExplicitLogoutPending ||
		st.LogoutIdentityRemovalPending || len(st.PendingCleanupLeases) != 0 || len(st.DeferredServeResets) != 0 ||
		len(st.DeferredProcessCleanup) != 0 || cleanupFailedGateLeases(st) != 0
}

func cleanupFailedGateLeases(st store.GateRuntimeState) int {
	count := 0
	for _, lease := range st.Leases {
		if lease.CleanupFailed {
			count++
		}
	}
	return count
}

// StatusSummary uses recent backend confirmation and persisted lease ownership.
func (m *Manager) StatusSummary(ctx context.Context) map[string]any {
	var cfg store.TailscaleConfig
	configCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if lock, err := m.paths.LockConfigContext(configCtx, false); err == nil {
		cfg, _, _ = store.LoadTailscaleConfig(lock.Root())
		lock.Close()
	}
	mode, st, socket, alive, ownershipErr := m.statusRuntime(cfg)
	if ownershipErr != nil {
		return map[string]any{"mode": "unknown", "provider_state": "unavailable", "outbound_active": false,
			"active_gate_leases": nil, "earliest_gate_expiry": nil, "advisories": []string{"gate_state_unavailable"}}
	}
	cleanupPending := GateCleanupPending(*st)
	if mode == "disabled" && cfg.IsZeroEffect() && len(st.Leases) == 0 && !cleanupPending {
		return nil
	}
	now := m.now()
	leaseCount := 0
	var earliest *time.Time
	for _, lease := range st.Leases {
		if lease.PendingOpen || lease.CleanupFailed || !lease.ExpiresAt.After(now) {
			continue
		}
		leaseCount++
		if earliest == nil || lease.ExpiresAt.Before(*earliest) {
			exp := lease.ExpiresAt
			earliest = &exp
		}
	}
	providerState := "stopped"
	if mode == "host" || alive {
		providerState = "unavailable"
	}
	if obs := m.observation.Load(); alive && obs != nil && obs.mode == mode && obs.socket == socket &&
		!obs.confirmedAt.After(now) && now.Sub(obs.confirmedAt) <= backendObservationMaxAge {
		switch mode {
		case "userspace":
			if obs.process != nil && st.Process != nil && *obs.process == *st.Process {
				providerState = obs.state
			}
		case "host":
			if info, err := os.Stat(socket); err == nil && obs.socketInfo != nil && os.SameFile(obs.socketInfo, info) {
				providerState = obs.state
			}
		}
	}
	outbound := mode == "userspace" && providerState == "running" && st.OutboundActive && m.outboundEligible(st)
	report := map[string]any{
		"mode": mode, "provider_state": providerState,
		"outbound_active": outbound, "active_gate_leases": leaseCount, "earliest_gate_expiry": earliest,
	}
	var advisories []string
	if n := overdue(st, now); n > 0 {
		report["overdue_gate_leases"] = n
		advisories = append(advisories, "gate_cleanup_overdue")
	}
	if cleanupPending {
		advisories = append(advisories, "gate_cleanup_failed")
	}
	if count := cleanupFailedGateLeases(*st); count != 0 {
		report["cleanup_failed_gate_leases"] = count
	}
	if st.ControlProxyRoute != "" && m.provider != nil {
		active := m.provider.PublishedRoutes()[st.ControlProxyRoute]
		breakers, err := m.provider.ActiveBreakers()
		_, tripped := breakers["route:"+st.ControlProxyRoute]
		external := (active.Type == "" || active.Type == string(route.External)) &&
			m.externalProxyConfigured(configCtx, st.ControlProxyRoute)
		if err != nil || tripped || (!external && !m.verifyManagedControlProxy(st.ControlProxyRoute, active)) {
			report["outbound_active"] = false
			advisories = append(advisories, "control_proxy_degraded")
		}
	}
	if len(advisories) != 0 {
		report["advisories"] = advisories
	}

	return report
}

func (m *Manager) Logs(ctx context.Context, lines int) ([]string, error) {
	_, _ = m.optionalTailscaleConfig(ctx, 100*time.Millisecond)
	return ReadRedactedLogs(m.state, lines, m.CachedAuthKeySecrets()...)
}

func (m *Manager) reapTick(ctx context.Context, hostWorkers *sync.WaitGroup) error {
	// Expiry uses persisted ownership and never waits for subscription cache,
	// status probes, proxy policy refresh, or interactive authentication.
	cfg, configErr := m.optionalTailscaleConfig(ctx, 75*time.Millisecond)
	snap := configSnapshot{tsCfg: cfg}
	gateEff, err := snap.tsCfg.Gate.Effective()
	if configErr != nil || err != nil {
		gateEff, _ = (store.GatePolicyConfig{}).Effective()
	}

	var events []GateEvent
	if err := m.gateMu.lockContext(ctx); err != nil {
		return err
	}
	defer func() { m.unlockWithGateEvents(ctx, true, events...) }()
	defer m.publishGateModeLocked()
	release, err := m.loadCleanupOwnershipLocked()
	if err != nil {
		return err
	}
	defer release()
	if m.runtime == nil || m.teardownInFlight {
		return nil
	}
	now := m.now()
	// Once a teardown starts, let its bounded cleanup settle before
	// Shutdown takes over. Canceling a Serve command after it removed a
	// mapping could otherwise cause an unnecessary fail-closed stop.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 1700*time.Millisecond)
	defer cancel()
	if m.runtime != nil && (m.eventTail == nil || eventHandoffFinished(m.eventTail)) {
		events = append(events, m.runtime.PendingEvents...)
	}
	var cleanupErr error
	if m.runtime.Mode == "host" {
		for _, work := range m.dueLeasesLocked(now, "ttl_expired") {
			m.dispatchHostCleanupLocked(ctx, cfg, work, hostWorkers)
		}
	} else {
		var due []GateEvent
		due, cleanupErr = m.cleanupDueLeasesLocked(cleanupCtx, cfg, now, "ttl_expired")
		events = append(events, due...)
	}
	if m.runtime == nil {
		return cleanupErr
	}
	if m.runtime.Mode == "userspace" {
		revoked, err := m.revokeControlProxyConflictsLocked(cleanupCtx, snap, false)
		events = append(events, revoked...)
		cleanupErr = errors.Join(cleanupErr, err)
	}
	if m.provider != nil {
		evicted, err := m.revokeUnavailableRoutes(cleanupCtx, m.provider.PublishedRoutes(), hostWorkers)
		events = append(events, evicted...)
		cleanupErr = errors.Join(cleanupErr, err)
	}
	if m.runtime == nil || m.ownershipCleanup > 0 {
		return cleanupErr
	}
	warned := *m.runtime
	warned.Leases = maps.Clone(warned.Leases)
	var warnings []GateEvent
	for _, name := range slices.Sorted(maps.Keys(warned.Leases)) {
		lease := warned.Leases[name]
		if lease.CleanupFailed || lease.PendingOpen || !lease.ExpiresAt.After(now) {
			continue
		}
		if gateEff.ExpiringWarnBefore > 0 && !lease.WarnedExpiring &&
			!now.Before(lease.ExpiresAt.Add(-gateEff.ExpiringWarnBefore)) {
			lease.WarnedExpiring = true
			warned.Leases[name] = lease
			rem := max(int64(0), int64(lease.ExpiresAt.Sub(now)/time.Second))
			warnings = append(warnings, forLease(GateEvent{
				EventType: "gate_expiring", Severity: "warning", Transition: "opened",
				LeaseName: name, Reason: "expiring_soon", OccurredAt: now,
				Summary: fmt.Sprintf("Gate %q expires in %ds (at %s); run `hoopa gate extend %s --ttl 2h` to renew", name, rem, lease.ExpiresAt.Format(time.RFC3339), name),
				Context: map[string]any{"lease": name, "remaining_sec": rem, "expires_at": lease.ExpiresAt.Format(time.RFC3339)},
			}, lease))
		}
	}
	if len(warnings) != 0 {
		for _, warning := range warnings {
			queueTransition(&warned, warning)
		}
		if err := m.writeRuntimeLocked(warned); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		} else {
			m.runtime.Leases = warned.Leases
			m.runtime.PendingEvents = warned.PendingEvents
			events = append(events, warnings...)
		}
	}
	return cleanupErr
}

func (m *Manager) maintainUserspace(ctx context.Context) {
	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if !m.providerMu.tryLock() {
		return
	}
	defer m.providerMu.Unlock()
	if err := m.gateMu.lockContext(probeCtx); err != nil {
		return
	}
	guard := m.guard
	st := m.runtime
	managedProxy := st != nil && st.Mode == "userspace" && st.ControlProxyRoute != "" && m.liveControlProxyListen == ""
	boundRoute := ""
	boundExternal := m.liveControlProxyListen
	if managedProxy {
		boundRoute = st.ControlProxyRoute
	}
	missingGuard := st != nil && st.OutboundActive && !guard.ownsListener()
	publication := m.committedApply.Load()
	pending := st != nil && st.Mode == "userspace" && (missingGuard || st.MappingsPending || hasPendingServeReset(st) ||
		m.pendingPreferences != nil || m.activeLoginID != "" || st.ProcessCleanupFailed)
	pending = pending || m.needsApplyRetryLocked(publication)
	m.gateMu.Unlock()
	proxyUnverified := managedProxy
	if m.provider != nil && (managedProxy || boundExternal != "") {
		routes := m.provider.PublishedRoutes()
		if managedProxy {
			proxyUnverified = !m.verifyManagedControlProxy(boundRoute, routes[boundRoute])
		} else {
			proxyUnverified = !m.verifyProxyAliases(boundExternal, routes)
		}
	}
	if proxyUnverified {
		if guard != nil {
			guard.pauseUnverifiedProxy()
		}
		if !pending {
			return
		}
	}
	if !pending {
		if guard != nil {
			if managedProxy || boundExternal != "" {
				guard.resumeVerifiedProxy()
			}
			guard.refresh(probeCtx)
		}
		return
	}

	var snap configSnapshot
	var configErr error
	if publication != nil {
		snap = publication.config
	} else {
		snap, configErr = m.loadConfigSnapshot(probeCtx)
	}
	var events []GateEvent
	if err := m.gateMu.lockContext(probeCtx); err != nil {
		return
	}
	defer func() { m.unlockWithGateEvents(ctx, false, events...) }()
	defer m.publishGateModeLocked()
	st = m.runtime
	if m.teardownInFlight || publication != m.committedApply.Load() || m.loadOwnershipLocked() != nil {
		return
	}
	st = m.runtime
	if m.needsApplyRetryLocked(publication) && m.pendingPreferences == nil {
		if err := m.reconcileUserspaceLocked(probeCtx, snap, &events); err == nil {
			m.confirmApplyLocked(publication)
		}
		return
	}
	if st == nil || st.Mode != "userspace" {
		return
	}
	if st.ProcessCleanupFailed && !st.ExplicitLogoutPending && len(st.Leases) == 0 && time.Now().After(m.retryProcessAfter) {
		_ = m.clearUserspaceLocked(probeCtx, snap.tsCfg, &events, "process_cleanup_retry")
		return
	}
	if m.cancelLoginID != "" {
		_ = m.retryLoginCancellationLocked(probeCtx, &events)
		return
	}
	if !IsVerifiedProcessAlive(st.Process) {
		if configErr == nil && st.PendingServeReset && time.Now().After(m.retrySharedAfter) &&
			(st.OutboundActive || slices.ContainsFunc(slices.Collect(maps.Values(st.Leases)), func(lease store.GateLease) bool {
				return !lease.CleanupFailed && !lease.PendingOpen && lease.ExpiresAt.After(m.now())
			})) {
			reserved, err := m.revokeReservedTargets(probeCtx, snap, false)
			events = append(events, reserved...)
			if err == nil {
				if err := m.reconcileUserspaceLocked(probeCtx, snap, &events); err == nil {
					m.confirmApplyLocked(publication)
				}
			}
		}
		return
	}
	if configErr == nil && missingGuard && !st.PendingServeReset {
		reserved, err := m.revokeReservedTargets(probeCtx, snap, false)
		events = append(events, reserved...)
		if err == nil {
			if err := m.reconcileUserspaceLocked(probeCtx, snap, &events); err == nil {
				m.confirmApplyLocked(publication)
			}
		}
		return
	}
	if hasPendingServeReset(st) {
		resetCtx, cancel := context.WithTimeout(probeCtx, 500*time.Millisecond)
		gateOnlyWithLeases := !st.OutboundActive && m.activeLoginID == "" && len(st.Leases) > 0
		err := m.clearPendingServeResetLocked(resetCtx, m.runtimeRunner(snap.tsCfg, st), st, &events)
		cancel()
		if err != nil {
			return
		}
		if gateOnlyWithLeases && len(st.Leases) == 0 {
			_ = m.clearUserspaceLocked(probeCtx, snap.tsCfg, &events, "idle_cleanup")
			return
		}
	}
	if configErr == nil {
		reserved, err := m.revokeReservedTargets(probeCtx, snap, false)
		events = append(events, reserved...)
		if err == nil {
			if err := m.pollPendingUserspaceLocked(probeCtx, snap.tsCfg, &events); err == nil {
				m.confirmApplyLocked(publication)
			}
		}
	}
}

func (m *Manager) newUserspaceRuntimeState(cfg store.TailscaleConfig) store.GateRuntimeState {
	st := store.GateRuntimeState{
		SchemaVersion:     store.SchemaVersion,
		Mode:              "userspace",
		SocketPath:        GateSocketPath(m.paths),
		TailscaleBinary:   cfg.Userspace.EffectiveTailscaleBinary(),
		IdentityMode:      cfg.Userspace.EffectiveIdentityMode(),
		OutboundActive:    cfg.Userspace.Outbound.Enabled,
		OutboundListen:    cfg.ReservedOutboundListen(),
		ControlProxyRoute: controlProxyRoute(cfg),
		Leases:            map[string]store.GateLease{},
	}
	carryGateEvidence(&st, m.runtime)
	return st
}

// Persistent state is stored in a single private workspace directory.
// Ephemeral state uses a separate in-memory identity at the same socket.
func carryGateEvidence(next, previous *store.GateRuntimeState) {
	if previous == nil {
		return
	}
	next.PendingEvents = previous.PendingEvents
	if previous.Mode == next.Mode {
		next.Leases = maps.Clone(previous.Leases)
	}
	next.DeferredServeResets = maps.Clone(previous.DeferredServeResets)
	next.DeferredProcessCleanup = maps.Clone(previous.DeferredProcessCleanup)
	next.PendingServeReset, next.FailClosedServeReset = false, false
	next.PendingCleanupLeases = nil
	next.ProcessCleanupScopes = nil
	next.ProcessCleanupFailed, next.ExplicitLogoutPending, next.LogoutIdentityRemovalPending = false, false, false
	owner := previous.IdentityMode
	if owner == "" && previous.PendingServeReset {
		owner = "persistent"
	}
	if next.IdentityMode == owner {
		next.PendingServeReset = previous.PendingServeReset
		next.FailClosedServeReset = previous.FailClosedServeReset
		next.PendingCleanupLeases = previous.PendingCleanupLeases
		next.ProcessCleanupScopes = previous.ProcessCleanupScopes
		next.ProcessCleanupFailed = previous.ProcessCleanupFailed
		next.ExplicitLogoutPending = previous.ExplicitLogoutPending
		next.LogoutIdentityRemovalPending = previous.LogoutIdentityRemovalPending
		return
	}
	if previous.PendingServeReset {
		if next.DeferredServeResets == nil {
			next.DeferredServeResets = make(map[string]store.GateServeReset)
		}
		next.DeferredServeResets[owner] = store.GateServeReset{
			Names: previous.PendingCleanupLeases, FailClosed: previous.FailClosedServeReset,
		}
	}
	if owner != "" && (previous.ProcessCleanupFailed || previous.ExplicitLogoutPending || previous.LogoutIdentityRemovalPending) {
		if next.DeferredProcessCleanup == nil {
			next.DeferredProcessCleanup = make(map[string]store.GateProcessCleanup)
		}
		next.DeferredProcessCleanup[owner] = store.GateProcessCleanup{
			Scopes: previous.ProcessCleanupScopes, ExplicitLogoutPending: previous.ExplicitLogoutPending,
			IdentityRemovalPending: previous.LogoutIdentityRemovalPending,
		}
	}
	if pending, exists := next.DeferredServeResets[next.IdentityMode]; exists {
		next.PendingServeReset = true
		next.FailClosedServeReset = pending.FailClosed
		next.PendingCleanupLeases = pending.Names
		delete(next.DeferredServeResets, next.IdentityMode)
	}
	if pending, exists := next.DeferredProcessCleanup[next.IdentityMode]; exists {
		next.ProcessCleanupFailed = true
		next.ProcessCleanupScopes = pending.Scopes
		next.ExplicitLogoutPending = pending.ExplicitLogoutPending
		next.LogoutIdentityRemovalPending = pending.IdentityRemovalPending
		delete(next.DeferredProcessCleanup, next.IdentityMode)
	}
}

func (m *Manager) controlProxyURLLocked(ctx context.Context, snap configSnapshot) (string, error) {
	if snap.proxyErr != nil {
		return "", snap.proxyErr
	}
	if err := ValidateControlProxyRoute(snap.tsCfg, snap.routes, snap.pools, snap.cfg, snap.routing, snap.subscriptions); err != nil {
		return "", store.ControlError("gate_target_forbidden", err.Error(), nil)
	}
	var routes map[string]store.ActiveRouteState
	var breakers map[string]struct{}
	var breakerErr error
	if m.provider != nil {
		routes = m.provider.PublishedRoutes()
		breakers, breakerErr = m.provider.ActiveBreakers()
	}
	if controlProxyRoute(snap.tsCfg) != "" && (breakerErr != nil || !m.liveControlProxyEligible(snap, routes)) {
		return "", store.ControlError("route_unavailable", "Tailscale control proxy route is unavailable", nil)
	}
	url, status, err := snap.resolveControlProxy(ctx, routes, breakers)
	if err != nil {
		return "", err
	}
	if status == "degraded" {
		return "", store.ControlError("route_unavailable", "Tailscale control proxy route is unavailable", nil)
	}
	return url, nil
}

func (m *Manager) externalProxyConfigured(ctx context.Context, name string) bool {
	lock, err := m.paths.LockConfigContext(ctx, false)
	if err != nil {
		return false
	}
	cfg, _, configErr := store.LoadTailscaleConfig(lock.Root())
	routes, routeErr := route.LoadRoutes(lock)
	lock.Close()
	if configErr != nil || routeErr != nil || controlProxyRoute(cfg) != name {
		return false
	}
	snap := configSnapshot{tsCfg: cfg, routes: routes.Routes}
	_, listen := snap.externalControlProxy()
	return listen != "" && m.liveControlProxyEligible(snap, m.provider.PublishedRoutes())
}

func (m *Manager) verifyManagedControlProxy(name string, active store.ActiveRouteState) bool {
	if m.provider == nil {
		return false
	}
	breakers, err := m.provider.ActiveBreakers()
	if _, tripped := breakers["route:"+name]; err != nil || tripped {
		return false
	}
	provider, ok := m.provider.(interface {
		GateControlProxyEligible(string, store.ActiveRouteState) bool
	})
	return ok && provider.GateControlProxyEligible(name, active)
}

func (m *Manager) liveControlProxyEligible(snap configSnapshot, routes map[string]store.ActiveRouteState) bool {
	name := controlProxyRoute(snap.tsCfg)
	if name == "" {
		return true
	}
	if _, listen := snap.externalControlProxy(); listen != "" {
		// A desired external route still inherits every published managed
		// listener's policy at that loopback port, including aliases by name.
		if active, exists := routes[name]; exists && active.Type != string(route.External) && active.ListenPort != listenerPort(listen) {
			return false
		}
		return m.verifyProxyAliases(listen, routes)
	}
	return m.verifyManagedControlProxy(name, routes[name])
}

func (m *Manager) verifyProxyAliases(listen string, routes map[string]store.ActiveRouteState) bool {
	port := listenerPort(listen)
	for name, active := range routes {
		if port != 0 && active.ListenPort == port && active.Type != string(route.External) &&
			!m.verifyManagedControlProxy(name, active) {
			return false
		}
	}
	return true
}

func validateUserspaceAuthKey(cfg store.TailscaleConfig) error {
	if path := cfg.Userspace.AuthKeyFile; path != "" {
		if _, err := store.ReadTailscaleAuthKeyFile(path); err != nil {
			return store.ControlError("validation_failed", fmt.Sprintf("userspace.auth_key_file: %s", err), nil)
		}
	}
	return nil
}

func (m *Manager) startUserspaceLocked(ctx context.Context, snap configSnapshot, st *store.GateRuntimeState, events *[]GateEvent) error {
	// After a live apply, explicit Gate login may choose a new control
	// transport. gateUpOptions and applyPreferencesLocked still require
	// the committed outbound preferences for a shared process.
	if m.committedApply.Load() == nil {
		if err := m.verifyOutboundConfig(snap.tsCfg); err != nil {
			return err
		}
	}
	if err := m.loadOwnershipLocked(); err != nil {
		return err
	}
	if st.LogoutIdentityRemovalPending {
		if previous := m.runtime; previous != nil && IsVerifiedProcessAlive(previous.Process) {
			if previous.IdentityMode != st.IdentityMode {
				return store.ControlError("gate_conflict", "Apply the desired userspace identity before changing its enrollment", nil)
			}
			st.Process = previous.Process
		}
		m.runtime = st
		if err := m.finishSavedIdentityRemovalLocked(ctx, st, events); err != nil {
			return err
		}
	}
	cfg := snap.tsCfg
	if err := validateUserspaceAuthKey(cfg); err != nil {
		return err
	}
	cpURL, err := m.controlProxyURLLocked(ctx, snap)
	if err != nil {
		return err
	}
	if m.runtime != nil {
		port := controlProxyPort(cpURL)
		for _, lease := range m.runtime.Leases {
			if port != 0 && leaseTargetPort(lease) == port {
				return store.ControlError("gate_target_forbidden", "the Tailscale control proxy endpoint is exposed through Gate", nil)
			}
		}
	}
	st.TailscaleBinary, st.TailscaledBinary, err = binselect.LaunchPair(m.paths, cfg)
	if errors.Is(err, fs.ErrPermission) {
		return userspacePermissionError()
	}
	if err != nil {
		return store.ControlError("tailscale_binary_missing", "official tailscale and tailscaled executables required; run hoopa deps check --scenario gate", nil)
	}
	// Keep this launch on the same pair even if the user changes versions.
	launchConfig := cfg
	launchConfig.Userspace.TailscaledBinary = st.TailscaledBinary

	m.closeGuardLocked()
	m.activeLoginID, m.cancelLoginID = "", ""
	m.pendingPreferences = nil
	st.MappingsPending = len(st.Leases) > 0
	previous := m.runtime
	secrets := m.authKeySecrets(cfg)
	reserved := []uint16{listenerPort(snap.cfg.Core.ControllerListen), listenerPort(snap.cfg.Daemon.Listen)}
	targets := m.targetValidationLocked(snap)
	for _, address := range targets.LiveListeners {
		reserved = append(reserved, listenerPort(address))
	}
	for port := range targets.DesiredRoutePorts {
		reserved = append(reserved, port)
	}
	for _, route := range targets.PublishedRoutes {
		reserved = append(reserved, route.ListenPort)
	}
	for _, lease := range st.Leases {
		reserved = append(reserved, leaseTargetPort(lease))
	}
	if m.opening != nil {
		reserved = append(reserved, leaseTargetPort(*m.opening))
	}
	m.gateMu.Unlock()
	proc, err := StartUserspaceTailscaled(ctx, m.paths, m.state, launchConfig, cpURL, secrets, reserved...)
	m.gateMu.Lock()
	if previous != nil {
		// Expiry may have updated the evidence while the CLI was unlocked.
		carryGateEvidence(st, previous)
		if previous.IdentityMode == st.IdentityMode && st.IdentityMode == "persistent" && len(st.Leases) != 0 {
			st.PendingServeReset = true
		}
		st.MappingsPending = len(st.Leases) > 0
	}
	if err != nil {
		return err
	}
	if _, _, err = m.readOwnership(); err == nil && cpURL != "" && m.provider != nil &&
		!m.liveControlProxyEligible(snap, m.provider.PublishedRoutes()) {
		err = store.ControlError("route_unavailable", "Tailscale control proxy route changed during startup", nil)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
		defer cancel()
		return errors.Join(err, StopVerifiedProcess(cleanup, &proc.identity, st.SocketPath))
	}
	st.Process = &proc.identity
	st.LaunchSignature = launchSignature(cfg, cpURL)
	st.InternalSOCKSListen = proc.socksListen
	_, m.liveControlProxyListen = snap.externalControlProxy()
	m.runtime = st
	m.managedProcess = proc
	err = m.writeRuntimeLocked(*st)
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, m.clearUserspaceLocked(cleanupCtx, cfg, nil, "launch_cleanup"))
	}
	if st.OutboundActive {
		// Start the shared process even if the public guard's port is busy.
		// Gate can use the node and reconciliation retries guard ownership.
		_ = m.startGuardLocked(st, m.runtimeRunner(cfg, st))
	}
	return nil
}

func (m *Manager) startGuardLocked(st *store.GateRuntimeState, runner Runner) error {
	id := st.Process
	g, err := startSOCKSGuard(st.OutboundListen, st.InternalSOCKSListen, func(ctx context.Context) (*RawStatus, error) {
		if !IsVerifiedProcessAlive(id) {
			return nil, nil
		}
		status, err := runner.StatusJSON(ctx)
		m.observeBackend("userspace", runner, id, status, err)
		return status, err
	}, func(ctx context.Context, conn net.Conn) error {
		return platform.VerifyTCPPeer(ctx, conn, toPlatformIdentity(*id))
	}, "", false, m.guardMayForward)
	if err != nil {
		return fmt.Errorf("bind userspace outbound SOCKS5 guard: %w", err)
	}
	g.bindProcess(*id)
	m.guard = g
	m.publishedGuard.Store(g)
	return nil
}

func (m *Manager) gateUpOptions(st *store.GateRuntimeState, cfg store.TailscaleConfig, timeout time.Duration) UpOptions {
	if p := m.committedApply.Load(); st.OutboundActive && p != nil {
		cfg = p.config.tsCfg
	}
	return upOptionsFromConfig(cfg, timeout)
}

func (m *Manager) applyPreferencesLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, opts UpOptions) (*RawStatus, error) {
	if st.ExplicitLogoutPending || st.LogoutIdentityRemovalPending {
		return nil, store.ControlError("gate_cleanup_failed", "Complete the saved identity logout before applying new preferences", nil)
	}
	sig, err := preferenceSignature(opts)
	if err != nil {
		return nil, err
	}
	if proof, required := m.committedUserspaceOutbound(); st.OutboundActive && required &&
		(proof == nil || sig != proof.PreferenceSignature || opts.ExitNode != proof.ExitNode || opts.AcceptRoutes != proof.AcceptRoutes) {
		return nil, outboundCommitRequired()
	}
	if m.guard != nil {
		m.guard.configure(opts.ExitNode, opts.AcceptRoutes, true)
	}
	m.pendingPreferences = nil
	if st.PreferenceSignature != "" {
		// Up can partially change preferences before returning an error. Drop
		// the previous proof before attempting Up, including across restarts.
		st.PreferenceSignature = ""
		if st == m.runtime {
			if err := m.writeRuntimeLocked(*st); err != nil {
				return nil, err
			}
		}
	}
	proc := st.Process
	var childLog *managedLogWriter
	if m.managedProcess != nil && proc != nil && m.managedProcess.identity == *proc {
		childLog = m.managedProcess.log
	}
	m.gateMu.Unlock()
	upErr := runner.up(ctx, opts, func(key string) {
		secrets := m.cacheAuthKeySecrets(key)
		if childLog != nil {
			childLog.AddSecrets(secrets...)
		}
	})
	status, statusErr := runner.StatusJSON(ctx)
	m.gateMu.Lock()
	if m.runtime != st || st.Process != proc {
		return nil, store.ControlError("gate_conflict", "userspace Tailscale changed while applying preferences", nil)
	}
	m.observeBackend("userspace", runner, proc, status, statusErr)
	if statusErr != nil {
		return nil, errors.Join(upErr, statusErr)
	}
	if upErr != nil {
		// The CLI returns when its wait expires, while interactive login
		// continues in tailscaled. Other Up failures must remain observable.
		if !interactiveUpWait(upErr, status, opts.AuthKeyFile) {
			return status, upErr
		}
	}
	if status.BackendState != "Running" {
		m.pendingPreferences = &opts
		return status, nil
	}
	if proc == nil || !IsVerifiedProcessAlive(proc) {
		return nil, store.ControlError("gate_conflict", "userspace Tailscale exited while applying preferences", nil)
	}
	st.PreferenceSignature = sig
	st.AppliedPreferencePID = proc.PID
	st.AppliedExitNode = opts.ExitNode
	st.AppliedAcceptRoutes = opts.AcceptRoutes
	if st == m.runtime {
		if err := m.writeRuntimeLocked(*st); err != nil {
			st.PreferenceSignature = ""
			return nil, err
		}
	}
	if m.guard != nil && !st.PendingServeReset {
		m.guard.configureApplied(*proc, st.AppliedExitNode, st.AppliedAcceptRoutes, sig)
		m.guard.observeApplied(*proc, sig, status)
	}
	return status, nil
}

func interactiveUpWait(err error, status *RawStatus, authKeyFile string) bool {
	if err == nil || authKeyFile != "" || status == nil || status.BackendState != "NeedsLogin" {
		return false
	}
	var failure *providerCommandError
	authURL := strings.TrimSpace(status.AuthURL)
	return authURL != "" && errors.As(err, &failure) && failure.category == "auth_required" &&
		(failure.loginURLHash == "" || failure.loginURLHash == store.SHA256Hex([]byte(authURL)))
}

func (m *Manager) readUserspaceStatusLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, wait bool) (*RawStatus, error) {
	proc := st.Process
	m.gateMu.Unlock()
	status, err := runner.StatusJSON(ctx)
	if err == nil && wait {
		status, err = waitForUserspaceStart(ctx, runner, status)
	}
	m.gateMu.Lock()
	if m.runtime != st || st.Process != proc {
		return nil, store.ControlError("gate_conflict", "userspace Tailscale changed while reading status", nil)
	}
	m.observeBackend("userspace", runner, proc, status, err)
	return status, err
}

func (m *Manager) ensureUserspaceReadyLocked(ctx context.Context, runner Runner, st *store.GateRuntimeState, opts UpOptions) (*RawStatus, error) {
	status, err := m.readUserspaceStatusLocked(ctx, runner, st, true)
	if err != nil {
		return nil, err
	}
	if status.BackendState == "Stopped" || (status.BackendState == "NeedsLogin" && opts.AuthKeyFile != "") ||
		(status.BackendState == "Running" && appliedPreferenceSignature(st) == "") {
		status, err = m.applyPreferencesLocked(ctx, runner, st, opts)
		if err == nil && status.BackendState == "Starting" {
			return m.readUserspaceStatusLocked(ctx, runner, st, true)
		}
	}
	return status, err
}

func waitForUserspaceStart(ctx context.Context, runner Runner, status *RawStatus) (*RawStatus, error) {
	if status.BackendState != "Starting" {
		return status, nil
	}
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for status.BackendState == "Starting" {
		select {
		case <-wait.Done():
			return status, ctx.Err()
		case <-ticker.C:
			next, err := runner.StatusJSON(wait)
			if err != nil {
				return nil, err
			}
			status = next
		}
	}
	return status, nil
}

func (m *Manager) closeGuardLocked() {
	if m.guard != nil {
		m.guard.close()
		m.guard = nil
		m.publishedGuard.Store(nil)
	}
}

func (m *Manager) stopIdleUserspaceLocked(ctx context.Context, cfg store.TailscaleConfig, events *[]GateEvent) error {
	st := m.runtime
	err := m.resetUserspaceLeasesLocked(ctx, m.runtimeRunner(cfg, st), st, events)
	return errors.Join(err, m.clearUserspaceLocked(ctx, cfg, events, "idle_cleanup"))
}

func (m *Manager) clearUserspaceLocked(ctx context.Context, cfg store.TailscaleConfig, events *[]GateEvent, reason string, scopes ...string) error {
	st := m.runtime
	runner := m.runtimeRunner(cfg, st)
	var stopErr error
	if hasPendingServeReset(st) && !st.OutboundActive && len(st.Leases) == 0 {
		m.closeGuardLocked()
		stopErr = StopVerifiedProcess(ctx, st.Process, st.SocketPath)
	} else {
		stopErr = m.stopUserspaceLocked(ctx, runner, st.IdentityMode, st.Process, st.SocketPath)
	}
	if stopErr != nil {
		m.reportProcessCleanupLocked(st, events, scopes, reason, stopErr, runner.Secrets)
		return errors.Join(stopErr, m.persistRuntimeLocked())
	}
	st.Process = nil
	if err := m.removeLoggedOutIdentityLocked(st); err != nil {
		m.reportProcessCleanupLocked(st, events, scopes, "logout", err, runner.Secrets)
		return errors.Join(err, m.persistRuntimeLocked())
	}
	st.MappingsPending = false
	m.activeLoginID, m.cancelLoginID = "", ""
	m.pendingPreferences = nil
	completeProcessCleanup(st, events)
	return m.persistRuntimeLocked()
}

func (m *Manager) redactedRuntime(st store.GateRuntimeState) store.GateRuntimeState {
	secrets := m.CachedAuthKeySecrets()
	st.PendingEvents = slices.Clone(st.PendingEvents)
	for i, event := range st.PendingEvents {
		st.PendingEvents[i] = RedactGateEvent(event, secrets)
	}
	return st
}

func (m *Manager) writeRuntimeLocked(st store.GateRuntimeState) error {
	st = m.redactedRuntime(st)
	if m.ownershipCleanup > 0 && m.ownershipRejected.Load() {
		m.rememberState(st)
		m.fallbackDirty = true
		return nil
	}
	if _, _, err := m.readOwnership(); err != nil {
		m.ownershipRejected.Store(true)
		return err
	}
	if err := store.WriteGateRuntimeState(m.state, st); err != nil {
		return err
	}
	m.stateExpectedOnDisk.Store(true)
	m.rememberState(st)
	return nil
}

func (m *Manager) persistRuntimeLocked() error {
	st := m.runtime
	if st == nil {
		return nil
	}
	if st.Process != nil || len(st.Leases) > 0 || st.PendingServeReset || st.ProcessCleanupFailed ||
		len(st.DeferredServeResets) != 0 || len(st.DeferredProcessCleanup) != 0 ||
		st.ExplicitLogoutPending || st.LogoutIdentityRemovalPending || len(st.PendingEvents) != 0 {
		return m.writeRuntimeLocked(*st)
	}
	if m.ownershipCleanup > 0 && m.ownershipRejected.Load() {
		m.rememberState(*st)
		m.fallbackDirty = true
		return nil
	}
	if _, _, err := m.readOwnership(); err != nil {
		m.ownershipRejected.Store(true)
		return err
	}
	if err := store.RemoveGateRuntimeState(m.state); err != nil {
		return err
	}
	m.stateExpectedOnDisk.Store(false)
	m.runtime = nil
	m.hasKnownState = false
	m.liveControlProxyListen = ""
	return nil
}

func eventHandoffFinished(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func queueTransition(st *store.GateRuntimeState, ev GateEvent) GateEvent {
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if ev.SourceKey == "" {
		ev.SourceKey = GateTransitionKey(ev, ev.OccurredAt, time.Time{})
	}
	if !slices.ContainsFunc(st.PendingEvents, func(pending GateEvent) bool { return pending.SourceKey == ev.SourceKey }) {
		st.PendingEvents = append(slices.Clone(st.PendingEvents), ev)
	}
	return ev
}

func (m *Manager) reportProcessCleanupLocked(st *store.GateRuntimeState, events *[]GateEvent, names []string, reason string, err error, secrets []string) {
	st.ProcessCleanupFailed = true
	m.retryProcessAfter = time.Now().Add(time.Second)
	if len(names) == 0 {
		if len(st.ProcessCleanupScopes) != 0 {
			return
		}
		names = []string{"userspace"}
	}
	if st.ProcessCleanupScopes == nil {
		st.ProcessCleanupScopes = make(map[string]time.Time)
	}
	for _, name := range names {
		if _, exists := st.ProcessCleanupScopes[name]; exists {
			continue
		}
		at := m.now()
		st.ProcessCleanupScopes[name] = at
		event := queueTransition(st, GateEvent{
			EventType: "gate_cleanup_failed", CleanupIdentity: st.IdentityMode, Severity: "critical", Transition: "opened",
			LeaseName: name, Reason: reason, OccurredAt: at,
			Summary: fmt.Sprintf("Failed to clean up managed Tailscale: %s", store.Redact(err.Error(), secrets...)),
			Context: map[string]any{"lease": name, "reason": reason, "mode": st.Mode},
		})
		if events != nil {
			*events = append(*events, event)
		}
	}
}

func completeProcessCleanup(st *store.GateRuntimeState, events *[]GateEvent) {
	if st.ExplicitLogoutPending || st.LogoutIdentityRemovalPending {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(st.ProcessCleanupScopes)) {
		pendingServe := slices.Contains(st.PendingCleanupLeases, name)
		if pendingServe || st.Leases[name].CleanupFailed {
			continue
		}
		event := GateEvent{
			EventType: "gate_cleanup_failed", CleanupIdentity: st.IdentityMode, Severity: "info", Transition: "recovered",
			LeaseName: name, Reason: "process_cleanup_recovered",
			Summary: "Verified managed Tailscale process cleanup",
			Context: map[string]any{"lease": name, "reason": "process_cleanup_recovered", "mode": st.Mode},
		}
		event.SourceKey = GateTransitionKey(event, st.ProcessCleanupScopes[name], time.Time{})
		event = queueTransition(st, event)
		if events != nil {
			*events = append(*events, event)
		}
	}
	st.ProcessCleanupFailed = false
	st.ProcessCleanupScopes = nil
}

func (m *Manager) stopUserspaceLocked(ctx context.Context, runner Runner, identityMode string, proc *store.GateProcessIdentity, sockPath string) error {
	m.closeGuardLocked()
	ownedTeardown := !m.teardownInFlight
	if ownedTeardown {
		m.teardownInFlight = true
		defer func() { m.teardownInFlight = false }()
	}
	m.gateMu.Unlock()
	defer m.gateMu.Lock()
	var cliErr error
	if IsVerifiedProcessAlive(proc) {
		commandCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if identityMode == "ephemeral" {
			cliErr = runner.Logout(commandCtx)
		} else {
			cliErr = runner.Down(commandCtx)
		}
		cancel()
		if cliErr != nil {
			statusCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			status, err := runner.StatusJSON(statusCtx)
			cancel()
			if err == nil && (status.BackendState == "NoState" || status.BackendState == "NeedsLogin" ||
				(identityMode != "ephemeral" && status.BackendState == "Stopped")) {
				cliErr = nil
			}
		}
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 350*time.Millisecond)
	defer cancel()
	return errors.Join(cliErr, StopVerifiedProcess(stopCtx, proc, sockPath))
}

func upOptionsFromConfig(cfg store.TailscaleConfig, timeout time.Duration) UpOptions {
	return UpOptions{
		Hostname:         cfg.Userspace.EffectiveHostname(),
		ControlURL:       cfg.Userspace.ControlURL,
		AuthKeyFile:      cfg.Userspace.AuthKeyFile,
		ExitNode:         cfg.Userspace.Outbound.ExitNode,
		ExitNodeAllowLAN: cfg.Userspace.Outbound.ExitNodeAllowLAN,
		AcceptRoutes:     cfg.Userspace.Outbound.EffectiveAcceptRoutes(),
		Timeout:          timeout,
	}
}

func loginResultFromStatus(st *RawStatus) LoginResult {
	res := LoginResult{
		ProviderState: normalizeBackendState(st.BackendState),
		AuthURL:       nullableString(st.AuthURL),
		TailscaleIPs:  []string{},
	}
	if st.Self != nil {
		res.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
		if len(st.Self.TailscaleIPs) > 0 {
			res.TailscaleIPs = slices.Clone(st.Self.TailscaleIPs)
		}
	}
	if len(res.TailscaleIPs) == 0 && len(st.TailscaleIPs) > 0 {
		res.TailscaleIPs = slices.Clone(st.TailscaleIPs)
	}
	return res
}

func statusLeaseHost(st *RawStatus, proto string) string {
	if st.Self != nil {
		if host := leaseHost(st.Self.DNSName, st.Self.TailscaleIPs, proto); host != "" {
			return host
		}
	}
	return leaseHost("", st.TailscaleIPs, proto)
}

func normalizeBackendState(state string) string {
	switch state {
	case "Running":
		return "running"
	case "NeedsLogin", "NeedsMachineAuth":
		return "needs_login"
	case "Starting":
		return "starting"
	case "Stopped", "NoState":
		return "stopped"
	default:
		return "unavailable"
	}
}

func nullableString(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := s
	return &v
}

func leaseToView(lease store.GateLease, dnsName string, now time.Time, pubRoutes map[string]store.ActiveRouteState) LeaseView {
	rem := int64(lease.ExpiresAt.Sub(now) / time.Second)
	if rem < 0 {
		rem = 0
	}
	routeStatus := ""
	if lease.TargetKind == "route" && pubRoutes != nil {
		if r, ok := pubRoutes[lease.RouteName]; ok {
			routeStatus = r.Status
		} else {
			routeStatus = "unpublished"
		}
	}
	return LeaseView{
		Name:          lease.Name,
		TargetKind:    lease.TargetKind,
		Target:        lease.Target,
		RouteName:     lease.RouteName,
		Proto:         lease.Proto,
		Port:          lease.Port,
		Path:          lease.Path,
		URL:           BuildLeaseURL(dnsName, lease),
		RouteStatus:   routeStatus,
		OpenedAt:      lease.OpenedAt,
		ExpiresAt:     lease.ExpiresAt,
		RemainingSec:  rem,
		CleanupFailed: lease.CleanupFailed,
	}
}
