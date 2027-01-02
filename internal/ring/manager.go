package ring

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

var (
	ErrGeneration  = errors.New("generation_mismatch")
	ErrUnconfirmed = errors.New("revocation_unconfirmed")
	ErrValidation  = errors.New("validation_failed")
	ErrLockdown    = errors.New("lockdown")
	ErrStopped     = errors.New("capability_disabled")
	ErrIdentity    = errors.New("identity_mismatch")
	ErrUnverified  = errors.New("plugin_unverified")
	ErrMissing     = errors.New("plugin_missing")
	ErrInUse       = errors.New("identity_in_use")
)

type PluginTransport interface {
	Up(context.Context, uint64, wire.UpRequest) (wire.UpResponse, error)
	Status(context.Context, uint64, bool) (wire.StatusResponse, error)
	Renew(context.Context, wire.RenewRequest) (wire.RenewResponse, error)
	PolicyRevoke(context.Context, wire.RevokeRequest) (wire.RevokeResponse, error)
	PolicyPrepare(context.Context, wire.PrepareRequest) (wire.PrepareResponse, error)
	PolicyCommit(context.Context, wire.CommitRequest) (wire.CommitResponse, error)
	Shutdown(context.Context, uint64, wire.ShutdownRequest) (wire.ShutdownResponse, error)
	Close()
}

var _ PluginTransport = (*wire.Client)(nil)

// LabClient lets the loopback lab delay completed RPCs while retaining
// the production client's watch handshake and independent data channel.
type LabClient interface {
	PluginTransport
	WatchClient
	tunnelTransport
	inboundListTransport
	ingressTransport
}

// serialControlClient orders control-UDS RPCs on a single *wire.Client so
// concurrent callers (e.g., Relay session sampling, renewals, status reads,
// and policy transitions) never deliver monotonic Ring-Seq or Ring-Resp-Seq
// out of order across separate UDS connections. Data-plane OpenTunnel (UDS d)
// and Close bypass the control semaphore.
type serialControlClient struct {
	*wire.Client
	sem chan struct{}
}

func newSerialControlClient(c *wire.Client) *serialControlClient {
	return &serialControlClient{Client: c, sem: make(chan struct{}, 1)}
}

func (s *serialControlClient) acquire(ctx context.Context) error {
	select {
	case s.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *serialControlClient) release() { <-s.sem }

func (s *serialControlClient) Up(ctx context.Context, g uint64, req wire.UpRequest) (wire.UpResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.UpResponse{}, err
	}
	defer s.release()
	return s.Client.Up(ctx, g, req)
}

func (s *serialControlClient) Login(ctx context.Context, g uint64, req wire.LoginRequest) (wire.LoginResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.LoginResponse{}, err
	}
	defer s.release()
	return s.Client.Login(ctx, g, req)
}

func (s *serialControlClient) Logout(ctx context.Context, g uint64, req wire.LogoutRequest) (wire.LogoutResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.LogoutResponse{}, err
	}
	defer s.release()
	return s.Client.Logout(ctx, g, req)
}

func (s *serialControlClient) Status(ctx context.Context, g uint64, summary bool) (wire.StatusResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.StatusResponse{}, err
	}
	defer s.release()
	return s.Client.Status(ctx, g, summary)
}

func (s *serialControlClient) Renew(ctx context.Context, req wire.RenewRequest) (wire.RenewResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.RenewResponse{}, err
	}
	defer s.release()
	return s.Client.Renew(ctx, req)
}

func (s *serialControlClient) PolicyRevoke(ctx context.Context, req wire.RevokeRequest) (wire.RevokeResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.RevokeResponse{}, err
	}
	defer s.release()
	return s.Client.PolicyRevoke(ctx, req)
}

func (s *serialControlClient) PolicyPrepare(ctx context.Context, req wire.PrepareRequest) (wire.PrepareResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.PrepareResponse{}, err
	}
	defer s.release()
	return s.Client.PolicyPrepare(ctx, req)
}

func (s *serialControlClient) PolicyCommit(ctx context.Context, req wire.CommitRequest) (wire.CommitResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.CommitResponse{}, err
	}
	defer s.release()
	return s.Client.PolicyCommit(ctx, req)
}

func (s *serialControlClient) InboundList(ctx context.Context, g uint64, p wire.Page) (wire.InboundListResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.InboundListResponse{}, err
	}
	defer s.release()
	return s.Client.InboundList(ctx, g, p)
}

func (s *serialControlClient) RelaySessions(ctx context.Context, g uint64, p wire.Page) (wire.RelaySessionsResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.RelaySessionsResponse{}, err
	}
	defer s.release()
	return s.Client.RelaySessions(ctx, g, p)
}

// Watch holds the control semaphore ONLY for the initial authenticated HTTP
// handshake and releases it immediately once *wire.WatchStream is returned.
func (s *serialControlClient) Watch(ctx context.Context, g uint64, cursor *wire.WatchCursor) (*wire.WatchStream, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	return s.Client.Watch(ctx, g, cursor)
}

func (s *serialControlClient) Ping(ctx context.Context, g uint64, req wire.PingRequest) (wire.PingResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.PingResponse{}, err
	}
	defer s.release()
	return s.Client.Ping(ctx, g, req)
}

func (s *serialControlClient) ProbeTCP(ctx context.Context, g uint64, req wire.ProbeTCPRequest) (wire.ProbeTCPResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.ProbeTCPResponse{}, err
	}
	defer s.release()
	return s.Client.ProbeTCP(ctx, g, req)
}

func (s *serialControlClient) Netcheck(ctx context.Context, g uint64, req wire.NetcheckRequest) (wire.NetcheckResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.NetcheckResponse{}, err
	}
	defer s.release()
	return s.Client.Netcheck(ctx, g, req)
}

func (s *serialControlClient) Shutdown(ctx context.Context, g uint64, req wire.ShutdownRequest) (wire.ShutdownResponse, error) {
	if err := s.acquire(ctx); err != nil {
		return wire.ShutdownResponse{}, err
	}
	defer s.release()
	return s.Client.Shutdown(ctx, g, req)
}

// PluginBinary comes from the daemon's trusted release catalog, never from
// ring.yaml or an HTTP request. An absent catalog entry disables launch.
type PluginBinary struct {
	Path, SHA256, Version, Platform string
}

type Options struct {
	Binary                         PluginBinary
	LabControlURL, LabControlCAPEM string
	Interlock                      InterlockChecker
	Clock                          Clock
	SleepMonitor                   platform.SleepMonitor
	PortReservations               func() PortReservationInput
	LeaseHistoryLimit              int // zero uses the per-instance default
	OnGateExpiring                 func(RingInboundLease)
	OnGateExpired                  func(RingInboundLease)
	OnWatchEvent                   func(HistoryItemDTO)
	OnBackgroundProbeTick          func(context.Context)
	BackgroundProbeInterval        time.Duration
	// LabTransport can delay authenticated replies in the isolated loopback lab.
	LabTransport func(LabClient) LabClient
	// LabPlugin injects an in-process fake plugin transport for unit tests.
	// Never populated by production daemon options, config, or HTTP.
	LabPlugin func(ctx context.Context, instanceID string) (PluginTransport, func(), chan struct{}, error)
	// LabSliceEnd shortens only the initial slice for a rotation exercise.
	LabSliceEnd time.Time
	// LabDiagEnd shortens only Diagnostics.Deadline in isolated lab tests.
	LabDiagEnd time.Time
}

type IdentityAndDirectory struct {
	TailnetID, MagicDNSSuffix string
	DirectoryVersion          uint64
	LastChecked               time.Time
	KeyExpiryAt               time.Time
	BackendState              string
	IdentityMatch             bool
}

type RingAuthorizationState struct {
	store.RingAuthorizationState
	InstanceID, RequestID   string
	LoginOperationID        string
	PluginPID               int
	Desired, Effective      wire.Capabilities
	Phase, Mode, PolicyHash string
	CommitPermit            *wire.CommitPermit
	wire.Policy
	Authorization        AuthorizationMetadata
	ClockDiagnostics     ClockDiagnosticsDTO
	IdentityAndDirectory IdentityAndDirectory
	HeartbeatSeq         uint64
	PolicyGeneration     map[string]uint64
	StopReason           string
}

type child struct {
	PluginTransport
	id             string
	pid            int
	done           chan struct{} // closed after Wait and socket cleanup
	kill           func()
	reapErr        error
	authGeneration atomic.Uint64
	inboundRevoked atomic.Uint64
	stopTimedOut   atomic.Bool
	refreshing     atomic.Bool
	live           *Liveness
	node           store.RingNodeConfig
	enrollment     *enrollment
	life           context.Context
	cancel         context.CancelFunc
}

func (c *child) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// serial orders launches, generation allocation and revocation fences. It is
// never held across Prepare or Commit. mu is the admission/registry lock.
type Manager struct {
	serial, mu                  sync.Mutex
	ingress                     ingressState
	paths                       store.Paths
	root                        *store.Root
	disk                        *store.RingStateStore
	checker                     InterlockChecker
	clock                       *managerClock
	bootID                      func() (string, error)
	sleepMonitor                platform.SleepMonitor
	portReservations            func() PortReservationInput
	onGateExpiring              func(RingInboundLease)
	onGateExpired               func(RingInboundLease)
	onBackgroundProbeTick       func(context.Context)
	bgProbeInterval             time.Duration
	bgProbeCancel               context.CancelFunc
	launch                      func(context.Context) (*child, error)
	labURL, labCA               string
	labSliceEnd                 time.Time
	labDiagEnd                  time.Time
	observe                     *ObserveHub
	l6                          *L6Coordinator
	logs                        *RingLogStore
	diagMu                      sync.Mutex
	diagSeq                     uint64
	diagCancels                 map[uint64]context.CancelFunc
	state                       RingAuthorizationState
	child                       *child
	stopChild                   atomic.Pointer[child]
	activeLogin                 atomic.Pointer[activeLoginOp]
	stopAfterFunc               func(time.Duration, func()) *time.Timer // optional test clock
	closed                      bool
	stopping                    int // admitted terminal revocations take priority over grants
	pending                     context.CancelFunc
	streams                     map[*Stream]struct{}
	bounds                      map[string]EffectiveDeadline
	keyExpiryBound              EffectiveDeadline
	pendingKeyExpiryChild       *child
	pendingKeyExpiryGen         uint64
	pendingKeyExpiryAt          time.Time
	active                      *lifecyclePolicy
	configFence                 *configApplyFence
	configEpoch                 uint64
	configReceipt               ConfigCommitReceipt
	committedConfig             *store.RingConfiguration
	idle                        IdleTracker
	windowTimer                 *time.Timer
	schedule                    *ScheduleEvaluator
	gates                       *GateRegistry
	gateProjection              atomic.Pointer[gateProjection]
	leaseHistoryLimit           int
	beforeGateInstall           func(*gateProjection) // test barrier, called outside manager locks
	afterConfigDecision         func()                // test barrier, called outside manager locks
	beforeIngressPermit         func()                // test barrier, called outside manager locks
	beforeIngressCommit         func()                // test barrier, called outside manager locks
	afterIngressObservation     func()                // test barrier, called outside manager locks
	retiredLeases               map[string]bool
	retiredGateNames            map[string]string
	relay                       *RelayCoordinator
	relayCancel                 context.CancelFunc
	relayServiceGen             uint64
	pendingRelayOwner           *relayOwner
	activeRelayOwner            *relayOwner
	lastRelayStatus             RingRelayStatus
	retryBackoffs               []time.Duration
	refreshRetryBackoffs        []time.Duration
	wakeStabilityInterval       time.Duration
	wakeRetryBackoffs           []time.Duration
	wakeRetryCancel             context.CancelFunc
	wakeRetrySeq                uint64
	wakeManualReauthRequired    bool
	identityUncertain           bool
	relayPreSleepPending        bool
	latchedRelayBeforeReconcile bool
	retryTimer                  *time.Timer
	retryCancel                 context.CancelFunc
	retryDone                   chan struct{}
	retryCount                  int
	retrySeq                    uint64
}

// NewManager takes the lifetime Ring lock, never initializes or repairs
// missing records, and never resumes a prior grant. The caller owns root.
func NewManager(paths store.Paths, root *store.Root, opts Options) (*Manager, error) {
	if root == nil || root.Path() != paths.StateDir {
		return nil, store.ErrRingStateUnsafe
	}
	if (opts.LabControlURL != "" || opts.LabControlCAPEM != "") && !validLabControl(opts.LabControlURL, opts.LabControlCAPEM) {
		return nil, wire.ErrInvalidRequest
	}
	disk, err := store.OpenRingState(root)
	if err != nil {
		return nil, err
	}
	s, err := disk.Snapshot()
	if err != nil {
		disk.Close()
		return nil, err
	}
	sleepMon := opts.SleepMonitor
	if sleepMon == nil {
		sleepMon = platform.PreSleepGuard{}
	}
	bgInterval := opts.BackgroundProbeInterval
	if bgInterval <= 0 {
		bgInterval = 30 * time.Second
	}
	m := &Manager{
		paths: paths, root: root, disk: disk, checker: opts.Interlock,
		clock: newManagerClock(opts.Clock), bootID: platform.BootID, sleepMonitor: sleepMon,
		portReservations: opts.PortReservations, onGateExpiring: opts.OnGateExpiring, onGateExpired: opts.OnGateExpired,
		onBackgroundProbeTick: opts.OnBackgroundProbeTick, bgProbeInterval: bgInterval,
		observe:     NewObserveHub(ObserveHubOptions{OnEvent: opts.OnWatchEvent}),
		l6:          NewL6Coordinator(nil),
		logs:        NewRingLogStore(root),
		diagCancels: make(map[uint64]context.CancelFunc),
		streams:     make(map[*Stream]struct{}), retiredLeases: make(map[string]bool),
		leaseHistoryLimit:     opts.LeaseHistoryLimit,
		lastRelayStatus:       RingRelayStatus{Freshness: "unknown", Coverage: "unknown"},
		retryBackoffs:         []time.Duration{time.Second, 2 * time.Second, 4 * time.Second},
		refreshRetryBackoffs:  []time.Duration{500 * time.Millisecond, time.Second},
		wakeStabilityInterval: defaultWakeStabilityInterval,
		wakeRetryBackoffs:     []time.Duration{time.Second, 2 * time.Second, 4 * time.Second},
	}
	if m.checker == nil {
		m.checker = FilesystemInterlock{}
	}
	m.state = RingAuthorizationState{
		RingAuthorizationState: s, Phase: "stopped", Mode: "stopped",
		Authorization:    AuthorizationMetadata{AuthorizationKind: "none"},
		PolicyGeneration: map[string]uint64{},
	}
	m.relayPreSleepPending = s.ManualStop.Active && s.ManualStop.Reason == "pre_sleep"
	m.labURL, m.labCA = opts.LabControlURL, opts.LabControlCAPEM
	if m.labURL != "" {
		m.labSliceEnd = opts.LabSliceEnd
		m.labDiagEnd = opts.LabDiagEnd
	}
	m.launch = func(ctx context.Context) (*child, error) {
		if opts.LabPlugin != nil {
			id := wire.NewID()
			tr, kill, done, err := opts.LabPlugin(ctx, id)
			if err != nil {
				return nil, err
			}
			return &child{PluginTransport: tr, id: id, pid: os.Getpid(), done: done, kill: kill}, nil
		}
		sleepSupported := m.sleepMonitor != nil && m.sleepMonitor.Supported()
		labRelayGuard := m.labURL != "" && sleepSupported
		daemonSleepGuard := runtime.GOOS == "linux" && m.labURL == "" && sleepSupported
		c, err := opts.Binary.launch(ctx, m.labURL != "", labRelayGuard, daemonSleepGuard)
		if err == nil && m.labURL != "" && opts.LabTransport != nil {
			// Hold replies outside the semaphore so Down can still preempt.
			c.PluginTransport = opts.LabTransport(c.PluginTransport.(LabClient))
		}
		return c, err
	}
	m.initIngress()
	if m.state.Binding.TemplateArmed {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		commit, commitErr := store.LoadRingCommit(m.root)
		if lock, lockErr := m.paths.LockConfigReadOnly(ctx); lockErr == nil {
			cfg, _, cfgErr := store.LoadRingConfig(lock.Root())
			lock.Close()
			if commitErr == nil {
				if cfgErr == nil {
					_ = m.reconcileArmedTemplateLocked(cfg, commit)
				} else if commit.Revision != m.state.Binding.ArmedCommitRevision {
					_ = m.disarmTemplateLocked()
				}
			}
		} else if commitErr == nil && commit.Revision != m.state.Binding.ArmedCommitRevision {
			_ = m.disarmTemplateLocked()
		}
		cancel()
	}
	m.startWakeMonitor()
	if m.state.Binding.StableID != "" && opts.Binary.Path != "" {
		go m.baseline(m.state.AuthGeneration)
	}
	return m, nil
}

func (m *Manager) currentBootID() string {
	fn := m.bootID
	if fn == nil {
		fn = platform.BootID
	}
	id, err := fn()
	if err != nil || len(id) > 128 {
		return ""
	}
	return id
}

func (m *Manager) Snapshot() RingAuthorizationState {
	m.mu.Lock()
	state := m.state.clone()
	m.mu.Unlock()
	state.ClockDiagnostics = m.ClockDiagnostics()
	return state
}

// ClockDiagnostics returns the manager's current three-clock telemetry and
// wake/fault recovery diagnostics without mutating authorization state.
func (m *Manager) ClockDiagnostics() ClockDiagnosticsDTO {
	if m == nil || m.clock == nil {
		return ClockDiagnosticsDTO{}
	}
	dto := m.clock.ClockDiagnostics()
	m.mu.Lock()
	relayActive := m.activeRelayOwner != nil || m.pendingRelayOwner != nil || m.state.Effective.Relay
	relayPreSleep := m.relayPreSleepPending || m.latchedRelayBeforeReconcile || (m.state.ManualStop.Active && m.state.ManualStop.Reason == "pre_sleep")
	needsReauth := m.state.Phase == "needs_login" || m.state.Phase == "needs_confirmation" || m.wakeManualReauthRequired
	m.mu.Unlock()
	if dto.RecoveryState == "reconciling" && (relayActive || relayPreSleep) && dto.RecoveryBlocker == "" {
		dto.RecoveryBlocker = "relay_active"
	}
	if dto.RecoveryState == "healthy" && (needsReauth || relayPreSleep) {
		dto.RecoveryState = "manual_reauth_required"
		if relayPreSleep && dto.RecoveryBlocker == "" {
			dto.RecoveryBlocker = "relay_active"
		}
	}
	return dto
}

func (m *Manager) refreshLocked() error {
	s, err := m.disk.Snapshot()
	if err != nil || s.AuthGeneration != m.state.AuthGeneration {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	m.state.RingAuthorizationState = s
	return nil
}

func (m *Manager) allocateLocked() error {
	g, err := m.disk.NextAuthGeneration()
	if err != nil || g <= m.state.AuthGeneration {
		m.state.Lockdown.Active = true
		return ErrLockdown
	}
	m.state.AuthGeneration = g
	return nil
}

func (m *Manager) checkLocked(expected uint64, v wire.Capabilities, explicit bool) error {
	if m.closed || m.stopping > 0 {
		return ErrStopped
	}
	if err := m.refreshLocked(); err != nil {
		return err
	}
	s := m.state
	if s.Lockdown.Active {
		return ErrLockdown
	}
	if expected != s.AuthGeneration {
		return ErrGeneration
	}
	now, err := m.clock.check(false)
	if err != nil {
		return err
	}
	if explicit {
		return nil
	}
	stops := s.PerCapabilityStops
	if s.ManualStop.Active || now.UTC.Before(s.SuppressionEnd) ||
		v.Outbound && stops.Outbound.Active || v.Inbound && stops.Inbound.Active || v.Relay && stops.Relay.Active {
		return ErrStopped
	}
	return nil
}

// Start initializes the node with zero rights. A separate Apply is required
// even when the node already has a confirmed enrollment.
func (m *Manager) Start(ctx context.Context, expected uint64, node store.RingNodeConfig, deadline wire.Deadline) error {
	return m.start(ctx, expected, node, deadline, false)
}

func (m *Manager) start(ctx context.Context, expected uint64, node store.RingNodeConfig, deadline wire.Deadline, explicit bool) error {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err = m.LegacyExposure(ctx); err != nil {
		return err
	}
	if _, err = m.clock.Bind(deadline); err != nil {
		return err
	}
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	if m.configFence != nil {
		m.mu.Unlock()
		return ErrGeneration
	}
	configEpoch := m.configEpoch
	if explicit {
		m.cancelRetryLocked(true)
	}
	if err = m.checkLocked(expected, wire.Capabilities{}, explicit); err != nil {
		m.mu.Unlock()
		return err
	}
	if m.child != nil {
		m.mu.Unlock()
		return ErrInUse
	}
	b := m.state.Binding
	if b.TailnetID != "" {
		if node.TailnetID != "" && node.TailnetID != b.TailnetID || node.MagicDNSSuffix != "" && node.MagicDNSSuffix != b.MagicDNSSuffix {
			m.mu.Unlock()
			return ErrIdentity
		}
		node.TailnetID, node.MagicDNSSuffix = b.TailnetID, b.MagicDNSSuffix
	}
	if err = m.allocateLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	g := m.state.AuthGeneration
	m.state.RequestID, m.state.Phase = wire.NewID(), "starting"
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	m.pending = cancel
	m.mu.Unlock()
	c, err := m.launch(ctx)
	if err == nil {
		c.live, err = m.clock.StartLiveness()
	}
	var up wire.UpResponse
	if err == nil {
		c.node = node
		up, err = c.Up(ctx, g, wire.UpRequest{
			TestControlURL: m.labURL, TestControlCAPEM: m.labCA,
			IdentityRef: node.IdentityMode, IdentityDirRef: m.paths.RingIdentityDir(),
			Hostname: node.Hostname, UDPPort: node.UDPPort, ExpectedTailnet: node.TailnetID,
			ExpectedMagicDNSSuffix: node.MagicDNSSuffix, Deadline: deadline,
		})
	}
	m.mu.Lock()
	m.pending = nil
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && m.configEpoch != configEpoch {
		err = ErrGeneration
	}
	if err == nil && c.exited() {
		err = ErrUnconfirmed
	}
	if err != nil || m.closed || m.stopping > 0 {
		m.state.Phase = "blocked"
		m.mu.Unlock()
		if c != nil {
			if reapErr := c.reap(true); reapErr != nil {
				m.mu.Lock()
				m.closed = true
				m.setChildLocked(c)
				m.state.InstanceID = c.id
				m.mu.Unlock()
				return ErrUnconfirmed
			}
		}
		if err == nil {
			return ErrStopped
		}
		return err
	}
	life, stop := context.WithCancel(context.Background())
	c.life, c.cancel = life, stop
	c.authGeneration.Store(m.state.AuthGeneration)
	m.setChildLocked(c)
	m.state.InstanceID = c.id
	m.state.LoginOperationID = up.OperationID
	m.state.PluginPID = c.pid
	m.state.HeartbeatSeq = 0
	m.state.IdentityAndDirectory = IdentityAndDirectory{TailnetID: node.TailnetID, MagicDNSSuffix: node.MagicDNSSuffix, BackendState: up.BackendState}
	if isNeedsLoginBackendState(up.BackendState) {
		m.state.Phase = "needs_login"
	}
	m.ingress.workers.Add(1)
	m.mu.Unlock()
	go m.watchIngress(life, c)
	go m.supervise(life, c)
	go m.watchPolicy(life, c)
	if wc, ok := c.PluginTransport.(WatchClient); ok {
		go m.runWatch(life, c, wc)
	}
	m.logs.Append("info", "ring plugin started")
	return nil
}

func (m *Manager) runWatch(ctx context.Context, c *child, wc WatchClient) {
	defer m.observe.MarkPluginDisconnected("watch_stopped")
	m.observe.RunWatchLoop(ctx, wc, func() uint64 {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.child != c {
			return 0
		}
		return m.state.AuthGeneration
	})
}

func (m *Manager) ObserveHub() *ObserveHub       { return m.observe }
func (m *Manager) L6Coordinator() *L6Coordinator { return m.l6 }
func (m *Manager) Logs(lines int) ([]string, bool) {
	if m.logs == nil {
		return []string{}, false
	}
	return m.logs.Tail(lines)
}
func (m *Manager) AppendLog(level, msg string) {
	if m.logs != nil {
		m.logs.Append(level, msg)
	}
}

// SetLabDiagEnd overrides Diagnostics.Deadline in isolated loopback lab tests
// only. Production managers without a lab control URL ignore it.
func (m *Manager) SetLabDiagEnd(end time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.labURL != "" {
		m.labDiagEnd = end
	}
}

func (m *Manager) registerDiagCancel(cancel context.CancelFunc) uint64 {
	m.diagMu.Lock()
	defer m.diagMu.Unlock()
	m.diagSeq++
	id := m.diagSeq
	m.diagCancels[id] = cancel
	return id
}

func (m *Manager) unregisterDiagCancel(id uint64) {
	m.diagMu.Lock()
	defer m.diagMu.Unlock()
	delete(m.diagCancels, id)
}

func (m *Manager) cancelDiagnostics(reason string) {
	m.diagMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(m.diagCancels))
	for _, fn := range m.diagCancels {
		cancels = append(cancels, fn)
	}
	clear(m.diagCancels)
	m.diagMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
	if m.l6 != nil {
		m.l6.CancelAll(reason)
	}
}

func (m *Manager) stopBackgroundProbesLocked() {
	if m.bgProbeCancel != nil {
		m.bgProbeCancel()
		m.bgProbeCancel = nil
	}
}

func (m *Manager) syncBackgroundProbesLocked(life context.Context) {
	if m.state.Phase != "ready" || !m.state.Diagnostics.Background || m.onBackgroundProbeTick == nil || life == nil {
		m.stopBackgroundProbesLocked()
		return
	}
	if m.bgProbeCancel != nil {
		return
	}
	bgCtx, cancel := context.WithCancel(life)
	m.bgProbeCancel = cancel
	interval := m.bgProbeInterval
	tickFn := m.onBackgroundProbeTick
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-t.C:
				m.mu.Lock()
				allowed := !m.closed && m.stopping == 0 && m.state.Phase == "ready" && m.state.Diagnostics.Background
				m.mu.Unlock()
				if !allowed {
					continue
				}
				tickFn(bgCtx)
			}
		}
	}()
}

// ActiveConfig returns the active policy's RingConfiguration when running, or
// loads config/ring.yaml read-only otherwise.
func (m *Manager) ActiveConfig(ctx context.Context) store.RingConfiguration {
	m.mu.Lock()
	if m.active != nil {
		cfg := m.active.config
		m.mu.Unlock()
		return cfg
	}
	if m.committedConfig != nil {
		cfg := cloneRingConfig(*m.committedConfig)
		m.mu.Unlock()
		return cfg
	}
	fenced := m.configFence != nil
	m.mu.Unlock()
	cfg := store.DefaultRingConfig()
	if fenced {
		return cfg
	}
	if lock, err := m.paths.LockConfigReadOnly(ctx); err == nil {
		if loaded, err := m.loadGrantConfig(lock.Root()); err == nil {
			cfg = loaded
		}
		lock.Close()
	}
	return cfg
}

// ScheduleWindowState reports whether schedule windows are configured and
// whether now falls inside an active schedule window.
func (m *Manager) ScheduleWindowState(ctx context.Context, now time.Time) (hasWindows, inWindow bool) {
	m.mu.Lock()
	s := m.schedule
	m.mu.Unlock()
	if s == nil {
		cfg := m.ActiveConfig(ctx)
		if eval, err := NewScheduleEvaluator(m.paths.StateDir, cfg); err == nil {
			s = eval
		}
	}
	if s == nil || len(s.week) == 0 {
		return false, true
	}
	return true, s.CurrentWindow(now.UTC()) != nil
}

// RemainingDiagnosticWindow returns the remaining active diagnostic window
// duration, or 0 if active diagnostics are not currently permitted.
func (m *Manager) RemainingDiagnosticWindow(now time.Time) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.stopping > 0 || m.state.Phase != "ready" || !m.state.Effective.Outbound || !m.state.Diagnostics.Explicit || m.state.Diagnostics.Deadline == nil {
		return 0
	}
	sample, err := m.clock.check(false)
	if err != nil {
		return 0
	}
	rem := m.bounds["diagnostics"].remainingAt(sample)
	if outRem := m.bounds["outbound"].remainingAt(sample); outRem < rem {
		rem = outRem
	}
	if m.schedule != nil && len(m.schedule.week) > 0 {
		w := m.schedule.CurrentWindow(now.UTC())
		if w == nil {
			return 0
		}
		if wRem := w.EndsAt.Sub(now.UTC()); wRem < rem {
			rem = wRem
		}
	}
	if rem < 0 {
		return 0
	}
	return rem
}

func (m *Manager) ClockUntrusted() bool {
	_, err := m.clock.check(false)
	return err != nil
}

type pingTransport interface {
	Ping(context.Context, uint64, wire.PingRequest) (wire.PingResponse, error)
}
type probeTCPTransport interface {
	ProbeTCP(context.Context, uint64, wire.ProbeTCPRequest) (wire.ProbeTCPResponse, error)
}
type netcheckTransport interface {
	Netcheck(context.Context, uint64, wire.NetcheckRequest) (wire.NetcheckResponse, error)
}

func (m *Manager) Ping(ctx context.Context, req wire.PingRequest) (wire.PingResponse, error) {
	m.mu.Lock()
	c, g, st := m.child, m.state.AuthGeneration, m.state
	active := !m.closed && m.stopping == 0 && c != nil && !c.exited() && st.Phase == "ready" && st.Effective.Outbound && st.Diagnostics.Explicit
	if req.Trigger == "background" && !st.Diagnostics.Background {
		active = false
	}
	rem := time.Duration(0)
	if active {
		if now, err := m.clock.check(false); err == nil {
			rem = m.bounds["diagnostics"].remainingAt(now)
		}
	}
	m.mu.Unlock()
	if !active {
		return wire.PingResponse{}, ErrStopped
	}
	if rem <= 0 {
		return wire.PingResponse{}, ErrWindowClosed
	}
	rpc, ok := c.PluginTransport.(pingTransport)
	if !ok {
		return wire.PingResponse{}, errors.New("netstack_unavailable")
	}
	callCtx, cancel := context.WithCancel(ctx)
	id := m.registerDiagCancel(cancel)
	defer func() {
		m.unregisterDiagCancel(id)
		cancel()
	}()
	return rpc.Ping(callCtx, g, req)
}

func (m *Manager) ProbeTCP(ctx context.Context, req wire.ProbeTCPRequest) (wire.ProbeTCPResponse, error) {
	m.mu.Lock()
	c, g, st := m.child, m.state.AuthGeneration, m.state
	active := !m.closed && m.stopping == 0 && c != nil && !c.exited() && st.Phase == "ready" && st.Effective.Outbound && st.Diagnostics.Explicit
	if req.Trigger == "background" && !st.Diagnostics.Background {
		active = false
	}
	rem := time.Duration(0)
	if active {
		if now, err := m.clock.check(false); err == nil {
			rem = m.bounds["diagnostics"].remainingAt(now)
		}
	}
	m.mu.Unlock()
	if !active {
		return wire.ProbeTCPResponse{}, ErrStopped
	}
	if rem <= 0 {
		return wire.ProbeTCPResponse{}, ErrWindowClosed
	}
	rpc, ok := c.PluginTransport.(probeTCPTransport)
	if !ok {
		return wire.ProbeTCPResponse{}, errors.New("netstack_unavailable")
	}
	callCtx, cancel := context.WithCancel(ctx)
	id := m.registerDiagCancel(cancel)
	defer func() {
		m.unregisterDiagCancel(id)
		cancel()
	}()
	return rpc.ProbeTCP(callCtx, g, req)
}

func (m *Manager) Netcheck(ctx context.Context, req wire.NetcheckRequest) (wire.NetcheckResponse, error) {
	standalone := req.Source == "standalone"
	m.mu.Lock()
	c, g, st := m.child, m.state.AuthGeneration, m.state
	ready := !m.closed && m.stopping == 0 && c != nil && !c.exited() && st.Phase == "ready"
	active := ready && (!standalone || (st.Effective.Outbound && st.Diagnostics.Explicit && (req.Trigger != "background" || st.Diagnostics.Background)))
	rem := time.Duration(1)
	if standalone && active {
		rem = 0
		if now, err := m.clock.check(false); err == nil {
			rem = m.bounds["diagnostics"].remainingAt(now)
		}
	}
	m.mu.Unlock()
	if !active {
		return wire.NetcheckResponse{}, ErrStopped
	}
	if standalone && rem <= 0 {
		return wire.NetcheckResponse{}, ErrWindowClosed
	}
	rpc, ok := c.PluginTransport.(netcheckTransport)
	if !ok {
		return wire.NetcheckResponse{}, errors.New("netstack_unavailable")
	}
	callCtx, cancel := context.WithCancel(ctx)
	id := m.registerDiagCancel(cancel)
	defer func() {
		m.unregisterDiagCancel(id)
		cancel()
	}()
	return rpc.Netcheck(callCtx, g, req)
}

// The timer remains armed while a renewal RPC is in flight. Only a matching
// authenticated ACK can replace its original absolute cutoff.
func (m *Manager) supervise(ctx context.Context, c *child) {
	tick := time.NewTicker(RenewalCadence)
	defer tick.Stop()
	type reply struct {
		ack wire.RenewResponse
		gen uint64
		err error
	}
	replies := make(chan reply, 1)
	for {
		m.mu.Lock()
		left, err := c.live.Remaining()
		m.mu.Unlock()
		if err != nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			m.lost(c)
			return
		case <-time.After(left):
			continue
		case <-tick.C:
			m.mu.Lock()
			if m.child != c || m.stopping > 0 || m.closed {
				m.mu.Unlock()
				return
			}
			if m.state.Phase == "revoking" || m.identityUncertain {
				m.mu.Unlock()
				continue
			}
			if m.refreshLocked() != nil || m.state.Lockdown.Active {
				m.mu.Unlock()
				m.lost(c)
				return
			}
			g := m.state.AuthGeneration
			req, err := c.live.Next(g)
			m.mu.Unlock()
			if err != nil {
				continue
			}
			go func() {
				call, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				ack, err := c.Renew(call, req)
				select {
				case replies <- reply{ack, g, err}:
				case <-ctx.Done():
				}
			}()
		case r := <-replies:
			m.mu.Lock()
			if m.child == c && r.err == nil && !m.identityUncertain && r.gen == m.state.AuthGeneration && c.live.Accept(r.gen, r.ack) == nil {
				m.state.HeartbeatSeq = r.ack.AcceptedHeartbeatSeq
				if m.state.Phase == "ready" && time.Since(m.state.IdentityAndDirectory.LastChecked) >= 10*time.Second {
					if c.refreshing.CompareAndSwap(false, true) {
						gen := r.gen
						go func() {
							defer c.refreshing.Store(false)
							m.refreshIdentity(ctx, c, gen)
						}()
					}
				}
			}
			m.mu.Unlock()
		}
	}
	guard := c.live.ArmExitWatchdog(c.kill)
	c.Close()
	m.lost(c)
	select {
	case <-c.done:
		guard.Stop()
	default:
	}
}

// Status is a passive read. It must never initialize a node or change its
// generation. Discard observations from an older policy or replaced child.
// Definite identity failures abort immediately with zero retry; transient RPC
// errors seal admission immediately and retry with bounded backoff before
// aborting fail-closed.
func (m *Manager) refreshIdentity(ctx context.Context, c *child, g uint64) {
	m.mu.Lock()
	backoffs := cloneDurations(m.refreshRetryBackoffs)
	m.mu.Unlock()
	if backoffs == nil {
		backoffs = []time.Duration{500 * time.Millisecond, time.Second}
	}
	maxAttempts := 1 + len(backoffs)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := backoffs[attempt-1]
			select {
			case <-ctx.Done():
				return
			case <-c.done:
				return
			case <-time.After(delay):
			}
			m.mu.Lock()
			stale := m.closed || m.child != c || m.state.AuthGeneration != g || m.state.Phase != "ready"
			m.mu.Unlock()
			if stale {
				return
			}
		}
		callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		status, err := c.Status(callCtx, g, true)
		cancel()

		m.serial.Lock()
		m.mu.Lock()
		if m.closed || m.child != c || m.state.AuthGeneration != g || m.state.Phase != "ready" {
			m.mu.Unlock()
			m.serial.Unlock()
			return
		}
		now, clockErr := m.clock.check(false)
		if err == nil {
			var expired wire.Capabilities
			if clockErr == nil {
				expired = m.expiredLocked(now)
			}
			keyValid := status.KeyExpiryAtUnixMS == nil || *status.KeyExpiryAtUnixMS == 0 ||
				(clockErr == nil && *status.KeyExpiryAtUnixMS > uint64(now.UTC.UnixMilli()))
			identityOK := status.IdentityMatch != nil && *status.IdentityMatch &&
				statusMatchesBinding(status, m.state.Binding) &&
				isRunningBackendState(status.BackendState) && !status.LoginRequired &&
				keyValid &&
				status.ObservationGeneration >= m.state.IdentityAndDirectory.DirectoryVersion &&
				(status.KeyExpiryAtUnixMS == nil || *status.KeyExpiryAtUnixMS > uint64(time.Now().UnixMilli()))
			if !identityOK {
				// Definite identity failure: abort immediately with zero retry,
				// even when one or more capabilities also reached their cutoff.
				_ = m.allocateLocked()
				m.mu.Unlock()
				_ = m.abort(c)
				m.serial.Unlock()
				return
			}
			if expired != (wire.Capabilities{}) {
				// Identity is confirmed valid. Defer to the deadline watcher
				// only if status.Effective matches surviving non-expired bits,
				// while still applying any observed monotone KeyExpiryAt
				// tightening so surviving capabilities cannot lose it.
				if statusEffectiveMatchesExpiry(status.Effective, m.state.Effective, expired) {
					var keyExpiry time.Time
					if status.KeyExpiryAtUnixMS != nil && *status.KeyExpiryAtUnixMS > 0 {
						keyExpiry = time.UnixMilli(int64(*status.KeyExpiryAtUnixMS)).UTC()
						m.state.IdentityAndDirectory.KeyExpiryAt = earlierEnd(m.state.IdentityAndDirectory.KeyExpiryAt, keyExpiry)
					}
					if !keyExpiry.IsZero() {
						var sched *ScheduleEvaluator
						if m.active != nil && m.active.input.Schedule != nil {
							sched = m.active.input.Schedule
						} else {
							sched = m.schedule
						}
						tightenedLimits, limErr := m.tightenDiskLimitsForKeyExpiryLocked(keyExpiry, now, sched)
						if limErr != nil {
							_ = m.allocateLocked()
							m.mu.Unlock()
							_ = m.abort(c)
							m.serial.Unlock()
							return
						}
						m.tightenBoundsForKeyExpiryLocked(now, keyExpiry)
						if m.active != nil {
							nextActive := *m.active
							nextActive.input.Limits = tightenedLimits
							nextActive.input.IdentityExpiry = earlierEnd(nextActive.input.IdentityExpiry, keyExpiry)
							m.active = &nextActive
						}
						if policyExceedsKeyExpiry(m.state.Policy, keyExpiry) {
							m.deferKeyExpiryTightenLocked(c, g, keyExpiry)
						}
					}
					m.mu.Unlock()
					m.serial.Unlock()
					return
				}
				_ = m.allocateLocked()
				m.mu.Unlock()
				_ = m.abort(c)
				m.serial.Unlock()
				return
			}
			if validStatus(status, m.state.Effective) {
				m.identityUncertain = false
				m.state.IdentityAndDirectory.IdentityMatch = true
				m.state.IdentityAndDirectory.LastChecked = time.Now().UTC()
				m.state.IdentityAndDirectory.DirectoryVersion = status.ObservationGeneration
				m.state.IdentityAndDirectory.BackendState = status.BackendState
				var keyExpiry time.Time
				if status.KeyExpiryAtUnixMS != nil && *status.KeyExpiryAtUnixMS > 0 {
					keyExpiry = time.UnixMilli(int64(*status.KeyExpiryAtUnixMS)).UTC()
					m.state.IdentityAndDirectory.KeyExpiryAt = keyExpiry
				}
				needsWireTighten := false
				if !keyExpiry.IsZero() {
					var sched *ScheduleEvaluator
					if m.active != nil && m.active.input.Schedule != nil {
						sched = m.active.input.Schedule
					} else {
						sched = m.schedule
					}
					tightenedLimits, limErr := m.tightenDiskLimitsForKeyExpiryLocked(keyExpiry, now, sched)
					if limErr != nil {
						_ = m.allocateLocked()
						m.mu.Unlock()
						_ = m.abort(c)
						m.serial.Unlock()
						return
					}
					m.tightenBoundsForKeyExpiryLocked(now, keyExpiry)
					if policyExceedsKeyExpiry(m.state.Policy, keyExpiry) {
						if m.configFence != nil {
							m.deferKeyExpiryTightenLocked(c, g, keyExpiry)
						} else {
							needsWireTighten = true
						}
					} else if m.active != nil {
						m.tightenActiveKeyExpiryMetadataWithLimitsLocked(keyExpiry, now.UTC, tightenedLimits)
					}
				}
				m.mu.Unlock()
				m.serial.Unlock()
				if needsWireTighten {
					m.tightenForKeyExpiry(ctx, c, g, keyExpiry)
				}
				return
			}
			// Definite identity failure: abort immediately with zero retry.
			_ = m.allocateLocked()
			m.mu.Unlock()
			_ = m.abort(c)
			m.serial.Unlock()
			return
		}

		// Transient RPC error: immediately seal admission while identity is uncertain.
		m.state.IdentityAndDirectory.IdentityMatch = false
		m.identityUncertain = true
		if m.state.Effective.Inbound || m.state.Effective.Relay {
			// Plugin independently accepts inbound/Relay traffic from tsnet without
			// consulting daemon; immediately revoke plugin-side admission before
			// aborting fail-closed rather than leaving listeners unfenced during retry.
			old := m.state.clone()
			if m.allocateLocked() != nil {
				m.mu.Unlock()
				_ = m.abort(c)
				m.serial.Unlock()
				return
			}
			hash, _ := wire.PolicyDigest(wire.Policy{
				Outbound: wire.Outbound{PolicyMode: "allowlist", AllowedPeers: []string{}, Aliases: map[string]string{}},
				Inbound:  wire.Inbound{GlobalSourceFilter: wire.SourceFilter{State: "empty_deny_all"}},
			})
			r := wire.RevokeRequest{AuthGeneration: m.state.AuthGeneration, PolicyHash: hash, Terminate: true, RemovePeers: []string{}, RemoveLeaseIDs: []string{}}
			for _, l := range old.Inbound.ActiveLeases {
				r.RemoveLeaseIDs = append(r.RemoveLeaseIDs, l.LeaseID)
			}
			done := m.fenceLocked(r)
			end := time.Now().Add(HardExitWatchdog)
			m.cancelFrozenInboundWorkLocked(end)
			oldGates := m.gates
			m.gates = nil
			m.publishGateProjectionLocked(nil, 0)
			m.mu.Unlock()
			if oldGates != nil {
				go oldGates.Reset()
			}
			_, proof, revokeErr := m.revoke(c, r, old, done, end)
			if revokeErr == nil && old.Effective.Relay {
				m.mu.Lock()
				oldRelay, oldRelayCancel := m.relay, m.relayCancel
				var relayBinding RelayBinding
				if oldRelay != nil {
					relayBinding = oldRelay.Status().RelayBinding
					oldRelay.Finish(proof, nil)
				}
				m.relay, m.relayCancel = nil, nil
				m.clearRelayOwnersLocked()
				m.lastRelayStatus = RingRelayStatus{
					RelayBinding: relayBinding,
					Effective:    new(false), Bound: new(false), Active: new(false), Authorized: new(false),
					Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
				}
				m.mu.Unlock()
				if oldRelayCancel != nil {
					oldRelayCancel()
				}
			}
			_ = m.abortUntil(c, end)
			m.serial.Unlock()
			return
		}
		if ctx.Err() != nil {
			m.mu.Unlock()
			m.serial.Unlock()
			return
		}
		if attempt+1 < maxAttempts && !c.exited() {
			m.mu.Unlock()
			m.serial.Unlock()
			continue
		}
		// Retries exhausted: fail-closed abort.
		_ = m.allocateLocked()
		m.mu.Unlock()
		_ = m.abort(c)
		m.serial.Unlock()
		return
	}
}

func statusEffectiveMatchesExpiry(got, expected, expired wire.Capabilities) bool {
	okBit := func(g, e, exp bool) bool {
		if !e {
			return !g
		}
		return g || exp
	}
	return okBit(got.Outbound, expected.Outbound, expired.Outbound) &&
		okBit(got.Inbound, expected.Inbound, expired.Inbound) &&
		okBit(got.Relay, expected.Relay, expired.Relay)
}

func clampBoundToKeyExpiry(d EffectiveDeadline, now ClockSample, keyExpiry time.Time) EffectiveDeadline {
	if d.tracker == nil || keyExpiry.IsZero() {
		return d
	}
	keyUTC := time.UnixMilli(keyExpiry.UTC().UnixMilli()).UTC()
	if !keyUTC.Before(d.utc) {
		return d
	}
	left := keyUTC.Sub(now.UTC)
	d.utc = keyUTC
	if monoEnd := now.Monotonic + left; monoEnd < d.mono {
		d.mono = monoEnd
	}
	if bootEnd := now.Boot + left; bootEnd < d.boot {
		d.boot = bootEnd
	}
	return d
}

func (m *Manager) tightenBoundsForKeyExpiryLocked(now ClockSample, keyExpiry time.Time) {
	if keyExpiry.IsZero() {
		return
	}
	for name, d := range m.bounds {
		m.bounds[name] = clampBoundToKeyExpiry(d, now, keyExpiry)
	}
	keyUTC := time.UnixMilli(keyExpiry.UTC().UnixMilli()).UTC()
	left := keyUTC.Sub(now.UTC)
	var tracker *ClockTracker
	if m.child != nil && m.child.live != nil && m.child.live.current.tracker != nil {
		tracker = m.child.live.current.tracker
	} else if m.clock != nil {
		tracker = m.clock.current.Load()
	}
	if tracker == nil {
		return
	}
	next := EffectiveDeadline{
		tracker: tracker,
		utc:     keyUTC,
		mono:    now.Monotonic + left,
		boot:    now.Boot + left,
	}
	if m.keyExpiryBound.tracker != tracker {
		m.keyExpiryBound = next
		return
	}
	if next.utc.Before(m.keyExpiryBound.utc) {
		m.keyExpiryBound.utc = next.utc
	}
	if next.mono < m.keyExpiryBound.mono {
		m.keyExpiryBound.mono = next.mono
	}
	if next.boot < m.keyExpiryBound.boot {
		m.keyExpiryBound.boot = next.boot
	}
}

func (m *Manager) deferKeyExpiryTightenLocked(c *child, gen uint64, keyExpiry time.Time) {
	if c == nil || keyExpiry.IsZero() {
		return
	}
	if m.pendingKeyExpiryChild == c && m.pendingKeyExpiryGen <= gen &&
		!m.pendingKeyExpiryAt.IsZero() && !keyExpiry.Before(m.pendingKeyExpiryAt) {
		return
	}
	m.pendingKeyExpiryChild = c
	m.pendingKeyExpiryGen = gen
	m.pendingKeyExpiryAt = keyExpiry
}

func (m *Manager) clearDeferredKeyExpiryTightenLocked() {
	m.pendingKeyExpiryChild = nil
	m.pendingKeyExpiryGen = 0
	m.pendingKeyExpiryAt = time.Time{}
}

func (m *Manager) takeDeferredKeyExpiryTightenLocked() (*child, uint64, time.Time) {
	c := m.pendingKeyExpiryChild
	gen := m.pendingKeyExpiryGen
	at := m.pendingKeyExpiryAt
	m.clearDeferredKeyExpiryTightenLocked()
	if m.closed || m.configFence != nil || c == nil || m.child != c || m.state.Phase != "ready" ||
		m.state.AuthGeneration < gen || at.IsZero() || !policyExceedsKeyExpiry(m.state.Policy, at) {
		return nil, 0, time.Time{}
	}
	m.ingress.workers.Add(1)
	return c, m.state.AuthGeneration, at
}

func (m *Manager) startDeferredKeyExpiryTighten(c *child, gen uint64, keyExpiry time.Time) {
	go func() {
		defer m.ingress.workers.Done()
		parent := c.life
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		m.tightenForKeyExpiry(ctx, c, gen, keyExpiry)
	}()
}

func statusMatchesBinding(s wire.StatusResponse, b store.RingTailnetBinding) bool {
	if !b.Valid() {
		return true
	}
	return s.SelfStableID == b.StableID &&
		s.NodeKeyHash == b.NodeKeyHash &&
		s.TailnetID == b.TailnetID &&
		s.MagicDNSSuffix == b.MagicDNSSuffix
}

func publishedWireEndFor(live wire.Policy, d *wire.Deadline) time.Time {
	if d == nil {
		d = &live.Deadline
	}
	if d.NotAfterUnixMS == 0 {
		return time.Time{}
	}
	endMS := d.NotAfterUnixMS
	if d.IssuedAtUnixMS > 0 && d.TTLMS > 0 && d.IssuedAtUnixMS+d.TTLMS < endMS {
		endMS = d.IssuedAtUnixMS + d.TTLMS
	}
	return time.UnixMilli(int64(endMS)).UTC()
}

// syncPublishedWireRotation evaluates whether ticket rotation is still needed
// against the already-published wire deadlines in live (never a hypothetical
// new 12h slice) BEFORE lifecyclePolicy.update runs, so metadata refreshes
// after RotateAt cannot clamp HardEnd down to the old WireEnd or cancel the
// final necessary ticket rotation.
func syncPublishedWireRotation(d *EffectiveDecision, prev EffectiveDecision, live wire.Policy) {
	syncCap := func(cur, old *CapabilityAuthorization, dl *wire.Deadline) {
		if cur == nil {
			return
		}
		wireEnd := publishedWireEndFor(live, dl)
		if wireEnd.IsZero() {
			return
		}
		if old != nil && !old.HardEnd.IsZero() && (cur.HardEnd.IsZero() || cur.HardEnd.After(old.HardEnd)) {
			cur.HardEnd = old.HardEnd
		}
		cur.WireEnd = wireEnd
		if cur.HardEnd.IsZero() || msAt(cur.HardEnd) > msAt(wireEnd) {
			cur.TicketRotation = true
			switch {
			case old != nil && !old.RotateAt.IsZero():
				cur.RotateAt = old.RotateAt
			case !prev.RotateAt.IsZero():
				cur.RotateAt = prev.RotateAt
			default:
				cur.RotateAt = wireEnd.Add(-RotateEarly)
			}
			hasWireSlice := false
			for _, item := range cur.LimitedBy {
				if item == "wire_slice" {
					hasWireSlice = true
					break
				}
			}
			if !hasWireSlice {
				cur.LimitedBy = dedupeSortedStrings(append(cur.LimitedBy, "wire_slice"))
			}
		} else {
			cur.TicketRotation = false
			cur.RotateAt = time.Time{}
			kept := cur.LimitedBy[:0]
			for _, item := range cur.LimitedBy {
				if item != "wire_slice" {
					kept = append(kept, item)
				}
			}
			cur.LimitedBy = kept
		}
	}
	syncCap(d.Authorization.Outbound, prev.Authorization.Outbound, live.Outbound.Deadline)
	syncCap(d.Authorization.Inbound, prev.Authorization.Inbound, live.Inbound.Deadline)
	syncCap(d.Authorization.Relay, prev.Authorization.Relay, live.Relay.Deadline)
}

func (m *Manager) tightenActiveKeyExpiryMetadataLocked(keyExpiry, now time.Time) {
	if m.active == nil || keyExpiry.IsZero() {
		return
	}
	sched := m.active.input.Schedule
	if sched == nil {
		sched = m.schedule
	}
	limits, err := m.tightenDiskLimitsForKeyExpiryLocked(keyExpiry, ClockSample{UTC: now}, sched)
	if err != nil {
		return
	}
	m.tightenActiveKeyExpiryMetadataWithLimitsLocked(keyExpiry, now, limits)
}

func (m *Manager) tightenActiveKeyExpiryMetadataWithLimitsLocked(keyExpiry, now time.Time, limits store.RingLimits) {
	if m.active == nil || keyExpiry.IsZero() {
		return
	}
	prev := m.active.decision
	nextActive := *m.active
	nextActive.input.IdentityExpiry = keyExpiry
	nextActive.input.Limits = limits
	in := nextActive.input
	in.Now = now
	in.State = m.state.RingAuthorizationState
	if !m.state.Effective.Outbound {
		in.State.PerCapabilityStops.Outbound = store.RingStop{Active: true}
	}
	if !m.state.Effective.Inbound {
		in.State.PerCapabilityStops.Inbound = store.RingStop{Active: true}
	}
	if !m.state.Effective.Relay {
		in.State.PerCapabilityStops.Relay = store.RingStop{Active: true}
	}
	in.SliceEnd = prev.SliceEnd
	d := ResolveEffectivePolicy(in)
	if d.Effective == m.state.Effective {
		// Preserve the already-published wire deadlines, SliceEnd, and RotateAt
		// because no replacement wire ticket was published.
		d.Deadline = prev.Deadline
		d.CapabilityDeadlines = prev.CapabilityDeadlines
		p := m.state.Policy
		syncPublishedWireRotation(&d, prev, p)
		nextActive.decision = d
		nextActive.update(&p)
		if nextActive.decision.Authorization.TicketRotation {
			if !prev.SliceEnd.IsZero() {
				nextActive.decision.SliceEnd = prev.SliceEnd
			}
			if !prev.RotateAt.IsZero() && (nextActive.decision.RotateAt.IsZero() || nextActive.decision.RotateAt.After(prev.RotateAt)) {
				nextActive.decision.RotateAt = prev.RotateAt
			}
			if !prev.Authorization.RotateAt.IsZero() && (nextActive.decision.Authorization.RotateAt.IsZero() || nextActive.decision.Authorization.RotateAt.After(prev.Authorization.RotateAt)) {
				nextActive.decision.Authorization.RotateAt = prev.Authorization.RotateAt
			}
			if nextActive.decision.Authorization.RotateAt.IsZero() {
				nextActive.decision.Authorization.RotateAt = nextActive.decision.RotateAt
			}
		} else {
			nextActive.decision.SliceEnd = time.Time{}
			nextActive.decision.RotateAt = time.Time{}
			nextActive.decision.Authorization.RotateAt = time.Time{}
		}
		m.active = &nextActive
		m.state.Authorization = nextActive.decision.Authorization.clone()
	}
}

func (m *Manager) tightenForKeyExpiry(ctx context.Context, c *child, gen uint64, keyExpiry time.Time) {
	m.mu.Lock()
	if m.closed || m.child != c || m.state.AuthGeneration != gen || m.state.Phase != "ready" {
		m.mu.Unlock()
		return
	}
	if m.configFence != nil {
		m.deferKeyExpiryTightenLocked(c, gen, keyExpiry)
		m.mu.Unlock()
		return
	}
	now, clockErr := m.clock.check(false)
	if clockErr != nil || !keyExpiry.After(now.UTC) {
		m.mu.Unlock()
		m.serial.Lock()
		m.mu.Lock()
		if m.child == c && m.state.AuthGeneration == gen {
			_ = m.allocateLocked()
			m.mu.Unlock()
			_ = m.abort(c)
		} else {
			m.mu.Unlock()
		}
		m.serial.Unlock()
		return
	}
	old := m.state.clone()
	var active *lifecyclePolicy
	if m.active != nil {
		cp := *m.active
		active = &cp
	}
	limits, limErr := m.disk.Limits()
	m.mu.Unlock()
	if limErr != nil {
		m.serial.Lock()
		m.mu.Lock()
		if m.child == c && m.state.AuthGeneration == gen {
			m.state.Lockdown.Active = true
			_ = m.allocateLocked()
			m.mu.Unlock()
			_ = m.abort(c)
		} else {
			m.mu.Unlock()
		}
		m.serial.Unlock()
		return
	}
	var err error
	if active != nil {
		plan := *active
		plan.input.Now = now.UTC
		plan.input.State = old.RingAuthorizationState
		if !old.Effective.Outbound {
			plan.input.State.PerCapabilityStops.Outbound = store.RingStop{Active: true}
		}
		if !old.Effective.Inbound {
			plan.input.State.PerCapabilityStops.Inbound = store.RingStop{Active: true}
		}
		if !old.Effective.Relay {
			plan.input.State.PerCapabilityStops.Relay = store.RingStop{Active: true}
		}
		plan.input.IdentityExpiry = keyExpiry
		plan.input.Limits = limits
		plan.input.SliceEnd = plan.decision.SliceEnd
		plan.decision = ResolveEffectivePolicy(plan.input)
		if plan.decision.Effective != old.Effective {
			err = ErrIdentity
		} else {
			p := old.Policy
			if !clampPolicyToKeyExpiry(&p, keyExpiry, now.UTC) {
				err = ErrIdentity
			} else {
				plan.update(&p)
				err = m.rollIngressWith(ctx, gen, plan, p, true, true)
			}
		}
	} else {
		p := old.Policy
		if !clampPolicyToKeyExpiry(&p, keyExpiry, now.UTC) {
			err = ErrIdentity
		} else {
			err = m.apply(ctx, wire.NewID(), gen, p, policyChange{reduction: true})
		}
	}
	if err != nil && !errors.Is(err, ErrGeneration) {
		m.serial.Lock()
		m.mu.Lock()
		if m.child == c && m.state.AuthGeneration == gen {
			_ = m.allocateLocked()
			m.mu.Unlock()
			_ = m.abort(c)
		} else {
			m.mu.Unlock()
		}
		m.serial.Unlock()
	}
}

func isRunningBackendState(state string) bool {
	return state == "running" || state == "Running"
}

func isNeedsLoginBackendState(state string) bool {
	return state == "needs_login" || state == "NeedsLogin"
}

func isStartingBackendState(state string) bool {
	return state == "starting" || state == "Starting" || state == "NoState" || state == "auth_login"
}

func validStatus(s wire.StatusResponse, v wire.Capabilities) bool {
	return s.Effective == v && s.IdentityMatch != nil && *s.IdentityMatch && isRunningBackendState(s.BackendState) && !s.LoginRequired &&
		(s.KeyExpiryAtUnixMS == nil || *s.KeyExpiryAtUnixMS > uint64(time.Now().UnixMilli()))
}

func (m *Manager) cancelRetryLocked(resetCount bool) {
	m.retrySeq++
	if m.retryTimer != nil {
		m.retryTimer.Stop()
		m.retryTimer = nil
	}
	if m.retryCancel != nil {
		m.retryCancel()
		m.retryCancel = nil
	}
	if resetCount {
		m.retryCount = 0
		m.wakeRetrySeq++
		if m.wakeRetryCancel != nil {
			m.wakeRetryCancel()
			m.wakeRetryCancel = nil
		}
		m.wakeManualReauthRequired = false
	}
}

func (m *Manager) lost(c *child) {
	shouldRetry, gen := m.handleLostChild(c)
	if shouldRetry {
		m.maybeScheduleRetry(gen)
	}
}

func (m *Manager) relayParticipatingLocked() bool {
	return m.activeRelayOwner != nil ||
		m.pendingRelayOwner != nil ||
		m.relay != nil ||
		m.state.Effective.Relay ||
		m.state.Desired.Relay ||
		(m.active != nil && m.active.decision.Effective.Relay)
}

func (m *Manager) latchRelayBeforeReconcileLocked() {
	if m.relayParticipatingLocked() && !m.relayPreSleepPending {
		m.latchedRelayBeforeReconcile = true
	}
}

func (m *Manager) handleLostChild(c *child) (bool, uint64) {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	if m.child == c && c.stopTimedOut.Load() {
		m.blockUnconfirmedStopLocked()
	}
	if m.child != c || m.closed {
		m.mu.Unlock()
		return false, 0
	}
	m.latchRelayBeforeReconcileLocked()
	wasActive := m.state.Phase == "ready" || m.state.Phase == "starting"
	now, clockErr := m.clock.check(false)
	expired := m.expiredLocked(now)
	if clockErr != nil {
		m.state.StopReason = clockErr.Error()
	} else if expired != (wire.Capabilities{}) {
		m.recordExpiryLocked(expired)
	}
	allocErr := m.allocateLocked()
	m.mu.Unlock()
	abortErr := m.abort(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	if abortErr != nil {
		m.cancelRetryLocked(true)
		return false, 0
	}
	if !m.closed && expired != (wire.Capabilities{}) {
		m.state.Phase = "stopped"
	}
	if clockErr != nil || allocErr != nil || !wasActive || m.closed || m.stopping > 0 ||
		m.state.Lockdown.Active || m.state.ManualStop.Active || m.state.Binding.StableID == "" {
		m.cancelRetryLocked(true)
		return false, 0
	}
	return true, m.state.AuthGeneration
}

func (m *Manager) persistentPolicyWantsPlugin(ctx context.Context) bool {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return false
	}
	defer lock.Close()
	cfg, commit, err := m.loadCommittedGrantConfigWithCommit(lock.Root())
	if err != nil {
		return false
	}
	if _, err := m.LegacyExposure(ctx); err != nil {
		return false
	}
	s, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return false
	}
	now, err := m.clock.check(false)
	if err != nil {
		return false
	}
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.stopping > 0 || m.configFence != nil || m.child != nil || m.refreshLocked() != nil || m.state.Lockdown.Active || m.state.Binding.StableID == "" || m.relayPreSleepPending || m.latchedRelayBeforeReconcile {
		return false
	}
	if m.reconcileArmedTemplateLocked(cfg, commit) != nil || !m.state.Binding.ArmedTemplateAllows(cfg) {
		return false
	}
	plan, err := m.baselinePolicyLocked(cfg, s, now)
	return err == nil && plan.decision.ShouldRunPlugin
}

func (m *Manager) maybeScheduleRetry(expectedGen uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !m.persistentPolicyWantsPlugin(ctx) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.stopping > 0 || m.configFence != nil || m.child != nil || m.state.AuthGeneration != expectedGen ||
		m.state.Lockdown.Active || m.state.ManualStop.Active || m.state.Binding.StableID == "" {
		return
	}
	if m.retryTimer != nil || m.wakeRetryCancel != nil {
		return
	}
	backoffs := m.retryBackoffs
	if len(backoffs) == 0 {
		backoffs = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	}
	if m.retryCount >= len(backoffs) {
		return
	}
	delay := backoffs[m.retryCount]
	m.retryCount++
	m.retrySeq++
	seq := m.retrySeq
	m.retryTimer = time.AfterFunc(delay, func() { m.runRetry(seq) })
}

func (m *Manager) runRetry(seq uint64) {
	m.mu.Lock()
	if m.closed || m.stopping > 0 || m.child != nil || m.retrySeq != seq {
		m.mu.Unlock()
		return
	}
	m.retryTimer = nil
	retryCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	m.retryCancel = cancel
	done := make(chan struct{})
	m.retryDone = done
	g := m.state.AuthGeneration
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		if m.retryDone == done {
			m.retryDone = nil
		}
		if m.retrySeq == seq {
			m.retryCancel = nil
		}
		m.mu.Unlock()
		close(done)
	}()

	lock, err := m.paths.LockConfigReadOnly(retryCtx)
	if err != nil {
		return
	}
	defer lock.Close()
	cfg, commit, err := m.loadCommittedGrantConfigWithCommit(lock.Root())
	if err != nil {
		return
	}
	if _, err := m.LegacyExposure(retryCtx); err != nil {
		return
	}
	s, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return
	}
	now, err := m.clock.check(false)
	if err != nil {
		return
	}
	m.serial.Lock()
	m.mu.Lock()
	if m.closed || m.stopping > 0 || m.configFence != nil || m.child != nil || m.retrySeq != seq || m.state.AuthGeneration != g || m.state.Binding.StableID == "" || m.relayPreSleepPending || m.latchedRelayBeforeReconcile {
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	m.scheduleLocked(s, now.UTC)
	if m.refreshLocked() != nil || m.state.Lockdown.Active {
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	if m.reconcileArmedTemplateLocked(cfg, commit) != nil || !m.state.Binding.ArmedTemplateAllows(cfg) {
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	plan, err := m.baselinePolicyLocked(cfg, s, now)
	m.mu.Unlock()
	m.serial.Unlock()
	if err != nil || !plan.decision.ShouldRunPlugin {
		return
	}
	err = m.up(retryCtx, wire.NewID(), g, cfg, plan.policy(), policyChange{policy: plan})
	if err == nil {
		return
	}
	if errors.Is(err, ErrNeedsLogin) {
		m.mu.Lock()
		c := m.child
		m.mu.Unlock()
		if c != nil {
			m.abandon(c, g+1)
		}
		return
	}
	if retryCtx.Err() != nil || isNonRetryableRestartError(err) {
		return
	}
	m.mu.Lock()
	if m.closed || m.stopping > 0 || m.child != nil || m.retrySeq != seq || m.retryTimer != nil || m.state.Lockdown.Active || m.state.ManualStop.Active {
		m.mu.Unlock()
		return
	}
	nextGen := m.state.AuthGeneration
	m.mu.Unlock()
	m.maybeScheduleRetry(nextGen)
}

func isNonRetryableRestartError(err error) bool {
	var interlock *InterlockError
	return errors.As(err, &interlock) ||
		errors.Is(err, ErrLockdown) ||
		errors.Is(err, ErrClockUntrusted) ||
		errors.Is(err, ErrIdentity) ||
		errors.Is(err, ErrUnverified) ||
		errors.Is(err, ErrMissing) ||
		errors.Is(err, ErrNeedsLogin) ||
		errors.Is(err, ErrRelaySuspendGuardUnavailable) ||
		errors.Is(err, ErrValidation) ||
		errors.Is(err, ErrGeneration) ||
		errors.Is(err, context.Canceled)
}

func (c *child) reap(force bool) error {
	return c.reapUntil(force, time.Now().Add(HardExitWatchdog))
}

func (c *child) reapUntil(force bool, deadline time.Time) error {
	if c.cancel != nil {
		c.cancel()
	}
	c.Close()
	if force {
		c.kill()
	}
	if c.exited() {
		return c.reapErr
	}
	select {
	case <-c.done:
		return c.reapErr
	case <-time.After(time.Until(deadline)):
		if c.exited() {
			return c.reapErr
		}
		c.kill()
		return ErrUnconfirmed
	}
}

func (b PluginBinary) open() (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	if b.Path == "" {
		return nil, st, ErrMissing
	}
	if b.Version != buildinfo.Version || b.Platform != runtime.GOOS+"/"+runtime.GOARCH {
		return nil, st, errors.New("plugin_incompatible")
	}
	if !filepath.IsAbs(b.Path) || filepath.Clean(b.Path) != b.Path || filepath.Base(b.Path) != "hoopa-ring" || !store.IsSHA256(b.SHA256) {
		return nil, st, ErrUnverified
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, ErrUnverified
	}
	for _, name := range strings.Split(strings.TrimPrefix(b.Path, "/"), "/") {
		next, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		unix.Close(fd)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, st, ErrMissing
		}
		if err != nil {
			return nil, st, ErrUnverified
		}
		fd = next
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) ||
			st.Mode&0022 != 0 && !(st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == 0 && st.Mode&unix.S_ISVTX != 0) {
			unix.Close(fd)
			return nil, st, ErrUnverified
		}
	}
	f := os.NewFile(uintptr(fd), b.Path)
	h := sha256.New()
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&0111 == 0 || st.Mode&07000 != 0 {
		f.Close()
		return nil, st, ErrUnverified
	}
	if _, err = io.Copy(h, f); err != nil || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		f.Close()
		return nil, st, ErrUnverified
	}
	return f, st, nil
}

var requiredPluginCapabilities = []string{
	"bounded_heartbeat",
	"clock_policy_v2",
	"disco_ping",
	"https_gate",
	"ipn_watch",
	"netcheck",
	"netstack_only",
	"peer_relay",
	"peer_tcp",
	"services",
	"tcp_gate",
}

func pluginLaunchArgs(goos, socketDir string, lab, labRelayGuard, daemonSleepGuard bool) []string {
	args := []string{"--socket-dir", socketDir}
	if lab {
		args = append(args, "--lab-mode")
		if labRelayGuard {
			args = append(args, "--lab-relay-guard")
		}
	} else if goos == "linux" && daemonSleepGuard {
		args = append(args, "-daemon-sleep-guard")
	}
	return args
}

func (b PluginBinary) launch(ctx context.Context, lab, labRelayGuard, daemonSleepGuard bool) (*child, error) {
	f, st, err := b.open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	boot, err := platform.BootID()
	if err != nil {
		return nil, err
	}
	start, err := platform.ProcessStarttime(os.Getpid())
	if err != nil {
		return nil, err
	}
	token, err := wire.ParentStartToken(boot, start)
	if err != nil {
		return nil, err
	}
	record := wire.NewBootstrap(token)
	defer clear(record.Key[:])
	dir, err := wire.NewSocketDir()
	if err != nil {
		return nil, err
	}
	pipes, err := wire.NewLaunchPipes()
	if err != nil {
		dir.Close()
		return nil, err
	}
	path := b.Path
	if runtime.GOOS == "linux" {
		// The kernel resolves this CLOEXEC descriptor before replacing
		// the child image. Do not pass an executable FD through ExtraFiles.
		path = "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(int(f.Fd()))
	}
	cmd := exec.Command(path, pluginLaunchArgs(runtime.GOOS, dir.Path(), lab, labRelayGuard, daemonSleepGuard)...)
	cmd.Env = []string{}
	cmd.ExtraFiles, err = pipes.ExtraFiles(nil)
	spawned := time.Now()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		pipes.Close()
		dir.Close()
		return nil, err
	}
	pid := cmd.Process.Pid
	birth, err := platform.ProcessStarttime(pid)
	var handle *platform.ProcessHandle
	if err == nil {
		id := platform.NativeProcessIdentity(pid, os.Geteuid(), boot, birth, uint64(st.Dev), st.Ino)
		handle, err = platform.OpenChildProcessHandle(cmd.Process, id)
	}
	if err != nil {
		pipes.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		dir.Close()
		return nil, ErrUnverified
	}
	c := &child{pid: pid, id: base64.RawURLEncoding.EncodeToString(record.InstanceID[:]), done: make(chan struct{}), kill: func() { _ = handle.Signal(unix.SIGKILL) }}
	go func() {
		if handle.Wait(context.Background()) != nil {
			c.kill()
		}
		err := cmd.Wait()
		handle.Close()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			c.reapErr = err
		}
		c.reapErr = errors.Join(c.reapErr, dir.Close())
		close(c.done)
	}()
	defer func() {
		if c.PluginTransport == nil {
			pipes.Close()
			c.kill()
			<-c.done
		}
	}()
	if err = pipes.Deliver(record); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, spawned.Add(5*time.Second))
	defer cancel()
	for dir.VerifySockets() != nil {
		select {
		case <-c.done:
			return nil, ErrUnverified
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	client, err := wire.Hello(ctx, wire.ClientConfig{
		LabMode: lab, Sockets: dir, PluginPID: uint32(pid), SpawnedAt: spawned, HoopaVersion: buildinfo.Version, TailscaleVersion: "v1.106.8",
		RequiredCapabilities: cloneStrings(requiredPluginCapabilities),
		DeathWriter:          pipes.DeathWrite, OnStop: func() { time.AfterFunc(HardExitWatchdog, c.kill) },
		VerifyPeer: func(_ *net.UnixConn, p uint32) error {
			exited, err := handle.Exited()
			if err != nil || exited || int(p) != pid {
				return ErrUnverified
			}
			return nil
		},
	}, record)
	if err != nil {
		return nil, err
	}
	c.PluginTransport = newSerialControlClient(client)
	return c, nil
}

// The plugin independently enforces its cutoffs. This watcher persists
// negative evidence and fences local streams even with no traffic or reads.
func (m *Manager) watchPolicy(ctx context.Context, c *child) {
	var lastAttempt time.Time
	var attemptedGen uint64
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case <-tick.C:
		}
		m.mu.Lock()
		if m.child != c || m.closed || m.stopping > 0 {
			m.mu.Unlock()
			return
		}
		now, err := m.clock.check(false)
		if err != nil {
			m.latchRelayBeforeReconcileLocked()
			m.mu.Unlock()
			m.lost(c)
			return
		}
		if m.state.Phase != "ready" {
			m.mu.Unlock()
			continue
		}
		gen, active := m.state.AuthGeneration, m.active
		expired := m.expiredLocked(now)
		diagExpired := m.state.Diagnostics.Explicit && m.bounds["diagnostics"].remainingAt(now) <= 0
		if diagExpired {
			m.state.Diagnostics.Explicit = false
			m.state.Diagnostics.Background = false
			m.state.Diagnostics.Deadline = nil
			m.stopBackgroundProbesLocked()
		}
		var suppression store.RingSuppression
		var idle, rotate bool
		var idleWin *WindowInstance
		serviceRotate := serviceDue(m.state, active, now.UTC)
		if active != nil {
			d := active.decision
			rotate = !d.RotateAt.IsZero() && !now.UTC.Before(d.RotateAt)
			// When Relay is active and supervised by RelayCoordinator, its 5 s
			// GET /v2/relay/sessions loop feeds m.idle directly. Never reset
			// Relay idle proof from this 100 ms watcher.
			if !d.Effective.Relay {
				suppression, idle = m.idle.Observe(now.UTC, d, ActivitySnapshot{
					Complete: true, OutboundFlows: uint64(len(m.streams)), GateLeases: uint64(len(m.state.Inbound.ActiveLeases)),
				})
			} else if m.relay == nil {
				suppression, idle = m.idle.Observe(now.UTC, d, ActivitySnapshot{
					Complete: false, OutboundFlows: uint64(len(m.streams)), GateLeases: uint64(len(m.state.Inbound.ActiveLeases)),
				})
			}
			if idle && d.CurrentWindow != nil {
				w := *d.CurrentWindow
				idleWin = &w
			}
		}
		// Briefly back off when an earlier cutoff cannot yet be moved,
		// or a configuration writer prevents signing a replacement. Never
		// defer expiry, idle suppression, or the first try on a new term.
		if m.configFence != nil {
			rotate, serviceRotate = false, false
		}
		var activeCopy *lifecyclePolicy
		if rotate || serviceRotate {
			if attemptedGen == gen && now.UTC.Sub(lastAttempt) < time.Second {
				rotate, serviceRotate = false, false
			} else if active != nil {
				attemptedGen, lastAttempt = gen, now.UTC
				cp := *active
				activeCopy = &cp
			}
		}
		m.mu.Unlock()
		if diagExpired {
			m.cancelDiagnostics("window_closed")
			m.logs.Append("info", "ring diagnostic window closed")
		}
		switch {
		case expired != (wire.Capabilities{}):
			_ = m.reduce(ctx, wire.NewID(), expired, &gen)
		case idle:
			_, _ = m.stopAttempt(ctx, wire.NewID(), "idle", func() error {
				if err := m.disk.SetSuppression(suppression.SuppressedWindowID, suppression.SuppressionEnd); err != nil {
					return err
				}
				return m.recordConsumedWindowLocked(idleWin, "idle_suppressed")
			}, "", &gen)
		case rotate && activeCopy != nil:
			m.rotate(ctx, gen, *activeCopy, now.UTC)
		case serviceRotate && activeCopy != nil:
			_ = m.rollIngress(ctx, gen, *activeCopy, m.Snapshot().Policy, false)
		}
	}
}

func (m *Manager) rotate(ctx context.Context, gen uint64, plan lifecyclePolicy, _ time.Time) {
	sample, err := m.clock.check(false)
	if err != nil {
		return
	}
	m.serial.Lock()
	m.mu.Lock()
	if m.state.AuthGeneration != gen || m.state.Phase != "ready" || m.configFence != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	sched := plan.input.Schedule
	if sched == nil {
		sched = m.schedule
	}
	limits, err := m.recoverLimitsLocked(sched, sample)
	if err != nil {
		c := m.child
		m.mu.Unlock()
		if (errors.Is(err, ErrLockdown) || errors.Is(err, ErrClockUntrusted)) && c != nil {
			_ = m.abort(c)
		}
		m.serial.Unlock()
		return
	}
	old := m.state.clone()
	m.mu.Unlock()
	m.serial.Unlock()
	plan.input.Now = sample.UTC
	plan.input.State = old.RingAuthorizationState
	if !old.Effective.Outbound {
		plan.input.State.PerCapabilityStops.Outbound = store.RingStop{Active: true}
	}
	if !old.Effective.Inbound {
		plan.input.State.PerCapabilityStops.Inbound = store.RingStop{Active: true}
	}
	if !old.Effective.Relay {
		plan.input.State.PerCapabilityStops.Relay = store.RingStop{Active: true}
	}
	plan.input.IdentityExpiry = old.IdentityAndDirectory.KeyExpiryAt
	plan.input.Limits = limits
	plan.input.SliceEnd = plan.decision.SliceEnd
	captureTemplateCeilings(plan.decision, &plan.input)
	plan.decision = ResolveEffectivePolicy(plan.input)
	if plan.decision.Effective != old.Effective {
		return
	}
	p := old.Policy
	d := plan.decision
	// Reissue rolling wire deadlines for ALL rolling capabilities (template,
	// >12h manual sessions, and >12h manual capability overrides) without
	// changing IssuedAt, hard_end, capability vector, peers, aliases, or
	// temporary Gate deadlines. Preserve unchanged shorter cutoffs verbatim.
	rollDeadline := func(cur, next *wire.Deadline) *wire.Deadline {
		if next == nil {
			return nil
		}
		if cur != nil && cur.NotAfterUnixMS == next.NotAfterUnixMS && cur.IssuedAtUnixMS <= next.IssuedAtUnixMS {
			return cur
		}
		return next
	}
	changed := false
	if nextOut := rollDeadline(p.Outbound.Deadline, d.CapabilityDeadlines.Outbound); nextOut != p.Outbound.Deadline {
		p.Outbound.Deadline = nextOut
		p.Diagnostics = d.DiagnosticGrant
		changed = true
	} else if p.Diagnostics.Deadline != nil {
		if d.DiagnosticGrant.Deadline == nil || d.DiagnosticGrant.Deadline.NotAfterUnixMS < p.Diagnostics.Deadline.NotAfterUnixMS {
			p.Diagnostics = d.DiagnosticGrant
			changed = true
		}
	}
	if nextIn := rollDeadline(p.Inbound.Deadline, d.CapabilityDeadlines.Inbound); nextIn != p.Inbound.Deadline {
		p.Inbound.Deadline = nextIn
		changed = true
	}
	if nextRel := rollDeadline(p.Relay.Deadline, d.CapabilityDeadlines.Relay); nextRel != p.Relay.Deadline {
		p.Relay.Deadline = nextRel
		changed = true
	}
	if !changed {
		return
	}
	plan.update(&p)
	_ = m.rollIngress(ctx, gen, plan, p, true)
}

// Windows reports the last evaluated schedule without starting work or
// reloading desired configuration as a side effect of a status request.
func (m *Manager) Windows(now time.Time) (*WindowInstance, *WindowInstance) {
	m.mu.Lock()
	s := m.schedule
	m.mu.Unlock()
	if s == nil {
		return nil, nil
	}
	return s.CurrentWindow(now), s.NextWindow(now)
}

func (m *Manager) scheduleLocked(s *ScheduleEvaluator, now time.Time) {
	m.schedule = s
	if m.windowTimer != nil {
		m.windowTimer.Stop()
	}
	if next := s.NextWindow(now); next != nil && !m.closed {
		m.windowTimer = time.AfterFunc(next.StartsAt.Sub(now), func() {
			m.mu.Lock()
			g := m.state.AuthGeneration
			m.mu.Unlock()
			m.baseline(g)
		})
	}
}

// Only a verified persistent binding may start automatically, on restart
// or a scheduled boundary. No request or status path calls this method.
func (m *Manager) baseline(g uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return
	}
	defer lock.Close()
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		return
	}
	commit, commitErr := m.loadRingCommit()
	committed := commitErr == nil && commit.Revision > 0 && commit.Digest == store.RingConfigDigest(cfg)
	s, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return
	}
	now, err := m.clock.check(false)
	if err != nil {
		return
	}
	m.serial.Lock()
	m.mu.Lock()
	if m.closed || m.state.AuthGeneration != g || m.state.Binding.StableID == "" || m.stopping > 0 || m.configFence != nil || m.relayPreSleepPending || m.latchedRelayBeforeReconcile {
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	m.scheduleLocked(s, now.UTC)
	if m.child != nil || m.refreshLocked() != nil {
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	if commitErr == nil {
		if m.reconcileArmedTemplateLocked(cfg, commit) != nil {
			m.mu.Unlock()
			m.serial.Unlock()
			return
		}
	}
	if !committed {
		_, _ = m.recoverLimitsLocked(s, now)
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	if !m.state.Binding.ArmedTemplateAllows(cfg) {
		_, _ = m.recoverLimitsLocked(s, now)
		m.mu.Unlock()
		m.serial.Unlock()
		return
	}
	plan, err := m.baselinePolicyLocked(cfg, s, now)
	m.mu.Unlock()
	m.serial.Unlock()
	if err != nil || !plan.decision.ShouldRunPlugin {
		return
	}
	if err := m.up(ctx, wire.NewID(), g, cfg, plan.policy(), policyChange{policy: plan}); errors.Is(err, ErrNeedsLogin) {
		m.mu.Lock()
		c := m.child
		m.mu.Unlock()
		if c != nil {
			m.abandon(c, g+1)
		}
	}
}

func (m *Manager) relayGuardSupported() bool {
	return m.sleepMonitor != nil && m.sleepMonitor.Supported()
}

func defaultPort(addr string) uint16 {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return 0
	}
	return ap.Port()
}

func (m *Manager) portReservationInput(cfg store.RingConfiguration) PortReservationInput {
	return m.portReservationInputMode(cfg, true)
}

func (m *Manager) portReservationInputMode(cfg store.RingConfiguration, includeRelay bool) PortReservationInput {
	m.mu.Lock()
	defer m.mu.Unlock()
	in := m.gatePortsModeLocked(cfg, includeRelay)
	for _, l := range m.state.Inbound.ActiveLeases {
		in.GateListenPorts = append(in.GateListenPorts, l.ListenPort)
	}
	return in
}

func (m *Manager) gatePortsLocked(cfg store.RingConfiguration) PortReservationInput {
	return m.gatePortsModeLocked(cfg, true)
}

func (m *Manager) gatePortsModeLocked(cfg store.RingConfiguration, includeRelay bool) PortReservationInput {
	var in PortReservationInput
	if m.portReservations != nil {
		in = m.portReservations().clone()
	}
	defaults := store.DefaultConfig()
	if in.ControlAPIPort == 0 {
		in.ControlAPIPort = defaultPort(defaults.Daemon.Listen)
	}
	if in.MihomoControllerPort == 0 {
		in.MihomoControllerPort = defaultPort(defaults.Core.ControllerListen)
	}
	if cfg.Node.UDPPort != 0 {
		in.NodeUDPPort = cfg.Node.UDPPort
	}
	if m.child != nil && m.child.node.UDPPort != 0 {
		in.Reserved = append(in.Reserved, m.child.node.UDPPort)
	}
	if includeRelay {
		m.addGateRelayPortsLocked(&in, cfg)
	}
	in.GateListenPorts = nil
	return in
}

func (m *Manager) addGateRelayPortsLocked(in *PortReservationInput, cfg store.RingConfiguration) {
	if cfg.Relay.Port != 0 {
		in.RelayPort = cfg.Relay.Port
	}
	if m.state.Relay.UDPPort != nil && *m.state.Relay.UDPPort != 0 {
		in.Reserved = append(in.Reserved, *m.state.Relay.UDPPort)
	}
}

func (m *Manager) relayReservedPorts(cfg store.RingConfiguration, leases []wire.Lease) []uint16 {
	return relayDeniedTargets(m.portReservationInputMode(cfg, false), leases)
}

func relayDeniedTargets(in PortReservationInput, leases []wire.Lease) []uint16 {
	for _, l := range leases {
		in.GateListenPorts = append(in.GateListenPorts, l.ListenPort)
		if ap, err := netip.ParseAddrPort(l.Target); err == nil && ap.Port() != 0 {
			in.Reserved = append(in.Reserved, ap.Port())
		}
	}
	return ComputeDeniedTargets(in)
}

func (m *Manager) gateBoundsLocked() GateBounds {
	b := GateBounds{
		InboundDeadline: m.bounds["inbound"].utc,
		IdentityExpiry:  m.state.IdentityAndDirectory.KeyExpiryAt,
	}
	if b.InboundDeadline.IsZero() {
		b.InboundDeadline = m.bounds["session"].utc
	}
	switch {
	case m.active != nil && m.active.input.Session != nil:
		b.SessionDeadline = m.active.input.Session.Deadline
	case m.active != nil && m.active.decision.CurrentWindow != nil:
		b.WindowEnd = m.active.decision.CurrentWindow.EndsAt
		if !m.active.input.TemplateCeilings[1].IsZero() {
			b.WindowEnd = earlierEnd(b.WindowEnd, m.active.input.TemplateCeilings[1])
		}
	case m.active != nil && m.active.input.Inbound != nil && m.active.input.Schedule != nil:
		b.SessionDeadline = m.active.input.Inbound.IssuedAt.Add(m.active.input.Schedule.maxSession)
	default:
		b.SessionDeadline = m.bounds["session"].utc
	}
	return b
}

func (m *Manager) currentInboundConfigLocked(p wire.Policy) store.RingInboundConfig {
	cfg := store.DefaultRingConfig().Inbound
	if m.active != nil {
		cfg = m.active.config.Inbound
	}
	if m.committedConfig != nil && (m.active == nil || m.configReceipt.Digest == store.RingConfigDigest(m.active.config)) {
		return m.committedConfig.Inbound
	}
	switch p.Inbound.GlobalSourceFilter.State {
	case "omitted":
		cfg.RingSources = store.RingSources{}
	case "empty_deny_all":
		cfg.RingSources = store.RingSources{AllowPeers: []string{}}
	case "restricted":
		cfg.RingSources = store.RingSources{
			AllowPeers: cloneStrings(p.Inbound.GlobalSourceFilter.Peers),
			AllowTags:  cloneStrings(p.Inbound.GlobalSourceFilter.Tags),
		}
	}
	return cfg
}

func (m *Manager) handleGateExpiring(l RingInboundLease) {
	if m.observe != nil {
		m.observe.EmitGateExpiring(l, time.Now().UTC())
	}
	if m.logs != nil {
		m.logs.Append("warn", "ring gate expiring: "+l.GateName)
	}
	if m.onGateExpiring != nil {
		m.onGateExpiring(l)
	}
}

func (m *Manager) handleGateExpired(l RingInboundLease) {
	if m.onGateExpired != nil {
		m.onGateExpired(l)
	}
}

func (m *Manager) withdrawExpiredGate(g *GateRegistry, id string, revision uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.catchUpLocked()
	if g.expired[id] != revision || g.opts.Generation == 0 {
		return
	}
	meta := gatePublishMeta{noGenCAS: true, registry: g, baseSeq: g.seq, remove: map[string]uint64{id: revision}}
	if err := g.opts.Publish(withGatePublishMeta(ctx, meta), g.opts.Generation, nil, nil); err == nil {
		g.catchUpLocked()
	}
}

func (m *Manager) relayActivitySnapshot() (EffectiveDecision, ActivitySnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil || m.state.Phase != "ready" {
		return EffectiveDecision{}, ActivitySnapshot{}
	}
	return m.active.decision, ActivitySnapshot{
		Complete:      true,
		OutboundFlows: uint64(len(m.streams)),
		GateLeases:    uint64(len(m.state.Inbound.ActiveLeases)),
	}
}

func (m *Manager) handleWake() {
	// A Relay callback can race the independent monitor or even arrive
	// after replacement. Prompt a check without invalidating a new child.
	m.clock.notify()
}
