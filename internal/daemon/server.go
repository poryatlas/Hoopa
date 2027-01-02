package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type Options struct {
	// Lab overrides require the in-package harness and never come from config or HTTP.
	RingLabControlURL, RingLabControlCAPEM, RingPluginBinary string
	RingSkipCatalogPin                                       bool
	RingSleepMonitor                                         platform.SleepMonitor
	ringLab                                                  bool
	onRingServer                                             func(*Server)
	ringL6DialTimeout                                        time.Duration
	beforeRingL6Dial                                         func(ctx context.Context, host string, port uint16, runID string)
	afterRingL6Connect                                       func(ctx context.Context, runID string)

	Listen                    string
	PeerVerify                core.PeerVerifyFunc
	ValidateExec              core.ValidateExecFunc
	SettlementTimeout         time.Duration
	DelayRequestDeadline      time.Duration
	ConnWrapHook              func(net.Conn) net.Conn
	OutageDirectResolver      outageDirectResolver
	OutageDirectDialContext   func(context.Context, string, string) (net.Conn, error)
	AfterDirectChecks         func(context.Context)
	BeforeOutageCommit        func(context.Context)
	outageRoundDeadline       time.Duration
	beforeOutageListenerCheck func(context.Context)
	afterOutageFinalSubRead   func(context.Context)
	afterOutageInventoryRead  func(context.Context)
	afterRouteInventoryRead   func(context.Context)

	afterWAL             func(context.Context)
	beforeApplyLock      func(context.Context)
	beforeRingCommitLock func()
	beforeLaunch         func(context.Context)
	stateIO              func(name string, op stateFileOperation, perform func() error) error
	getSelector          func(context.Context, *core.Client, string) (core.Group, error)
	putSelector          func(context.Context, *core.Client, string, string) (core.MutationResult, error)
	reload               func(context.Context, *core.Client, []byte) (core.MutationResult, error)
	signalCore           func(int, unix.Signal) error
	waitLogDrain         func(context.Context, *store.Root) (bool, error)
	beforeProbeWait      func()
}

type Server struct {
	ring                 *ring.Manager
	ringRequests         ringRequestCache
	ringJournal          *RingEventJournal
	ringEventWG          sync.WaitGroup
	ringEventMu          sync.Mutex
	ringEventsClosed     bool
	ringCounters         meter.RingCounters
	ringCounterMu        sync.Mutex
	ringCounterInst      string
	ringCounterSeq       uint64
	ringCounterState     map[meter.RingCounterKey]meter.RingCounts
	ringCounterTotals    map[meter.RingCounterKey]meter.RingCounts
	ringMeterExclMu      sync.Mutex
	ringMeterExcl        ringMeterExclusion
	ringDiagMu           sync.Mutex
	ringProbeBudget      *RingProbeBudget
	ringIncidents        *doctor.IncidentTracker
	ringNetchecks        []wire.NetcheckResponse
	ringDERPHistory      map[uint64]map[uint16][]ringDERPSample
	ringLastPolicyDenial *doctor.PolicyDenialEvidence
	ringLastACLReject    *doctor.ACLRejectEvidence
	ringPeerIPs          map[string]ringPeerIPRef
	startupReport        *startupReport
	adoptingCore         bool
	paths                store.Paths
	opts                 Options
	daemonLock           *store.DaemonLock
	state                *store.Root
	discovery            store.DaemonDiscovery
	shutdown             shutdownCoord

	// Lock order: daemon flock, runtimeMu, config flock, probeBudgetMu.
	runtimeMu               sync.Mutex
	current                 store.RuntimeState
	lastReconciledRingSHA   string
	pendingRingApplyRelease func()
	coreBinary              string
	pendingStateDirSync     bool
	unconfirmedW1TxID       string
	txDispatches            map[string]dispatchCounts

	coreMutationEpoch     atomic.Uint64
	selectionEpoch        atomic.Uint64
	unreconciledCoreDrift atomic.Bool
	// Read-only route views sample this without taking runtimeMu.
	w2DirSyncPendingTxID   atomic.Pointer[string]
	receiptSyncPendingTxID atomic.Pointer[string]

	probeRPCContext     context.Context
	probeBudgetMu       sync.Mutex
	probeBudgetCond     *sync.Cond
	budgetEpoch         uint64
	budgetGen           uint64
	budgetSnapshotID    string
	budgetDirty         bool
	budgetDirtySeq      uint64
	budgetSealing       bool
	budgetSealed        bool
	budgetRoutes        map[string]store.ActiveRouteState
	budgetCoreHealth    string
	currentBudgetCoreID route.CoreIdentity
	probeWindow         *probeWindow
	probeWindowDirty    bool
	probeWindowRevision uint64
	backgroundWaves     map[*BackgroundWaveReservation]struct{}
	interactiveWaiters  int
	delaySampleSeq      uint64
	lastDelays          map[string]delaySample

	// v0.2 daemon-exclusive telemetry store & background lifecycle (strictly
	// outside runtimeMu, .config.lock, and probeBudgetMu).
	telemetry            *meter.Store
	journalImporter      *meter.JournalImporter
	legacyBootstrapDone  bool // guarded by telemetryBarrier
	telemetryCtx         context.Context
	telemetryCancel      context.CancelFunc
	telemetryWG          sync.WaitGroup
	publishTrigger       chan struct{}
	telemetryBarrier     chan struct{}
	publishedRuntime     atomic.Pointer[store.RuntimeState]
	meteringReconciler   *meter.Reconciler
	collectorInterrupted atomic.Bool
	collectorWake        chan struct{}
	notifyDispatcher     *notify.Dispatcher
	notifyEnqueue        chan struct{}
	notifyEnqueueMu      sync.Mutex
	notifyEnqueuedEvents []string
	outageScheduler

	guardrailMu        sync.Mutex
	lastGuardrailEval  time.Time
	reportedLargeConns map[string]time.Time
}

type shutdownCoord struct {
	mu                  sync.Mutex
	draining            bool
	mutatingWG          sync.WaitGroup
	v2WG                sync.WaitGroup
	delayRequests       int
	preflightCtx        context.Context
	preflightCancel     context.CancelFunc
	streamCtx           context.Context
	streamCancel        context.CancelFunc
	probeDispatchCtx    context.Context
	probeDispatchCancel context.CancelFunc
	requested           chan struct{}
	stopDone            chan struct{}
	stopReply           chan struct{}
	stopErr             error
	stopWithCore        bool
}

func (c *shutdownCoord) admitMutation() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.draining {
		return false
	}
	c.mutatingWG.Add(1)
	return true
}

func (c *shutdownCoord) admitV2() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.draining {
		return false
	}
	c.v2WG.Add(1)
	return true
}

func (c *shutdownCoord) drain() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drainLocked()
}

func (c *shutdownCoord) requestStop(withCore bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	first := !c.draining
	if first {
		c.stopWithCore = withCore
		if c.stopDone != nil {
			c.stopReply = make(chan struct{})
		}
	}
	c.drainLocked()
	return first
}

func (c *shutdownCoord) drainLocked() {
	if !c.draining {
		c.probeDispatchCancel()
		c.draining = true
		c.preflightCancel()
		c.streamCancel()
		close(c.requested)
	}
}

func (c *shutdownCoord) preflight(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.preflightCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func daemonStopping() *store.ErrorInfo {
	return store.ControlError("daemon_stopping", "The daemon is stopping", nil)
}

// Run takes ownership of the state directory until shutdown completes.
// Normal shutdown preserves Mihomo by default and tears down managed Gates.
func Run(ctx context.Context, paths store.Paths, opts Options) (err error) {
	if opts.Listen != "" {
		if _, err := store.ParseLoopbackAddrPort(opts.Listen); err != nil {
			return err
		}
	}
	if opts.SettlementTimeout <= 0 || opts.SettlementTimeout > 60*time.Second {
		opts.SettlementTimeout = 60 * time.Second
	}
	lock, err := paths.LockDaemon()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	s := &Server{paths: paths, opts: opts, daemonLock: lock, state: lock.Root()}
	s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
	s.shutdown.requested = make(chan struct{})
	s.shutdown.stopDone = make(chan struct{})
	s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(context.Background())
	defer s.shutdown.preflightCancel()
	s.shutdown.streamCtx, s.shutdown.streamCancel = context.WithCancel(context.Background())
	defer s.shutdown.streamCancel()
	s.shutdown.probeDispatchCtx, s.shutdown.probeDispatchCancel = context.WithCancel(context.Background())
	defer s.shutdown.probeDispatchCancel()
	probeRPCContext, stopProbeRPCs := context.WithCancel(context.Background())
	s.probeRPCContext = probeRPCContext
	defer stopProbeRPCs()

	listen, err := s.bindConfig(ctx)
	if err != nil {
		return err
	}
	if _, err := store.ParseLoopbackAddrPort(listen); err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("bind daemon: %w", err)
	}
	defer listener.Close()
	runtime, err := paths.OpenRuntime(true)
	if err != nil {
		return err
	}
	defer runtime.Close()
	s.discovery, err = makeDiscovery(paths, listen)
	if err != nil {
		return err
	}
	telemetryReady := make(chan struct{})
	if err := s.startTelemetryAfter(ctx, telemetryReady); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.stopTelemetry()) }()
	// Restoring a core can publish the bridge before the first HTTP call.
	// Install its manager first. Missing/corrupt safety records fence only Ring.
	options, err := s.ringOptions()
	if err != nil {
		return err
	}
	var ringSettled func()
	var cancelRingStartup context.CancelFunc
	if pending, err := s.promoteStartupRingCommit(); err != nil {
		return err
	} else if pending {
		startupCtx, cancel := context.WithCancel(ctx)
		cancelRingStartup = cancel
		defer cancel()
		ready := make(chan struct{})
		options.Interlock = startupRingInterlock{ready: ready, startup: startupCtx}
		ringSettled = func() { close(ready) }
	}
	s.ringJournal = NewRingEventJournal(s)
	s.ensureRingDiagnostics()
	var managerErr error
	mgr, managerErr := ring.NewManager(paths, s.state, options)
	s.ringCounterMu.Lock()
	s.ring = mgr
	s.ringCounterMu.Unlock()
	if errors.Is(managerErr, wire.ErrInvalidRequest) {
		return managerErr
	}
	ringClosed := false
	if s.ring != nil {
		s.ring.ObserveHub().SetStatusProvider(func(now time.Time) ring.PublicStatus {
			return s.ringPublicStatus(context.Background(), now)
		})
		defer func() {
			if !ringClosed {
				_ = s.ring.Shutdown(context.Background())
			}
			s.finishRingEvents()
		}()
		s.initReconciledRingDigest()
	}
	if err := s.reconcileStartup(ctx, ringSettled); err != nil {
		if cancelRingStartup != nil {
			cancelRingStartup()
		}
		return err
	}
	s.drainPendingSettlementHandoffs(ctx)
	if s.ring != nil {
		_, _ = s.ring.LegacyExposure(ctx)
		_ = s.ringJournal.Replay(ctx)
	}
	if opts.ringLab && opts.onRingServer != nil {
		opts.onRingServer(s)
	}
	s.restoreCoreOnStartup(ctx)
	s.refreshServiceCoreReady(ctx)
	close(telemetryReady)
	if err := runtime.WriteJSONAtomic(store.DaemonDiscoveryFile, s.discovery); err != nil {
		return errors.Join(err, s.removeDiscovery(runtime))
	}
	defer func() { err = errors.Join(err, s.removeDiscovery(runtime)) }()

	httpServer := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	served := make(chan error, 1)
	go func() { served <- httpServer.Serve(listener) }()

	select {
	case <-s.shutdown.requested:
	case <-ctx.Done():
	case serveErr := <-served:
		if !errors.Is(serveErr, http.ErrServerClosed) {
			err = serveErr
		}
	}
	s.shutdown.drain()
	var ringErr error
	if s.ring != nil {
		ringErr = s.ring.Shutdown(context.Background())
		ringClosed = true
	}
	s.finishRingEvents()
	s.shutdown.mutatingWG.Wait()
	s.shutdown.v2WG.Wait()

	var coreErr error
	if s.shutdown.stopWithCore {
		coreCtx, coreCancel := context.WithTimeout(context.Background(), s.opts.SettlementTimeout)
		s.runtimeMu.Lock()
		if coreErr = s.reconcileOrBlockPendingTx(coreCtx, true); coreErr == nil {
			_, coreErr = s.stopManagedCore(coreCtx)
		}
		s.runtimeMu.Unlock()
		coreCancel()
	}
	if ringErr != nil {
		s.shutdown.stopErr = store.ControlError("revocation_unconfirmed", "Could not verify Ring shutdown", nil)
	} else {
		s.shutdown.stopErr = coreErr
	}
	close(s.shutdown.stopDone)
	if s.shutdown.stopReply != nil {
		<-s.shutdown.stopReply
	}

	deadline, cancel := context.WithTimeout(context.Background(), s.opts.SettlementTimeout+5*time.Second)
	shutdownErr := httpServer.Shutdown(deadline)
	cancel()
	if shutdownErr != nil {
		_ = httpServer.Close()
	}
	telemetryErr := s.stopTelemetry()
	return errors.Join(err, shutdownErr, ringErr, coreErr, telemetryErr, s.SealProbeBudget())
}

func makeDiscovery(paths store.Paths, listen string) (store.DaemonDiscovery, error) {
	bootID, err := platform.BootID()
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	pid := os.Getpid()
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	dev, ino, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	token, err := store.NewCoreSecret()
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	id := platform.NativeProcessIdentity(pid, os.Geteuid(), bootID, start, dev, ino)
	d := store.DaemonDiscovery{
		SchemaVersion: store.SchemaVersion, APIVersion: "v1", StateDir: paths.StateDir, ConfigDir: paths.ConfigDir,
		Platform: id.Platform, BootSession: id.BootSession, StartTime: id.StartTime,
		BootID: id.BootID, UID: id.UID, PID: id.PID, Starttime: id.Starttime, ExeDev: id.ExeDev, ExeIno: id.ExeIno,
		Listen: listen, Token: token, StartedAt: time.Now().UTC(),
	}
	return d, nil
}

func (s *Server) removeDiscovery(runtime *store.Root) error {
	disk, err := store.ReadDaemonDiscovery(runtime)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if disk.PID != s.discovery.PID || disk.Starttime != s.discovery.Starttime ||
		disk.StartTime != s.discovery.StartTime || disk.Platform != s.discovery.Platform ||
		disk.BootSession != s.discovery.BootSession || disk.BootID != s.discovery.BootID || disk.Token != s.discovery.Token {
		return nil
	}
	return runtime.RemoveFile(store.DaemonDiscoveryFile)
}

func (s *Server) handler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /v1/status", s.handleStatus)
	api.HandleFunc("GET /v1/version", func(w http.ResponseWriter, r *http.Request) { writeSuccess(w, buildinfo.Current()) })
	api.HandleFunc("GET /v1/deps/check", s.handleDepsCheck)
	api.HandleFunc("/v1/usage", v2GetHandler(s.handleUsage))
	api.HandleFunc("/v1/quota", v2GetHandler(s.handleQuota))
	api.HandleFunc("/v1/health", v2GetHandler(s.handleHealth))
	api.HandleFunc("/v1/health/check", s.handleHealthCheck)
	api.HandleFunc("/v1/events", v2GetHandler(s.handleEvents))
	api.HandleFunc("/v1/events/{event_id}", v2GetHandler(s.handleEvent))
	api.HandleFunc("/v1/notify/channels", v2GetHandler(s.handleNotifyChannels))
	api.HandleFunc("/v1/notify/test", s.handleNotifyTest)
	api.HandleFunc("/v1/notify/replay", s.handleNotifyReplay)
	api.HandleFunc("POST /v1/daemon/stop", s.handleStopDaemon)
	api.HandleFunc("POST /v1/apply", s.handleApply)
	api.HandleFunc("GET /v1/apply/last", s.handleApplyLast)
	api.HandleFunc("POST /v1/rollback", s.handleRollback)
	api.HandleFunc("GET /v1/history", s.handleHistory)
	api.HandleFunc("POST /v1/history/restore", s.handleRestoreHistory)
	api.HandleFunc("GET /v1/routes", s.handleRoutes)
	api.HandleFunc("GET /v1/groups", s.handleGroups)
	api.HandleFunc("GET /v1/groups/{route}/nodes", s.handleNodes)
	api.HandleFunc("PUT /v1/groups/{route}/select", s.handleSelect)
	api.HandleFunc("POST /v1/groups/{route}/delay", s.handleDelay)
	api.HandleFunc("GET /v1/connections", s.handleConnections)
	api.HandleFunc("DELETE /v1/connections/{id}", s.handleCloseConnection)
	api.HandleFunc("DELETE /v1/connections", s.handleCloseConnections)
	api.HandleFunc("GET /v1/core/status", s.handleCoreStatus)
	api.HandleFunc("POST /v1/core/start", s.handleCoreStart)
	api.HandleFunc("POST /v1/core/stop", s.handleCoreStop)
	api.HandleFunc("POST /v1/core/restart", s.handleCoreRestart)
	api.HandleFunc("GET /v1/core/logs", s.handleCoreLogs)
	api.HandleFunc("GET /v1/breakers", s.handleBreakers)
	api.HandleFunc("POST /v1/breakers/{target}/reset", s.handleBreakerReset)
	protected := s.authorize(api)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/ring/") || r.URL.Path == "/v2/ring" {
			s.handleRing(w, r)
			return
		}
		if isRetiredGateOrTailscalePath(r.URL.Path) {
			s.handleRetiredGateOrTailscale(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			protected.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func v2GetHandler(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			reply := prepareResponse(nil, store.ControlError("method_not_allowed", "This endpoint requires GET", nil))
			reply.status = http.StatusMethodNotAllowed
			reply.write(w)
			return
		}
		handler(w, r)
	}
}

func (s *Server) handleStopDaemon(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WithCore bool `json:"with_core"`
	}
	if err := readRequest(r, &req); err != nil {
		writeError(w, err)
		return
	}
	first := s.shutdown.requestStop(req.WithCore)
	if s.shutdown.stopDone != nil {
		if first {
			defer close(s.shutdown.stopReply)
			defer func() { _ = http.NewResponseController(w).Flush() }()
		}
		<-s.shutdown.stopDone
	}
	prepareResponse(map[string]any{
		"stopping": true, "core_preserved": !s.shutdown.stopWithCore, "pid": s.discovery.PID, "starttime": s.discovery.StartToken(),
	}, s.shutdown.stopErr).write(w)
}

func (s *Server) mutation(w http.ResponseWriter, r *http.Request, op func(context.Context) (any, error)) {
	s.mutationResponse(r.Context(), op).write(w)
}

func (s *Server) mutationResponse(ctx context.Context, op func(context.Context) (any, error)) jsonResponse {
	return s.runtimeResponse(ctx, func(ctx context.Context) (any, error) {
		if err := s.reconcileOrBlockPendingTx(ctx, false); err != nil {
			return nil, err
		}
		return op(ctx)
	}, nil)
}

// Closing connections needs runtime serialization but changes the outage
// epoch only when a pending settlement needs the ordinary mutation path.
func (s *Server) connectionMutationResponse(ctx context.Context, op func(context.Context) (any, error)) jsonResponse {
	if !s.shutdown.admitMutation() {
		return prepareResponse(nil, daemonStopping())
	}
	defer s.shutdown.mutatingWG.Done()
	ctx, cancel := s.shutdown.preflight(ctx)
	defer cancel()
	s.runtimeMu.Lock()
	if s.shutdown.preflightCtx.Err() != nil {
		s.runtimeMu.Unlock()
		return prepareResponse(nil, daemonStopping())
	}
	if err := ctx.Err(); err != nil {
		s.runtimeMu.Unlock()
		return prepareResponse(nil, err)
	}
	if !s.applyLastSyncPending() {
		tx, err := store.ReadApplyTransaction(s.state)
		if err != nil {
			s.runtimeMu.Unlock()
			return prepareResponse(nil, txDiskError(err, "tx_finalization_failed"))
		}
		if tx == nil {
			data, err := op(ctx)
			s.runtimeMu.Unlock()
			return prepareResponse(data, err)
		}
	}
	s.runtimeMu.Unlock()
	return s.mutationResponse(ctx, op)
}

func (s *Server) runtimeResponse(ctx context.Context, op func(context.Context) (any, error), duringDrain func() (any, error)) jsonResponse {
	admitted := s.shutdown.admitMutation()
	var authSeq uint64
	var coreKey string
	var finishEpoch func()
	if admitted {
		defer s.shutdown.mutatingWG.Done()
		s.BeginEpochChange()
		finishEpoch = sync.OnceFunc(func() { s.EndEpochChange("core", authSeq, coreKey) })
		defer finishEpoch()
	} else if duringDrain == nil {
		return prepareResponse(nil, daemonStopping())
	}
	// Shutdown cancels preflight waits. WAL settlement uses settlement(),
	// which keeps its own deadline after the request has been canceled.
	ctx, cancel := s.shutdown.preflight(ctx)
	defer cancel()
	s.runtimeMu.Lock()
	if !admitted || s.shutdown.preflightCtx.Err() != nil {
		if duringDrain != nil {
			res := prepareResponse(duringDrain())
			s.runtimeMu.Unlock()
			return res
		}
		s.runtimeMu.Unlock()
		return prepareResponse(nil, daemonStopping())
	}
	if err := ctx.Err(); err != nil {
		s.runtimeMu.Unlock()
		return prepareResponse(nil, err)
	}
	before := s.publishedRuntime.Load()
	data, err := op(ctx)
	runtimeChanged := before != s.publishedRuntime.Load()
	if runtimeChanged {
		// A restart, rollback or stop may invalidate a mixed node's bridge
		// or listener inventory independently of a Ring configuration edit.
		s.refreshServiceCoreReadyLocked(ctx)
	}
	authSeq, coreKey = s.nextEpochSeq(), s.outageCoreComponent()
	s.runtimeMu.Unlock()
	if result, ok := data.(applyResult); ok && err == nil && result.SnapshotID != "" {
		result.Readiness = s.publicationReadiness(ctx, result)
		data = result
	}
	if s.telemetry != nil && (runtimeChanged || (err == nil && duringDrain == nil) || s.hasPendingSettlementHandoffs()) {
		s.onRuntimeMutationSettled(s.shutdown.preflightCtx, finishEpoch)
	}
	return prepareResponse(data, err)
}

func (s *Server) settlement(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), s.opts.SettlementTimeout)
}

func readRequest(r *http.Request, target any) error {
	return decodeRequest(r, target, false)
}

func readRequestV2(r *http.Request, target any) error {
	return decodeRequest(r, target, true)
}

func decodeRequest(r *http.Request, target any, reportUnknownField bool) error {
	const message = "Expected one JSON object of at most 1 MiB with supported fields"
	invalid := func() error {
		return store.ControlError("invalid_request", message, nil)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return invalid()
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return invalid()
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		if reportUnknownField && strings.HasPrefix(err.Error(), "json: unknown field ") {
			return store.ControlError("invalid_request", message, map[string]any{"reason": "unknown_field"})
		}
		return invalid()
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return invalid()
	}
	fields := json.NewDecoder(bytes.NewReader(body))
	_, _ = fields.Token() // The first token was validated above.
	seen := make(map[string]bool)
	for fields.More() {
		key, err := fields.Token()
		if err != nil {
			return invalid()
		}
		name := key.(string)
		if name != strings.ToLower(name) || seen[name] || fields.Decode(&extra) != nil || bytes.Equal(extra, []byte("null")) {
			return invalid()
		}
		seen[name] = true
	}
	return nil
}

type response struct {
	SchemaVersion string           `json:"schema_version"`
	OK            bool             `json:"ok"`
	Data          any              `json:"data,omitempty"`
	Error         *store.ErrorInfo `json:"error,omitempty"`
}

func writeSuccess(w http.ResponseWriter, data any) {
	prepareResponse(data, nil).write(w)
}

func writeError(w http.ResponseWriter, err error) {
	prepareResponse(nil, err).write(w)
}

func controlError(err error) *store.ErrorInfo {
	var info *store.ErrorInfo
	switch {
	case errors.As(err, &info):
		return info
	case errors.Is(err, store.ErrValidation):
		return store.ControlError("validation_failed", err.Error(), nil)
	case errors.Is(err, context.Canceled):
		return store.ControlError("request_canceled", "Request canceled", nil)
	case errors.Is(err, context.DeadlineExceeded):
		return store.ControlError("request_timeout", "Request deadline expired", nil)
	default:
		return store.ControlError("internal_error", err.Error(), nil)
	}
}

type jsonResponse struct {
	status int
	body   []byte
}

func prepareResponse(data any, err error) jsonResponse {
	status := http.StatusOK
	result := response{SchemaVersion: store.SchemaVersion, OK: true, Data: data}
	if err != nil {
		result = response{SchemaVersion: store.SchemaVersion, Error: controlError(err)}
		status, _ = store.ControlErrorStatus(result.Error.Code)
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		status = http.StatusInternalServerError
		body.Reset()
		_ = encoder.Encode(response{SchemaVersion: store.SchemaVersion,
			Error: store.ControlError("internal_error", "Could not encode the response", nil)})
	}
	return jsonResponse{status: status, body: body.Bytes()}
}

func (r jsonResponse) write(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Second))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(r.status)
	_, _ = w.Write(r.body)
}

// A startup baseline can read the promoted declaration immediately, but
// waits for its manager to install the matching W2 receipt before launching.
type startupRingInterlock struct {
	ready   <-chan struct{}
	startup context.Context
}

func (l startupRingInterlock) Check(ctx context.Context, paths store.Paths) (ring.LegacyExposureSummary, error) {
	select {
	case <-l.ready:
		return (ring.FilesystemInterlock{}).Check(ctx, paths)
	case <-l.startup.Done():
		return ring.LegacyExposureSummary{}, l.startup.Err()
	case <-ctx.Done():
		return ring.LegacyExposureSummary{}, ctx.Err()
	}
}

func (s *Server) beginRingEvent() bool {
	s.ringEventMu.Lock()
	defer s.ringEventMu.Unlock()
	if s.ringEventsClosed {
		return false
	}
	s.ringEventWG.Add(1)
	return true
}

func (s *Server) finishRingEvents() {
	s.ringEventMu.Lock()
	s.ringEventsClosed = true
	s.ringEventMu.Unlock()
	s.ringEventWG.Wait()
}

func (s *Server) advanceEpoch() {
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	s.budgetEpoch = s.coreMutationEpoch.Add(1)
	s.probeBudgetCond.Broadcast()
}

func (s *Server) markDrift() {
	s.invalidateCoreEvidence()
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	s.unreconciledCoreDrift.Store(true)
	if !s.budgetDirty {
		s.budgetDirtySeq++
	}
	s.budgetDirty = true
	s.probeBudgetCond.Broadcast()
}

func (s *Server) publishMemory(state store.RuntimeState) {
	if s.current.Generation != state.Generation || s.current.ActiveSnapshotID != state.ActiveSnapshotID ||
		s.current.CoreHealth != state.CoreHealth || s.current.CommittedTxID != state.CommittedTxID {
		s.invalidateCoreEvidence()
	}
	s.current = state
	published := state
	published.Routes = cloneActiveRouteStateMap(state.Routes)
	s.publishedRuntime.Store(&published)
	s.probeBudgetMu.Lock()
	defer s.probeBudgetMu.Unlock()
	s.budgetGen = state.Generation
	if s.budgetSnapshotID != state.ActiveSnapshotID {
		s.lastDelays = nil
	}
	s.budgetSnapshotID = state.ActiveSnapshotID
	s.budgetRoutes = cloneActiveRouteStateMap(state.Routes)
	s.budgetCoreHealth = state.CoreHealth
	s.budgetDirty = false
	s.unreconciledCoreDrift.Store(false)
	s.probeBudgetCond.Broadcast()
}

func removeFile(root *store.Root, name string) error {
	err := root.RemoveFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
