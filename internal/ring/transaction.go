package ring

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func vector(p wire.Policy) wire.Capabilities {
	return wire.Capabilities{Outbound: p.Outbound.Enabled, Inbound: p.Inbound.Enabled, Relay: p.Relay.Enabled}
}

func mode(v wire.Capabilities) string {
	switch v {
	case wire.Capabilities{}:
		return "stopped"
	case wire.Capabilities{Outbound: true}:
		return "outbound-only"
	case wire.Capabilities{Inbound: true}:
		return "inbound-only"
	case wire.Capabilities{Relay: true}:
		return "relay-only"
	case wire.Capabilities{Outbound: true, Inbound: true}:
		return "bidirectional"
	}
	return ""
}

func (s RingAuthorizationState) clone() RingAuthorizationState {
	// The policy contains mutable maps, nested slices and optional deadlines.
	raw, _ := json.Marshal(s.Policy)
	s.Policy = wire.Policy{}
	_ = json.Unmarshal(raw, &s.Policy)
	s.PolicyGeneration = maps.Clone(s.PolicyGeneration)
	if s.CommitPermit != nil {
		p := *s.CommitPermit
		s.CommitPermit = &p
	}
	return s
}

// Preflight canonicalizes into a detached snapshot and measures the entire
// IPC body, including the generation and digest, before any grant side effect.
func Preflight(g uint64, p wire.Policy) (wire.PrepareRequest, error) {
	raw, err := wire.CanonicalPolicyJSON(p)
	var req wire.PrepareRequest
	if err != nil || json.Unmarshal(raw, &req.Policy) != nil {
		return req, ErrValidation
	}
	req.AuthGeneration = g
	req.PolicyHash, err = wire.PolicyDigest(req.Policy)
	if err != nil {
		return req, ErrValidation
	}
	buf, err := json.Marshal(req, json.Deterministic(true))
	if err != nil || len(buf) > wire.MaxPrepareBytes {
		return req, ErrValidation
	}
	return req, nil
}

func (m *Manager) deadlines(p wire.Policy) (map[string]EffectiveDeadline, error) {
	outer, err := m.clock.Bind(p.Deadline)
	if err != nil || p.Deadline.TTLMS > uint64(ContinuousSlice.Milliseconds()) {
		return nil, ErrValidation
	}
	bounds := map[string]EffectiveDeadline{"session": outer}
	for name, d := range map[string]*wire.Deadline{"outbound": p.Outbound.Deadline, "inbound": p.Inbound.Deadline, "relay": p.Relay.Deadline, "diagnostics": p.Diagnostics.Deadline} {
		bounds[name] = outer
		if d == nil {
			continue
		}
		bound, err := m.clock.Bind(*d)
		if err != nil || d.NotAfterUnixMS > p.Deadline.NotAfterUnixMS || bound.utc.After(outer.utc) {
			return nil, ErrValidation
		}
		bounds[name] = bound
	}
	for _, l := range p.Inbound.ActiveLeases {
		if !p.Inbound.Enabled || l.LeaseRevision == 0 || l.ListenPort == 0 || l.TTLMS == 0 || l.NotAfterUnixMS > uint64(bounds["inbound"].utc.UnixMilli()) {
			return nil, ErrValidation
		}
	}
	if p.Relay.Enabled && (p.Relay.UDPPort == nil || *p.Relay.UDPPort == 0) {
		return nil, ErrValidation
	}
	return bounds, nil
}

func allows(o wire.Outbound, id string) bool {
	return id != "" && o.Enabled && (o.PolicyMode == "all_visible" || slices.Contains(o.AllowedPeers, id))
}

func sourceFilterEqual(a, b wire.SourceFilter) bool {
	return a.State == b.State && slices.Equal(a.Peers, b.Peers) && slices.Equal(a.Tags, b.Tags)
}

func sourceFiltersEqual(a, b [3]wire.SourceFilter) bool {
	for i := range a {
		if !sourceFilterEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

// An unresolved change is a denial. Never keep a resource merely because
// the same capability bit was requested again.
func intersection(s RingAuthorizationState, req wire.PrepareRequest) wire.RevokeRequest {
	p := req.Policy
	r := wire.RevokeRequest{AuthGeneration: req.AuthGeneration, PolicyHash: req.PolicyHash, RemovePeers: []string{}, RemoveLeaseIDs: []string{}}
	r.Keep.Outbound = s.Effective.Outbound && p.Outbound.Enabled && maps.Equal(s.Outbound.Aliases, p.Outbound.Aliases) &&
		!(s.Outbound.PolicyMode == "all_visible" && p.Outbound.PolicyMode != "all_visible")
	for _, id := range s.Outbound.AllowedPeers {
		if !allows(p.Outbound, id) {
			r.RemovePeers = append(r.RemovePeers, id)
		}
	}
	r.Keep.Relay = s.Effective.Relay && p.Relay.Enabled && reflect.DeepEqual(s.Relay.UDPPort, p.Relay.UDPPort) && slices.Equal(s.Relay.StaticEndpoints, p.Relay.StaticEndpoints)
	r.Keep.Inbound = s.Effective.Inbound && p.Inbound.Enabled && sourceFilterEqual(s.Inbound.GlobalSourceFilter, p.Inbound.GlobalSourceFilter)
	for _, old := range s.Inbound.ActiveLeases {
		targetPort := uint16(0)
		if ap, err := netip.ParseAddrPort(old.Target); err == nil {
			targetPort = ap.Port()
		}
		targetStillAllowed := targetPort != 0 && !slices.Contains(p.Inbound.DeniedTargets, targetPort)
		keep := r.Keep.Inbound && targetStillAllowed && slices.ContainsFunc(p.Inbound.ActiveLeases, func(l wire.Lease) bool {
			return continuesIngress(old, l)
		})
		if !keep {
			r.RemoveLeaseIDs = append(r.RemoveLeaseIDs, old.LeaseID)
		}
	}
	return r
}

// Stream covers a pending bridge dial and then both established ends.
// The plugin independently enforces its peer directory and Gate leases.
type Stream struct {
	manager    *Manager
	peer       string
	generation uint64
	cancel     context.CancelFunc
	ends       []io.Closer
}

func (m *Manager) BeginStream(ctx context.Context, peer string, local io.Closer) (*Stream, context.Context, error) {
	return m.beginStream(ctx, peer, local, false)
}

func (m *Manager) beginStream(ctx context.Context, peer string, local io.Closer, resolve bool) (*Stream, context.Context, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Only the authenticated tunnel can resolve a native name or IP to a
	// stable ID. A pending reservation grants no traffic before its 101.
	o := m.state.Outbound
	permitted := allows(o, peer) || resolve && o.PolicyMode == "allowlist" && len(o.AllowedPeers) > 0
	if m.state.Phase != "ready" || !m.state.Effective.Outbound || !permitted || !m.liveLocked() || ctx.Err() != nil || local == nil {
		return nil, nil, ErrStopped
	}
	pending := 0
	for s := range m.streams {
		if len(s.ends) == 1 {
			pending++
		}
	}
	if len(m.streams) >= 256 || pending >= 16 {
		return nil, nil, errors.New("budget_exhausted")
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Stream{m, peer, m.state.AuthGeneration, cancel, []io.Closer{local}}
	m.streams[s] = struct{}{}
	m.idle.Observe(time.Time{}, EffectiveDecision{}, ActivitySnapshot{})
	return s, ctx, nil
}

func (m *Manager) liveLocked() bool {
	if m.closed || m.stopping > 0 || m.child == nil || m.child.exited() || m.state.Lockdown.Active || !m.state.IdentityAndDirectory.IdentityMatch || time.Since(m.state.IdentityAndDirectory.LastChecked) > 30*time.Second {
		return false
	}
	if _, err := m.child.live.Remaining(); err != nil {
		return false
	}
	_, err := m.bounds["outbound"].Remaining()
	return err == nil
}

// Check is also the forwarding boundary for bounded writes.
func (s *Stream) Check() bool {
	m := s.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.streams[s]
	return ok && s.generation == m.state.AuthGeneration && m.liveLocked()
}

func (s *Stream) Attach(remote io.Closer) error {
	m := s.manager
	m.mu.Lock()
	if _, ok := m.streams[s]; ok && len(s.ends) == 1 && s.generation == m.state.AuthGeneration && m.liveLocked() {
		s.ends = append(s.ends, remote)
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	remote.Close()
	return ErrStopped
}

func (s *Stream) Close() {
	m := s.manager
	m.mu.Lock()
	_, ok := m.streams[s]
	delete(m.streams, s)
	m.mu.Unlock()
	if ok {
		s.cancel()
		for _, end := range s.ends {
			end.Close()
		}
	}
}

func (m *Manager) fenceLocked(r wire.RevokeRequest) <-chan error {
	if m.pending != nil {
		m.pending()
		m.pending = nil
	}
	if !r.Keep.Inbound {
		m.freezeInboundWorkLocked()
	}
	m.state.CommitPermit = nil
	m.state.Phase = "revoking"
	m.state.LoginOperationID = ""
	m.retireLoginLocked()
	if m.child != nil {
		m.child.enrollment = nil
	}
	m.state.Effective = r.Keep
	m.state.Mode = mode(r.Keep)
	if r.Terminate || !r.Keep.Outbound || len(r.RemovePeers) > 0 {
		m.stopBackgroundProbesLocked()
		m.cancelDiagnostics("capability_disabled")
	}
	var wg sync.WaitGroup
	var first sync.Once
	var failure error
	closing := false
	for s := range m.streams {
		if r.Keep.Outbound && !slices.Contains(r.RemovePeers, s.peer) && len(s.ends) == 2 {
			s.generation = r.AuthGeneration
			continue
		}
		delete(m.streams, s)
		s.cancel()
		for _, end := range s.ends {
			closing = true
			wg.Go(func() {
				// The bridge also closes its socket when the tunnel EOF
				// arrives. Either close may win during revocation.
				if err := end.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					first.Do(func() { failure = err })
				}
			})
		}
	}
	done := make(chan error, 1)
	if !closing {
		done <- nil
		return done
	}
	go func() { wg.Wait(); done <- failure }()
	return done
}

func bindingsMatch(b wire.Bindings, p wire.Policy, v wire.Capabilities, removed []string) bool {
	var ports []uint16
	if v.Inbound {
		for _, l := range p.Inbound.ActiveLeases {
			if !slices.Contains(removed, l.LeaseID) {
				ports = append(ports, l.ListenPort)
			}
		}
	}
	slices.Sort(ports)
	actual := slices.Clone(b.ListenPorts)
	slices.Sort(actual)
	return slices.Equal(actual, ports) && (v.Relay && reflect.DeepEqual(b.RelayUDPPort, p.Relay.UDPPort) || !v.Relay && b.RelayUDPPort == nil)
}

// Bound waiting even if a backend ignores cancellation. Late results are
// dropped, and the sole owner still closes the transport and reaps the child.
func bounded[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		if ctx.Err() != nil {
			return
		}
		v, err := fn()
		done <- result{v, err}
	}()
	select {
	case res := <-done:
		return res.v, res.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// revoke holds serial, not mu, across IPC. The local and remote closures
// share a single budget starting at the admission fence.
func (m *Manager) revoke(c *child, r wire.RevokeRequest, old RingAuthorizationState, done <-chan error, end time.Time) (wire.Counts, wire.RelayRevocation, error) {
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	if c != nil {
		ack, err := bounded(ctx, func() (wire.RevokeResponse, error) { return c.PolicyRevoke(ctx, r) })
		proof := ack.RelayRevocation
		yes := func(v *bool) bool { return v != nil && *v }
		if err != nil || ack.PolicyHash != r.PolicyHash || ack.Effective != r.Keep || !bindingsMatch(ack.Bindings, old.Policy, r.Keep, r.RemoveLeaseIDs) ||
			old.Effective.Relay && !r.Keep.Relay && !(yes(proof.SessionsZero) && yes(proof.PrefsCleared) && yes(proof.UDPReleased)) {
			return wire.Counts{}, proof, ErrUnconfirmed
		}
		c.authGeneration.Store(r.AuthGeneration)
		if !r.Keep.Inbound {
			c.inboundRevoked.Store(r.AuthGeneration)
		}
		select {
		case err := <-done:
			if err == nil && time.Now().Before(end) {
				return ack.RevokedCounts, proof, nil
			}
		case <-ctx.Done():
		}
		return wire.Counts{}, proof, ErrUnconfirmed
	}
	select {
	case err := <-done:
		return wire.Counts{}, wire.RelayRevocation{}, err
	case <-ctx.Done():
		return wire.Counts{}, wire.RelayRevocation{}, ErrUnconfirmed
	}
}

// Start remote teardown as soon as the durable generation is allocated
// and local admission is fenced. Service-stop journaling and the enclosing
// stop writes must not gate the delivery of the revoke request. The caller
// keeps serial until it has joined this work, including on a write failure.
type revokeResult struct {
	counts wire.Counts
	proof  wire.RelayRevocation
	err    error
}

func (m *Manager) startRevoke(c *child, r wire.RevokeRequest, old RingAuthorizationState, done <-chan error, end time.Time, watch *stopWatchdog) <-chan revokeResult {
	result := make(chan revokeResult, 1)
	go func() {
		counts, proof, err := m.revoke(c, r, old, done, end)
		if err == nil {
			watch.confirmRevocation(c)
		}
		result <- revokeResult{counts, proof, err}
	}()
	return result
}

// abort is called with serial held and leaves no grant to roll back to.
func (m *Manager) abort(c *child) error {
	return m.abortUntil(c, time.Now().Add(HardExitWatchdog))
}

func (m *Manager) abortUntil(c *child, end time.Time) error {
	m.mu.Lock()
	done := m.fenceLocked(wire.RevokeRequest{})
	oldGates := m.gates
	m.gates = nil
	m.publishGateProjectionLocked(nil, 0)
	oldRelay, oldRelayCancel := m.relay, m.relayCancel
	m.relay, m.relayCancel = nil, nil
	m.state.Phase = "blocked"
	m.state.Policy = wire.Policy{}
	m.state.IdentityAndDirectory = IdentityAndDirectory{}
	m.bounds = nil
	m.active = nil
	m.state.Desired = wire.Capabilities{}
	m.stopBackgroundProbesLocked()
	m.mu.Unlock()
	m.cancelDiagnostics("capability_disabled")
	if m.observe != nil {
		m.observe.MarkPluginDisconnected("aborted")
	}
	if m.logs != nil {
		m.logs.Append("warn", "ring plugin aborted")
	}
	if oldGates != nil {
		// Never acquire GateRegistry.mu while holding m.serial or from
		// inside a GateRegistry.publish -> PublishGates callback.
		go oldGates.Reset()
	}
	if oldRelay != nil {
		oldRelay.Finish(wire.RelayRevocation{}, ErrUnconfirmed)
	}
	if oldRelayCancel != nil {
		oldRelayCancel()
	}
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	var err error
	if c != nil {
		err = c.reapUntil(true, end)
	}
	select {
	case e := <-done:
		err = errors.Join(err, e)
	case <-ctx.Done():
		select {
		case e := <-done:
			err = errors.Join(err, e)
		default:
			err = ErrUnconfirmed
		}
	}
	m.mu.Lock()
	if err == nil {
		m.clearRelayOwnersLocked()
		m.setChildLocked(nil)
		m.state.InstanceID = ""
		m.state.PluginPID = 0
		m.confirmGateInstanceExitLocked()
	} else {
		m.cancelRetryLocked(true)
		m.state.Lockdown.Active = true
		m.closed = true
	}
	m.mu.Unlock()
	return err
}

// After the enclosing stop is durable, a verified abort completes its journal.
func (m *Manager) abortDurableStop(p stopProof, watch *stopWatchdog) error {
	if err := m.abortUntil(p.Original, p.Deadline); err != nil {
		return errors.Join(p.Cause, ErrUnconfirmed, err)
	}
	p.Reaped = p.Original != nil && p.Original.reaped()
	watch.confirmRevocation(p.Original)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.completeStopLocked(p)
}

func (m *Manager) currentLocked(c *child, g uint64) bool {
	return !m.closed && m.stopping == 0 && m.child == c && m.state.AuthGeneration == g && m.pending != nil
}

// Apply replaces the complete vector. Zero never requires a successful CAS,
// policy validation, configuration lock, or migration check.
func (m *Manager) Apply(ctx context.Context, id string, expected uint64, p wire.Policy) error {
	return m.apply(ctx, id, expected, p, policyChange{})
}

func (m *Manager) apply(ctx context.Context, id string, expected uint64, p wire.Policy, change policyChange) error {
	if vector(p) == (wire.Capabilities{}) {
		_, err := m.Down(ctx, id)
		return err
	}
	// A pure revocation uses only the already published policy. It cannot
	// wait on a configuration writer or require a fresh grant preflight.
	if !change.reduction {
		m.mu.Lock()
		fenced := m.configFence != nil
		m.mu.Unlock()
		if fenced {
			return ErrGeneration
		}
		lock, err := m.paths.LockConfigReadOnly(ctx)
		if err != nil {
			return err
		}
		defer lock.Close()
		if _, err := m.loadGrantConfig(lock.Root()); err != nil {
			return err
		}
		if err = m.validateIngressConfig(lock.Root(), p); err != nil {
			return err
		}
		if _, err = m.LegacyExposure(ctx); err != nil {
			return err
		}
	}
	req, err := Preflight(expected+1, p)
	if err != nil {
		return err
	}
	bounds, err := m.deadlines(req.Policy)
	if err != nil {
		return err
	}
	v := vector(req.Policy)
	var reservedRelay []uint16
	if v.Relay && !change.reduction {
		if !m.relayGuardSupported() {
			return ErrRelaySuspendGuardUnavailable
		}
		cfg := store.DefaultRingConfig()
		if change.policy != nil {
			cfg = change.policy.config
		}
		if cfg.Relay.Port == 0 && req.Policy.Relay.UDPPort != nil {
			cfg.Relay.Port = *req.Policy.Relay.UDPPort
		}
		m.mu.Lock()
		leases := slices.Clone(m.state.Inbound.ActiveLeases)
		m.mu.Unlock()
		reservedRelay = m.relayReservedPorts(cfg, leases)
		if slices.Contains(reservedRelay, *req.Policy.Relay.UDPPort) {
			return ErrReservedPort
		}
	}

	m.mu.Lock()
	needRelay := v.Relay && (m.relay == nil || !m.state.Effective.Relay ||
		!reflect.DeepEqual(m.state.Relay.UDPPort, req.Policy.Relay.UDPPort) ||
		!slices.Equal(m.state.Relay.StaticEndpoints, req.Policy.Relay.StaticEndpoints))
	var c *child
	var life context.Context
	var serviceGen uint64
	var preErr error
	if needRelay && change.reduction {
		preErr = ErrGeneration
	} else if needRelay {
		preErr = m.checkLocked(expected, v, change.explicit)
		c = m.child
		if preErr == nil && c == nil {
			preErr = ErrStopped
		}
		if preErr == nil && (m.state.Binding.TailnetID == "" || m.state.Binding.TailnetID != m.state.IdentityAndDirectory.TailnetID ||
			m.state.Binding.MagicDNSSuffix != m.state.IdentityAndDirectory.MagicDNSSuffix) {
			preErr = ErrIdentity
		}
		if preErr == nil {
			m.relayServiceGen++
			serviceGen = m.relayServiceGen
			life = c.life
			if life == nil {
				life = context.Background()
			}
		}
	}
	m.mu.Unlock()
	if preErr != nil {
		return preErr
	}
	if !needRelay {
		return m.applyCore(ctx, id, expected, req, bounds, change, nil, nil)
	}

	relayCtx, relayCancel := context.WithCancel(life)
	var coord *RelayCoordinator
	owner := &relayOwner{Child: c, InstanceID: c.id, ServiceGeneration: serviceGen, authGeneration: req.AuthGeneration}
	binding := RelayBinding{InstanceID: c.id, AuthGeneration: req.AuthGeneration, ServiceGeneration: serviceGen, UDPPort: *req.Policy.Relay.UDPPort}
	opts := RelayOptions{
		Binding:       binding,
		Reserved:      reservedRelay,
		GrantVerified: true,
		GrantFresh:    true,
		Monitor:       m.sleepMonitor,
		Seal:          func() { m.sealForRelay(owner, binding) },
		armRevocation: owner.arm,
		Revoke: func(rctx context.Context, b RelayBinding) (wire.RevokeResponse, error) {
			return m.revokeRelayFromCoordinator(rctx, owner, b)
		},
		ForceReap:           func(b RelayBinding) { m.forceReapRelay(owner, b, time.Now()) },
		forceReapByDeadline: func(b RelayBinding, end time.Time) { m.forceReapRelay(owner, b, end) },
		OnWake:              func() { m.handleWake() },
		Bind: func(bindCtx context.Context, _ RelayBinding) error {
			merged, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(bindCtx, cancel)
			defer stop()
			err := m.applyCore(merged, id, expected, req, bounds, change, coord, relayCancel)
			if err != nil && !coord.Sealed() {
				coord.Finish(wire.RelayRevocation{}, err)
			}
			return err
		},
	}
	if sessions, ok := c.PluginTransport.(RelaySessionReader); ok {
		opts.Sessions = sessions
		opts.Idle = &m.idle
		opts.Activity = m.relayActivitySnapshot
		opts.onIdleSample = func(b RelayBinding, stop store.RingSuppression) { m.handleRelayIdle(owner, b, stop) }
	}
	coord = NewRelayCoordinator(opts)
	owner.Coordinator = coord
	m.mu.Lock()
	if m.child != c || m.state.AuthGeneration != expected || m.relayServiceGen != serviceGen || m.pendingRelayOwner != nil {
		m.mu.Unlock()
		relayCancel()
		return ErrGeneration
	}
	m.pendingRelayOwner = owner
	m.mu.Unlock()
	if err := coord.Enable(relayCtx); err != nil {
		relayCancel()
		m.mu.Lock()
		if !m.closed && m.pendingRelayOwner == owner {
			m.pendingRelayOwner = nil
			owner.retire()
		}
		m.mu.Unlock()
		return err
	}
	return nil
}

func (m *Manager) applyCore(ctx context.Context, id string, expected uint64, req wire.PrepareRequest, bounds map[string]EffectiveDeadline, change policyChange, newRelay *RelayCoordinator, newRelayCancel context.CancelFunc) error {
	v := vector(req.Policy)
	pauseInbound := !v.Inbound && (change.pauseInbound || change.stops["inbound"].Reason == "disabled")
	watch, inherited := ctx.Value(stopWatchdogKey{}).(*stopWatchdog)
	outerDeadline, _ := ctx.Value(stopDeadlineKey{}).(time.Time)
	if watch == nil && outerDeadline.IsZero() && (pauseInbound || change.reduction || len(change.stops) != 0) {
		watch = m.armStop()
	}
	if watch != nil {
		outerDeadline = watch.proof.Deadline
	}
	if !outerDeadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, outerDeadline)
		defer cancel()
	}
	m.serial.Lock()
	m.mu.Lock()
	abort := func(c *child) error {
		if outerDeadline.IsZero() {
			return m.abort(c)
		}
		return m.abortUntil(c, outerDeadline)
	}
	c := m.child
	var err error
	if watch != nil && c != watch.proof.Original {
		err = ErrGeneration
	}
	if err == nil {
		err = m.checkIngressObservationLocked(ctx)
	}
	if err == nil && change.configBase != nil {
		err = m.checkGateConfigBaseLocked(change.configBase)
	}
	if err == nil && change.gateBase != nil && m.gateProjection.Load() != change.gateBase {
		err = ErrGeneration
	}
	if err == nil {
		err = m.checkLocked(expected, v, change.explicit)
	}
	if err == nil && c == nil {
		err = ErrStopped
	}
	if err == nil && (m.state.Binding.TailnetID == "" || m.state.Binding.TailnetID != m.state.IdentityAndDirectory.TailnetID ||
		m.state.Binding.MagicDNSSuffix != m.state.IdentityAndDirectory.MagicDNSSuffix) {
		err = ErrIdentity
	}
	if err == nil {
		err = ctx.Err()
	}
	reduction := change.reduction || pauseInbound
	configEpoch := m.configEpoch
	if err == nil && !reduction && m.configFence != nil {
		err = ErrGeneration
	}
	pruned := false
	if err == nil && reduction {
		// The service journal can advance before its Gate withdrawal acquires
		// the registry. Fold those withdrawals into this generation's revoke.
		req.Policy.Inbound.ActiveLeases = slices.DeleteFunc(req.Policy.Inbound.ActiveLeases, func(l wire.Lease) bool {
			if !protectedListener(l) || m.ingress.core.permitsIngress() &&
				(l.Kind != "service" || m.serviceApprovalValidLocked(l)) {
				return false
			}
			pruned = true
			return true
		})
		if pruned {
			req.PolicyHash, err = wire.PolicyDigest(req.Policy)
		}
	}
	coreVersion := m.ingress.core.Version
	if err == nil {
		err = m.validateIngressLocked(req.Policy.Inbound.ActiveLeases, reduction)
	}
	if err == nil {
		err = m.checkLeaseHistoryLocked(req.Policy.Inbound.ActiveLeases)
	}
	if err == nil {
		err = m.checkLimitsLocked(change, req.Policy)
	}
	if err == nil {
		err = m.allocateLocked()
	}
	if err == nil {
		err = m.stageLimitsLocked(change)
	}
	if err != nil {
		if !inherited {
			watch.confirm()
		}
		m.mu.Unlock()
		if errors.Is(err, ErrLockdown) || errors.Is(err, ErrClockUntrusted) {
			_ = abort(c)
		}
		m.serial.Unlock()
		return err
	}
	m.reserveLeaseHistoryLocked(req.Policy.Inbound.ActiveLeases)
	if len(req.Policy.Inbound.ActiveLeases) > 0 {
		m.ingress.pendingIngress.Store(c)
	}
	// Rebinding an unchanged absolute cutoff must not buy back time
	// following a small wall-clock correction.
	for name, next := range bounds {
		if prior, ok := m.bounds[name]; ok && prior.utc.Equal(next.utc) {
			next.boot = min(prior.boot, next.boot)
			next.mono = min(prior.mono, next.mono)
			bounds[name] = next
		}
	}
	old := m.state
	pending := m.pending != nil
	r := intersection(old, req)
	if pending && !change.reduction {
		r.Keep = wire.Capabilities{}
	}
	end := time.Now().Add(HardExitWatchdog)
	if watch != nil {
		watch.admitted.Store(true)
		end = watch.proof.Deadline
	} else if !outerDeadline.IsZero() {
		end = outerDeadline
	}
	p := stopProof{Original: c, InstanceID: c.id, Deadline: end}
	done := m.fenceLocked(r)
	if !r.Keep.Inbound {
		m.cancelFrozenInboundWorkLocked(end)
	}
	m.state.RequestID, m.state.Desired, m.state.PolicyHash = id, v, req.PolicyHash
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	m.pending = cancel
	var inboundStop *serviceStop
	var stoppedAt time.Time
	if pauseInbound {
		stoppedAt = change.stops["inbound"].RecordedAt
	}
	if pauseInbound {
		defer m.enterEnclosingStopLocked()()
	}
	revocation := m.startRevoke(c, r, old, done, end, watch)
	if pauseInbound {
		m.waitServiceFirstWriteLocked()
		if m.child != c || m.state.AuthGeneration != req.AuthGeneration {
			m.mu.Unlock()
			<-revocation
			m.serial.Unlock()
			return ErrGeneration
		}
		if stoppedAt.IsZero() {
			stoppedAt = m.clock.stopUTC()
		}
		if inboundStop, err = m.beginStopTakeoverLocked("inbound", allApprovals, false, false, stoppedAt); err != nil {
			if m.ingress.fault {
				m.state.Lockdown.Active = true
			}
			m.mu.Unlock()
			<-revocation
			_ = abort(c)
			m.serial.Unlock()
			return err
		}
	}
	// Persist withdrawn bits independently. A failed replacement never
	// re-enables them following a restart.
	for name, removed := range map[string]bool{
		"outbound": old.Effective.Outbound && !v.Outbound,
		"inbound":  old.Effective.Inbound && !v.Inbound,
		"relay":    old.Effective.Relay && !v.Relay,
	} {
		stop, requested := change.stops[name]
		if requested || removed && !change.reduction || name == "inbound" && inboundStop != nil {
			if !requested {
				if stoppedAt.IsZero() {
					stoppedAt = m.clock.stopUTC()
				}
				stop = store.RingStop{Active: true, Reason: "disabled", RecordedAt: stoppedAt}
			}
			err = m.disk.SetCapabilityStop(name, stop)
			if err != nil {
				if pauseInbound {
					m.ingress.fault = true
				}
				break
			}
		}
	}
	m.mu.Unlock()
	result := <-revocation
	if err != nil {
		m.mu.Lock()
		m.state.Lockdown.Active = true
		m.mu.Unlock()
		_ = abort(c)
		m.serial.Unlock()
		return ErrLockdown
	}
	proof, err := result.proof, result.err
	if err != nil {
		if old.Effective.Relay && !r.Keep.Relay {
			m.mu.Lock()
			m.lastRelayStatus = RingRelayStatus{Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof)}
			m.mu.Unlock()
		}
		p.Owner, p.Durable, p.Cause = inboundStop, true, ErrUnconfirmed
		var stopErr error
		stopErr = m.abortDurableStop(p, watch)
		m.serial.Unlock()
		return stopErr
	}
	var oldRelay *RelayCoordinator
	var oldRelayCancel context.CancelFunc
	m.mu.Lock()
	// The inbound stop and listener revocation are confirmed before any
	// attempt to publish the surviving capabilities.
	p.Owner, p.Durable, p.LeaseRevoked, p.PrepareRevoked = inboundStop, true, true, !r.Keep.Inbound
	if pauseInbound {
		err = m.completeStopLocked(p)
	}
	if err != nil {
		m.mu.Unlock()
		_ = abort(c)
		m.serial.Unlock()
		return err
	}
	if old.Effective.Relay && !r.Keep.Relay {
		oldRelay, oldRelayCancel = m.relay, m.relayCancel
		var relayBinding RelayBinding
		if oldRelay != nil {
			relayBinding = oldRelay.Status().RelayBinding
			oldRelay.Finish(proof, nil)
		}
		m.activeRelayOwner.retire()
		m.activeRelayOwner = nil
		m.relay, m.relayCancel = nil, nil
		m.lastRelayStatus = RingRelayStatus{
			RelayBinding: relayBinding,
			Effective:    new(false), Bound: new(false), Active: new(false), Authorized: new(false),
			Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
		}
	}
	if !v.Inbound && m.gates != nil {
		detached := m.gates
		m.gates = nil
		m.publishGateProjectionLocked(&gateProjectionChange{inboundRevoked: true}, 0)
		go detached.Reset()
	}
	m.state.Phase = "starting"
	beforePermit, beforeCommit := m.beforeIngressPermit, m.beforeIngressCommit
	protected := slices.ContainsFunc(req.Policy.Inbound.ActiveLeases, protectedListener)
	m.mu.Unlock()
	if oldRelayCancel != nil {
		oldRelayCancel()
	}
	m.serial.Unlock()

	ready, err := bounded(ctx, func() (wire.PrepareResponse, error) { return c.PolicyPrepare(ctx, req) })
	if protected && beforePermit != nil {
		beforePermit()
	}
	m.serial.Lock()
	m.mu.Lock()
	if !m.currentLocked(c, req.AuthGeneration) {
		m.mu.Unlock()
		m.serial.Unlock()
		return ErrGeneration
	}
	var refusal *wire.IPCError
	if err != nil && (!errors.As(err, &refusal) || errors.Is(err, wire.ErrAuthentication)) {
		err = ErrUnconfirmed
	}
	if err == nil && (ready.State != "READY" || ready.InstanceID != c.id || ready.AuthGeneration != req.AuthGeneration ||
		ready.PolicyHash != req.PolicyHash || ready.Prepared != v || ready.Deadline != req.Policy.Deadline) {
		err = ErrUnconfirmed
	}
	if err == nil {
		err = m.checkLocked(req.AuthGeneration, v, change.explicit)
	}
	if err == nil && !reduction && m.configEpoch != configEpoch {
		err = ErrGeneration
	}
	if err == nil {
		err = m.recheckIngressLocked(req.Policy.Inbound.ActiveLeases, reduction, coreVersion)
	}
	if err == nil {
		// Cleanup evidence only. Never persist a usable permit or policy.
		err = m.root.WriteJSONAtomic("ring/commit_intent.json", map[string]any{"instance_id": c.id, "auth_generation": req.AuthGeneration, "policy_hash": req.PolicyHash})
	}
	var permit wire.CommitPermit
	if err == nil && newRelay != nil && (m.pendingRelayOwner == nil || m.pendingRelayOwner.Coordinator != newRelay || newRelay.Sealed()) {
		err = ErrStopped
	}
	if err == nil {
		permit, err = m.issuePermitLocked(c, req, bounds)
	}
	m.mu.Unlock()
	if err != nil {
		_ = abort(c)
		m.serial.Unlock()
		return err
	}
	m.serial.Unlock()

	if protected && beforeCommit != nil {
		beforeCommit()
	}
	commitCtx, stopCommit := context.WithTimeout(ctx, time.Duration(permit.TTLMS)*time.Millisecond)
	ack, err := bounded(commitCtx, func() (wire.CommitResponse, error) {
		m.mu.Lock()
		err := ErrGeneration
		if m.currentLocked(c, req.AuthGeneration) {
			err = m.recheckIngressLocked(req.Policy.Inbound.ActiveLeases, reduction, coreVersion)
			if err == nil && !reduction && m.configEpoch != configEpoch {
				err = ErrGeneration
			}
		}
		if err == nil && newRelay != nil {
			if m.pendingRelayOwner == nil || m.pendingRelayOwner.Coordinator != newRelay || newRelay.Sealed() {
				err = ErrStopped
			} else {
				m.pendingRelayOwner.commitSent = true
			}
		}
		m.mu.Unlock()
		if err != nil {
			return wire.CommitResponse{}, err
		}
		return c.PolicyCommit(commitCtx, wire.CommitRequest{AuthGeneration: req.AuthGeneration, PolicyHash: req.PolicyHash, CommitPermit: permit})
	})
	stopCommit()
	at, clockErr := m.clock.check(false)
	if err == nil && (clockErr != nil || uint64(at.UTC.UnixMilli()) >= permit.NotAfterUnixMS || !validCommit(ack, c.id, req)) {
		err = ErrUnconfirmed
	}
	var status wire.StatusResponse
	if err == nil {
		status, err = bounded(ctx, func() (wire.StatusResponse, error) { return c.Status(ctx, req.AuthGeneration, true) })
	}
	if err == nil && validStatus(status, v) && protected {
		var verify []wire.Lease
		for _, l := range req.Policy.Inbound.ActiveLeases {
			if protectedListener(l) && (pending || !r.Keep.Inbound ||
				slices.Contains(r.RemoveLeaseIDs, l.LeaseID) ||
				!slices.ContainsFunc(old.Inbound.ActiveLeases, func(prior wire.Lease) bool {
					return prior.LeaseRevision == l.LeaseRevision && prior.NotAfterUnixMS == l.NotAfterUnixMS && continuesIngress(prior, l)
				})) {
				verify = append(verify, l)
			}
		}
		missing, readErr := missingListeners(ctx, c, req.AuthGeneration, verify)
		if readErr != nil || len(missing) != 0 {
			err = ErrUnconfirmed
		}
	}
	var oldGates, syncGates *GateRegistry
	m.serial.Lock()
	m.mu.Lock()
	if !m.currentLocked(c, req.AuthGeneration) {
		m.mu.Unlock()
		m.serial.Unlock()
		return ErrGeneration
	}
	if err != nil || ctx.Err() != nil || c.exited() || !validStatus(status, v) {
		m.mu.Unlock()
		_ = abort(c)
		m.serial.Unlock()
		return ErrUnconfirmed
	}
	err = m.checkLocked(req.AuthGeneration, v, change.explicit)
	if err == nil && !reduction && m.configEpoch != configEpoch {
		err = ErrGeneration
	}
	if err == nil {
		err = m.recheckIngressLocked(req.Policy.Inbound.ActiveLeases, reduction, coreVersion)
	}
	if err == nil && newRelay != nil && (m.pendingRelayOwner == nil || m.pendingRelayOwner.Coordinator != newRelay || newRelay.Sealed()) {
		err = ErrStopped
	}
	if err == nil && change.configBase != nil {
		err = m.checkGateConfigCommitLocked(change.configBase)
	}
	if err == nil {
		_, err = c.live.Remaining()
	}
	for _, d := range bounds {
		if err == nil {
			_, err = d.Remaining()
		}
	}
	if err != nil {
		m.mu.Unlock()
		_ = abort(c)
		m.serial.Unlock()
		return err
	}
	for name, changed := range map[string]bool{"outbound": !reflect.DeepEqual(old.Outbound, req.Policy.Outbound), "inbound": !reflect.DeepEqual(old.Inbound, req.Policy.Inbound), "relay": !reflect.DeepEqual(old.Relay, req.Policy.Relay)} {
		if changed {
			m.state.PolicyGeneration[name] = req.AuthGeneration
		}
	}
	// Keep all previous negative records durable until the grant has been
	// confirmed. A failed prepare, login or commit cannot erase a stop.
	if change.explicit {
		if err := m.releaseLocked(v, change); err != nil {
			m.mu.Unlock()
			_ = abort(c)
			m.serial.Unlock()
			return ErrLockdown
		}
	}
	m.active = change.policy
	if m.active != nil && m.active.input.Schedule != nil {
		m.scheduleLocked(m.active.input.Schedule, at.UTC)
	}
	m.state.StopReason = ""
	m.state.Policy = req.Policy
	m.state.Effective, m.state.Mode, m.state.Phase = v, mode(v), "ready"
	m.state.IdentityAndDirectory.IdentityMatch = true
	m.state.IdentityAndDirectory.LastChecked = time.Now().UTC()
	m.state.IdentityAndDirectory.DirectoryVersion = status.ObservationGeneration
	m.state.IdentityAndDirectory.BackendState = status.BackendState
	if status.KeyExpiryAtUnixMS != nil && *status.KeyExpiryAtUnixMS > 0 {
		m.state.IdentityAndDirectory.KeyExpiryAt = time.UnixMilli(int64(*status.KeyExpiryAtUnixMS)).UTC()
	}
	m.bounds = bounds
	m.ingress.pendingIngress.Store(nil)
	m.pending = nil
	m.cancelRetryLocked(true)
	m.syncBackgroundProbesLocked(c.life)
	if newRelay != nil {
		m.activeRelayOwner.retire()
		m.activeRelayOwner, m.pendingRelayOwner = m.pendingRelayOwner, nil
		m.relay, m.relayCancel = newRelay, newRelayCancel
	} else if v.Relay && m.relay != nil {
		if m.activeRelayOwner != nil {
			m.activeRelayOwner.setAuthGeneration(req.AuthGeneration)
		}
		m.relay.SetAuthGeneration(req.AuthGeneration)
	}
	if !v.Inbound {
		oldGates, m.gates = m.gates, nil
	} else if m.gates == nil || !change.fromGate && len(old.Inbound.ActiveLeases) > 0 && len(req.Policy.Inbound.ActiveLeases) == 0 {
		oldGates = m.gates
		m.gates = m.newGateRegistryLocked()
	}
	if !change.fromGate {
		syncGates = m.gates
	}
	var configRevision uint64
	if change.configBase != nil {
		configRevision = change.configBase.commitRevision
	} else if commit, err := store.LoadRingCommit(m.root); err == nil {
		configRevision = commit.Revision
	}
	projection := m.publishGateProjectionLocked(change.gates, configRevision)
	for _, lease := range req.Policy.Inbound.ActiveLeases {
		if op := m.ingress.active[lease.GateName]; op != "" {
			if w := m.ingress.operations[op]; w != nil && w.original == c && w.leaseID == lease.LeaseID {
				w.result.State = "succeeded"
				w.result.Deadline = time.UnixMilli(int64(lease.NotAfterUnixMS)).UTC()
				m.retireOperationLocked(w, nil)
			}
		}
	}
	beforeInstall := m.beforeGateInstall
	if change.gateResult != nil {
		*change.gateResult = projection
	}
	m.mu.Unlock()
	m.serial.Unlock()
	if oldGates != nil {
		go oldGates.Reset()
	}
	if !change.fromGate && syncGates != nil {
		if beforeInstall != nil {
			beforeInstall(projection)
		}
		syncGates.installCommitted(projection)
	}
	if m.logs != nil {
		m.logs.Append("info", "ring policy committed")
	}
	return nil
}

// revokeRelayFromCoordinator runs when the pre-sleep barrier or monitor loss
// triggers RelayCoordinator.Revoke directly. It revokes admission via the
// authenticated plugin IPC and returns the 3-way RelayRevocation receipt.
func (m *Manager) revokeRelayFromCoordinator(ctx context.Context, owner *relayOwner, b RelayBinding) (wire.RevokeResponse, error) {
	end := time.Now().Add(HardExitWatchdog)
	if dl, ok := ctx.Deadline(); ok {
		end = earlierEnd(end, dl)
	}
	watch, _ := ctx.Value(stopWatchdogKey{}).(*stopWatchdog)
	if watch == nil && owner != nil && owner.InstanceID == b.InstanceID && owner.ServiceGeneration == b.ServiceGeneration {
		watch = owner.arm(end)
	}
	if watch != nil {
		end = watch.proof.Deadline
	}

	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	if !m.ownsRelayLocked(owner, b) {
		last := m.lastRelayStatus.clone()
		m.mu.Unlock()
		if last.InstanceID == b.InstanceID && last.ServiceGeneration == b.ServiceGeneration && relayProofComplete(last.Revocation) {
			return wire.RevokeResponse{RelayRevocation: last.Revocation}, nil
		}
		return wire.RevokeResponse{}, ErrUnconfirmed
	}
	c := owner.Child
	if m.closed || ctx.Err() != nil || m.allocateLocked() != nil {
		m.blockRelayExitLocked()
		m.mu.Unlock()
		return wire.RevokeResponse{}, ErrUnconfirmed
	}
	old := m.state
	needRelayProof := old.Effective.Relay || owner.commitSent || m.activeRelayOwner != nil
	defer m.enterEnclosingStopLocked()()
	hash, _ := wire.PolicyDigest(wire.Policy{Outbound: wire.Outbound{PolicyMode: "allowlist", AllowedPeers: []string{}, Aliases: map[string]string{}}, Inbound: wire.Inbound{GlobalSourceFilter: wire.SourceFilter{State: "empty_deny_all"}}})
	r := wire.RevokeRequest{AuthGeneration: m.state.AuthGeneration, PolicyHash: hash, Terminate: true, RemovePeers: []string{}, RemoveLeaseIDs: []string{}}
	done := m.fenceLocked(r)
	m.cancelFrozenInboundWorkLocked(end)
	m.state.Desired = wire.Capabilities{}
	oldGates := m.gates
	m.gates = nil
	m.publishGateProjectionLocked(nil, 0)
	m.mu.Unlock()
	if oldGates != nil {
		go oldGates.Reset()
	}

	counts, proof, err := m.revoke(c, r, old, done, end)
	ack := wire.RevokeResponse{PolicyHash: hash, RevokedCounts: counts, RelayRevocation: proof}
	if err == nil && (!needRelayProof || relayProofComplete(proof)) {
		watch.confirmRevocation(c)
		shutdownCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
		shutdown, shutdownErr := bounded(shutdownCtx, func() (wire.ShutdownResponse, error) {
			return c.Shutdown(shutdownCtx, r.AuthGeneration, wire.ShutdownRequest{ReasonCode: "pre_sleep"})
		})
		cancel()
		if shutdownErr == nil && shutdown.Closing {
			err = c.reapUntil(false, end)
		} else {
			err = ErrUnconfirmed
		}
	} else {
		err = ErrUnconfirmed
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil || !c.reaped() {
		m.blockRelayExitLocked()
		return ack, ErrUnconfirmed
	}
	m.waitServiceFirstWriteLocked()
	var serviceJournal *serviceStop
	if m.ingress.disk.Pending == "services" {
		serviceJournal = m.ingress.pendingStop
	}
	if err := m.completeStopLocked(stopProof{
		Owner: serviceJournal, Original: c, InstanceID: c.id, Deadline: end, Durable: !m.ingress.fault, Reaped: true,
	}); err != nil {
		m.blockRelayExitLocked()
		return ack, err
	}
	m.lastRelayStatus = RingRelayStatus{
		RelayBinding: b, Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
		Effective: new(false), Bound: new(false), Active: new(false), Authorized: new(false),
	}
	relayCancel := m.relayCancel
	m.relay, m.relayCancel = nil, nil
	m.clearRelayOwnersLocked()
	m.setChildLocked(nil)
	m.bounds = nil
	m.active = nil
	m.state = RingAuthorizationState{RingAuthorizationState: m.state.RingAuthorizationState, Phase: "stopped", Mode: "stopped", StopReason: "pre_sleep", PolicyHash: hash, PolicyGeneration: map[string]uint64{}}
	m.confirmGateInstanceExitLocked()
	if relayCancel != nil {
		relayCancel()
	}
	return ack, nil
}

func relayProofComplete(p wire.RelayRevocation) bool {
	return p.SessionsZero != nil && *p.SessionsZero && p.PrefsCleared != nil && *p.PrefsCleared && p.UDPReleased != nil && *p.UDPReleased
}

func (m *Manager) issuePermitLocked(c *child, req wire.PrepareRequest, bounds map[string]EffectiveDeadline) (wire.CommitPermit, error) {
	now, err := m.clock.check(false)
	if err != nil {
		return wire.CommitPermit{}, err
	}
	left := min(bounds["session"].remainingAt(now), c.live.current.remainingAt(now), 3*time.Second)
	for _, d := range bounds {
		left = min(left, d.remainingAt(now))
	}
	if left < time.Millisecond {
		return wire.CommitPermit{}, ErrDeadlineExpired
	}
	permit := wire.CommitPermit{ID: wire.NewID(), InstanceID: c.id, AuthGeneration: req.AuthGeneration, PolicyHash: req.PolicyHash, TTLMS: uint64(left.Milliseconds()), NotAfterUnixMS: uint64(now.UTC.Add(left).UnixMilli())}
	m.state.CommitPermit = &permit
	return m.consumeLocked(permit)
}

func (m *Manager) consumeLocked(p wire.CommitPermit) (wire.CommitPermit, error) {
	issued := m.state.CommitPermit
	m.state.CommitPermit = nil
	now, err := m.clock.check(false)
	if err != nil || issued == nil || p != *issued || p.InstanceID != m.state.InstanceID || p.AuthGeneration != m.state.AuthGeneration ||
		p.PolicyHash != m.state.PolicyHash || p.TTLMS == 0 || p.NotAfterUnixMS <= uint64(now.UTC.UnixMilli()) {
		return wire.CommitPermit{}, errors.New("commit_permit_invalid")
	}
	return p, nil
}

func validCommit(a wire.CommitResponse, id string, r wire.PrepareRequest) bool {
	p := r.Policy
	return a.InstanceID == id && a.AuthGeneration == r.AuthGeneration && a.PolicyHash == r.PolicyHash && a.Effective == vector(p) &&
		a.Deadline == p.Deadline && reflect.DeepEqual(a.CapabilityDeadlines, wire.CapabilityDeadlines{Outbound: p.Outbound.Deadline, Inbound: p.Inbound.Deadline, Relay: p.Relay.Deadline}) &&
		bindingsMatch(a.Bindings, p, a.Effective, nil)
}

func (m *Manager) Down(ctx context.Context, id string) (wire.Counts, error) {
	return m.stop(ctx, id, "manual", nil)
}

func (m *Manager) Lockdown(ctx context.Context, id string) (wire.Counts, error) {
	return m.stop(ctx, id, "lockdown", nil)
}

func (m *Manager) Suppress(ctx context.Context, windowID string, end time.Time) error {
	_, err := m.stop(ctx, wire.NewID(), "idle", func() error { return m.disk.SetSuppression(windowID, end) })
	return err
}

func (m *Manager) Unlock(id string, expected uint64) error {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.child != nil || m.stopping != 0 {
		return ErrStopped
	}
	if m.state.AuthGeneration != expected {
		return ErrGeneration
	}
	now, err := m.clock.check(false)
	if err != nil {
		return err
	}
	if err := m.allocateLocked(); err != nil {
		return err
	}
	m.state.RequestID = id
	if err := m.disk.Unlock(now.UTC); err != nil {
		return err
	}
	if err := m.refreshLocked(); err != nil {
		return err
	}
	m.state.Phase, m.state.Mode = "stopped", "stopped"
	return nil
}

// Once admitted, loss of the caller does not undo or cancel a revocation.
func (m *Manager) stop(ctx context.Context, id, reason string, persist func() error) (wire.Counts, error) {
	return m.stopAttempt(ctx, id, reason, persist, "", nil)
}

func (m *Manager) stopAttempt(ctx context.Context, id, reason string, persist func() error, operation string, expected *uint64) (wire.Counts, error) {
	return m.stopAttemptChecked(ctx, id, reason, persist, operation, expected, nil)
}

func (m *Manager) stopAttemptChecked(ctx context.Context, id, reason string, persist func() error, operation string, expected *uint64, configBase *gateConfigBase) (wire.Counts, error) {
	watch, inherited := ctx.Value(stopWatchdogKey{}).(*stopWatchdog)
	var login *activeLoginOp
	idle, relayIdle := ctx.Value(relayIdleStopKey{}).(relayIdleStop)
	if relayIdle {
		watch = idle.owner.armIdle(idle.binding.AuthGeneration, time.Now().Add(HardExitWatchdog))
		if watch == nil {
			return wire.Counts{}, ErrGeneration
		}
	}
	if operation != "" {
		login, watch = m.prearmLoginCancel(operation)
	} else if watch == nil {
		watch = m.armStop()
	}
	admitted := false
	defer func() {
		if !admitted && !inherited {
			watch.confirm()
		}
	}()
	m.mu.Lock()
	if !m.ownsRelayIdleLocked(ctx) {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if configBase != nil {
		if m.stopping != 0 {
			m.mu.Unlock()
			return wire.Counts{}, ErrGeneration
		}
		if err := m.checkGateConfigBaseLocked(configBase); err != nil {
			m.mu.Unlock()
			return wire.Counts{}, err
		}
	}
	if expected != nil && *expected != m.state.AuthGeneration {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if operation != "" && (login == nil || m.activeLogin.Load() != login) {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	m.cancelRetryLocked(true)
	m.stopping++
	scope := ""
	switch reason {
	case "manual", "lockdown", "logout":
		scope = reason
	case "disabled_inbound":
		scope = "inbound"
		reason = "disabled"
	}
	if scope != "" {
		defer m.enterEnclosingStopLocked()()
	}
	if m.pending != nil {
		m.pending()
	}
	m.mu.Unlock()
	m.serial.Lock()
	defer m.serial.Unlock()
	defer func() { m.mu.Lock(); m.stopping--; m.mu.Unlock() }()
	m.mu.Lock()
	c := m.child
	if !m.ownsRelayIdleLocked(ctx) {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if c != watch.proof.Original && c != nil {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if configBase != nil {
		if err := m.checkGateConfigBaseLocked(configBase); err != nil {
			m.mu.Unlock()
			return wire.Counts{}, err
		}
	}
	if expected != nil && *expected != m.state.AuthGeneration {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if login != nil && m.activeLogin.Load() != login {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	// An unconfirmed exit closes admission. An explicit stop may still
	// persist its barrier and retry reaping the child it retained.
	retryStop := m.closed && reason != "shutdown"
	if retryStop && (scope == "" || m.ingress.disk.Pending == "" || c == nil) {
		m.mu.Unlock()
		return wire.Counts{}, ErrStopped
	}
	if reason == "logout" && c == nil {
		m.mu.Unlock()
		return wire.Counts{}, ErrLogout
	}
	if reason == "shutdown" && c == nil {
		m.mu.Unlock()
		return wire.Counts{}, nil
	}
	admitted = true
	watch.admitted.Store(true)
	p := watch.proof
	old := m.state
	err := m.allocateLocked()
	m.state.RequestID = id
	m.state.Desired = wire.Capabilities{}
	hash, _ := wire.PolicyDigest(wire.Policy{Outbound: wire.Outbound{PolicyMode: "allowlist", AllowedPeers: []string{}, Aliases: map[string]string{}}, Inbound: wire.Inbound{GlobalSourceFilter: wire.SourceFilter{State: "empty_deny_all"}}})
	r := wire.RevokeRequest{AuthGeneration: m.state.AuthGeneration, PolicyHash: hash, Terminate: true, RemovePeers: []string{}, RemoveLeaseIDs: []string{}}
	end := p.Deadline
	done := m.fenceLocked(r)
	m.cancelFrozenInboundWorkLocked(end)
	oldGates := m.gates
	m.gates = nil
	m.publishGateProjectionLocked(nil, 0)
	if oldGates != nil {
		go oldGates.Reset()
	}
	var revocation <-chan revokeResult
	if err == nil && reason != "expired" && !retryStop {
		revocation = m.startRevoke(c, r, old, done, end, watch)
	}
	var serviceStopOwner *serviceStop
	var at time.Time
	if scope != "" {
		m.waitServiceFirstWriteLocked()
		at, _ = ctx.Value(stopTimeKey{}).(time.Time)
		if at.IsZero() {
			at = m.clock.stopUTC()
		}
		var e error
		if serviceStopOwner, e = m.beginStopTakeoverLocked(scope, allApprovals, reason == "logout", true, at); e != nil {
			err = e
		}
	}
	if scope == "lockdown" || scope == "manual" || scope == "logout" {
		var e error
		if scope == "lockdown" {
			e = m.disk.SetLockdown(scope, at)
		} else {
			e = m.disk.SetManualStop(store.RingStop{Active: true, Reason: scope, RecordedAt: at})
		}
		if e != nil {
			m.ingress.fault = true
			err = e
		}
	}
	if persist != nil {
		if e := persist(); e != nil {
			if scope != "" {
				m.ingress.fault = true
			}
			err = e
		}
	}
	if err == nil {
		err = m.refreshLocked()
	}
	if err != nil {
		m.state.Lockdown.Active = true
	}
	m.mu.Unlock()
	var result revokeResult
	if revocation != nil {
		result = <-revocation
	}
	if err != nil {
		_ = m.abortUntil(c, end)
		if reason == "lockdown" {
			return wire.Counts{}, &store.RingStateError{Code: "lockdown_not_durable", Err: err}
		}
		return wire.Counts{}, err
	}
	p.Owner, p.Durable = serviceStopOwner, true
	if retryStop {
		// The previous abort closed the child's transport.
		if m.abortUntil(c, end) != nil {
			return wire.Counts{}, ErrUnconfirmed
		}
		c = nil
	}
	// The plugin autonomously exits on the last bit's deadline. Its
	// verified exit replaces the RPC acknowledgement at that boundary.
	var counts wire.Counts
	var proof wire.RelayRevocation
	if reason == "expired" && c != nil {
		err = c.reapUntil(false, end)
		if err == nil {
			c = nil
		}
	}
	if revocation != nil {
		counts, proof, err = result.counts, result.proof, result.err
	} else if err == nil {
		counts, proof, err = m.revoke(c, r, old, done, end)
	}
	if err != nil {
		if old.Effective.Relay {
			m.mu.Lock()
			m.lastRelayStatus = RingRelayStatus{Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof)}
			m.mu.Unlock()
		}
		p.Cause = ErrUnconfirmed
		return counts, m.abortDurableStop(p, watch)
	}
	p.LeaseRevoked, p.PrepareRevoked = true, true
	watch.confirm()
	if reason == "logout" {
		if c == nil {
			err = ErrLogout
		} else {
			m.mu.Lock()
			m.state.Phase = "auth_logout"
			m.mu.Unlock()
			var reapErr error
			err, reapErr = m.logoutChild(c, r.AuthGeneration, old.Binding, end)
			if reapErr != nil {
				p.Cause = errors.Join(ErrUnconfirmed, err)
				return counts, m.abortDurableStop(p, watch)
			}
		}
	} else if c != nil {
		shutdown, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
		if deadline, ok := ctx.Deadline(); ok && reason == "shutdown" && deadline.Before(end) {
			cancel()
			shutdown, cancel = context.WithDeadline(context.Background(), deadline)
		}
		ack, err := bounded(shutdown, func() (wire.ShutdownResponse, error) {
			return c.Shutdown(shutdown, r.AuthGeneration, wire.ShutdownRequest{ReasonCode: reason})
		})
		cancel()
		if err != nil || !ack.Closing || c.reapUntil(false, end) != nil {
			p.Cause = ErrUnconfirmed
			return counts, m.abortDurableStop(p, watch)
		}
	}
	m.mu.Lock()
	oldRelay, oldRelayCancel := m.relay, m.relayCancel
	var relayBinding RelayBinding
	if oldRelay != nil {
		relayBinding = oldRelay.Status().RelayBinding
		oldRelay.Finish(proof, nil)
	}
	m.relay, m.relayCancel = nil, nil
	m.clearRelayOwnersLocked()
	if old.Effective.Relay {
		m.lastRelayStatus = RingRelayStatus{
			RelayBinding: relayBinding,
			Effective:    new(false), Bound: new(false), Active: new(false), Authorized: new(false),
			Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
		}
	}
	// ErrLogout leaves the durable local stop in force after a verified exit.
	p.Cause = err
	p.Reaped = p.Original != nil && p.Original.reaped()
	err = m.completeStopLocked(p)
	m.setChildLocked(nil)
	m.bounds = nil
	m.active = nil
	m.stopBackgroundProbesLocked()
	m.state.Desired = wire.Capabilities{}
	m.state = RingAuthorizationState{RingAuthorizationState: m.state.RingAuthorizationState, Phase: "stopped", Mode: "stopped", RequestID: id, PolicyHash: hash, PolicyGeneration: map[string]uint64{}}
	m.confirmGateInstanceExitLocked()
	m.mu.Unlock()
	m.cancelDiagnostics(reason)
	if m.observe != nil {
		m.observe.MarkPluginDisconnected(reason)
	}
	if m.logs != nil {
		m.logs.Append("info", "ring stopped: "+reason)
	}
	if oldRelayCancel != nil {
		oldRelayCancel()
	}
	return counts, err
}

func (m *Manager) Shutdown(ctx context.Context) error {
	watch := m.armStop()
	m.mu.Lock()
	m.closed = true
	m.stopWakeMonitor()
	m.cancelRetryLocked(true)
	if m.windowTimer != nil {
		m.windowTimer.Stop()
	}
	retryDone := m.retryDone
	replaced := m.child != nil && m.child != watch.proof.Original
	m.mu.Unlock()
	if replaced {
		watch.confirm()
		watch = m.armStop()
	}
	_, err := m.stop(context.WithValue(ctx, stopWatchdogKey{}, watch), wire.NewID(), "shutdown", nil)
	if !watch.admitted.Load() {
		watch.confirm()
	}
	if retryDone != nil {
		<-retryDone
	}
	m.waitWakeMonitor()
	m.ingress.workers.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.child != nil {
		return ErrUnconfirmed
	}
	return errors.Join(err, m.disk.Close())
}
