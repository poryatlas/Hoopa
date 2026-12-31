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
			return old.LeaseID == l.LeaseID && old.GateName == l.GateName && old.Target == l.Target && old.ListenPort == l.ListenPort && sourceFiltersEqual(old.SourceFilters, l.SourceFilters) && l.LeaseRevision >= old.LeaseRevision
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
	m.state.CommitPermit = nil
	m.state.Phase = "revoking"
	m.state.LoginOperationID = ""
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
	for s := range m.streams {
		if r.Keep.Outbound && !slices.Contains(r.RemovePeers, s.peer) && len(s.ends) == 2 {
			s.generation = r.AuthGeneration
			continue
		}
		delete(m.streams, s)
		s.cancel()
		for _, end := range s.ends {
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

// abort is called with serial held and leaves no grant to roll back to.
func (m *Manager) abort(c *child) error {
	m.mu.Lock()
	done := m.fenceLocked(wire.RevokeRequest{})
	oldGates := m.gates
	m.gates = nil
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
	ctx, cancel := context.WithTimeout(context.Background(), HardExitWatchdog)
	defer cancel()
	var err error
	if c != nil {
		err = c.reap(true)
	}
	select {
	case e := <-done:
		err = errors.Join(err, e)
	case <-ctx.Done():
		err = ErrUnconfirmed
	}
	m.mu.Lock()
	if err == nil {
		m.child = nil
		m.state.InstanceID = ""
		m.state.PluginPID = 0
	} else {
		m.cancelRetryLocked(true)
		m.state.Lockdown.Active = true
		m.closed = true
	}
	m.mu.Unlock()
	return err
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
		lock, err := m.paths.LockConfigReadOnly(ctx)
		if err != nil {
			return err
		}
		defer lock.Close()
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
	if v.Relay {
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
	if needRelay {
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
		return m.applyCore(ctx, id, expected, req, bounds, change, nil, nil, nil)
	}

	relayCtx, relayCancel := context.WithCancel(life)
	var committed bool
	var coord *RelayCoordinator
	opts := RelayOptions{
		Binding:       RelayBinding{InstanceID: c.id, AuthGeneration: req.AuthGeneration, ServiceGeneration: serviceGen, UDPPort: *req.Policy.Relay.UDPPort},
		Reserved:      reservedRelay,
		GrantVerified: true,
		GrantFresh:    true,
		Monitor:       m.sleepMonitor,
		Seal:          func() { m.sealForRelay(c) },
		Revoke: func(rctx context.Context, b RelayBinding) (wire.RevokeResponse, error) {
			return m.revokeRelayFromCoordinator(rctx, b)
		},
		ForceReap: func(b RelayBinding) { m.forceReapRelay(b) },
		OnWake:    func() { m.handleWake() },
		Bind: func(bindCtx context.Context, _ RelayBinding) error {
			merged, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(bindCtx, cancel)
			defer stop()
			err := m.applyCore(merged, id, expected, req, bounds, change, coord, relayCancel, &committed)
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
		opts.OnIdle = m.handleRelayIdle
	}
	coord = NewRelayCoordinator(opts)
	if err := coord.Enable(relayCtx); err != nil {
		relayCancel()
		return err
	}
	return nil
}

func (m *Manager) applyCore(ctx context.Context, id string, expected uint64, req wire.PrepareRequest, bounds map[string]EffectiveDeadline, change policyChange, newRelay *RelayCoordinator, newRelayCancel context.CancelFunc, committed *bool) error {
	m.serial.Lock()
	m.mu.Lock()
	c := m.child
	v := vector(req.Policy)
	err := m.checkLocked(expected, v, change.explicit)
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
	if err == nil {
		err = m.allocateLocked()
	}
	if err != nil {
		m.mu.Unlock()
		if errors.Is(err, ErrLockdown) || errors.Is(err, ErrClockUntrusted) {
			_ = m.abort(c)
		}
		m.serial.Unlock()
		return err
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
	r := intersection(old, req)
	if m.pending != nil && !change.reduction {
		r.Keep = wire.Capabilities{}
	}
	end := time.Now().Add(HardExitWatchdog)
	done := m.fenceLocked(r)
	m.state.RequestID, m.state.Desired, m.state.PolicyHash = id, v, req.PolicyHash
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	m.pending = cancel
	// Persist withdrawn bits independently. A failed replacement never
	// re-enables them following a restart.
	for name, removed := range map[string]bool{
		"outbound": old.Effective.Outbound && !v.Outbound,
		"inbound":  old.Effective.Inbound && !v.Inbound,
		"relay":    old.Effective.Relay && !v.Relay,
	} {
		stop, requested := change.stops[name]
		if requested || removed && !change.reduction {
			if !requested {
				stop = store.RingStop{Active: true, Reason: "disabled", RecordedAt: time.Now().UTC()}
			}
			err = m.disk.SetCapabilityStop(name, stop)
			if err != nil {
				break
			}
		}
	}
	m.mu.Unlock()
	if err != nil {
		m.mu.Lock()
		m.state.Lockdown.Active = true
		m.mu.Unlock()
		_ = m.abort(c)
		m.serial.Unlock()
		return ErrLockdown
	}
	_, proof, err := m.revoke(c, r, old, done, end)
	if err != nil {
		if old.Effective.Relay && !r.Keep.Relay {
			m.mu.Lock()
			m.lastRelayStatus = RingRelayStatus{Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof)}
			m.mu.Unlock()
		}
		_ = m.abort(c)
		m.serial.Unlock()
		return ErrUnconfirmed
	}
	var oldRelay *RelayCoordinator
	var oldRelayCancel context.CancelFunc
	m.mu.Lock()
	if old.Effective.Relay && !r.Keep.Relay {
		oldRelay, oldRelayCancel = m.relay, m.relayCancel
		m.relay, m.relayCancel = nil, nil
		m.lastRelayStatus = RingRelayStatus{
			Effective: new(false), Bound: new(false), Active: new(false), Authorized: new(false),
			Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
		}
	}
	m.state.Phase = "starting"
	m.mu.Unlock()
	if oldRelay != nil {
		oldRelay.Finish(proof, nil)
	}
	if oldRelayCancel != nil {
		oldRelayCancel()
	}
	m.serial.Unlock()

	ready, err := bounded(ctx, func() (wire.PrepareResponse, error) { return c.PolicyPrepare(ctx, req) })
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
	if err == nil {
		// Cleanup evidence only. Never persist a usable permit or policy.
		err = m.root.WriteJSONAtomic("ring/commit_intent.json", map[string]any{"instance_id": c.id, "auth_generation": req.AuthGeneration, "policy_hash": req.PolicyHash})
	}
	var permit wire.CommitPermit
	if err == nil {
		permit, err = m.issuePermitLocked(c, req, bounds)
	}
	m.mu.Unlock()
	if err != nil {
		_ = m.abort(c)
		m.serial.Unlock()
		return err
	}
	if committed != nil {
		*committed = true
	}
	m.serial.Unlock()

	commitCtx, stopCommit := context.WithTimeout(ctx, time.Duration(permit.TTLMS)*time.Millisecond)
	ack, err := bounded(commitCtx, func() (wire.CommitResponse, error) {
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
	var oldGates, syncGates *GateRegistry
	var syncRelay *RelayCoordinator
	var gateBounds GateBounds
	var gateReserved []uint16
	m.serial.Lock()
	m.mu.Lock()
	if !m.currentLocked(c, req.AuthGeneration) {
		m.mu.Unlock()
		m.serial.Unlock()
		return ErrGeneration
	}
	if err != nil || ctx.Err() != nil || c.exited() || !validStatus(status, v) {
		m.mu.Unlock()
		_ = m.abort(c)
		m.serial.Unlock()
		return ErrUnconfirmed
	}
	err = m.checkLocked(req.AuthGeneration, v, change.explicit)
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
		_ = m.abort(c)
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
		if err := m.releaseLocked(v); err != nil {
			m.mu.Unlock()
			_ = m.abort(c)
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
	m.pending = nil
	m.cancelRetryLocked(true)
	m.syncBackgroundProbesLocked(c.life)
	if newRelay != nil {
		m.relay, m.relayCancel = newRelay, newRelayCancel
	} else if v.Relay && m.relay != nil {
		syncRelay = m.relay
	}
	if !v.Inbound {
		oldGates = m.gates
		m.gates = nil
	} else if !change.fromGate {
		gateBounds = m.gateBoundsLocked()
		needFreshGates := m.gates == nil || (len(old.Inbound.ActiveLeases) > 0 && len(req.Policy.Inbound.ActiveLeases) == 0)
		cfg := store.DefaultRingConfig()
		if m.active != nil {
			cfg = m.active.config
		}
		// Build non-Gate reserved PortReservationInput directly from locked fields
		// so GateRegistry.reserved never absorbs live Gate listen ports.
		var ports PortReservationInput
		if m.portReservations != nil {
			ports = m.portReservations()
		}
		defaults := store.DefaultConfig()
		if ports.ControlAPIPort == 0 {
			ports.ControlAPIPort = defaultPort(defaults.Daemon.Listen)
		}
		if ports.MihomoControllerPort == 0 {
			ports.MihomoControllerPort = defaultPort(defaults.Core.ControllerListen)
		}
		ports.NodeUDPPort = cfg.Node.UDPPort
		ports.RelayPort = cfg.Relay.Port
		if m.child != nil && m.child.node.UDPPort != 0 {
			ports.Reserved = append(ports.Reserved, m.child.node.UDPPort)
		}
		if m.state.Relay.UDPPort != nil && *m.state.Relay.UDPPort != 0 {
			ports.Reserved = append(ports.Reserved, *m.state.Relay.UDPPort)
		}
		if needFreshGates {
			oldGates = m.gates
			inCfg := m.currentInboundConfigLocked(req.Policy)
			if reg, regErr := NewGateRegistry(GateOptions{
				Config:     inCfg,
				Bounds:     gateBounds,
				Ports:      ports,
				Generation: req.AuthGeneration,
				Clock:      m.clock.clock,
				Publish:    m.PublishGates,
				OnExpiring: m.handleGateExpiring,
				OnExpired:  m.handleGateExpired,
			}); regErr == nil {
				m.gates = reg
			}
		} else {
			syncGates = m.gates
			gateReserved = ComputeDeniedTargets(ports)
		}
	}
	m.mu.Unlock()
	m.serial.Unlock()
	if oldGates != nil {
		// Never acquire GateRegistry.mu while holding m.serial or from
		// inside a GateRegistry.publish -> PublishGates callback.
		go oldGates.Reset()
	}
	if syncGates != nil {
		syncGates.Sync(req.AuthGeneration, gateBounds, gateReserved)
	}
	if syncRelay != nil {
		syncRelay.SetAuthGeneration(req.AuthGeneration)
	}
	if m.logs != nil {
		m.logs.Append("info", "ring policy committed")
	}
	return nil
}

// revokeRelayFromCoordinator runs when the pre-sleep barrier or monitor loss
// triggers RelayCoordinator.Revoke directly. It revokes admission via the
// authenticated plugin IPC and returns the 3-way RelayRevocation receipt.
func (m *Manager) revokeRelayFromCoordinator(ctx context.Context, b RelayBinding) (wire.RevokeResponse, error) {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	c := m.child
	if c == nil || c.id != b.InstanceID {
		last := m.lastRelayStatus.clone()
		m.mu.Unlock()
		if last.InstanceID == b.InstanceID && last.ServiceGeneration == b.ServiceGeneration &&
			last.Revocation.SessionsZero != nil && *last.Revocation.SessionsZero &&
			last.Revocation.PrefsCleared != nil && *last.Revocation.PrefsCleared &&
			last.Revocation.UDPReleased != nil && *last.Revocation.UDPReleased {
			return wire.RevokeResponse{RelayRevocation: last.Revocation}, nil
		}
		return wire.RevokeResponse{}, ErrUnconfirmed
	}
	if err := m.allocateLocked(); err != nil {
		m.mu.Unlock()
		return wire.RevokeResponse{}, err
	}
	hash, _ := wire.PolicyDigest(wire.Policy{Outbound: wire.Outbound{PolicyMode: "allowlist", AllowedPeers: []string{}, Aliases: map[string]string{}}, Inbound: wire.Inbound{GlobalSourceFilter: wire.SourceFilter{State: "empty_deny_all"}}})
	r := wire.RevokeRequest{AuthGeneration: m.state.AuthGeneration, PolicyHash: hash, Terminate: true, RemovePeers: []string{}, RemoveLeaseIDs: []string{}}
	end := time.Now().Add(HardExitWatchdog)
	if dl, ok := ctx.Deadline(); ok && dl.Before(end) {
		end = dl
	}
	done := m.fenceLocked(r)
	m.state.Desired = wire.Capabilities{}
	oldGates := m.gates
	m.gates = nil
	m.mu.Unlock()
	if oldGates != nil {
		// Never acquire GateRegistry.mu while holding m.serial or from
		// inside a GateRegistry.publish -> PublishGates callback.
		go oldGates.Reset()
	}
	rpcCtx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	ack, err := bounded(rpcCtx, func() (wire.RevokeResponse, error) { return c.PolicyRevoke(rpcCtx, r) })
	if err == nil {
		select {
		case e := <-done:
			err = e
		case <-rpcCtx.Done():
			err = rpcCtx.Err()
		}
	}
	yes := func(v *bool) bool { return v != nil && *v }
	proof := ack.RelayRevocation
	confirmed := err == nil && ack.PolicyHash == r.PolicyHash && !ack.Effective.Relay && ack.Bindings.RelayUDPPort == nil &&
		yes(proof.SessionsZero) && yes(proof.PrefsCleared) && yes(proof.UDPReleased)
	m.mu.Lock()
	m.lastRelayStatus = RingRelayStatus{
		RelayBinding: b, Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
	}
	if confirmed {
		m.lastRelayStatus.Effective, m.lastRelayStatus.Bound, m.lastRelayStatus.Active, m.lastRelayStatus.Authorized = new(false), new(false), new(false), new(false)
		m.relay, m.relayCancel = nil, nil
	}
	m.mu.Unlock()
	if !confirmed {
		return ack, ErrUnconfirmed
	}
	// Cleanly exit plugin before suspend so zero sockets remain open.
	if c != nil {
		shutdownCtx, scancel := context.WithDeadline(context.Background(), end)
		_, _ = bounded(shutdownCtx, func() (wire.ShutdownResponse, error) {
			return c.Shutdown(shutdownCtx, r.AuthGeneration, wire.ShutdownRequest{ReasonCode: "pre_sleep"})
		})
		scancel()
		_ = c.reap(false)
		m.mu.Lock()
		if m.child == c {
			m.child = nil
			m.bounds = nil
			m.active = nil
			m.state = RingAuthorizationState{RingAuthorizationState: m.state.RingAuthorizationState, Phase: "stopped", Mode: "stopped", StopReason: "pre_sleep", PolicyHash: hash, PolicyGeneration: map[string]uint64{}}
		}
		m.mu.Unlock()
	}
	return ack, nil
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
	return m.stop(ctx, id, "manual", func() error {
		return m.disk.SetManualStop(store.RingStop{Active: true, Reason: "manual", RecordedAt: time.Now().UTC()})
	})
}

func (m *Manager) Lockdown(ctx context.Context, id string) (wire.Counts, error) {
	return m.stop(ctx, id, "lockdown", func() error { return m.disk.SetLockdown("lockdown", time.Now()) })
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
	if err := m.allocateLocked(); err != nil {
		return err
	}
	m.state.RequestID = id
	if err := m.disk.Unlock(time.Now()); err != nil {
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
	m.mu.Lock()
	if expected != nil && *expected != m.state.AuthGeneration {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if operation != "" && (m.child == nil || m.state.LoginOperationID != operation || m.child.enrollment == nil) {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	m.cancelRetryLocked(true)
	m.stopping++
	if m.pending != nil {
		m.pending()
	}
	m.mu.Unlock()
	m.serial.Lock()
	defer m.serial.Unlock()
	defer func() { m.mu.Lock(); m.stopping--; m.mu.Unlock() }()
	m.mu.Lock()
	c := m.child
	if expected != nil && *expected != m.state.AuthGeneration {
		m.mu.Unlock()
		return wire.Counts{}, ErrGeneration
	}
	if m.closed && reason != "shutdown" {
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
	old := m.state
	err := m.allocateLocked()
	m.state.RequestID = id
	m.state.Desired = wire.Capabilities{}
	hash, _ := wire.PolicyDigest(wire.Policy{Outbound: wire.Outbound{PolicyMode: "allowlist", AllowedPeers: []string{}, Aliases: map[string]string{}}, Inbound: wire.Inbound{GlobalSourceFilter: wire.SourceFilter{State: "empty_deny_all"}}})
	r := wire.RevokeRequest{AuthGeneration: m.state.AuthGeneration, PolicyHash: hash, Terminate: true, RemovePeers: []string{}, RemoveLeaseIDs: []string{}}
	end := time.Now().Add(HardExitWatchdog)
	done := m.fenceLocked(r)
	if persist != nil {
		if e := persist(); e != nil {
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
	if err != nil {
		_ = m.abort(c)
		if reason == "lockdown" {
			return wire.Counts{}, &store.RingStateError{Code: "lockdown_not_durable", Err: err}
		}
		return wire.Counts{}, err
	}
	// The plugin autonomously exits on the last bit's deadline. Its
	// verified exit replaces the RPC acknowledgement at that boundary.
	var counts wire.Counts
	var proof wire.RelayRevocation
	if reason == "expired" && c != nil {
		err = c.reap(false)
		if err == nil {
			c = nil
		}
	}
	if err == nil {
		counts, proof, err = m.revoke(c, r, old, done, end)
	}
	if err != nil {
		if old.Effective.Relay {
			m.mu.Lock()
			m.lastRelayStatus = RingRelayStatus{Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof)}
			m.mu.Unlock()
		}
		_ = m.abort(c)
		return counts, ErrUnconfirmed
	}
	if reason == "logout" {
		m.mu.Lock()
		m.state.Phase = "auth_logout"
		m.mu.Unlock()
		err = m.logoutChild(c, r.AuthGeneration, old.Binding)
		if errors.Is(err, ErrUnconfirmed) {
			return counts, err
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
		if err != nil || !ack.Closing || c.reap(false) != nil {
			_ = m.abort(c)
			return counts, ErrUnconfirmed
		}
	}
	m.mu.Lock()
	oldGates := m.gates
	m.gates = nil
	oldRelay, oldRelayCancel := m.relay, m.relayCancel
	m.relay, m.relayCancel = nil, nil
	if old.Effective.Relay {
		m.lastRelayStatus = RingRelayStatus{
			Effective: new(false), Bound: new(false), Active: new(false), Authorized: new(false),
			Freshness: "unknown", Coverage: "unknown", Revocation: cloneProof(proof),
		}
	}
	m.child = nil
	m.bounds = nil
	m.active = nil
	m.stopBackgroundProbesLocked()
	m.state.Desired = wire.Capabilities{}
	m.state = RingAuthorizationState{RingAuthorizationState: m.state.RingAuthorizationState, Phase: "stopped", Mode: "stopped", RequestID: id, PolicyHash: hash, PolicyGeneration: map[string]uint64{}}
	m.mu.Unlock()
	m.cancelDiagnostics(reason)
	if m.observe != nil {
		m.observe.MarkPluginDisconnected(reason)
	}
	if m.logs != nil {
		m.logs.Append("info", "ring stopped: "+reason)
	}
	if oldGates != nil {
		// Never acquire GateRegistry.mu while holding m.serial or from
		// inside a GateRegistry.publish -> PublishGates callback.
		go oldGates.Reset()
	}
	if oldRelay != nil {
		oldRelay.Finish(proof, nil)
	}
	if oldRelayCancel != nil {
		oldRelayCancel()
	}
	return counts, err
}

func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	m.cancelRetryLocked(true)
	if m.windowTimer != nil {
		m.windowTimer.Stop()
	}
	retryDone := m.retryDone
	m.mu.Unlock()
	_, err := m.stop(ctx, wire.NewID(), "shutdown", nil)
	if retryDone != nil {
		<-retryDone
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.child != nil {
		return ErrUnconfirmed
	}
	return errors.Join(err, m.disk.Close())
}
