package ring

import (
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

var (
	ErrNeedsLogin = errors.New("needs_login")
	ErrLogout     = errors.New("logout_unconfirmed")
)

func validLabControl(raw, ca string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	_, err = store.ParseLoopbackAddrPort(u.Host)
	return err == nil && x509.NewCertPool().AppendCertsFromPEM([]byte(ca))
}

type enrollment struct {
	config  store.RingConfiguration
	policy  wire.Policy
	expires time.Time
	change  policyChange
	// Never expose an unconfirmed identity via the public authorization state.
	candidate            store.RingTailnetBinding
	confirmationRequired bool
}

type LoginRequest struct {
	ID             string
	Expected       uint64
	AuthKey        string
	ConfirmTailnet string
	OperationID    string
}

type LoginResult struct {
	AuthGeneration       uint64     `json:"auth_generation"`
	ConfirmationRequired bool       `json:"confirmation_required"`
	TailnetID            string     `json:"tailnet_id,omitempty"`
	MagicDNSSuffix       string     `json:"magic_dns_suffix,omitempty"`
	ID                   string     `json:"operation_id"`
	State                string     `json:"state"`
	Expires              *time.Time `json:"expires_at"`
	URL                  string     `json:"auth_url,omitempty"`
}

// Up is the low-level explicit enrollment entry point.
func (m *Manager) Up(ctx context.Context, id string, g uint64, cfg store.RingConfiguration, p wire.Policy) error {
	return m.up(ctx, id, g, cfg, p, policyChange{explicit: true})
}

func (m *Manager) up(ctx context.Context, id string, g uint64, cfg store.RingConfiguration, p wire.Policy, change policyChange) error {
	if _, err := Preflight(g+1, p); err != nil {
		return err
	}
	if _, err := m.deadlines(p); err != nil {
		return err
	}
	if _, err := m.LegacyExposure(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	if err := m.checkLocked(g, vector(p), change.explicit); err != nil {
		m.mu.Unlock()
		return err
	}
	c := m.child
	if c != nil && m.state.Phase != "ready" {
		m.mu.Unlock()
		return ErrInUse
	}
	m.mu.Unlock()
	if c != nil {
		if c.node.Hostname != cfg.Node.Hostname || c.node.UDPPort != cfg.Node.UDPPort || cfg.Node.TailnetID != "" && c.node.TailnetID != cfg.Node.TailnetID || cfg.Node.MagicDNSSuffix != "" && c.node.MagicDNSSuffix != cfg.Node.MagicDNSSuffix {
			return ErrIdentity
		}
		return m.apply(ctx, id, g, p, change)
	}
	if err := m.start(ctx, g, cfg.Node, p.Deadline, change.explicit); err != nil {
		return err
	}
	g++
	m.mu.Lock()
	c = m.child
	if c == nil || m.state.AuthGeneration != g || m.stopping > 0 {
		m.mu.Unlock()
		return ErrGeneration
	}
	e := &enrollment{config: cfg, policy: p, change: change, expires: time.UnixMilli(int64(min(p.Deadline.NotAfterUnixMS, p.Deadline.IssuedAtUnixMS+300000))).UTC()}
	c.enrollment = e
	m.state.Phase = "starting"
	m.state.Desired = vector(p)
	m.mu.Unlock()
	err := m.confirm(ctx, c, g, e, id, "")
	if err != nil && !errors.Is(err, ErrNeedsLogin) {
		m.abandon(c, g)
	}
	return err
}

func (m *Manager) abandon(c *child, g uint64) {
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	if m.child != c || m.state.AuthGeneration != g || m.stopping > 0 {
		m.mu.Unlock()
		return
	}
	_ = m.allocateLocked()
	m.mu.Unlock()
	_ = m.abort(c)
}

// Wait only for an authenticated observation of this exact enrollment.
// The URL and key are never stored alongside the grant or identity.
func (m *Manager) confirm(ctx context.Context, c *child, g uint64, e *enrollment, id, confirm string) error {
	poll, cancel := context.WithDeadline(ctx, minTime(e.expires, time.Now().Add(6*time.Second)))
	defer cancel()
	// The loopback test controller can finish first enrollment while
	// tsnet still reports a transient NeedsLogin. Do not initiate a
	// second interactive login while that registration is in flight.
	waitForLab := time.Now().Add(5 * time.Second)
	for {
		st, err := c.Status(poll, g, true)
		if err != nil {
			return err
		}
		m.mu.Lock()
		if m.child != c || m.state.AuthGeneration != g || m.stopping > 0 || c.enrollment != e {
			m.mu.Unlock()
			return ErrGeneration
		}
		m.state.IdentityAndDirectory.BackendState = st.BackendState
		pending := m.labURL != "" && c.node.TailnetID != "" && isNeedsLoginBackendState(st.BackendState) && time.Now().Before(waitForLab)
		if isNeedsLoginBackendState(st.BackendState) && !pending {
			m.state.Phase = "needs_login"
			m.mu.Unlock()
			return ErrNeedsLogin
		}
		if st.BackendState == "needs_confirmation" || isRunningBackendState(st.BackendState) {
			b := store.RingTailnetBinding{StableID: st.SelfStableID, NodeKeyHash: st.NodeKeyHash, TailnetID: st.TailnetID, MagicDNSSuffix: st.MagicDNSSuffix, IdentityMode: c.node.IdentityMode}
			if !b.Valid() || c.node.MagicDNSSuffix != "" && c.node.MagicDNSSuffix != b.MagicDNSSuffix ||
				!time.Now().Before(e.expires) || e.candidate.TailnetID != "" && e.candidate != b {
				m.mu.Unlock()
				return ErrIdentity
			}
			if st.BackendState == "needs_confirmation" {
				if confirm != "" || c.node.TailnetID != "" || m.state.Binding.TailnetID != "" ||
					st.IdentityMatch == nil || *st.IdentityMatch || st.LoginRequired || st.Effective != (wire.Capabilities{}) ||
					st.KeyExpiryAtUnixMS != nil && *st.KeyExpiryAtUnixMS <= uint64(time.Now().UnixMilli()) {
					m.mu.Unlock()
					return ErrIdentity
				}
				e.candidate, e.confirmationRequired = b, true
				m.state.Phase = "needs_confirmation"
				m.mu.Unlock()
				return ErrNeedsLogin
			}
			// A plugin reporting Running cannot authorize its own first binding.
			if !validStatus(st, wire.Capabilities{}) || c.node.TailnetID == "" && confirm == "" ||
				confirm != "" && b.TailnetID != confirm || c.node.TailnetID != "" && c.node.TailnetID != b.TailnetID {
				m.mu.Unlock()
				return ErrIdentity
			}
			m.mu.Unlock()
			return m.finishEnrollment(ctx, c, g, e, id, st, b)
		}
		m.mu.Unlock()
		if !pending && !isStartingBackendState(st.BackendState) {
			return ErrIdentity
		}
		select {
		case <-poll.Done():
			return poll.Err()
		case <-c.done:
			return ErrStopped
		case <-time.After(80 * time.Millisecond):
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (m *Manager) enrollmentConfig(ctx context.Context, e *enrollment) (*store.ConfigLock, error) {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return nil, err
	}
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil || !reflect.DeepEqual(cfg, e.config) {
		lock.Close()
		return nil, ErrValidation
	}
	return lock, nil
}

func (m *Manager) finishEnrollment(ctx context.Context, c *child, g uint64, e *enrollment, id string, st wire.StatusResponse, b store.RingTailnetBinding) error {
	lock, err := m.enrollmentConfig(ctx, e)
	if err != nil {
		return err
	}
	defer lock.Close()
	m.mu.Lock()
	if err := m.checkEnrollmentLocked(ctx, c, g, e); err != nil {
		m.mu.Unlock()
		return err
	}
	if !validStatus(st, wire.Capabilities{}) || m.disk.BindTailnet(b) != nil {
		m.mu.Unlock()
		return ErrIdentity
	}
	m.state.IdentityAndDirectory.TailnetID, m.state.IdentityAndDirectory.MagicDNSSuffix = b.TailnetID, b.MagicDNSSuffix
	if st.KeyExpiryAtUnixMS != nil {
		m.state.IdentityAndDirectory.KeyExpiryAt = time.UnixMilli(int64(*st.KeyExpiryAtUnixMS)).UTC()
	}
	m.state.Binding = b
	c.node.TailnetID, c.node.MagicDNSSuffix = b.TailnetID, b.MagicDNSSuffix
	m.mu.Unlock()
	return m.apply(ctx, id, g, e.policy, e.change)
}

func (m *Manager) checkEnrollmentLocked(ctx context.Context, c *child, g uint64, e *enrollment) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.child != c || c.enrollment != e || c.exited() || !time.Now().Before(e.expires) {
		return ErrStopped
	}
	return m.checkLocked(g, vector(e.policy), e.change.explicit)
}

func (m *Manager) pendingLoginLocked(e *enrollment) LoginResult {
	expires := e.expires
	result := LoginResult{ID: m.state.LoginOperationID, State: "pending", Expires: &expires,
		AuthGeneration: m.state.AuthGeneration, ConfirmationRequired: e.confirmationRequired}
	if m.state.Phase == "needs_confirmation" {
		result.State = "needs_confirmation"
		result.TailnetID, result.MagicDNSSuffix = e.candidate.TailnetID, e.candidate.MagicDNSSuffix
	}
	return result
}

// Login can start an unbound interactive enrollment, resume an outstanding
// request, or confirm the specific identity observed during that request.
func (m *Manager) Login(ctx context.Context, req LoginRequest) (LoginResult, error) {
	bare := req.AuthKey == "" && req.ConfirmTailnet == "" && req.OperationID == ""
	g := req.Expected
	m.mu.Lock()
	if bare && m.child == nil && (m.state.Phase == "stopped" || m.state.Phase == "blocked") {
		if err := m.checkLocked(g, wire.Capabilities{}, true); err != nil {
			m.mu.Unlock()
			return LoginResult{}, err
		}
		if m.state.Binding.TailnetID != "" {
			m.mu.Unlock()
			return LoginResult{}, ErrStopped
		}
		m.mu.Unlock()
		// Start with zero rights. Only confirmation may publish this grant.
		err := m.grantPolicy(ctx, ModeRequest{ID: req.ID, Expected: g, Up: true, firstLogin: true}, wire.Capabilities{}, "")
		if !errors.Is(err, ErrNeedsLogin) {
			if err == nil {
				err = ErrIdentity
			}
			return LoginResult{}, err
		}
		g++
		m.mu.Lock()
	}
	c := m.child
	if c == nil || c.enrollment == nil {
		m.mu.Unlock()
		return LoginResult{}, ErrStopped
	}
	e := c.enrollment
	if err := m.checkEnrollmentLocked(ctx, c, g, e); err != nil {
		m.mu.Unlock()
		return LoginResult{}, err
	}
	if req.OperationID != "" && (m.state.Phase != "needs_confirmation" || m.state.LoginOperationID != req.OperationID) {
		m.mu.Unlock()
		return LoginResult{}, ErrGeneration
	}
	if bare && (m.state.Phase == "needs_confirmation" || m.state.Phase == "auth_login") {
		result := m.pendingLoginLocked(e)
		m.mu.Unlock()
		return result, nil
	}
	confirming := m.state.Phase == "needs_confirmation"
	// A StableID alone can match a replacement attempt with a different
	// policy. Require the operation that produced the displayed candidate.
	if confirming && req.OperationID == "" {
		m.mu.Unlock()
		return LoginResult{}, wire.ErrInvalidRequest
	}
	if !confirming && m.state.Phase != "needs_login" {
		m.mu.Unlock()
		return LoginResult{}, ErrStopped
	}
	if confirming && (req.AuthKey != "" || req.ConfirmTailnet == "" || e.candidate.TailnetID != req.ConfirmTailnet) ||
		c.node.TailnetID == "" && req.ConfirmTailnet == "" && req.AuthKey != "" ||
		req.ConfirmTailnet != "" && c.node.TailnetID != "" && req.ConfirmTailnet != c.node.TailnetID {
		m.mu.Unlock()
		return LoginResult{}, ErrIdentity
	}
	m.state.Phase = "starting"
	m.mu.Unlock()
	op, err := m.loginRPC(ctx, c, g, e, req)
	if err != nil {
		m.abandon(c, g)
		return LoginResult{}, err
	}
	if op.OperationID == "" || confirming && !isRunningBackendState(op.BackendState) ||
		op.BackendState == "auth_login" && req.AuthKey == "" && op.AuthURL == "" ||
		op.BackendState != "auth_login" && op.BackendState != "needs_confirmation" && !isRunningBackendState(op.BackendState) {
		m.abandon(c, g)
		return LoginResult{}, ErrIdentity
	}
	m.mu.Lock()
	if m.child != c || m.state.AuthGeneration != g || m.stopping > 0 || c.enrollment != e {
		m.mu.Unlock()
		return LoginResult{}, ErrGeneration
	}
	if !confirming {
		m.state.LoginOperationID = op.OperationID
	}
	m.state.Phase = "auth_login"
	e.confirmationRequired = c.node.TailnetID == "" && req.ConfirmTailnet == ""
	result := m.pendingLoginLocked(e)
	m.mu.Unlock()
	if op.BackendState == "auth_login" {
		go m.awaitLogin(c, g, e, req.ID, req.ConfirmTailnet)
		result.URL = op.AuthURL
		return result, nil
	}
	err = m.confirm(ctx, c, g, e, req.ID, req.ConfirmTailnet)
	if errors.Is(err, ErrNeedsLogin) {
		m.mu.Lock()
		if m.child == c && m.state.AuthGeneration == g && c.enrollment == e && m.state.Phase == "needs_confirmation" {
			result = m.pendingLoginLocked(e)
			m.mu.Unlock()
			return result, nil
		}
		m.mu.Unlock()
	}
	if err != nil {
		m.abandon(c, g)
		return LoginResult{}, err
	}
	return LoginResult{ID: result.ID, State: "confirmed", AuthGeneration: g + 1}, nil
}

// Prevent a configuration change between checking the pending policy and
// asking the plugin to persist a confirmation. Recheck again before applying.
func (m *Manager) loginRPC(ctx context.Context, c *child, g uint64, e *enrollment, req LoginRequest) (wire.LoginResponse, error) {
	rpc, ok := c.PluginTransport.(interface {
		Login(context.Context, uint64, wire.LoginRequest) (wire.LoginResponse, error)
	})
	if !ok {
		return wire.LoginResponse{}, ErrStopped
	}
	lock, err := m.enrollmentConfig(ctx, e)
	if err != nil {
		return wire.LoginResponse{}, err
	}
	defer lock.Close()
	m.mu.Lock()
	err = m.checkEnrollmentLocked(ctx, c, g, e)
	m.mu.Unlock()
	if err != nil {
		return wire.LoginResponse{}, err
	}
	d := e.policy.Deadline
	d.NotAfterUnixMS = uint64(e.expires.UnixMilli())
	d.TTLMS = d.NotAfterUnixMS - d.IssuedAtUnixMS
	return rpc.Login(ctx, g, wire.LoginRequest{IdentityRef: c.node.IdentityMode, AuthKey: req.AuthKey, ConfirmTailnet: req.ConfirmTailnet, Deadline: d})
}

func (m *Manager) awaitLogin(c *child, g uint64, e *enrollment, id, confirm string) {
	wait, cancel := context.WithDeadline(context.Background(), e.expires)
	defer cancel()
	for wait.Err() == nil {
		err := m.confirm(wait, c, g, e, id, confirm)
		if err == nil || errors.Is(err, ErrNeedsLogin) {
			return
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			break
		}
	}
	m.abandon(c, g)
}

func (m *Manager) CancelLogin(ctx context.Context, id, operation string) (LoginResult, error) {
	if operation == "" {
		return LoginResult{}, wire.ErrInvalidRequest
	}
	_, err := m.stopAttempt(ctx, id, "cancel", nil, operation, nil)
	return LoginResult{ID: operation, State: "cancelled", AuthGeneration: m.Snapshot().AuthGeneration}, err
}

func (m *Manager) Logout(ctx context.Context, id string) (wire.Counts, error) {
	return m.stop(ctx, id, "logout", func() error {
		return m.disk.SetManualStop(store.RingStop{Active: true, Reason: "logout", RecordedAt: time.Now().UTC()})
	})
}

// The plugin exits after /logout. There is no second shutdown RPC.
func (m *Manager) logoutChild(c *child, g uint64, b store.RingTailnetBinding) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rpc, ok := c.PluginTransport.(interface {
		Logout(context.Context, uint64, wire.LogoutRequest) (wire.LogoutResponse, error)
	})
	var result wire.LogoutResponse
	d, _, err := m.clock.issue(5 * time.Second)
	if ok && err == nil {
		result, err = rpc.Logout(ctx, g, wire.LogoutRequest{IdentityRef: c.node.IdentityMode, Deadline: d})
	}
	if c.reap(err != nil || !ok) != nil {
		_ = m.abort(c)
		return ErrUnconfirmed
	}
	if err != nil || result.LogoutState != "confirmed" || m.disk.ClearTailnetAfterLogout(b) != nil {
		return ErrLogout
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshLocked()
}

// Status performs only a passive read on the authenticated child. Discard
// evidence if the instance or generation changed during the round trip.
// Nothing observed here can grant access or renew a deadline.
func (m *Manager) Status(ctx context.Context) (RingAuthorizationState, *wire.StatusResponse) {
	m.mu.Lock()
	c, g := m.child, m.state.AuthGeneration
	if c == nil || m.state.Phase != "ready" {
		state := m.state.clone()
		m.mu.Unlock()
		return state, nil
	}
	m.mu.Unlock()
	st, err := c.Status(ctx, g, true)
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.state.clone()
	if c != m.child || g != a.AuthGeneration || a.Phase != "ready" {
		return a, nil
	}
	b := a.Binding
	if err != nil || c.exited() || !validStatus(st, a.Effective) || st.SelfStableID != b.StableID || st.NodeKeyHash != b.NodeKeyHash || st.TailnetID != b.TailnetID || st.MagicDNSSuffix != b.MagicDNSSuffix || a.Effective.Outbound && !m.liveLocked() {
		a.Phase = "blocked"
		a.IdentityAndDirectory.LastChecked = time.Time{}
		return a, nil
	}
	if st.KeyExpiryAtUnixMS != nil && *st.KeyExpiryAtUnixMS > 0 {
		m.state.IdentityAndDirectory.KeyExpiryAt = time.UnixMilli(int64(*st.KeyExpiryAtUnixMS)).UTC()
		a.IdentityAndDirectory.KeyExpiryAt = m.state.IdentityAndDirectory.KeyExpiryAt
	}
	return a, &st
}

// ModeRequest describes a full-vector change. Only Up can omit both forms.
type ModeRequest struct {
	ID           string
	Expected     uint64
	Mode         string
	Capabilities *wire.Capabilities
	For          time.Duration
	Up           bool
	firstLogin   bool
}

// A policy belongs to one published generation. Keep the original issuance
// times across independent changes and rotations, including through login.
type lifecyclePolicy struct {
	config   store.RingConfiguration
	input    PrecedenceInput
	decision EffectiveDecision
}

type policyChange struct {
	policy                        *lifecyclePolicy
	explicit, reduction, fromGate bool
	stops                         map[string]store.RingStop
}

func (m *Manager) releaseLocked(v wire.Capabilities) error {
	if m.state.ManualStop.Active {
		if err := m.disk.SetManualStop(store.RingStop{}); err != nil {
			return err
		}
	}
	if m.state.SuppressedWindowID != "" {
		if err := m.disk.SetSuppression("", time.Time{}); err != nil {
			return err
		}
	}
	stops := m.state.PerCapabilityStops
	for name, clear := range map[string]bool{"outbound": v.Outbound && stops.Outbound.Active, "inbound": v.Inbound && stops.Inbound.Active, "relay": v.Relay && stops.Relay.Active} {
		if clear {
			if err := m.disk.SetCapabilityStop(name, store.RingStop{}); err != nil {
				return err
			}
		}
	}
	return m.refreshLocked()
}

func capability(v *wire.Capabilities, name string) *bool {
	switch name {
	case "outbound":
		return &v.Outbound
	case "inbound":
		return &v.Inbound
	case "relay":
		return &v.Relay
	}
	return nil
}

func (p *lifecyclePolicy) grant(name string) **ManualGrant {
	switch name {
	case "outbound":
		return &p.input.Outbound
	case "inbound":
		return &p.input.Inbound
	default:
		return &p.input.Relay
	}
}

func (m *Manager) SetMode(ctx context.Context, req ModeRequest) error {
	if req.Mode != "" && req.Capabilities != nil {
		return wire.ErrInvalidRequest
	}
	var bits wire.Capabilities
	switch req.Mode {
	case "stopped":
	case "outbound-only":
		bits.Outbound = true
	case "inbound-only":
		bits.Inbound = true
	case "relay-only":
		bits.Relay = true
	case "bidirectional":
		bits.Outbound, bits.Inbound = true, true
	case "":
		if req.Capabilities != nil {
			bits = *req.Capabilities
		} else if !req.Up {
			return wire.ErrInvalidRequest
		}
	default:
		return wire.ErrInvalidRequest
	}
	template := req.Mode == "" && req.Capabilities == nil
	if !template && bits == (wire.Capabilities{}) {
		if req.For != 0 {
			return wire.ErrInvalidRequest
		}
		_, err := m.Down(ctx, req.ID)
		return err
	}
	return m.grantPolicy(ctx, req, bits, "")
}

// SetCapability is for callers without a prior status read. Never retry
// an enable against a later generation.
func (m *Manager) SetCapability(ctx context.Context, name string, enabled bool, duration time.Duration) error {
	m.mu.Lock()
	g := m.state.AuthGeneration
	m.mu.Unlock()
	return m.SetCapabilityAt(ctx, wire.NewID(), g, name, enabled, duration)
}

// SetCapabilityAt preserves the request identity and generation supplied
// by the control client. Disables have no CAS prerequisite.
func (m *Manager) SetCapabilityAt(ctx context.Context, id string, expected uint64, name string, enabled bool, duration time.Duration) error {
	var bit wire.Capabilities
	b := capability(&bit, name)
	if b == nil || !enabled && duration != 0 {
		return wire.ErrInvalidRequest
	}
	*b = true
	if !enabled {
		return m.reduce(context.WithoutCancel(ctx), id, bit, nil)
	}
	return m.grantPolicy(ctx, ModeRequest{ID: id, Expected: expected, For: duration}, bit, name)
}

func (m *Manager) grantPolicy(ctx context.Context, req ModeRequest, bits wire.Capabilities, name string) error {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		return err
	}
	if req.firstLogin && cfg.Node.TailnetID != "" {
		return ErrStopped
	}
	schedule, err := NewScheduleEvaluator(m.paths.StateDir, cfg)
	if err != nil {
		return err
	}
	now, err := m.clock.check(false)
	if err != nil {
		return err
	}
	ttl := req.For
	if ttl == 0 {
		ttl = min(2*time.Hour, schedule.maxSession)
	}
	if ttl < time.Minute || ttl > schedule.maxSession || ttl%time.Second != 0 {
		return wire.ErrInvalidRequest
	}
	m.mu.Lock()
	m.cancelRetryLocked(true)
	old, active := m.state.clone(), m.active
	m.mu.Unlock()
	if old.Lockdown.Active {
		return ErrLockdown
	}
	if old.AuthGeneration != req.Expected {
		return ErrGeneration
	}

	plan := &lifecyclePolicy{config: cfg, input: PrecedenceInput{Now: now.UTC, Schedule: schedule, State: old.RingAuthorizationState, IdentityExpiry: old.IdentityAndDirectory.KeyExpiryAt}}
	in := &plan.input
	// Project the proposed release only. Keep all on-disk protections
	// until the authenticated publication succeeds.
	in.State.ManualStop = store.RingStop{}
	in.State.RingSuppression = store.RingSuppression{}
	in.State.PerCapabilityStops = store.RingCapabilityStops{}
	grant := ManualGrant{IssuedAt: now.UTC, Deadline: now.UTC.Add(ttl)}
	if name == "" {
		template := req.Mode == "" && req.Capabilities == nil
		w := schedule.CurrentWindow(now.UTC)
		if template {
			bits = schedule.root
			if w != nil {
				bits = w.Capabilities
			}
			if bits == (wire.Capabilities{}) {
				bits.Outbound = true
			}
		}
		in.SliceEnd = m.labSliceEnd
		if req.firstLogin || !template || req.For != 0 || w == nil && (len(schedule.week) != 0 || schedule.root == (wire.Capabilities{})) {
			in.Session = &ManualSession{ManualGrant: grant, Capabilities: bits}
		}
	} else {
		bits = old.Effective
		*capability(&bits, name) = true
		if active != nil {
			in.Session = active.input.Session
			in.Outbound, in.Inbound, in.Relay = active.input.Outbound, active.input.Inbound, active.input.Relay
			in.SliceEnd = active.decision.SliceEnd

		}
		*plan.grant(name) = &grant
		// A single enable must never add an inactive template bit.
		in.State.PerCapabilityStops = store.RingCapabilityStops{
			Outbound: store.RingStop{Active: !bits.Outbound}, Inbound: store.RingStop{Active: !bits.Inbound}, Relay: store.RingStop{Active: !bits.Relay},
		}
	}
	if bits.Relay && cfg.Relay.Port == 0 {
		return errors.New("capability_conflict")
	}
	if bits.Relay && !m.relayGuardSupported() {
		return ErrRelaySuspendGuardUnavailable
	}
	if bits.Relay && slices.Contains(m.relayReservedPorts(cfg, old.Inbound.ActiveLeases), cfg.Relay.Port) {
		return ErrReservedPort
	}
	plan.decision = ResolveEffectivePolicy(*in)
	if plan.decision.Effective != bits {
		return ErrStopped
	}
	p := plan.policy()
	if m.labURL != "" {
		m.mu.Lock()
		labDiagEnd := m.labDiagEnd
		m.mu.Unlock()
		if !labDiagEnd.IsZero() && p.Diagnostics.Explicit && p.Diagnostics.Deadline != nil {
			if endMS := uint64(labDiagEnd.UTC().UnixMilli()); endMS <= p.Diagnostics.Deadline.IssuedAtUnixMS {
				p.Diagnostics = wire.DiagnosticGrant{Passive: p.Diagnostics.Passive}
			} else if endMS < p.Diagnostics.Deadline.NotAfterUnixMS {
				p.Diagnostics.Deadline.NotAfterUnixMS = endMS
				p.Diagnostics.Deadline.TTLMS = endMS - p.Diagnostics.Deadline.IssuedAtUnixMS
			}
		}
	}
	if bits.Inbound && (name == "" || name == "inbound") {
		p.Inbound.DeniedTargets = ComputeDeniedTargets(m.portReservationInput(cfg))
	}
	if name != "" {
		// A single-bit override within a running scheduled window has
		// the window as its outer bound, even in the final minute.
		if active != nil && in.Session == nil {
			if w := active.decision.CurrentWindow; w != nil && w.EndsAt.After(now.UTC) {
				d := map[string]*wire.Deadline{"outbound": p.Outbound.Deadline, "inbound": p.Inbound.Deadline, "relay": p.Relay.Deadline}[name]
				if end := uint64(w.EndsAt.UnixMilli()); end < d.NotAfterUnixMS {
					d.NotAfterUnixMS, d.TTLMS = end, end-d.IssuedAtUnixMS
				}
			}
		}
		// Preserve the exact authorization, including issuance and static
		// policy, of every survivor. Never import unrelated config edits.
		if name != "outbound" && bits.Outbound {
			p.Outbound, p.Diagnostics = old.Outbound, old.Diagnostics
			if d := p.Diagnostics.Deadline; d != nil && d.NotAfterUnixMS <= uint64(now.UTC.UnixMilli()) {
				p.Diagnostics = wire.DiagnosticGrant{Passive: p.Diagnostics.Passive}
			}
		}
		if name != "inbound" && bits.Inbound {
			p.Inbound = old.Inbound
		}
		if name != "relay" && bits.Relay {
			p.Relay = old.Relay
		}
		plan.update(&p)
	}
	return m.up(ctx, req.ID, req.Expected, cfg, p, policyChange{policy: plan, explicit: true})
}

func (plan *lifecyclePolicy) policy() wire.Policy {
	cfg, decision := plan.config, plan.decision
	bits, deadlines := decision.Effective, decision.CapabilityDeadlines
	aliases := cfg.Outbound.Aliases
	if cfg.Outbound.PolicyMode == "allowlist" && len(cfg.Outbound.AllowedPeers) == 0 {
		aliases = map[string]string{}
	}
	p := wire.Policy{Deadline: decision.Deadline, Diagnostics: decision.DiagnosticGrant,
		Outbound: wire.Outbound{Enabled: bits.Outbound, Deadline: deadlines.Outbound, PolicyMode: cfg.Outbound.PolicyMode, AllowedPeers: cfg.Outbound.AllowedPeers, Aliases: aliases},
		Inbound: wire.Inbound{Enabled: bits.Inbound, Deadline: deadlines.Inbound, GlobalSourceFilter: wire.SourceFilter{
			State: cfg.Inbound.State(),
			Peers: append([]string{}, cfg.Inbound.AllowPeers...),
			Tags:  append([]string{}, cfg.Inbound.AllowTags...),
		}},
		Relay: wire.Relay{Enabled: bits.Relay, Deadline: deadlines.Relay, StaticEndpoints: cfg.Relay.StaticEndpoints},
	}
	if bits.Relay {
		p.Relay.UDPPort = &cfg.Relay.Port
	}
	return p
}

func (plan *lifecyclePolicy) update(p *wire.Policy) {
	var outer wire.Deadline
	for _, d := range []*wire.Deadline{p.Outbound.Deadline, p.Inbound.Deadline, p.Relay.Deadline} {
		if d != nil && d.NotAfterUnixMS > outer.NotAfterUnixMS {
			outer = *d
		}
	}
	if outer.TTLMS != 0 {
		p.Deadline = outer
	}
	plan.decision.Deadline = p.Deadline
	plan.decision.CapabilityDeadlines = wire.CapabilityDeadlines{Outbound: p.Outbound.Deadline, Inbound: p.Inbound.Deadline, Relay: p.Relay.Deadline}
	plan.decision.Effective = vector(*p)
}

var capabilityNames = [...]string{"outbound", "inbound", "relay"}

func (m *Manager) expiredLocked(now ClockSample) wire.Capabilities {
	var expired wire.Capabilities
	for _, name := range capabilityNames {
		if *capability(&m.state.Effective, name) && m.bounds[name].remainingAt(now) <= 0 {
			*capability(&expired, name) = true
		}
	}
	return expired
}

// The child may win the last-deadline race. Record the same negative
// evidence whether the timer or Wait observes expiry first.
func (m *Manager) expiryStopsLocked(expired wire.Capabilities) map[string]store.RingStop {
	stops := map[string]store.RingStop{}
	if m.active != nil && m.active.input.Session != nil {
		end := m.active.input.Session.Deadline
		for _, name := range capabilityNames {
			if *capability(&expired, name) && m.bounds[name].utc.UnixMilli() >= end.UnixMilli() {
				stops[""] = store.RingStop{Active: true, RecordedAt: end.UTC(), Reason: "session_expired"}
				return stops
			}
		}
	}
	for _, name := range capabilityNames {
		if *capability(&expired, name) && (m.active == nil || *m.active.grant(name) != nil) {
			stops[name] = store.RingStop{Active: true, RecordedAt: m.bounds[name].utc, Reason: "capability_expired"}
		}
	}
	return stops
}

func (m *Manager) persistStopsLocked(stops map[string]store.RingStop) error {
	for name, stop := range stops {
		var err error
		if name == "" {
			err = m.disk.SetManualStop(stop)
		} else {
			err = m.disk.SetCapabilityStop(name, stop)
		}
		if err != nil {
			m.state.Lockdown.Active = true
			return ErrLockdown
		}
	}
	return m.refreshLocked()
}

func (m *Manager) recordExpiryLocked(expired wire.Capabilities) {
	_ = m.persistStopsLocked(m.expiryStopsLocked(expired))
}

// Retry only unconditional disables. A timer is scoped to the generation
// it observed and cannot withdraw a subsequent explicit authorization.
func (m *Manager) reduce(ctx context.Context, id string, remove wire.Capabilities, timer *uint64) error {
	_, err := m.reduceWithCounts(ctx, id, remove, timer)
	return err
}

func (m *Manager) reduceWithCounts(ctx context.Context, id string, remove wire.Capabilities, timer *uint64) (wire.Counts, error) {
	for {
		m.mu.Lock()
		m.cancelRetryLocked(true)
		if m.closed {
			m.mu.Unlock()
			return wire.Counts{}, ErrStopped
		}
		old := m.state.clone()
		g := old.AuthGeneration
		if timer != nil && *timer != g {
			m.mu.Unlock()
			return wire.Counts{}, ErrGeneration
		}
		plan := new(lifecyclePolicy)
		if m.active != nil {
			*plan = *m.active
		}
		// Fold simultaneous expiries into this fence. A stale diagnostic
		// deadline must never prevent removal of a business capability.
		now, clockErr := m.clock.check(false)
		expired := m.expiredLocked(now)
		stops := m.expiryStopsLocked(expired)
		withdraw := remove
		for _, name := range capabilityNames {
			if timer == nil && *capability(&remove, name) {
				stops[name] = store.RingStop{Active: true, RecordedAt: time.Now().UTC(), Reason: "disabled"}
			}
			if *capability(&expired, name) || clockErr != nil {
				*capability(&withdraw, name) = true
			}
		}
		dropDiagnostics := m.bounds["diagnostics"].remainingAt(now) <= 0
		m.mu.Unlock()
		p := old.Policy
		if dropDiagnostics {
			p.Diagnostics = wire.DiagnosticGrant{Passive: p.Diagnostics.Passive}
		}
		if withdraw.Outbound || !old.Effective.Outbound {
			p.Outbound.Enabled, p.Outbound.Deadline = false, nil
			p.Diagnostics = wire.DiagnosticGrant{Passive: p.Diagnostics.Passive}
			plan.input.Outbound = nil
		}
		if withdraw.Inbound || !old.Effective.Inbound {
			p.Inbound.Enabled, p.Inbound.Deadline, p.Inbound.ActiveLeases = false, nil, nil
			plan.input.Inbound = nil
		}
		if withdraw.Relay || !old.Effective.Relay {
			p.Relay.Enabled, p.Relay.Deadline, p.Relay.UDPPort = false, nil, nil
			plan.input.Relay = nil
		}
		var counts wire.Counts
		var err error
		if vector(p) == (wire.Capabilities{}) {
			reason := "disabled"
			if timer != nil {
				reason = "expired"
			}
			counts, err = m.stopAttempt(ctx, id, reason, func() error { return m.persistStopsLocked(stops) }, "", &g)
		} else {
			plan.update(&p)
			err = m.apply(ctx, id, g, p, policyChange{policy: plan, reduction: true, stops: stops})
		}
		if timer != nil || !errors.Is(err, ErrGeneration) {
			return counts, err
		}
	}
}

// EnableRelay enables private Peer Relay independently while preserving any
// surviving outbound/inbound capabilities and enforcing the pre-sleep guard.
func (m *Manager) EnableRelay(ctx context.Context, id string, expected uint64, duration time.Duration) error {
	return m.SetCapabilityAt(ctx, id, expected, "relay", true, duration)
}

// DisableRelay independently disables Peer Relay with 3-way revocation proof
// and persists the durable per-capability stop mask for relay.
func (m *Manager) DisableRelay(ctx context.Context, id string) (wire.Counts, error) {
	return m.reduceWithCounts(context.WithoutCancel(ctx), id, wire.Capabilities{Relay: true}, nil)
}

// RelayStatus returns the latest passive Relay observation without probing or
// advancing the idle-accounting baseline.
func (m *Manager) RelayStatus(ctx context.Context) RingRelayStatus {
	configured := false
	if lock, err := m.paths.LockConfigReadOnly(ctx); err == nil {
		if cfg, ok, err := store.LoadRingConfig(lock.Root()); err == nil && ok {
			configured = cfg.Relay.Enabled
		}
		lock.Close()
	}
	m.mu.Lock()
	r := m.relay
	state := m.state.clone()
	last := m.lastRelayStatus.clone()
	m.mu.Unlock()
	if r != nil {
		s := r.Status()
		s.Configured = configured || state.Desired.Relay || s.Configured
		return s
	}
	last.Configured = configured || state.Desired.Relay
	if state.Phase == "stopped" || state.Phase == "ready" || state.Phase == "needs_login" || state.Phase == "auth_login" || state.Phase == "needs_confirmation" {
		if last.Effective == nil {
			last.Effective = new(false)
		}
	} else {
		last.Effective = nil
	}
	return last
}

type GateCloseResult struct {
	Closed          []string `json:"closed"`
	RemainingLeases uint64   `json:"remaining_leases"`
	Unconfirmed     uint64   `json:"unconfirmed"`
}

type AuditCause struct {
	Code        string  `json:"code"`
	Confidence  string  `json:"confidence"`
	EvidenceRef *string `json:"evidence_ref"`
}

type AuditFinding struct {
	Code              string       `json:"code"`
	Severity          string       `json:"severity"`
	Confidence        string       `json:"confidence"`
	ScopeKind         string       `json:"scope_kind"`
	ObservedAt        *time.Time   `json:"observed_at"`
	Observed          any          `json:"observed"`
	PossibleCauses    []AuditCause `json:"possible_causes"`
	EvidenceRefs      []string     `json:"evidence_refs"`
	RecommendedAction string       `json:"recommended_action"`
}

type GateAuditReport struct {
	Verified bool
	Gates    []RingInboundLease
	Relay    RingRelayStatus
	Issues   []AuditFinding
}

type inboundListTransport interface {
	InboundList(context.Context, uint64, wire.Page) (wire.InboundListResponse, error)
}

func (m *Manager) OpenGate(ctx context.Context, id string, expected uint64, req GateOpenRequest) (RingInboundLease, error) {
	m.mu.Lock()
	if m.closed || m.stopping > 0 {
		m.mu.Unlock()
		return RingInboundLease{}, ErrStopped
	}
	if err := m.refreshLocked(); err != nil {
		m.mu.Unlock()
		return RingInboundLease{}, err
	}
	if m.state.Lockdown.Active {
		m.mu.Unlock()
		return RingInboundLease{}, ErrLockdown
	}
	if m.state.AuthGeneration != expected {
		m.mu.Unlock()
		return RingInboundLease{}, ErrGeneration
	}
	if m.state.Phase != "ready" || !m.state.Effective.Inbound || m.gates == nil {
		m.mu.Unlock()
		return RingInboundLease{}, ErrStopped
	}
	g := m.gates
	bounds := m.gateBoundsLocked()
	cfg := store.DefaultRingConfig()
	if m.active != nil {
		cfg = m.active.config
	}
	m.mu.Unlock()

	ports := m.portReservationInput(cfg)
	ports.GateListenPorts = nil
	g.Sync(expected, bounds, ComputeDeniedTargets(ports))
	lease, err := g.Open(withGatePublishMeta(ctx, gatePublishMeta{requestID: id}), req)
	if err == nil {
		m.idle.Observe(time.Time{}, EffectiveDecision{}, ActivitySnapshot{})
	}
	return lease, err
}

func (m *Manager) ExtendGate(ctx context.Context, id string, expected uint64, ref GateRef, ttl time.Duration) (RingInboundLease, error) {
	m.mu.Lock()
	if m.closed || m.stopping > 0 {
		m.mu.Unlock()
		return RingInboundLease{}, ErrStopped
	}
	if err := m.refreshLocked(); err != nil {
		m.mu.Unlock()
		return RingInboundLease{}, err
	}
	if m.state.Lockdown.Active {
		m.mu.Unlock()
		return RingInboundLease{}, ErrLockdown
	}
	if m.state.AuthGeneration != expected {
		m.mu.Unlock()
		return RingInboundLease{}, ErrGeneration
	}
	if m.state.Phase != "ready" || !m.state.Effective.Inbound || m.gates == nil {
		m.mu.Unlock()
		return RingInboundLease{}, ErrStopped
	}
	g := m.gates
	bounds := m.gateBoundsLocked()
	m.mu.Unlock()

	g.Sync(expected, bounds, nil)
	return g.Extend(withGatePublishMeta(ctx, gatePublishMeta{requestID: id}), ref, ttl)
}

func (m *Manager) CloseGate(ctx context.Context, id string, ref GateRef, all bool) (GateCloseResult, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return GateCloseResult{Closed: []string{}}, ErrStopped
	}
	g := m.gates
	gen := m.state.AuthGeneration
	retired := ref.LeaseID != "" && m.retiredLeases[ref.LeaseID]
	m.mu.Unlock()

	if all {
		if g == nil {
			return GateCloseResult{Closed: []string{}, RemainingLeases: 0, Unconfirmed: 0}, nil
		}
		g.Sync(gen, GateBounds{}, nil)
		liveBefore := len(g.List())
		closed, err := g.CloseAll(withGatePublishMeta(context.WithoutCancel(ctx), gatePublishMeta{requestID: id, noGenCAS: true}))
		if err != nil {
			return GateCloseResult{Closed: []string{}, RemainingLeases: uint64(len(g.List())), Unconfirmed: uint64(liveBefore)}, err
		}
		ids := make([]string, 0, len(closed))
		m.mu.Lock()
		for _, l := range closed {
			ids = append(ids, l.LeaseID)
			m.retiredLeases[l.LeaseID] = true
		}
		m.mu.Unlock()
		return GateCloseResult{Closed: ids, RemainingLeases: uint64(len(g.List())), Unconfirmed: 0}, nil
	}

	if g == nil {
		if retired && ref.ExpectedLeaseRevision == nil {
			return GateCloseResult{Closed: []string{}, RemainingLeases: 0, Unconfirmed: 0}, nil
		}
		return GateCloseResult{Closed: []string{}}, ErrLeaseNotFound
	}
	g.Sync(gen, GateBounds{}, nil)
	closed, err := g.Close(withGatePublishMeta(context.WithoutCancel(ctx), gatePublishMeta{requestID: id, noGenCAS: true}), ref)
	if err != nil {
		if errors.Is(err, ErrLeaseNotFound) && retired && ref.ExpectedLeaseRevision == nil {
			return GateCloseResult{Closed: []string{}, RemainingLeases: uint64(len(g.List())), Unconfirmed: 0}, nil
		}
		unconfirmed := uint64(0)
		if errors.Is(err, ErrUnconfirmed) {
			unconfirmed = 1
		}
		return GateCloseResult{Closed: []string{}, RemainingLeases: uint64(len(g.List())), Unconfirmed: unconfirmed}, err
	}
	ids := []string{}
	if !closed.OpenedAt.IsZero() {
		ids = append(ids, closed.LeaseID)
		m.mu.Lock()
		m.retiredLeases[closed.LeaseID] = true
		m.mu.Unlock()
	}
	return GateCloseResult{Closed: ids, RemainingLeases: uint64(len(g.List())), Unconfirmed: 0}, nil
}

func (m *Manager) ListGates(ctx context.Context) []RingInboundLease {
	m.mu.Lock()
	g := m.gates
	c := m.child
	gen := m.state.AuthGeneration
	ready := m.state.Phase == "ready" && m.state.Effective.Inbound
	m.mu.Unlock()
	if !ready || g == nil {
		return []RingInboundLease{}
	}
	leases := g.List()
	if len(leases) == 0 || c == nil {
		return leases
	}
	if rpc, ok := c.PluginTransport.(inboundListTransport); ok {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if resp, err := rpc.InboundList(qctx, gen, wire.Page{Limit: 256}); err == nil {
			byID := make(map[string]wire.Gate, len(resp.Items))
			for _, item := range resp.Items {
				byID[item.LeaseID] = item
			}
			for i := range leases {
				if live, ok := byID[leases[i].LeaseID]; ok && live.LeaseRevision == leases[i].LeaseRevision {
					leases[i].ActiveConnections = live.ActiveConnections
					leases[i].Statistics = live.Counts
					leases[i].Statistics.RejectedByCode = maps.Clone(live.Counts.RejectedByCode)
				}
			}
		}
	}
	return leases
}

func (m *Manager) AuditGates(ctx context.Context) GateAuditReport {
	now := time.Now().UTC()
	report := GateAuditReport{
		Verified: true,
		Gates:    []RingInboundLease{},
		Relay:    m.RelayStatus(ctx),
		Issues:   []AuditFinding{},
	}
	m.mu.Lock()
	state := m.state.clone()
	g := m.gates
	c := m.child
	closed := m.closed
	cfg := store.DefaultRingConfig()
	if m.active != nil {
		cfg = m.active.config
	}
	m.mu.Unlock()

	addIssue := func(code, severity, action string) {
		report.Verified = false
		report.Issues = append(report.Issues, AuditFinding{
			Code: code, Severity: severity, Confidence: "high", ScopeKind: "ring",
			ObservedAt: &now, Observed: nil, PossibleCauses: []AuditCause{}, EvidenceRefs: []string{"local"},
			RecommendedAction: action,
		})
	}
	if closed || state.Phase == "blocked" {
		addIssue("plugin_identity_mismatch", "critical", "hoopa ring status")
		return report
	}
	if state.Phase == "ready" && !state.IdentityAndDirectory.IdentityMatch {
		addIssue("plugin_identity_mismatch", "critical", "hoopa ring status")
	}
	if state.Phase == "ready" && state.Effective.Inbound && g != nil {
		leases := g.List()
		ports := m.portReservationInput(cfg)
		ports.GateListenPorts = nil
		for _, l := range leases {
			ports.GateListenPorts = append(ports.GateListenPorts, l.ListenPort)
		}
		denied := ComputeDeniedTargets(ports)
		for _, l := range leases {
			if _, err := ValidateGateTarget(l.Target, denied); err != nil {
				addIssue("hoopa_policy_denied", "critical", "hoopa ring close --all")
				break
			}
		}
		if c != nil {
			if rpc, ok := c.PluginTransport.(inboundListTransport); ok {
				qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				resp, err := rpc.InboundList(qctx, state.AuthGeneration, wire.Page{Limit: 256})
				cancel()
				if err != nil {
					addIssue("plugin_identity_mismatch", "warning", "hoopa ring status")
				} else {
					byID := make(map[string]wire.Gate, len(resp.Items))
					for _, item := range resp.Items {
						byID[item.LeaseID] = item
					}
					for i := range leases {
						live, ok := byID[leases[i].LeaseID]
						if !ok || live.LeaseRevision != leases[i].LeaseRevision || live.ListenPort != leases[i].ListenPort || live.Target != leases[i].Target || live.GateName != leases[i].GateName {
							addIssue("hoopa_policy_denied", "warning", "hoopa ring list")
							continue
						}
						leases[i].ActiveConnections = live.ActiveConnections
						leases[i].Statistics = live.Counts
						leases[i].Statistics.RejectedByCode = maps.Clone(live.Counts.RejectedByCode)
						delete(byID, leases[i].LeaseID)
					}
					if len(byID) > 0 {
						addIssue("hoopa_policy_denied", "critical", "hoopa ring close --all")
					}
				}
			}
		}
		report.Gates = leases
	}
	if state.Phase == "ready" && state.Effective.Relay {
		r := report.Relay
		if r.Gap || r.Freshness == "stale" || r.ReportedUDPPort != nil && *r.ReportedUDPPort != r.UDPPort {
			addIssue("relay_unavailable", "warning", "hoopa ring relay status")
		}
		if state.Relay.UDPPort != nil && slices.Contains(m.relayReservedPorts(cfg, state.Inbound.ActiveLeases), *state.Relay.UDPPort) {
			addIssue("relay_unavailable", "critical", "hoopa ring relay off")
		}
	}
	return report
}
