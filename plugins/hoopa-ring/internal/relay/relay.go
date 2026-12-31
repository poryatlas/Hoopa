// Package relay controls the official private Peer Relay extension. It never
// forwards packets itself or persists live Relay preferences.
package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
	_ "tailscale.com/feature/relayserver"
	"tailscale.com/ipn"
	"tailscale.com/net/udprelay/status"
	"tailscale.com/tailcfg"
)

var (
	ErrUnavailable  = errors.New("relay_unavailable")
	ErrSuspendGuard = errors.New("relay_suspend_guard_unavailable")
	ErrUnconfirmed  = errors.New("revocation_unconfirmed")
	ErrGeneration   = errors.New("generation_mismatch")
)

type PrefsClient interface {
	EditPrefs(context.Context, *ipn.MaskedPrefs) (*ipn.Prefs, error)
	GetPrefs(context.Context) (*ipn.Prefs, error)
	DebugPeerRelaySessions(context.Context) (*status.ServerStatus, error)
}

var _ PrefsClient = (*local.Client)(nil)

// Grant is supplied from the current, verified local node and peer grants.
// Expires is the earliest of authorization, evidence and identity cutoffs.
type Grant struct {
	Generation uint64
	Expires    time.Time
	NodeCaps   tailcfg.NodeCapMap
	PeerCaps   tailcfg.PeerCapMap
}

type Config struct {
	Generation uint64
	Port       uint16
	Reserved   []uint16
	Endpoints  []netip.AddrPort
}

type RevocationReceipt struct {
	SessionsZero *bool `json:"sessions_zero"`
	PrefsCleared *bool `json:"prefs_cleared"`
	UDPReleased  *bool `json:"udp_released"`
}

func (r RevocationReceipt) Confirmed() bool {
	return r.SessionsZero != nil && *r.SessionsZero && r.PrefsCleared != nil && *r.PrefsCleared && r.UDPReleased != nil && *r.UDPReleased
}

type socketID struct {
	key        string
	generation uint64
}

// Bind both wildcard families simultaneously, without reuse, to detect
// conflicts including another process immediately reusing a released port.
func available(port uint16) bool {
	if port == 0 {
		return false
	}
	for _, network := range []string{"udp4", "udp6"} {
		c, err := net.ListenUDP(network, &net.UDPAddr{Port: int(port)})
		if err != nil {
			return false
		}
		defer c.Close()
	}
	return true
}

func capture(port uint16) (map[socketID]bool, error) {
	group, err := udpSockets(port)
	if err != nil || len(group) == 0 {
		return nil, ErrUnavailable
	}
	again, err := udpSockets(port)
	if err != nil || !maps.Equal(group, again) {
		return nil, ErrUnavailable
	}
	return group, nil
}

func released(port uint16, original map[socketID]bool) bool {
	if len(original) == 0 {
		return false
	}
	group, err := udpSockets(port)
	if err != nil || len(group) != 0 || !available(port) {
		return false
	}
	group, err = udpSockets(port)
	return err == nil && len(group) == 0
}

type Manager struct {
	mu            sync.Mutex
	client        PrefsClient
	authorize     func(context.Context) (Grant, error)
	guarded       func() bool
	forceExit     func()
	failed        atomic.Bool
	generation    uint64
	port          uint16
	endpoints     []netip.AddrPort
	sockets       map[socketID]bool
	timer         *time.Timer
	last          RevocationReceipt
	baseline      map[sessionKey]sample
	sampled       time.Time
	lastAllocated uint64
}

// guarded must attest that the platform already holds a verified suspend
// barrier that synchronously calls Revoke and blocks wake until a new grant.
// A nil guard disables activation. An unconfirmed teardown is terminal.
func NewManager(client PrefsClient, authorize func(context.Context) (Grant, error), guarded func() bool) *Manager {
	return &Manager{client: client, authorize: authorize, guarded: guarded, forceExit: func() { os.Exit(1) }}
}

// SetForceExit overrides the terminal force-exit handler (defaults to os.Exit(1)).
func (m *Manager) SetForceExit(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		m.forceExit = func() { os.Exit(1) }
		return
	}
	m.forceExit = fn
}

// Status reports the current in-memory Relay state without performing upstream I/O.
func (m *Manager) Status() (active bool, port uint16, sessions uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port != 0 && !m.failed.Load(), m.port, m.lastAllocated
}

func (m *Manager) fail() {
	if m.failed.CompareAndSwap(false, true) {
		m.forceExit()
	}
}

func clean(p *ipn.Prefs) bool {
	return p != nil && p.RelayServerPort == nil && len(p.RelayServerStaticEndpoints) == 0
}
func masked(port *uint16, endpoints []netip.AddrPort) *ipn.MaskedPrefs {
	return &ipn.MaskedPrefs{Prefs: ipn.Prefs{RelayServerPort: port, RelayServerStaticEndpoints: slices.Clone(endpoints)}, RelayServerPortSet: true, RelayServerStaticEndpointsSet: true}
}

func (m *Manager) verify(ctx context.Context, generation uint64) (time.Time, error) {
	if m.guarded == nil || !m.guarded() {
		return time.Time{}, ErrSuspendGuard
	}
	if m.authorize == nil {
		return time.Time{}, ErrUnavailable
	}
	grant, err := m.authorize(ctx)
	_, disabled := grant.NodeCaps[tailcfg.NodeAttrDisableRelayServer]
	if err != nil || ctx.Err() != nil || grant.Generation != generation || !time.Now().Before(grant.Expires) || grant.NodeCaps == nil || disabled || !grant.PeerCaps.HasCapability(tailcfg.PeerCapabilityRelay) {
		return time.Time{}, ErrUnavailable
	}
	return grant.Expires, nil
}

// Prepare validates Relay admission (explicit port, pre-sleep guard, fresh
// Tailnet Grants, clean prefs or matching active rebind, and UDP availability)
// without calling EditPrefs or mutating live Relay state.
func (m *Manager) Prepare(ctx context.Context, c Config) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed.Load() {
		return ErrUnconfirmed
	}
	if c.Generation <= m.generation {
		return ErrGeneration
	}
	if m.client == nil || c.Port < 1024 || slices.Contains(c.Reserved, c.Port) || len(c.Endpoints) > 16 {
		return ErrUnavailable
	}
	for _, a := range c.Endpoints {
		if !a.IsValid() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || !a.Addr().IsGlobalUnicast() {
			return ErrUnavailable
		}
	}
	end, err := m.verify(ctx, c.Generation)
	if err != nil {
		return err
	}
	if m.port != 0 {
		if m.port != c.Port || !slices.Equal(m.endpoints, c.Endpoints) {
			return ErrUnavailable
		}
		if ctx.Err() != nil || !time.Now().Before(end) || !m.guarded() || m.failed.Load() {
			return ErrUnavailable
		}
		return nil
	}
	p, err := m.client.GetPrefs(ctx)
	if err != nil || !clean(p) || !available(c.Port) {
		return ErrUnavailable
	}
	if !m.guarded() {
		return ErrSuspendGuard
	}
	if ctx.Err() != nil || !time.Now().Before(end) || m.failed.Load() {
		return ErrUnavailable
	}
	return nil
}

// Rebind activates Relay if stopped or explicitly rebinds an already active
// Relay listener with identical port and static endpoints to a higher generation.
func (m *Manager) Rebind(ctx context.Context, c Config) error {
	m.mu.Lock()
	active := m.port != 0
	m.mu.Unlock()
	if !active {
		return m.Enable(ctx, c)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed.Load() {
		return ErrUnconfirmed
	}
	if c.Generation <= m.generation {
		return ErrGeneration
	}
	if m.port != c.Port || !slices.Equal(m.endpoints, c.Endpoints) || slices.Contains(c.Reserved, c.Port) {
		if _, err := m.clear(context.Background()); err != nil {
			return err
		}
		return ErrUnavailable
	}
	end, err := m.verify(ctx, c.Generation)
	if err != nil {
		if _, cleanup := m.clear(context.Background()); cleanup != nil {
			return cleanup
		}
		return err
	}
	p, prefErr := m.client.GetPrefs(ctx)
	st, debugErr := m.client.DebugPeerRelaySessions(ctx)
	cur, sockErr := udpSockets(c.Port)
	if prefErr != nil || p == nil || p.RelayServerPort == nil || *p.RelayServerPort != c.Port || !slices.Equal(p.RelayServerStaticEndpoints, c.Endpoints) ||
		debugErr != nil || st == nil || st.UDPPort == nil || *st.UDPPort != c.Port || sockErr != nil || !maps.Equal(cur, m.sockets) || !time.Now().Before(end) || !m.guarded() || m.failed.Load() {
		if _, cleanup := m.clear(context.Background()); cleanup != nil {
			return cleanup
		}
		return ErrUnavailable
	}
	m.generation = c.Generation
	if m.timer != nil {
		m.timer.Stop()
	}
	m.timer = time.AfterFunc(time.Until(end), func() {
		watchdog := time.AfterFunc(2*time.Second, m.fail)
		defer watchdog.Stop()
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.generation == c.Generation && m.port != 0 {
			_, _ = m.clear(context.Background())
		}
	})
	return nil
}

func (m *Manager) Enable(ctx context.Context, c Config) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed.Load() {
		return ErrUnconfirmed
	}
	if c.Generation <= m.generation {
		return ErrGeneration
	}
	if m.client == nil || m.port != 0 || c.Port < 1024 || slices.Contains(c.Reserved, c.Port) || len(c.Endpoints) > 16 {
		return ErrUnavailable
	}
	for _, a := range c.Endpoints {
		if !a.IsValid() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || !a.Addr().IsGlobalUnicast() {
			return ErrUnavailable
		}
	}
	end, err := m.verify(ctx, c.Generation)
	if err != nil {
		return err
	}
	p, err := m.client.GetPrefs(ctx)
	if err != nil || !clean(p) || !available(c.Port) {
		return ErrUnavailable
	}
	if !m.guarded() {
		return ErrSuspendGuard
	}
	if ctx.Err() != nil || !time.Now().Before(end) || m.failed.Load() {
		return ErrUnavailable
	}
	// Bound even an upstream edit which ignores cancellation. Once the
	// edit starts, failing to establish ownership is terminal.
	ctx, expire := context.WithDeadline(ctx, end)
	defer expire()
	watchdog := time.AfterFunc(time.Until(end)+2*time.Second, m.fail)
	defer watchdog.Stop()
	m.generation, m.port, m.endpoints = c.Generation, c.Port, slices.Clone(c.Endpoints)
	m.last = RevocationReceipt{}
	_, editErr := m.client.EditPrefs(ctx, masked(new(c.Port), c.Endpoints))
	p, prefErr := m.client.GetPrefs(ctx)
	st, debugErr := m.client.DebugPeerRelaySessions(ctx)
	m.sockets, err = capture(c.Port)
	fresh, grantErr := m.verify(ctx, c.Generation)
	if fresh.Before(end) {
		end = fresh
	}
	if editErr != nil || prefErr != nil || p == nil || p.RelayServerPort == nil || *p.RelayServerPort != c.Port || !slices.Equal(p.RelayServerStaticEndpoints, c.Endpoints) ||
		debugErr != nil || st == nil || st.UDPPort == nil || *st.UDPPort != c.Port || err != nil || grantErr != nil || !time.Now().Before(end) || m.failed.Load() {
		// An edit error can be a lost response after a successful bind.
		if _, err := m.clear(context.Background()); err != nil {
			return err
		}
		return ErrUnavailable
	}
	m.timer = time.AfterFunc(time.Until(end), func() {
		watchdog := time.AfterFunc(2*time.Second, m.fail)
		defer watchdog.Stop()
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.generation == c.Generation && m.port != 0 {
			_, _ = m.clear(context.Background())
		}
	})
	return nil
}

// Revoke is also the pre-sleep, lockdown and authorization-loss path. The
// watchdog covers waiting for an in-flight edit as well as LocalAPI calls.
func (m *Manager) Revoke(ctx context.Context) (RevocationReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, m.fail)
	defer stop()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed.Load() || ctx.Err() != nil {
		m.fail()
		return RevocationReceipt{}, ErrUnconfirmed
	}
	if m.port == 0 {
		return m.last, nil
	}
	return m.clear(ctx)
}

func (m *Manager) clear(ctx context.Context) (RevocationReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, m.fail)
	defer stop()
	if m.timer != nil {
		m.timer.Stop()
	}
	m.baseline = nil
	var r RevocationReceipt
	before, ownerErr := udpSockets(m.port)
	_, editErr := m.client.EditPrefs(ctx, masked(nil, nil))
	if st, err := m.client.DebugPeerRelaySessions(ctx); err == nil && st != nil {
		r.SessionsZero = new(st.UDPPort == nil && len(st.Sessions) == 0)
	}
	if p, err := m.client.GetPrefs(ctx); err == nil && p != nil {
		r.PrefsCleared = new(clean(p))
	}
	if ownerErr == nil && len(m.sockets) > 0 {
		r.UDPReleased = new(maps.Equal(before, m.sockets) && released(m.port, m.sockets))
	}
	if editErr != nil || !r.Confirmed() || ctx.Err() != nil || m.failed.Load() {
		m.fail()
		return r, ErrUnconfirmed
	}
	m.port, m.endpoints, m.sockets, m.last, m.lastAllocated = 0, nil, nil, r, 0
	return r, nil
}

type RelayDirectionDelta struct {
	APackets uint64 `json:"client_a_to_b_packets_tx_delta"`
	ABytes   uint64 `json:"client_a_to_b_overlay_bytes_tx_delta"`
	BPackets uint64 `json:"client_b_to_a_packets_tx_delta"`
	BBytes   uint64 `json:"client_b_to_a_overlay_bytes_tx_delta"`
}
type Session struct {
	Alias   string               `json:"session_alias"`
	Active  *bool                `json:"active"`
	Packets *uint64              `json:"packets_tx_delta"`
	Bytes   *uint64              `json:"overlay_bytes_tx_delta"`
	Deltas  *RelayDirectionDelta `json:"directional_deltas"`
}
type Observation struct {
	Port           uint16               `json:"reported_udp_port"`
	AllocatedCount uint64               `json:"allocated_count"`
	BoundCount     uint64               `json:"bound_count"`
	ActiveCount    *uint64              `json:"active_count"`
	Packets        *uint64              `json:"packets_tx_delta"`
	Bytes          *uint64              `json:"overlay_bytes_tx_delta"`
	Deltas         *RelayDirectionDelta `json:"directional_deltas"`
	SampleAt       int64                `json:"sample_at_unix_ms"`
	Coverage       string               `json:"coverage"`
	Items          []Session            `json:"items"`
}
type sessionKey struct {
	vni  uint32
	a, b netip.AddrPort
}
type sample struct {
	alias  string
	totals RelayDirectionDelta
}

func (d RelayDirectionDelta) delta(old RelayDirectionDelta) (RelayDirectionDelta, bool) {
	if d.APackets < old.APackets || d.ABytes < old.ABytes || d.BPackets < old.BPackets || d.BBytes < old.BBytes {
		return RelayDirectionDelta{}, false
	}
	return RelayDirectionDelta{d.APackets - old.APackets, d.ABytes - old.ABytes, d.BPackets - old.BPackets, d.BBytes - old.BBytes}, true
}

func (m *Manager) Sample(ctx context.Context) (Observation, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.port == 0 || m.failed.Load() {
		return Observation{}, ErrUnavailable
	}
	end, err := m.verify(ctx, m.generation)
	if err != nil {
		if _, cleanup := m.clear(context.Background()); cleanup != nil {
			return Observation{}, cleanup
		}
		return Observation{}, err
	}
	st, err := m.client.DebugPeerRelaySessions(ctx)
	if !time.Now().Before(end) || !m.guarded() || err == nil && st != nil && (st.UDPPort == nil || *st.UDPPort != m.port) {
		if _, cleanup := m.clear(context.Background()); cleanup != nil {
			return Observation{}, cleanup
		}
		return Observation{}, ErrUnavailable
	}
	if err != nil || st == nil || ctx.Err() != nil {
		m.baseline = nil
		return Observation{}, ErrUnavailable
	}
	return m.observe(st, time.Now()), nil
}

func (m *Manager) observe(st *status.ServerStatus, now time.Time) Observation {
	const limit = 256
	o := Observation{Port: *st.UDPPort, SampleAt: now.UnixMilli(), AllocatedCount: uint64(len(st.Sessions)), Coverage: "complete", Items: []Session{}}
	if len(st.Sessions) > limit {
		o.Coverage = "partial"
	}
	if now.Sub(m.sampled) > 15*time.Second || !now.After(m.sampled) {
		m.baseline = nil
	}
	comparable := m.baseline != nil && o.Coverage == "complete"
	next := make(map[sessionKey]sample)
	var active uint64
	var sum RelayDirectionDelta
	for i, s := range st.Sessions {
		a, b := s.Client1, s.Client2
		key := sessionKey{s.VNI, a.Endpoint, b.Endpoint}
		if a.Endpoint.IsValid() && b.Endpoint.IsValid() && a.Endpoint.Port() != 0 && b.Endpoint.Port() != 0 {
			o.BoundCount++
		}
		if i >= limit {
			continue
		}
		prev, ok := m.baseline[key]
		totals := RelayDirectionDelta{a.PacketsTx, a.BytesTx, b.PacketsTx, b.BytesTx}
		item := Session{Alias: prev.alias}
		if !ok {
			var id [16]byte
			rand.Read(id[:])
			item.Alias = hex.EncodeToString(id[:])
		}
		if d, valid := totals.delta(prev.totals); ok && valid {
			item.Deltas = &d
			item.Packets = new(d.APackets + d.BPackets)
			item.Bytes = new(d.ABytes + d.BBytes)
			item.Active = new(d != (RelayDirectionDelta{}))
			if *item.Active {
				active++
			}
			sum.APackets += d.APackets
			sum.ABytes += d.ABytes
			sum.BPackets += d.BPackets
			sum.BBytes += d.BBytes
		} else {
			comparable = false
		}
		next[key] = sample{item.Alias, totals}
		o.Items = append(o.Items, item)
	}
	if comparable {
		o.ActiveCount = &active
		o.Packets = new(sum.APackets + sum.BPackets)
		o.Bytes = new(sum.ABytes + sum.BBytes)
		o.Deltas = &sum
	}
	m.baseline, m.sampled, m.lastAllocated = next, now, o.AllocatedCount
	if o.Coverage == "partial" {
		m.baseline = nil
	}
	return o
}
