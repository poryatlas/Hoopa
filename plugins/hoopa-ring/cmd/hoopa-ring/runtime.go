package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/certificate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/gate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/observe"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/outbound"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/relay"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/udprelay/status"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/wgengine/filter"
)

const (
	defaultPageLimit       = 100
	maxPageLimit           = 1000
	maxPaginatedItemsBytes = 200 << 10
	defaultRelaySampleTick = 5 * time.Second
	relayRevokeBudget      = 1500 * time.Millisecond
)

type runtimeConfig struct {
	Backend             ipc.Backend
	Node                observe.NodeSource
	Dialer              func(*tsnet.Server) peer.PeerTCPDialer
	GateFactory         gate.ListenerFactory
	GateLookup          gate.Lookup
	GateOwner           gate.Owner
	RelayClient         relay.PrefsClient
	RelayAuth           func(context.Context, uint64, time.Time) (relay.Grant, error)
	RelayGuard          func() bool
	RelayForceExit      func()
	RelaySampleInterval time.Duration
}

type pluginRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc

	backend  ipc.Backend
	node     observe.NodeSource
	dialer   func(*tsnet.Server) peer.PeerTCPDialer
	outbound *outbound.Handler
	gate     *gate.Manager
	certs    *certificate.Manager
	relay    *relay.Manager
	observe  *observe.Observer

	relayGuard          func() bool
	relayAuth           func(context.Context, uint64, time.Time) (relay.Grant, error)
	relaySampleInterval time.Duration

	upOnce sync.Once

	relayOpMu        sync.Mutex
	mu               sync.Mutex
	instance         string
	nodePort         uint16
	gen              uint64
	activeRelayGen   uint64
	activeRelayEnd   time.Time
	preparingRelay   bool
	prepRelayGen     uint64
	prepRelayEnd     time.Time
	relaySamplerStop context.CancelFunc
	relaySamplerDone chan struct{}
}

var _ ipc.Resources = (*pluginRuntime)(nil)

func newPluginRuntime(parent context.Context, cfg runtimeConfig) *pluginRuntime {
	ctx, cancel := context.WithCancel(parent)
	r := &pluginRuntime{
		ctx:                 ctx,
		cancel:              cancel,
		backend:             cfg.Backend,
		node:                cfg.Node,
		dialer:              cfg.Dialer,
		relayGuard:          cfg.RelayGuard,
		relayAuth:           cfg.RelayAuth,
		relaySampleInterval: cfg.RelaySampleInterval,
	}
	if r.dialer == nil {
		r.dialer = func(s *tsnet.Server) peer.PeerTCPDialer { return peer.NewNetstackDialer(s) }
	}
	if r.relayGuard == nil {
		r.relayGuard = func() bool { return false }
	}
	if r.relayAuth == nil {
		r.relayAuth = r.defaultRelayAuthorize
	}
	if r.relaySampleInterval <= 0 {
		r.relaySampleInterval = defaultRelaySampleTick
	}

	r.outbound = outbound.NewHandler(ctx, func(callCtx context.Context) (*ipnstate.Status, string, string, peer.PeerTCPDialer) {
		if r.node == nil {
			return nil, "", "", nil
		}
		s, lc, id, suffix := r.node()
		if lc == nil {
			return nil, "", "", nil
		}
		st, err := lc.Status(callCtx)
		if err != nil {
			return nil, "", "", nil
		}
		return st, id, suffix, r.dialer(s)
	})

	r.observe = observe.New("", r.node, r.outbound)
	r.outbound.SetDiagnosticAcquire(func(callCtx context.Context, gen uint64, peerID, runID string) (context.Context, func(), string) {
		diagCtx, finish, _, code := r.observe.AcquireTunnel(callCtx, gen, peerID, runID)
		return diagCtx, finish, code
	})

	factory := cfg.GateFactory
	if factory == nil {
		factory = dynamicListenerFactory{node: r.node}
	}
	lookup := cfg.GateLookup
	if lookup == nil {
		lookup = r.defaultGateLookup
	}
	owner := cfg.GateOwner
	if owner == nil {
		owner = gate.LoopbackOwner
	}
	r.gate = gate.NewManager(factory, lookup, owner)
	r.certs = certificate.New(ctx, r.backend.Identity, func() (string, *local.Client) {
		if r.node == nil {
			return "", nil
		}
		s, lc, tail, suffix := r.node()
		id := r.backend.Identity()
		if s == nil || lc == nil || !id.Match || id.TailnetID != tail || id.MagicDNSSuffix != suffix {
			return "", nil
		}
		return s.Dir, lc
	}, r.gate.TargetProof)
	r.gate.SetCertificate(r.certs.Certificate)
	r.gate.SetOnChange(func(rec gate.Record) {
		if rec.State == "closed" || rec.State == "expired" {
			r.certs.Release(rec.ID)
		}
		r.observe.Gate(toGateUpdate(rec))
	})

	relayClient := cfg.RelayClient
	if relayClient == nil {
		relayClient = dynamicPrefsClient{node: r.node}
	}
	r.relay = relay.NewManager(relayClient, r.currentRelayGrant, r.relayGuard)
	forceExit := cfg.RelayForceExit
	if forceExit == nil {
		forceExit = func() { os.Exit(1) }
	}
	// Allow a brief window for IPC to flush the signed 503 revocation_unconfirmed
	// receipt before hard-exiting well within the 2s revocation watchdog.
	watchdog := sync.OnceFunc(func() {
		time.AfterFunc(150*time.Millisecond, forceExit)
	})
	r.relay.SetForceExit(watchdog)
	r.gate.SetForceExit(watchdog)
	r.certs.SetForceExit(watchdog)
	return r
}

func (r *pluginRuntime) Backend() ipc.Backend {
	return runtimeBackend{rt: r, inner: r.backend}
}

func (r *pluginRuntime) SetAdmissionCheck(fn func(ipc.ClockReading) error) {
	r.gate.SetAdmissionCheck(fn)
	r.certs.SetAdmissionCheck(fn)
}

func (r *pluginRuntime) Hooks() ipc.Hooks {
	return ipc.Hooks{
		RelayGuard: r.relayGuard,
		Status:     r.statusOverlay,
		OnServer: func(srv *ipc.Server) {
			r.SetAdmissionCheck(srv.CheckAdmissionAt)
			r.certs.SetAdmissionSampleCheck(srv.CheckAdmissionSample)
			r.certs.SetInboundAdmissionCheck(srv.CheckInboundAdmissionSample)
			r.certs.SetLeaseAdmissionCheck(srv.CheckAdmissionForLeaseSample)
			r.certs.SetActivatingLeaseCheck(srv.CheckActivatingLeaseSample, srv.IsActivatingLease)
			r.gate.SetLeaseAdmissionCheck(srv.CheckAdmissionForLease)
			r.gate.SetClockFault(srv.FenceClockFault)
			r.certs.SetClockFault(srv.FenceClockFault)
		},
		OnBootstrap: func(instanceID string) {
			r.mu.Lock()
			r.instance = instanceID
			r.mu.Unlock()
			r.observe.SetInstance(instanceID)
		},
		OnUp: func() {
			r.upOnce.Do(func() {
				go r.observe.Run(r.ctx)
			})
		},
		OnDiagnosticsExpired: func(gen uint64) {
			r.observe.RevokeDiagnostics(gen)
			r.outbound.RevokeDiagnostics(gen)
		},
		SyncStatus: func(st ipc.Status) {
			r.observe.SetStatus(st)
		},
		Control: map[string]func(context.Context, uint64, url.Values, json.RawMessage) (any, string){
			"/v2/inbound/list":        r.handleInboundList,
			"/v2/inbound/inspect":     r.handleInspect,
			"/v2/inbound/certificate": r.handleCertificate,
			"/v2/relay/sessions":      r.handleRelaySessions,
			"/v2/ping":                r.observe.Ping,
			"/v2/probe/tcp":           r.observe.ProbeTCP,
			"/v2/netcheck":            r.handleNetcheck,
		},
		Watch: func(ctx context.Context, gen uint64, q url.Values) (func(io.Writer), string) {
			r.observe.SyncAuth(gen)
			return r.observe.Watch(ctx, gen, q)
		},
		Tunnel:    r.outbound.Tunnel,
		Resources: r,
	}
}

func (r *pluginRuntime) Close() {
	r.stopRelaySampler()
	r.cancel()
	r.certs.Close()
}

type runtimeBackend struct {
	rt    *pluginRuntime
	inner ipc.Backend
}

func (b runtimeBackend) Up(ctx context.Context, v ipc.Up) (ipc.Operation, string) {
	op, code := b.inner.Up(ctx, v)
	if code == "" {
		b.rt.mu.Lock()
		b.rt.nodePort = v.Port
		b.rt.mu.Unlock()
	}
	return op, code
}
func (b runtimeBackend) Login(ctx context.Context, v ipc.Login) (ipc.Operation, string) {
	return b.inner.Login(ctx, v)
}
func (b runtimeBackend) Logout(ctx context.Context, v ipc.Logout) (string, string) {
	b.rt.certs.Close()
	return b.inner.Logout(ctx, v)
}
func (b runtimeBackend) Identity() ipc.Identity { return b.inner.Identity() }
func (b runtimeBackend) IdentitySnapshot() ipc.Identity {
	if snap, ok := b.inner.(interface{ IdentitySnapshot() ipc.Identity }); ok {
		return snap.IdentitySnapshot()
	}
	return b.inner.Identity()
}
func (b runtimeBackend) Close() error {
	b.rt.Close()
	return b.inner.Close()
}

type dynamicListenerFactory struct {
	node observe.NodeSource
}

func (f dynamicListenerFactory) Listen(network, address string) (net.Listener, error) {
	if f.node == nil {
		return nil, errors.New("plugin_not_ready")
	}
	s, _, _, _ := f.node()
	if s == nil {
		return nil, errors.New("plugin_not_ready")
	}
	return s.Listen(network, address)
}

func (r *pluginRuntime) defaultGateLookup(ctx context.Context, remote netip.AddrPort, listen uint16) (string, []string) {
	if r.node == nil {
		return "", nil
	}
	s, lc, tail, suffix := r.node()
	if s == nil || lc == nil {
		return "", nil
	}
	w := gate.WhoIs{
		Client:  lc,
		Tailnet: tail,
		Suffix:  suffix,
		ACL: func(_ context.Context, src netip.AddrPort, dstPort uint16) bool {
			return checkTailnetTCPACL(s, src.Addr(), dstPort)
		},
	}
	return w.Lookup(ctx, remote, listen)
}

func checkTailnetTCPACL(s *tsnet.Server, srcIP netip.Addr, dstPort uint16) bool {
	if s == nil || !srcIP.IsValid() || dstPort == 0 {
		return false
	}
	sys := s.Sys()
	if sys == nil {
		return false
	}
	eng, ok := sys.Engine.GetOK()
	if !ok || eng == nil {
		return false
	}
	f := eng.GetFilter()
	if f == nil || f.ShieldsUp() {
		return false
	}
	v4, v6 := s.TailscaleIPs()
	dstIP := v4
	if srcIP.Is6() {
		dstIP = v6
	}
	if !dstIP.IsValid() {
		return false
	}
	return f.CheckTCP(srcIP, dstIP, dstPort) == filter.Accept
}

type dynamicPrefsClient struct {
	node observe.NodeSource
}

func (c dynamicPrefsClient) client() (relay.PrefsClient, error) {
	if c.node == nil {
		return nil, relay.ErrUnavailable
	}
	_, lc, _, _ := c.node()
	if lc == nil {
		return nil, relay.ErrUnavailable
	}
	return lc, nil
}

func (c dynamicPrefsClient) EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	lc, err := c.client()
	if err != nil {
		return nil, err
	}
	return lc.EditPrefs(ctx, mp)
}

func (c dynamicPrefsClient) GetPrefs(ctx context.Context) (*ipn.Prefs, error) {
	lc, err := c.client()
	if err != nil {
		return nil, err
	}
	return lc.GetPrefs(ctx)
}

func (c dynamicPrefsClient) DebugPeerRelaySessions(ctx context.Context) (*status.ServerStatus, error) {
	lc, err := c.client()
	if err != nil {
		return nil, err
	}
	return lc.DebugPeerRelaySessions(ctx)
}

func (r *pluginRuntime) currentRelayGrant(ctx context.Context) (relay.Grant, error) {
	r.mu.Lock()
	gen, end := r.activeRelayGen, r.activeRelayEnd
	if r.preparingRelay {
		gen, end = r.prepRelayGen, r.prepRelayEnd
	}
	r.mu.Unlock()
	if gen == 0 || end.IsZero() {
		return relay.Grant{}, relay.ErrUnavailable
	}
	return r.relayAuth(ctx, gen, end)
}

func (r *pluginRuntime) defaultRelayAuthorize(ctx context.Context, gen uint64, end time.Time) (relay.Grant, error) {
	if r.node == nil {
		return relay.Grant{}, relay.ErrUnavailable
	}
	s, lc, tail, suffix := r.node()
	if s == nil || lc == nil {
		return relay.Grant{}, relay.ErrUnavailable
	}
	st, err := lc.Status(ctx)
	if err != nil || st == nil || st.BackendState != "Running" || st.Self == nil || st.CurrentTailnet == nil ||
		string(st.CurrentTailnet.StableID) != tail || ipc.NormalizeDNSName(st.CurrentTailnet.MagicDNSSuffix) != ipc.NormalizeDNSName(suffix) {
		return relay.Grant{}, relay.ErrUnavailable
	}
	sys := s.Sys()
	if sys == nil {
		return relay.Grant{}, relay.ErrUnavailable
	}
	eng, ok := sys.Engine.GetOK()
	if !ok || eng == nil {
		return relay.Grant{}, relay.ErrUnavailable
	}
	f := eng.GetFilter()
	if f == nil {
		return relay.Grant{}, relay.ErrUnavailable
	}
	nodeCaps := make(tailcfg.NodeCapMap, len(st.Self.CapMap)+len(st.Self.Capabilities))
	maps.Copy(nodeCaps, st.Self.CapMap)
	for _, capName := range st.Self.Capabilities {
		if _, exists := nodeCaps[capName]; !exists {
			nodeCaps[capName] = nil
		}
	}
	peerCaps := make(tailcfg.PeerCapMap)
	for _, p := range st.Peer {
		if p == nil || !p.InNetworkMap || p.Expired || p.ShareeNode || p.AltSharerUserID != 0 {
			continue
		}
		for _, src := range p.TailscaleIPs {
			src = src.Unmap()
			for _, dst := range st.Self.TailscaleIPs {
				dst = dst.Unmap()
				if src.IsValid() && dst.IsValid() && src.BitLen() == dst.BitLen() {
					for k, vals := range f.CapsWithValues(src, dst) {
						peerCaps[k] = append(peerCaps[k], vals...)
					}
				}
			}
		}
	}
	if st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() && st.Self.KeyExpiry.Before(end) {
		end = *st.Self.KeyExpiry
	}
	return relay.Grant{
		Generation: gen,
		Expires:    end,
		NodeCaps:   nodeCaps,
		PeerCaps:   peerCaps,
	}, nil
}

func policyDeadlineCutoff(d *ipc.Deadline, now time.Time) time.Time {
	if d == nil || d.Issued == 0 || d.TTL == 0 || d.End <= d.Issued {
		return time.Time{}
	}
	ms := uint64(now.UnixMilli())
	endMS := min(d.End, d.Issued+d.TTL, ms+d.TTL)
	return time.UnixMilli(int64(endMS))
}

func relayPolicyEnd(p ipc.Policy, now time.Time) time.Time {
	end := policyDeadlineCutoff(&p.Deadline, now)
	if p.Relay.Deadline != nil {
		if rd := policyDeadlineCutoff(p.Relay.Deadline, now); !rd.IsZero() && (end.IsZero() || rd.Before(end)) {
			end = rd
		}
	}
	return end
}

func (r *pluginRuntime) gateReservedPorts(p ipc.Policy) []uint16 {
	r.mu.Lock()
	nodePort := r.nodePort
	r.mu.Unlock()
	var reserved []uint16
	if nodePort != 0 {
		reserved = append(reserved, nodePort)
	}
	if p.Relay.Port != nil && *p.Relay.Port != 0 {
		reserved = append(reserved, *p.Relay.Port)
	}
	return reserved
}

func (r *pluginRuntime) relayReservedPorts(p ipc.Policy) []uint16 {
	r.mu.Lock()
	nodePort := r.nodePort
	r.mu.Unlock()
	var reserved []uint16
	if nodePort != 0 {
		reserved = append(reserved, nodePort)
	}
	for _, l := range p.Inbound.Leases {
		if l.Listen != 0 {
			reserved = append(reserved, l.Listen)
		}
		if ap, err := netip.ParseAddrPort(l.Target); err == nil && ap.Port() != 0 {
			reserved = append(reserved, ap.Port())
		}
	}
	return reserved
}

func parseRelayConfig(gen uint64, p ipc.Policy, reserved []uint16) (relay.Config, string) {
	if p.Relay.Port == nil || *p.Relay.Port < 1024 {
		return relay.Config{}, "invalid_request"
	}
	endpoints := make([]netip.AddrPort, 0, len(p.Relay.Endpoints))
	for _, raw := range p.Relay.Endpoints {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || !ap.IsValid() || ap.Port() == 0 {
			return relay.Config{}, "invalid_request"
		}
		endpoints = append(endpoints, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return relay.Config{
		Generation: gen,
		Port:       *p.Relay.Port,
		Reserved:   reserved,
		Endpoints:  endpoints,
	}, ""
}

func (r *pluginRuntime) currentBindings() map[string]any {
	ports := r.gate.ListenPorts()
	if ports == nil {
		ports = []uint16{}
	}
	var relayPort any
	if active, port, _ := r.relay.Status(); active && port != 0 {
		p := port
		relayPort = &p
	}
	return map[string]any{
		"listen_ports":   ports,
		"relay_udp_port": relayPort,
	}
}

func (r *pluginRuntime) activeCounts() map[string]uint64 {
	gates, gateFlows := r.gate.Counts()
	_, _, relaySessions := r.relay.Status()
	return map[string]uint64{
		"outbound_flows": r.outbound.ActiveFlowCount(),
		"gates":          gates,
		"gate_flows":     gateFlows,
		"relay_sessions": relaySessions,
	}
}

func (r *pluginRuntime) statusOverlay(now time.Time) ipc.StatusOverlay {
	ov := r.observe.StatusProjection(now)
	ov.Counts = r.activeCounts()
	return ov
}

// Revoke implements ipc.Resources.Revoke.
func (r *pluginRuntime) Revoke(gen uint64, keep ipc.Capabilities, peers, leases []string) (any, string) {
	r.mu.Lock()
	if gen < r.gen {
		r.mu.Unlock()
		return nil, "generation_mismatch"
	}
	bump := gen != r.gen
	r.gen = gen
	r.mu.Unlock()

	r.certs.Revoke(gen, keep.Inbound, leases)

	// 1. Immediately cancel active diagnostic probes if outbound is disabled or generation advanced.
	if bump || !keep.Outbound {
		r.observe.Revoke(gen)
	} else if len(peers) > 0 {
		r.observe.CancelPeers(peers...)
	}

	// 2. Revoke outbound flows.
	revokedOutbound, code := r.outbound.RevokeFlows(gen, keep, peers)
	if code != "" {
		return nil, code
	}

	// 3. Revoke inbound Gate leases (onChange emits observe.Gate updates).
	closedGates, closedGateFlows, err := r.gate.RevokeInbound(gen, keep.Inbound, leases...)
	if err != nil {
		return nil, gateErrorCode(err)
	}

	// 4. If Relay was active and !keep.Relay, run bounded 3-way OS-verified Relay revocation.
	relayActive, _, prevRelaySessions := r.relay.Status()
	relayRev := &ipc.RelayRevocation{}
	var revokedRelaySessions uint64
	if relayActive && !keep.Relay {
		r.stopRelaySampler()
		revCtx, cancel := context.WithTimeout(r.ctx, relayRevokeBudget)
		receipt, revErr := r.relay.Revoke(revCtx)
		cancel()
		relayRev = &ipc.RelayRevocation{
			SessionsZero: receipt.SessionsZero,
			PrefsCleared: receipt.PrefsCleared,
			UDPReleased:  receipt.UDPReleased,
		}
		if revErr != nil || !receipt.Confirmed() {
			return ipc.RevokeOutcome{
				Bindings: r.currentBindings(),
				RevokedCounts: map[string]uint64{
					"outbound_flows": revokedOutbound,
					"gates":          closedGates,
					"gate_flows":     closedGateFlows,
					"relay_sessions": 0,
				},
				RelayRevocation: relayRev,
			}, "revocation_unconfirmed"
		}
		r.mu.Lock()
		r.activeRelayGen = 0
		r.activeRelayEnd = time.Time{}
		r.mu.Unlock()
		revokedRelaySessions = prevRelaySessions
		r.emitRelayState("disabled", nil, nil)
	}

	r.observe.SetActive(keep.Outbound || keep.Inbound || keep.Relay)

	return ipc.RevokeOutcome{
		Bindings: r.currentBindings(),
		RevokedCounts: map[string]uint64{
			"outbound_flows": revokedOutbound,
			"gates":          closedGates,
			"gate_flows":     closedGateFlows,
			"relay_sessions": revokedRelaySessions,
		},
		RelayRevocation: relayRev,
	}, ""
}

// Prepare implements ipc.Resources.Prepare without binding listeners or calling EditPrefs.
func (r *pluginRuntime) Prepare(ctx context.Context, gen uint64, p ipc.Policy) string {
	// 1. Validate outbound directory & aliases.
	if code := r.outbound.PrepareOutbound(ctx, gen, p); code != "" {
		return code
	}

	// 2. Validate inbound Gates (ports, loopback targets, denied targets, source filters, owners) without binding listeners.
	if len(p.Inbound.Leases) > 0 {
		if !r.certs.Prepared(gen, p.Inbound) {
			return "lease_expired"
		}
		if err := r.gate.Validate(ctx, gen, p.Inbound, r.gateReservedPorts(p)...); err != nil {
			return gateErrorCode(err)
		}
	}

	// 3. Validate Relay admission (explicit port, pre-sleep guard, Tailnet grants, port availability) without EditPrefs.
	if p.Relay.Enabled {
		cfg, code := parseRelayConfig(gen, p, r.relayReservedPorts(p))
		if code != "" {
			return code
		}
		end := relayPolicyEnd(p, time.Now())
		r.relayOpMu.Lock()
		r.mu.Lock()
		r.preparingRelay = true
		r.prepRelayGen = gen
		r.prepRelayEnd = end
		r.mu.Unlock()
		err := r.relay.Prepare(ctx, cfg)
		r.mu.Lock()
		r.preparingRelay = false
		r.prepRelayGen = 0
		r.prepRelayEnd = time.Time{}
		r.mu.Unlock()
		r.relayOpMu.Unlock()
		if err != nil {
			return relayErrorCode(err)
		}
	}
	return ""
}

// Activate implements ipc.Resources.Activate, enabling Relay strictly last and
// rolling back activated resources if any step fails.
func (r *pluginRuntime) Activate(ctx context.Context, gen uint64, p ipc.Policy) (any, string) {
	if !r.certs.Prepared(gen, p.Inbound) {
		return nil, "lease_expired"
	}
	// 1. Activate outbound policy.
	if _, code := r.outbound.Activate(ctx, gen, p); code != "" {
		return nil, code
	}

	// 2. Reconcile inbound Gates (onChange emits observe.Gate updates).
	if err := r.gate.Reconcile(ctx, gen, p.Inbound, r.gateReservedPorts(p)...); err != nil {
		_, _ = r.outbound.RevokeFlows(gen, ipc.Capabilities{}, nil)
		return nil, gateErrorCode(err)
	}

	// 3. Install committed policy into observer and synchronously seed peer view.
	r.observe.SetPolicy(gen, p)
	r.observe.SetActive(p.Outbound.Enabled || p.Inbound.Enabled || p.Relay.Enabled)
	r.observe.RefreshNow(ctx)

	// 4. Enable Relay LAST in the policy transaction.
	if p.Relay.Enabled {
		cfg, code := parseRelayConfig(gen, p, r.relayReservedPorts(p))
		if code != "" {
			r.rollbackActivation(gen)
			return nil, code
		}
		end := relayPolicyEnd(p, time.Now())
		r.relayOpMu.Lock()
		r.mu.Lock()
		prevGen, prevEnd := r.activeRelayGen, r.activeRelayEnd
		r.activeRelayGen = gen
		r.activeRelayEnd = end
		r.mu.Unlock()

		if err := r.relay.Rebind(ctx, cfg); err != nil {
			r.mu.Lock()
			r.activeRelayGen, r.activeRelayEnd = prevGen, prevEnd
			r.mu.Unlock()
			r.relayOpMu.Unlock()
			r.rollbackActivation(gen)
			return nil, relayErrorCode(err)
		}
		r.relayOpMu.Unlock()
		port := cfg.Port
		r.emitRelayState("running", &port, nil)
		r.startRelaySampler()
	} else if active, _, _ := r.relay.Status(); active {
		r.stopRelaySampler()
		revCtx, cancel := context.WithTimeout(r.ctx, relayRevokeBudget)
		receipt, err := r.relay.Revoke(revCtx)
		cancel()
		if err != nil || !receipt.Confirmed() {
			r.rollbackActivation(gen)
			return nil, "revocation_unconfirmed"
		}
		r.mu.Lock()
		r.activeRelayGen = 0
		r.activeRelayEnd = time.Time{}
		r.mu.Unlock()
		r.emitRelayState("disabled", nil, nil)
	}

	if ctx.Err() != nil || !r.certs.Activate(gen, p.Inbound) {
		r.rollbackActivation(gen)
		return nil, "revocation_unconfirmed"
	}
	return r.currentBindings(), ""
}

func (r *pluginRuntime) rollbackActivation(gen uint64) {
	r.certs.Revoke(gen, false, nil)
	r.observe.Revoke(gen)
	_, _ = r.outbound.RevokeFlows(gen, ipc.Capabilities{}, nil)
	_, _, _ = r.gate.RevokeInbound(gen, false)
	r.observe.SetActive(false)
}

func (r *pluginRuntime) startRelaySampler() {
	r.mu.Lock()
	if r.relaySamplerStop != nil {
		r.mu.Unlock()
		return
	}
	sampleCtx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	r.relaySamplerStop = cancel
	r.relaySamplerDone = done
	interval := r.relaySampleInterval
	r.mu.Unlock()

	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-sampleCtx.Done():
				return
			case <-t.C:
				r.relayOpMu.Lock()
				if sampleCtx.Err() != nil {
					r.relayOpMu.Unlock()
					return
				}
				obs, err := r.relay.Sample(sampleCtx)
				r.relayOpMu.Unlock()
				if err != nil {
					if active, _, _ := r.relay.Status(); !active {
						r.emitRelayState("disabled", nil, nil)
						return
					}
					continue
				}
				port := obs.Port
				r.emitRelayState("running", &port, &obs)
			}
		}
	}()
}

func (r *pluginRuntime) stopRelaySampler() {
	r.mu.Lock()
	stop := r.relaySamplerStop
	done := r.relaySamplerDone
	r.relaySamplerStop = nil
	r.relaySamplerDone = nil
	r.mu.Unlock()
	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}

func (r *pluginRuntime) emitRelayState(state string, port *uint16, obs *relay.Observation) {
	nowMS := uint64(time.Now().UnixMilli())
	zero := uint64(0)
	localCap := state == "running"
	grantEv := ipc.Evidence{
		Source:     "local",
		Observed:   &nowMS,
		Age:        &zero,
		Freshness:  "fresh",
		Confidence: "high",
		Coverage:   "complete",
	}
	u := observe.RelayUpdate{
		Kind:                  "relay_update",
		ObservationGeneration: r.observe.Generation(),
		RelayState:            state,
		ReportedUDPPort:       port,
		LocalCapability:       &localCap,
		GrantEvidence:         grantEv,
		Observation:           grantEv,
	}
	if obs != nil {
		sampleMS := uint64(obs.SampleAt)
		u.AllocatedCount = obs.AllocatedCount
		u.BoundCount = obs.BoundCount
		u.ActiveCount = obs.ActiveCount
		u.PacketsTXDelta = obs.Packets
		u.OverlayBytesTXDelta = obs.Bytes
		if obs.Deltas != nil {
			aP, aB, bP, bB := obs.Deltas.APackets, obs.Deltas.ABytes, obs.Deltas.BPackets, obs.Deltas.BBytes
			u.DirectionalDeltas = &observe.DirectionalDeltas{
				ClientAToBPacketsTXDelta:      &aP,
				ClientAToBOverlayBytesTXDelta: &aB,
				ClientBToAPacketsTXDelta:      &bP,
				ClientBToAOverlayBytesTXDelta: &bB,
			}
		}
		u.Observation = ipc.Evidence{
			Source:     "debug_peer_relay",
			Observed:   &sampleMS,
			Age:        &zero,
			Freshness:  "fresh",
			Confidence: "high",
			Coverage:   obs.Coverage,
		}
	}
	r.observe.Relay(u)
}

// The IPC boundary checks the complete schema and generation before dispatch.
func (r *pluginRuntime) handleInspect(ctx context.Context, _ uint64, _ url.Values, raw json.RawMessage) (any, string) {
	var req ipc.InspectRequest
	if json.Unmarshal(raw, &req) != nil {
		return nil, "invalid_request"
	}
	proof, err := r.gate.TargetProof(ctx, req.Target)
	if err != nil {
		return nil, gateErrorCode(err)
	}
	return ipc.InspectResponse{TargetProof: proof}, ""
}

func (r *pluginRuntime) handleCertificate(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
	var req ipc.CertificateRequest
	if json.Unmarshal(raw, &req) != nil {
		return nil, "invalid_request"
	}
	return r.certs.Control(ctx, gen, req)
}

type inboundListResponse struct {
	Items      []gate.Record `json:"items"`
	NextCursor *string       `json:"next_cursor"`
}

func (r *pluginRuntime) handleInboundList(_ context.Context, _ uint64, q url.Values, _ json.RawMessage) (any, string) {
	items := r.gate.List()
	page, next, code := paginate(r.instanceID(), "inbound_list", items, q, maxPaginatedItemsBytes)
	if code != "" {
		return nil, code
	}
	return inboundListResponse{Items: page, NextCursor: next}, ""
}

type relaySessionsResponse struct {
	ObservationGeneration uint64          `json:"observation_generation"`
	RelayState            string          `json:"relay_state"`
	ReportedUDPPort       *uint16         `json:"reported_udp_port"`
	SessionCount          uint64          `json:"session_count"`
	ActiveCount           *uint64         `json:"active_count"`
	SampleAtUnixMS        *uint64         `json:"sample_at_unix_ms"`
	Items                 []relay.Session `json:"items"`
	NextCursor            *string         `json:"next_cursor"`
	Coverage              string          `json:"coverage"`
}

func (r *pluginRuntime) handleRelaySessions(ctx context.Context, _ uint64, q url.Values, _ json.RawMessage) (any, string) {
	// Always validate pagination query parameters even when Relay is inactive.
	if _, _, code := parsePagination(r.instanceID(), "relay_sessions", q); code != "" {
		return nil, code
	}
	r.relayOpMu.Lock()
	active, _, _ := r.relay.Status()
	if !active {
		r.relayOpMu.Unlock()
		return relaySessionsResponse{
			ObservationGeneration: r.observe.Generation(),
			RelayState:            "disabled",
			Items:                 []relay.Session{},
			Coverage:              "complete",
		}, ""
	}
	obs, err := r.relay.Sample(ctx)
	r.relayOpMu.Unlock()
	if err != nil {
		return nil, relayErrorCode(err)
	}
	page, next, code := paginate(r.instanceID(), "relay_sessions", obs.Items, q, maxPaginatedItemsBytes)
	if code != "" {
		return nil, code
	}
	port := obs.Port
	sampleAt := uint64(obs.SampleAt)
	return relaySessionsResponse{
		ObservationGeneration: r.observe.Generation(),
		RelayState:            "running",
		ReportedUDPPort:       &port,
		SessionCount:          obs.AllocatedCount,
		ActiveCount:           obs.ActiveCount,
		SampleAtUnixMS:        &sampleAt,
		Items:                 page,
		NextCursor:            next,
		Coverage:              obs.Coverage,
	}, ""
}

func (r *pluginRuntime) handleNetcheck(ctx context.Context, gen uint64, q url.Values, raw json.RawMessage) (any, string) {
	r.observe.SyncAuth(gen)
	return r.observe.Netcheck(ctx, gen, q, raw)
}

func (r *pluginRuntime) instanceID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.instance
}

func parsePagination(instance, view string, q url.Values) (offset, limit int, code string) {
	limit = defaultPageLimit
	if q.Has("limit") {
		n, err := strconv.ParseUint(q.Get("limit"), 10, 64)
		if err != nil || n < 1 || n > maxPageLimit {
			return 0, 0, "invalid_request"
		}
		limit = int(n)
	}
	if cur := q.Get("cursor"); cur != "" {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(cur)
		if err != nil {
			return 0, 0, "invalid_request"
		}
		parts := strings.Split(string(raw), "\x00")
		if len(parts) != 3 || parts[0] != instance || parts[1] != view {
			return 0, 0, "invalid_request"
		}
		off, err := strconv.Atoi(parts[2])
		if err != nil || off < 0 || strconv.Itoa(off) != parts[2] {
			return 0, 0, "invalid_request"
		}
		offset = off
	}
	return offset, limit, ""
}

func encodeCursor(instance, view string, offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(instance + "\x00" + view + "\x00" + strconv.Itoa(offset)))
}

func paginate[T any](instance, view string, items []T, q url.Values, maxBytes int) ([]T, *string, string) {
	offset, limit, code := parsePagination(instance, view, q)
	if code != "" {
		return nil, nil, code
	}
	if offset >= len(items) {
		return []T{}, nil, ""
	}
	end := min(len(items), offset+limit)
	page := slices.Clone(items[offset:end])
	for len(page) > 1 {
		b, err := json.Marshal(page)
		if err == nil && len(b) <= maxBytes {
			break
		}
		page = page[:len(page)/2]
	}
	var next *string
	if offset+len(page) < len(items) {
		c := encodeCursor(instance, view, offset+len(page))
		next = &c
	}
	return page, next, ""
}

func toGateUpdate(rec gate.Record) observe.GateUpdate {
	return observe.GateUpdate{
		Kind:              "gate_update",
		LeaseID:           rec.ID,
		LeaseRevision:     rec.Revision,
		GateName:          rec.Name,
		State:             rec.State,
		ListenPort:        rec.Listen,
		Target:            rec.Target,
		ExpiresAtUnixMS:   rec.End,
		ActiveConnections: rec.ActiveConnections,
		Counts: observe.GateCounts{
			Accepted:       rec.Counts.Accepted,
			Allowed:        rec.Counts.Allowed,
			RejectedByCode: rec.Counts.RejectedByCode,
			TargetFailures: rec.Counts.TargetFailures,
			AppRXBytes:     rec.Counts.AppRXBytes,
			AppTXBytes:     rec.Counts.AppTXBytes,
		},
		Observation: rec.Observation,
	}
}

func gateErrorCode(err error) string {
	switch {
	case errors.Is(err, gate.ErrUnconfirmed):
		return "revocation_unconfirmed"
	case errors.Is(err, gate.ErrGeneration):
		return "generation_mismatch"
	case errors.Is(err, gate.ErrLease):
		return "lease_expired"
	case errors.Is(err, gate.ErrLeaseBudget):
		return "budget_exhausted"
	case errors.Is(err, gate.ErrSource):
		return "peer_denied"
	case errors.Is(err, gate.ErrTarget):
		return "target_denied"
	default:
		return "target_denied"
	}
}

func relayErrorCode(err error) string {
	switch {
	case errors.Is(err, relay.ErrSuspendGuard):
		return "relay_suspend_guard_unavailable"
	case errors.Is(err, relay.ErrUnconfirmed):
		return "revocation_unconfirmed"
	case errors.Is(err, relay.ErrGeneration):
		return "generation_mismatch"
	default:
		return "relay_unavailable"
	}
}
