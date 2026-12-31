package observe

import (
	"context"
	"maps"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"tailscale.com/client/local"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsconst"
	"tailscale.com/tsnet"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine/magicsock"
)

const (
	BaseWatchMask   = ipn.NotifyInitialState | ipn.NotifyInitialStatus | ipn.NotifyInitialHealthState | ipn.NotifyPeerChanges | ipn.NotifyPeerPatches | ipn.NotifyPeerWireGuardState
	ActiveWatchMask = BaseWatchMask | ipn.NotifyWatchEngineUpdates
)

// NodeSource is backend.Server.OutboundNode. It must never start a node.
type NodeSource func() (*tsnet.Server, *local.Client, string, string)
type epoch struct {
	start      time.Time
	generation uint64
}

// Observer belongs to one plugin instance. All published snapshots are
// immutable. Never do upstream IO or wait for a subscriber under mu.
type Observer struct {
	mu       sync.Mutex
	instance string
	node     NodeSource
	timeline
	status                      ipc.Status
	auth, generation, directory uint64
	epochs                      []epoch
	peers                       map[string]*peerView
	ready, passive, active      bool
	changed                     chan struct{}
	health                      *health.State
	online                      *bool
	derp                        *tailcfg.DERPMap
	endpoints                   []string
	lastStatus                  time.Time
	selfName                    string
	selfIPs                     []netip.Addr
	policy                      ipc.Policy
	budget
	transport
	customTransport transport
}

func New(instance string, node NodeSource, runs Reservations) *Observer {
	o := &Observer{instance: instance, node: node, generation: 1, changed: make(chan struct{}, 1), peers: make(map[string]*peerView)}
	o.epochs = []epoch{{generation: 1}}
	o.history = make(map[string][]event)
	o.readers = make(map[*reader]bool)
	o.status = ipc.Status{State: "unknown", BackendState: "unknown", Control: evidence("ipn", "unknown", time.Time{}), Observation: evidence("ipn", "unknown", time.Time{})}
	o.initBudget(runs)
	return o
}

// SetInstance updates the plugin instance ID once bootstrap FD 3 is read.
func (o *Observer) SetInstance(instance string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.instance = instance
}

// SyncAuth aligns the initial pre-policy auth generation after POST /v1/up
// without altering any active policy generation.
func (o *Observer) SyncAuth(gen uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if gen > o.auth && !o.policy.Outbound.Enabled && !o.policy.Inbound.Enabled && !o.policy.Relay.Enabled && !o.policy.Diagnostics.Explicit {
		o.auth = gen
	}
}

// SetTransport supplies explicit probe transport callbacks (primarily for
// offline synthetic integration tests). Any non-nil callback takes precedence
// over default nodeTransport wiring when Run binds a live LocalClient.
func (o *Observer) SetTransport(
	ping func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error),
	dialer peer.PeerTCPDialer,
	cached func(context.Context) (*netcheck.Report, netcheck.RegionLatency),
	standalone func(context.Context) (*netcheck.Report, error),
) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.customTransport = transport{ping: ping, dialer: dialer, cached: cached, standalone: standalone}
	o.transport = mergeTransport(o.transport, o.customTransport)
}

func mergeTransport(base, custom transport) transport {
	if custom.ping != nil {
		base.ping = custom.ping
	}
	if custom.dialer != nil {
		base.dialer = custom.dialer
	}
	if custom.cached != nil {
		base.cached = custom.cached
	}
	if custom.standalone != nil {
		base.standalone = custom.standalone
	}
	return base
}

func (o *Observer) Generation() uint64 { o.mu.Lock(); defer o.mu.Unlock(); return o.generation }
func (o *Observer) generationAt(at time.Time) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, e := range slices.Backward(o.epochs) {
		if !at.Before(e.start) {
			return e.generation
		}
	}
	return 0 // no retained attribution for this report
}

func (o *Observer) bumpLocked(now time.Time) {
	o.generation++
	if len(o.epochs) == 256 {
		o.epochs = o.epochs[1:]
	}
	o.epochs = append(o.epochs, epoch{now, o.generation})
	o.controlLocked(now)
}

// ResetPath invalidates transport evidence without declaring peers offline.
func (o *Observer) ResetPath() { o.mu.Lock(); defer o.mu.Unlock(); o.bumpLocked(time.Now()) }

func (o *Observer) signalMaskLocked() {
	select {
	case o.changed <- struct{}{}:
	default:
	}
}
func (o *Observer) SetActive(active bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.active = active
	o.signalMaskLocked()
}
func (o *Observer) mask() ipn.NotifyWatchOpt {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.passive && (o.active || len(o.readers) > 0) {
		return ActiveWatchMask
	}
	return BaseWatchMask
}

func compact(s ipc.Status) ipc.Status {
	// No unbounded user strings, arbitrary map keys or per-peer counters in status.
	for _, v := range []*string{&s.SelfStableID, &s.NodeKeyHash, &s.TailnetID, &s.MagicDNSSuffix, &s.State, &s.BackendState} {
		if len(*v) > 256 {
			*v = "unknown"
		}
	}
	counts := make(map[string]uint64, 4)
	for _, k := range []string{"outbound_flows", "gates", "gate_flows", "relay_sessions"} {
		counts[k] = s.Counts[k]
	}
	s.Counts = counts
	return s
}

// SetStatus supplies the bounded non-observation part of watch snapshots.
// ProjectStatus overlays observation fields on a fresh IPC status response.
func (o *Observer) SetStatus(s ipc.Status) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s.BackendState, s.Connected, s.Control, s.HomeDERP, s.KeyExpiry, s.Observation = o.status.BackendState, o.status.Connected, o.status.Control, o.status.HomeDERP, o.status.KeyExpiry, o.status.Observation
	o.status = compact(s)
}
func (o *Observer) ProjectStatus(s ipc.Status) ipc.Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.projectLocked(s, time.Now())
}

// StatusProjection builds the live observation overlay for GET /v1/status.
func (o *Observer) StatusProjection(now time.Time) ipc.StatusOverlay {
	o.mu.Lock()
	defer o.mu.Unlock()
	ctrl := age(o.status.Control, now, 30*time.Second)
	obs := age(o.status.Observation, now, 30*time.Second)
	return ipc.StatusOverlay{
		BackendState:          o.status.BackendState,
		ObservationGeneration: o.generation,
		Connected:             o.status.Connected,
		Control:               &ctrl,
		HomeDERP:              o.status.HomeDERP,
		KeyExpiry:             o.status.KeyExpiry,
		KeyExpiryKnown:        o.ready,
		EventSeq:              o.head,
		Observation:           &obs,
	}
}
func (o *Observer) projectLocked(s ipc.Status, now time.Time) ipc.Status {
	s.ObservationGeneration, s.EventSeq = o.generation, o.head
	enrolling := s.State == "needs_confirmation" || s.State == "auth_login"
	if enrolling {
		s.BackendState = s.State
	} else if o.status.BackendState != "unknown" {
		s.BackendState = o.status.BackendState
	}
	s.Connected, s.Control = o.status.Connected, age(o.status.Control, now, 30*time.Second)
	s.Observation = age(o.status.Observation, now, 30*time.Second)
	s.HomeDERP = o.status.HomeDERP
	if !enrolling && (o.status.KeyExpiry != nil || o.ready) {
		s.KeyExpiry = o.status.KeyExpiry
	}
	return compact(s)
}

func connectivity(online *bool, h *health.State) *bool {
	if online == nil || h == nil {
		return nil
	}
	_, poll := h.Warnings[tsconst.HealthWarnableNotInMapPoll]
	_, timeout := h.Warnings[tsconst.HealthWarnableMapResponseTimeout]
	if *online == (poll || timeout) {
		return nil
	} // contradictory or missing corroboration
	return ptr(*online)
}
func (o *Observer) controlLocked(at time.Time) {
	s := o.projectLocked(o.status, at)
	o.emitLocked(at, "", ControlUpdate{"control_update", o.generation, s.BackendState, s.Connected, s.Control, s.HomeDERP, s.KeyExpiry})
}
func (o *Observer) homeLocked(code string) *uint16 {
	if code == "" {
		return nil
	}
	if o.derp != nil {
		for id, r := range o.derp.Regions {
			if r != nil && r.RegionCode == code {
				return region(id)
			}
		}
	}
	id, _ := strconv.ParseUint(code, 10, 16)
	return region(tailcfg.DERPRegionID(id))
}
func (o *Observer) home(id tailcfg.DERPRegionID) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if next := region(id); !reflect.DeepEqual(next, o.status.HomeDERP) {
		o.status.HomeDERP = next
		o.controlLocked(time.Now())
	}
}

func (o *Observer) gap() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cancelLocked()
	o.ready = false
	o.online, o.health, o.status.Connected = nil, nil, nil
	o.status.Control = evidence("ipn", "unknown", time.Time{})
	o.status.Observation = o.status.Control
	o.bumpLocked(time.Now())
	o.floor = o.head
	for r := range o.readers {
		o.drop(r)
	}
}

func (o *Observer) watchNetwork(ctx context.Context, s *tsnet.Server) {
	sys := s.Sys()
	if sys == nil {
		return
	}
	bus, ok := sys.Bus.GetOK()
	if !ok || bus == nil {
		return
	}
	c := bus.Client("hoopa-ring-observe")
	defer c.Close()
	homes := eventbus.Subscribe[magicsock.HomeDERPChanged](c)
	links := eventbus.Subscribe[netmon.ChangeDelta](c)
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.Done():
			return
		case h := <-homes.Events():
			o.home(h.New)
		case d := <-links.Events():
			if !d.IsInitialState && (d.RebindLikelyRequired || d.InterfaceIPsChanged || d.DefaultInterfaceChanged || d.AvailableProtocolsChanged || d.TimeJumped()) {
				o.ResetPath()
			}
		}
	}
}

// RefreshNow synchronously seeds the observer's transport and peer snapshot
// from the already-confirmed node so diagnostic RPCs immediately after a
// committed policy do not race with initial WatchIPNBus backoff.
func (o *Observer) RefreshNow(ctx context.Context) {
	if o.node == nil {
		return
	}
	s, lc, tail, suffix := o.node()
	if lc == nil {
		return
	}
	o.mu.Lock()
	var d peer.PeerTCPDialer
	if s != nil {
		d = peer.NewNetstackDialer(s)
	}
	o.transport = mergeTransport(nodeTransport(s, lc, d), o.customTransport)
	o.mu.Unlock()

	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := lc.Status(check)
	if err != nil || st == nil {
		return
	}
	dm, _ := lc.CurrentDERPMap(check)
	_ = o.apply(st, ipn.Notify{}, dm, tail, suffix, time.Now())
	o.mu.Lock()
	o.signalMaskLocked()
	o.mu.Unlock()
}

// Run consumes the official local stream. A mask switch is an intentional
// reseed. A discontinuity also fences work, invalidates cursors and backs off.
func (o *Observer) Run(ctx context.Context) {
	if o.node == nil {
		return
	}
	delay := 250 * time.Millisecond
	for ctx.Err() == nil {
		s, lc, tail, suffix := o.node()
		if lc != nil {
			delay = 250 * time.Millisecond
			child, cancel := context.WithCancel(ctx)
			if s != nil {
				go o.watchNetwork(child, s)
			}
			o.mu.Lock()
			var d peer.PeerTCPDialer
			if s != nil {
				d = peer.NewNetstackDialer(s)
			}
			o.transport = mergeTransport(nodeTransport(s, lc, d), o.customTransport)
			o.mu.Unlock()
			for child.Err() == nil {
				mask := o.mask()
				started := time.Now()
				if !o.subscribe(child, lc, tail, suffix, mask) {
					if time.Since(started) > 10*time.Second {
						delay = 250 * time.Millisecond
					}
					break
				}
			}
			cancel()
			o.gap()
		}
		select {
		case <-ctx.Done():
			return
		case <-o.changed:
			delay = 250 * time.Millisecond
			continue
		case <-time.After(delay + rand.N(min(delay, 10*time.Second-delay+1))):
		}
		delay = min(delay*2, 10*time.Second)
	}
}

func (o *Observer) subscribe(ctx context.Context, lc *local.Client, tail, suffix string, mask ipn.NotifyWatchOpt) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w, err := lc.WatchIPNBus(ctx, mask)
	if err != nil {
		return false
	}
	defer w.Close()
	updates := make(chan ipn.Notify)
	go func() {
		defer close(updates)
		for {
			n, err := w.Next()
			if err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case updates <- n:
			}
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var last time.Time
	var dirty bool
	for {
		var n ipn.Notify
		select {
		case <-ctx.Done():
			return false
		case <-o.changed:
			if mask != o.mask() {
				return true
			}
			continue
		case v, ok := <-updates:
			if !ok || v.Suspended || v.ErrMessage != nil {
				return false
			}
			n = v
			dirty = dirty || v.Engine != nil && mask == ActiveWatchMask || len(v.PeerState) > 0
			if v.InitialStatus == nil && v.SelfChange == nil && len(v.PeersChanged)+len(v.PeersRemoved)+len(v.PeerChangedPatch) == 0 && v.Health == nil && v.State == nil {
				continue
			}
		case <-tick.C:
			o.mu.Lock()
			// The idle fallback also prunes history without requiring a reader.
			o.trim(time.Now())
			refresh := 30 * time.Second
			if o.policy.Diagnostics.Explicit {
				refresh = 10 * time.Second
			}
			if o.passive && (o.active || len(o.readers) > 0) {
				refresh = 2 * time.Second
			}
			o.mu.Unlock()
			if !dirty && time.Since(last) < refresh {
				continue
			}
		}
		// Refresh from a coherent status for deltas. This also resolves numeric
		// NodeIDs, endpoint removals, key rotation and previously unknown patches.
		o.fenceChanges(n)
		check, stop := context.WithTimeout(ctx, 2*time.Second)
		st := n.InitialStatus
		if st == nil {
			st, err = lc.Status(check)
		}
		var dm *tailcfg.DERPMap
		if err == nil {
			dm, _ = lc.CurrentDERPMap(check)
		}
		stop()
		if err != nil || st == nil {
			return false
		}
		if n.State != nil {
			st.BackendState = n.State.String()
		}
		if !o.apply(st, n, dm, tail, suffix, time.Now()) {
			return false
		}
		dirty = false
		last = time.Now()
	}
}

// Fence possible withdrawals before a status or DERP-map read can block.
// Pure presence/last-seen patches do not invalidate a peer's authorization.
func (o *Observer) fenceChanges(n ipn.Notify) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if n.State != nil && *n.State != ipn.Running || n.SelfChange != nil && (n.SelfChange.Expired || !n.SelfChange.KeyExpiry.IsZero() && !time.Now().Before(n.SelfChange.KeyExpiry)) {
		o.ready = false
		o.cancelLocked()
		return
	}
	changed := make(map[tailcfg.NodeID]bool)
	for _, id := range n.PeersRemoved {
		changed[id] = true
	}
	for _, p := range n.PeersChanged {
		if p != nil {
			changed[p.ID] = true
		}
	}
	for _, p := range n.PeerChangedPatch {
		if p != nil && (p.Key != nil || p.KeyExpiry != nil || p.CapMap != nil) {
			changed[p.NodeID] = true
		}
	}
	if len(changed) == 0 {
		return
	}
	for id, v := range o.peers {
		if changed[v.nodeID] {
			v.addr = netip.Addr{}
			v.verifiedIPs = nil
			o.cancelPeerLocked(id)
		}
	}
}

func eligibleIP(ip netip.Addr) bool {
	return ip.Zone() == "" && tsaddr.IsTailscaleIP(ip) && !tsaddr.TailscaleViaRange().Contains(ip) && ip != tsaddr.TailscaleServiceIP() && ip != tsaddr.TailscaleServiceIPv6()
}

// Build an exact, non-self, unambiguous peer view from the confirmed node.
// An ineligible peer still reserves its addresses against duplicate claims.
func directory(st *ipnstate.Status, tail, suffix string, now time.Time) (map[string]*ipnstate.PeerStatus, bool) {
	if st.Self == nil || !st.Self.InNetworkMap || !ipc.ValidStableID(string(st.Self.ID)) || st.Self.Expired || st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() && !now.Before(*st.Self.KeyExpiry) ||
		st.CurrentTailnet == nil || tail == "" || string(st.CurrentTailnet.StableID) != tail || suffix == "" || ipc.NormalizeDNSName(st.CurrentTailnet.MagicDNSSuffix) != ipc.NormalizeDNSName(suffix) {
		return nil, false
	}
	ips := map[netip.Addr]bool{}
	for _, ip := range slices.Concat(st.Self.TailscaleIPs, st.TailscaleIPs) {
		ips[ip.Unmap()] = true
	}
	out := make(map[string]*ipnstate.PeerStatus)
	for _, p := range st.Peer {
		if p == nil {
			return nil, false
		}
		if !p.InNetworkMap {
			continue
		}
		id := string(p.ID)
		if !ipc.ValidStableID(id) || p.ID == st.Self.ID || out[id] != nil {
			return nil, false
		}
		out[id] = p
		for _, ip := range p.TailscaleIPs {
			ip = ip.Unmap()
			if !eligibleIP(ip) {
				continue
			}
			if ips[ip] {
				return nil, false
			}
			ips[ip] = true
		}
	}
	return out, true
}

func (o *Observer) apply(st *ipnstate.Status, n ipn.Notify, dm *tailcfg.DERPMap, tail, suffix string, now time.Time) bool {
	peers, valid := directory(st, tail, suffix, now)
	o.mu.Lock()
	defer o.mu.Unlock()
	before := o.status
	if n.Health != nil {
		o.health = n.Health
	}
	o.online = nil
	o.selfIPs = nil
	if st.Self != nil {
		o.online = ptr(st.Self.Online)
		o.selfName = ipc.NormalizeDNSName(st.Self.DNSName)
		for _, raw := range slices.Concat(st.Self.TailscaleIPs, st.TailscaleIPs) {
			if raw.Zone() != "" {
				continue
			}
			ip := raw.Unmap()
			if eligibleIP(ip) && !slices.Contains(o.selfIPs, ip) {
				o.selfIPs = append(o.selfIPs, ip)
			}
		}
		o.status.KeyExpiry = nil
		if st.Self.KeyExpiry != nil {
			o.status.KeyExpiry = stamp(*st.Self.KeyExpiry)
		}
	}
	o.status.BackendState = st.BackendState
	o.status.Connected = connectivity(o.online, o.health)
	confidence := "high"
	if o.status.Connected == nil {
		confidence = "unknown"
	}
	o.status.Control = evidence("ipn", confidence, now)
	o.status.Observation = evidence("ipn", "high", now)
	reset := false
	if dm != nil {
		reset = o.derp != nil && !reflect.DeepEqual(dm, o.derp)
		o.derp = dm
	}
	if st.Self != nil {
		o.status.HomeDERP = o.homeLocked(st.Self.Relay)
		reset = reset || o.ready && !slices.Equal(o.endpoints, st.Self.Addrs)
		o.endpoints = slices.Clone(st.Self.Addrs)
	}
	for _, patch := range n.PeerChangedPatch {
		if patch != nil && len(patch.Endpoints) > 0 {
			reset = true
		}
	}
	for id, p := range peers {
		if old := o.peers[id]; old != nil && (old.endpoint != p.CurAddr || old.peerRelay != p.PeerRelay || !slices.Equal(old.addresses, p.TailscaleIPs)) {
			reset = true
		}
	}
	if reset {
		o.bumpLocked(now)
	} else if !o.ready || !reflect.DeepEqual(before.Connected, o.status.Connected) || !reflect.DeepEqual(before.KeyExpiry, o.status.KeyExpiry) || !reflect.DeepEqual(before.HomeDERP, o.status.HomeDERP) || before.BackendState != st.BackendState {
		o.controlLocked(now)
	}
	o.ready = valid && st.BackendState == "Running"
	if !o.ready {
		o.cancelLocked()
	}
	if !valid {
		return false
	}
	o.lastStatus = now
	for id := range o.peers {
		if peers[id] == nil {
			o.cancelPeerLocked(id)
			delete(o.peers, id)
			o.directoryLocked(now, id, nil)
		}
	}
	for id, p := range peers {
		o.upsertLocked(id, p, suffix, now)
	}
	return true
}

func (o *Observer) upsertLocked(id string, p *ipnstate.PeerStatus, suffix string, now time.Time) {
	v := o.peers[id]
	if v == nil {
		v = &peerView{PeerSnapshot: PeerSnapshot{PeerStableID: id}}
		o.peers[id] = v
	}
	old := v.PeerSnapshot
	oldAddr := v.addr
	oldVerified := slices.Clone(v.verifiedIPs)
	v.nodeID, v.endpoint, v.peerRelay = p.NodeID, p.CurAddr, p.PeerRelay
	v.addresses = slices.Clone(p.TailscaleIPs)
	v.dnsName = ipc.NormalizeDNSName(p.DNSName)
	v.Online, v.LastSeenUnixMS, v.LastHandshakeUnixMS = ptr(p.Online), stamp(p.LastSeen), stamp(p.LastHandshake)
	v.HomeDERP = o.homeLocked(p.Relay)
	name, domain, ok := strings.Cut(v.dnsName, ".")
	v.Alias = id
	v.addr = netip.Addr{}
	v.verifiedIPs = nil
	v.expires = time.Time{}
	if p.KeyExpiry != nil {
		v.expires = *p.KeyExpiry
	}
	if ok && domain == ipc.NormalizeDNSName(suffix) && name != "localhost" {
		v.Alias = name
		if !p.Expired && !p.ShareeNode && p.AltSharerUserID == 0 && !p.ExitNode && (v.expires.IsZero() || now.Before(v.expires)) {
			for _, raw := range p.TailscaleIPs {
				if raw.Zone() != "" {
					continue
				}
				ip := raw.Unmap()
				if eligibleIP(ip) {
					if !slices.Contains(v.verifiedIPs, ip) {
						v.verifiedIPs = append(v.verifiedIPs, ip)
					}
					if !v.addr.IsValid() || ip.Compare(v.addr) < 0 {
						v.addr = ip
					}
				}
			}
			slices.SortFunc(v.verifiedIPs, netip.Addr.Compare)
		}
	}
	if v.addr != oldAddr || !slices.Equal(v.verifiedIPs, oldVerified) {
		o.cancelPeerLocked(id)
	}
	if o.passive {
		path := passivePath(p, now, now, recent(now, v.business), false)
		// A home-region-only status cannot contradict a recent verified path.
		verified := recent(now, v.business) || v.Observation.Source == "disco" && recent(now, v.observed)
		if !verified || path != "unknown" || v.ObservationGeneration != o.generation {
			o.pathLocked(v, now, "status", path, nil, nil, nil)
		}
	} else {
		v.Path = "unknown"
		v.ObservationGeneration = o.generation
		v.Observation = evidence("status", "unknown", now)
		v.RTTMS, v.BaselineRTTMS = nil, nil
	}
	old.Observation = v.Observation
	if !reflect.DeepEqual(old, v.PeerSnapshot) {
		o.directoryLocked(now, id, &v.PeerSnapshot)
	}
}

func clonePolicy(p ipc.Policy) ipc.Policy {
	p.Outbound.Peers = slices.Clone(p.Outbound.Peers)
	p.Outbound.Aliases = maps.Clone(p.Outbound.Aliases)
	if p.Outbound.Deadline != nil {
		p.Outbound.Deadline = ptr(*p.Outbound.Deadline)
	}
	if p.Diagnostics.Deadline != nil {
		p.Diagnostics.Deadline = ptr(*p.Diagnostics.Deadline)
	}
	return p
}
