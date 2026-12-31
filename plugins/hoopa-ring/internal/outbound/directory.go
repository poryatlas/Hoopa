// Package outbound authorizes peer TCP streams against a verified snapshot.
// No destination supplied by the daemon is passed to a host resolver.
package outbound

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
)

const (
	refreshInterval = 10 * time.Second
	staleAfter      = 30 * time.Second
)

// Snapshot reads the already running local client and returns its independently
// confirmed Tailnet ID and frozen suffix, never values inferred from the peers.
type Snapshot func(context.Context) (*ipnstate.Status, string, string, peer.PeerTCPDialer)

type device struct {
	preferred netip.Addr
	expiry    time.Time
}

type directory struct {
	at              time.Time
	tailnet, suffix string
	self            string
	devices         map[string]device
	ips             map[netip.Addr]string
	names           map[string]string // present with empty ID means reserved or ambiguous
}

type target struct {
	id   string
	addr netip.AddrPort
}

func validIP(ip netip.Addr) bool {
	return ip.Zone() == "" && tsaddr.IsTailscaleIP(ip) && !tsaddr.TailscaleViaRange().Contains(ip) &&
		ip != tsaddr.TailscaleServiceIP() && ip != tsaddr.TailscaleServiceIPv6()
}

func snapshot(st *ipnstate.Status, tailnet, suffix string, now time.Time) *directory {
	suffix = ipc.NormalizeDNSName(suffix)
	if st == nil || st.BackendState != "Running" || st.CurrentTailnet == nil || !ipc.ValidStableID(tailnet) ||
		string(st.CurrentTailnet.StableID) != tailnet || suffix == "" || !ipc.ValidNode(ipc.Up{Hostname: "node", Suffix: suffix}) ||
		ipc.NormalizeDNSName(st.CurrentTailnet.MagicDNSSuffix) != suffix || st.Self == nil || !ipc.ValidStableID(string(st.Self.ID)) ||
		!st.Self.InNetworkMap || st.Self.Expired || st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() && !now.Before(*st.Self.KeyExpiry) {
		return nil
	}
	d := &directory{at: now, tailnet: tailnet, suffix: suffix, self: string(st.Self.ID),
		devices: make(map[string]device), ips: make(map[netip.Addr]string), names: make(map[string]string)}
	for _, ip := range append(slices.Clone(st.TailscaleIPs), st.Self.TailscaleIPs...) {
		d.ips[ip.Unmap()] = ""
	}
	d.indexName(st.Self.DNSName, "")
	seen := map[string]bool{d.self: true}
	for _, p := range st.Peer {
		if p == nil {
			return nil
		}
		if !p.InNetworkMap {
			continue
		}
		id := string(p.ID)
		if !ipc.ValidStableID(id) || seen[id] {
			return nil
		}
		seen[id] = true
		var dev device
		if p.KeyExpiry != nil {
			dev.expiry = *p.KeyExpiry
		}
		if p.Expired || p.ShareeNode || p.AltSharerUserID != 0 || p.ExitNode || !dev.expiry.IsZero() && !now.Before(dev.expiry) {
			id = ""
		}
		if !d.indexName(p.DNSName, id) {
			id = "" // no evidence that this node belongs to the bound suffix
		}
		// Reserve even ineligible addresses. Duplicate ownership invalidates
		// the snapshot, regardless of map order or the current allowlist.
		for _, raw := range p.TailscaleIPs {
			ip := raw.Unmap()
			if raw.Zone() != "" || !validIP(ip) {
				continue
			}
			if _, exists := d.ips[ip]; exists {
				return nil
			}
			d.ips[ip] = id
			if !dev.preferred.IsValid() || ip.Compare(dev.preferred) < 0 {
				dev.preferred = ip
			}
		}
		if id != "" && dev.preferred.IsValid() {
			d.devices[id] = dev
		}
	}
	return d
}

func (d *directory) indexName(raw, id string) bool {
	name := ipc.NormalizeDNSName(raw)
	short, suffix, ok := strings.Cut(name, ".")
	if !ok || suffix != d.suffix || short == "localhost" {
		return false
	}
	for _, key := range []string{name, short} {
		if prev, exists := d.names[key]; exists && prev != id {
			d.names[key] = ""
		} else {
			d.names[key] = id
		}
	}
	return true
}

func (d *directory) same(other *directory) bool {
	return d != nil && other != nil && d.tailnet == other.tailnet && d.suffix == other.suffix && d.self == other.self &&
		maps.Equal(d.devices, other.devices) && maps.Equal(d.ips, other.ips) && maps.Equal(d.names, other.names)
}

func (d *directory) fresh(now time.Time) bool {
	return d != nil && !now.Before(d.at) && now.Sub(d.at) < staleAfter && now.UnixMilli()-d.at.UnixMilli() < staleAfter.Milliseconds()
}

func allowed(p ipc.Outbound, id string) bool {
	return p.Enabled && id != "" && p.Peers != nil && p.Aliases != nil &&
		(p.Mode == "all_visible" && len(p.Peers) == 0 || p.Mode == "allowlist" && slices.Contains(p.Peers, id))
}

// aliasConflict reports whether rawName -> id conflicts with an existing
// directory name (another peer, self, or ambiguous native name) or attempts to
// claim an unowned .ts.net or localhost name. Absence of id from d.devices or
// allowlist exclusion is enforced per-connection at dial admission in resolve.
func (d *directory) aliasConflict(rawName, id string) bool {
	name := ipc.NormalizeDNSName(rawName)
	if name == "" || strings.HasSuffix(name, ".localhost") || strings.HasPrefix(name, "localhost.") {
		return true
	}
	native, exists := d.names[name]
	if exists && native != id {
		return true
	}
	if !exists && (name == "ts.net" || strings.HasSuffix(name, ".ts.net")) {
		return true
	}
	return false
}

func (d *directory) resolve(p ipc.Outbound, host string, port uint16, now time.Time) (target, string) {
	if !d.fresh(now) {
		return target{}, "peer_view_stale"
	}
	if port == 0 {
		return target{}, "peer_denied"
	}
	var id string
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Zone() != "" {
			return target{}, "peer_denied"
		}
		ip = ip.Unmap()
		id = d.ips[ip]
	} else {
		name := ipc.NormalizeDNSName(host)
		if name == "" || strings.HasSuffix(name, ".localhost") || strings.HasPrefix(name, "localhost.") {
			return target{}, "peer_denied"
		}
		id = d.names[name]
		if alias, ok := p.Aliases[name]; ok {
			if d.aliasConflict(name, alias) {
				return target{}, "peer_denied"
			}
			id = alias
		}
		ip = d.devices[id].preferred
	}
	dev, ok := d.devices[id]
	if !ok || !allowed(p, id) || !dev.expiry.IsZero() && !now.Before(dev.expiry) || d.ips[ip] != id {
		return target{}, "peer_denied"
	}
	return target{id, netip.AddrPortFrom(ip, port)}, ""
}

// Refresh serializes full snapshots so an older response cannot undo a
// withdrawal. Failed reads are gaps and immediately freeze admission.
func (h *Handler) refresh(ctx context.Context) string {
	select {
	case h.refreshing <- struct{}{}:
		defer func() { <-h.refreshing }()
	case <-ctx.Done():
		return "operation_timeout"
	}
	now := time.Now()
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, id, suffix, dialer := h.source(check)
	d := snapshot(st, id, suffix, now)
	h.mu.Lock()
	defer h.mu.Unlock()
	// Cancellation of an individual OPEN carries no new directory evidence.
	if ctx.Err() != nil {
		return "operation_timeout"
	}
	if check.Err() != nil || dialer == nil || d != nil && h.dir != nil && (d.self != h.dir.self || d.tailnet != h.dir.tailnet || d.suffix != h.dir.suffix) {
		d = nil
	}
	if !d.same(h.dir) {
		h.version++
	}
	h.dir, h.dialer = d, dialer
	h.sweepLocked(time.Now())
	if d == nil {
		return "peer_view_stale"
	}
	return ""
}
