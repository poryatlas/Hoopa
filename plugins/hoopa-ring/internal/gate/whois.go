// Package gate owns the only Ring adapter allowed to dial a local TCP target.
package gate

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
)

type SourceFilter = ipc.SourceFilter

func admissible(filters [3]SourceFilter) bool {
	restricted := false
	for _, f := range filters {
		populated := len(f.Peers)+len(f.Tags) > 0
		switch f.State {
		case "omitted":
			if populated {
				return false
			}
		case "restricted":
			if !populated {
				return false
			}
			restricted = true
		default: // explicit empty or unknown state
			return false
		}
	}
	return restricted
}

func EvaluateSourceFilters(filters [3]SourceFilter, peerStableID string, tags []string) (bool, string) {
	if !ipc.ValidStableID(peerStableID) || !admissible(filters) {
		return false, "peer_denied"
	}
	for _, f := range filters {
		if f.State == "omitted" || slices.Contains(f.Peers, peerStableID) {
			continue
		}
		if !slices.ContainsFunc(tags, func(tag string) bool { return strings.HasPrefix(tag, "tag:") && slices.Contains(f.Tags, tag) }) {
			return false, "peer_denied"
		}
	}
	return true, ""
}

// LocalClient is the read-only subset of *local.Client used for admission.
type LocalClient interface {
	WhoIs(context.Context, string) (*apitype.WhoIsResponse, error)
	Status(context.Context) (*ipnstate.Status, error)
}

// WhoIs checks the actual remote address against both the per-connection
// identity and the current, independently bound Tailnet directory. ACL must
// confirm the current TCP grant, including when rechecking an existing flow.
type WhoIs struct {
	Client          LocalClient
	Tailnet, Suffix string
	ACL             func(context.Context, netip.AddrPort, uint16) bool
}

func (w WhoIs) Lookup(ctx context.Context, remote netip.AddrPort, listen uint16) (string, []string) {
	ip := remote.Addr()
	if w.Client == nil || w.ACL == nil || !ipc.ValidStableID(w.Tailnet) || w.Suffix == "" || remote.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || !tsaddr.IsTailscaleIP(ip) || tsaddr.TailscaleViaRange().Contains(ip) {
		return "", nil
	}
	r, err := w.Client.WhoIs(ctx, remote.String())
	if err != nil || r == nil || r.Node == nil {
		return "", nil
	}
	n := r.Node
	if !ipc.ValidStableID(string(n.StableID)) || n.Sharer != 0 || n.Expired || !slices.Contains(n.Addresses, netip.PrefixFrom(ip, ip.BitLen())) {
		return "", nil
	}
	st, err := w.Client.Status(ctx)
	suffix := ipc.NormalizeDNSName(w.Suffix)
	if err != nil || st == nil || st.BackendState != "Running" || st.CurrentTailnet == nil || string(st.CurrentTailnet.StableID) != w.Tailnet ||
		suffix == "" || ipc.NormalizeDNSName(st.CurrentTailnet.MagicDNSSuffix) != suffix ||
		st.Self == nil || !ipc.ValidStableID(string(st.Self.ID)) || !st.Self.InNetworkMap || st.Self.Expired || st.Self.ID == n.StableID || slices.Contains(st.TailscaleIPs, ip) {
		return "", nil
	}
	var match *ipnstate.PeerStatus
	for _, p := range st.Peer {
		if p == nil || !p.InNetworkMap || !slices.Contains(p.TailscaleIPs, ip) {
			continue
		}
		if match != nil || p.ID != n.StableID || p.ShareeNode || p.AltSharerUserID != 0 || p.Expired {
			return "", nil
		}
		match = p
	}
	if match == nil || !strings.HasSuffix(ipc.NormalizeDNSName(match.DNSName), "."+suffix) || !w.ACL(ctx, remote, listen) {
		return "", nil
	}
	now := time.Now()
	for _, expiry := range []*time.Time{&n.KeyExpiry, st.Self.KeyExpiry, match.KeyExpiry} {
		if expiry != nil && !expiry.IsZero() && !now.Before(*expiry) {
			return "", nil
		}
	}
	if ctx.Err() != nil {
		return "", nil
	}
	// A tag must still be present in both observations. Ignore requested tags,
	// usernames and all application data.
	var tags []string
	if match.Tags != nil {
		for _, tag := range n.Tags {
			if slices.Contains(match.Tags.AsSlice(), tag) {
				tags = append(tags, tag)
			}
		}
	}
	return string(n.StableID), tags
}
