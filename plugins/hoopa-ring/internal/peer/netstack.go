// Package peer contains the only adapter to tsnet's unstable outbound API.
package peer

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"tailscale.com/tsd"
	"tailscale.com/tsnet"
)

var (
	ErrNetstackUnavailable = errors.New("netstack_unavailable")
	ErrPeerDenied          = errors.New("peer_denied")
)

type PeerTCPDialer interface {
	DialPeerTCP(context.Context, netip.AddrPort) (net.Conn, error)
}

type NetstackDialer struct{ server *tsnet.Server }

var _ PeerTCPDialer = (*NetstackDialer)(nil)

func NewNetstackDialer(s *tsnet.Server) *NetstackDialer { return &NetstackDialer{server: s} }

func (n *NetstackDialer) DialPeerTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if n == nil || n.server == nil {
		return nil, ErrNetstackUnavailable
	}
	return dial(ctx, n.server.Sys(), dst)
}

func dial(ctx context.Context, sys *tsd.System, dst netip.AddrPort) (net.Conn, error) {
	if sys == nil {
		return nil, ErrNetstackUnavailable
	}
	d, ok := sys.Dialer.GetOK()
	if !ok || d == nil || d.UseNetstackForIP == nil || d.NetstackDialTCP == nil {
		return nil, ErrNetstackUnavailable
	}
	addr := dst.Addr().Unmap()
	if !addr.IsValid() || dst.Addr().Zone() != "" || dst.Port() == 0 || !d.UseNetstackForIP(addr) {
		return nil, ErrPeerDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.NetstackDialTCP(ctx, netip.AddrPortFrom(addr, dst.Port()))
}
