package ring

import (
	"errors"
	"net/netip"
	"sort"
)

var ErrReservedPort = errors.New("reserved_port")

// PortReservationInput is a snapshot taken before publication. Include other
// managed services and candidate, observed and still-owned ports in Reserved.
type PortReservationInput struct {
	ControlAPIPort, MihomoControllerPort, TLSBridgePort uint16
	NodeUDPPort, RelayPort                              uint16
	RouteListenerPorts, GateListenPorts, Reserved       []uint16
}

// ComputeDeniedTargets deliberately loses address family and transport. A
// listener on one address also reserves that number on the other loopback.
func ComputeDeniedTargets(in PortReservationInput) []uint16 {
	ports := []uint16{in.ControlAPIPort, in.MihomoControllerPort, in.TLSBridgePort, in.NodeUDPPort, in.RelayPort}
	ports = append(ports, in.RouteListenerPorts...)
	ports = append(ports, in.GateListenPorts...)
	ports = append(ports, in.Reserved...)
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	n := 1
	for _, p := range ports[1:] {
		if p != ports[n-1] {
			ports[n] = p
			n++
		}
	}
	ports = ports[:n]
	if ports[0] == 0 {
		ports = ports[1:]
	}
	return ports
}

func ValidateGateTarget(target string, denied []uint16) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil || ap.String() != target || ap.Port() == 0 ||
		(ap.Addr().String() != "127.0.0.1" && ap.Addr() != netip.IPv6Loopback()) ||
		denied == nil || containsUint16(denied, ap.Port()) {
		return netip.AddrPort{}, ErrReservedPort
	}
	return ap, nil
}
