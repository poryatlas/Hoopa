package compiler

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// RingReservedPorts includes desired listeners, even before a core has
// started. External routes also reserve their local proxy endpoints.
func RingReservedPorts(cfg store.Config, routes []route.Route, daemonListen string) ([]uint16, error) {
	if daemonListen == "" {
		daemonListen = cfg.Daemon.Listen
	}
	var ports []uint16
	for _, listen := range []string{cfg.Daemon.Listen, cfg.Core.ControllerListen, daemonListen} {
		ap, err := store.ParseLoopbackAddrPort(listen)
		if err != nil {
			return nil, err
		}
		ports = append(ports, ap.Port())
	}
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		if r.Type != route.External {
			ports = append(ports, r.ListenPort)
			continue
		}
		u, err := url.Parse(r.ProxyURL)
		if err != nil {
			return nil, invalidf("invalid external proxy URL")
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err == nil && ip.Unmap().IsLoopback() || strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "localhost") {
			port, err := strconv.ParseUint(u.Port(), 10, 16)
			if err != nil || port == 0 {
				return nil, invalidf("invalid external proxy port")
			}
			ports = append(ports, uint16(port))
		}
	}
	return ports, nil
}

func ringFilter(s store.RingSources) wire.SourceFilter {
	return wire.SourceFilter{State: s.State(), Peers: s.AllowPeers, Tags: s.AllowTags}
}

// PreflightRing checks the same reservations and v2 envelope for standalone
// Ring commits and full core publication. No identity or target probe is made.
func PreflightRing(c store.RingConfiguration, denied []uint16, active []wire.Lease) error {
	if err := c.ValidateRingTargets(denied...); err != nil {
		return err
	}
	global := ringFilter(c.Inbound.RingSources)
	p := wire.Policy{
		Deadline:    wire.Deadline{TTLMS: 43200000, IssuedAtUnixMS: 9999999999999, NotAfterUnixMS: 9999999999999},
		Outbound:    wire.Outbound{Enabled: c.Outbound.Enabled, AllowedPeers: c.Outbound.AllowedPeers, Aliases: c.Outbound.Aliases, PolicyMode: c.Outbound.PolicyMode},
		Inbound:     wire.Inbound{Enabled: c.Inbound.Enabled, GlobalSourceFilter: global, DeniedTargets: denied},
		Relay:       wire.Relay{Enabled: c.Relay.Enabled, StaticEndpoints: c.Relay.StaticEndpoints},
		Diagnostics: wire.DiagnosticGrant{Passive: c.Diagnostics.Passive, Background: c.Diagnostics.ActiveProbes},
	}
	if c.Relay.Port != 0 {
		p.Relay.UDPPort = &c.Relay.Port
	}

	// Account for the largest real envelope, including future service renewals.
	p.Outbound.Deadline, p.Inbound.Deadline = &p.Deadline, &p.Deadline
	p.Relay.Deadline, p.Diagnostics.Deadline = &p.Deadline, &p.Deadline
	check := func(leases []wire.Lease) error {
		ports := ring.PortReservationInput{Reserved: denied, NodeUDPPort: c.Node.UDPPort, RelayPort: c.Relay.Port}
		for _, l := range leases {
			ports.GateListenPorts = append(ports.GateListenPorts, l.ListenPort)
		}
		p.Inbound.ActiveLeases = leases
		p.Inbound.DeniedTargets = ring.ComputeDeniedTargets(ports)
		if _, err := ring.Preflight(^uint64(0), p); err != nil {
			return invalidf("validation_failed: Ring policy prepare exceeds 256 KiB, 64 entries or is invalid")
		}
		return nil
	}
	var live []wire.Lease
	if active != nil {
		live = make([]wire.Lease, len(active))
		copy(live, active)
	}
	for i := range live {
		live[i].SourceFilters[0] = global
	}
	if err := check(live); err != nil {
		return err
	}
	// Synthetic entries are only passed to the encoder. No placeholders
	// escape into a published policy or a persisted credential.
	declared := make([]wire.Lease, 0, len(c.Inbound.Services)+len(c.Inbound.Presets))
	for name, service := range c.Inbound.Services {
		l := wire.Lease{
			Kind: "service", Protocol: service.Protocol, ServiceID: strings.Repeat("s", 128),
			ServiceRevision: ^uint64(0), GrantSeq: ^uint64(0), TargetProof: strings.Repeat("a", 64),
			LeaseID: fmt.Sprintf("service-%024d", len(declared)), LeaseRevision: ^uint64(0),
			GateName: name, ListenPort: service.Port, Target: service.Target,
			TTLMS: uint64(c.Inbound.MaxTTL.Milliseconds()), NotAfterUnixMS: p.Deadline.NotAfterUnixMS,
			SourceFilters: [3]wire.SourceFilter{global, ringFilter(service.RingSources), {State: "omitted"}},
		}
		if l.Protocol == "https" {
			l.FQDN = strings.Repeat("n", 63) + "." + strings.Repeat("t", 63) + ".ts.net"
		}
		declared = append(declared, l)
	}
	// A still-published service is replaced by its declaration, not counted
	// twice. Other services and Gates may not claim its name or either port.
	proposed := make([]wire.Lease, len(declared))
	copy(proposed, declared)
	for _, l := range live {
		conflicts := func(name string, listen uint16, target string) bool {
			return l.GateName == name || l.ListenPort == listen || targetPort(l.Target) == listen || targetPort(target) == l.ListenPort
		}
		for _, d := range declared {
			if l.Kind == "service" && l.GateName == d.GateName {
				continue
			}
			if conflicts(d.GateName, d.ListenPort, d.Target) {
				return &store.RingConfigError{Code: "reserved_port", Field: "inbound.services", Hint: "resolve the conflict with a live ingress name or port"}
			}
		}
		if l.Kind == "service" {
			for name, preset := range c.Inbound.Presets {
				if conflicts(name, preset.Port, preset.Target) {
					return &store.RingConfigError{Code: "reserved_port", Field: "inbound.presets", Hint: "resolve the conflict with a live service name or port"}
				}
			}
		} else {
			proposed = append(proposed, l)
		}
	}
	if err := check(proposed); err != nil {
		return err
	}
	for name, preset := range c.Inbound.Presets {
		declared = append(declared, wire.Lease{
			Kind: "gate", Protocol: "tcp", LeaseID: fmt.Sprintf("gate-%027d", len(declared)),
			LeaseRevision: ^uint64(0), GateName: name, ListenPort: preset.Port, Target: preset.Target,
			TTLMS: uint64(preset.TTL.Milliseconds()), NotAfterUnixMS: p.Deadline.NotAfterUnixMS,
			SourceFilters: [3]wire.SourceFilter{global, ringFilter(preset.RingSources), {State: "omitted"}},
		})
	}
	return check(declared)
}

func targetPort(target string) uint16 {
	ap, _ := netip.ParseAddrPort(target)
	return ap.Port()
}
