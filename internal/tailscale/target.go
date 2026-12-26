package tailscale

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// OpenRequest matches POST /v1/gate/open request payload.
type OpenRequest struct {
	Name   string `json:"name"`
	Preset string `json:"preset,omitempty"`
	Target string `json:"target,omitempty"`
	Route  string `json:"route,omitempty"`
	Proto  string `json:"proto,omitempty"`
	Port   uint16 `json:"port,omitempty"`
	Path   string `json:"path,omitempty"`
	TTL    string `json:"ttl,omitempty"`
}

// TargetValidationContext carries desired and live state needed to enforce
// Gate security red lines without holding .config.lock during subprocess I/O.
type TargetValidationContext struct {
	Config                store.TailscaleConfig
	DaemonListen          string
	ControllerListen      string
	LiveListeners         map[string]string // role to live listener address
	DesiredRoutePorts     map[uint16]string
	LiveControlProxyRoute string
	PublishedRoutes       map[string]store.ActiveRouteState
	ActiveBreakers        map[string]struct{}
	BreakerError          error
	ExistingLeases        map[string]store.GateLease
	Now                   time.Time
}

// ValidateOpenSource checks the raw request before preset defaults are merged.
func ValidateOpenSource(req OpenRequest) error {
	count := 0
	for _, value := range []string{req.Target, req.Route, req.Preset} {
		if strings.TrimSpace(value) != "" {
			count++
		}
	}
	if count != 1 {
		return store.ControlError("validation_failed", "specify exactly one of target, route, or preset", nil)
	}
	return nil
}

func rejectGateCredentials(secrets []string, fields ...string) error {
	for _, field := range fields {
		if store.CredentialBearing(field, secrets...) || strings.ContainsAny(field, "?#") {
			return store.ControlError("gate_target_forbidden", "Gate lease fields must not contain credentials, userinfo, queries, or fragments", nil)
		}
	}
	return nil
}

// ValidateAndResolveOpen enforces all four Gate security red lines, preset
// merging, TTL bounds, reserved-port protection, anti-loop guards, and
// protocol/port/path conflict checks before mutating any state or running CLI.
func ValidateAndResolveOpen(req OpenRequest, ctx TargetValidationContext) (store.GateLease, error) {
	if err := ValidateOpenSource(req); err != nil {
		return store.GateLease{}, err
	}
	secrets := ctx.Config.ActiveAuthKeySecrets()
	if err := rejectGateCredentials(secrets, req.Name, req.Path, req.Target, req.Route, req.Preset); err != nil {
		return store.GateLease{}, err
	}
	if ctx.Config.EffectiveMode() == "disabled" {
		return store.GateLease{}, store.ControlError("tailscale_disabled", "Tailscale is disabled in config/tailscale.yaml; set mode to host or userspace first", nil)
	}
	if err := store.ValidateGatePresetName(req.Name); err != nil {
		return store.GateLease{}, store.ControlError("validation_failed", err.Error(), nil)
	}
	if _, exists := ctx.ExistingLeases[req.Name]; exists {
		return store.GateLease{}, store.ControlError("gate_conflict", fmt.Sprintf("gate lease %q already exists", req.Name), map[string]any{"name": req.Name})
	}

	gateEff, err := ctx.Config.Gate.Effective()
	if err != nil {
		return store.GateLease{}, store.ControlError("validation_failed", err.Error(), nil)
	}

	target := strings.TrimSpace(req.Target)
	routeName := strings.TrimSpace(req.Route)
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	port := req.Port
	servePath := strings.TrimSpace(req.Path)
	ttlRaw := strings.TrimSpace(req.TTL)

	if name := strings.TrimSpace(req.Preset); name != "" {
		preset, ok := ctx.Config.Gate.Presets[name]
		if !ok {
			return store.GateLease{}, store.ControlError("not_found", fmt.Sprintf("gate preset %q not found", req.Preset), map[string]any{"preset": req.Preset})
		}
		target = strings.TrimSpace(preset.Target)
		routeName = strings.TrimSpace(preset.Route)
		if proto == "" {
			proto = strings.ToLower(strings.TrimSpace(preset.Proto))
		}
		if port == 0 {
			port = preset.Port
		}
		if servePath == "" {
			servePath = preset.Path
		}
		if ttlRaw == "" {
			ttlRaw = preset.TTL
		}
	}

	if err := rejectGateCredentials(secrets, target, routeName, servePath); err != nil {
		return store.GateLease{}, err
	}

	authority := target
	if _, rest, isURL := strings.Cut(target, "://"); isURL {
		authority, _, _ = strings.Cut(rest, "/")
	}
	if strings.Contains(authority, "@") {
		return store.GateLease{}, store.ControlError("gate_target_forbidden", "Gate targets must not contain userinfo", nil)
	}

	if (target == "") == (routeName == "") {
		return store.GateLease{}, store.ControlError("validation_failed", "specify exactly one of target, route, or preset", nil)
	}

	var lease store.GateLease
	lease.Name = req.Name

	if routeName != "" {
		if err := store.ValidateRouteName(routeName); err != nil {
			return store.GateLease{}, store.ControlError("validation_failed", err.Error(), nil)
		}
		// Anti-loop: forbid exposing the route currently configured as control_proxy.route.
		if routeName == controlProxyRoute(ctx.Config) || routeName == ctx.LiveControlProxyRoute {
			return store.GateLease{}, store.ControlError("gate_target_forbidden",
				fmt.Sprintf("cannot expose route %q through the same Gate that uses it as userspace.network.control_proxy", routeName),
				map[string]any{"route": routeName, "reason": "control_proxy_loop"})
		}
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" {
			return store.GateLease{}, store.ControlError("gate_target_forbidden",
				"exposing a Hoopa route requires --proto tcp because Mihomo mixed listeners carry CONNECT/SOCKS5 streams",
				map[string]any{"route": routeName, "proto": proto})
		}
		if servePath != "" {
			return store.GateLease{}, store.ControlError("validation_failed", "--path is not valid for --proto tcp", nil)
		}
		if ctx.BreakerError != nil {
			return store.GateLease{}, store.ControlError("route_unavailable", "Fail-Closed breaker state is unavailable", nil)
		}
		if _, tripped := ctx.ActiveBreakers["route:"+routeName]; tripped {
			return store.GateLease{}, store.ControlError("gate_target_forbidden",
				fmt.Sprintf("route %q is currently tripped by a Fail-Closed circuit breaker", routeName),
				map[string]any{"route": routeName, "reason": "circuit_breaker"})
		}
		active, published := ctx.PublishedRoutes[routeName]
		if !published || active.Status != "available" {
			return store.GateLease{}, store.ControlError("route_unavailable",
				fmt.Sprintf("route %q is not published and available; run hoopa apply first", routeName),
				map[string]any{"route": routeName})
		}
		if port == 0 {
			port = active.ListenPort
		}
		if port == 0 {
			return store.GateLease{}, store.ControlError("validation_failed", "exposed Tailnet port must be 1..65535", nil)
		}
		lease.TargetKind = "route"
		lease.RouteName = routeName
		lease.Target = canonicalRouteEndpoint(active)
		if lease.Target == "" {
			return store.GateLease{}, store.ControlError("gate_target_forbidden", "published route must have a loopback listener", nil)
		}
		if err := ctx.checkReservedPort(active.ListenPort); err != nil {
			return store.GateLease{}, err
		}
		lease.Proto = "tcp"
		lease.Port = port
	} else {
		if proto == "" {
			proto = "https"
		}
		switch proto {
		case "https", "http", "tcp":
		default:
			return store.GateLease{}, store.ControlError("validation_failed", "gate --proto must be https, http, or tcp", nil)
		}
		canonical, targetAP, err := store.ValidateGateLoopbackTarget(target, proto)
		if err != nil {
			return store.GateLease{}, store.ControlError("gate_target_forbidden", err.Error(), map[string]any{"target": store.Redact(target)})
		}
		if err := ctx.checkReservedPort(targetAP.Port()); err != nil {
			return store.GateLease{}, err
		}
		managed := ctx.DesiredRoutePorts[targetAP.Port()]
		for name, active := range ctx.PublishedRoutes {
			if active.ListenPort == targetAP.Port() {
				managed = name
				break
			}
		}
		if managed != "" {
			return store.GateLease{}, store.ControlError("gate_target_forbidden",
				fmt.Sprintf("Gate target matches Hoopa route %q; specify route by name", managed),
				map[string]any{"route": managed, "reason": "managed_route_target"})
		}
		if proto == "tcp" {
			if servePath != "" {
				return store.GateLease{}, store.ControlError("validation_failed", "--path is only valid for --proto https or http", nil)
			}
			if port == 0 {
				return store.GateLease{}, store.ControlError("validation_failed", "--port is required for --proto tcp loopback targets", nil)
			}
		} else {
			if servePath == "" {
				servePath = "/"
			} else {
				cleanPath, err := store.ValidateGatePath(servePath)
				if err != nil {
					return store.GateLease{}, store.ControlError("validation_failed", err.Error(), nil)
				}
				servePath = cleanPath
			}
			if port == 0 {
				if proto == "https" {
					port = 443
				} else {
					port = 80
				}
			}
		}
		lease.TargetKind = "loopback"
		lease.Target = canonical
		lease.Proto = proto
		lease.Port = port
		lease.Path = servePath
	}

	ttl := gateEff.DefaultTTL
	if ttlRaw != "" {
		parsedTTL, err := time.ParseDuration(ttlRaw)
		if err != nil {
			return store.GateLease{}, store.ControlError("validation_failed", "gate --ttl must be a valid Go duration (e.g. 30m, 2h)", nil)
		}
		ttl = parsedTTL
	}
	if ttl < store.MinGateTTL || ttl > gateEff.MaxTTL {
		return store.GateLease{}, store.ControlError("validation_failed",
			fmt.Sprintf("gate --ttl %s must be between %s and gate.max_ttl (%s)", ttl, store.MinGateTTL, gateEff.MaxTTL),
			map[string]any{"max_ttl": gateEff.MaxTTL.String()})
	}

	// Check conflicts against existing leases (protocol & (port, path)).
	for _, existing := range ctx.ExistingLeases {
		if existing.Port != lease.Port {
			continue
		}
		if existing.Proto != lease.Proto {
			return store.GateLease{}, store.ControlError("gate_conflict",
				fmt.Sprintf("port %d is already serving %s for lease %q; cannot mix with %s", lease.Port, existing.Proto, existing.Name, lease.Proto),
				map[string]any{"port": lease.Port, "existing_lease": existing.Name})
		}
		if existing.Path == lease.Path {
			return store.GateLease{}, store.ControlError("gate_conflict",
				fmt.Sprintf("port %d path %q is already exposed by lease %q", lease.Port, lease.Path, existing.Name),
				map[string]any{"port": lease.Port, "path": lease.Path, "existing_lease": existing.Name})
		}
	}

	now := ctx.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	lease.OpenedAt = now
	lease.ExpiresAt = now.Add(ttl)
	if err := lease.Validate(); err != nil {
		return store.GateLease{}, store.ControlError("validation_failed", err.Error(), nil)
	}
	return lease, nil
}

func (ctx TargetValidationContext) checkReservedPort(port uint16) error {
	check := func(role, address string) error {
		if listenerPort(address) == port {
			return store.ControlError("gate_target_forbidden",
				fmt.Sprintf("gate target cannot expose Hoopa reserved port %d (%s)", port, role),
				map[string]any{"port": port, "role": role})
		}
		return nil
	}
	for _, listener := range []struct{ role, address string }{
		{"daemon.listen", ctx.DaemonListen},
		{"core.controller_listen", ctx.ControllerListen},
		{"userspace.outbound.listen", ctx.Config.ReservedOutboundListen()},
	} {
		if err := check(listener.role, listener.address); err != nil {
			return err
		}
	}
	for role, address := range ctx.LiveListeners {
		if err := check(role, address); err != nil {
			return err
		}
	}
	return nil
}

// Compare ports across loopback families and wildcard binds. This also
// protects listeners whose host resolves to multiple loopback addresses.
func listenerPort(address string) uint16 {
	_, value, err := net.SplitHostPort(address)
	if err != nil {
		return 0
	}
	port, _ := strconv.ParseUint(value, 10, 16)
	return uint16(port)
}

func canonicalRouteEndpoint(r store.ActiveRouteState) string {
	if r.ListenPort == 0 {
		return ""
	}
	host := r.ListenHost
	switch strings.ToLower(host) {
	case "localhost", "0.0.0.0", "":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() || ip.Zone() != "" {
		return ""
	}
	return netip.AddrPortFrom(ip.Unmap(), r.ListenPort).String()
}

func leaseTargetPort(lease store.GateLease) uint16 {
	_, target, err := store.ValidateGateLoopbackTarget(lease.Target, lease.Proto)
	if err != nil {
		return 0
	}
	return target.Port()
}
