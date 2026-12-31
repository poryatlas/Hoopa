package route

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrValidation, fmt.Sprintf(format, args...))
}

func ValidateExternalURL(raw string) error {
	if !validExternalURL(raw) {
		return invalidf("proxy_url must be http, https, socks5, or socks5h with an explicit host and port from 1 to 65535, without userinfo, path, query or fragment")
	}
	return nil
}

func validExternalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Path != "" || strings.ContainsAny(raw, "?#") {
		return false
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return false
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || u.Host != net.JoinHostPort(host, port) {
		return false
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() {
			return false
		}
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number != 0
}

type subscriptionPattern struct{ *regexp.Regexp }

var subscriptionName = subscriptionPattern{regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)}

func (p subscriptionPattern) MatchString(s string) bool {
	return !ReservedRingName(s) && p.Regexp.MatchString(s)
}
func ReservedRingName(s string) bool { return s == store.RingTarget || s == store.RingProxy }

// ValidateNamespacedNode verifies that a persisted or referenced node uses the
// canonical "<subscription>::<raw-name>" namespace format.
func ValidateNamespacedNode(node string) error {
	sub, raw, ok := strings.Cut(node, "::")
	if !ok || !subscriptionName.MatchString(sub) || strings.HasPrefix(sub, "hoopa-") || strings.TrimSpace(raw) == "" {
		return invalidf("node %q must use <subscription>::<node> namespace format", node)
	}
	return nil
}

// ValidateSelectionNode verifies that a persisted route or pool selection targets
// either a namespaced remote node, a local compiled Tailscale outbound, or a
// managed auto/pool group.
func ValidateSelectionNode(node string) error {
	if node == store.RingTarget {
		return nil
	}
	for _, prefix := range []string{"hoopa-auto::", "hoopa-pool::", "hoopa-pool-auto::"} {
		if target, ok := strings.CutPrefix(node, prefix); ok {
			if err := store.ValidateRouteName(target); err != nil {
				return invalidf("node %q must reference a valid managed group", node)
			}
			return nil
		}
	}
	if strings.HasPrefix(node, "hoopa-ts-") {
		return store.ValidateTailscaleProxyName(node)
	}
	return ValidateNamespacedNode(node)
}

func (r Route) Validate() error {
	if ReservedRingName(r.Name) {
		return invalidf("route name %q is reserved", r.Name)
	}
	if (r.Ring != "" && (r.Type != RuleRouted || (r.Ring != "auto" && r.Ring != "off"))) || (r.Target != "" && !r.IsRingPinned()) || r.DefaultTarget == store.RingProxy {
		return invalidf("route %q has an invalid Ring mode or target", r.Name)
	}
	if _, err := r.NormalizedRingDomains(); err != nil {
		return err
	}
	if err := store.ValidateRouteName(r.Name); err != nil {
		return err
	}
	switch r.Type {
	case External:
		if r.ListenHost != "" || r.ListenPort != 0 || len(r.Subscriptions) != 0 || len(r.Tailscale) != 0 || len(r.Tiers) != 0 ||
			len(r.Filter.Include) != 0 || len(r.Filter.Exclude) != 0 || len(r.Filter.Nodes) != 0 ||
			r.EmptyPolicy != "" || r.Strategy != "" || r.StrategyOptions != nil ||
			r.RuleMode != "" || r.RuleSource != "" || r.DefaultTarget != "" {
			return invalidf("external route %q has managed-only fields", r.Name)
		}
		return ValidateExternalURL(r.ProxyURL)
	case RuleRouted, Pinned:
		return r.validateManaged()
	default:
		return invalidf("route %q must be external, rule-routed, or pinned", r.Name)
	}
}

func (r Route) validateManaged() error {
	if r.ProxyURL != "" || r.ListenPort == 0 {
		return invalidf("managed route %q requires a nonzero listen_port and an empty proxy_url", r.Name)
	}
	if r.ListenHost != "" {
		if _, err := store.ParseLoopbackAddr(r.ListenHost); err != nil {
			return err
		}
	}
	if r.IsRingPinned() {
		if r.Subscriptions != nil || r.Tiers != nil || r.Tailscale != nil || r.Filter.Include != nil || r.Filter.Exclude != nil ||
			r.Filter.Nodes != nil || r.Strategy != "" || r.StrategyOptions != nil ||
			r.RuleMode != "" || r.RuleSource != "" || r.DefaultTarget != "" || r.EmptyPolicy != "" {
			return invalidf("pinned route %q target ring must be exclusive", r.Name)
		}
		return nil
	}
	switch r.EffectiveEmptyPolicy() {
	case "block", "reject":
	default:
		return invalidf("route %q empty_policy must be block or reject", r.Name)
	}
	if len(r.Tailscale) > 0 && r.Type != Pinned {
		return invalidf("route %q tailscale outbounds are only supported on pinned routes (use a named pool for rule-routed routes)", r.Name)
	}
	if len(r.Tiers) > 0 {
		if r.Type != Pinned {
			return invalidf("route %q tiers are only supported on pinned routes", r.Name)
		}
		if len(r.Tiers) > 8 {
			return invalidf("route %q supports at most 8 failover tiers", r.Name)
		}
		if len(r.Subscriptions) != 0 || len(r.Tailscale) != 0 || len(r.Filter.Include) != 0 || len(r.Filter.Exclude) != 0 || len(r.Filter.Nodes) != 0 {
			return invalidf("route %q tiers cannot be combined with top-level subscriptions, tailscale, or filter", r.Name)
		}
		if r.Strategy != "" && r.Strategy != "fallback" {
			return invalidf("tiered pinned route %q strategy must be omitted or fallback", r.Name)
		}
		if err := validateStrategy(fmt.Sprintf("route %q", r.Name), "fallback", r.StrategyOptions); err != nil {
			return err
		}
		for i, tier := range r.Tiers {
			owner := fmt.Sprintf("route %q tier %d", r.Name, i+1)
			if len(tier.Subscriptions) == 0 {
				return invalidf("%s requires at least one subscription", owner)
			}
			for _, sub := range tier.Subscriptions {
				if !subscriptionName.MatchString(sub) || strings.HasPrefix(sub, "hoopa-") {
					return invalidf("%s has an invalid subscription name", owner)
				}
			}
			if err := validateFilter(owner, tier.Filter, tier.Subscriptions); err != nil {
				return err
			}
			if err := validateStrategy(owner, EffectiveTierStrategy(tier), tier.StrategyOptions); err != nil {
				return err
			}
		}
	} else {
		pureDispatcher := r.IsPureDispatcher()
		if len(r.Subscriptions) == 0 && len(r.Tailscale) == 0 && !pureDispatcher {
			return invalidf("route %q requires at least one subscription or tailscale outbound", r.Name)
		}
		if pureDispatcher {
			if len(r.Filter.Include) != 0 || len(r.Filter.Exclude) != 0 || len(r.Filter.Nodes) != 0 ||
				(r.Strategy != "" && r.Strategy != "select") || r.StrategyOptions != nil {
				return invalidf("pure-dispatcher route %q without subscriptions cannot configure filter or failover strategy", r.Name)
			}
		}
		for _, sub := range r.Subscriptions {
			if !subscriptionName.MatchString(sub) || strings.HasPrefix(sub, "hoopa-") {
				return invalidf("route %q has an invalid subscription name", r.Name)
			}
		}
		if err := validateTailscaleRefs(fmt.Sprintf("route %q", r.Name), r.Tailscale); err != nil {
			return err
		}
		if err := validateFilterWithTailscale(fmt.Sprintf("route %q", r.Name), r.Filter, r.Subscriptions, r.Tailscale); err != nil {
			return err
		}
		if err := validateStrategy(fmt.Sprintf("route %q", r.Name), r.EffectiveStrategy(), r.StrategyOptions); err != nil {
			return err
		}
	}
	if r.Type == Pinned {
		if r.RuleMode != "" || r.RuleSource != "" || r.DefaultTarget != "" {
			return invalidf("pinned route %q cannot configure rule_mode, rule_source, or default_target", r.Name)
		}
		return nil
	}
	switch r.EffectiveRuleMode() {
	case "custom":
		if r.RuleSource != "" {
			return invalidf("route %q rule_source requires rule_mode hybrid or subscription", r.Name)
		}
		if r.DefaultTarget != "" {
			return invalidf("route %q default_target requires rule_mode rules", r.Name)
		}
	case "hybrid", "subscription":
		if r.DefaultTarget != "" {
			return invalidf("route %q default_target requires rule_mode rules", r.Name)
		}
		if r.RuleSource != "" {
			if !subscriptionName.MatchString(r.RuleSource) || strings.HasPrefix(r.RuleSource, "hoopa-") ||
				!slices.Contains(r.Subscriptions, r.RuleSource) {
				return invalidf("route %q rule_source must reference a subscription bound to the route", r.Name)
			}
		} else if len(r.Subscriptions) != 1 {
			return invalidf("route %q rule_source is required when binding multiple subscriptions", r.Name)
		}
	case "rules":
		if r.RuleSource != "" {
			return invalidf("route %q rule_source is not allowed when rule_mode is rules", r.Name)
		}
		if r.DefaultTarget != "" {
			switch r.DefaultTarget {
			case "DIRECT", "REJECT", store.RingTarget:
			case "PROXY":
				if len(r.Subscriptions) == 0 {
					return invalidf("route %q default_target PROXY requires route subscriptions", r.Name)
				}
			default:
				if err := store.ValidateRouteName(r.DefaultTarget); err != nil || isReservedTargetName(r.DefaultTarget) {
					return invalidf("route %q default_target must be DIRECT, REJECT, PROXY, or a pool name", r.Name)
				}
			}
		}
	default:
		return invalidf("route %q rule_mode must be custom, hybrid, subscription, or rules", r.Name)
	}
	return nil
}

// FilterCandidates applies a validated route's ordering and regex filters to
// namespaced nodes in subscription order. Unknown and repeated names are ignored.
func (r Route) FilterCandidates(available []string) []string {
	return filterOrderedCandidates(r.Filter, available)
}

func compileRegexps(patterns []string) []*regexp.Regexp {
	expressions := make([]*regexp.Regexp, len(patterns))
	for i, pattern := range patterns {
		expressions[i] = regexp.MustCompile(pattern) // validated by Route.Validate
	}
	return expressions
}

func matchesOne(patterns []*regexp.Regexp, name string) bool {
	for _, pattern := range patterns {
		if pattern.MatchString(name) {
			return true
		}
	}
	return false
}

// ValidateRoutes validates the whole desired route set against the actual
// subscription declarations and the effective daemon/controller listen ports.
func ValidateRoutes(routes []Route, cfg store.Config, daemonListen string, subscriptions map[string]struct{}) error {
	return ValidateRoutesWithTailscale(routes, cfg, daemonListen, subscriptions, store.DefaultTailscaleConfig())
}

// ValidateRoutesWithTailscale validates routes including Tailscale outbound
// references and userspace.outbound.listen port reservation.
func ValidateRoutesWithTailscale(routes []Route, cfg store.Config, daemonListen string, subscriptions map[string]struct{}, tsCfg store.TailscaleConfig) error {
	if daemonListen == "" {
		daemonListen = cfg.Daemon.Listen
	}
	daemon, err := store.ParseLoopbackAddrPort(daemonListen)
	if err != nil {
		return err
	}
	controller, err := store.ParseLoopbackAddrPort(cfg.Core.ControllerListen)
	if err != nil {
		return err
	}
	if daemon.Port() == controller.Port() {
		return invalidf("daemon and core controller share port %d", daemon.Port())
	}

	ports := map[uint16]string{daemon.Port(): "daemon", controller.Port(): "core controller"}
	if tsListen := tsCfg.ReservedOutboundListen(); tsListen != "" {
		tsAP, err := store.ParseLoopbackAddrPort(tsListen)
		if err != nil {
			return err
		}
		if other, exists := ports[tsAP.Port()]; exists {
			return invalidf("tailscale userspace outbound shares port %d with %q", tsAP.Port(), other)
		}
		ports[tsAP.Port()] = "tailscale userspace outbound"
	}
	tsOutbounds := tsCfg.DeclaredOutbounds()
	names := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			return err
		}
		if _, exists := names[r.Name]; exists {
			return invalidf("duplicate route name %q", r.Name)
		}
		names[r.Name] = struct{}{}
		if r.Type == External {
			continue
		}
		if _, err := store.ParseLoopbackAddr(r.EffectiveListenHost(cfg)); err != nil {
			return err
		}
		if other, exists := ports[r.ListenPort]; exists {
			return invalidf("route %q shares listen port %d with %q", r.Name, r.ListenPort, other)
		}
		ports[r.ListenPort] = r.Name
		for _, sub := range r.AllSubscriptions() {
			if _, exists := subscriptions[sub]; !exists {
				return invalidf("route %q references undeclared subscription %q", r.Name, sub)
			}
		}
		for _, ts := range r.Tailscale {
			if _, exists := tsOutbounds[ts]; !exists {
				return invalidf("route %q references undeclared or inactive tailscale outbound %q", r.Name, ts)
			}
		}
	}
	return nil
}

// CheckNameReservation runs while the caller holds LOCK_EX. The WAL must be
// read before state.json so publication cannot move a reservation unseen
// from the WAL into state.json between the reads. isNew reports whether the
// name is absent from the current desired route list.
func CheckNameReservation(lock *store.ConfigLock, candidate Route, isNew bool, txs InFlightTxReader, state RuntimeStateReader) error {
	if !lock.Exclusive() {
		return invalidf("route name reservation check requires an exclusive config lock")
	}
	tx, err := txs.ReadInFlightTx()
	if err != nil {
		return err
	}
	if tx != nil && (isNew || candidate.Type == External) && slices.Contains(tx.CandidateRouteNames, candidate.Name) {
		return invalidf("route name %q is reserved by an in-flight managed route", candidate.Name)
	}
	published, err := state.ReadRuntimeState()
	if err != nil {
		return err
	}
	if active, ok := published.Routes[candidate.Name]; ok && (isNew || Type(active.Type) != candidate.Type) {
		return invalidf("route name %q is reserved by a published %s route", candidate.Name, active.Type)
	}
	return nil
}
