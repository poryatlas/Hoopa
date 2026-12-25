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

var subscriptionName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidateNamespacedNode verifies that a persisted or referenced node uses the
// canonical "<subscription>::<raw-name>" namespace format.
func ValidateNamespacedNode(node string) error {
	sub, raw, ok := strings.Cut(node, "::")
	if !ok || !subscriptionName.MatchString(sub) || strings.HasPrefix(sub, "hoopa-") || strings.TrimSpace(raw) == "" {
		return invalidf("node %q must use <subscription>::<node> namespace format", node)
	}
	return nil
}

// ValidateSelectionNode verifies that a persisted route selection targets
// either a namespaced remote node or a managed auto group ("hoopa-auto::<route>").
func ValidateSelectionNode(node string) error {
	if routeName, ok := strings.CutPrefix(node, "hoopa-auto::"); ok {
		if err := store.ValidateRouteName(routeName); err != nil {
			return invalidf("node %q must reference a valid route auto group", node)
		}
		return nil
	}
	return ValidateNamespacedNode(node)
}

func (r Route) Validate() error {
	if err := store.ValidateRouteName(r.Name); err != nil {
		return err
	}
	switch r.Type {
	case External:
		if r.ListenHost != "" || r.ListenPort != 0 || len(r.Subscriptions) != 0 ||
			len(r.Filter.Include) != 0 || len(r.Filter.Exclude) != 0 || len(r.Filter.Nodes) != 0 ||
			r.EmptyPolicy != "" || r.Strategy != "" || r.StrategyOptions != nil ||
			r.RuleMode != "" || r.RuleSource != "" {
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
	switch r.EffectiveEmptyPolicy() {
	case "block", "reject":
	default:
		return invalidf("route %q empty_policy must be block or reject", r.Name)
	}
	if len(r.Subscriptions) == 0 {
		return invalidf("route %q requires at least one subscription", r.Name)
	}
	for _, sub := range r.Subscriptions {
		if !subscriptionName.MatchString(sub) || strings.HasPrefix(sub, "hoopa-") {
			return invalidf("route %q has an invalid subscription name", r.Name)
		}
	}
	for _, patterns := range [][]string{r.Filter.Include, r.Filter.Exclude} {
		for _, pattern := range patterns {
			if _, err := regexp.Compile(pattern); err != nil {
				return invalidf("route %q has an invalid filter regexp", r.Name)
			}
		}
	}
	for _, node := range r.Filter.Nodes {
		sub, raw, ok := strings.Cut(node, "::")
		if !ok || strings.TrimSpace(raw) == "" || !slices.Contains(r.Subscriptions, sub) {
			return invalidf("route %q filter.nodes requires <subscription>::<node> in a declared route subscription", r.Name)
		}
	}
	strategy := r.EffectiveStrategy()
	switch strategy {
	case "select":
		if r.StrategyOptions != nil {
			return invalidf("route %q strategy_options is not allowed when strategy is select", r.Name)
		}
	case "url-test", "fallback":
		if opts := r.StrategyOptions; opts != nil {
			if opts.URL != "" {
				if err := store.ValidateProbeURL(opts.URL); err != nil {
					return invalidf("route %q strategy_options.url must be an HTTP or HTTPS URL without userinfo", r.Name)
				}
			}
			if opts.Interval != nil && (*opts.Interval < 15 || *opts.Interval > 86400) {
				return invalidf("route %q strategy_options.interval must be between 15 and 86400", r.Name)
			}
			if opts.Tolerance != nil {
				if strategy != "url-test" {
					return invalidf("route %q strategy_options.tolerance is only valid for url-test strategy", r.Name)
				}
				if *opts.Tolerance < 0 || *opts.Tolerance > 5000 {
					return invalidf("route %q strategy_options.tolerance must be between 0 and 5000", r.Name)
				}
			}
			if opts.Timeout != nil && (*opts.Timeout < 500 || *opts.Timeout > 30000) {
				return invalidf("route %q strategy_options.timeout must be between 500 and 30000", r.Name)
			}
		}
	default:
		return invalidf("route %q strategy must be select, url-test, or fallback", r.Name)
	}
	if r.Type == Pinned {
		if r.RuleMode != "" || r.RuleSource != "" {
			return invalidf("pinned route %q cannot configure rule_mode or rule_source", r.Name)
		}
		return nil
	}
	switch r.EffectiveRuleMode() {
	case "custom":
		if r.RuleSource != "" {
			return invalidf("route %q rule_source requires rule_mode hybrid or subscription", r.Name)
		}
	case "hybrid", "subscription":
		if r.RuleSource != "" {
			if !subscriptionName.MatchString(r.RuleSource) || strings.HasPrefix(r.RuleSource, "hoopa-") ||
				!slices.Contains(r.Subscriptions, r.RuleSource) {
				return invalidf("route %q rule_source must reference a subscription bound to the route", r.Name)
			}
		} else if len(r.Subscriptions) != 1 {
			return invalidf("route %q rule_source is required when binding multiple subscriptions", r.Name)
		}
	default:
		return invalidf("route %q rule_mode must be custom, hybrid, or subscription", r.Name)
	}
	return nil
}

// FilterCandidates applies a validated route's ordering and regex filters to
// namespaced nodes in subscription order. Unknown and repeated names are ignored.
func (r Route) FilterCandidates(available []string) []string {
	remaining := make(map[string]bool, len(available))
	for _, name := range available {
		remaining[name] = true
	}
	ordered := available
	if len(r.Filter.Nodes) > 0 {
		ordered = r.Filter.Nodes
	}
	include := compileRegexps(r.Filter.Include)
	exclude := compileRegexps(r.Filter.Exclude)
	candidates := []string{}
	for _, name := range ordered {
		if remaining[name] && (len(include) == 0 || matchesOne(include, name)) && !matchesOne(exclude, name) {
			candidates = append(candidates, name)
			delete(remaining, name)
		}
	}
	return candidates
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
		for _, sub := range r.Subscriptions {
			if _, exists := subscriptions[sub]; !exists {
				return invalidf("route %q references undeclared subscription %q", r.Name, sub)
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
