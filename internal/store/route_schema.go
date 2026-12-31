package store

import "strings"

const (
	RingTarget = "ring"
	RingProxy  = "hoopa-ring-default"
)

// NormalizeRingDomain accepts exact ASCII DNS names (with an optional single
// trailing dot) and bounded leading "*." custom suffixes in route declarations.
func NormalizeRingDomain(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if rest, wild := strings.CutPrefix(raw, "*."); wild {
		suffix, ok := ringDNS(rest)
		if !ok || !validRingWildcardSuffix(suffix) {
			return "", false
		}
		return "*." + suffix, true
	}
	name, ok := ringDNS(raw)
	if !ok || name == "ts.net" {
		return "", false
	}
	return name, true
}

func validRingWildcardSuffix(suffix string) bool {
	if suffix == "ts.net" || strings.HasSuffix(suffix, ".ts.net") {
		return false
	}
	labels := strings.Split(suffix, ".")
	if len(labels) < 2 {
		return false
	}
	if _, public := ringPublicMultiLabelSuffixes[suffix]; public {
		return false
	}
	if len(labels) == 2 && len(labels[1]) == 2 {
		if _, sld := ringCCTLDSecondLevelPublic[labels[0]]; sld {
			return false
		}
	}
	return true
}

var ringPublicMultiLabelSuffixes = map[string]struct{}{
	"in-addr.arpa":           {},
	"ip6.arpa":               {},
	"eu.org":                 {},
	"uk.com":                 {},
	"us.com":                 {},
	"de.com":                 {},
	"cn.com":                 {},
	"jpn.com":                {},
	"gb.com":                 {},
	"gb.net":                 {},
	"uk.net":                 {},
	"se.net":                 {},
	"sa.com":                 {},
	"za.com":                 {},
	"br.com":                 {},
	"ru.com":                 {},
	"eu.com":                 {},
	"no.com":                 {},
	"hu.com":                 {},
	"qc.com":                 {},
	"uy.com":                 {},
	"ar.com":                 {},
	"kr.com":                 {},
	"gr.com":                 {},
	"ae.org":                 {},
	"co.com":                 {},
	"fed.us":                 {},
	"isa.us":                 {},
	"nsn.us":                 {},
	"dni.us":                 {},
	"k12.us":                 {},
	"cc.us":                  {},
	"lib.us":                 {},
	"state.us":               {},
	"kids.us":                {},
	"github.io":              {},
	"gitlab.io":              {},
	"pages.dev":              {},
	"workers.dev":            {},
	"appspot.com":            {},
	"amazonaws.com":          {},
	"s3.amazonaws.com":       {},
	"cloudfront.net":         {},
	"azurewebsites.net":      {},
	"blob.core.windows.net":  {},
	"storage.googleapis.com": {},
	"herokuapp.com":          {},
	"vercel.app":             {},
	"netlify.app":            {},
	"web.app":                {},
	"firebaseapp.com":        {},
	"run.app":                {},
	"fly.dev":                {},
	"blogspot.com":           {},
	"wordpress.com":          {},
	"fastly.net":             {},
	"akamaiedge.net":         {},
	"edgesuite.net":          {},
}

var ringCCTLDSecondLevelPublic = map[string]struct{}{
	"ac":     {},
	"ad":     {},
	"asn":    {},
	"biz":    {},
	"co":     {},
	"com":    {},
	"ed":     {},
	"edu":    {},
	"firm":   {},
	"gen":    {},
	"go":     {},
	"gob":    {},
	"gov":    {},
	"govt":   {},
	"gr":     {},
	"id":     {},
	"idv":    {},
	"in":     {},
	"ind":    {},
	"info":   {},
	"int":    {},
	"lg":     {},
	"ltd":    {},
	"me":     {},
	"mil":    {},
	"mod":    {},
	"name":   {},
	"ne":     {},
	"net":    {},
	"nhs":    {},
	"nic":    {},
	"nom":    {},
	"or":     {},
	"org":    {},
	"per":    {},
	"plc":    {},
	"police": {},
	"pp":     {},
	"pro":    {},
	"re":     {},
	"res":    {},
	"sch":    {},
	"web":    {},
}

// FrozenRingBinding reads enrollment evidence without taking the manager's
// lifetime writer lock. This read-only view must never be used to grant access.
func FrozenRingBinding(state *Root) (RingTailnetBinding, error) {
	dir, err := state.OpenDir("ring")
	if err != nil {
		return RingTailnetBinding{}, err
	}
	defer dir.Close()
	records, err := (&RingStateStore{root: dir}).read()
	if err != nil {
		return RingTailnetBinding{}, err
	}
	return records.Binding, nil
}

type RouteType string

// RouteDeclaration is the v1 YAML entry shared by route loading and recovery.
type RouteDeclaration struct {
	Name            string                `yaml:"name" json:"name"`
	Type            RouteType             `yaml:"type" json:"type"`
	Description     string                `yaml:"description,omitempty" json:"description,omitempty"`
	ProxyURL        string                `yaml:"proxy_url,omitempty" json:"proxy_url,omitempty"`
	ListenHost      string                `yaml:"listen_host,omitempty" json:"listen_host,omitempty"`
	ListenPort      uint16                `yaml:"listen_port,omitempty" json:"listen_port,omitempty"`
	Subscriptions   []string              `yaml:"subscriptions,omitempty" json:"subscriptions,omitempty"`
	Tailscale       []string              `yaml:"tailscale,omitempty" json:"tailscale,omitempty"`
	Filter          RouteFilter           `yaml:"filter,omitempty" json:"filter,omitzero"`
	Tiers           []RouteTier           `yaml:"tiers,omitempty" json:"tiers,omitempty"`
	EmptyPolicy     string                `yaml:"empty_policy,omitempty" json:"empty_policy,omitempty"`
	Strategy        string                `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	StrategyOptions *RouteStrategyOptions `yaml:"strategy_options,omitempty" json:"strategy_options,omitempty"`
	RuleMode        string                `yaml:"rule_mode,omitempty" json:"rule_mode,omitempty"`
	RuleSource      string                `yaml:"rule_source,omitempty" json:"rule_source,omitempty"`
	Target          string                `yaml:"target,omitempty" json:"target,omitempty"`
	Ring            string                `yaml:"ring,omitempty" json:"ring,omitempty"`
	RingDomains     []string              `yaml:"ring_domains,omitempty" json:"ring_domains,omitempty"`
	DefaultTarget   string                `yaml:"default_target,omitempty" json:"default_target,omitempty"`
	NoProxy         []string              `yaml:"no_proxy,omitempty" json:"no_proxy,omitempty"`
}

// RouteTier defines one priority tier inside an isolated pinned route's
// cross-subscription failover chain.
type RouteTier struct {
	Name            string                `yaml:"name,omitempty" json:"name,omitempty"`
	Subscriptions   []string              `yaml:"subscriptions" json:"subscriptions"`
	Filter          RouteFilter           `yaml:"filter,omitempty" json:"filter,omitzero"`
	Strategy        string                `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	StrategyOptions *RouteStrategyOptions `yaml:"strategy_options,omitempty" json:"strategy_options,omitempty"`
}

type RouteStrategyOptions struct {
	URL       string `yaml:"url,omitempty" json:"url,omitempty"`
	Interval  *int   `yaml:"interval,omitempty" json:"interval,omitempty"`
	Tolerance *int   `yaml:"tolerance,omitempty" json:"tolerance,omitempty"`
	Timeout   *int   `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Lazy      *bool  `yaml:"lazy,omitempty" json:"lazy,omitempty"`
}

type RouteFilter struct {
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Nodes   []string `yaml:"nodes,omitempty" json:"nodes,omitempty"`
}
