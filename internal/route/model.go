package route

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

type Type = store.RouteType

const (
	External   Type = "external"
	RuleRouted Type = "rule-routed"
	Pinned     Type = "pinned"
)

type Route store.RouteDeclaration

type Filter = store.RouteFilter

type StrategyOptions = store.RouteStrategyOptions

type Tier = store.RouteTier

type EffectiveStrategyOptions struct {
	URL       string
	Interval  int
	Tolerance int
	Timeout   int
	Lazy      bool
}

type File struct {
	SchemaVersion string  `yaml:"schema_version"`
	Routes        []Route `yaml:"routes"`
}

func LoadRoutes(lock *store.ConfigLock) (File, error) {
	data, err := lock.ReadRoutes()
	if errors.Is(err, fs.ErrNotExist) {
		return File{SchemaVersion: store.SchemaVersion, Routes: []Route{}}, nil
	}
	if err != nil {
		return File{}, err
	}
	var file File
	if err := store.DecodeYAML(data, &file); err != nil {
		return File{}, err
	}
	if file.SchemaVersion != store.SchemaVersion || file.Routes == nil {
		return File{}, fmt.Errorf("%w: routes.yaml must contain a v1 route list", store.ErrValidation)
	}
	names := make(map[string]struct{}, len(file.Routes))
	for i := range file.Routes {
		declared := &file.Routes[i]
		if declared.RingDomains != nil {
			domains, err := declared.NormalizedRingDomains()
			if err != nil {
				return File{}, err
			}
			declared.RingDomains = domains
		}
		if _, exists := names[declared.Name]; exists {
			return File{}, invalidf("duplicate route name %q", declared.Name)
		}
		names[declared.Name] = struct{}{}
	}
	return file, nil
}

func (r Route) EffectiveListenHost(cfg store.Config) string {
	if r.ListenHost == "" {
		return cfg.Core.ListenerBind
	}
	return r.ListenHost
}

func (r Route) EffectiveEmptyPolicy() string {
	if r.EmptyPolicy == "" {
		return "block"
	}
	return r.EmptyPolicy
}

func (r Route) EffectiveStrategy() string {
	if r.Strategy == "" {
		return "select"
	}
	return r.Strategy
}

func (r Route) HasTiers() bool { return len(r.Tiers) > 0 }

func (r Route) IsPureDispatcher() bool {
	return r.Type == RuleRouted && r.EffectiveRuleMode() == "rules" && len(r.Subscriptions) == 0
}

func (r Route) AllSubscriptions() []string {
	if !r.HasTiers() {
		return r.Subscriptions
	}
	seen := make(map[string]struct{})
	var out []string
	for _, tier := range r.Tiers {
		for _, s := range tier.Subscriptions {
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	return out
}

func (r Route) EffectiveDefaultTarget() string {
	if r.DefaultTarget == "" {
		return "DIRECT"
	}
	return r.DefaultTarget
}

func (r Route) EffectiveRuleMode() string {
	if r.RuleMode == "" {
		return "custom"
	}
	return r.RuleMode
}

func (r Route) EffectiveRuleSource() string {
	if r.Type != RuleRouted || r.EffectiveRuleMode() == "custom" || r.EffectiveRuleMode() == "rules" {
		return ""
	}
	if r.RuleSource != "" {
		return r.RuleSource
	}
	if len(r.Subscriptions) == 1 {
		return r.Subscriptions[0]
	}
	return ""
}

func (r Route) EffectiveStrategyOptions(cfg store.Config) EffectiveStrategyOptions {
	return effectiveStrategyOptions(r.StrategyOptions, cfg)
}

func EffectiveTierStrategy(t Tier) string {
	if t.Strategy == "" {
		return "url-test"
	}
	return t.Strategy
}

func EffectiveTierStrategyOptions(t Tier, cfg store.Config) EffectiveStrategyOptions {
	return effectiveStrategyOptions(t.StrategyOptions, cfg)
}

func FilterTierCandidates(t Tier, available []string) []string {
	return filterOrderedCandidates(t.Filter, available)
}

func ListenProxyURL(host string, port uint16) string {
	return "http://" + net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func (r Route) IsRingPinned() bool { return r.Type == Pinned && r.Target == store.RingTarget }

func (r Route) RingSelectorEligible(ordinary int, tripped bool) bool {
	return r.Type == RuleRouted && r.Ring == "auto" && !r.IsPureDispatcher() && ordinary > 0 && !tripped
}

func (r Route) NormalizedRingDomains() ([]string, error) {
	if r.RingDomains == nil {
		return nil, nil
	}
	if r.Type != RuleRouted || r.Ring != "auto" || len(r.RingDomains) > 256 {
		return nil, invalidf("route %q ring_domains requires ring: auto and at most 256 names", r.Name)
	}
	exact := make([]string, 0, len(r.RingDomains))
	var suffixes []string
	seen := make(map[string]struct{}, len(r.RingDomains))
	for _, d := range r.RingDomains {
		name, ok := store.NormalizeRingDomain(d)
		if !ok {
			return nil, invalidf("route %q ring_domains requires valid ASCII DNS names or *.suffix entries", r.Name)
		}
		if _, dup := seen[name]; dup {
			return nil, invalidf("route %q ring_domains contains duplicate entry after normalization", r.Name)
		}
		seen[name] = struct{}{}
		if strings.HasPrefix(name, "*.") {
			suffixes = append(suffixes, name)
		} else {
			exact = append(exact, name)
		}
	}
	slices.Sort(exact)
	slices.Sort(suffixes)
	return append(exact, suffixes...), nil
}
