package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

type RoutingPolicy struct {
	SchemaVersion string          `yaml:"schema_version"`
	Whitelist     []Rule          `yaml:"whitelist"`
	Blacklist     []Rule          `yaml:"blacklist"`
	Reject        []Rule          `yaml:"reject,omitempty"`
	RuleSets      []RuleSetConfig `yaml:"rulesets,omitempty"`
	Rules         []PolicyRule    `yaml:"rules,omitempty"`
	GFWList       GFWListConfig   `yaml:"gfwlist"`
}

// RuleSetConfig declares a Hoopa-controlled external rule-set cached and
// validated by the control plane (text/yaml inlined into sub-rules; .mrs
// pinned locally as a read-only file rule-provider).
type RuleSetConfig struct {
	Name       string                `yaml:"name" json:"name"`
	Behavior   string                `yaml:"behavior" json:"behavior"`
	Format     string                `yaml:"format" json:"format"`
	SourceURL  string                `yaml:"source_url,omitempty" json:"source_url,omitempty"`
	SourceFile string                `yaml:"source_file,omitempty" json:"source_file,omitempty"`
	URLFile    string                `yaml:"url_file,omitempty" json:"url_file,omitempty"`
	Fetch      store.FetchConfig     `yaml:"fetch" json:"fetch"`
	Refresh    *GFWListRefreshConfig `yaml:"refresh,omitempty" json:"refresh,omitempty"`
}

func (c RuleSetConfig) EffectiveRefresh() EffectiveGFWListRefreshConfig {
	eff := EffectiveGFWListRefreshConfig{
		Enabled:     false,
		IntervalSec: 86400,
		AutoApply:   false,
	}
	if c.Refresh == nil {
		return eff
	}
	if c.Refresh.Enabled != nil {
		eff.Enabled = *c.Refresh.Enabled
	}
	if c.Refresh.IntervalSec != nil {
		eff.IntervalSec = *c.Refresh.IntervalSec
	}
	if c.Refresh.AutoApply != nil {
		eff.AutoApply = *c.Refresh.AutoApply
	}
	return eff
}

func (c RuleSetConfig) HasRefreshSource() bool {
	count := 0
	if c.SourceURL != "" {
		count++
	}
	if c.SourceFile != "" {
		count++
	}
	if c.URLFile != "" {
		count++
	}
	return count == 1
}

func (c *RuleSetConfig) NormalizeAndValidate() error {
	c.Name = strings.TrimSpace(c.Name)
	c.Behavior = strings.ToLower(strings.TrimSpace(c.Behavior))
	c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	if c.Format == "" {
		c.Format = "text"
	}
	if c.Fetch.Mode == "" {
		c.Fetch.Mode = "direct"
	}
	if err := store.ValidateRouteName(c.Name); err != nil {
		return invalidf("invalid ruleset name %q: %v", c.Name, err)
	}
	switch c.Name {
	case "whitelist", "blacklist", "reject", "gfwlist":
		return invalidf("ruleset name %q is reserved", c.Name)
	}
	switch c.Behavior {
	case "domain", "ipcidr", "classical":
	default:
		return invalidf("ruleset %q behavior must be domain, ipcidr, or classical", c.Name)
	}
	switch c.Format {
	case "text", "yaml":
	case "mrs":
		if c.Behavior == "classical" {
			return invalidf("ruleset %q format mrs supports only domain or ipcidr behavior", c.Name)
		}
	default:
		return invalidf("ruleset %q format must be text, yaml, or mrs", c.Name)
	}
	if err := c.Fetch.Validate(); err != nil {
		return err
	}
	sources := 0
	if c.SourceURL != "" {
		if store.ValidateFetchURL(c.SourceURL) != nil {
			return invalidf("ruleset %q source_url must be an HTTP or HTTPS URL", c.Name)
		}
		sources++
	}
	if c.SourceFile != "" {
		if strings.ContainsRune(c.SourceFile, 0) {
			return invalidf("ruleset %q source_file must be a valid path", c.Name)
		}
		sources++
	}
	if c.URLFile != "" {
		if !filepath.IsAbs(c.URLFile) || strings.ContainsRune(c.URLFile, 0) {
			return invalidf("ruleset %q url_file must be an absolute path", c.Name)
		}
		sources++
	}
	if sources != 1 {
		return invalidf("ruleset %q must configure exactly one of source_url, source_file, or url_file", c.Name)
	}
	refresh := c.EffectiveRefresh()
	if refresh.IntervalSec < 300 || refresh.IntervalSec > 2592000 {
		return invalidf("ruleset %q refresh.interval_sec must be between 300 and 2592000", c.Name)
	}
	return nil
}

type Rule struct {
	Type  string `yaml:"type"`
	Value string `yaml:"value"`
}

// PolicyRule is one ordered rule entry used by rule-routed listeners with
// rule_mode: rules. Target must be DIRECT, REJECT, PROXY, or a declared pool.
type PolicyRule struct {
	Type   string `yaml:"type" json:"type"`
	Value  string `yaml:"value,omitempty" json:"value,omitempty"`
	Target string `yaml:"target" json:"target"`
}

type GFWListConfig struct {
	Enabled    bool                  `yaml:"enabled"`
	SourceURL  string                `yaml:"source_url"`
	SourceFile string                `yaml:"source_file"`
	URLFile    string                `yaml:"url_file,omitempty"`
	Fetch      store.FetchConfig     `yaml:"fetch"`
	Refresh    *GFWListRefreshConfig `yaml:"refresh,omitempty"`
}

type GFWListRefreshConfig struct {
	Enabled     *bool `yaml:"enabled,omitempty" json:"enabled"`
	IntervalSec *int  `yaml:"interval_sec,omitempty" json:"interval_sec"`
	AutoApply   *bool `yaml:"auto_apply,omitempty" json:"auto_apply"`
}

type EffectiveGFWListRefreshConfig struct {
	Enabled     bool `json:"enabled"`
	IntervalSec int  `json:"interval_sec"`
	AutoApply   bool `json:"auto_apply"`
}

func (c GFWListConfig) EffectiveRefresh() EffectiveGFWListRefreshConfig {
	eff := EffectiveGFWListRefreshConfig{
		Enabled:     false,
		IntervalSec: 86400,
		AutoApply:   false,
	}
	if c.Refresh == nil {
		return eff
	}
	if c.Refresh.Enabled != nil {
		eff.Enabled = *c.Refresh.Enabled
	}
	if c.Refresh.IntervalSec != nil {
		eff.IntervalSec = *c.Refresh.IntervalSec
	}
	if c.Refresh.AutoApply != nil {
		eff.AutoApply = *c.Refresh.AutoApply
	}
	return eff
}

func (c GFWListConfig) HasRefreshSource() bool {
	count := 0
	if c.SourceURL != "" {
		count++
	}
	if c.SourceFile != "" {
		count++
	}
	if c.URLFile != "" {
		count++
	}
	return count == 1
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrValidation, fmt.Sprintf(format, args...))
}

func LoadRoutingPolicy(config *store.Root) (RoutingPolicy, error) {
	data, err := config.ReadFile("routing.yaml")
	if errors.Is(err, fs.ErrNotExist) {
		return RoutingPolicy{
			SchemaVersion: store.SchemaVersion,
			GFWList:       GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
		}, nil
	}
	if err != nil {
		return RoutingPolicy{}, err
	}
	return ParseRoutingPolicy(data)
}

func ParseRoutingPolicy(data []byte) (RoutingPolicy, error) {
	p := RoutingPolicy{GFWList: GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}}}
	if err := store.DecodeYAML(data, &p); err != nil {
		return RoutingPolicy{}, err
	}
	if p.SchemaVersion != store.SchemaVersion {
		return RoutingPolicy{}, invalidf("routing.yaml schema_version must be v1")
	}
	if err := p.GFWList.Fetch.Validate(); err != nil {
		return RoutingPolicy{}, err
	}
	if p.GFWList.SourceURL != "" && store.ValidateFetchURL(p.GFWList.SourceURL) != nil {
		return RoutingPolicy{}, invalidf("gfwlist.source_url must be an HTTP or HTTPS URL")
	}
	if p.GFWList.SourceFile != "" && strings.ContainsRune(p.GFWList.SourceFile, 0) {
		return RoutingPolicy{}, invalidf("gfwlist.source_file must be a valid path")
	}
	if p.GFWList.URLFile != "" && (!filepath.IsAbs(p.GFWList.URLFile) || strings.ContainsRune(p.GFWList.URLFile, 0)) {
		return RoutingPolicy{}, invalidf("gfwlist.url_file must be an absolute path")
	}
	sources := 0
	if p.GFWList.SourceURL != "" {
		sources++
	}
	if p.GFWList.SourceFile != "" {
		sources++
	}
	if p.GFWList.URLFile != "" {
		sources++
	}
	if sources > 1 {
		return RoutingPolicy{}, invalidf("gfwlist may configure at most one of source_url, source_file, or url_file")
	}
	refresh := p.GFWList.EffectiveRefresh()
	if refresh.IntervalSec < 300 || refresh.IntervalSec > 604800 {
		return RoutingPolicy{}, invalidf("gfwlist.refresh.interval_sec must be between 300 and 604800")
	}
	for _, list := range []struct {
		name  string
		rules []Rule
	}{{"whitelist", p.Whitelist}, {"blacklist", p.Blacklist}, {"reject", p.Reject}} {
		for i := range list.rules {
			if !list.rules[i].normalize() {
				return RoutingPolicy{}, invalidf("invalid routing.yaml %s[%d] type or value", list.name, i)
			}
		}
	}
	rulesetNames := make(map[string]struct{}, len(p.RuleSets))
	for i := range p.RuleSets {
		if err := p.RuleSets[i].NormalizeAndValidate(); err != nil {
			return RoutingPolicy{}, err
		}
		if _, dup := rulesetNames[p.RuleSets[i].Name]; dup {
			return RoutingPolicy{}, invalidf("duplicate ruleset %q in routing.yaml", p.RuleSets[i].Name)
		}
		rulesetNames[p.RuleSets[i].Name] = struct{}{}
	}
	for i := range p.Rules {
		if err := p.Rules[i].Normalize(); err != nil {
			return RoutingPolicy{}, invalidf("invalid routing.yaml rules[%d]: %v", i, err)
		}
		if p.Rules[i].Type == "ruleset" {
			if _, ok := rulesetNames[p.Rules[i].Value]; !ok {
				return RoutingPolicy{}, invalidf("routing.yaml rules[%d] references undeclared ruleset %q", i, p.Rules[i].Value)
			}
		}
	}
	return p, nil
}

var (
	hostnameLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	domainKeyword = regexp.MustCompile(`^[a-z0-9._-]{1,253}$`)
	geoIPCode     = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,62}$`)
	geoSiteToken  = regexp.MustCompile(`^[a-z0-9][a-z0-9_!-]{0,127}$`)
)

func (r *Rule) normalize() bool {
	switch r.Type {
	case "domain", "domain_suffix":
		r.Value = strings.ToLower(strings.TrimSuffix(r.Value, "."))
		if r.Type == "domain_suffix" {
			r.Value = strings.TrimPrefix(r.Value, ".")
		}
		return validDomain(r.Value)
	case "domain_keyword":
		r.Value = strings.ToLower(r.Value)
		return domainKeyword.MatchString(r.Value)
	case "ip_cidr", "ip_cidr6":
		p, err := netip.ParsePrefix(r.Value)
		if err != nil || p.Addr().Is4() != (r.Type == "ip_cidr") || p.Addr().Is4In6() {
			return false
		}
		r.Value = p.Masked().String()
		return true
	case "geoip":
		r.Value = strings.ToUpper(r.Value)
		return geoIPCode.MatchString(r.Value)
	case "geosite":
		r.Value = strings.ToLower(r.Value)
		return geoSiteToken.MatchString(r.Value)
	default:
		return false
	}
}

// Normalize validates and normalizes an ordered PolicyRule entry.
func (r *PolicyRule) Normalize() error {
	r.Type = strings.ToLower(strings.TrimSpace(r.Type))
	r.Value = strings.TrimSpace(r.Value)
	r.Target = strings.TrimSpace(r.Target)
	if r.Target == store.RingProxy {
		return fmt.Errorf("reserved Ring proxy name cannot be a policy target")
	}
	switch strings.ToUpper(r.Target) {
	case "RING":
		if r.Target != store.RingTarget {
			return fmt.Errorf("use the lowercase Ring target ring")
		}
	case "DIRECT", "REJECT", "PROXY":
		r.Target = strings.ToUpper(r.Target)
	case "PASS", "COMPATIBLE":
		return fmt.Errorf("reserved target %q is not allowed", r.Target)
	default:
		if err := store.ValidateRouteName(r.Target); err != nil {
			return fmt.Errorf("target must be DIRECT, REJECT, PROXY, or a valid pool name")
		}
	}
	switch r.Type {
	case "whitelist", "reject", "blacklist", "gfwlist":
		if r.Value != "" {
			return fmt.Errorf("built-in set rule %q does not accept a value", r.Type)
		}
		return nil
	case "ruleset":
		if r.Value == "" || store.ValidateRouteName(r.Value) != nil {
			return fmt.Errorf("ruleset rule requires a valid ruleset name")
		}
		return nil
	default:
		atomic := Rule{Type: r.Type, Value: r.Value}
		if !atomic.normalize() {
			return fmt.Errorf("invalid rule type %q or value %q", r.Type, r.Value)
		}
		r.Value = atomic.Value
		return nil
	}
}

// ValidDomain reports whether domain is a normalized, non-IP hostname.
func ValidDomain(domain string) bool {
	return validDomain(domain)
}

func validDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// MihomoRule renders a normalized rule using a compiler-owned target.
func (r Rule) MihomoRule(target string) string {
	matchType := strings.ReplaceAll(strings.ToUpper(r.Type), "_", "-")
	rule := matchType + "," + r.Value + "," + target
	switch r.Type {
	case "ip_cidr", "ip_cidr6", "geoip":
		rule += ",no-resolve"
	}
	return rule
}

// LoadGFWList verifies the content-addressed domain file read under the
// caller's config lock. It never fetches data or writes to the cache.
func LoadGFWList(cache *store.Root, enabled bool) (GFWListRules, error) {
	if !enabled {
		return GFWListRules{}, nil
	}
	_, rules, err := readGFWListCache(cache)
	if err == nil && len(rules.ProxyDomains) == 0 {
		err = invalidf("gfwlist.enabled requires a valid cached domain list")
	}
	return rules, err
}

func readGFWListCache(cache *store.Root) (gfwListMeta, GFWListRules, error) {
	var meta gfwListMeta
	if err := cache.ReadJSON(gfwListMetaName, &meta); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return gfwListMeta{}, GFWListRules{}, nil
		}
		return gfwListMeta{}, GFWListRules{}, err
	}
	if !store.IsSHA256(meta.SHA256) {
		return gfwListMeta{}, GFWListRules{}, invalidf("invalid GFWList cache digest")
	}
	data, err := cache.ReadFile(gfwListPayloadName(meta.SHA256))
	if errors.Is(err, fs.ErrNotExist) {
		return gfwListMeta{}, GFWListRules{}, invalidf("cached GFWList domain list is missing")
	}
	if err != nil {
		return gfwListMeta{}, GFWListRules{}, err
	}
	if store.SHA256Hex(data) != meta.SHA256 {
		return gfwListMeta{}, GFWListRules{}, invalidf("cached GFWList domain list has a digest mismatch")
	}
	var proxyDomains, directDomains []string
	for line := range strings.Lines(string(data)) {
		entry := strings.ToLower(strings.TrimSpace(line))
		if entry == "" {
			continue
		}
		if domain, isDirect := strings.CutPrefix(entry, "!"); isDirect {
			if !validDomain(domain) {
				return gfwListMeta{}, GFWListRules{}, invalidf("cached GFWList contains an invalid domain")
			}
			directDomains = append(directDomains, domain)
			continue
		}
		if !validDomain(entry) {
			return gfwListMeta{}, GFWListRules{}, invalidf("cached GFWList contains an invalid domain")
		}
		proxyDomains = append(proxyDomains, entry)
	}
	if len(proxyDomains) == 0 {
		return gfwListMeta{}, GFWListRules{}, invalidf("cached GFWList domain list must be non-empty")
	}
	slices.Sort(proxyDomains)
	slices.Sort(directDomains)
	return meta, GFWListRules{
		ProxyDomains:  slices.Compact(proxyDomains),
		DirectDomains: slices.Compact(directDomains),
	}, nil
}
