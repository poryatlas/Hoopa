package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

type RoutingPolicy struct {
	SchemaVersion string        `yaml:"schema_version"`
	Whitelist     []Rule        `yaml:"whitelist"`
	Blacklist     []Rule        `yaml:"blacklist"`
	GFWList       GFWListConfig `yaml:"gfwlist"`
}

type Rule struct {
	Type  string `yaml:"type"`
	Value string `yaml:"value"`
}

type GFWListConfig struct {
	Enabled    bool              `yaml:"enabled"`
	SourceURL  string            `yaml:"source_url"`
	SourceFile string            `yaml:"source_file"`
	Fetch      store.FetchConfig `yaml:"fetch"`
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
	for _, list := range []struct {
		name  string
		rules []Rule
	}{{"whitelist", p.Whitelist}, {"blacklist", p.Blacklist}} {
		for i := range list.rules {
			if !list.rules[i].normalize() {
				return RoutingPolicy{}, invalidf("invalid routing.yaml %s[%d] type or value", list.name, i)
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
func LoadGFWList(cache *store.Root, enabled bool) ([]string, error) {
	if !enabled {
		return nil, nil
	}
	_, domains, err := readGFWListCache(cache)
	if err == nil && len(domains) == 0 {
		err = invalidf("gfwlist.enabled requires a valid cached domain list")
	}
	return domains, err
}

func readGFWListCache(cache *store.Root) (gfwListMeta, []string, error) {
	var meta gfwListMeta
	if err := cache.ReadJSON(gfwListMetaName, &meta); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return gfwListMeta{}, nil, nil
		}
		return gfwListMeta{}, nil, err
	}
	if !store.IsSHA256(meta.SHA256) {
		return gfwListMeta{}, nil, invalidf("invalid GFWList cache digest")
	}
	data, err := cache.ReadFile(gfwListPayloadName(meta.SHA256))
	if errors.Is(err, fs.ErrNotExist) {
		return gfwListMeta{}, nil, invalidf("cached GFWList domain list is missing")
	}
	if err != nil {
		return gfwListMeta{}, nil, err
	}
	if store.SHA256Hex(data) != meta.SHA256 {
		return gfwListMeta{}, nil, invalidf("cached GFWList domain list has a digest mismatch")
	}
	var domains []string
	for line := range strings.Lines(string(data)) {
		domain := strings.ToLower(strings.TrimSpace(line))
		if domain == "" {
			continue
		}
		if !validDomain(domain) {
			return gfwListMeta{}, nil, invalidf("cached GFWList contains an invalid domain")
		}
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		return gfwListMeta{}, nil, invalidf("cached GFWList domain list must be non-empty")
	}
	slices.Sort(domains)
	return meta, slices.Compact(domains), nil
}
