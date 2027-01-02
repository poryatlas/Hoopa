package policy

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

type GFWListRules struct {
	ProxyDomains  []string
	DirectDomains []string
}

func parseGFWList(data []byte) (rules GFWListRules, skipped int, err error) {
	if decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data))); err == nil &&
		bytes.HasPrefix(decoded, []byte("[AutoProxy")) {
		data = decoded
	}
	if !utf8.Valid(data) {
		return GFWListRules{}, 0, invalidf("GFWList input must be UTF-8 text or base64 AutoProxy text")
	}
	proxySeen := make(map[string]struct{})
	directSeen := make(map[string]struct{})
	for line := range strings.Lines(strings.TrimPrefix(string(data), "\ufeff")) {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "@@") {
			if domain := gfwListDirectException(trimmed); domain != "" {
				directSeen[domain] = struct{}{}
			} else {
				skipped++
			}
			continue
		}
		if domain := gfwListDomain(trimmed); domain != "" {
			proxySeen[domain] = struct{}{}
		} else {
			skipped++
		}
	}
	if len(proxySeen) == 0 {
		return GFWListRules{}, skipped, invalidf("GFWList contains no valid positive domains")
	}
	proxyDomains := make([]string, 0, len(proxySeen))
	for domain := range proxySeen {
		proxyDomains = append(proxyDomains, domain)
	}
	sort.Strings(proxyDomains)
	var directDomains []string
	if len(directSeen) > 0 {
		directDomains = make([]string, 0, len(directSeen))
		for domain := range directSeen {
			directDomains = append(directDomains, domain)
		}
		sort.Strings(directDomains)
	}
	return GFWListRules{
		ProxyDomains:  proxyDomains,
		DirectDomains: directDomains,
	}, skipped, nil
}

func serializeGFWListCache(rules GFWListRules) []byte {
	lines := make([]string, 0, len(rules.DirectDomains)+len(rules.ProxyDomains))
	for _, domain := range rules.DirectDomains {
		lines = append(lines, "!"+domain)
	}
	lines = append(lines, rules.ProxyDomains...)
	return []byte(strings.Join(lines, "\n") + "\n")
}

// gfwListDirectException conservatively accepts only pure domain-level @@
// exceptions (no non-root path, query, fragment, port, userinfo, wildcard, or
// regex) so path-scoped exceptions never bypass proxy routing for a whole host.
func gfwListDirectException(line string) string {
	rest, ok := strings.CutPrefix(line, "@@")
	if !ok || rest == "" || strings.HasPrefix(rest, "/") || strings.ContainsAny(rest, "*?#@ \t") {
		return ""
	}
	switch {
	case strings.HasPrefix(rest, "||"):
		host := strings.TrimSuffix(rest[2:], "/")
		if strings.ContainsAny(host, "/:") {
			return ""
		}
		domain := strings.ToLower(strings.Trim(host, "."))
		if !validDomain(domain) {
			return ""
		}
		return domain
	case strings.HasPrefix(rest, "|"):
		rawURL := rest[1:]
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
			u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
			return ""
		}
		if u.Path != "" && u.Path != "/" {
			return ""
		}
		hostname := u.Hostname()
		if hostname == "" || u.Host != hostname {
			return ""
		}
		domain := strings.ToLower(strings.TrimSuffix(hostname, "."))
		if !validDomain(domain) {
			return ""
		}
		return domain
	default:
		host := strings.TrimSuffix(rest, "/")
		if strings.ContainsAny(host, "/:") {
			return ""
		}
		domain := strings.ToLower(strings.Trim(host, "."))
		if !validDomain(domain) {
			return ""
		}
		return domain
	}
}

func gfwListDomain(line string) string {
	switch {
	case line == "", strings.HasPrefix(line, "#"), strings.HasPrefix(line, "!"),
		strings.HasPrefix(line, "[AutoProxy"), strings.HasPrefix(line, "@@"), strings.HasPrefix(line, "/"):
		return ""
	case strings.HasPrefix(line, "||"):
		line, _, _ = strings.Cut(line[2:], "/")
	case strings.HasPrefix(line, "|"):
		u, err := url.Parse(line[1:])
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return ""
		}
		line = u.Hostname()
	}
	domain := strings.ToLower(strings.Trim(line, "."))
	if !validDomain(domain) {
		return ""
	}
	return domain
}
