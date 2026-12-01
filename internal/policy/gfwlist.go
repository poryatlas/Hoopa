package policy

import (
	"bytes"
	"encoding/base64"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

func parseGFWList(data []byte) (domains []string, skipped int, err error) {
	if decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data))); err == nil &&
		bytes.HasPrefix(decoded, []byte("[AutoProxy")) {
		data = decoded
	}
	if !utf8.Valid(data) {
		return nil, 0, invalidf("GFWList input must be UTF-8 text or base64 AutoProxy text")
	}
	seen := make(map[string]struct{})
	for line := range strings.Lines(strings.TrimPrefix(string(data), "\ufeff")) {
		if domain := gfwListDomain(strings.TrimSpace(line)); domain != "" {
			seen[domain] = struct{}{}
		} else {
			skipped++
		}
	}
	if len(seen) == 0 {
		return nil, skipped, invalidf("GFWList contains no valid positive domains")
	}
	return slices.Sorted(maps.Keys(seen)), skipped, nil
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
