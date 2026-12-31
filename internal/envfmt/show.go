package envfmt

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func ValidTarget(target string, custom map[string]store.EnvProfile) bool {
	if IsStaticOnlyTarget(target) {
		return true
	}
	_, ok := ResolveProfile(target, custom)
	return ok
}

// LaunchSnippet captures the logical route and invocation only. The caller
// replaces the final placeholder with one or more literal argv elements.
func LaunchSnippet(target, routeName string, inv Invocation, custom map[string]store.EnvProfile) (string, error) {
	profile, ok := ResolveProfile(target, custom)
	if !ok {
		return "", fmt.Errorf("unsupported launch profile")
	}
	return launchJSON(inv, append(inv.homeArgs(), "run", routeName, "--target", profile.Name, "--", "<command>"))
}

func launchJSON(inv Invocation, args []string) (string, error) {
	// encoding/json replaces malformed bytes with U+FFFD, which can point a
	// saved launch at a different executable or home on Linux.
	if !utf8.ValidString(inv.Executable) || !utf8.ValidString(inv.Home) {
		return "", fmt.Errorf("%w: launch paths must be valid UTF-8", store.ErrValidation)
	}
	var snippet strings.Builder
	encoder := json.NewEncoder(&snippet)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}{inv.Executable, args})
	return snippet.String(), err
}

func Show(target string, resolved route.ResolvedRoute, dockerHost *string, inv Invocation, custom map[string]store.EnvProfile) (string, error) {
	if !ValidTarget(target, custom) {
		return "", fmt.Errorf("unsupported env show target")
	}
	if target == "exec" {
		return launchJSON(inv, append(inv.homeArgs(), "run", resolved.Route, "--", "<command>"))
	}
	if target == "docker" {
		return dockerSnippet(resolved, dockerHost)
	}

	profile := Profile{Name: "generic", Extends: "generic"}
	if resolvedProfile, ok := ResolveProfile(target, custom); ok {
		profile = resolvedProfile
	}
	items := profileAssignments(resolved, profile)
	var snippet strings.Builder
	if target == "bash" || target == "zsh" {
		snippet.WriteString("export")
		for _, item := range items {
			fmt.Fprintf(&snippet, " %s=%s", item.name, shellQuote(target, item.value))
		}
		snippet.WriteByte('\n')
		return snippet.String(), nil
	}

	for _, item := range items {
		switch target {
		case "fish":
			fmt.Fprintf(&snippet, "set -gx %s %s\n", item.name, shellQuote(target, item.value))
		case "pwsh":
			fmt.Fprintf(&snippet, "$env:%s = %s\n", item.name, shellQuote(target, item.value))
		default:
			quoted, err := quoteDotenv(item.value)
			if err != nil {
				return "", fmt.Errorf("%s: %w", item.name, err)
			}
			fmt.Fprintf(&snippet, "%s=%s\n", item.name, quoted)
		}
	}
	return snippet.String(), nil
}

func quoteDotenv(value string) (string, error) {
	// Dotenv parsers can interpret literal \n and \r in double quotes.
	singleQuoted := strings.ContainsRune(value, '"') || strings.Contains(value, `\n`) || strings.Contains(value, `\r`)
	if strings.ContainsAny(value, "\x00\r\n") || (singleQuoted && strings.ContainsRune(value, '\'')) {
		return "", fmt.Errorf("%w: value cannot be represented losslessly in dotenv", store.ErrValidation)
	}
	if singleQuoted {
		return "'" + value + "'", nil
	}
	if strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("#'\\`", r)
	}) {
		return `"` + value + `"`, nil
	}
	return value, nil
}

func dockerSnippet(resolved route.ResolvedRoute, override *string) (string, error) {
	if err := route.ValidateExternalURL(resolved.ProxyURL); err != nil {
		return "", err
	}
	endpoint, _ := url.Parse(resolved.ProxyURL)
	hostname := endpoint.Hostname()
	addr, _ := netip.ParseAddr(hostname)
	var snippet strings.Builder
	option := ""
	if override != nil {
		host := *override
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		scheme, _, _ := strings.Cut(resolved.ProxyURL, "://")
		replaced := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, endpoint.Port())}
		resolved.ProxyURL = replaced.String()
		if host == "" || strings.ContainsAny(host, "/?#@[]") || route.ValidateExternalURL(resolved.ProxyURL) != nil {
			return "", fmt.Errorf("%w: --docker-host must be a hostname or IP address", store.ErrValidation)
		}
		if host == "host.docker.internal" {
			option = " --add-host=host.docker.internal:host-gateway"
		}
	} else if strings.EqualFold(strings.TrimSuffix(hostname, "."), "localhost") || addr.Unmap().IsLoopback() {
		option = " --network=host"
		snippet.WriteString("# On Linux, loopback listeners require --network=host.\n")
		snippet.WriteString("# For bridge networking, use a bridge-reachable proxy or relay with --docker-host <host>\n")
		snippet.WriteString("# and --add-host=host.docker.internal:host-gateway when using the host gateway.\n")
	}
	fmt.Fprintf(&snippet, "docker run%s \\\n", option)
	for _, item := range profileAssignments(resolved, Profile{Name: "generic", Extends: "generic"}) {
		fmt.Fprintf(&snippet, "  -e %s \\\n", shellQuote("bash", item.name+"="+item.value))
	}
	snippet.WriteString("  IMAGE [COMMAND...]\n")
	return snippet.String(), nil
}

// ValidateRingNoProxy checks the effective published list shared by Show,
// shell activation and child environments. Never resolve host names here.
func ValidateRingNoProxy(entries, domains []string, pinned bool) error {
	protected := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48"), netip.MustParsePrefix("::ffff:100.64.0.0/106")}
	invalid := fmt.Errorf("%w: NO_PROXY would bypass a protected Ring destination", store.ErrValidation)
	for _, entry := range entries {
		for _, raw := range strings.FieldsFunc(entry, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			name := strings.ToLower(raw)
			if pinned && name != "localhost" && name != "127.0.0.1" && name != "::1" && name != "[::1]" {
				return invalid
			}
			if host, _, err := net.SplitHostPort(name); err == nil {
				name = host
			}
			name = strings.TrimSuffix(strings.Trim(name, "[]"), ".")
			if prefix, err := netip.ParsePrefix(name); err == nil {
				for _, p := range protected {
					if p.Overlaps(prefix) {
						return invalid
					}
				}
				continue
			}
			if ip, err := netip.ParseAddr(name); err == nil {
				for _, p := range protected {
					if p.Contains(ip.WithZone("").Unmap()) {
						return invalid
					}
				}
				continue
			}
			name = strings.TrimPrefix(strings.TrimPrefix(name, "*."), ".")
			if name == "" || strings.ContainsAny(name, "*?") || name == "ts.net" || name == "net" || strings.HasSuffix(name, ".ts.net") {
				return invalid
			}
			for _, rawDomain := range domains {
				domain := strings.ToLower(strings.TrimSuffix(rawDomain, "."))
				if suffix, isWild := strings.CutPrefix(domain, "*."); isWild {
					if name == suffix || strings.HasSuffix(suffix, "."+name) || strings.HasSuffix(name, "."+suffix) {
						return invalid
					}
					continue
				}
				if domain == name || strings.HasSuffix(domain, "."+name) {
					return invalid
				}
			}
		}
	}
	return nil
}
