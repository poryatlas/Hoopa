package envfmt

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

var proxyVariables = [...]string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "no_proxy",
}

type assignment struct{ name, value string }

func proxyAssignments(resolved route.ResolvedRoute) []assignment {
	assignments := make([]assignment, 0, len(proxyVariables))
	for _, name := range proxyVariables {
		value := resolved.ProxyURL
		if name == "NO_PROXY" || name == "no_proxy" {
			value = resolved.NoProxy
		}
		assignments = append(assignments, assignment{name, value})
	}
	return assignments
}

func ChildEnvironment(parent []string, resolved route.ResolvedRoute) []string {
	child := make([]string, 0, len(parent)+len(proxyVariables)+1)
	for _, item := range parent {
		name, _, _ := strings.Cut(item, "=")
		if name != "HOOPA_ROUTE" && !slices.Contains(proxyVariables[:], name) {
			child = append(child, item)
		}
	}
	for _, item := range proxyAssignments(resolved) {
		child = append(child, item.name+"="+item.value)
	}
	return append(child, "HOOPA_ROUTE="+resolved.Route)
}

func ValidTarget(target string) bool {
	switch target {
	case "bash", "zsh", "fish", "pwsh", "cursor", "node", "pi", "docker", "dotenv", "ide", "t3-acp":
		return true
	default:
		return false
	}
}

func Show(target string, resolved route.ResolvedRoute, dockerHost *string, inv Invocation) (string, error) {
	if target == "t3-acp" {
		var snippet strings.Builder
		encoder := json.NewEncoder(&snippet)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		err := encoder.Encode(struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}{inv.Executable, append(inv.homeArgs(), "run", resolved.Route, "--", "<agent-cmd>")})
		return snippet.String(), err
	}
	if target == "docker" {
		return dockerSnippet(resolved, dockerHost)
	}

	items := proxyAssignments(resolved)
	switch target {
	case "cursor", "node":
		items = append(items,
			assignment{"NODE_USE_ENV_PROXY", "1"},
			assignment{"GLOBAL_AGENT_HTTP_PROXY", resolved.ProxyURL},
			assignment{"GLOBAL_AGENT_HTTPS_PROXY", resolved.ProxyURL},
			assignment{"GLOBAL_AGENT_NO_PROXY", resolved.NoProxy},
		)
	case "pi":
		items = append(items, assignment{"PI_PROXY_CURSOR", resolved.ProxyURL})
	case "bash", "zsh", "fish", "pwsh", "dotenv", "ide":
	default:
		return "", fmt.Errorf("unsupported env show target")
	}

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
	for _, item := range proxyAssignments(resolved) {
		fmt.Fprintf(&snippet, "  -e %s \\\n", shellQuote("bash", item.name+"="+item.value))
	}
	snippet.WriteString("  IMAGE [COMMAND...]\n")
	return snippet.String(), nil
}
