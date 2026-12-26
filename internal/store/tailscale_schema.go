package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	TailscaleFile                = "tailscale.yaml"
	DefaultTailscaleMode         = "disabled"
	DefaultTailscaledBinary      = "tailscaled"
	DefaultTailscaleBinary       = "tailscale"
	DefaultUserspaceHostname     = "hoopa-ts"
	DefaultUserspaceIdentityMode = "persistent"
	DefaultUserspaceOutboundAddr = "127.0.0.1:10855"
	DefaultControlProxyMode      = "direct"
	DefaultGateTTL               = 2 * time.Hour
	DefaultGateMaxTTL            = 12 * time.Hour
	DefaultGateWarnBefore        = 15 * time.Minute
	DefaultGateHostSocket        = "/var/run/tailscale/tailscaled.sock"
	MinGateTTL                   = time.Minute
	MinGateMaxTTL                = 5 * time.Minute
	MaxGateMaxTTL                = 168 * time.Hour
	MaxGatePresets               = 64
	MaxExtraMihomoOutbounds      = 16
	maxTailscaleAuthKeyBytes     = 16 * 1024
)

var (
	tailscaleDNSLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	gatePresetKeyRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	tailscaleCGNAT     = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleULA       = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

type TailscaleConfig struct {
	SchemaVersion        string                `yaml:"schema_version" json:"schema_version"`
	Mode                 string                `yaml:"mode,omitempty" json:"mode"`
	Coexistence          CoexistenceConfig     `yaml:"coexistence,omitempty" json:"coexistence"`
	Userspace            UserspaceNodeConfig   `yaml:"userspace,omitempty" json:"userspace"`
	Gate                 GatePolicyConfig      `yaml:"gate,omitempty" json:"gate"`
	ExtraMihomoOutbounds []ExtraMihomoOutbound `yaml:"extra_mihomo_outbounds,omitempty" json:"extra_mihomo_outbounds,omitempty"`
}

type CoexistenceConfig struct {
	DirectTailnetCIDRs *bool `yaml:"direct_tailnet_cidrs,omitempty" json:"direct_tailnet_cidrs,omitempty"`
	DirectTSNetSuffix  *bool `yaml:"direct_ts_net_suffix,omitempty" json:"direct_ts_net_suffix,omitempty"`
}

type EffectiveCoexistenceConfig struct {
	DirectTailnetCIDRs bool `json:"direct_tailnet_cidrs"`
	DirectTSNetSuffix  bool `json:"direct_ts_net_suffix"`
}

type UserspaceNodeConfig struct {
	TailscaledBinary string                  `yaml:"tailscaled_binary,omitempty" json:"tailscaled_binary,omitempty"`
	TailscaleBinary  string                  `yaml:"tailscale_binary,omitempty" json:"tailscale_binary,omitempty"`
	Hostname         string                  `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	ControlURL       string                  `yaml:"control_url,omitempty" json:"control_url,omitempty"`
	AuthKeyFile      string                  `yaml:"auth_key_file,omitempty" json:"auth_key_file,omitempty"`
	IdentityMode     string                  `yaml:"identity_mode,omitempty" json:"identity_mode,omitempty"`
	Outbound         UserspaceOutboundConfig `yaml:"outbound,omitempty" json:"outbound"`
	Network          UserspaceNetworkConfig  `yaml:"network,omitempty" json:"network"`
}

type UserspaceOutboundConfig struct {
	Enabled          bool   `yaml:"enabled,omitempty" json:"enabled"`
	Listen           string `yaml:"listen,omitempty" json:"listen,omitempty"`
	ExitNode         string `yaml:"exit_node,omitempty" json:"exit_node,omitempty"`
	ExitNodeAllowLAN bool   `yaml:"exit_node_allow_lan_access,omitempty" json:"exit_node_allow_lan_access,omitempty"`
	AcceptRoutes     *bool  `yaml:"accept_routes,omitempty" json:"accept_routes,omitempty"`
}

type UserspaceNetworkConfig struct {
	UDPPort         uint16             `yaml:"udp_port,omitempty" json:"udp_port,omitempty"`
	NoLogsNoSupport *bool              `yaml:"no_logs_no_support,omitempty" json:"no_logs_no_support,omitempty"`
	ControlProxy    ControlProxyConfig `yaml:"control_proxy,omitempty" json:"control_proxy"`
}

type ControlProxyConfig struct {
	Mode  string `yaml:"mode,omitempty" json:"mode,omitempty"`
	Route string `yaml:"route,omitempty" json:"route,omitempty"`
}

type GatePolicyConfig struct {
	DefaultTTL         string                `yaml:"default_ttl,omitempty" json:"default_ttl,omitempty"`
	MaxTTL             string                `yaml:"max_ttl,omitempty" json:"max_ttl,omitempty"`
	ExpiringWarnBefore string                `yaml:"expiring_warn_before,omitempty" json:"expiring_warn_before,omitempty"`
	HostSocket         string                `yaml:"host_socket,omitempty" json:"host_socket,omitempty"`
	Presets            map[string]GatePreset `yaml:"presets,omitempty" json:"presets,omitempty"`
}

type EffectiveGatePolicy struct {
	DefaultTTL         time.Duration
	MaxTTL             time.Duration
	ExpiringWarnBefore time.Duration
	HostSocket         string
}

type GatePreset struct {
	Target string `yaml:"target,omitempty" json:"target,omitempty"`
	Route  string `yaml:"route,omitempty" json:"route,omitempty"`
	Proto  string `yaml:"proto,omitempty" json:"proto,omitempty"`
	Port   uint16 `yaml:"port,omitempty" json:"port,omitempty"`
	Path   string `yaml:"path,omitempty" json:"path,omitempty"`
	TTL    string `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

type ExtraMihomoOutbound struct {
	Name             string   `yaml:"name" json:"name"`
	Hostname         string   `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	ControlURL       string   `yaml:"control_url,omitempty" json:"control_url,omitempty"`
	AuthKeyFile      string   `yaml:"auth_key_file,omitempty" json:"auth_key_file,omitempty"`
	Ephemeral        bool     `yaml:"ephemeral,omitempty" json:"ephemeral,omitempty"`
	AcceptRoutes     *bool    `yaml:"accept_routes,omitempty" json:"accept_routes,omitempty"`
	ExitNode         string   `yaml:"exit_node,omitempty" json:"exit_node,omitempty"`
	ExitNodeAllowLAN bool     `yaml:"exit_node_allow_lan_access,omitempty" json:"exit_node_allow_lan_access,omitempty"`
	MagicDNS         bool     `yaml:"magic_dns,omitempty" json:"magic_dns,omitempty"`
	DNSDomains       []string `yaml:"dns_domains,omitempty" json:"dns_domains,omitempty"`
}

type DeclaredTailscaleOutbound struct {
	Name                string
	Kind                string // "userspace-socks5" | "mihomo-native"
	ProxyName           string // "hoopa-ts-" + Name
	Listen              string // non-empty for userspace-socks5
	PublicProbeEligible bool
	ConfigSHA256        string
	Extra               *ExtraMihomoOutbound
}

func DefaultTailscaleConfig() TailscaleConfig {
	return TailscaleConfig{
		SchemaVersion: SchemaVersion,
		Mode:          DefaultTailscaleMode,
	}
}

func (c TailscaleConfig) EffectiveMode() string {
	if c.Mode == "" {
		return DefaultTailscaleMode
	}
	return c.Mode
}

func (c TailscaleConfig) EffectiveCoexistence() EffectiveCoexistenceConfig {
	def := c.EffectiveMode() == "host"
	out := EffectiveCoexistenceConfig{
		DirectTailnetCIDRs: def,
		DirectTSNetSuffix:  def,
	}
	if c.Coexistence.DirectTailnetCIDRs != nil {
		out.DirectTailnetCIDRs = *c.Coexistence.DirectTailnetCIDRs
	}
	if c.Coexistence.DirectTSNetSuffix != nil {
		out.DirectTSNetSuffix = *c.Coexistence.DirectTSNetSuffix
	}
	return out
}

func (u UserspaceNodeConfig) EffectiveTailscaledBinary() string {
	if strings.TrimSpace(u.TailscaledBinary) == "" {
		return DefaultTailscaledBinary
	}
	return u.TailscaledBinary
}

func (u UserspaceNodeConfig) EffectiveTailscaleBinary() string {
	if strings.TrimSpace(u.TailscaleBinary) == "" {
		return DefaultTailscaleBinary
	}
	return u.TailscaleBinary
}

func (u UserspaceNodeConfig) EffectiveHostname() string {
	if u.Hostname == "" {
		return DefaultUserspaceHostname
	}
	return u.Hostname
}

func (u UserspaceNodeConfig) EffectiveIdentityMode() string {
	if u.IdentityMode == "" {
		return DefaultUserspaceIdentityMode
	}
	return u.IdentityMode
}

func (o UserspaceOutboundConfig) EffectiveListen() string {
	if o.Listen == "" {
		return DefaultUserspaceOutboundAddr
	}
	return o.Listen
}

func (o UserspaceOutboundConfig) EffectiveAcceptRoutes() bool {
	if o.AcceptRoutes == nil {
		return true
	}
	return *o.AcceptRoutes
}

func (n UserspaceNetworkConfig) EffectiveNoLogsNoSupport() bool {
	if n.NoLogsNoSupport == nil {
		return true
	}
	return *n.NoLogsNoSupport
}

func (p ControlProxyConfig) EffectiveMode() string {
	if p.Mode == "" {
		return DefaultControlProxyMode
	}
	return p.Mode
}

func (e ExtraMihomoOutbound) EffectiveHostname() string {
	if e.Hostname != "" {
		return e.Hostname
	}
	return "hoopa-egress-" + e.Name
}

func (e ExtraMihomoOutbound) EffectiveAcceptRoutes() bool {
	if e.AcceptRoutes == nil {
		return true
	}
	return *e.AcceptRoutes
}

func (e ExtraMihomoOutbound) EffectiveDNSDomains() []string {
	if !e.MagicDNS {
		return nil
	}
	if len(e.DNSDomains) == 0 {
		return []string{"ts.net"}
	}
	out := make([]string, 0, len(e.DNSDomains))
	seen := make(map[string]struct{}, len(e.DNSDomains))
	for _, raw := range e.DNSDomains {
		norm := normalizeDomainSuffix(raw)
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	slices.Sort(out)
	return out
}

func (g GatePolicyConfig) Effective() (EffectiveGatePolicy, error) {
	maxTTL := DefaultGateMaxTTL
	if g.MaxTTL != "" {
		d, err := time.ParseDuration(g.MaxTTL)
		if err != nil {
			return EffectiveGatePolicy{}, invalidf("gate.max_ttl must be a valid duration")
		}
		maxTTL = d
	}
	if maxTTL < MinGateMaxTTL || maxTTL > MaxGateMaxTTL {
		return EffectiveGatePolicy{}, invalidf("gate.max_ttl must be between 5m and 168h")
	}

	defaultTTL := DefaultGateTTL
	if g.DefaultTTL != "" {
		d, err := time.ParseDuration(g.DefaultTTL)
		if err != nil {
			return EffectiveGatePolicy{}, invalidf("gate.default_ttl must be a valid duration")
		}
		defaultTTL = d
	} else if maxTTL < defaultTTL {
		defaultTTL = maxTTL
	}
	if defaultTTL < MinGateTTL || defaultTTL > maxTTL {
		return EffectiveGatePolicy{}, invalidf("gate.default_ttl must be between 1m and gate.max_ttl")
	}

	warnBefore := DefaultGateWarnBefore
	if g.ExpiringWarnBefore != "" {
		d, err := time.ParseDuration(g.ExpiringWarnBefore)
		if err != nil {
			return EffectiveGatePolicy{}, invalidf("gate.expiring_warn_before must be a valid duration")
		}
		warnBefore = d
	} else if defaultTTL < warnBefore {
		warnBefore = defaultTTL
	}
	if warnBefore < 0 || warnBefore > defaultTTL {
		return EffectiveGatePolicy{}, invalidf("gate.expiring_warn_before must be between 0s and gate.default_ttl")
	}

	hostSocket := DefaultGateHostSocket
	if g.HostSocket != "" {
		hostSocket = g.HostSocket
	}
	if !filepath.IsAbs(hostSocket) || filepath.Clean(hostSocket) != hostSocket || strings.ContainsRune(hostSocket, 0) {
		return EffectiveGatePolicy{}, invalidf("gate.host_socket must be a clean absolute path")
	}
	return EffectiveGatePolicy{
		DefaultTTL:         defaultTTL,
		MaxTTL:             maxTTL,
		ExpiringWarnBefore: warnBefore,
		HostSocket:         hostSocket,
	}, nil
}

// IsZeroEffect reports whether the config leaves compilation, status, and
// doctor outputs identical to pre-Tailscale v0.2.2 behavior.
func (c TailscaleConfig) IsZeroEffect() bool {
	if c.EffectiveMode() != "disabled" {
		return false
	}
	coex := c.EffectiveCoexistence()
	return !coex.DirectTailnetCIDRs && !coex.DirectTSNetSuffix && len(c.ExtraMihomoOutbounds) == 0
}

// ReservedOutboundListen returns the normalized loopback AddrPort reserved by
// userspace outbound when enabled in mode: userspace, or empty string otherwise.
func (c TailscaleConfig) ReservedOutboundListen() string {
	if c.EffectiveMode() != "userspace" || !c.Userspace.Outbound.Enabled {
		return ""
	}
	ap, err := ParseLoopbackAddrPort(c.Userspace.Outbound.EffectiveListen())
	if err != nil {
		return c.Userspace.Outbound.EffectiveListen()
	}
	return ap.String()
}

// DeclaredOutbounds returns all active Tailscale outbound aliases usable by
// pools.yaml and routes.yaml ("default" plus each ExtraMihomoOutbound.Name).
func (c TailscaleConfig) DeclaredOutbounds() map[string]DeclaredTailscaleOutbound {
	out := make(map[string]DeclaredTailscaleOutbound, len(c.ExtraMihomoOutbounds)+1)
	if c.EffectiveMode() == "userspace" && c.Userspace.Outbound.Enabled {
		listen := c.ReservedOutboundListen()
		out["default"] = DeclaredTailscaleOutbound{
			Name:                "default",
			Kind:                "userspace-socks5",
			ProxyName:           "hoopa-ts-default",
			Listen:              listen,
			PublicProbeEligible: c.Userspace.Outbound.ExitNode != "",
			ConfigSHA256:        canonicalSHA256("userspace-socks5", listen, c.Userspace.Outbound.ExitNode),
		}
	}
	for i := range c.ExtraMihomoOutbounds {
		ex := c.ExtraMihomoOutbounds[i]
		copyEx := ex
		out[ex.Name] = DeclaredTailscaleOutbound{
			Name:                ex.Name,
			Kind:                "mihomo-native",
			ProxyName:           "hoopa-ts-" + ex.Name,
			PublicProbeEligible: ex.ExitNode != "",
			ConfigSHA256:        ex.ConfigSHA256(),
			Extra:               &copyEx,
		}
	}
	return out
}

// ConfigSHA256 hashes the canonical non-secret definition of an extra Mihomo
// Tailscale outbound so activation forces a core restart whenever it changes.
func (e ExtraMihomoOutbound) ConfigSHA256() string {
	return canonicalSHA256(
		"mihomo-native",
		e.Name,
		e.EffectiveHostname(),
		e.ControlURL,
		e.AuthKeyFile,
		strconv.FormatBool(e.Ephemeral),
		strconv.FormatBool(e.EffectiveAcceptRoutes()),
		e.ExitNode,
		strconv.FormatBool(e.ExitNodeAllowLAN),
		strconv.FormatBool(e.MagicDNS),
		strings.Join(e.EffectiveDNSDomains(), ","),
	)
}

func canonicalSHA256(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = io.WriteString(h, p)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ValidateTailscaleProxyName validates compiled Tailscale proxy names
// ("hoopa-ts-default" or "hoopa-ts-<valid-name>").
func ValidateTailscaleProxyName(proxyName string) error {
	alias, ok := strings.CutPrefix(proxyName, "hoopa-ts-")
	if !ok || alias == "" {
		return invalidf("invalid tailscale proxy name %q", proxyName)
	}
	if alias == "default" {
		return nil
	}
	return ValidateTailscaleOutboundName(alias)
}

func ValidateTailscaleOutboundName(name string) error {
	if !tailscaleDNSLabel.MatchString(name) {
		return invalidf("tailscale outbound name %q must be a lowercase DNS label (1-63 chars of a-z, 0-9, -)", name)
	}
	if strings.HasPrefix(name, "hoopa-") {
		return invalidf("tailscale outbound name %q cannot use reserved hoopa- prefix", name)
	}
	switch name {
	case "default", "all", "none", "direct", "reject":
		return invalidf("tailscale outbound name %q is reserved", name)
	}
	return nil
}

func ValidateDNSLabel(label string) error {
	if !tailscaleDNSLabel.MatchString(label) {
		return invalidf("hostname %q must be a lowercase DNS label (1-63 chars of a-z, 0-9, -)", label)
	}
	return nil
}

func ValidateTailscaleHTTPSURL(raw string) error {
	if raw == "" {
		return nil
	}
	if strings.ContainsFunc(raw, unicode.IsControl) || strings.ContainsAny(raw, " \t\r\n?#") {
		return invalidf("control_url must be a clean https:// URL without whitespace, query, or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return invalidf("control_url must be a clean https:// URL without userinfo, query, or fragment")
	}
	return nil
}

func ValidateTailscaleExitNode(raw string) error {
	if raw == "" || raw == "auto:any" {
		return nil
	}
	if strings.ContainsFunc(raw, unicode.IsControl) || strings.ContainsAny(raw, " \t\r\n/\\") {
		return invalidf("exit_node must be a Tailnet IP, MagicDNS hostname, or auto:any")
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if tailscaleCGNAT.Contains(addr) || tailscaleULA.Contains(addr) {
			return nil
		}
		return invalidf("exit_node IP %q must be within Tailscale 100.64.0.0/10 or fd7a:115c:a1e0::/48", raw)
	}
	if len(raw) > 253 {
		return invalidf("exit_node hostname %q is too long", raw)
	}
	trimmed := strings.TrimSuffix(strings.ToLower(raw), ".")
	if trimmed == "" {
		return invalidf("exit_node hostname is empty")
	}
	for _, label := range strings.Split(trimmed, ".") {
		if !tailscaleDNSLabel.MatchString(label) {
			return invalidf("exit_node %q must be a valid Tailnet IP or MagicDNS hostname", raw)
		}
	}
	return nil
}

func ValidateGatePresetName(name string) error {
	if !gatePresetKeyRegex.MatchString(name) {
		return invalidf("gate name %q must match ^[a-z0-9][a-z0-9._-]{0,62}$", name)
	}
	return nil
}

func ValidateGatePath(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if !strings.HasPrefix(raw, "/") || strings.ContainsFunc(raw, unicode.IsControl) || strings.ContainsAny(raw, " \t\r\n?#\\") {
		return "", invalidf("gate path %q must be a clean absolute path starting with /", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", invalidf("gate path %q cannot contain parent traversal segments", raw)
		}
	}
	cleaned := path.Clean(raw)
	if !strings.HasPrefix(cleaned, "/") {
		return "", invalidf("gate path %q must start with /", raw)
	}
	return cleaned, nil
}

// ValidateGateLoopbackTarget validates a literal loopback target for Gate
// exposure, rejecting non-loopback hosts, static files/directories, unix
// sockets, userinfo, and invalid ports. Returns canonical target string and
// normalized loopback AddrPort.
func ValidateGateLoopbackTarget(raw, proto string) (canonical string, ap netip.AddrPort, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsFunc(trimmed, unicode.IsControl) || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", netip.AddrPort{}, invalidf("gate target must be a literal loopback host:port or http(s+insecure)://loopback:port")
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") ||
		strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "unix:") {
		return "", netip.AddrPort{}, invalidf("gate target forbids filesystem paths, directories, and unix sockets")
	}
	if strings.Contains(trimmed, "://") {
		if proto == "tcp" {
			return "", netip.AddrPort{}, invalidf("tcp gate target must be a literal loopback host:port without URL scheme")
		}
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", netip.AddrPort{}, invalidf("gate target URL must not include userinfo, query, or fragment")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https+insecure" {
			return "", netip.AddrPort{}, invalidf("gate target URL scheme %q must be http or https+insecure", u.Scheme)
		}
		parsedAP, apErr := parseStrictLoopbackHostPort(u.Host)
		if apErr != nil {
			return "", netip.AddrPort{}, apErr
		}
		targetPath := ""
		if u.Path != "" && u.Path != "/" {
			cleanPath, pErr := ValidateGatePath(u.Path)
			if pErr != nil {
				return "", netip.AddrPort{}, pErr
			}
			targetPath = cleanPath
		}
		return scheme + "://" + parsedAP.String() + targetPath, parsedAP, nil
	}
	parsedAP, apErr := parseStrictLoopbackHostPort(trimmed)
	if apErr != nil {
		return "", netip.AddrPort{}, apErr
	}
	if proto == "tcp" {
		return parsedAP.String(), parsedAP, nil
	}
	return "http://" + parsedAP.String(), parsedAP, nil
}

func parseStrictLoopbackHostPort(hostPort string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" || hostPort != net.JoinHostPort(host, portStr) {
		return netip.AddrPort{}, invalidf("gate target %q must be a literal loopback address and port (127.0.0.1:<port> or [::1]:<port>)", hostPort)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || (!addr.Is4() && !addr.Is6()) {
		return netip.AddrPort{}, invalidf("gate target host %q must be literal 127.0.0.1 or ::1", host)
	}
	if addr != netip.AddrFrom4([4]byte{127, 0, 0, 1}) && addr != netip.IPv6Loopback() {
		return netip.AddrPort{}, invalidf("gate target host %q must be literal 127.0.0.1 or ::1", host)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, invalidf("gate target port %q must be 1..65535", portStr)
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

func normalizeDomainSuffix(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "+.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}

func validateDomainSuffix(raw string) (string, error) {
	if strings.ContainsFunc(raw, unicode.IsControl) || strings.ContainsAny(raw, " \t\r\n*?/") {
		return "", invalidf("dns_domains entry %q is invalid", raw)
	}
	if strings.HasPrefix(raw, ".") || strings.HasPrefix(raw, "+.") {
		return "", invalidf("dns_domains entry %q must not have a leading dot", raw)
	}
	norm := normalizeDomainSuffix(raw)
	if norm == "" || len(norm) > 253 {
		return "", invalidf("dns_domains entry %q must be a non-empty domain suffix", raw)
	}
	for _, label := range strings.Split(norm, ".") {
		if !tailscaleDNSLabel.MatchString(label) {
			return "", invalidf("dns_domains entry %q contains invalid DNS label %q", raw, label)
		}
	}
	return norm, nil
}

func domainSuffixOverlaps(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func validateBinaryPathOrName(field, value string) error {
	if strings.TrimSpace(value) == "" || strings.ContainsFunc(value, unicode.IsControl) || strings.ContainsRune(value, 0) {
		return invalidf("%s must be a non-empty executable name or clean absolute path", field)
	}
	if strings.ContainsRune(value, '/') {
		if !filepath.IsAbs(value) || filepath.Clean(value) != value {
			return invalidf("%s path must be a clean absolute path", field)
		}
	}
	return nil
}

func validateAuthKeyPathSyntax(field, value string) error {
	if value == "" {
		return nil
	}
	if !filepath.IsAbs(value) || filepath.Clean(value) != value || strings.ContainsRune(value, 0) || strings.ContainsFunc(value, unicode.IsControl) {
		return invalidf("%s must be a clean absolute file path", field)
	}
	return nil
}

// ReadTailscaleAuthKeyFile opens and verifies an owner-only 0600 regular file
// without following symlinks and returns the trimmed single-line secret.
func ReadTailscaleAuthKeyFile(absPath string) (string, error) {
	if err := validateAuthKeyPathSyntax("auth_key_file", absPath); err != nil {
		return "", err
	}
	if absPath == "" {
		return "", invalidf("auth_key_file is empty")
	}
	f, st, err := OpenAbsoluteFileVerifiedReadOnly(absPath)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: auth_key_file does not exist: %w", ErrValidation, fs.ErrNotExist)
	}
	if err != nil {
		return "", invalidf("auth_key_file must be an existing owner-only 0600 regular file (no symlinks)")
	}
	defer f.Close()
	if st.Size <= 0 || st.Size > maxTailscaleAuthKeyBytes {
		return "", invalidf("auth_key_file must be 1..%d bytes", maxTailscaleAuthKeyBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTailscaleAuthKeyBytes+1))
	if err != nil {
		return "", invalidf("cannot read auth_key_file")
	}
	if len(raw) == 0 || len(raw) > maxTailscaleAuthKeyBytes {
		return "", invalidf("auth_key_file must be 1..%d bytes", maxTailscaleAuthKeyBytes)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" || strings.ContainsAny(secret, "\r\n") || strings.ContainsFunc(secret, unicode.IsControl) {
		return "", invalidf("auth_key_file must contain a single-line non-empty auth key")
	}
	return secret, nil
}

func (c TailscaleConfig) Validate() error {
	if c.SchemaVersion != SchemaVersion {
		return invalidf("tailscale.yaml schema_version must be v1")
	}
	switch c.EffectiveMode() {
	case "disabled", "host", "userspace":
	default:
		return invalidf("tailscale.yaml mode must be disabled, host, or userspace")
	}

	// Userspace validation (validated whenever present or mode == userspace).
	if err := validateBinaryPathOrName("userspace.tailscaled_binary", c.Userspace.EffectiveTailscaledBinary()); err != nil {
		return err
	}
	if err := validateBinaryPathOrName("userspace.tailscale_binary", c.Userspace.EffectiveTailscaleBinary()); err != nil {
		return err
	}
	if err := ValidateDNSLabel(c.Userspace.EffectiveHostname()); err != nil {
		return fmt.Errorf("userspace.hostname: %w", err)
	}
	if err := ValidateTailscaleHTTPSURL(c.Userspace.ControlURL); err != nil {
		return fmt.Errorf("userspace.control_url: %w", err)
	}
	if err := validateAuthKeyPathSyntax("userspace.auth_key_file", c.Userspace.AuthKeyFile); err != nil {
		return err
	}
	switch c.Userspace.EffectiveIdentityMode() {
	case "persistent", "ephemeral":
	default:
		return invalidf("userspace.identity_mode must be persistent or ephemeral")
	}

	// Userspace outbound validation.
	if _, err := ParseLoopbackAddrPort(c.Userspace.Outbound.EffectiveListen()); err != nil {
		return invalidf("userspace.outbound.listen must be a literal loopback host:port (127.0.0.1:<port> or [::1]:<port>)")
	}
	if err := ValidateTailscaleExitNode(c.Userspace.Outbound.ExitNode); err != nil {
		return fmt.Errorf("userspace.outbound.%w", err)
	}
	if c.Userspace.Outbound.ExitNodeAllowLAN && c.Userspace.Outbound.ExitNode == "" {
		return invalidf("userspace.outbound.exit_node_allow_lan_access requires userspace.outbound.exit_node")
	}

	// Userspace network & control_proxy validation.
	switch c.Userspace.Network.ControlProxy.EffectiveMode() {
	case "direct":
		if c.Userspace.Network.ControlProxy.Route != "" {
			return invalidf("userspace.network.control_proxy.route must be empty when mode is direct")
		}
	case "route":
		if err := ValidateRouteName(c.Userspace.Network.ControlProxy.Route); err != nil {
			return invalidf("userspace.network.control_proxy.route requires a valid route name when mode is route")
		}
	default:
		return invalidf("userspace.network.control_proxy.mode must be direct or route")
	}

	// Gate policy & presets validation.
	gateEff, err := c.Gate.Effective()
	if err != nil {
		return err
	}
	if len(c.Gate.Presets) > MaxGatePresets {
		return invalidf("gate.presets cannot exceed %d entries", MaxGatePresets)
	}
	for name, preset := range c.Gate.Presets {
		if err := ValidateGatePresetName(name); err != nil {
			return err
		}
		if err := preset.Validate(gateEff.MaxTTL); err != nil {
			return fmt.Errorf("gate.presets.%s: %w", name, err)
		}
	}

	// Extra Mihomo outbounds validation.
	if len(c.ExtraMihomoOutbounds) > MaxExtraMihomoOutbounds {
		return invalidf("extra_mihomo_outbounds cannot exceed %d entries", MaxExtraMihomoOutbounds)
	}
	seenExtra := make(map[string]struct{}, len(c.ExtraMihomoOutbounds))
	type magicDomain struct {
		outbound string
		domain   string
	}
	var magicDomains []magicDomain
	for i, ex := range c.ExtraMihomoOutbounds {
		if err := ValidateTailscaleOutboundName(ex.Name); err != nil {
			return fmt.Errorf("extra_mihomo_outbounds[%d]: %w", i, err)
		}
		if _, dup := seenExtra[ex.Name]; dup {
			return invalidf("duplicate extra_mihomo_outbounds name %q", ex.Name)
		}
		seenExtra[ex.Name] = struct{}{}
		if err := ValidateDNSLabel(ex.EffectiveHostname()); err != nil {
			return fmt.Errorf("extra_mihomo_outbounds.%s.hostname: %w", ex.Name, err)
		}
		if err := ValidateTailscaleHTTPSURL(ex.ControlURL); err != nil {
			return fmt.Errorf("extra_mihomo_outbounds.%s.control_url: %w", ex.Name, err)
		}
		if err := validateAuthKeyPathSyntax(fmt.Sprintf("extra_mihomo_outbounds.%s.auth_key_file", ex.Name), ex.AuthKeyFile); err != nil {
			return err
		}
		if ex.ExitNode == "auto:any" {
			return invalidf("extra_mihomo_outbounds.%s.exit_node must be a Tailnet IP or hostname", ex.Name)
		}
		if err := ValidateTailscaleExitNode(ex.ExitNode); err != nil {
			return fmt.Errorf("extra_mihomo_outbounds.%s.%w", ex.Name, err)
		}
		if ex.ExitNodeAllowLAN && ex.ExitNode == "" {
			return invalidf("extra_mihomo_outbounds.%s.exit_node_allow_lan_access requires exit_node", ex.Name)
		}
		for _, dom := range ex.DNSDomains {
			if _, err := validateDomainSuffix(dom); err != nil {
				return fmt.Errorf("extra_mihomo_outbounds.%s: %w", ex.Name, err)
			}
		}
		if ex.MagicDNS {
			for _, dom := range ex.EffectiveDNSDomains() {
				for _, prev := range magicDomains {
					if domainSuffixOverlaps(prev.domain, dom) {
						return invalidf("overlapping magic_dns domain suffix %q between extra_mihomo_outbounds %q and %q", dom, prev.outbound, ex.Name)
					}
				}
				magicDomains = append(magicDomains, magicDomain{outbound: ex.Name, domain: dom})
			}
		}
	}
	return nil
}

// ValidateTailscaleConfigCrossRefs checks the Gate presets against the desired
// routes and Hoopa's reserved listener ports. A nil routeNames defers route
// reference validation when only listener information is available.
func ValidateTailscaleConfigCrossRefs(cfg TailscaleConfig, routeNames map[string]struct{}, daemonListen, controllerListen string) error {
	reserved := []struct{ address, role string }{
		{daemonListen, "daemon.listen"},
		{controllerListen, "core.controller_listen"},
		{cfg.ReservedOutboundListen(), "userspace.outbound.listen"},
	}
	for name, preset := range cfg.Gate.Presets {
		if preset.Route != "" && routeNames != nil {
			if _, ok := routeNames[preset.Route]; !ok {
				return invalidf("gate.presets.%s.route references undeclared route %q", name, preset.Route)
			}
		}
		if preset.Target == "" {
			continue
		}
		_, target, err := ValidateGateLoopbackTarget(preset.Target, preset.Proto)
		if err != nil {
			return fmt.Errorf("gate.presets.%s.target: %w", name, err)
		}
		for _, listener := range reserved {
			if endpoint, err := ParseLoopbackAddrPort(listener.address); err == nil && endpoint.Port() == target.Port() {
				return invalidf("gate.presets.%s.target cannot expose Hoopa reserved port %d (%s)", name, target.Port(), listener.role)
			}
		}
	}
	return nil
}

func (p GatePreset) Validate(maxTTL time.Duration) error {
	hasTarget := strings.TrimSpace(p.Target) != ""
	hasRoute := strings.TrimSpace(p.Route) != ""
	if hasTarget == hasRoute {
		return invalidf("must specify exactly one of target or route")
	}
	proto := p.Proto
	if hasRoute {
		if err := ValidateRouteName(p.Route); err != nil {
			return err
		}
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" {
			return invalidf("route presets must use proto tcp")
		}
		if p.Path != "" {
			return invalidf("path is not valid for proto tcp")
		}
	} else {
		if proto == "" {
			proto = "https"
		}
		switch proto {
		case "https", "http", "tcp":
		default:
			return invalidf("proto must be https, http, or tcp")
		}
		if _, _, err := ValidateGateLoopbackTarget(p.Target, proto); err != nil {
			return err
		}
		if proto == "tcp" {
			if p.Path != "" {
				return invalidf("path is only valid for proto https or http")
			}
		} else if p.Path != "" {
			if _, err := ValidateGatePath(p.Path); err != nil {
				return err
			}
		}
	}
	if p.TTL != "" {
		d, err := time.ParseDuration(p.TTL)
		if err != nil {
			return invalidf("ttl must be a valid duration")
		}
		if d < MinGateTTL || d > maxTTL {
			return invalidf("ttl must be between 1m and gate.max_ttl")
		}
	}
	return nil
}

// ValidateAuthKeyFiles verifies any configured auth_key_file paths on disk as
// owner-only 0600 regular files without retaining plaintext secrets in errors.
func (c TailscaleConfig) ValidateAuthKeyFiles() error {
	if c.Userspace.AuthKeyFile != "" {
		if _, err := ReadTailscaleAuthKeyFile(c.Userspace.AuthKeyFile); err != nil {
			return fmt.Errorf("userspace.auth_key_file: %w", err)
		}
	}
	for _, ex := range c.ExtraMihomoOutbounds {
		if ex.AuthKeyFile != "" {
			if _, err := ReadTailscaleAuthKeyFile(ex.AuthKeyFile); err != nil {
				return fmt.Errorf("extra_mihomo_outbounds.%s.auth_key_file: %w", ex.Name, err)
			}
		}
	}
	return nil
}

// ActiveAuthKeySecrets best-effort loads configured auth-key values so log
// sinks and error redactors can explicitly scrub exact secret bytes.
func (c TailscaleConfig) ActiveAuthKeySecrets() []string {
	var secrets []string
	if c.Userspace.AuthKeyFile != "" {
		if s, err := ReadTailscaleAuthKeyFile(c.Userspace.AuthKeyFile); err == nil && s != "" {
			secrets = append(secrets, s)
		}
	}
	for _, ex := range c.ExtraMihomoOutbounds {
		if ex.AuthKeyFile != "" {
			if s, err := ReadTailscaleAuthKeyFile(ex.AuthKeyFile); err == nil && s != "" {
				secrets = append(secrets, s)
			}
		}
	}
	return secrets
}

func DecodeTailscaleConfig(data []byte) (TailscaleConfig, error) {
	var cfg TailscaleConfig
	if err := DecodeYAML(data, &cfg); err != nil {
		return TailscaleConfig{}, err
	}
	if err := cfg.Validate(); err != nil {
		return TailscaleConfig{}, err
	}
	return cfg, nil
}

func LoadTailscaleConfig(root *Root) (TailscaleConfig, bool, error) {
	cfg, _, exists, err := LoadTailscaleConfigBytes(root)
	return cfg, exists, err
}

func LoadTailscaleConfigBytes(root *Root) (TailscaleConfig, []byte, bool, error) {
	if root == nil {
		return DefaultTailscaleConfig(), nil, false, nil
	}
	data, err := readPrivateTailscaleFile(root, TailscaleFile)
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultTailscaleConfig(), nil, false, nil
	}
	if err != nil {
		return TailscaleConfig{}, nil, true, err
	}
	cfg, err := DecodeTailscaleConfig(data)
	if err != nil {
		return TailscaleConfig{}, nil, true, err
	}
	return cfg, data, true, nil
}

func readPrivateTailscaleFile(root *Root, name string) ([]byte, error) {
	file, _, err := root.OpenFileVerifiedReadOnly(name)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, fs.ErrPermission) {
		return nil, invalidf("private file %q must be a regular, non-symlink file owned by the current user with mode 0600", name)
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

func WriteTailscaleConfig(root *Root, cfg TailscaleConfig) error {
	if cfg.SchemaVersion == "" {
		cfg.SchemaVersion = SchemaVersion
	}
	if cfg.Mode == "" {
		cfg.Mode = DefaultTailscaleMode
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode %s: %w", TailscaleFile, err)
	}
	return root.WriteFileAtomic(TailscaleFile, data, PrivateFileMode)
}
