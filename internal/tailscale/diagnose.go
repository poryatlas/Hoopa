package tailscale

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// DiagnosticReport matches TailscaleDiagnosticReport in data-model.md §5.1.
type DiagnosticReport struct {
	Mode                    string                `json:"mode"`
	ProviderState           string                `json:"provider_state"`
	AuthURL                 *string               `json:"auth_url,omitempty"`
	Node                    NodeSummary           `json:"node"`
	ActiveGateLeases        int                   `json:"active_gate_leases"`
	CleanupFailedGateLeases int                   `json:"cleanup_failed_gate_leases,omitempty"`
	EarliestGateExpiry      *time.Time            `json:"earliest_gate_expiry,omitempty"`
	Leases                  []LeaseView           `json:"leases"`
	Connectivity            *ConnectivitySummary  `json:"connectivity,omitempty"`
	Coexistence             CoexistenceSummary    `json:"coexistence"`
	ControlProxy            ControlProxySummary   `json:"control_proxy"`
	ExtraOutbounds          []ExtraOutboundStatus `json:"extra_outbounds,omitempty"`
	Advisories              []string              `json:"advisories"`
}

func (r *DiagnosticReport) markOwnershipUnavailable() {
	r.Mode, r.ProviderState = "unknown", "unavailable"
	r.AuthURL, r.Connectivity, r.Leases, r.EarliestGateExpiry = nil, nil, nil, nil
	r.Node.OutboundActive = false
	r.Advisories = appendUniqueAdvisory(r.Advisories, "gate_state_unavailable")
}

func (r DiagnosticReport) MarshalJSON() ([]byte, error) {
	type report DiagnosticReport
	var count *int
	if !slices.Contains(r.Advisories, "gate_state_unavailable") {
		count = &r.ActiveGateLeases
	}
	return json.Marshal(struct {
		report
		ActiveGateLeases *int `json:"active_gate_leases"`
	}{report(r), count})
}

type NodeSummary struct {
	Hostname       string   `json:"hostname,omitempty"`
	DNSName        string   `json:"dns_name,omitempty"`
	TailscaleIPs   []string `json:"tailscale_ips"`
	IdentityMode   string   `json:"identity_mode,omitempty"`
	OutboundListen string   `json:"outbound_listen,omitempty"`
	OutboundActive bool     `json:"outbound_active"`
}

type LeaseView struct {
	Name          string    `json:"name"`
	TargetKind    string    `json:"target_kind"`
	Target        string    `json:"target"`
	RouteName     string    `json:"route_name,omitempty"`
	Proto         string    `json:"proto"`
	Port          uint16    `json:"port"`
	Path          string    `json:"path,omitempty"`
	URL           string    `json:"url,omitempty"`
	RouteStatus   string    `json:"route_status,omitempty"`
	OpenedAt      time.Time `json:"opened_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	RemainingSec  int64     `json:"remaining_sec"`
	CleanupFailed bool      `json:"cleanup_failed,omitempty"`
}

type ConnectivitySummary struct {
	PreferredDERP     int                `json:"preferred_derp"`
	PreferredDERPName string             `json:"preferred_derp_name,omitempty"`
	DERPLatenciesMS   map[string]float64 `json:"derp_latencies_ms,omitempty"`
	UDP               *bool              `json:"udp,omitempty"`
	IPv4              *bool              `json:"ipv4,omitempty"`
	IPv6              *bool              `json:"ipv6,omitempty"`
	SymmetricNAT      *bool              `json:"symmetric_nat,omitempty"`
	CaptivePortal     *bool              `json:"captive_portal,omitempty"`
	NetcheckError     string             `json:"netcheck_error,omitempty"`
	ActivePeers       []PeerPathSummary  `json:"active_peers"`
}

type PeerPathSummary struct {
	TailscaleIPs []string `json:"tailscale_ips,omitempty"`
	HostName     string   `json:"host_name"`
	DNSName      string   `json:"dns_name"`
	Mode         string   `json:"mode"` // "direct" | "peer-relay" | "derp" | "idle" | "unknown"
	CurAddr      string   `json:"cur_addr,omitempty"`
	Relay        string   `json:"relay,omitempty"`
	PeerRelay    string   `json:"peer_relay,omitempty"`
	LatencyMS    *float64 `json:"latency_ms,omitempty"`
}

type CoexistenceSummary struct {
	HostSocketPresent  bool `json:"host_socket_present"`
	DirectTailnetCIDRs bool `json:"direct_tailnet_cidrs"`
	DirectTSNetSuffix  bool `json:"direct_ts_net_suffix"`
}

type ControlProxySummary struct {
	Mode        string `json:"mode"`
	Route       string `json:"route,omitempty"`
	RouteStatus string `json:"route_status,omitempty"`
}

type ExtraOutboundStatus struct {
	Name                string   `json:"name"`
	StateDirReady       bool     `json:"state_dir_ready"`
	AuthKeyConfigured   bool     `json:"auth_key_configured"`
	ExitNodeConfigured  bool     `json:"exit_node_configured"`
	MagicDNS            bool     `json:"magic_dns"`
	DNSDomains          []string `json:"dns_domains,omitempty"`
	PublicProbeEligible bool     `json:"public_probe_eligible"`
}

// ParseConnectivity converts tailscale status --json and optional netcheck
// --format=json into Hoopa's structured connectivity projection.
func ParseConnectivity(st *RawStatus, nc *RawNetcheck) *ConnectivitySummary {
	if st == nil && nc == nil {
		return nil
	}
	conn := &ConnectivitySummary{
		ActivePeers: []PeerPathSummary{},
	}
	if nc != nil {
		conn.PreferredDERP = nc.PreferredDERP
		conn.UDP = nc.UDP
		conn.IPv4 = nc.IPv4
		conn.IPv6 = nc.IPv6
		conn.SymmetricNAT = nc.MappingVariesByDestIP
		conn.CaptivePortal = nc.CaptivePortal
		if len(nc.RegionLatency) > 0 {
			conn.DERPLatenciesMS = make(map[string]float64, len(nc.RegionLatency))
			for region, sec := range nc.RegionLatency {
				// tailscale netcheck --format=json emits durations in seconds or nanoseconds
				// depending on version; normalize >1000 values from ns to ms, otherwise sec to ms.
				ms := normalizeNetcheckLatencyMS(sec)
				conn.DERPLatenciesMS[region] = ms
				if strconv.Itoa(nc.PreferredDERP) == region {
					conn.PreferredDERPName = "DERP(" + region + ")"
				}
			}
		}
	}
	if st != nil {
		peers := conn.ActivePeers
		for _, p := range st.Peer {
			if p == nil || (!p.Active && !p.Online) {
				continue
			}
			mode := "unknown"
			switch {
			case !p.Active:
				mode = "idle"
			case p.CurAddr != "":
				mode = "direct"
			case p.PeerRelay != "":
				mode = "peer-relay"
			case p.Relay != "":
				mode = "derp"
			}
			peers = append(peers, PeerPathSummary{
				TailscaleIPs: slices.Clone(p.TailscaleIPs),
				HostName:     p.HostName,
				DNSName:      strings.TrimSuffix(p.DNSName, "."),
				Mode:         mode,
				CurAddr:      p.CurAddr,
				Relay:        p.Relay,
				PeerRelay:    p.PeerRelay,
			})
		}
		slices.SortFunc(peers, func(a, b PeerPathSummary) int {
			return strings.Compare(a.DNSName+a.HostName, b.DNSName+b.HostName)
		})
		conn.ActivePeers = peers
	}
	return conn
}

func normalizeNetcheckLatencyMS(raw float64) float64 {
	if raw <= 0 {
		return 0
	}
	var ms float64
	if raw > 1000 {
		// Go time.Duration JSON nanoseconds -> milliseconds
		ms = raw / 1e6
	} else {
		// Fractional seconds -> milliseconds
		ms = raw * 1000
	}
	return math.Round(ms*10) / 10
}

const ambientProxyAdvisory = "ambient_proxy_hijack_risk"

// SetAmbientProxyAdvisory uses the invoking shell's environment. Discard any
// such advisory from the source report, which may be from an older daemon.
func (r *DiagnosticReport) SetAmbientProxyAdvisory(env []string) {
	r.Advisories = slices.DeleteFunc(slices.Clone(r.Advisories), func(code string) bool {
		return code == ambientProxyAdvisory
	})
	r.Advisories = appendUniqueAdvisory(r.Advisories, AnalyzeAmbientProxyConflicts(env)...)
	if r.Advisories == nil {
		r.Advisories = []string{}
	}
}

// HostCoexistenceAdvisory reports missing direct rules with a host socket.
func (r DiagnosticReport) HostCoexistenceAdvisory() string {
	if !r.Coexistence.HostSocketPresent {
		return ""
	}
	cidrs, names := r.Coexistence.DirectTailnetCIDRs, r.Coexistence.DirectTSNetSuffix
	if !cidrs && !names || r.Mode == "host" && (!cidrs || !names) {
		return "host_coexistence_disabled"
	}
	return ""
}

// AddLease records persisted ownership and counts only current active leases.
// Failed cleanup and expired entries remain visible for recovery.
func (r *DiagnosticReport) AddLease(lease store.GateLease, now time.Time, routes map[string]store.ActiveRouteState) {
	r.Leases = append(r.Leases, leaseToView(lease, leaseHost(r.Node.DNSName, r.Node.TailscaleIPs, lease.Proto), now, routes))
	if lease.CleanupFailed {
		r.CleanupFailedGateLeases++
	}
	if lease.PendingOpen || lease.CleanupFailed || !lease.ExpiresAt.After(now) {
		return
	}
	r.ActiveGateLeases++
	if r.EarliestGateExpiry == nil || lease.ExpiresAt.Before(*r.EarliestGateExpiry) {
		expiry := lease.ExpiresAt
		r.EarliestGateExpiry = &expiry
	}
}

func leaseHost(dnsName string, ips []string, proto string) string {
	host := strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if host != "" || proto != "tcp" {
		return host
	}
	for _, raw := range ips {
		if ip, err := netip.ParseAddr(raw); err == nil && isTailnetIP(ip.Unmap()) {
			return ip.Unmap().String()
		}
	}
	return ""
}

// AnalyzeAmbientProxyConflicts reports when proxy variables may send Tailnet
// hostnames or CGNAT addresses through an ordinary HTTP or SOCKS proxy.
func AnalyzeAmbientProxyConflicts(env []string) []string {
	var proxySet bool
	var exclusions []string
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		switch strings.ToUpper(key) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			proxySet = true
		case "NO_PROXY":
			exclusions = append(exclusions, value)
		}
	}
	if !proxySet {
		return nil
	}
	if len(exclusions) != 0 {
		for _, list := range exclusions {
			if !excludesTailnet(list) {
				return []string{ambientProxyAdvisory}
			}
		}
		return nil
	}
	return []string{ambientProxyAdvisory}
}

func excludesTailnet(list string) bool {
	tailnet := netip.MustParsePrefix("100.64.0.0/10")
	var cidrs, domains bool
	for _, raw := range strings.Split(list, ",") {
		entry := strings.ToLower(strings.TrimSpace(raw))
		switch entry {
		case "*":
			return true
		case ".ts.net", "ts.net", "*.ts.net":
			domains = true
		default:
			if prefix, err := netip.ParsePrefix(entry); err == nil &&
				prefix.Bits() <= tailnet.Bits() && prefix.Contains(tailnet.Addr()) {
				cidrs = true
			}
		}
	}
	return cidrs && domains
}

// CheckHostSocketPresent reports whether the configured host tailscaled Unix
// socket path exists on the filesystem.
func CheckHostSocketPresent(hostSocket string) bool {
	if hostSocket == "" {
		hostSocket = store.DefaultGateHostSocket
	}
	info, err := os.Stat(hostSocket)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}

// InspectExtraOutbounds checks on-disk state-dir readiness for every declared
// extra_mihomo_outbounds entry and returns advisories for uninitialized
// state-dirs whose auth_key_file is omitted (never scraping Mihomo logs).
func InspectExtraOutbounds(paths store.Paths, cfg store.TailscaleConfig) ([]ExtraOutboundStatus, []string) {
	if len(cfg.ExtraMihomoOutbounds) == 0 {
		return nil, nil
	}
	out := make([]ExtraOutboundStatus, 0, len(cfg.ExtraMihomoOutbounds))
	var advisories []string
	hasUninit := false
	for _, ex := range cfg.ExtraMihomoOutbounds {
		dir := filepath.Join(paths.StateDir, "tailscale", "egress", ex.Name)
		ready := hasEnrolledOutboundState(dir)
		out = append(out, ExtraOutboundStatus{
			Name:                ex.Name,
			StateDirReady:       ready,
			AuthKeyConfigured:   ex.AuthKeyFile != "",
			ExitNodeConfigured:  ex.ExitNode != "",
			MagicDNS:            ex.MagicDNS,
			DNSDomains:          ex.EffectiveDNSDomains(),
			PublicProbeEligible: ex.ExitNode != "",
		})
		if ex.AuthKeyFile == "" && !ready {
			hasUninit = true
		}
	}
	if hasUninit {
		advisories = append(advisories, "extra_outbound_state_uninitialized")
	}
	return out, advisories
}

func hasEnrolledOutboundState(dir string) bool {
	const maxStateBytes = 16 << 20
	root, err := store.OpenRootReadOnly(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	file, stat, err := root.OpenFileVerifiedReadOnly("tailscaled.state")
	if err != nil {
		return false
	}
	defer file.Close()
	if stat.Size > maxStateBytes {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
	if err != nil || len(data) > maxStateBytes {
		return false
	}

	// The tsnet FileStore encodes its values as base64. Startup creates the
	// file and may save a machine key before the node enrolls. Follow the
	// selected login profile to its saved preferences to find the node state.
	var state map[string][]byte
	if json.Unmarshal(data, &state) != nil {
		return false
	}
	current := string(state["_current-profile"])
	if current == "" {
		return false
	}
	var profiles map[string]struct{ Key string }
	if json.Unmarshal(state["_profiles"], &profiles) != nil {
		return false
	}
	for _, profile := range profiles {
		if profile.Key == current {
			return hasEnrolledProfile(state[current])
		}
	}
	return false
}

func hasEnrolledProfile(data []byte) bool {
	var prefs struct {
		LoggedOut bool
		Config    struct {
			NodeID         string
			PrivateNodeKey string
		}
	}
	if json.Unmarshal(data, &prefs) != nil || prefs.LoggedOut || prefs.Config.NodeID == "" {
		return false
	}
	encodedKey, ok := strings.CutPrefix(prefs.Config.PrivateNodeKey, "privkey:")
	var key [32]byte
	if !ok || len(encodedKey) != hex.EncodedLen(len(key)) {
		return false
	}
	_, err := hex.Decode(key[:], []byte(encodedKey))
	return err == nil && key != [32]byte{}
}

// BuildLeaseURL constructs the canonical display URL for an active Gate lease.
func BuildLeaseURL(dnsName string, lease store.GateLease) string {
	host := strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if host == "" {
		return ""
	}
	switch lease.Proto {
	case "https":
		p := lease.Path
		if p == "" {
			p = "/"
		}
		if lease.Port == 443 {
			return fmt.Sprintf("https://%s%s", host, p)
		}
		return fmt.Sprintf("https://%s:%d%s", host, lease.Port, p)
	case "http":
		p := lease.Path
		if p == "" {
			p = "/"
		}
		if lease.Port == 80 {
			return fmt.Sprintf("http://%s%s", host, p)
		}
		return fmt.Sprintf("http://%s:%d%s", host, lease.Port, p)
	case "tcp":
		return "tcp://" + net.JoinHostPort(host, strconv.Itoa(int(lease.Port)))
	default:
		return ""
	}
}

func appendUniqueAdvisory(list []string, codes ...string) []string {
	for _, c := range codes {
		if c != "" && !slices.Contains(list, c) {
			list = append(list, c)
		}
	}
	return list
}
