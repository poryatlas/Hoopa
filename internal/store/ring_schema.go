package store

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	RingConfigFile        = "ring.yaml"
	RingConfigMaxBytes    = 1 << 20
	RingMaxSessionCap     = 72 * time.Hour
	RingDefaultMaxSession = 12 * time.Hour
	RingGateMaxTTL        = 12 * time.Hour
)

// RingConfigError never includes rejected values or user-supplied mapping keys.
type RingConfigError struct {
	Code  string
	Field string
	Hint  string
}

func (e *RingConfigError) Error() string { return e.Code + ": " + e.Field + ": " + e.Hint }
func (e *RingConfigError) Unwrap() error { return ErrValidation }

func ringInvalid(field, hint string) error {
	return &RingConfigError{"invalid_ring_config", field, hint}
}

type RingConfiguration struct {
	SchemaVersion string                `yaml:"schema_version"`
	Mode          string                `yaml:"mode"`
	Node          RingNodeConfig        `yaml:"node"`
	Outbound      RingOutboundConfig    `yaml:"outbound"`
	Inbound       RingInboundConfig     `yaml:"inbound"`
	Relay         RingRelayConfig       `yaml:"relay"`
	Schedule      RingScheduleConfig    `yaml:"schedule"`
	Diagnostics   RingDiagnosticsConfig `yaml:"diagnostics"`
}

type RingNodeConfig struct {
	Hostname       string `yaml:"hostname"`
	IdentityMode   string `yaml:"identity_mode"`
	TailnetID      string `yaml:"tailnet_id"`
	MagicDNSSuffix string `yaml:"magic_dns_suffix"`
	UDPPort        uint16 `yaml:"udp_port"`
}

type RingOutboundConfig struct {
	Enabled      bool              `yaml:"enabled"`
	PolicyMode   string            `yaml:"-"`
	AllowedPeers []string          `yaml:"allowed_peers"`
	Aliases      map[string]string `yaml:"aliases"`
}

type RingInboundConfig struct {
	Enabled     bool          `yaml:"enabled"`
	DefaultTTL  time.Duration `yaml:"default_ttl"`
	MaxTTL      time.Duration `yaml:"max_ttl"`
	WarnBefore  time.Duration `yaml:"warn_before"`
	RingSources `yaml:",inline"`
	Presets     map[string]RingPreset  `yaml:"presets"`
	Services    map[string]RingService `yaml:"services"`
}

// RingService describes an endpoint only. Neither approval nor an active
// lease can be inferred from a declaration, including when resume is enabled.
type RingService struct {
	Protocol    string `yaml:"protocol"`
	Port        uint16 `yaml:"port"`
	Target      string `yaml:"target"`
	Resume      string `yaml:"resume"`
	RingSources `yaml:",inline"`
}

type RingPreset struct {
	Target      string        `yaml:"target"`
	Port        uint16        `yaml:"port"`
	TTL         time.Duration `yaml:"ttl"`
	RingSources `yaml:",inline"`
}

// Nil means absent. A non-nil empty slice still establishes a source layer.
type RingSources struct {
	AllowPeers []string `yaml:"allow_peers"`
	AllowTags  []string `yaml:"allow_tags"`
}

func (s RingSources) State() string {
	switch {
	case s.AllowPeers == nil && s.AllowTags == nil:
		return "omitted"
	case len(s.AllowPeers)+len(s.AllowTags) == 0:
		return "empty_deny_all"
	default:
		return "restricted"
	}
}

type RingRelayConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Port            uint16   `yaml:"port"`
	StaticEndpoints []string `yaml:"static_endpoints"`
}

type RingScheduleConfig struct {
	Timezone    string        `yaml:"timezone"`
	MaxSession  time.Duration `yaml:"max_session"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	Windows     []RingWindow  `yaml:"windows"`
}

type RingWindow struct {
	ID       string   `yaml:"id"`
	Days     []string `yaml:"days"`
	Start    string   `yaml:"start"`
	End      string   `yaml:"end"`
	Mode     string   `yaml:"mode"`
	Outbound bool     `yaml:"outbound"`
	Inbound  bool     `yaml:"inbound"`
	Relay    bool     `yaml:"relay"`
}

type RingDiagnosticsConfig struct {
	Passive      bool `yaml:"passive"`
	ActiveProbes bool `yaml:"active_probes"`
	Alerts       bool `yaml:"alerts"`
}

func DefaultRingConfig() RingConfiguration {
	return RingConfiguration{
		SchemaVersion: "v2",
		Node:          RingNodeConfig{Hostname: "hoopa-ring", IdentityMode: "persistent"},
		Outbound:      RingOutboundConfig{PolicyMode: "all_visible", AllowedPeers: []string{}, Aliases: map[string]string{}},
		Inbound:       RingInboundConfig{DefaultTTL: 2 * time.Hour, MaxTTL: RingGateMaxTTL, WarnBefore: 15 * time.Minute, Presets: map[string]RingPreset{}, Services: map[string]RingService{}},
		Relay:         RingRelayConfig{StaticEndpoints: []string{}},
		Schedule:      RingScheduleConfig{Timezone: "UTC", MaxSession: RingDefaultMaxSession, Windows: []RingWindow{}},
		Diagnostics:   RingDiagnosticsConfig{Passive: true, Alerts: false},
	}
}

// LoadRingConfig returns the stopped default and false for an absent file.
// Callers with Ring references must require presence.
func LoadRingConfig(root *Root) (RingConfiguration, bool, error) {
	f, err := root.openPinnedFile(RingConfigFile, PrivateFileMode)
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultRingConfig(), false, nil
	}
	if err != nil {
		return RingConfiguration{}, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, RingConfigMaxBytes+1))
	if err != nil {
		return RingConfiguration{}, true, err
	}
	cfg, err := DecodeRingConfig(data)
	return cfg, true, err
}

func DecodeRingConfig(data []byte) (RingConfiguration, error) {
	var zero RingConfiguration
	if len(data) > RingConfigMaxBytes || !utf8.Valid(data) {
		return zero, ringInvalid(RingConfigFile, "use UTF-8 YAML of at most 1 MiB")
	}
	doc, err := ParseYAML(data)
	if err != nil || doc.Content[0].Kind != yaml.MappingNode {
		return zero, ringInvalid(RingConfigFile, "supply one mapping with unique keys")
	}
	root := doc.Content[0]
	version := ringField(root, "schema_version")
	if version == nil || version.ShortTag() != "!!str" || version.Value != "v2" {
		return zero, &RingConfigError{"unsupported_schema", "schema_version", "set schema_version to v2"}
	}
	if err := checkRingYAML(root, ""); err != nil {
		return zero, err
	}
	cfg := DefaultRingConfig()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return zero, ringInvalid(RingConfigFile, "check field names, types and ranges")
	}
	if err := cfg.normalize(root); err != nil {
		return zero, err
	}
	return cfg, nil
}

func ringField(node *yaml.Node, keys ...string) *yaml.Node {
	for _, key := range keys {
		if node == nil || node.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				next = node.Content[i+1]
				break
			}
		}
		node = next
	}
	return node
}

// yaml.v3 otherwise coerces scalars (including legacy booleans and octal
// integers). Check their original tags and spelling before typed decoding.
func checkRingYAML(n *yaml.Node, path string) error {
	// Bound work before yaml.v3's pairwise key checks. Dynamic keys are
	// replaced by "*" below, so only schema field names contribute to path.
	if len(path) > 64 {
		return ringInvalid(RingConfigFile, "check field names and nesting")
	}
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return ringInvalid(RingConfigFile, "remove anchors, aliases and explicit tags")
	}
	switch n.Kind {
	case yaml.MappingNode:
		if len(n.Content)/2 > 256 {
			return ringInvalid(RingConfigFile, "use at most 256 mapping entries")
		}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Anchor != "" || key.Style&yaml.TaggedStyle != 0 {
				return ringInvalid(RingConfigFile, "use plain string keys")
			}
			part := key.Value
			if path == "outbound.aliases" || path == "inbound.presets" || path == "inbound.services" {
				part = "*"
			}
			child := part
			if path != "" {
				child = path + "." + part
			}
			if err := checkRingYAML(n.Content[i+1], child); err != nil {
				return err
			}
		}
		return nil
	case yaml.SequenceNode:
		if len(n.Content) > 256 {
			return ringInvalid(RingConfigFile, "use at most 256 list entries")
		}
		for _, child := range n.Content {
			if err := checkRingYAML(child, path+"[]"); err != nil {
				return err
			}
		}
		return nil
	}
	tag, value := n.ShortTag(), n.Value
	switch path {
	case "outbound.allowed_peers":
		if tag == "!!null" {
			return nil
		}
	case "node.udp_port", "relay.port", "inbound.presets.*.port", "inbound.services.*.port":
		port, err := strconv.ParseUint(value, 10, 16)
		if tag == "!!int" && err == nil && strconv.FormatUint(port, 10) == value {
			switch path {
			case "node.udp_port":
				if port == 0 || port >= 1024 {
					return nil
				}
			case "relay.port":
				if port >= 1024 {
					return nil
				}
			default:
				if port != 0 {
					return nil
				}
			}
		}
		return ringInvalid(path, "use a decimal integer in the allowed range")
	case "outbound.enabled", "inbound.enabled", "relay.enabled", "schedule.windows[].outbound", "schedule.windows[].inbound", "schedule.windows[].relay", "diagnostics.passive", "diagnostics.active_probes", "diagnostics.alerts":
		if tag == "!!bool" && (value == "true" || value == "false") {
			return nil
		}
		return ringInvalid(path, "use true or false")
	case "schedule.windows[].start", "schedule.windows[].end":
		if n.Style != yaml.DoubleQuotedStyle {
			return ringInvalid(path, `use double-quoted "HH:MM"`)
		}
	case "inbound.default_ttl", "inbound.max_ttl", "inbound.warn_before", "inbound.presets.*.ttl", "schedule.max_session", "schedule.idle_timeout":
		d, err := time.ParseDuration(value)
		if tag != "!!str" || err != nil || strings.HasPrefix(value, "-") || d%time.Second != 0 || (d == 0 && path != "inbound.warn_before" && path != "schedule.idle_timeout") {
			return ringInvalid(path, "use a whole-second Go duration")
		}
		return nil
	}
	if tag != "!!str" || value == "" {
		return ringInvalid(RingConfigFile, "check scalar types and remove empty values")
	}
	return nil
}

type ringBits struct{ outbound, inbound, relay bool }

var ringModes = map[string]ringBits{
	"stopped":       {},
	"outbound-only": {outbound: true},
	"inbound-only":  {inbound: true},
	"relay-only":    {relay: true},
	"bidirectional": {outbound: true, inbound: true},
}

func ringMode(path, mode string, explicit bool, bits, fallback ringBits) (ringBits, error) {
	if mode == "" {
		if explicit {
			return bits, nil
		}
		return fallback, nil
	}
	if explicit {
		return ringBits{}, &RingConfigError{"capability_conflict", path, "choose either mode or explicit capabilities"}
	}
	resolved, ok := ringModes[mode]
	if !ok {
		return ringBits{}, ringInvalid(path, "choose a supported mode")
	}
	return resolved, nil
}

func (c *RingConfiguration) normalize(doc *yaml.Node) error {
	explicit := ringField(doc, "outbound", "enabled") != nil || ringField(doc, "inbound", "enabled") != nil || ringField(doc, "relay", "enabled") != nil
	root, err := ringMode("mode", c.Mode, explicit, ringBits{c.Outbound.Enabled, c.Inbound.Enabled, c.Relay.Enabled}, ringBits{})
	if err != nil {
		return err
	}
	c.Outbound.Enabled, c.Inbound.Enabled, c.Relay.Enabled = root.outbound, root.inbound, root.relay
	if !ringLabel.MatchString(c.Node.Hostname) {
		return ringInvalid("node.hostname", "use one lowercase DNS label")
	}
	if !ringIdentityMode(c.Node.IdentityMode) {
		return ringInvalid("node.identity_mode", "use persistent")
	}
	if c.Node.TailnetID != "" && !ringStableID(c.Node.TailnetID) {
		return ringInvalid("node.tailnet_id", "use a stable Tailnet ID")
	}
	if c.Node.MagicDNSSuffix != "" {
		suffix, ok := NormalizeMagicDNSSuffix(c.Node.MagicDNSSuffix)
		if !ok {
			return ringInvalid("node.magic_dns_suffix", "use a specific <tailnet>.ts.net suffix")
		}
		c.Node.MagicDNSSuffix = suffix
	}
	if err := c.Outbound.normalize(ringField(doc, "outbound", "allowed_peers")); err != nil {
		return err
	}
	needsRelay, err := c.Schedule.normalize(root, ringField(doc, "schedule", "windows"))
	if err != nil {
		return err
	}
	if needsRelay && c.Relay.Port == 0 {
		return ringInvalid("relay.port", "specify a nonzero relay port")
	}
	if c.Relay.Port != 0 && c.Relay.Port == c.Node.UDPPort {
		return ringReserved("relay.port")
	}
	if err := c.Relay.normalize(); err != nil {
		return err
	}
	if err := c.Inbound.normalize(); err != nil {
		return err
	}
	return c.ValidateRingTargets()
}

var (
	ringLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	ringName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
)

func ringIdentityMode(s string) bool { return s == "persistent" }

func ringStableID(s string) bool {
	if len(s) < 1 || len(s) > 128 || strings.ContainsAny(s, `*?[]/\,`) {
		return false
	}
	for _, ch := range s {
		if ch < '!' || ch > '~' {
			return false
		}
	}
	return true
}

// NormalizeMagicDNSSuffix validates and normalizes an explicit single-label
// Tailnet MagicDNS suffix of the form "<tailnet>.ts.net" (optional single
// trailing dot).
func NormalizeMagicDNSSuffix(raw string) (string, bool) {
	suffix, ok := ringDNS(raw)
	if !ok {
		return "", false
	}
	label, hasTSNet := strings.CutSuffix(suffix, ".ts.net")
	if !hasTSNet || strings.Count(suffix, ".") != 2 || !ringLabel.MatchString(label) {
		return "", false
	}
	return suffix, true
}

func ringDNS(s string) (string, bool) {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	for _, ch := range s {
		if ch > 127 {
			return "", false
		}
	}
	s = strings.ToLower(s)
	if s == "localhost" {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !ringLabel.MatchString(label) {
			return "", false
		}
	}
	return s, true
}

func (o *RingOutboundConfig) normalize(peers *yaml.Node) error {
	if peers == nil || peers.ShortTag() == "!!null" {
		o.AllowedPeers = []string{}
	} else {
		o.PolicyMode = "allowlist"
		if len(o.AllowedPeers) > 256 {
			return ringInvalid("outbound.allowed_peers", "use at most 256 stable IDs")
		}
		for _, id := range o.AllowedPeers {
			if !ringStableID(id) {
				return ringInvalid("outbound.allowed_peers", "use stable peer IDs")
			}
		}
		sort.Strings(o.AllowedPeers)
		for i := 1; i < len(o.AllowedPeers); i++ {
			if o.AllowedPeers[i] == o.AllowedPeers[i-1] {
				return ringInvalid("outbound.allowed_peers", "use unique stable peer IDs")
			}
		}
	}
	if len(o.Aliases) > 256 {
		return ringInvalid("outbound.aliases", "use at most 256 aliases")
	}
	aliases := make(map[string]string, len(o.Aliases))
	for raw, id := range o.Aliases {
		name, ok := ringDNS(raw)
		if !ok || !ringStableID(id) || aliases[name] != "" {
			return ringInvalid("outbound.aliases", "map unique exact DNS names to stable IDs")
		}
		aliases[name] = id
	}
	o.Aliases = aliases
	return nil
}

func (s RingSources) validate(path string) error {
	for _, list := range []struct {
		key    string
		values []string
	}{
		{"allow_peers", s.AllowPeers}, {"allow_tags", s.AllowTags},
	} {
		if len(list.values) > 256 {
			return ringInvalid(path+"."+list.key, "use at most 256 entries")
		}
		sort.Strings(list.values)
		for i, v := range list.values {
			valid := ringStableID(v)
			if list.key == "allow_tags" {
				name, ok := strings.CutPrefix(v, "tag:")
				valid = ok && ringLabel.MatchString(name)
			}
			if !valid || (i > 0 && v == list.values[i-1]) {
				return ringInvalid(path+"."+list.key, "use unique stable IDs or tag:<name> selectors")
			}
		}
	}
	return nil
}

func ringReserved(path string) error {
	return &RingConfigError{"reserved_port", path, "choose a port outside managed listeners and reservations"}
}

func (in *RingInboundConfig) normalize() error {
	if in.MaxTTL < time.Minute || in.MaxTTL > RingGateMaxTTL {
		return ringInvalid("inbound.max_ttl", "use 1m through 12h")
	}
	if in.DefaultTTL < time.Minute || in.DefaultTTL > in.MaxTTL {
		return ringInvalid("inbound.default_ttl", "use 1m through max_ttl")
	}
	if in.WarnBefore < 0 || in.WarnBefore >= in.MaxTTL {
		return ringInvalid("inbound.warn_before", "use zero or a duration below max_ttl")
	}
	if err := in.RingSources.validate("inbound"); err != nil {
		return err
	}
	if len(in.Presets) > 64 {
		return ringInvalid("inbound.presets", "use at most 64 presets")
	}
	const path = "inbound.presets.*"
	for name, p := range in.Presets {
		if !ringName.MatchString(name) {
			return ringInvalid("inbound.presets", "use valid lowercase preset names")
		}
		if p.Port == 0 {
			return ringInvalid(path+".port", "choose a nonzero port")
		}
		if p.TTL == 0 {
			p.TTL = in.DefaultTTL
		}
		if p.TTL < time.Minute || p.TTL > in.MaxTTL {
			return ringInvalid(path+".ttl", "use 1m through max_ttl")
		}
		if err := p.RingSources.validate(path); err != nil {
			return err
		}
		in.Presets[name] = p
	}
	if len(in.Services) > 64 {
		return ringInvalid("inbound.services", "use at most 64 services")
	}
	const service = "inbound.services.*"
	for name, s := range in.Services {
		if _, preset := in.Presets[name]; preset || !ringName.MatchString(name) {
			return ringInvalid("inbound.services", "use valid lowercase names distinct from presets")
		}
		if s.Protocol != "tcp" && s.Protocol != "https" {
			return ringInvalid(service+".protocol", "specify tcp or https")
		}
		if s.Port == 0 {
			return ringInvalid(service+".port", "choose a nonzero port")
		}
		if s.Resume == "" {
			s.Resume = "manual"
		}
		if s.Resume != "manual" && s.Resume != "when-authorized" {
			return ringInvalid(service+".resume", "use manual or when-authorized")
		}
		if s.State() != "restricted" {
			return ringInvalid(service, "specify at least one allowed peer or tag")
		}
		if err := s.RingSources.validate(service); err != nil {
			return err
		}
		in.Services[name] = s
	}
	return nil
}

// ValidateRingTargets includes candidate ports and the caller's current
// reservations. Live ownership and listener checks are still required at open.
func (c RingConfiguration) ValidateRingTargets(reserved ...uint16) error {
	denied := map[uint16]bool{c.Node.UDPPort: true, c.Relay.Port: true}
	defaults := DefaultConfig()
	for _, addr := range []string{defaults.Daemon.Listen, defaults.Core.ControllerListen} {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return err
		}
		denied[ap.Port()] = true
	}
	for _, port := range reserved {
		denied[port] = true
	}
	for _, p := range c.Inbound.Presets {
		if denied[p.Port] {
			return ringReserved("inbound.presets.*.port")
		}
		denied[p.Port] = true
	}
	for _, s := range c.Inbound.Services {
		if denied[s.Port] {
			return ringReserved("inbound.services.*.port")
		}
		denied[s.Port] = true
	}
	check := func(path, target string) error {
		ap, err := netip.ParseAddrPort(target)
		if err != nil || ap.Port() == 0 || (ap.Addr().String() != "127.0.0.1" && ap.Addr().String() != "::1") || ap.String() != target {
			return ringInvalid(path, "use 127.0.0.1:port or [::1]:port")
		}
		if denied[ap.Port()] {
			return ringReserved(path)
		}
		return nil
	}
	for _, p := range c.Inbound.Presets {
		if err := check("inbound.presets.*.target", p.Target); err != nil {
			return err
		}
	}
	for _, s := range c.Inbound.Services {
		if err := check("inbound.services.*.target", s.Target); err != nil {
			return err
		}
	}
	return nil
}

func (r *RingRelayConfig) normalize() error {
	const path = "relay.static_endpoints"
	if len(r.StaticEndpoints) > 16 {
		return ringInvalid(path, "use at most 16 endpoints")
	}
	for i, raw := range r.StaticEndpoints {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || ap.Port() == 0 {
			return ringInvalid(path, "use literal IP:port or [IPv6]:port")
		}
		ip := ap.Addr()
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Zone() != "" || ip.Is4In6() {
			return ringInvalid(path, "use a unicast literal IP:port without zone or IPv4-mapped form")
		}
		r.StaticEndpoints[i] = ap.String()
	}
	sort.Strings(r.StaticEndpoints)
	for i := 1; i < len(r.StaticEndpoints); i++ {
		if r.StaticEndpoints[i] == r.StaticEndpoints[i-1] {
			return ringInvalid(path, "use unique endpoints")
		}
	}
	return nil
}

func (s *RingScheduleConfig) normalize(root ringBits, nodes *yaml.Node) (bool, error) {
	if _, err := time.LoadLocation(s.Timezone); err != nil || (s.Timezone != "UTC" && !strings.Contains(s.Timezone, "/")) {
		return false, ringInvalid("schedule.timezone", "use UTC or an IANA timezone")
	}
	if s.MaxSession < time.Minute || s.MaxSession > RingMaxSessionCap {
		return false, ringInvalid("schedule.max_session", "use 1m through 72h")
	}
	if s.IdleTimeout != 0 && (s.IdleTimeout < time.Minute || s.IdleTimeout > 24*time.Hour) {
		return false, ringInvalid("schedule.idle_timeout", "use zero or 1m through 24h")
	}
	const path = "schedule.windows"
	if len(s.Windows) > 64 {
		return false, ringInvalid(path, "use at most 64 windows")
	}
	ids := map[string]bool{}
	days := []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	const dayMinutes = 24 * 60
	var occupied [7 * dayMinutes]bool
	needsRelay := root.relay
	for i := range s.Windows {
		w := &s.Windows[i]
		if !ringName.MatchString(w.ID) || ids[w.ID] {
			return false, ringInvalid(path+"[].id", "use distinct lowercase window IDs")
		}
		ids[w.ID] = true
		node := nodes.Content[i]
		explicit := ringField(node, "outbound") != nil || ringField(node, "inbound") != nil || ringField(node, "relay") != nil
		bits, err := ringMode(path+"[].mode", w.Mode, explicit, ringBits{w.Outbound, w.Inbound, w.Relay}, root)
		if err != nil {
			return false, err
		}
		if bits == (ringBits{}) {
			return false, ringInvalid(path, "enable a capability in each window")
		}
		w.Outbound, w.Inbound, w.Relay = bits.outbound, bits.inbound, bits.relay
		needsRelay = needsRelay || bits.relay
		start, e1 := time.Parse("15:04", w.Start)
		end, e2 := time.Parse("15:04", w.End)
		if e1 != nil || e2 != nil || len(w.Start) != 5 || len(w.End) != 5 || start.Equal(end) {
			return false, ringInvalid(path, "use distinct HH:MM start and end times")
		}
		first, last := start.Hour()*60+start.Minute(), end.Hour()*60+end.Minute()
		if last < first {
			last += dayMinutes
		}
		if len(w.Days) == 0 || len(w.Days) > 7 {
			return false, ringInvalid(path+"[].days", "choose distinct weekdays")
		}
		sort.Slice(w.Days, func(i, j int) bool { return indexString(days, w.Days[i]) < indexString(days, w.Days[j]) })
		for j, d := range w.Days {
			day := indexString(days, d)
			if day < 0 || (j > 0 && d == w.Days[j-1]) {
				return false, ringInvalid(path+"[].days", "choose distinct mon through sun")
			}
			// Mark half-open local minutes, wrapping Sunday overnight into Monday.
			for m := first; m < last; m++ {
				idx := (day*dayMinutes + m) % len(occupied)
				if occupied[idx] {
					return false, ringInvalid(path, "remove overlapping intervals")
				}
				occupied[idx] = true
			}
		}
	}
	return needsRelay, nil
}
