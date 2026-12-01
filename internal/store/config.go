package store

import (
	"errors"
	"io/fs"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	SchemaVersion = "v1"
	ConfigFile    = "config.yaml"
)

type Config struct {
	SchemaVersion string       `yaml:"schema_version"`
	DefaultRoute  string       `yaml:"default_route"`
	Daemon        DaemonConfig `yaml:"daemon"`
	Core          CoreConfig   `yaml:"core"`
	Env           EnvConfig    `yaml:"env"`
	Probe         ProbeConfig  `yaml:"probe"`
}

type DaemonConfig struct {
	Listen string `yaml:"listen"`
}

type CoreConfig struct {
	Binary           string         `yaml:"binary"`
	ControllerListen string         `yaml:"controller_listen"`
	ListenerBind     string         `yaml:"listener_bind"`
	LogLevel         string         `yaml:"log_level"`
	GeoDataDir       string         `yaml:"geodata_dir"`
	GeoDataSources   GeoDataSources `yaml:"geodata_sources"`
}

type GeoDataSources struct {
	GeoIPURL   string      `yaml:"geoip_url"`
	GeoSiteURL string      `yaml:"geosite_url"`
	Fetch      FetchConfig `yaml:"fetch"`
}

type FetchConfig struct {
	Mode  string `yaml:"mode" json:"mode"`
	Route string `yaml:"route" json:"route"`
}

type EnvConfig struct {
	DefaultNoProxy []string `yaml:"default_no_proxy"`
}

type ProbeConfig struct {
	URL         string `yaml:"url"`
	TimeoutMS   int    `yaml:"timeout_ms"`
	Concurrency int    `yaml:"concurrency"`
}

func DefaultConfig() Config {
	return Config{
		SchemaVersion: SchemaVersion,
		Daemon:        DaemonConfig{Listen: "127.0.0.1:17890"},
		Core: CoreConfig{
			Binary:           "mihomo",
			ControllerListen: "127.0.0.1:19090",
			ListenerBind:     "127.0.0.1",
			LogLevel:         "warning",
			GeoDataSources:   GeoDataSources{Fetch: FetchConfig{Mode: "direct"}},
		},
		Env:   EnvConfig{DefaultNoProxy: []string{"localhost", "127.0.0.1", "::1"}},
		Probe: ProbeConfig{URL: "http://www.gstatic.com/generate_204", TimeoutMS: 5000, Concurrency: 8},
	}
}

func LoadConfig(config *Root) (Config, error) {
	return LoadConfigWithDaemonListen(config, "")
}

// LoadConfigWithDaemonListen validates ports using the effective daemon
// address and returns the configuration as declared on disk.
func LoadConfigWithDaemonListen(config *Root, daemonOverride string) (Config, error) {
	cfg, _, err := loadConfigBytes(config, daemonOverride)
	return cfg, err
}

func loadConfigBytes(config *Root, daemonOverride string) (Config, []byte, error) {
	cfg := DefaultConfig()
	data, err := config.ReadFile(ConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil, cfg.ValidateWithDaemonListen(daemonOverride)
	}
	if err != nil {
		return Config{}, nil, err
	}
	cfg.SchemaVersion, cfg.Daemon.Listen, cfg.Core.ControllerListen = "", "", ""
	if err := DecodeYAML(data, &cfg); err != nil {
		return Config{}, nil, err
	}
	return cfg, data, cfg.ValidateWithDaemonListen(daemonOverride)
}

func (c Config) Validate() error {
	return c.ValidateWithDaemonListen("")
}

func (c Config) ValidateWithDaemonListen(daemonOverride string) error {
	if c.SchemaVersion != SchemaVersion {
		return invalidf("config.yaml schema_version must be v1")
	}
	if c.DefaultRoute != "" {
		if err := ValidateRouteName(c.DefaultRoute); err != nil {
			return err
		}
	}
	daemon, err := ParseLoopbackAddrPort(c.Daemon.Listen)
	if err != nil {
		return invalidf("daemon.listen must be a loopback address with a port from 1 to 65535")
	}
	controller, err := ParseLoopbackAddrPort(c.Core.ControllerListen)
	if err != nil {
		return invalidf("core.controller_listen must be a loopback address with a port from 1 to 65535")
	}
	if daemonOverride != "" {
		daemon, err = ParseLoopbackAddrPort(daemonOverride)
		if err != nil {
			return invalidf("--listen must be a loopback address with a port from 1 to 65535")
		}
	}
	if daemon.Port() == controller.Port() {
		return invalidf("daemon.listen and core.controller_listen share port %d", daemon.Port())
	}
	if c.Core.Binary == "" {
		return invalidf("core.binary must name the Mihomo executable")
	}
	if _, err := ParseLoopbackAddr(c.Core.ListenerBind); err != nil {
		return invalidf("core.listener_bind must be 127.0.0.1 or ::1")
	}
	switch c.Core.LogLevel {
	case "silent", "error", "warning", "info", "debug":
	default:
		return invalidf("invalid core.log_level")
	}
	for _, source := range []struct{ field, value string }{
		{"geoip_url", c.Core.GeoDataSources.GeoIPURL},
		{"geosite_url", c.Core.GeoDataSources.GeoSiteURL},
	} {
		if source.value != "" && parseHTTPURL(source.value) == nil {
			return invalidf("core.geodata_sources.%s must be an HTTP or HTTPS URL", source.field)
		}
	}
	if err := c.Core.GeoDataSources.Fetch.Validate(); err != nil {
		return err
	}
	if err := ValidateProbeURL(c.Probe.URL); err != nil {
		return err
	}
	if c.Probe.TimeoutMS < 500 || c.Probe.TimeoutMS > 30000 {
		return invalidf("probe.timeout_ms must be between 500 and 30000")
	}
	if c.Probe.Concurrency < 1 || c.Probe.Concurrency > 32 {
		return invalidf("probe.concurrency must be between 1 and 32")
	}
	return nil
}

func ValidateProbeURL(raw string) error {
	u := parseHTTPURL(raw)
	if u == nil || u.User != nil {
		return invalidf("probe.url must be an HTTP or HTTPS URL without userinfo")
	}
	return nil
}

func (f FetchConfig) Validate() error {
	switch f.Mode {
	case "direct":
		return nil
	case "route":
		if ValidateRouteName(f.Route) == nil {
			return nil
		}
		return invalidf("fetch.route must be a valid route name in route mode")
	default:
		return invalidf("fetch.mode must be direct or route")
	}
}

// ValidateFetchURL reports only the URL requirement, never the supplied URL.
func ValidateFetchURL(raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") || parseHTTPURL(raw) == nil {
		return invalidf("source must contain a single valid HTTP or HTTPS URL")
	}
	return nil
}

func parseHTTPURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil
	}
	host := u.Hostname()
	if host == "" {
		return nil
	}
	authority := host
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return nil
		}
		authority = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return nil
		}
		authority += ":" + port
	}
	if u.Host != authority {
		return nil
	}
	return u
}

func WriteConfig(root *Root, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return root.WriteFileAtomic(ConfigFile, data, PrivateFileMode)
}

var logicalName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func ValidateRouteName(name string) error {
	if !logicalName.MatchString(name) {
		return invalidf("route name must match %s", logicalName)
	}
	switch name {
	case "all", "none", "default", "direct", "reject":
		return invalidf("route name %q is reserved", name)
	}
	return nil
}

func ParseLoopbackAddr(host string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil || !loopbackAddr(addr) {
		return netip.Addr{}, invalidf("address must be 127.0.0.1 or ::1")
	}
	return addr, nil
}

func ParseLoopbackAddrPort(listen string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !loopbackAddr(addr.Addr()) || addr.Port() == 0 {
		return netip.AddrPort{}, invalidf("expected 127.0.0.1 or ::1 with a port from 1 to 65535")
	}
	return addr, nil
}

func loopbackAddr(addr netip.Addr) bool {
	return addr == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr == netip.IPv6Loopback()
}
