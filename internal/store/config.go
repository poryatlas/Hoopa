package store

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	SchemaVersion = "v1"
	ConfigFile    = "config.yaml"
)

type Config struct {
	SchemaVersion string          `yaml:"schema_version"`
	DefaultRoute  string          `yaml:"default_route"`
	Daemon        DaemonConfig    `yaml:"daemon"`
	Core          CoreConfig      `yaml:"core"`
	Env           EnvConfig       `yaml:"env"`
	Probe         ProbeConfig     `yaml:"probe"`
	Metering      *MeteringConfig `yaml:"metering,omitempty"`
	Health        *HealthConfig   `yaml:"health,omitempty"`
}

type MeteringConfig struct {
	Enabled              *bool             `yaml:"enabled,omitempty"`
	SampleIntervalMS     *int              `yaml:"sample_interval_ms,omitempty"`
	PublishIntervalSec   *int              `yaml:"publish_interval_sec,omitempty"`
	RetentionDailyDays   *int              `yaml:"retention_daily_days,omitempty"`
	RetentionHourlyDays  *int              `yaml:"retention_hourly_days,omitempty"`
	RetentionEventsDays  *int              `yaml:"retention_events_days,omitempty"`
	MaxCardinalityPerDay *int              `yaml:"max_cardinality_per_day,omitempty"`
	Guardrails           *GuardrailsConfig `yaml:"guardrails,omitempty"`
}

type GuardrailsConfig struct {
	Enabled              *bool                        `yaml:"enabled,omitempty"`
	Action               string                       `yaml:"action,omitempty"`
	WindowSec            *int                         `yaml:"window_sec,omitempty"`
	BurstTotalBytes      *int64                       `yaml:"burst_total_bytes,omitempty"`
	BurstUploadBytes     *int64                       `yaml:"burst_upload_bytes,omitempty"`
	LargeConnectionBytes *int64                       `yaml:"large_connection_bytes,omitempty"`
	BreakerTTLSec        *int                         `yaml:"breaker_ttl_sec,omitempty"`
	BreakerScope         string                       `yaml:"breaker_scope,omitempty"`
	LocalMonthlyBudgets  map[string]LocalBudgetConfig `yaml:"local_monthly_budgets,omitempty"`
}

type LocalBudgetConfig struct {
	LimitBytes  int64 `yaml:"limit_bytes" json:"limit_bytes"`
	WarningPct  *int  `yaml:"warning_pct,omitempty" json:"warning_pct,omitempty"`
	CriticalPct *int  `yaml:"critical_pct,omitempty" json:"critical_pct,omitempty"`
}

type EffectiveLocalBudget struct {
	LimitBytes  int64
	WarningPct  int
	CriticalPct int
}

type EffectiveGuardrailsConfig struct {
	Enabled              bool
	Action               string
	WindowSec            int
	BurstTotalBytes      int64
	BurstUploadBytes     int64
	LargeConnectionBytes int64
	BreakerTTLSec        int
	BreakerScope         string
	LocalMonthlyBudgets  map[string]EffectiveLocalBudget
}

type EffectiveMeteringConfig struct {
	Enabled              bool
	SampleIntervalMS     int
	PublishIntervalSec   int
	RetentionDailyDays   int
	RetentionHourlyDays  int
	RetentionEventsDays  int
	MaxCardinalityPerDay int
	Guardrails           EffectiveGuardrailsConfig
}

type HealthConfig struct {
	Refresh *HealthRefreshConfig `yaml:"refresh,omitempty"`
	Outage  *HealthOutageConfig  `yaml:"outage,omitempty"`
}

type HealthRefreshConfig struct {
	Enabled            *bool `yaml:"enabled,omitempty"`
	IntervalSec        *int  `yaml:"interval_sec,omitempty"`
	QuotaWarningPct    *int  `yaml:"quota_warning_pct,omitempty"`
	QuotaCriticalPct   *int  `yaml:"quota_critical_pct,omitempty"`
	ExpiryWarningDays  *int  `yaml:"expiry_warning_days,omitempty"`
	ExpiryCriticalDays *int  `yaml:"expiry_critical_days,omitempty"`
}

type EffectiveHealthRefreshConfig struct {
	Enabled            bool
	IntervalSec        int
	QuotaWarningPct    int
	QuotaCriticalPct   int
	ExpiryWarningDays  int
	ExpiryCriticalDays int
}

type HealthOutageConfig struct {
	Enabled               *bool    `yaml:"enabled,omitempty"`
	AllowLoopbackTargets  *bool    `yaml:"allow_loopback_targets,omitempty"`
	Targets               []string `yaml:"targets,omitempty"`
	IntervalSec           *int     `yaml:"interval_sec,omitempty"`
	ReprobeIntervalSec    *int     `yaml:"reprobe_interval_sec,omitempty"`
	ConfirmationWindowSec *int     `yaml:"confirmation_window_sec,omitempty"`
	MinConsecutiveRounds  *int     `yaml:"min_consecutive_rounds,omitempty"`
	TimeoutMS             *int     `yaml:"timeout_ms,omitempty"`
}

type EffectiveHealthOutageConfig struct {
	Enabled               bool
	AllowLoopbackTargets  bool
	Targets               []string
	IntervalSec           int
	ReprobeIntervalSec    int
	ConfirmationWindowSec int
	MinConsecutiveRounds  int
	TimeoutMS             int
}

type EffectiveHealthConfig struct {
	Refresh EffectiveHealthRefreshConfig
	Outage  EffectiveHealthOutageConfig
}

func (c Config) EffectiveMetering() EffectiveMeteringConfig {
	eff := EffectiveMeteringConfig{
		Enabled:              true,
		SampleIntervalMS:     1000,
		PublishIntervalSec:   5,
		RetentionDailyDays:   93,
		RetentionHourlyDays:  7,
		RetentionEventsDays:  90,
		MaxCardinalityPerDay: 1000,
		Guardrails: EffectiveGuardrailsConfig{
			Enabled:       false,
			Action:        "alert",
			WindowSec:     3600,
			BreakerTTLSec: 1800,
			BreakerScope:  "pool",
		},
	}
	if c.Metering == nil {
		return eff
	}
	if c.Metering.Enabled != nil {
		eff.Enabled = *c.Metering.Enabled
	}
	if c.Metering.SampleIntervalMS != nil {
		eff.SampleIntervalMS = *c.Metering.SampleIntervalMS
	}
	if c.Metering.PublishIntervalSec != nil {
		eff.PublishIntervalSec = *c.Metering.PublishIntervalSec
	}
	if c.Metering.RetentionDailyDays != nil {
		eff.RetentionDailyDays = *c.Metering.RetentionDailyDays
	}
	if c.Metering.RetentionHourlyDays != nil {
		eff.RetentionHourlyDays = *c.Metering.RetentionHourlyDays
	}
	if c.Metering.RetentionEventsDays != nil {
		eff.RetentionEventsDays = *c.Metering.RetentionEventsDays
	}
	if c.Metering.MaxCardinalityPerDay != nil {
		eff.MaxCardinalityPerDay = *c.Metering.MaxCardinalityPerDay
	}
	if g := c.Metering.Guardrails; g != nil {
		if g.Enabled != nil {
			eff.Guardrails.Enabled = *g.Enabled
		}
		if g.Action != "" {
			eff.Guardrails.Action = strings.ToLower(strings.TrimSpace(g.Action))
		}
		if g.WindowSec != nil {
			eff.Guardrails.WindowSec = *g.WindowSec
		}
		if g.BurstTotalBytes != nil {
			eff.Guardrails.BurstTotalBytes = *g.BurstTotalBytes
		}
		if g.BurstUploadBytes != nil {
			eff.Guardrails.BurstUploadBytes = *g.BurstUploadBytes
		}
		if g.LargeConnectionBytes != nil {
			eff.Guardrails.LargeConnectionBytes = *g.LargeConnectionBytes
		}
		if g.BreakerTTLSec != nil {
			eff.Guardrails.BreakerTTLSec = *g.BreakerTTLSec
		}
		if g.BreakerScope != "" {
			eff.Guardrails.BreakerScope = strings.ToLower(strings.TrimSpace(g.BreakerScope))
		}
		if len(g.LocalMonthlyBudgets) > 0 {
			eff.Guardrails.LocalMonthlyBudgets = make(map[string]EffectiveLocalBudget, len(g.LocalMonthlyBudgets))
			for key, b := range g.LocalMonthlyBudgets {
				eb := EffectiveLocalBudget{LimitBytes: b.LimitBytes, WarningPct: 80, CriticalPct: 95}
				if b.WarningPct != nil {
					eb.WarningPct = *b.WarningPct
				}
				if b.CriticalPct != nil {
					eb.CriticalPct = *b.CriticalPct
				}
				eff.Guardrails.LocalMonthlyBudgets[key] = eb
			}
		}
	}
	return eff
}

func (c Config) EffectiveHealth() EffectiveHealthConfig {
	eff := EffectiveHealthConfig{
		Refresh: EffectiveHealthRefreshConfig{
			Enabled:            false,
			IntervalSec:        3600,
			QuotaWarningPct:    80,
			QuotaCriticalPct:   95,
			ExpiryWarningDays:  7,
			ExpiryCriticalDays: 2,
		},
		Outage: EffectiveHealthOutageConfig{
			Enabled:               false,
			AllowLoopbackTargets:  false,
			Targets:               []string{},
			IntervalSec:           300,
			ReprobeIntervalSec:    30,
			ConfirmationWindowSec: 180,
			MinConsecutiveRounds:  2,
			TimeoutMS:             5000,
		},
	}
	if c.Health == nil {
		return eff
	}
	if r := c.Health.Refresh; r != nil {
		if r.Enabled != nil {
			eff.Refresh.Enabled = *r.Enabled
		}
		if r.IntervalSec != nil {
			eff.Refresh.IntervalSec = *r.IntervalSec
		}
		if r.QuotaWarningPct != nil {
			eff.Refresh.QuotaWarningPct = *r.QuotaWarningPct
		}
		if r.QuotaCriticalPct != nil {
			eff.Refresh.QuotaCriticalPct = *r.QuotaCriticalPct
		}
		if r.ExpiryWarningDays != nil {
			eff.Refresh.ExpiryWarningDays = *r.ExpiryWarningDays
		}
		if r.ExpiryCriticalDays != nil {
			eff.Refresh.ExpiryCriticalDays = *r.ExpiryCriticalDays
		}
	}
	if o := c.Health.Outage; o != nil {
		if o.Enabled != nil {
			eff.Outage.Enabled = *o.Enabled
		}
		if o.AllowLoopbackTargets != nil {
			eff.Outage.AllowLoopbackTargets = *o.AllowLoopbackTargets
		}
		if o.Targets != nil {
			eff.Outage.Targets = append([]string{}, o.Targets...)
		}
		if o.IntervalSec != nil {
			eff.Outage.IntervalSec = *o.IntervalSec
		}
		if o.ReprobeIntervalSec != nil {
			eff.Outage.ReprobeIntervalSec = *o.ReprobeIntervalSec
		}
		if o.ConfirmationWindowSec != nil {
			eff.Outage.ConfirmationWindowSec = *o.ConfirmationWindowSec
		}
		if o.MinConsecutiveRounds != nil {
			eff.Outage.MinConsecutiveRounds = *o.MinConsecutiveRounds
		}
		if o.TimeoutMS != nil {
			eff.Outage.TimeoutMS = *o.TimeoutMS
		}
	}
	return eff
}

type DaemonConfig struct {
	Listen string `yaml:"listen"`
}

type CoreConfig struct {
	Startup          string         `yaml:"startup,omitempty"`
	Binary           string         `yaml:"binary"`
	ControllerListen string         `yaml:"controller_listen"`
	ListenerBind     string         `yaml:"listener_bind"`
	LogLevel         string         `yaml:"log_level"`
	GeoDataDir       string         `yaml:"geodata_dir"`
	GeoDataSources   GeoDataSources `yaml:"geodata_sources"`
}

type GeoDataSources struct {
	GeoIPURL   string                `yaml:"geoip_url"`
	GeoSiteURL string                `yaml:"geosite_url"`
	Fetch      FetchConfig           `yaml:"fetch"`
	Refresh    *GeoDataRefreshConfig `yaml:"refresh,omitempty"`
}

type GeoDataRefreshConfig struct {
	Enabled     *bool `yaml:"enabled,omitempty" json:"enabled"`
	IntervalSec *int  `yaml:"interval_sec,omitempty" json:"interval_sec"`
	AutoApply   *bool `yaml:"auto_apply,omitempty" json:"auto_apply"`
}

type EffectiveGeoDataRefreshConfig struct {
	Enabled     bool `json:"enabled"`
	IntervalSec int  `json:"interval_sec"`
	AutoApply   bool `json:"auto_apply"`
}

func (s GeoDataSources) EffectiveRefresh() EffectiveGeoDataRefreshConfig {
	eff := EffectiveGeoDataRefreshConfig{
		Enabled:     false,
		IntervalSec: 604800,
		AutoApply:   false,
	}
	if s.Refresh == nil {
		return eff
	}
	if s.Refresh.Enabled != nil {
		eff.Enabled = *s.Refresh.Enabled
	}
	if s.Refresh.IntervalSec != nil {
		eff.IntervalSec = *s.Refresh.IntervalSec
	}
	if s.Refresh.AutoApply != nil {
		eff.AutoApply = *s.Refresh.AutoApply
	}
	return eff
}

func (s GeoDataSources) HasRefreshSource() bool {
	return s.GeoIPURL != "" || s.GeoSiteURL != ""
}

type FetchConfig struct {
	Mode  string `yaml:"mode" json:"mode"`
	Route string `yaml:"route" json:"route"`
}

type EnvConfig struct {
	DefaultNoProxy []string              `yaml:"default_no_proxy"`
	Profiles       map[string]EnvProfile `yaml:"profiles,omitempty"`
}

type EnvProfile struct {
	Extends         string            `yaml:"extends,omitempty"`
	ResidentWarning bool              `yaml:"resident_warning,omitempty"`
	ExtraEnv        map[string]string `yaml:"extra_env,omitempty"`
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
	switch c.Core.Startup {
	case "", "manual", "restore":
	default:
		return invalidf("core.startup must be manual or restore")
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
	if refresh := c.Core.GeoDataSources.EffectiveRefresh(); refresh.IntervalSec < 300 || refresh.IntervalSec > 2592000 {
		return invalidf("core.geodata_sources.refresh.interval_sec must be between 300 and 2592000")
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
	if err := c.validateEnvProfiles(); err != nil {
		return err
	}
	if err := c.validateV2(); err != nil {
		return err
	}
	return nil
}

func (c Config) validateV2() error {
	m := c.EffectiveMetering()
	if m.SampleIntervalMS < 100 || m.SampleIntervalMS > 10000 {
		return invalidf("metering.sample_interval_ms must be between 100 and 10000")
	}
	if m.PublishIntervalSec < 1 || m.PublishIntervalSec > 300 {
		return invalidf("metering.publish_interval_sec must be between 1 and 300")
	}
	if m.RetentionDailyDays < 62 {
		return invalidf("metering.retention_daily_days must be at least 62")
	}
	if m.RetentionHourlyDays < 1 || m.RetentionHourlyDays > 93 {
		return invalidf("metering.retention_hourly_days must be between 1 and 93")
	}
	if m.RetentionEventsDays < 7 || m.RetentionEventsDays > 365 {
		return invalidf("metering.retention_events_days must be between 7 and 365")
	}
	if m.MaxCardinalityPerDay < 100 || m.MaxCardinalityPerDay > 10000 {
		return invalidf("metering.max_cardinality_per_day must be between 100 and 10000")
	}
	if c.Metering != nil && c.Metering.Guardrails != nil {
		g := m.Guardrails
		switch g.Action {
		case "alert", "reject":
		default:
			return invalidf("metering.guardrails.action must be alert or reject")
		}
		if g.WindowSec < 60 || g.WindowSec > 86400 {
			return invalidf("metering.guardrails.window_sec must be between 60 and 86400")
		}
		if g.BurstTotalBytes < 0 || g.BurstUploadBytes < 0 || g.LargeConnectionBytes < 0 {
			return invalidf("metering.guardrails byte thresholds must be non-negative")
		}
		if g.BreakerTTLSec < 60 || g.BreakerTTLSec > 86400 {
			return invalidf("metering.guardrails.breaker_ttl_sec must be between 60 and 86400")
		}
		switch g.BreakerScope {
		case "pool", "route":
		default:
			return invalidf("metering.guardrails.breaker_scope must be pool or route")
		}
		for scope, b := range g.LocalMonthlyBudgets {
			kind, name, ok := strings.Cut(scope, ":")
			validName := false
			if ok {
				switch kind {
				case "sub":
					validName = logicalName.MatchString(name) && !strings.HasPrefix(name, "hoopa-")
				case "route", "pool":
					validName = ValidateRouteName(name) == nil
				}
			}
			if !validName {
				return invalidf("metering.guardrails.local_monthly_budgets key %q must be sub:<name>, route:<name>, or pool:<name>", scope)
			}
			if b.LimitBytes <= 0 {
				return invalidf("metering.guardrails.local_monthly_budgets[%q].limit_bytes must be positive", scope)
			}
			if b.WarningPct < 1 || b.WarningPct > 99 || b.CriticalPct < 2 || b.CriticalPct > 100 || b.WarningPct >= b.CriticalPct {
				return invalidf("metering.guardrails.local_monthly_budgets[%q] thresholds must satisfy 1 <= warning_pct < critical_pct <= 100", scope)
			}
		}
	}

	h := c.EffectiveHealth()
	r := h.Refresh
	if r.IntervalSec < 300 || r.IntervalSec > 86400 {
		return invalidf("health.refresh.interval_sec must be between 300 and 86400")
	}
	if r.QuotaWarningPct < 1 || r.QuotaWarningPct > 99 {
		return invalidf("health.refresh.quota_warning_pct must be between 1 and 99")
	}
	if r.QuotaCriticalPct < 2 || r.QuotaCriticalPct > 100 {
		return invalidf("health.refresh.quota_critical_pct must be between 2 and 100")
	}
	if r.QuotaWarningPct >= r.QuotaCriticalPct {
		return invalidf("health.refresh.quota_warning_pct must be strictly less than quota_critical_pct")
	}
	if r.ExpiryWarningDays < 1 || r.ExpiryWarningDays > 90 {
		return invalidf("health.refresh.expiry_warning_days must be between 1 and 90")
	}
	if r.ExpiryCriticalDays < 0 || r.ExpiryCriticalDays > 89 {
		return invalidf("health.refresh.expiry_critical_days must be between 0 and 89")
	}
	if r.ExpiryCriticalDays >= r.ExpiryWarningDays {
		return invalidf("health.refresh.expiry_critical_days must be strictly less than expiry_warning_days")
	}

	o := h.Outage
	if o.IntervalSec < 30 || o.IntervalSec > 3600 {
		return invalidf("health.outage.interval_sec must be between 30 and 3600")
	}
	if o.ReprobeIntervalSec < 5 || o.ReprobeIntervalSec > 600 {
		return invalidf("health.outage.reprobe_interval_sec must be between 5 and 600")
	}
	if o.ConfirmationWindowSec < 30 || o.ConfirmationWindowSec > 3600 {
		return invalidf("health.outage.confirmation_window_sec must be between 30 and 3600")
	}
	if o.MinConsecutiveRounds < 2 || o.MinConsecutiveRounds > 10 {
		return invalidf("health.outage.min_consecutive_rounds must be between 2 and 10")
	}
	if o.TimeoutMS < 500 || o.TimeoutMS > 30000 {
		return invalidf("health.outage.timeout_ms must be between 500 and 30000")
	}
	if o.ReprobeIntervalSec*(o.MinConsecutiveRounds-1) >= o.ConfirmationWindowSec {
		return invalidf("health.outage.reprobe_interval_sec * (min_consecutive_rounds - 1) must be strictly less than confirmation_window_sec")
	}
	if _, err := ValidateOutageTargets(o.Targets, o.AllowLoopbackTargets, o.Enabled); err != nil {
		return err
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

// InitConfig never rewrites an existing workspace, even to recover a pending
// route removal. RENAME_NOREPLACE also protects against non-cooperating writers.
func (p Paths) InitConfig() error {
	lock, err := p.lockConfig(context.Background(), true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if lock.intent != nil {
		return invalidf("cannot initialize config.yaml during a pending route removal")
	}
	return writeConfig(lock.root, DefaultConfig(), false)
}

func WriteConfig(root *Root, cfg Config) error {
	return writeConfig(root, cfg, true)
}

func writeConfig(root *Root, cfg Config, replace bool) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return root.writeFileAtomic(ConfigFile, data, PrivateFileMode, replace)
}

var (
	logicalName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	envVarName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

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

func ValidateProfileName(name string) error {
	if !logicalName.MatchString(name) {
		return invalidf("profile name must match %s", logicalName)
	}
	return nil
}

func (c Config) validateEnvProfiles() error {
	for name, profile := range c.Env.Profiles {
		if err := ValidateProfileName(name); err != nil {
			return invalidf("env.profiles.%s: %v", name, err)
		}
		switch name {
		case "bash", "zsh", "fish", "pwsh", "docker", "dotenv", "ide", "exec", "generic", "node":
			return invalidf("env.profiles.%s conflicts with a built-in target", name)
		}
		switch profile.Extends {
		case "", "generic", "node":
		default:
			return invalidf("env.profiles.%s.extends must be generic or node", name)
		}
		for key, value := range profile.ExtraEnv {
			if !envVarName.MatchString(key) {
				return invalidf("env.profiles.%s.extra_env.%s is not a valid environment variable name", name, key)
			}
			if reservedProfileEnvKey(key, profile.Extends) {
				return invalidf("env.profiles.%s.extra_env.%s overrides a reserved environment variable", name, key)
			}
			if err := validateProfileTemplate(value); err != nil {
				return invalidf("env.profiles.%s.extra_env.%s: %v", name, key, err)
			}
		}
	}
	return nil
}

func reservedProfileEnvKey(key, extends string) bool {
	switch key {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"HOOPA_HOME", "HOOPA_ROUTE", "HOOPA_DOCTOR_CHALLENGE",
		"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH":
		return true
	case "NODE_USE_ENV_PROXY", "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_HTTPS_PROXY", "GLOBAL_AGENT_NO_PROXY":
		return extends == "node"
	default:
		return false
	}
}

func validateProfileTemplate(value string) error {
	if !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		return invalidf("value must be valid single-line UTF-8")
	}
	rest := value
	for {
		open := strings.Index(rest, "{{")
		closeIdx := strings.Index(rest, "}}")
		if closeIdx >= 0 && (open < 0 || closeIdx < open) {
			return invalidf("unmatched }} placeholder delimiter")
		}
		if open < 0 {
			return nil
		}
		after := rest[open+2:]
		end := strings.Index(after, "}}")
		if end < 0 {
			return invalidf("unclosed {{ placeholder delimiter")
		}
		token := after[:end]
		switch token {
		case "proxy_url", "no_proxy", "route":
		default:
			return invalidf("unsupported placeholder {{%s}}", token)
		}
		rest = after[end+2:]
	}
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
