package store

type RouteType string

// RouteDeclaration is the v1 YAML entry shared by route loading and recovery.
type RouteDeclaration struct {
	Name            string                `yaml:"name" json:"name"`
	Type            RouteType             `yaml:"type" json:"type"`
	Description     string                `yaml:"description,omitempty" json:"description,omitempty"`
	ProxyURL        string                `yaml:"proxy_url,omitempty" json:"proxy_url,omitempty"`
	ListenHost      string                `yaml:"listen_host,omitempty" json:"listen_host,omitempty"`
	ListenPort      uint16                `yaml:"listen_port,omitempty" json:"listen_port,omitempty"`
	Subscriptions   []string              `yaml:"subscriptions,omitempty" json:"subscriptions,omitempty"`
	Tailscale       []string              `yaml:"tailscale,omitempty" json:"tailscale,omitempty"`
	Filter          RouteFilter           `yaml:"filter,omitempty" json:"filter,omitzero"`
	Tiers           []RouteTier           `yaml:"tiers,omitempty" json:"tiers,omitempty"`
	EmptyPolicy     string                `yaml:"empty_policy,omitempty" json:"empty_policy,omitempty"`
	Strategy        string                `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	StrategyOptions *RouteStrategyOptions `yaml:"strategy_options,omitempty" json:"strategy_options,omitempty"`
	RuleMode        string                `yaml:"rule_mode,omitempty" json:"rule_mode,omitempty"`
	RuleSource      string                `yaml:"rule_source,omitempty" json:"rule_source,omitempty"`
	DefaultTarget   string                `yaml:"default_target,omitempty" json:"default_target,omitempty"`
	NoProxy         []string              `yaml:"no_proxy,omitempty" json:"no_proxy,omitempty"`
}

// RouteTier defines one priority tier inside an isolated pinned route's
// cross-subscription failover chain.
type RouteTier struct {
	Name            string                `yaml:"name,omitempty" json:"name,omitempty"`
	Subscriptions   []string              `yaml:"subscriptions" json:"subscriptions"`
	Filter          RouteFilter           `yaml:"filter,omitempty" json:"filter,omitzero"`
	Strategy        string                `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	StrategyOptions *RouteStrategyOptions `yaml:"strategy_options,omitempty" json:"strategy_options,omitempty"`
}

type RouteStrategyOptions struct {
	URL       string `yaml:"url,omitempty" json:"url,omitempty"`
	Interval  *int   `yaml:"interval,omitempty" json:"interval,omitempty"`
	Tolerance *int   `yaml:"tolerance,omitempty" json:"tolerance,omitempty"`
	Timeout   *int   `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Lazy      *bool  `yaml:"lazy,omitempty" json:"lazy,omitempty"`
}

type RouteFilter struct {
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Nodes   []string `yaml:"nodes,omitempty" json:"nodes,omitempty"`
}
