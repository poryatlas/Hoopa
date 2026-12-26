package store

const PoolsFile = "pools.yaml"

// PoolDeclaration is the v1 YAML entry for a portless internal outbound pool
// stored in config/pools.yaml. A pool selects either leaf remote nodes from
// subscriptions (+ optional filter) or child pools in a bounded acyclic DAG.
type PoolDeclaration struct {
	Name            string                `yaml:"name" json:"name"`
	Description     string                `yaml:"description,omitempty" json:"description,omitempty"`
	Subscriptions   []string              `yaml:"subscriptions,omitempty" json:"subscriptions,omitempty"`
	Tailscale       []string              `yaml:"tailscale,omitempty" json:"tailscale,omitempty"`
	Filter          RouteFilter           `yaml:"filter,omitempty" json:"filter,omitzero"`
	Pools           []string              `yaml:"pools,omitempty" json:"pools,omitempty"`
	Strategy        string                `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	StrategyOptions *RouteStrategyOptions `yaml:"strategy_options,omitempty" json:"strategy_options,omitempty"`
	EmptyPolicy     string                `yaml:"empty_policy,omitempty" json:"empty_policy,omitempty"`
}
