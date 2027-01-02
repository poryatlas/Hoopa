package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const (
	NotifyConfigFile        = "notify.yaml"
	TerminalLogName         = "terminal-log"
	TerminalLogInstanceID   = "builtin-terminal-log"
	maxSecretFileBytes      = 16 * 1024
	channelSecretUnreadable = "channel_secret_unreadable"
)

type NotifyConfig struct {
	SchemaVersion string          `yaml:"schema_version"`
	Channels      []ChannelConfig `yaml:"channels"`
	Rules         []RuleConfig    `yaml:"rules"`
}

type ChannelConfig struct {
	Name                  string            `yaml:"name"`
	InstanceID            string            `yaml:"instance_id"`
	Type                  string            `yaml:"type"`
	Enabled               *bool             `yaml:"enabled,omitempty"`
	Preset                string            `yaml:"preset,omitempty"`
	ChatID                string            `yaml:"chat_id,omitempty"`
	CustomBodyTemplate    string            `yaml:"custom_body_template,omitempty"`
	URLFile               string            `yaml:"url_file"`
	SecretFile            string            `yaml:"secret_file,omitempty"`
	HeadersFile           string            `yaml:"headers_file,omitempty"`
	Fetch                 store.FetchConfig `yaml:"fetch"`
	AllowInsecureLoopback bool              `yaml:"allow_insecure_loopback,omitempty"`
	TimeoutMS             int               `yaml:"timeout_ms"`
	MaxAttempts           int               `yaml:"max_attempts"`
	MaxPendingDeliveries  int               `yaml:"max_pending_deliveries"`
	SendRecovery          bool              `yaml:"-"`
}

// IsEnabled reports whether the channel can receive notifications.
func (ch ChannelConfig) IsEnabled() bool {
	return ch.Type == TerminalLogName || (ch.Enabled != nil && *ch.Enabled)
}

type RuleConfig struct {
	Name          string   `yaml:"name"`
	Routes        []string `yaml:"routes,omitempty"`
	Subscriptions []string `yaml:"subscriptions,omitempty"`
	Gates         []string `yaml:"gates,omitempty"`
	Events        []string `yaml:"events,omitempty"`
	MinSeverity   string   `yaml:"min_severity"`
	Channels      []string `yaml:"channels"`
}

type MatchEventInput struct {
	EventType        string
	Transition       string
	Severity         string
	ScopeKind        string
	ScopeName        string
	AffectedRoutes   []string
	SubscriptionName string // Logical name. ScopeName holds the registration ID for subscription events.
}

type MatchedRecipient struct {
	Channel      ChannelConfig
	SendRecovery bool
}

// PreparedNotifyConfig holds a configuration and its pre-transaction delivery
// targets. Treat the prepared configuration and its maps as read-only.
type PreparedNotifyConfig struct {
	Config         NotifyConfig
	BrokenChannels map[string]string
	targets        map[string]FrozenTarget
}

// FrozenTarget captures the delivery configuration and fingerprints of the
// secret files. It can be persisted without storing their contents.
type FrozenTarget struct {
	Origin                string            `json:"origin"`
	ChannelName           string            `json:"channel_name"`
	ChannelInstanceID     string            `json:"channel_instance_id"`
	ChannelType           string            `json:"channel_type"`
	Preset                string            `json:"preset"`
	CustomBodyTemplate    string            `json:"custom_body_template"`
	TelegramChatID        string            `json:"telegram_chat_id"`
	Fetch                 store.FetchConfig `json:"fetch"`
	AllowInsecureLoopback bool              `json:"allow_insecure_loopback"`
	TimeoutMS             int               `json:"timeout_ms"`
	MaxAttempts           int               `json:"max_attempts"`
	MaxPendingDeliveries  int               `json:"max_pending_deliveries"`
	SendRecovery          bool              `json:"send_recovery"`
	URLFile               string            `json:"url_file"`
	SecretFile            string            `json:"secret_file"`
	HeadersFile           string            `json:"headers_file"`
	URLFileSHA256         string            `json:"url_file_sha256"`
	SecretFileSHA256      string            `json:"secret_file_sha256"`
	HeadersFileSHA256     string            `json:"headers_file_sha256"`
	PrepError             string            `json:"-"` // Nonempty for a terminal preparation failure.
}

func notifyValidation(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrValidation, fmt.Sprintf(format, args...))
}

// LoadNotifyConfig reads the optional config and verifies all referenced
// secret files, including those of disabled channels.
func LoadNotifyConfig(configRoot *store.Root) (NotifyConfig, bool, error) {
	cfg, exists, err := readNotifyConfig(configRoot)
	if err != nil {
		return NotifyConfig{}, exists, err
	}
	for i, ch := range cfg.Channels {
		if err := ValidateSecretFiles(ch); err != nil {
			return NotifyConfig{}, true, fmt.Errorf("notify.yaml channels[%d]: %w", i, err)
		}
	}
	return cfg, exists, nil
}

// LoadNotifyConfigResilient prepares enabled channels independently for operational
// events. It reports broken secret references by channel name and still rejects
// invalid notification configuration. Call it before opening an event transaction.
func LoadNotifyConfigResilient(configRoot *store.Root) (PreparedNotifyConfig, error) {
	cfg, _, err := readNotifyConfig(configRoot)
	if err != nil {
		return PreparedNotifyConfig{}, err
	}
	prepared := PreparedNotifyConfig{
		Config: cfg, BrokenChannels: make(map[string]string),
		targets: make(map[string]FrozenTarget, len(cfg.Channels)),
	}
	for _, ch := range cfg.Channels {
		if !ch.IsEnabled() {
			continue
		}
		target, err := PrepareFrozenTarget(ch)
		if err != nil {
			prepared.BrokenChannels[ch.Name] = channelSecretUnreadable
			target = FrozenTarget{
				ChannelName: ch.Name, ChannelInstanceID: ch.InstanceID, ChannelType: ch.Type,
				MaxAttempts: ch.MaxAttempts, PrepError: channelSecretUnreadable,
			}
		}
		prepared.targets[ch.InstanceID] = target
	}
	return prepared, nil
}

func readNotifyConfig(configRoot *store.Root) (NotifyConfig, bool, error) {
	f, _, err := configRoot.OpenFileVerifiedReadOnly(NotifyConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		return NotifyConfig{SchemaVersion: store.SchemaVersion, Channels: []ChannelConfig{}, Rules: []RuleConfig{}}, false, nil
	}
	if err != nil {
		return NotifyConfig{}, true, notifyValidation("cannot open notify.yaml as an owner-only 0600 regular file")
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return NotifyConfig{}, true, notifyValidation("cannot read notify.yaml")
	}
	cfg, err := ParseNotifyConfig(raw)
	if err != nil {
		return NotifyConfig{}, true, err
	}
	return cfg, true, nil
}

// ParseNotifyConfig validates the YAML and its references without opening files.
func ParseNotifyConfig(raw []byte) (NotifyConfig, error) {
	cfg := NotifyConfig{Channels: []ChannelConfig{}, Rules: []RuleConfig{}}
	if err := store.DecodeYAML(raw, &cfg); err != nil {
		return NotifyConfig{}, notifyValidation("notify.yaml must contain one YAML document matching the notification schema")
	}
	if cfg.SchemaVersion != store.SchemaVersion {
		return NotifyConfig{}, notifyValidation("notify.yaml schema_version must be v1")
	}

	// The typed decoder checks field names and types. Field presence also
	// matters here, since zero values can be explicitly supplied or forbidden.
	doc, err := store.ParseYAML(raw)
	if err != nil {
		return NotifyConfig{}, notifyValidation("invalid notify.yaml structure")
	}
	root := doc.Content[0]
	channelNodes := yamlField(root, "channels")
	channels := map[string]bool{TerminalLogName: true}
	instances := map[string]bool{TerminalLogInstanceID: true}
	for i := range cfg.Channels {
		ch := &cfg.Channels[i]
		if err := validateChannel(ch, channelNodes.Content[i]); err != nil {
			return NotifyConfig{}, fmt.Errorf("notify.yaml channels[%d]: %w", i, err)
		}
		if channels[ch.Name] || instances[ch.InstanceID] {
			return NotifyConfig{}, notifyValidation("notify.yaml channels[%d] has a duplicate or reserved name or instance_id", i)
		}
		channels[ch.Name], instances[ch.InstanceID] = true, true
	}

	ruleNodes := yamlField(root, "rules")
	ruleNames := make(map[string]bool, len(cfg.Rules))
	for i := range cfg.Rules {
		rule := &cfg.Rules[i]
		if strings.TrimSpace(rule.Name) == "" || ruleNames[rule.Name] {
			return NotifyConfig{}, notifyValidation("notify.yaml rules[%d] requires a unique non-empty name", i)
		}
		ruleNames[rule.Name] = true
		if yamlField(ruleNodes.Content[i], "min_severity") == nil {
			rule.MinSeverity = SeverityWarning
		}
		if SeverityRank(rule.MinSeverity) == 0 {
			return NotifyConfig{}, notifyValidation("notify.yaml rules[%d] has an invalid min_severity", i)
		}
		for _, event := range rule.Events {
			if event != "recovery" && !isOperationalEvent(event) {
				return NotifyConfig{}, notifyValidation("notify.yaml rules[%d] has an unsupported event", i)
			}
		}
		for _, name := range rule.Channels {
			if !channels[name] {
				return NotifyConfig{}, notifyValidation("notify.yaml rules[%d] references an undefined channel", i)
			}
		}
	}
	return cfg, nil
}

func yamlField(node *yaml.Node, name string) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == name {
			value := node.Content[i+1]
			if value.Kind == yaml.AliasNode {
				return value.Alias
			}
			return value
		}
	}
	return nil
}

var channelInstanceID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func validateChannel(ch *ChannelConfig, node *yaml.Node) error {
	if strings.TrimSpace(ch.Name) == "" || !channelInstanceID.MatchString(ch.InstanceID) {
		return notifyValidation("name and a 32-character lowercase hexadecimal instance_id are required")
	}
	for _, ref := range []struct{ field, path string }{
		{"url_file", ch.URLFile}, {"secret_file", ch.SecretFile}, {"headers_file", ch.HeadersFile},
	} {
		if ref.field == "url_file" || yamlField(node, ref.field) != nil {
			if !filepath.IsAbs(ref.path) || filepath.Clean(ref.path) != ref.path || strings.ContainsRune(ref.path, 0) {
				return notifyValidation("%s must be a clean absolute path", ref.field)
			}
		}
	}
	if enabled := yamlField(node, "enabled"); enabled != nil && enabled.ShortTag() != "!!bool" {
		return notifyValidation("enabled must be a boolean")
	}
	switch ch.Type {
	case "dingtalk":
		for _, field := range []string{"preset", "headers_file", "chat_id", "custom_body_template"} {
			if yamlField(node, field) != nil {
				return notifyValidation("%s is forbidden for dingtalk", field)
			}
		}
	case "webhook":
		if yamlField(node, "secret_file") != nil {
			return notifyValidation("secret_file is forbidden for webhook")
		}
		if yamlField(node, "preset") == nil {
			ch.Preset = "generic"
		}
		switch ch.Preset {
		case "generic", "feishu", "slack", "telegram", "custom":
		default:
			return notifyValidation("unsupported webhook preset")
		}
		if ch.Preset == "telegram" {
			if strings.TrimSpace(ch.ChatID) == "" {
				return notifyValidation("chat_id is required for telegram")
			}
		} else if yamlField(node, "chat_id") != nil {
			return notifyValidation("chat_id is only allowed for telegram")
		}
		if ch.Preset == "custom" {
			if err := validateCustomBody(ch.CustomBodyTemplate); err != nil {
				return err
			}
		} else if yamlField(node, "custom_body_template") != nil {
			return notifyValidation("custom_body_template is only allowed for custom")
		}
	default:
		return notifyValidation("unsupported channel type")
	}

	if yamlField(yamlField(node, "fetch"), "mode") == nil {
		ch.Fetch.Mode = "direct"
	}
	if err := ch.Fetch.Validate(); err != nil || (ch.Fetch.Mode == "direct" && ch.Fetch.Route != "") {
		return notifyValidation("fetch must use direct mode or route mode with a valid route name")
	}
	for _, limit := range []struct {
		field                  string
		value                  *int
		defaultValue, min, max int
	}{
		{"timeout_ms", &ch.TimeoutMS, 5000, 500, 30000},
		{"max_attempts", &ch.MaxAttempts, 3, 1, 5},
		{"max_pending_deliveries", &ch.MaxPendingDeliveries, 256, 16, 4096},
	} {
		if yamlField(node, limit.field) == nil {
			*limit.value = limit.defaultValue
		}
		if *limit.value < limit.min || *limit.value > limit.max {
			return notifyValidation("%s must be between %d and %d", limit.field, limit.min, limit.max)
		}
	}
	return nil
}

var customTemplateToken = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|\{\{[a-z_]+\}\}`)

func validateCustomBody(template string) error {
	sample := map[string]string{
		"{{event_id}}": `"evt_sample"`, "{{event_type}}": `"route_outage"`,
		"{{severity}}": `"critical"`, "{{transition}}": `"opened"`,
		"{{scope_kind}}": `"route"`, "{{scope_name}}": `"route-a"`,
		"{{summary}}": `"Route \"route-a\" is unavailable"`, "{{context}}": `{"failed_routes":1}`,
		"{{diagnostic_command}}": `"hoopa events"`, "{{doctor_command}}": `"hoopa doctor"`,
		"{{created_at}}": `"2026-01-01T00:00:00Z"`, "{{occurrence_count}}": `1`,
	}
	seen := make(map[string]bool, len(sample))
	var body strings.Builder
	end := 0
	for _, span := range customTemplateToken.FindAllStringIndex(template, -1) {
		start := span[0]
		body.WriteString(template[end:start])
		end = span[1]
		token := template[start:end]
		if token[0] == '"' {
			if strings.Contains(token, "{{") {
				return notifyValidation("custom_body_template placeholders must be unquoted JSON values")
			}
			body.WriteString(token)
			continue
		}
		value, ok := sample[token]
		if !ok {
			return notifyValidation("custom_body_template has an unsupported placeholder")
		}
		before := strings.TrimRight(template[:start], " \r\n\t")
		after := strings.TrimLeft(template[end:], " \r\n\t")
		if (before != "" && !strings.ContainsRune("[:,", rune(before[len(before)-1]))) ||
			(after != "" && !strings.ContainsRune(",]}", rune(after[0]))) {
			return notifyValidation("custom_body_template placeholders must be complete JSON values")
		}
		seen[token] = true
		body.WriteString(value)
	}
	body.WriteString(template[end:])
	for _, mandatory := range []string{
		"{{event_id}}", "{{scope_name}}", "{{summary}}", "{{context}}", "{{diagnostic_command}}", "{{doctor_command}}",
	} {
		if !seen[mandatory] {
			return notifyValidation("custom_body_template is missing %s", mandatory)
		}
	}
	rendered := body.String()
	if !json.Valid([]byte(rendered)) {
		return notifyValidation("custom_body_template must render valid JSON")
	}
	decoder := json.NewDecoder(strings.NewReader(rendered))
	decoder.UseNumber()
	if !hasUniqueJSONMembers(decoder) {
		return notifyValidation("custom_body_template must not render duplicate JSON object members")
	}
	return nil
}

func hasUniqueJSONMembers(decoder *json.Decoder) bool {
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	if token != json.Delim('{') && token != json.Delim('[') {
		return true
	}
	if token == json.Delim('{') {
		seen := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] || !hasUniqueJSONMembers(decoder) {
				return false
			}
			seen[name] = true
		}
	} else {
		for decoder.More() {
			if !hasUniqueJSONMembers(decoder) {
				return false
			}
		}
	}
	_, err = decoder.Token()
	return err == nil
}

// RingScope is the sole mapping from a current Ring event to its scope.
// Unknown codes never fall back to a legacy Gate or other operational scope.
func RingScope(code string) string {
	switch code {
	case "ring_peer_unreachable", "ring_path_degraded", "ring_path_flapping", "ring_latency_high":
		return "ring_peer"
	case "ring_control_disconnected", "ring_key_expiring", "ring_observation_gap",
		"ring_plugin_failed", "ring_relay_unavailable", "ring_gate_expiring":
		return "ring"
	default:
		return ""
	}
}

func isRingScope(scope string) bool { return scope == "ring" || scope == "ring_peer" }

func isOperationalEvent(event string) bool {
	switch event {
	case "sub_refresh_failed", "apply_rolled_back", "expiry_warning", "expiry_critical", "expired",
		"quota_warning", "quota_critical", "quota_exhausted", "route_outage", "subscription_outage", "pool_outage",
		"local_budget_warning", "local_budget_critical", "traffic_burst", "large_connection", "circuit_breaker",
		"gate_opened", "gate_expiring", "gate_closed", "gate_expired", "gate_cleanup_failed":
		return true
	default:
		return RingScope(event) != ""
	}
}

// MatchRules returns one recipient per enabled channel in first-match order.
// Recovery is bound to opening recipients by the delivery store.
func MatchRules(cfg NotifyConfig, ev MatchEventInput) []MatchedRecipient {
	switch ev.Transition {
	case TransitionOpened, TransitionEscalated, TransitionCompleted:
	default:
		return nil
	}
	// The incident store records durable automatic rollback observations under
	// this internal type. Routing exposes the contract's apply_rolled_back name.
	if ev.EventType == "automatic_rollback" && ev.ScopeKind == "core" && ev.Transition == TransitionCompleted {
		ev.EventType = "apply_rolled_back"
	}
	if isRingScope(ev.ScopeKind) != (RingScope(ev.EventType) != "") {
		return nil
	}
	severity := SeverityRank(ev.Severity)
	if !isOperationalEvent(ev.EventType) || severity == 0 {
		return nil
	}
	channels := map[string]ChannelConfig{
		TerminalLogName: {Name: TerminalLogName, InstanceID: TerminalLogInstanceID, Type: TerminalLogName},
	}
	for _, ch := range cfg.Channels {
		if ch.IsEnabled() {
			channels[ch.Name] = ch
		}
	}
	var recipients []MatchedRecipient
	indexes := make(map[string]int)
	for _, rule := range cfg.Rules {
		minimum := SeverityRank(rule.MinSeverity)
		if rule.MinSeverity == "" {
			minimum = SeverityRank(SeverityWarning)
		}
		if minimum == 0 || severity < minimum || (len(rule.Events) > 0 && !containsString(rule.Events, ev.EventType)) || !matchRuleScope(rule, ev) {
			continue
		}
		sendRecovery := ev.Transition == TransitionOpened && (len(rule.Events) == 0 || containsString(rule.Events, "recovery"))
		for _, name := range rule.Channels {
			ch, ok := channels[name]
			if !ok {
				continue
			}
			i, found := indexes[name]
			if !found {
				i = len(recipients)
				indexes[name] = i
				ch.SendRecovery = false
				recipients = append(recipients, MatchedRecipient{Channel: ch})
			}
			if sendRecovery {
				recipients[i].SendRecovery = true
				recipients[i].Channel.SendRecovery = true
			}
		}
	}
	return recipients
}

func matchRuleScope(rule RuleConfig, ev MatchEventInput) bool {
	switch ev.ScopeKind {
	case "route":
		return len(rule.Subscriptions) == 0 && len(rule.Gates) == 0 && (len(rule.Routes) == 0 || containsString(rule.Routes, ev.ScopeName))
	case "pool":
		if len(rule.Subscriptions) > 0 || len(rule.Gates) > 0 {
			return false
		}
		if len(rule.Routes) == 0 {
			return true
		}
		return anyRouteIn(ev.AffectedRoutes, rule.Routes)
	case "subscription":
		if len(rule.Gates) > 0 {
			return false
		}
		if len(rule.Subscriptions) > 0 && !containsString(rule.Subscriptions, ev.SubscriptionName) {
			return false
		}
		if len(rule.Routes) == 0 {
			return true
		}
		return anyRouteIn(ev.AffectedRoutes, rule.Routes)
	case "core", "ring", "ring_peer":
		return len(rule.Routes) == 0 && len(rule.Subscriptions) == 0 && len(rule.Gates) == 0
	case "gate":
		if len(rule.Routes) > 0 || len(rule.Subscriptions) > 0 {
			return false
		}
		return len(rule.Gates) == 0 || containsString(rule.Gates, ev.ScopeName)
	default:
		return false
	}
}

func anyRouteIn(affected, routes []string) bool {
	for _, route := range affected {
		if containsString(routes, route) {
			return true
		}
	}
	return false
}

// ValidateSecretFiles verifies a channel's references without retaining their contents.
func ValidateSecretFiles(ch ChannelConfig) error {
	_, err := PrepareFrozenTarget(ch)
	return err
}

// PrepareFrozenTarget reads and fingerprints each referenced file through one
// verified descriptor. Call it before beginning the event's SQLite transaction.
func PrepareFrozenTarget(ch ChannelConfig) (FrozenTarget, error) {
	target := FrozenTarget{
		ChannelName: ch.Name, ChannelInstanceID: ch.InstanceID, ChannelType: ch.Type,
		Preset: ch.Preset, CustomBodyTemplate: ch.CustomBodyTemplate, TelegramChatID: ch.ChatID,
		Fetch: ch.Fetch, AllowInsecureLoopback: ch.AllowInsecureLoopback, TimeoutMS: ch.TimeoutMS,
		MaxAttempts: ch.MaxAttempts, MaxPendingDeliveries: ch.MaxPendingDeliveries, SendRecovery: ch.SendRecovery,
		URLFile: ch.URLFile, SecretFile: ch.SecretFile, HeadersFile: ch.HeadersFile,
	}
	if ch.Type == TerminalLogName {
		return target, nil
	}

	// A path can appear in more than one file field. Reuse the same bytes in
	// that case so the snapshot cannot mix two versions of that file.
	contents := make(map[string][]byte, 3)
	for _, ref := range []struct {
		field, path string
		digest      *string
	}{
		{"url_file", ch.URLFile, &target.URLFileSHA256},
		{"secret_file", ch.SecretFile, &target.SecretFileSHA256},
		{"headers_file", ch.HeadersFile, &target.HeadersFileSHA256},
	} {
		if ref.path == "" && ref.field != "url_file" {
			continue
		}
		raw, ok := contents[ref.path]
		if !ok {
			var err error
			raw, err = readNotifySecretFile(ref.path)
			if err != nil {
				return FrozenTarget{}, fmt.Errorf("%s: %w", ref.field, err)
			}
			contents[ref.path] = raw
		}
		switch ref.field {
		case "url_file":
			origin, err := webhookOrigin(raw, ch)
			if err != nil {
				return FrozenTarget{}, err
			}
			target.Origin = origin
		case "secret_file":
			if strings.TrimSpace(string(raw)) == "" {
				return FrozenTarget{}, notifyValidation("empty_signing_secret")
			}
		case "headers_file":
			if err := validateHeaderFile(raw); err != nil {
				return FrozenTarget{}, err
			}
		}
		sum := sha256.Sum256(raw)
		*ref.digest = hex.EncodeToString(sum[:])
	}
	return target, nil
}

func readNotifySecretFile(path string) ([]byte, error) {
	f, st, err := store.OpenAbsoluteFileVerifiedReadOnly(path)
	if err != nil {
		return nil, notifyValidation("invalid_secret_file")
	}
	defer f.Close()
	if st.Size > maxSecretFileBytes {
		return nil, notifyValidation("secret_file_too_large")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return nil, notifyValidation("unreadable_secret_file")
	}
	if len(raw) > maxSecretFileBytes {
		return nil, notifyValidation("secret_file_too_large")
	}
	return raw, nil
}

func webhookOrigin(raw []byte, ch ChannelConfig) (string, error) {
	value := strings.TrimSpace(string(raw))
	if err := store.ValidateFetchURL(value); err != nil {
		return "", notifyValidation("invalid_webhook_url")
	}
	u, err := url.Parse(value)
	if err != nil || u.User != nil {
		return "", notifyValidation("invalid_webhook_url")
	}
	if u.Scheme != "https" && !(ch.AllowInsecureLoopback && ch.Fetch.Mode == "direct" &&
		(u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return "", notifyValidation("webhook_https_required")
	}
	return store.RedactWebhookURL(value), nil
}

var headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func validateHeaderFile(raw []byte) error {
	doc, err := store.ParseYAML(raw)
	if err != nil || doc.Content[0].Kind != yaml.MappingNode {
		return notifyValidation("invalid_headers_file")
	}
	entries := doc.Content[0].Content
	seen := make(map[string]bool, len(entries)/2)
	for i := 0; i < len(entries); i += 2 {
		key, value := entries[i], entries[i+1]
		aliases := make(map[*yaml.Node]bool)
		for value != nil && value.Kind == yaml.AliasNode {
			if aliases[value] {
				return notifyValidation("invalid_headers_file")
			}
			aliases[value] = true
			value = value.Alias
		}
		name := strings.ToLower(key.Value)
		if !headerName.MatchString(key.Value) || seen[name] || value == nil || value.Kind != yaml.ScalarNode ||
			value.ShortTag() != "!!str" || strings.ContainsFunc(value.Value, unicode.IsControl) {
			return notifyValidation("invalid_headers_file")
		}
		switch name {
		case "host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-authenticate",
			"proxy-authorization", "proxy-connection", "te", "trailer", "upgrade":
			return notifyValidation("forbidden_webhook_header")
		}
		seen[name] = true
	}
	return nil
}
