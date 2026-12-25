package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	ruleSetsDir     = "rulesets"
	maxRuleSetBytes = 32 << 20
	maxRuleSetRules = 100000
	minMRSBytes     = 8
)

var zstdFrameMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

type RuleSetCacheMeta struct {
	Name            string     `json:"name"`
	Behavior        string     `json:"behavior"`
	Format          string     `json:"format"`
	HasValidCache   bool       `json:"has_valid_cache"`
	RuleCount       int        `json:"rule_count,omitempty"`
	SkippedRules    int        `json:"skipped_rules,omitempty"`
	ByteSize        int        `json:"byte_size,omitempty"`
	LastValidSHA256 string     `json:"last_valid_sha256,omitempty"`
	LastValidAt     *time.Time `json:"last_valid_at,omitempty"`
	LastAttemptAt   *time.Time `json:"last_attempt_at,omitempty"`
	LastStatus      string     `json:"last_status"`
	LastError       string     `json:"last_error,omitempty"`
}

type RuleSetView struct {
	Config  RuleSetConfig                 `json:"config"`
	Cache   RuleSetCacheMeta              `json:"cache"`
	Refresh EffectiveGFWListRefreshConfig `json:"refresh"`
}

type RuleSetUpdateOptions struct {
	Behavior    string
	Format      string
	SetSource   bool
	SourceURL   string
	SourceFile  string
	URLFile     string
	SetFetch    bool
	Fetch       store.FetchConfig
	Enabled     *bool
	IntervalSec *int
	AutoApply   *bool
}

type RuleSetRefreshResult struct {
	Name    string           `json:"name"`
	Changed bool             `json:"changed"`
	Status  string           `json:"status"`
	Cache   RuleSetCacheMeta `json:"cache"`
	Error   string           `json:"error,omitempty"`
}

func ruleSetMetaPath(name string) string {
	return ruleSetsDir + "/" + name + ".meta.json"
}

func ruleSetRulesPath(name, digest string) string {
	return ruleSetsDir + "/" + name + "." + digest + ".rules.json"
}

func ruleSetMRSPath(name, digest string) string {
	return ruleSetsDir + "/" + name + "." + digest + ".mrs"
}

// ParseRuleSetTextOrYAML validates and sanitizes a Phase A text or YAML
// rule-set into normalized Hoopa policy rules. Third-party targets in
// classical rule-sets are always stripped so upstream lists cannot override
// Hoopa targets. Unsupported entries increment skipped; 0 valid rules fail closed.
func ParseRuleSetTextOrYAML(behavior, format string, data []byte) ([]Rule, int, error) {
	if len(data) == 0 {
		return nil, 0, invalidf("ruleset payload is empty")
	}
	if len(data) > maxRuleSetBytes {
		return nil, 0, invalidf("ruleset payload exceeds %d bytes", maxRuleSetBytes)
	}
	if !utf8.Valid(data) {
		return nil, 0, invalidf("ruleset %s input must be valid UTF-8", format)
	}

	var entries []string
	switch format {
	case "text":
		for line := range strings.Lines(strings.TrimPrefix(string(data), "\ufeff")) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			// Strip trailing inline comments (preceded by whitespace) in text lists.
			if idx := strings.Index(trimmed, " #"); idx > 0 {
				trimmed = strings.TrimSpace(trimmed[:idx])
			}
			if trimmed != "" {
				entries = append(entries, trimmed)
			}
		}
	case "yaml":
		var doc struct {
			Payload []string `yaml:"payload"`
		}
		if err := store.DecodeYAML(data, &doc); err != nil {
			return nil, 0, invalidf("invalid YAML ruleset: %v", err)
		}
		if doc.Payload == nil {
			return nil, 0, invalidf("YAML ruleset must contain a top-level payload list")
		}
		for _, item := range doc.Payload {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			entries = append(entries, trimmed)
		}
	default:
		return nil, 0, invalidf("unsupported text/yaml ruleset format %q", format)
	}

	rules := make([]Rule, 0, min(len(entries), 1024))
	seen := make(map[Rule]struct{}, min(len(entries), 1024))
	skipped := 0
	for _, entry := range entries {
		rule, ok := sanitizeRuleSetEntry(behavior, entry)
		if !ok {
			skipped++
			continue
		}
		if _, dup := seen[rule]; dup {
			continue
		}
		seen[rule] = struct{}{}
		rules = append(rules, rule)
		if len(rules) > maxRuleSetRules {
			return nil, skipped, invalidf("ruleset exceeds %d supported rules; consider .mrs format", maxRuleSetRules)
		}
	}
	if len(rules) == 0 {
		return nil, skipped, invalidf("ruleset contains no valid supported %s rules (skipped %d)", behavior, skipped)
	}
	slices.SortFunc(rules, func(a, b Rule) int {
		if c := strings.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	})
	return rules, skipped, nil
}

func sanitizeRuleSetEntry(behavior, raw string) (Rule, bool) {
	entry := strings.TrimSpace(strings.Trim(raw, `"'`))
	if entry == "" {
		return Rule{}, false
	}
	switch behavior {
	case "domain":
		if strings.ContainsAny(entry, ",*?/ \t") {
			return Rule{}, false
		}
		ruleType := "domain"
		domain := entry
		switch {
		case strings.HasPrefix(entry, "+."):
			ruleType = "domain_suffix"
			domain = strings.TrimPrefix(entry, "+.")
		case strings.HasPrefix(entry, "."):
			ruleType = "domain_suffix"
			domain = strings.TrimPrefix(entry, ".")
		}
		r := Rule{Type: ruleType, Value: domain}
		if !r.normalize() {
			return Rule{}, false
		}
		return r, true
	case "ipcidr":
		if strings.Contains(entry, ",") {
			return Rule{}, false
		}
		p, err := netip.ParsePrefix(entry)
		if err != nil || p.Addr().Is4In6() {
			return Rule{}, false
		}
		ruleType := "ip_cidr6"
		if p.Addr().Is4() {
			ruleType = "ip_cidr"
		}
		return Rule{Type: ruleType, Value: p.Masked().String()}, true
	case "classical":
		fields := strings.Split(entry, ",")
		if len(fields) < 2 {
			return Rule{}, false
		}
		rawType := strings.ToUpper(strings.TrimSpace(fields[0]))
		rawVal := strings.TrimSpace(fields[1])
		// Strictly whitelist supported rule types and drop all third-party targets (fields[2:]).
		var ruleType string
		switch rawType {
		case "DOMAIN":
			ruleType = "domain"
		case "DOMAIN-SUFFIX":
			ruleType = "domain_suffix"
		case "DOMAIN-KEYWORD":
			ruleType = "domain_keyword"
		case "IP-CIDR":
			ruleType = "ip_cidr"
		case "IP-CIDR6":
			ruleType = "ip_cidr6"
		case "GEOSITE":
			ruleType = "geosite"
		case "GEOIP":
			ruleType = "geoip"
		default:
			return Rule{}, false
		}
		r := Rule{Type: ruleType, Value: rawVal}
		if !r.normalize() {
			return Rule{}, false
		}
		return r, true
	default:
		return Rule{}, false
	}
}

// ValidateMRSBlob performs control-plane pre-checks on binary .mrs payloads:
// bounded size and Zstandard frame magic (full decoding is verified by mihomo -t).
func ValidateMRSBlob(data []byte) error {
	if len(data) < minMRSBytes {
		return invalidf("binary .mrs ruleset is too small or empty")
	}
	if len(data) > maxRuleSetBytes {
		return invalidf("binary .mrs ruleset exceeds %d bytes", maxRuleSetBytes)
	}
	if !bytes.HasPrefix(data, zstdFrameMagic) {
		return invalidf("binary .mrs ruleset is missing Zstandard frame header")
	}
	return nil
}

// LoadCachedRuleSet loads a verified Phase A text/yaml ruleset from cache.
func LoadCachedRuleSet(cache *store.Root, name string) (RuleSetCacheMeta, []Rule, error) {
	if err := store.ValidateRouteName(name); err != nil {
		return RuleSetCacheMeta{}, nil, invalidf("invalid ruleset name %q", name)
	}
	if cache == nil {
		return RuleSetCacheMeta{}, nil, invalidf("ruleset %q has no valid cached rules", name)
	}
	var meta RuleSetCacheMeta
	if err := cache.ReadJSON(ruleSetMetaPath(name), &meta); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return RuleSetCacheMeta{}, nil, invalidf("ruleset %q has no valid cached rules; run hoopa policy ruleset refresh %s", name, name)
		}
		return RuleSetCacheMeta{}, nil, err
	}
	if !meta.HasValidCache || !store.IsSHA256(meta.LastValidSHA256) {
		return meta, nil, invalidf("ruleset %q has no valid cached rules; run hoopa policy ruleset refresh %s", name, name)
	}
	if meta.Format == "mrs" {
		return meta, nil, invalidf("ruleset %q is binary .mrs format, not inlined text/yaml", name)
	}
	data, err := cache.ReadFile(ruleSetRulesPath(name, meta.LastValidSHA256))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return meta, nil, invalidf("cached payload for ruleset %q is missing", name)
		}
		return meta, nil, err
	}
	if store.SHA256Hex(data) != meta.LastValidSHA256 {
		return meta, nil, invalidf("cached payload digest mismatch for ruleset %q", name)
	}
	var rules []Rule
	if err := json.Unmarshal(data, &rules); err != nil {
		return meta, nil, invalidf("cached payload for ruleset %q is corrupt", name)
	}
	if len(rules) == 0 {
		return meta, nil, invalidf("cached ruleset %q has no rules", name)
	}
	for i := range rules {
		if !rules[i].normalize() {
			return meta, nil, invalidf("cached ruleset %q contains an invalid rule", name)
		}
	}
	return meta, rules, nil
}

// LoadCachedRuleSetBlob loads a verified Phase B .mrs binary blob from cache.
func LoadCachedRuleSetBlob(cache *store.Root, name string) (RuleSetCacheMeta, []byte, error) {
	if err := store.ValidateRouteName(name); err != nil {
		return RuleSetCacheMeta{}, nil, invalidf("invalid ruleset name %q", name)
	}
	if cache == nil {
		return RuleSetCacheMeta{}, nil, invalidf("ruleset %q has no valid cached .mrs blob", name)
	}
	var meta RuleSetCacheMeta
	if err := cache.ReadJSON(ruleSetMetaPath(name), &meta); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return RuleSetCacheMeta{}, nil, invalidf("ruleset %q has no valid cached .mrs blob; run hoopa policy ruleset refresh %s", name, name)
		}
		return RuleSetCacheMeta{}, nil, err
	}
	if !meta.HasValidCache || !store.IsSHA256(meta.LastValidSHA256) {
		return meta, nil, invalidf("ruleset %q has no valid cached .mrs blob; run hoopa policy ruleset refresh %s", name, name)
	}
	if meta.Format != "mrs" {
		return meta, nil, invalidf("ruleset %q is %s format, not binary .mrs", name, meta.Format)
	}
	data, err := cache.ReadFile(ruleSetMRSPath(name, meta.LastValidSHA256))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return meta, nil, invalidf("cached .mrs blob for ruleset %q is missing", name)
		}
		return meta, nil, err
	}
	if store.SHA256Hex(data) != meta.LastValidSHA256 {
		return meta, nil, invalidf("cached .mrs blob digest mismatch for ruleset %q", name)
	}
	if err := ValidateMRSBlob(data); err != nil {
		return meta, nil, err
	}
	return meta, data, nil
}

func readRuleSetMeta(cache *store.Root, cfg RuleSetConfig) RuleSetCacheMeta {
	def := RuleSetCacheMeta{
		Name:       cfg.Name,
		Behavior:   cfg.Behavior,
		Format:     cfg.Format,
		LastStatus: "never_fetched",
	}
	if cache == nil {
		return def
	}
	var meta RuleSetCacheMeta
	if err := cache.ReadJSON(ruleSetMetaPath(cfg.Name), &meta); err != nil {
		return def
	}
	if meta.Name == "" {
		meta.Name = cfg.Name
	}
	if meta.Behavior == "" {
		meta.Behavior = cfg.Behavior
	}
	if meta.Format == "" {
		meta.Format = cfg.Format
	}
	if meta.LastStatus == "" {
		meta.LastStatus = "never_fetched"
	}
	return meta
}

func (m Manager) ListRuleSets() ([]RuleSetView, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return nil, err
	}
	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if cache != nil {
		defer cache.Close()
	}
	views := make([]RuleSetView, 0, len(routing.RuleSets))
	for _, cfg := range routing.RuleSets {
		views = append(views, ruleSetView(cfg, readRuleSetMeta(cache, cfg)))
	}
	slices.SortFunc(views, func(a, b RuleSetView) int { return strings.Compare(a.Config.Name, b.Config.Name) })
	return views, nil
}

func (m Manager) GetRuleSet(name string) (RuleSetView, error) {
	if err := store.ValidateRouteName(name); err != nil {
		return RuleSetView{}, err
	}
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return RuleSetView{}, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return RuleSetView{}, err
	}
	idx := slices.IndexFunc(routing.RuleSets, func(rs RuleSetConfig) bool { return rs.Name == name })
	if idx < 0 {
		return RuleSetView{}, invalidf("ruleset %q does not exist", name)
	}
	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return RuleSetView{}, err
	}
	if cache != nil {
		defer cache.Close()
	}
	cfg := routing.RuleSets[idx]
	return ruleSetView(cfg, readRuleSetMeta(cache, cfg)), nil
}

func (m Manager) AddRuleSet(ctx context.Context, cfg RuleSetConfig, fetchNow bool) (RuleSetView, error) {
	if cfg.SourceFile != "" {
		abs, err := resolvePolicyPath(cfg.SourceFile)
		if err != nil {
			return RuleSetView{}, err
		}
		cfg.SourceFile = abs
	}
	if cfg.URLFile != "" {
		abs, err := resolvePolicyPath(cfg.URLFile)
		if err != nil {
			return RuleSetView{}, err
		}
		cfg.URLFile = abs
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return RuleSetView{}, err
	}
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return RuleSetView{}, err
	}
	if err := ensureGlobalConfig(lock); err != nil {
		lock.Close()
		return RuleSetView{}, err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		lock.Close()
		return RuleSetView{}, err
	}
	if slices.ContainsFunc(routing.RuleSets, func(rs RuleSetConfig) bool { return rs.Name == cfg.Name }) {
		lock.Close()
		return RuleSetView{}, invalidf("ruleset %q already exists", cfg.Name)
	}
	routing.RuleSets = append(routing.RuleSets, cfg)
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		lock.Close()
		return RuleSetView{}, err
	}
	lock.Close()
	if fetchNow {
		res, err := m.RefreshRuleSet(ctx, cfg.Name, store.FetchConfig{})
		if err != nil {
			return RuleSetView{}, err
		}
		return ruleSetView(cfg, res.Cache), nil
	}
	return m.GetRuleSet(cfg.Name)
}

func (m Manager) UpdateRuleSet(ctx context.Context, name string, update RuleSetUpdateOptions, fetchNow bool) (RuleSetView, error) {
	if err := store.ValidateRouteName(name); err != nil {
		return RuleSetView{}, err
	}
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return RuleSetView{}, err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		lock.Close()
		return RuleSetView{}, err
	}
	idx := slices.IndexFunc(routing.RuleSets, func(rs RuleSetConfig) bool { return rs.Name == name })
	if idx < 0 {
		lock.Close()
		return RuleSetView{}, invalidf("ruleset %q does not exist", name)
	}
	cfg := routing.RuleSets[idx]
	if update.Behavior != "" {
		cfg.Behavior = update.Behavior
	}
	if update.Format != "" {
		cfg.Format = update.Format
	}
	if update.SetSource {
		cfg.SourceURL, cfg.SourceFile, cfg.URLFile = "", "", ""
		switch {
		case update.SourceFile != "":
			abs, err := resolvePolicyPath(update.SourceFile)
			if err != nil {
				lock.Close()
				return RuleSetView{}, err
			}
			cfg.SourceFile = abs
		case update.URLFile != "":
			abs, err := resolvePolicyPath(update.URLFile)
			if err != nil {
				lock.Close()
				return RuleSetView{}, err
			}
			cfg.URLFile = abs
		case update.SourceURL != "":
			cfg.SourceURL = update.SourceURL
		}
	}
	if update.SetFetch {
		cfg.Fetch = update.Fetch
	}
	if update.Enabled != nil || update.IntervalSec != nil || update.AutoApply != nil {
		if cfg.Refresh == nil {
			cfg.Refresh = &GFWListRefreshConfig{}
		}
		if update.Enabled != nil {
			v := *update.Enabled
			cfg.Refresh.Enabled = &v
		}
		if update.IntervalSec != nil {
			v := *update.IntervalSec
			cfg.Refresh.IntervalSec = &v
		}
		if update.AutoApply != nil {
			v := *update.AutoApply
			cfg.Refresh.AutoApply = &v
		}
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		lock.Close()
		return RuleSetView{}, err
	}
	routing.RuleSets[idx] = cfg
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		lock.Close()
		return RuleSetView{}, err
	}
	lock.Close()
	if fetchNow {
		res, err := m.RefreshRuleSet(ctx, name, store.FetchConfig{})
		if err != nil {
			return RuleSetView{}, err
		}
		return ruleSetView(cfg, res.Cache), nil
	}
	return m.GetRuleSet(name)
}

func (m Manager) RemoveRuleSet(name string) error {
	if err := store.ValidateRouteName(name); err != nil {
		return err
	}
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(routing.RuleSets, func(rs RuleSetConfig) bool { return rs.Name == name })
	if idx < 0 {
		return invalidf("ruleset %q does not exist", name)
	}
	for i, rule := range routing.Rules {
		if rule.Type == "ruleset" && rule.Value == name {
			return invalidf("cannot remove ruleset %q: referenced by routing.yaml rules[%d]", name, i+1)
		}
	}
	routing.RuleSets = slices.Delete(routing.RuleSets, idx, idx+1)
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		return err
	}
	if cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, false); err == nil {
		defer cache.Close()
		_ = cache.RemoveFile(ruleSetMetaPath(name))
		_, _ = cache.PruneDigestFiles(ruleSetsDir, name+".", ".rules.json", "")
		_, _ = cache.PruneDigestFiles(ruleSetsDir, name+".", ".mrs", "")
	}
	return nil
}

// RefreshRuleSet fetches, validates, and atomically updates the ruleset cache.
// On fetch or validation failure, the previous valid cache is preserved intact
// and last_status/last_error are recorded in meta.json.
func (m Manager) RefreshRuleSet(ctx context.Context, name string, fetchOverride store.FetchConfig) (RuleSetRefreshResult, error) {
	if err := store.ValidateRouteName(name); err != nil {
		return RuleSetRefreshResult{}, err
	}
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return RuleSetRefreshResult{}, err
	}
	routing, readErr := LoadRoutingPolicy(lock.Root())
	lock.Close()
	if readErr != nil {
		return RuleSetRefreshResult{}, readErr
	}
	idx := slices.IndexFunc(routing.RuleSets, func(rs RuleSetConfig) bool { return rs.Name == name })
	if idx < 0 {
		return RuleSetRefreshResult{}, invalidf("ruleset %q does not exist", name)
	}
	cfg := routing.RuleSets[idx]
	mode := cfg.Fetch
	if fetchOverride.Mode != "" {
		if err := fetchOverride.Validate(); err != nil {
			return RuleSetRefreshResult{}, err
		}
		mode = fetchOverride
	}

	raw, resolvedURL, fetchErr := m.fetchRuleSetBytes(ctx, cfg, mode)
	var payload []byte
	var ruleCount, skipped int
	if fetchErr == nil {
		if cfg.Format == "mrs" {
			if err := ValidateMRSBlob(raw); err != nil {
				fetchErr = err
			} else {
				payload = raw
			}
		} else {
			rules, skipCount, err := ParseRuleSetTextOrYAML(cfg.Behavior, cfg.Format, raw)
			if err != nil {
				fetchErr = err
			} else {
				encoded, encErr := store.CanonicalJSON(rules)
				if encErr != nil {
					fetchErr = encErr
				} else {
					payload = encoded
					ruleCount = len(rules)
					skipped = skipCount
				}
			}
		}
	}

	// Acquire config lock to commit cache metadata cleanly and verify declaration didn't change.
	lock, err = m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return RuleSetRefreshResult{}, err
	}
	defer lock.Close()
	currentRouting, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return RuleSetRefreshResult{}, err
	}
	curIdx := slices.IndexFunc(currentRouting.RuleSets, func(rs RuleSetConfig) bool { return rs.Name == name })
	if curIdx < 0 {
		return RuleSetRefreshResult{}, invalidf("ruleset %q was removed during refresh", name)
	}
	curCfg := currentRouting.RuleSets[curIdx]
	if curCfg.Behavior != cfg.Behavior || curCfg.Format != cfg.Format ||
		curCfg.SourceURL != cfg.SourceURL || curCfg.SourceFile != cfg.SourceFile || curCfg.URLFile != cfg.URLFile {
		return RuleSetRefreshResult{}, errors.New("ruleset declaration changed during refresh")
	}

	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, true)
	if err != nil {
		return RuleSetRefreshResult{}, err
	}
	defer cache.Close()
	if dir, err := cache.MkdirAll(ruleSetsDir); err != nil {
		return RuleSetRefreshResult{}, err
	} else {
		dir.Close()
	}

	prevMeta := readRuleSetMeta(cache, curCfg)
	now := time.Now().UTC()
	if fetchErr != nil {
		prevMeta.Name = curCfg.Name
		if !prevMeta.HasValidCache {
			prevMeta.Behavior = curCfg.Behavior
			prevMeta.Format = curCfg.Format
		}
		prevMeta.LastAttemptAt = &now
		prevMeta.LastStatus = "refresh_failed"
		prevMeta.LastError = store.RedactPrivateURLs(store.Redact(fetchErr.Error(), curCfg.SourceURL, resolvedURL))
		_ = cache.WriteJSONAtomic(ruleSetMetaPath(name), prevMeta)
		return RuleSetRefreshResult{
			Name: name, Changed: false, Status: "refresh_failed", Cache: prevMeta, Error: prevMeta.LastError,
		}, fetchErr
	}

	digest := store.SHA256Hex(payload)
	changed := !prevMeta.HasValidCache || prevMeta.LastValidSHA256 != digest || prevMeta.Format != curCfg.Format || prevMeta.Behavior != curCfg.Behavior
	var payloadPath, suffix string
	if curCfg.Format == "mrs" {
		payloadPath = ruleSetMRSPath(name, digest)
		suffix = ".mrs"
	} else {
		payloadPath = ruleSetRulesPath(name, digest)
		suffix = ".rules.json"
	}
	if err := cache.WriteFileAtomic(payloadPath, payload, store.PrivateFileMode); err != nil {
		return RuleSetRefreshResult{}, err
	}
	meta := RuleSetCacheMeta{
		Name:            curCfg.Name,
		Behavior:        curCfg.Behavior,
		Format:          curCfg.Format,
		HasValidCache:   true,
		RuleCount:       ruleCount,
		SkippedRules:    skipped,
		ByteSize:        len(payload),
		LastValidSHA256: digest,
		LastValidAt:     &now,
		LastAttemptAt:   &now,
		LastStatus:      "ok",
	}
	if err := cache.WriteJSONAtomic(ruleSetMetaPath(name), meta); err != nil {
		return RuleSetRefreshResult{}, err
	}
	_, _ = cache.PruneDigestFiles(ruleSetsDir, name+".", suffix, digest)
	if curCfg.Format == "mrs" {
		_, _ = cache.PruneDigestFiles(ruleSetsDir, name+".", ".rules.json", "")
	} else {
		_, _ = cache.PruneDigestFiles(ruleSetsDir, name+".", ".mrs", "")
	}
	return RuleSetRefreshResult{Name: name, Changed: changed, Status: "ok", Cache: meta}, nil
}

func (m Manager) fetchRuleSetBytes(ctx context.Context, cfg RuleSetConfig, mode store.FetchConfig) ([]byte, string, error) {
	switch {
	case cfg.SourceFile != "":
		abs, err := resolvePolicyPath(cfg.SourceFile)
		if err != nil {
			return nil, "", err
		}
		f, err := m.Fetcher.Paths.OpenInputFile(abs)
		if err != nil {
			return nil, "", err
		}
		defer f.Close()
		data, err := store.ReadBounded(f, maxRuleSetBytes)
		if errors.Is(err, store.ErrInputTooLarge) {
			return nil, "", invalidf("ruleset %q source_file exceeds %d bytes", cfg.Name, maxRuleSetBytes)
		}
		return data, "", err
	case cfg.URLFile != "":
		targetURL, err := m.readURLFile(cfg.URLFile)
		if err != nil {
			return nil, "", err
		}
		data, err := m.Fetcher.Get(ctx, targetURL, mode, maxRuleSetBytes)
		return data, targetURL, err
	default:
		data, err := m.Fetcher.Get(ctx, cfg.SourceURL, mode, maxRuleSetBytes)
		return data, cfg.SourceURL, err
	}
}

func ruleSetView(cfg RuleSetConfig, meta RuleSetCacheMeta) RuleSetView {
	redacted := cfg
	if redacted.SourceURL != "" {
		redacted.SourceURL = store.RedactPrivateURLs(redacted.SourceURL)
	}
	return RuleSetView{
		Config:  redacted,
		Cache:   meta,
		Refresh: cfg.EffectiveRefresh(),
	}
}
