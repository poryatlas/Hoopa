package policy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

type Manager struct {
	Fetcher route.Fetcher
}

func (m Manager) ListRules(list string) ([]Rule, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return nil, err
	}
	rules, err := rulesFor(&routing, list)
	if err != nil {
		return nil, err
	}
	return uniqueRules(*rules), nil
}

func (m Manager) EditRule(list string, rule Rule, add bool) ([]Rule, error) {
	if !rule.normalize() {
		return nil, invalidf("invalid %s rule type or value", list)
	}
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := ensureGlobalConfig(lock); err != nil {
		return nil, err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return nil, err
	}
	rules, err := rulesFor(&routing, list)
	if err != nil {
		return nil, err
	}
	updated := uniqueRules(*rules)
	if add {
		if !containsRuleItem(updated, rule) {
			updated = append(updated, rule)
		}
	} else {
		kept := updated[:0]
		for _, item := range updated {
			if item != rule {
				kept = append(kept, item)
			}
		}
		updated = kept
	}
	if !equalRuleSlice(*rules, updated) {
		*rules = updated
		if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
			return nil, err
		}
	}
	return updated, nil
}

func (m Manager) ListOrderedRules() ([]PolicyRule, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return nil, err
	}
	if routing.Rules == nil {
		return []PolicyRule{}, nil
	}
	return cloneRules(routing.Rules), nil
}

func (m Manager) AddOrderedRule(rule PolicyRule, at int) ([]PolicyRule, error) {
	if err := rule.Normalize(); err != nil {
		return nil, invalidf("invalid policy rule: %v", err)
	}
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := ensureGlobalConfig(lock); err != nil {
		return nil, err
	}
	if err := validateRuleTargetAgainstConfig(lock, rule.Target); err != nil {
		return nil, err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return nil, err
	}
	if rule.Type == "ruleset" {
		if findRuleSetIndex(routing.RuleSets, rule.Value) < 0 {
			return nil, invalidf("routing rule references undeclared ruleset %q", rule.Value)
		}
	}
	if containsRule(routing.Rules, rule) {
		return cloneRules(routing.Rules), nil
	}
	if at <= 0 || at > len(routing.Rules)+1 {
		if at != 0 {
			return nil, invalidf("position %d out of range 1..%d", at, len(routing.Rules)+1)
		}
		routing.Rules = append(routing.Rules, rule)
	} else {
		pos := at - 1
		routing.Rules = append(routing.Rules, PolicyRule{})
		copy(routing.Rules[pos+1:], routing.Rules[pos:])
		routing.Rules[pos] = rule
	}
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		return nil, err
	}
	return cloneRules(routing.Rules), nil
}

func (m Manager) RemoveOrderedRule(index int) (PolicyRule, []PolicyRule, error) {
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return PolicyRule{}, nil, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return PolicyRule{}, nil, err
	}
	if index < 1 || index > len(routing.Rules) {
		return PolicyRule{}, nil, invalidf("rule index %d out of range 1..%d", index, len(routing.Rules))
	}
	removed := routing.Rules[index-1]
	routing.Rules = append(routing.Rules[:index-1], routing.Rules[index:]...)
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		return PolicyRule{}, nil, err
	}
	return removed, cloneRules(routing.Rules), nil
}

func (m Manager) MoveOrderedRule(from, to int) ([]PolicyRule, error) {
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return nil, err
	}
	n := len(routing.Rules)
	if from < 1 || from > n || to < 1 || to > n {
		return nil, invalidf("rule indices (%d -> %d) out of range 1..%d", from, to, n)
	}
	if from == to {
		return cloneRules(routing.Rules), nil
	}
	item := routing.Rules[from-1]
	routing.Rules = append(routing.Rules[:from-1], routing.Rules[from:]...)
	pos := to - 1
	routing.Rules = append(routing.Rules, PolicyRule{})
	copy(routing.Rules[pos+1:], routing.Rules[pos:])
	routing.Rules[pos] = item
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		return nil, err
	}
	return cloneRules(routing.Rules), nil
}

func validateRuleTargetAgainstConfig(lock *store.ConfigLock, target string) error {
	switch target {
	case "DIRECT", "REJECT", "PROXY", store.RingTarget:
		return nil
	}
	pools, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	for _, p := range pools.Pools {
		if p.Name == target {
			return nil
		}
	}
	routes, err := route.LoadRoutes(lock)
	if err != nil {
		return err
	}
	for _, r := range routes.Routes {
		if r.Name == target {
			return invalidf("routing rules cannot target route %q; declare an internal pool instead", target)
		}
	}
	return invalidf("routing rule target %q is not a declared pool", target)
}

func ensureGlobalConfig(lock *store.ConfigLock) error {
	cfg, data, err := lock.LoadConfigBytes("")
	if err != nil {
		return err
	}
	if data == nil {
		return store.WriteConfig(lock.Root(), cfg)
	}
	return nil
}

func rulesFor(policy *RoutingPolicy, list string) (*[]Rule, error) {
	switch list {
	case "whitelist":
		return &policy.Whitelist, nil
	case "blacklist":
		return &policy.Blacklist, nil
	case "reject":
		return &policy.Reject, nil
	default:
		return nil, invalidf("policy list must be whitelist, blacklist, or reject")
	}
}

func uniqueRules(rules []Rule) []Rule {
	seen := make(map[Rule]struct{}, len(rules))
	result := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		if _, exists := seen[rule]; !exists {
			seen[rule] = struct{}{}
			result = append(result, rule)
		}
	}
	return result
}

func saveRoutingPolicy(config *store.Root, policy RoutingPolicy) error {
	data, err := yaml.Marshal(policy)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic("routing.yaml", data, store.PrivateFileMode)
}

const (
	gfwListDir          = "gfwlist"
	gfwListMetaName     = gfwListDir + "/meta.json"
	gfwListURLFileLimit = 16 << 10
)

type gfwListMeta struct {
	SHA256            string     `json:"sha256"`
	FetchedAt         *time.Time `json:"fetched_at,omitempty"`
	SourceURL         string     `json:"source_url,omitempty"`
	SkippedLines      int        `json:"skipped_lines"`
	DirectDomainCount int        `json:"direct_domain_count,omitempty"`
}

type GFWListStatus struct {
	Enabled           bool                           `json:"enabled"`
	HasValidCache     bool                           `json:"has_valid_cache"`
	DomainCount       int                            `json:"domain_count"`
	DirectDomainCount int                            `json:"direct_domain_count,omitempty"`
	SHA256            string                         `json:"sha256,omitempty"`
	FetchedAt         *time.Time                     `json:"fetched_at,omitempty"`
	SkippedLines      int                            `json:"skipped_lines"`
	Refresh           *EffectiveGFWListRefreshConfig `json:"refresh,omitempty"`
}

type GFWListUpdateOptions struct {
	File    string
	URL     string
	URLFile string
	Fetch   store.FetchConfig
}

type GFWListRefreshUpdate struct {
	Enabled     *bool
	IntervalSec *int
	AutoApply   *bool
	SetSource   bool
	SourceFile  string
	SourceURL   string
	URLFile     string
	SetFetch    bool
	Fetch       store.FetchConfig
}

type GFWListRefreshView struct {
	Enabled     bool              `json:"enabled"`
	IntervalSec int               `json:"interval_sec"`
	AutoApply   bool              `json:"auto_apply"`
	SourceType  string            `json:"source_type,omitempty"`
	SourcePath  string            `json:"source_path,omitempty"`
	Fetch       store.FetchConfig `json:"fetch"`
}

func gfwListPayloadName(digest string) string {
	return gfwListDir + "/domains." + digest + ".txt"
}

func (m Manager) SetGFWListEnabled(enabled bool) error {
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := ensureGlobalConfig(lock); err != nil {
		return err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return err
	}
	if routing.GFWList.Enabled == enabled {
		return nil
	}
	routing.GFWList.Enabled = enabled
	return saveRoutingPolicy(lock.Root(), routing)
}

func (m Manager) GFWListStatus() (GFWListStatus, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return GFWListStatus{}, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return GFWListStatus{}, err
	}
	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return gfwStatus(routing.GFWList, gfwListMeta{}, GFWListRules{}), nil
	}
	if err != nil {
		return GFWListStatus{}, err
	}
	defer cache.Close()
	meta, rules, err := readGFWListCache(cache)
	if err != nil {
		return GFWListStatus{}, err
	}
	return gfwStatus(routing.GFWList, meta, rules), nil
}

func (m Manager) GetGFWListRefresh() (GFWListRefreshView, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return GFWListRefreshView{}, err
	}
	defer lock.Close()
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return GFWListRefreshView{}, err
	}
	return gfwRefreshView(routing.GFWList), nil
}

func (m Manager) SetGFWListRefresh(update GFWListRefreshUpdate) (GFWListRefreshView, error) {
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return GFWListRefreshView{}, err
	}
	defer lock.Close()
	if err := ensureGlobalConfig(lock); err != nil {
		return GFWListRefreshView{}, err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return GFWListRefreshView{}, err
	}
	if update.SetSource {
		routing.GFWList.SourceFile = ""
		routing.GFWList.SourceURL = ""
		routing.GFWList.URLFile = ""
		switch {
		case update.SourceFile != "":
			abs, err := resolvePolicyPath(update.SourceFile)
			if err != nil {
				return GFWListRefreshView{}, err
			}
			routing.GFWList.SourceFile = abs
		case update.URLFile != "":
			abs, err := resolvePolicyPath(update.URLFile)
			if err != nil {
				return GFWListRefreshView{}, err
			}
			routing.GFWList.URLFile = abs
		case update.SourceURL != "":
			if err := store.ValidateFetchURL(update.SourceURL); err != nil {
				return GFWListRefreshView{}, invalidf("gfwlist.source_url must be an HTTP or HTTPS URL")
			}
			routing.GFWList.SourceURL = update.SourceURL
		}
	}
	if update.SetFetch {
		if err := update.Fetch.Validate(); err != nil {
			return GFWListRefreshView{}, err
		}
		routing.GFWList.Fetch = update.Fetch
	}
	if update.Enabled != nil || update.IntervalSec != nil || update.AutoApply != nil {
		if routing.GFWList.Refresh == nil {
			routing.GFWList.Refresh = &GFWListRefreshConfig{}
		}
		if update.Enabled != nil {
			v := *update.Enabled
			routing.GFWList.Refresh.Enabled = &v
		}
		if update.IntervalSec != nil {
			v := *update.IntervalSec
			if v < 300 || v > 604800 {
				return GFWListRefreshView{}, invalidf("gfwlist.refresh.interval_sec must be between 300 and 604800")
			}
			routing.GFWList.Refresh.IntervalSec = &v
		}
		if update.AutoApply != nil {
			v := *update.AutoApply
			routing.GFWList.Refresh.AutoApply = &v
		}
	}
	if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
		return GFWListRefreshView{}, err
	}
	return gfwRefreshView(routing.GFWList), nil
}

func gfwRefreshView(cfg GFWListConfig) GFWListRefreshView {
	eff := cfg.EffectiveRefresh()
	view := GFWListRefreshView{
		Enabled:     eff.Enabled,
		IntervalSec: eff.IntervalSec,
		AutoApply:   eff.AutoApply,
		Fetch:       cfg.Fetch,
	}
	switch {
	case cfg.URLFile != "":
		view.SourceType = "url_file"
		view.SourcePath = store.RedactPrivateURLs(cfg.URLFile)
	case cfg.SourceURL != "":
		view.SourceType = "source_url"
		view.SourcePath = store.RedactPrivateURLs(cfg.SourceURL)
	case cfg.SourceFile != "":
		view.SourceType = "source_file"
		view.SourcePath = store.RedactPrivateURLs(cfg.SourceFile)
	}
	return view
}

func resolvePolicyPath(path string) (string, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return "", invalidf("a policy input file path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", invalidf("could not resolve policy input file path")
	}
	return abs, nil
}

func (m Manager) UpdateGFWList(ctx context.Context, file, url string, override store.FetchConfig) (GFWListStatus, error) {
	return m.UpdateGFWListWithOptions(ctx, GFWListUpdateOptions{File: file, URL: url, Fetch: override})
}

func (m Manager) UpdateGFWListWithOptions(ctx context.Context, opts GFWListUpdateOptions) (GFWListStatus, error) {
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return GFWListStatus{}, err
	}
	if _, err := lock.LoadConfig(); err != nil {
		lock.Close()
		return GFWListStatus{}, err
	}
	routing, err := LoadRoutingPolicy(lock.Root())
	lock.Close()
	if err != nil {
		return GFWListStatus{}, err
	}
	file, url, urlFile := opts.File, opts.URL, opts.URLFile
	configured := file == "" && url == "" && urlFile == ""
	if configured {
		file, url, urlFile = routing.GFWList.SourceFile, routing.GFWList.SourceURL, routing.GFWList.URLFile
	}
	sources := 0
	if file != "" {
		sources++
	}
	if url != "" {
		sources++
	}
	if urlFile != "" {
		sources++
	}
	if sources != 1 {
		return GFWListStatus{}, invalidf("GFWList update requires exactly one file, URL, or url_file source")
	}
	mode := routing.GFWList.Fetch
	if opts.Fetch.Mode != "" {
		if err := opts.Fetch.Validate(); err != nil {
			return GFWListStatus{}, err
		}
		mode = opts.Fetch
	}
	var raw []byte
	switch {
	case file != "":
		raw, err = m.readInput(file)
	case urlFile != "":
		var targetURL string
		targetURL, err = m.readURLFile(urlFile)
		if err == nil {
			raw, err = m.Fetcher.Get(ctx, targetURL, mode, route.DefaultFetchLimit)
		}
	default:
		raw, err = m.Fetcher.Get(ctx, url, mode, route.DefaultFetchLimit)
	}
	if err != nil {
		return GFWListStatus{}, err
	}
	rules, skipped, err := parseGFWList(raw)
	if err != nil {
		return GFWListStatus{}, err
	}
	payload := serializeGFWListCache(rules)
	digest := store.SHA256Hex(payload)

	lock, err = m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return GFWListStatus{}, err
	}
	defer lock.Close()
	current, err := LoadRoutingPolicy(lock.Root())
	if err != nil {
		return GFWListStatus{}, err
	}
	settings := current.GFWList
	if (configured && (settings.SourceFile != file || settings.SourceURL != url || settings.URLFile != urlFile)) ||
		(file == "" && opts.Fetch.Mode == "" && settings.Fetch != mode) {
		return GFWListStatus{}, errors.New("GFWList source or fetch path changed during update")
	}
	if err := ensureGlobalConfig(lock); err != nil {
		return GFWListStatus{}, err
	}
	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, true)
	if err != nil {
		return GFWListStatus{}, err
	}
	defer cache.Close()
	dir, err := cache.MkdirAll(gfwListDir)
	if err != nil {
		return GFWListStatus{}, err
	}
	dir.Close()
	if err := cache.WriteFileAtomic(gfwListPayloadName(digest), payload, store.PrivateFileMode); err != nil {
		return GFWListStatus{}, err
	}
	now := time.Now().UTC()
	meta := gfwListMeta{
		SHA256:            digest,
		FetchedAt:         &now,
		SkippedLines:      skipped,
		DirectDomainCount: len(rules.DirectDomains),
	}
	if url != "" {
		meta.SourceURL = store.Redact(url, url)
	}
	if err := cache.WriteJSONAtomic(gfwListMetaName, meta); err != nil {
		return GFWListStatus{}, err
	}
	result := gfwStatus(settings, meta, rules)
	if _, err := cache.PruneDigestFiles(gfwListDir, "domains.", ".txt", digest); err != nil {
		return result, fmt.Errorf("GFWList updated but cache cleanup failed: %w", err)
	}
	return result, nil
}

func gfwStatus(cfg GFWListConfig, meta gfwListMeta, rules GFWListRules) GFWListStatus {
	count := len(rules.ProxyDomains)
	directCount := len(rules.DirectDomains)
	if directCount == 0 && meta.DirectDomainCount > 0 {
		directCount = meta.DirectDomainCount
	}
	status := GFWListStatus{
		Enabled:           cfg.Enabled,
		HasValidCache:     count > 0,
		DomainCount:       count,
		DirectDomainCount: directCount,
		SHA256:            meta.SHA256,
		FetchedAt:         meta.FetchedAt,
		SkippedLines:      meta.SkippedLines,
	}
	if cfg.Refresh != nil {
		eff := cfg.EffectiveRefresh()
		status.Refresh = &eff
	}
	return status
}

func (m Manager) readURLFile(path string) (string, error) {
	abs, err := resolvePolicyPath(path)
	if err != nil {
		return "", err
	}
	file, err := m.Fetcher.Paths.OpenInputFile(abs)
	if err != nil {
		return "", err
	}
	defer file.Close()
	var info unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &info); err != nil {
		return "", invalidf("cannot inspect gfwlist url_file")
	}
	if info.Uid != uint32(os.Geteuid()) || info.Mode != unix.S_IFREG|0o600 {
		return "", invalidf("gfwlist url_file must be owned by the current user with mode 0600")
	}
	data, err := store.ReadBounded(file, gfwListURLFileLimit)
	if errors.Is(err, store.ErrInputTooLarge) {
		return "", invalidf("gfwlist url_file exceeds %d bytes", gfwListURLFileLimit)
	}
	if err != nil {
		return "", err
	}
	target := strings.TrimSpace(string(data))
	if err := store.ValidateFetchURL(target); err != nil {
		return "", err
	}
	return target, nil
}

func (m Manager) Override(path string) (Override, error) {
	if path != "" {
		data, err := m.readInput(path)
		if err != nil {
			return nil, err
		}
		return ParseOverride(data)
	}
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	return LoadOverride(lock.Root())
}

func (m Manager) SetOverride(path string) (Override, error) {
	data, err := m.readInput(path)
	if err != nil {
		return nil, err
	}
	override, err := ParseOverride(data)
	if err != nil {
		return nil, err
	}
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := ensureGlobalConfig(lock); err != nil {
		return nil, err
	}
	return override, lock.Root().WriteFileAtomic("override.yaml", data, store.PrivateFileMode)
}

func (m Manager) ClearOverride() error {
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := ensureGlobalConfig(lock); err != nil {
		return err
	}
	err = lock.Root().RemoveFile("override.yaml")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (m Manager) readInput(path string) ([]byte, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, invalidf("a policy input file path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, invalidf("could not resolve policy input file path")
	}
	file, err := m.Fetcher.Paths.OpenInputFile(abs)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := store.ReadBounded(file, route.DefaultFetchLimit)
	if errors.Is(err, store.ErrInputTooLarge) {
		return nil, invalidf("policy input file exceeds %d bytes", route.DefaultFetchLimit)
	}
	return data, err
}
