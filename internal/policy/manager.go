package policy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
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
		if !slices.Contains(updated, rule) {
			updated = append(updated, rule)
		}
	} else {
		updated = slices.DeleteFunc(updated, func(item Rule) bool { return item == rule })
	}
	if !slices.Equal(*rules, updated) {
		*rules = updated
		if err := saveRoutingPolicy(lock.Root(), routing); err != nil {
			return nil, err
		}
	}
	return updated, nil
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
	default:
		return nil, invalidf("policy list must be whitelist or blacklist")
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
	gfwListDir      = "gfwlist"
	gfwListMetaName = gfwListDir + "/meta.json"
)

type gfwListMeta struct {
	SHA256       string     `json:"sha256"`
	FetchedAt    *time.Time `json:"fetched_at,omitempty"`
	SourceURL    string     `json:"source_url,omitempty"`
	SkippedLines int        `json:"skipped_lines"`
}

type GFWListStatus struct {
	Enabled       bool       `json:"enabled"`
	HasValidCache bool       `json:"has_valid_cache"`
	DomainCount   int        `json:"domain_count"`
	SHA256        string     `json:"sha256,omitempty"`
	FetchedAt     *time.Time `json:"fetched_at,omitempty"`
	SkippedLines  int        `json:"skipped_lines"`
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
		return GFWListStatus{Enabled: routing.GFWList.Enabled}, nil
	}
	if err != nil {
		return GFWListStatus{}, err
	}
	defer cache.Close()
	meta, domains, err := readGFWListCache(cache)
	if err != nil {
		return GFWListStatus{}, err
	}
	return gfwStatus(routing.GFWList.Enabled, meta, len(domains)), nil
}

func (m Manager) UpdateGFWList(ctx context.Context, file, url string, override store.FetchConfig) (GFWListStatus, error) {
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
	configured := file == "" && url == ""
	if configured {
		file, url = routing.GFWList.SourceFile, routing.GFWList.SourceURL
	}
	if (file == "") == (url == "") {
		return GFWListStatus{}, invalidf("GFWList update requires exactly one file or URL source")
	}
	mode := routing.GFWList.Fetch
	if override.Mode != "" {
		if err := override.Validate(); err != nil {
			return GFWListStatus{}, err
		}
		mode = override
	}
	var raw []byte
	if file != "" {
		raw, err = m.readInput(file)
	} else {
		raw, err = m.Fetcher.Get(ctx, url, mode, route.DefaultFetchLimit)
	}
	if err != nil {
		return GFWListStatus{}, err
	}
	domains, skipped, err := parseGFWList(raw)
	if err != nil {
		return GFWListStatus{}, err
	}
	payload := []byte(strings.Join(domains, "\n") + "\n")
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
	if (configured && (settings.SourceFile != file || settings.SourceURL != url)) ||
		(file == "" && override.Mode == "" && settings.Fetch != mode) {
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
	meta := gfwListMeta{SHA256: digest, FetchedAt: &now, SkippedLines: skipped}
	if url != "" {
		meta.SourceURL = store.Redact(url, url)
	}
	if err := cache.WriteJSONAtomic(gfwListMetaName, meta); err != nil {
		return GFWListStatus{}, err
	}
	result := gfwStatus(settings.Enabled, meta, len(domains))
	if _, err := cache.PruneDigestFiles(gfwListDir, "domains.", ".txt", digest); err != nil {
		return result, fmt.Errorf("GFWList updated but cache cleanup failed: %w", err)
	}
	return result, nil
}

func gfwStatus(enabled bool, meta gfwListMeta, count int) GFWListStatus {
	return GFWListStatus{
		Enabled: enabled, HasValidCache: count > 0, DomainCount: count,
		SHA256: meta.SHA256, FetchedAt: meta.FetchedAt, SkippedLines: meta.SkippedLines,
	}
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
