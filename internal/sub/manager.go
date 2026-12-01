package sub

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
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

type Summary struct {
	SubscriptionCacheMeta
	SourceType      string `json:"source_type"`
	CacheAgeSeconds *int64 `json:"cache_age_seconds"`
}

type Details struct {
	Summary
	SourcePath string            `json:"source_path"`
	Fetch      store.FetchConfig `json:"fetch"`
	Nodes      []string          `json:"nodes"`
}

type RefreshResult struct {
	Summary
	Err error `json:"-"`
}

const subscriptionDir = "subscriptions"

func sourceName(name string) string { return subscriptionDir + "/" + name + ".yaml" }
func metaName(name string) string   { return subscriptionDir + "/" + name + ".meta.json" }
func payloadName(name, digest string) string {
	return subscriptionDir + "/" + name + "." + digest + ".raw.yaml"
}

func summary(sourceType string, meta SubscriptionCacheMeta) Summary {
	meta.LastError = store.RedactPrivateURLs(meta.LastError)
	s := Summary{SubscriptionCacheMeta: meta, SourceType: sourceType}
	if meta.LastValidAt != nil {
		age := max(0, int64(time.Since(*meta.LastValidAt)/time.Second))
		s.CacheAgeSeconds = &age
	}
	return s
}

// LoadCacheSummary checks the payload referenced by the metadata. The caller
// holds the config lock so the pointer and blob come from the same refresh.
func LoadCacheSummary(cache *store.Root, name string) (Summary, error) {
	if err := ValidateName(name); err != nil {
		return Summary{}, err
	}
	meta, err := loadCacheMeta(cache, name)
	if err != nil {
		return Summary{}, err
	}
	return verifiedSummary(cache, "", meta), nil
}

func verifiedSummary(cache *store.Root, sourceType string, meta SubscriptionCacheMeta) Summary {
	if meta.HasValidCache {
		if _, err := loadPayload(cache, meta); err != nil {
			meta.HasValidCache = false
			meta.LastValidAt, meta.LastValidSHA256, meta.NodeCount = nil, "", 0
			if meta.LastError != "" {
				meta.LastError += ". "
			}
			meta.LastError += err.Error()
		}
	}
	return summary(sourceType, meta)
}

func (m Manager) Add(ctx context.Context, name, sourceType, path string, mode store.FetchConfig) (Summary, error) {
	if err := ValidateName(name); err != nil {
		return Summary{}, err
	}
	abs, err := ResolveSourcePath(path)
	if err != nil {
		return Summary{}, err
	}
	if mode.Mode == "" {
		mode.Mode = "direct"
	}
	source := SubscriptionSource{
		SchemaVersion: store.SchemaVersion, Name: name, SourceType: sourceType, SourcePath: abs, Fetch: mode,
	}
	if err := source.validate(); err != nil {
		return Summary{}, err
	}
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return Summary{}, err
	}
	err = requireUndeclared(lock.Root(), name)
	lock.Close()
	if err != nil {
		return Summary{}, err
	}

	attempt := time.Now().UTC()
	raw, parsed, fetchErr := m.importSubscription(ctx, source, mode)
	meta := refreshMeta(SubscriptionCacheMeta{Name: name}, attempt, parsed, fetchErr)
	result := summary(source.SourceType, meta)
	if fetchErr != nil && !retryableInitialImport(fetchErr) {
		return result, fetchErr
	}

	lock, err = m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return Summary{}, err
	}
	defer lock.Close()
	if err := requireUndeclared(lock.Root(), name); err != nil {
		return Summary{}, err
	}
	cfg, configBytes, err := lock.LoadConfigBytes("")
	if err != nil {
		return Summary{}, err
	}
	if err := ensureSubscriptionDir(lock.Root()); err != nil {
		return Summary{}, err
	}
	cache, err := m.openCache(true)
	if err != nil {
		return Summary{}, err
	}
	defer cache.Close()
	if err := ensureSubscriptionDir(cache); err != nil {
		return Summary{}, err
	}
	if configBytes == nil {
		if err := store.WriteConfig(lock.Root(), cfg); err != nil {
			return Summary{}, err
		}
	}
	declaration, err := yaml.Marshal(source)
	if err != nil {
		return Summary{}, err
	}
	if err := writeRefresh(cache, raw, meta); err != nil {
		return Summary{}, err
	}
	if err := lock.Root().WriteFileAtomic(sourceName(name), declaration, store.PrivateFileMode); err != nil {
		var unconfirmed *store.ErrDirSyncUnconfirmed
		if !errors.As(err, &unconfirmed) {
			// The declaration is absent. Remove the staging pointer so a
			// later add cannot inherit metadata from this attempt.
			_, cleanupErr := removeCache(cache, name)
			err = errors.Join(err, cleanupErr)
		}
		return Summary{}, err
	}
	if _, err := prunePayloads(cache, name, meta.LastValidSHA256); err != nil {
		return result, fmt.Errorf("subscription registered but cache cleanup failed: %w", err)
	}
	return result, fetchErr
}

func retryableInitialImport(err error) bool {
	var remote remoteFetchError
	var unavailable *route.UnavailableError
	return errors.As(err, &remote) && !errors.Is(err, store.ErrValidation) &&
		!errors.Is(err, context.Canceled) && !errors.As(err, &unavailable)
}

func requireUndeclared(config *store.Root, name string) error {
	file, err := config.OpenFile(sourceName(name), os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	file.Close()
	return invalidf("subscription %q already exists", name)
}

func (m Manager) List() ([]Summary, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	names, err := sourceNames(lock.Root())
	if err != nil {
		return nil, err
	}
	cache, err := m.openCache(false)
	if err != nil {
		return nil, err
	}
	if cache != nil {
		defer cache.Close()
	}
	result := make([]Summary, 0, len(names))
	for _, name := range names {
		source, err := LoadSource(lock.Root(), name)
		if err != nil {
			return nil, err
		}
		entry, err := LoadCacheSummary(cache, name)
		if err != nil {
			return nil, err
		}
		entry.SourceType = source.SourceType
		result = append(result, entry)
	}
	return result, nil
}

func sourceNames(config *store.Root) ([]string, error) {
	files, err := config.ReadDirNames(subscriptionDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	names := make([]string, 0, len(files))
	for _, file := range files {
		if name, ok := strings.CutSuffix(file, ".yaml"); ok && ValidateName(name) == nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

func (m Manager) Show(name string) (Details, error) {
	lock, err := m.Fetcher.Paths.LockConfig(false)
	if err != nil {
		return Details{}, err
	}
	defer lock.Close()
	source, err := LoadSource(lock.Root(), name)
	if err != nil {
		return Details{}, declaredSourceError(name, err)
	}
	cache, err := m.openCache(false)
	if err != nil {
		return Details{}, err
	}
	if cache != nil {
		defer cache.Close()
	}
	meta, err := loadCacheMeta(cache, name)
	if err != nil {
		return Details{}, err
	}
	parsed, err := loadPayload(cache, meta)
	if err != nil {
		return Details{}, err
	}
	details := Details{
		Summary: summary(source.SourceType, meta), SourcePath: store.RedactPrivateURLs(source.SourcePath),
		Fetch: source.Fetch, Nodes: make([]string, 0, len(parsed.Nodes)),
	}
	for _, node := range parsed.Nodes {
		details.Nodes = append(details.Nodes, node.Name)
	}
	return details, nil
}

func (m Manager) Validate(name string) (Summary, error) {
	view, err := m.Show(name)
	if err != nil {
		return Summary{}, err
	}
	if !view.HasValidCache {
		return view.Summary, invalidf("no cached subscription is available for %q", name)
	}
	return view.Summary, nil
}

func (m Manager) Update(ctx context.Context, name string, override store.FetchConfig) (Summary, error) {
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return Summary{}, err
	}
	source, declaration, err := openSource(lock.Root(), name)
	lock.Close()
	if err != nil {
		return Summary{}, declaredSourceError(name, err)
	}
	defer declaration.Close()
	mode := source.Fetch
	if override.Mode != "" {
		if err := override.Validate(); err != nil {
			return Summary{}, err
		}
		mode = override
	}
	attempt := time.Now().UTC()
	raw, parsed, fetchErr := m.importSubscription(ctx, source, mode)

	lock, err = m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return Summary{}, err
	}
	defer lock.Close()
	if err := checkDeclaration(lock.Root(), source, declaration); err != nil {
		return Summary{}, err
	}
	cache, err := m.openCache(true)
	if err != nil {
		return Summary{}, err
	}
	defer cache.Close()
	previous, err := loadCacheMeta(cache, name)
	if err != nil {
		return Summary{}, err
	}
	if previous.LastAttemptAt != nil && previous.LastAttemptAt.After(attempt) {
		return verifiedSummary(cache, source.SourceType, previous), fmt.Errorf("subscription %q has a newer refresh attempt", name)
	}
	if err := ensureSubscriptionDir(cache); err != nil {
		return verifiedSummary(cache, source.SourceType, previous), err
	}
	meta := refreshMeta(previous, attempt, parsed, fetchErr)
	if err := writeRefresh(cache, raw, meta); err != nil {
		return verifiedSummary(cache, source.SourceType, previous), err
	}
	if fetchErr != nil {
		return verifiedSummary(cache, source.SourceType, meta), fetchErr
	}
	result := summary(source.SourceType, meta)
	if _, err := prunePayloads(cache, name, meta.LastValidSHA256); err != nil {
		return result, fmt.Errorf("subscription updated but cache cleanup failed: %w", err)
	}
	return result, nil
}

func checkDeclaration(config *store.Root, source SubscriptionSource, original *os.File) error {
	current, file, err := openSource(config, source.Name)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && source != current) {
		if file != nil {
			file.Close()
		}
		return fmt.Errorf("subscription %q changed during refresh", source.Name)
	}
	if err != nil {
		return err
	}
	defer file.Close()
	before, err := original.Stat()
	if err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil {
		return err
	}
	// Keeping the original descriptor live also prevents inode reuse if
	// another command removes and re-adds an identical declaration.
	if !os.SameFile(before, after) {
		return fmt.Errorf("subscription %q changed during refresh", source.Name)
	}
	return nil
}

func (m Manager) UpdateAll(ctx context.Context, override store.FetchConfig) ([]RefreshResult, error) {
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return nil, err
	}
	names, err := sourceNames(lock.Root())
	lock.Close()
	if err != nil {
		return nil, err
	}
	results := make([]RefreshResult, 0, len(names))
	for _, name := range names {
		result, updateErr := m.Update(ctx, name, override)
		result.Name = name
		results = append(results, RefreshResult{Summary: result, Err: updateErr})
	}
	return results, nil
}

func (m Manager) Remove(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	lock, err := m.Fetcher.Paths.LockConfig(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	file, err := route.LoadRoutes(lock)
	if err != nil {
		return err
	}
	for _, r := range file.Routes {
		if slices.Contains(r.Subscriptions, name) {
			return invalidf("subscription %q is referenced by route %q", name, r.Name)
		}
	}
	declErr := lock.Root().RemoveFile(sourceName(name))
	if declErr != nil && !errors.Is(declErr, fs.ErrNotExist) {
		// Leave cache intact if declaration unlink or its directory sync failed,
		// so a retry detects the unfinished removal and confirms directory durability.
		return declaredSourceError(name, declErr)
	}
	declMissing := errors.Is(declErr, fs.ErrNotExist)
	cache, err := m.openCache(false)
	if err != nil {
		return err
	}
	if cache != nil {
		defer cache.Close()
	}
	if declMissing {
		if cache == nil || !hasSubCache(cache, name) {
			return declaredSourceError(name, fs.ErrNotExist)
		}
		if subDir, err := lock.Root().OpenDir(subscriptionDir); err == nil {
			syncErr := subDir.Sync()
			subDir.Close()
			if syncErr != nil {
				return syncErr
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if cache != nil {
		if _, err := removeCache(cache, name); err != nil {
			return err
		}
	}
	return nil
}

func hasSubCache(cache *store.Root, name string) bool {
	names, err := cache.ReadDirNames(subscriptionDir)
	if err != nil {
		return false
	}
	metaFile := name + ".meta.json"
	prefix := name + "."
	for _, entry := range names {
		if entry == metaFile {
			return true
		}
		if rest, ok := strings.CutPrefix(entry, prefix); ok {
			if digest, ok := strings.CutSuffix(rest, ".raw.yaml"); ok && store.IsSHA256(digest) {
				return true
			}
		}
	}
	return false
}

func declaredSourceError(name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return invalidf("subscription %q is not declared", name)
	}
	return err
}

func (m Manager) importSubscription(ctx context.Context, source SubscriptionSource, mode store.FetchConfig) ([]byte, Subscription, error) {
	raw, err := fetch(ctx, m.Fetcher, source, mode)
	if err != nil {
		return nil, Subscription{}, err
	}
	parsed, err := Parse(source.Name, raw)
	return raw, parsed, err
}

func (m Manager) openCache(create bool) (*store.Root, error) {
	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, create)
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return cache, err
}

func ensureSubscriptionDir(root *store.Root) error {
	dir, err := root.MkdirAll(subscriptionDir)
	if err != nil {
		return err
	}
	return dir.Close()
}

func refreshMeta(meta SubscriptionCacheMeta, attempt time.Time, parsed Subscription, err error) SubscriptionCacheMeta {
	meta.LastAttemptAt = &attempt
	if err != nil {
		meta.LastStatus = "refresh_failed"
		meta.LastError = store.RedactPrivateURLs(err.Error())
		return meta
	}
	now := time.Now().UTC()
	meta.HasValidCache = true
	meta.LastValidAt = &now
	meta.LastValidSHA256 = parsed.SHA256
	meta.NodeCount = len(parsed.Nodes)
	meta.LastStatus = "ok"
	meta.LastError = ""
	return meta
}

func writeRefresh(cache *store.Root, raw []byte, meta SubscriptionCacheMeta) error {
	if meta.LastStatus == "ok" {
		if err := cache.WriteFileAtomic(payloadName(meta.Name, meta.LastValidSHA256), raw, store.PrivateFileMode); err != nil {
			return err
		}
	}
	return cache.WriteJSONAtomic(metaName(meta.Name), meta)
}

func prunePayloads(cache *store.Root, name, keep string) (bool, error) {
	return cache.PruneDigestFiles(subscriptionDir, name+".", ".raw.yaml", keep)
}

func removeCache(cache *store.Root, name string) (bool, error) {
	err := cache.RemoveFile(metaName(name))
	removedMeta := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	removedPayload, err := prunePayloads(cache, name, "")
	if removedMeta || removedPayload || err != nil {
		return removedMeta || removedPayload, err
	}
	// A previous unlink can be visible even if its directory sync failed.
	dir, err := cache.OpenDir(subscriptionDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	return false, dir.Sync()
}
