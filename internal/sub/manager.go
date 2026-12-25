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
	return checkedSummary(cache, "", meta)
}

func verifiedSummary(cache *store.Root, sourceType string, meta SubscriptionCacheMeta) Summary {
	result, _ := checkedSummary(cache, sourceType, meta)
	return result
}

func checkedSummary(cache *store.Root, sourceType string, meta SubscriptionCacheMeta) (Summary, error) {
	if meta.HasValidCache {
		if parsed, err := loadPayload(cache, meta); err != nil {
			if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
				return Summary{}, err
			}
			meta.HasValidCache = false
			meta.LastValidAt, meta.LastValidSHA256, meta.NodeCount = nil, "", 0
			meta.SkippedNodes, meta.RuleCount, meta.SkippedRules = 0, 0, 0
			if meta.LastError != "" {
				meta.LastError += ". "
			}
			meta.LastError += err.Error()
		} else {
			meta.SkippedNodes = parsed.SkippedNodes
			meta.RuleCount = len(parsed.Rules)
			meta.SkippedRules = parsed.SkippedRules
		}
	}
	return summary(sourceType, meta), nil
}

func (m Manager) Add(ctx context.Context, name, sourceType, path string, mode store.FetchConfig) (Summary, error) {
	return m.AddWithOptions(ctx, name, sourceType, path, mode, AddOptions{})
}

type AddOptions struct {
	SharedMultiDevice *bool
}

func (m Manager) AddWithOptions(ctx context.Context, name, sourceType, path string, mode store.FetchConfig, opts AddOptions) (Summary, error) {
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
		SharedMultiDevice: opts.SharedMultiDevice,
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
	resp, parsed, fetchErr := m.importSubscription(ctx, source, mode)
	meta := refreshMeta(SubscriptionCacheMeta{Name: name}, attempt, resp, parsed, fetchErr)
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
	if err := SyncAuthoritativeSubDirs(lock.Root(), cache); err != nil {
		return Summary{}, err
	}
	if err := reconcileUndeclaredCache(cache, name); err != nil {
		return Summary{}, err
	}
	if configBytes == nil {
		if err := store.WriteConfig(lock.Root(), cfg); err != nil {
			return Summary{}, err
		}
	}
	regID, err := NewRegistrationID()
	if err != nil {
		return Summary{}, err
	}
	source.RegistrationID = regID
	declaration, err := yaml.Marshal(source)
	if err != nil {
		return Summary{}, err
	}
	seq := uint64(1)
	meta.RegistrationID, meta.HeadSeq = regID, &seq
	head := JournalHead{SchemaVersion: store.SchemaVersion, RegistrationID: regID, SubscriptionName: name, HeadSeq: seq}
	if err := stageInitialObservation(cache, source, resp, meta); err != nil {
		return Summary{}, cleanupStagedAdd(lock.Root(), cache, source, err)
	}
	if err := lock.Root().WriteFileAtomic(sourceName(name), declaration, store.PrivateFileMode); err != nil {
		var unconfirmed *store.ErrDirSyncUnconfirmed
		if !errors.As(err, &unconfirmed) {
			err = cleanupStagedAdd(lock.Root(), cache, source, err)
		}
		return Summary{}, err
	}
	result = summary(source.SourceType, meta)
	if err := writeJournalHead(cache, &head); err != nil {
		return result, fmt.Errorf("subscription registered but journal head update failed: %w", err)
	}
	return result, fetchErr
}

func stageInitialObservation(cache *store.Root, source SubscriptionSource, resp route.HTTPResponse, meta SubscriptionCacheMeta) error {
	if err := stageObservation(cache, source, resp, meta, 0); err != nil {
		return err
	}
	if err := setNextSequence(cache, source.RegistrationID, 2); err != nil {
		return err
	}
	return cache.WriteJSONAtomic(metaName(source.Name), meta)
}

func cleanupStagedAdd(config, cache *store.Root, source SubscriptionSource, cause error) error {
	if err := SyncAuthoritativeSubDirs(config, cache); err != nil {
		return errors.Join(cause, err)
	}
	_, err := reconcileInactive(cache, source.RegistrationID, source.Name)
	return errors.Join(cause, err)
}

func reconcileUndeclaredCache(cache *store.Root, name string) error {
	meta, err := loadCacheMeta(cache, name)
	if err != nil {
		return err
	}
	if meta.RegistrationID != "" {
		_, err := reconcileInactive(cache, meta.RegistrationID, name)
		return err
	}
	_, err = removeCache(cache, name)
	return err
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
	if meta.HasValidCache {
		meta.SkippedNodes = parsed.SkippedNodes
		meta.RuleCount = len(parsed.Rules)
		meta.SkippedRules = parsed.SkippedRules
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
	readLock, err := m.Fetcher.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return Summary{}, err
	}
	defer readLock.Close()
	source, declaration, err := openSource(readLock.Root(), name)
	if err != nil {
		return Summary{}, declaredSourceError(name, err)
	}
	defer func() {
		if declaration != nil {
			declaration.Close()
		}
	}()
	mode := source.Fetch
	if override.Mode != "" {
		if err := override.Validate(); err != nil {
			return Summary{}, err
		}
		mode = override
	}
	var reservedSeq uint64
	if source.RegistrationID == "" {
		readLock.Close()
		source, declaration, reservedSeq, err = m.bootstrapAndReserveRefresh(ctx, source, declaration)
	} else {
		reservedSeq, err = m.reserveRefresh(ctx, source)
		readLock.Close()
	}
	if err != nil {
		return Summary{}, err
	}
	attempt := time.Now().UTC()
	resp, parsed, fetchErr := m.importSubscription(ctx, source, mode)

	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, true)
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
	if err := SyncAuthoritativeSubDirs(lock.Root(), cache); err != nil {
		return Summary{}, err
	}
	head, previous, err := reconcileActive(cache, source)
	if err != nil {
		return Summary{}, err
	}
	if reservedSeq <= head.HeadSeq {
		return verifiedSummary(cache, source.SourceType, previous), fmt.Errorf("subscription %q has a newer refresh attempt", name)
	}
	meta := refreshMeta(previous, attempt, resp, parsed, fetchErr)
	meta.RegistrationID, meta.HeadSeq = source.RegistrationID, &reservedSeq
	if err := stageObservation(cache, source, resp, meta, head.HeadSeq); err != nil {
		return verifiedSummary(cache, source.SourceType, previous), err
	}
	if err := cache.WriteJSONAtomic(metaName(name), meta); err != nil {
		return verifiedSummary(cache, source.SourceType, previous), err
	}
	head.HeadSeq = reservedSeq
	if err := writeJournalHead(cache, &head); err != nil {
		return verifiedSummary(cache, source.SourceType, meta), errors.Join(fetchErr, fmt.Errorf("subscription updated but journal head update failed: %w", err))
	}
	result := summary(source.SourceType, meta)
	if fetchErr != nil {
		result = verifiedSummary(cache, source.SourceType, meta)
	}
	if _, err := prunePayloads(cache, name, meta.LastValidSHA256); err != nil {
		return result, errors.Join(fetchErr, fmt.Errorf("subscription updated but cache cleanup failed: %w", err))
	}
	return result, fetchErr
}

func (m Manager) reserveRefresh(ctx context.Context, source SubscriptionSource) (uint64, error) {
	cache, err := m.openCache(true)
	if err != nil {
		return 0, err
	}
	defer cache.Close()
	return reserveObservation(ctx, cache, source)
}

func (m Manager) bootstrapAndReserveRefresh(ctx context.Context, source SubscriptionSource, declaration *os.File) (SubscriptionSource, *os.File, uint64, error) {
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return source, declaration, 0, err
	}
	defer lock.Close()
	if err := checkDeclaration(lock.Root(), source, declaration); err != nil {
		return source, declaration, 0, err
	}
	source, declaration, err = ensureRegistration(lock.Root(), source, declaration)
	if err != nil {
		return source, declaration, 0, err
	}
	cache, err := m.openCache(true)
	if err != nil {
		return source, declaration, 0, err
	}
	defer cache.Close()
	if err := SyncAuthoritativeSubDirs(lock.Root(), cache); err != nil {
		return source, declaration, 0, err
	}
	if _, _, err := reconcileActive(cache, source); err != nil {
		return source, declaration, 0, err
	}
	seq, err := reserveObservation(ctx, cache, source)
	return source, declaration, seq, err
}

func checkDeclaration(config *store.Root, source SubscriptionSource, original *os.File) error {
	current, file, err := openSource(config, source.Name)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !source.Equal(current)) {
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
		if slices.Contains(r.AllSubscriptions(), name) {
			return invalidf("subscription %q is referenced by route %q", name, r.Name)
		}
	}
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return err
	}
	for _, p := range poolsFile.Pools {
		if slices.Contains(p.Subscriptions, name) {
			return invalidf("subscription %q is referenced by pool %q", name, p.Name)
		}
	}
	source, err := LoadSource(lock.Root(), name)
	declMissing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !declMissing {
		return err
	}
	cache, err := m.openCache(source.RegistrationID != "")
	if err != nil {
		return err
	}
	if cache != nil {
		defer cache.Close()
	}
	if declMissing && (cache == nil || !hasSubCache(cache, name)) {
		return declaredSourceError(name, fs.ErrNotExist)
	}
	if err := SyncAuthoritativeSubDirs(lock.Root(), cache); err != nil {
		return err
	}
	var head JournalHead
	if source.RegistrationID != "" {
		if err := ensureJournal(cache, source.RegistrationID); err != nil {
			return err
		}
		meta, err := registrationMeta(cache, source)
		if err != nil {
			return err
		}
		head = JournalHead{SchemaVersion: store.SchemaVersion, RegistrationID: source.RegistrationID, SubscriptionName: name}
		if meta.HeadSeq != nil {
			head.HeadSeq = *meta.HeadSeq
		}
		if err := writeJournalHead(cache, &head); err != nil {
			return err
		}
	}
	retireLock, err := m.Fetcher.Paths.LockSubRetireContext(context.Background(), true)
	if err != nil {
		return err
	}
	defer retireLock.Close()
	if !declMissing {
		// A visible unlink with unconfirmed durability is reconciled on retry.
		if err := lock.Root().RemoveFile(sourceName(name)); err != nil {
			return err
		}
	}
	if head.RegistrationID != "" {
		head.Retired = true
		if err := writeJournalHead(cache, &head); err != nil {
			return err
		}
	}
	if err := retireLock.Close(); err != nil {
		return err
	}
	if cache != nil {
		return reconcileUndeclaredCache(cache, name)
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

func (m Manager) importSubscription(ctx context.Context, source SubscriptionSource, mode store.FetchConfig) (route.HTTPResponse, Subscription, error) {
	resp, err := fetch(ctx, m.Fetcher, source, mode)
	if err != nil {
		return resp, Subscription{}, err
	}
	parsed, err := Parse(source.Name, resp.Body)
	return resp, parsed, err
}

func (m Manager) openCache(create bool) (*store.Root, error) {
	cache, err := store.OpenRoot(m.Fetcher.Paths.CacheDir, create)
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return cache, err
}

// BootstrapAllLegacy assigns registration_id to any legacy v0.1 declarations
// and stamps registration_id + head_seq=0 onto existing legacy cache metadata
// under an exclusive config lock. Idempotent across crashes between writes.
func (m Manager) BootstrapAllLegacy(ctx context.Context) error {
	lock, err := m.Fetcher.Paths.LockConfigContext(ctx, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	cache, err := m.openCache(false)
	if err != nil {
		return err
	}
	if cache != nil {
		defer cache.Close()
	}
	if err := SyncAuthoritativeSubDirs(lock.Root(), cache); err != nil {
		return err
	}
	names, err := sourceNames(lock.Root())
	if err != nil {
		return err
	}
	for _, name := range names {
		source, file, err := openSource(lock.Root(), name)
		if err != nil {
			return err
		}
		source, file, err = ensureRegistration(lock.Root(), source, file)
		if file != nil {
			file.Close()
		}
		if err != nil {
			return err
		}
		if _, err := registrationMeta(cache, source); err != nil {
			return err
		}
	}
	return nil
}

// ensureRegistration assigns a legacy declaration its identity under LOCK_EX
// and replaces its open descriptor if the declaration was rewritten.
func ensureRegistration(config *store.Root, source SubscriptionSource, file *os.File) (SubscriptionSource, *os.File, error) {
	if source.RegistrationID != "" {
		return source, file, nil
	}
	file.Close()
	regID, err := NewRegistrationID()
	if err != nil {
		return SubscriptionSource{}, nil, err
	}
	source.RegistrationID = regID
	data, err := yaml.Marshal(source)
	if err != nil {
		return SubscriptionSource{}, nil, err
	}
	if err := config.WriteFileAtomic(sourceName(source.Name), data, store.PrivateFileMode); err != nil {
		return SubscriptionSource{}, nil, err
	}
	return openSource(config, source.Name)
}

func ensureSubscriptionDir(root *store.Root) error {
	dir, err := root.MkdirAll(subscriptionDir)
	if err != nil {
		return err
	}
	return dir.Close()
}

func refreshMeta(meta SubscriptionCacheMeta, attempt time.Time, resp route.HTTPResponse, parsed Subscription, err error) SubscriptionCacheMeta {
	meta.LastAttemptAt = &attempt
	meta.Userinfo, meta.UserinfoError = nil, ""
	if err != nil {
		meta.LastStatus = "refresh_failed"
		meta.LastError = store.RedactPrivateURLs(err.Error())
		return meta
	}
	meta.HasValidCache = true
	meta.LastValidAt = &resp.FetchedAt
	meta.LastValidSHA256 = parsed.SHA256
	meta.NodeCount = len(parsed.Nodes)
	meta.SkippedNodes = parsed.SkippedNodes
	meta.RuleCount = len(parsed.Rules)
	meta.SkippedRules = parsed.SkippedRules
	meta.LastStatus = "ok"
	meta.LastError = ""
	meta.Userinfo, meta.UserinfoError = ParseSubscriptionUserinfo(resp.Header)
	return meta
}

func stageObservation(cache *store.Root, source SubscriptionSource, resp route.HTTPResponse, meta SubscriptionCacheMeta, prevSeq uint64) error {
	entry := ObservationEntry{
		SchemaVersion: store.SchemaVersion, RegistrationID: source.RegistrationID, SubscriptionName: source.Name,
		AttemptSeq: *meta.HeadSeq, PrevCommittedSeq: prevSeq, AttemptedAt: *meta.LastAttemptAt,
		Status: meta.LastStatus, Error: meta.LastError, LastError: meta.LastError,
		HasValidCache: meta.HasValidCache, LastValidAt: meta.LastValidAt, LastValidSHA256: meta.LastValidSHA256,
		NodeCount: meta.NodeCount, Userinfo: meta.Userinfo, UserinfoError: meta.UserinfoError,
		SourceType: source.SourceType, SharedMultiDevice: source.SharedMultiDevice,
	}
	if !resp.FetchedAt.IsZero() {
		entry.FetchedAt = &resp.FetchedAt
	}
	if meta.LastStatus == "ok" {
		entry.PayloadSHA256 = meta.LastValidSHA256
		if err := cache.WriteFileAtomic(payloadName(meta.Name, meta.LastValidSHA256), resp.Body, store.PrivateFileMode); err != nil {
			return err
		}
	}
	if err := ensureJournal(cache, source.RegistrationID); err != nil {
		return err
	}
	return cache.WriteJSONAtomic(journalDir(source.RegistrationID)+"/"+observationName(entry.AttemptSeq), entry)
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
