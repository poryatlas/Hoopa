package sub

import (
	"context"
	"errors"
	"io/fs"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const observationsDir = subscriptionDir + "/observations"

type ObservationEntry struct {
	SchemaVersion     string                `json:"schema_version"`
	RegistrationID    string                `json:"registration_id"`
	SubscriptionName  string                `json:"subscription_name"`
	AttemptSeq        uint64                `json:"attempt_seq"`
	PrevCommittedSeq  uint64                `json:"prev_committed_seq"`
	AttemptedAt       time.Time             `json:"attempted_at"`
	FetchedAt         *time.Time            `json:"fetched_at"`
	Status            string                `json:"status"`
	Error             string                `json:"error"`
	LastError         string                `json:"last_error"`
	HasValidCache     bool                  `json:"has_valid_cache"`
	LastValidAt       *time.Time            `json:"last_valid_at"`
	LastValidSHA256   string                `json:"last_valid_sha256"`
	PayloadSHA256     string                `json:"payload_sha256,omitempty"`
	NodeCount         int                   `json:"node_count"`
	Userinfo          *SubscriptionUserinfo `json:"userinfo"`
	UserinfoError     string                `json:"userinfo_error"`
	SourceType        string                `json:"source_type"`
	SharedMultiDevice *bool                 `json:"shared_multi_device"`
}

type JournalHead struct {
	SchemaVersion    string    `json:"schema_version"`
	RegistrationID   string    `json:"registration_id"`
	SubscriptionName string    `json:"subscription_name"`
	HeadSeq          uint64    `json:"head_seq"`
	Retired          bool      `json:"retired"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// ReconciledJournal is a copy of the authoritative state and the remaining
// committed observations, in ascending sequence order.
type ReconciledJournal struct {
	Head              JournalHead
	Entries           []ObservationEntry
	Meta              SubscriptionCacheMeta
	SourceType        string
	SharedMultiDevice *bool
}

type observationSequence struct {
	SchemaVersion  string `json:"schema_version"`
	RegistrationID string `json:"registration_id"`
	NextSeq        uint64 `json:"next_seq"`
	NextAttemptSeq uint64 `json:"next_attempt_seq"`
}

func journalDir(regID string) string { return observationsDir + "/" + regID }

func observationName(seq uint64) string { return strconv.FormatUint(seq, 10) + ".json" }

// SyncAuthoritativeSubDirs confirms the durability of visible changes before
// reconciliation or cleanup. The caller holds the exclusive config lock.
func SyncAuthoritativeSubDirs(configRoot, cacheRoot *store.Root) error {
	for _, root := range []*store.Root{configRoot, cacheRoot} {
		if root == nil {
			continue
		}
		dir, err := root.OpenDir(subscriptionDir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		err = dir.Sync()
		dir.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func ensureJournal(cache *store.Root, regID string) error {
	dir, err := cache.MkdirAll(journalDir(regID))
	if err != nil {
		return err
	}
	defer dir.Close()
	// A prior mkdir can be visible even if its parent sync failed.
	parent, err := cache.OpenDir(observationsDir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func readJournalHead(cache *store.Root, regID string) (JournalHead, error) {
	var head JournalHead
	err := cache.ReadJSON(path.Join(journalDir(regID), "head.json"), &head)
	if err == nil && (head.SchemaVersion != store.SchemaVersion || head.RegistrationID != regID || ValidateName(head.SubscriptionName) != nil) {
		err = invalidf("invalid observation journal head for registration %q", regID)
	}
	return head, err
}

func writeJournalHead(cache *store.Root, head *JournalHead) error {
	head.UpdatedAt = time.Now().UTC()
	return cache.WriteJSONAtomic(path.Join(journalDir(head.RegistrationID), "head.json"), head)
}

func setNextSequence(cache *store.Root, regID string, seq uint64) error {
	return cache.WriteJSONAtomic(path.Join(journalDir(regID), "next-seq.json"), observationSequence{
		SchemaVersion: store.SchemaVersion, RegistrationID: regID, NextSeq: seq, NextAttemptSeq: seq,
	})
}

// reserveObservation runs with the config lock already held, so the metadata
// and registration stay stable while concurrent reservations serialize here.
func reserveObservation(ctx context.Context, cache *store.Root, source SubscriptionSource) (uint64, error) {
	meta, err := loadCacheMeta(cache, source.Name)
	if err != nil {
		return 0, err
	}
	regID := source.RegistrationID
	var headSeq uint64
	if meta.RegistrationID == regID && meta.HeadSeq != nil {
		headSeq = *meta.HeadSeq
	}
	if err := ensureJournal(cache, regID); err != nil {
		return 0, err
	}
	lock, err := cache.OpenFile(path.Join(journalDir(regID), ".reserve.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	for ctx.Err() == nil {
		err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return allocateObservation(cache, regID, headSeq)
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Millisecond):
			}
		default:
			return 0, err
		}
	}
	return 0, ctx.Err()
}

func allocateObservation(cache *store.Root, regID string, headSeq uint64) (uint64, error) {
	var allocator observationSequence
	err := cache.ReadJSON(path.Join(journalDir(regID), "next-seq.json"), &allocator)
	var seq uint64
	switch {
	case errors.Is(err, fs.ErrNotExist):
		seqs, err := observationSequences(context.Background(), cache, regID)
		if err != nil {
			return 0, err
		}
		last := headSeq
		if len(seqs) > 0 {
			last = max(last, seqs[len(seqs)-1])
		}
		if last < math.MaxUint64 {
			seq = last + 1
		}
	case err != nil:
		return 0, err
	default:
		if (allocator.RegistrationID != "" && allocator.RegistrationID != regID) ||
			(allocator.SchemaVersion != "" && allocator.SchemaVersion != store.SchemaVersion) ||
			(allocator.NextSeq != 0 && allocator.NextAttemptSeq != 0 && allocator.NextSeq != allocator.NextAttemptSeq) {
			return 0, invalidf("invalid observation sequence allocator for registration %q", regID)
		}
		seq = max(allocator.NextSeq, allocator.NextAttemptSeq)
	}
	if seq <= headSeq || seq == math.MaxUint64 {
		return 0, invalidf("invalid or exhausted observation sequence for registration %q", regID)
	}
	return seq, setNextSequence(cache, regID, seq+1)
}

// registrationMeta finishes the restartable cache half of legacy bootstrap.
func registrationMeta(cache *store.Root, source SubscriptionSource) (SubscriptionCacheMeta, error) {
	missing := SubscriptionCacheMeta{Name: source.Name, LastStatus: "never_fetched"}
	var meta SubscriptionCacheMeta
	err := cache.ReadJSON(metaName(source.Name), &meta)
	if errors.Is(err, fs.ErrNotExist) {
		return missing, nil
	}
	if err != nil {
		return SubscriptionCacheMeta{}, err
	}
	if err := meta.validate(source.Name); err != nil {
		return SubscriptionCacheMeta{}, err
	}
	if meta.RegistrationID == "" {
		zero := uint64(0)
		meta.RegistrationID, meta.HeadSeq = source.RegistrationID, &zero
		if err := cache.WriteJSONAtomic(metaName(source.Name), meta); err != nil {
			return SubscriptionCacheMeta{}, err
		}
	}
	if meta.RegistrationID != source.RegistrationID {
		return missing, nil
	}
	return meta, nil
}

func reconcileActive(cache *store.Root, source SubscriptionSource) (JournalHead, SubscriptionCacheMeta, error) {
	meta, err := registrationMeta(cache, source)
	if err != nil {
		return JournalHead{}, SubscriptionCacheMeta{}, err
	}
	head := JournalHead{SchemaVersion: store.SchemaVersion, RegistrationID: source.RegistrationID, SubscriptionName: source.Name}
	if meta.HeadSeq != nil {
		head.HeadSeq = *meta.HeadSeq
	}
	previous, err := readJournalHead(cache, source.RegistrationID)
	if errors.Is(err, fs.ErrNotExist) && head.HeadSeq == 0 {
		return head, meta, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return JournalHead{}, SubscriptionCacheMeta{}, err
	}
	if !previous.Retired && previous.HeadSeq == head.HeadSeq && previous.SubscriptionName == head.SubscriptionName {
		return previous, meta, nil
	}
	if err := ensureJournal(cache, head.RegistrationID); err != nil {
		return JournalHead{}, SubscriptionCacheMeta{}, err
	}
	err = writeJournalHead(cache, &head)
	return head, meta, err
}

// reconcileInactive retires a committed registration or discards an abandoned
// add. The caller has synced both authoritative parents and checked liveness.
func reconcileInactive(cache *store.Root, regID, cacheName string) (*JournalHead, error) {
	return reconcileInactiveContext(context.Background(), cache, regID, cacheName)
}

func reconcileInactiveContext(ctx context.Context, cache *store.Root, regID, cacheName string) (*JournalHead, error) {
	head, err := readJournalHead(cache, regID)
	abandoned := errors.Is(err, fs.ErrNotExist)
	if err != nil && !abandoned {
		return nil, err
	}
	if !abandoned && !head.Retired {
		head.Retired = true
		if err := writeJournalHead(cache, &head); err != nil {
			return nil, err
		}
	}
	if cacheName != "" {
		// Keep the pointer until the payload cleanup completes so a retry can
		// still identify which registration owns the remaining payloads.
		if err := pruneRetiredPayloads(ctx, cache, cacheName); err != nil {
			return nil, err
		}
		if err := cache.RemoveFile(metaName(cacheName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	if abandoned {
		return nil, removeJournal(ctx, cache, regID)
	}
	return &head, nil
}

func pruneRetiredPayloads(ctx context.Context, cache *store.Root, cacheName string) error {
	names, err := cache.ReadDirNames(subscriptionDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		rest, matches := strings.CutPrefix(name, cacheName+".")
		digest, ends := strings.CutSuffix(rest, ".raw.yaml")
		if matches && ends && store.IsSHA256(digest) {
			if err := cache.RemoveFile(path.Join(subscriptionDir, name)); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

// ReconcileRegistration repairs and captures one registration under the
// caller's exclusive config lock. Abandoned or absent registrations return nil.
func ReconcileRegistration(configRoot, cacheRoot *store.Root, regID string) (*ReconciledJournal, error) {
	if err := ValidateRegistrationID(regID); err != nil {
		return nil, err
	}
	journals, err := reconcileObservations(context.Background(), configRoot, cacheRoot, regID)
	if err != nil || len(journals) == 0 {
		return nil, err
	}
	return &journals[0], nil
}

// ReconcileAllObservations repairs and captures active and retired journals
// under the caller's exclusive config lock.
func ReconcileAllObservations(configRoot, cacheRoot *store.Root) ([]ReconciledJournal, error) {
	return ReconcileAllObservationsContext(context.Background(), configRoot, cacheRoot)
}

// ReconcileAllObservationsContext checks for cancellation between registrations
// and journal entries while the caller holds the exclusive config lock.
func ReconcileAllObservationsContext(ctx context.Context, configRoot, cacheRoot *store.Root) ([]ReconciledJournal, error) {
	return reconcileObservations(ctx, configRoot, cacheRoot, "")
}

func reconcileObservations(ctx context.Context, config, cache *store.Root, onlyID string) ([]ReconciledJournal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := SyncAuthoritativeSubDirs(config, cache); err != nil {
		return nil, err
	}
	names, err := sourceNames(config)
	if err != nil {
		return nil, err
	}
	active := make(map[string]SubscriptionSource, len(names))
	ids := make(map[string]struct{}, len(names))
	knownNames := make(map[string]struct{}, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		knownNames[name] = struct{}{}
		source, err := LoadSource(config, name)
		if err != nil {
			return nil, err
		}
		id := source.RegistrationID
		if id == "" || (onlyID != "" && onlyID != id) {
			continue
		}
		if _, exists := active[id]; exists {
			return nil, invalidf("duplicate active subscription registration %q", id)
		}
		active[id], ids[id] = source, struct{}{}
	}
	cacheFiles, err := cache.ReadDirNames(subscriptionDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	cacheNames := make(map[string]string)
	for _, file := range cacheFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name, ok := strings.CutSuffix(file, ".meta.json")
		if !ok || ValidateName(name) != nil {
			continue
		}
		knownNames[name] = struct{}{}
		meta, err := loadCacheMeta(cache, name)
		if err != nil {
			return nil, err
		}
		id := meta.RegistrationID
		if id == "" || (onlyID != "" && onlyID != id) {
			continue
		}
		if _, exists := cacheNames[id]; exists {
			return nil, invalidf("duplicate cache metadata for registration %q", id)
		}
		cacheNames[id], ids[id] = name, struct{}{}
	}
	if onlyID == "" {
		for _, file := range cacheFiles {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			base, ok := strings.CutSuffix(file, ".raw.yaml")
			dot := strings.LastIndexByte(base, '.')
			if !ok || dot < 0 || ValidateName(base[:dot]) != nil || !store.IsSHA256(base[dot+1:]) {
				continue
			}
			if _, exists := knownNames[base[:dot]]; !exists {
				if err := cache.RemoveFile(path.Join(subscriptionDir, file)); err != nil {
					return nil, err
				}
			}
		}
	}
	dirs, err := cache.ReadDirNames(observationsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, id := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if (onlyID == "" || onlyID == id) && ValidateRegistrationID(id) == nil {
			ids[id] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)

	journals := make([]ReconciledJournal, 0, len(ordered))
	for _, id := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var journal ReconciledJournal
		if source, ok := active[id]; ok {
			head, meta, err := reconcileActive(cache, source)
			if err != nil {
				return nil, err
			}
			journal = ReconciledJournal{Head: head, Meta: meta, SourceType: source.SourceType, SharedMultiDevice: source.SharedMultiDevice}
		} else {
			head, err := reconcileInactiveContext(ctx, cache, id, cacheNames[id])
			if err != nil {
				return nil, err
			}
			if head == nil {
				continue
			}
			journal.Head = *head
		}
		journal.Entries, err = readCommittedObservations(ctx, cache, journal.Head)
		if err != nil {
			return nil, err
		}
		journals = append(journals, journal)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return journals, nil
}

func readCommittedObservations(ctx context.Context, cache *store.Root, head JournalHead) ([]ObservationEntry, error) {
	var entries []ObservationEntry
	for seq := head.HeadSeq; seq != 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var entry ObservationEntry
		err := cache.ReadJSON(path.Join(journalDir(head.RegistrationID), observationName(seq)), &entry)
		if errors.Is(err, fs.ErrNotExist) {
			// Acknowledged entries are pruned oldest first. A missing entry
			// ends the remaining suffix of the committed chain.
			break
		}
		if err != nil {
			return nil, err
		}
		if entry.SchemaVersion != store.SchemaVersion || entry.RegistrationID != head.RegistrationID ||
			entry.SubscriptionName != head.SubscriptionName || entry.AttemptSeq != seq || entry.PrevCommittedSeq >= seq {
			return nil, invalidf("invalid observation %d for registration %q", seq, head.RegistrationID)
		}
		entry.Error = store.RedactPrivateURLs(entry.Error)
		entry.LastError = store.RedactPrivateURLs(entry.LastError)
		entries = append(entries, entry)
		seq = entry.PrevCommittedSeq
	}
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	return entries, nil
}

func observationSequences(ctx context.Context, cache *store.Root, regID string) ([]uint64, error) {
	names, err := cache.ReadDirNames(journalDir(regID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var seqs []uint64
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, ok := strings.CutSuffix(name, ".json")
		if !ok {
			continue
		}
		seq, err := strconv.ParseUint(raw, 10, 64)
		if err == nil && name == observationName(seq) {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	return seqs, nil
}

// PruneObservations removes acknowledged records. The caller holds the
// exclusive config lock and has synced the authoritative parent directories.
func PruneObservations(cacheRoot *store.Root, regID string, committedSeq uint64, committedRetired bool) error {
	return PruneObservationsContext(context.Background(), cacheRoot, regID, committedSeq, committedRetired)
}

// PruneObservationsContext removes acknowledged records and checks for
// cancellation between entries. A subsequent prune can resume cleanup.
func PruneObservationsContext(ctx context.Context, cacheRoot *store.Root, regID string, committedSeq uint64, committedRetired bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateRegistrationID(regID); err != nil {
		return err
	}
	head, err := readJournalHead(cacheRoot, regID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if head.Retired != committedRetired {
		return nil
	}
	if committedRetired {
		if head.HeadSeq > committedSeq {
			return nil
		}
		meta, err := loadCacheMeta(cacheRoot, head.SubscriptionName)
		if err != nil || meta.RegistrationID == regID {
			return err
		}
		return removeJournal(ctx, cacheRoot, regID)
	}
	seqs, err := observationSequences(ctx, cacheRoot, regID)
	if err != nil {
		return err
	}
	for _, seq := range seqs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if seq > min(committedSeq, head.HeadSeq) {
			return nil
		}
		if err := cacheRoot.RemoveFile(path.Join(journalDir(regID), observationName(seq))); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func removeJournal(ctx context.Context, cache *store.Root, regID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := journalDir(regID)
	names, err := cache.ReadDirNames(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Keep the retirement marker until the other files are gone.
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name != "head.json" {
			if err := cache.RemoveFile(path.Join(dir, name)); err != nil {
				return err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cache.RemoveFile(path.Join(dir, "head.json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return cache.RemoveDir(dir)
}
