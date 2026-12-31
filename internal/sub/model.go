package sub

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type SubscriptionSource struct {
	SchemaVersion     string            `yaml:"schema_version"`
	Name              string            `yaml:"name"`
	SourceType        string            `yaml:"source_type"`
	SourcePath        string            `yaml:"source_path"`
	Fetch             store.FetchConfig `yaml:"fetch"`
	RegistrationID    string            `yaml:"registration_id,omitempty"`
	SharedMultiDevice *bool             `yaml:"shared_multi_device,omitempty"`
}

type SubscriptionCacheMeta struct {
	Name            string                `json:"name"`
	HasValidCache   bool                  `json:"has_valid_cache"`
	LastValidAt     *time.Time            `json:"last_valid_at,omitempty"`
	LastValidSHA256 string                `json:"last_valid_sha256,omitempty"`
	NodeCount       int                   `json:"node_count"`
	SkippedNodes    int                   `json:"skipped_nodes,omitempty"`
	RuleCount       int                   `json:"rule_count,omitempty"`
	SkippedRules    int                   `json:"skipped_rules,omitempty"`
	LastAttemptAt   *time.Time            `json:"last_attempt_at,omitempty"`
	LastStatus      string                `json:"last_status"`
	LastError       string                `json:"last_error,omitempty"`
	RegistrationID  string                `json:"registration_id,omitempty"`
	HeadSeq         *uint64               `json:"head_seq,omitempty"`
	Userinfo        *SubscriptionUserinfo `json:"userinfo,omitempty"`
	UserinfoError   string                `json:"userinfo_error,omitempty"`
}

var (
	validName           = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	validRegistrationID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

func ValidateRegistrationID(id string) error {
	if !validRegistrationID.MatchString(id) {
		return invalidf("registration_id must be 32 lowercase hex characters")
	}
	return nil
}

func NewRegistrationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// Equal compares two declarations with value semantics for SharedMultiDevice.
func (s SubscriptionSource) Equal(other SubscriptionSource) bool {
	if s.SchemaVersion != other.SchemaVersion ||
		s.Name != other.Name ||
		s.SourceType != other.SourceType ||
		s.SourcePath != other.SourcePath ||
		s.Fetch != other.Fetch ||
		s.RegistrationID != other.RegistrationID {
		return false
	}
	if s.SharedMultiDevice == nil || other.SharedMultiDevice == nil {
		return s.SharedMultiDevice == other.SharedMultiDevice
	}
	return *s.SharedMultiDevice == *other.SharedMultiDevice
}

func ValidateName(name string) error {
	if !validName.MatchString(name) || strings.HasPrefix(name, "hoopa-") {
		return invalidf("subscription name must match %s and must avoid the reserved hoopa- prefix", validName)
	}
	return nil
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrValidation, fmt.Sprintf(format, args...))
}

// ResolveSourcePath normalizes a registration path before it is persisted.
func ResolveSourcePath(path string) (string, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return "", invalidf("subscription source_path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", invalidf("could not resolve subscription source_path")
	}
	return absolute, nil
}

func ParseSource(data []byte) (SubscriptionSource, error) {
	source := SubscriptionSource{Fetch: store.FetchConfig{Mode: "direct"}}
	if err := store.DecodeYAML(data, &source); err != nil {
		return SubscriptionSource{}, err
	}
	if source.RegistrationID == "" {
		// Strict decoding has already rejected null and non-string values.
		// Only an omitted key may use the legacy zero value.
		doc, err := store.ParseYAML(data)
		if err != nil {
			return SubscriptionSource{}, err
		}
		fields := doc.Content[0].Content
		for i := 0; i < len(fields); i += 2 {
			if fields[i].Value == "registration_id" {
				return SubscriptionSource{}, ValidateRegistrationID(source.RegistrationID)
			}
		}
	}
	if err := source.validate(); err != nil {
		return SubscriptionSource{}, err
	}
	return source, nil
}

func (s SubscriptionSource) validate() error {
	if s.SchemaVersion != store.SchemaVersion {
		return invalidf("subscription schema_version must be v1")
	}
	if err := ValidateName(s.Name); err != nil {
		return err
	}
	if s.SourceType != "file" && s.SourceType != "url_file" {
		return invalidf("subscription source_type must be file or url_file")
	}
	if !filepath.IsAbs(s.SourcePath) || strings.ContainsRune(s.SourcePath, 0) {
		return invalidf("subscription source_path must be absolute")
	}
	if s.RegistrationID != "" {
		if err := ValidateRegistrationID(s.RegistrationID); err != nil {
			return err
		}
	}
	return s.Fetch.Validate()
}

// LoadSource reads a declaration without accessing its external source.
func LoadSource(config *store.Root, name string) (SubscriptionSource, error) {
	source, file, err := openSource(config, name)
	if file != nil {
		file.Close()
	}
	return source, err
}

func openSource(config *store.Root, name string) (SubscriptionSource, *os.File, error) {
	if err := ValidateName(name); err != nil {
		return SubscriptionSource{}, nil, err
	}
	file, err := config.OpenFile(sourceName(name), os.O_RDONLY)
	if err != nil {
		return SubscriptionSource{}, nil, err
	}
	data, err := io.ReadAll(file)
	if err != nil {
		file.Close()
		return SubscriptionSource{}, nil, err
	}
	source, err := ParseSource(data)
	if err == nil && source.Name != name {
		err = invalidf("subscription declaration %q has a mismatched name", name)
	}
	if err != nil {
		file.Close()
		return SubscriptionSource{}, nil, err
	}
	return source, file, nil
}

// LoadCached verifies the last valid payload named by metadata. An absent
// cache produces no candidates. Invalid metadata or a broken valid-cache
// pointer fails validation, even if a route allows an empty candidate set.
func LoadCached(cache *store.Root, name string) (Subscription, error) {
	if err := ValidateName(name); err != nil {
		return Subscription{}, err
	}
	meta, err := loadCacheMeta(cache, name)
	if err != nil {
		return Subscription{}, err
	}
	return loadPayload(cache, meta)
}

func loadCacheMeta(cache *store.Root, name string) (SubscriptionCacheMeta, error) {
	var meta SubscriptionCacheMeta
	if err := cache.ReadJSON(metaName(name), &meta); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return SubscriptionCacheMeta{Name: name, LastStatus: "never_fetched"}, nil
		}
		return SubscriptionCacheMeta{}, err
	}
	return meta, meta.validate(name)
}

func loadPayload(cache *store.Root, meta SubscriptionCacheMeta) (Subscription, error) {
	if !meta.HasValidCache {
		return Subscription{}, nil
	}
	data, err := readValidPayload(cache, meta)
	if err != nil {
		return Subscription{}, err
	}
	parsed, err := Parse(meta.Name, data)
	if err != nil {
		return Subscription{}, err
	}
	if len(parsed.Nodes) != meta.NodeCount {
		return Subscription{}, invalidf("last valid payload for subscription %q has a node count mismatch", meta.Name)
	}
	return parsed, nil
}

func readValidPayload(cache *store.Root, meta SubscriptionCacheMeta) ([]byte, error) {
	name := meta.Name
	file, err := cache.OpenFile(payloadName(name, meta.LastValidSHA256), os.O_RDONLY)
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return nil, err
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, invalidf("last valid payload for subscription %q is missing", name)
	}
	if err != nil {
		return nil, invalidf("cannot open last valid payload for subscription %q as a regular file", name)
	}
	defer file.Close()
	var info unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &info); err != nil {
		return nil, invalidf("cannot inspect last valid payload for subscription %q", name)
	}
	if info.Uid != uint32(os.Geteuid()) || uint32(info.Mode) != unix.S_IFREG|uint32(store.PrivateFileMode) || info.Nlink != 1 {
		return nil, invalidf("last valid payload for subscription %q must be a private regular file", name)
	}
	data, err := store.ReadBounded(file, route.DefaultFetchLimit)
	if err != nil {
		return nil, invalidf("cannot read last valid payload for subscription %q within the size limit", name)
	}
	if store.SHA256Hex(data) != meta.LastValidSHA256 {
		return nil, invalidf("last valid payload for subscription %q has a digest mismatch", name)
	}
	return data, nil
}

func (m SubscriptionCacheMeta) validate(name string) error {
	switch m.LastStatus {
	case "never_fetched":
		if m.LastAttemptAt != nil || m.HasValidCache {
			return invalidf("invalid never_fetched cache metadata for subscription %q", name)
		}
	case "ok", "refresh_failed":
		if m.LastAttemptAt == nil || (m.LastStatus == "ok" && !m.HasValidCache) {
			return invalidf("inconsistent refresh metadata for subscription %q", name)
		}
	default:
		return invalidf("invalid refresh status for subscription %q", name)
	}
	if m.Name != name {
		return invalidf("cache metadata name does not match subscription %q", name)
	}
	if m.SkippedNodes < 0 || m.RuleCount < 0 || m.SkippedRules < 0 {
		return invalidf("invalid cache counts for subscription %q", name)
	}
	if m.HasValidCache {
		if m.LastValidAt == nil || !store.IsSHA256(m.LastValidSHA256) || m.NodeCount <= 0 {
			return invalidf("invalid last valid cache metadata for subscription %q", name)
		}
	} else if m.LastValidAt != nil || m.LastValidSHA256 != "" || m.NodeCount != 0 || m.SkippedNodes != 0 || m.RuleCount != 0 || m.SkippedRules != 0 {
		return invalidf("subscription %q has metadata for a nonexistent cache", name)
	}
	if m.RegistrationID != "" {
		if err := ValidateRegistrationID(m.RegistrationID); err != nil {
			return err
		}
	}
	return nil
}
