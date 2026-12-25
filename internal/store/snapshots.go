package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"slices"
	"strings"
)

const (
	CompilerVersionV1 = "hoopa-compiler/v1"
	ApplyLastFile     = "apply-last.json"
	CoreSecretFile    = "core.secret"

	snapshotsDir    = "snapshots"
	geoBlobsDir     = "geodata-blobs"
	rulesetBlobsDir = "ruleset-blobs"
)

var ErrSnapshotCorrupt = errors.New("invalid immutable snapshot or GeoData blob")

func SHA256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func IsSHA256(s string) bool { return isLowerHex(s, sha256.Size*2) }

func isLowerHex(s string, length int) bool {
	return len(s) == length && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) == -1
}

func IsGeoDataFile(name string) bool { return name == "geoip.metadb" || name == "geosite.dat" }

func IsRuleSetBlobFile(name string) bool {
	digest, ok := strings.CutSuffix(name, ".mrs")
	return ok && IsSHA256(digest)
}

// SetDigests populates the three §6 content identities from the raw YAML digest
// and the manifest fields. The snapshot ID itself is omitted from its hash.
func (s *RuntimeSnapshot) SetDigests(configSHA256 string) error {
	s.MihomoConfigSHA256 = configSHA256
	geoJSON, err := CanonicalJSON(nonNilMap(s.GeoDataDigests))
	if err != nil {
		return err
	}
	runtimeInput := "hoopa-runtime-input/v1\n" + configSHA256 + "\n" + string(geoJSON)
	if len(s.RuleSetDigests) > 0 {
		rsJSON, err := CanonicalJSON(s.RuleSetDigests)
		if err != nil {
			return err
		}
		runtimeInput += "\n" + string(rsJSON)
	}
	s.RuntimeInputSHA256 = SHA256Hex([]byte(runtimeInput))
	s.SnapshotID = ""
	manifest, err := CanonicalJSON(s)
	if err != nil {
		return err
	}
	s.SnapshotID = SHA256Hex(manifest)[:16]
	return nil
}

type SnapshotBundle struct {
	Manifest     RuntimeSnapshot
	YAML         []byte
	GeoData      map[string][]byte
	RuleSetBlobs map[string][]byte
}

func snapshotSums(config, manifest []byte, geo map[string]string) []byte {
	return snapshotSumsWithRuleSets(config, manifest, geo, nil)
}

func snapshotSumsWithRuleSets(config, manifest []byte, geo, rulesets map[string]string) []byte {
	var sums bytes.Buffer
	fmt.Fprintf(&sums, "%s  mihomo.yaml\n%s  manifest.json\n", SHA256Hex(config), SHA256Hex(manifest))
	digests := make([]string, 0, len(geo))
	for _, digest := range geo {
		digests = append(digests, digest)
	}
	slices.Sort(digests)
	for _, digest := range slices.Compact(digests) {
		fmt.Fprintf(&sums, "%s  ../../%s/%s\n", digest, geoBlobsDir, digest)
	}
	if len(rulesets) > 0 {
		rsDigests := make([]string, 0, len(rulesets))
		for _, digest := range rulesets {
			rsDigests = append(rsDigests, digest)
		}
		slices.Sort(rsDigests)
		for _, digest := range slices.Compact(rsDigests) {
			fmt.Fprintf(&sums, "%s  ../../%s/%s\n", digest, rulesetBlobsDir, digest)
		}
	}
	return sums.Bytes()
}

func verifyManifest(s RuntimeSnapshot, id string, config []byte) error {
	if s.SchemaVersion != SchemaVersion || s.CompilerVersion != CompilerVersionV1 {
		return fmt.Errorf("%w: unsupported manifest version", ErrSnapshotCorrupt)
	}
	recomputed := s
	if err := recomputed.SetDigests(SHA256Hex(config)); err != nil {
		return err
	}
	if recomputed.SnapshotID != id || s.SnapshotID != id ||
		s.MihomoConfigSHA256 != recomputed.MihomoConfigSHA256 || s.RuntimeInputSHA256 != recomputed.RuntimeInputSHA256 {
		return fmt.Errorf("%w: manifest identity mismatch", ErrSnapshotCorrupt)
	}
	for name, digest := range s.GeoDataDigests {
		if !IsGeoDataFile(name) || !IsSHA256(digest) {
			return fmt.Errorf("%w: invalid GeoData reference", ErrSnapshotCorrupt)
		}
	}
	for name, digest := range s.RuleSetDigests {
		if ValidateRouteName(name) != nil || !IsSHA256(digest) {
			return fmt.Errorf("%w: invalid ruleset reference", ErrSnapshotCorrupt)
		}
	}
	return nil
}

func readPrivateFile(root *Root, name string) ([]byte, error) {
	file, err := root.openPinnedFile(name, PrivateFileMode)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

func snapshotReadError(err error) error {
	if errors.Is(err, ErrUnsafeDiagnosticInput) {
		return err
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrValidation) {
		return fmt.Errorf("%w: %v", ErrSnapshotCorrupt, err)
	}
	return err
}

// StageSnapshot verifies pinned blobs and publishes a durable snapshot before
// the caller writes (W1). Runtime writers serialize under the daemon lock.
func StageSnapshot(state *Root, txID string, manifest RuntimeSnapshot, config []byte) error {
	if !isLowerHex(txID, 16) || !isLowerHex(manifest.SnapshotID, 16) {
		return errors.New("invalid snapshot or staging identity")
	}
	if err := verifyManifest(manifest, manifest.SnapshotID, config); err != nil {
		return err
	}
	for _, digest := range manifest.GeoDataDigests {
		if _, err := ReadGeoDataBlob(state, digest); err != nil {
			return err
		}
	}
	for _, digest := range manifest.RuleSetDigests {
		if _, err := ReadRuleSetBlob(state, digest); err != nil {
			return err
		}
	}
	manifestBytes, err := CanonicalJSON(manifest)
	if err != nil {
		return err
	}
	sums := snapshotSumsWithRuleSets(config, manifestBytes, manifest.GeoDataDigests, manifest.RuleSetDigests)
	snapshots, err := state.MkdirAll(snapshotsDir)
	if err != nil {
		return err
	}
	defer snapshots.Close()
	if err := snapshots.verifyDirMode(PrivateDirMode); err != nil {
		return fmt.Errorf("%w: %s", ErrSnapshotCorrupt, err)
	}
	id := manifest.SnapshotID
	existing, err := snapshots.OpenDir(id)
	if err == nil {
		defer existing.Close()
		if _, err := verifySnapshotDir(existing, id, manifestBytes, sums); err != nil {
			return err
		}
		if err := existing.Sync(); err != nil {
			return err
		}
		return snapshots.Sync()
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: open snapshot %s: %s", ErrSnapshotCorrupt, id, err)
	}

	stagingName := ".staging-" + txID
	staging, err := snapshots.CreateDir(stagingName)
	if err != nil {
		return err
	}
	defer staging.Close()
	published := false
	defer func() {
		if !published {
			for _, name := range []string{"mihomo.yaml", "manifest.json", "sha256sums"} {
				_ = staging.RemoveFile(name)
			}
			_ = snapshots.RemoveDir(stagingName)
		}
	}()
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"mihomo.yaml", config},
		{"manifest.json", manifestBytes},
		{"sha256sums", sums},
	} {
		if err := staging.WriteFileAtomic(file.name, file.data, PrivateFileMode); err != nil {
			return err
		}
	}
	if _, err := verifySnapshotDir(staging, id, manifestBytes, sums); err != nil {
		return err
	}
	if err := staging.Sync(); err != nil {
		return err
	}
	err = snapshots.Rename(stagingName, id)
	var unconfirmed *ErrDirSyncUnconfirmed
	published = err == nil || errors.As(err, &unconfirmed)
	return err
}

// ReadSnapshot verifies all immutable files and referenced blobs before use.
func ReadSnapshot(state *Root, id string) (SnapshotBundle, error) {
	bundle, err := readSnapshotFiles(state, id)
	if err != nil {
		return SnapshotBundle{}, err
	}
	bundle.GeoData = make(map[string][]byte, len(bundle.Manifest.GeoDataDigests))
	for name, digest := range bundle.Manifest.GeoDataDigests {
		data, err := ReadGeoDataBlob(state, digest)
		if err != nil {
			return SnapshotBundle{}, err
		}
		bundle.GeoData[name] = data
	}
	if len(bundle.Manifest.RuleSetDigests) > 0 {
		bundle.RuleSetBlobs = make(map[string][]byte, len(bundle.Manifest.RuleSetDigests))
		for _, digest := range bundle.Manifest.RuleSetDigests {
			if _, ok := bundle.RuleSetBlobs[digest]; ok {
				continue
			}
			data, err := ReadRuleSetBlob(state, digest)
			if err != nil {
				return SnapshotBundle{}, err
			}
			bundle.RuleSetBlobs[digest] = data
		}
	}
	return bundle, nil
}

// ReadSnapshotConfig verifies the config against its snapshot identity. It
// leaves GeoData blobs unread for consumers that only need the YAML bytes.
func ReadSnapshotConfig(state *Root, id string) ([]byte, error) {
	bundle, err := readSnapshotFiles(state, id)
	return bundle.YAML, err
}

func readSnapshotFiles(state *Root, id string) (SnapshotBundle, error) {
	if !isLowerHex(id, 16) {
		return SnapshotBundle{}, fmt.Errorf("%w: invalid snapshot identity", ErrSnapshotCorrupt)
	}
	dir, err := state.OpenDir(snapshotsDir + "/" + id)
	if err != nil {
		return SnapshotBundle{}, fmt.Errorf("open snapshot %s: %w", id, snapshotReadError(err))
	}
	defer dir.Close()
	return verifySnapshotDir(dir, id, nil, nil)
}

func verifySnapshotDir(dir *Root, id string, wantManifest, wantSums []byte) (SnapshotBundle, error) {
	// A diagnostic OpenDir already checked for owner-only 0700 or 0500.
	if !dir.diagnostic {
		if err := dir.verifyDirMode(PrivateDirMode); err != nil {
			return SnapshotBundle{}, snapshotReadError(err)
		}
	}
	config, err := readPrivateFile(dir, "mihomo.yaml")
	if err != nil {
		return SnapshotBundle{}, snapshotReadError(err)
	}
	manifestBytes, err := readPrivateFile(dir, "manifest.json")
	if err != nil {
		return SnapshotBundle{}, snapshotReadError(err)
	}
	var manifest RuntimeSnapshot
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return SnapshotBundle{}, fmt.Errorf("%w: malformed manifest", ErrSnapshotCorrupt)
	}
	canonical, err := CanonicalJSON(manifest)
	if err != nil {
		return SnapshotBundle{}, err
	}
	if !bytes.Equal(manifestBytes, canonical) || (wantManifest != nil && !bytes.Equal(manifestBytes, wantManifest)) {
		return SnapshotBundle{}, fmt.Errorf("%w: manifest does not match canonical candidate", ErrSnapshotCorrupt)
	}
	if err := verifyManifest(manifest, id, config); err != nil {
		return SnapshotBundle{}, err
	}
	sums, err := readPrivateFile(dir, "sha256sums")
	if err != nil {
		return SnapshotBundle{}, snapshotReadError(err)
	}
	if !bytes.Equal(sums, snapshotSumsWithRuleSets(config, manifestBytes, manifest.GeoDataDigests, manifest.RuleSetDigests)) ||
		(wantSums != nil && !bytes.Equal(sums, wantSums)) {
		return SnapshotBundle{}, fmt.Errorf("%w: sha256sums mismatch", ErrSnapshotCorrupt)
	}
	return SnapshotBundle{Manifest: manifest, YAML: config}, nil
}

// PinGeoDataBlob persists validated bytes before (W1). A published digest is
// immutable and a mismatched existing file blocks publication.
func PinGeoDataBlob(state *Root, digest string, data []byte) error {
	if !IsSHA256(digest) || SHA256Hex(data) != digest {
		return fmt.Errorf("%w: GeoData digest mismatch", ErrSnapshotCorrupt)
	}
	dir, err := state.MkdirAll(geoBlobsDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.verifyDirMode(PrivateDirMode); err != nil {
		return fmt.Errorf("%w: %s", ErrSnapshotCorrupt, err)
	}
	existing, err := dir.openPinnedFile(digest, PrivateFileMode)
	if errors.Is(err, fs.ErrNotExist) {
		return dir.WriteFileAtomic(digest, data, PrivateFileMode)
	}
	if err != nil {
		return fmt.Errorf("%w: %s", ErrSnapshotCorrupt, err)
	}
	defer existing.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, existing); err != nil {
		return err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != digest {
		return fmt.Errorf("%w: pinned GeoData digest mismatch", ErrSnapshotCorrupt)
	}
	if err := existing.Sync(); err != nil {
		return err
	}
	return dir.Sync()
}

func ReadGeoDataBlob(state *Root, digest string) ([]byte, error) {
	if !IsSHA256(digest) {
		return nil, fmt.Errorf("%w: invalid GeoData digest", ErrSnapshotCorrupt)
	}
	data, err := readPrivateFile(state, geoBlobsDir+"/"+digest)
	if err != nil {
		return nil, snapshotReadError(err)
	}
	if SHA256Hex(data) != digest {
		return nil, fmt.Errorf("%w: pinned GeoData digest mismatch", ErrSnapshotCorrupt)
	}
	return data, nil
}

// PinRuleSetBlob persists validated binary .mrs bytes before (W1) under state/ruleset-blobs/.
func PinRuleSetBlob(state *Root, digest string, data []byte) error {
	if !IsSHA256(digest) || SHA256Hex(data) != digest {
		return fmt.Errorf("%w: ruleset digest mismatch", ErrSnapshotCorrupt)
	}
	dir, err := state.MkdirAll(rulesetBlobsDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.verifyDirMode(PrivateDirMode); err != nil {
		return fmt.Errorf("%w: %s", ErrSnapshotCorrupt, err)
	}
	existing, err := dir.openPinnedFile(digest, PrivateFileMode)
	if errors.Is(err, fs.ErrNotExist) {
		return dir.WriteFileAtomic(digest, data, PrivateFileMode)
	}
	if err != nil {
		return fmt.Errorf("%w: %s", ErrSnapshotCorrupt, err)
	}
	defer existing.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, existing); err != nil {
		return err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != digest {
		return fmt.Errorf("%w: pinned ruleset digest mismatch", ErrSnapshotCorrupt)
	}
	if err := existing.Sync(); err != nil {
		return err
	}
	return dir.Sync()
}

func ReadRuleSetBlob(state *Root, digest string) ([]byte, error) {
	if !IsSHA256(digest) {
		return nil, fmt.Errorf("%w: invalid ruleset digest", ErrSnapshotCorrupt)
	}
	data, err := readPrivateFile(state, rulesetBlobsDir+"/"+digest)
	if err != nil {
		return nil, snapshotReadError(err)
	}
	if SHA256Hex(data) != digest {
		return nil, fmt.Errorf("%w: pinned ruleset digest mismatch", ErrSnapshotCorrupt)
	}
	return data, nil
}

func NewCoreSecret() (string, error) {
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(token[:]), nil
}

func ReadCoreSecret(state *Root) (string, error) {
	data, err := readPrivateFile(state, CoreSecretFile)
	if err != nil {
		return "", err
	}
	token := string(data)
	if !isLowerHex(token, 64) {
		return "", errors.New("invalid core.secret contents")
	}
	return token, nil
}

// EnsureCoreSecret uses the caller's in-memory candidate secret on first live
// publication, or generates one if proposed is empty. The caller serializes
// this with other runtime writes. ReadCoreSecret is the read-only entry point.
func EnsureCoreSecret(state *Root, proposed string) (string, error) {
	token, err := ReadCoreSecret(state)
	switch {
	case err == nil:
		if proposed != "" && proposed != token {
			return "", errors.New("core.secret differs from candidate")
		}
		return token, nil
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	if proposed == "" {
		proposed, err = NewCoreSecret()
		if err != nil {
			return "", err
		}
	}
	if !isLowerHex(proposed, 64) {
		return "", errors.New("invalid proposed core secret")
	}
	if err := state.WriteFileAtomic(CoreSecretFile, []byte(proposed), PrivateFileMode); err != nil {
		return "", err
	}
	return proposed, nil
}

func WriteApplyTransaction(state *Root, tx ApplyTransaction) error {
	if !isLowerHex(tx.TxID, 16) {
		return errors.New("invalid apply transaction identity")
	}
	prior, err := ReadApplyTransaction(state)
	if err != nil {
		return err
	}
	if prior != nil && prior.TxID == tx.TxID && prior.PriorCoreRunning != tx.PriorCoreRunning {
		return errors.New("cannot change prior_core_running within an apply transaction")
	}
	return state.WriteJSONAtomic(ApplyTxFile, tx)
}

func WriteApplyLastRecord(state *Root, record ApplyLastRecord) error {
	return state.WriteJSONAtomic(ApplyLastFile, record)
}

func ReadApplyLastRecord(state *Root) (*ApplyLastRecord, error) {
	var record ApplyLastRecord
	if err := state.ReadJSON(ApplyLastFile, &record); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return &record, nil
}

func RemoveApplyTransaction(state *Root) error {
	err := state.RemoveFile(ApplyTxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return state.Sync()
	}
	return err
}

// WriteRuntimeState is the single publication point. The caller holds the
// runtime writer lock and has persisted the pending receipt for a transaction
// commit. A passive update passes an empty txID and leaves receipts untouched.
func WriteRuntimeState(state *Root, next RuntimeState, txID string) (RuntimeState, error) {
	if !filepath.IsAbs(next.ConfigDir) || filepath.Clean(next.ConfigDir) != next.ConfigDir {
		return RuntimeState{}, invalidf("state.json requires a canonical config_dir")
	}
	previous, err := ReadRuntimeState(state, next.ConfigDir)
	if err != nil {
		return RuntimeState{}, err
	}
	if previous.Generation == math.MaxUint64 {
		return RuntimeState{}, errors.New("runtime generation exhausted")
	}
	next.Generation = previous.Generation + 1
	next.CommittedTxID = previous.CommittedTxID
	tx, err := ReadApplyTransaction(state)
	if err != nil {
		return RuntimeState{}, err
	}
	if txID != "" {
		if tx == nil || tx.TxID != txID || tx.PendingLastRecord == nil ||
			(tx.State != "committing" && tx.State != "isolation_unverified") ||
			tx.PendingLastRecord.TxID != txID || tx.PendingLastRecord.Generation != next.Generation ||
			tx.PendingLastRecord.Operation != tx.Operation || tx.PendingLastRecord.SnapshotID != next.ActiveSnapshotID ||
			previous.CommittedTxID == txID {
			return RuntimeState{}, errors.New("runtime commit requires its pending apply record")
		}
		next.CommittedTxID = txID
	} else if tx != nil {
		return RuntimeState{}, errors.New("passive runtime update requires a settled transaction")
	}
	next.Routes = nonNilMap(next.Routes)
	if err := next.validatePublished(); err != nil {
		return RuntimeState{}, err
	}
	if err := state.WriteJSONAtomic(RuntimeStateFile, next); err != nil {
		var unconfirmed *ErrDirSyncUnconfirmed
		if !errors.As(err, &unconfirmed) {
			return RuntimeState{}, err
		}
		return next, err
	}
	return next, nil
}
