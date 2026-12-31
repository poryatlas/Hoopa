package store

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func snapshotTestRoot(t *testing.T) (*Root, string) {
	t.Helper()
	dir := filepath.Join(canonicalTempDir(t), "state")
	root, err := OpenRoot(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, dir
}

func snapshotTestManifest(t *testing.T, config []byte, geodata map[string]string) RuntimeSnapshot {
	t.Helper()
	manifest := RuntimeSnapshot{
		SchemaVersion: SchemaVersion, CompilerVersion: CompilerVersionV1,
		ControllerListen: "127.0.0.1:19090", GeoDataDigests: geodata,
	}
	if err := manifest.SetDigests(SHA256Hex(config)); err != nil {
		t.Fatal(err)
	}
	return manifest
}

func TestUnitStoreSnapshotABAAndCorruption(t *testing.T) {
	root, dir := snapshotTestRoot(t)
	yamlA, yamlB := []byte("rules: ['MATCH,DIRECT']\n"), []byte("rules: ['MATCH,REJECT']\n")
	a, b := snapshotTestManifest(t, yamlA, nil), snapshotTestManifest(t, yamlB, nil)
	if err := StageSnapshot(root, strings.Repeat("a", 16), a, yamlA); err != nil {
		t.Fatal(err)
	}
	path := snapshotsDir + "/" + a.SnapshotID
	info, err := os.Stat(filepath.Join(dir, path))
	if err != nil || info.Mode().Perm() != PrivateDirMode {
		t.Fatalf("unexpected snapshot directory mode: %v %v", info, err)
	}
	if err := StageSnapshot(root, strings.Repeat("b", 16), b, yamlB); err != nil {
		t.Fatal(err)
	}
	if err := StageSnapshot(root, strings.Repeat("c", 16), a, yamlA); err != nil {
		t.Fatal(err)
	}
	again, err := os.Stat(filepath.Join(dir, path))
	if err != nil || !os.SameFile(info, again) {
		t.Fatalf("A→B→A did not reuse the original snapshot directory: %v", err)
	}
	bundle, err := ReadSnapshot(root, a.SnapshotID)
	if err != nil || !bytes.Equal(bundle.YAML, yamlA) || bundle.Manifest.SnapshotID != a.SnapshotID {
		t.Fatalf("verified snapshot mismatch: %v", err)
	}
	for _, leaf := range []string{"mihomo.yaml", "manifest.json", "sha256sums"} {
		t.Run(leaf, func(t *testing.T) {
			name := path + "/" + leaf
			original, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFileAtomic(name, append(bytes.Clone(original), 'x'), PrivateFileMode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.WriteFileAtomic(name, original, PrivateFileMode); err != nil {
					t.Error(err)
				}
			})
			err = StageSnapshot(root, strings.Repeat("d", 16), a, yamlA)
			if !errors.Is(err, ErrSnapshotCorrupt) || errors.Is(err, ErrValidation) {
				t.Fatalf("tampered existing snapshot must fail with an internal error: %v", err)
			}
			if _, err := ReadSnapshot(root, a.SnapshotID); !errors.Is(err, ErrSnapshotCorrupt) {
				t.Fatalf("read tampered snapshot: %v", err)
			}
			contents, err := os.ReadDir(filepath.Join(dir, snapshotsDir))
			if err != nil || len(contents) != 2 {
				t.Fatalf("pre-W1 corruption created a staging directory or removed snapshots: %v %v", contents, err)
			}
		})
	}
	if tx, err := ReadApplyTransaction(root); err != nil || tx != nil {
		t.Fatalf("snapshot IO touched WAL: %v %v", tx, err)
	}
}

func TestUnitStoreGeoDataPinning(t *testing.T) {
	root, dir := snapshotTestRoot(t)
	data := []byte("bytes from validated GeoSite")
	digest := SHA256Hex(data)
	if err := PinGeoDataBlob(root, digest, data); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, geoBlobsDir, digest)
	original, err := os.Stat(path)
	if err != nil || original.Mode().Perm() != PrivateFileMode {
		t.Fatalf("unexpected GeoData blob mode: %v %v", original, err)
	}
	if err := PinGeoDataBlob(root, digest, data); err != nil {
		t.Fatal(err)
	}
	reused, err := os.Stat(path)
	if err != nil || !os.SameFile(original, reused) {
		t.Fatalf("pin did not reuse the immutable GeoData blob: %v", err)
	}

	config := []byte("rules: ['GEOSITE,cn,DIRECT']\n")
	manifest := snapshotTestManifest(t, config, map[string]string{"geosite.dat": digest})
	if err := StageSnapshot(root, strings.Repeat("a", 16), manifest, config); err != nil {
		t.Fatal(err)
	}
	bundle, err := ReadSnapshot(root, manifest.SnapshotID)
	if err != nil || !bytes.Equal(bundle.GeoData["geosite.dat"], data) {
		t.Fatalf("snapshot did not reference pinned GeoData: %v", err)
	}

	if err := root.WriteFileAtomic(geoBlobsDir+"/"+digest, []byte("tampered bytes"), PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if err := PinGeoDataBlob(root, digest, data); !errors.Is(err, ErrSnapshotCorrupt) {
		t.Fatalf("tampered blob pin: %v", err)
	}
	if err := StageSnapshot(root, strings.Repeat("b", 16), manifest, config); !errors.Is(err, ErrSnapshotCorrupt) {
		t.Fatalf("reused snapshot with tampered pinned GeoData: %v", err)
	}
}

func TestUnitStoreCoreSecretAndRuntimeCommit(t *testing.T) {
	root, dir := snapshotTestRoot(t)
	if _, err := ReadCoreSecret(root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cold secret read: %v", err)
	}
	token, err := NewCoreSecret()
	if err != nil || !IsSHA256(token) {
		t.Fatalf("invalid token generation: %v", err)
	}
	if loaded, err := EnsureCoreSecret(root, token); err != nil || loaded != token {
		t.Fatalf("pin proposed core secret: %v", err)
	}
	if loaded, err := EnsureCoreSecret(root, ""); err != nil || loaded != token {
		t.Fatalf("existing core secret: %v", err)
	}
	if info, err := os.Stat(filepath.Join(dir, CoreSecretFile)); err != nil || info.Mode().Perm() != PrivateFileMode {
		t.Fatalf("core secret must be private: %v", err)
	}

	txID := strings.Repeat("a", 16)
	next := RuntimeState{ConfigDir: t.TempDir(), CoreHealth: "stopped"}
	if _, err := WriteRuntimeState(root, next, txID); err == nil {
		t.Fatal("committed state without the WAL or pending receipt")
	}
	tx := ApplyTransaction{TxID: txID, Operation: "apply", ExecMode: "start", State: "applying"}
	if err := WriteApplyTransaction(root, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteRuntimeState(root, next, ""); err == nil {
		t.Fatal("passively updated state while a WAL was present")
	}
	inconsistent := tx
	inconsistent.PriorCoreRunning = true
	if err := WriteApplyTransaction(root, inconsistent); err == nil {
		t.Fatal("changed prior_core_running in the same transaction")
	}
	tx.State = "committing"
	tx.PendingLastRecord = &ApplyLastRecord{TxID: txID, Operation: "apply", Outcome: "applied", Generation: 1}
	if err := WriteApplyTransaction(root, tx); err != nil {
		t.Fatal(err)
	}

	// A visible (W2) with a failed parent sync returns the published generation
	// and leaves the WAL available for startup finalization.
	root.syncDir = func(int) error { return unix.EIO }
	committed, err := WriteRuntimeState(root, next, txID)
	root.syncDir = unix.Fsync
	var unconfirmed *ErrDirSyncUnconfirmed
	if !errors.As(err, &unconfirmed) || committed.Generation != 1 || committed.CommittedTxID != txID {
		t.Fatalf("unexpected state after uncertain W2 sync: %+v %v", committed, err)
	}
	if tx, err := ReadApplyTransaction(root); err != nil || tx == nil || tx.PendingLastRecord == nil {
		t.Fatalf("WAL missing after uncertain W2: %v %v", tx, err)
	}
	if record, err := ReadApplyLastRecord(root); err != nil || record != nil {
		t.Fatalf("W2 also wrote the apply receipt: %v %v", record, err)
	}
	if err := root.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := WriteApplyLastRecord(root, *tx.PendingLastRecord); err != nil {
		t.Fatal(err)
	}
	if err := RemoveApplyTransaction(root); err != nil {
		t.Fatal(err)
	}
	if err := RemoveApplyTransaction(root); err != nil {
		t.Fatalf("repeat removal: %v", err)
	}
	receipt, err := root.ReadFile(ApplyLastFile)
	if err != nil {
		t.Fatal(err)
	}
	committed.CoreHealth = "degraded"
	updated, err := WriteRuntimeState(root, committed, "")
	if err != nil || updated.Generation != 2 || updated.CommittedTxID != txID {
		t.Fatalf("passive update changes transaction identity or lost generation: %+v %v", updated, err)
	}
	after, err := root.ReadFile(ApplyLastFile)
	if err != nil || !bytes.Equal(after, receipt) {
		t.Fatalf("passive update rewrote apply-last: %v", err)
	}
}
