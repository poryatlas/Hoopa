package store

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestRingCommitDurabilityAndRecovery(t *testing.T) {
	paths, err := ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.Close()
	state := daemon.Root()
	disk, err := InitializeRingState(state)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := lock.CommitStateOwner(daemon); err != nil {
		t.Fatal(err)
	}
	read := func(rev uint64) RingCommit {
		t.Helper()
		got, err := LoadRingCommit(state)
		if err != nil || got.Revision != rev {
			t.Fatalf("want %d got %+v: %v", rev, got, err)
		}
		return got
	}
	read(0)
	cfg := mustRingConfig(t, "mode: inbound-only\ninbound: {services: {web: {protocol: https, port: 443, target: '127.0.0.1:3773', allow_peers: [sensitive]}}}")
	first := NewRingCommit(cfg, "", "")
	if _, err := lock.CommitRingConfig(daemon, first, 0, ""); err != nil {
		t.Fatal(err)
	}
	if read(1).Digest != RingConfigDigest(cfg) {
		t.Fatal("wrong digest")
	}
	raw, err := state.ReadFile("ring/" + ringCommitFile)
	if err != nil || bytes.Contains(raw, []byte("sensitive")) || bytes.Contains(raw, []byte("127.0.0.1:3773")) {
		t.Fatalf("commit leaked configuration or unreadable: %v", err)
	}
	for _, rev := range []uint64{0, math.MaxUint64} {
		if _, err := lock.CommitRingConfig(daemon, first, rev, ""); !errors.Is(err, ErrRingStateUnsafe) {
			t.Fatalf("invalid previous revision %d: %v", rev, err)
		}
	}
	delete(cfg.Inbound.Services, "web")
	second := NewRingCommit(cfg, SHA256Hex([]byte("core inputs")), "")
	if second.BaseDigest != first.BaseDigest || second.Digest == first.Digest {
		t.Fatal("service-only digest mismatch")
	}
	const id = "1234567890abcdef"
	if _, err := lock.CommitRingConfig(daemon, second, 1, id); err != nil {
		t.Fatal(err)
	}
	read(1)
	tx := ApplyTransaction{Operation: "apply", TxID: id, State: "committing", CandidateSnapshotID: "a", PendingLastRecord: &ApplyLastRecord{TxID: id, Outcome: "applied", SnapshotID: "a", Generation: 2}}
	if err := FinalizeRingCommit(state, tx); err == nil {
		t.Fatal("promoted a stage without a committed runtime")
	}
	read(1)
	rt := RuntimeState{ConfigDir: paths.ConfigDir, CoreHealth: "healthy", Generation: 2, CommittedTxID: id, ActiveSnapshotID: "a"}
	if err := state.WriteJSONAtomic(RuntimeStateFile, rt); err != nil {
		t.Fatal(err)
	}
	tx.PendingLastRecord.Outcome = "rolled_back"
	if err := FinalizeRingCommit(state, tx); err != nil {
		t.Fatal(err)
	}
	read(1)
	tx.PendingLastRecord.Outcome = "applied"
	tx.PendingLastRecord.TxID = "fedcba0987654321"
	if err := FinalizeRingCommit(state, tx); !errors.Is(err, ErrRingStateUnsafe) {
		t.Fatalf("promoted an unrelated receipt: %v", err)
	}
	read(1)
	tx.PendingLastRecord.TxID = id
	for range 2 {
		if err := FinalizeRingCommit(state, tx); err != nil {
			t.Fatal(err)
		}
		if read(2).Digest != second.Digest {
			t.Fatal("did not publish the durable transaction")
		}
	}
	file := filepath.Join(paths.StateDir, "ring", ringCommitFile)
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRingCommit(state); err == nil {
		t.Fatal("read public evidence")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRingCommit(state); !errors.Is(err, ErrRingStateUnsafe) {
		t.Fatalf("malformed record accepted: %v", err)
	}
}
