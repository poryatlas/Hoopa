package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"reflect"
)

const (
	ringCommitFile  = "config_commit.json"
	ringCommitStage = "config_commit.pending.json"
)

type pendingRingCommit struct {
	TxID string     `json:"tx_id"`
	Next RingCommit `json:"next"`
}

// RingCommit is evidence of a completed publication, never a grant. Keep
// digests, not a second copy of the declaration or the node identity.
type RingCommit struct {
	Version          uint64            `json:"version"`
	Revision         uint64            `json:"revision"`
	Digest           string            `json:"digest"`
	BaseDigest       string            `json:"base_digest"`
	Services         map[string]string `json:"services"`
	CoreInputsDigest string            `json:"core_inputs_digest"`
	BindingDigest    string            `json:"binding_digest"`
}

// RingConfigDigest hashes the normalized declaration as read from ring.yaml,
// before the compiler fills in any enrollment-specific MagicDNS suffix.
// In particular nil and empty source layers must remain distinguishable.
func RingConfigDigest(c RingConfiguration) string {
	raw, _ := CanonicalJSON(c)
	return SHA256Hex(raw)
}

// RingServiceDigestV1 is the legacy v1 consent digest that includes the full
// schedule (including schedule.max_session).
func RingServiceDigestV1(c RingConfiguration, name string) string {
	s, ok := c.Inbound.Services[name]
	if !ok {
		return ""
	}
	raw, _ := json.Marshal([]any{name, s, c.Node, c.Inbound.RingSources, c.Inbound.MaxTTL, c.Inbound.Enabled, c.Schedule})
	return SHA256Hex(raw)
}

// RingServiceDigestV2 is the v2 consent digest of one service. It excludes
// schedule.max_session so bounded-session ceiling edits do not invalidate
// existing v2 service approvals, while RingConfigDigest still includes it.
func RingServiceDigestV2(c RingConfiguration, name string) string {
	s, ok := c.Inbound.Services[name]
	if !ok {
		return ""
	}
	sched := c.Schedule
	sched.MaxSession = 0
	raw, _ := json.Marshal([]any{name, s, c.Node, c.Inbound.RingSources, c.Inbound.MaxTTL, c.Inbound.Enabled, sched})
	return SHA256Hex(raw)
}

// RingServiceDigest is the consent scope of one service for new plans and
// commits. Unrelated edits change the publication digest but do not invalidate
// this approval.
func RingServiceDigest(c RingConfiguration, name string) string {
	return RingServiceDigestV2(c, name)
}

func NewRingCommit(c RingConfiguration, coreInputs, binding string) RingCommit {
	commit := RingCommit{
		Version: 1, Digest: RingConfigDigest(c), Services: make(map[string]string, len(c.Inbound.Services)),
		CoreInputsDigest: coreInputs, BindingDigest: binding,
	}
	for name := range c.Inbound.Services {
		commit.Services[name] = RingServiceDigest(c, name)
	}
	c.Inbound.Services = nil
	commit.BaseDigest = RingConfigDigest(c)
	return commit
}

func (c RingCommit) valid() bool {
	if c.Version != 1 || c.Revision == 0 || !IsSHA256(c.Digest) || !IsSHA256(c.BaseDigest) ||
		c.Services == nil || len(c.Services) > 64 ||
		(c.CoreInputsDigest != "" && !IsSHA256(c.CoreInputsDigest)) ||
		(c.BindingDigest != "" && !IsSHA256(c.BindingDigest)) {
		return false
	}
	for name, digest := range c.Services {
		if !ringName.MatchString(name) || !IsSHA256(digest) {
			return false
		}
	}
	return true
}

// LoadRingCommit returns the zero revision for legacy homes and first use.
// A malformed or unreadable record must not be treated as a fresh home.
func LoadRingCommit(state *Root) (RingCommit, error) {
	dir, err := state.OpenDir("ring")
	if errors.Is(err, fs.ErrNotExist) {
		return RingCommit{}, nil
	}
	if err != nil {
		return RingCommit{}, err
	}
	defer dir.Close()
	return readRingCommit(dir)
}

func readRingCommit(dir *Root) (RingCommit, error) {
	if err := dir.verifyDirMode(PrivateDirMode); err != nil {
		return RingCommit{}, err
	}
	var c RingCommit
	err := (&RingStateStore{root: dir}).readRecord(ringRecord{ringCommitFile, &c})
	if errors.Is(err, fs.ErrNotExist) {
		return RingCommit{}, nil
	}
	if err != nil || !c.valid() {
		return RingCommit{}, errors.Join(ErrRingStateUnsafe, err)
	}
	return c, nil
}

// CommitRingConfig requires the daemon's configuration writer lock. Recheck
// the revision against the pinned directory immediately before replacement.
func (l *ConfigLock) CommitRingConfig(daemon *DaemonLock, next RingCommit, expected uint64, txID string) (RingCommit, error) {
	if !l.Exclusive() || daemon == nil || daemon.file == nil || daemon.paths != l.paths || expected == math.MaxUint64 {
		return RingCommit{}, ErrRingStateUnsafe
	}
	dir, err := daemon.root.OpenDir("ring")
	if err != nil {
		return RingCommit{}, err
	}
	defer dir.Close()
	prior, err := readRingCommit(dir)
	if err != nil {
		return RingCommit{}, err
	}
	next.Revision = expected + 1
	if prior.Revision != expected || !next.valid() {
		return RingCommit{}, ErrRingStateUnsafe
	}
	record := ringRecord{ringCommitFile, &next}
	if txID != "" {
		if !isLowerHex(txID, 16) {
			return RingCommit{}, ErrRingStateUnsafe
		}
		// Only the matching, successful W2 commit may publish this stage.
		record = ringRecord{ringCommitStage, pendingRingCommit{txID, next}}
	}
	if err := (&RingStateStore{root: dir}).write(record); err != nil {
		return RingCommit{}, err
	}
	return next, nil
}

// FinalizeRingCommit runs under the daemon writer lock after durable W2 and
// before its receipt. An uncommitted or rolled-back WAL cannot promote a stage.
// The operation is idempotent across crashes after either atomic replacement.
func FinalizeRingCommit(state *Root, tx ApplyTransaction) error {
	receipt := tx.PendingLastRecord
	if receipt == nil || tx.State != "committing" || receipt.Outcome != "applied" || receipt.Error != nil ||
		(tx.Operation != "apply" && tx.Operation != "core_start") {
		return nil
	}
	dir, err := state.OpenDir("ring")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	disk := &RingStateStore{root: dir}
	var stage pendingRingCommit
	err = disk.readRecord(ringRecord{ringCommitStage, &stage})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !stage.Next.valid() {
		return errors.Join(ErrRingStateUnsafe, err)
	}
	if stage.TxID != tx.TxID {
		return nil
	}
	current, _, err := readRuntimeState(state)
	if err != nil || receipt.TxID != tx.TxID || receipt.SnapshotID != tx.CandidateSnapshotID ||
		current.CommittedTxID != tx.TxID || current.CoreHealth != "healthy" ||
		current.ActiveSnapshotID != receipt.SnapshotID || current.Generation != receipt.Generation {
		return errors.Join(ErrRingStateUnsafe, err)
	}
	prior, err := readRingCommit(dir)
	if err != nil {
		return err
	}
	if prior.Revision+1 == stage.Next.Revision {
		if err := disk.write(ringRecord{ringCommitFile, &stage.Next}); err != nil {
			return err
		}
	} else if !reflect.DeepEqual(prior, stage.Next) {
		return ErrRingStateUnsafe
	} else if err := dir.Sync(); err != nil {
		return err
	}
	return dir.RemoveFile(ringCommitStage)
}
