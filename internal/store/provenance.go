package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

const (
	ProvenanceDir    = "provenance"
	PendingEventsDir = "pending-events"
)

type ProvenanceSubscription struct {
	Name           string   `json:"name"`
	RegistrationID string   `json:"registration_id"`
	PayloadSHA256  string   `json:"payload_sha256"`
	AllNodes       []string `json:"all_nodes"`
}

type ProvenanceRoute struct {
	Name               string   `json:"name"`
	Type               string   `json:"type"`
	EmptyRejected      bool     `json:"empty_rejected"`
	EligibleCandidates []string `json:"eligible_candidates"`
}

type ProvenancePool struct {
	Name               string   `json:"name"`
	Kind               string   `json:"kind"`
	EmptyRejected      bool     `json:"empty_rejected"`
	EligibleCandidates []string `json:"eligible_candidates"`
}

// PublicationProvenance captures content-addressed subscription registration
// and route-candidate provenance independently of v0.1's content-only snapshot_id.
type PublicationProvenance struct {
	SchemaVersion string                   `json:"schema_version"`
	SnapshotID    string                   `json:"snapshot_id"`
	Subscriptions []ProvenanceSubscription `json:"subscriptions"`
	Routes        []ProvenanceRoute        `json:"routes"`
	Pools         []ProvenancePool         `json:"pools,omitempty"`
}

func (p PublicationProvenance) Canonical() (PublicationProvenance, []byte, string, error) {
	norm := PublicationProvenance{
		SchemaVersion: p.SchemaVersion,
		SnapshotID:    p.SnapshotID,
		Subscriptions: make([]ProvenanceSubscription, len(p.Subscriptions)),
		Routes:        make([]ProvenanceRoute, len(p.Routes)),
	}
	if norm.SchemaVersion == "" {
		norm.SchemaVersion = SchemaVersion
	}
	for i, s := range p.Subscriptions {
		norm.Subscriptions[i] = ProvenanceSubscription{
			Name:           s.Name,
			RegistrationID: s.RegistrationID,
			PayloadSHA256:  s.PayloadSHA256,
			AllNodes:       slices.Clone(nonNilSlice(s.AllNodes)),
		}
	}
	slices.SortFunc(norm.Subscriptions, func(a, b ProvenanceSubscription) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.RegistrationID, b.RegistrationID)
	})
	for i, r := range p.Routes {
		norm.Routes[i] = ProvenanceRoute{
			Name:               r.Name,
			Type:               r.Type,
			EmptyRejected:      r.EmptyRejected,
			EligibleCandidates: slices.Clone(nonNilSlice(r.EligibleCandidates)),
		}
	}
	slices.SortFunc(norm.Routes, func(a, b ProvenanceRoute) int {
		return strings.Compare(a.Name, b.Name)
	})
	if len(p.Pools) > 0 {
		norm.Pools = make([]ProvenancePool, len(p.Pools))
		for i, pool := range p.Pools {
			norm.Pools[i] = ProvenancePool{
				Name:               pool.Name,
				Kind:               pool.Kind,
				EmptyRejected:      pool.EmptyRejected,
				EligibleCandidates: slices.Clone(nonNilSlice(pool.EligibleCandidates)),
			}
		}
		slices.SortFunc(norm.Pools, func(a, b ProvenancePool) int {
			return strings.Compare(a.Name, b.Name)
		})
	}
	raw, err := CanonicalJSON(norm)
	if err != nil {
		return PublicationProvenance{}, nil, "", err
	}
	return norm, raw, SHA256Hex(raw), nil
}

// StageProvenance writes immutable <state>/provenance/<provenance_id>.json (0600)
// and syncs file + directory. Existing files are verified against their digest.
func StageProvenance(state *Root, prov PublicationProvenance) (string, error) {
	_, raw, id, err := prov.Canonical()
	if err != nil {
		return "", err
	}
	dir, err := state.MkdirAll(ProvenanceDir)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if err := dir.verifyDirMode(PrivateDirMode); err != nil {
		return "", err
	}
	name := id + ".json"
	existing, err := dir.openPinnedFile(name, PrivateFileMode)
	if errors.Is(err, fs.ErrNotExist) {
		if err := dir.WriteFileAtomic(name, raw, PrivateFileMode); err != nil {
			return "", err
		}
		return id, nil
	}
	if err != nil {
		return "", err
	}
	defer existing.Close()
	h := sha256.New()
	if _, err := io.Copy(h, existing); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != id {
		return "", fmt.Errorf("%w: provenance digest mismatch for %s", ErrSnapshotCorrupt, id)
	}
	if err := existing.Sync(); err != nil {
		return "", err
	}
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return id, nil
}

func ReadProvenance(state *Root, provenanceID string) (PublicationProvenance, error) {
	if !IsSHA256(provenanceID) {
		return PublicationProvenance{}, fmt.Errorf("%w: invalid provenance id", ErrSnapshotCorrupt)
	}
	data, err := readPrivateFile(state, ProvenanceDir+"/"+provenanceID+".json")
	if err != nil {
		return PublicationProvenance{}, err
	}
	if SHA256Hex(data) != provenanceID {
		return PublicationProvenance{}, fmt.Errorf("%w: provenance content digest mismatch", ErrSnapshotCorrupt)
	}
	var prov PublicationProvenance
	if err := json.Unmarshal(data, &prov); err != nil {
		return PublicationProvenance{}, fmt.Errorf("%w: malformed provenance json", ErrSnapshotCorrupt)
	}
	prov.Subscriptions = nonNilSlice(prov.Subscriptions)
	prov.Routes = nonNilSlice(prov.Routes)
	return prov, nil
}

type PendingPubEvent struct {
	SchemaVersion   string    `json:"schema_version"`
	TxID            string    `json:"tx_id"`
	Operation       string    `json:"operation"`
	Generation      uint64    `json:"generation"`
	SnapshotID      string    `json:"snapshot_id"`
	ProvenanceID    string    `json:"provenance_id"`
	ProvenanceKnown bool      `json:"provenance_known"`
	PublishedAt     time.Time `json:"published_at"`
}

type PendingRollbackEvent struct {
	SchemaVersion      string     `json:"schema_version"`
	TxID               string     `json:"tx_id"`
	Operation          string     `json:"operation"`
	Outcome            string     `json:"outcome"`
	RecoveredOnStartup bool       `json:"recovered_on_startup"`
	Generation         uint64     `json:"generation"`
	SnapshotID         string     `json:"snapshot_id"`
	PreviousSnapshotID string     `json:"previous_snapshot_id"`
	CompletedAt        time.Time  `json:"completed_at"`
	Error              *ErrorInfo `json:"error,omitempty"`
}

// PendingStopEvent records the confirmed stop of a specific core process.
type PendingStopEvent struct {
	SchemaVersion string `json:"schema_version"`
	TxID          string `json:"tx_id"`
	BootID        string `json:"boot_id"`
	PID           int    `json:"pid"`
	Starttime     uint64 `json:"starttime"`
	StoppedAt     string `json:"stopped_at"`
}

func WritePendingPubEvent(state *Root, ev PendingPubEvent) error {
	if !isLowerHex(ev.TxID, 16) {
		return invalidf("invalid pending publication tx_id")
	}
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = SchemaVersion
	}
	ev.PublishedAt = ev.PublishedAt.UTC()
	dir, err := state.MkdirAll(PendingEventsDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.WriteJSONAtomic("pub-"+ev.TxID+".json", ev)
}

func WritePendingRollbackEvent(state *Root, ev PendingRollbackEvent) error {
	if !isLowerHex(ev.TxID, 16) {
		return invalidf("invalid pending rollback tx_id")
	}
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = SchemaVersion
	}
	ev.CompletedAt = ev.CompletedAt.UTC()
	if ev.Error != nil {
		clean := *ev.Error
		clean.Message = Redact(clean.Message)
		ev.Error = &clean
	}
	dir, err := state.MkdirAll(PendingEventsDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.WriteJSONAtomic("rollback-"+ev.TxID+".json", ev)
}

// WritePendingStopEvent durably records a confirmed core stop for replay.
func WritePendingStopEvent(state *Root, ev PendingStopEvent) error {
	if err := ev.normalize(); err != nil {
		return err
	}
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = SchemaVersion
	}
	dir, err := state.MkdirAll(PendingEventsDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.WriteJSONAtomic("stop-"+ev.TxID+".json", ev); err != nil {
		return err
	}
	// Confirm the parent entry even if a previous mkdir returned a sync error.
	return state.syncAfterChange()
}

func (ev *PendingStopEvent) normalize() error {
	if !isLowerHex(ev.TxID, 16) {
		return invalidf("invalid pending stop tx_id")
	}
	if ev.BootID == "" || ev.PID <= 0 || ev.Starttime == 0 {
		return invalidf("invalid pending stop core identity")
	}
	stoppedAt, err := time.Parse(time.RFC3339Nano, ev.StoppedAt)
	if err != nil || stoppedAt.IsZero() {
		return invalidf("invalid pending stop stopped_at")
	}
	ev.StoppedAt = stoppedAt.UTC().Format(time.RFC3339Nano)
	return nil
}

// ListPendingStopEvents reads confirmed stops in transaction ID order.
func ListPendingStopEvents(state *Root) ([]PendingStopEvent, error) {
	names, err := ListPendingEvents(state, "stop-")
	if err != nil || len(names) == 0 {
		return nil, err
	}
	events := make([]PendingStopEvent, 0, len(names))
	for _, name := range names {
		var ev PendingStopEvent
		if err := state.ReadJSON(PendingEventsDir+"/"+name, &ev); err != nil {
			return nil, err
		}
		if err := ev.normalize(); err != nil {
			return nil, err
		}
		if name != "stop-"+ev.TxID+".json" {
			return nil, invalidf("pending stop tx_id does not match filename")
		}
		events = append(events, ev)
	}
	return events, nil
}

// RemovePendingStopEvent clears the handoff once the stop has been replayed.
func RemovePendingStopEvent(state *Root, txID string) error {
	if !isLowerHex(txID, 16) {
		return invalidf("invalid pending stop tx_id")
	}
	return RemovePendingEvent(state, "stop-"+txID+".json")
}

func ListPendingEvents(state *Root, prefix string) ([]string, error) {
	names, err := state.ReadDirNames(PendingEventsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".json") {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

func ReadPendingPubEvent(state *Root, name string) (PendingPubEvent, error) {
	var ev PendingPubEvent
	err := state.ReadJSON(PendingEventsDir+"/"+name, &ev)
	return ev, err
}

func ReadPendingRollbackEvent(state *Root, name string) (PendingRollbackEvent, error) {
	var ev PendingRollbackEvent
	err := state.ReadJSON(PendingEventsDir+"/"+name, &ev)
	return ev, err
}

func RemovePendingEvent(state *Root, name string) error {
	err := state.RemoveFile(PendingEventsDir + "/" + name)
	if errors.Is(err, fs.ErrNotExist) {
		if dir, openErr := state.OpenDir(PendingEventsDir); openErr == nil {
			syncErr := dir.Sync()
			dir.Close()
			return syncErr
		}
		return nil
	}
	return err
}
