package store

import (
	"errors"
	"io/fs"
	"time"
)

const BreakersFile = "breakers.json"

// BreakerEvidence captures top domain or process contributors at the moment a
// traffic guardrail alert or Fail-Closed circuit breaker fired.
type BreakerEvidence struct {
	Key           string `json:"key"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
}

// ActiveBreaker records one Fail-Closed circuit breaker trip persisted under state/breakers.json.
type ActiveBreaker struct {
	Target       string            `json:"target"`
	ScopeKind    string            `json:"scope_kind"`
	ScopeName    string            `json:"scope_name"`
	Reason       string            `json:"reason"`
	TriggeredAt  time.Time         `json:"triggered_at"`
	ExpiresAt    time.Time         `json:"expires_at"`
	WindowBytes  int64             `json:"window_bytes,omitempty"`
	UploadBytes  int64             `json:"upload_bytes,omitempty"`
	TopDomains   []BreakerEvidence `json:"top_domains,omitempty"`
	TopProcesses []BreakerEvidence `json:"top_processes,omitempty"`
}

type BreakerState struct {
	SchemaVersion string                   `json:"schema_version"`
	Breakers      map[string]ActiveBreaker `json:"breakers"`
}

func ReadBreakers(state *Root) (BreakerState, error) {
	out := BreakerState{SchemaVersion: SchemaVersion, Breakers: map[string]ActiveBreaker{}}
	if state == nil {
		return out, nil
	}
	err := state.ReadJSON(BreakersFile, &out)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return BreakerState{}, err
	}
	if out.SchemaVersion == "" {
		out.SchemaVersion = SchemaVersion
	}
	if out.Breakers == nil {
		out.Breakers = map[string]ActiveBreaker{}
	}
	return out, nil
}

func WriteBreakers(state *Root, st BreakerState) error {
	if state == nil {
		return nil
	}
	st.SchemaVersion = SchemaVersion
	if st.Breakers == nil {
		st.Breakers = map[string]ActiveBreaker{}
	}
	if len(st.Breakers) == 0 {
		err := state.RemoveFile(BreakersFile)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return state.WriteJSONAtomic(BreakersFile, st)
}

// ActiveBreakerSet returns the non-expired breaker target keys ("route:<name>" or "pool:<name>").
func ActiveBreakerSet(state *Root, now time.Time) (map[string]struct{}, error) {
	st, err := ReadBreakers(state)
	if err != nil || len(st.Breakers) == 0 {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	active := make(map[string]struct{}, len(st.Breakers))
	for target, b := range st.Breakers {
		if !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) {
			continue
		}
		active[target] = struct{}{}
	}
	if len(active) == 0 {
		return nil, nil
	}
	return active, nil
}
