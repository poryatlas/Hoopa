package store

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"time"
)

// RingApproval never contains a runnable lease, a certificate, or a command line.
// A disabled name keeps its revision to invalidate outstanding plans.
type RingApproval struct {
	Revision       uint64 `json:"revision"`
	ID             string `json:"id,omitempty"`
	PolicyDigest   string `json:"policy_digest,omitempty"`
	IdentityDigest string `json:"identity_digest,omitempty"`
	TargetProof    string `json:"target_proof,omitempty"`
	FQDN           string `json:"fqdn,omitempty"`
	Resume         string `json:"resume,omitempty"`
	Paused         bool   `json:"paused"`
}

type RingServiceState struct {
	Version   uint64                  `json:"version"`
	Revision  uint64                  `json:"revision"`
	Approvals map[string]RingApproval `json:"approvals"`
	// A pending record already contains the reduced permissions. Recovery
	// only completes the enclosing stop and clears this marker.
	Pending   string    `json:"pending,omitempty"`
	StoppedAt time.Time `json:"stopped_at,omitzero"`
}

const serviceRecord = "ring/services.json"
const serviceRecordLimit = 1 << 20

func (s RingServiceState) valid() bool {
	if s.Version != 1 || s.Approvals == nil || (s.Pending == "") != s.StoppedAt.IsZero() {
		return false
	}
	switch s.Pending {
	case "", "services", "manual", "lockdown", "logout", "inbound":
	default:
		return false
	}
	ids := make(map[string]bool)
	for name, a := range s.Approvals {
		if !ringName.MatchString(name) || a.Revision == 0 || a.Revision > s.Revision {
			return false
		}
		if a.ID == "" {
			if a != (RingApproval{Revision: a.Revision}) {
				return false
			}
			continue
		}
		if _, err := hex.DecodeString(a.ID); err != nil || len(a.ID) != 32 || ids[a.ID] ||
			!IsSHA256(a.PolicyDigest) || !IsSHA256(a.IdentityDigest) || !IsSHA256(a.TargetProof) ||
			a.Resume != "manual" && a.Resume != "when-authorized" {
			return false
		}
		ids[a.ID] = true
		if a.FQDN != "" {
			host, domain, _ := strings.Cut(a.FQDN, ".")
			if suffix, ok := NormalizeMagicDNSSuffix(domain); !ok || suffix != domain || !ringLabel.MatchString(host) {
				return false
			}
		}
		if s.Pending == "logout" || s.Pending != "" && s.Pending != "services" && !a.Paused {
			return false
		}
	}
	return true
}

func LoadRingServices(root *Root) (RingServiceState, error) {
	var s RingServiceState
	f, err := root.openPinnedFile(serviceRecord, PrivateFileMode)
	if errors.Is(err, fs.ErrNotExist) {
		return RingServiceState{Version: 1, Approvals: map[string]RingApproval{}}, nil
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, serviceRecordLimit+1))
	if err != nil {
		return s, err
	}
	var envelope struct {
		Value RingServiceState `json:"value"`
	}
	if len(data) > serviceRecordLimit || json.Unmarshal(data, &envelope) != nil || !envelope.Value.valid() {
		return s, ErrRingStateUnsafe
	}
	canonical, err := (ringRecord{serviceRecord, envelope.Value}).encode()
	if err != nil || !bytes.Equal(canonical, data) {
		return s, ErrRingStateUnsafe
	}
	return envelope.Value, nil
}

// SaveRingServices is called only under the daemon's lifetime Ring state lock.
func SaveRingServices(root *Root, s RingServiceState) error {
	if !s.valid() {
		return ErrRingStateUnsafe
	}
	data, err := (ringRecord{serviceRecord, s}).encode()
	if err != nil || len(data) > serviceRecordLimit {
		return ErrRingStateUnsafe
	}
	return root.WriteFileAtomic(serviceRecord, data, PrivateFileMode)
}

// CheckRingServiceRollback runs under the offline migration locks.
func CheckRingServiceRollback(root *Root) error {
	s, err := LoadRingServices(root)
	if err != nil || s.Pending != "" {
		return ErrRingStateUnsafe
	}
	for _, a := range s.Approvals {
		if a.ID != "" {
			return ErrRingStateUnsafe
		}
	}
	return nil
}
