package ring

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// InterlockChecker is the migration scanner boundary. A receipt on disk is
// never itself evidence of cleanup. The transition scanner must independently
// verify its provenance, process retirement and live Serve state.
type InterlockChecker interface {
	Check(context.Context, store.Paths) (LegacyExposureSummary, error)
}

type LegacyExposureSummary struct {
	LegacyPresent *bool           `json:"legacy_present"`
	Ready         bool            `json:"ready"`
	VerifiedAt    *time.Time      `json:"verified_at"`
	ScopeCount    int             `json:"scope_count"`
	BlockerCount  int             `json:"blocker_count"`
	Scopes        []LegacyScope   `json:"scopes"`
	Blockers      []LegacyBlocker `json:"blockers"`
	Truncated     bool            `json:"truncated"`
}

type LegacyScope struct {
	Alias  string `json:"alias"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

type LegacyBlocker struct {
	Code       string  `json:"code"`
	ScopeAlias *string `json:"scope_alias"`
	Message    string  `json:"message"`
}

type InterlockError struct{ Code string }

func (e *InterlockError) Error() string { return e.Code }

type FilesystemInterlock struct{}

func (FilesystemInterlock) Check(ctx context.Context, p store.Paths) (LegacyExposureSummary, error) {
	r, err := ScanLegacyWorkspace(ctx, ScanOptions{Paths: p})
	if err != nil {
		r.unverified("")
	}
	if r.Ready && r.LegacyPresent != nil && *r.LegacyPresent && !r.committed {
		r.block("legacy_cleanup_pending", "", "", "Commit the offline migration before starting Ring.")
	}
	r.Ready = r.Ready && len(r.Blockers) == 0
	s := r.LegacyExposure()
	if s.Ready {
		return s, nil
	}
	code := "legacy_serve_unverified"
	for _, b := range r.Blockers {
		if b.Code == "legacy_serve_present" {
			code = b.Code
			break
		}
		if b.Code == "legacy_cleanup_pending" {
			code = b.Code
		}
	}
	// Preserve the older launch diagnostic for a positive local trace with
	// no provider scope. The report retains the scanner's proof failures.
	if code == "legacy_serve_unverified" && len(r.Scopes) == 0 && !r.committed {
		for _, path := range []string{filepath.Join(p.ConfigDir, store.TailscaleFile), filepath.Join(p.StateDir, "tailscale")} {
			if info, e := os.Lstat(path); e == nil && (info.IsDir() || info.Mode().IsRegular()) {
				code = "legacy_serve_present"
			}
		}
	}
	return s, &InterlockError{code}
}

func (m *Manager) LegacyExposure(ctx context.Context) (LegacyExposureSummary, error) {
	s, err := m.checker.Check(ctx, m.paths)
	if err != nil || !s.Ready || s.VerifiedAt == nil || s.LegacyPresent == nil || len(s.Blockers) != 0 || s.BlockerCount != 0 {
		s.Ready = false
		if err == nil {
			err = &InterlockError{"legacy_serve_unverified"}
		}
	}
	return s, err
}
