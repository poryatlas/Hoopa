package tailscale

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

// Audit never resets Serve or exports host-owned target URLs. An absent
// mapping is different from an unavailable socket or a changed ownership file.
type Audit struct {
	Mode           string         `json:"mode"`
	ObservedAt     time.Time      `json:"observed_at"`
	Verified       bool           `json:"verified"`
	CleanupPending bool           `json:"cleanup_pending"`
	Mappings       []MappingCheck `json:"mappings"`
}

type MappingCheck struct {
	Name  string `json:"name"`
	Due   bool   `json:"due"`
	State string `json:"state"`
}

func overdue(st *store.GateRuntimeState, now time.Time) int {
	count := 0
	for _, l := range st.Leases {
		if !l.ExpiresAt.After(now) {
			count++
		}
	}
	return count
}

func auditServe(st *store.GateRuntimeState, raw *RawServeConfig, now time.Time) Audit {
	report := Audit{Mode: st.Mode, ObservedAt: now, Verified: raw != nil, CleanupPending: GateCleanupPending(*st), Mappings: []MappingCheck{}}
	for _, name := range slices.Sorted(maps.Keys(st.Leases)) {
		lease := st.Leases[name]
		item := MappingCheck{Name: name, Due: lease.PendingOpen || lease.CleanupFailed || !lease.ExpiresAt.After(now), State: "unknown"}
		report.CleanupPending = report.CleanupPending || item.Due
		if raw != nil {
			_, present, unique := inspectServeLease(raw, lease)
			switch {
			case !present:
				item.State = "absent"
			case !unique:
				item.State = "ambiguous"
			case item.Due:
				item.State = "pending_removal"
			default:
				item.State = "present"
			}
		}
		report.Mappings = append(report.Mappings, item)
	}
	return report
}

func (m *Manager) Audit(ctx context.Context) (Audit, error) {
	cfg, _ := m.optionalTailscaleConfig(ctx, 100*time.Millisecond)
	mode, st, socket, alive, err := m.statusRuntime(cfg)
	if err != nil {
		return Audit{}, err
	}
	var raw *RawServeConfig
	if alive {
		runner := m.runnerFor(cfg, mode, socket)
		if st.Mode == mode {
			runner = m.runtimeRunner(cfg, st)
		}
		raw, err = runner.ServeStatusJSON(ctx)
		if err != nil {
			raw = nil
		}
	}
	currentMode, current, currentSocket, stillAlive, err := m.statusRuntime(cfg)
	if err != nil {
		return Audit{}, err
	}
	if mode != currentMode || socket != currentSocket || !stillAlive || !reflect.DeepEqual(st.Process, current.Process) || !maps.Equal(st.Leases, current.Leases) {
		raw = nil
	}
	report := auditServe(current, raw, m.now())
	report.Mode = currentMode
	return report, nil
}

// Reap uses the same ownership checks and exact mapping removal as expiry.
// It never extends an expired lease or re-opens an interrupted mapping.
func (m *Manager) Reap(ctx context.Context) (Audit, error) {
	cfg, _ := m.optionalTailscaleConfig(ctx, 100*time.Millisecond)
	if err := m.gateMu.lockContext(ctx); err != nil {
		return Audit{}, err
	}
	release, err := m.loadCleanupOwnershipLocked()
	if err != nil {
		m.gateMu.Unlock()
		return Audit{}, err
	}
	events, cleanupErr := m.cleanupDueLeasesLocked(ctx, cfg, m.now(), "ttl_expired")
	release()
	m.unlockWithGateEvents(ctx, false, events...)
	if cleanupErr != nil {
		return Audit{}, store.ControlError("gate_conflict", "Cleanup remains pending. Inspect hoopa gate audit and retry.", nil)
	}
	return m.Audit(ctx)
}
