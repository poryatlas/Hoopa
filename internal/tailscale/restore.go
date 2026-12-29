package tailscale

import "github.com/poryatlas/hoopa/internal/store"

// CheckRestoreLeases complements ReserveBeforeBind for immutable snapshots.
// A route can keep its own live Gate, but expiry can cross the (potentially
// slow) validation or core drain, especially before the boot scheduler starts.
// Read the durable ownership record without taking gateMu under runtimeMu.
func (m *Manager) CheckRestoreLeases(manifest store.RuntimeSnapshot) error {
	state, _, err := m.readOwnership()
	if err != nil {
		return err
	}
	ports := make(map[uint16]string, len(manifest.Routes))
	for _, r := range manifest.Routes {
		ports[r.ListenPort] = r.Name
	}
	now := m.now()
	for _, lease := range state.Leases {
		if name, ok := ports[leaseTargetPort(lease)]; ok && (lease.RouteName != name || lease.PendingOpen || lease.CleanupFailed || lease.PendingCloseReason != "" || !lease.ExpiresAt.After(now)) {
			return store.ControlError("gate_conflict", "A Gate targeting the requested listener requires cleanup before restore", nil)
		}
	}
	return nil
}

// RebindRestoredOutbound carries an already verified outbound across a
// runtime-only restore. The daemon calls this under runtimeMu after the new
// snapshot is durable. Never grant a new permission, clear a logout or take
// gateMu here. The guard still checks the policy, process and publication
// generation on each use.
func (m *Manager) RebindRestoredOutbound(previous *store.CommittedUserspaceOutbound) {
	verified := m.verifiedOutbound.Load()
	if previous == nil || verified == nil || *verified != *previous || m.reconcileBlocked.Load() || m.committedApply.Load() != m.verifiedApply.Load() {
		return
	}
	proof, required := m.committedUserspaceOutbound()
	if !required || proof == nil {
		return
	}
	candidate := *verified
	candidate.SnapshotID = proof.SnapshotID
	if candidate == *proof {
		m.verifiedOutbound.CompareAndSwap(verified, proof)
	}
}
