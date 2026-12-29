package tailscale

import (
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

type restoreProvider struct {
	RuntimeProvider
	current *store.CommittedUserspaceOutbound
}

func (p restoreProvider) GateCommittedUserspaceOutbound() (*store.CommittedUserspaceOutbound, bool) {
	return p.current, true
}

func TestRebindRestoredOutboundRequiresVerifiedEquivalent(t *testing.T) {
	previous := store.CommittedUserspaceOutbound{SnapshotID: "before", PreferenceSignature: "signature", ConfigSHA256: "config", ExitNode: "exit"}
	for _, tc := range []string{"equivalent", "unsigned", "stale", "blocked", "unconfirmed", "preferences", "config", "exit", "routes"} {
		t.Run(tc, func(t *testing.T) {
			target := previous
			target.SnapshotID = "after"
			m := &Manager{provider: restoreProvider{current: &target}}
			m.verifiedOutbound.Store(&previous)
			switch tc {
			case "unsigned":
				m.verifiedOutbound.Store(nil)
			case "stale":
				stale := previous
				stale.SnapshotID = "stale"
				m.verifiedOutbound.Store(&stale)
			case "blocked":
				m.reconcileBlocked.Store(true)
			case "unconfirmed":
				m.committedApply.Store(&ApplyPublication{})
			case "preferences":
				target.PreferenceSignature = "new"
			case "config":
				target.ConfigSHA256 = "new"
			case "exit":
				target.ExitNode = "new"
			case "routes":
				target.AcceptRoutes = true
			}
			m.RebindRestoredOutbound(&previous)
			if (m.verifiedOutbound.Load() == &target) != (tc == "equivalent") {
				t.Fatal("unexpected proof transfer")
			}
			if m.guardMayForward(target.PreferenceSignature) != (tc == "equivalent") {
				t.Fatal("unexpected guard authorization")
			}
		})
	}
}
