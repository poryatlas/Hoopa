package readiness

import (
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestSSHLocalEvidence(t *testing.T) {
	manifest := store.RuntimeSnapshot{TailscaleOutbounds: []store.SnapshotTailscaleOutbound{
		{ProxyName: "ts", Kind: "userspace-socks5"}, {ProxyName: "native", Kind: "mihomo"},
	}, Pools: []store.SnapshotPool{{GroupName: "mixed", Candidates: []string{"ordinary", "ts"}}}}
	for _, tc := range []struct {
		name, source, leaf, selected, state, reason string
		tripped                                     bool
	}{
		{"offline", "offline", "ordinary", "ordinary", "unknown", "offline", false},
		{"concurrent", "stale", "ts", "ts", "unknown", "stale", false},
		{"preview", "planned", "ordinary", "ordinary", "unknown", "not_published", false},
		{"breaker", "live", "ordinary", "ordinary", "blocked", "breaker_tripped", true},
		{"native", "live", "native", "native", "unknown", "native_auth_unknown", false},
		{"selection", "live", "ordinary", "absent", "unknown", "selection_unverified", false},
		{"guard", "live", "ts", "ts", "blocked", "outbound_inactive", false},
		{"direct", "live", "", "", "unknown", "no_proxy_target", false},
		{"mixed", "live", "", "ts", "partial", "selected_member_unverified", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := store.SnapshotRoute{Name: "app", GroupName: "app", BreakerTripped: tc.tripped}
			var data []byte
			if tc.leaf == "" {
				r.RuleMode = "rules"
				r.SubruleName = "rules"
				data = []byte("sub-rules:\n  rules: [\"MATCH,DIRECT\"]\n")
				if tc.name == "mixed" {
					data = []byte("sub-rules:\n  rules: [\"IP-CIDR,192.0.2.0/24,mixed,no-resolve\", \"MATCH,DIRECT\"]\n")
				}
			} else {
				r.Candidates = []string{tc.leaf}
			}
			manifest.Routes = []store.SnapshotRoute{r}
			ev := Evidence{Source: tc.source, Pair: "present", Provider: "running", Listeners: map[string]bool{"app": true}, Selected: map[string]string{"app": tc.selected, "mixed": tc.selected}}
			got := Evaluate(store.SnapshotBundle{Manifest: manifest, YAML: data}, ev)["app"]
			if got.State != tc.state || got.Reason != tc.reason {
				t.Fatalf("unexpected readiness %+v", got)
			}
			if (tc.source == "offline" || tc.source == "stale") && got.Eligible != 0 {
				t.Fatalf("claimed local evidence %+v", got)
			}
		})
	}
}
