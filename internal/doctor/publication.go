package doctor

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// Publication membership comes from the active immutable inputs, never from
// the desired route or from a subscription with a coincidentally matching name.
func (inv Inventory) projectPublication(ctx context.Context, manifest store.RuntimeSnapshot, id string, config, state, cache *store.Root, now time.Time, publishedNodes map[string][]string, localOutbounds map[string]store.SnapshotTailscaleOutbound) error {
	if id == "" || ctx.Err() != nil {
		return nil
	}
	prov, err := store.ReadProvenance(state, id)
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return err
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	mismatch := Result("unknown", "provenance_mismatch", "Check the active publication.")
	selected := map[string]*Snapshot{}
	for _, r := range inv.Rows {
		if r.Snapshot != nil {
			r.Snapshot.Membership = mismatch
			selected[r.Name] = r.Snapshot
		}
	}
	if err != nil || prov.SchemaVersion != store.SchemaVersion || prov.SnapshotID != manifest.SnapshotID || len(prov.Routes) != len(manifest.Routes) {
		return nil
	}

	routes := map[string]store.ProvenanceRoute{}
	for _, r := range prov.Routes {
		if _, dup := routes[r.Name]; dup {
			return nil
		}
		routes[r.Name] = r
	}
	subs := map[string]store.ProvenanceSubscription{}
	owners := map[string]string{}
	for _, s := range prov.Subscriptions {
		if ctx.Err() != nil {
			return nil
		}
		if _, dup := subs[s.Name]; dup || sub.ValidateName(s.Name) != nil || s.PayloadSHA256 != manifest.SubscriptionDigests[s.Name] {
			return nil
		}
		subs[s.Name] = s
		for _, node := range s.AllNodes {
			if _, seen := owners[node]; seen || !strings.HasPrefix(node, s.Name+"::") {
				owners[node] = "" // ambiguous, even if a later entry looks valid
			} else {
				owners[node] = s.Name
			}
		}
	}
	for name := range manifest.SubscriptionDigests {
		if _, ok := subs[name]; !ok {
			return nil
		}
	}
	// Canonical provenance preserves the original node order within each
	// subscription. Only use unambiguous, digest-backed lists for comparison.
	for name, s := range subs {
		if s.PayloadSHA256 != "" && !slices.ContainsFunc(s.AllNodes, func(node string) bool {
			return owners[node] != name || route.ValidateNamespacedNode(node) != nil
		}) {
			publishedNodes[name] = s.AllNodes
		}
	}
	// Read each subscription at most once even if many routes share its nodes.
	projected := map[string]Subscription{}
	for _, m := range manifest.Routes {
		snap := selected[m.Name]
		if snap == nil {
			continue
		}
		p, ok := routes[m.Name]
		if !ok || p.Type != m.Type || p.EmptyRejected != m.EmptyRejected || !slices.Equal(p.EligibleCandidates, m.Candidates) {
			continue
		}
		snap.Membership = Result("pass", "matched", "")
		seen := map[string]bool{}
		for _, node := range m.Candidates {
			if ctx.Err() != nil {
				return nil
			}
			if _, local := localOutbounds[node]; local {
				continue
			}
			name := owners[node]
			if name == "" || route.ValidateNamespacedNode(node) != nil {
				snap.Membership = Result("unknown", "unattributed_candidates", "Check the active subscription membership.")
				continue
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			if _, ok := projected[name]; !ok {
				source := subs[name]
				member := Subscription{Name: name, HealthMatch: "not_observed"}
				member.activeFetchedAt, member.AgeReason, err = activeFetchTime(source, config, cache)
				if err != nil {
					return err
				}
				member.updateAge(now)
				projected[name] = member
				if sub.ValidateRegistrationID(source.RegistrationID) == nil {
					inv.Registrations[name] = source.RegistrationID
				}
			}
			snap.Subscriptions = append(snap.Subscriptions, projected[name])
		}
		slices.SortFunc(snap.Subscriptions, func(a, b Subscription) int { return strings.Compare(a.Name, b.Name) })
	}
	return nil
}

func publishedTailscaleOutbounds(manifest store.RuntimeSnapshot) map[string]store.SnapshotTailscaleOutbound {
	if len(manifest.TailscaleOutbounds) == 0 {
		return nil
	}
	outbounds := make(map[string]store.SnapshotTailscaleOutbound, len(manifest.TailscaleOutbounds))
	for _, outbound := range manifest.TailscaleOutbounds {
		if outbound.ProxyName != "hoopa-ts-"+outbound.Name || store.ValidateTailscaleProxyName(outbound.ProxyName) != nil {
			continue
		}
		if outbound.Kind == "mihomo-native" && outbound.Name != "default" || outbound.Kind == "userspace-socks5" && outbound.Name == "default" {
			outbounds[outbound.ProxyName] = outbound
		}
	}
	return outbounds
}

func pendingOutboundDefinition(active store.SnapshotTailscaleOutbound, desired store.DeclaredTailscaleOutbound) bool {
	if desired.Kind != active.Kind {
		return true
	}
	if desired.Extra != nil {
		return compiler.NativeTailscaleOutboundChanged(*desired.Extra, active)
	}
	return desired.ConfigSHA256 != active.ConfigSHA256
}

func activeFetchTime(p store.ProvenanceSubscription, config, cache *store.Root) (*time.Time, string, error) {
	if config == nil || cache == nil {
		return nil, "cache_unavailable", nil
	}
	source, err := sub.LoadSource(config, p.Name)
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return nil, "", err
	}
	if err != nil {
		return nil, "cache_unavailable", nil
	}
	if source.RegistrationID == "" || source.RegistrationID != p.RegistrationID {
		return nil, "registration_mismatch", nil
	}
	summary, err := sub.LoadCacheSummary(cache, p.Name)
	if errors.Is(err, store.ErrUnsafeDiagnosticInput) {
		return nil, "", err
	}
	if err != nil || !summary.HasValidCache || summary.LastValidAt == nil {
		return nil, "cache_unavailable", nil
	}
	if summary.RegistrationID != p.RegistrationID {
		return nil, "registration_mismatch", nil
	}
	if summary.LastValidSHA256 != p.PayloadSHA256 {
		return nil, "payload_mismatch", nil
	}
	return summary.LastValidAt, "matched", nil
}
