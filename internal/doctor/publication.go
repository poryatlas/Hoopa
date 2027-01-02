package doctor

import (
	"context"
	"errors"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

// Publication membership comes from the active immutable inputs, never from
// the desired route or from a subscription with a coincidentally matching name.
func (inv Inventory) projectPublication(ctx context.Context, manifest store.RuntimeSnapshot, id string, config, state, cache *store.Root, now time.Time, publishedNodes map[string][]string) error {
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
		if s.PayloadSHA256 != "" {
			valid := true
			for _, node := range s.AllNodes {
				if owners[node] != name || route.ValidateNamespacedNode(node) != nil {
					valid = false
					break
				}
			}
			if valid {
				publishedNodes[name] = s.AllNodes
			}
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
		if !ok || p.Type != m.Type || p.EmptyRejected != m.EmptyRejected || !equalStrings(p.EligibleCandidates, m.Candidates) {
			continue
		}
		snap.Membership = Result("pass", "matched", "")
		seen := map[string]bool{}
		for _, node := range m.Candidates {
			if ctx.Err() != nil {
				return nil
			}
			if node == store.RingTarget || node == store.RingProxy {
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
		sort.Slice(snap.Subscriptions, func(i, j int) bool { return snap.Subscriptions[i].Name < snap.Subscriptions[j].Name })
	}
	return nil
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
