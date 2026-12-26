package doctor

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"go.yaml.in/yaml/v3"
)

func TestV4DoctorTailscaleAttribution(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	paths, err := store.ResolvePaths(t.TempDir())
	must(err)
	lock, err := paths.LockConfig(true)
	must(err)
	defer lock.Close()
	config := lock.Root()
	state, err := store.OpenRoot(paths.StateDir, true)
	must(err)
	defer state.Close()
	cache, err := store.OpenRoot(paths.CacheDir, true)
	must(err)
	defer cache.Close()
	cfg := store.DefaultConfig()
	must(store.WriteConfig(config, cfg))

	const native = "hoopa-ts-corp"
	const userspace = "hoopa-ts-default"
	const remote = "alpha::regular"
	key := filepath.Join(t.TempDir(), "corp.key")
	must(os.WriteFile(key, []byte("fixture-key\n"), 0o600))
	ts := store.TailscaleConfig{Mode: "userspace", ExtraMihomoOutbounds: []store.ExtraMihomoOutbound{{Name: "corp", AuthKeyFile: key}}}
	ts.Userspace.Outbound.Enabled = true
	must(store.WriteTailscaleConfig(config, ts))
	declared := []route.Route{
		{Name: "mixed", Type: route.Pinned, ListenPort: 18701, Subscriptions: []string{"alpha"}, Tailscale: []string{"default"}},
		{Name: "pinned", Type: route.Pinned, ListenPort: 18702, Tailscale: []string{"corp"}},
	}
	routesYAML, err := yaml.Marshal(route.File{SchemaVersion: store.SchemaVersion, Routes: declared})
	must(err)
	must(config.WriteFileAtomic(store.RoutesFile, routesYAML, 0o600))
	reg := strings.Repeat("a", 32)
	configSubs, err := config.MkdirAll("subscriptions")
	must(err)
	defer configSubs.Close()
	must(configSubs.WriteFileAtomic("alpha.yaml", []byte("schema_version: v1\nname: alpha\nsource_type: file\nsource_path: /nonexistent\nfetch: {mode: direct}\nregistration_id: "+reg+"\n"), 0o600))
	cacheSubs, err := cache.MkdirAll("subscriptions")
	must(err)
	defer cacheSubs.Close()
	raw := []byte("proxies: [{name: regular, type: http, server: 127.0.0.1, port: 8123}]\n")
	digest := store.SHA256Hex(raw)
	must(cacheSubs.WriteFileAtomic("alpha."+digest+".raw.yaml", raw, 0o600))
	must(cacheSubs.WriteJSONAtomic("alpha.meta.json", sub.SubscriptionCacheMeta{
		Name: "alpha", RegistrationID: reg, HasValidCache: true, LastValidSHA256: digest, LastValidAt: &now, NodeCount: 1,
		LastAttemptAt: &now, LastStatus: "ok",
	}))
	candidate, err := compiler.Compile(lock, cache, compiler.Options{Secret: compiler.DryRunSecret, StateDir: paths.StateDir})
	must(err)
	id := platform.ProcessIdentity{CoreIdentity: route.CoreIdentity{PID: 42, BootID: "test", Starttime: 1}, UID: os.Geteuid(), ExeIno: 2}
	must(state.WriteJSONAtomic(core.RuntimeFile, core.CoreRuntimeState{ProcessIdentity: id, ControllerListen: cfg.Core.ControllerListen}))
	f := &inventoryFixture{runtime: store.RuntimeState{CoreHealth: "healthy", VerifiedAt: &now, Routes: map[string]store.ActiveRouteState{}}}
	publish := func(manifest store.RuntimeSnapshot, provenance store.PublicationProvenance) {
		t.Helper()
		must(manifest.SetDigests(store.SHA256Hex(candidate.YAML)))
		must(store.StageSnapshot(state, strings.Repeat("b", 16), manifest, candidate.YAML))
		provenance.SnapshotID = manifest.SnapshotID
		f.runtime.ActiveProvenanceID, err = store.StageProvenance(state, provenance)
		must(err)
		f.runtime.ActiveSnapshotID = manifest.SnapshotID
		for _, m := range manifest.Routes {
			f.runtime.Routes[m.Name] = store.ActiveRouteState{Type: m.Type, ListenHost: m.ListenHost, ListenPort: m.ListenPort, ProxyURL: m.ProxyURL, NoProxy: m.NoProxy, Status: "available"}
		}
	}
	publish(candidate.Manifest, candidate.Provenance)
	collect := func(desired ...route.Route) Inventory {
		t.Helper()
		inv, err := Collect(t.Context(), cfg, desired, route.Resolver{State: f, Tx: f, Core: f, Taint: f}, config, state, cache, f.runtime, "", now)
		must(err)
		return inv
	}
	assertPath := func(t *testing.T, b Binding, node, verdict, reason string) {
		t.Helper()
		source := netip.MustParseAddrPort("127.0.0.1:34215")
		sockets := map[netip.AddrPort]platform.SocketPair{source: {Child: "1", Core: "2"}}
		window := newObservation(b, "fixture.invalid:443", nil, now.Add(-time.Second))
		row := Connection{ID: "id", Route: b.Resolved.Route, Network: "tcp", Source: source.String(), Destination: "fixture.invalid:443",
			Start: now.Format(time.RFC3339Nano), Chains: []string{node, b.Manifest.GroupName}, Upload: 42}
		window.add([]Connection{row}, sockets, sockets, now)
		if got := window.result(); got.Verdict != verdict || got.Check.Reason != reason || verdict == "verified" && (got.Disposition == nil || *got.Disposition != "proxied") {
			t.Fatalf("chain %v: %+v", row.Chains, got)
		}
	}
	t.Run("pinned and mixed publication", func(t *testing.T) {
		inv := collect(declared...)
		for _, row := range inv.Rows {
			if row.Snapshot == nil || row.Snapshot.Membership.Reason != "matched" || row.Availability.Hint != nil {
				t.Fatalf("published %s: %+v", row.Name, row)
			}
		}
		mixed, pinned := inv.Rows[0], inv.Rows[1]
		if len(pinned.Snapshot.Subscriptions) != 0 || len(mixed.Snapshot.Subscriptions) != 1 || mixed.Snapshot.Subscriptions[0].Name != "alpha" ||
			len(inv.Registrations) != 1 || inv.Registrations["alpha"] != reg {
			t.Fatalf("unexpected subscription attribution: %+v", inv)
		}
		assertPath(t, inv.Bindings["pinned"], native, "verified", "correlated")
		assertPath(t, inv.Bindings["mixed"], userspace, "verified", "correlated")
		assertPath(t, inv.Bindings["mixed"], remote, "verified", "correlated")
		assertPath(t, inv.Bindings["mixed"], native, "unknown", "unproven_chain")
	})
	t.Run("pending reference and definition edits", func(t *testing.T) {
		check := func(desired []route.Route, index int) {
			t.Helper()
			row := collect(desired...).Rows[index]
			if row.Snapshot.Membership.Reason != "matched" || row.Availability.Hint == nil || !strings.Contains(*row.Availability.Hint, "unapplied changes") {
				t.Fatalf("pending %s: %+v", row.Name, row)
			}
		}
		desired := slices.Clone(declared)
		desired[0].Tailscale = nil
		check(desired, 0)
		desired[0].Tailscale = []string{"default", "corp"}
		check(desired, 0)
		desired[0].Filter.Include = []string{"^alpha::", "^hoopa-ts-default$"}
		if row := collect(desired...).Rows[0]; row.Availability.Hint != nil {
			t.Fatalf("a filtered-out outbound changed the effective membership: %+v", row.Availability)
		}
		desired[1].Tailscale = []string{"default"}
		check(desired, 1)
		desired[1].Tailscale = []string{"corp"}
		changed := ts
		changed.ExtraMihomoOutbounds = slices.Clone(ts.ExtraMihomoOutbounds)
		changed.ExtraMihomoOutbounds[0].MagicDNS = true
		must(store.WriteTailscaleConfig(config, changed))
		check(desired, 1)
		must(store.WriteTailscaleConfig(config, ts))
		must(os.WriteFile(key, []byte("rotated-fixture-key\n"), 0o600))
		check(desired, 1)
		must(os.WriteFile(key, []byte("fixture-key\n"), 0o600))
	})
	t.Run("undeclared candidates", func(t *testing.T) {
		// 'spare' is in desired config only, and neither node was compiled.
		changed := ts
		changed.ExtraMihomoOutbounds = append(slices.Clone(ts.ExtraMihomoOutbounds), store.ExtraMihomoOutbound{Name: "spare"})
		must(store.WriteTailscaleConfig(config, changed))
		manifest, provenance := candidate.Manifest, candidate.Provenance
		unknown := []string{remote, userspace, "hoopa-ts-spare", "arbitrary"}
		manifest.Routes[0].Candidates, provenance.Routes[0].EligibleCandidates = unknown, unknown
		publish(manifest, provenance)
		inv := collect(declared...)
		mixed := inv.Rows[0].Snapshot
		if mixed.Membership.Reason != "unattributed_candidates" || len(mixed.Subscriptions) != 1 || mixed.Subscriptions[0].Name != "alpha" {
			t.Fatalf("unexpected treatment of undeclared candidates: %+v", mixed)
		}
		for _, node := range unknown[2:] {
			assertPath(t, inv.Bindings["mixed"], node, "unknown", "unproven_chain")
		}
	})
}
