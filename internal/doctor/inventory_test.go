package doctor

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

type inventoryFixture struct {
	runtime          store.RuntimeState
	tx               *store.ApplyTransaction
	missing, tainted bool
}

func (f *inventoryFixture) ReadRuntimeState() (store.RuntimeState, error)    { return f.runtime, nil }
func (f *inventoryFixture) ReadInFlightTx() (*store.ApplyTransaction, error) { return f.tx, nil }
func (f *inventoryFixture) IsTainted(string) (bool, error)                   { return f.tainted, nil }
func (f *inventoryFixture) OwnsListener(string, uint16) (bool, error)        { return !f.missing, nil }

func TestV3DoctorInventory(t *testing.T) {
	now := time.Now().UTC()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tmpDir, err := filepath.EvalSymlinks(t.TempDir())
	must(err)
	home := filepath.Join(tmpDir, "home")
	root, err := store.OpenRoot(home, true)
	must(err)
	defer root.Close()
	f := &inventoryFixture{}
	read := func(name string, decls ...route.Route) Inventory {
		t.Helper()
		inv, err := Collect(t.Context(), store.Config{}, decls, route.Resolver{State: f, Tx: f, Core: f, Taint: f}, root, root, root, f.runtime, name, now)
		must(err)
		return inv
	}
	missing := read("missing")
	missing.CheckIngress(t.Context(), true)
	if r := missing.Rows[0]; r.Availability.Reason != "route_not_found" || r.Ingress.Reason != "offline" || r.Type != nil {
		t.Fatal(r)
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer l.Close()
	local := route.Route{Name: "local", Type: route.External, ProxyURL: "http://" + l.Addr().String()}
	remote := route.Route{Name: "host", Type: route.External, ProxyURL: "http://localhost:9050"}
	bad := remote
	bad.NoProxy = []string{"bad\x00value"}
	if got := read("host", bad); got.Rows[0].Availability.Reason != "invalid_environment" || len(got.Bindings) != 0 {
		t.Errorf("invalid external environment accepted: %+v", got.Rows)
	}
	inv := read("", local, remote)
	inv.CheckIngress(t.Context(), true)
	if inv.Rows[0].Name != "host" || inv.Rows[1].Ingress.Reason != "offline" {
		t.Fatal(inv.Rows)
	}
	must(l.SetDeadline(time.Now().Add(30 * time.Millisecond)))
	if c, err := l.Accept(); err == nil {
		c.Close()
		t.Fatal("unexpected offline connect")
	}
	inv.CheckIngress(t.Context(), false)
	if inv.Rows[0].Ingress.Reason != "remote_not_requested" || inv.Rows[1].Ingress.Reason != "reachable" {
		t.Fatal(inv.Rows)
	}
	must(l.SetDeadline(time.Now().Add(time.Second)))
	c, err := l.Accept()
	must(err)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(time.Second)))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("unexpected application bytes %d %v", n, err)
	}
	must(l.Close())
	inv.CheckIngress(t.Context(), false)
	if inv.Rows[1].Ingress.Reason != "connection_refused" {
		t.Fatal(inv.Rows)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	inv.CheckIngress(ctx, false)
	if inv.Rows[1].Ingress.Reason != "timeout" {
		t.Fatal(inv.Rows)
	}
	// A saturated overview must stop dispatch immediately when canceled.
	decls := []route.Route{remote}
	for i := range 25 {
		decls = append(decls, route.Route{Name: "local" + strconv.Itoa(i), Type: route.External, ProxyURL: local.ProxyURL})
	}
	busy := read("", decls...)
	limited, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	var calls atomic.Int32
	busy.checkIngress(limited, false, func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != l.Addr().String() {
			t.Errorf("unexpected dial %q %q", network, address)
		}
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > 250*time.Millisecond {
			t.Error("missing per-connect deadline")
		}
		if calls.Add(1) == 8 {
			stop()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if calls.Load() != 8 {
		t.Fatalf("unexpected dial count %d", calls.Load())
	}
	for _, row := range busy.Rows[1:] {
		if row.Ingress.Reason != "timeout" {
			t.Fatal(row)
		}
	}
	f.tx = &store.ApplyTransaction{CandidateRouteNames: []string{"local"}}
	if got := read("local", local); got.Rows[0].Availability.Reason != "apply_in_progress" || len(got.Bindings) != 0 {
		t.Fatal(got)
	}
	f.tx = nil

	raw := []byte("proxies: [{name: bob, type: http, server: 127.0.0.1, port: 8123}]\n")
	digest := store.SHA256Hex(raw)
	reg := strings.Repeat("a", 32)
	dir, err := root.MkdirAll("subscriptions")
	must(err)
	defer dir.Close()
	must(dir.WriteFileAtomic("alpha.yaml", []byte("schema_version: v1\nname: alpha\nsource_type: file\nsource_path: /nonexistent\nfetch: {mode: direct}\nregistration_id: "+reg+"\n"), store.PrivateFileMode))
	must(dir.WriteFileAtomic("alpha."+digest+".raw.yaml", raw, store.PrivateFileMode))
	meta := sub.SubscriptionCacheMeta{Name: "alpha", RegistrationID: reg, LastStatus: "refresh_failed", LastAttemptAt: &now, LastValidAt: Ptr(now.Add(-4500 * time.Millisecond)), NodeCount: 1, LastValidSHA256: digest, HasValidCache: true}
	must(dir.WriteJSONAtomic("alpha.meta.json", meta))
	id := platform.NativeProcessIdentity(42, os.Geteuid(), "test", 1, 0, 2)
	must(root.WriteJSONAtomic(core.RuntimeFile, core.CoreRuntimeState{ProcessIdentity: id, ControllerListen: "127.0.0.1:19090"}))
	m := store.SnapshotRoute{Name: "work", Type: "pinned", ListenHost: "127.0.0.1", ListenPort: 2020, ProxyURL: "http://127.0.0.1:2020", Candidates: []string{"alpha::bob"}, GroupName: "hoopa-route::work"}
	m.EmptyPolicy = "block"
	active := store.ActiveRouteState{Type: m.Type, ListenHost: m.ListenHost, ListenPort: m.ListenPort, ProxyURL: m.ProxyURL, Status: "available"}
	decl := route.Route{Name: m.Name, Type: route.Pinned, ListenPort: 1234, Subscriptions: []string{"desired"}}
	if r := read("work", decl).Rows[0]; r.Availability.Reason != "unpublished" || r.Port != nil {
		t.Fatal(r)
	}
	manifest := store.RuntimeSnapshot{SchemaVersion: store.SchemaVersion, CompilerVersion: store.CompilerVersionV1, ControllerListen: "127.0.0.1:19090", SubscriptionDigests: map[string]string{"alpha": digest}}
	stage := func() {
		yaml := []byte("rules: ['MATCH,REJECT']\n")
		manifest.Routes = []store.SnapshotRoute{m}
		must(manifest.SetDigests(store.SHA256Hex(yaml)))
		must(store.StageSnapshot(root, strings.Repeat("b", 16), manifest, yaml))
		f.runtime = store.RuntimeState{CoreHealth: "healthy", Generation: 4, VerifiedAt: &now, ActiveSnapshotID: manifest.SnapshotID, Routes: map[string]store.ActiveRouteState{"work": active}}
	}
	stage()
	if r := read("").Rows[0]; r.Availability.Reason != "undeclared" || r.Snapshot == nil || *r.Port != 2020 || r.Snapshot.Membership.Reason != "missing_provenance" {
		t.Fatal(r)
	}
	for _, conflict := range []route.Route{{Name: "work", Type: route.External, ProxyURL: local.ProxyURL}, {Name: "work", Type: route.RuleRouted}} {
		got := read("", conflict)
		want := "unpublished"
		if conflict.Type == route.External {
			want = "route_type_conflict"
		}
		if r := got.Rows[0]; r.Availability.Reason != want || !r.typeConflict || r.Port != nil || r.Snapshot != nil || *r.Type != string(conflict.Type) || len(got.Bindings) > 0 {
			t.Fatal(r)
		}
	}
	prov := store.PublicationProvenance{SnapshotID: manifest.SnapshotID, Routes: []store.ProvenanceRoute{{Name: m.Name, Type: m.Type, EligibleCandidates: m.Candidates}}, Subscriptions: []store.ProvenanceSubscription{{Name: "alpha", RegistrationID: reg, AllNodes: m.Candidates, PayloadSHA256: digest}}}
	publish := func() { f.runtime.ActiveProvenanceID, err = store.StageProvenance(root, prov); must(err) }
	publish()
	t.Run("pending_binding", func(t *testing.T) {
		current := route.Route{Name: m.Name, Type: route.Pinned, ListenPort: m.ListenPort, ListenHost: m.ListenHost, Subscriptions: []string{"alpha"}}
		for _, tc := range []struct {
			edit    func(*route.Route)
			pending bool
		}{
			{func(*route.Route) {}, false},
			{func(d *route.Route) { d.ListenPort++ }, true},
			{func(d *route.Route) { d.ListenHost = "::1" }, true},
			{func(d *route.Route) { d.NoProxy = []string{"private.invalid"} }, true},
			{func(d *route.Route) { d.EmptyPolicy = "reject" }, true},
			{func(d *route.Route) { d.Subscriptions = []string{"other"} }, true},
			{func(d *route.Route) { d.Subscriptions = []string{"alpha", "unused"} }, false},
			{func(d *route.Route) { d.Filter.Nodes = []string{"alpha::other"} }, true},
			{func(d *route.Route) { d.Filter.Include = []string{"other$"} }, true},
			{func(d *route.Route) { d.Filter.Exclude = []string{"^alpha::bob$"} }, true},
			{func(d *route.Route) { d.Filter.Nodes = []string{"alpha::unknown", "alpha::bob"} }, false},
		} {
			d := current
			tc.edit(&d)
			got := read(m.Name, d)
			r := got.Rows[0]
			if (r.Availability.Hint != nil) != tc.pending || r.Availability.Reason != "available" || r.Availability.Status != "pass" || *r.Port != m.ListenPort || got.Bindings[m.Name].Resolved.ProxyURL != m.ProxyURL {
				t.Errorf("declaration %+v, availability %+v", d, r.Availability)
			}
		}
	})
	t.Run("candidate_order_and_widening", func(t *testing.T) {
		current := route.Route{Name: m.Name, Type: route.Pinned, ListenPort: m.ListenPort, ListenHost: m.ListenHost, Subscriptions: []string{"alpha"}}
		check := func(filter route.Filter, pending bool) {
			t.Helper()
			current.Filter = filter
			row := read(m.Name, current).Rows[0]
			if (row.Availability.Hint != nil) != pending || row.Availability.Status != "pass" || *row.Port != m.ListenPort {
				t.Errorf("filter %+v, want pending=%v, got %+v", filter, pending, row.Availability)
			}
		}
		original := m.Candidates
		defer func() {
			m.Candidates = original
			stage()
			prov.SnapshotID, prov.Routes[0].EligibleCandidates, prov.Subscriptions[0].AllNodes = manifest.SnapshotID, original, original
			publish()
		}()
		all := []string{"alpha::bob", "alpha::amy"}
		prov.Subscriptions[0].AllNodes = all
		publish()
		check(route.Filter{}, true)
		check(route.Filter{Include: []string{"bob$"}}, false)
		check(route.Filter{Exclude: []string{"amy$"}}, false)
		m.Candidates = all
		stage()
		prov.SnapshotID, prov.Routes[0].EligibleCandidates = manifest.SnapshotID, all
		publish()
		check(route.Filter{}, false)
		check(route.Filter{Nodes: []string{"alpha::amy", "alpha::bob"}}, true)
		check(route.Filter{Nodes: []string{"alpha::bob", "alpha::bob", "alpha::amy"}}, false)
		f.runtime.ActiveProvenanceID = ""
		check(route.Filter{}, false)
		check(route.Filter{Nodes: []string{"alpha::bob"}}, true)
		current.Subscriptions = []string{"beta"}
		check(route.Filter{}, true)
		got := read(m.Name, current)
		snap := got.Rows[0].Snapshot
		if snap.Membership.Reason != "missing_provenance" || len(snap.Subscriptions) != 0 || len(got.Registrations) != 0 {
			t.Fatal("a declaration mismatch cannot establish membership or health")
		}
	})
	got := read("", decl)
	if r := got.Rows[0]; r.Availability.Reason != "available" || *r.Port != 2020 || got.Bindings["work"].Resolved.ProxyURL != m.ProxyURL || got.Registrations["alpha"] != reg || r.Snapshot.Generation != 4 || r.Snapshot.Membership.Reason != "matched" {
		t.Fatal(got)
	}
	age := func(want string) {
		t.Helper()
		s := read("", decl).Rows[0].Snapshot.Subscriptions[0]
		if s.AgeReason != want || s.HealthMatch != "not_observed" || (want == "matched" && (s.ActiveAgeSeconds == nil || *s.ActiveAgeSeconds != 4)) || (want != "matched" && s.ActiveAgeSeconds != nil) {
			t.Fatalf("want %s: %+v", want, s)
		}
	}
	age("matched")
	report := Report{ObservedAt: now.Add(3 * time.Second), Routes: got.Rows}
	report.Reduce()
	if seconds := report.Routes[0].Snapshot.Subscriptions[0].ActiveAgeSeconds; seconds == nil || *seconds != 7 {
		t.Fatal("active payload age must use final observation time")
	}
	report.ObservedAt = now.Add(-5 * time.Second)
	report.Reduce()
	if member := report.Routes[0].Snapshot.Subscriptions[0]; member.ActiveAgeSeconds != nil || member.AgeReason != "clock_skew" {
		t.Fatal(member)
	}

	// The sub and snapshot readers normally collapse invalid files into missing
	// evidence. A private input rejected by the diagnostic root is fatal.
	for _, path := range []string{"subscriptions/alpha.meta.json", "subscriptions/alpha." + digest + ".raw.yaml", "subscriptions/alpha.yaml", core.RuntimeFile, "snapshots/" + manifest.SnapshotID + "/manifest.json", "provenance/" + f.runtime.ActiveProvenanceID + ".json"} {
		must(os.Chmod(home+"/"+path, 0644))
		diagnostic, err := store.OpenDiagnosticRoot(home)
		must(err)
		_, err = Collect(t.Context(), store.Config{}, []route.Route{decl}, route.Resolver{State: f, Tx: f, Core: f, Taint: f}, diagnostic, diagnostic, diagnostic, f.runtime, "work", now)
		diagnostic.Close()
		if !errors.Is(err, store.ErrValidation) {
			t.Fatalf("unsafe %s: %v", path, err)
		}
		must(os.Chmod(home+"/"+path, 0600))
	}
	meta.LastValidAt = Ptr(now.Add(time.Second))
	must(dir.WriteJSONAtomic("alpha.meta.json", meta))
	age("clock_skew")
	meta.RegistrationID = strings.Repeat("f", 32)
	must(dir.WriteJSONAtomic("alpha.meta.json", meta))
	age("registration_mismatch")
	meta.RegistrationID = reg
	newRaw := []byte(strings.ReplaceAll(string(raw), "bob", "other"))
	meta.LastValidSHA256 = store.SHA256Hex(newRaw)
	must(dir.WriteFileAtomic("alpha."+meta.LastValidSHA256+".raw.yaml", newRaw, store.PrivateFileMode))
	must(dir.WriteJSONAtomic("alpha.meta.json", meta))
	age("payload_mismatch")
	meta.LastValidSHA256 = strings.Repeat("0", 64)
	must(dir.WriteJSONAtomic("alpha.meta.json", meta))
	age("cache_unavailable")
	prov.Subscriptions[0].AllNodes = []string{"alpha::bob", "alpha::bob"}
	publish()
	if snap := read("", decl).Rows[0].Snapshot; snap.Membership.Reason != "unattributed_candidates" || len(snap.Subscriptions) != 0 {
		t.Fatal(snap)
	}
	prov.SnapshotID = strings.Repeat("f", 64)
	publish()
	if snap := read("", decl).Rows[0].Snapshot; snap.Membership.Reason != "provenance_mismatch" || len(snap.Subscriptions) != 0 {
		t.Fatal(snap)
	}
	blocked := func(reason string) {
		t.Helper()
		got := read("work", decl)
		got.CheckIngress(t.Context(), false)
		if r := got.Rows[0]; r.Availability.Reason != reason || r.Ingress.Reason != "route_unavailable" || len(got.Bindings) > 0 {
			t.Fatal(got)
		}
	}
	f.missing = true
	blocked("listener_missing")
	if r := read(m.Name, decl).Rows[0]; r.Availability.Hint == nil || !strings.Contains(*r.Availability.Hint, "unapplied") || !strings.Contains(*r.Availability.Hint, "hoopa status") {
		t.Fatalf("lost pending edit or listener guidance: %+v", r.Availability)
	}
	f.missing = false
	f.tainted = true
	blocked("selector_write_unconfirmed")
	f.tainted = false
	f.runtime.CoreHealth = "stopped"
	blocked("core_stopped")
	f.runtime.CoreHealth = "healthy"
	unknown := active
	unknown.Status, unknown.Reason = "unavailable", "private details"
	f.runtime.Routes["work"] = unknown
	blocked("identity_unverified")
	stale := active
	stale.ListenPort++
	stale.ProxyURL = route.ListenProxyURL(stale.ListenHost, stale.ListenPort)
	f.runtime.Routes["work"] = stale
	blocked("snapshot_corrupt")
	m.NoProxy, active.NoProxy = bad.NoProxy, bad.NoProxy
	stage()
	blocked("invalid_environment")
	m.NoProxy, active.NoProxy = nil, nil
	m.EmptyRejected = true
	m.Candidates = nil
	m.EmptyPolicy = "reject"
	stage()
	blocked("empty_rejected")
}
