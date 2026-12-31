package route_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/cli"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitRouteExternalURL(t *testing.T) {
	for _, valid := range []string{
		"http://127.0.0.1:1",
		"https://proxy.invalid:65535",
		"socks5://proxy.invalid:1080",
		"socks5h://[2001:db8::1]:1080",
		"http://[::1]:1080",
	} {
		if err := route.ValidateExternalURL(valid); err != nil {
			t.Errorf("valid URL %q: %v", valid, err)
		}
	}
	password := "synthetic-route-password"
	userinfo := "http://" + "fixture" + ":" + password + "@proxy.invalid:1080"
	for _, invalid := range []string{
		"", "proxy.invalid:1080", "http:proxy.invalid:1080", "ftp://proxy.invalid:1080",
		"http://proxy.invalid", "http://proxy.invalid:", "http://:1080",
		"http://proxy.invalid:0", "http://proxy.invalid:65536", "http://proxy.invalid:-1",
		"http://proxy.invalid:port", "http://proxy.invalid:1080/", "http://proxy.invalid:1080/%2e",
		"http://proxy.invalid:1080?query=synthetic", "http://proxy.invalid:1080?",
		"http://proxy.invalid:1080#marker", "http://proxy.invalid:1080#",
		"http://fixture@proxy.invalid:1080", userinfo,
		"http://::1:1080", "http://[proxy.invalid]:1080", "http://[::z]:1080",
	} {
		err := route.ValidateExternalURL(invalid)
		if cli.ExitCode(err) != 3 {
			t.Fatalf("invalid URL should fail exit 3, got %v", err)
		}
		if strings.Contains(err.Error(), password) || strings.Contains(err.Error(), "query=synthetic") {
			t.Fatal("external URL validation echoed secret data")
		}
	}
	if got := route.ListenProxyURL("::1", 10809); got != "http://[::1]:10809" {
		t.Fatalf("IPv6 proxy URL: %q", got)
	}
}

func TestUnitRouteDesiredValidation(t *testing.T) {
	paths := routePaths(t)
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	file, err := route.LoadRoutes(lock)
	if err != nil || file.SchemaVersion != "v1" || file.Routes == nil || len(file.Routes) != 0 {
		t.Fatalf("missing routes file: %+v, %v", file, err)
	}
	data, err := os.ReadFile("../../testdata/fixtures/v1/routes.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Root().WriteFileAtomic(store.RoutesFile, data, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	file, err = route.LoadRoutes(lock)
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.DefaultConfig()
	subs := map[string]struct{}{"sub-a": {}, "sub-b": {}}
	if err := route.ValidateRoutes(file.Routes, cfg, "", subs); err != nil {
		t.Fatalf("route fixture: %v", err)
	}
	if got := file.Routes[1].EffectiveListenHost(cfg); got != "127.0.0.1" {
		t.Fatalf("default bind host: %q", got)
	}
	if got := file.Routes[2].EffectiveListenHost(cfg); got != "::1" {
		t.Fatalf("explicit bind host: %q", got)
	}
	r := route.Route{Name: "sample", Type: route.Pinned, ListenPort: 10808, Subscriptions: []string{"sub-a"}}
	if got := r.EffectiveEmptyPolicy(); got != "block" {
		t.Fatalf("default empty_policy: %q", got)
	}
	accepted := r
	accepted.EmptyPolicy = "reject"
	accepted.Filter.Nodes = []string{"sub-a::node::suffix"}
	if err := route.ValidateRoutes([]route.Route{accepted}, cfg, "", subs); err != nil {
		t.Fatalf("namespaced raw node and reject policy: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*route.Route)
	}{
		{"reserved", func(r *route.Route) { r.Name = "direct" }},
		{"invalid name", func(r *route.Route) { r.Name = "Capital" }},
		{"invalid type", func(r *route.Route) { r.Type = "other" }},
		{"listen_host", func(r *route.Route) { r.ListenHost = "127.0.0.2" }},
		{"listen_port", func(r *route.Route) { r.ListenPort = 0 }},
		{"proxy_url", func(r *route.Route) { r.ProxyURL = "http://127.0.0.1:8080" }},
		{"empty subscriptions", func(r *route.Route) { r.Subscriptions = nil }},
		{"undeclared subscription", func(r *route.Route) { r.Subscriptions = []string{"missing"} }},
		{"reserved subscription prefix", func(r *route.Route) { r.Subscriptions = []string{"hoopa-route"} }},
		{"bad filter regexp", func(r *route.Route) { r.Filter.Include = []string{"["} }},
		{"unqualified node", func(r *route.Route) { r.Filter.Nodes = []string{"HK-01"} }},
		{"empty raw node", func(r *route.Route) { r.Filter.Nodes = []string{"sub-a::"} }},
		{"node from other subscription", func(r *route.Route) { r.Filter.Nodes = []string{"sub-b::HK-01"} }},
		{"invalid empty policy", func(r *route.Route) { r.EmptyPolicy = "direct" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chosen := r
			tc.change(&chosen)
			if err := route.ValidateRoutes([]route.Route{chosen}, cfg, "", subs); cli.ExitCode(err) != 3 {
				t.Fatalf("invalid route must fail exit 3, got %v", err)
			}
		})
	}
	external := route.Route{Name: r.Name, Type: route.External, ProxyURL: "http://127.0.0.1:10808"}
	if err := route.ValidateRoutes([]route.Route{r, external}, cfg, "", subs); cli.ExitCode(err) != 3 {
		t.Fatalf("duplicate cross-type route names: %v", err)
	}
	external.Name = "external"
	if err := route.ValidateRoutes([]route.Route{r, external}, cfg, "", subs); err != nil {
		t.Fatalf("external endpoint is allowed to reference an existing listener: %v", err)
	}
	external.Filter.Nodes = []string{"sub-a::name"}
	if err := external.Validate(); cli.ExitCode(err) != 3 {
		t.Fatalf("external route accepted a managed-only filter: %v", err)
	}
	for _, conflict := range []struct {
		name   string
		routes []route.Route
		listen string
	}{
		{"controller versus daemon", nil, "[::1]:19090"},
		{"route versus daemon override", []route.Route{r}, "[::1]:10808"},
		{"route versus controller", []route.Route{{Name: "other", Type: route.RuleRouted, ListenHost: "::1",
			ListenPort: 19090, Subscriptions: []string{"sub-a"}}}, ""},
		{"routes across address families", []route.Route{r, {Name: "other", Type: route.RuleRouted, ListenHost: "::1",
			ListenPort: 10808, Subscriptions: []string{"sub-b"}}}, ""},
	} {
		t.Run(conflict.name, func(t *testing.T) {
			if err := route.ValidateRoutes(conflict.routes, cfg, conflict.listen, subs); cli.ExitCode(err) != 3 {
				t.Fatalf("duplicate numeric port must fail exit 3, got %v", err)
			}
		})
	}
	for _, port := range []string{"-1", "65536", "10808.5", "'10808'"} {
		data := "schema_version: v1\nroutes: [{name: route, type: pinned, subscriptions: [sub-a], listen_port: " + port + "}]\n"
		if err := lock.Root().WriteFileAtomic(store.RoutesFile, []byte(data), store.PrivateFileMode); err != nil {
			t.Fatal(err)
		}
		if _, err := route.LoadRoutes(lock); cli.ExitCode(err) != 3 {
			t.Fatalf("bad YAML listen_port should fail exit 3, got %v", err)
		}
	}
}

func TestUnitRouteReservationHandoff(t *testing.T) {
	paths := routePaths(t)
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	root := routeStateDir(t, paths)
	disk := route.DiskRuntime{State: root, ConfigDir: paths.ConfigDir}
	candidate := route.Route{Name: "handoff", Type: route.External, ProxyURL: "http://127.0.0.1:1080"}
	tx := store.ApplyTransaction{TxID: "fixture", CandidateRouteNames: []string{candidate.Name}}
	writeRouteJSON(t, root, store.ApplyTxFile, tx)
	if err := route.CheckNameReservation(lock, candidate, true, disk, disk); cli.ExitCode(err) != 3 {
		t.Fatalf("WAL did not reserve the managed name: %v", err)
	}
	const routes = "schema_version: v1\nroutes: [{name: handoff, type: pinned, listen_port: 10809, subscriptions: [sub-a]}]\n"
	if err := lock.Root().WriteFileAtomic(store.RoutesFile, []byte(routes), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	file, err := route.LoadRoutes(lock)
	if err != nil || len(file.Routes) != 1 {
		t.Fatalf("in-flight declaration: %+v, %v", file, err)
	}
	pinned := file.Routes[0]
	if err := route.CheckNameReservation(lock, pinned, false, disk, disk); err != nil {
		t.Fatalf("same-type desired update blocked during apply: %v", err)
	}
	if err := lock.RemoveRouteClearDefault(pinned.Name); err != nil {
		t.Fatal(err)
	}
	if file, err := route.LoadRoutes(lock); err != nil || len(file.Routes) != 0 {
		t.Fatalf("desired route was not removed: %+v, %v", file, err)
	}
	pinned.Type = route.RuleRouted
	if err := route.CheckNameReservation(lock, pinned, true, disk, disk); cli.ExitCode(err) != 3 {
		t.Fatalf("WAL allowed a new rule-routed route to reuse an unpublished pinned name: %v", err)
	}

	var order []string
	txReader := readTx(func() (*store.ApplyTransaction, error) {
		order = append(order, "wal")
		// The publisher finishes W2 and W3 before this read of the WAL.
		// Reading state first would miss the reservation in both files.
		published := publishedState(candidate.Name, 2, 10809)
		published.ConfigDir = paths.ConfigDir
		writeRouteJSON(t, root, store.RuntimeStateFile, published)
		if err := root.RemoveFile(store.ApplyTxFile); err != nil {
			t.Fatal(err)
		}
		return disk.ReadInFlightTx()
	})
	stateReader := readState(func() (store.RuntimeState, error) {
		order = append(order, "state")
		return disk.ReadRuntimeState()
	})
	if err := route.CheckNameReservation(lock, candidate, true, txReader, stateReader); cli.ExitCode(err) != 3 {
		t.Fatalf("state-to-WAL read order missed a published route reservation: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"wal", "state"}) {
		t.Fatalf("reservation read order: %v", order)
	}
	candidate.Type = route.Pinned
	if err := route.CheckNameReservation(lock, candidate, false, disk, disk); err != nil {
		t.Fatalf("same-type existing route should be editable: %v", err)
	}
	if err := route.CheckNameReservation(lock, candidate, true, disk, disk); cli.ExitCode(err) != 3 {
		t.Fatalf("published route did not reserve its name from a fresh same-type declaration: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	shared, err := paths.LockConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	if err := route.CheckNameReservation(shared, candidate, true, nil, nil); cli.ExitCode(err) != 3 {
		t.Fatalf("reservation check must require LOCK_EX: %v", err)
	}
}

func TestUnitRouteResolverExternalReservation(t *testing.T) {
	paths := routePaths(t)
	root := routeStateDir(t, paths)
	disk := route.DiskRuntime{State: root, ConfigDir: paths.ConfigDir}
	resolver := route.Resolver{State: disk, Tx: disk}
	declared := route.Route{Name: "shared", Type: route.External, ProxyURL: "http://proxy.invalid:1080"}
	cfg := store.DefaultConfig()
	checkExternal := func() {
		t.Helper()
		resolved, err := resolver.Resolve(declared, cfg)
		if err != nil || resolved.ProxyURL != declared.ProxyURL {
			t.Fatalf("offline external resolution: %+v, %v", resolved, err)
		}
	}
	checkExternal()
	writeRouteJSON(t, root, store.RuntimeStateFile, publishedState("other", 1, 10809))
	checkExternal()

	state := publishedState(declared.Name, 2, 10809)
	writeRouteJSON(t, root, store.RuntimeStateFile, state)
	_, err := resolver.Resolve(declared, cfg)
	requireUnavailable(t, err, "route_unavailable", "route_type_conflict")

	state.ConfigDir = filepath.Join(t.TempDir(), "other-config")
	writeRouteJSON(t, root, store.RuntimeStateFile, state)
	writeRouteJSON(t, root, store.ApplyTxFile, store.ApplyTransaction{
		TxID: "fixture", CandidateRouteNames: []string{declared.Name},
	})
	_, err = resolver.Resolve(declared, cfg)
	requireUnavailable(t, err, "route_unavailable", "apply_in_progress")

	if err := root.WriteFileAtomic(store.ApplyTxFile, []byte("{"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	_, err = resolver.Resolve(declared, cfg)
	requireUnavailable(t, err, "route_unavailable", "apply_in_progress")

	if err := root.RemoveFile(store.ApplyTxFile); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(declared, cfg); cli.ExitCode(err) != 3 {
		t.Fatalf("external route concealed a state ownership mismatch: %v", err)
	}
	if err := root.WriteFileAtomic(store.RuntimeStateFile, []byte("{"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(declared, cfg); cli.ExitCode(err) != 3 {
		t.Fatalf("external route concealed corrupt runtime state: %v", err)
	}
}

func TestUnitRouteResolver(t *testing.T) {
	cfg := store.DefaultConfig()
	cfg.Env.DefaultNoProxy = []string{"localhost", "::1"}
	external := route.Route{Name: "outside", Type: route.External, ProxyURL: "socks5h://[::1]:1080",
		NoProxy: []string{"::1", ".example"}}
	resolved, err := (route.Resolver{}).Resolve(external, cfg)
	if err != nil || resolved.ProxyURL != external.ProxyURL || resolved.NoProxy != "localhost,::1,.example" ||
		!reflect.DeepEqual(resolved.NoProxyList, []string{"localhost", "::1", ".example"}) {
		t.Fatalf("external route: %+v, %v", resolved, err)
	}

	declared := route.Route{Name: "managed", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: 10000,
		NoProxy: []string{"unpublished.example"}}
	state := publishedState(declared.Name, 1, 10809)
	resolver := cleanResolver(state)
	var checks []string
	resolver.Tx = readTx(func() (*store.ApplyTransaction, error) {
		checks = append(checks, "wal")
		return &store.ApplyTransaction{AffectedRoutes: []string{"another"}}, nil
	})
	resolver.Taint = readTaint(func(group string) (bool, error) {
		checks = append(checks, "taint")
		if group != "hoopa-route::managed" {
			t.Fatalf("bad selector group: %q", group)
		}
		return false, nil
	})
	resolver.State = readState(func() (store.RuntimeState, error) {
		checks = append(checks, "state")
		return state, nil
	})
	resolver.Core = checkCore(func(host string, port uint16) (bool, error) {
		checks = append(checks, "liveness")
		if host != "::1" || port != 10809 {
			t.Fatalf("liveness must use published endpoint, got %s port %d", host, port)
		}
		return true, nil
	})
	resolved, err = resolver.Resolve(declared, cfg)
	if err != nil || resolved.ProxyURL != "http://[::1]:10809" || resolved.NoProxy != "published.example" {
		t.Fatalf("managed route should use published data: %+v, %v", resolved, err)
	}
	wantChecks := []string{"wal", "taint", "state", "liveness", "wal", "taint", "state"}
	if !reflect.DeepEqual(checks, wantChecks) {
		t.Fatalf("seqlock order %v, want %v", checks, wantChecks)
	}
}

func TestUnitRouteResolverGenerationDrift(t *testing.T) {
	declared := route.Route{Name: "managed", Type: route.Pinned}
	for _, tc := range []struct {
		name        string
		generations []uint64
		wantPort    string
	}{
		{"second attempt succeeds", []uint64{1, 2, 2, 2}, "10802"},
		{"third attempt succeeds", []uint64{1, 2, 2, 3, 3, 3}, "10803"},
		{"drift exhausts three attempts", []uint64{1, 2, 2, 3, 3, 4}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := cleanResolver(store.RuntimeState{})
			reads, lives := 0, 0
			resolver.State = readState(func() (store.RuntimeState, error) {
				if reads >= len(tc.generations) {
					t.Fatal("read beyond the attempt bound")
				}
				generation := tc.generations[reads]
				reads++
				return publishedState(declared.Name, generation, uint16(10800+generation)), nil
			})
			resolver.Core = checkCore(func(string, uint16) (bool, error) { lives++; return true, nil })
			got, err := resolver.Resolve(declared, store.DefaultConfig())
			if tc.wantPort == "" {
				requireUnavailable(t, err, "route_unavailable", "apply_in_progress")
			} else if err != nil || got.ProxyURL != "http://[::1]:"+tc.wantPort {
				t.Fatalf("resolver got %+v, %v", got, err)
			}
			if reads != len(tc.generations) || lives != reads/2 {
				t.Fatalf("attempt count: %d state reads and %d liveness checks", reads, lives)
			}
		})
	}
}

func TestUnitRouteResolverFailClosed(t *testing.T) {
	declared := route.Route{Name: "managed", Type: route.Pinned}
	for _, tc := range []struct {
		reason string
		change func(*route.Resolver)
	}{
		{"unpublished", func(r *route.Resolver) {
			r.State = readState(func() (store.RuntimeState, error) { return store.RuntimeState{}, nil })
		}},
		{"core_stopped", func(r *route.Resolver) {
			state := publishedState(declared.Name, 1, 10809)
			active := state.Routes[declared.Name]
			active.Status, active.Reason = "unavailable", "core_stopped"
			state.Routes[declared.Name] = active
			r.State = readState(func() (store.RuntimeState, error) { return state, nil })
		}},
		{"listener_missing", func(r *route.Resolver) {
			r.Core = checkCore(func(string, uint16) (bool, error) { return false, nil })
		}},
		{"identity_unverified", func(r *route.Resolver) {
			r.Core = checkCore(func(string, uint16) (bool, error) { return false, fs.ErrPermission })
		}},
		{"apply_in_progress", func(r *route.Resolver) {
			r.Tx = readTx(func() (*store.ApplyTransaction, error) {
				return &store.ApplyTransaction{AffectedRoutes: []string{declared.Name}}, nil
			})
		}},
		{"apply_in_progress", func(r *route.Resolver) {
			reads := 0
			r.Tx = readTx(func() (*store.ApplyTransaction, error) {
				reads++
				if reads == 2 {
					return &store.ApplyTransaction{AffectedRoutes: []string{declared.Name}}, nil
				}
				return nil, nil
			})
		}},
		{"selector_write_unconfirmed", func(r *route.Resolver) {
			r.Taint = readTaint(func(string) (bool, error) { return false, fs.ErrPermission })
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			resolver := cleanResolver(publishedState(declared.Name, 1, 10809))
			tc.change(&resolver)
			_, err := resolver.Resolve(declared, store.DefaultConfig())
			requireUnavailable(t, err, "route_unavailable", tc.reason)
		})
	}
	if _, err := (route.Resolver{}).Resolve(route.Route{}, store.DefaultConfig()); err == nil {
		t.Fatal("missing declaration resolved")
	} else {
		requireUnavailable(t, err, "route_not_found", "")
	}
}

func TestUnitRouteSelectorTaintStableGeneration(t *testing.T) {
	paths := routePaths(t)
	root := routeStateDir(t, paths)
	declared := route.Route{Name: "managed", Type: route.Pinned}
	disk := route.DiskRuntime{State: root, ConfigDir: paths.ConfigDir}
	state := publishedState(declared.Name, 7, 10809)
	state.ConfigDir = paths.ConfigDir
	writeRouteJSON(t, root, store.RuntimeStateFile, state)
	identity := route.NativeCoreIdentity(12345, "fixture-boot", 500)
	writeRouteJSON(t, root, "core.json", identity)
	taint := route.SelectorTaint{CoreIdentity: identity, TaintedGroups: []string{"hoopa-route::managed"}}
	livenessChecks := 0
	proc := route.DiskTaintReader{State: root, Alive: func(got route.CoreIdentity) (bool, error) {
		if got != identity {
			t.Fatalf("taint liveness checked wrong process: %+v", got)
		}
		livenessChecks++
		return true, nil
	}}
	resolver := route.Resolver{
		State: disk, Tx: disk, Taint: proc,
		Core: checkCore(func(string, uint16) (bool, error) {
			// Standalone selection writes taint without changing generation.
			writeRouteJSON(t, root, "selector-taint.json", taint)
			return true, nil
		}),
	}
	_, err := resolver.Resolve(declared, store.DefaultConfig())
	requireUnavailable(t, err, "route_unavailable", "selector_write_unconfirmed")
	unchanged, err := disk.ReadRuntimeState()
	if err != nil || unchanged.Generation != 7 || livenessChecks != 1 {
		t.Fatalf("taint post-check should block at stable generation: %+v, %d, %v", unchanged, livenessChecks, err)
	}

	resolver.Core = checkCore(func(string, uint16) (bool, error) {
		t.Fatal("already-tainted route reached listener check")
		return false, nil
	})
	_, err = resolver.Resolve(declared, store.DefaultConfig())
	requireUnavailable(t, err, "route_unavailable", "selector_write_unconfirmed")

	proc.Alive = func(route.CoreIdentity) (bool, error) { return false, nil }
	if got, err := proc.IsTainted("hoopa-route::managed"); got || err != nil {
		t.Fatalf("dead PID taint: %t, %v", got, err)
	}
	if runtime.GOOS == "darwin" {
		taint.StartTime++
	} else {
		taint.Starttime++
	}
	writeRouteJSON(t, root, "selector-taint.json", taint)
	proc.Alive = func(route.CoreIdentity) (bool, error) {
		t.Fatal("taint from previous PID identity should be ignored")
		return false, nil
	}
	if got, err := proc.IsTainted("hoopa-route::managed"); got || err != nil {
		t.Fatalf("reused PID taint: %t, %v", got, err)
	}
	if err := root.WriteFileAtomic("selector-taint.json", []byte("{"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	_, err = resolver.Resolve(declared, store.DefaultConfig())
	requireUnavailable(t, err, "route_unavailable", "selector_write_unconfirmed")

	if err := root.RemoveFile("selector-taint.json"); err != nil {
		t.Fatal(err)
	}
	state.ConfigDir = filepath.Join(t.TempDir(), "different-config")
	writeRouteJSON(t, root, store.RuntimeStateFile, state)
	if _, err := resolver.Resolve(declared, store.DefaultConfig()); cli.ExitCode(err) != 3 {
		t.Fatalf("runtime config_dir mismatch must fail exit 3: %v", err)
	}
}

func TestUnitRouteResolverInvalidVisibilityArrays(t *testing.T) {
	declared := route.Route{Name: "managed", Type: route.Pinned}
	taintRecord := map[string]any{"boot_id": "fixture", "pid": 12345, "starttime": 500}
	if runtime.GOOS == "darwin" {
		taintRecord = map[string]any{"boot_session": "fixture", "pid": 12345, "start_time": 500}
	}
	for _, tc := range []struct {
		file, field, reason string
		record              map[string]any
	}{
		{"selector-taint.json", "tainted_groups", "selector_write_unconfirmed", taintRecord},
		{store.ApplyTxFile, "affected_routes", "apply_in_progress",
			map[string]any{"tx_id": "fixture", "candidate_route_names": []string{}}},
		{store.ApplyTxFile, "candidate_route_names", "apply_in_progress",
			map[string]any{"tx_id": "fixture", "affected_routes": []string{}}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			paths := routePaths(t)
			root := routeStateDir(t, paths)
			resolver := cleanResolver(publishedState(declared.Name, 1, 10809))
			resolver.Tx = route.DiskRuntime{State: root, ConfigDir: paths.ConfigDir}
			resolver.Taint = route.DiskTaintReader{State: root}

			for _, array := range []string{`[null]`, `[123]`, `[""]`, `[" "]`} {
				t.Run(array, func(t *testing.T) {
					tc.record[tc.field] = json.RawMessage(array)
					writeRouteJSON(t, root, tc.file, tc.record)
					_, err := resolver.Resolve(declared, store.DefaultConfig())
					requireUnavailable(t, err, "route_unavailable", tc.reason)
				})
			}
			tc.record[tc.field] = []string{}
			writeRouteJSON(t, root, tc.file, tc.record)
			if _, err := resolver.Resolve(declared, store.DefaultConfig()); err != nil {
				t.Fatalf("empty %s array blocked resolution: %v", tc.field, err)
			}
		})
	}
}

type readState func() (store.RuntimeState, error)

func (f readState) ReadRuntimeState() (store.RuntimeState, error) { return f() }

type readTx func() (*store.ApplyTransaction, error)

func (f readTx) ReadInFlightTx() (*store.ApplyTransaction, error) { return f() }

type readTaint func(string) (bool, error)

func (f readTaint) IsTainted(groupName string) (bool, error) { return f(groupName) }

type checkCore func(string, uint16) (bool, error)

func (f checkCore) OwnsListener(host string, port uint16) (bool, error) { return f(host, port) }

func cleanResolver(s store.RuntimeState) route.Resolver {
	return route.Resolver{
		State: readState(func() (store.RuntimeState, error) { return s, nil }),
		Tx:    readTx(func() (*store.ApplyTransaction, error) { return nil, nil }),
		Taint: readTaint(func(string) (bool, error) { return false, nil }),
		Core:  checkCore(func(string, uint16) (bool, error) { return true, nil }),
	}
}

func publishedState(name string, generation uint64, port uint16) store.RuntimeState {
	return store.RuntimeState{Generation: generation, ActiveSnapshotID: "fixture", CoreHealth: "healthy",
		Routes: map[string]store.ActiveRouteState{
			name: {Type: string(route.Pinned), ListenHost: "::1", ListenPort: port, ProxyURL: route.ListenProxyURL("::1", port),
				Status: "available", NoProxy: []string{"published.example"}},
		},
	}
}

func requireUnavailable(t *testing.T, err error, code, reason string) {
	t.Helper()
	var unavailable *route.UnavailableError
	if !errors.As(err, &unavailable) || cli.ExitCode(err) != 6 ||
		unavailable.Code != code || unavailable.Reason != reason {
		t.Fatalf("want exit 6 %s/%s, got %v", code, reason, err)
	}
}

func routePaths(t *testing.T) store.Paths {
	t.Helper()
	paths, err := store.ResolvePaths(filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func routeStateDir(t *testing.T, paths store.Paths) *store.Root {
	t.Helper()
	root, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func writeRouteJSON(t *testing.T, root *store.Root, name string, value any) {
	t.Helper()
	if err := root.WriteJSONAtomic(name, value); err != nil {
		t.Fatal(err)
	}
}

func TestUnitRouteStrategyValidation(t *testing.T) {
	cfg := store.DefaultConfig()
	subs := map[string]struct{}{"sub-a": {}}
	base := route.Route{Name: "sample", Type: route.Pinned, ListenPort: 10808, Subscriptions: []string{"sub-a"}}

	intPtr := func(v int) *int { return &v }
	boolPtr := func(v bool) *bool { return &v }

	// Valid strategies & options.
	for _, tc := range []struct {
		name string
		edit func(*route.Route)
	}{
		{"default select", func(r *route.Route) {}},
		{"explicit select", func(r *route.Route) { r.Strategy = "select" }},
		{"url-test defaults", func(r *route.Route) { r.Strategy = "url-test" }},
		{"url-test with options", func(r *route.Route) {
			r.Strategy = "url-test"
			r.StrategyOptions = &route.StrategyOptions{
				URL: "https://probe.invalid/204", Interval: intPtr(60), Tolerance: intPtr(0), Timeout: intPtr(3000), Lazy: boolPtr(false),
			}
		}},
		{"fallback with options", func(r *route.Route) {
			r.Strategy = "fallback"
			r.StrategyOptions = &route.StrategyOptions{
				URL: "http://probe.invalid/204", Interval: intPtr(15), Timeout: intPtr(500), Lazy: boolPtr(true),
			}
		}},
	} {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			r := base
			tc.edit(&r)
			if err := route.ValidateRoutes([]route.Route{r}, cfg, "", subs); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	// EffectiveStrategyOptions defaults.
	eff := base.EffectiveStrategyOptions(cfg)
	if eff.URL != cfg.Probe.URL || eff.Interval != 300 || eff.Tolerance != 50 || eff.Timeout != cfg.Probe.TimeoutMS || !eff.Lazy {
		t.Fatalf("unexpected default strategy options: %+v", eff)
	}

	// Invalid strategy configs.
	for _, tc := range []struct {
		name string
		r    route.Route
	}{
		{"unknown strategy", func() route.Route { r := base; r.Strategy = "load-balance"; return r }()},
		{"select with options", func() route.Route {
			r := base
			r.Strategy = "select"
			r.StrategyOptions = &route.StrategyOptions{Interval: intPtr(60)}
			return r
		}()},
		{"default select with options", func() route.Route {
			r := base
			r.StrategyOptions = &route.StrategyOptions{Interval: intPtr(60)}
			return r
		}()},
		{"external with strategy", route.Route{Name: "ext", Type: route.External, ProxyURL: "http://127.0.0.1:8080", Strategy: "url-test"}},
		{"external with options", route.Route{Name: "ext", Type: route.External, ProxyURL: "http://127.0.0.1:8080", StrategyOptions: &route.StrategyOptions{Interval: intPtr(60)}}},
		{"fallback with tolerance", func() route.Route {
			r := base
			r.Strategy = "fallback"
			r.StrategyOptions = &route.StrategyOptions{Tolerance: intPtr(50)}
			return r
		}()},
		{"interval too low", func() route.Route {
			r := base
			r.Strategy = "url-test"
			r.StrategyOptions = &route.StrategyOptions{Interval: intPtr(14)}
			return r
		}()},
		{"interval too high", func() route.Route {
			r := base
			r.Strategy = "url-test"
			r.StrategyOptions = &route.StrategyOptions{Interval: intPtr(86401)}
			return r
		}()},
		{"tolerance negative", func() route.Route {
			r := base
			r.Strategy = "url-test"
			r.StrategyOptions = &route.StrategyOptions{Tolerance: intPtr(-1)}
			return r
		}()},
		{"tolerance too high", func() route.Route {
			r := base
			r.Strategy = "url-test"
			r.StrategyOptions = &route.StrategyOptions{Tolerance: intPtr(5001)}
			return r
		}()},
		{"timeout too low", func() route.Route {
			r := base
			r.Strategy = "fallback"
			r.StrategyOptions = &route.StrategyOptions{Timeout: intPtr(499)}
			return r
		}()},
		{"timeout too high", func() route.Route {
			r := base
			r.Strategy = "fallback"
			r.StrategyOptions = &route.StrategyOptions{Timeout: intPtr(30001)}
			return r
		}()},
		{"bad probe url", func() route.Route {
			r := base
			r.Strategy = "url-test"
			r.StrategyOptions = &route.StrategyOptions{URL: "http://user:pass@probe.invalid/204"}
			return r
		}()},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := route.ValidateRoutes([]route.Route{tc.r}, cfg, "", subs); cli.ExitCode(err) != 3 {
				t.Fatalf("expected exit 3 validation error, got %v", err)
			}
		})
	}

	// ValidateSelectionNode accepts namespaced nodes and valid hoopa-auto::<route>.
	for _, valid := range []string{"sub-a::HK-01", "hoopa-auto::overseas", "hoopa-auto::pin-us"} {
		if err := route.ValidateSelectionNode(valid); err != nil {
			t.Fatalf("ValidateSelectionNode(%q) failed: %v", valid, err)
		}
	}
	for _, bad := range []string{"HK-01", "hoopa-route::overseas", "hoopa-auto::", "hoopa-auto::direct", "hoopa-auto::BAD"} {
		if err := route.ValidateSelectionNode(bad); err == nil {
			t.Fatalf("ValidateSelectionNode(%q) unexpectedly passed", bad)
		}
	}
}

func TestUnitRouteRuleModeValidation(t *testing.T) {
	cfg := store.DefaultConfig()
	subs := map[string]struct{}{"sub-a": {}, "sub-b": {}}

	single := route.Route{Name: "split", Type: route.RuleRouted, ListenPort: 10808, Subscriptions: []string{"sub-a"}}
	multi := route.Route{Name: "split", Type: route.RuleRouted, ListenPort: 10808, Subscriptions: []string{"sub-a", "sub-b"}}

	// Valid rule modes.
	for _, tc := range []struct {
		name       string
		r          route.Route
		wantMode   string
		wantSource string
	}{
		{"default custom", single, "custom", ""},
		{"explicit custom", func() route.Route { r := single; r.RuleMode = "custom"; return r }(), "custom", ""},
		{"single-sub hybrid implicit source", func() route.Route { r := single; r.RuleMode = "hybrid"; return r }(), "hybrid", "sub-a"},
		{"single-sub subscription implicit source", func() route.Route { r := single; r.RuleMode = "subscription"; return r }(), "subscription", "sub-a"},
		{"multi-sub hybrid explicit source", func() route.Route { r := multi; r.RuleMode = "hybrid"; r.RuleSource = "sub-b"; return r }(), "hybrid", "sub-b"},
		{"multi-sub subscription explicit source", func() route.Route { r := multi; r.RuleMode = "subscription"; r.RuleSource = "sub-a"; return r }(), "subscription", "sub-a"},
	} {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := route.ValidateRoutes([]route.Route{tc.r}, cfg, "", subs); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.r.EffectiveRuleMode() != tc.wantMode || tc.r.EffectiveRuleSource() != tc.wantSource {
				t.Fatalf("effective=(%q,%q), want (%q,%q)", tc.r.EffectiveRuleMode(), tc.r.EffectiveRuleSource(), tc.wantMode, tc.wantSource)
			}
		})
	}

	// Invalid rule modes.
	for _, tc := range []struct {
		name string
		r    route.Route
	}{
		{"unknown rule_mode", func() route.Route { r := single; r.RuleMode = "auto"; return r }()},
		{"custom with rule_source", func() route.Route { r := single; r.RuleMode = "custom"; r.RuleSource = "sub-a"; return r }()},
		{"default custom with rule_source", func() route.Route { r := single; r.RuleSource = "sub-a"; return r }()},
		{"multi-sub hybrid missing rule_source", func() route.Route { r := multi; r.RuleMode = "hybrid"; return r }()},
		{"multi-sub subscription missing rule_source", func() route.Route { r := multi; r.RuleMode = "subscription"; return r }()},
		{"rule_source not bound to route", func() route.Route { r := single; r.RuleMode = "hybrid"; r.RuleSource = "sub-b"; return r }()},
		{"pinned with rule_mode", route.Route{Name: "pin", Type: route.Pinned, ListenPort: 10808, Subscriptions: []string{"sub-a"}, RuleMode: "hybrid"}},
		{"pinned with rule_source", route.Route{Name: "pin", Type: route.Pinned, ListenPort: 10808, Subscriptions: []string{"sub-a"}, RuleSource: "sub-a"}},
		{"external with rule_mode", route.Route{Name: "ext", Type: route.External, ProxyURL: "http://127.0.0.1:8080", RuleMode: "custom"}},
		{"external with rule_source", route.Route{Name: "ext", Type: route.External, ProxyURL: "http://127.0.0.1:8080", RuleSource: "sub-a"}},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := route.ValidateRoutes([]route.Route{tc.r}, cfg, "", subs); cli.ExitCode(err) != 3 {
				t.Fatalf("expected exit 3 validation error, got %v", err)
			}
		})
	}
}
