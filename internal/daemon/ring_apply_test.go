package daemon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const applyRingYAML = "schema_version: v2\nnode: {magic_dns_suffix: lab.ts.net}\n"
const applyRoutesYAML = "schema_version: v1\nroutes: [{name: private, type: rule-routed, listen_port: 21357, rule_mode: rules, ring: auto}]\n"

func testTrueBinary(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("locate true binary: %v", err)
	}
	return path
}

func TestRingApply(t *testing.T) {
	s, _ := unitServer(t)
	root, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer root.Close()
	cfg := store.DefaultConfig()
	cfg.Core.Binary = testTrueBinary(t)
	us1Must(t, store.WriteConfig(root, cfg))
	write := func(file, raw string) {
		t.Helper()
		us1Must(t, root.WriteFileAtomic(file, []byte(raw), store.PrivateFileMode))
	}
	write(store.RoutesFile, applyRoutesYAML)
	before, err := s.state.ReadFile(store.RuntimeStateFile)
	us1Must(t, err)
	for _, test := range []struct{ config, reason string }{{"schema_version: v2\n", "ring_suffix_required"}, {"schema_version: v2\nunknown: true\n", "invalid_ring_config"}} {
		write(store.RingConfigFile, test.config)
		if _, err := compiler.DryRun(t.Context(), s.paths, "", nil); err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Fatalf("dry run %v", err)
		}
		if _, err := s.apply(t.Context()); err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Fatalf("apply %v", err)
		}
	}
	write(store.RingConfigFile, applyRingYAML)
	verify := func(_ context.Context, _, fd, _ *os.File) ([]byte, error) {
		raw := make([]byte, 8192)
		n, err := fd.ReadAt(raw, 0)
		if n == 0 {
			return nil, err
		}
		raw = raw[:n]
		if !bytes.Contains(raw, []byte("type: reject")) || bytes.Contains(raw, []byte("password:")) {
			t.Fatal("dry run did not retain reject proxy")
		}
		return nil, nil
	}
	dry, err := compiler.DryRun(t.Context(), s.paths, "", verify)
	us1Must(t, err)
	if !dry.RingReferenced || dry.Starts+dry.Reloads != 0 {
		t.Fatal("dry run caused runtime changes")
	}
	if _, ok := ringPublications.Load(s); ok {
		t.Fatal("offline validation started a bridge")
	}
	attempts := 0
	s.opts.ValidateExec = func(_ context.Context, _, fd, _ *os.File) ([]byte, error) {
		raw := make([]byte, 8192)
		n, _ := fd.ReadAt(raw, 0)
		if !bytes.Contains(raw[:n], []byte("type: socks5")) || !bytes.Contains(raw[:n], []byte("password:")) {
			t.Fatal("live validation missing binding")
		}
		attempts++
		write(store.RingConfigFile, strings.ReplaceAll(applyRingYAML, "lab.", strings.Repeat("a", attempts)+"."))
		return nil, nil
	}
	_, err = s.apply(t.Context())
	var info *store.ErrorInfo
	if !errors.As(err, &info) || info.Code != "generation_conflict" || attempts != 3 {
		t.Fatalf("did not recheck ring.yaml under publication lock: %d %v", attempts, err)
	}
	after, err := s.state.ReadFile(store.RuntimeStateFile)
	us1Must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("failed apply changed active publication")
	}
}

func TestRingApplyMihomoRollback(t *testing.T) {
	if _, err := os.Stat(us1Mihomo); os.IsNotExist(err) {
		t.Skip("local official Mihomo unavailable")
	}
	f := us2New(t, us1BuildCLI(t))
	f.a.Type = route.RuleRouted
	f.a.Ring = "auto"
	f.b = route.Route{Name: "private", Type: route.Pinned, ListenHost: "127.0.0.1", ListenPort: f.b.ListenPort, Target: "ring"}
	f.routes(f.a, f.b)
	us1Must(t, f.input.WriteFileAtomic(store.RingConfigFile, []byte(applyRingYAML), store.PrivateFileMode))
	f.cliJSON(0, "apply", "--dry-run")
	f.start()
	us1Must(t, f.input.WriteFileAtomic(store.RingConfigFile, []byte("schema_version: v2\n"), store.PrivateFileMode))
	for _, args := range [][]string{{"apply", "--dry-run"}, {"apply"}} {
		if out := f.cliJSON(3, args...); out.Error == nil || out.Error.Code != "ring_suffix_required" {
			t.Fatalf("wrong suffix error %+v", out.Error)
		}
	}
	us1Must(t, f.input.WriteFileAtomic(store.RingConfigFile, []byte(applyRingYAML), store.PrivateFileMode))
	first := f.apply(1, 1)
	stored, err := store.ReadSnapshot(f.state, first.SnapshotID)
	us1Must(t, err)
	if !bytes.Contains(stored.YAML, []byte("type: reject")) || bytes.Contains(stored.YAML, []byte("fingerprint:")) || bytes.Contains(stored.YAML, []byte("password:")) {
		t.Fatal("invalid persisted proxy")
	}
	// Use the real managed core and TLS hop with a local in-memory peer.
	// No plugin, public DNS or remote Tailnet is required.
	var publication *ringPublication
	ringPublications.Range(func(key, value any) bool {
		if key.(*Server).paths.StateDir == f.paths.StateDir {
			publication = value.(*ringPublication)
			return false
		}
		return true
	})
	if publication == nil {
		t.Fatal("missing live Ring publication")
	}
	binding := publication.bridge.Binding()
	publication.bridge.SetDial(func(_ context.Context, host string, port uint16, _ string) (net.Conn, error) {
		if host != "build.lab.ts.net" || port != 22 {
			return nil, errors.New("unexpected target")
		}
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	})
	echo := func(r route.Route) {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", r.ListenPort), time.Second)
		us1Must(t, err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = io.WriteString(c, "CONNECT build.lab.ts.net:22 HTTP/1.1\r\nHost: build.lab.ts.net:22\r\n\r\n")
		us1Must(t, err)
		reader := bufio.NewReader(c)
		reply, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		us1Must(t, err)
		defer reply.Body.Close()
		if reply.StatusCode != 200 {
			t.Fatalf("CONNECT status %d", reply.StatusCode)
		}
		_, err = io.WriteString(c, "ring")
		us1Must(t, err)
		var buf [4]byte
		_, err = io.ReadFull(reader, buf[:])
		us1Must(t, err)
		if string(buf[:]) != "ring" {
			t.Fatal("bridge echo mismatch")
		}
	}
	echo(f.b)
	echo(f.a)
	publication.bridge.RevokeAll()
	if publication.bridge.Binding() != binding {
		t.Fatal("revoke replaced the TLS endpoint")
	}
	f.cliJSON(0, "select", "a", "ring")
	assertSelection := func() {
		t.Helper()
		sel, err := readSelections(f.state)
		us1Must(t, err)
		if got := sel.Routes["a"]; got.DesiredNode != "ring" || got.EffectiveNode != "ring" || got.FallbackActive {
			t.Fatalf("lost selection %+v", got)
		}
	}
	assertSelection()
	f.apply(0, 0)
	f.stopPID()
	f.apply(1, 1)
	assertSelection()
	f.stopControl()
	f.start()
	f.apply(0, 0)
	assertSelection()
	foreign := f.occupy()
	f.routes(f.a, f.b, us1Route("conflict", route.Pinned, "127.0.0.1", us2Port(foreign), us2First))
	reply := f.api(http.MethodPost, "/v1/apply", map[string]bool{"dry_run": false}, http.StatusInternalServerError)
	if reply.Error == nil || reply.Error.Code != "apply_rolled_back" {
		t.Fatalf("rollback failed: %+v", reply.Error)
	}
	if current := f.stateData(); current.ActiveSnapshotID != first.SnapshotID || current.LKGSnapshotID != first.SnapshotID || current.CoreHealth != "healthy" {
		t.Fatal("LKG was not restored")
	}
	assertSelection()
}

func setupRingApplyUnitServer(t *testing.T, ringYAML, routesYAML string, withRunningCore bool) (*Server, *store.Root, *apiTestPlugin) {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	us1Must(t, err)
	daemonLock, err := paths.LockDaemon()
	us1Must(t, err)
	t.Cleanup(func() { _ = daemonLock.Close() })
	state := daemonLock.Root()

	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	us1Must(t, err)
	t.Cleanup(func() { _ = cfgRoot.Close() })

	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = io.WriteString(w, `{"version":"v1.19.36"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_, _ = io.WriteString(w, `{"proxies":{}}`)
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(ctrlSrv.Close)

	selfPath, err := os.Executable()
	us1Must(t, err)
	falsePath, err := exec.LookPath("false")
	us1Must(t, err)

	cfg := store.DefaultConfig()
	cfg.Core.ControllerListen = ctrlSrv.Listener.Addr().String()
	if withRunningCore {
		cfg.Core.Binary = selfPath
	} else {
		cfg.Core.Binary = falsePath
	}
	us1Must(t, store.WriteConfig(cfgRoot, cfg))
	us1Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, []byte(routesYAML), store.PrivateFileMode))
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(ringYAML), store.PrivateFileMode))

	st, err := store.InitializeRingState(state)
	us1Must(t, err)
	us1Must(t, st.BindTailnet(store.RingTailnetBinding{
		TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net",
		NodeKeyHash: store.SHA256Hex([]byte("test-key")), StableID: "self", IdentityMode: "persistent",
	}))
	us1Must(t, st.Close())

	s := &Server{
		paths:      paths,
		daemonLock: daemonLock,
		state:      state,
		discovery:  store.DaemonDiscovery{Listen: "127.0.0.1:17899", PID: os.Getpid()},
		opts: Options{
			SettlementTimeout: 3 * time.Second,
			PeerVerify:        func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil },
			ValidateExec:      func(_ context.Context, _, _, _ *os.File) ([]byte, error) { return nil, nil },
		},
	}
	s.probeBudgetCond = sync.NewCond(&s.probeBudgetMu)
	s.shutdown.preflightCtx, s.shutdown.preflightCancel = context.WithCancel(context.Background())
	t.Cleanup(s.shutdown.preflightCancel)
	s.current = store.RuntimeState{ConfigDir: paths.ConfigDir, CoreHealth: "stopped", Routes: map[string]store.ActiveRouteState{}}
	us1Must(t, state.WriteJSONAtomic(store.RuntimeStateFile, s.current))

	var plugin *apiTestPlugin
	mgr, err := ring.NewManager(paths, state, ring.Options{
		SleepMonitor:     &apiSleepMonitor{supported: true},
		PortReservations: s.ringPortReservations,
		LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
			p := newAPITestPlugin(id)
			plugin = p
			return p, p.kill, p.done, nil
		},
	})
	us1Must(t, err)
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })
	s.ring = mgr

	// Bring Ring up in bidirectional mode so plugin is initialized and live.
	us1Must(t, mgr.SetMode(t.Context(), ring.ModeRequest{
		ID: wire.NewID(), Expected: mgr.Snapshot().AuthGeneration, Mode: "bidirectional", For: time.Hour,
	}))
	s.initReconciledRingDigest()

	if withRunningCore {
		secret, err := store.NewCoreSecret()
		us1Must(t, err)
		_, err = store.EnsureCoreSecret(state, secret)
		us1Must(t, err)

		pid := os.Getpid()
		boot, err := platform.BootID()
		us1Must(t, err)
		starttime, err := platform.ProcessStarttime(pid)
		us1Must(t, err)
		exeDev, exeIno, err := platform.ProcessExeIdentity(pid)
		us1Must(t, err)

		lock, err := paths.LockConfigContext(t.Context(), true)
		us1Must(t, err)
		cand, err := s.compile(lock, secret)
		lock.Close()
		us1Must(t, err)
		us1Must(t, store.StageSnapshot(state, "0123456789abcdef", cand.Manifest, cand.YAML))
		provID, err := store.StageProvenance(state, cand.Provenance)
		us1Must(t, err)

		rt := core.CoreRuntimeState{
			ProcessIdentity: platform.ProcessIdentity{
				Platform: runtime.GOOS, BootID: boot, PID: pid, Starttime: starttime,
				UID: os.Getuid(), ExeDev: exeDev, ExeIno: exeIno,
			},
			ExePath:              selfPath,
			ControllerListen:     ctrlSrv.Listener.Addr().String(),
			LoadedGeoDataDigests: map[string]string{},
			StartedAt:            time.Now().UTC(),
		}
		us1Must(t, state.WriteJSONAtomic(core.RuntimeFile, rt))
		s.current = store.RuntimeState{
			ConfigDir:          paths.ConfigDir,
			CoreHealth:         "healthy",
			ActiveSnapshotID:   cand.Manifest.SnapshotID,
			LKGSnapshotID:      cand.Manifest.SnapshotID,
			ActiveProvenanceID: provID,
			Routes:             map[string]store.ActiveRouteState{},
		}
		us1Must(t, state.WriteJSONAtomic(store.RuntimeStateFile, s.current))
		s.publishedRuntime.Store(&s.current)
	}
	return s, cfgRoot, plugin
}

func TestRingApplyReconcileTightenAndDiagnostics(t *testing.T) {
	initialRingYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db, n-admin]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
inbound:
  default_ttl: 30m
  max_ttl: 2h
  warn_before: 1m
  allow_peers: [n-admin, n-ops]
diagnostics:
  passive: true
  alerts: false
`
	routesYAML := "schema_version: v1\nroutes: [{name: ext, type: external, proxy_url: http://127.0.0.1:18888}]\n"
	s, cfgRoot, plugin := setupRingApplyUnitServer(t, initialRingYAML, routesYAML, true)

	// Open a live inbound Gate with 1h TTL while max_ttl is 2h.
	opened, err := s.ring.OpenGate(t.Context(), wire.NewID(), s.ring.Snapshot().AuthGeneration, ring.GateOpenRequest{
		Name: "web", Target: "127.0.0.1:8080", ListenPort: 18080, TTL: time.Hour,
	})
	us1Must(t, err)
	if opened.LeaseRevision != 1 {
		t.Fatalf("initial lease revision = %d, want 1", opened.LeaseRevision)
	}

	// (a) Edit ONLY ring.yaml tightening allowed_peers and inbound.max_ttl while keeping inbound.allow_peers unchanged.
	tightTTLRYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
outbound:
  allowed_peers: [n-db]
  aliases:
    db.corp.internal: n-db
inbound:
  default_ttl: 5m
  max_ttl: 5m
  warn_before: 1m
  allow_peers: [n-admin, n-ops]
diagnostics:
  passive: true
  alerts: false
`
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(tightTTLRYAML), store.PrivateFileMode))

	res, err := s.apply(t.Context())
	us1Must(t, err)
	if res.record.Outcome != "applied" {
		t.Fatalf("ring.yaml-only tightening skipped as %q, want applied", res.record.Outcome)
	}
	if res.record.Starts != 0 || res.record.Reloads != 0 {
		t.Fatalf("ring.yaml-only tightening restarted/reloaded Mihomo: starts=%d reloads=%d", res.record.Starts, res.record.Reloads)
	}
	snap := s.ring.Snapshot()
	if !slices.Equal(snap.Policy.Outbound.AllowedPeers, []string{"n-db"}) {
		t.Fatalf("live AllowedPeers not narrowed: %v", snap.Policy.Outbound.AllowedPeers)
	}
	gates := s.ring.ListGates(t.Context())
	if len(gates) != 1 {
		t.Fatalf("expected 1 tightened gate, got %d", len(gates))
	}
	if gates[0].ShortenedBy != "max_ttl" || gates[0].ExpiresAt.After(opened.OpenedAt.Add(5*time.Minute+time.Second)) {
		t.Fatalf("gate TTL was not tightened to 5m max_ttl: shortened_by=%q expires=%v opened=%v",
			gates[0].ShortenedBy, gates[0].ExpiresAt, opened.OpenedAt)
	}
	if gates[0].LeaseRevision != 2 {
		t.Fatalf("gate revision after max_ttl tighten = %d, want 2", gates[0].LeaseRevision)
	}

	// Second apply with unchanged ring.yaml MUST be a clean noop.
	resNoop, err := s.apply(t.Context())
	us1Must(t, err)
	if resNoop.record.Outcome != "noop" {
		t.Fatalf("unchanged second apply outcome = %q, want noop", resNoop.record.Outcome)
	}

	// Daemon-only diagnostics.alerts edit with an open Gate MUST NOT trigger a spurious
	// GateRegistry.Tighten / plugin Prepare transaction or bump auth_generation.
	us1Must(t, s.ring.SetCapability(t.Context(), "relay", false, 0))
	beforeAlerts := s.ring.Snapshot()
	if !beforeAlerts.PerCapabilityStops.Relay.Active {
		t.Fatal("expected durable relay stop protection active before diagnostics edit")
	}
	plugin.mu.Lock()
	preparesBeforeAlerts := plugin.prepareCalls
	plugin.mu.Unlock()
	gateBeforeAlerts := s.ring.ListGates(t.Context())[0]

	alertsOnlyYAML := strings.Replace(tightTTLRYAML, "alerts: false", "alerts: true", 1)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(alertsOnlyYAML), store.PrivateFileMode))
	resAlerts, err := s.apply(t.Context())
	us1Must(t, err)
	if resAlerts.record.Outcome != "applied" || resAlerts.record.Starts != 0 || resAlerts.record.Reloads != 0 {
		t.Fatalf("alerts-only apply unexpected: %+v", resAlerts.record)
	}
	afterAlerts := s.ring.Snapshot()
	plugin.mu.Lock()
	preparesAfterAlerts := plugin.prepareCalls
	plugin.mu.Unlock()
	if afterAlerts.AuthGeneration != beforeAlerts.AuthGeneration || preparesAfterAlerts != preparesBeforeAlerts {
		t.Fatalf("alerts-only edit published spurious policy transaction: gen %d->%d prepares %d->%d",
			beforeAlerts.AuthGeneration, afterAlerts.AuthGeneration, preparesBeforeAlerts, preparesAfterAlerts)
	}
	if !afterAlerts.PerCapabilityStops.Relay.Active {
		t.Fatal("alerts-only edit cleared durable relay stop protection")
	}
	gateAfterAlerts := s.ring.ListGates(t.Context())[0]
	if gateAfterAlerts.LeaseRevision != gateBeforeAlerts.LeaseRevision || gateAfterAlerts.ExpiresAt.After(gateBeforeAlerts.ExpiresAt) {
		t.Fatalf("alerts-only edit mutated live gate: before=%+v after=%+v", gateBeforeAlerts, gateAfterAlerts)
	}

	// Diagnostics passive edit MUST NEVER clear durable stopping protection or extend deadlines.
	passiveOffYAML := strings.Replace(alertsOnlyYAML, "passive: true", "passive: false", 1)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(passiveOffYAML), store.PrivateFileMode))
	resDiag, err := s.apply(t.Context())
	us1Must(t, err)
	if resDiag.record.Outcome != "applied" || resDiag.record.Starts != 0 || resDiag.record.Reloads != 0 {
		t.Fatalf("diagnostics-only apply unexpected: %+v", resDiag.record)
	}
	afterDiag := s.ring.Snapshot()
	if !afterDiag.PerCapabilityStops.Relay.Active {
		t.Fatal("diagnostics-only edit cleared durable relay stop protection")
	}
	if afterDiag.Policy.Deadline.NotAfterUnixMS > afterAlerts.Policy.Deadline.NotAfterUnixMS {
		t.Fatalf("diagnostics-only edit extended outer deadline: %d > %d",
			afterDiag.Policy.Deadline.NotAfterUnixMS, afterAlerts.Policy.Deadline.NotAfterUnixMS)
	}
	gateAfterDiag := s.ring.ListGates(t.Context())[0]
	if gateAfterDiag.ExpiresAt.After(gateAfterAlerts.ExpiresAt) {
		t.Fatalf("diagnostics-only edit extended gate deadline: %v > %v", gateAfterDiag.ExpiresAt, gateAfterAlerts.ExpiresAt)
	}

	// (b) Tightening inbound.allow_peers while a Gate is open MUST close and permanently
	// retire the affected Gate instead of re-submitting its retired LeaseID to Prepare,
	// leaving the plugin alive and surviving outbound capabilities unbroken.
	narrowFilterYAML := strings.Replace(passiveOffYAML, "allow_peers: [n-admin, n-ops]", "allow_peers: [n-admin]", 1)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RingConfigFile, []byte(narrowFilterYAML), store.PrivateFileMode))
	resFilter, err := s.apply(t.Context())
	us1Must(t, err)
	if resFilter.record.Outcome != "applied" || resFilter.record.Starts != 0 || resFilter.record.Reloads != 0 {
		t.Fatalf("inbound.allow_peers apply unexpected: %+v", resFilter.record)
	}
	plugin.mu.Lock()
	mismatchErr := plugin.leaseMismatchErr
	pluginKilled := plugin.killed.Load()
	plugin.mu.Unlock()
	if mismatchErr != nil || pluginKilled {
		t.Fatalf("inbound.allow_peers apply violated plugin lease invariant or aborted plugin: mismatch=%v killed=%v", mismatchErr, pluginKilled)
	}
	afterFilter := s.ring.Snapshot()
	if afterFilter.Phase != "ready" || !afterFilter.Effective.Outbound || !afterFilter.Effective.Inbound {
		t.Fatalf("expected plugin ready with outbound+inbound after GlobalSourceFilter change: %+v", afterFilter)
	}
	if !slices.Equal(afterFilter.Policy.Inbound.GlobalSourceFilter.Peers, []string{"n-admin"}) {
		t.Fatalf("live Inbound GlobalSourceFilter not narrowed: %+v", afterFilter.Policy.Inbound.GlobalSourceFilter)
	}
	if remaining := s.ring.ListGates(t.Context()); len(remaining) != 0 {
		t.Fatalf("expected affected gate closed and retired on GlobalSourceFilter change, got %+v", remaining)
	}
	if !afterFilter.PerCapabilityStops.Relay.Active {
		t.Fatal("GlobalSourceFilter apply cleared durable relay stop protection")
	}
	// Re-opening a fresh Gate under the narrowed GlobalSourceFilter succeeds with a brand-new LeaseID.
	reopened, err := s.ring.OpenGate(t.Context(), wire.NewID(), afterFilter.AuthGeneration, ring.GateOpenRequest{
		Name: "web", Target: "127.0.0.1:8080", ListenPort: 18080, TTL: 3 * time.Minute,
	})
	us1Must(t, err)
	if reopened.LeaseID == opened.LeaseID || reopened.LeaseRevision != 1 || !slices.Equal(reopened.SourceFilters[0].Peers, []string{"n-admin"}) {
		t.Fatalf("reopened gate under narrowed filter unexpected: %+v", reopened)
	}
}

func TestRingApplyRevokesConflictingGateBeforeBind(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	conflictPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	ringYAML := `schema_version: v2
node:
  hostname: h
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
inbound:
  default_ttl: 30m
  max_ttl: 2h
  allow_peers: [n-admin]
`
	initialRoutes := "schema_version: v1\nroutes: [{name: ext, type: external, proxy_url: http://127.0.0.1:18888}]\n"
	s, cfgRoot, plugin := setupRingApplyUnitServer(t, ringYAML, initialRoutes, false)

	// Open a live Gate listening on conflictPort.
	opened, err := s.ring.OpenGate(t.Context(), wire.NewID(), s.ring.Snapshot().AuthGeneration, ring.GateOpenRequest{
		Name: "ssh", Target: "127.0.0.1:2222", ListenPort: conflictPort, TTL: 30 * time.Minute,
	})
	us1Must(t, err)
	if len(s.ring.ListGates(t.Context())) != 1 {
		t.Fatalf("expected 1 open gate before apply")
	}

	// Declare a new managed route binding conflictPort.
	newRoutes := fmt.Sprintf("schema_version: v1\nroutes: [{name: clash, type: rule-routed, listen_port: %d, rule_mode: rules}]\n", conflictPort)
	us1Must(t, cfgRoot.WriteFileAtomic(store.RoutesFile, []byte(newRoutes), store.PrivateFileMode))

	// Hook beforeLaunch (immediately prior to Mihomo core.Start binding conflictPort)
	// and assert the conflicting Gate is ALREADY revoked and confirmed closed!
	beforeLaunchCalled := false
	s.opts.beforeLaunch = func(ctx context.Context) {
		beforeLaunchCalled = true
		if remaining := s.ring.ListGates(ctx); len(remaining) != 0 {
			t.Errorf("conflicting Gate still open at Mihomo pre-bind: %+v", remaining)
		}
		plugin.mu.Lock()
		pluginLeases := len(plugin.committed.Inbound.ActiveLeases)
		plugin.mu.Unlock()
		if pluginLeases != 0 {
			t.Errorf("plugin still held %d active leases at Mihomo pre-bind", pluginLeases)
		}
	}

	// Core binary is /bin/false so Mihomo publication fails after pre-bind revocation!
	_, applyErr := s.apply(t.Context())
	if applyErr == nil {
		t.Fatal("expected failed apply when core binary exits non-zero")
	}
	if !beforeLaunchCalled {
		t.Fatal("beforeLaunch hook did not execute")
	}
	// Failed Mihomo publication MUST NEVER reopen the revoked Gate!
	if remaining := s.ring.ListGates(t.Context()); len(remaining) != 0 {
		t.Fatalf("failed apply reopened revoked Gate %s: %+v", opened.LeaseID, remaining)
	}
}
