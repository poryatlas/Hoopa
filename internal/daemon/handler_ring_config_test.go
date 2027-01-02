package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const serviceOnlyYAML = `schema_version: v2
mode: inbound-only
inbound:
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone], resume: when-authorized}
`

type configPlanData struct {
	Desired      string   `json:"desired_digest"`
	Committed    string   `json:"committed_digest"`
	Revision     *uint64  `json:"committed_revision"`
	CoreRequired bool     `json:"core_required"`
	CoreReady    bool     `json:"core_ready"`
	Global       bool     `json:"global_apply_required"`
	Added        []string `json:"services_added"`
	Revoked      []string `json:"requires_revocation"`
}

func configPlanReply(t *testing.T, resp jsonResponse) configPlanData {
	t.Helper()
	var r struct {
		OK   bool           `json:"ok"`
		Data configPlanData `json:"data"`
	}
	if resp.status != http.StatusOK || json.Unmarshal(resp.body, &r) != nil || !r.OK || r.Data.Revision == nil || !store.IsSHA256(r.Data.Desired) {
		t.Fatalf("invalid configuration reply: %d %s", resp.status, resp.body)
	}
	return r.Data
}

func inboundOnlyServer(t *testing.T) (*Server, *store.Root, *atomic.Int32) {
	t.Helper()
	s, _ := unitServer(t)
	lock, err := s.paths.LockDaemon()
	us1Must(t, err)
	s.daemonLock = lock
	t.Cleanup(func() { _ = lock.Close() })
	cfg, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	t.Cleanup(func() { _ = cfg.Close() })
	us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(serviceOnlyYAML), store.PrivateFileMode))
	disk, err := store.InitializeRingState(s.state)
	us1Must(t, err)
	us1Must(t, disk.Close())
	launches := new(atomic.Int32)
	s.ring, err = ring.NewManager(s.paths, s.state, ring.Options{
		PortReservations: s.ringPortReservations,
		LabPlugin: func(context.Context, string) (ring.PluginTransport, func(), chan struct{}, error) {
			launches.Add(1)
			return nil, nil, nil, errors.New("unexpected launch")
		},
	})
	us1Must(t, err)
	t.Cleanup(func() { _ = s.ring.Shutdown(context.Background()) })
	s.initReconciledRingDigest()
	return s, cfg, launches
}

func TestRingUpRejectsUncommittedConfigWithClearGuidance(t *testing.T) {
	h := newRingAPIHarness(t, serviceOnlyYAML, nil)
	s := h.s
	daemonLock, err := s.paths.LockDaemon()
	us1Must(t, err)
	t.Cleanup(func() { _ = daemonLock.Close() })
	s.daemonLock = daemonLock
	cfg, err := store.OpenRoot(s.paths.ConfigDir, false)
	us1Must(t, err)
	defer cfg.Close()
	us1Must(t, cfg.RemoveFile(store.RoutesFile))

	apply := func(revision string) {
		t.Helper()
		w, plan, info := h.call(http.MethodGet, "config/plan", nil)
		if w.Code != http.StatusOK || info != nil {
			t.Fatalf("Ring plan failed: %d %s", w.Code, w.Body)
		}
		w, committed, info := h.call(http.MethodPost, "config/apply", map[string]any{
			"request_id": testRingRequestID(), "desired_digest": plan["desired_digest"], "expected_revision": plan["committed_revision"],
		})
		if w.Code != http.StatusOK || info != nil || committed["committed_revision"] != json.Number(revision) {
			t.Fatalf("Ring apply failed: %d %s", w.Code, w.Body)
		}
	}
	checkStatus := func(uncommitted bool) {
		t.Helper()
		var want any
		if uncommitted {
			want = true
		}
		w, status, info := h.call(http.MethodGet, "status", nil)
		if w.Code != http.StatusOK || info != nil || status["config_uncommitted"] != want {
			t.Fatalf("with uncommitted=%t, Ring status returned %d %s", uncommitted, w.Code, w.Body)
		}
		offline, err := OfflineRingStatus(t.Context(), s.paths)
		us1Must(t, err)
		if offline.ConfigUncommitted != uncommitted {
			t.Fatalf("offline config_uncommitted = %t, want %t", offline.ConfigUncommitted, uncommitted)
		}
	}
	changeMode := func(method, path string) (int, *store.ErrorInfo) {
		t.Helper()
		w, _, info := h.call(method, path, map[string]any{
			"request_id": testRingRequestID(), "expected_auth_generation": h.gen(), "mode": "inbound-only", "for": "1h",
		})
		return w.Code, info
	}

	apply("1")
	checkStatus(false)
	changed := strings.Replace(serviceOnlyYAML, "3773", "3774", 1)
	us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(changed), store.PrivateFileMode))
	checkStatus(true)

	for _, endpoint := range []struct{ method, path string }{{http.MethodPost, "up"}, {http.MethodPut, "mode"}} {
		code, info := changeMode(endpoint.method, endpoint.path)
		if code != http.StatusConflict || info == nil || info.Code != "config_uncommitted" || info.ExitCode != 6 ||
			!strings.Contains(info.Message, "'hoopa ring apply'") || !strings.Contains(info.Message, "'hoopa apply'") {
			t.Fatalf("%s %s returned %d %+v", endpoint.method, endpoint.path, code, info)
		}
		next, _ := info.Details["next_step"].(string)
		if len(info.Details) != 2 || info.Details["reason"] != "config_uncommitted" ||
			!strings.Contains(next, "hoopa ring apply --dry-run") || !strings.Contains(next, "'hoopa apply'") ||
			strings.ContainsAny(next, `/\`) || strings.Contains(next, "lab.ts.net") || strings.Contains(next, "127.0.0.1") {
			t.Fatalf("invalid public guidance: %+v", info.Details)
		}
	}
	if h.latestPlugin() != nil || h.gen() != 0 {
		t.Fatal("rejected configuration started Ring or advanced authorization")
	}

	apply("2")
	checkStatus(false)
	code, info := changeMode(http.MethodPost, "up")
	if code != http.StatusOK || info != nil || !s.ring.Snapshot().Effective.Inbound || h.latestPlugin() == nil {
		t.Fatalf("Ring did not start after apply: %d %+v", code, info)
	}
}

func TestRingConfigPlanNilManagerReturnsLockdown(t *testing.T) {
	h := newRingAPIHarness(t, serviceOnlyYAML, nil)
	binding, err := store.FrozenRingBinding(h.s.state)
	us1Must(t, err)
	if !binding.Valid() {
		t.Fatal("fixture does not have a readable, valid binding")
	}
	h.s.ring = nil
	for _, req := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "config/plan", nil},
		{http.MethodPost, "config/apply", map[string]any{
			"request_id": testRingRequestID(), "desired_digest": strings.Repeat("a", 64), "expected_revision": 0,
		}},
	} {
		w, _, info := h.call(req.method, req.path, req.body)
		if w.Code != http.StatusLocked || info == nil || info.Code != "lockdown" {
			t.Fatalf("%s %s returned %d: %s", req.method, req.path, w.Code, w.Body)
		}
	}
}

func TestRingConfigPlanFailsClosedOnDamagedLimits(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stop      bool
		breakFile func(string) error
	}{
		{"running_missing", false, os.Remove},
		{"stopped_missing", true, os.Remove},
		{"stopped_corrupt", true, func(path string) error { return os.WriteFile(path, []byte("{"), 0600) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newIngressAPI(t)
			commitAndStartIngressAPI(t, h)
			requireIngressAPIResponse(t, h, "PUT", "capabilities", map[string]any{
				"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
				"capability": "inbound", "enabled": true, "for": "10m",
			}, http.StatusOK)
			requireIngressAPIResponse(t, h, "POST", "inbound/open", map[string]any{
				"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
				"name": "live", "port": 18443, "target": "127.0.0.1:9444", "ttl": "5m", "allow_peers": []string{"n-phone"},
			}, http.StatusCreated)
			if tc.stop {
				requireIngressAPIResponse(t, h, "POST", "down", map[string]any{"request_id": testRingRequestID()}, http.StatusOK)
			}
			requireIngressAPIResponse(t, h, "GET", "config/plan", nil, http.StatusOK)
			limits := filepath.Join(h.s.paths.RingStateDir(), "limits.json")
			original, err := os.ReadFile(limits)
			us1Must(t, err)
			us1Must(t, tc.breakFile(limits))
			before := h.s.ring.Snapshot()
			w, _, info := h.call("GET", "config/plan", nil)
			if w.Code != http.StatusLocked || info == nil || info.Code != "lockdown" {
				t.Fatalf("damaged limits returned %d: %s", w.Code, w.Body)
			}
			if after := h.s.ring.Snapshot(); after.Lockdown != before.Lockdown || after.AuthGeneration != before.AuthGeneration {
				t.Fatal("preview changed the manager's authorization state")
			}
			us1Must(t, os.WriteFile(limits, original, store.PrivateFileMode))
			plan := requireIngressAPIResponse(t, h, "GET", "config/plan", nil, http.StatusOK)
			if tc.stop {
				requireIngressAPIResponse(t, h, "POST", "up", map[string]any{
					"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
				}, http.StatusOK)
			}
			requireIngressAPIResponse(t, h, "PUT", "capabilities", map[string]any{
				"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
				"capability": "inbound", "enabled": true, "for": "10m",
			}, http.StatusOK)

			// Both a formal apply and authorization recovery must latch damage.
			mutationPath := "config/apply"
			mutation := map[string]any{
				"request_id": testRingRequestID(), "desired_digest": plan["desired_digest"], "expected_revision": plan["committed_revision"],
			}
			if tc.stop {
				requireIngressAPIResponse(t, h, "POST", "down", map[string]any{"request_id": testRingRequestID()}, http.StatusOK)
				mutationPath = "up"
				mutation = map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()}
			}
			original, err = os.ReadFile(limits)
			us1Must(t, err)
			us1Must(t, tc.breakFile(limits))
			w, _, info = h.call("POST", mutationPath, mutation)
			if w.Code != http.StatusLocked || info == nil || info.Code != "lockdown" {
				t.Fatalf("%s with damaged limits returned %d: %s", mutationPath, w.Code, w.Body)
			}
			us1Must(t, os.WriteFile(limits, original, store.PrivateFileMode))
			w, _, info = h.call("GET", "config/plan", nil)
			if w.Code != http.StatusLocked || info == nil || info.Code != "lockdown" {
				t.Fatalf("%s did not latch damage after repair: %d: %s", mutationPath, w.Code, w.Body)
			}
		})
	}
}

func TestRingConfigFirstCommitWithoutCore(t *testing.T) {
	s, cfg, launches := inboundOnlyServer(t)
	ctx := t.Context()
	before, err := s.state.ReadFile(store.RuntimeStateFile)
	us1Must(t, err)
	plan := configPlanReply(t, s.ringConfigPlan(ctx))
	if plan.Global || !plan.CoreReady || plan.CoreRequired || *plan.Revision != 0 || plan.Committed != "" ||
		!slices.Equal(plan.Added, []string{"web"}) || s.lastReconciledRingSHA != "" {
		t.Fatalf("initial preview treated as approval or commitment: %+v", plan)
	}
	if _, err := cfg.ReadFile(".config.lock"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("preview created a writer lock: %v", err)
	}
	if got, err := store.LoadRingCommit(s.state); err != nil || got.Revision != 0 {
		t.Fatalf("preview wrote evidence %+v: %v", got, err)
	}
	write := func(body string) {
		t.Helper()
		us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(body), store.PrivateFileMode))
	}
	write(strings.Replace(serviceOnlyYAML, "3773", "3774", 1))
	if resp := s.ringConfigApply(ctx, plan.Desired, 0); resp.status != 409 || !bytes.Contains(resp.body, []byte("config_revision_conflict")) {
		t.Fatalf("stale desired digest accepted: %s", resp.body)
	}
	write(serviceOnlyYAML)
	// Two distinct requests cannot consume the same preview.
	results := make(chan jsonResponse, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { results <- s.ringConfigApply(ctx, plan.Desired, 0) })
	}
	wg.Wait()
	close(results)
	var statuses []int
	for resp := range results {
		statuses = append(statuses, resp.status)
		if resp.status == 200 {
			applied := configPlanReply(t, resp)
			if *applied.Revision != 1 || applied.Committed != plan.Desired {
				t.Fatalf("invalid commit %+v", applied)
			}
		} else if resp.status != 409 {
			t.Fatalf("unexpected apply error %s", resp.body)
		}
	}
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{200, 409}) {
		t.Fatalf("not serialized: %v", statuses)
	}
	s.initReconciledRingDigest()
	s.ring.InvalidateCoreEvidence()
	s.refreshServiceCoreReady(ctx)
	service, err := s.ring.ServicePlan(ctx, "web")
	us1Must(t, err)
	if !service.Committed || service.Reason != "authorization_denied" || service.PlanDigest != "" {
		t.Fatalf("startup did not distinguish a committed declaration from a grant: %+v", service)
	}
	write(strings.Replace(serviceOnlyYAML, "  services:", "  allow_tags: [tag:ops]\n  services:", 1))
	changed := configPlanReply(t, s.ringConfigPlan(ctx))
	if !slices.Equal(changed.Revoked, []string{"web"}) || changed.Desired == changed.Committed || changed.Committed != plan.Desired {
		t.Fatalf("inherited policy change missing: %+v", changed)
	}
	if s.lastReconciledRingSHA != plan.Desired {
		t.Fatal("startup inferred a receipt from disk")
	}
	write("schema_version: v2\nmode: stopped\n")
	removed := configPlanReply(t, s.ringConfigPlan(ctx))
	if !slices.Equal(removed.Revoked, []string{"web"}) {
		t.Fatalf("removal missing %+v", removed)
	}
	if got := configPlanReply(t, s.ringConfigApply(ctx, removed.Desired, *removed.Revision)); *got.Revision != 2 {
		t.Fatal("removal did not advance revision")
	}
	after, err := s.state.ReadFile(store.RuntimeStateFile)
	us1Must(t, err)
	if !bytes.Equal(before, after) || launches.Load() != 0 || s.ring.Snapshot().AuthGeneration != 0 {
		t.Fatal("configuration publication mutated core, started plugin or issued a grant")
	}
	if _, err := store.ReadCoreSecret(s.state); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created a core secret: %v", err)
	}
	if rt, err := core.ReadRuntime(s.state); err != nil || rt != nil {
		t.Fatalf("unexpected core runtime: %+v %v", rt, err)
	}
}

func TestRingConfigInventoryRejectsConflictsAndMissingEvidence(t *testing.T) {
	for _, tc := range []struct{ name, file, content string }{
		{"malformed", store.RoutesFile, "schema_version: v1\nroutes: 1\n"},
		{"external", store.RoutesFile, "schema_version: v1\nroutes: [{name: ext, type: external, proxy_url: http://127.0.0.1:3773}]\n"},
		{"managed", store.RoutesFile, "schema_version: v1\nroutes: [{name: api, type: rule-routed, listen_port: 443, rule_mode: rules}]\n"},
		{"unsafe", store.RoutesFile, "schema_version: v1\nroutes: []\n"},
		{"controller", store.ConfigFile, "schema_version: v1\ndaemon: {listen: '127.0.0.1:18600'}\ncore: {controller_listen: '127.0.0.1:3773'}\n"},
		{"daemon", "", ""}, {"missing_snapshot", "", ""}, {"pending", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cfg, _ := inboundOnlyServer(t)
			plan := configPlanReply(t, s.ringConfigPlan(t.Context()))
			switch tc.name {
			case "daemon":
				s.discovery.Listen = "127.0.0.1:443"
			case "missing_snapshot":
				s.current.ActiveSnapshotID = "aaaaaaaaaaaaaaaa"
				us1Must(t, s.state.WriteJSONAtomic(store.RuntimeStateFile, s.current))
			case "pending":
				us1Must(t, s.state.WriteJSONAtomic(store.ApplyTxFile, store.ApplyTransaction{TxID: "ffff", AffectedRoutes: []string{}, CandidateRouteNames: []string{}}))
			default:
				us1Must(t, cfg.WriteFileAtomic(tc.file, []byte(tc.content), store.PrivateFileMode))
				if tc.name == "unsafe" {
					us1Must(t, os.Chmod(cfg.Path()+"/"+tc.file, 0644))
				}
			}
			if r := s.ringConfigApply(t.Context(), plan.Desired, 0); r.status == 200 {
				t.Fatalf("bad inventory accepted: %s", r.body)
			}
			if c, err := store.LoadRingCommit(s.state); err != nil || c.Revision != 0 {
				t.Fatalf("unexpected evidence %+v %v", c, err)
			}
		})
	}
}

func TestRingConfigRollbackDoesNotRestoreApproval(t *testing.T) {
	s, cfg, _ := inboundOnlyServer(t)
	ctx := t.Context()
	apply := func(body string) configPlanData {
		t.Helper()
		us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(body), store.PrivateFileMode))
		plan := configPlanReply(t, s.ringConfigPlan(ctx))
		return configPlanReply(t, s.ringConfigApply(ctx, plan.Desired, *plan.Revision))
	}
	first := apply(serviceOnlyYAML)
	// Seed an existing, explicitly approved service before the next startup.
	us1Must(t, s.ring.Shutdown(ctx))
	disk, err := store.OpenRingState(s.state)
	us1Must(t, err)
	declared, _, err := store.LoadRingConfig(cfg)
	us1Must(t, err)
	approval := store.RingApproval{
		ID: strings.Repeat("a", 32), Revision: 1, DigestVersion: 2, PolicyDigest: store.RingServiceDigest(declared, "web"),
		TargetProof: strings.Repeat("b", 64), IdentityDigest: strings.Repeat("c", 64), Resume: "when-authorized", FQDN: "node.lab.ts.net",
	}
	err = store.SaveRingServices(s.state, store.RingServiceState{Version: 1, Revision: 1, Approvals: map[string]store.RingApproval{"web": approval}})
	us1Must(t, disk.Close())
	us1Must(t, err)
	manager, err := ring.NewManager(s.paths, s.state, ring.Options{PortReservations: s.ringPortReservations})
	us1Must(t, err)
	s.ring = manager
	s.initReconciledRingDigest()
	s.refreshServiceCoreReady(ctx)
	check := func(want store.RingApproval) {
		t.Helper()
		got, err := store.LoadRingServices(s.state)
		us1Must(t, err)
		if got.Pending != "" || got.Approvals["web"] != want {
			t.Fatal("unexpected effective approval after publication")
		}
	}
	apply(serviceOnlyYAML + "    other: {protocol: tcp, port: 8443, target: '127.0.0.1:8444', allow_tags: [tag:ops]}\n")
	check(approval)
	apply("schema_version: v2\nmode: stopped\n")
	check(store.RingApproval{Revision: 2})
	restored := apply(serviceOnlyYAML)
	if restored.Committed != first.Committed || *restored.Revision != 4 {
		t.Fatal("restoring the original declaration did not create a fresh publication")
	}
	check(store.RingApproval{Revision: 2})
}

func TestRingConfigMixedNodeRequiresVerifiedGlobalInputs(t *testing.T) {
	const routes = "schema_version: v1\nroutes: [{name: ext, type: external, proxy_url: http://127.0.0.1:18888}]\n"
	const initial = "schema_version: v2\nmode: bidirectional\nnode: {hostname: h, tailnet_id: tn-test, magic_dns_suffix: lab.ts.net}\n"
	s, cfg, _ := setupRingApplyUnitServer(t, initial, routes, true)
	ctx := t.Context()
	plan := configPlanReply(t, s.ringConfigPlan(ctx))
	if !plan.Global || plan.CoreReady || !plan.CoreRequired {
		t.Fatalf("no publication evidence: %+v", plan)
	}
	if r := s.ringConfigApply(ctx, plan.Desired, 0); r.status != 422 || !bytes.Contains(r.body, []byte("global_apply_required")) {
		t.Fatalf("unverified core accepted: %s", r.body)
	}
	global, err := s.apply(ctx)
	us1Must(t, err)
	if global.Starts+global.Reloads != 0 {
		t.Fatalf("unnecessary core dispatch %+v", global)
	}
	changed := initial + serviceOnlyYAML[strings.Index(serviceOnlyYAML, "inbound:"):]
	write := func(body string) {
		us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(body), store.PrivateFileMode))
	}
	write(changed)
	plan = configPlanReply(t, s.ringConfigPlan(ctx))
	if plan.Global || !plan.CoreReady || !plan.CoreRequired || *plan.Revision != 1 {
		t.Fatalf("service-only change blocked: %+v", plan)
	}
	if r := configPlanReply(t, s.ringConfigApply(ctx, plan.Desired, *plan.Revision)); *r.Revision != 2 {
		t.Fatalf("bad revision %+v", r)
	}
	write(changed + "diagnostics: {alerts: true}\n")
	if q := configPlanReply(t, s.ringConfigPlan(ctx)); !q.Global {
		t.Fatalf("accepted non-service edit %+v", q)
	}
	write(changed)
	us1Must(t, cfg.WriteFileAtomic(store.RoutesFile, []byte(strings.Replace(routes, "18888", "18889", 1)), store.PrivateFileMode))
	if q := configPlanReply(t, s.ringConfigPlan(ctx)); !q.Global {
		t.Fatal("accepted core input drift")
	}
	us1Must(t, cfg.WriteFileAtomic(store.RoutesFile, []byte(routes), store.PrivateFileMode))
	s.markDrift()
	if q := configPlanReply(t, s.ringConfigPlan(ctx)); !q.Global {
		t.Fatal("accepted unknown core")
	}
	s.refreshServiceCoreReady(ctx)
	service, err := s.ring.ServicePlan(ctx, "web")
	us1Must(t, err)
	if !service.Committed || service.Reason != "core_unverified" || service.PlanDigest != "" {
		t.Fatalf("unknown core did not block service approval: %+v", service)
	}
	s.publishMemory(s.current)
	s.refreshServiceCoreReady(ctx)
	service, err = s.ring.ServicePlan(ctx, "web")
	us1Must(t, err)
	if !service.Committed || service.Reason == "core_unverified" {
		t.Fatalf("verified core evidence was not restored: %+v", service)
	}
}

// Use the loopback controller and a metadata transaction to exercise the
// global WAL without dispatching a real core process or a reload.
func TestRingConfigGlobalCommitPoint(t *testing.T) {
	for _, name := range []string{"success", "runtime_write_failed", "receipt_write_failed"} {
		t.Run(name, func(t *testing.T) {
			failW2, failReceipt := name == "runtime_write_failed", name == "receipt_write_failed"
			const routes = "schema_version: v1\nroutes: [{name: ext, type: external, proxy_url: http://127.0.0.1:18888}]\n"
			s, _, _ := setupRingApplyUnitServer(t, serviceOnlyYAML, routes, true)
			ctx := t.Context()
			work, err := s.inspectCore(ctx)
			us1Must(t, err)
			secret, err := store.ReadCoreSecret(s.state)
			us1Must(t, err)
			prior, err := s.managedBundle(s.current.ActiveSnapshotID)
			us1Must(t, err)
			plan, err := s.planApply(ctx, work, secret, prior)
			us1Must(t, err)
			defer plan.binary.Close()
			plan.mode, plan.operation = "metadata_only", "apply"
			var wroteRuntime, wroteReceipt bool
			s.opts.stateIO = func(file string, op stateFileOperation, perform func() error) error {
				if op == stateWrite && (file == store.RuntimeStateFile || file == store.ApplyLastFile) {
					c, err := store.LoadRingCommit(s.state)
					us1Must(t, err)
					if file == store.RuntimeStateFile {
						wroteRuntime = true
						if c.Revision != 0 {
							t.Fatal("staging published Ring before W2")
						}
						if failW2 {
							return errors.New("injected W2 failure")
						}
					} else {
						wroteReceipt = true
						if c.Revision != 1 || c.Digest != plan.ringConfig.next.Digest {
							t.Fatal("success receipt before Ring commitment")
						}
						if failReceipt {
							return errors.New("injected receipt failure")
						}
					}
				}
				return perform()
			}
			_, retry, err := s.publishApply(ctx, plan, secret)
			if retry || !wroteRuntime || wroteReceipt == failW2 || (err != nil) != (failW2 || failReceipt) {
				t.Fatalf("runtime=%t receipt=%t retry=%t err=%v", wroteRuntime, wroteReceipt, retry, err)
			}
			c, err := store.LoadRingCommit(s.state)
			us1Must(t, err)
			if failW2 && c.Revision != 0 || !failW2 && c.Revision != 1 {
				t.Fatalf("unexpected evidence %+v", c)
			}
			if failW2 || failReceipt {
				s.opts.stateIO = nil
				us1Must(t, s.reconcileOrBlockPendingTx(ctx, false))
				recovered, err := store.LoadRingCommit(s.state)
				us1Must(t, err)
				if recovered.Revision != c.Revision || recovered.Digest != c.Digest {
					t.Fatal("recovery promoted a rolled-back stage or committed twice")
				}
			}
		})
	}
}

const ringApplyPrior = `schema_version: v2
node: {hostname: h, tailnet_id: tn-test, magic_dns_suffix: lab.ts.net}
outbound:
  enabled: true
  allowed_peers: [n-a, n-old]
  aliases: {a.example: n-a, old.example: n-old}
inbound: {enabled: true, allow_peers: [n-a]}
relay: {enabled: true, port: 40123, static_endpoints: ["192.0.2.10:40123"]}
diagnostics: {active_probes: false}
`

const ringApplyCandidate = `schema_version: v2
node: {hostname: h, tailnet_id: tn-test, magic_dns_suffix: lab.ts.net}
outbound:
  enabled: true
  allowed_peers: [n-a, n-b]
  aliases: {a.example: n-a, b.example: n-b}
inbound: {enabled: true, allow_peers: [n-a, n-b]}
relay: {enabled: true, port: 40123, static_endpoints: ["192.0.2.10:40123", "192.0.2.11:40123"]}
diagnostics: {active_probes: true}
schedule:
  timezone: UTC
  max_session: 10m
  windows:
    - {id: next, days: [mon], start: "00:00", end: "01:00"}
`

func setupRingW2(t *testing.T) (*Server, *store.Root, *apiTestPlugin, applyPlan, string) {
	t.Helper()
	const routes = "schema_version: v1\nroutes: [{name: ext, type: external, proxy_url: http://127.0.0.1:18888}]\n"
	s, cfg, plugin := setupRingApplyUnitServer(t, ringApplyPrior, routes, true)
	initial, err := s.apply(t.Context())
	us1Must(t, err)
	if initial.Starts != 0 || initial.Reloads != 0 {
		t.Fatalf("initial apply dispatched the core: %+v", initial)
	}
	err = s.ring.EnableRelay(t.Context(), wire.NewID(), s.ring.Snapshot().AuthGeneration, 30*time.Minute)
	us1Must(t, err)
	_, err = s.ring.OpenGate(t.Context(), wire.NewID(), s.ring.Snapshot().AuthGeneration, ring.GateOpenRequest{
		Name: "existing", Target: "127.0.0.1:8180", ListenPort: 18180, TTL: 20 * time.Minute,
	})
	us1Must(t, err)
	us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(ringApplyCandidate), store.PrivateFileMode))
	work, err := s.inspectCore(t.Context())
	us1Must(t, err)
	secret, err := store.ReadCoreSecret(s.state)
	us1Must(t, err)
	prior, err := s.managedBundle(s.current.ActiveSnapshotID)
	us1Must(t, err)
	plan, err := s.planApply(t.Context(), work, secret, prior)
	us1Must(t, err)
	t.Cleanup(func() { _ = plan.binary.Close() })
	if !plan.ringChanged || plan.mode != "ring_only" {
		t.Fatalf("fixture must only change Ring: mode=%s changed=%t", plan.mode, plan.ringChanged)
	}
	// Exercise the transaction path with the same live, verified core.
	plan.mode, plan.operation = "metadata_only", "apply"
	return s, cfg, plugin, plan, secret
}

func TestRingApplyFailedW2NeverWidensLivePolicy(t *testing.T) {
	for _, stage := range []string{"second_CAS", "stage_write", "W2_write"} {
		t.Run(stage, func(t *testing.T) {
			s, cfg, plugin, plan, secret := setupRingW2(t)
			plugin.mu.Lock()
			prior := plugin.committed
			var published []wire.Policy
			plugin.observePolicy = func(policy wire.Policy) { published = append(published, policy) }
			plugin.mu.Unlock()
			if !prior.Outbound.Enabled || !prior.Inbound.Enabled || !prior.Relay.Enabled ||
				!slices.Equal(prior.Outbound.AllowedPeers, []string{"n-a", "n-old"}) {
				t.Fatalf("missing live mixed policy: %+v", prior)
			}
			var durable = map[string]string{}
			for _, file := range []string{"ring/limits.json", "ring/manual_stop.json", "ring/per_capability_stops.json"} {
				raw, err := s.state.ReadFile(file)
				us1Must(t, err)
				durable[file] = string(raw)
			}
			injected := errors.New("injected Ring publication failure")
			var hit bool
			s.opts.beforeRingCommitLock = func() {
				if stage == "second_CAS" {
					hit = true
					changed := strings.Replace(ringApplyCandidate, "n-b", "n-c", 1)
					us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(changed), store.PrivateFileMode))
				}
			}
			s.opts.stateIO = func(file string, op stateFileOperation, perform func() error) error {
				if op == stateWrite && (stage == "stage_write" && file == ringCommitStage ||
					stage == "W2_write" && file == store.RuntimeStateFile) {
					hit = true
					return injected
				}
				return perform()
			}
			if _, retry, err := s.publishApply(t.Context(), plan, secret); err == nil || retry || !hit {
				t.Fatalf("fault was not reached: hit=%t retry=%t err=%v", hit, retry, err)
			}
			s.opts.stateIO = nil
			us1Must(t, s.reconcileOrBlockPendingTx(t.Context(), false))
			commit, err := store.LoadRingCommit(s.state)
			us1Must(t, err)
			if commit.Revision != plan.ringConfig.prior.Revision || commit.Digest != plan.ringConfig.prior.Digest {
				t.Fatalf("failed W2 published Ring commit: %+v", commit)
			}
			for file, before := range durable {
				raw, err := s.state.ReadFile(file)
				us1Must(t, err)
				if string(raw) != before {
					t.Fatalf("failed W2 changed %s", file)
				}
			}
			plugin.mu.Lock()
			history := append(slices.Clone(published), plugin.committed)
			plugin.mu.Unlock()
			for _, policy := range history {
				if !slices.Equal(policy.Outbound.AllowedPeers, []string{"n-a"}) ||
					policy.Outbound.Aliases["old.example"] != "" || policy.Outbound.Aliases["b.example"] != "" ||
					!slices.Equal(policy.Inbound.GlobalSourceFilter.Peers, prior.Inbound.GlobalSourceFilter.Peers) ||
					slices.Contains(policy.Relay.StaticEndpoints, "192.0.2.11:40123") ||
					policy.Diagnostics.Explicit && !prior.Diagnostics.Explicit || policy.Diagnostics.Background ||
					policy.Deadline.NotAfterUnixMS > prior.Deadline.NotAfterUnixMS {
					t.Fatalf("failed apply widened live policy: %+v", policy)
				}
				for _, lease := range policy.Inbound.ActiveLeases {
					if len(prior.Inbound.ActiveLeases) != 1 || lease.LeaseID != prior.Inbound.ActiveLeases[0].LeaseID ||
						lease.NotAfterUnixMS > prior.Inbound.ActiveLeases[0].NotAfterUnixMS {
						t.Fatalf("failed apply introduced or extended a listener: %+v", lease)
					}
				}
				for _, bounds := range [][2]*wire.Deadline{
					{prior.Outbound.Deadline, policy.Outbound.Deadline}, {prior.Inbound.Deadline, policy.Inbound.Deadline},
					{prior.Relay.Deadline, policy.Relay.Deadline}, {prior.Diagnostics.Deadline, policy.Diagnostics.Deadline},
				} {
					if bounds[1] != nil && (bounds[0] == nil || bounds[1].NotAfterUnixMS > bounds[0].NotAfterUnixMS) {
						t.Fatalf("failed apply extended a capability: %+v", policy)
					}
				}
			}
			if configured, _ := s.ring.ScheduleWindowState(t.Context(), time.Now()); configured {
				t.Fatal("an uncommitted schedule reached the manager")
			}
		})
	}
}

func TestRingApplyPostW2RecoveryIdempotent(t *testing.T) {
	for _, stage := range []string{"directory_sync", "finalize", "receipt", "startup"} {
		t.Run(stage, func(t *testing.T) {
			s, cfg, plugin, plan, secret := setupRingW2(t)
			plugin.mu.Lock()
			var policies []wire.Policy
			plugin.observePolicy = func(policy wire.Policy) { policies = append(policies, policy) }
			plugin.mu.Unlock()
			injected := errors.New("injected post-W2 failure")
			var hit bool
			s.opts.stateIO = func(file string, op stateFileOperation, perform func() error) error {
				if op != stateWrite {
					return perform()
				}
				switch {
				case file == store.RuntimeStateFile && stage == "directory_sync":
					us1Must(t, perform())
					hit = true
					return &store.ErrDirSyncUnconfirmed{Dir: s.paths.StateDir, Err: injected}
				case file == ringCommitFile && (stage == "finalize" || stage == "startup"):
					hit = true
					return injected
				case file == store.ApplyLastFile && stage == "receipt":
					hit = true
					return injected
				default:
					return perform()
				}
			}
			if _, retry, err := s.publishApply(t.Context(), plan, secret); err == nil || retry || !hit {
				t.Fatalf("fault was not reached: hit=%t retry=%t err=%v", hit, retry, err)
			}
			tx, err := store.ReadApplyTransaction(s.state)
			us1Must(t, err)
			if tx == nil || s.current.CommittedTxID != tx.TxID || tx.PendingLastRecord.Outcome != "applied" {
				t.Fatalf("visible W2 was not retained for settlement: %+v, %+v", tx, s.current)
			}
			s.opts.stateIO = nil
			if stage == "startup" {
				us1Must(t, s.ring.Shutdown(t.Context()))
				// An edit after W2 must not change which configuration is installed.
				us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(ringApplyPrior), store.PrivateFileMode))
				restarted := &Server{paths: s.paths, state: s.state, daemonLock: s.daemonLock, opts: s.opts}
				restarted.probeBudgetCond = sync.NewCond(&restarted.probeBudgetMu)
				_, err = restarted.bindConfig(t.Context())
				us1Must(t, err)
				promoted, err := restarted.promoteStartupRingCommit()
				us1Must(t, err)
				if !promoted {
					t.Fatal("startup would expose the previous commit to the manager")
				}
				restarted.ring, err = ring.NewManager(s.paths, s.state, ring.Options{})
				us1Must(t, err)
				t.Cleanup(func() { _ = restarted.ring.Shutdown(context.Background()) })
				us1Must(t, restarted.reconcileStartup(t.Context(), nil))
				s = restarted
			}
			for range 2 {
				us1Must(t, s.reconcileOrBlockPendingTx(t.Context(), false))
				commit, err := store.LoadRingCommit(s.state)
				us1Must(t, err)
				last, err := store.ReadApplyLastRecord(s.state)
				us1Must(t, err)
				pending, err := store.ReadApplyTransaction(s.state)
				us1Must(t, err)
				if commit.Revision != plan.ringConfig.prior.Revision+1 || commit.Digest != plan.ringConfig.next.Digest ||
					s.lastReconciledRingSHA != commit.Digest || store.RingConfigDigest(s.ring.ActiveConfig(t.Context())) != commit.Digest ||
					pending != nil || last == nil || last.TxID != tx.TxID || last.Outcome != "applied" ||
					last.Starts+last.Reloads != 0 || s.current.CommittedTxID != tx.TxID {
					t.Fatalf("did not settle the same W2: commit=%+v receipt=%+v pending=%+v", commit, last, pending)
				}
			}
			plugin.mu.Lock()
			history := slices.Clone(policies)
			plugin.mu.Unlock()
			for _, policy := range history {
				if !slices.Equal(policy.Outbound.AllowedPeers, []string{"n-a"}) {
					t.Fatalf("recovery republished an old or widened grant: %+v", policy.Outbound)
				}
			}
		})
	}
}

func TestRingConfigPlanDoesNotPublishCoreEvidence(t *testing.T) {
	h, _ := newIngressAPI(t)
	commitAndStartIngressAPI(t, h)
	h.s.ring.SetCoreEvidence(ring.CoreEvidence{Required: true})
	before, err := h.s.ring.ServicePlan(t.Context(), "web")
	us1Must(t, err)
	if before.Reason != "core_unverified" {
		t.Fatal("fixture did not fence core evidence", before.Reason)
	}
	preview := requireIngressAPIResponse(t, h, "GET", "config/plan", nil, http.StatusOK)
	if preview["core_ready"] != true {
		t.Fatal("fixture did not qualify for the inbound-only configuration preview")
	}
	after, err := h.s.ring.ServicePlan(t.Context(), "web")
	us1Must(t, err)
	if after.Reason != before.Reason || after.PlanDigest != "" {
		t.Fatal("configuration preview published core evidence", after.Reason)
	}
}

func TestRingConfigPlanStableAcrossTemplateArming(t *testing.T) {
	h, _ := newIngressAPI(t)

	initialPlan := requireIngressAPIResponse(t, h, http.MethodGet, "config/plan", nil, http.StatusOK)
	requireIngressAPIResponse(t, h, http.MethodPost, "config/apply", map[string]any{
		"request_id":        testRingRequestID(),
		"desired_digest":    initialPlan["desired_digest"],
		"expected_revision": initialPlan["committed_revision"],
	}, http.StatusOK)

	beforePlan := requireIngressAPIResponse(t, h, http.MethodGet, "config/plan", nil, http.StatusOK)
	beforeCommit, err := store.LoadRingCommit(h.s.state)
	us1Must(t, err)
	beforeDigest, err := h.s.ringBindingDigest(t.Context())
	us1Must(t, err)
	if beforePlan["core_ready"] != true || beforeDigest == "" {
		t.Fatalf("unexpected pre-arming state: plan=%+v commit=%+v digest=%q", beforePlan, beforeCommit, beforeDigest)
	}

	// Bare POST /v2/ring/up arms template_armed: true with a non-nil ArmedTemplate pointer.
	upResp := requireIngressAPIResponse(t, h, http.MethodPost, "up", map[string]any{
		"request_id":               testRingRequestID(),
		"expected_auth_generation": h.gen(),
	}, http.StatusOK)
	upStatus, _ := upResp["status"].(map[string]any)
	if upStatus["template_armed"] != true {
		t.Fatalf("bare up did not arm template: %+v", upResp)
	}

	afterPlan := requireIngressAPIResponse(t, h, http.MethodGet, "config/plan", nil, http.StatusOK)
	afterCommit, err := store.LoadRingCommit(h.s.state)
	us1Must(t, err)
	afterDigest, err := h.s.ringBindingDigest(t.Context())
	us1Must(t, err)
	if afterPlan["core_ready"] != true || afterPlan["committed_digest"] != beforePlan["committed_digest"] {
		t.Fatalf("config/plan drifted after template arming: before=%+v after=%+v", beforePlan, afterPlan)
	}
	if afterDigest != beforeDigest || afterCommit.BindingDigest != beforeCommit.BindingDigest || afterCommit.Digest != beforeCommit.Digest {
		t.Fatalf("binding or commit digest changed after template arming: before=(%q,%+v) after=(%q,%+v)",
			beforeDigest, beforeCommit, afterDigest, afterCommit)
	}
}
