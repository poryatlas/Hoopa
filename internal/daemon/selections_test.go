package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitDaemonSelectorUnconfirmedWriteStaysTainted(t *testing.T) {
	s, boot := unitServer(t)
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer server.Close()
	start, err := platform.ProcessStarttime(os.Getpid())
	us1Must(t, err)
	dev, ino, err := platform.ProcessExeIdentity(os.Getpid())
	us1Must(t, err)
	runtime := &core.CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: boot, PID: os.Getpid(), Starttime: start},
			UID:          os.Geteuid(), ExeDev: dev, ExeIno: ino,
		},
		ControllerListen: strings.TrimPrefix(server.URL, "http://"),
	}
	secret, err := store.NewCoreSecret()
	us1Must(t, err)
	client, err := runtime.NewClient(secret, platform.VerifyTCPPeer)
	us1Must(t, err)
	defer client.CloseIdleConnections()
	r := store.SnapshotRoute{Name: "fixture", GroupName: "hoopa-route::fixture"}
	for i := range 2 {
		err := s.putSelector(context.Background(), runtime, client, r, "fixture::second")
		var info *store.ErrorInfo
		if !errors.As(err, &info) || info.Code != "route_unavailable" || info.Details["reason"] != "selector_write_unconfirmed" {
			t.Fatalf("unexpected selector guard response: %v", err)
		}
		if i == 0 && (info.Details["disk_replaced"] != false || info.Details["selection_synced"] != false) {
			t.Fatalf("unconfirmed selector write lacks settlement details: %+v", info.Details)
		}
	}
	taint, err := route.ReadSelectorTaint(s.state)
	us1Must(t, err)
	if calls.Load() != 1 || taint == nil || taint.CoreIdentity != runtime.CoreIdentity ||
		len(taint.TaintedGroups) != 1 || taint.TaintedGroups[0] != r.GroupName {
		t.Fatalf("guard dispatched %d times and persisted %+v", calls.Load(), taint)
	}
}

func TestContractRegressionExpectedSelectionAutoGroup(t *testing.T) {
	candidates := []string{"sub-a::HK-01", "sub-a::US-01"}
	autoRoute := store.SnapshotRoute{
		Name:          "overseas",
		GroupName:     "hoopa-route::overseas",
		AutoGroupName: "hoopa-auto::overseas",
		Strategy:      "url-test",
		Candidates:    candidates,
	}
	selectRoute := store.SnapshotRoute{
		Name:       "overseas",
		GroupName:  "hoopa-route::overseas",
		Candidates: candidates,
	}

	cases := []struct {
		name         string
		route        store.SnapshotRoute
		desired      string
		wantNode     string
		wantFallback bool
	}{
		{"auto default", autoRoute, "", "hoopa-auto::overseas", false},
		{"auto explicit", autoRoute, "hoopa-auto::overseas", "hoopa-auto::overseas", false},
		{"auto manual override", autoRoute, "sub-a::US-01", "sub-a::US-01", false},
		{"auto missing manual falls back to auto", autoRoute, "sub-a::gone", "hoopa-auto::overseas", true},
		{"select default", selectRoute, "", "sub-a::HK-01", false},
		{"select after leaving auto falls back to first candidate", selectRoute, "hoopa-auto::overseas", "sub-a::HK-01", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, fallback := ExpectedSelection(tc.desired, tc.route)
			if got != tc.wantNode || fallback != tc.wantFallback {
				t.Fatalf("ExpectedSelection(%q) = (%q, %t), want (%q, %t)", tc.desired, got, fallback, tc.wantNode, tc.wantFallback)
			}
		})
	}
}

func TestContractRegressionAutoGroupControlAPI(t *testing.T) {
	f := newContractLifecycle(t)
	ports := us1Ports(t, 2)
	autoRoute := route.Route{
		Name:          "auto",
		Type:          route.Pinned,
		ListenHost:    "127.0.0.1",
		ListenPort:    ports[0],
		Subscriptions: []string{"primary"},
		Strategy:      "url-test",
	}
	manualRoute := route.Route{
		Name:          "manual",
		Type:          route.Pinned,
		ListenHost:    "127.0.0.1",
		ListenPort:    ports[1],
		Subscriptions: []string{"primary"},
	}
	f.writeRoutes(autoRoute, manualRoute)
	rec := f.request(context.Background(), http.MethodPost, "/v1/apply", `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply failed: %d %s", rec.Code, rec.Body)
	}

	// GET /v1/groups exposes strategy and auto_group_name and defaults live selection to hoopa-auto::auto.
	rec = f.request(context.Background(), http.MethodGet, "/v1/groups", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/groups failed: %d %s", rec.Code, rec.Body)
	}
	var groupsReply struct {
		Data struct {
			Groups []groupView `json:"groups"`
		} `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &groupsReply))
	byRoute := make(map[string]groupView, len(groupsReply.Data.Groups))
	for _, g := range groupsReply.Data.Groups {
		byRoute[g.Route] = g
	}
	gAuto := byRoute["auto"]
	if gAuto.Strategy != "url-test" || gAuto.AutoGroupName != "hoopa-auto::auto" ||
		gAuto.EffectiveNode != "hoopa-auto::auto" || gAuto.Now == nil || *gAuto.Now != "hoopa-auto::auto" || !gAuto.SelectionSynced {
		t.Fatalf("unexpected auto group view: %+v", gAuto)
	}
	if gAuto.ResolvedNode == nil || *gAuto.ResolvedNode != "primary::HK-01" ||
		!slices.Equal(gAuto.ResolvedChain, []string{"hoopa-auto::auto", "primary::HK-01"}) || gAuto.ResolvedDelayMS != nil {
		t.Fatalf("expected resolved_node primary::HK-01 without delay, got %+v", gAuto)
	}
	gManual := byRoute["manual"]
	if gManual.Strategy != "" || gManual.AutoGroupName != "" ||
		gManual.ResolvedNode != nil || len(gManual.ResolvedChain) != 0 || gManual.ResolvedDelayMS != nil {
		t.Fatalf("unexpected manual group view: %+v", gManual)
	}

	// Seed a cached delay sample and verify resolved_delay_ms is surfaced without triggering a probe.
	cachedDelay := 42
	f.server.probeBudgetMu.Lock()
	f.server.lastDelays = map[string]delaySample{"primary::HK-01": {delayMS: &cachedDelay, seq: 1}}
	f.server.probeBudgetMu.Unlock()
	rec = f.request(context.Background(), http.MethodGet, "/v1/groups", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/groups with cached delay failed: %d %s", rec.Code, rec.Body)
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &groupsReply))
	for _, g := range groupsReply.Data.Groups {
		if g.Route == "auto" && (g.ResolvedDelayMS == nil || *g.ResolvedDelayMS != 42) {
			t.Fatalf("expected resolved_delay_ms=42, got %+v", g)
		}
	}

	// GET /v1/groups/auto/nodes includes strategy/auto_group_name and resolved_node while keeping candidates strictly real nodes.
	rec = f.request(context.Background(), http.MethodGet, "/v1/groups/auto/nodes", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/groups/auto/nodes failed: %d %s", rec.Code, rec.Body)
	}
	var nodesReply struct {
		Data struct {
			Strategy        string     `json:"strategy"`
			AutoGroupName   string     `json:"auto_group_name"`
			Now             string     `json:"now"`
			ResolvedNode    string     `json:"resolved_node"`
			ResolvedChain   []string   `json:"resolved_chain"`
			ResolvedDelayMS *int       `json:"resolved_delay_ms"`
			Candidates      []string   `json:"candidates"`
			Nodes           []nodeView `json:"nodes"`
		} `json:"data"`
	}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &nodesReply))
	if nodesReply.Data.Strategy != "url-test" || nodesReply.Data.AutoGroupName != "hoopa-auto::auto" ||
		nodesReply.Data.Now != "hoopa-auto::auto" || len(nodesReply.Data.Nodes) != 3 ||
		nodesReply.Data.ResolvedNode != "primary::HK-01" ||
		!slices.Equal(nodesReply.Data.ResolvedChain, []string{"hoopa-auto::auto", "primary::HK-01"}) ||
		nodesReply.Data.ResolvedDelayMS == nil || *nodesReply.Data.ResolvedDelayMS != 42 {
		t.Fatalf("unexpected auto nodes view: %+v", nodesReply.Data)
	}

	// Verify bounded multi-hop resolution and cycle termination.
	nested := &Server{opts: Options{
		getSelector: func(_ context.Context, _ *core.Client, name string) (core.Group, error) {
			table := map[string]string{
				"hoopa-auto::tiered":    "hoopa-tier::tiered::1",
				"hoopa-tier::tiered::1": "primary::US-01",
				"hoopa-pool::loop-a":    "hoopa-pool::loop-b",
				"hoopa-pool::loop-b":    "hoopa-pool::loop-a",
			}
			return core.Group{Now: table[name]}, nil
		},
	}}
	leaf, chain := nested.resolveLiveGroupChain(context.Background(), nil, "hoopa-auto::tiered")
	if leaf == nil || *leaf != "primary::US-01" ||
		!slices.Equal(chain, []string{"hoopa-auto::tiered", "hoopa-tier::tiered::1", "primary::US-01"}) {
		t.Fatalf("multi-hop resolution failed: leaf=%v chain=%v", leaf, chain)
	}
	if loopLeaf, loopChain := nested.resolveLiveGroupChain(context.Background(), nil, "hoopa-pool::loop-a"); loopLeaf != nil || loopChain != nil {
		t.Fatalf("cycle must fail closed with nil resolution: leaf=%v chain=%v", loopLeaf, loopChain)
	}

	// Manual override works, then "auto" alias switches back to hoopa-auto::auto.
	rec = f.request(context.Background(), http.MethodPut, "/v1/groups/auto/select", `{"node":"primary::JP-01"}`, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"now":"primary::JP-01"`) {
		t.Fatalf("manual override failed: %d %s", rec.Code, rec.Body)
	}
	rec = f.request(context.Background(), http.MethodPut, "/v1/groups/auto/select", `{"node":"auto"}`, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"now":"hoopa-auto::auto"`) {
		t.Fatalf("select auto failed: %d %s", rec.Code, rec.Body)
	}
	rec = f.request(context.Background(), http.MethodPut, "/v1/groups/auto/select", `{"node":"hoopa-auto::auto"}`, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"now":"hoopa-auto::auto"`) {
		t.Fatalf("select explicit auto group failed: %d %s", rec.Code, rec.Body)
	}
	// Selecting "auto" on a select-strategy route is rejected.
	rec = f.request(context.Background(), http.MethodPut, "/v1/groups/manual/select", `{"node":"auto"}`, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 selecting auto on select route, got %d %s", rec.Code, rec.Body)
	}
}
