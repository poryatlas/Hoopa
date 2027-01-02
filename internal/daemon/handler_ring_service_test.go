package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const ingressAPIDeclaration = `schema_version: v2
mode: inbound-only
node:
  hostname: web
  tailnet_id: tn-test
  magic_dns_suffix: lab.ts.net
inbound:
  services:
    web:
      protocol: https
      port: 443
      target: "127.0.0.1:3773"
      allow_peers: [n-phone]
      resume: when-authorized
    shell:
      protocol: tcp
      port: 2222
      target: "[::1]:22"
      allow_peers: [n-admin]
`

func TestRingIngressStrictRoutesAndApprovals(t *testing.T) {
	h := newRingAPIHarness(t, ingressAPIDeclaration, nil)
	for _, path := range []string{
		"services/plan", "services/plan?name=web&name=shell", "services/plan?name=web&force=1", "services/list?name=web",
		"services/status?name=", "services/status?name=UPPER", "services/enable?name=web", "operations/status",
		"operations/status?id=x&id=y", "operations/status?id=a%2Fb", "config/plan?dry_run=true", "inbound/plan",
	} {
		w, _, info := h.call("GET", path, nil)
		if w.Code != http.StatusBadRequest || info == nil || info.Code != "invalid_request" {
			t.Errorf("GET %s: %s", path, w.Body)
		}
	}
	req := httptest.NewRequest("GET", "/v2/ring/services/list", nil)
	req.Host = h.listen
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("service list skipped authentication or cache policy")
	}
	plan := map[string]any{
		"request_id": testRingRequestID(), "name": "web", "plan_digest": strings.Repeat("b", 64),
		"expires_at": time.Now().UTC().Add(time.Minute), "expected_auth_generation": h.gen(),
		"expected_service_revision": 0, "confirm_long_lived": true, "confirmed_fqdn": "web.lab.ts.net",
	}
	reject := func(path string, body any) {
		t.Helper()
		w, _, info := h.call("POST", path, body)
		if w.Code != http.StatusBadRequest || info == nil || info.Code != "invalid_request" {
			t.Errorf("POST %s accepted malformed fields: %s", path, w.Body)
		}
	}
	for _, field := range []string{"request_id", "name", "plan_digest", "expires_at", "expected_auth_generation", "expected_service_revision", "confirm_long_lived"} {
		body := maps.Clone(plan)
		delete(body, field)
		reject("services/enable", body)
	}
	for field, value := range map[string]any{
		"force": true, "name": nil, "confirm_long_lived": false, "confirmed_fqdn": "", "expected_auth_generation": -1,
		"expected_service_revision": "0", "expires_at": "tomorrow", "plan_digest": "wrong", "protocol": "tcp",
	} {
		body := maps.Clone(plan)
		body[field] = value
		reject("services/enable", body)
	}
	for _, path := range []string{"services/resume", "services/pause", "services/disable", "operations/cancel", "config/apply", "inbound/plan", "inbound/open"} {
		reject(path, plan)
	}
	reject("services/pause", `{"request_id":"`+testRingRequestID()+`","name":"web","name":"shell"}`)
	reject("operations/cancel", map[string]any{"request_id": testRingRequestID(), "id": "op"})
	reject("config/apply", map[string]any{"request_id": testRingRequestID(), "desired_digest": strings.Repeat("a", 64)})
	reject("config/apply", map[string]any{"request_id": testRingRequestID(), "expected_revision": 0})
	gate := map[string]any{"name": "preview", "request_id": testRingRequestID(), "protocol": "https", "target": "127.0.0.1:3000", "port": 8443, "ttl": "30m", "allow_peers": []string{"n-phone"}}
	for key, value := range map[string]any{"protocol": "", "ttl": "0", "expected_auth_generation": 0, "expected_service_revision": 0, "confirmed_fqdn": "web.lab.ts.net", "confirm_long_lived": true} {
		body := maps.Clone(gate)
		body[key] = value
		reject("inbound/plan", body)
	}
	for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation", "confirmed_fqdn"} {
		gate[key] = plan[key]
	}
	for _, key := range []string{"protocol", "plan_digest", "expires_at", "expected_auth_generation", "confirmed_fqdn"} {
		body := maps.Clone(gate)
		delete(body, key)
		reject("inbound/open", body)
	}
	for _, protocol := range []string{"tcp", "http", "HTTPS"} {
		body := maps.Clone(gate)
		body["protocol"] = protocol
		reject("inbound/open", body)
	}
	if h.latestPlugin() != nil || h.gen() != 0 {
		t.Fatal("malformed request changed Ring")
	}
}

type ingressAPIPlugin struct {
	*apiTestPlugin
	launches  atomic.Int32
	prepares  atomic.Int32
	cancelled map[string]bool
}

type failedGateWriter struct{ *httptest.ResponseRecorder }

func (w failedGateWriter) Write(b []byte) (int, error) {
	_, _ = w.ResponseRecorder.Write(b)
	return 0, io.ErrClosedPipe
}

func (p *ingressAPIPlugin) Status(ctx context.Context, gen uint64, summary bool) (wire.StatusResponse, error) {
	status, err := p.apiTestPlugin.Status(ctx, gen, summary)
	status.DNSName = "web.lab.ts.net."
	status.CertDomains = []string{"web.lab.ts.net"}
	status.IdentityObservedAtUnixMS = uint64(time.Now().UnixMilli())
	return status, err
}

func (p *ingressAPIPlugin) Inspect(_ context.Context, _ uint64, req wire.InspectRequest) (wire.InspectResponse, error) {
	return wire.InspectResponse{TargetProof: store.SHA256Hex([]byte(req.Target))}, nil
}

func (p *ingressAPIPlugin) Certificate(_ context.Context, generation uint64, req wire.CertificateRequest) (wire.CertificateResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if generation != p.gen && (req.Action != "cancel" || generation > p.gen) {
		return wire.CertificateResponse{}, &wire.IPCError{Code: "generation_mismatch"}
	}
	switch req.Action {
	case "cancel":
		p.cancelled[req.OperationID] = true
		return wire.CertificateResponse{State: "cancelled"}, nil
	case "status":
		if p.cancelled[req.OperationID] {
			return wire.CertificateResponse{State: "cancelled"}, nil
		}
	case "prepare":
		if p.cancelled[req.OperationID] {
			return wire.CertificateResponse{}, &wire.IPCError{Code: "request_expired"}
		}
		p.prepares.Add(1)
	}
	return wire.CertificateResponse{State: "cert_pending"}, nil
}

func newIngressAPI(t *testing.T) (*ringAPIHarness, *ingressAPIPlugin) {
	t.Helper()
	return newIngressAPIWithPortHook(t, func() {})
}

func newIngressAPIWithPortHook(t *testing.T, beforePortRead func()) (*ringAPIHarness, *ingressAPIPlugin) {
	t.Helper()
	s, _ := unitServer(t)
	lock, err := s.paths.LockDaemon()
	us1Must(t, err)
	s.daemonLock = lock
	t.Cleanup(func() { us1Must(t, lock.Close()) })
	s.opts.ringLab = true
	s.discovery = store.DaemonDiscovery{Listen: "127.0.0.1:17890", Token: strings.Repeat("c", 64)}
	cfg, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer cfg.Close()
	us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(ingressAPIDeclaration), store.PrivateFileMode))
	st, err := store.InitializeRingState(s.state)
	us1Must(t, err)
	us1Must(t, st.BindTailnet(store.RingTailnetBinding{
		TailnetID: "tn-test", MagicDNSSuffix: "lab.ts.net", NodeKeyHash: store.SHA256Hex([]byte("test-key")),
		StableID: "self", IdentityMode: "persistent",
	}))
	us1Must(t, st.Close())
	p := &ingressAPIPlugin{cancelled: make(map[string]bool)}
	m, err := ring.NewManager(s.paths, s.state, ring.Options{
		PortReservations: func() ring.PortReservationInput {
			beforePortRead()
			return s.ringPortReservations()
		},
		LabPlugin: func(_ context.Context, id string) (ring.PluginTransport, func(), chan struct{}, error) {
			p.launches.Add(1)
			p.apiTestPlugin = newAPITestPlugin(id)
			return p, p.kill, p.done, nil
		},
	})
	us1Must(t, err)
	s.ring = m
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	return &ringAPIHarness{t: t, s: s, h: s.handler(), listen: s.discovery.Listen, token: s.discovery.Token}, p
}

func TestRingIngressApprovalRetryAndCancel(t *testing.T) {
	testRingIngressApprovalRetryAndCancel(t)
}

func testRingIngressApprovalRetryAndCancel(t *testing.T) {
	h, plugin := newIngressAPI(t)
	call := func(method, path string, body any, status int) map[string]any {
		t.Helper()
		w, data, _ := h.call(method, path, body)
		if w.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, status, w.Body)
		}
		return data
	}
	get := func(path string) map[string]any { t.Helper(); return call("GET", path, nil, 200) }
	if p := get("services/plan?name=web"); p["plan_digest"] != nil || p["reason"] != "config_uncommitted" || p["disclosure_notice"] == nil || p["declaration_change"] != "added" {
		t.Fatalf("invalid initial plan: %v", p)
	}
	plan := get("config/plan")
	apply := map[string]any{"request_id": testRingRequestID(), "desired_digest": plan["desired_digest"], "expected_revision": plan["committed_revision"]}
	for range 2 {
		res := call("POST", "config/apply", apply, 200)
		if res["committed_revision"] != json.Number("1") {
			t.Fatalf("config retry advanced revision: %v", res)
		}
	}
	apply["request_id"] = testRingRequestID()
	call("POST", "config/apply", apply, 409)
	get("services/list")
	get("services/status?name=web")
	if p := get("services/plan?name=web"); p["plan_digest"] != nil || p["declaration_change"] != "unchanged" || plugin.apiTestPlugin != nil {
		t.Fatalf("preview started plugin or issued approval while stopped: %v", p)
	}
	call("POST", "up", map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()}, 200)
	service := get("services/plan?name=web")
	gate := map[string]any{"name": "preview", "protocol": "https", "port": 8443, "target": "127.0.0.1:3000", "ttl": "30m", "allow_peers": []string{"n-phone"}, "request_id": testRingRequestID()}
	temporary := call("POST", "inbound/plan", gate, 200)
	if plugin.prepares.Load() != 0 || service["plan_digest"] == nil || temporary["plan_digest"] == nil ||
		service["expected_service_revision"] != json.Number("0") || temporary["expected_service_revision"] != nil {
		t.Fatalf("preview failed or attempted issuance: %v %v", service, temporary)
	}
	for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation"} {
		gate[key] = temporary[key]
	}
	gate["request_id"], gate["confirmed_fqdn"] = testRingRequestID(), temporary["fqdn"]
	bad := maps.Clone(gate)
	bad["request_id"], bad["ttl"] = testRingRequestID(), "45m"
	call("POST", "inbound/open", bad, 410)
	enable := map[string]any{"request_id": testRingRequestID(), "name": "web", "confirm_long_lived": true}
	for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation", "expected_service_revision"} {
		enable[key] = service[key]
	}
	call("POST", "services/enable", enable, 409)
	enable["confirmed_fqdn"], enable["request_id"] = "other.lab.ts.net", testRingRequestID()
	call("POST", "services/enable", enable, 409)
	enable["confirmed_fqdn"], enable["request_id"] = service["fqdn"], testRingRequestID()
	if plugin.prepares.Load() != 0 {
		t.Fatal("unconfirmed request reached certificate provider")
	}
	op := call("POST", "services/enable", enable, 202)
	id, ok := op["operation_id"].(string)
	if !ok || id == "" || call("POST", "services/enable", enable, 202)["operation_id"] != id {
		t.Fatal("retry created another operation")
	}
	bad = maps.Clone(enable)
	bad["expected_service_revision"] = 1
	w, _, info := h.call("POST", "services/enable", bad)
	if w.Code != 409 || info == nil || info.Code != "request_id_conflict" {
		t.Fatalf("ID conflict: %s", w.Body)
	}
	if current := get("operations/status?id=" + id); current["state"] != "provisioning" && current["state"] != "pending" {
		t.Fatalf("operation not pending: %v", current)
	}
	cancel := func(id string) {
		t.Helper()
		for range 2 {
			r := call("POST", "operations/cancel", map[string]any{"request_id": testRingRequestID(), "operation_id": id}, 200)
			if r["state"] != "cancelled" || r["operation_id"] != id {
				t.Fatalf("cancel: %v", r)
			}
		}
	}
	cancel(id)
	if status := get("services/status?name=web"); status["paused"] != true || status["listener"] != "closed" {
		t.Fatalf("cancelled service: %v", status)
	}
	if call("POST", "services/enable", enable, 202)["operation_id"] != id || get("operations/status?id=" + id)["state"] != "cancelled" {
		t.Fatal("replay reactivated cancelled service")
	}
	enable["request_id"] = testRingRequestID()
	call("POST", "services/enable", enable, 410)
	resume := map[string]any{"name": "web", "request_id": testRingRequestID()}
	fresh := get("services/plan?name=web")
	for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation", "expected_service_revision"} {
		resume[key] = fresh[key]
	}
	op = call("POST", "services/resume", resume, 202)
	for _, action := range []string{"pause", "disable"} {
		call("POST", "services/"+action, map[string]any{"name": "web", "request_id": testRingRequestID(), "expected_auth_generation": uint64(0)}, 200)
	}
	if get("services/status?name=web")["approved"] != false {
		t.Fatal("disable retained approval")
	}
	cancel(op["operation_id"].(string))
	opened := call("POST", "inbound/open", gate, 202)
	lostReply := func() string {
		t.Helper()
		raw, err := json.Marshal(gate)
		us1Must(t, err)
		req := httptest.NewRequest("POST", "/v2/ring/inbound/open", bytes.NewReader(raw))
		req.Host = h.listen
		req.Header.Set("Authorization", "Bearer "+h.token)
		req.Header.Set("Content-Type", "application/json")
		w := failedGateWriter{httptest.NewRecorder()}
		h.h.ServeHTTP(w, req)
		var result struct {
			Data ring.IngressOperation `json:"data"`
		}
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Data.OperationID == "" {
			t.Fatalf("unexpected Gate response %s", w.Body)
		}
		return result.Data.OperationID
	}
	if id := lostReply(); id != opened["operation_id"] || get("operations/status?id=" + id)["state"] == "cancelled" {
		t.Fatal("disconnecting a duplicate request cancelled the original Gate")
	}
	cancel(opened["operation_id"].(string))
	gate["request_id"] = testRingRequestID()
	if get("operations/status?id=" + lostReply())["state"] != "cancelled" {
		t.Fatal("unacknowledged temporary Gate was not cancelled")
	}
	if len(h.s.ring.Snapshot().Inbound.ActiveLeases) != 0 {
		t.Fatal("cancelled HTTPS Gate published a lease")
	}

	// TCP needs the long-lived confirmation only. Cancelling a completed
	// operation returns its result and leaves the active service alone.
	shell := get("services/plan?name=shell")
	tcp := map[string]any{"request_id": testRingRequestID(), "name": "shell", "confirm_long_lived": true}
	for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation", "expected_service_revision"} {
		tcp[key] = shell[key]
	}
	active := call("POST", "services/enable", tcp, 200)
	if active["state"] != "succeeded" || get("services/status?name=shell")["listener"] != "ready" {
		t.Fatalf("TCP service did not publish: %v", active)
	}
	done := call("POST", "operations/cancel", map[string]any{"request_id": testRingRequestID(), "operation_id": active["operation_id"]}, 200)
	if done["state"] != "succeeded" || get("services/status?name=shell")["listener"] != "ready" {
		t.Fatal("cancel affected a completed operation")
	}
	cfg, err := store.OpenRoot(h.s.paths.ConfigDir, false)
	us1Must(t, err)
	defer cfg.Close()
	changed := strings.Replace(ingressAPIDeclaration, "[::1]:22", "[::1]:23", 1)
	us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(changed), store.PrivateFileMode))
	view := get("services/status?name=shell")
	desired, hasDesired := view["desired"].(map[string]any)
	actual, hasActual := view["actual"].(map[string]any)
	if !hasDesired || !hasActual || view["committed_revision"] != json.Number("1") || view["committed"] != false ||
		view["listener"] == "ready" || view["reason"] != "config_uncommitted" || desired["target"] != "[::1]:23" ||
		actual["target"] != "[::1]:22" || actual["state"] != "open" || actual["lease_id"] != active["lease_id"] {
		t.Fatalf("uncommitted declaration obscured an existing listener: %v", view)
	}
	us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(ingressAPIDeclaration), store.PrivateFileMode))
	call("POST", "inbound/close", map[string]any{"request_id": testRingRequestID(), "all": true}, 200)
	if stopped := get("services/status?name=shell"); stopped["paused"] != true || stopped["listener"] != "closed" {
		t.Fatalf("close --all lost the service pause: %v", stopped)
	}
}

func TestRingIngressErrorEnvelopes(t *testing.T) {
	s := new(Server)
	for _, tc := range []struct {
		err    error
		code   string
		status int
	}{
		{ring.ErrServicePersistence, "service_stop_not_durable", 500},
		{ring.ErrApprovalRequired, "approval_required", 409},
		{ring.ErrPlanExpired, "plan_expired", 410},
		{ring.ErrGeneration, "auth_generation_conflict", 409},
		{ring.ErrUnconfirmed, "revocation_unconfirmed", 500},
	} {
		res := s.ringErrorResponse(ringCommand{}, tc.err)
		if res.status != tc.status || !bytes.Contains(res.body, []byte(`"code":"`+tc.code+`"`)) {
			t.Errorf("wrong response: %s", res.body)
		}
	}
}

func TestIngressMutationTerminalExitCodes(t *testing.T) {
	t.Run("HTTPS replay and cancellation", testRingIngressApprovalRetryAndCancel)
	for _, tc := range []struct {
		code   string
		err    error
		status int
		exit   int
	}{
		{"plan_expired", ring.ErrPlanExpired, 410, 6},
		{"approval_required", ring.ErrApprovalRequired, 409, 6},
		{"lease_conflict", ring.ErrLeaseConflict, 409, 6},
		{"auth_generation_conflict", ring.ErrGeneration, 409, 6},
		{"target_denied", &wire.IPCError{Code: "target_denied"}, 403, 6},
		{"capability_disabled", ring.ErrStopped, 403, 6},
		{"reserved_port", ring.ErrReservedPort, 422, 3},
		{"budget_exhausted", ring.ErrBudgetExhausted, 429, 6},
		{"request_canceled", context.Canceled, 499, 130},
		{"operation_timeout", context.DeadlineExceeded, 504, 1},
		{"revocation_unconfirmed", ring.ErrUnconfirmed, 500, 1},
		{"service_stop_not_durable", ring.ErrServicePersistence, 500, 1},
		{"internal_error", errors.New("private local error"), 500, 1},
	} {
		t.Run(tc.code, func(t *testing.T) {
			op := ring.IngressOperation{OperationID: "fixture-op", State: "failed", Reason: "authorization_denied"}
			s := new(Server)
			reply := s.ringServiceGrantReply(ringCommand{PlanDigest: strings.Repeat("a", 64)}, op, fmt.Errorf("private context: %w", tc.err))
			var envelope response
			us1Must(t, json.Unmarshal(reply.body, &envelope))
			if reply.status != tc.status || envelope.OK || envelope.SchemaVersion != "v2" || envelope.Data != nil ||
				envelope.Error == nil || envelope.Error.ExitCode != tc.exit || envelope.Error.Code != tc.code ||
				!maps.Equal(envelope.Error.Details, map[string]any{"operation_id": op.OperationID, "state": op.State, "reason": op.Reason}) ||
				bytes.Contains(reply.body, []byte("private")) {
				t.Fatalf("status %d, reply %s", reply.status, reply.body)
			}
		})
	}
	t.Run("synchronous TCP failure and query", func(t *testing.T) {
		h, plugin := newIngressAPI(t)
		call := func(method, path string, body any, status int) (map[string]any, *store.ErrorInfo) {
			t.Helper()
			w, data, info := h.call(method, path, body)
			if w.Code != status {
				t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, status, w.Body)
			}
			return data, info
		}
		plan, _ := call("GET", "config/plan", nil, 200)
		call("POST", "config/apply", map[string]any{
			"request_id": testRingRequestID(), "desired_digest": plan["desired_digest"], "expected_revision": plan["committed_revision"],
		}, 200)
		call("POST", "up", map[string]any{"request_id": testRingRequestID(), "expected_auth_generation": h.gen()}, 200)
		plan, _ = call("GET", "services/plan?name=shell", nil, 200)
		plugin.mu.Lock()
		plugin.prepareErr = errors.New("synthetic transport failure")
		plugin.mu.Unlock()
		body := map[string]any{"name": "shell", "request_id": testRingRequestID(), "confirm_long_lived": true}
		for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation", "expected_service_revision"} {
			body[key] = plan[key]
		}
		_, info := call("POST", "services/enable", body, 500)
		if info == nil {
			t.Fatal("missing error envelope")
		}
		id, _ := info.Details["operation_id"].(string)
		if info.Code != "revocation_unconfirmed" || info.ExitCode != 1 || id == "" ||
			info.Details["state"] != "failed" || len(info.Details) != 3 {
			t.Fatalf("missing safe terminal receipt: code=%s, exit=%d, details=%v", info.Code, info.ExitCode, info.Details)
		}
		queried, _ := call("GET", "operations/status?id="+id, nil, 200)
		if queried["operation_id"] != id || queried["state"] != "failed" {
			t.Fatalf("lost true terminal state: %v", queried)
		}
	})
}

func requireIngressAPIResponse(t *testing.T, h *ringAPIHarness, method, path string, body any, status int) map[string]any {
	t.Helper()
	w, data, _ := h.call(method, path, body)
	if w.Code != status {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, status, w.Body)
	}
	return data
}

func commitAndStartIngressAPI(t *testing.T, h *ringAPIHarness) {
	t.Helper()
	p := requireIngressAPIResponse(t, h, "GET", "config/plan", nil, 200)
	requireIngressAPIResponse(t, h, "POST", "config/apply", map[string]any{
		"request_id": testRingRequestID(), "desired_digest": p["desired_digest"], "expected_revision": p["committed_revision"],
	}, 200)
	requireIngressAPIResponse(t, h, "POST", "up", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
	}, 200)
}

func ingressAPIApproval(dst, plan map[string]any, service bool) {
	dst["request_id"] = testRingRequestID()
	for _, key := range []string{"plan_digest", "expires_at", "expected_auth_generation"} {
		dst[key] = plan[key]
	}
	if service {
		dst["expected_service_revision"] = plan["expected_service_revision"]
		dst["confirm_long_lived"] = true
	}
	if fqdn := plan["fqdn"]; fqdn != nil {
		dst["confirmed_fqdn"] = fqdn
	}
}

func TestRingStopHTTPWatchdogNotBlockedByManagerMutex(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		kill       bool
	}{
		{"active_service", "services/pause", true},
		{"down", "down", true},
		{"lockdown", "lockdown", true},
		{"pending_operation", "operations/cancel", true},
		{"missing_operation", "operations/cancel", false},
		{"published_operation", "operations/cancel", false},
		{"missing_service", "services/pause", false},
		{"paused_service", "services/pause", false},
		{"unknown_lease", "inbound/close", false},
		{"stale_lease_revision", "inbound/close", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var block atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			h, plugin := newIngressAPIWithPortHook(t, func() {
				if block.Swap(false) {
					close(entered)
					<-release
				}
			})
			commitAndStartIngressAPI(t, h)
			shell := map[string]any{"name": "shell"}
			plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name=shell", nil, 200)
			ingressAPIApproval(shell, plan, true)
			op := requireIngressAPIResponse(t, h, "POST", "services/enable", shell, 200)
			if op["state"] != "succeeded" || len(h.s.ring.Snapshot().Inbound.ActiveLeases) != 1 {
				t.Fatalf("fixture did not publish the TCP service: %+v", op)
			}
			body := map[string]any{"request_id": testRingRequestID()}
			switch tc.name {
			case "active_service":
				body["name"] = "shell"
			case "missing_service":
				body["name"] = "missing"
			case "paused_service":
				body["name"] = "shell"
				requireIngressAPIResponse(t, h, "POST", "services/pause", map[string]any{
					"request_id": testRingRequestID(), "name": "shell",
				}, 200)
			case "missing_operation":
				body["operation_id"] = testRingRequestID()
			case "published_operation":
				body["operation_id"] = op["operation_id"]
			case "unknown_lease":
				body["lease_id"] = testRingRequestID()
			case "stale_lease_revision":
				opened := requireIngressAPIResponse(t, h, "POST", "inbound/open", map[string]any{
					"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
					"name": "stale-control", "port": 18443, "target": "127.0.0.1:9444", "ttl": "5m", "allow_peers": []string{"n-phone"},
				}, http.StatusCreated)
				body["lease_id"] = opened["lease"].(map[string]any)["lease_id"]
				body["expected_lease_revision"] = 2
			case "pending_operation":
				web := map[string]any{"name": "web"}
				plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name=web", nil, 200)
				ingressAPIApproval(web, plan, true)
				op := requireIngressAPIResponse(t, h, "POST", "services/enable", web, 202)
				body["operation_id"] = op["operation_id"]
			}
			original := plugin.apiTestPlugin
			cfg := h.s.ring.ActiveConfig(t.Context())
			planned := make(chan error, 1)
			block.Store(true)
			// The existing port hook in PlanAppliedConfig runs under Manager.mu,
			// the same lock held by registration while saving services.json.
			go func() {
				_, err := h.s.ring.PlanAppliedConfig(t.Context(), cfg, nil)
				planned <- err
			}()
			defer unblock()
			select {
			case <-entered:
			case err := <-planned:
				t.Fatalf("plan did not reach the mutex barrier: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("plan did not reach the mutex barrier")
			}
			finished := make(chan struct{})
			start := time.Now()
			go func() {
				defer close(finished)
				h.call("POST", tc.path, body)
			}()
			select {
			case <-original.done:
				if !tc.kill {
					t.Error("a late or invalid request killed the healthy plugin while Manager.mu was held")
				} else if elapsed := time.Since(start); !original.killed.Load() || elapsed < ring.HardExitWatchdog {
					t.Errorf("original plugin exited without its two-second watchdog after %s", elapsed)
				}
			case <-time.After(ring.HardExitWatchdog + 250*time.Millisecond):
				if tc.kill {
					t.Error("watchdog did not kill the original plugin while Manager.mu was held")
				}
			}
			unblock()
			us1Must(t, <-planned)
			<-finished
		})
	}
}

func TestRingCapabilityDisableTimeoutBlocksAutoRetry(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var block atomic.Bool
	h, plugin := newIngressAPIWithPortHook(t, func() {
		if block.Swap(false) {
			close(entered)
			<-release
		}
	})
	root, err := store.OpenRoot(h.s.paths.ConfigDir, false)
	us1Must(t, err)
	defer root.Close()
	decl := strings.Replace(ingressAPIDeclaration, "allow_peers: [n-admin]", "allow_peers: [n-admin]\n      resume: when-authorized", 1)
	us1Must(t, root.WriteFileAtomic(store.RingConfigFile, []byte(decl), store.PrivateFileMode))
	commitAndStartIngressAPI(t, h)
	shell := map[string]any{"name": "shell"}
	plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name=shell", nil, 200)
	if plan["authorization"] != "continuous" || plan["resume"] != "when-authorized" {
		t.Fatalf("fixture lacks continuous authorization: %+v", plan)
	}
	ingressAPIApproval(shell, plan, true)
	op := requireIngressAPIResponse(t, h, "POST", "services/enable", shell, 200)
	if op["state"] != "succeeded" || len(h.s.ring.Snapshot().Inbound.ActiveLeases) != 1 {
		t.Fatalf("fixture did not publish the service: %+v", op)
	}
	original := plugin.apiTestPlugin
	cfg := h.s.ring.ActiveConfig(t.Context())
	planned := make(chan error, 1)
	block.Store(true)
	go func() {
		_, err := h.s.ring.PlanAppliedConfig(t.Context(), cfg, nil)
		planned <- err
	}()
	select {
	case <-entered:
	case err := <-planned:
		t.Fatalf("plan never held Manager.mu: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("plan did not reach the mutex barrier")
	}
	finished := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w, _, _ := h.call("PUT", "capabilities", map[string]any{
			"request_id": testRingRequestID(), "capability": "inbound", "enabled": false,
		})
		finished <- w
	}()
	select {
	case <-original.done:
		if !original.killed.Load() {
			t.Fatal("the original plugin exited without a watchdog kill")
		}
	case <-time.After(ring.HardExitWatchdog + time.Second):
		t.Fatal("the watchdog did not kill the original plugin while Manager.mu was held")
	}
	unblock()
	us1Must(t, <-planned)
	if w := <-finished; w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "revocation_unconfirmed") {
		t.Fatalf("disable returned %d: %s", w.Code, w.Body)
	}
	time.Sleep(2 * time.Second)
	state := h.s.ring.Snapshot()
	if plugin.launches.Load() != 1 || !state.Lockdown.Active || state.Phase != "blocked" || state.Desired != (wire.Capabilities{}) {
		t.Fatalf("timed-out disable left recovery possible: launches=%d phase=%s desired=%+v lockdown=%v",
			plugin.launches.Load(), state.Phase, state.Desired, state.Lockdown.Active)
	}
	if leases := h.s.ring.ListGates(t.Context()); len(leases) != 0 {
		t.Fatalf("listeners visible after the unconfirmed stop: %+v", leases)
	}
}

func TestRingIngressApprovalRejectsUncommittedConfigWith409(t *testing.T) {
	h, plugin := newIngressAPI(t)
	commitAndStartIngressAPI(t, h)
	shell, web := map[string]any{"name": "shell"}, map[string]any{"name": "web"}
	for _, body := range []map[string]any{shell, web} {
		plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name="+body["name"].(string), nil, 200)
		ingressAPIApproval(body, plan, true)
	}
	gate := map[string]any{
		"name": "preview", "protocol": "https", "port": 8443, "target": "127.0.0.1:3000",
		"ttl": "30m", "allow_peers": []string{"n-phone"}, "request_id": testRingRequestID(),
	}
	plan := requireIngressAPIResponse(t, h, "POST", "inbound/plan", gate, 200)
	ingressAPIApproval(gate, plan, false)

	expired := maps.Clone(shell)
	expired["request_id"], expired["expires_at"] = testRingRequestID(), time.Now().UTC().Add(-time.Minute)
	w, _, info := h.call("POST", "services/enable", expired)
	if w.Code != http.StatusGone || info == nil || info.Code != "plan_expired" {
		t.Fatalf("expired plan returned %d: %s", w.Code, w.Body)
	}

	root, err := store.OpenRoot(h.s.paths.ConfigDir, false)
	us1Must(t, err)
	defer root.Close()
	listener := requireIngressAPIResponse(t, h, "POST", "inbound/open", map[string]any{
		"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
		"name": "occupied", "port": 18443, "target": "127.0.0.1:9444", "ttl": "5m", "allow_peers": []string{"n-phone"},
	}, http.StatusCreated)
	if listener["lease"] == nil {
		t.Fatal("fixture did not occupy the candidate port")
	}
	// Obtain current plans after opening the Gate advanced authorization.
	for _, body := range []map[string]any{shell, web} {
		current := requireIngressAPIResponse(t, h, "GET", "services/plan?name="+body["name"].(string), nil, 200)
		ingressAPIApproval(body, current, true)
	}
	current := requireIngressAPIResponse(t, h, "POST", "inbound/plan", map[string]any{
		"name": "preview", "protocol": "https", "port": 8443, "target": "127.0.0.1:3000",
		"ttl": "30m", "allow_peers": []string{"n-phone"}, "request_id": testRingRequestID(),
	}, 200)
	ingressAPIApproval(gate, current, false)
	before, err := store.LoadRingServices(h.s.state)
	us1Must(t, err)
	generation := h.gen()
	edited := strings.Replace(ingressAPIDeclaration, "port: 443", "port: 18443", 1)
	us1Must(t, root.WriteFileAtomic(store.RingConfigFile, []byte(edited), store.PrivateFileMode))
	blocked := requireIngressAPIResponse(t, h, "GET", "services/plan?name=web", nil, 200)
	if blocked["reason"] != "config_uncommitted" || blocked["declaration_change"] != "changed" || blocked["disclosure_notice"] == nil {
		t.Fatalf("dynamic port collision masked uncommitted HTTPS declaration: %+v", blocked)
	}
	for _, req := range []struct {
		path string
		body map[string]any
	}{
		{"services/enable", shell},
		{"services/enable", web},
		{"inbound/open", gate},
	} {
		w, _, info := h.call("POST", req.path, req.body)
		if w.Code != http.StatusConflict || info == nil || info.Code != "config_uncommitted" ||
			info.ExitCode != 6 || !strings.Contains(info.Message, "hoopa ring apply") {
			t.Fatalf("%s returned %d: %s", req.path, w.Code, w.Body)
		}
		next, _ := info.Details["next_step"].(string)
		if !strings.Contains(next, "hoopa ring apply") {
			t.Fatalf("%s returned no apply guidance: %s", req.path, w.Body)
		}
	}
	stale := maps.Clone(shell)
	stale["request_id"], stale["expected_service_revision"] = testRingRequestID(), 1
	w, _, info = h.call("POST", "services/enable", stale)
	if w.Code != http.StatusGone || info == nil || info.Code != "plan_expired" {
		t.Fatalf("stale service revision returned %d: %s", w.Code, w.Body)
	}
	after, err := store.LoadRingServices(h.s.state)
	us1Must(t, err)
	if h.gen() != generation || plugin.prepares.Load() != 0 || len(h.s.ring.Snapshot().Inbound.ActiveLeases) != 1 ||
		after.Revision != before.Revision || !maps.Equal(after.Approvals, before.Approvals) {
		t.Fatal("an uncommitted declaration changed authorization or started ingress")
	}

	requireUncommitted := func(t *testing.T, h *ringAPIHarness, path string, body map[string]any) {
		t.Helper()
		body["request_id"] = testRingRequestID()
		w, _, info := h.call("POST", path, body)
		if w.Code != http.StatusConflict || info == nil || info.Code != "config_uncommitted" ||
			info.ExitCode != 6 || !strings.Contains(fmt.Sprint(info.Details["next_step"]), "hoopa ring apply") {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body)
		}
	}
	t.Run("temporary_gate_collides_with_edited_service_port", func(t *testing.T) {
		collision := strings.Replace(ingressAPIDeclaration, "port: 443", "port: 8443", 1)
		us1Must(t, root.WriteFileAtomic(store.RingConfigFile, []byte(collision), store.PrivateFileMode))
		requireUncommitted(t, h, "inbound/open", maps.Clone(gate))
	})
	t.Run("planned_service_removed_before_commit", func(t *testing.T) {
		service := strings.Index(ingressAPIDeclaration, "    web:")
		next := strings.Index(ingressAPIDeclaration, "    shell:")
		removed := ingressAPIDeclaration[:service] + ingressAPIDeclaration[next:]
		us1Must(t, root.WriteFileAtomic(store.RingConfigFile, []byte(removed), store.PrivateFileMode))
		p := requireIngressAPIResponse(t, h, "GET", "services/plan?name=web", nil, 200)
		if p["reason"] != "config_uncommitted" || p["committed"] == true {
			t.Fatalf("deleted service did not report an uncommitted configuration: %+v", p)
		}
		requireUncommitted(t, h, "services/enable", maps.Clone(web))
		stale := maps.Clone(web)
		stale["request_id"], stale["expected_service_revision"] = testRingRequestID(), 1
		w, _, info := h.call("POST", "services/enable", stale)
		if w.Code != http.StatusGone || info == nil || info.Code != "plan_expired" {
			t.Fatalf("stale revision for deleted service returned %d: %s", w.Code, w.Body)
		}
	})
	t.Run("ring_file_removed_before_commit", func(t *testing.T) {
		h, _ := newIngressAPI(t)
		commitAndStartIngressAPI(t, h)
		plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name=shell", nil, http.StatusOK)
		if plan["plan_digest"] == nil {
			t.Fatalf("missing approval plan: %+v", plan)
		}
		body := map[string]any{"name": "shell"}
		ingressAPIApproval(body, plan, true)
		cfg, err := store.OpenRoot(h.s.paths.ConfigDir, false)
		us1Must(t, err)
		defer cfg.Close()
		us1Must(t, cfg.RemoveFile(store.RingConfigFile))
		uncommitted := requireIngressAPIResponse(t, h, "GET", "services/plan?name=shell", nil, http.StatusOK)
		if uncommitted["reason"] != "config_uncommitted" || uncommitted["committed"] == true ||
			uncommitted["committed_revision"] != plan["committed_revision"] {
			t.Fatalf("deleted ring.yaml reported the wrong plan: %+v", uncommitted)
		}
		requireUncommitted(t, h, "services/enable", body)
		body["request_id"], body["expected_service_revision"] = testRingRequestID(), 1
		w, _, info := h.call("POST", "services/enable", body)
		if w.Code != http.StatusGone || info == nil || info.Code != "plan_expired" {
			t.Fatalf("stale revision for missing ring.yaml returned %d: %s", w.Code, w.Body)
		}
	})
	t.Run("temporary_https_global_sources_removed_before_commit", func(t *testing.T) {
		h, _ := newIngressAPI(t)
		cfg, err := store.OpenRoot(h.s.paths.ConfigDir, false)
		us1Must(t, err)
		defer cfg.Close()
		global := strings.Replace(ingressAPIDeclaration, "inbound:\n", "inbound:\n  allow_peers: [n-phone]\n", 1)
		us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(global), store.PrivateFileMode))
		commitAndStartIngressAPI(t, h)
		body := map[string]any{
			"request_id": testRingRequestID(), "name": "preview", "protocol": "https", "port": 8443, "target": "127.0.0.1:3000",
		}
		plan := requireIngressAPIResponse(t, h, "POST", "inbound/plan", body, http.StatusOK)
		if plan["plan_digest"] == nil {
			t.Fatalf("missing approval plan with global sources: %+v", plan)
		}
		ingressAPIApproval(body, plan, false)
		us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(ingressAPIDeclaration), store.PrivateFileMode))
		requireUncommitted(t, h, "inbound/open", body)

		commit := requireIngressAPIResponse(t, h, "GET", "config/plan", nil, http.StatusOK)
		requireIngressAPIResponse(t, h, "POST", "config/apply", map[string]any{
			"request_id": testRingRequestID(), "desired_digest": commit["desired_digest"], "expected_revision": commit["committed_revision"],
		}, http.StatusOK)
		body["request_id"] = testRingRequestID()
		w, _, info := h.call("POST", "inbound/open", body)
		if w.Code != http.StatusUnprocessableEntity || info == nil || info.Code != "validation_failed" {
			t.Fatalf("committed config without source filters returned %d: %s", w.Code, w.Body)
		}
	})
	preset := strings.Replace(ingressAPIDeclaration, "  services:", `  presets:
    preview: {port: 8443, target: "127.0.0.1:3000", ttl: 30m, allow_peers: [n-phone]}
  services:`, 1)
	for _, withPreset := range []bool{false, true} {
		name := "temporary_https_preset_added"
		if withPreset {
			name = "temporary_https_preset_removed"
		}
		t.Run(name, func(t *testing.T) {
			h, _ := newIngressAPI(t)
			cfg, err := store.OpenRoot(h.s.paths.ConfigDir, false)
			us1Must(t, err)
			defer cfg.Close()
			write := func(declaration string) {
				t.Helper()
				us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(declaration), store.PrivateFileMode))
			}
			body := map[string]any{"name": "preview", "protocol": "https", "request_id": testRingRequestID()}
			if withPreset {
				write(preset)
			} else {
				body["port"], body["target"] = 8443, "127.0.0.1:3000"
				body["allow_peers"] = []string{"n-phone"}
			}
			commitAndStartIngressAPI(t, h)
			plan := requireIngressAPIResponse(t, h, "POST", "inbound/plan", body, http.StatusOK)
			if plan["plan_digest"] == nil {
				t.Fatalf("missing approval plan: %+v", plan)
			}
			ingressAPIApproval(body, plan, false)
			if withPreset {
				invalid := maps.Clone(body)
				invalid["request_id"], invalid["port"], invalid["target"] = testRingRequestID(), 8443, "127.0.0.1:3000"
				w, _, info := h.call("POST", "inbound/open", invalid)
				if w.Code != http.StatusUnprocessableEntity || info == nil || info.Code != "validation_failed" {
					t.Fatalf("committed preset with an explicit port and target returned %d: %s", w.Code, w.Body)
				}
				write(ingressAPIDeclaration)
			} else {
				write(preset)
			}
			requireUncommitted(t, h, "inbound/open", body)
			body["request_id"], body["expected_auth_generation"] = testRingRequestID(), h.gen()-1
			w, _, info := h.call("POST", "inbound/open", body)
			if w.Code != http.StatusConflict || info == nil || info.Code != "auth_generation_conflict" {
				t.Fatalf("stale generation after editing a preset returned %d: %s", w.Code, w.Body)
			}
		})
	}
	t.Run("long_lived_service_empty_global_sources_before_commit", func(t *testing.T) {
		h, plugin := newIngressAPI(t)
		commitAndStartIngressAPI(t, h)
		shell, web := map[string]any{"name": "shell"}, map[string]any{"name": "web"}
		for _, body := range []map[string]any{shell, web} {
			plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name="+body["name"].(string), nil, http.StatusOK)
			if plan["plan_digest"] == nil {
				t.Fatalf("missing approval plan for %s: %+v", body["name"], plan)
			}
			ingressAPIApproval(body, plan, true)
		}
		before, err := store.LoadRingServices(h.s.state)
		us1Must(t, err)
		cfg, err := store.OpenRoot(h.s.paths.ConfigDir, false)
		us1Must(t, err)
		defer cfg.Close()
		emptyGlobal := strings.Replace(ingressAPIDeclaration, "inbound:\n", "inbound:\n  allow_peers: []\n", 1)
		us1Must(t, cfg.WriteFileAtomic(store.RingConfigFile, []byte(emptyGlobal), store.PrivateFileMode))

		blocked := requireIngressAPIResponse(t, h, "GET", "services/plan?name=web", nil, http.StatusOK)
		if blocked["reason"] != "config_uncommitted" || blocked["committed"] == true {
			t.Fatalf("uncommitted empty global sources returned wrong plan: %+v", blocked)
		}
		for _, body := range []map[string]any{shell, web} {
			requireUncommitted(t, h, "services/enable", maps.Clone(body))
			stale := maps.Clone(body)
			stale["request_id"], stale["expected_service_revision"] = testRingRequestID(), 1
			w, _, info := h.call("POST", "services/enable", stale)
			if w.Code != http.StatusGone || info == nil || info.Code != "plan_expired" {
				t.Fatalf("stale service revision for %s returned %d: %s", body["name"], w.Code, w.Body)
			}
		}
		after, err := store.LoadRingServices(h.s.state)
		us1Must(t, err)
		if plugin.prepares.Load() != 0 || after.Revision != before.Revision || !maps.Equal(after.Approvals, before.Approvals) {
			t.Fatal("uncommitted empty global sources mutated service state or started prepare")
		}

		commit := requireIngressAPIResponse(t, h, "GET", "config/plan", nil, http.StatusOK)
		requireIngressAPIResponse(t, h, "POST", "config/apply", map[string]any{
			"request_id": testRingRequestID(), "desired_digest": commit["desired_digest"], "expected_revision": commit["committed_revision"],
		}, http.StatusOK)
		for _, body := range []map[string]any{shell, web} {
			committed := maps.Clone(body)
			committed["request_id"], committed["expected_auth_generation"] = testRingRequestID(), h.gen()
			w, _, info := h.call("POST", "services/enable", committed)
			if w.Code != http.StatusUnprocessableEntity || info == nil || info.Code != "validation_failed" {
				t.Fatalf("committed empty global sources for %s returned %d: %s", body["name"], w.Code, w.Body)
			}
		}
	})
}

func TestRingIngressApprovalRejectsDamagedLimitsBeforePrepare(t *testing.T) {
	for _, target := range []string{"service", "temporary_https"} {
		for _, damage := range []struct {
			name  string
			apply func(string) error
		}{
			{"missing", os.Remove},
			{"corrupt", func(path string) error { return os.WriteFile(path, []byte("{"), store.PrivateFileMode) }},
		} {
			t.Run(target+"/"+damage.name, func(t *testing.T) {
				h, plugin := newIngressAPI(t)
				commitAndStartIngressAPI(t, h)
				requireIngressAPIResponse(t, h, "PUT", "capabilities", map[string]any{
					"request_id": testRingRequestID(), "expected_auth_generation": h.gen(),
					"capability": "inbound", "enabled": true, "for": "10m",
				}, http.StatusOK)

				var path string
				var body map[string]any
				if target == "service" {
					path = "services/enable"
					body = map[string]any{"name": "web"}
					plan := requireIngressAPIResponse(t, h, "GET", "services/plan?name=web", nil, http.StatusOK)
					if plan["plan_digest"] == nil {
						t.Fatalf("missing service plan: %+v", plan)
					}
					ingressAPIApproval(body, plan, true)
				} else {
					path = "inbound/open"
					body = map[string]any{
						"request_id": testRingRequestID(), "name": "preview", "protocol": "https",
						"port": 8443, "target": "127.0.0.1:3000", "ttl": "30m", "allow_peers": []string{"n-phone"},
					}
					plan := requireIngressAPIResponse(t, h, "POST", "inbound/plan", body, http.StatusOK)
					if plan["plan_digest"] == nil {
						t.Fatalf("missing temporary HTTPS plan: %+v", plan)
					}
					ingressAPIApproval(body, plan, false)
				}

				before, err := store.LoadRingServices(h.s.state)
				us1Must(t, err)
				limitsPath := filepath.Join(h.s.paths.RingStateDir(), "limits.json")
				us1Must(t, damage.apply(limitsPath))

				w, _, info := h.call("POST", path, body)
				if w.Code != http.StatusLocked || info == nil || info.Code != "lockdown" {
					t.Fatalf("POST %s with damaged limits returned %d: %s", path, w.Code, w.Body)
				}
				after, err := store.LoadRingServices(h.s.state)
				us1Must(t, err)
				if after.Revision != before.Revision || !maps.Equal(after.Approvals, before.Approvals) {
					t.Fatalf("damaged limits persisted service approval: before=%+v after=%+v", before, after)
				}
				if plugin.prepares.Load() != 0 {
					t.Fatalf("damaged limits sent %d certificate prepare RPCs, want 0", plugin.prepares.Load())
				}
				if !h.s.ring.Snapshot().Lockdown.Active {
					t.Fatal("damaged limits did not latch lockdown")
				}
			})
		}
	}
}
