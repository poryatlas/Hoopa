package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func ringErrorStatus(code string, retired bool) (int, int) {
	if retired && code == "migration_required" {
		return http.StatusGone, 3
	}
	switch code {
	case "invalid_request":
		return 400, 2
	case "unauthorized", "peer_identity_mismatch":
		return 401, 5
	case "capability_disabled", "window_closed", "outside_window", "peer_denied", "target_denied", "tailnet_acl_reject":
		return 403, 6
	case "lease_not_found":
		return 404, 3
	case "needs_login", "template_empty", "lease_conflict", "lease_revision_mismatch", "auth_generation_conflict", "identity_in_use", "request_id_conflict", "clock_untrusted", "route_unavailable", "approval_required", "config_revision_conflict":
		return 409, 6
	case "config_uncommitted":
		return http.StatusConflict, 6
	case "lease_expired", "plan_expired":
		return 410, 6
	case "invalid_ring_config", "unsupported_schema", "capability_conflict", "invalid_reference", "validation_failed", "reserved_port", "ring_suffix_required", "plugin_missing", "plugin_incompatible", "plugin_unverified", "uds_path_too_long", "identity_mismatch", "migration_required", "legacy_serve_present", "legacy_serve_unverified", "legacy_cleanup_pending", "coexistence_choice_required", "incompatible_legacy_option":
		return 422, 3
	case "diagnostic_failed":
		return 422, 1
	case "lockdown":
		return 423, 6
	case "budget_exhausted":
		return 429, 6
	case "request_canceled", "interrupted":
		return 499, 130
	case "daemon_stopping", "daemon_offline":
		return 503, 4
	case "netstack_unavailable", "peer_view_stale", "relay_unavailable", "relay_suspend_guard_unavailable":
		return 503, 6
	case "operation_timeout", "request_timeout":
		return 504, 1
	default:
		return 500, 1
	}
}

func ringFailure(code string) jsonResponse {
	return ringFailureDetails(code, "", nil)
}

func ringFailureDetails(code, message string, details map[string]any) jsonResponse {
	status, exit := ringErrorStatus(code, false)
	switch code {
	case "internal_error", "lockdown_not_durable", "revocation_unconfirmed", "socket_path_unusable", "logout_unconfirmed", "service_stop_not_durable":
	default:
		if status == 500 {
			code = "internal_error"
		}
	}
	if message == "" {
		message = strings.ReplaceAll(code, "_", " ")
	}
	if details == nil {
		details = map[string]any{}
	}
	reply := response{SchemaVersion: "v2", Error: &store.ErrorInfo{Code: code, Message: message, ExitCode: exit, Details: details}}
	body, _ := json.Marshal(reply)
	return jsonResponse{status, body}
}

func ringSuccess(data any) jsonResponse {
	return ringSuccessStatus(http.StatusOK, data)
}

func ringSuccessStatus(status int, data any) jsonResponse {
	b, err := json.Marshal(response{SchemaVersion: "v2", OK: true, Data: data})
	if err != nil {
		return ringFailure("internal_error")
	}
	return jsonResponse{status, b}
}

type ringRequestCache struct {
	mu      sync.Mutex
	entries map[string]*ringReceipt
}
type ringReceipt struct {
	digest [32]byte
	done   chan struct{}
	until  time.Time
	reply  jsonResponse
}

// Reserve before checking the generation. A retry of a completed grant must
// return the original result even though that grant advanced the generation.
func (c *ringRequestCache) do(ctx context.Context, id string, digest [32]byte, login bool, run func() jsonResponse) jsonResponse {
	return c.doFor(ctx, id, digest, login, time.Minute, run)
}

func (c *ringRequestCache) doFor(ctx context.Context, id string, digest [32]byte, login bool, retain time.Duration, run func() jsonResponse) jsonResponse {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*ringReceipt)
	}
	now := time.Now()
	for k, e := range c.entries {
		if !e.until.IsZero() && !now.Before(e.until) {
			delete(c.entries, k)
		}
	}
	if e := c.entries[id]; e != nil {
		c.mu.Unlock()
		if e.digest != digest {
			return ringFailure("request_id_conflict")
		}
		select {
		case <-e.done:
			return e.reply
		case <-ctx.Done():
			return ringFailure("request_canceled")
		}
	}
	e := &ringReceipt{digest: digest, done: make(chan struct{})}
	c.entries[id] = e
	c.mu.Unlock()
	result := run()
	c.mu.Lock()
	e.reply = result
	// An interactive URL is a one-time response. Never cache its bytes.
	if login && result.status < 300 {
		var body struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if json.Unmarshal(result.body, &body) == nil {
			delete(body.Data, "auth_url")
			e.reply = ringSuccess(body.Data)
			e.reply.status = result.status
		} else {
			e.reply = ringFailure("internal_error")
		}
	}
	e.until = time.Now().Add(retain)
	close(e.done)
	c.mu.Unlock()
	return result
}

// Entries declare the only acceptable query or body fields. Extend the
// dispatch below as individual lifecycle and diagnostic operations land.
var ringRoutes = map[string]string{
	"GET config/plan": "", "POST config/apply": "desired_digest expected_revision",
	"GET services/plan": "name", "GET services/list": "", "GET services/status": "name",
	"POST services/enable": "name plan_digest expires_at expected_service_revision confirm_long_lived confirmed_fqdn",
	"POST services/resume": "name plan_digest expires_at expected_service_revision",
	"POST services/pause":  "name", "POST services/disable": "name",
	"GET operations/status": "id", "POST operations/cancel": "operation_id",
	"GET status": "", "GET peers": "cursor limit", "GET history": "peer since limit cursor", "GET watch": "peer since", "GET logs": "lines",
	"GET inbound/list": "", "GET audit": "", "GET relay/status": "",
	"POST up": "mode capabilities for", "POST down": "", "PUT mode": "mode capabilities for", "PUT capabilities": "capability enabled for",
	"POST relay/on": "for", "POST relay/off": "", "POST lockdown": "", "POST unlock": "", "POST login": "auth_key confirm_tailnet cancel operation_id", "POST logout": "",
	"POST inbound/plan":   "name protocol target port ttl allow_peers allow_tags",
	"POST inbound/open":   "name protocol target port ttl allow_peers allow_tags plan_digest expires_at confirmed_fqdn",
	"POST inbound/extend": "name lease_id expected_lease_revision ttl", "POST inbound/close": "name lease_id expected_lease_revision all",
	"POST ping": "peer method samples", "POST netcheck": "standalone timeout_ms", "POST diagnose": "peer port route", "POST migrate/check": "coexistence_routes magic_dns_suffix",
}

func ringField(fields, key string) bool {
	return key != "" && !strings.Contains(key, " ") && strings.Contains(" "+fields+" ", " "+key+" ")
}

func ringQuery(raw, fields string) bool {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return false
	}
	for k, v := range q {
		if !ringField(fields, k) || len(v) != 1 || v[0] == "" {
			return false
		}
		if k == "limit" || k == "lines" {
			n, err := strconv.ParseUint(v[0], 10, 16)
			if err != nil || n < 1 || n > 1000 {
				return false
			}
		}
		if k == "since" && fields == "peer since limit cursor" {
			if _, err := time.Parse(time.RFC3339, v[0]); err != nil || !strings.HasSuffix(v[0], "Z") {
				return false
			}
		}
	}
	return true
}

type ringCommand struct {
	For                   string             `json:"for"`
	AuthKey               string             `json:"auth_key"`
	ConfirmTailnet        string             `json:"confirm_tailnet"`
	Operation             string             `json:"operation_id"`
	ID                    string             `json:"request_id"`
	Expected              *uint64            `json:"expected_auth_generation"`
	Mode                  string             `json:"mode"`
	Capabilities          *wire.Capabilities `json:"capabilities"`
	Capability            string             `json:"capability"`
	Enabled               *bool              `json:"enabled"`
	Cancel                bool               `json:"cancel"`
	Name                  string             `json:"name"`
	Target                string             `json:"target"`
	Port                  *uint16            `json:"port"`
	TTL                   string             `json:"ttl"`
	AllowPeers            []string           `json:"allow_peers"`
	AllowTags             []string           `json:"allow_tags"`
	LeaseID               string             `json:"lease_id"`
	ExpectedLeaseRevision *uint64            `json:"expected_lease_revision"`
	All                   *bool              `json:"all"`
	CoexistenceRoutes     map[string]string  `json:"coexistence_routes"`
	MagicDNSSuffix        string             `json:"magic_dns_suffix"`
	Peer                  string             `json:"peer"`
	Method                string             `json:"method"`
	Samples               *uint16            `json:"samples"`
	Standalone            *bool              `json:"standalone"`
	TimeoutMS             *uint16            `json:"timeout_ms"`
	Route                 string             `json:"route"`

	DesiredDigest           string    `json:"desired_digest"`
	ExpectedRevision        *uint64   `json:"expected_revision"`
	Protocol                string    `json:"protocol"`
	PlanDigest              string    `json:"plan_digest"`
	ExpiresAt               time.Time `json:"expires_at"`
	ExpectedServiceRevision *uint64   `json:"expected_service_revision"`
	ConfirmLongLived        bool      `json:"confirm_long_lived"`
	ConfirmedFQDN           string    `json:"confirmed_fqdn"`
}

func validRingDurationRange(raw string, max time.Duration) (time.Duration, bool) {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return 0, false
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Minute || d > max || d%time.Second != 0 {
		return 0, false
	}
	return d, true
}

func validRingGateDuration(raw string) (time.Duration, bool) {
	return validRingDurationRange(raw, store.RingGateMaxTTL)
}

func validRingSessionDuration(raw string) (time.Duration, bool) {
	return validRingDurationRange(raw, store.RingMaxSessionCap)
}

func isValidRingRequestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func ringDurationRequiredFailure(details map[string]any) jsonResponse {
	out := cloneAnyMap(details)
	if out == nil {
		out = map[string]any{}
	}
	out["reason"] = "duration_required"
	out["next_step"] = "Specify an explicit duration with --for <dur> (for example, 'hoopa ring up --mode outbound-only --for 2h'), or run bare 'hoopa ring up' to activate the committed config/ring.yaml template."
	return ringFailureDetails(
		"invalid_request",
		"Explicit non-zero Ring overrides (--mode, --outbound/--inbound/--relay, enable, relay on) require an explicit duration ('for' / '--for <dur>').",
		out,
	)
}

func parseRingCommand(r *http.Request, route, fields string) (ringCommand, [32]byte, bool) {
	cmd, digest, fail := parseRingCommandWithError(r, route, fields)
	return cmd, digest, fail == nil
}

func parseRingCommandWithError(r *http.Request, route, fields string) (ringCommand, [32]byte, *jsonResponse) {
	var cmd ringCommand
	var empty [32]byte
	invalid := func() (ringCommand, [32]byte, *jsonResponse) {
		fail := ringFailure("invalid_request")
		return cmd, empty, &fail
	}
	if r.URL.RawQuery != "" || len(r.Header.Values("Content-Encoding")) != 0 {
		return invalid()
	}
	ctValues := r.Header.Values("Content-Type")
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(ctValues) != 1 || media != "application/json" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		return invalid()
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	defer clear(raw)
	if err != nil || len(raw) > 64<<10 {
		return invalid()
	}
	var f map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &f) != nil || jsonv2.Unmarshal(raw, &cmd) != nil {
		return invalid()
	}
	_, hasID := f["request_id"]
	if !hasID || !isValidRingRequestID(cmd.ID) {
		return invalid()
	}
	for key, val := range f {
		if bytes.Equal(val, []byte("null")) || key != "request_id" && key != "expected_auth_generation" && !ringField(fields, key) {
			return invalid()
		}
		var dst any
		switch key {
		case "request_id", "expected_auth_generation", "mode", "capability", "enabled", "cancel":
			continue
		case "capabilities":
			var bits map[string]*bool
			if jsonv2.Unmarshal(val, &bits) != nil || len(bits) != 3 || bits["outbound"] == nil || bits["inbound"] == nil || bits["relay"] == nil {
				return invalid()
			}
			continue
		case "all", "standalone", "confirm_long_lived":
			dst = new(bool)
		case "port", "samples", "timeout_ms":
			dst = new(uint16)
		case "expected_lease_revision", "expected_service_revision", "expected_revision":
			dst = new(uint64)
		case "allow_peers", "allow_tags":
			dst = new([]string)
		case "coexistence_routes":
			dst = new(map[string]string)
		default:
			dst = new(string)
		}
		if jsonv2.Unmarshal(val, dst) != nil {
			return invalid()
		}
	}
	if route == "POST login" {
		_, cancel := f["cancel"]
		_, op := f["operation_id"]
		_, key := f["auth_key"]
		_, confirm := f["confirm_tailnet"]
		if cancel != cmd.Cancel || cancel && (!op || key || confirm) ||
			op && (cmd.Operation == "" || !cancel && (!confirm || key)) ||
			key && (cmd.AuthKey == "" || len(cmd.AuthKey) > 16<<10 || strings.ContainsAny(cmd.AuthKey, "\r\n\x00")) ||
			confirm && (cmd.ConfirmTailnet == "" || len(cmd.ConfirmTailnet) > 128) {
			return invalid()
		}
	}
	if !cmd.validIngressFields(route, f) {
		return invalid()
	}
	if route == "POST inbound/open" || route == "POST inbound/plan" {
		_, hasTarget := f["target"]
		_, hasPort := f["port"]
		if hasTarget != hasPort || hasTarget && cmd.Target == "" || hasPort && (cmd.Port == nil || *cmd.Port == 0) {
			return invalid()
		}
		if _, ok := f["ttl"]; ok {
			if _, valid := validRingGateDuration(cmd.TTL); !valid {
				return invalid()
			}
		}
		if _, ok := f["allow_peers"]; ok && cmd.AllowPeers == nil {
			cmd.AllowPeers = []string{}
		}
		if _, ok := f["allow_tags"]; ok && cmd.AllowTags == nil {
			cmd.AllowTags = []string{}
		}
	}
	if route == "POST inbound/extend" {
		if cmd.LeaseID == "" || cmd.ExpectedLeaseRevision == nil || *cmd.ExpectedLeaseRevision == 0 {
			return invalid()
		}
		if _, ok := f["name"]; ok && cmd.Name == "" {
			return invalid()
		}
		if _, ok := f["ttl"]; !ok {
			return invalid()
		}
		if _, valid := validRingGateDuration(cmd.TTL); !valid {
			return invalid()
		}
	}
	if route == "POST inbound/close" {
		_, hasAll := f["all"]
		_, hasName := f["name"]
		_, hasLease := f["lease_id"]
		_, hasRev := f["expected_lease_revision"]
		if hasAll {
			if cmd.All == nil || !*cmd.All || hasName || hasLease || hasRev {
				return invalid()
			}
		} else {
			if (!hasName && !hasLease) || hasName && cmd.Name == "" || hasLease && cmd.LeaseID == "" || hasRev && (cmd.ExpectedLeaseRevision == nil || *cmd.ExpectedLeaseRevision == 0) {
				return invalid()
			}
		}
	}
	if route == "POST migrate/check" {
		if _, ok := f["coexistence_routes"]; ok {
			for k := range cmd.CoexistenceRoutes {
				if k == "" {
					return invalid()
				}
			}
		}
	}
	if route == "POST ping" {
		if !validRingPeerInput(cmd.Peer) {
			return invalid()
		}
		if _, ok := f["method"]; ok && cmd.Method != "disco" && cmd.Method != "tsmp" {
			return invalid()
		}
		if _, ok := f["samples"]; ok && (cmd.Samples == nil || *cmd.Samples < 1 || *cmd.Samples > 10) {
			return invalid()
		}
	}
	if route == "POST netcheck" {
		if _, ok := f["timeout_ms"]; ok {
			if cmd.Standalone == nil || !*cmd.Standalone || cmd.TimeoutMS == nil || *cmd.TimeoutMS < 1 || *cmd.TimeoutMS > 10000 {
				return invalid()
			}
		}
	}
	if route == "POST diagnose" {
		_, hasPeer := f["peer"]
		_, hasPort := f["port"]
		_, hasRoute := f["route"]
		if hasPeer && !validRingPeerInput(cmd.Peer) {
			return invalid()
		}
		if hasPort && (!hasPeer || cmd.Port == nil || *cmd.Port == 0) {
			return invalid()
		}
		if hasRoute && (!hasPeer || !hasPort || store.ValidateRouteName(cmd.Route) != nil) {
			return invalid()
		}
	}
	if cmd.Mode != "" && cmd.Capabilities != nil || route == "PUT mode" && cmd.Mode == "" && cmd.Capabilities == nil ||
		route == "PUT capabilities" && (cmd.Enabled == nil || (cmd.Capability != "outbound" && cmd.Capability != "inbound" && cmd.Capability != "relay")) {
		return invalid()
	}
	if _, ok := f["mode"]; ok {
		switch cmd.Mode {
		case "stopped", "outbound-only", "inbound-only", "relay-only", "bidirectional":
		default:
			return invalid()
		}
	}
	needsFor := false
	switch route {
	case "POST up", "PUT mode":
		needsFor = (cmd.Mode != "" || cmd.Capabilities != nil) && !cmd.zero()
	case "PUT capabilities":
		needsFor = cmd.Enabled != nil && *cmd.Enabled
	case "POST relay/on":
		needsFor = true
	}
	_, hasFor := f["for"]
	if needsFor && !hasFor {
		fail := ringDurationRequiredFailure(nil)
		return cmd, empty, &fail
	}
	if hasFor {
		if cmd.zero() || cmd.Enabled != nil && !*cmd.Enabled {
			return invalid()
		}
		if _, valid := validRingSessionDuration(cmd.For); !valid {
			if needsFor && cmd.For == "" {
				fail := ringDurationRequiredFailure(nil)
				return cmd, empty, &fail
			}
			return invalid()
		}
	}
	// Preserve uint64 precision while ignoring JSON object order, whitespace
	// and string escape spelling. Only this digest enters the retry cache.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) != nil {
		return invalid()
	}
	body, err := json.Marshal(obj)
	if err != nil {
		return invalid()
	}
	defer clear(body)
	h := sha256.New()
	h.Write([]byte(route + "\n"))
	h.Write(body)
	return cmd, [32]byte(h.Sum(nil)), nil
}

func (c ringCommand) zero() bool {
	return c.Mode == "stopped" || c.Capabilities != nil && *c.Capabilities == (wire.Capabilities{})
}
func (c ringCommand) needsGeneration(route string) bool {
	switch route {
	case "POST up", "PUT mode":
		return !c.zero()
	case "PUT capabilities":
		return *c.Enabled
	case "POST login":
		return !c.Cancel
	case "POST relay/on", "POST unlock", "POST inbound/open", "POST inbound/extend", "POST services/enable", "POST services/resume":
		return true
	}
	return false
}

func (s *Server) handleRing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || s.discovery.Token == "" || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+s.discovery.Token)) != 1 {
		ringFailure("unauthorized").write(w)
		return
	}
	if _, err := store.ParseLoopbackAddrPort(r.Host); err != nil || r.Host != s.discovery.Listen || r.URL.RawPath != "" {
		ringFailure("invalid_request").write(w)
		return
	}
	if !s.shutdown.admitV2() {
		ringFailure("daemon_stopping").write(w)
		return
	}
	defer s.shutdown.v2WG.Done()
	route := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v2/ring/")
	fields, ok := ringRoutes[route]
	if !ok {
		ringFailure("invalid_request").write(w)
		return
	}
	if r.Method == "GET" {
		if r.ContentLength != 0 || !ringQuery(r.URL.RawQuery, fields) {
			ringFailure("invalid_request").write(w)
			return
		}
		switch route {
		case "GET config/plan":
			s.ringConfigPlan(r.Context()).write(w)
		case "GET services/plan", "GET services/status", "GET services/list", "GET operations/status":
			s.readRingIngress(r.Context(), route, r.URL.Query()).write(w)
		case "GET status":
			status := s.ringPublicStatus(r.Context(), time.Now().UTC())
			status.ConfigUncommitted = ringConfigUncommitted(s.state, s.paths.ConfigDir)
			ringSuccess(status).write(w)
		case "GET watch":
			s.handleRingWatch(w, r)
		case "GET peers":
			s.handleRingPeers(r.Context(), r.URL.RawQuery).write(w)
		case "GET history":
			s.handleRingHistory(r.Context(), r.URL.RawQuery).write(w)
		case "GET logs":
			s.handleRingLogs(r.URL.RawQuery).write(w)
		case "GET inbound/list":
			ringSuccess(s.ringInboundList(r.Context())).write(w)
		case "GET audit":
			ringSuccess(s.ringAudit(r.Context())).write(w)
		case "GET relay/status":
			ringSuccess(s.ringRelayStatus(r.Context())).write(w)
		default:
			ringFailure("invalid_request").write(w)
		}
		return
	}
	cmd, digest, fail := parseRingCommandWithError(r, route, fields)
	if fail != nil {
		fail.write(w)
		return
	}
	if cmd.needsGeneration(route) && cmd.Expected == nil {
		ringFailure("invalid_request").write(w)
		return
	}
	first := false
	run := func() jsonResponse {
		first = true
		return s.dispatchRing(r.Context(), route, cmd)
	}
	if cmd.PlanDigest == "" {
		s.ringRequests.do(r.Context(), cmd.ID, digest, route == "POST login", run).write(w)
		return
	}
	// Retain the receipt through the maximum validity of an approval.
	reply := s.ringRequests.doFor(r.Context(), cmd.ID, digest, false, 5*time.Minute, run)
	if first && route == "POST inbound/open" && reply.status == http.StatusAccepted {
		s.deliverTemporaryGate(r.Context(), w, reply)
		return
	}
	reply.write(w)
}

func (cmd ringCommand) generationConflict() jsonResponse {
	if cmd.PlanDigest != "" {
		return ringFailureDetails("auth_generation_conflict", "Ring authorization changed. Review a fresh ingress plan.", nil)
	}
	return ringFailure("auth_generation_conflict")
}

func (s *Server) dispatchRing(ctx context.Context, route string, cmd ringCommand) jsonResponse {
	if route == "POST migrate/check" {
		return s.dispatchRingMigrateCheck(ctx, cmd)
	}
	switch route {
	case "POST config/apply":
		return s.ringConfigApply(ctx, cmd.DesiredDigest, *cmd.ExpectedRevision)
	case "POST ping":
		return s.dispatchRingPing(ctx, cmd)
	case "POST netcheck":
		return s.dispatchRingNetcheck(ctx, cmd)
	case "POST diagnose":
		return s.dispatchRingDiagnose(ctx, cmd)
	}
	var state ring.RingAuthorizationState
	if cmd.needsGeneration(route) {
		if s.ring != nil {
			state = s.ring.Snapshot()
		}
		if *cmd.Expected != state.AuthGeneration {
			return cmd.generationConflict()
		}
	}
	if s.ring == nil {
		if route == "POST lockdown" {
			return ringFailure("lockdown_not_durable")
		}
		return ringFailure("lockdown")
	}
	if cmd.zero() {
		route = "POST down"
	}
	var revoked wire.Counts
	var err error
	switch route {
	case "POST services/enable", "POST services/resume", "POST services/pause", "POST services/disable":
		if cmd.needsGeneration(route) && state.Lockdown.Active {
			return ringFailure("lockdown")
		}
		action := strings.TrimPrefix(route, "POST services/")
		op, err := s.ring.ChangeService(ctx, action, cmd.Name, cmd.ingressApproval())
		if action == "enable" || action == "resume" {
			return s.ringServiceGrantReply(cmd, op, err)
		}
		return s.ringOperationReply(cmd, op, err)
	case "POST operations/cancel":
		op, err := s.ring.Operation(ctx, cmd.Operation, true)
		return s.ringOperationReply(cmd, op, err)
	case "POST inbound/plan":
		plan, err := s.ring.GatePlan(ctx, cmd.gateRequest())
		return s.ringPlanReply(cmd, plan, err)
	case "POST up", "PUT mode", "PUT capabilities", "POST relay/on", "POST relay/off":
		if cmd.needsGeneration(route) && state.Lockdown.Active {
			return ringFailure("lockdown")
		}
		revoked, err = s.ringChange(ctx, route, cmd)
	case "POST inbound/open":
		if state.Lockdown.Active {
			return ringFailure("lockdown")
		}
		if cmd.Protocol == "https" {
			op, err := s.ring.OpenHTTPS(ctx, cmd.gateRequest(), cmd.ingressApproval())
			return s.ringOperationReply(cmd, op, err)
		}
		var lease ring.RingInboundLease
		lease, err = s.ring.OpenGate(ctx, cmd.ID, *cmd.Expected, cmd.gateRequest())
		if err == nil {
			return ringSuccessStatus(http.StatusCreated, map[string]any{"lease": formatGateDTO(lease, time.Now().UTC())})
		}
	case "POST inbound/extend":
		if state.Lockdown.Active {
			return ringFailure("lockdown")
		}
		ttl, _ := time.ParseDuration(cmd.TTL)
		var lease ring.RingInboundLease
		lease, err = s.ring.ExtendGate(ctx, cmd.ID, *cmd.Expected, ring.GateRef{
			Name: cmd.Name, LeaseID: cmd.LeaseID, ExpectedLeaseRevision: cmd.ExpectedLeaseRevision,
		}, ttl)
		if err == nil {
			return ringSuccess(map[string]any{"lease": formatGateDTO(lease, time.Now().UTC())})
		}
	case "POST inbound/close":
		var res ring.GateCloseResult
		res, err = s.ring.CloseGate(ctx, cmd.ID, ring.GateRef{
			Name: cmd.Name, LeaseID: cmd.LeaseID, ExpectedLeaseRevision: cmd.ExpectedLeaseRevision,
		}, cmd.All != nil && *cmd.All)
		if err == nil {
			return ringSuccess(res)
		}
	case "POST login":
		var result ring.LoginResult
		if cmd.Cancel {
			result, err = s.ring.CancelLogin(ctx, cmd.ID, cmd.Operation)
		} else {
			result, err = s.ring.Login(ctx, ring.LoginRequest{
				ID: cmd.ID, Expected: *cmd.Expected, AuthKey: cmd.AuthKey,
				ConfirmTailnet: cmd.ConfirmTailnet, OperationID: cmd.Operation,
			})
		}
		if err == nil {
			reply := ringSuccess(result)
			if result.State == "pending" || result.State == "needs_confirmation" {
				reply.status = http.StatusAccepted
			}
			return reply
		}
	case "POST logout":
		revoked, err = s.ring.Logout(ctx, cmd.ID)
	case "POST lockdown":
		revoked, err = s.ring.Lockdown(ctx, cmd.ID)
	case "POST down":
		revoked, err = s.ring.Down(ctx, cmd.ID)
	case "POST unlock":
		err = s.ring.Unlock(cmd.ID, *cmd.Expected)
	default:
		if state.Lockdown.Active && cmd.needsGeneration(route) {
			return ringFailure("lockdown")
		}
		return ringFailure("netstack_unavailable")
	}
	if err != nil {
		return s.ringErrorResponse(cmd, err)
	}
	current := s.ring.Snapshot()
	change := map[string]any{"status": s.ringPublicStatus(ctx, time.Now().UTC()), "stop_protected": current.Lockdown.Active || current.ManualStop.Active || current.PerCapabilityStops.Outbound.Active || current.PerCapabilityStops.Inbound.Active || current.PerCapabilityStops.Relay.Active, "revocation_confirmed": true, "revoked": revoked, "unconfirmed": 0}
	if route == "POST logout" {
		return ringSuccess(map[string]any{"logout_state": "confirmed", "change": change})
	}
	return ringSuccess(change)
}

func (s *Server) ringErrorResponse(cmd ringCommand, err error) jsonResponse {
	return s.ringErrorResponseDetails(cmd, err, nil)
}

func (s *Server) ringErrorResponseDetails(cmd ringCommand, err error, details map[string]any) jsonResponse {
	failure := func(code string) jsonResponse { return ringFailureDetails(code, "", details) }
	switch {
	case errors.Is(err, ring.ErrUnconfirmed):
		return failure("revocation_unconfirmed")
	case errors.Is(err, ring.ErrServicePersistence):
		return ringFailureDetails("service_stop_not_durable", "Access is blocked, but durable service state is unconfirmed. Check service status before restarting.", details)
	case errors.Is(err, ring.ErrApprovalRequired):
		return ringFailureDetails("approval_required", "Review a fresh ingress plan and confirm the requested access.", details)
	case errors.Is(err, ring.ErrTemplateEmpty):
		out := cloneAnyMap(details)
		if out == nil {
			out = map[string]any{}
		}
		out["reason"] = "template_empty"
		out["next_step"] = "Enable capabilities in config/ring.yaml, run 'hoopa apply' (or 'hoopa ring apply'), and run 'hoopa ring up'; or run an explicit bounded override such as 'hoopa ring up --mode outbound-only --for 2h'."
		return ringFailureDetails("template_empty", "Committed config/ring.yaml template has all three capability switches disabled (outbound, inbound, relay are all false).", out)
	case errors.Is(err, ring.ErrOutsideWindow):
		out := cloneAnyMap(details)
		if out == nil {
			out = map[string]any{}
		}
		out["reason"] = "outside_window"
		now := time.Now().UTC()
		var nextWin *ring.WindowInstance
		if s.ring != nil {
			_, nextWin = s.ring.Windows(now)
			if nextWin == nil {
				cfg := s.ring.ActiveConfig(context.Background())
				if eval, evalErr := ring.NewScheduleEvaluator(s.paths.StateDir, cfg); evalErr == nil {
					nextWin = eval.NextWindow(now)
				}
			}
		}
		if nextWin != nil {
			out["next_window"] = ringPublicWindowDTO(nextWin)
		}
		out["next_step"] = "Wait for the next scheduled window or run an explicit bounded override such as 'hoopa ring up --mode outbound-only --for 2h'."
		return ringFailureDetails("outside_window", "No Ring schedule window is active now.", out)
	case errors.Is(err, ring.ErrDurationRequired):
		return ringDurationRequiredFailure(details)
	case errors.Is(err, ring.ErrConfigUncommitted):
		return ringFailureDetails("config_uncommitted", "Ring configuration has uncommitted changes. Run 'hoopa ring apply' (or 'hoopa apply' if routes or core settings also changed) before starting or changing Ring.", map[string]any{
			"reason":    "config_uncommitted",
			"next_step": "Run 'hoopa ring apply --dry-run' to review changes, then 'hoopa ring apply' (or 'hoopa apply' if routes or core settings changed).",
		})
	case errors.Is(err, ring.ErrPlanExpired):
		return ringFailureDetails("plan_expired", "The ingress plan expired or its inputs changed. Review a new plan.", details)
	case errors.Is(err, ring.ErrGeneration):
		if cmd.PlanDigest != "" {
			return ringFailureDetails("auth_generation_conflict", "Ring authorization changed. Review a fresh ingress plan.", details)
		}
		return failure("auth_generation_conflict")
	case errors.Is(err, ring.ErrBudgetExhausted):
		return failure("budget_exhausted")
	case errors.Is(err, ring.ErrLeaseConflict):
		return failure("lease_conflict")
	case errors.Is(err, ring.ErrReservedPort):
		return failure("reserved_port")
	case errors.Is(err, ring.ErrStopped):
		return failure("capability_disabled")
	case errors.Is(err, ring.ErrDeadlineExpired):
		return failure("operation_timeout")
	}
	var configErr *store.RingConfigError
	if errors.As(err, &configErr) {
		return failure(configErr.Code)
	}
	if errors.Is(err, context.Canceled) {
		return failure("request_canceled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return failure("operation_timeout")
	}
	var stateErr *store.RingStateError
	if errors.As(err, &stateErr) {
		return failure(stateErr.Code)
	}
	var ipcErr *wire.IPCError
	if errors.As(err, &ipcErr) {
		switch ipcErr.Code {
		case "port_conflict":
			return failure("reserved_port")
		case "revision_mismatch":
			return failure("lease_revision_mismatch")
		case "generation_mismatch":
			return failure("auth_generation_conflict")
		case "plugin_not_ready":
			return failure("netstack_unavailable")
		case "request_expired":
			return failure("operation_timeout")
		case "peer_not_found":
			return failure("peer_denied")
		default:
			return failure(ipcErr.Code)
		}
	}
	switch err.Error() {
	case "generation_mismatch":
		return failure("auth_generation_conflict")
	case "plugin_not_ready":
		return failure("netstack_unavailable")
	case "request_expired":
		return failure("operation_timeout")
	default:
		return failure(err.Error())
	}
}

func (s *Server) dispatchRingMigrateCheck(ctx context.Context, cmd ringCommand) jsonResponse {
	lock, err := s.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return ringFailure("legacy_serve_unverified")
	}
	defer lock.Close()
	r, err := ring.ScanLegacyWorkspace(ctx, ring.ScanOptions{
		Paths:             s.paths,
		WorkspaceLock:     s.daemonLock,
		CoexistenceRoutes: cmd.CoexistenceRoutes,
		MagicDNSSuffix:    cmd.MagicDNSSuffix,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return ringFailure("request_canceled")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return ringFailure("operation_timeout")
		}
		return ringFailure("legacy_serve_unverified")
	}
	if !r.Ready {
		code := "migration_required"
		if len(r.Blockers) > 0 {
			code = r.Blockers[0].Code
			for _, b := range r.Blockers {
				if b.Code == "invalid_reference" {
					code = b.Code
					break
				}
			}
		}
		return ringFailureDetails(code, "Resolve migration blockers before enabling Ring.", map[string]any{"report": r})
	}
	return ringSuccess(r)
}

func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func validRingPeerInput(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}

func ringConfigUncommitted(state *store.Root, configDir string) bool {
	if state == nil {
		return false
	}
	commit, err := store.LoadRingCommit(state)
	if err != nil || commit.Revision == 0 {
		return false
	}
	root, err := store.OpenRootReadOnly(configDir)
	if err != nil {
		return false
	}
	defer root.Close()
	cfg, _, err := store.LoadRingConfig(root)
	return err == nil && commit.Digest != store.RingConfigDigest(cfg)
}

func ringPublicWindowDTO(w *ring.WindowInstance) *ring.PublicWindow {
	if w == nil {
		return nil
	}
	return &ring.PublicWindow{
		ID:           w.ID,
		InstanceID:   w.InstanceID,
		StartsAt:     w.StartsAt.UTC().Format(time.RFC3339),
		EndsAt:       w.EndsAt.UTC().Format(time.RFC3339),
		Capabilities: w.Capabilities,
	}
}

func (s *Server) ringPublicStatus(ctx context.Context, now time.Time) ring.PublicStatus {
	now = now.UTC()
	unknownCache := ring.PublicEvidence{Source: "cache", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	unknownLocal := ring.PublicEvidence{Source: "local", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	nowStr := now.Format(time.RFC3339)
	zeroMS := uint64(0)
	localFresh := ring.PublicEvidence{Source: "local", ObservedAt: &nowStr, AgeMS: &zeroMS, Freshness: "fresh", Confidence: "high", Coverage: "partial"}

	// Build bounded legacy exposure summary (<= 8 scopes, <= 8 blockers).
	var legacyRaw ring.LegacyExposureSummary
	if s.ring != nil {
		legacyRaw, _ = s.ring.LegacyExposure(ctx)
	} else {
		legacyRaw, _ = (ring.FilesystemInterlock{}).Check(ctx, s.paths)
	}
	legacyDTO := convertLegacyExposureDTO(legacyRaw)

	// Uninitialized / offline / unverified server state: NEVER fabricate lockdown=false or effective=000.
	if s.ring == nil {
		cfg := store.DefaultRingConfig()
		if root, err := store.OpenRootReadOnly(s.paths.ConfigDir); err == nil {
			if loaded, _, err := store.LoadRingConfig(root); err == nil {
				cfg = loaded
			}
			_ = root.Close()
		}
		return ring.PublicStatus{
			Desired:             wire.Capabilities{Outbound: cfg.Outbound.Enabled, Inbound: cfg.Inbound.Enabled, Relay: cfg.Relay.Enabled},
			Effective:           nil,
			Mode:                nil,
			Phase:               "unknown",
			AuthGeneration:      0,
			InstanceID:          nil,
			Plugin:              ring.PublicPluginStatus{State: "unknown", Observation: unknownCache},
			Bridge:              ring.PublicBridgeStatus{State: "unknown"},
			Lockdown:            nil,
			ControlObservation:  unknownCache,
			DegradationWarnings: []ring.DegradationWarningDTO{},
			Relay: ring.RelayStatusDTO{
				Configured:          cfg.Relay.Enabled,
				GrantEvidence:       unknownCache,
				ExternalUDPEvidence: unknownCache,
				Observation:         unknownCache,
			},
			LegacyExposure: legacyDTO,
			Observation:    unknownCache,
		}
	}

	a, observed := s.ring.Status(ctx)
	hubStatus, hubHas, hubStale := s.ring.ObserveHub().CachedStatus()
	pluginState := "stopped"
	if a.InstanceID != "" {
		pluginState = "running"
	}
	if a.Phase == "starting" {
		pluginState = "starting"
	}
	if a.Phase == "blocked" {
		pluginState = "unverified"
	}
	if a.Phase == "unknown" {
		pluginState = "unknown"
	}

	_, trigger := ring.StopProtectionAndTrigger(a, now)
	reason := a.StopReason
	switch {
	case a.Phase == "ready":
		reason = ""
	case a.Lockdown.Active:
		reason = "lockdown"
	case a.ManualStop.Active:
		if trigger != "" {
			reason = trigger
		} else {
			reason = "manual_stop"
		}
	case a.SuppressionEnd.After(now):
		reason = "idle"
	}
	deadlineStr := func(d *wire.Deadline, active bool) *string {
		if !active {
			return nil
		}
		if d == nil {
			d = &a.Deadline
		}
		until := time.UnixMilli(int64(min(d.NotAfterUnixMS, d.IssuedAtUnixMS+d.TTLMS))).UTC()
		str := until.Format(time.RFC3339)
		return &str
	}
	var expiresAt *string
	var remainingSec *uint64
	if a.Effective != (wire.Capabilities{}) {
		until := time.UnixMilli(int64(min(a.Deadline.NotAfterUnixMS, a.Deadline.IssuedAtUnixMS+a.Deadline.TTLMS))).UTC()
		str := until.Format(time.RFC3339)
		expiresAt = &str
		rem := uint64(max(int64(0), int64(until.Sub(now).Seconds())))
		remainingSec = &rem
	}

	var match *bool
	if !a.IdentityAndDirectory.LastChecked.IsZero() {
		v := a.IdentityAndDirectory.IdentityMatch
		match = &v
	}

	relayDTO := projectRelayStatusDTO(s.ring.RelayStatus(ctx), now)

	var effPtr *wire.Capabilities
	var lockPtr *bool
	if a.Phase != "unknown" {
		eff := a.Effective
		effPtr = &eff
		ld := a.Lockdown.Active
		lockPtr = &ld
	}

	pluginDTO := ring.PublicPluginStatus{
		State:         pluginState,
		IdentityMatch: match,
		BackendState:  optionalString(a.IdentityAndDirectory.BackendState),
		Observation:   localFresh,
	}
	if a.InstanceID != "" {
		ver := buildinfo.Version
		pluginDTO.Version = &ver
		pluginDTO.LoginOperationID = optionalString(a.LoginOperationID)
	}

	bridgeDTO := ring.PublicBridgeStatus{State: "absent"}
	if pub, ok := ringPublications.Load(s); ok {
		verified := pub.(*ringPublication).owner.Load() != nil
		bState := "rejecting"
		if verified && a.Phase == "ready" && a.Effective.Outbound && match != nil && *match && remainingSec != nil && *remainingSec > 0 {
			bState = "ready"
		}
		bridgeDTO = ring.PublicBridgeStatus{State: bState, Verified: &verified}
	}

	curWin, nextWin := s.ring.Windows(now)

	st := ring.PublicStatus{
		Desired:        a.Desired,
		Effective:      effPtr,
		Mode:           optionalString(a.Mode),
		Phase:          a.Phase,
		AuthGeneration: a.AuthGeneration,
		InstanceID:     optionalString(a.InstanceID),
		Plugin:         pluginDTO,
		Bridge:         bridgeDTO,
		Lockdown:       lockPtr,
		StopReason:     optionalString(reason),
		ExpiresAt:      expiresAt,
		RemainingSec:   remainingSec,
		CapabilityDeadlines: ring.PublicCapabilityDeadlines{
			Outbound: deadlineStr(a.Outbound.Deadline, a.Effective.Outbound),
			Inbound:  deadlineStr(a.Inbound.Deadline, a.Effective.Inbound),
			Relay:    deadlineStr(a.Relay.Deadline, a.Effective.Relay),
		},
		CurrentWindow:       ringPublicWindowDTO(curWin),
		NextWindow:          ringPublicWindowDTO(nextWin),
		SuppressedWindowID:  optionalString(a.SuppressedWindowID),
		ControlConnected:    nil,
		ControlObservation:  unknownLocal,
		DegradationWarnings: []ring.DegradationWarningDTO{},
		Relay:               relayDTO,
		LegacyExposure:      legacyDTO,
		Observation:         localFresh,
	}
	diag := s.ring.ClockDiagnostics()
	ring.PopulatePublicStatusTransparency(&st, a, now, &diag)

	// Populate independent control connectivity, home DERP, key expiry, and live observation.
	// Never infer control_connected solely from backend_state == "Running"!
	var liveObs *wire.StatusResponse
	if observed != nil {
		liveObs = observed
	} else if hubHas && !hubStale && a.Phase == "ready" {
		cp := hubStatus
		liveObs = &cp
	}
	if liveObs != nil {
		if liveObs.ControlConnected != nil {
			v := *liveObs.ControlConnected
			st.ControlConnected = &v
		}
		if liveObs.ControlObservation.Source != "" || liveObs.ControlObservation.Freshness != "" {
			st.ControlObservation = projectPrivateEvidenceToPublic(liveObs.ControlObservation, now, false)
		}
		if st.ControlConnected == nil && hubHas && !hubStale && hubStatus.ControlConnected != nil {
			v := *hubStatus.ControlConnected
			st.ControlConnected = &v
			st.ControlObservation = projectPrivateEvidenceToPublic(hubStatus.ControlObservation, now, false)
		}
		if liveObs.HomeDERP != nil {
			v := *liveObs.HomeDERP
			st.HomeDERP = &v
		}
		if liveObs.KeyExpiryAtUnixMS != nil && *liveObs.KeyExpiryAtUnixMS > 0 {
			expiry := time.UnixMilli(int64(*liveObs.KeyExpiryAtUnixMS)).UTC()
			expStr := expiry.Format(time.RFC3339)
			rem := int64(expiry.Sub(now).Seconds())
			st.KeyExpiryAt = &expStr
			st.KeyExpiryRemainingSec = &rem
		}
		if liveObs.Observation.Source != "" || liveObs.Observation.Freshness != "" {
			st.Observation = projectPrivateEvidenceToPublic(liveObs.Observation, now, false)
			st.Plugin.Observation = st.Observation
		}
	} else if !a.IdentityAndDirectory.KeyExpiryAt.IsZero() && a.Phase == "ready" {
		expiry := a.IdentityAndDirectory.KeyExpiryAt.UTC()
		expStr := expiry.Format(time.RFC3339)
		rem := int64(expiry.Sub(now).Seconds())
		st.KeyExpiryAt = &expStr
		st.KeyExpiryRemainingSec = &rem
	}

	if a.Phase == "ready" {
		st.PeerPathSummary = s.ring.ObserveHub().PeerPathSummary(now)
	}

	// Gate summary: capped at 16 online, [] when verified zero live Gates online,
	// nil alongside active_gates_truncated: nil when offline/unverified/blocked.
	if a.Phase != "blocked" && a.Phase != "unknown" {
		if !a.Effective.Inbound {
			zero := uint64(0)
			f := false
			st.GateCount = &zero
			st.ActiveGates = []ring.ActiveGateSummaryDTO{}
			st.ActiveGatesTruncated = &f
		} else if a.Phase == "ready" {
			leases := s.ring.ListGates(ctx)
			total := uint64(len(leases))
			trunc := len(leases) > 16
			limit := min(16, len(leases))
			summaries := make([]ring.ActiveGateSummaryDTO, 0, limit)
			for _, l := range leases[:limit] {
				rem := uint64(max(int64(0), int64(l.ExpiresAt.Sub(now).Seconds())))
				summaries = append(summaries, ring.ActiveGateSummaryDTO{
					Name:              l.GateName,
					LeaseID:           l.LeaseID,
					Port:              l.ListenPort,
					ExpiresAt:         l.ExpiresAt.UTC().Format(time.RFC3339),
					RemainingSec:      rem,
					ActiveConnections: l.ActiveConnections,
				})
			}
			st.GateCount = &total
			st.ActiveGates = summaries
			st.ActiveGatesTruncated = &trunc
		}
	}

	// Project active degradation warnings (capped at 16 highest-severity/most-recent).
	warnings, warnTrunc := s.projectStatusWarnings(ctx, now, a, liveObs)
	st.DegradationWarnings = warnings
	st.DegradationWarningsTruncated = warnTrunc
	return st
}

func convertLegacyExposureDTO(raw ring.LegacyExposureSummary) ring.LegacyExposureSummaryDTO {
	scopes := make([]ring.LegacyScopeDTO, 0, min(8, len(raw.Scopes)))
	for _, sc := range raw.Scopes[:min(8, len(raw.Scopes))] {
		scopes = append(scopes, ring.LegacyScopeDTO{Alias: sc.Alias, Kind: sc.Kind, Status: sc.Status})
	}
	blockers := make([]ring.LegacyBlockerDTO, 0, min(8, len(raw.Blockers)))
	for _, b := range raw.Blockers[:min(8, len(raw.Blockers))] {
		blockers = append(blockers, ring.LegacyBlockerDTO{
			Code:       b.Code,
			ScopeAlias: b.ScopeAlias,
			Message:    b.Message,
		})
	}
	var verifiedAt *string
	if raw.VerifiedAt != nil && !raw.VerifiedAt.IsZero() {
		v := raw.VerifiedAt.UTC().Format(time.RFC3339)
		verifiedAt = &v
	}
	return ring.LegacyExposureSummaryDTO{
		LegacyPresent: raw.LegacyPresent,
		Ready:         raw.Ready,
		VerifiedAt:    verifiedAt,
		ScopeCount:    uint64(max(0, raw.ScopeCount)),
		BlockerCount:  uint64(max(0, raw.BlockerCount)),
		Scopes:        scopes,
		Blockers:      blockers,
		Truncated:     raw.Truncated || raw.ScopeCount > 8 || raw.BlockerCount > 8 || len(raw.Scopes) > 8 || len(raw.Blockers) > 8,
	}
}

func projectPrivateEvidenceToPublic(in wire.PrivateEvidence, now time.Time, forceStale bool) ring.PublicEvidence {
	out := ring.PublicEvidence{
		Source:     in.Source,
		Freshness:  in.Freshness,
		Confidence: in.Confidence,
		Coverage:   in.Coverage,
	}
	if out.Source == "" {
		out.Source = "cache"
	}
	if out.Freshness == "" {
		out.Freshness = "unknown"
	}
	if out.Confidence == "" {
		out.Confidence = "unknown"
	}
	if out.Coverage == "" {
		out.Coverage = "unknown"
	}
	if in.ObservedAtUnixMS != nil && *in.ObservedAtUnixMS > 0 {
		obs := time.UnixMilli(int64(*in.ObservedAtUnixMS)).UTC()
		s := obs.Format(time.RFC3339)
		out.ObservedAt = &s
		if !now.Before(obs) {
			age := uint64(now.Sub(obs) / time.Millisecond)
			out.AgeMS = &age
		} else if in.AgeMS != nil {
			v := *in.AgeMS
			out.AgeMS = &v
		}
	} else if in.AgeMS != nil {
		v := *in.AgeMS
		out.AgeMS = &v
	}
	if forceStale && out.Freshness == "fresh" {
		out.Freshness = "stale"
	}
	return out
}

func projectRelayStatusDTO(st ring.RingRelayStatus, now time.Time) ring.RelayStatusDTO {
	unknown := ring.PublicEvidence{Source: "local", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	obs := unknown
	var allocated *uint64
	if !st.ObservedAt.IsZero() {
		age := uint64(max(int64(0), now.Sub(st.ObservedAt).Milliseconds()))
		obsAt := st.ObservedAt.UTC().Format(time.RFC3339)
		conf := "unknown"
		if st.Freshness == "fresh" && st.Coverage == "complete" && !st.Gap {
			conf = "high"
		} else if st.Freshness == "fresh" {
			conf = "low"
		}
		obs = ring.PublicEvidence{
			Source: "local", ObservedAt: &obsAt, AgeMS: &age,
			Freshness: st.Freshness, Confidence: conf, Coverage: st.Coverage,
		}
		a := st.AllocatedCount
		allocated = &a
	}
	grantEv := unknown
	var localCap *bool
	if st.Authorized != nil {
		v := *st.Authorized
		localCap = &v
		if *st.Authorized {
			nowStr := now.UTC().Format(time.RFC3339)
			zero := uint64(0)
			grantEv = ring.PublicEvidence{Source: "local", ObservedAt: &nowStr, AgeMS: &zero, Freshness: "fresh", Confidence: "high", Coverage: "complete"}
		}
	}
	var dd *ring.RelayDirectionDeltaDTO
	if st.DirectionalDeltas != nil {
		dd = &ring.RelayDirectionDeltaDTO{
			ClientAToBPacketsTXDelta:      st.DirectionalDeltas.ClientAToBPacketsTXDelta,
			ClientAToBOverlayBytesTXDelta: st.DirectionalDeltas.ClientAToBOverlayBytesTXDelta,
			ClientBToAPacketsTXDelta:      st.DirectionalDeltas.ClientBToAPacketsTXDelta,
			ClientBToAOverlayBytesTXDelta: st.DirectionalDeltas.ClientBToAOverlayBytesTXDelta,
		}
	}
	return ring.RelayStatusDTO{
		Configured:          st.Configured,
		Effective:           st.Effective,
		Authorized:          st.Authorized,
		Bound:               st.Bound,
		Active:              st.Active,
		ReportedUDPPort:     st.ReportedUDPPort,
		LocalCapability:     localCap,
		GrantEvidence:       grantEv,
		ExternalUDPEvidence: unknown,
		AllocatedCount:      allocated,
		BoundCount:          st.BoundCount,
		ActiveCount:         st.ActiveCount,
		PacketsTXDelta:      st.PacketsTXDelta,
		OverlayBytesTXDelta: st.OverlayBytesTXDelta,
		DirectionalDeltas:   dd,
		Observation:         obs,
		Revocation: ring.RelayRevocationDTO{
			SessionsZero: st.Revocation.SessionsZero,
			PrefsCleared: st.Revocation.PrefsCleared,
			UDPReleased:  st.Revocation.UDPReleased,
		},
	}
}

func (s *Server) projectStatusWarnings(ctx context.Context, now time.Time, a ring.RingAuthorizationState, liveObs *wire.StatusResponse) ([]ring.DegradationWarningDTO, bool) {
	rc := doctor.RootCauseInput{
		Now:            now,
		AuthGeneration: a.AuthGeneration,
	}
	s.populateLiveRootCauseEvidence(ctx, now, a, liveObs, &rc)
	findings := doctor.EvaluateRootCauses(rc)
	projected, trunc := doctor.ProjectDegradationWarnings(findings, 16)
	out := make([]ring.DegradationWarningDTO, 0, len(projected))
	seen := make(map[string]bool)
	for _, w := range projected {
		key := w.Code
		if w.PeerAlias != nil {
			key += ":" + *w.PeerAlias
		}
		seen[key] = true
		out = append(out, doctorWarningToRingDTO(w))
	}
	if s.ring != nil && s.ring.ObserveHub() != nil {
		hubWarns := s.ring.ObserveHub().ActiveWarnings()
		for i := len(hubWarns) - 1; i >= 0; i-- {
			w := hubWarns[i]
			key := w.Code
			if w.PeerAlias != nil {
				key += ":" + *w.PeerAlias
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			if len(out) >= 16 {
				trunc = true
				break
			}
			out = append(out, w)
		}
	}
	return out, trunc
}

func doctorWarningToRingDTO(w doctor.DegradationWarning) ring.DegradationWarningDTO {
	causes := make([]ring.PossibleCauseDTO, 0, len(w.PossibleCauses))
	for _, c := range w.PossibleCauses {
		causes = append(causes, ring.PossibleCauseDTO{
			Code:        c.Code,
			Confidence:  c.Confidence,
			EvidenceRef: c.EvidenceRef,
		})
	}
	var nat *ring.NATDTO
	if w.ObservedNAT != nil {
		var pm *ring.PortMappingDTO
		if w.ObservedNAT.PortMapping != nil {
			pm = &ring.PortMappingDTO{
				UPnP: w.ObservedNAT.PortMapping.UPnP,
				PMP:  w.ObservedNAT.PortMapping.PMP,
				PCP:  w.ObservedNAT.PortMapping.PCP,
			}
		}
		nat = &ring.NATDTO{
			UDP:                        w.ObservedNAT.UDP,
			UDPSendOK:                  w.ObservedNAT.UDPSendOK,
			IPv4:                       w.ObservedNAT.IPv4,
			IPv4SendOK:                 w.ObservedNAT.IPv4SendOK,
			IPv6:                       w.ObservedNAT.IPv6,
			IPv6SendOK:                 w.ObservedNAT.IPv6SendOK,
			MappingVariesByDestination: w.ObservedNAT.MappingVariesByDestination,
			PortMapping:                pm,
		}
	}
	return ring.DegradationWarningDTO{
		Code:             w.Code,
		Severity:         w.Severity,
		PeerAlias:        w.PeerAlias,
		PreviousPath:     w.PreviousPath,
		CurrentPath:      w.CurrentPath,
		Region:           w.Region,
		BaselineRTTMS:    w.BaselineRTTMS,
		CurrentRTTMS:     w.CurrentRTTMS,
		DeltaRTTMS:       w.DeltaRTTMS,
		DurationSec:      w.DurationSec,
		Confidence:       w.Confidence,
		ObservedNAT:      nat,
		PossibleCauses:   causes,
		SuggestedCommand: w.SuggestedCommand,
	}
}

func formatGateDTO(l ring.RingInboundLease, now time.Time) map[string]any {
	layers := [3]string{"global", "preset", "invocation"}
	if l.Kind == "service" {
		layers[1] = "service"
	}
	sources := make([]map[string]any, 3)
	for i, name := range layers {
		f := l.SourceFilters[i]
		state := f.State
		if state == "" {
			state = "omitted"
		}
		sources[i] = map[string]any{
			"layer": name,
			"state": state,
			"peers": uint64(len(f.Peers)),
			"tags":  uint64(len(f.Tags)),
		}
	}
	rejected := cloneUint64Map(l.Statistics.RejectedByCode)
	if rejected == nil {
		rejected = map[string]uint64{}
	}
	counts := wire.GateCounts{
		Accepted:       l.Statistics.Accepted,
		Allowed:        l.Statistics.Allowed,
		RejectedByCode: rejected,
		TargetFailures: l.Statistics.TargetFailures,
		AppRXBytes:     l.Statistics.AppRXBytes,
		AppTXBytes:     l.Statistics.AppTXBytes,
	}
	rem := uint64(0)
	if l.State == "open" && l.ExpiresAt.After(now) {
		rem = uint64(l.ExpiresAt.Sub(now).Seconds())
	}
	return map[string]any{
		"name":                 l.GateName,
		"kind":                 l.Kind,
		"protocol":             l.Protocol,
		"lease_id":             l.LeaseID,
		"lease_revision":       l.LeaseRevision,
		"state":                l.State,
		"target":               l.Target,
		"port":                 l.ListenPort,
		"opened_at":            l.OpenedAt.UTC(),
		"requested_expires_at": l.RequestedExpiresAt.UTC(),
		"expires_at":           l.ExpiresAt.UTC(),
		"remaining_sec":        rem,
		"shortened_by":         optionalString(l.ShortenedBy),
		"source_summary":       sources,
		"active_connections":   l.ActiveConnections,
		"counts":               counts,
		"observation":          map[string]any{"source": "local", "observed_at": now, "age_ms": uint64(0), "freshness": "fresh", "confidence": "high", "coverage": "complete"},
	}
}

func formatRelayStatusDTO(st ring.RingRelayStatus, now time.Time) map[string]any {
	unknown := map[string]any{"source": "local", "observed_at": nil, "age_ms": nil, "freshness": "unknown", "confidence": "unknown", "coverage": "unknown"}
	obs := unknown
	var allocated *uint64
	if !st.ObservedAt.IsZero() {
		age := uint64(max(int64(0), now.Sub(st.ObservedAt).Milliseconds()))
		conf := "unknown"
		if st.Freshness == "fresh" && st.Coverage == "complete" && !st.Gap {
			conf = "high"
		} else if st.Freshness == "fresh" {
			conf = "low"
		}
		obs = map[string]any{
			"source": "local", "observed_at": st.ObservedAt.UTC(), "age_ms": age,
			"freshness": st.Freshness, "confidence": conf, "coverage": st.Coverage,
		}
		allocated = new(st.AllocatedCount)
	}
	grantEv := unknown
	var localCap *bool
	if st.Authorized != nil {
		localCap = new(*st.Authorized)
		if *st.Authorized {
			grantEv = map[string]any{"source": "local", "observed_at": now, "age_ms": uint64(0), "freshness": "fresh", "confidence": "high", "coverage": "complete"}
		}
	}
	return map[string]any{
		"configured":             st.Configured,
		"effective":              st.Effective,
		"authorized":             st.Authorized,
		"bound":                  st.Bound,
		"active":                 st.Active,
		"reported_udp_port":      st.ReportedUDPPort,
		"local_capability":       localCap,
		"grant_evidence":         grantEv,
		"external_udp_evidence":  unknown,
		"allocated_count":        allocated,
		"bound_count":            st.BoundCount,
		"active_count":           st.ActiveCount,
		"packets_tx_delta":       st.PacketsTXDelta,
		"overlay_bytes_tx_delta": st.OverlayBytesTXDelta,
		"directional_deltas":     st.DirectionalDeltas,
		"observation":            obs,
		"revocation":             st.Revocation,
	}
}

func (s *Server) ringInboundList(ctx context.Context) map[string]any {
	now := time.Now().UTC()
	out := []map[string]any{}
	if s.ring != nil {
		inst := s.ring.Snapshot().InstanceID
		for _, l := range s.ring.ListGates(ctx) {
			if inst != "" {
				s.observeRingGateCounters(inst, ring.GateDTO{
					Name: l.GateName, LeaseID: l.LeaseID,
					Counts: ring.GateCountsDTO{
						Allowed:    l.Statistics.Allowed,
						AppRXBytes: l.Statistics.AppRXBytes,
						AppTXBytes: l.Statistics.AppTXBytes,
					},
				})
			}
			out = append(out, formatGateDTO(l, now))
		}
	}
	return map[string]any{"leases": out}
}

func (s *Server) ringRelayStatus(ctx context.Context) map[string]any {
	now := time.Now().UTC()
	if s.ring == nil {
		return formatRelayStatusDTO(ring.RingRelayStatus{Freshness: "unknown", Coverage: "unknown"}, now)
	}
	return formatRelayStatusDTO(s.ring.RelayStatus(ctx), now)
}

func (s *Server) ringAudit(ctx context.Context) map[string]any {
	now := time.Now().UTC()
	if s.ring == nil {
		return map[string]any{
			"verified": false,
			"gates":    []map[string]any{},
			"relay":    s.ringRelayStatus(ctx),
			"issues":   []ring.AuditFinding{{Code: "plugin_identity_mismatch", Severity: "critical", Confidence: "high", ScopeKind: "ring", ObservedAt: &now, PossibleCauses: []ring.AuditCause{}, EvidenceRefs: []string{"local"}, RecommendedAction: "hoopa ring status"}},
		}
	}
	report := s.ring.AuditGates(ctx)
	inst := s.ring.Snapshot().InstanceID
	gates := make([]map[string]any, 0, len(report.Gates))
	for _, l := range report.Gates {
		if inst != "" {
			s.observeRingGateCounters(inst, ring.GateDTO{
				Name: l.GateName, LeaseID: l.LeaseID,
				Counts: ring.GateCountsDTO{
					Allowed:    l.Statistics.Allowed,
					AppRXBytes: l.Statistics.AppRXBytes,
					AppTXBytes: l.Statistics.AppTXBytes,
				},
			})
		}
		gates = append(gates, formatGateDTO(l, now))
	}
	issues := report.Issues
	if issues == nil {
		issues = []ring.AuditFinding{}
	}
	return map[string]any{
		"verified": report.Verified,
		"gates":    gates,
		"relay":    formatRelayStatusDTO(report.Relay, now),
		"issues":   issues,
	}
}

func parsePortAddr(raw string) uint16 {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return 0
	}
	return ap.Port()
}

func (s *Server) ringPortReservations() ring.PortReservationInput {
	in := ring.PortReservationInput{
		ControlAPIPort: parsePortAddr(s.effectiveListen()),
	}
	defaults := store.DefaultConfig()
	if in.ControlAPIPort == 0 {
		in.ControlAPIPort = parsePortAddr(defaults.Daemon.Listen)
	}
	if pub, ok := ringPublications.Load(s); ok {
		in.TLSBridgePort = pub.(*ringPublication).bridge.Binding().Address.Port()
	}
	if rt := s.publishedRuntime.Load(); rt != nil {
		for _, r := range rt.Routes {
			if r.ListenPort != 0 {
				in.RouteListenerPorts = append(in.RouteListenerPorts, r.ListenPort)
			}
		}
		if rt.ActiveSnapshotID != "" && s.state != nil {
			if bundle, err := store.ReadSnapshot(s.state, rt.ActiveSnapshotID); err == nil {
				if p := parsePortAddr(bundle.Manifest.ControllerListen); p != 0 {
					in.MihomoControllerPort = p
				}
				for _, r := range bundle.Manifest.Routes {
					if r.ListenPort != 0 {
						in.RouteListenerPorts = append(in.RouteListenerPorts, r.ListenPort)
					}
				}
			}
		}
	}
	if root, err := store.OpenDiagnosticRoot(s.paths.ConfigDir); err == nil && root != nil {
		defer root.Close()
		if cfg, err := store.LoadConfig(root); err == nil {
			if p := parsePortAddr(cfg.Core.ControllerListen); p != 0 && in.MihomoControllerPort == 0 {
				in.MihomoControllerPort = p
			} else if p != 0 {
				in.Reserved = append(in.Reserved, p)
			}
			if p := parsePortAddr(cfg.Daemon.Listen); p != 0 && p != in.ControlAPIPort {
				in.Reserved = append(in.Reserved, p)
			}
		}
		if raw, err := root.ReadFile(store.RoutesFile); err == nil {
			var rf route.File
			if store.DecodeYAML(raw, &rf) == nil {
				for _, r := range rf.Routes {
					if r.ListenPort != 0 {
						in.RouteListenerPorts = append(in.RouteListenerPorts, r.ListenPort)
					}
					if r.ProxyURL != "" {
						if u, err := url.Parse(r.ProxyURL); err == nil {
							if p := parsePortAddr(u.Host); p != 0 {
								in.Reserved = append(in.Reserved, p)
							}
						}
					}
				}
			}
		}
	}
	if in.MihomoControllerPort == 0 {
		in.MihomoControllerPort = parsePortAddr(defaults.Core.ControllerListen)
	}
	return in
}

func (s *Server) onRingGateExpiring(l ring.RingInboundLease) {
	if s.ringJournal == nil || s.state == nil || s.ring == nil {
		return
	}
	snap := s.ring.Snapshot()
	if snap.InstanceID == "" {
		return
	}
	remMS := uint64(max(int64(0), time.Until(l.ExpiresAt).Milliseconds()))
	if !s.beginRingEvent() {
		return
	}
	go func() {
		defer s.ringEventWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.ringJournal.Record(ctx, RingEvent{
			Source: "local", InstanceID: snap.InstanceID, ScopeID: l.LeaseID,
			Sequence: l.LeaseGeneration, LeaseRevision: l.LeaseRevision,
			Code: "ring_gate_expiring", Severity: notify.SeverityWarning, Transition: notify.TransitionOpened,
			OccurredAt: time.Now().UTC(),
			Evidence:   notify.RingEvidence{DurationMillis: &remMS, Coverage: "complete"},
		})
	}()
}

func (s *Server) ringOptions() (ring.Options, error) {
	o := s.opts
	b := ring.PluginBinary{Version: buildinfo.Version, Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if o.RingLabControlURL != "" || o.RingLabControlCAPEM != "" || o.RingPluginBinary != "" || o.RingSkipCatalogPin || o.RingSleepMonitor != nil {
		if !o.ringLab || !o.RingSkipCatalogPin || o.RingLabControlURL == "" || o.RingLabControlCAPEM == "" || o.RingPluginBinary == "" {
			return ring.Options{}, wire.ErrInvalidRequest
		}
		raw, err := os.ReadFile(o.RingPluginBinary)
		if err != nil {
			return ring.Options{}, err
		}
		b.Path, b.SHA256 = o.RingPluginBinary, store.SHA256Hex(raw)
		return ring.Options{
			Binary: b, LabControlURL: o.RingLabControlURL, LabControlCAPEM: o.RingLabControlCAPEM,
			SleepMonitor: o.RingSleepMonitor, PortReservations: s.ringPortReservations,
			OnGateExpiring: s.onRingGateExpiring, OnWatchEvent: s.onRingWatchEvent,
			OnBackgroundProbeTick: s.runRingBackgroundProbe,
		}, nil
	}
	if r, ok := binselect.RingCatalog().Find(buildinfo.Version); ok && r.Pinned() {
		b.Path = filepath.Join(s.paths.StateDir, "deps", binselect.RingTool, r.Version, binselect.RingTool)
		b.SHA256 = r.ExecutableSHA256
	}
	return ring.Options{
		Binary: b, PortReservations: s.ringPortReservations,
		OnGateExpiring: s.onRingGateExpiring, OnWatchEvent: s.onRingWatchEvent,
		OnBackgroundProbeTick: s.runRingBackgroundProbe,
	}, nil
}

func (s *Server) ringChange(ctx context.Context, route string, cmd ringCommand) (wire.Counts, error) {
	if route == "POST relay/off" {
		return s.ring.DisableRelay(ctx, cmd.ID)
	}
	if route == "POST relay/on" {
		enabled := true
		cmd.Capability, cmd.Enabled = "relay", &enabled
	}
	if cmd.Enabled != nil && !*cmd.Enabled {
		if cmd.Capability == "relay" {
			return s.ring.DisableRelay(ctx, cmd.ID)
		}
		return wire.Counts{}, s.ring.SetCapabilityAt(ctx, cmd.ID, 0, cmd.Capability, false, 0)
	}
	if !s.opts.ringLab {
		report, err := deps.ManageRing(ctx, s.paths, deps.Request{Tool: binselect.RingTool, Action: "check"})
		if err != nil {
			return wire.Counts{}, ring.ErrUnverified
		}
		if report.Disk == nil {
			return wire.Counts{}, ring.ErrMissing
		}
		if !report.Ready {
			return wire.Counts{}, ring.ErrUnverified
		}
	}
	var duration time.Duration
	if cmd.For != "" {
		var err error
		duration, err = time.ParseDuration(cmd.For)
		if err != nil {
			return wire.Counts{}, wire.ErrInvalidRequest
		}
	}
	if cmd.Enabled != nil {
		if cmd.Capability == "relay" {
			return wire.Counts{}, s.ring.EnableRelay(ctx, cmd.ID, *cmd.Expected, duration)
		}
		return wire.Counts{}, s.ring.SetCapabilityAt(ctx, cmd.ID, *cmd.Expected, cmd.Capability, true, duration)
	}
	return wire.Counts{}, s.ring.SetMode(ctx, ring.ModeRequest{ID: cmd.ID, Expected: *cmd.Expected, Up: route == "POST up", Mode: cmd.Mode, Capabilities: cmd.Capabilities, For: duration})
}

// OfflineRingStatus uses the online projection with no manager or transport.
// Only local intent is available. No process or runtime lock is opened.
// Unverified live fields (effective, lockdown, control_connected, deadlines,
// key expiry, peer_path_summary, gate_count, active_gates, active_gates_truncated,
// relay.effective) remain strictly null/unknown rather than fabricating false/000.
func OfflineRingStatus(ctx context.Context, paths store.Paths) (ring.PublicStatus, error) {
	state, err := paths.PrecheckStateOwnerReadOnly()
	if err != nil {
		return ring.PublicStatus{}, err
	}
	if state != nil {
		defer state.Close()
	}
	root, err := store.OpenRootReadOnly(paths.ConfigDir)
	if err == nil {
		defer root.Close()
		if _, _, err := store.LoadRingConfig(root); err != nil {
			return ring.PublicStatus{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ring.PublicStatus{}, err
	}
	status := (&Server{paths: paths}).ringPublicStatus(ctx, time.Now().UTC())
	status.ConfigUncommitted = ringConfigUncommitted(state, paths.ConfigDir)
	return status, nil
}
