package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

var ingressOperationID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Keep offline and live previews explicit about irrevocable disclosure and
// the scope of a later emergency stop.
const (
	RingDisclosureNotice = "Issuance permanently discloses the complete hostname in public certificate transparency logs. Access remains private to the Tailnet."
	RingCloseAllEffect   = "Closes all temporary Gates and persistently pauses services."
)

// OfflineRingConfigSummary compares the declaration under the caller's shared
// configuration lock with the durable record. A static view cannot establish
// the core's current runtime, reservations or readiness for publication.
func OfflineRingConfigSummary(paths store.Paths, cfg store.RingConfiguration, present bool) (map[string]any, error) {
	state, err := store.OpenDiagnosticRoot(paths.StateDir)
	if err != nil {
		return nil, err
	}
	if state != nil {
		defer state.Close()
	}
	prior, err := store.LoadRingCommit(state)
	if err != nil {
		return nil, err
	}
	if !present && prior.Revision == 0 {
		return nil, &store.RingConfigError{Code: "invalid_ring_config", Field: store.RingConfigFile, Hint: "provide a Ring declaration"}
	}
	var approvalRevocations []string
	if state != nil {
		services, err := store.LoadRingServices(state)
		if err != nil {
			return nil, err
		}
		approvalRevocations = store.RingServiceRevocations(services.Approvals, cfg)
	}
	p := ringConfigPublication{config: cfg, prior: prior, next: store.NewRingCommit(cfg, "", ""), approvalRevocations: approvalRevocations}
	out := p.summary(false)
	out["config_present"] = present
	out["core_required"], out["core_ready"], out["global_apply_required"] = nil, nil, nil
	return out, nil
}

// Validate shape before reserving a request ID. Freshness and identity belong to
// the manager's transaction, after retry lookup. An explicit revision of zero
// is distinct from a missing precondition on a first approval.
func (cmd ringCommand) validIngressFields(route string, fields map[string]json.RawMessage) bool {
	switch route {
	case "POST config/apply":
		return cmd.Expected == nil && store.IsSHA256(cmd.DesiredDigest) && cmd.ExpectedRevision != nil
	case "POST operations/cancel":
		return cmd.Expected == nil && ingressOperationID.MatchString(cmd.Operation)
	case "POST services/pause", "POST services/disable":
		// A stale optional generation must never block a revocation.
		return store.ValidateGatePresetName(cmd.Name) == nil
	case "POST services/enable", "POST services/resume":
		if store.ValidateGatePresetName(cmd.Name) != nil || cmd.ExpectedServiceRevision == nil {
			return false
		}
		if route == "POST services/enable" && !cmd.ConfirmLongLived {
			return false
		}
	case "POST inbound/plan", "POST inbound/open":
		if store.ValidateGatePresetName(cmd.Name) != nil {
			return false
		}
		if fields["protocol"] != nil && cmd.Protocol != "tcp" && cmd.Protocol != "https" {
			return false
		}
		if route == "POST inbound/plan" {
			return cmd.Expected == nil
		}
		if cmd.Protocol != "https" {
			return fields["plan_digest"] == nil && fields["expires_at"] == nil && fields["confirmed_fqdn"] == nil
		}
		if cmd.ConfirmedFQDN == "" {
			return false
		}
	default:
		return true
	}
	return cmd.Expected != nil && store.IsSHA256(cmd.PlanDigest) && !cmd.ExpiresAt.IsZero() &&
		(fields["confirmed_fqdn"] == nil || cmd.ConfirmedFQDN != "" && len(cmd.ConfirmedFQDN) <= 254)
}

func (cmd ringCommand) ingressApproval() ring.IngressApproval {
	approval := ring.IngressApproval{
		RequestID: cmd.ID, PlanDigest: cmd.PlanDigest, ExpiresAt: cmd.ExpiresAt,
		ConfirmLongLived: cmd.ConfirmLongLived, ConfirmedFQDN: cmd.ConfirmedFQDN,
	}
	if cmd.ExpectedServiceRevision != nil {
		approval.ExpectedServiceRevision = *cmd.ExpectedServiceRevision
	}
	if cmd.PlanDigest != "" {
		approval.ExpectedAuthGeneration = *cmd.Expected
	}
	return approval
}

func (cmd ringCommand) gateRequest() ring.GateOpenRequest {
	req := ring.GateOpenRequest{
		Name: cmd.Name, Target: cmd.Target, Protocol: cmd.Protocol,
		Invocation: store.RingSources{AllowPeers: cmd.AllowPeers, AllowTags: cmd.AllowTags},
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}
	if cmd.Port != nil {
		req.ListenPort = *cmd.Port
	}
	if cmd.TTL != "" {
		req.TTL, _ = time.ParseDuration(cmd.TTL)
	}
	return req
}

func (s *Server) readRingIngress(ctx context.Context, route string, query url.Values) jsonResponse {
	name, id := query.Get("name"), query.Get("id")
	if route == "GET operations/status" {
		if !ingressOperationID.MatchString(id) {
			return ringFailure("invalid_request")
		}
	} else if route != "GET services/list" && store.ValidateGatePresetName(name) != nil {
		return ringFailure("invalid_request")
	}
	if s.ring == nil {
		return ringFailure("netstack_unavailable")
	}
	switch route {
	case "GET operations/status":
		op, err := s.ring.Operation(ctx, id, false)
		if err != nil {
			return s.ringErrorResponse(ringCommand{}, err)
		}
		return ringSuccess(op)
	case "GET services/plan":
		plan, err := s.ring.ServicePlan(ctx, name)
		return s.ringPlanReply(ringCommand{Name: name}, plan, err)
	default:
		services, err := s.ring.ServiceList(ctx, name)
		if err != nil {
			return s.ringErrorResponse(ringCommand{}, err)
		}
		if name != "" {
			if len(services) != 1 {
				return ringFailure("lease_not_found")
			}
			return ringSuccess(services[0])
		}
		if services == nil {
			services = []ring.ServiceStatus{}
		}
		return ringSuccess(map[string]any{"services": services})
	}
}

func (s *Server) ringPlanReply(cmd ringCommand, plan ring.IngressPlan, err error) jsonResponse {
	if err != nil {
		return s.ringErrorResponse(cmd, err)
	}
	var notice string
	if plan.PublicDisclosure {
		notice = RingDisclosureNotice
	}
	var revision *uint64
	var change string
	if plan.Kind == "service" {
		revision = &plan.ExpectedServiceRevision
		change = "unchanged"
		if !plan.Committed {
			prior, err := store.LoadRingCommit(s.state)
			switch {
			case err != nil || prior.Revision != plan.CommittedRevision:
				change = "unknown"
			case prior.Services[plan.Name] == "":
				change = "added"
			case prior.Services[plan.Name] != plan.PolicyDigest:
				change = "changed"
			}
		}
	}
	return ringSuccess(struct {
		ring.IngressPlan
		Revision   *uint64 `json:"expected_service_revision,omitempty"`
		Change     string  `json:"declaration_change,omitempty"`
		Disclosure string  `json:"disclosure_notice,omitempty"`
		CloseAll   string  `json:"close_all_effect"`
	}{plan, revision, change, notice, RingCloseAllEffect})
}

func (s *Server) ringServiceGrantReply(cmd ringCommand, op ring.IngressOperation, err error) jsonResponse {
	if err == nil {
		switch op.State {
		case "failed":
			err = errors.New(op.Reason)
		case "expired":
			err = ring.ErrPlanExpired
		case "cancelled":
			err = context.Canceled
		default:
			return s.ringOperationReply(cmd, op, nil)
		}
	}
	var details map[string]any
	if op.OperationID != "" {
		reason := op.Reason
		if status, _ := ringErrorStatus(reason, false); status == http.StatusInternalServerError {
			switch reason {
			case "", "authorization_denied", "revocation_unconfirmed", "service_stop_not_durable", "internal_error":
			default:
				reason = "internal_error"
			}
		}
		details = map[string]any{"operation_id": op.OperationID, "state": op.State, "reason": reason}
	}
	return s.ringErrorResponseDetails(cmd, err, details)
}

func (s *Server) ringOperationReply(cmd ringCommand, op ring.IngressOperation, err error) jsonResponse {
	if err != nil {
		return s.ringErrorResponse(cmd, err)
	}
	if op.State == "pending" || op.State == "provisioning" {
		if op.OperationID == "" {
			return ringFailure("internal_error")
		}
		return ringSuccessStatus(http.StatusAccepted, op)
	}
	return ringSuccess(op)
}

// The first 202 hands a temporary HTTPS Gate over to its operation ID.
// A disconnected caller must not leave a new Gate preparing in the background.
// Replays never own that handoff and cannot cancel a previous success.
func (s *Server) deliverTemporaryGate(ctx context.Context, w http.ResponseWriter, reply jsonResponse) {
	if ctx.Err() == nil {
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(reply.status)
		if n, err := w.Write(reply.body); err == nil && n == len(reply.body) {
			if err := controller.Flush(); (err == nil || errors.Is(err, http.ErrNotSupported)) && ctx.Err() == nil {
				return
			}
		}
	}
	var result struct {
		Data ring.IngressOperation `json:"data"`
	}
	if json.Unmarshal(reply.body, &result) != nil {
		return
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), ring.HardExitWatchdog)
	defer cancel()
	op, err := s.ring.Operation(stop, result.Data.OperationID, true)
	if err == nil && op.State == "succeeded" && op.LeaseID != "" {
		// Publication raced the failed response. Pin the original lease.
		_, _ = s.ring.CloseGate(stop, wire.NewID(), ring.GateRef{LeaseID: op.LeaseID}, false)
	}
}
