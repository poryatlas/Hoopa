package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	ringPlanUsage        = "--plan-digest SHA256 --expires-at RFC3339 --expected-auth-generation N"
	ringServicePlanUsage = ringPlanUsage + " --expected-service-revision N"
	ringServiceUsage     = "hoopa ring service (plan NAME | status NAME | list) [--offline]" +
		"\n  hoopa ring service enable NAME " + ringServicePlanUsage + " --confirm-long-lived [--confirm-fqdn FQDN] [--request-id ID]" +
		"\n  hoopa ring service resume NAME " + ringServicePlanUsage + " [--request-id ID]" +
		"\n  hoopa ring service (pause | disable) NAME [--request-id ID]"
)

var validRingOperationID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func setRingRequestID(flags *flag.FlagSet, id string, body map[string]any) bool {
	if !flagPresent(flags, "request-id") {
		return true // callRing supplies a fresh random ID.
	}
	if len(id) != 32 || id != strings.ToLower(id) {
		return false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return false
	}
	body["request_id"] = id
	return true
}

func ringCounter(raw string) (uint64, bool) {
	if raw == "0" {
		return 0, true
	}
	return parsePositiveUint64Flag(raw)
}

type ringApprovalFlags struct {
	digest, expires, generation, revision, fqdn string
	longLived                                   bool
}

func (p *ringApprovalFlags) bind(flags *flag.FlagSet, action string) {
	flags.StringVar(&p.digest, "plan-digest", "", "reviewed plan digest")
	flags.StringVar(&p.expires, "expires-at", "", "reviewed plan expiry")
	flags.StringVar(&p.generation, "expected-auth-generation", "", "reviewed authorization generation")
	if action != "open" {
		flags.StringVar(&p.revision, "expected-service-revision", "", "reviewed service revision")
	}
	if action == "enable" {
		flags.BoolVar(&p.longLived, "confirm-long-lived", false, "approve renewable service access")
	}
	if action != "resume" {
		flags.StringVar(&p.fqdn, "confirm-fqdn", "", "consent to public certificate transparency for this exact host")
	}
}

func (p ringApprovalFlags) provided(flags *flag.FlagSet) bool {
	return flagPresent(flags, "plan-digest") || flagPresent(flags, "expires-at") ||
		flagPresent(flags, "expected-auth-generation") || flagPresent(flags, "confirm-fqdn")
}

// Approval never fetches a replacement plan or the current generation. The
// daemon compares these exact preconditions with the reviewed operation.
func (p ringApprovalFlags) addTo(flags *flag.FlagSet, action string, body map[string]any) bool {
	gen, ok := ringCounter(p.generation)
	expires, err := time.Parse(time.RFC3339Nano, p.expires)
	if !ok || err != nil || expires.IsZero() || !store.IsSHA256(p.digest) {
		return false
	}
	body["plan_digest"], body["expires_at"], body["expected_auth_generation"] = p.digest, p.expires, gen
	if action != "open" {
		revision, ok := ringCounter(p.revision)
		if !ok {
			return false
		}
		body["expected_service_revision"] = revision
	}
	if action == "enable" {
		if !p.longLived {
			return false
		}
		body["confirm_long_lived"] = true
	}
	if action == "open" || flagPresent(flags, "confirm-fqdn") {
		if p.fqdn == "" || len(p.fqdn) > 254 || strings.HasPrefix(p.fqdn, "-") || strings.ContainsAny(p.fqdn, " /:*?\t\r\n") {
			return false
		}
		body["confirmed_fqdn"] = p.fqdn
	}
	return true
}

func (a App) ringApplyCommand(inv Invocation, args []string) error {
	flags := commandFlags("ring apply")
	dry := flags.Bool("dry-run", false, "inspect proposed changes")
	offline := flags.Bool("offline", false, "local declarations only")
	digest := flags.String("desired-digest", "", "desired digest from config plan")
	revision := flags.String("expected-revision", "", "committed revision from config plan")
	id := flags.String("request-id", "", "retry the identical request")
	invalid := commandUsage("invalid Ring apply arguments", ringSynopsis("apply"))
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 ||
		flagPresent(flags, "dry-run") != *dry || flagPresent(flags, "offline") && (!*offline || !*dry) {
		return invalid
	}
	ctx, cancel := inv.v2CommandContext(30 * time.Second)
	defer cancel()
	pinned := flagPresent(flags, "desired-digest") || flagPresent(flags, "expected-revision")
	if *dry {
		if pinned || flagPresent(flags, "request-id") {
			return invalid
		}
		return a.ringPreview(ctx, inv, "config/plan", "", nil, *offline)
	}
	body := map[string]any{}
	rev, valid := ringCounter(*revision)
	if pinned && (!valid || !store.IsSHA256(*digest)) || !setRingRequestID(flags, *id, body) {
		return invalid
	}
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	if !pinned {
		raw, err := client.callRing(ctx, "config/plan", nil)
		if err != nil {
			return err
		}
		var plan struct {
			Digest   string  `json:"desired_digest"`
			Revision *uint64 `json:"committed_revision"`
		}
		if json.Unmarshal(raw, &plan) != nil || !store.IsSHA256(plan.Digest) || plan.Revision == nil {
			return errors.New("incomplete Ring configuration plan")
		}
		*digest, rev = plan.Digest, *plan.Revision
	}
	body["desired_digest"], body["expected_revision"] = *digest, rev
	raw, err := client.callRing(ctx, "config/apply", body)
	if err != nil {
		return err
	}
	return renderRingResult(inv, raw)
}

func (a App) ringIngressCommand(inv Invocation, group string, args []string) error {
	invalid := commandUsage("invalid Ring "+group+" arguments", ringSynopsis(group))
	if len(args) == 0 {
		return invalid
	}
	action, args := args[0], args[1:]
	endpoint := group + "s/" + action
	var name string
	if endpoint != "services/list" {
		if len(args) == 0 {
			return invalid
		}
		name, args = args[0], args[1:]
		if group == "service" && store.ValidateGatePresetName(name) != nil || group == "operation" && !validRingOperationID.MatchString(name) {
			return invalid
		}
	}
	flags := commandFlags("ring " + group + " " + action)
	body := map[string]any{}
	var offline bool
	var id string
	var approval ringApprovalFlags
	switch endpoint {
	case "services/plan", "services/status", "services/list":
		flags.BoolVar(&offline, "offline", false, "local declarations only")
	case "services/enable", "services/resume":
		approval.bind(flags, action)
		fallthrough
	case "services/pause", "services/disable", "operations/cancel":
		flags.StringVar(&id, "request-id", "", "retry the identical request")
	case "operations/status":
	default:
		return invalid
	}
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 ||
		flagPresent(flags, "offline") != offline || !setRingRequestID(flags, id, body) {
		return invalid
	}
	ctx, cancel := inv.v2CommandContext(30 * time.Second)
	defer cancel()
	var input any
	switch endpoint {
	case "services/plan", "services/status", "services/list":
		return a.ringPreview(ctx, inv, endpoint, name, nil, offline)
	case "operations/status":
		endpoint += "?id=" + url.QueryEscape(name)
	case "operations/cancel":
		body["operation_id"] = name
		input = body
	default:
		if (action == "enable" || action == "resume") && !approval.addTo(flags, action, body) {
			return invalid
		}
		body["name"] = name
		input = body
	}
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	raw, err := client.callRing(ctx, endpoint, input)
	if err != nil {
		return err
	}
	if endpoint == "services/enable" || endpoint == "services/resume" {
		if err := legacyRingServiceGrantError(raw); err != nil {
			return err
		}
	}
	return renderRingResult(inv, raw)
}

// Older daemons returned a success envelope for a terminal synchronous failure.
func legacyRingServiceGrantError(raw json.RawMessage) error {
	var op struct {
		ID     string `json:"operation_id"`
		State  string `json:"state"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &op); err != nil {
		return err
	}
	code := op.Reason
	switch op.State {
	case "cancelled":
		code = "request_canceled"
	case "expired":
		if code == "" {
			code = "plan_expired"
		}
	case "failed":
	default:
		return nil
	}
	exit := ExitRuntime
	switch code {
	case "plan_expired", "approval_required", "lease_conflict", "auth_generation_conflict",
		"target_denied", "capability_disabled", "budget_exhausted":
		exit = ExitRouteUnavailable
	case "reserved_port":
		exit = ExitValidation
	case "request_canceled":
		exit = ExitInterrupted
	case "operation_timeout", "revocation_unconfirmed", "service_stop_not_durable", "internal_error":
	default:
		code = "internal_error"
	}
	details := map[string]any{}
	if validRingOperationID.MatchString(op.ID) {
		details = map[string]any{"operation_id": op.ID, "state": op.State, "reason": code}
	}
	return &store.ErrorInfo{Code: code, Message: strings.ReplaceAll(code, "_", " "), ExitCode: exit, Details: details}
}

// Only a missing or dead daemon permits automatic fallback. A rejected or
// unverified live connection must remain visible to the caller.
func (a App) ringPreview(ctx context.Context, inv Invocation, endpoint, name string, gate map[string]any, offline bool) error {
	if !offline {
		client, err := a.openControlClientV2(inv.Paths)
		if err == nil {
			var input any
			if gate != nil {
				input = gate
			} else if name != "" {
				endpoint += "?name=" + url.QueryEscape(name)
			}
			raw, err := client.callRing(ctx, endpoint, input)
			if err != nil {
				return err
			}
			return renderRingPreviewResult(inv, endpoint, raw)
		}
		if !errors.Is(err, ErrDaemonAbsentOrDead) {
			return err
		}
	}
	raw, err := offlineRingPreview(ctx, inv.Paths, endpoint, name, gate)
	if err != nil {
		return err
	}
	return renderRingPreviewResult(inv, endpoint, raw)
}

func renderRingPreviewResult(inv Invocation, endpoint string, raw json.RawMessage) error {
	if err := renderRingResult(inv, raw); err != nil {
		return err
	}
	if !inv.JSON && (endpoint == "services/plan" || strings.HasPrefix(endpoint, "services/plan?")) {
		var plan struct {
			Resume string `json:"resume"`
		}
		if json.Unmarshal(raw, &plan) == nil && plan.Resume == "when-authorized" {
			_, err := fmt.Fprintln(inv.Stdout, "Note: resume=when-authorized means explicit bounded/manual inbound authorizations (such as ring up --mode inbound-only --for ..., ring inbound enable --for ..., or temporary Gates) may also trigger auto-resume of this approved service.")
			return err
		}
	}
	return nil
}
