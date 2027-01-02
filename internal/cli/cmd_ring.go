package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func ringSynopsis(op string) string {
	switch op {
	case "migrate":
		return ringMigrateUsage
	case "up":
		return "hoopa ring up [--for DUR] | hoopa ring up (--mode outbound-only|inbound-only|relay-only|bidirectional | --outbound=BOOL --inbound=BOOL --relay=BOOL) --for DUR | hoopa ring up --mode stopped"
	case "mode":
		return "hoopa ring mode stopped | (outbound-only|inbound-only|relay-only|bidirectional) --for DUR"
	case "outbound", "inbound":
		return "hoopa ring " + op + " enable --for DUR | disable"
	case "relay":
		return "hoopa ring relay enable --for DUR | disable | on --for DUR | off | status"
	case "apply":
		return "hoopa ring apply [--dry-run [--offline] | --desired-digest SHA256 --expected-revision N] [--request-id ID]"
	case "service":
		return ringServiceUsage
	case "operation":
		return "hoopa ring operation status ID | cancel ID [--request-id ID]"
	case "open":
		return "hoopa ring open (NAME | --preset NAME | --name NAME) [--protocol tcp|https] [--target ADDR:PORT --port PORT] [--ttl DUR | --for DUR] [--allow-peer ID]... [--allow-tag TAG]... [--dry-run [--offline] | " + ringPlanUsage + " --confirm-fqdn FQDN] [--request-id ID]"
	case "list":
		return "hoopa ring list"
	case "extend":
		return "hoopa ring extend (NAME | --lease-id ID) (--ttl DUR | --for DUR) [--lease-id ID] [--revision REV]"
	case "close":
		return "hoopa ring close (NAME [--lease-id ID] [--revision REV] | --lease-id ID [--revision REV] | --all)"
	case "audit":
		return "hoopa ring audit"
	case "status":
		return "hoopa ring status [--offline] [--require-ready]"
	case "watch":
		return "hoopa ring watch [--peer PEER] [--since CURSOR]"
	case "peers":
		return "hoopa ring peers"
	case "ping":
		return "hoopa ring ping PEER [--method disco|tsmp] [--samples N | --count N]"
	case "netcheck":
		return "hoopa ring netcheck [--standalone | --active] [--timeout DUR]"
	case "doctor":
		return "hoopa ring doctor [--offline | --peer PEER [--port PORT [--route ROUTE]]]"
	case "history":
		return "hoopa ring history [--peer PEER] [--since DUR|RFC3339] [--limit N]"
	case "logs":
		return "hoopa ring logs [--lines N]"
	case "login":
		return "hoopa ring login [--auth-key-stdin] [--confirm-tailnet ID] | --confirm-tailnet ID --operation-id OPERATION | --cancel OPERATION"
	case "down", "logout", "lockdown", "unlock":
		return "hoopa ring " + op
	}
	return "hoopa ring <apply|service|operation|up|down|mode|outbound|inbound|relay|lockdown|unlock|open|list|extend|close|audit|status|watch|peers|ping|netcheck|doctor|history|logs|login|logout|migrate> [flags]"
}

func duplicateRingFlags(args []string, names ...string) bool {
	seen := map[string]bool{}
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if len(names) != 0 && !containsString(names, name) {
			continue
		}
		if seen[name] {
			return true
		}
		seen[name] = true
	}
	return false
}

func (a App) reportRing(err error) int {
	info := describeError(err)
	if errors.Is(err, context.DeadlineExceeded) {
		info.Code = "request_timeout"
	}
	info.Message = store.Redact(info.Message)
	if info.Details == nil {
		info.Details = map[string]any{}
	}
	if writeJSON(a.Stdout, envelope{SchemaVersion: "v2", Error: &info}) != nil {
		return ExitRuntime
	}
	return info.ExitCode
}

func (a App) ringCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("a Ring operation is required", ringSynopsis(""))
	}
	op, args := args[0], args[1:]
	origOp := op
	flags := commandFlags("ring " + op)
	invalid := commandUsage("invalid Ring command or arguments", ringSynopsis(op))
	var offline, ready bool
	var mode, duration string
	bits := map[string]string{}
	body := map[string]any{}
	var enable bool
	switch op {
	case "apply":
		return a.ringApplyCommand(inv, args)
	case "service", "operation":
		return a.ringIngressCommand(inv, op, args)
	case "migrate":
		return a.ringMigrate(inv, args)
	case "open", "list", "extend", "close", "audit":
		return a.ringGateCommand(inv, op, args)
	case "watch", "peers", "ping", "netcheck", "doctor", "history", "logs":
		return a.ringDiagCommand(inv, op, args)
	case "login":
		return a.ringLoginCommand(inv, args)
	case "up":
		flags.StringVar(&mode, "mode", "", "capability shortcut")
		flags.StringVar(&duration, "for", "", "session duration (1m..schedule.max_session, max 72h)")
		for _, name := range []string{"outbound", "inbound", "relay"} {
			flags.Func(name, "true or false", func(value string) error {
				if value != "true" && value != "false" {
					return invalid
				}
				bits[name] = value
				return nil
			})
		}
	case "mode":
		if len(args) == 0 {
			return invalid
		}
		mode, args = args[0], args[1:]
		flags.StringVar(&duration, "for", "", "session duration (1m..schedule.max_session, max 72h)")
	case "outbound", "inbound", "relay":
		if len(args) == 0 {
			return invalid
		}
		action := args[0]
		args = args[1:]
		switch {
		case action == "enable" || action == "disable":
			enable = action == "enable"
			body["capability"], body["enabled"] = op, enable
			op = "capabilities"
		case op == "relay" && (action == "on" || action == "off"):
			enable = action == "on"
			op += "/" + action
		case op == "relay" && action == "status":
			op = "relay/status"
		default:
			return invalid
		}
		if enable {
			flags.StringVar(&duration, "for", "", "capability duration (1m..schedule.max_session, max 72h)")
		}
	case "status":
		flags.BoolVar(&offline, "offline", false, "local intent only")
		flags.BoolVar(&ready, "require-ready", false, "require confirmed readiness")
	case "down", "logout", "lockdown", "unlock":
	default:
		return invalid
	}
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}
	zero := mode == "stopped"
	if op == "mode" || flagPresent(flags, "mode") {
		if !containsString([]string{"stopped", "outbound-only", "inbound-only", "relay-only", "bidirectional"}, mode) || len(bits) > 0 {
			return invalid
		}
		body["mode"] = mode
	}
	if len(bits) > 0 {
		if len(bits) != 3 {
			return invalid
		}
		v := wire.Capabilities{Outbound: bits["outbound"] == "true", Inbound: bits["inbound"] == "true", Relay: bits["relay"] == "true"}
		body["capabilities"] = v
		zero = v == (wire.Capabilities{})
	}
	needsFor := false
	switch op {
	case "up":
		needsFor = (flagPresent(flags, "mode") || len(bits) > 0) && !zero
	case "mode":
		needsFor = !zero
	case "capabilities", "relay/on":
		needsFor = enable
	}
	if needsFor && !flagPresent(flags, "for") {
		return &store.ErrorInfo{
			Code:     "invalid_request",
			ExitCode: ExitUsage,
			Message:  "explicit non-zero Ring overrides require --for <dur> (for example, 'hoopa ring up --mode outbound-only --for 2h'), or run bare 'hoopa ring up' to activate the committed config/ring.yaml template",
			Details: map[string]any{
				"reason":    "duration_required",
				"usage":     "Usage: " + ringSynopsis(origOp),
				"next_step": "Specify --for <dur> for a bounded override (for example, --for 2h), or run bare 'hoopa ring up' to activate the committed config/ring.yaml template.",
			},
		}
	}
	if flagPresent(flags, "for") {
		if zero || !validCLIRingSessionDuration(duration) {
			return invalid
		}
		body["for"] = duration
	}
	ctx, cancel := inv.v2CommandContext(30 * time.Second)
	defer cancel()
	var data json.RawMessage
	var err error
	if offline {
		local, e := daemon.OfflineRingStatus(ctx, inv.Paths)
		if e != nil {
			return e
		}
		data, err = json.Marshal(local)
	} else {
		client, e := a.openControlClientV2(inv.Paths)
		if e != nil {
			return e
		}
		if op == "status" || op == "relay/status" {
			data, err = client.callRing(ctx, op, nil)
		} else {
			if (op == "up" || op == "mode") && !zero || enable || op == "unlock" {
				generation, e := ringCurrentGeneration(ctx, client)
				if e != nil {
					return e
				}
				body["expected_auth_generation"] = generation
			}
			data, err = client.callRing(ctx, op, body)
		}
	}
	if err != nil {
		return err
	}
	if ready {
		if err := requireRingReady(data); err != nil {
			return err
		}
	}
	if op == "status" && !inv.JSON {
		return renderRingStatusHuman(inv.Stdout, data)
	}
	return renderRingResult(inv, data)
}

func renderRingResult(inv Invocation, data json.RawMessage) error {
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var out bytes.Buffer
	if err := json.Indent(&out, data, "", "  "); err != nil {
		return err
	}
	_, err := fmt.Fprintln(inv.Stdout, out.String())
	return err
}

func requireRingReady(data json.RawMessage) error {
	var s struct {
		Phase             string
		StopReason        string `json:"stop_reason"`
		StopTriggerReason string `json:"stop_trigger_reason"`
		Lockdown          *bool
		Desired           wire.Capabilities
		Effective         *wire.Capabilities
		Plugin            struct {
			Match *bool `json:"identity_match"`
		}
		Bridge struct {
			State    string
			Verified *bool
		}
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	code := "capability_disabled"
	switch {
	case s.Lockdown != nil && *s.Lockdown:
		code = "lockdown"
	case s.StopReason == "clock_untrusted" || s.StopTriggerReason == "clock_untrusted":
		code = "clock_untrusted"
	case s.StopReason == "outside_window" || s.StopTriggerReason == "outside_window":
		code = "outside_window"
	case s.StopReason == "template_empty" || s.StopTriggerReason == "template_empty":
		code = "template_empty"
	case s.Phase == "needs_login" || s.Phase == "auth_login":
		code = "needs_login"
	case s.Phase == "needs_confirmation":
		code = "needs_confirmation"
	case s.Effective == nil:
		code = "netstack_unavailable"
	case s.Phase == "ready" && s.Lockdown != nil && s.Desired != (wire.Capabilities{}) && *s.Effective == s.Desired && s.Plugin.Match != nil && *s.Plugin.Match:
		if !s.Desired.Outbound || s.Bridge.State == "ready" && s.Bridge.Verified != nil && *s.Bridge.Verified {
			return nil
		}
		code = "route_unavailable"
	}
	return &store.ErrorInfo{Code: code, ExitCode: ExitRouteUnavailable, Message: "Ring is not ready (" + code + ")"}
}

func validCLIRingDurationRange(raw string, max time.Duration) bool {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return false
	}
	d, err := time.ParseDuration(raw)
	return err == nil && d >= time.Minute && d <= max && d%time.Second == 0
}

func validCLIRingDuration(raw string) bool {
	return validCLIRingDurationRange(raw, store.RingGateMaxTTL)
}

func validCLIRingSessionDuration(raw string) bool {
	return validCLIRingDurationRange(raw, store.RingMaxSessionCap)
}

func newRingRequestID() string {
	var request [16]byte
	rand.Read(request[:])
	return hex.EncodeToString(request[:])
}

func ringCurrentGeneration(ctx context.Context, client *controlClient) (uint64, error) {
	status, err := client.callRing(ctx, "status", nil)
	if err != nil {
		return 0, err
	}
	var snapshot struct {
		Generation *uint64 `json:"auth_generation"`
	}
	if json.Unmarshal(status, &snapshot) != nil || snapshot.Generation == nil {
		return 0, errors.New("missing Ring authorization generation")
	}
	return *snapshot.Generation, nil
}

type ringLeaseEntry struct {
	Name          string `json:"name"`
	LeaseID       string `json:"lease_id"`
	LeaseRevision uint64 `json:"lease_revision"`
}

func lookupRingLease(ctx context.Context, client *controlClient, name, leaseID string) (ringLeaseEntry, error) {
	raw, err := client.callRing(ctx, "inbound/list", nil)
	if err != nil {
		return ringLeaseEntry{}, err
	}
	var list struct {
		Leases []ringLeaseEntry `json:"leases"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return ringLeaseEntry{}, errors.New("invalid Ring inbound list response")
	}
	for _, l := range list.Leases {
		if leaseID != "" {
			if l.LeaseID == leaseID && (name == "" || l.Name == name) {
				return l, nil
			}
			continue
		}
		if name != "" && l.Name == name {
			return l, nil
		}
	}
	return ringLeaseEntry{}, &store.ErrorInfo{Code: "lease_not_found", ExitCode: ExitValidation, Message: "Gate lease not found"}
}

func parsePositiveUint64Flag(raw string) (uint64, bool) {
	if raw == "" || strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "+") {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatUint(n, 10) == raw
}

func parsePortFlag(raw string) (uint16, bool) {
	if raw == "" || strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "+") {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	return uint16(n), err == nil && n >= 1 && n <= 65535 && strconv.FormatUint(n, 10) == raw
}

func (a App) ringGateCommand(inv Invocation, op string, args []string) error {
	invalid := commandUsage("invalid Ring "+op+" arguments", ringSynopsis(op))
	ctx, cancel := inv.v2CommandContext(30 * time.Second)
	defer cancel()

	var data json.RawMessage
	var err error
	switch op {
	case "list", "audit":
		if len(args) != 0 {
			return invalid
		}
		client, e := a.openControlClientV2(inv.Paths)
		if e != nil {
			return e
		}
		endpoint := "audit"
		if op == "list" {
			endpoint = "inbound/list"
		}
		data, err = client.callRing(ctx, endpoint, nil)

	case "open":
		var posName string
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			posName, args = args[0], args[1:]
		}
		flags := commandFlags("ring open")
		protocol := flags.String("protocol", "tcp", "tcp or https")
		dry := flags.Bool("dry-run", false, "preview without opening a Gate")
		offline := flags.Bool("offline", false, "local declarations only")
		approval := ringApprovalFlags{}
		approval.bind(flags, "open")
		requestID := flags.String("request-id", "", "retry the identical request")
		var preset, nameFlag, target, portStr, listenPortStr, ttlStr, forStr string
		var allowPeers, allowTags []string
		flags.StringVar(&preset, "preset", "", "configured preset name")
		flags.StringVar(&nameFlag, "name", "", "ad hoc gate name")
		flags.StringVar(&target, "target", "", "loopback target address")
		flags.StringVar(&portStr, "port", "", "Tailnet listen port")
		flags.StringVar(&listenPortStr, "listen-port", "", "Tailnet listen port")
		flags.StringVar(&ttlStr, "ttl", "", "lease duration (1m..12h)")
		flags.StringVar(&forStr, "for", "", "lease duration (1m..12h)")
		flags.Func("allow-peer", "authorized peer stable ID", func(value string) error {
			if value == "" || strings.HasPrefix(value, "-") {
				return invalid
			}
			allowPeers = append(allowPeers, value)
			return nil
		})
		flags.Func("allow-tag", "authorized Tailnet tag", func(value string) error {
			if value == "" {
				return invalid
			}
			allowTags = append(allowTags, value)
			return nil
		})
		if duplicateRingFlags(args, "preset", "name", "target", "port", "listen-port", "ttl", "for", "protocol", "dry-run", "offline", "plan-digest", "expires-at", "expected-auth-generation", "confirm-fqdn", "request-id") || flags.Parse(args) != nil {
			return invalid
		}
		if *protocol != "tcp" && *protocol != "https" || flagPresent(flags, "dry-run") != *dry ||
			flagPresent(flags, "offline") && (!*offline || !*dry) || !validInvocationSources(allowPeers, allowTags) {
			return invalid
		}
		if flags.NArg() > 1 || (flags.NArg() == 1 && posName != "") {
			return invalid
		}
		if flags.NArg() == 1 {
			posName = flags.Arg(0)
		}
		hasPreset := flagPresent(flags, "preset")
		hasNameFlag := flagPresent(flags, "name")
		nameSources := 0
		if posName != "" {
			nameSources++
		}
		if hasPreset {
			nameSources++
		}
		if hasNameFlag {
			nameSources++
		}
		if nameSources != 1 {
			return invalid
		}
		gateName := posName
		if hasPreset {
			gateName = preset
		} else if hasNameFlag {
			gateName = nameFlag
		}
		if store.ValidateGatePresetName(gateName) != nil {
			return invalid
		}
		hasTarget := flagPresent(flags, "target")
		hasPort := flagPresent(flags, "port")
		hasListenPort := flagPresent(flags, "listen-port")
		if hasPort && hasListenPort {
			return invalid
		}
		if hasPreset && (hasTarget || hasPort || hasListenPort) {
			return invalid
		}
		if hasTarget != (hasPort || hasListenPort) {
			return invalid
		}
		hasTTL := flagPresent(flags, "ttl")
		hasFor := flagPresent(flags, "for")
		if hasTTL && hasFor {
			return invalid
		}
		body := map[string]any{"name": gateName}
		if flagPresent(flags, "protocol") {
			body["protocol"] = *protocol
		}
		if hasTarget {
			if target == "" || strings.HasPrefix(target, "-") {
				return invalid
			}
			rawPort := portStr
			if hasListenPort {
				rawPort = listenPortStr
			}
			port, ok := parsePortFlag(rawPort)
			if !ok {
				return invalid
			}
			body["target"] = target
			body["port"] = port
		}
		if hasTTL || hasFor {
			dur := ttlStr
			if hasFor {
				dur = forStr
			}
			if !validCLIRingDuration(dur) {
				return invalid
			}
			body["ttl"] = dur
		}
		if len(allowPeers) > 0 {
			body["allow_peers"] = allowPeers
		}
		if len(allowTags) > 0 {
			body["allow_tags"] = allowTags
		}
		if *dry || *protocol == "tcp" {
			if approval.provided(flags) {
				return invalid
			}
		} else if !approval.addTo(flags, "open", body) {
			return invalid
		}
		if !setRingRequestID(flags, *requestID, body) {
			return invalid
		}
		if *dry {
			return a.ringPreview(ctx, inv, "inbound/plan", gateName, body, *offline)
		}
		client, e := a.openControlClientV2(inv.Paths)
		if e != nil {
			return e
		}
		if *protocol == "tcp" {
			gen, e := ringCurrentGeneration(ctx, client)
			if e != nil {
				return e
			}
			body["expected_auth_generation"] = gen
		}
		data, err = client.callRing(ctx, "inbound/open", body)

	case "extend":
		var posName string
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			posName, args = args[0], args[1:]
		}
		flags := commandFlags("ring extend")
		var leaseID, ttlStr, forStr, revStr string
		flags.StringVar(&leaseID, "lease-id", "", "immutable lease ID")
		flags.StringVar(&ttlStr, "ttl", "", "new remaining duration (1m..12h)")
		flags.StringVar(&forStr, "for", "", "new remaining duration (1m..12h)")
		flags.StringVar(&revStr, "revision", "", "expected lease revision")
		if duplicateRingFlags(args) || flags.Parse(args) != nil {
			return invalid
		}
		if flags.NArg() > 1 || (flags.NArg() == 1 && posName != "") {
			return invalid
		}
		if flags.NArg() == 1 {
			posName = flags.Arg(0)
		}
		hasLeaseID := flagPresent(flags, "lease-id")
		hasTTL := flagPresent(flags, "ttl")
		hasFor := flagPresent(flags, "for")
		hasRev := flagPresent(flags, "revision")
		if (posName == "" && !hasLeaseID) || (hasLeaseID && (leaseID == "" || strings.HasPrefix(leaseID, "-"))) || hasTTL == hasFor {
			return invalid
		}
		dur := ttlStr
		if hasFor {
			dur = forStr
		}
		if !validCLIRingDuration(dur) {
			return invalid
		}
		var rev uint64
		if hasRev {
			var ok bool
			rev, ok = parsePositiveUint64Flag(revStr)
			if !ok {
				return invalid
			}
		}
		client, e := a.openControlClientV2(inv.Paths)
		if e != nil {
			return e
		}
		// Resolve missing lease_id and/or live lease_revision via GET /v2/ring/inbound/list,
		// ALWAYS preserving any explicitly supplied immutable --lease-id.
		if !hasRev || leaseID == "" {
			matched, e := lookupRingLease(ctx, client, posName, leaseID)
			if e != nil {
				return e
			}
			if leaseID == "" {
				leaseID = matched.LeaseID
			}
			if posName == "" {
				posName = matched.Name
			}
			if !hasRev {
				rev = matched.LeaseRevision
			}
		}
		gen, e := ringCurrentGeneration(ctx, client)
		if e != nil {
			return e
		}
		body := map[string]any{
			"request_id":               newRingRequestID(),
			"expected_auth_generation": gen,
			"lease_id":                 leaseID,
			"expected_lease_revision":  rev,
			"ttl":                      dur,
		}
		if posName != "" {
			body["name"] = posName
		}
		data, err = client.callRing(ctx, "inbound/extend", body)

	case "close":
		var posName string
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			posName, args = args[0], args[1:]
		}
		flags := commandFlags("ring close")
		var leaseID, revStr string
		var closeAll bool
		flags.StringVar(&leaseID, "lease-id", "", "immutable lease ID")
		flags.StringVar(&revStr, "revision", "", "expected lease revision")
		flags.BoolVar(&closeAll, "all", false, "close all temporary Gates and persistently pause services")
		if duplicateRingFlags(args) || flags.Parse(args) != nil {
			return invalid
		}
		if flags.NArg() > 1 || (flags.NArg() == 1 && posName != "") {
			return invalid
		}
		if flags.NArg() == 1 {
			posName = flags.Arg(0)
		}
		hasAll := flagPresent(flags, "all")
		hasLeaseID := flagPresent(flags, "lease-id")
		hasRev := flagPresent(flags, "revision")
		if hasAll {
			if !closeAll || posName != "" || hasLeaseID || hasRev {
				return invalid
			}
		} else {
			if (posName == "" && !hasLeaseID) || (hasLeaseID && (leaseID == "" || strings.HasPrefix(leaseID, "-"))) {
				return invalid
			}
		}
		var rev uint64
		if hasRev {
			var ok bool
			rev, ok = parsePositiveUint64Flag(revStr)
			if !ok {
				return invalid
			}
		}
		client, e := a.openControlClientV2(inv.Paths)
		if e != nil {
			return e
		}
		body := map[string]any{"request_id": newRingRequestID()}
		if closeAll {
			body["all"] = true
		} else {
			if leaseID == "" {
				matched, e := lookupRingLease(ctx, client, posName, "")
				if e != nil {
					return e
				}
				leaseID = matched.LeaseID
			}
			body["lease_id"] = leaseID
			if posName != "" {
				body["name"] = posName
			}
			if hasRev {
				body["expected_lease_revision"] = rev
			}
		}
		data, err = client.callRing(ctx, "inbound/close", body)
	}
	if err != nil {
		return err
	}
	return renderRingResult(inv, data)
}
