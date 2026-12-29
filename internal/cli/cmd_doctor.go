package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

const doctorUsage = `hoopa doctor [--route <name>] [--require-ready] [--tailscale] [--offline] [--target <profile>]
       hoopa doctor --route <name> --probe <echo-url>
       hoopa doctor --route <name> [--target <profile>] --observe <host:port> -- <command> [args...]
       hoopa doctor --route <name> [--target <profile>] --self-check -- <adapter> [args...]

All forms accept --timeout (1s to 60s, default 10s), --home and --json before --.
Profiles are generic, node, or any custom profile defined under env.profiles in config.yaml.
Bare inspection adds no external request. Use --offline to skip all network access.
Use --tailscale for Tailscale diagnostics with live netcheck unless --offline is set.
Only --probe sends an echo request. It cannot verify a client path.
Observation requires a foreground client and a live managed route.
Self-check can run a trusted, repeatable request adapter twice. It may incur
provider costs or send traffic outside the route if the client bypasses the proxy.
Each run must return one JSON record bound to HOOPA_DOCTOR_CHALLENGE.`

type doctorOptions struct {
	route, mode, target string
	endpoint            string
	argv                []string
	offline             bool
	strict              bool
	tailscale           bool
	timeout             time.Duration
}

func parseDoctor(args []string) (doctorOptions, error) {
	o := doctorOptions{mode: "inspect", timeout: 10 * time.Second}
	invalid := commandUsage("Invalid doctor arguments", "hoopa doctor --help")
	boundary := slices.Index(args, "--")
	if boundary >= 0 {
		o.argv, args = args[boundary+1:], args[:boundary]
		if len(o.argv) == 0 || o.argv[0] == "" {
			return o, invalid
		}
	}
	seen := make(map[string]bool)
	for len(args) > 0 {
		name, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		if seen[name] {
			return o, invalid
		}
		seen[name] = true
		if name == "--require-ready" && !inline {
			o.strict = true
			continue
		}
		if name == "--offline" && !inline {
			o.offline = true
			continue
		}
		if name == "--tailscale" && !inline {
			o.tailscale = true
			continue
		}
		if name == "--self-check" && !inline {
			if o.mode != "inspect" {
				return o, invalid
			}
			o.mode = "self_check"
			continue
		}
		if !inline {
			if len(args) == 0 {
				return o, invalid
			}
			value, args = args[0], args[1:]
		}
		switch name {
		case "--route":
			if store.ValidateRouteName(value) != nil {
				return o, invalid
			}
			o.route = value
		case "--target":
			if store.ValidateProfileName(value) != nil || envfmt.IsStaticOnlyTarget(value) {
				return o, invalid
			}
			o.target = value
		case "--probe", "--observe":
			if o.mode != "inspect" {
				return o, invalid
			}
			o.mode, o.endpoint = name[2:], value
			if (o.mode == "probe" && !doctor.ValidProbeURL(value)) || (o.mode == "observe" && !doctor.ValidDestination(value)) {
				return o, invalid
			}
		case "--timeout":
			d, err := time.ParseDuration(value)
			if err != nil || d < time.Second || d > time.Minute {
				return o, invalid
			}
			o.timeout = d
		default:
			return o, invalid
		}
	}
	child := o.mode == "observe" || o.mode == "self_check"
	if child != (boundary >= 0) || o.mode != "inspect" && (o.strict || o.offline || o.tailscale || o.route == "") ||
		o.target != "" && (o.route == "" || o.mode == "probe") {
		return o, invalid
	}
	if child && o.target == "" {
		o.target = "generic"
	}

	return o, nil
}

func (a App) doctorCommand(inv Invocation, args []string) error {
	start := time.Now()
	o, err := parseDoctor(args)
	ctx, cancel := inv.v2CommandContext(o.timeout - time.Since(start))
	defer cancel()
	if err != nil {
		return reportDoctorError(ctx, inv, err)
	}
	inv.Paths, err = store.ResolvePaths(inv.doctorHome)
	if err != nil {
		return reportDoctorError(ctx, inv, doctorValidationError())
	}
	r, err := a.diagnose(ctx, inv.Paths, o)
	if ctx.Err() == context.Canceled {
		return reportDoctorError(ctx, inv, context.Cause(ctx))
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = &store.ErrorInfo{Code: "timeout", Message: "Doctor timed out before inventory was ready", ExitCode: ExitRuntime}
		}
		return reportDoctorError(ctx, inv, err)
	}
	err = reportDoctor(ctx, inv, r)
	if err == nil && o.strict {
		rows := map[string]store.RouteReadiness{}
		for _, row := range r.Routes {
			v := store.RouteReadiness{}
			if row.Readiness != nil && row.Ingress.Status == "pass" {
				v = *row.Readiness
			}
			rows[row.Name] = v
		}
		return requireReady(rows, o.route)
	}
	return err
}

func doctorValidationError() error {
	return store.ControlError("validation_failed", "Cannot validate the local route configuration", nil)
}

func (a App) diagnose(ctx context.Context, paths store.Paths, o doctorOptions) (doctor.Report, error) {
	var reader *doctorReader
	var previous *doctor.Report
	for attempt := 0; ; attempt++ {
		r := doctor.Report{Scope: "overview", Mode: o.mode}
		if o.route != "" {
			r.Scope = "route"
		}
		var inv doctor.Inventory
		guard, err := a.doctorView(ctx, paths, o.route, o.target, &inv)
		if err != nil {
			if ctx.Err() != nil {
				if previous != nil && ctx.Err() == context.DeadlineExceeded {
					return *previous, nil
				}
				return r, ctx.Err()
			}
			return r, doctorValidationError()
		}
		var profile envfmt.Profile
		if o.target != "" {
			if guard.profile == nil {
				return r, commandUsage("Unknown launch profile", "hoopa doctor --help")
			}
			profile = *guard.profile
			r.Target = doctor.Ptr(o.target)
			if envfmt.ReuseAdvisory(profile) != "" {
				r.Advisories = append(r.Advisories, "resident_reuse_possible")
			}
		}
		r.Routes = inv.Rows
		if reader == nil {
			reader, err = a.openDoctorReader(paths, o.offline)
			if err != nil {
				return r, err
			}
		}
		drift, err := reader.read(ctx, paths, &r, inv.Registrations, guard.runtime.Generation, guard.runtime.ActiveSnapshotID)
		if err != nil {
			if previous != nil && errors.Is(err, context.DeadlineExceeded) {
				return *previous, nil
			}
			return r, err
		}
		check := a.doctorGuardCheck(paths, o.route, o.target, guard)
		for step := 0; step < 2 && !drift; step++ {
			ok, err := check(ctx)
			if err != nil && ctx.Err() == nil {
				return r, doctorValidationError()
			}
			if ok {
				ok = verifyListeners(ctx, inv.Bindings)
			}
			if ctx.Err() != nil {
				doctorTimeout(&r, o.offline)
				if o.mode != "inspect" {
					blockDoctorAction(&r.Routes[0], o.mode, true)
				}
				return r, nil
			}
			drift = !ok
			if !drift && step == 0 {
				inv.CheckIngress(ctx, o.offline)
			}
		}
		if drift {
			doctorDrift(&r, o.offline)
			if attempt == 0 && o.mode == "inspect" && ctx.Err() == nil {
				previous = &r
				continue
			}
		}
		if o.mode != "inspect" {
			err = runDoctorAction(ctx, o, profile, &r, inv, reader, check)
		}
		if err == nil {
			attachDirectDialErrors(paths, &r)
			if o.mode == "inspect" {
				a.attachTailscaleDiagnostics(ctx, paths, o, &r)
			}
		}
		return r, err
	}
}

func attachDirectDialErrors(paths store.Paths, r *doctor.Report) {
	state, err := store.OpenRootReadOnly(paths.StateDir)
	if err != nil {
		return
	}
	defer state.Close()
	summaries, err := core.ReadDirectDialErrors(state, 1000, 10)
	if err != nil || len(summaries) == 0 {
		return
	}
	r.DirectErrors = make([]doctor.DirectErrorSummary, 0, len(summaries))
	for _, s := range summaries {
		r.DirectErrors = append(r.DirectErrors, doctor.DirectErrorSummary{
			Host: s.Host, Count: s.Count, LastError: s.LastError, LastSeen: s.LastSeen,
		})
	}
}

func (a App) attachTailscaleDiagnostics(ctx context.Context, paths store.Paths, o doctorOptions, r *doctor.Report) {
	opts := doctor.TailscaleOptions{
		Explicit: o.tailscale,
		Offline:  o.offline,
		Env:      os.Environ(),
	}
	if !o.offline {
		opts.LiveFetch = func(fetchCtx context.Context) (*tailscale.DiagnosticReport, error) {
			rep, err := a.fetchGateStatus(fetchCtx, paths, o.tailscale, o.timeout)
			if err != nil {
				return nil, err
			}
			return &rep, nil
		}
	}
	tsRep, err := doctor.EvaluateTailscale(ctx, paths, opts)
	if err == nil && tsRep != nil {
		r.Tailscale = tsRep
	}
}

func doctorTimeout(r *doctor.Report, offline bool) {
	// The final guard is still pending. Keep completed TCP results and
	// report the unfinished work separately, even for an empty inventory.
	r.Advisories = append(r.Advisories, "timeout")
	for i := range r.Routes {
		row := &r.Routes[i]
		if row.Ingress.Status == "" {
			if row.Availability.Status == "pass" {
				row.Availability = doctor.Result("unknown", "timeout", "Retry with a longer timeout.")
			}
			reason := "preflight_inconclusive"
			if row.Availability.Status == "fail" {
				reason = "route_unavailable"
			}
			if offline {
				reason = "offline"
			}
			row.Ingress = doctor.Result("skipped", reason, "")
		}
	}
}

// A skipped action does not erase the underlying preflight reason or run a
// diagnostic command through a fallback route.
func blockDoctorAction(row *doctor.RouteReport, mode string, unfinished bool) bool {
	var reason string
	switch {
	case row.Availability.Status == "fail" || row.Ingress.Status == "fail":
		reason = "route_unavailable"
	case unfinished || row.Availability.Status != "pass" || row.Ingress.Status != "pass" && row.Ingress.Reason != "remote_not_requested":
		reason = "preflight_inconclusive"
	default:
		return false
	}
	skipped := doctor.Result("skipped", reason, "")
	switch mode {
	case "probe":
		row.Probe.Check = skipped
	case "observe":
		row.ClientPath.Check = doctor.Result("unknown", reason, "Resolve the preflight finding before observing a client.")
	case "self_check":
		row.SelfCheck.Check = skipped
	}
	return true
}

func runDoctorAction(ctx context.Context, o doctorOptions, profile envfmt.Profile, r *doctor.Report, inv doctor.Inventory, reader *doctorReader, check func(context.Context) (bool, error)) error {
	row := &r.Routes[0]
	if blockDoctorAction(row, o.mode, false) {
		return nil
	}
	binding := inv.Bindings[o.route]
	var err, guardErr error
	var drift bool
	guard := func(c context.Context) bool {
		if drift || guardErr != nil || c.Err() != nil {
			return false
		}
		ok, err := check(c)
		if c.Err() != nil {
			return false
		}
		if err != nil {
			guardErr = doctorValidationError()
			return false
		}
		if ok {
			ok = verifyListeners(c, inv.Bindings)
		}
		if c.Err() == nil && !ok {
			drift = true
		}
		return ok
	}
	switch o.mode {
	case "probe":
		var mismatch bool
		row.Probe, mismatch = doctor.RunProbe(ctx, binding, o.endpoint, guard)
		if mismatch {
			row.Availability = doctor.Result("fail", "identity_unverified", "Verify the managed listener before retrying.")
			row.Ingress = doctor.Result("skipped", "route_unavailable", "")
			row.Probe = doctor.Probe{Check: doctor.Result("skipped", "route_unavailable", "")}
			return nil
		}
	case "observe":
		switch {
		case binding.Resolved.Type == "external":
			row.ClientPath.Check = doctor.Result("unknown", "external_route", "Use a managed route for observation.")
		case reader.client == nil:
			row.ClientPath.Check = doctor.Result("unknown", "no_telemetry", "Start the daemon to observe client connections.")
		default:
			sampler := doctorSampler{reader: reader, remaining: doctorConnectionBudget}
			env := envfmt.ProfileEnvironment(os.Environ(), binding.Resolved, profile)
			row.ClientPath, err = doctor.Observe(ctx, binding, o.endpoint, o.argv, env, guard, sampler.read)
		}
	case "self_check":
		row.SelfCheck, err = doctor.RunSelfCheck(ctx, binding, profile, o.argv, os.Environ(), guard)
	}
	if guardErr != nil {
		return guardErr
	}
	if err != nil {
		var control *store.ErrorInfo
		switch {
		case errors.As(err, &control):
			return control
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
			pending := doctor.Result("unknown", "timeout", "Retry with a longer timeout.")
			if o.mode == "observe" {
				row.ClientPath = doctor.ClientPath{Check: pending, Verdict: "unknown"}
			} else {
				row.SelfCheck.Check = pending
			}
		case errors.Is(err, fs.ErrNotExist):
			return &store.ErrorInfo{Code: "command_not_found", Message: "Diagnostic executable not found", ExitCode: ExitNotFound}
		default:
			return &store.ErrorInfo{Code: "not_executable", Message: "Cannot execute the diagnostic command", ExitCode: ExitNotExecutable}
		}
	}
	// A valid negative-trial reply establishes bypass independently of the
	// publication. Never retain a positive attribution from a changed route.
	if drift {
		doctorDrift(r, false)
		issue := doctor.Result("unknown", "publication_changed", "Retry after publication settles.")
		switch o.mode {
		case "probe":
			row.Probe = doctor.Probe{Check: issue}
		case "observe":
			row.ClientPath = doctor.ClientPath{Check: issue, Verdict: "unknown"}
		case "self_check":
			if row.SelfCheck.Check.Status == "pass" {
				row.SelfCheck.Check = issue
				row.SelfCheck.Trial = "inconclusive"
			}
		}
	}
	return nil
}
