package doctor

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
	"golang.org/x/sys/unix"
)

const (
	GateCleanupOverdue   = "gate_cleanup_overdue"
	GateStateUnavailable = "gate_state_unavailable"
	GateCleanupFailed    = "gate_cleanup_failed"
)

// ActiveGateLeaseCount returns nil when the report cannot establish ownership.
func ActiveGateLeaseCount(report *tailscale.DiagnosticReport) *int {
	if slices.Contains(report.Advisories, GateStateUnavailable) {
		return nil
	}
	return &report.ActiveGateLeases
}

// GateCleanupCheck reports residual exposure from failed or pending cleanup.
func GateCleanupCheck(advisories []string, leases []tailscale.LeaseView) *Check {
	pending := slices.Contains(advisories, GateCleanupFailed)
	var retries []string
	for _, lease := range leases {
		if !lease.CleanupFailed {
			continue
		}
		pending = true
		if store.ValidateGatePresetName(lease.Name) == nil {
			retries = append(retries, "hoopa gate close "+lease.Name)
		}
	}
	if !pending && slices.Contains(advisories, GateCleanupOverdue) {
		return Ptr(Result("fail", GateCleanupOverdue, "A lease expired without confirmed removal. Run hoopa gate audit and hoopa gate reap."))
	}
	if !pending {
		return nil
	}
	hint := "A Gate mapping may still be exposed. Run hoopa gate status for cleanup details."
	if len(retries) > 0 {
		hint = "A Gate mapping may still be exposed. Retry with " + strings.Join(retries, ", then ") + "."
	}
	return Ptr(Result("fail", GateCleanupFailed, hint))
}

func checkTailscale(r *tailscale.DiagnosticReport) Check {
	if cleanup := GateCleanupCheck(r.Advisories, r.Leases); cleanup != nil {
		return *cleanup
	}
	if slices.Contains(r.Advisories, GateStateUnavailable) {
		return Result("fail", GateStateUnavailable, "Run hoopa gate status to inspect Gate ownership.")
	}
	switch r.ProviderState {
	case "unavailable", "invalid":
		return Result("fail", r.ProviderState, "Run hoopa gate status for provider details.")
	}
	if r.Connectivity != nil && r.Connectivity.NetcheckError != "" {
		return Result("warn", "netcheck_error", "Retry with hoopa gate status --netcheck.")
	}
	if r.Mode != "disabled" {
		switch r.ProviderState {
		case "running":
		case "stopped":
			if r.Mode == "host" {
				return Result("warn", "stopped", "Run hoopa gate status for provider details.")
			}
		case "":
			return Result("warn", "unknown", "Run hoopa gate status for provider details.")
		default:
			return Result("warn", r.ProviderState, "Run hoopa gate status for provider details.")
		}
		if r.Mode == "userspace" && r.Node.OutboundListen != "" && !r.Node.OutboundActive {
			return Result("warn", "userspace_outbound_stopped", "Run hoopa gate status for outbound details.")
		}
	}
	if reason := r.HostCoexistenceAdvisory(); reason != "" {
		return Result("warn", reason, "")
	}
	for _, reason := range r.Advisories {
		// A caller's proxy environment and daemon availability do not affect
		// the disabled provider. Keep the advisories visible for inspection.
		if r.Mode == "disabled" && (reason == "ambient_proxy_hijack_risk" || reason == "daemon_unavailable") {
			continue
		}
		return Result("warn", reason, "")
	}
	return Result("pass", "ok", "")
}

// TailscaleOptions configures Tailscale diagnostic evaluation inside doctor.
type TailscaleOptions struct {
	Explicit   bool
	Offline    bool
	Env        []string
	HostSocket string
	Now        time.Time
	LiveFetch  func(ctx context.Context) (*tailscale.DiagnosticReport, error)
}

// EvaluateTailscale builds the optional TailscaleDiagnosticReport section for
// hoopa doctor. When Explicit is false and config/tailscale.yaml is absent or
// zero-effect, it returns (nil, nil) unless local Gate state still records
// provider ownership or needs inspection.
func EvaluateTailscale(ctx context.Context, paths store.Paths, opts TailscaleOptions) (*tailscale.DiagnosticReport, error) {
	var cfg store.TailscaleConfig
	var configErr error
	if cfgRoot, err := store.OpenRootReadOnly(paths.ConfigDir); err == nil {
		cfg, _, configErr = store.LoadTailscaleConfig(cfgRoot)
		cfgRoot.Close()
	} else if !errors.Is(err, fs.ErrNotExist) {
		configErr = err
	}

	state, stateExists, stateErr := readGateState(paths)
	if !opts.Explicit && configErr == nil && cfg.IsZeroEffect() && !stateExists && stateErr == nil {
		return nil, nil
	}

	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	extraStatuses, extraAdv := tailscale.InspectExtraOutbounds(paths, cfg)
	adv := mergeAdvisories(checkTailscaleAuthKeyFiles(cfg), extraAdv)
	if configErr != nil {
		adv = mergeAdvisories(adv, []string{"tailscale_config_unavailable"})
	}

	if !opts.Offline && opts.LiveFetch != nil {
		if live, err := opts.LiveFetch(ctx); err == nil && live != nil {
			report := *live
			report.AuthURL = nil
			if report.Mode == "userspace" && report.ProviderState == "needs_login" {
				adv = mergeAdvisories(adv, []string{"userspace_not_authenticated"})
			}
			if len(report.ExtraOutbounds) == 0 {
				report.ExtraOutbounds = extraStatuses
			}
			report.Advisories = mergeAdvisories(report.Advisories, adv, []string{report.HostCoexistenceAdvisory()})
			report.SetAmbientProxyAdvisory(env)
			if ActiveGateLeaseCount(&report) == nil {
				report.Leases, report.EarliestGateExpiry = nil, nil
			} else if report.Leases == nil {
				report.Leases = []tailscale.LeaseView{}
			}
			if report.Node.TailscaleIPs == nil {
				report.Node.TailscaleIPs = []string{}
			}
			return &report, nil
		}
		adv = mergeAdvisories(adv, []string{"daemon_unavailable"})
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	mode := cfg.EffectiveMode()
	if configErr != nil || stateErr != nil {
		mode = "unknown"
	}
	if stateExists {
		mode = state.Mode
	}
	hostSocket := opts.HostSocket
	if hostSocket == "" {
		gate, _ := cfg.Gate.Effective()
		hostSocket = gate.HostSocket
		if stateExists && state.Mode == "host" {
			hostSocket = state.SocketPath
		}
	}
	coex := cfg.EffectiveCoexistence()
	report := &tailscale.DiagnosticReport{
		Mode:          mode,
		ProviderState: "stopped",
		Node:          tailscale.NodeSummary{TailscaleIPs: []string{}},
		Leases:        []tailscale.LeaseView{},
		Coexistence: tailscale.CoexistenceSummary{
			HostSocketPresent:  tailscale.CheckHostSocketPresent(hostSocket),
			DirectTailnetCIDRs: coex.DirectTailnetCIDRs,
			DirectTSNetSuffix:  coex.DirectTSNetSuffix,
		},
		ControlProxy: tailscale.ControlProxySummary{
			Mode:  cfg.Userspace.Network.ControlProxy.EffectiveMode(),
			Route: cfg.Userspace.Network.ControlProxy.Route,
		},
		ExtraOutbounds: extraStatuses,
	}
	switch mode {
	case "host":
		if report.Coexistence.HostSocketPresent {
			report.ProviderState = "unknown"
		} else {
			report.ProviderState = "unavailable"
			adv = mergeAdvisories(adv, []string{"host_tailscaled_socket_missing"})
		}
	case "userspace":
		report.Node.Hostname = cfg.Userspace.EffectiveHostname()
		report.Node.IdentityMode = cfg.Userspace.EffectiveIdentityMode()
		report.Node.OutboundListen = cfg.ReservedOutboundListen()
		if stateExists {
			report.Node.IdentityMode = state.IdentityMode
			report.Node.OutboundListen = state.OutboundListen
		}
		if state.Process != nil || state.OutboundActive {
			report.ProviderState = "unknown"
		}
	case "unknown":
		report.ProviderState = "unknown"
	}
	if stateErr != nil {
		report.Leases = nil
		adv = mergeAdvisories(adv, []string{GateStateUnavailable})
	}
	if stateExists && state.ControlProxyRoute != "" {
		report.ControlProxy.Mode = "route"
		report.ControlProxy.Route = state.ControlProxyRoute
	}
	if report.ControlProxy.Mode == "route" {
		report.ControlProxy.RouteStatus = "unknown"
	}
	for _, name := range slices.Sorted(maps.Keys(state.Leases)) {
		report.AddLease(state.Leases[name], now, nil)
		if !state.Leases[name].ExpiresAt.After(now) {
			adv = mergeAdvisories(adv, []string{GateCleanupOverdue})
		}
	}
	if tailscale.GateCleanupPending(state) {
		adv = mergeAdvisories(adv, []string{GateCleanupFailed})
	}
	report.Advisories = mergeAdvisories(adv, []string{report.HostCoexistenceAdvisory()})
	report.SetAmbientProxyAdvisory(env)
	return report, nil
}

func readGateState(paths store.Paths) (store.GateRuntimeState, bool, error) {
	root, err := store.OpenRootReadOnly(paths.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return store.GateRuntimeState{}, false, nil
	}
	if err != nil {
		return store.GateRuntimeState{}, false, err
	}
	defer root.Close()
	state, exists, err := store.ReadGateRuntimeState(root)
	if err == nil && exists && state.Mode == "userspace" {
		err = verifyManagedGateSocket(paths, state.SocketPath)
	}
	if err != nil {
		return store.GateRuntimeState{}, false, err
	}
	return state, exists, nil
}

func verifyManagedGateSocket(paths store.Paths, socket string) error {
	if socket != tailscale.GateSocketPath(paths) {
		return errors.New("persisted userspace Gate socket is outside the managed path")
	}
	runtime, err := store.OpenRootReadOnly(paths.RuntimeDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer runtime.Close()

	var stat unix.Stat_t
	err = unix.Fstatat(runtime.FD(), filepath.Base(socket), &stat, unix.AT_SYMLINK_NOFOLLOW)
	// A stopped process can leave leases recorded after its socket is gone.
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFSOCK || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("managed Gate path must be a socket owned by the current user")
	}
	return nil
}

func checkTailscaleAuthKeyFiles(cfg store.TailscaleConfig) []string {
	var adv []string
	check := func(path string) {
		if path == "" {
			return
		}
		if _, err := store.ReadTailscaleAuthKeyFile(path); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				adv = append(adv, "tailscale_auth_key_missing")
			} else {
				adv = append(adv, "tailscale_auth_key_insecure")
			}
		}
	}
	if cfg.EffectiveMode() == "userspace" {
		check(cfg.Userspace.AuthKeyFile)
	}
	for _, ex := range cfg.ExtraMihomoOutbounds {
		check(ex.AuthKeyFile)
	}
	return adv
}

func mergeAdvisories(groups ...[]string) []string {
	out := []string{}
	for _, g := range groups {
		for _, code := range g {
			if code != "" && !slices.Contains(out, code) {
				out = append(out, code)
			}
		}
	}
	return out
}
