package compiler

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/readiness"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type DryRunResult struct {
	Readiness           map[string]store.RouteReadiness `json:"readiness,omitempty"`
	Action              string                          `json:"action"`
	PlannedExecMode     string                          `json:"planned_exec_mode,omitempty"`
	Starts              int                             `json:"starts"`
	Reloads             int                             `json:"reloads"`
	EphemeralSecret     bool                            `json:"ephemeral_secret"`
	CandidateSnapshotID string                          `json:"candidate_snapshot_id"`
	MihomoConfigSHA256  string                          `json:"mihomo_config_sha256"`
	RuntimeInputSHA256  string                          `json:"runtime_input_sha256"`
	PlannedListeners    []plannedListener               `json:"planned_listeners"`
	RouteDiff           routeDiff                       `json:"route_diff"`
}

type plannedListener struct {
	Route    string `json:"route"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	ProxyURL string `json:"proxy_url"`
}

type routeDiff struct {
	Added         []string      `json:"added"`
	Removed       []string      `json:"removed"`
	Changed       []routeChange `json:"changed"`
	Unchanged     []string      `json:"unchanged"`
	GlobalChanges []string      `json:"global_changes"`
}

type routeChange struct {
	Name   string   `json:"name"`
	Fields []string `json:"fields"`
}

// DryRun compiles and validates a single desired-state view. Only the
// validation directory under paths.TmpDir is writable during this operation.
func DryRun(ctx context.Context, paths store.Paths, daemonListen string, run core.ValidateExecFunc) (DryRunResult, error) {
	if err := paths.ValidateRoleDirectories(); err != nil {
		return DryRunResult{}, err
	}
	lock, err := paths.LockConfigContext(ctx, false)
	if err != nil {
		return DryRunResult{}, err
	}
	defer lock.Close()
	state, err := openReadOnlyRole(paths.StateDir)
	if err != nil {
		return DryRunResult{}, err
	}
	if state != nil {
		defer state.Close()
	}
	current, err := store.ReadRuntimeState(state, paths.ConfigDir)
	if err != nil {
		return DryRunResult{}, err
	}
	secret, err := store.ReadCoreSecret(state)
	ephemeral := errors.Is(err, fs.ErrNotExist)
	if ephemeral {
		secret = DryRunSecret
	} else if err != nil {
		return DryRunResult{}, err
	}
	cache, err := openReadOnlyRole(paths.CacheDir)
	if err != nil {
		return DryRunResult{}, err
	}
	if cache != nil {
		defer cache.Close()
	}
	activeBreakers, err := store.ActiveBreakerSet(state, time.Now().UTC())
	if err != nil {
		return DryRunResult{}, err
	}
	candidate, err := Compile(lock, cache, Options{
		DaemonListen:   daemonListen,
		StateDir:       paths.StateDir,
		PriorRoutes:    current.Routes,
		Secret:         secret,
		ActiveBreakers: activeBreakers,
	})
	if err != nil {
		return DryRunResult{}, err
	}
	manifest := candidate.Manifest
	live, err := liveCore(state)
	if err != nil {
		return DryRunResult{}, err
	}
	if live != nil && manifest.ControllerListen != live.ControllerListen {
		return DryRunResult{}, invalidf("cannot change core.controller_listen while Mihomo is running")
	}
	var prior store.SnapshotBundle
	if current.ActiveSnapshotID != "" {
		prior, err = store.ReadSnapshot(state, current.ActiveSnapshotID)
		if err != nil {
			return DryRunResult{}, invalidf("active snapshot is missing or corrupt")
		}
	}
	nativeDigests := core.MihomoNativeTailscaleDigests(manifest.TailscaleOutbounds)
	verified := prior.Manifest
	if current.VerifiedAt == nil {
		verified = store.RuntimeSnapshot{}
		if current.LKGVerifiedAt != nil {
			lkg := prior
			if current.LKGSnapshotID != current.ActiveSnapshotID {
				lkg, err = store.ReadSnapshot(state, current.LKGSnapshotID)
				if err != nil {
					return DryRunResult{}, invalidf("last known good snapshot is missing or corrupt")
				}
			}
			verified = lkg.Manifest
		}
	}
	plannedExecMode := ""
	if verified.SnapshotID != "" && !maps.Equal(core.MihomoNativeTailscaleDigests(verified.TailscaleOutbounds), nativeDigests) {
		plannedExecMode = "restart"
	}
	diff, err := compareSnapshots(prior, candidate.SnapshotBundle)
	if err != nil {
		return DryRunResult{}, err
	}
	scratch, err := store.OpenRoot(paths.TmpDir, true)
	if err != nil {
		return DryRunResult{}, err
	}
	defer scratch.Close()
	binary, identity, err := core.OpenMihomoBinaryFor(paths, candidate.Config.Core.Binary)
	if err != nil {
		return DryRunResult{}, err
	}
	defer binary.Close()
	validationBinary := binary
	if live != nil && !ephemeral && live.LoadedGeoDataDigests != nil &&
		maps.Equal(live.LoadedGeoDataDigests, manifest.GeoDataDigests) &&
		maps.Equal(live.LoadedRuleSetDigests, manifest.RuleSetDigests) &&
		maps.Equal(live.LoadedTailscaleOutbounds, nativeDigests) &&
		(identity.Dev != live.ExeDev || identity.Ino != live.ExeIno) {
		taint, err := route.ReadSelectorTaint(state)
		if err != nil {
			return DryRunResult{}, err
		}
		if (taint == nil || taint.CoreIdentity != live.CoreIdentity || len(taint.TaintedGroups) == 0) &&
			confirmLiveController(ctx, live, secret) {
			if running, err := core.OpenRunningMihomoBinary(live.ProcessIdentity); err == nil {
				defer running.Close()
				validationBinary = running
			}
		}
	}
	validation, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := Validate(validation, scratch, validationBinary, candidate.SnapshotBundle, run); err != nil {
		return DryRunResult{}, err
	}
	listeners := make([]plannedListener, 0, len(manifest.Routes))
	for _, r := range manifest.Routes {
		listeners = append(listeners, plannedListener{r.Name, "tcp", r.ListenHost, r.ListenPort, r.ProxyURL})
	}
	e := readiness.Evidence{Source: "planned", Pair: "unknown"}
	if len(manifest.TailscaleOutbounds) > 0 {
		e.Pair = "present"
		if _, _, err := binselect.Pair(paths, candidate.GateInputs.Tailscale); err != nil {
			e.Pair = "missing"
		}
	}
	return DryRunResult{
		Readiness: readiness.Evaluate(candidate.SnapshotBundle, e),
		Action:    "dry_run", PlannedExecMode: plannedExecMode, EphemeralSecret: ephemeral, CandidateSnapshotID: manifest.SnapshotID,
		MihomoConfigSHA256: manifest.MihomoConfigSHA256, RuntimeInputSHA256: manifest.RuntimeInputSHA256,
		PlannedListeners: listeners, RouteDiff: diff,
	}, nil
}

// NativeTailscaleOutboundChanged compares a desired definition and auth-key
// reference with the active manifest using the compiler's outbound digest.
func NativeTailscaleOutboundChanged(desired store.ExtraMihomoOutbound, active store.SnapshotTailscaleOutbound) bool {
	if desired.AuthKeyFile != active.AuthKeyFile {
		return true
	}
	_, digest, err := buildMihomoTailscaleProxyNode(desired, active.ProxyName, active.StateDir)
	if err != nil || digest != active.ConfigSHA256 {
		return true
	}
	if desired.AuthKeyFile == "" {
		return false
	}
	key, err := store.ReadTailscaleAuthKeyFile(desired.AuthKeyFile)
	return err == nil && store.SHA256Hex([]byte(key)) != active.AuthKeySHA256
}

func confirmLiveController(ctx context.Context, live *core.CoreRuntimeState, secret string) bool {
	client, err := live.NewClient(secret, nil)
	if err != nil {
		return false
	}
	defer client.CloseIdleConnections()
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err = client.Version(check)
	return err == nil
}

func liveCore(state *store.Root) (*core.CoreRuntimeState, error) {
	runtime, err := core.ReadRuntime(state)
	if err != nil || runtime == nil {
		return runtime, err
	}
	fd, err := platform.OpenVerifiedPidfd(runtime.ProcessIdentity)
	if core.IsStaleProcess(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	unix.Close(fd)
	return runtime, nil
}

func openReadOnlyRole(path string) (*store.Root, error) {
	root, err := store.OpenRoot(path, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return root, err
}

type diffConfig struct {
	LogLevel    string              `yaml:"log-level"`
	Proxies     []any               `yaml:"proxies"`
	ProxyGroups []selector          `yaml:"proxy-groups"`
	SubRules    map[string][]string `yaml:"sub-rules"`
	Extra       map[string]any      `yaml:",inline"`
}

func selectorByName(groups []selector) map[string]selector {
	out := make(map[string]selector, len(groups))
	for _, g := range groups {
		out[g.Name] = g
	}
	return out
}

func autoGroupOptionsEqual(a, b selector) bool {
	if a.Type != b.Type || a.URL != b.URL || a.Interval != b.Interval || a.Timeout != b.Timeout {
		return false
	}
	if (a.Tolerance == nil) != (b.Tolerance == nil) || (a.Tolerance != nil && *a.Tolerance != *b.Tolerance) {
		return false
	}
	if (a.Lazy == nil) != (b.Lazy == nil) || (a.Lazy != nil && *a.Lazy != *b.Lazy) {
		return false
	}
	return true
}

func diffConfigFor(config []byte) (diffConfig, error) {
	var out diffConfig
	doc, err := store.ParseYAML(config)
	if err != nil || doc.Decode(&out) != nil {
		return out, invalidf("could not read compiled snapshot settings")
	}
	// Remaining top-level settings are the scalar override fields. The
	// effective log level has its own projection even when overridden.
	for _, key := range []string{"mixed-port", "allow-lan", "mode", "external-controller", "secret", "profile", "proxy-groups", "listeners", "rules", "rule-providers", "dns"} {
		delete(out.Extra, key)
	}
	return out, nil
}

func compareSnapshots(prior, candidate store.SnapshotBundle) (routeDiff, error) {
	diff := routeDiff{Added: []string{}, Removed: []string{}, Changed: []routeChange{}, Unchanged: []string{}, GlobalChanges: []string{}}
	oldRoutes := make(map[string]store.SnapshotRoute, len(prior.Manifest.Routes))
	var oldConfig, newConfig diffConfig
	if prior.Manifest.SnapshotID != "" {
		var err error
		if oldConfig, err = diffConfigFor(prior.YAML); err != nil {
			return diff, err
		}
		if newConfig, err = diffConfigFor(candidate.YAML); err != nil {
			return diff, err
		}
		diff.GlobalChanges = changedFields(
			fieldChange{"controller_listen", prior.Manifest.ControllerListen != candidate.Manifest.ControllerListen},
			fieldChange{"geodata_digests", !maps.Equal(prior.Manifest.GeoDataDigests, candidate.Manifest.GeoDataDigests)},
			fieldChange{"ruleset_digests", !maps.Equal(prior.Manifest.RuleSetDigests, candidate.Manifest.RuleSetDigests)},
			fieldChange{"log_level", oldConfig.LogLevel != newConfig.LogLevel},
			fieldChange{"override", !maps.EqualFunc(oldConfig.Extra, newConfig.Extra, reflect.DeepEqual)},
			fieldChange{"proxy_definitions", !slices.EqualFunc(oldConfig.Proxies, newConfig.Proxies, reflect.DeepEqual)},
			fieldChange{"tailscale_outbounds", !slices.Equal(prior.Manifest.TailscaleOutbounds, candidate.Manifest.TailscaleOutbounds)},
		)
	}
	oldGroups := selectorByName(oldConfig.ProxyGroups)
	newGroups := selectorByName(newConfig.ProxyGroups)
	if prior.Manifest.SnapshotID != "" {
		poolsChanged := !reflect.DeepEqual(prior.Manifest.Pools, candidate.Manifest.Pools)
		if !poolsChanged {
			for _, p := range candidate.Manifest.Pools {
				if p.AutoGroupName != "" && !autoGroupOptionsEqual(oldGroups[p.AutoGroupName], newGroups[p.AutoGroupName]) {
					poolsChanged = true
					break
				}
			}
		}
		if poolsChanged {
			diff.GlobalChanges = append(diff.GlobalChanges, "pools")
			slices.Sort(diff.GlobalChanges)
		}
	}
	for _, r := range prior.Manifest.Routes {
		oldRoutes[r.Name] = r
	}
	for _, r := range candidate.Manifest.Routes {
		old, exists := oldRoutes[r.Name]
		if !exists {
			diff.Added = append(diff.Added, r.Name)
			continue
		}
		delete(oldRoutes, r.Name)
		strategyOptsChanged := old.AutoGroupName != "" && r.AutoGroupName != "" &&
			!autoGroupOptionsEqual(oldGroups[old.AutoGroupName], newGroups[r.AutoGroupName])
		if !strategyOptsChanged && slices.Equal(old.TierGroupNames, r.TierGroupNames) {
			for _, tn := range r.TierGroupNames {
				if !autoGroupOptionsEqual(oldGroups[tn], newGroups[tn]) || !slices.Equal(oldGroups[tn].Proxies, newGroups[tn].Proxies) {
					strategyOptsChanged = true
					break
				}
			}
		}
		fields := changedFields(
			fieldChange{"auto_group_name", old.AutoGroupName != r.AutoGroupName},
			fieldChange{"breaker_tripped", old.BreakerTripped != r.BreakerTripped},
			fieldChange{"candidates", !slices.Equal(old.Candidates, r.Candidates)},
			fieldChange{"default_target", old.DefaultTarget != r.DefaultTarget},
			fieldChange{"empty_policy", old.EmptyPolicy != r.EmptyPolicy},
			fieldChange{"empty_rejected", old.EmptyRejected != r.EmptyRejected},
			fieldChange{"listen_host", old.ListenHost != r.ListenHost},
			fieldChange{"listen_port", old.ListenPort != r.ListenPort},
			fieldChange{"no_proxy", !slices.Equal(old.NoProxy, r.NoProxy)},
			fieldChange{"policy_rules", !slices.Equal(oldConfig.SubRules[old.SubruleName], newConfig.SubRules[r.SubruleName])},
			fieldChange{"rule_mode", old.RuleMode != r.RuleMode},
			fieldChange{"strategy", old.Strategy != r.Strategy},
			fieldChange{"strategy_options", strategyOptsChanged},
			fieldChange{"tier_group_names", !slices.Equal(old.TierGroupNames, r.TierGroupNames)},
			fieldChange{"type", old.Type != r.Type},
		)
		if len(fields) == 0 {
			diff.Unchanged = append(diff.Unchanged, r.Name)
		} else {
			diff.Changed = append(diff.Changed, routeChange{r.Name, fields})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(oldRoutes)) {
		diff.Removed = append(diff.Removed, name)
	}
	return diff, nil
}

type fieldChange struct {
	name    string
	changed bool
}

func changedFields(fields ...fieldChange) []string {
	names := []string{}
	for _, field := range fields {
		if field.changed {
			names = append(names, field.name)
		}
	}
	return names
}
