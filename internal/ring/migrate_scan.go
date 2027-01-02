package ring

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// ScanOptions contains conversion choices only. They never affect the cleanup
// proof. An offline apply already holding the workspace lock can pass it here.
type ScanOptions struct {
	Paths             store.Paths
	WorkspaceLock     *store.DaemonLock
	CoexistenceRoutes map[string]string
	MagicDNSSuffix    string
}

type MigrationReport struct {
	committed     bool
	LegacyPresent *bool              `json:"legacy_present"`
	Ready         bool               `json:"ready"`
	VerifiedAt    *time.Time         `json:"verified_at"`
	Scopes        []LegacyScope      `json:"scopes"`
	Blockers      []MigrationBlocker `json:"blockers"`
	ManualActions []string           `json:"manual_actions"`
	Preview       []PreviewItem      `json:"preview"`
}

type MigrationBlocker struct {
	LegacyBlocker
	Field string `json:"field,omitempty"`
}

type PreviewItem struct {
	Field   string `json:"field"`
	Action  string `json:"action"`
	Summary string `json:"summary"`
}

func (r *MigrationReport) block(code, alias, field, message string) {
	b := MigrationBlocker{LegacyBlocker: LegacyBlocker{Code: code, Message: message}, Field: field}
	if alias != "" {
		b.ScopeAlias = &alias
	}
	r.Blockers = append(r.Blockers, b)
	if !containsString(r.ManualActions, message) {
		r.ManualActions = append(r.ManualActions, message)
	}
}
func (r *MigrationReport) unverified(alias string) {
	r.block("legacy_serve_unverified", alias, "", "Verify the legacy socket, sealed cleanup receipt and process retirement.")
}
func (r *MigrationReport) preview(field, action, message string) {
	r.Preview = append(r.Preview, PreviewItem{field, action, message})
}
func (r *MigrationReport) incompatible(field string) {
	const message = "Remove or rewrite this incompatible legacy option."
	r.block("incompatible_legacy_option", "", field, message)
	r.preview(field, "manual", message)
}

// ScanLegacyWorkspace returns semantic blockers as report data, even when
// cleanup and conversion are both blocked. Only cancellation interrupts a scan.
func ScanLegacyWorkspace(ctx context.Context, opts ScanOptions) (MigrationReport, error) {
	r := newReport()
	p := opts.Paths
	if err := ctx.Err(); err != nil {
		return r, err
	}
	state, err := store.OpenDiagnosticRoot(p.StateDir)
	if err != nil {
		r.unverified("")
		return r, nil
	}
	if state != nil {
		defer state.Close()
	}
	// Older homes can also contain standalone, pre-schema Gate markers.
	for _, name := range []string{"gates", "gate-pending"} {
		if st, e := os.Lstat(filepath.Join(p.StateDir, name)); e == nil {
			if name == "gate-pending" && st.Mode().IsRegular() {
				r.block("legacy_cleanup_pending", "", "", "Reap pending legacy Gate cleanup.")
			} else {
				r.unverified("")
			}
		}
	}
	if len(r.Blockers) > 0 {
		present := true
		r.LegacyPresent = &present
		return r, nil
	}
	tx, complete, err := readMigration(state)
	if err != nil {
		r.unverified("")
		return r, nil
	}
	if tx != nil {
		if !complete {
			r.block("legacy_cleanup_pending", "", "", "Resume the interrupted offline migration.")
			return r, nil
		}
		return scanCommitted(ctx, opts, state, *tx)
	}
	receipt, hasProof, proofErr := legacyProof(state)
	// Never create lock files on a diagnostic read. The old daemon must have
	// held the same workspace lock while producing this receipt.
	if hasProof && proofErr == nil {
		if opts.WorkspaceLock != nil {
			if opts.WorkspaceLock.Root() == nil || opts.WorkspaceLock.Root().Path() != p.StateDir {
				proofErr = errLegacyEvidence
			}
		} else {
			f, _, err := state.OpenFileVerifiedReadOnly(".daemon.lock")
			if err == nil {
				defer f.Close()
				err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			}
			if err != nil {
				proofErr = errLegacyEvidence
			}
		}
	}
	v, err := inventoryLegacy(ctx, p)
	if err != nil {
		r.unverified("")
		return r, ctx.Err()
	}
	_, sealErr := os.Lstat(filepath.Join(p.StateDir, LegacyMaintenanceFile))
	present := v.configured || v.gateExists || v.userspace || v.native || v.other || v.snapshot || v.socket || hasProof || !errors.Is(sealErr, fs.ErrNotExist)
	r.LegacyPresent = &present
	r.conversion(v, opts)
	if present && len(r.Blockers) == 0 {
		if _, err := migrationOutputs(v, opts); err != nil {
			r.incompatible("conversion")
		}
	}
	if v.snapshot {
		r.preview("snapshots", "remove", "Exclude legacy DIRECT and native outbound snapshots from recovery.")
	}
	trusted := hasProof && proofErr == nil && legacyRetired(ctx, p, v, receipt)
	if v.host() {
		gate, err := v.config.Gate.Effective()
		socket := gate.HostSocket
		if err != nil {
			r.unverified("host-1")
		}
		if v.gate.Mode == "host" {
			if v.config.EffectiveMode() == "host" && socket != v.gate.SocketPath {
				// A config edit cannot retire the old provider. Audit both.
				desired := v
				desired.gate = store.GateRuntimeState{}
				r.auditScope(ctx, desired, "host", "host-2", socket, false, receipt)
			}
			socket = v.gate.SocketPath
		}
		r.auditScope(ctx, v, "host", "host-1", socket, trusted, receipt)
	}
	if v.userspace {
		r.auditScope(ctx, v, "userspace", "userspace-1", filepath.Join(p.RuntimeDir, "tailscale-gate.sock"), trusted, receipt)
	}
	var deferred map[string]store.GateServeReset
	if v.gate.DeferredServeResets != nil {
		deferred = make(map[string]store.GateServeReset, len(v.gate.DeferredServeResets))
		for k, val := range v.gate.DeferredServeResets {
			deferred[k] = val
		}
	}
	if deferred == nil {
		deferred = map[string]store.GateServeReset{}
	}
	for id := range v.gate.DeferredProcessCleanup {
		deferred[id] = store.GateServeReset{}
	}
	for i := range len(deferred) {
		alias := fmt.Sprintf("userspace-deferred-%d", i+1)
		r.Scopes = append(r.Scopes, LegacyScope{Alias: alias, Kind: "userspace", Status: "cleanup_pending"})
		r.block("legacy_cleanup_pending", alias, "", "Reap the deferred identity in the transition release.")
	}
	if v.native || len(v.config.ExtraMihomoOutbounds) > 0 {
		r.Scopes = append(r.Scopes, LegacyScope{Alias: "native-1", Kind: "native", Status: "unverified"})
		r.unverified("native-1")
	}
	if present && !trusted && len(r.Scopes) == 0 {
		r.unverified("")
	}
	// Detect changes during local Serve reads, including same-content replacements.
	after, err := inventoryLegacy(ctx, p)
	again, exists, proofReadErr := legacyProof(state)
	if err != nil || v.LegacyBindings != after.LegacyBindings || v.socket != after.socket || hasProof != exists ||
		trusted && (proofReadErr != nil || digestLegacy(receipt) != digestLegacy(again) || !legacyRetired(ctx, p, after, again)) {
		r.unverified("")
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	now := time.Now().UTC()
	r.VerifiedAt = &now
	r.Ready = len(r.Blockers) == 0
	return r, nil
}

func (r *MigrationReport) auditScope(ctx context.Context, v legacyInventory, kind, alias, socket string, trusted bool, receipt LegacyCleanupReceipt) {
	status := "clean"
	defer func() { r.Scopes = append(r.Scopes, LegacyScope{Alias: alias, Kind: kind, Status: status}) }()
	st := v.gate
	if st.Mode == kind && v.pending() {
		status = "cleanup_pending"
		r.block("legacy_cleanup_pending", alias, "", "Close all leases and reap pending Gate cleanup.")
	}
	var proc *store.GateProcessIdentity
	if kind == "userspace" {
		// An offline userspace node can only be verified by its sealed receipt.
		if trusted {
			return
		}
		proc = st.Process
		if st.Mode != kind || proc == nil || st.SocketPath != socket {
			if status == "clean" {
				status = "unverified"
			}
			r.unverified(alias)
			return
		}
	}
	first, err := ReadLegacyServe(ctx, socket, proc)
	if err != nil {
		if status == "clean" {
			status = "unverified"
		}
		r.unverified(alias)
		return
	}
	last, err := ReadLegacyServe(ctx, socket, proc)
	if err != nil || first.PeerDigest != last.PeerDigest || first.Config.Digest() != last.Config.Digest() {
		status = "unverified"
		r.unverified(alias)
		return
	}
	c := last.Config
	if !trusted || receipt.HostPeerDigest != last.PeerDigest || receipt.ServeDigest != c.Digest() {
		if status == "clean" {
			status = "unverified"
		}
		r.unverified(alias)
	}
	conflict := kind == "userspace" && !c.Empty()
	if st.Mode == kind {
		for _, lease := range st.Leases {
			conflict = conflict || c.HasPort(lease.Port)
		}
	}
	for _, preset := range v.config.Gate.Presets {
		conflict = conflict || c.HasPort(preset.Port)
	}
	if conflict {
		status = "present"
		r.block("legacy_serve_present", alias, "", "Audit and close owned or conflicting Serve mappings in the transition release.")
	}
	if kind == "host" && !c.Empty() {
		external := false
		for port := range c.TCP {
			owned := false
			for _, l := range st.Leases {
				owned = owned || fmt.Sprint(l.Port) == port
			}
			for _, l := range v.config.Gate.Presets {
				owned = owned || fmt.Sprint(l.Port) == port
			}
			external = external || !owned
		}
		if !conflict && status == "clean" {
			status = "externally_managed"
		} else if external {
			r.Scopes = append(r.Scopes, LegacyScope{Alias: alias + "-external", Kind: kind, Status: "externally_managed"})
		}
	}
}

// LegacyExposure keeps the exposure summary separate from Ring runtime state.
func (r MigrationReport) LegacyExposure() LegacyExposureSummary {
	s := LegacyExposureSummary{LegacyPresent: r.LegacyPresent, Ready: r.Ready, VerifiedAt: r.VerifiedAt, ScopeCount: len(r.Scopes), Scopes: r.Scopes, Blockers: []LegacyBlocker{}}
	for _, b := range r.Blockers {
		s.Blockers = append(s.Blockers, b.LegacyBlocker)
	}
	s.BlockerCount = len(s.Blockers)
	s.Truncated = s.ScopeCount > 8 || s.BlockerCount > 8
	s.Scopes = s.Scopes[:min(8, s.ScopeCount)]
	s.Blockers = s.Blockers[:min(8, s.BlockerCount)]
	return s
}

func (r *MigrationReport) conversion(v legacyInventory, o ScanOptions) {
	cfg := v.config
	u := cfg.Userspace
	if v.configured {
		r.preview("ring.mode", "convert", "Start stopped and enroll a fresh identity.")
		if u.Hostname != "" && store.ValidateDNSLabel(u.Hostname) == nil {
			r.preview("node.hostname", "copy", "Copy the valid node hostname.")
		}
		if u.Network.UDPPort != 0 && u.Network.UDPPort < 1024 {
			r.incompatible("userspace.network.udp_port")
		} else if u.Network.UDPPort != 0 {
			r.preview("node.udp_port", "copy", "Copy the node transport port.")
		}
		if cfg.Gate.DefaultTTL != "" || cfg.Gate.MaxTTL != "" || cfg.Gate.ExpiringWarnBefore != "" {
			r.preview("inbound.ttl", "convert", "Retain or tighten the Gate time limits.")
		}
		if u.Outbound.ExitNode != "" || u.Outbound.ExitNodeAllowLAN {
			r.incompatible("userspace.outbound.exit_node")
		}
		if (u.Outbound.Enabled || u.Outbound.AcceptRoutes != nil) && u.Outbound.EffectiveAcceptRoutes() {
			r.incompatible("userspace.outbound.accept_routes")
		}
		if _, err := store.ParseLoopbackAddrPort(u.Outbound.EffectiveListen()); err != nil {
			r.incompatible("userspace.outbound.listen")
		}
		if u.Network.ControlProxy.EffectiveMode() != "direct" || u.Network.ControlProxy.Route != "" {
			r.incompatible("userspace.network.control_proxy")
		}
		for i := range cfg.ExtraMihomoOutbounds {
			r.incompatible(fmt.Sprintf("extra_mihomo_outbounds[%d]", i))
		}
		next := store.DefaultRingConfig()
		next.Node.UDPPort = u.Network.UDPPort
		for name, preset := range cfg.Gate.Presets {
			if preset.Proto == "tcp" && preset.Route == "" && preset.Path == "" {
				next.Inbound.Presets[name] = store.RingPreset{Target: preset.Target, Port: preset.Port, RingSources: store.RingSources{AllowPeers: []string{}}}
			}
		}
		presetNames := make([]string, 0, len(cfg.Gate.Presets))
		for name := range cfg.Gate.Presets {
			presetNames = append(presetNames, name)
		}
		sort.Strings(presetNames)
		for i, name := range presetNames {
			preset := cfg.Gate.Presets[name]
			field := fmt.Sprintf("gate.presets[%d]", i)
			switch {
			case preset.Route != "":
				r.incompatible(field + ".route")
			case preset.Proto != "tcp" || preset.Path != "":
				r.incompatible(field + ".proto")
			default:
				if preset.Port == 0 || next.ValidateRingTargets() != nil {
					r.incompatible(field + ".target")
				} else {
					r.preview(field, "convert", "Use a fixed TCP loopback template with explicit deny-all sources until reviewed.")
				}
			}
		}
		if v.invalidOptions || cfg.Validate() != nil && len(r.Blockers) == 0 {
			r.incompatible("tailscale")
		}
	}
	var routes route.File
	var pools route.PoolsFile
	if data, ok := v.files[store.RoutesFile]; ok && (store.DecodeYAML(data, &routes) != nil || routes.SchemaVersion != "v1" || routes.Routes == nil) {
		r.unverified("")
		return
	}
	if data, ok := v.files[store.PoolsFile]; ok && (store.DecodeYAML(data, &pools) != nil || pools.SchemaVersion != "v1" || pools.Pools == nil) {
		r.unverified("")
		return
	}
	for i, p := range pools.Pools {
		if len(p.Tailscale) > 0 {
			*r.LegacyPresent = true
			r.incompatible(fmt.Sprintf("pools[%d].tailscale", i))
		}
	}
	coex := cfg.EffectiveCoexistence()
	required := map[string]bool{}
	for i, a := range routes.Routes {
		field := fmt.Sprintf("routes[%d]", i)
		if len(a.Tailscale) > 0 {
			*r.LegacyPresent = true
			candidate := a
			candidate.Tailscale = nil
			candidate.Target = store.RingTarget
			if a.Type == route.Pinned && cfg.EffectiveMode() == "userspace" && u.Outbound.Enabled && equalStrings(a.Tailscale, []string{"default"}) && a.Target == "" && a.Ring == "" && candidate.Validate() == nil {
				r.preview(field+".target", "convert", "Set target: ring.")
			} else {
				r.incompatible(field + ".tailscale")
			}
		}
		if a.Type == route.RuleRouted && (coex.DirectTailnetCIDRs || coex.DirectTSNetSuffix) {
			if required[a.Name] || a.Ring != "" || a.Validate() != nil {
				r.incompatible(field + ".ring")
				continue
			}
			required[a.Name] = true
			choice, ok := o.CoexistenceRoutes[a.Name]
			if !ok {
				r.block("coexistence_choice_required", "", field+".ring", "Choose auto or off explicitly for each coexistence route.")
			} else if choice == "auto" || choice == "off" {
				r.preview(field+".ring", "convert", "Set ring: "+choice+".")
			}
		}
	}
	auto := false
	coexNames := make([]string, 0, len(o.CoexistenceRoutes))
	for name := range o.CoexistenceRoutes {
		coexNames = append(coexNames, name)
	}
	sort.Strings(coexNames)
	for _, name := range coexNames {
		choice := o.CoexistenceRoutes[name]
		if !required[name] || choice != "auto" && choice != "off" {
			r.block("invalid_reference", "", "coexistence_routes", "Use an affected route with the choice auto or off.")
		}
		auto = auto || choice == "auto"
	}
	_, ok := store.NormalizeMagicDNSSuffix(o.MagicDNSSuffix)
	if (auto || o.MagicDNSSuffix != "") && !ok {
		r.block("ring_suffix_required", "", "node.magic_dns_suffix", "Supply an explicit single-label <tailnet>.ts.net MagicDNS suffix for auto routing.")
	} else if o.MagicDNSSuffix != "" {
		r.preview("node.magic_dns_suffix", "convert", "Use the supplied MagicDNS suffix.")
	}
}

// LegacySnapshotYAML checks rule targets and proxy types, independent of
// whitespace, quoting and the presence of pre-Ring manifest metadata.
func LegacySnapshotYAML(data []byte) (bool, error) {
	var cfg struct {
		Proxies  []struct{ Name, Type string } `yaml:"proxies"`
		Rules    []string                      `yaml:"rules"`
		SubRules map[string][]string           `yaml:"sub-rules"`
	}
	doc, err := store.ParseYAML(data)
	if err != nil || doc.Decode(&cfg) != nil {
		return false, errLegacyEvidence
	}
	for _, p := range cfg.Proxies {
		if strings.EqualFold(p.Type, "tailscale") || strings.HasPrefix(p.Name, "hoopa-ts-") {
			return true, nil
		}
	}
	for _, sub := range cfg.SubRules {
		cfg.Rules = append(cfg.Rules, sub...)
	}
	for _, rule := range cfg.Rules {
		parts := strings.SplitN(rule, ",", 4)
		if len(parts) < 3 || !strings.EqualFold(strings.TrimSpace(parts[2]), "DIRECT") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(parts[0]) + "," + strings.TrimSpace(parts[1])) {
		case "ip-cidr,100.64.0.0/10", "ip-cidr6,fd7a:115c:a1e0::/48", "domain-suffix,ts.net":
			return true, nil
		}
	}
	return false, nil
}
