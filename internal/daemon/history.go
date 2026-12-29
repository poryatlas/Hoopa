package daemon

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

// Only IDs in the committed index may be selected. Content-addressed storage
// also contains uncommitted candidates and failed activations.
func historyTarget(current store.RuntimeState, target string) (store.SnapshotHistoryEntry, error) {
	for _, entry := range current.History {
		if target == "previous" || target == entry.SnapshotID {
			return entry, nil
		}
	}
	return store.SnapshotHistoryEntry{}, store.ControlError("not_found", "No matching verified snapshot in rollback history", nil)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || (len(query) > 0 && (len(query) != 1 || len(query["target"]) != 1 || query.Get("target") == "")) {
		writeError(w, store.ControlError("invalid_request", "Expected an optional history target", nil))
		return
	}
	current := s.publishedRuntime.Load()
	if current == nil {
		writeError(w, store.ControlError("no_lkg_snapshot", "No published state is available", nil))
		return
	}
	data := map[string]any{
		"generation": current.Generation, "active_snapshot_id": current.ActiveSnapshotID,
		"last_known_good": current.LKGSnapshotID, "core_health": current.CoreHealth,
		"disk_config_changed": false,
	}
	if len(query) == 0 {
		type summary struct {
			SnapshotID string    `json:"snapshot_id"`
			VerifiedAt time.Time `json:"verified_at"`
		}
		history := make([]summary, 0, len(current.History))
		for _, entry := range current.History {
			history = append(history, summary{entry.SnapshotID, entry.VerifiedAt})
		}
		data["history"] = history
	} else {
		entry, err := historyTarget(*current, query.Get("target"))
		if err != nil {
			writeError(w, err)
			return
		}
		before, err := s.managedBundle(current.ActiveSnapshotID)
		if err != nil {
			writeError(w, restoreFailure("active_snapshot_corrupt"))
			return
		}
		after, err := s.managedBundle(entry.SnapshotID)
		if err != nil {
			writeError(w, restoreFailure("snapshot_corrupt"))
			return
		}
		diff, err := compiler.CompareSnapshots(before, after)
		if err != nil {
			writeError(w, restoreFailure("snapshot_corrupt"))
			return
		}
		data["target_snapshot_id"] = entry.SnapshotID
		data["route_diff"] = diff
		data["current_ports"] = snapshotPorts(before.Manifest)
		data["target_ports"] = snapshotPorts(after.Manifest)
	}
	prepareResponse(data, nil).write(w)
}

func snapshotPorts(manifest store.RuntimeSnapshot) map[string]uint16 {
	ports := make(map[string]uint16, len(manifest.Routes))
	for _, r := range manifest.Routes {
		ports[r.Name] = r.ListenPort
	}
	return ports
}

func (s *Server) handleRestoreHistory(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Target     string  `json:"target"`
		Generation *uint64 `json:"generation,omitempty"`
	}
	if err := readRequest(r, &request); err != nil {
		writeError(w, err)
		return
	}
	if request.Target == "" || r.URL.RawQuery != "" {
		writeError(w, store.ControlError("invalid_request", "Specify a snapshot ID or previous", nil))
		return
	}
	s.mutation(w, r, func(ctx context.Context) (any, error) {
		if request.Generation != nil && *request.Generation != s.current.Generation {
			return nil, applyInputConflict()
		}
		entry, err := historyTarget(s.current, request.Target)
		if err != nil {
			return nil, err
		}
		previous := s.current.ActiveSnapshotID
		result, err := s.restoreVerified(ctx, entry, false)
		if err != nil {
			return nil, err
		}
		result.Action = "restored"
		result.PreviousSnapshot = &previous
		return struct {
			coreStartResult
			DiskConfigChanged bool `json:"disk_config_changed"`
		}{coreStartResult: result}, nil
	})
}

func restoreFailure(reason string) error {
	return store.ControlError("validation_failed", "Cannot restore the retained runtime ("+reason+"). Check the current configuration and run hoopa apply --dry-run.", map[string]any{"reason": reason, "starts": 0, "reloads": 0})
}

// Restore through the existing restart transaction, not the explicit LKG
// repair operation. Until verification commits, the original LKG remains the
// recovery target both on live failure and after a crash.
func (s *Server) restoreVerified(ctx context.Context, entry store.SnapshotHistoryEntry, cold bool) (coreStartResult, error) {
	var zero coreStartResult
	work, err := s.inspectLifecycleCore(ctx)
	if err != nil {
		return zero, err
	}
	if cold && work.runtime != nil {
		return zero, restoreFailure("core_already_running")
	}
	bundle, err := s.managedBundle(entry.SnapshotID)
	if err != nil {
		return zero, restoreFailure("snapshot_corrupt")
	}
	if err := s.validateSnapshotPorts(bundle.Manifest); err != nil {
		return zero, restoreFailure("port_conflict")
	}
	if err := checkRestorePorts(ctx, work, bundle.Manifest); err != nil {
		return zero, err
	}
	if err := s.checkSnapshotBreakers(bundle.Manifest); err != nil {
		return zero, err
	}
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return zero, err
	}
	err = s.checkRestoreReferences(lock, bundle, entry, nil)
	lock.Close()
	if err != nil {
		return zero, err
	}

	target := rollbackTarget{bundle: bundle, provenanceID: entry.ProvenanceID, restore: &entry}
	target.binary, target.identity, err = s.prepareLKG(ctx, work, bundle)
	if err != nil {
		return zero, restoreFailure("binary_or_snapshot_invalid")
	}
	defer target.binary.Close()
	operation, mode := "core_restart", "restart"
	if work.runtime == nil {
		mode = "start"
	}
	if cold {
		operation = "core_start"
	}
	response, err := s.activateManagedCore(ctx, operation, mode, work, target, false, nil)
	if err != nil {
		return zero, err
	}
	return response.(coreStartResult), nil
}

func checkRestorePorts(ctx context.Context, work *activation, manifest store.RuntimeSnapshot) error {
	for _, ep := range manifestEndpoints(manifest) {
		busy, err := busyEndpoint(ctx, []store.Endpoint{ep}, false)
		if err != nil {
			return restoreFailure("port_unverified")
		}
		if !busy {
			continue
		}
		if work.runtime != nil {
			if owned, err := ownsListener(ctx, work.runtime, ep); err == nil && owned {
				continue
			}
		}
		return restoreFailure("port_conflict")
	}
	return nil
}

func (s *Server) checkRestoreLimits(manifest store.RuntimeSnapshot) error {
	if err := s.checkSnapshotBreakers(manifest); err != nil {
		return err
	}
	if s.gate != nil {
		return s.gate.CheckRestoreLeases(manifest)
	}
	return nil
}

func (s *Server) checkSnapshotBreakers(manifest store.RuntimeSnapshot) error {
	active, err := store.ActiveBreakerSet(s.state, time.Now().UTC())
	if err != nil {
		return restoreFailure("breaker_state_unavailable")
	}
	for _, route := range manifest.Routes {
		if _, found := active["route:"+route.Name]; found && !route.BreakerTripped {
			return restoreFailure("active_breaker")
		}
	}
	for _, pool := range manifest.Pools {
		if _, found := active["pool:"+pool.Name]; found && !pool.BreakerTripped {
			return restoreFailure("active_breaker")
		}
	}
	return nil
}

func (s *Server) checkRestoreReferences(lock *store.ConfigLock, bundle store.SnapshotBundle, entry store.SnapshotHistoryEntry, pinned *rollbackTarget) error {
	manifest := bundle.Manifest
	cfg, err := lock.LoadConfigWithDaemonListen(s.effectiveListen())
	if err != nil || cfg.Core.ControllerListen != manifest.ControllerListen {
		return restoreFailure("controller_changed")
	}
	if pinned != nil {
		file, identity, err := core.OpenMihomoBinaryFor(s.paths, cfg.Core.Binary)
		if err != nil {
			return restoreFailure("binary_unavailable")
		}
		file.Close()
		if identity != pinned.identity {
			return applyInputConflict()
		}
	}
	if err := compiler.CheckSnapshotHandoffs(manifest, s.current.Routes); err != nil {
		return restoreFailure("route_handoff")
	}
	desired, err := route.LoadRoutes(lock)
	if err != nil {
		return restoreFailure("routes_unavailable")
	}
	reserved := make(map[string]store.ActiveRouteState, len(desired.Routes))
	for _, r := range desired.Routes {
		reserved[r.Name] = store.ActiveRouteState{Type: string(r.Type), ListenPort: r.ListenPort}
	}
	if err := compiler.CheckSnapshotHandoffs(manifest, reserved); err != nil {
		return restoreFailure("route_handoff")
	}
	if entry.ProvenanceID != "" {
		provenance, err := store.ReadProvenance(s.state, entry.ProvenanceID)
		if err != nil || provenance.SnapshotID != entry.SnapshotID {
			return restoreFailure("provenance_unavailable")
		}
		for _, registered := range provenance.Subscriptions {
			source, err := sub.LoadSource(lock.Root(), registered.Name)
			if err != nil || source.RegistrationID != registered.RegistrationID {
				return restoreFailure("subscription_changed")
			}
		}
	} else {
		// Legacy snapshots predate registration IDs. Do not reactivate a
		// subscription whose declaration has been removed.
		for name := range manifest.SubscriptionDigests {
			if _, err := sub.LoadSource(lock.Root(), name); err != nil {
				return restoreFailure("subscription_changed")
			}
		}
	}
	ts, _, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return restoreFailure("tailscale_unavailable")
	}
	if listen := ts.ReservedOutboundListen(); listen != "" {
		reserved, err := store.ParseLoopbackAddrPort(listen)
		if err != nil {
			return restoreFailure("outbound_changed")
		}
		for _, ep := range manifestEndpoints(manifest) {
			if ep.Port == reserved.Port() {
				return restoreFailure("port_conflict")
			}
		}
	}
	if proxy := ts.Userspace.Network.ControlProxy; ts.EffectiveMode() == "userspace" && proxy.Mode == "route" {
		published := store.RuntimeState{Routes: routesFromManifest(manifest)}
		if tailscale.ExternalControlProxyPort(ts, desired.Routes) != 0 {
			if err := tailscale.ValidateExternalControlProxyPublication(ts, desired.Routes, published, store.GateRuntimeState{}, bundle); err != nil {
				return restoreFailure("control_proxy_conflict")
			}
		} else if !tailscale.PublishedControlProxyEligible(proxy.Route, published.Routes[proxy.Route], bundle) {
			return restoreFailure("control_proxy_conflict")
		}
	}
	declared := ts.DeclaredOutbounds()
	for _, out := range manifest.TailscaleOutbounds {
		d, ok := declared[out.Name]
		if !ok || d.Kind != out.Kind || d.ProxyName != out.ProxyName {
			return restoreFailure("outbound_changed")
		}
		if out.Kind == "userspace-socks5" {
			proof, err := tailscale.UserspaceOutboundCommit(ts, manifest.SnapshotID)
			if err != nil || proof == nil || d.ConfigSHA256 != out.ConfigSHA256 || !reflect.DeepEqual(proof, entry.UserspaceOutbound) {
				return restoreFailure("outbound_changed")
			}
		} else if d.Extra == nil || compiler.NativeTailscaleOutboundChanged(*d.Extra, out) {
			return restoreFailure("outbound_changed")
		}
	}
	return nil
}

type startupReport struct {
	Policy     string `json:"policy"`
	Result     string `json:"result"`
	Reason     string `json:"reason,omitempty"`
	Attempts   int    `json:"attempts"`
	snapshotID string
}

// Capture intent before adoption converts a missing process to stopped. That
// durable transition consumes the attempt even on failure. A clean core stop
// (including daemon stop --with-core) or isolation never schedules a launch.
func planStartup(current store.RuntimeState) *startupReport {
	report := &startupReport{Policy: "restore", Result: "skipped"}
	switch {
	case current.LKGSnapshotID == "":
		report.Reason = "no_snapshot"
	case current.CoreHealth == "stopped":
		report.Reason = "previously_stopped"
	case current.CoreHealth != "healthy" || current.ActiveSnapshotID != current.LKGSnapshotID || current.LKGVerifiedAt == nil:
		report.Reason = "not_verified"
	default:
		report.snapshotID = current.LKGSnapshotID
	}
	return report
}

// Called after the daemon has bound its port and opened telemetry, before it
// publishes discovery. Keep the daemon accessible if the optional launch fails.
func (s *Server) restoreCoreOnStartup(ctx context.Context) {
	report := s.startupReport
	if report == nil || report.snapshotID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s.runtimeResponse(ctx, func(ctx context.Context) (any, error) {
		if s.current.CoreHealth == "healthy" {
			report.Result = "adopted"
			return nil, nil
		}
		if s.current.CoreHealth != "stopped" || s.current.LKGSnapshotID != report.snapshotID || s.current.ActiveSnapshotID != report.snapshotID {
			report.Reason = "state_changed"
			return nil, nil
		}
		if tx, err := store.ReadApplyTransaction(s.state); err != nil || tx != nil {
			report.Reason = "recovery_required"
			return nil, nil
		}
		report.Attempts = 1
		result, err := s.restoreVerified(ctx, store.SnapshotHistoryEntry{
			SnapshotID: s.current.LKGSnapshotID, ProvenanceID: s.current.LKGProvenanceID, UserspaceOutbound: s.current.UserspaceOutbound,
		}, true)
		if err != nil {
			info := controlError(err)
			report.Result, report.Reason = "failed", info.Code
			if reason, ok := info.Details["reason"].(string); ok {
				report.Reason = reason
			}
			log.Printf("hoopa: core startup restore failed (%s), check hoopa status and hoopa core start", report.Reason)
			return nil, err
		}
		report.Result = "restored"
		return result, nil
	}, nil)
}
