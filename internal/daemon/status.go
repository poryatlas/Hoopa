package daemon

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/readiness"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
	"golang.org/x/sys/unix"
)

type statusInputs struct {
	config        store.Config
	routes        []route.Route
	pools         []route.Pool
	subscriptions []subscriptionSummary
}

type subscriptionSummary struct {
	Name            string     `json:"name"`
	HasValidCache   bool       `json:"has_valid_cache"`
	LastValidAt     *time.Time `json:"last_valid_at"`
	NodeCount       int        `json:"node_count"`
	CacheAgeSeconds *int64     `json:"cache_age_seconds"`
	LastAttemptAt   *time.Time `json:"last_attempt_at"`
	LastStatus      string     `json:"last_status"`
	LastError       *string    `json:"last_error"`
}

func loadStatusInputs(ctx context.Context, paths store.Paths, listen string, summaries bool) (statusInputs, error) {
	var inputs statusInputs
	lock, err := paths.LockConfigContext(ctx, false)
	if err != nil {
		return inputs, err
	}
	defer lock.Close()
	inputs.config, err = lock.LoadConfigWithDaemonListen(listen)
	if err != nil {
		return inputs, err
	}
	file, err := route.LoadRoutes(lock)
	if err != nil {
		return inputs, err
	}
	inputs.routes = file.Routes
	poolsFile, err := route.LoadPools(lock)
	if err != nil {
		return inputs, err
	}
	inputs.pools = poolsFile.Pools
	if summaries {
		inputs.subscriptions, err = readSubscriptionSummaries(paths, lock.Root())
	}
	return inputs, err
}

func readSubscriptionSummaries(paths store.Paths, config *store.Root) ([]subscriptionSummary, error) {
	cache, err := optionalRoot(paths.CacheDir)
	if err != nil {
		return nil, err
	}
	if cache != nil {
		defer cache.Close()
	}
	names := make(map[string]struct{})
	for _, source := range []struct {
		root   *store.Root
		suffix string
	}{{config, ".yaml"}, {cache, ".meta.json"}} {
		files, err := source.root.ReadDirNames("subscriptions")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, file := range files {
			name, ok := strings.CutSuffix(file, source.suffix)
			if ok && sub.ValidateName(name) == nil {
				names[name] = struct{}{}
			}
		}
	}
	summaries := make([]subscriptionSummary, 0, len(names))
	for _, name := range slices.Sorted(maps.Keys(names)) {
		meta, err := sub.LoadCacheSummary(cache, name)
		if err != nil {
			return nil, err
		}
		summaries = append(summaries, subscriptionSummary{
			Name: name, HasValidCache: meta.HasValidCache, LastValidAt: meta.LastValidAt, NodeCount: meta.NodeCount,
			CacheAgeSeconds: meta.CacheAgeSeconds, LastAttemptAt: meta.LastAttemptAt,
			LastStatus: meta.LastStatus, LastError: nullable(meta.LastError),
		})
	}
	return summaries, nil
}

func nullable(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	inputs, err := loadStatusInputs(r.Context(), s.paths, s.effectiveListen(), true)
	if err != nil {
		writeError(w, err)
		return
	}
	view, consistent, err := s.views(r.Context(), inputs.config, inputs.routes, "")
	if err != nil {
		writeError(w, err)
		return
	}
	verifiedExecutable := false
	if view.runtime != nil {
		fd, err := platform.OpenVerifiedPidfd(view.runtime.ProcessIdentity)
		switch {
		case err == nil:
			unix.Close(fd)
			verifiedExecutable = true
		case core.IsStaleProcess(err):
			// Distinguish an exited/recycled PID from a still-live process whose
			// executable identity cannot be verified (e.g., stuck launcher helper).
			if errors.Is(err, platform.ErrProcessIdentity) {
				if pfd, perr := platform.OpenProcessPidfd(view.runtime.ProcessIdentity); perr == nil {
					unix.Close(pfd)
					if view.state.CoreHealth != "degraded" && view.state.CoreHealth != "stopped" {
						view.state.CoreHealth = "degraded"
						for i := range view.routes {
							if _, published := view.state.Routes[view.routes[i].Name]; published {
								view.routes[i].Status, view.routes[i].Reason = "unavailable", "identity_unverified"
							}
						}
					}
					view.clearLive()
					break
				}
			}
			view.runtime = nil
			if view.state.CoreHealth != "stopped" && (view.tx == nil || view.tx.State != "isolation_unverified") {
				view.state.CoreHealth = "stopped"
				for i := range view.routes {
					if _, published := view.state.Routes[view.routes[i].Name]; published {
						view.routes[i].Status, view.routes[i].Reason = "unavailable", "core_stopped"
					}
				}
				view.clearLive()
			}
		}
	}
	result := statusData(view, inputs)
	result["daemon"] = map[string]any{
		"state": "running", "pid": s.discovery.PID, "listen": s.discovery.Listen,
		"uptime_sec": int64(time.Since(s.discovery.StartedAt) / time.Second), "runtime_dir": s.paths.RuntimeDir,
	}
	coreInfo := map[string]any{"state": view.state.CoreHealth, "pid": nil, "version": nil, "controller_listen": nil}
	if view.tx != nil && view.tx.BlockingReason != "" {
		coreInfo["conflict_reason"] = view.tx.BlockingReason
	}
	if view.runtime != nil {
		coreInfo["pid"] = view.runtime.PID
		coreInfo["controller_listen"] = view.runtime.ControllerListen
		if verifiedExecutable && consistent && view.state.CoreHealth != "stopped" {
			coreInfo["version"] = s.statusVersion(r.Context(), view)
		}
	}
	result["core"] = coreInfo
	if s.gate != nil {
		if tsSummary := s.gate.StatusSummary(r.Context()); tsSummary != nil {
			result["tailscale"] = tsSummary
		}
	}
	ts, _ := result["tailscale"].(map[string]any)
	s.routeReadiness(r.Context(), view, consistent, ts)
	if h := s.notificationHealth(r.Context()); h.State != "unconfigured" || h.Pending+h.Failed > 0 {
		result["notify"] = h
	}
	if s.startupReport != nil {
		result["startup"] = s.startupReport
	}
	writeSuccess(w, result)
}

func (s *Server) statusVersion(ctx context.Context, view routeViews) *string {
	client, err := s.controller(view.runtime)
	if err != nil {
		return nil
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	version, err := client.Version(ctx)
	if err != nil {
		return nil
	}
	return &version
}

func statusData(view routeViews, inputs statusInputs) map[string]any {
	return map[string]any{
		"generation": view.state.Generation, "active_snapshot_id": nullable(view.state.ActiveSnapshotID),
		"lkg_snapshot_id": nullable(view.state.LKGSnapshotID), "verified_at": view.state.VerifiedAt,
		"default_route": inputs.config.DefaultRoute, "routes": view.routes, "subscriptions_summary": inputs.subscriptions,
		"recovery_required": view.tx != nil && view.tx.State == "isolation_unverified",
	}
}

// ReadOfflineStatus builds the status envelope from the local disk alone.
func ReadOfflineStatus(paths store.Paths) (map[string]any, error) {
	inputs, err := loadStatusInputs(context.Background(), paths, "", true)
	if err != nil {
		return nil, err
	}
	root, err := optionalRoot(paths.StateDir)
	if err != nil {
		return nil, err
	}
	if root != nil {
		defer root.Close()
	}
	view, err := readRouteViews(root, paths.ConfigDir, inputs.config, inputs.routes)
	if err != nil {
		return nil, err
	}
	result := statusData(view, inputs)
	attachReadiness(view, readiness.Evidence{Source: "offline", Pair: "unknown"})
	if h := notify.OfflineHealth(context.Background(), paths); h.State != "unconfigured" || h.Pending+h.Failed > 0 {
		result["notify"] = h
	}
	result["daemon"] = map[string]any{"state": "unknown"}
	result["core"] = map[string]any{"state": "unknown"}
	return result, nil
}
