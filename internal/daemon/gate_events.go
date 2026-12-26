package daemon

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
	"golang.org/x/sys/unix"
)

type daemonGateAdapter struct {
	server *Server
}

func (a daemonGateAdapter) DaemonListen() string {
	return a.server.effectiveListen()
}

func (a daemonGateAdapter) GateControllerListen() string {
	if a.server.state != nil {
		if live, err := core.ReadRuntime(a.server.state); err == nil && live != nil {
			return live.ControllerListen
		}
	}
	return ""
}

type gateCorePublication struct {
	snapshot *store.RuntimeState
	identity platform.ProcessIdentity
}

func (a daemonGateAdapter) GateCommittedUserspaceOutbound() (*store.CommittedUserspaceOutbound, bool) {
	published := a.server.publishedGateCore.Load()
	if published == nil || published.snapshot.ActiveSnapshotID == "" {
		return nil, false
	}
	proof := published.snapshot.UserspaceOutbound
	if proof == nil || proof.SnapshotID != published.snapshot.ActiveSnapshotID || a.server.w2DirSyncPendingTxID.Load() != nil {
		return nil, true
	}
	return proof, true
}

func (a daemonGateAdapter) PublishedRoutes() map[string]store.ActiveRouteState {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	for {
		published := a.server.publishedGateCore.Load()
		var snap *store.RuntimeState
		if published != nil {
			snap = published.snapshot
		} else if a.server.state != nil {
			// Startup needs the last reserved listen ports before adoption.
			// The disk snapshot alone cannot authorize a Gate or control proxy.
			if saved, err := store.ReadRuntimeState(a.server.state, a.server.paths.ConfigDir); err == nil {
				snap = &saved
			}
		}
		if snap == nil {
			return nil
		}
		routes := maps.Clone(snap.Routes)
		endpoints := make(map[string]netip.AddrPort, len(routes))
		for name, r := range routes {
			if r.Status == "available" && r.Type != string(route.External) {
				if host, err := store.ParseLoopbackAddr(r.ListenHost); err == nil && r.ListenPort != 0 {
					endpoints[name] = netip.AddrPortFrom(host, r.ListenPort)
				}
			}
		}
		var owned map[netip.AddrPort]bool
		if published != nil && published.identity.PID > 0 && len(endpoints) != 0 {
			owned = verifiedGateListeners(ctx, published.identity, endpoints)
		}
		for name, r := range routes {
			if r.Status == "available" && r.Type != string(route.External) && !owned[endpoints[name]] {
				r.Status, r.Reason = "unavailable", "core_listener_unverified"
				routes[name] = r
			}
		}
		if a.server.publishedGateCore.Load() == published {
			return routes
		}
		if ctx.Err() != nil {
			for name, r := range routes {
				if r.Status == "available" && r.Type != string(route.External) {
					r.Status, r.Reason = "unavailable", "core_listener_unverified"
					routes[name] = r
				}
			}
			return routes
		}
	}
}

// Read the core's socket descriptors and its network namespace's listener
// tables once. The inode join excludes wildcard binds and foreign listeners,
// including a foreign process that reuses a port after the core closes it.
func verifiedGateListeners(ctx context.Context, identity platform.ProcessIdentity, endpoints map[string]netip.AddrPort) map[netip.AddrPort]bool {
	fd, err := platform.OpenVerifiedPidfd(identity)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)

	proc := fmt.Sprintf("/proc/%d", identity.PID)
	wanted4, wanted6 := make(map[string]netip.AddrPort), make(map[string]netip.AddrPort)
	for _, endpoint := range endpoints {
		if endpoint.Addr().Is4() {
			wanted4[gateProcEndpoint(endpoint.Addr().AsSlice(), endpoint.Port())] = endpoint
		}
		ip6 := endpoint.Addr().As16()
		wanted6[gateProcEndpoint(ip6[:], endpoint.Port())] = endpoint
	}
	// Observe listener inodes before descriptors so a socket closed during
	// the table read loses its ownership proof.
	listeners := make(map[string]netip.AddrPort, len(endpoints))
	if len(wanted4) != 0 && readGateListenerInodes(ctx, filepath.Join(proc, "net/tcp"), wanted4, listeners) != nil {
		return nil
	}
	err = readGateListenerInodes(ctx, filepath.Join(proc, "net/tcp6"), wanted6, listeners)
	if err != nil && !(errors.Is(err, fs.ErrNotExist) && len(wanted4) == len(wanted6)) {
		return nil
	}
	fdDir := filepath.Join(proc, "fd")
	files, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	owned := make(map[netip.AddrPort]bool, len(endpoints))
	for _, file := range files {
		if ctx.Err() != nil {
			return nil
		}
		link, err := os.Readlink(filepath.Join(fdDir, file.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil
		}
		if endpoint, ok := listeners[link]; ok {
			owned[endpoint] = true
		}
	}
	// Reverify identity and the original pidfd after the /proc reads.
	checked, err := platform.OpenVerifiedPidfd(identity)
	if err != nil {
		return nil
	}
	unix.Close(checked)
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 0); n != 0 || err != nil || ctx.Err() != nil {
		return nil
	}
	return owned
}

func gateProcEndpoint(ip []byte, port uint16) string {
	// Linux prints each 32-bit address word in native byte order.
	var addr strings.Builder
	for word := range len(ip) / 4 {
		fmt.Fprintf(&addr, "%08X", binary.NativeEndian.Uint32(ip[word*4:]))
	}
	return fmt.Sprintf("%s:%04X", addr.String(), port)
}

func readGateListenerInodes(ctx context.Context, path string, wanted map[string]netip.AddrPort, listeners map[string]netip.AddrPort) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Scan() // header
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields := strings.Fields(lines.Text())
		if len(fields) < 10 {
			return errors.New("malformed /proc TCP listener row")
		}
		if endpoint, ok := wanted[fields[1]]; ok && fields[3] == "0A" && fields[9] != "0" {
			listeners["socket:["+fields[9]+"]"] = endpoint
		}
	}
	return lines.Err()
}

func (a daemonGateAdapter) ownsPublishedGateListener(ctx context.Context, published *gateCorePublication, snapshot *store.RuntimeState, active store.ActiveRouteState) bool {
	if published == nil || published.snapshot != snapshot || published.identity.PID <= 0 {
		return false
	}
	host, err := store.ParseLoopbackAddr(active.ListenHost)
	if err != nil {
		return false
	}
	owns, err := platform.VerifyTCPListenerContext(ctx, published.identity, netip.AddrPortFrom(host, active.ListenPort))
	return err == nil && owns && a.server.publishedGateCore.Load() == published
}

func (a daemonGateAdapter) GateControlProxyEligible(name string, active store.ActiveRouteState) bool {
	published := a.server.publishedGateCore.Load()
	if published == nil || active.Status != "available" || published.snapshot.Routes[name].ProxyURL != active.ProxyURL {
		return false
	}
	snapshot := published.snapshot
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	bundle, err := store.ReadSnapshot(a.server.state, snapshot.ActiveSnapshotID)
	return err == nil && a.ownsPublishedGateListener(ctx, published, snapshot, active) &&
		tailscale.PublishedControlProxyEligible(name, active, bundle)
}

func (a daemonGateAdapter) ActiveBreakers() (map[string]struct{}, error) {
	if a.server.state == nil {
		return nil, errors.New("breaker state root is unavailable")
	}
	return store.ActiveBreakerSet(a.server.state, time.Now().UTC())
}

const pendingGateEventsFile = "gate-events-pending.json"

type gateEventQueue struct {
	mu      sync.Mutex
	flushMu sync.Mutex
	pending []tailscale.GateEvent
	loaded  bool
	dirty   bool
	running bool
}

// RecordGateEvent journals the scrubbed transition before attempting SQLite.
// The manager calls this outside gateMu and runtimeMu.
func (a daemonGateAdapter) RecordGateEvent(ctx context.Context, ev tailscale.GateEvent) {
	if err := a.JournalGateEvent(ctx, ev); err != nil {
		log.Printf("hoopa: Gate event journal deferred: %s", store.RedactPrivateURLs(err.Error()))
	}
}

func (a daemonGateAdapter) JournalGateEvent(ctx context.Context, ev tailscale.GateEvent) error {
	s := a.server
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if ev.SourceKey == "" {
		ev.SourceKey = tailscale.GateTransitionKey(ev, ev.OccurredAt, time.Time{})
	}
	// Load secret values before journaling, so a queued transition remains
	// scrubbed across config edits and a daemon restart.
	var secrets []string
	if s.gate != nil {
		secrets = s.gate.CachedAuthKeySecrets()
	}
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
	if root, err := s.openNotifyConfigRoot(loadCtx); err == nil && root != nil {
		if cfg, _, err := store.LoadTailscaleConfig(root); err == nil {
			secrets = append(secrets, cfg.ActiveAuthKeySecrets()...)
		}
		root.Close()
	}
	cancel()
	ev = tailscale.RedactGateEvent(ev, secrets)

	q := &s.gateEvents
	q.mu.Lock()
	if !slices.ContainsFunc(q.pending, func(pending tailscale.GateEvent) bool {
		return pending.SourceKey == ev.SourceKey
	}) {
		q.pending = append(q.pending, ev)
		q.dirty = true
	}
	err := s.journalGateEventsLocked()
	s.startGateEventWorkerLocked()
	q.mu.Unlock()
	if err != nil {
		return err
	}
	if s.telemetryCtx == nil && s.telemetry != nil {
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.flushGateEvents(writeCtx); err != nil {
			log.Printf("hoopa: Gate event write deferred: %s", store.RedactPrivateURLs(err.Error()))
		}
	}
	return nil
}

func (s *Server) startGateEventReplay() {
	q := &s.gateEvents
	q.mu.Lock()
	defer q.mu.Unlock()
	s.startGateEventWorkerLocked()
}

func (s *Server) startGateEventWorkerLocked() {
	q := &s.gateEvents
	if s.telemetryCtx != nil && s.telemetryCtx.Err() == nil && !q.running {
		q.running = true
		s.telemetryWG.Add(1)
		go s.runGateEventQueue()
	}
}

func (s *Server) journalGateEventsLocked() error {
	q := &s.gateEvents
	if s.state == nil {
		return errors.New("Gate event journal state root is unavailable")
	}
	if !q.loaded {
		f, _, err := s.state.OpenFileVerifiedReadOnly(pendingGateEventsFile)
		if err == nil {
			var previous []tailscale.GateEvent
			decoder := json.NewDecoder(f)
			decoder.UseNumber()
			err = decoder.Decode(&previous)
			f.Close()
			if err != nil {
				return errors.New("could not decode pending Gate events")
			}
			q.pending = append(previous, q.pending...)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		q.loaded = true
	}
	if !q.dirty {
		return nil
	}
	var err error
	if len(q.pending) == 0 {
		err = s.state.RemoveFile(pendingGateEventsFile)
		if errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	} else {
		err = s.state.WriteJSONAtomic(pendingGateEventsFile, q.pending)
	}
	q.dirty = err != nil
	return err
}

func (s *Server) runGateEventQueue() {
	defer s.telemetryWG.Done()
	q := &s.gateEvents
	const retryMin = 250 * time.Millisecond
	delay := retryMin
	for {
		ctx, cancel := context.WithTimeout(s.telemetryCtx, 5*time.Second)
		err := s.flushGateEvents(ctx)
		cancel()
		q.mu.Lock()
		if (err == nil && len(q.pending) == 0) || s.telemetryCtx.Err() != nil {
			q.running = false
			q.mu.Unlock()
			return
		}
		q.mu.Unlock()

		if err == nil {
			delay = retryMin
			continue
		}
		log.Printf("hoopa: Gate event write deferred: %s", store.RedactPrivateURLs(err.Error()))
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
			delay = min(2*delay, 5*time.Second)
		case <-s.telemetryCtx.Done():
			timer.Stop()
			q.mu.Lock()
			q.running = false
			q.mu.Unlock()
			return
		}
	}
}

// flushGateEvents commits the durable queue in submission order. Truncation
// after a commit is safe to retry because each transition has a replay key.
func (s *Server) flushGateEvents(ctx context.Context) error {
	q := &s.gateEvents
	q.flushMu.Lock()
	defer q.flushMu.Unlock()
	for {
		q.mu.Lock()
		err := s.journalGateEventsLocked()
		if err != nil || len(q.pending) == 0 {
			q.mu.Unlock()
			return err
		}
		ev := q.pending[0]
		q.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}

		prepared, err := s.loadOperationalNotifyConfig(ctx)
		if err != nil {
			// Keep local events available when notify.yaml is unavailable.
			log.Printf("hoopa: Gate notification configuration unavailable: %s", store.RedactPrivateURLs(err.Error()))
		}
		if err := s.persistGateEvent(ctx, prepared, ev); err != nil {
			return err
		}
		q.mu.Lock()
		q.pending[0] = tailscale.GateEvent{}
		q.pending = q.pending[1:]
		q.dirty = true
		q.mu.Unlock()
	}
}

func (s *Server) persistGateEvent(ctx context.Context, prepared notify.PreparedNotifyConfig, ev tailscale.GateEvent) error {
	// Replay can follow a config repair or an auth key rotation after the
	// journal was written. Apply all redactions known at delivery time.
	if s.gate != nil {
		ev = tailscale.RedactGateEvent(ev, s.gate.CachedAuthKeySecrets())
	}
	now := ev.OccurredAt.UTC()
	sourceKey := ev.SourceKey
	tx, err := s.telemetry.WriterDB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Gate event transaction: %w", err)
	}
	defer tx.Rollback()
	cleanupKey := "gate_cleanup_failed:" + ev.LeaseName
	if ev.CleanupIdentity == "ephemeral" {
		cleanupKey += ":ephemeral"
	}
	warningKey := "gate_expiring:" + ev.LeaseName
	archivedWarningKey := warningKey + ":rearmed"
	if ev.RearmWarning {
		if err := rearmGateWarning(ctx, tx, warningKey, archivedWarningKey, sourceKey, now); err != nil {
			return err
		}
		return tx.Commit()
	}

	const diagCmd, doctorCmd = "hoopa gate status", "hoopa doctor --tailscale"
	enqueued := false
	resolved := false
	resolve := func(key, eventType string) (bool, error) {
		res, err := notify.ResolveIncidentTx(ctx, tx, notify.ResolveInput{
			IncidentKey:       key,
			SourceKey:         sourceKey + ":resolve:" + eventType,
			ResolvedAt:        now,
			Summary:           ev.Summary,
			Context:           ev.Context,
			DiagnosticCommand: diagCmd,
			DoctorCommand:     doctorCmd,
		})
		if err != nil || res.Replayed || res.EventID == "" {
			return res.Replayed, err
		}
		resolved = true
		deliveries, err := notify.EnqueueRecoveryDeliveriesTx(ctx, tx, res, now)
		enqueued = enqueued || len(deliveries) > 0
		return true, err
	}
	record := notify.ObservationInput{
		IncidentKey:       ev.EventType + ":" + ev.LeaseName,
		EventType:         ev.EventType,
		Severity:          ev.Severity,
		ScopeKind:         "gate",
		ScopeName:         ev.LeaseName,
		SourceKey:         sourceKey,
		ObservedAt:        now,
		Summary:           ev.Summary,
		Context:           ev.Context,
		DiagnosticCommand: diagCmd,
		DoctorCommand:     doctorCmd,
	}
	if ev.EventType == "gate_cleanup_failed" {
		record.IncidentKey = cleanupKey
	}
	var result notify.RecordResult
	switch ev.Transition {
	case notify.TransitionOpened:
		result, err = notify.RecordObservationTx(ctx, tx, record)
	case notify.TransitionRecovered:
		_, err = resolve(record.IncidentKey, ev.EventType)
	default:
		record.IncidentKey += ":" + sourceKey
		result, err = notify.RecordCompletedEventTx(ctx, tx, record)
	}
	if err != nil {
		return fmt.Errorf("record Gate transition: %w", err)
	}
	if result.Replayed || (ev.Transition == notify.TransitionRecovered && !resolved) {
		return nil
	}
	if result.EventID != "" {
		targets := prepared.MatchedTargets(notify.MatchEventInput{
			EventType: result.EventType, Transition: result.Transition,
			Severity: result.Severity, ScopeKind: "gate", ScopeName: ev.LeaseName,
		})
		deliveries, err := notify.EnqueueDeliveriesTx(ctx, tx, result, targets, now)
		if err != nil {
			return fmt.Errorf("enqueue Gate notification: %w", err)
		}
		enqueued = enqueued || len(deliveries) > 0
		switch ev.EventType {
		case "gate_closed", "gate_expired":
			var latestResolved bool
			latestResolved, err = resolve(warningKey, "gate_expiring")
			if err == nil && !latestResolved {
				_, err = resolve(archivedWarningKey, "gate_expiring")
			} else if err == nil {
				err = retireGateWarning(ctx, tx, archivedWarningKey, now)
			}
			if err == nil && ev.Context["cleanup_pending"] != true {
				_, err = resolve(cleanupKey, "gate_cleanup_failed")
			}
		}
		if err != nil {
			return fmt.Errorf("resolve Gate incident or enqueue recovery: %w", err)
		}
	}

	if _, err := meter.BumpCommitSeqTx(ctx, tx, &now, true); err != nil {
		return fmt.Errorf("advance Gate event commit sequence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Gate event: %w", err)
	}
	s.telemetry.MarkDirty()
	s.triggerTelemetryPublish()
	if enqueued {
		s.wakeNotifyDispatcher()
	}
	return nil
}

// A renewed deadline gets its own open incident. Keep the earlier warning
// available for final recovery if the newer deadline closes before warning.
func rearmGateWarning(ctx context.Context, tx *sql.Tx, current, archived, sourceKey string, now time.Time) error {
	at := meter.FormatTimestamp(now)
	var occurrence string
	err := tx.QueryRowContext(ctx, `
		SELECT occurrence_id FROM incidents
		WHERE incident_key = ? AND state = 'open' AND first_seen_at <= ?
		  AND NOT EXISTS (SELECT 1 FROM incident_observations WHERE incident_key = ? AND source_key = ?)
	`, current, at, current, sourceKey).Scan(&occurrence)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := retireGateWarning(ctx, tx, archived, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incident_observations (incident_key, source_key, occurrence_id, observed_at) VALUES (?, ?, ?, ?)
	`, current, sourceKey, occurrence, at); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE incidents SET incident_key = ? WHERE occurrence_id = ?`, archived, occurrence)
	return err
}

func retireGateWarning(ctx context.Context, tx *sql.Tx, key string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE incidents SET state = 'resolved', resolved_at = ?
		WHERE incident_key = ? AND state = 'open'
	`, meter.FormatTimestamp(now), key)
	return err
}
