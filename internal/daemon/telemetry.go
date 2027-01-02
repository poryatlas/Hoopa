package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const telemetryBarrierTimeout = 5 * time.Second

var (
	errMeteringReconfigure = errors.New("metering stream configuration changed")
	errMeteringCoreChanged = errors.New("managed core changed during metering")
)

func (s *Server) telemetryLoop(monitoringEnabled bool) {
	defer s.telemetryWG.Done()
	ctx := s.telemetryCtx
	reconciler := s.meteringReconciler
	const minBackoff = 100 * time.Millisecond
	backoff := minBackoff
	var lastCommitted meteringCheckpoint
	for ctx.Err() == nil {
		runtime, err := core.ReadRuntime(s.state)
		if err == nil && runtime == nil {
			s.collectorInterrupted.Store(true)
			backoff = minBackoff
			s.waitForMetering(ctx, time.Second)
			continue
		}
		if err == nil {
			var cfg store.Config
			check, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
			cfg, err = s.loadEffectiveConfigReadOnly(check)
			if err == nil && cfg.EffectiveMetering().Enabled != monitoringEnabled {
				// Keep offline coverage in step with a metering enable/disable
				// reload even when no live query runs the config barrier.
				cfg, err = s.syncMonitoringConfigBarrier(check)
				if err == nil {
					monitoringEnabled = cfg.EffectiveMetering().Enabled
				}
			}
			cancel()
			if err == nil && !cfg.EffectiveMetering().Enabled {
				reconciler.MarkControllerUnreachable()
				s.collectorInterrupted.Store(true)
				backoff = minBackoff
				s.waitForMetering(ctx, time.Second)
				continue
			}
			if err == nil {
				err = s.collectConnections(ctx, reconciler, runtime, cfg.EffectiveMetering(), &lastCommitted)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errMeteringReconfigure) {
			backoff = minBackoff
			continue
		}
		if !s.collectorInterrupted.Swap(true) {
			backoff = minBackoff
		}
		if errors.Is(err, core.ErrInvalidConnectionsSample) {
			reconciler.MarkInvalidSample()
		} else {
			reconciler.MarkControllerUnreachable()
		}
		s.waitForMetering(ctx, backoff)
		backoff = min(2*backoff, 2*time.Second)
	}
}

func (s *Server) waitForMetering(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-s.collectorWake:
	case <-timer.C:
	}
}

// importPendingMeteringStopsLocked requires the telemetry barrier so stops
// are replayed before the collector can advance or replace a segment.
func (s *Server) importPendingMeteringStopsLocked(ctx context.Context) error {
	closed, err := meter.ImportPendingStops(ctx, s.state, s.telemetry)
	if closed > 0 {
		s.collectorInterrupted.Store(true)
	}
	return err
}

type meteringCheckpoint struct {
	core route.CoreIdentity
	seq  int64
}

func (s *Server) collectConnections(ctx context.Context, reconciler *meter.Reconciler, runtime *core.CoreRuntimeState, cfg store.EffectiveMeteringConfig, lastCommitted *meteringCheckpoint) error {
	fd, err := platform.OpenProcessHandle(runtime.ProcessIdentity)
	if err != nil {
		// A stale record is an unexpected loss. Keep the segment so a replacement
		// sample can disclose the unverified tail.
		return err
	}
	_ = fd.Close()
	client, err := s.controller(runtime)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	interval := time.Duration(cfg.SampleIntervalMS) * time.Millisecond
	commitSample := func(ctx context.Context, pin meteringPublication, sample core.ValidatedConnectionsSample) (int64, error) {
		var before int64
		if lastCommitted.core == runtime.CoreIdentity {
			before = lastCommitted.seq
		}
		seq, err := s.commitConnectionsSample(ctx, reconciler, runtime, cfg, pin, before, sample)
		if err != nil {
			return 0, err
		}
		// A sample from the previous publication can omit connections that
		// survived the change. Keep the boundary until a fresh sample commits
		// under the publication pinned for its stream or request.
		if seq == pin.seq {
			*lastCommitted = meteringCheckpoint{core: runtime.CoreIdentity, seq: seq}
		}
		return seq, nil
	}
	pin, err := s.pinMeteringPublication(ctx)
	if err != nil {
		return err
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	idleTimeout := max(2*interval, 5*time.Second)
	watchdog := time.AfterFunc(5*time.Second+idleTimeout, cancel)
	defer watchdog.Stop()
	err = client.StreamConnections(streamCtx, cfg.SampleIntervalMS, func(sample core.ValidatedConnectionsSample) error {
		watchdog.Reset(idleTimeout)
		seq, err := commitSample(streamCtx, pin, sample)
		if err != nil {
			return err
		}
		if seq != pin.seq {
			// Start a fresh stream after a publication before trusting queued frames.
			return errMeteringReconfigure
		}
		return nil
	})
	watchdog.Stop()
	if !errors.Is(err, core.ErrConnectionsWSUnavailable) {
		return err
	}

	for {
		pin, err := s.pinMeteringPublication(ctx)
		if err != nil {
			return err
		}
		sampleCtx, stop := context.WithTimeout(ctx, telemetryBarrierTimeout)
		current, err := s.loadEffectiveConfigReadOnly(sampleCtx)
		if err == nil {
			if meteringStreamChanged(cfg, current) {
				err = errMeteringReconfigure
			} else {
				var sample core.ValidatedConnectionsSample
				sample, err = client.RawConnections(sampleCtx)
				if err == nil {
					_, err = commitSample(sampleCtx, pin, sample)
				}
			}
		}
		stop()
		if err != nil {
			return err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func meteringStreamChanged(cfg store.EffectiveMeteringConfig, current store.Config) bool {
	next := current.EffectiveMetering()
	return !next.Enabled || next.SampleIntervalMS != cfg.SampleIntervalMS
}

type meteringSubscription struct {
	name, registrationID string
}

type meteringPublication struct {
	seq          int64
	epoch        uint64
	active       *store.RuntimeState
	known        bool
	nodes        map[string]meteringSubscription
	routesByPort map[uint16]string
}

func (s *Server) pinMeteringPublication(ctx context.Context) (meteringPublication, error) {
	ctx, cancel := context.WithTimeout(ctx, telemetryBarrierTimeout)
	defer cancel()
	if err := s.enterTelemetryBarrier(ctx); err != nil {
		return meteringPublication{}, err
	}
	defer s.leaveTelemetryBarrier()
	pin := meteringPublication{epoch: s.coreMutationEpoch.Load(), active: s.publishedRuntime.Load()}
	if pin.epoch%2 != 0 || pin.active == nil || pin.active.CoreHealth == "isolated" ||
		s.w2DirSyncPendingTxID.Load() != nil || s.unreconciledCoreDrift.Load() {
		return pin, errMeteringCoreChanged
	}
	if err := s.checkMeteringIsolation(); err != nil {
		return pin, err
	}
	if err := s.importPendingMeteringStopsLocked(ctx); err != nil {
		return pin, err
	}
	_, seq, err := meter.ImportPendingProvenance(ctx, s.telemetry)
	if err != nil {
		return pin, err
	}
	pin.seq = seq
	if seq != 0 {
		var known bool
		var snapshotID, provenanceID, subscriptionsJSON string
		err := s.telemetry.WriterDB().QueryRowContext(ctx, `
			SELECT snapshot_id, provenance_id, provenance_known, subscriptions_json
			FROM publication_provenance WHERE publication_seq = ?
		`, seq).Scan(&snapshotID, &provenanceID, &known, &subscriptionsJSON)
		if err != nil {
			return pin, err
		}
		pin.known = known && snapshotID == pin.active.ActiveSnapshotID && provenanceID == pin.active.ActiveProvenanceID
		if pin.known {
			var subscriptions []store.ProvenanceSubscription
			if err := json.Unmarshal([]byte(subscriptionsJSON), &subscriptions); err != nil {
				return pin, err
			}
			pin.nodes = meteringNodes(subscriptions)
		}
	}
	pin.routesByPort = make(map[uint16]string, len(pin.active.Routes))
	for name, active := range pin.active.Routes {
		if active.Type == string(route.External) || active.ListenPort == 0 {
			continue
		}
		if _, ambiguous := pin.routesByPort[active.ListenPort]; ambiguous {
			pin.routesByPort[active.ListenPort] = ""
		} else {
			pin.routesByPort[active.ListenPort] = name
		}
	}
	if pin.epoch != s.coreMutationEpoch.Load() || pin.active != s.publishedRuntime.Load() {
		return pin, errMeteringCoreChanged
	}
	return pin, nil
}

func meteringNodes(subscriptions []store.ProvenanceSubscription) map[string]meteringSubscription {
	nodes := make(map[string]meteringSubscription)
	for _, sub := range subscriptions {
		if sub.Name == "" || sub.RegistrationID == "" {
			continue
		}
		key := meteringSubscription{sub.Name, sub.RegistrationID}
		for _, name := range sub.AllNodes {
			if previous, exists := nodes[name]; exists && previous != key {
				nodes[name] = meteringSubscription{}
			} else {
				nodes[name] = key
			}
		}
	}
	return nodes
}

func (s *Server) checkMeteringIsolation() error {
	tx, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return err
	}
	if tx != nil && tx.State == "isolation_unverified" {
		return errMeteringCoreChanged
	}
	return nil
}

func (s *Server) commitConnectionsSample(parentCtx context.Context, reconciler *meter.Reconciler, runtime *core.CoreRuntimeState, cfg store.EffectiveMeteringConfig, pin meteringPublication, before int64, sample core.ValidatedConnectionsSample) (int64, error) {
	observedAt := time.Now().UTC()
	ctx, cancel := context.WithTimeout(parentCtx, telemetryBarrierTimeout)
	defer cancel()
	current, err := s.loadEffectiveConfigReadOnly(ctx)
	if err != nil {
		return 0, err
	}
	if meteringStreamChanged(cfg, current) {
		reconciler.MarkControllerUnreachable()
		s.collectorInterrupted.Store(true)
		return 0, errMeteringReconfigure
	}

	refreshCfg := current.EffectiveHealth().Refresh
	input := meter.TickInput{
		Core:       meter.CoreIdentity{BootID: runtime.BootToken(), PID: runtime.PID, Starttime: runtime.StartToken(), CoreStartedAt: runtime.StartedAt},
		ObservedAt: observedAt, UploadTotal: sample.UploadTotal, DownloadTotal: sample.DownloadTotal,
		Connections:        make([]meter.ObservedConnection, 0, len(sample.Connections)),
		PrevPublicationSeq: before, PubSeqBefore: pin.seq,
		ProvenanceKnown: pin.known, MeteringCfg: current.EffectiveMetering(),
		HealthRefreshConfig: &refreshCfg, IncidentSink: s.incidentSink(),
	}
	var ringConns []meter.ObservedConnection
	resolveCtx, stopResolve := context.WithTimeout(ctx, 250*time.Millisecond)
	for _, connection := range sample.Connections {
		obs := pin.attributeConnection(resolveCtx, connection)
		if obs.TrafficClass == "ring" {
			ringConns = append(ringConns, obs)
			continue
		}
		input.Connections = append(input.Connections, obs)
	}
	stopResolve()

	// Subtract cumulative Ring traffic observed through hoopa-ring-default from
	// Mihomo core totals BEFORE RecordTickAggregatesTx so Ring bytes never
	// enter usage_hourly/usage_daily/usage_pool_*, core_unattributed_*, or
	// markQuotaCoverageTx (incomplete_coverage).
	ringExclNext, adjUp, adjDown := s.prepareRingMeterExclusion(runtime.ProcessIdentity, sample.UploadTotal, sample.DownloadTotal, ringConns)
	input.UploadTotal, input.DownloadTotal = adjUp, adjDown

	if err := s.enterTelemetryBarrier(ctx); err != nil {
		return 0, err
	}
	barrierHeld := true
	defer func() {
		if barrierHeld {
			s.leaveTelemetryBarrier()
		}
	}()
	if err := s.importPendingMeteringStopsLocked(ctx); err != nil {
		return 0, err
	}
	_, input.PubSeqAfter, err = meter.ImportPendingProvenance(ctx, s.telemetry)
	if err != nil {
		return 0, err
	}
	epoch := s.coreMutationEpoch.Load()
	active := s.publishedRuntime.Load()
	latest, err := core.ReadRuntime(s.state)
	if err != nil {
		return 0, err
	}
	if err := s.checkMeteringIsolation(); err != nil {
		return 0, err
	}
	if latest == nil || latest.ProcessIdentity != runtime.ProcessIdentity ||
		active == nil || active.CoreHealth == "isolated" ||
		epoch%2 != 0 || epoch != s.coreMutationEpoch.Load() || active != s.publishedRuntime.Load() ||
		s.w2DirSyncPendingTxID.Load() != nil || s.unreconciledCoreDrift.Load() {
		return 0, errMeteringCoreChanged
	}
	if input.PubSeqAfter == pin.seq && (active != pin.active || epoch != pin.epoch) {
		return 0, errMeteringCoreChanged
	}
	input.PublicationSeq = input.PubSeqAfter
	input.DeferPubBoundary = input.PublicationSeq != pin.seq
	if before == 0 && input.DeferPubBoundary && pin.seq > 0 {
		// The first frame of a segment can already be a closing frame.
		// Seed it from the capture pin only if SQLite has no same-core
		// publication checkpoint to resume.
		var checkpointed bool
		err := s.telemetry.WriterDB().QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM metering_segments
				WHERE end_reason = '' AND boot_id = ? AND pid = ? AND starttime = ?
					AND last_committed_pub_seq > 0
			)
		`, runtime.BootToken(), runtime.PID, runtime.StartToken()).Scan(&checkpointed)
		if err != nil {
			return 0, err
		}
		if !checkpointed {
			input.PrevPublicationSeq = pin.seq
		}
	}
	if err := reconciler.IngestTick(ctx, input); err != nil {
		return 0, err
	}
	s.commitRingMeterExclusion(ringExclNext)
	s.observeRingOutboundCounters(s.ringCounterInstance(runtime), pin.active, ringExclNext)
	s.collectorInterrupted.Store(false)
	s.leaveTelemetryBarrier()
	barrierHeld = false
	cancel()
	gCtx, gCancel := s.guardrailContext()
	s.evaluateGuardrailsAfterTick(gCtx, current, input)
	gCancel()
	return input.PubSeqAfter, nil
}

func (pin meteringPublication) attributeConnection(ctx context.Context, c core.ValidatedConnection) meter.ObservedConnection {
	meta := c.Metadata
	out := meter.ObservedConnection{
		ConnID: c.ID, ConnStart: c.Start, Upload: c.Upload, Download: c.Download,
		RouteName:   pin.routesByPort[uint16(meta.InboundPort)],
		PoolName:    extractTargetPool(c.Chains),
		ProcessName: meta.Process, Domain: meta.Host, TrafficClass: "unattributed",
	}
	if name, ok := strings.CutPrefix(meta.InboundName, "hoopa-in::"); ok {
		if active, found := pin.active.Routes[name]; found && active.Type != string(route.External) {
			out.RouteName = name
		}
	}
	if out.ProcessName == "" {
		out.ProcessName = meteringProcess(ctx, meta)
	}
	if containsString(c.Chains, store.RingProxy) {
		out.TrafficClass, out.NodeName = "ring", store.RingProxy
		return out
	}
	if containsString(c.Chains, "DIRECT") {
		out.TrafficClass, out.NodeName = "direct", "DIRECT"
		return out
	}
	for _, node := range c.Chains {
		if sub := pin.nodes[node]; sub.registrationID != "" {
			out.TrafficClass, out.NodeName = "proxied", node
			out.SubscriptionName, out.RegistrationID = sub.name, sub.registrationID
			break
		}
	}
	return out
}

type ringConnKey struct{ id, start string }

type ringConnBytes struct{ up, down uint64 }

type ringMeterExclusion struct {
	initialized   bool
	core          platform.ProcessIdentity
	excludedUp    uint64
	excludedDown  uint64
	prevSampleUp  uint64
	prevSampleDn  uint64
	prevAdjUp     uint64
	prevAdjDn     uint64
	live          map[ringConnKey]ringConnBytes
	byRoute       map[string]ringConnBytes
	totalSessions uint64
}

func (s *Server) prepareRingMeterExclusion(coreID platform.ProcessIdentity, sampleUp, sampleDown uint64, ringConns []meter.ObservedConnection) (ringMeterExclusion, uint64, uint64) {
	s.ringMeterExclMu.Lock()
	cur := s.ringMeterExcl
	s.ringMeterExclMu.Unlock()

	if !cur.initialized || cur.core != coreID {
		cur = ringMeterExclusion{
			initialized: true,
			core:        coreID,
			live:        make(map[ringConnKey]ringConnBytes),
			byRoute:     make(map[string]ringConnBytes),
		}
	}
	next := ringMeterExclusion{
		initialized:  true,
		core:         coreID,
		excludedUp:   cur.excludedUp,
		excludedDown: cur.excludedDown,
		prevSampleUp: sampleUp,
		prevSampleDn: sampleDown,
		live:         make(map[ringConnKey]ringConnBytes, len(ringConns)),
		byRoute: func() map[string]ringConnBytes {
			if cur.byRoute == nil {
				return nil
			}
			out := make(map[string]ringConnBytes, len(cur.byRoute))
			for k, v := range cur.byRoute {
				out[k] = v
			}
			return out
		}(),
		totalSessions: cur.totalSessions,
	}
	if next.byRoute == nil {
		next.byRoute = make(map[string]ringConnBytes)
	}

	var deltaUp, deltaDown uint64
	for _, rc := range ringConns {
		key := ringConnKey{id: rc.ConnID, start: rc.ConnStart}
		prev, existed := cur.live[key]
		if !existed {
			next.totalSessions++
		}
		var du, dd uint64
		if rc.Upload > prev.up {
			du = rc.Upload - prev.up
		}
		if rc.Download > prev.down {
			dd = rc.Download - prev.down
		}
		next.live[key] = ringConnBytes{up: max(rc.Upload, prev.up), down: max(rc.Download, prev.down)}
		deltaUp += du
		deltaDown += dd
		routeAlias := rc.RouteName
		if routeAlias == "" {
			routeAlias = store.RingProxy
		}
		rb := next.byRoute[routeAlias]
		rb.up += du
		rb.down += dd
		next.byRoute[routeAlias] = rb
	}

	next.excludedUp += deltaUp
	next.excludedDown += deltaDown

	adjUp := uint64(0)
	if sampleUp > next.excludedUp {
		adjUp = sampleUp - next.excludedUp
	}
	if cur.prevAdjUp > 0 && adjUp < cur.prevAdjUp && sampleUp >= cur.prevSampleUp {
		// Guard against Mihomo per-connection snapshot skew ahead of global totals.
		adjUp = cur.prevAdjUp
		if sampleUp >= adjUp {
			next.excludedUp = sampleUp - adjUp
		}
	}
	adjDown := uint64(0)
	if sampleDown > next.excludedDown {
		adjDown = sampleDown - next.excludedDown
	}
	if cur.prevAdjDn > 0 && adjDown < cur.prevAdjDn && sampleDown >= cur.prevSampleDn {
		adjDown = cur.prevAdjDn
		if sampleDown >= adjDown {
			next.excludedDown = sampleDown - adjDown
		}
	}
	next.prevAdjUp = adjUp
	next.prevAdjDn = adjDown
	return next, adjUp, adjDown
}

func (s *Server) commitRingMeterExclusion(next ringMeterExclusion) {
	s.ringMeterExclMu.Lock()
	s.ringMeterExcl = next
	s.ringMeterExclMu.Unlock()
}

func (s *Server) ringCounterInstance(runtime *core.CoreRuntimeState) string {
	s.ringCounterMu.Lock()
	mgr := s.ring
	s.ringCounterMu.Unlock()
	if mgr != nil {
		if id := mgr.Snapshot().InstanceID; id != "" {
			return id
		}
	}
	if runtime != nil {
		return fmt.Sprintf("core:%s:%d:%d", runtime.BootToken(), runtime.PID, runtime.StartToken())
	}
	return "ring-local"
}

func (s *Server) observeRingCountersUpdate(instance string, mutate func(state map[meter.RingCounterKey]meter.RingCounts)) map[meter.RingCounterKey]meter.RingCounts {
	if instance == "" {
		return nil
	}
	s.ringCounterMu.Lock()
	defer s.ringCounterMu.Unlock()
	if s.ringCounterInst != instance || s.ringCounterState == nil {
		s.ringCounterInst = instance
		s.ringCounterSeq = 0
		s.ringCounterState = make(map[meter.RingCounterKey]meter.RingCounts)
		s.ringCounterTotals = make(map[meter.RingCounterKey]meter.RingCounts)
	}
	mutate(s.ringCounterState)
	s.ringCounterSeq++
	deltas := s.ringCounters.Observe(instance, s.ringCounterSeq, s.ringCounterState)
	for k, d := range deltas {
		cur := s.ringCounterTotals[k]
		cur.Bytes += d.Bytes
		cur.Packets += d.Packets
		cur.Sessions += d.Sessions
		s.ringCounterTotals[k] = cur
	}
	return deltas
}

func (s *Server) observeRingOutboundCounters(instance string, active *store.RuntimeState, excl ringMeterExclusion) {
	s.observeRingCountersUpdate(instance, func(state map[meter.RingCounterKey]meter.RingCounts) {
		state[meter.RingCounterKey{Scope: "outbound", Alias: store.RingProxy, Direction: "tx"}] = meter.RingCounts{Bytes: excl.excludedUp, Sessions: excl.totalSessions}
		state[meter.RingCounterKey{Scope: "outbound", Alias: store.RingProxy, Direction: "rx"}] = meter.RingCounts{Bytes: excl.excludedDown, Sessions: excl.totalSessions}
		if active != nil {
			for routeName := range active.Routes {
				rb := excl.byRoute[routeName]
				state[meter.RingCounterKey{Scope: "outbound", Alias: routeName, Direction: "tx"}] = meter.RingCounts{Bytes: rb.up}
				state[meter.RingCounterKey{Scope: "outbound", Alias: routeName, Direction: "rx"}] = meter.RingCounts{Bytes: rb.down}
			}
		}
		for routeName, rb := range excl.byRoute {
			state[meter.RingCounterKey{Scope: "outbound", Alias: routeName, Direction: "tx"}] = meter.RingCounts{Bytes: rb.up}
			state[meter.RingCounterKey{Scope: "outbound", Alias: routeName, Direction: "rx"}] = meter.RingCounts{Bytes: rb.down}
		}
	})
}

func (s *Server) observeRingGateCounters(instance string, gate ring.GateDTO) {
	if instance == "" || gate.LeaseID == "" {
		return
	}
	s.observeRingCountersUpdate(instance, func(state map[meter.RingCounterKey]meter.RingCounts) {
		txKey := meter.RingCounterKey{Scope: "gate", Alias: gate.Name, Session: gate.LeaseID, Direction: "tx"}
		rxKey := meter.RingCounterKey{Scope: "gate", Alias: gate.Name, Session: gate.LeaseID, Direction: "rx"}
		state[txKey] = meter.RingCounts{Bytes: gate.Counts.AppTXBytes, Sessions: gate.Counts.Allowed}
		state[rxKey] = meter.RingCounts{Bytes: gate.Counts.AppRXBytes, Sessions: gate.Counts.Allowed}
	})
}

func (s *Server) observeRingRelayCounters(instance string, relay *ring.RelayStatusDTO) {
	if instance == "" || relay == nil {
		return
	}
	s.observeRingCountersUpdate(instance, func(state map[meter.RingCounterKey]meter.RingCounts) {
		txKey := meter.RingCounterKey{Scope: "relay", Alias: "relay", Direction: "tx"}
		cur := state[txKey]
		if relay.OverlayBytesTXDelta != nil {
			cur.Bytes += *relay.OverlayBytesTXDelta
		}
		if relay.PacketsTXDelta != nil {
			cur.Packets += *relay.PacketsTXDelta
		}
		if relay.ActiveCount != nil {
			cur.Sessions += *relay.ActiveCount
		}
		state[txKey] = cur
		if dd := relay.DirectionalDeltas; dd != nil {
			abKey := meter.RingCounterKey{Scope: "relay", Alias: "relay", Direction: "a_to_b"}
			ab := state[abKey]
			if dd.ClientAToBOverlayBytesTXDelta != nil {
				ab.Bytes += *dd.ClientAToBOverlayBytesTXDelta
			}
			if dd.ClientAToBPacketsTXDelta != nil {
				ab.Packets += *dd.ClientAToBPacketsTXDelta
			}
			state[abKey] = ab
			baKey := meter.RingCounterKey{Scope: "relay", Alias: "relay", Direction: "b_to_a"}
			ba := state[baKey]
			if dd.ClientBToAOverlayBytesTXDelta != nil {
				ba.Bytes += *dd.ClientBToAOverlayBytesTXDelta
			}
			if dd.ClientBToAPacketsTXDelta != nil {
				ba.Packets += *dd.ClientBToAPacketsTXDelta
			}
			state[baKey] = ba
		}
	})
}

func (s *Server) ringCounterSnapshot() map[meter.RingCounterKey]meter.RingCounts {
	s.ringCounterMu.Lock()
	defer s.ringCounterMu.Unlock()
	return cloneRingCounterTotals(s.ringCounterTotals)
}

func extractExplicitPool(chains []string) string {
	for _, hop := range chains {
		if name, ok := strings.CutPrefix(hop, "hoopa-pool::"); ok && name != "" {
			return name
		}
	}
	return ""
}

func extractTargetPool(chains []string) string {
	if containsString(chains, "DIRECT") {
		return "DIRECT"
	}
	if pool := extractExplicitPool(chains); pool != "" {
		return pool
	}
	for _, hop := range chains {
		if name, ok := strings.CutPrefix(hop, "hoopa-route::"); ok && name != "" {
			return name
		}
	}
	return ""
}

func meteringProcess(ctx context.Context, meta core.RawConnectionMetadata) string {
	if ctx.Err() != nil || meta.Network != "tcp" || meta.SourcePort == 0 || meta.InboundPort == 0 {
		return "unknown"
	}
	source, _ := netip.ParseAddr(meta.SourceIP)
	inbound, _ := netip.ParseAddr(meta.InboundIP)
	if !source.Unmap().IsLoopback() || !inbound.Unmap().IsLoopback() {
		return "unknown"
	}
	return platform.ResolveLoopbackTCPProcess(ctx,
		netip.AddrPortFrom(source, uint16(meta.SourcePort)), netip.AddrPortFrom(inbound, uint16(meta.InboundPort)))
}

func (s *Server) syncRouteInventoryBarrier(ctx context.Context) error {
	if err := s.enterTelemetryBarrier(ctx); err != nil {
		return err
	}
	defer s.leaveTelemetryBarrier()
	retriedStale := false
	for runtimeChanges := 0; runtimeChanges < 2; {
		epoch, active := s.coreMutationEpoch.Load(), s.publishedRuntime.Load()
		capturedAt := time.Now().UTC()
		runtime, err := core.ReadRuntime(s.state)
		if err != nil {
			return err
		}
		inventory, err := s.readRouteInventory(ctx, active, runtime)
		if epoch != s.coreMutationEpoch.Load() || active != s.publishedRuntime.Load() {
			runtimeChanges++
			continue
		}
		if err != nil {
			return err
		}
		if s.opts.afterRouteInventoryRead != nil {
			s.opts.afterRouteInventoryRead(ctx)
		}
		stale, err := s.syncCapturedRouteInventory(ctx, inventory, capturedAt)
		if err != nil {
			return err
		}
		// Refresh again if the SQLite write overlapped a publication.
		if epoch == s.coreMutationEpoch.Load() && active == s.publishedRuntime.Load() {
			if stale && !retriedStale {
				retriedStale = true
				continue
			}
			// If the retry is also stale, keep the newer committed inventory.
			return nil
		}
		runtimeChanges++
	}
	return errMeteringCoreChanged
}

func (s *Server) syncCapturedRouteInventory(ctx context.Context, inventory []meter.RouteInventoryEntry, capturedAt time.Time) (stale bool, err error) {
	s.outageCommitMu.Lock()
	defer s.outageCommitMu.Unlock()
	// The snapshot replaces the whole table. Retry the capture if a newer
	// outage observation committed while the inventory was being read.
	err = s.telemetry.WriterDB().QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM route_inventory_snapshot WHERE updated_at > ?)
	`, meter.FormatTimestamp(capturedAt)).Scan(&stale)
	if err != nil || stale {
		return stale, err
	}
	return false, meter.SyncRouteInventorySnapshot(ctx, s.telemetry, inventory, capturedAt)
}

func (s *Server) readRouteInventory(ctx context.Context, active *store.RuntimeState, runtime *core.CoreRuntimeState) ([]meter.RouteInventoryEntry, error) {
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return nil, err
	}
	desired, readErr := route.LoadRoutes(lock)
	if err := errors.Join(readErr, lock.Close()); err != nil {
		return nil, err
	}
	tx, err := store.ReadApplyTransaction(s.state)
	if err != nil {
		return nil, err
	}

	entries := make(map[string]meter.RouteInventoryEntry, len(desired.Routes))
	declared := make(map[string]bool, len(desired.Routes))
	for _, r := range desired.Routes {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		entry := meter.RouteInventoryEntry{RouteName: r.Name, RouteType: string(r.Type), Status: "unpublished", Reason: "unpublished"}
		if r.Type == route.External {
			entry.Status, entry.Reason = "external", "external_route"
		}
		declared[r.Name] = true
		entries[r.Name] = entry
	}
	if active != nil {
		coreReason, err := routeInventoryCoreReason(active.CoreHealth, runtime)
		if err != nil {
			return nil, err
		}
		var taints []string
		var taintErr error
		if coreReason == "" {
			taints, taintErr = s.taintedGroups(runtime)
		}
		snapshotRoutes := make(map[string]store.SnapshotRoute)
		if active.ActiveSnapshotID != "" && coreReason == "" {
			bundle, err := store.ReadSnapshot(s.state, active.ActiveSnapshotID)
			if err != nil {
				return nil, err
			}
			for _, r := range bundle.Manifest.Routes {
				snapshotRoutes[r.Name] = r
			}
		}
		for name, r := range active.Routes {
			status, reason := r.Status, r.Reason
			group := snapshotRoutes[name].GroupName
			switch {
			case !declared[name]:
				status, reason = "unavailable", "removed"
			case r.Type == string(route.External):
				status, reason = "external", "external_route"
			case coreReason != "":
				status, reason = "unavailable", coreReason
			case snapshotRoutes[name].EmptyRejected:
				status, reason = "unavailable", "empty_rejected"
			case taintErr != nil || containsString(taints, group):
				status, reason = "unavailable", "selector_write_unconfirmed"
			case status == "available":
				owned, err := ownsListener(ctx, runtime, store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort})
				switch {
				case err != nil:
					status, reason = "unavailable", "identity_unverified"
				case !owned:
					status, reason = "unavailable", "listener_missing"
				}
			}
			entries[name] = meter.RouteInventoryEntry{RouteName: name, RouteType: r.Type, Status: status, Reason: reason}
		}
	}
	if tx != nil {
		reason := "changing"
		if tx.State == "isolation_unverified" {
			reason = "isolated"
		}
		for _, name := range tx.AffectedRoutes {
			if entry, ok := entries[name]; ok && entry.Reason != "removed" && entry.RouteType != string(route.External) {
				entry.Status, entry.Reason = "unavailable", reason
				entries[name] = entry
			}
		}
	}
	inventory := make([]meter.RouteInventoryEntry, 0, len(entries))
	for _, entry := range entries {
		inventory = append(inventory, entry)
	}
	return inventory, nil
}

func routeInventoryCoreReason(health string, runtime *core.CoreRuntimeState) (string, error) {
	switch health {
	case "stopped":
		return "core_stopped", nil
	case "isolated":
		return "isolated", nil
	}
	if runtime == nil {
		return "core_stopped", nil
	}
	fd, err := platform.OpenProcessHandle(runtime.ProcessIdentity)
	if err == nil {
		fd.Close()
		return "", nil
	}
	if !core.IsStaleProcess(err) {
		return "", err
	}
	if errors.Is(err, platform.ErrProcessIdentity) {
		// A launcher or another executable in the same process can fail full
		// verification while the recorded core PID is still alive.
		alive, err := platform.TaintAlive(runtime.CoreIdentity)
		if err != nil {
			return "", err
		}
		if alive {
			return "identity_unverified", nil
		}
	}
	return "core_stopped", nil
}
