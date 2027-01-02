package daemon

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type ringDERPSample struct {
	ms         float64
	observedAt time.Time
}

type ringPeerIPRef struct {
	stableID string
	alias    string
}

func (s *Server) ensureRingDiagnostics() (*RingProbeBudget, *doctor.IncidentTracker) {
	s.ringDiagMu.Lock()
	defer s.ringDiagMu.Unlock()
	if s.ringProbeBudget == nil {
		s.ringProbeBudget = NewRingProbeBudget(RingProbeBudgetOptions{
			ReserveCoreL6: s.reserveCoreL6Slot,
		})
	}
	if s.ringIncidents == nil {
		s.ringIncidents = doctor.NewIncidentTracker(time.Now().UTC())
	}
	return s.ringProbeBudget, s.ringIncidents
}

func (s *Server) recordRingNetcheck(rep wire.NetcheckResponse) {
	s.ringDiagMu.Lock()
	defer s.ringDiagMu.Unlock()
	s.ringNetchecks = append(s.ringNetchecks, rep)
	if len(s.ringNetchecks) > 16 {
		s.ringNetchecks = s.ringNetchecks[len(s.ringNetchecks)-16:]
	}
	if rep.ObservationGeneration == 0 || rep.Freshness != "fresh" {
		return
	}
	obsAt := time.Now().UTC()
	if rep.ObservedAtUnixMS != nil && *rep.ObservedAtUnixMS > 0 {
		obsAt = time.UnixMilli(int64(*rep.ObservedAtUnixMS)).UTC()
	}
	if s.ringDERPHistory == nil {
		s.ringDERPHistory = make(map[uint64]map[uint16][]ringDERPSample)
	}
	// Bound stored generations to avoid unbounded growth.
	if _, exists := s.ringDERPHistory[rep.ObservationGeneration]; !exists && len(s.ringDERPHistory) >= 4 {
		var oldest uint64
		for g := range s.ringDERPHistory {
			if oldest == 0 || g < oldest {
				oldest = g
			}
		}
		delete(s.ringDERPHistory, oldest)
	}
	byRegion := s.ringDERPHistory[rep.ObservationGeneration]
	if byRegion == nil {
		byRegion = make(map[uint16][]ringDERPSample)
		s.ringDERPHistory[rep.ObservationGeneration] = byRegion
	}
	for _, reg := range rep.DERPRegions {
		if reg.ID == 0 || reg.LatencyMS == nil || *reg.LatencyMS <= 0 {
			continue
		}
		list := append(byRegion[reg.ID], ringDERPSample{ms: *reg.LatencyMS, observedAt: obsAt})
		if len(list) > 20 {
			list = list[len(list)-20:]
		}
		byRegion[reg.ID] = list
	}
}

func (s *Server) derpRegionSlowSamples(obsGen uint64) []doctor.DERPRegionSlowSample {
	s.ringDiagMu.Lock()
	defer s.ringDiagMu.Unlock()
	if len(s.ringDERPHistory) == 0 {
		return nil
	}
	var out []doctor.DERPRegionSlowSample
	for gen, byRegion := range s.ringDERPHistory {
		if obsGen > 0 && gen != obsGen {
			continue
		}
		for regionID, list := range byRegion {
			if len(list) < 6 {
				continue
			}
			// Compare the latest observation against the recent-minimum baseline
			// established by preceding samples in the same generation.
			prior := list[:len(list)-1]
			latest := list[len(list)-1]
			baseMin := prior[0].ms
			for _, p := range prior[1:] {
				if p.ms < baseMin {
					baseMin = p.ms
				}
			}
			out = append(out, doctor.DERPRegionSlowSample{
				RegionID:              regionID,
				ObservationGeneration: gen,
				BaselineSamples:       len(prior),
				BaselineMS:            baseMin,
				CurrentMS:             latest.ms,
				ObservedAt:            latest.observedAt,
			})
		}
	}
	return out
}

func (s *Server) recordRingPolicyDenial(authGen uint64, code, peerAlias string, port uint16) {
	if authGen == 0 || code == "" {
		return
	}
	s.ringDiagMu.Lock()
	s.ringLastPolicyDenial = &doctor.PolicyDenialEvidence{
		AuthGeneration: authGen,
		Code:           code,
		PeerAlias:      peerAlias,
		Port:           port,
	}
	s.ringDiagMu.Unlock()
}

func (s *Server) recordRingACLReject(peerAlias string, port uint16, source string) {
	if source == "" {
		source = "tsmp"
	}
	s.ringDiagMu.Lock()
	s.ringLastACLReject = &doctor.ACLRejectEvidence{
		ExplicitMatch: true,
		PeerAlias:     peerAlias,
		Port:          port,
		Source:        source,
	}
	s.ringDiagMu.Unlock()
}

func (s *Server) recordRingPeerIP(rawIP, stableID, alias string) {
	if stableID == "" {
		return
	}
	ip, ok := parseCanonicalPeerIP(rawIP)
	if !ok {
		return
	}
	s.ringDiagMu.Lock()
	if s.ringPeerIPs == nil {
		s.ringPeerIPs = make(map[string]ringPeerIPRef)
	}
	if len(s.ringPeerIPs) >= 512 {
		clear(s.ringPeerIPs)
	}
	s.ringPeerIPs[ip] = ringPeerIPRef{stableID: stableID, alias: alias}
	s.ringDiagMu.Unlock()
}

func parseCanonicalPeerIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		return "", false
	}
	return addr.String(), true
}

func (s *Server) recentRingNetchecks() []wire.NetcheckResponse {
	s.ringDiagMu.Lock()
	defer s.ringDiagMu.Unlock()
	if s.ringNetchecks == nil {
		return nil
	}
	out := make([]wire.NetcheckResponse, len(s.ringNetchecks))
	copy(out, s.ringNetchecks)
	return out
}

func (s *Server) ringDiagnosticPermissionInput(ctx context.Context, now time.Time) doctor.DiagnosticPermissionInput {
	if s.ring == nil {
		return doctor.DiagnosticPermissionInput{
			AuthUnavailable:    true,
			IdentityUnverified: true,
			PluginReady:        false,
		}
	}
	a := s.ring.Snapshot()
	cfg := s.ring.ActiveConfig(ctx)
	hasWin, inWin := s.ring.ScheduleWindowState(ctx, now)
	clockBad := s.ring.ClockUntrusted()
	if a.Phase == "ready" && a.Effective.Outbound && (!a.Diagnostics.Explicit || s.ring.RemainingDiagnosticWindow(now) <= 0) {
		hasWin = true
		inWin = false
	}
	return doctor.DiagnosticPermissionInput{
		Effective:           a.Effective,
		Lockdown:            a.Lockdown.Active,
		HasScheduleWindows:  hasWin,
		InScheduleWindow:    inWin,
		ClockUntrusted:      clockBad,
		AuthUnavailable:     a.Phase == "blocked" || a.Phase == "unknown",
		IdentityUnverified:  a.Phase == "ready" && !a.IdentityAndDirectory.IdentityMatch,
		Revoking:            a.Phase == "revoking",
		AuthTransition:      a.Phase == "starting" || a.Phase == "needs_login" || a.Phase == "auth_login" || a.Phase == "needs_confirmation" || a.Phase == "auth_logout",
		PluginReady:         a.Phase == "ready",
		DiagnosticsPassive:  cfg.Diagnostics.Passive,
		ActiveProbesEnabled: cfg.Diagnostics.ActiveProbes,
	}
}

// ============================================================================
// GET /v2/ring/watch, /peers, /history, /logs
// ============================================================================

type watchFlushingWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (fw *watchFlushingWriter) Write(p []byte) (int, error) {
	return fw.w.Write(p)
}

func (fw *watchFlushingWriter) Flush() {
	_ = fw.rc.Flush()
}

func (fw *watchFlushingWriter) SetWriteDeadline(t time.Time) error {
	return fw.rc.SetWriteDeadline(t)
}

func (s *Server) handleRingWatch(w http.ResponseWriter, r *http.Request) {
	if s.ring == nil {
		ringFailure("lockdown").write(w)
		return
	}
	q := r.URL.Query()
	opts := ring.WatchSubscribeOptions{
		Peer:        q.Get("peer"),
		AfterCursor: q.Get("since"),
	}
	hub := s.ring.ObserveHub()
	sub, err := hub.AdmitWatch(opts)
	if err != nil {
		if errors.Is(err, ring.ErrWatchSubscribersLimit) {
			ringFailure("budget_exhausted").write(w)
			return
		}
		ringFailure("invalid_request").write(w)
		return
	}
	defer sub.Close()

	watchCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if s.shutdown.streamCtx != nil {
		stop := context.AfterFunc(s.shutdown.streamCtx, cancel)
		defer stop()
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	_ = sub.Stream(watchCtx, &watchFlushingWriter{w: w, rc: rc})
}

type ringPeersCursor struct {
	Version    int    `json:"v"`
	AfterAlias string `json:"a"`
	AfterID    string `json:"i"`
}

func encodeRingPeersCursor(alias, id string) string {
	b, _ := json.Marshal(ringPeersCursor{Version: 1, AfterAlias: alias, AfterID: id})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeRingPeersCursor(raw string) (ringPeersCursor, error) {
	if raw == "" || len(raw) > 512 {
		return ringPeersCursor{}, errors.New("invalid cursor")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return ringPeersCursor{}, err
	}
	var c ringPeersCursor
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.Version != 1 || c.AfterID == "" || dec.Decode(new(any)) != io.EOF {
		return ringPeersCursor{}, errors.New("invalid cursor")
	}
	return c, nil
}

func (s *Server) handleRingPeers(_ context.Context, rawQuery string) jsonResponse {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ringFailure("invalid_request")
	}
	limit := 100
	if rawLimit := q.Get("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > 1000 {
			return ringFailure("invalid_request")
		}
		limit = n
	}
	var cursor *ringPeersCursor
	if rawCur := q.Get("cursor"); rawCur != "" {
		c, err := decodeRingPeersCursor(rawCur)
		if err != nil {
			return ringFailure("invalid_request")
		}
		cursor = &c
	}
	now := time.Now().UTC()
	obs := ring.PublicEvidence{Source: "cache", Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	items := []ring.PeerDTO{}
	if s.ring != nil {
		hub := s.ring.ObserveHub()
		all := hub.PublicPeers(now)
		if st, ok, stale := hub.CachedStatus(); ok {
			obs = projectPrivateEvidenceToPublic(st.Observation, now, stale)
		}
		for _, p := range all {
			if cursor != nil {
				if p.Alias < cursor.AfterAlias || (p.Alias == cursor.AfterAlias && p.ID <= cursor.AfterID) {
					continue
				}
			}
			items = append(items, p)
		}
	}
	var nextCursor *string
	if len(items) > limit {
		last := items[limit-1]
		c := encodeRingPeersCursor(last.Alias, last.ID)
		nextCursor = &c
		items = items[:limit]
	}
	return ringSuccess(map[string]any{
		"items":       items,
		"next_cursor": nextCursor,
		"observation": obs,
	})
}

func (s *Server) handleRingHistory(_ context.Context, rawQuery string) jsonResponse {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ringFailure("invalid_request")
	}
	hq := ring.HistoryQuery{
		Peer:   q.Get("peer"),
		Cursor: q.Get("cursor"),
		Limit:  100,
	}
	if rawLimit := q.Get("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > 1000 {
			return ringFailure("invalid_request")
		}
		hq.Limit = n
	}
	if rawSince := q.Get("since"); rawSince != "" {
		t, err := time.Parse(time.RFC3339, rawSince)
		if err != nil {
			return ringFailure("invalid_request")
		}
		utc := t.UTC()
		hq.Since = &utc
	}
	if s.ring == nil {
		return ringSuccess(ring.HistoryPage{
			Items:    []ring.HistoryItemDTO{},
			Coverage: "unknown",
			Gapped:   false,
		})
	}
	page, err := s.ring.ObserveHub().History(hq)
	if err != nil {
		return ringFailure("invalid_request")
	}
	return ringSuccess(page)
}

func (s *Server) handleRingLogs(rawQuery string) jsonResponse {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ringFailure("invalid_request")
	}
	lines := 100
	if rawLines := q.Get("lines"); rawLines != "" {
		n, err := strconv.Atoi(rawLines)
		if err != nil || n < 1 || n > 1000 {
			return ringFailure("invalid_request")
		}
		lines = n
	}
	var entries []string
	var truncated bool
	if s.ring != nil {
		entries, truncated = s.ring.Logs(lines)
	} else {
		entries, truncated = ring.NewRingLogStore(s.state).Tail(lines)
	}
	if entries == nil {
		entries = []string{}
	}
	return ringSuccess(map[string]any{
		"lines":     entries,
		"truncated": truncated,
	})
}

// ============================================================================
// POST /v2/ring/ping, /netcheck, /diagnose
// ============================================================================

func (s *Server) resolvePeerBudgetKey(ctx context.Context, rawPeer string) (budgetKey, displayAlias string) {
	if canonIP, ok := parseCanonicalPeerIP(rawPeer); ok {
		s.ringDiagMu.Lock()
		learned, hasLearned := s.ringPeerIPs[canonIP]
		s.ringDiagMu.Unlock()
		if s.ring != nil {
			peers := s.ring.ObserveHub().CachedPeers()
			if hasLearned && learned.stableID != "" {
				alias := learned.alias
				for _, p := range peers {
					if p.PeerStableID == learned.stableID {
						if p.Alias != "" {
							alias = p.Alias
						}
						break
					}
				}
				if alias == "" {
					alias = canonIP
				}
				return learned.stableID, alias
			}
			for _, p := range peers {
				if p.PeerStableID == canonIP || strings.EqualFold(p.Alias, canonIP) {
					alias := p.Alias
					if alias == "" {
						alias = canonIP
					}
					return p.PeerStableID, alias
				}
			}
			cfg := s.ring.ActiveConfig(ctx)
			if id, ok := cfg.Outbound.Aliases[canonIP]; ok && id != "" {
				return id, canonIP
			}
		} else if hasLearned && learned.stableID != "" {
			alias := learned.alias
			if alias == "" {
				alias = canonIP
			}
			return learned.stableID, alias
		}
		return canonIP, canonIP
	}

	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawPeer), "."))
	if s.ring == nil {
		return norm, norm
	}
	cfg := s.ring.ActiveConfig(ctx)
	if id, ok := cfg.Outbound.Aliases[norm]; ok && id != "" {
		return id, norm
	}
	peers := s.ring.ObserveHub().CachedPeers()
	for _, p := range peers {
		if p.PeerStableID == rawPeer || strings.EqualFold(p.Alias, norm) {
			alias := p.Alias
			if alias == "" {
				alias = norm
			}
			return p.PeerStableID, alias
		}
	}
	// Resolve unique short hostname against the enrolled MagicDNS suffix.
	if !strings.Contains(norm, ".") && norm != "" {
		suffix := strings.ToLower(strings.TrimSuffix(cfg.Node.MagicDNSSuffix, "."))
		if suffix == "" {
			suffix = strings.ToLower(strings.TrimSuffix(s.ring.Snapshot().IdentityAndDirectory.MagicDNSSuffix, "."))
		}
		if suffix != "" {
			fqdn := norm + "." + suffix
			var matched *wire.PeerSnapshot
			for i := range peers {
				if strings.EqualFold(strings.TrimSuffix(peers[i].Alias, "."), fqdn) {
					if matched != nil {
						matched = nil
						break
					}
					matched = &peers[i]
				}
			}
			if matched != nil {
				alias := matched.Alias
				if alias == "" {
					alias = norm
				}
				return matched.PeerStableID, alias
			}
		}
	}
	return norm, norm
}

func ringBudgetErrorResponse(err error, extra map[string]any) (jsonResponse, bool) {
	var be *BudgetError
	if errors.As(err, &be) {
		details := map[string]any{"retry_after_ms": be.RetryAfterMS}
		for k, v := range extra {
			details[k] = v
		}
		return ringFailureDetails("budget_exhausted", "Ring active diagnostic probe budget exhausted", details), true
	}
	var wbe *wire.BudgetExhaustedError
	if errors.As(err, &wbe) {
		details := map[string]any{"retry_after_ms": wbe.RetryAfterMS}
		for k, v := range extra {
			details[k] = v
		}
		return ringFailureDetails("budget_exhausted", "Ring active diagnostic probe budget exhausted", details), true
	}
	return jsonResponse{}, false
}

func diagnosticDenyCode(in doctor.DiagnosticPermissionInput, perms doctor.DiagnosticPermissions) string {
	code := perms.DenyCode
	if code == "plugin_not_ready" {
		if !in.Effective.Outbound && !in.Revoking && !in.AuthTransition && !in.AuthUnavailable {
			return "capability_disabled"
		}
		return "netstack_unavailable"
	}
	return code
}

func (s *Server) dispatchRingPing(ctx context.Context, cmd ringCommand) jsonResponse {
	now := time.Now().UTC()
	permIn := s.ringDiagnosticPermissionInput(ctx, now)
	perms := doctor.EvaluateDiagnosticPermissions(permIn)
	if !perms.ExplicitActive {
		return ringFailure(diagnosticDenyCode(permIn, perms))
	}
	budget, _ := s.ensureRingDiagnostics()
	peerKey, peerAlias := s.resolvePeerBudgetKey(ctx, cmd.Peer)
	lease, err := budget.Acquire(ctx, RingProbeRequest{
		Trigger:          RingProbeTriggerExplicit,
		Stage:            RingProbeStagePing,
		PeerID:           peerKey,
		ExplicitEligible: true,
	})
	if err != nil {
		if resp, ok := ringBudgetErrorResponse(err, nil); ok {
			return resp
		}
		return s.ringErrorResponse(cmd, err)
	}
	defer lease.Release()

	method := cmd.Method
	if method == "" {
		method = "disco"
	}
	samples := uint64(5)
	if cmd.Samples != nil {
		samples = uint64(*cmd.Samples)
	}
	resp, err := s.ring.Ping(lease.Ctx, wire.PingRequest{
		PeerRef:   cmd.Peer,
		Method:    method,
		Samples:   samples,
		TimeoutMS: 2000,
		Trigger:   RingProbeTriggerExplicit,
	})
	if err != nil {
		var ipcErr *wire.IPCError
		if errors.As(err, &ipcErr) && (ipcErr.Code == "peer_denied" || ipcErr.Code == "target_denied") {
			s.recordRingPolicyDenial(s.ring.Snapshot().AuthGeneration, ipcErr.Code, peerAlias, 0)
		}
		if resp, ok := ringBudgetErrorResponse(err, nil); ok {
			return resp
		}
		return s.ringErrorResponse(cmd, err)
	}
	if resp.Baseline != nil && resp.Baseline.PeerStableID != "" {
		s.recordRingPeerIP(cmd.Peer, resp.Baseline.PeerStableID, resp.Baseline.Alias)
	}
	for _, sm := range resp.Samples {
		if sm.Result == "denied" || (sm.Code != nil && (*sm.Code == "tailnet_acl_reject" || *sm.Code == "acl_reject" || *sm.Code == "tsmp_reject")) {
			src := "tsmp"
			if sm.Code != nil && *sm.Code == "debug_rejects" {
				src = "debug_rejects"
			}
			s.recordRingACLReject(peerAlias, 0, src)
			break
		}
	}
	dto := doctor.ProjectWirePing(peerAlias, method, resp, time.Now().UTC())
	okCount := 0
	hasFailure := false
	for _, sm := range dto.Samples {
		if sm.Result == "ok" {
			okCount++
		} else {
			hasFailure = true
		}
	}
	if okCount == 0 || (hasFailure && dto.StablePath == nil && method == "disco") {
		return ringFailureDetails("diagnostic_failed", "Ping probe did not confirm peer reachability", map[string]any{"probe": dto})
	}
	return ringSuccess(dto)
}

func (s *Server) dispatchRingNetcheck(ctx context.Context, cmd ringCommand) jsonResponse {
	now := time.Now().UTC()
	standalone := cmd.Standalone != nil && *cmd.Standalone
	if !standalone {
		if s.ring != nil && s.ring.Snapshot().Phase == "ready" {
			resp, err := s.ring.Netcheck(ctx, wire.NetcheckRequest{Source: "node"})
			if err == nil {
				s.recordRingNetcheck(resp)
				return ringSuccess(doctor.ProjectWireNetcheck(resp, time.Now().UTC()))
			}
		}
		if recent := s.recentRingNetchecks(); len(recent) > 0 {
			last := recent[len(recent)-1]
			last.Freshness = "stale"
			return ringSuccess(doctor.ProjectWireNetcheck(last, now))
		}
		return ringSuccess(doctor.NetcheckDTO{
			Source: "node",
			Observation: doctor.RingEvidence{
				Source:     "cache",
				Freshness:  "unknown",
				Confidence: "unknown",
				Coverage:   "unknown",
			},
			DERPRegions: []doctor.DERPRegionDTO{},
		})
	}

	permIn := s.ringDiagnosticPermissionInput(ctx, now)
	perms := doctor.EvaluateDiagnosticPermissions(permIn)
	if !perms.ExplicitActive {
		return ringFailure(diagnosticDenyCode(permIn, perms))
	}
	budget, _ := s.ensureRingDiagnostics()
	lease, err := budget.Acquire(ctx, RingProbeRequest{
		Trigger:          RingProbeTriggerExplicit,
		Stage:            RingProbeStageNetcheck,
		ExplicitEligible: true,
	})
	if err != nil {
		if resp, ok := ringBudgetErrorResponse(err, nil); ok {
			return resp
		}
		return s.ringErrorResponse(cmd, err)
	}
	defer lease.Release()

	timeoutMS := uint64(8000)
	if cmd.TimeoutMS != nil {
		timeoutMS = uint64(*cmd.TimeoutMS)
	}
	resp, err := s.ring.Netcheck(lease.Ctx, wire.NetcheckRequest{
		Source:    "standalone",
		Trigger:   RingProbeTriggerExplicit,
		TimeoutMS: timeoutMS,
	})
	if err != nil {
		if resp, ok := ringBudgetErrorResponse(err, nil); ok {
			return resp
		}
		return s.ringErrorResponse(cmd, err)
	}
	s.recordRingNetcheck(resp)
	return ringSuccess(doctor.ProjectWireNetcheck(resp, time.Now().UTC()))
}

func reportDetailsMap(r doctor.RingDiagnosticReport) map[string]any {
	return map[string]any{
		"layers":         r.Layers,
		"netcheck":       r.Netcheck,
		"probe":          r.Probe,
		"route_evidence": r.RouteEvidence,
		"findings":       r.Findings,
		"observation":    r.Observation,
	}
}

func hasConfirmedUDPRestricted(obsGen uint64, reports []wire.NetcheckResponse) bool {
	byGen := make(map[uint64]int)
	for _, rep := range reports {
		if rep.ObservationGeneration == 0 || rep.Freshness != "fresh" {
			continue
		}
		if obsGen > 0 && rep.ObservationGeneration != obsGen {
			continue
		}
		if rep.NAT.UDP != nil && !*rep.NAT.UDP {
			byGen[rep.ObservationGeneration]++
			if byGen[rep.ObservationGeneration] >= 2 {
				return true
			}
		}
	}
	return false
}

func inferRelayUnavailableCause(rs ring.RingRelayStatus, hubRelay *wire.RelayUpdate, effective bool, obsGen uint64, netchecks []wire.NetcheckResponse) string {
	for _, st := range []string{rs.RelayState, func() string {
		if hubRelay != nil {
			return hubRelay.RelayState
		}
		return ""
	}()} {
		switch st {
		case "bind_failed", "disabled_by_tailnet", "grant_denied", "udp_unreachable":
			return st
		}
	}
	if !effective {
		return ""
	}
	switch {
	case rs.Authorized != nil && !*rs.Authorized:
		return "grant_denied"
	case hubRelay != nil && hubRelay.LocalCapability != nil && !*hubRelay.LocalCapability:
		return "disabled_by_tailnet"
	case rs.Bound != nil && !*rs.Bound:
		return "bind_failed"
	case hasConfirmedUDPRestricted(obsGen, netchecks):
		return "udp_unreachable"
	}
	return ""
}

func (s *Server) buildRelayEvidence(ctx context.Context, a ring.RingAuthorizationState, obsGen uint64, netchecks []wire.NetcheckResponse) *doctor.RelayEvidence {
	if s.ring == nil {
		return nil
	}
	rs := s.ring.RelayStatus(ctx)
	hubRelay, _ := s.ring.ObserveHub().LatestRelay()
	if !(rs.Configured || a.Desired.Relay || a.Effective.Relay) {
		return nil
	}
	re := &doctor.RelayEvidence{
		Requested:   true,
		ActiveCount: rs.ActiveCount,
		Cause:       inferRelayUnavailableCause(rs, hubRelay, a.Effective.Relay, obsGen, netchecks),
	}
	if re.ActiveCount == nil && hubRelay != nil && hubRelay.ActiveCount != nil {
		v := *hubRelay.ActiveCount
		re.ActiveCount = &v
	}
	return re
}

func (s *Server) populateLiveRootCauseEvidence(ctx context.Context, now time.Time, a ring.RingAuthorizationState, liveObs *wire.StatusResponse, rc *doctor.RootCauseInput) {
	if liveObs != nil {
		rc.ObservationGeneration = liveObs.ObservationGeneration
		rc.BackendState = liveObs.BackendState
		rc.ControlConnected = liveObs.ControlConnected
		rc.ControlObservation = liveObs.ControlObservation
		if liveObs.KeyExpiryAtUnixMS != nil && *liveObs.KeyExpiryAtUnixMS > 0 {
			exp := time.UnixMilli(int64(*liveObs.KeyExpiryAtUnixMS)).UTC()
			rc.KeyExpiryAt = &exp
		}
	} else if !a.IdentityAndDirectory.KeyExpiryAt.IsZero() && a.Phase == "ready" {
		exp := a.IdentityAndDirectory.KeyExpiryAt.UTC()
		rc.KeyExpiryAt = &exp
	}

	netchecks := s.recentRingNetchecks()
	rc.NetcheckReports = netchecks
	rc.DERPRegionSamples = s.derpRegionSlowSamples(rc.ObservationGeneration)

	_, tracker := s.ensureRingDiagnostics()
	s.ringDiagMu.Lock()
	rc.PathDegradations = tracker.ActivePathDegradations(now)
	rc.PeerRTTHigh = tracker.PeerRTTHighEvidence(rc.ObservationGeneration)
	if s.ringLastPolicyDenial != nil && s.ringLastPolicyDenial.AuthGeneration == a.AuthGeneration && a.AuthGeneration > 0 {
		cp := *s.ringLastPolicyDenial
		rc.PolicyDenial = &cp
	}
	if s.ringLastACLReject != nil && s.ringLastACLReject.ExplicitMatch {
		cp := *s.ringLastACLReject
		rc.ACLReject = &cp
	}
	s.ringDiagMu.Unlock()

	if a.Phase == "blocked" {
		rc.PluginIdentityMismatch = true
		if rc.PluginIdentityReason == "" {
			rc.PluginIdentityReason = "ipc_identity_mismatch"
		}
	} else if !a.IdentityAndDirectory.LastChecked.IsZero() && !a.IdentityAndDirectory.IdentityMatch {
		rc.PluginIdentityMismatch = true
		rc.PluginIdentityReason = "tailnet_mismatch"
	}

	if s.ring != nil {
		if rc.Relay == nil {
			rc.Relay = s.buildRelayEvidence(ctx, a, rc.ObservationGeneration, netchecks)
		}
		if a.Phase == "ready" && a.Effective.Inbound && len(rc.GateFailures) == 0 {
			for _, g := range s.ring.ListGates(ctx) {
				if g.Statistics.TargetFailures > 0 {
					rc.GateFailures = append(rc.GateFailures, doctor.GateFailureEvidence{
						LeaseID:           g.LeaseID,
						GateName:          g.GateName,
						State:             g.State,
						ListenPort:        g.ListenPort,
						AuthorizedSource:  g.Statistics.Allowed > 0,
						TargetFailures:    g.Statistics.TargetFailures,
						CorrelatedFailure: g.Statistics.Allowed > 0 && g.Statistics.TargetFailures > 0,
					})
				}
				if rc.PolicyDenial == nil && a.AuthGeneration > 0 && g.Statistics.RejectedByCode["peer_denied"] > 0 {
					rc.PolicyDenial = &doctor.PolicyDenialEvidence{
						AuthGeneration: a.AuthGeneration,
						Code:           "peer_denied",
						Port:           g.ListenPort,
					}
				}
			}
		}
		if len(rc.HandshakeStale) == 0 {
			for _, p := range s.ring.ObserveHub().CachedPeers() {
				if p.Path == "idle" && p.LastHandshakeUnixMS != nil && *p.LastHandshakeUnixMS > 0 {
					rc.HandshakeStale = append(rc.HandshakeStale, doctor.HandshakeStaleEvidence{
						PeerAlias:           p.Alias,
						Visible:             true,
						Path:                p.Path,
						LastHandshakeUnixMS: p.LastHandshakeUnixMS,
					})
				}
			}
		}
	}
}

func (s *Server) dispatchRingDiagnose(ctx context.Context, cmd ringCommand) jsonResponse {
	now := time.Now().UTC()
	permIn := s.ringDiagnosticPermissionInput(ctx, now)
	perms := doctor.EvaluateDiagnosticPermissions(permIn)

	var a ring.RingAuthorizationState
	var statusResp *wire.StatusResponse
	var cachedNetcheck *wire.NetcheckResponse
	var relayEv *doctor.RelayEvidence
	var auditIdentityMismatch bool
	var auditPolicyDenial *doctor.PolicyDenialEvidence

	if s.ring != nil {
		a, statusResp = s.ring.Status(ctx)
		if statusResp == nil {
			if st, ok, _ := s.ring.ObserveHub().CachedStatus(); ok {
				cp := st
				statusResp = &cp
			}
		}
		if a.Phase == "ready" {
			if nc, err := s.ring.Netcheck(ctx, wire.NetcheckRequest{Source: "node"}); err == nil {
				s.recordRingNetcheck(nc)
				cachedNetcheck = &nc
			}
			audit := s.ring.AuditGates(ctx)
			for _, issue := range audit.Issues {
				switch issue.Code {
				case "plugin_identity_mismatch":
					auditIdentityMismatch = true
				case "hoopa_policy_denied":
					if auditPolicyDenial == nil && a.AuthGeneration > 0 {
						auditPolicyDenial = &doctor.PolicyDenialEvidence{
							AuthGeneration: a.AuthGeneration,
							Code:           "hoopa_policy_denied",
						}
					}
				}
			}
		}
		if cachedNetcheck == nil {
			if recent := s.recentRingNetchecks(); len(recent) > 0 {
				last := recent[len(recent)-1]
				if a.Phase != "ready" {
					last.Freshness = "stale"
				}
				cachedNetcheck = &last
			}
		}
	}

	var targetPort uint16
	if cmd.Port != nil {
		targetPort = *cmd.Port
	}
	_, peerAlias := s.resolvePeerBudgetKey(ctx, cmd.Peer)
	if cmd.Peer == "" {
		peerAlias = ""
	}

	rcInput := doctor.RootCauseInput{
		Now:            now,
		AuthGeneration: a.AuthGeneration,
		PeerAlias:      peerAlias,
		TargetPort:     targetPort,
	}
	s.populateLiveRootCauseEvidence(ctx, now, a, statusResp, &rcInput)
	relayEv = rcInput.Relay
	if auditIdentityMismatch {
		rcInput.PluginIdentityMismatch = true
		if rcInput.PluginIdentityReason == "" {
			rcInput.PluginIdentityReason = "ipc_identity_mismatch"
		}
	}
	if rcInput.PolicyDenial == nil && auditPolicyDenial != nil {
		rcInput.PolicyDenial = auditPolicyDenial
	}

	diagInput := doctor.RingDiagnosticInput{
		Now:         now,
		Permissions: permIn,
		Status:      statusResp,
		Netcheck:    cachedNetcheck,
		PeerAlias:   peerAlias,
		PingMethod:  "disco",
		TargetPort:  targetPort,
		RouteName:   cmd.Route,
		Relay:       relayEv,
		RootCauses:  rcInput,
	}

	// Passive bare request: NEVER acquire active budget or send outbound probes!
	if cmd.Peer == "" {
		report := doctor.BuildRingDiagnosticReport(diagInput)
		for _, l := range report.Layers {
			if l.Outcome == "fail" {
				return ringFailureDetails("diagnostic_failed", "Passive Ring diagnostic detected failures", reportDetailsMap(report))
			}
		}
		return ringSuccess(report)
	}

	// Active diagnostic requested: enforce diagnostic permission matrix BEFORE any probe!
	if !perms.ExplicitActive {
		report := doctor.BuildRingDiagnosticReport(diagInput)
		return ringFailureDetails(diagnosticDenyCode(permIn, perms), "Active Ring diagnostic denied by current security state", reportDetailsMap(report))
	}

	budget, _ := s.ensureRingDiagnostics()
	peerKey, _ := s.resolvePeerBudgetKey(ctx, cmd.Peer)
	runID := budget.IssueDiagnosticRunID()

	// L4: Disco ping sharing diagnostic_run_id.
	l4Lease, err := budget.Acquire(ctx, RingProbeRequest{
		Trigger:          RingProbeTriggerExplicit,
		Stage:            RingProbeStagePing,
		PeerID:           peerKey,
		DiagnosticRunID:  runID,
		ExplicitEligible: true,
	})
	if err != nil {
		report := doctor.BuildRingDiagnosticReport(diagInput)
		if resp, ok := ringBudgetErrorResponse(err, reportDetailsMap(report)); ok {
			return resp
		}
		return s.ringDiagErrorWithReport(cmd, err, report)
	}
	pingResp, err := s.ring.Ping(l4Lease.Ctx, wire.PingRequest{
		PeerRef:         cmd.Peer,
		Method:          "disco",
		Samples:         5,
		TimeoutMS:       2000,
		Trigger:         RingProbeTriggerExplicit,
		DiagnosticRunID: runID,
	})
	l4Lease.Release()
	if err != nil {
		budget.CancelRun(runID)
		var ipcErr *wire.IPCError
		if errors.As(err, &ipcErr) && (ipcErr.Code == "peer_denied" || ipcErr.Code == "target_denied") {
			s.recordRingPolicyDenial(a.AuthGeneration, ipcErr.Code, peerAlias, targetPort)
			diagInput.RootCauses.PolicyDenial = &doctor.PolicyDenialEvidence{
				AuthGeneration: a.AuthGeneration, Code: ipcErr.Code, PeerAlias: peerAlias, Port: targetPort,
			}
		}
		report := doctor.BuildRingDiagnosticReport(diagInput)
		if resp, ok := ringBudgetErrorResponse(err, reportDetailsMap(report)); ok {
			return resp
		}
		return s.ringDiagErrorWithReport(cmd, err, report)
	}
	if pingResp.Baseline != nil && pingResp.Baseline.PeerStableID != "" {
		s.recordRingPeerIP(cmd.Peer, pingResp.Baseline.PeerStableID, pingResp.Baseline.Alias)
	}
	diagInput.Ping = &pingResp
	peerReachable := false
	for _, sm := range pingResp.Samples {
		if sm.Result == "ok" {
			peerReachable = true
		} else if sm.Result == "denied" || (sm.Code != nil && (*sm.Code == "tailnet_acl_reject" || *sm.Code == "acl_reject" || *sm.Code == "tsmp_reject")) {
			src := "tsmp"
			if sm.Code != nil && *sm.Code == "debug_rejects" {
				src = "debug_rejects"
			}
			s.recordRingACLReject(peerAlias, targetPort, src)
			diagInput.RootCauses.ACLReject = &doctor.ACLRejectEvidence{
				ExplicitMatch: true, PeerAlias: peerAlias, Port: targetPort, Source: src,
			}
		}
	}
	diagInput.RootCauses.PeerReachable = peerReachable
	if !peerReachable && pingResp.Baseline != nil && pingResp.Baseline.Online != nil && !*pingResp.Baseline.Online {
		diagInput.RootCauses.PeerOffline = &doctor.PeerOfflineEvidence{
			PeerAlias:      peerAlias,
			Online:         pingResp.Baseline.Online,
			LastSeenUnixMS: pingResp.Baseline.LastSeenUnixMS,
			ProbeFailed:    true,
			Path:           pingResp.Baseline.Path,
		}
	}

	// L5: Zero-payload netstack TCP probe sharing the exact same diagnostic_run_id.
	var probeTCPResp *wire.ProbeTCPResponse
	if targetPort > 0 {
		curPermIn := s.ringDiagnosticPermissionInput(ctx, time.Now().UTC())
		curPerms := doctor.EvaluateDiagnosticPermissions(curPermIn)
		if !curPerms.ExplicitActive {
			budget.CancelRun(runID)
			diagInput.Permissions = curPermIn
			report := doctor.BuildRingDiagnosticReport(diagInput)
			return ringFailureDetails(diagnosticDenyCode(curPermIn, curPerms), "Active Ring diagnostic window closed before L5", reportDetailsMap(report))
		}
		l5Lease, err := budget.Acquire(ctx, RingProbeRequest{
			Trigger:          RingProbeTriggerExplicit,
			Stage:            RingProbeStageTCP,
			PeerID:           peerKey,
			DiagnosticRunID:  runID,
			ExplicitEligible: true,
		})
		if err != nil {
			budget.CancelRun(runID)
			report := doctor.BuildRingDiagnosticReport(diagInput)
			if resp, ok := ringBudgetErrorResponse(err, reportDetailsMap(report)); ok {
				return resp
			}
			return s.ringDiagErrorWithReport(cmd, err, report)
		}
		tcpRes, err := s.ring.ProbeTCP(l5Lease.Ctx, wire.ProbeTCPRequest{
			PeerRef:         cmd.Peer,
			Port:            targetPort,
			TimeoutMS:       3000,
			Trigger:         RingProbeTriggerExplicit,
			DiagnosticRunID: runID,
		})
		l5Lease.Release()
		if err != nil {
			budget.CancelRun(runID)
			var ipcErr *wire.IPCError
			if errors.As(err, &ipcErr) && (ipcErr.Code == "peer_denied" || ipcErr.Code == "target_denied") {
				s.recordRingPolicyDenial(a.AuthGeneration, ipcErr.Code, peerAlias, targetPort)
				diagInput.RootCauses.PolicyDenial = &doctor.PolicyDenialEvidence{
					AuthGeneration: a.AuthGeneration, Code: ipcErr.Code, PeerAlias: peerAlias, Port: targetPort,
				}
			}
			report := doctor.BuildRingDiagnosticReport(diagInput)
			if resp, ok := ringBudgetErrorResponse(err, reportDetailsMap(report)); ok {
				return resp
			}
			return s.ringDiagErrorWithReport(cmd, err, report)
		}
		probeTCPResp = &tcpRes
		if probeTCPResp.TargetAddr != nil {
			if ap, apErr := netip.ParseAddrPort(*probeTCPResp.TargetAddr); apErr == nil && peerKey != "" && peerKey != ap.Addr().Unmap().String() {
				s.recordRingPeerIP(ap.Addr().Unmap().String(), peerKey, peerAlias)
			}
		}
		if probeTCPResp.Outcome == "policy_denied" {
			code := "peer_denied"
			if probeTCPResp.Code != nil && *probeTCPResp.Code != "" {
				code = *probeTCPResp.Code
			}
			s.recordRingPolicyDenial(a.AuthGeneration, code, peerAlias, targetPort)
			diagInput.RootCauses.PolicyDenial = &doctor.PolicyDenialEvidence{
				AuthGeneration: a.AuthGeneration, Code: code, PeerAlias: peerAlias, Port: targetPort,
			}
		} else if probeTCPResp.Code != nil && (*probeTCPResp.Code == "tailnet_acl_reject" || *probeTCPResp.Code == "acl_reject" || *probeTCPResp.Code == "debug_rejects") {
			s.recordRingACLReject(peerAlias, targetPort, "debug_rejects")
			diagInput.RootCauses.ACLReject = &doctor.ACLRejectEvidence{
				ExplicitMatch: true, PeerAlias: peerAlias, Port: targetPort, Source: "debug_rejects",
			}
		}
		diagInput.ProbeTCP = probeTCPResp
		diagInput.RootCauses.ProbeTCP = probeTCPResp
	}

	// L6: Full-route Mihomo proxy check with zero default application payload.
	if cmd.Route != "" {
		curNow := time.Now().UTC()
		curPermIn := s.ringDiagnosticPermissionInput(ctx, curNow)
		curPerms := doctor.EvaluateDiagnosticPermissions(curPermIn)
		if !curPerms.ExplicitActive {
			budget.CancelRun(runID)
			diagInput.Permissions = curPermIn
			report := doctor.BuildRingDiagnosticReport(diagInput)
			return ringFailureDetails(diagnosticDenyCode(curPermIn, curPerms), "Active Ring diagnostic window closed before L6", reportDetailsMap(report))
		}
		dialTimeout := 5 * time.Second
		s.ringDiagMu.Lock()
		labDialTimeout := s.opts.ringL6DialTimeout
		s.ringDiagMu.Unlock()
		if s.opts.ringLab && labDialTimeout > 0 {
			dialTimeout = labDialTimeout
		}
		remDiag := s.ring.RemainingDiagnosticWindow(curNow)
		if remDiag < dialTimeout+time.Second {
			budget.CancelRun(runID)
			diagInput.Permissions = curPermIn
			diagInput.Permissions.HasScheduleWindows = true
			diagInput.Permissions.InScheduleWindow = false
			report := doctor.BuildRingDiagnosticReport(diagInput)
			return ringFailureDetails("window_closed", "Remaining diagnostic window is shorter than L6 drain bound", reportDetailsMap(report))
		}

		l6Lease, err := budget.Acquire(ctx, RingProbeRequest{
			Trigger:          RingProbeTriggerExplicit,
			Stage:            RingProbeStageL6,
			PeerID:           peerKey,
			DiagnosticRunID:  runID,
			ExplicitEligible: true,
		})
		if err != nil {
			budget.CancelRun(runID)
			report := doctor.BuildRingDiagnosticReport(diagInput)
			if resp, ok := ringBudgetErrorResponse(err, reportDetailsMap(report)); ok {
				return resp
			}
			return s.ringDiagErrorWithReport(cmd, err, report)
		}
		l6Host := resolveL6TargetHost(cmd.Peer, probeTCPResp)
		routeEv, l6Code, l6Err := s.runRingL6Check(l6Lease.Ctx, cmd.Route, l6Host, targetPort, runID, dialTimeout, remDiag)
		l6Lease.Release()
		if routeEv != nil {
			diagInput.RouteEvidence = routeEv
			diagInput.RootCauses.RouteEvidence = routeEv
		}
		if l6Err != nil {
			budget.CancelRun(runID)
			report := doctor.BuildRingDiagnosticReport(diagInput)
			if l6Code != "" {
				return ringFailureDetails(l6Code, l6Err.Error(), reportDetailsMap(report))
			}
			return s.ringDiagErrorWithReport(cmd, l6Err, report)
		}
	}

	diagInput.Now = time.Now().UTC()
	report := doctor.BuildRingDiagnosticReport(diagInput)
	for _, l := range report.Layers {
		if l.Outcome == "fail" || (l.Level == "L6" && l.Status == "executed" && l.Outcome != "pass") {
			if l.Code != nil && *l.Code == "window_closed" {
				return ringFailureDetails("window_closed", "Diagnostic window closed during check", reportDetailsMap(report))
			}
			return ringFailureDetails("diagnostic_failed", "Ring diagnostic check did not pass", reportDetailsMap(report))
		}
	}
	return ringSuccess(report)
}

func (s *Server) ringDiagErrorWithReport(cmd ringCommand, err error, report doctor.RingDiagnosticReport) jsonResponse {
	base := s.ringErrorResponse(cmd, err)
	var env struct {
		Error *store.ErrorInfo `json:"error"`
	}
	if json.Unmarshal(base.body, &env) == nil && env.Error != nil {
		return ringFailureDetails(env.Error.Code, env.Error.Message, reportDetailsMap(report))
	}
	return ringFailureDetails("internal_error", "Ring diagnostic failed", reportDetailsMap(report))
}

func resolveL6TargetHost(peer string, probeTCP *wire.ProbeTCPResponse) string {
	trimmed := strings.TrimSpace(peer)
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		return ip.Unmap().String()
	}
	if strings.Contains(trimmed, ".") {
		return strings.ToLower(strings.TrimSuffix(trimmed, "."))
	}
	if probeTCP != nil && probeTCP.TargetAddr != nil {
		if ap, err := netip.ParseAddrPort(*probeTCP.TargetAddr); err == nil {
			return ap.Addr().Unmap().String()
		}
	}
	return strings.ToLower(trimmed)
}

func localEvidenceNow(now time.Time) doctor.RingEvidence {
	s := now.UTC().Format(time.RFC3339)
	z := uint64(0)
	return doctor.RingEvidence{
		Source:     "local",
		ObservedAt: &s,
		AgeMS:      &z,
		Freshness:  "fresh",
		Confidence: "high",
		Coverage:   "complete",
	}
}

func (s *Server) runRingL6Check(
	ctx context.Context,
	routeName, targetHost string,
	targetPort uint16,
	runID string,
	dialTimeout, remainingDiagWindow time.Duration,
) (*doctor.RouteDiagnosticEvidence, string, error) {
	now := time.Now().UTC()
	ev := localEvidenceNow(now)

	// 1. Resolve active managed route listener and verify Mihomo core identity.
	state, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir)
	if err != nil {
		return nil, "route_unavailable", errors.New("active runtime state unavailable")
	}
	rtRoute, ok := state.Routes[routeName]
	if !ok || rtRoute.ListenPort == 0 || rtRoute.Status != "available" {
		return nil, "route_unavailable", fmt.Errorf("route %q is not an active managed listener", routeName)
	}
	coreRT, err := core.ReadRuntime(s.state)
	if err != nil || coreRT == nil {
		return nil, "route_unavailable", errors.New("managed Mihomo core is stopped")
	}
	handleCore, err := core.OpenManagedProcess(ctx, *coreRT)
	if err != nil {
		return nil, "route_unavailable", errors.New("managed Mihomo core identity unverified")
	}
	_ = handleCore.Close()

	coreClient, err := s.controller(coreRT)
	if err != nil {
		return nil, "route_unavailable", errors.New("Mihomo controller unavailable")
	}
	defer coreClient.CloseIdleConnections()
	verCtx, verCancel := context.WithTimeout(ctx, 2*time.Second)
	_, verErr := coreClient.Version(verCtx)
	verCancel()
	if verErr != nil {
		return nil, "route_unavailable", errors.New("Mihomo controller verification failed")
	}
	coreIdentityVerified := true

	bindAddr := rtRoute.ListenHost
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	proxyAddr := net.JoinHostPort(bindAddr, strconv.Itoa(int(rtRoute.ListenPort)))

	// 2. Invalid-port anti-leak self-check BEFORE target L6 dial.
	selfCheck := runL6InvalidPortSelfCheck(ctx, proxyAddr, targetHost)

	// 3. Register pendingL6 in L6Coordinator (enforces remainingDiagWindow >= dialTimeout + 1s).
	l6Coord := s.ring.L6Coordinator()
	handle, err := l6Coord.Register(targetHost, targetPort, runID, routeName, dialTimeout, remainingDiagWindow)
	if err != nil {
		if errors.Is(err, ring.ErrWindowClosed) {
			return nil, "window_closed", errors.New("diagnostic window too short for L6 drain bound")
		}
		return nil, "budget_exhausted", err
	}

	s.ringDiagMu.Lock()
	beforeDial := s.opts.beforeRingL6Dial
	afterConnect := s.opts.afterRingL6Connect
	s.ringDiagMu.Unlock()
	if s.opts.ringLab && beforeDial != nil {
		beforeDial(ctx, targetHost, targetPort, runID)
	}

	// 4. Open zero-payload HTTP CONNECT tunnel through Mihomo's managed listener.
	fetchConns := func(callCtx context.Context) ([]ring.L6Connection, error) {
		pCtx, pCancel := context.WithTimeout(callCtx, 300*time.Millisecond)
		defer pCancel()
		snap, err := coreClient.Connections(pCtx)
		if err != nil {
			return nil, err
		}
		out := make([]ring.L6Connection, 0, len(snap.Connections))
		for _, c := range snap.Connections {
			out = append(out, ring.L6Connection{
				ID:              c.ID,
				Network:         c.Metadata.Network,
				SourceIP:        c.Metadata.SourceIP,
				SourcePort:      uint16(c.Metadata.SourcePort),
				DestinationIP:   c.Metadata.DestinationIP,
				DestinationPort: uint16(c.Metadata.DestinationPort),
				Host:            c.Metadata.Host,
				InboundPort:     uint16(c.Metadata.InboundPort),
				Chains:          c.Chains,
				Rule:            c.Rule,
			})
		}
		return out, nil
	}
	closeConn := func(callCtx context.Context, id string) error {
		return coreClient.CloseConnection(callCtx, id)
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", proxyAddr)
	dialCancel()
	if err != nil {
		reason := "l6_cancelled_timeout"
		if s.ring.RemainingDiagnosticWindow(time.Now().UTC()) <= 0 {
			reason = "window_closed"
		}
		l6Coord.Cancel(runID, reason)
		return &doctor.RouteDiagnosticEvidence{
			Route:                routeName,
			Ingress:              doctor.SignalVerdict{Status: "fail", Code: doctor.Ptr("ingress_dial_failed"), Observation: ev},
			ClientPath:           doctor.ClientPathVerdict{Status: "unknown", State: "client_path_unknown", Code: doctor.Ptr(reason), RouteRef: doctor.Ptr(routeName), CoreIdentityVerified: doctor.Ptr(coreIdentityVerified), BridgeHit: doctor.Ptr(false), Observation: ev},
			InvalidPortSelfCheck: selfCheck,
			TransportVerified:    doctor.Ptr(false),
			ApplicationOutcome:   "skipped",
		}, "", nil
	}
	defer conn.Close()

	var localAddr netip.AddrPort
	if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		localAddr = ta.AddrPort()
	}

	target := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_, writeErr := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	var statusCode int
	var readErr error
	if writeErr == nil {
		br := bufio.NewReaderSize(conn, 4096)
		var resp *http.Response
		resp, readErr = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if readErr == nil && resp != nil {
			statusCode = resp.StatusCode
			_ = resp.Body.Close()
		}
	}
	stopClose()
	_ = conn.SetDeadline(time.Time{})

	if writeErr != nil || readErr != nil || statusCode < 200 || statusCode >= 300 {
		reason := "l6_cancelled_timeout"
		if s.ring.RemainingDiagnosticWindow(time.Now().UTC()) <= 0 {
			reason = "window_closed"
		} else if ctx.Err() == nil && handle.BridgeArrivals() >= 2 {
			reason = "l6_attribution_ambiguous"
		}
		l6Coord.Cancel(runID, reason)
		_ = conn.Close()
		code := "connect_failed"
		if statusCode != 0 {
			code = fmt.Sprintf("http_%d", statusCode)
		}
		return &doctor.RouteDiagnosticEvidence{
			Route:                routeName,
			Ingress:              doctor.SignalVerdict{Status: "fail", Code: doctor.Ptr(code), Observation: ev},
			ClientPath:           doctor.ClientPathVerdict{Status: "unknown", State: "client_path_unknown", Code: doctor.Ptr(reason), RouteRef: doctor.Ptr(routeName), CoreIdentityVerified: doctor.Ptr(coreIdentityVerified), BridgeHit: doctor.Ptr(handle.BridgeArrivals() > 0), Observation: ev},
			InvalidPortSelfCheck: selfCheck,
			TransportVerified:    doctor.Ptr(false),
			ApplicationOutcome:   "skipped",
		}, "", nil
	}

	if s.opts.ringLab && afterConnect != nil {
		afterConnect(ctx, runID)
	}

	// 5. HOLD the zero-payload L6 socket open while executing Milestone 1 +
	//    mismatch-only bypass observer + Milestone 2 (<= 500 ms) GET /connections!
	attr := l6Coord.AwaitAttribution(ctx, handle, ring.L6AttributionOptions{
		LocalClientAddr:       localAddr,
		ExpectedRingOutbounds: []string{store.RingProxy, "hoopa-ring"},
		CoreIdentityVerified:  coreIdentityVerified,
		FetchConnections:      fetchConns,
		CloseConnection:       closeConn,
		CloseClientSocket:     func() { _ = conn.Close() },
	})
	// Close the zero-payload socket only AFTER attribution finishes.
	_ = conn.Close()

	evNow := localEvidenceNow(time.Now().UTC())
	var tunnelID *string
	if attr.MatchedConnectionID != "" {
		id := attr.MatchedConnectionID
		tunnelID = &id
	}
	clientVerdict := doctor.ClientPathVerdict{
		Status:               attr.Status,
		State:                attr.State,
		Code:                 attr.Code,
		RouteRef:             attr.RouteRef,
		CoreIdentityVerified: attr.CoreIdentityVerified,
		BridgeHit:            attr.BridgeHit,
		TunnelStreamID:       tunnelID,
		Observation:          evNow,
	}
	transportVerified := attr.Status == "attributed" && attr.State == "ring" && selfCheck.Status == "pass"
	appOutcome := "skipped"
	if transportVerified {
		// Safe zero-payload TCP handshake verified; zero application bytes sent.
		appOutcome = "inconclusive_no_app_probe"
	}
	return &doctor.RouteDiagnosticEvidence{
		Route:                routeName,
		Ingress:              doctor.SignalVerdict{Status: "pass", Code: doctor.Ptr("http_200"), Observation: evNow},
		ClientPath:           clientVerdict,
		InvalidPortSelfCheck: selfCheck,
		TransportVerified:    doctor.Ptr(transportVerified),
		ApplicationVerified:  nil,
		ApplicationOutcome:   appOutcome,
	}, "", nil
}

func runL6InvalidPortSelfCheck(ctx context.Context, proxyAddr, targetHost string) doctor.SignalVerdict {
	ev := localEvidenceNow(time.Now().UTC())
	// 1. Negative control: guaranteed-unused loopback proxy port MUST fail refused.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return doctor.SignalVerdict{Status: "unknown", Code: doctor.Ptr("self_check_setup_failed"), Observation: ev}
	}
	badProxy := ln.Addr().String()
	_ = ln.Close()
	dCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	badConn, dialErr := (&net.Dialer{}).DialContext(dCtx, "tcp", badProxy)
	cancel()
	if dialErr == nil {
		_ = badConn.Close()
		return doctor.SignalVerdict{Status: "fail", Code: doctor.Ptr("bypass_detected"), Observation: ev}
	}

	// 2. Invalid destination port 0 through the live Mihomo proxy MUST fail closed:
	//    either non-2xx HTTP response OR immediate tunnel close (Mihomo's mixed
	//    HTTP CONNECT listener sends optimistic HTTP 200 before dialing upstream,
	//    then closes the socket immediately when the bridge rejects port 0).
	pCtx, pCancel := context.WithTimeout(ctx, time.Second)
	conn, err := (&net.Dialer{}).DialContext(pCtx, "tcp", proxyAddr)
	pCancel()
	if err != nil {
		return doctor.SignalVerdict{Status: "unknown", Code: doctor.Ptr("proxy_unreachable"), Observation: ev}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = fmt.Fprintf(conn, "CONNECT %s:0 HTTP/1.1\r\nHost: %s:0\r\n\r\n", targetHost, targetHost)
	br := bufio.NewReaderSize(conn, 1024)
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err == nil && resp != nil {
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			var probe [1]byte
			_, readErr := br.Read(probe[:])
			var ne net.Error
			if readErr == nil || (errors.As(readErr, &ne) && ne.Timeout()) {
				return doctor.SignalVerdict{Status: "fail", Code: doctor.Ptr("bypass_detected"), Observation: ev}
			}
		}
	}
	return doctor.SignalVerdict{Status: "pass", Code: doctor.Ptr("proxy_refused"), Observation: ev}
}

// ============================================================================
// Offline Ring Doctor (Zero Daemon / Zero Network / Zero Writes)
// ============================================================================

func OfflineRingDoctor(ctx context.Context, paths store.Paths) (doctor.RingDiagnosticReport, error) {
	now := time.Now().UTC()
	stateRO, err := paths.PrecheckStateOwnerReadOnly()
	if err != nil {
		return doctor.RingDiagnosticReport{}, err
	}
	if stateRO != nil {
		_ = stateRO.Close()
	}
	cfg := store.DefaultRingConfig()
	if root, err := store.OpenRootReadOnly(paths.ConfigDir); err == nil {
		defer root.Close()
		loaded, _, loadErr := store.LoadRingConfig(root)
		if loadErr != nil {
			return doctor.RingDiagnosticReport{}, loadErr
		}
		cfg = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		return doctor.RingDiagnosticReport{}, err
	}

	var pluginMismatch bool
	var pluginReason string
	if depRep, depErr := deps.ManageRing(ctx, paths, deps.Request{Tool: binselect.RingTool, Action: "check"}); depErr == nil && !depRep.Ready {
		if depRep.Disk != nil {
			pluginMismatch = true
			pluginReason = "version_mismatch"
		} else if _, statErr := os.Lstat(filepath.Join(paths.StateDir, "deps", binselect.RingTool, "selected.json")); statErr == nil {
			pluginMismatch = true
			pluginReason = "checksum_mismatch"
		}
	}

	report := doctor.BuildRingDiagnosticReport(doctor.RingDiagnosticInput{
		Now: now,
		Permissions: doctor.DiagnosticPermissionInput{
			AuthUnavailable:     true,
			PluginReady:         false,
			DiagnosticsPassive:  cfg.Diagnostics.Passive,
			ActiveProbesEnabled: cfg.Diagnostics.ActiveProbes,
		},
		RootCauses: doctor.RootCauseInput{
			Now:                    now,
			PluginIdentityMismatch: pluginMismatch,
			PluginIdentityReason:   pluginReason,
		},
	})
	report.Observation = doctor.RingEvidence{
		Source:     "cache",
		ObservedAt: doctor.Ptr(now.Format(time.RFC3339)),
		AgeMS:      doctor.Ptr(uint64(0)),
		Freshness:  "unknown",
		Confidence: "unknown",
		Coverage:   "partial",
	}
	return report, nil
}

// ============================================================================
// Live Watch -> IncidentTracker -> RingEventJournal & Background Probe Ticker
// ============================================================================

func (s *Server) onRingWatchEvent(item ring.HistoryItemDTO) {
	if s.ring == nil {
		return
	}
	_, tracker := s.ensureRingDiagnostics()
	at, err := time.Parse(time.RFC3339, item.ObservedAt)
	if err != nil {
		at = time.Now().UTC()
	}
	snap := s.ring.Snapshot()
	instID := snap.InstanceID
	if instID == "" {
		instID = item.InstanceID
	}

	var events []doctor.IncidentEvent
	hub := s.ring.ObserveHub()
	hubStatus, hubHas, _ := hub.CachedStatus()
	hubRelay, _ := hub.LatestRelay()
	netchecks := s.recentRingNetchecks()
	obsGen := uint64(1)
	if hubHas && hubStatus.ObservationGeneration > 0 {
		obsGen = hubStatus.ObservationGeneration
	}

	switch item.Kind {
	case "gate_update":
		if item.GateSnapshot != nil {
			s.observeRingGateCounters(instID, *item.GateSnapshot)
			if item.GateSnapshot.Counts.RejectedByCode["peer_denied"] > 0 && snap.AuthGeneration > 0 {
				s.recordRingPolicyDenial(snap.AuthGeneration, "peer_denied", "", item.GateSnapshot.Port)
			}
		}
	case "relay_update":
		if item.RelaySnapshot != nil {
			s.observeRingRelayCounters(instID, item.RelaySnapshot)
		}
	}

	s.ringDiagMu.Lock()
	switch item.Kind {
	case "gap":
		reason := "upstream_gap"
		if item.Code != nil && *item.Code != "" {
			reason = *item.Code
		}
		if ev := tracker.ObserveGap(at, instID, item.Seq, reason); ev != nil {
			events = append(events, *ev)
		}
		if reason == "aborted" || reason == "plugin_failed" || reason == "watch_frame_invalid" || snap.Phase == "blocked" {
			if ev := tracker.ObservePluginFailure(true, reason, at, instID, item.Seq); ev != nil {
				events = append(events, *ev)
			}
		}
	case "path_transition":
		if item.PeerAlias != nil && *item.PeerAlias != "" {
			events = append(events, tracker.ObservePath(*item.PeerAlias, obsGen, item.Path, item.Region, at, instID, item.Seq)...)
			if item.RTTMS != nil && *item.RTTMS > 0 {
				if ev := tracker.ObserveLatency(*item.PeerAlias, obsGen, item.Path, *item.RTTMS, at, instID, item.Seq); ev != nil {
					events = append(events, *ev)
				}
			}
		}
	case "control_update":
		var expPtr *time.Time
		if hubHas && hubStatus.KeyExpiryAtUnixMS != nil && *hubStatus.KeyExpiryAtUnixMS > 0 {
			exp := time.UnixMilli(int64(*hubStatus.KeyExpiryAtUnixMS)).UTC()
			expPtr = &exp
		} else if !snap.IdentityAndDirectory.KeyExpiryAt.IsZero() {
			exp := snap.IdentityAndDirectory.KeyExpiryAt
			expPtr = &exp
		}
		if ev := tracker.ObserveKeyExpiry(expPtr, at, instID, item.Seq); ev != nil {
			events = append(events, *ev)
		}
		var cc *bool
		backendRunning := false
		if hubHas {
			cc = hubStatus.ControlConnected
			backendRunning = hubStatus.BackendState == "running" || hubStatus.BackendState == "Running"
		}
		if item.Code != nil && *item.Code == "control_disconnected" {
			f := false
			cc = &f
			backendRunning = true
		}
		if ev := tracker.ObserveControlState(cc, backendRunning, at, instID, item.Seq); ev != nil {
			events = append(events, *ev)
		}
		if snap.Phase == "blocked" {
			if ev := tracker.ObservePluginFailure(true, "plugin_blocked", at, instID, item.Seq); ev != nil {
				events = append(events, *ev)
			}
		} else if cc != nil && *cc && snap.Phase == "ready" {
			if ev := tracker.ObservePluginFailure(false, "", at, instID, item.Seq); ev != nil {
				events = append(events, *ev)
			}
		}
	case "relay_update":
		requested := snap.Desired.Relay || snap.Effective.Relay || (item.RelaySnapshot != nil && item.RelaySnapshot.Configured)
		var rs ring.RingRelayStatus
		if item.RelaySnapshot != nil {
			rs.Configured = item.RelaySnapshot.Configured
			rs.Authorized = item.RelaySnapshot.Authorized
			rs.Bound = item.RelaySnapshot.Bound
			rs.ActiveCount = item.RelaySnapshot.ActiveCount
		}
		cause := inferRelayUnavailableCause(rs, hubRelay, snap.Effective.Relay || requested, obsGen, netchecks)
		var activeCnt *uint64
		if item.RelaySnapshot != nil {
			activeCnt = item.RelaySnapshot.ActiveCount
		}
		if ev := tracker.ObserveRelayState(requested, cause, activeCnt, at, instID, item.Seq); ev != nil {
			events = append(events, *ev)
		}
	}
	s.ringDiagMu.Unlock()

	for _, ev := range events {
		if ev.Warning != nil && s.ring.ObserveHub() != nil {
			s.ring.ObserveHub().EmitWarning(doctorWarningToRingDTO(*ev.Warning), ev.ScopeName, ev.ObservedAt)
		}
		s.recordRingIncidentEvent(ev, instID, item.Seq)
	}
}

func (s *Server) recordRingIncidentEvent(ev doctor.IncidentEvent, instanceID string, seq uint64) {
	if s.ringJournal == nil || s.state == nil || instanceID == "" {
		return
	}
	if notify.RingScope(ev.EventType) == "" {
		return
	}
	transition := notify.TransitionOpened
	forceEscalate := false
	switch ev.Transition {
	case "recovered":
		transition = notify.TransitionRecovered
	case "escalated":
		forceEscalate = true
	}
	sev := ev.Severity
	if sev == "" {
		sev = notify.SeverityWarning
	}
	scopeID := ev.ScopeName
	if scopeID == "" {
		scopeID = "workspace"
	}
	evidence := notify.RingEvidence{Coverage: "complete"}
	if ev.Warning != nil {
		evidence.Region = ev.Warning.Region
		if ev.Warning.PreviousPath != nil {
			evidence.PreviousPath = *ev.Warning.PreviousPath
		}
		if ev.Warning.CurrentPath != nil {
			evidence.Path = *ev.Warning.CurrentPath
		}
		evidence.RTTMillis = ev.Warning.CurrentRTTMS
		evidence.DeltaMillis = ev.Warning.DeltaRTTMS
		if ev.Warning.DurationSec != nil {
			ms := *ev.Warning.DurationSec * 1000
			evidence.DurationMillis = &ms
		}
	}
	if !s.beginRingEvent() {
		return
	}
	go func() {
		defer s.ringEventWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.ringJournal.Record(ctx, RingEvent{
			Source:        "ipn",
			InstanceID:    instanceID,
			ScopeID:       scopeID,
			Sequence:      seq,
			Code:          ev.EventType,
			Severity:      sev,
			Transition:    transition,
			ForceEscalate: forceEscalate,
			OccurredAt:    ev.ObservedAt,
			Evidence:      evidence,
		})
	}()
}

// runRingBackgroundProbe executes one bounded background Disco probe when
// diagnostics.active_probes: true and background diagnostics are authorized.
// It uses trigger="background" and yields immediately to explicit demand.
func (s *Server) runRingBackgroundProbe(ctx context.Context) {
	if s.ring == nil {
		return
	}
	now := time.Now().UTC()
	perms := doctor.EvaluateDiagnosticPermissions(s.ringDiagnosticPermissionInput(ctx, now))
	if !perms.BackgroundActive {
		return
	}
	peers := s.ring.ObserveHub().CachedPeers()
	if len(peers) == 0 {
		return
	}
	budget, tracker := s.ensureRingDiagnostics()
	snap := s.ring.Snapshot()
	for _, p := range peers {
		if ctx.Err() != nil {
			return
		}
		if p.PeerStableID == "" {
			continue
		}
		lease, err := budget.Acquire(ctx, RingProbeRequest{
			Trigger:             RingProbeTriggerBackground,
			Stage:               RingProbeStagePing,
			PeerID:              p.PeerStableID,
			ExplicitEligible:    perms.ExplicitActive,
			ActiveProbesEnabled: perms.BackgroundActive,
		})
		if err != nil {
			continue
		}
		resp, pingErr := s.ring.Ping(lease.Ctx, wire.PingRequest{
			PeerRef:   p.PeerStableID,
			Method:    "disco",
			Samples:   3,
			TimeoutMS: 2000,
			Trigger:   RingProbeTriggerBackground,
		})
		lease.Release()
		if pingErr != nil {
			return
		}
		ok := false
		for _, sm := range resp.Samples {
			if sm.Result == "ok" {
				ok = true
				break
			}
		}
		alias := p.Alias
		if alias == "" {
			alias = p.PeerStableID
		}
		st, hasSt, _ := s.ring.ObserveHub().CachedStatus()
		localFault := hasSt && st.ControlConnected != nil && !*st.ControlConnected
		var bgEvents []doctor.IncidentEvent
		s.ringDiagMu.Lock()
		if ev := tracker.ObservePeerReachability(alias, resp.ObservationGeneration, ok, localFault, time.Now().UTC(), snap.InstanceID, resp.ObservationGeneration); ev != nil {
			bgEvents = append(bgEvents, *ev)
		}
		for _, sm := range resp.Samples {
			if !sm.Warmup && sm.Result == "ok" && sm.RTTMS != nil && *sm.RTTMS > 0 {
				obsAt := time.UnixMilli(int64(sm.ObservedAtUnixMS)).UTC()
				if sm.ObservedAtUnixMS == 0 {
					obsAt = time.Now().UTC()
				}
				if ev := tracker.ObserveLatency(alias, resp.ObservationGeneration, sm.Path, *sm.RTTMS, obsAt, snap.InstanceID, resp.ObservationGeneration*100+sm.Index); ev != nil {
					bgEvents = append(bgEvents, *ev)
				}
			}
		}
		s.ringDiagMu.Unlock()
		for _, ev := range bgEvents {
			if ev.Warning != nil {
				s.ring.ObserveHub().EmitWarning(doctorWarningToRingDTO(*ev.Warning), p.PeerStableID, ev.ObservedAt)
			}
			s.recordRingIncidentEvent(ev, snap.InstanceID, resp.ObservationGeneration)
		}
		// At most one peer probe per background tick to stay well within budgets.
		return
	}
}
