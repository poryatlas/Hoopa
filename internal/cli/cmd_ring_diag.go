package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func (a App) ringDiagCommand(inv Invocation, op string, args []string) error {
	switch op {
	case "watch":
		return a.ringWatchCommand(inv, args)
	case "peers":
		return a.ringPeersCommand(inv, args)
	case "ping":
		return a.ringPingCommand(inv, args)
	case "netcheck":
		return a.ringNetcheckCommand(inv, args)
	case "doctor":
		return a.ringDoctorCommand(inv, args)
	case "history":
		return a.ringHistoryCommand(inv, args)
	case "logs":
		return a.ringLogsCommand(inv, args)
	default:
		return commandUsage("unknown Ring diagnostic command", ringSynopsis(""))
	}
}

func validCLIRingPeer(raw string) bool {
	if len(raw) == 0 || len(raw) > 128 || strings.HasPrefix(raw, "-") {
		return false
	}
	for _, r := range raw {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}

func parseBoundedIntFlag(raw string, minVal, maxVal int) (int, bool) {
	if raw == "" || strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "+") {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= minVal && n <= maxVal && strconv.Itoa(n) == raw
}

// ============================================================================
// hoopa ring watch [--peer PEER] [--since CURSOR]
// ============================================================================

func (a App) ringWatchCommand(inv Invocation, args []string) error {
	invalid := commandUsage("invalid Ring watch arguments", ringSynopsis("watch"))
	flags := commandFlags("ring watch")
	var peer, since string
	flags.StringVar(&peer, "peer", "", "filter events by peer")
	flags.StringVar(&since, "since", "", "resume from opaque watch cursor")
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}
	if flagPresent(flags, "peer") && !validCLIRingPeer(peer) {
		return invalid
	}
	if flagPresent(flags, "since") && (since == "" || strings.HasPrefix(since, "-") || len(since) > 512) {
		return invalid
	}
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	ctx := inv.signalContext
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := client.openRingWatch(ctx, peer, since)
	if err != nil {
		if ctx.Err() != nil {
			return errStreamInterrupted
		}
		return err
	}
	defer res.Body.Close()

	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, ring.PublicWatchMaxLine), ring.PublicWatchMaxLine+1024)
	emitted := false
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		if inv.JSON {
			if _, err := inv.Stdout.Write(append(append([]byte(nil), line...), '\n')); err != nil {
				return err
			}
			emitted = true
			continue
		}
		if err := renderWatchFrameHuman(inv.Stdout, line); err != nil {
			return err
		}
		emitted = true
	}
	if ctx.Err() != nil {
		if emitted {
			return errStreamInterrupted
		}
		return ctx.Err()
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func renderWatchFrameHuman(w io.Writer, line []byte) error {
	var frame struct {
		Type       string          `json:"type"`
		Seq        *uint64         `json:"seq"`
		Watermark  *uint64         `json:"watermark_seq"`
		ObservedAt string          `json:"observed_at"`
		Cursor     *string         `json:"cursor"`
		Data       json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(line, &frame); err != nil {
		_, err = fmt.Fprintln(w, string(line))
		return err
	}
	switch frame.Type {
	case "snapshot_begin":
		var d struct {
			PeerTotal  uint64            `json:"peer_total"`
			ChunkCount uint64            `json:"chunk_count"`
			Status     ring.PublicStatus `json:"status"`
		}
		_ = json.Unmarshal(frame.Data, &d)
		_, err := fmt.Fprintf(w, "%s [snapshot_begin] phase=%s peers=%d chunks=%d\n", frame.ObservedAt, d.Status.Phase, d.PeerTotal, d.ChunkCount)
		return err
	case "snapshot_peers":
		var d ring.PublicSnapshotPeersData
		_ = json.Unmarshal(frame.Data, &d)
		_, err := fmt.Fprintf(w, "%s [snapshot_peers] chunk=%d count=%d\n", frame.ObservedAt, d.ChunkIndex, len(d.Peers))
		return err
	case "snapshot_end":
		var d ring.PublicSnapshotEndData
		_ = json.Unmarshal(frame.Data, &d)
		cur := ""
		if frame.Cursor != nil {
			cur = *frame.Cursor
		}
		_, err := fmt.Fprintf(w, "%s [snapshot_end] peers=%d cursor=%s\n", frame.ObservedAt, d.PeerTotal, cur)
		return err
	case "gap":
		var d ring.PublicGapData
		_ = json.Unmarshal(frame.Data, &d)
		_, err := fmt.Fprintf(w, "%s [gap] reason=%s head_seq=%d\n", frame.ObservedAt, d.Reason, d.HeadSeq)
		return err
	case "heartbeat":
		var wm uint64
		if frame.Watermark != nil {
			wm = *frame.Watermark
		}
		_, err := fmt.Fprintf(w, "%s [heartbeat] watermark=%d\n", frame.ObservedAt, wm)
		return err
	case "event":
		var item ring.HistoryItemDTO
		_ = json.Unmarshal(frame.Data, &item)
		var seq uint64
		if frame.Seq != nil {
			seq = *frame.Seq
		}
		peerStr := "-"
		if item.PeerAlias != nil && *item.PeerAlias != "" {
			peerStr = *item.PeerAlias
		}
		codeStr := ""
		if item.Code != nil && *item.Code != "" {
			codeStr = " code=" + *item.Code
		}
		_, err := fmt.Fprintf(w, "%s [event #%d] kind=%s peer=%s path=%s%s\n", frame.ObservedAt, seq, item.Kind, peerStr, item.Path, codeStr)
		return err
	default:
		_, err := fmt.Fprintf(w, "%s [%s]\n", frame.ObservedAt, frame.Type)
		return err
	}
}

// ============================================================================
// hoopa ring peers
// ============================================================================

func (a App) ringPeersCommand(inv Invocation, args []string) error {
	if len(args) != 0 {
		return commandUsage("invalid Ring peers arguments", ringSynopsis("peers"))
	}
	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	data, err := client.callRing(ctx, "peers", nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var resp struct {
		Items       []ring.PeerDTO      `json:"items"`
		NextCursor  *string             `json:"next_cursor"`
		Observation ring.PublicEvidence `json:"observation"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}
	fmt.Fprintf(inv.Stdout, "Observation: source=%s freshness=%s confidence=%s coverage=%s\n",
		resp.Observation.Source, resp.Observation.Freshness, resp.Observation.Confidence, resp.Observation.Coverage)
	if len(resp.Items) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No peers.")
		return err
	}
	table := opsTable(inv.Stdout)
	fmt.Fprintln(table, "ALIAS\tID\tONLINE\tPATH\tHOME_DERP\tRTT_MS\tFRESHNESS\tOBSERVED_AT")
	for _, p := range resp.Items {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			opsCell(p.Alias), opsCell(p.ID), fmtBoolPtr(p.Online), opsCell(p.Path),
			fmtUint16Ptr(p.HomeDERP), fmtFloatPtr(p.RTTMS), opsCell(p.Observation.Freshness), fmtStrPtr(p.Observation.ObservedAt))
	}
	return table.Flush()
}

// ============================================================================
// hoopa ring ping PEER [--method disco|tsmp] [--samples N | --count N]
// ============================================================================

func (a App) ringPingCommand(inv Invocation, args []string) error {
	invalid := commandUsage("invalid Ring ping arguments", ringSynopsis("ping"))
	var posPeer string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		posPeer, args = args[0], args[1:]
	}
	flags := commandFlags("ring ping")
	var method, samplesStr, countStr string
	flags.StringVar(&method, "method", "disco", "ping method: disco or tsmp")
	flags.StringVar(&samplesStr, "samples", "", "number of samples (1-10)")
	flags.StringVar(&countStr, "count", "", "alias for --samples (1-10)")
	if duplicateRingFlags(args) || flags.Parse(args) != nil {
		return invalid
	}
	if flags.NArg() > 1 || (flags.NArg() == 1 && posPeer != "") {
		return invalid
	}
	if flags.NArg() == 1 {
		posPeer = flags.Arg(0)
	}
	if !validCLIRingPeer(posPeer) {
		return invalid
	}
	if flagPresent(flags, "method") && method != "disco" && method != "tsmp" {
		return invalid
	}
	hasSamples := flagPresent(flags, "samples")
	hasCount := flagPresent(flags, "count")
	if hasSamples && hasCount {
		return invalid
	}
	samples := 5
	if hasSamples || hasCount {
		raw := samplesStr
		if hasCount {
			raw = countStr
		}
		var ok bool
		samples, ok = parseBoundedIntFlag(raw, 1, 10)
		if !ok {
			return invalid
		}
	}

	ctx, cancel := inv.v2CommandContext(35 * time.Second)
	defer cancel()
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	body := map[string]any{
		"request_id": newRingRequestID(),
		"peer":       posPeer,
		"method":     method,
		"samples":    samples,
	}
	data, err := client.callRing(ctx, "ping", body)
	if err != nil {
		return err
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var probe doctor.ProbeDTO
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	return renderProbeHuman(inv.Stdout, probe)
}

func renderProbeHuman(w io.Writer, p doctor.ProbeDTO) error {
	fmt.Fprintf(w, "Ping %s (%s): attempted=%d stable_path=%s probe_induced_change=%s p50_ms=%s jitter_ms=%s\n",
		p.PeerAlias, p.Method, p.Attempted, fmtStrPtr(p.StablePath), fmtBoolPtr(p.ProbeInducedChange),
		fmtFloatPtr(p.P50MS), fmtFloatPtr(p.JitterMS))
	table := opsTable(w)
	fmt.Fprintln(table, "SAMPLE\tWARMUP\tRESULT\tPATH\tRTT_MS\tREGION\tCODE")
	for _, s := range p.Samples {
		fmt.Fprintf(table, "%d\t%t\t%s\t%s\t%s\t%s\t%s\n",
			s.Index, s.Warmup, s.Result, s.Path, fmtFloatPtr(s.RTTMS), fmtUint16Ptr(s.Region), fmtStrPtr(s.Code))
	}
	return table.Flush()
}

// ============================================================================
// hoopa ring netcheck [--standalone | --active] [--timeout DUR]
// ============================================================================

func (a App) ringNetcheckCommand(inv Invocation, args []string) error {
	invalid := commandUsage("invalid Ring netcheck arguments", ringSynopsis("netcheck"))
	flags := commandFlags("ring netcheck")
	var standalone, active bool
	var timeoutStr string
	flags.BoolVar(&standalone, "standalone", false, "run standalone host underlay probe")
	flags.BoolVar(&active, "active", false, "alias for --standalone")
	flags.StringVar(&timeoutStr, "timeout", "", "standalone probe timeout (<= 10s)")
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}
	hasStandalone := flagPresent(flags, "standalone")
	hasActive := flagPresent(flags, "active")
	if hasStandalone && hasActive {
		return invalid
	}
	isStandalone := standalone || active
	body := map[string]any{"request_id": newRingRequestID()}
	if isStandalone {
		body["standalone"] = true
	}
	if flagPresent(flags, "timeout") {
		if !isStandalone {
			return invalid
		}
		d, err := time.ParseDuration(timeoutStr)
		if err != nil || d <= 0 || d > 10*time.Second || d%time.Millisecond != 0 {
			return invalid
		}
		body["timeout_ms"] = uint16(d / time.Millisecond)
	}

	ctx, cancel := inv.v2CommandContext(20 * time.Second)
	defer cancel()
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	data, err := client.callRing(ctx, "netcheck", body)
	if err != nil {
		return err
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var nc doctor.NetcheckDTO
	if err := json.Unmarshal(data, &nc); err != nil {
		return err
	}
	return renderNetcheckHuman(inv.Stdout, nc)
}

func renderNetcheckHuman(w io.Writer, nc doctor.NetcheckDTO) error {
	fmt.Fprintf(w, "Netcheck: source=%s freshness=%s confidence=%s coverage=%s observed_at=%s\n",
		nc.Source, nc.Observation.Freshness, nc.Observation.Confidence, nc.Observation.Coverage, fmtStrPtr(nc.Observation.ObservedAt))
	fmt.Fprintf(w, "NAT: udp=%s(send=%s) ipv4=%s(send=%s) ipv6=%s(send=%s) mapping_varies=%s\n",
		fmtBoolPtr(nc.NAT.UDP), fmtBoolPtr(nc.NAT.UDPSendOK),
		fmtBoolPtr(nc.NAT.IPv4), fmtBoolPtr(nc.NAT.IPv4SendOK),
		fmtBoolPtr(nc.NAT.IPv6), fmtBoolPtr(nc.NAT.IPv6SendOK),
		fmtBoolPtr(nc.NAT.MappingVariesByDestination))
	if nc.NAT.PortMapping != nil {
		fmt.Fprintf(w, "Port mapping: upnp=%s pmp=%s pcp=%s\n",
			fmtBoolPtr(nc.NAT.PortMapping.UPnP), fmtBoolPtr(nc.NAT.PortMapping.PMP), fmtBoolPtr(nc.NAT.PortMapping.PCP))
	}
	if len(nc.DERPRegions) > 0 {
		table := opsTable(w)
		fmt.Fprintln(table, "REGION\tNAME\tLATENCY_MS\tMETRIC\tFRESHNESS")
		for _, r := range nc.DERPRegions {
			fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\n",
				r.ID, fmtStrPtr(r.Name), fmtFloatPtr(r.LatencyMS), r.Metric, r.Observation.Freshness)
		}
		return table.Flush()
	}
	return nil
}

// ============================================================================
// hoopa ring doctor [--offline | --peer PEER [--port PORT [--route ROUTE]]]
// ============================================================================

func (a App) ringDoctorCommand(inv Invocation, args []string) error {
	invalid := commandUsage("invalid Ring doctor arguments", ringSynopsis("doctor"))
	flags := commandFlags("ring doctor")
	var offline bool
	var peer, portStr, routeName string
	flags.BoolVar(&offline, "offline", false, "run local read-only checks without daemon")
	flags.StringVar(&peer, "peer", "", "target peer for L4+ active diagnostics")
	flags.StringVar(&portStr, "port", "", "target TCP port for L5+ diagnostics (requires --peer)")
	flags.StringVar(&routeName, "route", "", "managed route for L6 full-route check (requires --peer and --port)")
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}
	hasPeer := flagPresent(flags, "peer")
	hasPort := flagPresent(flags, "port")
	hasRoute := flagPresent(flags, "route")
	if offline && (hasPeer || hasPort || hasRoute) {
		return invalid
	}
	if hasPeer && !validCLIRingPeer(peer) {
		return invalid
	}
	var port uint16
	if hasPort {
		if !hasPeer {
			return invalid
		}
		var ok bool
		port, ok = parsePortFlag(portStr)
		if !ok {
			return invalid
		}
	}
	if hasRoute {
		if !hasPeer || !hasPort || store.ValidateRouteName(routeName) != nil {
			return invalid
		}
	}

	ctx, cancel := inv.v2CommandContext(60 * time.Second)
	defer cancel()
	var data json.RawMessage
	var err error
	if offline {
		rep, e := daemon.OfflineRingDoctor(ctx, inv.Paths)
		if e != nil {
			return e
		}
		if ringReportHasFailure(rep) {
			if !inv.JSON {
				if renderErr := renderRingDoctorHuman(inv.Stdout, rep); renderErr != nil {
					return renderErr
				}
			}
			return &store.ErrorInfo{
				Code:     "diagnostic_failed",
				Message:  "Offline Ring diagnostic detected failures",
				ExitCode: ExitRuntime,
				Details: map[string]any{
					"layers":         rep.Layers,
					"netcheck":       rep.Netcheck,
					"probe":          rep.Probe,
					"route_evidence": rep.RouteEvidence,
					"findings":       rep.Findings,
					"observation":    rep.Observation,
				},
			}
		}
		data, err = json.Marshal(rep)
	} else {
		client, e := a.openControlClientV2(inv.Paths)
		if e != nil {
			return e
		}
		body := map[string]any{"request_id": newRingRequestID()}
		if hasPeer {
			body["peer"] = peer
		}
		if hasPort {
			body["port"] = port
		}
		if hasRoute {
			body["route"] = routeName
		}
		data, err = client.callRing(ctx, "diagnose", body)
	}
	if err != nil {
		if !inv.JSON {
			var info *store.ErrorInfo
			if errors.As(err, &info) && info.Details != nil && info.Details["layers"] != nil {
				if raw, mErr := json.Marshal(info.Details); mErr == nil {
					var rep doctor.RingDiagnosticReport
					if json.Unmarshal(raw, &rep) == nil {
						_ = renderRingDoctorHuman(inv.Stdout, rep)
					}
				}
			}
		}
		return err
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var report doctor.RingDiagnosticReport
	if err := json.Unmarshal(data, &report); err != nil {
		return err
	}
	return renderRingDoctorHuman(inv.Stdout, report)
}

func ringReportHasFailure(r doctor.RingDiagnosticReport) bool {
	for _, l := range r.Layers {
		if l.Outcome == "fail" {
			return true
		}
	}
	return false
}

func renderRingDoctorHuman(w io.Writer, r doctor.RingDiagnosticReport) error {
	fmt.Fprintf(w, "Ring Doctor (source=%s freshness=%s)\n", r.Observation.Source, r.Observation.Freshness)
	table := opsTable(w)
	fmt.Fprintln(table, "LAYER\tSTATUS\tOUTCOME\tCODE")
	for _, l := range r.Layers {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", l.Level, l.Status, l.Outcome, fmtStrPtr(l.Code))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if r.Netcheck != nil {
		fmt.Fprintln(w)
		if err := renderNetcheckHuman(w, *r.Netcheck); err != nil {
			return err
		}
	}
	if r.Probe != nil {
		fmt.Fprintln(w)
		if err := renderProbeHuman(w, *r.Probe); err != nil {
			return err
		}
	}
	if r.RouteEvidence != nil {
		re := r.RouteEvidence
		fmt.Fprintf(w, "\nRoute L6 (%s): ingress=%s(%s) client_path=%s/%s(%s) invalid_port_self_check=%s(%s) transport_verified=%s application_outcome=%s\n",
			re.Route, re.Ingress.Status, fmtStrPtr(re.Ingress.Code),
			re.ClientPath.Status, re.ClientPath.State, fmtStrPtr(re.ClientPath.Code),
			re.InvalidPortSelfCheck.Status, fmtStrPtr(re.InvalidPortSelfCheck.Code),
			fmtBoolPtr(re.TransportVerified), re.ApplicationOutcome)
	}
	if len(r.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  [%s] %s (confidence=%s scope=%s) -> %s\n",
				f.Severity, f.Code, f.Confidence, f.ScopeKind, f.RecommendedAction)
			for _, c := range f.PossibleCauses {
				fmt.Fprintf(w, "    cause: %s (confidence=%s)\n", c.Code, c.Confidence)
			}
		}
	}
	return nil
}

// ============================================================================
// hoopa ring history [--peer PEER] [--since DUR|RFC3339] [--limit N]
// ============================================================================

func parseHistorySince(raw string, now time.Time) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return "", false
	}
	if d, err := time.ParseDuration(raw); err == nil {
		if d <= 0 {
			return "", false
		}
		return now.UTC().Add(-d).Format(time.RFC3339), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC().Format(time.RFC3339), true
	}
	return "", false
}

func (a App) ringHistoryCommand(inv Invocation, args []string) error {
	invalid := commandUsage("invalid Ring history arguments", ringSynopsis("history"))
	flags := commandFlags("ring history")
	var peer, sinceStr, limitStr string
	flags.StringVar(&peer, "peer", "", "filter history by peer")
	flags.StringVar(&sinceStr, "since", "", "lower time bound (Go duration or RFC3339)")
	flags.StringVar(&limitStr, "limit", "", "maximum items (1-1000, default 100)")
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}
	q := url.Values{}
	if flagPresent(flags, "peer") {
		if !validCLIRingPeer(peer) {
			return invalid
		}
		q.Set("peer", peer)
	}
	if flagPresent(flags, "since") {
		utcSince, ok := parseHistorySince(sinceStr, time.Now().UTC())
		if !ok {
			return invalid
		}
		q.Set("since", utcSince)
	}
	if flagPresent(flags, "limit") {
		limit, ok := parseBoundedIntFlag(limitStr, 1, 1000)
		if !ok {
			return invalid
		}
		q.Set("limit", strconv.Itoa(limit))
	}

	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	op := "history"
	if len(q) > 0 {
		op += "?" + q.Encode()
	}
	data, err := client.callRing(ctx, op, nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var page ring.HistoryPage
	if err := json.Unmarshal(data, &page); err != nil {
		return err
	}
	fmt.Fprintf(inv.Stdout, "History: coverage=%s gapped=%t from=%s to=%s\n",
		page.Coverage, page.Gapped, fmtStrPtr(page.From), fmtStrPtr(page.To))
	if len(page.Items) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No history entries.")
		return err
	}
	table := opsTable(inv.Stdout)
	fmt.Fprintln(table, "SEQ\tTIME\tKIND\tPEER\tPREV\tPATH\tRTT_MS\tDELTA_MS\tREGION\tCODE")
	for _, it := range page.Items {
		fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Seq, it.ObservedAt, it.Kind, fmtStrPtr(it.PeerAlias), fmtStrPtr(it.PreviousPath),
			it.Path, fmtFloatPtr(it.RTTMS), fmtFloatPtr(it.DeltaRTTMS), fmtUint16Ptr(it.Region), fmtStrPtr(it.Code))
	}
	return table.Flush()
}

// ============================================================================
// hoopa ring logs [--lines N]
// ============================================================================

func (a App) ringLogsCommand(inv Invocation, args []string) error {
	invalid := commandUsage("invalid Ring logs arguments", ringSynopsis("logs"))
	flags := commandFlags("ring logs")
	var linesStr string
	flags.StringVar(&linesStr, "lines", "", "number of log lines (1-1000, default 100)")
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}
	op := "logs"
	if flagPresent(flags, "lines") {
		n, ok := parseBoundedIntFlag(linesStr, 1, 1000)
		if !ok {
			return invalid
		}
		op += "?lines=" + strconv.Itoa(n)
	}

	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	data, err := client.callRing(ctx, op, nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: data})
	}
	var resp struct {
		Lines     []string `json:"lines"`
		Truncated bool     `json:"truncated"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}
	for _, line := range resp.Lines {
		if _, err := fmt.Fprintln(inv.Stdout, line); err != nil {
			return err
		}
	}
	if len(resp.Lines) == 0 {
		_, err := fmt.Fprintln(inv.Stdout, "No Ring logs.")
		return err
	}
	if resp.Truncated {
		_, err := fmt.Fprintln(inv.Stdout, "(older log lines omitted; increase --lines up to 1000)")
		return err
	}
	return nil
}

// ============================================================================
// Rich Human Projection for `hoopa ring status`
// ============================================================================

func renderRingStatusHuman(w io.Writer, data json.RawMessage) error {
	var st ring.PublicStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	fmt.Fprintf(w, "Phase: %s  Mode: %s  AuthGen: %d  Lockdown: %s\n",
		st.Phase, fmtStrPtr(st.Mode), st.AuthGeneration, fmtBoolPtr(st.Lockdown))
	fmt.Fprintf(w, "Capabilities: desired=%s  effective=%s\n",
		fmtCaps(st.Desired), fmtCapsPtr(st.Effective))
	if st.TemplateArmed != nil {
		fmt.Fprintf(w, "Template armed: %t\n", *st.TemplateArmed)
	}
	if (st.StopReason != nil && *st.StopReason != "") || (st.StopProtection != nil && *st.StopProtection != "") || (st.StopTriggerReason != nil && *st.StopTriggerReason != "") {
		fmt.Fprintf(w, "Stop: reason=%s  protection=%s  trigger=%s\n",
			fmtStrPtr(st.StopReason), fmtStrPtr(st.StopProtection), fmtStrPtr(st.StopTriggerReason))
	}
	if st.AuthorizationKind != nil && *st.AuthorizationKind != "" {
		hardEnd := fmtStrPtr(st.HardEnd)
		if st.HardEnd == nil && st.Effective != nil && *st.Effective != (wire.Capabilities{}) {
			hardEnd = "unbounded"
		}
		line := fmt.Sprintf("Authorization: kind=%s hard_end=%s wire_end=%s",
			*st.AuthorizationKind, hardEnd, fmtStrPtr(st.WireEnd))
		if st.RotateAt != nil && *st.RotateAt != "" {
			line += fmt.Sprintf(" rotate_at=%s", *st.RotateAt)
		}
		if st.AutoRenew != nil {
			line += fmt.Sprintf(" auto_renew=%t", *st.AutoRenew)
		}
		if st.TicketRotation != nil {
			line += fmt.Sprintf(" ticket_rotation=%t", *st.TicketRotation)
		}
		if len(st.LimitedBy) > 0 {
			line += fmt.Sprintf(" limited_by=%s", strings.Join(st.LimitedBy, ","))
		}
		fmt.Fprintln(w, line)
	}
	if st.CapabilityDetails != nil && (st.CapabilityDetails.Outbound != nil || st.CapabilityDetails.Inbound != nil || st.CapabilityDetails.Relay != nil) {
		fmt.Fprintln(w, "Capability details:")
		for _, entry := range []struct {
			name   string
			detail *ring.PublicCapabilityDetail
		}{
			{"outbound", st.CapabilityDetails.Outbound},
			{"inbound", st.CapabilityDetails.Inbound},
			{"relay", st.CapabilityDetails.Relay},
		} {
			if entry.detail == nil {
				continue
			}
			d := entry.detail
			hardEnd := fmtStrPtr(d.HardEnd)
			if d.HardEnd == nil {
				hardEnd = "unbounded"
			}
			line := fmt.Sprintf("  - %s: kind=%s hard_end=%s wire_end=%s auto_renew=%t ticket_rotation=%t",
				entry.name, d.AuthorizationKind, hardEnd, fmtStrPtr(d.WireEnd), d.AutoRenew, d.TicketRotation)
			if d.RotateAt != nil && *d.RotateAt != "" {
				line += fmt.Sprintf(" rotate_at=%s", *d.RotateAt)
			}
			if len(d.LimitedBy) > 0 {
				line += fmt.Sprintf(" limited_by=%s", strings.Join(d.LimitedBy, ","))
			}
			fmt.Fprintln(w, line)
		}
	}
	if cd := st.ClockDiagnostics; cd != nil && ((cd.RecoveryState != "" && cd.RecoveryState != "healthy") || cd.ClockFaultKind != "") {
		line := fmt.Sprintf("Clock diagnostics: fault_kind=%s recovery_state=%s recovery_blocker=%s",
			fmtStrOrDash(cd.ClockFaultKind), fmtStrOrDash(cd.RecoveryState), fmtStrOrDash(cd.RecoveryBlocker))
		if cd.BootMinusMonoMS != nil {
			line += fmt.Sprintf(" boot_minus_mono_ms=%d", *cd.BootMinusMonoMS)
		}
		if cd.UTCMinusBootMS != nil {
			line += fmt.Sprintf(" utc_minus_boot_ms=%d", *cd.UTCMinusBootMS)
		}
		if cd.UTCDeltaMS != nil {
			line += fmt.Sprintf(" utc_delta_ms=%d", *cd.UTCDeltaMS)
		}
		if cd.KernelWakeKnown && cd.KernelWakeCounter != nil {
			line += fmt.Sprintf(" kernel_wake_counter=%d", *cd.KernelWakeCounter)
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintf(w, "Plugin: state=%s version=%s backend=%s identity_match=%s\n",
		st.Plugin.State, fmtStrPtr(st.Plugin.Version), fmtStrPtr(st.Plugin.BackendState), fmtBoolPtr(st.Plugin.IdentityMatch))
	if st.Plugin.LoginOperationID != nil {
		fmt.Fprintf(w, "Login operation: %q\n", *st.Plugin.LoginOperationID)
	}
	fmt.Fprintf(w, "Bridge: state=%s verified=%s\n", st.Bridge.State, fmtBoolPtr(st.Bridge.Verified))
	fmt.Fprintf(w, "Control: connected=%s (source=%s freshness=%s confidence=%s)\n",
		fmtBoolPtr(st.ControlConnected), st.ControlObservation.Source, st.ControlObservation.Freshness, st.ControlObservation.Confidence)
	if st.HomeDERP != nil || st.KeyExpiryAt != nil {
		fmt.Fprintf(w, "Node: home_derp=%s key_expiry=%s key_expiry_remaining_sec=%s\n",
			fmtUint16Ptr(st.HomeDERP), fmtStrPtr(st.KeyExpiryAt), fmtInt64Ptr(st.KeyExpiryRemainingSec))
	}
	if st.ExpiresAt != nil || st.RemainingSec != nil {
		fmt.Fprintf(w, "Session: expires_at=%s remaining_sec=%s\n", fmtStrPtr(st.ExpiresAt), fmtUint64Ptr(st.RemainingSec))
	}
	if st.PeerPathSummary != nil {
		s := st.PeerPathSummary
		fmt.Fprintf(w, "Peers: direct=%d peer_relay=%d derp=%d derp_likely=%d idle=%d unknown=%d\n",
			s.Direct, s.PeerRelay, s.DERP, s.DERPLikely, s.Idle, s.Unknown)
	}
	if st.GateCount != nil {
		fmt.Fprintf(w, "Gates: active=%d\n", *st.GateCount)
		for _, g := range st.ActiveGates {
			fmt.Fprintf(w, "  - %s (port=%d remaining=%ds conns=%d lease=%s)\n",
				g.Name, g.Port, g.RemainingSec, g.ActiveConnections, g.LeaseID)
		}
		if st.ActiveGatesTruncated != nil && *st.ActiveGatesTruncated {
			fmt.Fprintln(w, "  (truncated; run 'hoopa ring list' for all active Gates)")
		}
	} else {
		fmt.Fprintln(w, "Gates: unknown")
	}
	fmt.Fprintf(w, "Relay: configured=%t effective=%s authorized=%s bound=%s active=%s port=%s\n",
		st.Relay.Configured, fmtBoolPtr(st.Relay.Effective), fmtBoolPtr(st.Relay.Authorized),
		fmtBoolPtr(st.Relay.Bound), fmtBoolPtr(st.Relay.Active), fmtUint16Ptr(st.Relay.ReportedUDPPort))
	fmt.Fprintf(w, "Legacy exposure: present=%s ready=%t scopes=%d blockers=%d\n",
		fmtBoolPtr(st.LegacyExposure.LegacyPresent), st.LegacyExposure.Ready, st.LegacyExposure.ScopeCount, st.LegacyExposure.BlockerCount)
	if len(st.DegradationWarnings) > 0 {
		fmt.Fprintln(w, "Degradation warnings:")
		for _, warn := range st.DegradationWarnings {
			fmt.Fprintf(w, "  [%s] %s peer=%s path=%s->%s delta_ms=%s cmd=%q\n",
				warn.Severity, warn.Code, fmtStrPtr(warn.PeerAlias), fmtStrPtr(warn.PreviousPath),
				fmtStrPtr(warn.CurrentPath), fmtFloatPtr(warn.DeltaRTTMS), warn.SuggestedCommand)
		}
		if st.DegradationWarningsTruncated {
			fmt.Fprintln(w, "  (truncated; run 'hoopa ring history' for full warning history)")
		}
	}
	return nil
}

func fmtCaps(c wire.Capabilities) string {
	return fmt.Sprintf("outbound=%t,inbound=%t,relay=%t", c.Outbound, c.Inbound, c.Relay)
}
func fmtCapsPtr(c *wire.Capabilities) string {
	if c == nil {
		return "unknown"
	}
	return fmtCaps(*c)
}
func fmtStrPtr(p *string) string {
	if p == nil || *p == "" {
		return "-"
	}
	return *p
}
func fmtStrOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
func fmtBoolPtr(p *bool) string {
	if p == nil {
		return "unknown"
	}
	return strconv.FormatBool(*p)
}
func fmtUint16Ptr(p *uint16) string {
	if p == nil {
		return "-"
	}
	return strconv.FormatUint(uint64(*p), 10)
}
func fmtUint64Ptr(p *uint64) string {
	if p == nil {
		return "-"
	}
	return strconv.FormatUint(*p, 10)
}
func fmtInt64Ptr(p *int64) string {
	if p == nil {
		return "-"
	}
	return strconv.FormatInt(*p, 10)
}
func fmtFloatPtr(p *float64) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.2f", *p)
}
