package doctor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
)

// Connection is a private projection of the existing unfiltered control view.
// The only public output of an observation is a ClientPath.
type Connection struct {
	ID, Route, Source, Destination, Network, Start, Rule string
	Chains                                               []string
	Upload, Download                                     uint64
}

var ErrSampleLimit = errors.New("connection sample limit reached")

func ValidDestination(raw string) bool { return authority(raw) != "" }

// Normalize without resolving names. Brackets are reserved for IPv6 literals.
func authority(raw string) string {
	host, port, err := net.SplitHostPort(raw)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || host == "" {
		return ""
	}
	port = strconv.Itoa(int(n))
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.Is6() != (raw[0] == '[') {
			return ""
		}
		return net.JoinHostPort(ip.Unmap().String(), port)
	}
	host = strings.TrimSuffix(host, ".")
	if raw[0] == '[' || len(host) > 253 {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func sourceAddr(raw string) netip.AddrPort {
	src, err := netip.ParseAddrPort(raw)
	if err != nil || src.Addr().Zone() != "" || !src.Addr().IsLoopback() || src.Port() == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
}

func unknownPath(reason string) ClientPath {
	return ClientPath{Verdict: "unknown", Check: Result("unknown", reason, "Retry with one foreground client and a sustained request.")}
}

type observation struct {
	binding             Binding
	destination         string
	started             time.Time
	baseline            map[string]bool
	prior               map[netip.AddrPort]bool
	seen                map[string]Connection
	endpoints           map[netip.AddrPort]string
	sockets             map[netip.AddrPort]platform.SocketPair
	match               Connection
	pair                platform.SocketPair
	disposition, reason string
}

func newObservation(b Binding, dest string, baseline []Connection, start time.Time) *observation {
	o := &observation{
		binding: b, destination: authority(dest), started: start,
		baseline: map[string]bool{}, prior: map[netip.AddrPort]bool{},
		seen: map[string]Connection{}, endpoints: map[netip.AddrPort]string{},
		sockets: map[netip.AddrPort]platform.SocketPair{}, reason: "no_client_observed",
	}
	for _, c := range baseline {
		o.baseline[c.ID] = true
		o.prior[sourceAddr(c.Source)] = true
	}
	return o
}

func (o *observation) classify(c Connection) string {
	if len(c.Chains) == 1 && c.Chains[0] == "DIRECT" {
		if o.binding.Resolved.Type == route.RuleRouted {
			return "direct"
		}
		if addr, err := netip.ParseAddrPort(c.Destination); err == nil && !addr.Addr().IsLoopback() && o.binding.Resolved.Type == route.Pinned {
			return "conflict"
		}
		return ""
	}
	m := o.binding.Manifest
	var node, group bool
	for _, hop := range c.Chains {
		_, local := o.binding.localOutbounds[hop]
		switch {
		case hop != "" && hop == m.GroupName && !group:
			group = true
		case !node && (local || route.ValidateNamespacedNode(hop) == nil) && slices.Contains(m.Candidates, hop):
			node = true
		default:
			return ""
		}
	}
	if node {
		return "proxied"
	}
	return ""
}

func continues(c, m Connection) bool {
	return c.ID == m.ID && c.Start == m.Start && sourceAddr(c.Source) == sourceAddr(m.Source) && c.Route == m.Route &&
		c.Network == m.Network && authority(c.Destination) == authority(m.Destination) && slices.Equal(c.Chains, m.Chains) &&
		c.Upload >= m.Upload && c.Download >= m.Download
}

func (o *observation) stable(c Connection, pair platform.SocketPair) bool {
	return continues(c, o.match) && pair == o.pair
}

// Record contradictions as each read completes. A child can exit between
// the two captures, but that cannot erase a replacement or counter reset.
func (o *observation) recordSockets(capture map[netip.AddrPort]platform.SocketPair) {
	for src, pair := range capture {
		if prev, ok := o.sockets[src]; ok && prev != pair {
			o.prior[src] = true
			if o.match.ID != "" && sourceAddr(o.match.Source) == src {
				o.reason = "ambiguous_match"
			}
		}
		o.sockets[src] = pair
	}
}

func (o *observation) recordRows(rows []Connection) {
	ids := make(map[string]bool, len(rows))
	for _, c := range rows {
		src := sourceAddr(c.Source)
		if prior, ok := o.seen[c.ID]; ids[c.ID] || ok && !continues(c, prior) {
			o.baseline[c.ID] = true
		}
		ids[c.ID] = true
		o.seen[c.ID] = c
		if id, ok := o.endpoints[src]; ok && id != c.ID {
			o.prior[src] = true
		}
		o.endpoints[src] = c.ID
	}
	if o.match.ID != "" && (o.baseline[o.match.ID] || o.prior[sourceAddr(o.match.Source)]) {
		o.reason = "ambiguous_match"
	}
}

// Only a fully guarded interval with both socket captures can add a match.
func (o *observation) join(rows []Connection, before, after map[netip.AddrPort]platform.SocketPair, end time.Time) {
	if o.reason == "ambiguous_match" {
		return
	}
	for _, c := range rows {
		src := sourceAddr(c.Source)
		pair, ok := before[src]
		if _, stillOpen := after[src]; !ok || !stillOpen {
			continue
		}
		if o.baseline[c.ID] || o.prior[src] {
			o.reason = "ambiguous_match"
			return
		}
		if c.Route != o.binding.Resolved.Route || c.ID == "" {
			continue
		}
		if c.Network != "tcp" {
			o.reason = "network_mismatch"
			continue
		}
		if authority(c.Destination) != o.destination {
			o.reason = "destination_mismatch"
			continue
		}
		started, err := time.Parse(time.RFC3339Nano, c.Start)
		if err != nil || started.Before(o.started) || started.After(end) || c.Upload == 0 {
			continue
		}
		d := o.classify(c)
		if d == "" {
			o.reason = "unproven_chain"
		}
		if o.match.ID != "" && !o.stable(c, pair) {
			o.reason = "ambiguous_match"
			return
		}
		o.match, o.pair, o.disposition = c, pair, d
	}
}

func (o *observation) result() ClientPath {
	if o.reason == "ambiguous_match" || o.match.ID == "" || o.disposition == "" {
		return unknownPath(o.reason)
	}
	if o.disposition == "conflict" {
		return ClientPath{Verdict: "unknown", Check: Result("fail", "pinned_path_conflict", "Check the pinned route and active policy.")}
	}
	return ClientPath{Verdict: "verified", Disposition: Ptr(o.disposition), Check: Result("pass", "correlated", "")}
}

func observationError(err error) (ClientPath, error) {
	switch {
	case errors.Is(err, ErrSampleLimit):
		return unknownPath("sample_limit"), nil
	case errors.Is(err, context.DeadlineExceeded):
		return unknownPath("timeout"), nil
	default:
		return ClientPath{}, err
	}
}

const pollSpacing = 100 * time.Millisecond

var errStopObservation = errors.New("observation evidence lost")

// Observe takes its baseline before any child launch and serializes all reads.
// The runner waits for the observer before publishing the terminal result.
func Observe(ctx context.Context, b Binding, destination string, argv, env []string, guard func(context.Context) bool, sample func(context.Context) ([]Connection, error)) (ClientPath, error) {
	if b.Resolved.Type == route.External {
		return unknownPath("external_route"), nil
	}
	if sample == nil {
		return unknownPath("no_telemetry"), nil
	}
	if !guard(ctx) {
		if err := ctx.Err(); err != nil {
			return observationError(err)
		}
		return unknownPath("publication_changed"), nil
	}
	last := time.Now()
	base, err := sample(ctx)
	if err != nil {
		return observationError(err)
	}
	if !guard(ctx) {
		if err := ctx.Err(); err != nil {
			return observationError(err)
		}
		return unknownPath("publication_changed"), nil
	}
	o := newObservation(b, destination, base, time.Time{})
	var stopped string
	watch := func(work context.Context, pid int) error {
		stop := func(reason string) error {
			if work.Err() != nil {
				return nil
			}
			stopped = reason
			return errStopObservation
		}
		m := b.Manifest
		addr, err := netip.ParseAddr(m.ListenHost)
		if err != nil {
			return stop("identity_unverified")
		}
		sockets, err := platform.PinDoctorSockets(pid, b.Core, netip.AddrPortFrom(addr.Unmap(), m.ListenPort))
		if err != nil {
			return stop("identity_unverified")
		}
		defer sockets.Close()
		captureError := func(err error) error {
			if err == io.EOF || errors.Is(err, work.Err()) {
				return nil // normal child exit or cancelled capture, discard this interval
			}
			stopped = "identity_unverified"
			return errStopObservation
		}
		for work.Err() == nil {
			select {
			case <-work.Done():
				return nil
			case <-time.After(time.Until(last.Add(pollSpacing))):
			}
			if !guard(work) {
				return stop("publication_changed")
			}
			before, err := sockets.Capture(work)
			if err != nil {
				return captureError(err)
			}
			o.recordSockets(before)
			last = time.Now()
			rows, err := sample(work)
			if err != nil {
				if errors.Is(err, context.Canceled) && work.Err() != nil {
					return nil
				}
				return err
			}
			end := time.Now()
			after, err := sockets.Capture(work)
			o.recordRows(rows)
			if err != nil {
				return captureError(err)
			}
			o.recordSockets(after)
			if !guard(work) {
				return stop("publication_changed")
			}
			if work.Err() == nil {
				o.join(rows, before, after, end)
			}
		}
		return nil
	}
	o.started = time.Now()
	result, err := platform.RunTrial(ctx, platform.Trial{Argv: argv, Env: env}, watch)
	if result.TimedOut {
		return unknownPath("timeout"), nil
	}
	if errors.Is(err, errStopObservation) {
		return unknownPath(stopped), nil
	}
	if err != nil {
		return observationError(err)
	}
	if !guard(ctx) {
		if err := ctx.Err(); err != nil {
			return observationError(err)
		}
		return unknownPath("publication_changed"), nil
	}
	return o.result(), nil
}
