package observe

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
)

type PingRequest struct {
	PeerRef         string `json:"peer_ref"`
	Method          string `json:"method"`
	Samples         uint64 `json:"samples"`
	TimeoutMS       uint64 `json:"timeout_ms"`
	Trigger         string `json:"trigger"`
	DiagnosticRunID string `json:"diagnostic_run_id,omitempty"`
}

type PingResponse struct {
	// Derived locally. Protocol 1 transmits the samples for daemon-side aggregation.
	P50MS, JitterMS       *float64      `json:"-"`
	ProbeID               string        `json:"probe_id"`
	ObservationGeneration uint64        `json:"observation_generation"`
	Samples               []PingSample  `json:"samples"`
	Baseline              *PeerSnapshot `json:"baseline"`
	StablePath            *string       `json:"stable_path"`
	ProbeInducedChange    *bool         `json:"probe_induced_change"`
}

type PingSample struct {
	Index                 uint64   `json:"index"`
	Warmup                bool     `json:"warmup"`
	Result                string   `json:"result"`
	Path                  string   `json:"path"`
	RTTMS                 *float64 `json:"rtt_ms"`
	Region                *uint16  `json:"region"`
	Code                  *string  `json:"code"`
	ObservedAtUnixMS      uint64   `json:"observed_at_unix_ms"`
	ObservationGeneration uint64   `json:"observation_generation"`
}

type ProbeTCPRequest struct {
	PeerRef         string `json:"peer_ref"`
	Port            uint16 `json:"port"`
	TimeoutMS       uint64 `json:"timeout_ms"`
	Trigger         string `json:"trigger"`
	DiagnosticRunID string `json:"diagnostic_run_id,omitempty"`
}

type ProbeTCPResponse struct {
	Outcome    string   `json:"outcome"`
	TargetAddr *string  `json:"target_addr"`
	RTTMS      *float64 `json:"rtt_ms"`
	Code       *string  `json:"code"`
}

type NetcheckRequest struct {
	Source    string `json:"source,omitempty"`
	Trigger   string `json:"trigger,omitempty"`
	TimeoutMS uint64 `json:"timeout_ms,omitzero"`
}

type NetcheckResponse struct {
	Source                string       `json:"source"`
	ObservationGeneration uint64       `json:"observation_generation"`
	ObservedAtUnixMS      *uint64      `json:"observed_at_unix_ms"`
	AgeMS                 *uint64      `json:"age_ms"`
	Freshness             string       `json:"freshness"`
	DERPRegions           []DERPRegion `json:"derp_regions"`
	NAT                   NAT          `json:"nat"`
}

type DERPRegion struct {
	ID          uint16          `json:"id"`
	Name        *string         `json:"name"`
	LatencyMS   *float64        `json:"latency_ms"`
	Metric      string          `json:"metric"`
	Observation PrivateEvidence `json:"observation"`
}

type NAT struct {
	UDP                        *bool        `json:"udp"`
	UDPSendOK                  *bool        `json:"udp_send_ok"`
	IPv4                       *bool        `json:"ipv4"`
	IPv4SendOK                 *bool        `json:"ipv4_send_ok"`
	IPv6                       *bool        `json:"ipv6"`
	IPv6SendOK                 *bool        `json:"ipv6_send_ok"`
	MappingVariesByDestination *bool        `json:"mapping_varies_by_destination"`
	PortMapping                *PortMapping `json:"port_mapping"`
}

type PortMapping struct {
	UPnP *bool `json:"upnp"`
	PMP  *bool `json:"pmp"`
	PCP  *bool `json:"pcp"`
}

type transport struct {
	ping       func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error)
	dialer     peer.PeerTCPDialer
	cached     func(context.Context) (*netcheck.Report, netcheck.RegionLatency)
	standalone func(context.Context) (*netcheck.Report, error)
}

func nodeTransport(s *tsnet.Server, lc *local.Client, d peer.PeerTCPDialer) transport {
	return transport{ping: lc.Ping, dialer: d,
		cached: func(ctx context.Context) (*netcheck.Report, netcheck.RegionLatency) {
			if s == nil {
				return nil, nil
			}
			sys := s.Sys()
			if sys == nil {
				return nil, nil
			}
			m, ok := sys.MagicSock.GetOK()
			if !ok || m == nil {
				return nil, nil
			}
			return m.GetLastNetcheckReport(ctx), m.GetDERPRegionLatency()
		},
		standalone: func(ctx context.Context) (*netcheck.Report, error) {
			if s == nil {
				return nil, peer.ErrNetstackUnavailable
			}
			sys := s.Sys()
			if sys == nil {
				return nil, peer.ErrNetstackUnavailable
			}
			monitor, ok := sys.NetMon.GetOK()
			if !ok || monitor == nil {
				return nil, peer.ErrNetstackUnavailable
			}
			dm, err := lc.CurrentDERPMap(ctx)
			if err != nil || dm == nil || len(dm.Regions) == 0 {
				return nil, peer.ErrNetstackUnavailable
			}
			c := &netcheck.Client{NetMon: monitor, Logf: logger.Discard}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := c.Standalone(ctx, ":0"); err != nil {
				return nil, err
			}
			return c.GetReport(ctx, dm, nil)
		}}
}

// Reservations is implemented by outbound.Handler. It cannot mint an L6
// reservation on its own. The tunnel hook also calls AcquireTunnel for the
// shared concurrency limit and one-use L6 admission.
type Reservations interface {
	ReserveDiagnostic(uint64, string, string, time.Time) bool
	RevokeDiagnostic(uint64, string)
}

type BudgetError struct {
	Code         string `json:"code"`
	RetryAfterMS uint64 `json:"retry_after_ms"`
}

func (b *BudgetError) Error() string { return b.Code }

// RetryAfterSeconds rounds RetryAfterMS up to whole seconds (minimum 1) for HTTP Retry-After.
func (b *BudgetError) RetryAfterSeconds() uint64 {
	if b == nil || b.RetryAfterMS == 0 {
		return 1
	}
	return max(uint64(1), (b.RetryAfterMS+999)/1000)
}

func exhausted(wait time.Duration) *BudgetError {
	return &BudgetError{"budget_exhausted", uint64(max(1, (wait+time.Millisecond-1)/time.Millisecond))}
}

type stage uint8

const (
	l4 stage = 1 << iota
	l5
	l6
	standalone
)

type run struct {
	gen       uint64
	peer      string
	end       time.Time
	used      stage
	cancelled bool
}
type budget struct {
	reservations         Reservations
	running              map[*operation]bool
	runs                 map[string]*run
	explicit, background map[string]time.Time
	backgroundTimes      []time.Time
	waiting              int
}

func (o *Observer) initBudget(r Reservations) {
	o.budget = budget{reservations: r, running: map[*operation]bool{}, runs: map[string]*run{}, explicit: map[string]time.Time{}, background: map[string]time.Time{}}
}

type operation struct {
	*Observer
	ctx                context.Context
	cancel             context.CancelFunc
	done               chan struct{}
	id, trigger, runID string
	gen                uint64
	which              stage
	addr               netip.Addr
	io                 transport
}

func (o *Observer) cancelPeerLocked(id string) {
	for op := range o.running {
		if id == "" || op.id == id {
			op.cancel()
		}
	}
	for key, r := range o.runs {
		if !r.cancelled && (id == "" || r.peer == id) {
			r.cancelled = true
			if o.reservations != nil {
				o.reservations.RevokeDiagnostic(r.gen, key)
			}
		}
	}
}
func (o *Observer) cancelLocked() { o.cancelPeerLocked("") }

// Revoke is synchronous with the IPC fence. Quotas survive generation changes.
func (o *Observer) Revoke(gen uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if gen < o.auth {
		return
	}
	o.auth = gen
	o.policy = ipc.Policy{}
	o.cancelLocked()
	o.passive = false
	o.signalMaskLocked()
}

// RevokeDiagnostics immediately cancels active diagnostic probes and L6 runs
// for gen when Diagnostics.Deadline expires without revoking Outbound.
func (o *Observer) RevokeDiagnostics(gen uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if gen != o.auth {
		return
	}
	o.policy.Diagnostics.Explicit = false
	o.policy.Diagnostics.Background = false
	o.cancelLocked()
}

// CancelPeers cancels in-flight active diagnostic probes and runs targeting
// any of the supplied peer StableIDs.
func (o *Observer) CancelPeers(peers ...string) {
	if len(peers) == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, id := range peers {
		if id != "" {
			o.cancelPeerLocked(id)
		}
	}
}

// SetPolicy installs only a committed, verified policy.
func (o *Observer) SetPolicy(gen uint64, p ipc.Policy) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if gen == 0 || gen < o.auth {
		return
	}
	o.cancelLocked()
	o.auth = gen
	o.policy = clonePolicy(p)
	o.passive = p.Diagnostics.Passive
	o.signalMaskLocked()
}

func cutoff(d *ipc.Deadline, now time.Time) time.Time {
	ms := uint64(now.UnixMilli())
	if d == nil || d.Issued == 0 || d.Issued > ms+2000 || d.End <= d.Issued || d.TTL == 0 || d.TTL > 43200000 {
		return time.Time{}
	}
	return time.UnixMilli(int64(min(d.End, d.Issued+d.TTL, ms+d.TTL)))
}

func (o *Observer) authorizeLocked(gen uint64, id, trigger string, now time.Time) (time.Time, string) {
	var zero time.Time
	if trigger != "explicit" && trigger != "background" {
		return zero, "invalid_request"
	}
	if gen != o.auth {
		return zero, "generation_mismatch"
	}
	p := o.policy
	if !p.Outbound.Enabled || !p.Diagnostics.Explicit || trigger == "background" && !p.Diagnostics.Background {
		return zero, "capability_disabled"
	}
	end := cutoff(p.Diagnostics.Deadline, now)
	for _, d := range []*ipc.Deadline{&p.Deadline, p.Outbound.Deadline} {
		if d != nil {
			if t := cutoff(d, now); t.Before(end) {
				end = t
			}
		}
	}
	if !now.Before(end) {
		return zero, "window_closed"
	}
	if !o.ready || !recentStatus(o.lastStatus, now) {
		return zero, "peer_view_stale"
	}
	if key := o.status.KeyExpiry; key != nil {
		if t := time.UnixMilli(int64(*key)); t.Before(end) {
			end = t
		}
		if !now.Before(end) {
			return zero, "window_closed"
		}
	}
	if id != "" {
		v := o.peers[id]
		allowed := p.Outbound.Peers != nil && p.Outbound.Aliases != nil && (p.Outbound.Mode == "all_visible" && len(p.Outbound.Peers) == 0 || p.Outbound.Mode == "allowlist" && slices.Contains(p.Outbound.Peers, id))
		if !allowed || v == nil || !v.addr.IsValid() {
			return zero, "peer_denied"
		}
		if !v.expires.IsZero() && v.expires.Before(end) {
			end = v.expires
		}
		if !now.Before(end) {
			return zero, "peer_denied"
		}
	}
	return end, ""
}
func recentStatus(at, now time.Time) bool {
	return !at.IsZero() && !now.Before(at) && now.Sub(at) < 30*time.Second
}

func (o *Observer) resolveLocked(ref string) string {
	if o.peers[ref] != nil {
		return ref
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(ref)); err == nil {
		if ip.Zone() != "" {
			return ""
		}
		ip = ip.Unmap()
		if !eligibleIP(ip) || slices.Contains(o.selfIPs, ip) {
			return ""
		}
		var id string
		for k, v := range o.peers {
			if v != nil && v.hasVerifiedIP(ip) {
				if id != "" && id != k {
					return ""
				}
				id = k
			}
		}
		return id
	}
	name := ipc.NormalizeDNSName(ref)
	if short, _, _ := strings.Cut(o.selfName, "."); name == "" || name == short || name == o.selfName {
		return ""
	}
	id := o.policy.Outbound.Aliases[name]
	for k, v := range o.peers {
		if name == v.Alias || name == v.dnsName {
			if id != "" && id != k {
				return ""
			}
			id = k
		}
	}
	return id
}

func (op *operation) check() string {
	o := op.Observer
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, code := o.authorizeLocked(op.gen, op.id, op.trigger, time.Now()); code != "" {
		return code
	}
	if op.ctx.Err() != nil {
		return "operation_timeout"
	}
	if op.id != "" && !o.peers[op.id].hasVerifiedIP(op.addr) {
		return "peer_denied"
	}
	return ""
}

func (op *operation) finish() {
	o := op.Observer
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.running[op] {
		return
	}
	if op.which != l6 && op.ctx.Err() != nil && op.runID != "" {
		o.cancelPeerLocked(op.id)
	}
	op.cancel()
	delete(o.running, op)
	close(op.done)
}

// CancelRun is for an explicit doctor cancellation, including an idle interval
// between two stages. A cancelled ID cannot be revived by another request.
func (o *Observer) CancelRun(gen uint64, id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if r := o.runs[id]; r != nil && r.gen == gen && !r.cancelled {
		r.cancelled = true
		for op := range o.running {
			if op.runID == id && op.gen == gen {
				op.cancel()
			}
		}
		if o.reservations != nil {
			o.reservations.RevokeDiagnostic(gen, id)
		}
	}
}

// Check replenishment before preempting a background operation. The explicit
// waiter never holds the lock while waiting for actual IO to stop.
func (o *Observer) begin(ctx context.Context, gen uint64, ref, trigger, key string, which stage) (*operation, *BudgetError, string) {
	if which != standalone && !ipc.ValidStableID(ref) || key != "" && (!ipc.ValidDiagnosticRun(key) || trigger != "explicit") || which == l6 && key == "" {
		return nil, nil, "invalid_request"
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for {
		now := time.Now()
		if ctx.Err() != nil {
			return nil, nil, "operation_timeout"
		}
		if _, code := o.authorizeLocked(gen, "", trigger, now); code != "" {
			return nil, nil, code
		}
		var id string
		if which != standalone {
			id = o.resolveLocked(ref)
			if id == "" {
				return nil, nil, "peer_denied"
			}
		}
		end, code := o.authorizeLocked(gen, id, trigger, now)
		if code != "" {
			return nil, nil, code
		}
		bg := trigger == "background"
		quota, interval := o.explicit, 30*time.Second
		if bg {
			quota, interval = o.background, 120*time.Second
		}
		if id == "" {
			interval = time.Minute
			if bg {
				interval = 5 * time.Minute
			}
		}
		maps.DeleteFunc(quota, func(_ string, t time.Time) bool { return !now.Before(t) })
		maps.DeleteFunc(o.runs, func(_ string, r *run) bool { return now.Sub(r.end) > time.Minute })
		o.backgroundTimes = slices.DeleteFunc(o.backgroundTimes, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
		r := o.runs[key]
		wait := quota[id].Sub(now)
		if r != nil {
			if r.cancelled || r.gen != gen || r.peer != id || !now.Before(r.end) || which != l6 && r.used&which != 0 {
				return nil, exhausted(r.end.Sub(now)), "budget_exhausted"
			}
			wait = 0
			if r.end.Before(end) {
				end = r.end
			}
		} else if key != "" && which != l4 {
			return nil, exhausted(wait), "budget_exhausted"
		}
		if bg && len(o.backgroundTimes) >= 6 {
			wait = max(wait, o.backgroundTimes[0].Add(time.Minute).Sub(now))
		}
		if wait > 0 {
			return nil, exhausted(wait), "budget_exhausted"
		}
		// Active L6 tunnels sharing an active, non-revoked diagnostic_run_id
		// reservation are allowed concurrently/retried during the pendingL6
		// window without double-charging the per-peer budget or colliding with
		// the 2-probe concurrency cap, while remaining tracked in o.running for
		// immediate cancellation on CancelRun, revocation, or deadline expiry.
		if which != l6 {
			active := 0
			for op := range o.running {
				if op.which != l6 {
					active++
				}
			}
			var yield *operation
			for op := range o.running {
				if op.which == l6 {
					continue
				}
				same := id != "" && op.id == id
				if op.trigger == "background" {
					if bg {
						return nil, exhausted(time.Second), "budget_exhausted"
					}
					if same || active >= 2 {
						yield = op
					}
				} else if same {
					return nil, exhausted(time.Second), "budget_exhausted"
				}
			}
			if yield != nil {
				yield.cancel()
				o.waiting++
				o.mu.Unlock()
				select {
				case <-ctx.Done():
				case <-yield.done:
				}
				o.mu.Lock()
				o.waiting--
				continue
			}
			if active >= 2 || bg && o.waiting > 0 {
				return nil, exhausted(time.Second), "budget_exhausted"
			}
		}
		if r == nil {
			if key != "" {
				if bound := now.Add(interval); bound.Before(end) {
					end = bound
				}
				if len(o.runs) >= 4096 || o.reservations != nil && !o.reservations.ReserveDiagnostic(gen, id, key, end) {
					return nil, exhausted(interval), "budget_exhausted"
				}
				r = &run{peer: id, gen: gen, end: end}
				o.runs[key] = r
			}
			quota[id] = now.Add(interval)
			if bg {
				o.backgroundTimes = append(o.backgroundTimes, now)
			}
		}
		if r != nil {
			r.used |= which
		}
		child, cancel := context.WithDeadline(ctx, end)
		op := &operation{Observer: o, ctx: child, cancel: cancel, done: make(chan struct{}), id: id, gen: gen, which: which, trigger: trigger, runID: key, io: o.transport}
		if id != "" {
			op.addr = o.peers[id].addr
			if ip, err := netip.ParseAddr(strings.TrimSpace(ref)); err == nil && ip.Zone() == "" {
				ip = ip.Unmap()
				if o.peers[id].hasVerifiedIP(ip) {
					op.addr = ip
				}
			}
		}
		o.running[op] = true
		return op, nil, ""
	}
}

// AcquireTunnel charges L6 against a live L4 run. Release after the tunnel
// finishes, even if the netstack handshake or the HTTP upgrade fails.
func (o *Observer) AcquireTunnel(ctx context.Context, gen uint64, id, key string) (context.Context, func(), *BudgetError, string) {
	op, b, c := o.begin(ctx, gen, id, "explicit", key, l6)
	if c != "" {
		return nil, nil, b, c
	}
	return op.ctx, op.finish, nil, ""
}

func decode(raw json.RawMessage, dst any) bool {
	var fields map[string]json.RawMessage
	if !ipc.ValidObject(raw) || jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true)) != nil || json.Unmarshal(raw, &fields) != nil {
		return false
	}
	for k, v := range fields {
		if string(v) == "null" || (k == "diagnostic_run_id" || k == "trigger" || k == "method" || k == "source") && string(v) == "\"\"" {
			return false
		}
	}
	return true
}

func (p *PingResponse) aggregate() {
	byPath := make(map[string][]float64)
	for _, s := range p.Samples {
		if !s.Warmup && s.Result == "ok" && s.Path != "unknown" && s.RTTMS != nil && s.ObservationGeneration == p.ObservationGeneration {
			byPath[s.Path] = append(byPath[s.Path], *s.RTTMS)
		}
	}
	p.StablePath, p.P50MS, p.JitterMS = nil, nil, nil
	var best []float64
	var winner string
	for k, v := range byPath {
		if len(v) > len(best) {
			winner, best = k, v
		} else if len(v) == len(best) {
			winner = ""
		}
	}
	if winner != "" && len(best) >= 2 {
		p.StablePath = ptr(winner)
		p.P50MS = ptr(median(best))
		p.JitterMS = ptr(slices.Max(best) - slices.Min(best))
	}
}

func (op *operation) sample(index uint64, method tailcfg.PingType, timeout time.Duration) (PingSample, string) {
	s := PingSample{Index: index, Warmup: index <= 2, Path: "unknown", Result: "failed", ObservationGeneration: op.Generation()}
	ctx, cancel := context.WithTimeout(op.ctx, timeout)
	defer cancel()
	r, err := op.io.ping(ctx, op.addr, method)
	s.ObservedAtUnixMS = uint64(time.Now().UnixMilli())
	switch {
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded:
		s.Result, s.Code = "timeout", ptr("operation_timeout")
	case err != nil || r == nil || r.Err != "" || r.IsLocalIP || math.IsNaN(r.LatencySeconds) || math.IsInf(r.LatencySeconds, 0) || r.LatencySeconds < 0:
		s.Code = ptr("ping_failed")
	default:
		s.Result, s.RTTMS = "ok", ptr(r.LatencySeconds*1000)
		if method == tailcfg.PingDisco {
			s.Path, s.Region = disco(r)
			return s, r.Endpoint
		}
	}
	return s, ""
}

// Ping matches the authenticated /v1/ping control hook.
func (o *Observer) Ping(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
	req := PingRequest{Method: "disco", Samples: 5}
	if !decode(raw, &req) || req.Samples < 1 || req.Samples > 10 || req.TimeoutMS > 2000 || req.Method != "disco" && req.Method != "tsmp" {
		return nil, "invalid_request"
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = 2000
	}
	method := tailcfg.PingDisco
	if req.Method == "tsmp" {
		method = tailcfg.PingTSMP
	}
	op, b, code := o.begin(ctx, gen, req.PeerRef, req.Trigger, req.DiagnosticRunID, l4)
	if code != "" {
		return b, code
	}
	defer op.finish()
	if op.io.ping == nil {
		return nil, "plugin_not_ready"
	}
	p := PingResponse{ProbeID: ipc.NewID()}
	o.mu.Lock()
	started := time.Now()
	v := o.peers[op.id]
	if v == nil {
		o.mu.Unlock()
		return nil, "peer_denied"
	}
	p.Baseline = ptr(v.snapshot(started, o.generation))
	endpoint := v.endpoint
	if p.Baseline.Path != "unknown" && method == tailcfg.PingDisco {
		p.ProbeInducedChange = ptr(false)
	}
	o.mu.Unlock()
	for i := uint64(1); i <= req.Samples; i++ {
		if i > 1 {
			select {
			case <-op.ctx.Done():
				return nil, "operation_timeout"
			case <-time.After(250 * time.Millisecond):
			}
		}
		if code := op.check(); code != "" {
			return nil, code
		}
		s, ep := op.sample(i, method, time.Duration(req.TimeoutMS)*time.Millisecond)
		if s.Path == "direct" && p.ProbeInducedChange != nil && !*p.ProbeInducedChange && (p.Baseline.Path != "direct" || endpoint != "" && endpoint != ep) {
			p.ProbeInducedChange = ptr(true)
			o.mu.Lock()
			if o.generation == p.Baseline.ObservationGeneration && !v.business.After(started) {
				o.bumpLocked(time.Now())
			}
			o.mu.Unlock()
		}
		p.Samples = append(p.Samples, s)
	}
	if code := op.check(); code != "" {
		return nil, code
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	p.ObservationGeneration = o.generation
	p.aggregate()
	if p.StablePath != nil && o.peers[op.id] == v && !v.business.After(started) && op.ctx.Err() == nil {
		var reg *uint16
		var successes []float64
		for _, s := range p.Samples {
			if s.ObservationGeneration == o.generation && !s.Warmup && s.Path == *p.StablePath {
				reg = s.Region
				successes = append(successes, *s.RTTMS)
			}
		}
		o.pathLocked(v, time.Now(), "disco", *p.StablePath, reg, p.P50MS, p.ProbeInducedChange, successes...)
	}
	return p, ""
}

// ProbeTCP performs only a peer netstack handshake. Never write a payload,
// including when an upstream implementation returns both a conn and an error.
func (o *Observer) ProbeTCP(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
	var req ProbeTCPRequest
	if !decode(raw, &req) || req.Port == 0 || req.TimeoutMS > 5000 {
		return nil, "invalid_request"
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = 3000
	}
	op, b, code := o.begin(ctx, gen, req.PeerRef, req.Trigger, req.DiagnosticRunID, l5)
	if code != "" {
		return b, code
	}
	defer op.finish()
	if code := op.check(); code != "" {
		return nil, code
	}
	target := netip.AddrPortFrom(op.addr, req.Port)
	r := ProbeTCPResponse{TargetAddr: ptr(target.String())}
	child, cancel := context.WithTimeout(op.ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
	defer cancel()
	start := time.Now()
	var c net.Conn
	err := peer.ErrNetstackUnavailable
	if op.io.dialer != nil {
		c, err = op.io.dialer.DialPeerTCP(child, target)
	}
	elapsed := time.Since(start)
	if c != nil {
		c.Close()
	}
	if code := op.check(); code != "" {
		return nil, code
	}
	// The pinned gonet adapter converts tcpip errors to plain strings
	// inside net.OpError. Recognize only the exact connect errors.
	var opErr *net.OpError
	var connectErr string
	if errors.As(err, &opErr) && opErr.Op == "connect" && opErr.Net == "tcp" && opErr.Err != nil {
		connectErr = opErr.Err.Error()
	}
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || child.Err() == context.DeadlineExceeded || errors.As(err, &ne) && ne.Timeout() || connectErr == "operation timed out":
		r.Outcome = "timeout"
	case errors.Is(err, peer.ErrNetstackUnavailable) || c == nil && err == nil:
		r.Outcome = "netstack_unavailable"
	case errors.Is(err, peer.ErrPeerDenied):
		r.Outcome = "policy_denied"
	case errors.Is(err, syscall.ECONNREFUSED) || connectErr == "connection was refused":
		r.Outcome = "refused"
	case err != nil:
		r.Outcome = "no_route"
	default:
		r.Outcome = "connected"
		r.RTTMS = ptr(float64(elapsed) / float64(time.Millisecond))
	}
	if r.Outcome != "connected" {
		r.Code = ptr(r.Outcome)
	}
	return r, ""
}

func optional(b opt.Bool) *bool {
	if v, ok := b.Get(); ok {
		return ptr(v)
	}
	return nil
}

// Netcheck reads cached evidence by default. The standalone mode alone
// opens sockets and always requires a trigger and a live grant.
func (o *Observer) Netcheck(ctx context.Context, gen uint64, _ url.Values, raw json.RawMessage) (any, string) {
	req := NetcheckRequest{Source: "node"}
	if !decode(raw, &req) || req.Source != "node" && req.Source != "standalone" || req.TimeoutMS > 10000 || req.Trigger != "" && req.Trigger != "explicit" && req.Trigger != "background" {
		return nil, "invalid_request"
	}
	var report *netcheck.Report
	var lat netcheck.RegionLatency
	var collected uint64
	metric := "recent_min"
	if req.Source == "node" {
		o.mu.Lock()
		cached, current := o.cached, o.auth
		o.mu.Unlock()
		if gen != current {
			return nil, "generation_mismatch"
		}
		if cached != nil {
			report, lat = cached(ctx)
		}
		if report != nil && !report.Now.IsZero() {
			collected = o.generationAt(report.Now)
		}
	} else {
		if req.TimeoutMS == 0 {
			req.TimeoutMS = 8000
		}
		op, b, code := o.begin(ctx, gen, "", req.Trigger, "", standalone)
		if code != "" {
			return b, code
		}
		defer op.finish()
		if op.io.standalone == nil {
			return nil, "plugin_not_ready"
		}
		child, cancel := context.WithTimeout(op.ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
		defer cancel()
		if code := op.check(); code != "" {
			return nil, code
		}
		collected = o.Generation()
		var err error
		report, err = op.io.standalone(child)
		if code := op.check(); code != "" {
			return nil, code
		}
		if child.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			return nil, "operation_timeout"
		}
		if err != nil || report == nil {
			return nil, "plugin_not_ready"
		}
		metric = "probe"
		lat = report.RegionLatency
	}
	out := NetcheckResponse{Source: req.Source, ObservationGeneration: collected, Freshness: "unknown", DERPRegions: []DERPRegion{}}
	if report == nil {
		return out, ""
	}
	e := age(evidence(req.Source, "high", report.Now), time.Now(), 5*time.Minute)
	out.ObservedAtUnixMS, out.AgeMS, out.Freshness = e.Observed, e.Age, e.Freshness
	if collected == 0 {
		out.Freshness = "unknown"
		e.Freshness = "unknown"
	}
	out.NAT = NAT{UDP: ptr(report.UDP), UDPSendOK: ptr(report.IPv4CanSend || report.IPv6CanSend),
		IPv4: ptr(report.IPv4), IPv4SendOK: ptr(report.IPv4CanSend), IPv6: ptr(report.IPv6), IPv6SendOK: ptr(report.IPv6CanSend),
		MappingVariesByDestination: optional(report.MappingVariesByDestIP)}
	if report.UPnP != "" || report.PMP != "" || report.PCP != "" {
		out.NAT.PortMapping = &PortMapping{optional(report.UPnP), optional(report.PMP), optional(report.PCP)}
	}
	if lat == nil {
		lat = report.RegionLatency
		metric = "probe"
	}
	o.mu.Lock()
	dm := o.derp
	o.mu.Unlock()
	for _, id := range slices.Sorted(maps.Keys(lat)) {
		if region(id) == nil || lat[id] < 0 {
			continue
		}
		entry := DERPRegion{ID: uint16(id), Metric: metric, Observation: e, LatencyMS: ptr(float64(lat[id]) / float64(time.Millisecond))}
		if dm != nil && dm.Regions[id] != nil && len(dm.Regions[id].RegionName) <= 128 {
			entry.Name = ptr(dm.Regions[id].RegionName)
		}
		out.DERPRegions = append(out.DERPRegions, entry)
		if len(out.DERPRegions) == 512 {
			break
		}
	}
	return out, ""
}
