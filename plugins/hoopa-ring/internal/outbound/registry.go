package outbound

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
)

const (
	maxFlows           = 256
	maxDials           = 16
	defaultDialTimeout = 5 * time.Second
)

type flow struct {
	open                ipc.Open
	target              target
	generation, version uint64
	client, remote      net.Conn
	cancel              context.CancelFunc
	established         bool
}

type reservation struct {
	peer    string
	end     time.Time
	revoked bool
}

// Handler is both the authenticated tunnel hook and the policy resource
// owner. IPC takes its authorization lock first. Never call back into IPC
// while holding mu. Network reads, writes and dialing run outside both locks.
type Handler struct {
	mu                  sync.Mutex
	source              Snapshot
	refreshing          chan struct{}
	dir                 *directory
	dialer              peer.PeerTCPDialer
	version, generation uint64
	committed           bool
	policy              ipc.Policy
	flows               map[*flow]bool
	dials               int
	runs                map[string]reservation
	acquireDiagnostic   func(context.Context, uint64, string, string) (context.Context, func(), string)
}

// SetDiagnosticAcquire attaches an optional hook (such as observe.Observer.AcquireTunnel)
// to coordinate L6 diagnostic tunnel admission and cancellation with active probe budgets.
func (h *Handler) SetDiagnosticAcquire(fn func(context.Context, uint64, string, string) (context.Context, func(), string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.acquireDiagnostic = fn
}

func (h *Handler) diagnosticAcquire() func(context.Context, uint64, string, string) (context.Context, func(), string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.acquireDiagnostic
}

// ActiveFlowCount returns the number of currently tracked outbound flows.
func (h *Handler) ActiveFlowCount() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return uint64(len(h.flows))
}

var _ ipc.Resources = (*Handler)(nil)

func NewHandler(ctx context.Context, source Snapshot) *Handler {
	h := &Handler{source: source, refreshing: make(chan struct{}, 1), flows: make(map[*flow]bool), runs: make(map[string]reservation)}
	go h.monitor(ctx)
	return h
}

func (h *Handler) monitor(ctx context.Context) {
	// Active streams must observe withdrawals well before the two-second
	// teardown budget. Keep the normal directory cadence while idle.
	refresh := time.NewTicker(400 * time.Millisecond)
	defer refresh.Stop()
	expire := time.NewTicker(25 * time.Millisecond)
	defer expire.Stop()
	for {
		select {
		case <-ctx.Done():
			h.mu.Lock()
			h.committed = false
			for f := range h.flows {
				h.closeLocked(f)
			}
			h.mu.Unlock()
			return
		case <-refresh.C:
			// Do not let a slow status request delay a diagnostic cutoff.
			h.mu.Lock()
			due := len(h.flows) > 0 || h.committed && (h.dir == nil || time.Since(h.dir.at) >= refreshInterval)
			h.mu.Unlock()
			if due && len(h.refreshing) == 0 {
				go h.refresh(ctx)
			}
		case <-expire.C:
			h.mu.Lock()
			h.sweepLocked(time.Now())
			h.mu.Unlock()
		}
	}
}

func (h *Handler) checkPolicy(gen uint64, p ipc.Policy) string {
	if gen != h.generation {
		return "generation_mismatch"
	}
	if !p.Outbound.Enabled {
		return ""
	}
	now := time.Now()
	if !h.dir.fresh(now) {
		return "peer_view_stale"
	}
	seen := make(map[string]bool, len(p.Outbound.Aliases))
	for rawName, id := range p.Outbound.Aliases {
		name := ipc.NormalizeDNSName(rawName)
		if name == "" || seen[name] || !ipc.ValidStableID(id) || h.dir.aliasConflict(name, id) {
			return "peer_denied"
		}
		seen[name] = true
	}
	return ""
}

func (h *Handler) Prepare(ctx context.Context, gen uint64, p ipc.Policy) string {
	// Installing an outbound hook must not acknowledge unsupported listeners.
	if len(p.Inbound.Leases) != 0 || p.Relay.Enabled {
		return "capability_disabled"
	}
	return h.PrepareOutbound(ctx, gen, p)
}

// PrepareOutbound validates only the outbound portion of p so a composite
// runtime can prepare inbound Gates and Relay independently.
func (h *Handler) PrepareOutbound(ctx context.Context, gen uint64, p ipc.Policy) string {
	if p.Outbound.Enabled {
		if code := h.refresh(ctx); code != "" {
			return code
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.checkPolicy(gen, p)
}

func bindings() any {
	return map[string]any{"listen_ports": []uint16{}, "relay_udp_port": nil}
}

func (h *Handler) Activate(ctx context.Context, gen uint64, p ipc.Policy) (any, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ctx.Err() != nil {
		return nil, "operation_timeout"
	}
	if code := h.checkPolicy(gen, p); code != "" {
		return nil, code
	}
	h.policy, h.committed = p, true
	h.sweepLocked(time.Now())
	return bindings(), ""
}

// Revoke is called under IPC's authorization lock. Only already established,
// retained ordinary streams can survive a fence. A pending OPEN cannot be
// rebound because its response proof is bound to its original generation.
func (h *Handler) Revoke(gen uint64, keep ipc.Capabilities, peers, _ []string) (any, string) {
	if _, code := h.RevokeFlows(gen, keep, peers); code != "" {
		return nil, code
	}
	return bindings(), ""
}

// RevokeFlows revokes outbound flows and returns the exact number of closed flows.
func (h *Handler) RevokeFlows(gen uint64, keep ipc.Capabilities, peers []string) (uint64, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if gen < h.generation {
		return 0, "generation_mismatch"
	}
	bump := gen != h.generation
	if bump || !keep.Outbound {
		h.committed = false
		clear(h.runs)
	}
	h.generation = gen
	var revoked []*flow
	now := time.Now()
	for f := range h.flows {
		if !keep.Outbound || slices.Contains(peers, f.target.id) || bump && (!f.established || f.open.Diagnostic != "") || !h.currentLocked(f, now) {
			f.cancel()
			revoked = append(revoked, f)
			continue
		}
		f.generation = gen
	}
	// Cancel every outstanding dial before a potentially slow connection close.
	for _, f := range revoked {
		h.closeLocked(f)
	}
	return uint64(len(revoked)), ""
}

// RevokeDiagnostics immediately cancels all active diagnostic runs and L6
// tunnels for the current generation without disturbing ordinary flows.
func (h *Handler) RevokeDiagnostics(gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if gen != h.generation {
		return
	}
	h.policy.Diagnostics.Explicit = false
	h.policy.Diagnostics.Background = false
	for run, r := range h.runs {
		r.revoked = true
		h.runs[run] = r
	}
	h.sweepLocked(time.Now())
}

func validUntil(d *ipc.Deadline, now time.Time) bool {
	if d == nil {
		return true
	}
	ms := uint64(now.UnixMilli())
	return d.Issued != 0 && d.TTL > 0 && ms < d.End && (ms < d.Issued || ms-d.Issued < d.TTL)
}

func (h *Handler) diagnosticLocked(id, run string, now time.Time) string {
	if run == "" {
		return ""
	}
	g := h.policy.Diagnostics
	if !g.Explicit || g.Deadline == nil {
		return "capability_disabled"
	}
	if !validUntil(g.Deadline, now) {
		return "window_closed"
	}
	if r, ok := h.runs[run]; !ok || r.revoked || r.peer != id || !now.Before(r.end) {
		return "budget_exhausted"
	}
	return ""
}

// ReserveDiagnostic binds the explicit probe's budget slot to its peer.
// Tunnel requests can share that slot, but can never mint or renew one.
func (h *Handler) ReserveDiagnostic(gen uint64, id, run string, end time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	g := h.policy.Diagnostics
	dev, ok := h.dirDevice(id, now)
	if !h.committed || gen != h.generation || !ok || !allowed(h.policy.Outbound, id) || !ipc.ValidDiagnosticRun(run) ||
		!g.Explicit || g.Deadline == nil || !validUntil(g.Deadline, now) || !end.After(now) || end.After(now.Add(30*time.Second)) ||
		len(h.runs) >= maxFlows || !dev.expiry.IsZero() && !now.Before(dev.expiry) {
		return false
	}
	for key, r := range h.runs {
		if key == run || r.peer == id && now.Before(r.end) {
			return false
		}
	}
	h.runs[run] = reservation{peer: id, end: end}
	return true
}

func (h *Handler) dirDevice(id string, now time.Time) (device, bool) {
	if !h.dir.fresh(now) {
		return device{}, false
	}
	dev, ok := h.dir.devices[id]
	return dev, ok
}

func (h *Handler) RevokeDiagnostic(gen uint64, run string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r, ok := h.runs[run]; ok && h.generation == gen {
		r.revoked = true
		h.runs[run] = r
		h.sweepLocked(time.Now())
	}
}

func (h *Handler) resolveLocked(o ipc.Open, now time.Time) (target, string) {
	if !h.policy.Outbound.Enabled {
		return target{}, "capability_disabled"
	}
	if !validUntil(&h.policy.Deadline, now) || !validUntil(h.policy.Outbound.Deadline, now) {
		return target{}, "window_closed"
	}
	t, code := h.dir.resolve(h.policy.Outbound, o.Destination.Host, o.Destination.Port, now)
	if code != "" {
		return target{}, code
	}
	return t, h.diagnosticLocked(t.id, o.Diagnostic, now)
}

func (h *Handler) currentLocked(f *flow, now time.Time) bool {
	t, code := h.resolveLocked(f.open, now)
	return code == "" && t == f.target && (f.established || f.version == h.version)
}

func (h *Handler) sweepLocked(now time.Time) {
	for run, r := range h.runs {
		if !now.Before(r.end) {
			delete(h.runs, run)
		} else if _, ok := h.dirDevice(r.peer, now); !ok {
			r.revoked = true
			h.runs[run] = r
		}
	}
	for f := range h.flows {
		if !h.currentLocked(f, now) {
			h.closeLocked(f)
		}
	}
}

func (h *Handler) closeLocked(f *flow) {
	if !h.flows[f] {
		return
	}
	delete(h.flows, f)
	f.cancel()
	f.client.Close()
	if f.remote != nil {
		f.remote.Close()
	}
}

func (h *Handler) closeFlow(f *flow) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeLocked(f)
}

func (h *Handler) begin(ctx context.Context, c net.Conn, o ipc.Open) (*flow, context.Context, peer.PeerTCPDialer, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.committed || o.Generation != h.generation || ctx.Err() != nil {
		return nil, nil, nil, "capability_disabled"
	}
	t, code := h.resolveLocked(o, time.Now())
	if code != "" {
		return nil, nil, nil, code
	}
	if len(h.flows) >= maxFlows || h.dials >= maxDials {
		return nil, nil, nil, "budget_exhausted"
	}
	timeout := defaultDialTimeout
	if o.DialTimeout > 0 && o.DialTimeout < uint64(timeout.Milliseconds()) {
		timeout = time.Duration(o.DialTimeout) * time.Millisecond
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	f := &flow{open: o, target: t, generation: o.Generation, version: h.version, client: c, cancel: cancel}
	h.flows[f] = true
	h.dials++
	return f, dialCtx, h.dialer, ""
}

func (h *Handler) abortDial(f *flow) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dials--
	delete(h.flows, f)
	f.cancel()
}

func (h *Handler) finishDial(ctx context.Context, f *flow, remote net.Conn, code string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dials--
	switch {
	case ctx.Err() != nil:
		code = "operation_timeout"
	case !h.flows[f] || !h.committed || f.generation != h.generation || !h.currentLocked(f, time.Now()):
		code = "peer_denied"
	case remote == nil && code == "":
		code = "netstack_unavailable"
	}
	if code != "" {
		f.cancel()
		delete(h.flows, f)
		if remote != nil {
			remote.Close()
		}
		return code
	}
	f.remote = remote
	return ""
}

// Until the entire 101 has been written this is still a generation-bound OPEN.
func (h *Handler) establish(f *flow) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.flows[f] || !h.committed || f.open.Generation != h.generation || !h.currentLocked(f, time.Now()) {
		return false
	}
	f.established = true
	f.cancel()
	return true
}
