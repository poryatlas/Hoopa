package gate

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

const (
	maxLeases  = 64
	maxFlows   = 256
	maxPending = 16
	maxHistory = 256
)

var (
	ErrGeneration = errors.New("generation_mismatch")
	ErrTarget     = errors.New("target_denied")
	ErrLease      = errors.New("lease_expired")
	ErrSource     = errors.New("peer_denied")
)

// ListenerFactory is satisfied directly by *tsnet.Server.
type ListenerFactory interface {
	Listen(network, address string) (net.Listener, error)
}
type Lookup func(context.Context, netip.AddrPort, uint16) (string, []string)

// Owner returns an opaque, nonempty identity of the verified process AND
// listener socket. With conn supplied it must also verify the accepted end
// of this exact tuple belongs to that process. Uncertain ownership must fail.
type Owner func(ctx context.Context, target netip.AddrPort, conn net.Conn) (string, error)

type GateCounts struct {
	Accepted       uint64            `json:"accepted"`
	Allowed        uint64            `json:"allowed"`
	RejectedByCode map[string]uint64 `json:"rejected_by_code"`
	TargetFailures uint64            `json:"target_failures"`
	AppRXBytes     uint64            `json:"app_rx_bytes"`
	AppTXBytes     uint64            `json:"app_tx_bytes"`
}

type Record struct {
	ID                string       `json:"lease_id"`
	Revision          uint64       `json:"lease_revision"`
	Name              string       `json:"gate_name"`
	State             string       `json:"state"`
	Listen            uint16       `json:"listen_port"`
	Target            string       `json:"target"`
	End               uint64       `json:"expires_at_unix_ms"`
	ActiveConnections uint64       `json:"active_connections"`
	Counts            GateCounts   `json:"counts"`
	Observation       ipc.Evidence `json:"observation"`
}

type listener struct {
	record        Record
	filters       [3]SourceFilter
	target        netip.AddrPort
	owner         string
	ln            net.Listener
	cutoff, limit time.Time
	timer         *time.Timer
	flows         map[*flow]bool
}
type flow struct {
	ctx      context.Context
	cancel   context.CancelFunc
	src, dst net.Conn
	remote   netip.AddrPort
	peer     string
}

type Manager struct {
	mu                   sync.Mutex
	factory              ListenerFactory
	lookup               Lookup
	owner                Owner
	onChange             func(Record)
	generation, epoch    uint64
	fenced               bool
	live                 map[string]*listener
	retired              map[string]bool
	history              []Record
	pending, connections int
}

func NewManager(factory ListenerFactory, lookup Lookup, owner Owner) *Manager {
	return &Manager{factory: factory, lookup: lookup, owner: owner, live: make(map[string]*listener), retired: make(map[string]bool)}
}

// SetOnChange registers an optional callback invoked (outside internal locks)
// whenever a Gate opens, updates its revision/deadline, closes, or expires.
func (m *Manager) SetOnChange(fn func(Record)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = fn
}

func (m *Manager) notify(records []Record) {
	if len(records) == 0 {
		return
	}
	m.mu.Lock()
	fn := m.onChange
	m.mu.Unlock()
	if fn == nil {
		return
	}
	for _, r := range records {
		fn(r)
	}
}

// Counts returns active Gate listener count and admitted active Gate flow count.
func (m *Manager) Counts() (gates, flows uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	gates = uint64(len(m.live))
	for _, g := range m.live {
		flows += g.record.ActiveConnections
	}
	return gates, flows
}

// ListenPorts returns the sorted active Gate listen ports.
func (m *Manager) ListenPorts() []uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	ports := make([]uint16, 0, len(m.live))
	for _, g := range m.live {
		ports = append(ports, g.record.Listen)
	}
	slices.Sort(ports)
	return ports
}

func ValidateTarget(target string, denied []uint16) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil || ap.String() != target || ap.Port() == 0 || (ap.Addr().String() != "127.0.0.1" && ap.Addr().String() != "::1") ||
		denied == nil || ap.Port() == 17890 || ap.Port() == 19090 || slices.Contains(denied, ap.Port()) {
		return netip.AddrPort{}, ErrTarget
	}
	return ap, nil
}

func candidate(l ipc.Lease, global SourceFilter, denied []uint16, now time.Time) (*listener, error) {
	target, err := ValidateTarget(l.Target, denied)
	if err != nil {
		return nil, err
	}
	if len(l.Sources) != 3 || !reflect.DeepEqual(global, l.Sources[0]) || !admissible([3]SourceFilter(l.Sources)) {
		return nil, ErrSource
	}
	if !ipc.ValidStableID(l.ID) || l.Name == "" || l.Listen == 0 || l.Revision == 0 || l.TTL == 0 || l.TTL > uint64((12*time.Hour).Milliseconds()) || l.End <= uint64(now.UnixMilli()) || l.End > uint64(now.Add(12*time.Hour).UnixMilli()) {
		return nil, ErrLease
	}
	left := min(time.Duration(l.TTL)*time.Millisecond, time.UnixMilli(int64(l.End)).Sub(now))
	r := Record{ID: l.ID, Revision: l.Revision, Name: l.Name, Listen: l.Listen, State: "open", Target: l.Target, End: l.End, Counts: GateCounts{RejectedByCode: map[string]uint64{}}}
	g := &listener{record: r, target: target, cutoff: now.Add(left), limit: now.Add(12 * time.Hour), flows: make(map[*flow]bool)}
	for j, f := range l.Sources {
		g.filters[j] = SourceFilter{State: f.State, Peers: slices.Clone(f.Peers), Tags: slices.Clone(f.Tags)}
	}
	return g, nil
}

func (g *listener) expired() bool {
	now := time.Now()
	return !now.Before(g.cutoff) || uint64(now.UnixMilli()) >= g.record.End
}

// Validate checks candidate inbound leases, source filters, denied targets,
// revision constraints, and live loopback target ownership during Prepare
// without binding any Tailnet listener or mutating active Gate state.
func (m *Manager) Validate(ctx context.Context, generation uint64, in ipc.Inbound, reserved ...uint16) error {
	m.mu.Lock()
	if generation < m.generation || generation == m.generation && !m.fenced {
		m.mu.Unlock()
		return ErrGeneration
	}
	if len(in.Leases) > maxLeases || len(in.Leases) > 0 && (!in.Enabled || in.Denied == nil || m.lookup == nil || m.owner == nil || m.factory == nil) {
		m.mu.Unlock()
		return ErrTarget
	}
	ports := append(slices.Clone(in.Denied), reserved...)
	for _, l := range in.Leases {
		ports = append(ports, l.Listen)
	}
	names, used, seen := map[string]bool{}, map[uint16]bool{}, map[string]bool{}
	type targetCheck struct {
		target   netip.AddrPort
		oldOwner string
	}
	checks := make([]targetCheck, 0, len(in.Leases))
	now := time.Now()
	for _, l := range in.Leases {
		g, err := candidate(l, in.Global, ports, now)
		if err != nil {
			m.mu.Unlock()
			return err
		}
		if names[l.Name] || used[l.Listen] || seen[l.ID] || m.retired[l.ID] {
			m.mu.Unlock()
			return ErrLease
		}
		names[l.Name], used[l.Listen], seen[l.ID] = true, true, true
		old := m.live[l.ID]
		if old == nil && l.Revision != 1 || old != nil && (old.expired() || old.record.Revision > l.Revision ||
			old.record.Name != l.Name || old.record.Listen != l.Listen || old.target != g.target || !reflect.DeepEqual(old.filters, g.filters) ||
			l.Revision == old.record.Revision && l.End > old.record.End || l.End > uint64(old.limit.UnixMilli())) {
			m.mu.Unlock()
			return ErrLease
		}
		var oldOwner string
		if old != nil {
			oldOwner = old.owner
		}
		checks = append(checks, targetCheck{target: g.target, oldOwner: oldOwner})
	}
	ownerFn := m.owner
	m.mu.Unlock()

	for _, c := range checks {
		owner, err := ownerFn(ctx, c.target, nil)
		if err != nil || owner == "" || c.oldOwner != "" && c.oldOwner != owner {
			return ErrTarget
		}
	}
	return nil
}

// Reconcile consumes an IPC-validated commit. IPC has already capped each
// lease by its issued-at, identity and policy deadlines. The daemon supplies
// the publication union, augmented here by node, Relay and Gate ports.
// Fence removals before any blocking owner checks or tsnet binds.
func (m *Manager) Reconcile(ctx context.Context, generation uint64, in ipc.Inbound, reserved ...uint16) error {
	m.mu.Lock()
	if generation < m.generation || generation == m.generation && !m.fenced {
		m.mu.Unlock()
		return ErrGeneration
	}
	m.generation, m.fenced = generation, false
	m.epoch++
	epoch := m.epoch
	wanted := make(map[string]*listener)
	var failure error
	if len(in.Leases) > maxLeases || len(in.Leases) > 0 && (!in.Enabled || in.Denied == nil || m.lookup == nil || m.owner == nil || m.factory == nil) {
		failure = ErrTarget
	} else {
		ports := append(slices.Clone(in.Denied), reserved...)
		for _, l := range in.Leases {
			ports = append(ports, l.Listen)
		}
		names, used := map[string]bool{}, map[uint16]bool{}
		now := time.Now()
		for _, l := range in.Leases {
			g, err := candidate(l, in.Global, ports, now)
			if err != nil {
				failure = err
				continue
			}
			if names[l.Name] || used[l.Listen] || wanted[l.ID] != nil || m.retired[l.ID] {
				failure = ErrLease
				continue
			}
			names[l.Name], used[l.Listen] = true, true
			old := m.live[l.ID]
			if old == nil && l.Revision != 1 || old != nil && (old.expired() || old.record.Revision > l.Revision ||
				old.record.Name != l.Name || old.record.Listen != l.Listen || old.target != g.target || !reflect.DeepEqual(old.filters, g.filters) ||
				l.Revision == old.record.Revision && l.End > old.record.End || l.End > uint64(old.limit.UnixMilli())) {
				failure = ErrLease
				continue
			}
			wanted[l.ID] = g
		}
	}
	var events []Record
	for id, old := range m.live {
		if wanted[id] == nil {
			if rec, _, ok := m.closeLocked(old, "closed"); ok {
				events = append(events, rec)
			}
			continue
		}
		for f := range old.flows {
			if f.peer == "" {
				m.dropLocked(old, f)
			}
		}
	}
	m.mu.Unlock()
	m.notify(events)
	events = nil
	if failure != nil {
		return failure
	}

	// Stage new listeners without accepting. Never hold the registry lock
	// across external verification or Listen. A higher generation can preempt.
	staged := []net.Listener{}
	defer func() {
		for _, ln := range staged {
			_ = ln.Close()
		}
	}()
	for id, g := range wanted {
		owner, err := m.owner(ctx, g.target, nil)
		m.mu.Lock()
		if epoch != m.epoch {
			m.mu.Unlock()
			return ErrGeneration
		}
		old := m.live[id]
		if err != nil || owner == "" || old != nil && old.owner != owner {
			var closedRec []Record
			if old != nil {
				if rec, _, ok := m.closeLocked(old, "closed"); ok {
					closedRec = append(closedRec, rec)
				}
			}
			m.mu.Unlock()
			m.notify(closedRec)
			return ErrTarget
		}
		retired := m.retired[id]
		m.mu.Unlock()
		if retired || ctx.Err() != nil || g.expired() {
			return ErrLease
		}
		g.owner = owner
		if old == nil {
			ln, err := m.factory.Listen("tcp", ":"+strconv.Itoa(int(g.record.Listen)))
			if err != nil || ln == nil {
				return ErrTarget
			}
			staged = append(staged, ln)
			g.ln = ln
		}
	}
	m.mu.Lock()
	if epoch != m.epoch {
		m.mu.Unlock()
		return ErrGeneration
	}
	for id, g := range wanted {
		old := m.live[id]
		if ctx.Err() != nil || m.retired[id] || g.expired() || old != nil && old.expired() {
			m.mu.Unlock()
			return ErrLease
		}
	}
	for id, g := range wanted {
		if old := m.live[id]; old != nil {
			if old.record.Revision != g.record.Revision {
				old.cutoff = g.cutoff
				old.record.Revision, old.record.End = g.record.Revision, g.record.End
				m.armLocked(old)
				events = append(events, snapshot(old.record))
			} else if g.cutoff.Before(old.cutoff) || g.record.End < old.record.End {
				if g.cutoff.Before(old.cutoff) {
					old.cutoff = g.cutoff
				}
				old.record.End = g.record.End
				m.armLocked(old)
				events = append(events, snapshot(old.record))
			}
			continue
		}
		m.live[id] = g
		m.armLocked(g)
		events = append(events, snapshot(g.record))
		go m.accept(g)
	}
	staged = nil
	m.mu.Unlock()
	m.notify(events)
	return nil
}

func (m *Manager) armLocked(g *listener) {
	if g.timer != nil {
		g.timer.Stop()
	}
	id, rev := g.record.ID, g.record.Revision
	g.timer = time.AfterFunc(min(time.Second, time.Until(g.cutoff)), func() {
		var expired []Record
		m.mu.Lock()
		if m.live[id] == g && g.record.Revision == rev {
			if g.expired() {
				if rec, _, ok := m.closeLocked(g, "expired"); ok {
					expired = append(expired, rec)
				}
			} else {
				m.armLocked(g)
			}
		}
		m.mu.Unlock()
		m.notify(expired)
	})
}

// Revoke also works during an in-flight Reconcile. Empty ids revokes all.
func (m *Manager) Revoke(generation uint64, ids ...string) error {
	_, _, err := m.RevokeInbound(generation, len(ids) > 0, ids...)
	return err
}

// RevokeInbound fences generation for inbound policy transitions. When keep is
// false all live Gates close; when keep is true only ids close and surviving
// Gates stay open (dropping unauthenticated pending accepts).
func (m *Manager) RevokeInbound(generation uint64, keep bool, ids ...string) (closedGates, closedFlows uint64, err error) {
	m.mu.Lock()
	if generation < m.generation {
		m.mu.Unlock()
		return 0, 0, ErrGeneration
	}
	// The next commit may consume a newly established fence exactly once.
	// A second revoke (even at the same generation) invalidates staged binds.
	m.fenced = generation > m.generation
	m.generation = generation
	m.epoch++
	for _, id := range ids {
		m.retired[id] = true
	}
	var events []Record
	for id, g := range m.live {
		if !keep || slices.Contains(ids, id) {
			if rec, flows, ok := m.closeLocked(g, "closed"); ok {
				closedGates++
				closedFlows += flows
				events = append(events, rec)
			}
			continue
		}
		for f := range g.flows {
			if f.peer == "" {
				m.dropLocked(g, f)
			}
		}
	}
	m.mu.Unlock()
	m.notify(events)
	return closedGates, closedFlows, nil
}

func (m *Manager) dropLocked(g *listener, f *flow) {
	if !g.flows[f] {
		return
	}
	delete(g.flows, f)
	m.connections--
	f.cancel()
	_ = f.src.Close()
	if f.dst != nil {
		_ = f.dst.Close()
	}
	if f.peer != "" {
		g.record.ActiveConnections--
	}
}
func (m *Manager) closeLocked(g *listener, state string) (Record, uint64, bool) {
	if m.live[g.record.ID] != g {
		return Record{}, 0, false
	}
	delete(m.live, g.record.ID)
	m.retired[g.record.ID] = true
	g.timer.Stop()
	g.record.State = state
	_ = g.ln.Close()
	closedFlows := g.record.ActiveConnections
	for f := range g.flows {
		m.dropLocked(g, f)
	}
	rec := snapshot(g.record)
	if len(m.history) >= maxHistory {
		m.history = slices.Delete(m.history, 0, 1)
	}
	m.history = append(m.history, rec)
	return rec, closedFlows, true
}

func snapshot(r Record) Record {
	r.Counts.RejectedByCode = maps.Clone(r.Counts.RejectedByCode)
	r.Observation = ipc.Evidence{Source: "local", Observed: new(uint64(time.Now().UnixMilli())), Age: new(uint64(0)), Freshness: "fresh", Confidence: "high", Coverage: "complete"}
	return r
}
func (m *Manager) List() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	records := make([]Record, 0, len(m.live))
	for _, g := range m.live {
		records = append(records, snapshot(g.record))
	}
	slices.SortFunc(records, func(a, b Record) int { return strings.Compare(a.ID, b.ID) })
	return records
}

// Audit returns bounded terminal records, oldest first. No source identities
// or per-flow addresses are retained.
func (m *Manager) Audit() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.history)
	for j := range out {
		out[j].Counts.RejectedByCode = maps.Clone(out[j].Counts.RejectedByCode)
		out[j].Observation.Observed = new(*out[j].Observation.Observed)
		out[j].Observation.Age = new(*out[j].Observation.Age)
	}
	return out
}

func (m *Manager) accept(g *listener) {
	for {
		c, err := g.ln.Accept()
		m.mu.Lock()
		if err != nil {
			var closed []Record
			if rec, _, ok := m.closeLocked(g, "closed"); ok {
				closed = append(closed, rec)
			}
			m.mu.Unlock()
			m.notify(closed)
			return
		}
		if m.live[g.record.ID] != g || g.expired() {
			var expired []Record
			if rec, _, ok := m.closeLocked(g, "expired"); ok {
				expired = append(expired, rec)
			}
			m.mu.Unlock()
			m.notify(expired)
			c.Close()
			return
		}
		g.record.Counts.Accepted++
		remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if m.fenced || err != nil || m.connections >= maxFlows || m.pending >= maxPending {
			code := "budget_exhausted"
			if m.fenced {
				code = "capability_disabled"
			} else if err != nil {
				code = "peer_denied"
			}
			g.record.Counts.RejectedByCode[code]++
			m.mu.Unlock()
			c.Close()
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		f := &flow{src: c, remote: remote, ctx: ctx, cancel: cancel}
		m.connections++
		m.pending++
		g.flows[f] = true
		m.mu.Unlock()
		go m.serve(g, f)
	}
}

func (m *Manager) authorized(ctx context.Context, g *listener, f *flow) string {
	id, tags := m.lookup(ctx, f.remote, g.record.Listen)
	ok, _ := EvaluateSourceFilters(g.filters, id, tags)
	if !ok || ctx.Err() != nil {
		return ""
	}
	return id
}

func (m *Manager) admit(g *listener, f *flow) string {
	ctx, cancel := context.WithTimeout(f.ctx, time.Second)
	defer cancel()
	id := m.authorized(ctx, g, f)
	if id == "" {
		return "peer_denied"
	}
	if owner, err := m.owner(ctx, g.target, nil); err != nil || owner != g.owner {
		return "target_denied"
	}
	if ctx.Err() != nil || !m.current(g, f) {
		return "lease_expired"
	}
	dst, err := (&net.Dialer{}).DialContext(ctx, "tcp", g.target.String())
	if err != nil {
		return "target_unavailable"
	}
	m.mu.Lock()
	if !g.flows[f] || g.expired() {
		m.mu.Unlock()
		dst.Close()
		return "lease_expired"
	}
	f.dst = dst
	m.mu.Unlock()
	if owner, err := m.owner(ctx, g.target, dst); err != nil || owner != g.owner || ctx.Err() != nil {
		return "target_denied"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !g.flows[f] || g.expired() {
		return "lease_expired"
	}
	f.peer = id
	g.record.ActiveConnections++
	g.record.Counts.Allowed++
	return ""
}

func (m *Manager) current(g *listener, f *flow) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return g.flows[f] && !g.expired()
}
func (m *Manager) serve(g *listener, f *flow) {
	code := m.admit(g, f)
	m.mu.Lock()
	m.pending--
	if code != "" || !g.flows[f] {
		if g.flows[f] {
			g.record.Counts.RejectedByCode[code]++
			if strings.HasPrefix(code, "target_") {
				g.record.Counts.TargetFailures++
			}
			m.dropLocked(g, f)
		}
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.dropLocked(g, f); m.mu.Unlock() }()
	done := make(chan bool, 2)
	go func() { done <- m.copy(g, f, f.dst, f.src, true) }()
	go func() { done <- m.copy(g, f, f.src, f.dst, false) }()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for halves := 0; halves < 2; {
		select {
		case <-f.ctx.Done():
			return
		case ok := <-done:
			if !ok {
				return
			}
			halves++
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(f.ctx, 600*time.Millisecond)
			id := m.authorized(ctx, g, f)
			cancel()
			if id != f.peer {
				return
			}
		}
	}
}

func (m *Manager) copy(g *listener, f *flow, dst, src net.Conn, rx bool) bool {
	var buf [16 << 10]byte
	for {
		n, err := src.Read(buf[:])
		if n > 0 {
			if dst.SetWriteDeadline(time.Now().Add(time.Second)) != nil || !m.current(g, f) {
				return false
			}
			sent, werr := dst.Write(buf[:n])
			m.mu.Lock()
			if rx {
				g.record.Counts.AppRXBytes += uint64(sent)
			} else {
				g.record.Counts.AppTXBytes += uint64(sent)
			}
			m.mu.Unlock()
			if werr != nil || sent != n {
				return false
			}
		}
		if err != nil {
			cw, ok := dst.(interface{ CloseWrite() error })
			return err == io.EOF && ok && cw.CloseWrite() == nil
		}
	}
}
