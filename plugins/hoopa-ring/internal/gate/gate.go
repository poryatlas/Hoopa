package gate

import (
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	ErrUnconfirmed = errors.New("revocation_unconfirmed")
	ErrGeneration  = errors.New("generation_mismatch")
	ErrTarget      = errors.New("target_denied")
	ErrLease       = errors.New("lease_expired")
	ErrLeaseBudget = errors.New("budget_exhausted")
	ErrSource      = errors.New("peer_denied")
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
	strict        bool
	fqdn          string
	lease         ipc.Lease
	bootEnd       time.Duration
	checkingOwner bool

	record        Record
	filters       [3]SourceFilter
	target        netip.AddrPort
	owner         string
	ln            net.Listener
	cutoff, limit time.Time
	timer         *time.Timer
	flows         map[*flow]bool
}
type Manager struct {
	programs            executableCache
	certificate         func(ipc.Lease) *tls.Certificate
	admissionCheck      atomic.Pointer[func(ipc.ClockReading) error]
	leaseAdmissionCheck atomic.Pointer[func(string, ipc.ClockReading) error]
	onClockFault        atomic.Pointer[func(error)]
	dial                func(context.Context, string, string) (net.Conn, error)
	clock               func() (time.Time, time.Duration, error)
	first, last         reading
	untrusted           bool

	mu                   sync.Mutex
	factory              ListenerFactory
	lookup               Lookup
	owner                Owner
	onChange             func(Record)
	forceExit            func()
	exitOnce             sync.Once
	generation, epoch    uint64
	fenced               bool
	live                 map[string]*listener
	retired              map[string]bool
	leaseIDLimit         int
	leaseIDsSealed       bool
	history              []Record
	pending, connections int
}

func NewManager(factory ListenerFactory, lookup Lookup, owner Owner) *Manager {
	return &Manager{
		clock:        ipc.ContinuousNow,
		dial:         (&net.Dialer{}).DialContext,
		factory:      factory,
		lookup:       lookup,
		owner:        owner,
		live:         make(map[string]*listener),
		retired:      make(map[string]bool),
		leaseIDLimit: ipc.DefaultLeaseIDLimit,
	}
}

// SetForceExit is the runtime watchdog used when resource teardown cannot
// be confirmed. The callback must schedule termination without blocking.
func (m *Manager) SetForceExit(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forceExit = fn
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

func candidate(l ipc.Lease, global SourceFilter, denied []uint16, stamp reading) (*listener, error) {
	now := stamp.at
	target, err := ValidateTarget(l.Target, denied)
	if err != nil {
		return nil, err
	}
	if len(l.Sources) != 3 || !reflect.DeepEqual(global, l.Sources[0]) || !admissible([3]SourceFilter(l.Sources)) {
		return nil, ErrSource
	}
	if now.IsZero() || !l.ValidMetadata() || !ipc.ValidStableID(l.ID) || l.Name == "" || l.Listen == 0 || l.Revision == 0 || l.TTL == 0 || l.TTL > uint64((12*time.Hour).Milliseconds()) || l.End <= uint64(now.UnixMilli()) || l.End > uint64(now.Add(12*time.Hour).UnixMilli()) {
		return nil, ErrLease
	}
	left := min(time.Duration(l.TTL)*time.Millisecond, time.UnixMilli(int64(l.End)).Sub(now))
	r := Record{ID: l.ID, Revision: l.Revision, Name: l.Name, Listen: l.Listen, State: "open", Target: l.Target, End: l.End, Counts: GateCounts{RejectedByCode: map[string]uint64{}}}
	g := &listener{
		strict: l.TargetProof != "", fqdn: l.FQDN, lease: l,
		bootEnd: stamp.boot + left, cutoff: now.Add(left), limit: now.Add(12 * time.Hour),
		record: r, target: target, flows: make(map[*flow]bool),
	}
	for j, f := range l.Sources {
		g.filters[j] = SourceFilter{State: f.State, Peers: slices.Clone(f.Peers), Tags: slices.Clone(f.Tags)}
	}
	g.lease.Sources = g.filters[:]
	return g, nil
}

// SetCertificate installs a nonblocking, read-only snapshot lookup.
// The callback must not perform issuance or call back into the registry.
func (m *Manager) SetCertificate(fn func(ipc.Lease) *tls.Certificate) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certificate = fn
}

// SetAdmissionCheck installs an optional lock-free IPC authorization check
// evaluated synchronously on staging, admission, write, TLS handshake, HTTP
// handler, and async dial return. The callback must never acquire any lock
// that could contend with Manager.mu.
func (m *Manager) SetAdmissionCheck(fn func(ipc.ClockReading) error) {
	if fn == nil {
		m.admissionCheck.Store(nil)
		return
	}
	m.admissionCheck.Store(&fn)
}

// SetLeaseAdmissionCheck installs an optional lock-free per-lease IPC
// authorization check evaluated on every accept, flow admission, write, read,
// TLS handshake, HTTP handler, and async dial return. When set, it enforces
// committed AllowedLeases membership and original 3-clock cutoffs.
func (m *Manager) SetLeaseAdmissionCheck(fn func(string, ipc.ClockReading) error) {
	if fn == nil {
		m.leaseAdmissionCheck.Store(nil)
		return
	}
	m.leaseAdmissionCheck.Store(&fn)
}

// SetClockFault installs a lock-free callback invoked immediately whenever the
// Gate manager locally detects a clock failure, backward jump, or untrusted
// elapsed sample. The callback must never acquire Manager.mu.
func (m *Manager) SetClockFault(fn func(error)) {
	if fn == nil {
		m.onClockFault.Store(nil)
		return
	}
	m.onClockFault.Store(&fn)
}

func (m *Manager) reportClockFault(err error) {
	if err == nil {
		err = ipc.ErrClockUntrusted
	}
	if ptr := m.onClockFault.Load(); ptr != nil && *ptr != nil {
		(*ptr)(err)
	}
}

func (m *Manager) admissionDeniedLocked(stamp reading) bool {
	if stamp.at.IsZero() {
		return true
	}
	fnPtr := m.admissionCheck.Load()
	if fnPtr == nil || *fnPtr == nil {
		return false
	}
	return (*fnPtr)(ipc.ClockReading{Time: stamp.at, Boot: stamp.boot}) != nil
}

func (m *Manager) leaseAdmissionErrLocked(g *listener, stamp reading) error {
	if stamp.at.IsZero() {
		return ipc.ErrClockUntrusted
	}
	cr := ipc.ClockReading{Time: stamp.at, Boot: stamp.boot}
	if fnPtr := m.leaseAdmissionCheck.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)(g.record.ID, cr)
	}
	if fnPtr := m.admissionCheck.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)(cr)
	}
	return nil
}

func (m *Manager) ready(g *listener) bool {
	return g.lease.Protocol == "tcp" || m.certificate != nil && m.certificate(g.lease) != nil
}

func (m *Manager) stagingExpiredLocked(g *listener) bool {
	stamp := m.readLocked()
	denied := m.admissionDeniedLocked(stamp)
	return g.expiredAt(stamp) || denied || !m.ready(g)
}

func (m *Manager) expiredLocked(g *listener) bool {
	stamp := m.readLocked()
	leaseErr := m.leaseAdmissionErrLocked(g, stamp)
	return g.expiredAt(stamp) || leaseErr != nil || !m.ready(g)
}

func (g *listener) expiredAt(now reading) bool {
	return now.at.IsZero() || !now.at.Before(g.cutoff) || now.boot >= g.bootEnd || uint64(now.at.UnixMilli()) >= g.record.End
}

// Validate and Activate must agree on which leases can inherit a listener.
// Gate extensions keep the original limit. Only a new generation and service
// grant sequence can hand over an unexpired service to another finite term.
func (m *Manager) candidatesLocked(in ipc.Inbound, reserved []uint16) (map[string]*listener, error) {
	wanted := make(map[string]*listener)
	if len(in.Leases) > maxLeases || len(in.Leases) > 0 && (!in.Enabled || in.Denied == nil || m.lookup == nil || m.owner == nil || m.factory == nil) {
		return wanted, ErrTarget
	}
	ports := append(slices.Clone(in.Denied), reserved...)
	for _, l := range in.Leases {
		ports = append(ports, l.Listen)
	}
	names, used := map[string]bool{}, map[uint16]bool{}
	leaseIDs := len(m.live) + len(m.retired)
	stamp := m.readLocked()
	if m.admissionDeniedLocked(stamp) {
		return wanted, ErrLease
	}
	var failure error
	for _, l := range in.Leases {
		g, err := candidate(l, in.Global, ports, stamp)
		if err != nil {
			failure = err
			continue
		}
		if names[l.Name] || used[l.Listen] || wanted[l.ID] != nil || m.retired[l.ID] || !m.ready(g) || slices.Contains(reserved, l.Listen) {
			failure = ErrLease
			continue
		}
		names[l.Name], used[l.Listen] = true, true
		if old := m.live[l.ID]; old != nil {
			if old.expiredAt(stamp) || !l.Continues(old.lease) || l.Kind == "gate" && (l.End > uint64(old.limit.UnixMilli()) || g.cutoff.After(old.limit)) {
				failure = ErrLease
				continue
			}
			g.owner = old.owner
		} else if l.Revision != 1 || l.Kind == "service" && l.GrantSeq != 1 {
			failure = ErrLease
			continue
		} else {
			leaseIDs++
			if m.leaseIDsSealed || leaseIDs > m.leaseIDLimit {
				return nil, ErrLeaseBudget
			}
		}
		wanted[l.ID] = g
	}
	return wanted, failure
}

func (m *Manager) verifyListener(ctx context.Context, g *listener) (string, error) {
	owner, err := m.checkOwner(ctx, g.target, nil, g.lease.TargetProof != "")
	if err != nil || g.owner != "" && g.owner != owner || g.lease.TargetProof != "" && g.lease.TargetProof != owner {
		return "", ErrTarget
	}
	return owner, nil
}

// Validate performs local inspection without binding any Tailnet listener.
func (m *Manager) Validate(ctx context.Context, generation uint64, in ipc.Inbound, reserved ...uint16) error {
	m.mu.Lock()
	if generation < m.generation || generation == m.generation && !m.fenced {
		m.mu.Unlock()
		return ErrGeneration
	}
	wanted, err := m.candidatesLocked(in, reserved)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	for _, g := range wanted {
		if _, err := m.verifyListener(ctx, g); err != nil {
			return err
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
	wanted, failure := m.candidatesLocked(in, reserved)
	if failure == ErrLeaseBudget {
		m.mu.Unlock()
		return failure
	}
	m.generation, m.fenced = generation, false
	m.epoch++
	epoch := m.epoch
	var cleanup drain
	var events []Record
	for id, old := range m.live {
		if wanted[id] == nil {
			if rec, _, ok := m.closeLocked(old, "closed", &cleanup); ok {
				events = append(events, rec)
			}
			continue
		}
		for f := range old.flows {
			if f.peer == "" {
				m.dropLocked(old, f, &cleanup)
			}
		}
	}
	m.mu.Unlock()
	if err := m.drain(&cleanup); err != nil {
		return err
	}
	m.notify(events)
	events = nil
	if failure != nil {
		return failure
	}

	// Stage new listeners without accepting. Never hold the registry lock
	// across external verification or Listen. Only this epoch can publish its
	// reserved IDs. An intervening revoke invalidates the epoch, and automatic
	// expiry only transfers IDs from live to retired.
	staged := []net.Listener{}
	defer func() {
		for _, ln := range staged {
			_ = ln.Close()
		}
	}()
	for id, g := range wanted {
		owner, err := m.verifyListener(ctx, g)
		m.mu.Lock()
		if epoch != m.epoch {
			m.mu.Unlock()
			return ErrGeneration
		}
		old := m.live[id]
		if err != nil || owner == "" || old != nil && old.owner != owner {
			var closedRec []Record
			if old != nil {
				if rec, _, ok := m.closeLocked(old, "closed", &cleanup); ok {
					closedRec = append(closedRec, rec)
				}
			}
			m.mu.Unlock()
			if err := m.drain(&cleanup); err != nil {
				return err
			}
			m.notify(closedRec)
			return ErrTarget
		}
		retired := m.retired[id] || m.stagingExpiredLocked(g)
		m.mu.Unlock()
		if retired || ctx.Err() != nil {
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
		if ctx.Err() != nil || m.retired[id] || m.stagingExpiredLocked(g) || old != nil && m.expiredLocked(old) {
			m.mu.Unlock()
			return ErrLease
		}
	}
	for id, g := range wanted {
		if old := m.live[id]; old != nil {
			if old.record.Revision != g.record.Revision {
				old.cutoff, old.bootEnd = g.cutoff, g.bootEnd
				old.lease = g.lease
				old.record.Revision, old.record.End = g.record.Revision, g.record.End
				m.armLocked(old)
				events = append(events, snapshot(old.record))
			} else if g.cutoff.Before(old.cutoff) || g.bootEnd < old.bootEnd || g.record.End < old.record.End {
				old.bootEnd = min(old.bootEnd, g.bootEnd)
				old.lease = g.lease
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
	id := g.record.ID
	stamp := m.readLocked()
	wait := time.Duration(0)
	if !stamp.at.IsZero() {
		wait = min(time.Second, max(0, g.cutoff.Sub(stamp.at)))
	}
	var timer *time.Timer
	timer = time.AfterFunc(wait, func() {
		m.mu.Lock()
		if m.live[id] != g || g.timer != timer {
			m.mu.Unlock()
			return
		}
		tick := m.readLocked()
		leaseErr := m.leaseAdmissionErrLocked(g, tick)
		if g.expiredAt(tick) || !m.ready(g) || (leaseErr != nil && !errors.Is(leaseErr, ipc.ErrLeaseNotAllowed)) {
			m.endLocked(g, "expired")
			return
		}
		// Entry ownership can change even with no arriving requests.
		revision := g.record.Revision
		check := g.lease.TargetProof != "" && !g.checkingOwner
		if check {
			g.checkingOwner = true
		}
		m.armLocked(g)
		m.mu.Unlock()
		if !check {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		owner, err := m.checkOwner(ctx, g.target, nil, true)
		cancel()
		m.mu.Lock()
		g.checkingOwner = false
		if m.live[id] == g && g.record.Revision == revision && (err != nil || owner != g.owner) {
			m.endLocked(g, "closed")
			return
		}
		m.mu.Unlock()
	})
	g.timer = timer
}

func (m *Manager) endLocked(g *listener, state string) {
	var cleanup drain
	rec, _, ok := m.closeLocked(g, state, &cleanup)
	m.mu.Unlock()
	m.drain(&cleanup)
	if ok {
		m.notify([]Record{rec})
	}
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
	var events []Record
	var cleanup drain
	for id, g := range m.live {
		if !keep || slices.Contains(ids, id) {
			if rec, flows, ok := m.closeLocked(g, "closed", &cleanup); ok {
				closedGates++
				closedFlows += flows
				events = append(events, rec)
			}
			continue
		}
		for f := range g.flows {
			if f.peer == "" {
				m.dropLocked(g, f, &cleanup)
			}
		}
	}
	for _, id := range ids {
		if m.retired[id] {
			continue
		}
		if len(m.live)+len(m.retired) >= m.leaseIDLimit {
			// Retiring live IDs always has room. An unseen ID may not
			// fit, so deny future new IDs without blocking revocation.
			m.leaseIDsSealed = true
			break
		}
		m.retired[id] = true
	}
	m.mu.Unlock()
	err = m.drain(&cleanup)
	m.notify(events)
	return closedGates, closedFlows, err
}

func (m *Manager) closeLocked(g *listener, state string, cleanup *drain) (Record, uint64, bool) {
	if m.live[g.record.ID] != g {
		return Record{}, 0, false
	}
	delete(m.live, g.record.ID)
	m.retired[g.record.ID] = true
	g.timer.Stop()
	g.record.State = state
	cleanup.listeners = append(cleanup.listeners, g.ln)
	closedFlows := g.record.ActiveConnections
	for f := range g.flows {
		m.dropLocked(g, f, cleanup)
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
			m.endLocked(g, "closed")
			return
		}
		stamp := m.readLocked()
		leaseErr := m.leaseAdmissionErrLocked(g, stamp)
		if m.live[g.record.ID] != g || g.expiredAt(stamp) || !m.ready(g) || (leaseErr != nil && !errors.Is(leaseErr, ipc.ErrLeaseNotAllowed)) {
			m.endLocked(g, "expired")
			c.Close()
			return
		}
		g.record.Counts.Accepted++
		remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if errors.Is(leaseErr, ipc.ErrLeaseNotAllowed) || m.fenced || err != nil || m.connections >= maxFlows || m.pending >= maxPending {
			code := "budget_exhausted"
			if errors.Is(leaseErr, ipc.ErrLeaseNotAllowed) || m.fenced {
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
		f := &flow{src: c, remote: remote, ctx: ctx, cancel: cancel, done: make(chan struct{}), upstreams: make(map[*upstream]bool)}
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
