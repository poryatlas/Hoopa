package certificate

import (
	"context"
	"crypto/tls"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
)

// Source must return the already-running, identity-locked tsnet instance's
// directory and LocalClient. It must never start a node or use ambient clients.
type Source func() (string, *local.Client)
type Proof func(context.Context, string) (string, error)

type snapshot struct {
	binding
	pair   *tls.Certificate
	retry  retry
	failed bool
}

type permit struct {
	request   ipc.CertificateRequest
	end       time.Time
	committed bool
}

// A node can have only one eligible self name. All permissions for that name
// share a single worker, but are independently cancellable. A generation change
// fences the worker, even if a valid in-memory chain can serve the next grant.
type group struct {
	binding
	ctx     context.Context
	cancel  context.CancelFunc
	permits map[string]permit
	done    chan struct{}
}

type Manager struct {
	ctx        context.Context
	identity   func() ipc.Identity
	source     Source
	proof      Proof
	current    atomic.Pointer[snapshot]
	mu         sync.Mutex
	generation uint64
	cancelled  map[string]time.Time
	// Prepared entries may be consumed only by the immediately following policy;
	// committed lease entries may survive back-to-back keep=true revocations
	// while still live and unrevoked. Transfer is read-only and never authorizes issuance.
	transfer        map[string]permit
	inbound, closed bool
	group           *group
	workers         sync.WaitGroup
	serial          chan struct{}
	forceExit       func()
}

func New(ctx context.Context, identity func() ipc.Identity, source Source, proof Proof) *Manager {
	return &Manager{ctx: ctx, identity: identity, source: source, proof: proof, serial: make(chan struct{}, 1), cancelled: make(map[string]time.Time), transfer: make(map[string]permit)}
}

func (m *Manager) bound(name string, now time.Time) (binding, bool) {
	id := m.identity()
	ms := uint64(now.UnixMilli())
	if name == "" || name != id.DNSName || !id.Match || id.State != "running" ||
		id.SelfStableID == "" || id.TailnetID == "" || id.NodeKeyHash == "" ||
		id.IdentityObservedAtUnixMS > ms+2000 || id.IdentityObservedAtUnixMS+5000 < ms ||
		id.KeyExpiry != nil && *id.KeyExpiry <= ms || !strings.HasSuffix(id.MagicDNSSuffix, ".ts.net") ||
		!strings.HasSuffix(name, "."+id.MagicDNSSuffix) || !slices.Contains(id.CertDomains, name) {
		return binding{}, false
	}
	return binding{tailnet: id.TailnetID, node: id.SelfStableID, nodeKeyHash: id.NodeKeyHash, name: name}, true
}

// Certificate is called from admission and write checks. It may neither
// acquire a policy lock nor initiate work, even on a cold cache or expiry.
func (m *Manager) Certificate(l ipc.Lease) *tls.Certificate {
	s := m.current.Load()
	if s == nil || s.failed || s.pair == nil || l.Protocol != "https" {
		return nil
	}
	now := time.Now()
	b, ok := m.bound(l.FQDN, now)
	if !ok || s.binding != b || now.Before(s.pair.Leaf.NotBefore) || !now.Before(s.pair.Leaf.NotAfter) {
		return nil
	}
	return s.pair
}

func (m *Manager) status(b binding, now time.Time) ipc.CertificateResponse {
	out := ipc.CertificateResponse{State: "cert_pending"}
	s := m.current.Load()
	if s == nil || s.binding != b {
		return out
	}
	if s.retry.After > now.UnixMilli() {
		out.RetryAtUnixMS = uint64(s.retry.After)
		if s.retry.Limited {
			out.State = "cert_rate_limited"
		}
	}
	if s.failed {
		out.State = "cert_cache_unsafe"
		return out
	}
	if s.pair != nil {
		out.ExpiresAtUnixMS = uint64(s.pair.Leaf.NotAfter.UnixMilli())
		switch {
		case !now.Before(s.pair.Leaf.NotAfter):
			out.State = "cert_expired"
		case s.retry.Failures != 0:
			out.State = "renewal_degraded"
		default:
			out.State = "ready"
		}
	}
	return out
}

func (m *Manager) Control(ctx context.Context, gen uint64, q ipc.CertificateRequest) (ipc.CertificateResponse, string) {
	var empty ipc.CertificateResponse
	if q.Action == "prepare" {
		if !ipc.ValidStableID(q.OperationID) || !ipc.ValidStableID(q.LeaseID) ||
			q.TargetProof == "" || q.FQDN != ipc.NormalizeDNSName(q.FQDN) {
			return empty, "invalid_request"
		}
		proof, err := m.proof(ctx, q.Target)
		if err != nil || proof != q.TargetProof {
			return empty, "target_denied"
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.closed || ctx.Err() != nil || m.ctx.Err() != nil {
		return empty, "generation_mismatch"
	}
	if gen != m.generation && (q.Action != "cancel" || gen > m.generation) {
		return empty, "generation_mismatch"
	}
	m.prune(now)
	key := "operation:" + q.OperationID
	switch q.Action {
	case "cancel":
		if !ipc.ValidStableID(q.OperationID) {
			return empty, "invalid_request"
		}
		// Cancellation may overtake target inspection on another control
		// connection. Fence late preparations for the entire permit lifetime.
		if len(m.cancelled) >= 1024 {
			m.inbound = false
			m.stop()
			return empty, "budget_exhausted"
		}
		m.cancelled[key] = now.Add(5 * time.Minute)
		for id, p := range m.transfer {
			if p.request.OperationID == q.OperationID {
				delete(m.transfer, id)
			}
		}
		if m.group != nil {
			delete(m.group.permits, key)
			m.prune(now)
		}
		return ipc.CertificateResponse{State: "cancelled"}, ""
	case "status":
		if q.OperationID != "" {
			if m.group == nil || m.group.permits[key].request.OperationID == "" {
				return ipc.CertificateResponse{State: "cancelled"}, ""
			}
			q.FQDN = m.group.name
		}
	case "prepare":
		if _, cancelled := m.cancelled[key]; cancelled || !m.inbound || q.NotAfterUnixMS <= uint64(now.UnixMilli()) || q.NotAfterUnixMS > uint64(now.Add(5*time.Minute).UnixMilli()) {
			return empty, "request_expired"
		}
	default:
		return empty, "invalid_request"
	}
	b, ok := m.bound(q.FQDN, now)
	if !ok {
		return empty, "needs_login"
	}
	if q.Action == "prepare" {
		g := m.ensure(b)
		if old, ok := g.permits[key]; ok {
			if old.request != q {
				return empty, "request_id_conflict"
			}
		} else {
			for _, p := range g.permits {
				if p.request.LeaseID == q.LeaseID {
					return empty, "request_id_conflict"
				}
			}
			if len(g.permits) >= 64 {
				return empty, "budget_exhausted"
			}
			g.permits[key] = permit{request: q, end: now.Add(time.UnixMilli(int64(q.NotAfterUnixMS)).Sub(now))}
		}
	}
	return m.status(b, now), ""
}

// Release also handles local gate closures such as a lost target or an
// expired chain. Lease IDs cannot be reused within this plugin instance.
func (m *Manager) Release(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.transfer, id)
	if m.group != nil {
		delete(m.group.permits, "lease:"+id)
		m.prune(time.Now())
	}
}

func (m *Manager) SetForceExit(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forceExit = f
}

// Revoke never waits for a filesystem operation, target proof or CA response.
func (m *Manager) Revoke(gen uint64, keep bool, ids []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gen < m.generation {
		return
	}
	now := time.Now()
	nowMS := uint64(now.UnixMilli())
	if !keep {
		clear(m.transfer)
		m.prune(now)
		clear(m.cancelled)
		m.stop()
		m.inbound = false
	} else if gen != m.generation {
		for id, p := range m.transfer {
			if !p.committed || slices.Contains(ids, id) ||
				!now.Before(p.end) || nowMS >= p.request.NotAfterUnixMS ||
				m.Certificate(ipc.Lease{FQDN: p.request.FQDN, Protocol: "https"}) == nil {
				delete(m.transfer, id)
			}
		}
		m.prune(now)
		if m.group != nil {
			for _, p := range m.group.permits {
				if !slices.Contains(ids, p.request.LeaseID) && m.Certificate(ipc.Lease{FQDN: p.request.FQDN, Protocol: "https"}) != nil {
					m.transfer[p.request.LeaseID] = p
				}
			}
		}
		clear(m.cancelled)
		m.stop()
		m.inbound = false
	} else if m.group != nil {
		for key, p := range m.group.permits {
			if slices.Contains(ids, p.request.LeaseID) {
				delete(m.group.permits, key)
			}
		}
		m.prune(now)
	}
	for _, id := range ids {
		delete(m.transfer, id)
	}
	m.generation = gen
}

// Prepared binds each new listener to its own permission even when several
// listeners share the same name and leaf. A cache hit cannot mint a grant.
func (m *Manager) Prepared(gen uint64, in ipc.Inbound) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.prepared(gen, in)
}

func (m *Manager) prepared(gen uint64, in ipc.Inbound) bool {
	if m.closed || gen != m.generation || m.ctx.Err() != nil {
		return false
	}
	now := time.Now()
	for _, l := range in.Leases {
		if l.Protocol != "https" {
			continue
		}
		p, ok := m.transfer[l.ID]
		q := p.request
		if !ok || !in.Enabled || q.ServiceRevision != l.ServiceRevision ||
			q.Target != l.Target || q.TargetProof != l.TargetProof || q.FQDN != l.FQDN ||
			!now.Before(p.end) || uint64(now.UnixMilli()) >= q.NotAfterUnixMS ||
			m.Certificate(l) == nil {
			return false
		}
	}
	return true
}

// Activate transfers renewal authority to the committed, independently
// bounded HTTPS grants. TCP entries cannot obtain certificate permissions.
func (m *Manager) Activate(gen uint64, in ipc.Inbound) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.prepared(gen, in) {
		return false
	}
	clear(m.transfer)
	m.inbound = in.Enabled
	now := time.Now()
	for _, l := range in.Leases {
		if l.Protocol != "https" {
			continue
		}
		b, ok := m.bound(l.FQDN, now)
		if !ok || !in.Enabled || m.Certificate(l) == nil || l.End <= uint64(now.UnixMilli()) || l.TTL == 0 {
			m.stop()
			return false
		}
		q := ipc.CertificateRequest{LeaseID: l.ID, ServiceRevision: l.ServiceRevision, FQDN: l.FQDN, Target: l.Target, TargetProof: l.TargetProof, NotAfterUnixMS: l.End}
		end := now.Add(min(time.Duration(l.TTL)*time.Millisecond, time.UnixMilli(int64(l.End)).Sub(now)))
		m.ensure(b).permits["lease:"+l.ID] = permit{request: q, end: end, committed: true}
	}
	return true
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.stop()
	m.mu.Unlock()
	m.workers.Wait()
	m.current.Store(nil)
}

func (m *Manager) stop() {
	if m.group != nil {
		g := m.group
		g.cancel()
		m.group = nil
		if fail := m.forceExit; fail != nil {
			time.AfterFunc(1500*time.Millisecond, func() {
				select {
				case <-g.done:
				default:
					fail()
				}
			})
		}
	}
}

// Called under mu. UTC and the process monotonic clock both bound every
// permit. The IPC supervisor independently fences suspend and clock drift.
func (m *Manager) prune(now time.Time) {
	for k, end := range m.cancelled {
		if !now.Before(end) {
			delete(m.cancelled, k)
		}
	}
	g := m.group
	if g == nil {
		return
	}
	for k, p := range g.permits {
		if !now.Before(p.end) || uint64(now.UnixMilli()) >= p.request.NotAfterUnixMS {
			delete(g.permits, k)
		}
	}
	if b, ok := m.bound(g.name, now); !ok || b != g.binding {
		m.current.Store(nil)
		m.stop()
	} else if len(g.permits) == 0 {
		m.stop()
	}
}

func (m *Manager) ensure(b binding) *group {
	if m.group == nil || m.group.binding != b {
		m.stop()
		// A fresh, independently approved preparation must be able to recover
		// after expiry or a repaired cache. Do not return the previous terminal
		// error while this worker is loading its own persisted retry boundary.
		if s := m.current.Load(); s != nil && (s.binding != b || s.failed || s.pair != nil && !time.Now().Before(s.pair.Leaf.NotAfter)) {
			m.current.Store(nil)
		}
		ctx, cancel := context.WithCancel(m.ctx)
		g := &group{b, ctx, cancel, make(map[string]permit), make(chan struct{})}
		m.group = g
		m.workers.Go(func() { defer close(g.done); m.run(g) })
		m.workers.Go(func() {
			timer := time.NewTicker(100 * time.Millisecond)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
					m.mu.Lock()
					if m.group == g {
						m.prune(time.Now())
					}
					m.mu.Unlock()
				}
			}
		})
	}
	return m.group
}

// Recheck the current target before every external request. This happens
// outside the manager lock. A revoked permit cannot validate a replacement.
func (m *Manager) authorized(g *group) bool {
	for {
		m.mu.Lock()
		m.prune(time.Now())
		if m.group != g || g.ctx.Err() != nil {
			m.mu.Unlock()
			return false
		}
		var key string
		var p permit
		for key, p = range g.permits {
			break
		}
		m.mu.Unlock()

		ctx, cancel := context.WithTimeout(g.ctx, 2*time.Second)
		proof, err := m.proof(ctx, p.request.Target)
		valid := err == nil && ctx.Err() == nil && proof == p.request.TargetProof
		cancel()

		m.mu.Lock()
		m.prune(time.Now())
		if m.group == g && g.permits[key] == p {
			if valid {
				m.mu.Unlock()
				return true
			}
			// Drop only the failed target. Select again from the *current*
			// set so a permit arriving mid-check cannot lose its worker.
			delete(g.permits, key)
		}
		m.mu.Unlock()
	}
}

func (m *Manager) publish(g *group, s snapshot) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(time.Now())
	if m.group != g || g.ctx.Err() != nil {
		return false
	}
	m.current.Store(&s)
	return true
}

func renewalAt(pair *tls.Certificate) time.Time {
	leaf := pair.Leaf
	lead := min(30*24*time.Hour, leaf.NotAfter.Sub(leaf.NotBefore)/3)
	return leaf.NotAfter.Add(-lead + rand.N(lead/10+1))
}

func backoff(prev retry, err error, now time.Time) retry {
	n := min(prev.Failures+1, 10)
	delay := 30 * time.Second << (n - 1)
	wait, limited := local.RateLimitRetryAfter(err)
	delay = max(wait, delay+rand.N(delay/4))
	return retry{now.Add(delay).UnixMilli(), n, limited}
}

func (m *Manager) run(g *group) {
	// A cancelled upstream call may finish late. Serialize disk access even
	// across cancelled generations and never publish a stale completion.
	select {
	case <-g.ctx.Done():
		return
	case m.serial <- struct{}{}:
	}
	defer func() { <-m.serial }()
	if !m.authorized(g) {
		return
	}
	root, lc := m.source()
	s := snapshot{binding: g.binding}
	if old := m.current.Load(); old != nil && old.binding == g.binding {
		s.pair = old.pair
	}
	fail := func() { s.failed = true; m.publish(g, s) }
	c, err := openCache(root, g.binding)
	if err != nil || lc == nil {
		fail()
		return
	}
	if s.retry, err = c.load(); err != nil {
		fail()
		return
	}
	pair, err := c.readPair(time.Now())
	if err != nil {
		fail()
		return
	}
	if pair != nil && (s.pair == nil || pair.Leaf.NotAfter.After(s.pair.Leaf.NotAfter)) {
		s.pair = pair
	}
	for m.publish(g, s) {
		var due time.Time
		if s.pair != nil {
			due = renewalAt(s.pair)
		}
		if retryAt := time.UnixMilli(s.retry.After); retryAt.After(due) {
			due = retryAt
		}
		if d := time.Until(due); d > 0 {
			select {
			case <-g.ctx.Done():
				return
			case <-time.After(d):
			}
		}
		if c.check() != nil {
			fail()
			return
		}
		if !m.authorized(g) {
			return
		}
		// Zero would delegate renewal to an uncancellable upstream goroutine.
		threshold := time.Second
		if s.pair != nil {
			threshold = max(threshold, time.Until(s.pair.Leaf.NotAfter)+time.Second)
		}
		ctx, cancel := context.WithTimeout(g.ctx, 90*time.Second)
		chain, key, err := lc.CertPairWithValidity(ctx, g.name, threshold)
		cancel()
		now := time.Now()
		if c.check() != nil {
			fail()
			return
		}
		if err == nil {
			pair, err = verify(g.name, chain, key, now)
			if err == nil && s.pair != nil && !pair.Leaf.NotAfter.After(s.pair.Leaf.NotAfter) {
				err = errCache
			}
		}
		if err != nil {
			if g.ctx.Err() != nil {
				if _, limited := local.RateLimitRetryAfter(err); !limited {
					return
				}
			}
			s.retry = backoff(s.retry, err, now)
		} else {
			if !m.authorized(g) {
				return
			}
			s.pair, s.retry = pair, retry{}
		}
		if c.save(s.retry) != nil {
			fail()
			return
		}
	}
}
