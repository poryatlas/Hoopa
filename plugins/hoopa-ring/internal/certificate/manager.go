package certificate

import (
	"context"
	"crypto/tls"
	"errors"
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
	request    ipc.CertificateRequest
	cutoff     ipc.Cutoff
	committed  bool
	generation uint64
}

type permitEntry struct {
	leaseID    string
	fqdn       string
	cutoff     ipc.Cutoff
	committed  bool
	generation uint64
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
	ctx                   context.Context
	identity              func() ipc.Identity
	source                Source
	proof                 Proof
	clock                 atomic.Pointer[func() (ipc.ClockReading, error)]
	admissionCheck        atomic.Pointer[func(ipc.ClockReading) (ipc.ClockReading, error)]
	inboundAdmissionCheck atomic.Pointer[func(ipc.ClockReading) (ipc.Cutoff, ipc.ClockReading, error)]
	leaseAdmissionCheck   atomic.Pointer[func(string, ipc.ClockReading) (ipc.ClockReading, error)]
	activatingLeaseCheck  atomic.Pointer[func(uint64, string, ipc.ClockReading) (ipc.Cutoff, ipc.ClockReading, error)]
	activatingLeasePred   atomic.Pointer[func(uint64, string) bool]
	onClockFault          atomic.Pointer[func(error)]
	current               atomic.Pointer[snapshot]
	permits               atomic.Pointer[[]permitEntry]
	untrusted             atomic.Bool

	mu          sync.Mutex
	first, last ipc.ClockReading
	generation  uint64
	cancelled   map[string]ipc.Cutoff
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
	m := &Manager{
		ctx:       ctx,
		identity:  identity,
		source:    source,
		proof:     proof,
		serial:    make(chan struct{}, 1),
		cancelled: make(map[string]ipc.Cutoff),
		transfer:  make(map[string]permit),
	}
	m.SetClock(ipc.ContinuousReading)
	return m
}

// SetClock overrides the suspend-aware clock source (defaults to ipc.ContinuousReading).
func (m *Manager) SetClock(fn func() (ipc.ClockReading, error)) {
	if fn == nil {
		fn = ipc.ContinuousReading
	}
	m.clock.Store(&fn)
}

// SetAdmissionCheck installs an optional lock-free IPC authorization check
// evaluated on Prepare, prune, Prepared, Activate, and Certificate lookups.
func (m *Manager) SetAdmissionCheck(fn func(ipc.ClockReading) error) {
	if fn == nil {
		m.admissionCheck.Store(nil)
		return
	}
	wrapped := func(now ipc.ClockReading) (ipc.ClockReading, error) {
		return now, fn(now)
	}
	m.admissionCheck.Store(&wrapped)
}

// SetAdmissionSampleCheck installs a lock-free IPC authorization check that
// returns the effective ClockReading adopted by IPC (including any resampled
// clock reading when the caller's sample lagged the published reference).
func (m *Manager) SetAdmissionSampleCheck(fn func(ipc.ClockReading) (ipc.ClockReading, error)) {
	if fn == nil {
		m.admissionCheck.Store(nil)
		return
	}
	m.admissionCheck.Store(&fn)
}

// SetInboundAdmissionCheck installs a lock-free preparation-phase inbound IPC
// authorization check evaluated for pre-commit certificate preparation permits
// (enforcing EffectiveInbound, InboundDeadline, and outer PolicyDeadline /
// heartbeat / identity without requiring a committed LeaseID in AllowedLeases).
func (m *Manager) SetInboundAdmissionCheck(fn func(ipc.ClockReading) (ipc.Cutoff, ipc.ClockReading, error)) {
	if fn == nil {
		m.inboundAdmissionCheck.Store(nil)
		return
	}
	m.inboundAdmissionCheck.Store(&fn)
}

// SetLeaseAdmissionCheck installs a lock-free per-lease IPC authorization check
// evaluated for committed HTTPS certificate permits (enforcing InboundDeadline,
// AllowedLeases[leaseID], and node binding). Preparation permits use the
// preparation-phase inbound admission check when configured.
func (m *Manager) SetLeaseAdmissionCheck(fn func(string, ipc.ClockReading) (ipc.ClockReading, error)) {
	if fn == nil {
		m.leaseAdmissionCheck.Store(nil)
		return
	}
	m.leaseAdmissionCheck.Store(&fn)
}

// SetActivatingLeaseCheck installs lock-free IPC callbacks used during Activate
// to inherit IPC's original immutable 3-clock bounds for activating leases and
// to distinguish the brief ACTIVATING window before Commit publishes COMMITTED.
func (m *Manager) SetActivatingLeaseCheck(
	check func(uint64, string, ipc.ClockReading) (ipc.Cutoff, ipc.ClockReading, error),
	isActivating func(uint64, string) bool,
) {
	if check == nil {
		m.activatingLeaseCheck.Store(nil)
	} else {
		m.activatingLeaseCheck.Store(&check)
	}
	if isActivating == nil {
		m.activatingLeasePred.Store(nil)
	} else {
		m.activatingLeasePred.Store(&isActivating)
	}
}

// SetClockFault installs a lock-free callback invoked immediately whenever the
// certificate manager locally detects a clock failure, backward jump, or
// untrusted elapsed sample. The callback must never acquire Manager.mu.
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

func (m *Manager) now() (ipc.ClockReading, bool) {
	var fn func() (ipc.ClockReading, error)
	if ptr := m.clock.Load(); ptr != nil {
		fn = *ptr
	}
	if fn == nil {
		fn = ipc.ContinuousReading
	}
	r, err := fn()
	if err != nil || r.Time.IsZero() || r.Time.UnixMilli() <= 0 || r.Boot < 0 {
		m.untrusted.Store(true)
		if err == nil {
			err = ipc.ErrClockUntrusted
		}
		m.reportClockFault(err)
		return ipc.ClockReading{}, false
	}
	return r, true
}

func (m *Manager) checkAdmission(now ipc.ClockReading) (ipc.ClockReading, error) {
	ptr := m.admissionCheck.Load()
	if ptr == nil || *ptr == nil {
		return now, nil
	}
	eff, err := (*ptr)(now)
	if err != nil {
		return ipc.ClockReading{}, err
	}
	if eff.Time.IsZero() {
		eff = now
	}
	return eff, nil
}

func (m *Manager) checkInboundAdmission(now ipc.ClockReading) (ipc.Cutoff, ipc.ClockReading, bool, error) {
	if ptr := m.inboundAdmissionCheck.Load(); ptr != nil && *ptr != nil {
		cut, eff, err := (*ptr)(now)
		if err != nil {
			return ipc.Cutoff{}, ipc.ClockReading{}, true, err
		}
		if eff.Time.IsZero() {
			eff = now
		}
		return cut, eff, true, nil
	}
	eff, err := m.checkAdmission(now)
	if err != nil {
		return ipc.Cutoff{}, ipc.ClockReading{}, false, err
	}
	return ipc.Cutoff{}, eff, false, nil
}

func (m *Manager) checkLeaseAdmission(leaseID string, now ipc.ClockReading) (ipc.ClockReading, error) {
	if ptr := m.leaseAdmissionCheck.Load(); ptr != nil && *ptr != nil {
		eff, err := (*ptr)(leaseID, now)
		if err != nil {
			return ipc.ClockReading{}, err
		}
		if eff.Time.IsZero() {
			eff = now
		}
		return eff, nil
	}
	return m.checkAdmission(now)
}

func (m *Manager) checkActivatingLease(gen uint64, leaseID string, now ipc.ClockReading) (ipc.Cutoff, ipc.ClockReading, bool, error) {
	ptr := m.activatingLeaseCheck.Load()
	if ptr == nil || *ptr == nil {
		return ipc.Cutoff{}, now, false, nil
	}
	cut, eff, err := (*ptr)(gen, leaseID, now)
	if err != nil {
		return ipc.Cutoff{}, ipc.ClockReading{}, true, err
	}
	if eff.Time.IsZero() {
		eff = now
	}
	return cut, eff, true, nil
}

func (m *Manager) isActivating(gen uint64, leaseID string) bool {
	ptr := m.activatingLeasePred.Load()
	if ptr == nil || *ptr == nil {
		return false
	}
	return (*ptr)(gen, leaseID)
}

func (m *Manager) checkCommittedPermit(p permit, now ipc.ClockReading) (ipc.ClockReading, bool, error) {
	eff, err := m.checkLeaseAdmission(p.request.LeaseID, now)
	if err == nil {
		return eff, false, nil
	}
	if errors.Is(err, ipc.ErrLeaseNotAllowed) {
		if m.isActivating(p.generation, p.request.LeaseID) {
			return now, true, nil
		}
		// Close the atomic ACTIVATING -> COMMITTED handoff window where the
		// first load observed ACTIVATING and isActivating observed COMMITTED.
		if eff2, err2 := m.checkLeaseAdmission(p.request.LeaseID, now); err2 == nil {
			return eff2, false, nil
		}
	}
	return ipc.ClockReading{}, false, err
}

func (m *Manager) adoptEffectiveLocked(now, eff ipc.ClockReading) (ipc.ClockReading, bool) {
	if eff.Time.IsZero() {
		eff = now
	}
	if eff == now {
		return now, true
	}
	if eff.Time.UnixMilli() <= 0 || eff.Boot < 0 ||
		m.untrusted.Load() || !eff.TrustedSince(m.last) || !eff.TrustedSince(m.first) {
		m.untrusted.Store(true)
		m.reportClockFault(ipc.ErrClockUntrusted)
		return ipc.ClockReading{}, false
	}
	if m.first.Time.IsZero() {
		m.first = eff
	}
	m.last = eff
	return eff, true
}

func earlierCutoff(a, b ipc.Cutoff) ipc.Cutoff {
	if !a.Active() {
		return b
	}
	if !b.Active() {
		return a
	}
	if b.Mono.Before(a.Mono) {
		a.Mono = b.Mono
	}
	if b.Boot < a.Boot {
		a.Boot = b.Boot
	}
	if b.UTC < a.UTC {
		a.UTC = b.UTC
	}
	return a
}

func (m *Manager) readLocked() (ipc.ClockReading, bool) {
	r, ok := m.now()
	if !ok {
		m.untrusted.Store(true)
		return ipc.ClockReading{}, false
	}
	if m.untrusted.Load() || !r.TrustedSince(m.last) || !r.TrustedSince(m.first) {
		m.untrusted.Store(true)
		m.reportClockFault(ipc.ErrClockUntrusted)
		return ipc.ClockReading{}, false
	}
	if m.first.Time.IsZero() {
		m.first = r
	}
	m.last = r
	return r, true
}

func (m *Manager) publishPermitsLocked() {
	n := len(m.transfer)
	if m.group != nil {
		n += len(m.group.permits)
	}
	if n == 0 {
		m.permits.Store(nil)
		return
	}
	entries := make([]permitEntry, 0, n)
	for id, p := range m.transfer {
		entries = append(entries, permitEntry{
			leaseID:    id,
			fqdn:       p.request.FQDN,
			cutoff:     p.cutoff,
			committed:  p.committed,
			generation: p.generation,
		})
	}
	if m.group != nil {
		for _, p := range m.group.permits {
			entries = append(entries, permitEntry{
				leaseID:    p.request.LeaseID,
				fqdn:       p.request.FQDN,
				cutoff:     p.cutoff,
				committed:  p.committed,
				generation: p.generation,
			})
		}
	}
	m.permits.Store(&entries)
}

func cutoffFromEnd(now ipc.ClockReading, endMS uint64, maxTTL time.Duration) (ipc.Cutoff, bool) {
	if endMS <= uint64(now.Time.UnixMilli()) {
		return ipc.Cutoff{}, false
	}
	left := time.UnixMilli(int64(endMS)).Sub(now.Time)
	if maxTTL > 0 && maxTTL < left {
		left = maxTTL
	}
	if left <= 0 {
		return ipc.Cutoff{}, false
	}
	return ipc.Cutoff{
		Boot: now.Boot + left,
		Mono: now.Time.Add(left),
		UTC:  endMS,
	}, true
}

func cutoffAfter(now ipc.ClockReading, d time.Duration) ipc.Cutoff {
	end := now.Time.Add(d)
	return ipc.Cutoff{
		Boot: now.Boot + d,
		Mono: end,
		UTC:  uint64(end.UnixMilli()),
	}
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

func (m *Manager) chainMatchesAt(s *snapshot, fqdn string, now ipc.ClockReading) bool {
	if s == nil || s.failed || s.pair == nil || m.untrusted.Load() {
		return false
	}
	b, ok := m.bound(fqdn, now.Time)
	if !ok || s.binding != b || now.Time.Before(s.pair.Leaf.NotBefore) || !now.Time.Before(s.pair.Leaf.NotAfter) {
		return false
	}
	return true
}

// Certificate is called from admission and write checks. It may neither
// acquire a policy lock nor initiate work, even on a cold cache or expiry.
func (m *Manager) Certificate(l ipc.Lease) *tls.Certificate {
	if l.Protocol != "https" {
		return nil
	}
	s := m.current.Load()
	now, ok := m.now()
	if !ok || s == nil || s.failed || s.pair == nil || m.untrusted.Load() {
		return nil
	}
	ptr := m.permits.Load()
	if ptr == nil || len(*ptr) == 0 {
		return nil
	}
	for _, e := range *ptr {
		if e.fqdn != l.FQDN {
			continue
		}
		if l.ID != "" && e.leaseID != l.ID {
			continue
		}
		var eff ipc.ClockReading
		var err error
		if e.committed {
			eff, err = m.checkLeaseAdmission(e.leaseID, now)
		} else {
			var ipcCut ipc.Cutoff
			var hasIPCCut bool
			ipcCut, eff, hasIPCCut, err = m.checkInboundAdmission(now)
			if err == nil && hasIPCCut && ipcCut.Active() && ipcCut.Expired(eff) {
				continue
			}
		}
		if err != nil {
			continue
		}
		if e.cutoff.Expired(eff) {
			continue
		}
		if l.End != 0 && uint64(eff.Time.UnixMilli()) >= l.End {
			continue
		}
		if !m.chainMatchesAt(s, l.FQDN, eff) {
			continue
		}
		return s.pair
	}
	return nil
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
	var entryCut ipc.Cutoff
	if q.Action == "prepare" {
		if !ipc.ValidStableID(q.OperationID) || !ipc.ValidStableID(q.LeaseID) ||
			q.TargetProof == "" || q.FQDN != ipc.NormalizeDNSName(q.FQDN) {
			return empty, "invalid_request"
		}
		m.mu.Lock()
		if m.closed || ctx.Err() != nil || m.ctx.Err() != nil || gen != m.generation {
			m.mu.Unlock()
			return empty, "generation_mismatch"
		}
		entryNow, ok := m.readLocked()
		if !ok {
			m.prune(ipc.ClockReading{})
			m.mu.Unlock()
			return empty, "clock_untrusted"
		}
		ipcCut, eff, hasIPCCut, err := m.checkInboundAdmission(entryNow)
		if err != nil {
			m.prune(entryNow)
			m.mu.Unlock()
			return empty, err.Error()
		}
		entryNow, ok = m.adoptEffectiveLocked(entryNow, eff)
		if !ok {
			m.prune(ipc.ClockReading{})
			m.mu.Unlock()
			return empty, "clock_untrusted"
		}
		key := "operation:" + q.OperationID
		if _, cancelled := m.cancelled[key]; cancelled || !m.inbound ||
			q.NotAfterUnixMS <= uint64(entryNow.Time.UnixMilli()) ||
			q.NotAfterUnixMS > uint64(entryNow.Time.Add(5*time.Minute).UnixMilli()) {
			m.mu.Unlock()
			return empty, "request_expired"
		}
		prepCutAtEntry, valid := cutoffFromEnd(entryNow, q.NotAfterUnixMS, 5*time.Minute)
		if !valid {
			m.mu.Unlock()
			return empty, "request_expired"
		}
		if hasIPCCut {
			prepCutAtEntry = earlierCutoff(prepCutAtEntry, ipcCut)
		}
		if prepCutAtEntry.Expired(entryNow) {
			m.mu.Unlock()
			return empty, "request_expired"
		}
		entryCut = prepCutAtEntry
		m.mu.Unlock()

		proof, err := m.proof(ctx, q.Target)
		if err != nil || proof != q.TargetProof {
			return empty, "target_denied"
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || ctx.Err() != nil || m.ctx.Err() != nil {
		return empty, "generation_mismatch"
	}
	if gen != m.generation && (q.Action != "cancel" || gen > m.generation) {
		return empty, "generation_mismatch"
	}
	now, ok := m.readLocked()
	key := "operation:" + q.OperationID
	if q.Action == "cancel" {
		if !ipc.ValidStableID(q.OperationID) {
			return empty, "invalid_request"
		}
		if ok {
			m.prune(now)
		}
		// Cancellation may overtake target inspection on another control
		// connection. Fence late preparations for the entire permit lifetime.
		if len(m.cancelled) >= 1024 {
			m.inbound = false
			m.stop()
			m.publishPermitsLocked()
			return empty, "budget_exhausted"
		}
		if ok {
			m.cancelled[key] = cutoffAfter(now, 5*time.Minute)
		}
		for id, p := range m.transfer {
			if p.request.OperationID == q.OperationID {
				delete(m.transfer, id)
			}
		}
		if m.group != nil {
			delete(m.group.permits, key)
			if ok {
				m.prune(now)
			} else if len(m.group.permits) == 0 {
				m.stop()
			}
		}
		m.publishPermitsLocked()
		return ipc.CertificateResponse{State: "cancelled"}, ""
	}
	if !ok {
		m.prune(ipc.ClockReading{})
		return empty, "clock_untrusted"
	}
	m.prune(now)
	switch q.Action {
	case "status":
		if q.OperationID != "" {
			if m.group == nil || m.group.permits[key].request.OperationID == "" {
				return ipc.CertificateResponse{State: "cancelled"}, ""
			}
			q.FQDN = m.group.name
		}
	case "prepare":
		ipcCut, eff, hasIPCCut, err := m.checkInboundAdmission(now)
		if err != nil {
			m.prune(now)
			return empty, err.Error()
		}
		effNow, ok := m.adoptEffectiveLocked(now, eff)
		if !ok {
			m.prune(ipc.ClockReading{})
			return empty, "clock_untrusted"
		}
		now = effNow
		if _, cancelled := m.cancelled[key]; cancelled || !m.inbound || q.NotAfterUnixMS <= uint64(now.Time.UnixMilli()) || q.NotAfterUnixMS > uint64(now.Time.Add(5*time.Minute).UnixMilli()) {
			return empty, "request_expired"
		}
		if hasIPCCut {
			entryCut = earlierCutoff(entryCut, ipcCut)
		}
	default:
		return empty, "invalid_request"
	}
	b, ok := m.bound(q.FQDN, now.Time)
	if !ok {
		return empty, "needs_login"
	}
	if q.Action == "prepare" {
		cut, valid := cutoffFromEnd(now, q.NotAfterUnixMS, 5*time.Minute)
		if !valid {
			return empty, "request_expired"
		}
		cut = earlierCutoff(cut, entryCut)
		if cut.Expired(now) {
			return empty, "request_expired"
		}
		g := m.ensure(b, now)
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
			g.permits[key] = permit{request: q, cutoff: cut}
			m.publishPermitsLocked()
		}
	}
	return m.status(b, now.Time), ""
}

// Release also handles local gate closures such as a lost target or an
// expired chain. Lease IDs cannot be reused within this plugin instance.
func (m *Manager) Release(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.transfer, id)
	if m.group != nil {
		delete(m.group.permits, "lease:"+id)
		if now, ok := m.readLocked(); ok {
			m.prune(now)
		} else {
			m.prune(ipc.ClockReading{})
		}
	} else {
		m.publishPermitsLocked()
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
	now, ok := m.readLocked()
	var eff ipc.ClockReading
	var admErr error
	if ok {
		eff, admErr = m.checkAdmission(now)
		if admErr == nil {
			now, ok = m.adoptEffectiveLocked(now, eff)
		}
	}
	if !ok || admErr != nil {
		clear(m.transfer)
		clear(m.cancelled)
		m.current.Store(nil)
		m.stop()
		m.inbound = false
		m.publishPermitsLocked()
		m.generation = gen
		return
	}
	s := m.current.Load()
	if !keep {
		clear(m.transfer)
		m.prune(now)
		clear(m.cancelled)
		m.stop()
		m.inbound = false
	} else if gen != m.generation {
		for id, p := range m.transfer {
			if !p.committed || slices.Contains(ids, id) ||
				p.cutoff.Expired(now) || !m.chainMatchesAt(s, p.request.FQDN, now) {
				delete(m.transfer, id)
			}
		}
		m.prune(now)
		now = m.last
		if m.group != nil {
			for _, p := range m.group.permits {
				if !slices.Contains(ids, p.request.LeaseID) && !p.cutoff.Expired(now) && m.chainMatchesAt(s, p.request.FQDN, now) {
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
	m.publishPermitsLocked()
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
	now, ok := m.readLocked()
	if !ok {
		return false
	}
	eff, err := m.checkAdmission(now)
	if err != nil {
		return false
	}
	now, ok = m.adoptEffectiveLocked(now, eff)
	if !ok {
		return false
	}
	s := m.current.Load()
	for _, l := range in.Leases {
		if l.Protocol != "https" {
			continue
		}
		p, ok := m.transfer[l.ID]
		q := p.request
		if !ok || !in.Enabled || q.ServiceRevision != l.ServiceRevision ||
			q.Target != l.Target || q.TargetProof != l.TargetProof || q.FQDN != l.FQDN {
			return false
		}
		if !p.committed {
			ipcCut, ieff, hasIPCCut, ierr := m.checkInboundAdmission(now)
			if ierr != nil {
				return false
			}
			var adoptedOk bool
			now, adoptedOk = m.adoptEffectiveLocked(now, ieff)
			if !adoptedOk || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(now)) {
				return false
			}
		}
		if p.cutoff.Expired(now) || l.End <= uint64(now.Time.UnixMilli()) ||
			!m.chainMatchesAt(s, l.FQDN, now) {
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
	prepCutoffs := make(map[string]ipc.Cutoff, len(in.Leases))
	for _, l := range in.Leases {
		if l.Protocol != "https" {
			continue
		}
		p, ok := m.transfer[l.ID]
		if !ok {
			return false
		}
		prepCutoffs[l.ID] = p.cutoff
	}
	now, ok := m.readLocked()
	if !ok {
		m.stop()
		m.publishPermitsLocked()
		return false
	}
	eff, err := m.checkAdmission(now)
	if err != nil {
		m.stop()
		m.publishPermitsLocked()
		return false
	}
	now, ok = m.adoptEffectiveLocked(now, eff)
	if !ok {
		m.stop()
		m.publishPermitsLocked()
		return false
	}
	s := m.current.Load()
	type plannedPermit struct {
		b binding
		p permit
	}
	planned := make([]plannedPermit, 0, len(prepCutoffs))
	for _, l := range in.Leases {
		if l.Protocol != "https" {
			continue
		}
		ipcCut, leaseEff, hasIPCCut, err := m.checkActivatingLease(gen, l.ID, now)
		if err != nil {
			m.prune(now)
			return false
		}
		now, ok = m.adoptEffectiveLocked(now, leaseEff)
		if !ok {
			m.stop()
			m.publishPermitsLocked()
			return false
		}
		prepCut := prepCutoffs[l.ID]
		if prepCut.Expired(now) || l.End <= uint64(now.Time.UnixMilli()) {
			m.prune(now)
			return false
		}
		b, ok := m.bound(l.FQDN, now.Time)
		if !ok || !in.Enabled || !m.chainMatchesAt(s, l.FQDN, now) || l.TTL == 0 {
			m.stop()
			m.publishPermitsLocked()
			return false
		}
		cut, valid := cutoffFromEnd(now, l.End, time.Duration(l.TTL)*time.Millisecond)
		if !valid {
			m.stop()
			m.publishPermitsLocked()
			return false
		}
		if hasIPCCut {
			cut = earlierCutoff(cut, ipcCut)
		}
		if cut.Expired(now) {
			m.prune(now)
			return false
		}
		q := ipc.CertificateRequest{LeaseID: l.ID, ServiceRevision: l.ServiceRevision, FQDN: l.FQDN, Target: l.Target, TargetProof: l.TargetProof, NotAfterUnixMS: l.End}
		planned = append(planned, plannedPermit{b: b, p: permit{request: q, cutoff: cut, committed: true, generation: gen}})
	}
	for _, item := range planned {
		if prepCutoffs[item.p.request.LeaseID].Expired(now) || item.p.cutoff.Expired(now) ||
			item.p.request.NotAfterUnixMS <= uint64(now.Time.UnixMilli()) ||
			!m.chainMatchesAt(s, item.p.request.FQDN, now) {
			m.prune(now)
			return false
		}
	}
	clear(m.transfer)
	m.inbound = in.Enabled
	for _, item := range planned {
		m.ensure(item.b, now).permits["lease:"+item.p.request.LeaseID] = item.p
	}
	m.publishPermitsLocked()
	return true
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	clear(m.transfer)
	m.stop()
	m.publishPermitsLocked()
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

// Called under mu. All three clocks (UTC, process monotonic, and suspend-aware
// boot) plus IPC admission bound every permit and cached certificate.
func (m *Manager) prune(now ipc.ClockReading) {
	if now.Time.IsZero() || m.untrusted.Load() {
		clear(m.transfer)
		m.current.Store(nil)
		m.stop()
		m.publishPermitsLocked()
		return
	}
	eff, err := m.checkAdmission(now)
	if err != nil {
		clear(m.transfer)
		m.current.Store(nil)
		m.stop()
		m.publishPermitsLocked()
		return
	}
	effNow, ok := m.adoptEffectiveLocked(now, eff)
	if !ok {
		clear(m.transfer)
		m.current.Store(nil)
		m.stop()
		m.publishPermitsLocked()
		return
	}
	now = effNow
	for k, cut := range m.cancelled {
		if cut.Expired(now) {
			delete(m.cancelled, k)
		}
	}
	for id, p := range m.transfer {
		if p.cutoff.Expired(now) {
			delete(m.transfer, id)
			continue
		}
		if !p.committed {
			ipcCut, ieff, hasIPCCut, ierr := m.checkInboundAdmission(now)
			if ierr != nil {
				delete(m.transfer, id)
				continue
			}
			adopted, ok := m.adoptEffectiveLocked(now, ieff)
			if !ok || p.cutoff.Expired(adopted) || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(adopted)) {
				delete(m.transfer, id)
				continue
			}
			now = adopted
		}
	}
	g := m.group
	if g != nil {
		for k, p := range g.permits {
			if p.cutoff.Expired(now) {
				delete(g.permits, k)
				continue
			}
			if p.committed {
				leff, activating, lerr := m.checkCommittedPermit(p, now)
				if lerr != nil {
					delete(g.permits, k)
					continue
				}
				if activating {
					continue
				}
				adopted, ok := m.adoptEffectiveLocked(now, leff)
				if !ok || p.cutoff.Expired(adopted) {
					delete(g.permits, k)
					continue
				}
				now = adopted
			} else {
				ipcCut, ieff, hasIPCCut, ierr := m.checkInboundAdmission(now)
				if ierr != nil {
					delete(g.permits, k)
					continue
				}
				adopted, ok := m.adoptEffectiveLocked(now, ieff)
				if !ok || p.cutoff.Expired(adopted) || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(adopted)) {
					delete(g.permits, k)
					continue
				}
				now = adopted
			}
		}
		if m.untrusted.Load() {
			clear(m.transfer)
			m.current.Store(nil)
			m.stop()
			m.publishPermitsLocked()
			return
		}
		if b, ok := m.bound(g.name, now.Time); !ok || b != g.binding {
			m.current.Store(nil)
			m.stop()
		} else if len(g.permits) == 0 {
			m.stop()
		}
	} else if m.untrusted.Load() {
		clear(m.transfer)
		m.current.Store(nil)
	}
	m.publishPermitsLocked()
}

func (m *Manager) ensure(b binding, now ipc.ClockReading) *group {
	if m.group == nil || m.group.binding != b {
		m.stop()
		// A fresh, independently approved preparation must be able to recover
		// after expiry or a repaired cache. Do not return the previous terminal
		// error while this worker is loading its own persisted retry boundary.
		if s := m.current.Load(); s != nil && (s.binding != b || s.failed || s.pair != nil && !now.Time.Before(s.pair.Leaf.NotAfter)) {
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
						if tick, ok := m.readLocked(); ok {
							m.prune(tick)
						} else {
							m.prune(ipc.ClockReading{})
						}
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
func (m *Manager) authorized(g *group) (permit, bool) {
	for {
		m.mu.Lock()
		now, ok := m.readLocked()
		if !ok {
			m.prune(ipc.ClockReading{})
			m.mu.Unlock()
			return permit{}, false
		}
		m.prune(now)
		if m.group != g || g.ctx.Err() != nil {
			m.mu.Unlock()
			return permit{}, false
		}
		var key string
		var p permit
		var found bool
		var waitingActivating bool
		for k, cand := range g.permits {
			if cand.committed {
				leff, activating, lerr := m.checkCommittedPermit(cand, m.last)
				if lerr != nil {
					delete(g.permits, k)
					continue
				}
				if activating {
					waitingActivating = true
					continue
				}
				if adopted, ok := m.adoptEffectiveLocked(m.last, leff); !ok || cand.cutoff.Expired(adopted) {
					delete(g.permits, k)
					continue
				}
			} else {
				ipcCut, ieff, hasIPCCut, ierr := m.checkInboundAdmission(m.last)
				if ierr != nil {
					delete(g.permits, k)
					continue
				}
				if adopted, ok := m.adoptEffectiveLocked(m.last, ieff); !ok || cand.cutoff.Expired(adopted) || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(adopted)) {
					delete(g.permits, k)
					continue
				}
			}
			key, p, found = k, cand, true
			break
		}
		if !found {
			if len(g.permits) == 0 {
				m.stop()
				m.publishPermitsLocked()
				m.mu.Unlock()
				return permit{}, false
			}
			m.publishPermitsLocked()
			m.mu.Unlock()
			if waitingActivating {
				select {
				case <-g.ctx.Done():
					return permit{}, false
				case <-time.After(2 * time.Millisecond):
					continue
				}
			}
			return permit{}, false
		}
		m.mu.Unlock()

		ctx, cancel := context.WithTimeout(g.ctx, 2*time.Second)
		proof, err := m.proof(ctx, p.request.Target)
		valid := err == nil && ctx.Err() == nil && proof == p.request.TargetProof
		cancel()

		m.mu.Lock()
		now, ok = m.readLocked()
		if !ok {
			m.prune(ipc.ClockReading{})
			m.mu.Unlock()
			return permit{}, false
		}
		m.prune(now)
		if m.group == g && g.permits[key] == p {
			if valid {
				if p.committed {
					leff, activating, lerr := m.checkCommittedPermit(p, m.last)
					if lerr != nil {
						delete(g.permits, key)
						if len(g.permits) == 0 {
							m.stop()
						}
						m.publishPermitsLocked()
						m.mu.Unlock()
						continue
					}
					if activating {
						m.mu.Unlock()
						continue
					}
					if adopted, ok := m.adoptEffectiveLocked(m.last, leff); !ok || p.cutoff.Expired(adopted) {
						delete(g.permits, key)
						if len(g.permits) == 0 {
							m.stop()
						}
						m.publishPermitsLocked()
						m.mu.Unlock()
						continue
					}
				} else {
					ipcCut, ieff, hasIPCCut, ierr := m.checkInboundAdmission(m.last)
					if ierr != nil {
						delete(g.permits, key)
						if len(g.permits) == 0 {
							m.stop()
						}
						m.publishPermitsLocked()
						m.mu.Unlock()
						continue
					}
					if adopted, ok := m.adoptEffectiveLocked(m.last, ieff); !ok || p.cutoff.Expired(adopted) || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(adopted)) {
						delete(g.permits, key)
						if len(g.permits) == 0 {
							m.stop()
						}
						m.publishPermitsLocked()
						m.mu.Unlock()
						continue
					}
				}
				m.mu.Unlock()
				return p, true
			}
			// Drop only the failed target. Select again from the *current*
			// set so a permit arriving mid-check cannot lose its worker.
			delete(g.permits, key)
			m.publishPermitsLocked()
		}
		m.mu.Unlock()
	}
}

func (m *Manager) publish(g *group, s snapshot) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now, ok := m.readLocked()
	if !ok {
		m.prune(ipc.ClockReading{})
		return false
	}
	m.prune(now)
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
	if _, ok := m.authorized(g); !ok {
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
	now, ok := m.now()
	if !ok {
		return
	}
	if eff, err := m.checkAdmission(now); err != nil {
		return
	} else {
		now = eff
	}
	pair, err := c.readPair(now.Time)
	if err != nil {
		fail()
		return
	}
	if pair != nil && (s.pair == nil || pair.Leaf.NotAfter.After(s.pair.Leaf.NotAfter)) {
		s.pair = pair
	}
	for m.publish(g, s) {
		now, ok := m.now()
		if !ok {
			return
		}
		if eff, err := m.checkAdmission(now); err != nil {
			return
		} else {
			now = eff
		}
		var due time.Time
		if s.pair != nil {
			due = renewalAt(s.pair)
		}
		if retryAt := time.UnixMilli(s.retry.After); retryAt.After(due) {
			due = retryAt
		}
		if d := due.Sub(now.Time); d > 0 {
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
		authPermit, ok := m.authorized(g)
		if !ok {
			return
		}
		now, ok = m.now()
		if !ok {
			return
		}
		if authPermit.committed {
			eff, err := m.checkLeaseAdmission(authPermit.request.LeaseID, now)
			if err != nil || authPermit.cutoff.Expired(eff) {
				return
			}
			now = eff
		} else {
			ipcCut, eff, hasIPCCut, err := m.checkInboundAdmission(now)
			if err != nil || authPermit.cutoff.Expired(eff) || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(eff)) {
				return
			}
			now = eff
		}
		// Zero would delegate renewal to an uncancellable upstream goroutine.
		threshold := time.Second
		if s.pair != nil {
			threshold = max(threshold, s.pair.Leaf.NotAfter.Sub(now.Time)+time.Second)
		}
		ctx, cancel := context.WithTimeout(g.ctx, 90*time.Second)
		chain, key, err := lc.CertPairWithValidity(ctx, g.name, threshold)
		cancel()
		now, ok = m.now()
		if !ok {
			return
		}
		if authPermit.committed {
			eff, lerr := m.checkLeaseAdmission(authPermit.request.LeaseID, now)
			if lerr != nil || authPermit.cutoff.Expired(eff) {
				return
			}
			now = eff
		} else {
			ipcCut, eff, hasIPCCut, aerr := m.checkInboundAdmission(now)
			if aerr != nil || authPermit.cutoff.Expired(eff) || (hasIPCCut && ipcCut.Active() && ipcCut.Expired(eff)) {
				return
			}
			now = eff
		}
		if c.check() != nil {
			fail()
			return
		}
		if err == nil {
			pair, err = verify(g.name, chain, key, now.Time)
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
			s.retry = backoff(s.retry, err, now.Time)
		} else {
			if _, ok := m.authorized(g); !ok {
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
