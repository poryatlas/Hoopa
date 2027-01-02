package ring

import (
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// All fields except the immutable signing key are protected by Manager.mu.
// No certificate network I/O, listener inspection, or registry lock under mu.
type ingressState struct {
	key               [32]byte
	writeServices     func(*store.Root, store.RingServiceState) error
	loadCommit        func(*store.Root) (store.RingCommit, error)
	core              CoreEvidence
	fault, revoking   bool
	disk              store.RingServiceState
	approvals         atomic.Pointer[map[string]store.RingApproval]
	operations        map[string]*ingressWork
	liveOps           sync.Map // immutable operation ID to live work
	active            map[string]string
	retry             map[string]time.Time
	reasons           map[string]string
	feedback          map[string]approvalVersion
	workers           sync.WaitGroup
	stops             sync.Mutex
	firstWriteDone    chan struct{}
	enclosingStopDone chan struct{}
	enclosingStops    int
	pendingStop       *serviceStop
	pendingJournal    atomic.Bool
	pendingIngress    atomic.Pointer[child]
}

// Each journal owner needs a distinct address, even for the same stop scope.
type serviceStop byte

type approvalVersion struct {
	id       string
	revision uint64
}

func versionOf(a store.RingApproval) approvalVersion { return approvalVersion{a.ID, a.Revision} }

func (i *ingressState) clearFeedbackLocked(name string) {
	delete(i.retry, name)
	delete(i.reasons, name)
	delete(i.feedback, name)
}

func (i *ingressState) setFeedbackLocked(name string, a store.RingApproval, reason string, retry time.Time) {
	if a.ID == "" || versionOf(a) != versionOf(i.disk.Approvals[name]) {
		return
	}
	i.feedback[name], i.retry[name] = versionOf(a), retry
	if reason != "" {
		i.reasons[name] = reason
	}
}

func (i *ingressState) installServicesLocked(s store.RingServiceState) {
	i.disk = s
	snapshot := cloneApprovals(s.Approvals)
	i.approvals.Store(&snapshot)
	i.pendingJournal.Store(s.Pending != "")
	for name, version := range i.feedback {
		if version != versionOf(s.Approvals[name]) {
			i.clearFeedbackLocked(name)
		}
	}
}

// CoreEvidence identifies the verified core publication used by protected
// ingress. Version advances when that evidence changes or is invalidated.
type CoreEvidence struct {
	Version        uint64
	Required       bool
	Ready          bool
	SnapshotID     string
	CoreGeneration uint64
	BindingDigest  string
	CommitRevision uint64
}

func (e CoreEvidence) permitsIngress() bool { return !e.Required || e.Ready }

type ServiceStatus struct {
	Name              string         `json:"name"`
	Protocol          string         `json:"protocol"`
	Port              uint16         `json:"port"`
	Target            string         `json:"target"`
	Resume            string         `json:"resume"`
	FQDN              string         `json:"fqdn,omitempty"`
	Committed         bool           `json:"committed"`
	CommittedRevision uint64         `json:"committed_revision"`
	Desired           ServiceDesired `json:"desired"`
	Actual            *ServiceActual `json:"actual,omitempty"`
	Approved          bool           `json:"approved"`
	Paused            bool           `json:"paused"`
	ServiceRevision   uint64         `json:"service_revision"`
	Listener          string         `json:"listener"`
	Certificate       string         `json:"certificate,omitempty"`
	CertificateExpiry time.Time      `json:"certificate_expiry,omitzero"`
	RetryAt           time.Time      `json:"retry_at,omitzero"`
	Deadline          time.Time      `json:"deadline,omitzero"`
	RotateAt          time.Time      `json:"rotate_at,omitzero"`
	ObservedAt        time.Time      `json:"observed_at"`
	GrantSeq          uint64         `json:"grant_seq,omitzero"`
	Reason            string         `json:"reason,omitempty"`
}

type ServiceDesired struct {
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
	Resume   string `json:"resume"`
}

type ServiceActual struct {
	Protocol      string `json:"protocol"`
	Port          uint16 `json:"port"`
	Target        string `json:"target"`
	LeaseID       string `json:"lease_id"`
	LeaseRevision uint64 `json:"lease_revision"`
	State         string `json:"state"`
}

func (m *Manager) initIngress() {
	i := &m.ingress
	i.core.Required = true
	rand.Read(i.key[:])
	i.writeServices = store.SaveRingServices
	i.loadCommit = store.LoadRingCommit
	i.operations = make(map[string]*ingressWork)
	i.active = make(map[string]string)
	i.retry = make(map[string]time.Time)
	i.reasons = make(map[string]string)
	i.feedback = make(map[string]approvalVersion)
	s, err := store.LoadRingServices(m.root)
	if err != nil {
		i.fault = true
		return
	}
	i.installServicesLocked(s)
	if s.Pending == "" {
		return
	}
	i.pendingStop = new(serviceStop)
	stop := store.RingStop{Active: true, RecordedAt: s.StoppedAt, Reason: s.Pending}
	switch s.Pending {
	case "manual":
		if m.state.ManualStop.Active && m.state.ManualStop.Reason == "pre_sleep" {
			stop.Reason = "pre_sleep"
			if m.state.ManualStop.RecordedAt.After(stop.RecordedAt) {
				stop.RecordedAt = m.state.ManualStop.RecordedAt
			}
			stop.NextStart = m.state.ManualStop.NextStart
		}
		err = m.disk.SetManualStop(stop)
	case "logout":
		err = m.disk.SetManualStop(stop)
	case "lockdown":
		err = m.disk.SetLockdown("lockdown", s.StoppedAt)
	case "inbound":
		stop = limitStop(m.state.PerCapabilityStops.Inbound, store.RingTimeLimit{Deadline: stop.RecordedAt}, stop.Reason)
		err = m.disk.SetCapabilityStop("inbound", stop)
	}
	if err != nil || m.refreshLocked() != nil || m.completeStopLocked(stopProof{Owner: i.pendingStop, Durable: true}) != nil {
		i.fault = true
		m.state.Lockdown.Active = true
	}
}

func (m *Manager) SetServiceCoreReady(ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.ingress.core
	next.Required, next.Ready = true, ready
	m.setCoreEvidenceLocked(next)
}

// SetCoreEvidence publishes evidence from a verified core snapshot. A zero
// Version lets the manager assign the next version for changed evidence.
func (m *Manager) SetCoreEvidence(e CoreEvidence) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.Version != 0 && e.Version < m.ingress.core.Version {
		return
	}
	m.setCoreEvidenceLocked(e)
}

func (m *Manager) setCoreEvidenceLocked(e CoreEvidence) {
	old := m.ingress.core
	version := e.Version
	e.Version = old.Version
	if e != old || version > old.Version {
		e.Version = max(old.Version+1, version)
		m.ingress.core = e
	}
}

// InvalidateCoreEvidence fences in-flight transactions even if core readiness
// is restored to the same snapshot before their next check.
func (m *Manager) InvalidateCoreEvidence() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ingress.core = CoreEvidence{Required: m.ingress.core.Required, Version: m.ingress.core.Version + 1}
}

func (m *Manager) saveServicesLocked(s store.RingServiceState) error {
	i := &m.ingress
	prior, err := store.LoadRingServices(m.root)
	if i.fault || err != nil || !reflect.DeepEqual(prior, i.disk) {
		i.fault = true
		return ErrServicePersistence
	}
	if !reflect.DeepEqual(prior, s) && i.writeServices(m.root, s) != nil {
		i.fault = true
		return ErrServicePersistence
	}
	i.installServicesLocked(s)
	return nil
}

// The first durable write already contains every affected tombstone or
// pause. A crash before the enclosing capability stop cannot undo it.
func (m *Manager) beginStopLocked(reason string, match func(string, store.RingApproval) bool, disable bool) error {
	_, err := m.beginStopTakeoverLocked(reason, match, disable, false, m.clock.stopUTC())
	return err
}

// Upper-layer stops join the first service write before promoting its marker.
// A terminating stop can take over an unfinished stop while fencing all grants.
func (m *Manager) beginStopTakeoverLocked(reason string, match func(string, store.RingApproval) bool, disable, terminating bool, at time.Time) (*serviceStop, error) {
	i := &m.ingress
	if i.fault {
		return nil, ErrServicePersistence
	}
	servicePending := reason != "services" && i.disk.Pending == "services"
	if i.disk.Pending != "" && !servicePending && !terminating {
		return nil, ErrUnconfirmed
	}
	s := m.stoppedServicesLocked(reason, match, disable, at)
	if err := m.saveServicesLocked(s); err != nil || s.Pending == "" {
		return nil, err
	}
	i.pendingStop = new(serviceStop)
	return i.pendingStop, nil
}

func (m *Manager) stoppedServicesLocked(reason string, match func(string, store.RingApproval) bool, disable bool, at time.Time) store.RingServiceState {
	i := &m.ingress
	s := i.disk
	s.Approvals = cloneApprovals(s.Approvals)
	changed := false
	for name, a := range s.Approvals {
		if a.ID == "" || !match(name, a) {
			continue
		}
		if a.Paused && !disable {
			continue
		}
		s.Revision++
		a.Revision, a.Paused = s.Revision, true
		if disable {
			a = store.RingApproval{Revision: s.Revision}
		}
		s.Approvals[name] = a
		changed = true
	}
	if changed || s.Pending != "" || reason != "services" {
		s.Pending, s.StoppedAt = reason, at
	}
	return s
}

// Scope the fence to explicit stops. It spans Prepare and Commit for an
// inbound-only withdrawal, including the intervals when serial is unlocked.
func (m *Manager) enterEnclosingStopLocked() func() {
	i := &m.ingress
	if i.enclosingStops == 0 {
		i.enclosingStopDone = make(chan struct{})
	}
	i.enclosingStops++
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		i.enclosingStops--
		if i.enclosingStops == 0 {
			close(i.enclosingStopDone)
			i.enclosingStopDone = nil
		}
	}
}

// The writer signals completion before requesting serial. Callers may keep
// serial across this wait, but must let the writer update the journal state.
func (m *Manager) waitServiceFirstWriteLocked() {
	if done := m.ingress.firstWriteDone; done != nil {
		m.mu.Unlock()
		<-done
		m.mu.Lock()
	}
}

func waitEnclosingStop(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func allApprovals(string, store.RingApproval) bool { return true }

// Service revocations can run while a certificate request is outstanding.
// They never wait for a CA or for an expansion's configuration read lock.
func (m *Manager) stopServices(ctx context.Context, match func(string, store.RingApproval) bool, disable, all bool) error {
	_, err := m.withdrawServices(ctx, match, disable, all)
	return err
}

func hasTargetLease(leases []wire.Lease, remove map[string]bool, all bool) bool {
	if all {
		return len(leases) > 0
	}
	for _, l := range leases {
		if l.Kind == "service" && remove[l.GateName] {
			return true
		}
	}
	return false
}

func (m *Manager) ingressStopNeeded(c *child, name string, all bool) bool {
	if c == nil {
		return false
	}
	if p := m.gateProjection.Load(); p != nil && p.Child == c {
		for _, l := range p.Leases {
			if all || l.Kind == "service" && l.GateName == name {
				return true
			}
		}
	}
	var found bool
	m.ingress.liveOps.Range(func(_, v any) bool {
		w := v.(*ingressWork)
		found = w.original == c && (all || w.gate == nil && w.plan.Name == name)
		return !found
	})
	return found || m.ingress.pendingJournal.Load() || all && m.ingress.pendingIngress.Load() == c
}

func (m *Manager) armIngressStop(name string, all bool) *stopWatchdog {
	end := time.Now().Add(HardExitWatchdog)
	c := m.stopChild.Load()
	needed := func() bool { return m.ingressStopNeeded(c, name, all) }
	if needed() {
		return newScopedStopWatchdog(c, end, m.stopAfterFunc, func(w *stopWatchdog) bool {
			p := m.gateProjection.Load()
			return w.admitted.Load() || p == nil || p.Child != c || !p.Confirmed || needed()
		})
	}
	return stopWatchdogFor(c, end)
}

func (m *Manager) ingressStopMatches(c *child, match func(string, store.RingApproval) bool, all bool) bool {
	if c == nil {
		return false
	}
	matched := func(name string) bool {
		if all {
			return true
		}
		ptr := m.ingress.approvals.Load()
		if ptr == nil {
			return false
		}
		a, ok := (*ptr)[name]
		return ok && a.ID != "" && match(name, a)
	}
	var found bool
	m.ingress.liveOps.Range(func(_, v any) bool {
		w := v.(*ingressWork)
		found = w.original == c && (all || w.gate == nil && (matched(w.plan.Name) || w.approval.ID != "" && match(w.plan.Name, w.approval)))
		return !found
	})
	if found {
		return true
	}
	if p := m.gateProjection.Load(); p != nil && p.Child == c {
		for _, l := range p.Leases {
			if all || l.Kind == "service" && matched(l.GateName) {
				return true
			}
		}
	}
	return m.ingress.pendingJournal.Load() || all && m.ingress.pendingIngress.Load() == c
}

func (m *Manager) armIngressStopMatch(match func(string, store.RingApproval) bool, all bool) *stopWatchdog {
	end := time.Now().Add(HardExitWatchdog)
	c := m.stopChild.Load()
	needed := func() bool { return m.ingressStopMatches(c, match, all) }
	if needed() {
		return newScopedStopWatchdog(c, end, m.stopAfterFunc, func(w *stopWatchdog) bool {
			p := m.gateProjection.Load()
			return w.admitted.Load() || p == nil || p.Child != c || !p.Confirmed || needed()
		})
	}
	return stopWatchdogFor(c, end)
}

func (m *Manager) withdrawServices(ctx context.Context, match func(string, store.RingApproval) bool, disable, all bool) ([]RingInboundLease, error) {
	return m.withdrawIngress(ctx, match, disable, all, nil, m.armIngressStopMatch(match, all))
}

func (m *Manager) withdrawIngress(ctx context.Context, match func(string, store.RingApproval) bool, disable, all bool, only *ingressWork, watch *stopWatchdog) (closed []RingInboundLease, err error) {
	i := &m.ingress
	end := watch.proof.Deadline
	defer func() {
		// A stale observation cannot impose an unconditional stop. If an
		// explicit withdrawal could not record its intent, keep admission
		// closed on the affected instance even after the watchdog reaps it.
		if ctx.Value(ingressObservationKey{}) == nil && !watch.admitted.Load() &&
			errors.Is(err, ErrUnconfirmed) && !time.Now().Before(end) {
			m.mu.Lock()
			if m.child == nil || m.child == watch.proof.Original {
				m.blockUnconfirmedStopLocked()
			}
			m.mu.Unlock()
		}
	}()
	var committedLeases []wire.Lease
	m.mu.Lock()
	if all {
		committedLeases = cloneLeases(m.state.Inbound.ActiveLeases)
	}
	admission, stopAdmission := context.WithDeadline(context.WithoutCancel(ctx), end)
	for {
		if done := i.enclosingStopDone; done != nil {
			m.mu.Unlock()
			if err := waitEnclosingStop(admission, done); err != nil {
				stopAdmission()
				return nil, errors.Join(ErrUnconfirmed, err)
			}
			m.mu.Lock()
			continue
		}
		m.mu.Unlock()
		if !lockForStop(admission, &i.stops) {
			stopAdmission()
			return nil, ErrUnconfirmed
		}
		m.mu.Lock()
		if i.enclosingStopDone == nil {
			break
		}
		i.stops.Unlock()
	}
	stopAdmission()
	defer i.stops.Unlock()
	if m.closed {
		watch.confirm()
		m.mu.Unlock()
		return nil, ErrStopped
	}
	g, original := m.gates, watch.proof.Original
	if err := m.checkIngressObservationLocked(ctx); err != nil {
		watch.confirm()
		m.mu.Unlock()
		return nil, err
	}
	if all {
		committedLeases = append(committedLeases, m.state.Inbound.ActiveLeases...)
	}
	remove := map[string]bool{}
	for name, a := range i.disk.Approvals {
		if a.ID != "" && match(name, a) {
			remove[name] = true
		}
	}
	targetLease := func(leases []wire.Lease) bool {
		if hasTargetLease(leases, remove, all) {
			return true
		}
		if only != nil {
			for _, l := range leases {
				if l.LeaseID == only.leaseID {
					return true
				}
			}
		}
		return false
	}
	var works []*ingressWork
	for name, id := range i.active {
		w := i.operations[id]
		if all || remove[name] && w.gate == nil || w == only {
			works = append(works, w)
		}
	}
	if only != nil {
		foundOnly := false
		for _, w := range works {
			if w == only {
				foundOnly = true
				break
			}
		}
		if !foundOnly {
			works = append(works, only)
		}
	}
	if len(remove) == 0 && !all && only == nil {
		watch.confirm()
		m.mu.Unlock()
		return nil, nil
	}
	targeted := only != nil || len(works) != 0 || targetLease(m.state.Inbound.ActiveLeases) ||
		all && (i.disk.Pending != "" || m.pending != nil)
	if !targeted && i.disk.Pending == "" {
		watch.confirm()
		// An inactive approval can still need its pause or tombstone.
		err := m.beginStopLocked("services", match, disable)
		if err == nil && i.pendingStop != nil {
			err = m.completeStopLocked(stopProof{Owner: i.pendingStop, Durable: true})
		}
		m.mu.Unlock()
		return closedIngressLeases(nil, committedLeases), err
	}
	if m.child != nil && original != m.child {
		m.mu.Unlock()
		if original == nil || original.reaped() {
			watch.confirm()
			return nil, ErrGeneration
		}
		return nil, ErrUnconfirmed
	}
	if (targeted || i.disk.Pending != "") && original != nil {
		if !watch.armed {
			watch = newStopWatchdog(original, end, m.stopAfterFunc)
		}
		watch.admitted.Store(true)
	}
	for _, w := range works {
		w.freezeLocked()
		w.cancelPrepareLocked(end)
	}
	// An interrupted publication remains uncertain until a new revoke
	// fences it, or the original process has exited.
	if targeted && m.pending != nil {
		m.pending()
	}
	before := i.disk
	writeServices := i.writeServices
	var next store.RingServiceState
	switch {
	case i.fault:
		err = ErrServicePersistence
	case before.Pending != "":
		err = ErrUnconfirmed
	default:
		at := m.clock.stopUTC()
		next = m.stoppedServicesLocked("services", match, disable, at)
		if next.Pending == "" {
			next.Pending, next.StoppedAt = "services", at
		}
		i.firstWriteDone = make(chan struct{})
	}
	i.revoking = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		i.revoking = false
		m.mu.Unlock()
	}()
	// No disk write under mu here. The registry and the revoke RPC have
	// their own bounded lifetime and must be able to make progress even if
	// flushing the journal stalls. No new grant may race the first write.
	type result struct {
		closed         []RingInboundLease
		err            error
		prepareRevoked bool
	}
	done := make(chan result, 1)
	c, cancel := context.WithDeadline(context.WithValue(context.WithoutCancel(ctx), stopDeadlineKey{}, end), end)
	defer cancel()
	go func() {
		var r result
		if g != nil {
			if all {
				r.closed, r.err = g.CloseAll(withGatePublishMeta(c, gatePublishMeta{noGenCAS: true}))
			} else {
				r.err = g.withdraw(c, remove, nil)
			}
		}
		r.prepareRevoked = true
		for _, w := range works {
			if !w.prepareRevoked(c) {
				r.prepareRevoked = false
			}
		}
		// Retire the timer independently of the first and final disk writes.
		m.mu.Lock()
		p := watch.proof
		p.LeaseRevoked = m.withdrawalProvedLocked(original, r.err, targetLease)
		p.PrepareRevoked = r.prepareRevoked
		p.Reaped = original != nil && original.reaped()
		if p.revoked() {
			watch.confirm()
		}
		m.mu.Unlock()
		done <- r
	}()
	var owner *serviceStop
	if next.Pending != "" {
		prior, loadErr := store.LoadRingServices(m.root)
		if loadErr != nil || !reflect.DeepEqual(prior, before) || writeServices(m.root, next) != nil {
			err = ErrServicePersistence
		}
		m.mu.Lock()
		if err != nil {
			i.fault = true
		} else {
			i.installServicesLocked(next)
			owner = new(serviceStop)
			i.pendingStop = owner
		}
		close(i.firstWriteDone)
		i.firstWriteDone = nil
		m.mu.Unlock()
	}
	var r result
	select {
	case r = <-done:
	case <-c.Done():
		select {
		case r = <-done:
		default:
			r.err = ErrUnconfirmed
		}
	}
	// The registry can be replaced or detached while the revoke is in flight.
	// Only committed state and the original child's exit can prove closure.
	verify, stopVerify := context.WithDeadline(context.WithoutCancel(ctx), end)
	defer stopVerify()
	m.serial.Lock()
	m.mu.Lock()
	for i.enclosingStopDone != nil {
		done := i.enclosingStopDone
		m.mu.Unlock()
		m.serial.Unlock()
		if waitErr := waitEnclosingStop(verify, done); waitErr != nil {
			return nil, errors.Join(err, ErrUnconfirmed)
		}
		m.serial.Lock()
		m.mu.Lock()
	}
	defer m.serial.Unlock()
	defer m.mu.Unlock()
	p := watch.proof
	p.Owner, p.Durable, p.Cause = owner, err == nil, err
	p.LeaseRevoked = m.withdrawalProvedLocked(original, r.err, targetLease)
	p.PrepareRevoked = r.prepareRevoked
	p.Reaped = original != nil && original.reaped()
	if !p.revoked() {
		if original != nil && m.child == original && !m.closed {
			m.mu.Unlock()
			abortErr := m.abortUntil(original, end)
			m.mu.Lock()
			p.Reaped = abortErr == nil && original.reaped()
		}
		if !p.revoked() {
			return nil, errors.Join(err, ErrUnconfirmed)
		}
	}
	watch.confirm()
	if err == nil {
		// A completed enclosing stop may have consumed the marker while
		// this withdrawal was waiting for the same instance's proof.
		if i.pendingStop == nil {
			p.Owner = nil
			p.Cause = m.saveServicesLocked(i.disk)
		}
		err = m.completeStopLocked(p)
	}
	if all {
		r.closed = closedIngressLeases(r.closed, committedLeases)
	}
	return r.closed, err
}

func closedIngressLeases(closed []RingInboundLease, committed []wire.Lease) []RingInboundLease {
	seen := make(map[string]bool, len(closed))
	for _, l := range closed {
		seen[l.LeaseID] = true
	}
	for _, l := range committed {
		if !seen[l.LeaseID] {
			seen[l.LeaseID] = true
			closed = append(closed, RingInboundLease{Lease: l, State: "closed"})
		}
	}
	sort.Slice(closed, func(i, j int) bool {
		if closed[i].GateName != closed[j].GateName {
			return closed[i].GateName < closed[j].GateName
		}
		return closed[i].LeaseID < closed[j].LeaseID
	})
	return closed
}

func (m *Manager) withdrawalProvedLocked(original *child, revokeErr error, targetLease func([]wire.Lease) bool) bool {
	if original == nil || original.exited() || targetLease(m.state.Inbound.ActiveLeases) || m.child != original || m.closed {
		return false
	}
	if !m.state.Effective.Inbound && original.inboundRevoked.Load() == m.state.AuthGeneration {
		return true
	}
	return m.pending == nil && m.state.Phase == "ready" && (revokeErr == nil || errors.Is(revokeErr, ErrStopped))
}

func (m *Manager) ReconcileServiceConfig(ctx context.Context, c store.RingConfiguration) error {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	cfg, _, err := store.LoadRingConfig(lock.Root())
	digest := store.RingConfigDigest(cfg)
	if err != nil || digest != store.RingConfigDigest(c) {
		return ErrGeneration
	}
	commit, err := m.loadRingCommit()
	if err != nil {
		return ErrServicePersistence
	}
	m.mu.Lock()
	observation := m.ingressObservationLocked(digest, commit)
	prior := cloneApprovals(m.ingress.disk.Approvals)
	m.mu.Unlock()
	return m.stopServices(context.WithValue(ctx, ingressObservationKey{}, observation), func(name string, a store.RingApproval) bool {
		return versionOf(a) == versionOf(prior[name]) && !store.RingServiceApprovalMatches(a, cfg, name)
	}, true, false)
}

func (r *GateRegistry) withdraw(ctx context.Context, remove map[string]bool, missing map[string]uint64) error {
	var warnings []RingInboundLease
	r.mu.Lock()
	defer r.finish(&warnings)
	r.catchUpLocked()
	intent := make(map[string]uint64)
	next := cloneGateEntries(r.live)
	for id, e := range next {
		if e.Kind == "service" && remove[e.GateName] {
			intent[id] = 0
			delete(next, id)
		} else if missing[id] == e.LeaseRevision {
			intent[id] = e.LeaseRevision
			delete(next, id)
		}
	}
	if len(next) == len(r.live) {
		return nil
	}
	var err error
	warnings, err = r.publish(withGatePublishMeta(ctx, gatePublishMeta{noGenCAS: true, remove: intent}), next, r.reserved, nil)
	return err
}

func grantLead(d time.Duration) time.Duration { return min(RotateEarly, d/10) }

func (m *Manager) ServiceList(ctx context.Context, name string) ([]ServiceStatus, error) {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return nil, err
	}
	cfg, _, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		lock.Close()
		return nil, err
	}
	commit, err := m.loadRingCommit()
	if err != nil {
		lock.Close()
		return nil, ErrServicePersistence
	}
	digest := store.RingConfigDigest(cfg)
	committed := commit.Revision != 0 && commit.Digest == digest
	m.mu.Lock()
	state, c := m.state.clone(), m.child
	observation := m.ingressObservationLocked(digest, commit)
	i := &m.ingress
	list := []ServiceStatus{}
	approvals := make(map[string]approvalVersion)
	keys := make([]string, 0, len(cfg.Inbound.Services))
	for key := range cfg.Inbound.Services {
		keys = append(keys, key)
	}
	for key, a := range i.disk.Approvals {
		if _, declared := cfg.Inbound.Services[key]; !declared && a.ID != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if name != "" && name != key {
			continue
		}
		d, declared := cfg.Inbound.Services[key]
		a := i.disk.Approvals[key]
		approvals[key] = versionOf(a)
		s := ServiceStatus{Name: key, Protocol: d.Protocol, Target: d.Target, Port: d.Port, Resume: d.Resume,
			Desired:   ServiceDesired{Protocol: d.Protocol, Port: d.Port, Target: d.Target, Resume: d.Resume},
			Committed: committed && declared, CommittedRevision: commit.Revision, Approved: a.ID != "", Paused: a.Paused, FQDN: a.FQDN,
			ServiceRevision: a.Revision, Listener: "closed", Reason: i.reasons[key], ObservedAt: time.Now().UTC()}
		if !declared {
			s.Resume = a.Resume
		}
		commitMatches := commit.Services[key] != "" &&
			(commit.Services[key] == store.RingServiceDigest(cfg, key) || commit.Services[key] == store.RingServiceDigestV1(cfg, key))
		switch {
		case !committed:
			s.Reason = "config_uncommitted"
		case !declared:
			s.Reason = "declaration_missing"
		case i.fault || i.revoking || i.disk.Pending != "":
			s.Reason = "persistence_unconfirmed"
		case !s.Approved || !commitMatches || !store.RingServiceApprovalMatches(a, cfg, key):
			s.Reason = "approval_required"
		case a.Paused:
			s.Reason = "service_paused"
		case !i.core.permitsIngress():
			s.Reason = "core_unverified"
		case !state.Effective.Inbound || state.Phase != "ready":
			s.Reason = "authorization_denied"
		case i.active[key] != "":
			s.Listener = "preparing"
		case s.Reason == "" && a.Resume == "manual":
			s.Reason = "manual_resume_required"
		}
		for _, l := range state.Inbound.ActiveLeases {
			if l.Kind != "service" || l.GateName != key {
				continue
			}
			s.Actual = &ServiceActual{Protocol: l.Protocol, Port: l.ListenPort, Target: l.Target,
				LeaseID: l.LeaseID, LeaseRevision: l.LeaseRevision, State: "unknown"}
			if s.Committed && !i.fault && !i.revoking && i.disk.Pending == "" && i.core.permitsIngress() &&
				state.Phase == "ready" && state.Effective.Inbound &&
				commitMatches && store.RingServiceApprovalMatches(a, cfg, key) &&
				m.serviceApprovalValidLocked(l) && l.Protocol == d.Protocol && l.ListenPort == d.Port && l.Target == d.Target {
				s.Listener, s.GrantSeq, s.Reason = "ready", l.GrantSeq, ""
				s.Deadline = time.UnixMilli(int64(l.NotAfterUnixMS)).UTC()
				s.RotateAt = nextServiceRotateAt(l.NotAfterUnixMS, state.Inbound.Deadline, cfg.Inbound.MaxTTL, m.active)
			}
		}
		if a.FQDN != "" {
			s.Certificate = "unknown"
		}
		list = append(list, s)
	}
	m.mu.Unlock()
	lock.Close()
	if name != "" && len(list) == 0 {
		return nil, ErrLeaseNotFound
	}
	if c != nil && state.Phase == "ready" {
		missing, readErr := missingListeners(ctx, c, state.AuthGeneration, state.Inbound.ActiveLeases)
		for idx := range list {
			s := &list[idx]
			if s.Actual == nil {
				continue
			}
			switch {
			case readErr != nil:
			case missing[s.Actual.LeaseID] == s.Actual.LeaseRevision:
				s.Actual.State = "closed"
			default:
				s.Actual.State = "open"
			}
			if s.Listener == "ready" && readErr != nil {
				s.Listener, s.Reason = "unknown", "listener_unconfirmed"
			} else if s.Listener == "ready" && s.Actual.State == "closed" {
				s.Listener, s.Reason = "closed", "listener_closed"
			}
		}
		if rpc, ok := c.PluginTransport.(ingressTransport); ok {
			certs := map[string]wire.CertificateResponse{}
			for idx := range list {
				s := &list[idx]
				domain := s.FQDN
				if domain == "" {
					continue
				}
				res, ok := certs[domain]
				if !ok {
					res, err = rpc.Certificate(ctx, state.AuthGeneration, wire.CertificateRequest{Action: "status", FQDN: domain})
					if err != nil {
						continue
					}
					certs[domain] = res
				}
				s.Certificate = res.State
				if res.ExpiresAtUnixMS > 0 {
					s.CertificateExpiry = time.UnixMilli(int64(res.ExpiresAtUnixMS)).UTC()
				}
				if res.RetryAtUnixMS > 0 {
					s.RetryAt = time.UnixMilli(int64(res.RetryAtUnixMS)).UTC()
				}
			}
		}
	}
	fresh, err := m.lockIngressObservation(ctx, observation)
	if err == nil {
		defer fresh.Close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stale := err != nil || !m.observationCurrentLocked(observation) || i.revoking
	for idx := range list {
		s := &list[idx]
		if !stale && approvals[s.Name] == versionOf(i.disk.Approvals[s.Name]) {
			continue
		}
		if s.Actual != nil {
			s.Actual.State = "unknown"
		}
		if s.Listener == "ready" {
			s.Listener, s.Reason = "unknown", "listener_unconfirmed"
		}
	}
	return list, nil
}
