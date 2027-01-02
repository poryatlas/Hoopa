package ring

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

const ingressRetryDelay = 5 * time.Second

type IngressOperation struct {
	OperationID string    `json:"operation_id"`
	Name        string    `json:"name"`
	State       string    `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	LeaseID     string    `json:"lease_id,omitempty"`
	Deadline    time.Time `json:"deadline,omitzero"`
}

type ingressWork struct {
	id, leaseID  string
	mu           sync.Mutex // acquired after Manager.mu, or on its own for prearming
	retired      bool
	prearmed     []*stopWatchdog
	cleanupWatch *stopWatchdog // while cleanup waits for Manager.mu

	result   IngressOperation
	plan     IngressPlan
	gate     *GateOpenRequest
	approval store.RingApproval
	start    time.Time
	cancel   context.CancelFunc
	done     chan struct{}
	finished time.Time
	cause    error

	original         *child
	revoked          bool // written with both locks held
	prepareMayExist  bool // written with both locks held
	cancelProofDone  chan struct{}
	cancelProofErr   error
	cancelStopDone   chan struct{}
	cancelStopResult IngressOperation
	cancelStopErr    error
}

func (m *Manager) ChangeService(ctx context.Context, action, name string, a IngressApproval) (IngressOperation, error) {
	if !gateName.MatchString(name) {
		return IngressOperation{}, ErrValidation
	}
	switch action {
	case "disable", "pause":
		watch := m.armIngressStop(name, false)
		m.mu.Lock()
		approved := m.ingress.disk.Approvals[name].ID != ""
		fault := m.ingress.fault
		m.mu.Unlock()
		if !approved {
			watch.confirm()
			if fault {
				return IngressOperation{}, ErrServicePersistence
			}
			return IngressOperation{}, ErrLeaseNotFound
		}
		_, err := m.withdrawIngress(ctx, func(key string, _ store.RingApproval) bool { return name == key }, action == "disable", false, nil, watch)
		if err != nil {
			return IngressOperation{}, err
		}
		return IngressOperation{Name: name, State: "succeeded"}, nil
	case "enable", "resume":
		p, err := m.ingressPlan(ctx, name, nil, a.ExpiresAt)
		if err != nil {
			return IngressOperation{}, err
		}
		if err = p.consent(a, action == "enable"); err != nil {
			return IngressOperation{}, err
		}
		return m.startIngress(ctx, p, nil, action)
	default:
		return IngressOperation{}, ErrValidation
	}
}

func (m *Manager) OpenHTTPS(ctx context.Context, req GateOpenRequest, a IngressApproval) (IngressOperation, error) {
	if req.Protocol != "https" {
		return IngressOperation{}, ErrValidation
	}
	p, err := m.ingressPlan(ctx, req.Name, &req, a.ExpiresAt)
	if err != nil {
		return IngressOperation{}, err
	}
	if err = p.consent(a, true); err != nil {
		return IngressOperation{}, err
	}
	return m.startIngress(ctx, p, &req, "open")
}

func (p IngressPlan) matches(a store.RingApproval) bool {
	if a.ID == "" || a.IdentityDigest != p.IdentityDigest || a.TargetProof != p.TargetProof || a.FQDN != p.FQDN || a.Resume != p.Resume {
		return false
	}
	if a.DigestVersion >= 2 {
		return p.PolicyDigest != "" && a.PolicyDigest == p.PolicyDigest
	}
	return p.policyDigestV1 != "" && a.PolicyDigest == p.policyDigestV1
}

// A lookup may race retirement. The work lock makes arming and retiring
// mutually exclusive, and a claimed watchdog belongs to the withdrawal.
func (m *Manager) prearmOperation(w *ingressWork, end time.Time) *stopWatchdog {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.retired {
		return nil
	}
	watch := newStopWatchdog(w.original, end, m.stopAfterFunc)
	w.prearmed = append(w.prearmed, watch)
	return watch
}

func (m *Manager) retireOperationLocked(w *ingressWork, claimed *stopWatchdog) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.retired = true
	w.cleanupWatch.confirm()
	m.ingress.liveOps.Delete(w.id)
	for _, watch := range w.prearmed {
		if watch != claimed {
			watch.confirm()
		}
	}
	w.prearmed = nil
}

func (m *Manager) Operation(ctx context.Context, id string, cancel bool) (IngressOperation, error) {
	end := time.Now().Add(HardExitWatchdog)
	var watch *stopWatchdog
	if cancel {
		if live, ok := m.ingress.liveOps.Load(id); ok {
			watch = m.prearmOperation(live.(*ingressWork), end)
		}
	}
	m.mu.Lock()
	w := m.ingress.operations[id]
	if w == nil {
		watch.confirm()
		m.mu.Unlock()
		return IngressOperation{}, ErrLeaseNotFound
	}
	result := w.result
	if !cancel {
		m.mu.Unlock()
		return result, nil
	}
	if w.cancelStopDone != nil {
		watch.confirm()
		done := w.cancelStopDone
		m.mu.Unlock()
		select {
		case <-done:
			return w.cancelStopResult, w.cancelStopErr
		case <-ctx.Done():
			return IngressOperation{}, ctx.Err()
		}
	}
	if !w.finished.IsZero() {
		watch.confirm()
		m.mu.Unlock()
		return result, nil
	}
	if result.State == "succeeded" || watch == nil {
		watch.confirm()
		m.mu.Unlock()
		return result, nil
	}
	m.retireOperationLocked(w, watch)
	w.freezeLocked()
	w.cancelPrepareLocked(watch.proof.Deadline)
	w.cancelStopDone = make(chan struct{})
	m.mu.Unlock()
	match := func(name string, a store.RingApproval) bool {
		return w.gate == nil && name == w.plan.Name && a == w.approval
	}
	_, err := m.withdrawIngress(ctx, match, false, false, w, watch)
	m.mu.Lock()
	if err == nil {
		w.cancelStopResult = w.result
		if w.finished.IsZero() {
			w.cancelStopResult.State = "cancelled"
		}
	}
	w.cancelStopErr = err
	result = w.cancelStopResult
	close(w.cancelStopDone)
	m.mu.Unlock()
	return result, err
}

// Register approval under the same revision and declared policy that were
// inspected. An operation never grants permission by being replayed.
func (m *Manager) registerIngress(ctx context.Context, p IngressPlan, gate *GateOpenRequest, action string) (*ingressWork, context.Context, error) {
	lock, err := m.paths.LockConfigReadOnly(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer lock.Close()
	cfg, ok, err := store.LoadRingConfig(lock.Root())
	if err != nil || !ok {
		return nil, nil, ErrPlanExpired
	}
	commit, err := m.loadRingCommit()
	if err != nil {
		return nil, nil, ErrPlanExpired
	}
	if commit.Revision == 0 || commit.Digest != store.RingConfigDigest(cfg) {
		return nil, nil, ErrConfigUncommitted
	}
	if commit.Revision != p.CommittedRevision || commit.Digest != p.configDigest {
		return nil, nil, ErrPlanExpired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	i := &m.ingress
	if err := m.checkIngressObservationLocked(ctx); err != nil {
		return nil, nil, err
	}
	if !m.observationCurrentLocked(p.observation) {
		return nil, nil, ErrPlanExpired
	}
	if i.fault || i.revoking || i.disk.Pending != "" {
		return nil, nil, ErrServicePersistence
	}
	if !i.core.permitsIngress() || m.closed || m.stopping > 0 || m.configFence != nil || m.child == nil || m.state.InstanceID != p.instance || m.state.AuthGeneration != p.ExpectedAuthGeneration || m.state.Phase != "ready" || !m.state.Effective.Inbound {
		return nil, nil, ErrGeneration
	}
	if err := m.checkLocked(p.ExpectedAuthGeneration, wire.Capabilities{Inbound: true}, false); err != nil {
		return nil, nil, err
	}
	if m.disk != nil {
		if _, err := m.disk.Limits(); err != nil {
			m.state.Lockdown.Active = true
			return nil, nil, ErrLockdown
		}
	}
	now, err := m.clock.check(false)
	if err != nil || !p.ExpiresAt.After(now.UTC) || p.PlanDigest == "" || ctx.Err() != nil {
		return nil, nil, ErrPlanExpired
	}
	leaseConflict := false
	for _, l := range m.state.Inbound.ActiveLeases {
		if l.GateName == p.Name || l.ListenPort == p.Port {
			leaseConflict = true
			break
		}
	}
	if i.active[p.Name] != "" || len(i.active) >= 64 || leaseConflict {
		return nil, nil, ErrLeaseConflict
	}
	if len(m.retiredLeases) >= leaseHistoryLimit(m.leaseHistoryLimit) {
		return nil, nil, ErrBudgetExhausted
	}
	for id, w := range i.operations {
		if !w.finished.IsZero() && now.UTC.Sub(w.finished) >= 10*time.Minute {
			if w.cancelStopDone != nil {
				select {
				case <-w.cancelStopDone:
				default:
					continue
				}
			}
			delete(i.operations, id)
		}
	}
	if len(i.operations) >= 1024 {
		return nil, nil, ErrLeaseConflict
	}
	s := i.disk
	var a store.RingApproval
	if gate == nil {
		a = s.Approvals[p.Name]
		if a.Revision != p.ExpectedServiceRevision {
			return nil, nil, ErrPlanExpired
		}
		if action != "enable" && !p.matches(a) {
			return nil, nil, ErrApprovalRequired
		}
		if action == "auto" {
			prior, err := store.LoadRingServices(m.root)
			if i.fault || err != nil || !reflect.DeepEqual(prior, i.disk) {
				i.fault = true
				return nil, nil, ErrServicePersistence
			}
			if a.Paused || a.Resume != "when-authorized" {
				return nil, nil, ErrStopped
			}
		} else {
			if action == "enable" {
				a = store.RingApproval{
					ID:             ingressID(),
					DigestVersion:  2,
					PolicyDigest:   p.PolicyDigest,
					IdentityDigest: p.IdentityDigest,
					TargetProof:    p.TargetProof,
					FQDN:           p.FQDN,
					Resume:         p.Resume,
				}
			}
			s.Revision++
			a.Revision, a.Paused = s.Revision, false
			s.Approvals = cloneApprovals(s.Approvals)
			s.Approvals[p.Name] = a
			if err := m.saveServicesLocked(s); err != nil {
				return nil, nil, err
			}
		}
	}
	id, leaseID := ingressID(), ingressID()
	w := &ingressWork{id: id, leaseID: leaseID, original: m.child, plan: p, gate: gate, approval: a, start: now.UTC,
		done: make(chan struct{}), result: IngressOperation{OperationID: id, Name: p.Name, State: "pending", LeaseID: leaseID}}
	end := earlierEnd(p.ExpiresAt, now.UTC.Add(min(p.ttl, cfg.Inbound.MaxTTL)))
	life, cancel := context.WithTimeout(m.child.life, end.Sub(now.UTC))
	w.cancel = cancel
	i.active[p.Name] = w.id
	i.operations[w.id] = w
	i.clearFeedbackLocked(p.Name)
	i.workers.Add(1)
	i.liveOps.Store(w.id, w)
	return w, life, nil
}

func (m *Manager) startIngress(ctx context.Context, p IngressPlan, gate *GateOpenRequest, action string) (IngressOperation, error) {
	w, life, err := m.registerIngress(ctx, p, gate, action)
	if err != nil {
		return IngressOperation{}, err
	}
	op := IngressOperation{OperationID: w.id, LeaseID: w.leaseID, Name: p.Name, State: "pending"}
	if p.Protocol == "https" {
		go m.provision(life, w)
		return op, nil
	}
	m.provision(life, w)
	m.mu.Lock()
	defer m.mu.Unlock()
	return w.result, w.cause
}

// Transport errors may carry local details. Keep the public error identity
// for known failures and use a fixed fallback for everything else.
func ingressCause(err error) error {
	var refused *wire.IPCError
	if errors.As(err, &refused) && refused.Code == "budget_exhausted" {
		return ErrBudgetExhausted
	}
	for _, cause := range []error{
		ErrUnconfirmed, ErrServicePersistence, ErrBudgetExhausted, ErrApprovalRequired, ErrPlanExpired,
		ErrConfigUncommitted, ErrGeneration, ErrStopped, ErrLockdown, ErrIdentity, ErrClockUntrusted, ErrDeadlineExpired,
		ErrLeaseConflict, ErrLeaseExpired, ErrReservedPort, ErrValidation, context.Canceled, context.DeadlineExceeded,
	} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return ErrUnconfirmed
}

func (m *Manager) provision(ctx context.Context, w *ingressWork) {
	defer m.ingress.workers.Done()
	defer w.cancel()
	m.mu.Lock()
	w.result.State = "provisioning"
	m.mu.Unlock()
	p := w.plan
	var err error
	reason := "authorization_denied"
	if p.Protocol == "https" {
		reason, err = m.prepareCertificate(ctx, w)
	}
	var lease RingInboundLease
	if err == nil && ctx.Err() == nil {
		// Recheck every authority after asynchronous work. A new generation
		// needs a fresh operation and permit, never a delayed completion.
		var next IngressPlan
		next, err = m.ingressPlan(ctx, p.Name, w.gate, p.ExpiresAt)
		if err == nil {
			switch {
			case next.Reason == "config_uncommitted":
				err = ErrConfigUncommitted
			case next.Reason != "" || next.PlanDigest == "" || next.observation != p.observation ||
				next.FQDN != p.FQDN || next.TargetProof != p.TargetProof || next.IdentityDigest != p.IdentityDigest ||
				w.gate == nil && !next.matches(w.approval):
				err = ErrPlanExpired
			}
		}
		if err == nil {
			req := GateOpenRequest{Name: p.Name, Protocol: p.Protocol, Target: p.Target, ListenPort: p.Port, TTL: p.ttl}
			if w.gate != nil {
				req = *w.gate
			}
			req.permit = w
			lease, err = m.OpenGate(ctx, w.id, p.ExpectedAuthGeneration, req)
		}
	}
	if errors.Is(err, ErrConfigUncommitted) {
		reason = ErrConfigUncommitted.Error()
	}
	if lease.LeaseID == "" {
		if cleanupErr := m.cleanupIngressWork(w); cleanupErr != nil {
			err, reason = cleanupErr, cleanupErr.Error()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	i := &m.ingress
	if i.active[p.Name] == w.id {
		delete(i.active, p.Name)
	}
	m.retireOperationLocked(w, nil)
	w.finished = m.clock.ingressUTC()
	if w.finished.IsZero() {
		w.finished = w.start
	}
	switch {
	case lease.LeaseID != "" || w.result.State == "succeeded":
		w.result.State = "succeeded"
		if lease.LeaseID != "" {
			w.result.Deadline = lease.ExpiresAt
		}
		if w.approval.ID != "" && versionOf(w.approval) == versionOf(i.disk.Approvals[p.Name]) {
			i.clearFeedbackLocked(p.Name)
		}
	case errors.Is(err, ErrUnconfirmed):
		w.result.State, w.result.Reason = "failed", reason
	case w.revoked || errors.Is(ctx.Err(), context.Canceled):
		w.result.State = "cancelled"
	case ctx.Err() != nil || errors.Is(err, ErrPlanExpired):
		w.result.State = "expired"
	default:
		w.result.State = "failed"
		w.result.Reason = reason
		if w.result.Reason == "" {
			w.result.Reason = "authorization_denied"
		}
	}
	if w.result.State != "succeeded" {
		if err == nil {
			err = ctx.Err()
		}
		w.cause = ingressCause(err)
		i.setFeedbackLocked(p.Name, w.approval, w.result.Reason, w.finished.Add(ingressRetryDelay))
	}
	close(w.done)
}

func (m *Manager) prepareCertificate(ctx context.Context, w *ingressWork) (string, error) {
	p := w.plan
	end := p.ExpiresAt
	if w.gate != nil {
		end = earlierEnd(end, w.start.Add(p.ttl))
	}
	q := wire.CertificateRequest{Action: "prepare", OperationID: w.id, LeaseID: w.leaseID, ServiceRevision: w.approval.Revision, FQDN: p.FQDN, Target: p.Target, TargetProof: p.TargetProof, NotAfterUnixMS: uint64(end.UnixMilli())}
	m.mu.Lock()
	if w.revoked || ctx.Err() != nil {
		m.mu.Unlock()
		return "cancelled", ErrStopped
	}
	w.mu.Lock()
	w.prepareMayExist = true
	w.mu.Unlock()
	m.mu.Unlock()
	for {
		if ctx.Err() != nil {
			return "cancelled", ctx.Err()
		}
		res, err := p.rpc.Certificate(ctx, p.ExpectedAuthGeneration, q)
		if err != nil {
			return "cert_unavailable", err
		}
		switch res.State {
		case "ready", "renewal_degraded":
			return "", nil
		case "cert_pending", "pending", "provisioning":
		default:
			return res.State, ErrStopped
		}
		select {
		case <-ctx.Done():
			return "cancelled", ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		q = wire.CertificateRequest{Action: "status", OperationID: w.id}
	}
}

func (w *ingressWork) freezeLocked() {
	w.mu.Lock()
	w.revoked = true
	// The explicit withdrawal now owns the stop deadline.
	w.cleanupWatch.confirm()
	w.mu.Unlock()
	w.cancel()
}

func (m *Manager) freezeInboundWorkLocked() {
	for _, id := range m.ingress.active {
		m.ingress.operations[id].freezeLocked()
	}
}

func (m *Manager) cancelFrozenInboundWorkLocked(deadline time.Time) {
	for _, id := range m.ingress.active {
		m.ingress.operations[id].cancelPrepareLocked(deadline)
	}
}

// The first caller owns the cancel RPC. The proof channel describes that RPC,
// independently of the worker's lifetime and any target-inspection callback.
func (w *ingressWork) cancelPrepareLocked(deadline time.Time) {
	if w.cancelProofDone != nil {
		return
	}
	w.cancelProofDone = make(chan struct{})
	if !w.prepareMayExist {
		close(w.cancelProofDone)
		return
	}
	go func() {
		w.cancelProofErr = w.revokePrepare(deadline)
		close(w.cancelProofDone)
	}()
}

func (w *ingressWork) revokePrepare(deadline time.Time) error {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	c, generation := w.original, w.plan.ExpectedAuthGeneration
	req := wire.CertificateRequest{Action: "cancel", OperationID: w.id}
	for {
		if c.reaped() || c.inboundRevoked.Load() > w.plan.ExpectedAuthGeneration {
			return nil
		}
		gen := generation
		rawResp, err := boundedAny(ctx, func() (any, error) {
			return w.plan.rpc.Certificate(ctx, gen, req)
		})
		resp, _ := rawResp.(wire.CertificateResponse)
		if err == nil && resp.State == "cancelled" {
			return nil
		}
		var ipcErr *wire.IPCError
		if !errors.Is(err, ErrGeneration) && !(errors.As(err, &ipcErr) && ipcErr.Code == "generation_mismatch") {
			return errors.Join(ErrUnconfirmed, err)
		}
		for generation == gen {
			generation = c.authGeneration.Load()
			if generation != gen {
				break
			}
			// A generation is established only when its PolicyRevoke is
			// acknowledged. Allocation alone cannot authorize this RPC.
			select {
			case <-c.done:
				if c.reaped() {
					return nil
				}
				return ErrUnconfirmed
			case <-ctx.Done():
				return ErrUnconfirmed
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
}

func (w *ingressWork) prepareRevoked(ctx context.Context) bool {
	select {
	case <-w.cancelProofDone:
		if w.cancelProofErr == nil {
			return true
		}
	case <-ctx.Done():
		select {
		case <-w.cancelProofDone:
			if w.cancelProofErr == nil {
				return true
			}
		default:
		}
	}
	return w.original.reaped() || w.original.inboundRevoked.Load() > w.plan.ExpectedAuthGeneration
}

func (m *Manager) cleanupIngressWork(w *ingressWork) error {
	w.mu.Lock()
	if !w.prepareMayExist || w.revoked || w.retired {
		w.mu.Unlock()
		return nil
	}
	watch := newStopWatchdog(w.original, time.Now().Add(HardExitWatchdog), m.stopAfterFunc)
	w.cleanupWatch = watch
	w.mu.Unlock()

	m.mu.Lock()
	w.mu.Lock()
	w.cleanupWatch = nil
	retired := w.retired
	w.mu.Unlock()
	if w.revoked || retired {
		watch.confirm()
		m.mu.Unlock()
		return nil
	}
	w.cancelPrepareLocked(watch.proof.Deadline)
	m.mu.Unlock()
	ctx, cancel := context.WithDeadline(context.Background(), watch.proof.Deadline)
	defer cancel()
	if w.prepareRevoked(ctx) {
		watch.confirm()
		return nil
	}
	m.serial.Lock()
	defer m.serial.Unlock()
	m.mu.Lock()
	current := m.child == w.original && !m.closed
	m.mu.Unlock()
	if w.original.reaped() || w.original.inboundRevoked.Load() > w.plan.ExpectedAuthGeneration {
		watch.confirm()
		return nil
	}
	if current {
		if err := m.abortUntil(w.original, watch.proof.Deadline); err == nil {
			watch.confirm()
		}
	}
	return ErrUnconfirmed
}
