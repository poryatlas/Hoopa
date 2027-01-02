package ring

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type delayedLogoutPlugin struct{ *ingressTestPlugin }

func (*delayedLogoutPlugin) Close() {}

func TestHTTPSPrepareFailureCleanupSharesDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p := newIngressFixture(t)
		p.setCertificateState("cert_unavailable")
		p.c.PluginTransport = &delayedLogoutPlugin{p}
		p.c.kill = func() {}
		defer p.Close()

		deadline := make(chan time.Time, 1)
		p.certificateCancel = func(ctx context.Context, _ uint64, _ wire.CertificateRequest) (wire.CertificateResponse, error) {
			end, _ := ctx.Deadline()
			deadline <- end
			<-ctx.Done()
			return wire.CertificateResponse{}, ctx.Err()
		}
		plan := webPlan(t, m)
		started := time.Now()
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(plan))
		if err != nil || op.State != "pending" {
			t.Fatal(op, err)
		}
		if got, want := <-deadline, started.Add(HardExitWatchdog); !got.Equal(want) {
			t.Fatalf("cancel deadline = %v, want %v", got, want)
		}
		m.mu.Lock()
		work := m.ingress.operations[op.OperationID]
		m.mu.Unlock()

		time.Sleep(HardExitWatchdog)
		synctest.Wait()
		select {
		case <-work.done:
			if p.c.reaped() || !errors.Is(work.cause, ErrUnconfirmed) || work.result.Reason != ErrUnconfirmed.Error() {
				t.Fatalf("cleanup result = %+v (%v), reaped = %t", work.result, work.cause, p.c.reaped())
			}
		default:
			t.Fatal("cleanup still waiting at the original deadline")
		}
	})
}

type failingCertificateStatusPlugin struct {
	*delayedLogoutPlugin
	status *ingressBarrier
}

func (p *failingCertificateStatusPlugin) Certificate(ctx context.Context, gen uint64, req wire.CertificateRequest) (wire.CertificateResponse, error) {
	if req.Action == "status" {
		if err := p.status.wait(ctx); err != nil {
			return wire.CertificateResponse{}, err
		}
		return wire.CertificateResponse{}, io.ErrUnexpectedEOF
	}
	return p.ingressTestPlugin.Certificate(ctx, gen, req)
}

func stopWatchdogIngressFixture(t *testing.T, config string) (*Manager, *ingressTestPlugin) {
	t.Helper()
	m, f := newRetryFixture(t, config, nil)
	commitIngressDeclaration(t, m, writeIngressDeclaration(t, m, config))
	p := &ingressTestPlugin{
		retryTestPluginStateful: f,
		domain:                  ingressTestDomain + ".",
		certDomain:              ingressTestDomain,
		proof:                   store.SHA256Hex([]byte("synthetic listener")),
		certState:               "ready",
	}
	f.c.PluginTransport = p
	m.launch = func(context.Context) (*child, error) { return f.c, nil }
	m.SetServiceCoreReady(true)
	return m, p
}

func enableWatchdogTestService(t *testing.T, m *Manager, name string) IngressOperation {
	t.Helper()
	plan, err := m.ServicePlan(t.Context(), name)
	if err != nil || plan.PlanDigest == "" {
		t.Fatal(plan, err)
	}
	op, err := m.ChangeService(t.Context(), "enable", name, ingressConsent(plan))
	if err != nil || op.State != "succeeded" {
		t.Fatal(op, err)
	}
	return op
}

func TestHTTPSPrepareFailureCleanupWatchdogNotBlockedByMutex(t *testing.T) {
	m, p := stopWatchdogIngressFixture(t, ingressFixtureConfig+
		`    api: {protocol: tcp, port: 8443, target: "127.0.0.1:3774", allow_peers: [n-client]}
`)
	status, disk := newIngressBarrier(t), newIngressBarrier(t)
	defer status.release()
	defer disk.release()
	defer p.Close()
	killed := make(chan time.Time, 1)
	p.c.PluginTransport = &failingCertificateStatusPlugin{&delayedLogoutPlugin{p}, status}
	p.c.kill = func() {
		select {
		case killed <- time.Now():
		default:
		}
	}
	p.setCertificateState("pending")
	p.mu.Lock()
	p.certificateCancel = func(context.Context, uint64, wire.CertificateRequest) (wire.CertificateResponse, error) {
		return wire.CertificateResponse{}, io.ErrUnexpectedEOF
	}
	p.mu.Unlock()
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
		t.Fatal(err)
	}
	enableWatchdogTestService(t, m, "api")
	if err := pauseTestService(t.Context(), m, "api"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.ingress.writeServices = func(root *store.Root, state store.RingServiceState) error {
		if a := state.Approvals["api"]; a.ID == "" && a.Revision != 0 && state.Pending == "services" {
			_ = disk.wait(t.Context())
		}
		return store.SaveRingServices(root, state)
	}
	m.mu.Unlock()
	op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
	if err != nil || op.State != "pending" {
		t.Fatal(op, err)
	}
	select {
	case <-status.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the HTTPS operation never polled certificate status")
	}
	live, ok := m.ingress.liveOps.Load(op.OperationID)
	if !ok {
		t.Fatal("certificate operation missing during status RPC")
	}
	work := live.(*ingressWork)
	done := asyncIngressAction(func() error {
		_, err := m.ChangeService(t.Context(), "disable", "api", IngressApproval{})
		return err
	})
	select {
	case <-disk.entered:
	case err := <-done:
		t.Fatalf("disable missed the write barrier: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("disable never reached the write barrier")
	}
	start := time.Now()
	status.release()
	select {
	case at := <-killed:
		if at.Sub(start) < HardExitWatchdog {
			t.Errorf("watchdog fired after %s, before %s", at.Sub(start), HardExitWatchdog)
		}
	case <-time.After(HardExitWatchdog + 2*time.Second):
		t.Error("certificate cleanup watchdog did not fire while Manager.mu was held")
	}
	requireIngressWaiting(t, done)
	disk.release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-work.done
	if !errors.Is(work.cause, ErrUnconfirmed) || work.result.Reason != ErrUnconfirmed.Error() {
		t.Fatalf("cleanup result = %+v (%v)", work.result, work.cause)
	}
}

func TestAutoReconcilePausedServiceSlowDiskNeverKillsHealthyPlugin(t *testing.T) {
	const paused = `    api: {protocol: tcp, port: 8443, target: "127.0.0.1:3774", allow_peers: [n-client]}
`
	setup := func(t *testing.T) (*Manager, *observedIngressPlugin, IngressOperation) {
		t.Helper()
		m, base := stopWatchdogIngressFixture(t, tcpIngressConfig+paused)
		p := &observedIngressPlugin{ingressTestPlugin: base}
		p.c.PluginTransport = p
		p.c.kill = func() {
			p.killed.Store(true)
			p.Close()
		}
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		web := enableWatchdogTestService(t, m, "web")
		enableWatchdogTestService(t, m, "api")
		if err := pauseTestService(t.Context(), m, "api"); err != nil {
			t.Fatal(err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID)
		return m, p, web
	}

	t.Run("slow_disk_write", func(t *testing.T) {
		t.Parallel()
		m, p, web := setup(t)
		var arms atomic.Int32
		m.stopAfterFunc = func(d time.Duration, fn func()) *time.Timer {
			arms.Add(1)
			return time.AfterFunc(d, fn)
		}
		disk := newIngressBarrier(t)
		defer disk.release()
		var diskOnce atomic.Bool
		m.mu.Lock()
		m.ingress.writeServices = func(root *store.Root, state store.RingServiceState) error {
			if a := state.Approvals["api"]; a.ID == "" && a.Revision != 0 && state.Pending == "services" && diskOnce.CompareAndSwap(false, true) {
				_ = disk.wait(t.Context())
			}
			return store.SaveRingServices(root, state)
		}
		m.mu.Unlock()
		writeIngressDeclaration(t, m, tcpIngressConfig)
		done := asyncIngressAction(func() error { m.syncIngress(t.Context(), p.c); return nil })
		select {
		case <-disk.entered:
		case err := <-done:
			t.Fatalf("reconcile missed the write barrier: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("reconcile never reached the write barrier")
		}
		time.Sleep(HardExitWatchdog + 100*time.Millisecond)
		requireIngressWaiting(t, done)
		if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
			t.Fatalf("writing an inactive approval tombstone armed/killed plugin: arms=%d killed=%v exited=%v",
				arms.Load(), p.killed.Load(), p.c.exited())
		}
		disk.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		state, err := store.LoadRingServices(m.root)
		if a := state.Approvals["api"]; err != nil || a.ID != "" || a.Revision == 0 || state.Pending != "" {
			t.Fatalf("paused approval tombstone did not settle: %+v (%v)", state, err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID)
	})

	for _, lockKind := range []string{"manager_mu", "stops_lock"} {
		t.Run("contended_"+lockKind, func(t *testing.T) {
			t.Parallel()
			m, p, web := setup(t)
			var arms atomic.Int32
			m.stopAfterFunc = func(d time.Duration, fn func()) *time.Timer {
				arms.Add(1)
				return time.AfterFunc(d, fn)
			}
			obs := newIngressBarrier(t)
			defer obs.release()
			var obsOnce atomic.Bool
			m.mu.Lock()
			m.afterIngressObservation = func() {
				if obsOnce.CompareAndSwap(false, true) {
					_ = obs.wait(t.Context())
				}
			}
			m.mu.Unlock()
			writeIngressDeclaration(t, m, tcpIngressConfig)
			done := asyncIngressAction(func() error { m.syncIngress(t.Context(), p.c); return nil })
			select {
			case <-obs.entered:
			case err := <-done:
				t.Fatalf("reconcile missed observation barrier: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("reconcile never reached observation barrier")
			}
			if lockKind == "manager_mu" {
				m.mu.Lock()
			} else {
				m.ingress.stops.Lock()
			}
			obs.release()
			time.Sleep(HardExitWatchdog + 100*time.Millisecond)
			if lockKind == "manager_mu" {
				requireIngressWaiting(t, done)
				m.mu.Unlock()
			} else {
				m.ingress.stops.Unlock()
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
				t.Fatalf("contended %s for paused service armed/killed plugin: arms=%d killed=%v exited=%v",
					lockKind, arms.Load(), p.killed.Load(), p.c.exited())
			}
			requireProjectionInventory(t, m, p, web.LeaseID)
			if lockKind == "stops_lock" {
				m.mu.Lock()
				m.afterIngressObservation = nil
				m.mu.Unlock()
				m.syncIngress(t.Context(), p.c)
			}
			state, err := store.LoadRingServices(m.root)
			if a := state.Approvals["api"]; err != nil || a.ID != "" || a.Revision == 0 || state.Pending != "" {
				t.Fatalf("paused approval tombstone did not settle: %+v (%v)", state, err)
			}
			requireProjectionInventory(t, m, p, web.LeaseID)
		})
	}

	t.Run("slow_commit_read", func(t *testing.T) {
		t.Parallel()
		m, p, web := setup(t)
		var arms atomic.Int32
		m.stopAfterFunc = func(d time.Duration, fn func()) *time.Timer {
			arms.Add(1)
			return time.AfterFunc(d, fn)
		}
		commitRead := newIngressBarrier(t)
		defer commitRead.release()
		var readOnce atomic.Bool
		m.mu.Lock()
		m.ingress.loadCommit = func(root *store.Root) (store.RingCommit, error) {
			if readOnce.CompareAndSwap(false, true) {
				_ = commitRead.wait(t.Context())
			}
			return store.LoadRingCommit(root)
		}
		m.mu.Unlock()
		writeIngressDeclaration(t, m, tcpIngressConfig)
		done := asyncIngressAction(func() error { m.syncIngress(t.Context(), p.c); return nil })
		select {
		case <-commitRead.entered:
		case err := <-done:
			t.Fatalf("reconcile missed commit-read barrier: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("reconcile never reached commit-read barrier")
		}
		time.Sleep(HardExitWatchdog + 100*time.Millisecond)
		requireIngressWaiting(t, done)
		if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
			t.Fatalf("slow commit read for paused service armed/killed plugin: arms=%d killed=%v exited=%v",
				arms.Load(), p.killed.Load(), p.c.exited())
		}
		commitRead.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		state, err := store.LoadRingServices(m.root)
		if a := state.Approvals["api"]; err != nil || a.ID != "" || a.Revision == 0 || state.Pending != "" {
			t.Fatalf("paused approval tombstone did not settle: %+v (%v)", state, err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID)
	})

	t.Run("active_service_deleted_positive_control", func(t *testing.T) {
		t.Parallel()
		m, p, _ := setup(t)
		commitRead := newIngressBarrier(t)
		defer commitRead.release()
		var readOnce atomic.Bool
		m.mu.Lock()
		m.ingress.loadCommit = func(root *store.Root) (store.RingCommit, error) {
			if readOnce.CompareAndSwap(false, true) {
				_ = commitRead.wait(t.Context())
			}
			return store.LoadRingCommit(root)
		}
		m.mu.Unlock()
		// Delete active service "web" while keeping "api" paused.
		onlyAPI := `schema_version: v2
mode: inbound-only
node: {tailnet_id: tn, magic_dns_suffix: lab.ts.net}
inbound:
  services:
` + paused
		writeIngressDeclaration(t, m, onlyAPI)
		start := time.Now()
		done := asyncIngressAction(func() error { m.syncIngress(t.Context(), p.c); return nil })
		select {
		case <-commitRead.entered:
		case err := <-done:
			t.Fatalf("active reconcile missed commit-read barrier: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("active reconcile never reached commit-read barrier")
		}
		select {
		case <-p.c.done:
			if !p.killed.Load() || time.Since(start) < HardExitWatchdog {
				t.Fatalf("active service deletion did not kill via 2s watchdog: killed=%v elapsed=%s", p.killed.Load(), time.Since(start))
			}
		case <-time.After(HardExitWatchdog + 2*time.Second):
			t.Fatal("watchdog did not kill plugin when deleting active service stalled")
		}
		commitRead.release()
		<-done
	})
}

func TestLogoutSecondReapCompletesDurableStop(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		name := "confirmed-exit"
		if failWrite {
			name = "final-write-failure"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, _ := runningIngressService(t)
				c := m.child
				p := c.PluginTransport.(*ingressTestPlugin)
				c.PluginTransport = &delayedLogoutPlugin{p}
				var kills atomic.Int32
				c.kill = func() {
					if kills.Add(1) == 2 {
						p.Close()
					}
				}
				if failWrite {
					m.ingress.writeServices = func(root *store.Root, state store.RingServiceState) error {
						if state.Pending == "" {
							return io.ErrShortWrite
						}
						return store.SaveRingServices(root, state)
					}
				}
				binding := m.Snapshot().Binding
				_, err := m.Logout(t.Context(), wire.NewID())
				if !errors.Is(err, ErrUnconfirmed) || errors.Is(err, ErrServicePersistence) != failWrite {
					t.Fatal(err)
				}
				disk, loadErr := store.LoadRingServices(m.root)
				wantPending := ""
				if failWrite {
					wantPending = "logout"
				}
				if loadErr != nil || disk.Pending != wantPending || m.Snapshot().Binding != binding ||
					!binding.Valid() || !c.reaped() || m.child != nil || m.closed || kills.Load() != 2 {
					t.Fatalf("logout settlement: pending=%q binding=%v error=%v kills=%d", disk.Pending, m.Snapshot().Binding.Valid(), loadErr, kills.Load())
				}
			})
		})
	}
}

func TestLogoutSecondReapUnconfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := newIngressFixture(t)
		c := m.child
		p := c.PluginTransport.(*ingressTestPlugin)
		c.PluginTransport = &delayedLogoutPlugin{p}
		c.kill = func() {}
		defer p.Close()
		binding := m.Snapshot().Binding
		if _, err := m.Logout(t.Context(), wire.NewID()); !errors.Is(err, ErrUnconfirmed) {
			t.Fatal(err)
		}
		disk, err := store.LoadRingServices(m.root)
		if err != nil || disk.Pending != "logout" || m.child != c || !m.closed || c.exited() || m.Snapshot().Binding != binding {
			t.Fatalf("unconfirmed exit released logout ownership: %+v (%v)", disk, err)
		}
		m.launch = func(context.Context) (*child, error) {
			t.Error("launched after unconfirmed exit")
			return nil, ErrUnconfirmed
		}
		if err := m.SetMode(t.Context(), ModeRequest{Up: true, Expected: m.Snapshot().AuthGeneration}); err == nil {
			t.Fatal("Up succeeded during unconfirmed reap")
		}
	})
}

func TestPendingHTTPSStopRequiresCancelProof(t *testing.T) {
	for _, action := range []string{"pause", "disable", "close-all", "operation"} {
		for _, behavior := range []string{"blocked", "timeout", "lost", "refused", "generation"} {
			t.Run(action+"/"+behavior, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cfg := ingressFixtureConfig + "    api: {protocol: https, port: 8443, target: \"127.0.0.1:3774\", allow_peers: [n-client], resume: when-authorized}\n"
					m, p := newIngressFixtureWithConfig(t, cfg)
					p.delayUntilCancelled = true
					start := func(name string) string {
						plan, err := m.ServicePlan(t.Context(), name)
						if err != nil || plan.FQDN != ingressTestDomain {
							t.Fatal(plan, err)
						}
						op, err := m.ChangeService(t.Context(), "enable", name, ingressConsent(plan))
						if err != nil {
							t.Fatal(err)
						}
						checkIngressOperation(t, m, op, "provisioning")
						return op.OperationID
					}
					web := start("web")
					var api string
					if action != "close-all" {
						api = start("api")
					}
					oldGen := m.Snapshot().AuthGeneration
					var established uint64
					if behavior == "generation" {
						if err := m.SetCapability(t.Context(), "outbound", true, time.Hour); err != nil {
							t.Fatal(err)
						}
						established = m.Snapshot().AuthGeneration
						if established <= oldGen {
							t.Fatal("control failed to advance authorization generation")
						}
					}
					entered := make(chan uint64, 2)
					release := make(chan struct{})
					var permitsMu sync.Mutex
					permits := map[string]bool{web: true, api: api != ""}
					p.mu.Lock()
					p.certificateCancel = func(ctx context.Context, gen uint64, req wire.CertificateRequest) (wire.CertificateResponse, error) {
						if req.OperationID != web {
							t.Error("cancel targeted an unrelated operation", req.OperationID)
						}
						entered <- gen
						switch behavior {
						case "blocked":
							<-release
						case "timeout":
							<-ctx.Done()
							return wire.CertificateResponse{}, ctx.Err()
						case "lost":
							return wire.CertificateResponse{}, io.ErrUnexpectedEOF
						case "refused":
							return wire.CertificateResponse{State: "pending"}, nil
						case "generation":
							if gen == oldGen {
								return wire.CertificateResponse{}, &wire.IPCError{Code: "generation_mismatch"}
							}
						}
						permitsMu.Lock()
						delete(permits, req.OperationID)
						permitsMu.Unlock()
						return wire.CertificateResponse{State: "cancelled"}, nil
					}
					p.mu.Unlock()
					stopped := asyncIngressAction(func() error {
						switch action {
						case "operation":
							_, err := m.Operation(t.Context(), web, true)
							return err
						case "close-all":
							_, err := m.CloseGate(t.Context(), wire.NewID(), GateRef{}, true)
							return err
						default:
							_, err := m.ChangeService(t.Context(), action, "web", IngressApproval{})
							return err
						}
					})
					if got := <-entered; got != oldGen {
						t.Fatalf("first cancel generation = %d, want %d", got, oldGen)
					}
					switch behavior {
					case "blocked":
						synctest.Wait()
						requireIngressWaiting(t, stopped)
						m.mu.Lock()
						done := m.ingress.operations[web].done
						m.mu.Unlock()
						<-done // Worker exit cannot satisfy the revocation proof.
						requireIngressWaiting(t, stopped)
						close(release)
					case "generation":
						if got := <-entered; got != established {
							t.Fatalf("retried with generation %d, want %d", got, established)
						}
					}
					if err := <-stopped; err != nil {
						t.Fatal(err)
					}
					wantExit := behavior == "lost" || behavior == "refused" || behavior == "timeout"
					if p.c.reaped() != wantExit {
						t.Fatalf("original exit = %v, want %v", p.c.reaped(), wantExit)
					}
					if !wantExit {
						permitsMu.Lock()
						retained := !permits[web] && (api == "" || permits[api])
						permitsMu.Unlock()
						if !retained {
							t.Fatal("cancel failed to preserve an unrelated same-domain permit")
						}
					}
					journal, err := store.LoadRingServices(m.root)
					if err != nil || journal.Pending != "" || len(m.Snapshot().Inbound.ActiveLeases) != 0 {
						t.Fatal(journal, err)
					}
					p.mu.Lock()
					p.certificateCancel = nil
					p.mu.Unlock()
				})
			})
		}
	}
}

func TestWithdrawDeadlineIndependentOfDiskAndRegistry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := runningIngressService(t)
		c, g := m.child, m.gates
		p := c.PluginTransport.(*ingressTestPlugin)
		killed := make(chan struct{})
		c.kill = sync.OnceFunc(func() {
			close(killed)
			p.Close()
		})
		write := holdServiceFirstWrite(t, m, nil)
		fire := captureStopTimer(t, m)
		g.mu.Lock()
		done := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
		<-write.entered
		(<-fire)()
		<-killed
		requireIngressWaiting(t, done)
		write.release()
		g.mu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestRevocationWatchdogNeverKillsReplacementAfterProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := runningIngressService(t)
		original := m.child
		var originalKills, replacementKills atomic.Int32
		original.kill = func() { originalKills.Add(1) }
		replacement := &child{id: "replacement", done: make(chan struct{}), kill: func() { replacementKills.Add(1) }}
		finalWrite := newIngressBarrier(t)
		m.ingress.writeServices = func(root *store.Root, state store.RingServiceState) error {
			if state.Pending == "" {
				_ = finalWrite.wait(context.Background())
			}
			return store.SaveRingServices(root, state)
		}
		fire := captureStopTimer(t, m)
		done := asyncIngressAction(func() error { return pauseTestService(t.Context(), m, "web") })
		<-finalWrite.entered
		// Inject only the lock-free snapshot. The actual ownership transition
		// also waits for the blocked writer to release Manager.mu.
		m.stopChild.Store(replacement)
		(<-fire)()
		if originalKills.Load() != 0 || replacementKills.Load() != 0 {
			t.Error("a timer fired after confirmed revocation")
		}
		m.stopChild.Store(original)
		finalWrite.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func captureStopTimer(t *testing.T, m *Manager) <-chan func() {
	t.Helper()
	fire := make(chan func(), 1)
	m.stopAfterFunc = func(delay time.Duration, callback func()) *time.Timer {
		if delay != HardExitWatchdog {
			t.Errorf("watchdog budget = %s, want %s", delay, HardExitWatchdog)
		}
		select {
		case fire <- callback:
		default:
			t.Error("stop rearmed its watchdog")
		}
		return nil
	}
	t.Cleanup(func() { m.stopAfterFunc = nil })
	return fire
}

func TestRingLoginCancelInvalidOpNeverKillsHealthyPlugin(t *testing.T) {
	const cfg = "schema_version: v2\nmode: bidirectional\nschedule: {max_session: 45m}\n"
	t.Run("inactive_operations", func(t *testing.T) {
		m, plugin := newEnrollment(t, "needs_login", cfg)
		commitRingYAMLForTest(t, m.paths, cfg, 0)
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
			t.Fatal(err)
		}
		login, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
		if err != nil || login.State != "pending" {
			t.Fatal(login.State, err)
		}
		plugin.signIn(t)
		var arms atomic.Int32
		m.stopAfterFunc = func(delay time.Duration, fire func()) *time.Timer {
			arms.Add(1)
			return time.AfterFunc(delay, fire)
		}
		if op, watch := m.prearmLoginCancel(login.ID); op == nil || watch == nil {
			t.Fatal("could not arm cancellation for the live operation")
		}
		if _, err := m.Login(t.Context(), LoginRequest{
			ID: wire.NewID(), Expected: login.AuthGeneration, ConfirmTailnet: "tn", OperationID: login.ID,
		}); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		started := make(chan struct{}, 2)
		unknown := asyncIngressAction(func() error {
			started <- struct{}{}
			_, err := m.CancelLogin(t.Context(), wire.NewID(), "unknown")
			return err
		})
		historical := asyncIngressAction(func() error {
			started <- struct{}{}
			_, err := m.CancelLogin(t.Context(), wire.NewID(), login.ID)
			return err
		})
		<-started
		<-started
		time.Sleep(HardExitWatchdog + 50*time.Millisecond)
		m.mu.Unlock()
		for _, done := range []<-chan error{unknown, historical} {
			if err := <-done; !errors.Is(err, ErrGeneration) {
				t.Fatal("invalid cancel:", err)
			}
		}
		if arms.Load() != 1 {
			t.Fatalf("invalid cancellation armed a watchdog: got %d arms, want one for the active operation", arms.Load())
		}
		if plugin.killed.Load() || plugin.c.exited() || m.Snapshot().Phase != "ready" {
			t.Fatal("an invalid operation disturbed a ready plugin")
		}
	})

	t.Run("active_operation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, plugin := newEnrollment(t, "needs_login", cfg)
			login, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID()})
			if err != nil || login.State != "pending" {
				t.Fatal(login.State, err)
			}
			fire := captureStopTimer(t, m)
			m.mu.Lock()
			done := asyncIngressAction(func() error {
				_, err := m.CancelLogin(t.Context(), wire.NewID(), login.ID)
				return err
			})
			(<-fire)()
			if !plugin.killed.Load() {
				t.Error("active login cancel had no watchdog while Manager.mu was held")
			}
			m.mu.Unlock()
			<-done
		})
	})
}

func TestOperationWatchdogRetiresAtPublishedReadback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p := newObservedIngressManager(t, ingressFixtureConfig)
		before, after := newIngressBarrier(t), newIngressBarrier(t)
		defer before.release()
		defer after.release()
		g := m.gates
		g.mu.Lock()
		publish := g.opts.Publish
		g.opts.Publish = func(ctx context.Context, gen uint64, denied []uint16, leases []wire.Lease) error {
			g.opts.Publish = publish
			if err := before.wait(ctx); err != nil {
				return err
			}
			if err := publish(ctx, gen, denied, leases); err != nil {
				return err
			}
			return after.wait(ctx)
		}
		g.mu.Unlock()
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
		if err != nil {
			t.Fatal(err)
		}
		<-before.entered
		live, ok := m.ingress.liveOps.Load(op.OperationID)
		if !ok {
			t.Fatal("operation missing while preparing")
		}
		w := live.(*ingressWork)
		fire := captureStopTimer(t, m)
		if watch := m.prearmOperation(w, time.Now().Add(HardExitWatchdog)); watch == nil {
			t.Fatal("could not prearm pending work")
		}
		fireBeforePublish := <-fire
		before.release()
		<-after.entered
		select {
		case <-w.done:
			t.Fatal("worker already completed before the test reached readback")
		default:
		}
		if watch := m.prearmOperation(w, time.Now().Add(HardExitWatchdog)); watch != nil {
			t.Fatal("a stale liveOps lookup armed a retired operation")
		}
		fireBeforePublish()
		if p.killed.Load() {
			t.Fatal("readback failed to retire the unclaimed watchdog")
		}
		res, err := m.Operation(t.Context(), op.OperationID, true)
		if err != nil || res.State != "succeeded" || res.LeaseID != op.LeaseID {
			t.Fatal("late cancellation did not observe successful publication", res, err)
		}
		after.release()
		checkIngressOperation(t, m, op, "succeeded")
	})
}

func TestConcurrentOperationCancelSharesProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, p := newIngressFixture(t)
		p.delayUntilCancelled = true
		proof := newIngressBarrier(t)
		defer proof.release()
		p.certificateCancel = func(ctx context.Context, _ uint64, _ wire.CertificateRequest) (wire.CertificateResponse, error) {
			err := proof.wait(ctx)
			return wire.CertificateResponse{State: "cancelled"}, err
		}
		op, err := m.ChangeService(t.Context(), "enable", "web", ingressConsent(webPlan(t, m)))
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		fire := captureStopTimer(t, m)
		cancel := func() error {
			got, err := m.Operation(t.Context(), op.OperationID, true)
			if err == nil && got.State != "cancelled" {
				return errors.New("cancel did not return the cancelled operation")
			}
			return err
		}
		first := asyncIngressAction(cancel)
		<-proof.entered
		expire := <-fire
		checkIngressOperation(t, m, op, "cancelled")
		second := asyncIngressAction(cancel)
		requireIngressWaiting(t, first)
		requireIngressWaiting(t, second)
		select {
		case <-fire:
			t.Fatal("duplicate cancellation armed a new watchdog")
		default:
		}
		proof.release()
		for _, result := range []<-chan error{first, second} {
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		}
		expire()
		if p.c.exited() || len(p.cancels) != 1 {
			t.Fatal("duplicate cancellation did not share the original proof")
		}
		fire = captureStopTimer(t, m)
		if err := pauseTestService(t.Context(), m, "web"); err != nil {
			t.Fatal("repeated pause", err)
		}
		if _, err := m.ChangeService(t.Context(), "disable", "web", IngressApproval{}); err != nil {
			t.Fatal("paused service could not be tombstoned", err)
		}
		journal, err := store.LoadRingServices(m.root)
		if err != nil || journal.Approvals["web"].ID != "" || journal.Approvals["web"].Revision == 0 {
			t.Fatal("disable did not write a tombstone", journal, err)
		}
		select {
		case <-fire:
			t.Fatal("inactive service armed a watchdog")
		default:
		}
	})
}

func TestTightenForApplyPausedServiceSlowCommitNeverKillsHealthyPlugin(t *testing.T) {
	const paused = `    api: {protocol: tcp, port: 8443, target: "127.0.0.1:3774", allow_peers: [n-client]}
`
	setup := func(t *testing.T) (*Manager, *observedIngressPlugin, IngressOperation, store.RingConfiguration) {
		t.Helper()
		m, base := stopWatchdogIngressFixture(t, tcpIngressConfig+paused)
		p := &observedIngressPlugin{ingressTestPlugin: base}
		p.c.PluginTransport = p
		p.c.kill = func() {
			p.killed.Store(true)
			p.Close()
		}
		if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); err != nil {
			t.Fatal(err)
		}
		web := enableWatchdogTestService(t, m, "web")
		enableWatchdogTestService(t, m, "api")
		if err := pauseTestService(t.Context(), m, "api"); err != nil {
			t.Fatal(err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID)
		cfg := cloneRingConfig(projectionPlan(m).config)
		delete(cfg.Inbound.Services, "api")
		return m, p, web, cfg
	}

	t.Run("contended_stops_lock", func(t *testing.T) {
		t.Parallel()
		m, p, web, cfg := setup(t)
		var arms atomic.Int32
		m.stopAfterFunc = func(d time.Duration, fn func()) *time.Timer {
			arms.Add(1)
			return time.AfterFunc(d, fn)
		}
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal("plan", err)
		}
		if len(plan.revoke) != 1 || plan.stop || plan.hash != plan.oldHash {
			t.Fatalf("unexpected plan for paused service removal: revoke=%d stop=%v hashEqual=%v",
				len(plan.revoke), plan.stop, plan.hash == plan.oldHash)
		}
		entered := make(chan struct{})
		m.mu.Lock()
		m.afterConfigDecision = func() { close(entered) }
		m.mu.Unlock()

		m.ingress.stops.Lock()
		done := asyncIngressAction(func() error { return m.TightenForApply(t.Context(), plan) })
		select {
		case <-entered:
		case err := <-done:
			m.ingress.stops.Unlock()
			t.Fatalf("TightenForApply missed afterConfigDecision: %v", err)
		case <-time.After(5 * time.Second):
			m.ingress.stops.Unlock()
			t.Fatal("TightenForApply never reached afterConfigDecision")
		}
		time.Sleep(HardExitWatchdog + 100*time.Millisecond)
		m.ingress.stops.Unlock()
		if err := <-done; !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("contended TightenForApply got %v, want ErrUnconfirmed", err)
		}
		if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
			t.Fatalf("contended stops lock for paused service armed/killed plugin: arms=%d killed=%v exited=%v",
				arms.Load(), p.killed.Load(), p.c.exited())
		}
		requireProjectionInventory(t, m, p, web.LeaseID)

		// Once contention clears, TightenForApply completes without arming a watchdog.
		m.mu.Lock()
		m.afterConfigDecision = nil
		m.mu.Unlock()
		plan, err = m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal("re-plan", err)
		}
		if err := m.TightenForApply(t.Context(), plan); err != nil {
			t.Fatal("retry TightenForApply", err)
		}
		if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
			t.Fatalf("retry TightenForApply armed/killed plugin: arms=%d killed=%v exited=%v",
				arms.Load(), p.killed.Load(), p.c.exited())
		}
		state, err := store.LoadRingServices(m.root)
		if a := state.Approvals["api"]; err != nil || a.ID != "" || a.Revision == 0 || state.Pending != "" {
			t.Fatalf("paused approval tombstone did not settle: %+v (%v)", state, err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID)
	})

	t.Run("slow_commit_read", func(t *testing.T) {
		t.Parallel()
		m, p, web, cfg := setup(t)
		var arms atomic.Int32
		m.stopAfterFunc = func(d time.Duration, fn func()) *time.Timer {
			arms.Add(1)
			return time.AfterFunc(d, fn)
		}
		release := m.BeginConfigApply()
		defer release()
		plan, err := m.PlanAppliedConfig(t.Context(), cfg, nil)
		if err != nil {
			t.Fatal("plan", err)
		}
		if len(plan.revoke) != 1 || plan.stop || plan.hash != plan.oldHash {
			t.Fatalf("unexpected plan for paused service removal: revoke=%d stop=%v hashEqual=%v",
				len(plan.revoke), plan.stop, plan.hash == plan.oldHash)
		}
		commitRead := newIngressBarrier(t)
		defer commitRead.release()
		var readOnce atomic.Bool
		m.mu.Lock()
		m.ingress.loadCommit = func(root *store.Root) (store.RingCommit, error) {
			if readOnce.CompareAndSwap(false, true) {
				_ = commitRead.wait(t.Context())
			}
			return store.LoadRingCommit(root)
		}
		m.mu.Unlock()

		done := asyncIngressAction(func() error { return m.TightenForApply(t.Context(), plan) })
		select {
		case <-commitRead.entered:
		case err := <-done:
			t.Fatalf("TightenForApply missed commit-read barrier: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("TightenForApply never reached commit-read barrier")
		}
		time.Sleep(HardExitWatchdog + 100*time.Millisecond)
		requireIngressWaiting(t, done)
		if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
			t.Fatalf("slow commit read for paused service armed/killed plugin: arms=%d killed=%v exited=%v",
				arms.Load(), p.killed.Load(), p.c.exited())
		}
		commitRead.release()
		if err := <-done; err != nil {
			t.Fatal("TightenForApply", err)
		}
		if arms.Load() != 0 || p.killed.Load() || p.c.exited() {
			t.Fatalf("TightenForApply armed/killed plugin after slow commit read: arms=%d killed=%v exited=%v",
				arms.Load(), p.killed.Load(), p.c.exited())
		}
		state, err := store.LoadRingServices(m.root)
		if a := state.Approvals["api"]; err != nil || a.ID != "" || a.Revision == 0 || state.Pending != "" {
			t.Fatalf("paused approval tombstone did not settle: %+v (%v)", state, err)
		}
		requireProjectionInventory(t, m, p, web.LeaseID)
	})
}
