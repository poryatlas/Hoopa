package gate

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

// Simulate a 250ms suspend hidden by a simultaneous UTC correction. No
// supervisor event or timer is required before admission and forwarding stop.
func TestClockMaskedSuspend(t *testing.T) {
	for _, phase := range []string{"admission", "tcp_upload", "tcp_download", "wss_upload", "wss_download"} {
		t.Run(phase, func(t *testing.T) {
			w := web(t, 443, true)
			start := time.Now()
			var wake atomic.Bool
			w.m.clock = func() (time.Time, time.Duration, error) {
				if wake.Load() {
					return start.Add(time.Second), time.Second + ipc.WakeThreshold, nil
				}
				return start, 0, nil
			}
			var client, target net.Conn
			switch phase {
			case "admission", "tcp_upload", "tcp_download":
				l := w.lease("tcp", 8443, time.Hour)
				w.open(t, 1, l)
				if phase == "admission" {
					wake.Store(true)
					client = w.client(t, l)
				} else {
					client, target = w.connect(t, l)
					send(t, client, target)
					send(t, target, client)
				}
			default:
				w.open(t, 1, w.l)
				client, target = w.upgrade(t, true)
			}
			until := time.Now().Add(2 * time.Second)
			if target == nil {
				closed(t, client, until)
				w.assertNoDial(t)
			} else {
				src, dst := client, target
				if phase == "tcp_download" || phase == "wss_download" {
					src, dst = dst, src
				}
				src.SetWriteDeadline(until)
				wake.Store(true)
				// Either local write outcome is valid. No byte may be
				// delivered to the peer on the other side of the proxy.
				_, _ = src.Write([]byte("after wake"))
				closed(t, dst, until)
				closed(t, src, until)
			}
			wake.Store(false)
			w.m.mu.Lock()
			stamp := w.m.readLocked()
			w.m.mu.Unlock()
			if !stamp.at.IsZero() {
				t.Fatal("clock recovery revived the old instance")
			}
			w.assertEmpty(t)
		})
	}
}

// Proves active Gate TCP/HTTPS/WSS flows, TLS handshakes, and async dial returns
// fail immediately via the lock-free admission check when the IPC heartbeat
// deadline expires or IdentityValid flips false, even while the Gate's own lease
// still has 1 hour remaining, with zero deadlock under -race.
func TestGateFlowEnforcesIPCHeartbeatAndIdentityLockFree(t *testing.T) {
	for _, trigger := range []string{"heartbeat_expired", "identity_invalid"} {
		for _, phase := range []string{"tcp_upload", "tcp_download", "wss_upload", "wss_download", "tls_handshake", "async_dial_return"} {
			t.Run(trigger+"/"+phase, func(t *testing.T) {
				w := web(t, 443, true)
				start := time.Now()
				var elapsedMS atomic.Int64
				w.m.clock = func() (time.Time, time.Duration, error) {
					d := time.Duration(elapsedMS.Load()) * time.Millisecond
					return start.Add(d), d, nil
				}

				// Publish an immutable lock-free AdmissionState with a 13s heartbeat cutoff
				// while every Gate lease below has a full 1-hour lifetime.
				liveEnd := start.Add(13 * time.Second)
				var state atomic.Pointer[ipc.AdmissionState]
				state.Store(&ipc.AdmissionState{
					Fenced:        false,
					InstanceID:    "test-instance",
					Generation:    1,
					LiveDeadline:  ipc.Cutoff{Boot: 13 * time.Second, Mono: liveEnd, UTC: uint64(liveEnd.UnixMilli())},
					IdentityValid: true,
					First:         ipc.ClockReading{Time: start, Boot: 0},
					Last:          ipc.ClockReading{Time: start, Boot: 0},
				})

				var fenced atomic.Bool
				w.m.SetAdmissionCheck(func(now ipc.ClockReading) error {
					if fenced.Load() {
						return ipc.ErrAdmissionFenced
					}
					st := state.Load()
					if st == nil || st.Fenced || !st.IdentityValid {
						fenced.Store(true)
						return ipc.ErrAdmissionFenced
					}
					if !st.LiveDeadline.Active() || st.LiveDeadline.Expired(now) {
						fenced.Store(true)
						return ipc.ErrDeadlineExpired
					}
					return nil
				})

				// Exercise concurrent lock-free readers/writers under -race to verify zero deadlock.
				stopRace := make(chan struct{})
				var raceWG sync.WaitGroup
				raceWG.Go(func() {
					for {
						select {
						case <-stopRace:
							return
						default:
							_, _ = w.m.Counts()
							_ = state.Load()
						}
					}
				})
				defer func() {
					close(stopRace)
					raceWG.Wait()
				}()

				trip := func() {
					if trigger == "heartbeat_expired" {
						// Advance by 13s so IPC heartbeat expires while the 1h Gate lease is still valid.
						elapsedMS.Store(13000)
						return
					}
					cur := *state.Load()
					cur.IdentityValid = false
					state.Store(&cur)
				}

				until := time.Now().Add(2 * time.Second)
				switch phase {
				case "tcp_upload", "tcp_download":
					l := w.lease("tcp", 8443, time.Hour)
					w.open(t, 1, l)
					client, target := w.connect(t, l)
					send(t, client, target)
					send(t, target, client)
					src, dst := client, target
					if phase == "tcp_download" {
						src, dst = dst, src
					}
					src.SetWriteDeadline(until)
					trip()
					_, _ = src.Write([]byte("after ipc cutoff"))
					closed(t, dst, until)
					closed(t, src, until)

				case "wss_upload", "wss_download":
					w.open(t, 1, w.l)
					client, target := w.upgrade(t, true)
					src, dst := client, target
					if phase == "wss_download" {
						src, dst = dst, src
					}
					src.SetWriteDeadline(until)
					trip()
					_, _ = src.Write([]byte("after ipc cutoff"))
					closed(t, dst, until)
					closed(t, src, until)

				case "tls_handshake":
					w.open(t, 1, w.l)
					trip()
					c := tls.Client(w.client(t, w.l), &tls.Config{RootCAs: w.roots, ServerName: testHost})
					c.SetDeadline(until)
					if err := c.Handshake(); err == nil {
						t.Fatal("TLS handshake succeeded after IPC admission failure")
					}
					w.assertNoDial(t)

				case "async_dial_return":
					entered := make(chan struct{})
					release := make(chan struct{})
					baseDial := w.m.dial
					w.m.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
						close(entered)
						<-release
						// Dial returns a live loopback socket AFTER IPC admission has already failed.
						return baseDial(context.Background(), network, addr)
					}
					l := w.lease("tcp", 8443, time.Hour)
					w.open(t, 1, l)
					client := w.client(t, l)
					<-entered
					trip()
					close(release)
					closed(t, client, until)
					// If the backend accepted the dial right before Gate closed it on return,
					// it must be immediately closed with zero bytes forwarded.
					w.backend.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
					if dst, err := w.backend.Accept(); err == nil {
						defer dst.Close()
						closed(t, dst, until)
					}
				}

				if !fenced.Load() {
					t.Fatal("IPC admission check was not triggered on data path")
				}
				waitEmpty(t, w, until)
			})
		}
	}
}

func waitEmpty(t *testing.T, w *webGate, until time.Time) {
	t.Helper()
	for {
		w.m.mu.Lock()
		live, pending, conns := len(w.m.live), w.m.pending, w.m.connections
		w.m.mu.Unlock()
		if live == 0 && pending == 0 && conns == 0 {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("live=%d pending=%d connections=%d", live, pending, conns)
		}
		time.Sleep(time.Millisecond)
	}
}

// Regression test for B-P1-7: any locally detected clock failure, backward jump,
// or untrusted elapsed sample in gate/clock.go must immediately invoke
// onClockFault without short-circuiting before fencing IPC.
func TestGateLocalClockFaultInvokesCallback(t *testing.T) {
	for _, faultKind := range []string{"clock_error", "backward_jump", "masked_250ms_suspend"} {
		t.Run(faultKind, func(t *testing.T) {
			w := web(t, 443, true)
			start := time.Now()
			var mode atomic.Int32
			w.m.clock = func() (time.Time, time.Duration, error) {
				switch mode.Load() {
				case 1:
					return time.Time{}, 0, errors.New("clock_read_failed")
				case 2:
					return start.Add(-10 * time.Millisecond), 0, nil
				case 3:
					return start.Add(time.Second), time.Second + ipc.WakeThreshold, nil
				default:
					return start.Add(50 * time.Millisecond), 50 * time.Millisecond, nil
				}
			}

			var faultCalls atomic.Int32
			var lastFault atomic.Pointer[error]
			w.m.SetClockFault(func(err error) {
				faultCalls.Add(1)
				lastFault.Store(&err)
			})

			l := w.lease("tcp", 8443, time.Hour)
			w.open(t, 1, l)
			client, target := w.connect(t, l)
			send(t, client, target)

			switch faultKind {
			case "clock_error":
				mode.Store(1)
			case "backward_jump":
				mode.Store(2)
			case "masked_250ms_suspend":
				mode.Store(3)
			}

			until := time.Now().Add(2 * time.Second)
			client.SetWriteDeadline(until)
			_, _ = client.Write([]byte("trigger fault"))
			closed(t, target, until)
			closed(t, client, until)

			if faultCalls.Load() == 0 || lastFault.Load() == nil || *lastFault.Load() == nil {
				t.Fatalf("onClockFault was not invoked for %s", faultKind)
			}
			waitEmpty(t, w, until)
		})
	}
}
