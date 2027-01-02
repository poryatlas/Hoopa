package gate

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Simulate a 10ms suspend hidden by a simultaneous UTC correction. No
// supervisor event or timer is required before admission and forwarding stop.
func TestClockMaskedSuspend(t *testing.T) {
	for _, phase := range []string{"admission", "tcp_upload", "tcp_download", "wss_upload", "wss_download"} {
		t.Run(phase, func(t *testing.T) {
			w := web(t, 443, true)
			start := time.Now()
			var wake atomic.Bool
			w.m.clock = func() (time.Time, time.Duration, error) {
				if wake.Load() {
					return start.Add(time.Second), time.Second + 10*time.Millisecond, nil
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
