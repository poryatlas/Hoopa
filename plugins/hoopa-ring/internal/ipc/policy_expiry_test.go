package ipc

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type expiryResources struct {
	changes chan Capabilities
	ends    [3]net.Conn
}

func (*expiryResources) Prepare(context.Context, uint64, Policy) string { return "" }
func (*expiryResources) Activate(context.Context, uint64, Policy) (any, string) {
	return bindings(), ""
}
func (r *expiryResources) Revoke(_ uint64, k Capabilities, _, _ []string) (any, string) {
	for i, keep := range []bool{k.Outbound, k.Inbound, k.Relay} {
		if !keep {
			r.ends[i].Close()
		}
	}
	r.changes <- k
	return bindings(), ""
}

func TestAutonomousCapabilityExpiry(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	var elapsed atomic.Int64
	s.sample = func() sample {
		d := time.Duration(elapsed.Load())
		return sample{now.Add(d), now.boot + d}
	}
	r := &expiryResources{changes: make(chan Capabilities, 4)}
	var peers [3]net.Conn
	for i := range peers {
		r.ends[i], peers[i] = net.Pipe()
		defer r.ends[i].Close()
		defer peers[i].Close()
	}
	s.hooks.Resources = r
	s.live = after(now, lifetime)
	s.started, s.confirmed = true, true
	s.gen, s.phase = 5, "COMMITTED"
	s.effective = Capabilities{true, true, true}
	s.desired = s.effective
	p := testPolicy(uint64(now.UnixMilli()))
	p.Inbound.Enabled, p.Relay.Enabled, p.Diagnostics.Explicit = true, true, true
	s.active = &grant{policy: p, outer: after(now, 4*time.Second), limits: [4]cutoff{after(now, 2*time.Second), after(now, time.Second), after(now, 3*time.Second), after(now, 4*time.Second)}}
	s.leases["gate"] = leaseDeadline{end: after(now, 4*time.Second)}
	go s.monitor()
	for i, want := range []Capabilities{{true, false, true}, {false, false, true}, {}} {
		elapsed.Store(int64(time.Duration(i+1) * time.Second))
		select {
		case got := <-r.changes:
			if got != want {
				t.Fatalf("resources retained %+v, want %+v", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("monitor missed expiry")
		}
		s.mu.Lock()
		ok := s.gen == 5 && s.effective == want && s.desired == want && s.closed["gate"] && s.active.policy.Diagnostics.Explicit == want.Outbound
		s.mu.Unlock()
		if !ok || (s.ctx.Err() != nil) != (want == (Capabilities{})) {
			t.Fatal("wrong authorization or exit after expiry", i)
		}
		for j, keep := range []bool{want.Outbound, want.Inbound, want.Relay} {
			peers[j].SetReadDeadline(time.Now().Add(10 * time.Millisecond))
			_, err := peers[j].Read(make([]byte, 1))
			timeout, ok := err.(net.Error)
			if keep != (ok && timeout.Timeout()) {
				t.Fatalf("step %d socket %d: %v", i, j, err)
			}
		}
	}
}
