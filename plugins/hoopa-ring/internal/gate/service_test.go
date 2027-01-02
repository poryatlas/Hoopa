package gate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

func TestServiceContinuity(t *testing.T) {
	w := web(t, 443, true)
	start := time.Now()
	var clock atomic.Int64
	w.m.clock = func() (time.Time, time.Duration, error) {
		elapsed := time.Duration(clock.Load())
		return start.Add(elapsed), elapsed, nil
	}
	tcp := w.lease("raw", 8443, time.Hour)
	asService(&tcp)
	tcp.TargetProof = w.l.TargetProof
	leases := []ipc.Lease{w.l, tcp}
	var gen uint64
	rotate := func(elapsed time.Duration) {
		gen++
		for i := range leases {
			l := &leases[i]
			l.Revision, l.GrantSeq = gen, gen
			l.End = uint64(start.Add(elapsed + 12*time.Hour).UnixMilli())
			l.TTL = uint64((12 * time.Hour).Milliseconds())
		}
		if _, _, err := w.m.RevokeInbound(gen, true); err != nil {
			t.Fatal(err)
		}
		if err := w.m.Validate(t.Context(), gen, inbound(leases...)); err != nil {
			t.Fatal(err)
		}
		w.open(t, gen, leases...)
	}
	rotate(0)
	client, server := w.upgrade(t, true)
	src, dst := w.connect(t, tcp)
	send(t, src, dst)
	for elapsed := 5 * time.Second; elapsed <= 96*time.Hour; elapsed += 5 * time.Second {
		clock.Store(int64(elapsed))
		if elapsed%(12*time.Hour-15*time.Minute) == 0 {
			rotate(elapsed)
			send(t, client, server)
			send(t, dst, src)
		}
		if elapsed == 48*time.Hour {
			next := webCertificate(t, 2)
			w.roots.AddCert(next.Leaf)
			w.cert.Store(next)
			fresh := w.tlsClient(t)
			if fresh.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != 2 {
				t.Fatal("fresh connection used old certificate")
			}
			fresh.Close()
		}
		if elapsed%time.Hour == 0 {
			send(t, server, client)
			send(t, src, dst)
		}
	}
	if gen != 9 {
		t.Fatal("unexpected rotation count", gen)
	}
	if err := w.m.Revoke(gen+1, "web"); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(2 * time.Second)
	closed(t, client, end)
	closed(t, server, end)
	send(t, src, dst)
	if _, flows := w.m.Counts(); flows != 1 {
		t.Fatal("unrelated flow lost")
	}
}

func TestT19GateLeaseIDBudget(t *testing.T) {
	h := setup(t)
	h.m.leaseIDLimit = 4
	stamp := time.Now()
	h.m.clock = func() (time.Time, time.Duration, error) { return stamp, time.Second, nil }
	var gen uint64
	activate := func(leases ...ipc.Lease) {
		t.Helper()
		gen++
		if err := h.m.Validate(t.Context(), gen, inbound(leases...)); err != nil {
			t.Fatal("prepare", err)
		}
		h.open(t, gen, leases...)
	}
	active := h.lease("holder", 8443, time.Hour)
	asService(&active)
	var err error
	active.TargetProof, err = h.m.TargetProof(t.Context(), active.Target)
	if err != nil {
		t.Fatal(err)
	}
	activate(active)
	client, target := h.connect(t, active)
	send(t, client, target)
	for range 25 {
		active.Revision++
		active.GrantSeq++
		activate(active)
	}
	for i := range 3 {
		old := h.lease("old-"+strconv.Itoa(i), uint16(8444+i), time.Hour)
		activate(active, old)
		gen++
		if err := h.m.Revoke(gen, old.ID); err != nil {
			t.Fatal("retire", err)
		}
		if err := h.m.Validate(t.Context(), gen, inbound(active, old)); !errors.Is(err, ErrLease) {
			t.Fatal("retired ID revived", err)
		}
		activate(active)
	}
	fifth := h.lease("fifth", 8447, time.Hour)
	if err := h.m.Validate(t.Context(), gen+1, inbound(active, fifth)); !errors.Is(err, ErrLeaseBudget) {
		t.Fatal("prepare accepted a fifth lease ID", err)
	}
	// Even a rejected replacement policy must leave the existing listener open.
	if err := h.m.Reconcile(t.Context(), gen+1, inbound(fifth)); !errors.Is(err, ErrLeaseBudget) {
		t.Fatal("activation accepted a fifth lease ID", err)
	}
	otherClient, otherTarget := h.connect(t, active)
	send(t, otherClient, otherTarget)
	send(t, target, client)
	if err := h.m.Revoke(gen+1, "unseen-revoke"); err != nil {
		t.Fatal("revoke of an unseen ID at capacity", err)
	}
	active.Revision++
	active.GrantSeq++
	activate(active)
	send(t, client, target)
	old := h.lease("old-0", 8444, time.Hour)
	if err := h.m.Validate(t.Context(), gen+1, inbound(active, old)); !errors.Is(err, ErrLease) {
		t.Fatal("later generation revived a retired ID", err)
	}
	if err := h.m.Revoke(gen+1, active.ID); err != nil {
		t.Fatal("revoke of a live lease at capacity", err)
	}
	if err := h.m.Revoke(gen + 2); err != nil {
		t.Fatal("revoke all at capacity", err)
	}
	if gates, flows := h.m.Counts(); gates != 0 || flows != 0 {
		t.Fatal("revocation left resources open", gates, flows)
	}
	closed(t, client, time.Now().Add(time.Second))
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	if len(h.m.retired) != 4 || !h.m.retired[active.ID] || !h.m.leaseIDsSealed {
		t.Fatal("lease ID budget or retention invariant violated", h.m.retired)
	}
}

func TestServiceGrantBoundaries(t *testing.T) {
	for _, change := range []string{"skip", "stale", "service", "revision", "target", "fqdn", "protocol", "kind", "expired", "rollback", "clock_gap", "ordinary_gate_cap"} {
		t.Run(change, func(t *testing.T) {
			w := web(t, 443, true)
			start := time.Now()
			var clock, boot atomic.Int64
			w.m.clock = func() (time.Time, time.Duration, error) {
				return start.Add(time.Duration(clock.Load())), time.Duration(boot.Load()), nil
			}
			l := w.l
			if change == "ordinary_gate_cap" {
				l.Kind = "gate"
				l.ServiceID = ""
				l.ServiceRevision, l.GrantSeq = 0, 0
			}
			w.open(t, 1, l)
			l.Revision++
			if l.Kind == "service" {
				l.GrantSeq++
			}
			l.End += 10000
			switch change {
			case "skip":
				l.Revision++
				l.GrantSeq++
			case "stale":
				l.Revision--
				l.GrantSeq--
			case "service":
				l.ServiceID = "replacement"
			case "revision":
				l.ServiceRevision++
			case "target":
				l.TargetProof = strings.Repeat("1", 64)
			case "fqdn":
				l.FQDN = "other.lab.ts.net"
			case "protocol":
				l.Protocol = "tcp"
				l.FQDN = ""
			case "kind":
				l.Kind = "gate"
				l.GrantSeq, l.ServiceRevision = 0, 0
				l.ServiceID = ""
			case "expired":
				clock.Store(int64(time.Hour + time.Second))
				boot.Store(clock.Load())
			case "rollback":
				clock.Store(int64(-time.Second))
			case "clock_gap":
				boot.Store(int64(3 * time.Second))
			case "ordinary_gate_cap":
				clock.Store(int64(30 * time.Minute))
				boot.Store(clock.Load())
				l.TTL = uint64((12 * time.Hour).Milliseconds())
				l.End = uint64(start.Add(12*time.Hour + time.Minute).UnixMilli())
			}
			if err := w.m.Validate(t.Context(), 2, inbound(l)); !errors.Is(err, ErrLease) {
				t.Fatalf("accepted unsafe prepare: %v", err)
			}
			if err := w.m.Reconcile(t.Context(), 2, inbound(l)); !errors.Is(err, ErrLease) {
				t.Fatalf("accepted unsafe grant: %v", err)
			}
			w.assertEmpty(t)
		})
	}
}

func TestServiceOldTimerAndMissedRotation(t *testing.T) {
	h := setup(t)
	l := h.lease("svc", 8443, 500*time.Millisecond)
	asService(&l)
	var err error
	l.TargetProof, err = h.m.TargetProof(t.Context(), l.Target)
	if err != nil {
		t.Fatal(err)
	}
	h.open(t, 1, l)
	a, b := h.connect(t, l)
	send(t, a, b)
	l.Revision++
	l.GrantSeq++
	l.TTL = 1000
	l.End = uint64(time.Now().Add(time.Second).UnixMilli())
	h.open(t, 2, l)
	time.Sleep(600 * time.Millisecond)
	send(t, b, a)
	end := time.Now().Add(2 * time.Second)
	closed(t, b, end)
	closed(t, a, end)
	l.GrantSeq++
	l.Revision++
	l.End = uint64(time.Now().Add(time.Second).UnixMilli())
	if err := h.m.Reconcile(t.Context(), 3, inbound(l)); err != ErrLease {
		t.Fatal("late renewal revived service", err)
	}
}

func TestTargetProofRebindAndProgram(t *testing.T) {
	h := setup(t)
	h.m.owner = LoopbackOwner
	target := h.backend.Addr().String()
	one, err := h.m.TargetProof(t.Context(), target)
	if err != nil || len(one) != 64 {
		t.Fatal("no target proof", err)
	}
	l := h.lease("bound", 8443, time.Minute)
	asService(&l)
	l.TargetProof = one
	h.open(t, 1, l)
	src, dst := h.connect(t, l)
	send(t, src, dst)
	if err := h.m.Revoke(2); err != nil {
		t.Fatal(err)
	}
	h.backend.Close()
	if _, err := h.m.TargetProof(t.Context(), target); err == nil {
		t.Fatal("missing target readable")
	}
	ln, err := net.Listen("tcp4", target)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	two, err := h.m.TargetProof(t.Context(), target)
	if err != nil || two == one {
		t.Fatal("new listener inherited proof", err)
	}
	l.ID = "new"
	if err := h.m.Validate(t.Context(), 3, inbound(l)); err != ErrTarget {
		t.Fatal("old approval survived rebind", err)
	}
	if _, err := h.m.TargetProof(t.Context(), "localhost:443"); err == nil {
		t.Fatal("non-literal target")
	}
}

func TestProgramDigestAndOwnerEvidence(t *testing.T) {
	path := t.TempDir() + "/app"
	var cache executableCache
	if err := os.WriteFile(path, []byte("one"), 0700); err != nil {
		t.Fatal(err)
	}
	one, err := cache.digest(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("updated"), 0700); err != nil {
		t.Fatal(err)
	}
	two, err := cache.digest(t.Context(), path)
	if err != nil || one == two {
		t.Fatal("program update not recognized", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.digest(t.Context(), path); err == nil {
		t.Fatal("missing executable cached")
	}
	h := setup(t)
	h.m.owner = func(context.Context, netip.AddrPort, net.Conn) (string, error) {
		return "v1:linux:uid=" + strconv.Itoa(os.Geteuid()) + ":inodes=42", nil
	}
	if _, err := h.m.TargetProof(t.Context(), h.backend.Addr().String()); err == nil {
		t.Fatal("UID without process accepted")
	}
}
