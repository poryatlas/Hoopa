package daemon

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func (l *ringLab) up() {
	l.t.Helper()
	raw, exit := l.command("ring", "up", "--mode", "outbound-only", "--for", "1h")
	var reply us1RPC
	us1Must(l.t, json.Unmarshal(raw, &reply))
	if exit == 6 && reply.Error != nil && reply.Error.Code == "needs_login" {
		l.expect(l.pinned, dbName, "")
		l.cliJSON(6, "ring", "status", "--require-ready")
		l.cliJSON(0, "ring", "login", "--confirm-tailnet", "tn-example")
		l.cliJSON(0, "ring", "up", "--mode", "outbound-only", "--for", "1h")
	} else if exit != 0 {
		l.t.Fatalf("up exit %d: %s", exit, raw)
	}
	l.cliJSON(0, "ring", "status", "--require-ready")
}

const (
	dbName        = "db.lab-example.ts.net"
	dbAlias       = "db.corp.internal"
	selectedAlias = "pick.fixture.test"
)

func (l *ringLab) expect(port uint16, host, want string) {
	l.t.Helper()
	if got := l.fetch(port, host); got != want {
		l.t.Fatalf("%s via %d: got %q want %q", host, port, got, want)
	}
}

func (l *ringLab) selectDaily(node, want string) {
	l.t.Helper()
	puts, reads := l.puts.Load(), l.reads.Load()
	l.cliJSON(0, "select", "daily", node)
	sel, err := readSelections(l.state)
	us1Must(l.t, err)
	if saved := sel.Routes["daily"]; saved.DesiredNode != node || saved.EffectiveNode != node || saved.FallbackActive || l.puts.Load() != puts+1 || l.reads.Load() < reads+2 {
		l.t.Fatalf("unverified selection %q", node)
	}
	l.expect(l.daily, selectedAlias, want)
	l.expect(l.daily, dbAlias, "PEER")
}

func (l *ringLab) deny(reason string, disable func()) {
	t := l.t
	t.Helper()
	l.resetCanaries()
	_, done := l.frames(l.daily, dbAlias)
	select {
	case <-done:
		t.Fatal("stream ended before " + reason)
	default:
	}
	start := time.Now()
	disable()
	var elapsed time.Duration
	select {
	case end := <-done:
		elapsed = end.Sub(start)
	case <-time.After(time.Until(start.Add(2 * time.Second))):
		t.Fatal("stream survived " + reason)
	}
	if elapsed < 0 || elapsed > 2*time.Second {
		t.Fatalf("%s teardown: %v", reason, elapsed)
	}
	l.expect(l.daily, dbName, "")
	l.expect(l.daily, dbAlias, "")
	l.expect(l.daily, selectedAlias, "")
	l.expect(l.pinned, dbName, "")
	l.expect(l.pinned, "127.0.0.1", "")
	tcp, http, udp, dns, proxy := l.directTCP.Load(), l.directHTTP.Load(), l.dnsUDP.Load(), l.dnsTCP.Load(), l.proxy.request.Load()
	t.Logf("%s closure=%s direct TCP/HTTP=%d/%d DNS UDP/TCP=%d/%d alternate proxy=%d", reason, elapsed, tcp, http, udp, dns, proxy)
	if tcp+http+udp+dns+proxy != 0 {
		t.Fatal("denied traffic escaped Ring")
	}
}

func TestUS1RingReach(t *testing.T) {
	l := newRingLab(t)
	baseline := l.record().ProcessIdentity
	reloads := l.reloads.Load()
	publication, err := store.ReadRuntimeState(l.state, l.paths.ConfigDir)
	us1Must(t, err)
	ctx := t.Context()
	go func() {
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for i := 1; ; i++ {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			select {
			case <-ctx.Done():
				return
			case l.proxy.chunks <- fmt.Sprintf("%d\n", i):
			}
		}
	}()
	count, ended := l.frames(l.stream, "stream.fixture.test")
	l.expect(l.daily, selectedAlias, "PROXY")
	l.up()
	h := l.identity()
	t.Logf("one managed identity H alongside %d lab peers", len(l.Peers))
	l.audit()
	reach := func() {
		t.Helper()
		l.expect(l.daily, dbName, "PEER")
		l.expect(l.daily, dbAlias, "PEER")
		l.expect(l.pinned, dbName, "PEER")
	}
	reach()
	l.selectDaily("ring", "PEER")
	l.selectDaily("primary::fixture", "PROXY")
	l.selectDaily("ring", "PEER")
	l.deny("down", func() { l.cliJSON(0, "ring", "down") })
	var stopped struct{ Plugin, Bridge struct{ State string } }
	us1Must(t, json.Unmarshal(l.cliJSON(0, "ring", "status").Data, &stopped))
	if stopped.Plugin.State != "stopped" || stopped.Bridge.State != "rejecting" {
		t.Fatalf("after down: %+v", stopped)
	}
	l.up()
	if l.identity() != h {
		t.Fatal("H changed across restart")
	}
	reach()
	configure := func(peers, extra string) {
		t.Helper()
		l.config(peers, extra)
		l.apply(0, 0)
	}
	l.deny("allowed_peers=[]", func() { configure("[]", ""); l.up() })
	configure("[n-db]", "")
	l.up()
	reach()
	// Per T081 (FR-008 / FR-011): an alias targeting an unknown/offline peer
	// must NOT block activating other authorized peers; dialing that alias must
	// still fail closed with zero direct/DNS/proxy leaks.
	l.resetCanaries()
	configure("[n-db,n-admin,n-missing]", "    missing.corp.internal: n-missing\n")
	l.up()
	reach()
	for _, port := range []uint16{l.daily, l.pinned} {
		if body := l.fetch(port, "missing.corp.internal"); body != "" {
			t.Fatalf("unknown alias on port %d unexpectedly reached %q", port, body)
		}
	}
	for _, c := range []struct {
		name string
		n    int64
	}{{"directTCP", l.directTCP.Load()}, {"directHTTP", l.directHTTP.Load()}, {"dnsUDP", l.dnsUDP.Load()}, {"dnsTCP", l.dnsTCP.Load()}, {"alternateProxy", l.proxy.request.Load()}} {
		if c.n != 0 {
			t.Fatalf("unknown alias leaked %s=%d", c.name, c.n)
		}
	}
	configure("[n-db]", "")
	l.up()
	reach()
	// Ambiguous / native .ts.net alias collision still fails closed at policy check.
	l.deny("ambiguous alias", func() {
		configure("[n-db,n-admin,n-missing]", "    db.lab-example.ts.net: n-admin\n")
		reply := l.cliJSON(6, "ring", "up", "--mode", "outbound-only", "--for", "1h")
		if reply.Error == nil || reply.Error.Code != "peer_denied" {
			t.Fatalf("ambiguous alias: %v", reply.Error)
		}
	})
	configure("[n-db]", "")
	l.up()
	reach()
	l.deny("warm peer withdrawal", func() {
		res, err := l.client.Post(l.Admin+"/admin/withdraw-peer", "application/json", strings.NewReader(`{"peer":"n-db"}`))
		us1Must(t, err)
		defer res.Body.Close()
		if res.StatusCode != 204 {
			t.Fatalf("withdraw status %d", res.StatusCode)
		}
	})
	if l.identity() != h {
		t.Fatal("unexpected second identity")
	}
	l.audit()
	l.cliJSON(0, "ring", "logout")
	binding, err := store.FrozenRingBinding(l.state)
	us1Must(t, err)
	if binding != (store.RingTailnetBinding{}) {
		t.Fatal("confirmed logout left binding")
	}
	final, err := store.ReadRuntimeState(l.state, l.paths.ConfigDir)
	us1Must(t, err)
	if final.Generation != publication.Generation || final.ActiveSnapshotID != publication.ActiveSnapshotID || l.record().ProcessIdentity != baseline || l.reloads.Load() != reloads {
		t.Fatal("Ring changed the Mihomo process or publication")
	}
	before := count.Load()
	v2MihomoEventually(t, "unrelated stream still flowing", func() bool { return count.Load() > before })
	select {
	case <-ended:
		t.Fatal("unrelated stream ended")
	default:
	}
	t.Logf("Mihomo pid=%d generation=%d reloads=%d contiguous frames=%d dropped=0", baseline.PID, final.Generation, l.reloads.Load()-reloads, count.Load())
}
