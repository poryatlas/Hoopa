package doctor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func (o *observation) add(rows []Connection, before, after map[netip.AddrPort]platform.SocketPair, end time.Time) {
	o.recordSockets(before)
	o.recordRows(rows)
	o.recordSockets(after)
	o.join(rows, before, after, end)
}

func TestV3DoctorObserve(t *testing.T) {
	if endpoint := os.Getenv("HOOPA_TEST_V3_OBSERVE"); endpoint != "" {
		addr, err := netip.ParseAddrPort(endpoint)
		if err != nil || !addr.Addr().IsLoopback() {
			os.Exit(2)
		}
		c, err := net.DialTimeout("tcp", endpoint, time.Second)
		if err != nil {
			os.Exit(3)
		}
		c.Write([]byte("fixture"))
		io.Copy(io.Discard, c)
		c.Close()
		os.Exit(37)
	}
	for _, name := range []string{"nonzero_exit", "ambiguous_match", "sample_limit", "publication_changed", "fatal", "timeout"} {
		t.Run(name, func(t *testing.T) { observeFixture(t, name) })
	}

	for _, s := range []string{"[::1]:80", "127.0.0.1:443", "example.invalid.:123", "host:65535"} {
		if !ValidDestination(s) {
			t.Error(s)
		}
	}
	for _, s := range []string{"::1:80", "[bad]:80", "host:65536", "user@host:1", "host:0", "host", "https://host:80", ":1", "host:2/", "host:2?x", "x..y:80", " host:80", "[fe80::1%lo]:80"} {
		if ValidDestination(s) {
			t.Error(s)
		}
	}
	b := Binding{Resolved: route.ResolvedRoute{Route: "work", Type: route.Pinned}, Manifest: store.SnapshotRoute{GroupName: "hoopa-route::work", Candidates: []string{"feed::one", "feed::two"}}}
	source := netip.MustParseAddrPort("127.0.0.1:34215")
	now := time.Now()
	stable := map[netip.AddrPort]platform.SocketPair{source: {Child: "1", Core: "2"}}
	first := Connection{ID: "id", Route: "work", Source: "[::ffff:127.0.0.1]:34215", Network: "tcp", Destination: "Host.Invalid.:443", Start: now.UTC().Format(time.RFC3339Nano), Chains: []string{"feed::one", "hoopa-route::work"}, Upload: 42}
	t.Run("interrupted_interval", func(t *testing.T) {
		window := newObservation(b, "host.invalid:443", nil, now.Add(-time.Second))
		window.recordSockets(stable)
		window.recordRows([]Connection{first})
		if got := window.result(); got.Verdict != "unknown" {
			t.Fatal("partial interval promoted", got)
		}
		window.add([]Connection{first}, stable, stable, now)
		if got := window.result(); got.Verdict != "verified" {
			t.Fatal("complete interval ignored", got)
		}
		window.recordSockets(map[netip.AddrPort]platform.SocketPair{source: {Child: "3", Core: "4"}})
		if got := window.result(); got.Check.Reason != "ambiguous_match" {
			t.Fatal("socket replacement ignored", got)
		}
	})
	t.Run("counters_after_close", func(t *testing.T) {
		for _, tc := range []struct {
			upload, download uint64
			want             string
		}{
			{53, 11, "correlated"}, {50, 11, "ambiguous_match"}, {53, 9, "ambiguous_match"},
		} {
			window := newObservation(b, "host.invalid:443", nil, now.Add(-time.Second))
			window.add([]Connection{first}, stable, stable, now)
			next := first
			next.Upload, next.Download = 52, 10
			window.add([]Connection{next}, nil, nil, now)
			next.Upload, next.Download = tc.upload, tc.download
			window.add([]Connection{next}, nil, nil, now)
			if got := window.result(); got.Check.Reason != tc.want {
				t.Errorf("counters %d/%d: %+v", tc.upload, tc.download, got)
			}
		}
	})
	t.Run("socket_reuse_before_join", func(t *testing.T) {
		for _, pair := range []platform.SocketPair{stable[source], {Child: "3", Core: "2"}, {Child: "1", Core: "4"}} {
			window := newObservation(b, "host.invalid:443", nil, now.Add(-time.Second))
			window.add([]Connection{first}, nil, stable, now)
			next := map[netip.AddrPort]platform.SocketPair{source: pair}
			window.add([]Connection{first}, next, next, now)
			want := "ambiguous_match"
			if pair == stable[source] {
				want = "correlated"
			}
			if got := window.result(); got.Check.Reason != want {
				t.Errorf("pair %v: %+v", pair, got)
			}
		}
	})
	t.Run("chain_drift_before_socket_join", func(t *testing.T) {
		window := newObservation(b, "host.invalid:443", nil, now.Add(-time.Second))
		other := first
		other.Chains = []string{"feed::two", "hoopa-route::work"}
		window.add([]Connection{first}, nil, stable, now)
		window.add([]Connection{other}, nil, stable, now)
		window.add([]Connection{other}, stable, stable, now)
		if got := window.result(); got.Verdict != "unknown" || got.Check.Reason != "ambiguous_match" {
			t.Fatal(got)
		}
	})
	t.Run("duplicate_before_socket_join", func(t *testing.T) {
		window := newObservation(b, "host.invalid:443", nil, now.Add(-time.Second))
		window.add([]Connection{first, first}, nil, stable, now)
		window.add([]Connection{first}, stable, stable, now)
		if got := window.result(); got.Verdict != "unknown" || got.Check.Reason != "ambiguous_match" {
			t.Fatal(got)
		}
	})
	for _, tc := range []struct{ name, reason string }{
		{"stable", "correlated"}, {"second_unproven", "ambiguous_match"}, {"first_unproven", "ambiguous_match"}, {"id_reused", "ambiguous_match"}, {"owner_drift", "ambiguous_match"}, {"decreasing_download", "ambiguous_match"}, {"distinct_source", "correlated"}, {"shared_source", "ambiguous_match"}, {"preexisting", "ambiguous_match"}, {"baseline_source", "ambiguous_match"}, {"two_ids", "ambiguous_match"}, {"duplicate", "ambiguous_match"}, {"regressed", "ambiguous_match"}, {"replaced", "ambiguous_match"}, {"changed_chain", "ambiguous_match"}, {"udp", "network_mismatch"}, {"unknown_network", "network_mismatch"}, {"wrong_host", "destination_mismatch"}, {"zero", "no_client_observed"}, {"old", "no_client_observed"}, {"future", "no_client_observed"}, {"short", "no_client_observed"}, {"reject", "unproven_chain"}, {"foreign_hop", "unproven_chain"}, {"multiple", "unproven_chain"}, {"direct_host", "unproven_chain"}, {"direct_loopback", "unproven_chain"}, {"conflict", "pinned_path_conflict"}, {"rule", "correlated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, selected, dest := first, b, "host.invalid:443"
			var baseline []Connection
			before, after := stable, stable
			switch tc.name {
			case "decreasing_download":
				conn.Download = 10
			case "preexisting":
				baseline = []Connection{{ID: conn.ID}}
			case "baseline_source":
				baseline = []Connection{{ID: "old", Source: conn.Source}}
			case "udp":
				conn.Network = "udp"
			case "unknown_network":
				conn.Network = ""
			case "wrong_host":
				conn.Destination = "other.invalid:443"
			case "zero":
				conn.Upload = 0
			case "old":
				conn.Start = now.Add(-2 * time.Second).Format(time.RFC3339Nano)
			case "future":
				conn.Start = now.Add(2 * time.Second).Format(time.RFC3339Nano)
			case "short":
				before = nil
			case "reject":
				conn.Chains = []string{"REJECT"}
			case "foreign_hop":
				conn.Chains = []string{"feed::one", "other"}
			case "multiple":
				conn.Chains = []string{"feed::one", "feed::two"}
			case "direct_host", "direct_loopback", "conflict", "rule":
				conn.Chains = []string{"DIRECT"}
				if tc.name == "rule" {
					selected.Resolved.Type = route.RuleRouted
				}
				if tc.name == "direct_loopback" {
					dest = "127.0.0.1:443"
				}
				if tc.name == "conflict" {
					dest = "192.0.2.1:443"
				}
				conn.Destination = dest
			}
			window := newObservation(selected, dest, baseline, now.Add(-time.Second))
			rows := []Connection{conn}
			switch tc.name {
			case "distinct_source", "shared_source", "duplicate":
				second := conn
				if tc.name != "duplicate" {
					second.ID = "else"
					second.Route = "other"
				}
				if tc.name == "distinct_source" {
					second.Source = "127.0.0.1:1111"
				}
				rows = append(rows, second)
			}
			switch tc.name {
			case "first_unproven":
				rows[0].Chains = nil
			case "id_reused":
				rows[0].Route = "else"
				rows[0].Source = "127.0.0.1:1111"
			}
			window.add(rows, before, after, now)
			if tc.name != "zero" {
				conn.Upload++
			}
			switch tc.name {
			case "second_unproven":
				conn.Chains = nil
				conn.ID = "second"
				conn.Source = "127.0.0.1:35000"
				before = map[netip.AddrPort]platform.SocketPair{netip.MustParseAddrPort(conn.Source): {Child: "4", Core: "5"}}
				after = before
			case "decreasing_download":
				conn.Download = 0
			case "owner_drift":
				after = map[netip.AddrPort]platform.SocketPair{source: {Child: "1", Core: "6"}}
			case "two_ids":
				conn.ID = "new"
			case "regressed":
				conn.Upload = 3
			case "replaced":
				before = map[netip.AddrPort]platform.SocketPair{source: {Child: "3", Core: "2"}}
				after = before
			case "changed_chain":
				conn.Chains = []string{"feed::two"}
			}
			window.add([]Connection{conn}, before, after, now)
			window.add(nil, nil, nil, now)
			got := window.result()
			if got.Check.Reason != tc.reason || (got.Verdict == "verified") != (tc.reason == "correlated") {
				t.Fatal(got)
			}
			if tc.name == "rule" && (got.Disposition == nil || *got.Disposition != "direct") {
				t.Fatal(got)
			}
		})
	}
	guard := func(context.Context) bool { return true }
	sample := func(context.Context) ([]Connection, error) { return nil, ErrSampleLimit }
	got, err := Observe(t.Context(), b, "host:80", []string{"/does/not/exist"}, nil, guard, sample)
	if err != nil || got.Check.Reason != "sample_limit" {
		t.Fatal(got, err)
	}
	fatal := errors.New("bad reader")
	if _, err := Observe(t.Context(), b, "host:80", nil, nil, guard, func(context.Context) ([]Connection, error) { return nil, fatal }); !errors.Is(err, fatal) {
		t.Fatal(err)
	}
}

// A separate test process opens the client socket. The authenticated sample
// fixture is independent of the /proc attribution checked by Observe.
func observeFixture(t *testing.T, scenario string) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pid := os.Getpid()
	boot, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{Resolved: route.ResolvedRoute{Route: "work", Type: route.RuleRouted}, Manifest: store.SnapshotRoute{ListenHost: "127.0.0.1", ListenPort: ln.Addr().(*net.TCPAddr).AddrPort().Port()}, Core: platform.ProcessIdentity{CoreIdentity: route.CoreIdentity{BootID: boot, PID: pid, Starttime: start}, UID: os.Geteuid(), ExeDev: dev, ExeIno: ino}}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ready := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			ready <- c
			<-ctx.Done()
			c.Close()
		}
	}()
	var peer net.Conn
	var prior time.Time
	var opened string
	var n int
	fatal := errors.New("broken control stream")
	sample := func(ctx context.Context) ([]Connection, error) {
		if prior.IsZero() {
			prior = time.Now()
			return nil, nil
		}
		if elapsed := time.Since(prior); elapsed < 99*time.Millisecond {
			t.Errorf("poll interval %v", elapsed)
		}
		prior = time.Now()
		if peer == nil {
			select {
			case peer = <-ready:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			opened = time.Now().UTC().Format(time.RFC3339Nano)
		}
		n++
		if n >= 4 {
			switch scenario {
			case "ambiguous_match":
				// The complete final control row contradicts an earlier join.
				// Schedule the child's exit before the second socket capture.
				last := Connection{ID: "id", Route: "work", Source: peer.RemoteAddr().String(), Network: "tcp", Destination: "host.invalid:80", Start: opened, Upload: 1, Chains: []string{"DIRECT"}}
				peer.Close()
				<-ctx.Done()
				return []Connection{last}, nil
			case "nonzero_exit":
				peer.Close()
			case "sample_limit":
				return nil, ErrSampleLimit
			case "timeout":
				<-ctx.Done()
				return nil, ctx.Err()
			case "fatal":
				return nil, fatal
			}
		}
		return []Connection{{ID: "id", Route: "work", Source: peer.RemoteAddr().String(), Network: "tcp", Destination: "host.invalid:80", Start: opened, Upload: uint64(n), Chains: []string{"DIRECT"}}}, nil
	}
	guard := func(context.Context) bool { return scenario != "publication_changed" || n < 4 }
	path, err := Observe(ctx, b, "host.invalid:80", []string{exe, "-test.run=^TestV3DoctorObserve$"}, []string{"GORACE=atexit_sleep_ms=0", "HOOPA_TEST_V3_OBSERVE=" + ln.Addr().String()}, guard, sample)
	if n < 4 {
		t.Fatalf("returned before all polls: n=%d path=%+v err=%v", n, path, err)
	}
	if scenario == "fatal" {
		if !errors.Is(err, fatal) {
			t.Fatalf("missing terminal error: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "nonzero_exit" {
		if path.Verdict != "verified" || path.Disposition == nil || *path.Disposition != "direct" {
			t.Fatal(path)
		}
	} else if path.Check.Reason != scenario || path.Verdict != "unknown" {
		t.Fatal(path)
	}
}
