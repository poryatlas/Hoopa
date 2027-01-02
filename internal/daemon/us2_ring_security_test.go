package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func (l *ringLab) publication() (*Server, *ringPublication) {
	l.t.Helper()
	var server *Server
	var pub *ringPublication
	ringPublications.Range(func(k, v any) bool {
		if k.(*Server).paths.StateDir != l.paths.StateDir {
			return true
		}
		server, pub = k.(*Server), v.(*ringPublication)
		return false
	})
	if pub == nil || pub.manager.Load() == nil {
		l.t.Fatal("missing bridge publication")
	}
	return server, pub
}

func TestUS2RingSecurity(t *testing.T) {
	l := newRingLab(t)
	s, pub := l.publication()
	m := pub.manager.Load()
	cold := func() {
		t.Helper()
		before := m.Snapshot()
		l.expect(l.pinned, dbName, "")
		l.expect(l.daily, dbAlias, "")
		if after := m.Snapshot(); after.Phase != "stopped" || after.PluginPID != 0 || after.AuthGeneration != before.AuthGeneration {
			t.Fatal("stopped proxy request woke Ring")
		}
	}
	cold()
	l.up()
	l.audit()
	// A complete 000 replacement is an emergency stop, even when its
	// caller read the generation before enrollment.
	discovery, err := l.discovery()
	us1Must(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "http://"+discovery.Listen+"/v2/ring/mode", strings.NewReader(`{"request_id":"63cd26794ef79ae85abb90f1d3dd4782","expected_auth_generation":0,"capabilities":{"outbound":false,"inbound":false,"relay":false}}`))
	us1Must(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+discovery.Token)
	res, err := l.client.Do(req)
	us1Must(t, err)
	res.Body.Close()
	if res.StatusCode != 200 || !m.Snapshot().ManualStop.Active {
		t.Fatalf("stale 000 status %d", res.StatusCode)
	}
	cold()
	if e := l.cliJSON(3, "ring", "relay", "on", "--for", "1h").Error; e == nil || e.Code != "capability_conflict" {
		t.Fatal("missing relay port accepted")
	}
	l.cliJSON(0, "ring", "relay", "off")
	if !m.Snapshot().PerCapabilityStops.Relay.Active || !m.Snapshot().ManualStop.Active {
		t.Fatal("relay off cleared global stop")
	}
	cold()
	l.cliJSON(0, "ring", "mode", "bidirectional", "--for", "1h")
	old := m.Snapshot()
	count, ended := l.frames(l.pinned, dbName)
	survives := func() {
		t.Helper()
		before := count.Load()
		v2MihomoEventually(t, "retained frames", func() bool { return count.Load() > before })
		select {
		case <-ended:
			t.Fatal("equivalent outbound stream interrupted")
		default:
		}
		st := m.Snapshot()
		if st.InstanceID != old.InstanceID || !st.Effective.Outbound || *st.Outbound.Deadline != *old.Outbound.Deadline {
			t.Fatal("changed survivor deadline or instance")
		}
	}
	l.cliJSON(0, "ring", "inbound", "disable")
	survives()
	if st := m.Snapshot(); st.Effective.Inbound || !st.PerCapabilityStops.Inbound.Active || st.ManualStop.Active {
		t.Fatal("wrong disable mask")
	}
	l.cliJSON(0, "ring", "outbound", "disable")
	cold()
	if !m.Snapshot().PerCapabilityStops.Outbound.Active {
		t.Fatal("last disable missing stop")
	}
	l.up()
	l.cliJSON(0, "select", "daily", "ring")
	l.deny("lockdown", func() { l.cliJSON(0, "ring", "lockdown") })
	l.stopControl()
	l.startWithOptions(s.opts)
	l.cliJSON(0, "apply")
	s, pub = l.publication()
	m = pub.manager.Load()
	if st := m.Snapshot(); !st.Lockdown.Active || !st.PerCapabilityStops.Inbound.Active || st.PluginPID != 0 {
		t.Fatal("restart lost durable records")
	}
	if e := l.cliJSON(6, "ring", "up").Error; e == nil || e.Code != "lockdown" {
		t.Fatal("restart permitted grant")
	}
	l.cliJSON(0, "ring", "unlock")
	l.cliJSON(0, "ring", "unlock")
	if st := m.Snapshot(); st.Lockdown.Active || !st.ManualStop.Active {
		t.Fatal("unlock removed stopping protection")
	}
	cold()
	opts, err := s.ringOptions()
	us1Must(t, err)
	us1Must(t, m.Shutdown(t.Context()))
	l.rotation(s.daemonLock, pub, opts)
	l.preempt(pub, opts)
	l.stopControl()
	l.parentExit(opts, syscall.SIGKILL, 2*time.Second)
	l.parentExit(opts, syscall.SIGSTOP, 15*time.Second)
	l.startWithOptions(s.opts)
	l.cliJSON(0, "apply")
	_, pub = l.publication()
	m = pub.manager.Load()
	l.up()
	l.cliJSON(0, "select", "daily", "ring")
	old = m.Snapshot()
	count, ended = l.frames(l.pinned, dbName)
	l.cliJSON(0, "ring", "inbound", "enable", "--for", "1m")
	survives()
	st := m.Snapshot()
	if !st.Effective.Inbound || st.PerCapabilityStops.Inbound.Active || st.Inbound.Deadline.TTLMS != 60000 {
		t.Fatal("wrong independent deadline")
	}
	expiry := time.UnixMilli(int64(st.Inbound.Deadline.NotAfterUnixMS))
	time.Sleep(time.Until(expiry))
	for time.Since(expiry) < 2*time.Second {
		st = m.Snapshot()
		if st.Phase == "ready" && !st.Effective.Inbound && st.PerCapabilityStops.Inbound.Active {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.Effective.Inbound || st.PerCapabilityStops.Inbound.Reason != "capability_expired" || st.ManualStop.Active {
		t.Fatal("independent expiry failed", st.Phase, st.PerCapabilityStops)
	}
	survives()
	t.Logf("single-bit expiry observed after %v, %d contiguous outbound frames", time.Since(expiry), count.Load())
	l.deny("lockdown_not_durable", func() {
		us1Must(t, os.Remove(filepath.Join(l.paths.RingStateDir(), "lockdown.json")))
		if e := l.cliJSON(1, "ring", "lockdown").Error; e == nil || e.Code != "lockdown_not_durable" {
			t.Fatal("lockdown did not report persistence failure")
		}
	})
	if st := m.Snapshot(); !st.Lockdown.Active || st.PluginPID != 0 {
		t.Fatal("storage failure left access")
	}
}

// Run only the manager in a disposable process. All plugin launch pipes,
// identity checks, watches and heartbeats are the production ones.
func TestRingSecurityParent(t *testing.T) {
	home := os.Getenv("HOOPA_TEST_RING_PARENT")
	if home == "" {
		t.Skip("subprocess only")
	}
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	state, err := store.OpenRoot(paths.StateDir, false)
	us1Must(t, err)
	defer state.Close()
	var opts struct {
		Binary  ring.PluginBinary
		URL, CA string
	}
	us1Must(t, json.NewDecoder(os.Stdin).Decode(&opts))
	m, err := ring.NewManager(paths, state, ring.Options{Binary: opts.Binary, LabControlURL: opts.URL, LabControlCAPEM: opts.CA})
	us1Must(t, err)
	defer m.Shutdown(context.Background())
	us1Must(t, m.SetMode(t.Context(), ring.ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: "outbound-only", For: time.Hour}))
	fmt.Println(m.Snapshot().PluginPID)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func (l *ringLab) parentExit(opts ring.Options, sig syscall.Signal, budget time.Duration) {
	t := l.t
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRingSecurityParent$")
	cmd.Env = append(os.Environ(), "HOOPA_TEST_RING_PARENT="+l.home)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	us1Must(t, err)
	out, err := cmd.StdoutPipe()
	us1Must(t, err)
	us1Must(t, cmd.Start())
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	us1Must(t, json.NewEncoder(in).Encode(map[string]any{"Binary": opts.Binary, "URL": opts.LabControlURL, "CA": opts.LabControlCAPEM}))
	var pid int
	if _, err := fmt.Fscanln(out, &pid); err != nil || pid <= 1 {
		b, _ := io.ReadAll(out)
		t.Fatalf("helper startup %v: %s", err, b)
	}
	id := strconv.Itoa(pid)
	args, err := exec.Command("ps", "-p", id, "-o", "args=").Output()
	us1Must(t, err)
	_, rest, ok := strings.Cut(string(args), "--socket-dir ")
	if !ok {
		t.Fatal("missing plugin sockets")
	}
	dir := strings.Fields(rest)[0]
	if !strings.HasPrefix(filepath.Base(dir), "hr-") {
		t.Fatal("unexpected socket directory")
	}
	defer os.Remove(dir)
	for _, name := range []string{"c", "d"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode()&os.ModeSocket == 0 {
			t.Fatalf("socket %s missing before %s", name, sig)
		}
	}
	before, err := exec.Command("lsof", "-nP", "-a", "-p", id, "-i", "-Fn").Output()
	if err != nil || len(before) == 0 {
		t.Fatal("missing active IP sockets")
	}
	start := time.Now()
	us1Must(t, cmd.Process.Signal(sig))
	if sig == syscall.SIGKILL {
		_ = cmd.Wait()
	}
	for {
		// A stopped parent cannot reap a zombie. A zombie has exited and
		// owns no descriptors. Verify the socket paths separately.
		status, err := exec.Command("ps", "-p", id, "-o", "stat=").Output()
		if (err != nil && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)) || strings.HasPrefix(strings.TrimSpace(string(status)), "Z") {
			break
		}
		if time.Since(start) >= budget {
			t.Fatalf("plugin outlived %s budget", sig)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, name := range []string{"c", "d"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("surviving %s socket after %s", name, sig)
		}
	}
	if elapsed := time.Since(start); elapsed > budget {
		t.Fatalf("exit delayed %s", elapsed)
	} else {
		t.Logf("parent %s to exit and socket release %v", sig, elapsed)
	}
	if sig == syscall.SIGSTOP {
		us1Must(t, cmd.Process.Signal(syscall.SIGCONT))
		in.Close()
		us1Must(t, cmd.Wait())
	}
}

type securityClock struct{ shift atomic.Int64 }

func (c *securityClock) Sample() (ring.ClockSample, error) {
	now, err := (ring.SystemClock{}).Sample()
	now.UTC = now.UTC.Add(time.Duration(c.shift.Load()))
	return now, err
}

// Hold a real authenticated result at the daemon boundary. A late success
// must not attach its socket or publish over a newer revocation.
type securityTransport struct {
	ring.LabClient
	pause atomic.Pointer[securityPause]
}
type securityPause struct {
	stage   string
	entered chan struct{}
}

func (c *securityTransport) hold(ctx context.Context, stage string) {
	if p := c.pause.Load(); p != nil && p.stage == stage && c.pause.CompareAndSwap(p, nil) {
		close(p.entered)
		<-ctx.Done()
	}
}
func (c *securityTransport) PolicyPrepare(ctx context.Context, r wire.PrepareRequest) (wire.PrepareResponse, error) {
	result, err := c.LabClient.PolicyPrepare(ctx, r)
	if err == nil {
		c.hold(ctx, "prepare")
	}
	return result, err
}
func (c *securityTransport) PolicyCommit(ctx context.Context, r wire.CommitRequest) (wire.CommitResponse, error) {
	result, err := c.LabClient.PolicyCommit(ctx, r)
	if err == nil {
		c.hold(ctx, "commit")
	}
	return result, err
}
func (c *securityTransport) OpenTunnel(ctx context.Context, r wire.TunnelOpenRequest) (net.Conn, error) {
	result, err := c.LabClient.OpenTunnel(ctx, r)
	if err == nil {
		c.hold(ctx, "dial")
	}
	return result, err
}

func (l *ringLab) preempt(pub *ringPublication, opts ring.Options) {
	t := l.t
	// Keep each assertion's location visible in redacted CI diagnostics.
	for _, stage := range []string{"dial", "prepare", "commit", "backward", "drift"} {
		clock := new(securityClock)
		opts.Clock = clock
		var transport *securityTransport
		opts.LabTransport = func(c ring.LabClient) ring.LabClient {
			transport = &securityTransport{LabClient: c}
			return transport
		}
		m, err := ring.NewManager(l.paths, l.state, opts)
		us1Must(t, err)
		t.Cleanup(func() { m.Shutdown(context.Background()) })
		pub.manager.Store(m)
		set := func(mode string) error {
			return m.SetMode(t.Context(), ring.ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Mode: mode, For: time.Hour})
		}
		us1Must(t, set("outbound-only"))
		_, ended := l.frames(l.pinned, dbName)
		result := make(chan error, 1)
		jump := stage == "backward" || stage == "drift"
		if !jump {
			pause := &securityPause{stage, make(chan struct{})}
			transport.pause.Store(pause)
			go func() {
				if stage == "dial" {
					if l.fetch(l.pinned, dbName) != "" {
						result <- errors.New("late dial forwarded")
					} else {
						result <- nil
					}
					return
				}
				result <- set("bidirectional")
			}()
			select {
			case <-pause.entered:
			case err := <-result:
				t.Fatalf("missed %s: %v", stage, err)
			case <-time.After(6 * time.Second):
				t.Fatalf("timeout %s", stage)
			}
		}
		start := time.Now()
		switch stage {
		case "backward":
			clock.shift.Store(-int64(3 * time.Second))
		case "drift":
			clock.shift.Store(int64(3 * time.Second))
		default:
			_, err = m.Down(t.Context(), wire.NewID())
			us1Must(t, err)
		}
		select {
		case end := <-ended:
			if elapsed := end.Sub(start); elapsed < 0 || elapsed > 2*time.Second {
				t.Fatalf("%s closure %v", stage, elapsed)
			} else {
				t.Logf("%s closure=%v", stage, elapsed)
			}
		case <-time.After(time.Until(start.Add(2 * time.Second))):
			t.Fatalf("stream survived %s", stage)
		}
		if jump {
			v2MihomoEventually(t, "clock fence", func() bool { return m.Snapshot().PluginPID == 0 })
			if !errors.Is(set("outbound-only"), ring.ErrClockUntrusted) {
				t.Fatal("clock distrust did not latch")
			}
		} else {
			select {
			case err := <-result:
				if stage == "dial" && err != nil || stage != "dial" && !errors.Is(err, ring.ErrGeneration) {
					t.Fatalf("late %s: %v", stage, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("revocation did not preempt pending work")
			}
		}
		if st := m.Snapshot(); st.Effective != (wire.Capabilities{}) || st.PluginPID != 0 {
			t.Fatal("stale publication after revocation")
		}
		us1Must(t, m.Shutdown(t.Context()))
	}
}

func (l *ringLab) rotation(daemonLock *store.DaemonLock, pub *ringPublication, opts ring.Options) {
	t := l.t
	t.Helper()
	configure := func(extra string) {
		t.Helper()
		l.config("[n-db]", extra)
		l.commitRingFixture(daemonLock)
	}
	configure("mode: outbound-only\n")
	defer configure("")
	opts.LabSliceEnd = time.Now().Add(ring.RotateEarly + 6*time.Second)
	m, err := ring.NewManager(l.paths, l.state, opts)
	us1Must(t, err)
	defer m.Shutdown(context.Background())
	pub.manager.Store(m)
	us1Must(t, m.SetMode(t.Context(), ring.ModeRequest{ID: wire.NewID(), Expected: m.Snapshot().AuthGeneration, Up: true}))
	old := m.Snapshot()
	if old.Deadline.NotAfterUnixMS != uint64(opts.LabSliceEnd.UnixMilli()) {
		t.Fatal("lab first slice was not shortened")
	}
	count, ended := l.frames(l.pinned, dbName)
	v2MihomoEventually(t, "rotation", func() bool {
		s := m.Snapshot()
		return s.AuthGeneration > old.AuthGeneration && s.Phase == "ready"
	})
	next := m.Snapshot()
	if next.InstanceID != old.InstanceID || next.Effective != old.Effective || next.Deadline.TTLMS != uint64(ring.ContinuousSlice.Milliseconds()) || next.Deadline.IssuedAtUnixMS < old.Deadline.NotAfterUnixMS-uint64(ring.RotateEarly.Milliseconds()) {
		t.Fatal("invalid slice replacement")
	}
	before := count.Load()
	v2MihomoEventually(t, "frames after rotation", func() bool { return count.Load() > before })
	select {
	case <-ended:
		t.Fatal("rotation interrupted stream")
	default:
	}
	t.Logf("rotation generation %d to %d, ttl %dms, %d contiguous frames", old.AuthGeneration, next.AuthGeneration, next.Deadline.TTLMS, count.Load())
	_, err = m.Down(t.Context(), wire.NewID())
	us1Must(t, err)
}
