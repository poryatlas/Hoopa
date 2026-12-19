package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// The foreground fixture always dials the injected proxy unless the test
// explicitly selects bypass. No library proxy exclusions apply to loopback.
const doctorV3Client = `
import http.client, json, os, sys, urllib.parse
mode, target = sys.argv[1:]
proxy = urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
dest = urllib.parse.urlsplit(target)
challenge = os.environ.get("HOOPA_DOCTOR_CHALLENGE", "")
peer = dest if mode == "bypass" else proxy
conn = http.client.HTTPConnection(peer.hostname, peer.port, timeout=4)
try:
    conn.connect()
except ConnectionRefusedError:
    assert mode == "check"
    print(json.dumps(dict(result="proxy_refused", challenge=challenge,
                          host=proxy.hostname, port=proxy.port, error="ECONNREFUSED")))
    sys.exit(0)
conn.request("GET", dest.path if mode == "bypass" else target,
             headers={"Host":dest.netloc, "X-Challenge":challenge})
response = conn.getresponse()
assert response.status == 200
body = response.read()
conn.close()
if mode in ("check", "bypass"):
    assert challenge and body.decode() == challenge
    print(json.dumps(dict(challenge=challenge, result="reply")))
`

func TestV3US2DoctorMihomo(t *testing.T) {
	f := us1NewFixture(t)
	var streams, checks, echoes atomic.Int32
	interruptReady := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/interrupt":
			close(interruptReady)
			select {
			case <-r.Context().Done():
			case <-time.After(4 * time.Second):
			}
		case "/stream":
			streams.Add(1)
			for range 10 {
				if _, err := io.WriteString(w, strings.Repeat("s", 256)); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		case "/echo":
			echoes.Add(1)
			fmt.Fprint(w, `{"ip":"192.0.2.1","region":"test"}`)
		case "/check":
			checks.Add(1)
			fmt.Fprint(w, r.Header.Get("X-Challenge"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	upstream, tunnels := v2MihomoTunnel(t, origin.Listener.Addr().String())
	local := &us1Upstream{server: upstream}
	us1Must(t, f.input.RemoveFile("subscriptions/fixture.yaml"))
	us5V2Subscription(t, f, local)
	source := filepath.Join(f.home, "fixture-source.yaml")
	f.cliJSON(0, "sub", "add", "fixture", "--file", source)
	ports := us1Ports(t, 4)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	refresh := false
	f.cfg.Health = &store.HealthConfig{Refresh: &store.HealthRefreshConfig{Enabled: &refresh}}
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	pin := us1Route("pin", route.Pinned, "127.0.0.1", ports[2], "fixture::local")
	rule := us1Route("rule", route.RuleRouted, "127.0.0.1", ports[3], "fixture::local")
	ext := route.Route{Name: "side", Type: route.External, ProxyURL: origin.URL}
	f.routes(pin, rule, ext)
	f.policy()
	f.start()
	first := f.apply(1, 0)
	report := func(code int, args ...string) doctor.Report {
		t.Helper()
		out := f.cliJSON(code, append([]string{"doctor"}, args...)...)
		return us5V2Decode[doctor.Report](t, out.Data)
	}
	inspect := report(0)
	if len(inspect.Routes) != 3 || len(inspect.Subscriptions) != 1 || inspect.Source != "live_daemon" || inspect.Routes[0].Name != pin.Name || inspect.Routes[1].Name != rule.Name || inspect.Routes[2].Availability.Reason != "declared" || inspect.Routes[2].Snapshot != nil {
		t.Fatalf("unexpected initial overview %+v", inspect)
	}
	for _, row := range inspect.Routes {
		if row.Availability.Status != "pass" || row.Ingress.Reason != "reachable" || row.ClientPath.Verdict != "unknown" {
			t.Fatalf("passive evidence %+v", row)
		}
	}
	member := func(r doctor.Report) doctor.Subscription {
		t.Helper()
		snap := r.Routes[0].Snapshot
		if snap == nil || snap.Membership.Reason != "matched" || len(snap.Subscriptions) != 1 {
			t.Fatalf("unverified snapshot %+v", snap)
		}
		return snap.Subscriptions[0]
	}
	if inspect.Subscriptions[0].NodeAvailability.Status != "unknown" || inspect.Subscriptions[0].RefreshHealth.Status != "ok" || inspect.Subscriptions[0].PlanQuota.Status != "unknown" || inspect.Routes[0].NodeAvailability.Status != "unknown" || inspect.Routes[2].NodeAvailability.Status != "ineligible" {
		t.Fatalf("unexpected route or subscription health %+v", inspect)
	}
	if m := member(inspect); m.ActiveAgeSeconds == nil || m.AgeReason != "matched" || m.HealthMatch != "matched" || inspect.Routes[0].Snapshot.ID != first.SnapshotID {
		t.Fatalf("active membership %+v", m)
	}
	// A desired edit must not change the listener used for preflight.
	edited := pin
	edited.ListenPort = us1Ports(t, 1)[0]
	for _, desired := range []route.Route{edited, pin} {
		f.routes(desired, rule, ext)
		row := report(0, "--route", pin.Name).Routes[0]
		pending := desired.ListenPort != pin.ListenPort
		if row.Availability.Reason != "available" || row.Ingress.Reason != "reachable" || row.Port == nil || *row.Port != pin.ListenPort || (row.Availability.Hint != nil) != pending {
			t.Fatalf("pending=%t, managed binding %+v", pending, row)
		}
		out, err := exec.CommandContext(t.Context(), f.cli, "--home", f.home, "doctor", "--route", pin.Name).Output()
		us1Must(t, err)
		if strings.Contains(string(out), "unapplied") != pending || pending && !strings.Contains(string(out), *row.Availability.Hint) {
			t.Fatalf("pending=%t, text %s", pending, out)
		}
	}
	for _, tc := range []struct {
		route, host, disposition string
		tunnels                  int64
	}{
		{pin.Name, "upstream.invalid:80", "proxied", 1},
		{rule.Name, origin.Listener.Addr().String(), "direct", 0},
	} {
		prior, count := tunnels.Load(), streams.Load()
		r := report(0, "--route", tc.route, "--target", "cursor", "--observe", tc.host, "--", "/usr/bin/python3", "-c", doctorV3Client, "stream", "http://"+tc.host+"/stream")
		path := r.Routes[0].ClientPath
		if path.Verdict != "verified" || path.Disposition == nil || *path.Disposition != tc.disposition || streams.Load() != count+1 || tunnels.Load() != prior+tc.tunnels {
			t.Fatalf("unexpected %s client path %+v streams=%d tunnels=%d", tc.route, path, streams.Load(), tunnels.Load())
		}
	}
	// The same executable opens the expected stream only in a descendant.
	// Its direct parent remains alive but owns no part of that connection.
	prior := streams.Load()
	delegated := `import subprocess,sys; sys.exit(subprocess.call(sys.argv[1:]))`
	path := report(1, "--route", pin.Name, "--observe", "upstream.invalid:80", "--", "/usr/bin/python3", "-c", delegated, "/usr/bin/python3", "-c", doctorV3Client, "stream", "http://upstream.invalid:80/stream").Routes[0].ClientPath
	if path.Verdict != "unknown" || streams.Load() != prior+1 {
		t.Fatalf("delegated path %+v", path)
	}
	// The request finishes immediately and cannot provide a complete join.
	path = report(1, "--route", rule.Name, "--observe", origin.Listener.Addr().String(), "--", "/usr/bin/python3", "-c", doctorV3Client, "short", origin.URL+"/echo").Routes[0].ClientPath
	if path.Verdict != "unknown" || echoes.Load() != 1 {
		t.Fatalf("short path %+v", path)
	}

	// Wait for the fixture's HTTP request before interrupting a foreground
	// observer. A separate timeout releases the origin even on test failure.
	var stdout, stderr bytes.Buffer
	interrupted := exec.CommandContext(t.Context(), f.cli, "--home", f.home, "--json", "doctor", "--route", pin.Name, "--observe", "upstream.invalid:80", "--", "/usr/bin/python3", "-c", doctorV3Client, "stream", "http://upstream.invalid:80/interrupt")
	interrupted.Stdout, interrupted.Stderr = &stdout, &stderr
	us1Must(t, interrupted.Start())
	defer interrupted.Process.Kill()
	select {
	case <-interruptReady:
	case <-time.After(5 * time.Second):
		t.Fatal("foreground observer never reached the origin")
	}
	start := time.Now()
	us1Must(t, interrupted.Process.Signal(os.Interrupt))
	_ = interrupted.Wait()
	var reply us1RPC
	us1Must(t, json.Unmarshal(stdout.Bytes(), &reply))
	if time.Since(start) > time.Second || interrupted.ProcessState.ExitCode() != 130 || reply.Error == nil || reply.Error.ExitCode != 130 || stderr.Len() != 0 {
		t.Fatalf("interrupted observation %v %s %s", interrupted.ProcessState, &stdout, &stderr)
	}

	// Exercise a real proxy refusal, then a trusted fixture that bypasses both
	// the live and reserved ports and binds its reply to each challenge.
	n := tunnels.Load()
	probe := report(0, "--route", pin.Name, "--probe", origin.URL+"/echo").Routes[0]
	if probe.Probe.Check.Reason != "observed" || probe.ClientPath.Verdict != "unknown" || tunnels.Load() != n+1 || echoes.Load() != 2 {
		t.Fatalf("probe %+v", probe)
	}
	for _, tc := range []struct {
		mode, reason string
		code         int
		calls        int32
	}{{"check", "proxy_refused", 0, 1}, {"bypass", "bypass_detected", 1, 2}} {
		n, c := tunnels.Load(), checks.Load()
		row := report(tc.code, "--route", pin.Name, "--target", "cursor", "--self-check", "--", "/usr/bin/python3", "-c", doctorV3Client, tc.mode, origin.URL+"/check").Routes[0]
		if row.SelfCheck.Check.Reason != tc.reason || row.ClientPath.Verdict != "unknown" || checks.Load() != c+tc.calls || tunnels.Load()-n != int64(2-tc.calls) {
			t.Fatalf("trial %+v requests=%d tunnels=%d", row.SelfCheck, checks.Load()-c, tunnels.Load()-n)
		}
	}

	us5V2BreakSubscription(t, f)
	opened := us5V2SingleOpening(t, f)
	warn := report(0)
	if opened.DoctorCommand != "hoopa doctor" || opened.DiagnosticCommand != "hoopa health status --sub fixture" || warn.Overall != "warn" || len(warn.Subscriptions) != 1 || warn.Subscriptions[0].RefreshHealth.Status != "refresh_failed" || !warn.Subscriptions[0].RefreshHealth.HasValidCache || member(warn).ActiveAgeSeconds == nil {
		t.Fatalf("retained refresh warning %+v event %+v", warn, opened)
	}
	us5V2Subscription(t, f, local)
	file, err := os.OpenFile(source, os.O_APPEND|os.O_WRONLY, 0)
	us1Must(t, err)
	_, err = fmt.Fprintln(file, "# cached, not applied")
	us1Must(t, err)
	us1Must(t, file.Close())
	us5V2Refresh(t, f, false)
	recovered := us5V2IncidentPair(t, f, opened.EventID)
	fresh := report(0)
	if recovered.DoctorCommand != opened.DoctorCommand || recovered.DiagnosticCommand != opened.DiagnosticCommand || fresh.Subscriptions[0].RefreshHealth.Status != "ok" || member(fresh).AgeReason != "payload_mismatch" || member(fresh).ActiveAgeSeconds != nil {
		t.Fatalf("unapplied refresh %+v", fresh)
	}
	second := f.apply(0, 0)
	if second.SnapshotID == first.SnapshotID || member(report(0)).ActiveAgeSeconds == nil {
		t.Fatal("metadata publication not visible")
	}
	// Removing and re-registering a fixture with identical content must not
	// associate the latest health signals with the older active publication.
	f.routes(ext)
	f.cliJSON(0, "sub", "remove", "fixture")
	f.cliJSON(0, "sub", "add", "fixture", "--file", source)
	f.routes(pin, rule, ext)
	replaced := report(0, "--route", pin.Name)
	if m := member(replaced); m.AgeReason != "registration_mismatch" || m.HealthMatch != "registration_mismatch" || len(replaced.Subscriptions) != 0 || m.ActiveAgeSeconds != nil {
		t.Fatalf("replacement %+v %+v", m, replaced.Subscriptions)
	}
	rebound := f.apply(0, 0)
	if rebound.SnapshotID != second.SnapshotID || member(report(0)).HealthMatch != "matched" {
		t.Fatal("metadata-only registration change not rebound")
	}

	held, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer held.Close()
	unpublished := us1Route("occupied", route.Pinned, "127.0.0.1", uint16(held.Addr().(*net.TCPAddr).Port), "fixture::local")
	f.routes(pin, rule, ext, unpublished)
	f.cliJSON(7, "apply")
	rollback := us5V2Events(t, f, "apply_rolled_back")
	if len(rollback) != 1 || rollback[0].DoctorCommand != "hoopa doctor" || rollback[0].DiagnosticCommand != "hoopa status" {
		t.Fatalf("rollback event %+v", rollback)
	}
	after := report(1)
	if len(after.Routes) != 4 || after.Routes[0].Availability.Reason != "unpublished" || after.Routes[1].Snapshot == nil || after.Routes[1].Snapshot.ID != rebound.SnapshotID {
		t.Fatalf("rollback %+v", after)
	}
	f.routes(pin, rule, ext)

	active := f.record()
	f.stopControl()
	offline := report(0, "--route", pin.Name)
	if offline.Source != "offline_snapshot" || offline.Routes[0].Ingress.Reason != "reachable" || offline.PublishedAt == nil {
		t.Fatalf("daemon absent %+v", offline)
	}
	if path := report(1, "--route", pin.Name, "--observe", "upstream.invalid:80", "--", "/not-executable").Routes[0].ClientPath; path.Check.Reason != "no_telemetry" {
		t.Fatal(path)
	}
	us1Must(t, f.state.WriteJSONAtomic(route.SelectorTaintFile, route.SelectorTaint{CoreIdentity: active.CoreIdentity, TaintedGroups: []string{"hoopa-route::pin"}}))
	if r := report(6, "--route", pin.Name).Routes[0]; r.Availability.Reason != "selector_write_unconfirmed" {
		t.Fatal(r)
	}
	us1Must(t, f.state.RemoveFile(route.SelectorTaintFile))
	f.start()
	if restored := report(0); restored.Source != "live_daemon" || f.record().ProcessIdentity != active.ProcessIdentity {
		t.Fatal("daemon failed to re-adopt original core")
	}
	empty := pin
	empty.EmptyPolicy = "reject"
	empty.Filter = route.Filter{Include: []string{"^none$"}}
	f.routes(empty, rule, ext)
	f.apply(0, 1)
	before := echoes.Load()
	rejected := report(6, "--route", pin.Name, "--probe", origin.URL+"/echo").Routes[0]
	if rejected.Availability.Reason != "empty_rejected" || rejected.Probe.Check.Reason != "route_unavailable" || echoes.Load() != before {
		t.Fatalf("reject route %+v", rejected)
	}
	f.cliJSON(0, "core", "stop")
	if r := report(6, "--route", rule.Name).Routes[0]; r.Availability.Reason != "core_stopped" {
		t.Fatal(r)
	}

	// Lose the original listener without publishing a stopped state. Doctor
	// must not substitute the rejected route or an unrelated local service.
	f.cliJSON(0, "core", "start")
	f.stopControl()
	(&us2Fixture{us1Fixture: f}).stopPID()
	if r := report(6, "--route", rule.Name, "--offline").Routes[0]; r.Availability.Reason != "listener_missing" || r.Ingress.Reason != "offline" {
		t.Fatal(r)
	}
}
