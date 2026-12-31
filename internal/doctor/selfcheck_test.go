package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"golang.org/x/sys/unix"
)

// A trusted, noninteractive fixture. All actual connects are limited to the
// private invalid-port reservation. The log is visible only to the test.
const selfAdapter = `#!/usr/bin/python3
import errno, json, os, re, signal, socket, sys, time
env = os.environ
log, mode, literal = sys.argv[1:]
assert literal == " --home $1; "
challenge = env["HOOPA_DOCTOR_CHALLENGE"]
assert re.fullmatch("[a-f0-9]{32}", challenge)
assert challenge != "0"*32
proxy = env['HTTP_PROXY']
for k in ('HTTPS_PROXY','ALL_PROXY','all_proxy','http_proxy','https_proxy','GLOBAL_AGENT_HTTP_PROXY','GLOBAL_AGENT_HTTPS_PROXY'):
    assert env[k] == proxy
for k in ('NO_PROXY','no_proxy','GLOBAL_AGENT_NO_PROXY'):
    assert env[k] == 'mock.invalid,127.0.0.1'
assert env['NODE_USE_ENV_PROXY']=='1' and env['APP_SECRET']=='kept'
assert proxy.startswith('socks5h://127.0.0.1:')
port=int(proxy.rsplit(':',1)[1])
first=not os.path.exists(log)
assert (port==1)==first
signal.signal(signal.SIGTERM,signal.SIG_IGN)
with open(log,"a") as f: print(challenge,os.getpid(),port,file=f)
print("secret child output",file=sys.stderr)
if (mode=="baseline_stall" and first) or (mode=="trial_stall" and not first):
    time.sleep(10)
if mode=="pipe" and first and os.fork()==0:
    time.sleep(10)
    os._exit(0)
if (mode=="changed_before" and first) or (mode.startswith("changed_after") and not first):
    os.unlink(sys.argv[0])
    with open(sys.argv[0],"w") as f: f.write("changed")
if first:
    if mode=="auth": sys.exit(1)
    if mode=="bad_first": print("{}")
    if mode=="stale": challenge="0"*32
    print(json.dumps(dict(challenge=challenge,result='reply')))
    sys.exit(0)
with socket.socket() as s:
    assert s.connect_ex(('127.0.0.1',port)) == errno.ECONNREFUSED
if mode=="replay": challenge=open(log).readline().split()[0]
data=dict(challenge=challenge,result='proxy_refused',host='127.0.0.1',port=port,error='ECONNREFUSED')
if mode in ('reply','resident','changed_after_reply','bypass_list','reply_null'):
    if mode=='resident': assert os.kill(int(env['RESIDENT']),0)==None
    if mode=='bypass_list': assert 'mock.invalid' in env['NO_PROXY'].split(',')
    data=dict(challenge=challenge,result='reply')
if mode=='wrong_port': data['port']=1
if mode=='wrong_host': data['host']='127.0.0.2'
if mode=='provider': data['error']='ECONNRESET'
if mode=='reply_null': data['port']=None
if mode=='type': data['port']=str(port)
if mode=='extra': data['extra']='secret'
if mode=='missing': data.pop('error')
if mode=='twice': print('{}')
wire=json.dumps(data)
if mode=='duplicate': wire='{"challenge":"'+challenge+'",'+wire[1:]
if mode=='limit': wire=wire.ljust(1024)
if mode=='overflow': wire=wire.ljust(1025)
sys.stdout.write(wire)
if mode=='nonzero': sys.exit(1)
`

type failingReservation struct {
	*platform.TrialPort
	remaining int
}

func (r *failingReservation) Refused(ctx context.Context) bool {
	r.remaining--
	return r.remaining >= 0 && r.TrialPort.Refused(ctx)
}

func TestV3DoctorSelfCheck(t *testing.T) {
	t.Run("literal_executable_path", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(root+"/real/dir", 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real/dir", root+"/link"); err != nil {
			t.Fatal(err)
		}
		for _, prefix := range []string{root, root + "/real"} {
			if err := os.WriteFile(prefix+"/adapter", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		a, err := resolveAdapter(root + "/link/../adapter")
		if err != nil {
			t.Fatal(err)
		}
		defer a.file.Close()
		want, err := os.Stat(root + "/real/adapter")
		if err != nil || !os.SameFile(a.info, want) {
			t.Fatal("literal path was changed", err)
		}
	})
	bind := Binding{Resolved: route.ResolvedRoute{Route: "work", Type: route.External, ProxyURL: "socks5h://127.0.0.1:1", NoProxy: "mock.invalid,127.0.0.1"}}
	env := []string{"APP_SECRET=kept", "NO_PROXY=bad", "GLOBAL_AGENT_NO_PROXY=bad", "HOOPA_DOCTOR_CHALLENGE=" + strings.Repeat("0", 32), fmt.Sprintf("RESIDENT=%d", os.Getpid())}
	type scenario struct {
		mode, reason string
		starts       int
		drift        int
	}
	cases := []scenario{
		{"normal", "proxy_refused", 2, 0}, {"limit", "proxy_refused", 2, 0}, {"auth", "baseline_failed", 1, 0}, {"bad_first", "invalid_result", 1, 0}, {"stale", "invalid_result", 1, 0},
		{"changed_before", "adapter_changed", 1, 0}, {"changed_after_reply", "adapter_changed", 2, 0}, {"changed_after", "adapter_changed", 2, 0},
		{"reply", "bypass_detected", 2, 0}, {"resident", "bypass_detected", 2, 0}, {"bypass_list", "bypass_detected", 2, 0},
		{"normal", "publication_changed", 0, 1}, {"normal", "publication_changed", 1, 2}, {"normal", "publication_changed", 2, 3}, {"reply", "bypass_detected", 2, 3},
		{"pipe", "timeout", 1, 0}, {"baseline_stall", "timeout", 1, 0}, {"trial_stall", "timeout", 2, 0},
	}
	for _, mode := range []string{"replay", "wrong_port", "wrong_host", "provider", "reply_null", "type", "extra", "missing", "twice", "duplicate", "overflow", "nonzero"} {
		cases = append(cases, scenario{mode, "invalid_result", 2, 0})
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_%d", tc.mode, tc.drift), func(t *testing.T) {
			dir := t.TempDir()
			bin, log := filepath.Join(dir, "adapter"), filepath.Join(dir, "starts")
			if err := os.WriteFile(bin, []byte(selfAdapter), 0700); err != nil {
				t.Fatal(err)
			}
			timeout := 4 * time.Second
			if tc.reason == "timeout" {
				timeout = time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			calls := 0
			guard := func(context.Context) bool { calls++; return tc.drift == 0 || tc.drift > calls }
			start := time.Now()
			nodeProfile := envfmt.Profile{Name: "node", Extends: "node"}
			got, err := RunSelfCheck(ctx, bind, nodeProfile, []string{bin, log, tc.mode, " --home $1; "}, env, guard)
			if err != nil || got.Check.Reason != tc.reason || time.Since(start) > timeout {
				t.Fatalf("got %+v err=%v after %s", got, err, time.Since(start))
			}
			status := "unknown"
			if tc.reason == "proxy_refused" {
				status = "pass"
			} else if tc.reason == "bypass_detected" {
				status = "fail"
			}
			if got.Check.Status != status || status != "pass" && got.Check.Hint == nil {
				t.Fatal(got)
			}
			raw, _ := os.ReadFile(log)
			fields := strings.Fields(string(raw))
			if len(fields) != tc.starts*3 {
				t.Fatalf("%d starts, want %d", len(fields)/3, tc.starts)
			}
			if tc.starts != 2 && got.Trial != "not_run" {
				t.Fatal(got)
			}
			if tc.starts == 0 && got.Baseline != "not_run" {
				t.Fatal(got)
			}
			if tc.starts == 2 {
				if fields[0] == fields[3] || got.Baseline != "reply" {
					t.Fatal("baseline was replayed")
				}
				want := map[string]string{"pass": "proxy_refused", "fail": "reply", "unknown": "inconclusive"}[status]
				if got.Trial != want {
					t.Fatal(got)
				}
				ln, err := net.Listen("tcp4", "127.0.0.1:"+fields[5])
				if err != nil {
					t.Fatalf("reservation leaked: %v", err)
				}
				ln.Close()
			}
		})
	}
	t.Run("reservation", func(t *testing.T) {
		p, err := platform.ReserveTrialPort()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		addr := p.Endpoint()
		if addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 || !p.Refused(t.Context()) {
			t.Fatal("invalid reservation")
		}
		if runtime.GOOS == "darwin" {
			// On Darwin a connected loopback reservation blocks non-SO_REUSEADDR
			// binds and ephemeral port allocation while returning immediate RST/ECONNREFUSED;
			// any concurrent SO_REUSEADDR listener is detected fail-closed by Refused().
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
			if err != nil {
				t.Fatal(err)
			}
			bindErr := unix.Bind(fd, &unix.SockaddrInet4{Port: int(addr.Port()), Addr: addr.Addr().As4()})
			unix.Close(fd)
			if !errors.Is(bindErr, unix.EADDRINUSE) {
				t.Fatalf("exclusive bind err = %v, want EADDRINUSE", bindErr)
			}
			if l, err := net.Listen("tcp4", addr.String()); err == nil {
				if p.Refused(t.Context()) {
					l.Close()
					t.Fatal("Refused accepted a concurrent SO_REUSEADDR listener")
				}
				l.Close()
				if !p.Refused(t.Context()) {
					t.Fatal("reservation did not resume ECONNREFUSED after listener closed")
				}
			}
		} else if l, err := net.Listen("tcp4", addr.String()); err == nil {
			l.Close()
			t.Fatal("second bind succeeded")
		}
		p.Close()
		if p.Refused(t.Context()) {
			t.Fatal("unverified reservation")
		}
	})
	for _, stage := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("port_failure_%d", stage), func(t *testing.T) {
			for _, mode := range []string{"normal", "reply"} {
				dir := t.TempDir()
				bin, log := filepath.Join(dir, "adapter"), filepath.Join(dir, "starts")
				if err := os.WriteFile(bin, []byte(selfAdapter), 0700); err != nil {
					t.Fatal(err)
				}
				reserve := func() (trialPort, error) {
					if stage == 0 {
						return nil, unix.EMFILE
					}
					p, err := platform.ReserveTrialPort()
					return &failingReservation{p, stage - 1}, err
				}
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				result, err := runSelfCheck(ctx, bind, envfmt.Profile{Name: "node", Extends: "node"}, []string{bin, log, mode, " --home $1; "}, env, func(context.Context) bool { return true }, reserve)
				if err != nil || result.Check.Reason != "port_unverified" || result.Check.Status != "unknown" || result.Baseline != "reply" {
					t.Fatalf("bad port result %+v: %v", result, err)
				}
				data, _ := os.ReadFile(log)
				if len(strings.Fields(string(data))) != 3*max(stage, 1) {
					t.Fatalf("unexpected starts at stage %d", stage)
				}
				if (stage == 2 && result.Trial != "inconclusive") || (stage < 2 && result.Trial != "not_run") {
					t.Fatal(result)
				}
			}
		})
	}
	t.Run("execution", func(t *testing.T) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "adapter")
		run := func(ctx context.Context) (SelfCheck, error) {
			return RunSelfCheck(ctx, bind, envfmt.Profile{Name: "node", Extends: "node"}, []string{bin}, env, func(context.Context) bool { return true })
		}
		if _, err := run(t.Context()); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, []byte("#!/nonexistent/hoopa-interpreter\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t.Context()); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("non-executable %v", err)
		}
		if err := os.Chmod(bin, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t.Context()); !errors.Is(err, unix.ENOEXEC) {
			t.Fatalf("missing interpreter %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if s, err := run(ctx); err != nil || s.Baseline != "not_run" || s.Check.Reason != "timeout" {
			t.Fatalf("started without cleanup reserve %+v %v", s, err)
		}
	})
	t.Run("exactKeys", func(t *testing.T) {
		challenge := strings.Repeat("a", 32)
		data := []byte(`{"challenge":"` + challenge + `","reſult":"reply"}`)
		if adapterResult(data, challenge, netip.AddrPort{}) != "" {
			t.Fatal("accepted a non-ASCII alias")
		}
	})
	for _, stage := range []string{"baseline_stall", "trial_stall"} {
		t.Run("cancel_"+stage, func(t *testing.T) {
			dir := t.TempDir()
			bin, log := filepath.Join(dir, "adapter"), filepath.Join(dir, "starts")
			if err := os.WriteFile(bin, []byte(selfAdapter), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := RunSelfCheck(ctx, bind, envfmt.Profile{Name: "node", Extends: "node"}, []string{bin, log, stage, " --home $1; "}, env, func(context.Context) bool { return true })
				done <- err
			}()
			count := 3
			if stage == "trial_stall" {
				count = 6
			}
			var pid int
			for pid == 0 {
				data, _ := os.ReadFile(log)
				fields := strings.Fields(string(data))
				if len(fields) == count {
					pid, _ = strconv.Atoi(fields[count-2])
					break
				}
				select {
				case err := <-done:
					t.Fatalf("aborted before signal %v", err)
				case <-time.After(5 * time.Millisecond):
				}
			}
			start := time.Now()
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || !errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
					t.Fatalf("cancel after %v: %v, pid %d", time.Since(start), err, pid)
				}
			case <-time.After(time.Second):
				t.Fatal("late cancellation")
			}
		})
	}
}
