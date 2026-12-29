package cli

import (
	"bytes"
	"context"
	"errors"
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
	"syscall"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestV3DoctorActions(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	const echo = "http://127.0.0.1:33192/echo"
	t.Run("syntax", func(t *testing.T) {
		for _, args := range [][]string{
			{"--probe", echo}, {"--route", "a", "--probe", "http://host.invalid"},
			{"--route", "a", "--probe", echo, "--target", "generic"},
			{"--route=a", "--offline", "--probe", echo},
			{"--route=a", "--probe", echo, "--self-check", "--", "cmd"},
			{"--route=a", "--observe", "a:1", "--self-check", "--", "cmd"},
			{"--route=a", "--observe", "[::1]", "--", "cmd"},
			{"--route=a", "--observe", "user@host:9", "--", "cmd"},
			{"--route=a", "--observe", "a:80", "--"},
			{"--route=a", "--self-check", "cmd"}, {"--route=a", "--offline", "--self-check", "--", "cmd"},
			{"--route=a", "--self-check", "--self-check", "--", "cmd"},
			{"--route=a", "--self-check", "--", ""}, {"--route=a", "--probe", echo, "--", "cmd"},
			{"--route=a", "--", "cmd"}, {"--self-check", "--", "cmd"},
		} {
			out, _ := f.call(2, append([]string{"--json", "doctor"}, args...)...)
			doctorError(t, out, 2)
		}
		if _, err := os.Stat(f.home); !os.IsNotExist(err) {
			t.Error(err)
		}
		help, _ := f.call(0, "help", "doctor")
		for _, want := range []string{"--probe", "--observe", "--self-check", "twice", "cost", "bypass", "trusted"} {
			if !strings.Contains(help, want) {
				t.Errorf("missing %q: %s", want, help)
			}
		}
		for _, want := range []time.Duration{time.Second, time.Minute, 10 * time.Second} {
			var args []string
			if want != 10*time.Second {
				args = []string{"--timeout", want.String()}
			}
			if o, err := parseDoctor(args); err != nil || o.timeout != want {
				t.Errorf("timeout %v: %v %v", want, o.timeout, err)
			}
		}
	})
	t.Run("blocked", func(t *testing.T) {
		for _, args := range [][]string{{"--probe", echo}, {"--observe", "localhost:1", "--", "absent"}, {"--self-check", "--", "absent"}} {
			out, _ := f.call(6, append([]string{"doctor", "--route", "missing", "--json"}, args...)...)
			row := us3JSON[doctor.Report](t, out).Routes[0]
			if row.Probe.Check.Reason != "route_unavailable" && row.ClientPath.Check.Reason != "route_unavailable" && row.SelfCheck.Check.Reason != "route_unavailable" {
				t.Fatal(out)
			}
		}
	})
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != echo {
			t.Error(r.URL)
		}
		requests.Add(1)
		fmt.Fprint(w, `{"ip":"192.0.2.5","region":"lab"}`)
	}))
	defer proxy.Close()
	f.call(0, "route", "add", "local", "--type", "external", "--url", proxy.URL)
	t.Run("probe", func(t *testing.T) {
		out, stderr := f.call(0, "doctor", "--route", "local", "--probe", echo, "--json")
		r := us3JSON[doctor.Report](t, out)
		if stderr != "" || r.Target != nil || r.Mode != "probe" || r.Routes[0].ClientPath.Verdict != "unknown" || r.Routes[0].Probe.Check.Reason != "observed" || requests.Load() != 1 || strings.Contains(out, echo) {
			t.Fatal(out, stderr)
		}
		plain, _ := f.call(0, "doctor", "--route", "local", "--probe", echo)
		if !strings.Contains(plain, "192.0.2.5") || !strings.Contains(plain, "lab") || !strings.Contains(plain, "client path unknown") {
			t.Fatal(plain)
		}
	})
	t.Run("external_no_launch", func(t *testing.T) {
		v3WriteCustomProfiles(t, f.paths.ConfigDir)
		out, _ := f.call(1, "doctor", "--route", "local", "--target", "custom-node", "--observe", "[::1]:80", "--json", "--", "ABSENT_PRIVATE_ARG")
		r := us3JSON[doctor.Report](t, out)
		if r.Routes[0].ClientPath.Check.Reason != "external_route" || !strings.Contains(out, "resident_reuse_possible") || strings.Contains(out, "ABSENT_PRIVATE_ARG") {
			t.Fatal(out)
		}
	})
	t.Run("setup", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "NON_EXECUTABLE_CANARY")
		us3Write(t, file, "", 0600)
		for code, cmd := range map[int]string{126: file, 127: file + "_missing"} {
			out, stderr := f.call(code, "doctor", "--route", "local", "--json", "--self-check", "--", cmd)
			doctorError(t, out, code)
			if strings.Contains(out+stderr, "NON_EXECUTABLE_CANARY") {
				t.Fatal(out, stderr)
			}
		}
	})
	t.Run("self_check", func(t *testing.T) {
		const reply = `printf '{"challenge":"%s","result":"reply"}' "$HOOPA_DOCTOR_CHALLENGE"`
		out, _ := f.call(1, "doctor", "--route", "local", "--json", "--self-check", "--", "/bin/sh", "-c", reply, "--json", "--home")
		r := us3JSON[doctor.Report](t, out)
		if r.Target == nil || *r.Target != "generic" || r.Routes[0].SelfCheck.Check.Reason != "bypass_detected" || r.Routes[0].ClientPath.Verdict != "unknown" || r.Overall != "fail" {
			t.Fatal(out)
		}
		plain, _ := f.call(1, "doctor", "--route", "local", "--self-check", "--", "/bin/sh", "-c", reply)
		hint := r.Routes[0].SelfCheck.Check.Hint
		if hint == nil || !strings.Contains(plain, *hint) || !strings.Contains(plain, "bypass_detected") || !strings.Contains(plain, "client path unknown") {
			t.Fatal(out, plain)
		}
		for _, cause := range []string{"NO_PROXY", "ambient overrides", "resident reuse"} {
			if !strings.Contains(*hint, cause) {
				t.Errorf("missing %s in %q", cause, *hint)
			}
		}
	})
	t.Run("refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		f.call(0, "route", "add", "closed", "--type", "external", "--url", "http://"+addr)
		out, _ := f.call(6, "doctor", "--route", "closed", "--json", "--self-check", "--", "must-not-run")
		row := us3JSON[doctor.Report](t, out).Routes[0]
		if row.Ingress.Reason != "connection_refused" || row.SelfCheck.Baseline != "not_run" {
			t.Fatal(out)
		}
	})
	t.Run("sampling", doctorConnectionCases)
	t.Run("deadlines", doctorActionDeadlines)
	t.Run("blocked_output", doctorBlockedOutput)
}

func doctorBlockedOutput(t *testing.T) {
	t.Run("canceled_ready", func(t *testing.T) {
		out, err := os.CreateTemp(t.TempDir(), "report")
		opsMust(t, err)
		defer out.Close()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := writeDoctor(ctx, out, make([]byte, 8192), false); err != reportedExit(ExitInterrupted) {
			t.Fatal(err)
		}
		info, err := out.Stat()
		opsMust(t, err)
		if info.Size() != 0 {
			t.Fatal("wrote a report after cancellation")
		}
	})
	t.Run("stalled_terminal", func(t *testing.T) {
		master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		opsMust(t, err)
		defer unix.Close(master)
		opsMust(t, unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0))
		index, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
		opsMust(t, err)
		tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", index), os.O_WRONLY|unix.O_NOCTTY, 0)
		opsMust(t, err)
		defer tty.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- writeDoctor(ctx, tty, bytes.Repeat([]byte("row\n"), 65536), false) }()
		fds := []unix.PollFd{{Fd: int32(master), Events: unix.POLLIN}}
		if n, err := unix.Poll(fds, 1000); err != nil || n != 1 {
			t.Fatalf("terminal received no output: %v", err)
		}
		time.Sleep(40 * time.Millisecond)
		flags, err := unix.FcntlInt(tty.Fd(), unix.F_GETFL, 0)
		opsMust(t, err)
		if flags&unix.O_NONBLOCK != 0 {
			t.Fatal("changed the inherited output flags")
		}
		cancel()
		select {
		case err := <-done:
			if err != reportedExit(ExitInterrupted) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("stalled terminal did not honor cancellation")
		}
	})
	bin := us3BuildHoopa(t)
	for _, tc := range []struct {
		name   string
		signal bool
		want   int
	}{
		{"interrupt_report", true, 130},
		{"interrupt_error", true, 130},
		{"timeout", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			opsMust(t, err)
			defer reader.Close()
			defer writer.Close()
			size, err := unix.FcntlInt(writer.Fd(), unix.F_GETPIPE_SZ, 0)
			opsMust(t, err)
			padding := bytes.Repeat([]byte("x"), size)
			_, err = writer.Write(padding)
			opsMust(t, err)
			dir := t.TempDir()
			f := us3NewCLI(t, filepath.Join(dir, "home"))
			ready := make(chan struct{})
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				close(ready)
				if tc.name == "interrupt_error" {
					<-req.Context().Done()
					return
				}
				fmt.Fprint(w, `{"ip":"192.0.2.1","region":"lab"}`)
			}))
			defer proxy.Close()
			f.call(0, "route", "add", "local", "--type", "external", "--url", proxy.URL)
			timeout := "1s"
			if tc.signal {
				timeout = "5s"
			}
			cmd := us3Process(t, dir, bin, "--home", f.home, "doctor", "--json", "--route", "local", "--timeout", timeout, "--probe", "http://127.0.0.1:28180/")
			cmd.Stdout = writer
			start := time.Now()
			opsMust(t, cmd.Start())
			defer cmd.Process.Kill()
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				t.Fatal("probe never started")
			}
			budget := 1500 * time.Millisecond
			if tc.signal {
				time.Sleep(50 * time.Millisecond)
				start, budget = time.Now(), time.Second
				opsMust(t, cmd.Process.Signal(os.Interrupt))
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if cmd.ProcessState.ExitCode() != tc.want {
					t.Fatalf("exit %v, want %d", err, tc.want)
				}
			case <-time.After(budget - time.Since(start)):
				cmd.Process.Kill()
				<-done
				t.Fatal("full output pipe blocked doctor exit")
			}
			opsMust(t, writer.Close())
			got, err := io.ReadAll(reader)
			opsMust(t, err)
			if !bytes.Equal(got, padding) {
				t.Fatal("partial or repeated output on a full pipe")
			}
		})
	}
}

func doctorActionDeadlines(t *testing.T) {
	t.Run("completed_rows_survive", func(t *testing.T) {
		report := doctor.Report{Scope: "overview", Mode: "inspect"}
		for _, name := range []string{"complete", "pending"} {
			row := doctor.NewRoute(name, "external")
			row.Availability = doctor.Result("pass", "declared", "")
			row.Ingress = doctor.Result("pass", "reachable", "")
			report.Routes = append(report.Routes, row)
		}
		report.Routes[1].Ingress = doctor.Result("unknown", "timeout", "Retry.")
		doctorTimeout(&report, false)
		if report.Reduce() != doctor.Finding || report.Routes[0].Availability.Status != "pass" || report.Routes[1].Availability.Status != "pass" || report.Routes[1].Ingress.Reason != "timeout" {
			t.Fatal(report)
		}
	})
	bin := us3BuildHoopa(t)
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	ready := make(chan struct{}, 8)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ready <- struct{}{}
		<-r.Context().Done()
	}))
	defer proxy.Close()
	f.call(0, "route", "add", "stall", "--type", "external", "--url", proxy.URL)
	args := []string{"--home", f.home, "doctor", "--route", "stall", "--probe", "http://127.0.0.1:9030/"}
	for _, jsonMode := range []bool{false, true} {
		cmd := us3Process(t, t.TempDir(), bin, append(args, "--timeout=1s")...)
		if jsonMode {
			cmd.Args = append(cmd.Args, "--json")
		}
		out, stderr := us3RunProcess(t, cmd, 1)
		if stderr != "" || !strings.Contains(out, "timeout") {
			t.Fatal(out, stderr)
		}
		if jsonMode && us3JSON[doctor.Report](t, out).Routes[0].Probe.Check.Status != "unknown" {
			t.Fatal(out)
		}
		select {
		case <-ready:
		default:
			t.Fatal("probe never started")
		}
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		cmd := us3Process(t, t.TempDir(), bin, append(args, "--json")...)
		doctorInterrupt(t, cmd, sig, ready)
	}
	// Signal after the request starts, leaving at most 300 ms on the
	// command's original clock. The second signal must not reset the wait.
	cmd := us3Process(t, t.TempDir(), bin, append(args, "--timeout=1s", "--json")...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("no pending echo request")
	}
	time.Sleep(700 * time.Millisecond)
	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond || cmd.ProcessState.ExitCode() != 130 || stderr.Len() != 0 {
		t.Fatalf("late interruption %v %v %q %q", elapsed, cmd.ProcessState, out.String(), stderr.String())
	}
	doctorError(t, out.String(), 130)
	for _, trial := range []bool{false, true} {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started")
		script := `trap '' TERM INT
if [ "$1" = trial ] && [ ! -e "$2" ]; then
  echo baseline > "$2"
  printf '{"challenge":"%s","result":"reply"}' "$HOOPA_DOCTOR_CHALLENGE"
  exit 0
fi
echo wait >> "$2"
while true; do sleep 1; done`
		stage := "baseline"
		if trial {
			stage = "trial"
		}
		cmd := us3Process(t, dir, bin, "--home", f.home, "doctor", "--route", "stall", "--self-check", "--json", "--", "/bin/sh", "-c", script, "sh", stage, marker)
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			for ctx.Err() == nil {
				data, _ := os.ReadFile(marker)
				if bytes.Contains(data, []byte("wait")) {
					ready <- struct{}{}
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		doctorInterrupt(t, cmd, syscall.SIGTERM, ready)
		cancel()
	}
}

func doctorInterrupt(t *testing.T, cmd *exec.Cmd, sig syscall.Signal, ready <-chan struct{}) {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	select {
	case <-ready:
	case <-time.After(4 * time.Second):
		t.Fatal("diagnostic did not become ready")
	}
	start := time.Now()
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil || cmd.ProcessState.ExitCode() != 130 || time.Since(start) > time.Second || stderr.Len() != 0 {
		t.Fatalf("interrupt: %v in %v stdout %s stderr %s", err, time.Since(start), &out, &stderr)
	}
	doctorError(t, out.String(), 130)
}

func doctorConnectionCases(t *testing.T) {
	const row = `{"id":"id","route":"test","source":"127.0.0.1:20000","destination":"mock.invalid:443","network":"tcp","start":"2026-12-19T03:00:00Z","rule":"MATCH","chains":["DIRECT"],"upload":1,"download":2}`
	valid := func(count int) string {
		return `{"schema_version":"v1","ok":true,"data":{"connections":[` + strings.TrimSuffix(strings.Repeat(row+",", count), ",") + `]}}`
	}
	for _, tc := range []struct {
		name, payload string
		limit         int64
		exit          int
		overflow      bool
	}{
		{"complete", valid(4096), doctorReadLimit, 0, false},
		{"rows", valid(4097), doctorReadLimit, 1, true},
		{"at_budget", valid(1), int64(len(valid(1))), 0, false},
		{"over_budget", valid(1), int64(len(valid(1)) - 1), 1, true},
		{"partial_row_at_budget", valid(1), 90, 1, true},
		{"null_in_partial_row", strings.Replace(valid(1), `"id":"id"`, `"id":null`, 1), 90, 1, false},
		{"duplicate_in_partial_row", strings.Replace(valid(1), `"id":"id"`, `"id":"id","ID":"a"`, 1), 90, 1, false},
		{"number_in_partial_row", strings.Replace(valid(1), `"id":"id"`, `"id":5`, 1), 90, 1, false},
		{"invalid_chain_in_partial_row", strings.Replace(valid(1), `"id":"id"`, `"chains":[null]`, 1), 90, 1, false},
		{"extra_in_partial_row", strings.Replace(valid(1), `"id":"id"`, `"other":null,"id":"id"`, 1), 90, 1, true},
		{"invalid_second_partial_row", strings.Replace(valid(2), `},{"id":"id"`, `},{"id":null`, 1), int64(len(valid(1)) + 30), 1, false},
		{"syntax_before_budget", strings.Replace(valid(2), `"id":"id"`, `"id":?`, 1), 300, 1, false},
		{"status_before_budget", strings.Replace(valid(2), `"ok":true`, `"ok":null`, 1), 300, 1, false},
		{"row_before_budget", strings.Replace(valid(2), `"upload":1`, `"upload":null`, 1), 300, 1, false},
		{"duplicate_before_budget", strings.Replace(valid(2), `"id":"id"`, `"id":"id","id":"id"`, 1), 300, 1, false},
		{"trailing_before_budget", valid(1) + "xx", int64(len(valid(1)) + 1), 1, false},
		{"trailing", valid(1) + "x", doctorReadLimit, 1, false},
		{"null", strings.Replace(valid(1), `"upload":1`, `"upload":null`, 1), doctorReadLimit, 1, false},
		{"missing_field", strings.Replace(valid(1), `"network":"tcp",`, "", 1), doctorReadLimit, 1, false},
		{"duplicates", strings.Replace(valid(1), `"id":"id"`, `"id":"id","id":"id"`, 1), doctorReadLimit, 1, false},
		{"eof", valid(1)[:30], doctorReadLimit, 1, false},
		{"daemon_stopping", "", 1, 4, false}, {"daemon_offline", "", 1, 4, false}, {"core_stopped", "", 1, 1, false}, {"unauthorized", "", 1, 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := doctorReaderFixture(t, func(w http.ResponseWriter, req *http.Request) {
				if req.URL.RequestURI() != "/v1/connections" {
					t.Error(req.URL)
				}
				if tc.payload == "" {
					code, _ := store.ControlErrorStatus(tc.name)
					w.WriteHeader(code)
					_ = WriteError(w, store.ControlError(tc.name, "PRIVATE_CANARY", nil))
				} else {
					fmt.Fprint(w, tc.payload)
				}
			})
			s := doctorSampler{reader: r, remaining: tc.limit}
			rows, err := s.read(t.Context())
			if ExitCode(err) != tc.exit || errors.Is(err, doctor.ErrSampleLimit) != tc.overflow || strings.Contains(fmt.Sprint(err), "PRIVATE_CANARY") {
				t.Fatal(err)
			}
			if err == nil && (len(rows) == 0 || rows[0].Network != "tcp" || rows[0].Download != 2 || s.remaining != tc.limit-int64(len(tc.payload))) {
				t.Fatal("sample lost fields or bytes")
			}
		})
	}
}

func TestSSHDoctorStrictOffline(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "home"))
	f.call(0, "route", "add", "unpublished", "--type", "rule-routed", "--rule-mode", "rules", "--default-target", "REJECT", "--port", "28181")
	f.call(ExitRuntime, "doctor", "--offline", "--json")
	out, _ := f.call(ExitRouteUnavailable, "doctor", "--offline", "--require-ready", "--json")
	if r := us3JSON[doctor.Report](t, out); len(r.Routes) != 1 || r.Routes[0].Availability.Reason != "unpublished" {
		t.Fatalf("lost diagnostic details %s", out)
	}
	f.app.Stdout = us3WriterFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe })
	f.call(ExitRuntime, "doctor", "--offline", "--require-ready", "--json")
	f.app.Stdout = &f.stdout
	us3Write(t, filepath.Join(f.paths.ConfigDir, store.RoutesFile), "malformed: [", 0600)
	f.call(ExitValidation, "doctor", "--offline", "--require-ready", "--json")
}
