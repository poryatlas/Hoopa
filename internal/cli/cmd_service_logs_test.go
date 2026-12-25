package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestUnitOpsServiceRenderSystemd(t *testing.T) {
	home := t.TempDir()
	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}

	if code := app.Run([]string{"--home", home, "service", "render", "systemd", "--listen", "127.0.0.1:19090"}); code != ExitOK || stderr.Len() != 0 {
		t.Fatalf("service render exit=%d stderr=%q", code, &stderr)
	}
	unit := stdout.String()
	for _, want := range []string{
		"[Unit]", "[Service]", "Type=simple", "KillMode=process", "Restart=on-failure",
		"--home", home, "daemon run --listen 127.0.0.1:19090", "[Install]", "WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"--home", home, "--json", "service", "render", "systemd"}); code != ExitOK || stderr.Len() != 0 {
		t.Fatalf("service render --json exit=%d stderr=%q", code, &stderr)
	}
	var env envelope
	opsMust(t, json.Unmarshal(stdout.Bytes(), &env))
	if !env.OK {
		t.Fatalf("expected ok JSON envelope: %s", &stdout)
	}

	// Non-loopback --listen is rejected.
	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"--home", home, "service", "render", "systemd", "--listen", "0.0.0.0:19090"}); code == ExitOK {
		t.Fatalf("expected non-loopback --listen to fail")
	}

	// systemdQuoteArg escapes $ as $$ and % as %%.
	if got := systemdQuoteArg(`/opt/$foo/bar%baz`); got != `"/opt/$$foo/bar%%baz"` {
		t.Fatalf("systemdQuoteArg mismatch: got %q", got)
	}
}

func TestUnitOpsDaemonStopWithCoreAndCoreLogsFilter(t *testing.T) {
	t.Run("core_logs_passes_level_and_match", func(t *testing.T) {
		var gotQuery string
		f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/core/logs" {
				gotQuery = r.URL.RawQuery
				opsReply(w, `{"lines":["level=warning msg=\"dial DIRECT timeout\""]}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})
		out, _ := f.run(0, "", "core", "logs", "--lines", "20", "--level", "warn", "--match", "timeout")
		if !strings.Contains(gotQuery, "level=warning") || !strings.Contains(gotQuery, "match=timeout") ||
			!strings.Contains(out, "dial DIRECT timeout") {
			t.Fatalf("gotQuery=%q out=%q", gotQuery, out)
		}
		f.run(ExitUsage, "", "core", "logs", "--level", "bogus")
		f.run(ExitUsage, "", "core", "logs", "--lines", "0")
		f.run(ExitUsage, "", "core", "logs", "--direct-errors", "--level", "warning")
	})

	t.Run("daemon_stop_with_core_stops_core_first", func(t *testing.T) {
		var order []string
		f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			order = append(order, r.Method+" "+r.URL.Path)
			switch r.Method + " " + r.URL.Path {
			case "POST /v1/core/stop":
				opsReply(w, `{"action":"stopped","generation":3,"log_sink_drained":true}`)
			case "POST /v1/daemon/stop":
				opsReply(w, `{"stopping":true}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		runWithWait := func(home string, wantCode int, args ...string) string {
			t.Helper()
			var stdout, stderr bytes.Buffer
			app := App{
				Stdout:          &stdout,
				Stderr:          &stderr,
				WaitProcessExit: func(context.Context, int) error { return nil },
			}
			fullArgs := append([]string{"--home", home}, args...)
			if got := app.Run(fullArgs); got != wantCode {
				t.Fatalf("hoopa %v exit=%d want=%d stdout=%q stderr=%q", args, got, wantCode, stdout.String(), stderr.String())
			}
			return stdout.String()
		}
		out := runWithWait(f.home, 0, "daemon", "stop", "--with-core")
		if len(order) != 2 || order[0] != "POST /v1/core/stop" || order[1] != "POST /v1/daemon/stop" {
			t.Fatalf("call order = %#v", order)
		}
		if !strings.Contains(out, "Core stopped") || !strings.Contains(out, "Daemon stopped") {
			t.Fatalf("unexpected output: %q", out)
		}

		// JSON envelope returns both core and daemon payloads.
		order = nil
		jsonOut := runWithWait(f.home, 0, "daemon", "stop", "--with-core", "--json")
		if len(order) != 2 || !strings.Contains(jsonOut, `"core"`) || !strings.Contains(jsonOut, `"daemon"`) {
			t.Fatalf("unexpected --json output: %s order=%v", jsonOut, order)
		}

		// If core stop fails, daemon stop must NOT be called.
		order = nil
		fFail := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
			order = append(order, r.Method+" "+r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"schema_version":"v1","ok":false,"error":{"code":"validation_failed","message":"core stop blocked","exit_code":3}}`))
		})
		runWithWait(fFail.home, ExitValidation, "daemon", "stop", "--with-core")
		if len(order) != 1 || order[0] != "POST /v1/core/stop" {
			t.Fatalf("daemon stop should not run when core stop fails: order=%v", order)
		}
	})
}
