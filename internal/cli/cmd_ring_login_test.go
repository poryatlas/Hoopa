package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const testRingLoginURL = "https://auth.example.test/synthetic-login-link"

func TestRingLoginInteractive(t *testing.T) {
	for _, tc := range []struct {
		name, answer, phase, operationID, candidateID string
		generation                                    uint64
		direct                                        bool
		waitForExpiry                                 bool
		interruptBrowser, interruptPrompt             bool
		wantPOSTs, wantExit                           int
	}{
		{name: "accept", answer: "yes", phase: "needs_confirmation", operationID: "op-1", candidateID: "op-1", generation: 8, wantPOSTs: 3},
		{name: "resume", answer: "y", phase: "needs_confirmation", operationID: "op-1", candidateID: "op-1", generation: 8, direct: true, wantPOSTs: 2},
		{name: "decline", answer: "no", phase: "needs_confirmation", operationID: "op-1", candidateID: "op-1", generation: 8, wantPOSTs: 3, wantExit: ExitRouteUnavailable},
		{name: "generation replaced", phase: "needs_confirmation", operationID: "op-1", generation: 9, wantPOSTs: 1, wantExit: ExitRuntime},
		{name: "operation replaced", phase: "needs_confirmation", operationID: "op-2", generation: 8, wantPOSTs: 1, wantExit: ExitRuntime},
		{name: "candidate replaced", phase: "needs_confirmation", operationID: "op-1", candidateID: "op-2", generation: 8, wantPOSTs: 2, wantExit: ExitRuntime},
		{name: "operation ended", phase: "stopped", operationID: "op-1", generation: 8, wantPOSTs: 1, wantExit: ExitRuntime},
		{name: "browser login expired", phase: "auth_login", operationID: "op-1", generation: 8, waitForExpiry: true, wantPOSTs: 1, wantExit: ExitRuntime},
		{name: "browser login interrupted", phase: "auth_login", operationID: "op-1", generation: 8, interruptBrowser: true, wantPOSTs: 2, wantExit: ExitInterrupted},
		{name: "confirmation interrupted", phase: "needs_confirmation", operationID: "op-1", candidateID: "op-1", generation: 8, interruptPrompt: true, wantPOSTs: 3, wantExit: ExitInterrupted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expiry := time.Now().Add(5 * time.Second)
			if tc.waitForExpiry {
				expiry = time.Now().Add(time.Second)
			}
			var statuses, posts atomic.Int32
			home := ringLoginFixture(t, func(r *http.Request, body map[string]any) (int, any) {
				if r.Method == http.MethodGet {
					n := statuses.Add(1)
					if n == 1 {
						return 200, map[string]any{"auth_generation": 7, "phase": "stopped"}
					}
					phase := tc.phase
					if tc.name == "accept" && n == 2 {
						phase = "auth_login"
					}
					return 200, map[string]any{"auth_generation": tc.generation, "phase": phase, "plugin": map[string]any{"login_operation_id": tc.operationID}}
				}
				n := posts.Add(1)
				switch {
				case n == 1 && !tc.direct:
					if body["expected_auth_generation"] != json.Number("7") || body["confirm_tailnet"] != nil {
						t.Errorf("wrong login request: %v", body)
					}
					return 202, map[string]any{"state": "pending", "operation_id": "op-1", "auth_generation": 8, "expires_at": expiry, "auth_url": testRingLoginURL, "confirmation_required": true}
				case body["cancel"] == true:
					if !(tc.answer == "no" || tc.interruptBrowser || tc.interruptPrompt) ||
						body["operation_id"] != "op-1" || body["confirm_tailnet"] != nil || body["expected_auth_generation"] != nil {
						t.Errorf("wrong cancellation request: %v", body)
					}
					return 200, map[string]any{"state": "cancelled", "operation_id": "op-1"}
				case n == 2 && !tc.direct || n == 1 && tc.direct:
					if body["confirm_tailnet"] != nil || !tc.direct && body["expected_auth_generation"] != json.Number("8") {
						t.Errorf("wrong candidate request: %v", body)
					}
					return 202, map[string]any{"state": "needs_confirmation", "operation_id": tc.candidateID, "auth_generation": 8, "expires_at": expiry, "tailnet_id": "tailnet-test", "magic_dns_suffix": "lab.example.test", "confirmation_required": true}
				default:
					if !(tc.answer == "y" || tc.answer == "yes") || body["operation_id"] != "op-1" || body["confirm_tailnet"] != "tailnet-test" || body["expected_auth_generation"] != json.Number("8") {
						t.Errorf("wrong confirmation request: %v", body)
					}
					return 200, map[string]any{"state": "confirmed", "operation_id": "op-1"}
				}
			})

			master, ttyOut := openDoctorTestPTY(t)
			ttyIn, err := os.OpenFile(ttyOut.Name(), os.O_RDONLY|unix.O_NOCTTY, 0)
			opsMust(t, err)
			t.Cleanup(func() { _ = ttyIn.Close() })
			var stderr bytes.Buffer
			app := App{Stdin: ttyIn, Stdout: ttyOut, Stderr: &stderr}
			ctx, interrupt := context.WithCancel(t.Context())
			defer interrupt()
			app.Commands = map[string]Command{"ring": func(inv Invocation, args []string) error {
				inv.signalContext = ctx
				return app.ringCommand(inv, args)
			}}
			done := make(chan int, 1)
			if tc.name == "decline" {
				// A pasted answer from before the candidate was shown is not consent.
				_, err := unix.Write(master, []byte("yes\n"))
				opsMust(t, err)
			}
			go func() { done <- app.Run([]string{"--home", home, "ring", "login"}) }()
			output := ""
			if !tc.direct {
				output += readRingLoginTTY(t, master, "Return here to confirm the Tailnet.")
				if strings.Count(output, testRingLoginURL) != 1 {
					t.Fatalf("login URL should appear once: %q", output)
				}
			}
			if tc.interruptBrowser {
				interrupt()
			}
			if tc.answer != "" || tc.interruptPrompt {
				if !strings.Contains(output, "[y/N]") {
					output += readRingLoginTTY(t, master, "[y/N]")
				}
				if !strings.Contains(output, "tailnet-test") || !strings.Contains(output, "lab.example.test") {
					t.Fatalf("missing candidate: %q", output)
				}
				wantBeforeAnswer := tc.wantPOSTs - 1
				if got := int(posts.Load()); got != wantBeforeAnswer {
					t.Fatalf("sent %d requests before consent, want %d", got, wantBeforeAnswer)
				}
				if tc.interruptPrompt {
					interrupt()
				} else {
					_, err := unix.Write(master, []byte(tc.answer+"\n"))
					opsMust(t, err)
				}
			}
			select {
			case exit := <-done:
				if exit != tc.wantExit || int(posts.Load()) != tc.wantPOSTs || strings.Contains(stderr.String(), testRingLoginURL) {
					t.Fatalf("exit=%d posts=%d stderr=%q", exit, posts.Load(), stderr.String())
				}
			case <-time.After(6 * time.Second):
				t.Fatal("login command timed out")
			}
		})
	}
}

func TestRingLoginRedirectedAndJSON(t *testing.T) {
	for _, jsonMode := range []bool{false, true} {
		var requests atomic.Int32
		home := ringLoginFixture(t, func(r *http.Request, body map[string]any) (int, any) {
			requests.Add(1)
			if r.Method == http.MethodGet {
				return 200, map[string]any{"auth_generation": 8, "phase": "needs_confirmation"}
			}
			if body["confirm_tailnet"] == "tailnet-test" {
				if body["operation_id"] != "op-1" || body["expected_auth_generation"] != json.Number("8") {
					t.Error("confirmation did not identify the observed login operation")
				}
				return 200, map[string]any{"state": "confirmed", "operation_id": "op-1"}
			}
			return 202, map[string]any{"state": "needs_confirmation", "operation_id": "op-1", "auth_generation": 8, "expires_at": time.Now().Add(5 * time.Second), "tailnet_id": "tailnet-test", "magic_dns_suffix": "lab.example.test"}
		})
		var out, stderr bytes.Buffer
		app := App{Stdin: ringLoginUnreadable{t}, Stdout: &out, Stderr: &stderr}
		args := []string{"--home", home, "ring", "login"}
		if jsonMode {
			args = append(args, "--json")
		}
		if exit := app.Run(args); exit != 0 || requests.Load() != 2 || !strings.Contains(out.String(), "tailnet-test") || strings.Contains(out.String(), "[y/N]") || stderr.Len() != 0 {
			t.Fatalf("json=%t exit=%d requests=%d stdout=%q stderr=%q", jsonMode, exit, requests.Load(), &out, &stderr)
		}
		if jsonMode && (bytes.Count(out.Bytes(), []byte("\n")) != 1 || !json.Valid(out.Bytes())) {
			t.Fatalf("invalid JSON envelope: %s", &out)
		}
		if exit := app.Run(append(args, "--confirm-tailnet", "tailnet-test", "--operation-id", "op-1")); exit != 0 || requests.Load() != 4 || !strings.Contains(out.String(), "confirmed") {
			t.Fatalf("explicit confirmation exit=%d requests=%d stdout=%q", exit, requests.Load(), &out)
		}
		if !jsonMode && (!strings.Contains(out.String(), "stopped") || !strings.Contains(out.String(), "hoopa ring up")) {
			t.Fatalf("human login confirmation missing AuthN-only guidance: %q", out.String())
		}
		if exit := app.Run([]string{"--home", home, "ring", "status", "--require-ready"}); exit != ExitRouteUnavailable || !strings.Contains(stderr.String(), "needs_confirmation") {
			t.Fatalf("status exit=%d stderr=%q", exit, &stderr)
		}
	}
}

func TestRingLoginInvalidOperationFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--operation-id", "op"},
		{"--confirm-tailnet", "tn", "--operation-id="},
		{"--confirm-tailnet", "tn", "--operation-id", "op", "--auth-key-stdin"},
		{"--confirm-tailnet", "tn", "--operation-id", "op", "--cancel", "op"},
	} {
		runRingCLI(t, t.TempDir(), "", ExitUsage, append([]string{"ring", "login"}, args...)...)
	}
}

func TestRingLoginConfirmationDeadline(t *testing.T) {
	_, ttyOut := openDoctorTestPTY(t)
	ttyIn, err := os.OpenFile(ttyOut.Name(), os.O_RDONLY|unix.O_NOCTTY, 0)
	opsMust(t, err)
	defer ttyIn.Close()
	for _, stop := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		want := context.DeadlineExceeded
		if stop {
			time.AfterFunc(20*time.Millisecond, cancel)
			want = context.Canceled
		}
		accepted, err := readRingLoginConfirmation(ctx, ttyIn)
		cancel()
		if accepted || !errors.Is(err, want) {
			t.Fatalf("accepted=%t err=%v, want %v", accepted, err, want)
		}
	}
}

func TestRingLoginErrorHidesURL(t *testing.T) {
	home := ringLoginFixture(t, func(r *http.Request, _ map[string]any) (int, any) {
		if r.Method == http.MethodGet {
			return 200, map[string]any{"auth_generation": 8}
		}
		return 400, store.ErrorInfo{Code: "invalid_request", Message: "error with " + testRingLoginURL, ExitCode: ExitUsage, Details: map[string]any{"url": testRingLoginURL}}
	})
	var out, stderr bytes.Buffer
	app := App{Stdin: ringLoginUnreadable{t}, Stdout: &out, Stderr: &stderr}
	if exit := app.Run([]string{"--home", home, "ring", "login", "--json"}); exit != ExitUsage || strings.Contains(out.String(), testRingLoginURL) {
		t.Fatalf("exit=%d stdout=%q", exit, &out)
	}
}

type ringLoginUnreadable struct{ t *testing.T }

func (r ringLoginUnreadable) Read([]byte) (int, error) {
	r.t.Error("login read redirected input")
	return 0, io.EOF
}

func ringLoginFixture(t *testing.T, respond func(*http.Request, map[string]any) (int, any)) string {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Method == http.MethodPost {
			dec := json.NewDecoder(r.Body)
			dec.UseNumber()
			if err := dec.Decode(&body); err != nil {
				t.Error(err)
			}
		}
		status, value := respond(r, body)
		env := map[string]any{"schema_version": "v2", "ok": status < 400}
		if status < 400 {
			env["data"] = value
		} else {
			env["error"] = value
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(env)
	}))
	t.Cleanup(srv.Close)
	writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, srv.Listener.Addr().String()))
	return home
}

func readRingLoginTTY(t *testing.T, master int, until string) string {
	t.Helper()
	var output bytes.Buffer
	for !strings.Contains(output.String(), until) {
		poll := []unix.PollFd{{Fd: int32(master), Events: unix.POLLIN}}
		ready, err := unix.Poll(poll, 3000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		opsMust(t, err)
		if ready == 0 {
			t.Fatalf("timed out waiting for %q, got %q", until, &output)
		}
		var chunk [1024]byte
		n, err := unix.Read(master, chunk[:])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		opsMust(t, err)
		if n == 0 {
			t.Fatalf("terminal closed while waiting for %q, got %q", until, &output)
		}
		output.Write(chunk[:n])
	}
	return output.String()
}

func TestRegressionP2_17CLILoginReportsActivePhaseForPendingUp(t *testing.T) {
	// 1. Completing a pending `ring up` enrollment reports active authorization (phase=ready), NOT zero active capabilities.
	homeActive := ringLoginFixture(t, func(r *http.Request, _ map[string]any) (int, any) {
		if r.Method == http.MethodGet {
			return 200, map[string]any{"auth_generation": 8, "phase": "needs_confirmation"}
		}
		return 200, map[string]any{
			"state":        "confirmed",
			"phase":        "ready",
			"effective":    map[string]any{"outbound": true, "inbound": false, "relay": false},
			"operation_id": "op-up",
		}
	})
	var outActive, errActive bytes.Buffer
	appActive := App{Stdin: ringLoginUnreadable{t}, Stdout: &outActive, Stderr: &errActive}
	if exit := appActive.Run([]string{"--home", homeActive, "ring", "login", "--confirm-tailnet", "tailnet-test", "--operation-id", "op-up"}); exit != 0 {
		t.Fatalf("exit=%d stderr=%q", exit, &errActive)
	}
	if !strings.Contains(outActive.String(), "phase=ready") || strings.Contains(outActive.String(), "zero active capabilities") {
		t.Fatalf("pending ring up confirmation printed misleading message: %q", outActive.String())
	}

	// 2. Pure `ring login` (phase=stopped, no effective capabilities) reports stopped with zero active capabilities.
	homeStopped := ringLoginFixture(t, func(r *http.Request, _ map[string]any) (int, any) {
		if r.Method == http.MethodGet {
			return 200, map[string]any{"auth_generation": 8, "phase": "needs_confirmation"}
		}
		return 200, map[string]any{
			"state":        "confirmed",
			"phase":        "stopped",
			"operation_id": "op-login",
		}
	})
	var outStopped, errStopped bytes.Buffer
	appStopped := App{Stdin: ringLoginUnreadable{t}, Stdout: &outStopped, Stderr: &errStopped}
	if exit := appStopped.Run([]string{"--home", homeStopped, "ring", "login", "--confirm-tailnet", "tailnet-test", "--operation-id", "op-login"}); exit != 0 {
		t.Fatalf("exit=%d stderr=%q", exit, &errStopped)
	}
	if !strings.Contains(outStopped.String(), "zero active capabilities") || strings.Contains(outStopped.String(), "phase=ready") {
		t.Fatalf("pure ring login confirmation printed unexpected message: %q", outStopped.String())
	}
}
