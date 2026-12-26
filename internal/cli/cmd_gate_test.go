package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

func runGateApp(home string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}
	full := append([]string{"--home", home}, args...)
	code := app.Run(full)
	return code, stdout.String(), stderr.String()
}

func TestV4GateCLI(t *testing.T) {
	t.Run("funnel flag is unconditionally rejected with gate_target_forbidden", func(t *testing.T) {
		home := t.TempDir()
		code, stdout, _ := runGateApp(home, "--json", "gate", "open", "web", "--target", "http://127.0.0.1:3000", "--funnel")
		if code != ExitValidation {
			t.Fatalf("exit code = %d, want %d (stdout: %s)", code, ExitValidation, stdout)
		}
		var env struct {
			OK    bool            `json:"ok"`
			Error store.ErrorInfo `json:"error"`
		}
		if err := json.Unmarshal([]byte(stdout), &env); err != nil {
			t.Fatalf("unmarshal json: %v (%s)", err, stdout)
		}
		if env.OK || env.Error.Code != "gate_target_forbidden" {
			t.Fatalf("unexpected error envelope: %+v", env)
		}
	})

	t.Run("offline list and status read persisted state without daemon", func(t *testing.T) {
		home := t.TempDir()
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatalf("resolve paths: %v", err)
		}
		cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
		if err != nil {
			t.Fatalf("open config dir: %v", err)
		}
		defer cfgRoot.Close()
		cfg := store.TailscaleConfig{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			Gate:          store.GatePolicyConfig{DefaultTTL: "2h", MaxTTL: "24h"},
		}
		if err := store.WriteTailscaleConfig(cfgRoot, cfg); err != nil {
			t.Fatalf("save tailscale config: %v", err)
		}

		stateRoot, err := store.OpenRoot(paths.StateDir, true)
		if err != nil {
			t.Fatalf("open state dir: %v", err)
		}
		defer stateRoot.Close()
		now := time.Now().UTC().Truncate(time.Second)
		st := store.GateRuntimeState{
			SchemaVersion: store.SchemaVersion,
			Mode:          "userspace",
			SocketPath:    tailscale.GateSocketPath(paths),
			IdentityMode:  "persistent",
			Leases: map[string]store.GateLease{
				"preview": {
					Name:       "preview",
					TargetKind: "loopback",
					Target:     "http://127.0.0.1:5173",
					Proto:      "https",
					Port:       8443,
					Path:       "/",
					OpenedAt:   now,
					ExpiresAt:  now.Add(time.Hour),
				},
			},
		}
		if err := store.WriteGateRuntimeState(stateRoot, st); err != nil {
			t.Fatalf("save gate state: %v", err)
		}

		code, stdout, stderr := runGateApp(home, "--json", "gate", "list", "--offline")
		if code != ExitOK {
			t.Fatalf("gate list --offline failed (%d): stderr=%s stdout=%s", code, stderr, stdout)
		}
		var listEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Mode   string                `json:"mode"`
				Leases []tailscale.LeaseView `json:"leases"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(stdout), &listEnv); err != nil {
			t.Fatalf("unmarshal list: %v (%s)", err, stdout)
		}
		if !listEnv.OK || listEnv.Data.Mode != "userspace" || len(listEnv.Data.Leases) != 1 || listEnv.Data.Leases[0].Name != "preview" {
			t.Fatalf("unexpected offline list: %+v", listEnv)
		}

		code, stdout, stderr = runGateApp(home, "--json", "gate", "status", "--offline")
		if code != ExitOK {
			t.Fatalf("gate status --offline failed (%d): stderr=%s stdout=%s", code, stderr, stdout)
		}
		var statusEnv struct {
			OK   bool                       `json:"ok"`
			Data tailscale.DiagnosticReport `json:"data"`
		}
		if err := json.Unmarshal([]byte(stdout), &statusEnv); err != nil {
			t.Fatalf("unmarshal status: %v (%s)", err, stdout)
		}
		if !statusEnv.OK || statusEnv.Data.Mode != "userspace" || len(statusEnv.Data.Leases) != 1 || statusEnv.Data.Connectivity != nil {
			t.Fatalf("unexpected offline status: %+v", statusEnv)
		}

		// An unapplied or malformed edit cannot hide the recorded provider or lease.
		st.OutboundActive = true
		st.OutboundListen = "127.0.0.1:10855"
		if err := store.WriteGateRuntimeState(stateRoot, st); err != nil {
			t.Fatal(err)
		}
		for _, desired := range []string{"schema_version: v1\nmode: disabled\n", "mode: [\n"} {
			opsMust(t, cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte(desired), 0600))
			code, stdout, stderr = runGateApp(home, "--json", "gate", "status", "--offline")
			if err := json.Unmarshal([]byte(stdout), &statusEnv); err != nil || code != ExitOK {
				t.Fatalf("offline status (%d), JSON %s, stderr %s: %v", code, stdout, stderr, err)
			}
			got := statusEnv.Data
			if got.Mode != "userspace" || got.ProviderState != "unknown" || got.Node.OutboundActive ||
				got.ActiveGateLeases != 1 || got.EarliestGateExpiry == nil || !got.EarliestGateExpiry.Equal(now.Add(time.Hour)) {
				t.Fatalf("offline state for %q: %+v", desired, got)
			}
		}

		for _, command := range [][]string{{"gate", "status"}, {"doctor", "--tailscale"}} {
			code, stdout, stderr = runGateApp(home, append([]string{"--json"}, command...)...)
			if code != ExitOK || !strings.Contains(stdout, "daemon_unavailable") ||
				!strings.Contains(stdout, `"active_gate_leases":1`) || strings.Contains(stdout, `"provider_state":"running"`) {
				t.Fatalf("stopped-daemon fallback %v (%d): %s %s", command, code, stdout, stderr)
			}
		}

		// Human formatting smoke test.
		code, stdout, stderr = runGateApp(home, "gate", "list", "--offline")
		if code != ExitOK || !strings.Contains(stdout, "preview") || !strings.Contains(stdout, "127.0.0.1:5173") {
			t.Fatalf("unexpected human list (%d): stdout=%s stderr=%s", code, stdout, stderr)
		}
	})

	t.Run("extend and close require name or --all exclusively", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "h")
		code, _, _ := runGateApp(home, "gate", "extend", "--ttl", "1h")
		if code != ExitUsage {
			t.Fatalf("extend missing target exit = %d, want %d", code, ExitUsage)
		}
		code, _, _ = runGateApp(home, "gate", "extend", "web", "--all", "--ttl", "1h")
		if code != ExitUsage {
			t.Fatalf("extend both name and --all exit = %d, want %d", code, ExitUsage)
		}
		code, _, _ = runGateApp(home, "gate", "close")
		if code != ExitUsage {
			t.Fatalf("close missing target exit = %d, want %d", code, ExitUsage)
		}
		code, _, _ = runGateApp(home, "gate", "close", "web", "--all")
		if code != ExitUsage {
			t.Fatalf("close both name and --all exit = %d, want %d", code, ExitUsage)
		}
	})

	t.Run("login timeout bounds enforced", func(t *testing.T) {
		home := t.TempDir()
		code, _, _ := runGateApp(home, "gate", "login", "--timeout", "1s")
		if code != ExitUsage {
			t.Fatalf("login short timeout exit = %d, want %d", code, ExitUsage)
		}
		code, _, _ = runGateApp(home, "gate", "login", "--timeout", "10m")
		if code != ExitUsage {
			t.Fatalf("login long timeout exit = %d, want %d", code, ExitUsage)
		}
	})
}

func TestV4GateCLIOwnershipRecovery(t *testing.T) {
	home := t.TempDir()
	paths := writeCLITailscaleConfig(t, home, store.TailscaleConfig{Mode: "disabled"})
	state, err := store.OpenRoot(paths.StateDir, true)
	opsMust(t, err)
	t.Cleanup(func() { state.Close() })
	file := filepath.Join(paths.StateDir, store.GateStateFile)
	now := time.Now().UTC()
	valid := store.GateRuntimeState{
		Mode: "userspace", IdentityMode: "ephemeral", SocketPath: tailscale.GateSocketPath(paths),
		Leases: map[string]store.GateLease{"preview": {
			Name: "preview", TargetKind: "loopback", Target: "127.0.0.1:5173",
			Proto: "tcp", Port: 8443, OpenedAt: now, ExpiresAt: now.Add(time.Hour),
		}},
	}
	corrupt := func(t *testing.T) {
		opsMust(t, state.WriteFileAtomic(store.GateStateFile, []byte(`{"leases":`), 0o600))
	}
	corrupt(t)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	opsMust(t, err)
	listen := listener.Addr().String()
	opsMust(t, listener.Close())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var daemonErr error
	go func() {
		defer close(done)
		daemonErr = daemon.Run(ctx, paths, daemon.Options{Listen: listen})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		opsMust(t, daemonErr)
	})
	startup, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for ready := false; !ready; {
		select {
		case <-done:
			t.Fatalf("daemon exited before discovery: %v", daemonErr)
		case <-startup.Done():
			t.Fatal("daemon did not publish discovery")
		case <-tick.C:
			client, err := (App{}).openControlClient(paths)
			if err == nil {
				_, err = client.call(startup, http.MethodGet, "/v1/status", nil)
				ready = err == nil
			}
		}
	}

	commands := []struct {
		args                  []string
		section               string
		unknownHuman, healthy string
	}{
		{[]string{"gate", "list"}, "", "Active Gate leases: unknown", "preview"},
		{[]string{"gate", "status"}, "", "Active Gate leases: unknown", "preview"},
		{[]string{"doctor", "--tailscale"}, "tailscale", "active count unknown", "Gate leases (1 active)"},
		{[]string{"status"}, "tailscale", "active_gates=unknown", "active_gates=1"},
	}
	check := func(t *testing.T, offline, unavailable bool) {
		t.Helper()
		for _, command := range commands {
			args := slices.Clone(command.args)
			if offline {
				args = append(args, "--offline")
			}
			wantExit := ExitOK
			if unavailable && args[0] == "doctor" {
				wantExit = ExitRuntime
			}
			exit, human, stderr := runGateApp(home, args...)
			if exit != wantExit {
				t.Fatalf("%v exit %d: %s %s", args, exit, human, stderr)
			}
			exit, raw, stderr := runGateApp(home, append([]string{"--json"}, args...)...)
			if exit != wantExit {
				t.Fatalf("%v JSON exit %d: %s %s", args, exit, raw, stderr)
			}
			var result struct {
				OK   bool                       `json:"ok"`
				Data map[string]json.RawMessage `json:"data"`
			}
			opsMust(t, json.Unmarshal([]byte(raw), &result))
			if !result.OK {
				t.Fatalf("%v returned an unsuccessful result: %s", args, raw)
			}
			data := result.Data
			if command.section != "" {
				data = nil
				opsMust(t, json.Unmarshal(result.Data[command.section], &data))
			}
			count, leases := string(data["active_gate_leases"]), string(data["leases"])
			showsLeases := args[0] != "status"
			if unavailable {
				if count != "null" || showsLeases && leases != "null" ||
					!strings.Contains(string(data["advisories"]), "gate_state_unavailable") ||
					!strings.Contains(human, command.unknownHuman) || !strings.Contains(human, "gate_state_unavailable") ||
					strings.Contains(human, "No active gate leases") || strings.Contains(human, "preview") {
					t.Fatalf("%v hid unavailable ownership: %s\n%s", args, human, raw)
				}
			} else if string(data["mode"]) != `"userspace"` || count != "1" ||
				showsLeases && !strings.Contains(leases, `"name":"preview"`) ||
				strings.Contains(raw, "gate_state_unavailable") || !strings.Contains(human, command.healthy) {
				t.Fatalf("%v did not recover recorded ownership: %s\n%s", args, human, raw)
			}
		}
	}
	for _, tc := range []struct {
		name  string
		fault func(*testing.T)
	}{
		{"corrupt", corrupt},
		{"loose mode", func(t *testing.T) {
			opsMust(t, store.WriteGateRuntimeState(state, valid))
			opsMust(t, os.Chmod(file, 0o644))
		}},
		{"misplaced socket", func(t *testing.T) {
			misplaced := valid
			misplaced.SocketPath = filepath.Join(home, "stray.sock")
			opsMust(t, store.WriteGateRuntimeState(state, misplaced))
		}},
		{"symlinked record", func(t *testing.T) {
			original := filepath.Join(home, "previous.json")
			opsMust(t, os.Rename(file, original))
			opsMust(t, os.Symlink(original, file))
			t.Cleanup(func() { _ = os.Remove(original) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.fault(t)
			check(t, false, true)
			check(t, true, true)
			if tc.name == "symlinked record" {
				opsMust(t, os.Remove(file))
			}
			opsMust(t, store.WriteGateRuntimeState(state, valid))
			check(t, false, false)
			check(t, true, false)
		})
	}

	cancel()
	<-done
	opsMust(t, daemonErr)
	corrupt(t)
	for _, args := range [][]string{{"gate", "status"}, {"doctor", "--tailscale"}} {
		wantExit := ExitOK
		if args[0] == "doctor" {
			wantExit = ExitRuntime
		}
		exit, human, stderr := runGateApp(home, args...)
		if exit != wantExit || !strings.Contains(human, "unknown") ||
			!strings.Contains(human, "daemon_unavailable") || !strings.Contains(human, "gate_state_unavailable") ||
			strings.Contains(human, "No active gate leases") {
			t.Fatalf("stopped-daemon fallback %v (%d): %s %s", args, exit, human, stderr)
		}
		exit, raw, stderr := runGateApp(home, append([]string{"--json"}, args...)...)
		if exit != wantExit || !strings.Contains(raw, `"active_gate_leases":null`) ||
			!strings.Contains(raw, "daemon_unavailable") || !strings.Contains(raw, "gate_state_unavailable") {
			t.Fatalf("stopped-daemon JSON fallback %v (%d): %s %s", args, exit, raw, stderr)
		}
	}
}

func TestV4GateCLICleanupFailure(t *testing.T) {
	const summary = `"mode":"host","provider_state":"running","active_gate_leases":0,"cleanup_failed_gate_leases":1`
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/status":
			opsReply(w, `{"generation":0,"active_snapshot_id":null,"verified_at":null,"core":{"state":"stopped"},"routes":[],"tailscale":{`+summary+`,"advisories":["gate_cleanup_failed"]}}`)
		case "/v1/gate/status":
			opsReply(w, `{`+summary+`,"leases":[{"name":"preview","proto":"tcp","port":8443,"target":"127.0.0.1:5173","cleanup_failed":true}]}`)
		default:
			if !replyGateTestDoctorInventory(w, r) {
				t.Errorf("unexpected request %s", r.URL)
			}
		}
	})
	socket := filepath.Join(f.home, "host.sock")
	paths := writeCLITailscaleConfig(t, f.home, store.TailscaleConfig{Mode: "host", Gate: store.GatePolicyConfig{HostSocket: socket}})
	state, err := store.OpenRoot(paths.StateDir, true)
	opsMust(t, err)
	defer state.Close()
	now := time.Now().UTC().Truncate(time.Second)
	opsMust(t, store.WriteGateRuntimeState(state, store.GateRuntimeState{
		Mode: "host", SocketPath: socket,
		Leases: map[string]store.GateLease{"preview": {
			Name: "preview", TargetKind: "loopback", Target: "127.0.0.1:5173", Proto: "tcp", Port: 8443,
			OpenedAt: now, ExpiresAt: now.Add(time.Hour), CleanupFailed: true,
		}},
	}))
	for _, offline := range []bool{false, true} {
		for _, tc := range []struct {
			args       []string
			count, key string
			exit       int
		}{
			{[]string{"gate", "list"}, "Active Gate leases: 0", "gate_cleanup", ExitOK},
			{[]string{"status"}, "active_gates=0, cleanup_failed_gates=1", "gate_cleanup", ExitOK},
			{[]string{"doctor", "--tailscale"}, "Gate leases (0 active)", "tailscale_check", ExitRuntime},
		} {
			args := slices.Clone(tc.args)
			retry := "hoopa gate close preview"
			if offline {
				args = append(args, "--offline")
			} else if args[0] == "status" {
				retry = "hoopa gate status"
			}
			human, _ := f.run(tc.exit, "", args...)
			raw, _ := f.run(tc.exit, "", append([]string{"--json"}, args...)...)
			for _, want := range []string{tc.count, "gate_cleanup_failed", "may still be exposed", retry} {
				if !strings.Contains(human, want) {
					t.Errorf("%v output missing %q: %s", args, want, human)
				}
			}
			for _, want := range []string{`"active_gate_leases":0`, `"cleanup_failed_gate_leases":1`, `"` + tc.key + `":`, `"reason":"gate_cleanup_failed"`, retry} {
				if !strings.Contains(raw, want) {
					t.Errorf("%v JSON missing %q: %s", args, want, raw)
				}
			}
			if args[0] == "doctor" && !strings.Contains(raw, `"overall":"fail"`) {
				t.Errorf("%v still reported healthy: %s", args, raw)
			}
		}
	}
}

func TestV4GateCLIWithoutMagicDNS(t *testing.T) {
	const tcp = `{"name":"tcp","proto":"tcp","port":8443}`
	const https = `{"name":"https","proto":"https","port":443,"path":"/preview"}`
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		if replyGateTestDoctorInventory(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/gate/open":
			var req tailscale.OpenRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			lease := tcp
			if req.Proto == "https" {
				lease = https
			}
			opsReply(w, `{"lease":`+lease+`}`)
		case "/v1/gate/status":
			opsReply(w, `{"mode":"userspace","provider_state":"running","node":{"tailscale_ips":["fd7a:115c:a1e0::10"]},
				"leases":[`+tcp+`,`+https+`],"active_gate_leases":2,"advisories":[],"connectivity":{"active_peers":[
					{"host_name":"buildbox","mode":"derp","relay":"hkg"},
					{"tailscale_ips":["100.64.0.42"],"mode":"derp","relay":"hkg"},
					{"mode":"idle"}
				]}}`)
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	})
	for _, tc := range []struct {
		args  []string
		wants []string
	}{
		{[]string{"gate", "open", "tcp", "--target", "127.0.0.1:5173", "--proto", "tcp"}, []string{"<unavailable>:8443"}},
		{[]string{"gate", "open", "https", "--target", "127.0.0.1:5173", "--proto", "https"}, []string{"https://<magicdns-unavailable>:443/preview"}},
		{[]string{"gate", "list"}, []string{"tcp://[fd7a:115c:a1e0::10]:8443", "https://<magicdns-unavailable>:443/preview"}},
		{[]string{"gate", "status"}, []string{"peer buildbox: DERP(hkg)", "peer 100.64.0.42: DERP(hkg)", "peer <unavailable>: idle"}},
		{[]string{"doctor", "--tailscale"}, []string{"Peer buildbox  DERP(hkg)", "Peer 100.64.0.42  DERP(hkg)", "Peer <unavailable>  idle"}},
	} {
		human, _ := f.run(ExitOK, "", tc.args...)
		for _, want := range tc.wants {
			if !strings.Contains(human, want) {
				t.Errorf("%v output missing %q: %s", tc.args, want, human)
			}
		}
		for _, broken := range []string{"tcp://:", "https://:", "peer :", "Peer   "} {
			if strings.Contains(human, broken) {
				t.Errorf("%v rendered %q: %s", tc.args, broken, human)
			}
		}
	}
}

func TestV4GateCLIStatusExclusiveFlags(t *testing.T) {
	code, _, stderr := runGateApp(t.TempDir(), "gate", "status", "--netcheck", "--offline")
	if code != ExitUsage || !strings.Contains(stderr, "--offline cannot be combined with --netcheck") ||
		!strings.Contains(stderr, "[--netcheck | --offline]") {
		t.Fatalf("expected a usage error with mutually exclusive flags, got %d: %s", code, stderr)
	}
}

func TestV4GateCLIExplicitNullCount(t *testing.T) {
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		const summary = `{"mode":"unknown","provider_state":"unavailable","active_gate_leases":null}`
		switch r.URL.Path {
		case "/v1/status":
			opsReply(w, `{"daemon":{"state":"running"},"tailscale":`+summary+`}`)
		case "/v1/gate/status":
			opsReply(w, summary)
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	})
	for _, args := range [][]string{{"gate", "list"}, {"gate", "status"}, {"status"}, {"daemon", "status"}} {
		human, _ := f.run(ExitOK, "", args...)
		if !strings.Contains(human, "gate_state_unavailable") || !strings.Contains(human, "unknown") ||
			strings.Contains(human, "No active gate leases") || strings.Contains(human, "active_gates=0") {
			t.Fatalf("%v converted a null count into zero: %s", args, human)
		}
		raw, _ := f.run(ExitOK, "", append([]string{"--json"}, args...)...)
		if !strings.Contains(raw, `"active_gate_leases":null`) {
			t.Fatalf("%v lost the null count: %s", args, raw)
		}
	}
}

func TestV4GateLoginPrintsBeforePolling(t *testing.T) {
	for _, cancelLogin := range []bool{false, true} {
		name := "running"
		if cancelLogin {
			name = "interrupted"
		}
		t.Run(name, func(t *testing.T) {
			const authURL = "https://login.example.test/device"
			const attemptID = "fixture-attempt-id"
			authPrinted := make(chan string, 1)
			cancelRequest := make(chan struct{}, 1)
			f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/gate/login":
					var req struct {
						Wait           *bool
						Cancel         bool
						LoginAttemptID string `json:"login_attempt_id"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Error(err)
						return
					}
					if req.Cancel {
						if req.LoginAttemptID != attemptID {
							t.Errorf("cancel attempt ID %q, want %q", req.LoginAttemptID, attemptID)
						}
						cancelRequest <- struct{}{}
						opsReply(w, `{"canceled":true}`)
						return
					}
					if req.Wait == nil || *req.Wait {
						t.Error("initial login must ask for wait=false")
					}
					opsReply(w, `{"provider":"userspace","provider_state":"needs_login","auth_url":"`+authURL+`","login_attempt_id":"`+attemptID+`"}`)
				case "GET /v1/gate/status":
					if cancelLogin {
						<-r.Context().Done()
						return
					}
					opsReply(w, `{"provider_state":"running","node":{"tailscale_ips":[]}}`)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
			})
			paths, err := store.ResolvePaths(f.home)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			inv := Invocation{Paths: paths, signalContext: ctx, Stdout: gateTestWriter(func(p []byte) (int, error) {
				if strings.Contains(string(p), "Authenticate at: ") {
					authPrinted <- string(p)
				}
				return len(p), nil
			}), Stderr: io.Discard}
			done := make(chan error, 1)
			go func() { done <- (App{}).gateLoginCommand(inv, nil) }()
			select {
			case msg := <-authPrinted:
				if !strings.Contains(msg, authURL) {
					t.Fatalf("unexpected authentication message %q", msg)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("authentication URL not displayed during login")
			}
			if cancelLogin {
				cancel()
			}
			select {
			case err := <-done:
				if cancelLogin && !errors.Is(err, context.Canceled) || !cancelLogin && err != nil {
					t.Fatalf("login result: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("login did not finish")
			}
			select {
			case <-cancelRequest:
				if !cancelLogin {
					t.Fatal("successful login sent a cancel request")
				}
			default:
				if cancelLogin {
					t.Fatal("interrupted login failed to send a cancel request")
				}
			}
		})
	}
}

type gateTestWriter func([]byte) (int, error)

func (w gateTestWriter) Write(p []byte) (int, error) { return w(p) }

func TestV4GateCLIValidatesSourceBeforeRPC(t *testing.T) {
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("invalid syntax reached daemon: %s %s", r.Method, r.URL)
	})
	target := []string{"--target", "127.0.0.1:5173"}
	route := []string{"--route", "dev"}
	preset := []string{"--preset", "preview"}
	for _, flags := range [][]string{
		nil, {"--route", " "}, {"--target=", "--preset", "preview"}, append(slices.Clone(target), route...),
		append(slices.Clone(target), preset...), append(slices.Clone(route), preset...),
	} {
		out, _ := f.run(ExitUsage, "", append([]string{"--json", "gate", "open", "demo"}, flags...)...)
		if !strings.Contains(out, "exactly one") {
			t.Fatalf("source validation: %s", out)
		}
	}
}

func TestV4GateCLIStatusOutputAndTimeout(t *testing.T) {
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		if replyGateTestDoctorInventory(w, r) {
			return
		}
		if r.URL.Path != "/v1/gate/status" || r.URL.Query().Get("netcheck") != "true" {
			t.Errorf("unexpected request %s", r.URL)
		}
		switch got := r.URL.Query().Get("timeout_ms"); got {
		case "1000":
			<-r.Context().Done()
		case "60000":
			opsReply(w, `{"mode":"userspace","provider_state":"running","active_gate_leases":0,"node":{"tailscale_ips":[],"outbound_active":true,"outbound_listen":"127.0.0.1:10855"},"connectivity":{"preferred_derp":2,"derp_latencies_ms":{"2":18.5,"4":37},"active_peers":[]},"leases":[],"advisories":[]}`)
		default:
			t.Errorf("unexpected timeout %q", got)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	writeCLITailscaleConfig(t, f.home, store.TailscaleConfig{Mode: "userspace"})
	for _, args := range [][]string{
		{"gate", "status", "--netcheck"},
		{"doctor", "--tailscale"},
	} {
		args = append(args, "--timeout", "60s")
		human, _ := f.run(ExitOK, "", args...)
		for _, want := range []string{"Outbound: active (listen 127.0.0.1:10855)", "DERP region 2: 18.5 ms", "DERP region 4: 37 ms"} {
			if !strings.Contains(human, want) {
				t.Fatalf("%v output missing %q: %s", args, want, human)
			}
		}
		raw, _ := f.run(ExitOK, "", append([]string{"--json"}, args...)...)
		for _, want := range []string{`"outbound_active":true`, `"outbound_listen":"127.0.0.1:10855"`, `"derp_latencies_ms":{"2":18.5,"4":37}`} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%v JSON missing %q: %s", args, want, raw)
			}
		}
	}
	start := time.Now()
	f.run(ExitRuntime, "", "--json", "gate", "status", "--netcheck", "--timeout", "1s")
	if elapsed := time.Since(start); elapsed > 1850*time.Millisecond {
		t.Fatalf("status exceeded the overall 1s deadline: %s", elapsed)
	}
}

func TestV4GateCLIJSONRedactionAndCallerProxy(t *testing.T) {
	const secret = "opaque-fixture-auth-value"
	token := "tskey-" + "auth-fixture-redaction"
	const authURL = "https://login.tailscale.com/a/fixture"
	const proxy = "http://fixture-proxy.invalid:8181"
	var daemonProxy atomic.Bool
	daemonProxy.Store(true)
	f := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		for _, value := range []string{proxy, "NO_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
			if strings.Contains(r.URL.String()+fmt.Sprint(r.Header)+string(body), value) {
				t.Errorf("client sent proxy data over the control API")
			}
		}
		if replyGateTestDoctorInventory(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/gate/login":
			opsReply(w, fmt.Sprintf(`{"provider":"userspace","provider_state":"needs_login","auth_url":%q,"login_attempt_id":"fixture","nested":{"auth_key":"sensitive-field","lines":[%q,%q]}}`, authURL, secret, token))
		case "/v1/gate/status":
			advisories := `[]`
			if daemonProxy.Load() {
				advisories = `["ambient_proxy_hijack_risk"]`
			}
			opsReply(w, fmt.Sprintf(`{"mode":"userspace","provider_state":"needs_login","active_gate_leases":0,"auth_url":%q,"node":{"tailscale_ips":[],"hostname":%q},"advisories":%s}`, authURL, secret+" "+token, advisories))
		case "/v1/gate/open":
			code := "gate_conflict"
			status, _ := store.ControlErrorStatus(code)
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(envelope{SchemaVersion: "v1", Error: store.ControlError(code, secret+" "+token,
				map[string]any{"nested": []any{map[string]any{"token": "sensitive-field", "detail": secret + " " + token}}})})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	keyFile := filepath.Join(f.home, "fixture.key")
	opsMust(t, os.WriteFile(keyFile, []byte(secret+"\n"), 0600))
	writeCLITailscaleConfig(t, f.home, store.TailscaleConfig{Mode: "userspace", Userspace: store.UserspaceNodeConfig{AuthKeyFile: keyFile}})
	assertClean := func(out string) {
		t.Helper()
		for _, marker := range []string{secret, token, "sensitive-field", proxy} {
			if strings.Contains(out, marker) {
				t.Fatalf("unredacted CLI output: %s", out)
			}
		}
	}
	clearTestProxyEnv(t)
	out, _ := f.run(ExitOK, "", "--json", "gate", "login", "--no-wait")
	assertClean(out)
	if !strings.Contains(out, authURL) || !strings.Contains(out, "<redacted>") {
		t.Fatalf("login URL or redaction missing: %s", out)
	}
	out, _ = f.run(ExitRouteUnavailable, "", "--json", "gate", "open", "web", "--target", "127.0.0.1:5173")
	assertClean(out)
	if !strings.Contains(out, "gate_conflict") || !strings.Contains(out, "<redacted>") {
		t.Fatalf("unexpected Gate error: %s", out)
	}

	for _, tc := range []struct {
		name, noProxy string
		proxy, want   bool
	}{
		{name: "daemon proxy only"},
		{name: "client proxy only", proxy: true, want: true},
		{name: "partial exemption", proxy: true, noProxy: "*.ts.net,127.0.0.1,::1", want: true},
		{name: "domain wildcard", proxy: true, noProxy: "*.ts.net,100.64.0.0/10,localhost,127.0.0.1,[::1]"},
		{name: "domain suffix", proxy: true, noProxy: ".TS.NET,100.64.0.0/10"},
		{name: "wildcard", proxy: true, noProxy: "*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := opsCLI{t: t, home: f.home}
			daemonProxy.Store(!tc.proxy)
			if tc.proxy {
				t.Setenv("all_proxy", proxy)
				t.Setenv("No_PrOxY", tc.noProxy)
			}
			for _, command := range [][]string{{"gate", "status"}, {"doctor", "--tailscale"}} {
				out, _ := f.run(ExitOK, "", append([]string{"--json"}, command...)...)
				assertClean(out)
				if strings.Contains(out, "ambient_proxy_hijack_risk") != tc.want {
					t.Fatalf("%v advisory mismatch: %s", command, out)
				}
				if command[0] == "doctor" && strings.Contains(out, "auth_url") {
					t.Fatalf("Doctor exposed a login URL: %s", out)
				}
			}
		})
	}
}

func clearTestProxyEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} {
		t.Setenv(key, "")
		t.Setenv(strings.ToLower(key), "")
	}
}

func writeCLITailscaleConfig(t *testing.T, home string, cfg store.TailscaleConfig) store.Paths {
	t.Helper()
	paths, err := store.ResolvePaths(home)
	opsMust(t, err)
	root, err := store.OpenRoot(paths.ConfigDir, true)
	opsMust(t, err)
	defer root.Close()
	opsMust(t, store.WriteTailscaleConfig(root, cfg))
	return paths
}

func replyGateTestDoctorInventory(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/v1/status":
		opsReply(w, strings.Replace(doctorReadStatus, `"generation":2`, `"generation":0`, 1))
	case "/v1/health":
		_ = WriteSuccess(w, meter.QueryHealthEmpty(meter.HealthQueryOptions{Source: "live_daemon"}))
	default:
		return false
	}
	return true
}
