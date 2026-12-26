package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4GateCLIAuthenticatedDaemon(t *testing.T) {
	const childHome = "HOOPA_GATE_CLI_FIXTURE_DAEMON_HOME"
	if home := os.Getenv(childHome); home != "" {
		paths, err := store.ResolvePaths(home)
		opsMust(t, err)
		err = daemon.Run(t.Context(), paths, daemon.Options{})
		var cleanup *store.ErrorInfo
		if !errors.As(err, &cleanup) || cleanup.Code != "gate_cleanup_failed" {
			t.Fatalf("daemon shutdown result: %v", err)
		}
		return
	}

	home, err := os.MkdirTemp("", "hoopa-gate-cli-")
	opsMust(t, err)
	t.Cleanup(func() { os.RemoveAll(home) })
	socket := filepath.Join(home, "host.sock")
	host, err := net.Listen("unix", socket)
	opsMust(t, err)
	defer host.Close()
	cli := filepath.Join(home, "tailscale")
	opsMust(t, os.WriteFile(cli, []byte(`#!/bin/sh
set -eu
base=${0%/*}
shift
printf '%s\n' "$*" >> "$base/calls"
case "$1" in
  status)
    state=$(cat "$base/backend")
    if [ "$state" = denied ]; then
      printf '%s\n' 'permission denied on host socket' >&2
      exit 1
    fi
    printf '{"BackendState":"%s","AuthURL":"https://login.tailscale.com/a/host-fixture"}\n' "$state"
    ;;
  netcheck) printf '%s\n' '{"UDP":true,"MappingVariesByDestIP":true,"PreferredDERP":2,"RegionLatency":{"2":18500000}}' ;;
  serve)
    if [ "$2" = status ]; then
      cat "$base/serve"
    elif [ "${3:-}" = off ] || [ "${4:-}" = off ]; then
      printf '%s\n' 'fixture mapping cleanup failed' >&2
      exit 1
    fi
    ;;
esac
`), 0700))
	setBackend := func(state string) { opsMust(t, os.WriteFile(filepath.Join(home, "backend"), []byte(state), 0600)) }
	setServe := func(state string) { opsMust(t, os.WriteFile(filepath.Join(home, "serve"), []byte(state), 0600)) }
	setBackend("denied")
	setServe("{}")
	cfg := store.TailscaleConfig{
		Mode: "host", Gate: store.GatePolicyConfig{HostSocket: socket},
		Userspace: store.UserspaceNodeConfig{TailscaleBinary: cli},
	}
	paths := writeCLITailscaleConfig(t, home, cfg)
	root, err := store.OpenRoot(paths.ConfigDir, false)
	opsMust(t, err)
	defer root.Close()
	hostCfg := store.DefaultConfig()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	opsMust(t, err)
	hostCfg.Daemon.Listen = probe.Addr().String()
	opsMust(t, probe.Close())
	opsMust(t, store.WriteConfig(root, hostCfg))

	clearTestProxyEnv(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestV4GateCLIAuthenticatedDaemon$")
	cmd.Env = append(os.Environ(), childHome+"="+home, "HTTP_PROXY=http://daemon-only.invalid:8080")
	output, err := os.Create(filepath.Join(home, "daemon.log"))
	opsMust(t, err)
	defer output.Close()
	cmd.Stdout, cmd.Stderr = output, output
	opsMust(t, cmd.Start())
	done := make(chan struct{})
	var daemonErr error
	go func() {
		daemonErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})

	startup, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	var client *controlClient
	for client == nil {
		select {
		case <-done:
			t.Fatalf("daemon exited before discovery: %v", daemonErr)
		case <-startup.Done():
			t.Fatal("daemon did not publish discovery")
		case <-tick.C:
			client, _ = (App{}).openControlClient(paths)
		}
	}

	checkError := func(exit int, code string, args ...string) string {
		t.Helper()
		got, out, stderr := runGateApp(home, append([]string{"--json"}, args...)...)
		var result envelope
		if err := json.Unmarshal([]byte(out), &result); err != nil || got != exit ||
			result.OK || result.Error == nil || result.Error.Code != code {
			t.Fatalf("%v exit %d, want %d %s: %s %s", args, got, exit, code, out, stderr)
		}
		return out
	}

	open := []string{"gate", "open", "preview", "--target", "127.0.0.1:5173", "--proto", "tcp", "--port", "28437"}
	checkError(5, "tailscale_operator_required", open...)
	got, out, stderr := runGateApp(home, "--json", "gate", "status")
	if got != ExitOK || !strings.Contains(out, `"provider_state":"operator_required"`) || !strings.Contains(out, "host_operator_required") {
		t.Fatalf("operator advisory (%d): %s %s", got, out, stderr)
	}
	setBackend("NeedsLogin")
	checkError(6, "tailscale_auth_required", open...)

	opsMust(t, os.WriteFile(filepath.Join(home, "calls"), nil, 0600))
	const loginURL = "https://login.tailscale.com/a/host-fixture"
	for _, format := range [][]string{nil, {"--json"}} {
		got, out, stderr := runGateApp(home, append(format, "gate", "login", "--timeout", "5s")...)
		if got != 0 || !strings.Contains(out, "needs_login") || !strings.Contains(out, loginURL) || strings.Contains(out, "login_attempt_id") {
			t.Fatalf("host login exit %d: %s %s", got, out, stderr)
		}
	}
	calls, err := os.ReadFile(filepath.Join(home, "calls"))
	opsMust(t, err)
	if string(calls) != "status --json\nstatus --json\n" {
		t.Fatalf("host login polled or changed host state: %s", calls)
	}
	got, out, stderr = runGateApp(home, "--json", "gate", "status", "--netcheck")
	if got != ExitOK || !strings.Contains(out, "symmetric_nat_derp_likely") {
		t.Fatalf("symmetric NAT advisory (%d): %s %s", got, out, stderr)
	}
	opsMust(t, host.Close())
	out = checkError(5, "tailscale_operator_required", "gate", "login")
	got, _, stderr = runGateApp(home, "gate", "login")
	for _, text := range []string{out, stderr} {
		if got != 5 || !strings.Contains(text, "--operator=$USER") || !strings.Contains(text, "tailscale mode set userspace") {
			t.Fatalf("missing socket guidance: %s", text)
		}
	}
	host, err = net.Listen("unix", socket)
	opsMust(t, err)
	defer host.Close()

	// The child daemon has a proxy configured. The clean client and the
	// authenticated raw response must both omit ambient environment advice.
	raw, err := client.call(t.Context(), http.MethodGet, "/v1/gate/status", nil)
	opsMust(t, err)
	if strings.Contains(string(raw), "ambient_proxy_hijack_risk") {
		t.Fatalf("daemon environment affected raw API diagnostics: %s", raw)
	}
	for _, mode := range []string{"userspace", "disabled"} {
		cfg.Mode = mode
		opsMust(t, store.WriteTailscaleConfig(root, cfg))
		for _, command := range [][]string{
			{"gate", "status"}, {"gate", "status", "--offline"},
			{"doctor", "--tailscale"}, {"doctor", "--tailscale", "--offline"},
		} {
			got, out, stderr := runGateApp(home, append([]string{"--json"}, command...)...)
			if got != 0 || !strings.Contains(out, "host_coexistence_disabled") || strings.Contains(out, "ambient_proxy_hijack_risk") {
				t.Fatalf("coexistence %s %v (%d): %s %s", mode, command, got, out, stderr)
			}
		}
	}
	cfg.Mode = "host"
	opsMust(t, store.WriteTailscaleConfig(root, cfg))
	setBackend("Running")
	setServe(`{"TCP":{"28437":{"TCPForward":"127.0.0.1:4000"}}}`)
	checkError(6, "gate_conflict", open...)
	setServe("{}")
	if got, out, stderr := runGateApp(home, open...); got != 0 {
		t.Fatalf("open cleanup fixture (%d): %s %s", got, out, stderr)
	}
	setServe(`{"TCP":{"28437":{"TCPForward":"127.0.0.1:5173"}}}`)
	cfg.Mode = "disabled"
	opsMust(t, store.WriteTailscaleConfig(root, cfg))
	checkError(6, "gate_conflict", "apply")
	assertActualProvider := func() {
		t.Helper()
		for _, command := range [][]string{{"gate", "status"}, {"doctor", "--tailscale"}} {
			got, out, stderr := runGateApp(home, append([]string{"--json"}, command...)...)
			if got != ExitOK || !strings.Contains(out, `"mode":"host"`) ||
				!strings.Contains(out, `"active_gate_leases":1`) || !strings.Contains(out, `"earliest_gate_expiry":`) {
				t.Fatalf("actual provider %v (%d): %s %s", command, got, out, stderr)
			}
		}
	}
	assertActualProvider()
	opsMust(t, root.WriteFileAtomic(store.TailscaleFile, []byte("mode: [\n"), 0600))
	assertActualProvider()
	cfg.Mode = "host"
	opsMust(t, store.WriteTailscaleConfig(root, cfg))
	checkError(1, "gate_cleanup_failed", "daemon", "stop")
	select {
	case <-done:
		opsMust(t, daemonErr)
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit when cleanup failed")
	}
}
