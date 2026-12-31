package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

func runSetupForTest(t *testing.T, home string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}
	code := app.Run(append([]string{"--home", home}, args...))
	return code, stdout.String(), stderr.String()
}

func decodeSetupJSON(t *testing.T, raw string) struct {
	OK   bool `json:"ok"`
	Data struct {
		ConfigCreated        bool `json:"config_created"`
		RingStateInitialized bool `json:"ring_state_initialized"`
	} `json:"data"`
} {
	t.Helper()
	var out struct {
		OK   bool `json:"ok"`
		Data struct {
			ConfigCreated        bool `json:"config_created"`
			RingStateInitialized bool `json:"ring_state_initialized"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode setup JSON %q: %v", raw, err)
	}
	return out
}

func TestSetupRingStateInit(t *testing.T) {
	t.Run("fresh_workspace_initializes_ring_state", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "fresh")
		t.Setenv("PATH", t.TempDir())
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runSetupForTest(t, home, "--json", "setup", "--scenario", "external")
		if code != ExitOK {
			t.Fatalf("setup exit %d: stdout=%s stderr=%s", code, stdout, stderr)
		}
		reply := decodeSetupJSON(t, stdout)
		if !reply.OK || !reply.Data.ConfigCreated || !reply.Data.RingStateInitialized {
			t.Fatalf("expected config_created=true and ring_state_initialized=true, got %+v", reply)
		}

		stateRoot, err := store.OpenRoot(paths.StateDir, false)
		if err != nil {
			t.Fatalf("open state root: %v", err)
		}
		defer stateRoot.Close()
		ringStore, err := store.OpenRingState(stateRoot)
		if err != nil {
			t.Fatalf("open initialized Ring state: %v", err)
		}
		defer ringStore.Close()
		snap, err := ringStore.Snapshot()
		if err != nil {
			t.Fatalf("read Ring state snapshot: %v", err)
		}
		if !snap.Initialized || snap.AuthGeneration != 0 || snap.Lockdown.Active || snap.ManualStop.Active {
			t.Fatalf("unexpected fresh Ring state snapshot: %+v", snap)
		}
	})

	t.Run("dry_run_does_not_write_ring_state", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "dryrun")
		t.Setenv("PATH", t.TempDir())
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runSetupForTest(t, home, "--json", "setup", "--dry-run", "--scenario", "external")
		if code != ExitOK {
			t.Fatalf("setup --dry-run exit %d: stdout=%s stderr=%s", code, stdout, stderr)
		}
		reply := decodeSetupJSON(t, stdout)
		if !reply.OK || reply.Data.ConfigCreated || reply.Data.RingStateInitialized {
			t.Fatalf("dry-run reported writes: %+v", reply)
		}
		if _, err := os.Lstat(paths.RingStateDir()); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("dry-run created Ring state dir: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(paths.ConfigDir, store.ConfigFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("dry-run created config.yaml: %v", err)
		}
	})

	t.Run("legacy_v03_workspace_preserves_migration_interlock", func(t *testing.T) {
		cases := []struct {
			name  string
			plant func(t *testing.T, paths store.Paths)
		}{
			{
				name: "tailscale_yaml",
				plant: func(t *testing.T, paths store.Paths) {
					cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
					if err != nil {
						t.Fatal(err)
					}
					defer cfgRoot.Close()
					if err := cfgRoot.WriteFileAtomic(store.TailscaleFile, []byte("schema_version: v1\nmode: host\n"), store.PrivateFileMode); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "legacy_state_tailscale_dir",
				plant: func(t *testing.T, paths store.Paths) {
					stateRoot, err := store.OpenRoot(paths.StateDir, true)
					if err != nil {
						t.Fatal(err)
					}
					defer stateRoot.Close()
					dir, err := stateRoot.MkdirAll("tailscale/gate")
					if err != nil {
						t.Fatal(err)
					}
					_ = dir.Close()
				},
			},
			{
				name: "legacy_gate_state_json",
				plant: func(t *testing.T, paths store.Paths) {
					stateRoot, err := store.OpenRoot(paths.StateDir, true)
					if err != nil {
						t.Fatal(err)
					}
					defer stateRoot.Close()
					if err := stateRoot.WriteFileAtomic(store.GateStateFile, []byte(`{"schema_version":"v1","mode":"host"}`), store.PrivateFileMode); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "legacy_routes_tailscale_target",
				plant: func(t *testing.T, paths store.Paths) {
					cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
					if err != nil {
						t.Fatal(err)
					}
					defer cfgRoot.Close()
					raw := "schema_version: v1\nroutes:\n  - name: corp\n    type: pinned\n    listen_host: 127.0.0.1\n    listen_port: 24567\n    tailscale: [default]\n"
					if err := cfgRoot.WriteFileAtomic(store.RoutesFile, []byte(raw), store.PrivateFileMode); err != nil {
						t.Fatal(err)
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				home := filepath.Join(t.TempDir(), tc.name)
				t.Setenv("PATH", t.TempDir())
				paths, err := store.ResolvePaths(home)
				if err != nil {
					t.Fatal(err)
				}
				tc.plant(t, paths)

				code, stdout, stderr := runSetupForTest(t, home, "--json", "setup", "--scenario", "external")
				if code != ExitOK {
					t.Fatalf("setup exit %d: stdout=%s stderr=%s", code, stdout, stderr)
				}
				reply := decodeSetupJSON(t, stdout)
				if !reply.OK || reply.Data.RingStateInitialized {
					t.Fatalf("legacy workspace unexpectedly initialized Ring state: %+v", reply)
				}
				if _, err := os.Lstat(paths.RingStateDir()); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("legacy workspace created state/ring: %v", err)
				}
				summary, checkErr := (ring.FilesystemInterlock{}).Check(t.Context(), paths)
				if checkErr == nil || summary.Ready {
					t.Fatalf("legacy migration interlock was bypassed: summary=%+v err=%v", summary, checkErr)
				}
			})
		}
	})

	t.Run("existing_ring_workspace_preserves_generation_and_lockdown", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "existing")
		t.Setenv("PATH", t.TempDir())
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatal(err)
		}
		stateRoot, err := store.OpenRoot(paths.StateDir, true)
		if err != nil {
			t.Fatal(err)
		}
		ringStore, err := store.InitializeRingState(stateRoot)
		if err != nil {
			stateRoot.Close()
			t.Fatal(err)
		}
		if _, err := ringStore.NextAuthGeneration(); err != nil {
			t.Fatal(err)
		}
		if _, err := ringStore.NextAuthGeneration(); err != nil {
			t.Fatal(err)
		}
		lockedAt := time.Now().UTC().Truncate(time.Millisecond)
		if err := ringStore.SetLockdown("incident-freeze", lockedAt); err != nil {
			t.Fatal(err)
		}
		if err := ringStore.Close(); err != nil {
			t.Fatal(err)
		}
		if err := stateRoot.Close(); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runSetupForTest(t, home, "--json", "setup", "--scenario", "external")
		if code != ExitOK {
			t.Fatalf("setup exit %d: stdout=%s stderr=%s", code, stdout, stderr)
		}
		reply := decodeSetupJSON(t, stdout)
		if !reply.OK || reply.Data.RingStateInitialized {
			t.Fatalf("existing Ring workspace reinitialized state: %+v", reply)
		}

		reopenedRoot, err := store.OpenRoot(paths.StateDir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer reopenedRoot.Close()
		reopened, err := store.OpenRingState(reopenedRoot)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		snap, err := reopened.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		if !snap.Initialized || snap.AuthGeneration != 2 || !snap.Lockdown.Active || snap.Lockdown.Reason != "incident-freeze" {
			t.Fatalf("setup clobbered existing Ring state: %+v", snap)
		}
	})

	t.Run("partial_or_corrupt_ring_dir_is_not_repaired", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "corrupt")
		t.Setenv("PATH", t.TempDir())
		paths, err := store.ResolvePaths(home)
		if err != nil {
			t.Fatal(err)
		}
		stateRoot, err := store.OpenRoot(paths.StateDir, true)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := stateRoot.CreateDir("ring")
		if err != nil {
			stateRoot.Close()
			t.Fatal(err)
		}
		_ = dir.Close()

		code, stdout, stderr := runSetupForTest(t, home, "--json", "setup", "--scenario", "external")
		if code != ExitOK {
			t.Fatalf("setup exit %d: stdout=%s stderr=%s", code, stdout, stderr)
		}
		reply := decodeSetupJSON(t, stdout)
		if reply.Data.RingStateInitialized {
			t.Fatalf("partial state/ring directory should not be reported as initialized: %+v", reply)
		}
		if _, err := store.OpenRingState(stateRoot); !errors.Is(err, store.ErrRingStateUnsafe) {
			t.Fatalf("expected corrupt state/ring to remain unsafe, got %v", err)
		}
		_ = stateRoot.Close()
	})
}

func TestSetupForegroundDaemonRun(t *testing.T) {
	home := filepath.Join(t.TempDir(), "daemon-fg")
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("rejects_invalid_listen_and_extra_args", func(t *testing.T) {
		for _, badListen := range []string{"", "0.0.0.0:17890", "[::]:17890", "192.0.2.1:17890", "127.0.0.1:0", "localhost:17890"} {
			err := daemonRun(Invocation{Paths: paths}, []string{"--listen", badListen})
			if !errors.Is(err, store.ErrValidation) {
				t.Fatalf("listen=%q: got %v, want validation error", badListen, err)
			}
		}
		err := daemonRun(Invocation{Paths: paths}, []string{"unexpected-positional"})
		if code := ExitCode(err); code != ExitUsage {
			t.Fatalf("extra arg exit code = %d (%v), want %d", code, err, ExitUsage)
		}
	})

	t.Run("foreground_supervision_loopback_bind_and_clean_exit", func(t *testing.T) {
		probe, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listenAddr := probe.Addr().String()
		_ = probe.Close()

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- daemonRun(Invocation{Paths: paths, signalContext: ctx}, []string{"--listen", listenAddr})
		}()

		var discovery store.DaemonDiscovery
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case runErr := <-done:
				t.Fatalf("foreground daemon exited early: %v", runErr)
			default:
			}
			rtRoot, err := paths.OpenRuntime(false)
			if err == nil {
				d, readErr := store.ReadDaemonDiscovery(rtRoot)
				_ = rtRoot.Close()
				if readErr == nil && d.Listen == listenAddr {
					discovery = d
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		if discovery.Listen != listenAddr || discovery.Token == "" {
			cancel()
			t.Fatalf("foreground daemon did not publish loopback discovery on %s", listenAddr)
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+discovery.Listen+"/v1/version", nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+discovery.Token)
		client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("query foreground daemon /v1/version: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("GET /v1/version status %d, want 200", resp.StatusCode)
		}

		cancel()
		select {
		case runErr := <-done:
			if runErr != nil {
				t.Fatalf("foreground daemon shutdown returned error: %v", runErr)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("foreground daemon did not exit after signal context cancellation")
		}

		if rtRoot, err := paths.OpenRuntime(false); err == nil {
			_, readErr := store.ReadDaemonDiscovery(rtRoot)
			_ = rtRoot.Close()
			if !errors.Is(readErr, fs.ErrNotExist) {
				t.Fatalf("expected discovery file removed on shutdown, got %v", readErr)
			}
		}
	})
}
