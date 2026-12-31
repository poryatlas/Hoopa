package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func liveTestDiscovery(t *testing.T, paths store.Paths, listen string) store.DaemonDiscovery {
	t.Helper()
	bootID, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	id := platform.NativeProcessIdentity(pid, os.Geteuid(), bootID, start, dev, ino)
	return store.DaemonDiscovery{
		SchemaVersion: store.SchemaVersion,
		APIVersion:    "v1",
		StateDir:      paths.StateDir,
		ConfigDir:     paths.ConfigDir,
		Platform:      id.Platform,
		BootSession:   id.BootSession,
		StartTime:     id.StartTime,
		BootID:        id.BootID,
		UID:           id.UID,
		PID:           id.PID,
		Starttime:     id.Starttime,
		ExeDev:        id.ExeDev,
		ExeIno:        id.ExeIno,
		Listen:        listen,
		Token:         strings.Repeat("a", 64),
		StartedAt:     time.Now().UTC(),
	}
}

func writeTestDiscovery(t *testing.T, paths store.Paths, d store.DaemonDiscovery) {
	t.Helper()
	rt, err := paths.OpenRuntime(true)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.WriteJSONAtomic(store.DaemonDiscoveryFile, d); err != nil {
		t.Fatal(err)
	}
}

func TestV2UnitCLIFallbackCausesMatrix(t *testing.T) {
	ctx := context.Background()
	offlinePayload := json.RawMessage(`{"source":"offline_snapshot"}`)

	// 1. Absent daemon.json -> ErrDaemonAbsentOrDead -> fallback allowed.
	t.Run("absent_daemon_falls_back", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		app := App{Stdout: io.Discard, Stderr: io.Discard}
		fellBack := false
		data, err := app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
			fellBack = true
			return offlinePayload, nil
		})
		if err != nil || !fellBack || string(data) != string(offlinePayload) {
			t.Fatalf("expected fallback on absent daemon: fellBack=%v err=%v data=%s", fellBack, err, data)
		}
	})

	// 2. Recorded PID verified dead -> ErrDaemonAbsentOrDead -> fallback allowed.
	t.Run("dead_daemon_falls_back", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, "127.0.0.1:19991"))
		app := App{
			Stdout: io.Discard, Stderr: io.Discard,
			OpenDaemonPidfd: func(platform.ProcessIdentity) (int, error) { return -1, unix.ESRCH },
		}
		fellBack := false
		_, err = app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
			fellBack = true
			return offlinePayload, nil
		})
		if err != nil || !fellBack {
			t.Fatalf("expected fallback on dead PID: fellBack=%v err=%v", fellBack, err)
		}
	})

	// 3. Live PID refusing TCP dial -> ErrDaemonLiveRefused -> exit 1, NO fallback.
	t.Run("live_refused_exit_1_no_fallback", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		// Allocate and immediately close a loopback listener so dial gets ECONNREFUSED.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, closedAddr))
		app := App{Stdout: io.Discard, Stderr: io.Discard}
		fellBack := false
		_, err = app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
			fellBack = true
			return offlinePayload, nil
		})
		if fellBack {
			t.Fatal("live-refused daemon MUST NOT fall back to disk")
		}
		if !errors.Is(err, ErrDaemonLiveRefused) || ExitCode(err) != ExitRuntime {
			t.Fatalf("expected ErrDaemonLiveRefused exit 1, got err=%v exit=%d", err, ExitCode(err))
		}
	})

	// 4. Corrupt daemon.json -> ErrCorruptDiscovery -> exit 1, NO fallback.
	for _, tc := range []struct{ name, data string }{
		{"malformed_discovery", "{corrupt-json"},
		{"empty_discovery", "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			rt, err := paths.OpenRuntime(true)
			if err != nil {
				t.Fatal(err)
			}
			err = rt.WriteFileAtomic(store.DaemonDiscoveryFile, []byte(tc.data), store.PrivateFileMode)
			rt.Close()
			if err != nil {
				t.Fatal(err)
			}
			app := App{Stdout: io.Discard, Stderr: io.Discard}
			_, err = app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
				t.Fatal("corrupt discovery triggered offline fallback")
				return nil, nil
			})
			if !errors.Is(err, ErrCorruptDiscovery) || ExitCode(err) != ExitRuntime {
				t.Fatalf("expected ErrCorruptDiscovery exit 1, got err=%v exit=%d", err, ExitCode(err))
			}
		})
	}

	// 5. Peer identity mismatch -> ErrPeerIdentityMismatch -> exit 5, NO fallback.
	t.Run("peer_mismatch_exit_5_no_fallback", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()
		addr := strings.TrimPrefix(ts.URL, "http://")
		writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, addr))

		app := App{
			Stdout: io.Discard, Stderr: io.Discard,
			PeerVerify: func(context.Context, net.Conn, platform.ProcessIdentity) error {
				return errors.New("socket peer PID mismatch")
			},
		}
		fellBack := false
		_, err = app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
			fellBack = true
			return offlinePayload, nil
		})
		if fellBack {
			t.Fatal("peer identity mismatch MUST NOT fall back to disk")
		}
		if !errors.Is(err, ErrPeerIdentityMismatch) || ExitCode(err) != ExitUnauthorized {
			t.Fatalf("expected ErrPeerIdentityMismatch exit 5, got err=%v exit=%d", err, ExitCode(err))
		}
	})

	// 6. HTTP 401 unauthorized -> ErrUnauthorized -> exit 5, NO fallback.
	t.Run("http_401_exit_5_no_fallback", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"schema_version":"v1","ok":false,"error":{"code":"unauthorized","message":"bad token","exit_code":5}}`))
		}))
		defer ts.Close()
		addr := strings.TrimPrefix(ts.URL, "http://")
		writeTestDiscovery(t, paths, liveTestDiscovery(t, paths, addr))

		app := App{
			Stdout: io.Discard, Stderr: io.Discard,
			PeerVerify: func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil },
		}
		fellBack := false
		_, err = app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
			fellBack = true
			return offlinePayload, nil
		})
		if fellBack {
			t.Fatal("HTTP 401 MUST NOT fall back to disk")
		}
		if !errors.Is(err, ErrUnauthorized) || ExitCode(err) != ExitUnauthorized {
			t.Fatalf("expected ErrUnauthorized exit 5, got err=%v exit=%d", err, ExitCode(err))
		}
	})

	// 7. Pre-RPC config_dir mismatch -> validation_failed exit 3, NO fallback.
	t.Run("pre_rpc_config_dir_mismatch_exit_3", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		stateRoot, err := store.OpenRoot(paths.StateDir, true)
		if err != nil {
			t.Fatal(err)
		}
		otherConfig := filepath.Join(t.TempDir(), "other-config")
		_, err = store.WriteRuntimeState(stateRoot, store.RuntimeState{
			ConfigDir:  otherConfig,
			CoreHealth: "stopped",
		}, "")
		stateRoot.Close()
		if err != nil {
			t.Fatal(err)
		}

		app := App{Stdout: io.Discard, Stderr: io.Discard}
		fellBack := false
		_, err = app.CallV2WithFallback(ctx, paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
			fellBack = true
			return offlinePayload, nil
		})
		if fellBack {
			t.Fatal("config_dir mismatch MUST NOT fall back to disk")
		}
		if ExitCode(err) != ExitValidation {
			t.Fatalf("expected pre-RPC config_dir mismatch exit 3, got err=%v exit=%d", err, ExitCode(err))
		}
	})

	// 8. Live-only CallV2LiveOnly rejects --offline with exit 2 and maps absence to exit 4.
	t.Run("live_only_offline_exit_2_and_absent_exit_4", func(t *testing.T) {
		paths, err := store.ResolvePaths(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		app := App{Stdout: io.Discard, Stderr: io.Discard}
		if _, err := app.CallV2LiveOnly(ctx, paths, true, http.MethodPost, "/v1/health/check", nil); ExitCode(err) != ExitUsage {
			t.Fatalf("expected --offline on live-only to return exit 2, got err=%v exit=%d", err, ExitCode(err))
		}
		if _, err := app.CallV2LiveOnly(ctx, paths, false, http.MethodPost, "/v1/health/check", nil); ExitCode(err) != ExitDaemonOffline {
			t.Fatalf("expected absent daemon on live-only to return exit 4, got err=%v exit=%d", err, ExitCode(err))
		}
	})
}

func TestV2UnitCLIDiscoveryProcessIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*store.DaemonDiscovery)
		want   error
	}{
		{"reused_pid", func(d *store.DaemonDiscovery) {
			if runtime.GOOS == "darwin" {
				d.StartTime++
			} else {
				d.Starttime++
			}
		}, ErrDaemonAbsentOrDead},
		{"live_executable_mismatch", func(d *store.DaemonDiscovery) { d.ExeIno++ }, ErrPeerIdentityMismatch},
		{"live_uid_mismatch", func(d *store.DaemonDiscovery) { d.UID++ }, ErrPeerIdentityMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			discovery := liveTestDiscovery(t, paths, "127.0.0.1:19991")
			tc.change(&discovery)
			writeTestDiscovery(t, paths, discovery)

			app := App{Stdout: io.Discard, Stderr: io.Discard}
			_, err = app.openControlClientV2(paths)
			if !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
			fellBack := false
			_, err = app.CallV2WithFallback(t.Context(), paths, false, http.MethodGet, "/v1/usage", func(context.Context) (json.RawMessage, error) {
				fellBack = true
				return json.RawMessage(`{"source":"offline_snapshot"}`), nil
			})
			if tc.want == ErrDaemonAbsentOrDead {
				if err != nil || !fellBack {
					t.Fatalf("expected offline fallback for reused PID, got err=%v fallback=%v", err, fellBack)
				}
			} else if fellBack || !errors.Is(err, ErrPeerIdentityMismatch) || ExitCode(err) != ExitUnauthorized {
				t.Fatalf("expected ErrPeerIdentityMismatch exit 5, got err=%v exit=%d fallback=%v", err, ExitCode(err), fellBack)
			}
		})
	}
}
