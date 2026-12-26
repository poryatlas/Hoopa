package tailscale

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestV4GateLogFilePermissions(t *testing.T) {
	const existing = "existing line\n"
	for _, tc := range []struct {
		name    string
		prepare func(string) error
		want    []string
	}{
		{name: "new file", want: []string{"new line"}},
		{name: "0600", prepare: func(path string) error {
			return os.WriteFile(path, []byte(existing), 0o600)
		}, want: []string{"existing line", "new line"}},
		{name: "0644", prepare: func(path string) error {
			if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
				return err
			}
			return os.Chmod(path, 0o644)
		}},
		{name: "symlink", prepare: func(path string) error {
			target := path + ".target"
			if err := os.WriteFile(target, []byte(existing), 0o600); err != nil {
				return err
			}
			return os.Symlink(target, path)
		}},
		{name: "directory", prepare: func(path string) error { return os.Mkdir(path, 0o700) }},
		{name: "fifo", prepare: func(path string) error { return unix.Mkfifo(path, 0o600) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root, err := store.OpenRoot(paths.StateDir, true)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			logs, err := root.MkdirAll(gateLogDirName)
			if err != nil {
				t.Fatal(err)
			}
			defer logs.Close()
			path := filepath.Join(logs.Path(), gateLogFileName)
			if tc.prepare != nil {
				if err := tc.prepare(path); err != nil {
					t.Fatal(err)
				}
			}
			if err := appendGateLog(logs, "new line\n"); (err == nil) != (tc.want != nil) {
				t.Fatalf("appendGateLog = %v, want success %v", err, tc.want != nil)
			}
			lines, err := ReadRedactedLogs(root, 10)
			if (err == nil) != (tc.want != nil) || !slices.Equal(lines, tc.want) {
				t.Fatalf("ReadRedactedLogs = %q, %v, want %q", lines, err, tc.want)
			}
			if tc.want != nil || tc.name == "0644" || tc.name == "symlink" {
				wantMode, wantContent := os.FileMode(0o600), strings.Join(tc.want, "\n")+"\n"
				if tc.name == "0644" {
					wantMode, wantContent = 0o644, existing
				} else if tc.name == "symlink" {
					path, wantContent = path+".target", existing
				}
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != wantMode {
					t.Fatalf("log stat = %v, %v, want mode %04o", info, err, wantMode)
				}
				data, err := os.ReadFile(path)
				if err != nil || string(data) != wantContent {
					t.Fatalf("log = %q, %v, want %q", data, err, wantContent)
				}
			}
		})
	}
}

func TestV4GateLogRotationKeepsFilesPrivateAndRedacted(t *testing.T) {
	root, err := store.OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	logs, err := root.MkdirAll(gateLogDirName)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	path := filepath.Join(logs.Path(), gateLogFileName)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxGateLogBytes); err != nil {
		t.Fatal(err)
	}
	const secret = "fixture-credential"
	writer := &managedLogWriter{dir: logs}
	writer.AddSecrets(secret)
	pumpRedactedLog(io.NopCloser(strings.NewReader("hello "+secret+"\n")), writer, make(chan struct{}))
	for _, name := range []string{gateLogFileName, gateLogBackupName} {
		info, err := os.Stat(filepath.Join(filepath.Dir(path), name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s stat = %v, %v, want mode 0600", name, info, err)
		}
		if name == gateLogBackupName && info.Size() != maxGateLogBytes {
			t.Fatalf("rotated log size = %d, want %d", info.Size(), maxGateLogBytes)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != store.Redact("hello "+secret, secret)+"\n" {
		t.Fatalf("rotated log content = %q, %v, want a redacted line", data, err)
	}
}

func TestV4UserspaceProcessRejectsUnsafeLaunchInputs(t *testing.T) {
	for _, input := range []string{"auth key", gateLogFileName, gateLogBackupName} {
		t.Run(input, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root, err := store.OpenRoot(paths.StateDir, true)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			logs, err := root.MkdirAll(gateLogDirName)
			if err != nil {
				t.Fatal(err)
			}
			defer logs.Close()
			marker := filepath.Join(t.TempDir(), "started")
			script := writeFakeTailscaleScript(t, `touch "`+marker+`"`)
			cfg := store.TailscaleConfig{Userspace: store.UserspaceNodeConfig{TailscaledBinary: script}}
			badFile := filepath.Join(logs.Path(), input)
			if input == "auth key" {
				cfg.Userspace.AuthKeyFile = badFile
			}
			if err := os.WriteFile(badFile, []byte("fixture\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(badFile, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err = StartUserspaceTailscaled(t.Context(), paths, root, cfg, "", nil)
			if input == "auth key" {
				assertErrorCode(t, err, "validation_failed")
			} else if !errors.Is(err, store.ErrValidation) {
				t.Fatalf("start error = %v, want invalid log error", err)
			}
			if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("launched process despite unsafe input: %v", err)
			}
		})
	}
}

func TestV4ManagedProcessRejectsPersistedUIDMismatch(t *testing.T) {
	pid := os.Getpid()
	bootID, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	id := &store.GateProcessIdentity{PID: pid, BootID: bootID, Starttime: start, UID: os.Geteuid(), ExeDev: dev, ExeIno: ino}
	if !IsVerifiedProcessAlive(id) {
		t.Fatal("current process did not verify")
	}
	id.UID++
	if IsVerifiedProcessAlive(id) {
		t.Fatal("process identity with a foreign UID verified")
	}
	socketPath := filepath.Join(t.TempDir(), "socket-placeholder")
	if err := os.WriteFile(socketPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := StopVerifiedProcess(t.Context(), id, socketPath); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("stop error = %v, want UID validation error", err)
	}
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatalf("socket removed for unverifiable process: %v", err)
	}
}
