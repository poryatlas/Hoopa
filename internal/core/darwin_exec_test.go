//go:build darwin

package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// The test binary acts as a thin native fixture. No test pin is installed
// into the release catalog and no network or official Mihomo is required.
func init() {
	args := os.Args[1:]
	if len(args) == 0 || (args[0] != "-t" && args[0] != "-d") {
		return
	}
	validate := args[0] == "-t"
	if validate {
		args = args[1:]
	}
	if len(args) != 4 || args[0] != "-d" || args[2] != "-f" || args[3] != "/dev/fd/4" || args[1] != os.Getenv("HOME") {
		os.Exit(20)
	}
	home, cfg := os.NewFile(3, args[1]), os.NewFile(4, args[3])
	if verifyDarwinHome(home) != nil || verifyDarwinConfig(cfg) != nil {
		os.Exit(21)
	}
	geo, err := os.ReadFile(filepath.Join(args[1], "geosite.dat"))
	if err != nil || string(geo) != "fixture" {
		os.Exit(22)
	}
	data, err := os.ReadFile(args[3])
	if err != nil || !bytes.HasPrefix(data, []byte("mode: direct\n")) {
		os.Exit(23)
	}
	if validate {
		os.Exit(0)
	}
	// Keep the live fixture unreaped until the parent owns its kqueue.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		os.Exit(24)
	}
	os.Exit(37)
}

func TestDarwinNativeExec(t *testing.T) {
	t.Setenv("TMPDIR", "/private/tmp")
	t.Run("thin_MachO", TestThinMachO)
	t.Run("log_sink", TestUnitLogSinkDetachedRotation)
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.OpenRoot(filepath.Join(path, "scratch"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	bin, err := os.Open(selfExecutable)
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()
	digest, err := binselect.Digest(bin, binselect.MaxExecutable)
	if err != nil {
		t.Fatal(err)
	}
	want, err := verifyDarwinExecutable(bin, digest)
	if err != nil {
		t.Fatal(err)
	}
	const payload = "mode: direct\n"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	run := func(ctx context.Context, home, cfg, bin *os.File) ([]byte, error) {
		if err := verifyDarwinHome(home); err != nil {
			t.Fatal(err)
		}
		if err := verifyDarwinConfig(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := RunMihomoValidation(ctx, home, cfg, bin); !errors.Is(err, ErrValidateExec) {
			t.Fatalf("accepted unpinned fixture: %v", err)
		}
		out, err := runDarwinValidation(ctx, home, cfg, bin, "", want)
		if err != nil {
			t.Fatalf("fixture validation: %v", err)
		}
		live, err := openAnonymousMihomoConfig(root, []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		defer live.Close()
		cmd := exec.CommandContext(ctx, bin.Name(), darwinMihomoArgs(home.Name(), true)...)
		cmd.Env = BuildMihomoChildEnv(home.Name())
		cmd.ExtraFiles = []*os.File{home, live}
		gate, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Close()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		handle, err := darwinChildHandle(cmd.Process, want)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal(err)
		}
		status := make(chan error, 1)
		go reapCoreChild(cmd, handle, status)
		if err := gate.Close(); err != nil {
			t.Fatal(err)
		}
		var exit *exec.ExitError
		if err := <-status; !errors.As(err, &exit) || exit.ExitCode() != 37 {
			t.Fatalf("fixture status: %v", err)
		}
		if handle.FD() != -1 {
			t.Fatal("kqueue leaked after reap")
		}
		return out, nil
	}
	if err := ValidateConfigFD(ctx, root, bin, []byte(payload), map[string][]byte{"geosite.dat": []byte("fixture")}, run); err != nil {
		t.Fatal(err)
	}
	if names, err := root.ReadDirNames("."); err != nil || len(names) != 0 {
		t.Fatalf("scratch not empty: %v %v", names, err)
	}
	t.Run("refuse_named_or_writable_config", func(t *testing.T) {
		if err := root.WriteFileAtomic("named", []byte(payload), 0400); err != nil {
			t.Fatal(err)
		}
		named, err := root.OpenFile("named", os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		defer named.Close()
		if _, err := RunMihomoValidation(ctx, nil, named, bin); !errors.Is(err, ErrConfigFDUnproven) {
			t.Fatalf("named file: %v", err)
		}
		writable, err := root.OpenFile("writable", os.O_CREATE|os.O_RDWR|os.O_EXCL)
		if err != nil {
			t.Fatal(err)
		}
		defer writable.Close()
		if _, err := writable.WriteAt([]byte(payload), 0); err != nil {
			t.Fatal(err)
		}
		if err := writable.Chmod(0400); err != nil {
			t.Fatal(err)
		}
		if err := root.RemoveFile("writable"); err != nil {
			t.Fatal(err)
		}
		if err := verifyDarwinConfig(writable); !errors.Is(err, ErrConfigFDUnproven) {
			t.Fatalf("writable descriptor: %v", err)
		}
	})
	t.Run("image_substitution", func(t *testing.T) {
		dst, err := root.OpenFile("mihomo", os.O_CREATE|os.O_EXCL|os.O_RDWR)
		if err != nil {
			t.Fatal(err)
		}
		defer dst.Close()
		if _, err := io.Copy(dst, io.NewSectionReader(bin, 0, binselect.MaxExecutable)); err != nil {
			t.Fatal(err)
		}
		if err := dst.Chmod(0700); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyDarwinExecutable(dst, digest); err != nil {
			t.Fatal(err)
		}
		if err := unix.Rename(dst.Name(), dst.Name()+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dst.Name()+".old", dst.Name()); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyDarwinExecutable(dst, digest); err == nil {
			t.Fatal("accepted substituted executable")
		}
	})
}
