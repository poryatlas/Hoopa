package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestProcessIdentityWire(t *testing.T) {
	for _, data := range []string{
		`{"boot_id":"boot","pid":1,"uid":2,"starttime":3,"exe_dev":4,"exe_ino":5}`,
		`{"platform":"","boot_id":"boot","pid":1,"uid":2,"starttime":3,"exe_dev":4,"exe_ino":5}`,
	} {
		var id ProcessIdentity
		if err := json.Unmarshal([]byte(data), &id); err != nil {
			t.Fatal(err)
		}
		if id.Platform != "linux" || id.BootID != "boot" || id.PID != 1 || id.UID != 2 || id.Starttime != 3 || id.ExeDev != 4 || id.ExeIno != 5 {
			t.Fatalf("legacy record: %+v", id)
		}
		if id.Valid() != (runtime.GOOS == "linux") {
			t.Fatal("legacy record interpreted as native on wrong OS")
		}
	}
	var id ProcessIdentity
	if err := json.Unmarshal([]byte(`{"platform":"darwin","boot_session":"session","pid":1,"uid":2,"start_time":3000001,"exe_dev":4,"exe_ino":5}`), &id); err != nil {
		t.Fatal(err)
	}
	if id.Platform != "darwin" || id.StartTime != 3000001 || id.BootSession != "session" || id.Valid() != (runtime.GOOS == "darwin") {
		t.Fatalf("Darwin record: %+v", id)
	}
	id.BootID = "foreign"
	if id.Valid() {
		t.Fatal("mixed platform record accepted")
	}
	if _, err := OpenProcessHandle(id); !errors.Is(err, ErrProcessIdentity) {
		t.Fatalf("mixed platform handle: %v", err)
	}

	// Direct struct literals with empty Platform represent legacy Linux
	// records: valid on Linux, omitted on wire via omitempty, rejected on
	// non-Linux platforms, and foreign platforms remain rejected on Linux.
	directLinux := ProcessIdentity{UID: 2, ExeDev: 4, ExeIno: 5}
	directLinux.PID, directLinux.BootID, directLinux.Starttime = 1, "boot", 3
	if directLinux.Valid() != (runtime.GOOS == "linux") {
		t.Fatalf("direct Linux literal Valid() = %v on %s", directLinux.Valid(), runtime.GOOS)
	}
	raw, err := json.Marshal(directLinux)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"boot_id":"boot","pid":1,"starttime":3,"uid":2,"exe_dev":4,"exe_ino":5}` {
		t.Fatalf("unexpected direct Linux wire JSON: %s", raw)
	}
	for _, foreign := range []string{"windows", "freebsd"} {
		bad := directLinux
		bad.Platform = foreign
		if bad.Valid() {
			t.Fatalf("foreign platform %q accepted", foreign)
		}
		if _, err := OpenProcessHandle(bad); !errors.Is(err, ErrProcessIdentity) {
			t.Fatalf("foreign platform %q handle: %v", foreign, err)
		}
	}
}

func TestProcessHandleLifecycle(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	pid := cmd.Process.Pid
	boot, err := BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	id := NativeProcessIdentity(pid, os.Geteuid(), boot, start, dev, ino)
	id.Platform = runtime.GOOS
	wrong := id
	wrong.ExeIno++
	if h, err := OpenProcessHandle(wrong); !errors.Is(err, ErrLiveProcessIdentityMismatch) {
		if h != nil {
			h.Close()
		}
		t.Fatalf("wrong executable: %v", err)
	}
	h, err := OpenChildProcessHandle(cmd.Process, id)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Identity() != id {
		t.Fatal("identity changed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait: %v", err)
	}
	if err := h.Signal(unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := h.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if exited, err := h.Exited(); !exited || err != nil {
		t.Fatalf("exit was not retained: %t %v", exited, err)
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) {
		t.Fatalf("direct child was not waitable: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Signal(unix.SIGTERM); !errors.Is(err, unix.EBADF) {
		t.Fatalf("signal after close: %v", err)
	}
}

func TestUnixPeerCredentials(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "darwin" && len(filepath.Join(dir, "peer")) > 96 {
		shortDir, err := os.MkdirTemp("/private/tmp", "p-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		dir = shortDir
	}
	addr := &net.UnixAddr{Name: filepath.Join(dir, "peer"), Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pid, uid, err := UnixPeerCredentials(conn)
	if err != nil || pid != os.Getpid() || uid != os.Geteuid() {
		t.Fatalf("peer: %d/%d %v", pid, uid, err)
	}
}

func TestSuspendClockAndUnprovenGuard(t *testing.T) {
	before, err := BoottimeNow()
	if err != nil || before <= 0 {
		t.Fatalf("initial clock: %v %v", before, err)
	}
	after, err := BoottimeNow()
	if err != nil || after < before {
		t.Fatalf("clock went backwards: %v %v", after, err)
	}
	var monitor SleepMonitor = PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "missing.sock")}
	if monitor.Supported() || !errors.Is(monitor.Start(t.Context(), nil, nil), ErrPreSleepUnproven) {
		t.Fatal("unguaranteed sleep hook reported success")
	}
}
