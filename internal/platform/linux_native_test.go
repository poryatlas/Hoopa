//go:build linux

package platform

import (
	"debug/elf"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestLinuxNative(t *testing.T) {
	t.Run("ELF", func(t *testing.T) {
		image, err := elf.Open("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		defer image.Close()
		want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
		if image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != want || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
			t.Fatalf("unexpected native ELF: %+v", image.FileHeader)
		}
	})
	t.Run("sealed_memfd", testSealedConfig)
	t.Run("RENAME_NOREPLACE", func(t *testing.T) {
		dir := t.TempDir()
		fd, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer fd.Close()
		for _, name := range []string{"old", "new"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := store.RenameExclusive(int(fd.Fd()), "new", int(fd.Fd()), "old"); !errors.Is(err, unix.EEXIST) {
			t.Fatal("exclusive rename:", err)
		}
		if err := store.RenameExclusive(int(fd.Fd()), "new", int(fd.Fd()), "published"); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]string{"old": "old", "published": "new"} {
			if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
				t.Fatalf("%s: %q %v", name, b, err)
			}
		}
	})
	t.Run("pidfd", TestProcessHandleLifecycle)
	t.Run("proc_TCP", TestUnitPlatformLoopbackListenerOwnership)
	t.Run("proc_UDP", testNativeProcUDP)
	t.Run("SO_PEERCRED", TestUnixPeerCredentials)
}

func testSealedConfig(t *testing.T) {
	fd, err := unix.MemfdCreate("test-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "config")
	defer f.Close()
	const payload = "mode: direct\n"
	if _, err := f.WriteString(payload); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(0400); err != nil {
		t.Fatal(err)
	}
	const seals = unix.F_SEAL_SEAL | unix.F_SEAL_WRITE | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("x"), 0); !errors.Is(err, unix.EPERM) {
		t.Fatal("sealed write:", err)
	}
	reader, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got, err := unix.FcntlInt(reader.Fd(), unix.F_GET_SEALS, 0); err != nil || got != seals {
		t.Fatalf("reader seals: %#x %v", got, err)
	}
	home, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	cmd := exec.CommandContext(t.Context(), "/bin/cat", "/proc/self/fd/4")
	cmd.ExtraFiles = []*os.File{home, reader}
	if out, err := cmd.Output(); err != nil || string(out) != payload {
		t.Fatalf("inherited memfd: %q %v", out, err)
	}
}

func testNativeProcUDP(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	endpoint := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	inodes := make(map[string]struct{})
	// Unconnected UDP sockets use state 07 and the same procfs endpoint
	// and inode columns as TCP.
	data, err := os.ReadFile("/proc/self/net/udp")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "07" || fields[9] == "0" {
			continue
		}
		local, err := parseTCPEndpoint(fields[1])
		if err != nil {
			t.Fatal(err)
		}
		if local == endpoint && fields[2] == "00000000:0000" {
			inodes[fields[9]] = struct{}{}
		}
	}
	if len(inodes) != 1 {
		t.Fatalf("UDP inodes: %v", inodes)
	}
	for _, want := range []bool{true, false} {
		if !want {
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if owned, err := hasSocketFD(t.Context(), "/proc/self/fd", inodes); err != nil || owned != want {
			t.Fatalf("UDP owner: %v %v, want %v", owned, err, want)
		}
	}
}

func TestSleepWakePreSleepBarrier(t *testing.T) {
	if suspendClock != unix.CLOCK_BOOTTIME {
		t.Fatal("clock must include suspend")
	}
	TestSuspendClockAndUnprovenGuard(t)
}
