//go:build darwin

package platform

import (
	"debug/macho"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinNative(t *testing.T) {
	t.Run("thin_MachO", func(t *testing.T) {
		path, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		image, err := macho.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer image.Close()
		if image.Magic != macho.Magic64 || image.Type != macho.TypeExec ||
			!(runtime.GOARCH == "arm64" && image.Cpu == macho.CpuArm64 && image.SubCpu == 0 ||
				runtime.GOARCH == "amd64" && image.Cpu == macho.CpuAmd64 && image.SubCpu == 3) {
			t.Fatalf("unexpected native Mach-O: %+v", image.FileHeader)
		}
	})
	t.Run("kqueue_NOTE_EXIT", TestProcessHandleLifecycle)
	t.Run("libproc_TCP_UDP", TestDarwinLibprocSockets)
	t.Setenv("TMPDIR", "/private/tmp")
	t.Run("LOCAL_PEERCRED_LOCAL_PEERPID", TestUnixPeerCredentials)
}

func TestSleepWakePreSleepBarrier(t *testing.T) {
	if suspendClock != unix.CLOCK_MONOTONIC_RAW {
		t.Fatal("clock must include suspend")
	}
	TestSuspendClockAndUnprovenGuard(t)
}
