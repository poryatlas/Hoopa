package deps

import (
	"debug/macho"
	"os"

	"golang.org/x/sys/unix"
)

// Only thin, native executables are eligible. Reject universal and
// specialized CPU variants until their exact artifacts are pinned.
func architecture(f *os.File) string {
	m, err := macho.NewFile(f)
	if err != nil {
		return "unknown"
	}
	defer m.Close()
	if m.Type != macho.TypeExec || m.Magic != macho.Magic64 {
		return "unknown"
	}
	switch {
	case m.Cpu == macho.CpuAmd64 && m.SubCpu == 3:
		return "amd64"
	case m.Cpu == macho.CpuArm64 && m.SubCpu == 0:
		return "arm64"
	}
	return "other"
}

// A path reopened by name is insufficient for running-version attribution.
func runningExecutable(int) (*os.File, error) { return nil, unix.ENOTSUP }
