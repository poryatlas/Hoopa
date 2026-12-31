package wire

import (
	"os"

	"golang.org/x/sys/unix"
)

// ParentStartToken combines the platform's measured Unix birth microseconds
// with the native boot timeval (distinct from the boot session UUID).
func ParentStartToken(_ string, start uint64) ([32]byte, error) {
	boot, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return [32]byte{}, err
	}
	return DarwinStartToken(uint64(boot.Sec), uint64(boot.Usec), uint32(os.Getpid()), uint32(os.Geteuid()), start/1e6, start%1e6), nil
}
