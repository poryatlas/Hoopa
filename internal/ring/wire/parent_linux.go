package wire

import "os"

// ParentStartToken uses the platform's measured boot ID and start ticks.
func ParentStartToken(boot string, start uint64) ([32]byte, error) {
	return LinuxStartToken(boot, uint32(os.Getpid()), uint32(os.Geteuid()), start), nil
}
