package ipc

import (
	"crypto/sha256"

	"golang.org/x/sys/unix"
)

// Darwin MONOTONIC_RAW includes sleep, unlike UPTIME_RAW (mach_absolute_time).
const continuousClock = unix.CLOCK_MONOTONIC_RAW

func credentials(fd int, pid, uid uint32) bool {
	c, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil || c.Version != 0 || c.Uid != uid {
		return false
	} // XUCRED_VERSION
	p, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	return err == nil && uint32(p) == pid
}
func startToken(pid, uid uint32) ([32]byte, error) {
	boot, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return [32]byte{}, err
	}
	proc, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil || uint32(proc.Proc.P_pid) != pid || proc.Eproc.Ucred.Uid != uid {
		return [32]byte{}, badBootstrap
	}
	start := proc.Proc.P_starttime
	return sha256.Sum256(tuple("darwin", uint64(boot.Sec), uint64(boot.Usec), pid, uid, uint64(start.Sec), uint64(start.Usec))), nil
}
