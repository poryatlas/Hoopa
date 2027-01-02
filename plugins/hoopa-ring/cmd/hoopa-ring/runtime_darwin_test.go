package main

import (
	"crypto/sha256"
	"testing"

	"golang.org/x/sys/unix"
)

func parentToken(t *testing.T, pid, uid uint32) [32]byte {
	t.Helper()
	boot, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		t.Fatal(err)
	}
	proc, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil || uint32(proc.Proc.P_pid) != pid || proc.Eproc.Ucred.Uid != uid {
		t.Fatal("parent identity unavailable")
	}
	start := proc.Proc.P_starttime
	return sha256.Sum256(testTuple("darwin", uint64(boot.Sec), uint64(boot.Usec), pid, uid, uint64(start.Sec), uint64(start.Usec)))
}
