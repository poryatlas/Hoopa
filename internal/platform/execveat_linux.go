package platform

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ExecveatFD replaces the process with the inode pinned by binFD.
func ExecveatFD(binFD int, argv, env []string) error {
	if binFD < 0 || len(argv) == 0 {
		return unix.EINVAL
	}
	args, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	environ, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	var emptyPath byte
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(binFD),
		uintptr(unsafe.Pointer(&emptyPath)), uintptr(unsafe.Pointer(&args[0])),
		uintptr(unsafe.Pointer(&environ[0])), unix.AT_EMPTY_PATH, 0)
	runtime.KeepAlive(args)
	runtime.KeepAlive(environ)
	if errno != 0 {
		return errno
	}
	return nil
}

// DropCapabilitiesAndLockNoNewPrivs applies and verifies restrictions on the
// current OS thread. Call after runtime.LockOSThread and stay locked through
// exec or exit. The umask applies to the whole launcher process.
func DropCapabilitiesAndLockNoNewPrivs() error {
	unix.Umask(0o077)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}

	head := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: 0}
	var data [2]unix.CapUserData
	if err := unix.Capget(&head, &data[0]); err != nil {
		return fmt.Errorf("read launcher capabilities: %w", err)
	}
	index, mask := unix.CAP_DAC_OVERRIDE/32, uint32(1)<<(unix.CAP_DAC_OVERRIDE%32)
	data[index].Effective &^= mask
	data[index].Permitted &^= mask
	data[index].Inheritable &^= mask
	if err := unix.Capset(&head, &data[0]); err != nil {
		return fmt.Errorf("drop launcher CAP_DAC_OVERRIDE: %w", err)
	}

	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("verify no_new_privs: %w", err)
	}
	if nnp != 1 {
		return fmt.Errorf("launcher no_new_privs verification failed")
	}
	if err := unix.Capget(&head, &data[0]); err != nil {
		return fmt.Errorf("verify launcher capabilities: %w", err)
	}
	if (data[index].Effective|data[index].Permitted|data[index].Inheritable)&mask != 0 {
		return fmt.Errorf("launcher CAP_DAC_OVERRIDE verification failed")
	}
	return nil
}
