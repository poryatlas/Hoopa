package cli

import (
	"bytes"
	"errors"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openDoctorTestPTY(t *testing.T) (int, *os.File) {
	t.Helper()
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	opsMust(t, err)
	t.Cleanup(func() { _ = unix.Close(master) })
	if _, _, errno := syscall.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCPTYGRANT, 0); errno != 0 {
		opsMust(t, errno)
	}
	if _, _, errno := syscall.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCPTYUNLK, 0); errno != 0 {
		opsMust(t, errno)
	}
	var name [128]byte
	if _, _, errno := syscall.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		opsMust(t, errno)
	}
	end := bytes.IndexByte(name[:], 0)
	if end <= 0 {
		t.Fatal("empty Darwin PTY slave name")
	}
	tty, err := os.OpenFile(string(name[:end]), os.O_WRONLY|unix.O_NOCTTY, 0)
	opsMust(t, err)
	t.Cleanup(func() { _ = tty.Close() })
	return master, tty
}

func fillDoctorTestPipe(t *testing.T, writer *os.File) []byte {
	t.Helper()
	fd := int(writer.Fd())
	origFlags, err := unix.FcntlInt(writer.Fd(), unix.F_GETFL, 0)
	opsMust(t, err)
	_, err = unix.FcntlInt(writer.Fd(), unix.F_SETFL, origFlags|unix.O_NONBLOCK)
	opsMust(t, err)
	defer func() {
		_, err := unix.FcntlInt(writer.Fd(), unix.F_SETFL, origFlags)
		opsMust(t, err)
	}()
	chunk := bytes.Repeat([]byte("x"), 4096)
	var padding []byte
	for {
		n, err := unix.Write(fd, chunk)
		if n > 0 {
			padding = append(padding, chunk[:n]...)
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		opsMust(t, err)
	}
	return padding
}
