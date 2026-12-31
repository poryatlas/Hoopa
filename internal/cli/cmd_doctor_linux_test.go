package cli

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func openDoctorTestPTY(t *testing.T) (int, *os.File) {
	t.Helper()
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	opsMust(t, err)
	t.Cleanup(func() { _ = unix.Close(master) })
	opsMust(t, unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0))
	index, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	opsMust(t, err)
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", index), os.O_WRONLY|unix.O_NOCTTY, 0)
	opsMust(t, err)
	t.Cleanup(func() { _ = tty.Close() })
	return master, tty
}

func fillDoctorTestPipe(t *testing.T, writer *os.File) []byte {
	t.Helper()
	size, err := unix.FcntlInt(writer.Fd(), unix.F_GETPIPE_SZ, 0)
	opsMust(t, err)
	padding := bytes.Repeat([]byte("x"), size)
	_, err = writer.Write(padding)
	opsMust(t, err)
	return padding
}
