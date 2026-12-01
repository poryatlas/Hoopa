package core

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestUnitOpenMihomoBinaryRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mihomo-fifo")
	if err := unix.Mkfifo(path, 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		file, _, err := OpenMihomoBinary(path)
		if file != nil {
			file.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, store.ErrValidation) {
			t.Fatalf("expected validation failure for an executable FIFO, got %v", err)
		}
	case <-time.After(time.Second):
		// Release a regressed blocking open before failing the test.
		if fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
			unix.Close(fd)
		}
		t.Fatal("opening a Mihomo FIFO waited for a writer")
	}
}
