package platform

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestV3DoctorSocket(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	listener := ln.Addr().(*net.TCPAddr).AddrPort()
	c, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	source := c.LocalAddr().(*net.TCPAddr).AddrPort()
	accepted, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	// The parent initially shares the client descriptor with the child.
	child := func(conn *net.TCPConn) int {
		cmd := exec.CommandContext(t.Context(), "/bin/sleep", "10")
		if conn != nil {
			f, err := conn.File()
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			cmd.ExtraFiles = []*os.File{f}
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		return cmd.Process.Pid
	}
	pid := child(c)
	other := child(nil)
	core := testProcessIdentity(t, os.Getpid())
	p, err := PinDoctorSockets(pid, core, listener)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.Capture(t.Context()); err == nil {
		t.Fatal("shared child socket accepted")
	}
	c.Close()
	pairs, err := p.Capture(t.Context())
	pair := pairs[source]
	if err != nil || len(pairs) != 1 || pair.Child == "" || pair.Core == "" || pair.Child == pair.Core {
		t.Fatalf("pair %v %v", pairs, err)
	}
	sameName, err := PinDoctorSockets(other, core, listener)
	if err != nil {
		t.Fatal(err)
	}
	defer sameName.Close()
	if matches, err := sameName.Capture(t.Context()); err != nil || len(matches) > 0 {
		t.Fatalf("same executable received credit: %v %v", matches, err)
	}
	wrong := core
	wrong.Starttime++
	if wrongPin, err := PinDoctorSockets(pid, wrong, listener); err == nil {
		wrongPin.Close()
		t.Fatal("wrong core accepted")
	}
	// Losing identity after the first successful capture also invalidates
	// attribution, even while the socket inodes remain unchanged.
	p.child.UID++
	if _, err := p.Capture(t.Context()); !errors.Is(err, ErrLiveProcessIdentityMismatch) {
		t.Fatalf("failed user verification: %v", err)
	}
	p.child.UID--
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Capture(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	child(accepted)
	if _, err := p.Capture(t.Context()); err == nil {
		t.Fatal("shared accepted socket credited")
	}
	t.Run("exit_before_wait_notification", func(t *testing.T) {
		// The pidfd has signalled exit, but the supervisor hasn't reaped the
		// child or cancelled the observation yet.
		if err := PidfdSendSignal(sameName.childFD, unix.SIGTERM); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := PollPidfd(ctx, sameName.childFD); err != nil {
			t.Fatal(err)
		}
		if pairs, err := sameName.Capture(ctx); err != io.EOF || pairs != nil {
			t.Fatalf("expected observation end, got %v %v", pairs, err)
		}
		if sameName.ownerError(other, unix.EACCES) != unix.EACCES || sameName.ownerError(core.PID, unix.ESRCH) != unix.ESRCH {
			t.Fatal("child exit masked a permission error or lost core")
		}
		sameName.core.UID++
		if _, err := sameName.Capture(ctx); !errors.Is(err, ErrLiveProcessIdentityMismatch) {
			t.Fatalf("child exit masked core mismatch: %v", err)
		}
	})
}
