//go:build linux || darwin

package gate

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestDelayedAcceptOwner(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target := ln.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), proofRequired{}, true), time.Second)
	defer cancel()
	want, err := LoopbackOwner(ctx, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", target.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Delay Accept deterministically until after the first kernel scan.
	scans := 0
	got, err := verifyAcceptedOwner(ctx, func() (string, error) {
		owner, err := loopbackOwnerSnapshot(ctx, target, conn)
		scans++
		if scans == 1 {
			if owner != want || err != errAcceptPending {
				t.Fatal("unaccepted socket must not authorize forwarding", err)
			}
			deadline, _ := ctx.Deadline()
			if err := ln.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Close() })
		}
		return owner, err
	})
	if err != nil || scans < 2 || got != want {
		t.Fatal("could not confirm original accepting process", scans, err)
	}
}

func TestPendingAcceptBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{{"cancel", 1}, {"deadline", 1}, {"replacement", 2}, {"foreign", 2}, {"never", 8}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				timeout := time.Second
				if tc.name == "deadline" {
					timeout = time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				defer cancel()
				scans := 0
				got, err := verifyAcceptedOwner(ctx, func() (string, error) {
					scans++
					if tc.name == "cancel" {
						cancel()
					}
					if scans == 2 {
						switch tc.name {
						case "replacement":
							return "other", nil
						case "foreign":
							return "", ErrTarget
						}
					}
					return "original", errAcceptPending
				})
				if got != "" || err != ErrTarget || scans != tc.want {
					t.Fatal("unverified accept", got, err, scans)
				}
			})
		})
	}
}
