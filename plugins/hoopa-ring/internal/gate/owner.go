//go:build linux || darwin

package gate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Dial may complete before the server calls Accept. A pending sample
// identifies the listener only, never the owner of the accepted connection.
var errAcceptPending = errors.New("accepted socket not yet visible")

// LoopbackOwner reports a listener identity. After a dial it must also
// identify the accepting process before the caller can transfer any bytes.
func LoopbackOwner(ctx context.Context, target netip.AddrPort, conn net.Conn) (string, error) {
	if conn == nil {
		return loopbackOwnerSnapshot(ctx, target, nil)
	}
	return verifyAcceptedOwner(ctx, func() (string, error) {
		return loopbackOwnerSnapshot(ctx, target, conn)
	})
}

func verifyAcceptedOwner(ctx context.Context, sample func() (string, error)) (string, error) {
	var listener string
	// Re-read the whole listener and peer tuple on each attempt. The dial
	// deadline and revocation context also cover these waits and scans.
	for attempt := 0; attempt < 8 && ctx.Err() == nil; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ErrTarget
			case <-time.After(min(2*time.Millisecond<<(attempt-1), 64*time.Millisecond)):
			}
		}
		owner, err := sample()
		if ctx.Err() != nil || owner == "" || listener != "" && owner != listener {
			return "", ErrTarget
		}
		if err == nil {
			return owner, nil
		}
		if err != errAcceptPending {
			return "", ErrTarget
		}
		listener = owner
	}
	return "", ErrTarget
}
