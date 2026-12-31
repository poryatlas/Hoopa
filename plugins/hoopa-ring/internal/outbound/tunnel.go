package outbound

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"
)

// Tunnel receives one authenticated OPEN from the data socket. IPC owns
// request framing, replay state, directional keys and the final close of c.
func (h *Handler) Tunnel(ctx context.Context, c net.Conn, o ipc.Open) {
	f, dialCtx, dialer, code := h.begin(ctx, c, o)
	if code != "" {
		o.Reject(c, code)
		return
	}
	if o.Diagnostic != "" {
		if acquire := h.diagnosticAcquire(); acquire != nil {
			diagCtx, release, diagCode := acquire(ctx, o.Generation, f.target.id, o.Diagnostic)
			if diagCode != "" {
				h.abortDial(f)
				o.Reject(c, diagCode)
				return
			}
			defer release()
			stopDiag := context.AfterFunc(diagCtx, func() { h.closeFlow(f) })
			defer stopDiag()
		}
	}
	remote, err := dialer.DialPeerTCP(dialCtx, f.target.addr)
	switch {
	case errors.Is(err, peer.ErrNetstackUnavailable):
		code = "netstack_unavailable"
	case errors.Is(err, context.DeadlineExceeded):
		code = "operation_timeout"
	case err != nil:
		code = "peer_denied"
	}
	if code = h.finishDial(dialCtx, f, remote, code); code != "" {
		o.Reject(c, code)
		return
	}
	defer h.closeFlow(f)
	stop := context.AfterFunc(ctx, func() { h.closeFlow(f) })
	defer stop()

	// Re-read ownership after a delayed successful dial. The remote end is
	// already registered so withdrawal interrupts this check as well.
	if code := h.refresh(dialCtx); code != "" {
		o.Reject(c, code)
		return
	}
	headers, err := o.AcceptHeaders(f.target.addr)
	if err != nil {
		o.Reject(c, "peer_denied")
		return
	}
	var response bytes.Buffer
	response.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	if headers.Write(&response) != nil {
		return
	}
	response.WriteString("\r\n")
	if dialCtx.Err() != nil || !h.write(f, c, response.Bytes(), true) || !h.establish(f) {
		return
	}
	h.splice(f)
}

// Check IPC before taking the registry lock. Revocation uses the same lock
// order and closes both ends to interrupt a blocked write.
func (h *Handler) write(f *flow, dst net.Conn, data []byte, upgrade bool) bool {
	if dst.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil || !f.open.Current() {
		return false
	}
	h.mu.Lock()
	ok := h.flows[f] && f.generation == h.generation && h.currentLocked(f, time.Now()) &&
		(!upgrade || h.committed && f.open.Generation == h.generation && f.version == h.version)
	h.mu.Unlock()
	if !ok {
		return false
	}
	n, err := dst.Write(data)
	return err == nil && n == len(data)
}

func (h *Handler) splice(f *flow) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.copy(f, f.remote, f.client)
	}()
	h.copy(f, f.client, f.remote)
	<-done
}

func (h *Handler) copy(f *flow, dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !h.write(f, dst, buf[:n], false) {
			break
		}
		if err == io.EOF {
			if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		if err != nil || n == 0 {
			break
		}
	}
	h.closeFlow(f)
}
