package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	wsContinuation = 0
	wsText         = 1
	wsClose        = 8
	wsPing         = 9
	wsPong         = 10

	wsAcceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// ErrConnectionsWSUnavailable marks a dial or upgrade failure. Callers can
// fall back to RawConnections, which also uses the peer-verified transport.
var ErrConnectionsWSUnavailable = errors.New("Mihomo connections WebSocket unavailable")

// StreamConnections delivers validated samples until the peer closes the
// stream, ctx ends, or reading, decoding, or onSample returns an error.
// A zero interval selects Mihomo's 1000 ms default.
func (c *Client) StreamConnections(ctx context.Context, intervalMS int, onSample func(ValidatedConnectionsSample) error) error {
	if intervalMS == 0 {
		intervalMS = 1000
	}
	if intervalMS < 50 {
		return errors.New("Mihomo connections interval must be at least 50 ms")
	}
	if onSample == nil {
		return errors.New("Mihomo connections stream requires a sample callback")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/connections?interval="+strconv.Itoa(intervalMS), nil)
	if err != nil {
		return errors.New("could not construct Mihomo connections upgrade request")
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)

	handshakeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Dial a fresh socket using the same target and peer checks as controller HTTP.
	transport := c.http.Transport.(*http.Transport)
	conn, err := transport.DialContext(handshakeCtx, "tcp", req.URL.Host)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %w", ErrConnectionsWSUnavailable, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	deadline, _ := handshakeCtx.Deadline()
	reader, err := upgradeConnectionsWS(conn, req, deadline)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectionsWSUnavailable, err)
	}

	var message []byte
	var closed bool
	for {
		message, closed, err = readConnectionsWSMessage(reader, conn, message[:0])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("read Mihomo connections WebSocket: %w", err)
		}
		if closed {
			return nil
		}
		sample, err := DecodeConnectionsSample(message)
		if err != nil {
			return err
		}
		if err := onSample(sample); err != nil {
			return err
		}
	}
}

func upgradeConnectionsWS(conn net.Conn, req *http.Request, deadline time.Time) (*bufio.Reader, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")

	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{R: conn, N: 64 << 10}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, errors.New("invalid WebSocket upgrade response")
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("Mihomo controller returned HTTP %d", resp.StatusCode)
	}
	digest := sha1.Sum([]byte(key + wsAcceptGUID))
	accept := resp.Header.Values("Sec-WebSocket-Accept")
	upgrade := resp.Header.Values("Upgrade")
	if !resp.ProtoAtLeast(1, 1) ||
		len(upgrade) != 1 || !strings.EqualFold(upgrade[0], "websocket") ||
		!wsHeaderHasToken(resp.Header.Values("Connection"), "Upgrade") ||
		len(accept) != 1 || accept[0] != base64.StdEncoding.EncodeToString(digest[:]) ||
		len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 ||
		len(resp.Header.Values("Sec-WebSocket-Protocol")) != 0 {
		return nil, errors.New("invalid WebSocket upgrade headers")
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	// Retain any frame bytes buffered alongside the response headers.
	limited.N = math.MaxInt64
	return reader, nil
}

func wsHeaderHasToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func readConnectionsWSMessage(r io.Reader, w io.Writer, message []byte) ([]byte, bool, error) {
	fragmented := false
	for {
		opcode, final, size, err := readWSFrameHeader(r)
		if err != nil {
			return nil, false, err
		}
		switch opcode {
		case wsText, wsContinuation:
			if (opcode == wsContinuation) != fragmented {
				return nil, false, errors.New("unexpected WebSocket data frame")
			}
			if size > uint64(maxConnectionsSampleSize-len(message)) {
				return nil, false, errors.New("WebSocket message exceeds size limit")
			}
			offset := len(message)
			if cap(message) < offset+int(size) {
				grown := make([]byte, offset+int(size))
				copy(grown, message)
				message = grown
			} else {
				message = message[:offset+int(size)]
			}
			if _, err := io.ReadFull(r, message[offset:]); err != nil {
				return nil, false, err
			}
			if final {
				return message, false, nil
			}
			fragmented = true
		case wsPing, wsPong, wsClose:
			if !final || size > 125 {
				return nil, false, errors.New("invalid WebSocket control frame")
			}
			var control [125]byte
			payload := control[:int(size)]
			if _, err := io.ReadFull(r, payload); err != nil {
				return nil, false, err
			}
			if opcode == wsPing {
				if err := writeWSControl(w, wsPong, payload); err != nil {
					return nil, false, err
				}
			}
			if opcode == wsClose {
				if !validWSClose(payload) {
					return nil, false, errors.New("invalid WebSocket close payload")
				}
				return nil, true, writeWSControl(w, wsClose, payload)
			}
		default:
			return nil, false, errors.New("unsupported WebSocket opcode")
		}
	}
}

func readWSFrameHeader(r io.Reader) (opcode byte, final bool, size uint64, err error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:2]); err != nil {
		return 0, false, 0, err
	}
	if header[0]&0x70 != 0 || header[1]&0x80 != 0 {
		return 0, false, 0, errors.New("invalid WebSocket frame flags")
	}
	opcode, final = header[0]&0xf, header[0]&0x80 != 0
	size = uint64(header[1] & 0x7f)
	switch size {
	case 126:
		if _, err := io.ReadFull(r, header[:2]); err != nil {
			return 0, false, 0, err
		}
		size = uint64(binary.BigEndian.Uint16(header[:2]))
		if size < 126 {
			return 0, false, 0, errors.New("invalid WebSocket payload length")
		}
	case 127:
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return 0, false, 0, err
		}
		size = binary.BigEndian.Uint64(header[:])
		if size <= math.MaxUint16 || size>>63 != 0 {
			return 0, false, 0, errors.New("invalid WebSocket payload length")
		}
	}
	return opcode, final, size, nil
}

func validWSClose(payload []byte) bool {
	switch len(payload) {
	case 0:
		return true
	case 1:
		return false
	}
	code := binary.BigEndian.Uint16(payload[:2])
	switch code {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014:
		return utf8.Valid(payload[2:])
	default:
		return code >= 3000 && code <= 4999 && utf8.Valid(payload[2:])
	}
}

func writeWSControl(w io.Writer, opcode byte, payload []byte) error {
	var frame [6 + 125]byte
	frame[0] = 0x80 | opcode
	frame[1] = 0x80 | byte(len(payload))
	mask := frame[2:6]
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	for i, b := range payload {
		frame[6+i] = b ^ mask[i%len(mask)]
	}
	n, err := w.Write(frame[:6+len(payload)])
	if err == nil && n != 6+len(payload) {
		return io.ErrShortWrite
	}
	return err
}
