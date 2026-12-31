//go:build linux

package platform

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type mockLogindServer struct {
	t          *testing.T
	path       string
	ln         *net.UnixListener
	denyAfter  atomic.Int32 // if >= 0, deny Inhibit once inhibitCount > denyAfter
	inhibitCnt atomic.Int32
	matchCnt   atomic.Int32

	mu      sync.Mutex
	conns   []*net.UnixConn
	pipeRds []*os.File
	inhibit chan *os.File // delivers read-end of each inhibitor pipe granted
	closed  chan struct{}
}

func newMockLogindServer(t *testing.T) *mockLogindServer {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "system_bus_socket")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	s := &mockLogindServer{
		t:       t,
		path:    sockPath,
		ln:      ln,
		inhibit: make(chan *os.File, 16),
		closed:  make(chan struct{}),
	}
	s.denyAfter.Store(-1)
	go s.acceptLoop()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *mockLogindServer) Close() {
	select {
	case <-s.closed:
		return
	default:
		close(s.closed)
	}
	_ = s.ln.Close()
	s.mu.Lock()
	conns := append([]*net.UnixConn(nil), s.conns...)
	pipes := append([]*os.File(nil), s.pipeRds...)
	s.conns = nil
	s.pipeRds = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	for _, p := range pipes {
		_ = p.Close()
	}
}

func (s *mockLogindServer) closeAllClients() {
	s.mu.Lock()
	conns := append([]*net.UnixConn(nil), s.conns...)
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *mockLogindServer) sendPrepareForSleep(goingToSleep bool) error {
	msg := encodeMockPrepareForSleep(goingToSleep)
	s.mu.Lock()
	conns := append([]*net.UnixConn(nil), s.conns...)
	s.mu.Unlock()
	if len(conns) == 0 {
		return errors.New("no connected dbus clients")
	}
	for _, c := range conns {
		if _, err := c.Write(msg); err != nil {
			return err
		}
	}
	return nil
}

func (s *mockLogindServer) acceptLoop() {
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, conn)
		s.mu.Unlock()
		go s.serveConn(conn)
	}
}

func (s *mockLogindServer) removeConn(target *net.UnixConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.conns {
		if c == target {
			s.conns = append(s.conns[:i], s.conns[i+1:]...)
			return
		}
	}
}

func (s *mockLogindServer) serveConn(conn *net.UnixConn) {
	defer func() {
		s.removeConn(conn)
		_ = conn.Close()
	}()
	br := bufio.NewReader(conn)

	// 1. NUL byte + SASL EXTERNAL + NEGOTIATE_UNIX_FD + BEGIN.
	nul, err := br.ReadByte()
	if err != nil || nul != 0 {
		return
	}
	wantAuth := "AUTH EXTERNAL " + hex.EncodeToString([]byte(strconv.Itoa(os.Geteuid())))
	line, err := readCRLF(br)
	if err != nil || line != wantAuth {
		_, _ = conn.Write([]byte("REJECTED EXTERNAL\r\n"))
		return
	}
	_, _ = conn.Write([]byte("OK 0123456789abcdef0123456789abcdef\r\n"))

	line, err = readCRLF(br)
	if err != nil || line != "NEGOTIATE_UNIX_FD" {
		_, _ = conn.Write([]byte("ERROR\r\n"))
		return
	}
	_, _ = conn.Write([]byte("AGREE_UNIX_FD\r\n"))

	line, err = readCRLF(br)
	if err != nil || line != "BEGIN" {
		return
	}

	var respSerial uint32 = 100
	for {
		msg, err := readMockDBusMessage(br)
		if err != nil {
			return
		}
		respSerial++
		switch msg.iface + "." + msg.member {
		case "org.freedesktop.DBus.Hello":
			// Real dbus-daemon sends METHOD_RETURN followed by NameAcquired signal.
			_, _ = conn.Write(encodeMockStringReply(respSerial, msg.serial, ":1.42"))
			respSerial++
			_, _ = conn.Write(encodeMockNameAcquired(respSerial, ":1.42"))
		case "org.freedesktop.DBus.AddMatch":
			rule, ok := decodeSingleString(msg.body, msg.order)
			if !ok || rule != logindMatchRule {
				_, _ = conn.Write(encodeMockErrorReply(respSerial, msg.serial, "org.freedesktop.DBus.Error.MatchRuleInvalid"))
				continue
			}
			s.matchCnt.Add(1)
			_, _ = conn.Write(encodeMockEmptyReply(respSerial, msg.serial))
		case "org.freedesktop.login1.Manager.Inhibit":
			args, ok := decodeStrings(msg.body, msg.order, 4)
			if !ok || args[0] != "sleep" || args[1] != "hoopa" || args[3] != "delay" {
				_, _ = conn.Write(encodeMockErrorReply(respSerial, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs"))
				continue
			}
			n := s.inhibitCnt.Add(1)
			if limit := s.denyAfter.Load(); limit >= 0 && n > limit {
				_, _ = conn.Write(encodeMockErrorReply(respSerial, msg.serial, "org.freedesktop.DBus.Error.AccessDenied"))
				continue
			}
			rPipe, wPipe, err := os.Pipe()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.pipeRds = append(s.pipeRds, rPipe)
			s.mu.Unlock()
			replyWire := encodeMockInhibitReply(respSerial, msg.serial, 0)
			rights := unix.UnixRights(int(wPipe.Fd()))
			_, _, writeErr := conn.WriteMsgUnix(replyWire, rights, nil)
			_ = wPipe.Close() // server drops its write end so EOF tracks client FD closure exactly
			if writeErr != nil {
				_ = rPipe.Close()
				return
			}
			s.inhibit <- rPipe
		default:
			_, _ = conn.Write(encodeMockErrorReply(respSerial, msg.serial, "org.freedesktop.DBus.Error.UnknownMethod"))
		}
	}
}

func readCRLF(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}

func readMockDBusMessage(r io.Reader) (dbusMessage, error) {
	prefix := make([]byte, 16)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return dbusMessage{}, err
	}
	var order binary.ByteOrder = binary.LittleEndian
	if prefix[0] == 'B' {
		order = binary.BigEndian
	}
	bodyLen := order.Uint32(prefix[4:8])
	serial := order.Uint32(prefix[8:12])
	fieldsLen := order.Uint32(prefix[12:16])
	headerTotal := align8(16 + int(fieldsLen))
	rest := make([]byte, headerTotal-16)
	if _, err := io.ReadFull(r, rest); err != nil {
		return dbusMessage{}, err
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return dbusMessage{}, err
	}
	header := append(prefix, rest...)
	msg := dbusMessage{order: order, msgType: prefix[1], serial: serial, body: body}
	if err := parseDBusHeaderFields(header, 16, 16+int(fieldsLen), order, &msg); err != nil {
		return dbusMessage{}, err
	}
	return msg, nil
}

func decodeSingleString(body []byte, order binary.ByteOrder) (string, bool) {
	vals, ok := decodeStrings(body, order, 1)
	if !ok {
		return "", false
	}
	return vals[0], true
}

func decodeStrings(body []byte, order binary.ByteOrder, count int) ([]string, bool) {
	out := make([]string, 0, count)
	pos := 0
	for range count {
		pos = align4(pos)
		if pos+4 > len(body) {
			return nil, false
		}
		n := int(order.Uint32(body[pos : pos+4]))
		pos += 4
		if pos+n+1 > len(body) || body[pos+n] != 0 {
			return nil, false
		}
		out = append(out, string(body[pos:pos+n]))
		pos += n + 1
	}
	return out, true
}

func encodeMockReply(msgType byte, serial, replySerial uint32, errName, sig string, unixFDs uint32, body []byte) []byte {
	msg := make([]byte, 16, 128+len(body))
	msg[0] = 'l'
	msg[1] = msgType
	msg[2] = 0
	msg[3] = 1
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(msg[8:12], serial)

	msg = appendPad(msg, 8)
	msg = append(msg, dbusFieldReplySerial, 1, 'u', 0)
	msg = binary.LittleEndian.AppendUint32(msg, replySerial)

	if errName != "" {
		msg = appendPad(msg, 8)
		msg = append(msg, dbusFieldErrorName, 1, 's', 0)
		msg = binary.LittleEndian.AppendUint32(msg, uint32(len(errName)))
		msg = append(msg, errName...)
		msg = append(msg, 0)
	}
	if sig != "" {
		msg = appendPad(msg, 8)
		msg = append(msg, dbusFieldSignature, 1, 'g', 0, byte(len(sig)))
		msg = append(msg, sig...)
		msg = append(msg, 0)
	}
	if unixFDs > 0 {
		msg = appendPad(msg, 8)
		msg = append(msg, dbusFieldUnixFDs, 1, 'u', 0)
		msg = binary.LittleEndian.AppendUint32(msg, unixFDs)
	}

	binary.LittleEndian.PutUint32(msg[12:16], uint32(len(msg)-16))
	msg = appendPad(msg, 8)
	msg = append(msg, body...)
	return msg
}

func encodeMockEmptyReply(serial, replySerial uint32) []byte {
	return encodeMockReply(dbusTypeMethodReturn, serial, replySerial, "", "", 0, nil)
}

func encodeMockStringReply(serial, replySerial uint32, val string) []byte {
	body := binary.LittleEndian.AppendUint32(nil, uint32(len(val)))
	body = append(body, val...)
	body = append(body, 0)
	return encodeMockReply(dbusTypeMethodReturn, serial, replySerial, "", "s", 0, body)
}

func encodeMockErrorReply(serial, replySerial uint32, errName string) []byte {
	return encodeMockReply(dbusTypeError, serial, replySerial, errName, "", 0, nil)
}

func encodeMockInhibitReply(serial, replySerial, fdIndex uint32) []byte {
	body := binary.LittleEndian.AppendUint32(nil, fdIndex)
	return encodeMockReply(dbusTypeMethodReturn, serial, replySerial, "", "h", 1, body)
}

func encodeMockNameAcquired(serial uint32, name string) []byte {
	body := binary.LittleEndian.AppendUint32(nil, uint32(len(name)))
	body = append(body, name...)
	body = append(body, 0)
	msg := make([]byte, 16, 128+len(body))
	msg[0] = 'l'
	msg[1] = dbusTypeSignal
	msg[3] = 1
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(msg[8:12], serial)
	appendStr := func(code, typ byte, val string) {
		msg = appendPad(msg, 8)
		msg = append(msg, code, 1, typ, 0)
		msg = binary.LittleEndian.AppendUint32(msg, uint32(len(val)))
		msg = append(msg, val...)
		msg = append(msg, 0)
	}
	appendStr(dbusFieldPath, 'o', "/org/freedesktop/DBus")
	appendStr(dbusFieldInterface, 's', "org.freedesktop.DBus")
	appendStr(dbusFieldMember, 's', "NameAcquired")
	appendStr(dbusFieldSender, 's', "org.freedesktop.DBus")
	msg = appendPad(msg, 8)
	msg = append(msg, dbusFieldSignature, 1, 'g', 0, 1, 's', 0)
	binary.LittleEndian.PutUint32(msg[12:16], uint32(len(msg)-16))
	msg = appendPad(msg, 8)
	return append(msg, body...)
}

func encodeMockPrepareForSleep(goingToSleep bool) []byte {
	var v uint32
	if goingToSleep {
		v = 1
	}
	body := binary.LittleEndian.AppendUint32(nil, v)
	msg := make([]byte, 16, 160)
	msg[0] = 'l'
	msg[1] = dbusTypeSignal
	msg[3] = 1
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(msg[8:12], 77)
	appendStr := func(code, typ byte, val string) {
		msg = appendPad(msg, 8)
		msg = append(msg, code, 1, typ, 0)
		msg = binary.LittleEndian.AppendUint32(msg, uint32(len(val)))
		msg = append(msg, val...)
		msg = append(msg, 0)
	}
	appendStr(dbusFieldPath, 'o', logindPath)
	appendStr(dbusFieldInterface, 's', logindInterface)
	appendStr(dbusFieldMember, 's', "PrepareForSleep")
	// Mirror real dbus-daemon: sender on wire is the owner's unique name.
	appendStr(dbusFieldSender, 's', ":1.4")
	msg = appendPad(msg, 8)
	msg = append(msg, dbusFieldSignature, 1, 'g', 0, 1, 'b', 0)
	binary.LittleEndian.PutUint32(msg[12:16], uint32(len(msg)-16))
	msg = appendPad(msg, 8)
	return append(msg, body...)
}

func waitPipeEOF(r *os.File, timeout time.Duration) bool {
	done := make(chan bool, 1)
	go func() {
		var b [1]byte
		_, err := r.Read(b[:])
		done <- errors.Is(err, io.EOF)
	}()
	select {
	case eof := <-done:
		return eof
	case <-time.After(timeout):
		return false
	}
}

func TestPreSleepGuardLinuxMissingAndDenied(t *testing.T) {
	missing := PreSleepGuard{SocketPath: filepath.Join(t.TempDir(), "absent.sock")}
	if missing.Supported() {
		t.Fatal("Supported() returned true for missing bus socket")
	}
	if err := missing.Start(t.Context(), func(context.Context) error { return nil }, nil); !errors.Is(err, ErrPreSleepUnproven) {
		t.Fatalf("Start on missing socket = %v, want ErrPreSleepUnproven", err)
	}

	srv := newMockLogindServer(t)
	srv.denyAfter.Store(0) // deny every Inhibit call
	guard := PreSleepGuard{SocketPath: srv.path}
	if guard.Supported() {
		t.Fatal("Supported() returned true when logind denied Inhibit")
	}
	if err := guard.Start(t.Context(), func(context.Context) error { return nil }, nil); !errors.Is(err, ErrPreSleepUnproven) {
		t.Fatalf("Start on denied Inhibit = %v, want ErrPreSleepUnproven", err)
	}
}

func TestPreSleepGuardLinuxSupportedAndSleepWake(t *testing.T) {
	srv := newMockLogindServer(t)
	guard := PreSleepGuard{SocketPath: srv.path}

	// (b) Supported() succeeds against mock logind and immediately closes the probe FD.
	if !guard.Supported() {
		t.Fatal("Supported() returned false against healthy mock logind")
	}
	select {
	case probePipe := <-srv.inhibit:
		if !waitPipeEOF(probePipe, 2*time.Second) {
			t.Fatal("Supported() leaked probe inhibitor FD")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Supported() did not invoke Inhibit")
	}

	// (c) PrepareForSleep(true) holds the SCM_RIGHTS FD open until onPreSleep returns,
	// then closes it immediately after.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	preSleepEntered := make(chan struct{}, 2)
	preSleepRelease := make(chan struct{})
	wakeCalled := make(chan struct{}, 2)

	if err := guard.Start(ctx, func(context.Context) error {
		preSleepEntered <- struct{}{}
		<-preSleepRelease
		return nil
	}, func() {
		wakeCalled <- struct{}{}
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if srv.matchCnt.Load() == 0 {
		t.Fatal("Start did not register PrepareForSleep match rule")
	}

	var firstPipe *os.File
	select {
	case firstPipe = <-srv.inhibit:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not acquire delay inhibitor FD")
	}

	pipeClosed := make(chan bool, 1)
	go func() {
		var b [1]byte
		_, err := firstPipe.Read(b[:])
		pipeClosed <- errors.Is(err, io.EOF)
	}()

	if err := srv.sendPrepareForSleep(true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-preSleepEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("onPreSleep was not invoked on PrepareForSleep(true)")
	}
	// While onPreSleep is still blocked, the inhibitor pipe MUST remain open!
	select {
	case <-pipeClosed:
		t.Fatal("inhibitor FD closed BEFORE onPreSleep completed")
	case <-time.After(80 * time.Millisecond):
	}
	// Release onPreSleep -> inhibitor FD must close immediately after.
	close(preSleepRelease)
	select {
	case eof := <-pipeClosed:
		if !eof {
			t.Fatal("expected clean EOF on inhibitor FD close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inhibitor FD remained open after onPreSleep completed")
	}

	// (d) PrepareForSleep(false) re-acquires a fresh lock FD and invokes onWake().
	if err := srv.sendPrepareForSleep(false); err != nil {
		t.Fatal(err)
	}
	var secondPipe *os.File
	select {
	case secondPipe = <-srv.inhibit:
	case <-time.After(2 * time.Second):
		t.Fatal("PrepareForSleep(false) did not re-acquire delay inhibitor FD")
	}
	select {
	case <-wakeCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("PrepareForSleep(false) did not invoke onWake")
	}

	// Normal cancellation closes the held FD without triggering onPreSleep.
	cancel()
	if !waitPipeEOF(secondPipe, 2*time.Second) {
		t.Fatal("context cancel did not close re-acquired inhibitor FD")
	}
	select {
	case <-preSleepEntered:
		t.Fatal("normal context cancellation must not trigger onPreSleep")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestPreSleepGuardLinuxWakeReacquireFailureFailsClosed(t *testing.T) {
	srv := newMockLogindServer(t)
	srv.denyAfter.Store(1) // allow initial Start inhibit, deny re-acquire on wake
	guard := PreSleepGuard{SocketPath: srv.path}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var preSleepCalls atomic.Int32
	preSleepDone := make(chan int32, 4)
	wakeCalled := make(chan struct{}, 1)

	if err := guard.Start(ctx, func(context.Context) error {
		preSleepDone <- preSleepCalls.Add(1)
		return nil
	}, func() {
		wakeCalled <- struct{}{}
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	firstPipe := <-srv.inhibit

	if err := srv.sendPrepareForSleep(true); err != nil {
		t.Fatal(err)
	}
	if got := <-preSleepDone; got != 1 {
		t.Fatalf("expected first preSleep call, got %d", got)
	}
	if !waitPipeEOF(firstPipe, 2*time.Second) {
		t.Fatal("first inhibitor FD did not close")
	}

	// Wake triggers re-acquire which is denied -> must fail closed via onPreSleep
	// and must NOT invoke onWake.
	if err := srv.sendPrepareForSleep(false); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-preSleepDone:
		if got != 2 {
			t.Fatalf("expected fail-closed preSleep call #2, got %d", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("failed wake re-acquire did not trigger fail-closed onPreSleep")
	}
	select {
	case <-wakeCalled:
		t.Fatal("onWake must not run when delay lock re-acquisition fails")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestPreSleepGuardLinuxAbruptDisconnectFailsClosed(t *testing.T) {
	srv := newMockLogindServer(t)
	guard := PreSleepGuard{SocketPath: srv.path}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	preSleepCh := make(chan struct{}, 1)
	if err := guard.Start(ctx, func(context.Context) error {
		preSleepCh <- struct{}{}
		return nil
	}, nil); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	heldPipe := <-srv.inhibit

	// Abruptly sever the D-Bus connection while running.
	srv.closeAllClients()

	if !waitPipeEOF(heldPipe, 2*time.Second) {
		t.Fatal("abrupt D-Bus disconnect did not close held inhibitor FD")
	}
	select {
	case <-preSleepCh:
	case <-time.After(2 * time.Second):
		t.Fatal("abrupt D-Bus disconnect did not trigger fail-closed onPreSleep")
	}
}
