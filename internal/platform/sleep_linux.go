package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const suspendClock = unix.CLOCK_BOOTTIME

// WakeSequence reads the kernel's completed suspend count. Unlike a Relay
// inhibitor this requires neither logind nor permission to delay suspend.
// Missing sysfs support is absence of evidence, never a synthetic wake.
func WakeSequence() (uint64, error) {
	b, err := os.ReadFile("/sys/power/suspend_stats/success")
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

const (
	defaultSystemBusSocket = "/run/dbus/system_bus_socket"

	dbusTypeMethodCall   = 1
	dbusTypeMethodReturn = 2
	dbusTypeError        = 3
	dbusTypeSignal       = 4

	dbusFieldPath        = 1
	dbusFieldInterface   = 2
	dbusFieldMember      = 3
	dbusFieldErrorName   = 4
	dbusFieldReplySerial = 5
	dbusFieldDestination = 6
	dbusFieldSender      = 7
	dbusFieldSignature   = 8
	dbusFieldUnixFDs     = 9

	logindDestination   = "org.freedesktop.login1"
	logindPath          = "/org/freedesktop/login1"
	logindInterface     = "org.freedesktop.login1.Manager"
	logindMatchRule     = "type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='PrepareForSleep',path='/org/freedesktop/login1'"
	logindInhibitWhat   = "sleep"
	logindInhibitWho    = "hoopa"
	logindInhibitWhy    = "Revoke Hoopa Ring Peer Relay before suspend"
	logindInhibitMode   = "delay"
	dbusSetupTimeout    = 3 * time.Second
	dbusProbeTimeout    = 1500 * time.Millisecond
	dbusPreSleepTimeout = 5 * time.Second
	dbusMaxLineBytes    = 1024
	dbusMaxHeaderFields = 64 * 1024
	dbusMaxBodyBytes    = 256 * 1024
)

func (g PreSleepGuard) socketPath() string {
	if g.SocketPath != "" {
		return g.SocketPath
	}
	return defaultSystemBusSocket
}

// Supported probes whether the Linux system D-Bus socket is reachable and
// systemd-logind grants a "sleep" delay inhibitor lock, immediately closing
// the probe descriptor. Any failure returns false (fail-closed).
func (g PreSleepGuard) Supported() bool {
	ctx, cancel := context.WithTimeout(context.Background(), dbusProbeTimeout)
	defer cancel()
	dc, err := dialDBus(ctx, g.socketPath())
	if err != nil {
		return false
	}
	defer dc.close()
	fd, err := dc.inhibit(false)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

// Start registers the systemd-logind PrepareForSleep match rule and acquires a
// delay inhibitor FD before returning. While active, PrepareForSleep(true)
// invokes onPreSleep and releases the inhibitor FD only after onPreSleep
// returns; PrepareForSleep(false) re-acquires a fresh lock and invokes onWake;
// unexpected D-Bus loss closes any held FD and triggers fail-closed onPreSleep.
func (g PreSleepGuard) Start(ctx context.Context, onPreSleep func(context.Context) error, onWake func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	setupCtx, setupCancel := context.WithTimeout(ctx, dbusSetupTimeout)
	dc, err := dialDBus(setupCtx, g.socketPath())
	if err != nil {
		setupCancel()
		return fmt.Errorf("%w: %v", ErrPreSleepUnproven, err)
	}
	if err := dc.addMatch(logindMatchRule); err != nil {
		setupCancel()
		dc.close()
		return fmt.Errorf("%w: %v", ErrPreSleepUnproven, err)
	}
	inhibitFD, err := dc.inhibit(true)
	setupCancel()
	if err != nil {
		dc.close()
		return fmt.Errorf("%w: %v", ErrPreSleepUnproven, err)
	}
	if err := dc.conn.SetDeadline(time.Time{}); err != nil {
		_ = unix.Close(inhibitFD)
		dc.close()
		return fmt.Errorf("%w: %v", ErrPreSleepUnproven, err)
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// Only close the D-Bus socket; inhibitFD stays owned exclusively by
			// runLogindMonitor so an in-flight onPreSleep holds the sleep lock
			// until revocation returns.
			_ = dc.conn.Close()
		case <-done:
		}
	}()
	go func() {
		_ = runLogindMonitor(ctx, dc, inhibitFD, onPreSleep, onWake, done)
	}()
	return nil
}

func runLogindMonitor(
	ctx context.Context,
	dc *dbusConn,
	inhibitFD int,
	onPreSleep func(context.Context) error,
	onWake func(),
	done chan struct{},
) error {
	defer close(done)
	defer dc.close()

	closeInhibit := func() {
		if inhibitFD >= 0 {
			_ = unix.Close(inhibitFD)
			inhibitFD = -1
		}
	}
	defer closeInhibit()

	invokePreSleep := func() {
		if onPreSleep == nil {
			return
		}
		preCtx, cancel := context.WithTimeout(context.Background(), dbusPreSleepTimeout)
		defer cancel()
		_ = onPreSleep(preCtx)
	}

	for {
		msg, err := dc.nextMessage()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			closeInhibit()
			dc.close()
			invokePreSleep()
			return err
		}
		msg.closeFDs()

		goingToSleep, ok := parsePrepareForSleep(msg)
		if !ok {
			continue
		}
		if goingToSleep {
			// Hold inhibitFD open throughout onPreSleep so systemd-logind blocks
			// suspend until 3-way Peer Relay revocation completes.
			invokePreSleep()
			closeInhibit()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}

		// Wake notification: re-acquire a fresh delay inhibitor lock before
		// signaling onWake. If re-acquisition fails, fail closed immediately.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		closeInhibit()
		_ = dc.conn.SetDeadline(time.Now().Add(dbusSetupTimeout))
		newFD, err := dc.inhibit(true)
		_ = dc.conn.SetDeadline(time.Time{})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			closeInhibit()
			dc.close()
			invokePreSleep()
			return err
		}
		inhibitFD = newFD
		if onWake != nil {
			onWake()
		}
	}
}

type dbusConn struct {
	conn           *net.UnixConn
	buf            []byte
	fds            []int
	serial         uint32
	pendingSignals []dbusMessage
}

type dbusMessage struct {
	order       binary.ByteOrder
	msgType     byte
	flags       byte
	serial      uint32
	replySerial uint32
	path        string
	iface       string
	member      string
	errorName   string
	destination string
	sender      string
	signature   string
	unixFDs     uint32
	body        []byte
	fds         []int
}

func (m *dbusMessage) closeFDs() {
	for _, fd := range m.fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	m.fds = nil
}

func (c *dbusConn) close() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	for _, fd := range c.fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	c.fds = nil
	for i := range c.pendingSignals {
		c.pendingSignals[i].closeFDs()
	}
	c.pendingSignals = nil
}

func dialDBus(ctx context.Context, socketPath string) (*dbusConn, error) {
	if socketPath == "" {
		return nil, errors.New("empty dbus socket path")
	}
	dialer := &net.Dialer{Timeout: dbusSetupTimeout}
	raw, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	uconn, ok := raw.(*net.UnixConn)
	if !ok {
		_ = raw.Close()
		return nil, errors.New("unexpected non-unix dbus connection")
	}
	dc := &dbusConn{conn: uconn}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(dbusSetupTimeout)
	}
	if err := uconn.SetDeadline(deadline); err != nil {
		dc.close()
		return nil, err
	}
	if err := dc.authenticate(); err != nil {
		dc.close()
		return nil, err
	}
	if err := dc.hello(); err != nil {
		dc.close()
		return nil, err
	}
	return dc, nil
}

func (c *dbusConn) authenticate() error {
	hexUID := hex.EncodeToString([]byte(strconv.Itoa(os.Geteuid())))
	if err := c.writeAll([]byte("\x00AUTH EXTERNAL " + hexUID + "\r\n")); err != nil {
		return err
	}
	line, err := c.readLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK ") {
		return errors.New("dbus EXTERNAL auth rejected")
	}
	if err := c.writeAll([]byte("NEGOTIATE_UNIX_FD\r\n")); err != nil {
		return err
	}
	line, err = c.readLine()
	if err != nil {
		return err
	}
	if line != "AGREE_UNIX_FD" {
		return errors.New("dbus unix fd passing unsupported")
	}
	return c.writeAll([]byte("BEGIN\r\n"))
}

func (c *dbusConn) nextSerial() uint32 {
	c.serial++
	if c.serial == 0 {
		c.serial = 1
	}
	return c.serial
}

func (c *dbusConn) hello() error {
	serial := c.nextSerial()
	wire := encodeDBusMethodCall(serial, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "")
	if err := c.writeAll(wire); err != nil {
		return err
	}
	reply, err := c.waitReply(serial, false)
	if err != nil {
		return err
	}
	reply.closeFDs()
	return nil
}

func (c *dbusConn) addMatch(rule string) error {
	serial := c.nextSerial()
	wire := encodeDBusMethodCall(serial, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", rule)
	if err := c.writeAll(wire); err != nil {
		return err
	}
	reply, err := c.waitReply(serial, false)
	if err != nil {
		return err
	}
	reply.closeFDs()
	return nil
}

func (c *dbusConn) inhibit(queueSignals bool) (int, error) {
	serial := c.nextSerial()
	wire := encodeDBusMethodCall(
		serial,
		logindDestination,
		logindPath,
		logindInterface,
		"Inhibit",
		"ssss",
		logindInhibitWhat,
		logindInhibitWho,
		logindInhibitWhy,
		logindInhibitMode,
	)
	if err := c.writeAll(wire); err != nil {
		return -1, err
	}
	reply, err := c.waitReply(serial, queueSignals)
	if err != nil {
		return -1, err
	}
	if reply.signature != "h" || len(reply.body) != 4 {
		reply.closeFDs()
		return -1, errors.New("dbus Inhibit returned unexpected signature")
	}
	fdIdx := int(reply.order.Uint32(reply.body[0:4]))
	if fdIdx < 0 || fdIdx >= len(reply.fds) || reply.fds[fdIdx] < 0 {
		reply.closeFDs()
		return -1, errors.New("dbus Inhibit missing unix fd")
	}
	fd := reply.fds[fdIdx]
	reply.fds[fdIdx] = -1
	reply.closeFDs()
	return fd, nil
}

func (c *dbusConn) waitReply(replySerial uint32, queueSignals bool) (dbusMessage, error) {
	for {
		msg, err := c.readMessage()
		if err != nil {
			return dbusMessage{}, err
		}
		switch msg.msgType {
		case dbusTypeMethodReturn:
			if msg.replySerial == replySerial {
				return msg, nil
			}
			msg.closeFDs()
		case dbusTypeError:
			if msg.replySerial == replySerial {
				errName := msg.errorName
				msg.closeFDs()
				if errName == "" {
					errName = "dbus_error"
				}
				return dbusMessage{}, errors.New("dbus error: " + errName)
			}
			msg.closeFDs()
		case dbusTypeSignal:
			if queueSignals {
				c.pendingSignals = append(c.pendingSignals, msg)
			} else {
				msg.closeFDs()
			}
		default:
			msg.closeFDs()
		}
	}
}

func (c *dbusConn) nextMessage() (dbusMessage, error) {
	if len(c.pendingSignals) > 0 {
		msg := c.pendingSignals[0]
		c.pendingSignals = c.pendingSignals[1:]
		return msg, nil
	}
	return c.readMessage()
}

func (c *dbusConn) writeAll(p []byte) error {
	for len(p) > 0 {
		n, err := c.conn.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func (c *dbusConn) fill() error {
	var data [4096]byte
	oob := make([]byte, unix.CmsgSpace(16*4))
	n, oobn, flags, err := recvUnixMsg(c.conn, data[:], oob)
	if err != nil {
		return err
	}
	if oobn > 0 {
		cmsgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
		if parseErr != nil {
			return parseErr
		}
		for _, cm := range cmsgs {
			if cm.Header.Level == unix.SOL_SOCKET && cm.Header.Type == unix.SCM_RIGHTS {
				fds, rightsErr := unix.ParseUnixRights(&cm)
				if rightsErr != nil {
					return rightsErr
				}
				for _, fd := range fds {
					unix.CloseOnExec(fd)
					c.fds = append(c.fds, fd)
				}
			}
		}
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return errors.New("dbus control message truncated")
	}
	if n == 0 && oobn == 0 {
		return io.EOF
	}
	c.buf = append(c.buf, data[:n]...)
	return nil
}

func recvUnixMsg(conn *net.UnixConn, buf, oob []byte) (int, int, int, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, 0, err
	}
	var (
		n, oobn, flags int
		recvErr        error
	)
	err = rc.Read(func(fd uintptr) bool {
		n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), buf, oob, unix.MSG_CMSG_CLOEXEC)
		if recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK || recvErr == unix.EINTR {
			return false
		}
		return true
	})
	if err != nil {
		return 0, 0, 0, err
	}
	if recvErr != nil {
		return 0, 0, 0, recvErr
	}
	if n == 0 && oobn == 0 {
		return 0, 0, 0, io.EOF
	}
	return n, oobn, flags, nil
}

func (c *dbusConn) readLine() (string, error) {
	for {
		if idx := bytes.Index(c.buf, []byte("\r\n")); idx >= 0 {
			if idx > dbusMaxLineBytes {
				return "", errors.New("dbus auth line too long")
			}
			line := string(c.buf[:idx])
			c.buf = c.buf[idx+2:]
			return line, nil
		}
		if len(c.buf) > dbusMaxLineBytes {
			return "", errors.New("dbus auth line too long")
		}
		if err := c.fill(); err != nil {
			return "", err
		}
	}
}

func (c *dbusConn) readExact(n int) ([]byte, error) {
	for len(c.buf) < n {
		if err := c.fill(); err != nil {
			return nil, err
		}
	}
	out := make([]byte, n)
	copy(out, c.buf[:n])
	c.buf = c.buf[n:]
	return out, nil
}

func (c *dbusConn) readMessage() (dbusMessage, error) {
	prefix, err := c.readExact(16)
	if err != nil {
		return dbusMessage{}, err
	}
	var order binary.ByteOrder
	switch prefix[0] {
	case 'l':
		order = binary.LittleEndian
	case 'B':
		order = binary.BigEndian
	default:
		return dbusMessage{}, errors.New("invalid dbus endianness")
	}
	if prefix[3] != 1 {
		return dbusMessage{}, errors.New("unsupported dbus protocol version")
	}
	bodyLen := order.Uint32(prefix[4:8])
	serial := order.Uint32(prefix[8:12])
	fieldsLen := order.Uint32(prefix[12:16])
	if fieldsLen > dbusMaxHeaderFields || bodyLen > dbusMaxBodyBytes {
		return dbusMessage{}, errors.New("dbus message exceeds bounds")
	}
	headerTotal := align8(16 + int(fieldsLen))
	restHeader, err := c.readExact(headerTotal - 16)
	if err != nil {
		return dbusMessage{}, err
	}
	body, err := c.readExact(int(bodyLen))
	if err != nil {
		return dbusMessage{}, err
	}
	header := make([]byte, headerTotal)
	copy(header[:16], prefix)
	copy(header[16:], restHeader)

	msg := dbusMessage{
		order:   order,
		msgType: prefix[1],
		flags:   prefix[2],
		serial:  serial,
		body:    body,
	}
	if err := parseDBusHeaderFields(header, 16, 16+int(fieldsLen), order, &msg); err != nil {
		return dbusMessage{}, err
	}
	if msg.unixFDs > 0 {
		want := int(msg.unixFDs)
		if len(c.fds) < want {
			return dbusMessage{}, errors.New("dbus message missing expected unix fds")
		}
		msg.fds = append([]int(nil), c.fds[:want]...)
		c.fds = c.fds[want:]
	}
	return msg, nil
}

func parseDBusHeaderFields(header []byte, start, end int, order binary.ByteOrder, msg *dbusMessage) error {
	pos := start
	for pos < end {
		pos = align8(pos)
		if pos >= end {
			return errors.New("truncated dbus header field")
		}
		code := header[pos]
		pos++
		if pos >= end {
			return errors.New("truncated dbus variant signature")
		}
		sigLen := int(header[pos])
		pos++
		if pos+sigLen+1 > end || header[pos+sigLen] != 0 {
			return errors.New("invalid dbus variant signature")
		}
		sig := string(header[pos : pos+sigLen])
		pos += sigLen + 1

		var strVal string
		var u32Val uint32
		switch sig {
		case "s", "o":
			pos = align4(pos)
			if pos+4 > end {
				return errors.New("truncated dbus string length")
			}
			n := int(order.Uint32(header[pos : pos+4]))
			pos += 4
			if pos+n+1 > end || header[pos+n] != 0 {
				return errors.New("invalid dbus string field")
			}
			strVal = string(header[pos : pos+n])
			pos += n + 1
		case "g":
			if pos >= end {
				return errors.New("truncated dbus signature field")
			}
			n := int(header[pos])
			pos++
			if pos+n+1 > end || header[pos+n] != 0 {
				return errors.New("invalid dbus signature field")
			}
			strVal = string(header[pos : pos+n])
			pos += n + 1
		case "u", "i", "b", "h":
			pos = align4(pos)
			if pos+4 > end {
				return errors.New("truncated dbus uint32 field")
			}
			u32Val = order.Uint32(header[pos : pos+4])
			pos += 4
		case "y":
			if pos+1 > end {
				return errors.New("truncated dbus byte field")
			}
			pos++
		case "n", "q":
			pos = align2(pos)
			if pos+2 > end {
				return errors.New("truncated dbus int16 field")
			}
			pos += 2
		case "x", "t", "d":
			pos = align8(pos)
			if pos+8 > end {
				return errors.New("truncated dbus 64-bit field")
			}
			pos += 8
		default:
			return errors.New("unsupported dbus header variant type")
		}

		switch code {
		case dbusFieldPath:
			msg.path = strVal
		case dbusFieldInterface:
			msg.iface = strVal
		case dbusFieldMember:
			msg.member = strVal
		case dbusFieldErrorName:
			msg.errorName = strVal
		case dbusFieldReplySerial:
			msg.replySerial = u32Val
		case dbusFieldDestination:
			msg.destination = strVal
		case dbusFieldSender:
			msg.sender = strVal
		case dbusFieldSignature:
			msg.signature = strVal
		case dbusFieldUnixFDs:
			msg.unixFDs = u32Val
		}
	}
	return nil
}

func parsePrepareForSleep(msg dbusMessage) (bool, bool) {
	if msg.msgType != dbusTypeSignal ||
		msg.iface != logindInterface ||
		msg.member != "PrepareForSleep" ||
		msg.path != logindPath ||
		msg.signature != "b" ||
		len(msg.body) != 4 {
		return false, false
	}
	v := msg.order.Uint32(msg.body[0:4])
	if v > 1 {
		return false, false
	}
	return v == 1, true
}

func encodeDBusMethodCall(serial uint32, dest, path, iface, member, sig string, stringArgs ...string) []byte {
	var body []byte
	for _, s := range stringArgs {
		body = appendPad(body, 4)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(s)))
		body = append(body, s...)
		body = append(body, 0)
	}

	msg := make([]byte, 16, 128+len(body))
	msg[0] = 'l'
	msg[1] = dbusTypeMethodCall
	msg[2] = 0
	msg[3] = 1
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(msg[8:12], serial)

	appendStringField := func(code byte, typ byte, val string) {
		msg = appendPad(msg, 8)
		msg = append(msg, code, 1, typ, 0)
		msg = binary.LittleEndian.AppendUint32(msg, uint32(len(val)))
		msg = append(msg, val...)
		msg = append(msg, 0)
	}
	appendStringField(dbusFieldPath, 'o', path)
	appendStringField(dbusFieldInterface, 's', iface)
	appendStringField(dbusFieldMember, 's', member)
	appendStringField(dbusFieldDestination, 's', dest)
	if sig != "" {
		msg = appendPad(msg, 8)
		msg = append(msg, dbusFieldSignature, 1, 'g', 0, byte(len(sig)))
		msg = append(msg, sig...)
		msg = append(msg, 0)
	}

	fieldsLen := len(msg) - 16
	binary.LittleEndian.PutUint32(msg[12:16], uint32(fieldsLen))
	msg = appendPad(msg, 8)
	msg = append(msg, body...)
	return msg
}

func align2(n int) int { return (n + 1) &^ 1 }
func align4(n int) int { return (n + 3) &^ 3 }
func align8(n int) int { return (n + 7) &^ 7 }

func appendPad(b []byte, align int) []byte {
	rem := len(b) % align
	if rem == 0 {
		return b
	}
	pad := align - rem
	for range pad {
		b = append(b, 0)
	}
	return b
}
