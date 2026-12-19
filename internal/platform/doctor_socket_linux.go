package platform

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// SocketPair identifies both ends of a single established loopback connection.
// Keep it local to the observation. Neither inode belongs in a public report.
type SocketPair struct{ Child, Core string }

type DoctorSockets struct {
	child, core     ProcessIdentity
	childFD, coreFD int
	listener        netip.AddrPort
	namespace       os.FileInfo
}

// PinDoctorSockets pins the direct child and recorded core for this observation.
// The child may exec another program without changing its process identity.
func PinDoctorSockets(pid int, core ProcessIdentity, listener netip.AddrPort) (*DoctorSockets, error) {
	if !loopbackEndpoint(listener) || pid == core.PID || core.UID != os.Geteuid() {
		return nil, ErrProcessIdentity
	}
	ns, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return nil, err
	}
	p := &DoctorSockets{core: core, listener: listener, namespace: ns}
	p.child.PID, p.child.UID, p.child.BootID = pid, core.UID, core.BootID
	p.child.Starttime, err = ProcessStarttime(pid)
	if err != nil {
		return nil, err
	}
	p.childFD, err = OpenProcessPidfd(p.child)
	if err != nil {
		return nil, err
	}
	p.coreFD, err = OpenVerifiedPidfd(p.core)
	if err != nil {
		unix.Close(p.childFD)
		return nil, err
	}
	if err := p.check(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}
func (p *DoctorSockets) Close() {
	unix.Close(p.childFD)
	unix.Close(p.coreFD)
}

func (p *DoctorSockets) checkCore() error {
	ns, err := os.Stat(procPath(p.core.PID, "ns/net"))
	if err != nil || !os.SameFile(ns, p.namespace) {
		return fmt.Errorf("namespace: %w: %v", ErrProcessIdentity, err)
	}
	return verifyExecutable(p.coreFD, p.core)
}

var errChildDisappeared = fmt.Errorf("lost diagnostic child: %w", ErrProcessIdentity)

func (p *DoctorSockets) ownerError(pid int, err error) error {
	if pid == p.child.PID && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH)) {
		return errChildDisappeared
	}
	return err
}

func (p *DoctorSockets) check() error {
	if err := p.checkCore(); err != nil {
		return err
	}
	ns, err := os.Stat(procPath(p.child.PID, "ns/net"))
	if err != nil {
		return p.ownerError(p.child.PID, err)
	}
	if !os.SameFile(ns, p.namespace) {
		return ErrProcessIdentity
	}
	return p.ownerError(p.child.PID, verifyProcessUID(p.childFD, p.child))
}

// Capture reads our network namespace once per address family. It then joins
// the two inodes to the pinned descriptor tables, ignoring other clients.
// io.EOF ends observation without completing the current sample.
func (p *DoctorSockets) Capture(ctx context.Context) (map[netip.AddrPort]SocketPair, error) {
	rows, err := p.capture(ctx)
	if err != errChildDisappeared {
		return rows, err
	}
	// Linux can release the child's /proc entries before its pidfd becomes
	// readable, and before waitid has cancelled the observer. Only a confirmed
	// exit can explain missing child evidence. Never retry a trust failure.
	grace, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if PollPidfd(grace, p.childFD) != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := p.checkCore(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

func (p *DoctorSockets) capture(ctx context.Context) (map[netip.AddrPort]SocketPair, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	rows := map[netip.AddrPort]SocketPair{}
	for _, table := range []string{"tcp", "tcp6"} {
		if table == "tcp" && p.listener.Addr().Is6() {
			continue
		}
		err := p.readTable(ctx, "/proc/net/"+table, rows)
		if err != nil && !(table == "tcp6" && p.listener.Addr().Is4() && errors.Is(err, fs.ErrNotExist)) {
			return nil, err
		}
	}
	owned := map[string]int{}
	for source, pair := range rows {
		if pair.Child == "" || pair.Core == "" {
			delete(rows, source)
			continue
		}
		owned[pair.Child] = p.child.PID
	}
	child, err := processSockets(ctx, p.child.PID, owned)
	if err != nil {
		return nil, p.ownerError(p.child.PID, err)
	}
	owned = map[string]int{}
	for source, pair := range rows {
		if !child[pair.Child] {
			delete(rows, source)
			continue
		}
		owned[pair.Child], owned[pair.Core] = p.child.PID, p.core.PID
	}
	if len(rows) > 0 {
		if err := p.verifyOwners(ctx, owned); err != nil {
			return nil, err
		}
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	return rows, ctx.Err()
}

func (p *DoctorSockets) readTable(ctx context.Context, path string, rows map[netip.AddrPort]SocketPair) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	if !scan.Scan() {
		return fmt.Errorf("empty TCP table: %w", ErrProcessIdentity)
	}
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields := strings.Fields(scan.Text())
		if len(fields) >= 4 && fields[3] != tcpEstablished {
			continue
		}
		if len(fields) < 10 {
			return fmt.Errorf("short TCP row: %w", ErrProcessIdentity)
		}
		if fields[3] != tcpEstablished || fields[9] == "0" {
			continue
		}
		local, err := parseTCPEndpoint(fields[1])
		if err != nil {
			return err
		}
		remote, err := parseTCPEndpoint(fields[2])
		if err != nil {
			return err
		}
		if local != p.listener && remote != p.listener {
			continue
		}
		source := local
		if local == p.listener {
			source = remote
		}
		if !loopbackEndpoint(source) {
			continue
		}
		pair := rows[source]
		inode := &pair.Child
		if local == p.listener {
			inode = &pair.Core
		}
		// Concurrent TCP churn can repeat an identical seq_file row.
		// Only a second distinct inode conflicts with the first.
		if *inode != "" && *inode != fields[9] {
			return fmt.Errorf("duplicate endpoint: %w", ErrProcessIdentity)
		}
		*inode = fields[9]
		rows[source] = pair
	}
	return scan.Err()
}

func processSockets(ctx context.Context, pid int, needed map[string]int) (map[string]bool, error) {
	found := make(map[string]bool)
	if len(needed) == 0 {
		return found, nil
	}
	dir := procPath(pid, "fd")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, fd := range fds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target, err := os.Readlink(dir + "/" + fd.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if s, ok := strings.CutPrefix(target, "socket:["); ok {
			inode := strings.TrimSuffix(s, "]")
			if needed[inode] != 0 {
				found[inode] = true
			}
		}
	}
	return found, nil
}

// A shared descriptor may have been inherited by another process. Never use
// a process name, or a best-effort owner lookup, as attribution evidence.
func (p *DoctorSockets) verifyOwners(ctx context.Context, needed map[string]int) error {
	// The per-namespace TCP table has one inode shared by all members.
	// Unlike a namespace symlink its metadata is visible even across
	// user-namespace boundaries, so unrelated namespaces can be excluded.
	table, err := os.Stat("/proc/self/net/tcp")
	if err != nil {
		return err
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		var st unix.Stat_t
		if err := unix.Stat(procPath(pid, "."), &st); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		if int(st.Uid) != p.core.UID {
			continue
		}
		found, err := p.checkOwner(ctx, pid, table, needed)
		if err != nil {
			return p.ownerError(pid, err)
		}
		for inode := range found {
			if needed[inode] != pid {
				return fmt.Errorf("shared socket: %w", ErrProcessIdentity)
			}
		}
	}
	// Re-read the required descriptor tables, including the reverse socket.
	for _, pid := range []int{p.core.PID, p.child.PID} {
		found, err := processSockets(ctx, pid, needed)
		if err != nil {
			return p.ownerError(pid, err)
		}
		for inode, owner := range needed {
			if owner == pid && !found[inode] {
				if pid == p.child.PID {
					return errChildDisappeared
				}
				return fmt.Errorf("lost owner: %w", ErrProcessIdentity)
			}
		}
	}
	return ctx.Err()
}

// Linux can deny access to /proc/<pid>/fd transiently while a concurrent
// exec is installing a new file table. Recheck the namespace and descriptor
// table after that transition. A persistent permission gap fails closed.
func (p *DoctorSockets) checkOwner(ctx context.Context, pid int, table os.FileInfo, needed map[string]int) (map[string]bool, error) {
	for attempt := 0; ; attempt++ {
		ns, err := os.Stat(procPath(pid, "net/tcp"))
		if err == nil {
			if !os.SameFile(ns, table) {
				return nil, nil
			}
			var found map[string]bool
			found, err = processSockets(ctx, pid, needed)
			if err == nil {
				return found, nil
			}
		}
		if pid == p.child.PID || pid == p.core.PID {
			return nil, err
		}
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return nil, nil
		}
		if !errors.Is(err, fs.ErrPermission) || attempt >= 3 {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
}
