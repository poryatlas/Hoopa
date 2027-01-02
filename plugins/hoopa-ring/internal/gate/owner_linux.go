//go:build linux

package gate

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

type linuxTCPEntry struct {
	local, remote netip.AddrPort
	state         string
	uid           uint32
	inode         uint64
}

// Read the kernel listening socket and, after dial, the accepted tuple.
func loopbackOwnerSnapshot(ctx context.Context, target netip.AddrPort, conn net.Conn) (string, error) {
	if ctx.Err() != nil || !target.IsValid() || target.Port() == 0 {
		return "", ErrTarget
	}
	addr := target.Addr()
	if addr != netip.MustParseAddr("127.0.0.1") && addr != netip.MustParseAddr("::1") {
		return "", ErrTarget
	}
	listeners, err := findLinuxListeners(target)
	if err != nil || len(listeners) == 0 {
		return "", ErrTarget
	}
	uid := listeners[0].uid
	inodes := make([]uint64, 0, len(listeners))
	for _, e := range listeners {
		if e.uid != uid || e.inode == 0 {
			return "", ErrTarget
		}
		inodes = append(inodes, e.inode)
	}
	slices.Sort(inodes)
	inodes = slices.Compact(inodes)

	var pidSet map[int]string
	var procIDs []string
	if uid == uint32(os.Geteuid()) {
		pidSet, err = findInodeOwners(inodes)
		if err != nil || len(pidSet) == 0 {
			return "", ErrTarget
		}
		for _, tok := range pidSet {
			procIDs = append(procIDs, tok)
		}
		slices.Sort(procIDs)
		procIDs = slices.Compact(procIDs)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "v1:linux:uid=%d", uid)
	if len(procIDs) > 0 {
		b.WriteString(":procs=")
		b.WriteString(strings.Join(procIDs, ","))
	}
	b.WriteString(":inodes=")
	for i, ino := range inodes {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatUint(ino, 10))
	}
	if conn != nil {
		err := verifyLinuxAccepted(target, conn, uid, pidSet, ctx.Value(proofRequired{}) == true)
		if err != nil && err != errAcceptPending {
			return "", ErrTarget
		}
		return b.String(), err
	}
	return b.String(), nil
}

func findLinuxListeners(target netip.AddrPort) ([]linuxTCPEntry, error) {
	var exact, wildcard []linuxTCPEntry
	paths := []string{"/proc/self/net/tcp6"}
	if target.Addr().Is4() {
		paths = []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"}
	}
	for _, path := range paths {
		entries, err := readLinuxTCP(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(path, "tcp6") && target.Addr().Is4() {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if e.state != "0A" || e.local.Port() != target.Port() {
				continue
			}
			ip := e.local.Addr().Unmap()
			if ip == target.Addr() {
				exact = append(exact, e)
			} else if ip.IsUnspecified() && (ip.Is4() == target.Addr().Is4() || target.Addr().Is4() && ip.Is6()) {
				wildcard = append(wildcard, e)
			}
		}
	}
	if len(exact) > 0 {
		return exact, nil
	}
	return wildcard, nil
}

func verifyLinuxAccepted(target netip.AddrPort, conn net.Conn, wantUID uint32, listenerPIDs map[int]string, strict bool) error {
	localAP, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil || !localAP.IsValid() || localAP.Port() == 0 {
		return ErrTarget
	}
	remoteAP, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil || remoteAP.Addr().Unmap() != target.Addr() || remoteAP.Port() != target.Port() {
		return ErrTarget
	}
	localIP := localAP.Addr().Unmap()
	if localIP != target.Addr() {
		return ErrTarget
	}

	paths := []string{"/proc/self/net/tcp6"}
	if target.Addr().Is4() {
		paths = []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"}
	}
	var matched []linuxTCPEntry
	for _, path := range paths {
		entries, err := readLinuxTCP(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(path, "tcp6") && target.Addr().Is4() {
				continue
			}
			return ErrTarget
		}
		for _, e := range entries {
			if e.state != "01" && e.state != "08" {
				continue
			}
			if e.local.Addr().Unmap() == target.Addr() && e.local.Port() == target.Port() &&
				e.remote.Addr().Unmap() == localIP && e.remote.Port() == localAP.Port() {
				matched = append(matched, e)
			}
		}
	}
	if len(matched) == 0 {
		return ErrTarget
	}
	for _, m := range matched {
		if m.uid != wantUID || strict && len(listenerPIDs) != 1 {
			return ErrTarget
		}
		if strict && m.inode == 0 {
			if len(matched) == 1 {
				return errAcceptPending
			}
			return ErrTarget
		}
		if m.inode != 0 && len(listenerPIDs) > 0 {
			if !pidHoldsInode(listenerPIDs, m.inode) {
				return ErrTarget
			}
		}
	}
	return nil
}

func readLinuxTCP(path string) ([]linuxTCPEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	if !s.Scan() || !strings.Contains(s.Text(), "local_address") {
		return nil, ErrTarget
	}
	var out []linuxTCPEntry
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 10 {
			continue
		}
		local, ok := parseProcAddrPort(fields[1])
		if !ok {
			continue
		}
		remote, ok := parseProcAddrPort(fields[2])
		if !ok {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil {
			continue
		}
		out = append(out, linuxTCPEntry{
			local:  local,
			remote: remote,
			state:  fields[3],
			uid:    uint32(uid),
			inode:  inode,
		})
	}
	return out, s.Err()
}

func parseProcAddrPort(s string) (netip.AddrPort, bool) {
	hexIP, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	switch len(hexIP) {
	case 8:
		v, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrPortFrom(netip.AddrFrom4(b), uint16(port)), true
	case 32:
		var b [16]byte
		for i := range 4 {
			v, err := strconv.ParseUint(hexIP[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return netip.AddrPort{}, false
			}
			binary.NativeEndian.PutUint32(b[i*4:], uint32(v))
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b), uint16(port)), true
	default:
		return netip.AddrPort{}, false
	}
}

func findInodeOwners(inodes []uint64) (map[int]string, error) {
	want := make(map[string]bool, len(inodes))
	for _, ino := range inodes {
		want["socket:["+strconv.FormatUint(ino, 10)+"]"] = true
	}
	found := make(map[string]bool, len(inodes))
	owners := make(map[int]string)
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for _, entry := range procs {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fds, err := os.ReadDir("/proc/" + entry.Name() + "/fd")
		if err != nil {
			continue
		}
		matched := false
		for _, fd := range fds {
			link, err := os.Readlink("/proc/" + entry.Name() + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			if want[link] {
				found[link] = true
				matched = true
			}
		}
		if matched {
			tok, err := procStartToken(pid)
			if err != nil {
				return nil, err
			}
			owners[pid] = tok
		}
	}
	if len(found) != len(want) {
		return nil, ErrTarget
	}
	return owners, nil
}

func pidHoldsInode(pids map[int]string, inode uint64) bool {
	target := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	for pid := range pids {
		dir := "/proc/" + strconv.Itoa(pid) + "/fd"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if link, err := os.Readlink(dir + "/" + fd.Name()); err == nil && link == target {
				return true
			}
		}
	}
	return false
}

func procStartToken(pid int) (string, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", err
	}
	line := string(raw)
	end := strings.LastIndex(line, ") ")
	if end < 0 || !strings.HasPrefix(line, strconv.Itoa(pid)+" (") {
		return "", ErrTarget
	}
	fields := strings.Fields(line[end+2:])
	if len(fields) < 20 {
		return "", ErrTarget
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(pid) + "@" + strconv.FormatUint(ticks, 10), nil
}

const processSeparator = ":procs="

func targetProgram(owner string) (string, string, error) {
	pid, start, err := processID(owner, "v1:linux:uid=")
	if err != nil {
		return "", "", err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(boot) == 0 {
		return "", "", ErrTarget
	}
	exe := "/proc/" + strconv.Itoa(pid) + "/exe"
	path, err := os.Readlink(exe)
	if err != nil || strings.HasSuffix(path, " (deleted)") {
		return "", "", ErrTarget
	}
	curr, err := os.Stat(exe)
	if err != nil {
		return "", "", ErrTarget
	}
	file, err := os.Stat(path)
	if err != nil || !sameFile(curr, file) {
		return "", "", ErrTarget
	}
	if token, err := procStartToken(pid); err != nil || token != strconv.Itoa(pid)+"@"+start {
		return "", "", ErrTarget
	}
	return path, strings.TrimSpace(string(boot)), nil
}
