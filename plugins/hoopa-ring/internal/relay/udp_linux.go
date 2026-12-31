//go:build linux

package relay

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
)

// /proc/self/net is namespace-wide. A port match by itself proves nothing
// about the owner. Require every socket in the group to be in our fd table,
// including all SO_REUSEPORT siblings and both address families.
func udpSockets(port uint16) (map[socketID]bool, error) {
	group := map[socketID]bool{}
	for _, name := range []string{"udp", "udp6"} {
		if err := readUDP("/proc/self/net/"+name, port, group); err != nil {
			return nil, err
		}
	}
	if len(group) == 0 {
		return group, nil
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		link, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		id := socketID{key: link}
		if _, ok := group[id]; ok {
			group[id] = true
		}
	}
	for _, owned := range group {
		if !owned {
			return nil, ErrUnavailable
		}
	}
	return group, nil
}

func readUDP(path string, port uint16, group map[socketID]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	if !s.Scan() || !strings.Contains(s.Text(), "local_address") {
		return ErrUnavailable
	}
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 10 {
			return ErrUnavailable
		}
		addr, p, ok := strings.Cut(fields[1], ":")
		number, err := strconv.ParseUint(p, 16, 16)
		if !ok || len(addr) != 8 && len(addr) != 32 || err != nil {
			return ErrUnavailable
		}
		if uint16(number) != port {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			return ErrUnavailable
		}
		group[socketID{key: "socket:[" + fields[9] + "]"}] = false
	}
	return s.Err()
}
