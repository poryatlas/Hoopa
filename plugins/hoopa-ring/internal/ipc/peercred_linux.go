package ipc

import (
	"crypto/sha256"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const continuousClock = unix.CLOCK_BOOTTIME

func credentials(fd int, pid, uid uint32) bool {
	c, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	return err == nil && uint32(c.Pid) == pid && c.Uid == uid
}
func startToken(pid, uid uint32) ([32]byte, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return [32]byte{}, err
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil {
		return [32]byte{}, err
	}
	line := string(raw)
	end := strings.LastIndex(line, ") ")
	if end < 0 || !strings.HasPrefix(line, strconv.Itoa(int(pid))+" (") {
		return [32]byte{}, badBootstrap
	}
	fields := strings.Fields(line[end+2:])
	if len(fields) < 20 {
		return [32]byte{}, badBootstrap
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(tuple("linux", strings.TrimSpace(string(boot)), pid, uid, ticks)), nil
}
