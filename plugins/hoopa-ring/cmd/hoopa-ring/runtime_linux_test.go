package main

import (
	"bytes"
	"crypto/sha256"
	"os"
	"strconv"
	"strings"
	"testing"
)

func parentToken(t *testing.T, pid, uid uint32) [32]byte {
	t.Helper()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	ticks, err := strconv.ParseUint(strings.Fields(string(stat[bytes.LastIndex(stat, []byte(") "))+2:]))[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(testTuple("linux", strings.TrimSpace(string(boot)), pid, uid, ticks))
}
