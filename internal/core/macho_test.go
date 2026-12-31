package core

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestThinMachO(t *testing.T) {
	header := func(cpu macho.Cpu, sub uint32) []byte {
		b := make([]byte, 32)
		for i, n := range []uint32{macho.Magic64, uint32(cpu), sub, uint32(macho.TypeExec)} {
			binary.LittleEndian.PutUint32(b[i*4:], n)
		}
		return b
	}
	arm := header(macho.CpuArm64, 0)
	amd := header(macho.CpuAmd64, 3)
	check := func(t *testing.T, b []byte, arch, digest string, valid bool) {
		t.Helper()
		err := verifyThinMachO(bytes.NewReader(b), int64(len(b)), arch, digest)
		if valid && err != nil || !valid && !errors.Is(err, store.ErrValidation) {
			t.Fatalf("valid=%v: %v", valid, err)
		}
	}
	for arch, b := range map[string][]byte{"arm64": arm, "amd64": amd} {
		t.Run(arch, func(t *testing.T) {
			check(t, b, arch, store.SHA256Hex(b), true)
			for n := 0; n < len(b); n++ {
				check(t, b[:n], arch, store.SHA256Hex(b[:n]), false)
			}
			altered := bytes.Clone(b)
			altered[24] ^= 1
			check(t, altered, arch, store.SHA256Hex(b), false)
		})
	}
	change := func(offset int, value uint32) []byte {
		b := bytes.Clone(arm)
		binary.LittleEndian.PutUint32(b[offset:], value)
		return b
	}
	for name, b := range map[string][]byte{
		"fat": change(0, 0xcafebabe), "fat_swapped": change(0, 0xbebafeca),
		"fat64": change(0, 0xcafebabf), "fat64_swapped": change(0, 0xbfbafeca),
		"thin32": change(0, macho.Magic32), "wrong_cpu": amd,
		"arm64e": change(8, 2), "capability_bits": change(8, 0x80000000),
		"object": change(12, uint32(macho.TypeObj)), "dylib": change(12, uint32(macho.TypeDylib)),
		"truncated_command": change(16, 1), "elf": change(0, 0x464c457f), "script": change(0, 0x622f2123),
	} {
		t.Run(name, func(t *testing.T) { check(t, b, "arm64", store.SHA256Hex(b), false) })
	}
	check(t, arm, "amd64", store.SHA256Hex(arm), false)
	check(t, arm, "unknown", store.SHA256Hex(arm), false)
	specialized := header(macho.CpuAmd64, 8)
	check(t, specialized, "amd64", store.SHA256Hex(specialized), false)
}
