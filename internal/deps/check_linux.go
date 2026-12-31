package deps

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"strconv"
)

func runningExecutable(pid int) (*os.File, error) {
	return os.Open("/proc/" + strconv.Itoa(pid) + "/exe")
}

func architecture(f *os.File) string {
	var header [20]byte
	if _, err := f.ReadAt(header[:], 0); err != nil || string(header[:4]) != elf.ELFMAG || header[elf.EI_CLASS] != byte(elf.ELFCLASS64) || header[elf.EI_DATA] != byte(elf.ELFDATA2LSB) {
		return "unknown"
	}
	switch elf.Machine(binary.LittleEndian.Uint16(header[18:])) {
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_AARCH64:
		return "arm64"
	}
	return "other"
}
