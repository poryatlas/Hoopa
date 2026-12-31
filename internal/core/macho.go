package core

import (
	"debug/macho"
	"encoding/binary"
	"io"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
)

// Authenticate the whole pinned image before parsing load commands. The
// parser alone cannot detect a changed instruction or a truncated segment.
func verifyThinMachO(image io.ReaderAt, size int64, arch, digest string) error {
	if size < 32 || size > binselect.MaxExecutable {
		return validationFailed("invalid Mach-O image size")
	}
	sum, err := binselect.Digest(io.NewSectionReader(image, 0, size), binselect.MaxExecutable)
	if err != nil || sum != digest {
		return validationFailed("Mihomo executable digest mismatch")
	}
	// Only MH_MAGIC_64 in native byte order. Excludes FAT_MAGIC, FAT_CIGAM,
	// both fat64 encodings and 32-bit or byte-swapped thin headers.
	var header [32]byte
	if _, err := image.ReadAt(header[:], 0); err != nil || binary.LittleEndian.Uint32(header[:]) != macho.Magic64 {
		return validationFailed("expected a thin 64-bit Mach-O executable")
	}
	m, err := macho.NewFile(io.NewSectionReader(image, 0, size))
	if err != nil {
		return validationFailed("malformed Mach-O executable")
	}
	defer m.Close()
	if m.Type != macho.TypeExec || m.Magic != macho.Magic64 || m.ByteOrder != binary.LittleEndian ||
		!(arch == "arm64" && m.Cpu == macho.CpuArm64 && m.SubCpu == 0 ||
			arch == "amd64" && m.Cpu == macho.CpuAmd64 && m.SubCpu == 3) {
		return validationFailed("Mihomo must be a native executable with the exact CPU subtype")
	}
	return nil
}
