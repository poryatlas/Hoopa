package binselect

import (
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

// Release builds set each pair with -ldflags -X only after checking the
// official v1.19.36 GitHub asset digest and hashing its decompressed bytes.
// Empty source-build pins deliberately disable installation AND execution.
// Neither the environment nor a local archive can supply the trust root.
var (
	// mihomo-darwin-arm64-v1.19.36.gz
	DarwinArm64ArchiveSHA256    string
	DarwinArm64ExecutableSHA256 string
	// mihomo-darwin-amd64-v1.19.36.gz
	DarwinAmd64ArchiveSHA256    string
	DarwinAmd64ExecutableSHA256 string
)

func init() {
	// Replace every Linux row, including the legacy Tailscale releases.
	catalog = darwinMihomoCatalog(DarwinArm64ArchiveSHA256, DarwinArm64ExecutableSHA256,
		DarwinAmd64ArchiveSHA256, DarwinAmd64ExecutableSHA256)
}

func darwinMihomoCatalog(armArchive, armImage, amdArchive, amdImage string) []Release {
	var releases []Release
	for _, row := range []struct{ arch, archive, image string }{
		{"arm64", armArchive, armImage}, {"amd64", amdArchive, amdImage},
	} {
		if !store.IsSHA256(row.archive) || !store.IsSHA256(row.image) ||
			row.archive == strings.Repeat("0", 64) || row.image == strings.Repeat("0", 64) || row.archive == row.image {
			continue
		}
		releases = append(releases, Release{Tool: "mihomo", Version: "1.19.36", Arch: row.arch, SHA256: row.archive, Files: map[string]string{"mihomo": row.image}})
	}
	return releases
}
