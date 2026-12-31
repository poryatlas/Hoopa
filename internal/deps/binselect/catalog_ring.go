package binselect

import (
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	RingTool      = "hoopa-ring"
	RingProtocol  = 1
	RingUpstream  = "v1.106.8"
	RingBuildTags = "ts_omit_serve,ts_omit_acme,ts_omit_ssh,ts_omit_webclient,ts_omit_drive,ts_omit_taildrop," +
		"ts_omit_useexitnode,ts_omit_advertiseexitnode,ts_omit_exitnodehealth,ts_omit_useroutes,ts_omit_advertiseroutes," +
		"ts_omit_logtail,ts_omit_netlog,ts_omit_useproxy"
)

// Release packaging builds the four companions first, then sets buildinfo.Revision
// and each target's "archiveSHA256:executableSHA256" with -ldflags -X. Source
// builds without these pins cannot install even a local archive. No workspace
// file, environment variable or runtime option supplies trust roots.
var (
	ringLinuxAMD64  string
	ringLinuxARM64  string
	ringDarwinARM64 string
	ringDarwinAMD64 string
)

type RingRelease struct {
	Version          string `json:"version"`
	Revision         string `json:"revision"`
	Protocol         int    `json:"protocol"`
	OS               string `json:"os"`
	Arch             string `json:"arch"`
	Upstream         string `json:"upstream"`
	BuildTags        string `json:"build_tags"`
	ArchiveSHA256    string `json:"archive_sha256"`
	ExecutableSHA256 string `json:"executable_sha256"`
}

func (r RingRelease) URL() string {
	return fmt.Sprintf("https://github.com/poryatlas/hoopa/releases/download/v%s/hoopa-ring-%s-%s.tar.gz", r.Version, r.OS, r.Arch)
}

func (r RingRelease) Pinned() bool {
	_, err := hex.DecodeString(r.Revision)
	return r.Version != "" && (r.OS == "linux" || r.OS == "darwin") && (r.Arch == "amd64" || r.Arch == "arm64") &&
		len(r.Revision) == 40 && err == nil && r.Revision != strings.Repeat("0", 40) &&
		r.Protocol == RingProtocol && r.Upstream == RingUpstream &&
		r.BuildTags == RingBuildTags && store.IsSHA256(r.ArchiveSHA256) && store.IsSHA256(r.ExecutableSHA256)
}

type RingReleases []RingRelease

// Find returns only native entries. Callers may inspect unpinned build targets
// for previews but must require Pinned before using either archive or image.
func (catalog RingReleases) Find(version string) (RingRelease, bool) {
	for _, r := range catalog {
		if r.Version == version && r.OS == runtime.GOOS && r.Arch == runtime.GOARCH {
			return r, true
		}
	}
	return RingRelease{}, false
}

// RingCatalog returns a fresh snapshot. Keep prior release rows here for
// verification and pruning only. Installation always requests the CLI release.
func RingCatalog() RingReleases {
	revision := buildinfo.Current().Revision
	target := func(os, arch, pins string) RingRelease {
		archive, executable, _ := strings.Cut(pins, ":")
		return RingRelease{Version: buildinfo.Version, Revision: revision, Protocol: RingProtocol,
			OS: os, Arch: arch, Upstream: RingUpstream, BuildTags: RingBuildTags,
			ArchiveSHA256: archive, ExecutableSHA256: executable}
	}
	return RingReleases{
		target("linux", "amd64", ringLinuxAMD64),
		target("linux", "arm64", ringLinuxARM64),
		target("darwin", "arm64", ringDarwinARM64),
		target("darwin", "amd64", ringDarwinAMD64),
	}
}
