package deps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// A small object with a real Go build info section and no executable code.
// This exercises both image parsers without building or importing the plugin.
func ringFixtureImage(t *testing.T, r binselect.RingRelease) []byte {
	t.Helper()
	meta := debug.BuildInfo{
		Path:     "github.com/poryatlas/hoopa/plugins/hoopa-ring/cmd/hoopa-ring",
		Deps:     []*debug.Module{{Path: "tailscale.com", Version: r.Upstream}},
		Settings: []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}, {Key: "GOOS", Value: r.OS}, {Key: "GOARCH", Value: r.Arch}, {Key: "-tags", Value: r.BuildTags}, {Key: "vcs.revision", Value: r.Revision}},
	}
	info := make([]byte, 32)
	copy(info, "\xff Go buildinf:\x08\x02")
	for _, s := range []string{runtime.Version(), strings.Repeat("x", 16) + meta.String() + strings.Repeat("x", 16)} {
		info = binary.AppendUvarint(info, uint64(len(s)))
		info = append(info, s...)
	}
	const offset = 512
	size := uint64(len(info))
	var b bytes.Buffer
	write := func(v any) { must(t, binary.Write(&b, binary.LittleEndian, v)) }
	if r.OS == "linux" {
		machine := elf.EM_X86_64
		if r.Arch == "arm64" {
			machine = elf.EM_AARCH64
		}
		h := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(machine), Version: 1, Ehsize: 64, Phoff: 64, Phentsize: 56, Phnum: 1, Shoff: 120, Shentsize: 64, Shnum: 3, Shstrndx: 1}
		copy(h.Ident[:], "\x7fELF\x02\x01\x01")
		write(h)
		write(elf.Prog64{Type: uint32(elf.PT_LOAD), Off: offset, Vaddr: offset, Filesz: size, Memsz: size})
		write(elf.Section64{})
		names := "\x00.go.buildinfo\x00"
		write(elf.Section64{Type: uint32(elf.SHT_STRTAB), Off: 312, Size: uint64(len(names))})
		write(elf.Section64{Name: 1, Type: uint32(elf.SHT_PROGBITS), Off: offset, Addr: offset, Size: size})
		b.WriteString(names)
	} else {
		h := macho.FileHeader{Magic: macho.Magic64, Cpu: macho.CpuAmd64, SubCpu: 3, Type: macho.TypeExec, Ncmd: 1, Cmdsz: 152}
		if r.Arch == "arm64" {
			h.Cpu, h.SubCpu = macho.CpuArm64, 0
		}
		write(h)
		write(uint32(0))
		write(macho.Segment64{Cmd: macho.LoadCmdSegment64, Len: h.Cmdsz, Offset: offset, Addr: offset, Filesz: size, Memsz: size, Nsect: 1})
		sec := macho.Section64{Addr: offset, Offset: offset, Size: size}
		copy(sec.Name[:], "__go_buildinfo")
		write(sec)
	}
	b.Write(make([]byte, offset-b.Len()))
	b.Write(info)
	b.WriteString(r.Version)
	return b.Bytes()
}

func ringFixture(t *testing.T, version, variant string) (binselect.RingRelease, string) {
	t.Helper()
	r := binselect.RingRelease{Version: version, Revision: strings.Repeat("a", 40), Protocol: binselect.RingProtocol, OS: runtime.GOOS, Arch: runtime.GOARCH, BuildTags: binselect.RingBuildTags, Upstream: "v1.106.8"}
	if variant == "legacy" {
		r.Protocol = 1
		r.BuildTags = strings.Replace(r.BuildTags, "ts_omit_serve,", "ts_omit_serve,ts_omit_acme,", 1)
	}
	meta := r
	switch variant {
	case "arch":
		if r.Arch == "arm64" {
			meta.Arch = "amd64"
		} else {
			meta.Arch = "arm64"
		}
	case "os":
		if r.OS == "linux" {
			meta.OS = "darwin"
		} else {
			meta.OS = "linux"
		}
	case "tags":
		meta.BuildTags = "ts_omit_serve"
	case "upstream":
		meta.Upstream = "v1.106.7"
	case "revision":
		meta.Revision = strings.Repeat("b", 40)
	}
	payload := ringFixtureImage(t, meta)
	r.ExecutableSHA256 = store.SHA256Hex(payload)
	h := tar.Header{Name: binselect.RingTool, Mode: 0755, Size: int64(len(payload)), Typeflag: tar.TypeReg}
	switch variant {
	case "traversal":
		h.Name = "../hoopa-ring"
	case "symlink", "hardlink":
		h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, "other", 0
		if variant == "hardlink" {
			h.Typeflag = tar.TypeLink
		}
		payload = nil
	case "owner":
		h.Uid = 123
	case "mode":
		h.Mode = 0777
	case "setuid":
		h.Mode = 04755
	case "binary":
		r.ExecutableSHA256 = store.SHA256Hex(nil)
	}
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	tw := tar.NewWriter(gz)
	must(t, tw.WriteHeader(&h))
	_, err := tw.Write(payload)
	must(t, err)
	if variant == "duplicate" {
		must(t, tw.WriteHeader(&h))
		_, err = tw.Write(payload)
		must(t, err)
	}
	must(t, tw.Close())
	must(t, gz.Close())
	r.ArchiveSHA256 = store.SHA256Hex(data.Bytes())
	if variant == "archive" {
		data.WriteByte(1)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	path := filepath.Join(dir, "ring.tar.gz")
	must(t, os.WriteFile(path, data.Bytes(), 0600))
	return r, path
}

func TestDepsRingCatalog(t *testing.T) {
	catalog := binselect.RingCatalog()
	want := map[string]bool{"linux/amd64": true, "linux/arm64": true, "darwin/arm64": true, "darwin/amd64": true}
	for _, r := range catalog {
		if r.Version != buildinfo.Version {
			continue
		}
		key := r.OS + "/" + r.Arch
		if !want[key] || r.Revision != buildinfo.Current().Revision || r.Protocol != 2 || r.Upstream != "v1.106.8" || r.BuildTags != binselect.RingBuildTags ||
			!strings.HasSuffix(r.URL(), "/v"+r.Version+"/hoopa-ring-"+r.OS+"-"+r.Arch+".tar.gz") {
			t.Fatal(r)
		}
		delete(want, key)
		if !ringImage(bytes.NewReader(ringFixtureImage(t, r)), r) {
			t.Fatalf("image rejected for %s", key)
		}
	}
	if strings.Contains(binselect.RingBuildTags, "ts_omit_acme") || !strings.HasPrefix(binselect.RingBuildTags, "ts_omit_serve,") {
		t.Fatal("release must include ACME and omit Serve")
	}
	if len(want) > 0 {
		t.Fatal(want)
	}
	r, path := ringFixture(t, buildinfo.Version, "")
	c := ringCatalog{r.Version, []binselect.RingRelease{r}}
	if got, ok := c.releases.Find(r.Version); !ok || got != r || !got.Pinned() {
		t.Fatal(got)
	}
	legacy, _ := ringFixture(t, legacyRingVersion, "legacy")
	if legacy.Pinned() {
		t.Fatal("legacy protocol entered the active catalog")
	}
	r.ExecutableSHA256 = ""
	if r.Pinned() {
		t.Fatal("incomplete pins accepted")
	}
	if _, err := ManageRing(t.Context(), workspace(t), Request{Action: "install", Tool: binselect.RingTool, File: path}); err == nil {
		t.Fatal("fixture trusted by production")
	}
}

func TestDepsRingInstallUpgradePrune(t *testing.T) {
	p := workspace(t)
	t.Setenv("PATH", t.TempDir())
	var c ringCatalog
	run := func(action, file string, dry bool) RingReport {
		t.Helper()
		got, err := c.manage(t.Context(), p, Request{Tool: binselect.RingTool, Action: action, File: file, DryRun: dry})
		must(t, err)
		return got
	}
	dir := binselect.Dir(p, binselect.RingTool)
	var first os.FileInfo
	for i, version := range []string{"0.1.0", "0.2.0", buildinfo.Version} {
		r, path := ringFixture(t, version, "")
		c.releases = append(c.releases, r)
		c.version = version
		op := "upgrade"
		if i == 0 {
			op = "install"
		}
		for _, file := range []string{"", path} {
			out := run(op, file, true)
			if !out.DryRun || len(out.Actions) != 2 || out.Actions[0].Kind != "install" || out.Actions[1].Kind != "select" {
				t.Fatal(out)
			}
		}
		if i == 0 {
			if entries, err := os.ReadDir(p.Root); err != nil || len(entries) != 0 {
				t.Fatal("dry run wrote state")
			}
		} else if run("check", "", false).Ready {
			t.Fatal("old version matches new CLI")
		}
		out := run(op, path, false)
		if !out.Ready || out.Disk == nil || !out.Disk.DigestVerified || out.Disk.Source != "file" || out.Disk.Version != version {
			t.Fatal(out)
		}
		bin := filepath.Join(dir, version, binselect.RingTool)
		before, err := os.Stat(bin)
		must(t, err)
		if i == 0 {
			first = before
		}
		reused := run("install", path, false)
		after, err := os.Stat(bin)
		must(t, err)
		if !os.SameFile(before, after) || len(reused.Actions) != 1 || reused.Actions[0].Kind != "reuse" {
			t.Fatal(reused)
		}
		if out := run("check", "", false); !out.Ready || out.Plugin.State != "unknown" || out.Daemon.State != "unknown" {
			t.Fatal(out)
		}
	}
	old := filepath.Join(dir, "0.1.0", binselect.RingTool)
	if out := run("prune", "", true); len(out.Actions) != 1 || out.Actions[0] != (RingAction{"prune", "0.1.0"}) {
		t.Fatal(out)
	}
	info, err := os.Stat(old)
	must(t, err)
	if !os.SameFile(first, info) {
		t.Fatal("replaced existing binary")
	}
	refuse := func() {
		t.Helper()
		if _, err := c.manage(t.Context(), p, Request{Tool: binselect.RingTool, Action: "prune"}); err == nil {
			t.Fatal("prune should be blocked")
		}
		if _, err := os.Stat(old); err != nil {
			t.Fatal("removed protected version")
		}
	}
	guard, err := p.LockDaemon()
	must(t, err)
	refuse()
	must(t, guard.Close())
	root, err := store.OpenRoot(dir, false)
	must(t, err)
	must(t, unix.Flock(root.FD(), unix.LOCK_EX))
	refuse()
	must(t, root.Close())
	node, err := store.OpenRoot(p.RingIdentityDir(), true)
	must(t, err)
	defer node.Close()
	lock, err := node.OpenFile("identity.lock", os.O_CREATE|os.O_RDWR)
	must(t, err)
	must(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
	refuse()
	out := run("check", "", false)
	out.ObserveDaemonAbsent(p)
	if out.Plugin.State != "unknown" || out.Ready {
		t.Fatal("unverified orphan reported absent")
	}
	must(t, lock.Close())
	must(t, os.Chmod(old, 0777))
	refuse()
	must(t, os.Chmod(old, 0700))
	extra := filepath.Join(filepath.Dir(old), "unowned")
	must(t, os.WriteFile(extra, nil, 0600))
	refuse()
	must(t, os.Remove(extra))
	must(t, os.Mkdir(filepath.Join(dir, "unknown"), 0700))
	if out := run("prune", "", false); len(out.Actions) != 1 {
		t.Fatal(out)
	}
	if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("unused version retained")
	}
	for _, name := range []string{"unknown", "0.2.0", buildinfo.Version} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDepsRingRejectArchive(t *testing.T) {
	for _, variant := range []string{"archive", "binary", "os", "arch", "tags", "upstream", "revision", "traversal", "symlink", "hardlink", "owner", "mode", "setuid", "duplicate", "local-mode", "local-symlink", "local-hardlink", "parent-symlink"} {
		t.Run(variant, func(t *testing.T) {
			p := workspace(t)
			r, path := ringFixture(t, buildinfo.Version, variant)
			c := ringCatalog{r.Version, []binselect.RingRelease{r}}
			switch variant {
			case "local-mode":
				must(t, os.Chmod(path, 0666))
			case "local-hardlink":
				must(t, os.Link(path, path+".link"))
			case "local-symlink":
				must(t, os.Symlink(path, path+".link"))
				path += ".link"
			case "parent-symlink":
				link := filepath.Join(t.TempDir(), "link")
				must(t, os.Symlink(filepath.Dir(path), link))
				path = filepath.Join(link, filepath.Base(path))
			}
			for _, dry := range []bool{true, false} {
				_, err := c.manage(t.Context(), p, Request{Action: "install", Tool: binselect.RingTool, File: path, DryRun: dry})
				if !errors.Is(err, store.ErrValidation) || strings.Contains(err.Error(), path) {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(filepath.Join(binselect.Dir(p, binselect.RingTool), r.Version)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("published invalid image")
			}
		})
	}
}

func TestDepsRingRejectTampering(t *testing.T) {
	r, path := ringFixture(t, buildinfo.Version, "")
	c := ringCatalog{r.Version, []binselect.RingRelease{r}}
	for _, variant := range []string{"digest", "symlink", "hardlink", "mode", "receipt", "selection", "ancestor", "archive-reuse"} {
		t.Run(variant, func(t *testing.T) {
			p := workspace(t)
			q := Request{Action: "install", Tool: binselect.RingTool, File: path}
			_, err := c.manage(t.Context(), p, q)
			must(t, err)
			root := binselect.Dir(p, binselect.RingTool)
			dir := filepath.Join(root, r.Version)
			bin := filepath.Join(dir, binselect.RingTool)
			switch variant {
			case "digest":
				must(t, os.WriteFile(bin, []byte("tampered"), 0700))
			case "symlink":
				must(t, os.Rename(bin, bin+".orig"))
				must(t, os.Symlink(bin+".orig", bin))
			case "hardlink":
				must(t, os.Link(bin, bin+".alias"))
			case "mode":
				must(t, os.Chmod(bin, 0755))
			case "ancestor":
				must(t, os.Chmod(filepath.Dir(root), 0777))
			case "receipt":
				must(t, os.WriteFile(filepath.Join(dir, "installed.json"), []byte("{}"), 0600))
			case "selection":
				must(t, os.WriteFile(filepath.Join(root, "selected.json"), []byte(`{"current":"../escape","previous":""}`), 0600))
			case "archive-reuse":
				_, q.File = ringFixture(t, r.Version, "archive")
			}
			out, err := c.manage(t.Context(), p, Request{Action: "check", Tool: binselect.RingTool})
			must(t, err)
			if out.Ready != (variant == "archive-reuse") {
				t.Fatal(out)
			}
			if _, err := c.manage(t.Context(), p, q); err == nil {
				t.Fatal("reused unverified input")
			}
		})
	}
}

func TestDepsRingObserve(t *testing.T) {
	version, older := buildinfo.Version, "0.1.0"
	matching := RingRuntime{"matching", &version}
	mismatch := RingRuntime{"matching", &older}
	unknown := RingRuntime{State: "unknown"}
	absent := RingRuntime{State: "absent"}
	for _, tc := range []struct {
		daemon, plugin RingRuntime
		ready          bool
	}{
		{matching, matching, true}, {matching, absent, true}, {absent, absent, true}, {matching, unknown, false}, {unknown, unknown, false},
		{matching, mismatch, false}, {mismatch, matching, false}, {mismatch, mismatch, false},
	} {
		out := RingReport{CLIVersion: version, Ready: true}
		out.Observe(tc.daemon, tc.plugin)
		if out.Ready != tc.ready || tc.plugin == mismatch && out.Plugin.State != "mismatched" || tc.daemon == mismatch && out.Daemon.State != "mismatched" {
			t.Fatal(out)
		}
	}
}

// Exercise the real CLI envelope and exit code, with pins linked into a
// disposable binary just as they are for release packaging.
func buildFixtureCLI(t *testing.T, r binselect.RingRelease) string {
	t.Helper()
	target := map[string]string{"linux/amd64": "LinuxAMD64", "linux/arm64": "LinuxARM64", "darwin/arm64": "DarwinARM64", "darwin/amd64": "DarwinAMD64"}[r.OS+"/"+r.Arch]
	flags := fmt.Sprintf("-X github.com/poryatlas/hoopa/internal/buildinfo.Revision=%s -X github.com/poryatlas/hoopa/internal/deps/binselect.ring%s=%s:%s", r.Revision, target, r.ArchiveSHA256, r.ExecutableSHA256)
	bin := filepath.Join(t.TempDir(), "hoopa")
	args := []string{"build", "-mod=vendor", "-ldflags", "-s -w " + flags, "-o", bin}
	if r.Protocol == 1 {
		// Overlay only the catalog and version of this synthetic historical
		// verifier. Its strict check uses independent protocol-1 pins.
		dir := t.TempDir()
		replacements := map[string]string{}
		for _, name := range []string{"internal/buildinfo/version.go", "internal/deps/binselect/catalog_ring.go"} {
			src, err := filepath.Abs(filepath.Join("../..", name))
			must(t, err)
			body, err := os.ReadFile(src)
			must(t, err)
			s := strings.Replace(string(body), buildinfo.Version, legacyRingVersion, 1)
			s = strings.Replace(s, "RingProtocol  = 2", "RingProtocol  = 1", 1)
			s = strings.Replace(s, "ts_omit_serve,", "ts_omit_serve,ts_omit_acme,", 1)
			dest := filepath.Join(dir, filepath.Base(name))
			must(t, os.WriteFile(dest, []byte(s), 0600))
			replacements[src] = dest
		}
		overlay, err := json.Marshal(map[string]any{"Replace": replacements})
		must(t, err)
		name := filepath.Join(dir, "overlay.json")
		must(t, os.WriteFile(name, overlay, 0600))
		args = append(args, "-overlay", name)
	}
	build := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"), append(args, "./cmd/hoopa")...)
	build.Dir = "../.."
	build.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	must(t, os.Chmod(bin, 0700))
	bin, err := filepath.EvalSymlinks(bin)
	must(t, err)
	return bin
}

func TestDepsRingCLI(t *testing.T) {
	p := workspace(t)
	r, path := ringFixture(t, buildinfo.Version, "")
	bin := buildFixtureCLI(t, r)
	t.Setenv("HOOPA_HOME", p.Root)
	t.Setenv("PATH", t.TempDir())
	run := func(code int, args ...string) RingReport {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"--json", "deps", args[0], "hoopa-ring"}, args[1:]...)...)
		data, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || bytes.Contains(data, []byte(p.Root)) || bytes.Contains(data, []byte(path)) {
			t.Fatalf("%v: %v %s", args, err, data)
		}
		var reply struct {
			Schema string `json:"schema_version"`
			OK     bool
			Data   RingReport
		}
		must(t, json.Unmarshal(data, &reply))
		if reply.Schema != "v2" || !reply.OK || reply.Data.Operation != args[0] || reply.Data.Actions == nil {
			t.Fatal(string(data))
		}
		return reply.Data
	}
	if run(0, "check").Ready || run(3, "check", "--strict").Ready || run(3, "check", "--strict", "--offline").Daemon.State != "unknown" {
		t.Fatal("missing companion trusted")
	}
	run(0, "install", "--dry-run")
	run(0, "upgrade", "--dry-run", "--file", path)
	run(0, "prune", "--dry-run")
	if entries, err := os.ReadDir(p.Root); err != nil || len(entries) != 0 {
		t.Fatal("check or dry run wrote files")
	}
	if !run(0, "install", "--file", path).Ready || !run(0, "check", "--strict").Ready {
		t.Fatal("verified companion unavailable")
	}
	run(0, "upgrade", "--file", path)
	run(0, "prune")
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"install", "hoopa-ring", "--file", path + ".missing"}, 3},
		{[]string{"install", "hoopa-ring", "--file="}, 2},
		{[]string{"upgrade", "hoopa-ring", "--release", "path"}, 2},
		{[]string{"check", "hoopa-ring", "--scenario", "auto"}, 2},
	} {
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"--json", "deps"}, tc.args...)...)
		data, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code || !json.Valid(data) ||
			!bytes.Contains(data, []byte(`"schema_version":"v2"`)) || !bytes.Contains(data, []byte(`"ok":false`)) || bytes.Contains(data, []byte(path)) {
			t.Fatalf("%v: %v %s", tc.args, err, data)
		}
	}
	must(t, os.Chmod(filepath.Join(binselect.Dir(p, binselect.RingTool), r.Version, binselect.RingTool), 0777))
	if run(0, "check", "--offline").Ready || run(3, "check", "--strict").Ready {
		t.Fatal("unsafe companion trusted")
	}
}
