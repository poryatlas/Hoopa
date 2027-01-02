package deps

import (
	"context"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type safeError string

func (e safeError) Error() string  { return store.ErrValidation.Error() + ": " + string(e) }
func (e safeError) Unwrap() error  { return store.ErrValidation }
func invalid(message string) error { return safeError(message) }

type Report struct {
	Scenario string   `json:"scenario"`
	Arch     string   `json:"arch"`
	Ready    bool     `json:"ready"`
	Binaries []Binary `json:"binaries"`
}

type Binary struct {
	Name           string `json:"name"`
	Required       bool   `json:"required"`
	Source         string `json:"source"`
	PathID         string `json:"path_id,omitempty"`
	Arch           string `json:"arch,omitempty"`
	Mode           string `json:"mode,omitempty"`
	Version        string `json:"version,omitempty"`
	Pinned         bool   `json:"pinned"`
	Status         string `json:"status"`
	Runtime        string `json:"runtime"`
	RunningVersion string `json:"running_version,omitempty"`
	RunningMatches *bool  `json:"running_matches,omitempty"`
}

func ValidScenario(s string) bool {
	switch s {
	case "auto", "external", "managed":
		return true
	}
	return false
}

// Check reads local metadata only. Do not execute arbitrary PATH programs from
// a diagnostic endpoint or expose possibly sensitive filenames or build tags.
func Check(ctx context.Context, paths store.Paths, scenario string) (Report, error) {
	rep := Report{Scenario: scenario, Arch: runtime.GOARCH, Ready: true}
	if !ValidScenario(scenario) {
		return rep, invalid("unknown dependency scenario")
	}
	lock, err := paths.LockConfigReadOnly(ctx)
	if err != nil {
		return rep, invalid("cannot verify the workspace configuration")
	}
	cfg, cErr := lock.LoadConfig()
	routes, rErr := route.LoadRoutes(lock)
	lock.Close()
	if cErr != nil || rErr != nil {
		return rep, invalid("cannot safely read configuration for dependency checks")
	}
	managed := scenario == "managed"
	if scenario == "auto" {
		for _, r := range routes.Routes {
			managed = managed || r.Type != route.External
		}
	}
	state, err := store.OpenDiagnosticRoot(paths.StateDir)
	if err != nil {
		return rep, invalid("unable to verify the state directory")
	}
	if state != nil {
		defer state.Close()
	}
	resolve := binselect.NewResolver(paths)
	for _, input := range []struct {
		name, setting string
		required      bool
	}{
		{"mihomo", cfg.Core.Binary, managed},
	} {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		b := Binary{Name: input.name, Required: input.required, Runtime: "unknown"}
		path, source, err := resolve(b.Name, input.setting)
		b.Source = source
		switch {
		case errors.Is(err, os.ErrPermission):
			b.Status = "not_executable"
		case errors.Is(err, binselect.ErrInvalid):
			b.Status = "invalid_managed"
		case err != nil:
			b.Status = "missing"
		default:
			b.PathID = store.SHA256Hex([]byte(path))[:12]
			b.inspect(path)
		}
		b.running(state, path)
		rep.Binaries = append(rep.Binaries, b)
	}
	for _, b := range rep.Binaries {
		if b.Required && b.Status != "ok" {
			rep.Ready = false
		}
	}
	return rep, nil
}

var numericVersion = regexp.MustCompile(`^v([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})$`)

func executableVersion(f *os.File, name string) (string, bool) {
	sum, err := binselect.Digest(f, binselect.MaxExecutable)
	if err != nil {
		return "", false
	}
	for _, r := range binselect.Catalog(runtime.GOARCH) {
		if r.Files[name] == sum {
			return r.Version, true
		}
	}
	// Distribution packages can be repackaged. Only read numeric module
	// versions from the expected Go executable, never arbitrary ldflags.
	bi, err := buildinfo.Read(f)
	if err != nil || name != "mihomo" {
		return "", false
	}
	if !strings.EqualFold(bi.Path, "github.com/metacubex/mihomo") {
		return "", false
	}
	if v := numericVersion.FindStringSubmatch(bi.Main.Version); v != nil {
		return v[1], false
	}
	return "", false
}

func (b *Binary) inspect(path string) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		b.Status = "unreadable"
		return
	}
	f := os.NewFile(uintptr(fd), "executable")
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > binselect.MaxExecutable {
		b.Status = "invalid_file"
		return
	}
	b.Mode = fmt.Sprintf("%04o", st.Mode().Perm())
	b.Arch = architecture(f)
	switch {
	case st.Mode()&0022 != 0:
		b.Status = "unsafe_permissions"
	case b.Arch != runtime.GOARCH:
		b.Status = "wrong_architecture"
	default:
		b.Version, b.Pinned = executableVersion(f, b.Name)
		b.Status = "ok"
		if b.Version == "" {
			b.Status = "version_unknown"
		}
		if b.Source == "managed" && (!b.Pinned || b.Version != filepath.Base(filepath.Dir(path))) {
			b.Status = "invalid_managed"
		}
	}
}

// Attribute a running executable only through its persisted, verified
// process identity. Never run the current disk binary as a proxy for it.
func (b *Binary) running(state *store.Root, path string) {
	var id platform.ProcessIdentity
	switch b.Name {
	case "mihomo":
		st, err := core.ReadRuntime(state)
		if err != nil {
			return
		}
		if st != nil {
			id = st.ProcessIdentity
		}
	default:
		b.Runtime = "on_demand"
		return
	}
	if id.PID == 0 {
		b.Runtime = "not_managed"
		return
	}
	fd, err := platform.OpenProcessHandle(id)
	if core.IsStaleProcess(err) {
		b.Runtime = "stale"
		return
	}
	if err != nil {
		return
	}
	defer fd.Close()
	f, err := runningExecutable(id.PID)
	if err != nil {
		return
	}
	defer f.Close()
	live, err := f.Stat()
	if err != nil {
		return
	}
	inode := live.Sys().(*syscall.Stat_t)
	if uint64(inode.Dev) != id.ExeDev || inode.Ino != id.ExeIno {
		return
	}
	b.Runtime = "running"
	if disk, err := os.Stat(path); err == nil {
		same := os.SameFile(disk, live)
		b.RunningMatches = &same
		if same {
			b.RunningVersion = b.Version
			return
		}
	}
	b.RunningVersion, _ = executableVersion(f, b.Name)
}

type RingDisk struct {
	Version        string `json:"version"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Source         string `json:"source"`
	DigestVerified bool   `json:"digest_verified"`
}

type RingRuntime struct {
	State   string  `json:"state"`
	Version *string `json:"version"`
}

type RingAction struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type RingReport struct {
	Operation  string       `json:"operation"`
	Ready      bool         `json:"ready"`
	DryRun     bool         `json:"dry_run"`
	Disk       *RingDisk    `json:"disk"`
	CLIVersion string       `json:"cli_version"`
	Daemon     RingRuntime  `json:"daemon"`
	Plugin     RingRuntime  `json:"plugin"`
	Actions    []RingAction `json:"actions"`
}

// Observe compares authenticated runtime observations against this CLI, even
// when a different daemon release reports its own compatible companion.
func (r *RingReport) Observe(daemon, plugin RingRuntime) {
	compare := func(o RingRuntime) RingRuntime {
		if o.State == "absent" && o.Version == nil {
			return o
		}
		if (o.State != "matching" && o.State != "mismatched") || o.Version == nil || !numericVersion.MatchString("v"+*o.Version) {
			r.Ready = false
			return RingRuntime{State: "unknown"}
		}
		if *o.Version != r.CLIVersion || o.State == "mismatched" {
			o.State = "mismatched"
			r.Ready = false
		}
		return o
	}
	r.Daemon, r.Plugin = compare(daemon), compare(plugin)
}

type ringReceipt struct {
	Release binselect.RingRelease `json:"release"`
	Source  string                `json:"source"`
}

// Read only authenticated bytes as object files. The pinned image binds the
// linker-injected revision, release and protocol even with -buildvcs=false.
func ringImage(src io.ReaderAt, r binselect.RingRelease) bool {
	switch r.OS {
	case "linux":
		f, err := elf.NewFile(src)
		if err != nil {
			return false
		}
		defer f.Close()
		if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) ||
			!(r.Arch == "amd64" && f.Machine == elf.EM_X86_64 || r.Arch == "arm64" && f.Machine == elf.EM_AARCH64) {
			return false
		}
	case "darwin":
		f, err := macho.NewFile(src)
		if err != nil {
			return false
		}
		defer f.Close()
		if f.Type != macho.TypeExec || f.Magic != macho.Magic64 ||
			!(r.Arch == "amd64" && f.Cpu == macho.CpuAmd64 && f.SubCpu == 3 || r.Arch == "arm64" && f.Cpu == macho.CpuArm64 && f.SubCpu == 0) {
			return false
		}
	default:
		return false
	}
	bi, err := buildinfo.Read(src)
	if err != nil || bi.GoVersion != "go1.27.4" || bi.Path != "github.com/poryatlas/hoopa/plugins/hoopa-ring/cmd/hoopa-ring" {
		return false
	}
	settings := make(map[string]string)
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	if settings["CGO_ENABLED"] != "0" || settings["GOOS"] != r.OS || settings["GOARCH"] != r.Arch || settings["-tags"] != r.BuildTags ||
		settings["vcs.modified"] == "true" || settings["vcs.revision"] != "" && settings["vcs.revision"] != r.Revision {
		return false
	}
	for _, d := range bi.Deps {
		if d.Path == "tailscale.com" {
			return d.Version == r.Upstream && d.Replace == nil
		}
	}
	return false
}

func readRingJSON(dir *store.Root, name string, out any) error {
	f, st, err := dir.OpenFileVerifiedReadOnly(name)
	if err != nil {
		return err
	}
	defer f.Close()
	const limit = 8192
	if st.Nlink != 1 || st.Size > limit {
		return binselect.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || jsonv2.Unmarshal(data, out, jsonv2.RejectUnknownMembers(true)) != nil {
		return binselect.ErrInvalid
	}
	return nil
}

func ringSelection(root *store.Root) (binselect.Selection, error) {
	var s binselect.Selection
	err := readRingJSON(root, "selected.json", &s)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil || !numericVersion.MatchString("v"+s.Current) || s.Current == s.Previous ||
		s.Previous != "" && !numericVersion.MatchString("v"+s.Previous) {
		return binselect.Selection{}, binselect.ErrInvalid
	}
	return s, nil
}

// A missing version is distinct from an unsafe or incomplete installation.
// Only the former can be published. Never replace a suspect or live inode.
func ringInstalled(root *store.Root, r binselect.RingRelease) (*RingDisk, error) {
	dir, err := root.OpenDir(r.Version)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, binselect.ErrInvalid
	}
	defer dir.Close()
	return verifyRingDir(dir, r)
}

func verifyRingDir(dir *store.Root, r binselect.RingRelease) (*RingDisk, error) {
	if !r.Pinned() {
		return nil, binselect.ErrInvalid
	}
	return verifyRingFiles(dir, r)
}

// The caller supplies an independently authenticated release. Legacy releases
// are confined to offline migration and never enter the live catalog.
func verifyRingFiles(dir *store.Root, r binselect.RingRelease) (*RingDisk, error) {
	var receipt ringReceipt
	if !privateRingDir(dir) || readRingJSON(dir, "installed.json", &receipt) != nil ||
		receipt.Release != r || (receipt.Source != "file" && receipt.Source != "catalog") {
		return nil, binselect.ErrInvalid
	}
	disk := &RingDisk{Version: r.Version, OS: r.OS, Arch: r.Arch, Source: receipt.Source}
	f, err := dir.OpenFile(binselect.RingTool, os.O_RDONLY)
	if err != nil {
		return disk, binselect.ErrInvalid
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 ||
		st.Mode != unix.S_IFREG|0700 || st.Size > binselect.MaxExecutable {
		return disk, binselect.ErrInvalid
	}
	sum, err := binselect.Digest(f, binselect.MaxExecutable)
	if err != nil || sum != r.ExecutableSHA256 || !ringImage(f, r) {
		return disk, binselect.ErrInvalid
	}
	disk.DigestVerified = true
	return disk, nil
}
