package deps

import (
	"context"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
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
	case "auto", "external", "managed", "gate", "outbound", "host":
		return true
	}
	return false
}

// UserspaceAvailable checks executable discovery only, without starting either
// program or consulting a socket. Use Check for version and architecture.
func UserspaceAvailable(paths store.Paths, cfg store.TailscaleConfig) bool {
	_, _, err := binselect.Pair(paths, cfg)
	return err == nil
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
	ts, _, tErr := store.LoadTailscaleConfig(lock.Root())
	routes, rErr := route.LoadRoutes(lock)
	lock.Close()
	if cErr != nil || tErr != nil || rErr != nil {
		return rep, invalid("cannot safely read configuration for dependency checks")
	}
	managed := scenario == "managed" || scenario == "outbound"
	pair := scenario == "gate" || scenario == "outbound"
	host := scenario == "host"
	if scenario == "auto" {
		for _, r := range routes.Routes {
			managed = managed || r.Type != route.External
		}
		pair = ts.EffectiveMode() == "userspace"
		host = ts.EffectiveMode() == "host"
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
		{"tailscale", ts.Userspace.EffectiveTailscaleBinary(), pair || host},
		{"tailscaled", ts.Userspace.EffectiveTailscaledBinary(), pair},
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
	cli, daemon := &rep.Binaries[1], &rep.Binaries[2]
	if pair && cli.Status == "ok" && daemon.Status == "ok" && cli.Version != daemon.Version {
		cli.Status, daemon.Status = "version_mismatch", "version_mismatch"
	}
	for _, b := range rep.Binaries {
		if b.Required && b.Status != "ok" {
			rep.Ready = false
		}
	}
	return rep, nil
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
	if err != nil {
		return "", false
	}
	want := "tailscale.com/cmd/" + name
	if name == "mihomo" {
		want = "github.com/metacubex/mihomo"
	}
	if !strings.EqualFold(bi.Path, want) {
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
	case "tailscaled":
		st, _, err := store.ReadGateRuntimeState(state)
		if err != nil {
			return
		}
		if st.Mode == "host" {
			b.Runtime = "unmanaged"
			return
		}
		if p := st.Process; p != nil {
			id = platform.ProcessIdentity{CoreIdentity: route.CoreIdentity{BootID: p.BootID, PID: p.PID, Starttime: p.Starttime}, UID: p.UID, ExeDev: p.ExeDev, ExeIno: p.ExeIno}
		}
	default:
		b.Runtime = "on_demand"
		return
	}
	if id.PID == 0 {
		b.Runtime = "not_managed"
		return
	}
	fd, err := platform.OpenVerifiedPidfd(id)
	if core.IsStaleProcess(err) {
		b.Runtime = "stale"
		return
	}
	if err != nil {
		return
	}
	defer unix.Close(fd)
	f, err := os.Open("/proc/" + strconv.Itoa(id.PID) + "/exe")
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
