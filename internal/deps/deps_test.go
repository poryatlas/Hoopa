package deps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func workspace(t *testing.T) store.Paths {
	t.Helper()
	p, err := store.ResolvePaths(t.TempDir())
	must(t, err)
	return p
}

func TestDepsOfflineScenarios(t *testing.T) {
	p := workspace(t)
	t.Setenv("PATH", t.TempDir())
	for scenario, want := range map[string]string{"auto": "", "external": "", "managed": "mihomo", "gate": "tailscale tailscaled", "host": "tailscale", "outbound": "mihomo tailscale tailscaled"} {
		report, err := Check(t.Context(), p, scenario)
		must(t, err)
		var required []string
		for _, bin := range report.Binaries {
			if bin.Required {
				required = append(required, bin.Name)
			}
			if bin.Status != "missing" {
				t.Fatalf("expected missing tool, got %+v", bin)
			}
		}
		if strings.Join(required, " ") != want || report.Ready != (want == "") {
			t.Fatalf("%s: %+v", scenario, report)
		}
	}
	if e, err := os.ReadDir(p.Root); err != nil || len(e) != 0 {
		t.Fatal("inspection wrote to an empty workspace")
	}
	root, err := store.OpenRoot(p.ConfigDir, true)
	must(t, err)
	defer root.Close()
	must(t, root.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: local, type: external, proxy_url: 'http://127.0.0.1:10808'}]\n"), 0600))
	report, err := Check(t.Context(), p, "auto")
	must(t, err)
	if !report.Ready {
		t.Fatalf("external-only: %+v", report)
	}
	ts := store.DefaultTailscaleConfig()
	ts.Mode = "userspace"
	ts.Userspace.TailscaleBinary = filepath.Join(p.Root, "opaque-user-controlled-value")
	must(t, store.WriteTailscaleConfig(root, ts))
	report, err = Check(t.Context(), p, "auto")
	must(t, err)
	data, err := json.Marshal(report)
	must(t, err)
	if report.Ready || report.Binaries[0].Required || !report.Binaries[2].Required || bytes.Contains(data, []byte(p.Root)) || bytes.Contains(data, []byte("opaque-user-controlled-value")) {
		t.Fatalf("gate-only report: %s", data)
	}
	must(t, root.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: private, type: pinned, listen_port: 28181, tailscale: [default]}]\n"), 0600))
	report, err = Check(t.Context(), p, "auto")
	must(t, err)
	if !report.Binaries[0].Required || !report.Binaries[2].Required {
		t.Fatalf("outbound: %+v", report)
	}
}

func TestDepsReadOnlyPrecedence(t *testing.T) {
	p := workspace(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	marker := filepath.Join(dir, "executed")
	for _, name := range []string{"tailscale", "tailscaled", "custom"} {
		must(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho executed > '"+marker+"'\n"), 0700))
	}
	cfg := store.DefaultTailscaleConfig()
	if !UserspaceAvailable(p, cfg) {
		t.Fatal("PATH not used")
	}
	report, err := Check(t.Context(), p, "gate")
	must(t, err)
	if report.Ready || report.Binaries[1].Status != "wrong_architecture" {
		t.Fatalf("unexpected program accepted: %+v", report)
	}
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("diagnostic executed a program")
	}
	r, ok := binselect.Find("tailscale", "")
	if !ok {
		t.Fatal("missing release")
	}
	root, err := store.OpenRoot(binselect.Dir(p, r.Tool), true)
	must(t, err)
	defer root.Close()
	must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: r.Version}))
	if UserspaceAvailable(p, cfg) {
		t.Fatal("missing managed pair fell through to PATH")
	}
	target, err := root.CreateDir(r.Version)
	must(t, err)
	defer target.Close()
	for name := range r.Files {
		must(t, os.WriteFile(filepath.Join(target.Path(), name), []byte("fixture"), 0700))
	}
	cfg.Userspace.TailscaleBinary = filepath.Join(dir, "custom")
	cli, daemon, err := binselect.Pair(p, cfg)
	must(t, err)
	if cli != cfg.Userspace.TailscaleBinary || daemon != filepath.Join(target.Path(), "tailscaled") {
		t.Fatalf("wrong precedence: %q %q", cli, daemon)
	}
	if _, _, err := binselect.LaunchPair(p, cfg); err == nil {
		t.Fatal("tampered daemon accepted at launch")
	}
	if _, err = Manage(t.Context(), p, Request{Tool: r.Tool, Action: "use", Release: r.Version}); err == nil {
		t.Fatal("tampered release accepted")
	}
	must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: "../../unknown"}))
	if UserspaceAvailable(p, cfg) {
		t.Fatal("unsafe selection fell through to PATH")
	}
	cfg.Userspace.TailscaledBinary = filepath.Join(dir, "tailscaled")
	if !UserspaceAvailable(p, cfg) {
		t.Fatal("explicit paths should override managed selection")
	}
}

func TestDepsDryRunRefusalAndConcurrency(t *testing.T) {
	p := workspace(t)
	q := Request{Tool: "mihomo", Action: "install", DryRun: true}
	result, err := Manage(t.Context(), p, q)
	must(t, err)
	if !result.Changed || len(result.SHA256) != 64 || !strings.HasPrefix(result.Source, "https://github.com/MetaCubeX/") {
		t.Fatalf("plan: %+v", result)
	}
	if _, err := os.Stat(p.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("dry-run wrote state")
	}
	root, err := store.OpenRoot(binselect.Dir(p, q.Tool), true)
	must(t, err)
	defer root.Close()
	old := binselect.Selection{Current: "1.19.35"}
	must(t, root.WriteJSONAtomic("selected.json", old))
	q.File = filepath.Join(t.TempDir(), "private-archive-path")
	must(t, os.WriteFile(q.File, []byte("bad package"), 0600))
	for _, dry := range []bool{true, false} {
		q.DryRun = dry
		if _, err := Manage(t.Context(), p, q); err == nil || strings.Contains(err.Error(), q.File) {
			t.Fatalf("corruption error %v", err)
		}
	}
	must(t, unix.Flock(root.FD(), unix.LOCK_EX))
	if _, err := Manage(t.Context(), p, q); err == nil || !strings.Contains(err.Error(), "in progress") {
		t.Fatalf("concurrent writer not rejected: %v", err)
	}
	must(t, unix.Flock(root.FD(), unix.LOCK_UN))
	sel, err := binselect.Read(p, q.Tool)
	must(t, err)
	if sel != old {
		t.Fatalf("previous selection lost %+v", sel)
	}
	if _, err := Manage(t.Context(), p, Request{Action: "prune", Tool: q.Tool, Release: old.Current}); err == nil {
		t.Fatal("pruned current")
	}
	lock, err := p.LockDaemon()
	must(t, err)
	defer lock.Close()
	if _, err := Manage(t.Context(), p, Request{Action: "prune", Tool: q.Tool}); err == nil {
		t.Fatal("pruned while daemon alive")
	}
}

func fixture(t *testing.T, variant string) (binselect.Release, []byte) {
	t.Helper()
	r := binselect.Release{Tool: "tailscale", Version: "1.2.3", Arch: "amd64", Files: map[string]string{}}
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	tw := tar.NewWriter(gz)
	names := []string{"tailscale", "tailscaled", "systemd/unit", "../../escape"}
	if variant == "duplicate" {
		names = append(names, "tailscale")
	}
	if variant == "missing" {
		names = names[:1]
	}
	for _, name := range names {
		payload := []byte("fixture-" + name)
		h := &tar.Header{Name: "tailscale_1.2.3_amd64/" + name, Size: int64(len(payload)), Mode: 0777}
		if variant == "symlink" && name == "tailscaled" {
			h.Typeflag = tar.TypeSymlink
			h.Linkname = "../../escape"
			h.Size = 0
			payload = nil
		}
		must(t, tw.WriteHeader(h))
		_, err := tw.Write(payload)
		must(t, err)
		if name == "tailscale" || name == "tailscaled" {
			r.Files[name] = store.SHA256Hex(payload)
		}
	}
	must(t, tw.Close())
	must(t, gz.Close())
	r.SHA256 = store.SHA256Hex(data.Bytes())
	return r, data.Bytes()
}

func TestDepsBoundedStageAndInterruption(t *testing.T) {
	for _, variant := range []string{"ok", "symlink", "duplicate", "missing", "interrupted"} {
		t.Run(variant, func(t *testing.T) {
			p := workspace(t)
			root, err := store.OpenRoot(p.StateDir, true)
			must(t, err)
			defer root.Close()
			r, data := fixture(t, variant)
			archive := filepath.Join(p.Root, "package")
			must(t, os.WriteFile(archive, data, 0600))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if variant == "interrupted" {
				cancel()
			}
			err = install(ctx, root, r, archive)
			if (err == nil) != (variant == "ok") {
				t.Fatalf("unexpected install outcome %v", err)
			}
			names, err := root.ReadDirNames(".")
			must(t, err)
			if variant != "ok" {
				if len(names) != 0 {
					t.Fatalf("leftovers %q", names)
				}
				return
			}
			names, err = root.ReadDirNames(r.Version)
			must(t, err)
			if len(names) != 3 {
				t.Fatalf("unexpected archive output %q", names)
			}
			for n := range r.Files {
				must(t, binselect.Verify(filepath.Join(root.Path(), r.Version), r, n, true))
			}
			if err = install(ctx, root, r, archive); err == nil {
				t.Fatal("overwrote immutable release")
			}
			dir := filepath.Join(root.Path(), r.Version)
			must(t, os.WriteFile(filepath.Join(dir, "tailscaled"), []byte("tampered"), 0700))
			if err := binselect.Verify(dir, r, "tailscaled", true); err == nil {
				t.Fatal("stale verified digest reused")
			}
			if _, err = os.Stat(filepath.Join(p.Root, "escape")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("extraction escaped")
			}
		})
	}
}

func TestDepsPinnedCatalog(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		entries := binselect.Catalog(arch)
		if len(entries) != 4 {
			t.Fatalf("missing %s catalog", arch)
		}
		for _, r := range entries {
			if r.Arch != arch || !store.IsSHA256(r.SHA256) || !store.IsSHA256(r.Files[r.Tool]) || r.Tool == "tailscale" && !store.IsSHA256(r.Files["tailscaled"]) {
				t.Fatalf("invalid pin %+v", r)
			}
		}
	}
	if len(binselect.Catalog(runtime.GOARCH)) == 0 {
		t.Fatal("unsupported architecture")
	}
}

func TestDepsUnsafeDirectoriesAndArchives(t *testing.T) {
	p := workspace(t)
	dir := t.TempDir()
	archive := filepath.Join(dir, "opaque-marker")
	must(t, os.WriteFile(archive, []byte("bad archive"), 0600))
	link := filepath.Join(dir, "linked")
	must(t, os.Symlink(archive, link))
	fifo := filepath.Join(dir, "fifo")
	must(t, unix.Mkfifo(fifo, 0600))
	for _, name := range []string{dir, link, fifo} {
		_, err := Manage(t.Context(), p, Request{Action: "install", Tool: "tailscale", File: name, DryRun: true})
		if err == nil || strings.Contains(err.Error(), dir) {
			t.Fatalf("unsafe input: %v", err)
		}
	}
	must(t, os.Mkdir(p.StateDir, 0700))
	must(t, os.Symlink(dir, filepath.Join(p.StateDir, "deps")))
	if _, err := Manage(t.Context(), p, Request{Action: "install", Tool: "tailscale", File: archive}); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("unsafe directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tailscale")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("state write followed symlink")
	}
}

func TestDepsStrictSelection(t *testing.T) {
	p := workspace(t)
	r, ok := binselect.Find("tailscale", "")
	if !ok {
		t.Fatal("missing release")
	}
	root, err := store.OpenRoot(binselect.Dir(p, r.Tool), true)
	must(t, err)
	defer root.Close()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, name := range []string{"tailscale", "tailscaled"} {
		must(t, os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0700))
	}
	version := `"` + r.Version + `"`
	for _, data := range []string{
		`{"previous":` + version + `}`,
		`{"current":` + version + `}`,
		`{"current":null,"previous":` + version + `}`,
		`{"current":` + version + `,"previous":null}`,
		`{"current":false,"previous":` + version + `}`,
		`{"current":` + version + `,"previous":[]}`,
		`{"current":"","previous":` + version + `,"extra":true}`,
		`{"Current":"","previous":` + version + `}`,
		`{"current":` + version + `,"current":"","previous":` + version + `}`,
		`{"current":"","previous":"","previ\u006fus":` + version + `}`,
	} {
		must(t, root.WriteFileAtomic("selected.json", []byte(data), 0600))
		if _, err := binselect.Read(p, r.Tool); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("selection %s: %v", data, err)
		}
		if UserspaceAvailable(p, store.DefaultTailscaleConfig()) {
			t.Fatalf("invalid selection fell through to PATH: %s", data)
		}
	}
	resolve := binselect.NewResolver(p)
	// An atomic replacement between lookups must not change the first
	// result, even if it was an error. A new operation sees the repair.
	if _, _, err := resolve("tailscale", ""); !errors.Is(err, binselect.ErrInvalid) {
		t.Fatalf("unexpected CLI error: %v", err)
	}
	must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Previous: r.Version}))
	if _, _, err := resolve("tailscaled", ""); !errors.Is(err, binselect.ErrInvalid) {
		t.Fatalf("selection changed during lookup: %v", err)
	}
	if !UserspaceAvailable(p, store.DefaultTailscaleConfig()) {
		t.Fatal("explicit PATH selection ignored")
	}
}

func TestDepsCheckReadsPairOnce(t *testing.T) {
	p := workspace(t)
	root, err := store.OpenRoot(binselect.Dir(p, "tailscale"), true)
	must(t, err)
	defer root.Close()
	must(t, root.WriteFileAtomic("selected.json", []byte(`{"current":null}`), 0600))
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	must(t, err)
	defer unix.Close(fd)
	// Observe both open and close so repeated opens cannot coalesce.
	_, err = unix.InotifyAddWatch(fd, filepath.Join(root.Path(), "selected.json"), unix.IN_OPEN|unix.IN_CLOSE_NOWRITE)
	must(t, err)
	report, err := Check(t.Context(), p, "gate")
	must(t, err)
	var events [8 * unix.SizeofInotifyEvent]byte
	if n, err := unix.Read(fd, events[:]); err != nil || n != 2*unix.SizeofInotifyEvent {
		t.Fatalf("expected one open and close, got %d event bytes: %v", n, err)
	}
	if report.Binaries[1].Status != "invalid_managed" || report.Binaries[2].Status != "invalid_managed" {
		t.Fatalf("inconsistent managed errors: %+v", report)
	}
	config, err := store.OpenRoot(p.ConfigDir, true)
	must(t, err)
	defer config.Close()
	cfg := store.DefaultTailscaleConfig()
	cfg.Mode = "userspace"
	cfg.Userspace.TailscaledBinary = filepath.Join(p.Root, "missing-daemon")
	must(t, store.WriteTailscaleConfig(config, cfg))
	report, err = Check(t.Context(), p, "gate")
	must(t, err)
	if report.Binaries[1].Status != "invalid_managed" || report.Binaries[2].Source != "configured" || report.Binaries[2].Status != "missing" {
		t.Fatalf("managed error masked configured daemon: %+v", report)
	}
	_, err = unix.Read(fd, events[:])
	must(t, err)
	cfg.Userspace.TailscaleBinary = filepath.Join(p.Root, "missing-cli")
	must(t, store.WriteTailscaleConfig(config, cfg))
	report, err = Check(t.Context(), p, "gate")
	must(t, err)
	if report.Binaries[1].Source != "configured" || report.Binaries[2].Source != "configured" {
		t.Fatalf("explicit paths ignored: %+v", report)
	}
	if _, err := unix.Read(fd, events[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("explicit paths should not read selection: %v", err)
	}
}
