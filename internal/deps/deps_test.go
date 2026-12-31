package deps

import (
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
	for scenario, want := range map[string]string{"auto": "", "external": "", "managed": "mihomo"} {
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
	for _, retired := range []string{"gate", "host", "outbound"} {
		if ValidScenario(retired) {
			t.Fatalf("retired scenario %q must not be valid", retired)
		}
		if _, err := Check(t.Context(), p, retired); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("retired scenario %q: want validation error, got %v", retired, err)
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
	cfg := store.DefaultConfig()
	cfg.Core.Binary = filepath.Join(p.Root, "opaque-user-controlled-value")
	must(t, store.WriteConfig(root, cfg))
	must(t, root.WriteFileAtomic(store.RoutesFile, []byte("schema_version: v1\nroutes: [{name: private, type: pinned, listen_port: 28181, target: ring}]\n"), 0600))
	report, err = Check(t.Context(), p, "auto")
	must(t, err)
	data, err := json.Marshal(report)
	must(t, err)
	if report.Ready || !report.Binaries[0].Required || bytes.Contains(data, []byte(p.Root)) || bytes.Contains(data, []byte("opaque-user-controlled-value")) {
		t.Fatalf("managed report: %s", data)
	}
}

func TestDepsReadOnlyPrecedence(t *testing.T) {
	p := workspace(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	marker := filepath.Join(dir, "executed")
	for _, name := range []string{"mihomo", "custom"} {
		must(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho executed > '"+marker+"'\n"), 0700))
	}
	if got, src, err := binselect.Resolve(p, "mihomo", ""); err != nil || src != "path" || got != filepath.Join(dir, "mihomo") {
		t.Fatalf("PATH not used: %q %q %v", got, src, err)
	}
	report, err := Check(t.Context(), p, "managed")
	must(t, err)
	if report.Ready || report.Binaries[0].Status != "wrong_architecture" {
		t.Fatalf("unexpected program accepted: %+v", report)
	}
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("diagnostic executed a program")
	}
	r, ok := binselect.Find("mihomo", "")
	if !ok {
		if runtime.GOOS != "darwin" || len(binselect.Catalog(runtime.GOARCH)) != 0 {
			t.Fatal("missing release")
		}
		root, err := store.OpenRoot(binselect.Dir(p, "mihomo"), true)
		must(t, err)
		defer root.Close()
		must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: "1.19.36"}))
		if _, _, err := binselect.Resolve(p, "mihomo", ""); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unpinned managed selection did not fail closed: %v", err)
		}
		target, err := root.CreateDir("1.19.36")
		must(t, err)
		defer target.Close()
		must(t, os.WriteFile(filepath.Join(target.Path(), "mihomo"), []byte("fixture"), 0700))
		if _, _, err := binselect.Resolve(p, "mihomo", ""); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unpinned managed binary accepted: %v", err)
		}
		if _, err := binselect.ResolveForLaunch(p, "mihomo", ""); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unpinned mihomo accepted at launch: %v", err)
		}
		if _, err := Manage(t.Context(), p, Request{Tool: "mihomo", Action: "use", Release: "1.19.36"}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("unpinned release use accepted: %v", err)
		}
		must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: "../../unknown"}))
		if _, _, err := binselect.Resolve(p, "mihomo", ""); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unsafe selection fell through to PATH: %v", err)
		}
		custom := filepath.Join(dir, "custom")
		if got, src, err := binselect.Resolve(p, "mihomo", custom); err != nil || src != "configured" || got != custom {
			t.Fatalf("explicit path should override managed selection: %q %q %v", got, src, err)
		}
		return
	}
	root, err := store.OpenRoot(binselect.Dir(p, r.Tool), true)
	must(t, err)
	defer root.Close()
	must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: r.Version}))
	if _, _, err := binselect.Resolve(p, "mihomo", ""); err == nil {
		t.Fatal("missing managed binary fell through to PATH")
	}
	target, err := root.CreateDir(r.Version)
	must(t, err)
	defer target.Close()
	must(t, os.WriteFile(filepath.Join(target.Path(), "mihomo"), []byte("fixture"), 0700))
	if got, src, err := binselect.Resolve(p, "mihomo", ""); err != nil || src != "managed" || got != filepath.Join(target.Path(), "mihomo") {
		t.Fatalf("wrong managed resolution: %q %q %v", got, src, err)
	}
	if _, err := binselect.ResolveForLaunch(p, "mihomo", ""); err == nil {
		t.Fatal("tampered mihomo accepted at launch")
	}
	if _, err = Manage(t.Context(), p, Request{Tool: r.Tool, Action: "use", Release: r.Version}); err == nil {
		t.Fatal("tampered release accepted")
	}
	must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: "../../unknown"}))
	if _, _, err := binselect.Resolve(p, "mihomo", ""); err == nil {
		t.Fatal("unsafe selection fell through to PATH")
	}
	custom := filepath.Join(dir, "custom")
	if got, src, err := binselect.Resolve(p, "mihomo", custom); err != nil || src != "configured" || got != custom {
		t.Fatalf("explicit path should override managed selection: %q %q %v", got, src, err)
	}
}

func TestDepsDryRunRefusalAndConcurrency(t *testing.T) {
	p := workspace(t)
	q := Request{Tool: "mihomo", Action: "install", DryRun: true}
	entries := binselect.Catalog(runtime.GOARCH)
	if len(entries) == 0 {
		if runtime.GOOS != "darwin" {
			t.Fatalf("missing pinned mihomo catalog on %s/%s", runtime.GOOS, runtime.GOARCH)
		}
		if _, err := Manage(t.Context(), p, q); !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), "unsupported") {
			t.Fatalf("unpinned darwin dry-run did not fail closed: %v", err)
		}
		if _, err := Manage(t.Context(), p, Request{Tool: "tailscale", Action: "install", DryRun: true}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("invalid target not rejected: %v", err)
		}
		if _, err := os.Stat(p.StateDir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("dry-run wrote state")
		}
		root, err := store.OpenRoot(binselect.Dir(p, q.Tool), true)
		must(t, err)
		defer root.Close()
		old := binselect.Selection{Current: "1.19.36"}
		must(t, root.WriteJSONAtomic("selected.json", old))
		if _, err := binselect.Read(p, q.Tool); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unpinned selection was not rejected: %v", err)
		}
		q.File = filepath.Join(t.TempDir(), "private-archive-path")
		must(t, os.WriteFile(q.File, []byte("bad package"), 0600))
		for _, dry := range []bool{true, false} {
			q.DryRun = dry
			if _, err := Manage(t.Context(), p, q); !errors.Is(err, store.ErrValidation) || strings.Contains(err.Error(), q.File) {
				t.Fatalf("unpinned local archive error %v", err)
			}
		}
		if _, err := Manage(t.Context(), p, Request{Action: "prune", Tool: q.Tool, Release: old.Current}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("unpinned prune did not fail closed: %v", err)
		}
		ringRoot, err := openRingRoot(p, true)
		must(t, err)
		if _, err := ManageRing(t.Context(), p, Request{Action: "prune", Tool: binselect.RingTool}); err == nil || !strings.Contains(err.Error(), "in progress") {
			ringRoot.Close()
			t.Fatalf("concurrent Ring writer not rejected: %v", err)
		}
		must(t, ringRoot.Close())
		lock, err := p.LockDaemon()
		must(t, err)
		defer lock.Close()
		if _, err := Manage(t.Context(), p, Request{Action: "prune", Tool: q.Tool}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("prune while daemon alive did not fail closed: %v", err)
		}
		if _, err := ManageRing(t.Context(), p, Request{Action: "prune", Tool: binselect.RingTool}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("Ring prune while daemon alive did not fail closed: %v", err)
		}
		var saved binselect.Selection
		must(t, root.ReadJSON("selected.json", &saved))
		if saved != old {
			t.Fatalf("previous selection altered %+v", saved)
		}
		return
	}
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
	old := binselect.Selection{Current: entries[len(entries)-1].Version}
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
	payload := []byte("fixture-mihomo-binary")
	r := binselect.Release{
		Tool:    "mihomo",
		Version: "1.2.3",
		Arch:    runtime.GOARCH,
		Files:   map[string]string{"mihomo": store.SHA256Hex(payload)},
	}
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	_, err := gz.Write(payload)
	must(t, err)
	must(t, gz.Close())
	r.SHA256 = store.SHA256Hex(data.Bytes())
	if variant == "bad_digest" {
		r.Files["mihomo"] = strings.Repeat("a", 64)
	}
	if variant == "bad_archive" {
		return r, []byte("not-gzip")
	}
	return r, data.Bytes()
}

func TestDepsBoundedStageAndInterruption(t *testing.T) {
	for _, variant := range []string{"ok", "bad_digest", "bad_archive", "interrupted"} {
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
			if len(names) != 2 {
				t.Fatalf("unexpected archive output %q", names)
			}
			must(t, binselect.Verify(filepath.Join(root.Path(), r.Version), r, "mihomo", true))
			if err = install(ctx, root, r, archive); err == nil {
				t.Fatal("overwrote immutable release")
			}
			dir := filepath.Join(root.Path(), r.Version)
			must(t, os.WriteFile(filepath.Join(dir, "mihomo"), []byte("tampered"), 0700))
			if err := binselect.Verify(dir, r, "mihomo", true); err == nil {
				t.Fatal("stale verified digest reused")
			}
		})
	}
}

func TestDepsPinnedCatalog(t *testing.T) {
	if _, ok := binselect.Find("tailscale", ""); ok {
		t.Fatal("legacy tailscale release still in catalog")
	}
	if len(binselect.Catalog(runtime.GOARCH)) == 0 {
		if runtime.GOOS != "darwin" {
			t.Fatal("unsupported architecture")
		}
		for _, arch := range []string{"amd64", "arm64"} {
			if entries := binselect.Catalog(arch); len(entries) != 0 {
				t.Fatalf("unpinned darwin build exposed %s catalog entries: %+v", arch, entries)
			}
		}
		if _, ok := binselect.Find("mihomo", ""); ok {
			t.Fatal("unpinned darwin build resolved mihomo release")
		}
		if _, ok := binselect.Find("mihomo", "1.19.36"); ok {
			t.Fatal("unpinned darwin build resolved pinned mihomo version")
		}
		p := workspace(t)
		entries, err := List(p)
		must(t, err)
		if len(entries) != 0 {
			t.Fatalf("unpinned darwin list returned %+v", entries)
		}
		if _, err := Manage(t.Context(), p, Request{Tool: "mihomo", Action: "install", DryRun: true}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("unpinned darwin install dry-run did not fail closed: %v", err)
		}
		return
	}
	wantCount := 2
	if runtime.GOOS == "darwin" {
		wantCount = 1
	}
	for _, arch := range []string{"amd64", "arm64"} {
		entries := binselect.Catalog(arch)
		if len(entries) != wantCount {
			t.Fatalf("unexpected %s catalog count %d", arch, len(entries))
		}
		for _, r := range entries {
			if r.Tool != "mihomo" || r.Arch != arch || !store.IsSHA256(r.SHA256) || !store.IsSHA256(r.Files[r.Tool]) {
				t.Fatalf("invalid pin %+v", r)
			}
		}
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
		_, err := Manage(t.Context(), p, Request{Action: "install", Tool: "mihomo", File: name, DryRun: true})
		if err == nil || strings.Contains(err.Error(), dir) {
			t.Fatalf("unsafe input: %v", err)
		}
		if src, err := source(t.Context(), binselect.Release{Tool: "mihomo"}, name); err == nil || strings.Contains(err.Error(), dir) {
			if src != nil {
				_ = src.Close()
			}
			t.Fatalf("unsafe local archive accepted: %v", err)
		}
	}
	must(t, os.Mkdir(p.StateDir, 0700))
	must(t, os.Symlink(dir, filepath.Join(p.StateDir, "deps")))
	if _, err := Manage(t.Context(), p, Request{Action: "install", Tool: "mihomo", File: archive}); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("unsafe directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mihomo")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("state write followed symlink")
	}
}

func TestDepsStrictSelection(t *testing.T) {
	p := workspace(t)
	r, ok := binselect.Find("mihomo", "")
	ver := r.Version
	if !ok {
		if runtime.GOOS != "darwin" || len(binselect.Catalog(runtime.GOARCH)) != 0 {
			t.Fatal("missing release")
		}
		ver = "1.19.36"
	}
	root, err := store.OpenRoot(binselect.Dir(p, "mihomo"), true)
	must(t, err)
	defer root.Close()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	must(t, os.WriteFile(filepath.Join(dir, "mihomo"), []byte("fixture"), 0700))
	version := `"` + ver + `"`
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
		var parsed binselect.Selection
		if err := json.Unmarshal([]byte(data), &parsed); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unmarshal selection %s: %v", data, err)
		}
		must(t, root.WriteFileAtomic("selected.json", []byte(data), 0600))
		if _, err := binselect.Read(p, "mihomo"); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("selection %s: %v", data, err)
		}
		if _, _, err := binselect.Resolve(p, "mihomo", ""); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("invalid selection fell through to PATH: %s (%v)", data, err)
		}
	}
	must(t, root.WriteJSONAtomic("selected.json", binselect.Selection{Previous: ver}))
	if !ok {
		if _, err := binselect.Read(p, "mihomo"); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unpinned previous selection accepted: %v", err)
		}
		if _, _, err := binselect.Resolve(p, "mihomo", ""); !errors.Is(err, binselect.ErrInvalid) {
			t.Fatalf("unpinned previous selection fell through to PATH: %v", err)
		}
		must(t, root.RemoveFile("selected.json"))
	}
	if got, src, err := binselect.Resolve(p, "mihomo", ""); err != nil || src != "path" || got != filepath.Join(dir, "mihomo") {
		t.Fatalf("explicit PATH selection ignored: %q %q %v", got, src, err)
	}
}
