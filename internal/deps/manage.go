package deps

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type Request struct {
	Action, Tool, Release, File string
	DryRun, NoSelect            bool
}

type Result struct {
	Action    string   `json:"action"`
	Tool      string   `json:"tool"`
	Release   string   `json:"release,omitempty"`
	Previous  string   `json:"previous,omitempty"`
	Source    string   `json:"source,omitempty"`
	SHA256    string   `json:"sha256,omitempty"`
	Target    string   `json:"target,omitempty"`
	DryRun    bool     `json:"dry_run"`
	Changed   bool     `json:"changed"`
	Selection string   `json:"selection"`
	Pruned    []string `json:"pruned,omitempty"`
}

type Entry struct {
	binselect.Release
	Status   string `json:"status"`
	Selected bool   `json:"selected"`
	Previous bool   `json:"previous"`
}

func List(paths store.Paths) ([]Entry, error) {
	var entries []Entry
	for _, r := range binselect.Catalog(runtime.GOARCH) {
		sel, err := binselect.Read(paths, r.Tool)
		if err != nil {
			return nil, err
		}
		status, err := installed(paths, r)
		if err != nil {
			status = "invalid"
		}
		entries = append(entries, Entry{r, status, r.Version == sel.Current, r.Version == sel.Previous})
	}
	return entries, nil
}

func installed(p store.Paths, r binselect.Release) (string, error) {
	path := filepath.Join(binselect.Dir(p, r.Tool), r.Version)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return "available", nil
	}
	root, err := store.OpenDiagnosticRoot(path)
	if err != nil || root == nil {
		return "", binselect.ErrInvalid
	}
	defer root.Close()
	var receipt binselect.Release
	if root.ReadJSON("installed.json", &receipt) != nil || receipt.Tool != r.Tool || receipt.Arch != r.Arch || receipt.Version != r.Version || receipt.SHA256 != r.SHA256 {
		return "", binselect.ErrInvalid
	}
	for name := range r.Files {
		if err := binselect.Verify(path, r, name, true); err != nil {
			return "", err
		}
		if _, err := exec.LookPath(filepath.Join(path, name)); err != nil {
			return "", invalid("managed tool is not executable; check mount permissions")
		}
	}
	return "installed", nil
}

func version(v string) string {
	if v == "" {
		return "path"
	}
	return v
}

// Manage never edits user config, restarts processes or changes identities.
// Each switch publishes the current and previous selection together.
func Manage(ctx context.Context, p store.Paths, q Request) (out Result, err error) {
	defer func() {
		// Do not pass paths, signed download redirects or validation output through.
		var safe safeError
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		} else if err != nil && !errors.As(err, &safe) && err != binselect.ErrInvalid {
			err = invalid("dependency operation failed; inspect permissions, free space and selection")
		}
	}()
	if _, ok := binselect.Find(q.Tool, ""); !ok {
		return out, invalid("unsupported dependency or architecture")
	}
	if q.Action != "install" && q.Action != "update" && (q.File != "" || q.NoSelect) {
		return out, invalid("--file and --no-select require install or update")
	}
	if err := p.PrecheckStateOwner(); err != nil {
		return out, invalid("cannot verify workspace ownership")
	}
	var root *store.Root
	if !q.DryRun {
		if q.Action == "prune" {
			guard, err := p.LockDaemon()
			if err != nil {
				return out, invalid("stop the workspace daemon before pruning")
			}
			defer guard.Close()
		}
		// Never follow a symlink in any state or dependency directory.
		for _, path := range []string{p.StateDir, filepath.Join(p.StateDir, "deps"), binselect.Dir(p, q.Tool)} {
			if root != nil {
				root.Close()
			}
			dir, err := store.OpenRoot(path, true)
			if err != nil {
				return out, invalid("private dependency directories required")
			}
			root = dir
		}
		defer root.Close()
		if err := unix.Flock(root.FD(), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return out, invalid("another dependency operation is in progress")
		}
	}
	sel, err := binselect.Read(p, q.Tool)
	if err != nil {
		return out, err
	}
	out = Result{Action: q.Action, Tool: q.Tool, DryRun: q.DryRun, Previous: version(sel.Current), Selection: version(sel.Current)}
	switch q.Action {
	case "prune":
		return prune(ctx, p, root, q, sel, out)
	case "rollback":
		if q.Release != "" || (sel.Current == "" && sel.Previous == "") {
			return out, invalid("no previous selection or unexpected release")
		}
		q.Release = version(sel.Previous)
	case "use":
		if q.Release == "" {
			return out, invalid("use requires --release")
		}
	case "install", "update":
		if q.Release == "path" {
			return out, invalid("use --release path to return to PATH")
		}
	default:
		return out, invalid("unknown dependency action")
	}
	next := ""
	if q.Release == "path" {
		out.Release, out.Source, out.Target = "path", "path", "PATH"
	} else {
		r, ok := binselect.Find(q.Tool, q.Release)
		if !ok {
			return out, invalid("unknown pinned release; see hoopa deps list")
		}
		next = r.Version
		out.Release, out.SHA256, out.Source = r.Version, r.SHA256, r.URL()
		out.Target = filepath.Join("state", "deps", q.Tool, r.Version)
		status, err := installed(p, r)
		if err != nil {
			return out, err
		}
		missing := status == "available"
		if q.File != "" {
			out.Source = "local"
			if q.DryRun || !missing {
				src, err := source(ctx, r, q.File)
				if err != nil {
					return out, err
				}
				defer src.Close()
				if err = verifyArchive(src, io.Discard, r.SHA256); err != nil {
					return out, err
				}
			}
		}
		if missing {
			if q.Action != "install" && q.Action != "update" {
				return out, invalid("release not installed")
			}
			out.Changed = true
			if !q.DryRun {
				if err := install(ctx, root, r, q.File); err != nil {
					return out, err
				}
				if status, err := installed(p, r); err != nil || status != "installed" {
					return out, binselect.ErrInvalid
				}
			}
		}
		if q.NoSelect {
			return out, nil
		}
		if !q.DryRun && q.Tool == "mihomo" && next != sel.Current {
			if err := validateActive(ctx, p, filepath.Join(root.Path(), next, "mihomo")); err != nil {
				return out, invalid("cannot validate the selected Mihomo against the active snapshot; selection unchanged")
			}
		}
	}
	if next == sel.Current {
		return out, nil
	}
	out.Selection = version(next)
	out.Changed = true
	if q.DryRun {
		return out, nil
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	return out, root.WriteJSONAtomic("selected.json", binselect.Selection{Current: next, Previous: sel.Current})
}

func validateActive(ctx context.Context, p store.Paths, path string) error {
	state, err := store.OpenRoot(p.StateDir, false)
	if err != nil {
		return err
	}
	defer state.Close()
	st, err := store.ReadRuntimeState(state, p.ConfigDir)
	if err != nil || st.ActiveSnapshotID == "" {
		return err
	}
	bundle, err := store.ReadSnapshot(state, st.ActiveSnapshotID)
	if err != nil {
		return err
	}
	f, _, err := core.OpenMihomoBinary(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scratch, err := store.OpenRoot(p.TmpDir, true)
	if err != nil {
		return err
	}
	defer scratch.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return compiler.Validate(ctx, scratch, f, bundle, nil)
}

// Destructive cleanup only runs with the daemon excluded. Protect even stale
// process records and pending Gate cleanup, not just the selected version.
func prune(ctx context.Context, p store.Paths, root *store.Root, q Request, sel binselect.Selection, out Result) (Result, error) {
	if _, ok := binselect.Find(q.Tool, q.Release); !ok {
		return out, invalid("unknown release")
	}
	lock, err := p.LockConfigReadOnly(ctx)
	if err != nil {
		return out, invalid("cannot verify dependency references")
	}
	defer lock.Close()
	cfg, cErr := lock.LoadConfig()
	ts, _, tErr := store.LoadTailscaleConfig(lock.Root())
	state, sErr := store.OpenDiagnosticRoot(p.StateDir)
	if state != nil {
		defer state.Close()
	}
	proc, pErr := core.ReadRuntime(state)
	gate, _, gErr := store.ReadGateRuntimeState(state)
	if errors.Join(cErr, tErr, sErr, pErr, gErr) != nil {
		return out, invalid("cannot verify process or configuration references")
	}
	refs := []string{cfg.Core.Binary, ts.Userspace.EffectiveTailscaleBinary(), ts.Userspace.EffectiveTailscaledBinary(), gate.TailscaleBinary, gate.TailscaledBinary}
	if proc != nil {
		refs = append(refs, proc.ExePath)
	}
	for _, r := range binselect.Catalog(runtime.GOARCH) {
		if r.Tool != q.Tool || q.Release != "" && r.Version != q.Release {
			continue
		}
		if r.Version == sel.Current || r.Version == sel.Previous && q.Release == "" {
			if q.Release != "" {
				return out, invalid("cannot prune the selected release")
			}
			continue
		}
		status, err := installed(p, r)
		if err != nil {
			return out, err
		}
		if status != "installed" {
			continue
		}
		dir := filepath.Join(binselect.Dir(p, q.Tool), r.Version)
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != len(r.Files)+1 {
			return out, invalid("unexpected files in managed directory")
		}
		for name := range r.Files {
			st, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				return out, binselect.ErrInvalid
			}
			for _, ref := range refs {
				path, err := exec.LookPath(ref)
				if err != nil {
					continue
				}
				if other, err := os.Stat(path); err == nil && os.SameFile(st, other) {
					return out, invalid("release still referenced by configuration, PATH or runtime")
				}
			}
		}
		out.Pruned = append(out.Pruned, r.Version)
		out.Changed = true
		if q.DryRun {
			continue
		}
		// Pin against concurrent execution, including a process surviving a
		// daemon crash. Linux refuses writable opens of active executables
		// with ETXTBSY. Never write to or truncate these descriptors.
		for name := range r.Files {
			fd, err := unix.Openat(root.FD(), filepath.Join(r.Version, name), unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_WRONLY, 0)
			if err != nil {
				return out, invalid("release may still be running")
			}
			defer unix.Close(fd)
		}
		if r.Version == sel.Previous {
			sel.Previous = ""
			if sel.Current == "" {
				err = root.RemoveFile("selected.json")
			} else {
				err = root.WriteJSONAtomic("selected.json", sel)
			}
			if err != nil {
				return out, err
			}
		}
		// Retire the whole version at once so an interruption between
		// unlinks cannot strand a half-installed pair at a release path.
		retired := ".prune-" + rand.Text()
		if err := root.Rename(r.Version, retired); err != nil {
			return out, err
		}
		if err := root.RemoveFile(filepath.Join(retired, "installed.json")); err != nil {
			return out, err
		}
		for name := range r.Files {
			if err := root.RemoveFile(filepath.Join(retired, name)); err != nil {
				return out, err
			}
		}
		if err := root.RemoveDir(retired); err != nil {
			return out, err
		}
	}
	return out, nil
}
