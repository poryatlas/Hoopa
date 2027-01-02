// Package binselect resolves official tools without downloading or installing them.
package binselect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
)

const MaxExecutable = 128 << 20

type Release struct {
	Tool    string            `json:"tool"`
	Version string            `json:"version"`
	Arch    string            `json:"arch"`
	SHA256  string            `json:"sha256"`
	Files   map[string]string `json:"-"`
}

func (r Release) URL() string {
	return fmt.Sprintf("https://github.com/MetaCubeX/mihomo/releases/download/v%s/mihomo-%s-%s-v%s.gz", r.Version, runtime.GOOS, r.Arch, r.Version)
}

// Keep the preferred release first per tool. Archive pins come from the official
// GitHub release assets' digest.
// File pins were computed after checking each archive, for reuse without network.
var catalog = []Release{
	{"mihomo", "1.19.36", "amd64", "05b3d60ccfd828ce62f5b70e1e24f15b8e4cda312e4795d82775ed3ce0c0ffcf", map[string]string{
		"mihomo": "63e07c9ba9de49c6f5433bfeb4690a4b79e7542f1c8f50f14d708b3399fbeff9",
	}},
	{"mihomo", "1.19.36", "arm64", "8ded8c0519e8c10cecdc0e41f1317e798c47947f7337c91a562600ab3ce60925", map[string]string{
		"mihomo": "12cbf5bb870769a50ca876c75220569ccb415e2aac1c2a0c23c289a1a5c778f5",
	}},
	{"mihomo", "1.19.35", "amd64", "1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a", map[string]string{
		"mihomo": "0f3f476f9d3ae85bc8f95fe397af7ab822a1c4548a66a2e60d5de176d0c92f4a",
	}},
	{"mihomo", "1.19.35", "arm64", "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94", map[string]string{
		"mihomo": "482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13",
	}},
}

func Catalog(arch string) []Release {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return nil
	}
	var out []Release
	for _, r := range catalog {
		if r.Arch == arch {
			if r.Files != nil {
				files := make(map[string]string, len(r.Files))
				for k, v := range r.Files {
					files[k] = v
				}
				r.Files = files
			}
			out = append(out, r)
		}
	}
	return out
}

func Find(tool, version string) (Release, bool) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return Release{}, false
	}
	for _, r := range catalog {
		if r.Tool == tool && r.Arch == runtime.GOARCH && (version == "" || version == r.Version) {
			if r.Files != nil {
				files := make(map[string]string, len(r.Files))
				for k, v := range r.Files {
					files[k] = v
				}
				r.Files = files
			}
			return r, true
		}
	}
	return Release{}, false
}

type Selection struct {
	Current  string `json:"current"`
	Previous string `json:"previous"`
}

// An explicit empty string means PATH. Missing, null or ambiguous fields
// must never silently select an executable outside the managed directory.
func (s *Selection) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ErrInvalid
	}
	fields := make(map[string]string, 2)
	for dec.More() {
		key, err := dec.Token()
		if err != nil || (key != "current" && key != "previous") {
			return ErrInvalid
		}
		name := key.(string)
		if _, duplicate := fields[name]; duplicate {
			return ErrInvalid
		}
		value, err := dec.Token()
		version, ok := value.(string)
		if err != nil || !ok {
			return ErrInvalid
		}
		fields[name] = version
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(fields) != 2 {
		return ErrInvalid
	}
	*s = Selection{Current: fields["current"], Previous: fields["previous"]}
	return nil
}

func Dir(p store.Paths, tool string) string { return filepath.Join(p.StateDir, "deps", tool) }

var ErrInvalid = fmt.Errorf("%w: invalid managed dependency or selection", store.ErrValidation)

func Read(p store.Paths, tool string) (Selection, error) {
	var s Selection
	if p.StateDir == "" {
		return s, nil
	}
	state, err := store.OpenDiagnosticRoot(p.StateDir)
	if err != nil {
		return s, ErrInvalid
	}
	if state == nil {
		return s, nil
	}
	defer state.Close()
	root, err := state.OpenDir("deps/" + tool)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, ErrInvalid
	}
	defer root.Close()
	if err = root.ReadJSON("selected.json", &s); errors.Is(err, fs.ErrNotExist) {
		return Selection{}, nil
	}
	_, current := Find(tool, s.Current)
	_, previous := Find(tool, s.Previous)
	if err != nil || !current || !previous || s.Current == s.Previous {
		return Selection{}, ErrInvalid
	}
	return s, nil
}

// Resolve never falls back to PATH if a configured or managed binary fails.
func Resolve(p store.Paths, name, configured string) (path, source string, err error) {
	return NewResolver(p)(name, configured)
}

// NewResolver resolves a tool from an explicit configured path, a managed
// selection, or PATH. Read managed state lazily so explicit paths never
// require access to managed state.
func NewResolver(p store.Paths) func(name, configured string) (path, source string, err error) {
	return func(name, configured string) (path, source string, err error) {
		if configured != "" && configured != name {
			path, err = exec.LookPath(configured)
			return path, "configured", err
		}
		s, err := Read(p, name)
		if err != nil {
			return "", "managed", err
		}
		return s.lookup(p, name)
	}
}

func (s Selection) lookup(p store.Paths, name string) (path, source string, err error) {
	if s.Current == "" {
		path, err = exec.LookPath(name)
		return path, "path", err
	}
	r, ok := Find(name, s.Current)
	if !ok {
		return "", "managed", ErrInvalid
	}
	path = filepath.Join(Dir(p, name), r.Version, name)
	if err := Verify(filepath.Dir(path), r, name, false); err != nil {
		return "", "managed", err
	}
	path, err = exec.LookPath(path)
	return path, "managed", err
}

// ResolveForLaunch rechecks the pinned executable before launching it.
func ResolveForLaunch(p store.Paths, name, configured string) (string, error) {
	path, _, err := Resolve(p, name, configured)
	if err != nil {
		return "", err
	}
	return path, verifyManagedLaunch(p, name, path)
}

func verifyManagedLaunch(p store.Paths, name, path string) error {
	if p.StateDir == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if filepath.Dir(dir) != Dir(p, name) {
		return nil
	}
	r, ok := Find(name, filepath.Base(dir))
	if !ok || filepath.Base(path) != name {
		return ErrInvalid
	}
	return Verify(dir, r, name, true)
}

func Digest(src io.Reader, limit int64) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(src, limit+1))
	if err != nil || n > limit {
		return "", ErrInvalid
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Remember at most one verified inode per program. Linux and Darwin update
// ctime on content, owner and mode changes, including attempts to restore an
// earlier mtime.
type verifiedFile struct {
	Digest   string
	Dev, Ino uint64
	Size     int64
	Change   syscall.Timespec
}

var verified sync.Map // executable name -> verifiedFile

// Verify checks only private regular files, never symlinks or hard links.
func Verify(dir string, r Release, name string, hash bool) error {
	root, err := store.OpenRoot(dir, false)
	if err != nil {
		return ErrInvalid
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY)
	if err != nil {
		return ErrInvalid
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || stat.Mode() != 0700 || stat.Size() > MaxExecutable || stat.Size() == 0 {
		return ErrInvalid
	}
	st := stat.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return ErrInvalid
	}
	if hash {
		key := verifiedFile{r.Files[name], uint64(st.Dev), st.Ino, st.Size, platform.ChangeTime(st)}
		if prev, ok := verified.Load(name); ok && prev == key {
			return nil
		}
		digest, err := Digest(f, MaxExecutable)
		if err != nil || digest != key.Digest {
			return ErrInvalid
		}
		verified.Store(name, key)
	}
	return nil
}
