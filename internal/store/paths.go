package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	PrivateDirMode   fs.FileMode = 0o700
	PrivateFileMode  fs.FileMode = 0o600
	ReadOnlyDirMode  fs.FileMode = 0o500
	ReadOnlyFileMode fs.FileMode = 0o400
)

var ErrValidation = errors.New("validation failed")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrValidation, fmt.Sprintf(format, args...))
}

var (
	umaskOnce sync.Once
	origUmask int
)

var systemTmpDir = "/tmp"

func init() {
	if runtime.GOOS == "darwin" {
		systemTmpDir = "/private/tmp"
	}
}

// InitProcessUmask runs before CLI dispatch on every Hoopa process startup.
func InitProcessUmask() {
	umaskOnce.Do(func() { origUmask = unix.Umask(0o077) })
}

// OrigUmask is the caller's mask captured by InitProcessUmask.
func OrigUmask() int { return origUmask }

// Paths holds the canonical role directories selected at process startup.
// Root is non-empty in redirected mode.
type Paths struct {
	Root            string
	ConfigDir       string
	StateDir        string
	CacheDir        string
	RuntimeDir      string
	TmpDir          string
	RuntimeFallback bool
}

func (p Paths) RingConfigPath() string  { return filepath.Join(p.ConfigDir, RingConfigFile) }
func (p Paths) RingStateDir() string    { return filepath.Join(p.StateDir, "ring") }
func (p Paths) RingIdentityDir() string { return filepath.Join(p.RingStateDir(), "node") }
func (p Paths) RingLockPath() string    { return filepath.Join(p.RingIdentityDir(), ".identity.lock") }

func ResolvePaths(homeFlag string) (Paths, error) {
	home := homeFlag
	if home == "" {
		home = os.Getenv("HOOPA_HOME")
	}
	if home != "" {
		return redirectedPaths(home)
	}
	return xdgPaths()
}

func redirectedPaths(home string) (Paths, error) {
	root, _, err := canonicalDir(home)
	if err != nil {
		return Paths{}, err
	}
	paths := Paths{
		Root:       root,
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		CacheDir:   filepath.Join(root, "cache"),
		RuntimeDir: filepath.Join(root, "runtime"),
		TmpDir:     filepath.Join(root, "tmp"),
	}
	for _, dir := range paths.roleDirs() {
		canonical, _, err := canonicalDir(dir)
		if err != nil {
			return Paths{}, err
		}
		if canonical != dir {
			return Paths{}, invalidf("redirected role directory %q is a symlink", dir)
		}
	}
	return paths, validateDisjoint(paths.roleDirs())
}

func xdgPaths() (Paths, error) {
	home := os.Getenv("HOME")
	// XDG base directory variables are absolute paths.
	base := func(key, fallback string) (string, error) {
		if dir := os.Getenv(key); filepath.IsAbs(dir) {
			return dir, nil
		}
		if !filepath.IsAbs(home) {
			return "", invalidf("%s requires an absolute HOME or XDG base", key)
		}
		return filepath.Join(home, fallback), nil
	}
	configBase, err := base("XDG_CONFIG_HOME", ".config")
	if err != nil {
		return Paths{}, err
	}
	stateBase, err := base("XDG_STATE_HOME", ".local/state")
	if err != nil {
		return Paths{}, err
	}
	cacheBase, err := base("XDG_CACHE_HOME", ".cache")
	if err != nil {
		return Paths{}, err
	}

	var paths Paths
	if paths.ConfigDir, _, err = canonicalDir(filepath.Join(configBase, "hoopa", "config")); err != nil {
		return Paths{}, err
	}
	if paths.StateDir, _, err = canonicalDir(filepath.Join(stateBase, "hoopa", "state")); err != nil {
		return Paths{}, err
	}
	configHash, stateHash := pathHash(paths.ConfigDir), pathHash(paths.StateDir)
	if paths.CacheDir, _, err = canonicalDir(filepath.Join(cacheBase, "hoopa", "cache", configHash)); err != nil {
		return Paths{}, err
	}
	if err := validateDisjoint([]string{paths.ConfigDir, paths.StateDir, paths.CacheDir}); err != nil {
		return Paths{}, err
	}

	runtimeBase := os.Getenv("XDG_RUNTIME_DIR")
	if filepath.IsAbs(runtimeBase) {
		paths.RuntimeDir, _ = writableCandidate(filepath.Join(runtimeBase, "hoopa", "runtime", stateHash))
	}
	if paths.RuntimeDir == "" {
		paths.RuntimeFallback = true
		leaf := fmt.Sprintf("hoopa-run-%d-%s", os.Geteuid(), stateHash)
		for _, base := range []string{os.TempDir(), systemTmpDir} {
			dir, ok := writableCandidate(filepath.Join(base, leaf))
			if ok && validateDisjoint([]string{paths.ConfigDir, paths.StateDir, paths.CacheDir, dir}) == nil {
				paths.RuntimeDir = dir
				break
			}
		}
	}
	if paths.RuntimeDir == "" {
		return Paths{}, invalidf("no writable runtime directory outside the other Hoopa roles")
	}
	roles := []string{paths.ConfigDir, paths.StateDir, paths.CacheDir, paths.RuntimeDir}
	if err := validateDisjoint(roles); err != nil {
		return Paths{}, err
	}
	if paths.RuntimeFallback {
		if err := verifyFallbackRuntime(paths.RuntimeDir); err != nil {
			return Paths{}, err
		}
	}

	tmpCandidates := []string{filepath.Join(cacheBase, "hoopa", "tmp", configHash)}
	if filepath.IsAbs(runtimeBase) {
		tmpCandidates = append(tmpCandidates, filepath.Join(runtimeBase, "hoopa", "tmp", stateHash))
	}
	tmpLeaf := "hoopa-tmp-" + stateHash
	tmpCandidates = append(tmpCandidates, filepath.Join(os.TempDir(), tmpLeaf), filepath.Join(systemTmpDir, tmpLeaf))
	for _, candidate := range tmpCandidates {
		dir, ok := writableCandidate(candidate)
		if ok && validateDisjoint(append(roles, dir)) == nil {
			paths.TmpDir = dir
			return paths, nil
		}
	}
	return Paths{}, invalidf("no writable scratch directory outside the other Hoopa roles")
}

func (p Paths) roleDirs() []string {
	return []string{p.ConfigDir, p.StateDir, p.CacheDir, p.RuntimeDir, p.TmpDir}
}

// ValidateRoleDirectories rechecks the resolved paths before a read-only
// operation creates scratch files. The subsequent opens also reject symlinks.
func (p Paths) ValidateRoleDirectories() error {
	dirs := p.roleDirs()
	for _, dir := range dirs {
		canonical, _, err := canonicalDir(dir)
		if err != nil {
			return err
		}
		if canonical != dir || (p.Root != "" && !isDescendant(dir, p.Root)) {
			return invalidf("unsafe Hoopa role directory %q", dir)
		}
	}
	return validateDisjoint(dirs)
}

func pathHash(path string) string {
	sum := sha256.Sum256([]byte(path))
	return fmt.Sprintf("%x", sum[:8])
}

func validateDisjoint(dirs []string) error {
	for i, dir := range dirs {
		for _, other := range dirs[:i] {
			if dir == other || isDescendant(dir, other) || isDescendant(other, dir) {
				return invalidf("role directories %q and %q overlap", dir, other)
			}
		}
	}
	return nil
}

func isDescendant(path, parent string) bool {
	return strings.HasPrefix(path, strings.TrimSuffix(parent, "/")+"/")
}

// canonicalDir resolves the nearest existing ancestor before appending the
// missing suffix. A dangling symlink is an error, not a missing directory.
func canonicalDir(path string) (canonical, existing string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", invalidf("resolve directory %q: %v", path, err)
	}
	for ancestor := abs; ; ancestor = filepath.Dir(ancestor) {
		resolved, err := filepath.EvalSymlinks(ancestor)
		if err == nil {
			info, statErr := os.Stat(resolved)
			if statErr != nil || !info.IsDir() {
				return "", "", invalidf("directory ancestor %q is not accessible as a directory", resolved)
			}
			suffix, err := filepath.Rel(ancestor, abs)
			if err != nil {
				return "", "", invalidf("resolve directory %q: %v", abs, err)
			}
			return filepath.Join(resolved, suffix), resolved, nil
		}
		if !errors.Is(err, fs.ErrNotExist) || ancestor == "/" {
			return "", "", invalidf("resolve directory %q: %v", abs, err)
		}
		if _, err := os.Lstat(ancestor); !errors.Is(err, fs.ErrNotExist) {
			return "", "", invalidf("resolve directory ancestor %q: dangling symlink or inaccessible path", ancestor)
		}
	}
}

func writableCandidate(candidate string) (string, bool) {
	dir, parent, err := canonicalDir(candidate)
	if err != nil {
		return "", false
	}
	root, err := openAbsoluteDir(parent, false)
	if err != nil {
		return "", false
	}
	defer root.Close()
	info, err := root.dir.Stat()
	// Honor read-only directory modes even for callers with DAC override.
	if err != nil || info.Mode().Perm()&0o222 == 0 {
		return "", false
	}
	return dir, unix.Faccessat(root.fd(), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS) == nil
}

func verifyFallbackRuntime(dir string) error {
	root, err := OpenRoot(dir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return root.Close()
}

// OpenRuntime opens or creates the state-scoped runtime discovery directory.
func (p Paths) OpenRuntime(create bool) (*Root, error) {
	return OpenRoot(p.RuntimeDir, create)
}
