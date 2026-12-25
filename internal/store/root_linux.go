package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ErrUnsafeDiagnosticInput distinguishes unsafe descriptors from invalid
// contents that individual readers can report as unavailable evidence.
var ErrUnsafeDiagnosticInput = fmt.Errorf("%w: unsafe diagnostic input", ErrValidation)

func (r *Root) diagnosticOpenError(err error) error {
	if r != nil && r.diagnostic && err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrUnsafeDiagnosticInput, err)
	}
	return err
}

// Root is a directory capability. Relative operations stay on its pinned
// directory tree even if a pathname outside that tree changes.
type Root struct {
	dir        *os.File
	syncDir    func(int) error
	diagnostic bool // Verified, read-only input for local diagnostics.
}

// OpenRoot opens a private Hoopa role directory without following symlinks.
// When create is true, missing directories are created and synced.
func OpenRoot(dir string, create bool) (*Root, error) {
	root, err := openAbsoluteDir(dir, create)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if err != nil {
		return nil, err
	}
	if err := root.verifyDirMode(PrivateDirMode); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

// OpenRootReadOnly opens an existing owner-only Hoopa directory without
// following symlinks or creating any files/directories. It accepts either
// 0700 (writable private) or 0500 (read-only private) owned by the current UID.
func OpenRootReadOnly(dir string) (*Root, error) {
	root, err := openAbsoluteDir(dir, false)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if err != nil {
		return nil, err
	}
	if err := root.verifyDirModeAny(PrivateDirMode, ReadOnlyDirMode); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

// OpenDiagnosticRoot opens an optional role directory without creating it.
// Every regular input read via this root must be private and owner-verified.
// An absent directory returns (nil, nil), just like an absent shared view.
func OpenDiagnosticRoot(dir string) (*Root, error) {
	root, err := openOptionalRootReadOnly(dir)
	if root != nil {
		root.diagnostic = true
	}
	return root, err
}

func (r *Root) verifyDirModeAny(modes ...fs.FileMode) error {
	var st unix.Stat_t
	if err := unix.Fstat(r.fd(), &st); err != nil {
		return pathError("stat directory", r.dir.Name(), err)
	}
	if st.Uid == uint32(os.Geteuid()) {
		for _, mode := range modes {
			if st.Mode == unix.S_IFDIR|uint32(mode) {
				return nil
			}
		}
	}
	return invalidf("managed directory %q must be owned by the current user with mode 0700 or 0500", r.dir.Name())
}

// OpenFileVerifiedReadOnly opens a regular file strictly beneath r without
// following symlinks and verifies via Fstat on the opened descriptor that it
// is a regular file owned by the current UID with exact 0600 permissions.
func (r *Root) OpenFileVerifiedReadOnly(name string) (*os.File, unix.Stat_t, error) {
	if err := validRelativePath(name); err != nil {
		return nil, unix.Stat_t{}, err
	}
	if r == nil {
		return nil, unix.Stat_t{}, pathError("open file", name, fs.ErrNotExist)
	}
	fd, err := r.openReadFD(name, unix.O_NONBLOCK)
	if err != nil {
		return nil, unix.Stat_t{}, pathError("open file", name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, unix.Stat_t{}, pathError("stat file", name, err)
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o7777 != uint32(PrivateFileMode) {
		unix.Close(fd)
		return nil, unix.Stat_t{}, invalidf("private file %q must be a regular file owned by the current user with mode 0600", name)
	}
	return os.NewFile(uintptr(fd), filepath.Join(r.dir.Name(), name)), st, nil
}

// OpenAbsoluteFileVerifiedReadOnly opens an absolute path with O_RDONLY|O_NOFOLLOW|O_CLOEXEC
// and verifies via Fstat on the opened descriptor that it is a regular file owned
// by the current UID with exact 0600 permissions. Used for refs-only secret files.
func OpenAbsoluteFileVerifiedReadOnly(absPath string) (*os.File, unix.Stat_t, error) {
	if !filepath.IsAbs(absPath) || filepath.Clean(absPath) != absPath || strings.ContainsRune(absPath, 0) {
		return nil, unix.Stat_t{}, invalidf("secret file path must be a clean absolute path")
	}
	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, unix.Stat_t{}, pathError("open secret file", absPath, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, unix.Stat_t{}, pathError("stat secret file", absPath, err)
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o7777 != uint32(PrivateFileMode) {
		unix.Close(fd)
		return nil, unix.Stat_t{}, invalidf("secret file must be a regular file owned by the current user with mode 0600")
	}
	return os.NewFile(uintptr(fd), absPath), st, nil
}

// PrecheckStateOwnerReadOnly checks bidirectional config<->state ownership
// binding with zero filesystem writes, accepting both 0700 and 0500 dirs, and
// returns the pinned read-only state *Root (or nil when state dir is absent).
func (p Paths) PrecheckStateOwnerReadOnly() (*Root, error) {
	config, err := openOptionalRootReadOnly(p.ConfigDir)
	if err != nil {
		return nil, err
	}
	if config != nil {
		defer config.Close()
		if _, err := readStateOwner(p, config); err != nil {
			return nil, err
		}
	}
	state, err := openOptionalRootReadOnly(p.StateDir)
	if err != nil {
		return nil, err
	}
	if state != nil {
		if _, err := ReadRuntimeState(state, p.ConfigDir); err != nil {
			state.Close()
			return nil, err
		}
	}
	return state, nil
}

func openOptionalRootReadOnly(dir string) (*Root, error) {
	root, err := OpenRootReadOnly(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return root, err
}

// FD returns the underlying pinned directory file descriptor for low-level unix.*at calls.
func (r *Root) FD() int { return r.fd() }

// Path returns the pinned directory path.
func (r *Root) Path() string { return r.dir.Name() }

// openAbsoluteDir also serves path selection, where the directory can be a
// shared ancestor and need not meet Hoopa's role directory permissions.
func openAbsoluteDir(dir string, create bool) (*Root, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsRune(dir, 0) {
		return nil, invalidf("expected a clean absolute directory path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	base := &Root{dir: os.NewFile(uintptr(fd), "/"), syncDir: unix.Fsync}
	if dir == "/" {
		return base, nil
	}
	defer base.Close()
	return base.openDir(strings.TrimPrefix(dir, "/"), create)
}

func (r *Root) fd() int { return int(r.dir.Fd()) }

func (r *Root) Close() error { return r.dir.Close() }

func (r *Root) Sync() error { return r.syncDir(r.fd()) }

func (r *Root) verifyDirMode(mode fs.FileMode) error {
	var st unix.Stat_t
	if err := unix.Fstat(r.fd(), &st); err != nil {
		return pathError("stat directory", r.dir.Name(), err)
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFDIR|uint32(mode) {
		return invalidf("managed directory %q must be owned by the current user with mode %04o", r.dir.Name(), mode)
	}
	return nil
}

func (r *Root) OpenDir(name string) (*Root, error) { return r.openDir(name, false) }

func (r *Root) MkdirAll(name string) (*Root, error) { return r.openDir(name, true) }

// OpenDirFD opens a private directory for passing to a helper process.
func (r *Root) OpenDirFD(name string) (*os.File, error) {
	dir, err := r.OpenDir(name)
	if err != nil {
		return nil, err
	}
	if err := dir.verifyDirMode(PrivateDirMode); err != nil {
		dir.Close()
		return nil, err
	}
	return dir.dir, nil
}

// RootFromDirFD takes ownership of a directory descriptor inherited by a helper.
func RootFromDirFD(dir *os.File) (*Root, error) {
	unix.CloseOnExec(int(dir.Fd()))
	root := &Root{dir: dir, syncDir: unix.Fsync}
	if err := root.verifyDirMode(PrivateDirMode); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

func (r *Root) ReadDirNames(name string) ([]string, error) {
	if r == nil {
		return nil, fs.ErrNotExist
	}
	dir, err := r.OpenDir(name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.dir.Readdirnames(-1)
}

// CreateDir creates a private directory whose name must be unused.
func (r *Root) CreateDir(name string) (*Root, error) {
	parent, leaf, err := r.parentDir(name)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err := unix.Mkdirat(parent.fd(), leaf, uint32(PrivateDirMode)); err != nil {
		return nil, pathError("create directory", name, err)
	}
	dir, err := parent.OpenDir(leaf)
	if err == nil {
		err = dir.SetDirMode(PrivateDirMode)
	}
	if err == nil {
		err = parent.Sync()
	}
	if err != nil {
		if dir != nil {
			dir.Close()
		}
		if unix.Unlinkat(parent.fd(), leaf, unix.AT_REMOVEDIR) == nil {
			_ = parent.Sync()
		}
		return nil, err
	}
	return dir, nil
}

// RemoveDir removes an empty, confined directory and syncs its parent.
func (r *Root) RemoveDir(name string) error {
	parent, leaf, err := r.parentDir(name)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := unix.Unlinkat(parent.fd(), leaf, unix.AT_REMOVEDIR); err != nil {
		return pathError("remove directory", name, err)
	}
	return parent.syncAfterChange()
}

func (r *Root) openDir(name string, create bool) (*Root, error) {
	if r == nil {
		return nil, pathError("open directory", name, fs.ErrNotExist)
	}
	if r.diagnostic && create {
		return nil, invalidf("diagnostic root is read-only")
	}
	if err := validRelativePath(name); err != nil {
		return nil, err
	}
	fd, err := r.openReadFD(name, unix.O_DIRECTORY)
	if create && errors.Is(err, fs.ErrNotExist) {
		fd, err = r.makeDirs(name)
	}
	if err != nil {
		return nil, r.diagnosticOpenError(pathError("open directory", name, err))
	}
	child := &Root{dir: os.NewFile(uintptr(fd), filepath.Join(r.dir.Name(), name)), syncDir: r.syncDir, diagnostic: r.diagnostic}
	if child.diagnostic {
		if err := child.verifyDirModeAny(PrivateDirMode, ReadOnlyDirMode); err != nil {
			child.Close()
			return nil, r.diagnosticOpenError(err)
		}
	}
	return child, nil
}

func (r *Root) makeDirs(name string) (int, error) {
	parent, err := unix.Openat(r.fd(), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(name, "/") {
		child, err := r.openOrMakeDir(parent, part)
		unix.Close(parent)
		if err != nil {
			return -1, err
		}
		parent = child
	}
	return parent, nil
}

func (r *Root) openOrMakeDir(parent int, name string) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	child, err := unix.Openat(parent, name, flags, 0)
	if !errors.Is(err, fs.ErrNotExist) {
		return child, err
	}
	mkdirErr := unix.Mkdirat(parent, name, uint32(PrivateDirMode))
	if mkdirErr != nil && !errors.Is(mkdirErr, fs.ErrExist) {
		return -1, mkdirErr
	}
	child, err = unix.Openat(parent, name, flags, 0)
	if err != nil {
		return -1, err
	}
	if mkdirErr == nil {
		// Some filesystems inherit setgid from the parent directory.
		if err := unix.Fchmod(child, uint32(PrivateDirMode)); err != nil {
			unix.Close(child)
			return -1, err
		}
	}
	// An EEXIST race can be another creator which has yet to sync the mkdir.
	if err := r.syncDir(child); err != nil {
		unix.Close(child)
		return -1, err
	}
	if err := r.syncDir(parent); err != nil {
		unix.Close(child)
		return -1, err
	}
	return child, nil
}

func validRelativePath(name string) error {
	if name == "." {
		return nil
	}
	if name == "" || strings.ContainsRune(name, 0) {
		return invalidf("expected a relative path inside the managed directory")
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return invalidf("unsafe managed path %q", name)
		}
	}
	return nil
}

// Diagnostic reads pin and verify each parent before opening the next
// component. OpenDir on a single component verifies the directory itself.
func (r *Root) openReadFD(name string, flags int) (int, error) {
	parent := r
	if r.diagnostic {
		for {
			part, rest, more := strings.Cut(name, "/")
			if !more {
				break
			}
			child, err := parent.OpenDir(part)
			if parent != r {
				parent.Close()
			}
			if err != nil {
				return -1, err
			}
			parent, name = child, rest
		}
		if parent != r {
			defer parent.Close()
		}
	}
	return openBeneath(parent.fd(), name, unix.O_RDONLY|flags, 0)
}

func openBeneath(base int, name string, flags int, mode uint32) (int, error) {
	flags |= unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Openat2(base, name, &unix.OpenHow{
		Flags:   uint64(flags),
		Mode:    uint64(mode),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != unix.ENOSYS && err != unix.EINVAL && err != unix.EPERM {
		return fd, err
	}
	// Older kernels and some syscall filters require an O_NOFOLLOW walk.
	parent := base
	dir, leaf := filepath.Split(name)
	for _, part := range strings.Split(strings.TrimSuffix(dir, "/"), "/") {
		if part == "" {
			continue
		}
		child, err := unix.Openat(parent, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if parent != base {
			unix.Close(parent)
		}
		if err != nil {
			return -1, err
		}
		parent = child
	}
	if parent != base {
		defer unix.Close(parent)
	}
	return unix.Openat(parent, leaf, flags, mode)
}

func pathError(op, name string, err error) error {
	pathErr := &fs.PathError{Op: op, Path: name, Err: err}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EXDEV) {
		return fmt.Errorf("%w: %w", ErrValidation, pathErr)
	}
	return pathErr
}

// OpenFile opens a confined regular file. Mutable opens enforce private
// permissions and defer truncation until after verifying the opened inode.
func (r *Root) OpenFile(name string, flags int) (*os.File, error) {
	if r != nil && r.diagnostic {
		if flags != os.O_RDONLY {
			return nil, invalidf("diagnostic root is read-only")
		}
		file, st, err := r.OpenFileVerifiedReadOnly(name)
		if err == nil && st.Nlink != 1 {
			file.Close()
			return nil, ErrUnsafeDiagnosticInput
		}
		return file, r.diagnosticOpenError(err)
	}
	if err := validRelativePath(name); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, pathError("open file", name, fs.ErrNotExist)
	}
	const allowed = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREATE | os.O_EXCL | os.O_TRUNC | os.O_SYNC
	if flags&^allowed != 0 {
		return nil, invalidf("unsupported flags for a managed file")
	}
	mode := uint32(0)
	if flags&os.O_CREATE != 0 {
		mode = uint32(PrivateFileMode)
	}
	// NONBLOCK avoids waiting on a FIFO before Fstat can reject it.
	fd, err := openBeneath(r.fd(), name, flags&^os.O_TRUNC|unix.O_NONBLOCK, mode)
	if err != nil {
		return nil, pathError("open file", name, err)
	}
	if err := checkOpenedFile(fd, name, flags); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(r.dir.Name(), name)), nil
}

func checkOpenedFile(fd int, name string, flags int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return pathError("stat file", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return invalidf("managed file %q is not a regular file", name)
	}
	if flags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) == 0 {
		return nil
	}
	if st.Nlink != 1 {
		return invalidf("managed file %q has multiple links", name)
	}
	if st.Mode&0o7777 != uint32(PrivateFileMode) {
		if err := unix.Fchmod(fd, uint32(PrivateFileMode)); err != nil {
			return pathError("set file permissions", name, err)
		}
	}
	if flags&os.O_TRUNC != 0 {
		if err := unix.Ftruncate(fd, 0); err != nil {
			return pathError("truncate file", name, err)
		}
	}
	return nil
}

func (r *Root) ReadFile(name string) ([]byte, error) {
	file, err := r.OpenFile(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

// ReadExternalFile reads a regular file from an explicitly configured
// read-only fallback directory, without requiring private directory modes.
func ReadExternalFile(dir, name string) ([]byte, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, invalidf("could not resolve the read-only fallback directory")
	}
	root, err := openAbsoluteDir(absolute, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(name)
}

// SetDirMode seals a staging directory or makes it writable again for cleanup.
func (r *Root) SetDirMode(mode fs.FileMode) error {
	if r == nil {
		return fs.ErrNotExist
	}
	if r.diagnostic {
		return invalidf("diagnostic root is read-only")
	}
	if mode != PrivateDirMode && mode != ReadOnlyDirMode {
		return invalidf("managed directory mode must be 0700 or 0500")
	}
	if err := unix.Fchmod(r.fd(), uint32(mode)); err != nil {
		return err
	}
	return r.Sync()
}

// OpenPinnedSubdirFD opens a sealed Mihomo home for passing via ExtraFiles.
func (r *Root) OpenPinnedSubdirFD(name string) (*os.File, error) {
	if filepath.Base(name) != "mihomo-home" {
		return nil, invalidf("only mihomo-home can be opened as a pinned directory")
	}
	dir, err := r.OpenDir(name)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if err != nil {
		return nil, err
	}
	if err := dir.verifyMihomoHome(); err != nil {
		dir.Close()
		return nil, err
	}
	return dir.dir, nil
}

func (r *Root) verifyMihomoHome() error {
	if err := r.verifyDirMode(ReadOnlyDirMode); err != nil {
		return err
	}
	entries, err := r.dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range entries {
		if name == "rulesets" {
			rsDir, err := r.OpenDir("rulesets")
			if err != nil {
				return err
			}
			if err := rsDir.verifyDirMode(ReadOnlyDirMode); err != nil {
				rsDir.Close()
				return err
			}
			rsEntries, err := rsDir.dir.Readdirnames(-1)
			if err != nil {
				rsDir.Close()
				return err
			}
			for _, rsName := range rsEntries {
				if !IsRuleSetBlobFile(rsName) {
					rsDir.Close()
					return invalidf("unexpected entry in pinned mihomo-home/rulesets")
				}
				file, err := rsDir.openPinnedFile(rsName, ReadOnlyFileMode)
				if err != nil {
					rsDir.Close()
					return err
				}
				if err := file.Close(); err != nil {
					rsDir.Close()
					return err
				}
			}
			if err := rsDir.Close(); err != nil {
				return err
			}
			continue
		}
		if !IsGeoDataFile(name) {
			return invalidf("unexpected entry in pinned mihomo-home")
		}
		file, err := r.openPinnedFile(name, ReadOnlyFileMode)
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	_, err = r.dir.Seek(0, io.SeekStart)
	return err
}

// ReadPinnedGeoData reads through the same home FD passed to Mihomo.
func ReadPinnedGeoData(dirFD *os.File, name string) ([]byte, error) {
	if !IsGeoDataFile(name) {
		return nil, invalidf("unexpected GeoData filename")
	}
	dir := Root{dir: dirFD}
	file, err := dir.openPinnedFile(name, ReadOnlyFileMode)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

// ReadPinnedRuleSet reads a pinned .mrs ruleset file under rulesets/ through
// the exact home FD passed to Mihomo.
func ReadPinnedRuleSet(dirFD *os.File, digest string) ([]byte, error) {
	if !IsSHA256(digest) {
		return nil, invalidf("unexpected ruleset digest")
	}
	dir := Root{dir: dirFD}
	rsDir, err := dir.OpenDir("rulesets")
	if err != nil {
		return nil, err
	}
	defer rsDir.Close()
	file, err := rsDir.openPinnedFile(digest+".mrs", ReadOnlyFileMode)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

// OpenPinnedFileFD opens a staged Mihomo config for passing via ExtraFiles.
func (r *Root) OpenPinnedFileFD(name string) (*os.File, error) {
	if filepath.Base(name) != "mihomo.yaml" {
		return nil, invalidf("only mihomo.yaml can be opened as a pinned file")
	}
	return r.openPinnedFile(name, PrivateFileMode, ReadOnlyFileMode)
}

func (r *Root) openPinnedFile(name string, modes ...fs.FileMode) (*os.File, error) {
	file, err := r.OpenFile(name, os.O_RDONLY)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		file.Close()
		return nil, pathError("stat pinned file", name, err)
	}
	for _, mode := range modes {
		if st.Uid == uint32(os.Geteuid()) && st.Nlink == 1 && st.Mode == unix.S_IFREG|uint32(mode) {
			return file, nil
		}
	}
	file.Close()
	return nil, invalidf("pinned file %q must be private, singly linked, and owned by the current user", name)
}

func (r *Root) parentDir(name string) (*Root, string, error) {
	if r == nil {
		return nil, "", pathError("open parent directory", name, fs.ErrNotExist)
	}
	if r.diagnostic {
		return nil, "", invalidf("diagnostic root is read-only")
	}
	if err := validRelativePath(name); err != nil {
		return nil, "", err
	}
	if name == "." {
		return nil, "", invalidf("operation requires a path below the managed directory")
	}
	parent, err := r.OpenDir(filepath.Dir(name))
	return parent, filepath.Base(name), err
}

func (r *Root) checkLeaf(name string, allowDir, allowMissing bool) error {
	var st unix.Stat_t
	err := unix.Fstatat(r.fd(), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if allowMissing && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return pathError("stat directory entry", name, err)
	}
	kind := st.Mode & unix.S_IFMT
	if kind == unix.S_IFREG || (allowDir && kind == unix.S_IFDIR) {
		return nil
	}
	return invalidf("unsafe managed directory entry %q", name)
}
