package store

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func checkStageVolume(int) error { return nil }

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
