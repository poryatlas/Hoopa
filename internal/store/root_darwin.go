package store

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Staging requires local APFS semantics, including exclusive rename.
func checkStageVolume(fd int) error {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(fd, &stat); err != nil {
		return err
	}
	if unix.ByteSliceToString(stat.Fstypename[:]) != "apfs" || stat.Flags&unix.MNT_LOCAL == 0 {
		return invalidf("private staging requires local APFS")
	}
	return nil
}

// OpenAbsoluteFileVerifiedReadOnly opens an absolute path with O_RDONLY|O_NOFOLLOW|O_CLOEXEC
// and verifies via Fstat on the opened descriptor that it is a regular file owned
// by the current UID with exact 0600 permissions. Used for refs-only secret files.
func OpenAbsoluteFileVerifiedReadOnly(absPath string) (*os.File, unix.Stat_t, error) {
	if !filepath.IsAbs(absPath) || filepath.Clean(absPath) != absPath || strings.ContainsRune(absPath, 0) {
		return nil, unix.Stat_t{}, invalidf("secret file path must be a clean absolute path")
	}
	parent, err := openAbsoluteDir(filepath.Dir(absPath), false)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	defer parent.Close()
	return parent.OpenFileVerifiedReadOnly(filepath.Base(absPath))
}

func (r *Root) makeDirs(name string) (int, error) {
	return walkDarwin(r.fd(), name, unix.O_RDONLY|unix.O_DIRECTORY, 0, r.openOrMakeDir)
}

func (r *Root) openReadFD(name string, flags int) (int, error) {
	return walkDarwin(r.fd(), name, unix.O_RDONLY|flags, 0, func(parent int, part string) (int, error) {
		fd, err := openDirAt(parent, part)
		if err == nil && r.diagnostic {
			var st unix.Stat_t
			err = unix.Fstat(fd, &st)
			if err == nil && (st.Uid != uint32(os.Geteuid()) || (st.Mode != unix.S_IFDIR|0700 && st.Mode != unix.S_IFDIR|0500)) {
				err = ErrUnsafeDiagnosticInput
			}
			if err != nil {
				unix.Close(fd)
				return -1, err
			}
		}
		return fd, err
	})
}

func openDirAt(parent int, part string) (int, error) {
	return unix.Openat(parent, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

func openBeneath(base int, name string, flags int, mode uint32) (int, error) {
	return walkDarwin(base, name, flags, mode, openDirAt)
}

// Keep each ancestor pinned through the final open. Reject a renamed or
// substituted component even when the replacement is another directory.
func walkDarwin(base int, name string, flags int, mode uint32, openDir func(int, string) (int, error)) (int, error) {
	if err := validRelativePath(name); err != nil {
		return -1, err
	}
	parts := strings.Split(name, "/")
	fds := []int{base}
	defer func() {
		for _, fd := range fds[1:] {
			unix.Close(fd)
		}
	}()
	check := func() error {
		for i, fd := range fds[1:] {
			var held, linked unix.Stat_t
			if err := unix.Fstat(fd, &held); err != nil {
				return err
			}
			if err := unix.Fstatat(fds[i], parts[i], &linked, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if held.Dev != linked.Dev || held.Ino != linked.Ino {
				return invalidf("managed path changed during traversal")
			}
		}
		return nil
	}
	for i, part := range parts {
		if i == len(parts)-1 && flags&unix.O_DIRECTORY == 0 {
			if err := check(); err != nil {
				return -1, err
			}
			if flags&unix.O_CREAT != 0 {
				if err := checkStageVolume(fds[i]); err != nil {
					return -1, err
				}
			}
			fd, err := unix.Openat(fds[i], part, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, mode)
			if err != nil {
				return -1, err
			}
			fds = append(fds, fd)
			break
		}
		fd, err := openDir(fds[i], part)
		if err != nil {
			return -1, err
		}
		fds = append(fds, fd)
	}
	if err := check(); err != nil {
		return -1, err
	}
	last := len(fds) - 1
	fd := fds[last]
	fds = fds[:last]
	return fd, nil
}
