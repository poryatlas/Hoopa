//go:build linux || darwin

package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenInputFile opens an explicitly supplied, read-only regular file. Inputs
// inside a redirected home use the same FD-relative containment as managed
// files. External inputs may use normal user symlinks.
func (p Paths) OpenInputFile(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return nil, invalidf("input file path must be clean and absolute")
	}
	if path == "/" {
		return nil, invalidf("input must be a regular file")
	}
	if p.Root != "" {
		home, err := openAbsoluteDir(p.Root, false)
		inside := path == p.Root || isDescendant(path, p.Root)
		if err == nil {
			defer home.Close()
			if inside {
				name, err := filepath.Rel(p.Root, path)
				if err != nil {
					return nil, err
				}
				return home.OpenFile(name, os.O_RDONLY)
			}
			return verifyInputFile(openInputWithHome(home, path))
		}
		if inside || !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	// Avoid blocking on a FIFO before verifying the opened descriptor.
	return verifyInputFile(os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0))
}

func verifyInputFile(file *os.File, err error) (*os.File, error) {
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && info.Mode().IsRegular() {
		return file, nil
	}
	file.Close()
	if err != nil {
		return nil, err
	}
	return nil, invalidf("input must be a regular file")
}

// Walk directory prefixes by descriptor so an alias into home is detected
// before any remaining path components are resolved. Outside home, preserve
// the normal behavior of following user-supplied symlinks.
func openInputWithHome(home *Root, path string) (*os.File, error) {
	var homeStat unix.Stat_t
	if err := unix.Fstat(home.fd(), &homeStat); err != nil {
		return nil, pathError("stat input home", home.dir.Name(), err)
	}
	const dirFlags = inputDirFlags | unix.O_DIRECTORY | unix.O_CLOEXEC
	parent, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, pathError("open input directory", "/", err)
	}
	defer func() { unix.Close(parent) }()
	for name := strings.TrimPrefix(path, "/"); ; {
		part, rest, directory := strings.Cut(name, "/")
		if !directory {
			fd, err := unix.Openat(parent, part, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, pathError("open input", path, err)
			}
			return os.NewFile(uintptr(fd), path), nil
		}
		child, err := unix.Openat(parent, part, dirFlags, 0)
		if err != nil {
			return nil, pathError("open input directory", path, err)
		}
		unix.Close(parent)
		parent = child
		var info unix.Stat_t
		if err := unix.Fstat(parent, &info); err != nil {
			return nil, pathError("stat input directory", path, err)
		}
		if info.Dev == homeStat.Dev && info.Ino == homeStat.Ino {
			return home.OpenFile(rest, os.O_RDONLY)
		}
		name = rest
	}
}

var ErrInputTooLarge = errors.New("input exceeds size limit")

// ReadBounded detects a body exceeding limit without reading it in full.
func ReadBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, errors.New("invalid input size limit")
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w of %d bytes", ErrInputTooLarge, limit)
	}
	return data, nil
}
