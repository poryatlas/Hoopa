package ipc

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var badBootstrap = errors.New("authentication_failed")
var unsafeSocket = errors.New("socket_path_unusable")
var instanceName = regexp.MustCompile(`^hr-[0-9a-f]{32}$`)

type bootstrap struct {
	Protocol uint32
	Instance [16]byte
	Key      [32]byte
	PID, UID uint32
	Token    [32]byte
}

func (b *bootstrap) parent() bool {
	if b.PID != uint32(os.Getppid()) || b.UID != uint32(os.Geteuid()) {
		return false
	}
	tok, err := startToken(b.PID, b.UID)
	return err == nil && tok == b.Token && b.PID == uint32(os.Getppid())
}
func pipeReader(fd int) (*os.File, error) {
	var st unix.Stat_t
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return nil, badBootstrap
	}
	// Inherited blocking pipes must be pollable so Close interrupts a
	// pending read on shutdown or a stalled bootstrap.
	if unix.SetNonblock(fd, true) != nil {
		return nil, badBootstrap
	}
	unix.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "inherited pipe"), nil
}
func watchParent(f *os.File, stop func()) {
	defer f.Close()
	var one [1]byte
	_, _ = f.Read(one[:]) // Data, EOF and errors are all terminal.
	stop()
}
func (b *bootstrap) read(f *os.File) error {
	var raw [93]byte // 92-byte record plus one byte to detect trailing data
	defer clear(raw[:])
	n, err := io.ReadFull(f, raw[:])
	f.Close()
	if n != 92 || err != io.ErrUnexpectedEOF {
		return badBootstrap
	}
	if _, err := binary.Decode(raw[:92], binary.BigEndian, b); err != nil || b.Protocol != Protocol || b.Key == [32]byte{} || !b.parent() {
		clear(b.Key[:])
		return badBootstrap
	}
	return nil
}

type socket struct {
	*net.UnixListener
	dir        int
	path, name string
	inode      unix.Stat_t
	parent     *bootstrap
}

func socketPath(dir, name string) (string, error) {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || !utf8.ValidString(dir) ||
		strings.ContainsRune(dir, 0) || !instanceName.MatchString(filepath.Base(dir)) || (name != "c" && name != "d") {
		return "", unsafeSocket
	}
	path := filepath.Join(dir, name)
	if len(path) > 103 {
		return "", errors.New("uds_path_too_long")
	}
	return path, nil
}

func openSocket(dir, name string, b *bootstrap) (*socket, error) {
	path, err := socketPath(dir, name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/", unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, unsafeSocket
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	var st unix.Stat_t
	for _, part := range strings.Split(dir[1:], "/") {
		next, err := unix.Openat(fd, part, unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_RDONLY, 0)
		if err != nil {
			return nil, unsafeSocket
		}
		unix.Close(fd)
		fd = next
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != b.UID || st.Mode&0022 != 0 && (st.Uid != 0 || st.Mode&unix.S_ISVTX == 0) {
			return nil, unsafeSocket
		}
	}
	if st.Uid != b.UID || st.Mode&07777 != 0700 {
		return nil, unsafeSocket
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, unsafeSocket
	}
	ln.SetUnlinkOnClose(false)
	s := &socket{UnixListener: ln, dir: fd, path: dir, name: name, parent: b}
	if unix.Fstatat(fd, name, &s.inode, unix.AT_SYMLINK_NOFOLLOW) != nil || s.inode.Mode&unix.S_IFMT != unix.S_IFSOCK || s.inode.Nlink != 1 || s.inode.Uid != b.UID || s.inode.Mode&07777 != 0600 || !s.original() {
		ln.Close()
		return nil, unsafeSocket
	}
	fd = -1
	return s, nil
}
func (s *socket) original() bool {
	var a, d, st unix.Stat_t
	return unix.Fstat(s.dir, &a) == nil && unix.Lstat(s.path, &d) == nil && a.Dev == d.Dev && a.Ino == d.Ino &&
		unix.Fstatat(s.dir, s.name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && s.inode.Dev == st.Dev && s.inode.Ino == st.Ino
}
func (s *socket) close() {
	s.UnixListener.Close()
	if s.original() {
		unix.Unlinkat(s.dir, s.name, 0)
	}
	unix.Close(s.dir)
}
func (s *socket) accept() (*net.UnixConn, error) {
	for {
		c, err := s.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := c.SyscallConn()
		valid := false
		if err == nil && raw.Control(func(fd uintptr) { valid = credentials(int(fd), s.parent.PID, s.parent.UID) }) == nil && valid && s.parent.parent() {
			return c, nil
		}
		c.Close()
	}
}
