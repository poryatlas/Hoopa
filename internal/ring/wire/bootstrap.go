package wire

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	MaxSocketPath = 103
	BootstrapSize = 92
)

var (
	ErrPathTooLong = &IPCError{Code: "uds_path_too_long"}
	ErrSocketPath  = &IPCError{Code: "socket_path_unusable"}
)

// The platform supervisor supplies native fields from its verified process
// record. Never derive these from a child-provided timestamp.
func LinuxStartToken(bootID string, pid, uid uint32, startTicks uint64) [32]byte {
	return sha256.Sum256(tuple([]byte("linux"), []byte(bootID), u32(pid), u32(uid), u64(startTicks)))
}
func DarwinStartToken(bootSec, bootUsec uint64, pid, uid uint32, startSec, startUsec uint64) [32]byte {
	return sha256.Sum256(tuple([]byte("darwin"), u64(bootSec), u64(bootUsec), u32(pid), u32(uid), u64(startSec), u64(startUsec)))
}

func NewBootstrap(token [32]byte) *BootstrapRecord {
	b := &BootstrapRecord{Protocol: Protocol, ParentPID: uint32(os.Getpid()), ParentUID: uint32(os.Geteuid()), ParentStartToken: token}
	rand.Read(b.InstanceID[:])
	rand.Read(b.Key[:])
	return b
}

// LaunchPipes splits the ExtraFiles inherited by the direct child from the
// daemon's private writers. os.Pipe creates close-on-exec file descriptors.
type LaunchPipes struct {
	BootstrapRead, DeathRead   *os.File
	bootstrapWrite, DeathWrite *os.File
}

func NewLaunchPipes() (*LaunchPipes, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	dr, dw, err := os.Pipe()
	if err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	return &LaunchPipes{r, dr, w, dw}, nil
}

// ExtraFiles maps to FD 3, 4 and optionally a write-only FD 5.
func (p *LaunchPipes) ExtraFiles(log *os.File) ([]*os.File, error) {
	files := []*os.File{p.BootstrapRead, p.DeathRead}
	if log != nil {
		flags, err := unix.FcntlInt(log.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != unix.O_WRONLY {
			return nil, ErrInvalidRequest
		}
		files = append(files, log)
	}
	return files, nil
}

// Deliver runs once, after Start and verification of the child image.
func (p *LaunchPipes) Deliver(b *BootstrapRecord) error {
	p.BootstrapRead.Close()
	p.DeathRead.Close()
	var buf [BootstrapSize]byte
	defer clear(buf[:])
	defer p.bootstrapWrite.Close()
	if b == nil || b.Protocol != Protocol || b.Key == [32]byte{} || b.ParentPID != uint32(os.Getpid()) || b.ParentUID != uint32(os.Geteuid()) || b.ParentStartToken == [32]byte{} {
		return ErrAuthentication
	}
	if n, err := binary.Encode(buf[:], binary.BigEndian, b); err != nil || n != BootstrapSize {
		return ErrInvalidRequest
	}
	_, err := p.bootstrapWrite.Write(buf[:])
	return err
}

func (p *LaunchPipes) Close() {
	p.BootstrapRead.Close()
	p.DeathRead.Close()
	p.bootstrapWrite.Close()
	p.DeathWrite.Close()
}

// SocketDir pins the original root, instance and each verified child socket.
// The plugin binds c and d under its private umask; the daemon never changes
// its process-wide umask or passes a listening descriptor through exec.
type SocketDir struct {
	path      string
	mu        sync.Mutex
	root, dir int
	sockets   map[string]unix.Stat_t
}

func (d *SocketDir) Path() string        { return d.path }
func (d *SocketDir) ControlPath() string { return filepath.Join(d.path, "c") }
func (d *SocketDir) DataPath() string    { return filepath.Join(d.path, "d") }

func ValidateSocketPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !utf8.ValidString(path) || strings.ContainsRune(path, 0) {
		return ErrSocketPath
	}
	if len(path) > MaxSocketPath {
		return ErrPathTooLong
	}
	return nil
}

const dirFlags = unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_RDONLY

func verifiedRoot(root string) (int, error) {
	if err := ValidateSocketPath(root); err != nil {
		return -1, err
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, ErrSocketPath
	}
	var st unix.Stat_t
	for _, part := range strings.Split(root[1:], "/") {
		next, err := unix.Openat(fd, part, dirFlags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, ErrSocketPath
		}
		fd = next
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) ||
			st.Mode&0022 != 0 && (st.Uid != 0 || st.Mode&unix.S_ISVTX == 0) {
			unix.Close(fd)
			return -1, ErrSocketPath
		}
	}
	if !(st.Uid == 0 && st.Mode&unix.S_ISVTX != 0 || st.Uid == uint32(os.Geteuid()) && st.Mode&07777 == 0700) {
		unix.Close(fd)
		return -1, ErrSocketPath
	}
	return fd, nil
}

func NewSocketDir() (*SocketDir, error) {
	if runtime.GOOS == "darwin" {
		return NewSocketDirAt("/private/tmp")
	}
	if root := os.Getenv("XDG_RUNTIME_DIR"); root != "" {
		if dir, err := NewSocketDirAt(root); err == nil {
			return dir, nil
		}
	}
	return NewSocketDirAt("/tmp")
}

func NewSocketDirAt(root string) (*SocketDir, error) {
	fd, err := verifiedRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	for {
		name := "hr-" + hex.EncodeToString(randomBytes(16))
		path := filepath.Join(root, name)
		if err := ValidateSocketPath(filepath.Join(path, "c")); err != nil {
			return nil, err
		}
		err := unix.Mkdirat(fd, name, 0700)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, ErrSocketPath
		}
		child, err := unix.Openat(fd, name, dirFlags, 0)
		if err != nil {
			return nil, ErrSocketPath
		}
		d := &SocketDir{path: path, root: fd, dir: child, sockets: make(map[string]unix.Stat_t)}
		if !d.original() {
			unix.Close(child)
			return nil, ErrSocketPath
		}
		fd = -1
		return d, nil
	}
}

func sameFile(a, b unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }
func (d *SocketDir) original() bool {
	var held, st unix.Stat_t
	return d.dir >= 0 && unix.Fstat(d.dir, &held) == nil && held.Uid == uint32(os.Geteuid()) && held.Mode&07777 == 0700 &&
		unix.Lstat(d.path, &st) == nil && sameFile(held, st) &&
		unix.Fstatat(d.root, filepath.Base(d.path), &st, unix.AT_SYMLINK_NOFOLLOW) == nil && sameFile(held, st)
}

func (d *SocketDir) verify(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var st unix.Stat_t
	if (name != "c" && name != "d") || !d.original() || unix.Fstatat(d.dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0600 || st.Nlink != 1 {
		return ErrSocketPath
	}
	if prior, ok := d.sockets[name]; ok && !sameFile(prior, st) {
		return ErrSocketPath
	}
	d.sockets[name] = st
	return nil
}

// Close runs after reap. Never unlink an unknown or substituted inode.
func (d *SocketDir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dir < 0 {
		return nil
	}
	defer func() { unix.Close(d.dir); unix.Close(d.root); d.dir = -1 }()
	if !d.original() {
		return ErrSocketPath
	}
	for name, old := range d.sockets {
		var st unix.Stat_t
		err := unix.Fstatat(d.dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil || !sameFile(st, old) || unix.Unlinkat(d.dir, name, 0) != nil {
			return ErrSocketPath
		}
	}
	if !d.original() || unix.Unlinkat(d.root, filepath.Base(d.path), unix.AT_REMOVEDIR) != nil {
		return ErrSocketPath
	}
	return nil
}

// VerifySockets pins both child inodes before hello, including the data
// socket that may never be dialed before a forced reap.
func (d *SocketDir) VerifySockets() error {
	if err := d.verify("c"); err != nil {
		return err
	}
	return d.verify("d")
}
