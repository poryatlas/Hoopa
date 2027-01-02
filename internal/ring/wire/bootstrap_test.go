package wire

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func testDirectory(t *testing.T) *SocketDir {
	t.Helper()
	d, err := NewSocketDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func listen(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestDirectoryAndSocketMode(t *testing.T) {
	d := testDirectory(t)
	if !regexp.MustCompile("^hr-[0-9a-f]{32}$").MatchString(filepath.Base(d.Path())) {
		t.Fatal("directory name")
	}
	if info, err := os.Lstat(d.Path()); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("directory mode", err)
	}
	listen(t, d.ControlPath())
	listen(t, d.DataPath())
	if d.verify("c") != nil || d.verify("d") != nil {
		t.Fatal("valid sockets")
	}
	if err := os.Chmod(d.ControlPath(), 0660); err != nil {
		t.Fatal(err)
	}
	if d.verify("c") != ErrSocketPath {
		t.Fatal("unsafe mode accepted")
	}
	if err := os.Remove(d.ControlPath()); err != nil {
		t.Fatal(err)
	}
	listen(t, d.ControlPath())
	if d.verify("c") != ErrSocketPath {
		t.Fatal("substitution accepted")
	}
	if err := d.Close(); err != ErrSocketPath {
		t.Fatal("substituted socket cleanup", err)
	}
	if _, err := os.Lstat(d.ControlPath()); err != nil {
		t.Fatal("removed substitute")
	}
	t.Cleanup(func() { os.Remove(d.ControlPath()); os.Remove(d.DataPath()); os.Remove(d.Path()) })
}
func TestSocketRootAndPathLimit(t *testing.T) {
	path := "/" + strings.Repeat("界", 34)
	if ValidateSocketPath(path) != nil || ValidateSocketPath(path+"a") != ErrPathTooLong {
		t.Fatal("UTF-8 byte boundary")
	}
	for _, bad := range []string{"relative", "/tmp/../bad", "/tmp/\x00"} {
		if ValidateSocketPath(bad) != ErrSocketPath {
			t.Error("accepted invalid path")
		}
	}
	d := testDirectory(t)
	link := filepath.Join(d.Path(), "link")
	if err := os.Symlink(d.Path(), link); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(link)
	if dir, err := NewSocketDirAt(link); err != ErrSocketPath {
		if dir != nil {
			dir.Close()
		}
		t.Fatal("symlink accepted", err)
	}
	if err := os.Chmod(d.Path(), 0755); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(d.Path(), 0700)
	if dir, err := NewSocketDirAt(d.Path()); err != ErrSocketPath {
		if dir != nil {
			dir.Close()
		}
		t.Fatal("public directory accepted", err)
	}
}

func inherited(t *testing.T, f *os.File) *os.File {
	fd, err := unix.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "inherited")
	t.Cleanup(func() { file.Close() })
	return file
}
func TestBootstrapAndDeathPipe(t *testing.T) {
	p, err := NewLaunchPipes()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	flags, err := unix.FcntlInt(p.DeathWrite.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("lifecycle writer must not leak", err)
	}
	files, err := p.ExtraFiles(nil)
	if err != nil || len(files) != 2 {
		t.Fatal("inherited files", err)
	}
	boot, death := inherited(t, files[0]), inherited(t, files[1])
	b := NewBootstrap(LinuxStartToken("synthetic", 1, 2, 3))
	if err := p.Deliver(b); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(boot)
	if err != nil || len(data) != 92 || binary.BigEndian.Uint32(data) != Protocol || !bytes.Equal(data[4:20], b.InstanceID[:]) ||
		!bytes.Equal(data[20:52], b.Key[:]) || binary.BigEndian.Uint32(data[52:56]) != uint32(os.Getpid()) ||
		binary.BigEndian.Uint32(data[56:60]) != uint32(os.Geteuid()) || !bytes.Equal(data[60:], b.ParentStartToken[:]) {
		t.Fatal("record framing", err)
	}
	p.DeathWrite.Close()
	if n, err := death.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("death pipe", n, err)
	}
}
