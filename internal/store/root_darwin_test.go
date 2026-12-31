//go:build darwin

package store

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinNativeRoot(t *testing.T) {
	dir, err := os.MkdirTemp("/private/tmp", "hoopa-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	root, err := OpenRoot(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := checkStageVolume(root.FD()); err != nil {
		t.Fatal(err)
	}
	stage, err := root.CreateDir("stage")
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if err := stage.verifyDirMode(0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"source", "dest"} {
		if err := stage.WriteFileAtomic(name, []byte(name), PrivateFileMode); err != nil {
			t.Fatal(err)
		}
	}
	f, st, err := root.OpenFileVerifiedReadOnly("stage/source")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		t.Fatal("non-private staged file")
	}
	if err := RenameExclusive(stage.FD(), "source", stage.FD(), "dest"); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("RENAME_EXCL: %v", err)
	}
	if err := RenameExclusive(stage.FD(), "source", stage.FD(), "published"); err != nil {
		t.Fatal(err)
	}
	if err := stage.Sync(); err != nil {
		t.Fatal(err)
	}
	if b, err := root.ReadFile("stage/dest"); err != nil || string(b) != "dest" {
		t.Fatalf("overwritten target: %q %v", b, err)
	}
	if err := os.Symlink("dest", filepath.Join(stage.Path(), "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := root.ReadFile("stage/link"); err == nil {
		t.Fatal("followed leaf symlink")
	}
	if err := os.Rename(stage.Path(), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("moved", stage.Path()); err != nil {
		t.Fatal(err)
	}
	if _, err := root.ReadFile("stage/published"); err == nil {
		t.Fatal("followed substituted parent")
	}
	if b, err := stage.ReadFile("published"); err != nil || string(b) != "source" {
		t.Fatalf("lost pinned stage: %q %v", b, err)
	}

	paths, err := ResolvePaths(dir)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir, err := paths.OpenRuntime(true)
	if err != nil {
		t.Fatal(err)
	}
	defer runtimeDir.Close()
	path := filepath.Join(runtimeDir.Path(), "daemon.sock")
	if len(path) > 103 {
		t.Fatalf("Darwin socket path is %d bytes", len(path))
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}
