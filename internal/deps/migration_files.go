package deps

import (
	"bytes"
	"context"
	"crypto/rand"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	migrationBarrier = ".ring-pair-migration"
	daemonLock       = ".daemon.lock"
)

// Both CLI generations reject a mutable daemon lock with multiple links.
// Keep a second link to the *same locked inode* across every file switch,
// including a crash. There is no unlock/rename window for an older daemon.
func migrationLock(state *store.Root) (*os.File, bool, error) {
	f, err := state.OpenFile(daemonLock, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		f, err = state.OpenFile(daemonLock, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	}
	if err != nil {
		return nil, false, err
	}
	fd := int(f.Fd())
	var st, marker unix.Stat_t
	missing := errors.Is(unix.Fstatat(state.FD(), migrationBarrier, &marker, unix.AT_SYMLINK_NOFOLLOW), fs.ErrNotExist)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || unix.Fstat(fd, &st) != nil ||
		st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFREG|0600 || !sameRingEntry(state.FD(), daemonLock, fd) ||
		missing && st.Nlink != 1 || !missing && (st.Nlink != 2 || !sameRingEntry(state.FD(), migrationBarrier, fd)) {
		f.Close()
		return nil, false, invalid("stop the daemon and verify its migration lock")
	}
	return f, !missing, nil
}

func (m ringMigration) removeBarrier(state *store.Root, lockFD int) error {
	fd := state.FD()
	if !sameRingEntry(fd, daemonLock, lockFD) || !sameRingEntry(fd, migrationBarrier, lockFD) {
		return binselect.ErrInvalid
	}
	if err := unix.Unlinkat(fd, migrationBarrier, 0); err != nil {
		return &os.PathError{Op: "unlink", Path: migrationBarrier, Err: err}
	}
	if err := m.syncRoot(state); err != nil {
		return &store.ErrDirSyncUnconfirmed{Dir: m.paths.StateDir, Err: err}
	}
	return nil
}

func privateBytes(dir *store.Root, name string, limit int64) ([]byte, error) {
	f, size, err := openPrivatePairFile(dir, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readExactFile(f, size)
}

func openPrivatePairFile(dir *store.Root, name string, limit int64) (*os.File, int64, error) {
	f, st, err := dir.OpenFileVerifiedReadOnly(name)
	if err != nil {
		return nil, 0, err
	}
	if st.Nlink != 1 || st.Size == 0 || st.Size > limit {
		f.Close()
		return nil, 0, binselect.ErrInvalid
	}
	return f, st.Size, nil
}

// The external CLI directory may be 0755. Require a non-writable-by-others
// ancestry, a user-owned regular executable, and a pinned parent descriptor.
func readCLI(dir *os.File, name string) ([]byte, error) {
	f, size, err := openVerifiedCLI(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readExactFile(f, size)
}

func openVerifiedCLI(dir *os.File, name string) (*os.File, int64, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), "hoopa")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 ||
		(st.Mode != unix.S_IFREG|0700 && st.Mode != unix.S_IFREG|0755) || st.Size <= 0 || st.Size > binselect.MaxExecutable {
		f.Close()
		return nil, 0, binselect.ErrInvalid
	}
	return f, st.Size, nil
}

func readExactFile(f *os.File, size int64) ([]byte, error) {
	data := make([]byte, size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, binselect.ErrInvalid
	}
	return data, nil
}

func isCLI(data []byte) bool {
	info, err := buildinfo.Read(bytes.NewReader(data))
	return err == nil && info.GoVersion == "go1.27.4" && info.Path == "github.com/poryatlas/hoopa/cmd/hoopa"
}

func (m ringMigration) replaceCLI(dir *os.File, previous, next []byte) error {
	if !bytes.Equal(previous, next) {
		if err := renameCLI(dir, previous, next); err != nil {
			return err
		}
	}
	f, size, err := openVerifiedCLI(dir, "hoopa")
	return m.syncPairFile(int(dir.Fd()), "hoopa", next, f, size, err)
}

func renameCLI(dir *os.File, previous, next []byte) error {
	fd := int(dir.Fd())
	name := ".hoopa-pair-" + rand.Text()
	tmp, err := unix.Openat(fd, name, unix.O_WRONLY|unix.O_EXCL|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0700)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(fd, name, 0)
	f := os.NewFile(uintptr(tmp), "hoopa")
	_, err = f.Write(next)
	if errors.Join(err, f.Chmod(0700), f.Sync(), f.Close()) != nil {
		return binselect.ErrInvalid
	}
	current, err := readCLI(dir, "hoopa")
	if err != nil || !bytes.Equal(current, previous) {
		return binselect.ErrInvalid
	}
	return unix.Renameat(fd, name, fd, "hoopa")
}

func (m ringMigration) switchPrivatePairFile(dir *store.Root, name string, previous, next []byte, limit int64) error {
	if !bytes.Equal(previous, next) {
		if err := replacePrivatePairEntry(dir, name, previous, next, limit); err != nil {
			return err
		}
	}
	f, size, err := openPrivatePairFile(dir, name, limit)
	return m.syncPairFile(dir.FD(), name, next, f, size, err)
}

func replacePrivatePairEntry(dir *store.Root, name string, previous, next []byte, limit int64) error {
	fd := dir.FD()
	var temp string
	if next != nil {
		temp = ".hoopa-pair-" + rand.Text()
		f, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		defer unix.Unlinkat(fd, temp, 0)
		_, err = f.Write(next)
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	current, err := privateBytes(dir, name, limit)
	if errors.Is(err, fs.ErrNotExist) {
		current, err = nil, nil
	}
	if err != nil || !bytes.Equal(current, previous) {
		return binselect.ErrInvalid
	}
	if next == nil {
		return unix.Unlinkat(fd, name, 0)
	}
	return unix.Renameat(fd, temp, fd, name)
}

// Seeing the expected bytes (or a removed declaration) after an interruption
// proves the live namespace only. Sync the verified inode and its pinned
// parent before treating the switch as durable.
func (m ringMigration) syncPairFile(parent int, name string, expected []byte, f *os.File, size int64, err error) error {
	if expected == nil && errors.Is(err, fs.ErrNotExist) {
		return m.syncPairDir(parent)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := readExactFile(f, size)
	if err != nil || !bytes.Equal(data, expected) || !sameRingEntry(parent, name, int(f.Fd())) {
		return binselect.ErrInvalid
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return m.syncPairDir(parent)
}

func (m ringMigration) syncPairDir(fd int) error {
	if m.syncDirHook != nil {
		return m.syncDirHook(fd)
	}
	return unix.Fsync(fd)
}

// Run only a digest-verified CLI. Preserve workspace selection but never pass
// credentials, proxy variables, loader options or a PATH to the child.
func checkPair(ctx context.Context, p store.Paths, cli, version string) error {
	run := func(args ...string) ([]byte, error) {
		if p.Root != "" {
			args = append([]string{"--home", p.Root}, args...)
		}
		cmd := exec.CommandContext(ctx, cli, append(args, "--json")...)
		cmd.Env = []string{}
		for _, key := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
		return cmd.Output()
	}
	var build struct {
		OK   bool
		Data struct{ Version string }
	}
	data, err := run("--version")
	if err != nil || json.Unmarshal(data, &build) != nil || !build.OK || build.Data.Version != version {
		return invalid("cannot confirm the paired CLI version")
	}
	var result struct {
		OK   bool
		Data RingReport
	}
	data, err = run("deps", "check", binselect.RingTool, "--offline", "--strict")
	if err != nil || json.Unmarshal(data, &result) != nil || !result.OK || !result.Data.Ready ||
		result.Data.CLIVersion != version || result.Data.Disk == nil || !result.Data.Disk.DigestVerified ||
		result.Data.Disk.Version != version || result.Data.Disk.OS != runtime.GOOS || result.Data.Disk.Arch != runtime.GOARCH {
		return invalid("paired CLI failed strict offline Ring verification")
	}
	if _, err := run("ring", "status", "--offline"); err != nil {
		return invalid("Ring configuration is incompatible with the paired CLI")
	}
	return nil
}

// This receipt is evidence only after checkPair has used the separately
// trusted 0.2.2 CLI's embedded pins. Never use it as an install catalog.
func verifyLegacy(root *store.Root, expected *binselect.RingRelease) error {
	dir, err := root.OpenDir(legacyRingVersion)
	if err != nil {
		return err
	}
	defer dir.Close()
	var receipt ringReceipt
	if err := readRingJSON(dir, "installed.json", &receipt); err != nil {
		return err
	}
	r := receipt.Release
	legacyTags := strings.Replace(binselect.RingBuildTags, "ts_omit_serve,", "ts_omit_serve,ts_omit_acme,", 1)
	if r.Version != legacyRingVersion || r.Protocol != 1 || r.OS != runtime.GOOS || r.Arch != runtime.GOARCH ||
		r.Upstream != binselect.RingUpstream || r.BuildTags != legacyTags || len(r.Revision) != 40 ||
		!store.IsSHA256(r.ArchiveSHA256) || !store.IsSHA256(r.ExecutableSHA256) ||
		*expected != (binselect.RingRelease{}) && *expected != r {
		return binselect.ErrInvalid
	}
	if _, err := verifyRingFiles(dir, r); err != nil {
		return err
	}
	*expected = r
	return nil
}

func openCLIParent(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, binselect.ErrInvalid
	}
	return ringOpenPath(filepath.Dir(path), true)
}

// As for pruning, Linux reports ETXTBSY on a live image. On both platforms
// the independent identity lock remains held as well.
func holdRingImage(root *store.Root, version string) (int, error) {
	dir, err := root.OpenDir(version)
	if err != nil {
		return -1, err
	}
	defer dir.Close()
	fd, err := unix.Openat(dir.FD(), binselect.RingTool, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, invalid("Ring release may still be running")
	}
	if !sameRingEntry(root.FD(), version, dir.FD()) || !sameRingEntry(dir.FD(), binselect.RingTool, fd) {
		unix.Close(fd)
		return -1, binselect.ErrInvalid
	}
	return fd, nil
}
