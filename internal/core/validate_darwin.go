package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

var ErrConfigFDUnproven = errors.New("cannot prove read-only anonymous Mihomo configuration descriptor")

// Same-PID reload is intentionally unavailable on Darwin.
func OpenRunningMihomoBinary(platform.ProcessIdentity) (*os.File, error) { return nil, unix.ENOTSUP }

// allowSelfMockCore is strictly for Go test binaries (testing.Testing())
// that launch their own test executable as a mock Mihomo core. Production
// binaries never satisfy testing.Testing().
var allowSelfMockCore atomic.Bool

// AllowSelfMockCoreForTest permits a `go test` binary on Darwin to validate
// and launch its own executable (selfExecutable) as a mock Mihomo core when
// official Mihomo release pins are absent. Panics outside `go test`.
func AllowSelfMockCoreForTest() {
	if !testing.Testing() {
		panic("core.AllowSelfMockCoreForTest called outside go test")
	}
	allowSelfMockCore.Store(true)
}

func isSelfMockExecutable(bin *os.File) bool {
	if !testing.Testing() || !allowSelfMockCore.Load() || bin == nil || selfExecutable == "" || bin.Name() != selfExecutable {
		return false
	}
	var held, self unix.Stat_t
	if err := unix.Fstat(int(bin.Fd()), &held); err != nil {
		return false
	}
	if err := unix.Lstat(selfExecutable, &self); err != nil {
		return false
	}
	return held.Dev == self.Dev && held.Ino == self.Ino
}

func nativeLaunchCheck() error {
	if testing.Testing() && allowSelfMockCore.Load() {
		return nil
	}
	if _, ok := binselect.Find("mihomo", "1.19.36"); !ok {
		return fmt.Errorf("%w: Darwin Mihomo release digests are unavailable", ErrValidateExec)
	}
	return nil
}

func verifyDarwinImage(bin *os.File) (platform.FileIdentity, error) {
	if release, ok := binselect.Find("mihomo", "1.19.36"); ok {
		return verifyDarwinExecutable(bin, release.Files["mihomo"])
	}
	if isSelfMockExecutable(bin) {
		digest, err := binselect.Digest(io.NewSectionReader(bin, 0, binselect.MaxExecutable), binselect.MaxExecutable)
		if err != nil {
			return platform.FileIdentity{}, err
		}
		return verifyDarwinExecutable(bin, digest)
	}
	return platform.FileIdentity{}, binselect.ErrInvalid
}

func verifyDarwinExecutable(bin *os.File, digest string) (platform.FileIdentity, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(bin.Fd()), &st); err != nil {
		return platform.FileIdentity{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0111 == 0 || st.Mode&06022 != 0 || st.Nlink != 1 ||
		(st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
		return platform.FileIdentity{}, validationFailed("unprotected Mihomo executable")
	}
	if err := verifyThinMachO(bin, st.Size, runtime.GOARCH, digest); err != nil {
		return platform.FileIdentity{}, err
	}
	if err := verifyDarwinPath(bin); err != nil {
		return platform.FileIdentity{}, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(bin.Fd()), &after); err != nil || after.Ctim != st.Ctim || after.Size != st.Size {
		return platform.FileIdentity{}, ErrIdentityUnverified
	}
	return platform.FileIdentity{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

// Darwin has no execveat. Require a protected absolute path, no symlinks in
// any component, and the same vnode as the descriptor retained by the caller.
func verifyDarwinPath(file *os.File) error {
	if file == nil {
		return ErrIdentityUnverified
	}
	name := file.Name()
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return ErrIdentityUnverified
	}
	for dir := filepath.Dir(name); dir != "/"; dir = filepath.Dir(dir) {
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) ||
			(st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) {
			return ErrIdentityUnverified
		}
	}
	fd, err := unix.Open(name, unix.O_EVTONLY|unix.O_NOFOLLOW_ANY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var held, linked unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstat(fd, &linked); err != nil {
		return err
	}
	if held.Dev != linked.Dev || held.Ino != linked.Ino {
		return ErrIdentityUnverified
	}
	return nil
}

func verifyDarwinHome(home *os.File) error {
	if err := verifyDarwinPath(home); err != nil {
		return err
	}
	parent, err := store.OpenRoot(filepath.Dir(home.Name()), false)
	if err != nil {
		return err
	}
	defer parent.Close()
	// Recheck 0500 directories, the allowlist and singly-linked 0400 files.
	checked, err := parent.OpenPinnedSubdirFD(filepath.Base(home.Name()))
	if err != nil {
		return err
	}
	defer checked.Close()
	var staged, pinned unix.Stat_t
	if err := unix.Fstat(int(checked.Fd()), &staged); err != nil {
		return err
	}
	if err := unix.Fstat(int(home.Fd()), &pinned); err != nil {
		return err
	}
	if staged.Dev != pinned.Dev || staged.Ino != pinned.Ino {
		return ErrIdentityUnverified
	}
	return verifyDarwinPath(home)
}

func RunMihomoValidationWithSafePaths(ctx context.Context, home, cfg, bin *os.File, safePaths string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if safePaths != "" && (!filepath.IsAbs(safePaths) || filepath.Clean(safePaths) != safePaths || strings.ContainsAny(safePaths, "\x00:")) {
		return nil, ErrValidateExec
	}
	if err := verifyDarwinConfig(cfg); err != nil {
		return nil, errors.Join(ErrValidateExec, err)
	}
	if err := verifyDarwinHome(home); err != nil {
		return nil, errors.Join(ErrValidateExec, err)
	}
	want, err := verifyDarwinImage(bin)
	if err != nil {
		return nil, errors.Join(ErrValidateExec, err)
	}
	return runDarwinValidation(ctx, home, cfg, bin, safePaths, want)
}

func runDarwinValidation(ctx context.Context, home, cfg, bin *os.File, safePaths string, want platform.FileIdentity) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin.Name(), darwinMihomoArgs(home.Name(), false)...)
	cmd.Env = BuildMihomoChildEnvWithSafePaths(home.Name(), safePaths)
	cmd.ExtraFiles = []*os.File{home, cfg}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(ErrValidateExec, err)
	}
	h, err := darwinChildHandle(cmd.Process, want)
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, errors.Join(ErrValidateExec, err, cmd.Wait())
	}
	defer h.Close()
	waitErr := cmd.Wait()
	if err := errors.Join(verifyDarwinPath(bin), verifyDarwinHome(home)); err != nil {
		return nil, errors.Join(ErrValidateExec, err, waitErr)
	}
	return out.Bytes(), waitErr
}

// Probe the same devfs interface Mihomo will use, without consuming data
// from the shared file offset. A named file is never an acceptable fallback.
func verifyDarwinConfig(f *os.File) error {
	if f == nil {
		return ErrConfigFDUnproven
	}
	var held unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &held); err != nil || held.Mode != unix.S_IFREG|0400 || held.Uid != uint32(os.Geteuid()) ||
		held.Nlink != 0 || held.Size <= 0 {
		return ErrConfigFDUnproven
	}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return ErrConfigFDUnproven
	}
	if offset, err := f.Seek(0, io.SeekCurrent); err != nil || offset != 0 {
		return ErrConfigFDUnproven
	}
	probe, err := os.Open("/dev/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return ErrConfigFDUnproven
	}
	defer probe.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(probe.Fd()), &st); err != nil || st.Dev != held.Dev || st.Ino != held.Ino || st.Nlink != 0 {
		return ErrConfigFDUnproven
	}
	return nil
}

func openAnonymousMihomoConfig(stage *store.Root, config []byte) (_ *os.File, resultErr error) {
	defer func() {
		if resultErr != nil && !errors.Is(resultErr, ErrConfigFDUnproven) {
			resultErr = errors.Join(ErrConfigFDUnproven, resultErr)
		}
	}()
	if stage == nil || len(config) == 0 {
		return nil, store.ErrValidation
	}
	dir, err := stage.OpenDirFD(".")
	if err != nil {
		return nil, err
	}
	dir.Close()
	name := ".config-" + rand.Text()
	w, err := stage.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	removed := false
	defer func() {
		if !removed {
			resultErr = errors.Join(resultErr, ignoreMissing(stage.RemoveFile(name)))
		}
	}()
	_, err = w.Write(config)
	if err == nil {
		err = w.Chmod(store.ReadOnlyFileMode)
	}
	if err == nil {
		err = w.Sync()
	}
	before, statErr := w.Stat()
	if err = errors.Join(err, statErr); err != nil {
		return nil, errors.Join(err, w.Close())
	}
	// Pin the reader before closing the writer to prevent inode recycling.
	r, err := stage.OpenFile(name, os.O_RDONLY)
	if err != nil {
		return nil, errors.Join(err, w.Close())
	}
	after, err := r.Stat()
	if err == nil && (!os.SameFile(before, after) || after.Mode() != store.ReadOnlyFileMode || after.Size() != int64(len(config))) {
		err = store.ErrValidation
	}
	if err = errors.Join(err, w.Close()); err == nil {
		err = stage.RemoveFile(name)
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	removed = true
	if digest, err := binselect.Digest(io.NewSectionReader(r, 0, after.Size()), after.Size()); err != nil || digest != store.SHA256Hex(config) {
		r.Close()
		return nil, ErrConfigFDUnproven
	}
	if err := verifyDarwinConfig(r); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}
