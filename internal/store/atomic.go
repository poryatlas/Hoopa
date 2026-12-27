package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ErrDirSyncUnconfirmed means a rename or unlink has already changed the
// visible namespace, but its durability could not be confirmed.
type ErrDirSyncUnconfirmed struct {
	Dir string
	Err error
}

func (e *ErrDirSyncUnconfirmed) Error() string {
	return fmt.Sprintf("sync of %q after directory entry changed: %v", e.Dir, e.Err)
}

func (e *ErrDirSyncUnconfirmed) Unwrap() error { return e.Err }

func (r *Root) syncAfterChange() error {
	if err := r.Sync(); err != nil {
		return &ErrDirSyncUnconfirmed{Dir: r.dir.Name(), Err: err}
	}
	return nil
}

// WriteFileAtomic writes a private sibling temp and replaces name only after
// its contents and final mode are synced. The parent must already exist.
func (r *Root) WriteFileAtomic(name string, data []byte, mode fs.FileMode) error {
	return r.writeFileAtomic(name, data, mode, true)
}

func (r *Root) writeFileAtomic(name string, data []byte, mode fs.FileMode, replace bool) error {
	if mode != PrivateFileMode && mode != ReadOnlyFileMode {
		return invalidf("managed file mode must be 0600 or 0400")
	}
	parent, leaf, err := r.parentDir(name)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.checkLeaf(leaf, false, true); err != nil {
		return err
	}
	temp := ".hoopa-write-" + rand.Text()
	file, err := parent.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	replaced := false
	defer func() {
		if !replaced {
			_ = unix.Unlinkat(parent.fd(), temp, 0)
		}
	}()
	if err := writeAndSync(file, data, mode); err != nil {
		return err
	}
	if err := parent.checkLeaf(leaf, false, true); err != nil {
		return err
	}
	if replace {
		if err := unix.Renameat(parent.fd(), temp, parent.fd(), leaf); err != nil {
			return pathError("replace file", name, err)
		}
	} else if err := unix.Renameat2(parent.fd(), temp, parent.fd(), leaf, unix.RENAME_NOREPLACE); err != nil {
		return pathError("create file", name, err)
	}
	replaced = true
	return parent.syncAfterChange()
}

func writeAndSync(file *os.File, data []byte, mode fs.FileMode) (err error) {
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if mode != PrivateFileMode {
		if err := file.Chmod(mode); err != nil {
			return err
		}
	}
	return file.Sync()
}

// Rename moves a regular file or directory using pinned parent directories.
func (r *Root) Rename(oldName, newName string) error {
	oldParent, oldLeaf, err := r.parentDir(oldName)
	if err != nil {
		return err
	}
	defer oldParent.Close()
	if err := oldParent.checkLeaf(oldLeaf, true, false); err != nil {
		return err
	}
	newParent, newLeaf, err := r.parentDir(newName)
	if err != nil {
		return err
	}
	defer newParent.Close()
	if err := newParent.checkLeaf(newLeaf, true, true); err != nil {
		return err
	}
	if err := unix.Renameat(oldParent.fd(), oldLeaf, newParent.fd(), newLeaf); err != nil {
		return pathError("rename", newName, err)
	}
	err = newParent.syncAfterChange()
	if filepath.Dir(oldName) != filepath.Dir(newName) {
		err = errors.Join(err, oldParent.syncAfterChange())
	}
	return err
}

// RemoveFile unlinks a confined regular file and syncs its parent.
func (r *Root) RemoveFile(name string) error {
	parent, leaf, err := r.parentDir(name)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.checkLeaf(leaf, false, false); err != nil {
		return err
	}
	if err := unix.Unlinkat(parent.fd(), leaf, 0); err != nil {
		return pathError("unlink", name, err)
	}
	return parent.syncAfterChange()
}

// PruneDigestFiles removes obsolete blobs after the caller durably switches
// or removes their metadata pointer under the exclusive config lock. The
// return value reports whether any blobs were removed.
func (r *Root) PruneDigestFiles(dir, prefix, suffix, keep string) (bool, error) {
	names, err := r.ReadDirNames(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	removed := false
	for _, name := range names {
		rest, matches := strings.CutPrefix(name, prefix)
		digest, ends := strings.CutSuffix(rest, suffix)
		if matches && ends && IsSHA256(digest) && digest != keep {
			if err := r.RemoveFile(filepath.Join(dir, name)); err != nil {
				return removed, err
			}
			removed = true
		}
	}
	return removed, nil
}
