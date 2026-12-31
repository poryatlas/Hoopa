package store

import "golang.org/x/sys/unix"

// RenameExclusive publishes a staged file or directory without replacing an existing entry.
func RenameExclusive(fromDir int, from string, toDir int, to string) error {
	return unix.RenameatxNp(fromDir, from, toDir, to, unix.RENAME_EXCL)
}
