package store

import "golang.org/x/sys/unix"

// RenameExclusive publishes a staged file or directory without replacing an existing entry.
func RenameExclusive(fromDir int, from string, toDir int, to string) error {
	return unix.Renameat2(fromDir, from, toDir, to, unix.RENAME_NOREPLACE)
}
