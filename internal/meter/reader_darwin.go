package meter

import (
	"os"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func openMirror(root *store.Root) (*os.File, unix.Stat_t, error) {
	// Reject aliases, including a hard link to a live SQLite database.
	file, st, err := root.OpenFileVerifiedReadOnly(TelemetryRODBFile)
	if err == nil && st.Nlink != 1 {
		file.Close()
		return nil, unix.Stat_t{}, store.ErrValidation
	}
	return file, st, err
}
