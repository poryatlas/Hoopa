package meter

import (
	"os"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func openMirror(root *store.Root) (*os.File, unix.Stat_t, error) {
	return root.OpenFileVerifiedReadOnly(TelemetryRODBFile)
}
