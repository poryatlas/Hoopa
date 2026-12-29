package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestTelemetryMaintenanceCLI(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "new-home"))
	f.call(ExitOK, "telemetry", "check", "--json")
	if _, err := os.Stat(f.home); !os.IsNotExist(err) {
		t.Fatalf("empty check created files: %v", err)
	}
	for _, args := range [][]string{{"telemetry"}, {"telemetry", "backup", "--apply"}, {"telemetry", "restore", "--apply", "--dry-run"}, {"telemetry", "restore", "--from", "../x"}, {"notify", "replay", "--apply", "--dry-run"}} {
		f.call(ExitUsage, args...)
	}
	root, err := store.OpenRoot(f.paths.StateDir, true)
	opsMust(t, err)
	defer root.Close()
	s, err := meter.Open(t.Context(), root)
	opsMust(t, err)
	opsMust(t, s.PublishReadOnlySnapshot(t.Context(), meter.PublishOptions{}))
	opsMust(t, s.Close())
	opsMust(t, root.WriteFileAtomic(meter.TelemetryDBFile, []byte("private-test-data"), 0600))
	out, _ := f.call(ExitRuntime, "telemetry", "check", "--json")
	if !strings.Contains(out, `"live":"corrupt"`) || strings.Contains(out, f.home) {
		t.Fatalf("check %s", out)
	}
	out, _ = f.call(ExitOK, "telemetry", "restore")
	if !strings.Contains(out, "Preview") || us3Read(t, filepath.Join(f.paths.StateDir, meter.TelemetryDBFile)) != "private-test-data" {
		t.Fatalf("preview %s", out)
	}
	out, _ = f.call(ExitOK, "telemetry", "restore", "--apply", "--json")
	if !strings.Contains(out, `"applied":true`) || strings.Contains(out, f.home) || strings.Contains(out, "private-test-data") {
		t.Fatalf("restore %s", out)
	}
	f.call(ExitOK, "telemetry", "check")
}
