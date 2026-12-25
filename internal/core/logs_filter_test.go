package core

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitCoreLogsFilterAndFollow(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	stateRoot, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer stateRoot.Close()

	logPath := filepath.Join(paths.StateDir, logDir, logFile)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	initial := "" +
		"time=\"2026-12-01T00:00:01Z\" level=debug msg=\"debug detail\"\n" +
		"time=\"2026-12-01T00:00:02Z\" level=info msg=\"[TCP] 127.0.0.1 -> api.example match DIRECT\"\n" +
		"time=\"2026-12-01T00:00:03Z\" level=warning msg=\"[TCP] dial DIRECT (match MATCH) to slow.example:443 error: i/o timeout\"\n" +
		"time=\"2026-12-01T00:00:04Z\" level=error msg=\"[DNS] lookup timeout for other.example\"\n" +
		"untagged startup banner line\n"
	if err := os.WriteFile(logPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// Level warning excludes debug, info, and untagged lines; keeps warning + error.
	got, err := ReadLogsFiltered(stateRoot, 10, LogFilter{MinLevel: "warning"})
	if err != nil {
		t.Fatalf("ReadLogsFiltered(warning): %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("warning lines = %#v, want 2", got)
	}

	// Match + level narrows further and honors case-insensitivity.
	got, err = ReadLogsFiltered(stateRoot, 10, LogFilter{MinLevel: "warning", Match: "SLOW.EXAMPLE"})
	if err != nil {
		t.Fatalf("ReadLogsFiltered(warning+match): %v", err)
	}
	if len(got) != 1 || got[0] != "time=\"2026-12-01T00:00:03Z\" level=warning msg=\"[TCP] dial DIRECT (match MATCH) to slow.example:443 error: i/o timeout\"" {
		t.Fatalf("filtered line = %#v", got)
	}

	// Error level only returns error (or fatal/ERR).
	got, err = ReadLogsFiltered(stateRoot, 10, LogFilter{MinLevel: "error"})
	if err != nil {
		t.Fatalf("ReadLogsFiltered(error): %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("error lines = %#v, want 1", got)
	}

	// Follow applies filter to newly appended lines too.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	follower, err := OpenLogFollowerFiltered(ctx, stateRoot, 10, LogFilter{MinLevel: "warning", Match: "timeout"})
	if err != nil {
		t.Fatalf("OpenLogFollowerFiltered: %v", err)
	}
	defer follower.Close()

	var streamed []string
	done := make(chan error, 1)
	go func() {
		done <- follower.Follow(ctx, func(line string) error {
			streamed = append(streamed, line)
			if len(streamed) >= 3 {
				cancel()
			}
			return nil
		})
	}()

	time.Sleep(80 * time.Millisecond)
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("time=\"2026-12-01T00:00:05Z\" level=info msg=\"timeout ignored at info\"\n")
	_, _ = f.WriteString("2026-12-01 WRN dial DIRECT to late.example:443 timeout\n")
	_ = f.Close()

	if err := <-done; err != nil {
		t.Fatalf("Follow error: %v", err)
	}
	if len(streamed) != 3 || !slices.Contains(streamed, "2026-12-01 WRN dial DIRECT to late.example:443 timeout") {
		t.Fatalf("streamed filtered lines = %#v", streamed)
	}
}
