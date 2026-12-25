package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitGeodataDirectDialErrors(t *testing.T) {
	lines := []string{
		`time="2026-12-25T10:00:01Z" level=info msg="[TCP] 127.0.0.1:50001 --> cn.example.com:443 match Match using DIRECT"`,
		`time="2026-12-25T10:00:02Z" level=warning msg="[TCP] dial DIRECT (match Match/) 127.0.0.1:50002 --> api.openai.com:443 error: dial tcp 104.18.1.1:443: i/o timeout"`,
		`time="2026-12-25T10:00:05Z" level=warning msg="[TCP] dial DIRECT (match Match/) 127.0.0.1:50003 --> API.OPENAI.COM:443 error: read: connection reset by peer"`,
		`time="2026-12-25T10:00:06Z" level=warning msg="[TCP] dial DIRECT 127.0.0.1:50004 --> claude.ai:443 error: unexpected EOF"`,
		`time="2026-12-25T10:00:06Z" level=info msg="[TCP] dial DIRECT 127.0.0.1:50006 --> geofence.example:443 connected"`,
		`time="2026-12-25T10:00:07Z" level=warning msg="[TCP] dial hoopa-route::work 127.0.0.1:50005 --> ignored.proxy:443 error: i/o timeout"`,
	}
	got := AnalyzeDirectDialErrors(lines, 10)
	if len(got) != 2 {
		t.Fatalf("expected 2 direct error hosts, got %+v", got)
	}
	if got[0].Host != "api.openai.com" || got[0].Count != 2 || !strings.Contains(got[0].LastError, "connection reset") || got[0].LastSeen != "2026-12-25T10:00:05Z" {
		t.Fatalf("unexpected top host summary: %+v", got[0])
	}
	if got[1].Host != "claude.ai" || got[1].Count != 1 || !strings.Contains(got[1].LastError, "EOF") {
		t.Fatalf("unexpected second host summary: %+v", got[1])
	}

	// End-to-end read from state/logs/mihomo.log with --top 1.
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	logRoot, err := state.MkdirAll(logDir)
	if err != nil {
		t.Fatal(err)
	}
	logRoot.Close()
	if err := os.WriteFile(filepath.Join(paths.StateDir, logDir, logFile), []byte(strings.Join(lines, "\n")+"\n"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	top1, err := ReadDirectDialErrors(state, 100, 1)
	if err != nil {
		t.Fatalf("ReadDirectDialErrors failed: %v", err)
	}
	if len(top1) != 1 || top1[0].Host != "api.openai.com" || top1[0].Count != 2 {
		t.Fatalf("unexpected ReadDirectDialErrors top 1: %+v", top1)
	}
}
