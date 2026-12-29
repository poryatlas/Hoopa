package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestDepsCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOOPA_HOME", home)
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		args string
		code int
		want string
	}{
		{"check --scenario gate --strict", ExitValidation, `"ready":false`},
		{"check --scenario external --strict", 0, `"ready":true`},
		{"check --offline", 0, `"daemon_state":"skipped"`},
		{"list", 0, "1.106.6"},
		{"install tailscale --dry-run", 0, `"selection":"1.106.6"`},
		{"update mihomo --no-select --dry-run", 0, `"selection":"path"`},
		{"install tailscale --file=", ExitUsage, "invalid_request"},
		{"install tailscale --release=", ExitUsage, "invalid_request"},
		{"use mihomo --release path --dry-run", 0, `"changed":false`},
		{"prune mihomo --dry-run", 0, `"changed":false`},
		{"rollback tailscale --dry-run", ExitValidation, "validation_failed"},
		{"install ../../outside --dry-run", ExitUsage, "invalid_request"},
		{"check --scenario auto --help", 0, "--strict"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var out, stderr bytes.Buffer
			app := App{Stdout: &out, Stderr: &stderr}
			code := app.Run(append([]string{"--json", "deps"}, strings.Fields(tc.args)...))
			if code != tc.code || stderr.Len() != 0 || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), home) {
				t.Fatalf("exit=%d stderr=%s stdout=%s", code, &stderr, &out)
			}
		})
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) > 0 {
		t.Fatal("read-only operations wrote workspace files")
	}
}
