package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
)

func TestDepsCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOOPA_HOME", home)
	t.Setenv("PATH", t.TempDir())
	pinned := len(binselect.Catalog(runtime.GOARCH)) > 0
	if !pinned && runtime.GOOS != "darwin" {
		t.Fatalf("missing pinned mihomo catalog on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	type depsCase struct {
		args   string
		code   int
		want   string
		forbid string
	}
	cases := []depsCase{
		{"migrate hoopa-ring --help", 0, "--old-cli-sha256", ""},
		{"migrate hoopa-ring --to 0.2.3", ExitUsage, "invalid_request", ""},
		{"migrate hoopa-ring --to 0.2.2 --file bad", ExitUsage, "invalid_request", ""},
		{"migrate hoopa-ring --to 0.2.3 --to 0.2.2", ExitUsage, "invalid_request", ""},
		{"migrate mihomo", ExitUsage, "invalid_request", ""},
		{"check --scenario managed --strict", ExitValidation, `"ready":false`, ""},
		{"check --scenario external --strict", 0, `"ready":true`, ""},
		{"check --scenario gate --strict", ExitUsage, "invalid_request", ""},
		{"check --offline", 0, `"daemon_state":"skipped"`, ""},
		{"install tailscale --dry-run", ExitUsage, "invalid_request", ""},
		{"install mihomo --file=", ExitUsage, "invalid_request", ""},
		{"install mihomo --release=", ExitUsage, "invalid_request", ""},
		{"rollback mihomo --dry-run", ExitValidation, "validation_failed", ""},
		{"install ../../outside --dry-run", ExitUsage, "invalid_request", ""},
		{"check --scenario auto --help", 0, "--strict", ""},
	}
	if pinned {
		cases = append(cases,
			depsCase{"list", 0, "1.19.36", ""},
			depsCase{"install mihomo --dry-run", 0, `"selection":"1.19.36"`, ""},
			depsCase{"update mihomo --no-select --dry-run", 0, `"selection":"path"`, ""},
			depsCase{"use mihomo --release path --dry-run", 0, `"changed":false`, ""},
			depsCase{"prune mihomo --dry-run", 0, `"changed":false`, ""},
		)
	} else {
		cases = append(cases,
			depsCase{"list", 0, `"releases":null`, "1.19.36"},
			depsCase{"install mihomo --dry-run", ExitValidation, "unsupported dependency or architecture", ""},
			depsCase{"update mihomo --no-select --dry-run", ExitValidation, "unsupported dependency or architecture", ""},
			depsCase{"use mihomo --release path --dry-run", ExitValidation, "unsupported dependency or architecture", ""},
			depsCase{"prune mihomo --dry-run", ExitValidation, "unsupported dependency or architecture", ""},
		)
	}
	for _, tc := range cases {
		t.Run(tc.args, func(t *testing.T) {
			var out, stderr bytes.Buffer
			app := App{Stdout: &out, Stderr: &stderr}
			code := app.Run(append([]string{"--json", "deps"}, strings.Fields(tc.args)...))
			if code != tc.code || stderr.Len() != 0 || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), tc.want) || (tc.forbid != "" && strings.Contains(out.String(), tc.forbid)) || strings.Contains(out.String(), home) {
				t.Fatalf("exit=%d stderr=%s stdout=%s", code, &stderr, &out)
			}
		})
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) > 0 {
		t.Fatal("read-only operations wrote workspace files")
	}
}
