package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func runRetiredApp(home string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}
	full := append([]string{"--home", home}, args...)
	code := app.Run(full)
	return code, stdout.String(), stderr.String()
}

func TestRetiredLegacyCLI(t *testing.T) {
	cases := [][]string{
		{"tailscale"},
		{"tailscale", "status"},
		{"tailscale", "login"},
		{"tailscale", "mode", "set", "userspace"},
		{"tailscale", "--help"},
		{"gate"},
		{"gate", "open", "web", "--target", "127.0.0.1:8080", "--port", "18080"},
		{"gate", "list"},
		{"gate", "status"},
		{"gate", "close", "--all"},
		{"gate", "--help"},
		{"doctor", "--tailscale"},
		{"doctor", "--tailscale", "--offline"},
		{"doctor", "--route", "work", "--tailscale"},
	}
	for _, tc := range cases {
		name := strings.Join(tc, "_")
		t.Run(name+"/text", func(t *testing.T) {
			home := t.TempDir()
			code, stdout, stderr := runRetiredApp(home, tc...)
			if code != ExitValidation {
				t.Fatalf("%v: exit=%d, want %d; stdout=%q stderr=%q", tc, code, ExitValidation, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("%v: unexpected stdout=%q", tc, stdout)
			}
			if !strings.Contains(stderr, "hoopa ring migrate --dry-run") {
				t.Fatalf("%v: stderr missing migration hint: %q", tc, stderr)
			}
			if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
				t.Fatalf("%v: retired command mutated workspace: entries=%v err=%v", tc, entries, err)
			}
		})
		t.Run(name+"/json", func(t *testing.T) {
			home := t.TempDir()
			args := append([]string{"--json"}, tc...)
			code, stdout, stderr := runRetiredApp(home, args...)
			if code != ExitValidation {
				t.Fatalf("%v --json: exit=%d, want %d; stdout=%q stderr=%q", tc, code, ExitValidation, stdout, stderr)
			}
			if stderr != "" {
				t.Fatalf("%v --json: unexpected stderr=%q", tc, stderr)
			}
			var env struct {
				SchemaVersion string `json:"schema_version"`
				OK            bool   `json:"ok"`
				Error         *struct {
					Code     string         `json:"code"`
					Message  string         `json:"message"`
					ExitCode int            `json:"exit_code"`
					Details  map[string]any `json:"details"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(stdout), &env); err != nil {
				t.Fatalf("%v --json: invalid JSON (%v): %q", tc, err, stdout)
			}
			if env.SchemaVersion != "v2" || env.OK || env.Error == nil ||
				env.Error.Code != "migration_required" || env.Error.ExitCode != ExitValidation {
				t.Fatalf("%v --json: unexpected envelope: %s", tc, stdout)
			}
			hint, _ := env.Error.Details["hint"].(string)
			if !strings.Contains(hint, "hoopa ring migrate --dry-run") {
				t.Fatalf("%v --json: missing migration hint in details: %s", tc, stdout)
			}
			if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
				t.Fatalf("%v --json: retired command mutated workspace: entries=%v err=%v", tc, entries, err)
			}
		})
	}
}
