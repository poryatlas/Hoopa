package cli

import (
	"bytes"
	"encoding/json"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestAppGlobalFlagsAndBoundary(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HOOPA_HOME", filepath.Join(base, "from-env"))
	home := filepath.Join(base, "from-flag")
	childArgs := []string{"route", "--", "child", "--json", "--home", "child-home", "--version", "--help", ""}
	for _, args := range [][]string{
		append([]string{"--home", home, "--json", "run"}, childArgs...),
		append([]string{"run", "--home=" + home, "--json"}, childArgs...),
		append([]string{"run", "route", "--json", "--home", home}, childArgs[1:]...),
	} {
		var stdout, stderr bytes.Buffer
		called := false
		app := App{
			Stdout: &stdout, Stderr: &stderr,
			Commands: map[string]Command{"run": func(inv Invocation, args []string) error {
				called = true
				if !inv.JSON || inv.Paths.Root != home || !reflect.DeepEqual(args, childArgs) {
					t.Fatalf("invocation %+v, args %q", inv, args)
				}
				return nil
			}},
		}
		if code := app.Run(args); code != ExitOK || !called || stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("dispatch: exit %d, called=%t, stdout=%q, stderr=%q", code, called, &stdout, &stderr)
		}
	}
}

func TestAppNestedHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}
	for _, tc := range []struct {
		args []string
		want string
		json bool
	}{
		{[]string{"route", "add", "--help"}, routeAddUsage, false},
		{[]string{"route", "update", "missing", "-h"}, "hoopa route update <name> [flags]", false},
		{[]string{"route", "default", "set", "--help"}, routeDefaultUsage, false},
		{[]string{"--json", "env", "show", "--help"}, envShowUsage, true},
		{[]string{"env", "init", "--help"}, envInitUsage, false},
		{[]string{"help", "run", "--json"}, runUsage, true},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := app.Run(tc.args); got != ExitOK || stderr.Len() != 0 {
			t.Fatalf("help %q: exit %d, stdout %q, stderr %q", tc.args, got, &stdout, &stderr)
		}
		want := "Usage: " + tc.want
		if tc.json {
			got := us3JSON[map[string]string](t, stdout.String())
			if got["usage"] != want {
				t.Errorf("help %q: %s", tc.args, &stdout)
			}
		} else if strings.Contains(want, "[flags]") {
			if !strings.HasPrefix(stdout.String(), want+"\n") || !strings.Contains(stdout.String(), "--port") || !strings.Contains(stdout.String(), "Example") {
				t.Errorf("missing detailed help: %s", &stdout)
			}
		} else if stdout.String() != want+"\n" {
			t.Errorf("help %q: %q", tc.args, &stdout)
		}
	}
}

func TestAppVersionAndUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	app := App{Stdout: &stdout, Stderr: &stderr}
	if code := app.Run([]string{"version"}); code != ExitOK || stderr.Len() != 0 ||
		stdout.String() != "hoopa 0.2.2 (compiler hoopa-compiler/v1, schema v1)\n" {
		t.Fatalf("version: exit %d, stdout=%q, stderr=%q", code, &stdout, &stderr)
	}
	stdout.Reset()
	if code := app.Run([]string{"--version", "--json"}); code != ExitOK || stderr.Len() != 0 {
		t.Fatalf("version: exit %d, stderr=%q", code, &stderr)
	}
	var version struct {
		Schema string            `json:"schema_version"`
		OK     bool              `json:"ok"`
		Data   map[string]string `json:"data"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &version); err != nil || !version.OK || version.Schema != "v1" ||
		version.Data["schema_version"] != "v1" || version.Data["compiler_version"] != "hoopa-compiler/v1" ||
		version.Data["version"] != Version || bytes.Count(stdout.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("version JSON: %s, %v", &stdout, err)
	}

	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		stdout.Reset()
		stderr.Reset()
		if code := app.Run(args); code != ExitOK || stderr.Len() != 0 || !strings.Contains(stdout.String(), "Usage: hoopa") {
			t.Fatalf("help %q: exit %d, stdout=%q, stderr=%q", args, code, &stdout, &stderr)
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"--help", "--json"}); code != ExitOK || stderr.Len() != 0 {
		t.Fatalf("JSON help: exit %d, stdout=%q, stderr=%q", code, &stdout, &stderr)
	}
	var help envelope
	if err := json.Unmarshal(stdout.Bytes(), &help); err != nil || !help.OK || help.SchemaVersion != "v1" ||
		!reflect.DeepEqual(help.Data, map[string]any{"usage": app.usage()}) || help.Error != nil {
		t.Fatalf("JSON help envelope: %s, %v", &stdout, err)
	}

	for _, args := range [][]string{
		nil, {"unknown"}, {"--unknown"}, {"--version", "--unknown"}, {"--version", "unexpected"},
		{"version", "--unknown"}, {"--help", "--unknown"}, {"help", "--unknown"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := app.Run(args); code != ExitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), "Usage: hoopa") {
			t.Fatalf("usage %q: exit %d, stdout=%q, stderr=%q", args, code, &stdout, &stderr)
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"--version=bad", "--", "--json"}); code != ExitUsage || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "invalid global flag value") {
		t.Fatalf("malformed flag before boundary: exit %d, stdout=%q, stderr=%q", code, &stdout, &stderr)
	}
	for _, args := range [][]string{{"--home", "--json"}, {"--version=bad", "--json"}, {"--version", "--unknown", "--json"}} {
		stdout.Reset()
		stderr.Reset()
		if code := app.Run(args); code != ExitUsage || stderr.Len() != 0 {
			t.Fatalf("malformed flags %q: exit %d, stdout=%q, stderr=%q", args, code, &stdout, &stderr)
		}
		var failure envelope
		if err := json.Unmarshal(stdout.Bytes(), &failure); err != nil || failure.OK || failure.Error == nil ||
			failure.Error.ExitCode != ExitUsage || failure.Error.Code != "invalid_request" || failure.Error.Details == nil {
			t.Fatalf("usage error envelope: %s, %v", &stdout, err)
		}
	}
}

func TestOutputRedactionAndNDJSON(t *testing.T) {
	var stdout bytes.Buffer
	rawURL := "https://subscription.invalid/" + "synthetic-opaque-path?key=value"
	password := "synthetic-output-password"
	proxyURL := "http://" + "fixture" + ":" + password + "@proxy.invalid:8080"
	apostropheURL := "https://probe.invalid/p?k=a'b&token=fixture#fragment"
	quotedList := "proxies=['https://one.invalid/path','https://" + "fixture" + ":" + password + "@two.invalid:8443/path']"
	if err := WriteSuccess(&stdout, map[string]any{
		"url": proxyURL, "source": rawURL, "password": password, "generation": uint64(math.MaxUint64),
		"values": []string{}, "apostrophe_url": apostropheURL, "diag": quotedList,
	}, rawURL); err != nil {
		t.Fatal(err)
	}
	got := stdout.String()
	for _, want := range []string{
		`"schema_version":"v1"`, `"ok":true`, `"values":[]`, `"generation":18446744073709551615`,
		`"url":"http://proxy.invalid:8080"`, `"apostrophe_url":"https://probe.invalid/p"`, `"source":"<redacted>"`,
		`"diag":"proxies=['https://one.invalid/path','https://two.invalid:8443/path']"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("success JSON missing %s: %s", want, got)
		}
	}
	if !json.Valid(stdout.Bytes()) || strings.Contains(got, password) || strings.Contains(got, "synthetic-opaque-path") {
		t.Fatalf("success JSON is malformed or leaks contents: %s", got)
	}

	stdout.Reset()
	err := &store.ErrorInfo{
		Code: "validation_failed", Message: "invalid proxy " + proxyURL, ExitCode: ExitValidation,
		Details: map[string]any{"nested": map[string]string{"password": password, "source": rawURL}},
	}
	if err := WriteError(&stdout, err, rawURL); err != nil {
		t.Fatal(err)
	}
	var failure envelope
	if err := json.Unmarshal(stdout.Bytes(), &failure); err != nil || failure.OK || failure.Error == nil || failure.Error.ExitCode != 3 ||
		!strings.Contains(stdout.String(), `"password":"<redacted>"`) || strings.Contains(stdout.String(), password) ||
		strings.Contains(stdout.String(), "synthetic-opaque-path") {
		t.Fatalf("error JSON is malformed or leaks contents: %s, %v", &stdout, err)
	}

	stdout.Reset()
	for _, line := range []string{"ordinary line", "Bearer " + password} {
		if err := WriteEvent(&stdout, map[string]any{"type": "log", "line": line, "schema_version": "wrong"}); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("NDJSON line count: %d", len(lines))
	}
	if !strings.Contains(lines[1], `"line":"Bearer <redacted>"`) {
		t.Fatalf("event escaped the redaction marker: %s", lines[1])
	}
	for _, line := range lines {
		var event map[string]string
		if err := json.Unmarshal([]byte(line), &event); err != nil || event["schema_version"] != "v1" ||
			event["type"] != "log" || strings.Contains(event["line"], password) {
			t.Fatalf("invalid event %s: %v", line, err)
		}
	}
}
