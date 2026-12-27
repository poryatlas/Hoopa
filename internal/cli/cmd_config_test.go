package cli

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

func TestConfigInitAndShow(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "new"))
	for _, args := range [][]string{{"config"}, {"config", "set"}, {"config", "init", "--force"}, {"config", "show", "extra"}} {
		f.call(ExitUsage, args...)
	}
	out, _ := f.call(ExitOK, "config", "show", "--json")
	if data := us3JSON[map[string]any](t, out); data["source"] != "defaults" || data["default_route"] != "" {
		t.Fatalf("missing config: %s", out)
	}
	if _, err := os.Stat(f.home); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("show created workspace: %v", err)
	}
	out, _ = f.call(ExitOK, "config", "init", "--json")
	path := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	if data := us3JSON[map[string]any](t, out); data["created"] != true || data["path"] != path {
		t.Fatalf("init: %s", out)
	}
	out, _ = f.call(ExitOK, "config", "show")
	var view map[string]any
	if err := yaml.Unmarshal([]byte(out), &view); err != nil || view["source"] != store.ConfigFile {
		t.Fatalf("summary: %s, %v", out, err)
	}

	// Refuse even a malformed file. A retry must not repair or truncate it.
	const prior = "schema_version: bad\n"
	us3Write(t, path, prior, 0o600)
	out, _ = f.call(ExitValidation, "config", "init", "--json")
	var result envelope
	if err := json.Unmarshal([]byte(out), &result); err != nil || result.Error == nil || result.Error.Code != "config_exists" || us3Read(t, path) != prior {
		t.Fatalf("second init: %s, %v", out, err)
	}
}

func TestConfigShowPrivacy(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	root, err := store.OpenRoot(f.paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cfg := store.DefaultConfig()
	cfg.DefaultRoute = "office"
	cfg.Core.Binary = "private-binary"
	cfg.Core.GeoDataDir = "/private-dir"
	cfg.Core.GeoDataSources.GeoIPURL = "https://private.invalid/path"
	cfg.Probe.URL = "https://probe.invalid/private-path"
	cfg.Env.DefaultNoProxy = []string{"private-bypass"}
	cfg.Env.Profiles = map[string]store.EnvProfile{
		"work":          {Extends: "node", ExtraEnv: map[string]string{"PRIVATE_KEY_NAME": "private-value"}},
		"tskey-private": {},
	}
	if err := store.WriteConfig(root, cfg); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		for _, jsonMode := range []bool{false, true} {
			args := []string{"config", "show"}
			if jsonMode {
				args = append(args, "--json")
			}
			out, diag := f.call(want, args...)
			if strings.Contains(strings.ToLower(out+diag), "private") || strings.Contains(out, "://") {
				t.Fatalf("sensitive output: %s %s", out, diag)
			}
			if want == ExitOK && (!strings.Contains(out, "office") || !strings.Contains(out, "work") || !strings.Contains(out, "extra_env_count")) {
				t.Fatalf("missing summary fields: %s", out)
			}
		}
	}
	check(ExitOK)
	path := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	us3Write(t, path, strings.Replace(us3Read(t, path), "private-value", "{{private-value}}", 1), 0o600)
	check(ExitValidation)
	if _, err := os.Stat(filepath.Join(f.paths.ConfigDir, ".config.lock")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read created lock file: %v", err)
	}
}

func TestConfigUnsafeInputs(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	if err := os.Mkdir(f.paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	external := filepath.Join(t.TempDir(), "existing")
	us3Write(t, external, "untouched", 0o600)
	if err := os.Symlink(external, file); err != nil {
		t.Fatal(err)
	}
	f.call(ExitValidation, "config", "init")
	f.call(ExitValidation, "config", "show")
	if dest, err := os.Readlink(file); err != nil || dest != external || us3Read(t, external) != "untouched" {
		t.Fatalf("changed symlink or target: %q %v", dest, err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	f.call(ExitOK, "config", "init")
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	f.call(ExitValidation, "config", "show")
	f.call(ExitValidation, "config", "init")
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode changed: %v %v", info, err)
	}
}
