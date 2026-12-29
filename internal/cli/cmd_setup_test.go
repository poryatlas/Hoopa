package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestSSHSetupAndConfig(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HOME", base)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
	t.Setenv("PATH", t.TempDir())
	f := us3NewCLI(t, filepath.Join(base, "work"))
	f.call(0, "setup", "--dry-run", "--shell", "bash", "--scenario", "outbound", "--install-deps", "--service")
	f.call(0, "config", "set", "core.log_level", "info", "--dry-run")
	f.app.Stdin = strings.NewReader("external\nno\nbash\n")
	f.call(ExitRuntime, "setup", "--interactive")
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatalf("preview wrote files %v %v", entries, err)
	}
	rc := filepath.Join(base, ".bashrc")
	us3Write(t, rc, "# keep my settings", 0644)
	f.app.Stdin = strings.NewReader("external\nno\nbash\nno\n")
	f.call(0, "setup", "--interactive")
	config := filepath.Join(f.paths.ConfigDir, "config.yaml")
	prior := "# retain me\n" + us3Read(t, config)
	us3Write(t, config, prior, 0600)
	for range 2 {
		f.call(0, "setup", "--shell", "bash", "--scenario", "external", "--json")
	}
	if got := us3Read(t, rc); strings.Count(got, ">>> hoopa env") != 1 || !strings.HasPrefix(got, "# keep my settings\n") {
		t.Fatalf("startup %s", got)
	}
	if got := us3Read(t, config); got != prior {
		t.Fatalf("replaced configuration")
	}
	f.call(ExitValidation, "config", "set", "daemon.listen", "127.0.0.1:19090")
	f.call(ExitValidation, "config", "set", "core.startup", "always")
	f.call(ExitValidation, "config", "set", "probe.timeout_ms", "0")
	f.call(ExitUsage, "config", "set", "env.profiles.name", "unsupported")
	if got := us3Read(t, config); got != prior {
		t.Fatal("invalid input modified configuration")
	}
	var wg sync.WaitGroup
	for key, value := range map[string]string{"core.startup": "restore", "core.log_level": "info", "metering.enabled": "false", "probe.concurrency": "5"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := setConfig(Invocation{Paths: f.paths, Stdout: io.Discard}, []string{key, value}); err != nil {
				t.Errorf("%s: %v", key, err)
			}
		}()
	}
	wg.Wait()
	var cfg store.Config
	data := us3Read(t, config)
	if err := store.DecodeYAML([]byte(data), &cfg); err != nil || cfg.Core.Startup != "restore" || cfg.Core.LogLevel != "info" || cfg.EffectiveMetering().Enabled || cfg.Probe.Concurrency != 5 || !strings.Contains(data, "# retain me") {
		t.Fatalf("lost concurrent edit %v", err)
	}
	f.call(0, "config", "set", "core.startup", "restore")
	if us3Read(t, config) != data {
		t.Fatal("non-idempotent edit")
	}
	f.call(0, "config", "set", "core.startup", "manual", "--dry-run")
	if us3Read(t, config) != data {
		t.Fatal("preview modified startup")
	}
	f.call(0, "config", "set", "core.startup", "manual")
	manual := us3Read(t, config)
	if strings.Contains(manual, "startup:") || !strings.Contains(manual, "# retain me") {
		t.Fatal("manual should omit the opt-in field for old versions")
	}
	f.call(0, "config", "set", "core.startup", "manual")
	if us3Read(t, config) != manual {
		t.Fatal("manual mode rewrote configuration")
	}
	f.call(0, "route", "add", "edge", "--type", "rule-routed", "--rule-mode", "rules", "--default-target", "REJECT", "--port", "28181")
	f.call(ExitValidation, "config", "set", "core.controller_listen", "127.0.0.1:28181")
	f.call(0, "config", "set", "core.binary", "/private/custom-tool", "--json")
	out, diag := f.call(0, "version", "--verbose", "--offline", "--json")
	if strings.Contains(out+diag, "custom-tool") || strings.Contains(out, base) || !strings.Contains(out, "revision") {
		t.Fatalf("unsafe diagnostic %s", out)
	}
}

func TestSSHSetupShellGuards(t *testing.T) {
	for _, shell := range []string{"bash", "fish", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("ZDOTDIR", "")
			t.Setenv("XDG_CONFIG_HOME", home)
			t.Setenv("PATH", t.TempDir())
			f := us3NewCLI(t, filepath.Join(home, "work"))
			path := filepath.Join(home, "."+shell+"rc")
			if shell == "fish" {
				path = filepath.Join(home, "fish/conf.d/hoopa.fish")
			}
			for range 2 {
				f.call(0, "setup", "--shell", shell)
			}
			if data := us3Read(t, path); strings.Count(data, " env init "+shell) != 1 {
				t.Fatal(data)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			external := filepath.Join(home, "original")
			us3Write(t, external, "unchanged", 0600)
			if err := os.Symlink(external, path); err != nil {
				t.Fatal(err)
			}
			f.call(ExitValidation, "setup", "--shell", shell)
			if us3Read(t, external) != "unchanged" {
				t.Fatal("followed link")
			}
		})
	}
}

func TestSSHUserUnit(t *testing.T) {
	base := t.TempDir()
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("HOME", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	f := us3NewCLI(t, filepath.Join(base, "workspace $100%"))
	f.call(0, "service", "install", "--dry-run")
	path := filepath.Join(base, "systemd/user/hoopa.service")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("dry run created service")
	}
	out, _ := f.call(0, "service", "install", "--json")
	if !strings.Contains(out, "unavailable") {
		t.Fatalf("manager not detected %s", out)
	}
	f.call(ExitRuntime, "service", "start")
	unit := us3Read(t, path)
	if !strings.Contains(unit, "$$100%%") || !strings.Contains(unit, "/usr/sbin") || strings.Contains(unit, bin) {
		t.Fatal(unit)
	}
	us3Write(t, filepath.Join(bin, "systemctl"), `#!/bin/sh
test "$1" = --user || exit 99
shift 2
case "$1" in
show) if [ "$2" = hoopa.service ]; then echo "$XDG_CONFIG_HOME/systemd/user/hoopa.service"; fi ;;
is-active) echo inactive;exit 3;;
is-enabled) echo disabled;exit 1;;
enable|disable|start|stop|restart|daemon-reload) echo "$1" >> "$HOME/actions";;
*) exit 2;;
esac
`, 0700)
	us3Write(t, filepath.Join(bin, "loginctl"), "#!/bin/sh\necho no\n", 0700)
	for _, action := range []string{"install", "enable", "start", "restart", "stop", "disable", "status", "uninstall"} {
		out, _ := f.call(0, "service", action, "--json")
		if !strings.Contains(out, `"linger":"no"`) {
			t.Fatal(out)
		}
	}
	if actions := us3Read(t, filepath.Join(base, "actions")); actions != "daemon-reload\nenable\nstart\nrestart\nstop\ndisable\ndaemon-reload\n" {
		t.Fatal(actions)
	}
	us3Write(t, path, "handwritten", 0600)
	for _, action := range []string{"install", "start", "uninstall"} {
		f.call(ExitValidation, "service", action)
	}
	if us3Read(t, path) != "handwritten" {
		t.Fatal("overwrote foreign service")
	}
}

func TestSSHUserDirectories(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "xdg $100%")
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CACHE_HOME", "")
	unit, _, err := renderUserUnit(store.Paths{}, "")
	if err != nil || !strings.Contains(unit, `Environment="XDG_CONFIG_HOME=`+dir+`%"`) || !strings.Contains(unit, "UnsetEnvironment=HOOPA_HOME") {
		t.Fatalf("user unit XDG: %v %s", err, unit)
	}
	target := t.TempDir()
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}
	if err := setupShell(store.Paths{}, "fish", false); err == nil {
		t.Fatal("followed symlink")
	}
	if err := installUnit(filepath.Join(dir, "systemd/user/hoopa.service"), unit); err == nil {
		t.Fatal("followed symlink")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatal("wrote through linked parent")
	}
}

func TestSSHHelpAndSupportPrivacy(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "absent"))
	for command, flag := range map[string]string{"tailscale userspace set": "--tailscaled-binary", "tailscale outbound add": "--dns-domain", "route add": "--port", "pool update": "--pool", "apply": "--require-ready", "config set": "core.startup", "setup": "--scenario", "gate open": "--ttl", "tailscale login": "--no-wait"} {
		out, _ := f.call(0, append(strings.Fields(command), "--help")...)
		if !strings.Contains(out, flag) || !strings.Contains(out, "Example") {
			t.Fatal(out)
		}
	}
	if _, err := os.Stat(f.home); !os.IsNotExist(err) {
		t.Fatal("help created home")
	}
	var summary supportSummary
	summary.addStatus([]byte(`{"subscriptions_summary":[{"name":"private-source"}],"tailscale":{"auth_url":"private-login"},"routes":[{"name":"private-name","readiness":{"state":"private-key"}}]}`))
	data, _ := json.Marshal(summary)
	if strings.Contains(string(data), "private-") || summary.Readiness["unknown"] != 1 {
		t.Fatalf("unexpected report %s", data)
	}
}

func TestSSHSetupCancelBlockedInput(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", home)
	f := us3NewCLI(t, filepath.Join(home, "work"))
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- setupCommand(Invocation{Paths: f.paths, Stdin: input, Stdout: io.Discard, Stderr: io.Discard, signalContext: ctx}, []string{"--interactive"})
	}()
	if _, err := io.WriteString(writer, "external\nno\nbash\n"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("setup cancellation: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("setup still waiting for input after cancellation")
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("cancelled setup wrote files %v %v", entries, err)
	}
}

func TestSSHDiagnosticsInvalidHome(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "private-workspace"))
	us3Write(t, f.home, "not a directory", 0600)
	for _, cmd := range []string{"diagnostics", "version --verbose"} {
		for _, suffix := range []string{"", " --json"} {
			out, diag := f.call(ExitValidation, strings.Fields(cmd+suffix)...)
			if strings.Contains(out+diag, "private-workspace") || !strings.Contains(out+diag, "cannot resolve workspace") || suffix != "" && !json.Valid([]byte(out)) {
				t.Fatalf("invalid diagnostics error: %q %q", out, diag)
			}
		}
	}
}

func TestSSHManualRemovesEmptyStartup(t *testing.T) {
	f := us3NewCLI(t, filepath.Join(t.TempDir(), "work"))
	if err := f.paths.InitConfig(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.paths.ConfigDir, store.ConfigFile)
	prior := strings.Replace(us3Read(t, path), "core:\n", "core:\n    startup: ''\n", 1)
	if !strings.Contains(prior, "startup:") {
		t.Fatal("missing startup fixture")
	}
	us3Write(t, path, prior, 0600)
	f.call(ExitValidation, "config", "set", "core.startup", "")
	out, _ := f.call(0, "config", "set", "core.startup", "manual", "--dry-run")
	if !strings.Contains(out, "changed=true") || us3Read(t, path) != prior {
		t.Fatal("incorrect startup preview")
	}
	f.call(0, "config", "set", "core.startup", "manual")
	data := us3Read(t, path)
	out, _ = f.call(0, "config", "set", "core.startup", "manual")
	if strings.Contains(data, "startup:") || !strings.Contains(out, "changed=false") || us3Read(t, path) != data {
		t.Fatal("manual must delete an existing empty startup key exactly once")
	}
}

func TestSSHUserFileGuards(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "config", "rc")
	if _, err := readUserFile(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
		t.Fatal("read created directories")
	}
	f, err := openUserFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("file is not private")
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := readUserFile(path); !errors.Is(err, store.ErrValidation) {
		t.Fatal("accepted shared writes")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := openUserFile(path, os.O_RDWR|os.O_APPEND); !errors.Is(err, store.ErrValidation) {
		t.Fatal("accepted append via hard link")
	}
}
