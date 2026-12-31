//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestSSHSetupManagedServiceDryRun(t *testing.T) {
	base := canonicalTempDir(t)
	t.Setenv("HOME", base)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
	t.Setenv("PATH", t.TempDir())
	f := us3NewCLI(t, filepath.Join(base, "work"))
	f.call(0, "setup", "--dry-run", "--shell", "bash", "--scenario", "managed", "--install-deps", "--service")
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatalf("preview wrote files %v %v", entries, err)
	}
}

func TestSSHUserUnit(t *testing.T) {
	base := canonicalTempDir(t)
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
	home := canonicalTempDir(t)
	dir := filepath.Join(home, "xdg $100%")
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CACHE_HOME", "")
	unit, _, err := renderUserUnit(store.Paths{}, "")
	if err != nil || !strings.Contains(unit, `Environment="XDG_CONFIG_HOME=`+dir+`%"`) || !strings.Contains(unit, "UnsetEnvironment=HOOPA_HOME") {
		t.Fatalf("user unit XDG: %v %s", err, unit)
	}
	target := canonicalTempDir(t)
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
