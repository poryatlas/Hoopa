package store

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUnitStoreConfigAndYAML(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "config"))
	want := DefaultConfig()
	if got, err := LoadConfig(root); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("missing config: got %+v, err %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(root.dir.Name(), ConfigFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("loading defaults created config.yaml: %v", err)
	}
	fixture, err := os.ReadFile("../../testdata/fixtures/v1/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	testWrite(t, root, ConfigFile, string(fixture))
	if got, err := LoadConfig(root); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("config fixture: got %+v, err %v", got, err)
	}
	const minimal = "schema_version: v1\ndaemon:\n  listen: '[::1]:1'\ncore:\n  controller_listen: '[::1]:65535'\n"
	testWrite(t, root, ConfigFile, minimal+"env:\n  default_no_proxy: []\n")
	cfg, err := LoadConfig(root)
	if err != nil || cfg.Core.ListenerBind != "127.0.0.1" || cfg.Probe.TimeoutMS != 5000 ||
		cfg.Env.DefaultNoProxy == nil || len(cfg.Env.DefaultNoProxy) != 0 {
		t.Fatalf("minimal config with explicit empty list: got %+v, err %v", cfg, err)
	}
	password := "synthetic-secret"
	userinfo := "http://" + "fixture" + ":" + password + "@probe.invalid/generate_204"
	for _, tc := range []struct{ name, body string }{
		{"zero bytes", ""},
		{"empty mapping", "{}"},
		{"comment only", "# had a config\n"},
		{"not a mapping", "[v1]"},
		{"missing daemon", "schema_version: v1\ncore: {controller_listen: '127.0.0.1:1'}"},
		{"missing controller", "schema_version: v1\ndaemon: {listen: '127.0.0.1:1'}\ncore: {}"},
		{"version", strings.Replace(minimal, "v1", "v2", 1)},
		{"duplicate nested mapping key", minimal + "probe: {timeout_ms: 5000, timeout_ms: 6000}\n"},
		{"unknown nested field", minimal + "probe: {unrecognized: 2}\n"},
		{"YAML merge", minimal + "probe: {<<: {timeout_ms: 5000}}\n"},
		{"quoted merge", minimal + "probe: {'<<': {timeout_ms: 5000}}\n"},
		{"multiple documents", minimal + "---\nschema_version: v1\n"},
		{"second empty document", minimal + "---\n"},
		{"port zero", strings.Replace(minimal, "[::1]:1", "[::1]:0", 1)},
		{"port overflow", strings.Replace(minimal, "65535", "65536", 1)},
		{"port overlap", strings.Replace(minimal, "[::1]:1", "127.0.0.1:65535", 1)},
		{"wildcard", strings.Replace(minimal, "[::1]:1", "0.0.0.0:1", 1)},
		{"wildcard IPv6", strings.Replace(minimal, "[::1]:1", "[::]:1", 1)},
		{"non-loopback", strings.Replace(minimal, "[::1]:1", "192.0.2.1:1", 1)},
		{"other loopback", strings.Replace(minimal, "[::1]:1", "127.0.0.2:1", 1)},
		{"hostname", strings.Replace(minimal, "[::1]:1", "localhost:1", 1)},
		{"IPv4 mapped IPv6", strings.Replace(minimal, "[::1]:1", "[::ffff:127.0.0.1]:1", 1)},
		{"listener bind", strings.Replace(minimal, "core:\n", "core:\n  listener_bind: 127.0.0.2\n", 1)},
		{"log level", strings.Replace(minimal, "core:\n", "core:\n  log_level: verbose\n", 1)},
		{"invalid default name", minimal + "default_route: direct\n"},
		{"probe userinfo", minimal + "probe: {url: '" + userinfo + "'}\n"},
		{"probe username only", minimal + "probe: {url: 'http://fixture@probe.invalid'}\n"},
		{"probe non-HTTP", minimal + "probe: {url: 'file:///fixture/probe'}\n"},
		{"probe URL port overflow", minimal + "probe: {url: 'https://probe.invalid:65536/ok'}\n"},
		{"probe URL port zero", minimal + "probe: {url: 'https://probe.invalid:0/ok'}\n"},
		{"probe URL port nonnumeric", minimal + "probe: {url: 'https://probe.invalid:abc/ok'}\n"},
		{"probe URL empty host", minimal + "probe: {url: 'https://:443/ok'}\n"},
		{"probe URL empty port", minimal + "probe: {url: 'https://probe.invalid:/ok'}\n"},
		{"probe URL unbracketed IPv6", minimal + "probe: {url: 'http://::1/ok'}\n"},
		{"probe timeout too low", minimal + "probe: {timeout_ms: 499}\n"},
		{"probe timeout too high", minimal + "probe: {timeout_ms: 30001}\n"},
		{"probe timeout fractional", minimal + "probe: {timeout_ms: 500.5}\n"},
		{"probe concurrency", minimal + "probe: {concurrency: 33}\n"},
		{"probe concurrency zero", minimal + "probe: {concurrency: 0}\n"},
		{"geodata route missing", minimal + "  geodata_sources: {fetch: {mode: route}}\n"},
		{"geodata invalid URL", minimal + "  geodata_sources: {geoip_url: relative-file}\n"},
		{"geodata URL port overflow", minimal + "  geodata_sources: {geoip_url: 'https://data.invalid:65536/geoip'}\n"},
		{"geodata URL unbracketed IPv6", minimal + "  geodata_sources: {geosite_url: 'http://::1/ok'}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, root, ConfigFile, tc.body)
			_, err := LoadConfig(root)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("want validation error, got %v", err)
			}
			if strings.Contains(err.Error(), password) {
				t.Fatal("validation error contains the input password")
			}
		})
	}

	valid := minimal + "  geodata_dir: /fixture/geodata\n" +
		"  geodata_sources: {geoip_url: 'https://[2001:db8::1]:8443/geoip?q=id', geosite_url: 'https://data.invalid/geosite', fetch: {mode: route, route: overseas}}\n" +
		"probe: {url: 'https://[::1]/?key=value#fragment', timeout_ms: 30000, concurrency: 32}\n"
	testWrite(t, root, ConfigFile, valid)
	cfg, err = LoadConfig(root)
	if err != nil || cfg.Core.GeoDataDir != "/fixture/geodata" || cfg.Core.GeoDataSources.Fetch.Route != "overseas" ||
		cfg.Core.GeoDataSources.GeoSiteURL != "https://data.invalid/geosite" {
		t.Fatalf("complete optional fields: got %+v, err %v", cfg, err)
	}
	if _, err := ParseYAML([]byte("open: [{nested: {x: 1, x: 2}}]")); !errors.Is(err, ErrValidation) {
		t.Fatalf("duplicate key hidden in a sequence: %v", err)
	}
}

func TestUnitStoreLoadConfigWithDaemonListen(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "config"))
	if _, err := LoadConfigWithDaemonListen(root, "127.0.0.1:19090"); !errors.Is(err, ErrValidation) {
		t.Fatalf("override conflicted with the default controller port: %v", err)
	}
	const colliding = "schema_version: v1\ndaemon: {listen: '127.0.0.1:19090'}\ncore: {controller_listen: '[::1]:19090'}\n"
	testWrite(t, root, ConfigFile, colliding)
	if _, err := LoadConfig(root); !errors.Is(err, ErrValidation) {
		t.Fatalf("config accepted overlapping daemon and controller ports: %v", err)
	}
	const override = "127.0.0.1:17999"
	cfg, err := LoadConfigWithDaemonListen(root, override)
	if err != nil || cfg.Daemon.Listen != "127.0.0.1:19090" || cfg.Core.ControllerListen != "[::1]:19090" {
		t.Fatalf("config loaded with a distinct override: %+v, %v", cfg, err)
	}
	if _, err := LoadConfigWithDaemonListen(root, "0.0.0.0:17999"); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid override accepted: %v", err)
	}
	testWrite(t, root, ConfigFile, strings.Replace(colliding, "127.0.0.1:19090", "localhost:19090", 1))
	if _, err := LoadConfigWithDaemonListen(root, override); !errors.Is(err, ErrValidation) {
		t.Fatalf("override concealed an invalid configured daemon address: %v", err)
	}
}

func TestUnitStoreAtomicWrite(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "private"))
	child, err := root.MkdirAll("one/two")
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	testMode(t, root.dir.Name(), PrivateDirMode)
	testMode(t, child.dir.Name(), PrivateDirMode)
	testWrite(t, child, "value", "original")
	testMode(t, filepath.Join(child.dir.Name(), "value"), PrivateFileMode)

	syncs := 0
	child.syncDir = func(int) error {
		syncs++
		return unix.EIO
	}
	var unconfirmed *ErrDirSyncUnconfirmed
	if err := child.WriteFileAtomic("value", []byte("replacement"), 0o644); !errors.Is(err, ErrValidation) ||
		errors.As(err, &unconfirmed) || syncs != 0 {
		t.Fatalf("pre-replace error: %v, parent syncs %d", err, syncs)
	}
	if got := testRead(t, child, "value"); got != "original" {
		t.Fatalf("pre-replace failure left %q", got)
	}
	if err := child.WriteFileAtomic("value", []byte("replacement"), PrivateFileMode); !errors.As(err, &unconfirmed) ||
		!errors.Is(err, unix.EIO) || syncs != 1 {
		t.Fatalf("post-replace error: %v, parent syncs %d", err, syncs)
	}
	if got := testRead(t, child, "value"); got != "replacement" {
		t.Fatalf("post-replace failure left %q", got)
	}
	if got := testEntries(t, child.dir.Name()); !reflect.DeepEqual(got, []string{"value"}) {
		t.Fatalf("sibling temp leaked: %v", got)
	}
	if err := child.RemoveFile("value"); !errors.As(err, &unconfirmed) || syncs != 2 {
		t.Fatalf("post-unlink error: %v, parent syncs %d", err, syncs)
	}
	if _, err := child.ReadFile("value"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file should be visibly absent after unlink: %v", err)
	}
}

func TestUnitStoreDirFDContainment(t *testing.T) {
	base := t.TempDir()
	home, outside := filepath.Join(base, "home"), filepath.Join(base, "external")
	root := testRoot(t, home)
	external := testRoot(t, outside)
	testWrite(t, external, "mihomo.log", "outside live log")
	testWrite(t, external, "mihomo.log.1", "outside rotated log")
	for _, name := range []string{"state", "cache", "state/logs"} {
		dir, err := root.MkdirAll(name)
		if err != nil {
			t.Fatal(err)
		}
		dir.Close()
	}

	path, err := ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	testSymlink(t, outside, path.TmpDir)
	if _, err := ResolvePaths(home); !errors.Is(err, ErrValidation) {
		t.Fatalf("top-level symlink accepted during resolution: %v", err)
	}
	if _, err := OpenRoot(path.TmpDir, true); !errors.Is(err, ErrValidation) {
		t.Fatalf("top-level symlink accepted after resolution: %v", err)
	}

	testSymlink(t, outside, filepath.Join(home, "state/mihomo-home"))
	testSymlink(t, outside, filepath.Join(home, "cache/subscriptions"))
	for _, dir := range []string{"tmp", "state/mihomo-home", "cache/subscriptions"} {
		if _, err := root.MkdirAll(dir + "/new"); !errors.Is(err, ErrValidation) {
			t.Fatalf("mkdir through %s: got %v", dir, err)
		}
		if err := root.WriteFileAtomic(dir+"/mihomo.log", []byte("wrong"), PrivateFileMode); !errors.Is(err, ErrValidation) {
			t.Fatalf("write through %s: got %v", dir, err)
		}
	}
	if _, err := root.OpenPinnedSubdirFD("state/mihomo-home"); !errors.Is(err, ErrValidation) {
		t.Fatalf("pin symlink dir: %v", err)
	}

	logs := filepath.Join(home, "state/logs")
	testSymlink(t, filepath.Join(outside, "mihomo.log"), filepath.Join(logs, "mihomo.log"))
	if _, err := root.OpenFile("state/logs/mihomo.log", os.O_WRONLY|os.O_TRUNC); !errors.Is(err, ErrValidation) {
		t.Fatalf("open symlink log with truncation: %v", err)
	}
	if err := root.WriteFileAtomic("state/logs/mihomo.log", []byte("wrong"), PrivateFileMode); !errors.Is(err, ErrValidation) {
		t.Fatalf("atomic write to symlink log: %v", err)
	}
	if err := root.RemoveFile("state/logs/mihomo.log"); !errors.Is(err, ErrValidation) {
		t.Fatalf("unlink symlink log: %v", err)
	}
	if err := os.Remove(filepath.Join(logs, "mihomo.log")); err != nil {
		t.Fatal(err)
	}
	testWrite(t, root, "state/logs/mihomo.log", "local live log")
	testSymlink(t, filepath.Join(outside, "mihomo.log.1"), filepath.Join(logs, "mihomo.log.1"))
	if err := root.Rename("state/logs/mihomo.log", "state/logs/mihomo.log.1"); !errors.Is(err, ErrValidation) {
		t.Fatalf("rotate to symlink: %v", err)
	}
	if got := testRead(t, root, "state/logs/mihomo.log"); got != "local live log" {
		t.Fatalf("local log changed: %q", got)
	}

	if err := os.Rename(logs, logs+".old"); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, outside, logs)
	if err := root.WriteFileAtomic("state/logs/mihomo.log", []byte("wrong"), PrivateFileMode); !errors.Is(err, ErrValidation) {
		t.Fatalf("write through nested logs symlink: %v", err)
	}
	for _, unsafe := range []string{"../external/mihomo.log", "/mihomo.log", "state/../mihomo.log"} {
		if err := root.WriteFileAtomic(unsafe, []byte("wrong"), PrivateFileMode); !errors.Is(err, ErrValidation) {
			t.Fatalf("path traversal accepted for %q: %v", unsafe, err)
		}
	}
	if got := testEntries(t, outside); !reflect.DeepEqual(got, []string{"mihomo.log", "mihomo.log.1"}) {
		t.Fatalf("unexpected external entries: %v", got)
	}
	if testRead(t, external, "mihomo.log") != "outside live log" ||
		testRead(t, external, "mihomo.log.1") != "outside rotated log" {
		t.Fatal("external log bytes changed")
	}
}

func TestUnitStorePinnedStaging(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "state"))
	home, err := root.MkdirAll("mihomo-home")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	if err := home.WriteFileAtomic("geosite.dat", []byte("fixture"), ReadOnlyFileMode); err != nil {
		t.Fatal(err)
	}
	if err := home.SetDirMode(ReadOnlyDirMode); err != nil {
		t.Fatal(err)
	}
	defer home.SetDirMode(PrivateDirMode)
	testMode(t, home.dir.Name(), ReadOnlyDirMode)
	testMode(t, filepath.Join(home.dir.Name(), "geosite.dat"), ReadOnlyFileMode)
	testWrite(t, root, "mihomo.yaml", "original config")
	testWrite(t, root, "other.yaml", "replacement config")
	dirFD, err := root.OpenPinnedSubdirFD("mihomo-home")
	if err != nil {
		t.Fatal(err)
	}
	defer dirFD.Close()
	fileFD, err := root.OpenPinnedFileFD("mihomo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer fileFD.Close()
	if _, err := root.OpenPinnedFileFD("other.yaml"); !errors.Is(err, ErrValidation) {
		t.Fatalf("pinned unrelated file: %v", err)
	}
	if _, err := root.OpenPinnedSubdirFD("."); !errors.Is(err, ErrValidation) {
		t.Fatalf("pinned unrelated directory: %v", err)
	}
	if runtime.GOOS == "darwin" {
		// APFS requires write permission on a directory being renamed.
		if err := home.SetDirMode(PrivateDirMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Rename("mihomo-home", "original-home"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" {
		if err := home.SetDirMode(ReadOnlyDirMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Rename("mihomo.yaml", "original.yaml"); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, t.TempDir(), filepath.Join(root.dir.Name(), "mihomo-home"))
	testSymlink(t, "other.yaml", filepath.Join(root.dir.Name(), "mihomo.yaml"))
	if _, err := root.OpenPinnedFileFD("mihomo.yaml"); !errors.Is(err, ErrValidation) {
		t.Fatalf("pinned symlink file after swap: %v", err)
	}
	if _, err := root.OpenPinnedSubdirFD("mihomo-home"); !errors.Is(err, ErrValidation) {
		t.Fatalf("pinned symlink directory after swap: %v", err)
	}
	data, err := io.ReadAll(fileFD)
	if err != nil || string(data) != "original config" {
		t.Fatalf("pinned config changed: %q, %v", data, err)
	}
	fd, err := unix.Openat(int(dirFD.Fd()), "geosite.dat", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "geosite.dat")
	defer file.Close()
	data, err = io.ReadAll(file)
	if err != nil || string(data) != "fixture" {
		t.Fatalf("pinned directory changed: %q, %v", data, err)
	}
}

func TestUnitStorePinnedStagingRejectsSymlinkGeoData(t *testing.T) {
	base := t.TempDir()
	root := testRoot(t, filepath.Join(base, "state"))
	external := testRoot(t, filepath.Join(base, "external"))
	testWrite(t, external, "geosite.dat", "external data")
	home, err := root.MkdirAll("mihomo-home")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	testSymlink(t, filepath.Join(external.dir.Name(), "geosite.dat"), filepath.Join(home.dir.Name(), "geosite.dat"))
	if err := home.SetDirMode(ReadOnlyDirMode); err != nil {
		t.Fatal(err)
	}
	defer home.SetDirMode(PrivateDirMode)
	if _, err := root.OpenPinnedSubdirFD("mihomo-home"); !errors.Is(err, ErrValidation) {
		t.Fatalf("pinned home accepted a GeoData symlink: %v", err)
	}
}

func TestUnitStorePinnedConfigPermissions(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "state"))
	const name = "mihomo.yaml"
	testWrite(t, root, name, "fixture")
	path := filepath.Join(root.dir.Name(), name)
	for _, mode := range []fs.FileMode{0o664, PrivateFileMode | os.ModeSetuid} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := root.OpenPinnedFileFD(name); !errors.Is(err, ErrValidation) {
			t.Fatalf("pinned config accepted mode %v: %v", mode, err)
		}
	}
	if err := os.Chmod(path, ReadOnlyFileMode); err != nil {
		t.Fatal(err)
	}
	file, err := root.OpenPinnedFileFD(name)
	if err != nil {
		t.Fatalf("pinned read-only config: %v", err)
	}
	file.Close()
	if err := os.Link(path, filepath.Join(root.dir.Name(), "hardlink.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := root.OpenPinnedFileFD(name); !errors.Is(err, ErrValidation) {
		t.Fatalf("pinned config accepted multiple links: %v", err)
	}
}

func TestUnitStoreRoleDirectoryPermissions(t *testing.T) {
	paths := testPaths(t)
	testRoot(t, paths.ConfigDir)
	if err := os.Chmod(paths.ConfigDir, 0o775); err != nil {
		t.Fatal(err)
	}
	for _, exclusive := range []bool{false, true} {
		if _, err := paths.LockConfig(exclusive); !errors.Is(err, ErrValidation) {
			t.Fatalf("config lock (exclusive=%t) accepted mode 0775: %v", exclusive, err)
		}
	}
	if got := testEntries(t, paths.ConfigDir); len(got) != 0 {
		t.Fatalf("rejected config lock wrote to disk: %v", got)
	}
	if _, err := os.Stat(paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rejected config lock created state: %v", err)
	}
	testMode(t, paths.ConfigDir, 0o775)

	if err := os.Chmod(paths.ConfigDir, PrivateDirMode); err != nil {
		t.Fatal(err)
	}
	testRoot(t, paths.StateDir)
	if err := os.Chmod(paths.StateDir, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := paths.LockDaemon(); !errors.Is(err, ErrValidation) {
		t.Fatalf("daemon accepted a shared state directory: %v", err)
	}
	if got := testEntries(t, paths.StateDir); len(got) != 0 {
		t.Fatalf("rejected daemon lock wrote to disk: %v", got)
	}
	testRoot(t, paths.CacheDir)
	if err := os.Chmod(paths.CacheDir, PrivateDirMode|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRoot(paths.CacheDir, false); !errors.Is(err, ErrValidation) {
		t.Fatalf("read-only open accepted a role directory with the sticky bit: %v", err)
	}

	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	role := testRoot(t, filepath.Join(shared, "private"))
	testMode(t, role.dir.Name(), PrivateDirMode)
}

func TestUnitStorePathResolution(t *testing.T) {
	base := testXDG(t)
	paths, err := ResolvePaths("")
	if err != nil {
		t.Fatal(err)
	}
	if paths.Root != "" || paths.RuntimeFallback || validateDisjoint(paths.roleDirs()) != nil ||
		paths.CacheDir != filepath.Join(base, "hoopa", "cache", pathHash(paths.ConfigDir)) ||
		paths.RuntimeDir != filepath.Join(base, "hoopa", "runtime", pathHash(paths.StateDir)) {
		t.Fatalf("invalid shared XDG base layout: %+v", paths)
	}
	if got := testEntries(t, base); len(got) != 0 {
		t.Fatalf("path resolution created entries: %v", got)
	}
	alias := filepath.Join(t.TempDir(), "base-alias")
	testSymlink(t, base, alias)
	t.Setenv("XDG_CONFIG_HOME", alias)
	aliased, err := ResolvePaths("")
	if err != nil || aliased != paths {
		t.Fatalf("existing ancestor alias changed identity: %+v, %v", aliased, err)
	}

	t.Setenv("HOOPA_HOME", filepath.Join(base, "from-env"))
	fromEnv, err := ResolvePaths("")
	if err != nil || fromEnv.Root != filepath.Join(base, "from-env") {
		t.Fatalf("HOOPA_HOME: %+v, %v", fromEnv, err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, filepath.Join(base, "from-flag"))
	if err != nil {
		t.Fatal(err)
	}
	fromFlag, err := ResolvePaths(rel)
	if err != nil || fromFlag.Root != filepath.Join(base, "from-flag") {
		t.Fatalf("relative --home precedence: %+v, %v", fromFlag, err)
	}
}

func TestUnitStoreXDGOverlapAndFallback(t *testing.T) {
	t.Run("nested missing state", func(t *testing.T) {
		base := testXDG(t)
		paths, err := ResolvePaths("")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_STATE_HOME", paths.CacheDir)
		if _, err := ResolvePaths(""); !errors.Is(err, ErrValidation) {
			t.Fatalf("state nested inside cache: %v", err)
		}
		if got := testEntries(t, base); len(got) != 0 {
			t.Fatalf("nesting check wrote to disk: %v", got)
		}
	})
	t.Run("equal realpaths", func(t *testing.T) {
		testXDG(t)
		paths, err := ResolvePaths("")
		if err != nil {
			t.Fatal(err)
		}
		testRoot(t, paths.ConfigDir)
		testSymlink(t, paths.ConfigDir, paths.StateDir)
		if _, err := ResolvePaths(""); !errors.Is(err, ErrValidation) {
			t.Fatalf("state symlink aliases config: %v", err)
		}
	})
	t.Run("nested runtime", func(t *testing.T) {
		testXDG(t)
		paths, err := ResolvePaths("")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_RUNTIME_DIR", paths.StateDir)
		if _, err := ResolvePaths(""); !errors.Is(err, ErrValidation) {
			t.Fatalf("runtime nested inside state: %v", err)
		}
	})
	t.Run("scratch fallback", func(t *testing.T) {
		testXDG(t)
		paths, err := ResolvePaths("")
		if err != nil {
			t.Fatal(err)
		}
		testRoot(t, paths.StateDir)
		testRoot(t, filepath.Dir(paths.TmpDir))
		testSymlink(t, paths.StateDir, paths.TmpDir)
		originalSystemTmp := systemTmpDir
		systemTmpDir = t.TempDir()
		t.Cleanup(func() { systemTmpDir = originalSystemTmp })
		t.Setenv("XDG_RUNTIME_DIR", "")
		t.Setenv("TMPDIR", paths.StateDir)
		fallback, err := ResolvePaths("")
		if err != nil {
			t.Fatal(err)
		}
		if !fallback.RuntimeFallback || filepath.Dir(fallback.RuntimeDir) != systemTmpDir ||
			filepath.Dir(fallback.TmpDir) != systemTmpDir || validateDisjoint(fallback.roleDirs()) != nil {
			t.Fatalf("runtime and scratch did not fall back outside state: %+v", fallback)
		}
		if err := os.Chmod(systemTmpDir, ReadOnlyDirMode); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolvePaths(""); !errors.Is(err, ErrValidation) {
			t.Fatalf("read-only system temp accepted as a fallback: %v", err)
		}
		for _, dir := range []string{paths.StateDir, systemTmpDir} {
			if got := testEntries(t, dir); len(got) != 0 {
				t.Fatalf("fallback resolution created entries in %s: %v", dir, got)
			}
		}
	})
	t.Run("runtime mode and owner", func(t *testing.T) {
		base := testXDG(t)
		t.Setenv("XDG_RUNTIME_DIR", "")
		t.Setenv("TMPDIR", base)
		paths, err := ResolvePaths("")
		if err != nil || !paths.RuntimeFallback || filepath.Dir(paths.RuntimeDir) != base {
			t.Fatalf("runtime fallback: %+v, %v", paths, err)
		}
		runtime, err := paths.OpenRuntime(true)
		if err != nil {
			t.Fatal(err)
		}
		runtime.Close()
		testMode(t, paths.RuntimeDir, PrivateDirMode)
		if err := os.Chmod(paths.RuntimeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolvePaths(""); !errors.Is(err, ErrValidation) {
			t.Fatalf("permissive runtime fallback accepted: %v", err)
		}
	})
}

func TestUnitStoreStateOwnerZeroCreate(t *testing.T) {
	for _, kind := range []string{"committed mismatch", "owner symlink", "forward mismatch"} {
		t.Run(kind, func(t *testing.T) {
			paths := testPaths(t)
			wantEntries := []string{stateOwnerFile}
			config := testRoot(t, paths.ConfigDir)
			switch kind {
			case "committed mismatch":
				testJSON(t, config, stateOwnerFile, stateOwner{filepath.Join(t.TempDir(), "other-state"), ownerCommitted})
			case "owner symlink":
				external := testRoot(t, filepath.Join(t.TempDir(), "external"))
				testJSON(t, external, stateOwnerFile, stateOwner{paths.StateDir, ownerCommitted})
				testSymlink(t, filepath.Join(external.dir.Name(), stateOwnerFile), filepath.Join(paths.ConfigDir, stateOwnerFile))
			case "forward mismatch":
				wantEntries = []string{}
				state := testRoot(t, paths.StateDir)
				testJSON(t, state, RuntimeStateFile, RuntimeState{
					ConfigDir: filepath.Join(t.TempDir(), "other-config"), CoreHealth: "stopped",
				})
				if _, err := ReadRuntimeState(state, paths.ConfigDir); !errors.Is(err, ErrValidation) {
					t.Fatalf("runtime state config_dir mismatch: %v", err)
				}
			}
			if _, err := paths.LockDaemon(); !errors.Is(err, ErrValidation) {
				t.Fatalf("daemon accepted wrong binding: %v", err)
			}
			for _, ex := range []bool{false, true} {
				if _, err := paths.LockConfig(ex); !errors.Is(err, ErrValidation) {
					t.Fatalf("config lock ex=%t accepted wrong binding: %v", ex, err)
				}
			}
			if kind == "forward mismatch" {
				if got := testEntries(t, paths.StateDir); !reflect.DeepEqual(got, []string{RuntimeStateFile}) {
					t.Fatalf("unexpected state entries: %v", got)
				}
			} else if _, err := os.Stat(paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("state dir created on failed precheck: %v", err)
			}
			if got := testEntries(t, paths.ConfigDir); !reflect.DeepEqual(got, wantEntries) {
				t.Fatalf("unexpected config entries: %v", got)
			}
		})
	}
}

func TestUnitStoreStateOwnerUnilateralPending(t *testing.T) {
	for _, scenario := range []string{
		"missing", "unbound", "empty config_dir", "different config", "backreference",
		"corrupt", "null config_dir", "numeric config_dir", "redirected",
	} {
		t.Run(scenario, func(t *testing.T) {
			paths := testPaths(t)
			if scenario == "redirected" {
				var err error
				paths, err = ResolvePaths(filepath.Join(t.TempDir(), "redirected"))
				if err != nil {
					t.Fatal(err)
				}
			}
			config := testRoot(t, paths.ConfigDir)
			otherState := filepath.Join(t.TempDir(), "previous-state")
			owner := stateOwner{otherState, ownerPending}
			testJSON(t, config, stateOwnerFile, owner)
			before := testRead(t, config, stateOwnerFile)
			switch scenario {
			case "unbound":
				testWrite(t, testRoot(t, otherState), RuntimeStateFile, `{}`)
			case "empty config_dir":
				testWrite(t, testRoot(t, otherState), RuntimeStateFile, `{"config_dir":""}`)
			case "different config":
				testJSON(t, testRoot(t, otherState), RuntimeStateFile, RuntimeState{
					ConfigDir: filepath.Join(t.TempDir(), "other-config"), CoreHealth: "healthy", Generation: 7,
				})
			case "backreference":
				testJSON(t, testRoot(t, otherState), RuntimeStateFile, RuntimeState{ConfigDir: paths.ConfigDir, CoreHealth: "stopped"})
			case "corrupt":
				testWrite(t, testRoot(t, otherState), RuntimeStateFile, "{")
			case "null config_dir":
				testWrite(t, testRoot(t, otherState), RuntimeStateFile, `{"config_dir":null}`)
			case "numeric config_dir":
				testWrite(t, testRoot(t, otherState), RuntimeStateFile, `{"config_dir":123}`)
			}
			switch scenario {
			case "backreference", "corrupt", "null config_dir", "numeric config_dir", "redirected":
				if _, err := paths.LockConfig(false); !errors.Is(err, ErrValidation) {
					t.Fatalf("shared reader accepted conflicting pending record: %v", err)
				}
				if _, err := paths.LockDaemon(); !errors.Is(err, ErrValidation) {
					t.Fatalf("daemon accepted conflicting pending record: %v", err)
				}
				if _, err := os.Stat(paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("state created on failed precheck: %v", err)
				}
				if got := testRead(t, config, stateOwnerFile); got != before {
					t.Fatalf("conflicting pending record changed: %s", got)
				}
				return
			}
			reader, err := paths.LockConfig(false)
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.VerifyStateOwnerReadOnly(); err != nil {
				t.Fatal(err)
			}
			if err := reader.Close(); err != nil {
				t.Fatal(err)
			}
			if testRead(t, config, stateOwnerFile) != before || len(testEntries(t, paths.ConfigDir)) != 1 {
				t.Fatal("shared verify modified pending ownership")
			}
			daemon, writer := testBindingLocks(t, paths)
			if err := writer.CommitStateOwner(daemon); err != nil {
				t.Fatal(err)
			}
			testOwner(t, writer.root, paths.StateDir, ownerCommitted)
			state, err := ReadRuntimeState(daemon.root, paths.ConfigDir)
			if err != nil || state.ConfigDir != paths.ConfigDir || state.Generation != 0 ||
				state.CoreHealth != "stopped" || state.Routes == nil || state.VerifiedAt != nil {
				t.Fatalf("initial bound state: %+v, %v", state, err)
			}
			testMode(t, filepath.Join(paths.StateDir, RuntimeStateFile), PrivateFileMode)
		})
	}
}

func TestUnitStoreConfigTxRejectsMalformedRoutes(t *testing.T) {
	for _, tc := range []struct{ name, field string }{
		{"unknown field", "  unrecognized: true\n"},
		{"unknown filter field", "  filter: {unrecognized: []}\n"},
		{"incorrect scalar type", "  listen_port: '10803'\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := testPaths(t)
			config := testRoot(t, paths.ConfigDir)
			testConfigTxInputs(t, config)
			routes := testRead(t, config, RoutesFile) + tc.field
			testWrite(t, config, RoutesFile, routes)
			testJSON(t, config, configTxFile, configTx{removeRouteOp, "old"})
			beforeConfig, beforeTx := testRead(t, config, ConfigFile), testRead(t, config, configTxFile)

			reader, err := paths.LockConfig(false)
			if err != nil {
				t.Fatal(err)
			}
			_, err = reader.ReadRoutes()
			reader.Close()
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("overlay accepted malformed retained route: %v", err)
			}
			if _, err := paths.LockConfig(true); !errors.Is(err, ErrValidation) {
				t.Fatalf("replay accepted malformed retained route: %v", err)
			}
			if testRead(t, config, ConfigFile) != beforeConfig || testRead(t, config, RoutesFile) != routes ||
				testRead(t, config, configTxFile) != beforeTx {
				t.Fatal("failed replay changed config, routes, or the recovery intent")
			}
		})
	}
}

func TestUnitStoreStateOwnerStepBRecovery(t *testing.T) {
	paths := testPaths(t)
	var visible string
	t.Run("state replaced with sync unconfirmed", func(t *testing.T) {
		daemon, config := testBindingLocks(t, paths)
		testWrite(t, daemon.root, RuntimeStateFile, `{"config_dir":"","generation":17,"extension":{"retain":true}}`)
		daemon.root.syncDir = func(int) error {
			testOwner(t, config.root, paths.StateDir, ownerPending)
			return unix.EIO
		}
		var unconfirmed *ErrDirSyncUnconfirmed
		err := config.CommitStateOwner(daemon)
		if !errors.As(err, &unconfirmed) || !errors.Is(err, unix.EIO) {
			t.Fatalf("Step B failed with %v", err)
		}
		testOwner(t, config.root, paths.StateDir, ownerPending)
		visible = testRead(t, daemon.root, RuntimeStateFile)
		state, err := ReadRuntimeState(daemon.root, paths.ConfigDir)
		if err != nil || state.ConfigDir != paths.ConfigDir || state.Generation != 17 ||
			!strings.Contains(visible, `"extension":{"retain":true}`) {
			t.Fatalf("Step B changed old fields: %s, %v", visible, err)
		}
	})
	t.Run("retry sync also fails", func(t *testing.T) {
		daemon, config := testBindingLocks(t, paths)
		daemon.root.syncDir = func(int) error { return unix.EIO }
		if err := config.CommitStateOwner(daemon); !errors.Is(err, unix.EIO) {
			t.Fatalf("Step B retry should fail: %v", err)
		}
		testOwner(t, config.root, paths.StateDir, ownerPending)
	})
	t.Run("retry sync before promoting", func(t *testing.T) {
		daemon, config := testBindingLocks(t, paths)
		syncs := 0
		daemon.root.syncDir = func(fd int) error {
			syncs++
			testOwner(t, config.root, paths.StateDir, ownerPending)
			return unix.Fsync(fd)
		}
		if err := config.CommitStateOwner(daemon); err != nil {
			t.Fatal(err)
		}
		testOwner(t, config.root, paths.StateDir, ownerCommitted)
		if syncs != 1 || testRead(t, daemon.root, RuntimeStateFile) != visible {
			t.Fatalf("Step B recovery should resync without changing state (syncs=%d)", syncs)
		}
	})
}

func TestUnitStoreStateOwnerStepAFailure(t *testing.T) {
	paths := testPaths(t)
	daemon, config := testBindingLocks(t, paths)
	config.root.syncDir = func(int) error { return unix.EIO }
	var unconfirmed *ErrDirSyncUnconfirmed
	if err := config.CommitStateOwner(daemon); !errors.As(err, &unconfirmed) {
		t.Fatalf("Step A dir-sync failure: %v", err)
	}
	testOwner(t, config.root, paths.StateDir, ownerPending)
	if _, err := daemon.root.ReadFile(RuntimeStateFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Step B started before Step A became durable: %v", err)
	}
	config.root.syncDir = unix.Fsync
	if err := config.CommitStateOwner(daemon); err != nil {
		t.Fatal(err)
	}
	testOwner(t, config.root, paths.StateDir, ownerCommitted)
}

func TestUnitStoreConfigTxOverlayAndReplay(t *testing.T) {
	paths := testPaths(t)
	config := testRoot(t, paths.ConfigDir)
	testConfigTxInputs(t, config)
	testJSON(t, config, configTxFile, configTx{removeRouteOp, "old"})
	beforeConfig, beforeRoutes, beforeTx := testRead(t, config, ConfigFile), testRead(t, config, RoutesFile), testRead(t, config, configTxFile)
	beforeEntries := testEntries(t, paths.ConfigDir)
	reader, err := paths.LockConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	cfg, err := reader.LoadConfig()
	if err != nil || cfg.DefaultRoute != "" {
		t.Fatalf("overlay config: %+v, %v", cfg, err)
	}
	routes, err := reader.ReadRoutes()
	if err != nil || strings.Contains(string(routes), "name: old") ||
		!strings.Contains(string(routes), "name: kept") || !strings.Contains(string(routes), "shared description") {
		t.Fatalf("overlay routes: %s, %v", routes, err)
	}
	if err := flock(config.fd(), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("bootstrap shared reader did not protect writer creation: %v", err)
	}
	if err := reader.RemoveRouteClearDefault("old"); !errors.Is(err, ErrValidation) {
		t.Fatalf("shared reader allowed a mutation: %v", err)
	}
	if testRead(t, config, ConfigFile) != beforeConfig || testRead(t, config, RoutesFile) != beforeRoutes ||
		testRead(t, config, configTxFile) != beforeTx || !reflect.DeepEqual(testEntries(t, paths.ConfigDir), beforeEntries) {
		t.Fatal("shared reader wrote to disk")
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	testCloexec(t, writer.file)
	if got, err := LoadConfig(config); err != nil || got.DefaultRoute != "" {
		t.Fatalf("replayed config: %+v, %v", got, err)
	}
	if got := testRead(t, config, RoutesFile); strings.Contains(got, "name: old") || !strings.Contains(got, "name: kept") {
		t.Fatalf("replayed routes: %s", got)
	}
	if _, err := config.ReadFile(configTxFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("intent remains after exclusive replay: %v", err)
	}
	testMode(t, filepath.Join(paths.ConfigDir, configLockFile), PrivateFileMode)
}

func TestUnitStoreConfigTxRecoverPartialReplace(t *testing.T) {
	paths := testPaths(t)
	t.Run("partial replace", func(t *testing.T) {
		writer, err := paths.LockConfig(true)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		testConfigTxInputs(t, writer.root)
		syncs := 0
		writer.root.syncDir = func(fd int) error {
			syncs++
			if syncs == 2 {
				return unix.EIO // The routes rename already happened.
			}
			return unix.Fsync(fd)
		}
		var unconfirmed *ErrDirSyncUnconfirmed
		if err := writer.RemoveRouteClearDefault("old"); !errors.As(err, &unconfirmed) || syncs != 2 {
			t.Fatalf("partial replacement: %v, syncs %d", err, syncs)
		}
		if got, err := LoadConfig(writer.root); err != nil || got.DefaultRoute != "old" {
			t.Fatalf("durable intent should precede default clear: %+v, %v", got, err)
		}
		if !strings.Contains(testRead(t, writer.root, configTxFile), removeRouteOp) {
			t.Fatal("partial replacement lost recovery intent")
		}
	})
	t.Run("read overlay and replay", func(t *testing.T) {
		reader, err := paths.LockConfig(false)
		if err != nil {
			t.Fatal(err)
		}
		testCloexec(t, reader.file)
		probe, err := reader.root.OpenFile(configLockFile, os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		err = flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		probe.Close()
		if !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatalf("file-backed shared reader did not exclude writer: %v", err)
		}
		cfg, err := reader.LoadConfig()
		reader.Close()
		if err != nil || cfg.DefaultRoute != "" {
			t.Fatalf("partial replacement overlay: %+v, %v", cfg, err)
		}
		writer, err := paths.LockConfig(true)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		cfg, err = LoadConfig(writer.root)
		if err != nil || cfg.DefaultRoute != "" {
			t.Fatalf("partial replacement replay: %+v, %v", cfg, err)
		}
		if _, err := writer.root.ReadFile(configTxFile); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("replayed intent not removed: %v", err)
		}
	})
}

func TestUnitStoreDaemonFlock(t *testing.T) {
	paths := testPaths(t)
	lock, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	testCloexec(t, lock.file)
	if _, err := paths.LockDaemon(); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("second daemon lock: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	lock, err = paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	testMode(t, filepath.Join(paths.StateDir, daemonLockFile), PrivateFileMode)
}

func TestUnitStoreRuntimeJSON(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "state"))
	testJSON(t, root, RuntimeStateFile, RuntimeState{Routes: map[string]ActiveRouteState{"route": {}}})
	data := testRead(t, root, RuntimeStateFile)
	for _, fragment := range []string{`"verified_at":null`, `"lkg_verified_at":null`, `"no_proxy":[]`} {
		if !strings.Contains(data, fragment) {
			t.Fatalf("missing %s in runtime JSON %s", fragment, data)
		}
	}
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	testJSON(t, root, RuntimeStateFile, RuntimeState{
		ConfigDir: "/fixture/config", CoreHealth: "healthy", ActiveSnapshotID: "active", LKGSnapshotID: "lkg",
		VerifiedAt: &at, LKGVerifiedAt: &at,
	})
	got, err := ReadRuntimeState(root, "/fixture/config")
	if err != nil || got.VerifiedAt == nil || !got.VerifiedAt.Equal(at) ||
		got.LKGVerifiedAt == nil || !got.LKGVerifiedAt.Equal(at) || got.Routes == nil {
		t.Fatalf("round-trip state: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		value any
		want  []string
	}{
		{RuntimeSnapshot{}, []string{`"subscription_digests":{}`, `"geodata_digests":{}`, `"routes":[]`}},
		{SnapshotRoute{Candidates: []string{"sub::A<&>"}}, []string{`"no_proxy":[]`, `"candidates":["sub::A<&>"]`}},
		{SnapshotRoute{}, []string{`"candidates":[]`}},
		{ApplyTransaction{}, []string{`"affected_routes":[]`, `"candidate_route_names":[]`, `"candidate_endpoints":[]`, `"prior_endpoints":[]`, `"pending_last_record":null`}},
		{ApplyLastRecord{}, []string{`"closed_listeners":[]`, `"fallback_notices":[]`, `"error":null`}},
	} {
		data, err := CanonicalJSON(tc.value)
		if err != nil || !json.Valid(data) || strings.HasSuffix(string(data), "\n") {
			t.Fatalf("invalid canonical JSON: %s, %v", data, err)
		}
		for _, fragment := range tc.want {
			if !strings.Contains(string(data), fragment) {
				t.Fatalf("missing %s in %s", fragment, data)
			}
		}
	}
}

func TestUnitStoreRuntimeStateValidation(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "state"))
	for _, legacy := range []string{
		`{}`,
		`{"config_dir":"","generation":0,"core_health":"stopped","routes":{}}`,
	} {
		testWrite(t, root, RuntimeStateFile, legacy)
		state, err := ReadRuntimeState(root, "/fixture/config")
		if err != nil || state.ConfigDir != "" || state.CoreHealth != "stopped" || state.Routes == nil {
			t.Fatalf("legacy unbound state: %+v, %v", state, err)
		}
	}

	const route = `{"type":"pinned","status":"available","listen_host":"127.0.0.1","listen_port":1080,"proxy_url":"http://127.0.0.1:1080"}`
	const prefix = `{"core_health":"healthy","routes":{"valid":`
	for _, tc := range []struct{ name, state string }{
		{"null config_dir", `{"config_dir":null}`},
		{"numeric config_dir", `{"config_dir":123}`},
		{"unknown core health", `{"core_health":"bogus"}`},
		{"null core health", `{"core_health":null}`},
		{"missing published core health", `{"active_snapshot_id":"active"}`},
		{"verified without active snapshot", `{"verified_at":"2026-12-01T12:00:00Z"}`},
		{"LKG verified without LKG snapshot", `{"lkg_verified_at":"2026-12-01T12:00:00Z"}`},
		{"null routes", `{"routes":null}`},
		{"reserved route name", `{"core_health":"healthy","routes":{"direct":` + route + "}}"},
		{"external route type", prefix + strings.Replace(route, "pinned", "external", 1) + "}}"},
		{"unknown route status", prefix + strings.Replace(route, "available", "bogus", 1) + "}}"},
		{"non-loopback host", prefix + strings.ReplaceAll(route, "127.0.0.1", "192.0.2.1") + "}}"},
		{"zero port", prefix + strings.ReplaceAll(route, "1080", "0") + "}}"},
		{"mismatched proxy URL", prefix + strings.Replace(route, "127.0.0.1:1080", "127.0.0.1:1081", 1) + "}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, root, RuntimeStateFile, tc.state)
			if _, err := ReadRuntimeState(root, "/fixture/config"); !errors.Is(err, ErrValidation) {
				t.Fatalf("invalid published state accepted: %v", err)
			}
		})
	}
}

func TestUnitStoreApplyTransactionLosslessJSON(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "state"))
	const body = `{"tx_id":"fixture","affected_routes":[],"candidate_route_names":[],"pending_last_record":{"error":{"details":{"generation":9007199254740993}}}}`
	testWrite(t, root, ApplyTxFile, body+"\n\t ")
	tx, err := ReadApplyTransaction(root)
	if err != nil {
		t.Fatal(err)
	}
	value := tx.PendingLastRecord.Error.Details["generation"]
	data, err := CanonicalJSON(tx)
	if value != json.Number("9007199254740993") || err != nil ||
		!strings.Contains(string(data), `"details":{"generation":9007199254740993}`) {
		t.Fatalf("pending record changed generation: %v, %s, %v", value, data, err)
	}
	for _, trailing := range []string{"{}", "null", "junk"} {
		testWrite(t, root, ApplyTxFile, body+"\n"+trailing)
		if _, err := ReadApplyTransaction(root); !errors.Is(err, ErrValidation) {
			t.Fatalf("trailing %q accepted: %v", trailing, err)
		}
	}
}

func TestUnitStoreRedaction(t *testing.T) {
	password := "synthetic-" + "credential"
	token := "synthetic-" + "bearer-token"
	raw := "https://subscription.invalid/" + "opaque-fixture"
	secretURI := "ss" + "://" + "abcdefghijklmnop" + "@proxy.invalid:1080"
	for _, tc := range []struct {
		input     string
		keep      string
		hide      []string
		sensitive []string
	}{
		{"dial https://" + "fixture" + ":" + password + "@proxy.invalid:8080", "https://proxy.invalid:8080", []string{"fixture", password}, nil},
		{"dial http://" + "fixture" + "@proxy.invalid:8080", "http://proxy.invalid:8080", []string{"fixture"}, nil},
		{"Authorization: Bearer " + token, "Authorization:", []string{token}, nil},
		{"request https://probe.invalid/path?access_token=" + token + "&other=value#fragment", "https://probe.invalid/path", []string{token, "value", "fragment"}, nil},
		{"  password: " + password + " with spaces", "password:", []string{password, "with spaces"}, nil},
		{`log {"secret": "` + password + " with spaces" + `"}`, "secret", []string{password, "with spaces"}, nil},
		{"fetch failure for " + raw, "fetch failure", []string{raw, "opaque-fixture"}, []string{raw}},
		{"subscription_url=" + raw, "subscription_url=", []string{raw, "opaque-fixture"}, nil},
		{"decode " + secretURI, "decode", []string{secretURI, "abcdefghijklmnop"}, nil},
	} {
		got := Redact(tc.input, tc.sensitive...)
		if !strings.Contains(got, tc.keep) {
			t.Fatalf("redacted diagnostic lost %q: %q", tc.keep, got)
		}
		for _, hidden := range tc.hide {
			if strings.Contains(got, hidden) {
				t.Fatalf("redacted diagnostic still contains synthetic secret: %q", got)
			}
		}
	}
	const safe = "listen at http://[::1]:10809"
	if got := Redact(safe); got != safe {
		t.Fatalf("safe URL changed: %q", got)
	}

	const queryURL = "https://probe.invalid/p?k=a'b&token=fixture#fragment"
	const endpoint = "https://probe.invalid/p"
	const pemBegin = "-----BEGIN " + "PRIVATE KEY-----"
	const pemEnd = "-----END " + "PRIVATE KEY-----"
	const payload = "synthetic-first-line\nsynthetic-second-line"
	secondURL := "https://" + "fixture" + ":" + password + "@two.invalid:8443/path"
	const secondEndpoint = "https://two.invalid:8443/path"
	for _, tc := range []struct{ input, want string }{
		{"dial " + queryURL, "dial " + endpoint},
		{"dial '" + queryURL + "'", "dial '" + endpoint + "'"},
		{"dial (" + queryURL + ")", "dial (" + endpoint + ")"},
		{"dial ('" + queryURL + "'), retrying", "dial ('" + endpoint + "'), retrying"},
		{"dial https://probe.invalid/a'b", "dial https://probe.invalid/a'b"},
		{"proxies=['https://one.invalid/path','" + secondURL + "']", "proxies=['https://one.invalid/path','" + secondEndpoint + "']"},
		{"proxies=['https://one.invalid/p?q=fixture','" + secondURL + "']", "proxies=['https://one.invalid/p','" + secondEndpoint + "']"},
		{"proxies=['https://one.invalid/p?q=fixture," + secondURL + "','https://three.invalid']", "proxies=['https://one.invalid/p','https://three.invalid']"},
		{"proxies=[https://one.invalid/path," + secondURL + "]", "proxies=[https://one.invalid/path," + secondEndpoint + "]"},
		{"primary=https://one.invalid/path,backup=" + secondURL, "primary=https://one.invalid/path,backup=" + secondEndpoint},
		{"primary=(https://one.invalid/p?q=fixture);secondary:(" + secondURL + ")", "primary=(https://one.invalid/p);secondary:(" + secondEndpoint + ")"},
		{"https://one.invalid/p?q=1," + secondURL, "https://one.invalid/p"},
		{"https://one.invalid/p#hidden,backup=" + secondURL, "https://one.invalid/p"},
		{"[https://one.invalid/p?q=[value]," + secondURL + "]", "[https://one.invalid/p]"},
		{"redirect https://one.invalid/r?next=https://" + "fixture" + ":" + password + "@two.invalid/s", "redirect https://one.invalid/r"},
		{"prefix Authorization: Basic " + "dXNlcjpwYXNz", "prefix Authorization: <redacted>"},
		{"before " + pemBegin + "\n" + payload + "\n" + pemEnd + " after", "before <redacted> after"},
		{"before " + pemBegin + "\n" + payload, "before <redacted>"},
	} {
		if got := Redact(tc.input); got != tc.want {
			t.Fatalf("redacted text = %q, want %q", got, tc.want)
		}
	}
}

func TestUnitStoreRedactCompactURLs(t *testing.T) {
	input, want := compactURLFixture(2000)
	if got := Redact(input); got != want {
		t.Fatalf("compact list redaction differs from the expected 2,000 endpoints (length %d, want %d)", len(got), len(want))
	}
}

func BenchmarkUnitStoreRedactCompactURLs(b *testing.B) {
	input, _ := compactURLFixture(2000)
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	for b.Loop() {
		Redact(input)
	}
}

func compactURLFixture(count int) (string, string) {
	input := "https://" + "fixture:" + "synthetic-credential" + "@proxy.invalid:8443/path,"
	return strings.TrimSuffix(strings.Repeat(input, count), ","), strings.TrimSuffix(strings.Repeat("https://proxy.invalid:8443/path,", count), ",")
}

func TestUnitStoreProcessUmask(t *testing.T) {
	if os.Getenv("HOOPA_UMASK_TEST_CHILD") == "1" {
		unix.Umask(0o022)
		InitProcessUmask()
		got := unix.Umask(0o077)
		if got != 0o077 || OrigUmask() != 0o022 {
			t.Fatalf("startup umask=%#o original=%#o", got, OrigUmask())
		}
		InitProcessUmask()
		if OrigUmask() != 0o022 {
			t.Fatalf("original umask changed on a repeated call: %#o", OrigUmask())
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnitStoreProcessUmask$")
	cmd.Env = append(os.Environ(), "HOOPA_UMASK_TEST_CHILD=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("umask test subprocess: %v\n%s", err, output)
	}
}

func testXDG(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HOOPA_HOME", "")
	t.Setenv("HOME", base)
	t.Setenv("TMPDIR", base)
	for _, name := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(name, base)
	}
	return base
}

func testPaths(t *testing.T) Paths {
	t.Helper()
	testXDG(t)
	paths, err := ResolvePaths("")
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func testRoot(t *testing.T, path string) *Root {
	t.Helper()
	root, err := OpenRoot(path, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func testBindingLocks(t *testing.T, paths Paths) (*DaemonLock, *ConfigLock) {
	t.Helper()
	daemon, err := paths.LockDaemon()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	config, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = config.Close() })
	return daemon, config
}

func testOwner(t *testing.T, config *Root, stateDir, status string) {
	t.Helper()
	var got stateOwner
	if err := config.ReadJSON(stateOwnerFile, &got); err != nil || got.StateDir != stateDir || got.Status != status {
		t.Fatalf("state-owner: %+v, %v, want status %q and state dir %q", got, err, status, stateDir)
	}
}

func testConfigTxInputs(t *testing.T, root *Root) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DefaultRoute = "old"
	if err := WriteConfig(root, cfg); err != nil {
		t.Fatal(err)
	}
	testWrite(t, root, RoutesFile, `schema_version: v1
routes:
- name: old
  type: external
  description: &description shared description
  proxy_url: http://127.0.0.1:10802
- name: kept
  type: external
  description: *description
  proxy_url: http://127.0.0.1:10803
`)
}

func testWrite(t *testing.T, root *Root, name, data string) {
	t.Helper()
	if err := root.WriteFileAtomic(name, []byte(data), PrivateFileMode); err != nil {
		t.Fatal(err)
	}
}

func testJSON(t *testing.T, root *Root, name string, value any) {
	t.Helper()
	if err := root.WriteJSONAtomic(name, value); err != nil {
		t.Fatal(err)
	}
}

func testRead(t *testing.T, root *Root, name string) string {
	t.Helper()
	data, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func testMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %s is %#o, want %#o", path, got, want)
	}
}

func testSymlink(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Symlink(from, to); err != nil {
		t.Fatal(err)
	}
}

func testEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func testCloexec(t *testing.T, file *os.File) {
	t.Helper()
	if file == nil {
		t.Fatal("expected a file-backed lock")
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("lock flags %#x, err %v", flags, err)
	}
}
