package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestContractRegressionConfigTxWriter(t *testing.T) {
	paths, err := ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lock, err := paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DefaultRoute = "rules"
	if err := WriteConfig(lock.Root(), cfg); err != nil {
		t.Fatal(err)
	}
	routesYAML := []byte("schema_version: v1\nroutes:\n  - name: rules\n    type: external\n    proxy_url: http://127.0.0.1:28080\n")
	if err := lock.Root().WriteFileAtomic(RoutesFile, routesYAML, PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	// Inject a directory-sync error right after Renameat of .config-tx.json so the
	// production writer leaves its exact output on disk before updating routes.yaml.
	lock, err = paths.LockConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	origSync := lock.root.syncDir
	syncCalls := 0
	lock.root.syncDir = func(fd int) error {
		syncCalls++
		if syncCalls == 1 {
			return unix.EIO
		}
		return origSync(fd)
	}
	err = lock.RemoveRouteClearDefault("rules")
	var unconfirmed *ErrDirSyncUnconfirmed
	if !errors.As(err, &unconfirmed) {
		t.Fatalf("RemoveRouteClearDefault returned %v, want ErrDirSyncUnconfirmed", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join(paths.ConfigDir, configTxFile))
	if err != nil {
		t.Fatalf("read production %s: %v", configTxFile, err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "v1", "golden", "schemas", "config-tx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		t.Fatalf("production %s mismatch\ngot:  %s\nwant: %s", configTxFile, got, want)
	}

	// Verify LOCK_SH readers apply the production-written journal read-only.
	reader, err := paths.LockConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	overlayCfg, err := reader.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if overlayCfg.DefaultRoute != "" {
		t.Fatalf("overlay default_route = %q, want empty", overlayCfg.DefaultRoute)
	}
}
