package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestUnitStoreInitConfig(t *testing.T) {
	paths := testPaths(t)
	const writers = 8
	results := make(chan error, writers)
	for range writers {
		go func() { results <- paths.InitConfig() }()
	}
	created := 0
	for range writers {
		switch err := <-results; {
		case err == nil:
			created++
		case !errors.Is(err, fs.ErrExist):
			t.Errorf("init: %v", err)
		}
	}
	if created != 1 {
		t.Fatalf("created %d times", created)
	}
	testMode(t, paths.ConfigDir, PrivateDirMode)
	testMode(t, filepath.Join(paths.ConfigDir, ConfigFile), PrivateFileMode)
	root := testRoot(t, paths.ConfigDir)
	if cfg, err := LoadConfig(root); err != nil || !reflect.DeepEqual(cfg, DefaultConfig()) {
		t.Fatalf("initialized config: %+v, %v", cfg, err)
	}
	if entries, err := os.ReadDir(paths.ConfigDir); err != nil || len(entries) != 2 {
		t.Fatalf("expected only config and lock: %v, %v", entries, err)
	}
	if _, err := os.Stat(paths.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected state directory: %v", err)
	}
}

func TestUnitStoreInitConfigPreservesIntent(t *testing.T) {
	paths := testPaths(t)
	root := testRoot(t, paths.ConfigDir)
	cfg := DefaultConfig()
	cfg.DefaultRoute = "retired"
	if err := WriteConfig(root, cfg); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteJSONAtomic(configTxFile, configTx{Op: removeRouteOp, Route: cfg.DefaultRoute}); err != nil {
		t.Fatal(err)
	}
	if err := paths.InitConfig(); !errors.Is(err, ErrValidation) {
		t.Fatalf("init with pending edit: %v", err)
	}
	if disk, err := LoadConfig(root); err != nil || disk.DefaultRoute != cfg.DefaultRoute {
		t.Fatalf("init changed existing config: %+v, %v", disk, err)
	}
	lock, err := paths.LockConfigReadOnly(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if view, err := lock.LoadConfig(); err != nil || view.DefaultRoute != "" {
		t.Fatalf("lost pending route removal: %+v, %v", view, err)
	}
}
