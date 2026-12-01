package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitCLIRejectsConfigMismatchBeforeRPC(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	root, err := paths.OpenRuntime(true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	err = root.WriteJSONAtomic(store.DaemonDiscoveryFile, store.DaemonDiscovery{
		ConfigDir: t.TempDir(), StateDir: paths.StateDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := App{
		Stdout: &out, Stderr: &out,
		PeerVerify: func(context.Context, net.Conn, platform.ProcessIdentity) error {
			t.Error("mismatched config reached the RPC transport")
			return nil
		},
	}
	if code := app.Run([]string{"--home", home, "--json", "apply"}); code != ExitValidation {
		t.Fatalf("mismatched config returned %d: %s", code, &out)
	}
}

func TestUnitCLIEmptyOfflineStatus(t *testing.T) {
	var out bytes.Buffer
	app := App{Stdout: &out, Stderr: &out}
	if code := app.Run([]string{"--home", t.TempDir(), "--json", "status", "--offline"}); code != ExitOK {
		t.Fatalf("empty offline status returned %d: %s", code, &out)
	}
	if !bytes.Contains(out.Bytes(), []byte(`"active_snapshot_id":null`)) ||
		!bytes.Contains(out.Bytes(), []byte(`"routes":[]`)) ||
		!bytes.Contains(out.Bytes(), []byte(`"subscriptions_summary":[]`)) {
		t.Fatalf("empty offline status has unexpected fields: %s", &out)
	}
}

func TestUnitCLIOfflineStatusUsesPendingRouteRemoval(t *testing.T) {
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cfg := store.DefaultConfig()
	cfg.DefaultRoute = "removed"
	if err := store.WriteConfig(root, cfg); err != nil {
		t.Fatal(err)
	}
	routes := []byte("schema_version: v1\nroutes:\n" +
		"  - {name: removed, type: external, proxy_url: 'http://127.0.0.1:1234'}\n" +
		"  - {name: kept, type: external, proxy_url: 'http://127.0.0.1:1235'}\n")
	if err := root.WriteFileAtomic(store.RoutesFile, routes, store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	journal := map[string]string{"op": "remove_route_clear_default", "route": "removed"}
	if err := root.WriteJSONAtomic(".config-tx.json", journal); err != nil {
		t.Fatal(err)
	}
	subs, err := root.MkdirAll("subscriptions")
	if err != nil {
		t.Fatal(err)
	}
	defer subs.Close()
	if err := subs.WriteFileAtomic("fixture.yaml", []byte("schema_version: v1\nname: fixture\nsource_type: file\nsource_path: /fixture/source.yaml\n"), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := App{Stdout: &out, Stderr: &out}
	if code := app.Run([]string{"--home", home, "--json", "status", "--offline"}); code != ExitOK {
		t.Fatalf("offline status returned %d: %s", code, &out)
	}
	var result struct {
		Data struct {
			DefaultRoute string `json:"default_route"`
			Routes       []struct {
				Name string `json:"name"`
			} `json:"routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Data.DefaultRoute != "" ||
		len(result.Data.Routes) != 1 || result.Data.Routes[0].Name != "kept" {
		t.Fatalf("offline status ignored the removal journal: %s %v", &out, err)
	}
	stored, err := store.LoadConfig(root)
	if err != nil || stored.DefaultRoute != "removed" {
		t.Fatalf("offline status replayed the journal: %+v %v", stored, err)
	}
	out.Reset()
	if code := app.Run([]string{"--home", home, "status", "--offline"}); code != ExitOK {
		t.Fatalf("offline status returned %d: %s", code, &out)
	}
	for _, want := range []string{"Active snapshot none", "Routes 1 (1 available", "kept (available)", "Subscriptions 1", "fixture (never_fetched, no valid cache)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("human status missing %q: %s", want, &out)
		}
	}
}
