package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestV4MihomoOutboundValidationAndSafePaths(t *testing.T) {
	t.Run("BuildMihomoChildEnv never inherits ambient SAFE_PATHS", func(t *testing.T) {
		t.Setenv("SAFE_PATHS", "/etc:/tmp/evil")
		env := BuildMihomoChildEnv("/proc/self/fd/3")
		for _, kv := range env {
			if strings.HasPrefix(kv, "SAFE_PATHS=") {
				t.Fatalf("BuildMihomoChildEnv must never inherit ambient SAFE_PATHS, got %q", kv)
			}
		}

		scoped := BuildMihomoChildEnvWithSafePaths("/proc/self/fd/3", "/var/lib/hoopa/tailscale/egress")
		found := ""
		for _, kv := range scoped {
			if strings.HasPrefix(kv, "SAFE_PATHS=") {
				found = kv
			}
		}
		if found != "SAFE_PATHS=/var/lib/hoopa/tailscale/egress" {
			t.Fatalf("scoped SAFE_PATHS = %q, want exact controlled path", found)
		}
	})

	t.Run("validation uses an anonymous config and a scratch state-dir", func(t *testing.T) {
		tmpRoot, err := store.OpenRoot(filepath.Join(t.TempDir(), "tmp"), true)
		if err != nil {
			t.Fatalf("open tmp root: %v", err)
		}
		defer tmpRoot.Close()

		persistentDir := filepath.Join(t.TempDir(), "persistent-state", "tailscale", "egress", "corp")
		fakeBin := filepath.Join(t.TempDir(), "fake-mihomo")
		if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatalf("write fake bin: %v", err)
		}
		binFD, _, err := OpenMihomoBinary(fakeBin)
		if err != nil {
			t.Fatalf("OpenMihomoBinary: %v", err)
		}
		defer binFD.Close()

		const authKey = "validation-fixture-credential"
		keyFile := filepath.Join(t.TempDir(), "corp.key")
		if err := os.WriteFile(keyFile, []byte(authKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		outbounds := []store.SnapshotTailscaleOutbound{{
			Name: "corp", Kind: "mihomo-native", ProxyName: "hoopa-ts-corp", StateDir: persistentDir,
			AuthKeyFile: keyFile, AuthKeySHA256: store.SHA256Hex([]byte(authKey)),
		}}
		rawConfig := []byte(`mixed-port: 0
allow-lan: false
mode: rule
proxies:
  - name: hoopa-ts-corp
    type: tailscale
    state-dir: ` + persistentDir + `
rules: ["MATCH,DIRECT"]
`)
		var seenConfig string
		run := func(ctx context.Context, valDirFD, valCfgFD, binFD *os.File) ([]byte, error) {
			var st unix.Stat_t
			if err := unix.Fstat(int(valCfgFD.Fd()), &st); err != nil || st.Nlink != 0 {
				t.Fatalf("validation config is not anonymous: nlink=%d, err=%v", st.Nlink, err)
			}
			flags, err := unix.FcntlInt(valCfgFD.Fd(), unix.F_GETFL, 0)
			if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
				t.Fatalf("validation config FD is not read-only: flags=%d, err=%v", flags, err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(valDirFD.Name()), "mihomo.yaml")); !os.IsNotExist(err) {
				t.Fatalf("a named validation config exists: %v", err)
			}
			data, err := io.ReadAll(valCfgFD)
			if err != nil {
				return nil, err
			}
			seenConfig = string(data)
			return nil, nil
		}

		if err := ValidateConfigFDWithTailscale(context.Background(), tmpRoot, binFD, rawConfig, nil, nil, outbounds, run); err != nil {
			t.Fatalf("ValidateConfigFDWithTailscale: %v", err)
		}
		if !strings.Contains(seenConfig, "auth-key: "+authKey) || bytes.Contains(rawConfig, []byte(authKey)) {
			t.Fatal("the credential must appear only in the anonymous validation config")
		}
		if strings.Contains(seenConfig, persistentDir) {
			t.Fatalf("validation config still referenced persistent state-dir %q", persistentDir)
		}
		if !strings.Contains(seenConfig, filepath.Join(tmpRoot.Path(), ".validate-")) || !strings.Contains(seenConfig, "ts-egress") {
			t.Fatal("expected validation state-dir under TmpDir .validate-*/ts-egress")
		}
		if _, err := os.Stat(persistentDir); !os.IsNotExist(err) {
			t.Fatalf("persistent state-dir must not be created during validation, stat err=%v", err)
		}
		entries, err := os.ReadDir(tmpRoot.Path())
		if err != nil || len(entries) != 0 {
			t.Fatalf("validation scratch was not cleaned: %v, %v", entries, err)
		}
		if err := os.WriteFile(keyFile, []byte("rotated-validation-fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := InjectTailscaleAuthKeys(rawConfig, outbounds); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("injection after key rotation: %v", err)
		}
		if err := os.Chmod(keyFile, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := UseCurrentTailscaleAuthKeyDigests(store.RuntimeSnapshot{TailscaleOutbounds: outbounds}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("restoring with a nonprivate key file: %v", err)
		}
		if err := os.Chmod(keyFile, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(filepath.Dir(keyFile), "link.key")
		if err := os.Symlink(keyFile, link); err != nil {
			t.Fatal(err)
		}
		outbounds[0].AuthKeyFile = link
		if _, err := UseCurrentTailscaleAuthKeyDigests(store.RuntimeSnapshot{TailscaleOutbounds: outbounds}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("restoring with a symlink key file: %v", err)
		}
	})

	t.Run("launch checks only required native egress directories", func(t *testing.T) {
		stateRoot, err := store.OpenRoot(filepath.Join(t.TempDir(), "state"), true)
		if err != nil {
			t.Fatalf("open state root: %v", err)
		}
		defer stateRoot.Close()

		wantDir := filepath.Join(stateRoot.Path(), "tailscale", "egress", "corp")
		manifest := store.RuntimeSnapshot{
			TailscaleOutbounds: []store.SnapshotTailscaleOutbound{
				{Name: "corp", Kind: "mihomo-native", ProxyName: "hoopa-ts-corp", StateDir: wantDir},
			},
		}
		safePath, err := prepareTailscaleEgressDirs(stateRoot, manifest)
		if err != nil {
			t.Fatalf("prepareTailscaleEgressDirs: %v", err)
		}
		if safePath != filepath.Join(stateRoot.Path(), "tailscale", "egress") {
			t.Fatalf("safePath = %q", safePath)
		}
		info, err := os.Stat(wantDir)
		if err != nil {
			t.Fatalf("stat %s: %v", wantDir, err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("state-dir mode = %o, want 0700", info.Mode().Perm())
		}
		staleDir := filepath.Join(safePath, "old-egress")
		if err := os.Mkdir(staleDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(staleDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := CheckLaunchPaths(stateRoot); err != nil {
			t.Fatalf("launch without native Tailscale must ignore a stale egress directory: %v", err)
		}
		if err := CheckLaunchPathsForManifest(stateRoot, manifest); err != nil {
			t.Fatalf("launch requiring corp must ignore old-egress: %v", err)
		}

		if err := os.Chmod(wantDir, 0o755); err != nil {
			t.Fatalf("chmod 0755: %v", err)
		}
		if err := CheckLaunchPathsForManifest(stateRoot, manifest); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("expected launch requiring corp to reject its 0755 state-dir: %v", err)
		}
	})

	t.Run("logSensitiveValues redacts tailscale auth-key", func(t *testing.T) {
		secret := "tskey-auth-k9NeverLogThisValue777"
		cfg := []byte("proxies:\n  - name: hoopa-ts-corp\n    type: tailscale\n    auth-key: " + secret + "\n")
		vals, err := logSensitiveValues(cfg, "ctrl-secret")
		if err != nil {
			t.Fatalf("logSensitiveValues: %v", err)
		}
		found := false
		for _, v := range vals {
			if v == secret {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected auth-key secret in logSensitiveValues, got %v", vals)
		}
	})
}
