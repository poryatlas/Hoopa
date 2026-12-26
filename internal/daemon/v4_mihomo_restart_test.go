package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestV4MihomoNativeRestartPredictionAndRollback(t *testing.T) {
	f := newContractLifecycle(t)
	s := f.server
	ctx := t.Context()
	const originalKey = "native-outbound-fixture-key-before-rotation"
	const rotatedKey = "native-outbound-fixture-key-after-rotation"
	keyFile := filepath.Join(t.TempDir(), "corp.key")
	writeKey := func(key string) { us1Must(t, os.WriteFile(keyFile, []byte(key+"\n"), 0o600)) }
	writeKey(originalKey)
	base := store.ExtraMihomoOutbound{
		Name: "corp", Hostname: "corp-fixture", ExitNode: "100.64.0.9", AuthKeyFile: keyFile,
		MagicDNS: true, DNSDomains: []string{"corp.ts.net"},
	}
	writeConfig := func(outbounds ...store.ExtraMihomoOutbound) {
		us1Must(t, store.WriteTailscaleConfig(f.config, store.TailscaleConfig{ExtraMihomoOutbounds: outbounds}))
	}
	egress := filepath.Join(f.paths.StateDir, "tailscale", "egress")
	stale := filepath.Join(egress, "old-egress")
	us1Must(t, os.MkdirAll(stale, 0o700))
	us1Must(t, os.Chmod(stale, 0o755))
	f.applyInitial()
	secret := f.seedSecret()
	liveRuntime := func() *core.CoreRuntimeState {
		t.Helper()
		runtime, err := core.ReadRuntime(s.state)
		us1Must(t, err)
		if runtime == nil {
			t.Fatal("Mihomo fixture has no live runtime")
		}
		return runtime
	}
	preview := func(t *testing.T, wantRestart bool) {
		t.Helper()
		candidate := f.compile(secret)
		hot, err := s.hotCompatible(&activation{runtime: liveRuntime()}, candidate.Manifest)
		us1Must(t, err)
		if hot == wantRestart {
			t.Fatalf("hotCompatible = %v, want %v", hot, !wantRestart)
		}
		result, err := compiler.DryRun(ctx, f.paths, s.effectiveListen(), s.opts.ValidateExec)
		us1Must(t, err)
		wantMode := ""
		if wantRestart {
			wantMode = "restart"
		}
		if result.PlannedExecMode != wantMode || slices.Contains(result.RouteDiff.GlobalChanges, "tailscale_outbounds") != wantRestart {
			t.Fatalf("dry-run mode = %q, global changes = %v", result.PlannedExecMode, result.RouteDiff.GlobalChanges)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/apply", strings.NewReader(`{"dry_run":true}`)).WithContext(ctx)
		s.handleApply(rec, req)
		var wire struct {
			Data struct {
				PlannedExecMode *string `json:"planned_exec_mode"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil || rec.Code != http.StatusOK ||
			wantRestart && (wire.Data.PlannedExecMode == nil || *wire.Data.PlannedExecMode != wantMode) ||
			!wantRestart && wire.Data.PlannedExecMode != nil {
			t.Fatalf("dry-run wire result (%d): %s, %v", rec.Code, rec.Body, err)
		}
	}
	writeConfig(base)
	preview(t, true)
	corpDir := filepath.Join(egress, "corp")
	if _, err := os.Stat(corpDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run added a live state directory: %v", err)
	}
	priorPID := liveRuntime().PID
	result, err := s.apply(ctx)
	us1Must(t, err)
	runtime := liveRuntime()
	if result.Starts != 1 || result.Reloads != 0 || runtime.PID == priorPID {
		t.Fatalf("adding the native outbound did not restart Mihomo: %+v", result)
	}
	assertV4LiveTailscaleKey(t, runtime.PID, originalKey)
	assertV4NoDurableAuthKeys(t, f.paths.StateDir, originalKey, rotatedKey)

	marker := filepath.Join(corpDir, "fixture-state")
	markerContent := []byte("existing tailnet state\n")
	us1Must(t, os.WriteFile(marker, markerContent, 0o600))
	fixedTime := time.Unix(1700000000, 0)
	us1Must(t, os.Chtimes(marker, fixedTime, fixedTime))
	us1Must(t, os.Chtimes(corpDir, fixedTime, fixedTime))
	for _, tc := range []struct {
		name   string
		edit   func(*store.ExtraMihomoOutbound)
		remove bool
		rotate bool
	}{
		{name: "remove", remove: true},
		{name: "hostname", edit: func(ob *store.ExtraMihomoOutbound) { ob.Hostname = "corp-changed" }},
		{name: "exit node", edit: func(ob *store.ExtraMihomoOutbound) { ob.ExitNode = "100.64.0.10" }},
		{name: "MagicDNS", edit: func(ob *store.ExtraMihomoOutbound) { ob.MagicDNS = false }},
		{name: "DNS domains", edit: func(ob *store.ExtraMihomoOutbound) { ob.DNSDomains = []string{"new.corp.ts.net"} }},
		{name: "key rotation", rotate: true},
		{name: "unchanged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeKey(originalKey)
			outbound := base
			if tc.rotate {
				writeKey(rotatedKey)
			}
			if tc.edit != nil {
				tc.edit(&outbound)
			}
			if tc.remove {
				writeConfig()
			} else {
				writeConfig(outbound)
			}
			preview(t, tc.rotate || tc.remove || tc.edit != nil)
			entries, err := os.ReadDir(corpDir)
			us1Must(t, err)
			if len(entries) != 1 || entries[0].Name() != filepath.Base(marker) {
				t.Fatalf("dry-run modified the live egress directory: %v", entries)
			}
			for _, name := range []string{corpDir, marker} {
				info, err := os.Stat(name)
				us1Must(t, err)
				if !info.ModTime().Equal(fixedTime) {
					t.Fatalf("dry-run changed the modification time of %s", name)
				}
			}
			data, err := os.ReadFile(marker)
			us1Must(t, err)
			if !bytes.Equal(data, markerContent) {
				t.Fatal("dry-run modified live egress data")
			}
		})
	}

	// Reload a changed Mihomo setting while keeping the native outbound the same.
	f.cfg.Core.LogLevel = "debug"
	us1Must(t, store.WriteConfig(f.config, f.cfg))
	s.opts.reload = func(ctx context.Context, client *core.Client, payload []byte) (core.MutationResult, error) {
		if !bytes.Contains(payload, []byte("auth-key: "+originalKey)) {
			return core.MutationResult{}, fmt.Errorf("the reload payload is missing the verified Tailscale key")
		}
		return client.Reload(ctx, payload)
	}
	result, err = s.apply(ctx)
	us1Must(t, err)
	s.opts.reload = nil
	if result.Starts != 0 || result.Reloads != 1 || liveRuntime().PID != runtime.PID {
		t.Fatalf("unchanged native outbound failed to reload on the same PID: %+v", result)
	}
	assertV4TailscaleLogRedaction(t, f.paths.StateDir, runtime.PID, originalKey)

	// Restore the verified LKG after the referenced file was rotated on disk.
	lkgID := s.current.LKGSnapshotID
	writeKey(rotatedKey)
	wantDigests := core.MihomoNativeTailscaleDigests(f.compile(secret).Manifest.TailscaleOutbounds)
	restored, err := s.rollback(ctx)
	us1Must(t, err)
	restoredRuntime := liveRuntime()
	if restored.Starts != 1 || restored.Reloads != 0 || restored.SnapshotID != lkgID || restoredRuntime.PID == runtime.PID ||
		!maps.Equal(restoredRuntime.LoadedTailscaleOutbounds, wantDigests) {
		t.Fatalf("rollback did not restore the LKG with the current verified key: result %+v, runtime %+v", restored, restoredRuntime)
	}
	lkg, err := store.ReadSnapshot(s.state, lkgID)
	us1Must(t, err)
	if lkg.Manifest.TailscaleOutbounds[0].AuthKeySHA256 != store.SHA256Hex([]byte(originalKey)) {
		t.Fatal("rollback rewrote the credential reference in the immutable LKG manifest")
	}
	assertV4LiveTailscaleKey(t, restoredRuntime.PID, rotatedKey)
	assertV4TailscaleLogRedaction(t, f.paths.StateDir, restoredRuntime.PID, rotatedKey)
	assertV4NoDurableAuthKeys(t, f.paths.StateDir, originalKey, rotatedKey)
}

func TestV4MihomoStoppedDryRunRestartPrediction(t *testing.T) {
	f := newContractLifecycle(t)
	keyFile := filepath.Join(t.TempDir(), "corp.key")
	writeKey := func(key string) { us1Must(t, os.WriteFile(keyFile, []byte(key+"\n"), 0o600)) }
	writeKey("fixture-key")
	base := store.ExtraMihomoOutbound{Name: "corp", AuthKeyFile: keyFile, MagicDNS: true, DNSDomains: []string{"corp.ts.net"}}
	writeConfig := func(outbounds ...store.ExtraMihomoOutbound) {
		us1Must(t, store.WriteTailscaleConfig(f.config, store.TailscaleConfig{ExtraMihomoOutbounds: outbounds}))
	}
	preview := func(t *testing.T, wantRestart bool) {
		t.Helper()
		rec := f.request(t.Context(), http.MethodPost, "/v1/apply", `{"dry_run":true}`, true)
		var result struct {
			Data struct {
				PlannedExecMode *string `json:"planned_exec_mode"`
				Starts          int     `json:"starts"`
				Reloads         int     `json:"reloads"`
			} `json:"data"`
		}
		us1Must(t, json.Unmarshal(rec.Body.Bytes(), &result))
		if rec.Code != http.StatusOK || result.Data.Starts != 0 || result.Data.Reloads != 0 ||
			wantRestart && (result.Data.PlannedExecMode == nil || *result.Data.PlannedExecMode != "restart") ||
			!wantRestart && result.Data.PlannedExecMode != nil {
			t.Fatalf("dry-run response (%d): %s", rec.Code, rec.Body)
		}
	}
	writeConfig(base)
	t.Run("no verified snapshot", func(t *testing.T) { preview(t, false) })
	f.applyInitial()
	stopped := f.request(t.Context(), http.MethodPost, "/v1/core/stop", `{}`, true)
	if stopped.Code != http.StatusOK || f.server.current.CoreHealth != "stopped" || f.server.current.ActiveSnapshotID != f.snapshot {
		t.Fatalf("core stop response (%d): %s, state: %+v", stopped.Code, stopped.Body, f.server.current)
	}
	runtime, err := core.ReadRuntime(f.server.state)
	us1Must(t, err)
	if runtime != nil {
		t.Fatalf("unexpected live record after stopping core: %+v", runtime)
	}
	changed := base
	changed.MagicDNS = false
	for _, tc := range []struct {
		name     string
		outbound []store.ExtraMihomoOutbound
		rotate   bool
		restart  bool
	}{
		{name: "addition", outbound: []store.ExtraMihomoOutbound{base, {Name: "spare"}}, restart: true},
		{name: "removal", restart: true},
		{name: "MagicDNS change", outbound: []store.ExtraMihomoOutbound{changed}, restart: true},
		{name: "auth key rotation", outbound: []store.ExtraMihomoOutbound{base}, rotate: true, restart: true},
		{name: "unchanged", outbound: []store.ExtraMihomoOutbound{base}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeKey("fixture-key")
			if tc.rotate {
				writeKey("rotated-fixture-key")
			}
			writeConfig(tc.outbound...)
			preview(t, tc.restart)
		})
	}
}

func assertV4LiveTailscaleKey(t *testing.T, pid int, key string) {
	t.Helper()
	configFD := fmt.Sprintf("/proc/%d/fd/4", pid)
	var st unix.Stat_t
	us1Must(t, unix.Stat(configFD, &st))
	if st.Nlink != 0 {
		t.Fatal("live Mihomo config has a filesystem link")
	}
	data, err := os.ReadFile(configFD)
	us1Must(t, err)
	if !bytes.Contains(data, []byte("auth-key: "+key)) {
		t.Fatal("live Mihomo config is missing the verified Tailscale credential")
	}
}

func assertV4TailscaleLogRedaction(t *testing.T, statePath string, pid int, key string) {
	t.Helper()
	w, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/1", pid), os.O_WRONLY, 0)
	us1Must(t, err)
	marker := fmt.Sprintf("native-outbound-log-fixture-%d", pid)
	_, writeErr := fmt.Fprintf(w, "%s %s\n", marker, key)
	us1Must(t, w.Close())
	us1Must(t, writeErr)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(filepath.Join(statePath, "logs", "mihomo.log"))
		us1Must(t, err)
		if bytes.Contains(data, []byte(key)) {
			t.Fatal("log sink stored the Tailscale credential in plaintext")
		}
		if bytes.Contains(data, []byte(marker)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("log sink did not write the test marker")
}

func assertV4NoDurableAuthKeys(t *testing.T, statePath string, keys ...string) {
	t.Helper()
	err := filepath.WalkDir(statePath, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if bytes.Contains(data, []byte(key)) {
				return fmt.Errorf("plaintext Tailscale credential in %s", path)
			}
		}
		if entry.Name() == "mihomo.yaml" && bytes.Contains(data, []byte("auth-key:")) {
			return fmt.Errorf("durable Mihomo config contains auth-key in %s", path)
		}
		return nil
	})
	us1Must(t, err)
}
