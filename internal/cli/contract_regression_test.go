package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/sub"
)

const contractGoldenDir = "../../testdata/fixtures/v1/golden"

func contractJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	if !json.Valid(raw) {
		t.Fatalf("invalid single JSON value: %q", raw)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value map[string]any
	opsMust(t, dec.Decode(&value))
	if value == nil {
		t.Fatal("expected a JSON object")
	}
	return value
}

func contractGolden(t *testing.T, name string, got map[string]any) {
	t.Helper()
	path := filepath.Join(contractGoldenDir, name+".json")
	raw := us3Read(t, path)
	want := contractJSON(t, []byte(raw))
	if !reflect.DeepEqual(got, want) {
		actual, err := json.MarshalIndent(got, "", "  ")
		opsMust(t, err)
		t.Fatalf("%s mismatch\ngot:\n%s\nwant:\n%s", name, actual, raw)
	}
}

func contractGoldenBytes(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(contractGoldenDir, name)
	if want := us3Read(t, path); string(got) != want {
		t.Fatalf("%s byte mismatch\ngot:\n%s\nwant:\n%s", name, got, want)
	}
}

func TestContractRegressionExitCodes(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	f.call(0, "route", "add", "a", "--type", "external", "--url", "http://127.0.0.1:28080")
	blocked := filepath.Join(f.home, "unexecutable")
	us3Write(t, blocked, "#!/bin/sh\nexit 0\n", 0o600)
	missing := filepath.Join(f.home, "missing-command")

	cases := []struct {
		name string
		want int
		args []string
	}{
		{"success", 0, []string{"env", "resolve", "a"}},
		{"usage", 2, []string{"run", "a"}},
		{"validation", 3, []string{"route", "add", "bad", "--type", "external", "--url", "http://127.0.0.1:28080/path"}},
		{"daemon_offline", 4, []string{"status"}},
		{"route_unavailable", 6, []string{"env", "resolve", "missing"}},
		{"not_executable", 126, []string{"run", "a", "--", blocked}},
		{"command_not_found", 127, []string{"run", "a", "--", missing}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := us3NewCLI(t, f.home)
			out, stderr := fixture.call(tc.want, append([]string{"--json"}, tc.args...)...)
			if stderr != "" {
				t.Fatalf("JSON command wrote to stderr: %s", stderr)
			}
			got := contractJSON(t, []byte(strings.ReplaceAll(out, f.home, "/fixture/home")))
			contractGolden(t, "cli/exit-"+tc.name, got)
		})
	}

	// Return the same wire payloads that the daemon regression suite obtains
	// from the real handlers. This also covers the CLI's HTTP error decoding.
	for _, tc := range []struct {
		name string
		exit int
	}{
		{"generation-conflict", 1},
		{"unauthorized", 5},
		{"apply-new-route-error", 7},
		{"apply-failed-unrecovered", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := us3Read(t, filepath.Join(contractGoldenDir, "control", tc.name+".json"))
			expected := contractJSON(t, []byte(raw))
			status := expected["status"].(json.Number)
			code, err := status.Int64()
			opsMust(t, err)
			reply, err := json.Marshal(expected["body"])
			opsMust(t, err)
			rpc := newOpsCLI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/apply" {
					t.Errorf("unexpected RPC %s %s", r.Method, r.URL)
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(int(code))
				_, _ = w.Write(reply)
			})
			got, stderr := rpc.run(tc.exit, "", "apply", "--json")
			if stderr != "" || !reflect.DeepEqual(contractJSON(t, []byte(got)), expected["body"]) {
				t.Fatalf("CLI did not preserve the daemon error\nstdout: %s\nstderr: %s", got, stderr)
			}
		})
	}
}

func TestContractRegressionEnvResolve(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	f.addFixtureRoute(t) // Compares the complete shared fixture byte-for-byte.
	config, err := store.OpenRoot(f.paths.ConfigDir, false)
	opsMust(t, err)
	defer config.Close()
	cfg, err := store.LoadConfig(config)
	opsMust(t, err)
	cfg.Env.DefaultNoProxy = []string{}
	opsMust(t, store.WriteConfig(config, cfg))
	f.call(0, "route", "add", "empty", "--type", "external", "--url", "http://[::1]:28081")
	out, _ := f.call(0, "env", "resolve", "empty", "--json")
	contractGolden(t, "cli/env-resolve-empty", contractJSON(t, []byte(out)))
}

func TestContractRegressionStatus(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	client := startCLILogDaemon(t, f)

	check := func(phase string) {
		t.Helper()
		for _, mode := range []string{"online", "offline"} {
			args := []string{"status", "--json"}
			if mode == "offline" {
				args = append(args, "--offline")
			}
			out, _ := f.call(0, args...)
			reply := contractJSON(t, []byte(out))
			data := reply["data"].(map[string]any)
			if mode == "online" {
				daemon := data["daemon"].(map[string]any)
				if daemon["listen"] != client.discovery.Listen || daemon["runtime_dir"] != f.paths.RuntimeDir ||
					daemon["pid"] != json.Number(strconv.Itoa(client.discovery.PID)) {
					t.Fatalf("unexpected daemon identity: %v", daemon)
				}
				daemon["listen"] = "127.0.0.1:17890"
				daemon["runtime_dir"], daemon["pid"] = "/fixture/runtime", json.Number("1000")
				normalizeCLIContractCounter(t, daemon, "uptime_sec")
			}
			for _, row := range data["subscriptions_summary"].([]any) {
				normalizeCLIContractCounter(t, row.(map[string]any), "cache_age_seconds")
			}
			contractGolden(t, "cli/status-"+phase+"-"+mode, reply)
		}
	}
	check("empty")

	// Seed persisted status through the compiler and the state writer. A
	// previously recorded snapshot can be inspected without starting a core.
	candidate := contractCompile(t, f.paths)
	state := f.stateRoot()
	opsMust(t, store.StageSnapshot(state, "1111111111111111", candidate.Manifest, candidate.YAML))
	at := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	_, err := store.WriteRuntimeState(state, store.RuntimeState{
		ConfigDir: f.paths.ConfigDir, ActiveSnapshotID: candidate.Manifest.SnapshotID,
		LKGSnapshotID: candidate.Manifest.SnapshotID, VerifiedAt: &at, LKGVerifiedAt: &at,
		CoreHealth: "stopped", Routes: map[string]store.ActiveRouteState{},
	}, "")
	opsMust(t, err)

	f.declareSubscriptions("a-ok", "b-failed", "c-never")
	storeContractSubscriptions(t, f, at)
	check("populated")
}

func normalizeCLIContractCounter(t *testing.T, obj map[string]any, key string) {
	t.Helper()
	value, exists := obj[key]
	if !exists {
		t.Fatalf("missing %s", key)
	}
	if value == nil {
		return
	}
	number, ok := value.(json.Number)
	if !ok {
		t.Fatalf("%s is not a number: %v", key, value)
	}
	count, err := number.Int64()
	if err != nil || count < 0 {
		t.Fatalf("invalid %s: %v", key, value)
	}
	obj[key] = json.Number("0")
}

func storeContractSubscriptions(t *testing.T, f *us3CLI, at time.Time) {
	t.Helper()
	cache, err := store.OpenRoot(f.paths.CacheDir, true)
	opsMust(t, err)
	defer cache.Close()
	dir, err := cache.MkdirAll("subscriptions")
	opsMust(t, err)
	defer dir.Close()
	raw := []byte(us3Read(t, "../../testdata/fixtures/v1/sub-a.yaml"))
	parsed, err := sub.Parse("a-ok", raw)
	opsMust(t, err)
	opsMust(t, dir.WriteFileAtomic("a-ok."+parsed.SHA256+".raw.yaml", raw, store.PrivateFileMode))
	opsMust(t, dir.WriteJSONAtomic("a-ok.meta.json", sub.SubscriptionCacheMeta{
		Name: "a-ok", HasValidCache: true, LastValidAt: &at, LastValidSHA256: parsed.SHA256,
		NodeCount: len(parsed.Nodes), LastAttemptAt: &at, LastStatus: "ok",
	}))
	opsMust(t, dir.WriteJSONAtomic("b-failed.meta.json", sub.SubscriptionCacheMeta{
		Name: "b-failed", LastAttemptAt: &at, LastStatus: "refresh_failed",
		LastError: "fetch https://source.invalid/feed?token=" + "fixture-token-should-disappear",
	}))
}

func TestContractRegressionNDJSON(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	f.call(0, "route", "add", "a", "--type", "external", "--url", "http://127.0.0.1:28080")
	startCLILogDaemon(t, f)
	logs, err := f.stateRoot().MkdirAll("logs")
	opsMust(t, err)
	defer logs.Close()
	opsMust(t, logs.WriteFileAtomic("mihomo.log", []byte("one\ntwo\n"), store.PrivateFileMode))

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"watch", []string{"watch", "--route", "a", "--interval=20ms"}},
		{"logs", []string{"core", "logs", "--follow"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := make(opsSnapshotWriter, 16)
			done := make(chan int, 1)
			process, err := os.FindProcess(os.Getpid())
			opsMust(t, err)
			go func() {
				app := App{Stdout: output, Stderr: io.Discard}
				done <- app.Run(append([]string{"--home", f.home, "--json"}, tc.args...))
			}()
			var lines []string
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			for range 2 {
				select {
				case line := <-output:
					if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
						t.Errorf("expected one object per NDJSON line, got %q", line)
					}
					// Defer parsing until the signal handler is shut down.
					lines = append(lines, line)
				case code := <-done:
					t.Fatalf("stream exited %d before emitting two events", code)
				case <-timer.C:
					t.Fatal("stream did not emit two events")
				}
			}
			opsMust(t, process.Signal(os.Interrupt))
			var exit int
			select {
			case exit = <-done:
				if exit != 130 {
					t.Fatalf("interrupt exited %d, want 130", exit)
				}
			case <-timer.C:
				t.Fatal("stream did not stop on SIGINT")
			}
			events := make([]any, len(lines))
			for i, line := range lines {
				events[i] = contractJSON(t, []byte(line))
			}
			contractGolden(t, "cli/ndjson-"+tc.name, map[string]any{
				"events": events, "exit_code": json.Number(strconv.Itoa(exit)),
			})
		})
	}
}

func contractCompile(t *testing.T, paths store.Paths) compiler.Candidate {
	t.Helper()
	lock, err := paths.LockConfig(false)
	opsMust(t, err)
	defer lock.Close()
	cache, err := store.OpenRoot(paths.CacheDir, true)
	opsMust(t, err)
	defer cache.Close()
	candidate, err := compiler.Compile(lock, cache, compiler.Options{Secret: compiler.DryRunSecret})
	opsMust(t, err)
	return candidate
}

func TestContractRegressionConfigSchemas(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	fixtureSource := filepath.Join(f.home, "source.yaml")
	us3Write(t, fixtureSource, us3Read(t, "../../testdata/fixtures/v1/sub-a.yaml"), 0o600)
	f.call(0, "sub", "add", "primary", "--file", fixtureSource)
	f.call(0, "route", "add", "ipv6", "--type", "pinned", "--bind", "::1", "--port", "10809", "--sub", "primary")
	f.call(0, "route", "add", "rejected", "--type", "pinned", "--port", "10810", "--sub", "primary",
		"--include", "^never$", "--empty-policy", "reject")
	f.call(0, "route", "add", "rules", "--type", "rule-routed", "--port", "10808", "--sub", "primary")
	f.call(0, "policy", "whitelist", "add", "--type", "domain", "direct.example")
	f.call(0, "policy", "blacklist", "add", "--type", "domain_suffix", "blocked.example")

	for _, name := range []string{"config.yaml", "routes.yaml", "routing.yaml"} {
		contractGoldenBytes(t, "schemas/"+name, []byte(us3Read(t, filepath.Join(f.paths.ConfigDir, name))))
	}
	source := us3Read(t, filepath.Join(f.paths.ConfigDir, "subscriptions", "primary.yaml"))
	parsedSource, err := sub.ParseSource([]byte(source))
	opsMust(t, err)
	if err := sub.ValidateRegistrationID(parsedSource.RegistrationID); err != nil {
		t.Fatalf("primary.yaml missing valid v0.2 registration_id: %v", err)
	}
	legacySource := strings.ReplaceAll(source, "registration_id: "+parsedSource.RegistrationID+"\n", "")
	contractGoldenBytes(t, "schemas/source.yaml", []byte(strings.ReplaceAll(legacySource, fixtureSource, "/fixture/source.yaml")))
	cache := contractJSON(t, []byte(us3Read(t, filepath.Join(f.paths.CacheDir, "subscriptions", "primary.meta.json"))))
	regID, ok := cache["registration_id"].(string)
	if !ok || sub.ValidateRegistrationID(regID) != nil || regID != parsedSource.RegistrationID {
		t.Fatalf("primary.meta.json registration_id does not match primary.yaml: %v", cache["registration_id"])
	}
	headSeq, ok := cache["head_seq"].(json.Number)
	if !ok {
		t.Fatalf("primary.meta.json missing numeric head_seq: %v", cache["head_seq"])
	}
	if seq, err := strconv.ParseUint(headSeq.String(), 10, 64); err != nil || seq < 1 {
		t.Fatalf("primary.meta.json invalid head_seq: %v", headSeq)
	}
	delete(cache, "registration_id")
	delete(cache, "head_seq")
	for _, key := range []string{"last_valid_at", "last_attempt_at"} {
		_, err := time.Parse(time.RFC3339Nano, cache[key].(string))
		opsMust(t, err)
		cache[key] = "2025-01-02T03:04:05Z"
	}
	contractGolden(t, "schemas/cache-meta", cache)

	withoutOverride := contractCompile(t, f.paths)
	doc, err := store.ParseYAML(withoutOverride.YAML)
	opsMust(t, err)
	var values map[string]any
	opsMust(t, doc.Decode(&values))
	if values["log-level"] != "warning" {
		t.Fatalf("compiled log-level = %v before override, want warning", values["log-level"])
	}

	override := filepath.Join(f.home, "requested-override.yaml")
	us3Write(t, override, us3Read(t, filepath.Join(contractGoldenDir, "schemas", "override.yaml")), 0o600)
	f.call(0, "policy", "override", "set", "--file", override)
	contractGoldenBytes(t, "schemas/override.yaml", []byte(us3Read(t, filepath.Join(f.paths.ConfigDir, "override.yaml"))))
	candidate := contractCompile(t, f.paths)
	contractGoldenBytes(t, "schemas/mihomo.yaml", candidate.YAML)
	state := f.stateRoot()
	opsMust(t, store.StageSnapshot(state, "1111111111111111", candidate.Manifest, candidate.YAML))
	dir := filepath.Join(f.paths.StateDir, "snapshots", candidate.Manifest.SnapshotID)
	for _, name := range []string{"manifest.json", "sha256sums"} {
		contractGoldenBytes(t, "schemas/"+name, []byte(us3Read(t, filepath.Join(dir, name))))
	}

	gfwlist := filepath.Join(f.home, "gfwlist-input.txt")
	us3Write(t, gfwlist, us3Read(t, "../../testdata/fixtures/v1/gfwlist-sample.txt"), 0o600)
	f.call(0, "policy", "gfwlist", "update", "--file", gfwlist)
	gfwMeta := contractJSON(t, []byte(us3Read(t, filepath.Join(f.paths.CacheDir, "gfwlist", "meta.json"))))
	_, err = time.Parse(time.RFC3339Nano, gfwMeta["fetched_at"].(string))
	opsMust(t, err)
	gfwMeta["fetched_at"] = "2025-01-02T03:04:05Z"
	contractGolden(t, "schemas/gfwlist-meta", gfwMeta)

	f.call(0, "route", "default", "set", "rules")
	intent := us3Read(t, filepath.Join(contractGoldenDir, "schemas", "config-tx.json"))
	us3Write(t, filepath.Join(f.paths.ConfigDir, ".config-tx.json"), intent, 0o600)
	out, _ := f.call(0, "route", "default", "show", "--json")
	contractGolden(t, "cli/config-tx-overlay", contractJSON(t, []byte(out)))
	f.call(6, "route", "show", "rules")
}

func TestContractRegressionCanonicalSnapshot(t *testing.T) {
	want := []byte(us3Read(t, filepath.Join(contractGoldenDir, "schemas", "canonical-snapshot.json")))
	var manifest store.RuntimeSnapshot
	opsMust(t, json.Unmarshal(want, &manifest))
	const mihomoDigest = "2917f7a6db181ec39b344aac232963f7bb443d37e78a7b08f7b7c43e43a42e52"
	manifest.SnapshotID, manifest.RuntimeInputSHA256, manifest.MihomoConfigSHA256 = "", "", ""
	opsMust(t, manifest.SetDigests(mihomoDigest))
	if manifest.SnapshotID != "baf4e553bf6a0031" ||
		manifest.RuntimeInputSHA256 != "0209fb4d341730cd8e98c4c1eb87000474209fa403cee871623516a6cd4a9d96" {
		t.Fatalf("canonical digest vector produced %+v", manifest)
	}
	got, err := store.CanonicalJSON(manifest)
	opsMust(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical snapshot was not byte-for-byte stable\ngot:  %s\nwant: %s", got, want)
	}
}

func TestContractRegressionCoreRuntimeDigests(t *testing.T) {
	state, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
	opsMust(t, err)
	defer state.Close()
	for _, tc := range []struct {
		name  string
		known bool
	}{{"known-empty", true}, {"absent", false}, {"null", false}} {
		t.Run(tc.name, func(t *testing.T) {
			raw := us3Read(t, filepath.Join(contractGoldenDir, "schemas", "core-"+tc.name+".json"))
			input := contractJSON(t, []byte(raw))
			input["uid"] = os.Geteuid()
			if runtime.GOOS == "darwin" {
				input["platform"] = "darwin"
				input["boot_session"] = input["boot_id"]
				input["start_time"] = input["starttime"]
				delete(input, "boot_id")
				delete(input, "starttime")
			}
			opsMust(t, state.WriteJSONAtomic(core.RuntimeFile, input))
			got, err := core.ReadRuntime(state)
			opsMust(t, err)
			if got == nil || (got.LoadedGeoDataDigests != nil) != tc.known || len(got.LoadedGeoDataDigests) != 0 {
				t.Fatalf("loaded_geodata_digests from %s = %+v", tc.name, got)
			}
		})
	}
}
