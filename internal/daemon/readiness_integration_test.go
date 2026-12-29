package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// A real CLI talks to the authenticated daemon and PID-verified mock core.
// All upstreams, provider state and account transitions are local fixtures.
func TestSSHReadinessAfterPublication(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "hoopa")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=vendor", "-o", binary, "./cmd/hoopa")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}
	for _, reason := range []string{"tailscale_binary_missing", "needs_login"} {
		t.Run(reason, func(t *testing.T) {
			cfg, stubs := round4Userspace(t, true)
			home := filepath.Join(shortTempDir(t), "h")
			paths, err := store.ResolvePaths(home)
			us1Must(t, err)
			f := us2Open(t, home, paths, binary)
			f.cfg.Core.Binary = v4GateMockCore(t)
			ports := us1Ports(t, 6)
			f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
			us1Must(t, store.WriteConfig(f.input, f.cfg))

			cfg.Userspace.Outbound.Listen = fmt.Sprintf("127.0.0.1:%d", ports[2])
			if reason == "tailscale_binary_missing" {
				cfg.Userspace.TailscaleBinary = filepath.Join(home, "absent", "tailscale")
				cfg.Userspace.TailscaledBinary = filepath.Join(home, "absent", "tailscaled")
			} else {
				writeStubControl(t, stubs.controlFile, map[string]any{"initial_backend_state": "NeedsLogin", "override_backend_state": "NeedsLogin"})
			}
			us1Must(t, store.WriteTailscaleConfig(f.input, cfg))
			private := route.Route{Name: "private", Type: route.Pinned, ListenPort: ports[3], Tailscale: []string{"default"}}
			independent := us1Route("independent", route.Pinned, "127.0.0.1", ports[4], us2First, us2Second)
			dispatch := route.Route{Name: "dispatch", Type: route.RuleRouted, ListenPort: ports[5], RuleMode: "rules", DefaultTarget: "mixed"}
			f.routes(private, independent, dispatch)
			us1WriteYAML(t, f.input, store.PoolsFile, route.PoolsFile{SchemaVersion: store.SchemaVersion, Pools: []route.Pool{{Name: "mixed", Subscriptions: []string{"fixture"}, Tailscale: []string{"default"}}}})
			f.start()

			var dry struct {
				Readiness map[string]store.RouteReadiness `json:"readiness"`
			}
			us1Must(t, json.Unmarshal(f.cliJSON(0, "apply", "--dry-run").Data, &dry))
			if v := dry.Readiness["private"]; v.Listener != "planned" || v.State == "ready" || v.Authentication == "authenticated" {
				t.Fatalf("dry run overstates evidence: %+v", v)
			}
			out, exit := f.command("apply", "--require-ready", "--route", "private")
			var applied struct {
				OK   bool        `json:"ok"`
				Data applyResult `json:"data"`
			}
			us1Must(t, json.Unmarshal(out, &applied))
			if exit != 6 || !applied.OK || applied.Data.Action != "applied" || len(applied.Data.VerifiedListeners) != 3 || applied.Data.SnapshotID == "" || f.stateData().ActiveSnapshotID != applied.Data.SnapshotID {
				t.Fatalf("strict postcondition lost committed publication: exit %d %s", exit, out)
			}
			check := func(rows map[string]store.RouteReadiness) {
				t.Helper()
				if v := rows["private"]; v.Listener != "verified" || v.State != "blocked" || v.Reason != reason || v.Outbound != "inactive" || v.Eligible != 0 || v.Candidates != 1 {
					t.Errorf("private route readiness: %+v", v)
				}
				if v := rows["independent"]; v.State != "ready" || v.Dependency != "not_required" || v.Eligible != 2 {
					t.Errorf("independent route readiness: %+v", v)
				}
				if v := rows["dispatch"]; v.State != "partial" || v.Candidates != 3 || v.Eligible != 2 || v.Outbound != "locally_ready" {
					t.Errorf("mixed pool readiness: %+v", v)
				}
			}
			check(applied.Data.Readiness)
			if reason == "tailscale_binary_missing" && (applied.Data.GateReconcileError == "" || bytes.Contains(out, []byte(home))) {
				t.Fatal("missing or unsafe dependency error")
			}
			f.cliJSON(0, "apply")
			f.cliJSON(0, "apply", "--require-ready", "--route", "independent")
			var status struct {
				Routes []routeView `json:"routes"`
			}
			us1Must(t, json.Unmarshal(f.cliJSON(6, "status", "--require-ready").Data, &status))
			rows := map[string]store.RouteReadiness{}
			for _, r := range status.Routes {
				if r.Status != "available" || r.Readiness == nil {
					t.Fatalf("missing legacy status or readiness for %s: %+v", r.Name, r)
				}
				rows[r.Name] = *r.Readiness
			}
			check(rows)
			f.cliJSON(0, "status", "--require-ready", "--route", "independent")
			f.cliJSON(6, "status", "--require-ready", "--route", "dispatch")
			f.cliJSON(6, "status", "--require-ready", "--route", "unknown")
			f.cliJSON(0, "select", "mixed", "hoopa-ts-default")
			selected := f.cliJSON(6, "status", "--require-ready", "--route", "dispatch")
			if !bytes.Contains(selected.Data, []byte(`"selected_member_unverified"`)) {
				t.Fatalf("selected blocked member reported ready: %s", selected.Data)
			}
			doctor := f.cliJSON(6, "doctor", "--require-ready", "--route", "private")
			if !bytes.Contains(doctor.Data, []byte(`"reason":"`+reason+`"`)) {
				t.Fatalf("doctor omitted blocked exit: %s", doctor.Data)
			}
			f.cliJSON(0, "doctor", "--require-ready", "--route", "independent")
			if reason == "needs_login" {
				writeStubControl(t, stubs.controlFile, map[string]any{"override_backend_state": "Running"})
				// Authentication and forwarding authorization are separate.
				// Wait for the local SOCKS guard's own policy refresh.
				awaitReady := func(stage string) {
					t.Helper()
					waitForCondition(t, 8*time.Second, stage, func() bool {
						response, code := f.command("status", "--require-ready")
						if code != 0 {
							return false
						}
						var result struct {
							Data struct {
								Routes []routeView `json:"routes"`
							} `json:"data"`
						}
						us1Must(t, json.Unmarshal(response, &result))
						ready := 0
						for _, r := range result.Data.Routes {
							if r.Readiness != nil && r.Readiness.Authentication == "authenticated" && r.Readiness.Eligible == r.Readiness.Candidates {
								ready++
							}
						}
						return ready == 2
					})
				}
				awaitReady("provider policy after simulated login")
				f.cliJSON(0, "apply", "--require-ready")
				first := f.stateData().ActiveSnapshotID
				private.ListenPort = us1Ports(t, 1)[0]
				f.routes(private, independent, dispatch)
				f.cliJSON(0, "apply", "--require-ready")
				awaitReady("provider policy after a listener change")
				f.cliJSON(0, "rollback", "previous")
				if f.stateData().ActiveSnapshotID != first {
					t.Fatal("did not restore the original userspace publication")
				}
				awaitReady("same verified userspace policy after historical restore")
			}
			offline := f.cliJSON(6, "status", "--offline", "--require-ready", "--route", "independent")
			us1Must(t, json.Unmarshal(offline.Data, &status))
			for _, r := range status.Routes {
				if r.Readiness == nil || r.Readiness.State != "unknown" || r.Readiness.Reason != "offline" {
					t.Fatalf("offline route %s: %+v", r.Name, r.Readiness)
				}
			}
		})
	}
}
