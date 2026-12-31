package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUS6MigrationPostRetirement(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	us1Must(t, err)

	// 1. CLI retired surfaces exit 3 with typed code "migration_required" (text & --json),
	//    never starting a daemon or mutating the workspace.
	t.Run("cli_retired_surfaces", func(t *testing.T) {
		cliBin := filepath.Join(t.TempDir(), "hoopa")
		build := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-mod=vendor", "-o", cliBin, "./cmd/hoopa")
		build.Dir = repoRoot
		build.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOMODCACHE="+t.TempDir())
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build hoopa CLI: %v\n%s", err, out)
		}

		cases := [][]string{
			{"tailscale"},
			{"tailscale", "status"},
			{"tailscale", "login"},
			{"gate"},
			{"gate", "open", "web", "--target", "127.0.0.1:8080", "--port", "18080"},
			{"gate", "list"},
			{"gate", "close", "--all"},
			{"doctor", "--tailscale"},
			{"doctor", "--tailscale", "--offline"},
		}
		for _, tc := range cases {
			name := strings.Join(tc, "_")
			t.Run(name+"/text", func(t *testing.T) {
				home := t.TempDir()
				var stdout, stderr bytes.Buffer
				cmd := exec.CommandContext(t.Context(), cliBin, append([]string{"--home", home}, tc...)...)
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				err := cmd.Run()
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
					t.Fatalf("%v: want exit 3, got err=%v stdout=%q stderr=%q", tc, err, stdout.String(), stderr.String())
				}
				if stdout.Len() != 0 {
					t.Fatalf("%v: unexpected stdout=%q", tc, stdout.String())
				}
				if !strings.Contains(stderr.String(), "hoopa ring migrate --dry-run") {
					t.Fatalf("%v: stderr missing migration hint: %q", tc, stderr.String())
				}
				if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
					t.Fatalf("%v: retired command mutated workspace: entries=%v err=%v", tc, entries, err)
				}
			})
			t.Run(name+"/json", func(t *testing.T) {
				home := t.TempDir()
				var stdout, stderr bytes.Buffer
				cmd := exec.CommandContext(t.Context(), cliBin, append([]string{"--home", home, "--json"}, tc...)...)
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				err := cmd.Run()
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
					t.Fatalf("%v --json: want exit 3, got err=%v stdout=%q stderr=%q", tc, err, stdout.String(), stderr.String())
				}
				if stderr.Len() != 0 {
					t.Fatalf("%v --json: unexpected stderr=%q", tc, stderr.String())
				}
				var env struct {
					SchemaVersion string `json:"schema_version"`
					OK            bool   `json:"ok"`
					Error         *struct {
						Code     string         `json:"code"`
						Message  string         `json:"message"`
						ExitCode int            `json:"exit_code"`
						Details  map[string]any `json:"details"`
					} `json:"error"`
				}
				if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
					t.Fatalf("%v --json: invalid JSON (%v): %q", tc, err, stdout.String())
				}
				if env.SchemaVersion != "v2" || env.OK || env.Error == nil ||
					env.Error.Code != "migration_required" || env.Error.ExitCode != 3 {
					t.Fatalf("%v --json: unexpected envelope: %s", tc, stdout.String())
				}
				hint, _ := env.Error.Details["hint"].(string)
				if !strings.Contains(hint, "hoopa ring migrate --dry-run") {
					t.Fatalf("%v --json: missing migration hint: %s", tc, stdout.String())
				}
				if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
					t.Fatalf("%v --json: retired command mutated workspace: entries=%v err=%v", tc, entries, err)
				}
			})
		}
	})

	// 2. Authenticated retired API endpoints return HTTP 410 with code "migration_required",
	//    while unauthenticated requests return HTTP 401 "unauthorized".
	t.Run("control_api_retired_endpoints", func(t *testing.T) {
		token, err := store.NewCoreSecret()
		us1Must(t, err)
		const listen = "127.0.0.1:9393"
		srv := &Server{discovery: store.DaemonDiscovery{Listen: listen, Token: token}}
		handler := srv.handler()

		endpoints := []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/v2/gate"},
			{http.MethodPost, "/v2/gate/open"},
			{http.MethodGet, "/v2/gate/list"},
			{http.MethodPost, "/v2/gate/close"},
			{http.MethodGet, "/v2/tailscale"},
			{http.MethodGet, "/v2/tailscale/status"},
			{http.MethodPost, "/v2/tailscale/login"},
			{http.MethodGet, "/v1/gate"},
			{http.MethodGet, "/v1/gate/status"},
			{http.MethodPost, "/v1/gate/open"},
			{http.MethodPost, "/v1/gate/close"},
			{http.MethodGet, "/v1/tailscale"},
			{http.MethodGet, "/v1/tailscale/status"},
		}
		for _, ep := range endpoints {
			// Unauthenticated must fail closed with HTTP 401 before revealing retirement.
			for _, badAuth := range []string{"", "Bearer wrong-token", "Basic " + token} {
				req := httptest.NewRequest(ep.method, ep.path, nil)
				req.Host = listen
				if badAuth != "" {
					req.Header.Set("Authorization", badAuth)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				var reply response
				if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil ||
					rec.Code != http.StatusUnauthorized ||
					rec.Header().Get("Cache-Control") != "no-store" ||
					reply.SchemaVersion != "v2" || reply.OK ||
					reply.Error == nil || reply.Error.Code != "unauthorized" || reply.Error.ExitCode != 5 {
					t.Fatalf("unauth %s %s (%q): got %d %s", ep.method, ep.path, badAuth, rec.Code, rec.Body.String())
				}
			}

			// Authenticated must return HTTP 410 Gone with typed v2 migration_required envelope.
			req := httptest.NewRequest(ep.method, ep.path, nil)
			req.Host = listen
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			var reply response
			if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil ||
				rec.Code != http.StatusGone ||
				rec.Header().Get("Cache-Control") != "no-store" ||
				reply.SchemaVersion != "v2" || reply.OK ||
				reply.Error == nil || reply.Error.Code != "migration_required" || reply.Error.ExitCode != 3 {
				t.Fatalf("auth %s %s: got %d %s", ep.method, ep.path, rec.Code, rec.Body.String())
			}
			hint, _ := reply.Error.Details["hint"].(string)
			if !strings.Contains(hint, "hoopa ring migrate --dry-run") {
				t.Fatalf("auth %s %s: missing migration hint: %s", ep.method, ep.path, rec.Body.String())
			}
		}
	})

	// 3. Historical "gate" telemetry rows remain readable via GET /v1/events?scope_kind=gate,
	//    while Ring v2 operations write ONLY "ring" / "ring_peer" rows (zero new "gate" rows).
	t.Run("historical_gate_telemetry_and_ring_only_writes", func(t *testing.T) {
		ctx := t.Context()
		paths, err := store.ResolvePaths(t.TempDir())
		us1Must(t, err)
		state, err := store.OpenRoot(paths.StateDir, true)
		us1Must(t, err)
		defer state.Close()
		telemetry, err := meter.Open(ctx, state)
		us1Must(t, err)
		defer telemetry.Close()

		db := telemetry.WriterDB()
		const histEventID = "00000000000000000000000000000001"
		_, err = db.ExecContext(ctx, `
			INSERT INTO incidents(occurrence_id, incident_key, event_type, severity, scope_kind, scope_name, affected_routes_json, state, last_source_key, first_seen_at, last_seen_at)
			VALUES ('gate-occ-1', 'gate_expiring:legacy-ssh', 'gate_expiring', 'warning', 'gate', 'legacy-ssh', '[]', 'open', 'gate-src-1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
			INSERT INTO events(event_id, source_key, occurrence_id, transition, event_type, severity, scope_kind, scope_name, summary, context_json, diagnostic_command, doctor_command, created_at)
			VALUES (?, 'gate-src-1', 'gate-occ-1', 'opened', 'gate_expiring', 'warning', 'gate', 'legacy-ssh', 'Historical gate event', '{}', 'hoopa events list --scope-kind gate', 'hoopa ring doctor', '2026-01-01T00:00:00Z');`,
			histEventID)
		us1Must(t, err)

		token, err := store.NewCoreSecret()
		us1Must(t, err)
		preflightCtx, preflightCancel := context.WithCancel(context.Background())
		defer preflightCancel()
		srv := &Server{
			paths:     paths,
			state:     state,
			telemetry: telemetry,
			discovery: store.DaemonDiscovery{Listen: "127.0.0.1:9393", Token: token},
			shutdown: shutdownCoord{
				preflightCtx:    preflightCtx,
				preflightCancel: preflightCancel,
			},
		}

		journal := NewRingEventJournal(srv)
		now := time.Now().UTC()
		us1Must(t, journal.Record(ctx, RingEvent{
			Source: "node", InstanceID: "inst-1", ScopeID: "peer-build",
			Code: "ring_path_degraded", Severity: notify.SeverityWarning,
			Transition: notify.TransitionOpened, Sequence: 1, OccurredAt: now,
			Evidence: notify.RingEvidence{Path: "derp", PreviousPath: "direct"},
		}))
		us1Must(t, journal.Record(ctx, RingEvent{
			Source: "node", InstanceID: "inst-1", ScopeID: "ssh-gate", LeaseRevision: 1,
			Code: "ring_gate_expiring", Severity: notify.SeverityWarning,
			Transition: notify.TransitionOpened, Sequence: 2, OccurredAt: now.Add(time.Second),
		}))
		if err := journal.Record(ctx, RingEvent{
			Source: "node", InstanceID: "inst-1", ScopeID: "legacy-ssh",
			Code: "gate_expiring", Severity: notify.SeverityWarning,
			Transition: notify.TransitionOpened, Sequence: 3, OccurredAt: now.Add(2 * time.Second),
		}); err == nil {
			t.Fatal("RingEventJournal accepted legacy gate_expiring event code")
		}

		var gateRows, ringRows, peerRows int
		us1Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE scope_kind = 'gate'`).Scan(&gateRows))
		us1Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE scope_kind = 'ring'`).Scan(&ringRows))
		us1Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE scope_kind = 'ring_peer'`).Scan(&peerRows))
		if gateRows != 1 || ringRows != 1 || peerRows != 1 {
			t.Fatalf("unexpected event scope counts: gate=%d ring=%d ring_peer=%d", gateRows, ringRows, peerRows)
		}

		handler := srv.handler()
		queryEvents := func(scopeKind string) notify.EventListResponse {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, "/v1/events?scope_kind="+scopeKind, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /v1/events?scope_kind=%s returned %d: %s", scopeKind, rec.Code, rec.Body.String())
			}
			var env struct {
				OK   bool                     `json:"ok"`
				Data notify.EventListResponse `json:"data"`
			}
			us1Must(t, json.Unmarshal(rec.Body.Bytes(), &env))
			if !env.OK {
				t.Fatalf("GET /v1/events?scope_kind=%s not ok: %s", scopeKind, rec.Body.String())
			}
			return env.Data
		}

		gateList := queryEvents("gate")
		if len(gateList.Events) != 1 || gateList.Events[0].EventID != histEventID || gateList.Events[0].ScopeKind != "gate" {
			t.Fatalf("historical gate events mismatch: %+v", gateList.Events)
		}
		ringList := queryEvents("ring")
		if len(ringList.Events) != 1 || ringList.Events[0].ScopeKind != "ring" || ringList.Events[0].EventType != "ring_gate_expiring" {
			t.Fatalf("ring events mismatch: %+v", ringList.Events)
		}
		peerList := queryEvents("ring_peer")
		if len(peerList.Events) != 1 || peerList.Events[0].ScopeKind != "ring_peer" || peerList.Events[0].EventType != "ring_path_degraded" {
			t.Fatalf("ring_peer events mismatch: %+v", peerList.Events)
		}
	})

	// 4. Updated scripts/check-test-evidence.py contains zero obsolete retired groups
	//    and passes python3 -m unittest scripts/test_check_test_evidence.py.
	t.Run("evidence_registry_clean_and_passes_unittest", func(t *testing.T) {
		evidenceScript := filepath.Join(repoRoot, "scripts", "check-test-evidence.py")
		raw, err := os.ReadFile(evidenceScript)
		us1Must(t, err)
		text := string(raw)
		retiredPkg := strings.Join([]string{"internal", "tailscale"}, "/")
		for _, forbidden := range []string{retiredPkg, "TestV4GateEventJournal", "TestV4Gate", "TestV4Tailscale"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("scripts/check-test-evidence.py still contains retired group %q", forbidden)
			}
		}
		cmd := exec.CommandContext(t.Context(), "python3", "-m", "unittest", "scripts/test_check_test_evidence.py")
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python3 unittest failed: %v\n%s", err, out)
		}
	})

	// 5. AST and source scan across ALL .go files (including inactive build tags,
	//    excluding vendor/) confirms zero retired package imports and directory removal.
	t.Run("zero_retired_tailscale_package_imports", func(t *testing.T) {
		retiredDir := filepath.Join(repoRoot, "internal", "tailscale")
		if _, err := os.Stat(retiredDir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("retired directory %s still exists (err=%v)", retiredDir, err)
		}
		retiredImport := strings.Join([]string{"github.com", "poryatlas", "hoopa", "internal", "tailscale"}, "/")
		fset := token.NewFileSet()
		var scanned int
		err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "vendor", "dist", "plugins":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			scanned++
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			for _, imp := range file.Imports {
				val, unquoteErr := strconv.Unquote(imp.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if val == retiredImport || strings.HasPrefix(val, retiredImport+"/") {
					t.Errorf("retired import %q remains in %s", val, path)
				}
			}
			src, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(src), retiredImport) {
				t.Errorf("retired import string %q found in %s", retiredImport, path)
			}
			return nil
		})
		us1Must(t, err)
		if scanned == 0 {
			t.Fatal("AST scan visited 0 .go files")
		}
	})
}
