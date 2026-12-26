package tailscale

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func writeFakeTailscaleScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tailscale")
	content := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatalf("write fake tailscale: %v", err)
	}
	return path
}

func TestV4GateRunner(t *testing.T) {
	t.Run("missing binary returns tailscale_binary_missing", func(t *testing.T) {
		r := Runner{Binary: filepath.Join(t.TempDir(), "nonexistent-tailscale"), SocketPath: "/tmp/ts.sock", HomeDir: t.TempDir()}
		_, err := r.StatusJSON(context.Background())
		assertErrorCode(t, err, "tailscale_binary_missing")
	})

	t.Run("status netcheck and serve status JSON parsing", func(t *testing.T) {
		script := writeFakeTailscaleScript(t, `
case "$2" in
  status)
    echo '{"Version":"1.104.7","BackendState":"Running","TailscaleIPs":["100.64.0.10"],"Self":{"HostName":"devbox","DNSName":"devbox.tail123.ts.net.","Online":true}}'
    ;;
  netcheck)
    echo '{"UDP":true,"IPv4":true,"IPv6":false,"PreferredDERP":20,"RegionLatency":{"20":0.042}}'
    ;;
  serve)
    echo '{"TCP":{"443":{"HTTPS":true}},"Web":{"devbox.tail123.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}}}'
    ;;
  *)
    echo "unexpected args: $@" >&2
    exit 1
    ;;
esac
`)
		r := Runner{Binary: script, SocketPath: "/tmp/test.sock", HomeDir: t.TempDir()}
		st, err := r.StatusJSON(context.Background())
		if err != nil {
			t.Fatalf("StatusJSON: %v", err)
		}
		if st.BackendState != "Running" || st.Self == nil || st.Self.DNSName != "devbox.tail123.ts.net." {
			t.Fatalf("unexpected status: %+v", st)
		}

		nc, err := r.NetcheckJSON(context.Background(), 5*time.Second)
		if err != nil {
			t.Fatalf("NetcheckJSON: %v", err)
		}
		if nc.UDP == nil || !*nc.UDP || nc.IPv4 == nil || !*nc.IPv4 || nc.IPv6 == nil || *nc.IPv6 || nc.PreferredDERP != 20 {
			t.Fatalf("unexpected netcheck: %+v", nc)
		}

		sc, err := r.ServeStatusJSON(context.Background())
		if err != nil {
			t.Fatalf("ServeStatusJSON: %v", err)
		}
		if !sc.TCP["443"].HTTPS {
			t.Fatalf("expected TCP 443 HTTPS true: %+v", sc)
		}
	})

	t.Run("operator denied error maps to tailscale_operator_required", func(t *testing.T) {
		script := writeFakeTailscaleScript(t, `echo "Access denied: serve config denied; must be root or set --operator" >&2; exit 1`)
		r := Runner{Binary: script, SocketPath: "/var/run/tailscale/tailscaled.sock", HomeDir: t.TempDir()}
		err := r.ServeAdd(context.Background(), store.GateLease{
			Name: "web", TargetKind: "loopback", Target: "http://127.0.0.1:3000", Proto: "https", Port: 443, Path: "/",
		})
		assertErrorCode(t, err, "tailscale_operator_required")
	})

	t.Run("Up permission guidance is provider specific", func(t *testing.T) {
		for _, mode := range []string{"host", "userspace"} {
			t.Run(mode, func(t *testing.T) {
				for _, reason := range []string{"permission denied", "EACCES", "EPERM"} {
					t.Run(reason, func(t *testing.T) {
						script := writeFakeTailscaleScript(t, "echo '"+reason+"' >&2; exit 1")
						r := Runner{Binary: script, SocketPath: "/tmp/ts.sock", HomeDir: t.TempDir(), ProviderMode: mode}
						err := r.Up(t.Context(), UpOptions{})
						if mode == "host" {
							assertErrorCode(t, err, "tailscale_operator_required")
							if !strings.Contains(err.Error(), "sudo tailscale set --operator=$USER") ||
								!strings.Contains(err.Error(), "mode: userspace") {
								t.Fatalf("missing host guidance: %v", err)
							}
							return
						}
						assertErrorCode(t, err, "tailscale_userspace_permission_denied")
						if httpStatus, exitCode := store.ControlErrorStatus("tailscale_userspace_permission_denied"); httpStatus != 403 || exitCode != 5 {
							t.Fatalf("ControlErrorStatus(tailscale_userspace_permission_denied) = (%d, %d), want (403, 5)", httpStatus, exitCode)
						}
						msg := err.Error()
						for _, want := range []string{"private state directory (0700)", "private Unix socket (0600)", "tailscaled and tailscale binaries"} {
							if !strings.Contains(msg, want) {
								t.Errorf("missing %q from userspace guidance: %v", want, err)
							}
						}
						if strings.Contains(msg, "--operator") || strings.Contains(msg, "switch") {
							t.Errorf("host advice in userspace guidance: %v", err)
						}
					})
				}
			})
		}
	})

	t.Run("https certs disabled error appends actionable proto http hint", func(t *testing.T) {
		script := writeFakeTailscaleScript(t, `echo "HTTPS is not enabled on your tailnet; enable HTTPS in admin console" >&2; exit 1`)
		r := Runner{Binary: script, SocketPath: "/tmp/ts.sock", HomeDir: t.TempDir()}
		err := r.ServeAdd(context.Background(), store.GateLease{
			Name: "web", TargetKind: "loopback", Target: "http://127.0.0.1:3000", Proto: "https", Port: 443, Path: "/",
		})
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "--proto http") {
			t.Fatalf("expected --proto http hint, got: %v", err)
		}
	})

	t.Run("up passes file path never secret bytes and redacts stderr", func(t *testing.T) {
		argsFile := filepath.Join(t.TempDir(), "args.txt")
		script := writeFakeTailscaleScript(t, `
printf '%s\n' "$@" > "`+argsFile+`"
echo "auth failure for tskey-auth-k9SecretTokenValue123456" >&2
exit 1
`)
		secretPath := filepath.Join(t.TempDir(), "auth.key")
		if err := os.WriteFile(secretPath, []byte("tskey-auth-k9SecretTokenValue123456\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := Runner{Binary: script, SocketPath: "/tmp/ts.sock", HomeDir: t.TempDir(), Secrets: []string{"tskey-auth-k9SecretTokenValue123456"}}
		err := r.Up(context.Background(), UpOptions{
			Hostname:    "devbox-hoopa",
			AuthKeyFile: secretPath,
			Timeout:     5 * time.Second,
		})
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), "tskey-auth-k9SecretTokenValue123456") {
			t.Fatalf("auth key leaked in error: %v", err)
		}
		argvBytes, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("read argv: %v", err)
		}
		if !strings.Contains(string(argvBytes), "--auth-key=file:"+secretPath) {
			t.Fatalf("expected --auth-key=file:<path>, got:\n%s", string(argvBytes))
		}
	})

	t.Run("host serve conflict detection preserves unrelated mappings", func(t *testing.T) {
		raw := &RawServeConfig{
			TCP: map[string]RawTCPPortHandler{
				"443":  {HTTPS: true},
				"9000": {TCPForward: "127.0.0.1:9000"},
			},
			Web: map[string]RawWebServer{
				"devbox.tail123.ts.net:443": {
					Handlers: map[string]RawHTTPHandler{
						"/": {Proxy: "http://127.0.0.1:8080"},
					},
				},
			},
		}
		owned := map[string]store.GateLease{}

		// Conflicting root path on host-owned :443.
		if !HasHostServeConflict(raw, store.GateLease{Proto: "https", Port: 443, Path: "/"}, owned) {
			t.Fatal("expected conflict on host-owned :443 /")
		}
		// Distinct sub-path on :443 allowed.
		if HasHostServeConflict(raw, store.GateLease{Proto: "https", Port: 443, Path: "/hoopa"}, owned) {
			t.Fatal("expected distinct sub-path /hoopa on :443 to be allowed")
		}
		// Mixing http on :443 rejected.
		if !HasHostServeConflict(raw, store.GateLease{Proto: "http", Port: 443, Path: "/hoopa"}, owned) {
			t.Fatal("expected protocol conflict http vs https on :443")
		}
		// Existing raw TCP on :9000 rejected.
		if !HasHostServeConflict(raw, store.GateLease{Proto: "tcp", Port: 9000}, owned) {
			t.Fatal("expected conflict on host-owned tcp :9000")
		}
		// Unused port :8443 allowed.
		if HasHostServeConflict(raw, store.GateLease{Proto: "https", Port: 8443, Path: "/"}, owned) {
			t.Fatal("expected unused :8443 to have no conflict")
		}
	})
}

func TestV4GateRunnerRootRemovalAndAuthFile(t *testing.T) {
	ctx := context.Background()
	for _, proto := range []string{"http", "https"} {
		t.Run(proto, func(t *testing.T) {
			script := writeFakeTailscaleScript(t, `test "$2 $3 $4 $5" = "serve --`+proto+`=8443 --set-path=/ off"`)
			r := Runner{Binary: script, HomeDir: t.TempDir()}
			if err := r.ServeRemove(ctx, store.GateLease{Proto: proto, Port: 8443, Path: "/"}); err != nil {
				t.Fatal(err)
			}
		})
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	link := filepath.Join(dir, "key-link")
	unsafe := filepath.Join(dir, "unsafe-key")
	for path, mode := range map[string]os.FileMode{key: 0o600, unsafe: 0o644} {
		if err := os.WriteFile(path, []byte("test-key\n"), mode); err != nil {
			t.Fatal(err)
		}
		// Use chmod so a restrictive test-runner umask cannot hide this regression.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	r := Runner{Binary: filepath.Join(dir, "must-not-spawn"), HomeDir: dir}
	for _, bad := range []string{unsafe, link} {
		assertErrorCode(t, r.Up(ctx, UpOptions{AuthKeyFile: bad}), "validation_failed")
	}
}

func TestV4HostServeFunnelConflict(t *testing.T) {
	const privateHTTPS = `"TCP":{"443":{"HTTPS":true}},"Web":{"node.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8080"}}}}`
	for _, tc := range []struct {
		name     string
		status   string
		proto    string
		port     uint16
		conflict bool
	}{
		{"private shared HTTPS", `{` + privateHTTPS + `}`, "https", 443, false},
		{"public shared HTTPS", `{` + privateHTTPS + `,"AllowFunnel":{"node.ts.net:443":true}}`, "https", 443, true},
		{"public without web handlers", `{"AllowFunnel":{"other.ts.net:8443":true},"Web":{}}`, "http", 8443, true},
		{"public without TCP handlers", `{"AllowFunnel":{"node.ts.net:8443":true}}`, "tcp", 8443, true},
		{"public foreground session", `{` + privateHTTPS + `,"Foreground":{"session":{"AllowFunnel":{"node.ts.net:443":true}}}}`, "https", 443, true},
		{"disabled Funnel", `{` + privateHTTPS + `,"AllowFunnel":{"node.ts.net:443":false}}`, "https", 443, false},
		{"Funnel on a different port", `{` + privateHTTPS + `,"AllowFunnel":{"node.ts.net:8443":true}}`, "https", 443, false},
		{"TCP over TLS", `{"TCP":{"443":{"TCPForward":"127.0.0.1:8080","TerminateTLS":"node.ts.net"}}}`, "https", 443, true},
		{"HTTPS against TCP request", `{` + privateHTTPS + `}`, "tcp", 443, true},
		{"private shared HTTP", `{"TCP":{"8080":{"HTTP":true}},"Web":{"node.ts.net:8080":{"Handlers":{"/":{"Text":"existing"}}}}}`, "http", 8080, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := writeFakeTailscaleScript(t, `test "$2 $3 $4" = "serve status --json" || exit 1
printf '%s\n' '`+tc.status+`'`)
			runner := Runner{Binary: script, HomeDir: t.TempDir()}
			raw, err := runner.ServeStatusJSON(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			lease := store.GateLease{Proto: tc.proto, Port: tc.port, Path: "/hoopa"}
			if got := HasHostServeConflict(raw, lease, nil); got != tc.conflict {
				t.Fatalf("conflict = %v, want %v", got, tc.conflict)
			}
		})
	}
}

func TestV4HostServePreservesForeignPrivatePaths(t *testing.T) {
	const foreignHandler = `"/":{"Proxy":"http://127.0.0.1:8080"}`
	const gateHandler = `"/hoopa":{"Proxy":"http://127.0.0.1:3000"}`
	const statusHead = `{"TCP":{"443":{"HTTPS":true}},"Web":{"node.ts.net:443":{"Handlers":{`
	marker := filepath.Join(t.TempDir(), "gate-path-installed")
	script := writeFakeTailscaleScript(t, `
case "$2 $3 $4 $5 $6 $7" in
  'serve status --json   ')
    if test -f "`+marker+`"; then
      printf '%s\n' '`+statusHead+foreignHandler+","+gateHandler+`}}}}'
    else
      printf '%s\n' '`+statusHead+foreignHandler+`}}}}'
    fi
    ;;
  'serve --bg --yes --https=443 --set-path=/hoopa http://127.0.0.1:3000')
    touch "`+marker+`" ;;
  'serve --https=443 --set-path=/hoopa off  ')
    rm "`+marker+`" ;;
  *) exit 1 ;;
esac`)
	runner := Runner{Binary: script, HomeDir: t.TempDir()}
	lease := store.GateLease{Proto: "https", Port: 443, Path: "/hoopa", Target: "http://127.0.0.1:3000"}
	readStatus := func(wantGate bool) *RawServeConfig {
		t.Helper()
		raw, err := runner.ServeStatusJSON(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		handlers := raw.Web["node.ts.net:443"].Handlers
		gate, hasGate := handlers[lease.Path]
		if !raw.TCP["443"].HTTPS || handlers["/"].Proxy != "http://127.0.0.1:8080" ||
			hasGate != wantGate || (hasGate && gate.Proxy != lease.Target) {
			t.Fatalf("Serve status = %+v, want foreign root and gate present=%v", raw, wantGate)
		}
		return raw
	}
	if HasHostServeConflict(readStatus(false), lease, nil) {
		t.Fatal("foreign root should allow a private /hoopa mapping")
	}
	if err := runner.ServeAdd(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	readStatus(true)
	if err := removeLease(t.Context(), runner, "host", lease); err != nil {
		t.Fatal(err)
	}
	readStatus(false)
}

func TestV4HostServeConflictChecksOwnedMapping(t *testing.T) {
	for _, tc := range []struct {
		name, status, proto, path, target string
		conflict                          bool
	}{
		{"owned web path", `{"TCP":{"443":{"HTTPS":true}},"Web":{"node.ts.net:443":{"Handlers":{"/hoopa/":{"Proxy":"http://127.0.0.1:8080"}}}}}`, "https", "/hoopa", "http://127.0.0.1:8080", false},
		{"owned public web path", `{"TCP":{"443":{"HTTPS":true}},"Web":{"node.ts.net:443":{"Handlers":{"/hoopa":{"Proxy":"http://127.0.0.1:8080"}}}},"AllowFunnel":{"node.ts.net:443":true}}`, "https", "/hoopa", "http://127.0.0.1:8080", true},
		{"replaced web path", `{"TCP":{"443":{"HTTPS":true}},"Web":{"node.ts.net:443":{"Handlers":{"/hoopa":{"Text":"foreign content"}}}}}`, "https", "/hoopa", "http://127.0.0.1:8080", true},
		{"owned TCP", `{"TCP":{"443":{"TCPForward":"127.0.0.1:8080"}}}`, "tcp", "", "127.0.0.1:8080", false},
		{"replaced TCP destination", `{"TCP":{"443":{"TCPForward":"127.0.0.1:8888"}}}`, "tcp", "", "127.0.0.1:8080", true},
		{"replaced TCP with TLS", `{"TCP":{"443":{"TCPForward":"127.0.0.1:8080","TerminateTLS":"node.ts.net"}}}`, "tcp", "", "127.0.0.1:8080", true},
		{"replaced TCP with HTTPS", `{"TCP":{"443":{"HTTPS":true}}}`, "tcp", "", "127.0.0.1:8080", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw RawServeConfig
			if err := json.Unmarshal([]byte(tc.status), &raw); err != nil {
				t.Fatal(err)
			}
			lease := store.GateLease{Name: "hoopa", Port: 443, Proto: tc.proto, Path: tc.path, Target: tc.target}
			if got := HasHostServeConflict(&raw, lease, map[string]store.GateLease{lease.Name: lease}); got != tc.conflict {
				t.Fatalf("conflict = %v, want %v", got, tc.conflict)
			}
		})
	}
}

func TestV4GateHostServeTrailingSlash(t *testing.T) {
	lease := store.GateLease{Proto: "http", Port: 8080, Path: "/app", Target: "http://127.0.0.1:3000"}
	raw := &RawServeConfig{
		TCP: map[string]RawTCPPortHandler{"8080": {HTTP: true}},
		Web: map[string]RawWebServer{"host.tail.ts.net:8080": {Handlers: map[string]RawHTTPHandler{
			"/app/": {Proxy: lease.Target},
		}}},
	}
	if !HasHostServeConflict(raw, lease, nil) {
		t.Fatal("host /app/ must conflict with /app")
	}
	if path, ok := hostServeOwnsLease(raw, lease); !ok || path != "/app/" {
		t.Fatalf("expected exact owned handler key /app/, got %q (%v)", path, ok)
	}
	lease.Path = "/"
	if HasHostServeConflict(raw, lease, nil) {
		t.Fatal("host /app/ must allow / as a sibling")
	}
	if _, ok := hostServeOwnsLease(raw, lease); ok {
		t.Fatal("root lease must not own /app/")
	}
}

func TestV4GateServeResetClassification(t *testing.T) {
	for _, tc := range []struct {
		name, stderr, stdout   string
		clean, cleanPersistent bool
	}{
		{name: "not_logged_in", stderr: "not logged in", clean: true},
		{name: "needs_login", stderr: "NeedsLogin", clean: true},
		{name: "official_needs_login", stderr: "sending serve config: updating config: netMap is nil", clean: true},
		{name: "empty_config", stderr: "empty serve config", clean: true, cleanPersistent: true},
		{name: "no_config", stderr: "\n no serve config \n\n", clean: true, cleanPersistent: true},
		{name: "connect_failed", stderr: "failed to connect to local tailscaled"},
		{name: "connection_refused", stderr: "connection refused"},
		{name: "missing_file", stderr: "no such file or directory"},
		{name: "eof", stderr: "EOF"},
		{name: "timeout", stderr: "timeout"},
		{name: "generic_failure", stderr: "generic CLI failure"},
		{name: "mixed_stderr", stderr: "HTTP 503 Service Unavailable\nno serve config"},
		{name: "mixed_streams", stderr: "no serve config", stdout: "HTTP 503 Service Unavailable"},
		{name: "two_known_lines", stderr: "not logged in\nno serve config"},
		{name: "partial_match", stderr: "error: no serve config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := writeFakeTailscaleScript(t, "printf '%s\\n' '"+tc.stderr+"' >&2\nprintf '%s\\n' '"+tc.stdout+"'\nexit 1")
			runner := Runner{Binary: script, HomeDir: t.TempDir()}
			if err := runner.ServeReset(context.Background()); (err == nil) != tc.clean {
				t.Fatalf("ServeReset error = %v, want clean %v", err, tc.clean)
			}
			if err := runner.serveReset(context.Background(), false); (err == nil) != tc.cleanPersistent {
				t.Fatalf("persistent Serve reset error = %v, want clean %v", err, tc.cleanPersistent)
			}
		})
	}
}
