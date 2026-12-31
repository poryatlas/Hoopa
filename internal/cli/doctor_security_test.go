package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestV3DoctorSecurity(t *testing.T) {
	t.Run("upgrade", doctorUpgrade)
	for _, tc := range []string{"unsafe_mode", "unsafe_directory", "symlink", "unsafe_core", "unsafe_taint", "unsafe_tx", "wrong_home", "wrong_uid", "unsafe_discovery", "invalid_home"} {
		t.Run(tc, func(t *testing.T) {
			f := us3NewCLI(t, filepath.Join(t.TempDir(), "PRIVATE_HOME"))
			f.call(0, "route", "add", "local", "--type", "external", "--url", "http://127.0.0.1:28100")
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { attempts.Add(1) }))
			defer server.Close()
			rec := liveTestDiscovery(t, f.paths, server.Listener.Addr().String())
			if tc == "wrong_home" {
				rec.ConfigDir = filepath.Join(t.TempDir(), "other")
			}
			if tc == "wrong_uid" {
				rec.UID++
			}
			writeTestDiscovery(t, f.paths, rec)
			routes := filepath.Join(f.paths.ConfigDir, store.RoutesFile)
			want := 3
			switch tc {
			case "unsafe_mode":
				opsMust(t, os.Chmod(routes, 0644))
			case "unsafe_directory":
				opsMust(t, os.Chmod(f.paths.ConfigDir, 0750))
			case "symlink":
				opsMust(t, os.Rename(routes, routes+".real"))
				opsMust(t, os.Symlink(routes+".real", routes))
			case "invalid_home":
				other := f.home + ".real"
				opsMust(t, os.Rename(f.home, other))
				opsMust(t, os.Symlink(other, f.home))
				out, _ := f.call(2, "doctor", "--json", "--route", "invalid/name")
				doctorError(t, out, 2)
			case "unsafe_discovery":
				want = 1
				opsMust(t, os.Chmod(filepath.Join(f.paths.RuntimeDir, store.DaemonDiscoveryFile), 0644))
			case "unsafe_core", "unsafe_taint", "unsafe_tx":
				state := f.stateRoot()
				name := map[string]string{"unsafe_core": core.RuntimeFile, "unsafe_taint": route.SelectorTaintFile, "unsafe_tx": store.ApplyTxFile}[tc]
				us3WriteJSON(t, state, name, map[string]string{"other": "PRIVATE_CONTENT"})
				opsMust(t, os.Chmod(filepath.Join(state.Path(), name), 0644))
			}
			out, stderr := f.call(want, "doctor", "--json")
			doctorError(t, out, want)
			if stderr != "" || attempts.Load() != 0 {
				t.Fatal("request or stderr on rejected home", stderr)
			}
			crV2CLINoSecrets(t, out, rec.Token, f.home, "PRIVATE_CONTENT", "PRIVATE_HOME")
		})
	}
	t.Run("offline", func(t *testing.T) {
		f := us3NewCLI(t, t.TempDir())
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		opsMust(t, err)
		defer ln.Close()
		f.call(0, "route", "add", "local", "--type", "external", "--url", "http://"+ln.Addr().String())
		writeTestDiscovery(t, f.paths, liveTestDiscovery(t, f.paths, ln.Addr().String()))
		opsMust(t, os.Chmod(f.paths.ConfigDir, 0500))
		defer os.Chmod(f.paths.ConfigDir, 0700)
		image := crV2CLIFileImage(t, f.home)
		out, _ := f.call(0, "doctor", "--offline", "--json")
		if us3JSON[doctor.Report](t, out).Routes[0].Ingress.Reason != "offline" || !reflect.DeepEqual(image, crV2CLIFileImage(t, f.home)) {
			t.Fatal("changed offline workspace", out)
		}
		opsMust(t, ln.SetDeadline(time.Now().Add(40*time.Millisecond)))
		c, err := ln.Accept()
		if err == nil {
			c.Close()
			t.Fatal("offline made a connection")
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	})
	t.Run("no_dns_or_child_leaks", func(t *testing.T) {
		f := us3NewCLI(t, t.TempDir())
		f.call(0, "route", "add", "remote", "--type", "external", "--url", "http://private-proxy.invalid:8090")
		t.Setenv("HOOPA_DOCTOR_CHALLENGE", "OLD_CHALLENGE_CANARY")
		t.Setenv("PRIVATE_TOKEN", "ENV_CANARY")
		original := net.DefaultResolver
		defer func() { net.DefaultResolver = original }()
		var calls atomic.Int32
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("unexpected DNS")
		}}
		image := crV2CLIFileImage(t, f.home)
		out, _ := f.call(0, "doctor", "--json")
		if us3JSON[doctor.Report](t, out).Routes[0].Ingress.Reason != "remote_not_requested" {
			t.Fatal(out)
		}
		for _, flags := range [][]string{{"--json"}, nil} {
			args := append([]string{"doctor", "--route", "remote", "--self-check"}, flags...)
			out, stderr := f.call(1, append(args, "--", "/bin/sh", "-c", `echo "$PRIVATE_TOKEN $HOOPA_DOCTOR_CHALLENGE"; echo "$1" >&2`, "test", "ARG_CANARY")...)
			if !strings.Contains(out, "invalid_result") || stderr != "" {
				t.Fatal(out, stderr)
			}
			crV2CLINoSecrets(t, out+stderr, f.home, "private-proxy.invalid", "ENV_CANARY", "ARG_CANARY", "OLD_CHALLENGE_CANARY")
		}
		if calls.Load() != 0 || !reflect.DeepEqual(image, crV2CLIFileImage(t, f.home)) {
			t.Fatal("unexpected DNS or persistent evidence")
		}
	})
}

func doctorUpgrade(t *testing.T) {
	// Create the home entirely via the v0.2 paths before the first doctor read.
	f := us3NewCLI(t, t.TempDir())
	config, err := store.OpenRoot(f.paths.ConfigDir, true)
	opsMust(t, err)
	cfg := store.DefaultConfig()
	cfg.Core.Binary = testTrueBinary(t)
	cfg.Health = &store.HealthConfig{Refresh: &store.HealthRefreshConfig{Enabled: doctor.Ptr(false)}, Outage: &store.HealthOutageConfig{Enabled: doctor.Ptr(false)}}
	opsMust(t, store.WriteConfig(config, cfg))
	opsMust(t, config.Close())
	var calls atomic.Int32
	var fail atomic.Bool
	body := us3Read(t, "../../testdata/fixtures/v1/sub-a.yaml")
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer source.Close()
	file := filepath.Join(f.home, "PRIVATE_SUBSCRIPTION")
	us3Write(t, file, source.URL+"/PRIVATE_URL_CANARY\n", 0600)
	f.call(0, "sub", "add", "feed", "--url-file", file, "--shared", "true")
	_, stop := crV2CLIStartDaemon(t, f.paths)
	f.call(0, "health", "check", "--sub", "feed", "--json")
	fail.Store(true)
	f.call(1, "health", "check", "--sub", "feed", "--json")
	fail.Store(false)
	f.call(0, "health", "check", "--sub", "feed", "--json")
	stop()
	events := func(flags ...string) []notify.EventWithDeliveries {
		out, _ := f.call(0, append([]string{"events", "list", "--json"}, flags...)...)
		return us3JSON[notify.EventListResponse](t, out).Events
	}
	history := events("--offline")
	if len(history) != 2 {
		t.Fatalf("expected opening and recovery, got %d events", len(history))
	}
	baseline := calls.Load()
	d, stopAgain := crV2CLIStartDaemon(t, f.paths)
	f.call(0, "status", "--json")
	f.call(0, "health", "status", "--json")
	for _, ev := range history {
		if ev.DoctorCommand != "hoopa doctor" || ev.DiagnosticCommand != "hoopa health status --sub feed" {
			t.Fatal("v0.2 suggestion changed")
		}
		out, _ := f.call(0, "events", "show", ev.EventID, "--json")
		detail := us3JSON[notify.EventDetailResponse](t, out).Event
		if detail.DoctorCommand != ev.DoctorCommand || detail.DiagnosticCommand != ev.DiagnosticCommand {
			t.Fatal("changed alert during upgrade")
		}
	}
	check := func(source string, flags ...string) {
		t.Helper()
		out, stderr := f.call(0, append([]string{"doctor", "--json"}, flags...)...)
		r := us3JSON[doctor.Report](t, out)
		if r.Source != source || len(r.Routes) != 0 || len(r.Subscriptions) != 1 || r.Subscriptions[0].Name != "feed" || !r.Subscriptions[0].PlanQuota.LocalDeltaIsLowerBound {
			t.Fatal(out)
		}
		crV2CLINoSecrets(t, out+stderr, d.Token, f.home, "PRIVATE_URL_CANARY", "PRIVATE_SUBSCRIPTION")
	}
	check("live_daemon")
	check("offline_snapshot", "--offline")
	stopAgain()
	before := crV2CLIFileImage(t, f.home)
	check("offline_snapshot")
	check("offline_snapshot", "--offline")
	if !reflect.DeepEqual(history, events("--offline")) || !reflect.DeepEqual(before, crV2CLIFileImage(t, f.home)) || calls.Load() != baseline {
		t.Fatal("diagnosis changed stored history, wrote offline data or refreshed the subscription")
	}
}
