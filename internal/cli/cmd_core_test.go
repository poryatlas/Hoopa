package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitCLIGeodataDefaultRouteAndConcurrentRouteAdd(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	binary := us3BuildHoopa(t)
	arrived, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	ip := cliGeoDataMMDB()
	site := []byte{0x0a, 0x04, 0x0a, 0x02, 'c', 'n'}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("GeoData download bypassed the configured proxy")
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != origin.Listener.Addr().String() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/ip":
			close(arrived)
			select {
			case <-resume:
				_, _ = w.Write(ip)
			case <-r.Context().Done():
			}
		case "/site":
			_, _ = w.Write(site)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer proxy.Close()
	defer release()
	f.call(ExitOK, "route", "add", "forwarded", "--type", "external", "--url", proxy.URL)
	cfg := store.DefaultConfig()
	cfg.Core.Binary = "/nonexistent/mihomo"
	cfg.Core.GeoDataSources = store.GeoDataSources{
		GeoIPURL: origin.URL + "/ip", GeoSiteURL: origin.URL + "/site",
		Fetch: store.FetchConfig{Mode: "route", Route: "forwarded"},
	}
	lock, err := f.paths.LockConfig(true)
	dryRunMust(t, err)
	dryRunMust(t, errors.Join(store.WriteConfig(lock.Root(), cfg), lock.Close()))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	run := func(args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, binary, append([]string{"--home", f.home, "--json"}, args...)...).CombinedOutput()
	}
	type result struct {
		output []byte
		err    error
	}
	downloading := make(chan result, 1)
	go func() {
		out, err := run("core", "geodata", "download")
		downloading <- result{out, err}
	}()
	select {
	case <-arrived:
	case got := <-downloading:
		t.Fatalf("download exited before using the configured route: %v %s", got.err, got.output)
	case <-ctx.Done():
		t.Fatal("configured proxy did not receive the download")
	}
	if out, err := run("route", "add", "concurrent", "--type", "external", "--url", proxy.URL); err != nil {
		t.Fatalf("route add failed while download was paused: %v %s", err, out)
	}
	release()
	assertFiles := func(output []byte) {
		t.Helper()
		data := us3JSON[struct{ Files []core.GeoDataStatus }](t, string(output))
		if len(data.Files) != 2 || data.Files[0].Name != core.GeoIPFile || data.Files[1].Name != core.GeoSiteFile {
			t.Fatalf("unexpected GeoData files: %+v", data.Files)
		}
		for i, want := range [][]byte{ip, site} {
			file := data.Files[i]
			got, err := os.ReadFile(file.Path)
			if err != nil || !file.Present || !file.Valid || !bytes.Equal(got, want) {
				t.Fatalf("unexpected GeoData file %+v: %v", file, err)
			}
		}
	}
	select {
	case got := <-downloading:
		if got.err != nil {
			t.Fatalf("core geodata download failed: %v %s", got.err, got.output)
		}
		assertFiles(got.output)
	case <-ctx.Done():
		t.Fatal("GeoData download did not complete")
	}
	out, err := run("core", "geodata", "check")
	if err != nil {
		t.Fatalf("core geodata check failed: %v %s", err, out)
	}
	assertFiles(out)
	f.call(ExitOK, "route", "show", "concurrent")
}

func cliGeoDataMMDB() []byte {
	field := func(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }
	// One tree node, two terminal addresses and the required metadata.
	data := append([]byte{0, 0, 1, 0, 0, 1}, make([]byte, 16)...)
	data = append(data, "\xab\xcd\xefMaxMind.com\xe7"...)
	for _, entry := range []struct {
		key   string
		value []byte
	}{
		{"node_count", []byte{0xc1, 1}}, {"record_size", []byte{0xa1, 24}}, {"ip_version", []byte{0xa1, 4}},
		{"database_type", field("GeoIP2-Country")}, {"binary_format_major_version", []byte{0xa1, 2}},
		{"binary_format_minor_version", []byte{0xa0}}, {"build_epoch", []byte{0, 2}},
	} {
		data = append(data, field(entry.key)...)
		data = append(data, entry.value...)
	}
	return data
}

func TestUnitCLICoreLogFollowFailures(t *testing.T) {
	f := us3NewCLI(t, t.TempDir())
	client := startCLILogDaemon(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	const follow = "/v1/core/logs?follow=true"
	empty, err := client.request(ctx, http.MethodGet, follow, nil)
	dryRunMust(t, err)
	if empty.StatusCode != http.StatusOK || empty.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("absent logs returned HTTP %d %s", empty.StatusCode, empty.Header.Get("Content-Type"))
	}
	empty.Body.Close()
	state := f.stateRoot()
	logs, err := state.MkdirAll("logs")
	dryRunMust(t, err)
	defer logs.Close()
	active := filepath.Join(f.paths.StateDir, "logs", "mihomo.log")
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	dryRunMust(t, os.WriteFile(sentinel, []byte("external file\n"), store.PrivateFileMode))
	for _, kind := range []string{"symlink", "oversized", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			seed := func() {
				err := os.Remove(active)
				if !errors.Is(err, fs.ErrNotExist) {
					dryRunMust(t, err)
				}
				dryRunMust(t, logs.WriteFileAtomic("mihomo.log", []byte("ready\n"), store.PrivateFileMode))
			}
			fault := func() {
				switch kind {
				case "symlink":
					dryRunMust(t, os.Remove(active))
					dryRunMust(t, os.Symlink(sentinel, active))
				case "oversized":
					dryRunMust(t, os.Truncate(active, (10<<20)+1))
				case "permissions":
					dryRunMust(t, os.Chmod(active, 0o644))
				}
			}
			seed()
			fault()
			for _, path := range []string{follow, "/v1/core/logs"} {
				reply, err := client.request(ctx, http.MethodGet, path, nil)
				dryRunMust(t, err)
				body, err := io.ReadAll(reply.Body)
				dryRunMust(t, errors.Join(err, reply.Body.Close()))
				if reply.StatusCode != http.StatusUnprocessableEntity || reply.Header.Get("Content-Type") != "application/json; charset=utf-8" {
					t.Fatalf("invalid pre-stream response: HTTP %d %s", reply.StatusCode, body)
				}
				assertCLILogValidation(t, body)
			}
			out, _ := f.call(ExitValidation, "--json", "core", "logs", "--follow")
			assertCLILogValidation(t, []byte(out))
			if kind == "permissions" {
				return
			}
			seed()
			live, err := client.request(ctx, http.MethodGet, follow, nil)
			dryRunMust(t, err)
			defer live.Body.Close()
			if live.StatusCode != http.StatusOK || live.Header.Get("Content-Type") != "application/x-ndjson" {
				t.Fatalf("stream returned HTTP %d %s", live.StatusCode, live.Header.Get("Content-Type"))
			}
			decoder := json.NewDecoder(live.Body)
			var first struct{ Type, Line string }
			dryRunMust(t, decoder.Decode(&first))
			if first.Type != "log" || first.Line != "ready" {
				t.Fatalf("unexpected initial event: %+v", first)
			}
			output, done := make(cliLogOutput, 4), make(chan int, 1)
			go func() {
				app := App{Stdout: output, Stderr: io.Discard}
				done <- app.Run([]string{"--home", f.home, "--json", "core", "logs", "--follow"})
			}()
			select {
			case line := <-output:
				var event struct{ Type, Line string }
				dryRunMust(t, json.Unmarshal(line, &event))
				if event != first {
					t.Fatalf("CLI missed the initial log event: %s", line)
				}
			case <-ctx.Done():
				t.Fatal("CLI follow never emitted the initial line")
			}
			fault()
			var terminal struct {
				Schema string `json:"schema_version"`
				Type   string
				Error  *store.ErrorInfo
			}
			dryRunMust(t, decoder.Decode(&terminal))
			if terminal.Schema != store.SchemaVersion || terminal.Type != "error" || terminal.Error == nil ||
				terminal.Error.Code != "validation_failed" || terminal.Error.ExitCode != ExitValidation {
				t.Fatalf("invalid terminal event: %+v", terminal)
			}
			if err := decoder.Decode(&terminal); !errors.Is(err, io.EOF) {
				t.Fatalf("error event did not terminate the stream: %v", err)
			}
			select {
			case code := <-done:
				if code != ExitValidation || len(output) != 1 {
					t.Fatalf("CLI follow exited %d with %d pending output records", code, len(output))
				}
				assertCLILogValidation(t, <-output)
			case <-ctx.Done():
				t.Fatal("CLI follow did not exit after the terminal event")
			}
		})
	}
}

type cliLogOutput chan []byte

func (output cliLogOutput) Write(data []byte) (int, error) {
	output <- bytes.Clone(data)
	return len(data), nil
}

func assertCLILogValidation(t *testing.T, body []byte) {
	t.Helper()
	var reply envelope
	dryRunMust(t, json.Unmarshal(body, &reply))
	if reply.SchemaVersion != store.SchemaVersion || reply.OK || reply.Error == nil ||
		reply.Error.Code != "validation_failed" || reply.Error.ExitCode != ExitValidation {
		t.Fatalf("expected a validation error envelope, got %s", body)
	}
}

func startCLILogDaemon(t *testing.T, f *us3CLI) *controlClient {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	dryRunMust(t, err)
	listen := l.Addr().String()
	dryRunMust(t, l.Close())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = daemon.Run(ctx, f.paths, daemon.Options{Listen: listen, SettlementTimeout: time.Second})
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			dryRunMust(t, runErr)
		case <-time.After(8 * time.Second):
			t.Error("fixture daemon did not shut down")
		}
	})
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		client, err := f.app.openControlClient(f.paths)
		if err == nil {
			return client
		}
		select {
		case <-done:
			t.Fatalf("fixture daemon exited before discovery: %v", runErr)
		case <-deadline.C:
			t.Fatalf("fixture daemon did not publish discovery: %v", err)
		case <-tick.C:
		}
	}
}
